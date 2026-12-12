// SPDX-License-Identifier: GPL-2.0-or-later
// A single event loop. Only authd, webd and root can submit observations.
// Administrative commands require root and an authenticated management broker.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const dir = "/run/access-guard"
const permanent = "/etc/phoebus/quarantine"
const maxPeers = 256

type Policy struct {
	Failures, Window, Duration, Flood int
	Escalate                          bool
	Trusted                           string
}
type peer struct {
	count, strikes, start, last, until int
	reason                             string
}
type engine struct {
	peers                        map[string]*peer
	policy                       Policy
	dropped, failures, overloads int
	kernel                       bool
}

func valid(ip string) bool {
	a, e := netip.ParseAddr(ip)
	return e == nil && a.Zone() == "" && a.String() == ip && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !a.Is4In6()
}
func load() Policy {
	d := Policy{6, 60, 120, 30, true, ""}
	b, e := os.ReadFile("/etc/phoebus/access-guard.json")
	var p Policy
	if e != nil || len(b) > 1024 || json.Unmarshal(b, &p) != nil || p.Failures < 2 || p.Failures > 50 || p.Window < 10 || p.Window > 3600 || p.Duration < 10 || p.Duration > 3600 || p.Flood < 10 || p.Flood > 600 || len(p.Trusted) > 400 {
		return d
	}
	for _, ip := range strings.Fields(p.Trusted) {
		if !valid(ip) {
			return d
		}
	}
	return p
}
func (g *engine) event(kind, ip string, now int) bool {
	if !valid(ip) || (kind != "failure" && kind != "flood") {
		return false
	}
	if kind == "failure" {
		g.failures++
		for _, v := range strings.Fields(g.policy.Trusted) {
			if ip == v {
				return false
			}
		}
	} else {
		g.overloads++
	}
	p := g.peers[ip]
	if p == nil {
		if len(g.peers) >= maxPeers {
			oldest := ""
			for k, v := range g.peers {
				if v.reason == "" && (oldest == "" || v.last < g.peers[oldest].last) {
					oldest = k
				}
			}
			if oldest == "" {
				g.dropped++
				return false
			}
			delete(g.peers, oldest)
		}
		p = &peer{start: now}
		g.peers[ip] = p
	}
	if p.reason != "" {
		return false
	}
	if now-p.last > 3600 {
		p.strikes = 0
	}
	p.last = now
	if now-p.start >= g.policy.Window {
		p.start = now
		p.count = 0
	}
	duration := g.policy.Flood
	if kind == "failure" {
		p.count++
		if p.count < g.policy.Failures {
			return false
		}
		duration = g.policy.Duration
		if g.policy.Escalate {
			duration = min(3600, duration<<min(4, p.strikes))
			p.strikes++
		}
	}
	p.count = 0
	p.reason = kind
	p.until = now + duration
	return true
}
func save(path string, b []byte) error {
	d := filepath.Dir(path)
	f, e := os.CreateTemp(d, ".guard-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if strings.HasPrefix(path, dir+"/blocked/") {
		e = f.Chmod(0644)
	}
	if e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = os.Rename(f.Name(), path)
	}
	if e != nil {
		return e
	}
	parent, e := os.Open(d)
	if e != nil {
		return e
	}
	defer parent.Close()
	return parent.Sync()
}
func run(args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, args[0], args[1:]...).Run() == nil
}
func (g *engine) publish(ip string, now int) bool {
	p := g.peers[ip]
	name := "guard4"
	if strings.Contains(ip, ":") {
		name = "guard6"
	}
	path := dir + "/blocked/" + ip
	if p == nil || p.reason == "" {
		if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
			return false
		}
		return run("/usr/sbin/ipset", "-exist", "del", name, ip)
	}
	seconds := 0
	if p.until > 0 {
		seconds = max(1, p.until-now)
	}
	if save(path, []byte(strconv.Itoa(p.until)+"\n")) != nil {
		return false
	}
	return run("/usr/sbin/ipset", "-exist", "add", name, ip, "timeout", strconv.Itoa(seconds))
}
func (g *engine) admin(op, ip string, now int) error {
	if !valid(ip) {
		return errors.New("address")
	}
	old := g.peers[ip]
	switch op {
	case "unblock":
		if old == nil || old.reason == "quarantine" {
			return errors.New("not temporary")
		}
	case "release":
		if old == nil || old.reason != "quarantine" {
			return errors.New("not quarantined")
		}
	case "quarantine":
		if old == nil && len(g.peers) >= maxPeers {
			return errors.New("capacity")
		}
	default:
		return errors.New("action")
	}
	if op == "quarantine" {
		g.peers[ip] = &peer{reason: op}
	} else {
		delete(g.peers, ip)
	}
	if op != "unblock" {
		var list []string
		for k, p := range g.peers {
			if p.reason == "quarantine" {
				list = append(list, k)
			}
		}
		sort.Strings(list)
		if e := save(permanent, []byte(strings.Join(list, "\n"))); e != nil {
			if old == nil {
				delete(g.peers, ip)
			} else {
				g.peers[ip] = old
			}
			return e
		}
	}
	if !g.publish(ip, now) {
		g.kernel = false
		return errors.New("kernel sync")
	}
	return nil
}
func uptime() int {
	var i syscall.Sysinfo_t
	if syscall.Sysinfo(&i) != nil {
		panic("uptime")
	}
	return int(i.Uptime)
}
func (g *engine) snapshot(now, offset int) []byte {
	keys := []string{}
	for k, p := range g.peers {
		if p.reason != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	rows := []any{}
	for _, ip := range keys[min(len(keys), offset):min(len(keys), offset+32)] {
		p := g.peers[ip]
		rows = append(rows, map[string]any{"source": ip, "reason": p.reason, "remaining": max(0, p.until-now)})
	}
	b, _ := json.Marshal(map[string]any{"blocked": rows, "total": len(keys), "kernel": g.kernel, "failures": g.failures, "overloads": g.overloads, "dropped": g.dropped})
	return b
}
func main() {
	syscall.Umask(0077)
	if os.MkdirAll(dir+"/blocked", 0700) != nil {
		panic("guard directory")
	}
	for _, p := range []string{dir, dir + "/blocked"} {
		if os.Chmod(p, 0755) != nil {
			panic("permissions")
		}
	}
	for _, n := range []string{"event", "control"} {
		os.Remove(dir + "/" + n)
	}
	ev, e := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: dir + "/event", Net: "unixgram"})
	if e != nil {
		panic(e)
	}
	raw, e := ev.SyscallConn()
	if e != nil {
		panic(e)
	}
	if raw.Control(func(fd uintptr) {
		if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1) != nil {
			panic("credentials")
		}
	}) != nil {
		panic("socket")
	}
	if os.Chown(dir+"/event", 0, 2100) != nil || os.Chmod(dir+"/event", 0660) != nil {
		panic("event mode")
	}
	ctl, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: dir + "/control", Net: "unixpacket"})
	if e != nil {
		panic(e)
	}
	g := engine{peers: make(map[string]*peer), policy: load(), kernel: run("/usr/libexec/guard-firewall")}
	data, err := os.ReadFile(permanent)
	if err != nil && !os.IsNotExist(err) {
		panic(err)
	}
	for _, ip := range strings.Fields(string(data)) {
		if !valid(ip) || len(g.peers) >= maxPeers {
			panic("invalid quarantine")
		}
		g.peers[ip] = &peer{reason: "quarantine"}
		if !g.publish(ip, uptime()) {
			g.kernel = false
		}
	}
	// Retain timed bans during service restarts. Never restore a released quarantine.
	files, _ := os.ReadDir(dir + "/blocked")
	for _, f := range files {
		ip := f.Name()
		if !valid(ip) || g.peers[ip] != nil {
			continue
		}
		b, _ := os.ReadFile(dir + "/blocked/" + ip)
		end, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if end > uptime() && len(g.peers) < maxPeers {
			g.peers[ip] = &peer{reason: "temporary", until: end}
		}
		if !g.publish(ip, uptime()) {
			g.kernel = false
		}
	}
	type event struct{ kind, ip string }
	queue := make(chan event, 64)
	commands := make(chan *net.UnixConn)
	go func() {
		var b [100]byte
		var aux [128]byte
		for {
			n, m, flags, _, err := ev.ReadMsgUnix(b[:], aux[:])
			if err != nil {
				panic(err)
			}
			if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
				continue
			}
			control, err := syscall.ParseSocketControlMessage(aux[:m])
			if err != nil || len(control) != 1 {
				continue
			}
			u, err := syscall.ParseUnixCredentials(&control[0])
			if err != nil {
				continue
			}
			kind, ip, ok := strings.Cut(string(b[:n]), " ")
			if !ok || !(u.Uid == 0 || u.Uid == 2101 && kind == "failure" || u.Uid == 2100 && kind == "flood") {
				continue
			}
			queue <- event{kind, ip}
		}
	}()
	go func() {
		for {
			c, err := ctl.AcceptUnix()
			if err != nil {
				panic(err)
			}
			commands <- c
		}
	}()
	timer := time.NewTimer(time.Hour)
	for {
		now := uptime()
		expiry := now + 3600
		for ip, p := range g.peers {
			if p.until > 0 && p.until <= now {
				p.reason = ""
				p.until = 0
				if !g.publish(ip, now) {
					g.kernel = false
				}
			}
			if p.until > 0 && p.until < expiry {
				expiry = p.until
			}
		}
		timer.Reset(time.Duration(expiry-now) * time.Second)
		select {
		case <-timer.C:
		case v := <-queue:
			if g.event(v.kind, v.ip, uptime()) && !g.publish(v.ip, uptime()) {
				g.kernel = false
			}
		case c := <-commands:
			c.SetDeadline(time.Now().Add(time.Second))
			var cred *syscall.Ucred
			r, _ := c.SyscallConn()
			r.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
			var b [128]byte
			if cred != nil && cred.Uid == 0 {
				n, e := c.Read(b[:])
				if e == nil && n < len(b) {
					op, arg, _ := strings.Cut(string(b[:n]), " ")
					switch op {
					case "list":
						off, _ := strconv.Atoi(arg)
						c.Write(g.snapshot(uptime(), max(0, min(off, maxPeers))))
					case "reload":
						g.policy = load()
						fmt.Fprint(c, "{}")
					default:
						if g.admin(op, arg, uptime()) == nil {
							fmt.Fprint(c, "{}")
						}
					}
				}
			}
			c.Close()
		}
	}
}
