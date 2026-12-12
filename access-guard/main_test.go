package main

import (
	"strconv"
	"testing"
)

func TestGuard(t *testing.T) {
	g := engine{peers: map[string]*peer{}, policy: Policy{3, 60, 30, 15, true, "192.0.2.2"}}
	ip := "192.0.2.1"
	for _, typeName := range []string{"timeout", "close", "exit", "short", "invalid"} {
		if g.event(typeName, ip, 1) {
			t.Fatal(typeName)
		}
	}
	if len(g.peers) != 0 {
		t.Fatal("non-auth events counted")
	}
	if g.event("failure", ip, 1) || g.event("failure", ip, 2) || g.event("failure", ip, 70) || g.event("failure", ip, 72) || !g.event("failure", ip, 73) {
		t.Fatal("window")
	}
	if g.peers[ip].until != 103 {
		t.Fatal("expiry")
	}
	g.peers[ip].reason = ""
	for i := 0; i < 3; i++ {
		g.event("failure", ip, 104+i)
	}
	if g.peers[ip].until != 166 {
		t.Fatal("escalation")
	}
	for i := 0; i < 8; i++ {
		if g.event("failure", "192.0.2.2", 110) {
			t.Fatal("exception")
		}
	}
	if !g.event("flood", "192.0.2.2", 112) {
		t.Fatal("flood exception bypass")
	}
	g.peers[ip] = &peer{reason: "quarantine"}
	if g.admin("unblock", ip, 190) == nil || g.event("flood", ip, 191) || g.peers[ip].until != 0 {
		t.Fatal("quarantine")
	}
	for i := 1; i < 2048; i++ {
		g.event("failure", "2001:db8::"+strconv.FormatInt(int64(i), 16), i)
	}
	if len(g.peers) != maxPeers || g.peers[ip].reason != "quarantine" {
		t.Fatal("table bound")
	}
}
