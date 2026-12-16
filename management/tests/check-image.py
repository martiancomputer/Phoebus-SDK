#!/usr/bin/env python3
"""Check the actual uncompressed trial initramfs, without printing secrets."""
from pathlib import Path
import lzma
import hashlib
import stat
import re
import subprocess
import sys
import tempfile

archive, root = Path(sys.argv[1]), Path(sys.argv[2])
raw = archive.read_bytes()
entries = {}
offset = 0
while offset + 110 <= len(raw):
    header = raw[offset:offset+110]
    assert header[:6] == b'070701'
    fields = [int(header[n:n+8], 16) for n in range(6, 110, 8)]
    mode, uid, gid, size, namesize = fields[1], fields[2], fields[3], fields[6], fields[11]
    begin = offset+110
    name = raw[begin:begin+namesize-1].decode()
    begin = (begin+namesize+3)&~3
    assert begin+size <= len(raw)
    if name == 'TRAILER!!!':
        break
    entries[name.removeprefix('./')] = mode, uid, gid, raw[begin:begin+size]
    offset = (begin+size+3)&~3
else:
    raise AssertionError('Archive trailer missing')

packed = 'system.sqfs' in entries
temporary = None
if packed:
    temporary = tempfile.TemporaryDirectory(prefix='check-ram-rootfs-')
    temp = Path(temporary.name)
    image = temp/'system.sqfs'
    image.write_bytes(entries['system.sqfs'][3])
    listing = subprocess.check_output(['unsquashfs','-lln',str(image)],text=True)
    # Inspect the actual archive modes, not the builder's effective access.
    for name in ('lib', 'system'):
        mode = entries[name][0]
        assert stat.S_ISDIR(mode) and stat.S_IMODE(mode) == 0o755, (
            'Cannot traverse initramfs directory as a non-root service', name)
    dirs = {'squashfs-root', 'squashfs-root/bin', 'squashfs-root/lib',
            'squashfs-root/usr', 'squashfs-root/usr/bin', 'squashfs-root/usr/lib'}
    for line in listing.splitlines():
        fields = line.split()
        if fields and fields[-1] in dirs and fields[0].startswith('d'):
            assert fields[0] == 'drwxr-xr-x', ('Non-root program traversal failed', fields[-1])
            dirs.remove(fields[-1])
        if re.match(r'^[dlpscb-][rwxStTs-]{9} ',line):
            assert line.split()[1] == '0/0', 'Non-root program image ownership'
    assert not dirs, ('Missing public program directories', dirs)
    subprocess.run(['unsquashfs','-no-progress','-d',str(temp/'programs'),str(image)],
                   check=True,stdout=subprocess.DEVNULL)
    # Firmware must be resident before the compressed filesystem mounts.
    assert stat.S_ISDIR(entries['lib'][0]) and stat.S_ISDIR(entries['lib/firmware'][0])
    for child in (root/'lib').iterdir():
        if child.name == 'firmware':
            for blob in child.rglob('*'):
                if blob.is_file() and not blob.is_symlink():
                    path = str(blob.relative_to(root))
                    if path + '.xz' in entries:
                        assert path not in entries and path.endswith('.bin')
                        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
                        assert decoder.decompress(entries[path + '.xz'][3]) == blob.read_bytes()
                        assert decoder.check == lzma.CHECK_CRC32 and decoder.eof and not decoder.unused_data
                    else:
                        assert entries[path][3] == blob.read_bytes()
        else:
            link=entries['lib/'+child.name]
            assert stat.S_ISLNK(link[0]) and link[3].rstrip(b'\0') == ('../system/lib/'+child.name).encode()
            assert (temp/'programs/lib'/child.name).exists() or (temp/'programs/lib'/child.name).is_symlink()
    for name in ('bin','sbin','usr'):
        assert stat.S_ISLNK(entries[name][0])
        assert entries[name][3].rstrip(b'\0') == ('system/'+name).encode()
    for path in (temp/'programs').rglob('*'):
        if path.is_symlink():
            body = str(path.readlink()).encode()
        elif path.is_file():
            body = path.read_bytes()
        else:
            continue
        entries[str(path.relative_to(temp/'programs'))] = path.lstat().st_mode,0,0,body
    assert entries['init'][3].startswith(b'#!/rescue/busybox sh\n')
    assert b'-o loop,ro,nodev' in entries['init'][3]
    assert b'static rescue shell' in entries['init'][3]
    assert entries['init-stage2'][3] == (root/'init').read_bytes()
    entries['init'] = entries['init-stage2']
    rescue=temp/'rescue'; rescue.write_bytes(entries['rescue/busybox'][3])
    assert 'INTERP' not in subprocess.check_output(['readelf','-l',str(rescue)],text=True)

regular = ['usr/libexec/management-runtime', 'usr/libexec/kdf-worker',
           'usr/share/router-mgmt/index.html', 'usr/share/router-mgmt/app.js',
           'usr/share/router-mgmt/style.css', 'etc/s6/sv/mgmtd/run',
           'etc/s6/sv/mgmtd/notification-fd', 'etc/s6/sv/rc-bootstrap/run',
           'etc/passwd', 'etc/group', 'init']
regular += ['usr/share/router-mgmt/'+name for name in ('monitor.js','admin.js','login.css')]
regular += ['usr/bin/wg','usr/sbin/tailscaled','sbin/tc','usr/sbin/ip-full',
            'usr/sbin/iw','usr/sbin/ipset','usr/sbin/pppd','usr/lib/pppd/pppoe.so',
            'usr/sbin/dhcpcd','usr/sbin/radvd','usr/sbin/bridge','usr/libexec/ssh-lease-guard',
            'etc/ssl/certs/ca-certificates.crt','etc/ntp-management.conf','etc/dnsmasq-policy.conf']
for name in ('usr/sbin/access-guard','usr/sbin/AdGuardHome','usr/libexec/guard-firewall',
             'etc/s6/sv/access-guard/run','etc/s6/sv/adguard/run','etc/s6/scripts/adguard-control-policy'):
    if (root/name).is_file():
        regular.append(name)
        assert entries[name][0] & 0o111, name
for name in regular:
    mode, uid, gid, body = entries[name]
    assert stat.S_ISREG(mode) and uid == gid == 0
    assert not mode & 0o6022, (name, 'unsafe permissions')
    assert body == (root/name).read_bytes(), (name, 'stale embedded artifact')
    if body.startswith(b'\x7fELF'):
        assert str(Path.home()).encode() not in body, 'Local build path leaked into ELF artifact'
for name, (mode, uid, gid, body) in entries.items():
    if name.startswith('lib/modules/') and stat.S_ISREG(mode):
        assert body == (root/name).read_bytes(), 'Stale kernel module'
assert entries['etc/cake.conf'][3] == (root/'etc/cake.conf').read_bytes()
assert b'CAKE_ENABLED=0' in entries['etc/cake.conf'][3]
assert b'explicit opt-in required' in entries['etc/s6/scripts/cake-up'][3]
for name in ('mgmtd', 'webd', 'authd', 'statsd', 'configd', 'mgmtctl', 'mgmt-bench'):
    mode, uid, gid, body = entries['usr/sbin/'+name]
    assert stat.S_ISLNK(mode) and uid == gid == 0
    assert body.rstrip(b'\0') == b'../libexec/management-runtime'
for name in regular[:2]:
    body = entries[name][3]
    assert body[:6] == b'\x7fELF\x01\x02' and int.from_bytes(body[18:20], 'big') == 8
    for marker in (b'MGMT_TEST_ROOT', b'MGMT_TEST_WORKER', b'synthetic-test-only-password', b'HOST UI FIXTURE'):
        assert marker not in body, 'Host-test code or credentials packaged'
    print(name, len(body), 'bytes', hashlib.sha256(body).hexdigest())
for endpoint in (b'/api/v1/settings/apply',b'/api/v1/settings/confirm',b'/api/v1/tailscale/login',b'/api/v1/terminal/open'):
    assert endpoint in entries['usr/libexec/management-runtime'][3]
assert b'/api/v1/wifi/ssid' in entries['usr/libexec/management-runtime'][3]
assert b'wifi_recovery_required' in entries['usr/libexec/management-runtime'][3]
assert b'2100:2100' in entries['etc/passwd'][3]
assert b'2101:2100' in entries['etc/passwd'][3]
assert b'2102:2100' in entries['etc/passwd'][3]
assert b'2103:2100' in entries['etc/passwd'][3]
assert b'2104:2104' in entries['etc/passwd'][3]
for service in ('tailscaled','ppp-wan','dhcp6-wan','radvd','ntpd','system-apply','ssh-lease0','ssh-lease1','ssh-lease2','ssh-lease3','hostapd-iot2','hostapd-iot5','hostapd-guest2','hostapd-guest5','udhcpd-iot','udhcpd-guest'):
    name='etc/s6/sv/'+service+'/run'
    assert entries[name][3] == (root/name).read_bytes()
    assert entries[name][0] & 0o111
assert entries['etc/ntp-management.conf'][3].startswith(b'1\n')
assert 'etc/s6/sv/ntpd/down' not in entries
assert 'etc/s6/sv/tailscaled/down' in entries
assert entries['etc/s6/sv/mgmtd/notification-fd'][3] == b'3\n'
for name in entries:
    assert not name.startswith('run/router-mgmt/'), 'Runtime credentials or keys packaged'
    assert not name.startswith('usr/share/router-mgmt/tests/'), 'Test content packaged'
# Verify the actual packed control plane, including the ABI links used by
# the dynamic loader. No live profile or private key belongs in the image.
for name in ('usr/libexec/charon', 'usr/sbin/swanctl', 'usr/lib/libstrongswan.so.0',
             'usr/lib/libcharon.so.0', 'usr/lib/libvici.so.0', 'usr/libexec/ipsec-start',
             'usr/libexec/ipsec-link', 'etc/s6/sv/ipsec/run', 'etc/s6/sv/ipsec/down',
             'etc/strongswan.conf', 'bin/busybox'):
    mode,uid,gid,body=entries[name]
    assert uid==gid==0 and stat.S_ISREG(mode) and body==(root/name).read_bytes(),name
    if name.endswith(('/run','/ipsec-start','/ipsec-link','/charon','/swanctl')):
        assert mode & 0o111 and not mode & 0o022,name
assert 'run/router-mgmt/mgmtd/ipsec.json' not in entries
assert not any(k.startswith(('run/ipsec/','etc/phoebus/ipsec/')) for k in entries)
assert b'ipsec/router' in entries['usr/share/router-mgmt/admin.js'][3]
assert b'ipsec0' in entries['usr/libexec/management-runtime'][3]
print('PASS packed IKEv2 binaries, libraries, s6 down marker, UI and private-state exclusion')
page = entries['usr/share/router-mgmt/index.html'][3]
script = entries['usr/share/router-mgmt/app.js'][3]
assert b'<title>Phoebus Management</title>' in page and b'data:image/svg+xml,' in page
assert b'loginView' in page and b'dashboardView' in page
assert b'adminPage' in page and b'/monitor.js' in page and b'/admin.js' in page
monitor=entries['usr/share/router-mgmt/monitor.js'][3]
admin=entries['usr/share/router-mgmt/admin.js'][3]
assert b'ipv4_address' in monitor and b'role:x.id' in monitor and b'wan' in monitor and b'lan' in monitor
for name in ('admin.js','monitor.js','style.css','index.html','app.js','login.css'):
    assert entries['usr/share/router-mgmt/'+name][3] == (Path(__file__).resolve().parents[1]/'ui'/name).read_bytes(), name
for name, marker in [('bin/busybox',b'/run/router-boot'),('bin/busybox',b'router-event lease'),
                     ('sbin/hostapd',b'router-event %s'),('usr/share/udhcpc/default.script',b'router-event wan-'),
                     ('usr/sbin/gpio-daemon',b'router-event wan-'),('usr/libexec/management-runtime',b'router-event login')]:
    assert marker in entries[name][3], (name,'missing journal producer')
assert b'Math.random' not in monitor and b'function rand(' not in monitor
assert b'demoSessionExpires' not in admin and b'SIMULATION:' not in admin
assert b'gateControls()' in admin and b'csrf_token' in script
assets=['usr/share/router-mgmt/'+name for name in ('index.html','app.js','style.css','monitor.js','admin.js','login.css')]
assert sum(len(entries[name][3]) for name in assets) <= 300*1024
assert hashlib.sha256(entries['usr/share/router-mgmt/style.css'][3]).hexdigest() == '9b1aa3458c9d401bf0ad2b36bb38050bb47f329ede198c015f18855f293c5715', 'Reviewed palette, CPU graph or terminal styling changed'
for band in ('2','5'):
    name='etc/router-mgmt/radio'+band+'.conf'
    assert entries[name][3] == (root/name).read_bytes()
    assert b'passphrase' not in entries[name][3] and b'wpa_psk' not in entries[name][3]
for name in ('etc/phoebus-telemetry.conf', 'etc/s6/source/ok-all/contents', 'usr/libexec/kmsg-relay'):
    assert entries[name][3] == (root/name).read_bytes(), (name, 'stale logging artifact')
assert b'logging' in entries['etc/s6/source/ok-all/contents'][3].split()
assert any(line.startswith(b'REMOTE_LOG_HOST=') and line.split(b'=',1)[1].strip()
           for line in entries['etc/phoebus-telemetry.conf'][3].splitlines()), 'External logging disabled'
with tempfile.TemporaryDirectory(prefix='image-tailscale-') as check_dir:
    executable=Path(check_dir)/'tailscaled'
    executable.write_bytes(entries['usr/sbin/tailscaled'][3])
    metadata=subprocess.check_output(['go','version','-m',str(executable)],text=True)
    tags=set()
    for line in metadata.splitlines():
        if '-tags=' in line:
            tags.update(line.split('-tags=',1)[1].split(','))
    for feature in ('useexitnode','advertiseexitnode','advertiseroutes','useroutes','osrouter','dns','health'):
        assert 'ts_omit_'+feature not in tags, ('Required Tailscale feature omitted',feature)
assert entries['etc/s6/sv/tailscaled/run'][3] == (root/'etc/s6/sv/tailscaled/run').read_bytes()
print('PASS: current MIPS binaries, private role accounts, s6 readiness, console and journal, IPv4 labels, bounded assets, no embedded test credentials or runtime keys, compressed RAM programs' if packed else 'PASS: management image content')
if temporary:
    temporary.cleanup()
