#!/usr/bin/env python3
"""Exercise confirmed snapshots against a disposable filesystem root."""
import ctypes
import fcntl
import hashlib
from pathlib import Path
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    library = work / 'store.so'
    wrapper = work / 'faults.c'
    wrapper.write_text('#include <errno.h>\nint __real_fsync(int);\nstatic int fail_at, calls;\nvoid config_store_test_fail_sync(int nth) { fail_at=nth; calls=0; }\nint __wrap_fsync(int fd) {\n if (++calls == fail_at) { errno=EIO; return -1; }\n return __real_fsync(fd);\n}\n')
    subprocess.run(['cc', '-std=c11', '-DCONFIG_STORE_TEST', '-Wall', '-Wextra',
                    '-Werror', '-shared', '-fPIC', str(SOURCE / 'config-store.c'),
                    str(wrapper), '-Wl,--wrap=fsync', '-lcrypto', '-o', str(library)], check=True)
    store = ctypes.CDLL(str(library))
    for name in ('config_store_save', 'config_store_restore'):
        getattr(store, name).argtypes = [ctypes.c_char_p]
        getattr(store, name).restype = ctypes.c_int
    store.config_store_matches.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
    store.config_store_matches.restype = ctypes.c_int
    store.config_store_test_fail_sync.argtypes = [ctypes.c_int]
    root = work / 'root'
    root.mkdir()
    argument = bytes(root)
    def write(relative, value):
        path = root / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value)
        path.chmod(0o600)
        return path
    ssid = write('etc/hostapd.conf', b'ssid=confirmed\n')
    vpn = write('run/router-mgmt/mgmtd/vpn/wg-ui0.conf', b'fixture-private-key\n')
    additions = {
        'run/router-mgmt/mgmtd/ipsec.json': b'{"enabled":false}',
        'etc/udhcpd.conf': b'static_lease 02:00:00:00:00:01 192.0.2.72\n',
        'run/router-mgmt/mgmtd/policy.json': b'{"devices":[{"ip":"192.0.2.72","reserved":true}]}',
        'etc/phoebus/web-access.conf': b'1800 2 0 12 9 3',
        'etc/ssh-policy.conf': b'30 15 15 5 0 0 0',
        'etc/ssh-keys/admin/authorized_keys': b'fixture-account',
        'etc/adguard/AdGuardHome.yaml': b'x' * 70000,
        'etc/adguard/enabled': b'1',
        'run/router-mgmt/mgmtd/network-sqm-offload': b'1',
    }
    for name, data in additions.items():
        write(name, data)
    transient = write('run/router-mgmt/mgmtd/settings/journal', b'pending transaction')
    lease = write('var/lib/misc/udhcpd.leases', b'ephemeral lease')
    write('run/router-mgmt/mgmtd/settings-commit-id',b'tx-confirmed')
    assert store.config_store_save(argument) == 0
    assert store.config_store_matches(argument,b'run/router-mgmt/mgmtd/settings-commit-id',b'tx-confirmed') == 1
    snapshot = root / 'data/config/confirmed.bin'
    original = snapshot.read_bytes()
    inode=snapshot.stat().st_ino
    assert store.config_store_save(argument)==0
    assert snapshot.stat().st_ino==inode
    assert b'pending transaction' not in original
    assert b'ephemeral lease' not in original
    assert b'fixture-private-key' in original
    assert snapshot.stat().st_mode & 0o777 == 0o600
    # A power loss before confirmation must recover the previously saved values.
    ssid.write_bytes(b'ssid=unconfirmed\n')
    vpn.unlink()
    transient.unlink()
    lease.unlink()
    assert store.config_store_restore(argument) == 0
    assert ssid.read_bytes() == b'ssid=confirmed\n'
    assert vpn.read_bytes() == b'fixture-private-key\n'
    assert not transient.exists() and not lease.exists()
    # Persistent /etc must retain CLI edits, but an unconfirmed transaction
    # still restores its durable pre-apply generation after a cold boot.
    store.config_store_begin.argtypes=[ctypes.c_char_p]
    store.config_store_end.argtypes=[ctypes.c_char_p]
    marker_v2=write('run/persistent-config-v2', b'')
    ssid.write_bytes(b'ssid=cli-edited\n')
    assert store.config_store_restore(argument)==0
    assert ssid.read_bytes()==b'ssid=cli-edited\n'
    assert store.config_store_begin(argument)==0
    for name in additions:
        write(name,b'unconfirmed')
    ssid.write_bytes(b'ssid=unconfirmed-new\n')
    assert store.config_store_restore(argument)==0
    assert ssid.read_bytes()==b'ssid=cli-edited\n'
    assert not (root/'data/config/pending').exists()
    for name, data in additions.items():
        assert (root/name).read_bytes()==data, name
    marker_v2.unlink()
    # Restore the original fixture used by the fault-injection checks below.
    ssid.write_bytes(b'ssid=confirmed\n')
    assert store.config_store_save(argument)==0
    original=snapshot.read_bytes()
    # A failed data sync preserves the old generation. A failed directory sync
    # is reported distinctly, so the caller can recover the committed identity.
    marker = root / 'run/router-mgmt/mgmtd/settings-commit-id'
    marker.write_bytes(b'tx-next')
    store.config_store_test_fail_sync(1)
    assert store.config_store_save(argument) == -1
    assert snapshot.read_bytes() == original
    store.config_store_test_fail_sync(2)
    assert store.config_store_save(argument) == -2
    store.config_store_test_fail_sync(0)
    assert store.config_store_matches(argument,b'run/router-mgmt/mgmtd/settings-commit-id',b'tx-next') == 1
    # Confirmed removals must not resurrect keys on reboot.
    vpn.unlink()
    assert store.config_store_save(argument) == 0
    write('run/router-mgmt/mgmtd/vpn/wg-ui0.conf', b'unconfirmed replacement')
    assert store.config_store_restore(argument) == 0 and not vpn.exists()
    # Reject the complete corrupted snapshot before changing any working file.
    valid = snapshot.read_bytes()
    for position in (0, 4, 12, len(valid) // 2, len(valid) - 1):
        damaged = bytearray(valid)
        damaged[position] ^= 0x40
        snapshot.write_bytes(damaged)
        ssid.write_bytes(b'sentinel')
        assert store.config_store_restore(argument) == -1
        assert ssid.read_bytes() == b'sentinel'
    snapshot.write_bytes(valid)
    # A rejected save leaves the last confirmed generation byte-for-byte intact.
    ssid.write_bytes(b'x' * 65537)
    assert store.config_store_save(argument) == -1
    assert snapshot.read_bytes() == valid
    ssid.write_bytes(b'ssid=confirmed\n')
    outside = write('outside', b'untouched')
    ssid.unlink()
    ssid.symlink_to(outside)
    assert store.config_store_save(argument) == -1
    assert store.config_store_restore(argument) == -1
    assert outside.read_bytes() == b'untouched'
    ssid.unlink()
    ssid.write_bytes(b'ssid=confirmed\n')
    # An overlapping confirmation must never destroy the active writer's staging file.
    with (root / 'data/config/lock').open('r+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pending = write('data/config/pending.bin', b'active writer')
        assert store.config_store_save(argument) == -1
        assert pending.read_bytes() == b'active writer'
    assert hashlib.sha256(snapshot.read_bytes()).digest() == hashlib.sha256(valid).digest()
print('PASS confirmed restoration, unconfirmed rollback, VPN key removal, bounded snapshots, corruption, symlinks, writer exclusion and transient-file exclusion')
