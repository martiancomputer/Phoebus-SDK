#!/usr/bin/env python3
"""Fail closed before packaging an incomplete router userspace; never execute it."""
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

PROGRAMS = ('busybox', 's6-svscan', 's6-rc', 's6-rc-compile', 'hostapd',
            'dropbear', 'dnsmasq', 'iptables', 'ip6tables', 'iwpriv', 'mgmtd', 'webd',
            'authd', 'statsd', 'configd', 'mgmtctl', 'mgmt-bench',
            'gpio-daemon', 'kmsg-relay', 'wan-exec', 'wg', 'ip-full', 'tc',
            'tailscaled', 'tailscale', 'xpkg')
BINDIRS = ('bin', 'sbin', 'usr/bin', 'usr/sbin', 'usr/libexec', 'libexec')


def in_root(root, name):
    """Resolve image symlinks in the image namespace, never the host namespace."""
    todo = list(PurePosixPath('/' + str(name).lstrip('/')).parts[1:])
    parts = []
    links = 0
    while todo:
        item = todo.pop(0)
        if item in ('', '.'):
            continue
        if item == '..':
            if not parts:
                raise ValueError('path escapes image root')
            parts.pop()
            continue
        candidate = root.joinpath(*parts, item)
        if candidate.is_symlink():
            links += 1
            if links > 40:
                raise ValueError('symlink loop')
            target = PurePosixPath(os.readlink(candidate))
            if target.is_absolute():
                parts = []
                todo = list(target.parts[1:]) + todo
            else:
                todo = list(target.parts) + todo
        else:
            parts.append(item)
    return root.joinpath(*parts)


def validate(root):
    errors = []

    def executable(name):
        candidates = [name] if '/' in name else [f'{d}/{name}' for d in BINDIRS]
        for rel in candidates:
            try:
                path = in_root(root, rel)
                if path.is_file() and path.stat().st_mode & stat.S_IXUSR:
                    # Reject accidentally installed host executables as well.
                    with path.open('rb') as stream:
                        head = stream.read(20)
                    if head[:4] == b'\x7fELF' and (head[4:6] != b'\x01\x02' or head[18:20] != b'\x00\x08'):
                        errors.append(f'{rel}: expected ELF32 big-endian MIPS')
                    return True
            except (OSError, ValueError):
                pass
        errors.append(f'missing executable or broken image symlink: {name}')
        return False

    for program in PROGRAMS:
        executable(program)
    for name in ('init', 'lib/firmware/regulatory.db', 'lib/firmware/regulatory.db.p7s'):
        try:
            if not in_root(root, name).is_file():
                errors.append(f'missing required file: {name}')
        except (OSError, ValueError):
            errors.append(f'invalid required image path: {name}')
    policy = root/'etc/busybox.conf'
    if (policy.is_symlink() or not policy.is_file() or
            policy.stat().st_mode & 0o022 or
            policy.read_bytes() != Path(__file__).with_name('etc').joinpath('busybox.conf').read_bytes()):
        errors.append('missing, writable or mismatched BusyBox policy')
    bb = root/'bin/busybox'
    if (bb.is_symlink() or not bb.is_file() or bb.stat().st_mode & 0o022 or
            b'cannot resolve BusyBox executable' not in bb.read_bytes()):
        errors.append('BusyBox needs installer and privilege policy patch')
    source = root/'etc/s6/source'
    services = {p.name: p for p in source.iterdir() if p.is_dir()} if source.is_dir() else {}
    if not services:
        errors.append('missing s6-rc source tree')
    if 'ok-all' not in services:
        errors.append('missing s6-rc boot bundle: ok-all')
    for name, directory in services.items():
        try:
            kind = (directory/'type').read_text().strip()
        except OSError:
            errors.append(f's6-rc service {name}: missing type')
            continue
        if kind not in ('longrun', 'oneshot', 'bundle'):
            errors.append(f's6-rc service {name}: invalid type')
        if kind == 'longrun' and not (directory/'run').is_file():
            errors.append(f's6-rc service {name}: missing run script')
        for field in ('dependencies', 'contents'):
            path = directory/field
            if path.is_file():
                for dep in path.read_text().split():
                    if dep not in services and dep not in ('s6rc-fdholder', 's6rc-oneshot-runner'):
                        errors.append(f's6-rc service {name}: unknown {field} entry {dep}')
        depdir = directory/'dependencies.d'
        if depdir.is_dir():
            for dep in depdir.iterdir():
                if dep.name not in services:
                    errors.append(f's6-rc service {name}: unknown dependency {dep.name}')
    # Also inspect directly supervised services, including management.
    scripts = list(source.glob('*/run')) + list((root/'etc/s6/sv').glob('*/run'))
    for script in scripts:
        for match in re.finditer(r'^\s*exec\s+([^\s"\'\$]+)', script.read_text(), re.M):
            program = match.group(1)
            if program.startswith('/') or re.fullmatch(r'[A-Za-z0-9_.+-]+', program):
                executable(program)
    return sorted(set(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    errors = validate(root)
    if errors:
        print('Refusing incomplete router rootfs:', file=sys.stderr)
        for error in errors:
            print('  ' + error, file=sys.stderr)
        return 1
    print('PASS complete router userspace, s6-rc metadata, firmware and executable links')
    return 0


if __name__ == '__main__':
    sys.exit(main())
