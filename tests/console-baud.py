#!/usr/bin/env python3
"""Exercise the supervised console handoff without opening a real serial port."""
from pathlib import Path
import os
import subprocess
import tempfile

sdk = Path(__file__).resolve().parents[1]
source = (sdk / 'rootfs/etc/s6/sv/getty-console/run').read_text()
cases = [('', '115200'), ('console=ttyS0', '115200'),
         ('console=ttyS1,921600', '115200'), ('console=ttyS0,12345', '115200'),
         ('console=ttyS0,921600oops', '115200'),
         ('console=ttyS0,921600 console=ttyS0,230400', '230400'),
         ('console=ttyS0,921600 console=ttyS0,bad', '115200')]
for rate in ('9600', '19200', '38400', '57600', '115200', '230400', '460800', '921600'):
    for suffix in ('', 'n8'):
        cases.append((f'quiet console=ttyS0,{rate}{suffix} init=/init', rate))
for cmdline, expected in cases:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'cmdline').write_text(cmdline + '\n')
        (root / 'tty').touch()
        for name in ('stty', 'cttyhack'):
            stub = root / name
            stub.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$EVENTS"\n')
            stub.chmod(0o755)
        script = root / 'run'
        script.write_text(source.replace('/proc/cmdline', str(root / 'cmdline'))
                          .replace('/dev/ttyS0', str(root / 'tty'))
                          .replace('/sys/', str(root / 'sys') + '/')
                          .replace('/proc/irq/', str(root / 'irq') + '/'))
        events = root / 'events'
        subprocess.run(['sh', str(script)], check=True,
                       env={**os.environ, 'EVENTS': str(events),
                            'PATH': str(root) + os.pathsep + os.environ['PATH']})
        assert events.read_text().splitlines() == [
            f'stty {expected}', 'cttyhack /bin/sh -l'], (cmdline, events.read_text())
print('PASS console: all supported baud rates, 8N1 suffix, fallback and supervised exec')

# Exercise high-rate runtime policy through mock sysfs/procfs files.
for baud, cpu, online, irq, broken, trigger, affinity in [
    (115200, None, True, '42', False, '8', '0-3'),
    (230400, None, True, '42', False, '8', '0-3'),
    (460800, None, True, '42', False, '1', '2'),
    (921600, None, True, '42', False, '1', '2'),
    (921600, '3', True, '42', False, '1', '3'),
    (921600, '-', True, '42', False, '1', '0-3'),
    (921600, None, False, '42', False, '1', '0-3'),
    (921600, 'bad', True, '42', False, '1', '0-3'),
    (921600, None, True, 'bad', False, '1', '0-3'),
    (921600, None, True, '42', True, None, None),
]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'cmdline').write_text(f'console=ttyS0,{baud}\n')
        (root / 'tty').touch()
        serial = root / 'sys/class/tty/ttyS0'
        serial.mkdir(parents=True)
        target = root / 'irq' / irq / 'smp_affinity_list'
        target.parent.mkdir(parents=True)
        rx = serial / 'rx_trig_bytes'
        if broken:
            rx.mkdir()
            target.mkdir()
        else:
            rx.write_text('8\n')
            target.write_text('0-3\n')
        (serial / 'irq').write_text(irq + '\n')
        cpu_path = root / f'sys/devices/system/cpu/cpu{cpu or 2}'
        cpu_path.mkdir(parents=True)
        (cpu_path / 'online').write_text('1\n' if online else '0\n')
        for name in ('stty', 'cttyhack'):
            stub = root / name
            stub.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$EVENTS"\n')
            stub.chmod(0o755)
        script = root / 'run'
        script.write_text(source.replace('/proc/cmdline', str(root / 'cmdline'))
                          .replace('/dev/ttyS0', str(root / 'tty'))
                          .replace('/sys/', str(root / 'sys') + '/')
                          .replace('/proc/irq/', str(root / 'irq') + '/'))
        events = root / 'events'
        env = {**os.environ, 'EVENTS': str(events),
               'PATH': str(root) + os.pathsep + os.environ['PATH']}
        env.pop('SERIAL_RX_CPU', None)
        if cpu is not None:
            env['SERIAL_RX_CPU'] = cpu
        subprocess.run(['sh', str(script)], env=env, check=True)
        assert events.read_text().splitlines()[-1] == 'cttyhack /bin/sh -l'
        if trigger is not None:
            assert rx.read_text().strip() == trigger
        if affinity is not None:
            assert target.read_text().strip() == affinity
print('PASS console RX policy: high rates, low rates unchanged, CPU override/disable/unavailable and failed writes')
