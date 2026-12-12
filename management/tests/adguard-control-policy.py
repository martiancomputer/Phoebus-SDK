#!/usr/bin/env python3
"""Exercise owner-policy startup failure paths without touching host rules."""
from pathlib import Path
import os
import subprocess
import tempfile

sdk = Path(__file__).resolve().parents[2]
script = sdk / 'rootfs/etc/s6/scripts/adguard-control-policy'
with tempfile.TemporaryDirectory(prefix='adguard-policy-') as temp:
    root = Path(temp)
    (root / 'iptables').write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$TEST_LOG"
[ "$TEST_FAIL" != 1 ] || exit 1
case " $* " in *" -I "*) touch "$TEST_INSERTED";;
 *" -C "*) [ -f "$TEST_INSERTED" ];; *) exit 1;; esac
''')
    (root / 'iptables').chmod(0o700)
    env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'],
               PHOEBUS_FIREWALL_COMMON=str(sdk / 'rootfs/etc/s6/scripts/firewall-lock'),
               PHOEBUS_FIREWALL_LOCKED='1', TEST_LOG=str(root / 'log'),
               TEST_INSERTED=str(root / 'inserted'), TEST_FAIL='0')
    subprocess.run(['/bin/sh', str(script)], env=env, check=True)
    rules = (root / 'log').read_text().splitlines()
    assert len(rules) == 3 and ' -I OUTPUT 1 ' in rules[1]
    assert all('-t mangle' in rule and '--dport 3001' in rule and
               '-m owner ! --uid-owner 0 -j DROP' in rule for rule in rules)
    # Idempotent recheck does not create repeated rules.
    (root / 'log').write_text('')
    subprocess.run(['/bin/sh', str(script)], env=env, check=True)
    assert len((root / 'log').read_text().splitlines()) == 2
    # Missing kernel/userspace owner capability must abort startup.
    env['TEST_FAIL'] = '1'
    assert subprocess.run(['/bin/sh', str(script)], env=env).returncode != 0
print('AdGuard owner-policy insertion, idempotence and fail-closed tests passed')
