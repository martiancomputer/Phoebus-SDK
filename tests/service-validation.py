#!/usr/bin/env python3
"""Exercise the actual reload validator without activating any services."""
from pathlib import Path
import subprocess
import tempfile
sdk=Path(__file__).resolve().parents[1]
text=(sdk/'rootfs/usr/sbin/service-reload').read_text()
loop=text[text.index('set -o pipefail'):text.index('s6-rc-compile')]
with tempfile.TemporaryDirectory() as directory:
 root=Path(directory)
 for name in ('scripts','source','sv'):
  (root/name).mkdir()
  loop=loop.replace('/etc/s6/'+name,str(root/name))
 for service in ('rc-bootstrap','getty-console'):
  critical=root/'sv'/service/'run'
  critical.parent.mkdir()
  critical.write_text('#!/bin/sh\nexit 0\n')
  critical.chmod(0o755)
 script=root/'validate';script.write_text('set -eu\n'+loop.replace('/usr/libexec/boot-mark','/bin/true'))
 run=root/'source/run';run.write_text('#!/bin/sh\ntouch '+str(root/'executed')+'\n')
 library=root/'scripts/library';library.write_text('value=1\n')
 def validate(ok):
  r=subprocess.run(['sh',str(script)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  assert (r.returncode==0)==ok,(r.returncode,r.stderr)
 validate(True);assert not (root/'executed').exists()
 run.write_text('#!/bin/sh\nif then\n');validate(False)
 run.write_text('#!/bin/sh\nexit 0');validate(True)
 library.write_text('if then\n');validate(False)
 library.write_text('');validate(True)
 # Failure in a full batch and in the trailing partial batch both propagate.
 for i in range(9):(root/'scripts'/str(i)).write_text('value=1\n')
 (root/'scripts/4').write_text('if then\n');validate(False)
 (root/'scripts/4').write_text('value=1\n');validate(True)
 (root/'scripts/8').write_text('if then\n');validate(False)
 (root/'scripts/8').write_text('value=1\n')
 critical.chmod(0o644);validate(False)
 critical.chmod(0o755);validate(True)
 critical.write_text('');validate(False)
 critical.write_text('#!/bin/sh\nexit 0\n');validate(True)
 (root/'scripts').rename(root/'hidden');validate(False)
 (root/'hidden').rename(root/'scripts')
 script.write_text(script.read_text().replace('set -eu','set -eu\nfind() { return 9; }'))
 validate(False)
 print('PASS missing service, empty run, mode, missing directory, failed enumeration')
 print('PASS service syntax checks, library checks, missing newline and no script execution')
