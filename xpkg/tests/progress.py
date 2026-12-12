#!/usr/bin/env python3
"""Exercise actual stderr rendering on terminals and redirected logs."""
from pathlib import Path
import fcntl,os,pty,struct,subprocess,tempfile,termios
HERE=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp);source=root/'test.c';exe=root/'test'
 source.write_text('''#include "progress.h"
int main(int argc,char **argv){struct rpk_progress p;(void)argv;
 rpk_progress_start(&p,"kernel.img",argc==1?32u*1024u*1024u:0);
 rpk_progress_update(&p,16u*1024u*1024u,0);
 rpk_progress_update(&p,17u*1024u*1024u,0);
 rpk_progress_update(&p,32u*1024u*1024u,1);return 0;}
''')
 subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I'+str(HERE),str(source),str(HERE/'progress.c'),'-o',str(exe)],check=True)
 redirected=subprocess.run([exe],capture_output=True,check=True)
 assert not redirected.stdout and b'\r' not in redirected.stderr and b'\x1b' not in redirected.stderr
 assert redirected.stderr.count(b'\n')==1 and b'100%' in redirected.stderr and b'MiB' in redirected.stderr
 def terminal(args,columns):
  master,slave=pty.openpty();fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,columns,0,0))
  p=subprocess.Popen([exe,*args],stdout=subprocess.PIPE,stderr=slave);os.close(slave);data=b''
  while True:
   try:
    part=os.read(master,65536)
    if not part:break
    data+=part
   except OSError:break
  os.close(master);stdout,_=p.communicate();assert p.returncode==0 and not stdout
  return data
 full=terminal([],120)
 assert b'[################' in full and b'50%' in full and b'100%' in full and b'53%' not in full
 assert b'/s' in full and b'00:00' in full and full.endswith(b'\r\n')
 unknown=terminal(['unknown'],120)
 assert b'%' not in unknown and b'[' not in unknown.replace(b'\x1b[K',b'') and b'done' in unknown
 narrow=terminal([],42)
 assert b'100%' in narrow and b'[###' not in narrow
print('PASS progress: TTY bars/rate/elapsed/units, throttling, unknown totals, narrow terminal, clean redirected stderr and stdout')
