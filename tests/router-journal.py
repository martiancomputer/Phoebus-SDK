"""Exercise the syslog writer with synthetic records in a private tmpfs."""
from pathlib import Path
import os
import subprocess
import tempfile

header = Path(__file__).resolve().parents[1]/'rootfs/router-journal.h'
with tempfile.TemporaryDirectory(dir='/dev/shm') as data, tempfile.TemporaryDirectory() as work:
    root = Path(data)
    program = Path(work)/'writer.c'
    text = header.read_text().replace('"/run/', '"'+data+'/').replace('st.st_uid ||','st.st_uid != geteuid() ||')
    program.write_text('#define _GNU_SOURCE\n'+text+r'''
int main(void) {
    char line[200];
    router_journal("Jan 01 00:00:00 kernel boot");
    router_journal("Jan 01 00:00:01 cookie=example-sensitive-value");
    router_journal("Jan 01 00:00:02 router-event login");
    for (int i = 0; i < 25000; ++i) {
        snprintf(line,sizeof(line),"Jan 01 00:00:03 kernel record %d",i);
        router_journal(line);
    }
    router_journal("Jan 01 00:00:04 router-event wan-up test");
}
''')
    binary = Path(work)/'writer'
    subprocess.run(['cc','-Wall','-Wextra','-Werror',str(program),'-o',str(binary)],check=True)
    subprocess.run([str(binary)], check=True)
    boot = (root/'router-boot').read_text()
    assert 'kernel boot' in boot and 'withheld' in boot and 'example-sensitive-value' not in boot
    assert 'record 24999' in (root/'router-log').read_text()
    assert (root/'router-log.1').stat().st_size >= 256*1024
    events = (root/'router-events').read_text()
    assert 'login' in events and 'wan-up' in events and 'kernel record' not in events
    for p in root.iterdir():
        assert not (p.stat().st_mode & 0o077) and p.stat().st_size<270000
    print('PASS boot retention, rotation, sensitive record filtering, event isolation and permissions')
