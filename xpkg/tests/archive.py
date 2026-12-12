#!/usr/bin/env python3
"""Host-only malformed package regression. All fixtures live in a temporary directory."""
import io
import os
import stat
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

binary = sys.argv[1]
count = 0
with tempfile.TemporaryDirectory(prefix='rpk-archive-') as temporary:
    root = Path(temporary)
    def check(entries=(), valid=True, tail=b'', window=None, truncate=False, extra_frame=False):
        global count
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            defaults = [('.PKGINFO', b'pkgname = fixture\n'), ('.MTREE', b'#mtree\n')]
            for item in defaults + list(entries):
                name, body, *options = item
                info = tarfile.TarInfo(name)
                info.size = len(body)
                info.mode = 0o644
                for key, value in (options[0] if options else {}).items():
                    setattr(info, key, value)
                archive.addfile(info, io.BytesIO(body))
        command = ['zstd', '-q', '-c', '--check', '--zstd=wlog='+str(window or 20)]
        packed = subprocess.check_output(command, input=data.getvalue()+tail)
        if truncate: packed = packed[:-1]
        if extra_frame: packed += subprocess.check_output(command, input=b'extra')
        path = root/'fixture.pkg.tar.zst'
        path.write_bytes(packed)
        result = subprocess.run([binary, '--check-archive', str(path)], capture_output=True)
        assert (result.returncode == 0) == valid, result.stderr.decode()+result.stdout.decode()
        count += 1
        return path
    check([('usr/local/bin/tool', b'data')])
    for name in ['../escape', '/absolute', 'usr/local/../escape', 'usr//local/tool',
                 'usr/local/./tool', 'usr/local/back\\slash', 'usr/local/control\nline', 'etc/shadow']:
        check([(name, b'bad')], valid=False)
    check([('usr/local/file', b'one'), ('usr/local/file', b'two')], valid=False)
    check([('usr/local/file', b'data', {'mode': 0o4755})], valid=False)
    check([('usr/local/file', b'data', {'uid': 1000})], valid=False)
    check([('usr/local/dev', b'', {'type': tarfile.CHRTYPE})], valid=False)
    check([('usr/local/link', b'', {'type': tarfile.LNKTYPE, 'linkname': 'usr/local/file'})], valid=False)
    check([('usr/local/link', b'', {'type': tarfile.SYMTYPE, 'linkname': '../../etc'})], valid=False)
    check([('usr/local/link', b'', {'type': tarfile.SYMTYPE, 'linkname': 'tool'})])
    check([('usr/local/large-window', b'x'*(2*1024*1024))], window=22, valid=False)
    check([('usr/local/parent', b'', {'type': tarfile.SYMTYPE, 'linkname': 'tool'}),
           ('usr/local/parent/child', b'bad')], valid=False)
    check([('usr/local/parent/child', b'bad'),
           ('usr/local/parent', b'', {'type': tarfile.SYMTYPE, 'linkname': 'tool'})], valid=False)
    check([('usr/local/bin/link', b'', {'type': tarfile.SYMTYPE, 'linkname': '../libexec/tool'})])
    check(truncate=True, valid=False)
    check(extra_frame=True, valid=False)
    check(tail=b'JUNK', valid=False)
    check([('usr/local/large', b'x'*(25*1024*1024))], valid=False)
    check([('usr/local/f'+str(i), b'') for i in range(2047)], valid=False)
    # Invoke the production extractor directly; archive checking alone cannot
    # detect mode changes caused by the extracting process's umask.
    source=Path(__file__).resolve().parents[1]
    harness=root/'extract.c';extract=root/'extract'
    harness.write_text('''#include "rpk.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
int main(int argc,char **argv){
 if(argc!=4)return 2;
 umask((mode_t)strtoul(argv[3],NULL,8));
 struct rpk_archive_summary summary;char error[256]="";
 int rc=rpk_extract_archive(argv[1],argv[2],&summary,error,sizeof error);
 if(rc)fprintf(stderr,"%s\\n",error);
 return rc?1:0;
}
''')
    subprocess.run(['cc','-std=c11','-D_DEFAULT_SOURCE','-Wall','-Wextra','-Werror','-I'+str(source),str(harness),str(source/'archive.c'),str(source/'progress.c'),'-larchive','-lzstd','-o',str(extract)],check=True)
    entries=[
        ('usr/local/bin/tool',b'#!/bin/sh\nprintf "executed\\n"\n',{'mode':0o755}),
        ('usr/local/share/public.txt',b'public data',{'mode':0o644}),
        ('usr/local/share/group.txt',b'group data',{'mode':0o640}),
        ('usr/local/private',b'',{'type':tarfile.DIRTYPE,'mode':0o700}),
        ('usr/local/private/first',b'private data',{'mode':0o600}),
        # Traversing an existing explicit parent must preserve its 0700 mode.
        ('usr/local/private/second',b'second private file',{'mode':0o600}),
        # A later explicit entry must override an earlier implicit parent mode.
        ('usr/local/late/child',b'late data',{'mode':0o644}),
        ('usr/local/late',b'',{'type':tarfile.DIRTYPE,'mode':0o710}),
    ]
    path=check(entries)
    expected={'.PKGINFO':0o644,'.MTREE':0o644,'usr':0o755,'usr/local':0o755,
              'usr/local/bin':0o755,'usr/local/bin/tool':0o755,
              'usr/local/share':0o755,'usr/local/share/public.txt':0o644,
              'usr/local/share/group.txt':0o640,'usr/local/private':0o700,
              'usr/local/private/first':0o600,'usr/local/private/second':0o600,
              'usr/local/late':0o710,'usr/local/late/child':0o644}
    for mask in ('022','077'):
        destination=root/('incoming-'+mask);destination.mkdir(mode=0o700)
        result=subprocess.run([str(extract),str(path),str(destination),mask],capture_output=True,text=True)
        assert result.returncode==0,result.stderr
        assert stat.S_IMODE(destination.stat().st_mode)==0o700,'incoming root exposed before publication'
        actual={str(p.relative_to(destination)):stat.S_IMODE(p.lstat().st_mode) for p in destination.rglob('*')}
        assert actual==expected,(mask,actual)
        assert (destination/'usr/local/share/public.txt').read_bytes()==b'public data'
        # No elevation: the calling host user executes the extracted program.
        assert subprocess.check_output([str(destination/'usr/local/bin/tool')])==b'executed\n'
    # The extractor's unsafe-entry gate must stay effective under either umask.
    for entries in [[('usr/local/setuid',b'bad',{'mode':0o4755})],
                    [('../escape',b'bad')],
                    [('usr/local/link',b'',{'type':tarfile.SYMTYPE,'linkname':'../../etc'})]]:
        path=check(entries,valid=False)
        for mask in ('022','077'):
            destination=root/('reject-'+str(count)+'-'+mask);destination.mkdir(mode=0o700)
            result=subprocess.run([str(extract),str(path),str(destination),mask],capture_output=True)
            assert result.returncode!=0,(mask,entries)
print(f'PASS {count} bounded archive cases; production extraction preserves exact file/directory modes under umask 022/077, private incoming root, unprivileged execution and unsafe-entry rejection')
