#!/usr/bin/env python3
"""Host-only malformed package regression. All fixtures live in a temporary directory."""
import io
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
print(f'PASS {count} bounded archive acceptance/rejection cases')
