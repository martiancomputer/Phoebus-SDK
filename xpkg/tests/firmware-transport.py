#!/usr/bin/env python3
"""The firmware transport streams bounded bytes and reaps failed fetches."""
import ctypes as C
import hashlib
import http.server
import os
from pathlib import Path
import subprocess
import tempfile
import threading

HERE=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as directory:
    root=Path(directory)
    payload=bytes(range(256))*4096
    (root/'image').write_bytes(payload)
    wget=root/'wget'
    wget.write_text('#!/usr/bin/python3\nimport shutil,sys,urllib.request\nwith urllib.request.urlopen(sys.argv[-1],timeout=5) as response:shutil.copyfileobj(response,sys.stdout.buffer)\n')
    wget.chmod(0o700)
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(root),**kwargs)
        def log_message(self,*args):pass
    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self,*args):pass
    server=Server(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    library=root/'transport.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC',
        f'-DRPK_WGET_PATH="{wget}"','-I'+str(HERE),str(HERE/'repository.c'),str(HERE/'progress.c'),'-o',str(library)],check=True)
    lib=C.CDLL(str(library))
    lib.rpk_fetch_file.argtypes=[C.c_char_p,C.c_size_t,C.c_int,C.POINTER(C.c_size_t),C.c_char_p,C.c_size_t]
    error=C.create_string_buffer(256)
    url=f'http://127.0.0.1:{server.server_port}/image'.encode()
    with (root/'staged').open('w+b') as output:
        used=C.c_size_t()
        assert lib.rpk_fetch_file(url,len(payload),output.fileno(),C.byref(used),error,len(error))==0,error.value
        output.seek(0)
        assert used.value==len(payload) and hashlib.sha256(output.read()).digest()==hashlib.sha256(payload).digest()
        output.seek(0);output.truncate()
        assert lib.rpk_fetch_file(url,len(payload)-1,output.fileno(),C.byref(used),error,len(error))==-1
        assert used.value==0 and output.seek(0,2)<=len(payload)-1
        assert lib.rpk_fetch_file(url,len(payload),-1,C.byref(used),error,len(error))==-1
        assert lib.rpk_fetch_file(url.replace(b'/image',b'/missing'),len(payload),output.fileno(),C.byref(used),error,len(error))==-1
    try:child,status=os.waitpid(-1,os.WNOHANG)
    except ChildProcessError:pass
    else:raise AssertionError(('fetch child was not reaped',child,status))
    server.shutdown()
print('PASS streamed firmware bytes, exact bounds, oversized response, HTTP failure, descriptor validation and child reaping')
