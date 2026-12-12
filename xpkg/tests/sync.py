#!/usr/bin/env python3
"""Real HTTP, Ed25519 and replay tests in an isolated temporary RAM root."""
import ctypes as C
import os
import hashlib
import http.server
from pathlib import Path
import subprocess
import tempfile
import threading
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temporary:
    d = Path(temporary)
    ram = d / 'ram'
    ram.mkdir()
    rootkey, repokey, pkgkey = [Ed25519PrivateKey.generate() for _ in range(3)]
    def pub(key):
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    def signed(name, body, key, keyid, domain):
        (d / name).write_bytes(body)
        (d / (name + '.sig')).write_text(f'RPK-SIG-1 {keyid} {key.sign(domain + body).hex()}\n')
    signed('authorization', f'RPK-AUTH-1\nsequence 1\nexpires 9999999999\nkey repo repository {pub(repokey)} active\nkey pkg package {pub(pkgkey)} active\n'.encode(), rootkey, 'root', b'RPK-AUTH-v1\n')
    signed('app.pkg.tar.zst', b'signed archive transport fixture', pkgkey, 'pkg', b'RPK-PACKAGE-v1\n')
    archive = (d / 'app.pkg.tar.zst').read_bytes()
    def snapshot(sequence=1, version='1'):
        body = f'RPK-SNAPSHOT-1\nsequence {sequence}\nexpires 9999999999\npackage app {version} {hashlib.sha256(archive).hexdigest()} {len(archive)} app.pkg.tar.zst\n'.encode()
        signed('snapshot', body, repokey, 'repo', b'RPK-SNAPSHOT-v1\n')
    snapshot()
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(d), **kwargs)
        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer(('localhost', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (d / 'repository.conf').write_text(f'http://localhost:{server.server_port}\n')
    # Paths and disposable public key are generated into a temporary C fixture.
    stub = f'''#include "transaction.h"
#include <string.h>
uint64_t rpk_trusted_time(void){{return 0;}}
int rpk_prepare_ram(char *e,unsigned n){{(void)e;(void)n;return 0;}}
int rpk_load_trust(struct rpk_trust *t,char *e,unsigned n){{return rpk_trust_load("{pub(rootkey)}","{d}/authorization","{d}/authorization.sig",0,0,t,e,n);}}
int calls;
int rpk_transaction_sync(const char *const *p,unsigned np,const char *const *r,unsigned nr,int u,int preview,const struct rpk_snapshot *s,char *e,unsigned n){{
 (void)p;(void)u;(void)preview;(void)e;(void)n;
 if(np!=1||nr!=1||strcmp(r[0],"app")||s->count!=1||strcmp(s->entries[0].name,"app"))return -1;
 calls++;return 0;
}}
'''
    (d / 'stub.c').write_text(stub)
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
        f'-DRPK_WGET_PATH="{os.environ.get("RPK_TEST_WGET", "/usr/bin/wget")}"', '-I' + str(HERE), '-DRPK_SYNC_UID=getuid()', f'-DRPK_SYNC_ROOT="{ram}"', f'-DRPK_REPOSITORY_CONFIG="{d}/repository.conf"',
        *[str(HERE / x) for x in ['sync.c', 'security.c', 'repository.c', 'progress.c', 'trust.c', 'metadata.c']], str(d / 'stub.c'),
        '-lcrypto', '-o', str(d / 'test.so')], check=True)
    lib = C.CDLL(str(d / 'test.so'))
    lib.rpk_sync.argtypes = [C.c_int, C.POINTER(C.c_char_p), C.c_uint, C.c_int, C.c_char_p, C.c_uint]
    error = C.create_string_buffer(256)
    requests = (C.c_char_p * 1)(b'app')
    def run(action):
        return lib.rpk_sync(action, requests, 1, 0, error, len(error))
    assert run(1) == 0, error.value
    cached = ram/'catalog'
    assert cached.read_bytes()==(d/'snapshot').read_bytes()
    inode = cached.stat().st_ino
    def local():
        return lib.rpk_index_read(C.create_string_buffer(65536),error,len(error))
    assert local()==0
    assert run(2) == 0, error.value
    assert cached.stat().st_ino==inode
    cached.write_bytes(b'changed')
    assert local()==-1
    assert run(1)==0 and local()==0
    assert run(3)==0 and local()==0
    assert C.c_int.in_dll(lib, 'calls').value == 2
    snapshot(1, '2')
    assert run(1) == -1  # Same sequence with changed bytes is equivocation.
    snapshot(2)
    assert run(1) == 0, error.value
    snapshot(1)
    assert run(1) == -1  # Previously seen rollback.
    snapshot(3)
    (d / 'snapshot.sig').write_text('RPK-SIG-1 repo ' + '00' * 64 + '\n')
    assert run(1) == -1
    assert local()==0 and b'sequence 2\n' in cached.read_bytes()
    snapshot(3)
    (d / 'app.pkg.tar.zst').write_bytes(b'tampered bytes')
    assert run(2) == -1
    assert C.c_int.in_dll(lib, 'calls').value == 2
    assert not list((ram / 'cache').iterdir())
    snapshot(4)
    accepted = ram / 'snapshot.accepted'
    accepted.write_bytes(b'x' * 256)
    assert run(1) == -1 and accepted.stat().st_size == 256
    accepted.unlink()
    accepted.symlink_to(d / 'missing')
    assert run(1) == -1 and accepted.is_symlink()
    accepted.unlink()
    override = ram / 'repository.conf'
    override.write_bytes(b'x' * 2049)
    assert run(1) == -1 and not accepted.exists()
    server.shutdown()
print('sync HTTP authentication/replay tests passed')
