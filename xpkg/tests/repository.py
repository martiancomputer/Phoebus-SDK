#!/usr/bin/env python3
"""Bounded in-memory downloader tests; transport bytes remain unauthenticated."""
import ctypes
import http.server
import pathlib
import subprocess
import tempfile
import threading

root = pathlib.Path(__file__).resolve().parents[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"snapshot bytes"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

with tempfile.TemporaryDirectory() as temporary:
    library = pathlib.Path(temporary) / "repository.so"
    wget = pathlib.Path(temporary) / 'wget'
    wget.write_text('#!/usr/bin/python3\nimport shutil,sys,urllib.request\nwith urllib.request.urlopen(sys.argv[-1],timeout=5) as r: shutil.copyfileobj(r,sys.stdout.buffer)\n')
    wget.chmod(0o700)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                    f'-DRPK_WGET_PATH="{wget}"', str(root / "repository.c"), str(root / "progress.c"), "-o", str(library)], check=True)
    api = ctypes.CDLL(str(library))
    api.rpk_fetch_memory.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_char_p, ctypes.c_size_t]
    libc = ctypes.CDLL(None)
    libc.free.argtypes = [ctypes.c_void_p]
    server = http.server.ThreadingHTTPServer(("localhost", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://localhost:{server.server_port}/snapshot".encode()
    def fetch(address, limit):
        data = ctypes.c_void_p()
        length = ctypes.c_size_t()
        error = ctypes.create_string_buffer(256)
        result = api.rpk_fetch_memory(address, limit, ctypes.byref(data), ctypes.byref(length), error, len(error))
        body = ctypes.string_at(data, length.value) if data.value else b""
        if data.value:
            libc.free(data)
        return result, body
    assert fetch(url, 14) == (0, b"snapshot bytes")
    assert fetch(url, 13)[0] == -1
    assert fetch(b"file:///etc/passwd", 100)[0] == -1
    assert fetch(b"http://account@localhost/", 100)[0] == -1
    assert fetch(url, 24 * 1024 * 1024 + 1)[0] == -1
    server.shutdown()
print("repository tests passed")
