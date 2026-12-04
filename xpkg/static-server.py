#!/usr/bin/env python3
"""Read-only HTTP transport for an already signed public RPK repository."""
import argparse
import http.server
import ipaddress
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import stat
import threading
import urllib.parse


class RepositoryHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'RPKStatic/1'

    def log_message(self, format, *args):
        logger=getattr(self.server,'access_logger',None)
        if logger:
            logger.info('%s %s',self.client_address[0],format % args)
        else:
            super().log_message(format,*args)


    def do_GET(self):
        self.serve(False)

    def do_HEAD(self):
        self.serve(True)

    def serve(self, head):
        try:
            path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path, errors='strict')
            parts = path.lstrip('/').split('/')
            if any(p in ('', '.', '..') or p.startswith('.') or '\\' in p or '\x00' in p for p in parts):
                raise ValueError('invalid path')
            if parts[0] == 'firmware' and self.client_address[0] not in self.server.firmware_clients:
                self.send_error(403)
                return
            # openat plus O_NOFOLLOW rejects all symlinks, including races during lookup.
            fd = os.dup(self.server.root_fd)
            try:
                for part in parts[:-1]:
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd)
                    fd = next_fd
                file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            finally:
                os.close(fd)
            stream = os.fdopen(file_fd, 'rb')
            with stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    self.send_error(404)
                    return
                size = info.st_size
                start, end = 0, size - 1
                ranged = self.headers.get('Range')
                if ranged:
                    match = re.fullmatch(r'bytes=(\d*)-(\d*)', ranged)
                    if not match or not any(match.groups()) or not size:
                        self.unsatisfied(size)
                        return
                    first, last = match.groups()
                    if first:
                        start = int(first)
                        end = min(int(last), end) if last else end
                    else:
                        count = int(last)
                        if not count:
                            self.unsatisfied(size)
                            return
                        start = max(0, size - count)
                    if start >= size or start > end:
                        self.unsatisfied(size)
                        return
                self.send_response(206 if ranged else 200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Length', str(max(0, end - start + 1)))
                self.send_header('Accept-Ranges', 'bytes')
                immutable = parts[0] in ('objects', 'blobs', 'releases', 'snapshots')
                self.send_header('Cache-Control', 'no-store' if parts[0] == 'firmware' else ('public, max-age=31536000, immutable' if immutable else 'no-cache, max-age=0, must-revalidate'))
                self.send_header('X-Content-Type-Options', 'nosniff')
                if ranged:
                    self.send_header('Content-Range', f'bytes {start}-{end}/{size}')
                self.end_headers()
                if not head:
                    stream.seek(start)
                    remaining = end - start + 1
                    while remaining > 0:
                        block = stream.read(min(65536, remaining))
                        if not block:
                            break
                        self.wfile.write(block)
                        remaining -= len(block)
        except (ValueError, UnicodeError, OSError):
            self.send_error(404)

    def unsatisfied(self, size):
        self.send_response(416)
        self.send_header('Content-Range', f'bytes */{size}')
        self.send_header('Content-Length', '0')
        self.end_headers()


class RepositoryServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, root, firmware_clients=()):
        self.firmware_clients = frozenset(str(ipaddress.ip_address(value)) for value in firmware_clients)
        self.slots=threading.BoundedSemaphore(16)
        self.root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            super().__init__(address, RepositoryHandler)
        except BaseException:
            os.close(self.root_fd)
            raise

    def get_request(self):
        connection,address=super().get_request()
        connection.settimeout(15)
        return connection,address

    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()

    def server_close(self):
        super().server_close()
        os.close(self.root_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path, help='dedicated public repository directory; never use a source or signing directory')
    parser.add_argument('--bind', default='127.0.0.1', help='listen address (default: loopback)')
    parser.add_argument('--port', default=8080, type=int)
    parser.add_argument('--log-file',type=Path)
    parser.add_argument('--firmware-client', action='append', default=[], help='exact client IP allowed to read private firmware; default deny')
    args = parser.parse_args()
    with RepositoryServer((args.bind, args.port), args.root, args.firmware_client) as server:
        if args.log_file:
            logger=logging.getLogger('rpk-access');logger.setLevel(logging.INFO)
            handler=RotatingFileHandler(args.log_file,maxBytes=1024*1024,backupCount=3)
            logger.addHandler(handler);server.access_logger=logger

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
