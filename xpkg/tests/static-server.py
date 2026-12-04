#!/usr/bin/env python3
"""Exercise public transport, byte ranges, caching and path isolation."""
import http.client
import importlib.util
from pathlib import Path
import tempfile
import threading
import unittest

spec = importlib.util.spec_from_file_location('rpk_static', Path(__file__).resolve().parents[1] / 'static-server.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name) / 'public'
        root.mkdir()
        (root / 'objects').mkdir()
        (root / 'objects' / 'sample').write_bytes(b'0123456789')
        (root / 'latest').write_bytes(b'current')
        (root / '.secret').write_bytes(b'private')
        (Path(self.temp.name) / 'outside').write_bytes(b'private')
        (root / 'escape').symlink_to(Path(self.temp.name) / 'outside')
        (root / 'directory').symlink_to(Path(self.temp.name), target_is_directory=True)
        self.server = module.RepositoryServer(('127.0.0.1', 0), root)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.temp.cleanup()

    def request(self, path, method='GET', headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address)
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    def test_get_head_and_cache(self):
        status, headers, body = self.request('/objects/sample')
        self.assertEqual((status, body), (200, b'0123456789'))
        self.assertIn('immutable', headers['Cache-Control'])
        status, headers, body = self.request('/objects/sample', 'HEAD')
        self.assertEqual((status, headers['Content-Length'], body), (200, '10', b''))
        self.assertIn('must-revalidate', self.request('/latest')[1]['Cache-Control'])

    def test_private_firmware(self):
        directory = Path(self.temp.name) / 'public/firmware'
        directory.mkdir()
        (directory / 'kernel.img').write_bytes(b'private firmware')
        self.assertEqual(self.request('/firmware/kernel.img')[0], 403)
        self.assertEqual(self.request('/firmware/kernel.img', 'HEAD')[0], 403)
        self.server.firmware_clients = frozenset({'127.0.0.1'})
        status, headers, body = self.request('/firmware/kernel.img')
        self.assertEqual((status, body), (200, b'private firmware'))
        self.assertEqual(headers['Cache-Control'], 'no-store')

    def test_ranges(self):
        for value, content in [('bytes=2-4', b'234'), ('bytes=7-', b'789'), ('bytes=-3', b'789'), ('bytes=7-99', b'789')]:
            status, headers, body = self.request('/objects/sample', headers={'Range': value})
            self.assertEqual((status, body), (206, content))
            self.assertEqual(int(headers['Content-Length']), len(content))
        for value in ['bytes=20-', 'bytes=4-2', 'bytes=-0', 'bytes=0-1,4-5', 'bytes=-', 'garbage']:
            status, headers, _ = self.request('/objects/sample', headers={'Range': value})
            self.assertEqual((status, headers['Content-Range']), (416, 'bytes */10'))

    def test_isolation(self):
        for path in ['/', '/objects/', '/%2e%2e/outside', '/../outside', '/.secret', '/escape', '/directory/outside', '/objects%2f..%2fescape', '/objects%00/sample']:
            self.assertEqual(self.request(path)[0], 404, path)
        self.assertEqual(self.request('/latest', 'POST')[0], 501)


if __name__ == '__main__':
    unittest.main()
