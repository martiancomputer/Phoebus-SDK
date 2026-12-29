#!/usr/bin/env python3
"""Isolated host trial. Never contacts the router or programs hardware."""
import concurrent.futures
import gzip
import sys
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1]
EXEC = Path(os.environ.get('MGMT_TEST_BINARY', SOURCE / 'out/host/management-runtime'))
WORKER = EXEC.parent / 'kdf-worker'
TEST_PASSWORD = 'synthetic-test-only-password'


def wait_for(callback, seconds=5):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if callback():
            return
        time.sleep(.02)
    raise AssertionError('test readiness deadline exceeded')


with tempfile.TemporaryDirectory(prefix='mgmt-') as tmp:
    root = Path(tmp)
    (root/'run').mkdir()
    (root/'usr/share/router-mgmt').mkdir(parents=True)
    subprocess.run([sys.executable, str(SOURCE/'prepare-ui.py'), str(SOURCE/'ui'),
                    str(root/'usr/share/router-mgmt')], check=True)
    (root/'proc').symlink_to('/proc')
    (root/'sys').symlink_to('/sys')
    (root/'etc/router-mgmt').mkdir(parents=True)
    (root/'etc/router-mgmt/radio2.conf').write_text('ssid=Public <script>\nwpa_key_mgmt=SAE\nchannel=6\n')
    (root/'etc/hostapd-2g.conf').write_text('ssid=Private source\ninterface=wlan1\nbridge=br0\nchannel=6\nht_capab=[SHORT-GI-20][SHORT-GI-40]\nwpa_key_mgmt=WPA-PSK SAE\nwpa_passphrase=NEVER_PUBLIC_FIXTURE\n')
    (root/'etc/hostapd.conf').write_text('ssid=Private 5GHz\ninterface=wlan0\nbridge=br0\nchannel=149\nvht_oper_chwidth=1\nwpa_key_mgmt=WPA-PSK SAE\nwpa_passphrase=NEVER_PUBLIC_FIXTURE\n')
    (root/'etc/router-mgmt/radio5.conf').write_text('ssid=Public 5GHz\nwpa_key_mgmt=SAE\nchannel=149\n')
    (root/'var/lib/misc').mkdir(parents=True)
    lease = struct.pack('!II6s20s2x',60,int.from_bytes(socket.inet_aton('192.0.2.20'),'big'),
                        bytes.fromhex('020000000001'),b'<img src=x>')
    (root/'var/lib/misc/udhcpd.leases').write_bytes(struct.pack('!Q',int(time.time()))+lease)
    worker_link = root/'worker-link'
    worker_link.symlink_to(WORKER)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    origin = f'https://127.0.0.1:{port}'
    env = {**os.environ, 'MGMT_TEST_ROOT': str(root), 'MGMT_TEST_EXECUTABLE': str(EXEC),
           'MGMT_TEST_WORKER': str(worker_link), 'MGMT_TEST_PORT': str(port)}
    log = (root/'log').open('w+')
    manager = subprocess.Popen([str(EXEC), 'mgmtd'], env=env, stderr=log)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Test pins the per-boot DER fingerprint below.

    def call(path, method='GET', body=None, cookie=None, csrf=None, extra=None):
        connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=28)
        headers = dict(extra or {})
        if method != 'GET':
            headers.setdefault('Origin', origin)
            headers['Content-Type'] = 'application/json'
        if cookie:
            headers['Cookie'] = cookie
        if csrf:
            headers['X-CSRF-Token'] = csrf
        wire = json.dumps(body) if body is not None else None
        connection.request(method, path, body=wire, headers=headers)
        response = connection.getresponse()
        data = response.read()
        result = (response.status, dict(response.getheaders()), json.loads(data) if data and 'application/json' in response.getheader('Content-Type', '') else data)
        connection.close()
        return result

    def roster():
        result = {}
        for line in (root/'run/router-mgmt/pids').read_text().splitlines():
            name, pid = line.split()
            result[name] = int(pid)
        return result

    try:
        wait_for(lambda: (root/'run/router-mgmt/mgmtd/control.sock').exists() or manager.poll() is not None)
        assert manager.poll() is None
        wait_for(lambda: (root/'run/router-mgmt/tls/fingerprint').exists())
        bootstrap = subprocess.run([str(EXEC), 'mgmtctl', 'password'], input=(TEST_PASSWORD+'\n')*2,
                                   text=True, env=env, capture_output=True, timeout=28)
        assert bootstrap.returncode == 0, bootstrap.stderr
        assert 'Password verifier installed' in bootstrap.stdout
        status, _, page = call('/')
        assert status == 200 and page == (SOURCE/'ui/index.html').read_bytes()
        for asset in ('app.js','monitor.js','admin.js','style.css','login.css'):
            status, headers, body = call('/'+asset)
            assert status == 200 and body == (SOURCE/'ui'/asset).read_bytes(), asset
            assert int(headers['Content-Length']) == len(body)
        packed_headers = {'Accept-Encoding':'deflate, GZip, br'}
        for asset in ('index.html','app.js','monitor.js','admin.js','style.css','login.css'):
            status, headers, data = call('/' if asset=='index.html' else '/'+asset,extra=packed_headers)
            assert status == 200 and headers['Vary'] == 'Accept-Encoding'
            assert headers['Content-Encoding'] == 'gzip' and headers['Cache-Control'] == 'no-store'
            assert len(data) == int(headers['Content-Length'])
            assert gzip.decompress(data) == (SOURCE/'ui'/asset).read_bytes()
        for value in ('gzip;q=0, br', 'xgzip', 'br, gzip ;q=0', 'gzip, gzip;q=0', '*'):
            status, headers, data = call('/app.js',extra={'Accept-Encoding':value})
            assert 'Content-Encoding' not in headers and data == (SOURCE/'ui/app.js').read_bytes()
        # Only complete, immutable UI bundles replace the base presentation.
        package = root/'run/rpk/store'/('a'*64)/'usr/local/share/router-mgmt'
        package.mkdir(parents=True)
        projection = root/'run/rpk/share/router-mgmt'
        projection.mkdir(parents=True)
        names = ('index.html','app.js','monitor.js','admin.js','style.css','login.css')
        for asset in names:
            (package/asset).write_bytes((SOURCE/'ui'/asset).read_bytes()+b'\n/* packaged UI */')
            (projection/asset).symlink_to(package/asset)
        assert call('/style.css')[2] == (SOURCE/'ui/style.css').read_bytes()
        (root/'run/rpk/current').symlink_to('generations/'+('b'*64))
        (root/'run/xpkg').mkdir()
        (root/'run/xpkg/ui-generation').write_text('generations/'+('b'*64)+'\n')
        assert call('/style.css')[2].endswith(b'/* packaged UI */')
        assert call('/style.css',extra=packed_headers)[2] == (package/'style.css').read_bytes()
        variant = package/'style.css.gz'
        variant.symlink_to(root/'usr/share/router-mgmt/style.css.gz')
        assert call('/style.css',extra=packed_headers)[2] == (package/'style.css').read_bytes()
        variant.unlink()
        variant.write_bytes(gzip.compress((package/'style.css').read_bytes()))
        assert gzip.decompress(call('/style.css',extra=packed_headers)[2]) == (package/'style.css').read_bytes()
        (projection/'login.css').unlink()
        assert gzip.decompress(call('/style.css',extra=packed_headers)[2]) == (SOURCE/'ui/style.css').read_bytes()
        assert call('/style.css')[2] == (SOURCE/'ui/style.css').read_bytes()
        (projection/'login.css').symlink_to(package/'login.css')
        (projection/'app.js').unlink()
        (projection/'app.js').symlink_to(root/'etc/passwd')
        assert call('/style.css')[2] == (SOURCE/'ui/style.css').read_bytes()
        for asset in names:
            (projection/asset).unlink()
        # Separate the asset matrix from auth tests under the real one-second admission limit.
        time.sleep(1.05)
        stale_cookie = 'sid=' + 'stale-cookie-' * 8
        status, headers, page = call('/', cookie=stale_cookie)
        assert status == 200 and b'<title>Phoebus Management</title>' in page
        assert b'rel="icon"' in page and b'data:image/svg+xml,' in page
        assert "img-src 'self' data:;" in headers['Content-Security-Policy']
        assert call('/app.js', cookie=stale_cookie)[0] == 200
        assert call('/api/v1/ui/state', cookie=stale_cookie)[0] == 401
        assert call('/', extra={'X_Test_Header':'browser-metadata', 'X!Token':'valid'})[0] == 200
        assert call('/', extra={'Sec-Fetch-Site':'cross-site'})[0] == 200
        assert call('/app.js', extra={'Sec-Fetch-Site':'cross-site'})[0] == 200
        assert call('/api/v1/auth/session', extra={'Sec-Fetch-Site':'cross-site'})[0] == 403
        assert call('/api/v1/auth/login', 'POST', {'password':TEST_PASSWORD}, extra={'Sec-Fetch-Site':'cross-site'})[0] == 403
        assert call('/api/v1/ui/state')[0] == 401
        with socket.create_connection(('127.0.0.1', port)) as tcp:
            with context.wrap_socket(tcp, server_hostname='127.0.0.1') as tls:
                fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                assert fingerprint == (root/'run/router-mgmt/tls/fingerprint').read_text()
        assert call('/api/v1/system/summary')[0] == 401
        assert call('/api/v1/auth/login', 'POST', {'password': TEST_PASSWORD}, extra={'Origin': 'https://invalid.example'})[0] == 403
        assert call('/api/v1/auth/login', 'POST', {'password': TEST_PASSWORD, 'unexpected': True})[0] == 400
        status, headers, login = call('/api/v1/auth/login', 'POST', {'password': TEST_PASSWORD}, cookie=stale_cookie)
        assert status == 200, (status, login)
        assert login['session']['expires_in_seconds'] == 900
        assert 'token' not in login and 'sid' not in login
        assert headers['Set-Cookie'].startswith('mgmt_sid=')
        cookie = headers['Set-Cookie'].split(';')[0]
        assert all(flag in headers['Set-Cookie'] for flag in ('HttpOnly', 'Secure', 'SameSite=Strict', 'Max-Age=900'))
        csrf = login['csrf_token']
        assert call('/api/v1/auth/session', cookie=stale_cookie+'; '+cookie)[0] == 200
        assert call('/api/v1/auth/session', cookie=cookie+'; '+stale_cookie)[0] == 200
        legacy_cookie = 'sid=' + cookie.split('=', 1)[1]
        assert call('/api/v1/auth/session', cookie=legacy_cookie)[0] == 200
        assert call('/api/v1/auth/session', cookie=cookie+'; '+cookie)[0] == 401
        assert call('/', cookie=cookie+'; '+cookie)[0] == 200
        status, _, inventory = call('/api/v1/ui/state', cookie=cookie)
        assert status == 200 and inventory['read_only'] is False
        assert 'settings.apply' in inventory['operations'] and inventory['persistent_storage'] is False
        def sessions(action,identity=""):
            return call('/api/v1/auth/sessions','POST',{'action':action,'id':identity},cookie,csrf)
        status,_,active=sessions("list")
        assert status==200 and len(active['sessions'])==1 and active['sessions'][0]['current'],active
        assert call('/api/v1/auth/sessions','POST',{'action':'all','id':''},cookie)[0]==403
        assert sessions('others')[0]==200
        # Review must get the actual window in the original settings read.
        # Testing a policy change itself always uses the fixed safety window.
        def policy_read(component):
            code,_,reply=call('/api/v1/settings/read','POST',
                              dict(component=component,target='router'),cookie,csrf)
            assert code==200,(component,code,reply.get('error'))
            return reply
        window=root/'etc/phoebus/confirmation-seconds'
        window.parent.mkdir(exist_ok=True)
        for seconds in (15,600,0):
            window.write_text(str(seconds)+'\n')
            assert policy_read('recovery')['confirm_seconds']==90
            assert policy_read('leds')['confirm_seconds']==seconds
        window.unlink()
        assert policy_read('webaccess')['confirm_seconds']==90
        assert policy_read('performance')['config']=={'available':False}
        print('PASS HOST: recovery and ordinary review use the correct confirmation budgets')
        assert inventory['logs']['paging']
        boot = root/'run/router-boot'
        boot.write_text('kernel boot\n' + 'sample record\n'*395)
        boot.chmod(0o600)
        data = dict(tool='journal',target='start')
        assert call('/api/v1/diagnostic','POST',data,cookie)[0] == 403
        records = ''
        for _ in range(4):
            status, _, result = call('/api/v1/diagnostic','POST',data,cookie,csrf)
            assert status == 200, (status, result)
            records += result['output']
            data['target'] = result['cursor']
            if not result['more']: break
        assert records == boot.read_text()
        assert inventory['wifi']['multi_bss_capacity'] is None
        assert inventory['offload']['safe_invalidation_verified'] is False
        assert 'wpa_passphrase' not in json.dumps(inventory)
        assert 'NEVER_PUBLIC_FIXTURE' not in json.dumps(inventory)
        assert inventory['wifi']['home']['band2']['ssid'] == 'Private source'
        assert inventory['wifi']['home']['band5']['ssid'] == 'Private 5GHz'
        assert 'Public <script>' not in json.dumps(inventory)
        assert inventory['devices']['items'][0]['name'] == '<img src=x>'
        assert inventory['devices']['items'][0]['ip'] == '192.0.2.20'
        assert call('/api/v1/ui/state','POST',{},cookie,csrf)[0] == 405
        # Exercise bounded input growth beyond the initial 8 KiB allocation.
        assert call('/api/v1/config/transactions','POST',{'changes':{'padding':'x'*16000}},
                    cookie,csrf,{'If-Match':'trial','Idempotency-Key':'bounded-body'})[0] == 503
        if os.environ.get('MGMT_UI_QA'):
            with socket.socket() as reserved:
                reserved.bind(('127.0.0.1', 0))
                debug = reserved.getsockname()[1]
            browser = subprocess.Popen(['/usr/bin/brave', '--headless=new', '--disable-gpu', '--no-first-run',
                                        '--no-default-browser-check', '--disable-background-networking', '--disable-component-update',
                                        '--disable-extensions', '--disable-sync', '--ignore-certificate-errors',
                                        f'--user-data-dir={root}/browser', f'--remote-debugging-port={debug}', 'about:blank'],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                import urllib.request
                def debugging_ready():
                    try:
                        urllib.request.urlopen(f'http://127.0.0.1:{debug}/json/version', timeout=.3).close()
                        return True
                    except OSError:
                        return False
                wait_for(debugging_ready)
                output = SOURCE.parents[1]/'build/management-ui'
                subprocess.run(['node', str(SOURCE/'tests/ui_check.mjs'), str(debug), origin, str(output)], check=True, timeout=25)
            finally:
                if browser.poll() is None:
                    os.killpg(browser.pid, signal.SIGTERM)
                browser.wait(5)
        for route in ('system/summary', 'system/capabilities', 'network/interfaces', 'telemetry/snapshot', 'config', 'auth/session'):
            result = call('/api/v1/'+route, cookie=cookie)
            assert result[0] == 200, (route, result)
        caps = call('/api/v1/system/capabilities', cookie=cookie)[2]
        assert caps['trial'] and not caps['persistent_storage']
        assert caps['network']['firewall_configuration']
        assert not caps['network']['hardware_flow_cache']['safe_invalidation_supported']
        assert call('/api/v1/auth/logout', 'POST', {}, cookie)[0] == 403
        assert call('/api/v1/auth/password', 'PUT', {'current_password': TEST_PASSWORD, 'new_password': 'synthetic-new-test-password'}, cookie, csrf)[0] == 503
        prepared = call('/api/v1/config/transactions', 'POST', {'changes': {}}, cookie, csrf,
                        {'If-Match': '"r-test"', 'Idempotency-Key': 'synthetic-test'})
        assert prepared[0] == 503 and prepared[2]['error']['code'] == 'persistent_storage_unavailable'
        assert call('/api/v1/system/summary', 'PUT', {}, cookie, csrf)[0] == 405
        assert call('/api/v1/not-a-route', cookie=cookie)[0] == 404
        stream = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=4)
        stream.request('GET', '/api/v1/telemetry/stream', headers={'Cookie': cookie})
        sse = stream.getresponse()
        assert sse.status == 200
        assert sse.readline().strip() == b'event: snapshot'
        assert json.loads(sse.readline().decode()[6:])['uptime_seconds'] > 0
        assert sse.readline().strip() == b''
        assert sse.readline().strip() == b'event: snapshot'
        assert call('/api/v1/auth/logout', 'POST', {}, cookie, csrf)[0] == 204
        assert call('/api/v1/auth/session', cookie=cookie)[0] == 401
        stream.close()
        # Restarts invalidate authority even though the RAM verifier survives.
        status, headers, login = call('/api/v1/auth/login', 'POST', {'password': TEST_PASSWORD})
        assert status == 200
        cookie = headers['Set-Cookie'].split(';')[0]
        authpid = roster()['authd']
        os.kill(authpid, signal.SIGKILL)
        wait_for(lambda: 'authd' not in roster())
        result = None
        for _ in range(20):
            try:
                result = call('/api/v1/auth/session', cookie=cookie)
                if result[0] == 401:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.05)
        assert result and result[0] == 401, result
        # An isolated test executable simulates a non-cancellable/hung KDF.
        # It is never installed in firmware or accepted through a browser API.
        subprocess.run(['cc', str(SOURCE/'tests/hang-worker.c'), '-o', str(root/'hang-worker')], check=True)

        def choose_worker(target):
            replacement = root/'worker-link.new'
            replacement.symlink_to(target)
            replacement.replace(worker_link)

        def ipc_login(source, ident):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            s.settimeout(15)
            s.connect(str(root/'run/router-mgmt/authd/control.sock'))
            s.send(json.dumps({'version': 1, 'request_id': ident, 'op': 'auth.login',
                               'payload': {'password': TEST_PASSWORD, 'source': source}}).encode())
            return s

        def hanging_worker():
            captured = []
            def ready():
                pid = roster().get('kdf-worker')
                if not pid:
                    return False
                try:
                    if Path(f'/proc/{pid}/comm').read_text().strip() != 'hang-worker':
                        return False
                except OSError:
                    return False
                captured.append(pid)
                return True
            wait_for(ready)
            return captured[-1]

        choose_worker(root/'hang-worker')
        active = ipc_login('198.51.100.11', 'active')
        first_pid = hanging_worker()
        waiting = ipc_login('198.51.100.12', 'waiting')
        time.sleep(.05)
        with ipc_login('198.51.100.13', 'third') as third:
            rejected = json.loads(third.recv(16384))
            assert rejected['status'] == 429 and rejected['error']['code'] == 'auth_busy'
        busy = call('/api/v1/auth/login', 'POST', {'password': TEST_PASSWORD})
        assert busy[0] == 429 and busy[2]['error']['code'] == 'auth_busy'
        assert busy[1]['Retry-After'] == '5'
        waiting.close()
        time.sleep(.05)
        replacement = ipc_login('198.51.100.14', 'replacement')
        time.sleep(.05)
        with ipc_login('198.51.100.15', 'full-again') as third:
            assert json.loads(third.recv(16384))['error']['code'] == 'auth_busy'
        replacement.close()
        active.close()
        wait_for(lambda: 'kdf-worker' not in roster())
        assert not Path(f'/proc/{first_pid}').exists(), 'cancelled worker must be reaped'
        choose_worker(WORKER)
        with ipc_login('198.51.100.16', 'after-cancel') as retry:
            assert json.loads(retry.recv(16384))['status'] == 200
        choose_worker(root/'hang-worker')
        start = time.monotonic()
        with ipc_login('198.51.100.17', 'deadline') as hanging:
            timed_pid = hanging_worker()
            failure = json.loads(hanging.recv(16384))
            assert failure['status'] == 503
        assert 10.5 < time.monotonic()-start < 14
        wait_for(lambda: 'kdf-worker' not in roster())
        assert not Path(f'/proc/{timed_pid}').exists(), 'timed-out worker must be reaped'
        choose_worker(WORKER)
        with ipc_login('198.51.100.18', 'after-timeout') as retry:
            assert json.loads(retry.recv(16384))['status'] == 200
        # Replacing the credential must not let a queued old-verifier snapshot
        # create a fresh session after the replacement has completed.
        new_password = 'different-synthetic-test-password'
        bootstrap_socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        bootstrap_socket.settimeout(5)
        bootstrap_socket.connect(str(root/'run/router-mgmt/authd/control.sock'))
        bootstrap_socket.send(json.dumps({'version': 1, 'request_id': 'replace', 'op': 'credential.bootstrap',
                                         'payload': {'password': new_password}}).encode())
        queued_old = ipc_login('198.51.100.19', 'old-generation')
        assert json.loads(bootstrap_socket.recv(16384))['status'] == 200
        bootstrap_socket.close()
        assert json.loads(queued_old.recv(16384))['status'] == 401
        queued_old.close()
        print('PASS HOST: queued verification does not reuse a replaced credential verifier')
        print('PASS HOST: one active + one waiting, HTTP third-slot rejection, queue cancellation, worker cancellation/reaping, 12-second timeout/reaping, recovery')
        # Persistent mode enables the authenticated password-change endpoint.
        # The host fixture exercises protocol and worker sequencing; physical
        # credential durability is validated separately on the target device.
        (root/'etc/persistent-config-required').touch()
        os.kill(roster()['authd'], signal.SIGKILL)
        wait_for(lambda: 'authd' not in roster())
        status, headers, session = call('/api/v1/auth/login', 'POST', {'password':new_password})
        assert status == 200, session
        password_cookie = headers['Set-Cookie'].split(';',1)[0]
        password_csrf = session['csrf_token']
        changed_password = 'persisted-synthetic-test-password'
        denied = call('/api/v1/auth/password','PUT',
            {'current_password':'incorrect-test-password','new_password':changed_password},
            password_cookie,password_csrf)
        assert denied[0] == 401, denied
        changed = call('/api/v1/auth/password','PUT',
            {'current_password':new_password,'new_password':changed_password},
            password_cookie,password_csrf)
        assert changed[0] == 200 and changed[2]['persistent'] is True, changed
        assert call('/api/v1/auth/session',cookie=password_cookie)[0] == 401
        for password, expected, source in [(new_password,401,'198.51.100.80'),
                                            (changed_password,200,'198.51.100.81')]:
            with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as check:
                check.settimeout(5)
                check.connect(str(root/'run/router-mgmt/authd/control.sock'))
                check.send(json.dumps({'version':1,'request_id':'changed-password',
                    'op':'auth.login','payload':{'password':password,'source':source}}).encode())
                assert json.loads(check.recv(16384))['status'] == expected
        print('PASS HOST: current-password verification, isolated replacement KDF, old-password rejection and session revocation')
        # Password replacement has two bounded KDF stages. A slow first stage
        # must return its explicit failure instead of losing the HTTP request
        # to the ordinary three-second read deadline.
        os.kill(roster()['authd'], signal.SIGKILL)
        wait_for(lambda: 'authd' not in roster())
        status, headers, session = call('/api/v1/auth/login','POST',{'password':changed_password})
        assert status == 200
        password_cookie = headers['Set-Cookie'].split(';',1)[0]
        password_csrf = session['csrf_token']
        choose_worker(root/'hang-worker')
        started = time.monotonic()
        unavailable = call('/api/v1/auth/password','PUT',
            {'current_password':changed_password,'new_password':'another-synthetic-password'},
            password_cookie,password_csrf)
        assert unavailable[0] == 503, unavailable
        assert 10.5 < time.monotonic()-started < 15
        choose_worker(WORKER)
        print('PASS HOST: slow password verification retains its HTTP response and bounded worker deadline')

        # A changed policy applies on issue, including replacement after
        # successful authentication. A policy read must never extend a token.
        os.kill(roster()['authd'], signal.SIGKILL)
        wait_for(lambda: 'authd' not in roster())
        policy = root/'etc/phoebus/web-access.conf'
        policy.parent.mkdir(exist_ok=True)
        def issue(seconds):
            status, hdr, data = call('/api/v1/auth/login','POST',{'password':changed_password})
            assert status == 200, status
            assert f'Max-Age={seconds}' in hdr['Set-Cookie']
            assert data['session']['expires_in_seconds'] == seconds
            return hdr['Set-Cookie'].split(';',1)[0], data['csrf_token']
        policy.write_text('1800 2 0 12 9 3\n')
        first, _ = issue(1800)
        cookie, csrf = issue(1800)
        assert len(sessions('list')[2]['sessions']) == 2
        assert sessions('others')[0] == 200
        assert call('/api/v1/auth/session',cookie=first)[0] == 401
        policy.write_text('3600 1 0 12 9 3\n')
        previous = cookie
        assert call('/api/v1/auth/session',cookie=previous)[0] == 200
        cookie, csrf = issue(3600)
        assert call('/api/v1/auth/session',cookie=previous)[0] == 401
        assert sessions('all')[0] == 200
        assert call('/api/v1/auth/session',cookie=cookie)[0] == 401
        print('PASS HOST: 30/60-minute issuance, concurrency, replacement, revoke others and revoke all')

        bench = subprocess.run([str(EXEC), 'mgmt-bench', '1'], env=env, text=True, capture_output=True, timeout=5)
        assert bench.returncode == 0
        records = [json.loads(line) for line in bench.stdout.splitlines()]
        assert records[-1]['release_gates'] == 'UNMEASURED'
        print('PASS HOST: provisioning, HTTPS fingerprint, login/cookies, protected reads, CSRF/origin, disabled writes, SSE, logout, auth restart, PSS sampler')
        # The synthetic password must never appear in service logs.
        log.flush()
        log.seek(0)
        assert TEST_PASSWORD not in log.read()
    finally:
        manager.terminate()
        try:
            manager.wait(3)
        except subprocess.TimeoutExpired:
            manager.kill()
            manager.wait()
        log.seek(0)
        print(log.read()[-6000:])
        log.close()
