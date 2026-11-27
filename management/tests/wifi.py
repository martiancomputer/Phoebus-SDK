#!/usr/bin/env python3
"""Isolated SSID adapter, native control transport and recovery tests.

Only temporary files and fake Unix hostapd sockets are used. No router contact.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

SRC=Path(__file__).resolve().parents[1]
BIN=Path(os.environ.get('MGMT_TEST_BINARY',SRC/'out/host/management-runtime'))
PASSWORD='synthetic-test-only-password'
def wait(fn,seconds=8):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            v=fn()
            if v:return v
        except (OSError,AssertionError):
            pass
        time.sleep(.05)
    raise AssertionError('SSID test deadline exceeded')

class AP:
    def __init__(self,root,band):
        self.config=root/'etc'/('hostapd-2g.conf' if band==0 else 'hostapd.conf')
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.sock.bind(str(root/'var/run/hostapd'/('wlan1' if band==0 else 'wlan0')))
        self.sock.settimeout(.1);self.running=True;self.reloads=0
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def run(self):
        while self.running:
            try:
                command,peer=self.sock.recvfrom(4096)
                if command==b'RELOAD':
                    self.reloads+=1;reply=b'OK\n'
                elif command==b'STATUS':
                    data=dict(line.split('=',1) for line in self.config.read_text().splitlines() if '=' in line and not line.startswith('#'))
                    name=bytes.fromhex(data['ssid2']) if 'ssid2' in data else data['ssid'].encode()
                    text=''.join(('\\'+chr(c)) if c in (34,92) else chr(c) if 32<=c<=126 else f'\\x{c:02x}' for c in name)
                    reply=('state=ENABLED\nssid[0]='+text+'\n').encode()
                else:reply=b'FAIL\n'
                self.sock.sendto(reply,peer)
            except socket.timeout:pass
            except OSError:
                if self.running:raise
    def close(self):
        self.running=False;self.thread.join(1);self.sock.close()

with tempfile.TemporaryDirectory(prefix='mgmt-wifi-') as tmp:
    root=Path(tmp)
    for name in ['run','etc/router-mgmt','usr/share/router-mgmt','var/run/hostapd']:
        (root/name).mkdir(parents=True,exist_ok=True)
    for item in (SRC/'ui').iterdir():(root/'usr/share/router-mgmt'/item.name).write_bytes(item.read_bytes())
    for i,name in enumerate(['hostapd-2g.conf','hostapd.conf']):
        (root/'etc'/name).write_text(f'interface=wlan{1-i}\nssid=original-{i}\nwpa_passphrase=PRIVATE_FIXTURE_ONLY\nwpa_key_mgmt=SAE\n')
        (root/'etc'/name).chmod(0o600)
        (root/f'etc/router-mgmt/radio{2 if i==0 else 5}.conf').write_text(f'ssid=original-{i}\nwpa_key_mgmt=SAE\nchannel=6\n')
    (root/'proc').symlink_to('/proc');(root/'sys').symlink_to('/sys')
    ap=[AP(root,0),AP(root,1)]
    (root/'run/router-mgmt').mkdir();(root/'run/router-mgmt/wifi-real-control').write_text('1')
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
    origin=f'https://127.0.0.1:{port}'
    env={**os.environ,'MGMT_TEST_ROOT':str(root),'MGMT_TEST_EXECUTABLE':str(BIN),
         'MGMT_TEST_WORKER':str(SRC/'out/host/kdf-worker'),'MGMT_TEST_PORT':str(port)}
    log=(root/'service-log').open('w+')
    def start():return subprocess.Popen([str(BIN),'mgmtd'],env=env,stderr=log)
    manager=start()
    context=ssl._create_unverified_context() # Isolated synthetic loopback TLS.
    def call(path,method='GET',body=None,cookie=None,csrf=None):
        c=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=5)
        headers={}
        if cookie:headers['Cookie']=cookie
        if method!='GET':headers.update({'Origin':origin,'Content-Type':'application/json','X-CSRF-Token':csrf or ''})
        c.request(method,'/api/v1/'+path,body=json.dumps(body) if body is not None else None,headers=headers)
        r=c.getresponse();payload=r.read();result=(r.status,dict(r.getheaders()),json.loads(payload) if payload else None);c.close();return result
    def login():
        code,headers,value=call('auth/login','POST',{'password':PASSWORD})
        assert code==200,(code,value)
        return headers['Set-Cookie'].split(';')[0],value['csrf_token']
    def restart():
        global manager,cookie,csrf
        manager.kill();manager.wait(3);time.sleep(.2);manager=start()
        wait(lambda:call('auth/session')[0]==401)
        cookie,csrf=login()
    def state():
        code,_,data=call('wifi/transaction',cookie=cookie)
        assert code==200,(code,data)
        return data
    def until(phase,seconds=8):return wait(lambda:state() if state()['state']==phase else None,seconds)
    serial=0
    def change(n2,n5,**extra):
        global serial
        serial+=1
        body={'revision':state()['revision'],'idempotency_key':f'fixture-{serial:08d}','ssid2':n2,'ssid5':n5,**extra}
        result=call('wifi/ssid','POST',body,cookie,csrf)
        return body,result
    def finish(op,tx):return call('wifi/'+op,'POST',{'transaction_id':tx['transaction_id']},cookie,csrf)
    try:
        wait(lambda:(root/'run/router-mgmt/tls/fingerprint').exists())
        p=subprocess.run([str(BIN),'mgmtctl','password'],input=(PASSWORD+'\n')*2,text=True,env=env,capture_output=True,timeout=20)
        assert p.returncode==0,p.stderr
        cookie,csrf=login()
        assert state()['available'] is True
        assert call('wifi/ssid','POST',{},cookie,'0'*64)[0] in (400,403)
        assert change('x'*33,'original-1')[1][0]==422
        assert change('new\nssid','original-1')[1][0]==422
        assert change('new','original-1',security='wpa2')[1][0]==400
        body,response=change('original-0','original-1');assert response[0]==200
        assert [a.reloads for a in ap]==[0,0]
        body,response=change('guest # "quoted"','original-1');assert response[0]==202,response
        pending=until('pending_confirmation')
        assert call('wifi/ssid','POST',body,cookie,csrf)[2]['transaction_id']==pending['transaction_id']
        assert change('other','original-1')[1][0]==409
        assert ap[0].reloads==1 and ap[1].reloads==0
        assert 'PRIVATE_FIXTURE_ONLY' in (root/'etc/hostapd-2g.conf').read_text()
        assert 'wpa_key_mgmt=SAE' in (root/'etc/hostapd-2g.conf').read_text()
        assert finish('confirm',pending)[0]==200
        until('committed');restart();assert state()['ssid2']=='guest # "quoted"'
        body,response=change('pending-2g','pending-5g');assert response[0]==202
        pending=until('pending_confirmation');assert finish('revert',pending)[0]==202
        until('reverted');assert state()['ssid2']=='guest # "quoted"'
        assert state()['ssid5']=='original-1'
        body,response=change('restart-2g','original-1');assert response[0]==202
        until('pending_confirmation');restart();until('reverted')
        assert state()['ssid2']=='guest # "quoted"'
        # Configd's death must not cancel the supervisor's rollback timer.
        body,response=change('timeout-2g','original-1');assert response[0]==202
        until('pending_confirmation')
        roster=dict(line.split() for line in (root/'run/router-mgmt/pids').read_text().splitlines())
        os.kill(int(roster['configd']),signal.SIGKILL)
        until('reverted',100)
        assert state()['ssid2']=='guest # "quoted"'
        (root/'run/router-mgmt/wifi-fault').write_text('fail-once')
        assert change('failed-2g','failed-5g')[1][0]==202
        until('reverted');assert state()['ssid5']=='original-1'
        (root/'run/router-mgmt/wifi-fault').write_text('hang-once')
        assert change('hung-2g','original-1')[1][0]==202
        wait(lambda:not (root/'run/router-mgmt/wifi-fault').exists())
        until('reverted',40)
        assert state()['ssid2']=='guest # "quoted"'
        print('PASS SSID: typed validation, real Unix control transport, escaping, per-band reload, idempotency, concurrency, preserved secrets/security, confirmation, manual rollback, supervisor restart, configd death, deadline rollback, hung-worker kill/reap')
    finally:
        manager.terminate()
        try:manager.wait(5)
        except subprocess.TimeoutExpired:manager.kill();manager.wait()
        for a in ap:a.close()
        log.seek(0)
        text=log.read()
        assert PASSWORD not in text and 'PRIVATE_FIXTURE_ONLY' not in text
        log.close()
