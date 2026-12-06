#!/usr/bin/env python3
"""Unix LocalAPI fixture. No Tailscale account or network mutation occurs."""
import http.server
import json
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
SOURCE=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='management-tailscale-') as directory:
    root=Path(directory)
    (root/'run/tailscale').mkdir(parents=True)
    (root/'etc/router-mgmt').mkdir(parents=True)
    (root/'proc/sys/net/ipv4').mkdir(parents=True)
    (root/'proc/sys/net/ipv6/conf/all').mkdir(parents=True)
    (root/'proc/sys/net/ipv4/ip_forward').write_text('1\n')
    (root/'proc/sys/net/ipv6/conf/all/forwarding').write_text('0\n')
    status={'BackendState':'Running','AuthURL':'','Version':'test-version',
            'Self':{'HostName':'test-router','DNSName':'test-router.invalid.',
                    'PeerAPIURL':['http://192.0.2.99:22','http://192.0.2.1:40123','http://[2001:db8::1]:40124']},
            'TailscaleIPs':['192.0.2.1','2001:db8::1'], 'CurrentTailnet':{'Name':'fixture.invalid'},
            'Peer':{('nodekey:'+64*'1'):{'HostName':'test-peer','DNSName':'peer.invalid.',
                      'ID':'n-fixture-exit','OS':'linux','Online':True,'ExitNodeOption':True,
                      'TailscaleIPs':['192.0.2.8'],'PrivateField':'PRIVATE_CANARY'}}}
    prefs={'WantRunning':True,'RouteAll':True,'ExitNodeID':'n-fixture-exit',
           'ExitNodeIP':'','ExitNodeAllowLANAccess':True,'AdvertiseRoutes':['192.0.2.0/24'],
           'ShieldsUp':False,'CorpDNS':False,'RunSSH':False,'NetfilterMode':0}
    requests=[]
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self): self.respond()
        def do_POST(self): self.respond()
        def do_PATCH(self): self.respond()
        def respond(self):
            length=int(self.headers.get('Content-Length',0))
            payload=self.rfile.read(length)
            requests.append((self.command,self.path,payload))
            if self.path.endswith('login-interactive'):
                status['AuthURL']='https://login.tailscale.com/a/test-authorization'
            if self.path.endswith('logout'): status['AuthURL']=''
            if self.path.endswith('prefs') and self.command=='PATCH':
                update=json.loads(payload)
                for key,value in update.items():
                    if not key.endswith('Set') and update.get(key+'Set'):
                        prefs[key]=value
                if prefs.get('ExitNodeIP')=='192.0.2.8':
                    prefs['ExitNodeID']='n-fixture-exit'
                    prefs['ExitNodeIP']=''
            result=(prefs if self.path.endswith('prefs') else status if self.path.endswith('status')
                    else {'PrivateField':'PRIVATE_CANARY'})
            mode_path=root/'peerapi-mode'
            mode=mode_path.read_text().strip() if mode_path.exists() else ''
            if mode and self.path.endswith('prefs'):
                result={**prefs,'WantRunning':True,'AdvertiseRoutes':['0.0.0.0/0','::/0']}
            if mode and self.path.endswith('status'):
                result=json.loads(json.dumps(status))
                if mode=='offline':
                    result['BackendState']='NoState'
                    result['Self']['PeerAPIURL']=None
                elif mode=='changed':
                    result['Self']['PeerAPIURL']=['http://192.0.2.1:40125']
            body=(b'{' if mode=='malformed' and self.path.endswith('status') else json.dumps(result).encode())
            self.send_response(200)
            self.send_header('Transfer-Encoding','chunked')
            self.end_headers()
            for offset in range(0,len(body),37):
                chunk=body[offset:offset+37]
                self.wfile.write(f'{len(chunk):x}\r\n'.encode()+chunk+b'\r\n')
            self.wfile.write(b'0\r\n\r\n')
    class Server(socketserver.UnixStreamServer): pass
    with Server(str(root/'run/tailscale/tailscaled.sock'),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        binary=root/'tailscale-test'
        subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-DMGMT_TEST',
                        '-D_FILE_OFFSET_BITS=64','-D_TIME_BITS=64','-ffunction-sections',
                        '-fdata-sections','-Wl,--gc-sections','-Wall','-Wextra','-Werror',
                        '-fsanitize=address,undefined','-fno-omit-frame-pointer','-g',
                        str(SOURCE/'tests/tailscale.c'),str(SOURCE/'tailscale.c'),
                        str(SOURCE/'platform.c'),str(SOURCE/'settings.c'),str(SOURCE/'common.c'),
                        '-Wl,--wrap=settings_busy,--wrap=settings_recovery_required','-lcrypto','-o',str(binary)],check=True)
        subprocess.run([str(binary),str(root)],check=True,timeout=10)
        assert prefs['ExitNodeID']=='n-fixture-exit' and prefs['ExitNodeIP']==''
        server.shutdown()
    assert any(path.endswith('login-interactive') for _,path,_ in requests)
    patch=json.loads(next(body for method,path,body in requests if method=='PATCH'))
    assert patch['RunSSH'] is False and patch['NetfilterMode']==0
