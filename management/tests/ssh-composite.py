"""Verify an ephemeral OpenSSH signature. Never inspect personal keys."""
from pathlib import Path
import base64, hashlib, subprocess, tempfile, sys
def string(x): return len(x).to_bytes(4,'big')+x
def split(x):
    n=int.from_bytes(x[:4],'big')
    assert 4+n<=len(x)
    return x[4:4+n],x[4+n:]
with tempfile.TemporaryDirectory() as d:
    k=Path(d)/'key'
    subprocess.run(['ssh-keygen','-q','-t','mldsa44-ed25519','-N','','-C','fixture','-f',str(k)],check=True)
    msg=b'local signature interoperability check'
    signed=subprocess.check_output(['ssh-keygen','-Y','sign','-q','-n','fixture','-f',str(k)],input=msg)
    data=base64.b64decode(b''.join(signed.splitlines()[1:-1]))
    assert data[:10]==b'SSHSIG\0\0\0\1'
    key,data=split(data[10:])
    namespace,data=split(data);reserved,data=split(data);alg,data=split(data);sig,data=split(data)
    keytype,key=split(key);pub,key=split(key);sigtype,sig=split(sig);raw,sig=split(sig)
    assert not (data or key or sig) and keytype==sigtype==b'ssh-mldsa44-ed25519'
    assert len(pub)==1344 and len(raw)==2484
    payload=b'SSHSIG'+string(namespace)+string(reserved)+string(alg)+string(hashlib.new(alg.decode(),msg).digest())
    packet=pub+raw+hashlib.sha512(payload).digest()
    def verify(b):return subprocess.run(sys.argv[1:],input=b).returncode==0
    assert verify(packet)
    for i in (0,1312,1344,1344+2420,-1):
        bad=bytearray(packet);bad[i]^=1
        assert not verify(bad)
    assert not verify(packet[:-1])
print('PASS OpenSSH composite verification, both key halves, both signatures, message and truncation')
