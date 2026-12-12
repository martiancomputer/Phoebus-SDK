"""Validate supported SSH wire formats with synthetic keys only."""
import base64
from pathlib import Path
import subprocess
import tempfile
src=Path(__file__).resolve().parents[1]
def field(b):return len(b).to_bytes(4,'big')+b
with tempfile.TemporaryDirectory() as folder:
    d=Path(folder)
    test=d/'key.c'
    test.write_text('''#include "administration.c"
int main(void){
 char line[4096],key[3072],fp[64];
 if(!fgets(line,sizeof(line),stdin))return 2;
 return validate_public_key(line,key,sizeof(key),fp)<0?1:0;
}
''')
    subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-ffunction-sections','-fdata-sections',
                    '-I',str(src),str(test),'-Wl,--gc-sections','-lcrypto','-o',str(d/'key')],check=True)
    def check(text,allowed):
        result=subprocess.run([d/'key'],input=text,text=True)
        assert result.returncode==int(not allowed),text.split()[0]
    for kind,bits in [('ed25519',None),('ecdsa',256),('ecdsa',384),('ecdsa',521),
                      ('mldsa44-ed25519',None),('rsa',2048),('rsa',4096)]:
        key=d/(kind+str(bits))
        cmd=['ssh-keygen','-q','-C','fixture','-N','','-t',kind,'-f',str(key)]
        if bits:cmd+=['-b',str(bits)]
        subprocess.run(cmd,check=True)
        line=key.with_suffix('.pub').read_text().strip()
        check(line,kind!='rsa')
        check(line+'\nsecond',False)
        check(line.split()[0]+' '+line.split()[1][:-4],False)
        if kind=='ed25519' or (kind=='ecdsa' and bits==256):
            name,encoded,_=line.split()
            sk=('sk-'+name+'@openssh.com').encode()
            raw=base64.b64decode(encoded)[4+len(name):]
            blob=field(sk)+raw+field(b'ssh:fixture')
            check(sk.decode()+' '+base64.b64encode(blob).decode(),True)
print('PASS Ed25519, three NIST ECDSA curves, two SK wire formats, ML-DSA-44 hybrid, denied RSA and malformed input')
