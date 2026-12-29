#!/usr/bin/env python3
"""Start-time 2.4 GHz survey, channel geometry and fallback in a fake root."""
import json, os, subprocess as sp, tempfile
from pathlib import Path
sdk = Path(__file__).resolve().parents[1]
base = sdk/'rootfs'
parser = base/'usr/libexec/wifi-acs.awk'
source = (base/'etc/s6/scripts/wifi-acs').read_text()
def test_bssid(index):
    return bytes([2, 0, 0, 0, 0, index]).hex(':')

for mode in ('auto','40','manual','empty','invalid','busy','forbidden','reject','own','other-band','disabled'):
    with tempfile.TemporaryDirectory() as tmp:
        r = Path(tmp)
        for folder in ('bin','etc','run/router-mgmt/mgmtd/wireless','sys/class/net/wlan1','sys/class/net/wlan1-1'):
            (r/folder).mkdir(parents=True,exist_ok=True)
        width=40 if mode=='40' else 20
        policy=dict(channel='1' if mode=='manual' else 'auto',enabled=True,width=width)
        (r/'run/router-mgmt/mgmtd/wireless/radio-r24.json').write_text(json.dumps(policy))
        (r/'etc/wifi-acs.conf').write_text('ACS_ENABLE='+str(int(mode!='disabled'))+'\nACS_CANDIDATES="36:42:5210 149:155:5775"\n')
        for iface in ('wlan1','wlan1-1'):
            (r/'sys/class/net'/iface/'flags').write_text('0x1003\n')
            (r/'sys/class/net'/iface/'address').write_text(test_bssid(1)+'\n')
        orig='interface=wlan1\nchannel=1\nht_capab=[SHORT-GI-20]'+('[HT40+]' if width==40 else '')+'\n'
        for conf in ('hostapd-2g','hostapd-iot2','hostapd-guest2'):
            (r/'etc'/(conf+'.conf')).write_text(orig)
        stub=r/'bin/iw'
        stub.write_text('''#!/bin/sh
echo "$*" >> "$ROOT/calls"
case "$*" in
 dev) printf 'phy#1\\n Interface wlan1\\n'; if [ "$MODE" = busy ];then echo " Interface wlan1-1";fi;;
 "phy phy1 info") cat "$ROOT/phy";;
 "dev wlan1 scan freq "*passive) if [ "$MODE" = reject ];then exit 1;fi; cat "$ROOT/scan";;
 *)exit 1;;
esac
''')
        ap=r/'bin/hostapd'
        ap.write_text('#!/bin/sh\ncat "$1" > "$ROOT/actual"\n')
        stub.chmod(0o755);ap.chmod(0o755)
        phy='Wiphy phy1\n Band 1:\n HT20/HT40\n'
        for ch in range(1,14):
            flags='no IR' if mode=='forbidden' and ch>=6 else '20 dBm'
            phy+=f' * {2407+ch*5}.0 MHz [{ch}] ({flags})\n'
        (r/'phy').write_text(phy)
        scan=f'BSS {test_bssid(2)}(on wlan1)\n freq: 2412.0\n signal: -33 dBm\n'
        if mode=='empty':scan=''
        if mode=='invalid':scan+='BSS no\n'
        if mode=='own':scan=scan.replace(test_bssid(2),test_bssid(1))
        if mode=='other-band':scan=scan.replace('2412','5180')
        if mode in ('auto','40'):scan+=f'BSS {test_bssid(3)}(on wlan1)\n freq: 2432\n signal: -45 dBm\n HT operation:\n * secondary channel offset: above\n'
        (r/'scan').write_text(scan)
        s=source.replace('/usr/libexec/wifi-acs.awk',str(parser)).replace('/bin/busybox awk','awk').replace('/bin/busybox timeout','timeout').replace('/usr/sbin/iw',str(stub)).replace('/sbin/hostapd',str(ap))
        for name in ('etc','sys','run'):s=s.replace('/'+name+'/',str(r/name)+'/')
        (r/'script').write_text(s)
        def start(zone):
            sp.run(['sh',str(r/'script'),'--start2',zone],check=True,timeout=10,env={**os.environ,'ROOT':tmp,'MODE':mode},capture_output=True)
            return (r/'actual').read_text()
        result=start('home')
        ch=int(result.split('channel=')[1].splitlines()[0])
        if mode=='auto':
            assert ch==13,(ch,result)
            assert start('guest')==start('iot')==result
        elif mode=='40':
            assert (ch==9 and 'HT40+' in result) or (ch==13 and 'HT40-' in result),(ch,result)
        elif mode=='forbidden':assert 1<=ch<=5
        else:assert result==orig,(mode,result)
        assert (r/'etc/hostapd-2g.conf').read_text()==orig
        calls=(r/'calls').read_text() if (r/'calls').exists() else ''
        assert 'chan_switch' not in calls
        assert calls.count(' scan ')==(0 if mode in ('manual','busy','disabled') else 1),(mode,calls)
print('PASS 2.4 GHz overlap, 20/40 MHz, BSS alignment, manual, busy, no-IR, self, malformed and unsupported fallback')
