#!/usr/bin/env python3
"""Exercise actual ACS shell/awk with inert iw/sysfs/hostapd fixtures."""
from pathlib import Path
import json, os, signal, subprocess, tempfile, time
sdk=Path(__file__).resolve().parents[1]
parser=sdk/'rootfs/usr/libexec/wifi-acs.awk'
source=(sdk/'rootfs/etc/s6/scripts/wifi-acs').read_text()
phy='Wiphy phy0\n Band 2:\n  HT20/HT40\n  VHT Capabilities (0x0):\n'+''.join(f'  * {5000+5*c}.0 MHz [{c}] (20.0 dBm)\n' for c in (36,40,44,48,52,56,60,64,100,104,108,112,149,153,157,161))
scan='''BSS 02:00:00:00:01:01(on wlan0)
 freq: 5180
 signal: -40.00 dBm
 SSID: inert ; $(ignored)
BSS 02:00:00:00:01:02(on wlan0)
 freq: 5745
 signal: -110.00 dBm
'''
def awk(mode,data,width=80,band=5):
 return subprocess.run(['awk','-v','mode='+mode,'-v',f'width={width}','-v',f'band={band}','-f',str(parser)],input=data,text=True,capture_output=True)
for width in (20,40,80):
 rows=awk('channels',phy,width)
 assert rows.returncode==0 and rows.stdout
 assert all(int(x.split()[0]) not in range(52,145) for x in rows.stdout.splitlines())
 assert not awk('channels',phy.replace('[153] (20.0 dBm)','[153] (disabled)'),80).stdout.count('149 ')
assert not awk('channels',phy.replace('[149] (20.0 dBm)','[149] (no IR)'),80).stdout.count('149 ')
assert not awk('channels',phy.replace('[153] (20.0 dBm)','[153] (radar detection)'),80).stdout.count('149 ')
assert not awk('channels',phy.replace('[153] (20.0 dBm)','[153] (no 80MHz)'),80).stdout.count('149 ')
assert not awk('channels',phy.replace('[149] (20.0 dBm)','[149] (no HT40+)'),40).stdout.count('149 ')
assert awk('channels','unsupported',80).returncode
assert not awk('channels',phy.replace('HT20/HT40','HT20').replace('VHT Capabilities (0x0):',''),80).stdout
assert not awk('channels',phy.replace('HT20/HT40','HT20').replace('VHT Capabilities (0x0):',''),40).stdout
assert awk('channels','Band 1:\n HT20/HT40\n * 2412 MHz [1] (20 dBm)\n * 2432 MHz [5] (20 dBm)\n',40,2).stdout.startswith('1 2412 2422 1')
assert awk('policy','{"channel":"auto","enabled":true,"width":40}').stdout=='40\n'
for text in ('{"channel":"36","enabled":true,"width":40}', '{"channel":"auto","enabled":false,"width":40}', '{"channel":"auto","enabled":true,"width":160}', '{"channel":"auto","channel":"auto","enabled":true,"width":80}', '{"channel":"auto","enabled":true,"width":80}junk'):
 assert awk('policy',text).returncode
for text in ('', 'scan not supported', scan+'BSS 02:00:00:00:01:03\n freq: 5805\n', scan.replace('signal: -40.00 dBm','signal: broken')):
 assert awk('scan',text).returncode
assert awk('scan',scan).stdout=='5180 80\n5745 10\n'

cases=['success20','success40','success80','manual','absent-policy','disabled-radio','busy-vap','asleep-unknown','station-error','counter-error','traffic-vap','counter-reset','scan-error','scan-unsupported','scan-empty','scan-partial','reg-disabled','csa-fail','csa-error','policy-changed','malicious-config','invalid-scalar','lock-busy','inactive-vap','new-bss']
for mode in cases:
 with tempfile.TemporaryDirectory() as d:
  r=Path(d);(r/'bin').mkdir();(r/'run/router-mgmt/mgmtd/wireless').mkdir(parents=True);(r/'etc').mkdir()
  width=int(mode[7:]) if mode.startswith('success') else 80
  policy=r/'run/router-mgmt/mgmtd/wireless/radio-r5.json'
  policy.write_text(json.dumps({'enabled':mode!='disabled-radio','channel':'36' if mode=='manual' else 'auto','width':width}))
  if mode=='absent-policy':policy.unlink()
  config=r/'etc/wifi-acs.conf'
  config.write_text('ACS_ENABLE=1\nACS_INTERVAL=1800\nACS_IDLE_SAMPLE=1\nACS_IDLE_KBPS=32\nACS_MIN_IMPROVEMENT=25\nACS_REQUIRE_ALL_ASLEEP=1\nACS_CANDIDATES="36:42:5210 149:155:5775"\n')
  if mode=='malicious-config':config.write_text('ACS_ENABLE=1\nACS_INTERVAL=$(touch '+str(r/'INJECTED')+')\n')
  if mode=='invalid-scalar':config.write_text('ACS_ENABLE=1\nACS_INTERVAL=0\n')
  original_config=config.read_bytes()
  hostapd=r/'etc/hostapd.conf';hostapd.write_text('channel=36\nvht_oper_chwidth=1\n');original_hostapd=hostapd.read_bytes()
  (r/'phy').write_text(phy.replace('[153] (20.0 dBm)','[153] (disabled)') if mode=='reg-disabled' else phy)
  (r/'scan').write_text(scan+'BSS 02:00:00:00:01:03\n freq: 5805\n' if mode=='scan-partial' else scan)
  for n,mac in [('wlan0','02:00:00:00:00:01'),('wlan0-1','02:00:00:00:00:02'),('wlan0-2','02:00:00:00:00:03')]:
   p=r/'sys/class/net'/n;(p/'statistics').mkdir(parents=True)
   (p/'address').write_text(mac+'\n');(p/'flags').write_text('0x1002\n' if mode=='inactive-vap' and n=='wlan0-1' else '0x1003\n')
   for direction in ('rx','tx'):(p/'statistics'/f'{direction}_bytes').write_text('1000\n')
  if mode=='counter-error':(r/'sys/class/net/wlan0-1/statistics/rx_bytes').write_text('not-a-number\n')
  stub=r/'stub';stub.write_text('''#!/usr/bin/env python3
from pathlib import Path
import os,sys,json,time
r=Path(os.environ['ACS_TEST_ROOT']);mode=os.environ['ACS_TEST_MODE'];args=sys.argv[1:];name=Path(sys.argv[0]).name
with (r/'calls').open('a') as f:f.write(name+' '+' '.join(args)+'\\n')
if name=='sleep':
 if mode=='traffic-vap':(r/'sys/class/net/wlan0-1/statistics/rx_bytes').write_text('10000000\\n')
 if mode=='counter-reset':(r/'sys/class/net/wlan0-1/statistics/rx_bytes').write_text('0\\n')
 sys.exit(0)
if name=='iw':
 if args==['dev']:
  print('phy#0\\n Interface wlan0\\n  type AP\\n Interface wlan0-1\\n  type AP'+('\\n Interface wlan0-2\\n  type AP' if (r/'new-bss').exists() else ''));sys.exit(0)
 if args[0]=='phy':print((r/'phy').read_text());sys.exit(0)
 if args[-2:]==['station','dump']:
  if mode=='station-error':sys.exit(1)
  if mode in ('busy-vap','asleep-unknown') and args[1]=='wlan0-1':print('Station 02:00:00:00:00:03 (on wlan0-1)\\n  inactive time: 0 ms')
  sys.exit(0)
 if 'scan' in args:
  if mode=='new-bss':(r/'new-bss').touch()
  if mode=='scan-block':
   (r/'scan-started').touch();time.sleep(60)
  if mode=='scan-error':sys.exit(1)
  if mode=='scan-unsupported':print('Interface does not support scanning.');sys.exit(0)
  if mode=='scan-empty':sys.exit(0)
  if mode=='policy-changed':
   p=r/'run/router-mgmt/mgmtd/wireless/radio-r5.json';v=json.loads(p.read_text());v['channel']='36';p.write_text(json.dumps(v))
  print((r/'scan').read_text());sys.exit(0)
if name=='hostapd_cli':
 if args[-1]=='status':print('state=ENABLED\\nchannel=36\\nvht_oper_chwidth=1');sys.exit(0)
 if 'chan_switch' in args:
  if mode=='csa-error':sys.exit(1)
  print('FAIL' if mode=='csa-fail' else 'OK');sys.exit(0)
sys.exit(1)
''');stub.chmod(0o755)
  for name in ('iw','hostapd_cli','sleep'):(r/'bin'/name).symlink_to(stub)
  s=source.replace('/bin/busybox awk','awk').replace('/bin/busybox timeout -k 1','timeout --foreground -k 1').replace('/usr/libexec/wifi-acs.awk',str(parser)).replace('/usr/sbin/iw',str(r/'bin/iw'))
  for prefix in ('/sys/','/etc/','/run/'):s=s.replace(prefix,str(r)+prefix)
  script=r/'script';script.write_text(s)
  lock=None
  if mode=='lock-busy':
   import fcntl
   lock=(r/'run/router-mgmt/radio-control.lock').open('w');fcntl.flock(lock,fcntl.LOCK_EX)
  result=subprocess.run(['sh',str(script),'--once'],env={**os.environ,'PATH':str(r/'bin')+':'+os.environ['PATH'],'ACS_TEST_ROOT':str(r),'ACS_TEST_MODE':mode},capture_output=True,text=True,timeout=15)
  assert result.returncode==0,(mode,result.stderr,result.stdout)
  calls=(r/'calls').read_text() if (r/'calls').exists() else ''
  expected=mode.startswith('success') or mode=='inactive-vap'
  switched='hostapd_cli -i wlan0 chan_switch' in calls
  assert switched==expected if mode not in ('csa-fail','csa-error') else switched,(mode,calls,result.stdout,result.stderr)
  if expected:
   assert f'bandwidth={width}' in calls and 'scan freq ' in calls and 'passive' in calls
   centre={20:5745,40:5755,80:5775}[width]
   assert f'center_freq1={centre}' in calls
  if mode in ('manual','absent-policy','disabled-radio','busy-vap','asleep-unknown','station-error','counter-error','traffic-vap','counter-reset','malicious-config','invalid-scalar'):
   assert ' scan ' not in calls,(mode,calls)
  if mode in ('csa-fail','csa-error'):assert 'CSA rejected' in result.stdout
  assert config.read_bytes()==original_config and hostapd.read_bytes()==original_hostapd
  assert not (r/'INJECTED').exists()
  assert not list((r/'run').glob('wifi-acs.*'))
  if lock:lock.close()
  if mode=='success80':
   def children(pid):
    try:return [int(x) for x in Path(f'/proc/{pid}/task/{pid}/children').read_text().split()]
    except FileNotFoundError:return []
   def tree(pid):
    result=[]
    for child in children(pid):result += [child]+tree(child)
    return result
   def running(pid):
    try:return Path(f'/proc/{pid}/stat').read_text().split()[2] != 'Z'
    except FileNotFoundError:return False
   def idle_sleeping(pid):
    # mktemp, config parsing and logging also create short-lived children.
    # Only signal once the real interval sleep has taken over.
    for child in children(pid):
     try:
      if Path(f'/proc/{child}/comm').read_text().strip()=='sleep':return True
     except FileNotFoundError:pass
    return False
   for stop_phase in ('idle','scan'):
    config.write_text(original_config.decode().replace('ACS_ENABLE=1','ACS_ENABLE=0') if stop_phase=='idle' else original_config.decode())
    sleeper=r/'bin/sleep'
    sleeper.unlink()
    sleeper.symlink_to('/bin/sleep' if stop_phase=='idle' else stub)
    env={**os.environ,'PATH':str(r/'bin')+':'+os.environ['PATH'],'ACS_TEST_ROOT':str(r),'ACS_TEST_MODE':'scan-block'}
    process=subprocess.Popen(['sh',str(script)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
     if (stop_phase=='idle' and idle_sleeping(process.pid)) or (stop_phase=='scan' and (r/'scan-started').exists()):break
     assert process.poll() is None
     time.sleep(.01)
    else:raise AssertionError(('shutdown phase not reached',stop_phase))
    descendants=tree(process.pid)
    assert descendants
    started=time.monotonic();process.send_signal(signal.SIGTERM)
    out,err=process.communicate(timeout=3)
    assert process.returncode==0 and time.monotonic()-started<3,(stop_phase,out,err)
    for _ in range(100):
     if not any(running(pid) for pid in descendants):break
     time.sleep(.01)
    assert not any(running(pid) for pid in descendants),(stop_phase,descendants)
    assert not list((r/'run').glob('wifi-acs.*'))
print('PASS ACS: live-capability/DFS/width parsers and',len(cases),'inert scan/guard/CSA/persistence scenarios plus real idle/scan process-tree shutdown')
