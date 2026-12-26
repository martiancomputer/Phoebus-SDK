#!/usr/bin/env python3
"""Run production CPUFreq adapter against an isolated mock sysfs, never host clocks."""
from pathlib import Path
import os, subprocess, tempfile, json
src=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    policy=root/'sys/devices/system/cpu/cpufreq/policy0'
    clock=root/'sys/devices/system/clocksource/clocksource0/current_clocksource'
    temp=root/'sys/class/thermal/thermal_zone0/temp'
    for path in (policy,clock.parent,temp.parent,root/'transaction'):
        path.mkdir(parents=True)
    clock.write_text('realtek_otto_timer\n')
    temp.write_text('58000\n')
    boost=policy.parent/'boost'
    boost.write_text('0\n')
    for key,value in {'scaling_driver':'cpufreq-dt','related_cpus':'0 1 2 3',
            'scaling_governor':'userspace','scaling_available_governors':'userspace performance schedutil powersave',
            'scaling_available_frequencies':'900000 1200000 ','scaling_boost_frequencies':'1400000 ',
            'scaling_min_freq':'900000','scaling_max_freq':'1200000','scaling_setspeed':'900000'}.items():
        (policy/key).write_text(value+'\n')
    cur=policy/'scaling_cur_freq'
    os.link(policy/'scaling_setspeed',cur)
    (root/'test.c').write_text('''
#include "administration.c"
int policy_reconcile(void){return 0;}
int wireless_zone_network(const char *z,char *g,size_t n,unsigned *p){(void)z;(void)g;(void)n;(void)p;return -1;}
int main(int argc,char **argv) {
 if(argc!=4 || strlen(argv[1])>=sizeof(mgmt_prefix))return 2;
 strcpy(mgmt_prefix,argv[1]);mgmt_test=true;
 char out[1024];
 if(!strcmp(argv[2],"read")){
   if(performance_read("router",out,sizeof(out))<0)return 2;
   puts(out);return 0;
 }
 if(!strcmp(argv[2],"revert"))return performance_apply("router","/transaction",true)!=0;
 struct json j;mgmt_boot_restore=!strcmp(argv[2],"boot");
 if(json_parse(&j,argv[3],strlen(argv[3])))return 2;
 return performance_prepare(&j,0,"router","/transaction")||performance_apply("router","/transaction",false);
}
''')
    exe=root/'test'
    subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-DMGMT_TEST','-D_FILE_OFFSET_BITS=64',
                    '-D_TIME_BITS=64','-I',src,'-Werror','-Wall','-Wextra','-ffunction-sections',
                    '-fdata-sections','-Wl,--gc-sections','-fsanitize=address,undefined',root/'test.c',
                    src/'platform.c',src/'settings.c',src/'config-store.c',src/'common.c','-lcrypto','-o',exe],check=True)
    def test(khz=0,gov='userspace',turbo=False,action='set',ok=True,checked=False):
        r=subprocess.run([exe,root,action,json.dumps(dict(frequencyKhz=khz,governor=gov,boost=turbo,timingValidated=checked))],text=True,stdout=subprocess.PIPE)
        assert r.returncode==(0 if ok else 1),(action,gov,khz,r.returncode)
        if action=='read':return json.loads(r.stdout)
    state=test(action='read')
    assert state['frequencyKhz']==900000 and state['frequencies']==[900000,1200000] and state['turboAvailable']
    test(1200000)
    assert int(cur.read_text())==1200000
    test(action='revert')
    assert int(cur.read_text())==900000
    assert not state['superBoostAvailable']
    test(1600000,turbo=True,ok=False)
    (policy/'scaling_boost_frequencies').write_text('1400000 1600000 ')
    assert test(action='read')['superBoostAvailable']
    test(1600000,ok=False)
    test(1600000,turbo=True,action='boot',ok=False)
    test(1500000,turbo=True,ok=False)
    test(1650000,turbo=True,ok=False)
    test(1600000,gov='performance',turbo=True,ok=False)
    test(1600000,gov='performance',checked=True,ok=False)
    test(1600000,gov='performance',turbo=True,checked=True,action='boot',ok=False)
    test(1600000,gov='schedutil',turbo=True,checked=True,ok=False)
    temp.write_text('67000\n')
    test(1600000,gov='performance',turbo=True,checked=True,ok=False)
    temp.write_text('58000\n')
    test(gov='performance',checked=True)
    test(1600000,gov='performance',turbo=True,checked=True)
    state=test(action='read')
    assert state['governor']=='performance' and state['boost']
    assert state['frequencyKhz']==state['maxKhz']==int(cur.read_text())==1600000
    test(1400000,gov='performance',turbo=True,checked=True)
    assert int(cur.read_text())==1400000
    test(action='revert')
    assert test(action='read')['governor']=='performance' and int(cur.read_text())==1600000
    test(gov='performance',checked=True)
    assert int(boost.read_text())==0 and test(action='read')['maxKhz']==1200000
    test(900000)
    test(1400000,ok=False)
    test(1400000,turbo=True,action='boot',ok=False)
    test(1400000,turbo=True)
    assert int(boost.read_text())==1 and int(cur.read_text())==1400000
    assert test(action='read')['maxKhz']==1400000
    test(1600000,turbo=True)
    assert int(cur.read_text())==1600000 and test(action='read')['maxKhz']==1600000
    test(action='revert')
    assert int(cur.read_text())==1400000 and test(action='read')['maxKhz']==1400000
    test(1600000,turbo=True)
    test(1400000,turbo=True)
    assert int(cur.read_text())==1400000 and test(action='read')['maxKhz']==1400000
    test(900000)
    assert test(action='read')['maxKhz']==1200000 and int(boost.read_text())==0
    temp.write_text('67000\n')
    test(1600000,turbo=True,ok=False)
    temp.write_text('58000\n')
    test(1600000,turbo=True)
    test(action='revert')
    assert int(boost.read_text())==0 and int(cur.read_text())==900000
    test(gov='schedutil',ok=False)
    test(gov='schedutil',checked=True)
    assert test(action='read')['governor']=='schedutil'
    test(action='revert')
    test(gov='not-a-governor',ok=False)
    test(950000,ok=False)
    temp.write_text('70000\n')
    test(1200000,ok=False)
    test(gov='performance',checked=True,ok=False)
    test(900000)
    temp.write_text('52000\n')
    clock.write_text('other\n')
    test(1200000,ok=False)
    clock.write_text('realtek_otto_timer\n')
    cur.unlink()
    cur.write_text('900000\n')
    test(1200000,ok=False)
    test(action='revert')
    (policy/'related_cpus').write_text('0 1\n')
    assert not test(action='read')['available']
print('PASS shared CPUFreq policy, selection, turbo opt-in, thermal/LX guards, readback and rollback')
