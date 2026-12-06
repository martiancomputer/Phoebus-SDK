#!/usr/bin/env python3
"""Verify shared lookup backing preserves every variant and saves static bytes."""
from pathlib import Path
import collections
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

sdk = Path(__file__).resolve().parents[1]
radio = sdk / 'vendor/realtek-wireless/rtl8192cd'
compiler = os.environ.get('CC', 'cc')
cross = os.environ.get('CROSS_COMPILE', '')
pattern = re.compile(r'const char \*(array_mp_8192f_txpwr_lmt\w*)\[\] = \{(.*?)\n\};', re.S)
alias_pattern = re.compile(r'#if defined\(CONFIG_RTL9607C\) && defined\((CONFIG_\w+)\)\nextern __typeof__\((\w+)\) (\w+)\n    __attribute__\(\(alias\("\w+"\)\)\);\n#else\n(const char \*\w+\[\] = \{.*?\n\};)\n#endif', re.S)

def checked(command):
    return subprocess.check_output(command, text=True)

def static_size(path, prefix=''):
    lines = checked([prefix+'size', '-A', str(path)]).splitlines()
    # Include initialized bytes, excluding debug/symbol tables and code.
    return sum(int(fields[1]) for line in lines if (fields:=line.split()) and
               fields[0].startswith(('.data', '.rodata', '.sdata')))

source = (radio/'phydm/halrf/rtl8192f/halhwimg8192f_rf.c').read_text()
arrays = {m.group(1):m.group(0) for m in pattern.finditer(source)}
values = {m.group(1):tuple(re.findall(r'"(?:[^"\\]|\\.)*"',m.group(2)))
          for m in pattern.finditer(source)}
blocks = {m.group(3):m.group(0) for m in alias_pattern.finditer(source)}
aliases = {m.group(3):(m.group(2),m.group(1)) for m in alias_pattern.finditer(source)}
assert len(arrays)==33 and len(aliases)==31
for name,(target,_) in aliases.items():
    assert values[name]==values[target], f'{name}: alias content differs'
    assert len(values[name])==1764
# The initialized ELF pointer tables retain all variant names and consumers.
for root in [sdk.parent/'overlay/drivers/net/wireless/realtek/rtl8192cd']:
    if root.exists():
        overlay=(root/'phydm/halrf/rtl8192f/halhwimg8192f_rf.c').read_text()
        assert {m.group(3):m.group(0) for m in alias_pattern.finditer(overlay)}==blocks
        assert {m.group(1):tuple(re.findall(r'"(?:[^"\\]|\\.)*"',m.group(2)))
                for m in pattern.finditer(overlay)}==values


# Fast build admission check: aliases must never silently select changed data.
normal_fw = (radio/'data_rtl8192Ffw.c').read_text()
mp_fw = (radio/'data_rtl8192FfwMP.c').read_text()
firmware_bytes = lambda text: bytes(int(n,16) for n in re.findall(r'0x([0-9a-fA-F]{2})\b',text))
if firmware_bytes(normal_fw) != firmware_bytes(mp_fw) or len(firmware_bytes(normal_fw)) != 30602:
    raise SystemExit('Normal/MP firmware data differs; review shared backing before building')
if sys.argv[1:]:
    if sys.argv[1:] != ['--check-only']:
        raise SystemExit('usage: wireless-static-dedup.py [--check-only]')
    if len(arrays) != 33 or len(aliases) != 31:
        raise SystemExit('Unexpected TX-power variant inventory; review aliases')
    for name,(target,_) in aliases.items():
        if values[name] != values[target] or len(values[name]) != 1764:
            raise SystemExit('TX-power alias contents changed: '+name)
    print('PASS static wireless build admission: table aliases and normal/MP payload remain identical')
    raise SystemExit(0)


def macro(name):
    return 'CONFIG_8192F'+name.removeprefix('array_mp_8192f_txpwr_lmt').upper()

def table_unit(enabled, shared, main=False):
    definitions=['#include <assert.h>','#include <string.h>']
    for name in enabled: definitions.append('#define '+macro(name)+' 1')
    if shared: definitions.append('#define CONFIG_RTL9607C 1')
    for name,definition in arrays.items():
        definitions += ['#ifdef '+macro(name),blocks.get(name,definition),'#endif']
    if main:
        definitions.append('int main(void) {')
        for name,(target,_) in aliases.items():
            if name in enabled and target in enabled and shared:
                definitions.append(f'assert(&{name}[0]==&{target}[0]);')
        for name in enabled:
            definitions.append(f'assert(sizeof({name})/sizeof({name}[0])==1764);')
        definitions.append('return 0;}')
    return '\n'.join(definitions)+'\n'

with tempfile.TemporaryDirectory() as temporary:
    work=Path(temporary)
    enabled=list(arrays)
    for shared in [False,True]:
        path=work/('shared.c' if shared else 'baseline.c')
        path.write_text(table_unit(enabled,shared,main=True))
        exe=path.with_suffix('')
        subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',str(path),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    # Every individual type still builds without requiring another variant.
    # Also verify each canonical-disabled combination takes its original data.
    for chosen in [[name] for name in arrays]+[[n for n in arrays if n!=canonical]
            for canonical in {target for target,_ in aliases.values()}]:
        path=work/'subset.c';path.write_text(table_unit(chosen,True))
        subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-c',str(path),'-o',str(work/'subset.o')],check=True)
    if cross:
        sizes=[]
        for shared in [False,True]:
            path=work/'table.c';path.write_text(table_unit(enabled,shared))
            out=work/('shared.o' if shared else 'baseline.o')
            subprocess.run([cross+'gcc','-Os','-fmerge-constants','-c',str(path),'-o',str(out)],check=True)
            sizes.append(static_size(out,cross))
        assert sizes[0]-sizes[1]==31*1764*4,(sizes,'unexpected table saving')
        print('MIPS permanent table bytes removed:',sizes[0]-sizes[1])

    normal=(radio/'data_rtl8192Ffw.c').read_text()
    mp=(radio/'data_rtl8192FfwMP.c').read_text()
    data=lambda text:bytes(int(n,16) for n in re.findall(r'0x([0-9a-fA-F]{2})\b',text))
    assert data(normal)==data(mp) and len(data(normal))==30602
    assert hashlib.sha256(data(normal)).hexdigest()=='2e87d8747cc51e19c20e6dd956be579c25906a23094477597abd634c8eb3a56f'
    gen=(radio/'WlanHAL/RTL88XX/RTL8192F/Hal8192FGen.c').read_text()
    segment=gen[gen.index('#if  defined(WLAN_REG_FW_RAM_REFINE)'):gen.index('\n#else\n#include "../../../data_AGC_TAB_8192F.c"')]+'\n#endif\n'
    segment=segment.replace('../../../','')
    for name in ['data_rtl8192Ffw.c','data_rtl8192FfwMP.c']:shutil.copyfile(radio/name,work/name)
    fw_sizes=[]
    for shared in [False,True]:
        unit='typedef unsigned char u1Byte;\n#define CONFIG_WLAN_CONF_TXT_EXIST 0\n#define IS_EXIST_PCI 1\n'
        if shared:unit+='#define CONFIG_RTL9607C 1\n'
        path=work/'firmware.c';path.write_text(unit+segment)
        if cross:
            out=work/('firmware-shared.o' if shared else 'firmware-baseline.o')
            subprocess.run([cross+'gcc','-Os','-c',str(path),'-o',str(out)],check=True)
            fw_sizes.append(static_size(out,cross))
        path.write_text(unit+'#include <assert.h>\n#include <string.h>\n'+segment+'''
int main(void) {
 assert(data_rtl8192Ffw_end-data_rtl8192Ffw_start==30602);
 assert(data_rtl8192FfwMP_end-data_rtl8192FfwMP_start==30602);
 assert(!memcmp(data_rtl8192Ffw_start,data_rtl8192FfwMP_start,30602));
'''+('assert(data_rtl8192Ffw_start==data_rtl8192FfwMP_start);' if shared else '')+'return 0;}\n')
        subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',str(path),'-o',str(work/'fw-test')],check=True)
        subprocess.run([str(work/'fw-test')],check=True)
    if cross:
        assert fw_sizes[0]-fw_sizes[1]>=30602,fw_sizes
        print('MIPS permanent duplicate firmware bytes removed:',fw_sizes[0]-fw_sizes[1])
print('PASS: all 33 table variants and both firmware interfaces preserved; standalone subsets compile')
