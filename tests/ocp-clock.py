#!/usr/bin/env python3
"""Exercise production clock operations against bounded fake MMIO, never hardware."""
from pathlib import Path
import re
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] /
          'vendor/platform/drivers/clk/realtek/rtk-clk-apro-ocp.c').read_text()

def function(name):
    match = re.search(r'^static (?:unsigned long|long|int) ' + name + r'\(', source, re.M)
    if not match:
        raise RuntimeError(name)
    start = source.index('{', match.start())
    end, depth = start + 1, 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end]

prefix = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <limits.h>
typedef uint32_t u32;
struct clk_hw { int unused; };
struct clk_rate_request { unsigned long rate, min_rate, max_rate; };
static u32 regs[3];
static bool ready, fail_write;
static unsigned writes,fail_at;
static bool locked;
static void usleep_range(unsigned lo,unsigned hi){assert(!locked&&hi>lo);assert(lo==5000||lo==35000);}
static u32 __raw_readl(void *p) {
 uintptr_t a=(uintptr_t)p;
 if(a==0xb8000200) return regs[0];
 if(a==0xb800020c) return regs[1];
 assert(a==0xb8000380); return regs[2];
}
static void __raw_writel(u32 v,void *p) {
 assert((uintptr_t)p==0xb8000200); writes++;
 assert(locked);
 assert((v&~0x003f0000U)==(regs[0]&~0x003f0000U));
 if(!fail_write && writes!=fail_at) regs[0]=v;
}
static bool rtl9607c_lx_timing_ready(void) {return ready;}
#define BIT(n) (1U<<(n))
#define raw_spin_lock_irqsave(lock,flags) (assert(!locked),locked=true,(flags)=0)
#define raw_spin_unlock_irqrestore(lock,flags) (assert(locked),locked=false,(void)(flags))
#define wmb() ((void)0)
#define REG32(a) __raw_readl((void *)(uintptr_t)(a))
#define pr_info_once(...) ((void)0)
'''
checks = r'''
int main(void) {
 unsigned long rates[]={900000000,1200000000,1400000000,1600000000};
 regs[0]=0x80101e00;
 assert(ocp_set_rate(NULL,rates[1],0)==-EBUSY && writes==0);
 ready=true;
 assert(ocp_set_rate(NULL,1000000000,0)==-EINVAL && writes==0);
 struct clk_rate_request req={.rate=1000000000,.max_rate=ULONG_MAX};
 assert(ocp_determine_rate(NULL,&req)==-EINVAL);
 for(unsigned i=0;i<4;i++) {
  u32 before=regs[0];
  req.rate=rates[i];
  assert(ocp_determine_rate(NULL,&req)==0);
  assert(ocp_set_rate(NULL,rates[i],0)==0);
  assert((regs[0]&~0x003f0000U)==(before&~0x003f0000U));
  assert(ocp_recalc_rate(NULL,0)==rates[i]);
 }
 assert(regs[0]==0x801e1e00);
 unsigned begin=writes;
 assert(!ocp_set_rate(NULL,rates[0],0)&&regs[0]==0x80101e00&&writes-begin==7);
 fail_at=writes+4;
 assert(ocp_set_rate(NULL,rates[3],0)==-EIO&&regs[0]==0x80101e00);
 fail_at=0;
 assert(!ocp_set_rate(NULL,rates[3],0));
 assert(ocp_set_rate(NULL,1650000000,0)==-EINVAL);
 assert(ocp_set_rate(NULL,1500000000,0)==-EINVAL);
 unsigned before_writes=writes;
 regs[1]=BIT(18);
 assert(ocp_set_rate(NULL,rates[0],0)==-EOPNOTSUPP && writes==before_writes);
 regs[1]=0;regs[2]=1;
 assert(ocp_set_rate(NULL,rates[0],0)==-EOPNOTSUPP && writes==before_writes);
 regs[2]=0;u32 before=regs[0];fail_write=true;
 assert(ocp_set_rate(NULL,rates[0],0)==-EIO);
 assert(regs[0]==before);
 puts("PASS production CCF rate admission, selectors, field preservation and failed-write recovery");
}
'''
with tempfile.TemporaryDirectory(prefix='ocp-clock-') as tmp:
    c = Path(tmp)/'test.c'
    exe = Path(tmp)/'test'
    prom = (Path(__file__).resolve().parents[1] /
            'vendor/platform/arch/mips/rtl9607c/prom.c').read_text()
    start = prom.index('uint32_t\npll_ocp_freq_mhz(void)')
    getter = prom[start:prom.index('\nvoid __init prom_free_prom_memory', start)]
    c.write_text(prefix + getter + '\n'.join(function(n) for n in
                 ('ocp_recalc_rate', 'ocp_rate_allowed', 'ocp_determine_rate', 'ocp_select', 'ocp_set_rate')) + checks)
    subprocess.run(['cc','-O1','-g','-Wall','-Wextra','-Werror',
                    '-Wno-unused-parameter','-fsanitize=address,undefined',
                    str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
