#!/usr/bin/env python3
"""Regression-test production VHT NSS downshift/restoration without hardware."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root/'vendor/realtek-wireless/g6_wifi_driver/core/rtw_vht.c').read_text()

def function(name):
    match = re.search(r'^(?:u8\s+|void\s+)' + name + r'\(', source, re.M)
    assert match, name
    start = source.index('{', match.start())
    depth = 1
    end = start + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end]

prefix = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
typedef unsigned char u8;
struct vht_priv { u8 vht_option, vht_mcs_map[2], vht_cap[32]; };
struct mlme_priv { struct vht_priv vhtpriv; };
struct registry_priv { int unused; };
struct phl_sta { struct { int bw; } chandef; };
struct sta_info { struct vht_priv vhtpriv; struct phl_sta *phl_sta; };
typedef struct { struct mlme_priv mlmepriv; struct registry_priv registry; u8 tx_nss; } _adapter;
#define _TRUE 1
#define _FALSE 0
#define adapter_to_regsty(a) (&(a)->registry)
#define adapter_to_dvobj(a) (a)
#define GET_HAL_TX_NSS(a) ((a)->tx_nss)
#define GET_VHT_OPERATING_MODE_FIELD_CHNL_WIDTH(p) (*(p)&3)
#define GET_VHT_OPERATING_MODE_FIELD_RX_NSS(p) ((*(p)>>4)&7)
#define GET_VHT_CAPABILITY_ELE_RX_MCS(p) ((p)+4)
#define rtw_min(a,b) ((a)<(b)?(a):(b))
#define REGSTY_IS_BW_5G_SUPPORT(r,b) ((void)(r),(void)(b),1)
#define rtw_hw_is_band_support(a,b) ((void)(a),(void)(b),1)
#define _rtw_memcpy memcpy
static void update_sta_ra_info(_adapter *a, struct sta_info *s) { (void)a; (void)s; }
static void rtw_dm_ra_mask_wk_cmd(_adapter *a,u8 *s) { (void)a; (void)s; }
'''
test = r'''
int main(void) {
 _adapter a={.tx_nss=2,.mlmepriv.vhtpriv.vht_option=1};
 struct phl_sta phl={.chandef.bw=2}; struct sta_info s={.phl_sta=&phl};
 u8 one=0x02, two=0x12;
 s.vhtpriv.vht_cap[4]=s.vhtpriv.vht_mcs_map[0]=0xfa;
 s.vhtpriv.vht_cap[5]=s.vhtpriv.vht_mcs_map[1]=0xff;
 rtw_process_vht_op_mode_notify(&a,&one,&s);
 assert(rtw_vht_mcsmap_to_nss(s.vhtpriv.vht_mcs_map)==1);
 rtw_process_vht_op_mode_notify(&a,&two,&s);
 assert(rtw_vht_mcsmap_to_nss(s.vhtpriv.vht_mcs_map)==2);
 /* Neither a 1SS association nor a 1SS AP can be upgraded by a notification. */
 s.vhtpriv.vht_cap[4]=0xfe;
 rtw_process_vht_op_mode_notify(&a,&one,&s);
 rtw_process_vht_op_mode_notify(&a,&two,&s);
 assert(rtw_vht_mcsmap_to_nss(s.vhtpriv.vht_mcs_map)==1);
 s.vhtpriv.vht_cap[4]=0xfa; a.tx_nss=1;
 rtw_process_vht_op_mode_notify(&a,&two,&s);
 assert(rtw_vht_mcsmap_to_nss(s.vhtpriv.vht_mcs_map)==1);
 puts("Production VHT NSS restoration 2->1->2 and 1SS-capability limits passed");
}
'''
with tempfile.TemporaryDirectory(prefix='vht-nss-') as temp:
    c=Path(temp)/'test.c';exe=Path(temp)/'test'
    c.write_text(prefix+'\n'.join(function(n) for n in (
        'rtw_vht_mcsmap_to_nss','rtw_vht_nss_to_mcsmap','rtw_process_vht_op_mode_notify'))+test)
    subprocess.run(['cc','-O1','-g','-Wall','-Wextra','-Werror',
                    '-fsanitize=address,undefined',str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
