#!/usr/bin/env python3
"""Synthetic LAN inventory regression. No router or host network operations."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time

source = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='management-inventory-') as directory:
    root = Path(directory)
    def put(path, data):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())
    put('proc/net/arp', '''IP address HW type Flags HW address Mask Device
192.0.2.72 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.30 0x1 0x2 02:00:00:00:00:02 * br0
198.51.100.1 0x1 0x2 02:00:00:00:00:03 * eth0.8
192.0.2.40 0x1 0x0 02:00:00:00:00:04 * br0
''')
    put('sys/class/net/br0/brforward', b''.join(
        struct.pack('6sBBIBBH', bytes.fromhex(mac), port, 0, 0, 0, 0, 0)
        for mac, port in [('020000000001', 1), ('020000000002', 2)]))
    put('sys/class/net/br0/brif/wlan0/port_no', '0x1\n')
    put('sys/class/net/br0/brif/eth0.3/port_no', '0x2\n')
    def lease(seconds, ip, mac, name):
        import socket
        return struct.pack('!II6s20s2x', seconds,
            int.from_bytes(socket.inet_aton(ip), 'big'), bytes.fromhex(mac), name.encode())
    put('var/lib/misc/udhcpd.leases', struct.pack('!Q', int(time.time()) - 100) +
        lease(500, '192.0.2.10', '020000000001', 'test-phone') +
        lease(500, '192.0.2.20', '020000000001', 'test-phone') +
        lease(500, '192.0.2.50', '020000000005', 'test-phone') +
        lease(50, '192.0.2.60', '020000000006', 'expired'))
    put('proc/device-tree/model', b'Example board\0')
    put('proc/device-tree/compatible', b'example,soc\0')
    put('proc/rtl8686gmac/dev_port_mapping', 'port0 -> eth0.2\nport6 -> eth0.8\nport99 -> invalid\n')
    put('proc/fc/hw_dump/flow_statistic', ' >> Hw flow (dram) usage: 123\n >> Hw cache usage: 1st cache: 90  2nd cache: 2\n')
    put('sys/class/mtd/mtd0/name', 'boot\n')
    put('sys/class/mtd/mtd0/size', '1048576\n')
    put('sys/class/leds/power/brightness', '255\n')
    runner = root / 'runner.c'
    runner.write_text('''#include "common.h"
#include <stdio.h>
#include <string.h>
int inventory_json(char *, size_t);
int main(int argc,char **argv){char out[16384];if(argc!=2||strlen(argv[1])>=sizeof(mgmt_prefix))return 1;strcpy(mgmt_prefix,argv[1]);mgmt_test=true;if(inventory_json(out,sizeof(out))<0)return 2;puts(out);return 0;}
''')
    binary = root / 'inventory-test'
    subprocess.run(['cc', '-D_GNU_SOURCE', '-D_FILE_OFFSET_BITS=64', '-D_TIME_BITS=64',
                    '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                    '-I', str(source), str(runner), str(source/'inventory.c'),
                    str(source/'common.c'), str(source/'config-store.c'), '-lcrypto', '-o', str(binary)], check=True)
    result_all = json.loads(subprocess.check_output([str(binary), str(root)]))
    import platform
    hw=result_all['system']
    assert hw['kernel']==platform.release() and hw['architecture']==platform.machine()
    assert hw['board']=='Example board' and hw['compatible']=='example,soc'
    assert hw['ports']==[dict(interface='eth0.2',switch_port=0),dict(interface='eth0.8',switch_port=6)]
    assert hw['mtd']==[dict(name='boot',bytes=1048576)]
    assert hw['leds']==[dict(name='power',brightness=255)]
    assert result_all['flow_counters']==dict(hardware_flows=123,cache_entries=92)
    result = result_all['devices']
    items = {item['mac']: item for item in result['items']}
    assert len(items) == len(result['items']) == 3
    assert items['02:00:00:00:00:01']['ip'] == '192.0.2.20'
    assert items['02:00:00:00:00:01']['alternateIp'] == '192.0.2.72'
    assert items['02:00:00:00:00:01']['medium'] == 'wlan0'
    assert items['02:00:00:00:00:02']['medium'] == 'eth0.3'
    assert items['02:00:00:00:00:02']['current'] is True
    assert items['02:00:00:00:00:05']['current'] is False
    assert not result['truncated']
    print('PASS inventory: static LAN clients, DHCP merge, MAC deduplication, expired leases, cached identities, bridge port mapping and WAN exclusion')
