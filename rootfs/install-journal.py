"""Add local journal and DHCP notification hooks to the pinned BusyBox tree."""
from pathlib import Path
import shutil,sys
root=Path(sys.argv[1])
def insert(file,needle,extra):
    p=root/file
    s=p.read_text()
    if extra in s: return
    if s.count(needle)!=1: raise SystemExit(f"BusyBox source changed: {file}")
    p.write_text(s.replace(needle,extra+needle))
shutil.copyfile(Path(__file__).with_name('router-journal.h'),root/'sysklogd/router-journal.h')
insert('sysklogd/syslogd.c','#define DEBUG 0','#include "router-journal.h"\n')
insert('sysklogd/syslogd.c','\t\t\tlog_to_shmem(G.printbuf);','\t\t\trouter_journal(G.printbuf);\n')
insert('networking/udhcp/dhcpd.c','\tadd_lease(packet.chaddr, packet.yiaddr,\n',r'''	{
		char name[21] = {0};
		unsigned i, len = p_host_name ? (unsigned char)p_host_name[OPT_LEN - OPT_DATA] : 0;
		for (i = 0; i < len && i < sizeof(name)-1; ++i) {
			unsigned char ch = p_host_name[i];
			name[i] = (isalnum(ch) || ch == '-' || ch == '.' || ch == '_') ? ch : '_';
		}
		syslog(LOG_INFO,"router-event lease %02x:%02x:%02x:%02x:%02x:%02x %s %s",
			packet.chaddr[0],packet.chaddr[1],packet.chaddr[2],packet.chaddr[3],
			packet.chaddr[4],packet.chaddr[5],inet_ntoa((struct in_addr){.s_addr=packet.yiaddr}),name);
	}
''')
# A DISCOVER with option 50 must obey the same reservations as a pool walk.
insert('networking/udhcp/dhcpd.c','\t\t /* and the IP is in the lease range */',
       '\t\t && !is_nip_reserved_as_static(requested_nip)\n')
