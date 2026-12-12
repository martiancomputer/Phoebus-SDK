/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Called only by the local syslogd writer. Preserve startup separately
 * from recent records and keep the BusyBox IPC ring for logread. */
#include <sys/vfs.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <strings.h>
#include <string.h>
#include <stdio.h>

struct router_segment {
	const char *path;
	int fd;
	off_t used;
};

static int router_append(struct router_segment *s, const char *old,
                         off_t limit, const char *line)
{
	size_t size = strlen(line);
	if (s->fd < 0) {
		struct stat st;
		struct statfs fs;
		int fd = open(s->path, O_WRONLY|O_APPEND|O_CLOEXEC|O_CREAT|O_NOFOLLOW|O_NONBLOCK, 0600);
		if (fd < 0) return -1;
		if (fstatfs(fd, &fs) || fs.f_type != 0x01021994 /* tmpfs */ ||
		    fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid || (st.st_mode & 077)) {
			close(fd);
			return -1;
		}
		s->fd = fd;
		s->used = st.st_size;
	}
	if (s->used >= limit) {
		if (!old) return 1;
		if (rename(s->path,old)) return -1;
		close(s->fd);
		s->fd = -1;
		return router_append(s, NULL, limit, line);
	}
	if (write(s->fd,line,size) != (ssize_t)size) {
		close(s->fd);
		s->fd = -1;
		return -1;
	}
	s->used += size;
	return 0;
}

static void router_journal(const char *message)
{
	static struct router_segment boot = {"/run/router-boot", -1, 0};
	static struct router_segment recent = {"/run/router-log", -1, 0};
	static struct router_segment events = {"/run/router-events", -1, 0};
	static const char *const sensitive[] = {
		"password","passphrase","secret","authorization","cookie","token",
		"private key","privatekey","preshared","psk=","authkey","keyid=",
		"login.tailscale.com/","bearer ","-----BEGIN","credentials=",
		"auth_url","key material","hexdump","//","passwd","api_key",NULL
	};
	const char *const *key;
	char line[2304];
	size_t i;
	for (key = sensitive; *key; key++)
		if (strcasestr(message,*key)) {
			/* Keep timestamp only. Never publish fragments of a secret. */
			snprintf(line,sizeof(line),"%.15s [sensitive record withheld]\n",message);
			break;
		}
	if (!*key) {
		for (i=0; message[i] && i<sizeof(line)-2; ++i) {
			unsigned char ch=message[i];
			line[i] = ch>=32 && ch<127 ? ch : ' ';
		}
		line[i++]='\n';
		line[i]=0;
	}
	if (router_append(&boot,NULL,256*1024,line))
		router_append(&recent,"/run/router-log.1",256*1024,line);
	if (strstr(line,"router-event ") || strstr(line,"AP-STA-CONNECTED ") ||
	    strstr(line,"AP-STA-DISCONNECTED "))
		router_append(&events,"/run/router-events.1",32768,line);
}
