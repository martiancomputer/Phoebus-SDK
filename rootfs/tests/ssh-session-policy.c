/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
struct {int sock_in;struct {char *pw_name;unsigned pw_uid;}authstate;}ses;
static time_t test_clock;
static jmp_buf disconnected;
static char reason[128];
static time_t monotonic_now(void){return test_clock;}
static void dropbear_log(int priority,const char *format,...){(void)priority;(void)format;}
static void dropbear_close(const char *message){snprintf(reason,sizeof(reason),"%s",message);longjmp(disconnected,1);}
static void dropbear_exit(const char *message){dropbear_close(message);}
static void get_socket_address(int fd,char **a,char **b,char **host,char **port,int name){(void)fd;(void)a;(void)b;(void)port;(void)name;*host=strdup("192.0.2.1");}
#define m_free free
#include "../dropbear-phoebus.h"
int main(void){
 ses.authstate.pw_name="admin";ph_started=ph_activity=100;ph_written=100;ph_lifetime=15;ph_idle=5;test_clock=399;
 phoebus_ssh_tick();
 test_clock=400;
 if(!setjmp(disconnected)){phoebus_ssh_tick();assert(0);}assert(strstr(reason,"idle"));
 /* Only application activity calls this hook; transport keepalives do not. */
 test_clock=390;phoebus_ssh_activity();test_clock=400;phoebus_ssh_tick();assert(ph_activity==390);
 ph_idle=0;test_clock=1000;
 if(!setjmp(disconnected)){phoebus_ssh_tick();assert(0);}assert(strstr(reason,"absolute"));
 assert(ph_started==100);assert(!strcmp(ph_fingerprint,"unavailable"));
 puts("SSH absolute/idle expiry and application activity tests passed");return 0;
}
