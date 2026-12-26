#!/usr/bin/env python3
"""Run the patched BusyBox ID policy with simulated credentials and syscall failures."""
import subprocess,sys,tempfile
from pathlib import Path
s=(Path(sys.argv[1])/'libbb/appletlib.c').read_text()
policy=s[s.index('static void router_drop_ids(void)'):s.index('# else\n#  define check_suid(x)')]
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <string.h>
#include <setjmp.h>
#include <sys/stat.h>
#include <sys/types.h>
static uid_t ruid, effective, saved;
static gid_t group, saved_group;
static int fail, suid_cfg_readable;
static const char *applet_name;
static jmp_buf stop;
#define ENABLE_FEATURE_SUID_CONFIG 1
#define ENABLE_FEATURE_SUID_CONFIG_QUIET 1
#define APPLET_SUID(n) (n)
#define BB_SUID_DROP 0
#define BB_SUID_REQUIRE 1
#define BB_SUID_MAYBE 2
#define setgid(x) setresgid(x,x,x)
#define setuid(x) setresuid(x,x,x)
#define getuid() ruid
#define getgid() 1000
#define geteuid() effective
#define ingroup(a,b) 0
#define llist_free(a,b) ((void)0)
#define bb_simple_perror_msg_and_die(m) longjmp(stop,2)
#define bb_simple_error_msg_and_die(m) longjmp(stop,1)
struct suid_config_t {
 struct suid_config_t *m_next;
 struct {uid_t uid;gid_t gid;} m_ugid;
 int m_applet;
 mode_t m_mode;
};
static struct suid_config_t *suid_config;
static int setresgid(gid_t r,gid_t e,gid_t s){
 if(fail==1)return -1;
 group=e; saved_group=s;return 0;
}
static int setresuid(uid_t r,uid_t e,uid_t s){
 if(fail==2)return -1;
 effective=e;saved=s;return 0;
}
'''
post=r'''
static int invoke(int cls) {
 int result=setjmp(stop);
 if(!result)check_suid(cls);
 return result;
}
int main(void){
 const char *names[]={"su","passwd","ping","ping6","traceroute","traceroute6",
                      "login","crontab","vlock","wall","findfs","mount","sh"};
 for(int i=0;i<13;i++){
  int cls=(i<2||(i>=6&&i<10))?1:i==12?0:2;
  static struct suid_config_t rule; rule.m_applet=cls; rule.m_mode=S_ISUID|0755;
  suid_config=&rule;applet_name=names[i];
  for(int user=0;user<3;user++)for(int cfg=0;cfg<2;cfg++){
   ruid=user==0?0:user==1?1000:2104;
   effective=saved=group=saved_group=0;
   suid_cfg_readable=cfg;
   bool elevated=!user||(user==1&&i<6);
   assert(invoke(cls)==(!elevated&&cls==1));
   assert(effective==(elevated?0:ruid)&&effective==saved);
   if(!elevated)assert(group==1000&&saved_group==1000);
  }
 }
 applet_name="sh";ruid=1000;
 for(fail=1;fail<=2;fail++)assert(invoke(0)==2);
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    exe=Path(d)/'test'
    subprocess.run(['cc','-Werror','-Wall','-x','c','-','-o',exe],
                   input=pre+policy+post,text=True,check=True)
    subprocess.run([exe],check=True)
print('PASS BusyBox simulated admin, root and service IDs, with/without policy, saved IDs and drop failures')
