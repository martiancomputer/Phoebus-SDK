/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../administration.c"
#include <assert.h>
#include "../ssh-policy.h"
int network_sqm_enabled(void){return 0;}
int policy_reconcile(void){return 0;}
int policy_interface_used(const char *p){(void)p;return 0;}
static struct json parse(const char *s){struct json j;assert(!json_parse(&j,s,strlen(s)));return j;}
static void dir(const char *s){char p[768];path_name(p,sizeof(p),s);assert(!mkdir(p,0700));}
int main(void){
 mgmt_test=true;char root[]="/tmp/mgmt-ssh-policy-XXXXXX";assert(mkdtemp(root));strcpy(mgmt_prefix,root);
 dir("/etc");dir("/transaction");dir("/home");dir("/home/admin");dir("/home/admin/.ssh");
 struct json policy=parse("{\"adminLifetime\":60,\"adminIdle\":0,\"rootLifetime\":15,\"rootIdle\":5,\"rootEnabled\":false,\"adminTailscale\":true,\"rootTailscale\":false}");
 assert(!sshpolicy_prepare(&policy,0,"router","/transaction"));assert(!sshpolicy_apply("router","/transaction",false));
 char result[8192];assert(sshpolicy_read("router",result,sizeof(result))>0);assert(strstr(result,"\"adminTailscale\":true"));assert(strstr(result,"\"rootTailscale\":false"));assert(!sshpolicy_apply("router","/transaction",true));
 policy=parse("{\"adminLifetime\":16,\"adminIdle\":0,\"rootLifetime\":15,\"rootIdle\":5,\"rootEnabled\":false,\"adminTailscale\":true,\"rootTailscale\":false}");assert(sshpolicy_prepare(&policy,0,"router","/transaction"));
 unsigned char binary[51]={0};binary[3]=11;memcpy(binary+4,"ssh-ed25519",11);binary[18]=32;memset(binary+19,1,32);
 char encoded[69],key[128],request[2048],canonical[1024],fp[64];EVP_EncodeBlock((unsigned char*)encoded,binary,51);snprintf(key,sizeof(key),"ssh-ed25519 %s",encoded);assert(validate_public_key(key,canonical,sizeof(canonical),fp)>0);
 assert(!platform_write("/home/admin/.ssh/authorized_keys",key,strlen(key),0600));
 assert(!select_key("",fp,canonical,sizeof(canonical)));
 snprintf(request,sizeof(request),"{\"action\":\"enroll\",\"publicKey\":\"%s\",\"label\":\"Synthetic device\",\"deviceIdentity\":\"Test inventory\"}",key);struct json j=parse(request);
 assert(!sshkey_prepare(&j,0,"admin","/transaction"));assert(!sshkey_apply("admin","/transaction",false));
 /* Refreshing an existing label must not fill the metadata file or
  * prevent later revocation. Current enrollment is not the event log. */
 for(int k=0;k<85;k++){
  assert(!sshkey_prepare(&j,0,"admin","/transaction"));
  assert(!sshkey_apply("admin","/transaction",false));
 }
 int length=settings_read_file("/etc/ssh-enrollment.json",result,sizeof(result));
 assert(length>0 && length<512);
 assert(sshkey_read("admin",result,sizeof(result))>0);assert(strstr(result,fp));assert(strstr(result,"Synthetic device"));assert(strstr(result,"Test inventory"));assert(strstr(result,"enrolledFrom"));assert(sshkey_read("root",result,sizeof(result))>0&&!strstr(result,fp));
 snprintf(request,sizeof(request),"{\"action\":\"revoke\",\"fingerprint\":\"%s\"}",fp);j=parse(request);assert(!sshkey_prepare(&j,0,"admin","/transaction"));assert(!sshkey_apply("admin","/transaction",false));assert(sshkey_read("admin",result,sizeof(result))>0&&!strstr(result,fp));assert(select_key("",fp,canonical,sizeof(canonical))<0);assert(!sshkey_apply("admin","/transaction",true));assert(sshkey_read("admin",result,sizeof(result))>0&&strstr(result,fp));
 j=parse("{\"action\":\"enroll\",\"publicKey\":\"bad\",\"label\":\"bad\"}");assert(sshkey_prepare(&j,0,"root","/transaction"));assert(ssh_diagnostic("sshterminate","../../1",result,sizeof(result))<0);
 puts(root);return 0;
}
