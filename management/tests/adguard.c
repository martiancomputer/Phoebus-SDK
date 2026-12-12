/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../adguard.h"
#include <assert.h>
int network_sqm_enabled(void) { return 0; }
int policy_reconcile(void) { return 0; }
int policy_interface_used(const char *name) { (void)name; return 0; }
static void test_redaction(void) {
 const char *source="{\"upstream_dns\":[\"https://resolver.example/private-id\"],\"filters\":[{\"url\":\"https://filters.example/list?token=material\",\"name\":\"Example\"}],\"nested\":{\"private_key\":\"secret-material\",\"other\":\"tls://account.resolver.example\"},\"enabled\":true,\"count\":7,\"list\":[\"ordinary.example\",false]}";
 struct json json,public;struct buffer buffer;char out[8192];
 assert(!json_parse(&json,source,strlen(source)));
 buffer_init(&buffer,out,sizeof(out));assert(!agh_public_json(&json,0,&buffer));
 assert(!json_parse(&public,out,strlen(out)));
 assert(!strstr(out,"private-id")&&!strstr(out,"material")&&!strstr(out,"account.resolver"));
 assert(strstr(out,"ordinary.example")&&strstr(out,"Example")&&strstr(out,"true"));
}
static void test_untrusted_listener(void) {
 if(!geteuid())return;
 int listener=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener>=0);
 struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(3001)};
 address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(bind(listener,(struct sockaddr*)&address,sizeof(address))){close(listener);return;}
 assert(!listen(listener,1));mgmt_test=false;char out[32];
 assert(agh_http("/protection","{\"enabled\":false}",out,sizeof(out))<0);
 int peer=accept(listener,NULL,NULL);assert(peer>=0);char byte;
 assert(recv(peer,&byte,1,0)==0);close(peer);close(listener);mgmt_test=true;
}
static void test_large_snapshot(const char *root) {
 char path[768];const char *dirs[]={"/etc","/etc/adguard","/transaction"};
 for(size_t i=0;i<sizeof(dirs)/sizeof(*dirs);i++){path_name(path,sizeof(path),dirs[i]);assert(!mkdir(path,0700));}
 char *content=malloc(70001);assert(content);memset(content,'x',70000);content[70000]=0;
 assert(!platform_write(AGH_CONFIG,content,70000,0600));assert(!agh_snapshot("/transaction"));
 assert(!platform_write(AGH_CONFIG,"changed",7,0600));assert(!agh_restore("/transaction"));
 char *restored=malloc(70001);assert(restored);
 assert(settings_read_file(AGH_CONFIG,restored,70001)==70000);assert(!memcmp(content,restored,70000));
 free(content);free(restored);
 path_name(path,sizeof(path),AGH_CONFIG);assert(!unlink(path));
 path_name(path,sizeof(path),"/transaction/agh-config-large");assert(!unlink(path));
 for(int i=2;i>=0;i--){path_name(path,sizeof(path),dirs[i]);assert(!rmdir(path));}
 (void)root;
}
int main(void) {
 test_redaction();test_untrusted_listener();
 assert(!agh_endpoint("../../etc/shadow"));
 assert(!agh_endpoint("http://external.example/"));
 assert(agh_endpoint("status") && !agh_endpoint("dhcp")->post);
 char root[]="/tmp/mgmt-adguard-XXXXXX",path[768],out[8192];
 assert(mkdtemp(root));mgmt_test=true;strcpy(mgmt_prefix,root);
 /* This harness only validates rejected requests: no fixture directories or
  * engine socket are needed to reject unauthorized targets and bad input. */
 assert(adguard_read("other",out,sizeof(out))<0);
 assert(adguard_diagnostic("adguard-get","../../etc/passwd",out,sizeof(out))<0);
 const char *bad[]={"{\"action\":\"lifecycle\",\"enabled\":true,\"memoryMiB\":15,\"upstream\":\"resolver.example\"}","{\"action\":\"lifecycle\",\"enabled\":true,\"memoryMiB\":32,\"upstream\":\"bad;command\"}","{\"action\":\"dhcp\",\"body\":\"{}\"}","{\"action\":\"protection\",\"body\":\"not-json\"}","{\"action\":\"protection\",\"body\":\"{}\",\"url\":\"http://external.example\"}"};
 for(size_t i=0;i<sizeof(bad)/sizeof(*bad);i++){
  struct json json;assert(!json_parse(&json,bad[i],strlen(bad[i])));
  assert(adguard_prepare(&json,0,"router","/not-used")<0);
 }
 test_large_snapshot(root);
 path_name(path,sizeof(path),"/etc/adguard");(void)path;
 rmdir(root);return 0;
}
