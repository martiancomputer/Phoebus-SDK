/* SPDX-License-Identifier: GPL-2.0-or-later */
/* All files are synthetic. MGMT_TEST never launches platform commands. */
#include "../administration.c"
#include "../vpn.h"
#include <assert.h>
int policy_reconcile(void) { return 0; }
int policy_interface_used(const char *interface) { (void)interface;return 0; }
static struct json parsed(const char *text) {
  struct json json;
  assert(!json_parse(&json, text, strlen(text)));
  return json;
}
static void test_directory(const char *path) {
  char full[768];
  path_name(full, sizeof(full), path);
  assert(!mkdir(full, 0700));
}
static void test_file(const char *path, const char *value) {
  assert(!platform_write(path, value, strlen(value), 0600));
}
static void system_test(const char *transaction) {
  struct json json =
      parsed("{\"hostname\":\"test-router\",\"ntpHost\":\"time.example.test\","
             "\"ntp\":true,\"timezone\":\"UTC\"}");
  assert(!system_prepare(&json, 0, "router", transaction));
  assert(!system_apply("router", transaction, false));
  char data[1024];
  assert(settings_read_file("/etc/hostname", data, sizeof(data)) > 0);
  assert(!strcmp(data, "test-router"));
  assert(!system_apply("router", transaction, true));
  assert(settings_read_file("/etc/hostname", data, sizeof(data)) > 0);
  assert(!strcmp(data, "original-router\n"));
  json = parsed("{\"hostname\":\"bad;cmd\",\"ntpHost\":\"time.example.test\","
                "\"ntp\":true,\"timezone\":\"UTC\"}");
  assert(system_prepare(&json, 0, "router", transaction));
  json = parsed("{\"hostname\":\"test-router\",\"ntpHost\":\"time.example."
                "test\",\"ntp\":true,\"timezone\":\"../../etc/shadow\"}");
  assert(system_prepare(&json, 0, "router", transaction));
  json = parsed("{\"hostname\":\"test-router\",\"ntpHost\":\"time.example."
                "test\",\"ntp\":true,\"timezone\":\"UTC\",\"command\":\"id\"}");
  assert(system_prepare(&json, 0, "router", transaction));
}
static void led_test(const char *transaction) {
  struct json json =
      parsed("{\"ledMode\":\"breathing\",\"buttonMode\":\"disabled\"}");
  assert(!leds_prepare(&json, 0, "router", transaction));
  assert(!leds_apply("router", transaction, false));
  char data[8192];
  assert(settings_read_file("/etc/phoebus/gpio.conf", data, sizeof(data)) > 0);
  assert(strstr(data, "mode = breathing\n"));
  assert(!leds_apply("router", transaction, true));
  assert(settings_read_file("/etc/phoebus/gpio.conf", data, sizeof(data)) > 0);
  assert(!strcmp(data, "[general]\nbrightness = 255\n"));
  json = parsed("{\"ledMode\":\"breathing\",\"buttonMode\":\"wifi\"}");
  assert(leds_prepare(&json, 0, "router", transaction));
}
static void key_test(void) {
  unsigned char binary[51] = {0};
  binary[3] = 11;
  memcpy(binary + 4, "ssh-ed25519", 11);
  binary[18] = 32;
  memset(binary + 19, 1, 32);
  char encoded[69], public_key[100], canonical[1024], fingerprint[64];
  EVP_EncodeBlock((unsigned char *)encoded, binary, sizeof(binary));
  snprintf(public_key, sizeof(public_key), "ssh-ed25519 %s", encoded);
  assert(validate_public_key(public_key, canonical, sizeof(canonical),
                             fingerprint) > 0);
  assert(!strncmp(fingerprint, "SHA256:", 7));
  assert(!select_key(public_key, fingerprint, canonical, sizeof(canonical)));
  char request[1024];
  struct buffer buffer;
  buffer_init(&buffer, request, sizeof(request));
  buffer_printf(&buffer, "{\"action\":\"create\",\"leaseDuration\":5,"
                         "\"leaseUser\":\"admin\",\"keyFingerprint\":");
  buffer_string(&buffer, fingerprint);
  buffer_printf(&buffer, ",\"publicKey\":");
  buffer_string(&buffer, public_key);
  buffer_printf(&buffer, "}");
  assert(!buffer.failed);
  struct json json = parsed(request);
  assert(!lease_prepare(&json, 0, "ssh-lease0", "/transaction"));
  assert(!lease_apply("ssh-lease0", "/transaction", false));
  char public_path[256], full[768];
  lease_path(public_path, sizeof(public_path), "ssh-lease0",
             "keys/authorized_keys");
  path_name(full, sizeof(full), public_path);
  struct stat st;
  assert(!stat(full, &st) && (st.st_mode & 0777) == 0644);
  assert(lease_read("all", request, sizeof(request)) > 0);
  assert(strstr(request, "\"remaining_ms\":"));
  assert(!lease_apply("ssh-lease0", "/transaction", true));
  assert(stat(full, &st) && errno == ENOENT);
  assert(select_key(public_key, "SHA256:wrong", canonical, sizeof(canonical)));
  public_key[20] = ';';
  assert(validate_public_key(public_key, canonical, sizeof(canonical),
                             fingerprint) < 0);
  assert(!lease_target("ssh-lease4"));
  assert(!lease_target("ssh-lease0/../../etc/shadow"));
}
static void service_test(const char *transaction) {
  struct json json = parsed("{\"enabled\":false}");
  assert(!service_prepare(&json, 0, "gpio-daemon", transaction));
  assert(!service_apply("gpio-daemon", transaction, false));
  assert(!service_apply("gpio-daemon", transaction, true));
  assert(service_prepare(&json, 0, "dropbear", transaction));
  json = parsed("{\"enabled\":false,\"command\":\"id\"}");
  assert(service_prepare(&json, 0, "gpio-daemon", transaction));
}
static void vpn_test(const char *transaction) {
  const struct settings_adapter *adapter = &vpn_adapters[0];
  char output[4096];
  assert(adapter->read("all", output, sizeof(output)) > 0);
  assert(strstr(output, "\"profiles\":[]"));
  struct json json = parsed("{\"action\":\"configure\",\"enabled\":true,"
                            "\"port\":51820,\"address\":\"192.0.2.1/24\"}");
  assert(!adapter->prepare(&json, 0, "server", transaction));
  assert(!adapter->apply("server", transaction, false));
  assert(adapter->read("server", output, sizeof(output)) > 0);
  assert(strstr(output, "\"enabled\":true"));
  assert(!strstr(output, "PrivateKey"));
  assert(!strstr(output, "PresharedKey"));
  assert(!adapter->apply("server", transaction, true));
  json = parsed("{\"action\":\"configure\",\"enabled\":true,\"port\":51820,"
                "\"address\":\";id\"}");
  assert(adapter->prepare(&json, 0, "server", transaction));
  json =
      parsed("{\"action\":\"import\",\"name\":\"fixture\",\"enabled\":true,"
             "\"config\":\"[Interface]\\nPostUp = touch /tmp/forbidden\\n\"}");
  assert(adapter->prepare(&json, 0, "wg-ui0", transaction));
  unsigned char raw[32];
  char private_key[45], public_key[45], config[1024], request[2048];
  memset(raw, 1, sizeof(raw));
  EVP_EncodeBlock((unsigned char *)private_key, raw, sizeof(raw));
  memset(raw, 2, sizeof(raw));
  EVP_EncodeBlock((unsigned char *)public_key, raw, sizeof(raw));
  snprintf(config, sizeof(config),
           "[Interface]\nPrivateKey = %s\nAddress = 192.0.2.2/24\nDNS = "
           "192.0.2.53\n[Peer]\nPublicKey = %s\nAllowedIPs = 198.51.100.0/24, "
           "203.0.113.0/24\nEndpoint = 192.0.2.1:51820\n",
           private_key, public_key);
  struct buffer buffer;
  buffer_init(&buffer, request, sizeof(request));
  buffer_printf(&buffer, "{\"action\":\"import\",\"name\":\"fixture\","
                         "\"enabled\":true,\"config\":");
  buffer_string(&buffer, config);
  buffer_printf(&buffer, "}");
  assert(!buffer.failed);
  json = parsed(request);
  assert(!adapter->prepare(&json, 0, "wg-ui0", transaction));
  assert(!adapter->apply("wg-ui0", transaction, false));
  assert(settings_read_file(RUNTIME "/mgmtd/vpn/wg-ui0.conf", output,
                            sizeof(output)) > 0);
  assert(strstr(output, "FwMark=524288\n"));
  assert(wg_profile_enabled("wg-ui0"));
  assert(wg_allowed_prefixes("wg-ui0", output, sizeof(output)) > 0);
  assert(strstr(output, "198.51.100.0/24"));
  assert(strstr(output, "203.0.113.0/24"));
  assert(adapter->read("wg-ui0", output, sizeof(output)) > 0);
  assert(!strstr(output, private_key));
  assert(!adapter->apply("wg-ui0", transaction, true));
}
int main(void) {
  mgmt_test = true;
  char root[] = "/tmp/mgmt-administration-XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  test_directory("/run");
  test_directory(RUNTIME);
  test_directory(RUNTIME "/mgmtd");
  test_directory("/etc");
  test_directory("/etc/phoebus");
  test_directory("/transaction");
  char response[8192], cursor[64], chunk[3600];
  memset(chunk, 'a', sizeof(chunk)-1);
  chunk[sizeof(chunk)-1] = 0;
  test_file("/run/router-boot",chunk);
  assert(journal_page(false,"start",response,sizeof(response)) > 0);
  struct json page = parsed(response);
  assert(json_string(&page,json_get(&page,0,"cursor"),cursor,sizeof(cursor)) > 0);
  assert(strstr(response,"\"more\":true"));
  assert(journal_page(false,cursor,response,sizeof(response)) > 0);
  assert(strstr(response,"\"more\":false"));
  assert(journal_page(false,"../../etc/shadow",response,sizeof(response)) < 0);
  assert(journal_page(false,"0.1.1",response,sizeof(response)) > 0);
  assert(strstr(response,"\"reset\":true"));
  test_directory("/run/service");
  test_directory("/run/service/example");
  test_directory("/run/service/example/supervise");
  unsigned char status[35]={0};
  status[31]=42;
  assert(!platform_write("/run/service/example/supervise/status",status,sizeof(status),0600));
  assert(supervised_services(response,sizeof(response))>0 && strstr(response,"\"pid\":42"));
  assert(strstr(response,"\"status\":\"running\""));
  test_file("/etc/hostname", "original-router\n");
  test_file("/etc/phoebus/gpio.conf", "[general]\nbrightness = 255\n");
  struct json recovery=parsed("{\"seconds\":600}");
  assert(!recovery_prepare(&recovery,0,"router","/transaction"));
  assert(!recovery_apply("router","/transaction",false)&&confirmation_seconds()==600);
  assert(!recovery_apply("router","/transaction",true)&&confirmation_seconds()==90);
  recovery=parsed("{\"seconds\":1}");
  assert(recovery_prepare(&recovery,0,"router","/transaction"));
  recovery=parsed("{\"seconds\":601}");
  assert(recovery_prepare(&recovery,0,"router","/transaction"));
  recovery=parsed("{\"seconds\":0}");
  assert(!recovery_prepare(&recovery,0,"router","/transaction"));
  assert(!recovery_apply("router","/transaction",false)&&confirmation_seconds()==0);
  assert(!recovery_apply("router","/transaction",true)&&confirmation_seconds()==90);
  system_test("/transaction");
  led_test("/transaction");
  key_test();
  service_test("/transaction");
  test_file("/etc/udhcpd.conf", "option router 198.18.0.1\noption subnet 255.255.255.0\n");
  vpn_test("/transaction");
  test_file("/etc/udhcpd.conf", "start 198.18.0.100\nend 198.18.0.150\noption router 198.18.0.1\noption subnet 255.255.255.0\n");
  const char *profile="{\"enabled\":true,\"inbound\":false,\"responder\":false,"
    "\"peer\":\"192.0.2.1\",\"remote\":\"198.18.1.0/24\",\"localId\":\"home.example\","
    "\"remoteId\":\"peer.example\",\"auth\":\"psk\",\"password\":\"%s\"}";
  char fixture[65];
  memset(fixture,'z',64); fixture[64]=0;
  snprintf(response,sizeof(response),profile,"short");
  struct json op=parsed(response);
  assert(ike_prepare(&op,0,"router","/transaction")<0);
  snprintf(response,sizeof(response),profile,fixture);
  op=parsed(response);
  assert(!ike_prepare(&op,0,"router","/transaction"));
  assert(!ike_apply("router","/transaction",false));
  assert(ike_read("router",response,sizeof(response))>0);
  assert(!strstr(response,fixture)&&strstr(response,"\"hasKey\":true"));
  assert(settings_read_file(IKE_CONF "/swanctl.conf",response,sizeof(response))>0);
  assert(strstr(response,"if_id_out = 167")&&strstr(response,"local_ts = 198.18.0.0/24"));
  assert(!strstr(response,fixture));
  assert(!ike_apply("router","/transaction",true));
  assert(ike_read("router",response,sizeof(response))>0 && strstr(response,"\"enabled\":false"));
  snprintf(response,sizeof(response),profile,fixture);
  char *net=strstr(response,"198.18.1.0");
  assert(net); net[7]='0';
  op=parsed(response);
  assert(ike_prepare(&op,0,"router","/transaction")<0);

  puts(root);
  return 0;
}
