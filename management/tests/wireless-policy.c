/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../policy.c"
#include "../wireless.c"
#include <assert.h>
#include <ftw.h>
#include <signal.h>
#include <sys/wait.h>

static unsigned assertions, commands;
static char filter4[32768], filter6[32768], nat4[32768], mangle4[32768],
    mangle6[2048], route_commands[16384];
static unsigned fail_restore;
static bool fail_channels;
static unsigned dns_restarts;
static bool cold_vap_check, cold_vap_created;
#define CHECK(x)                                                               \
  do {                                                                         \
    assertions++;                                                              \
    if (!(x)) {                                                                \
      fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #x);          \
      abort();                                                                 \
    }                                                                          \
  } while (0)
int platform_run(const char *const argv[], const char *input, size_t size,
                 char *output, size_t capacity, unsigned timeout) {
  (void)timeout;
  commands++;
  if (!strcmp(argv[0], "/bin/s6-svc") && argv[1] && argv[2] &&
      !strcmp(argv[2], "/run/service/dnsmasq")) dns_restarts++;
  if (strstr(argv[0], "tables-save"))
    return snprintf(output, capacity, "*filter\n-A FORWARD -j UI_MGMT_G\nCOMMIT\n");
  if (input && strstr(argv[0], "tables-restore") &&
      strstr(input, "-I FORWARD 2 -j UI_MGMT_F")) {
    CHECK(strstr(input, "-I INPUT 1 -j UI_MGMT_I"));
    return 0;
  }
  if (!strcmp(argv[0], "/usr/sbin/ip-full") && input && argv[2] &&
      !strcmp(argv[2], "-batch")) {
    size_t used = strlen(route_commands);
    CHECK(size < sizeof(route_commands) - used);
    memcpy(route_commands + used, input, size);
    route_commands[used + size] = 0;
  }
  if (cold_vap_check && !strcmp(argv[0], "/usr/sbin/iw") &&
      argv[1] && !strcmp(argv[1], "dev") && argv[3] &&
      !strcmp(argv[3], "interface") && argv[4] && !strcmp(argv[4], "add") &&
      argv[5] && !strcmp(argv[5], "wlan0-iot")) cold_vap_created = true;
  if (cold_vap_check && !strcmp(argv[0], "/usr/sbin/ip-full") &&
      argv[1] && !strcmp(argv[1], "link") && argv[4] &&
      !strcmp(argv[4], "wlan0-iot") && !cold_vap_created) return -1;
  if (input && strstr(input, "*mangle")) {
    bool ipv6 = strstr(argv[0], "ip6tables") != NULL;
    char *destination = ipv6 ? mangle6 : mangle4;
    size_t limit = ipv6 ? sizeof(mangle6) : sizeof(mangle4);
    CHECK(size < limit);
    memcpy(destination, input, size);
    destination[size] = 0;
  }
  if (!strcmp(argv[0], "/usr/sbin/iw") && argv[3] && !strcmp(argv[3], "set") &&
      argv[4] && !strcmp(argv[4], "txpower"))
    CHECK(false);
  output[0] = 0;
  if (!strcmp(argv[0], "/bin/busybox") && argv[1] && !strcmp(argv[1], "awk")) {
    if (fail_channels) return -1;
    bool five = !strcmp(argv[5], "band=5");
    unsigned width = (unsigned)strtoul(argv[7] + 6, NULL, 10);
    unsigned channels[] = {36,40,44,48,149,153,157,161,165};
    size_t used = 0;
    for (unsigned i = 0; i < (five ? 9u : 11u); i++) {
      unsigned ch = five ? channels[i] : i + 1;
      if (five && ch == 165 && width > 20) continue;
      unsigned frequency = five ? 5000 + ch * 5 : 2407 + ch * 5;
      int secondary = width == 20 ? 0 : five ? ((i % 2) ? -1 : 1) : ch <= 7 ? 1 : -1;
      unsigned center = width == 80 ? (ch < 100 ? 5210 : 5775) : frequency + secondary * 10;
      used += (size_t)snprintf(output + used, capacity - used, "%u %u %u %d\n", ch, frequency, center, secondary);
    }
    return (int)used;
  }
  if (!strcmp(argv[0], "/usr/sbin/iw") && !strcmp(argv[1], "phy")) {
    if (fail_channels) return -1;
    snprintf(output, capacity, "Wiphy fixture\nAvailable Antennas: TX 0x3 RX 0x3\nHE Iftypes: managed\nHE Iftypes: AP\nTWT Responder\n");
    return (int)strlen(output);
  }
  if (strstr(argv[0], "iptables-restore")) {
    if (fail_restore && !--fail_restore)
      return -1;
    if (input && strstr(input, "UI_MGMT_F") && size < sizeof(filter4)) {
      memcpy(filter4, input, size);
      filter4[size] = 0;
    }
    if (input && strstr(input, "*nat") && size < sizeof(nat4)) {
      memcpy(nat4, input, size);
      nat4[size] = 0;
    }
  }
  if (strstr(argv[0], "ip6tables-restore") && input &&
      strstr(input, "UI_MGMT_F") && size < sizeof(filter6)) {
    memcpy(filter6, input, size);
    filter6[size] = 0;
  }
  if (!strcmp(argv[0], "/usr/sbin/iw") && argv[3] && !strcmp(argv[3], "info"))
    snprintf(output, capacity, "Interface fixture\n\twiphy %u\n\ttxpower 20.00 dBm\n", !strcmp(argv[2], "wlan1") ? 1u : 0u);
  if (!strcmp(argv[0], "/usr/sbin/ip-full") || !strcmp(argv[0], "/usr/sbin/iw") || !strcmp(argv[0], "/usr/sbin/brctl")) {
    size_t used = strlen(route_commands);
    for (unsigned i = 0;
         argv[i] && used + strlen(argv[i]) + 2 < sizeof(route_commands); i++) {
      used += (size_t)snprintf(route_commands + used,
                               sizeof(route_commands) - used, "%s ", argv[i]);
    }
    if (used + 2 < sizeof(route_commands)) {
      route_commands[used++] = '\n';
      route_commands[used] = 0;
    }
  }
  return (int)strlen(output);
}
int platform_service(const char *name,bool enabled) {
  char path[128],out[128];snprintf(path,sizeof(path),"/run/service/%s",name);
  const char *const argv[]={"/bin/s6-svc",enabled?"-u":"-d",path,NULL};
  return platform_run(argv,NULL,0,out,sizeof(out),1000)<0?-1:0;
}

int platform_write(const char *path, const void *data, size_t length,
                   mode_t mode) {
  char resolved[768];
  path_name(resolved, sizeof(resolved), path);
  int fd = open(resolved, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                mode);
  if (fd < 0)
    return -1;
  int result = full_write(fd, data, length);
  close(fd);
  return result;
}
bool wg_profile_enabled(const char *interface) {
  return !strcmp(interface, "wg-ui0");
}
int wg_allowed_prefixes(const char *interface, char *output, size_t capacity) {
  if (strcmp(interface, "wg-ui0"))
    return -1;
  return snprintf(output, capacity, "0.0.0.0/0,203.0.113.0/24");
}
int wg_profile_address(const char *interface, char *output, size_t capacity) {
  (void)interface;
  (void)output;
  (void)capacity;
  return -1;
}
int administration_firewall(void) { return 0; }
static bool advertise_home, advertise_exit;
static int peerapi_mode;
int tailscale_advertises_exit(void) { return advertise_exit; }
int tailscale_peerapi_endpoint(int family,char *address,size_t capacity) {
  if (peerapi_mode) return peerapi_mode > 0 ? 0 : -1;
  snprintf(address,capacity,"%s",family==AF_INET?"192.0.2.1":"2001:db8::1");return 40123;
}
int tailscale_home_route(char *output, size_t capacity) {
  if (!advertise_home)
    return 0;
  return snprintf(output, capacity, "198.18.0.0/24");
}
bool tailscale_exit_matches(const char *ip) {
  return !strcmp(ip, "203.0.113.9");
}
static void directory(const char *path) {
  char resolved[768];
  path_name(resolved, sizeof(resolved), path);
  for (char *p = resolved + 1; *p; p++)
    if (*p == '/') {
      *p = 0;
      CHECK(!mkdir(resolved, 0700) || errno == EEXIST);
      *p = '/';
    }
  CHECK(!mkdir(resolved, 0700) || errno == EEXIST);
}
static void file(const char *path, const char *text) {
  CHECK(!platform_write(path, text, strlen(text), 0600));
}
static struct json *parsed(const char *text) {
  struct json *j = calloc(1, sizeof(*j));
  CHECK(j && !json_parse(j, text, strlen(text)));
  return j;
}
static void reset_transaction(void) {
  directory("/run/router-mgmt/mgmtd/settings/test");
}
#define TX "/run/router-mgmt/mgmtd/settings/test"
static void fixture(void) {
  directory("/etc");
  directory("/run/router-mgmt/mgmtd");
  directory("/var/lib/misc");
  directory("/sys/class/net/br0/bridge");
  reset_transaction();
  file("/sys/class/net/br0/bridge/default_pvid", "1\n");
  file("/run/wan_iface", "fixture-wan\n");
  file("/etc/udhcpd.conf",
       "start 198.18.0.100\nend 198.18.0.120\ninterface br0\noption subnet "
       "255.255.255.0\noption router 198.18.0.1\noption dns 198.18.0.1\n");
  file("/etc/hostapd-2g.conf",
       "interface=wlan1\nbridge=br0\nssid=Fixture2\nchannel=6\nwpa_key_mgmt="
       "WPA-PSK SAE\nwpa_passphrase=public-test-fixture\n");
  file("/etc/hostapd.conf",
       "interface=wlan0\nbridge=br0\nssid=Fixture5\nchannel=149\nvht_oper_"
       "chwidth=1\nwpa_key_mgmt=WPA-PSK "
       "SAE\nwpa_passphrase=public-test-fixture\n");
  file("/etc/dnsmasq-zones.conf", "");
  file("/etc/dnsmasq-policy.conf", "");
  unsigned char lease[44] = {0};
  uint64_t written = (uint64_t)time(NULL);
  for (unsigned i = 0; i < 8; i++) lease[7-i] = (unsigned char)(written >> (i*8));
  lease[9] = 1; lease[10] = 0x51; lease[11] = 0x80;
  lease[12] = 198;
  lease[13] = 18;
  lease[14] = 0;
  lease[15] = 100;
  lease[16] = 2;
  lease[21] = 1;
  memcpy(lease + 22, "fixture", 7);
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", lease, sizeof(lease),
                        0600));
}
static void delayed_ap_status_test(void) {
  directory("/var/run/hostapd");
  directory(WIRELESS_STATE);
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  char path[768];
  path_name(path, sizeof(path), "/var/run/hostapd/wlan1");
  CHECK(strlen(path) < sizeof(address.sun_path));
  strcpy(address.sun_path, path);
  int server = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  CHECK(server >= 0 && !bind(server, (void *)&address, sizeof(address)));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    alarm(3);
    char previous[sizeof(address.sun_path)] = "";
    for (unsigned i = 0; i < 2; i++) {
      struct sockaddr_un peer = {0};
      socklen_t length = sizeof(peer);
      char request[16];
      if (recvfrom(server, request, sizeof(request), 0, (void *)&peer, &length) != 6 ||
          (i && !strcmp(previous, peer.sun_path)))
        _exit(1);
      strcpy(previous, peer.sun_path);
      usleep(300000);
      const char reply[] = "state=ENABLED\nchannel=6\nsecondary_channel=0\nssid[0]=Fixture2\n";
      if (sendto(server, reply, sizeof(reply) - 1, 0, (void *)&peer, length) !=
          (ssize_t)sizeof(reply) - 1)
        _exit(1);
    }
    _exit(0);
  }
  close(server);
  char status[512];
  CHECK(ap_status("wlan1", status, sizeof(status)) > 0);
  CHECK(status_ssid(status, "Fixture2"));
  CHECK(ap_status("wlan1", status, sizeof(status)) > 0);
  CHECK(status_ssid(status, "Fixture2"));
  int outcome;
  CHECK(waitpid(child, &outcome, 0) == child && WIFEXITED(outcome) &&
        WEXITSTATUS(outcome) == 0);
  CHECK(!unlink(path));
}

static void channel_tests(void) {
  struct radio_channels caps = {0};
  CHECK(!channel_rows(&caps, 1, 20, "40 5200 5200 0\n"));
  CHECK(find_channel(&caps, 40, 20));
  CHECK(channel_rows(&caps, 1, 20, "100 5500 5500 0\n") < 0);
  CHECK(channel_rows(&caps, 1, 40, "40 5200 5210 -1\n") < 0);
  CHECK(channel_rows(&caps, 0, 20, "6 2438 2438 0\n") < 0);
  CHECK(channel_rows(&caps, 1, 20, "36 5180 5180 0 garbage\n") < 0);
  unsigned channel;
  CHECK(channel_number("36;reboot", &channel) < 0);
  char output[16384];
  CHECK(radio_read("r24", output, sizeof(output)) > 0);
  CHECK(strstr(output, "\"autoAvailable\":true"));
  CHECK(strstr(output, "\"channel\":2,\"widths\":[20,40]"));
  CHECK(strstr(output, "\"channelSource\":\"driver-regulatory\""));
  CHECK(radio_read("r5", output, sizeof(output)) > 0);
  CHECK(strstr(output, "\"channel\":40,\"widths\":[20,40,80]"));
  CHECK(strstr(output, "\"channel\":165,\"widths\":[20]"));
  CHECK(!strstr(output, "\"channel\":100,"));
  struct json *j = parsed("{\"enabled\":true,\"channel\":\"40\",\"width\":80,\"power\":\"unchanged\"}");
  CHECK(!radio_prepare(j, 0, "r5", TX));
  CHECK(settings_get(TX, "radio-new0", output, sizeof(output)) > 0);
  CHECK(strstr(output, "channel=40\n") && strstr(output, "[HT40-]") &&
        strstr(output, "vht_oper_centr_freq_seg0_idx=42\n"));
  free(j);
  j = parsed("{\"enabled\":true,\"channel\":\"2\",\"width\":20,\"power\":\"unchanged\"}");
  CHECK(!radio_prepare(j, 0, "r24", TX));free(j);
  j=parsed("{\"enabled\":true,\"channel\":\"auto\",\"width\":20,\"power\":\"unchanged\"}");
  CHECK(!radio_prepare(j, 0, "r24", TX));free(j);
  CHECK(settings_get(TX,"radio-new-state",output,sizeof(output))>0 && strstr(output,"\"channel\":\"auto\""));
  CHECK(settings_get(TX,"radio-new0",output,sizeof(output))>0 && !strstr(output,"channel=0\n"));
  j = parsed("{\"enabled\":true,\"channel\":\"12\",\"width\":20,\"power\":\"unchanged\"}");
  CHECK(radio_prepare(j, 0, "r24", TX) < 0);free(j);
  j = parsed("{\"enabled\":true,\"channel\":\"165\",\"width\":80,\"power\":\"unchanged\"}");
  CHECK(radio_prepare(j, 0, "r5", TX) < 0);free(j);
  j = parsed("{\"enabled\":true,\"channel\":\"100\",\"width\":20,\"power\":\"unchanged\"}");
  CHECK(radio_prepare(j, 0, "r5", TX) < 0);free(j);
  j = parsed("{\"enabled\":true,\"channel\":\"auto\",\"width\":80,\"power\":\"unchanged\"}");
  CHECK(!radio_prepare(j, 0, "r5", TX));
  CHECK(settings_get(TX, "radio-new0", output, sizeof(output)) > 0 && !strstr(output, "channel=0\n"));
  CHECK(settings_get(TX, "radio-new-state", output, sizeof(output)) > 0 && strstr(output, "\"channel\":\"auto\""));
  CHECK(!radio_apply("r5", TX, false));
  /* Cold boot has saved IoT state but no dynamically created G6 VAP yet.
   * Radio replay precedes Wi-Fi replay, so it must create before link/bridge. */
  file(WIRELESS_STATE "/wifi-iot.json", "{\"enabled\":true,\"band2\":false,\"band5\":true,\"clientIsolation\":true}");
  file("/etc/hostapd-iot5.conf", "interface=wlan0-iot\nbridge=br-iot\nssid=FixtureIoT\nwpa_key_mgmt=SAE\nsae_password=public-test-fixture\n");
  cold_vap_check = true; cold_vap_created = false; mgmt_boot_restore = true;
  CHECK(!radio_apply("r5", TX, false));
  CHECK(cold_vap_created);
  cold_vap_check = false; mgmt_boot_restore = false;
  char cold_path[768];
  path_name(cold_path,sizeof(cold_path),WIRELESS_STATE "/wifi-iot.json"); CHECK(!unlink(cold_path));
  path_name(cold_path,sizeof(cold_path),"/etc/hostapd-iot5.conf"); CHECK(!unlink(cold_path));
  struct radio_config value;
  CHECK(!load_radio(1, &value, &caps) && !strcmp(value.channel, "auto") && value.operating_channel == 149);
  CHECK(!radio_apply("r5", TX, true));free(j);
  fail_channels = true;
  CHECK(radio_read("r5", output, sizeof(output)) > 0 && strstr(output, "current-config-only"));
  j = parsed("{\"enabled\":true,\"channel\":\"40\",\"width\":20,\"power\":\"unchanged\"}");
  CHECK(radio_prepare(j, 0, "r5", TX) < 0);free(j);
  fail_channels = false;
  int lock = fixed_open(RUNTIME "/radio-control.lock", O_RDWR | O_CREAT, 0600);
  CHECK(lock >= 0 && !flock(lock, LOCK_EX | LOCK_NB));
  unsigned before = commands;
  CHECK(radio_apply("r5", TX, false) < 0 && commands == before);
  CHECK(!flock(lock, LOCK_UN));
  close(lock);
}

static void wireless_tests(void) {
  channel_tests();
  struct radio_config obs={0};
  for(unsigned i=0;i<8;i++)obs.observed[i]=-1;
  radio_observed_status("FAIL\n",&obs);
  CHECK(!obs.status_available);
  radio_observed_status("state=ENABLED\nbssid[0]=02:00:00:00:00:01\ncountry_code=IN\nnum_sta[0]=0\nfreq=2462\nbeacon_int=100\ndtim_period=2\nieee80211n=1\nieee80211ac=0\nieee80211ax=0\nmax_txpower=30\n",&obs);
  CHECK(obs.status_available && obs.running && obs.observed[0]==0 && obs.observed[1]==2462);
  CHECK(!strcmp(obs.country,"IN")&&!strcmp(obs.bssid,"02:00:00:00:00:01"));
  char obs_text[1024];struct buffer obs_buffer;buffer_init(&obs_buffer,obs_text,sizeof(obs_text));
  radio_observed_json(&obs_buffer,&obs);
  CHECK(!obs_buffer.failed && strstr(obs_text,"\"stations\":0") && strstr(obs_text,"\"he\":0"));
  CHECK(radio_width_from_status("state=ENABLED\nsecondary_channel=0\n") == 20);
  CHECK(radio_width_from_status("state=ENABLED\nsecondary_channel=1\n") == 40);
  CHECK(radio_width_from_status("state=ENABLED\nsecondary_channel=-1\n") == 40);
  CHECK(radio_width_from_status("state=ENABLED\nsecondary_channel=1\nvht_oper_chwidth=1\n") == 80);
  CHECK(radio_width_from_status("state=HT_SCAN\nsecondary_channel=1\n") == 0);
  CHECK(radio_width_from_status("state=ENABLED\n") == 0);
  char output[16384];
  struct wifi_config wifi;
  CHECK(!load_wifi(0, &wifi));
  CHECK(!strcmp(wifi.ssid[0], "Fixture2") && wifi.password_configured);
  struct json *j =
      parsed("{\"enabled\":true,\"band2\":true,\"band5\":true,\"ssid2\":"
             "\"Changed2\",\"ssid5\":\"Fixture5\",\"security\":\"mixed\","
             "\"clientIsolation\":false,\"newPassword\":\"\"}");
  CHECK(!wifi_prepare(j, 0, "home", TX));
  CHECK(settings_get(TX, "wifi-mask", output, sizeof(output)) == 1 &&
        !strcmp(output, "1"));
  CHECK(!wifi_apply("home", TX, false));
  CHECK(strstr(route_commands,"/usr/sbin/iw dev wlan1 set type __ap"));
  CHECK(strstr(route_commands,"/usr/sbin/iw dev wlan1 set type __ap") < strstr(route_commands,"/usr/sbin/brctl addif br0 wlan1"));
  CHECK(!load_wifi(0, &wifi) && !strcmp(wifi.ssid[0], "Changed2"));
  CHECK(settings_read_file(WIRELESS_STATE "/isolation-wlan1", output,
                           sizeof(output)) == 1 &&
        !strcmp(output, "0"));
  CHECK(!wifi_apply("home", TX, true));
  CHECK(!load_wifi(0, &wifi) && !strcmp(wifi.ssid[0], "Fixture2"));
  free(j);
  j = parsed("{\"enabled\":true,\"band2\":true,\"band5\":true,\"ssid2\":"
             "\"Fixture2\",\"ssid5\":\"Fixture5\",\"security\":\"mixed\","
             "\"clientIsolation\":false}");
  CHECK(!wifi_prepare(j, 0, "home", TX));
  free(j);
  CHECK(status_ssid("state=ENABLED\nssid[0]=quote\\\"\\\\\n", "quote\"\\"));
  CHECK(!status_ssid("state=ENABLED\nssid[0]=other\n", "expected"));
  unsigned actual_percent = 60;
  CHECK(!radio_percentage(0, &actual_percent, true));
  j = parsed(
      "{\"enabled\":true,\"channel\":\"11\",\"width\":40,\"power\":\"low\"}");
  CHECK(!radio_prepare(j, 0, "r24", TX));
  CHECK(settings_get(TX, "radio-new0", output, sizeof(output)) > 0 &&
        strstr(output, "[HT40-]"));
  CHECK(!radio_apply("r24", TX, false));
  CHECK(!radio_percentage(0, &actual_percent, false) && actual_percent == 35);
  CHECK(radio_read("r24", output, sizeof(output)) > 0 &&
        strstr(output, "\"txpowerPercent\":35"));
  CHECK(!radio_apply("r24", TX, true));
  CHECK(!radio_percentage(0, &actual_percent, false) && actual_percent == 60);
  free(j);
  j=parsed("{\"enabled\":true,\"channel\":\"6\",\"width\":40,\"power\":\"custom\",\"txpowerPercent\":42}");
  CHECK(!radio_prepare(j,0,"r24",TX));CHECK(!radio_apply("r24",TX,false));
  CHECK(!radio_percentage(0,&actual_percent,false)&&actual_percent==42);
  CHECK(!radio_apply("r24",TX,true));
  CHECK(!radio_percentage(0,&actual_percent,false)&&actual_percent==60);free(j);
  j=parsed("{\"enabled\":true,\"channel\":\"6\",\"width\":40,\"power\":\"custom\",\"txpowerPercent\":101}");
  CHECK(radio_prepare(j,0,"r24",TX)<0);free(j);
  j=parsed("{\"enabled\":true,\"channel\":\"6\",\"width\":40,\"power\":\"custom\",\"txpowerPercent\":0}");
  CHECK(radio_prepare(j,0,"r24",TX)<0);free(j);

  actual_percent = 85;
  CHECK(!radio_percentage(1, &actual_percent, true));
  j = parsed(
      "{\"enabled\":true,\"channel\":\"149\",\"width\":80,\"power\":\"high\"}");
  CHECK(!radio_prepare(j, 0, "r5", TX));
  CHECK(!radio_apply("r5", TX, false));
  CHECK(!radio_percentage(1, &actual_percent, false) && actual_percent == 100);
  CHECK(!radio_apply("r5", TX, true));
  CHECK(!radio_percentage(1, &actual_percent, false) && actual_percent == 85);
  actual_percent = 101;
  CHECK(radio_percentage(1, &actual_percent, true) < 0);
  actual_percent = 0;
  CHECK(radio_percentage(1, &actual_percent, true) < 0);
  CHECK(radio_percentage(2, &actual_percent, false) < 0);
  CHECK(!radio_percentage(1, &actual_percent, false) && actual_percent == 85);
  free(j);
  j = parsed(
      "{\"enabled\":true,\"channel\":\"11\",\"width\":80,\"power\":\"high\"}");
  CHECK(radio_prepare(j, 0, "r24", TX) < 0);
  free(j);
  j = parsed("{\"enabled\":true,\"channel\":\"149;reboot\",\"width\":20,"
             "\"power\":\"high\"}");
  CHECK(radio_prepare(j, 0, "r5", TX) < 0);
  free(j);
  j = parsed("{\"vlan\":20,\"subnet\":\"198.19.0.0/"
             "24\",\"gateway\":\"198.19.0.1\",\"dhcpStart\":\"198.19.0.100\","
             "\"dhcpEnd\":\"198.19.0.120\"}");
  CHECK(!zone_prepare(j, 0, "iot", TX));
  route_commands[0] = 0;
  CHECK(!zone_apply("iot", TX, false));
  CHECK(
      strstr(route_commands,
             "name br-iot type bridge vlan_filtering 1 vlan_default_pvid 20"));
  CHECK(!strstr(route_commands, "mg-v") &&
        !strstr(route_commands, "add link br0"));
  CHECK(wireless_zone_network("iot", output, sizeof(output), &(unsigned){0}) ==
        0);
  CHECK(!bss_bridge(1, 0, true));
  CHECK(!bss_bridge(1, 1, true));
  CHECK(settings_read_file(WIRELESS_STATE "/isolation-wlan1-vap0", output,
                           sizeof(output)) == 1 &&
        !strcmp(output, "1"));
  CHECK(settings_read_file(WIRELESS_STATE "/isolation-wlan0-iot", output,
                           sizeof(output)) == 1 &&
        !strcmp(output, "1"));
  CHECK(!zone_apply("iot", TX, true));
  CHECK(wireless_zone_network("iot", output, sizeof(output), &(unsigned){0}) <
        0);
  free(j);
  j = parsed("{\"vlan\":20,\"subnet\":\"198.18.0.0/"
             "24\",\"gateway\":\"198.18.0.1\",\"dhcpStart\":\"198.18.0.100\","
             "\"dhcpEnd\":\"198.18.0.120\"}");
  CHECK(zone_prepare(j, 0, "guest", TX) < 0);
  CHECK(zone_prepare(j, 0, "home", TX) < 0);
  free(j);
  j = parsed("{\"vlan\":20,\"subnet\":\"198.19.0.1/"
             "24\",\"gateway\":\"198.19.0.1\",\"dhcpStart\":\"198.19.0.100\","
             "\"dhcpEnd\":\"198.19.0.120\"}");
  CHECK(zone_prepare(j, 0, "guest", TX) < 0);
  free(j);
  file(WIRELESS_STATE "/mib-r24", "unsupported");
  struct radio_config unsupported;
  CHECK(!load_radio(0,&unsupported,&(struct radio_channels){0})&&unsupported.percentage==0&&!strcmp(unsupported.power,"unchanged"));
  CHECK(radio_read("r24",output,sizeof(output))>0&&strstr(output,"\"powerAvailable\":false"));
  file(WIRELESS_STATE "/mib-r24", "60");

}
static void boot_policy_lock_test(void) {
  int waiter = fixed_open("/run/phoebus-firewall.lock", O_CREAT | O_RDWR, 0600);
  int sync_pipe[2];
  CHECK(waiter >= 0 && !pipe(sync_pipe));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    close(sync_pipe[0]);
    int held = fixed_open("/run/phoebus-firewall.lock", O_RDWR, 0);
    if (held < 0 || flock(held, LOCK_EX) || write(sync_pipe[1], "1", 1) != 1) _exit(1);
    usleep(300000); /* An independent early SSH transaction owns this lock. */
    close(held);
    _exit(0);
  }
  close(sync_pipe[1]);
  char ready;
  CHECK(read(sync_pipe[0], &ready, 1) == 1);
  close(sync_pipe[0]);
  uint64_t before = boottime_ms();
  CHECK(policy_lock(waiter, 60) < 0 && errno == ETIMEDOUT);
  CHECK(boottime_ms() - before < 1000);
  unsigned earlier_commands = commands;
  CHECK(policy_reconcile() < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  CHECK(commands == earlier_commands); /* API callers never wait or mutate. */
  CHECK(!policy_reconcile_boot()); /* Startup serializes after SSH completes. */
  int outcome;
  CHECK(waitpid(child, &outcome, 0) == child && WIFEXITED(outcome) && !WEXITSTATUS(outcome));
  close(waiter);
  CHECK(policy_lock(-1, 20000) < 0 && errno == EBADF); /* Hard errors do not retry. */
}

static void policy_tests(void) {
  char output[16384];
  struct json *j =
      parsed("{\"forwards\":[{\"id\":\"web\",\"name\":\"fixture\",\"protocol\":"
             "\"tcp\",\"external\":8443,\"internalIp\":\"198.18.0.100\","
             "\"internalPort\":443,\"enabled\":true}]}");
  CHECK(!forward_prepare(j, 0, "router", TX));
  CHECK(!policy_apply("router", TX, false));
  CHECK(!strstr(filter4,"--ctstatus DNAT"));
  CHECK(strstr(filter4, "--ctstate DNAT") &&
        strstr(nat4, "--to-destination 198.18.0.100:443"));
  CHECK(strstr(filter6, ":INPUT DROP") && strstr(filter6, "--dport 546"));
  CHECK(strstr(mangle4, "-i br0 -j MARK --set-xmark 0x00080000/0x00ff0000"));
  CHECK(strstr(mangle6, "-i br0 -j MARK --set-xmark 0x00080000/0x00ff0000"));
  CHECK(strstr(mangle4,"-i br0 -m connmark --mark 0x01000000/0x01000000 -j MARK --set-xmark 0x00000000/0x00ffff00"));
  CHECK(strstr(mangle4,"--mark 0x01000000/0x01000000 -j RETURN")<strstr(mangle4,"-i br0 -j MARK"));
  CHECK(strstr(filter4,"--mark 0x01000000/0x01000000 ! -o tailscale0 -j DROP"));
  boot_policy_lock_test();
  advertise_home = true;
  CHECK(!policy_reconcile());
  CHECK(strstr(filter4, "-i tailscale0 -o br0 -d 198.18.0.0/24 -j ACCEPT"));
  CHECK(strstr(nat4, "0x01000000/0x01000000 -j MASQUERADE"));
  CHECK(strstr(mangle4, "-i tailscale0 -d 198.18.0.0/24 -j CONNMARK"));
  CHECK(!strstr(filter4, "-i tailscale0 -o br-iot") &&
        !strstr(filter4, "-i tailscale0 -o br-guest"));
  advertise_exit = true;
  CHECK(!policy_reconcile());
  CHECK(strstr(filter4,"-i tailscale0 -o fixture-wan -j ACCEPT"));
  CHECK(strstr(nat4,"--mark 0x02000000/0x02000000 -j MASQUERADE"));
  CHECK(strstr(filter6,"-i tailscale0 -j DROP"));
  /* Offline startup: advertised exit preferences exist before PeerAPI does.
   * Do not require a live WAN/endpoint to compile confirmed base policy.
   */
  peerapi_mode = 1;
  CHECK(!policy_reconcile());
  CHECK(!strstr(filter4, "--dport 40123"));
  CHECK(!strstr(filter6, "--dport 40123"));
  CHECK(strstr(filter4, "-i tailscale0 -o fixture-wan -j ACCEPT"));
  CHECK(strstr(nat4, "--mark 0x02000000/0x02000000 -j MASQUERADE"));
  CHECK(strstr(filter6, "-i tailscale0 -j DROP"));
  CHECK(strstr(filter4, "--mark 0x01000000/0x01000000 ! -o tailscale0 -j DROP"));
  peerapi_mode = -1;
  CHECK(policy_reconcile() < 0); /* A transport/parser error is not no-endpoint. */
  peerapi_mode = 0;
  CHECK(!policy_reconcile());
  CHECK(strstr(filter4, "--dport 40123"));
  advertise_exit = false;
  CHECK(!policy_reconcile());
  CHECK(!strstr(nat4,"0x02000000/0x02000000"));
  advertise_home = false;
  CHECK(!policy_reconcile());
  CHECK(!strstr(filter4, "-i tailscale0 -o br0"));
  CHECK(!policy_apply("router", TX, true));
  free(j);
  j = parsed(
      "{\"rules\":[{\"id\":\"updates\",\"direction\":\"outbound\",\"action\":"
      "\"allow\",\"kind\":\"domain\",\"target\":\"*.updates.example\","
      "\"protocol\":\"tcp\",\"port\":\"443\",\"enabled\":true}]}");
  CHECK(!rules_prepare(j, 0, "02:00:00:00:00:01", TX));
  CHECK(!policy_apply("02:00:00:00:00:01", TX, false));
  CHECK(strstr(filter4, "--sport 443") &&
        strstr(filter4, "--match-set mgd0r0 src"));
  CHECK(settings_read_file("/etc/dnsmasq-policy.conf", output, sizeof(output)) >
            0 &&
        strstr(output, "ipset=/updates.example/mgd0r0"));
  CHECK(rules_read("router", output, sizeof(output)) > 0 &&
        strstr(output, "\"device\""));
  CHECK(!policy_apply("02:00:00:00:00:01", TX, true));
  free(j);
  j = parsed("{\"blocked\":true}");
  CHECK(!policy_ipv6_allowed());
  directory("/proc/sys/net/ipv6/conf/all");
  file("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
  directory("/proc/net");
  file("/proc/net/if_inet6", "fe800000000000000000000000000001 01 40 20 80 br0\n");
  CHECK(!deviceblock_prepare(j, 0, "02:00:00:00:00:01", TX));
  file("/proc/net/if_inet6", "20010db8000000000000000000000001 01 40 00 80 br0\n");
  CHECK(deviceblock_prepare(j, 0, "02:00:00:00:00:01", TX) < 0);
  file("/proc/net/if_inet6", "fe800000000000000000000000000001 01 40 20 80 br0\n");
  file(RUNTIME "/mgmtd/network-ipv6.json", "{\"ipv6\":true}");
  CHECK(deviceblock_prepare(j, 0, "02:00:00:00:00:01", TX) < 0);
  file(RUNTIME "/mgmtd/network-ipv6.json", "{\"ipv6\":false}");
  CHECK(!deviceblock_prepare(j, 0, "02:00:00:00:00:01", TX));
  file("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
  CHECK(deviceblock_prepare(j, 0, "ff:ff:ff:ff:ff:ff", TX) < 0);
  CHECK(!deviceblock_prepare(j, 0, "02:00:00:00:00:01", TX));
  fail_restore = 2;
  CHECK(policy_apply("02:00:00:00:00:01", TX, false) < 0);
  CHECK(policy_ipv6_allowed() < 0);
  CHECK(!policy_apply("02:00:00:00:00:01", TX, true));
  CHECK(!policy_ipv6_allowed());
  free(j);
  j = parsed("{\"via\":\"wg-ui0\",\"mode\":\"all\",\"failClosed\":true}");
  struct device_policy route_check = {0};
  CHECK(!parse_route(j, 0, &route_check));
  CHECK(wg_profile_enabled(route_check.via));
  struct policy_model *check_model = calloc(1, sizeof(*check_model));
  CHECK(check_model && !load_model(check_model));
  struct device_policy *known = find_device(check_model, "02:00:00:00:00:01", true);
  CHECK(known);
  strcpy(known->ip, "198.18.0.119");
  CHECK(find_device(check_model, "02:00:00:00:00:01", true) == known);
  CHECK(!strcmp(known->ip, "198.18.0.100"));
  known->reserved = true;
  strcpy(known->ip, "198.18.0.118");
  CHECK(find_device(check_model, "02:00:00:00:00:01", true) == known);
  CHECK(!strcmp(known->ip, "198.18.0.118"));
  memset(check_model,0,sizeof(*check_model));
  check_model->count=2;
  struct device_policy *a=&check_model->devices[0], *b=&check_model->devices[1];
  strcpy(a->mac,"02:00:00:00:00:01"); strcpy(a->ip,"192.0.2.2"); strcpy(a->zone,"home");
  strcpy(b->mac,"02:00:00:00:00:02"); strcpy(b->ip,"198.51.100.2"); strcpy(b->zone,"iot");
  struct json *link_rule=parsed("{\"id\":\"pair\",\"direction\":\"outbound\",\"action\":\"allow\","
      "\"kind\":\"client\",\"target\":\"02:00:00:00:00:02\",\"protocol\":\"tcp\",\"port\":\"443\",\"enabled\":true}");
  CHECK(!parse_rule(link_rule,0,&a->rules[0]));
  free(link_rule);
  a->count=2;
  a->rules[1]=a->rules[0];
  strcpy(a->rules[1].action,"deny"); strcpy(a->rules[1].kind,"ip");
  strcpy(a->rules[1].target,"198.51.100.9");
  struct buffer filter;
  char text[2048];
  buffer_init(&filter,text,sizeof(text));
  CHECK(!client_exceptions(&filter,check_model)&&!filter.used);
  b->reserved=true;
  CHECK(!client_exceptions(&filter,check_model));
  CHECK(strstr(text,"-j DROP") && strstr(text,"-j ACCEPT") && strstr(text,"-j DROP")<strstr(text,"-j ACCEPT"));
  CHECK(strstr(text,"-i br0 -o br-iot -s 192.0.2.2 -d 198.51.100.2 -m mac --mac-source 02:00:00:00:00:01 -p tcp --dport 443"));
  CHECK(strstr(text,"-i br-iot -o br0 -s 198.51.100.2 -d 192.0.2.2 -m mac --mac-source 02:00:00:00:00:02 -p tcp --sport 443 -m conntrack --ctdir REPLY --ctstate ESTABLISHED"));
  buffer_init(&filter,text,sizeof(text));
  b->blocked=true;
  CHECK(!client_exceptions(&filter,check_model)&&!filter.used);
  b->blocked=false; a->blocked=true;
  CHECK(!client_exceptions(&filter,check_model)&&!filter.used);
  a->blocked=false; strcpy(b->zone,"home");
  CHECK(!client_exceptions(&filter,check_model)&&!filter.used);
  free(check_model);
  route_commands[0] = 0;
  CHECK(!device_route_prepare(j, 0, "02:00:00:00:00:01", TX));
  CHECK(!policy_apply("02:00:00:00:00:01", TX, false));
  CHECK(strstr(route_commands, "route add blackhole default table 200") &&
        strstr(route_commands, "priority 5000 fwmark 0x7000/0xff00"));
  CHECK(!policy_apply("02:00:00:00:00:01", TX, true));
  free(j);
  j = parsed("{\"via\":\"tailscale\",\"mode\":\"all\",\"failClosed\":true,"
             "\"exitNode\":\"203.0.113.10\"}");
  CHECK(device_route_prepare(j, 0, "02:00:00:00:00:01", TX) < 0);
  free(j);
  const char *owner = "02:00:00:00:00:01";
  const char *header = "IP address HW type Flags HW address Mask Device\n";
  file("/proc/net/arp", header);
  CHECK(reserve_read(owner, output, sizeof(output)) > 0 &&
        strstr(output, "\"customAddress\":true"));
  const char *invalid[] = {"198.18.0.0","198.18.0.1","198.18.0.255","198.18.1.1"};
  for (unsigned i = 0; i < 4; ++i) {
    snprintf(output,sizeof(output),"{\"reserved\":true,\"ip\":\"%s\"}",invalid[i]);
    j = parsed(output);
    CHECK(reserve_prepare(j, 0, owner, TX) < 0);
    free(j);
  }
  j = parsed("{\"reserved\":true,\"ip\":\"198.18.0.172\"}");
  unsigned char leases[81] = {0};
  CHECK(settings_read_file("/var/lib/misc/udhcpd.leases",(char *)leases,sizeof(leases)) == 44);
  memcpy(leases+44,leases+8,36);
  leases[51]=172; leases[57]=2;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", leases,80,0600));
  CHECK(reserve_prepare(j,0,owner,TX)<0);
  memset(leases+44,0,4);
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", leases,80,0600));
  CHECK(!reserve_prepare(j,0,owner,TX));
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", leases,44,0600));
  file("/proc/net/arp","IP address HW type Flags HW address Mask Device\n"
       "198.18.0.172 0x1 0x2 02:00:00:00:00:02 * br0\n");
  CHECK(reserve_prepare(j,0,owner,TX)<0);
  file("/proc/net/arp","IP address HW type Flags HW address Mask Device\n"
       "198.18.0.172 0x1 0x2 02:00:00:00:00:01 * br0\n");
  char saved_scope[4096];
  CHECK(settings_read_file("/etc/udhcpd.conf",saved_scope,sizeof(saved_scope))>0);
  snprintf(output,sizeof(output),"%s  static_lease 02:00:00:00:00:02 198.18.0.172\n",saved_scope);
  file("/etc/udhcpd.conf",output);
  CHECK(reserve_prepare(j,0,owner,TX)<0);
  snprintf(output,sizeof(output),"%s  static_lease 02:00:00:00:00:01 198.18.0.100\n",saved_scope);
  file("/etc/udhcpd.conf",output);
  CHECK(!reserve_prepare(j,0,owner,TX));
  unsigned before = dns_restarts;
  CHECK(!policy_apply(owner,TX,false));
  CHECK(before == dns_restarts);
  CHECK(settings_read_file("/etc/udhcpd.conf", output, sizeof(output)) > 0 &&
        strstr(output,"static_lease 02:00:00:00:00:01 198.18.0.172") &&
        !strstr(output,"static_lease 02:00:00:00:00:01 198.18.0.100"));
  CHECK(strstr(filter4,"! -s 198.18.0.172 ! -o fixture-wan -j DROP"));
  CHECK(!strstr(filter4,"! -s 198.18.0.172 -j DROP"));
  CHECK(!policy_apply(owner,TX,true));
  CHECK(settings_read_file("/etc/udhcpd.conf",output,sizeof(output))>0 &&
        strstr(output,"static_lease 02:00:00:00:00:01 198.18.0.100"));
  file("/etc/udhcpd.conf",saved_scope);
  file("/proc/net/arp",header);
  free(j);
  j = parsed("{\"reserved\":true,\"ip\":\"198.18.0.110\"}");
  CHECK(!reserve_prepare(j, 0, "02:00:00:00:00:01", TX));
  CHECK(!policy_apply("02:00:00:00:00:01", TX, false));
  CHECK(settings_read_file("/etc/udhcpd.conf", output, sizeof(output)) > 0 &&
        strstr(output, "static_lease 02:00:00:00:00:01 198.18.0.110"));
  free(j);
  j = parsed("{\"reserved\":false,\"ip\":\"198.18.0.110\"}");
  CHECK(!reserve_prepare(j,0,owner,TX));
  CHECK(!policy_apply(owner,TX,false));
  CHECK(settings_read_file("/etc/udhcpd.conf",output,sizeof(output))>0 &&
        !strstr(output,"static_lease 02:00:00:00:00:01"));
  CHECK(!policy_apply(owner,TX,true));
  CHECK(settings_read_file("/etc/udhcpd.conf",output,sizeof(output))>0 &&
        strstr(output,"static_lease 02:00:00:00:00:01 198.18.0.110"));
  file("/etc/udhcpd.conf",saved_scope);
  free(j);
  file(POLICY_STATE,
       "{\"devices\":[{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.100\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":\"wg-ui0\","
       "\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\",\"rules\":[]}],\"forwards\":[]}");
  directory("/proc/fc"); directory("/proc/fc/ctrl");
  file("/proc/fc/ctrl/hwnat", "1: acceleration\n");
  unsigned char updated_lease[45];
  CHECK(settings_read_file("/var/lib/misc/udhcpd.leases", (char *)updated_lease, sizeof(updated_lease)) == 44);
  updated_lease[15] = 107;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", updated_lease, sizeof(updated_lease)-1, 0600));
  CHECK(!policy_refresh_leases());
  CHECK(strstr(filter4, "! -s 198.18.0.107") != NULL);
  CHECK(settings_offload_current() == 1);
  /* Simulate interruption after publishing the model but before restoring FC. */
  file(RUNTIME "/mgmtd/lease-resume", "2");
  file("/proc/fc/ctrl/hwnat", "4: CPU mode\n");
  CHECK(!policy_refresh_leases());
  CHECK(settings_offload_current() == 1);
  unsigned unchanged_commands = commands;
  CHECK(!policy_refresh_leases());
  CHECK(commands == unchanged_commands);
  struct policy_model *lease_model = calloc(1, sizeof(*lease_model));
  CHECK(lease_model && !load_model(lease_model));
  CHECK(lease_model->count == 1);
  lease_model->devices[0].reserved = true;
  updated_lease[15] = 108;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", updated_lease, sizeof(updated_lease)-1, 0600));
  CHECK(refresh_lease_addresses(lease_model) == 0);
  CHECK(!strcmp(lease_model->devices[0].ip, "198.18.0.107"));
  char original_ip[sizeof(lease_model->devices[0].ip)];
  strcpy(original_ip,lease_model->devices[0].ip);
  lease_model->devices[0].reserved = false;
  lease_model->count = 2;
  strcpy(lease_model->devices[1].ip, "198.18.0.108");
  strcpy(lease_model->devices[1].mac, "02:00:00:00:00:09");
  CHECK(refresh_lease_addresses(lease_model) < 0);
  struct device_policy *stale = &lease_model->devices[1];
  strcpy(stale->zone,"home");
  strcpy(stale->via,"direct");
  strcpy(stale->mode,"all");
  stale->reserved=true;
  CHECK(refresh_lease_addresses(lease_model)==-2);
  stale->reserved=false;
  char reassigned_ip[sizeof(stale->ip)];
  strcpy(reassigned_ip,stale->ip);
  stale->blocked=true;
  CHECK(refresh_lease_addresses(lease_model)==1 && stale->blocked && !*stale->ip);
  stale->blocked=false;
  strcpy(stale->ip,reassigned_ip);
  stale->count=1;
  CHECK(refresh_lease_addresses(lease_model)==1 && stale->count==1 && !*stale->ip);
  stale->count=0;
  strcpy(stale->ip,reassigned_ip);
  strcpy(stale->via,"wg-ui0");
  stale->fail_closed=true;
  CHECK(refresh_lease_addresses(lease_model)==1 && !*stale->ip);
  CHECK(lease_model->count==2 && stale->fail_closed && !strcmp(stale->via,"wg-ui0"));
  CHECK(model_json(lease_model,output,sizeof(output))>0);
  file(POLICY_STATE,output);
  CHECK(!load_model(lease_model) && !*stale->ip && stale->fail_closed);
  CHECK(!policy_reconcile());
  char expected_rule[80];
  snprintf(expected_rule,sizeof(expected_rule),"--mac-source %s -j DROP",stale->mac);
  CHECK(strstr(filter4,expected_rule));
  snprintf(expected_rule,sizeof(expected_rule),"--mac-source %s -j MARK",stale->mac);
  CHECK(!strstr(mangle4,expected_rule));
  j=parsed("{\"via\":\"direct\",\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\"}");
  CHECK(!device_route_prepare(j,0,owner,TX));
  CHECK(settings_get(TX,"policy-new",output,sizeof(output))>0);
  CHECK(strstr(output,"\"ip\":\"\"") && strstr(output,"\"via\":\"direct\"") &&
        strstr(output,"\"via\":\"wg-ui0\""));
  free(j);
  memcpy(leases,updated_lease,44);
  memcpy(leases+44,updated_lease+8,36);
  leases[57]=9; leases[51]=107;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases",leases,80,0600));
  CHECK(refresh_lease_addresses(lease_model)==1 && !strcmp(stale->ip,original_ip));
  CHECK(!strcmp(stale->via,"wg-ui0") && stale->fail_closed);
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases",updated_lease,44,0600));
  strcpy(stale->ip,reassigned_ip);
  stale->fail_closed=false;
  strcpy(stale->via,"direct");
  CHECK(refresh_lease_addresses(lease_model)==1 && lease_model->count==1);
  CHECK(!strcmp(lease_model->devices[0].via,"wg-ui0"));
  free(lease_model);
  /* The expired row is first. Compaction must keep the route on the MAC
   * that holds the new lease, including when both leases changed at once. */
  file(POLICY_STATE,
       "{\"devices\":[{\"mac\":\"02:00:00:00:00:09\",\"ip\":\"198.18.0.108\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":\"direct\","
       "\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\",\"rules\":[]},"
       "{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.107\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":\"direct\","
       "\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\",\"rules\":[]}],\"forwards\":[]}");
  j=parsed("{\"via\":\"wg-ui0\",\"mode\":\"all\",\"failClosed\":true,\"exitNode\":\"\"}");
  CHECK(!device_route_prepare(j,0,owner,TX));
  CHECK(settings_get(TX,"policy-new",output,sizeof(output))>0);
  CHECK(!strstr(output,"02:00:00:00:00:09") && strstr(output,owner) && strstr(output,"wg-ui0"));
  memcpy(leases,updated_lease,44);
  memcpy(leases+44,updated_lease+8,36);
  leases[57]=9; leases[51]=107;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", leases,80,0600));
  CHECK(!device_route_prepare(j,0,owner,TX));
  CHECK(settings_get(TX,"policy-new",output,sizeof(output))>0);
  CHECK(strstr(output,"02:00:00:00:00:09\",\"ip\":\"198.18.0.107") &&
        strstr(output,"02:00:00:00:00:01\",\"ip\":\"198.18.0.108"));
  leases[51]=108;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", leases,80,0600));
  CHECK(device_route_prepare(j,0,owner,TX)<0);
  CHECK(settings_get(TX,"adapter-failure",output,sizeof(output))>0 &&
        !strcmp(output,"device_address_conflict"));
  free(j);
  updated_lease[8] = updated_lease[9] = updated_lease[10] = updated_lease[11] = 0;
  CHECK(!platform_write("/var/lib/misc/udhcpd.leases", updated_lease, sizeof(updated_lease)-1, 0600));
  char expired_ip[16], expired_zone[6];
  CHECK(lease_identity("02:00:00:00:00:01", expired_ip, expired_zone, true) < 0);
  CHECK(commands > 100);
}
static void radio_feature_tests(void) {
  file(WIRELESS_STATE "/feature-r24-suBeamforming","0");
  file(WIRELESS_STATE "/feature-r5-suBeamforming","1");
  file(WIRELESS_STATE "/feature-r5-muMimo","0");
  file(WIRELESS_STATE "/feature-r5-ofdma","0");
  char output[16384];
  CHECK(radio_read("r5",output,sizeof(output))>0);
  CHECK(strstr(output,"\"suBeamforming\":true") && strstr(output,"\"muMimo\":false"));
  CHECK(strstr(output,"\"twt\":null") && strstr(output,"\"txChains\":2,\"rxChains\":2"));
  CHECK(strstr(output,"\"twtResponderCapability\":true"));
  CHECK(radio_read("r24",output,sizeof(output))>0 && strstr(output,"\"muMimo\":null"));
  CHECK(strstr(output,"\"suBeamforming\":false"));
  struct json *j=parsed("{\"enabled\":true,\"channel\":\"40\",\"width\":80,\"power\":\"unchanged\",\"suBeamforming\":true,\"muMimo\":true,\"ofdma\":true}");
  CHECK(!radio_prepare(j,0,"r5",TX));
  CHECK(!radio_apply("r5",TX,false));
  unsigned value=0;
  CHECK(!radio_feature(1,1,&value,false) && value==1);
  CHECK(!radio_feature(1,2,&value,false) && value==1);
  CHECK(!radio_apply("r5",TX,true));
  CHECK(!radio_feature(1,1,&value,false) && value==0);
  CHECK(!radio_feature(1,2,&value,false) && value==0);
  free(j);
  const char *invalid[]={
    "{\"enabled\":true,\"channel\":\"40\",\"width\":80,\"power\":\"unchanged\",\"twt\":true}",
    "{\"enabled\":true,\"channel\":\"40\",\"width\":80,\"power\":\"unchanged\",\"suBeamforming\":false,\"muMimo\":true}",
    "{\"enabled\":true,\"channel\":\"40\",\"width\":80,\"power\":\"unchanged\",\"ofdma\":\"1;id\"}"
  };
  for (unsigned n=0;n<3;n++) { j=parsed(invalid[n]); CHECK(radio_prepare(j,0,"r5",TX)<0); free(j); }
}
static int cleanup(const char *path, const struct stat *st, int kind,
                   struct FTW *entry) {
  (void)st;
  (void)kind;
  (void)entry;
  return remove(path);
}
int main(void) {
  char root[] = "/tmp/mgmt-adapters-XXXXXX";
  CHECK(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  mgmt_test = true;
  fixture();
  directory("/proc/net");
  file("/proc/net/arp", "IP address HW type Flags HW address Mask Device\n"
       "198.18.0.110 0x1 0x2 02:00:00:00:00:02 * br0\n"
       "198.18.0.111 0x1 0x2 02:00:00:00:00:03 * fixture-wan\n"
       "198.18.0.112 0x1 0x0 02:00:00:00:00:04 * br0\n");
  char static_ip[16], static_zone[6], static_config[2048];
  CHECK(!lease_identity("02:00:00:00:00:02", static_ip, static_zone, false));
  CHECK(!strcmp(static_ip,"198.18.0.110")&&!strcmp(static_zone,"home"));
  CHECK(lease_identity("02:00:00:00:00:03", static_ip, static_zone, false)<0);
  CHECK(lease_identity("02:00:00:00:00:04", static_ip, static_zone, false)<0);
  CHECK(policy_read_component("deviceblock","02:00:00:00:00:02",static_config,sizeof(static_config))>0);
  delayed_ap_status_test();
  wireless_tests();
  policy_tests();
  radio_feature_tests();
  CHECK(!nftw(root, cleanup, 16, FTW_DEPTH | FTW_PHYS));
  printf("wireless/policy: %u assertions passed\n", assertions);
  return 0;
}
