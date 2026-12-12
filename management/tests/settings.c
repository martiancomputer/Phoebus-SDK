/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../settings.c"
#include <assert.h>
#include <ftw.h>

static bool hang_apply, fail_rollback;
static int fake_read(const char *target, char *output, size_t capacity) {
  (void)target;
  return snprintf(output, capacity, "{}");
}
static int fake_prepare(const struct json *json, int params, const char *target,
                        const char *directory) {
  (void)json;
  (void)params;
  (void)target;
  (void)directory;
  return 0;
}
static int fake_apply(const char *target, const char *directory,
                      bool rollback) {
  (void)target;
  (void)directory;
  if (rollback && fail_rollback)
    return -1;
  if (!rollback && hang_apply)
    sleep(60);
  const char *value = rollback ? "old" : "new";
  return platform_write(RUNTIME "/mgmtd/result", value, strlen(value), 0600);
}
static const struct settings_adapter adapter = {"fixture", false, fake_read,
                                                fake_prepare, fake_apply, NULL};
bool wifi_busy(void) { return false; }
static void directory(const char *path) {
  char actual[768];
  path_name(actual, sizeof(actual), path);
  assert(!mkdir(actual, 0700));
}
static void reap_worker(void) {
  assert(worker_pid > 0);
  pid_t pid = worker_pid;
  int status;
  assert(waitpid(pid, &status, 0) == pid);
  assert(settings_reaped(pid, status));
}
static void launch(void) {
  assert(!worker_pid);
  memset(&transaction, 0, sizeof(transaction));
  transaction.magic = SETTINGS_JOURNAL_MAGIC;
  transaction.version = 1;
  transaction.phase = SETTINGS_APPLYING;
  transaction.previous_offload = -1;
  strcpy(transaction.component, "fixture");
  strcpy(transaction.target, "router");
  strcpy(transaction.transaction_id, "tx_fixture");
  assert(!save_journal());
  assert(!launch_worker(false));
}
static void result_is(const char *expected) {
  char actual[32];
  assert(settings_read_file(RUNTIME "/mgmtd/result", actual, sizeof(actual)) >
         0);
  assert(!strcmp(expected, actual));
}
static int remove_fixture(const char *path, const struct stat *st, int type,
                          struct FTW *walk) {
  (void)st;
  (void)type;
  (void)walk;
  return remove(path);
}
int main(void) {
  char root[] = "/tmp/management-settings.XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  mgmt_test = true;
  directory("/run");
  directory(RUNTIME);
  directory(RUNTIME "/mgmtd");
  assert(!settings_register_adapters(&adapter, 1));
  assert(!settings_init());
  directory("/proc");directory("/proc/fc");directory("/proc/fc/ctrl");
  assert(!platform_write("/proc/fc/ctrl/hwnat","4: CPU mode\n",12,0600));
  char accelerator[32];assert(accelerator_read("router",accelerator,sizeof accelerator)>0);
  assert(!strcmp(accelerator,"{\"mode\":4}"));
  for(unsigned mode=0;mode<=4;mode++){
    char data[64];struct json parsed;snprintf(data,sizeof data,"{\"mode\":%u}",mode);
    assert(!json_parse(&parsed,data,strlen(data)));
    assert(!accelerator_prepare(&parsed,0,"router",SETTINGS_DIRECTORY));
    assert(settings_get(SETTINGS_DIRECTORY,"accelerator-new",accelerator,sizeof accelerator)>0);
    assert(!strcmp(accelerator,data));
  }
  /* Confirming a forwarding change must not persist temporary CPU mode.
   * An explicit accelerator change must retain its candidate instead.
   */
  memset(&transaction, 0, sizeof(transaction));
  strcpy(transaction.component, "wireguard");
  transaction.previous_offload = 1;
  assert(!resume_confirmed_offload());
  assert(offload_mode() == 1);
  assert(!platform_write("/proc/fc/ctrl/hwnat", "4: CPU mode\n", 12, 0600));
  strcpy(transaction.component, "accelerator");
  assert(!resume_confirmed_offload());
  assert(offload_mode() == 4);
  strcpy(transaction.component, "wireguard");
  transaction.previous_offload = -1;
  assert(!resume_confirmed_offload());
  assert(offload_mode() == 4);

  assert(!platform_write(RUNTIME "/mgmtd/network-sqm.json","{\"enabled\":true}",16,0600));
  assert(!offload_set(1) && offload_mode() == 4);
  struct json sqm_accelerator;
  const char *unsafe = "{\"mode\":1}";
  assert(!json_parse(&sqm_accelerator,unsafe,strlen(unsafe)));
  assert(accelerator_prepare(&sqm_accelerator,0,"router",SETTINGS_DIRECTORY));
  strcpy(transaction.component,"wireguard"); transaction.previous_offload=1;
  assert(!resume_confirmed_offload() && offload_mode() == 4);
  assert(!platform_write(RUNTIME "/mgmtd/network-sqm.json","{\"enabled\":false}",17,0600));
  assert(!resume_confirmed_offload() && offload_mode() == 1);
  assert(!platform_write(RUNTIME "/mgmtd/network-sqm-offload","2\n",2,0600));
  assert(!settings_put(SETTINGS_DIRECTORY,"network-old-sqm","{\"enabled\":true}",16,0600));
  strcpy(transaction.component,"sqm"); transaction.previous_offload=4;
  assert(!resume_confirmed_offload() && offload_mode() == 2);
  /* A subsequent manual change supersedes the old pre-SQM checkpoint. */
  assert(!settings_put(SETTINGS_DIRECTORY,"network-old-sqm","{\"enabled\":false}",17,0600));
  transaction.previous_offload=1;
  assert(!resume_confirmed_offload() && offload_mode() == 1);

  const char *invalid[]={"{\"mode\":5}","{\"mode\":-1}","{\"mode\":1,\"extra\":1}","{\"mode\":true}"};
  for(unsigned i=0;i<4;i++){struct json parsed;assert(!json_parse(&parsed,invalid[i],strlen(invalid[i])));assert(accelerator_prepare(&parsed,0,"router",SETTINGS_DIRECTORY));}

  assert(!settings_put(SETTINGS_DIRECTORY,"stale-optional","old",3,0600));
  assert(!clear_completed_payloads());
  char removed[8];
  assert(settings_get(SETTINGS_DIRECTORY,"stale-optional",removed,sizeof(removed))<0&&errno==ENOENT);
  assert(settings_read_file(SETTINGS_DIRECTORY "/nonce",removed,sizeof(removed))<0);
  char nonce_check[33];assert(settings_read_file(SETTINGS_DIRECTORY "/nonce",nonce_check,sizeof(nonce_check))==32);
  char before[67], after[67], public_config[64];
  assert(revision(&adapter, "router", before, public_config,
                  sizeof(public_config)) == 2);
  assert(!rotate_revision_nonce());
  assert(revision(&adapter, "router", after, public_config,
                  sizeof(public_config)) == 2);
  assert(strcmp(before, after));
  /* The public adapter output is unchanged, as with a password-only update.
   * Every accepted mutation invalidates all cached component revisions. */
  launch();
  reap_worker();
  assert(transaction.phase == SETTINGS_PENDING && settings_busy());
  result_is("new");
  assert(transaction.deadline <= boottime_ms() + MGMT_CONFIRM_SECONDS * 1000u);
  settings_configd_died();
  reap_worker();
  assert(transaction.phase == SETTINGS_REVERTED && !settings_busy());
  result_is("old");
  launch();
  reap_worker();
  transaction.deadline = boottime_ms() - 1;
  settings_tick();
  reap_worker();
  assert(transaction.phase == SETTINGS_REVERTED);
  result_is("old");
  hang_apply = true;
  launch();
  transaction.deadline = boottime_ms() - 1;
  settings_tick();
  assert(terminating_worker);
  reap_worker();
  assert(transaction.phase == SETTINGS_REVERTING);
  reap_worker();
  result_is("old");
  hang_apply = false;
  launch();
  reap_worker();
  assert(!settings_init());
  assert(transaction.phase == SETTINGS_REVERTING);
  reap_worker();
  result_is("old");
  launch();
  reap_worker();
  fail_rollback = true;
  settings_configd_died();
  reap_worker();
  assert(transaction.phase == SETTINGS_FAILED && !healthy && settings_busy());
  assert(settings_recovery_required());
  fail_rollback=false;
  begin_rollback();reap_worker();
  assert(transaction.phase==SETTINGS_REVERTED&&healthy&&!settings_busy());
  assert(!settings_recovery_required());
  /* A supervisor crash after durable publication must not roll the newly
   * confirmed configuration back merely because its RAM journal lagged.
   */
  directory("/etc");
  assert(!platform_write("/etc/persistent-config-required","",0,0600));
  launch();
  reap_worker();
  transaction.phase = SETTINGS_CONFIRMING;
  assert(!save_journal());
  assert(!commit_confirmed_settings("settings-commit-id",transaction.transaction_id));
  assert(!settings_init());
  assert(transaction.phase == SETTINGS_COMMITTED && !settings_busy());
  result_is("new");
  /* A crash before publication recovers the old generation instead. */
  launch();
  reap_worker();
  strcpy(transaction.transaction_id,"tx_unpublished");
  transaction.phase = SETTINGS_CONFIRMING;
  assert(!save_journal());
  assert(!settings_init());
  assert(transaction.phase == SETTINGS_REVERTING);
  reap_worker();
  result_is("old");
  directory("/etc/phoebus");
  assert(!platform_write(CONFIRM_POLICY,"30\n",3,0644));
  assert(confirmation_seconds()==30);
  launch();reap_worker();
  assert(transaction.phase==SETTINGS_PENDING && transaction.deadline<=boottime_ms()+30000);
  begin_rollback();reap_worker();
  assert(!platform_write(CONFIRM_POLICY,"0\n",2,0644));
  assert(confirmation_seconds()==0);
  assert(settings_window("recovery")==90 && settings_window("radio")==0);
  assert(!settings_put(SETTINGS_DIRECTORY,"restore-params","{}",2,0600));
  launch();reap_worker();
  assert(transaction.phase==SETTINGS_COMMITTED&&!settings_busy());
  assert(!platform_write(CONFIRM_POLICY,"999\n",4,0644));
  assert(confirmation_seconds()==MGMT_CONFIRM_SECONDS);
  const char *bad_windows[]={"-0\n","0\0junk","000\n","4294967296\n","0\ninvalid","15\n0"};
  for(size_t i=0;i<sizeof(bad_windows)/sizeof(*bad_windows);i++){
    assert(!platform_write(CONFIRM_POLICY,bad_windows[i],i==1?6:strlen(bad_windows[i]),0644));
    assert(confirmation_seconds()==MGMT_CONFIRM_SECONDS);
  }
  int extra_status;
  assert(waitpid(-1,&extra_status,WNOHANG) == -1 && errno == ECHILD);
  assert(!nftw(root, remove_fixture, 16, FTW_DEPTH | FTW_PHYS));
  puts("settings crash recovery, apply watchdog, timeout and fail-closed tests "
       "passed");
  return 0;
}
