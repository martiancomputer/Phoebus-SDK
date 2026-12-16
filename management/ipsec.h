/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "ipsec-config.h"
#include "policy.h"
#include <openssl/pem.h>
#include <openssl/x509v3.h>

/* The web API never accepts paths, shell fragments or raw swanctl files. */
static int ike_home(char out[20], const struct ike_profile *p) {
  char network[20], *slash;
  struct in_addr address, peer;
  strcpy(network,p->remote);
  slash=strchr(network,'/');
  if (!slash) return -1;
  *slash++=0;
  unsigned bits=(unsigned)strtoul(slash,NULL,10);
  if (!bits || bits>32 || inet_pton(AF_INET,network,&address)!=1 ||
      inet_pton(AF_INET,p->peer,&peer)!=1) return -1;
  const char *zones[]={"home","iot","guest"};
  for (unsigned z=0;z<3;z++) {
    char gateway[16];
    unsigned prefix;
    if (wireless_zone_network(zones[z],gateway,sizeof(gateway),&prefix)) {
      if (!z) return -1;
      continue;
    }
    struct in_addr local;
    if (!prefix || prefix>30 || inet_pton(AF_INET,gateway,&local)!=1) return -1;
    uint32_t mask=htonl(UINT32_MAX<<(32-prefix));
    uint32_t shared=mask & htonl(UINT32_MAX<<(32-bits));
    if (!((local.s_addr^address.s_addr)&shared) ||
        !((local.s_addr^peer.s_addr)&mask)) return -1;
    if (!z) {
      local.s_addr &= mask;
      if (!inet_ntop(AF_INET,&local,gateway,sizeof(gateway))) return -1;
      snprintf(out,20,"%s/%u",gateway,prefix);
    }
  }
  return 0;
}

static int ike_credentials(const struct ike_profile *p, bool install) {
  if (!strcmp(p->auth,"psk")) return strlen(p->secret)>=32?0:-1;
  const char *files[]={"ca.pem","local.pem","key.pem"};
  const char *dirs[]={IKE_CONF "/x509ca",IKE_CONF "/x509",IKE_CONF "/private"};
  X509 *cert=NULL,*ca=NULL;
  X509_STORE *trust=NULL;
  X509_STORE_CTX *ctx=NULL;
  EVP_PKEY *key=NULL;
  char data[16384],path[128];
  int rc=-1;
  struct stat st;
  for (unsigned i=0;i<3;i++) {
    snprintf(path,sizeof(path),IKE_CERTS "/%s",files[i]);
    int fd=fixed_open(path,O_RDONLY|O_NONBLOCK,0);
    bool safe=fd>=0 && !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
      st.st_uid==(mgmt_test?geteuid():0) && !(st.st_mode & (i==2?0077:0022));
    close_fd(&fd);
    if (!safe) goto end;
    int n=settings_read_file(path,data,sizeof(data));
    if (n<=0 || memchr(data,0,n)) goto end;
    BIO *b=BIO_new_mem_buf(data,n);
    if (!b) goto end;
    if (i==0) ca=PEM_read_bio_X509(b,NULL,NULL,NULL);
    if (i==1) cert=PEM_read_bio_X509(b,NULL,NULL,NULL);
    if (i==2) key=PEM_read_bio_PrivateKey(b,NULL,NULL,(void *)"");
    BIO_free(b);
    if (install && settings_put(dirs[i],files[i],data,n,0600)) goto end;
  }
  trust=X509_STORE_new(); ctx=X509_STORE_CTX_new();
  if (!trust || !ctx || !key || !cert || !ca || X509_check_ca(ca)<=0 ||
      X509_check_private_key(cert,key)!=1 || X509_STORE_add_cert(trust,ca)!=1 ||
      X509_STORE_CTX_init(ctx,trust,cert,NULL)!=1) goto end;
  X509_VERIFY_PARAM *param=X509_STORE_CTX_get0_param(ctx);
  X509_VERIFY_PARAM_set_hostflags(param,X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
  /* A cold boot may precede time sync. IKE always checks peer validity. */
  if (time(NULL)<1700000000) X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_NO_CHECK_TIME);
  if (X509_VERIFY_PARAM_set1_host(param,p->local_id,0)==1 && X509_verify_cert(ctx)==1) rc=0;
end:
  X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
  explicit_bzero(data,sizeof(data));
  EVP_PKEY_free(key); X509_free(cert); X509_free(ca);
  return rc;
}

static int ike_read(const char *target,char *out,size_t cap) {
  struct ike_profile p={0};
  if (strcmp(target,"router") || ike_load(&p)) return -1;
  char sas[4096];
  const char *const argv[]={"/usr/sbin/swanctl","--list-sas","--ike","site","--noblock",NULL};
  const char *status="Disabled";
  if (p.enabled) {
    status="Waiting for WAN or IKE service";
    if (!access(IKE_RUN "/charon.vici",F_OK) &&
        platform_run(argv,NULL,0,sas,sizeof(sas),1200)>=0)
      status=strstr(sas,"INSTALLED")?"Tunnel installed":
             strstr(sas,"ESTABLISHED")?"IKE established":"No active tunnel";
  }
  struct buffer b;
  buffer_init(&b,out,cap);
  buffer_printf(&b,"{\"enabled\":%s,\"inbound\":%s,\"responder\":%s,\"hasKey\":%s,"
                "\"status\":\"%s\",\"peer\":",p.enabled?"true":"false",p.inbound?"true":"false",
                p.responder?"true":"false",*p.secret?"true":"false",status);
  buffer_string(&b,p.peer);
  buffer_printf(&b,",\"remote\":");buffer_string(&b,p.remote);
  buffer_printf(&b,",\"localId\":");buffer_string(&b,p.local_id);
  buffer_printf(&b,",\"remoteId\":");buffer_string(&b,p.remote_id);
  buffer_printf(&b,",\"auth\":");buffer_string(&b,*p.auth?p.auth:"psk");
  buffer_printf(&b,"}");
  explicit_bzero(&p,sizeof(p));
  return b.failed?-1:(int)b.used;
}

static int ike_prepare(const struct json *j,int at,const char *target,const char *dir) {
  struct ike_profile p={0},old={0};
  char text[2048],home[20];
  struct buffer b;
  int rc=-1;
  if (strcmp(target,"router") || ike_parse(j,at,&p) || ike_load(&old)) goto done;
  if (!p.enabled) { p=old; p.enabled=false; }
  else {
    if (ike_home(home,&p)) goto done;
    if (!strcmp(p.auth,"pubkey")) explicit_bzero(p.secret,sizeof(p.secret));
    else if (!*p.secret && !strcmp(old.peer,p.peer) && !strcmp(old.local_id,p.local_id) &&
             !strcmp(old.remote_id,p.remote_id)) strcpy(p.secret,old.secret);
    if (ike_credentials(&p,false)) {
      const char *reason=!strcmp(p.auth,"psk")?"ipsec_key_required":"ipsec_certificate_invalid";
      settings_put(dir,"adapter-failure",reason,strlen(reason),0600);
      goto done;
    }
  }
  buffer_init(&b,text,sizeof(text));
  buffer_printf(&b,"{\"enabled\":%s,\"responder\":%s,\"inbound\":%s,\"peer\":",
                p.enabled?"true":"false",p.responder?"true":"false",p.inbound?"true":"false");
  buffer_string(&b,p.peer);
  buffer_printf(&b,",\"remote\":");buffer_string(&b,p.remote);
  buffer_printf(&b,",\"localId\":");buffer_string(&b,p.local_id);
  buffer_printf(&b,",\"remoteId\":");buffer_string(&b,p.remote_id);
  buffer_printf(&b,",\"auth\":");buffer_string(&b,p.auth);
  buffer_printf(&b,",\"password\":");buffer_string(&b,p.secret);
  buffer_printf(&b,"}");
  if (!b.failed && !settings_snapshot_file(dir,"ike-old",IKE_STATE) &&
      !settings_put(dir,"ike-new",text,b.used,0600)) rc=0;
done:
  explicit_bzero(text,sizeof(text)); explicit_bzero(&p,sizeof(p)); explicit_bzero(&old,sizeof(old));
  return rc;
}

static int ike_render(const struct ike_profile *p,const char *home,char *out,size_t cap) {
  struct buffer b;
  buffer_init(&b,out,cap);
  buffer_printf(&b,
    "connections {\n site {\n version = 2\n remote_addrs = %s\n"
    " proposals = aes256gcm16-prfsha384-ecp384,aes128gcm16-prfsha256-ecp256,chacha20poly1305-prfsha256-curve25519\n"
    " mobike = no\n dpd_delay = 30s\n keyingtries = 0\n fragmentation = yes\n"
    " if_id_in = 167\n if_id_out = 167\n"
    " local {\n id = @%s\n auth = %s\n%s }\n"
    " remote {\n id = @%s\n auth = %s\n }\n"
    " children {\n lan {\n local_ts = %s\n remote_ts = %s\n"
    " esp_proposals = aes256gcm16,aes128gcm16,chacha20poly1305\n"
    " start_action = %s\n dpd_action = %s\n close_action = %s\n }\n }\n }\n}\n",
    p->peer,p->local_id,p->auth,!strcmp(p->auth,"pubkey")?" certs = local.pem\n":"",
    p->remote_id,p->auth,home,p->remote,p->responder?"none":"start",
    p->responder?"clear":"restart",p->responder?"none":"start");
  if (!strcmp(p->auth,"psk")) {
    buffer_printf(&b,"secrets {\n ike-site {\n id-local = @%s\n id-remote = @%s\n secret = 0x",
                  p->local_id,p->remote_id);
    for (const unsigned char *s=(const unsigned char *)p->secret;*s;s++)
      buffer_printf(&b,"%02x",*s);
    buffer_printf(&b,"\n }\n}\n");
  }
  return b.failed?-1:(int)b.used;
}

static int ike_runtime(void) {
  const char *dirs[]={IKE_RUN,IKE_CONF,IKE_CONF "/private",IKE_CONF "/x509",IKE_CONF "/x509ca"};
  for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);i++) {
    char path[768]; struct stat st;
    path_name(path,sizeof(path),dirs[i]);
    if ((mkdir(path,0700) && errno!=EEXIST) || lstat(path,&st) || !S_ISDIR(st.st_mode) ||
        st.st_uid!=(mgmt_test?geteuid():0) || (st.st_mode & 0077)) return -1;
  }
  const char *files[]={IKE_CONF "/swanctl.conf",IKE_CONF "/private/key.pem",
                       IKE_CONF "/x509/local.pem",IKE_CONF "/x509ca/ca.pem"};
  for (unsigned i=0;i<sizeof(files)/sizeof(*files);i++) {
    char path[768];
    path_name(path,sizeof(path),files[i]);
    if (unlink(path) && errno!=ENOENT) return -1;
  }
  return 0;
}

static int ike_start(const struct ike_profile *p) {
  char home[20],config[2048];
  if (ike_home(home,p) || ike_credentials(p,true)) return -1;
  int n=ike_render(p,home,config,sizeof(config));
  int rc=n<0 || settings_put(IKE_CONF,"swanctl.conf",config,(size_t)n,0600);
  explicit_bzero(config,sizeof(config));
  if (rc) return -1;
  const char *const link[]={"/usr/libexec/ipsec-link","up",p->remote,NULL};
  return run(link) || platform_service("ipsec",true) ? -1:0;
}

int ipsec_boot_start(void) {
  struct ike_profile p={0};
  int rc=ike_load(&p);
  if (!rc && p.enabled) rc=ike_runtime() || ike_start(&p);
  explicit_bzero(&p,sizeof(p));
  return rc?-1:0;
}

static int ike_apply(const char *target,const char *dir,bool rollback) {
  const char *const down[]={"/usr/libexec/ipsec-link","down",NULL};
  struct ike_profile p={0};
  if (strcmp(target,"router") || platform_service("ipsec",false) || run(down) ||
      ike_runtime()) return -1;
  int failed=rollback?settings_restore_file(dir,"ike-old",IKE_STATE):
                      settings_install(dir,"ike-new",IKE_STATE,0600);
  /* Install the plaintext guard before activating routes. Keep the XFRM
   * device up across carrier changes; no SA means the kernel drops traffic. */
  if (!failed) failed=ike_load(&p) || policy_reconcile() || (p.enabled && ike_start(&p));
  explicit_bzero(&p,sizeof(p));
  return failed?-1:0;
}
