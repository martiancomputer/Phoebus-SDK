/* SPDX-License-Identifier: GPL-2.0-or-later */
/* HTTP/1.1, one request per connection. These limits survive guardd failure.
 * Dedicated tables keep remote traffic out of the LAN reserve. */
struct admission {
  char source[INET6_ADDRSTRLEN];
  uint64_t start, blocked, last;
  unsigned connects, requests, errors, bytes, excess;
};
struct budgets {
  struct admission total, peer[64];
};
static struct budgets budgets[2];
static const char denied_page[] =
  "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'>"
  "<title>Phoebus / Access</title><style>body{background:#f4f3ed;color:#141514;"
  "font:16px Arial;margin:9vw}b{border-top:4px solid #ff571d;padding-top:12px}"
  "h1{font-size:clamp(32px,6vw,90px);letter-spacing:-.055em;max-width:16ch}</style>"
  "<b>PHOEBUS / 403</b><h1>Access is disabled from this network.</h1>"
  "<p>Contact the administrator or log in from an authorized network.</p>";

static struct web_policy listener_limits;
static uint64_t limits_until;
static void update_limits(uint64_t now){
  if(now>=limits_until){listener_limits=web_policy_read();limits_until=now+1000;}
}
enum charge { CONNECTION, REQUEST, ERROR_PAGE };
static bool budget_charge(const char *ip, bool remote, enum charge kind, unsigned bytes) {
  uint64_t now=boottime_ms();
  if(remote)update_limits(now);
  struct budgets *group=&budgets[remote];
  struct admission *p=NULL,*free_slot=NULL;
  for(unsigned i=0;i<64;i++){
    struct admission *candidate=group->peer+i;
    if(!strcmp(candidate->source,ip)){p=candidate;break;}
    if(!*candidate->source || (now>=candidate->blocked&&now-candidate->last>=60000))
      free_slot=candidate;
  }
  if(!p){
    if(!free_slot)return false;
    p=free_slot;*p=(struct admission){0};
    snprintf(p->source,sizeof(p->source),"%s",ip);
  }
  if(now<p->blocked)return false;
  if(now-p->last>=10000)p->excess=0;
  p->last=now;
  for(int global=0;global<2;global++){
    struct admission *a=global?&group->total:p;
    if(now-a->start>=1000){
      a->start=now;a->connects=a->requests=a->errors=a->bytes=0;
    }
    unsigned max=global?(remote?24:160):(remote?listener_limits.burst:96);
    bool allowed=kind==CONNECTION ? ++a->connects<=max :
                 kind==REQUEST ? ++a->requests<=(remote&&!global?listener_limits.requests:max*3/4) :
                 (++a->errors<=(remote?(global?12:4):(global?40:24)) && (a->bytes+=bytes)<=(remote?(global?16384:4096):(global?49152:32768)));
    if(!allowed){
      if(!global && ++p->excess>=16){
        p->blocked=now+30000;p->excess=0;
        guard_event("flood",ip);
      }
      return false;
    }
  }
  return true;
}
static bool local_ban(const char *source,bool remote,uint64_t now) {
  for(unsigned i=0;i<64;i++){
    const struct admission *p=budgets[remote].peer+i;
    if(now<p->blocked&&!strcmp(source,p->source))return true;
  }
  return false;
}
static bool capacity_available(struct web *w,const char *ip,bool remote){
  unsigned handshakes=0,active=0,same=0;
  for(unsigned i=0;i<MGMT_HTTP_CLIENTS;i++){
    struct http_client *c=w->clients+i;
    if(c->fd<0||c->remote!=remote)continue;
    active++;handshakes+=!c->handshake;same+=!strcmp(c->source,ip);
  }
  return active<(remote?6:16)&&handshakes<(remote?listener_limits.handshakes:8)&&same<(remote?4:12);
}
