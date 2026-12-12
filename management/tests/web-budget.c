/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exercise the actual admission logic on a deterministic clock, without sockets. */
#include "../mgmt-limits.h"
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <assert.h>
static uint64_t now=100000;
static unsigned events;
static uint64_t boottime_ms(void){return now;}
static int read_small(const char *unused,char *out,size_t n){
  (void)unused;(void)out;(void)n;return -1;
}
static void guard_event(const char *type,const char *ip){
  assert(!strcmp(type,"flood")&&*ip);
  events++;
}
struct http_client { int fd; bool remote,handshake; char source[INET6_ADDRSTRLEN]; };
struct web { struct http_client clients[MGMT_HTTP_CLIENTS]; };
#include "../access.h"
#include "../web-budget.h"
int main(void){
  const char *a="192.0.2.1", *b="2001:db8::1", *c="2001:db8::2";
  for(int i=0;i<12;i++)assert(budget_charge(a,true,CONNECTION,0));
  assert(!budget_charge(a,true,CONNECTION,0));
  for(int i=0;i<9;i++)assert(budget_charge(a,true,REQUEST,0));
  assert(!budget_charge(a,true,REQUEST,0));
  for(int i=0;i<12;i++)assert(budget_charge(b,true,CONNECTION,0));
  assert(!budget_charge(c,true,CONNECTION,0));
  assert(budget_charge(c,false,CONNECTION,0));
  assert(budget_charge(a,true,ERROR_PAGE,4096));
  assert(!budget_charge(a,true,ERROR_PAGE,1));
  now+=1000;
  for(int i=0;i<4;i++)assert(budget_charge(a,true,ERROR_PAGE,64));
  assert(!budget_charge(a,true,ERROR_PAGE,64));
  for(int i=0;i<32;i++)(void)budget_charge(a,true,REQUEST,0);
  assert(local_ban(a,true,now)&&!local_ban(a,false,now)&&events==1);
  now+=30000;
  assert(!local_ban(a,true,now)&&budget_charge(a,true,REQUEST,0));
  struct web w={0};
  for(int i=0;i<MGMT_HTTP_CLIENTS;i++)w.clients[i].fd=i<3?i:-1;
  for(int i=0;i<3;i++)w.clients[i].remote=true;
  assert(!capacity_available(&w,c,true)&&capacity_available(&w,c,false));
  for(int i=0;i<6;i++)w.clients[i]=(struct http_client){.fd=i,.remote=true,.handshake=true};
  assert(!capacity_available(&w,c,true)&&capacity_available(&w,c,false));
  assert(sizeof(denied_page)<1024&&!strstr(denied_page,"<script"));
  puts("PASS isolated peer, global, TLS, request and denial budgets, LAN reserve and cooldown");
}
