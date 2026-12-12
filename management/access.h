/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ROUTER_ACCESS_H
#define ROUTER_ACCESS_H
#define WEB_POLICY "/etc/phoebus/web-access.conf"
struct web_policy { unsigned seconds, sessions, tailnet, burst, requests, handshakes; };
static inline struct web_policy web_policy_read(void) {
  struct web_policy p;
  char data[96], extra;
  if (read_small(WEB_POLICY,data,sizeof(data))>0 &&
      sscanf(data,"%u %u %u %u %u %u %c",&p.seconds,&p.sessions,&p.tailnet,&p.burst,&p.requests,&p.handshakes,&extra)==6 &&
      (p.seconds==900||p.seconds==1800||p.seconds==3600) &&
      (p.sessions==1||p.sessions==2) && p.tailnet<=1 && p.burst>=4 && p.burst<=20 && p.requests>=4 && p.requests<=20 && p.handshakes>=1 && p.handshakes<=3) return p;
  return (struct web_policy){MGMT_SESSION_SECONDS,2,0,12,9,3};
}
#endif
