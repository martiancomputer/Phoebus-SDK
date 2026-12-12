/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "progress.h"
#include <stdio.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
static uint64_t milliseconds(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
  return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static void size_text(char *out, size_t cap, double bytes) {
  static const char *const units[] = {"B", "KiB", "MiB", "GiB"};
  unsigned unit = 0;
  while (bytes >= 1024 && unit < 3) { bytes /= 1024; unit++; }
  snprintf(out, cap, "%.1f %s", bytes, units[unit]);
}
void rpk_progress_start(struct rpk_progress *p, const char *label, uint64_t total) {
  *p = (struct rpk_progress){label,total,milliseconds(),0};
}
void rpk_progress_update(struct rpk_progress *p, uint64_t done, int finished) {
  uint64_t now=milliseconds(), elapsed=now>=p->started_ms?now-p->started_ms:0;
  int tty=isatty(STDERR_FILENO);
  /* Pipes/logs retain phase results without emitting terminal escape codes. */
  if (!tty && !finished) return;
  if (!finished && p->last_ms && now-p->last_ms<250) return;
  p->last_ms=now;
  unsigned percent=p->total ? (unsigned)(done>=p->total?100:(long double)done*100/p->total):0;
  char amount[32], total[32], rate[32], suffix[160];
  size_text(amount,sizeof amount,(double)done);
  size_text(total,sizeof total,(double)p->total);
  size_text(rate,sizeof rate,elapsed?(double)done*1000/elapsed:0);
  unsigned long long seconds=elapsed/1000;
  if (p->total)
    snprintf(suffix,sizeof suffix,"%s / %s  %s/s  %02llu:%02llu %3u%%",amount,total,rate,seconds/60,seconds%60,percent);
  else
    snprintf(suffix,sizeof suffix,"%s  %s/s  %02llu:%02llu%s",amount,rate,seconds/60,seconds%60,finished?" done":"");
  char label[49];unsigned len=0;
  for (const unsigned char *s=(const unsigned char *)p->label;*s && len<sizeof label-1;s++)
    label[len++]=(*s>=32 && *s<127)?(char)*s:'?';
  label[len]=0;
  struct winsize ws={0};
  unsigned columns=80;
  if (tty && !ioctl(STDERR_FILENO,TIOCGWINSZ,&ws) && ws.ws_col) columns=ws.ws_col;
  int width=(int)columns-(int)len-(int)__builtin_strlen(suffix)-5;
  if(width>40)width=40;
  if(tty)fputc('\r',stderr);
  fprintf(stderr,"%s ",label);
  if (tty && p->total && width>=8) {
    fputc('[',stderr);
    for(int i=0;i<width;i++)fputc((unsigned)i<(unsigned)width*percent/100?'#':'-',stderr);
    fputs("] ",stderr);
  }
  fputs(suffix,stderr);
  if(tty)fputs("\033[K",stderr);
  if(!tty||finished)fputc('\n',stderr);
  fflush(stderr);
}
