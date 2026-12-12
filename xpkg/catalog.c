/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Machine-readable, bounded pages for the authenticated local management UI. */
#include "sync.h"
#include "transaction.h"
#include "planner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void quoted(const char *s) {
  putchar('"');
  for (;*s;s++) {
    unsigned char c=*s;
    if (c<' ' || c>=127) printf("\\u%04x",c);
    else { if(c=='"'||c=='\\') putchar('\\'); putchar(c); }
  }
  putchar('"');
}
int rpk_catalog(unsigned offset,char *error,unsigned n) {
  enum { page_size=16 };
  if (geteuid() || offset>RPK_INSTALLED_MAX+RPK_MAX_SNAPSHOT_PACKAGES) return -1;
  struct rpk_snapshot *index=calloc(1,sizeof(*index));
  struct rpk_installed *items=calloc(RPK_INSTALLED_MAX,sizeof(*items));
  unsigned count=0,total=0,printed=0;
  char reason[128]={0};
  int rc=-1;
  if (!items || !index || rpk_installed_load(items,&count,error,n)) goto done;
  if (rpk_index_read(index,reason,sizeof(reason))) memset(index,0,sizeof(*index));
  printf("{\"sequence\":\"%llu\",\"installed\":%u,\"indexed\":%u,\"rows\":[",
         (unsigned long long)index->sequence,count,index->count);
  for(unsigned i=0;i<index->count+count;i++){
    const struct rpk_snapshot_entry *entry=i<index->count?index->entries+i:NULL;
    const struct rpk_package *local=NULL;
    if(entry){
      for(unsigned j=0;j<count;j++)
        if(!strcmp(items[j].package.name,entry->name)) local=&items[j].package;
    }else{
      local=&items[i-index->count].package;
      unsigned j=0;
      while(j<index->count && strcmp(index->entries[j].name,local->name))j++;
      if(j<index->count)continue;
    }
    if(total++<offset || printed==page_size)continue;
    if(printed++)putchar(',');
    printf("{\"name\":");quoted(entry?entry->name:local->name);
    printf(",\"local\":");quoted(local?local->version:"");
    printf(",\"version\":");quoted(entry?entry->version:"");
    printf(",\"size\":%llu,\"upgrade\":%s}",entry?(unsigned long long)entry->size:0,
           entry&&local&&rpk_version_compare(entry->version,local->version)>0?"true":"false");
  }
  printf("],\"total\":%u}\n",total);
  rc=ferror(stdout)?-1:0;
done:
  free(items);free(index);
  return rc;
}
