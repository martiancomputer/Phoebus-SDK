/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Read-only, authenticated maintenance diagnostics. This board has one
 * physical NAND. UBI's emulated MTD volumes must never be counted twice. */
#include <sys/statfs.h>
#include <fcntl.h>
static int media_text(const char *directory,const char *name,char *out,size_t cap) {
  char path[144];
  if(snprintf(path,sizeof(path),"%s/%s",directory,name)>=(int)sizeof(path) ||
     read_small(path,out,cap)<=0)return -1;
  out[strcspn(out,"\r\n")]=0;
  return 0;
}
static long media_number(const char *directory,const char *name) {
  char value[40],*end;
  if(media_text(directory,name,value,sizeof(value)))return -1;
  errno=0;
  long n=strtol(value,&end,10);
  return errno||end==value||*end||n<0?-1:n;
}
static int storage_report(char *out,size_t cap) {
  char dir[96],name[40],ubi[80],mounted[64],line[1024],data[768];
  long boot=-1,env=-1,system=-1,system_id=-1,peb=-1,bad=-1,ecc=-1;
  for(int i=0;i<16;i++){
    snprintf(dir,sizeof(dir),"/sys/class/mtd/mtd%d",i);
    if(media_text(dir,"name",name,sizeof(name)))continue;
    long bytes=media_number(dir,"size"),offset=media_number(dir,"offset");
    if(!strcmp(name,"boot")&&offset==0)boot=bytes;
    if(!strcmp(name,"env")&&offset==boot)env=bytes;
    if(!strcmp(name,"system")&&boot>0&&env>0&&offset==boot+env){
      system_id=i;system=bytes;peb=media_number(dir,"erasesize");
      bad=media_number(dir,"bad_blocks");ecc=media_number(dir,"ecc_failures");
      break;
    }
  }
  if(system<=0 || peb<=0)return -1;
  /* /proc/mounts is a symlink. Keep the no-follow rule on the final
   * component and read whole records even after the first procfs page. */
  int fd=fixed_open("/proc/self/mounts",O_RDONLY,0);
  if(fd<0)return -1;
  FILE *mounts=fdopen(fd,"r");
  if(!mounts){close_fd(&fd);return -1;}
  int unit=-1;
  while(fgets(line,sizeof(line),mounts)){
    if(!strchr(line,'\n')&&!feof(mounts)){
      int c;
      do {c=fgetc(mounts);} while(c!='\n'&&c!=EOF);
      continue;
    }
    char path[64],type[32];int index;
    if(sscanf(line,"%63s %63s %31s",mounted,path,type)==3&&!strcmp(path,"/data")&&
       !strcmp(type,"ubifs")&&sscanf(mounted,"ubi%2d",&index)==1&&index>=0&&index<32){
      char expected[48];snprintf(expected,sizeof(expected),"ubi%d:rootdata",index);
      if(!strcmp(mounted,expected)){unit=index;break;}
    }
  }
  fclose(mounts);
  if(unit<0)return -1;
  snprintf(ubi,sizeof(ubi),"/sys/class/ubi/ubi%d",unit);
  if(media_number(ubi,"mtd_num")!=system_id)return -1;
  long leb=media_number(ubi,"eraseblock_size"),avail=media_number(ubi,"avail_eraseblocks");
  long reserve=media_number(ubi,"reserved_for_bad"),kernel=-1,allocated=-1,root=-1;
  if(leb<=0||leb>peb||avail<0||avail>system/peb)return -1;
  for(int i=0;i<32;i++){
    snprintf(dir,sizeof(dir),"%s_%d",ubi,i);
    if(media_text(dir,"name",name,sizeof(name)))continue;
    long count=media_number(dir,"reserved_ebs"),bytes=media_number(dir,"usable_eb_size");
    if(count<0||count>system/peb||bytes<=0||bytes>leb)return -1;
    if(!strcmp(name,"kernel")){allocated=count*bytes;kernel=media_number(dir,"data_bytes");}
    if(!strcmp(name,"rootdata"))root=count*bytes;
  }
  struct statfs fs;path_name(data,sizeof(data),"/data");
  if(statfs(data,&fs)||(unsigned long)fs.f_type!=0x24051905UL||fs.f_bsize<=0||
     fs.f_bavail>fs.f_bfree||fs.f_bfree>fs.f_blocks)return -1;
  unsigned long long capacity=(unsigned long long)fs.f_blocks*fs.f_bsize;
  if(kernel<=0||allocated<kernel||root<=0||capacity>(unsigned long long)root||
     (long long)allocated+root+avail*leb>system)return -1;
  char release[64]="";
  if(media_text("/usr/share","firmware-release",release,sizeof(release)) ||
     release[strspn(release,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_")])release[0]=0;
  int n=snprintf(out,cap,"{\"boot\":%ld,\"env\":%ld,\"system\":%ld,\"kernel\":%ld,"
    "\"kernelCapacity\":%ld,\"rootVolume\":%ld,\"rootCapacity\":%llu,\"used\":%llu,"
    "\"available\":%llu,\"unallocated\":%ld,\"badReserve\":%ld,\"bad\":%ld,\"ecc\":%ld,\"release\":\"%s\"}",
    boot,env,system,kernel,allocated,root,capacity,
    (unsigned long long)(fs.f_blocks-fs.f_bfree)*fs.f_bsize,
    (unsigned long long)fs.f_bavail*fs.f_bsize,avail*leb,
    reserve>=0&&reserve<=system/peb?reserve*peb:-1,bad,ecc,release);
  return n<0||(size_t)n>=cap?-1:n;
}
static int catalog_report(const char *target,char *out,size_t cap){
  if(!*target||strlen(target)>3||target[strspn(target,"0123456789")]||atoi(target)>192)return -1;
  const char *const argv[]={"/usr/bin/xpkg","catalog",target,NULL};
  int n=platform_run(argv,NULL,0,out,cap,1800);
  struct json j;
  if(n<=0||json_parse(&j,out,(size_t)n)||j.t[0].type!='{')return -1;
  return n;
}
