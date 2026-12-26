/* SPDX-License-Identifier: GPL-2.0-or-later */
/* RTL9607Cv2 policy0. All transitions go through cpufreq-dt and thermal QoS.
 * Do not use raw clock registers or derive a rate from a hardware selector. */
#define CPU_BASE "/sys/devices/system/cpu/"
#define CPU_POLICY CPU_BASE "cpufreq/policy0/"
#define CPU_BOOST CPU_BASE "cpufreq/boost"
#define CPU_CLOCK "/sys/devices/system/clocksource/clocksource0/current_clocksource"
#define CPU_TEMP "/sys/class/thermal/thermal_zone0/temp"
#define CPU_FACTORY 900000u
#define CPU_NORMAL_MAX 1200000u
#define CPU_TURBO 1400000u
#define CPU_SUPER_BOOST 1600000u
struct cpu_request {char governor[24]; unsigned khz, maximum, boost;};
struct cpu_policy {
  struct cpu_request current;
  char governors[256], frequencies[128], turbo[64], clock[64], cpus[64];
  unsigned minimum;
};
static int cpu_text(const char *path,char *dst,size_t size) {
  int n=read_small(path,dst,size);
  if(n<=0||(size_t)n>=size-1)return -1;
  while(n && strchr(" \t\r\n",dst[n-1]))dst[--n]=0;
  return n?0:-1;
}
static unsigned cpu_number(const char *path) {
  char text[32];uint64_t n=0;
  if(cpu_text(path,text,sizeof(text)) || strlen(text)>9 ||
     text[strspn(text,"0123456789")])return 0;
  for(const char *s=text;*s;s++)n=n*10+(unsigned)(*s-'0');
  return (unsigned)n;
}
static bool cpu_word(const char *list,const char *word) {
  for(;*list;list+=strspn(list," \t")){
    size_t n=strcspn(list," \t");
    if(n && n==strlen(word) && !memcmp(list,word,n))return true;
    list+=n;
  }
  return false;
}
static const char *const cpu_governors[]={
  "userspace","performance","powersave","schedutil","ondemand","conservative"
};
static bool cpu_supported(const struct cpu_policy *p,const char *name) {
  return settings_enum(name,cpu_governors,sizeof(cpu_governors)/sizeof(*cpu_governors)) &&
         cpu_word(p->governors,name);
}
static int cpu_probe(struct cpu_policy *p) {
  char driver[40],boost[8];
  memset(p,0,sizeof(*p));
  if(cpu_text(CPU_POLICY "scaling_driver",driver,sizeof(driver))||strcmp(driver,"cpufreq-dt")||
     cpu_text(CPU_POLICY "related_cpus",p->cpus,sizeof(p->cpus))||strcmp(p->cpus,"0 1 2 3")||
     cpu_text(CPU_CLOCK,p->clock,sizeof(p->clock))||
     cpu_text(CPU_POLICY "scaling_available_governors",p->governors,sizeof(p->governors))||
     cpu_text(CPU_POLICY "scaling_available_frequencies",p->frequencies,sizeof(p->frequencies))||
     cpu_text(CPU_POLICY "scaling_governor",p->current.governor,sizeof(p->current.governor))||
     !cpu_supported(p,p->current.governor)||!cpu_supported(p,"userspace")||
     !cpu_word(p->frequencies,"900000"))return -1;
  p->minimum=cpu_number(CPU_POLICY "scaling_min_freq");
  p->current.maximum=cpu_number(CPU_POLICY "scaling_max_freq");
  if(!p->minimum||p->minimum>p->current.maximum||p->current.maximum>CPU_SUPER_BOOST)return -1;
  if(!cpu_text(CPU_BOOST,boost,sizeof(boost))){
    if(strcmp(boost,"0")&&strcmp(boost,"1"))return -1;
    p->current.boost=boost[0]=='1';
    if(cpu_text(CPU_POLICY "scaling_boost_frequencies",p->turbo,sizeof(p->turbo)))p->turbo[0]=0;
  }
  /* Performance tracks the ceiling. Save its boosted target for rollback. */
  if(!strcmp(p->current.governor,"performance") && p->current.boost)
    p->current.khz=p->current.maximum;
  if(!strcmp(p->current.governor,"userspace")){
    p->current.khz=cpu_number(CPU_POLICY "scaling_setspeed");
    if(!p->current.khz)p->current.khz=cpu_number(CPU_POLICY "scaling_cur_freq");
    if(!p->current.khz)return -1;
  }
  return 0;
}
static int performance_read(const char *target,char *out,size_t cap) {
  struct cpu_policy p;
  if(strcmp(target,"router"))return -1;
  if(cpu_probe(&p))return snprintf(out,cap,"{\"available\":false}");
  /* Keep live clock and temperature in telemetry. Putting them in the
   * settings revision would invalidate every edit on a dynamic governor. */
  struct buffer b;buffer_init(&b,out,cap);
  buffer_printf(&b,"{\"available\":true,\"driver\":\"cpufreq-dt\",\"clock\":");
  buffer_string(&b,p.clock);
  buffer_printf(&b,",\"cpus\":");buffer_string(&b,p.cpus);
  buffer_printf(&b,",\"governor\":");buffer_string(&b,p.current.governor);
  buffer_printf(&b,",\"governors\":[");
  unsigned count=0;
  for(unsigned i=0;i<sizeof(cpu_governors)/sizeof(*cpu_governors);i++)
    if(cpu_supported(&p,cpu_governors[i])){
      if(count++)buffer_printf(&b,",");
      buffer_string(&b,cpu_governors[i]);
    }
  buffer_printf(&b,"],\"frequencies\":[900000%s],\"turboAvailable\":%s,\"performanceBoost\":true,\"superBoostAvailable\":%s,\"boost\":%s,"
                "\"frequencyKhz\":%u,\"minKhz\":%u,\"maxKhz\":%u,\"lxReady\":%s}",
                cpu_word(p.frequencies,"1200000")?",1200000":"",
                cpu_word(p.turbo,"1400000")?"true":"false",
                cpu_word(p.turbo,"1600000")?"true":"false",p.current.boost?"true":"false",
                p.current.khz,p.minimum,p.current.maximum,
                !strcmp(p.clock,"realtek_otto_timer")?"true":"false");
  return b.failed?-1:(int)b.used;
}
static bool cpu_safe(const struct cpu_policy *p,const struct cpu_request *r) {
  if(strcmp(p->clock,"realtek_otto_timer")||!cpu_supported(p,r->governor))return false;
  if(!r->boost&&r->khz==CPU_FACTORY&&!strcmp(r->governor,"userspace"))return true;
  unsigned temp=cpu_number(CPU_TEMP);
  if(!temp||temp>=70000)return false;
  if(strcmp(r->governor,"userspace") &&
     (!r->boost || strcmp(r->governor,"performance")))
    return r->khz==0&&!r->boost;
  if(r->boost){
    if(p->current.maximum<CPU_NORMAL_MAX||r->khz<p->minimum)return false;
    if(r->khz==CPU_TURBO)return cpu_word(p->turbo,"1400000");
    return r->khz==CPU_SUPER_BOOST&&cpu_word(p->turbo,"1600000")&&temp<67000;
  }
  return r->khz==CPU_NORMAL_MAX&&cpu_word(p->frequencies,"1200000")&&
         r->khz<=p->current.maximum&&r->khz>=p->minimum;
}
static int performance_prepare(const struct json *j,int params,const char *target,const char *dir) {
  const char *const fields[]={"governor","frequencyKhz","boost","timingValidated"};
  struct cpu_request r={0};struct cpu_policy p;bool turbo,validated=false;
  bool has_validation=json_get(j,params,"timingValidated")>=0;
  if(strcmp(target,"router")||json_keys(j,params,fields,has_validation?4:3)||
     (has_validation&&settings_boolean(j,params,"timingValidated",&validated))||
     settings_string(j,params,"governor",r.governor,sizeof(r.governor),true)<0||
     settings_integer(j,params,"frequencyKhz",0,CPU_SUPER_BOOST,&r.khz)||
     settings_boolean(j,params,"boost",&turbo)||cpu_probe(&p))return -1;
  /* Automatic selection requires an explicit declaration after the
   * independent manual-transition checks. The default stays userspace. */
  if(strcmp(r.governor,"userspace")&&!validated)return -1;
  r.boost=turbo;
  r.maximum=turbo?r.khz:p.current.boost?CPU_NORMAL_MAX:p.current.maximum;
  if(!cpu_safe(&p,&r)||p.minimum>r.maximum||
     (r.khz&&r.khz<p.minimum)||(mgmt_boot_restore&&turbo))return -1;
  return settings_put(dir,"cpu-old",&p.current,sizeof(p.current),0600)||
         settings_put(dir,"cpu-new",&r,sizeof(r),0600);
}
static int cpu_write(const char *path,const char *value) {
  char data[48];
  int n=snprintf(data,sizeof(data),"%s\n",value);
  if(n<=0||(size_t)n>=sizeof(data))return -1;
  int fd=fixed_open(path,O_WRONLY,0);
  if(fd<0)return -1;
#ifdef MGMT_TEST
  if(mgmt_test&&ftruncate(fd,0)){close_fd(&fd);return -1;}
#endif
  int result=full_write(fd,data,(size_t)n);
  close_fd(&fd);
  return result;
}
static int cpu_set(const char *path,unsigned n) {
  char text[16];snprintf(text,sizeof(text),"%u",n);
  return cpu_write(path,text);
}
static int cpu_transition(const struct cpu_request *r) {
  struct cpu_policy p;
  if(cpu_probe(&p)||!cpu_safe(&p,r)||r->maximum<CPU_FACTORY||
     (r->boost?r->maximum!=r->khz:r->maximum>CPU_NORMAL_MAX))return -1;
  /* Enter manual control before changing the turbo ceiling. Reduce the
   * requested rate before removing boost so the old rate cannot linger. */
  if(strcmp(p.current.governor,"userspace")&&cpu_write(CPU_POLICY "scaling_governor","userspace"))return -1;
  if(r->boost&&!p.current.boost&&cpu_set(CPU_BOOST,1))return -1;
  if(p.current.boost&&(!r->boost||r->khz<p.current.khz)&&
     cpu_set(CPU_POLICY "scaling_setspeed",r->boost?r->khz:CPU_FACTORY))return -1;
  if((r->maximum!=p.current.maximum||r->boost!=p.current.boost)&&
     cpu_set(CPU_POLICY "scaling_max_freq",r->maximum))return -1;
  if(!r->boost&&p.current.boost&&cpu_set(CPU_BOOST,0))return -1;
  if(r->khz){
    if(cpu_set(CPU_POLICY "scaling_setspeed",r->khz))return -1;
  }
  if(strcmp(r->governor,"userspace") &&
     cpu_write(CPU_POLICY "scaling_governor",r->governor))return -1;
  for(int i=0;i<20;i++){
    if(!cpu_probe(&p)&&!strcmp(p.current.governor,r->governor)&&p.current.boost==r->boost&&
       p.current.maximum==r->maximum&&(!r->khz||
       (p.current.khz==r->khz&&cpu_number(CPU_POLICY "scaling_cur_freq")==r->khz)))return 0;
    usleep(25000);
  }
  return -1;
}
static int performance_apply(const char *target,const char *dir,bool rollback) {
  struct cpu_request r;char data[sizeof(r)+1];
  if(strcmp(target,"router")||settings_get(dir,rollback?"cpu-old":"cpu-new",data,sizeof(data))!=(int)sizeof(r))return -1;
  memcpy(&r,data,sizeof(r));
  if(r.governor[sizeof(r.governor)-1])return -1;
  if(!cpu_transition(&r))return 0;
  if(rollback){
    const struct cpu_request safe={.governor="userspace",.khz=CPU_FACTORY,.maximum=CPU_FACTORY};
    return cpu_transition(&safe);
  }
  return -1;
}
