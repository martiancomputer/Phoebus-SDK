from pathlib import Path
import subprocess,tempfile
s=(Path(__file__).resolve().parents[1] / 'server.c').read_text();a=s.index('      snprintf(path, sizeof(path), "/sys/class/hwmon/hwmon%u/cpu_frequency_khz"');b=s.index('      break;',a);code=s[a:b]
prefix='''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
static const char *input;
static struct {long frequency;} telemetry;
static int read_small(const char *p,char *b,size_t n){(void)p;if(!input)return -1;snprintf(b,n,"%s",input);return strlen(b);}
static long parse(const char *value){char path[128],valuebuf[48];char *value_unused=valuebuf;(void)value_unused;
'''
# The production block's scratch variable is named value.
prefix=prefix[:prefix.index('static long parse')]+'''static long parse(const char *v){char path[128],value[48];unsigned i=0;input=v;telemetry.frequency=-1;
'''
test='''return telemetry.frequency;}
int main(void){assert(parse("1400000\\n")==1400000);assert(parse("900000\\n")==900000);assert(parse(0)==-1);assert(parse("")==-1);assert(parse("0")==-1);assert(parse("-1")==-1);assert(parse("999999999999999999")==-1);assert(parse("unknown")==-1);puts("Production clock telemetry parser passed");}
'''
with tempfile.TemporaryDirectory() as d:
 c=Path(d)/'t.c';e=Path(d)/'t';c.write_text(prefix+code+test)
 subprocess.run(['cc','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',str(c),'-o',str(e)],check=True);subprocess.run([str(e)],check=True)
