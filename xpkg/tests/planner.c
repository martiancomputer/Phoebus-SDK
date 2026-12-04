/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "planner.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct rpk_package repo[8];
static void package(unsigned i,const char *name,const char *version) {strcpy(repo[i].name,name);strcpy(repo[i].version,version);}
static int contains(struct rpk_plan *p,const char *name,const char *version) {size_t i;for(i=0;i<p->count;i++)if(!strcmp(p->packages[i]->name,name)&&!strcmp(p->packages[i]->version,version))return 1;return 0;}
int main(void) {
 struct rpk_plan plan;char error[256];const char *requests[]={"app"};struct rpk_plan_installed in[3];
 package(0,"app","2");package(1,"lib","2");package(2,"app","1");package(3,"lib","1");
 strcpy(repo[0].depends[0],"lib=2");repo[0].depends_count=1;
 strcpy(repo[2].depends[0],"lib=1");repo[2].depends_count=1;
 assert(rpk_version_compare("1.10","1.9")>0);
 assert(rpk_version_compare("1~rc1","1")<0);
 assert(!rpk_plan_build(repo,4,NULL,0,requests,1,RPK_PLAN_INSTALL,&plan,error,sizeof error));
 assert(plan.count==2&&contains(&plan,"app","2")&&contains(&plan,"lib","2"));
 in[0]=(struct rpk_plan_installed){repo+2,1};in[1]=(struct rpk_plan_installed){repo+3,0};
 assert(!rpk_plan_build(repo,4,in,2,NULL,0,RPK_PLAN_UPGRADE,&plan,error,sizeof error));
 assert(contains(&plan,"app","2")&&contains(&plan,"lib","2"));
 package(4,"other","1");strcpy(repo[4].depends[0],"lib=1");repo[4].depends_count=1;
 in[2]=(struct rpk_plan_installed){repo+4,1};
 /* A full coherent solution can retain app1 when another root needs its ABI. */
 assert(!rpk_plan_build(repo,5,in,3,NULL,0,RPK_PLAN_UPGRADE,&plan,error,sizeof error));
 assert(contains(&plan,"app","1")&&contains(&plan,"lib","1"));
 assert(rpk_plan_build(repo,2,in,3,NULL,0,RPK_PLAN_UPGRADE,&plan,error,sizeof error)<0);
 assert(!rpk_plan_build(NULL,0,in,2,requests,1,RPK_PLAN_REMOVE_RECURSIVE,&plan,error,sizeof error));assert(!plan.count);
 requests[0]="lib";
 assert(rpk_plan_build(NULL,0,in,2,requests,1,RPK_PLAN_REMOVE_RECURSIVE,&plan,error,sizeof error)<0);
 package(5,"provider","1");strcpy(repo[5].provides[0],"virtual=3");repo[5].provides_count=1;
 assert(rpk_package_satisfies(repo+5,"virtual>=2"));assert(!rpk_package_satisfies(repo+5,"virtual>3"));
 strcpy(repo[5].groups[0],"tools");repo[5].groups_count=1;requests[0]="tools";
 assert(!rpk_plan_build(repo,6,NULL,0,requests,1,RPK_PLAN_INSTALL,&plan,error,sizeof error));assert(plan.count==1&&plan.explicit_install[0]);
 strcpy(repo[5].conflicts[0],"app");repo[5].conflicts_count=1;
 const char *both[]={"app","provider"};assert(rpk_plan_build(repo,6,NULL,0,both,2,RPK_PLAN_INSTALL,&plan,error,sizeof error)<0);
 puts("planner tests passed");return 0;
}
