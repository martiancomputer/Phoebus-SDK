/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "services.h"
#include <stdio.h>
int main(int argc,char **argv){char error[256];if(argc!=2)return 2;if(rpk_services_validate(argv[1],error,sizeof(error))){fprintf(stderr,"%s\n",error);return 1;}return 0;}
