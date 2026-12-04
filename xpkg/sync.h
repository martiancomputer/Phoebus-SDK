/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_SYNC_H
#define RPK_SYNC_H
#define RPK_SYNC_SEARCH 0
#define RPK_SYNC_REFRESH 1
#define RPK_SYNC_INSTALL 2
#define RPK_SYNC_UPGRADE 3
int rpk_sync(int action,const char *const *requests,unsigned count,int preview,char *,unsigned);
#endif
