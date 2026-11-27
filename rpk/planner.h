/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_PLANNER_H
#define RPK_PLANNER_H
#include <stddef.h>
#include "metadata.h"
#define RPK_PLAN_MAX 128
#define RPK_REL_MAX RPK_MAX_RELATIONS
#define RPK_FIELD_MAX 128
struct rpk_plan_installed { const struct rpk_package *package; int explicit_install; };
enum rpk_plan_mode { RPK_PLAN_INSTALL, RPK_PLAN_UPGRADE, RPK_PLAN_REMOVE_RECURSIVE };
struct rpk_plan { const struct rpk_package *packages[RPK_PLAN_MAX]; unsigned char explicit_install[RPK_PLAN_MAX]; size_t count; };
int rpk_version_compare(const char *, const char *);
int rpk_package_satisfies(const struct rpk_package *, const char *);
int rpk_plan_build(const struct rpk_package *repo, size_t nrepo,
 const struct rpk_plan_installed *installed, size_t ninstalled,
 const char *const *requests, size_t nrequests, enum rpk_plan_mode,
 struct rpk_plan *, char *error, size_t error_size);
#endif
