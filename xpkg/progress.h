/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_PROGRESS_H
#define RPK_PROGRESS_H
#include <stdint.h>
struct rpk_progress { const char *label; uint64_t total, started_ms, last_ms; };
void rpk_progress_start(struct rpk_progress *, const char *, uint64_t);
void rpk_progress_update(struct rpk_progress *, uint64_t, int);
#endif
