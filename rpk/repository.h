/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_REPOSITORY_H
#define RPK_REPOSITORY_H
#include <stddef.h>
/* Downloads only into bounded heap memory. Caller MUST authenticate bytes before
 * interpreting metadata or installing packages. No cache or temporary file. */
int rpk_fetch_memory(const char *url, size_t limit, unsigned char **data,
                     size_t *length, char *error, size_t error_size);
#endif
