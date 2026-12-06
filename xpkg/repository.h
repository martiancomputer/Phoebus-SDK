/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_REPOSITORY_H
#define RPK_REPOSITORY_H
#include <stddef.h>
/* Downloads only into bounded heap memory. Caller MUST authenticate bytes before
 * interpreting metadata or installing packages. No cache or temporary file. */
int rpk_fetch_memory(const char *url, size_t limit, unsigned char **data,
                     size_t *length, char *error, size_t error_size);
/* Stream into a caller-owned staging FD. On error the caller discards its
 * partial file. The same URL, deadline, child-reaping and size rules apply.
 */
int rpk_fetch_file(const char *url, size_t limit, int output_fd,
                   size_t *length, char *error, size_t error_size);
/* expected is authenticated size, or zero when the size is unknown. */
int rpk_fetch_memory_progress(const char *url, size_t limit, size_t expected,
                              const char *label, unsigned char **data,
                              size_t *length, char *error, size_t error_size);
int rpk_fetch_file_progress(const char *url, size_t limit, size_t expected,
                            const char *label, int output_fd, size_t *length,
                            char *error, size_t error_size);
#endif
