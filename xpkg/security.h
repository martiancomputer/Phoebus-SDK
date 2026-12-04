/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_SECURITY_H
#define RPK_SECURITY_H
struct rpk_security_paths {
    char root[128], generations[160], lock[160], accepted[160], temporary[160];
    char current[160], current_temporary[160], snapshot[160], firmware[160];
};
int rpk_security_prepare(const char *ram_root, struct rpk_security_paths *,
                         char *error, unsigned error_size);
#endif
