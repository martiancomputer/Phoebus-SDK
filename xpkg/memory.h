/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_MEMORY_H
#define RPK_MEMORY_H
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysinfo.h>
/* MemFree excludes reclaimable cache; MemAvailable is the kernel's admission
 * estimate. Preserve a conservative fallback for kernels without that field.
 */
static inline uint64_t rpk_memory_available(void)
{
    FILE *stream = fopen("/proc/meminfo", "re");
    if (stream) {
        char line[160];
        for (unsigned count = 0; count < 256 && fgets(line, sizeof(line), stream); count++) {
            unsigned long long kib;
            char unit[8], extra;
            if (sscanf(line, "MemAvailable: %llu %7s %c", &kib, unit, &extra) == 2 &&
                !strcmp(unit, "kB") && kib <= UINT64_MAX / 1024) {
                fclose(stream);
                return (uint64_t)kib * 1024;
            }
        }
        fclose(stream);
    }
    struct sysinfo info;
    if (sysinfo(&info)) return 0;
    return ((uint64_t)info.freeram + info.bufferram) * info.mem_unit;
}
#endif
