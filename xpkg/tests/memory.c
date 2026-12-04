/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/sysinfo.h>
static char contents[256];
static int unavailable;
static FILE *fake_open(const char *path, const char *mode)
{
    (void)mode;
    assert(!strcmp(path, "/proc/meminfo"));
    return unavailable ? NULL : fmemopen(contents, strlen(contents), "r");
}
static int fake_sysinfo(struct sysinfo *info)
{
    memset(info, 0, sizeof(*info));
    info->freeram = 3; info->bufferram = 2; info->mem_unit = 4;
    return 0;
}
#define fopen(path, mode) fake_open(path, mode)
#define sysinfo(info) fake_sysinfo(info)
#include "../memory.h"
int main(void)
{
    strcpy(contents, "MemFree: 8 kB\nMemAvailable: 48000 kB\n");
    assert(rpk_memory_available() == 48000u * 1024u);
    strcpy(contents, "MemAvailable: 18446744073709551615 kB\n");
    assert(rpk_memory_available() == 20);
    strcpy(contents, "MemAvailable: 10 MB\n");
    assert(rpk_memory_available() == 20);
    unavailable = 1;
    assert(rpk_memory_available() == 20);
    puts("PASS: reclaimable cache accepted; malformed/missing accounting falls back safely");
}
