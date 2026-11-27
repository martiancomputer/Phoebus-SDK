/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_ELF_H
#define RPK_ELF_H
/* Inspect bounded regular ELF files without executing their contents.
 * Target: ELF32 MSB, EM_MIPS, O32 MIPS32/r2 hard-float FPXX, /lib/ld.so.1.
 * Require MIPS ABI flags fp_abi=5 and CPR1 size=32. Reject DT_RPATH,
 * slash-bearing NEEDED, and RUNPATH components other than package-contained
 * $ORIGIN paths. */
int rpk_elf_validate_tree(const char *root, char *error, unsigned error_size);
#endif
