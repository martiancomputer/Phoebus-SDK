#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUTPUT=$(mktemp -d)
trap 'rm -rf "$OUTPUT"' EXIT HUP INT TERM
${CC:-cc} -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 \
  -DMGMT_TEST -ffunction-sections -fdata-sections -Wl,--gc-sections -Wall -Wextra -Werror \
  -fsanitize=address,undefined -fno-omit-frame-pointer -g \
  "$ROOT/tests/administration.c" "$ROOT/vpn.c" "$ROOT/wireless.c" "$ROOT/settings.c" "$ROOT/platform.c" "$ROOT/common.c" "$ROOT/config-store.c" \
  -lcrypto -o "$OUTPUT/administration"
FIXTURE=$("$OUTPUT/administration")
case "$FIXTURE" in /tmp/mgmt-administration-*) rm -rf "$FIXTURE" ;; *) exit 1 ;; esac
printf '%s\n' 'administration/WireGuard validation and RAM rollback tests passed'
