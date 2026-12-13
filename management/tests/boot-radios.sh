#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cc -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -DMGMT_TEST \
 -ffunction-sections -fdata-sections -Wl,--gc-sections -Wall -Wextra -Werror \
 -fsanitize=address,undefined -fno-omit-frame-pointer -g \
 "$root/tests/boot-radios.c" "$root/common.c" "$root/platform.c" \
 "$root/config-store.c" -lcrypto -o "$tmp/run-test"
for i in 0 1 2 3 4; do
 mkdir -p "$tmp/$i/run/router-mgmt/mgmtd"
 "$tmp/run-test" "$tmp/$i" "$i"
done
echo 'PASS radio preparation overlap, ordered apply, both preparation failures, apply failure, absent record and child cleanup'
