#!/bin/sh
set -eu
patchfile=$(dirname "$0")/busybox-privileges.patch
if patch -d "$1" -p1 --fuzz=0 --reverse --dry-run --force < "$patchfile" >/dev/null 2>&1; then
    exit 0
fi
patch -d "$1" -p1 --fuzz=0 --forward --batch < "$patchfile"
