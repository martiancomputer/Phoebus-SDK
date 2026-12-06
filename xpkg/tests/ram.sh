#!/bin/sh
set -eu
BINARY=$(realpath "${1:?checker executable required}")
unshare -Urm sh -s "$BINARY" <<'NAMESPACE'
set -eu
mount -t tmpfs tmpfs /run
"$1" --prepare-ram
"$1" --prepare-ram
umount /run/rpk
printf occupied > /run/rpk/occupied
if "$1" --prepare-ram; then exit 1; fi
rm /run/rpk/occupied
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs /run/rpk
if "$1" --prepare-ram; then exit 1; fi
umount /run/rpk
mount -t tmpfs -o size=24m tmpfs /run/rpk
if "$1" --prepare-ram; then exit 1; fi
umount /run/rpk
rmdir /run/rpk
ln -s /run /run/rpk
if "$1" --prepare-ram; then exit 1; fi
NAMESPACE
printf '%s\n' 'PASS RAM workspace idempotence, occupied mountpoint, mount size/flags and symlink rejection'

python3 "$(dirname "$0")/persistent-workspace.py"
