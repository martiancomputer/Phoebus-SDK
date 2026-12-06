#!/bin/sh
# Run with the target BusyBox or a host POSIX cp; only disposable RAM files.
set -eu
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
mkdir -p "$work/source/home/admin/.ssh" "$work/active/home" "$work/source/root/.ssh" "$work/active/root"
printf 'fixture\n' > "$work/source/home/admin/.ssh/authorized_keys"
printf 'root fixture\n' > "$work/source/root/.ssh/authorized_keys"
cp -a "$work/source/home/." "$work/active/home/"
cp -a "$work/source/root/." "$work/active/root/"
cmp "$work/source/home/admin/.ssh/authorized_keys" "$work/active/home/admin/.ssh/authorized_keys"
cmp "$work/source/root/.ssh/authorized_keys" "$work/active/root/.ssh/authorized_keys"
echo 'PASS existing destination directories receive home and authorized-key contents'
