#!/bin/sh
# Mount rootdata only from the explicitly selected system partition.
set -eu
partition=ubi_device_1
if [ -f /etc/nand-data-partition ]; then partition=$(cat /etc/nand-data-partition); fi
case "$partition" in ubi_device_1|system) ;; *) exit 1 ;; esac
mtd=
for name in /sys/class/mtd/mtd[0-9]*/name; do
 [ "$(cat "$name")" = "$partition" ] || continue
 [ -z "$mtd" ] || exit 1
 mtd=${name%/name}; mtd=${mtd##*/mtd}
done
[ -n "$mtd" ] || exit 1
ubi=
for device in /sys/class/ubi/ubi[0-9]*; do
 [ -f "$device/mtd_num" ] || continue
 [ "$(cat "$device/mtd_num")" = "$mtd" ] && ubi=${device##*/}
done
if [ -z "$ubi" ]; then
 ubiattach /dev/ubi_ctrl -m "$mtd"
 for device in /sys/class/ubi/ubi[0-9]*; do
  [ -f "$device/mtd_num" ] || continue
  [ "$(cat "$device/mtd_num")" = "$mtd" ] && ubi=${device##*/}
 done
fi
[ -n "$ubi" ] || exit 1
volume=
for name in /sys/class/ubi/"$ubi"_[0-9]*/name; do
 [ -f "$name" ] || continue
 [ "$(cat "$name")" = rootdata ] && volume=$ubi:rootdata
done
[ -n "$volume" ] || exit 1
mkdir -p /data
mount -t ubifs -o nosuid,nodev "$volume" /data
/usr/sbin/config-store --restore
echo 'init: last confirmed configuration restored'
