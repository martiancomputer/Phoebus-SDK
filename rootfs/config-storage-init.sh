#!/bin/sh
# Mount rootdata only from the explicitly selected system partition.
set -eu
partition=ubi_device_1
if [ -f /etc/nand-data-partition ]; then partition=$(cat /etc/nand-data-partition); fi
case "$partition" in ubi_device_1|system) ;; *) exit 1 ;; esac
# Use shell reads for the tiny sysfs attributes. Preserve exact partition,
# attached MTD and volume checks before mounting.
read_attr() {
 attr=
 IFS= read -r attr < "$1" || [ -n "$attr" ]
}
mtd=
for name in /sys/class/mtd/mtd[0-9]*/name; do
 read_attr "$name" || exit 1
 [ "$attr" = "$partition" ] || continue
 [ -z "$mtd" ] || exit 1
 mtd=${name%/name}; mtd=${mtd##*/mtd}
done
[ -n "$mtd" ] || exit 1
find_attachment() {
 ubi=
 for device in /sys/class/ubi/ubi[0-9]*; do
  [ -f "$device/mtd_num" ] || continue
  read_attr "$device/mtd_num" || exit 1
  [ "$attr" = "$mtd" ] || continue
  [ -z "$ubi" ] || exit 1
  ubi=${device##*/}
 done
 return 0
}
find_attachment
if [ -z "$ubi" ]; then
 ubiattach /dev/ubi_ctrl -m "$mtd"
 find_attachment
fi
[ -n "$ubi" ] || exit 1
volume=
for name in /sys/class/ubi/"$ubi"_[0-9]*/name; do
 [ -f "$name" ] || continue
 read_attr "$name" || exit 1
 [ "$attr" = rootdata ] && volume=$ubi:rootdata
done
[ -n "$volume" ] || exit 1
mkdir -p /data
mount -t ubifs -o nosuid,nodev "$volume" /data
/usr/libexec/boot-mark rootdata-mounted || :
/usr/libexec/persistent-config
echo 'init: last confirmed configuration restored'
