#!/bin/sh
# Compile only the pinned, verified Argon2 C files, never its build scripts.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT=${1:?usage: build.sh ROOTFS OPENSSL_PREFIX WORK}
TLS=${2:?OpenSSL staging prefix required}
WORK=${3:?private build directory required}
CROSS_COMPILE=${CROSS_COMPILE:-mips-buildroot-linux-gnu-}
ARGON_COMMIT=f57e61e19229e23c4445b85494dbf7c07de721cb
ARGON_URL=https://github.com/P-H-C/phc-winner-argon2.git
SRC=${ARGON2_SRC:-$WORK/argon2-src}
mkdir -p "$WORK"
if [ ! -d "$SRC/.git" ]; then
	git clone --no-checkout "$ARGON_URL" "$SRC"
	git -C "$SRC" checkout --detach "$ARGON_COMMIT"
fi
[ "$(git -C "$SRC" remote get-url origin)" = "$ARGON_URL" ] || { echo 'Untrusted Argon2 source origin' >&2; exit 1; }
[ "$(git -C "$SRC" rev-parse HEAD)" = "$ARGON_COMMIT" ] || { echo 'Argon2 source revision mismatch' >&2; exit 1; }
[ -z "$(git -C "$SRC" status --porcelain)" ] || { echo 'Argon2 source tree is modified' >&2; exit 1; }
BSP_REV=${BSP_REVISION:-unknown}
SDK_REV=$(git -C "$HERE/.." rev-parse --short HEAD)
SOURCE_DIGEST=$(cd "$HERE" && sha256sum ./*.c ./*.h ./ui/* | sha256sum | cut -d' ' -f1)
case "$BSP_REV:$SDK_REV:$SOURCE_DIGEST" in *[!a-z0-9:]*) echo 'Invalid build metadata' >&2; exit 1 ;; esac
printf '#define MGMT_BSP_REV "%s"\n#define MGMT_SDK_REV "%s"\n#define MGMT_SOURCE_DIGEST "%s"\n' \
	"$BSP_REV" "$SDK_REV" "$SOURCE_DIGEST" > "$WORK/buildmeta.h"
make -C "$HERE" CC="${CROSS_COMPILE}gcc" STRIP="${CROSS_COMPILE}strip" \
	OUT="$WORK/target" OPENSSL_PREFIX="$TLS" ARGON2_DIR="$SRC" DESTDIR="$OUT" \
	EXTRA_CPPFLAGS="-include $WORK/buildmeta.h" BUILD_META="$WORK/buildmeta.h" -j4 install
mkdir -p "$OUT/usr/share/router-mgmt"
python3 - "$OUT" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1]); public=root/'etc/router-mgmt'
public.mkdir(mode=0o755,exist_ok=True)
allowed={'ssid','wpa_key_mgmt','channel','vht_oper_chwidth'}
for band,name in [('2','hostapd-2g.conf'),('5','hostapd.conf')]:
    source=root/'etc'/name
    if not source.is_file():
        continue
    lines=[]
    for line in source.read_text().splitlines():
        if line.partition('=')[0] in allowed:
            lines.append(line)
    path=public/('radio'+band+'.conf')
    path.write_text('\n'.join(lines)+'\n'); path.chmod(0o644)
    source.chmod(0o600)
PY
for asset in index.html app.js monitor.js admin.js style.css login.css; do
	cp "$HERE/ui/$asset" "$OUT/usr/share/router-mgmt/"
done
chmod 0755 "$OUT/etc/s6/sv/mgmtd/run"
if [ -f "$OUT/etc/s6/sv/tailscaled/run" ]; then
	chmod 0755 "$OUT/etc/s6/sv/tailscaled/run"
fi
# A production image must never contain the host-only test-root/clock controls.
if "${CROSS_COMPILE}strings" "$OUT/usr/libexec/management-runtime" "$OUT/usr/libexec/kdf-worker" | grep -Eq 'MGMT_TEST_ROOT|MGMT_TEST_WORKER|test-clock-offset'; then
	echo 'Refusing to package a host-test management binary' >&2; exit 1
fi
for asset in index.html app.js monitor.js admin.js style.css login.css; do
	[ "$(wc -c < "$OUT/usr/share/router-mgmt/$asset")" -le 307200 ] || { echo 'Static management asset exceeds streaming limit' >&2; exit 1; }
done
"${CROSS_COMPILE}readelf" -h "$OUT/usr/libexec/management-runtime" | sed -n '/Class:/p;/Data:/p;/Machine:/p'
for helper in persistent-tree ssh-config; do
 "${CROSS_COMPILE}gcc" -Os -Wall -Wextra -Werror "$HERE/../rootfs/$helper.c" -o "$OUT/usr/libexec/$helper"
 "${CROSS_COMPILE}strip" "$OUT/usr/libexec/$helper"
done
cp "$HERE/../rootfs/usr/libexec/persistent-config" "$HERE/../rootfs/usr/libexec/ssh-start" "$OUT/usr/libexec/"
cp "$HERE/../rootfs/config-storage-init.sh" "$OUT/sbin/config-storage-init"
cp "$HERE/../rootfs/etc/s6/source/dropbear/run" "$OUT/etc/s6/source/dropbear/run"
cp "$HERE/../rootfs/etc/s6/scripts/ssh-policy" "$OUT/etc/s6/scripts/ssh-policy"
cp "$HERE/../rootfs/usr/sbin/service-reload" "$OUT/usr/sbin/"
cp "$HERE/../rootfs/init" "$OUT/init"
for helper in ssh-reload persistent-config-recover storage-writes; do
 cp "$HERE/../rootfs/usr/sbin/$helper" "$OUT/usr/sbin/"
done
mkdir -p "$OUT/usr/share/ssh"
cp "$HERE/../rootfs/usr/share/ssh/server.conf" "$OUT/usr/share/ssh/"
# Boot diagnostics and orderly shutdown stay in immutable program storage.
for helper in boot-mark power-down; do cp "$HERE/../rootfs/usr/libexec/$helper" "$OUT/usr/libexec/"; done
cp "$HERE/../rootfs/usr/sbin/powerctl" "$OUT/usr/sbin/"
for action in reboot halt poweroff; do ln -sfn ../usr/sbin/powerctl "$OUT/sbin/$action"; done
mkdir -p "$OUT/etc/s6/sv/power-control"
cp "$HERE/../rootfs/etc/s6/sv/power-control/"* "$OUT/etc/s6/sv/power-control/"
cp "$HERE/../rootfs/etc/s6/scripts/boot-local-services" "$HERE/../rootfs/etc/s6/scripts/restore-confirmed" "$OUT/etc/s6/scripts/"

for helper in network-up ethernet-up nat-up wan-boot-guard; do
 cp "$HERE/../rootfs/etc/s6/scripts/$helper" "$OUT/etc/s6/scripts/"
done
cp "$HERE/../rootfs/etc/s6/source/wan/run" "$HERE/../rootfs/etc/s6/source/wan/dependencies" "$OUT/etc/s6/source/wan/"
