#!/bin/sh
# RPK-only OpenSSL; never reconfigure the Wi-Fi/management crypto build.
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
BSP=$(CDPATH= cd -- "$HERE/../.." && pwd)
WORK="$BSP/build/rpk-deps"
VERSION=3.5.10
# Same immutable upstream release and digest as tools/build-userspace.sh.
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ARCHIVE="$BSP/build/userspace/dl/openssl-$VERSION.tar.gz"
SOURCE="$WORK/crypto-source"
BUILD="$WORK/crypto-build"
PREFIX="$WORK/crypto-staging"
CROSS_COMPILE=${CROSS_COMPILE:-mips-buildroot-linux-gnu-}
export PATH="$BSP/toolchain/mips32--glibc--stable-2025.08-1/bin:$PATH"
command -v "${CROSS_COMPILE}gcc" >/dev/null
printf '%s  %s\n' "$SHA256" "$ARCHIVE" | sha256sum -c - >/dev/null
mkdir -p "$WORK" "$PREFIX"
exec 9>"$WORK/crypto-build.lock"
flock 9
# Bump recipe whenever options change; an old archive must never satisfy it.
RECIPE="openssl-$VERSION-rpk-minimal-v1"
if [ -f "$PREFIX/.recipe" ] && [ "$(cat "$PREFIX/.recipe")" = "$RECIPE" ] &&
   [ -f "$PREFIX/lib/libcrypto.a" ]; then
    exit 0
fi
# Source is freshly unpacked from the checked archive. These are dedicated
# generated directories beneath build/, separate from the management build.
rm -rf "$SOURCE" "$BUILD"
mkdir -p "$SOURCE" "$BUILD"
tar -xzf "$ARCHIVE" --strip-components=1 -C "$SOURCE"
(
    cd "$BUILD"
    # EC core remains enabled because upstream no-ec also disables ecx and
    # excludes crypto/ec/curve25519.c (Ed25519). Disable ECDSA/ECDH separately.
    "$SOURCE/Configure" linux-mips32 --prefix=/usr --openssldir=/etc/ssl --libdir=lib \
        --cross-compile-prefix="$CROSS_COMPILE" \
        -Os -ffunction-sections -fdata-sections \
        no-shared no-dso no-engine no-tests no-apps no-docs no-ssl no-tls no-dtls \
        no-async no-comp no-cms no-cmp no-ocsp no-ts no-srp no-scrypt \
        no-dsa no-dh no-ecdsa no-ecdh no-ec2m no-sm2 no-sm3 no-sm4 \
        no-ml-dsa no-ml-kem no-slh-dsa no-argon2 no-legacy no-gost \
        no-aria no-bf no-blake2 no-camellia no-cast no-chacha no-cmac \
        no-des no-idea no-md4 no-mdc2 no-ocb no-poly1305 no-rc2 no-rc4 \
        no-rmd160 no-seed no-siphash no-siv no-whirlpool no-ct no-rfc3779 \
        no-ui-console no-http no-sock no-autoload-config no-module \
        no-afalgeng no-secure-memory no-filenames no-err
    make -j"${RPK_BUILD_JOBS:-4}" build_libs
    make DESTDIR="$PREFIX/.install" install_dev
)
mkdir -p "$PREFIX/include" "$PREFIX/lib"
cp -a "$PREFIX/.install/usr/include/." "$PREFIX/include/"
cp "$PREFIX/.install/usr/lib/libcrypto.a" "$PREFIX/lib/libcrypto.a"
# Refuse a successful-looking cache that accidentally removed Ed25519.
"${CROSS_COMPILE}nm" "$PREFIX/lib/libcrypto.a" 2>/dev/null | \
    awk '$3 == "ossl_ed25519_verify" { found=1 } END { exit !found }'
printf '%s\n' "$RECIPE" > "$PREFIX/.recipe"
printf '%s\n' 'RPK minimal libcrypto ready (Ed25519 retained).'
