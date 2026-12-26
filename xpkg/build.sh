#!/bin/sh
# Build XPKG, signed kernel firmware updates and pinned static libraries.
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
BSP=$(CDPATH= cd -- "$HERE/../.." && pwd)
WORK="$BSP/build/rpk-deps"
PREFIX="$WORK/staging"
CROSS_COMPILE=${CROSS_COMPILE:-mips-buildroot-linux-gnu-}
export PATH="$BSP/toolchain/mips32--glibc--stable-2025.08-1/bin:$PATH"
mkdir -p "$WORK" "$PREFIX"
fetch() {
    name=$1 url=$2 hash=$3
    if ! echo "$hash  $WORK/$name" | sha256sum -c - >/dev/null 2>&1; then
        curl -fL --retry 3 -o "$WORK/$name" "$url"
    fi
    echo "$hash  $WORK/$name" | sha256sum -c - >/dev/null
}
fetch libarchive-3.8.11.tar.xz https://libarchive.org/downloads/libarchive-3.8.11.tar.xz \
    a3dc0872b1b39da34dc18ef1b944f0f11ffd37425d70ae04be679279f1cf43d2
fetch zstd-1.6.0.tar.gz https://github.com/facebook/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz \
    2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8
for name in libarchive-3.8.11 zstd-1.6.0; do
    if [ ! -d "$WORK/$name" ]; then
        case "$name" in libarchive*) archive="$WORK/$name.tar.xz" ;; *) archive="$WORK/$name.tar.gz" ;; esac
        tar xf "$archive" -C "$WORK"
    fi
done
if [ ! -f "$PREFIX/lib/libzstd.a" ] || [ ! -f "$PREFIX/.zstd-1.6.0" ]; then
    make -C "$WORK/zstd-1.6.0/lib" -j4 CC="${CROSS_COMPILE}gcc" AR="${CROSS_COMPILE}ar" \
        CFLAGS='-Os -ffunction-sections -fdata-sections' ZSTD_MULTITHREAD=0 libzstd.a
    install -Dm0644 "$WORK/zstd-1.6.0/lib/libzstd.a" "$PREFIX/lib/libzstd.a"
    install -Dm0644 "$WORK/zstd-1.6.0/lib/zstd.h" "$PREFIX/include/zstd.h"
    touch "$PREFIX/.zstd-1.6.0"
fi
install -Dm0644 "$WORK/zstd-1.6.0/lib/zstd_errors.h" "$PREFIX/include/zstd_errors.h"
if [ ! -f "$PREFIX/lib/libarchive.a" ]; then
    (cd "$WORK/libarchive-3.8.11"
        CC="${CROSS_COMPILE}gcc" AR="${CROSS_COMPILE}ar" RANLIB="${CROSS_COMPILE}ranlib" \
        CFLAGS='-Os -ffunction-sections -fdata-sections' \
        ./configure --host="$(${CROSS_COMPILE}gcc -dumpmachine)" --prefix="$PREFIX" \
            --disable-shared --enable-static --disable-bsdtar --disable-bsdcpio \
            --disable-bsdcat --disable-bsdunzip --disable-acl --disable-xattr \
            --without-iconv --without-xml2 --without-expat --without-zlib \
            --without-bz2lib --without-lzma --without-lz4 --without-zstd \
            --without-openssl --without-nettle --without-cng --without-mbedtls --without-libb2
        make -j4
        make install)
fi
"$HERE/build-crypto.sh"
make -C "$HERE" OUT="$BSP/build/xpkg/target" CC="${CROSS_COMPILE}gcc" \
    CPPFLAGS="-I$BSP/build/userspace/staging/include -I$PREFIX/include -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64" \
    LIBS="$PREFIX/lib/libarchive.a $PREFIX/lib/libzstd.a $WORK/crypto-staging/lib/libcrypto.a -ldl -lpthread -latomic"
"${CROSS_COMPILE}strip" "$BSP/build/xpkg/target/xpkg"
# Compatibility output for older BSP integrations; no duplicate implementation.
mkdir -p "$BSP/build/rpk/target"
ln -sfn ../../xpkg/target/xpkg "$BSP/build/rpk/target/rpk"

SIZE=$(wc -c < "$BSP/build/xpkg/target/xpkg")
[ "$SIZE" -lt 4194304 ] || { echo 'XPKG exceeds the 4 MiB executable ceiling' >&2; exit 1; }
