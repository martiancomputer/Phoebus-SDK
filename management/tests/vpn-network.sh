#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$ROOT/out"
OUTPUT=$(mktemp -d "$ROOT/out/vpn-network.XXXXXX")
trap 'rm -r "$OUTPUT"' EXIT HUP INT TERM
export TEST_IP=$(command -v ip) TEST_WG=$(command -v wg)
export TEST_IPTABLES=$(command -v iptables) TEST_IP6TABLES=$(command -v ip6tables)
export TEST_SAVE=$(command -v iptables-save) TEST_SAVE6=$(command -v ip6tables-save)
export TEST_RESTORE=$(command -v iptables-restore) TEST_RESTORE6=$(command -v ip6tables-restore)
cc -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -Os \
 -ffunction-sections -fdata-sections -Wall -Wextra -Werror \
 "$ROOT/tests/vpn-network.c" "$ROOT/common.c" "$ROOT/config-store.c" "$ROOT/platform.c" "$ROOT/settings.c" \
 "$ROOT/policy.c" "$ROOT/wireless.c" "$ROOT/vpn.c" "$ROOT/administration.c" \
 "$ROOT/terminal.c" "$ROOT/tailscale.c" "$ROOT/wifi.c" \
 -Wl,--gc-sections,--wrap=platform_run -lcrypto -o "$OUTPUT/vpn-network"
unshare -Urnm sh -ec 'mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp; exec "$1"' sh "$OUTPUT/vpn-network"
