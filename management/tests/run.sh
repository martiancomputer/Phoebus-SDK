#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d /tmp/management-tests-XXXXXX)
trap 'if [ -f "$TEMP/unit" ]; then rm "$TEMP/unit"; fi; rmdir "$TEMP"' EXIT
cc -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -O1 -g \
 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fsanitize=address,undefined \
 -fno-omit-frame-pointer "$HERE/tests/unit.c" "$HERE/common.c" -lcrypto \
 -Wl,--gc-sections,--wrap=write,--wrap=close,--wrap=fsync,--wrap=renameat,--wrap=getrandom -o "$TEMP/unit"
"$TEMP/unit"
cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 "$HERE/tests/web-budget.c" -o "$TEMP/unit"
"$TEMP/unit"
python3 "$HERE/tests/inventory.py"
python3 "$HERE/tests/clock-frequency.py"
# Generated test executables are private/ephemeral, never installed in firmware.
make -C "$HERE" OUT=out/host-test CPPFLAGS=-DMGMT_TEST -j4
MGMT_TEST_BINARY="$HERE/out/host-test/management-runtime" python3 "$HERE/tests/integration.py"
