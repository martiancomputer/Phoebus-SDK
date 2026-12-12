#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUTPUT=$(mktemp -d)
trap 'rm -rf "$OUTPUT"' EXIT HUP INT TERM
${CC:-cc} -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 "$ROOT/tests/ssh-session-policy.c" -o "$OUTPUT/ssh-session-policy"
"$OUTPUT/ssh-session-policy"
