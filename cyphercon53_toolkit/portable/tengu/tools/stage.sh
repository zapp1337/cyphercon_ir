#!/bin/sh
# Put the flamingo app into a checkout of the badge firmware, laid out like its apps/hello, so that the
# firmware's own "make app APP=flamingo" builds it.
#
#   sh tools/stage.sh <path to Badge2026/firmware> [gen_keys.py options, e.g. --add 437,00112233445566778899]
#
# Copies:   app/flamingo            -> <firmware>/apps/flamingo
#           ../c/cyphercon53.[ch]   -> <firmware>/apps/flamingo/main/
#           the key table           -> <firmware>/apps/flamingo/main/keys_table.c   (tools/gen_keys.py)
#           badge_ir.h              -> <firmware>/sdk/badge_ir.h
# It does not patch, build or flash anything: see firmware-patch/README.md for the firmware change the app needs.
set -eu

if [ $# -lt 1 ] || [ ! -f "$1/sdk/badge.h" ] || [ ! -d "$1/apps/hello" ]; then
    echo "usage: sh tools/stage.sh <path to Badge2026/firmware> [gen_keys.py options]" >&2
    echo "       (the folder that holds sdk/badge.h, apps/hello and the Makefile)" >&2
    exit 2
fi
FW=$1
shift
TENGU=$(cd "$(dirname "$0")/.." && pwd)
DEST=$FW/apps/flamingo

mkdir -p "$DEST/main"
cp "$TENGU/app/flamingo/CMakeLists.txt" "$TENGU/app/flamingo/sdkconfig.defaults" "$DEST/"
cp "$TENGU"/app/flamingo/main/* "$DEST/main/"
cp "$TENGU/../c/cyphercon53.c" "$TENGU/../c/cyphercon53.h" "$DEST/main/"
python3 "$TENGU/tools/gen_keys.py" "$@" "$DEST/main/keys_table.c"
cp "$TENGU/badge_ir.h" "$FW/sdk/badge_ir.h"

echo "staged: $DEST"
if ! grep -q badge_ir_send "$FW/rs/src/elf/api.rs" 2>/dev/null; then
    echo "note: this firmware tree does not export badge_ir_* yet (firmware-patch/README.md)."
    echo "      The app builds without it but will not load on a badge until the firmware has it."
fi
echo "next: cd $FW && make app APP=flamingo"
