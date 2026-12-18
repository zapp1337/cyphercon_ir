#!/bin/sh
# install.sh - put the flamingo tool on a Cyphercon 9 badge with mpremote, keeping the stock firmware.
#
# NOT RUN by its author (no badge, no mpremote here). Read it before you run it.
#
#   1. copies EVERY file on the badge into a new backup-YYYYmmdd-HHMMSS folder next to this script;
#   2. if the badge's main.py is the stock firmware (not this launcher), stores it on the badge as stock_main.py;
#   3. packs the public 2022 key file into build/keys.bin (tools/pack_keys.py);
#   4. copies the tool's files and the launcher main.py, then resets the badge.
#
# After that: power up normally for the pager; hold switch 1 pushed in while powering up for the flamingo tool.
# To undo:   mpremote fs cp backup-.../main.py :main.py     (the other files can stay or be removed with fs rm)
#
# Environment: MPREMOTE (default "mpremote", e.g. "mpremote connect /dev/cu.usbmodemXXXX"), KEYFILE (key file path).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
MP=${MPREMOTE:-mpremote}
BACKUP="$HERE/backup-$(date +%Y%m%d-%H%M%S)"

command -v "${MP%% *}" >/dev/null 2>&1 || { echo "mpremote not found (pip install mpremote), or set MPREMOTE" >&2; exit 1; }
for f in flamingo.py fl_base.py fl_act.py fl_view.py c9drv.py c9hw.py font_c9.bin font_c9.NOTICE.txt main.py ../cyphercon53.py; do
    [ -f "$HERE/$f" ] || { echo "missing $HERE/$f" >&2; exit 1; }
done

echo "== 1. backing up the badge to $BACKUP"
mkdir -p "$BACKUP"
# "mpremote fs ls" prints "ls :" and then one "<size> <name>" line per entry; directories end in "/"
FILES=$($MP fs ls : | awk 'NF == 2 && $1 ~ /^[0-9]+$/ && $2 !~ /\/$/ { print $2 }')
[ -n "$FILES" ] || { echo "the badge lists no files; not touching it" >&2; exit 1; }
for f in $FILES; do
    $MP fs cp ":$f" "$BACKUP/$f"
done
[ -s "$BACKUP/main.py" ] || { echo "no main.py came back from the badge; not touching it" >&2; exit 1; }
echo "   saved: $(echo $FILES | tr '\n' ' ')"

echo "== 2. stock firmware"
if grep -q "FLAMINGO-LAUNCHER" "$BACKUP/main.py"; then
    echo "   the badge already has the launcher; leaving its stock_main.py alone"
    echo "$FILES" | grep -qx "stock_main.py" || echo "   WARNING: no stock_main.py on the badge. Copy your stock main.py to :stock_main.py to get the pager back."
else
    echo "   storing the badge's main.py as stock_main.py"
    $MP fs cp "$BACKUP/main.py" :stock_main.py
fi

echo "== 3. keys"
if [ -n "${KEYFILE:-}" ]; then
    python3 "$HERE/tools/pack_keys.py" --keyfile "$KEYFILE" "$HERE/build/keys.bin"
else
    python3 "$HERE/tools/pack_keys.py" "$HERE/build/keys.bin"
fi

echo "== 4. copying the tool"
$MP fs cp "$HERE/../cyphercon53.py" :cyphercon53.py
for f in c9drv.py c9hw.py fl_base.py fl_act.py fl_view.py flamingo.py font_c9.bin font_c9.NOTICE.txt; do
    $MP fs cp "$HERE/$f" ":$f"
done
$MP fs cp "$HERE/build/keys.bin" :keys.bin
$MP fs cp "$HERE/main.py" :main.py          # last: until here the badge still boots its old main.py
$MP reset
echo "done. Backup: $BACKUP"
echo "Hold switch 1 pushed in while the badge powers up to start the flamingo tool."
