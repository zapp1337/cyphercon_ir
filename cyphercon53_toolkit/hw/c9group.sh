#!/bin/zsh
# Run c9check cases on a Cyphercon 9 badge from a known state: put the badge's data files back from a copy, reboot
# it, then run hw/c9check.py with a badge-specific vectors file. Used for spec_c9 README section 9.1.
#   C9_COPY     folder with the badge's social_memory, alias_memory, inbox_memory (made once with
#               mpremote cp :social_memory :alias_memory :inbox_memory :serial <folder>)
#   C9_VECTORS  vectors made from that copy by tools/gen_c9_vectors.py (C9_ME, C9_SEED_FS, C9_FW_SHA256, C9_OUT)
#   C9_USB      the badge's USB port (default /dev/cu.usbmodem20101)
# usage (from anywhere):  C9_COPY=... C9_VECTORS=... hw/c9group.sh rx-046 --baseline 12 --relay-watch 15
# Writing the files and machine.reset() interrupt the badge's firmware through its REPL: never use this on a badge
# that runs a HackIR bridge, and only on a badge whose data may be overwritten from the copy.
A=${0:A:h:h}
MP=$A/hw/.venv/bin/mpremote
PORT=${C9_USB:-/dev/cu.usbmodem20101}
: ${C9_COPY:?set C9_COPY} ${C9_VECTORS:?set C9_VECTORS}
(cd $C9_COPY && $MP connect $PORT cp social_memory :social_memory + cp alias_memory :alias_memory \
   + cp inbox_memory :inbox_memory + exec "import machine; machine.reset()") 2>&1 | grep -v "Device not configured" | tail -3
for i in {1..20}; do [ -e $PORT ] && break; sleep 0.5; done
sleep 3
CASES=$1; shift
cd $A && hw/.venv/bin/python3 hw/c9check.py --usb $PORT --vectors $C9_VECTORS --prep --cases "$CASES" "$@"
