#!/usr/bin/env python3
"""Turn the SNIFF screen's capture file into key-recovery commands.

    mpremote cp :flamingo_pairs.txt .        # fetch it from the badge
    python3 tools/pairs_to_cmd.py flamingo_pairs.txt

Each line of the file is one spend request / spend confirm pair heard on the air:

    id=01b5 once=1a2b t3=<42 hex digits> t4=<42 hex digits>

once is the value from the last dump of that badge heard before the request, or ---- if no dump was heard
(the cracker needs it; such lines are listed but no command is printed for them).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))


def parse_line(line):
    d = dict(p.split("=", 1) for p in line.split())
    return int(d["id"], 16), (None if d["once"] == "----" else int(d["once"], 16)), bytes.fromhex(d["t3"]), bytes.fromhex(d["t4"])


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    tool = os.path.join(os.path.relpath(ANALYSIS), "cracker", "oracle_scan")
    with open(argv[1]) as fh:
        lines = fh.read().splitlines()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        bid, once, t3, t4 = parse_line(line)
        if once is None:
            print("# badge 0x%04x: no dump heard before the request, once unknown" % bid)
            continue
        print("%s --type3 %s --type4 %s --badge-id 0x%04x --dump-once %04x" % (tool, t3.hex(), t4.hex(), bid, once))


if __name__ == "__main__":
    main(sys.argv)
