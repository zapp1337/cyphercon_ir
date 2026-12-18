#!/usr/bin/env python3
"""Pack the public 2022 key file into the fixed-record file the badge app reads one key at a time.

    python3 tools/pack_keys.py [--keyfile PATH] [--add ID,HEXKEY ...] [OUT]

Input format (Tymkrs_Cyphercon_2020_keys.txt): "decimal_id,20 hex digits" per line, '#' comments,
the last line for an id wins (the same rule as the 2022 server and hw/badgectl.py).
--add appends entries after the file, e.g. a key recovered with the cracker:  --add 437,00112233445566778899
(the id may be decimal or 0x hex).

Output (default: build/keys.bin next to the app):

    offset 0     8 bytes   b"C53KEYS1"
    offset 8     768 records of 11 bytes, record n is badge id n (0x000..0x2FF):
                     1 byte   1 = key present, 0 = no key for this id
                     10 bytes the key, as in the key file

so the key of id n is at offset 8 + 11 * n and the file is always 8456 bytes.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
C9 = os.path.dirname(HERE)
ANALYSIS = os.path.dirname(os.path.dirname(C9))
DEFAULT_KEYFILE = os.path.join(os.path.dirname(ANALYSIS), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
MAGIC = b"C53KEYS1"
N_IDS, REC = 0x300, 11


def parse(text):
    keys = {}
    for line in text.split("\n"):
        line = "".join(line.split())
        if not line or line.startswith("#"):
            continue
        a, b = line.split(",")[:2]
        key = bytes.fromhex(b)
        if len(key) != 10:
            raise ValueError("key for id %s is not 10 bytes" % a)
        keys[int(a, 0) if a.lower().startswith("0x") else int(a)] = key      # last entry wins
    return keys


def pack(keys):
    out = bytearray(MAGIC) + bytearray(N_IDS * REC)
    skipped = []
    for i, key in keys.items():
        if not 0 <= i < N_IDS:
            skipped.append(i)
            continue
        o = len(MAGIC) + i * REC
        out[o] = 1
        out[o + 1:o + REC] = key
    return bytes(out), skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keyfile", default=DEFAULT_KEYFILE)
    ap.add_argument("--add", action="append", default=[], metavar="ID,HEXKEY")
    ap.add_argument("out", nargs="?", default=os.path.join(C9, "build", "keys.bin"))
    a = ap.parse_args(argv)
    with open(a.keyfile) as fh:
        text = fh.read()
    keys = parse(text + "\n" + "\n".join(a.add))
    blob, skipped = pack(keys)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "wb") as fh:
        fh.write(blob)
    print("%s: %d bytes, %d ids with a key%s" % (os.path.basename(a.out), len(blob), sum(1 for i in keys if 0 <= i < N_IDS),
                                                 (", %d ids outside 0x000-0x2FF skipped" % len(skipped)) if skipped else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
