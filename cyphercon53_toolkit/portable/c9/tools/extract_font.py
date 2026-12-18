#!/usr/bin/env python3
"""Take the glyphs for characters 32..127 out of the Cyphercon 9 stock firmware.

    python3 tools/extract_font.py PATH/TO/base-badge/main.py [OUT_DIR]

Reads the stock main.py as text (it is never imported or executed), finds the tymkrscii_map table
(256 glyphs x 16 bytes: 8 columns, each a low byte and a high byte, bit 0 at the top) and writes

    font_c9.bin          96 glyphs x 16 bytes = 1536 bytes, characters 32..127 in order
    font_c9.NOTICE.txt   where the data came from, plus lines 1-9 of the stock main.py verbatim
                         (its copyright and permission notice)

OUT_DIR defaults to the folder above this script (portable/c9).
"""
import ast
import os
import sys

FIRST, LAST, GLYPH = 32, 127, 16


def table(src, name):
    start = src.index(name + " = bytearray([")
    lo = src.index("[", start)
    hi = src.index("])", lo) + 1
    return bytes(ast.literal_eval(src[lo:hi]))        # a list of integer literals: no code is run


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    out_dir = argv[2] if len(argv) > 2 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(argv[1], encoding="utf-8") as fh:
        src = fh.read()
    full = table(src, "tymkrscii_map")
    if len(full) != 256 * GLYPH:
        sys.exit("tymkrscii_map has %d bytes, expected %d" % (len(full), 256 * GLYPH))
    font = full[FIRST * GLYPH:(LAST + 1) * GLYPH]
    notice = "".join(src.splitlines(True)[0:9])
    if "Copyright" not in notice or "Permission is hereby granted" not in notice:
        sys.exit("lines 1-9 of the input do not look like the upstream notice")
    with open(os.path.join(out_dir, "font_c9.bin"), "wb") as fh:
        fh.write(font)
    with open(os.path.join(out_dir, "font_c9.NOTICE.txt"), "w", encoding="utf-8") as fh:
        fh.write("font_c9.bin holds the glyphs for characters 32..127 of the tymkrscii_map table in the\n"
                 "Cyphercon 9 (2026) badge stock firmware (base-badge/main.py), unchanged: 96 glyphs of\n"
                 "16 bytes. The display initialisation sequence, the pin assignments and the three-instruction\n"
                 "PIO carrier program in c9hw.py also follow that firmware. Its notice, lines 1-9 of that\n"
                 "file, verbatim:\n\n")
        fh.write(notice)
    print("font_c9.bin: %d bytes (%d glyphs), blank space glyph: %s" % (len(font), len(font) // GLYPH, not any(font[0:GLYPH])))


if __name__ == "__main__":
    main(sys.argv)
