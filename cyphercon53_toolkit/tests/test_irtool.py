"""portable/debugtool.py (the designers' IR test tool as a menu) against frame vectors and the firmware model.
No serial port is opened."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "portable"))

import cyphercon53 as cc  # noqa: E402
import debugtool as dt  # noqa: E402

KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
KEYS = cc.load_keys(open(KEYFILE).read())
BID = 0x01B5
H = "536d6173683f"


class MenuBytes(unittest.TestCase):
    def test_every_frame_is_valid(self):
        """The Perl's hand-written sendraw checksums are right, and every packet key builds a valid frame."""
        tool = dt.DebugTool(KEYS)
        for key, label, risk, how, line in dt.MENU:
            if how[0] not in ("packet", "raw") or key == "z":
                continue
            raw = tool.press(key)[0]
            self.assertIsNotNone(cc.parse(raw), "key %s (test:%d) %s" % (key, line, raw.hex()))

    def test_known_vectors(self):
        """Frames quoted in PROTOCOL.md for these keys (test:N lines and 2022 captures)."""
        tool = dt.DebugTool(KEYS)
        want = {"a": H + "010002fec4",            # start button, PROTOCOL.md 17.1 #2
                "s": H + "00010012b2",            # dump request from 0x0012, 5.2
                "G": H + "000c0006b3",            # mine, 5.13
                "u": H + "00deadbeef29d6a2ec",    # reset, 5.14
                "f": H + "0000023f84", "g": H + "0000024083",   # 17.1 #6, #7
                "r": H + "000102ffc3",
                "z": "00" * 20}
        for k, hexs in want.items():
            self.assertEqual(tool.press(k)[0].hex(), hexs, k)

    def test_help_text_mismatches_are_the_ones_listed(self):
        tool = dt.DebugTool(KEYS)
        self.assertEqual(cc.parse(tool.press("h")[0])[2], 0x027F)
        self.assertEqual(cc.parse(tool.press("i")[0])[2], 0x0280)

    def test_no_menu_packet_hits_the_perl_256_checksum(self):
        hits = [m[0] for m in dt.MENU if m[3][0] == "packet" and dt.perl_checksum_256(*m[3][1:])]
        self.assertEqual(hits, [])


class Refusals(unittest.TestCase):
    def test_keys_that_need_a_dump(self):
        tool = dt.DebugTool(KEYS)
        for k in "tvwyABCD":
            with self.assertRaises((dt.NeedDump, dt.Refused)):
                tool.press(k)

    def test_uber_off_by_default_and_never_twice(self):
        tool = dt.DebugTool(KEYS)
        tool.badge_id, tool.flags = BID, 0
        with self.assertRaises(dt.Refused):
            tool.press("v")
        tool = dt.DebugTool(KEYS, allow=(dt.SAFE, dt.STATE, dt.DEBIT, dt.WIPE, dt.HANG))
        tool.badge_id, tool.flags = BID, 0
        self.assertEqual(cc.parse(tool.press("v")[0])[1], cc.T_UBER)
        tool.flags = cc.F_UBER
        with self.assertRaises(dt.Refused):
            tool.press("v")


class AgainstFirmwareModel(unittest.TestCase):
    """The menu driving cyphercon53.Badge the way the Perl tool drove a real badge."""

    def setUp(self):
        self.badge = cc.Badge(BID, KEYS[BID])
        for i in range(1, 40):
            self.badge.on_frame(cc.build(1, 0, i))
        self.tool = dt.DebugTool(KEYS)

    def send(self, key):
        out = []
        for raw in self.tool.press(key):
            for reply in self.badge.on_frame(raw):
                out.append(self.tool.describe(reply))
        return out

    def test_dump_then_spend_one_credit(self):
        (d,) = self.send("r")
        self.assertIn("Badge ID = 0x01b5 / 437 Standard badge", d)
        self.assertEqual(self.tool.badge_id, BID)
        spent = int([x for x in d if x.startswith("\tSpent ")][0].split()[1])
        (c,) = self.send("C")
        self.assertIn("\tPacket all good. Vend the LOOT!!", c)
        (d2,) = self.send("r")
        self.assertIn("\tSpent %d" % (spent + 1), d2)

    def test_stale_once_gets_silence(self):
        self.send("r")
        self.send("r")
        self.tool.once ^= 0x0101
        self.assertEqual(self.send("C"), [])

    def test_wrong_confirm_is_reported(self):
        self.send("r")
        self.tool.press("C")
        p = bytearray(cc.confirm_plain(BID, self.tool.spend[1], 1, 0x1234))
        p[5] ^= 1
        p[9] = (p[9] - 1) & 0xFF
        self.assertEqual(self.tool.check_confirm(bytes(p)), "Packet ERROR credits requeted wrong")


if __name__ == "__main__":
    unittest.main()
