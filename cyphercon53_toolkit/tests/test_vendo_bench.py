"""hw/vendo_bench.py without hardware: the server buys from a badge that answers late, as a real one does.

A real channel cannot answer inside the controller's command (the server gives up after ~105 ms, PROTOCOL.md
13.1); hw/vendo_bench.ChannelSocket returns at once and hands the badge's reply to Sim.ir_inject() later.
SlowSocket does the same with the firmware model and a 0.6 s delay (a real dump arrives about 0.6 s after
the request ends)."""
import os
import sys
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in ("hw", "harness", "portable", ""):
    sys.path.insert(0, os.path.join(ROOT, p))

import vendo_bench as vb  # noqa: E402
from badgectl import DEFAULT_KEYFILE, load_keys  # noqa: E402
from proto import frame  # noqa: E402
from proto.badge import Badge  # noqa: E402

KEYS = load_keys(DEFAULT_KEYFILE)


class SlowSocket:
    def __init__(self, sim, badge, delay=0.6):
        self.sim, self.badge, self.delay = sim, badge, delay

    def on_ir(self, raw):
        replies = self.badge.on_ir(raw) or []

        def later():
            time.sleep(self.delay)
            for r in replies:
                self.sim.ir_inject(r)
        threading.Thread(target=later, daemon=True).start()
        return []


class DisplayDecode(unittest.TestCase):
    def test_known_payloads(self):
        # Vendo_test.pl:40 and :45 (PROTOCOL.md 13.7)
        self.assertEqual(vb.decode_display(bytes.fromhex("3d4f773d20"))[0], "dEAd")
        self.assertEqual(vb.decode_display(bytes.fromhex("1f4f4f4740"))[:2], ("bEEF", True))


class LateReplies(unittest.TestCase):
    def test_purchase_with_late_badge_replies(self):
        from pysim import PySim
        badge = Badge(0x01B5, KEYS[0x01B5])
        for i in range(1, 60):
            badge.on_ir(frame.Frame(1, 0, i).encode())
        sim = PySim().start()
        try:
            bench = vb.Bench(sim, SlowSocket(sim, badge), out=lambda *a: None)
            bench.toggle()
            self.assertTrue(sim.wait_log(r"rescan|Insuffcient|Dump failed|Starting main loop", 5))
            time.sleep(6)
            bench.press("42Z")
            self.assertTrue(sim.wait_log(r"Vend the LOOT", 25), sim.log[-2000:])
            end = time.time() + 15
            while time.time() < end and not sim.ctrl.dispensed:
                time.sleep(0.1)
            self.assertEqual(sim.ctrl.dispensed, [(0, 0)])
            self.assertEqual(badge.spent, 25)
            self.assertEqual(sim.spending_rows()[-1][1:], (3, 25))
        finally:
            sim.stop()


if __name__ == "__main__":
    unittest.main()
