"""The Cyphercon 9 badge app ("flamingo tool", portable/c9) driven by button presses on a fake hardware layer.

No hardware and nothing real is transmitted. The app, cyphercon53.py and the driver logic (c9drv.py) are the
files that go on the badge; c9fake.FakeHW replaces pins, panel and UART with a byte-level simulation of the
IR link (air time, own echo, receive buffer, reply delay) on a virtual clock.

Peers:  proto/badge.py, the model of the 2022 "flamingo" badge firmware, for READ, FARM, PING, FLAGS, DEBIT,
        VENDO and DANGER;  the unmodified Vendo_server.pl through harness/sim.py for BADGE.

cyphercon53 takes its timeouts from its own clock; the tests point that clock at the virtual one
(cc._now_ms / cc._diff_ms are replaced for the duration of each test, the file itself is untouched).
"""
import importlib
import importlib.util
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
C9 = os.path.join(ROOT, "portable", "c9")
for p in (ROOT, os.path.join(ROOT, "harness"), os.path.join(ROOT, "portable"), C9):
    if p not in sys.path:
        sys.path.insert(0, p)

import cyphercon53 as cc  # noqa: E402
import c9drv  # noqa: E402
import c9fake  # noqa: E402
import fl_base  # noqa: E402
import flamingo  # noqa: E402
import attacker  # noqa: E402
from attacks import KEYS, ME, ME_SEED, Sim  # noqa: E402
from c9drv import B_RED, B_S1D, B_S1P, B_S1U, B_S2D, B_S2P, B_S2U  # noqa: E402
from flamingo import (S_BADGE, S_DANGER, S_DEBIT, S_FARM, S_FLAGS, S_PING, S_READ, S_SNIFF, S_VENDO)  # noqa: E402
from proto import frame  # noqa: E402
from proto.badge import MODE_DEAD, Badge as ModelBadge  # noqa: E402
from proto.dump import (FLAG_CON_START, FLAG_CURED, FLAG_DEAD, FLAG_EGG, FLAG_PINK_EYE, FLAG_QUEST_DONE,  # noqa: E402
                        FLAG_QUEST_START, FLAG_UBER)

FONT = os.path.join(C9, "font_c9.bin")
MICROPYTHON = "/opt/homebrew/bin/micropython"
DUMP_REQ = cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
DESTRUCTIVE = (cc.T_UBER, cc.T_RESET)
_tmp = None
KEYS_BIN = None


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pack_keys = _load(os.path.join(C9, "tools", "pack_keys.py"), "c9_pack_keys")
pairs_to_cmd = _load(os.path.join(C9, "tools", "pairs_to_cmd.py"), "c9_pairs_to_cmd")


def setUpModule():
    global _tmp, KEYS_BIN
    _tmp = tempfile.mkdtemp(prefix="c9keys_")
    KEYS_BIN = os.path.join(_tmp, "keys.bin")
    with open(os.devnull, "w") as null:
        old, sys.stdout = sys.stdout, null
        try:
            pack_keys.main([KEYS_BIN])              # the public key file, at the path hw/badgectl.py uses
        finally:
            sys.stdout = old


def tearDownModule():
    shutil.rmtree(_tmp, ignore_errors=True)


def slurp(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def model(n_seen=1, **kw):
    """The firmware model of badge ME, awake, having met n_seen - 1 other badges."""
    b = ModelBadge(ME, KEYS[ME], **kw)
    for i in range(1, n_seen):
        b.on_ir(frame.Frame(1, 0, i).encode())
    return b


class Rig:
    """A fake badge running the app, optionally with a peer in IR view."""

    def __init__(self, test, peer=None, keys=True, uart_cls=None, **hw_args):
        self.root = tempfile.mkdtemp(prefix="c9app_")
        test.addCleanup(shutil.rmtree, self.root, True)
        if keys:
            shutil.copy(KEYS_BIN, os.path.join(self.root, "keys.bin"))
        self.hw = c9fake.FakeHW(self.root, FONT, **hw_args)
        if uart_cls is not None:                    # another model of the UART, swapped in before the app exists
            self.hw.uart = uart_cls(self.hw.clock, hw_args.get("echo", True))
            self.hw.ir = c9drv.IRLink(self.hw.uart, self.hw.ticks_ms, self.hw.ticks_diff, self.hw.sleep_ms)
        old = (cc._now_ms, cc._diff_ms)
        cc._now_ms, cc._diff_ms = self.hw.ticks_ms, self.hw.ticks_diff

        def restore():
            cc._now_ms, cc._diff_ms = old
        test.addCleanup(restore)
        self.app = flamingo.App(self.hw)
        self.app.GC_EVERY = 0                       # a full CPython collection per loop pass is only slow
        self.drv = c9fake.Driver(self.hw, self.app)
        self.peer = None
        if peer is not None:
            self.peer = c9fake.Peer(peer)
            self.hw.uart.peers.append(self.peer)

    def goto(self, screen):
        while self.app.scr != screen:
            self.drv.tap(B_S1D)

    def tap(self, button, times=1):
        self.drv.tap(button, times)

    def red(self):
        self.drv.tap(B_RED)

    def rows(self):
        """The two rows the app shows, without the blinking cursor."""
        return self.app.text()

    def sent(self):
        """Every frame the badge has transmitted, parsed: (status, type, sender id, data)."""
        out = []
        for raw in self.hw.uart.tx_log:
            f = cc.parse(raw)
            assert f is not None, "the app transmitted something that is not one valid frame: %s" % raw.hex()
            out.append(f)
        return out

    def sent_types(self):
        return [f[1] for f in self.sent()]

    def seconds(self):
        return self.hw.clock.us / 1e6


class Base(unittest.TestCase):
    def check_quiet_link(self, rig):
        """Nothing lost in the receive buffer, the gate shut again, the panel showing what the app drew."""
        self.assertEqual(rig.hw.uart.overruns, 0)
        self.assertFalse(rig.app.gate.open)
        self.assertEqual(rig.app.gate.danger, 0)
        rig.drv.run(20)
        drawn = rig.hw.lcd.rows()                   # as drawn: the cursor may be showing as an underscore
        self.assertTrue(rig.hw.panel_shows(*drawn), drawn)
        for want, got in zip(rig.rows(), drawn):
            self.assertLessEqual(sum(1 for a, b in zip(want, got) if a != b), 1, (want, got))

    def check_no_destructive(self, rig):
        self.assertFalse([t for t in rig.sent_types() if t in DESTRUCTIVE])


# ====================================================================================== start-up and SNIFF
class ListenOnly(Base):
    def test_nothing_is_transmitted_until_a_red_button_action(self):
        m = model(5)
        rig = Rig(self, m)
        rig.drv.run(500)
        self.assertEqual(rig.rows(), ("SNIFF f:  0 p: 0", "listening...    "))
        self.assertEqual(rig.hw.strip_boxes(), (0, 9, False))
        # traffic from others, every screen visited, every non-red button used on every screen
        rig.hw.uart.inject(cc.build(1, cc.T_PING, 0x0042))
        rig.hw.uart.inject(DUMP_REQ)
        for s in range(9):
            for b in (B_S2U, B_S2D, B_S2P, B_S2U, B_S2P, B_S2D, B_S1P):
                rig.tap(b)
            rig.drv.hold(B_S2U, 1500)               # auto-repeat
            rig.tap(B_S1D)
            self.assertEqual(rig.hw.strip_boxes()[0], (s + 1) % 9)
        rig.tap(B_S1U, 9)
        rig.drv.run(3000)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(rig.hw.uart.tx_log, [])
        self.assertEqual(rig.app.gate.sent, 0)
        self.assertFalse(rig.hw.strip_boxes()[2])
        self.assertEqual(m.spent, 0)
        self.check_quiet_link(rig)
        # the first transmitting action: READ, red button
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ])
        self.assertTrue(rig.hw.strip_boxes()[2])     # the "has transmitted" mark

    def test_red_on_sniff_sends_nothing(self):
        rig = Rig(self, model())
        rig.red()
        self.assertEqual(rig.rows()[0], "SNIFF is passive")
        self.assertEqual(rig.hw.uart.tx_count, 0)

    def test_buttons_held_at_power_up_do_nothing(self):
        root = tempfile.mkdtemp(prefix="c9app_")
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy(KEYS_BIN, os.path.join(root, "keys.bin"))
        hw = c9fake.FakeHW(root, FONT)
        hw.down = (1 << B_RED) | (1 << B_S1P)       # the launcher's hold, and a finger on the red button
        hw.buttons = c9drv.Buttons(hw._read_buttons, hw.ticks_ms, hw.ticks_diff)
        hw.uart.peers.append(c9fake.Peer(model()))
        app = flamingo.App(hw)
        app.GC_EVERY = 0
        drv = c9fake.Driver(hw, app)
        app.scr = S_READ
        drv.run(5000)
        hw.down = 0
        drv.run(500)
        self.assertEqual(hw.uart.tx_count, 0)
        drv.tap(B_RED)                              # released and pressed again: now it counts
        self.assertEqual(hw.uart.tx_log, [DUMP_REQ])


class Sniff(Base):
    def test_decodes_frames_and_scrolls(self):
        rig = Rig(self)
        m = model(30)
        rig.hw.uart.inject(b"\x00\xff\x53\x6d" + cc.build(3, cc.T_PING, 0x0123))     # noise, then a ping
        rig.drv.run(200)
        self.assertEqual(rig.rows(), ("SNIFF f:  1 p: 0", "PING  0123 st:CS"))
        rig.hw.uart.inject(DUMP_REQ)
        rig.hw.uart.inject(m.on_ir(DUMP_REQ)[0])
        rig.drv.run(800)
        self.assertEqual(rig.rows(), ("SNIFF f:  3 p: 0", "DUMP  01B5 st:C-"))
        rig.tap(B_S2P)
        self.assertEqual(rig.rows()[1], "seen 31 sp     0")
        rig.tap(B_S2P)
        self.assertEqual(rig.rows()[1], "once %04X     31" % m.once)
        rig.tap(B_S2P)
        rig.tap(B_S2D)                              # one frame back
        self.assertEqual(rig.rows(), ("SNIFF #-1   p: 0", "DREQ  02FF st:--"))
        rig.tap(B_S2D)
        self.assertEqual(rig.rows()[1], "PING  0123 st:CS")
        rig.tap(B_S2U, 2)
        self.assertEqual(rig.rows()[1], "DUMP  01B5 st:C-")
        for t, name in ((0x06, "QSTRT"), (0x0B, "QDONE"), (0x0A, "UBER "), (0x05, "HYR0N")):
            rig.hw.uart.inject(cc.build(0, t, cc.VENDO_ID, b"\x01\xb5"))
            rig.drv.run(200)
            self.assertEqual(rig.rows()[1], name + " 02FF st:--")
        rig.hw.uart.inject(cc.reset_frame())
        rig.drv.run(200)
        self.assertEqual(rig.rows()[1], "RESET ADBE st:--")
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.check_quiet_link(rig)

    def test_slow_display_costs_no_bytes_with_the_real_buffer_size(self):
        """Redrawing stalls the loop; meanwhile the UART buffers. 1024 bytes is enough, 64 would not be."""
        seen = {}
        for rxbuf in (1024, 64):
            rig = Rig(self, rxbuf=rxbuf, page_ms=80)                      # a redraw of all four pages: 0.32 s
            m = model(30)
            for i in range(6):
                rig.hw.uart.inject(cc.build(1, cc.T_PING, i))
                rig.hw.uart.inject(DUMP_REQ)
                rig.hw.uart.inject(m.on_ir(DUMP_REQ)[0])
            rig.drv.run(6000)
            seen[rxbuf] = (rig.app.n_frames, rig.hw.uart.overruns)
        self.assertEqual(seen[1024], (18, 0))
        self.assertLess(seen[64][0], 18)
        self.assertGreater(seen[64][1], 0)

    def test_scrolled_view_stays_on_its_frame_and_onces_are_bounded(self):
        rig = Rig(self)
        rig.app.GC_EVERY = 1                        # as on the badge: collect on every pass
        for i in range(3):
            rig.hw.uart.inject(cc.build(1, cc.T_PING, 0x10 + i))
        rig.drv.run(400)
        rig.tap(B_S2D)
        self.assertEqual(rig.rows(), ("SNIFF #-1   p: 0", "PING  0011 st:C-"))
        rig.hw.uart.inject(cc.build(1, cc.T_PING, 0x20))
        rig.drv.run(200)
        self.assertEqual(rig.rows(), ("SNIFF #-2   p: 0", "PING  0011 st:C-"))
        for i in range(12):                         # more than the history holds, dumps from six badges
            rig.hw.uart.inject(cc.Badge(0x30 + i % 6, bytes(10)).dump())
        rig.drv.run(8000)
        self.assertEqual(len(rig.app.hist), 8)
        self.assertLessEqual(len(rig.app._onces), 4)
        self.assertEqual(rig.app.n_frames, 16)
        self.assertEqual(rig.hw.uart.tx_count, 0)

    def _purchase_on_air(self, rig, m, amount):
        """A real machine selling to a real badge next to us: dump request, dump, type 3, type 4."""
        dump = m.on_ir(DUMP_REQ)[0]
        t3 = cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(KEYS[ME], cc.request_plain(ME, m.once, amount, b"\x11\x22\x33")))
        once = m.once
        t4 = m.on_ir(t3)[0]
        for raw in (DUMP_REQ, dump, t3, t4):
            rig.hw.uart.inject(raw)
            rig.drv.run(100)
        rig.drv.run(800)
        return once, t3, t4

    def test_stores_spend_pairs_for_key_recovery(self):
        rig = Rig(self)
        m = model(60)
        once, t3, t4 = self._purchase_on_air(rig, m, 25)
        self.assertEqual(rig.rows(), ("SNIFF f:  4 p: 1", "CONF  01B5 st:CS"))    # 60 contacts: it has pink eye
        path = os.path.join(rig.root, "flamingo_pairs.txt")
        lines = slurp(path).splitlines()
        self.assertEqual(lines, ["id=%04x once=%04x t3=%s t4=%s" % (ME, once, t3.hex(), t4.hex())])
        self.assertEqual(pairs_to_cmd.parse_line(lines[0]), (ME, once, t3, t4))
        # a second purchase is appended; a confirm with no request before it is not stored
        self._purchase_on_air(rig, m, 1)
        rig.hw.uart.inject(t4)
        rig.drv.run(300)
        self.assertEqual(len(slurp(path).splitlines()), 2)
        self.assertEqual(rig.app.n_pairs, 2)
        self.assertEqual(rig.hw.uart.tx_count, 0)

    def test_a_confirm_long_after_a_spend_request_is_not_stored_as_its_pair(self):
        """The review's probe: a type 03 for one badge left unanswered, a type 04 from another a minute later."""
        m = model(60)
        m.on_ir(DUMP_REQ)
        t3 = cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(KEYS[ME], cc.request_plain(ME, m.once, 1, b"\x11\x22\x33")))
        t4 = m.on_ir(t3)[0]
        other = cc.build(1, cc.T_CONFIRM, 0x0042, bytes(10))
        for gap_ms, stored in ((60000, 0), (3300, 0), (2800, 1), (150, 1)):
            rig = Rig(self)
            path = os.path.join(rig.root, "flamingo_pairs.txt")
            rig.hw.uart.inject(t3)
            rig.drv.run(gap_ms)                     # from the start of the request to the start of the confirm
            rig.hw.uart.inject(other if gap_ms > 3000 else t4)
            rig.drv.run(500)
            self.assertEqual(rig.app.n_frames, 2, gap_ms)
            self.assertEqual(rig.app.n_pairs, stored, gap_ms)
            self.assertEqual(os.path.exists(path), bool(stored), gap_ms)
            rig.hw.uart.inject(t3)                  # and the late confirm did not stay armed either
            rig.hw.uart.inject(t4)
            rig.drv.run(500)
            self.assertEqual(rig.app.n_pairs, stored + 1, gap_ms)
            self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(flamingo.App.PAIR_MS, 3000)
        readme = " ".join(slurp(os.path.join(C9, "README.md")).split())
        self.assertTrue("followed within three seconds by a spend confirm" in readme)

    @unittest.skipUnless(os.access(attacker.ORACLE_SCAN, os.X_OK), "cracker/oracle_scan is not built")
    def test_stored_pair_is_enough_for_the_cracker(self):
        rig = Rig(self)
        self._purchase_on_air(rig, model(60), 25)
        bid, once, t3, t4 = pairs_to_cmd.parse_line(slurp(os.path.join(rig.root, "flamingo_pairs.txt")))
        tx = {"badge_id": bid, "once": once, "type3": t3, "type4": t4}
        key, seed, idx, out = attacker.crack(tx, start=ME_SEED - 2000, end=ME_SEED + 2000)
        self.assertEqual(key, KEYS[ME], out)


# ====================================================================================== READ
class Read(Base):
    def _read(self, **hw_args):
        m = model(40)
        rig = Rig(self, m, **hw_args)
        rig.goto(S_READ)
        self.assertEqual(rig.rows(), ("READ  RED = read", "sends 1 dump req"))
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ])
        self.assertEqual(len(m.seen), 41)                       # 39 badges, itself, and now the "vendo"
        self.assertEqual(rig.rows(), ("RD 01B5 cr    41", "seen 41 sp     0"))
        rig.tap(B_S2D)
        self.assertEqual(rig.rows(), ("once %04X m:actv" % m.once, "fl:C------- 01  "))
        rig.tap(B_S2D)
        self.assertEqual(rig.rows(), ("food255 poop  0 ", "ck       0 q0000"))
        rig.tap(B_S2D)
        self.assertEqual(rig.rows(), ("sick0000 egg0000", "died    0 st:C- "))
        rig.tap(B_S2D)
        self.assertEqual(rig.rows()[0], "RD 01B5 cr    41")
        self.assertEqual(rig.app.target, ME)
        self.check_quiet_link(rig)
        return rig

    def test_read_with_echo(self):
        rig = self._read()
        self.assertEqual((rig.hw.ir.echo_ok, rig.hw.ir.echo_miss), (1, 0))

    def test_read_without_echo(self):
        rig = self._read(echo=False)
        self.assertEqual((rig.hw.ir.echo_ok, rig.hw.ir.echo_miss), (0, 1))

    def test_read_when_the_uart_hands_bytes_over_at_once(self):
        self._read(fifo_lag=False)

    def test_status_flags_and_spent_are_shown(self):
        m = model(40)
        m.flags |= FLAG_PINK_EYE | FLAG_EGG | FLAG_QUEST_START | FLAG_UBER
        m.spent, m.egg_from, m.sick_from, m.quest_id, m.clicks = 300, 0x0203, 0x0007, 0x0241, 1234567
        rig = Rig(self, m)
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.rows(), ("RD 01B5 cr  -259", "seen 41 sp   300"))        # server-side: seen - spent
        rig.tap(B_S2D)
        self.assertEqual(rig.rows()[1], "fl:CP-EQ-U- 5B  ")
        rig.tap(B_S2D)
        self.assertEqual(rig.rows()[1], "ck 1234567 q0241")
        rig.tap(B_S2D)
        self.assertEqual(rig.rows(), ("sick0007 egg0203", "died    0 st:CS "))

    def test_timeout_covers_the_145_byte_dump(self):
        rig = Rig(self, model(40))
        rig.goto(S_READ)
        rig.hw.down |= 1 << B_RED
        self.assertTrue(rig.drv.until(lambda: rig.app.badge is not None, 5000))
        took_ms = (rig.hw.clock.us - rig.hw.uart.busy_until) / 1000.0     # from the end of our request
        rig.hw.down = 0
        self.assertGreater(took_ms, 25 + 145 * 10 / 3.0)                  # reply delay + air time of the dump
        self.assertLess(took_ms, 560)
        self.assertGreaterEqual(flamingo.App.READ_MS, 2 * took_ms)
        self.assertEqual(rig.hw.uart.tx_count, 1)                         # first try

    def test_slow_badge_still_read_on_the_first_try(self):
        rig = Rig(self)
        rig.hw.uart.peers.append(c9fake.Peer(model(40), delay_us=900000))
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.rows()[0], "RD 01B5 cr    41")
        self.assertEqual(rig.hw.uart.tx_count, 1)

    def test_no_badge(self):
        rig = Rig(self)
        rig.goto(S_READ)
        t0 = rig.seconds()
        rig.red()
        self.assertEqual(rig.rows(), ("READ  no reply  ", "aim + RED again "))
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ, DUMP_REQ])          # two tries
        self.assertGreater(rig.seconds() - t0, 2 * flamingo.App.READ_MS / 1000.0)
        self.check_quiet_link(rig)

    def test_frames_from_others_during_the_wait_go_to_the_sniffer(self):
        rig = Rig(self)
        rig.goto(S_READ)
        rig.hw.uart.arrive(cc.build(1, cc.T_PING, 0x0077), rig.hw.clock.us + 300000)   # 0.3 s from now
        rig.red()                                   # the request goes out before that, the wait spans it
        self.assertEqual(rig.rows()[0], "READ  no reply  ")
        self.assertEqual(rig.app.n_frames, 1)
        rig.goto(S_SNIFF)
        self.assertEqual(rig.rows()[1], "PING  0077 st:C-")

    def test_small_receive_buffer_would_lose_the_dump(self):
        """Why c9hw.py asks for rxbuf=1024: with a buffer shorter than a dump, a display redraw can cost bytes."""
        rig = Rig(self, model(40), rxbuf=1024)
        self.assertGreaterEqual(rig.hw.uart.rxbuf, 2 * (145 + 21))
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.hw.uart.overruns, 0)
        small = c9fake.FakeUart(c9fake.Clock(), rxbuf=64)
        small.arrive(bytes(145), small.clock.us)
        small.clock.sleep_ms(600)                                         # nobody reads for 0.6 s
        self.assertEqual(len(small.read(256)), 64)
        self.assertEqual(small.overruns, 81)


# ====================================================================================== FARM
class Farm(Base):
    def test_farm_fills_the_bitmap_and_read_shows_768(self):
        m = model()
        rig = Rig(self, m)
        rig.goto(S_FARM)
        self.assertEqual(rig.rows()[0], "FARM 000-2FE x2 ")
        t0 = rig.seconds()
        rig.red()
        self.assertEqual(rig.app.busy, fl_base.BUSY_FARM)
        self.assertEqual(rig.rows()[1], "S1 push = cancel")
        self.assertTrue(rig.drv.until(lambda: rig.app.busy is None, 400000))
        took = rig.seconds() - t0
        self.assertEqual(len(m.seen), 768)
        self.assertEqual(m.count, 768)
        self.assertEqual(rig.rows(), ("FARM done 767 id", "seen768 cr   768"))
        sent = rig.sent()
        pings = [f for f in sent if f[1] == cc.T_PING]
        self.assertEqual(len(pings), 2 * 767)
        self.assertEqual(sorted(set(f[2] for f in pings)), list(range(0x2FF)))
        self.assertEqual(set(f[0] for f in pings), {cc.ST_CON_START})
        self.assertEqual([f[1] for f in sent if f[1] != cc.T_PING], [cc.T_DUMP_REQ])
        self.assertLess(took, 180)                                        # virtual seconds
        self.check_quiet_link(rig)
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.rows(), ("RD 01B5 cr   768", "seen768 sp     0"))
        self.assertEqual(rig.hw.ir.echo_miss, 0)

    def test_farm_range_and_repeat_are_editable(self):
        m = model()
        rig = Rig(self, m)
        rig.goto(S_FARM)
        rig.tap(B_S2U)                              # first: 100
        rig.tap(B_S2P, 3)
        rig.tap(B_S2D)                              # last: 1FE
        rig.tap(B_S2P, 3)
        rig.tap(B_S2D)                              # repeat: 1
        self.assertEqual(rig.rows()[0][:15], "FARM 100-1FE x1")
        rig.red()
        self.assertTrue(rig.drv.until(lambda: rig.app.busy is None, 100000))
        pings = [f[2] for f in rig.sent() if f[1] == cc.T_PING]
        self.assertEqual(pings, list(range(0x100, 0x1FF)))
        self.assertEqual(len(m.seen), 0xFF + 1)     # 0x100..0x1FE minus itself, plus itself, plus the vendo id

    def test_farm_refuses_an_empty_range(self):
        rig = Rig(self, model())
        rig.goto(S_FARM)
        rig.tap(B_S2U, 3)                           # first: 2FF, above last (2FE)
        rig.red()
        self.assertEqual(rig.rows(), ("FARM range?     ", "first > last    "))
        self.assertIsNone(rig.app.busy)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertFalse(rig.app.gate.open)

    def test_farm_cancel(self):
        m = model()
        rig = Rig(self, m)
        rig.goto(S_FARM)
        rig.red()
        rig.drv.run(5000)
        rig.drv.hold(B_S1P, 250)
        self.assertIsNone(rig.app.busy)
        self.assertEqual(rig.rows()[0][:11], "FARM stop @")
        n = rig.hw.uart.tx_count
        self.assertGreater(n, 20)
        self.assertLess(n, 200)
        rig.drv.run(5000)
        self.assertEqual(rig.hw.uart.tx_count, n)
        self.assertEqual(set(rig.sent_types()), {cc.T_PING})
        self.check_quiet_link(rig)

    def test_a_sleeping_badge_earns_nothing(self):
        m = model()
        m.sleep()
        rig = Rig(self, m)
        rig.goto(S_FARM)
        rig.red()
        self.assertTrue(rig.drv.until(lambda: rig.app.busy is None, 400000))
        self.assertEqual(len(m.seen), 1)
        self.assertEqual(rig.rows()[1], "seen  1 cr     1")


# ====================================================================================== PING
class Ping(Base):
    def test_one_ping_from_a_chosen_id(self):
        m = model()
        rig = Rig(self, m)
        rig.goto(S_PING)
        self.assertEqual(rig.rows()[1], "id 0000 st:C-   ")
        rig.tap(B_S2P)
        rig.tap(B_S2U, 1)
        rig.tap(B_S2P)
        rig.tap(B_S2U, 2)
        rig.tap(B_S2P)
        rig.tap(B_S2U, 3)
        self.assertEqual(rig.app.ping_id, 0x0123)
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log, [cc.build(1, cc.T_PING, 0x0123)])
        self.assertIn(0x0123, m.seen)
        self.assertEqual(rig.rows(), ("PING sent       ", "from 0123 st:C- "))
        rig.tap(B_S2P)                              # dismisses the result and moves on to the status field
        rig.tap(B_S2U)                              # status: sick only
        rig.tap(B_S2U)                              # status: con-start + sick
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log[-1], cc.build(3, cc.T_PING, 0x0123))
        self.assertTrue(m.flags & FLAG_PINK_EYE)
        self.assertEqual(m.sick_from, 0x0123)
        self.assertEqual(len(rig.hw.uart.tx_log), 2)
        self.check_quiet_link(rig)

    def test_holding_red_sends_one_frame(self):
        rig = Rig(self, model())
        rig.goto(S_PING)
        rig.drv.hold(B_RED, 4000)
        self.assertEqual(rig.hw.uart.tx_count, 1)
        self.assertEqual(rig.rows()[0], "PING sent       ")
        rig.tap(B_S1P)                              # back: the result goes away, nothing else happens
        self.assertEqual(rig.rows(), ("PING  one ping  ", "id 0000 st:C-   "))
        self.assertEqual((rig.app.scr, rig.hw.uart.tx_count), (S_PING, 1))

    def test_con_start_ping_from_02fe(self):
        m = ModelBadge(ME, KEYS[ME], con_started=False, mode=MODE_DEAD)
        rig = Rig(self, m)
        rig.goto(S_PING)
        rig.tap(B_S2U)
        self.assertEqual(rig.rows(), ("PING  con-start ", "id 02FE st:C-   "))
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log, [cc.build(1, cc.T_PING, 0x02FE)])
        self.assertTrue(m.flags & FLAG_CON_START)

    def test_id_cannot_leave_the_range(self):
        rig = Rig(self)
        rig.goto(S_PING)
        rig.tap(B_S2P)
        rig.tap(B_S2U, 5)
        self.assertEqual(rig.app.ping_id, 0x02FF)
        rig.tap(B_S2D, 5)
        self.assertEqual(rig.app.ping_id, 0)


# ====================================================================================== FLAGS
class Flags(Base):
    def pick(self, rig, label):
        rig.goto(S_FLAGS)
        want = [e[0] for e in fl_base.FLAG_MENU].index(label)
        while rig.app.flag_sel != want:
            rig.tap(B_S2U)
        self.assertEqual(rig.rows()[0], "%-16s" % ("FLAG " + label))

    def test_quest_start_finds_its_target_by_reading(self):
        m = model(10)
        rig = Rig(self, m)
        self.pick(rig, "quest start")
        self.assertEqual(rig.rows()[1], "to auto RED=send")
        rig.red()
        self.assertTrue(m.flags & FLAG_QUEST_START)
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ, cc.build(0, 0x06, cc.VENDO_ID, b"\x01\xb5"), DUMP_REQ])
        self.assertEqual(rig.rows(), ("sent quest start", "fl:C---Q--- actv"))
        self.check_quiet_link(rig)

    def test_quest_done_needs_a_token(self):
        m = model(10)
        rig = Rig(self, m)
        self.pick(rig, "quest done")
        rig.red()
        self.assertFalse(m.flags & FLAG_QUEST_DONE)                       # no founder token: the badge ignores it
        self.assertEqual(rig.rows()[1], "fl:C------- actv")
        m.quest_id = 0x0241
        rig.red()
        self.assertTrue(m.flags & FLAG_QUEST_DONE)
        self.assertEqual(rig.hw.uart.tx_log[-2], cc.build(0, 0x0B, cc.VENDO_ID, b"\x01\xb5"))
        self.assertEqual(rig.rows()[1], "fl:C----D-- actv")

    def test_explicit_target(self):
        m = model(10)
        rig = Rig(self, m)
        self.pick(rig, "quest start")
        rig.tap(B_S2P)
        rig.tap(B_S2U, 2)                           # 0200
        rig.tap(B_S2P, 2)
        rig.tap(B_S2U, 3)                           # 0203
        self.assertEqual(rig.rows()[1][:7], "to 0203")
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log[0], cc.build(0, 0x06, cc.VENDO_ID, b"\x02\x03"))
        self.assertFalse(m.flags & FLAG_QUEST_START)                      # addressed to somebody else

    def test_egg_then_clear_egg(self):
        m = model(10)
        rig = Rig(self, m)
        self.pick(rig, "clear egg")
        rig.red()
        self.assertEqual(rig.rows(), ("FLAG no egg     ", "nothing sent    "))
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ])
        self.pick(rig, "egg   0200")
        rig.red()
        self.assertTrue(m.flags & FLAG_EGG)
        self.assertEqual(m.egg_from, 0x0200)
        self.assertEqual(rig.hw.uart.tx_log[-2], cc.build(1, cc.T_PING, 0x0200))
        self.pick(rig, "clear egg")
        rig.red()
        self.assertFalse(m.flags & FLAG_EGG)
        self.assertEqual(m.egg_from, 0x02FF)
        self.assertEqual(rig.hw.uart.tx_log[-2], cc.build(0, 0x09, cc.VENDO_ID, b"\x01\xb5\x02\x00"))

    def test_food_request_is_answered(self):
        m = model(10)
        rig = Rig(self, m)
        self.pick(rig, "food req")
        rig.red()
        self.assertEqual(m.food, 255 - 16)
        self.assertEqual(rig.rows(), ("FOOD ok  01B5   ", "gave up 16      "))
        rig.tap(B_S2P, 4)
        rig.tap(B_S2U, 3)                           # amount 46
        self.assertEqual(rig.rows()[1][:15], "to 01B5 amt  46")
        rig.red()
        self.assertEqual(m.food, 255 - 16 - 46)
        self.assertEqual(rig.hw.uart.tx_log[-1], cc.build(0, 0x07, cc.VENDO_ID, b"\x01\xb5\x2e"))
        m.sleep()
        rig.red()
        self.assertEqual(rig.rows()[0], "FOOD no reply   ")

    def test_set_hyr0n_revives_a_dead_badge(self):
        m = model(10)
        m.kill()
        rig = Rig(self, m)
        self.pick(rig, "set hyr0n")
        rig.tap(B_S2P, 3)
        rig.tap(B_S2U, 5)
        self.assertEqual(rig.rows()[1], "hyr0n id 0005   ")
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log[0], cc.build(0, 0x05, 0x0005, b"\x00\x05"))
        self.assertEqual(m.hyron, 5)
        self.assertFalse(m.flags & FLAG_DEAD)

    def test_mine_and_the_role_pings(self):
        m = model(60)
        self.assertTrue(m.flags & FLAG_PINK_EYE)                          # more than 50 contacts: pink eye
        rig = Rig(self, m)
        self.pick(rig, "mine anim")
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log[0], cc.build(0, 0x0C, cc.VENDO_ID))
        for label, sid in (("feed  0280", 0x0280), ("flush 02A0", 0x02A0), ("cure  02C0", 0x02C0)):
            self.pick(rig, label)
            rig.red()
            self.assertEqual(rig.hw.uart.tx_log[-2], cc.build(1, cc.T_PING, sid))
        self.assertEqual((m.ate, m.pooped), (1, 1))
        self.assertTrue(m.flags & FLAG_CURED)
        self.assertEqual(rig.rows(), ("sent cure  02C0 ", "fl:CPH----- actv"))
        m.kill()
        self.pick(rig, "rez   02E0")
        rig.red()
        self.assertFalse(m.flags & FLAG_DEAD)
        m.flags |= FLAG_QUEST_START
        m.kill()
        self.pick(rig, "token 0240")
        rig.red()
        self.assertFalse(m.flags & FLAG_DEAD)
        self.assertEqual(m.quest_id, 0x0240)
        self.check_no_destructive(rig)
        self.check_quiet_link(rig)

    def test_nothing_in_view(self):
        rig = Rig(self)
        self.pick(rig, "quest start")
        rig.red()
        self.assertEqual(rig.rows(), ("FLAG no badge   ", "nothing sent    "))
        self.assertEqual(set(rig.sent_types()), {cc.T_DUMP_REQ})

    def test_clear_egg_is_not_sent_when_another_badge_answers(self):
        other = ModelBadge(0x0042, KEYS[0x0042])
        other.on_ir(frame.Frame(1, 0, 0x0200).encode())
        self.assertTrue(other.flags & FLAG_EGG)
        rig = Rig(self, other)
        rig.app.target = ME                         # the user's target is not the badge that is in view
        self.pick(rig, "clear egg")
        rig.red()
        self.assertEqual(rig.rows(), ("FLAG 0042 here  ", "not 01B5: unsent"))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ])
        self.assertTrue(other.flags & FLAG_EGG)

    def test_no_flags_entry_can_send_a_destructive_frame(self):
        m = model(10)
        rig = Rig(self, m)
        rig.goto(S_FLAGS)
        for i in range(len(fl_base.FLAG_MENU)):
            rig.red()
            rig.tap(B_S2U)
        self.assertGreater(rig.hw.uart.tx_count, len(fl_base.FLAG_MENU))
        self.check_no_destructive(rig)
        self.assertFalse(m.flags & FLAG_UBER)
        self.assertFalse(m.hung)


# ====================================================================================== DEBIT
class Debit(Base):
    def set_amount(self, rig, tens, ones):
        rig.goto(S_DEBIT)
        rig.tap(B_S2P, 3)
        rig.tap(B_S2U, tens)
        rig.tap(B_S2P)
        rig.tap(B_S2U, ones)

    def _debit_25(self, **hw_args):
        m = model(100)
        rig = Rig(self, m, **hw_args)
        self.set_amount(rig, 2, 5)
        self.assertEqual(rig.rows()[0], "DEBIT amt     25")
        rig.red()
        self.assertEqual(m.spent, 25)
        self.assertEqual(rig.rows(), ("DEBIT ok   01B5 ", "sp   25 cr    76"))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ, cc.T_SPEND, cc.T_DUMP_REQ])
        self.check_quiet_link(rig)
        return rig, m

    def test_debit_25(self):
        rig, m = self._debit_25()
        rig.red()                                   # and again: the once moves on, the app re-reads it
        self.assertEqual(m.spent, 50)
        self.assertEqual(rig.rows()[1], "sp   50 cr    51")

    def test_debit_25_without_echo(self):
        rig, m = self._debit_25(echo=False)
        self.assertEqual(rig.hw.ir.echo_ok, 0)

    def test_debit_zero_is_a_free_handshake(self):
        m = model(100)
        rig = Rig(self, m)
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(m.spent, 0)
        self.assertEqual(rig.rows(), ("DEBIT ok   01B5 ", "sp    0 cr   101"))

    def test_more_than_the_badge_has_is_refused_silently(self):
        m = model(20)
        rig = Rig(self, m)
        self.set_amount(rig, 5, 0)
        rig.red()
        self.assertEqual(m.spent, 0)
        self.assertEqual(rig.rows(), ("DEBIT refused   ", "silent:funds/key"))

    def test_badge_whose_key_is_not_in_the_file(self):
        missing = [i for i in range(0x200) if i not in KEYS][0]
        m = ModelBadge(missing, bytes(10))
        rig = Rig(self, m)
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(rig.rows(), ("DEBIT no key    ", "for id %04X     " % missing))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ])

    def test_wrong_key_on_the_badge(self):
        m = ModelBadge(ME, bytes(range(10)))        # a badge that does not hold the key file's key
        rig = Rig(self, m)
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(rig.rows()[0], "DEBIT refused   ")
        self.assertEqual(m.spent, 0)

    def test_nothing_in_view(self):
        rig = Rig(self)
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(rig.rows(), ("DEBIT no badge  ", "aim + RED again "))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ, cc.T_DUMP_REQ])

    def test_confirm_that_does_not_check_out_is_reported(self):
        class Liar:
            """Dumps like badge ME, then confirms with something that is not a valid confirmation."""

            def __init__(self, how):
                self.real, self.how = cc.Badge(ME, KEYS[ME]), how

            def on_frame(self, raw):
                out = self.real.on_frame(raw)
                if out and raw[7] == cc.T_SPEND:
                    p = bytearray(cc.decrypt(KEYS[ME], cc.parse(out[0])[3]))
                    if self.how == "checksum":
                        p[9] ^= 1
                    elif self.how == "once same":   # new once high byte = old once high byte; checksum made right
                        p[9] = (p[9] + p[7] - (self.old_once >> 8)) & 0xFF
                        p[7] = self.old_once >> 8
                    else:
                        i = {"id": 1, "vendo once": 3, "amount": 6}[self.how]
                        p[i] ^= 1
                        p[9] = (p[9] - sum(p)) & 0xFF
                    out = [cc.build(1, cc.T_CONFIRM, ME, cc.encrypt(KEYS[ME], bytes(p)))]
                elif out and raw[7] == cc.T_DUMP_REQ:
                    self.old_once = self.real.once
                return out
        for how in ("checksum", "id", "vendo once", "amount", "once same"):
            rig = Rig(self, Liar(how))
            rig.goto(S_DEBIT)
            rig.red()
            self.assertEqual(rig.rows(), ("DEBIT bad confrm", "%-16s" % how))
            self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ, cc.T_SPEND])

    def test_confirm_with_an_unchanged_once_is_rejected_as_the_reference_does(self):
        """cyphercon53.Vendo.buy ('once unchanged') and hw/badgectl.py reject a confirm that repeats a once byte."""
        class SameOnce:
            def __init__(self):
                self.real = cc.Badge(ME, KEYS[ME])
                for i in range(100):                                      # enough credits for item 42
                    self.real.on_frame(cc.build(1, cc.T_PING, i))

            def on_frame(self, raw):
                out = self.real.on_frame(raw)
                if out and raw[7] == cc.T_DUMP_REQ:
                    self.old_once = self.real.once
                elif out and raw[7] == cc.T_SPEND:
                    p = bytearray(cc.decrypt(KEYS[ME], cc.parse(out[0])[3]))
                    p[9] = (p[9] + p[8] - (self.old_once & 0xFF)) & 0xFF
                    p[8] = self.old_once & 0xFF                           # low byte this time
                    out = [cc.build(1, cc.T_CONFIRM, ME, cc.encrypt(KEYS[ME], bytes(p)))]
                return out
        rig = Rig(self, SameOnce())
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(rig.rows(), ("DEBIT bad confrm", "once same       "))
        # the reference, given the same peer
        peer = SameOnce()

        class Wire:
            q = b""

            def write(self, data):
                for r in peer.on_frame(data):
                    self.q += r

            def read(self, timeout_ms):
                q, self.q = self.q, b""
                return q
        v = cc.Vendo(Wire(), KEYS, timeout_ms=50)
        v.scan(1)
        r = v.buy("42")
        self.assertEqual((r["result"], r.get("why")), ("bad_confirm", "once unchanged"))

    def test_no_key_file(self):
        rig = Rig(self, model(100), keys=False)
        rig.goto(S_DEBIT)
        self.assertEqual(rig.rows()[1], "no keys.bin!    ")
        rig.red()
        self.assertEqual(rig.hw.uart.tx_count, 0)


# ====================================================================================== VENDO
class Vendo(Base):
    def _sell(self, **hw_args):
        m = model(100)
        rig = Rig(self, m, **hw_args)
        rig.goto(S_VENDO)
        self.assertEqual(rig.rows(), ("SCAN      RED=tx", "#03 42        25"))
        rig.red()
        self.assertEqual(rig.rows(), ("SELL 01B5    101", "#03 42        25"))
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ])
        rig.red()
        self.assertEqual(m.spent, 25)
        self.assertEqual(rig.app.dispensed, [(0, 0)])
        self.assertEqual(rig.rows(), ("VENDED #03 r0 c0", "cost   25     76"))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ, cc.T_SPEND, cc.T_DUMP_REQ])
        self.assertEqual(rig.hw.vib_ms, 80)
        self.assertEqual(rig.app.vendo.sales, [(ME, 3, 25)])
        self.check_quiet_link(rig)
        return rig, m

    def test_scan_and_sell(self):
        rig, m = self._sell()
        rig.tap(B_S2U, 8)                           # item 11: code 8675309, 50 credits, row 3 column 0
        self.assertEqual(rig.rows(), ("SELL 01B5     76", "#11 867530    50"))
        rig.red()
        self.assertEqual(m.spent, 75)
        self.assertEqual(rig.app.dispensed, [(0, 0), (3, 0)])
        self.assertEqual(rig.rows(), ("VENDED #11 r3 c0", "cost   50     26"))
        rig.tap(B_S2U, 22)                          # item 33: the Red Badge, 65536
        self.assertEqual(rig.rows()[1], "#33 1337   65536")
        rig.red()
        self.assertEqual(rig.rows(), ("NO SALE #33     ", "insufficient    "))
        self.assertEqual(m.spent, 75)
        self.assertEqual(rig.app.vendo.log, [])     # the frame log is emptied after every action
        self.check_no_destructive(rig)

    def test_scan_and_sell_without_echo(self):
        self._sell(echo=False)

    def test_scan_with_nothing_in_view(self):
        rig = Rig(self)
        rig.goto(S_VENDO)
        rig.red()
        self.assertEqual(rig.rows()[0], "SCAN  no badge  ")
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ, DUMP_REQ])
        rig.tap(B_S2U)                              # action: sell, with no badge scanned
        rig.red()
        self.assertEqual(rig.rows()[0], "SELL  no badge  ")
        self.assertEqual(rig.hw.uart.tx_count, 2)

    def test_badge_gone_before_the_sale(self):
        m = model(100)
        rig = Rig(self, m)
        rig.goto(S_VENDO)
        rig.red()
        rig.hw.uart.peers.remove(rig.peer)
        rig.red()
        self.assertEqual(rig.rows(), ("NO SALE #03     ", "no_reply        "))
        self.assertEqual(m.spent, 0)


# ====================================================================================== DANGER
class Danger(Base):
    def test_reset_needs_the_three_second_hold(self):
        m = model(100)
        m.spent = 7
        rig = Rig(self, m)
        rig.goto(S_DANGER)
        self.assertEqual(rig.rows(), ("DANGER wipe ALL ", "RED = next step "))
        rig.red()                                   # opens the confirmation screen, sends nothing
        self.assertEqual(rig.rows(), ("WIPE ALL BADGES?", "HOLD RED 3 s=yes"))
        rig.drv.run(2000)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.drv.hold(B_RED, 2500)                   # held, but let go too early
        self.assertEqual(rig.rows(), ("cancelled       ", "nothing sent    "))
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.red()
        rig.tap(B_S2P)                              # any other button backs out
        self.assertEqual(rig.rows()[0], "cancelled       ")
        rig.red()
        rig.drv.run(16000)                          # nobody confirms
        self.assertEqual(rig.rows()[0], "timed out       ")
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual((m.spent, len(m.seen)), (7, 100))
        self.assertFalse(rig.app.gate.open)
        # the deliberate way
        rig.red()
        rig.hw.down |= 1 << B_RED
        rig.drv.run(1500)
        self.assertEqual(rig.rows()[0], "WIPE ALL BADGES?")
        self.assertEqual(rig.rows()[1][:11], "sending in ")
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.drv.run(2000)
        rig.hw.down = 0
        rig.drv.run(100)
        self.assertEqual(rig.hw.uart.tx_log, [cc.reset_frame()])
        self.assertEqual((m.flags, m.spent, len(m.seen)), (0, 0, 0))
        self.assertEqual(rig.rows(), ("RESET SENT      ", "all badges wiped"))
        self.check_quiet_link(rig)

    def test_holding_red_from_the_menu_never_confirms(self):
        m = model(100)
        rig = Rig(self, m)
        rig.goto(S_DANGER)
        rig.drv.hold(B_RED, 12000)                  # one long press: it opened the screen, it cannot also confirm
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(rig.rows()[0], "WIPE ALL BADGES?")
        rig.drv.run(16000)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(len(m.seen), 100)

    def test_uber_once_and_never_twice(self):
        m = model(100)
        rig = Rig(self, m)
        rig.goto(S_DANGER)
        rig.tap(B_S2U)
        self.assertEqual(rig.rows()[0], "DANGER uber 1x  ")
        rig.red()
        self.assertEqual(rig.rows(), ("UBER badge ONCE?", "HOLD RED 3 s=yes"))
        rig.drv.hold(B_RED, 1000)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.red()
        rig.drv.hold(B_RED, 3300)
        uber = cc.build(0, cc.T_UBER, cc.VENDO_ID, b"\x01\xb5")
        self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ, uber])            # it reads the badge first
        self.assertTrue(m.flags & FLAG_UBER)
        self.assertEqual(rig.rows(), ("UBER SENT 01B5  ", "never send again"))
        for _ in range(2):                          # a second frame would lock the badge up: refused
            rig.red()
            rig.drv.hold(B_RED, 3300)
            self.assertEqual(rig.rows(), ("UBER REFUSED    ", "already uber!   "))
        self.assertEqual(rig.hw.uart.tx_log.count(uber), 1)
        self.assertFalse(m.hung)
        self.assertFalse(rig.peer.hung)
        self.check_quiet_link(rig)

    def test_uber_is_refused_when_the_badge_cannot_be_read(self):
        rig = Rig(self)
        rig.goto(S_DANGER)
        rig.tap(B_S2U)
        rig.red()
        rig.drv.hold(B_RED, 3300)
        rig.drv.run(4000)
        self.assertEqual(rig.rows(), ("UBER REFUSED    ", "no read: unsent "))
        self.assertEqual(set(rig.sent_types()), {cc.T_DUMP_REQ})

    def test_uber_is_refused_for_a_badge_that_already_is(self):
        m = model(100)
        m.flags |= FLAG_UBER
        rig = Rig(self, m)
        rig.goto(S_DANGER)
        rig.tap(B_S2U)
        rig.red()
        rig.drv.hold(B_RED, 3300)
        self.assertEqual(rig.rows()[0], "UBER REFUSED    ")
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ])
        self.assertFalse(m.hung)

    def test_the_gate_itself(self):
        rig = Rig(self, model())
        g = rig.app.gate
        ping = cc.build(1, cc.T_PING, 5)
        uber = cc.build(0, cc.T_UBER, cc.VENDO_ID, b"\x01\xb5")
        with self.assertRaises(fl_base.TxBlocked):
            g.write(ping)                           # shut: no red-button action is running
        g.open = True
        g.write(ping)
        for raw in (cc.reset_frame(), uber, ping + ping, ping[:-1], b"hello"):
            with self.assertRaises(fl_base.TxBlocked):
                g.write(raw)
        g.danger = 1
        g.write(uber)
        with self.assertRaises(fl_base.TxBlocked):
            g.write(cc.reset_frame())               # the permit was for one frame
        self.assertEqual(rig.hw.uart.tx_log, [ping, uber])


# ====================================================================================== BADGE
class AppSocket:
    """Transport for a cc.Vendo that has the fake badge in its socket: its bytes arrive at the badge's IR
    receiver over the simulated air, the driver runs the app, and what the badge transmits comes back."""

    def __init__(self, rig):
        self.rig = rig
        self.n = len(rig.hw.uart.tx_log)

    def write(self, data):
        self.rig.hw.uart.inject(data)

    def read(self, timeout_ms):
        self.rig.drv.run(max(20, timeout_ms))
        log = self.rig.hw.uart.tx_log
        out = b"".join(log[self.n:])
        self.n = len(log)
        return out


class BadgeBase(Base):
    def start(self, rig, plan, seen_hundreds=0):
        rig.goto(S_BADGE)
        rig.tap(B_S2U, 1)
        rig.tap(B_S2P)
        rig.tap(B_S2U, 0xB)
        rig.tap(B_S2P)
        rig.tap(B_S2U, 5)
        rig.tap(B_S2P)
        rig.tap(B_S2U, plan)
        if seen_hundreds:
            rig.tap(B_S2P)
            rig.tap(B_S2U, seen_hundreds)
        self.assertEqual(rig.rows()[0], "BADGE 01B5 %-5s" % fl_base.PLANS[plan])
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.red()
        self.assertEqual(rig.app.busy, fl_base.BUSY_SERVE)
        self.assertEqual(rig.rows()[0], "RUN 01B5 S1=stop")
        self.assertEqual(rig.hw.uart.tx_count, 0)                         # it only ever answers



class BadgeMode(BadgeBase):
    def _honest(self, **hw_args):
        rig = Rig(self, **hw_args)
        self.start(rig, 0)
        v = cc.Vendo(AppSocket(rig), KEYS, timeout_ms=1500)
        d = v.scan(tries=2)
        self.assertEqual((d["id"], d["credits"]), (ME, 101))              # 100 "seen", and the machine itself
        self.assertEqual(v.buy("42")["result"], "vended")
        self.assertEqual(rig.app._dev.dev.spent, 25)
        self.assertEqual(v.buy("1337")["result"], "insufficient")
        self.assertEqual(rig.rows(), ("RUN 01B5 S1=stop", "d 2 s 1 sp   25 "))
        self.assertEqual(rig.sent_types(), [cc.T_DUMP, cc.T_CONFIRM, cc.T_DUMP])
        self.assertEqual(rig.hw.uart.overruns, 0)
        return rig, v

    def test_honest_badge_and_stop(self):
        rig, v = self._honest()
        self.assertEqual(rig.hw.ir.echo_ok, 3)
        rig.drv.hold(B_S1P, 200)                    # stop
        self.assertIsNone(rig.app.busy)
        self.assertEqual(rig.rows()[0], "BADGE stopped   ")
        self.assertIsNone(v.scan(tries=1))          # nobody home any more
        self.assertEqual(len(rig.hw.uart.tx_log), 3)
        self.check_quiet_link(rig)

    def test_honest_badge_without_echo(self):
        rig, v = self._honest(echo=False)
        self.assertEqual(rig.hw.ir.echo_ok, 0)

    def test_silent_until_started(self):
        rig = Rig(self)
        rig.goto(S_BADGE)
        v = cc.Vendo(AppSocket(rig), KEYS, timeout_ms=800)
        self.assertIsNone(v.scan(tries=2))
        self.assertEqual(rig.hw.uart.tx_count, 0)

    def test_seen_count_is_editable(self):
        rig = Rig(self)
        self.start(rig, 0, seen_hundreds=4)
        v = cc.Vendo(AppSocket(rig), KEYS, timeout_ms=1500)
        self.assertEqual(v.scan(tries=2)["credits"], 501)

    def test_evil_plans(self):
        for plan, opts, code, shown in ((1, {}, "8675309", 768), (2, {"gate": False}, "1337", 768),
                                        (3, {"credits_bits": 16}, "1337", 65535)):
            rig = Rig(self)
            self.start(rig, plan)
            sold = []
            v = cc.Vendo(AppSocket(rig), KEYS, timeout_ms=1500, on_dispense=lambda r, c: sold.append((r, c)), **opts)
            d = v.scan(tries=2)
            self.assertEqual((d["id"], d["credits"]), (ME, shown), plan)
            if plan == 3:
                v.items[33] = ("1337", 4096, 1, 1)
            r = v.buy(code)
            self.assertEqual(r["result"], "vended", (plan, r))
            self.assertEqual(len(sold), 1)
            self.check_no_destructive(rig)

    def test_no_key_file(self):
        rig = Rig(self, keys=False)
        rig.goto(S_BADGE)
        self.assertEqual(rig.rows(), ("BADGE 0000 honst", "no keys.bin!    "))
        rig.red()
        self.assertEqual(rig.rows()[0], "BADGE no key    ")
        self.assertIsNone(rig.app.busy)
        self.assertFalse(rig.app.gate.open)

    def test_id_without_a_key_cannot_be_emulated(self):
        missing = [i for i in range(0x300) if i not in KEYS][0]
        rig = Rig(self)
        rig.goto(S_BADGE)
        rig.app.badge_id = missing
        rig.red()
        self.assertEqual(rig.rows(), ("BADGE no key    ", "for id %04X     " % missing))
        self.assertIsNone(rig.app.busy)


class PerlSocket:
    """What harness/sim.py puts in the vending machine's socket: on_ir(frame) -> reply frames.

    Each frame from the server's controller board goes over the simulated air into the fake badge's receiver;
    the app runs (in the harness's thread) until it has answered or 0.7 virtual seconds have passed.
    """

    def __init__(self, rig):
        self.rig = rig
        self.frames_in = []

    def on_ir(self, raw):
        hw = self.rig.hw
        self.frames_in.append(bytes(raw))
        n = len(hw.uart.tx_log)
        hw.uart.inject(raw)
        self.rig.drv.until(lambda: len(hw.uart.tx_log) > n, 700)
        self.rig.drv.run(60)
        return list(hw.uart.tx_log[n:])


class BadgeModeInSocketOfRealServer(BadgeBase):
    """The app's BADGE screen in the socket of the unmodified 2022 Vendo_server.pl."""

    def test_honest_badge_gets_an_item_dispensed(self):
        rig = Rig(self)
        self.start(rig, 0)
        sock = PerlSocket(rig)
        with Sim() as s:
            self.assertTrue(s.insert_and_wait(sock))
            r = s.buy("42")
            self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (0, 0)))
            self.assertEqual(s.spending_rows()[-1][2], 25)
            self.assertEqual(s.buy("1337")["outcome"], "insufficient")
            s.remove()
        self.assertEqual(rig.app._dev.dev.spent, 25)
        self.assertEqual(rig.rows()[0], "RUN 01B5 S1=stop")
        self.assertEqual(rig.rows()[1][-8:], "sp   25 ")
        types = rig.sent_types()
        self.assertEqual(types.count(cc.T_CONFIRM), 1)
        self.assertEqual(set(types), {cc.T_DUMP, cc.T_CONFIRM})
        self.assertEqual(len(types), sum(1 for raw in sock.frames_in if raw[7] in (cc.T_DUMP_REQ, cc.T_SPEND)))
        self.assertEqual(rig.hw.uart.overruns, 0)

    def test_evil_plain_plan_gets_an_item_dispensed(self):
        rig = Rig(self)
        self.start(rig, 1)
        with Sim() as s:
            self.assertTrue(s.insert_and_wait(PerlSocket(rig)))
            r = s.buy("8675309")
            self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (3, 0)))
            s.remove()
        self.assertEqual(rig.app._dev.dev.requests, [50])
        self.assertEqual(rig.rows()[1], "d 2 s 1 rq   50 ")


# ====================================================================================== drivers and files
class Drivers(unittest.TestCase):
    def test_buttons_debounce_repeat_long(self):
        clock = c9fake.Clock()
        raw = [0]
        b = c9drv.Buttons(lambda: raw[0], clock.ticks_ms, clock.ticks_diff)
        ev = []

        def run(ms):
            for _ in range(ms):
                clock.sleep_ms(1)
                ev.extend(b.poll())
        raw[0] = 1 << B_RED                         # contact bounce: 10 ms of chatter
        for _ in range(5):
            raw[0] ^= 1 << B_RED
            run(2)
        self.assertEqual(ev, [])
        raw[0] = 1 << B_RED
        run(24)
        self.assertEqual(ev, [])
        run(2)
        self.assertEqual(ev, [B_RED | c9drv.E_PRESS])
        run(100)
        self.assertEqual(ev, [B_RED | c9drv.E_PRESS])
        self.assertIn(b.held_ms(B_RED), (99, 100, 101))
        run(1000)                                   # held 1.1 s: one LONG at 1.0 s, repeats from 0.5 s every 0.12 s
        self.assertEqual(ev.count(B_RED | c9drv.E_LONG), 1)
        self.assertEqual(ev.count(B_RED | c9drv.E_REPEAT), 6)
        self.assertEqual(ev.count(B_RED | c9drv.E_PRESS), 1)
        raw[0] = 0
        run(30)
        self.assertEqual(ev[-1], B_RED | c9drv.E_RELEASE)
        self.assertEqual(b.held_ms(B_RED), 0)
        del ev[:]
        raw[0] = (1 << B_S1U) | (1 << B_S2P)        # two at once
        run(40)
        self.assertEqual(sorted(ev), [B_S1U | c9drv.E_PRESS, B_S2P | c9drv.E_PRESS])

    def link(self, **kw):
        clock = c9fake.Clock()
        uart = c9fake.FakeUart(clock, **kw)
        return clock, uart, c9drv.IRLink(uart, clock.ticks_ms, clock.ticks_diff, clock.sleep_ms)

    @staticmethod
    def read_all(ir, ms):
        out = b""
        for _ in range(ms // 10):
            out += ir.read(10)
        return out

    def test_echo_is_removed_and_foreign_bytes_are_kept(self):
        ping = cc.build(1, cc.T_PING, 7)
        other = cc.build(1, cc.T_PING, 9)
        clock, uart, ir = self.link()
        uart.inject(other)                          # arrives before we transmit: not echo
        clock.sleep_ms(60)
        ir.write(ping)
        self.assertEqual(ir.read(0), other)
        self.assertEqual((ir.echo_ok, ir.echo_miss), (1, 0))
        ir.write(ping)
        uart.inject(ping)                           # the same bytes from somebody else, after ours: kept
        self.assertEqual(self.read_all(ir, 100), ping)
        self.assertEqual(ir.echo_ok, 2)

    def test_no_echo_then_a_reply_that_starts_like_our_frame(self):
        req = DUMP_REQ
        clock, uart, ir = self.link(echo=False)
        t0 = clock.us
        ir.write(req)
        self.assertEqual(ir.echo_miss, 1)
        self.assertLess((clock.us - t0) / 1000, 11 * 10 / 3.0 + c9drv.IRLink.ECHO_WAIT_MS + 2)
        reply = cc.build(1, cc.T_PING, 0x02FF)      # same header, same id bytes as the request
        uart.inject(reply)
        self.assertEqual(self.read_all(ir, 200), reply)

    def test_no_echo_and_a_frame_arriving_in_the_echo_window(self):
        clock, uart, ir = self.link(echo=False, fifo_lag=False)
        reply = cc.build(1, cc.T_PING, 0x02FF)
        uart.busy_until = clock.us
        uart.arrive(reply, clock.us + 2000)         # overlaps our own transmission: matches "Smash?" then differs
        ir.write(DUMP_REQ)
        self.assertEqual(self.read_all(ir, 100), reply)

    def test_damaged_echo_is_passed_on_not_swallowed(self):
        clock, uart, ir = self.link(echo=False)
        ping = cc.build(1, cc.T_PING, 7)
        uart.arrive(ping[:5] + b"\xff" + ping[6:], clock.us)
        ir.write(ping)
        got = self.read_all(ir, 100)
        self.assertEqual(got, ping[:5] + b"\xff" + ping[6:])
        self.assertEqual(cc.Parser().feed(got), [])
        self.assertEqual(ir.echo_miss, 1)

    def test_noise_before_the_echo_does_not_let_the_echo_through(self):
        clock, uart, ir = self.link(fifo_lag=False)
        ping = cc.build(1, cc.T_PING, 7)
        uart.busy_until = clock.us
        uart.arrive(b"\x00", clock.us - 3000)       # a stray byte that completes just after we start sending
        ir.write(ping)
        self.assertEqual(self.read_all(ir, 50), b"\x00")
        self.assertEqual((ir.echo_ok, ir.echo_miss), (1, 0))

    def test_echo_that_stops_half_way_is_handed_on(self):
        clock, uart, ir = self.link(echo=False, fifo_lag=False)
        ping = cc.build(1, cc.T_PING, 7)
        uart.busy_until = clock.us
        uart.arrive(ping[:6], clock.us)             # six bytes of "echo", then silence
        ir.write(ping)
        self.assertEqual(ir.read(0), ping[:6])
        self.assertEqual((ir.echo_ok, ir.echo_miss), (0, 1))

    def test_echo_after_a_false_start(self):
        clock, uart, ir = self.link(echo=False, fifo_lag=False)
        ping = cc.build(1, cc.T_PING, 7)
        uart.busy_until = clock.us
        uart.arrive(b"S" + ping, clock.us)          # a stray "S", then the real echo
        ir.write(ping)
        self.assertEqual(self.read_all(ir, 50), b"S")
        self.assertEqual((ir.echo_ok, ir.echo_miss), (1, 0))

    def test_input_buffer_is_bounded(self):
        clock, uart, ir = self.link(rxbuf=100000, fifo_lag=False)
        data = bytes(range(256)) * 12
        uart.arrive(data, clock.us)
        clock.sleep_ms(len(data) * 4)
        ir.write(cc.build(1, cc.T_PING, 7))         # pumps without reading
        self.assertEqual(ir.read(0), data[-c9drv.IRLink.MAX_IN:])

    def test_characters_outside_the_font_become_question_marks(self):
        font = slurp(FONT, "rb")
        a = c9drv.TextLCD(font, lambda *x: None)
        b = c9drv.TextLCD(font, lambda *x: None)
        a.show("caf\xe9 \x07", "\u20ac")
        b.show("caf? ?", "?")
        self.assertEqual(a.fb, b.fb)

    def test_text_is_drawn_where_the_stock_firmware_draws_it(self):
        font = slurp(FONT, "rb")
        self.assertEqual(len(font), 96 * 16)
        fb = bytearray(528)

        def pset(x, y, v):                          # the stock firmware's pixel layout: 4 pages of 132 columns
            i = (y >> 3) * 132 + x
            fb[i] = (fb[i] & ~(1 << (y & 7)) & 0xFF) | ((1 if v else 0) << (y & 7))

        def blit(ch, tile, y0, high_rows):          # the stock top_blit / bottom_blit, for our 96 glyphs
            o = (ch - 32) * 16
            for col in range(8):
                lo, hi = font[o + col * 2], font[o + col * 2 + 1]
                for y in range(8):
                    pset(col + tile * 8, y + y0, (lo >> y) & 1)
                for y in range(high_rows):
                    pset(col + tile * 8, y + y0 + 8, (hi >> y) & 1)
        top, bottom = "RD 01B5 cr  -259", "gjpqy_|{}~@#$%^&"
        for i in range(16):
            blit(ord(top[i]), i, 7, 5)
            blit(ord(bottom[i]), i, 20, 4)
        sent = bytearray(528)

        def flush(buf, page, x0, x1):
            sent[page * 132 + x0:page * 132 + x1 + 1] = buf[page * 132 + x0:page * 132 + x1 + 1]
        lcd = c9drv.TextLCD(font, flush)
        lcd.show(top, bottom)
        lcd.flush()
        self.assertEqual(lcd.fb, fb)
        self.assertEqual(sent, fb)
        lcd.show("x", "")                           # shorter text: the rest is blanked
        lcd.strip(3, 9, True)
        lcd.flush()
        self.assertEqual(sent, lcd.fb)
        self.assertEqual(lcd.rows(), ("x" + " " * 15, " " * 16))
        self.assertEqual(sum(1 for i in range(132, 528) if sent[i]), sum(1 for i in range(132, 140) if sent[i]))
        self.assertTrue(all(sent[i] & 0x40 == 0 for i in range(132)))     # pixel row 6 stays clear

    def test_key_store_matches_the_key_file_for_every_id(self):
        store = fl_base.KeyStore(open, KEYS_BIN)
        self.assertTrue(store.ok)
        self.assertEqual(os.path.getsize(KEYS_BIN), 8 + 11 * 768)
        n = 0
        for i in range(0x300):
            self.assertEqual(store.get(i), KEYS.get(i), i)
            n += KEYS.get(i) is not None
        self.assertEqual(n, len(KEYS))
        self.assertIsNone(store.get(0x300))
        self.assertIsNone(store.get(-1))
        self.assertFalse(fl_base.KeyStore(open, os.path.join(_tmp, "absent.bin")).ok)

    def test_key_packer_last_entry_wins_and_add(self):
        keys = pack_keys.parse("5,00000000000000000001\n# c\n5, 00 00 00 00 00 00 00 00 00 02\n0x10,0000000000000000000a\n")
        self.assertEqual(keys, {5: bytes(9) + b"\x02", 16: bytes(9) + b"\x0a"})
        blob, skipped = pack_keys.pack({5: keys[5], 16: keys[16], 0x300: bytes(10)})
        self.assertEqual(skipped, [0x300])
        self.assertEqual(blob[8 + 55:8 + 66], b"\x01" + bytes(9) + b"\x02")
        self.assertEqual(blob[8:19], bytes(11))


# ====================================================================================== the real-hardware file, on stubs
class _Stubs:
    """Just enough machine / rp2 / time for c9hw.py and main.py to run on CPython, recording what they do."""

    def __init__(self):
        st = self
        self.log = []               # ("spi", dc, cs, bytes) | ("uart", bytes) | ("sm", id, kwargs) | ("active", v)
        self.pins = {}
        self.levels = {}            # input levels by pin number (default 1: pulled up)
        self.ms = 0
        self.program = []
        self.uart_args = None
        self.rx = bytearray()       # bytes waiting in the stub UART's receive buffer
        self.reads = []             # (n asked for, bytes waiting at that moment) for every UART.read

        class Pin:
            IN, OUT, ALT, PULL_UP = 0, 1, 2, 1

            def __init__(self, n, mode=None, pull=None, value=None):
                self.n, self.mode, self.pull = n, mode, pull
                self.level = value
                st.pins[n] = self

            def value(self, v=None):
                if v is None:
                    return st.levels.get(self.n, 1) if self.mode == Pin.IN else self.level
                self.level = 1 if v else 0

            def on(self):
                self.level = 1

            def off(self):
                self.level = 0

        class SPI:
            MSB = 1

            def __init__(self, n, **kw):
                st.spi_args = (n, kw)

            def write(self, buf):
                st.log.append(("spi", st.pins[9].level, st.pins[7].level, bytes(buf)))

        class UART:
            def __init__(self, n, **kw):
                st.uart_args = (n, kw)

            def write(self, data):
                st.log.append(("uart", bytes(data)))

            def flush(self):
                pass

            def any(self):
                return len(st.rx)

            def read(self, n):
                st.reads.append((n, len(st.rx)))
                out = bytes(st.rx[:n])
                del st.rx[:n]
                return out or None

        class StateMachine:
            def __init__(self, n, prog, **kw):
                st.log.append(("sm", n, kw))

            def active(self, v):
                st.log.append(("active", v))

        class _Ins:
            def __init__(self, ins):
                self.ins = ins

            def __getitem__(self, delay):
                self.ins[-1] = delay

        def asm_pio(**kw):
            def deco(fn):
                def op(name):
                    def f(*a):
                        ins = [name] + list(a) + [0]
                        st.program.append(ins)
                        return _Ins(ins)
                    return f
                g = {"wrap_target": lambda: None, "wrap": lambda: None, "label": lambda s: None, "pins": "pins",
                     "pin": "pin", "set": op("set"), "jmp": op("jmp")}
                types.FunctionType(fn.__code__, g)()
                return "program"
            return deco

        self.machine = types.ModuleType("machine")
        self.machine.Pin, self.machine.SPI, self.machine.UART = Pin, SPI, UART
        self.rp2 = types.ModuleType("rp2")
        self.rp2.asm_pio, self.rp2.StateMachine = asm_pio, StateMachine
        self.rp2.PIO = types.SimpleNamespace(OUT_LOW=0)
        self.time = types.ModuleType("time")
        self.time.ticks_ms = lambda: st.ms
        self.time.ticks_diff = lambda a, b: a - b

        def sleep_ms(n):
            st.ms += n
        self.time.sleep_ms = sleep_ms

    def __enter__(self):
        self.saved = {k: sys.modules.get(k) for k in ("machine", "rp2", "time")}
        sys.modules.update(machine=self.machine, rp2=self.rp2, time=self.time)
        return self

    def __exit__(self, *a):
        for k, v in self.saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


class RealHardwareLayerOnStubs(unittest.TestCase):
    """c9hw.py cannot be run here. This checks what it would ask of machine and rp2, against the stock firmware."""

    def make(self):
        st = _Stubs()
        with st:
            sys.modules.pop("c9hw", None)
            c9hw = importlib.import_module("c9hw")
            hw = c9hw.HW(font_name=FONT)
        self.addCleanup(sys.modules.pop, "c9hw", None)
        return st, hw

    def test_nothing_is_transmitted_by_start_up_and_the_carrier_starts_with_the_first_write(self):
        st, hw = self.make()
        self.assertFalse([e for e in st.log if e[0] in ("uart", "sm", "active")])
        self.assertEqual(st.pins[18].level, 0)                            # IR LED drive low
        self.assertEqual(st.pins[28].level, 1)                            # radio chip select held high
        n, kw = st.uart_args
        self.assertEqual((n, kw["baudrate"], kw["bits"], kw["parity"], kw["stop"]), (0, 3000, 8, None, 1))
        self.assertEqual((kw["tx"].n, kw["rx"].n), (16, 17))
        self.assertGreaterEqual(kw["rxbuf"], 4 * 145)
        # the stock firmware's three-instruction carrier program: 4 clocks per cycle with the jump pin low
        self.assertEqual(st.program, [["set", "pins", 0, 0], ["jmp", "pin", "loop_start", 0], ["set", "pins", 1, 1]])
        frame_ = cc.build(1, cc.T_PING, 5)
        hw.ir.write(frame_)
        tx = [e for e in st.log if e[0] in ("uart", "sm", "active")]
        self.assertEqual([e[0] for e in tx], ["sm", "active", "uart"])
        self.assertEqual(tx[0][1], 0)
        self.assertEqual((tx[0][2]["freq"], tx[0][2]["set_base"].n, tx[0][2]["jmp_pin"].n), (152000, 18, 16))
        self.assertEqual(tx[2][1], frame_)
        hw.ir.write(frame_)
        self.assertEqual([e[0] for e in st.log if e[0] in ("sm", "active")], ["sm", "active"])    # started once

    def test_uart_is_never_asked_for_more_than_is_waiting(self):
        """Finding C9-2 on the real hardware layer: machine.UART.read is believed to wait for bytes it does
        not have, so c9hw + IRLink ask any() first (as the stock firmware does) and read only that much."""
        st, hw = self.make()
        self.assertEqual(hw.ir.read(0), b"")
        self.assertEqual(st.reads, [])                                    # nothing waiting: no read at all
        ping = cc.build(1, cc.T_PING, 0x42)
        st.rx += ping
        self.assertEqual(hw.ir.read(0), ping)
        st.rx += bytes(range(256)) * 3
        got = b""
        while True:
            chunk = hw.ir.read(0)
            if not chunk:
                break
            got += chunk
        self.assertEqual(got, bytes(range(256)) * 3)
        self.assertGreater(len(st.reads), 3)
        for n, waiting in st.reads:
            self.assertTrue(0 < n <= waiting, (n, waiting))
        del st.reads[:]
        hw.ir.write(ping)                                                 # no echo here: write() polls for 20 ms
        self.assertEqual(st.reads, [])

    def test_display_start_up_bytes_are_the_stock_firmware_s(self):
        st, hw = self.make()
        spi = [e for e in st.log if e[0] == "spi"]
        self.assertTrue(all(e[2] == 0 for e in spi))                      # chip select low during every write
        self.assertEqual(st.pins[7].level, 1)
        n, kw = st.spi_args
        self.assertEqual((n, kw["polarity"], kw["phase"], kw["sck"].n, kw["mosi"].n), (1, 1, 1, 10, 11))
        C, D = 0, 1
        stock = [(C, "e2"), (C, "f801"), (C, "23"), (C, "2c"), (C, "2e"), (C, "2f"), (C, "a2"), (C, "a1"),
                 (D, "c8"),                                               # sic: sent with D/C high by the stock code
                 (C, "8112"), (C, "40"), (C, "a6"), (C, "af"), (C, "00"), (C, "10"), (C, "b0"), (C, "af")]
        self.assertEqual([(e[1], e[3].hex()) for e in spi[:len(stock)]], stock)
        clear = spi[len(stock):]
        self.assertEqual([(e[1], e[3].hex()) for e in clear[0:3]], [(C, "1000"), (C, "b0"), (D, "00" * 132)])
        self.assertEqual([e[3].hex() for e in clear if e[1] == C and len(e[3]) == 1], ["b0", "b1", "b2", "b3"])
        self.assertGreaterEqual(st.ms, 400)                               # the reset and settle delays

    def test_text_reaches_the_panel(self):
        st, hw = self.make()
        del st.log[:]
        hw.lcd.show("READ  RED = read", "sends 1 dump req")
        hw.lcd.strip(1, 9, False)
        hw.lcd.flush()
        panel = bytearray(528)
        page = col = 0
        for kind, dc, cs, data in st.log:
            if dc == 0 and len(data) == 2:
                col = ((data[0] & 0x0F) << 4) | (data[1] & 0x0F)
                self.assertEqual(data[0] & 0xF0, 0x10)
            elif dc == 0:
                self.assertEqual(data[0] & 0xF0, 0xB0)
                page = data[0] & 0x0F
            else:
                panel[page * 132 + col:page * 132 + col + len(data)] = data
        self.assertEqual(panel, hw.lcd.fb)
        self.assertTrue(any(panel))

    def test_buttons_leds_vibrator(self):
        st, hw = self.make()
        self.assertEqual(hw._read_buttons(), 0)
        for pin, button in ((1, B_RED), (15, B_S1U), (3, B_S1D), (14, B_S1P), (26, B_S2U), (21, B_S2D), (22, B_S2P)):
            st.levels[pin] = 0                                            # active low
            self.assertEqual(hw._read_buttons(), 1 << button, pin)
            st.levels[pin] = 1
        for i, pin in enumerate((25, 0, 6, 27, 13, 20, 19)):
            self.assertEqual(st.pins[pin].level, 0 if i == 0 else 1)      # all off at start
            hw.led(i, 1)
            self.assertEqual(st.pins[pin].level, 1 if i == 0 else 0)
            hw.led(i, 0)
            self.assertEqual(st.pins[pin].level, 0 if i == 0 else 1)
        self.assertEqual(st.pins[2].level, 0)
        t = st.ms
        hw.vibrate(80)
        self.assertEqual((st.pins[2].level, st.ms - t), (0, 80))


    def test_the_whole_app_on_this_layer_listens_only_and_reports_a_crash_on_the_panel(self):
        st = _Stubs()
        cwd = os.getcwd()
        real_sleep = st.time.sleep_ms

        def sleep_ms(n):
            real_sleep(n)
            if st.ms > 4000:
                raise RuntimeError("pulled the plug")
        st.time.sleep_ms = sleep_ms
        os.chdir(C9)                                # where font_c9.bin is; there is no keys.bin here
        try:
            with st:
                sys.modules.pop("c9hw", None)
                with self.assertRaises(RuntimeError):
                    flamingo.main()                 # App(HW()).run(), as the launcher starts it
        finally:
            os.chdir(cwd)
            sys.modules.pop("c9hw", None)
        self.assertFalse([e for e in st.log if e[0] in ("uart", "sm", "active")])
        panel = bytearray(528)
        page = col = 0
        for kind, dc, cs, data in st.log:
            if dc == 0 and len(data) == 2:
                col = ((data[0] & 0x0F) << 4) | (data[1] & 0x0F)
            elif dc == 0 and data[0] & 0xF0 == 0xB0:
                page = data[0] & 0x0F
            elif dc == 1 and len(data) > 1 or (dc == 1 and data != b"\xc8"):
                panel[page * 132 + col:page * 132 + col + len(data)] = data
        fake = c9fake.FakeHW(_tmp, FONT)
        fake.panel[:] = panel
        self.assertTrue(fake.panel_shows("flamingo stopped", "RuntimeError('pu"))


class Launcher(unittest.TestCase):
    def boot(self, pushed, stock_present):
        st = _Stubs()
        st.levels[14] = 0 if pushed else 1
        d = tempfile.mkdtemp(prefix="c9boot_")
        self.addCleanup(shutil.rmtree, d, True)
        if stock_present:
            with open(os.path.join(d, "stock_main.py"), "w") as fh:
                fh.write("RAN = True\n")
        started = []
        fake_app = types.ModuleType("flamingo")
        fake_app.main = lambda: started.append("flamingo")
        real, cwd = sys.modules.get("flamingo"), os.getcwd()
        self.assertIn("cyphercon53", sys.modules)                         # the launcher imports it by name too
        sys.modules.pop("stock_main", None)
        sys.path.insert(0, d)
        os.chdir(d)
        try:
            with st:
                sys.modules["flamingo"] = fake_app
                runpy.run_path(os.path.join(C9, "main.py"))
            if "stock_main" in sys.modules:
                started.append("stock")
        finally:
            os.chdir(cwd)
            sys.path.remove(d)
            sys.modules["flamingo"] = real
            sys.modules.pop("stock_main", None)
        self.assertFalse([e for e in st.log if e[0] in ("uart", "sm")])
        self.assertEqual(sorted(st.pins), [14])                           # it touches switch 1 push and nothing else
        return started

    def test_stock_firmware_unless_switch_1_is_held(self):
        self.assertEqual(self.boot(pushed=False, stock_present=True), ["stock"])
        self.assertEqual(self.boot(pushed=True, stock_present=True), ["flamingo"])
        self.assertEqual(self.boot(pushed=False, stock_present=False), ["flamingo"])


# ====================================================================================== MicroPython
@unittest.skipUnless(os.access(MICROPYTHON, os.X_OK), "no unix micropython at " + MICROPYTHON)
class UnderMicroPython(unittest.TestCase):
    def test_same_app_runs_in_a_160k_heap(self):
        d = tempfile.mkdtemp(prefix="c9mp_")
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(KEYS_BIN, os.path.join(d, "keys.bin"))
        p = subprocess.run([MICROPYTHON, "-X", "heapsize=160k", os.path.join(C9, "mp_heap_run.py"), d],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        lines = p.stdout.splitlines()
        self.assertEqual(lines[-1], "all ok", p.stdout)
        done = [ln.split()[0] for ln in lines if " ok " in ln and "raw" in ln]
        self.assertEqual(done, ["SNIFF", "READ", "FARM", "PING", "FLAGS", "DEBIT", "VENDO", "BADGE", "DANGER"])
        for ln in lines:
            if "raw" in ln and "live" in ln:
                self.assertLess(int(ln.split("live")[1].split()[0]), 160 * 1024)

    def test_every_badge_file_compiles_for_the_rp2040(self):
        mpy_cross = os.path.join(os.path.dirname(MICROPYTHON), "mpy-cross")
        if not os.access(mpy_cross, os.X_OK):
            self.skipTest("no mpy-cross next to micropython")
        d = tempfile.mkdtemp(prefix="c9mpy_")
        self.addCleanup(shutil.rmtree, d, True)
        for src in ("main.py", "c9hw.py", "c9drv.py", "fl_base.py", "fl_act.py", "fl_view.py", "flamingo.py",
                    "../cyphercon53.py"):
            out = os.path.join(d, os.path.basename(src)[:-3] + ".mpy")
            p = subprocess.run([mpy_cross, "-march=armv6m", os.path.join(C9, src), "-o", out], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, src + ": " + p.stderr)
            self.assertGreater(os.path.getsize(out), 100)


# ====================================================================================== after the review
class Rp2Uart(c9fake.FakeUart):
    """c9fake.FakeUart with read() and any() the way MicroPython's rp2 machine.UART is believed to behave.

    From memory of ports/rp2/machine_uart.c; neither that source nor a badge was available to check it.
      * any() counts what the receive interrupt has moved into the driver's ring buffer: groups of four
        bytes, the last one to three of a burst 10.7 ms after the burst ended;
      * read(n) also takes bytes straight from the hardware FIFO, each as soon as it has been received.
        With timeout=0 it returns None when there is nothing, but once it has a first byte it waits up to
        timeout_char for every further byte until it has n, and timeout_char cannot be set below
        13000 // baudrate + 1 = 5 ms. A byte takes 3.33 ms at 3000 baud, so a read(256) that starts inside
        a frame returns only when the frame is over.
    The receive buffer has no size limit here (no overruns).
    """

    TIMEOUT_CHAR_US = 5000

    def __init__(self, clock, echo=True):
        c9fake.FakeUart.__init__(self, clock, echo)
        self._q = []                    # (time in the hardware FIFO, time in the ring buffer, byte), by FIFO time
        self.longest_read_us = 0
        self.asked_too_much = 0         # reads that asked for more than was in the ring buffer

    def arrive(self, data, t_start):
        data = bytes(data)
        n = len(data)
        end = t_start + n * c9fake.BYTE_US
        for i in range(n):
            j = (i // 4 + 1) * 4
            t_irq = t_start + j * c9fake.BYTE_US if j <= n else end + c9fake.FIFO_LAG_US
            self._q.append((t_start + (i + 1) * c9fake.BYTE_US, t_irq, data[i]))
        self._q.sort(key=lambda e: e[0])
        return end

    def _waiting(self):
        now = self.clock.us
        n = 0
        for e in self._q:
            if e[1] > now:
                break
            n += 1
        return n

    def any(self):
        return self._waiting()

    def read(self, n):
        c = self.clock
        t0 = c.us
        if n > self._waiting():
            self.asked_too_much += 1
        out = bytearray()
        q = self._q
        while len(out) < n:
            if q and q[0][0] <= c.us:
                out.append(q.pop(0)[2])
            elif not out:
                break                               # timeout=0 and nothing there
            elif q and q[0][0] - c.us <= self.TIMEOUT_CHAR_US:
                c.us = q[0][0]                      # waits for the next byte
            else:
                c.us += self.TIMEOUT_CHAR_US        # the inter-character timeout runs out
                break
        self.longest_read_us = max(self.longest_read_us, c.us - t0)
        return bytes(out) if out else None


class Rp2UartNoAny(Rp2Uart):
    """The same UART for a driver that cannot ask first: IRLink falls back to read(256), which waits."""
    any = None


class ReviewBase(Base):
    def rig(self, peer=None, **kw):
        rig = Rig(self, peer, **kw)
        rig.tx_at = []                              # virtual time (us) of every UART write
        real = rig.hw.uart.write

        def write(data):
            rig.tx_at.append(rig.hw.clock.us)
            real(data)
        rig.hw.uart.write = write
        return rig

    def confirm_screen(self, rig, uber=False):
        """DANGER, entry chosen, red tapped once: the confirmation screen is up and nothing has been sent."""
        rig.goto(S_DANGER)
        if uber:
            rig.tap(B_S2U)
        n = rig.hw.uart.tx_count
        rig.red()
        self.assertEqual(rig.rows(), ("UBER badge ONCE?" if uber else "WIPE ALL BADGES?", "HOLD RED 3 s=yes"))
        self.assertEqual(rig.hw.uart.tx_count, n)

    def stale_then_red(self, rig, raw, lead_ms, after_ms=4000):
        """raw's last byte reaches the receiver lead_ms before the red press is detected (30 ms after the
        finger goes down), then red is tapped. A negative lead: the frame is still arriving at that moment."""
        t_press = rig.hw.clock.us + 30000
        rig.hw.uart.arrive(raw, t_press - lead_ms * 1000 - len(raw) * c9fake.BYTE_US)
        rig.hw.down = 1 << B_RED
        rig.drv.run(100)
        rig.hw.down = 0
        rig.drv.run(after_ms)


class HoldIsWatched(ReviewBase):
    """Finding C9-1: the three-second hold is decided from what the loop saw, not from the time since the press."""

    def test_watched_ms_counts_only_what_poll_saw(self):
        t, raw = [1000], [0]
        b = c9drv.Buttons(lambda: raw[0], lambda: t[0], lambda x, y: x - y)
        ev = []

        def polls(ms, step=5):
            for _ in range(ms // step):
                t[0] += step
                ev.extend(b.poll())
        polls(50)
        raw[0] = 1 << B_RED
        self.assertEqual(b.watched_ms(B_RED), 0)
        self.assertTrue(b.down(B_RED))              # the raw level, before any poll has seen it
        polls(1000)
        self.assertEqual(b.watched_ms(B_RED), 995)  # from the first poll that saw it to the last
        t[0] += 400                                 # nobody polls
        self.assertEqual(b.watched_ms(B_RED), 995)  # ... and that time is not counted
        self.assertGreaterEqual(b.held_ms(B_RED), 1350)     # the time since the debounced press runs on
        polls(5)
        self.assertEqual(b.watched_ms(B_RED), 0)    # after a gap the count starts again
        polls(200)
        self.assertEqual(b.watched_ms(B_RED), 200)
        t[0] += c9drv.Buttons.WATCH_GAP_MS
        b.poll()
        self.assertEqual(b.watched_ms(B_RED), 200 + c9drv.Buttons.WATCH_GAP_MS)     # exactly the allowed gap
        t[0] += c9drv.Buttons.WATCH_GAP_MS + 1
        b.poll()
        self.assertEqual(b.watched_ms(B_RED), 0)    # one ms more
        polls(100)
        self.assertEqual(b.watched_ms(B_RED), 100)
        del ev[:]
        raw[0] = 0                                  # up at one single poll: shorter than the debounce
        polls(5)
        raw[0] = 1 << B_RED
        polls(5)
        self.assertEqual(ev, [])                    # no release event
        self.assertTrue(b.state & (1 << B_RED))
        self.assertEqual(b.watched_ms(B_RED), 0)    # but the watched hold starts again
        polls(30)
        self.assertEqual(b.watched_ms(B_RED), 30)
        raw[0] = 0
        polls(40)
        self.assertEqual(ev, [B_RED | c9drv.E_RELEASE])
        self.assertEqual(b.watched_ms(B_RED), 0)
        self.assertFalse(b.down(B_RED))
        held = c9drv.Buttons(lambda: 1 << B_RED, lambda: t[0], lambda x, y: x - y)  # down at power-up: muted
        for _ in range(100):
            t[0] += 5
            held.poll()
        self.assertEqual(held.watched_ms(B_RED), 0)

    def test_release_while_the_loop_is_held_up_sends_nothing(self):
        """The finger leaves while the main loop is not running (flash write, UART read, anything)."""
        for uber in (False, True):
            for seen_ms, stall_ms in ((2450, 600), (2900, 150), (2990, 60), (1000, 2500), (2995, 5000)):
                m = model(20)
                m.spent = 9
                rig = self.rig(m)
                self.confirm_screen(rig, uber)
                rig.hw.down = 1 << B_RED
                rig.drv.run(seen_ms)
                rig.hw.clock.sleep_ms(stall_ms)         # the loop does not run; the finger leaves meanwhile
                rig.hw.down = 0
                rig.drv.run(4000)
                what = (uber, seen_ms, stall_ms, rig.rows())
                self.assertEqual(rig.hw.uart.tx_count, 0, what)
                self.assertEqual(rig.rows(), ("cancelled       ", "nothing sent    "), what)
                self.assertEqual((m.spent, len(m.seen), m.flags & FLAG_UBER), (9, 20, 0), what)

    def test_a_held_up_loop_starts_the_count_again_even_if_red_stays_down(self):
        m = model(20)
        rig = self.rig(m)
        self.confirm_screen(rig)
        rig.hw.down = 1 << B_RED
        rig.drv.run(2450)
        self.assertEqual(rig.rows()[1], "sending in 0.5 s")
        rig.hw.clock.sleep_ms(600)                  # 3.05 s after the press, but nobody was looking
        t_back = rig.hw.clock.us
        rig.drv.run(100)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(rig.rows()[1], "sending in 2.9 s")    # the countdown shows the restart
        rig.drv.run(2800)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.drv.run(300)
        self.assertEqual(rig.hw.uart.tx_log, [cc.reset_frame()])
        self.assertGreaterEqual(rig.tx_at[0] - t_back, 3000000)
        self.assertLess(rig.tx_at[0] - t_back, 3020000)

    def _slow_flash(self, rig, ms, finger_off):
        real_open, clock = rig.hw.open, rig.hw.clock

        class SlowFile:
            def __init__(self, f):
                self.f = f

            def write(self, data):
                clock.sleep_ms(ms)                  # the flash append takes this long; nothing else runs
                if finger_off:
                    rig.hw.down = 0                 # ... and the finger has left by the time it is done
                return self.f.write(data)

            def close(self):
                self.f.close()
        rig.hw.open = lambda name, mode="r": SlowFile(real_open(name, mode)) if "a" in mode else real_open(name, mode)

    def _purchase_heard_at(self, rig, t_us):
        """A sale between a machine and a badge next to us whose confirm ends at t_us: the app stores the pair."""
        m = model(60)
        m.on_ir(DUMP_REQ)
        t3 = cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(KEYS[ME], cc.request_plain(ME, m.once, 1, b"\x01\x02\x03")))
        t4 = m.on_ir(t3)[0]
        rig.hw.uart.arrive(t3, t_us - 200000)
        rig.hw.uart.arrive(t4, t_us - len(t4) * c9fake.BYTE_US)

    def test_flash_write_during_the_hold_and_the_finger_leaves(self):
        """flamingo._store_pair appends to flash from the confirmation screen's own loop."""
        victim = model(20)
        rig = self.rig(victim)
        self._slow_flash(rig, 400, finger_off=True)
        self.confirm_screen(rig)
        rig.hw.down = 1 << B_RED
        t_down = rig.hw.clock.us
        self._purchase_heard_at(rig, t_down + 2700000)      # the write runs from about 2.71 s to 3.11 s
        rig.drv.run(6000)
        self.assertEqual(rig.app.n_pairs, 1)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        self.assertEqual(rig.rows(), ("cancelled       ", "nothing sent    "))
        self.assertEqual(len(victim.seen), 20)

    def test_flash_write_during_the_hold_and_the_finger_stays(self):
        rig = self.rig(model(20))
        self._slow_flash(rig, 400, finger_off=False)
        self.confirm_screen(rig)
        rig.hw.down = 1 << B_RED
        t_down = rig.hw.clock.us
        self._purchase_heard_at(rig, t_down + 2700000)
        rig.drv.run(3400)                           # 3.4 s after the press, 0.3 s after the write
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.drv.run(3000)
        self.assertEqual(rig.hw.uart.tx_log, [cc.reset_frame()])
        self.assertGreaterEqual(rig.tx_at[0] - t_down, 2700000 + 400000 + 3000000)

    def test_the_last_look_before_the_frame_goes_out(self):
        """The raw level is read once more between the poll that completed the hold and the write."""
        for uber in (False, True):
            m = model(20)
            rig = self.rig(m)
            self.confirm_screen(rig, uber)
            b = rig.hw.buttons
            real_read, real_poll = b._read, b.poll
            in_poll = [False]

            def read():
                v = real_read()
                return v if in_poll[0] else v & ~(1 << B_RED)       # outside poll(): the finger has just left

            def poll():
                in_poll[0] = True
                try:
                    return real_poll()
                finally:
                    in_poll[0] = False
            b._read, b.poll = read, poll
            rig.drv.hold(B_RED, 3300)
            self.assertFalse([t for t in rig.sent_types() if t in DESTRUCTIVE], uber)
            if uber:
                self.assertEqual(rig.rows(), ("UBER cancelled  ", "RED let go      "))
                self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ])
            else:
                self.assertEqual(rig.rows(), ("cancelled       ", "nothing sent    "))
                self.assertEqual(rig.hw.uart.tx_count, 0)
            self.assertFalse(rig.app.gate.open)
            self.assertEqual(rig.app.gate.danger, 0)

    def test_uber_goes_only_if_red_is_still_down_after_the_check(self):
        m = model(20)
        rig = self.rig(m)
        self.confirm_screen(rig, True)
        clock = rig.hw.clock
        rig.hw.down = 1 << B_RED
        t_down = clock.us

        def finger_off():                           # 3.2 s: the hold is complete, the dump is being read
            if clock.us >= t_down + 3200000:
                rig.hw.down = 0
        clock.on_sleep = finger_off
        rig.drv.run(5000)
        self.assertEqual(rig.sent_types(), [cc.T_DUMP_REQ])
        self.assertEqual(rig.rows(), ("UBER cancelled  ", "RED let go      "))
        self.assertFalse(m.flags & FLAG_UBER)
        self.check_quiet_link(rig)

    def test_release_cancels_although_a_waiting_uart_read_spans_the_three_seconds(self):
        """The hold rule alone, on a UART whose read waits (no any()): one dump from somebody else (0.48 s
        on the air) overlaps the end of the hold and the finger comes off at 2.6 s."""
        for start_ms in (2000, 2400, 2530, 2560, 2590):
            m = model(20)
            m.spent = 9
            rig = self.rig(m, uart_cls=Rp2UartNoAny)
            self.confirm_screen(rig)
            clock = rig.hw.clock
            rig.hw.down = 1 << B_RED
            t_down = clock.us
            rig.hw.uart.arrive(cc.Badge(0x30, bytes(10)).dump(), t_down + start_ms * 1000)
            while clock.us < t_down + 2600000:
                rig.app.step()
                clock.sleep_ms(5)
            rig.hw.down = 0
            rig.drv.run(2000)
            self.assertEqual(rig.hw.uart.tx_count, 0, start_ms)
            self.assertEqual(rig.rows()[0], "cancelled       ", start_ms)
            self.assertEqual(m.spent, 9)
            self.assertGreater(rig.hw.uart.longest_read_us, 400000)       # the read did wait in this model


class UartReadNeverWaits(ReviewBase):
    """Finding C9-2: IRLink asks the UART how much is waiting and reads no more than that."""

    def test_buttons_are_polled_while_frames_arrive(self):
        rig = self.rig(uart_cls=Rp2Uart)
        d = cc.Badge(0x30, bytes(10)).dump()
        rig.hw.uart.inject(d)
        rig.hw.uart.inject(d)                       # back to back: 290 bytes, 0.97 s
        polls = []
        real = rig.hw.buttons.poll

        def poll():
            polls.append(rig.hw.clock.us)
            return real()
        rig.hw.buttons.poll = poll
        rig.drv.run(1500)
        self.assertEqual(rig.app.n_frames, 2)
        self.assertEqual(rig.hw.uart.longest_read_us, 0)
        self.assertEqual(rig.hw.uart.asked_too_much, 0)
        self.assertLessEqual(max(b - a for a, b in zip(polls, polls[1:])), 5000)      # every pass of the loop

    def test_release_at_2_6_s_cancels_while_a_dump_is_arriving(self):
        for start_ms in (2000, 2400, 2530, 2560, 2590):
            m = model(20)
            m.spent = 9
            rig = self.rig(m, uart_cls=Rp2Uart)
            self.confirm_screen(rig)
            rig.hw.down = 1 << B_RED
            rig.hw.uart.arrive(cc.Badge(0x30, bytes(10)).dump(), rig.hw.clock.us + start_ms * 1000)
            rig.drv.run(2600)
            rig.hw.down = 0
            rig.drv.run(2000)
            self.assertEqual(rig.hw.uart.tx_count, 0, start_ms)
            self.assertEqual(rig.rows()[0], "cancelled       ", start_ms)
            self.assertEqual(m.spent, 9)
            self.assertEqual(rig.hw.uart.longest_read_us, 0)

    def test_every_screen_works_on_this_uart_model(self):
        m = model(100)
        rig = self.rig(m, uart_cls=Rp2Uart)
        rig.goto(S_READ)
        rig.red()
        self.assertEqual(rig.rows()[0], "RD 01B5 cr   101")
        rig.goto(S_FARM)
        rig.app.farm_first, rig.app.farm_last = 0x100, 0x140
        rig.red()
        self.assertTrue(rig.drv.until(lambda: rig.app.busy is None, 60000))
        self.assertEqual(rig.rows(), ("FARM done  65 id", "seen166 cr   166"))
        rig.tap(B_S1P)
        rig.goto(S_FLAGS)
        rig.red()
        self.assertTrue(m.flags & FLAG_QUEST_START)
        rig.tap(B_S1P)
        rig.goto(S_DEBIT)
        rig.red()
        self.assertEqual(rig.rows()[0], "DEBIT ok   01B5 ")
        rig.tap(B_S1P)
        rig.goto(S_VENDO)
        rig.red()
        rig.red()
        self.assertEqual(rig.rows()[0], "VENDED #03 r0 c0")
        self.assertEqual(m.spent, 25)
        rig.tap(B_S1P)
        self.confirm_screen(rig)
        rig.drv.hold(B_RED, 3300)
        self.assertEqual(rig.hw.uart.tx_log[-1], cc.reset_frame())
        self.assertEqual(len(m.seen), 0)
        self.assertEqual((rig.hw.uart.longest_read_us, rig.hw.uart.asked_too_much), (0, 0))
        self.assertEqual(rig.hw.ir.echo_miss, 0)
        self.assertEqual(rig.hw.ir.echo_ok, rig.hw.uart.tx_count)

    def test_badge_mode_works_on_this_uart_model(self):
        rig = self.rig(uart_cls=Rp2Uart)
        rig.goto(S_BADGE)
        rig.app.badge_id = ME
        rig.red()
        v = cc.Vendo(AppSocket(rig), KEYS, timeout_ms=1500)
        self.assertEqual(v.scan(tries=2)["credits"], 101)
        self.assertEqual(v.buy("42")["result"], "vended")
        self.assertEqual((rig.hw.uart.longest_read_us, rig.hw.uart.asked_too_much), (0, 0))

    def test_a_uart_without_any_is_still_read(self):
        """IRLink's fallback for a transport that has no any(): read(256), as before."""
        class Plain:
            def __init__(self):
                self.rx, self.asked = b"abc", []

            def write(self, data):
                pass

            def read(self, n):
                self.asked.append(n)
                out, self.rx = self.rx, b""
                return out or None
        clock = c9fake.Clock()
        u = Plain()
        link = c9drv.IRLink(u, clock.ticks_ms, clock.ticks_diff, clock.sleep_ms)
        self.assertEqual(link.read(0), b"abc")
        self.assertEqual(u.asked, [256])


class OnlyFreshAnswers(ReviewBase):
    """Finding C9-3: what was received before a request had left the LED is not taken for its answer."""

    def test_link_hands_over_what_came_before_the_frame_had_left(self):
        clock = c9fake.Clock()
        u = c9fake.FakeUart(clock, echo=False)
        link = c9drv.IRLink(u, clock.ticks_ms, clock.ticks_diff, clock.sleep_ms)
        ping = cc.build(1, cc.T_PING, 5)                    # 11 bytes: 36.7 ms on the air
        u.arrive(b"old!", clock.us - 20000)                 # complete before the write
        u.arrive(b"mid", clock.us + 5000)                   # arrives while our frame is on the air
        u.arrive(b"new!", clock.us + 40000)                 # arrives after it, before write() returns (no echo: +20 ms)
        link.write(ping)
        self.assertEqual(link.stale(), b"old!mid")
        self.assertEqual(link.stale(), b"")
        self.assertEqual(link.read(0), b"new!")
        u.arrive(b"old!", clock.us)
        clock.sleep_ms(30)
        link.write(ping)
        self.assertEqual(link.read(0), b"old!")             # read() without stale(): everything, as before
        self.assertEqual(link.stale(), b"")                 # ... and nothing is left marked
        link.write(ping)
        self.assertEqual(link.stale(), b"")

    def test_read_does_not_show_a_dump_that_ended_before_the_request(self):
        """Nobody is in view. Somebody else's dump finished arriving a few ms before red is pressed."""
        other = cc.Badge(0x0123, bytes(10)).dump()
        for uart_cls in (None, Rp2Uart):
            for lead_ms in range(0, 40, 2):
                rig = self.rig(uart_cls=uart_cls)
                rig.goto(S_READ)
                self.stale_then_red(rig, other, lead_ms)
                what = (uart_cls, lead_ms, rig.rows())
                self.assertEqual(rig.rows()[0], "READ  no reply  ", what)
                self.assertIsNone(rig.app.badge, what)
                self.assertEqual(rig.hw.uart.tx_log, [DUMP_REQ, DUMP_REQ], what)
                if lead_ms >= 6:                    # it ended before our request began (the press is seen
                    self.assertEqual(rig.app.n_frames, 1, what)         # after 25 to 30 ms): the sniffer has it
                    self.assertEqual(rig.app.hist[0][:2], (cc.T_DUMP, 0x0123), what)
                else:                               # its last byte ran into our own frame: lost, as on the air
                    self.assertLessEqual(rig.app.n_frames, 1, what)

    def test_read_does_not_show_a_dump_that_was_in_flight_when_the_request_went_out(self):
        other = cc.Badge(0x0123, bytes(10)).dump()
        for lead_ms in (-20, -100, -250, -400):             # it ends that long after the press
            rig = self.rig()
            rig.goto(S_READ)
            self.stale_then_red(rig, other, lead_ms)
            self.assertEqual(rig.rows()[0], "READ  no reply  ", lead_ms)
            self.assertIsNone(rig.app.badge)

    def test_debit_right_after_somebody_else_read_the_same_badge(self):
        """Its dump from a moment ago carries a once the badge has already replaced."""
        for lead_ms in range(0, 40, 2):
            m = model(100)
            rig = self.rig(m)
            rig.goto(S_DEBIT)
            rig.app.debit_n = 3
            stale = m.on_ir(DUMP_REQ)[0]
            self.stale_then_red(rig, stale, lead_ms, 6000)
            self.assertEqual(rig.rows(), ("DEBIT ok   01B5 ", "sp    3 cr    98"), lead_ms)
            self.assertEqual(m.spent, 3)

    def test_food_ok_from_before_the_request_is_not_the_answer(self):
        old = cc.build(1, cc.T_FOOD_OK, ME, b"\x10")
        for lead_ms in range(0, 14):
            m = model(10)
            m.sleep()                               # it will not answer now
            rig = self.rig(m)
            rig.goto(S_FLAGS)
            rig.app.flag_sel = [e[0] for e in fl_base.FLAG_MENU].index("food req")
            rig.app.target = ME
            self.stale_then_red(rig, old, lead_ms, 1500)
            self.assertEqual(rig.rows(), ("FOOD no reply   ", "asleep/low food?"), lead_ms)
            self.assertEqual(m.food, 255)

    def test_uber_check_does_not_trust_a_dump_from_before_its_request(self):
        """The dump says 'not uber', but it is old and the badge has been made uber since: a second type 0A
        frame would lock it up."""
        for end_ms in range(2980, 3046, 3):         # when the old dump's last byte lands, after the press
            m = model(20)
            old = m.on_ir(DUMP_REQ)[0]
            m.flags |= FLAG_UBER
            rig = self.rig(m)
            self.confirm_screen(rig, True)
            rig.hw.down = 1 << B_RED
            rig.hw.uart.arrive(old, rig.hw.clock.us + end_ms * 1000 - len(old) * c9fake.BYTE_US)
            rig.drv.run(3400)
            rig.hw.down = 0
            rig.drv.run(1000)
            what = (end_ms, rig.rows())
            self.assertNotIn(cc.T_UBER, rig.sent_types(), what)
            self.assertFalse(m.hung or rig.peer.hung, what)
            self.assertEqual(rig.rows(), ("UBER REFUSED    ", "already uber!   "), what)

    def test_vendo_scan_does_not_take_a_dump_that_arrived_while_the_display_was_drawn(self):
        """A slow redraw (0.6 s here) before the request: a whole dump from somebody else can arrive unread."""
        other = cc.Badge(0x0123, bytes(10)).dump()
        for start_ms in range(0, 400, 20):
            rig = self.rig(page_ms=150)
            rig.goto(S_VENDO)
            rig.drv.run(700)
            rig.hw.uart.arrive(other, rig.hw.clock.us + start_ms * 1000)
            rig.hw.down = 1 << B_RED
            rig.drv.run(100)
            rig.hw.down = 0
            rig.drv.run(5000)
            self.assertEqual(rig.rows()[0], "SCAN  no badge  ", start_ms)
            self.assertIsNone(rig.app.vendo.badge)

    def test_an_answer_that_starts_the_moment_the_request_has_left_is_kept(self):
        for uart_cls in (None, Rp2Uart):
            for echo in (True, False):
                for delay_us in (0, 3000, 10000, 17000, 25000):
                    rig = self.rig(uart_cls=uart_cls, echo=echo)
                    rig.hw.uart.peers.append(c9fake.Peer(model(40), delay_us=delay_us))
                    rig.goto(S_READ)
                    rig.red()
                    what = (uart_cls, echo, delay_us)
                    self.assertEqual(rig.rows()[0], "RD 01B5 cr    41", what)
                    self.assertEqual(rig.hw.uart.tx_count, 1, what)


class OneWayToTheLed(unittest.TestCase):
    def test_every_write_in_the_app_goes_through_the_gate(self):
        hits = []
        for name in ("flamingo.py", "fl_act.py", "fl_view.py", "fl_base.py"):
            for i, ln in enumerate(slurp(os.path.join(C9, name)).splitlines(), 1):
                code = ln.split("#")[0]
                if ".write(" in code and "gate.write(" not in code and code.strip() not in (
                        "f.write(line)",            # flamingo._store_pair: the pairs file
                        "self.ir.write(data)"):     # fl_base.Gate.write itself
                    hits.append((name, i, ln.strip()))
        self.assertEqual(hits, [])


class BadgeAnswersOnlyTheMachine(BadgeBase):
    """Finding C9-6: BADGE transmits replies to dump requests and spend requests, and nothing else."""

    def test_a_food_request_and_other_frames_are_not_answered(self):
        me = bytes([ME >> 8, ME & 0xFF])
        for plan in range(4):
            rig = Rig(self)
            self.start(rig, plan)
            for raw in (cc.build(0, cc.T_FOOD_REQ, cc.VENDO_ID, me + b"\x10"),      # a real badge answers these two
                        cc.build(0, cc.T_FOOD_REQ, 0x02E0, me + b"\x10"),
                        cc.build(1, cc.T_PING, 0x0280), cc.build(0, cc.T_QUEST_START, cc.VENDO_ID, me),
                        cc.build(0, cc.T_HYRON, 5, b"\x00\x05"), cc.build(0, cc.T_MINE, cc.VENDO_ID)):
                rig.hw.uart.inject(raw)
                rig.drv.run(300)
            self.assertEqual(rig.hw.uart.tx_log, [], plan)
            self.assertEqual(rig.rows()[1][:7], "d 0 s 0", plan)
            rig.hw.uart.inject(DUMP_REQ)
            rig.drv.run(900)
            self.assertEqual(rig.sent_types(), [cc.T_DUMP], plan)
            self.assertEqual(rig.rows()[1][:7], "d 1 s 0", plan)
            d = cc.unpack_dump(rig.sent()[0][3])
            rig.hw.uart.inject(cc.build(0, cc.T_SPEND, cc.VENDO_ID,
                                        cc.encrypt(KEYS[ME], cc.request_plain(ME, d["once"], 1, b"\x01\x02\x03"))))
            rig.drv.run(600)
            self.assertEqual(rig.sent_types(), [cc.T_DUMP, cc.T_CONFIRM], plan)
            self.assertEqual(rig.rows()[1][:7], "d 1 s 1", plan)


class ReadmeClaims(ReviewBase):
    """Statements in portable/c9/README.md that the review found wrong or missing, each held against a run."""

    @classmethod
    def setUpClass(cls):
        cls.readme = slurp(os.path.join(C9, "README.md"))
        cls.text = " ".join(cls.readme.split())     # one line, so a phrase may wrap in the file

    def says(self, phrase):
        self.assertTrue(phrase in self.text, "README does not say: " + phrase)

    def line(self, start):
        hits = [ln for ln in self.readme.splitlines() if ln.startswith(start)]
        self.assertEqual(len(hits), 1, start)
        return hits[0]

    def number(self, pattern):
        found = set(re.findall(pattern, self.text))
        self.assertEqual(len(found), 1, (pattern, found))
        return int(found.pop())

    def test_token_ping(self):
        """Finding C9-5. The token is recorded on a dead badge only (PROTOCOL.md 7.7, proto/badge.py)."""
        m = model(10)
        m.flags |= FLAG_QUEST_START
        rig = self.rig(m)
        rig.goto(S_FLAGS)
        rig.app.flag_sel = [e[0] for e in fl_base.FLAG_MENU].index("token 0240")
        rig.red()
        self.assertEqual(rig.hw.uart.tx_log[0], cc.build(1, cc.T_PING, 0x0240))
        self.assertIn(0x0240, m.seen)
        self.assertEqual(m.quest_id, 0)             # alive, quest started: the seen bit and no token
        m.kill()
        rig.red()
        self.assertFalse(m.flags & FLAG_DEAD)
        self.assertEqual(m.quest_id, 0x0240)        # dead, quest started: revived, token recorded
        m.quest_id = 0
        m.flags |= FLAG_QUEST_DONE
        m.kill()
        rig.red()
        self.assertFalse(m.flags & FLAG_DEAD)
        self.assertEqual(m.quest_id, 0)             # dead, quest done: revived, no token
        row = self.line("| token 0240 |")
        self.assertIn("on a dead badge: revives it and, if the quest is started and not done, records the quest token",
                      row)
        self.assertIn("on a live badge only the seen bit", row)

    def test_badge_mode_transmissions(self):
        """Finding C9-6 (the run is BadgeAnswersOnlyTheMachine)."""
        self.says("It transmits only replies to the machine's dump requests and spend requests")
        self.says("a food request (type `07`), which a real badge answers with a type `08`, is not answered")

    def test_debit_names_the_once_check(self):
        """Finding C9-4 (the run is Debit.test_confirm_that_does_not_check_out_is_reported)."""
        self.says("`checksum`, `id`, `vendo once`, `amount`, or `once same`")

    def test_safety_section_says_how_the_hold_is_counted(self):
        """Finding C9-1 (the runs are HoldIsWatched)."""
        self.says("The hold counts only while the tool sees the button down")
        self.says("keep red held until the result appears")
        self.says("Letting go during the read gives `UBER cancelled`")
        self.assertEqual(self.number(r"more than (\d+) ms apart"), c9drv.Buttons.WATCH_GAP_MS)

    def test_a_button_already_held_does_not_cancel_the_confirmation(self):
        """The review's probe s12, and what README section 1 now says about it."""
        self.says("A button that was already held down when the confirmation screen opened is not a press")
        m = model(20)
        rig = self.rig(m)
        rig.goto(S_DANGER)
        rig.hw.down = 1 << B_S2P                    # held before, during and after
        rig.drv.run(300)
        rig.hw.down |= 1 << B_RED
        rig.drv.run(100)
        rig.hw.down &= ~(1 << B_RED)
        rig.drv.run(100)
        rig.hw.down |= 1 << B_RED
        rig.drv.run(2900)
        self.assertEqual(rig.hw.uart.tx_count, 0)
        rig.drv.run(400)
        self.assertEqual(rig.hw.uart.tx_log, [cc.reset_frame()])
        rig.hw.down = 0
        rig.drv.run(100)
        rig.red()                                   # a press of another button on the screen does cancel
        rig.tap(B_S1U)
        self.assertEqual(rig.rows()[0], "cancelled       ")
        self.assertEqual(rig.hw.uart.tx_count, 1)

    def test_answers_must_come_after_the_request(self):
        """Finding C9-3 (the runs are OnlyFreshAnswers)."""
        self.says("Only a dump that arrives after the request has left counts as the answer")
        self.says("An answer must arrive entirely after the request has left the LED")

    def test_nothing_is_claimed_about_memory_on_the_badge(self):
        """Finding C9-7, second half."""
        self.assertFalse("room to spare" in self.text)
        self.assertIn("not measured on the badge", self.line("| `flamingo.py`, `fl_act.py`"))
        self.says("**Status: never run on a badge.**")

    def test_farm_estimate(self):
        """The review measured 119.7 s against '~116 s' on the screen and in the README."""
        m = model()
        rig = self.rig(m)
        rig.goto(S_FARM)
        shown = rig.rows()[1]
        self.assertIn("\n" + shown.rstrip() + "\n", self.readme)
        est = int(shown.split("~")[1].split()[0])
        t0 = rig.seconds()
        rig.red()
        self.assertTrue(rig.drv.until(lambda: rig.app.busy is None, 400000))
        took = rig.seconds() - t0 - 0.6             # without the dump read at the end
        self.assertLess(abs(took - est), 0.02 * est, (shown, took))

    @unittest.skipUnless(os.access(MICROPYTHON, os.X_OK), "no unix micropython at " + MICROPYTHON)
    def test_heap_figures(self):
        """Finding C9-7, first half: the heap sizes the README names for the MicroPython runs."""
        ok_kb = self.number(r"That run completes in a (\d+) KB heap")
        no_kb = self.number(r"That run completes in a \d+ KB heap and not in a (\d+) KB heap")
        top = int(re.search(r"in use peaks at ([0-9 ]+) bytes there", self.text).group(1).replace(" ", ""))
        self.says("(%.1f KB of 1024 bytes, on the VENDO screen)" % (top / 1024.0))
        imp_ok = self.number(r"imports in a (\d+) KB heap")
        imp_no = self.number(r"imports in a \d+ KB heap and not in a (\d+) KB heap")
        self.assertEqual(ok_kb - no_kb, 1)
        d = tempfile.mkdtemp(prefix="c9mp_")
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(KEYS_BIN, os.path.join(d, "keys.bin"))

        def run(kb):
            return subprocess.run([MICROPYTHON, "-X", "heapsize=%dk" % kb, os.path.join(C9, "mp_heap_run.py"), d],
                                  capture_output=True, text=True, timeout=300)

        def imports(kb, what):
            code = "import sys; sys.path.append(%r); sys.path.append(%r); %s; print('imported')" % (
                os.path.join(ROOT, "portable"), C9, what)
            return subprocess.run([MICROPYTHON, "-X", "heapsize=%dk" % kb, "-c", code],
                                  capture_output=True, text=True, timeout=120)
        p = run(ok_kb)
        self.assertEqual((p.returncode, p.stdout.splitlines()[-1]), (0, "all ok"), p.stdout + p.stderr)
        p = run(no_kb)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("MemoryError", p.stdout + p.stderr)
        p = run(160)
        live = [int(ln.split("live")[1].split()[0]) for ln in p.stdout.splitlines() if "raw" in ln and "live" in ln]
        self.assertEqual(len(live), 9)
        self.assertLess(abs(max(live) - top), 1024, (max(live), top))
        self.assertIn("VENDO", [ln.split()[0] for ln in p.stdout.splitlines() if "live %6d" % max(live) in ln])
        scaffold = re.search(r"this script \+(\d+), app \+\d+, fake hardware \+(\d+)", p.stdout)
        self.assertEqual(round((int(scaffold.group(1)) + int(scaffold.group(2))) / 1024.0), 22)
        self.says("about 22 KB is test scaffolding")
        both = "import cyphercon53; import flamingo"
        self.assertEqual(imports(imp_ok, both).stdout.strip(), "imported")
        self.assertEqual(imports(imp_ok, "import cyphercon53").stdout.strip(), "imported")
        p = imports(imp_no, both)
        self.assertIn("MemoryError", p.stdout + p.stderr)
        p = imports(imp_no, "import cyphercon53")                         # the floor is that one file
        self.assertIn("MemoryError", p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
