"""The Tengucon 3.0 badge app (portable/tengu/app/flamingo), built for the host and run as a program.

Nothing here was compiled for the ESP32-S3 or run on a badge. The app's C sources are compiled unchanged with
clang against portable/tengu/host/badge_host.c (screen as text, keys from a script, virtual clock, IR bytes over
a pipe) and the binary is driven key press by key press:

  * against proto/badge.py, the model of the 2022 flamingo firmware: READ, FARM, PING, FLAGS, DEBIT, VENDO and
    DANGER, asserting the effect on the model, with and without the badge hearing its own IR;
  * against the unmodified 2022 Vendo_server.pl through harness/sim.py: the BADGE screen in the machine's socket;
  * safety: nothing is transmitted before the first A press, DANGER sends nothing without the three-second hold,
    and the transmit gate refuses the two destructive frame types without its one-shot permit.

Optional checks against a checkout of the badge firmware (read only; a private copy is patched in a temporary
folder) run when TENGU_FIRMWARE names its "firmware" folder.

    python3 tests/test_tengu_app.py            (or: make -C portable/tengu/host test)
"""
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, os.path.join(ROOT, "portable"))

import cyphercon53 as cc  # noqa: E402
from attacks import KEYS, ME, Sim  # noqa: E402
from proto import frame  # noqa: E402
from proto.badge import Badge, BadgeHung, MODE_ACTIVE, MODE_SLEEP  # noqa: E402
from proto.dump import (FLAG_CON_START, FLAG_CURED, FLAG_EGG, FLAG_PINK_EYE, FLAG_QUEST_DONE,  # noqa: E402
                        FLAG_QUEST_START, FLAG_UBER)

TENGU = os.environ.get("TENGU_TREE") or os.path.join(ROOT, "portable", "tengu")     # TENGU_TREE: a copy under test
HOST = os.path.join(TENGU, "host")
APP = os.path.join(TENGU, "app", "flamingo")
MAIN = os.path.join(APP, "main")
BUILD = os.path.join(HOST, "build")
BIN = os.path.join(BUILD, "flamingo_host")
BIN_SAN = os.path.join(BUILD, "flamingo_host_san")
GATE = os.path.join(BUILD, "gate_check")
PATCH = os.path.join(TENGU, "firmware-patch", "badge-ir-api.patch")
FIRMWARE = os.environ.get("TENGU_FIRMWARE")            # optional: <Badge2026 checkout>/firmware
BYTE_MS = 10000.0 / 3000.0                              # one byte on the air
REPLY_DELAY_MS = 25.0                                   # a 2022 badge answers about 25 ms after a frame
V = cc.VENDO_ID
SNIFF, READ, FARM, PING, FLAGS, DEBIT, BADGE, VENDO, DANGER = range(9)
DUMP_REQ = cc.build(0, cc.T_DUMP_REQ, V)
DESTRUCTIVE = (0x0A, 0xDE)


RUN_DIRS = []
RUNS = []


def tearDownModule():
    for r in RUNS:                          # runs that a failing test left unfinished
        r.killer.cancel()
        if r.proc.poll() is None:
            r.proc.kill()
            r.proc.wait()
        for pipe in (r.proc.stdin, r.proc.stdout, r.proc.stderr):
            if pipe and not pipe.closed:
                pipe.close()
    for d in RUN_DIRS:
        shutil.rmtree(d, ignore_errors=True)


def setUpModule():
    r = subprocess.run(["make", "-C", HOST, "all", "sanitize", "gate"], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("host build failed:\n" + r.stdout + r.stderr)


# ------------------------------------------------------------------------------------------- the other end
class Air:
    """The IR path, in the app's virtual milliseconds: who hears the app, and what the app hears."""

    def __init__(self, devices=(), echo=True):
        self.devices = list(devices)
        self.echo = echo
        self.pending = []                   # [arrival_ms, byte]
        self.tx = []                        # (t_ms, bytes) for every badge_ir_send
        self.hung = []

    def schedule(self, start_ms, data):
        for i, b in enumerate(data):
            self.pending.append([start_ms + (i + 1) * BYTE_MS, b])
        self.pending.sort(key=lambda p: p[0])
        return start_ms + len(data) * BYTE_MS

    def on_tx(self, t, data):
        self.tx.append((t, data))
        end = t + len(data) * BYTE_MS
        if self.echo:
            self.schedule(t, data)
        for dev in self.devices:
            try:
                replies = dev.on_ir(data) or []
            except BadgeHung:
                self.hung.append(dev)
                replies = []
            start = end + REPLY_DELAY_MS
            for r in replies:
                start = self.schedule(start, bytes(r)) + 1.0

    def on_rx(self, t, timeout):
        if not self.pending or self.pending[0][0] > t + timeout:
            return None
        t2 = max(t, int(math.ceil(self.pending[0][0])))
        n = 0
        while n < len(self.pending) and self.pending[n][0] <= t2:
            n += 1
        data = bytes(p[1] for p in self.pending[:n])
        del self.pending[:n]
        return t2, data

    def flush(self, t):
        self.pending = [p for p in self.pending if p[0] > t]

    def frames(self):
        return [d for _, d in self.tx]


class Run:
    """One run of the host binary: a key script in, IR over the pipe, the log out."""

    def __init__(self, script, air=None, binary=None, wall_timeout=180):
        self.air = air if air is not None else Air()
        self.dir = tempfile.mkdtemp(prefix="tengu_run_")
        RUN_DIRS.append(self.dir)
        self.log_path = os.path.join(self.dir, "log.txt")
        script_path = os.path.join(self.dir, "script.txt")
        with open(script_path, "w") as fh:
            fh.write(script if isinstance(script, str) else "\n".join(script))
            fh.write("\n")
        self.proc = subprocess.Popen([binary or BIN_SAN, "--script", script_path, "--log", self.log_path],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.killer = threading.Timer(wall_timeout, self.proc.kill)
        self.killer.daemon = True
        self.killer.start()
        RUNS.append(self)
        self.marks = []
        self.parked = None                  # (t, timeout) of an R line that has not been answered yet
        self.go_labels = []
        self.code = None
        self.now = 0

    # ---- the pipe
    def _read(self):
        line = self.proc.stdout.readline().decode()
        if not line:
            return None
        parts = line.rstrip("\n").split(" ", 2)
        self.now = int(parts[1])
        return parts

    def _answer(self, t, timeout):
        out = "".join("G %s\n" % g for g in self.go_labels)
        self.go_labels = []
        got = self.air.on_rx(t, timeout)
        out += "N\n" if got is None else "D %d %s\n" % (got[0], got[1].hex())
        self.proc.stdin.write(out.encode())
        self.proc.stdin.flush()

    def pump(self, stop_at_mark=None, park=None):
        """Serve the app. Returns "exit", "mark" (stop_at_mark reached, and parked at the next listen), or
        "parked" (park(t) said to stop at this listen request, which is left unanswered)."""
        if self.parked:
            t, timeout = self.parked
            self.parked = None
            self._answer(t, timeout)
        marked = False
        while True:
            m = self._read()
            if m is None:
                self.code = self.proc.wait()
                return "exit"
            kind = m[0]
            if kind == "T":
                self.air.on_tx(self.now, bytes.fromhex(m[2]))
            elif kind == "R":
                timeout = int(m[2])
                if marked or (park and park(self.now)):
                    self.parked = (self.now, timeout)
                    return "mark" if marked else "parked"
                self._answer(self.now, timeout)
            elif kind == "F":
                self.air.flush(self.now)
            elif kind == "S":
                self.marks.append((self.now, m[2]))
                marked = marked or m[2] == stop_at_mark
            elif kind == "Q":
                self.code = self.proc.wait()
                return "exit"

    def go(self, label):
        self.go_labels.append(label)

    # ---- afterwards
    def finish(self):
        if self.proc.poll() is None:
            self.pump()
        self.killer.cancel()
        self.stderr = self.proc.stderr.read().decode()
        for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            s.close()
        with open(self.log_path) as fh:
            self.log = fh.read()
        shutil.rmtree(self.dir, ignore_errors=True)
        self.events, self.screens, self.snaps = [], [], {}
        label = None
        for line in self.log.split("\n"):
            if line.startswith("@"):
                t, kind, *rest = line[1:].split(" ", 2)
                self.events.append((int(t), kind, rest[0] if rest else ""))
                if kind == "SNAP":
                    label = rest[0]
                elif kind == "SCREEN":
                    self.screens.append((int(t), []))
                    if label:
                        self.snaps[label] = self.screens[-1][1]     # the log writes the screen right after a snap
                        label = None
            elif line.startswith("| ") and self.screens:
                self.screens[-1][1].append(line[2:])
        return self

    def snap(self, label):
        return "\n".join(self.snaps[label])

    def all_text(self):
        return "\n".join("\n".join(lines) for _, lines in self.screens)

    def last_screen(self):
        return "\n".join(self.screens[-1][1])

    def key_times(self, name):
        return [t for t, kind, rest in self.events if kind == "KEY" and rest.split()[-1] == name]

    def count(self, kind):
        return sum(1 for _, k, _ in self.events if k == kind)

    def overflows(self):
        return [rest for _, kind, rest in self.events if kind == "OVERFLOW"]


def read_text(path):
    with open(path, errors="replace") as fh:
        return fh.read()


def go_to(screen):
    return ["times %d RIGHT" % screen] if screen else []


def set_digits(digits):
    """From a field's first digit: raise each digit from 0 to the wanted value, moving right with TAB."""
    out = []
    for i, d in enumerate(digits):
        if d:
            out.append("times %d UP" % d)
        if i + 1 < len(digits):
            out.append("press TAB")
    return out


def run(script, devices=(), echo=True, binary=None, air=None):
    air = air if air is not None else Air(devices, echo)
    r = Run(script + ["press ESC"], air, binary)
    r.pump()
    return r.finish()


def stock(n_seen=40, badge_id=ME, awake=True, key=None):
    b = Badge(badge_id, key if key is not None else KEYS.get(badge_id, bytes(10)), con_started=True,
              mode=MODE_ACTIVE if awake else MODE_SLEEP)
    for i in range(1, n_seen):
        if i != badge_id:
            b.on_ir(frame.Frame(1, 0, i).encode())
    return b


class Base(unittest.TestCase):
    def check_run(self, r, destructive_ok=False):
        """What must hold for every run: clean exit, no gate refusals, text inside the screen, only whole
        valid frames on the air, the two destructive types only where the test expects them."""
        self.assertEqual(r.code, 0, r.stderr + r.log[-3000:])
        self.assertEqual(r.overflows(), [])
        self.assertNotIn("IR LINK ERROR", r.all_text())
        for t, raw in r.air.tx:
            f = cc.parse(raw)
            self.assertIsNotNone(f, "not one valid frame: %s" % raw.hex())
            if not destructive_ok:
                self.assertNotIn(f[1], DESTRUCTIVE, "destructive frame %s at %d ms" % (raw.hex(), t))
        a = r.key_times("A")
        if r.air.tx:
            self.assertTrue(a, "transmitted without any A press")
            self.assertGreaterEqual(r.air.tx[0][0], a[0], "transmitted before the first A press")
        return r


# ------------------------------------------------------------------------------------------- safety
class ListenOnly(Base):
    def test_nothing_is_sent_without_the_a_key(self):
        """Start, wait, visit every screen and use every key except A, while a 2022 purchase goes by."""
        b = stock(60)
        vendo_side = []
        air = Air(echo=True)

        class Wire:                         # a real machine and a real badge talking next to us
            def write(self, data):
                vendo_side.append(bytes(data))
                self.q = b"".join(bytes(x) for x in b.on_ir(bytes(data)))

            def read(self, timeout_ms):
                out, self.q = getattr(self, "q", b""), b""
                if out:
                    vendo_side.append(out)
                return out
        v = cc.Vendo(Wire(), KEYS, timeout_ms=50)
        self.assertEqual(v.scan()["id"], ME)
        self.assertEqual(v.buy("42")["result"], "vended")
        t = 300.0
        for raw in vendo_side:              # dump request, dump, spend request, confirm, dump request, dump
            t = air.schedule(t, raw) + 30.0
        script = ["wait 3000", "expect heard 6", "expect pairs 1", "press TAB", "snap pair", "press TAB"]
        for _ in range(9):
            script += ["press TAB", "press UP", "press DOWN", "press TAB", "press UP", "press B", "press OK",
                       "press DEL", "down UP", "wait 700", "up UP", "press RIGHT"]
        script += ["wait 20000", "expect SNIFF", "expect heard 6"]
        r = self.check_run(run(script, air=air))
        self.assertEqual(r.air.tx, [])
        self.assertEqual(r.count("TX"), 0)
        self.assertNotIn("TX ", r.all_text())                   # the on-screen transmit counter never appeared
        pair = [lines for _, lines in r.screens if any("newest pair" in x for x in lines)][0]
        text = "\n".join(pair)
        self.assertIn("badge %04X  dump once %04X" % (ME, cc.unpack_dump(cc.parse(vendo_side[1])[3])["once"]), text)
        self.assertIn(vendo_side[2].hex(), text)                # the spend request, as heard
        self.assertIn(vendo_side[3].hex(), text)                # the confirmation
        for name in ("SNIFF", "READ", "FARM", "PING", "FLAGS", "DEBIT", "BADGE", "VENDO", "DANGER"):
            self.assertTrue(any(lines and lines[0] == name for _, lines in r.screens), name)

    def test_sniff_lists_what_it_hears(self):
        air = Air()
        b = stock(12)
        t = air.schedule(100.0, cc.build(1, 0, 0x0123))
        t = air.schedule(t + 40, cc.build(3, 0, 0x0200))
        t = air.schedule(t + 40, b"\x00\xffnoise" + cc.build(0, 6, V, bytes([0x01, 0xB5])))
        dump = bytes(b.on_ir(DUMP_REQ)[0])
        air.schedule(t + 40, dump)
        r = self.check_run(run(["wait 2000", "snap list"], air=air))
        text = r.last_screen()
        self.assertIn("heard 4", text)
        self.assertIn("1 PING  0123 C-", text)
        self.assertIn("2 PING  0200 CS", text)
        self.assertIn("3 QSTRT 02FF -- 01b5", text)
        self.assertIn("4 DUMP  %04X C- s13 sp0 o%04X f01" % (ME, b.once), text)
        self.assertEqual(r.air.tx, [])


class Gate(Base):
    def test_gate_refuses_destructive_frames_without_a_permit(self):
        d = tempfile.mkdtemp(prefix="tengu_gate_")
        try:
            with open(os.path.join(d, "s.txt"), "w") as fh:
                fh.write("wait 1\n")
            p = subprocess.run([GATE, "--script", os.path.join(d, "s.txt"), "--log", os.path.join(d, "log")],
                               input=b"", capture_output=True)
            sent = [bytes.fromhex(x.split()[2]) for x in p.stdout.decode().split("\n") if x.startswith("T ")]
        finally:
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(p.returncode, 0, "gate check number %d failed" % p.returncode)
        ping = cc.build(1, 0, 0x0123)
        self.assertEqual(sent, [ping, ping, cc.build(0, 0x0A, V, bytes([0x01, 0xB5])), cc.reset_frame()])


# ------------------------------------------------------------------------------------------- against the firmware model
class ReadScreen(Base):
    def test_read(self):
        for echo in (True, False):
            with self.subTest(echo=echo):
                b = stock(40)
                r = self.check_run(run(go_to(READ) + ["press A", "until credits", "snap read", "press TAB",
                                                      "snap page2", "press LEFT", "snap sniff"], [b], echo))
                self.assertEqual(r.air.frames(), [DUMP_REQ])
                self.assertIn("heard 1 ", r.snap("sniff"))                  # the dump; not our own request coming back
                self.assertIn("1 DUMP  %04X C- s41 sp0" % ME, r.snap("sniff"))
                text = "\n".join([lines for _, lines in r.screens if any("credits" in x for x in lines)][0])
                self.assertIn("badge %04X  credits 41" % ME, text)          # 39 ids, itself, and now 02FF
                self.assertIn("seen 41   spent 0", text)
                self.assertIn("once %04X   mode actv" % b.once, text)
                self.assertIn("flags C------- 01  st C-", text)
                self.assertIn("food 255   poop 0", text)
                self.assertIn("TX 1", text)
                self.assertNotEqual(b.once, 0)                              # the badge drew a once: it was asked
                self.assertIn(V, b.seen)
                self.assertIn("page 2", r.snap("page2"))

    def test_read_with_nobody_there_asks_twice(self):
        r = self.check_run(run(go_to(READ) + ["press A", "until no badge answered"]))
        self.assertEqual(r.air.frames(), [DUMP_REQ, DUMP_REQ])
        self.assertGreaterEqual(r.air.tx[1][0] - r.air.tx[0][0], 1500)


class FarmScreen(Base):
    def test_full_range_fills_the_badge(self):
        for echo, binary in ((True, BIN_SAN), (False, BIN)):
            with self.subTest(echo=echo):
                b = stock(1)
                r = self.check_run(run(go_to(FARM) + ["expect from 000  to 2FE  x 2", "press A", "until done:",
                                                      "until seen 768"], [b], echo, binary))
                frames = r.air.frames()
                self.assertEqual(len(frames), 767 * 2 + 1)
                self.assertEqual(frames[:-1], [cc.build(1, 0, i) for i in range(0x2FF) for _ in range(2)])
                self.assertEqual(frames[-1], DUMP_REQ)
                self.assertEqual(len(b.seen), 768)
                self.assertEqual(b.count, 768)
                self.assertIn("done: 1534 pings sent", r.last_screen())
                self.assertIn("%04X seen 768 credits 768" % ME, r.last_screen())
                gaps = [r.air.tx[i + 1][0] - (r.air.tx[i][0] + 37) for i in range(len(frames) - 2)]
                self.assertGreaterEqual(min(gaps), 30)                      # the 30 ms pause of badgectl farm

    def test_range_and_repeat_fields(self):
        b = stock(1)
        script = go_to(FARM) + ["press TAB", "press UP",                                    # from 000 -> 010
                                "press TAB", "press TAB", "times 2 DOWN",                   # to 2FE -> 0FE
                                "press TAB", "times 14 DOWN", "press TAB", "press UP",      # -> 01E -> 01F
                                "press TAB", "press DOWN",                                  # x 2 -> x 1
                                "expect from 010  to 01F  x 1", "expect 16 ids, about 2 s", "press A", "until done:"]
        r = self.check_run(run(script, [b]))
        self.assertEqual(r.air.frames(), [cc.build(1, 0, i) for i in range(0x010, 0x020)] + [DUMP_REQ])
        self.assertEqual(b.seen, set(range(0x010, 0x020)) | {ME, V})
        self.assertIn("done: 16 pings sent", r.last_screen())

    def test_field_limits(self):
        """Ids cannot go above 02FF, the repeat count wraps within 1..3, an empty range sends nothing."""
        script = go_to(FARM) + ["times 3 UP", "expect from 000  to 2FE", "times 2 UP", "expect from 200",
                                "press TAB", "times 15 UP", "expect from 2F0", "press TAB", "times 15 UP",
                                "expect from 2FF  to 2FE", "press A", "until empty range: nothing sent",
                                "press TAB", "press TAB", "press TAB", "press TAB",
                                "press UP", "expect x 3", "press UP", "expect x 1", "press DOWN", "expect x 3"]
        r = self.check_run(run(script))
        self.assertEqual(r.air.tx, [])

    def test_b_stops_it(self):
        b = stock(1)
        r = self.check_run(run(go_to(FARM) + ["press A", "wait 3000", "press B", "until stopped", "wait 3000"], [b]))
        stop = r.key_times("B")[0]
        self.assertTrue(10 < len(r.air.tx) < 60, len(r.air.tx))
        self.assertLessEqual(r.air.tx[-1][0], stop)
        self.assertTrue(all(cc.parse(f)[1] == 0 for f in r.air.frames()))

    def test_a_sleeping_badge_ignores_the_farm(self):
        b = stock(1, awake=False)
        script = go_to(FARM) + ["times 3 TAB", "times 2 DOWN", "press TAB", "press UP", "press TAB", "press UP",
                                "expect from 000  to 00F  x 2", "press A", "until done: 32 pings sent",
                                "until %04X seen 1 credits 1" % ME]
        r = self.check_run(run(script, [b]))
        self.assertEqual(len(r.air.frames()), 33)
        self.assertEqual(b.seen, {ME})


class PingScreen(Base):
    def test_one_ping(self):
        b = stock(1)
        script = go_to(PING) + ["press TAB"] + set_digits([1, 2, 3]) + ["press A", "until sent PING from 0123 st C-"]
        r = self.check_run(run(script, [b]))
        self.assertEqual(r.air.frames(), [cc.build(1, 0, 0x0123)])
        self.assertIn(0x0123, b.seen)

    def test_sick_ping_and_con_start(self):
        b = Badge(ME, KEYS[ME], con_started=False)
        self.assertFalse(b.flags & FLAG_CON_START)
        script = go_to(PING) + ["press UP", "expect from 02FE  status C-", "press A", "until sent PING from 02FE",
                                "press DOWN", "press TAB"] + set_digits([0, 4, 5]) + \
            ["press TAB", "times 2 UP", "expect status CS", "press A", "until sent PING from 0045 st CS"]
        r = self.check_run(run(script, [b]))
        self.assertEqual(r.air.frames(), [cc.build(1, 0, 0x02FE), cc.build(3, 0, 0x0045)])
        self.assertTrue(b.flags & FLAG_CON_START)                           # the start button's frame took


class FlagsScreen(Base):
    def test_every_entry(self):
        b = stock(5)
        b.quest_id = 0x0241                 # as if it held a founder's token: quest done then takes
        b.flags |= FLAG_PINK_EYE
        b.sick_from = 0x0033
        script = go_to(FLAGS) + [
            "expect do: quest start", "expect to: badge in view", "press A", "until sent quest start to %04X" % ME,
            "until flags C", "snap quest-start",
            "press UP", "expect do: quest done", "press A", "until sent quest done to %04X" % ME, "until flags C",
            "times 5 UP", "expect do: egg 0200", "expect to every badge in view", "press A", "until sent egg 0200",
            "until flags C", "snap egg",
            "times 4 DOWN", "expect do: clear egg", "press A", "until sent clear egg to %04X" % ME, "until flags C",
            "snap clear-egg",
            "press A", "until it has no egg: nothing sent", "snap no-egg",
            "press UP", "expect do: food req", "expect amount 010", "press A", "until it gave 10 food",
            "press UP", "expect do: set hyr0n", "expect hyr0n id 0000", "press TAB"] + set_digits([0, 7, 0]) + \
            ["expect hyr0n id 0070", "press A", "until sent set hyr0n", "until flags C",
             "press B", "press UP", "expect do: mine anim", "press A", "until sent mine anim", "until flags C",
             "times 5 UP", "expect do: cure 02C0", "press A", "until sent cure 02C0", "until flags C", "snap cure",
             "press DOWN", "press A", "until sent flush 02A0", "until flags C",
             "press DOWN", "press A", "until sent feed 0280", "until flags C",
             "press DOWN", "press A", "until sent token 0240", "until flags C",
             "times 4 UP", "expect do: rez 02E0", "press A", "until sent rez 02E0", "until flags C"]
        r = self.check_run(run(script, [b]))
        who = bytes([ME >> 8, ME & 0xFF])
        want = [DUMP_REQ, cc.build(0, 6, V, who), DUMP_REQ,                 # quest start (asks who is there first)
                DUMP_REQ, cc.build(0, 0x0B, V, who), DUMP_REQ,              # quest done
                cc.build(1, 0, 0x0200), DUMP_REQ,                           # egg
                DUMP_REQ, cc.build(0, 9, V, who + bytes([0x02, 0x00])), DUMP_REQ,      # clear egg, with its origin
                DUMP_REQ,                                                   # second clear egg: read, nothing to clear
                DUMP_REQ, cc.build(0, 7, V, who + bytes([10])), DUMP_REQ,   # food request
                cc.build(0, 5, 0x0070, bytes([0x00, 0x70])), DUMP_REQ,      # hyr0n
                cc.build(0, 0x0C, V), DUMP_REQ,                             # mine
                cc.build(1, 0, 0x02C0), DUMP_REQ, cc.build(1, 0, 0x02A0), DUMP_REQ, cc.build(1, 0, 0x0280), DUMP_REQ,
                cc.build(1, 0, 0x0240), DUMP_REQ, cc.build(1, 0, 0x02E0), DUMP_REQ]
        self.assertEqual([f.hex() for f in r.air.frames()], [f.hex() for f in want])
        self.assertTrue(b.flags & FLAG_QUEST_START)
        self.assertTrue(b.flags & FLAG_QUEST_DONE)
        self.assertFalse(b.flags & FLAG_EGG)
        self.assertEqual(b.egg_from, 0x02FF)                                # what the firmware writes when it clears
        self.assertEqual(b.hyron, 0x0070)
        self.assertTrue(b.flags & FLAG_CURED)
        self.assertEqual((b.ate, b.pooped), (1, 1))
        self.assertEqual(b.food, 255)                                       # gave 10, then the feed ping refilled it
        self.assertIn("badge %04X flags CP--Q--- 13" % ME, r.snap("quest-start"))
        self.assertIn("E", r.snap("egg").split("flags ")[1][:8])
        self.assertNotIn("E", r.snap("clear-egg").split("flags ")[1][:8])
        self.assertIn("H", r.snap("cure").split("flags ")[1][:8])

    def test_explicit_target_and_wrong_badge(self):
        b = stock(5)
        other = 0x0044
        script = go_to(FLAGS) + ["press TAB", "press UP", "expect to: id %04X" % 0, "press TAB"] + \
            set_digits([0, 4, 4]) + ["expect to: id 0044", "press A", "until sent quest start to 0044", "until flags",
                                     "press B", "times 2 UP", "expect do: clear egg", "press A",
                                     "until in view is %04X, not 0044" % ME, "expect nothing sent"]
        r = self.check_run(run(script, [b]))
        self.assertEqual(r.air.frames(), [cc.build(0, 6, V, bytes([0, other])), DUMP_REQ, DUMP_REQ])
        self.assertFalse(b.flags & FLAG_QUEST_START)                        # addressed to another badge: ignored

    def test_no_badge(self):
        r = self.check_run(run(go_to(FLAGS) + ["press A", "until no badge answered: nothing sent"]))
        self.assertEqual(r.air.frames(), [DUMP_REQ, DUMP_REQ])


class DebitScreen(Base):
    def debit(self, b, digits, wait_for, echo=True):
        script = go_to(DEBIT) + set_digits(digits) + ["press A", "until " + wait_for, "snap result"]
        return self.check_run(run(script, [b], echo))

    def test_debit(self):
        for echo in (True, False):
            with self.subTest(echo=echo):
                b = stock(100)
                r = self.debit(b, [0, 0, 0, 2, 5], "DEBIT ok", echo)
                self.assertEqual(b.spent, 25)
                self.assertIn("DEBIT ok %04X amount 25" % ME, r.last_screen())
                self.assertIn("spent 25 credits 76", r.last_screen())       # 99 ids + itself + 02FF = 101
                types = [cc.parse(f)[1] for f in r.air.frames()]
                self.assertEqual(types, [1, 3, 1])
                plain = cc.decrypt(KEYS[ME], cc.parse(r.air.frames()[1])[3])
                self.assertEqual((plain[0] << 8 | plain[1], plain[4] << 8 | plain[5], sum(plain) & 0xFF), (ME, 25, 0))

    def test_zero_is_a_free_test_of_the_handshake(self):
        b = stock(10)
        r = self.debit(b, [], "DEBIT ok")
        self.assertEqual(b.spent, 0)
        self.assertIn("amount 0", r.last_screen())
        self.assertEqual([cc.parse(f)[1] for f in r.air.frames()], [1, 3, 1])

    def test_more_than_it_has_is_refused_by_the_badge(self):
        b = stock(10)
        r = self.debit(b, [0, 0, 5], "refused: badge stayed silent")
        self.assertEqual(b.spent, 0)
        self.assertEqual([cc.parse(f)[1] for f in r.air.frames()], [1, 3])

    def test_a_badge_with_another_key_stays_silent(self):
        b = stock(100, key=bytes(range(10)))
        r = self.debit(b, [0, 0, 0, 0, 1], "refused: badge stayed silent")
        self.assertEqual(b.spent, 0)
        self.assertEqual(len(r.air.frames()), 2)

    def test_no_key_means_no_spend_request(self):
        missing = [i for i in range(0x200) if i not in KEYS][0]
        b = stock(100, badge_id=missing)
        r = self.debit(b, [0, 0, 0, 0, 1], "no key for %04X in the table" % missing)
        self.assertIn("nothing was debited", r.last_screen())
        self.assertEqual(r.air.frames(), [DUMP_REQ])
        self.assertEqual(b.spent, 0)

    def test_bad_confirmations_are_named(self):
        """A device that answers the spend request with a confirmation that is wrong in one way at a time."""
        key = KEYS[ME]

        class Liar:
            def __init__(self, fault):
                self.fault, self.real = fault, stock(100)

            def on_ir(self, raw):
                f = cc.parse(raw)
                if f is None or f[2] != V:
                    return []
                if f[1] == cc.T_DUMP_REQ:
                    out = self.real.on_ir(raw)
                    self.once = self.real.once
                    return out
                if f[1] != cc.T_SPEND:
                    return []
                p = cc.decrypt(key, f[3])
                bid, vonce, credits = ME, p[6:9], p[4] << 8 | p[5]
                not_once = (self.once ^ 0xFFFF)
                if self.fault == "id":
                    bid ^= 1
                elif self.fault == "vendo once":
                    vonce = bytes([vonce[0] ^ 1]) + vonce[1:]
                elif self.fault == "credits":
                    credits += 1
                elif self.fault == "once unchanged":
                    not_once = (self.once & 0xFF00) | (not_once & 0xFF)
                q = bytearray(cc.confirm_plain(bid, vonce, credits, not_once))
                if self.fault == "checksum":
                    q[9] ^= 0x10
                return [cc.build(1, cc.T_CONFIRM, ME, cc.encrypt(key, bytes(q)))]
        for fault in ("checksum", "id", "vendo once", "credits", "once unchanged", None):
            with self.subTest(fault=fault):
                r = self.debit(Liar(fault), [0, 0, 0, 0, 3], "bad confirm: " + fault if fault else "DEBIT ok")
                self.assertEqual(len(r.air.frames()), 2 if fault else 3)    # no second read after a bad confirm

    def test_holding_up_repeats(self):
        script = go_to(DEBIT) + ["times 4 TAB", "down UP", "wait 1000", "up UP", "snap held", "press DOWN", "snap one"]
        r = self.check_run(run(script))
        held = int(re.search(r"amount (\d+)", r.snap("held")).group(1))
        self.assertIn(held, (8, 9))                                         # one press, then a repeat every 80 ms from 400 ms on
        self.assertEqual(int(re.search(r"amount (\d+)", r.snap("one")).group(1)), held - 1)

    def test_all_five_digits(self):
        b = stock(1)
        script = go_to(DEBIT) + set_digits([6, 5, 5, 3, 5]) + ["expect amount 65535", "press TAB", "press UP",
                                                              "expect amount 05535", "press DOWN", "expect amount 65535"]
        self.check_run(run(script, [b]))


class VendoScreen(Base):
    def test_scan_and_sell(self):
        for echo in (True, False):
            with self.subTest(echo=echo):
                b = stock(100)
                script = go_to(VENDO) + ["press A", "until badge %04X  credits 101" % ME,
                                         "press UP", "expect item 03  code 42", "expect price 25  row 0 col 0",
                                         "press A", "until VENDED #03 row 0 col 0", "expect cost 25  credits now 76",
                                         "press TAB", "times 8 DOWN", "expect item 33  code 1337", "expect price 65536",
                                         "press A", "until NO SALE: insufficient", "expect (nothing was sent)"]
                r = self.check_run(run(script, [b], echo))
                self.assertEqual(b.spent, 25)
                self.assertEqual([cc.parse(f)[1] for f in r.air.frames()], [1, 3, 1])       # scan, spend, rescan
                self.assertEqual(cc.parse(r.air.frames()[1])[2], V)

    def test_sell_without_a_scan_and_scan_without_a_badge(self):
        r = self.check_run(run(go_to(VENDO) + ["press UP", "press A", "until NO SALE: no_badge", "expect scan a badge first",
                                               "press DOWN", "press A", "until no badge answered"]))
        self.assertEqual(r.air.frames(), [DUMP_REQ, DUMP_REQ])
        self.assertTrue(1500 <= r.air.tx[1][0] - r.air.tx[0][0] <= 1600)    # the app's wait, not the core's 3 s

    def test_badge_taken_away_after_it_paid(self):
        """The core looks for the badge ten times after a confirmation; the app waits 1.5 s each time."""
        b = stock(100)

        class Vanishing:
            gone = False

            def on_ir(self, raw):
                out = [] if self.gone else b.on_ir(raw)
                self.gone = self.gone or cc.parse(raw)[1] == cc.T_SPEND
                return out
        script = go_to(VENDO) + ["press A", "until credits 101", "press UP", "press A", "until NO SALE: rescan_failed",
                                 "expect (a spend request was sent)"]
        r = self.check_run(run(script, [Vanishing()]))
        self.assertEqual(b.spent, 25)                                       # it did pay
        types = [cc.parse(f)[1] for f in r.air.frames()]
        self.assertEqual(types, [1, 3] + [1] * 10)
        self.assertTrue(15000 <= r.air.tx[-1][0] - r.air.tx[1][0] + 1537 <= 16500)

    def test_poor_badge(self):
        b = stock(3)
        script = go_to(VENDO) + ["press A", "until credits 4", "press UP", "press A", "until NO SALE: insufficient"]
        r = self.check_run(run(script, [b]))
        self.assertEqual(b.spent, 0)
        self.assertEqual(r.air.frames(), [DUMP_REQ])


# ------------------------------------------------------------------------------------------- DANGER
HOLD = ["down OK", "until holding 2.9", "wait 400", "up OK"]


class DangerScreen(Base):
    def test_nothing_without_the_hold(self):
        b = stock(30)
        before = (b.flags, set(b.seen), b.spent)
        for entry in ([], ["press UP"]):
            with self.subTest(uber=bool(entry)):
                script = go_to(DANGER) + entry + [
                    "press A", "until HOLD OK", "wait 14000", "expect HOLD OK", "wait 2000", "expect cancelled: timed out",
                    "expect nothing was sent",
                    "press A", "until HOLD OK", "press B", "until cancelled", "expect nothing was sent",
                    "press A", "until HOLD OK", "down OK", "until holding 2.8", "up OK", "until let go early",
                    "press A", "until HOLD OK", "down OK", "until holding 1.0", "press A", "until cancelled", "up OK",
                    "wait 4000",
                    "down OK", "wait 200", "press A", "wait 6000", "expect let go of the keys", "up OK",   # OK held first
                    "until HOLD OK", "press LEFT", "until cancelled",
                    "down A", "wait 5000", "expect let go of the keys", "wait 11000", "expect cancelled: timed out", "up A",
                    "times 5 A", "wait 4000", "times 3 OK", "wait 4000"]
                r = self.check_run(run(script, [b]))
                self.assertEqual(r.air.tx, [])
                self.assertEqual((b.flags, set(b.seen), b.spent), before)

    def test_wipe_after_the_hold(self):
        b = stock(30)
        b.spent = 7
        script = go_to(DANGER) + ["expect do: wipe ALL (type DE)", "press A", "until HOLD OK"] + HOLD + \
            ["until sent the reset frame (type DE)", "wait 3000"]
        r = self.check_run(run(script, [b]), destructive_ok=True)
        self.assertEqual(r.air.frames(), [cc.reset_frame()])
        self.assertEqual((b.flags, b.seen, b.spent), (0, set(), 0))         # what the 2022 firmware does on reset
        down = r.key_times("OK")[0]
        self.assertGreaterEqual(r.air.tx[0][0] - down, 3000)

    def test_uber_once_then_refused(self):
        for echo in (True, False):
            with self.subTest(echo=echo):
                b = stock(30)
                one = go_to(DANGER) + ["press UP", "expect do: uber once (type 0A)", "press A", "until HOLD OK"] + HOLD
                script = one + ["until sent ONE uber to %04X" % ME, "press A", "until HOLD OK"] + HOLD + \
                    ["until is ALREADY uber", "expect 2nd 0A would hang it: NOT sent"]
                r = self.check_run(run(script, [b], echo), destructive_ok=True)
                self.assertEqual(r.air.frames(), [DUMP_REQ, cc.build(0, 0x0A, V, bytes([ME >> 8, ME & 0xFF])), DUMP_REQ])
                self.assertTrue(b.flags & FLAG_UBER)
                self.assertFalse(b.hung)
                self.assertEqual(r.air.hung, [])

    def test_uber_refused_when_its_own_memory_says_so(self):
        """The badge is reset between the two attempts, so its dump no longer shows uber: the app still refuses,
        because it remembers the ids it sent uber to."""
        b = stock(30)
        one = ["press A", "until HOLD OK"] + HOLD
        script = go_to(DANGER) + ["press UP"] + one + ["until sent ONE uber to %04X" % ME, "mark sent", "await cleared"] + \
            one + ["until already ubered here: NOT sent"]
        r = Run(script + ["press ESC"], Air([b]))
        self.assertEqual(r.pump(stop_at_mark="sent"), "mark")
        b.flags &= ~FLAG_UBER
        r.go("cleared")
        r.pump()
        self.check_run(r.finish(), destructive_ok=True)
        self.assertEqual([cc.parse(f)[1] for f in r.air.frames()], [1, 0x0A, 1])
        self.assertFalse(b.flags & FLAG_UBER)

    def test_uber_is_not_sent_blind(self):
        r = self.check_run(run(go_to(DANGER) + ["press UP", "press A", "until HOLD OK"] + HOLD +
                               ["until no badge read: uber NOT sent"]), destructive_ok=True)
        self.assertEqual(r.air.frames(), [DUMP_REQ, DUMP_REQ])


# ------------------------------------------------------------------------------------------- BADGE
class Perl(Sim):
    """harness.sim.Sim, the unmodified 2022 Vendo_server.pl; also closes what Sim leaves open."""

    def stop(self):
        super().stop()
        for sock in self._listeners.values():
            sock.close()
        if self.proc and self.proc.stdout:
            self.proc.stdout.close()


class Socket:
    """The app on its BADGE screen, as the thing in a vending machine's socket: on_ir(frame) -> [reply frames]."""

    def __init__(self, r, quiet_ms=400):
        self.r, self.quiet_ms = r, quiet_ms

    def on_ir(self, raw):
        r = self.r
        if r.parked is None:
            return []
        t0 = r.parked[0]
        end = r.air.schedule(t0, bytes(raw))
        n0 = len(r.air.tx)
        r.pump(park=lambda t: len(r.air.tx) > n0 or t > end + self.quiet_ms)
        return [d for _, d in r.air.tx[n0:]]


def badge_script(plan_ups=0, seen_digits=None):
    s = go_to(BADGE)
    if plan_ups:
        s += ["press TAB", "press TAB", "press TAB", "times %d UP" % plan_ups]
    if seen_digits is not None:
        s += ["press TAB", "press TAB", "press TAB", "press TAB"] + seen_digits
    return s + ["press A", "until SERVING", "mark serving", "await done", "snap served", "press B", "until stopped"]


class BadgeScreen(Base):
    def start(self, script):
        r = Run(script + ["press ESC"], Air(echo=True))
        self.assertEqual(r.pump(stop_at_mark="serving"), "mark")
        self.assertEqual(r.air.tx, [])                                      # serving, and still silent
        return r

    def end(self, r):
        r.go("done")
        r.pump()
        return self.check_run(r.finish())

    def test_honest_badge_buys_from_the_real_perl_server(self):
        r = self.start(badge_script())                                      # id 01B5, honest, 100 seen
        with Perl() as s:
            self.assertTrue(s.insert_and_wait(Socket(r)))
            row = s.badge_row(ME)                                           # what the server recorded: 100 + 02FF
            self.assertEqual((row[0], row[1], int(row[2], 16)), (101, 101, 0))
            res = s.buy("42")
            self.assertEqual((res["outcome"], res["dispensed"]), ("vended", (0, 0)))
            self.assertEqual(s.buy("1337")["outcome"], "insufficient")
            self.assertEqual(int(s.badge_row(ME)[2], 16), 25)
            self.assertEqual(int(s.spending_rows()[-1][2]), 25)
            s.remove()
        r = self.end(r)
        types = [cc.parse(f)[1] for f in r.air.frames()]
        self.assertEqual(set(types), {2, 4})                                # dumps and one confirmation, nothing else
        self.assertEqual(types.count(4), 1)
        served = "\n".join([lines for _, lines in r.screens if any("SERVING" in x for x in lines)][-1])
        self.assertIn("spends 1", served)
        self.assertIn("spent 25  left 76", served)

    def test_plain_plan_buys_from_the_real_perl_server(self):
        r = self.start(badge_script(plan_ups=1))
        with Perl() as s:
            self.assertTrue(s.insert_and_wait(Socket(r)))
            res = s.buy("8675309")
            self.assertEqual((res["outcome"], res["dispensed"]), ("vended", (3, 0)))
            s.remove()
        r = self.end(r)
        served = "\n".join([lines for _, lines in r.screens if any("SERVING" in x for x in lines)][-1])
        self.assertIn("asked 1 times, last for 50", served)

    def test_all_plans_against_the_python_vendo(self):
        """No Perl here: cyphercon53.Vendo with the options that let each plan through."""
        for ups, name, opts, code, want in (
                (0, "honest", {}, "42", "vended"),
                (1, "plain", {}, "8675309", "vended"),
                (2, "red", {"gate": False}, "1337", "vended"),
                (3, "wrap", {"credits_bits": 16}, "42", "vended"),
                (1, "plain", {}, "1337", "insufficient")):
            with self.subTest(plan=name, code=code):
                r = self.start(badge_script(plan_ups=ups))
                sock = Socket(r)

                class Wire:
                    q = b""

                    def write(self, data):
                        self.q += b"".join(sock.on_ir(bytes(data)))

                    def read(self, timeout_ms):
                        out, self.q = self.q, b""
                        return out
                sold = []
                v = cc.Vendo(Wire(), KEYS, on_dispense=lambda row, col: sold.append((row, col)), timeout_ms=50, **opts)
                self.assertEqual(v.scan(tries=1)["id"], ME)
                self.assertEqual(v.buy(code)["result"], want)
                self.assertEqual(len(sold), 1 if want == "vended" else 0)
                self.end(r)

    def test_seen_field_is_the_credit_count_and_no_key_is_refused(self):
        r = self.start(badge_script(seen_digits=["times 1 DOWN", "press TAB", "times 4 UP", "press TAB", "times 2 UP"]))
        sock = Socket(r)
        dump = sock.on_ir(DUMP_REQ)
        self.assertEqual(len(dump), 1)
        d = cc.unpack_dump(cc.parse(dump[0])[3])
        self.assertEqual(cc.seen_count(d["bitmap"]), 43)                    # 042 on the screen, plus 02FF just now
        self.assertEqual(sock.on_ir(cc.build(1, 0, 0x0123)), [])            # a ping is not answered
        self.assertEqual(sock.on_ir(cc.build(0, 1, 0x0123)), [])            # a dump request from a badge neither
        self.end(r)
        missing = [i for i in range(0x300) if i not in KEYS][0]
        digits = [(missing >> 8) & 15, (missing >> 4) & 15, missing & 15]
        cur = [1, 0xB, 5]
        script = go_to(BADGE)
        for i in range(3):
            script += ["times %d UP" % ((digits[i] - cur[i]) % (3 if i == 0 else 16)), "press TAB"]
        script += ["expect be id %04X" % missing, "press A", "until no key for %04X: cannot be it" % missing,
                   "expectnot SERVING"]
        r2 = self.check_run(run(script))
        self.assertEqual(r2.air.tx, [])


# ------------------------------------------------------------------------------------------- the pieces around the app
class Pieces(unittest.TestCase):
    def test_key_table_is_the_public_key_file(self):
        text = read_text(os.path.join(BUILD, "keys_table.c"))
        present = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", text.split("fl_key_present")[1].split("};")[0]))
        rows = re.findall(r"\{ ((?:0x[0-9a-f]{2}, ){9}0x[0-9a-f]{2}) \},   /\* ([0-9A-F]{4}) \*/", text)
        self.assertEqual(len(rows), 0x300)
        got = {}
        for row, label in rows:
            i = int(label, 16)
            if present[i >> 3] >> (i & 7) & 1:
                got[i] = bytes(int(x, 16) for x in row.split(", "))
            else:
                self.assertEqual(row, ", ".join(["0x00"] * 10))
        self.assertEqual(got, {k: v for k, v in KEYS.items() if k < 0x300})
        self.assertEqual(len(got), 551)

    def test_optimised_build_behaves_like_the_sanitised_one(self):
        logs = []
        for binary in (BIN, BIN_SAN):
            b = stock(100)
            script = go_to(READ) + ["press A", "until credits"] + go_to(DEBIT - READ) + set_digits([0, 0, 0, 0, 7]) + \
                ["press A", "until DEBIT ok"] + go_to(VENDO - DEBIT) + ["press A", "until credits 9", "press UP", "press A",
                                                                        "until VENDED"]
            r = run(script, [b], True, binary)
            self.assertEqual(r.code, 0, r.stderr)
            logs.append(r.log)
        self.assertEqual(logs[0], logs[1])

    def test_memmove_and_memcmp_for_the_badge(self):
        """fl_libc.c is only compiled for the badge. Here: the same file with the names changed, against libc."""
        d = tempfile.mkdtemp(prefix="tengu_libc_")
        try:
            with open(os.path.join(d, "t.c"), "w") as fh:
                fh.write(r'''
#include <stdio.h>
#include <string.h>
void *t_memmove(void *, const void *, size_t);
int t_memcmp(const void *, const void *, size_t);
int main(void) {
    unsigned char a[64], b[64], c[64];
    unsigned seed = 53, n = 0;
    for (int round = 0; round < 20000; round++) {
        for (int i = 0; i < 64; i++) { seed = seed * 1664525u + 1013904223u; a[i] = b[i] = (unsigned char)(seed >> 24); }
        seed = seed * 1664525u + 1013904223u;
        size_t from = (seed >> 8) % 48, to = (seed >> 16) % 48, len = (seed >> 24) % 17;
        void *r = t_memmove(a + to, a + from, len);
        memmove(b + to, b + from, len);
        if (r != a + to || memcmp(a, b, 64)) return 1;
        memcpy(c, a, 64);
        if (seed & 1) c[(seed >> 4) % 64] ^= (unsigned char)(1u << ((seed >> 12) & 7));
        int x = t_memcmp(a, c, 64), y = memcmp(a, c, 64);
        if ((x < 0) != (y < 0) || (x > 0) != (y > 0)) return 2;
        if (t_memcmp(a, c, 0) != 0) return 3;
        n++;
    }
    printf("%u\n", n);
    return 0;
}
''')
            exe = os.path.join(d, "t")
            subprocess.run(["clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2", "-fno-builtin",
                            "-fsanitize=address,undefined", "-Dmemmove=t_memmove", "-Dmemcmp=t_memcmp", "-c",
                            os.path.join(MAIN, "fl_libc.c"), "-o", os.path.join(d, "libc.o")], check=True)
            subprocess.run(["clang", "-std=c99", "-O1", "-fsanitize=address,undefined", os.path.join(d, "t.c"),
                            os.path.join(d, "libc.o"), "-o", exe], check=True)
            p = subprocess.run([exe], capture_output=True, text=True)
            self.assertEqual((p.returncode, p.stdout.strip()), (0, "20000"), p.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_what_the_program_would_ask_the_loader_for(self):
        """Compile the badge's source set for a 32-bit microcontroller (ARMv7-M: the nearest target this clang
        has; it has no Xtensa back end) and list the names left undefined. The badge's loader resolves only the
        badge API and a short list of C functions, so anything else here would stop the program from loading.
        This is clang for ARM, not the ESP-IDF's GCC for Xtensa: a proxy."""
        d = tempfile.mkdtemp(prefix="tengu_mcu_")
        try:
            srcs = ["flamingo.c", "fl_screens.c", "fl_ui.c", "fl_link.c", "fl_text.c", "fl_libc.c"]
            paths = [os.path.join(MAIN, s) for s in srcs] + [os.path.join(ROOT, "portable", "c", "cyphercon53.c"),
                                                             os.path.join(BUILD, "keys_table.c")]
            resdir = subprocess.run(["clang", "-print-resource-dir"], capture_output=True, text=True).stdout.strip()
            with open(os.path.join(d, "string.h"), "w") as fh:
                fh.write("#include <stddef.h>\nvoid *memcpy(void *, const void *, size_t);\n"
                         "void *memmove(void *, const void *, size_t);\nvoid *memset(void *, int, size_t);\n"
                         "int memcmp(const void *, const void *, size_t);\nint strcmp(const char *, const char *);\n"
                         "size_t strlen(const char *);\n")
            undefined, defined = set(), set()
            for opt in ("-Os", "-O2", "-Og"):
                for i, path in enumerate(paths):
                    obj = os.path.join(d, "o%d.o" % i)
                    subprocess.run(["clang", "-target", "armv7m-none-eabi", "-ffreestanding", "-nostdinc",
                                    "-isystem", os.path.join(resdir, "include"), "-isystem", d, "-std=c99", "-Wall",
                                    "-Wextra", "-Werror", opt, "-fPIC", "-I", MAIN, "-I", HOST, "-I", TENGU,
                                    "-I", os.path.join(ROOT, "portable", "c"), "-c", path, "-o", obj], check=True)
                    for line in subprocess.run(["nm", obj], capture_output=True, text=True).stdout.split("\n"):
                        parts = line.split()
                        if len(parts) == 2 and parts[0] == "U":
                            undefined.add(parts[1])
                        elif len(parts) == 3 and parts[1] in "TDRBS":
                            defined.add(parts[2])
            need = undefined - defined
            libc = subprocess.run(["nm", os.path.join(d, "o%d.o" % srcs.index("fl_libc.c"))], capture_output=True, text=True)
            self.assertNotIn(" U ", libc.stdout)                            # memmove and memcmp call nothing
            badge_api = {"badge_clear", "badge_fill_rect", "badge_draw_text", "badge_screen_width", "badge_screen_height",
                         "badge_key_pressed", "badge_key_held", "badge_millis", "badge_delay_ms",
                         "badge_ir_version", "badge_ir_send", "badge_ir_recv", "badge_ir_flush"}
            loader_libc = {"memcpy", "memset", "strcmp", "strlen"}          # in the loader's table (see README)
            arm_only = {n for n in need if n.startswith("__aeabi_")}        # ARM's own names for memcpy and friends
            self.assertEqual(need - arm_only - badge_api - loader_libc, set())
            self.assertTrue({"memmove", "memcmp", "app_main"} <= defined)
            self.assertLessEqual(arm_only, {"__aeabi_memcpy", "__aeabi_memcpy4", "__aeabi_memcpy8", "__aeabi_memclr",
                                            "__aeabi_memclr4", "__aeabi_memclr8", "__aeabi_memset", "__aeabi_memset4",
                                            "__aeabi_memset8", "__aeabi_memmove", "__aeabi_memmove4", "__aeabi_memmove8"})
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_badge_sources_also_compile_as_gnu17_and_c23(self):
        """The host build is -std=c99. The ESP-IDF builds components as GNU C17 or newer: front end only, here."""
        srcs = [os.path.join(MAIN, f) for f in sorted(os.listdir(MAIN)) if f.endswith(".c")]
        srcs += [os.path.join(ROOT, "portable", "c", "cyphercon53.c"), os.path.join(BUILD, "keys_table.c")]
        for std in ("gnu17", "gnu2x"):
            p = subprocess.run(["clang", "-std=" + std, "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-I", MAIN,
                                "-I", HOST, "-I", TENGU, "-I", os.path.join(ROOT, "portable", "c")] + srcs,
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, std + "\n" + p.stderr)

    def test_constant_lines_fit_the_screen(self):
        """The runs above check every line they draw. This checks the fixed strings of the lines they did not
        reach: 31 characters of the 10-pixel font and 44 of the 7-pixel font fit beside the 10-pixel margin."""
        text = read_text(os.path.join(MAIN, "fl_screens.c"))
        body = re.findall(r'res_set\(\d, "([^"]*)"\)', text) + re.findall(r'line\(\d, FL_FONT_BODY, "([^"]*)"\)', text)
        body += re.findall(r'confirm_cancel\("([^"]*)"\)', text) + re.findall(r'stop_activity\("([^"]*)"\)', text)
        small = re.findall(r'line\(\d, FL_FONT_SMALL, "([^"]*)"\)', text) + re.findall(r'"([^"]*)"', text.split("ABOUT[PLANS]")[1].split(";")[0])
        for pair in re.findall(r'fl_ui_hint\("([^"]*)",\s*"([^"]*)"\)', text + read_text(os.path.join(MAIN, "flamingo.c"))):
            small += list(pair)
        self.assertGreater(len(body), 30)
        self.assertGreater(len(small), 40)
        self.assertEqual([x for x in body if len(x) > 31], [])
        self.assertEqual([x for x in small if len(x) > 44], [])

    def test_app_layout_matches_its_cmake_list(self):
        text = read_text(os.path.join(MAIN, "CMakeLists.txt"))
        srcs = re.findall(r'"([\w.]+\.c)"', text)
        staged = {"cyphercon53.c", "keys_table.c"}                          # put there by tools/stage.sh
        self.assertEqual(sorted(set(srcs) - staged), sorted(f for f in os.listdir(MAIN) if f.endswith(".c")))
        self.assertIn('"../../../sdk"', text)
        self.assertIn("project_elf(flamingo)", read_text(os.path.join(APP, "CMakeLists.txt")))

    def test_no_names_or_local_paths_in_the_delivered_files(self):
        bad = re.compile("|".join(["/Us" + "ers/", "/ho" + "me/[a-z]", "/private/" + "tmp", "/var/" + "folders",
                                   r"@[a-z0-9-]+\.(com|org|net)\b"]), re.I)
        for base, dirs, files in os.walk(TENGU):
            if os.path.basename(base) == "build":
                dirs[:] = []
                continue
            for f in files:
                text = read_text(os.path.join(base, f))
                self.assertIsNone(bad.search(text), os.path.join(base, f))
        self.assertIsNone(bad.search(read_text(os.path.abspath(__file__))))


def uart_pairs(data, baud=3000):
    """The algorithm of encode() in the firmware patch (rs/src/elf/ir_link.rs), line for line in Python."""
    marks = []
    for byte in data:
        marks += [True] + [(byte >> bit) & 1 == 0 for bit in range(8)] + [False]

    def edge(bit):
        return (bit * 1000000 + baud // 2) // baud

    def run_end(start):
        end = start
        while end < len(marks) and marks[end] == marks[start]:
            end += 1
        return end
    signal, start = [], 0
    while start < len(marks):
        mark_end = run_end(start)
        space_end = run_end(mark_end)
        signal.append((edge(mark_end) - edge(start), edge(space_end) - edge(mark_end)))
        start = space_end
    return signal


class FirmwarePatch(unittest.TestCase):
    def test_pulse_train_algorithm(self):
        """Not the Rust code (nothing here can compile it): its algorithm, transliterated, against the core."""
        import random
        b = Badge(ME, KEYS[ME])
        for i in random.Random(1).sample(range(0x300), 100):               # a badge that met 100 others
            b.on_ir(frame.Frame(1, 0, i).encode())
        dump = bytes(b.on_ir(DUMP_REQ)[0])
        fresh = bytes(stock(1).on_ir(DUMP_REQ)[0])
        for data in (DUMP_REQ, cc.reset_frame(), dump, bytes(range(256)), b"\x55" * 145, b"\x00", b"\xff"):
            pairs = uart_pairs(data)
            flat = [x for p in pairs for x in p]
            self.assertEqual(cc.from_pulses(flat), data)
            self.assertTrue(all(0 < m <= 3000 and 0 < s <= 3000 for m, s in pairs))     # fits the firmware's u16 ticks
            self.assertEqual(sum(flat), (len(data) * 10 * 1000000 + 1500) // 3000)      # no drift over the frame
            ideal = cc.to_pulses(data)                                      # 333 us per bit, last space left out
            self.assertEqual(len(flat) - 1, len(ideal))
            self.assertTrue(all(abs(x - y) <= 4 for x, y in zip(flat, ideal)))
        self.assertEqual(len(uart_pairs(b"\x55" * 145)), 725)               # the most a 145-byte frame can need
        self.assertGreater(len(uart_pairs(dump)), 192)                      # more than the firmware's RMT receive buffer
        self.assertLess(len(uart_pairs(fresh)), 192)                        # ...which a nearly empty dump still fits

    def test_patch_text(self):
        text = read_text(PATCH)
        files = re.findall(r"^diff --git a/(\S+) b/\S+$", text, re.M)
        self.assertEqual(sorted(files), sorted([
            "firmware/rs/src/elf/api.rs", "firmware/rs/src/elf/context.rs", "firmware/rs/src/elf/ir_link.rs",
            "firmware/rs/src/elf/mod.rs", "firmware/rs/src/explorer/mod.rs", "firmware/rs/src/main.rs",
            "firmware/sdk/README.md", "firmware/sdk/badge_ir.h"]))
        header = read_text(os.path.join(TENGU, "badge_ir.h"))
        section = text.split("diff --git a/firmware/sdk/badge_ir.h")[1].split("\ndiff --git")[0]
        added = "\n".join(line[1:] for line in section.split("\n") if line.startswith("+") and not line.startswith("+++"))
        self.assertEqual(added.strip(), header.strip())                     # the header in the patch is ours
        for name in ("badge_ir_version", "badge_ir_send", "badge_ir_recv", "badge_ir_flush"):
            self.assertIn('symbol(c"%s", %s as *const c_void)' % (name, name), text)
            self.assertIn(name + "(", header)

    @unittest.skipUnless(FIRMWARE, "set TENGU_FIRMWARE to the firmware folder of a Badge2026 checkout")
    def test_patch_applies_to_the_checkout_and_stage_script_lays_out_the_app(self):
        d = tempfile.mkdtemp(prefix="tengu_fw_")
        try:
            fw = os.path.join(d, "repo", "firmware")
            for rel in ("rs/src/elf", "rs/src/explorer", "sdk", "apps/hello"):
                shutil.copytree(os.path.join(FIRMWARE, rel), os.path.join(fw, rel))
            shutil.copy(os.path.join(FIRMWARE, "rs/src/main.rs"), os.path.join(fw, "rs/src/main.rs"))
            shutil.copy(os.path.join(FIRMWARE, "Makefile"), os.path.join(fw, "Makefile"))
            p = subprocess.run(["patch", "-p1", "-i", PATCH], cwd=os.path.join(d, "repo"), capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotIn("fuzz", p.stdout)
            api = read_text(os.path.join(fw, "rs/src/elf/api.rs"))
            n = int(re.search(r"const SYMBOL_COUNT: usize = (\d+);", api).group(1))
            table = api.split("static SYMBOLS")[1].split("]);")[0]
            self.assertEqual(n, table.count("symbol(c\"") + 1)              # every entry, and the terminator
            self.assertEqual(table.count("symbol(c\""), 14)
            self.assertEqual(read_text(os.path.join(fw, "sdk/badge_ir.h")), read_text(os.path.join(TENGU, "badge_ir.h")))
            for path, needle in (("rs/src/elf/mod.rs", "mod ir_link;"), ("rs/src/main.rs", "&mut self.keys, &mut self.ir)"),
                                 ("rs/src/explorer/mod.rs", "elf::run(&card_path(&path), d, keys, ir)"),
                                 ("rs/src/elf/context.rs", "pub fn with_ir<R>")):
                self.assertIn(needle, read_text(os.path.join(fw, path)))
            # the stand-in badge.h declares what the firmware's does
            def decls(path):
                text = re.sub(r"/\*.*?\*/", "", read_text(path), flags=re.S)
                return sorted(" ".join(x.split()) for x in re.findall(r"^(?:#define .*|[a-z].*\);)$", text, re.M))
            self.assertEqual(decls(os.path.join(HOST, "badge.h")), decls(os.path.join(FIRMWARE, "sdk/badge.h")))
            # stage the app the way the README says
            p = subprocess.run(["sh", os.path.join(TENGU, "tools", "stage.sh"), fw], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            main = os.path.join(fw, "apps", "flamingo", "main")
            srcs = re.findall(r'"([\w.]+\.c)"', read_text(os.path.join(main, "CMakeLists.txt")))
            self.assertEqual(sorted(srcs), sorted(f for f in os.listdir(main) if f.endswith(".c")))
            self.assertEqual(read_text(os.path.join(main, "cyphercon53.c")),
                             read_text(os.path.join(ROOT, "portable", "c", "cyphercon53.c")))
            self.assertEqual(read_text(os.path.join(main, "keys_table.c")), read_text(os.path.join(BUILD, "keys_table.c")))
            hello = sorted(os.listdir(os.path.join(fw, "apps", "hello")))
            self.assertEqual(sorted(x for x in os.listdir(os.path.join(fw, "apps", "flamingo"))), hello)
            self.assertEqual(sorted(x for x in os.listdir(os.path.join(fw, "apps", "hello", "main")) if not x.endswith(".c")),
                             sorted(x for x in os.listdir(main) if not x.endswith((".c", ".h"))))
            # and the staged sources build and run on the host exactly as the ones in this tree
            exe = os.path.join(d, "staged_host")
            # the app sources see the firmware's own badge.h here, not the stand-in
            subprocess.run(["clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O1", "-D_POSIX_C_SOURCE=200809L",
                            "-I", os.path.join(fw, "sdk"), "-I", main, "-o", exe,
                            os.path.join(HOST, "badge_host.c")] +
                           [os.path.join(main, s) for s in srcs if s != "fl_libc.c"], check=True)
            b = stock(40)
            r = run(go_to(READ) + ["press A", "until credits 41"], [b], True, exe)
            self.assertEqual((r.code, r.air.frames()), (0, [DUMP_REQ]))
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
