#!/usr/bin/env python3
"""lockstep: run one vending server (published, flagged or a generated copy) so that it can be compared byte for
byte with another one.

    python3 harness/lockstep.py noflags  FIRST COUNT [JOBS]   published file vs flagged file with no flags
    python3 harness/lockstep.py variants FIRST COUNT [JOBS]   server_variant() copy vs flagged file with the matching
                                                              flags: the 24 matrix rows and 8 further prices
    python3 harness/lockstep.py oneflag  FIRST COUNT [JOBS]   published file vs flagged file with one flag: how many
                                                              sessions each flag changes (it should not be 0)

For noflags, LOCKSTEP_KEYS=path uses another key file and LOCKSTEP_DT=seconds another read timeout (default 0.1);
LOCKSTEP_REAL_RAND=1 leaves perl's own rand() in place, seeded with srand(seed).

FIRST and COUNT select the seeds FIRST .. FIRST+COUNT-1. A seed fixes one session: 6 to 12 episodes of a scripted
device in the socket (honest or misbehaving in one of 21 ways), keypad presses, removals mid-sale, faults on the
controller link and bytes from the display computer.

The server is not edited. liblockstep/Lockstep.pm gives it a virtual clock and a pinned rand(), and
liblockstep/Device/SerialPort.pm turns every serial read and write into one synchronous request to this driver,
which answers from the emulated controller board (proto/vendo_ctrl.py). Two servers given the same seed therefore
see the same world for as long as they behave the same, and everything observable can be compared exactly:
exit status, stdout, stderr, the bytes written to each port, a hash of every request with its virtual time and
the number of rand() calls so far, the database rows and the dispense list. No real serial port is opened.
"""
import collections
import functools
import hashlib
import itertools
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.dirname(HERE)
sys.path.insert(0, ANALYSIS)
sys.path.insert(0, HERE)

from sim import FLAGGED, UPSTREAM  # noqa: E402

PUBLISHED = os.path.join(UPSTREAM, "Vendo_server.pl")
HARNESS_LIB = os.path.join(HERE, "lib")
LOCKSTEP_LIB = os.path.join(HERE, "liblockstep")


def flagged_offset():
    """Number of lines the flagged file adds in front of the published one (perl's messages name line N + this)."""
    with open(FLAGGED, encoding="latin-1", newline="") as fh:
        return fh.read().split("\n").index("# [flags] end of added block") + 1


from proto import frame, speck  # noqa: E402
from proto.dump import Dump, spend_confirm_plain  # noqa: E402
from proto.vendo_ctrl import VendoController  # noqa: E402

CODES = {"998001": 1, "ED209": 2, "42": 3, "2125554240": 4, "5558632": 5, "3119362364": 6, "5663": 7, "CHEE5E": 8,
         "53203": 9, "2": 10, "8675309": 11, "BEE5": 12, "44556767103": 13, "DEADBEEF": 14, "CHE55": 15,
         "127001": 16, "3125550690": 17, "1": 18, "9": 19, "C2": 20, "2600": 21, "007": 22, "AE35": 23, "6387": 24,
         "5912535122535": 25, "75": 26, "4152739164": 27, "80": 28, "2375345200": 29, "47688283": 30, "101": 31,
         "7446": 32, "1337": 33, "A310D8D410": 34, "U4A102BC10E": 35, "A473D10D1C": 36, "1086710A20U": 37,
         "101234CDEF": 38}
KEYPAD = "0123456789ABCDEFGHU"


def load_keys(path):
    keys = {}
    for line in open(path):
        line = re.sub(r"\s+", "", line)
        if not line or line.startswith("#"):
            continue
        a, b = line.split(",")[:2]
        keys[int(a)] = bytes.fromhex(b)
    return keys


KEYS = load_keys(os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt"))
NOKEY_IDS = [i for i in range(0x300) if i not in KEYS]
NL_IDS = [i for i in (0x000A, 0x010A, 0x020A, 0x0A00 & 0x2FF) if i in KEYS]


def bitmap_random(rng, n):
    bits = rng.sample(range(768), n)
    b = bytearray(96)
    for i in bits:
        b[i >> 3] |= 1 << (i & 7)
    return bytes(b)


class RBadge:
    """Scripted thing in the socket. It knows the key of its id (if there is one) and misbehaves on purpose."""

    def __init__(self, rng, red_bias=False):
        self.rng = rng
        r = rng.random()
        if r < 0.08 and NOKEY_IDS:
            self.id = rng.choice(NOKEY_IDS)
        elif r < 0.16 and NL_IDS:
            self.id = rng.choice(NL_IDS)
        else:
            self.id = rng.choice(sorted(KEYS))
        self.key = KEYS.get(self.id)
        self.cnt = rng.choice([0, 1, 5, 40, 100, 300, 300, 767, 768, 768]) if not red_bias else rng.choice([0, 1, 100, 767, 768, 768])
        self.spent = rng.choice([0, 0, 0, 0, 0, 1, 1, self.cnt, self.cnt + 1, 0xFFFF, 0xF000, 0xF001, rng.randrange(0x10000)]) & 0xFFFF
        self.bitmap = bitmap_random(rng, self.cnt)
        self.flags = rng.choice([0x01, 0x01, 0x21, 0x11, 0x81, 0x91, 0x09, 0x29, 0x00, rng.randrange(256)])
        self.status = rng.choice([0x01, 0x01, 0x01, 0x00, 0x03, 0x0A])
        self.egg_from = rng.choice([0, 0x0123, 0x000A, rng.randrange(0x300)])
        self.extra = {k: rng.randrange(v) for k, v in (("sick_from", 0x10000), ("clicks", 1 << 24), ("sleep_time", 1 << 24),
                      ("active_time", 1 << 24), ("hyper_time", 1 << 24), ("prego_time", 1 << 24), ("died", 0x10000),
                      ("ate", 0x10000), ("pooped", 0x10000), ("knocked_up", 0x10000), ("quest_id", 0x10000),
                      ("food", 256), ("poop", 256), ("state", 0x10000))}
        self.once = 0
        self.dump_modes = [rng.choices(["ok", "silent", "ck0a", "raw", "shortraw", "badtype", "once0a"],
                                       [70, 5, 8, 5, 4, 3, 5])[0] for _ in range(40)]
        modes = ["honest", "nodeduct", "once_same_hi", "once_same_lo", "once_same_both", "silent", "garbage",
                 "wrong_vonce", "wrong_credit", "wrong_id", "bad_sum", "ck0a", "status0a", "deduct_plus1",
                 "gain_seen", "lose_seen", "swap_id", "set_767_ffff", "set_0_1", "raw", "rawhdr"]
        weights = [40, 8, 4, 4, 3, 3, 3, 2, 2, 2, 2, 6, 6, 4, 6, 3, 5, 5, 4, 3, 3]
        if red_bias:
            weights[0] = 60
            weights[1] = 20
        self.spend_modes = [rng.choices(modes, weights)[0] for _ in range(20)]
        self.scans = 0
        self.spends = 0
        self.ctrl = None

    def _f(self, t, data, status=None, bid=None):
        return frame.Frame(self.status if status is None else status, t, self.id if bid is None else bid, data).encode()

    def _dump(self, force_ck=None):
        d = Dump(flags=self.flags, spent=self.spent & 0xFFFF, egg_from=self.egg_from, bitmap=self.bitmap,
                 once=self.once, **self.extra)
        raw = self._f(frame.T_DUMP, d.encode())
        if force_ck is not None:
            for c in range(256):
                d.clicks = (d.clicks & 0xFFFF00) | c
                raw = self._f(frame.T_DUMP, d.encode())
                if raw[-1] == force_ck:
                    break
        return raw

    def on_ir(self, raw):
        rng = self.rng
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.badge_id != frame.VENDO_ID:
            return []
        if f.type == frame.T_DUMP_REQ:
            mode = self.dump_modes[self.scans % len(self.dump_modes)]
            self.scans += 1
            self.once = rng.randrange(1, 0x10000)
            if mode == "once0a":
                self.once = (self.once & 0xFF00) | 0x0A
            if mode == "silent":
                return []
            if mode == "ck0a":
                return [self._dump(force_ck=0x0A)]
            if mode == "raw":          # straight into the controller's buffer: right size, random content
                self.ctrl.ir_buffer = bytes(rng.randrange(256) for _ in range(145))
                return []
            if mode == "shortraw":
                self.ctrl.ir_buffer = b"Smash?" + bytes(rng.randrange(256) for _ in range(rng.randrange(0, 60)))
                return []
            if mode == "badtype":      # right size and header, type 8
                body = b"Smash?" + bytes([self.status, 0x08, self.id >> 8, self.id & 0xFF]) + bytes(134)
                self.ctrl.ir_buffer = body + bytes([(-sum(body)) & 0xFF])
                return []
            return [self._dump()]
        if f.type == frame.T_SPEND:
            mode = self.spend_modes[self.spends % len(self.spend_modes)]
            self.spends += 1
            if mode == "silent":
                return []
            if mode == "raw":
                self.ctrl.ir_buffer = bytes(rng.randrange(256) for _ in range(21))
                return []
            if mode == "rawhdr":
                self.ctrl.ir_buffer = b"Smash?" + bytes([self.status, rng.choice([4, 4, 2, 8]), self.id >> 8, self.id & 0xFF]) + \
                    bytes(rng.randrange(256) for _ in range(11))
                return []
            if mode == "garbage" or not self.key:
                return [self._f(frame.T_CONFIRM, bytes(rng.randrange(256) for _ in range(10)))]
            p = speck.decrypt(self.key, f.data)
            want = (p[4] << 8) | p[5]
            vonce = bytes(p[6:9])
            new_once = self.once ^ 0x5A5A
            if mode == "once_same_hi":
                new_once = (self.once & 0xFF00) | ((self.once ^ 0x5A) & 0xFF)
            elif mode == "once_same_lo":
                new_once = ((self.once ^ 0x5A00) & 0xFF00) | (self.once & 0xFF)
            elif mode == "once_same_both":
                new_once = self.once
            bid, credit = self.id, want
            if mode == "wrong_vonce":
                vonce = bytes([vonce[0] ^ 1, vonce[1], vonce[2]])
            elif mode == "wrong_credit":
                credit = (want + 1) & 0xFFFF
            elif mode == "wrong_id":
                bid = self.id ^ 1
            plain = spend_confirm_plain(bid, vonce, credit, new_once)
            if mode == "bad_sum":
                plain = plain[:-1] + bytes([plain[-1] ^ 0x55])
            status = None
            if mode == "status0a":
                status = 0x0A
            reply = self._f(frame.T_CONFIRM, speck.encrypt(self.key, plain), status=status)
            if mode == "ck0a":
                for n in range(0x10000):
                    cand = (new_once + n * 257) & 0xFFFF
                    if (cand >> 8) == (self.once >> 8) or (cand & 0xFF) == (self.once & 0xFF):
                        continue
                    r = self._f(frame.T_CONFIRM, speck.encrypt(self.key, spend_confirm_plain(bid, vonce, credit, cand)))
                    if r[-1] == 0x0A:
                        reply = r
                        break
            # bookkeeping seen by the rescan
            if mode in ("honest", "once_same_hi", "once_same_lo", "once_same_both", "ck0a", "status0a", "gain_seen",
                        "lose_seen", "swap_id"):
                self.spent = (self.spent + want) & 0xFFFF
            if mode == "deduct_plus1":
                self.spent = (self.spent + want + 1) & 0xFFFF
            if mode == "gain_seen" and self.cnt < 768:
                self.cnt += 1
                self.bitmap = bitmap_random(rng, self.cnt)
            if mode == "lose_seen" and self.cnt > 0:
                self.cnt -= 1
                self.bitmap = bitmap_random(rng, self.cnt)
            if mode == "swap_id":
                self.id = rng.choice(sorted(KEYS))
                self.key = KEYS[self.id]
            if mode == "set_767_ffff":
                self.cnt, self.spent = 767, 0xFFFF
                self.bitmap = bitmap_random(rng, self.cnt)
            if mode == "set_0_1":
                self.cnt, self.spent = 0, 1
                self.bitmap = bitmap_random(rng, self.cnt)
            return [reply]
        return []


class Step:
    """Fires its action when the condition holds (checked before every request the server makes)."""

    def __init__(self, action, t=None, rpc=None, ir=None, extra_rpc=0, timeout=90.0, name=""):
        self.action, self.t, self.rpc, self.ir, self.extra_rpc, self.timeout, self.name = action, t, rpc, ir, extra_rpc, timeout, name
        self.hit_rpc = None

    def arm(self, w):
        self.t0, self.n0 = w.T, w.nrpc
        self.ir0 = dict(w.ir_count)

    def ready(self, w):
        if w.T >= self.t0 + self.timeout:
            return True
        if self.t is not None:
            return w.T >= self.t0 + self.t
        if self.rpc is not None:
            return w.nrpc >= self.n0 + self.rpc
        ftype, k = self.ir
        if self.hit_rpc is None and w.ir_count[ftype] >= self.ir0.get(ftype, 0) + k:
            self.hit_rpc = w.nrpc
        return self.hit_rpc is not None and w.nrpc >= self.hit_rpc + self.extra_rpc


class World:
    def __init__(self, steps, fault_rng):
        self.ctrl = VendoController()
        self.ctrl.ir_tx = self._ir_tx
        self.socketed = None
        self.out = [bytearray(), bytearray()]
        self.tx = [bytearray(), bytearray()]
        self.h = hashlib.sha256()
        self.nrpc = 0
        self.T = 0.0
        self.ir_count = collections.Counter()
        self.steps = list(steps)
        self.step_i = 0
        self.ended = False
        self.fault = None          # [kind, remaining]
        self.fault_rng = fault_rng
        self.rand_calls = 0
        self.fired = []
        self.ir_log = []

    def _ir_tx(self, raw):
        self.ir_count[raw[7]] += 1
        self.ir_log.append(("v>b", bytes(raw)))
        if self.socketed is None:
            return []
        replies = [bytes(r) for r in (self.socketed.on_ir(raw) or [])]
        for r in replies:
            self.ir_log.append(("b>v", r))
        return replies

    # actions
    def insert(self, badge):
        badge.ctrl = self.ctrl
        self.socketed = badge
        self.ctrl.badge_present = True

    def remove(self):
        self.socketed = None
        self.ctrl.badge_present = False

    def press(self, text):
        self.ctrl.press(text)

    def whixr(self, data):
        self.out[1] += data

    def set_fault(self, kind, n):
        self.fault = [kind, n]

    def end(self):
        self.ended = True

    def handle(self, msg):
        op, port = chr(msg[0]), msg[1]
        (self.T,) = struct.unpack(">d", msg[2:10])
        (self.rand_calls,) = struct.unpack(">I", msg[10:14])
        data = msg[14:]
        if self.step_i == 0 and self.nrpc == 0 and self.steps:
            self.steps[0].arm(self)
        while self.step_i < len(self.steps) and self.steps[self.step_i].ready(self):
            st = self.steps[self.step_i]
            self.fired.append((st.name, round(self.T, 3), self.nrpc))
            st.action(self)
            self.step_i += 1
            if self.step_i < len(self.steps):
                self.steps[self.step_i].arm(self)
        self.nrpc += 1
        self.h.update(msg)
        if self.ended:
            return b"\x01"
        if op == "W":
            self.tx[port] += data
            if port == 0:
                out = self.ctrl.feed(bytes(data))
                if self.fault and out:
                    kind = self.fault[0]
                    self.fault[1] -= 1
                    if self.fault[1] <= 0:
                        self.fault = None
                    if kind == "drop":
                        out = b""
                    elif kind == "error":
                        out = b"Error\r\n"
                    elif kind == "garbage":
                        out = bytes(self.fault_rng.randrange(256) for _ in range(self.fault_rng.randrange(1, 12)))
                    elif kind == "trunc":
                        out = out[:max(1, len(out) // 2)]
                    elif kind == "nl":
                        out = b"\n" + out
                self.out[0] += out
            return b"\x00"
        if op == "R":
            (n,) = struct.unpack(">I", data)
            got = bytes(self.out[port][:n])
            del self.out[port][:n]
            return b"\x00" + got
        return b"\x00"      # O (open), S (sleep)


# ---- scenarios ------------------------------------------------------------------------------------------
def pick_code(rng, red_bias):
    r = rng.random()
    if r < (0.55 if red_bias else 0.22):
        return "1337"
    if r < 0.68:
        return rng.choice(["5663", "1", "9", "2", "42", "80", "007", "CHEE5E", "53203"])     # cheap items
    if r < 0.82:
        return rng.choice(sorted(CODES))
    if r < 0.86:
        return rng.choice(["47688283", "A310D8D410", "U4A102BC10E", "A473D10D1C", "1086710A20U", "101234CDEF"])
    if r < 0.90:
        return ""
    return "".join(rng.choice(KEYPAD) for _ in range(rng.randrange(1, 9)))


def whixr_bytes(rng):
    if rng.random() < 0.08:        # these two make the published purge at line 747 fail for ever; keep them rare
        return rng.choice([b"junk\nVendo:\x01\n", b"\n\n\nVendo:\x02\n"])
    return rng.choice([b"Vendo:\x01\n", b"Vendo:\x02\n", b"Vendo:\x0a\n", b"Vendo:\x03\n",
                       b"Vendo:\x01\nVendo:\x02\n", b"Vendo:", b"\x01\n", bytes(rng.randrange(256) for _ in range(30)),
                       b"Vendo:\x02\nabc", b"x" * 25 + b"Vendo:\x01\n"])


def make_scenario(seed, red_bias=False):
    rng = random.Random(seed)
    steps = []

    def add(name, action, **kw):
        steps.append(Step(action, name=name, **kw))

    n_ep = rng.randrange(6, 13)
    for ep in range(n_ep):
        kind = rng.choices(["buy", "nobadge", "partial", "midremove", "fault", "whixr"], [45, 8, 8, 20, 9, 10])[0]
        badge = RBadge(random.Random(rng.randrange(1 << 30)), red_bias)
        if kind == "nobadge":
            code = pick_code(rng, red_bias)
            add("press(nobadge) " + code, lambda w, c=code: w.press(c + "Z"), t=rng.choice([0.3, 1.0, 2.5]))
            add("idle", lambda w: None, t=rng.choice([1.0, 4.0, 9.0]))
            continue
        add("insert id=%04X cnt=%d spent=%d" % (badge.id, badge.cnt, badge.spent), lambda w, b=badge: w.insert(b),
            t=rng.choice([0.2, 0.5, 2.0]))
        if kind == "partial":
            code = pick_code(rng, red_bias) or "12"
            cut = rng.randrange(1, len(code) + 1)
            add("press(partial) " + code[:cut], lambda w, c=code[:cut]: w.press(c), t=rng.choice([1.5, 4.0, 8.0]))
            if rng.random() < 0.5:
                add("press(rest) " + code[cut:], lambda w, c=code[cut:]: w.press(c + "Z"), t=rng.choice([1.0, 19.5, 20.5, 22.0]))
                add("idle", lambda w: None, t=8.0)
            else:
                add("idle(keypad timeout)", lambda w: None, t=rng.choice([19.0, 21.0, 25.0]))
        elif kind == "midremove":
            code = pick_code(rng, red_bias) if rng.random() < 0.3 else rng.choice(["1337", "5663", "1", "42", "9"])
            add("press " + code, lambda w, c=code: w.press(c + "Z"), t=rng.choice([1.5, 4.0, 8.0]))
            if rng.random() < 0.5:
                add("remove(after spend)", lambda w: w.remove(), ir=(frame.T_SPEND, 1), extra_rpc=rng.randrange(0, 80), timeout=15.0)
            else:
                add("remove(after rescan request)", lambda w: w.remove(), ir=(frame.T_DUMP_REQ, 1),
                    extra_rpc=rng.randrange(0, 400), timeout=15.0)
            if rng.random() < 0.4:
                add("reinsert", lambda w, b=badge: w.insert(b), rpc=rng.randrange(1, 300))
            add("idle", lambda w: None, t=rng.choice([2.0, 6.0]))
        else:
            if kind == "fault":
                add("fault", lambda w, k=rng.choice(["drop", "error", "garbage", "trunc", "nl"]), n=rng.randrange(1, 6): w.set_fault(k, n),
                    rpc=rng.randrange(1, 3000), timeout=30.0)
            for _ in range(rng.randrange(1, 4)):
                code = pick_code(rng, red_bias)
                add("press " + code, lambda w, c=code: w.press(c + "Z"), t=rng.choice([0.3, 1.5, 4.0, 8.0, 45.0]))
                if kind == "whixr" or rng.random() < 0.15:
                    add("whixr", lambda w, d=whixr_bytes(rng): w.whixr(d), rpc=rng.randrange(1, 1500), timeout=20.0)
                if kind == "fault" and rng.random() < 0.5:
                    add("fault", lambda w, k=rng.choice(["drop", "error", "garbage", "trunc", "nl"]), n=rng.randrange(1, 4): w.set_fault(k, n),
                        ir=(frame.T_SPEND, 1), extra_rpc=rng.randrange(0, 200), timeout=10.0)
        if rng.random() < 0.85:
            add("remove", lambda w: w.remove(), t=rng.choice([2.0, 6.0, 12.0]))
        add("idle", lambda w: None, t=rng.choice([0.5, 2.0, 5.0]))
    add("end", lambda w: w.end(), t=3.0)
    return steps


# ---- running ---------------------------------------------------------------------------------------------
def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        part = conn.recv(n - len(buf))
        if not part:
            return None
        buf += part
    return buf


def dump_db(path):
    con = sqlite3.connect(path)
    out = []
    try:
        for table, cols in (("badge_data", "*"), ("spending", "id, typeof(id), item, typeof(item), cost, typeof(cost)"),
                            ("eggs", "id, typeof(id), count, typeof(count)")):
            out.append((table, con.execute("select %s from %s order by rowid" % (cols, table)).fetchall()))
        out.append(("types", con.execute("select group_concat(distinct typeof(credits)), group_concat(distinct typeof(interaction_cnt)), "
                                         "group_concat(distinct typeof(spent)) from badge_data").fetchall()))
    finally:
        con.close()
    return out


def normalise_err(text, server, offset):
    text = text.replace(server, "SERVER")
    if offset:
        text = re.sub(r"(SERVER line )(\d+)", lambda m: m.group(1) + str(int(m.group(2)) - offset), text)
    return text


def run_server(server, args, seed, steps, keys_path=None, dt="0.1", keep=False, offset=0, max_rpc=3_000_000):
    """Run one server through the scenario. Returns a dict of everything observable.
    offset: subtracted from the line numbers in perl's own messages (flagged_offset() for the flagged file)."""
    d = tempfile.mkdtemp(prefix="lockstep_")
    try:
        db = os.path.join(d, "cyphercon2022.db")
        shutil.copy(os.path.join(UPSTREAM, "cyphercon2022.db"), db)
        kp = os.path.join(d, "keys.txt")
        shutil.copy(keys_path or os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt"), kp)
        sp = os.path.join(d, "s")
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ls.bind(sp)
        ls.listen(1)
        env = dict(os.environ, HARNESS_DIR=d, HARNESS_DB=db, HARNESS_KEYS=kp, LOCKSTEP_SOCK=sp, LOCKSTEP_SEED=str(seed),
                   LOCKSTEP_DT=dt, PERL_HASH_SEED="0", PERL_PERTURB_KEYS="0")
        fo, fe = open(os.path.join(d, "out"), "wb"), open(os.path.join(d, "err"), "wb")
        proc = subprocess.Popen(["perl", "-I", LOCKSTEP_LIB, "-I", HARNESS_LIB, "-MHarnessShim", "-MLockstep",
                                 server] + list(args), cwd=d, env=env, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL)
        w = World(steps, random.Random(seed ^ 0x5EED))
        ls.settimeout(0.2)
        conn = None
        while conn is None:
            try:
                conn, _ = ls.accept()
            except socket.timeout:
                if proc.poll() is not None:
                    break
        overrun = False
        if conn is not None:
            conn.settimeout(60)
            while True:
                hdr = recv_exact(conn, 4)
                if hdr is None:
                    break
                msg = recv_exact(conn, struct.unpack(">I", hdr)[0])
                if msg is None:
                    break
                rep = w.handle(msg)
                if w.nrpc > max_rpc:
                    overrun = True
                    rep = b"\x01"
                conn.sendall(struct.pack(">I", len(rep)) + rep)
            conn.close()
        rc = proc.wait(30)
        fo.close()
        fe.close()
        ls.close()
        out = open(os.path.join(d, "out"), "rb").read().decode("latin-1")
        err = open(os.path.join(d, "err"), "rb").read().decode("latin-1")
        res = {
            "rc": rc, "stdout": "".join(l for l in out.splitlines(True) if not l.startswith("Flags: ")),
            "flags_line": [l for l in out.splitlines() if l.startswith("Flags: ")],
            "stderr": normalise_err(err, server, offset), "tx_vendo": bytes(w.tx[0]), "tx_display": bytes(w.tx[1]),
            "transcript": w.h.hexdigest(), "nrpc": w.nrpc, "T": w.T, "rand_calls": w.rand_calls, "db": dump_db(db),
            "dispensed": list(w.ctrl.dispensed), "steps_fired": len(w.fired), "steps": len(w.steps), "overrun": overrun,
            "fired": w.fired,
        }
        return res
    finally:
        if not keep:
            shutil.rmtree(d, ignore_errors=True)


COMPARE = ("rc", "stdout", "stderr", "tx_vendo", "tx_display", "transcript", "nrpc", "T", "rand_calls", "db", "dispensed")


def diff_keys(a, b, keys=COMPARE):
    return [k for k in keys if a[k] != b[k]]


LOG_MARKS = ["Vend the LOOT", "Insuffcient credits", "invalid entry", "Dump failed", "Packet ERROR checksum wrong",
             "Packet ERROR badge ID wrong", "Packet ERROR vendo ONCE wrong", "Packet ERROR credits requeted wrong",
             "Packet ERROR badge ONCE matched", "Error credits not reduced", "Warning cyrpto error detected",
             "Warning dump error detected", "Error detected in wait for crypto", "Error detected in scan",
             "Warning bad packet detected", "Warning error detected on dispense", "Whixr buffer", "sending clear egg",
             "sending start quest", "rescan badge and verify", "Warning packet length incorrect",
             "Warning error on Smash", "Warning packet type incorrect", "Error key for badge", "fix-rescan-id"]


def marks(res):
    c = collections.Counter()
    for m in LOG_MARKS:
        n = res["stdout"].count(m)
        if n:
            c[m] += n
    if res["rc"] != 0:
        c["exit status %d" % res["rc"]] += 1
    if res["stderr"].strip():
        c["stderr not empty"] += 1
        for line in res["stderr"].splitlines():
            c["stderr: " + re.sub(r"\d+", "N", line)[:90]] += 1
    c["dispense commands"] += len(res["dispensed"])
    if res["steps_fired"] != res["steps"]:
        c["scenario cut short (server exited)"] += 1
    return c


# ---- pairs of servers ------------------------------------------------------------------------------------
ONE_FLAG = (["--no-credit-gate"], ["--red-price=4096"], ["--red-price=30"], ["--unsigned"], ["--postcheck=spent"],
            ["--postcheck=none"], ["--fix-missing-key"], ["--fix-newline-regex"], ["--fix-notonce-and"], ["--fix-rescan-id"],
            ["--fix-rescan-seen"])


def variant_combos():
    """Arguments of attacks.server_variant(): the 24 rows of the matrix, then 8 further prices."""
    combos = [dict(gate=g, red_cost=p, wrap16=w, postcheck=pc) for pc, w, p, g in
              itertools.product(("credits", "spent", "none"), (False, True), (65536, 4096), (True, False))]
    combos += [dict(gate=g, red_cost=p, wrap16=w, postcheck=pc) for (g, p, w, pc) in
               [(False, 1, False, "credits"), (True, 255, True, "spent"), (False, 256, True, "none"),
                (True, 65535, True, "credits"), (False, 65537, False, "spent"), (False, 100000, True, "spent"),
                (True, 768, False, "credits"), (False, 4097, True, "credits")]]
    return combos


def pair_noflags(seed, keys_path=None, dt="0.1"):
    """The published file and the flagged file with no flags, same seed.
    Returns (seed, fields that differ, what the published run reached, its number of serial requests, Flags line)."""
    red = seed % 3 == 0
    a = run_server(PUBLISHED, [], seed, make_scenario(seed, red_bias=red), keys_path=keys_path, dt=dt)
    b = run_server(FLAGGED, [], seed, make_scenario(seed, red_bias=red), keys_path=keys_path, dt=dt, offset=flagged_offset())
    return seed, diff_keys(a, b), dict(marks(a)), a["nrpc"], b["flags_line"]


def pair_variant(job):
    """job = (server_variant() arguments, path of that generated copy, seed): the copy and the flagged file with
    the matching flags. The copy is written by the caller (attacks.server_variant(**v)); workers only read it.
    Returns (arguments as JSON, seed, fields that differ, what the copy's run reached, its number of serial requests)."""
    import attacks
    v, path, seed = job
    red = seed % 4 != 0
    a = run_server(path, [], seed, make_scenario(seed, red_bias=red))
    b = run_server(FLAGGED, attacks.variant_flags(**v), seed, make_scenario(seed, red_bias=red), offset=flagged_offset())
    return json.dumps(v, sort_keys=True), seed, diff_keys(a, b), dict(marks(a)), a["nrpc"]


def pair_oneflag(job):
    """job = (flags, seed): the published file and the flagged file with these flags.
    Returns (flags as text, seed, fields that differ)."""
    flags, seed = job
    red = seed % 3 == 0
    a = run_server(PUBLISHED, [], seed, make_scenario(seed, red_bias=red))
    b = run_server(FLAGGED, list(flags), seed, make_scenario(seed, red_bias=red), offset=flagged_offset())
    return " ".join(flags), seed, diff_keys(a, b)


def main(argv):
    import multiprocessing
    mode, first, count = argv[0], int(argv[1]), int(argv[2])
    pool = multiprocessing.Pool(int(argv[3]) if len(argv) > 3 else 6)
    seeds = range(first, first + count)
    total, bad = collections.Counter(), 0
    if mode == "noflags":
        requests = 0
        pair = functools.partial(pair_noflags, keys_path=os.environ.get("LOCKSTEP_KEYS") or None, dt=os.environ.get("LOCKSTEP_DT", "0.1"))
        for seed, d, m, nrpc, flags_line in pool.imap_unordered(pair, seeds, chunksize=4):
            requests += nrpc
            total.update(m)
            if d or flags_line != ["Flags: none (published behaviour)"]:
                bad += 1
                print("  DIFF seed %d: %s %s" % (seed, d, flags_line))
        print("noflags: %d sessions (seeds %d..%d), %d serial requests in the published runs" % (count, first, first + count - 1, requests))
        print("sessions where published and flagged differ in any of %s: %d" % (", ".join(COMPARE), bad))
    elif mode == "variants":
        import attacks
        combos = variant_combos()
        todo = []
        for v in combos:
            path = attacks.server_variant(**v)          # written once, here, before any worker reads it
            todo += [(v, path, s) for s in seeds]
        per = collections.defaultdict(lambda: [0, 0, collections.Counter()])
        for key, seed, d, m, nrpc in pool.imap_unordered(pair_variant, todo, chunksize=4):
            per[key][0] += 1
            per[key][2].update(m)
            total.update(m)
            if d:
                per[key][1] += 1
                bad += 1
                print("  DIFF %s seed %d: %s" % (key, seed, d))
        print("variants: %d combinations x %d seeds (%d..%d)" % (len(combos), count, first, first + count - 1))
        for v in combos:
            n, differ, m = per[json.dumps(v, sort_keys=True)]
            print("  %-62s sessions=%d differ=%d vends=%d refused after the rescan=%d" % (
                " ".join(attacks.variant_flags(**v)) or "(no flags)", n, differ, m["dispense commands"], m["Error credits not reduced"]))
        print("sessions that differ: %d" % bad)
    elif mode == "oneflag":
        per = collections.Counter()
        for name, seed, d in pool.imap_unordered(pair_oneflag, [(f, s) for f in ONE_FLAG for s in seeds], chunksize=4):
            per[name] += 1 if d else 0
        print("published vs flagged with one flag, seeds %d..%d: sessions that differ" % (first, first + count - 1))
        for f in ONE_FLAG:
            print("  %-22s %d of %d" % (" ".join(f), per[" ".join(f)], count))
            bad += 1 if per[" ".join(f)] == 0 else 0
        print("flags that changed nothing: %d" % bad)
    else:
        raise SystemExit(__doc__)
    if total:
        print("what the sessions reached (counts over the first server of each pair):")
        for k, n in sorted(total.items(), key=lambda kv: -kv[1]):
            print("  %7d  %s" % (n, k))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
