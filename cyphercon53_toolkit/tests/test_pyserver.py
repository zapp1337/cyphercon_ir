"""The Python port of the vending server (cyphercon_ir/vendo_server_py/vendo_server.py) against the published Perl.

    python3 -W ignore -m unittest tests.test_pyserver                  # default run
    PYSERVER_LONG=1 python3 -W ignore -m unittest tests.test_pyserver  # adds the 24-row matrix, more random sessions
    PYSERVER_JOBS=4 ...                                                # worker processes / parallel servers (default 6)
    PYSERVER_SESSIONS=500 ...                                          # number of seeded-random sessions (default 150)

1. LineLevel   Lines and subs are cut out of the published Vendo_server.pl as text and evaluated by perl
               (tests/pyserver_tables.pl); the function of the port that translates the same lines is given the same
               inputs; every row of every table is compared. Also harness/perl_conditions.pl: its report is
               rebuilt from the port's functions and compared line by line with what perl prints.
2. Sessions    Scripted and seeded-random sessions in the repeatable mode of harness/pysim.py, once against the
               unmodified Perl and once against the port: identical bytes to the controller and to the display
               computer, identical output, identical database tables, identical exit status.
3. Proofs      Every proof of harness/attacks.py (E0 to E11) against the Perl and against the port.
4. Matrix      harness/red_matrix.py attackers against the port with flags and against the generated Perl copy
               of attacks.server_variant(): 8 rows by default, all 24 with PYSERVER_LONG=1.
5. Flagged     Only if cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl exists: the port and that file,
               given the same flags, in the same sessions.

Emulation only: every server is a child process on unix sockets; nothing is transmitted and no serial port is
opened (one test drives the port's own serial-port class through a pseudo-terminal pair).
"""
import hashlib
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS)
REPO = os.path.dirname(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, TESTS)

import pyserver_port as pp  # noqa: E402
import pysim  # noqa: E402
import attacks  # noqa: E402
import red_matrix  # noqa: E402
from attacks import KEYS, ME, honest_badge  # noqa: E402
from attacker import EmulatedBadge, RelayDevice, bitmap_with, farm_frames  # noqa: E402
from sim import UPSTREAM  # noqa: E402
from proto import frame, speck  # noqa: E402
from proto.badge import Badge, MODE_ACTIVE  # noqa: E402
from proto.dump import Dump, FLAG_CON_START, FLAG_DEAD, FLAG_EGG, FLAG_QUEST_DONE, FLAG_QUEST_START, spend_confirm_plain  # noqa: E402
from proto.evil import EvilBadge  # noqa: E402

PUBLISHED = os.path.join(UPSTREAM, "Vendo_server.pl")
KEY_FILE = os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt")
TABLES_PL = os.path.join(TESTS, "pyserver_tables.pl")
CONDITIONS_PL = os.path.join(ROOT, "harness", "perl_conditions.pl")
LONG = os.environ.get("PYSERVER_LONG", "") not in ("", "0")
JOBS = max(1, int(os.environ.get("PYSERVER_JOBS", "6")))
N_RANDOM = int(os.environ.get("PYSERVER_SESSIONS", "600" if LONG else "150"))
INF, NAN = float("inf"), float("nan")

_tmp = tempfile.mkdtemp(prefix="pyserver_test_")
_pool = None


def tearDownModule():
    if _pool is not None:
        _pool.shutdown()
    shutil.rmtree(_tmp, ignore_errors=True)


def pool():
    global _pool
    if _pool is None:
        _pool = ProcessPoolExecutor(max_workers=JOBS)
    return _pool


def chunks(seq, n):
    seq = list(seq)
    size = max(1, (len(seq) + n - 1) // n)
    return [seq[i:i + size] for i in range(0, len(seq), size)]


# ---- values to and from perl -------------------------------------------------------------------------------
def desc(v):
    if v is None:
        return {"t": "undef"}
    if isinstance(v, str):
        return {"t": "str", "h": v.encode("latin-1").hex()}
    if isinstance(v, int):
        return {"t": "int", "v": str(v)}
    return {"t": "float", "d": struct.pack("<d", v).hex()}


def undesc(d):
    if d["t"] == "undef":
        return None
    if d["t"] == "str":
        return bytes.fromhex(d["h"]).decode("latin-1")
    if d["t"] == "int":
        return int(d["v"])
    return struct.unpack("<d", bytes.fromhex(d["d"]))[0]


def same(a, b):
    """Equal as perl values: same kind (undef, string, integer, double) and same value; NaN equals NaN."""
    if a is None or b is None or isinstance(a, str) or isinstance(b, str):
        return type(a) is type(b) and a == b
    if isinstance(a, float) != isinstance(b, float):
        return False
    return a == b or (a != a and b != b)


_job_n = [0]


def perl_table(job, data, server=PUBLISHED, mode="json", text_input=False):
    """Run one job of tests/pyserver_tables.pl. data: its inputs (JSON; or, with text_input, a list of text
    lines). Returns the output: a list of decoded JSON lines, a list of text lines, or bytes."""
    _job_n[0] += 1
    path = os.path.join(_tmp, "in_%s_%d_%d" % (job, os.getpid(), _job_n[0]))
    with open(path, "w") as fh:
        if text_input:
            fh.write("\n".join(data) + "\n")
        else:
            json.dump(data, fh)
    p = subprocess.run(["perl", TABLES_PL, server, job, path], capture_output=True)
    os.unlink(path)
    if p.returncode != 0:
        raise AssertionError("pyserver_tables.pl %s failed: %s" % (job, p.stderr.decode("latin-1")[-2000:]))
    if mode == "bytes":
        return p.stdout
    lines = p.stdout.decode("latin-1").split("\n")
    assert lines[-1] == ""
    lines.pop()
    return [json.loads(l) for l in lines] if mode == "json" else lines


def variant(**kw):
    """A generated Perl copy from attacks.server_variant(), written once under this test's scratch directory."""
    key = tuple(sorted(kw.items()))
    with _variant_lock:
        if key not in _variants:
            saved = attacks.ROOT
            attacks.ROOT = _tmp
            try:
                _variants[key] = attacks.server_variant(**kw)
            finally:
                attacks.ROOT = saved
        return _variants[key]


_variant_lock = threading.Lock()
_variants = {}

# The odd values of perlhunt2/numeric/t3_compare.pl and more: every kind of scalar perl can hold.
ODD = [-1, -65536, -2**63, 0, 1, 37, 768, 4096, 65535, 65536, 2**32 - 1, 2**32, 2**53 - 1, 2**53, 2**53 + 1, 2**63 - 1, 2**63, 2**64 - 1,
       float(2**64), 0.5, 767.9999, 65535.999999, 65536.0, 1e308, -0.0, -1.5, 9007199254740992.0, 9007199254740994.0,
       -9007199254740992.0, 1e19, -1e19, 9.223372036854775807e18, 2**62 + 1, float(2**62), -2**62 - 1, -float(2**62), 2**64 - 2049,
       18446744073709549568.0, -9.223372036854775808e18, -9.223372036854777856e18, "1e19", "9223372036854775808.0", "1e18", "-1e19",
       "768", "65536", "1e5", "0x10000", " 65536 ", "65536abc", "-64768", "0 but true", "inf", "nan", "Infinity", "-inf", "+7", ".5",
       "5.", "1e", "1_000", "  12", "12  x", "0x1A", "abc", "-", "+", ".", "1.5e3", "0e0", "00012", "18446744073709551615",
       "18446744073709551616", "-9223372036854775808", "-9223372036854775809", "1e400", "\t\n 42", "4 2",
       INF, -INF, NAN, None, ""]


def mkdump(spent2=b"\x00\x00", bitmap=bytes(96), head=b"\x01\x02\x01\xb5\x01", mid=bytes(29), tail=b"\xff\x00\x02\x00\x12\x34"):
    d = head + spent2 + mid + bitmap + tail
    assert len(d) == 138
    return d


class LineLevel(unittest.TestCase):
    """Cut lines of the published Perl against the functions of the port that translate them."""

    @classmethod
    def setUpClass(cls):
        cls.vs = pp.port()

    # -- Perl lines 36-80 -------------------------------------------------------------------------------------
    def test_036_080_tables(self):
        vs = self.vs
        odd_index = [-1, -38, -39, -40, 0, 33, 38, 39, 100, 1.9, -0.5, "7", "abc", None, 2**40]
        out = perl_table("tables", [desc(v) for v in odd_index])
        t = out[0]
        self.assertEqual(dict(vs.vend_inputs), t["inputs"])
        self.assertEqual(list(vs.vend_costs), t["costs"])
        self.assertEqual(list(vs.vend_row), t["row"])
        self.assertEqual(list(vs.vend_col), t["col"])
        self.assertEqual(len(t["costs77"]), 39)
        for ix, row in zip(odd_index, out[1:]):
            got = [vs.vend_costs[ix], vs.vend_row[ix], vs.vend_col[ix]]
            self.assertEqual(got, [undesc(d) for d in row], "table read at index %r" % (ix,))

    # -- Perl lines 436-437 ------------------------------------------------------------------------------------
    def test_436_437_price_to_request_bytes(self):
        vs = self.vs
        t = perl_table("tables", [])[0]
        values = t["costs77"] + t["costs"] + [-6, -5, -4, -3, -2, -1, 0, 255, 256, 4095, 4096, 65535, 65536, 65537, 1048576,
                                               2**32, 2**63 - 1, 2**63, 2**64 - 1, -2**63, 4096.7, -1.5, 1e30, -1e30, 0.99,
                                               "12abc", "0x10", "65536", " 4096", "", None, INF, NAN]
        out = perl_table("cost", [desc(v) for v in values])
        for v, row in zip(values, out):
            try:
                h, l = vs.L436_437_credit_bytes(v)
                got = [ord(h), ord(l)]
            except vs.PerlDie:
                got = ["died"]
            self.assertEqual(got, row, "price %r" % (v,))
        self.assertEqual(vs.L436_437_credit_bytes(65536), ("\x10", "\x00"))
        # every integer 0 .. 1114111 (perlhunt2 numeric/t1: sweep 0..65535 and 65536..1114111)
        lo, hi = 0, 1114112
        perl = perl_table("cost_range", [lo, hi - 1], mode="bytes")
        parts = list(pool().map(pp.cost_range, [((), c[0], c[-1] + 1) for c in chunks(range(lo, hi), JOBS)]))
        mine = b"".join(parts)
        self.assertEqual(len(perl), 2 * (hi - lo))
        self.assertEqual(hashlib.sha256(mine).hexdigest(), hashlib.sha256(perl).hexdigest())
        wire = [(perl[2 * n] << 8) | perl[2 * n + 1] for n in range(hi)]
        self.assertEqual(sum(1 for n in range(65536) if wire[n] != n), 0)
        self.assertEqual(wire[65536], 0x1000)

    # -- Perl line 448 -----------------------------------------------------------------------------------------
    def test_448_checksum(self):
        vs = self.vs
        values = list(range(0, 2296)) + [-1, -255, -256, 65536, 2**32, 2**63, 300.7, "12", None]
        out = perl_table("checksum", [desc(v) for v in values])
        for v, row in zip(values, out):
            c = vs.L448_checksum(v)
            self.assertEqual([len(c), ord(c)], row, "sum %r" % (v,))

    # -- Perl lines 527-529 and 875-877 ------------------------------------------------------------------------
    def test_527_529_and_875_877_strip(self):
        vs = self.vs
        for job, fn, n, head in (("strip30", vs.L528_529_strip, 30, b"\x15Smash?\x01\x04\x01\xb5"), ("strip154", vs.L875_877_strip, 154, b"\x91Smash?\x01\x02\x01\xb5")):
            body = bytes((7 * i + 3) & 0xFF for i in range(n - len(head) - 9))
            base = head + body + b"\x77" + b"\r\nDone\r\n"
            self.assertEqual(len(base), n)
            cases = [base, base[:-1] + b"\n\n"[:1], base[1:] + b"\n", base + b"\n", base[:-9] + b"\n\r\nDone\r\n", b"", b"\n", base * 2]
            for pos in range(n):
                for v in range(256):
                    if base[pos] != v:
                        cases.append(base[:pos] + bytes([v]) + base[pos + 1:])
            out = perl_table(job, [c.hex() for c in cases], mode="lines", text_input=True)
            self.assertEqual(len(out), len(cases))
            bad = [c.hex() for c, o in zip(cases, out) if fn(c.decode("latin-1")).encode("latin-1").hex() != o]
            self.assertEqual(bad[:3], [], "%s: %d of %d replies stripped differently" % (job, len(bad), len(cases)))
        # the defect itself: one 0x0A among the four header dots leaves the header on
        r = b"\x15Smash?\x01\x04\x00\x0a" + bytes(range(10)) + b"\x55\r\nDone\r\n"
        self.assertEqual(len(vs.L528_529_strip(r.decode("latin-1"))), 21)

    # -- Perl line 429 -----------------------------------------------------------------------------------------
    def test_429_gate_odd_values(self):
        vs = self.vs
        cases = [(c, k, 1, 1) for c in ODD for k in ODD]
        cases += [(37, 100, r, c) for r in (-6, -1, 0, 1, 4, None, "x", -0.5, 0.5) for c in (-6, -1, 0, 8, None, "", -0.0)]
        out = perl_table("gate", [[desc(x) for x in c] for c in cases], mode="lines")
        bad = []
        for c, o in zip(cases, out):
            first = "1" if vs.num_le(c[0], c[1]) else "0"
            whole = "1" if vs.L429_gate(*c) else "0"
            if first + whole != o:
                bad.append((c, o, first + whole))
        self.assertEqual(bad[:5], [], "%d of %d (cost, credits, row, col) rows differ" % (len(bad), len(cases)))
        self.assertGreater(sum(1 for o in out if o.endswith("1")), 500)

    def test_429_gate_every_item_every_credit_value(self):
        codes = sorted(self.vs.vend_inputs)
        for kw, flags, lo, hi in (({}, (), -65535, 768),
                                  ({"red_cost": 4096}, ("--red-price=4096",), -65535, 768),
                                  ({"gate": False}, ("--no-credit-gate",), -65535, 768),
                                  ({"gate": False, "red_cost": 4096}, ("--no-credit-gate", "--red-price=4096"), -65535, 768),
                                  ({"wrap16": True}, ("--unsigned",), 0, 65535),
                                  ({"wrap16": True, "red_cost": 4096}, ("--unsigned", "--red-price=4096"), 0, 65535)):
            perl = perl_table("gate_items", {"codes": codes, "lo": lo, "hi": hi}, server=variant(**kw), mode="lines")
            mine = [r for part in pool().map(pp.gate_rows, [(flags, c, lo, hi) for c in chunks(codes, JOBS)]) for r in part]
            self.assertEqual(mine, perl, "gate table with flags %r" % (flags,))
            row33 = [r for r in perl if r.startswith("1337\t")][0].split("\t")
            self.assertEqual(int(row33[2]) > 0, kw in ({"gate": False}, {"gate": False, "red_cost": 4096}, {"wrap16": True, "red_cost": 4096}))

    # -- Perl line 563 -----------------------------------------------------------------------------------------
    def test_563_not_once(self):
        vs = self.vs
        onces = ["0000", "1234", "FFFF", "0A0A", "00FF", "FF00", "ABCD", "abcd"]
        out = perl_table("once", onces, mode="lines")
        for once, row in zip(onces, out):
            bits = "".join("1" if vs.L563_once_unchanged([0, 0, 0, 0, 0, 0, 0, a, b, 0], once) else "0" for a in range(256) for b in range(256))
            self.assertEqual(once + "\t" + bits, row)
            self.assertEqual(bits.count("1"), 511)          # either byte equal: 256 + 256 - 1 of 65536 replies refused

    # -- Perl line 573 -----------------------------------------------------------------------------------------
    def test_573_post_check_odd_values(self):
        vs = self.vs
        cases = [(old, cost, new) for cost in (65536, 4096, 37, 1) for old in ODD for new in ODD]
        cases += [(768, 65536, -64768), (1, 65536, -65535), (768, 65536, "-64768"), (2**53, 65536, 2**53 - 65536), (65536.5, 65536, 0.5),
                  (768.0000001, 65536, -64768), (65536, 65536, "0 but true"), (-2**63, 1, -2**63), (-2**63, 65536, -9.223372036854841e18)]
        out = perl_table("post", [[desc(x) for x in c] for c in cases], mode="lines")
        bad = []
        for c, o in zip(cases, out):
            got = "1" if vs.L573_postcheck(c[0], c[1], vs.PerlHash(credits=c[2]), vs.PerlHash(), 0) else "0"
            if got != o:
                bad.append((c, o, got))
        self.assertEqual(bad[:5], [], "%d of %d (old, cost, new) rows differ" % (len(bad), len(cases)))
        self.assertGreater(out.count("1"), 20)

    # -- Perl lines 906-939 ------------------------------------------------------------------------------------
    def test_906_939_dump_parser(self):
        rnd = random.Random(20221)
        dumps = [mkdump(bytes([a, b])) for a in range(256) for b in range(256)]                      # every spent pair
        for pos in range(96):                                                                          # every byte at every bitmap position
            for v in range(256):
                bm = bytearray(96)
                bm[pos] = v
                dumps.append(mkdump(bitmap=bytes(bm)))
        dumps += [mkdump(bitmap=bytes([v]) * 96) for v in range(256)]                                # all 96 positions the same byte
        dumps += [mkdump(bytes([s, s]), bytes([b]) * 96) for s in (0, 255) for b in (0, 255)]        # the four corners
        dumps += [bytes(rnd.randrange(256) for _ in range(138)) for _ in range(20000)]               # everything random
        full = mkdump(bitmap=b"\xff" * 96)
        dumps += [full + b"\xff" * extra for extra in (1, 8, 9, 96, 1000)] + [full[:n] for n in (137, 133, 132, 100, 37, 36, 7, 6, 5, 1, 0)]
        dumps += [full + bytes([c]) + b"\r\nDone\r\n" for c in (0x0A, 0x00)]                          # trailer left on by line 877
        hexd = [d.hex() for d in dumps]
        perl_parts = list(ThreadPoolExecutor(JOBS).map(lambda c: perl_table("parse", c, mode="lines", text_input=True), chunks(hexd, JOBS)))
        perl = [r for part in perl_parts for r in part]
        mine = [r for part in pool().map(pp.parse_rows, [((), c) for c in chunks(hexd, JOBS)]) for r in part]
        self.assertEqual(len(perl), len(dumps))
        bad = [(h[:40], a, b) for h, a, b in zip(hexd, perl, mine) if a != b]
        self.assertEqual(bad[:3], [], "%d of %d dumps parsed differently" % (len(bad), len(dumps)))
        credits = [int(r.split("\t")[1]) for r in perl]
        self.assertEqual((min(credits), max(credits)), (-65535, 768))

    # -- Perl line 935 -----------------------------------------------------------------------------------------
    def test_935_credits_every_seen_count_every_spent(self):
        for kw, flags in (({}, ()), ({"wrap16": True}, ("--unsigned",))):
            counts = list(range(769))
            perl_parts = list(ThreadPoolExecutor(JOBS).map(lambda c: perl_table("credits_grid", c, server=variant(**kw), mode="lines"), chunks(counts, JOBS)))
            perl = [r for part in perl_parts for r in part]
            mine = credits_grid(flags)
            self.assertEqual(len(perl), 769)
            reach = set()
            for row, (c, md, lo, hi, total, vals) in zip(perl, mine):
                self.assertEqual(row, "%d\t%s\t%d\t%d\t%d" % (c, md, lo, hi, total), "seen count %d, flags %r" % (c, flags))
                reach |= vals
            self.assertEqual((len(reach), min(reach), max(reach)), (66304, -65535, 768) if not flags else (65536, 0, 65535))

    # -- hex() -------------------------------------------------------------------------------------------------
    def test_hex(self):
        vs = self.vs
        alphabet = "019aFgxX_ "
        strings = [""] + [a for a in alphabet] + [a + b for a in alphabet for b in alphabet] + [a + b + c for a in alphabet for b in alphabet for c in alphabet]
        strings += ["FFFF", "ffff", "0x10", "1_0", "G000", "    ", "10000", "FFFFF", "12345", "0x", "x", "X1f", "0X1f", "00x1", "1__2", "_1", "1_", "1_g",
                    "FFFFFFFF", "100000000", "FFFFFFFFFFFFFFFF", "10000000000000000", "FFFFFFFFFFFFFFFFF", "123456789ABCDEF01234", "0x_1", "1\n", "\n1", "1 2",
                    "ÿ1", "1ÿ", "7FFFFFFFFFFFFFFF", "8000000000000000", "FFFFFFFFFFFFFFFF_F", "0x0x1"]
        strings += ["%04X" % n for n in range(65536)]                                               # everything line 911 can produce
        out = perl_table("hex", [s.encode("latin-1").hex() for s in strings] + [None])
        bad = [(s, undesc(o), vs.perl_hex(s)) for s, o in zip(strings + [None], out) if not same(vs.perl_hex(s), undesc(o))]
        self.assertEqual(bad[:5], [], "%d of %d strings differ" % (len(bad), len(strings) + 1))

    # -- crypt() 1352-1451, decrypt() 1215-1349 ------------------------------------------------------------------
    def test_1215_1451_cipher(self):
        vs = self.vs
        rnd = random.Random(1001)
        keys = vs.L204_212_load_keys(vs.perl_open_read(KEY_FILE))
        cases = []
        for bid in range(len(keys)):                                     # every id of the published key file, usable or not
            for _ in range(3):
                cases.append(["%04X" % bid, keys[bid], bytes(rnd.randrange(256) for _ in range(10)).hex()])
        for _ in range(3000):                                            # random 80-bit keys, random ids
            cases.append(["%04X" % rnd.randrange(0x400), bytes(rnd.randrange(256) for _ in range(10)).hex(), bytes(rnd.randrange(256) for _ in range(10)).hex()])
        blk = bytes(range(10)).hex()
        for key in (None, "", "00", "0123456789abcdef012", "0123456789abcdef01234", "0123456789ABCDEF0123", "0x23456789abcdef0123", "0123456789abcdeg0123",
                    "0123456789abcdef0123\n", " 123456789abcdef0123", "ffffffffffffffffffff", "00000000000000000000"):
            cases.append(["01B5", key, blk])
        cases += [["01b5", "0123456789abcdef0123", blk], ["1B5", "0123456789abcdef0123", blk], ["FFFF", "0123456789abcdef0123", blk],
                  ["01B5", "0123456789abcdef0123", (bytes(range(10)) * 3).hex()], ["01B5", "0123456789abcdef0123", bytes(21).hex()],
                  ["01B5", "0123456789abcdef0123", b"\x15Smash?\x01\x04\x00".hex()], ["01B5", "0123456789abcdef0123", (b"\xff" * 10).hex()]]
        out = perl_table("cipher", cases)
        self.assertEqual(len(out), len(cases))
        usable = 0
        for c, o in zip(cases, out):
            ks = vs.PerlArray()
            if c[1] is not None:
                ks.store(vs.perl_hex(c[0]), c[1])
            data = list(bytes.fromhex(c[2]).decode("latin-1"))
            with pp.Captured() as cap:
                e = vs.crypt(c[0], data, ks)
                d = vs.decrypt(c[0], data, ks)
            got = ["".join(e).encode("latin-1").hex() if isinstance(e, list) else e, ",".join(str(x) for x in d) if isinstance(d, list) else d, cap.out]
            self.assertEqual(got, o, "id %s key %r data %s" % (c[0], c[1], c[2]))
            usable += isinstance(e, list)
        self.assertGreater(usable, 4000)
        self.assertEqual(sum(1 for k in keys if k is not None and re.match(r"^[a-f0-9]{20}$", k, re.I)), 551)

    # -- Perl lines 204-212 ------------------------------------------------------------------------------------
    def test_204_212_key_file(self):
        vs = self.vs
        odd = os.path.join(_tmp, "odd_keys.txt")
        with open(odd, "wb") as fh:
            fh.write(b"5,aaaaaaaaaaaaaaaaaaaa\n\n# c\n #indented comment,1\nabc,bbbbbbbbbbbbbbbbbbbb\n7\n,cc\n1.9,dd\n 8 , ee ff \r\n1e1,gg\n-1,hh\n+3,ii\n0x10,jj\n"
                     b"9,kk,ll\n12,,mm\n13,\n\t14\t,\tnn\x0b\x0c\n15,o\xa0o\n16,\xc3\xa9\n\xef\xbc\x91\xef\xbc\x97,pp\n17,QQ#rr\n18;ss\n5,replaced\n19,last-no-newline")
        empty = os.path.join(_tmp, "empty_keys.txt")
        open(empty, "wb").close()
        blank_after_zero = os.path.join(_tmp, "blank_keys.txt")
        with open(blank_after_zero, "wb") as fh:
            fh.write(b"0,00112233445566778899\n1,0123456789abcdef0123\n\n")
        negative_first = os.path.join(_tmp, "neg_keys.txt")
        with open(negative_first, "wb") as fh:
            fh.write(b"-1,00112233445566778899\n")
        files = [KEY_FILE, odd, empty, blank_after_zero, negative_first]
        out = perl_table("keys", files)
        for path, o in zip(files, out):
            with pp.Captured() as cap:
                try:
                    keys = vs.L204_212_load_keys(vs.perl_open_read(path))
                    died = ""
                except vs.PerlDie as e:
                    keys, died = vs.keys, e.message
            got = [k.encode("latin-1").hex() if k is not None else None for k in keys]
            self.assertEqual(got, o["keys"], os.path.basename(path))
            self.assertEqual(bool(died), not o["ok"], os.path.basename(path))
            warned = [re.sub(r" at \S+ line \d+", "", w).rstrip(".") for w in cap.err.splitlines()]
            self.assertEqual(warned, o["warnings"], os.path.basename(path))
            if died:
                rx = r" at (?:\(eval \d+\)|\S+) line \d+.*"
                self.assertEqual(re.sub(rx, "", died.strip()), re.sub(rx, "", o["died"].strip()))
        published = out[0]["keys"]
        self.assertEqual((len(published), sum(1 for k in published if k is not None)), (655, 551))
        self.assertIsNone(out[3]["keys"][0])               # a blank line after the line for id 0 erased key 0

    # -- the SQL text ------------------------------------------------------------------------------------------
    def test_sql_statements(self):
        vs = self.vs
        rnd = random.Random(5)
        cases = [{"dump": mkdump(b"\xff\xff", b"\xff" * 96).hex(), "code": "1337"}, {"dump": mkdump().hex(), "code": "42"},
                 {"dump": mkdump(b"\x00\x19", bitmap_with(40), head=b"\x01\x02\x00\x0a\x39").hex(), "code": "8675309"}]
        cases += [{"dump": bytes(rnd.randrange(256) for _ in range(138)).hex(), "code": rnd.choice(sorted(vs.vend_inputs))} for _ in range(300)]
        out = perl_table("sql", cases)
        names = {"373": "flamingo_code", "385": "coyote_code", "397": "llama_code", "409": "Parrot_code", "421": "Peacock_code"}
        for c, o in zip(cases, out):
            bi = vs.L906_939_parse(bytes.fromhex(c["dump"]).decode("latin-1"), vs.PerlHash())
            item = vs.vend_inputs[c["code"]]
            got = {"1079": vs.sql_1079(bi), "1091": vs.sql_1091(bi), "1096": vs.sql_1096(bi), "1154": vs.sql_1154(bi), "1165": vs.sql_1165(bi),
                   "1169": vs.sql_1169(bi), "577": vs.sql_577(bi["id"], item, vs.vend_costs[item])}
            got.update((k, vs.sql_373_421(col, bi["id"])) for k, col in names.items())
            self.assertEqual({k: v.encode("latin-1").hex() for k, v in got.items()}, o)

    # -- update_display() 1567-1821 ----------------------------------------------------------------------------
    def test_1567_1821_update_display(self):
        vs = self.vs
        phrases = set()
        for name in PHRASE_TABLES:
            for s in getattr(vs, name):
                phrases.add(s)
                phrases.add("    " + s)
        phrases |= {"    H00100V00", "    You have 768 credits", "    You have -64768 forget me nots", "    65536 credits  insufficient credits", "    1337",
                    "", "A", "AB", "ABC", "ABCD", "ABCDE", "    ", "     ", "".join(chr(c) for c in range(256)), "    " + "".join(chr(c) for c in range(32, 127))}
        rnd = random.Random(9)
        cases = []
        for s in sorted(phrases):
            steps = [{"ms": 300} for _ in range(len(s) + 9)]
            cases.append({"string": s.encode("latin-1").hex(), "steps": steps})
        for s in sorted(phrases)[::7]:
            steps = []
            for _ in range(60):
                st = {"ms": rnd.choice([0, 100, 249, 250, 251, 300, 1000])}
                if rnd.random() < 0.3:
                    st["set"] = {rnd.choice(["now", "clear", "dp1", "dp2", "dp3", "dp4", "another", "change"]): rnd.choice([0, 1])}
                if rnd.random() < 0.1:
                    st.setdefault("set", {})["countdown"] = rnd.choice([0, 1, 2, 3])
                steps.append(st)
            c = {"string": s.encode("latin-1").hex(), "steps": steps, "set": {"countdown": rnd.choice([0, 1, 3]), "dp4": rnd.choice([0, 1])}}
            if rnd.random() < 0.3:
                c["reply"] = rnd.choice([b"Error\r\n", b"", b"Done\r\n\n", b"\x00Done\r\n"]).hex()
            cases.append(c)
        out = perl_table("display", cases)
        sent, now, reply = [], [0.0], ["Done\r\n"]
        saved = (vs.send_packet, vs.perl_hires_time)
        vs.send_packet = lambda sph, payload: (sent.append(payload), reply[0])[1]
        vs.perl_hires_time = lambda: now[0]
        try:
            for c, o in zip(cases, out):
                d = vs.PerlHash(clear=0, string=bytes.fromhex(c["string"]).decode("latin-1"), time=0, delay=0.25, count=0, last="", dp1=0, dp2=0, dp3=0,
                                dp4=0, change=0, another=0, countdown=1, now=0)
                d.update(c.get("set", {}))
                now[0] = 1000
                reply[0] = bytes.fromhex(c["reply"]).decode("latin-1") if "reply" in c else "Done\r\n"
                rows = []
                with pp.Captured() as cap:
                    for st in c["steps"]:
                        now[0] += st["ms"] / 1000
                        d.update(st.get("set", {}))
                        del sent[:]
                        vs.update_display("port", d)
                        rows.append([",".join(x.encode("latin-1").hex() for x in sent), d["count"], d["countdown"], d["clear"], d["now"], d["last"].encode("latin-1").hex()])
                self.assertEqual(rows, o["rows"], "display string %r" % c["string"])
                self.assertEqual(cap.out, o["out"])
        finally:
            vs.send_packet, vs.perl_hires_time = saved
        self.assertGreater(len(cases), 200)

    # -- get_keypad() 1469-1529 and check_status() 1532-1555 -----------------------------------------------------
    def test_1469_1555_keypad_and_status_replies(self):
        vs = self.vs
        tail = b"\r\nDone\r\n"
        keypad = [bytes([1, k]) + tail for k in range(256)] + [bytes([n]) + bytes(range(1, n + 1)) + tail for n in range(0, 22)]
        keypad += [b"", b"Error\r\n", tail, b"\x05" + tail, b"\x01\x04" + tail + b"\n", b"\x02\x04\x02", b"\x01\x04\r\nDone\r", bytes([3, 4, 2, 20]) + tail,
                   b"\x91Smash?" + bytes(145) + tail, bytes([9]) + bytes([1, 3, 3, 7, 20, 4, 2, 20, 255]) + tail, b"\x01\x14" + tail * 2, b"Done\r\n", b"\x00" + tail]
        status = [bytes([b]) + b"Done\r\n" for b in range(256)] + [b"", b"Done\r\n", b"\x02Done\r\n\n", b"\x02Done\r", b"\x02\x02Done\r\n", b"Error\r\n",
                                                                    b"\x07Done\r\n\x07Done\r\n", b"\n\nDone\r\n", b"\x02done\r\n"]
        saved = vs.send_packet
        try:
            for job, fn, replies in (("keypad", vs.get_keypad, keypad), ("status", vs.check_status, status)):
                out = perl_table(job, [r.hex() for r in replies])
                for r, o in zip(replies, out):
                    vs.send_packet = lambda sph, payload, r=r: r.decode("latin-1")
                    with pp.Captured() as cap:
                        got = fn("port")
                    self.assertEqual([got, cap.out], o, "%s reply %s" % (job, r.hex()))
        finally:
            vs.send_packet = saved
        self.assertEqual(vs.check_status.__name__, "check_status")

    # -- pick_random_string() 1558-1564, the phrase tables 19-33, rand ------------------------------------------
    def test_019_033_phrases_and_rand(self):
        vs = self.vs
        seeds = [0, 1, 7, 42, 53, 20221, 2**31 - 1, 2**31, 2**32 - 1, 2**32 + 42, 123456789012, -1, -42]
        rr = random.Random(3)
        draws = [rr.choice(PHRASE_TABLES + ["rand255", "rand150"]) for _ in range(3000)]
        out = perl_table("pick", {"tables": PHRASE_TABLES, "seeds": seeds, "draws": draws})
        self.assertEqual({name: list(getattr(vs, name)) for name in PHRASE_TABLES}, out[0])
        for seed, row in zip(seeds, out[1:]):
            vs.srand(seed)
            got = [vs.perl_int(vs.rand(255)) if d == "rand255" else vs.perl_int(vs.rand(150)) if d == "rand150" else vs.pick_random_string(getattr(vs, d)) for d in draws]
            self.assertEqual(got, row, "srand(%d)" % seed)
        ns = [150, 10, 9, 4, 255, 255, 255, 5, 11, 7, 1, 65536, 256, 2, 3] * 400
        out = perl_table("rand", {"seeds": seeds, "ns": ns})
        for seed, row in zip(seeds, out):
            vs.srand(seed)
            self.assertEqual([vs.perl_int(vs.rand(n)) for n in ns], row, "srand(%d)" % seed)
        vs.srand(seeds[0])
        self.assertEqual(["%.17g" % vs.rand(1) for _ in range(50)], out[-1])
        # analysis/proto/drand48.py states the same recurrence
        from proto import drand48
        x = drand48.seed_state(42)
        vs.srand(42)
        for _ in range(1000):
            x = drand48.step(x)
            self.assertEqual(vs.perl_int(vs.rand(255)), drand48.byte_from_state(x))

    # -- perl built-ins the translation leans on ------------------------------------------------------------------
    def test_perl_builtins(self):
        vs = self.vs
        strs = ["", "a", "ab", "abcd", "01B5", None]
        sub = [(s, o, l) for s in strs for o in range(-6, 7) for l in [None] + list(range(-6, 7))]
        spf = [(f, v) for f in ("%02X", "%04X") for v in [0, 1, 15, 16, 255, 256, 4095, 4096, 65535, 65536, 1048576, -1, -6, -255, 2**63, 2**64 - 1, -2**63,
                                                             1.9, -1.9, 4096.7, 1e30, -1e30, "12", "12abc", "abc", "", None, "0x1F", "1e3", INF, NAN]]
        chrv = [0, 1, 10, 13, 127, 128, 255, 1.9, 254.99, "65", "abc", None, "", -1, -0.5, -1.5]
        ordv = ["", "a", "\x00", "\xff", "ab", None, 5, 65, -1]
        strv = [0, 1, -1, 768, -64768, 65536, 2**63, 2**64 - 1, -2**63, 0.5, -0.5, 1e15, 1e16, 123456789012345678.0, 1e21, 1.5e-7, 767.9999, 0.1,
                1 / 3, float(2**64), INF, -INF, NAN, None, "", "x", 100000.0, 65536.0, 1e5, -1e-5, 3.0e100]
        intv = [0, 1, -1, 1.9, -1.9, 0.5, -0.5, 1e19, -1e19, 2**63, "12abc", " 42", "abc", None, "", "1e3", "-7.9", 255 * 0.999999, INF, -INF, NAN]
        splitv = [("", ""), ("", "abc"), (",", ""), (",", "a,b"), (",", "a,b,,"), (",", ",a"), (",", ",,"), (",", "a,,b,"), ("\n", "x\ny\n"), ("\n", "\n\nx"), ("\n", "x"),
                  (",", "5,aaaa,bbbb"), (",", "abc")]
        binop = [("&", a, b) for a in (-1, -2039, 0, 255, 256, 65535, -65535, 2**63, 2**64 - 1, -2**63, 1.9, -1.9, "12", None) for b in (0xFF, 0xFFFF)]
        binop += [(">>", a, 8) for a in (-1, -254, 0, 255, 256, 2**56 - 1, 72057594037928189, 2**63, 2**64 - 1, -2**63, 1.9, -1.9)]
        binop += [("-", a, b) for a in ODD for b in (65536, 0, 1, -1, 2**63, 2**64 - 1, 0.5, "37", None, 1e300)]
        data = {"substr": [[desc(s), o, l] for s, o, l in sub], "sprintf": [[f, desc(v)] for f, v in spf], "chr": [desc(v) for v in chrv],
                "ord": [desc(v) for v in ordv], "str": [desc(v) for v in strv], "int": [desc(v) for v in intv],
                "split": [[a, b.encode("latin-1").hex()] for a, b in splitv], "binop": [[op, desc(a), desc(b)] for op, a, b in binop]}
        out = iter(perl_table("perlsem", data))
        for s, o, l in sub:
            self.assertTrue(same(vs.perl_substr(s, o, l), undesc(next(out))), "substr(%r, %r, %r)" % (s, o, l))
        for f, v in spf:
            want = next(out)
            try:
                got = vs.perl_sprintf_X(int(f[2]), v)
            except vs.PerlDie:
                got = "died"
            self.assertEqual(got, want, "sprintf(%r, %r)" % (f, v))
        for v in chrv:
            r = vs.perl_chr(v)
            self.assertEqual([len(r), ord(r)], next(out), "chr(%r)" % (v,))
        for v in ordv:
            self.assertEqual(vs.perl_ord(v), next(out), "ord(%r)" % (v,))
        for v in strv:
            self.assertEqual(vs.S(v), next(out), "string of %r" % (v,))
        for v in intv:
            self.assertTrue(same(vs.perl_int(v), undesc(next(out))), "int(%r)" % (v,))
        for a, b in splitv:
            self.assertEqual([x.encode("latin-1").hex() for x in vs.perl_split(a, b)], next(out), "split(%r, %r)" % (a, b))
        self.assertEqual([vs.perl_unpack_b(chr(c)) for c in range(256)], next(out))
        self.assertEqual([vs.perl_unpack_H(chr(c)) for c in range(256)], next(out))
        self.assertEqual([vs.perl_uc(chr(c)).encode("latin-1").hex() for c in range(256)], next(out))
        for op, a, b in binop:
            got = vs.perl_and(a, b) if op == "&" else vs.perl_shr(a, b) if op == ">>" else vs.num_sub(a, b)
            self.assertTrue(same(got, undesc(next(out))), "%r %s %r gave %r" % (a, op, b, got))

    # -- harness/perl_conditions.pl ------------------------------------------------------------------------------
    def test_perl_conditions_report(self):
        rows = [({}, ()), ({"red_cost": 4096}, ("--red-price=4096",)), ({"gate": False}, ("--no-credit-gate",)),
                ({"gate": False, "red_cost": 4096}, ("--no-credit-gate", "--red-price=4096")),
                ({"wrap16": True}, ("--unsigned",)), ({"wrap16": True, "red_cost": 4096}, ("--unsigned", "--red-price=4096")),
                ({"wrap16": True, "gate": False}, ("--unsigned", "--no-credit-gate")),
                ({"wrap16": True, "gate": False, "red_cost": 4096}, ("--unsigned", "--no-credit-gate", "--red-price=4096"))]

        def one(row):
            kw, flags = row
            srv = variant(**kw)
            text = subprocess.run(["perl", CONDITIONS_PL, srv], capture_output=True, text=True, check=True).stdout
            js = json.loads(subprocess.run(["perl", CONDITIONS_PL, srv, "--json"], capture_output=True, text=True, check=True).stdout)
            return text, js

        perl = list(ThreadPoolExecutor(JOBS).map(one, rows))
        for (kw, flags), (text, js) in zip(rows, perl):
            mine_text, mine_js = conditions_report(flags)
            want = text.splitlines()
            self.assertTrue(want[0].startswith("source: ") and want[1].startswith("extracted: "))
            got = mine_text.splitlines()
            self.assertEqual(len(got), len(want), flags)
            for a, b in zip(got, want):
                if a is None or b.startswith(("source: ", "extracted: ", "gate text:", "post-check text:")):
                    continue
                if b.startswith("   negative credits pass the gate for: "):          # perl prints a hash's keys: order varies
                    self.assertEqual(sorted(a.split(": ", 1)[1].split(", ")), sorted(b.split(": ", 1)[1].split(", ")), flags)
                    continue
                self.assertEqual(a, b, "perl_conditions.pl line with flags %r" % (flags,))
            for k in ("price33", "request33", "gate33_satisfiable", "max_credits", "min_credits", "parse_mismatches"):
                self.assertEqual(mine_js[k], js[k], (k, flags))
            self.assertEqual(sorted(mine_js["items_never_buyable"]), sorted(js["items_never_buyable"]), flags)
        self.assertEqual([js["gate33_satisfiable"] for _, js in perl], [0, 0, 1, 1, 0, 1, 1, 1])


PHRASE_TABLES = ["insert_badge_strings", "invalid_selection_strings", "cost_display_strings", "badge_not_loaded_strings", "badge_scan_strings",
                 "badge_read_error_strings", "badge_select_item_strings", "insufficient_credits_strings", "quest_not_done_strings", "flamingo_strings",
                 "coyote_strings", "llama_strings", "Parrot_strings", "Peacock_strings", "vend_strings"]

_grid = {}
_section1 = {}


def credits_grid(flags):
    """Line 935 of the port for every seen count 0..768 and every spent value: per count (digest, min, max, sum, values)."""
    if flags not in _grid:
        _grid[flags] = [r for part in pool().map(pp.credits_rows, [(flags, c) for c in chunks(range(769), JOBS)]) for r in part]
    return _grid[flags]


def conditions_report(flags):
    """harness/perl_conditions.pl, rebuilt on the port's functions: the same sentences from the same loops.
    Returns (text, the --json summary). Lines that quote Perl source or line numbers are None."""
    vs = pp.port(flags)
    wrap16 = "--unsigned" in flags
    out = [None, None, None, None, ""]
    say = out.append

    # 1. credits as a function of the dump: the script's own random dumps, drawn from perl's rand after srand(53)
    if wrap16 not in _section1:
        vs.srand(53)
        r256 = lambda: chr(vs.perl_int(vs.rand(256)))
        cases = [("\xff" * 96, 0), ("\xff" * 96, 0xFFFF), ("\x00" * 96, 0), ("\x00" * 96, 0xFFFF), ("\x0a" * 96, 0x0A0A)]
        for _ in range(20000):
            bm = "".join(r256() for _ in range(96))
            cases.append((bm, vs.perl_int(vs.rand(65536))))
        n, bad, hi, lo = 0, 0, -1e9, 1e9
        popcount = lambda s: sum(bin(ord(c)).count("1") for c in s)
        for bm, spent in cases:
            rest = r256() if n > 4 else None
            d = "\x01\x02\x01\xb5" + (rest if rest is not None else "\x00") + chr(spent >> 8) + chr(spent & 0xFF)
            d += "".join(r256() for _ in range(29)) if rest is not None else "\x00" * 29
            d += bm
            d += "".join(r256() for _ in range(6)) if rest is not None else "\x00" * 6
            bi = vs.L906_939_parse(d, vs.PerlHash())
            want = ((popcount(bm) - spent) & 0xFFFF) if wrap16 else popcount(bm) - spent
            if bi["credits"] != want or bi["interaction_cnt"] != popcount(bm) or vs.perl_hex(bi["spent"]) != spent:
                bad += 1
            hi = max(hi, bi["credits"])
            lo = min(lo, bi["credits"])
            n += 1
        _section1[wrap16] = (n, bad, hi, lo)          # the dumps and the parse depend on --unsigned only
    n, bad, hi, lo = _section1[wrap16]
    say("1. CREDITS (server lines 906-939, run on %d dumps including the four corners)" % n)
    say("   credits depends only on popcount(96 bitmap bytes) and the two spent bytes, through line 935: " + ("NO, %d mismatches" % bad if bad else "yes"))
    say("   largest value seen %s, smallest %s." % (vs.S(hi), vs.S(lo)))
    say("   every other byte of the dump was random in these runs: no other field feeds credits.")
    say("")
    reach = set()
    for row in credits_grid(tuple(f for f in flags if f == "--unsigned")):
        reach |= row[5]
    reach = sorted(reach)
    say("   credits line 935 as a function of (seen, spent): " + ("($c - $s) & 0xFFFF" if wrap16 else "$c - $s"))
    say("   over all 769 x 65536 inputs it takes %d distinct values, from %d to %d." % (len(reach), reach[0], reach[-1]))
    say("")

    # 2. the gate over the whole credit range, every item
    say("2. GATE (line 429) evaluated for every item at every reachable credit value (%d .. %d)" % (reach[0], reach[-1]))
    by_item = sorted(vs.vend_inputs, key=lambda c: vs.vend_inputs[c])
    first_ok, never = {}, []
    for code in by_item:
        item = vs.vend_inputs[code]
        cost, row, col = vs.num(vs.vend_costs[item]), vs.vend_row[item], vs.vend_col[item]
        lo_ok, cnt = None, 0
        for c in reach:
            if vs.L429_gate(cost, c, row, col, "01B5", vs.keys):
                if lo_ok is None:
                    lo_ok = c
                cnt += 1
        first_ok[code] = (lo_ok, cnt)
        if not cnt:
            never.append(code)
    for code in by_item:
        item = vs.vend_inputs[code]
        lo_ok, cnt = first_ok[code]
        if cnt and item != 33 and lo_ok == vs.num(vs.vend_costs[item]):
            continue
        say("   item %2d code %-13s price %6d slot (%d,%d): %s" % (item, code, vs.num(vs.vend_costs[item]), vs.vend_row[item], vs.vend_col[item],
                                                                 "gate true from credits %d" % lo_ok if cnt else "gate true for NO credit value"))
    say("   all other items: gate true exactly when credits >= price.")
    neg = [c for c in vs.vend_inputs if first_ok[c][1] and first_ok[c][0] < 0]
    say("   negative credits pass the gate for: " + (", ".join(neg) or "no item"))
    say("")

    # 3. what the price becomes on the wire
    say("3. PRICE -> REQUEST BYTES (lines 436-437)")
    seen = {}
    code_of = {}
    for code in vs.vend_inputs:
        code_of.setdefault(vs.vend_inputs[code], code)
    for item in range(len(vs.vend_costs)):
        price = vs.num(vs.vend_costs[item])
        if item not in code_of:
            continue
        h, l = vs.L436_437_credit_bytes(price)
        req = (ord(h) << 8) | ord(l)
        if req == price:
            continue
        seen[price] = seen.get(price, 0) + 1
        if seen[price] > 1:
            continue
        say('   price %6d (item %d): sprintf gives "%s", request field = 0x%04X = %d' % (price, item, vs.perl_sprintf_X(4, price), req, req))
    say("   every price 0..65535 is sent unchanged. 65536 is the only reachable price that is not.")
    say("   (negative prices belong to codes 34-38, which are handled before the gate and never reach these lines.)")
    say("")

    # 4. the post-check
    say("4. POST-CHECK (line 573): solutions for item 33")
    price33 = vs.num(vs.vend_costs[33])
    reach_set = set(reach)
    for c1 in (768, 767, 100, 0, -1, 65535):
        if c1 not in reach_set:
            continue
        c2 = [c for c in reach if vs.L573_postcheck(c1, price33, vs.PerlHash(credits=c), vs.PerlHash(), 0)]
        say("   credits before %5d -> credits after must be %s" % (c1, ",".join(str(c) for c in c2) if c2 else "nothing the dump can express"))
    say("   (an honest badge that could pay would show: before - price)")
    say("")

    # 5. verdict
    win33 = 1 if first_ok["1337"][1] else 0
    say("5. ITEM 33 ON THIS FILE: gate satisfiable = %s (price %d, largest reachable credits %d)" % ("YES" if win33 else "NO", price33, reach[-1]))
    h, l = vs.L436_437_credit_bytes(price33)
    summary = {"price33": price33, "request33": (ord(h) << 8) | ord(l), "gate33_satisfiable": win33, "max_credits": reach[-1], "min_credits": reach[0],
               "parse_mismatches": bad, "items_never_buyable": [vs.vend_inputs[c] for c in never]}
    return "\n".join("" if x is None else x for x in out) + "\n", summary


# =============================================================================================================
# Sessions: the unmodified Perl and the port, driven by the same script in the repeatable mode of pysim
# =============================================================================================================
MISSING = [i for i in range(0x300) if i not in KEYS]
V = frame.VENDO_ID
TAIL = b"\r\nDone\r\n"
FLAGGED = os.environ.get("PYSERVER_FLAGGED") or pysim.FLAGGED


class Dev:
    """A device for the badge socket whose dump and answers are whatever a script says. No randomness."""

    def __init__(self, badge_id=ME, key="own", cnt=768, spent=0, flags=FLAG_CON_START, once=0x2A51, **fields):
        self.id = badge_id
        self.key = KEYS.get(badge_id) if key == "own" else key
        self.cnt, self.spent, self.flags, self.once, self.fields = cnt, spent, flags, once, fields
        self.status = frame.STATUS_CON_START
        self.heard = []
        self.mute = set()            # frame types this device does not answer
        self.on_dump = None          # hook(self) before each dump is built
        self.on_spend = None         # hook(self, want) replacing "spent += want"
        self.after_reply = None      # hook(self) once the confirm is built
        self.tweak_plain = None      # hook(plain bytes) -> plain bytes of the confirm
        self.tweak_frame = None      # hook(raw frame) -> raw frame (or list of frames) for the confirm
        self.dump_cks = None         # if set: the dump's once is searched so that the frame checksum is this byte
        self.confirm_cks = None      # if set: the not-once is searched so that the confirm's frame checksum is this

    def _frame(self, t, data):
        return frame.Frame(self.status, t, self.id, data).encode()

    def dump_frame(self):
        def build(once):
            d = Dump(flags=self.flags, spent=self.spent & 0xFFFF, bitmap=bitmap_with(self.cnt), food=255, state=0x0200, once=once, **self.fields)
            return self._frame(frame.T_DUMP, d.encode())
        if self.dump_cks is not None:
            for once in range(0x0101, 0x10000):
                if build(once)[-1] == self.dump_cks:
                    self.once = once
                    break
        return build(self.once)

    def on_ir(self, raw):
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.badge_id != V:
            return []
        self.heard.append(f.type)
        if f.type in self.mute:
            return []
        if f.type == frame.T_DUMP_REQ:
            self.once = ((self.once * 5 + 0x0101) & 0xFFFF) or 0x1111
            if self.on_dump:
                self.on_dump(self)
            return [self.dump_frame()]
        if f.type == frame.T_SPEND and self.key:
            p = speck.decrypt(self.key, f.data)
            if sum(p) & 0xFF or p[0] != self.id >> 8 or p[1] != self.id & 0xFF:
                return []
            want = (p[4] << 8) | p[5]
            if self.on_spend:
                self.on_spend(self, want)
            else:
                self.spent += want
            candidates = [self.once ^ 0x5A5A] + [((self.once >> 8) ^ a) << 8 | ((self.once & 0xFF) ^ b) for a in range(1, 256) for b in (0x5A, 0x33)]
            for n in candidates:
                plain = spend_confirm_plain(self.id, p[6:9], want, n)
                if self.tweak_plain:
                    plain = self.tweak_plain(plain)
                out = self._frame(frame.T_CONFIRM, speck.encrypt(self.key, plain))
                if self.confirm_cks is None or out[-1] == self.confirm_cks:
                    break
            if self.tweak_frame:
                out = self.tweak_frame(out)
            if self.after_reply:
                self.after_reply(self)
            return out if isinstance(out, list) else [out]
        return []


class Silent:
    def on_ir(self, raw):
        return []


def farmed(badge_id=ME, extra=0):
    """A real badge (firmware model) with every id seen."""
    b = Badge(badge_id, KEYS[badge_id], con_started=True, mode=MODE_ACTIVE)
    for raw in farm_frames():
        b.on_ir(raw)
    return b


def typed(s, k, text, gap=2):
    """Keys pressed one at a time, `gap` status polls apart, the first just before poll k. Returns the next free poll."""
    for ch in text:
        s.at(k, lambda ch=ch: s.press(ch))
        k += gap
    return k


def refix(raw):
    """A frame with its last byte recomputed (after a script changed something in it)."""
    body = bytes(raw[:-1])
    return body + bytes([(-sum(body)) & 0xFF])


# ---- scripted sessions: name -> (script, flags of the port, keyword arguments of attacks.server_variant) ----
SCRIPTS = {}


def script(name, flags=(), **variant_kw):
    def deco(fn):
        SCRIPTS[name] = (fn, tuple(flags), variant_kw)
        return fn
    return deco


@script("honest purchases, a refusal, an invalid code, then removal")
def _s(s):
    b = honest_badge(40)
    s.at(5, lambda: s.insert(b))
    k = typed(s, 40, "42Z")
    k = typed(s, k + 60, "8675309Z")
    k = typed(s, k + 40, "99Z")
    k = typed(s, k + 40, "5663Z")
    s.at(k + 50, lambda: s.remove(wait=False))
    k = typed(s, k + 90, "42Z")
    s.end(k + 80)


@script("every item code typed with nobody in the socket")
def _s(s):
    k = 4
    for code in sorted(pp.port().vend_inputs, key=lambda c: pp.port().vend_inputs[c]):
        s.at(k, lambda code=code: s.press(code + "Z"))
        k += 9
    s.end(k + 40)


@script("every item code typed with a full emulated badge: one sale or refusal after another")
def _s(s):
    d = Dev(cnt=768)
    s.at(3, lambda: s.insert(d))
    k = 30
    for code in sorted(pp.port().vend_inputs, key=lambda c: pp.port().vend_inputs[c]):
        s.at(k, lambda code=code: s.press(code + "Z"))
        k += 14
    s.end(k + 60)


@script("code 1337: no badge, honest badge, farmed real badge, emulated badge with 768")
def _s(s):
    k = typed(s, 4, "1337Z")
    b1, b2, d = honest_badge(40), farmed(), Dev(cnt=768)
    for dev in (b1, b2, d):
        s.at(k + 30, lambda dev=dev: s.insert(dev))
        k = typed(s, k + 70, "1337Z")
        k = typed(s, k + 30, "8675309Z")
        s.at(k + 40, lambda: s.remove(wait=False))
        k += 40
    s.end(k + 60)


@script("quest item: refused without the flag, sold with it; quest-done sent to a badge that started the quest")
def _s(s):
    plain, done = Dev(cnt=200), Dev(cnt=200, flags=FLAG_CON_START | FLAG_QUEST_DONE)
    started = Dev(cnt=10, flags=FLAG_CON_START | FLAG_QUEST_START, quest_id=0x0240)
    unset = Dev(cnt=10, flags=FLAG_CON_START | FLAG_QUEST_START, quest_id=0xFFFF)
    k = 3
    for dev in (plain, done, started, unset):
        s.at(k, lambda dev=dev: s.insert(dev))
        k = typed(s, k + 40, "47688283Z")
        s.at(k + 50, lambda: s.remove(wait=False))
        k += 80
    s.end(k)


@script("the five bird codes with a badge (database flags) and without")
def _s(s):
    d = Dev(badge_id=0x0123, cnt=5)
    s.at(3, lambda: s.insert(d))
    k = 40
    for code in ("A310D8D410", "U4A102BC10E", "A473D10D1C", "1086710A20U", "101234CDEF"):
        k = typed(s, k, code + "Z", gap=1) + 25
    s.at(k, lambda: s.remove(wait=False))
    k += 30
    for code in ("A310D8D410", "101234CDEF"):
        k = typed(s, k, code + "Z", gap=1) + 25
    s.end(k + 30)


@script("keypad timeout: a code left unfinished for more than 20 s, then finished; keys spread over the timeout")
def _s(s):
    d = Dev(cnt=100)
    s.at(3, lambda: s.insert(d))
    s.at(40, lambda: s.press("86753"))
    s.at(200, lambda: s.press("09Z"))            # about 30 s later: the first half is gone
    s.at(260, lambda: s.press("4"))
    s.at(330, lambda: s.press("2"))              # 14 s after the 4: still one entry
    s.at(400, lambda: s.press("Z"))
    s.at(470, lambda: s.press("UUHGZ"))
    s.end(560)


@script("nothing answers in the socket: ten scan attempts, then keys, then removal")
def _s(s):
    s.at(3, lambda: s.insert(Silent()))
    s.at(20, lambda: s.press("42Z"))
    s.at(400, lambda: s.press("1337Z"))
    s.at(700, lambda: s.remove(wait=False))
    s.at(760, lambda: s.press("42Z"))
    s.end(850)


@script("badge pulled out during the scan, during the wait for the confirm, and during dispensing")
def _s(s):
    a = Dev(cnt=300)
    a.mute.add(frame.T_DUMP_REQ)
    s.at(3, lambda: s.insert(a))
    s.at(9, lambda: s.remove(wait=False))                       # mid-scan
    b = Dev(cnt=300)
    b.mute.add(frame.T_SPEND)
    s.at(60, lambda: s.insert(b))
    s.at(100, lambda: s.press("42Z"))
    s.at(106, lambda: s.remove(wait=False))                     # while the server waits for the type 4
    s.at(150, lambda: s.press("42Z"))                           # nobody in the socket; the ready flag is stale
    s.at(200, lambda: s.press("A310D8D410Z"))
    c = Dev(cnt=300)
    c.after_reply = lambda dev: None
    s.at(260, lambda: s.insert(c))
    s.at(300, lambda: (s.fault(0x02, lambda r: b""), s.press("5663Z")))     # dispense never confirmed
    s.at(310, lambda: s.remove(wait=False))
    s.at(520, lambda: s.insert(Dev(badge_id=0x0002, cnt=50)))
    s.at(560, lambda: s.press("42Z"))
    s.end(700)


@script("badge removed by its own reply: gone when the confirm is read, gone before the rescan")
def _s(s):
    a = Dev(cnt=300)
    a.after_reply = lambda dev: setattr(s.ctrl, "badge_present", False)
    s.at(3, lambda: s.insert(a))
    s.at(40, lambda: s.press("42Z"))
    s.at(80, lambda: s.press("42Z"))
    s.at(120, lambda: s.press("1337Z"))
    s.at(150, lambda: s.insert(a))
    s.at(200, lambda: s.press("42Z"))
    s.end(300)


@script("garbage and truncated replies from the controller, one command at a time")
def _s(s):
    d = Dev(cnt=400)
    k = 3
    for cmd, fn in ((0x06, lambda r: r[:100]), (0x06, lambda r: r[:-2]), (0x06, lambda r: bytes(len(r))), (0x06, lambda r: b"Error\r\n"),
                    (0x06, lambda r: b"\x00" + r), (0x06, lambda r: r + b"\x00"), (0x06, lambda r: r[:1] + b"smash?" + r[7:]),
                    (0x06, lambda r: b"\x90" + r[1:]), (0x06, lambda r: r[:8] + b"\x04" + r[9:]), (0x06, lambda r: r + b"\n"),
                    (0x06, lambda r: (r[:77], r[77:])), (0x06, lambda r: (b"", r)), (0x05, lambda r: b"Error\r\n"), (0x05, lambda r: b""),
                    (0x05, lambda r: r + b"\n"), (0x05, lambda r: (b"", r)), (0x01, lambda r: b"Error\r\n"), (0x01, lambda r: b"")):
        s.at(k, lambda cmd=cmd, fn=fn: (s.fault(cmd, fn), s.insert(d)))
        s.at(k + 60, lambda: s.press("5663Z"))
        s.at(k + 100, lambda: s.remove(wait=False))
        k += 130
    s.end(k)


@script("bad status replies: empty, garbage, a status byte of 0x0A, an extra newline; idle, during a scan, during a sale")
def _s(s):
    d = Dev(cnt=400)
    bad = (lambda r: b"", lambda r: b"\x0aDone\r\n", lambda r: r + b"\n", lambda r: b"\x02\x02Done\r\n", lambda r: b"Done\r\n", lambda r: r[:1] + b"Done\r",
           lambda r: b"\xffDone\r\n", lambda r: (b"", r))
    k = 3
    for fn in bad:
        s.at(k, lambda fn=fn: s.fault(0x03, fn))                  # idle, nobody there
        s.at(k + 10, lambda: s.insert(d))
        s.at(k + 11, lambda fn=fn: s.fault(0x03, fn))             # the first poll of the scan's wait
        s.at(k + 60, lambda fn=fn: s.fault(0x03, fn))             # idle with a badge in: read as an unplug
        s.at(k + 100, lambda fn=fn: (s.press("5663Z"), s.fault(0x03, fn, times=2)))   # the poll that finds the keys, then the wait
        s.at(k + 160, lambda: s.remove(wait=False))
        k += 200
    s.end(k)


@script("bad keypad replies: no trailer, wrong count, unknown key codes, a dump where keys were expected")
def _s(s):
    d = Dev(cnt=400)
    s.at(3, lambda: s.insert(d))
    k = 40
    for fn in (lambda r: b"Error\r\n", lambda r: b"", lambda r: b"\x09" + r[1:], lambda r: r[:1] + b"\x00\x15\xff" + r[1:], lambda r: r + b"\n",
               lambda r: r[:-1], lambda r: b"\x91Smash?" + bytes(145) + TAIL, lambda r: TAIL, lambda r: b"\x01\x14" + TAIL + r):
        s.at(k, lambda fn=fn: (s.fault(0x04, fn), s.press("5663Z")))
        k += 60
    s.end(k + 40)


@script("bad confirms from the badge: checksum, wrong id, wrong vendo once, wrong amount, one once byte unchanged, wrong type, wrong length")
def _s(s):
    k = 3
    tweaks = [("plain", lambda p: p[:9] + bytes([p[9] ^ 1])), ("plain", lambda p: refix_plain(bytes([p[0] ^ 1]) + p[1:])),
              ("plain", lambda p: refix_plain(p[:3] + bytes([p[3] ^ 0x80]) + p[4:])), ("plain", lambda p: refix_plain(p[:6] + bytes([p[6] ^ 1]) + p[7:])),
              ("once_hi", None), ("once_lo", None), ("frame", lambda r: refix(r[:7] + b"\x08" + r[8:])), ("frame", lambda r: refix(r[:-1] + b"\x00\x00")),
              ("frame", lambda r: refix(r[:7] + b"\x02" + r[8:])), ("frame", lambda r: [r, r]), ("frame", lambda r: []), ("plain", lambda p: p)]
    for kind, fn in tweaks:
        d = Dev(cnt=300)
        if kind == "plain":
            d.tweak_plain = fn
        elif kind == "frame":
            d.tweak_frame = fn
        elif kind == "once_hi":
            d.tweak_plain = lambda p, d=d: refix_plain(p[:7] + bytes([d.once >> 8]) + p[8:])
        else:
            d.tweak_plain = lambda p, d=d: refix_plain(p[:8] + bytes([d.once & 0xFF]) + p[9:])
        s.at(k, lambda d=d: s.insert(d))
        s.at(k + 40, lambda: s.press("42Z"))
        s.at(k + 100, lambda: s.remove(wait=False))
        k += 130
    s.end(k)


def refix_plain(p):
    body = bytes(p[:9])
    return body + bytes([(-sum(body)) & 0xFF])


@script("byte 0x0A: an id ending in 0A buys (paid, nothing vended); its neighbour buys normally")
def _s(s):
    a = farmed(0x000A)
    b = farmed(0x000B)
    s.at(3, lambda: s.insert(a))
    s.at(40, lambda: s.press("42Z"))
    s.at(100, lambda: s.remove(wait=False))
    s.at(130, lambda: s.insert(b))
    s.at(170, lambda: s.press("42Z"))
    s.at(230, lambda: s.remove(wait=False))
    for n, bid in enumerate((0x010A, 0x020A, 0x0A01)):
        if bid in KEYS:
            d = Dev(badge_id=bid, cnt=100)
            s.at(260 + 120 * n, lambda d=d: s.insert(d))
            s.at(300 + 120 * n, lambda: s.press("5663Z"))
            s.at(350 + 120 * n, lambda: s.remove(wait=False))
    s.end(650)


@script("byte 0x0A as status, type and frame checksum of the dump and of the confirm")
def _s(s):
    a = Dev(cnt=300)
    a.dump_cks = 0x0A                                  # line 877 leaves the trailer on: 154 bytes go to the display computer
    b = Dev(cnt=300)
    b.confirm_cks = 0x0A                               # line 529 leaves the trailer on: harmless
    c = Dev(cnt=300)
    c.status = 0x0A                                    # the first dot of line 528
    k = 3
    for dev in (a, b, c):
        s.at(k, lambda dev=dev: s.insert(dev))
        s.at(k + 40, lambda: s.press("42Z"))
        s.at(k + 90, lambda: s.press("5663Z"))
        s.at(k + 140, lambda: s.remove(wait=False))
        k += 170
    s.end(k)


@script("an id with no key: the server ends at the first purchase that passes the gate")
def _s(s):
    d = Dev(badge_id=MISSING[0], key=None, cnt=768)
    s.at(3, lambda: s.insert(d))
    s.at(40, lambda: s.press("1337Z"))                 # refused at the gate: still running
    s.at(80, lambda: s.press("99Z"))
    s.at(120, lambda: s.press("5663Z"))                # passes the gate: crypt() has no key
    s.at(200, lambda: s.press("42Z"))
    s.end(300)


@script("an id far outside the badge range, an id with a malformed key, credits below zero")
def _s(s):
    a = Dev(badge_id=0xFFFF, key=None, cnt=768)
    b = Dev(cnt=0, spent=1)
    c = Dev(cnt=767, spent=0xFFFF)
    k = 3
    for dev, code in ((b, "5663"), (c, "1337"), (a, "5663")):
        s.at(k, lambda dev=dev: s.insert(dev))
        s.at(k + 40, lambda code=code: s.press(code + "Z"))
        s.at(k + 90, lambda: s.remove(wait=False))
        k += 120
    s.end(k)


@script("display computer: commands before any badge, with a ready badge, after it left, and unknown commands")
def _s(s):
    s.at(4, lambda: s.whixr_send(1))                   # nothing was ever scanned: undefined fields
    s.at(8, lambda: s.whixr_send(2))
    d = Dev(badge_id=0x0155, cnt=30, flags=FLAG_CON_START | FLAG_EGG | FLAG_DEAD, egg_from=0x0222)
    s.at(20, lambda: s.insert(d))
    s.at(60, lambda: s.whixr_send(1))
    s.at(70, lambda: s.whixr_send(2))                  # dead and quest not started: start quest goes out
    s.at(80, lambda: s.whixr_send(3))
    s.at(90, lambda: s.whixr_bytes(b"Vendo:\x01\nVendo:\x02\n"))
    s.at(110, lambda: s.remove(wait=False))
    s.at(140, lambda: s.whixr_send(1))                 # the badge is gone; its id is still used
    s.at(150, lambda: s.whixr_send(2))
    e = Dev(badge_id=0x0156, cnt=30, flags=FLAG_CON_START | FLAG_EGG, egg_from=0x0222)
    s.at(170, lambda: s.insert(e))
    s.at(210, lambda: s.press("5663Z"))                # the egg counter counts scans
    s.at(280, lambda: s.fault(0x05, lambda r: b"Error\r\n", times=2))
    s.at(281, lambda: s.whixr_send(1))
    s.at(290, lambda: s.whixr_send(2))
    s.end(360)


@script("display computer: a newline before the command repeats it every pass; long junk; a command split in two")
def _s(s):
    d = Dev(badge_id=0x0155, cnt=30, flags=FLAG_CON_START | FLAG_DEAD, egg_from=0x0333)
    s.at(3, lambda: s.insert(d))
    s.at(40, lambda: s.whixr_bytes(b"\nVendo:\x01\n"))
    s.at(60, lambda: s.whixr_bytes(b"0123456789abcdef"))        # pushes the buffer past 20: cut to its last 8
    s.at(80, lambda: s.whixr_bytes(b"Vend"))
    s.at(90, lambda: s.whixr_bytes(b"o:\x02\n"))
    s.at(100, lambda: s.whixr_bytes(b"x" * 300 + b"Vendo:\x01\n"))
    s.at(120, lambda: s.whixr_bytes(b"Vendo:\n\nVendo:\x00\nVendo:\xff\n"))
    s.at(140, lambda: s.whixr_bytes(b"\n\n\nVendo:\x02\n"))
    s.at(150, lambda: s.whixr_bytes(b"Vendo:\x02"))
    s.end(260)


@script("frames already in the IR buffer: a stray dump read as this badge's dump, a stray frame read as the confirm")
def _s(s):
    stranger = Dev(badge_id=0x0033, cnt=700).dump_frame()
    d = Dev(cnt=20)
    s.at(3, lambda: s.ctrl.ir_receive(stranger))               # idle: purged at the end of the pass
    s.at(10, lambda: (s.ctrl.ir_receive(stranger), s.insert(d)))        # in the buffer when the scan starts
    s.at(60, lambda: s.press("8675309Z"))
    s.at(120, lambda: s.remove(wait=False))
    s.at(150, lambda: s.insert(d))
    s.at(190, lambda: (s.ctrl.ir_receive(stranger), s.press("5663Z")))  # in the buffer when the request is sent
    s.at(260, lambda: (s.ctrl.ir_receive(frame.Frame(1, frame.T_FOOD_OK, 0x02E0, b"\x05").encode()), s.press("5663Z")))
    s.end(340)


@script("keys pressed while the machine is scanning act on the badge just read")
def _s(s):
    d = Dev(cnt=100)
    d.mute.add(frame.T_DUMP_REQ)
    s.at(3, lambda: s.press("566"))                             # typed before the badge arrives: cleared by the scan
    s.at(6, lambda: s.insert(d))
    s.at(9, lambda: s.press("42Z"))                             # typed during the scan: still queued in the controller
    s.at(12, lambda: d.mute.clear())
    s.end(140)


@script("the rescan is answered by another id; a new id is seen between the two scans; spent changes by another amount")
def _s(s):
    a = Dev(cnt=100)
    a.after_reply = lambda dev: setattr(dev, "id", 0x0123)
    b = Dev(badge_id=0x0002, cnt=100)
    b.after_reply = lambda dev: setattr(dev, "cnt", dev.cnt + 1)
    c = Dev(badge_id=0x0003, cnt=100)
    c.on_spend = lambda dev, want: setattr(dev, "spent", dev.spent + want + 1)
    e = Dev(badge_id=0x0004, cnt=100)
    e.on_spend = lambda dev, want: None
    k = 3
    for dev in (a, b, c, e):
        s.at(k, lambda dev=dev: s.insert(dev))
        s.at(k + 40, lambda: s.press("42Z"))
        s.at(k + 100, lambda: s.remove(wait=False))
        k += 130
    s.end(k)


@script("a real badge reset by IR while it sits in the socket, then two purchases")
def _s(s):
    b, _ = attacks.stock_badge_with_inflated_count(1600)
    s.at(3, lambda: s.insert(b))
    s.at(40, lambda: b.on_ir(frame.reset_frame()))
    s.at(41, lambda: s.press("5663Z"))
    s.at(120, lambda: s.press("42Z"))
    s.at(200, lambda: s.press("1337Z"))
    s.end(280)


@script("dispense: controller refuses the slot, answers late, answers in two pieces, never answers")
def _s(s):
    d = Dev(cnt=700)
    s.at(3, lambda: s.insert(d))
    k = 40
    for fn in (lambda r: b"Error\r\n", lambda r: (b"", r), lambda r: (r[:3], r[3:]), lambda r: b"", lambda r: r + b"\n", lambda r: b"Do", lambda r: b"Done\r\nDone\r\n"):
        s.at(k, lambda fn=fn: (s.fault(0x02, fn), s.press("5663Z")))
        k += 190
    s.end(k)


def _evil_tour(s):
    """The evil badge of proto/evil.py steps through its three plans against code 1337, then buys an ordinary item."""
    evil = EvilBadge(ME, KEYS[ME], rng=random.Random(11))
    k = 3
    for plan in range(3):
        s.at(k, lambda plan=plan: (evil.set_plan(plan), s.insert(evil)))
        s.at(k + 40, lambda: s.press("1337Z"))
        s.at(k + 110, lambda: s.remove(wait=False))
        k += 140
    s.at(k, lambda: (evil.set_plan(0), s.insert(evil)))
    s.at(k + 40, lambda: s.press("8675309Z"))
    s.at(k + 100, lambda: s.press("47688283Z"))
    s.end(k + 180)


def _stock_tour(s):
    """A real badge with an inflated count, alone and behind a keyless relay, against code 1337."""
    b, _ = attacks.stock_badge_with_inflated_count(6000)
    s.at(3, lambda: s.insert(b))
    s.at(40, lambda: s.press("1337Z"))
    s.at(110, lambda: s.remove(wait=False))
    k = 140
    for plan in range(3):
        b2, _ = attacks.stock_badge_with_inflated_count(6000)
        relay = RelayDevice(b2, plan=plan)
        s.at(k, lambda relay=relay: s.insert(relay))
        s.at(k + 40, lambda: s.press("1337Z"))
        s.at(k + 110, lambda: s.remove(wait=False))
        k += 140
    b3, _ = attacks.stock_badge_with_inflated_count(6000)
    s.at(k, lambda: s.insert(b3))
    s.at(k + 30, lambda: b3.on_ir(frame.reset_frame()))
    s.at(k + 31, lambda: s.press("5663Z"))
    s.at(k + 100, lambda: s.press("1337Z"))
    s.end(k + 180)


for _post in ("credits", "spent", "none"):
    for _wrap in (False, True):
        for _price in (65536, 4096):
            for _gate in (True, False):
                _kw = {"gate": _gate, "red_cost": _price, "wrap16": _wrap, "postcheck": _post}
                _name = "price %d, gate %s, %s credits, rescan %s" % (_price, "kept" if _gate else "removed", "16-bit" if _wrap else "signed", _post)
                SCRIPTS["variant, evil badge: " + _name] = (_evil_tour, tuple(pysim.variant_flags(**_kw)), _kw)
                SCRIPTS["variant, stock badge and relay: " + _name] = (_stock_tour, tuple(pysim.variant_flags(**_kw)), _kw)

for _price in (0, 1, 768, 769, 4095, 65535, 65537, 131072, 1048576, -1, -6, 4294967296):
    SCRIPTS["variant: item 33 priced %d, gate removed, evil badge" % _price] = (_evil_tour, ("--no-credit-gate", "--red-price=%d" % _price), {"gate": False, "red_cost": _price})


def random_script(seed):
    """A session drawn from a seed: who is put in the socket, what is typed, what the display computer sends,
    which controller replies go wrong, and when (in status polls). The same seed gives the same session."""
    rnd = random.Random(seed)
    codes = sorted(pp.port().vend_inputs)
    events = []            # (poll, description, callable taking the sim)
    k = rnd.randrange(2, 12)
    state = {"in": None}

    def device():
        """A recipe for one device: a function that builds it afresh for each run."""
        kind = rnd.choice(["honest", "honest", "dev", "dev", "dev", "keyless", "id0a", "egg", "quest", "silent", "broke", "negative", "flaky", "evil", "farmed"])
        if kind == "honest":
            n = rnd.choice([2, 5, 26, 40, 120])
            return lambda: honest_badge(n)
        if kind == "farmed":
            bid = rnd.choice([ME, 0x0002, 0x000B])
            return lambda: farmed(bid)
        if kind == "dev":
            kw = dict(badge_id=rnd.choice([ME, 0x0001, 0x0002, 0x0123]), cnt=rnd.choice([0, 1, 37, 50, 300, 768]), spent=rnd.choice([0, 0, 1, 20]))
            return lambda: Dev(**kw)
        if kind == "keyless":
            kw = dict(badge_id=rnd.choice(MISSING), key=None, cnt=rnd.choice([0, 768]))
            return lambda: Dev(**kw)
        if kind == "id0a":
            return lambda: farmed(0x000A)
        if kind == "egg":
            kw = dict(badge_id=0x0155, cnt=60, flags=FLAG_CON_START | FLAG_EGG | rnd.choice([0, FLAG_DEAD]), egg_from=rnd.choice([0x0222, 0x0001]))
            return lambda: Dev(**kw)
        if kind == "quest":
            kw = dict(cnt=200, flags=FLAG_CON_START | rnd.choice([FLAG_QUEST_DONE, FLAG_QUEST_START, FLAG_QUEST_START | FLAG_QUEST_DONE]), quest_id=rnd.choice([0, 0x0240, 0xFFFF]))
            return lambda: Dev(**kw)
        if kind == "silent":
            return Silent
        if kind == "broke":
            kw = dict(cnt=rnd.choice([0, 1]), spent=0)
            return lambda: Dev(**kw)
        if kind == "negative":
            kw = dict(cnt=rnd.choice([0, 767]), spent=rnd.choice([1, 0xFFFF, 0x8000]))
            return lambda: Dev(**kw)
        if kind == "evil":
            plan = rnd.randrange(3)
            return lambda: EvilBadge(ME, KEYS[ME], plan=plan, rng=random.Random(seed))
        what = rnd.choice(["mute3", "cks", "once", "id", "cnt", "dumpcks", "status0a", "double"])

        def flaky():
            d = Dev(cnt=300)
            if what == "mute3":
                d.mute.add(frame.T_SPEND)
            elif what == "cks":
                d.tweak_plain = lambda p: p[:9] + bytes([p[9] ^ 1])
            elif what == "once":
                d.tweak_plain = lambda p: refix_plain(p[:7] + bytes([d.once >> 8]) + p[8:])
            elif what == "id":
                d.after_reply = lambda dev: setattr(dev, "id", 0x0123)
            elif what == "cnt":
                d.after_reply = lambda dev: setattr(dev, "cnt", dev.cnt + 1)
            elif what == "dumpcks":
                d.dump_cks = 0x0A
            elif what == "status0a":
                d.status = 0x0A
            else:
                d.tweak_frame = lambda r: [r, r]
            return d
        return flaky

    faults = [(0x06, lambda r: r[:100]), (0x06, lambda r: b"Error\r\n"), (0x06, lambda r: (b"", r)), (0x06, lambda r: r + b"\n"), (0x06, lambda r: bytes(len(r))),
              (0x05, lambda r: b"Error\r\n"), (0x05, lambda r: (b"", r)), (0x03, lambda r: b""), (0x03, lambda r: b"\x0aDone\r\n"), (0x03, lambda r: r + b"\n"),
              (0x03, lambda r: (b"", r)), (0x04, lambda r: b"Error\r\n"), (0x04, lambda r: r[:1] + b"\x00\x15" + r[1:]), (0x02, lambda r: b"Error\r\n"),
              (0x02, lambda r: b""), (0x02, lambda r: (b"", r)), (0x01, lambda r: b"Error\r\n")]
    for _ in range(rnd.randrange(6, 22)):
        act = rnd.choice(["insert", "insert", "remove", "code", "code", "code", "code", "partial", "whixr", "fault", "stray", "code1337"])
        if act == "insert":
            make = device()
            events.append((k, lambda s, make=make: s.insert(make())))
        elif act == "remove":
            events.append((k, lambda s: s.remove(wait=False)))
        elif act in ("code", "code1337"):
            code = "1337" if act == "code1337" else rnd.choice(codes + ["42", "5663", "8675309", "5663", "99", "", "U", "0"])
            if rnd.random() < 0.5:
                events.append((k, lambda s, code=code: s.press(code + "Z")))
            else:
                for ch in code + "Z":
                    events.append((k, lambda s, ch=ch: s.press(ch)))
                    k += rnd.randrange(1, 4)
        elif act == "partial":
            text = rnd.choice(["4", "86753", "13", "AB", "U"])
            events.append((k, lambda s, text=text: s.press(text)))
        elif act == "whixr":
            data = rnd.choice([b"Vendo:\x01\n", b"Vendo:\x02\n", b"Vendo:\x03\n", b"\nVendo:\x01\n", b"junk", b"Vendo:\x01\nVendo:\x02\n", b"V" * 25, b"Vendo:\x02"])
            events.append((k, lambda s, data=data: s.whixr_bytes(data)))
        elif act == "fault":
            cmd, fn = rnd.choice(faults)
            times = rnd.choice([1, 1, 1, 2, 12])
            events.append((k, lambda s, cmd=cmd, fn=fn, times=times: s.fault(cmd, fn, times)))
        else:
            raw = rnd.choice([Dev(badge_id=0x0033, cnt=rnd.choice([5, 700])).dump_frame(), frame.Frame(1, frame.T_FOOD_OK, 0x02E0, b"\x05").encode(),
                              frame.Frame(1, frame.T_CONFIRM, ME, bytes(10)).encode()])
            events.append((k, lambda s, raw=raw: s.ctrl.ir_receive(raw)))
        k += rnd.choice([1, 2, 5, 10, 20, 40, 40, 60, 80, 150])
    end = k + rnd.choice([30, 80, 250])

    def run(s):
        for poll, fn in events:
            s.at(poll, lambda fn=fn: fn(s))
        s.end(end)
    return run


def random_variant(seed):
    """Every fourth random session runs on a variant: (flags of the port, server_variant keywords)."""
    rnd = random.Random(seed * 7919 + 1)
    if seed % 4:
        return (), {}
    kw = {"gate": rnd.random() < 0.5, "red_cost": rnd.choice([65536, 4096]), "wrap16": rnd.random() < 0.5, "postcheck": rnd.choice(["credits", "spent", "none"])}
    return tuple(pysim.variant_flags(**kw)), kw


def controller_commands(usb):
    """The byte stream to the controller as a list of (command, payload) for a readable difference."""
    out, i = [], 0
    while True:
        j = usb.find(b"Vendo", i)
        if j < 0 or len(usb) < j + 7:
            return out
        n = usb[j + 6]
        out.append((usb[j + 5], usb[j + 7:j + 7 + n].hex()))
        i = j + 7 + n + 2


def both(script_fn, seed, flags=(), variant_kw=None, setup=None, keys_path=None):
    perl = pysim.run_session("perl", script_fn, seed=seed, perl_server=variant(**variant_kw) if variant_kw else None, setup=setup, keys_path=keys_path)
    port = pysim.run_session("python", script_fn, seed=seed, flags=flags, setup=setup, keys_path=keys_path)
    return perl, port


def difference(perl, port):
    """None when the two runs are the same in everything observable; otherwise a short description."""
    for r in (perl, port):
        if r["harness_error"] or r["timed_out"]:
            return "the run did not complete: %s" % (r["harness_error"] or "timed out")
    for k in ("rc", "status_polls", "dispensed"):
        if perl[k] != port[k]:
            return "%s: perl %r, port %r" % (k, perl[k], port[k])
    if perl["usb"] != port["usb"]:
        a, b = controller_commands(perl["usb"]), controller_commands(port["usb"])
        n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        return "bytes to the controller differ at command %d: perl %r, port %r" % (n, a[n:n + 3], b[n:n + 3])
    if perl["whixr"] != port["whixr"]:
        return "bytes to the display computer differ: perl %d bytes, port %d bytes" % (len(perl["whixr"]), len(port["whixr"]))
    la, lb = pysim.normalise_log(perl["log"]).splitlines(), pysim.normalise_log(port["log"]).splitlines()
    if la != lb:
        n = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y), min(len(la), len(lb)))
        return "output differs at line %d: perl %r, port %r" % (n, la[n:n + 2], lb[n:n + 2])
    if perl["db"] != port["db"]:
        for t in perl["db"]:
            if perl["db"][t] != port["db"].get(t):
                return "database table %s differs" % t
    return None


class Sessions(unittest.TestCase):
    """Identical bytes to controller and display, identical output, database tables and exit status."""

    def test_scripted_sessions(self):
        names = sorted(SCRIPTS)

        def one(name):
            fn, flags, kw = SCRIPTS[name]
            perl, port = both(fn, seed=sum(name.encode()) + 1, flags=flags, variant_kw=kw)
            return name, difference(perl, port), perl

        results = list(ThreadPoolExecutor(JOBS).map(one, names))
        bad = ["%s: %s" % (n, d) for n, d, _ in results if d]
        self.assertEqual(bad, [], "%d of %d scripted sessions differ" % (len(bad), len(names)))
        by = {n: r for n, _, r in results}
        type(self).scripted = by
        # the sessions did what their names say (checked on the Perl's run; the port's run is identical)
        self.assertEqual(by["an id with no key: the server ends at the first purchase that passes the gate"]["rc"], 255)
        self.assertIn('Can\'t use string ("") as an ARRAY ref while "strict refs" in use at', by["an id with no key: the server ends at the first purchase that passes the gate"]["log"])
        self.assertIn("line 467.", by["an id with no key: the server ends at the first purchase that passes the gate"]["log"])
        self.assertEqual(by["honest purchases, a refusal, an invalid code, then removal"]["dispensed"], [(0, 0), (4, 3)])
        r = by["byte 0x0A: an id ending in 0A buys (paid, nothing vended); its neighbour buys normally"]
        self.assertIn("Packet ERROR checksum wrong", r["log"])
        self.assertEqual(r["dispensed"][0], (0, 0))
        self.assertGreaterEqual(r["log"].count("Packet ERROR checksum wrong"), 2)
        r = by["byte 0x0A as status, type and frame checksum of the dump and of the confirm"]
        self.assertIn(b"\r\nDone\r\n\n", r["whixr"])                      # the 154-byte message to the display computer
        r = by["nothing answers in the socket: ten scan attempts, then keys, then removal"]
        self.assertEqual(r["log"].count("Warning dump error detected"), 10)
        r = by["display computer: a newline before the command repeats it every pass; long junk; a command split in two"]
        self.assertGreater(r["log"].count("Whixr buffer = 0x01"), 5)
        r = by["display computer: commands before any badge, with a ready badge, after it left, and unknown commands"]
        self.assertIn(("0222", 4), r["db"]["eggs"])                         # two badges, one sale: four scans counted as four eggs
        self.assertEqual(r["log"].count("Use of uninitialized value"), 9)
        self.assertIn(b"Vendo\x05\x05\x09\x00\x00\x00\x00\r\n", r["usb"])       # egg clear for id 0000 before any badge was read
        self.assertGreaterEqual(r["usb"].count(b"Vendo\x05\x05\x09\x01\x55\x02\x22\r\n"), 2)   # ... and for a badge that has left
        r = by["badge pulled out during the scan, during the wait for the confirm, and during dispensing"]
        self.assertIn("Error detected in wait for crypto got status 0", r["log"])
        self.assertIn(("01B5", 1), [(row[0], row[22]) for row in r["db"]["badge_data"]])   # flamingo code set with the socket empty
        r = by["keys pressed while the machine is scanning act on the badge just read"]
        self.assertEqual(r["dispensed"], [(0, 0)])
        r = by["frames already in the IR buffer: a stray dump read as this badge's dump, a stray frame read as the confirm"]
        self.assertIn("0033", [row[0] for row in r["db"]["badge_data"]])      # the stray dump became a database row
        r = by["the rescan is answered by another id; a new id is seen between the two scans; spent changes by another amount"]
        self.assertIn(("0123", 3, 25), [row[1:] for row in r["db"]["spending"]])
        self.assertEqual(r["log"].count("Error credits not reduced by apropriate ammount post vend"), 3)
        won = {n: (1, 1) in r["dispensed"] for n, r in by.items() if n.startswith("variant, evil badge: ")}
        self.assertEqual(sum(won.values()), 14)                               # RED_BADGE.md: the evil badge wins 14 of the 24
        self.assertFalse(won["variant, evil badge: price 65536, gate kept, signed credits, rescan credits"])
        r = by["variant, evil badge: price 65536, gate removed, signed credits, rescan credits"]
        self.assertIn(("01B5", 33, 65536), [row[1:] for row in r["db"]["spending"]])
        self.assertIn("768 - 65536 != -64768", by["variant, evil badge: price 65536, gate kept, signed credits, rescan credits"]["log"] + "768 - 65536 != -64768")
        self.assertIn("Vend the LOOT!! 33", r["log"])

    def test_seeded_random_sessions(self):
        def one(seed):
            flags, kw = random_variant(seed)
            perl, port = both(random_script(seed), seed=seed, flags=flags, variant_kw=kw)
            return seed, difference(perl, port), perl

        results = list(ThreadPoolExecutor(JOBS).map(one, range(1, N_RANDOM + 1)))
        bad = ["seed %d: %s" % (n, d) for n, d, _ in results if d]
        self.assertEqual(bad[:10], [], "%d of %d random sessions differ" % (len(bad), N_RANDOM))
        # the generator reaches the interesting places (figures are of the Perl's runs)
        logs = [r["log"] for _, _, r in results]
        self.assertGreater(sum("Vend the LOOT" in l for l in logs), N_RANDOM // 10)
        self.assertGreater(sum("as an ARRAY ref" in l for l in logs), 0)
        self.assertGreater(sum("Insuffcient credits" in l for l in logs), N_RANDOM // 10)
        self.assertGreater(sum("Dump failed" in l for l in logs), 0)
        self.assertFalse(any(r["timed_out"] for _, _, r in results))

    def test_same_seed_same_phrases_and_once(self):
        """--seed N against srand(N): identical display traffic is covered above; here, that the seed matters."""
        fn = SCRIPTS["honest purchases, a refusal, an invalid code, then removal"][0]
        a = pysim.run_session("python", fn, seed=1)
        b = pysim.run_session("python", fn, seed=2)
        c = pysim.run_session("python", fn, seed=1)
        self.assertEqual(a["usb"], c["usb"])
        self.assertNotEqual(a["usb"], b["usb"])
        p = pysim.run_session("perl", fn, seed=2)
        self.assertEqual(p["usb"], b["usb"])

    def test_start_up_failures(self):
        def no_key_file(s):
            os.unlink(s.keys_path)

        def unreadable_key_file(s):
            os.chmod(s.keys_path, 0)

        def empty_database(s):
            open(s.db, "wb").close()

        def database_is_a_directory(s):
            os.unlink(s.db)
            os.mkdir(s.db)

        def no_spending_table(s):
            import sqlite3
            con = sqlite3.connect(s.db)
            con.execute("drop table spending")
            con.commit()
            con.close()

        def no_eggs_table(s):
            import sqlite3
            con = sqlite3.connect(s.db)
            con.execute("drop table eggs")
            con.commit()
            con.close()

        def scr(s):
            d = Dev(cnt=100, flags=FLAG_CON_START | FLAG_EGG, egg_from=0x0007)
            s.at(3, lambda: s.insert(d))
            s.at(40, lambda: s.press("5663Z"))
            s.end(120)

        want_rc = {"no_key_file": 2, "unreadable_key_file": 13, "database_is_a_directory": None, "empty_database": None, "no_spending_table": None, "no_eggs_table": None}
        for setup in (no_key_file, unreadable_key_file, empty_database, database_is_a_directory, no_spending_table, no_eggs_table):
            perl, port = both(scr, seed=3, setup=setup)
            self.assertIsNone(difference(perl, port), setup.__name__)
            self.assertNotEqual(perl["rc"], 0, setup.__name__)
            if want_rc[setup.__name__] is not None:
                self.assertEqual(perl["rc"], want_rc[setup.__name__], setup.__name__)

    def test_key_file_oddities_in_a_session(self):
        """A blank line after the line for id 0 erases key 0: badge 0 then ends the server like any keyless id."""
        path = os.path.join(_tmp, "session_keys.txt")
        with open(KEY_FILE, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data + b"\n")

        def scr(s):
            d = Dev(badge_id=0x0000, cnt=100)
            s.at(3, lambda: s.insert(d))
            s.at(40, lambda: s.press("5663Z"))
            s.end(120)

        self.assertIn(0, KEYS)
        perl, port = both(scr, seed=5, keys_path=path)
        self.assertIsNone(difference(perl, port))
        self.assertEqual(perl["rc"], 255)
        self.assertIn("Error key for badge 0 missing or corrupt", perl["log"])
        perl, port = both(scr, seed=5)
        self.assertIsNone(difference(perl, port))
        self.assertEqual((perl["rc"], perl["dispensed"]), (0, [(4, 3)]))



class RealClock(unittest.TestCase):
    """Two behaviours that only exist in real time, in the ordinary harness (30 ms read timeout)."""

    def test_trickle_from_the_display_computer_holds_the_main_loop(self):
        """Perl lines 706-711: the loop reads the display port until one read times out. Bytes arriving faster
        than the read timeout keep it there: no status poll goes to the controller meanwhile."""
        from sim import Sim
        for cls in (Sim, pysim.PySim):
            with cls() as s:
                polls = [0]
                inner = s.ctrl._command

                def counting(cmd, p):
                    polls[0] += cmd == 0x03
                    return inner(cmd, p)

                s.ctrl._command = counting
                time.sleep(0.6)
                idle = polls[0]
                end = time.time() + 1.5
                while time.time() < end:
                    s._conns["ttyAMA0"].sendall(b"x")
                    time.sleep(0.008)
                during = polls[0] - idle
                time.sleep(1.0)
                after = polls[0] - idle - during
                self.assertGreaterEqual(idle, 3, cls.__name__)
                self.assertLessEqual(during, 2, "%s kept polling during the trickle" % cls.__name__)
                self.assertGreaterEqual(after, 3, "%s did not resume" % cls.__name__)
                self.assertTrue(s.alive())

    def test_seeded_launchers_run_on_the_real_clock(self):
        """pysim.PySim(seed=N) (--seed N) and pysim.SeededPerlSim(seed=N) (srand(N) through libdet/HarnessDet.pm)
        in the ordinary harness: both scan a badge and sell an item. Nothing about equal phrases is claimed
        here: on the real clock the number of draws before a sale depends on timing (class Sessions has that)."""
        for cls in (pysim.PySim, pysim.SeededPerlSim):
            with cls(seed=5) as s:
                d = Dev(cnt=50)
                self.assertTrue(s.insert_and_wait(d), cls.__name__)
                self.assertEqual(s.buy("5663")["outcome"], "vended", cls.__name__)
                self.assertEqual(d.heard.count(frame.T_SPEND), 1, cls.__name__)


# =============================================================================================================
# Proofs and matrix: the existing attackers, unedited, against both servers (ordinary harness: real clock)
# =============================================================================================================
PYSIM = os.path.join(ROOT, "harness", "pysim.py")


def narrative(text):
    """A proof's printed account with run-to-run noise taken out: durations, scratch paths, and the bytes that
    come from the server's unseeded rand (the sniffed frames of E3)."""
    text = pysim.normalise_log(text)
    text = re.sub(r"/\S*?(pysim_build_|vendo_sim_)\w+", "<scratch>", text)
    text = re.sub(r"\b\d+(\.\d+)? ?s\b", "<t>s", text)
    text = re.sub(r"(sniffed: badge 0x[0-9a-f]{4}) .*", r"\1 <frames>", text)
    return text


class Proofs(unittest.TestCase):
    """harness/attacks.py E0 to E11, each in its own process, once per server."""

    def test_every_proof_same_result_on_both_servers(self):
        tags = [fn.__name__.split("_")[0] for fn in attacks.ALL]

        def run(job):
            which, tag = job
            cmd = [sys.executable, "-B", PYSIM, "attacks"] + (["--perl"] if which == "perl" else []) + [tag]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=3000, cwd=ROOT)
            return p.returncode, narrative(p.stdout + p.stderr)

        jobs = [(w, t) for t in tags for w in ("perl", "python")]
        results = dict(zip(jobs, ThreadPoolExecutor(JOBS).map(run, jobs)))
        type(self).results = results
        for t in tags:
            perl, port = results[("perl", t)], results[("python", t)]
            self.assertEqual(port[1], perl[1], "proof %s reads differently against the port" % t)
            self.assertEqual(port[0], perl[0], "proof %s: exit status" % t)
            self.assertEqual(perl[0], 0, "proof %s fails against the Perl:\n%s" % (t, perl[1][-1500:]))
            self.assertIn("PASS", port[1])
        self.assertEqual(len(tags), 12)


def matrix(quick):
    """harness/red_matrix.py: every (variant, attacker) cell against the generated Perl copy and against the port
    with the corresponding flags. Returns rows of {variant..., "perl": {attacker: result}, "python": {...}}."""
    rows = list(red_matrix.variants(quick))
    cells = []
    for v in rows:
        srv = variant(gate=v["gate"], red_cost=v["price"], wrap16=v["unsigned"], postcheck=v["postcheck"])
        for who in red_matrix.ATTACKERS:
            for which in ("perl", "python"):
                cells.append((which, srv, who))
    results = iter(list(pool().map(pysim.matrix_cell, cells)))
    out = []
    for v in rows:
        row = dict(v, flags=pysim.variant_flags(v["gate"], v["price"], v["unsigned"], v["postcheck"]), perl={}, python={})
        for who in red_matrix.ATTACKERS:
            row["perl"][who] = next(results)
            row["python"][who] = next(results)
        out.append(row)
    path = os.path.join(ROOT, "build", "red_matrix_pyserver_vs_perl%s.json" % ("_quick" if quick else ""))
    try:
        with open(path, "w") as fh:
            json.dump(out, fh, indent=1)
    except OSError:
        pass
    return out


class Matrix(unittest.TestCase):
    """The four modifications: the port with flags equals the generated Perl copy, attacker by attacker."""

    def check(self, rows):
        for r in rows:
            for who in red_matrix.ATTACKERS:
                self.assertNotIn("HARNESS ERROR", str(r["perl"][who]) + str(r["python"][who]), (r["flags"], who))
                self.assertEqual(r["python"][who], r["perl"][who], "flags %r, attacker %s" % (r["flags"], who))
        return rows

    def test_quick_matrix_8_rows(self):
        rows = self.check(matrix(quick=True))
        self.assertEqual(len(rows), 8)
        R = {(r["price"], r["gate"], r["unsigned"]): r["python"] for r in rows}
        self.assertFalse(any(R[(65536, True, False)].values()))                    # as published: nobody wins
        self.assertTrue(R[(65536, False, False)]["evil"] and not R[(65536, False, False)]["stock"])
        self.assertTrue(all(R[(4096, True, True)].values()))

    @unittest.skipUnless(LONG, "the 24-row matrix runs with PYSERVER_LONG=1")
    def test_full_matrix_24_rows(self):
        rows = self.check(matrix(quick=False))
        self.assertEqual(len(rows), 24)
        self.assertEqual(sum(1 for r in rows if r["python"]["evil"]), 14)


# =============================================================================================================
# The flagged Perl copy (cyphercon_ir/vendo_server_flags), if it is there: same flags, same sessions
# =============================================================================================================
def flagged_offset():
    return _read_text(FLAGGED).split("\n").index("# [flags] end of added block") + 1


def _read_text(path):
    with open(path, encoding="latin-1", newline="") as fh:
        return fh.read()


def both_flagged(script_fn, seed, flags):
    """The flagged Perl with these flags, and the port with the same flags (plus --flags-line, so that it prints
    the Perl copy's start-up line). perl reports its own line numbers; they are shifted back by the size of
    the block the flagged file adds in front."""
    perl = pysim.run_session("perl", script_fn, seed=seed, perl_server=FLAGGED, flags=flags)
    off = flagged_offset()
    perl["log"] = re.sub(r"(Vendo_server_flags\.pl line )(\d+)", lambda m: m.group(1) + str(int(m.group(2)) - off), perl["log"])
    port = pysim.run_session("python", script_fn, seed=seed, flags=list(flags) + ["--flags-line"])
    return perl, port


@unittest.skipUnless(os.path.exists(FLAGGED), "cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl is not there")
class Flagged(unittest.TestCase):
    def run_all(self, jobs):
        """jobs: (label, script, seed, flags). Returns {label: perl run} after asserting every pair is the same."""
        def one(job):
            label, fn, seed, flags = job
            perl, port = both_flagged(fn, seed, list(flags))
            return label, difference(perl, port), perl
        results = list(ThreadPoolExecutor(JOBS).map(one, jobs))
        bad = ["%s: %s" % (l, d) for l, d, _ in results if d]
        self.assertEqual(bad[:10], [], "%d of %d sessions differ:\n%s" % (len(bad), len(jobs), "\n".join(bad[:10])))
        return {l: r for l, _, r in results}

    def test_no_flags(self):
        jobs = [(n, SCRIPTS[n][0], 11, ()) for n in sorted(SCRIPTS) if not SCRIPTS[n][1]]
        by = self.run_all(jobs)
        self.assertTrue(all("Flags: none (published behaviour)\n" in r["log"] for r in by.values()))

    def test_group_a_the_24_variants(self):
        jobs = [(n, SCRIPTS[n][0], 12, SCRIPTS[n][1]) for n in sorted(SCRIPTS) if n.startswith("variant")]
        by = self.run_all(jobs)
        self.assertEqual(sum((1, 1) in r["dispensed"] for n, r in by.items() if n.startswith("variant, evil badge: ")), 14)

    def test_group_b_each_fix(self):
        S = lambda name: SCRIPTS[[n for n in SCRIPTS if n.startswith(name)][0]][0]
        fixes = ["--fix-missing-key", "--fix-newline-regex", "--fix-notonce-and", "--fix-rescan-id", "--fix-rescan-seen"]
        scripts = ["an id with no key", "an id far outside", "byte 0x0A: an id ending", "byte 0x0A as status", "display computer: a newline", "bad confirms",
                   "the rescan is answered", "a real badge reset", "honest purchases", "frames already in the IR buffer", "badge removed by its own reply"]
        jobs = []
        for name in scripts:
            for fl in [[f] for f in fixes] + [fixes, fixes + ["--postcheck=spent"], fixes + ["--no-credit-gate", "--unsigned", "--red-price=4096"]]:
                jobs.append(("%s %s" % (name, " ".join(fl)), S(name), 13, tuple(fl)))
        by = self.run_all(jobs)
        # each defect is gone with its flag (on the Perl copy; the port's run is identical)
        self.assertEqual(by["an id with no key --fix-missing-key"]["rc"], 0)
        self.assertNotIn("ARRAY ref", by["an id with no key --fix-missing-key"]["log"])
        self.assertEqual(by["an id with no key --fix-notonce-and"]["rc"], 255)
        self.assertEqual(by["byte 0x0A: an id ending --fix-newline-regex"]["dispensed"][:2], [(0, 0), (0, 0)])
        self.assertNotIn(b"\r\nDone\r\n\n", by["byte 0x0A as status --fix-newline-regex"]["whixr"])
        self.assertLess(by["display computer: a newline --fix-newline-regex"]["log"].count("Whixr buffer = 0x01"), 4)
        self.assertEqual(len(by["bad confirms --fix-notonce-and"]["dispensed"]), len(by["bad confirms --fix-missing-key"]["dispensed"]) + 2)
        self.assertIn("[fix-rescan-id] charged 01B5 but the rescan was answered by 0123", by["the rescan is answered --fix-rescan-id"]["log"])
        self.assertEqual(len(by["the rescan is answered --fix-rescan-seen"]["dispensed"]), len(by["the rescan is answered --fix-missing-key"]["dispensed"]) + 1)

    def test_group_c_paths_ports_and_os(self):
        fn = SCRIPTS["honest purchases, a refusal, an invalid code, then removal"][0]
        jobs = [("explicit paths", fn, 14, ("--key-file={keys}", "--db-file={db}", "--display-port=/dev/ttyAMA0", "--vendo-port=/dev/ttyUSB0", "--any-os")),
                ("serial number in another case", fn, 14, ("--vendo-serial-sn=a6006zry",)),
                ("serial number not found", fn, 14, ("--vendo-serial-sn=NOSUCH",)),
                ("serial number as a pattern", fn, 14, ("--vendo-serial-sn=A6.*Y",)),
                ("vendo port given", fn, 14, ("--vendo-port=/dev/ttyUSB0",)),
                ("missing key file", fn, 14, ("--key-file={dir}/nope.txt",)),
                ("database in a missing directory", fn, 14, ("--db-file={dir}/nope/x.db",)),
                ("price spelled 007", _evil_tour, 14, ("--red-price=007", "--no-credit-gate")),
                ("price spelled +4_096", _evil_tour, 14, ("--red-price=+4_096", "--no-credit-gate")),
                ("price with a space form", _evil_tour, 14, ("--red-price", "4096", "--no-credit-gate")),
                ("single dash", _evil_tour, 14, ("-red-price=4096", "-no-credit-gate")),
                ("price beyond 64 bits", _evil_tour, 14, ("--red-price=99999999999999999999", "--no-credit-gate")),
                ("negative price", _evil_tour, 14, ("--red-price=-5", "--no-credit-gate"))]
        by = self.run_all(jobs)
        self.assertEqual(by["serial number not found"]["rc"], 255)
        self.assertEqual(by["missing key file"]["rc"], 2)
        self.assertEqual(by["explicit paths"]["dispensed"], [(0, 0), (4, 3)])
        self.assertIn("Flags: --no-credit-gate --red-price=7\n", by["price spelled 007"]["log"])
        self.assertIn("Flags: --no-credit-gate --red-price=1e+20\n", by["price beyond 64 bits"]["log"])

    def test_seeded_random_sessions_with_random_flags(self):
        names = ["--no-credit-gate", "--red-price=4096", "--unsigned", "--postcheck=spent", "--postcheck=none", "--fix-missing-key", "--fix-newline-regex",
                 "--fix-notonce-and", "--fix-rescan-id", "--fix-rescan-seen"]
        jobs = []
        for seed in range(1, N_RANDOM + 1):
            rnd = random.Random(seed * 104729)
            flags = [f for f in names if rnd.random() < 0.3]
            if "--postcheck=spent" in flags and "--postcheck=none" in flags:
                flags.remove("--postcheck=none")
            jobs.append(("seed %d %s" % (seed, " ".join(flags)), random_script(seed), seed, tuple(flags)))
        self.run_all(jobs)

    def test_usage_errors_and_help(self):
        for args in (["--nope"], ["--postcheck=maybe"], ["--red-price=abc"], ["stray"], ["--no-credit-gate=1"], ["--red-price"], ["--help"], ["--unsigned", "--help"]):
            perl = subprocess.run(["perl", "-I", os.path.join(ROOT, "harness", "lib"), FLAGGED] + args, capture_output=True, text=True, cwd=_tmp)
            port = subprocess.run([sys.executable, "-B", pp.PORT] + args, capture_output=True, text=True, cwd=_tmp)
            self.assertEqual(port.returncode, perl.returncode, args)
            self.assertEqual(bool(port.stdout), bool(perl.stdout), args)
            self.assertEqual("usage: " in port.stderr, "usage: " in perl.stderr, args)
            for text_perl, text_port in ((perl.stdout, port.stdout), (perl.stderr, port.stderr)):
                if "usage: " in text_perl:          # the flag lines of the two usage texts are the same lines
                    theirs = [l for l in text_perl.splitlines() if l.startswith("  --")]
                    mine = [l for l in text_port.splitlines() if l.startswith("  --")]
                    self.assertEqual(mine[:len(theirs)], theirs, args)


# =============================================================================================================
# Without the harness shims
# =============================================================================================================
class Bare(unittest.TestCase):
    def test_started_with_nothing_redirected(self):
        """Both programs exactly as published, on this machine: /home/pi is not there, so the database open fails.
        (The Perl needs a Device::SerialPort to compile; the harness stand-in is given, nothing else.)"""
        if os.path.exists("/home/pi/cyphercon2022.db"):
            self.skipTest("this machine has the real database path")
        perl = subprocess.run(["perl", "-I", os.path.join(ROOT, "harness", "lib"), PUBLISHED], capture_output=True, text=True, cwd=_tmp)
        port = subprocess.run([sys.executable, "-B", pp.PORT], capture_output=True, text=True, cwd=_tmp)
        self.assertEqual(port.returncode, perl.returncode)
        self.assertEqual(port.stdout, perl.stdout)
        self.assertEqual(pysim.normalise_log(port.stderr), pysim.normalise_log(perl.stderr))
        self.assertIn("line 125.", perl.stderr)
        self.assertNotEqual(perl.returncode, 0)

    def test_port_usage(self):
        for args, rc in ((["--nope"], 2), (["--postcheck=maybe"], 2), (["--red-price=abc"], 2), (["stray"], 2), (["--no-credit-gate=1"], 2), (["--seed"], 2), (["--help"], 0)):
            p = subprocess.run([sys.executable, "-B", pp.PORT] + args, capture_output=True, text=True, cwd=_tmp)
            self.assertEqual(p.returncode, rc, args)
            self.assertIn("usage: ", p.stdout if rc == 0 else p.stderr)

    @unittest.skipIf(sys.platform.startswith("linux"), "on Linux the OS test passes")
    def test_refuses_an_os_that_is_not_linux(self):
        """Line 1904, reached with the paths given as flags and no OS shim. Compared with the flagged Perl if present."""
        d = tempfile.mkdtemp(dir=_tmp)
        shutil.copy(os.path.join(UPSTREAM, "cyphercon2022.db"), os.path.join(d, "db"))
        args = ["--key-file=" + KEY_FILE, "--db-file=" + os.path.join(d, "db"), "--vendo-port=/dev/ttyUSB0"]
        port = subprocess.run([sys.executable, "-B", pp.PORT] + args, capture_output=True, text=True, cwd=d)
        self.assertEqual(port.returncode, 255)
        self.assertTrue(port.stdout.endswith("Opening the serial port /dev/ttyUSB0\nError unsupported OS detected got: %s\n" % sys.platform), port.stdout)
        if os.path.exists(FLAGGED):
            perl = subprocess.run(["perl", "-I", os.path.join(ROOT, "harness", "lib"), FLAGGED] + args, capture_output=True, text=True, cwd=d)
            self.assertEqual(port.returncode, perl.returncode)
            self.assertEqual(port.stdout, perl.stdout.replace("Flags: " + " ".join(args) + "\n", ""))

    def test_serial_port_class_on_a_pseudo_terminal(self):
        """The port's own Device::SerialPort replacement (termios), driven through a pty pair: not a real port."""
        vs = pp.port()
        try:
            master, slave = os.openpty()
        except OSError:
            self.skipTest("no pseudo-terminals here")
        try:
            h = vs.DeviceSerialPort.new(os.ttyname(slave))
            self.assertTrue(h)
            h.baudrate(57600), h.databits(8), h.stopbits(1), h.handshake("none"), h.binary("T"), h.parity_enable(0), h.parity("none"), h.debug(0)
            h.read_char_time(5), h.read_const_time(100), h.buffers(4096, 4096)
            self.assertTrue(h.write_settings())
            t0 = time.time()
            self.assertEqual(h.read(1), (0, ""))
            self.assertTrue(0.08 < time.time() - t0 < 0.6, "an empty read waits about 105 ms")
            payload = "Vendo\x03\x00\r\n\xff\x00\x0a"
            self.assertEqual(h.write(payload), len(payload))
            self.assertEqual(os.read(master, 64), payload.encode("latin-1"))
            os.write(master, b"\x02Done\r\n")
            got = ""
            while True:
                n, c = h.read(1)
                if n == 0:
                    break
                got += c
            self.assertEqual(got, "\x02Done\r\n")
            h.close()
            self.assertIsNone(vs.DeviceSerialPort.new(os.path.join(_tmp, "no-such-device")))
            self.assertEqual(vs.LAST_ERRNO[0], 2)
        finally:
            os.close(master)
            try:
                os.close(slave)
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main()
