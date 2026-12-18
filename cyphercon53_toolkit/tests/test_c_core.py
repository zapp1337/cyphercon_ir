"""portable/c/cyphercon53.c (the C99 core) checked against the Python core it was ported from.

The C core is built as a shared library with clang and driven through ctypes:

1. every section of vectors/protocol_vectors.json that the Python core is checked against, on the C core;
2. differential tests, C against portable/cyphercon53.py, on random input: frames, the stream parser, pulse
   trains, the cipher, dumps, the Badge (same frames in: same bytes out, same state, same dumps), the EvilBadge
   plans (same random source: same bytes out), serve, and the Vendo in all four pairings
   (C or Python Vendo, C or Python device) on the same scripted purchases.

No hardware, no serial port, no Perl: the only peers are the two cores and small scripted devices in this file.

    python3 tests/test_c_core.py                    builds portable/c/build/libcyphercon53_test.* itself
    make -C portable/c test                         the same through the Makefile
    make -C portable/c sanitize                     the same tests against an ASan + UBSan build
    python3 tests/c_core_mutants.py                 checks that these tests notice a deliberately broken core

CC53_LIB=path uses a library that is already built (it must include tests/c_core_layout.c).
"""
import ctypes
import json
import os
import random
import re
import subprocess
import sys
import unittest
from ctypes import (CFUNCTYPE, POINTER, Structure, byref, c_char_p, c_int, c_int8, c_int32, c_size_t, c_uint,
                    c_uint8, c_uint16, c_uint32, c_void_p)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CDIR = os.path.join(ROOT, "portable", "c")
BUILD = os.path.join(CDIR, "build")
sys.path.insert(0, os.path.join(ROOT, "portable"))

import cyphercon53 as cc  # noqa: E402



def read_text(path):
    with open(path) as fh:
        return fh.read()


VEC = json.loads(read_text(os.path.join(ROOT, "vectors", "protocol_vectors.json")))
H = bytes.fromhex
CLANG = os.environ.get("CC", "clang")
STRICT = ["-std=c99", "-Wall", "-Wextra", "-Wpedantic", "-Werror"]
CORE_SRC = os.path.join(CDIR, "cyphercon53.c")
SHIM_SRC = os.path.join(HERE, "c_core_layout.c")
SANITIZED = os.environ.get("CC53_SANITIZE") == "1"
SCALE = float(os.environ.get("CC53_SCALE", "1"))        # multiplies the number of random trials


def trials(n):
    return max(1, int(n * SCALE))


STATS = {}                                              # what the random tests actually exercised, printed at the end


def stat(name, n=1):
    STATS[name] = STATS.get(name, 0) + n


def tearDownModule():
    for name in sorted(STATS):
        sys.stderr.write("  stat: %-46s %d\n" % (name, STATS[name]))


def build_library():
    """The core plus the layout table, as a shared library. Returns its path."""
    given = os.environ.get("CC53_LIB")
    if given:
        return given
    os.makedirs(BUILD, exist_ok=True)
    out = os.path.join(BUILD, "libcyphercon53_test" + (".dylib" if sys.platform == "darwin" else ".so"))
    tmp = out + ".%d.tmp" % os.getpid()
    subprocess.run([CLANG] + STRICT + ["-O2", "-fPIC", "-shared", "-I", CDIR, "-o", tmp, CORE_SRC, SHIM_SRC], check=True)
    os.replace(tmp, out)
    return out


LIB_PATH = build_library()
L = ctypes.CDLL(LIB_PATH)
LIBC = ctypes.CDLL(None)
LIBC.malloc.restype = c_void_p
LIBC.malloc.argtypes = [c_size_t]
LIBC.free.restype = None
LIBC.free.argtypes = [c_void_p]

FRAME_MAX, DUMP_LEN, BITMAP_LEN, PARSER_BUF = 145, 134, 96, 290

# ------------------------------------------------------------------------------------------ ctypes mirrors
READ_FN = CFUNCTYPE(c_size_t, c_void_p, POINTER(c_uint8), c_size_t, c_uint32)
WRITE_FN = CFUNCTYPE(None, c_void_p, POINTER(c_uint8), c_size_t)
NOW_FN = CFUNCTYPE(c_uint32, c_void_p)
RANDOM_FN = CFUNCTYPE(None, c_void_p, POINTER(c_uint8), c_size_t)
KEY_FN = CFUNCTYPE(c_void_p, c_void_p, c_uint16)
DISPENSE_FN = CFUNCTYPE(None, c_void_p, c_int, c_int)
TRACE_FN = CFUNCTYPE(None, c_void_p, c_int, POINTER(c_uint8), c_size_t)


class FrameS(Structure):
    _fields_ = [("status", c_uint8), ("type", c_uint8), ("sender_id", c_uint16), ("data_len", c_uint16),
                ("data", c_void_p)]


class ParserS(Structure):
    _fields_ = [("len", c_uint16), ("buf", c_uint8 * PARSER_BUF)]


class DumpS(Structure):
    _fields_ = [("flags", c_uint8), ("spent", c_uint16), ("sick_from", c_uint16), ("egg_from", c_uint16),
                ("clicks", c_uint32), ("sleep_time", c_uint32), ("active_time", c_uint32), ("hyper_time", c_uint32),
                ("prego_time", c_uint32), ("died", c_uint16), ("ate", c_uint16), ("pooped", c_uint16),
                ("knocked_up", c_uint16), ("quest_id", c_uint16), ("bitmap", c_uint8 * BITMAP_LEN),
                ("food", c_uint8), ("poop", c_uint8), ("state", c_uint16), ("once", c_uint16)]


class IoS(Structure):
    _fields_ = [("read", READ_FN), ("write", WRITE_FN), ("now_ms", NOW_FN), ("random", RANDOM_FN), ("ctx", c_void_p)]


class BadgeS(Structure):
    _fields_ = [("id", c_uint16), ("key", c_uint8 * 10), ("flags", c_uint8), ("spent", c_uint16),
                ("sick_from", c_uint16), ("egg_from", c_uint16), ("quest_id", c_uint16), ("clicks", c_uint32),
                ("died", c_uint16), ("ate", c_uint16), ("pooped", c_uint16), ("knocked_up", c_uint16),
                ("bitmap", c_uint8 * BITMAP_LEN), ("lfsr", c_uint32), ("once", c_uint16), ("hyron", c_uint16),
                ("hyron_set", c_uint8), ("food", c_uint8), ("poop", c_uint8), ("count", c_uint16),
                ("mode", c_uint8), ("nap", c_uint8), ("hung", c_uint8)]


class EvilS(Structure):
    _fields_ = [("id", c_uint16), ("key", c_uint8 * 10), ("flags", c_uint8), ("plan", c_uint8), ("once", c_uint16),
                ("seen", c_uint16), ("spent", c_uint16), ("last_request", c_uint16), ("n_requests", c_uint32),
                ("random", RANDOM_FN), ("random_ctx", c_void_p)]


class ServerS(Structure):
    _fields_ = [("answered", c_uint32), ("parser", ParserS), ("dev", c_void_p), ("is_evil", c_uint8),
                ("reply_len", c_uint16), ("reply_at", c_uint32), ("reply_delay_ms", c_uint32),
                ("reply", c_uint8 * FRAME_MAX)]


class ItemS(Structure):
    _fields_ = [("code", c_char_p), ("price", c_int32), ("row", c_int8), ("col", c_int8)]


class ScanS(Structure):
    _fields_ = [("id", c_uint16), ("status", c_uint8), ("seen", c_uint16), ("credits", c_int32), ("dump", DumpS)]


class SaleS(Structure):
    _fields_ = [("result", c_int8), ("why", c_uint8), ("item", c_uint16), ("row", c_int8), ("col", c_int8),
                ("price", c_int32), ("sent", c_uint8), ("requested", c_uint16), ("credits_before", c_int32),
                ("credits_after", c_int32), ("sold_to", c_uint16)]


class VendoS(Structure):
    _fields_ = [("io", POINTER(IoS)), ("items", POINTER(ItemS)), ("n_items", c_uint16), ("gate", c_uint8),
                ("rescan", c_uint8), ("credits_bits", c_uint8), ("quirks", c_uint8), ("timeout_ms", c_uint32),
                ("key_for", KEY_FN), ("on_dispense", DISPENSE_FN), ("on_trace", TRACE_FN), ("user", c_void_p),
                ("has_badge", c_uint8), ("badge", ScanS), ("sale", SaleS), ("n_sales", c_uint32),
                ("parser", ParserS), ("st", c_uint8), ("op", c_uint8), ("want", c_uint8), ("vonce", c_uint8 * 3),
                ("key", c_uint8 * 10), ("result", c_int8), ("tries_left", c_uint16), ("frame_len", c_uint16),
                ("t0", c_uint32), ("old_credits", c_int32), ("old_spent", c_uint16), ("frame", c_uint8 * FRAME_MAX)]


MIRRORS = {"cc53_frame": FrameS, "cc53_parser": ParserS, "cc53_dump": DumpS, "cc53_io": IoS, "cc53_badge": BadgeS,
           "cc53_evil": EvilS, "cc53_server": ServerS, "cc53_item": ItemS, "cc53_scan": ScanS, "cc53_sale": SaleS,
           "cc53_vendo": VendoS}


def proto(name, restype, *argtypes):
    fn = getattr(L, name)
    fn.restype, fn.argtypes = restype, list(argtypes)
    return fn


P = c_void_p
proto("cc53_test_layout_count", c_size_t)
proto("cc53_test_layout_name", c_char_p, c_size_t)
proto("cc53_test_layout_value", c_size_t, c_size_t)
proto("cc53_test_canary_write", None, P, c_size_t)
proto("cc53_data_len", c_int, c_uint8)
proto("cc53_is_destructive", c_int, c_uint8)
proto("cc53_build", c_size_t, P, c_uint8, c_uint8, c_uint16, P, c_size_t)
proto("cc53_parse", c_int, P, c_size_t, POINTER(FrameS))
proto("cc53_reset_frame", c_size_t, P)
proto("cc53_parser_init", None, POINTER(ParserS))
proto("cc53_parser_push", c_size_t, POINTER(ParserS), P, c_size_t)
proto("cc53_parser_next", c_size_t, POINTER(ParserS), P)
proto("cc53_to_pulses", c_size_t, P, c_size_t, c_uint32, P, c_size_t)
proto("cc53_from_pulses", c_size_t, P, c_size_t, c_uint32, P, c_size_t)
proto("cc53_encrypt", None, P, P, P)
proto("cc53_decrypt", None, P, P, P)
proto("cc53_unpack_dump", None, P, POINTER(DumpS))
proto("cc53_pack_dump", None, POINTER(DumpS), P)
proto("cc53_seen_count", c_uint, P, c_size_t)
proto("cc53_bitmap_first", None, P, c_uint)
proto("cc53_server_credits", c_int32, POINTER(DumpS))
proto("cc53_request_plain", None, P, c_uint16, c_uint16, c_uint16, P)
proto("cc53_confirm_plain", None, P, c_uint16, P, c_uint16, c_uint16)
proto("cc53_price_to_request", c_uint16, c_uint32)
proto("cc53_parse_key_line", c_int, P, c_size_t, POINTER(c_uint16), P)
proto("cc53_badge_init", None, POINTER(BadgeS), c_uint16, P, c_int, c_int)
proto("cc53_badge_power_cycle", None, POINTER(BadgeS))
proto("cc53_badge_button", c_size_t, POINTER(BadgeS), P)
proto("cc53_badge_sleep", None, POINTER(BadgeS))
proto("cc53_badge_dump", c_size_t, POINTER(BadgeS), P)
proto("cc53_badge_available", c_int32, POINTER(BadgeS))
proto("cc53_badge_on_frame", c_size_t, POINTER(BadgeS), P, c_size_t, P)
proto("cc53_evil_init", None, POINTER(EvilS), c_uint16, P, c_uint, c_uint8, RANDOM_FN, P)
proto("cc53_evil_set_plan", None, POINTER(EvilS), c_uint)
proto("cc53_evil_next_plan", c_char_p, POINTER(EvilS))
proto("cc53_evil_plan_name", c_char_p, c_uint)
proto("cc53_evil_on_frame", c_size_t, POINTER(EvilS), P, c_size_t, P)
proto("cc53_serve_badge", None, POINTER(ServerS), POINTER(BadgeS), c_uint32)
proto("cc53_serve_evil", None, POINTER(ServerS), POINTER(EvilS), c_uint32)
proto("cc53_serve_step", c_uint, POINTER(ServerS), POINTER(IoS), c_uint32)
proto("cc53_result_name", c_char_p, c_int)
proto("cc53_why_name", c_char_p, c_int)
proto("cc53_vendo_init", None, POINTER(VendoS), POINTER(IoS), KEY_FN, P)
proto("cc53_vendo_scan", c_int, POINTER(VendoS), c_uint)
proto("cc53_vendo_buy", c_int, POINTER(VendoS), c_char_p)
proto("cc53_vendo_scan_begin", None, POINTER(VendoS), c_uint)
proto("cc53_vendo_buy_begin", None, POINTER(VendoS), c_char_p)
proto("cc53_vendo_poll", c_int, POINTER(VendoS))
proto("cc53_vendo_start_quest", None, POINTER(VendoS), c_uint16)
proto("cc53_vendo_clear_egg", None, POINTER(VendoS), c_uint16, c_uint16)

C_ITEMS = (ItemS * 38).in_dll(L, "cc53_items")
BUSY = -1


# ------------------------------------------------------------------------------------------ memory helpers
class Mem:
    """A heap block of exactly this size from the C allocator, so that under the sanitizers any access the core
    makes outside a buffer it was given is reported (Python's own buffers have no red zones)."""

    def __init__(self, data_or_size):
        if isinstance(data_or_size, int):
            self.n = data_or_size
            self.p = LIBC.malloc(self.n)
        else:
            data = bytes(data_or_size)
            self.n = len(data)
            self.p = LIBC.malloc(self.n)
            if self.n:
                ctypes.memmove(self.p, data, self.n)

    def get(self, n=None):
        return ctypes.string_at(self.p, self.n if n is None else n)

    def free(self):
        if self.p:
            LIBC.free(self.p)
            self.p = None

    def __del__(self):
        self.free()


def call(fn, *args, out=0):
    """Call fn with every bytes argument copied to an exact-size heap block; "OUT" marks an output block of
    `out` bytes. Returns (return value, output bytes)."""
    blocks, real, outm = [], [], None
    for a in args:
        if isinstance(a, (bytes, bytearray)):
            m = Mem(a)
            blocks.append(m)
            real.append(m.p)
        elif isinstance(a, str) and a == "OUT":
            outm = Mem(out)
            blocks.append(outm)
            real.append(outm.p)
        else:
            real.append(a)
    r = fn(*real)
    data = outm.get() if outm else None
    for m in blocks:
        m.free()
    return r, data


CALLBACK_ERRORS = []


def guarded(default=None):
    """ctypes swallows exceptions raised in callbacks; keep them so the test can fail."""
    def deco(fn):
        def wrapper(*a):
            try:
                return fn(*a)
            except BaseException as e:      # noqa: B902
                CALLBACK_ERRORS.append(repr(e))
                return default
        return wrapper
    return deco


class Case(unittest.TestCase):
    def setUp(self):
        del CALLBACK_ERRORS[:]

    def tearDown(self):
        self.assertEqual(CALLBACK_ERRORS, [], "exception inside a C callback")


# ------------------------------------------------------------------------------------------ C wrappers
def c_build(status, ftype, sid, data=b""):
    n, out = call(L.cc53_build, "OUT", status & 0xFF, ftype & 0xFF, sid, bytes(data), len(data), out=11 + len(data))
    return out[:n]


def c_parse(raw):
    """The same tuple cc.parse returns, or None."""
    m = Mem(raw)
    f = FrameS()
    try:
        if not L.cc53_parse(m.p, m.n, byref(f)):
            return None
        return f.status, f.type, f.sender_id, ctypes.string_at(f.data, f.data_len)
    finally:
        m.free()


class CParser:
    def __init__(self):
        self.s = ParserS()
        L.cc53_parser_init(byref(self.s))

    def feed(self, data):
        data, out = bytes(data), []
        while True:
            took, _ = call(L.cc53_parser_push, byref(self.s), data, len(data))
            data = data[took:]
            while True:
                n, frame = call(L.cc53_parser_next, byref(self.s), "OUT", out=FRAME_MAX)
                if not n:
                    break
                out.append(frame[:n])
            if not data:
                return out


def c_to_pulses(data, bit_us=333, cap=None):
    cap = 10 * len(data) if cap is None else cap
    n, raw = call(L.cc53_to_pulses, bytes(data), len(data), bit_us, "OUT", cap, out=4 * cap)
    return n, [int.from_bytes(raw[4 * i:4 * i + 4], sys.byteorder) for i in range(min(n, cap))]


def c_from_pulses(durations, bit_us=333, cap=None):
    packed = b"".join(d.to_bytes(4, sys.byteorder) for d in durations)
    cap = len(durations) + 2 if cap is None else cap
    n, raw = call(L.cc53_from_pulses, packed, len(durations), bit_us, "OUT", cap, out=cap)
    return n, raw[:min(n, cap)]


def c_encrypt(key, block):
    return call(L.cc53_encrypt, bytes(key), bytes(block), "OUT", out=10)[1]


def c_decrypt(key, block):
    return call(L.cc53_decrypt, bytes(key), bytes(block), "OUT", out=10)[1]


def dump_dict(s):
    d = {"bitmap": bytes(s.bitmap)}
    for name, _, _ in cc.DUMP_FIELDS:
        d[name] = getattr(s, name)
    return d


def c_unpack_dump(data):
    s = DumpS()
    call(L.cc53_unpack_dump, bytes(data), byref(s))
    return dump_dict(s)


def dump_struct(d):
    s = DumpS()
    for name, _, _ in cc.DUMP_FIELDS:
        setattr(s, name, d.get(name, 0))
    bm = bytes(d.get("bitmap", b"")).ljust(BITMAP_LEN, b"\0")
    ctypes.memmove(s.bitmap, bm, BITMAP_LEN)
    return s


def c_pack_dump(d):
    return call(L.cc53_pack_dump, byref(dump_struct(d)), "OUT", out=DUMP_LEN)[1]


def c_seen_count(bitmap):
    return call(L.cc53_seen_count, bytes(bitmap), len(bitmap))[0]


class CBadge:
    """cc53_badge with the interface of cc.Badge."""
    FIELDS = frozenset(n for n, _ in BadgeS._fields_)

    def __init__(self, badge_id, key, con_started=True, awake=True):
        self.__dict__["s"] = BadgeS()
        self.__dict__["out"] = Mem(FRAME_MAX)
        call(L.cc53_badge_init, byref(self.s), badge_id, bytes(key), int(con_started), int(awake))

    def __getattr__(self, name):
        if name == "hyron":
            return self.s.hyron if self.s.hyron_set else None
        if name in ("hung", "_nap"):
            return bool(self.s.hung if name == "hung" else self.s.nap)
        if name in self.FIELDS:
            v = getattr(self.s, name)
            return bytes(v) if name in ("bitmap", "key") else v
        raise AttributeError(name)

    def __setattr__(self, name, value):
        if name == "bitmap":
            ctypes.memmove(self.s.bitmap, bytes(value), BITMAP_LEN)
        elif name in self.FIELDS:
            setattr(self.s, name, value)
        else:
            raise AttributeError(name)

    def on_frame(self, raw):
        m = Mem(raw)
        n = L.cc53_badge_on_frame(byref(self.s), m.p, m.n, self.out.p)
        m.free()
        return [self.out.get(n)] if n else []

    def button(self):
        n = L.cc53_badge_button(byref(self.s), self.out.p)
        return self.out.get(n) if n else None

    def sleep(self):
        L.cc53_badge_sleep(byref(self.s))

    def power_cycle(self):
        L.cc53_badge_power_cycle(byref(self.s))

    def dump(self):
        return self.out.get(L.cc53_badge_dump(byref(self.s), self.out.p))

    def available(self):
        return L.cc53_badge_available(byref(self.s))


class CEvil:
    """cc53_evil with the interface of cc.EvilBadge. urandom(n) is the random source."""

    def __init__(self, badge_id, key, plan=0, flags=cc.F_CON_START, urandom=None):
        self.s = EvilS()
        self.out = Mem(FRAME_MAX)
        self.requests = []

        @guarded()
        def rnd(ctx, out, n):
            ctypes.memmove(out, urandom(n), n)
        self._rnd = RANDOM_FN(rnd)
        call(L.cc53_evil_init, byref(self.s), badge_id, bytes(key), plan, flags, self._rnd, None)

    id = property(lambda self: self.s.id)
    plan = property(lambda self: self.s.plan)
    once = property(lambda self: self.s.once)
    seen = property(lambda self: self.s.seen)
    spent = property(lambda self: self.s.spent)
    flags = property(lambda self: self.s.flags)

    def set_plan(self, plan):
        L.cc53_evil_set_plan(byref(self.s), plan)

    def next_plan(self):
        return L.cc53_evil_next_plan(byref(self.s)).decode()

    def on_frame(self, raw):
        before = self.s.n_requests
        m = Mem(raw)
        n = L.cc53_evil_on_frame(byref(self.s), m.p, m.n, self.out.p)
        m.free()
        if self.s.n_requests != before:
            self.requests.append(self.s.last_request)
        return [self.out.get(n)] if n else []


class CIo:
    """A cc53_io made of a Python transport (write / read(timeout_ms)), a clock and a random source."""

    def __init__(self, transport, now=None, urandom=None, fifo=False):
        self.carry = b""

        @guarded(0)
        def rd(ctx, buf, cap, timeout_ms):
            data = self.carry or transport.read(timeout_ms)
            if len(data) > cap and not fifo:        # the vendo tests want read for read equality with Python
                raise AssertionError("transport returned %d bytes, room for %d" % (len(data), cap))
            data, self.carry = data[:cap], data[cap:]   # fifo: what does not fit stays in the "UART" for the next read
            if data:
                ctypes.memmove(buf, data, len(data))
            return len(data)

        @guarded()
        def wr(ctx, data, n):
            transport.write(ctypes.string_at(data, n))

        @guarded(0)
        def clock(ctx):
            return now() & 0xFFFFFFFF

        @guarded()
        def rnd(ctx, out, n):
            ctypes.memmove(out, urandom(n), n)
        self.keep = (READ_FN(rd), WRITE_FN(wr), NOW_FN(clock), RANDOM_FN(rnd))
        self.s = IoS(self.keep[0], self.keep[1], self.keep[2], self.keep[3], None)


RESCAN = {"credits": 0, "spent": 1, "none": 2}


class CVendo:
    """cc53_vendo with the interface (and the return values) of cc.Vendo."""

    def __init__(self, transport, keys, items=None, gate=True, rescan="credits", credits_bits=None, quirks=True,
                 on_dispense=None, timeout_ms=3000, now=None, urandom=None):
        self.io = CIo(transport, now, urandom)
        self.v = VendoS()
        self.sales, self.log = [], []
        self._keys = dict((i, (c_uint8 * 10)(*k)) for i, k in keys.items())

        @guarded()
        def key_for(user, badge_id):
            k = self._keys.get(badge_id)
            return ctypes.addressof(k) if k is not None else None

        @guarded()
        def dispense(user, row, col):
            if on_dispense:
                on_dispense(row, col)

        @guarded()
        def trace(user, is_tx, raw, n):
            self.log.append(("tx" if is_tx else "rx", ctypes.string_at(raw, n)))
        self.keep = (KEY_FN(key_for), DISPENSE_FN(dispense), TRACE_FN(trace))
        L.cc53_vendo_init(byref(self.v), byref(self.io.s), self.keep[0], None)
        self.v.on_dispense, self.v.on_trace = self.keep[1], self.keep[2]
        self.v.gate, self.v.rescan, self.v.quirks = int(gate), RESCAN[rescan], int(quirks)
        self.v.credits_bits, self.v.timeout_ms = credits_bits or 0, timeout_ms
        if items is not None:
            n = max(items)
            self._items = (ItemS * n)()
            self._codes = dict((idx, it[0].encode()) for idx, it in items.items())
            for idx, (code, price, row, col) in items.items():
                self._items[idx - 1] = ItemS(self._codes[idx], price, row, col)
            self.v.items, self.v.n_items = self._items, n

    @property
    def badge(self):
        if not self.v.has_badge:
            return None
        b = self.v.badge
        d = dump_dict(b.dump)
        d["id"], d["status"], d["seen"], d["credits"] = b.id, b.status, b.seen, b.credits
        return d

    def _sale(self, result):
        s = self.v.sale
        name = L.cc53_result_name(result).decode()
        assert s.result == result
        if name == "invalid":
            return {"result": name}
        r = {"result": name, "item": s.item, "price": s.price, "row": s.row, "col": s.col}
        if s.sent:
            r["requested"] = s.requested
        if name == "bad_confirm":
            r["why"] = L.cc53_why_name(s.why).decode()
        if name == "not_reduced":
            r["credits_before"], r["credits_after"] = s.credits_before, s.credits_after
        if name == "vended":
            self.sales.append((s.sold_to, s.item, s.price))
        return r

    def scan(self, tries=10):
        r = L.cc53_vendo_scan(byref(self.v), tries)
        assert L.cc53_result_name(r) in (b"scan_ok", b"scan_none") and (r == 1) == bool(self.v.has_badge)
        return self.badge

    def buy(self, code):
        return self._sale(L.cc53_vendo_buy(byref(self.v), code.encode()))

    def start_quest(self, badge_id):
        L.cc53_vendo_start_quest(byref(self.v), badge_id)

    def clear_egg(self, badge_id, egg_from):
        L.cc53_vendo_clear_egg(byref(self.v), badge_id, egg_from)


# ------------------------------------------------------------------------------------------ test fixtures
class Clock:
    """Simulated milliseconds. Time passes only when a read finds nothing (by the timeout it was given)."""

    def __init__(self, start=0):
        self.t = start

    def now(self):
        return self.t


class Rnd:
    """A reproducible random source with the signature of os.urandom."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.drawn = []

    def __call__(self, n):
        b = bytes(self.r.randrange(256) for _ in range(n))
        self.drawn.append(b)
        return b


class patched:
    """Temporarily replace the Python core's random source and clock."""

    def __init__(self, urandom=None, clock=None):
        self.new = {}
        if urandom is not None:
            self.new["_urandom"] = urandom
        if clock is not None:
            self.new["_now_ms"] = clock.now
            self.new["_diff_ms"] = lambda a, b: a - b

    def __enter__(self):
        self.old = dict((k, getattr(cc, k)) for k in self.new)
        for k, v in self.new.items():
            setattr(cc, k, v)

    def __exit__(self, *a):
        for k, v in self.old.items():
            setattr(cc, k, v)


class Loop:
    """A transport that hands what is written straight to one device and queues the replies.

    echo:    the writer also hears its own frames (an IR receiver sees its own LED)
    noise:   probability, per write, of unrelated traffic arriving around the reply
    chunked: replies arrive in random pieces instead of all at once
    """

    def __init__(self, device, clock, seed=0, echo=False, noise=0.0, chunked=False):
        self.device, self.clock, self.q = device, clock, b""
        self.r = random.Random(seed)
        self.echo, self.noise, self.chunked = echo, noise, chunked
        self.written, self.reads = [], []

    def _noise(self):
        k = self.r.randrange(6)
        if k == 0:
            return cc.build(1, cc.T_PING, self.r.randrange(0x300))
        if k == 1:
            return cc.build(1, cc.T_FOOD_OK, self.r.randrange(0x2FF), bytes([self.r.randrange(256)]))
        if k == 2:
            return bytes(self.r.randrange(256) for _ in range(self.r.randrange(1, 30)))
        if k == 3:
            return cc.build(1, cc.T_DUMP, self.r.randrange(0x2FF), bytes(self.r.randrange(256) for _ in range(134)))
        if k == 4:
            return cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
        return cc.build(1, cc.T_CONFIRM, self.r.randrange(0x2FF), bytes(self.r.randrange(256) for _ in range(10)))

    def write(self, data):
        data = bytes(data)
        self.written.append(data)
        if self.echo:
            self.q += data
        if self.noise and self.r.random() < self.noise:
            self.q += self._noise()
        for reply in self.device.on_frame(data) or []:
            self.q += bytes(reply)
        if self.noise and self.r.random() < self.noise:
            self.q += self._noise()

    def read(self, timeout_ms):
        if len(self.reads) < 200000:
            self.reads.append(timeout_ms)
        elif "runaway" not in CALLBACK_ERRORS:      # a wait that never ends: fail the test, do not eat the memory
            CALLBACK_ERRORS.append("runaway")
        if not self.q:
            self.clock.t += timeout_ms
            return b""
        n = min(len(self.q), FRAME_MAX)            # never more than the C parser guarantees room for
        if self.chunked:
            n = self.r.randrange(1, n + 1)
        out, self.q = self.q[:n], self.q[n:]
        return out


def make_vendo(impl, transport, keys, clock, urandom, **opts):
    if impl == "c":
        return CVendo(transport, keys, now=clock.now, urandom=urandom, **opts)
    return cc.Vendo(transport, keys, **opts)


BADGE_STATE = ("flags", "spent", "sick_from", "egg_from", "quest_id", "clicks", "died", "ate", "pooped", "knocked_up",
               "bitmap", "lfsr", "once", "hyron", "food", "poop", "count", "mode", "_nap", "hung")


def badge_state(b):
    return tuple(bytes(getattr(b, n)) if n == "bitmap" else (bool(getattr(b, n)) if n in ("_nap", "hung") else getattr(b, n))
                 for n in BADGE_STATE)


def evil_state(e):
    return (e.id, e.plan, e.once, e.seen, e.spent, e.flags, list(e.requests))


def device_state(d):
    while hasattr(d, "inner"):
        d = d.inner
    if isinstance(d, (cc.Badge, CBadge)):
        return badge_state(d)
    if isinstance(d, (cc.EvilBadge, CEvil)):
        return evil_state(d)
    return None


def new_badge(impl, bid, key, pings=0, con_started=True, awake=True):
    b = (CBadge if impl == "c" else cc.Badge)(bid, key, con_started, awake)
    for i in range(1, pings + 1):
        b.on_frame(cc.build(1, cc.T_PING, i))
    return b


def new_evil(impl, bid, key, plan, flags, urandom):
    if impl == "c":
        return CEvil(bid, key, plan, flags, urandom)
    return cc.EvilBadge(bid, key, plan, flags)          # draws from cc._urandom: patch it


# ---- scripted devices (pure Python, so they are the same thing in front of either Vendo)
class Mute:
    def on_frame(self, raw):
        return []


class Wrapped:
    """What a wrapped device does after it has sent a confirmation."""

    def __init__(self, inner, how, other=None, new_id=0x77):
        self.inner, self.how, self.other, self.new_id = inner, how, other, new_id
        self.confirmed = False

    def on_frame(self, raw):
        if self.confirmed and self.how == "mute":
            return []
        if self.confirmed and self.how == "swap":
            return self.other.on_frame(raw)
        out = self.inner.on_frame(raw)
        if out and cc.parse(out[0])[1] == cc.T_CONFIRM:
            self.confirmed = True
            if self.how == "learns":                # hears a new id between the two dumps
                self.inner.on_frame(cc.build(1, cc.T_PING, self.new_id))
        return out


DEFECTS = ("checksum", "id", "vendo once", "credits", "once high", "once low")


class Adversary:
    """A correct dump, then a confirmation with the chosen defects. status and the id are free."""

    def __init__(self, bid, key, defects=(), seen=100, status=1, flags=cc.F_CON_START, quest_id=0, debit=True, spent=0):
        self.id, self.key, self.defects, self.seen, self.status = bid, key, defects, seen, status
        self.flags, self.quest_id, self.debit = flags, quest_id, debit
        self.spent, self.once, self.n = spent, 0, 0

    def on_frame(self, raw):
        f = cc.parse(raw)
        if f is None or f[2] != cc.VENDO_ID:
            return []
        if f[1] == cc.T_DUMP_REQ:
            self.n += 1
            self.once = (0x1234 + 0x0101 * self.n) & 0xFFFF
            d = {"flags": self.flags, "spent": self.spent, "bitmap": cc.bitmap_first(self.seen), "once": self.once,
                 "quest_id": self.quest_id, "state": 0x0201, "food": 200}
            return [cc.build(self.status, cc.T_DUMP, self.id, cc.pack_dump(d))]
        if f[1] == cc.T_SPEND:
            p = cc.decrypt(self.key, f[3])
            want = (p[4] << 8) | p[5]
            plain = bytearray(cc.confirm_plain(self.id, p[6:9], want, self.once ^ 0xFFFF))
            if "id" in self.defects:
                plain[1] ^= 0x01
            if "vendo once" in self.defects:
                plain[3] ^= 0x10
            if "credits" in self.defects:
                plain[6] ^= 0x01
            if "once high" in self.defects:
                plain[7] = self.once >> 8
            if "once low" in self.defects:
                plain[8] = self.once & 0xFF
            plain[9] = (-sum(plain[:9])) & 0xFF
            if "checksum" in self.defects:
                plain[9] ^= 0x80
            if self.debit:
                self.spent = (self.spent + want) & 0xFFFF
            return [cc.build(self.status, cc.T_CONFIRM, self.id, cc.encrypt(self.key, bytes(plain)))]
        return []


# =========================================================================================== build checks
class Build(Case):
    def test_strict_flags_and_what_the_core_depends_on(self):
        """-std=c99 -Wall -Wextra -Wpedantic -Werror, and the object needs nothing but mem*/strcmp."""
        os.makedirs(BUILD, exist_ok=True)
        obj = os.path.join(BUILD, "cyphercon53_check.o")
        flags = ["-O2", "-ffreestanding", "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]
        r = subprocess.run([CLANG] + STRICT + flags + ["-c", "-o", obj, CORE_SRC], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout + r.stderr), (0, ""))
        nm = subprocess.run(["nm", "-u", obj], capture_output=True, text=True, check=True).stdout.split()
        undefined = set(s.lstrip("_") for s in nm)
        self.assertLessEqual(undefined, {"memcpy", "memmove", "memset", "memcmp", "strcmp", "bzero"}, undefined)

    def test_other_targets_compile(self):
        """Front end only (no C library for these targets here): a 16-bit int, two big-endian machines and three
        32-bit microcontroller families accept the core with the strict flags plus -Wconversion."""
        res = subprocess.run([CLANG, "-print-resource-dir"], capture_output=True, text=True, check=True).stdout.strip()
        base = ["-ffreestanding", "-nostdinc", "-isystem", os.path.join(res, "include"), "-isystem",
                os.path.join(HERE, "c_core_freestanding"), "-Wconversion", "-Wshadow", "-fsyntax-only"]
        probe = "typedef char int_is_16_bits[sizeof(int) == 2 ? 1 : -1];\n"
        r = subprocess.run([CLANG, "-target", "msp430-elf", "-fsyntax-only", "-x", "c", "-"], input=probe,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)                 # the 16-bit target really has a 16-bit int
        probe = "typedef char big_endian[__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? 1 : -1];\n"
        for t in ("powerpc-unknown-linux-gnu", "mips-unknown-linux-gnu"):
            r = subprocess.run([CLANG, "-target", t, "-fsyntax-only", "-x", "c", "-"], input=probe,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        for t in ("msp430-elf", "powerpc-unknown-linux-gnu", "mips-unknown-linux-gnu", "armv7m-none-eabi",
                  "riscv32-unknown-elf", "xtensa-esp32-elf"):
            r = subprocess.run([CLANG, "-target", t] + STRICT + base + [CORE_SRC], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout + r.stderr), (0, ""), t)

    def test_example_builds_and_runs(self):
        """examples/loopback.c: the wiring example, with the strict flags."""
        os.makedirs(BUILD, exist_ok=True)
        exe = os.path.join(BUILD, "loopback_check")
        r = subprocess.run([CLANG] + STRICT + ["-O2", "-o", exe, os.path.join(CDIR, "examples", "loopback.c"), CORE_SRC],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout + r.stderr), (0, ""))
        r = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.strip().split("\n")[-1], "loopback: ok")
        self.assertNotIn("FAIL", r.stdout)

    def test_only_the_three_allowed_headers(self):
        inc = []
        for name in ("cyphercon53.c", "cyphercon53.h"):
            inc += re.findall(r"^\s*#\s*include\s*([<\"][^>\"]+[>\"])", read_text(os.path.join(CDIR, name)), re.M)
        self.assertEqual(sorted(set(inc)), ['"cyphercon53.h"', "<stddef.h>", "<stdint.h>", "<string.h>"])

    def test_ctypes_mirrors_match_the_compiler(self):
        n = L.cc53_test_layout_count()
        seen = 0
        for i in range(n):
            name, value = L.cc53_test_layout_name(i).decode(), L.cc53_test_layout_value(i)
            struct, _, field = name.partition(".")
            mirror = MIRRORS[struct]
            mine = getattr(mirror, field).offset if field else ctypes.sizeof(mirror)
            self.assertEqual(mine, value, name)
            seen += 1
        fields = sum(len(m._fields_) + 1 for m in MIRRORS.values())
        self.assertEqual(seen, fields)                  # every field of every mirror was compared

    @unittest.skipUnless(SANITIZED, "only in the sanitizer run (make -C portable/c sanitize)")
    def test_sanitizer_reports_an_out_of_bounds_write_made_from_here(self):
        """The run is only worth something if a bad access made through ctypes is fatal."""
        code = ("import ctypes,sys\n"
                "L=ctypes.CDLL(sys.argv[1]); C=ctypes.CDLL(None)\n"
                "C.malloc.restype=ctypes.c_void_p; C.malloc.argtypes=[ctypes.c_size_t]\n"
                "L.cc53_test_canary_write.argtypes=[ctypes.c_void_p,ctypes.c_size_t]\n"
                "p=C.malloc(145); L.cc53_test_canary_write(p,int(sys.argv[2])); print('survived')\n")
        host = os.environ["CC53_PYHOST"]
        ok = subprocess.run([host, "-c", code, LIB_PATH, "144"], capture_output=True, text=True)
        self.assertEqual((ok.returncode, ok.stdout.strip()), (0, "survived"), ok.stderr[-400:])
        bad = subprocess.run([host, "-c", code, LIB_PATH, "145"], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("AddressSanitizer: heap-buffer-overflow", bad.stderr)
        self.assertNotIn("survived", bad.stdout)


# =========================================================================================== shared vectors
class Vectors(Case):
    def test_frames(self):
        for v in VEC["frames"]:
            raw = c_build(v["status"], v["type"], v["sender_id"], H(v["data"]))
            self.assertEqual(raw.hex(), v["frame"], v["note"])
            self.assertEqual(raw[-1], v["checksum"])
            self.assertEqual(c_parse(raw), (v["status"], v["type"], v["sender_id"], H(v["data"])))
        for v in VEC["bad_frames"]:
            self.assertIsNone(c_parse(H(v["frame"])), v["why"])
        want = dict((int(k, 16), n) for k, n in VEC["data_length_by_type"].items())
        for t in range(256):
            self.assertEqual(L.cc53_data_len(t), want.get(t, -1), t)
            self.assertEqual(L.cc53_data_len(t), cc.DATA_LEN.get(t, -1), t)
            self.assertEqual(bool(L.cc53_is_destructive(t)), t in (0x0A, 0xDE), t)
        n, out = call(L.cc53_reset_frame, "OUT", out=15)
        self.assertEqual((n, out), (15, cc.reset_frame()))

    def test_streams(self):
        for v in VEC["streams"]:
            data = H(v["bytes"])
            self.assertEqual([r.hex() for r in CParser().feed(data)], v["frames"], v["note"])
            p, got = CParser(), []
            for i in range(len(data)):                      # one byte at a time must give the same result
                got += [r.hex() for r in p.feed(data[i:i + 1])]
            self.assertEqual(got, v["frames"], v["note"] + " (bytewise)")

    def test_cipher(self):
        self.assertEqual((VEC["cipher"]["rounds"], VEC["cipher"]["word_bits"]), (26, 40))
        for v in VEC["cipher"]["vectors"]:
            self.assertEqual(c_encrypt(H(v["key"]), H(v["plain"])).hex(), v["cipher"], v["source"])
            self.assertEqual(c_decrypt(H(v["key"]), H(v["cipher"])).hex(), v["plain"], v["source"])

    def test_dumps(self):
        for v in VEC["dumps"]:
            f = c_parse(H(v["frame"]))
            self.assertEqual((f[0], f[1], f[2], f[3].hex()), (v["status"], 2, v["sender_id"], v["data"]))
            d = c_unpack_dump(H(v["data"]))
            for k, val in v["fields"].items():
                self.assertEqual(d[k].hex() if k == "bitmap" else d[k], val, k)
            self.assertEqual(c_seen_count(d["bitmap"]), v["seen_count"])
            self.assertEqual(L.cc53_server_credits(byref(dump_struct(d))), v["server_credits"])
            self.assertEqual(c_pack_dump(d).hex(), v["data"])
            self.assertEqual(c_build(v["status"], 2, v["sender_id"], c_pack_dump(d)).hex(), v["frame"])

    def test_dump_layout(self):
        """Each field of the layout table lands at its offset, big-endian, and nowhere else."""
        for name, off, size in VEC["dump_layout"]:
            value = bytes(range(0xA1, 0xA1 + size)) if name != "bitmap" else bytes((i * 7 + 1) & 0xFF for i in range(size))
            d = {name: value if name == "bitmap" else int.from_bytes(value, "big")}
            want = bytearray(134)
            want[off:off + size] = value
            self.assertEqual(c_pack_dump(d), bytes(want), name)
            back = c_unpack_dump(bytes(want))
            self.assertEqual(back[name], d[name], name)
            for k, x in back.items():
                if k != name:
                    self.assertFalse(any(x) if k == "bitmap" else x, (name, k))

    def test_handshakes(self):
        for v in VEC["handshakes"]:
            key, vo = H(v["key"]), H(v["vendo_once"])
            p3 = call(L.cc53_request_plain, "OUT", v["badge_id"], v["once_in_last_dump"], v["requested_credits"], vo, out=10)[1]
            self.assertEqual(p3.hex(), v["request_plain"])
            self.assertEqual(c_encrypt(key, p3).hex(), v["request_block"])
            self.assertEqual(c_build(0, 3, cc.VENDO_ID, c_encrypt(key, p3)).hex(), v["request_frame"])
            p4 = call(L.cc53_confirm_plain, "OUT", v["badge_id"], vo, v["requested_credits"], v["not_once"], out=10)[1]
            self.assertEqual(p4.hex(), v["confirm_plain"])
            self.assertEqual(c_encrypt(key, p4).hex(), v["confirm_block"])
            self.assertEqual(c_build(1, 4, v["badge_id"], c_encrypt(key, p4)).hex(), v["confirm_frame"])
            self.assertEqual(c_decrypt(key, H(v["confirm_block"])).hex(), v["confirm_plain"])

    def test_handshakes_through_the_vendo(self):
        """The C Vendo sends exactly the vector's request frame and accepts or rejects the vector's confirmation."""
        tested = 0
        for v in VEC["handshakes"]:
            if v["requested_credits"] <= 0:
                continue
            vec, state = v, {"spent": 0, "requests": []}

            class Scripted:
                def on_frame(self, raw):
                    t = cc.parse(raw)[1]
                    if t == cc.T_DUMP_REQ:
                        d = {"flags": 1, "spent": state["spent"], "bitmap": cc.bitmap_first(768), "once": vec["once_in_last_dump"]}
                        return [cc.build(1, cc.T_DUMP, vec["badge_id"], cc.pack_dump(d))]
                    if t == cc.T_SPEND:
                        state["requests"].append(raw.hex())
                        state["spent"] += vec["requested_credits"]
                        return [H(vec["confirm_frame"])]
                    return []
            for impl in ("c", "py"):
                state["spent"], state["requests"] = 0, []
                clock, sold = Clock(), []
                rnd = lambda n: H(vec["vendo_once"])        # noqa: E731
                with patched(rnd, clock):
                    vendo = make_vendo(impl, Loop(Scripted(), clock), {v["badge_id"]: H(v["key"])}, clock, rnd,
                                       items={1: ("1", v["requested_credits"], 2, 3)}, gate=False,
                                       on_dispense=lambda r, c: sold.append((r, c)))
                    self.assertIsNotNone(vendo.scan())
                    r = vendo.buy("1")
                self.assertEqual(state["requests"], [v["request_frame"]], impl)
                if v["server_accepts_confirm"]:
                    self.assertEqual((r["result"], sold), ("vended", [(2, 3)]), impl)
                else:
                    self.assertEqual((r["result"], r["why"], sold), ("bad_confirm", "once unchanged", []), impl)
                tested += 1
        self.assertEqual(tested, 2 * len(VEC["handshakes"]))

    def test_price_to_request(self):
        for v in VEC["price_to_request"]:
            self.assertEqual(L.cc53_price_to_request(v["price"]), v["request_field"], v["price"])
            self.assertEqual("%04X" % v["price"], v["sprintf_04X"])

    def test_item_table(self):
        self.assertEqual(len(VEC["server"]["items"]), 38)
        for it in VEC["server"]["items"]:
            c = C_ITEMS[it["index"] - 1]
            self.assertEqual((c.code.decode(), c.price, c.row, c.col), (it["code"], it["price"], it["row"], it["col"]))
            self.assertEqual(cc.ITEMS[it["index"]], (it["code"], it["price"], it["row"], it["col"]))

    def test_badge_scenarios(self):
        checked = 0
        for sc in VEC["badge_scenarios"]:
            b = CBadge(sc["badge_id"], H(sc["key"]))
            if "spend" in sc["name"]:                       # that one starts from a badge that has met 40 others
                for i in range(1, 41):
                    b.on_frame(cc.build(1, 0, i))
            for st in sc["steps"]:
                if "rx" in st:
                    self.assertEqual([x.hex() for x in b.on_frame(H(st["rx"]))], st["tx"], sc["name"])
                    if st.get("hung"):
                        self.assertTrue(b.hung)
                        continue
                elif st.get("button"):
                    b.button()
                elif st.get("timers_expire"):
                    b.sleep()
                elif st.get("power_cycle"):
                    b.power_cycle()
                else:
                    self.fail("unknown step %r" % st)
                a = st.get("after")
                if a:
                    got = dict(flags=b.flags, spent=b.spent, seen_count=c_seen_count(b.bitmap), firmware_count=b.count,
                               mode=b.mode, once=b.once, food=b.food, poop=b.poop, egg_from=b.egg_from,
                               sick_from=b.sick_from, quest_id=b.quest_id)
                    self.assertEqual(dict((k, got[k]) for k in a), a, sc["name"])
                    checked += 1
        self.assertGreater(checked, 25)

    def test_server_confirm_checks_in_order(self):
        """vectors 'server.confirm_checks_in_order': with two defects, the earlier check names the failure."""
        self.assertEqual(len(VEC["server"]["confirm_checks_in_order"]), 5)
        order = ["checksum", "id", "vendo once", "credits", "once high"]
        names = {"once high": "once unchanged", "once low": "once unchanged"}
        bid, key = 0x0123, H("297e3d00e91c79b15684")
        for i, first in enumerate(order):
            for second in order[i:] + ["once low"]:
                for impl in ("c", "py"):
                    clock, rnd = Clock(), Rnd(5)
                    with patched(rnd, clock):
                        v = make_vendo(impl, Loop(Adversary(bid, key, (first, second)), clock), {bid: key}, clock, rnd)
                        v.scan()
                        r = v.buy("42")
                    self.assertEqual((r["result"], r["why"]), ("bad_confirm", names.get(first, first)), (first, second, impl))

    def test_evil_badge_plans(self):
        """Request and confirmation frames of the three plans, and what each plan's dumps claim before and after."""
        key, bid = H(VEC["handshakes"][1]["key"]), 0x01B5
        self.assertEqual(VEC["handshakes"][1]["badge_id"], bid)
        for plan, v in enumerate(VEC["evil_badge_plans"]):
            self.assertEqual(L.cc53_evil_plan_name(plan).decode(), v["plan"])
            self.assertEqual(cc.EvilBadge.PLANS[plan], v["plan"])
            once = cc.decrypt(key, cc.parse(H(v["request_frame"]))[3])[2:4]
            for impl in ("c", "py"):
                rnd = lambda n: once                        # noqa: E731
                with patched(rnd):
                    e = new_evil(impl, bid, key, plan, cc.F_CON_START, rnd)
                    for which, frame in (("dump_before", None), ("dump_after", v["request_frame"])):
                        if frame:
                            self.assertEqual([x.hex() for x in e.on_frame(H(frame))], [v["confirm_frame"]], (impl, plan))
                        d = c_unpack_dump(cc.parse(e.on_frame(cc.build(0, 1, cc.VENDO_ID))[0])[3])
                        seen, signed = c_seen_count(d["bitmap"]), L.cc53_server_credits(byref(dump_struct(d)))
                        self.assertEqual({"seen": seen, "spent": d["spent"], "signed_credits": signed,
                                          "credits_16bit": signed & 0xFFFF}, v[which], (impl, plan, which))

    def test_sections_this_file_covers(self):
        """Fails when the vector file grows a section nobody decided about."""
        covered = {"frames", "data_length_by_type", "bad_frames", "streams", "cipher", "dumps", "dump_layout",
                   "handshakes", "price_to_request", "badge_scenarios", "server", "evil_badge_plans"}
        not_in_either_core = {"keygen"}                     # how the 2022 keys were generated: no API in either core
        self.assertEqual(set(VEC) - {"about", "conventions"}, covered | not_in_either_core)


# =========================================================================================== C against Python
class Primitives(Case):
    def test_cipher_random(self):
        r = random.Random(1)
        for _ in range(trials(1500)):
            key, block = bytes(r.randrange(256) for _ in range(10)), bytes(r.randrange(256) for _ in range(10))
            e = c_encrypt(key, block)
            self.assertEqual(e, cc.encrypt(key, block))
            self.assertEqual(c_decrypt(key, block), cc.decrypt(key, block))
            self.assertEqual(c_decrypt(key, e), block)

    def test_cipher_in_place(self):
        r = random.Random(2)
        for fn, ref in ((L.cc53_encrypt, cc.encrypt), (L.cc53_decrypt, cc.decrypt)):
            for _ in range(50):
                key, block = bytes(r.randrange(256) for _ in range(10)), bytes(r.randrange(256) for _ in range(10))
                m, k = Mem(block), Mem(key)
                fn(k.p, m.p, m.p)
                self.assertEqual(m.get(), ref(key, block))
                m.free()
                k.free()

    def test_build_and_parse_random(self):
        r = random.Random(3)
        types = sorted(cc.DATA_LEN)
        for _ in range(trials(3000)):
            t = r.choice(types + [r.randrange(256)])
            n = cc.DATA_LEN.get(t, r.randrange(0, 20)) if r.random() < 0.8 else r.randrange(0, 135)
            status, sid, data = r.randrange(256), r.randrange(0x10000), bytes(r.randrange(256) for _ in range(n))
            raw = c_build(status, t, sid, data)
            self.assertEqual(raw, cc.build(status, t, sid, data))
            if r.random() < 0.5:                            # damage it
                raw = bytearray(raw)
                k = r.randrange(4)
                if k == 0:
                    raw[r.randrange(len(raw))] ^= 1 << r.randrange(8)
                elif k == 1:
                    raw = raw[:r.randrange(len(raw))]
                elif k == 2:
                    raw += bytes([r.randrange(256)])
                else:
                    raw[7] = r.randrange(256)
                raw = bytes(raw)
            self.assertEqual(c_parse(raw), cc.parse(raw), raw.hex())
        self.assertEqual(call(L.cc53_build, "OUT", 0, 0, 0, bytes(135), 135, out=160)[0], 0)     # too long: refused
        self.assertIsNone(c_parse(b""))

    def random_stream(self, r):
        out = b""
        for _ in range(r.randrange(1, 12)):
            k = r.random()
            t = r.choice(sorted(cc.DATA_LEN))
            good = cc.build(r.randrange(4), t, r.randrange(0x300), bytes(r.randrange(256) for _ in range(cc.DATA_LEN[t])))
            if k < 0.45:
                out += good
            elif k < 0.55:
                out += bytes(r.randrange(256) for _ in range(r.randrange(40)))
            elif k < 0.65:
                out += good[:r.randrange(len(good))]         # cut short, something else follows
            elif k < 0.75:
                bad = bytearray(good)
                bad[r.randrange(6, len(bad))] ^= 1 << r.randrange(8)
                out += bytes(bad)
            elif k < 0.85:                                   # a dump header whose "data" is whole small frames
                fake = bytearray(cc.build(1, 2, r.randrange(0x300), bytes(134)))
                inner = b"".join(cc.build(1, r.choice([0, 1, 12]), r.randrange(0x300)) for _ in range(r.randrange(1, 9)))
                fake[10:10 + len(inner)] = inner
                out += bytes(fake[:r.randrange(11, 146)])
            elif k < 0.93:
                out += b"Smash?"[:r.randrange(1, 7)] * r.randrange(1, 4)
            else:
                out += cc.build(1, 0xEE, r.randrange(0x300), bytes(r.randrange(256) for _ in range(r.randrange(8))))
        return out

    def test_stream_parser_random(self):
        r = random.Random(4)
        frames = 0
        for trial in range(trials(600)):
            data = self.random_stream(r)
            want = cc.Parser().feed(data)
            frames += len(want)
            self.assertEqual(CParser().feed(data), want, "trial %d whole" % trial)
            p, got, i = CParser(), [], 0
            while i < len(data):                            # any chunking gives the same frames in the same order
                n = r.choice([1, 1, 2, 3, 7, 50, 144, 145, 146, 300, 1000])
                got += p.feed(data[i:i + n])
                i += n
            self.assertEqual(got, want, "trial %d chunked" % trial)
        self.assertGreater(frames, trials(600))
        stat("parser: random streams (whole and chunked)", trials(600))
        stat("parser: frames found in them", frames)

    def test_stream_parser_buffer_limits(self):
        p = CParser()
        self.assertEqual(call(L.cc53_parser_push, byref(p.s), bytes(1000), 1000)[0], PARSER_BUF)   # takes what fits
        self.assertEqual(call(L.cc53_parser_push, byref(p.s), b"x", 1)[0], 0)
        self.assertEqual(call(L.cc53_parser_next, byref(p.s), None)[0], 0)
        self.assertEqual(p.s.len, 5)                        # only a possible partial header is kept
        dump = cc.build(1, 2, 5, bytes(134))
        call(L.cc53_parser_push, byref(p.s), dump[:144], 144)
        self.assertEqual(call(L.cc53_parser_next, byref(p.s), None)[0], 0)
        self.assertGreaterEqual(PARSER_BUF - p.s.len, FRAME_MAX)   # room for a whole frame after a drained parser
        call(L.cc53_parser_push, byref(p.s), dump[144:], 1)
        self.assertEqual(call(L.cc53_parser_next, byref(p.s), None)[0], 145)   # NULL discards the frame

    def test_to_pulses(self):
        r = random.Random(5)
        for _ in range(trials(500)):
            data = bytes(r.choice([0, 0xFF, 0x55, 0xAA, r.randrange(256)]) for _ in range(r.randrange(1, 150)))
            bit_us = r.choice([333, 333, 333, 417, 104, 1, 1000])
            want = cc.to_pulses(data, bit_us)
            n, got = c_to_pulses(data, bit_us)
            self.assertEqual((n, got), (len(want), want))
            self.assertLessEqual(n, 10 * len(data))         # CC53_PULSES_MAX
            cap = r.randrange(0, len(want) + 1)             # a small buffer: the count is still reported
            n, got = c_to_pulses(data, bit_us, cap)
            self.assertEqual((n, got), (len(want), want[:cap]))
        self.assertEqual(c_to_pulses(bytes([0x55] * 145))[0], 1449)             # the worst case: ten edges a byte

    def test_to_pulses_of_nothing_is_nothing(self):
        """The one deliberate difference from the Python core, which returns [0] (one zero-length mark)."""
        self.assertEqual(c_to_pulses(b"", cap=4), (0, []))
        self.assertEqual(cc.to_pulses(b""), [0])

    def test_from_pulses(self):
        r = random.Random(6)
        decoded = 0
        for trial in range(trials(700)):
            bit_us = r.choice([333, 333, 333, 417, 104, 1000])
            k = r.random()
            if k < 0.4:                                     # clean, then with timing error under half a bit
                data = bytes(r.randrange(256) for _ in range(r.randrange(1, 60)))
                dur = cc.to_pulses(data, bit_us)
                self.assertEqual(c_from_pulses(dur, bit_us), (len(data), data))
                dur = [max(1, d + r.randrange(-(bit_us // 2) + 1, bit_us // 2)) for d in dur]
                self.assertEqual(c_from_pulses(dur, bit_us)[1], data)
            elif k < 0.7:                                   # a real train with damage: runt pulses, long gaps
                data = bytes(r.randrange(256) for _ in range(r.randrange(1, 40)))
                dur = cc.to_pulses(data, bit_us)
                for _ in range(r.randrange(1, 6)):
                    i = r.randrange(len(dur))
                    dur[i] = r.choice([0, 1, bit_us // 2, bit_us // 2 + 1, bit_us * 9, bit_us * 10, bit_us * 11, bit_us * 19,
                                       bit_us * 20, bit_us * 33, bit_us * 500, r.randrange(bit_us * 12)])
            else:                                           # anything at all
                dur = [r.choice([r.randrange(bit_us * 12), r.randrange(bit_us * 3), bit_us * r.randrange(40)])
                       for _ in range(r.randrange(0, 120))]
            want = cc.from_pulses(dur, bit_us)
            n, got = c_from_pulses(dur, bit_us)
            self.assertEqual((n, got), (len(want), want), "trial %d" % trial)
            self.assertLessEqual(n, (len(dur) + 1) // 2)    # the bound the header gives for sizing the buffer
            decoded += n
            cap = r.randrange(0, len(want) + 1)
            self.assertEqual(c_from_pulses(dur, bit_us, cap), (len(want), want[:cap]))
        self.assertGreater(decoded, 1000)
        stat("pulses: random trains decoded by both", trials(700))
        stat("pulses: bytes decoded from them", decoded)

    def test_from_pulses_very_long_durations(self):
        """Durations up to 2^32-1 us decode like the same train with every duration clipped to 100 bits
        (the Python core would build a list of millions of bits)."""
        r = random.Random(7)
        for _ in range(trials(200)):
            data = bytes(r.randrange(256) for _ in range(r.randrange(1, 30)))
            dur = cc.to_pulses(data)
            for _ in range(r.randrange(1, 5)):
                dur[r.randrange(len(dur))] = r.choice([0xFFFFFFFF, 0xFFFFFFFE, 0x80000000, 3000000, 0xFFFFFFFF - 166])
            want = cc.from_pulses([min(d, 33300) for d in dur])
            self.assertEqual(c_from_pulses(dur), (len(want), want))
        self.assertEqual(c_from_pulses([333, 333], 0), (0, b""))      # bit_us 0: nothing, no division by zero

    def test_dump_random(self):
        r = random.Random(8)
        for _ in range(trials(400)):
            data = bytes(r.randrange(256) for _ in range(134))
            d = cc.unpack_dump(data)
            self.assertEqual(c_unpack_dump(data), d)
            self.assertEqual(c_pack_dump(d), cc.pack_dump(d))
            self.assertEqual(c_seen_count(d["bitmap"]), cc.seen_count(d["bitmap"]))
            self.assertEqual(L.cc53_server_credits(byref(dump_struct(d))), cc.server_credits(d))
        for n in list(range(0, 770)) + [1000, 0xFFFF]:
            want = cc.bitmap_first(min(n, 768))
            self.assertEqual(call(L.cc53_bitmap_first, "OUT", n, out=96)[1], want, n)

    def test_plaintexts_and_price_random(self):
        r = random.Random(9)
        for _ in range(trials(2000)):
            bid, once, credits, other = (r.randrange(0x10000) for _ in range(4))
            vo = bytes(r.randrange(256) for _ in range(3))
            self.assertEqual(call(L.cc53_request_plain, "OUT", bid, once, credits, vo, out=10)[1],
                             cc.request_plain(bid, once, credits, vo))
            self.assertEqual(call(L.cc53_confirm_plain, "OUT", bid, vo, credits, other, out=10)[1],
                             cc.confirm_plain(bid, vo, credits, other))
        for price in list(range(0, 70000)) + [r.randrange(1 << 32) for _ in range(5000)] + [0xFFFFFFFF, 0x100000, 0xFFFFF]:
            self.assertEqual(L.cc53_price_to_request(price), cc.price_to_request(price), price)

    def c_key_line(self, line):
        raw = line.encode("latin-1")
        bid = c_uint16(0xEEEE)
        r, key = call(L.cc53_parse_key_line, raw, len(raw), byref(bid), "OUT", out=10)
        return (r, bid.value, key) if r == 1 else (r, None, None)

    def test_key_lines(self):
        self.assertEqual(self.c_key_line("428,27de614313f70a4147ea"), (1, 428, H("27de614313f70a4147ea")))
        self.assertEqual(self.c_key_line("  4 2 8 , 27DE 6143 13f70a4147ea trailing"), (1, 428, H("27de614313f70a4147ea")))
        for line in ("", "   ", "\r\n", "# 1,00112233445566778899", "  #x"):
            self.assertEqual(self.c_key_line(line)[0], 0, repr(line))
            self.assertEqual(cc.load_keys(line), {})
        for line in ("428", "428,", ",00112233445566778899", "428,0011223344556677889", "x,00112233445566778899",
                     "428,0011223344556677889g", "65536,00112233445566778899", "428,0011,2233445566778899", "-1,00112233445566778899"):
            self.assertEqual(self.c_key_line(line)[0], -1, repr(line))
        r = random.Random(10)
        accepted = 0
        for _ in range(trials(4000)):
            if r.random() < 0.6:
                line = "%s%d%s,%s%s" % (r.choice(["", " ", "\t"]), r.randrange(70000), r.choice(["", " "]),
                                        "".join(r.choice("0123456789abcdefABCDEF") + r.choice(["", "", " "]) for _ in range(r.choice([20, 20, 20, 19, 24]))),
                                        r.choice(["", "\r", " # note", ",x"]))
            else:
                line = "".join(r.choice("0123456789abcdefAF ,#g\t") for _ in range(r.randrange(40)))
            got = self.c_key_line(line)
            if got[0] == 1:                                 # whatever the C core accepts, the Python core reads the same way
                self.assertEqual(cc.load_keys(line), {got[1]: got[2]}, repr(line))
                accepted += 1
            elif got[0] == 0:
                self.assertEqual(cc.load_keys(line), {}, repr(line))
        self.assertGreater(accepted, trials(4000) // 4)

    def test_key_file_of_2022(self):
        path = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
        if not os.path.exists(path):
            self.skipTest("key file not present")
        text = read_text(path)
        keys = {}
        for line in text.split("\n"):
            r, bid, key = self.c_key_line(line)
            self.assertIn(r, (0, 1), repr(line))
            if r == 1:
                keys[bid] = key
        self.assertEqual(keys, cc.load_keys(text))
        self.assertGreater(len(keys), 500)


BADGE_IDS = [0x0123, 0x01B5, 0x000A, 0x0200, 0x0250, 0x0289, 0x02A5, 0x02C3, 0x02E1, 0x02FE, 0x0000, 0x01FF]
SENDERS = [0x000, 0x033, 0x200, 0x23F, 0x240, 0x241, 0x27F, 0x280, 0x289, 0x29F, 0x2A0, 0x2A3, 0x2BF, 0x2C0, 0x2C1, 0x2DF, 0x2E0, 0x2E5,
           0x2FE, 0x2FF, 0x300, 0xADBE, 0xFFFF]


def random_badge_frame(r, bid, key, once):
    """One frame a badge might hear: every type, every sender class, mostly well-formed."""
    t = r.choice([0, 0, 0, 0, 0, 1, 1, 1, 2, 3, 3, 3, 4, 5, 6, 7, 7, 7, 8, 9, 0x0A, 0x0B, 0x0C, 0xDE])
    sid = r.choice([cc.VENDO_ID, cc.VENDO_ID, cc.VENDO_ID, r.randrange(0x300), r.randrange(0x300), r.choice(SENDERS), bid])
    data = bytearray(r.randrange(256) for _ in range(cc.DATA_LEN[t]))
    if t in (5, 6, 7, 9, 0x0A, 0x0B) and r.random() < 0.7:
        data[0:2] = bytes([bid >> 8, bid & 0xFF])
    if t == 5 and r.random() < 0.5:                         # a Hyr0n id that will actually show up
        data[0:2] = bytes([0x02, 0x41]) if r.random() < 0.5 else bytes([0x00, 0x33])
    if t == 7:
        if r.random() < 0.6:
            sid = r.choice([0x2E0, 0x2E5, 0x2FE, 0x2FF])
        if r.random() < 0.7:
            data[2] = r.choice([0, 1, 10, 50, 100, 173, 174, 175, 255])
    if t == 0xDE and r.random() < 0.5:
        sid, data = cc.RESET_ID, bytearray(cc.RESET_DATA)
    if t == 3 and r.random() < 0.85:                        # a correctly keyed request, sometimes for too much
        amount = r.choice([0, 0, 1, 1, 5, 50, 300, 5000, 0xFFFF])
        plain = bytearray(cc.request_plain(bid, once, amount, bytes(r.randrange(255) for _ in range(3))))
        if r.random() < 0.1:                                # right id, right once, wrong checksum
            plain[r.choice([4, 5, 6, 7, 8, 9])] ^= 1 << r.randrange(8)
        data = bytearray(cc.encrypt(key, bytes(plain)))
        if r.random() < 0.1:
            data[r.randrange(10)] ^= 1 << r.randrange(8)
        sid = cc.VENDO_ID if r.random() < 0.9 else sid
    raw = bytearray(cc.build(r.choice([0, 1, 1, 1, 2, 3, 0xFF]), t, sid, data))
    k = r.random()
    if k < 0.02:
        raw[r.randrange(len(raw))] ^= 1 << r.randrange(8)
    elif k < 0.03:
        raw = raw[:r.randrange(len(raw) + 1)]
    elif k < 0.04:
        raw += bytes([r.randrange(256)])
    return bytes(raw)


class BadgeDifferential(Case):
    """The same frames into the C Badge and the Python Badge: the same bytes out, the same state, the same dumps."""

    def poke(self, r, pair, bid):
        """State that time or the user would change on a real badge, set the same way on both."""
        k = r.randrange(9)
        for b in pair:
            if k == 0:
                b.flags |= cc.F_DEAD
                b.mode = cc.MODE_DEAD
            elif k == 1:
                b.food, b.poop = 255 - (bid & 0x3F), bid & 0x3F
            elif k == 2:
                b.food, b.poop = 81 + (bid & 7), 3
            elif k == 3:
                b.count = (0xFFFF, 0xFFFE, 0x00FE, 49, 50, 0x0132)[bid % 6]
            elif k == 4:
                b.spent = (0, 0xFFF0, 0xFFFF, 40)[bid % 4]
            elif k == 5:
                b.ate, b.pooped, b.knocked_up, b.clicks = 0xFFFF, 0xFFFE, 0xFFFF, 0xFFFFFE
            elif k == 6:
                b.flags |= cc.F_EGG
                b.egg_from = 0x0205
            elif k == 7:
                b.quest_id = (0x0241, 0x0200, 0x0100, 0)[bid % 4]
            else:
                b.flags &= ~(cc.F_PINK_EYE | cc.F_CURED) & 0xFF

    def test_random_traffic(self):
        replies = dumps = spends = frames = states = 0
        n_seeds = trials(600)
        for seed in range(n_seeds):
            r = random.Random(1000 + seed)
            bid = r.choice(BADGE_IDS)
            key = bytes(r.randrange(256) for _ in range(10))
            con, awake = r.random() < 0.85, r.random() < 0.85
            a, b = cc.Badge(bid, key, con, awake), CBadge(bid, key, con, awake)
            self.assertEqual(badge_state(b), badge_state(a), "seed %d at start" % seed)
            for step in range(200):
                what, where = r.random(), "seed %d step %d" % (seed, step)
                if what < 0.04:
                    self.assertEqual(b.button(), a.button(), where)
                elif what < 0.07:
                    a.sleep()
                    b.sleep()
                elif what < 0.09:
                    a.power_cycle()
                    b.power_cycle()
                elif what < 0.12:
                    self.poke(r, (a, b), bid + step)
                elif what < 0.14:
                    da, db = a.dump(), b.dump()
                    self.assertEqual(db, da, where)
                    self.assertEqual(c_unpack_dump(db[10:-1]), cc.unpack_dump(da[10:-1]))
                    self.assertEqual(b.available(), a.available(), where)
                    dumps += 1
                else:
                    raw = random_badge_frame(r, bid, key, a.once)
                    ra, rb = a.on_frame(raw), b.on_frame(raw)
                    self.assertEqual([x.hex() for x in rb], [x.hex() for x in ra], "%s frame %s" % (where, raw.hex()))
                    self.assertLessEqual(len(ra), 1)        # the C interface relies on this
                    frames += 1
                    replies += len(ra)
                    spends += sum(1 for x in ra if x[7] == cc.T_CONFIRM)
                self.assertEqual(badge_state(b), badge_state(a), where)
                states += 1
            self.assertEqual(b.dump(), a.dump(), "seed %d final dump" % seed)
            dumps += 1
        self.assertGreater(replies, n_seeds * 5)
        self.assertGreater(spends, n_seeds // 3)
        self.assertGreater(dumps, n_seeds)
        stat("badge: random seeds", n_seeds)
        stat("badge: frames fed to both", frames)
        stat("badge: replies compared", replies)
        stat("badge: spend confirmations among them", spends)
        stat("badge: dumps compared", dumps)
        stat("badge: full-state comparisons", states)

    def test_reply_may_overwrite_the_frame(self):
        """out == raw is allowed: the documented way to run with a single frame buffer."""
        r = random.Random(11)
        for seed in range(trials(40)):
            bid, key = r.choice(BADGE_IDS), bytes(r.randrange(256) for _ in range(10))
            a, b = cc.Badge(bid, key), CBadge(bid, key)
            for step in range(150):
                raw = random_badge_frame(r, bid, key, a.once)
                ra = a.on_frame(raw)
                m = Mem(max(len(raw), FRAME_MAX))
                ctypes.memmove(m.p, raw, len(raw))
                n = L.cc53_badge_on_frame(byref(b.s), m.p, len(raw), m.p)
                self.assertEqual([m.get(n)] if n else [], ra, "seed %d step %d" % (seed, step))
                m.free()
                self.assertEqual(badge_state(b), badge_state(a))


class BadgeDirected(Case):
    """A few rules that random traffic reaches too rarely to rely on, on both cores."""

    def pair(self, bid=0x0123):
        key = H("297e3d00e91c79b15684")
        return cc.Badge(bid, key), CBadge(bid, key)

    def feed(self, pair, raw):
        out = [b.on_frame(raw) for b in pair]
        self.assertEqual(out[1], out[0])
        self.assertEqual(badge_state(pair[1]), badge_state(pair[0]))
        return out[1]

    def test_no_hyron_is_not_id_zero(self):
        pair = self.pair()
        for b in pair:
            b.flags |= cc.F_DEAD
            b.mode = cc.MODE_DEAD
        self.feed(pair, cc.build(1, cc.T_PING, 0))                      # id 0 is nobody special yet
        self.assertTrue(pair[1].flags & cc.F_DEAD)
        self.feed(pair, cc.build(1, cc.T_HYRON, 7, bytes([0, 0])))       # now id 0 is the Hyr0n
        self.assertTrue(pair[1].flags & cc.F_DEAD)
        self.feed(pair, cc.build(1, cc.T_PING, 0))
        self.assertFalse(pair[1].flags & cc.F_DEAD)
        self.assertEqual(pair[1].mode, cc.MODE_ACTIVE)
        self.feed(pair, cc.build(1, cc.T_PING, 9))                      # awake for that one frame only
        self.assertEqual(pair[1].mode, cc.MODE_SLEEP)

    def test_second_uber_hangs_until_power_cycle(self):
        pair = self.pair()
        uber = cc.build(0, cc.T_UBER, cc.VENDO_ID, bytes([0x01, 0x23]))
        dump_req = cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
        self.feed(pair, uber)
        self.assertEqual(len(self.feed(pair, dump_req)), 1)
        self.feed(pair, uber)
        self.assertTrue(pair[1].hung)
        self.assertEqual(self.feed(pair, dump_req), [])                 # deaf
        for b in pair:
            b.power_cycle()
        self.assertEqual(badge_state(pair[1]), badge_state(pair[0]))
        self.assertFalse(pair[1].hung)
        self.assertEqual(len(self.feed(pair, dump_req)), 1)
        self.feed(pair, uber)                                           # still primed: the flag is persistent
        self.assertTrue(pair[1].hung)

    def test_reset_frame_wipes_and_keeps_the_running_count(self):
        pair = self.pair()
        for i in range(1, 30):
            self.feed(pair, cc.build(1, cc.T_PING, i))
        self.assertEqual((pair[1].count, c_seen_count(pair[1].bitmap)), (30, 30))
        self.feed(pair, cc.reset_frame())
        self.assertEqual((pair[1].flags, pair[1].count, c_seen_count(pair[1].bitmap), pair[1].mode), (0, 30, 0, cc.MODE_DEAD))


class EvilDifferential(Case):
    """The EvilBadge plans: the same random source gives the same bytes."""

    def test_random_traffic(self):
        confirms = dumps = frames = 0
        n_seeds = trials(300)
        for seed in range(n_seeds):
            r = random.Random(2000 + seed)
            bid = r.choice([0x01B5, 0x0123, 0x000A, 0x0A0A, 0x02FF, 0x7777, r.randrange(0x10000)])
            key = bytes(r.randrange(256) for _ in range(10))
            plan, flags = r.randrange(0, 7), r.choice([cc.F_CON_START, cc.F_CON_START, 0x21, 0xFF, 0])
            ra_src, rb_src = Rnd(seed), Rnd(seed)
            if r.random() < 0.1:                            # a random source that says 0, 0: the once must not be 0
                ra_src = rb_src = lambda n: bytes(n)
            with patched(ra_src):
                a = cc.EvilBadge(bid, key, plan, flags)
                b = CEvil(bid, key, plan, flags, rb_src)
                for step in range(120):
                    where = "seed %d step %d" % (seed, step)
                    k = r.random()
                    if k < 0.3:
                        raw = cc.build(r.randrange(4), cc.T_DUMP_REQ, cc.VENDO_ID if r.random() < 0.9 else r.randrange(0x300))
                    elif k < 0.75:
                        amount = r.choice([0, 1, 37, 75, 0x1000, 0x1000, 0xFFFF, r.randrange(0x10000)])
                        usekey = key if r.random() < 0.9 else bytes(r.randrange(256) for _ in range(10))
                        usebid = bid if r.random() < 0.9 else r.randrange(0x10000)
                        plain = bytearray(cc.request_plain(usebid, r.choice([a.once, r.randrange(0x10000)]), amount, bytes(r.randrange(255) for _ in range(3))))
                        if r.random() < 0.1:                # the right id with a wrong checksum
                            plain[r.randrange(2, 10)] ^= 1 << r.randrange(8)
                        raw = cc.build(0, cc.T_SPEND, cc.VENDO_ID if r.random() < 0.9 else bid, cc.encrypt(usekey, bytes(plain)))
                    elif k < 0.8:
                        self.assertEqual(b.next_plan(), a.next_plan(), where)
                        continue
                    elif k < 0.83:
                        p = r.randrange(0, 1000)
                        a.set_plan(p)
                        b.set_plan(p)
                        continue
                    else:
                        t = r.choice(sorted(cc.DATA_LEN))
                        raw = cc.build(1, t, r.choice([cc.VENDO_ID, bid, 5]), bytes(r.randrange(256) for _ in range(cc.DATA_LEN[t])))
                        if r.random() < 0.3:
                            raw = raw[:-1] + bytes([raw[-1] ^ 1])
                    xa, xb = a.on_frame(raw), b.on_frame(raw)
                    frames += 1
                    self.assertEqual([x.hex() for x in xb], [x.hex() for x in xa], where)
                    self.assertEqual(evil_state(b), evil_state(a), where)
                    confirms += sum(1 for x in xa if x[7] == cc.T_CONFIRM)
                    dumps += sum(1 for x in xa if x[7] == cc.T_DUMP)
                    if xa and xa[0][7] == cc.T_DUMP:
                        self.assertNotEqual(a.once, 0)
        self.assertGreater(confirms, n_seeds * 10)
        self.assertGreater(dumps, n_seeds * 10)
        stat("evil: random seeds", n_seeds)
        stat("evil: frames fed to both", frames)
        stat("evil: confirmations compared", confirms)
        stat("evil: dumps compared", dumps)


class ServeDifferential(Case):
    """cc53_serve_step in a loop against cc.serve on the same scripted line."""

    class Line:
        def __init__(self, chunks, clock):
            self.chunks, self.clock, self.written = list(chunks), clock, []

        def read(self, timeout_ms):
            if self.chunks:
                self.clock.t += 3
                return self.chunks.pop(0)
            self.clock.t += timeout_ms
            return b""

        def write(self, data):
            self.written.append((self.clock.t, bytes(data)))

    def script(self, r, bid, key, evil):
        """Frames for the device, cut into arbitrary pieces, with rubbish in between."""
        once, stream = 0, b""
        for _ in range(r.randrange(5, 40)):
            if evil:
                k = r.random()
                if k < 0.5:
                    stream += cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
                else:
                    stream += cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(key, cc.request_plain(bid, 0, r.choice([1, 0x1000]), b"abc")))
            else:
                stream += random_badge_frame(r, bid, key, once)
                if r.random() < 0.3:
                    stream += cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
            if r.random() < 0.2:
                stream += bytes(r.randrange(256) for _ in range(r.randrange(20)))
        chunks = []
        while stream:
            n = r.choice([1, 2, 5, 11, 30, 100, 145])
            chunks.append(stream[:n])
            stream = stream[n:]
        return chunks

    def run_c(self, dev, chunks, delay, duration):
        clock = Clock(0xFFFFFF00)                           # the 32-bit clock wraps during the run
        line = self.Line(chunks, clock)
        io = CIo(line, clock.now, None, fifo=True)
        s = ServerS()
        if isinstance(dev, CEvil):
            L.cc53_serve_evil(byref(s), byref(dev.s), delay)
        else:
            L.cc53_serve_badge(byref(s), byref(dev.s), delay)
        n, t0, steps = 0, clock.t, 0
        while clock.t - t0 < duration:
            before = clock.t
            n += L.cc53_serve_step(byref(s), byref(io.s), 50)
            steps += 1
            if clock.t == before:
                clock.t += 1                                # a step that neither read nor waited: time still passes
        self.assertEqual(n, s.answered)
        return n, [(t - t0, w) for t, w in line.written]

    def run_py(self, dev, chunks, duration):
        clock = Clock(0)
        line = self.Line(chunks, clock)
        with patched(clock=clock):
            n = cc.serve(dev, line, duration_ms=duration, reply_delay_ms=0)
        return n, [w for _, w in line.written]

    def test_same_bytes_out(self):
        answered = 0
        for seed in range(trials(150)):
            r = random.Random(3000 + seed)
            evil = r.random() < 0.3
            bid, key = r.choice(BADGE_IDS), bytes(r.randrange(256) for _ in range(10))
            chunks = self.script(r, bid, key, evil)
            duration = 3 * len(chunks) + 200
            if evil:
                src = Rnd(seed)
                with patched(src):
                    want = self.run_py(cc.EvilBadge(bid, key, seed % 3), chunks, duration)
                c0 = CEvil(bid, key, seed % 3, cc.F_CON_START, Rnd(seed))
                c25 = CEvil(bid, key, seed % 3, cc.F_CON_START, Rnd(seed))
            else:
                want = self.run_py(cc.Badge(bid, key), chunks, duration)
                c0, c25 = CBadge(bid, key), CBadge(bid, key)
            n, written = self.run_c(c0, chunks, 0, duration)
            self.assertEqual((n, [w for _, w in written]), want, "seed %d" % seed)
            answered += n
            # with the 25 ms reply delay: the same frames in the same order, none earlier than 25 ms after the
            # previous one (each frame is handled only once the previous reply has gone out)
            n, delayed = self.run_c(c25, chunks, 25, duration + 30 * (len(want[1]) + 1))
            self.assertEqual((n, [w for _, w in delayed]), want, "seed %d delayed" % seed)
            times = [t for t, _ in delayed]
            self.assertTrue(all(t >= 25 for t in times[:1]) and all(b - a >= 25 for a, b in zip(times, times[1:])), times)
        self.assertGreater(answered, trials(150) * 3)
        stat("serve: scripted lines", trials(150))
        stat("serve: replies compared (each also with the 25 ms delay)", answered)

    def test_listen_only_until_a_frame_is_answered(self):
        clock = Clock()
        line = self.Line([b"\x00" * 50, cc.build(1, 0, 7), cc.build(1, 0, 8)[:5]], clock)
        io, s, b = CIo(line, clock.now, None), ServerS(), CBadge(0x0123, bytes(10))
        L.cc53_serve_badge(byref(s), byref(b.s), 25)
        for _ in range(20):
            L.cc53_serve_step(byref(s), byref(io.s), 50)
        self.assertEqual(line.written, [])                  # pings and rubbish are heard, nothing is sent
        self.assertEqual(b.count, 2)


class VendoDifferential(Case):
    """The same scripted purchases through all four pairings of {C, Python} Vendo and {C, Python} device."""
    CODES = ["42", "42", "5663", "5663", "8675309", "47688283", "1337", "1337", "A310D8D410", "nope", "3125550690", ""]

    def spec(self, r):
        """One randomly chosen situation: who is in the socket, how the machine is set up, what gets pressed."""
        bid = r.choice([0x0123, 0x01B5, 0x000A, 0x010A, 0x0200, 0x0250, 0x02C5, 0x0005])
        key = bytes(r.randrange(256) for _ in range(10))
        kind = r.choice(["badge", "badge", "badge", "evil", "evil", "mute"])
        s = {"id": bid, "key": key, "kind": kind, "pings": r.choice([0, 1, 5, 24, 25, 26, 40, 48, 60, 80, 120, 300]),
             "awake": r.random() < 0.9, "plan": r.randrange(3), "flags": r.choice([1, 1, 1, 0x21, 0x11]),
             "wrap": r.choice([None, None, None, "learns", "mute", "swap"]),
             "quest": r.choice([None, None, None, None, None, 0x0241, 0x0241, 0xFFFF, 0x0000, 0x0200]),
             "seed": r.randrange(1 << 30)}
        if kind == "evil" and r.random() < 0.3:
            s["id"] = r.choice([0x0A01, 0x030A, 0x1234, cc.VENDO_ID])    # the last one: its replies look like our echo
        keys = {s["id"]: key, 0x0042: bytes(range(10))}
        k = r.random()
        if k < 0.1:
            del keys[s["id"]]                               # the machine has no key for this id
        elif k < 0.2:
            keys[s["id"]] = bytes(r.randrange(256) for _ in range(10))    # or a different one
        s["keys"] = keys
        items = None
        if r.random() < 0.5:
            items = dict(cc.ITEMS)
            items[33] = ("1337", r.choice([65536, 4096, 0x123456, 300, 768]), 1, 1)
            if r.random() < 0.2:
                items[39] = ("42", 2, 5, 5)                 # a code that appears twice: the last entry wins
        s["opts"] = dict(items=items, gate=r.random() < 0.6, rescan=r.choice(["credits", "credits", "spent", "none"]),
                         credits_bits=r.choice([None, None, None, 16, 16, 8, 31]), quirks=r.random() < 0.7,
                         timeout_ms=r.choice([200, 200, 3000, 70, 1]))
        s["line"] = dict(echo=r.random() < 0.5, noise=r.choice([0, 0, 0, 0.3]), chunked=r.random() < 0.4)
        acts = [("scan", r.choice([10, 10, 2, 1]))] if r.random() < 0.9 else []
        for _ in range(r.randrange(1, 6)):
            k = r.random()
            if k < 0.65:
                acts.append(("buy", r.choice(self.CODES)))
            elif k < 0.8:
                acts.append(("scan", r.choice([10, 3, 1, 0])))
            elif k < 0.9:
                acts.append(("device", r.choice(["button", "sleep", "power_cycle", "next_plan"])))
            else:
                acts.append(("say", r.choice(["start_quest", "clear_egg"])))
        s["acts"] = acts
        return s

    def device(self, impl, s, urandom):
        if s["kind"] == "mute":
            return Mute()
        if s["kind"] == "evil":
            d = new_evil(impl, s["id"], s["key"], s["plan"], s["flags"], urandom)
        else:
            d = new_badge(impl, s["id"], s["key"], s["pings"], True, s["awake"])
            if s["quest"] is not None:
                d.flags |= cc.F_QUEST_START
                d.quest_id = s["quest"]
        if s["wrap"]:
            other = new_badge(impl, 0x0042, bytes(range(10)), 90)
            d = Wrapped(d, s["wrap"], other)
        return d

    def play(self, vendo_impl, device_impl, s):
        clock, sold, results = Clock(), [], []
        vrnd, drnd = Rnd(s["seed"]), Rnd(s["seed"] + 1)     # the vendo's random bytes and the device's
        # the Python core has one random source for everything: its Vendo draws 3 bytes at a time, its EvilBadge 2
        with patched(lambda n: (vrnd if n == 3 else drnd)(n), clock):
            dev = self.device(device_impl, s, drnd)
            line = Loop(dev, clock, s["seed"], **s["line"])
            v = make_vendo(vendo_impl, line, s["keys"], clock, vrnd, on_dispense=lambda r, c: sold.append((r, c)), **s["opts"])
            inner = dev.inner if isinstance(dev, Wrapped) else dev
            for act, arg in s["acts"]:
                if act == "scan":
                    results.append(v.scan(arg))
                elif act == "buy":
                    results.append(v.buy(arg))
                elif act == "say":
                    if arg == "start_quest":
                        v.start_quest(s["id"])
                    else:
                        v.clear_egg(s["id"], 0x0205)
                elif hasattr(inner, arg):
                    results.append(getattr(inner, arg)())
            return {"results": results, "sold": sold, "sales": list(v.sales), "log": list(v.log), "badge": v.badge,
                    "written": line.written, "reads": line.reads, "ms": clock.t, "device": device_state(dev),
                    "vendo_random": vrnd.drawn}

    def test_scripted_purchases_all_four_pairings(self):
        outcomes = {}
        n_seeds = trials(2000)
        for seed in range(n_seeds):
            s = self.spec(random.Random(4000 + seed))
            ref = self.play("py", "py", s)
            stat("vendo: scans in the reference run", sum(1 for a in s["acts"] if a[0] == "scan"))
            stat("vendo: frames in the reference IR log", len(ref["log"]))
            for vi, di in (("c", "py"), ("py", "c"), ("c", "c")):
                got = self.play(vi, di, s)
                for k in ref:
                    self.assertEqual(got[k], ref[k], "seed %d: %s vendo, %s device: %s differs" % (seed, vi, di, k))
            for res in ref["results"]:
                if isinstance(res, dict) and "result" in res:
                    outcomes[res["result"]] = outcomes.get(res["result"], 0) + 1
        # the random situations must actually reach every way a purchase can end
        self.assertEqual(set(outcomes), {"invalid", "no_badge", "quest_not_done", "special", "insufficient", "crashed",
                                         "no_reply", "bad_confirm", "rescan_failed", "not_reduced", "vended"}, outcomes)
        self.assertGreater(outcomes["vended"], n_seeds // 10)
        stat("vendo: random situations (x4 pairings)", n_seeds)
        for name, n in outcomes.items():
            stat("vendo: purchases ending '%s'" % name, n)

    def test_fixed_purchases(self):
        """The purchases of ../portable/selftest.py and tests/test_portable.py, on every pairing."""
        bid, key = 0x0123, H("00112233445566778899")
        for vi in ("py", "c"):
            for di in ("py", "c"):
                clock, sold, rnd = Clock(), [], Rnd(1)
                with patched(rnd, clock):
                    badge = new_badge(di, bid, key, 59)
                    v = make_vendo(vi, Loop(badge, clock), {bid: key}, clock, rnd, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=200)
                    d = v.scan()
                    self.assertEqual((d["id"], d["credits"], d["seen"]), (bid, 61, 61))      # 59 ids + itself + the vendo
                    self.assertEqual(v.buy("42")["result"], "vended")
                    self.assertEqual((sold, badge.spent, v.sales), ([(0, 0)], 25, [(bid, 3, 25)]))
                    self.assertEqual(v.buy("1337")["result"], "insufficient")                # red badge refused by the 2022 rules
                    self.assertEqual(v.buy("nope")["result"], "invalid")
                    self.assertEqual(v.buy("8675309"), {"result": "insufficient", "item": 11, "price": 50, "row": 3, "col": 0})
                    evil, sold2 = new_evil(di, bid, key, 1, cc.F_CON_START, rnd), []
                    v2 = make_vendo(vi, Loop(evil, clock), {bid: key}, clock, rnd, gate=False,
                                    on_dispense=lambda r, c: sold2.append((r, c)), timeout_ms=200)
                    v2.scan()
                    r = v2.buy("1337")                                                       # the evil badge takes it when the gate is off
                    self.assertEqual((r["result"], r["requested"], sold2), ("vended", 0x1000, [(1, 1)]), (vi, di))

    def test_every_confirm_defect_and_both_quirks(self):
        bid, key = 0x0123, H("297e3d00e91c79b15684")
        cases = [((d,), 1, bid, True, ("bad_confirm", "once unchanged" if d.startswith("once") else d)) for d in DEFECTS]
        cases += [((), 1, bid, True, ("vended", None)), ((), 1, bid, False, ("vended", None)),
                  ((), 0x0A, bid, True, ("bad_confirm", "checksum")), ((), 0x0A, bid, False, ("vended", None)),
                  ((), 1, 0x000A, True, ("bad_confirm", "checksum")), ((), 1, 0x000A, False, ("vended", None)),
                  ((), 1, 0x0A00, True, ("bad_confirm", "checksum")), ((), 1, 0x0A00, False, ("vended", None))]
        for defects, status, dev_id, quirks, want in cases:
            got = []
            for impl in ("py", "c"):
                clock, rnd, sold = Clock(), Rnd(3), []
                with patched(rnd, clock):
                    v = make_vendo(impl, Loop(Adversary(dev_id, key, defects, status=status), clock), {dev_id: key}, clock, rnd,
                                   quirks=quirks, on_dispense=lambda r, c: sold.append((r, c)))
                    v.scan()
                    r = v.buy("42")
                got.append((r, sold, v.log, clock.t))
                self.assertEqual((r["result"], r.get("why")), want, (defects, status, hex(dev_id), quirks, impl))
            self.assertEqual(got[0], got[1])

    def test_missing_key(self):
        for quirks, want in ((True, "crashed"), (False, "insufficient")):
            for impl in ("py", "c"):
                clock, rnd = Clock(), Rnd(3)
                with patched(rnd, clock):
                    line = Loop(Adversary(0x0155, bytes(10)), clock)
                    v = make_vendo(impl, line, {}, clock, rnd, quirks=quirks)
                    v.scan()
                    self.assertEqual(v.buy("42")["result"], want, (quirks, impl))
                    self.assertEqual(len(line.written), 1)           # the dump request only: nothing was asked of the badge

    def both(self, device, keys, buy=None, tries=10, **opts):
        """The same thing through the Python Vendo and the C Vendo; returns what both did, after checking it is equal."""
        got = []
        for impl in ("py", "c"):
            clock, rnd, sold = Clock(), Rnd(3), []
            with patched(rnd, clock):
                line = Loop(device(), clock)
                v = make_vendo(impl, line, keys, clock, rnd, on_dispense=lambda r, c: sold.append((r, c)), **opts)
                scan = v.scan(tries)
                r = v.buy(buy) if buy else None
            got.append({"scan": scan, "buy": r, "sold": sold, "written": line.written, "reads": line.reads, "ms": clock.t,
                        "log": list(v.log), "badge": v.badge})
        self.assertEqual(got[1], got[0])
        return got[1]

    def test_rescan_spent_does_not_wrap(self):
        """spent 0xFFF0 -> 0x0009 is not "rose by 25": the Python core compares plain integers, and so must C."""
        bid, key = 0x0155, H("297e3d00e91c79b15684")
        g = self.both(lambda: Adversary(bid, key, spent=0xFFF0), {bid: key}, "42", gate=False, rescan="spent")
        self.assertEqual((g["buy"]["result"], g["badge"]["spent"]), ("not_reduced", 9))
        g = self.both(lambda: Adversary(bid, key, spent=0x0100), {bid: key}, "42", gate=False, rescan="spent")
        self.assertEqual((g["buy"]["result"], g["badge"]["spent"]), ("vended", 0x0119))

    def test_replies_from_the_vendo_id_are_our_own_echo(self):
        """Something that answers as 0x02FF is never taken for a badge."""
        key = H("297e3d00e91c79b15684")
        g = self.both(lambda: Adversary(cc.VENDO_ID, key), {cc.VENDO_ID: key}, "42", tries=2, timeout_ms=100)
        self.assertEqual((g["scan"], g["buy"]["result"], len(g["written"])), (None, "no_badge", 2))

    def test_quest_done_is_sent_on_every_scan_while_a_token_is_held(self):
        bid, key = 0x0155, H("297e3d00e91c79b15684")
        done = cc.build(0, cc.T_QUEST_DONE, cc.VENDO_ID, bytes([bid >> 8, bid & 0xFF]))
        for flags, quest_id, want in ((0x11, 0x0241, True), (0x11, 0x0001, True), (0x11, 0, False), (0x11, 0xFFFF, False),
                                      (0x31, 0x0241, False), (0x01, 0x0241, False)):
            g = self.both(lambda: Adversary(bid, key, flags=flags, quest_id=quest_id), {bid: key})
            self.assertEqual(g["written"][1:], [done] if want else [], (flags, quest_id))

    def test_a_timeout_longer_than_65_seconds(self):
        g = self.both(Mute, {}, tries=2, timeout_ms=70000)
        self.assertEqual((g["scan"], g["ms"], len(g["reads"])), (None, 2 * 70001, 2 * 1401))

    def test_timing_of_a_silent_socket(self):
        """Ten dump requests, 3 s each, in 50 ms reads: the same reads with the same timeouts from both.
        (Each wait ends with one more 1 ms look after its 3000 ms, as in the Python core: 3001 ms per try.)"""
        got = []
        for impl in ("py", "c"):
            clock, rnd = Clock(), Rnd(0)
            with patched(rnd, clock):
                line = Loop(Mute(), clock)
                v = make_vendo(impl, line, {}, clock, rnd)
                self.assertIsNone(v.scan())
                self.assertEqual(v.buy("42")["result"], "no_badge")
            self.assertEqual(line.written, [cc.build(0, 1, cc.VENDO_ID)] * 10)
            self.assertEqual(clock.t, 30010)
            got.append(line.reads)
        self.assertEqual(got[0], got[1])
        self.assertEqual(set(got[1]), {50, 1})              # 60 reads of 50 ms, then one last look, per try
        self.assertEqual(len(got[1]), 610)

    def test_clock_wrap(self):
        """The same purchase with the 32-bit millisecond clock wrapping at different points of the waits."""
        bid, key = 0x0123, H("297e3d00e91c79b15684")
        seen = []
        for start in (0, 0xFFFFFFFF - 1500, 0xFFFFFFFF - 40, 0xFFFFFFFF, 0xFFFFFFFF - 29000):
            clock, rnd = Clock(start), Rnd(0)
            line = Loop(Wrapped(new_badge("c", bid, key, 59), "mute"), clock)
            v = CVendo(line, {bid: key}, now=clock.now, urandom=rnd)
            self.assertIsNotNone(v.scan())
            self.assertEqual(v.buy("42")["result"], "rescan_failed")
            seen.append((clock.t - start, line.reads, line.written))
        self.assertEqual(seen[0][0], 30010)                 # ten rescan tries of 3001 ms
        for other in seen[1:]:
            self.assertEqual(other, seen[0])


class VendoPolling(Case):
    """begin/poll with a read that never waits reaches the same result as the blocking call."""

    class NoWait:
        def __init__(self, device, clock):
            self.device, self.clock, self.q, self.written = device, clock, b"", []

        def write(self, data):
            self.written.append(bytes(data))
            for reply in self.device.on_frame(bytes(data)):
                self.q += reply

        def read(self, timeout_ms):
            self.clock.t += 1                               # the caller's main loop takes a millisecond per turn
            out, self.q = self.q[:40], self.q[40:]
            return out

    def poll(self, v, clock, limit):
        turns = 0
        while True:
            r = L.cc53_vendo_poll(byref(v.v))
            turns += 1
            self.assertLess(turns, limit)
            if r != BUSY:
                return r, turns

    def test_poll(self):
        bid, key = 0x0123, H("297e3d00e91c79b15684")
        for wrap, want in ((None, "vended"), ("mute", "rescan_failed"), ("learns", "not_reduced")):
            clock, rnd, sold = Clock(), Rnd(0), []
            dev = new_badge("c", bid, key, 59)
            dev = Wrapped(dev, wrap) if wrap else dev
            line = self.NoWait(dev, clock)
            v = CVendo(line, {bid: key}, now=clock.now, urandom=rnd, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=300)
            self.assertEqual(L.cc53_vendo_poll(byref(v.v)), 0)               # idle: nothing started, nothing sent
            self.assertEqual(line.written, [])
            L.cc53_vendo_scan_begin(byref(v.v), 10)
            self.assertEqual(L.cc53_vendo_poll(byref(v.v)), BUSY)            # the dump is still arriving
            r, turns = self.poll(v, clock, 50)
            self.assertEqual(L.cc53_result_name(r), b"scan_ok")
            self.assertEqual(L.cc53_vendo_poll(byref(v.v)), r)               # the result stays until the next begin
            self.assertEqual(v.badge["credits"], 61)
            L.cc53_vendo_buy_begin(byref(v.v), b"42")
            r, turns = self.poll(v, clock, 4000)
            self.assertEqual(v._sale(r)["result"], want, wrap)
            self.assertEqual(sold, [(0, 0)] if want == "vended" else [])
            if wrap == "mute":
                self.assertGreaterEqual(clock.t, 3000)                       # ten tries of 300 ms
                self.assertIsNone(v.badge)

    def test_nothing_is_sent_before_an_operation(self):
        clock = Clock()
        line = self.NoWait(Mute(), clock)
        v = CVendo(line, {}, now=clock.now, urandom=Rnd(0))
        for _ in range(5):
            self.assertEqual(L.cc53_vendo_poll(byref(v.v)), 0)
        self.assertEqual((line.written, clock.t), ([], 0))                   # no write, not even a read
        L.cc53_vendo_scan_begin(byref(v.v), 0)                               # zero tries: over at once, nothing sent
        self.assertEqual(L.cc53_result_name(L.cc53_vendo_poll(byref(v.v))), b"scan_none")
        self.assertEqual(line.written, [])


if __name__ == "__main__":
    unittest.main()
