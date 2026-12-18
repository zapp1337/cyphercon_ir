#!/usr/bin/env python3
"""Generate spec_c9/vectors/c9_vectors.json: test vectors for the Cyphercon 9 (2026) badge IR protocol.

Nothing here reimplements the protocol. The stock firmware file itself
(portable/c9/stock_backup_e66480454f256632/main.py, sha256 checked below) is executed under CPython with
minimal stand-ins for machine, rp2, utime and micropython, an in-memory file system and a capturing UART.
Every byte on the wire, every checksum and every accept/reject decision below is what the firmware's own
functions (write_packet, tx, rx, network_step, handle, queue_step, ...) produced.

Executed: every top-level statement of main.py except the final `init()` call and the `while True:` main loop;
`init()` is then called explicitly for each simulated badge, after the in-memory file system has been
prepared. The badge's real data files (alias_memory, social_memory, inbox_memory, serial) are never opened:
`open` inside the firmware is replaced by the in-memory file system, and only synthetic aliases and messages
("TEST ALIAS n", "TEST MSG n") are used.

Run from anywhere:  python3 tools/gen_c9_vectors.py     (deterministic: two runs give identical output)
"""
import ast
import collections
import hashlib
import io
import json
import os
import random
import sys
import traceback
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The stock firmware (sha256 below). Published as SomewhatParticular/cyphercon2026 base-badge/main.py; fetch it with
#   gh api repos/SomewhatParticular/cyphercon2026/contents/base-badge/main.py --jq .content | base64 -d > main.py
# and pass its path with --firmware PATH (or set C9_FIRMWARE). Default: a local copy read off a badge.
FW_REL = "portable/c9/stock_backup_e66480454f256632/main.py"
FW = os.path.join(ROOT, FW_REL)
for _i, _a in enumerate(sys.argv):
    if _a == "--firmware" and _i + 1 < len(sys.argv):
        FW = sys.argv[_i + 1]
FW = os.environ.get("C9_FIRMWARE", FW)
if not os.path.exists(FW):
    raise SystemExit("stock Cyphercon 9 firmware not found at %s; fetch base-badge/main.py from "
                     "SomewhatParticular/cyphercon2026 and pass --firmware PATH" % FW)
FW_SHA256 = "2045be0ba96cc6cb029fed3ee9144df5fcb477ff2a50310eab2014ebdb2075a9"
OUT = os.path.join(ROOT, "spec_c9", "vectors", "c9_vectors.json")
# Bench overrides (hw/c9check.py): predictions for one real badge. None of them is set for the published vectors.
#   C9_FW_SHA256  accept this firmware hash instead (e.g. the NathanFrasier/pager fork running on the badge)
#   C9_ME         receiver serial (default 300)
#   C9_SEED_FS    directory with the badge's own serial, social_memory, alias_memory, inbox_memory: the receiver
#                 boots from these files instead of empty ones
#   C9_OUT        output path
FW_SHA256 = os.environ.get("C9_FW_SHA256", FW_SHA256)
OUT = os.environ.get("C9_OUT", OUT)
SEED_FS = os.environ.get("C9_SEED_FS")

h = lambda b: bytes(b).hex()

# ------------------------------------------------------------------------------------------------------------
# Stand-ins for the MicroPython modules the firmware imports
# ------------------------------------------------------------------------------------------------------------


class Recorder:
    """Shared by the stand-ins of one simulated badge."""

    def __init__(self):
        self.uart_cfg = None
        self.sm_cfg = None
        self.pio_decl = None
        self.tx_bytes = bytearray()      # every byte the firmware wrote to UART0, in write order
        self.tx_writes = 0               # number of uart0.write() calls
        self.tx_flushes = 0
        self.rxq = collections.deque()   # bytes waiting in the "UART RX FIFO"
        self.sleep_s = 0.0
        self.pins = {}


def make_modules(rec):
    machine = types.ModuleType("machine")

    class Pin:
        OUT, IN, ALT = 1, 0, 3

        def __init__(self, pin_id, mode=-1, value=None, **kw):
            self.id, self.mode, self._v = pin_id, mode, (0 if value is None else value)
            rec.pins[pin_id] = {"mode": mode, "initial": value}

        def value(self, v=None):
            if v is None:
                return self._v
            self._v = 1 if v else 0

        def on(self):
            self._v = 1

        def off(self):
            self._v = 0

    class SPI:
        MSB = 0

        def __init__(self, *a, **kw):
            pass

        def write(self, b):
            pass

    class UART:
        def __init__(self, uart_id, baudrate=115200, tx=None, rx=None, **kw):
            rec.uart_cfg = {"uart": uart_id, "baudrate": baudrate, "tx_pin": getattr(tx, "id", None),
                            "rx_pin": getattr(rx, "id", None),
                            "other_arguments": kw or "none (MicroPython defaults: bits=8, parity=None, stop=1)"}

        def write(self, b):
            rec.tx_bytes += bytes(b)
            rec.tx_writes += 1
            return len(b)

        def flush(self):
            rec.tx_flushes += 1

        def any(self):
            return len(rec.rxq)

        def read(self, n=-1):
            out = bytearray()
            while rec.rxq and (n < 0 or len(out) < n):
                out.append(rec.rxq.popleft())
            return bytes(out) if out else None

    machine.Pin, machine.SPI, machine.UART = Pin, SPI, UART

    rp2 = types.ModuleType("rp2")

    class _Named(int):
        """int with the MicroPython rp2 value, remembers its name for the record"""
        def __new__(cls, v, name):
            o = int.__new__(cls, v)
            o.name = name
            return o

        def __str__(self):
            return "rp2.PIO.%s (= %d)" % (self.name, int(self))

    class PIO:
        OUT_LOW, OUT_HIGH = _Named(0, "OUT_LOW"), _Named(1, "OUT_HIGH")
        SHIFT_LEFT, SHIFT_RIGHT = _Named(0, "SHIFT_LEFT"), _Named(1, "SHIFT_RIGHT")

    class AsmProgram:
        def __init__(self, fn, kw):
            self.fn, self.kw = fn, kw

    def asm_pio(**kw):
        def deco(fn):
            rec.pio_decl = {k: v for k, v in kw.items()}
            return AsmProgram(fn, kw)
        return deco

    class StateMachine:
        def __init__(self, sm_id, prog, freq=None, set_base=None, in_base=None, jmp_pin=None, **kw):
            rec.sm_cfg = {"state_machine": sm_id, "freq_hz": freq, "set_base_pin": getattr(set_base, "id", None),
                          "in_base_pin": getattr(in_base, "id", None), "jmp_pin": getattr(jmp_pin, "id", None),
                          "program": prog.fn.__name__}

        def active(self, v=None):
            return 1

    rp2.PIO, rp2.asm_pio, rp2.StateMachine = PIO, asm_pio, StateMachine

    utime = types.ModuleType("utime")

    def sleep(s):
        rec.sleep_s += s

    utime.sleep = sleep
    utime.sleep_ms = lambda ms: sleep(ms / 1000)
    utime.ticks_ms = lambda: 0

    micropython = types.ModuleType("micropython")
    micropython.const = lambda x: x
    return {"machine": machine, "rp2": rp2, "utime": utime, "micropython": micropython}


class MemFile:
    """In-memory file with LittleFS-like semantics: writing past the end extends the file with zeros."""

    def __init__(self, fs, name, mode):
        if "w" in mode:
            fs[name] = bytearray()
        elif name not in fs:
            raise OSError(2, "ENOENT")
        self.buf, self.pos = fs[name], 0

    def read(self, n=-1):
        end = len(self.buf) if n < 0 else self.pos + n
        data = bytes(self.buf[self.pos:end])
        self.pos += len(data)
        return data

    def write(self, b):
        b = bytes(b)
        end = self.pos + len(b)
        if end > len(self.buf):
            self.buf.extend(bytes(end - len(self.buf)))
        self.buf[self.pos:end] = b
        self.pos = end
        return len(b)

    def seek(self, off, whence=0):
        self.pos = off

    def close(self):
        pass


# ------------------------------------------------------------------------------------------------------------
# Loading the firmware
# ------------------------------------------------------------------------------------------------------------

with open(FW, "rb") as f:
    FW_BYTES = f.read()
if hashlib.sha256(FW_BYTES).hexdigest() != FW_SHA256:
    sys.exit("firmware hash mismatch: " + FW)
FW_TREE = ast.parse(FW_BYTES.decode("utf-8"), filename=FW)
SKIPPED = []
_body = []
for node in FW_TREE.body:
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and getattr(node.value.func, "id", None) == "init":
        SKIPPED.append({"line": node.lineno, "statement": "init()", "why": "called explicitly per simulated badge"})
        continue
    if isinstance(node, ast.While):
        SKIPPED.append({"line": node.lineno, "statement": "while True: main loop",
                        "why": "replaced by explicit network_step() / queue_step() calls"})
        continue
    _body.append(node)


class _HoistGlobals(ast.NodeTransformer):
    """CPython-only compatibility fix, no change in meaning: MicroPython accepts a `global` statement after the
    name was used in the same function; CPython rejects it at compile time ("name ... is used prior to global
    declaration"). Two functions need it: handle_sw_0_i (main.py:1634 declares serial global after its use at
    1629) and alias_animate (main.py:1793 declares alias_cpos global after its use at 1789-1791). A `global`
    statement applies to the whole function in both, so every function's global names are moved into one
    `global` statement at its top (applied to every function that has one; an emptied block gets `pass`).
    Line numbers are kept."""
    hoisted = []

    def visit_FunctionDef(self, fn):
        names = []

        def strip(stmts):
            keep = []
            for s in stmts:
                if isinstance(s, ast.Global):
                    names.extend(n for n in s.names if n not in names)
                    continue
                for field in ("body", "orelse", "finalbody"):
                    if hasattr(s, field) and not isinstance(s, (ast.FunctionDef, ast.ClassDef)):
                        setattr(s, field, strip(getattr(s, field)))
                        if field == "body" and not getattr(s, field):
                            setattr(s, field, [ast.copy_location(ast.Pass(), s)])
                if isinstance(s, ast.Try):
                    for hnd in s.handlers:
                        hnd.body = strip(hnd.body) or [ast.copy_location(ast.Pass(), hnd)]
                keep.append(s)
            return keep
        fn.body = strip(fn.body)
        if names:
            fn.body.insert(0, ast.copy_location(ast.Global(names=names), fn.body[0]))
            self.hoisted.append(fn.name)
        return fn


_mod = ast.fix_missing_locations(_HoistGlobals().visit(ast.Module(body=_body, type_ignores=[])))
FW_CODE = compile(_mod, FW, "exec")
FUNC_LINES = {n.name: n.lineno for n in FW_TREE.body if isinstance(n, ast.FunctionDef)}


def src(*names):
    return ["main.py:%d %s" % (FUNC_LINES[n], n) for n in names]


def fw_location(tb):
    """Innermost frame of a traceback that is inside main.py."""
    loc = None
    for fr in traceback.extract_tb(tb):
        if fr.filename == FW:
            loc = "main.py:%d %s" % (fr.lineno, fr.name)
    return loc


TRACED = ["handle", "handle_echo", "handle_page", "handle_broadcast", "handle_command", "handle_chat",
          "note_alias", "inbox_add_entry", "relay_add_entry", "increment_queue_count"]


def jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        return h(v)
    return v


class Badge:
    """One simulated badge running the stock firmware's own functions."""

    def __init__(self, serial, alias=None):
        self.rec = Recorder()
        mods = make_modules(self.rec)
        saved = {k: sys.modules.get(k) for k in mods}
        sys.modules.update(mods)
        self.fs = {}
        self.log = io.StringIO()
        ns = {"__name__": "c9_stock_main", "__builtins__": __builtins__,
              "open": lambda name, mode="r": MemFile(self.fs, name, mode),
              "print": self._print}
        try:
            random.seed(9)
            exec(FW_CODE, ns)
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        self.ns = ns
        self.trace = []
        self._wrap()
        # file system as the badge would have it: a serial file (2 bytes big-endian used), empty memories,
        # our own synthetic alias at serial*16 so that the badge boots into idle mode, not the alias editor
        self.fs["serial"] = bytearray(serial.to_bytes(2, "big"))
        ns["create_empty_alias_memory"]()
        ns["create_empty_social_memory"]()
        ns["create_empty_inbox_memory"]()
        if alias is not None:
            ns["write_alias_memory"](serial, ns["text_to_array"](alias))
        if SEED_FS and serial == ME:
            for name in ("serial", "social_memory", "alias_memory", "inbox_memory"):
                with open(os.path.join(SEED_FS, name), "rb") as f:
                    self.fs[name] = bytearray(f.read())
        ns["init"]()
        self.boot_sleep_s = self.rec.sleep_s
        self.rec.sleep_s = 0.0
        self.rec.tx_bytes = bytearray()
        self.log = io.StringIO()

    def _print(self, *a, sep=" ", end="\n", **kw):
        self.log.write(sep.join(str(x) for x in a) + end)

    def _wrap(self):
        ns = self.ns
        for name in TRACED:
            orig = ns[name]

            def wrapper(*args, _o=orig, _n=name):
                self.trace.append({"call": _n, "args": [jsonable(a) for a in args]})
                return _o(*args)
            ns[name] = wrapper
        for name in ["check_syncword", "check_checksum", "tx_buffer_match"]:
            orig = ns[name]

            def wrapper(_o=orig, _n=name):
                r = _o()
                self.trace.append({"call": _n, "result": r})
                return r
            ns[name] = wrapper
        orig_tx = ns["tx"]
        self.packets = []

        def tx_wrapper(body_len):
            start = len(self.rec.tx_bytes)
            orig_tx(body_len)
            self.packets.append(bytes(self.rec.tx_bytes[start:]))
        ns["tx"] = tx_wrapper

    # -- helpers ---------------------------------------------------------------------------------------------
    @property
    def serial(self):
        return self.ns["serial"]

    def feed(self, data, mode):
        """Put bytes into the RX FIFO and run network_step() the way the main loop would.

        mode 'batch': all bytes are waiting before one network_step() call.
        mode 'bytewise': network_step() after every byte.
        self.network_step_calls counts the calls actually made, including one that raised; after an exception no
        further call is made (the stock main loop has stopped)."""
        error = None
        self.network_step_calls = 0
        try:
            if mode == "batch":
                self.rec.rxq.extend(data)
                self.network_step_calls += 1
                self.ns["network_step"]()
            else:
                for b in data:
                    self.rec.rxq.append(b)
                    self.network_step_calls += 1
                    self.ns["network_step"]()
        except Exception as e:  # the stock main loop has no try/except: an exception stops the badge
            error = {"type": type(e).__name__, "message": str(e), "raised_at": fw_location(e.__traceback__)}
        return error

    def queue_entries(self, qid):
        out = []
        for i in range(4):
            off = qid * 88 + i * 22
            if off + 22 > len(self.ns["queue"]):
                out.append({"slot": i, "note": "slot no longer complete: queue bytearray is %d bytes" % len(self.ns["queue"])})
                continue
            c, e, t, fr, txt = self.ns["read_queue_entry"](qid, i)
            if e == 0 and c == 0 and t == 0 and fr == 0 and not any(txt):
                continue
            out.append({"slot": i, "count": c, "event_id": e, "to_index": t, "from_index": fr, "text": h(txt),
                        "stale": c >= 4})
        return out

    def inbox(self):
        out = []
        for i in range(32):
            u, e, fr, to, txt = self.ns["read_inbox_memory"](i)
            if u:
                out.append({"slot": i, "unread": u, "event_id": e, "from_index": fr, "to_index": to, "text": h(txt)})
        return out

    def state(self):
        """state_after; the listing rules are in out["conventions"]["state_after"] (and spec_c9/README.md section 4)."""
        sm = self.fs["social_memory"]
        return {
            "inbox": self.inbox(),
            "inbox_last": self.ns["read_inbox_last"](),
            "social_memory_ones": [i for i, v in enumerate(sm) if v],
            "aliases_written": {str(i): h(self.ns["read_alias_memory"](i)) for i, v in enumerate(sm) if v},
            "queue0_own": self.queue_entries(0),
            "queue1_relay": self.queue_entries(1),
            "queue_bytearray_length": len(self.ns["queue"]),
            "file_sizes": {k: len(v) for k, v in sorted(self.fs.items()) if k != "serial"},
            "tx_buffer_all_zero": not any(self.ns["tx_buffer"]),
            "idle_scroll_15": self.ns["idle_scroll"][15],
        }


# ------------------------------------------------------------------------------------------------------------
# Vectors
# ------------------------------------------------------------------------------------------------------------

ME = int(os.environ.get("C9_ME") or 300)   # receiver serial in rx vectors: general badge (type 5)
if SEED_FS:
    with open(os.path.join(SEED_FS, "serial"), "rb") as _f:
        _seed_serial = int.from_bytes(_f.read(2), "big")
    if _seed_serial != ME:
        raise SystemExit("C9_SEED_FS serial file says %d but C9_ME is %d: set C9_ME to the badge's id" % (_seed_serial, ME))
SENDER = 400      # a general badge
FOUNDER = 5       # type 1
EXTREME = 50      # type 2
OTHER = 500       # some third badge


def alias(n):
    return bytes(Badge.ALIAS_FN("TEST ALIAS %d" % n))


def msg(n):
    """Compose-style text: typed characters, rest of the 16 bytes left 0x00 (compose_2_init starts from bytearray(16))."""
    t = ("TEST MSG %d" % n).encode()
    return t + bytes(16 - len(t))


_proto = Badge(ME, "TEST ALIAS 0")
Badge.ALIAS_FN = staticmethod(_proto.ns["text_to_array"])

out = collections.OrderedDict()
out["about"] = ("Cyphercon 9 (2026) badge IR protocol test vectors, produced by executing the stock firmware's own "
                "functions under CPython (tools/gen_c9_vectors.py). Hex is lowercase without separators. Only "
                "synthetic aliases and messages are used.")
out["firmware"] = {"path": FW_REL if os.path.abspath(FW) == os.path.abspath(os.path.join(ROOT, FW_REL))
                   else "given with --firmware: " + os.path.basename(FW), "sha256": FW_SHA256, "bytes": len(FW_BYTES),
                   "public_copy": "SomewhatParticular/cyphercon2026 base-badge/main.py (identical bytes)",
                   "skipped_top_level_statements": SKIPPED,
                   "cpython_compat_transform": {"what": "all global statements of a function hoisted into one at its top",
                                                "why": "CPython rejects a global statement after the name is used; MicroPython accepts it. No change in meaning",
                                                "needed_by": ["main.py:1634 handle_sw_0_i (serial used at 1629)",
                                                              "main.py:1793 alias_animate (alias_cpos used at 1789-1791)"],
                                                "functions": _HoistGlobals.hoisted},
                   "stand_ins": {
                       "machine": "Pin/SPI no-ops; UART records its constructor, every write() and flush(); any()/read() serve a byte queue",
                       "rp2": "asm_pio records its arguments and does not assemble; StateMachine records its constructor",
                       "utime": "sleep() adds to a counter, returns at once",
                       "micropython": "const() identity (not imported by this firmware)",
                       "open": "in-memory file system; seek past the end then write extends with 0x00 (as LittleFS does); every write is kept at once, even when the firmware raises before f.close()",
                       "serial_file": "2 bytes, big-endian id. serial_load_file reads only the first 2 bytes (main.py:1152); the backed-up badge's serial file is 18 bytes (MANIFEST.txt), the rest is never read by main.py",
                       "print": "captured; DEBUG stays True as in the firmware (main.py:2093)"}}
out["conventions"] = {
    "hex": "lowercase, no separators",
    "wire_hex": "bytes in the order they leave the UART (first byte first). The firmware sends tx_buffer from its last used index down to index 0 (main.py:690 tx), so the wire is tx_buffer reversed",
    "tx_buffer_hex": "the firmware's tx_buffer[0:15+n] after write_packet (main.py:1027): sync(4) checksum(4, big-endian) body_length(2, big-endian) event_id(1) from_index(2, big-endian) to_index(2, big-endian) body(n)",
    "ids": "integers 0..65535",
    "checksum": "integer as returned by the firmware's tally_tx_checksum (main.py:1080)",
    "delivery": "batch = all bytes waiting in the UART FIFO before one network_step() call; bytewise = network_step() after every byte. The stock main loop calls network_step() once per pass (main.py:2101), between display redraws, so real reception is in batches of whatever arrived during one pass",
    "levels": "each vector lists the conformance levels (spec_c9/README.md) that must reproduce it",
    "status": "source: every value was computed by executing the stock firmware's own code under CPython; none of it was measured on a badge",
    "receiver": {
        "rule": "rx vectors run on a badge with serial %d (type %d). Boot file system, then the firmware's init(): serial file = "
                "the id as 2 bytes big-endian; social_memory, inbox_memory and alias_memory created by the firmware's "
                "create_empty_* (676, 705 and 10816 bytes of 00, main.py:1212-1251, 1327-1332); then "
                "alias_memory[%d] = text_to_array('TEST ALIAS 0'): the ASCII text padded with 20 (space) to 16 bytes "
                "(main.py:548-560); then init() writes alias_memory[0] = text_to_array('/dev/null') (main.py:2077; "
                "'BROADCAST' on types 1 and 2, main.py:2075). social_memory[%d] stays 00: the own alias is not 'noted'. "
                "Sender aliases inside streams (TEST ALIAS n) are padded with 20 the same way; message texts (TEST MSG n) "
                "are padded with 00, as compose leaves them (compose_2_init starts from bytearray(16))"
                % (ME, _proto.ns["serial_to_type"](ME), ME, ME),
        "serial_file_hex": h(ME.to_bytes(2, "big")),
        "own_alias_text": "TEST ALIAS 0",
        "own_alias_hex": h(_proto.ns["read_alias_memory"](ME)),
        "alias_memory_0_hex": h(_proto.ns["read_alias_memory"](0)),
        "tx_flow_senders": "tx_flows use the same boot with their own sender_serial and sender_alias (stored as sender_alias_hex)"},
    "exception": "type and raised_at (innermost main.py line) are what an emulator must reproduce; message is CPython's wording, MicroPython words some errors differently (e.g. the missing-argument TypeError)",
    "history": "the firmware's receive ring buffer (rx_buffer, 48 bytes) starts zeroed; bytes before stream_hex therefore count as 00 unless the vector's prep actions fed earlier packets",
    "prep_actions": {
        "rule": "rx_vectors[*].prep is null or a list of actions run in order on the freshly booted receiver before stream_hex is "
                "fed; tx_flows[*].actions uses the same vocabulary. After prep: handler_calls, syncword counts, "
                "blocking_sleep_s, firmware_log and the transmit record start empty; everything else the prep changed "
                "(files, queues, queue_pointer, tx_buffer, rx_buffer and its position, idle_scroll) is kept. Each action "
                "carries transmits_wire_hex: the packets the firmware transmitted during that action (an output to check, "
                "not an input)",
        "receive": "{action: receive, delivery: batch|bytewise, stream_hex}: the bytes are fed exactly as a vector's stream_hex "
                   "(batch: one network_step() call; bytewise: one call per byte); no prep receive raises",
        "set": "{action: set, variable, value}: assign the firmware global directly (no mode_init / compose_2_init). value is an "
               "integer, or {hex: ...} for a bytearray. Variables used: mode (0 idle, 4 compose II), compose_contact (to_index of "
               "the composed page), compose_text (16 bytes), queue_pointer (0..3)",
        "red_button": "{action: red_button, function: handle_sw_0_i}: the red (social) button released (main.py:1626). mode 0: "
                      "announce, tx_page(serial, serial, alias_memory[serial], 16 x 00), sent at once. mode 4: "
                      "add_queue_entry(0, 0, 3, compose_contact, serial, compose_text) into queue 0 (nothing sent), then mode_init(0)",
        "queue_step": "{action: queue_step, calls: n}: call queue_step() n times (main.py:1948): each call looks at slot "
                      "queue_pointer of queue 0 then of queue 1, then advances queue_pointer (0..3, wrapping)",
        "call": "{action: call, function: tx_page|tx_broadcast, args: {to_index, from_index, alias_hex, text_hex}}: call the "
                "firmware function with these arguments (alias_hex is the value read from alias_memory[from_index])",
    },
    "handler_calls": {
        "rule": "the names of these firmware functions, in call order, each time one is called while stream_hex is processed "
                "(calls made during prep or during the relay_after_4_queue_steps run are not listed). A call is listed when it "
                "is made, before its body runs: so a call that raises at argument binding (handle_command(), handle_chat() "
                "on events 5 and 7) is listed, note_alias is listed for from_index 0 although it returns at once, "
                "inbox_add_entry is listed for a page the duplicate check then drops, and increment_queue_count is listed "
                "both from relay_add_entry and from handle_echo",
        "recorded": [n for n in TRACED if n != "handle"],
        "not_recorded": "handle() (its arguments are in `handled`), check_syncword / check_checksum / tx_buffer_match (in "
                        "syncword_hits), and every other firmware function (read_*/write_* memory drivers, match_queue_entry, "
                        "add_queue_entry, fifo_queue, write_queue_entry, led_pulse, ring, ...)"},
    "network_step_calls": "number of network_step() calls actually made for stream_hex: 1 in batch delivery; in bytewise delivery "
                          "one per byte up to and including the call that raised, no call after an exception (the badge has "
                          "stopped). In the current vectors every exception happens on the stream's last byte, so this equals "
                          "stream_length for every bytewise vector",
    "syncword_misses": "number of network_step() calls in which rx() read at least one new byte and check_syncword() then returned "
                       "False (the four newest ring bytes are not all 16). A call that reads no new byte checks nothing and "
                       "counts as neither hit nor miss (never happens in these vectors: every call follows new bytes). So "
                       "syncword_misses + len(syncword_hits) = network_step_calls",
    "matches_own_tx_buffer": "present in a syncword_hits entry only when checksum_and_length is true: tx_buffer_match() runs only "
                             "after the sync word and the length and checksum checks pass (main.py:709-714). A rejected hit has no "
                             "matches_own_tx_buffer key, and tx_buffer is NOT zeroed by it",
    "firmware_log": "non-normative, never compared: the lines the firmware printed (DEBUG = True) while stream_hex was processed, "
                    "keeping only lines that start with 'network:' or 'ghosts' (debug dumps of buffers, queue reads/writes and "
                    "the like are dropped). Lines printed during prep are not included. MicroPython formats printed bytearrays "
                    "the same way, but nothing depends on this text",
    "state_after": {
        "rule": "the receiver's state after stream_hex was processed (and after an exception, if one was raised), before any relay "
                "queue_step run",
        "inbox": "every inbox_memory slot 0..31 whose unread byte (offset slot*22) is non-zero, in slot order, read with the "
                 "firmware's read_inbox_memory: {slot, unread, event_id, from_index, to_index, text (16 bytes hex)}. Slots "
                 "with unread 0 are omitted even if other bytes are set",
        "inbox_last": "byte 704 of inbox_memory (read_inbox_last): the slot most recently written; 0 on a fresh file",
        "social_memory_ones": "every offset of the social_memory file whose byte is non-zero, ascending (the firmware only writes "
                              "01), over the file's whole current length, so ids past 675 appear when the file grew",
        "aliases_written": "for exactly the ids in social_memory_ones: id (decimal string) -> the 16 bytes read_alias_memory(id) "
                           "returns (bytes past the end of alias_memory read as 00). alias_memory records of ids not in "
                           "social_memory_ones are not listed: the receiver's own alias and record 0 ('/dev/null') never are",
        "queue0_own": "queue 0 (queue bytearray offsets 0..87), slots 0..3 in order. A slot whose 22 bytes are all 00 is omitted. "
                      "Otherwise the firmware's read_queue_entry gives {slot, count, event_id, to_index, from_index, text, "
                      "stale = count >= 4}. If the slot's 22 bytes do not all lie inside the (possibly shrunk) bytearray "
                      "(offset + 22 > queue_bytearray_length), the record is {slot, note: 'slot no longer complete: queue "
                      "bytearray is N bytes'} instead and no fields are given",
        "queue1_relay": "queue 1 (offsets 88 + slot*22), same rules as queue0_own",
        "queue_bytearray_length": "len(queue): 176 at boot; shrinks when a text shorter than 16 bytes is written into it",
        "file_sizes": "current length of alias_memory, inbox_memory and social_memory (the serial file is omitted)",
        "tx_buffer_all_zero": "true if all 48 bytes of tx_buffer are 00. tx_buffer_match() zeroes only bytes 0..46; byte 47 is "
                              "written only by a 33-byte body, which nothing in the firmware builds and no rx vector sends, so "
                              "checking 47 or 48 bytes gives the same results here",
        "idle_scroll_15": "idle_scroll[15], the activity glyph: 0 after boot (idle_scroll = bytearray(16), main.py:1733; init() "
                          "does not touch it). tx() sets 5 (main.py:692), handle() sets 6 (main.py:770). The generator does not "
                          "run the main loop, so idle_animate() (main.py:1752, which resets it to 0 on every idle pass) never "
                          "runs: the value is the last of those writes, and a prep's write carries over (e.g. 5 after a prep "
                          "that transmitted, if the stream then sets nothing)",
    },
}

# ---- link: what the firmware configures ------------------------------------------------------------------
pio_trace = []


class _Ins:
    def __init__(self, text):
        self.entry = {"ins": text, "delay": 0}
        pio_trace.append(self.entry)

    def __getitem__(self, d):
        self.entry["delay"] = d
        return self


_pio_names = {"wrap_target": lambda: pio_trace.append({"ins": "wrap_target"}),
              "wrap": lambda: pio_trace.append({"ins": "wrap"}),
              "label": lambda s: pio_trace.append({"ins": "label " + s}),
              "set": lambda dst, v: _Ins("set pins, %d" % v),
              "jmp": lambda cond, lab: _Ins("jmp pin, " + lab),
              "pins": "pins", "pin": "pin"}
_pio_fn = _proto.ns["irPIO"].fn
_g = dict(_pio_fn.__globals__)
_pio_fn.__globals__.update(_pio_names)
try:
    _pio_fn()
finally:
    for k in _pio_names:
        if k in _g:
            _pio_fn.__globals__[k] = _g[k]
        else:
            del _pio_fn.__globals__[k]
_cycles_low = sum(1 + e["delay"] for e in pio_trace if "delay" in e)   # every instruction runs once per pass
out["link"] = {
    "levels": ["link"],
    "uart0_constructor": _proto.rec.uart_cfg,
    "carrier_state_machine": _proto.rec.sm_cfg,
    "carrier_asm_pio_arguments": {k: str(v) for k, v in (_proto.rec.pio_decl or {}).items()},
    "carrier_program_trace": pio_trace,
    "carrier_derived": {
        "clocks_per_carrier_period_while_jmp_pin_low": _cycles_low,
        "carrier_hz": (_proto.rec.sm_cfg["freq_hz"] // _cycles_low) if _cycles_low else None,
        "high_clocks": sum(1 + e.get("delay", 0) for e in pio_trace if e.get("ins") == "set pins, 1"),
        "rule": "jmp_pin (GP16, UART0 TX) high = idle/stop/1 bit: loop of set 0 + jmp, output stays 0 (no carrier); "
                "TX low = start/0 bit: set 0, jmp falls through, set 1 [1]: 2 clocks low, 2 clocks high"},
    "tx_write_pattern": "one uart0.write() of 1 byte followed by uart0.flush() per byte (main.py:695-697)",
    "boot_transmits_nothing": len(_proto.rec.tx_bytes) == 0,
    "source": src("PIOirTxInit", "irPIO", "tx") + ["main.py:652-655 pins and UART"],
}

# ---- packet codec: tx vectors -----------------------------------------------------------------------------


def decode_with_firmware(wire):
    """Feed wire bytes to a fresh badge's rx() and read the fields with the firmware's own getters."""
    b = Badge(ME, "TEST ALIAS 0")
    ns = b.ns
    b.rec.rxq.extend(wire)
    ns["rx"]()
    d = {"check_syncword": ns["check_syncword"](), "check_checksum": ns["check_checksum"](),
         "event_id": ns["get_event_id"](), "to_index": ns["get_to_index"](), "from_index": ns["get_from_index"](),
         "body_length": ns["get_body_length"](), "checksum_field": ns["get_checksum"]()}
    d["body"] = h(ns["get_body"](min(d["body_length"], 48)))
    return d


tx_vectors = []


def add_tx(note, event_id, to_index, from_index, body, how="write_packet"):
    b = Badge(from_index if 1 <= from_index <= 675 else ME, "TEST ALIAS 0")
    ns = b.ns
    ns["write_packet"](event_id, to_index, from_index, bytearray(body))
    n = len(body)
    buf = bytes(ns["tx_buffer"][0:15 + n])
    cks = ns["tally_tx_checksum"](n)
    ns["tx"](n)
    wire = b.packets[-1]
    v = {"id": "tx-%03d" % (len(tx_vectors) + 1), "levels": ["packet_codec"], "note": note, "made_by": how,
         "event_id": event_id, "to_index": to_index, "from_index": from_index, "body_length": n, "body": h(body),
         "checksum": cks, "tx_buffer_hex": h(buf), "wire_hex": h(wire), "wire_length": len(wire),
         "wire_is_tx_buffer_reversed": wire == buf[::-1],
         "uart_writes": b.rec.tx_writes, "uart_flushes": b.rec.tx_flushes,
         "decoded_by_firmware_receiver": decode_with_firmware(wire),
         "source": src("write_packet", "tally_tx_checksum", "tx")}
    tx_vectors.append(v)
    return v


body32 = lambda a, t: a + t
add_tx("page: alias + text, the only body the firmware builds for event 3", 3, OTHER, SENDER, body32(alias(1), msg(1)))
add_tx("page between other ids (byte order check: 0x0102 / 0x0201)", 3, 0x0102, 0x0201, body32(alias(2), msg(2)))
add_tx("event 4 relayed broadcast, to_index 0", 4, 0, FOUNDER, body32(alias(3), msg(3)))
add_tx("event 4 with a non-zero to_index (relays keep the received to_index)", 4, 7, EXTREME, body32(alias(4), msg(4)))
add_tx("event 3 to 0 (receiver treats it as origin broadcast; stock firmware never sends it: tx_page turns to 0 into event 4)", 3, 0, FOUNDER, body32(alias(5), msg(5)))
add_tx("event 5 'command' with a 1-byte body (no sender in the firmware; crashes stock receivers)", 5, 0, SENDER, b"\x01")
add_tx("event 7 'chat' (no sender in the firmware; crashes stock receivers)", 7, 0, SENDER, b"")
add_tx("event 0 with empty body", 0, 0, 0, b"")
add_tx("event 255, ids 65535, body 32 x ff: largest checksum a 32-byte body can give", 255, 65535, 65535, b"\xff" * 32)
add_tx("ids 1 and 675 (ends of the serial range)", 3, 675, 1, body32(alias(6), msg(6)))
add_tx("body that contains the sync byte 16 four times in a row", 3, OTHER, SENDER, alias(7) + b"\x16\x16\x16\x16" + msg(7)[4:])
add_tx("body of zeros (text all 0x00, as an idle social-button beacon sends)", 3, SENDER, SENDER, alias(8) + bytes(16))
for n in range(0, 33):
    body = bytes(((0x41 + i) % 256) for i in range(n))
    add_tx("body length sweep %d" % n, 6 if n % 2 else 3, 0x0100 + n, 0x0200 + n, body)
add_tx("body length 33: the firmware's encoder accepts it (15 + 33 = 48 bytes fills tx_buffer exactly; 34 or more would lengthen the bytearray); receivers reject it (length > 32)", 3, OTHER, SENDER, bytes(range(0x30, 0x30 + 33)))

# ---- actions: the one vocabulary for tx_flows[*].actions and rx_vectors[*].prep (conventions.prep_actions) -------


def act_receive(wire, delivery="batch"):
    return {"action": "receive", "delivery": delivery, "stream_hex": h(wire)}


def act_set(variable, value):
    return {"action": "set", "variable": variable, "value": value if isinstance(value, int) else {"hex": h(value)}}


def act_red_button():
    return {"action": "red_button", "function": "handle_sw_0_i"}


def act_queue_step(calls):
    return {"action": "queue_step", "calls": calls}


def act_call(function, to_index, from_index, alias_b, text_b):
    return {"action": "call", "function": function,
            "args": {"to_index": to_index, "from_index": from_index, "alias_hex": h(alias_b), "text_hex": h(text_b)}}


def act_compose_send(contact, text):
    """compose II (mode 4) with contact and 16-byte text, then the red button: queued in queue 0, nothing sent."""
    return [act_set("mode", 4), act_set("compose_contact", contact), act_set("compose_text", text), act_red_button()]


def run_actions(b, actions):
    """Execute the documented actions on a simulated badge. Returns a copy of the actions, each with
    transmits_wire_hex (the packets the firmware sent during that action). Nothing here does protocol work:
    every action is a firmware call or a firmware global assignment."""
    done = []
    for a in actions:
        start = len(b.packets)
        k = a["action"]
        if k == "receive":
            err = b.feed(bytes.fromhex(a["stream_hex"]), a["delivery"])
            assert err is None, err
        elif k == "set":
            v = a["value"]
            b.ns[a["variable"]] = bytearray.fromhex(v["hex"]) if isinstance(v, dict) else v
        elif k == "red_button":
            b.ns["handle_sw_0_i"]()
        elif k == "queue_step":
            for _ in range(a["calls"]):
                b.ns["queue_step"]()
        elif k == "call":
            g = a["args"]
            b.ns[a["function"]](g["to_index"], g["from_index"], bytearray.fromhex(g["alias_hex"]), bytearray.fromhex(g["text_hex"]))
        else:
            raise ValueError(k)
        d = json.loads(json.dumps(a))
        d["transmits_wire_hex"] = [h(p) for p in b.packets[start:]]
        done.append(d)
    return done


# higher-level firmware paths that end in tx()
flows = []
FLOW_ALIAS = "TEST ALIAS 1"


def add_flow(note, sender, actions, levels=("packet_codec", "full_badge"), funcs=()):
    badge = Badge(sender, FLOW_ALIAS)
    start = len(badge.packets)
    done = run_actions(badge, actions)
    pk = badge.packets[start:]
    flows.append({"id": "flow-%03d" % (len(flows) + 1), "levels": list(levels), "note": note,
                  "sender_serial": badge.serial, "sender_alias": FLOW_ALIAS,
                  "sender_alias_hex": h(badge.ns["read_alias_memory"](badge.serial)),
                  "actions": done,
                  "queue_step_calls": sum(a["calls"] for a in done if a["action"] == "queue_step"),
                  "packets_wire_hex": [h(p) for p in pk],
                  "decoded_by_firmware_receiver": [decode_with_firmware(p) for p in pk],
                  "source": src(*funcs)})


A1 = alias(1)   # = text_to_array(FLOW_ALIAS), what read_alias_memory(sender) returns on the flow badges
add_flow("tx_page to a badge: event 3", SENDER, [act_call("tx_page", OTHER, SENDER, A1, msg(9))], funcs=["tx_page"])
add_flow("tx_page to 0: event 4 (not 3)", SENDER, [act_call("tx_page", 0, SENDER, A1, msg(9))], funcs=["tx_page"])
add_flow("tx_broadcast: event 4", FOUNDER, [act_call("tx_broadcast", 0, FOUNDER, A1, msg(10))], funcs=["tx_broadcast"])
add_flow("red (social) button in idle mode: page to self, from self, text 16 x 00", SENDER,
         [act_set("mode", 0), act_red_button()], funcs=["handle_sw_0_i", "tx_page"])
# compose + red queues it (queue 0 slot 0, count 0) and sends nothing; the main loop then runs queue_step() on about
# one pass in four (if random.getrandbits(2) == 0)
COMPOSE_SEND_1 = [act_set("queue_pointer", 0), act_queue_step(1)]
add_flow("compose + red: queued as event 3, sent by queue_step() as event 3", SENDER,
         act_compose_send(OTHER, msg(11)) + COMPOSE_SEND_1, funcs=["handle_sw_0_i", "add_queue_entry", "queue_step", "tx_page"])
add_flow("compose to contact 0 (shown as BROADCAST on founder/extreme badges, /dev/null on others; any badge type can send it): queued as event 3 to 0, sent as event 4",
         FOUNDER, act_compose_send(0, msg(11)) + COMPOSE_SEND_1, funcs=["handle_sw_0_i", "queue_step", "tx_page"])
add_flow("an own queued page is re-sent each time queue_step() visits its slot (count stays 0 until echoes are heard): "
         "8 queue_step() calls in all, slot 0 is visited by the 1st and the 5th",
         SENDER, act_compose_send(OTHER, msg(11)) + COMPOSE_SEND_1 + [act_queue_step(7)],
         funcs=["queue_step", "increment_queue_pointer"])
assert not flows[4]["actions"][3]["transmits_wire_hex"]   # the red button in mode 4 sends nothing

out["tx_vectors"] = tx_vectors
out["tx_flows"] = flows

# ---- receiver / full badge: rx vectors ------------------------------------------------------------------------


def wire_of(event_id, to_index, from_index, body):
    """Wire bytes produced by the firmware's own encoder."""
    b = Badge(ME, "TEST ALIAS 0")
    b.ns["write_packet"](event_id, to_index, from_index, bytearray(body))
    b.ns["tx"](len(body))
    return b.packets[-1]


def summarize(trace):
    verdicts, handled = [], []
    pending = None
    for t in trace:
        c = t["call"]
        if c == "check_syncword" and t["result"]:
            pending = {"syncword": True}
            verdicts.append(pending)
        elif c == "check_checksum" and pending is not None:
            pending["checksum_and_length"] = t["result"]
            if not t["result"]:
                pending["verdict"] = "rejected"
        elif c == "tx_buffer_match" and pending is not None:
            pending["matches_own_tx_buffer"] = t["result"]
            pending["verdict"] = "dropped_own_transmission" if t["result"] else "handled"
        elif c == "handle":
            a = t["args"]
            handled.append({"event_id": a[0], "to_index": a[1], "from_index": a[2], "body_length": a[3], "body": a[4]})
    calls = [t["call"] for t in trace if t["call"] not in ("check_syncword", "check_checksum", "tx_buffer_match", "handle")]
    return verdicts, handled, calls


rx_vectors = []


def add_rx(note, stream, levels, delivery=("batch", "bytewise"), me=ME, prep=None, prep_note=None, relay=False, funcs=()):
    """prep: list of actions (conventions.prep_actions) run on the receiver before the stream; prep_note: prose."""
    for mode in delivery:
        b = Badge(me, "TEST ALIAS 0")
        prep_done = run_actions(b, prep) if prep else None
        b.trace.clear()
        b.packets.clear()
        b.rec.sleep_s = 0.0
        b.log = io.StringIO()
        err = b.feed(stream, mode)
        n_sync_false = sum(1 for t in b.trace if t["call"] == "check_syncword" and not t["result"])
        verdicts, handled, calls = summarize(b.trace)
        log = [ln for ln in b.log.getvalue().splitlines()
               if ln.startswith("network:") or ln.startswith("ghosts")]
        v = {"id": None, "levels": list(levels), "note": note,
             "delivery": mode, "receiver_serial": me, "receiver_type": b.ns["serial_to_type"](me),
             "stream_hex": h(stream), "stream_length": len(stream),
             "network_step_calls": b.network_step_calls,
             "syncword_misses": n_sync_false, "syncword_hits": verdicts, "handled": handled,
             "handler_calls": calls, "exception": err, "badge_stops": err is not None,
             "blocking_sleep_s": round(b.rec.sleep_s, 3), "state_after": b.state(), "firmware_log": log,
             "prep": prep_done, "prep_note": prep_note,
             "source": src("network_step", "rx", "check_syncword", "check_checksum", "tx_buffer_match", "handle", *funcs)}
        if relay and err is None:
            start = len(b.packets)
            for _ in range(4):
                b.ns["queue_step"]()
            v["relay_after_4_queue_steps_wire_hex"] = [h(p) for p in b.packets[start:]]
            v["relay_decoded_by_firmware_receiver"] = [decode_with_firmware(p) for p in b.packets[start:]]
            v["source"] += src("queue_step")
        rx_vectors.append(v)
    for i, v in enumerate(rx_vectors):
        v["id"] = "rx-%03d" % (i + 1)


R, FB = ["receiver"], ["receiver", "full_badge"]
page_me = wire_of(3, ME, SENDER, alias(1) + msg(1))
page_other = wire_of(3, OTHER, SENDER, alias(1) + msg(1))

add_rx("valid page addressed to the receiver: inbox entry, alias noted", page_me, FB, funcs=["handle_page", "note_alias", "inbox_add_entry"])
add_rx("valid page addressed to another badge ('wrong target'): accepted, not delivered, queued for relay", page_other, FB, relay=True,
       funcs=["handle_page", "relay_add_entry"])
add_rx("origin broadcast (event 3, to 0) from a founder (type 1): inbox + relay as event 4",
       wire_of(3, 0, FOUNDER, alias(2) + msg(2)), FB, relay=True, funcs=["handle_broadcast", "serial_to_type"])
add_rx("origin broadcast (event 3, to 0) from a general badge (type 5): relay only, no inbox",
       wire_of(3, 0, SENDER, alias(2) + msg(2)), FB, relay=True, funcs=["handle_broadcast"])
add_rx("event 4 broadcast from an extreme badge (type 2): inbox + relay",
       wire_of(4, 0, EXTREME, alias(3) + msg(3)), FB, relay=True, funcs=["handle_broadcast"])
add_rx("event 4 broadcast from a general badge: relay only",
       wire_of(4, 0, SENDER, alias(3) + msg(3)), FB, relay=True, funcs=["handle_broadcast"])
add_rx("event 4 with to_index = receiver serial from a founder: still a broadcast (to_index not checked)",
       wire_of(4, ME, FOUNDER, alias(3) + msg(3)), FB, funcs=["handle_broadcast"])
add_rx("origin broadcast from ghost id 0: alias not noted ('ghosts are not real'), relay only",
       wire_of(3, 0, 0, alias(4) + msg(4)), FB, relay=True, funcs=["note_alias"])

bad = bytearray(page_me)
bad[-5] ^= 0x01            # checksum most significant byte (last checksum byte on the wire)
add_rx("bad checksum: checksum field changed", bytes(bad), R, funcs=["get_checksum", "tally_checksum"])
bad = bytearray(page_me)
bad[3] ^= 0x20             # a text byte
add_rx("bad checksum: one body byte changed", bytes(bad), R)
bad = bytearray(page_me)
i0 = bad.index(0)          # first 0x00 on the wire (compose text padding)
bad[i0] = 0x80
add_rx("measured receive error 00 -> 80 (HARDWARE.md 2) on one body byte: checksum rejects it", bytes(bad), R)
add_rx("too long: body_length 33 built by the firmware's own encoder, checksum correct", wire_of(3, ME, SENDER, bytes(range(0x30, 0x51))), R)
bad = bytearray(page_me)
bad[-10], bad[-9] = 0xff, 0xff   # body_length bytes (lo, hi on the wire)
add_rx("too long: body_length field ffff", bytes(bad), R)
add_rx("garbage before the packet: accepted (the packet is found from its end)", bytes([0xff, 0xfd, 0x00, 0x16, 0x16, 0xdf]) + page_me, FB)
add_rx("garbage after the sync word in the same batch: missed in batch delivery, accepted bytewise", page_me + bytes([0xff, 0xdf]), FB)
add_rx("two packets back to back: batch delivery sees only the last one", page_other + page_me, FB)
add_rx("truncated: last sync byte missing", page_me[:-1], R)
add_rx("only four sync bytes into a fresh buffer: checksum 0 == sum of zeros, handled as event 0 from 0 to 0 length 0",
       bytes([0x16] * 4), R, delivery=("batch",))
add_rx("event 5 (command): handle_command() called without its argument -> TypeError, badge stops",
       wire_of(5, 0, SENDER, b"\x01"), FB, funcs=["handle_command"])
add_rx("event 7 (chat): handle_chat() called without its argument -> TypeError, badge stops",
       wire_of(7, 0, SENDER, b""), FB, funcs=["handle_chat"])
for ev in (0, 1, 2, 6, 8, 255):
    add_rx("event %d: accepted, no handler (only idle_scroll[15] = 6)" % ev, wire_of(ev, ME, SENDER, alias(5) + msg(5)), FB, delivery=("batch",))
add_rx("event 3 page to the receiver with a 0-byte body: crash in note_alias/write_alias_memory",
       wire_of(3, ME, SENDER, b""), FB, delivery=("batch",), funcs=["write_alias_memory"])
add_rx("event 3 page to the receiver with a 20-byte body (alias 16 + 4 text bytes): crash writing the inbox",
       wire_of(3, ME, SENDER, alias(6) + b"ABCD"), FB, delivery=("batch",), funcs=["write_inbox_memory"])
add_rx("event 3 page to another badge with a 20-byte body: queue entry written with 4 text bytes (queue bytearray shrinks)",
       wire_of(3, OTHER, SENDER, alias(6) + b"ABCD"), FB, delivery=("batch",), funcs=["write_queue_entry"])
add_rx("page from id 65535 (out of serial range): social_memory and alias_memory are written far past their end. The in-memory "
       "file system here has no size limit; on a badge the alias_memory write at offset 1048560 needs about 1 MB of flash",
       wire_of(3, ME, 65535, alias(7) + msg(7)), FB, delivery=("batch",), funcs=["note_alias", "write_alias_memory", "write_social_memory"])
add_rx("page to the receiver from id 676 (first id past the serial range)",
       wire_of(3, ME, 676, alias(7) + msg(7)), FB, delivery=("batch",))


add_rx("same page heard a second time: dropped by the inbox duplicate check (no second entry, no ring)", page_me, FB,
       delivery=("batch",), prep=[act_receive(page_me)],
       prep_note="the same page (page_me, rx-001's stream) was received once (batch)", funcs=["inbox_match"])
add_rx("same relayable page heard a second time: relay entry count 0 -> 1", page_other, FB, delivery=("batch",),
       prep=[act_receive(page_other)], prep_note="the same relayable page (page_other, rx-003's stream) was received once (batch)",
       funcs=["match_queue_entry", "increment_queue_count"])
add_rx("relayable page heard a 5th time: count reaches 4, entry is stale and no longer relayed", page_other, FB,
       delivery=("batch",), prep=[act_receive(page_other) for _ in range(4)],
       prep_note="the same relayable page (page_other) was received 4 times (batch)", relay=True)

PREP_OWN = act_compose_send(OTHER, msg(12)) + [act_set("queue_pointer", 0), act_queue_step(1)]
_tmp = Badge(ME, "TEST ALIAS 0")
own_wire = bytes.fromhex(run_actions(_tmp, PREP_OWN)[-1]["transmits_wire_hex"][0])
add_rx("the receiver hears its own transmission right after sending it: tx_buffer_match drops it (and zeroes tx_buffer)",
       own_wire, FB, delivery=("batch",), prep=PREP_OWN,
       prep_note="the receiver composed a page to 500 (mode 4, red button) and queue_step() sent it; tx_buffer still holds it",
       funcs=["tx_buffer_match"])
add_rx("own page relayed back by another badge after tx_buffer was cleared: from == serial -> handle_echo, own queue count +1",
       own_wire, FB, delivery=("batch",), prep=PREP_OWN + [act_receive(page_other)],
       prep_note="as rx-054's prep, then page_other (from 400 to 500) was received, which zeroed tx_buffer (any valid packet does)",
       funcs=["handle_echo", "match_queue_entry"])
add_rx("body contains 16 16 16 16: bytewise delivery hits the sync word inside the body (checksum fails), then the real packet",
       wire_of(3, ME, SENDER, alias(8) + b"\x16\x16\x16\x16" + msg(8)[4:]), FB)


# ---- additions (review 2026-12-17): ids continue after rx-057 so that earlier ids keep their meaning ----------


def _cancel_pair():
    """A page to the receiver whose checksum's least significant byte is 00, so that two measured-type errors
    (00 -> 80), one in a body byte and one in that checksum byte, cancel. A general-badge sender id is picked so that
    the plain sum ends in 00; the wire bytes are the firmware's (wire_of), only the two flips are applied here."""
    body = alias(1) + msg(13)
    for sender in range(221, 661):
        w = bytearray(wire_of(3, ME, sender, body))
        if w[-8] == 0:                                 # checksum LSB = first checksum byte on the wire
            assert w[0] == 0                           # last text byte (compose padding), first byte on the wire
            w[0], w[-8] = 0x80, 0x80
            return sender, bytes(w)
    raise SystemExit("no candidate")


_s_cancel, _w_cancel = _cancel_pair()
add_rx("two measured-type receive errors that cancel: page from %d (chosen so that the checksum's least significant byte is 00), "
       "last text byte 00 -> 80 and checksum least significant byte 00 -> 80. The plain sum cannot see it: accepted with a "
       "corrupted body. Errors in the summed bytes alone only ever add, so they are always rejected" % _s_cancel, _w_cancel, FB)

add_rx("event 5 with from_index = the receiver's own serial: the echo check comes before event dispatch, so handle_echo runs and "
       "handle_command is never called (no crash)", wire_of(5, OTHER, ME, b"\x01"), FB, delivery=("batch",), funcs=["handle_echo"])


PREP_KNOWN_400 = [act_receive(page_me)]
PREP_KNOWN_400_NOTE = "page_me (from 400, alias TEST ALIAS 1) was received, so 400 is known (social_memory[400] = 1)"
add_rx("event 4 from a known sender carrying a different alias: alias memory is NOT updated (note_alias only when "
       "social_memory[from] == 0), and the relay carries the receiver's stored alias, not the received one",
       wire_of(4, 0, SENDER, alias(9) + msg(13)), FB, delivery=("batch",), prep=PREP_KNOWN_400, prep_note=PREP_KNOWN_400_NOTE, relay=True,
       funcs=["handle_broadcast", "read_social_memory", "tx_broadcast"])
add_rx("event 4 with a 0-byte body from a known sender: no note_alias, so no crash; relay entry written with an empty text "
       "(queue bytearray shrinks by 16); the relay sent from it is decoded below",
       wire_of(4, 0, SENDER, b""), FB, delivery=("batch",), prep=PREP_KNOWN_400, prep_note=PREP_KNOWN_400_NOTE, relay=True,
       funcs=["handle_broadcast", "write_queue_entry", "tx_broadcast", "write_packet", "tx"])
add_rx("event 4 with a 0-byte body from an unknown sender: crash in note_alias/write_alias_memory (as rx-046 for event 3)",
       wire_of(4, 0, SENDER, b""), FB, delivery=("batch",), funcs=["note_alias", "write_alias_memory"])
add_rx("announce (idle red button) of badge 400 heard by 300: page from 400 to 400, text 16 x 00; alias noted, not delivered "
       "(to_index != 300), queued for relay and re-sent as event 3",
       wire_of(3, SENDER, SENDER, alias(1) + bytes(16)), FB, delivery=("batch",), relay=True, funcs=["handle_page", "relay_add_entry"])


add_rx("a fifth different relayable page: queue 1 holds the newest four (slot 0 newest), the oldest (TEST MSG 20) is dropped",
       wire_of(3, OTHER, SENDER, alias(1) + msg(24)), FB, delivery=("batch",), prep=[act_receive(wire_of(3, OTHER, SENDER, alias(1) + msg(n))) for n in range(20, 24)],
       prep_note="four different relayable pages from 400 to 500 (texts TEST MSG 20..23, in that order) were received (batch)",
       funcs=["add_queue_entry", "fifo_queue"])


PREP_OWN_RELAY = [act_receive(page_other), act_set("queue_pointer", 0), act_queue_step(1), act_receive(page_me)]
_tmp = Badge(ME, "TEST ALIAS 0")
own_relay_wire = bytes.fromhex(run_actions(_tmp, PREP_OWN_RELAY)[2]["transmits_wire_hex"][0])
add_rx("the receiver's own relay heard back after tx_buffer was cleared: not recognised as its own (from_index is the "
       "originator's), handled as a new packet, relay_add_entry matches the queued entry and its count goes 0 -> 1",
       own_relay_wire, FB, delivery=("batch",), prep=PREP_OWN_RELAY,
       prep_note="page_other was received and relayed by queue_step() (tx_buffer = the relay), then page_me was received, "
                 "which zeroed tx_buffer. The stream is the receiver's own relay, as transmitted by its queue_step action",
       funcs=["relay_add_entry", "increment_queue_count"])

# fifo_queue after a short-text shrink. fifo_queue (main.py:1988-1992) moves each entry field by field:
# read_queue_entry parses count/event/to/from at fixed offsets and slices the text, write_queue_entry writes each field with
# its own slice assignment at fixed offsets (main.py:2005-2012). After the shrink the source slots 0..2 of queue 1 (offsets
# 88..153) still lie wholly inside the 160-byte bytearray, so a 22-byte-slice move would give the same bytes here.
_short_page = wire_of(3, OTHER, SENDER, alias(1))    # 16-byte body: alias only, empty text
add_rx("after a short-text shrink (queue 176 -> 160), a full-length relayable page: fifo_queue moves the entries field by field; "
       "the move of slot 2 to slot 3 (offset 154) writes its text past the 160-byte end, which appends it, so the queue is 176 "
       "bytes again with the shift kept; the shrunk entry (now slot 1) is relayed with the shifted bytes as its text",
       page_other, FB, delivery=("batch",), prep=[act_receive(_short_page)],
       prep_note="a page from 400 to 500 with a 16-byte body (alias TEST ALIAS 1, empty text) was received: queue 1 slot 0 "
                 "written with an empty text, queue 176 -> 160 bytes (as rx-062)",
       relay=True, funcs=["relay_add_entry", "add_queue_entry", "fifo_queue", "read_queue_entry", "write_queue_entry"])

out["rx_vectors"] = rx_vectors

# ---- privacy self-check: no real data file was opened --------------------------------------------------------
out["privacy"] = ("All aliases and messages are synthetic (TEST ALIAS n / TEST MSG n / byte patterns). The firmware's "
                  "open() was redirected to an in-memory file system; the badge backup's alias_memory, social_memory, "
                  "inbox_memory and serial files were not read.")
if SEED_FS:
    out["privacy"] = ("BENCH FILE, not for publication: the receiver booted from a real badge's own serial, "
                      "social_memory, alias_memory and inbox_memory (C9_SEED_FS), so state_after lists that badge's "
                      "contacts. Aliases and messages inside the streams are synthetic.")
out["function_lines"] = {k: "main.py:%d" % v for k, v in sorted(FUNC_LINES.items())}

os.makedirs(os.path.dirname(OUT), exist_ok=True)
text = json.dumps(out, indent=1, ensure_ascii=True) + "\n"
with open(OUT, "w") as f:
    f.write(text)
print("wrote %s: %d tx vectors, %d tx flows, %d rx vectors, %d bytes, sha256 %s" % (
    os.path.relpath(OUT, ROOT), len(tx_vectors), len(flows), len(rx_vectors), len(text),
    hashlib.sha256(text.encode()).hexdigest()))
