"""Loads the Python port of the vending server for tests/test_pyserver.py and holds the functions that are run
in worker processes (the large line-level tables). Not a test module."""
import hashlib
import importlib.util
import io
import os
import sys

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS)
REPO = os.path.dirname(ROOT)
PORT = os.path.join(REPO, "cyphercon_ir", "vendo_server_py", "vendo_server.py")

_cache = {}


def port(flags=()):
    """The port module with the given flags applied (a fresh module per distinct flag tuple)."""
    key = tuple(flags)
    if key not in _cache:
        old = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec = importlib.util.spec_from_file_location("vendo_server_%d" % len(_cache), PORT)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = old
        parsed = mod.parse_flags(list(flags))
        assert parsed is not None, flags
        mod.configure(parsed)
        mod.STDOUT_AUTOFLUSH[0] = False
        _cache[key] = mod
    return _cache[key]


class Captured:
    """What a port function printed (the port writes bytes to sys.stdout.buffer) and warned (sys.stderr)."""

    def __enter__(self):
        self._out, self._err = sys.stdout, sys.stderr
        self.raw = io.BytesIO()
        sys.stdout = io.TextIOWrapper(self.raw, encoding="latin-1", newline="")
        sys.stderr = io.StringIO()
        return self

    def __exit__(self, *a):
        sys.stdout.flush()
        self.out = self.raw.getvalue().decode("latin-1")
        self.err = sys.stderr.getvalue()
        sys.stdout, sys.stderr = self._out, self._err


def info_digest(bi):
    return hashlib.md5("|".join("%s=%s" % (k, bi[k]) for k in sorted(bi)).encode("latin-1")).hexdigest()


# ---- worker functions (picklable: module level, plain arguments) ---------------------------------------------
def parse_rows(args):
    """Line 906-939 of the port on dumps given as hex strings: the row pyserver_tables.pl prints for each."""
    flags, hexdumps = args
    vs = port(flags)
    out = []
    for h in hexdumps:
        bi = vs.L906_939_parse(bytes.fromhex(h).decode("latin-1"), vs.PerlHash())
        out.append("%s\t%s\t%s\t%s\t%s\t%s" % (info_digest(bi), vs.S(bi["credits"]), vs.S(bi["interaction_cnt"]), bi["spent"], bi["id"], bi["once"]))
    return out


def credits_rows(args):
    """Line 935 of the port over spent 0000..FFFF for each seen count given: (digest, min, max, sum, set of values)."""
    flags, counts = args
    vs = port(flags)
    spent = ["%04X" % s for s in range(65536)]
    f, S = vs.L935_credits, vs.S
    out = []
    for c in counts:
        vals = [f(c, s) for s in spent]
        md = hashlib.md5("".join(S(v) + "," for v in vals).encode()).hexdigest()
        out.append((c, md, min(vals), max(vals), sum(vals), frozenset(vals)))
    return out


def cost_range(args):
    """Lines 436-437 of the port on every integer a..b-1: the two request bytes of each, concatenated."""
    flags, a, b = args
    vs = port(flags)
    f = vs.L436_437_credit_bytes
    out = bytearray()
    for n in range(a, b):
        h, l = f(n)
        out.append(ord(h))
        out.append(ord(l))
    return bytes(out)


def gate_rows(args):
    """Line 429 of the port with its own tables: for each code, the gate over credits lo..hi as a bit string digest."""
    flags, codes, lo, hi = args
    vs = port(flags)
    out = []
    for code in codes:
        item = vs.vend_inputs[code]
        cost, row, col = vs.vend_costs[item], vs.vend_row[item], vs.vend_col[item]
        bits = "".join("1" if vs.L429_gate(cost, c, row, col, "01B5", vs.keys) else "0" for c in range(lo, hi + 1))
        out.append("%s\t%s\t%d\t%d" % (code, hashlib.md5(bits.encode()).hexdigest(), bits.count("1"), bits.find("1")))
    return out
