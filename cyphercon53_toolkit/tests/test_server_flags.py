"""The flagged vending server, cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl, checked in emulation.

    python3 -W ignore -m unittest tests.test_server_flags                    # a few minutes
    FLAGS_FULL_MATRIX=1 python3 -W ignore -m unittest tests.test_server_flags.GroupA   # adds all 24 matrix rows
    FLAGS_JOBS=1 ...                                                         # one server at a time (default: 6 processes)

1. Static: it compiles, and it differs from the published Vendo_server.pl only in the added block and 16 lines.
2. NoFlagsIsPublished: with no flags, the same scripted sessions give the same controller traffic, the same
   display text (random phrases left out), the same log and the same database rows as the published file.
3. GroupA: each of the four Red Badge flags and their combinations against the generated copies of
   harness/attacks.py server_variant(), same attackers, same outcomes; and against build/red_matrix.json.
4. GroupB: for each fix flag the defect is there without the flag and gone with it.
5. GroupC: the path, port and OS options are obeyed; with them the server runs without lib/HarnessShim.pm.
6. PortableFlags: portable/cyphercon53.py vendo_options() gives its Vendo the same behaviour as the flags give
   the Perl server; it also runs under MicroPython.
7. CommandLine: what the server refuses before it opens anything (a value that only looks right, a price out of
   range, a database or key file that is not there), and that vendo_options() accepts and refuses the same lines.
8. ByteForByte: harness/lockstep.py runs two servers through the same seeded session with a virtual clock and a
   pinned rand(). With no flags the flagged file and the published file give the same bytes on both ports, the
   same output, the same database; with the Group A flags the flagged file and the generated copy do.
   FLAGS_EQ_SEEDS=n and FLAGS_EQ_VARIANT_SEEDS=n set the number of seeds (defaults 120 and 3).

Nothing here opens a serial port or transmits: every server is a child process talking to harness/sim.py or
harness/lockstep.py.
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ProcessPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, os.path.join(ROOT, "portable"))

import cyphercon53 as cc  # noqa: E402
import attacks  # noqa: E402
import lockstep  # noqa: E402
import red_matrix  # noqa: E402
from attacks import KEYS, ME, Sim, flagged_server, honest_badge, variant_flags  # noqa: E402
from attacker import EmulatedBadge, bitmap_with  # noqa: E402
from sim import FLAGGED, RUN_ANYWHERE_ARGS, UPSTREAM  # noqa: E402
from proto import frame, speck  # noqa: E402
from proto.badge import BadgeHung  # noqa: E402
from proto.dump import Dump, spend_confirm_plain  # noqa: E402
from proto.evil import EvilBadge  # noqa: E402

PUBLISHED = os.path.join(UPSTREAM, "Vendo_server.pl")
FLAGS_DIR = os.path.dirname(FLAGGED)
LIB = os.path.join(ROOT, "harness", "lib")
JOBS = max(1, int(os.environ.get("FLAGS_JOBS", "6")))
FULL = os.environ.get("FLAGS_FULL_MATRIX", "") not in ("", "0")
EQ_SEEDS = max(1, int(os.environ.get("FLAGS_EQ_SEEDS", "120")))
EQ_VARIANT_SEEDS = max(1, int(os.environ.get("FLAGS_EQ_VARIANT_SEEDS", "3")))

# published line numbers that differ in the flagged file, and the flag(s) each one obeys
CHANGED_LINES = {7: "vendo-serial-sn", 8: "vendo-port", 9: "display-port", 11: "db-file", 16: "key-file", 78: "red-price",
                 217: "vendo-port", 429: "no-credit-gate fix-missing-key", 528: "fix-newline-regex", 563: "fix-notonce-and",
                 570: "postcheck fix-rescan-id fix-rescan-seen", 573: "postcheck fix-rescan-id fix-rescan-seen",
                 747: "fix-newline-regex", 877: "fix-newline-regex", 935: "unsigned", 1904: "any-os"}
ALL_FLAGS = ("no-credit-gate", "red-price", "unsigned", "postcheck", "fix-missing-key", "fix-newline-regex",
             "fix-notonce-and", "fix-rescan-id", "fix-rescan-seen", "key-file", "db-file", "display-port", "vendo-port",
             "vendo-serial-sn", "any-os")


def read(path):
    with open(path, encoding="latin-1", newline="") as fh:
        return fh.read()


def offset():
    """Number of lines the flagged file adds in front of the published one."""
    return read(FLAGGED).split("\n").index("# [flags] end of added block") + 1


def parallel(fn, jobs):
    """fn(job) for every job, results in order; an exception in any job is raised here.

    JOBS worker processes, each running one server at a time. Processes and not threads: the server gives the
    emulated controller board 30 ms to answer a command, and Python threads sharing one interpreter can miss that.
    fn must be a module-level function and the jobs plain data.
    """
    jobs = list(jobs)
    if JOBS == 1 or len(jobs) < 2:
        return [fn(j) for j in jobs]
    with ProcessPoolExecutor(max_workers=min(JOBS, len(jobs))) as pool:
        return list(pool.map(fn, jobs))


def perl(args, sim=None, timeout=20, shim=True):
    """Run the flagged server directly (for runs that end before the main loop). Returns (exit code, output)."""
    env = dict(os.environ)
    if sim is not None:
        env.update(HARNESS_DIR=sim.dir, HARNESS_DB=sim.db, HARNESS_KEYS=sim.keys_path, HARNESS_READ_TIMEOUT="0.03")
    cmd = ["perl", "-I", LIB] + (["-MHarnessShim"] if shim else ["-MHarnessUnbuffered"]) + [FLAGGED] + list(args)
    p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                       cwd=sim.dir if sim is not None else None)
    return p.returncode, p.stdout.decode("latin-1")


def command_line(args, files=None, modes=None):
    """What the flagged server does with a command line, without letting it reach a port.

    It is started with the harness shim in a scratch directory that holds a database and a key file but no
    sockets, so a command line that is accepted gets as far as "opening ports" and ends there. "{dir}" in an
    argument is that directory; files: {name: bytes} to create in it first; modes: {name: permission bits}.
    Returns a dict: accepted (the "Flags:" line was printed), flags (that line without "Flags: "), refused (exit
    status 2, the usage text, and nothing printed or connected), out (stdout and stderr), new (files created).
    """
    d = tempfile.mkdtemp(prefix="vendo_cmdline_")
    try:
        shutil.copy(os.path.join(UPSTREAM, "cyphercon2022.db"), os.path.join(d, "cyphercon2022.db"))
        shutil.copy(os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt"), os.path.join(d, "keys.txt"))
        for name, data in (files or {}).items():
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(data)
        for name, mode in (modes or {}).items():
            os.chmod(os.path.join(d, name), mode)
        before = set(os.listdir(d))
        env = dict(os.environ, HARNESS_DIR=d, HARNESS_DB=os.path.join(d, "cyphercon2022.db"),
                   HARNESS_KEYS=os.path.join(d, "keys.txt"), HARNESS_READ_TIMEOUT="0.03")
        p = subprocess.run(["perl", "-I", LIB, "-MHarnessShim", FLAGGED] + [a.replace("{dir}", d) for a in args],
                           env=env, cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        out = p.stdout.decode("latin-1")
        lines = [l for l in out.split("\n") if l.startswith("Flags: ")]
        return {"accepted": bool(lines), "flags": lines[0][7:].replace(d, "{dir}") if lines else None,
                "refused": p.returncode == 2 and "usage:" in out and not lines and "Connect to DB" not in out
                and "opening ports" not in out, "out": out, "new": sorted(set(os.listdir(d)) - before)}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def flags_meaning(flags_line):
    """The Group A part of a "Flags:" line as (gate, price of item 33, 16-bit credits, rescan rule)."""
    words = [] if flags_line.startswith("none") else flags_line.split(" ")
    value = {w.split("=", 1)[0]: w.split("=", 1)[1] for w in words if "=" in w}
    return ("--no-credit-gate" not in words, int(value.get("--red-price", 65536)), "--unsigned" in words,
            value.get("--postcheck", "credits"))


def options_meaning(o):
    """The same four things from the keyword options vendo_options() returns."""
    return (o["gate"], o.get("items", cc.ITEMS)[33][1], o["credits_bits"] == 16, o["rescan"])


# ------------------------------------------------------------------------------------------------- static
class Static(unittest.TestCase):
    def test_compiles(self):
        p = subprocess.run(["perl", "-I", LIB, "-c", FLAGGED], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("syntax OK", p.stderr)

    def test_differs_from_published_only_where_intended(self):
        pub, flg = read(PUBLISHED).split("\n"), read(FLAGGED).split("\n")
        n = offset()
        self.assertEqual(len(flg), len(pub) + n, "the added block is the only insertion")
        changed = [i + 1 for i in range(len(pub)) if pub[i] != flg[n + i]]
        self.assertEqual(changed, sorted(CHANGED_LINES), "published lines that differ")
        for line in changed:                                  # every changed line names a flag variable or helper
            self.assertRegex(flg[n + line - 1], r"FLAG|flag_", "line %d" % line)
        self.assertFalse(any(ord(c) > 127 for c in read(FLAGGED)), "plain ASCII, as the published file is")
        self.assertNotIn("\r", read(FLAGGED))

    def test_diff_file_is_current_and_has_ten_hunks(self):
        p = subprocess.run(["diff", "-u", "--label", "Cyphercon-5_3-2022/perl/Vendo_server.pl", "--label",
                            "cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl", PUBLISHED, FLAGGED], capture_output=True)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, open(os.path.join(FLAGS_DIR, "flags.diff"), "rb").read(), "flags.diff is out of date")
        text = p.stdout.decode("latin-1")
        hunks = re.findall(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@", text, re.M)
        # the added block with lines 7-16; 78; 217; 429; 528; 563-573; 747; 877; 935; 1904
        self.assertEqual(len(hunks), 10, hunks)
        removed = [l for l in text.split("\n") if l.startswith("-") and not l.startswith("---")]
        added = [l for l in text.split("\n") if l.startswith("+") and not l.startswith("+++")]
        self.assertEqual(len(removed), len(CHANGED_LINES))
        self.assertEqual(len(added), len(CHANGED_LINES) + offset())

    def test_licence_and_provenance(self):
        head = read(FLAGGED).split("\n")[:offset()]
        for line in read(os.path.join(os.path.dirname(UPSTREAM), "LICENSE")).split("\n"):
            self.assertIn(("# " + line).rstrip(), head, "licence line missing: %r" % line)
        text = "\n".join(head)
        self.assertIn("211c0a6d4745c434b7796604d24386b4ffede251", text)
        self.assertIn("MODIFIED COPY", text)
        for name in os.listdir(FLAGS_DIR):
            if os.path.isfile(os.path.join(FLAGS_DIR, name)):
                self.assertNotIn(os.sep + "Users" + os.sep, read(os.path.join(FLAGS_DIR, name)), "local path in " + name)

    def test_usage(self):
        rc, out = perl(["--help"], shim=False)
        self.assertEqual(rc, 0)
        for name in ALL_FLAGS:
            self.assertIn("--" + name, out)
        for bad in (["--no-such-flag"], ["--postcheck=maybe"], ["--red-price=cheap"], ["--no-credit"], ["stray"],
                    ["-unsigned"], ["+unsigned"], ["--"], ["--unsigned", "--", "--no-credit-gate"], [""],
                    ["--CREDITS16"], ["--unsigned=1"], ["--help", "--no-such-flag"]):
            rc, out = perl(bad, shim=False)
            self.assertEqual(rc, 2, bad)
            self.assertIn("usage:", out)
            self.assertNotIn("Flags:", out, bad)
            self.assertNotIn("Connect to DB", out, "a bad command line must stop before anything is opened")

    def test_readme_names_every_flag_and_changed_line(self):
        text = read(os.path.join(FLAGS_DIR, "README.md"))
        for name in ALL_FLAGS:
            self.assertIn("`--" + name, text, name)
        for line in CHANGED_LINES:
            self.assertRegex(text, r"\b%d\b" % line, "published line %d is not mentioned" % line)


# ------------------------------------------------------------------------- no flags = the published server
SEG = {}          # character -> 7 segment byte, read from the published file's own table (lines 1579-1649)
GLYPH = {}        # 7 segment byte -> the first character in that table that is drawn that way
for _ch, _bits in re.findall(r'\$translate\{"\\?(.)"\} = 0b([01]{8});', read(PUBLISHED)):
    SEG[_ch] = int(_bits, 2)
    GLYPH.setdefault(int(_bits, 2), _ch)


def canon(text):
    """Text as it can be read back off the display: two characters drawn alike become the same character."""
    return "".join(GLYPH[SEG.get(c, 0)] for c in text)


def phrase_lists():
    """name -> list of strings, for the my @..._strings arrays at the top of the server (lines 19-33)."""
    out = {}
    for name, body in re.findall(r"^my @(\w+_strings) = \((.*)\);", read(PUBLISHED), re.M):
        out[name] = re.findall(r'"([^"]*)"', body)
    return out


PHRASES = phrase_lists()
SCAN = {canon(s) for s in PHRASES["badge_scan_strings"]}
VEND = {canon(s) for s in PHRASES["vend_strings"]}
RANDOM = [canon(s) for name, lst in PHRASES.items() if name not in ("badge_scan_strings", "vend_strings") for s in lst]
RANDOM.append(canon("H00100V00"))                                   # line 300
YOU_HAVE = canon("You have ")
BALANCE = re.compile("^" + re.escape(YOU_HAVE) + r"(-?\d+) ")
INSUFFICIENT = re.compile(r"^(-?\d+) " + re.escape(canon("credits")) + r"  \S")
PRICE = re.compile(r"^(\d+) \S")


def display_tokens(trace):
    """What the display showed, without the random part.

    The server scrolls a string through four digits, one command per step (lines 1658-1816). The steps are joined
    back into text, which is cut where the server started a new string. Each piece becomes a token:
    ("balance", n, leds) for "You have n <random>", ("insufficient", n, leds) for "n credits  <random>",
    ("price", n, leds) for "n <random>", ("scan",) and ("vend",) for the four-letter words, and nothing for a random
    phrase, whole or cut short. Anything else is kept as ("unknown", text) so that it fails a comparison.
    leds is the fifth byte of the display command that completed the token.
    """
    tape, leds, prev = "", [], None
    for cmd, p in trace:
        if cmd != 0x01 or len(p) != 5:
            continue
        w = "".join(GLYPH.get(b & 0x7F, "?") for b in p[:4])
        if w == prev:
            continue
        if prev is not None and w[:3] == prev[1:]:
            tape, leds = tape + w[3], leds + [p[4]]
        else:
            tape, leds = tape + "\x00" + w, leds + [p[4]] * 5
        prev = w
    out = []
    for run in re.finditer(r"[^\x00]+", tape):
        for q in re.finditer(r"\S(?:.*?\S)?(?= {3}| {0,2}$)", run.group(0)):
            piece = q.group(0)
            shown = piece + run.group(0)[q.end():][:1]            # with the blank after it, once that is on the glass
            tok = None
            for name, rx in (("balance", BALANCE), ("insufficient", INSUFFICIENT), ("price", PRICE)):
                hit = rx.match(shown)
                if hit:
                    tok = (name, int(hit.group(1)), leds[run.start() + q.start() + hit.end() - 1])
                    break
            if tok is None and piece in SCAN:
                tok = ("scan",)
            elif tok is None and piece in VEND:
                tok = ("vend",)
            elif tok is None and not (any(r.startswith(piece) for r in RANDOM)          # a random phrase so far
                                      or YOU_HAVE.startswith(piece) or re.fullmatch(re.escape(YOU_HAVE) + r"-?\d*", piece)
                                      or re.fullmatch(r"-?\d+", piece)):                 # a number so far
                tok = ("unknown", piece)
            if tok and not (tok == ("scan",) and out and out[-1] == ("scan",)):
                out.append(tok)
    return out


def wire_events(trace, key):
    """Everything the server told the controller board except display updates and status polls, in order.
    The three random bytes and the checksum of a spend request are left out (lines 439-441, 448)."""
    out = []
    for cmd, p in trace:
        if cmd in (0x01, 0x03):
            continue
        if cmd == 0x05 and p[:1] == b"\x03" and key is not None:
            plain = speck.decrypt(key, p[1:])
            out.append(("spend request: id, once, credits", bytes(plain[:6]).hex()))
        elif cmd == 0x05:
            out.append(("ir send", p.hex()))
        elif cmd == 0x02:
            out.append(("dispense", p[0], p[1]))
        else:
            out.append(("command %02x" % cmd, p.hex()))
    return out


class Session:
    """One server process with every controller command recorded."""

    def __init__(self, server):
        self.sim = Sim(server=server)
        self.trace = []
        inner = self.sim.ctrl._command

        def record(cmd, p):
            self.trace.append((cmd, bytes(p)))
            return inner(cmd, p)
        self.sim.ctrl._command = record

    def wait_tokens(self, want, timeout=25):
        """Until the display has shown at least the given number of tokens of that kind."""
        name, count = want
        end = time.time() + timeout
        while time.time() < end:
            got = [t for t in display_tokens(list(self.trace)) if t[0] == name]
            if len(got) >= count:
                return got
            if not self.sim.alive():
                break
            time.sleep(0.05)
        raise AssertionError("display never showed %d x %s: %r" % (count, name, display_tokens(list(self.trace))))

    def database(self):
        con = sqlite3.connect("file:%s?mode=ro" % self.sim.db, uri=True)
        try:
            return {"badge_data": con.execute("select * from badge_data order by id").fetchall(),
                    "spending": con.execute("select id, item, cost from spending order by rowid").fetchall(),
                    "eggs": con.execute("select * from eggs order by id").fetchall()}
        finally:
            con.close()

    def result(self, key, steps):
        log = [l for l in self.sim.log.split("\n") if not l.startswith("Flags: ")]
        return {"steps": steps, "wire": wire_events(self.trace, key), "display": display_tokens(self.trace),
                "log": log, "flags_lines": self.sim.log.count("Flags: "), "database": self.database(),
                "display_computer": bytes(self.sim.whixr_rx).hex()}


def honest_session(server):
    """No badge: a price query and a wrong code. Then an honest badge: a purchase, a refusal, code 1337,
    removal, re-insertion, another purchase."""
    S = Session(server)
    s, steps = S.sim, []
    s.start()
    try:
        s.press("42Z")
        S.wait_tokens(("price", 1))
        m = s.mark()
        s.press("31337Z")
        steps.append(("wrong code", bool(s.wait_log("invalid entry", 10, m))))
        b = honest_badge(40)
        steps.append(("insert", s.insert_and_wait(b)))
        S.wait_tokens(("balance", 1))
        r = s.buy("42")
        steps.append(("buy 42", r["outcome"], r["dispensed"], b.spent))
        S.wait_tokens(("balance", 2))
        r = s.buy("8675309")
        steps.append(("buy 8675309", r["outcome"], r["dispensed"], b.spent))
        S.wait_tokens(("insufficient", 1))
        r = s.buy("1337")
        steps.append(("buy 1337", r["outcome"], r["dispensed"], b.spent))
        S.wait_tokens(("insufficient", 2))
        steps.append(("remove", s.remove()))
        steps.append(("insert again", s.insert_and_wait(b)))
        S.wait_tokens(("balance", 3))
        r = s.buy("5663")
        steps.append(("buy 5663", r["outcome"], r["dispensed"], b.spent))
        S.wait_tokens(("balance", 4))
        steps.append(("remove", s.remove()))
        return S.result(KEYS[ME], steps)
    finally:
        s.stop()


def keyless_session(server):
    """A device that claims an id with no key, then a purchase: the published server dies (line 467)."""
    missing = [i for i in range(0x300) if i not in KEYS][0]
    S = Session(server)
    s, steps = S.sim, []
    s.start()
    try:
        steps.append(("insert", s.insert_and_wait(EmulatedBadge(missing, key=None, cnt=768))))
        S.wait_tokens(("balance", 1))
        r = s.buy("5663")
        time.sleep(0.5)
        steps.append(("buy 5663", r["outcome"], r["dispensed"], s.alive()))
        return S.result(None, steps)
    finally:
        s.stop()


class NoFlagsIsPublished(unittest.TestCase):
    maxDiff = None

    def compare(self, session):
        pub, flg = parallel(session, [PUBLISHED, FLAGGED])
        self.assertEqual(pub.pop("flags_lines"), 0)
        self.assertEqual(flg.pop("flags_lines"), 1, "the flagged server prints its flags once")
        died = r" at \S+ line (\d+)\."                         # perl's own message names the file and the line
        lines = [[int(n) for n in re.findall(died, "\n".join(r["log"]))] for r in (pub, flg)]
        self.assertEqual([n + offset() for n in lines[0]], lines[1])
        for r in (pub, flg):
            r["log"] = [re.sub(died, " at <server> line <n>.", l) for l in r["log"]]
        for part in ("steps", "wire", "display", "database", "display_computer", "log"):
            self.assertEqual(flg[part], pub[part], part)
        return pub

    def test_honest_session(self):
        r = self.compare(honest_session)
        self.assertEqual([s[:3] for s in r["steps"]],
                         [("wrong code", True), ("insert", True), ("buy 42", "vended", (0, 0)),
                          ("buy 8675309", "insufficient", None), ("buy 1337", "insufficient", None), ("remove", True),
                          ("insert again", True), ("buy 5663", "vended", (4, 3)), ("remove", True)])
        self.assertEqual([e for e in r["wire"] if e[0] == "dispense"], [("dispense", 0, 0), ("dispense", 4, 3)])
        self.assertEqual(len([e for e in r["wire"] if e[0].startswith("spend request")]), 2)
        kinds = [t[0] for t in r["display"]]
        self.assertNotIn("unknown", kinds, r["display"])
        self.assertEqual((kinds.count("price"), kinds.count("balance"), kinds.count("insufficient"), kinds.count("vend")),
                         (1, 4, 2, 2), r["display"])
        self.assertEqual([t[1] for t in r["display"] if t[0] == "insufficient"], [50, 65536])
        self.assertEqual(r["database"]["spending"][-2:], [("%04X" % ME, 3, 25), ("%04X" % ME, 7, 1)])

    def test_id_without_a_key(self):
        r = self.compare(keyless_session)
        self.assertEqual(r["steps"], [("insert", True), ("buy 5663", "crashed", None, False)])
        self.assertTrue(any("as an ARRAY ref" in l and "line <n>" in l for l in r["log"]), r["log"][-3:])
        self.assertEqual([e for e in r["wire"] if e[0] in ("dispense", "spend request: id, once, credits")], [])


# ------------------------------------------------------------------------------------------------ group A
def matrix_key(row):
    return (row["price"], row["gate"], row["unsigned"], row["postcheck"])


def stored_matrix():
    with open(os.path.join(ROOT, "build", "red_matrix.json")) as fh:
        return json.load(fh)


def variant_job(job):
    variant, flagged = job
    return red_matrix.run_variant(variant, flagged=flagged)


def postcheck_job(job):
    """Code 42 on the flagged server for an emulated badge whose dump after the spend is of the given kind."""
    flags, kind = job
    dev = EmulatedBadge(ME, KEYS[ME], cnt=100)
    if kind == "lowers its seen count instead":
        dev.after_spend = lambda self, want: setattr(self, "cnt", self.cnt - want)
    elif kind == "changes nothing":
        dev.after_spend = lambda self, want: None
    with Sim(server=(FLAGGED, flags)) as s:
        if not s.insert_and_wait(dev):
            return ("no_scan", None)
        r = s.buy("42", timeout=12)
        return (r["outcome"], r["dispensed"])


class GroupA(unittest.TestCase):
    """Rows are numbered as in RED_BADGE.md section 7 and in the README beside the flagged server."""
    # published; each flag alone (2 gate, 3 price, 5 credits, 9 and 17 rescan); combinations
    DEFAULT_ROWS = (1, 2, 3, 5, 9, 17, 4, 6, 7, 10, 24)

    def test_knobs_map_to_flags(self):
        self.assertEqual(variant_flags(), [])
        self.assertEqual(flagged_server(), (FLAGGED, []))
        self.assertEqual(variant_flags(gate=False, red_cost=4096, wrap16=True, postcheck="spent"),
                         ["--no-credit-gate", "--red-price=4096", "--unsigned", "--postcheck=spent"])
        self.assertEqual(flagged_server(postcheck="none", extra=["--fix-missing-key"]),
                         (FLAGGED, ["--postcheck=none", "--fix-missing-key"]))
        with Sim(server=flagged_server(gate=False, red_cost=4096)) as s:
            self.assertIn("Flags: --no-credit-gate --red-price=4096\n", s.log)

    def test_postcheck_rules_on_an_ordinary_item(self):
        """Line 573 on item 3 (25 credits), for three devices that all hold the key and confirm the request."""
        kinds = ("debits spent", "lowers its seen count instead", "changes nothing")
        jobs = [(flags, kind) for flags in ([], ["--postcheck=spent"], ["--postcheck=none"]) for kind in kinds]
        got = dict(zip([(" ".join(f), k) for f, k in jobs], parallel(postcheck_job, jobs)))
        vended, refused = ("vended", (0, 0)), ("crypto_error", None)
        self.assertEqual(got, {
            ("", "debits spent"): vended, ("", "lowers its seen count instead"): vended, ("", "changes nothing"): refused,
            ("--postcheck=spent", "debits spent"): vended, ("--postcheck=spent", "lowers its seen count instead"): refused,
            ("--postcheck=spent", "changes nothing"): refused,
            ("--postcheck=none", "debits spent"): vended, ("--postcheck=none", "lowers its seen count instead"): vended,
            ("--postcheck=none", "changes nothing"): vended})

    def test_flagged_server_equals_generated_copy(self):
        """Same variant, same four attackers, on the flagged server and on the generated copy."""
        rows = list(red_matrix.variants())
        chosen = [rows[n - 1] for n in self.DEFAULT_ROWS]
        for v in chosen:
            red_matrix.variant_server(v)                     # generate the copies before the workers start
        jobs = [(v, flagged) for v in chosen for flagged in (False, True)]
        got = parallel(variant_job, jobs)
        stored = {matrix_key(r): r for r in stored_matrix()}
        wins = 0
        for (v, flagged), row in zip(jobs, got):
            if flagged:
                continue
            twin = got[jobs.index((v, True))]
            self.assertEqual(twin["results"], row["results"], "flagged %s differs from the generated copy" % twin["flags"])
            self.assertEqual(twin["published"], row["published"])
            self.assertEqual(twin["results"], stored[matrix_key(v)]["results"], "differs from build/red_matrix.json: %s" % twin["flags"])
            wins += sum(1 for w in twin["results"].values() if w)
        self.assertEqual([r["published"] for r in got].count(True), 2)
        self.assertGreater(wins, 0)

    @unittest.skipUnless(FULL, "set FLAGS_FULL_MATRIX=1 for all 24 rows")
    def test_full_matrix_equals_build_red_matrix_json(self):
        rows = red_matrix.main(["--flagged", "--jobs=%d" % JOBS])
        stored = stored_matrix()
        self.assertEqual(len(rows), 24)
        self.assertEqual([matrix_key(r) for r in rows], [matrix_key(r) for r in stored])
        for mine, ref in zip(rows, stored):
            self.assertEqual(mine["results"], ref["results"], mine["flags"])
            self.assertEqual(mine["published"], ref["published"], mine["flags"])
        self.assertEqual({w: sum(1 for r in rows if r["results"][w]) for w in red_matrix.ATTACKERS},
                         {"stock": 13, "relay": 14, "stock+key": 13, "evil": 14})

    def test_table_beside_the_server_is_the_stored_matrix(self):
        with open(os.path.join(FLAGS_DIR, "red_matrix_flagged.json")) as fh:
            shipped = json.load(fh)
        stored = stored_matrix()
        self.assertEqual([(matrix_key(r), r["results"]) for r in shipped], [(matrix_key(r), r["results"]) for r in stored])
        readme = read(os.path.join(FLAGS_DIR, "README.md"))
        for n, r in enumerate(shipped, 1):
            cells = " | ".join("**yes**" if r["results"][w] else "no" for w in red_matrix.ATTACKERS)
            flags = " ".join("`%s`" % f for f in r["flags"]) or "(none)"
            self.assertIn("| %d | %s | %s |" % (n, flags, cells), readme, "README row %d" % n)


# ------------------------------------------------------------------------------------------------ group B
class NotOnceBadge(EmulatedBadge):
    """Confirms a spend with not-once bytes chosen by same=(high, low): True keeps that byte of the old once."""

    def __init__(self, *a, same=(False, False), **kw):
        super().__init__(*a, **kw)
        self.same = same

    def on_ir(self, raw):
        f = frame.decode(raw)
        if f.badge_id != frame.VENDO_ID or f.type != frame.T_SPEND:
            return super().on_ir(raw)
        p = speck.decrypt(self.key, f.data)
        want = (p[4] << 8) | p[5]
        self.spent += want
        hi = (self.once >> 8) ^ (0 if self.same[0] else 0x5A)
        lo = (self.once & 0xFF) ^ (0 if self.same[1] else 0x5A)
        plain = spend_confirm_plain(self.id, p[6:9], want, (hi << 8) | lo)
        return [self._f(frame.T_CONFIRM, speck.encrypt(self.key, plain))]


class DumpChecksum0A(EmulatedBadge):
    """Every dump it sends has 0x0A as its frame checksum (it picks the once to make it so)."""

    def on_ir(self, raw):
        f = frame.decode(raw)
        if f.badge_id != frame.VENDO_ID or f.type != frame.T_DUMP_REQ:
            return super().on_ir(raw)
        for once in range(1, 0x10000):
            d = Dump(flags=self.flags, spent=self.spent & 0xFFFF, bitmap=bitmap_with(self.cnt), food=255, state=0x0200, once=once)
            out = self._f(frame.T_DUMP, d.encode())
            if out[-1] == 0x0A:
                self.once = once
                return [out]
        raise AssertionError("no once gives checksum 0x0A")


class NewIdMidSale:
    """A stock badge (firmware model) that hears one more badge between the server's two scans: a bystander's
    ping arrives right after it has confirmed the spend."""

    def __init__(self, badge, new_id=0x0155):
        self.badge, self.new_id, self.injected = badge, new_id, 0
        self.id = badge.id

    def on_ir(self, raw):
        out = self.badge.on_ir(raw) or []
        if frame.decode(raw).type == frame.T_SPEND and out:
            self.badge.on_ir(frame.Frame(1, frame.T_PING, self.new_id).encode())
            self.injected += 1
        return out


def red_badge_job(flags):
    """Evil badge and keyless relay after item 33 on the flagged server with these flags."""
    return red_matrix.run_attacker((FLAGGED, flags), "evil"), red_matrix.run_attacker((FLAGGED, flags), "relay")


class GroupB(unittest.TestCase):
    def buy(self, flags, device, code="42", then=None):
        with Sim(server=(FLAGGED, list(flags))) as s:
            self.assertTrue(s.insert_and_wait(device), "scan failed with %s" % (flags,))
            r = s.buy(code, timeout=15)
            time.sleep(0.4)
            r["alive"] = s.alive()
            if then:
                r["then"] = then(s)
            r["rows"] = s.spending_rows()[215:]             # the published database already holds 215 sales
            return r

    def test_fix_missing_key(self):
        missing = NO_KEY_ID

        def afterwards(s):                                   # is the machine still there for the next customer?
            if not s.alive():
                return None
            s.remove()
            s.insert_and_wait(honest_badge(40))
            return s.buy("42")["dispensed"]
        r = self.buy([], EmulatedBadge(missing, key=None, cnt=768), "5663", afterwards)
        self.assertEqual((r["outcome"], r["alive"], r["then"]), ("crashed", False, None))
        self.assertRegex(r["log"], r"as an ARRAY ref.* line %d\." % (467 + offset()))
        r = self.buy(["--fix-missing-key"], EmulatedBadge(missing, key=None, cnt=768), "5663", afterwards)
        self.assertEqual((r["outcome"], r["alive"], r["dispensed"], r["then"]), ("insufficient", True, None, (0, 0)))
        self.assertEqual(r["rows"], [("%04X" % ME, 3, 25)], "only the honest customer's sale is logged")
        # a badge that has a key is not affected by the flag
        r = self.buy(["--fix-missing-key"], honest_badge(40))
        self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (0, 0)))

    def test_fix_newline_regex_confirm_header(self):
        """Line 528: a badge whose id has low byte 0x0A pays and gets nothing."""
        for bid in (0x000A, 0x010A):
            b = stock_badge(bid)
            r = self.buy([], b)
            self.assertEqual((r["outcome"], r["dispensed"], b.spent), ("crypto_error", None, 25), hex(bid))
            self.assertIn("Packet ERROR checksum wrong", r["log"])
            b = stock_badge(bid)
            r = self.buy(["--fix-newline-regex"], b)
            self.assertEqual((r["outcome"], r["dispensed"], b.spent), ("vended", (0, 0), 25), hex(bid))
            self.assertEqual(r["rows"], [("%04X" % bid, 3, 25)])
        b = stock_badge(0x000B)                               # a neighbouring id buys either way
        self.assertEqual(self.buy(["--fix-newline-regex"], b)["outcome"], "vended")

    def test_fix_newline_regex_dump_trailer(self):
        """Line 877: a dump whose frame checksum is 0x0A reaches the display computer 9 bytes too long."""
        for flags, length in (([], 154), (["--fix-newline-regex"], 145)):
            with Sim(server=(FLAGGED, flags)) as s:
                self.assertTrue(s.insert_and_wait(DumpChecksum0A(ME, KEYS[ME], cnt=100)))
                time.sleep(0.3)
                msg = bytes(s.whixr_rx)
                self.assertEqual(msg[:6], b"Disp:\x01")
                self.assertEqual(len(msg), length, flags)
                self.assertEqual(s.badge_row(ME)[0], 100)
                self.assertEqual(s.buy("42")["outcome"], "vended", "the purchase itself works either way")
        with Sim(server=(FLAGGED, [])) as s:                 # an ordinary dump is 145 bytes on the published server too
            self.assertTrue(s.insert_and_wait(EmulatedBadge(ME, KEYS[ME], cnt=100)))
            time.sleep(0.3)
            self.assertEqual(len(bytes(s.whixr_rx)), 145)

    def test_fix_newline_regex_display_computer_command(self):
        """Line 747: a newline in front of "Vendo:" and the command is carried out again on every pass."""
        counts = {}
        for flags in ([], ["--fix-newline-regex"]):
            with Sim(server=(FLAGGED, flags)) as s:
                self.assertTrue(s.insert_and_wait(EmulatedBadge(ME, KEYS[ME], cnt=100)))
                time.sleep(0.3)
                s._conns["ttyAMA0"].sendall(b"\nVendo:\x01\n")          # 01 = "clear egg" (line 720)
                time.sleep(2.0)
                counts[bool(flags)] = len([raw for raw in s.ctrl.ir_sent if raw[7] == frame.T_CLEAR_EGG])
                self.assertTrue(s.alive())
        self.assertGreater(counts[False], 5, "published: the clear-egg frame is sent again and again")
        self.assertEqual(counts[True], 1, "fixed: once")

    def display_commands(self, flags, data, wait=2.0):
        """The display computer sends these bytes in one burst while a badge with flags 0x81 (dead, quest not
        started: it qualifies for the start-quest frame) sits in the socket.
        Returns (clear-egg frames, start-quest frames) the server then sent to the badge."""
        with Sim(server=(FLAGGED, flags)) as s:
            self.assertTrue(s.insert_and_wait(EmulatedBadge(ME, KEYS[ME], cnt=100, flags=0x81)))
            time.sleep(0.3)
            s._conns["ttyAMA0"].sendall(data)
            time.sleep(wait)
            self.assertTrue(s.alive())
            sent = [raw[7] for raw in s.ctrl.ir_sent]
            return sent.count(frame.T_CLEAR_EGG), sent.count(frame.T_QUEST_START)

    def test_fix_newline_regex_keeps_a_second_command(self):
        """Line 747: commands that arrive together are carried out one per pass, each once. The fix must not
        delete a command that has not been carried out yet."""
        egg, quest = b"Vendo:\x01\n", b"Vendo:\x02\n"
        fix = ["--fix-newline-regex"]
        self.assertEqual(self.display_commands([], egg + quest), (1, 1), "published: both, once each")
        self.assertEqual(self.display_commands(fix, egg + quest), (1, 1), "fixed: the same")
        self.assertEqual(self.display_commands(fix, quest + egg + quest), (1, 2), "fixed: three commands")
        # with a newline in front the published purge never matches: the first command repeats, the second is never reached
        eggs, quests = self.display_commands([], b"\n" + egg + quest)
        self.assertGreater(eggs, 5)
        self.assertEqual(quests, 0)
        self.assertEqual(self.display_commands(fix, b"\n" + egg + quest), (1, 1), "fixed: both, once each")
        # "Vendo:" followed by two newlines is not a command (line 715), but it stops the published purge as well
        self.assertGreater(self.display_commands([], b"Vendo:\n\n" + egg)[0], 5)
        self.assertEqual(self.display_commands(fix, b"Vendo:\n\n" + egg), (1, 0), "fixed: once")

    def test_fix_notonce_and(self):
        """Line 563: one not-once byte equal to the old once byte is enough for the published server to refuse."""
        for same in ((True, False), (False, True)):
            b = NotOnceBadge(ME, KEYS[ME], cnt=100, same=same)
            r = self.buy([], b)
            self.assertEqual((r["outcome"], r["dispensed"], b.spent), ("crypto_error", None, 25), same)
            self.assertIn("Packet ERROR badge ONCE matched", r["log"])
            b = NotOnceBadge(ME, KEYS[ME], cnt=100, same=same)
            r = self.buy(["--fix-notonce-and"], b)
            self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (0, 0)), same)
        for flags in ([], ["--fix-notonce-and"]):            # an unchanged once is refused either way
            r = self.buy(flags, NotOnceBadge(ME, KEYS[ME], cnt=100, same=(True, True)))
            self.assertEqual((r["outcome"], r["dispensed"]), ("crypto_error", None), flags)
            self.assertIn("Packet ERROR badge ONCE matched", r["log"])
            r = self.buy(flags, NotOnceBadge(ME, KEYS[ME], cnt=100, same=(False, False)))
            self.assertEqual(r["outcome"], "vended", flags)

    def swapper(self):
        fake = EmulatedBadge(ME, KEYS[ME], cnt=100, spent=0)
        fake.after_reply = lambda self_: setattr(self_, "id", 0x0123)      # answer the rescan as somebody else
        return fake

    def test_fix_rescan_id(self):
        """Lines 570-573: the sale is logged against whoever answers the rescan (attacks.py E9)."""
        r = self.buy([], self.swapper())
        self.assertEqual((r["outcome"], r["dispensed"], r["rows"]), ("vended", (0, 0), [("0123", 3, 25)]))
        r = self.buy(["--fix-rescan-id"], self.swapper())
        self.assertEqual((r["outcome"], r["dispensed"], r["rows"]), ("crypto_error", None, []))
        self.assertIn("[fix-rescan-id] charged %04X but the rescan was answered by 0123" % ME, r["log"])
        r = self.buy(["--fix-rescan-id"], EmulatedBadge(ME, KEYS[ME], cnt=100))
        self.assertEqual((r["outcome"], r["rows"]), ("vended", [("%04X" % ME, 3, 25)]), "an honest rescan still vends")

    def bystander(self):
        b = honest_badge(40)
        b.wake()                                             # its owner pressed the button: it logs what it hears
        return NewIdMidSale(b)

    def test_fix_rescan_seen(self):
        """Line 573: a badge that logs a new id between the two scans has paid and gets nothing."""
        d = self.bystander()
        r = self.buy([], d)
        self.assertEqual((d.injected, r["outcome"], r["dispensed"], d.badge.spent), (1, "crypto_error", None, 25))
        self.assertIn("Error credits not reduced by apropriate ammount post vend", r["log"])
        d = self.bystander()
        r = self.buy(["--fix-rescan-seen"], d)
        self.assertEqual((d.injected, r["outcome"], r["dispensed"], d.badge.spent), (1, "vended", (0, 0), 25))
        d = self.bystander()                                 # the workbook's rule does not have the defect either
        r = self.buy(["--postcheck=spent"], d)
        self.assertEqual((d.injected, r["outcome"], r["dispensed"]), (1, "vended", (0, 0)))
        # the flag does not turn a badge that did not pay into a sale
        cheat = EmulatedBadge(ME, KEYS[ME], cnt=100)
        cheat.after_spend = lambda self_, want: None         # confirms, but its dump never shows the debit
        r = self.buy(["--fix-rescan-seen"], cheat)
        self.assertEqual((r["outcome"], r["dispensed"]), ("crypto_error", None))

    def test_fix_rescan_seen_closes_matrix_row_2(self):
        """Gate removed, price 65536, published rescan rule: the dump that wins lowers its seen count by one."""
        got = parallel(red_badge_job, [["--no-credit-gate"], ["--no-credit-gate", "--fix-rescan-seen"]])
        self.assertEqual(got[0], ("red-65536", "red-65536"))
        self.assertEqual(got[1], (None, None))

    def test_all_fixes_together_still_sell(self):
        fixes = ["--fix-missing-key", "--fix-newline-regex", "--fix-notonce-and", "--fix-rescan-id", "--fix-rescan-seen"]
        r = self.buy(fixes, honest_badge(40))
        self.assertEqual((r["outcome"], r["dispensed"], r["rows"]), ("vended", (0, 0), [("%04X" % ME, 3, 25)]))
        r = self.buy(fixes, honest_badge(40), "1337")
        self.assertEqual((r["outcome"], r["dispensed"]), ("insufficient", None))


# ------------------------------------------------------------------------------------------------ group C
class GroupC(unittest.TestCase):
    def test_runs_without_the_shim(self):
        """Key file, database, controller port and OS given as flags: lib/HarnessShim.pm is not loaded."""
        with Sim(server=FLAGGED, shim=False, server_args=RUN_ANYWHERE_ARGS) as s:
            self.assertIn("Starting main loop", s.log)
            self.assertNotIn("Found vendo USB to serial adapter", s.log, "no ls, no udevadm")
            self.assertTrue(s.insert_and_wait(honest_badge(40)))
            r = s.buy("42")
            self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (0, 0)))
            self.assertEqual(s.spending_rows()[-1], ("%04X" % ME, 3, 25), "the sale is in the database named by --db-file")

    @unittest.skipIf(os.path.exists("/home/pi"), "this machine has the published paths")
    def test_without_shim_or_flags_it_does_not_start(self):
        rc, out = perl([], shim=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("Flags: none (published behaviour)", out)
        self.assertNotIn("Starting main loop", out)

    def test_serial_number_option(self):
        s = Sim(server=FLAGGED)
        try:
            rc, out = perl(["--vendo-serial-sn=NOPE"], sim=s)
            self.assertIn("error vendo serial port with SN NOPE not found exiting", out)
            self.assertNotIn("opening ports", out)
        finally:
            s.stop()

    def test_port_options_reach_open_serial(self):
        flags = ["--vendo-port=/dev/elsewhere/ttyUSB0", "--display-port=/dev/elsewhere/ttyAMA0"]
        with Sim(server=(FLAGGED, flags)) as s:              # the emulated port is found by the device's base name
            self.assertIn("Opening the serial port /dev/elsewhere/ttyUSB0\n", s.log)
            self.assertIn("Opening the serial port /dev/elsewhere/ttyAMA0\n", s.log)
            self.assertNotIn("Found vendo USB to serial adapter", s.log)
            self.assertTrue(s.insert_and_wait(honest_badge(40)))
            self.assertEqual(s.buy("42")["outcome"], "vended")

    def test_key_file_and_database_options(self):
        s = Sim(server=FLAGGED, server_args=["--key-file={dir}/other_keys.txt", "--db-file={dir}/other.db"])
        try:
            shutil.copy(s.db, os.path.join(s.dir, "other.db"))
            with open(os.path.join(s.dir, "other_keys.txt"), "w") as fh:
                fh.write("# the same badge, a different key\n%d,%s\n" % (ME, "00" * 10))
            s.start()
            b = honest_badge(40)
            self.assertTrue(s.insert_and_wait(b))
            r = s.buy("42", timeout=15)
            self.assertEqual((r["outcome"], b.spent), ("crypto_error", 0), "the badge does not answer a request under another key")
            con = sqlite3.connect(os.path.join(s.dir, "other.db"))
            try:
                other = con.execute("select credits from badge_data where id = ?", ("%04X" % ME,)).fetchone()
            finally:
                con.close()
            self.assertEqual(other, (41,), "the scan was recorded in the database named by --db-file")
            self.assertEqual(s.badge_row(ME)[0], 2, "the default database still holds this badge's 2022 row")
        finally:
            s.stop()


# ------------------------------------------------------------------------------------------- command line
VALUE_FLAGS = ("red-price", "postcheck", "key-file", "db-file", "display-port", "vendo-port", "vendo-serial-sn")
# Command lines the Perl server and vendo_options() must treat alike: both accept with the same meaning, or both refuse.
SAME_LINES = [
    [], ["--no-credit-gate"], ["--unsigned"], ["--unsigned", "--unsigned"], ["--any-os"],
    ["--red-price=4096"], ["--red-price", "4096"], ["--red-price=04096"], ["--red-price=1"], ["--red-price=65535"],
    ["--red-price=65536"], ["--red-price=65537"], ["--red-price=4294967295"], ["--red-price=4096", "--red-price=1"],
    ["--red-price=4294967296"], ["--red-price=0"], ["--red-price=-5"], ["--red-price", "-5"], ["--red-price= 4096"],
    ["--red-price=4096\n"], ["--red-price=+4096"], ["--red-price=4_096"], ["--red-price=0x1000"], ["--red-price=1e3"],
    ["--red-price=4096.0"], ["--red-price=99999999999999999999"], ["--red-price="], ["--red-price"], ["--red-price", ""],
    ["--red-price", "--unsigned"],
    ["--postcheck=spent"], ["--postcheck", "none"], ["--postcheck=credits"], ["--postcheck=spent", "--postcheck=none"],
    ["--postcheck=Spent"], ["--postcheck=none\n"], ["--postcheck=spent "], ["--postcheck="], ["--postcheck"],
    ["--postcheck", "--unsigned"],
    ["--"], ["--", "--no-credit-gate"], ["--no-credit-gate", "--"], [""], ["extra"], ["--no-credit-gate", "extra"],
    ["-unsigned"], ["+unsigned"], ["--CREDITS16"], ["--credits"], ["--unsigned=1"], ["--any-os=1"], ["--no-credit"],
    ["--no-no-credit-gate"], ["--nocredit-gate"], ["--frobnicate"], ["-h"],
    ["--fix-missing-key", "--fix-newline-regex"], ["--fix-newline-regex", "--fix-missing-key", "--fix-missing-key"],
    ["--vendo-port=/dev/ttyUSB0"], ["--vendo-port", "/dev/ttyUSB0"], ["--vendo-port="], ["--vendo-port", ""],
    ["--vendo-port", "--any-os"], ["--display-port=/dev/ttyAMA0"], ["--display-port="], ["--display-port", "--any-os"],
    ["--vendo-serial-sn=A6006ZRY"], ["--vendo-serial-sn=FT_12-ab"], ["--vendo-serial-sn=.*"], ["--vendo-serial-sn=A B"],
    ["--vendo-serial-sn=A6006ZRY\n"], ["--vendo-serial-sn="], ["--vendo-serial-sn", "--any-os"],
    ["--key-file={dir}/keys.txt", "--db-file={dir}/cyphercon2022.db"], ["--key-file", "--any-os"], ["--db-file=--any-os"],
    ["--key-file="], ["--db-file", ""], ["--key-file"],
    ["--no-credit-gate", "--red-price=4096", "--unsigned", "--postcheck=none", "--fix-missing-key", "--fix-newline-regex",
     "--vendo-port=/dev/ttyUSB0", "--display-port=/dev/ttyAMA0", "--vendo-serial-sn=X1", "--any-os"],
]


def command_line_job(args):
    r = command_line(args)
    return {k: r[k] for k in ("accepted", "refused", "flags", "new")}


class CommandLine(unittest.TestCase):
    def refused(self, args, why=None, **kw):
        r = command_line(args, **kw)
        self.assertTrue(r["refused"], "%r was not refused before anything was opened:\n%s" % (args, r["out"][:500]))
        self.assertEqual(r["new"], [], "%r left files behind" % (args,))
        if why:
            self.assertIn(why, r["out"], args)

    def accepted(self, args, flags, **kw):
        r = command_line(args, **kw)
        self.assertTrue(r["accepted"], "%r was not accepted:\n%s" % (args, r["out"][:500]))
        self.assertEqual(r["flags"], flags, args)
        self.assertEqual(r["new"], [], "%r left files behind" % (args,))
        self.assertIn("opening ports", r["out"], args)

    def test_postcheck_value_is_matched_to_its_end(self):
        """A value that only begins like a rule name is refused; it does not quietly select the published rule."""
        for value in ("none\n", "spent\n", "credits\n", "none ", " none", "None", "non", "nonesuch"):
            self.refused(["--postcheck=" + value], "--postcheck is one of credits, spent, none")
            self.refused(["--postcheck", value], "--postcheck is one of credits, spent, none")
        self.accepted(["--postcheck=none"], "--postcheck=none")
        self.accepted(["--postcheck", "spent"], "--postcheck=spent")
        self.accepted(["--postcheck=credits"], "none (published behaviour)")
        self.accepted(["--postcheck=spent", "--postcheck=none"], "--postcheck=none")

    def test_red_price_is_a_whole_number_in_range(self):
        for value in ("0", "00", "-5", "4294967296", "9999999999", "99999999999999999999", "18446744073709551616", "4096\n",
                      " 4096", "4096 ", "+4096", "4_096", "0x1000", "1e3", "4096.5", "4096.0", "cheap", "--unsigned"):
            self.refused(["--red-price=" + value], "--red-price is a whole number from 1 to 4294967295")
            self.refused(["--red-price", value], "--red-price is a whole number from 1 to 4294967295")
        for value, shown in (("1", "--red-price=1"), ("4096", "--red-price=4096"), ("04096", "--red-price=4096"),
                             ("0000000000000004096", "--red-price=4096"), ("65535", "--red-price=65535"),
                             ("65536", "none (published behaviour)"), ("65537", "--red-price=65537"),
                             ("4294967295", "--red-price=4294967295")):
            self.accepted(["--red-price=" + value], shown)

    def test_files_are_checked_before_anything_is_opened(self):
        """A database or key file that is not there, and a value that is really the next flag."""
        self.refused(["--db-file=typo.db"], "--db-file: typo.db is not an existing, readable, writable, non-empty file")
        self.refused(["--db-file={dir}/nowhere/x.db"], "--db-file: ")
        self.refused(["--db-file={dir}"], "--db-file: ")                                     # a directory
        self.refused(["--db-file={dir}/empty.db"], "--db-file: ", files={"empty.db": b""})
        self.refused(["--key-file={dir}/nokeys.txt"], "--key-file: there is no readable file")
        self.refused(["--key-file={dir}"], "--key-file: there is no readable file")
        for name in ("key-file", "db-file", "display-port", "vendo-port", "vendo-serial-sn"):
            self.refused(["--" + name, "--any-os"], "the value given to --%s begins with '--'" % name)
            self.refused(["--%s=--any-os" % name], "the value given to --%s begins with '--'" % name)
        for name in VALUE_FLAGS:                                                             # no flag takes an empty value
            self.refused(["--%s=" % name])
            self.refused(["--" + name, ""])
            self.refused(["--" + name])
        self.refused(["--vendo-serial-sn=.*"], "--vendo-serial-sn is letters, digits, '_' and '-' only")
        with open(os.path.join(UPSTREAM, "cyphercon2022.db"), "rb") as fh:
            db = fh.read()
        self.accepted(["--db-file={dir}/cyphercon2022.db", "--key-file={dir}/keys.txt"],
                      "--key-file={dir}/keys.txt --db-file={dir}/cyphercon2022.db")
        self.accepted(["--db-file=./--odd.db"], "--db-file=./--odd.db", files={"--odd.db": db})
        if os.geteuid() != 0:                                                                # root can write anything
            self.refused(["--db-file={dir}/ro.db"], "--db-file: ", files={"ro.db": db}, modes={"ro.db": 0o444})
            self.refused(["--key-file={dir}/k.txt"], "--key-file: ", files={"k.txt": b"1,00\n"}, modes={"k.txt": 0o000})

    def test_no_flags_looks_at_no_file(self):
        """The published paths are used as the published file uses them: unchecked. (Here the harness shim
        redirects them when they are opened; a check in the added block would have refused them first.)"""
        self.accepted([], "none (published behaviour)")
        self.accepted(["--key-file=/home/pi/Tymkrs_Cyphercon_2020_keys.txt", "--db-file=/home/pi/cyphercon2022.db"],
                      "none (published behaviour)")

    def test_same_lines_as_vendo_options(self):
        """The Perl server and portable/cyphercon53.py vendo_options() accept and refuse the same command lines,
        and read the accepted ones the same way."""
        both, neither = 0, 0
        for args, r in zip(SAME_LINES, parallel(command_line_job, SAME_LINES)):
            self.assertTrue(r["accepted"] or r["refused"], "%r: neither accepted nor cleanly refused" % (args,))
            self.assertEqual(r["new"], [], args)
            try:
                o = cc.vendo_options(list(args))
            except ValueError:
                o = None
            self.assertEqual(o is not None, r["accepted"], "%r: perl %s, vendo_options %s" % (
                args, "accepts" if r["accepted"] else "refuses", "accepts" if o is not None else "refuses"))
            if o is not None:
                self.assertEqual(options_meaning(o), flags_meaning(r["flags"]), args)
                both += 1
            else:
                neither += 1
        self.assertGreater(both, 20)
        self.assertGreater(neither, 40)

    def test_where_vendo_options_differs_on_purpose(self):
        for args in (["--fix-missing-key"], ["--fix-newline-regex"], ["--fix-notonce-and"], ["--fix-rescan-id"],
                     ["--fix-rescan-seen"]):                       # flags of the server that Vendo cannot follow alone
            self.assertTrue(command_line(args)["accepted"], args)
            self.assertRaises(ValueError, cc.vendo_options, args)
        for args in (["--key-file={dir}/nokeys.txt"], ["--db-file=typo.db"]):    # vendo_options does not look at files
            self.assertTrue(command_line(args)["refused"], args)
            self.assertEqual(cc.vendo_options(args), cc.vendo_options([]))
        rc, out = perl(["--help"], shim=False)                                   # --help belongs to the Perl program
        self.assertEqual((rc, out.startswith("usage:")), (0, True))
        self.assertRaises(ValueError, cc.vendo_options, ["--help"])


# ------------------------------------------------------------------------------------------ byte for byte
# One seed on which each single flag changes something a session can observe (found with
# "python3 harness/lockstep.py oneflag 20000 60"; a seed fixes the whole session).
ONE_FLAG_SEEDS = {"--no-credit-gate": 20001, "--red-price=4096": 20000, "--red-price=30": 20000, "--unsigned": 20001,
                  "--postcheck=spent": 20029, "--postcheck=none": 20003, "--fix-missing-key": 20000,
                  "--fix-newline-regex": 20002, "--fix-notonce-and": 20012, "--fix-rescan-id": 20022,
                  "--fix-rescan-seen": 20029}


class ByteForByte(unittest.TestCase):
    """harness/lockstep.py: two servers, one seeded session each, everything observable compared exactly."""

    def reached(self, results):
        total = {}
        for marks in results:
            for k, n in marks.items():
                total[k] = total.get(k, 0) + n
        return total

    def test_a_seed_fixes_the_whole_run(self):
        a = lockstep.run_server(PUBLISHED, [], 1003, lockstep.make_scenario(1003))
        b = lockstep.run_server(PUBLISHED, [], 1003, lockstep.make_scenario(1003))
        self.assertEqual(lockstep.diff_keys(a, b), [])
        self.assertGreater(a["nrpc"], 1000)
        c = lockstep.run_server(PUBLISHED, [], 1004, lockstep.make_scenario(1004))
        self.assertNotEqual(a["transcript"], c["transcript"])

    def test_no_flags_is_the_published_server(self):
        """Published file and flagged file with no flags, EQ_SEEDS sessions: nothing differs."""
        got = parallel(lockstep.pair_noflags, range(1000, 1000 + EQ_SEEDS))
        self.assertEqual([(seed, d) for seed, d, _, _, _ in got if d], [], "sessions that differ, and in what")
        self.assertEqual({tuple(fl) for _, _, _, _, fl in got}, {("Flags: none (published behaviour)",)})
        self.assertGreater(sum(n for _, _, _, n, _ in got), 10000 * EQ_SEEDS, "serial requests compared")
        if EQ_SEEDS >= 120:                                   # the sessions must have got somewhere
            reached = self.reached(m for _, _, m, _, _ in got)
            for mark in ("dispense commands", "Insuffcient credits", "invalid entry", "Dump failed", "Error credits not reduced",
                         "Packet ERROR checksum wrong", "Packet ERROR badge ONCE matched", "Whixr buffer",
                         "sending clear egg", "sending start quest", "exit status 255"):
                self.assertGreater(reached.get(mark, 0), 0, "no session reached: " + mark)

    def test_group_a_flags_are_the_generated_copies(self):
        """server_variant() copy and flagged file with the matching flags: the 24 matrix rows and 8 further
        prices, EQ_VARIANT_SEEDS sessions each: nothing differs."""
        jobs = []
        for v in lockstep.variant_combos():
            path = attacks.server_variant(**v)               # written here, before the workers start
            jobs += [(v, path, seed) for seed in range(5000, 5000 + EQ_VARIANT_SEEDS)]
        self.assertEqual(len(jobs), 32 * EQ_VARIANT_SEEDS)
        got = parallel(lockstep.pair_variant, jobs)
        self.assertEqual([(key, seed, d) for key, seed, d, _, _ in got if d], [], "sessions that differ, and in what")
        reached = self.reached(m for _, _, _, m, _ in got)
        self.assertGreater(reached.get("dispense commands", 0), 0)
        if EQ_VARIANT_SEEDS >= 3:
            self.assertGreater(reached.get("Error credits not reduced", 0), 0)

    def test_every_flag_changes_some_session(self):
        """The comparison can see each changed line: with one flag the flagged file differs from the published one."""
        self.assertEqual(sorted(ONE_FLAG_SEEDS), sorted(" ".join(f) for f in lockstep.ONE_FLAG))
        got = parallel(lockstep.pair_oneflag, [(name.split(" "), seed) for name, seed in sorted(ONE_FLAG_SEEDS.items())])
        self.assertEqual([name for name, _, d in got if not d], [], "flags that changed nothing on their seed")


# -------------------------------------------------------------------------------------- portable emulator
class Loop:
    """A transport that hands what Vendo sends straight to one device and queues the replies."""

    def __init__(self, device):
        self.device, self.q = device, b""

    def write(self, data):
        try:
            for reply in self.device.on_ir(bytes(data)) or []:
                self.q += bytes(reply)
        except BadgeHung:
            pass

    def read(self, timeout_ms):
        out, self.q = self.q, b""
        return out


def stock_badge(bid, first=0x20, last=0x60):
    b = attacks.Badge(bid, KEYS[bid], con_started=True, mode=attacks.MODE_ACTIVE)
    for i in range(first, last):
        b.on_ir(frame.Frame(1, 0, i).encode())
    return b


NO_KEY_ID = [i for i in range(0x300) if i not in KEYS][0]
DEVICES = {"stock badge, 40 seen": lambda: honest_badge(40), "stock badge, 2 seen": lambda: honest_badge(2),
           "evil plain": lambda: EvilBadge(ME, KEYS[ME], plan=0), "evil red-65536": lambda: EvilBadge(ME, KEYS[ME], plan=1),
           "evil wrap": lambda: EvilBadge(ME, KEYS[ME], plan=2), "badge id 0x000A": lambda: stock_badge(0x000A),
           "evil with an id that has no key": lambda: EvilBadge(NO_KEY_ID, bytes(10), plan=0)}


def perl_job(job):
    """One device, one keypad code, on the flagged Perl server with these flags: (outcome, dispensed)."""
    flags, name, code = job
    with Sim(server=(FLAGGED, flags)) as s:
        if not s.insert_and_wait(DEVICES[name]()):
            return ("no_scan", None)
        r = s.buy(code, timeout=12)
        return (r["outcome"], r["dispensed"])


PERL_TO_PORTABLE = {"vended": "vended", "insufficient": "insufficient", "crashed": "crashed", "crypto_error": None}


class PortableFlags(unittest.TestCase):
    def test_vocabulary(self):
        self.assertEqual(cc.vendo_options([]), {"gate": True, "rescan": "credits", "credits_bits": None, "quirks": True})
        self.assertEqual(cc.vendo_options(""), cc.vendo_options([]))
        o = cc.vendo_options("--no-credit-gate --red-price=4096 --unsigned --postcheck=spent")
        self.assertEqual((o["gate"], o["credits_bits"], o["rescan"], o["quirks"]), (False, 16, "spent", True))
        self.assertEqual(o["items"][33], ("1337", 4096, 1, 1))
        self.assertEqual({k: v for k, v in o["items"].items() if k != 33}, {k: v for k, v in cc.ITEMS.items() if k != 33})
        self.assertEqual(cc.ITEMS[33][1], 65536, "the module's own table is not touched")
        self.assertEqual(cc.vendo_options(["--red-price", "4096"])["items"][33][1], 4096)
        self.assertFalse(cc.vendo_options(["--fix-missing-key", "--fix-newline-regex"])["quirks"])
        self.assertEqual(cc.vendo_options(RUN_ANYWHERE_ARGS), cc.vendo_options([]), "path flags mean nothing to Vendo")
        for bad in ("--fix-missing-key", "--fix-newline-regex", "--fix-rescan-id", "--fix-rescan-seen", "--fix-notonce-and",
                    "--postcheck=maybe", "--postcheck", "--unsigned=1", "--frobnicate", "--red-price=0", "--red-price=-5",
                    "--red-price=4294967296", "--red-price=99999999999999999999", "--red-price=+4096", "--red-price=4_096",
                    "-unsigned", "+unsigned", "--", "--help", "--vendo-serial-sn=.*", "--key-file --any-os"):
            with self.assertRaises(ValueError, msg=bad):
                cc.vendo_options(bad)
        for bad in (["--red-price= 4096"], ["--red-price=4096\n"], ["--postcheck=none\n"], ["--red-price", ""], [""]):
            with self.assertRaises(ValueError, msg=bad):
                cc.vendo_options(bad)
        self.assertEqual(cc.vendo_options("--red-price=04096")["items"][33][1], 4096)
        self.assertEqual(cc.vendo_options("--red-price=4294967295")["items"][33][1], 4294967295)
        for v in red_matrix.variants():                      # every matrix row's flags are understood
            flags = variant_flags(gate=v["gate"], red_cost=v["price"], wrap16=v["unsigned"], postcheck=v["postcheck"])
            o = cc.vendo_options(flags)
            self.assertEqual((o["gate"], o.get("items", cc.ITEMS)[33][1], o["credits_bits"], o["rescan"]),
                             (v["gate"], v["price"], 16 if v["unsigned"] else None, v["postcheck"]))

    def test_runs_under_micropython(self):
        mp = shutil.which("micropython") or "/opt/homebrew/bin/micropython"
        if not os.path.exists(mp):
            self.skipTest("micropython is not installed")
        code = ("import cyphercon53 as cc\n"
                "o = cc.vendo_options('--no-credit-gate --red-price=4096 --unsigned --postcheck=none')\n"
                "print(o['gate'], o['items'][33][1], o['credits_bits'], o['rescan'], o['quirks'], cc.ITEMS[33][1])\n"
                "print(sorted(cc.vendo_options([]).items()))\n"
                "print(cc.vendo_options(['--fix-missing-key', '--fix-newline-regex'])['quirks'])\n"
                "try:\n    cc.vendo_options('--fix-rescan-id')\nexcept ValueError:\n    print('ValueError')\n"
                "class T:\n    def write(self, d):\n        pass\n    def read(self, t):\n        return b''\n"
                "v = cc.Vendo(T(), {}, timeout_ms=1, **cc.vendo_options('--no-credit-gate --postcheck=spent'))\n"
                "print(v.gate, v.rescan)\n")
        p = subprocess.run([mp, "-c", code], cwd=os.path.join(ROOT, "portable"), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.split("\n")[:5],
                         ["False 4096 16 none True 65536",
                          "[('credits_bits', None), ('gate', True), ('quirks', True), ('rescan', 'credits')]",
                          "False", "ValueError", "False spent"])

    FLAG_SETS = ([], ["--no-credit-gate"], ["--red-price=4096"], ["--unsigned"], ["--postcheck=spent"], ["--postcheck=none"],
                 ["--no-credit-gate", "--red-price=4096"], ["--red-price=4096", "--unsigned"],
                 ["--no-credit-gate", "--postcheck=spent"], ["--no-credit-gate", "--unsigned"],
                 ["--no-credit-gate", "--unsigned", "--postcheck=none"],
                 ["--no-credit-gate", "--red-price=4096", "--unsigned", "--postcheck=spent"])

    def one(self, job):
        """The same device and code into cc.Vendo configured by vendo_options()."""
        flags, name, code = job
        sold = []
        v = cc.Vendo(Loop(DEVICES[name]()), KEYS, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=30, **cc.vendo_options(flags))
        if v.scan(tries=2) is None:
            return ("no_scan", None)
        return (v.buy(code)["result"], sold[-1] if sold else None)

    def check(self, jobs):
        """Run every job on the Perl server and on Vendo and compare. Returns the Perl results."""
        out = []
        for job, perl_result in zip(jobs, parallel(perl_job, jobs)):
            port = self.one(job)
            what = "%s / %s / code %s: perl %s, portable %s" % (" ".join(job[0]) or "(no flags)", job[1], job[2], perl_result, port)
            self.assertEqual(port[1], perl_result[1], "dispense differs: " + what)
            want = PERL_TO_PORTABLE.get(perl_result[0], perl_result[0])
            if want is None:                                 # the Perl folds every handshake failure into one message
                self.assertIn(port[0], ("no_reply", "bad_confirm", "not_reduced", "rescan_failed"), what)
            else:
                self.assertEqual(port[0], want, what)
            out.append(perl_result)
        return out

    def test_same_sale_decisions_as_the_flagged_perl(self):
        names = ["stock badge, 40 seen", "stock badge, 2 seen", "evil plain", "evil red-65536", "evil wrap"]
        jobs = [(flags, name, code) for flags in self.FLAG_SETS for name in names for code in ("1337", "42")]
        got = self.check(jobs)
        self.assertEqual(len(got), 120)
        self.assertGreater(len([g for g in got if g[1] == (1, 1)]), 10, "the comparison must include sales of item 33")
        self.assertGreater(len([g for g in got if g[1] == (0, 0)]), 10)

    def test_red_price_at_the_ends_of_its_range(self):
        """Prices 1, 65535, 65537 and 4294967295: the same sale on both, and the price is logged as an integer."""
        prices = (1, 65535, 65537, 4294967295)
        self.assertEqual([cc.price_to_request(p) for p in prices], [1, 0xFFFF, 0x1000, 0xFFFF])
        jobs = [(["--no-credit-gate", "--postcheck=spent", "--red-price=%d" % p], "evil plain", "1337") for p in prices]
        self.assertEqual(self.check(jobs), [("vended", (1, 1))] * len(prices))
        with Sim(server=(FLAGGED, jobs[-1][0])) as s:
            self.assertTrue(s.insert_and_wait(EvilBadge(ME, KEYS[ME], plan=0)))
            self.assertEqual(s.buy("1337")["dispensed"], (1, 1))
            request = [raw for way, raw in s.ir_log if way == "v>b" and raw[7] == frame.T_SPEND][-1]
            self.assertEqual(bytes(speck.decrypt(KEYS[ME], frame.decode(request).data)[4:6]), b"\xff\xff")
            con = sqlite3.connect("file:%s?mode=ro" % s.db, uri=True)
            try:
                row = con.execute("select id, item, cost, typeof(cost) from spending order by rowid desc limit 1").fetchone()
            finally:
                con.close()
            self.assertEqual(row, ("%04X" % ME, 33, 4294967295, "integer"))

    def test_micropython_reads_command_lines_like_cpython(self):
        mp = shutil.which("micropython") or "/opt/homebrew/bin/micropython"
        if not os.path.exists(mp):
            self.skipTest("micropython is not installed")
        lines = SAME_LINES + [["--help"], ["--fix-missing-key"], ["--fix-rescan-id"], ["--db-file=typo.db"]]

        def show(o):
            return "%s %s %s %s %s" % (o["gate"], o.get("items", cc.ITEMS)[33][1], o["credits_bits"], o["rescan"], o["quirks"])
        mine = []
        for args in lines:
            try:
                mine.append(show(cc.vendo_options(list(args))))
            except ValueError:
                mine.append("ValueError")
        code = ("import cyphercon53 as cc\n"
                "for args in %r:\n"
                "    try:\n"
                "        o = cc.vendo_options(list(args))\n"
                "        print(o['gate'], o.get('items', cc.ITEMS)[33][1], o['credits_bits'], o['rescan'], o['quirks'])\n"
                "    except ValueError:\n"
                "        print('ValueError')\n" % (lines,))
        p = subprocess.run([mp, "-c", code], cwd=os.path.join(ROOT, "portable"), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.split("\n")[:-1], mine)
        self.assertGreater(mine.count("ValueError"), 40)
        self.assertGreater(len(mine) - mine.count("ValueError"), 20)

    def test_the_two_fixes_vendo_can_follow(self):
        both = ["--fix-missing-key", "--fix-newline-regex"]
        jobs = [(flags, name, "42") for flags in ([], both, both + ["--no-credit-gate"])
                for name in ("badge id 0x000A", "evil with an id that has no key")]
        got = self.check(jobs)
        self.assertEqual(got[:2], [("crypto_error", None), ("crashed", None)], "no flags")
        self.assertEqual(got[2:4], [("vended", (0, 0)), ("insufficient", None)], "both fixes")


if __name__ == "__main__":
    unittest.main()
