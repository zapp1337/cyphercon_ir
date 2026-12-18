#!/usr/bin/env python3
"""pysim: run the Python port of the vending server in the emulation harness, in place of the Perl.

The port is cyphercon_ir/vendo_server_py/vendo_server.py. It is started unmodified through harness/pyshim.py,
which does for it what lib/HarnessShim.pm and lib/Device/SerialPort.pm do for Vendo_server.pl. The emulated
controller board, display computer and badge socket are those of harness/sim.py.

    from pysim import PySim                    # a Sim that starts the port
    with PySim() as s: ...                     # the published behaviour
    with PySim(server=attacks.server_variant(gate=False)) as s: ...     # a generated Perl copy is turned into flags
    with PySim(flags=["--no-credit-gate", "--red-price=4096"]) as s: ...

    with pysim.python_server(): attacks.E4_red_badge()                  # every Sim(...) in attacks.py / red_matrix.py
                                                                        # now starts the port; nothing is edited

    python3 harness/pysim.py attacks [E0 E4 ...]      # harness/attacks.py against the port
    python3 harness/pysim.py red_matrix [--quick]     # harness/red_matrix.py against the port
                                                      # (results in build/red_matrix_pyserver*.json)
    python3 harness/pysim.py attacks --perl [E0 ...]  # the same proofs against the Perl, with the files they
                                                      # generate kept out of build/ (used by tests/test_pyserver.py)

Repeatable runs. To compare the two programs byte for byte, both are also run in a mode where nothing depends on
speed: rand is seeded, the clock is virtual, and the serial exchange is synchronous (libdet/HarnessDet.pm and
libdet/Device/SerialPort.pm for the Perl, the same in pyshim.py for the port). What a person at the machine does
is then scheduled against the server's own status polls:

    r = run_session("perl" or "python", script, seed=1, flags=[...])
    def script(s):                                  # s is the sim, not yet started
        b = EmulatedBadge(...)
        s.at(3, lambda: s.insert(b))                # just before the 3rd status poll is answered
        s.at(40, lambda: s.press("42Z"))
        s.end(400)                                  # the emulator closes the ports at the 400th poll

r is a dict: every byte the server sent to the controller and to the display computer, its output, its exit
status, and the three database tables. Two runs of the same script and seed must give the same dict.
"""
import contextlib
import inspect
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import sim as _sim  # noqa: E402
from sim import Sim, UPSTREAM  # noqa: E402
from proto.vendo_ctrl import VendoController  # noqa: E402

REPO = os.path.dirname(ROOT)
PORT = os.path.join(REPO, "cyphercon_ir", "vendo_server_py", "vendo_server.py")
PYSHIM = os.path.join(HERE, "pyshim.py")
LIB = os.path.join(HERE, "lib")
LIBDET = os.path.join(HERE, "libdet")
PUBLISHED = os.path.join(UPSTREAM, "Vendo_server.pl")
FLAGGED = os.path.join(REPO, "cyphercon_ir", "vendo_server_flags", "Vendo_server_flags.pl")
_SIM_PARAMS = set(inspect.signature(Sim.__init__).parameters)


def _read(path):
    with open(path, encoding="latin-1", newline="") as fh:
        return fh.read()


# ---- from "which server" to flags ---------------------------------------------------------------------
def variant_source(gate=True, red_cost=65536, wrap16=False, postcheck="credits"):
    """The text attacks.server_variant() generates, built in memory (same replacements, same constants)."""
    import attacks
    src = _read(PUBLISHED)
    if not gate:
        src = src.replace(attacks.GATE, "")
    if red_cost != 65536:
        src = src.replace(attacks.LIVE_COSTS, attacks.LIVE_COSTS.replace("65536", str(red_cost)))
    if wrap16:
        src = src.replace(attacks.CREDITS_LINE, attacks.CREDITS_LINE[:-1].replace(' = ', ' = (') + ") & 0xFFFF;")
    if postcheck == "none":
        src = src.replace(attacks.POST_COND, "1")
    elif postcheck == "spent":
        src = src.replace(attacks.POST_OLD, attacks.POST_OLD + ' my $old_spent = hex($badge_info{"spent"});')
        src = src.replace(attacks.POST_COND, '(hex($badge_info{"spent"}) - $old_spent) == ((ord($creditH) << 8) | ord($creditL))')
    return src


def variant_flags(gate=True, red_cost=65536, wrap16=False, postcheck="credits"):
    """The four knobs of attacks.server_variant() as flags of the port (and of the flagged Perl copy)."""
    flags = []
    if not gate:
        flags.append("--no-credit-gate")
    if red_cost != 65536:
        flags.append("--red-price=%d" % red_cost)
    if wrap16:
        flags.append("--unsigned")
    if postcheck != "credits":
        flags.append("--postcheck=" + postcheck)
    return flags


def flags_from_variant_file(path):
    """Flags that make the port equal to a Perl file generated by attacks.server_variant(). The file is
    compared with the text those flags stand for; anything that is not exactly such a variant is refused."""
    src = _read(path)
    if src == _read(PUBLISHED):
        return []
    import attacks
    gate = attacks.GATE in src
    m = re.search(r"^my @vend_costs = \(.*, 25, 25, (-?\d+), -1, -2, -3, -4, -5\);$", src, re.M)
    if not m:
        raise ValueError("%s: no live cost table found" % path)
    red_cost = int(m.group(1))
    wrap16 = ") & 0xFFFF;" in src
    postcheck = "spent" if "my $old_spent" in src else ("credits" if attacks.POST_COND in src else "none")
    if variant_source(gate, red_cost, wrap16, postcheck) != src:
        raise ValueError("%s is not the published server or one of the server_variant() copies of it" % path)
    return variant_flags(gate, red_cost, wrap16, postcheck)


def flags_for(server, server_args=None):
    """What Sim(server=..., server_args=...) names, as flags of the port.
    server: None, the published file, a server_variant() copy, the flagged Perl copy, or (path, [flags])."""
    extra = list(server_args or [])
    if isinstance(server, (tuple, list)):
        server, extra = server[0], list(server[1]) + extra
    if server is None or os.path.basename(server) == os.path.basename(FLAGGED) or os.path.abspath(server) == os.path.abspath(PORT):
        return extra
    return flags_from_variant_file(server) + extra


# ---- the port in the ordinary (real-time) harness ---------------------------------------------------------
class PySim(Sim):
    """harness/sim.py Sim, with the Python port as the server process. Same constructor; `server` is turned
    into flags by flags_for(). Extra: flags=[...] given directly, seed=N for --seed."""

    def __init__(self, server=None, keys_path=None, verbose=False, read_timeout=0.03, server_args=None, shim=True,
                 flags=None, seed=None, port=None):
        kw = {"keys_path": keys_path, "verbose": verbose, "read_timeout": read_timeout}
        Sim.__init__(self, **{k: v for k, v in kw.items() if k in _SIM_PARAMS})
        self.port_path = port or PORT
        self.flags = list(flags) if flags is not None else flags_for(server, server_args)
        self.seed = seed
        self.shim = shim
        self.server_path = self.port_path
        self.cmdline = None

    def _env(self):
        env = dict(os.environ, HARNESS_DIR=self.dir, HARNESS_DB=self.db, HARNESS_KEYS=self.keys_path,
                   HARNESS_READ_TIMEOUT=str(self.read_timeout))
        for k in ("HARNESS_DET", "HARNESS_SRAND", "HARNESS_NOSHIM", "PYTHONPATH", "PYTHONSTARTUP"):
            env.pop(k, None)
        if not self.shim:
            env["HARNESS_NOSHIM"] = "1"
        return env

    def _command(self):
        args = [a.replace("{keys}", self.keys_path).replace("{db}", self.db).replace("{dir}", self.dir) for a in self.flags]
        if self.seed is not None:
            args += ["--seed=%d" % self.seed]
        return [sys.executable, "-u", "-B", PYSHIM, self.port_path] + args

    def start(self):
        self.cmdline = self._command()
        self.proc = subprocess.Popen(self.cmdline, cwd=self.dir, env=self._env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return self._attach()

    def _attach(self, wait=True):
        self._pump = threading.Thread(target=self._pump_stdout, daemon=True)
        self._pump.start()
        for name in ("ttyUSB0", "ttyAMA0"):      # the server opens them in this order
            self._listeners[name].settimeout(0.1)
            conn, deadline = None, time.time() + 10
            while conn is None and time.time() < deadline:
                try:
                    conn, _ = self._listeners[name].accept()
                except OSError:
                    if self.proc.poll() is not None:
                        break                    # the server ended before opening its ports
            if conn is None:
                break
            conn.settimeout(None)
            self._conns[name] = conn
            threading.Thread(target=self._serve, args=(name, conn), daemon=True).start()
        if wait:
            self.wait_log(r"Starting main loop", 10)
        return self


class SeededPerlSim(Sim):
    """The Perl server as Sim starts it, plus srand(seed) through libdet/HarnessDet.pm (real clock, real timeouts)."""

    def __init__(self, server=None, keys_path=None, verbose=False, read_timeout=0.03, seed=None, **_ignored):
        kw = {"server": server, "keys_path": keys_path, "verbose": verbose, "read_timeout": read_timeout}
        Sim.__init__(self, **{k: v for k, v in kw.items() if k in _SIM_PARAMS})
        self.seed = seed

    _attach = PySim._attach

    def _env(self):
        env = dict(os.environ, HARNESS_DIR=self.dir, HARNESS_DB=self.db, HARNESS_KEYS=self.keys_path,
                   HARNESS_READ_TIMEOUT=str(self.read_timeout))
        for k in ("HARNESS_DET", "HARNESS_SRAND", "HARNESS_NOSHIM", "PERL5OPT", "PERL_UNICODE"):
            env.pop(k, None)
        if self.seed is not None:
            env["HARNESS_SRAND"] = str(self.seed)
        return env

    def _command(self):
        return ["perl", "-I", LIBDET, "-I", LIB, "-MHarnessShim", "-MHarnessDet", self.server_path]

    def start(self):
        self.cmdline = self._command()
        self.proc = subprocess.Popen(self.cmdline, cwd=self.dir, env=self._env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return self._attach()


# ---- pointing the existing proofs at the port without editing them ---------------------------------------------
_which = threading.local()
_patched = []


class _SwitchSim:
    """Stands in for the name Sim in attacks.py and red_matrix.py: a call builds a PySim on a thread that has
    asked for the port, and the original Sim otherwise."""

    def __new__(cls, *a, **kw):
        if getattr(_which, "python", False):
            return PySim(*a, **kw)
        return _patched[0](*a, **kw)


def _patch():
    if not _patched:
        import attacks
        import red_matrix
        _patched.append(attacks.Sim)
        attacks.Sim = _SwitchSim
        red_matrix.Sim = _SwitchSim


@contextlib.contextmanager
def python_server():
    """Inside the block (on this thread) every Sim(...) made by harness/attacks.py and harness/red_matrix.py
    starts the Python port. Other threads keep the Perl, so the two can be run side by side."""
    _patch()
    before = getattr(_which, "python", False)
    _which.python = True
    try:
        yield
    finally:
        _which.python = before


@contextlib.contextmanager
def scratch_build():
    """attacks.server_variant() and red_matrix.main() write under <analysis>/build. Inside the block they write
    under a scratch directory instead, so results obtained from the port never replace the Perl's files."""
    import tempfile
    import attacks
    import red_matrix
    d = tempfile.mkdtemp(prefix="pysim_build_")
    os.makedirs(os.path.join(d, "build"))
    saved = (attacks.ROOT, red_matrix.ROOT)
    attacks.ROOT = red_matrix.ROOT = d
    try:
        yield os.path.join(d, "build")
    finally:
        attacks.ROOT, red_matrix.ROOT = saved
        shutil.rmtree(d, ignore_errors=True)


# ---- repeatable runs ---------------------------------------------------------------------------------------
class _End(Exception):
    pass


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        try:
            got = conn.recv(n - len(buf))
        except OSError:
            return None
        if not got:
            return None
        buf += got
    return buf


class ScriptController(VendoController):
    """The controller model with a tap, events tied to the server's status polls, and reply faults.

    events[k]   callables run just before the k-th status command (03) is answered; k counts from 1
    rules       one-shot (or counted) changes to the reply of a command: see DetMixin.fault()
    """

    def __init__(self):
        super().__init__()
        self.n_status = 0
        self.events = {}
        self.rules = []
        self.late = b""
        self.end_at = None
        self.trace = []

    def _command(self, cmd, p):
        if cmd == 0x03:
            self.n_status += 1
            if self.end_at is not None and self.n_status >= self.end_at:
                raise _End()
            for fn in self.events.pop(self.n_status, ()):
                fn()
        reply = super()._command(cmd, p)
        for rule in self.rules:
            if rule[0] == cmd and rule[2] > 0:
                rule[2] -= 1
                reply = rule[1](reply)
                break
        later = b""
        if isinstance(reply, tuple):
            reply, later = reply
        reply, self.late = self.late + reply, later
        self.trace.append((cmd, bytes(p), reply))
        return reply


class DetMixin:
    """Mix into a Sim subclass: synchronous serial frames, a virtual clock in the server, scheduled events."""
    tick_ms = 105
    epoch = 1650000000

    def _det_setup(self):
        self.ctrl = ScriptController()
        self.ctrl.ir_tx = self._ir_tx
        self.usb_rx = b""
        self.harness_error = None
        self.done = threading.Event()

    def _det_env(self, env):
        env.update(HARNESS_DET="1", HARNESS_VTICK_MS=str(self.tick_ms), HARNESS_VEPOCH=str(self.epoch))
        return env

    # -- scheduling ---------------------------------------------------------------------------------------
    def at(self, k, fn):
        """Run fn() just before the k-th status poll of the server is answered."""
        self.ctrl.events.setdefault(k, []).append(fn)

    def end(self, k):
        """Close the ports at the k-th status poll: the server ends there (exit status 0)."""
        self.ctrl.end_at = k

    def fault(self, cmd, fn, times=1):
        """The next `times` replies to command `cmd` are passed through fn(reply) -> bytes, or
        (bytes now, bytes that arrive in front of the next reply)."""
        self.ctrl.rules.append([cmd, fn, times])

    def whixr_bytes(self, data):
        """The display computer sends these bytes to the server."""
        self._conns["ttyAMA0"].sendall(b"U" + struct.pack(">I", len(data)) + bytes(data))

    def whixr_send(self, code):
        self.whixr_bytes(b"Vendo:" + bytes([code]) + b"\n")

    # -- transport ----------------------------------------------------------------------------------------
    def _serve(self, name, conn):
        try:
            while not self._stop:
                hdr = _recv_exact(conn, 4)
                if hdr is None:
                    return
                n = struct.unpack(">I", hdr)[0]
                data = _recv_exact(conn, n) if n else b""
                if data is None:
                    return
                if name == "ttyUSB0":
                    # the server opens its second port before it sends anything on the first: have both
                    # accepted before any scheduled event can want to use the second
                    deadline = time.time() + 10
                    while "ttyAMA0" not in self._conns and time.time() < deadline and self.proc.poll() is None:
                        time.sleep(0.001)
                with self.lock:
                    out = b""
                    if name == "ttyUSB0":
                        self.usb_rx += data
                        try:
                            out = self.ctrl.feed(data) or b""
                        except _End:
                            self._close_ports()
                            return
                        except Exception:                   # a fault of the script or the emulator, not of a server
                            import traceback
                            self.harness_error = traceback.format_exc()
                            self._close_ports()
                            return
                    else:
                        self.whixr_rx += data
                try:
                    conn.sendall(b"A" + struct.pack(">I", len(out)) + out)
                except OSError:
                    return
        finally:
            if name == "ttyUSB0":
                self.done.set()

    def _close_ports(self):
        import socket
        for c in list(self._conns.values()):
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass

    # -- results --------------------------------------------------------------------------------------------
    def finish(self, timeout=120):
        """Wait for the server to end and return everything observable about the run."""
        try:
            rc = self.proc.wait(timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
            timed_out = True
        self._pump.join(5)
        with self.lock:
            res = {"rc": rc, "timed_out": timed_out, "harness_error": self.harness_error, "usb": self.usb_rx, "whixr": self.whixr_rx, "log": self.log,
                   "status_polls": self.ctrl.n_status, "dispensed": list(self.ctrl.dispensed), "db": db_snapshot(self.db)}
        return res


def db_snapshot(path):
    """The three tables in full. The spending timestamp is real time; it is reduced to 'present or not'."""
    out = {}
    try:
        con = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    except sqlite3.Error as e:
        return {"error": str(e)}
    try:
        for table, cols, order in (("badge_data", "*", "id"), ("spending", "ts is not null, id, item, cost", "rowid"),
                                   ("eggs", "*", "rowid")):
            try:
                out[table] = con.execute("select %s from %s order by %s" % (cols, table, order)).fetchall()
            except sqlite3.Error as e:
                out[table] = "error: %s" % e
    finally:
        con.close()
    return out


class DetPySim(DetMixin, PySim):
    def __init__(self, *a, **kw):
        PySim.__init__(self, *a, **kw)
        self._det_setup()

    def _env(self):
        return self._det_env(PySim._env(self))

    def start(self):
        self.cmdline = self._command()
        self.proc = subprocess.Popen(self.cmdline, cwd=self.dir, env=self._env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return self._attach(wait=False)


class DetPerlSim(DetMixin, SeededPerlSim):
    def __init__(self, *a, **kw):
        SeededPerlSim.__init__(self, *a, **kw)
        self._det_setup()

    def _env(self):
        return self._det_env(SeededPerlSim._env(self))

    def start(self):
        self.cmdline = self._command()
        self.proc = subprocess.Popen(self.cmdline, cwd=self.dir, env=self._env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return self._attach(wait=False)


def run_session(which, script, seed=1, flags=(), perl_server=None, keys_path=None, setup=None, timeout=120):
    """One repeatable run. which: "perl" or "python". script(s) schedules events on the sim s before it starts.
    flags: flags of the port; for "perl" the server file is perl_server (default: the published file), which
    must already embody the same flags, or the flagged Perl copy, which is then given the flags.
    setup(s): optional, called after the scratch directory exists and before the server starts."""
    if which == "python":
        s = DetPySim(flags=list(flags), seed=seed, keys_path=keys_path)
    else:
        s = DetPerlSim(server=perl_server, seed=seed, keys_path=keys_path)
        if perl_server and os.path.basename(perl_server) == os.path.basename(FLAGGED):
            base = s._command
            s._command = lambda: base() + [a.replace("{keys}", s.keys_path).replace("{db}", s.db).replace("{dir}", s.dir) for a in flags]
    try:
        script(s)
        if setup:
            setup(s)
        s.start()
        return s.finish(timeout)
    finally:
        s.stop()


_NORMALISE = [
    # lib/HarnessShim.pm wraps DBI::connect, so under the harness perl names the shim as the place of a failed
    # connect; without the shim it names line 125 of the server (tests/test_pyserver.py checks that separately)
    (re.compile(r" at \S*HarnessShim\.pm line 38\."), " at Vendo_server.pl line 125."),
    (re.compile(r" at \S*?(?:Vendo_server\w*\.pl|vendo_server\.py) line "), " at Vendo_server.pl line "),
    (re.compile(r"/[^\s'\"]*?/vendo_sim_\w+/"), "<scratch>/"),
]


def normalise_log(text):
    """Server output with the two things that legitimately differ taken out: the script's own path in
    messages printed by the interpreter ("... at /path/Vendo_server.pl line N.") and the scratch directory."""
    for rx, to in _NORMALISE:
        text = rx.sub(to, text)
    return text


def matrix_cell(args):
    """One cell of harness/red_matrix.py, for a worker process: (which, server, attacker) -> the winning
    approach or None. which: "perl" or "python"; server: what red_matrix would pass to Sim(server=...)."""
    which, server, who = args
    import red_matrix
    try:
        if which == "python":
            with python_server():
                return red_matrix.run_attacker(server, who)
        return red_matrix.run_attacker(server, who)
    except red_matrix.HarnessError as e:
        return "HARNESS ERROR: %s" % e


# ---- command line ---------------------------------------------------------------------------------------------
def main(argv):
    if not argv or argv[0] not in ("attacks", "red_matrix"):
        sys.stderr.write(__doc__)
        return 2
    import attacks
    import red_matrix
    perl = "--perl" in argv            # keep the Perl server; only redirect the files the run writes
    rest = [a for a in argv[1:] if a != "--perl"]
    with contextlib.ExitStack() as stack:
        if not perl:
            stack.enter_context(python_server())
        build = stack.enter_context(scratch_build())
        if argv[0] == "attacks":
            return attacks.main(rest)
        rows = red_matrix.main(rest)
        if not perl:
            for name in os.listdir(build):
                if name.startswith("red_matrix") and name.endswith(".json"):
                    dst = os.path.join(ROOT, "build", name.replace("red_matrix", "red_matrix_pyserver"))
                    shutil.copy(os.path.join(build, name), dst)
                    print("results from the Python port copied to %s" % dst)
        return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
