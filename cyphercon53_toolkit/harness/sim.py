"""Run the real Vendo_server.pl against an emulated controller board and whatever is in the socket.

The Perl script is executed unmodified (see lib/HarnessShim.pm for the three environment
shims). This module provides the other end of its two serial ports:

    ttyUSB0  -> proto.vendo_ctrl.VendoController (keypad, display, dispenser, IR bridge)
    ttyAMA0  -> the "Whixr" display computer (we just record what it is sent)

Whatever sits in the badge socket is any object with  on_ir(raw_frame) -> [raw_frame, ...].

The server can also be the flagged copy (FLAGGED, cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl), which
takes its modifications as command-line flags:

    Sim(server=(FLAGGED, ["--no-credit-gate", "--postcheck=spent"]))
    Sim(server=FLAGGED, server_args=["--red-price=4096"])
    Sim(server=FLAGGED, shim=False, server_args=RUN_ANYWHERE_ARGS)     # its own path flags instead of the shim
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
UPSTREAM = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl")
FLAGGED = os.path.join(os.path.dirname(ROOT), "cyphercon_ir", "vendo_server_flags", "Vendo_server_flags.pl")
# With these the flagged server needs no HarnessShim: {keys}, {db} and {dir} are filled in by Sim.start().
RUN_ANYWHERE_ARGS = ["--key-file={keys}", "--db-file={db}", "--vendo-port=/dev/ttyUSB0", "--display-port=/dev/ttyAMA0",
                     "--any-os"]
sys.path.insert(0, ROOT)

from proto import frame  # noqa: E402
from proto.vendo_ctrl import VendoController  # noqa: E402


def load_keys(path=None):
    """Key file semantics of Vendo_server.pl:204-212: decimal id, last entry wins."""
    path = path or os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt")
    keys = {}
    for line in open(path):
        line = re.sub(r"\s+", "", line)
        if not line or line.startswith("#"):
            continue
        a, b = line.split(",")[:2]
        keys[int(a)] = bytes.fromhex(b)
    return keys


class Sim:
    def __init__(self, server=None, keys_path=None, verbose=False, read_timeout=0.03, server_args=None, shim=True):
        """server: a path, or (path, [command-line arguments]). server_args: further arguments for the server;
        "{keys}", "{db}" and "{dir}" in them become this Sim's scratch key file, database and directory.
        shim=False starts the server without lib/HarnessShim.pm (the emulated serial ports are still used)."""
        if isinstance(server, (tuple, list)):
            server, server_args = server[0], list(server[1]) + list(server_args or [])
        self.server_path = server or os.path.join(UPSTREAM, "Vendo_server.pl")
        self.server_args = list(server_args or [])
        self.shim = shim
        self.dir = tempfile.mkdtemp(prefix="vendo_sim_")
        self.db = os.path.join(self.dir, "cyphercon2022.db")
        shutil.copy(os.path.join(UPSTREAM, "cyphercon2022.db"), self.db)
        self.keys_path = os.path.join(self.dir, "keys.txt")
        shutil.copy(keys_path or os.path.join(UPSTREAM, "Tymkrs_Cyphercon_2020_keys.txt"), self.keys_path)
        self.verbose = verbose
        self.read_timeout = read_timeout
        self.ctrl = VendoController()
        self.ctrl.ir_tx = self._ir_tx
        self.socketed = None            # object in the badge socket
        self.ir_log = []                # (direction, raw) with direction 'v>b' or 'b>v'
        self.whixr_rx = b""             # bytes the server sent to the display computer
        self.log = ""                   # server stdout
        self.lock = threading.RLock()
        self._stop = False
        self._conns = {}
        self._listeners = {}
        for name in ("ttyUSB0", "ttyAMA0"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(os.path.join(self.dir, name + ".sock"))
            s.listen(1)
            self._listeners[name] = s
        self.proc = None

    # ---- lifecycle -------------------------------------------------------------
    def start(self):
        env = dict(os.environ, HARNESS_DIR=self.dir, HARNESS_DB=self.db, HARNESS_KEYS=self.keys_path,
                   HARNESS_READ_TIMEOUT=str(self.read_timeout))
        args = [a.replace("{keys}", self.keys_path).replace("{db}", self.db).replace("{dir}", self.dir)
                for a in self.server_args]
        self.proc = subprocess.Popen(
            ["perl", "-I", os.path.join(HERE, "lib"), "-MHarnessShim" if self.shim else "-MHarnessUnbuffered",
             self.server_path] + args,
            cwd=self.dir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        for name in ("ttyUSB0", "ttyAMA0"):      # the server opens them in this order
            self._listeners[name].settimeout(10)
            conn, _ = self._listeners[name].accept()
            self._conns[name] = conn
            threading.Thread(target=self._serve, args=(name, conn), daemon=True).start()
        self.wait_log(r"Starting main loop", 10)
        return self

    def stop(self):
        self._stop = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for c in self._conns.values():
            try:
                c.close()
            except OSError:
                pass
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()

    def alive(self):
        return self.proc.poll() is None

    # ---- plumbing --------------------------------------------------------------
    def _pump_stdout(self):
        for line in self.proc.stdout:
            text = line.decode("latin-1")
            with self.lock:
                self.log += text
            if self.verbose:
                sys.stdout.write("  [server] " + text)

    def _serve(self, name, conn):
        while not self._stop:
            try:
                data = conn.recv(4096)
            except OSError:
                return
            if not data:
                return
            with self.lock:
                if name == "ttyUSB0":
                    out = self.ctrl.feed(data)
                    if out:
                        conn.sendall(out)
                else:
                    self.whixr_rx += data

    def _ir_tx(self, raw):
        self.ir_log.append(("v>b", raw))
        if self.socketed is None:
            return []
        replies = [bytes(r) for r in (self.socketed.on_ir(raw) or [])]
        for r in replies:
            self.ir_log.append(("b>v", r))
        return replies

    def ir_inject(self, raw):
        """A frame heard at the socket's IR receiver some time after the server's IR command was answered.
        For sockets on real hardware: their on_ir() returns [] at once (the controller must answer the server
        within ~105 ms, PROTOCOL.md 13.1) and they deliver the badge's reply here when it arrives."""
        raw = bytes(raw)
        with self.lock:
            self.ir_log.append(("b>v", raw))
            return self.ctrl.ir_receive(raw)

    # ---- things a person at the machine can do ---------------------------------
    def insert(self, badge):
        with self.lock:
            self.socketed = badge
            self.ctrl.badge_present = True

    def remove(self, wait=True, timeout=30.0):
        """Pull the badge. By default wait until the server has noticed (it tells the display
        computer "Disp:\\x00..." on the unplug edge, Vendo_server.pl:674-695), so that a following
        insert() is seen as a new badge and not as the same one still sitting there."""
        with self.lock:
            base = len(self.whixr_rx)
            self.socketed = None
            self.ctrl.badge_present = False
        if not wait:
            return True
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if b"Disp:\x00" in self.whixr_rx[base:]:
                    return True
            if not self.alive():
                return False
            time.sleep(0.02)
        return False

    def press(self, text):
        with self.lock:
            self.ctrl.press(text)

    def whixr_send(self, code):
        """The display computer telling the server something: 1 = drop egg, 2 = start quest."""
        self._conns["ttyAMA0"].sendall(b"Vendo:" + bytes([code]) + b"\n")

    # ---- observation -----------------------------------------------------------
    def mark(self):
        with self.lock:
            return len(self.log)

    def wait_log(self, pattern, timeout=15, since=0):
        end = time.time() + timeout
        rx = re.compile(pattern)
        while time.time() < end:
            with self.lock:
                m = rx.search(self.log, since)
            if m:
                return m
            if self.proc.poll() is not None:
                time.sleep(0.2)
                with self.lock:
                    m = rx.search(self.log, since)
                return m
            time.sleep(0.02)
        return None

    def log_since(self, since):
        with self.lock:
            return self.log[since:]

    def spending_rows(self):
        import sqlite3
        con = sqlite3.connect("file:%s?mode=ro" % self.db, uri=True)
        try:
            return con.execute("select id, item, cost from spending order by rowid").fetchall()
        finally:
            con.close()

    def badge_row(self, badge_id):
        import sqlite3
        con = sqlite3.connect("file:%s?mode=ro" % self.db, uri=True)
        try:
            return con.execute("select credits, interaction_cnt, spent from badge_data where id = ?",
                               ("%04X" % badge_id,)).fetchone()
        finally:
            con.close()

    # ---- composite actions -----------------------------------------------------
    def insert_and_wait(self, badge, timeout=20):
        """Socket a badge and wait until the server has scanned it (or given up)."""
        m0 = self.mark()
        base = len(self.whixr_rx)
        self.insert(badge)
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if b"Disp:\x01" in self.whixr_rx[base:]:
                    return True
                if "Dump failed" in self.log[m0:]:
                    return False
            if not self.alive():
                return False
            time.sleep(0.02)
        return False

    def buy(self, code, timeout=30):
        """Type a code + enter and classify what the server did.

        Returns a dict: outcome in {'vended','logged_but_not_dispensed','insufficient','crypto_error','invalid',
        'crashed','timeout'}, plus dispensed=(row,col). 'vended' is reported only when the emulated controller
        board actually received the dispense command.
        """
        m0 = self.mark()
        n_disp = len(self.ctrl.dispensed)
        self.press(code + "Z")
        pats = [("logged_sale", r"Vend the LOOT!! (\d+)"), ("insufficient", r"Insuffcient credits"),
                ("crypto_error", r"Warning cyrpto error detected"), ("invalid", r"invalid entry")]
        end = time.time() + timeout
        res = {"outcome": "timeout", "dispensed": None}
        while time.time() < end:
            text = self.log_since(m0)
            hit = None
            for name, p in pats:
                if re.search(p, text):
                    hit = name
                    break
            if hit == "logged_sale":
                # the log line comes before the motor command (Vendo_server.pl:574 vs 593): wait for the command
                t2 = time.time() + 5
                while time.time() < t2 and len(self.ctrl.dispensed) == n_disp:
                    time.sleep(0.02)
                hit = "vended" if len(self.ctrl.dispensed) > n_disp else "logged_but_not_dispensed"
            if hit:
                res["outcome"] = hit
                break
            if not self.alive():
                time.sleep(0.3)
                res["outcome"] = "crashed"
                break
            time.sleep(0.02)
        if len(self.ctrl.dispensed) > n_disp:
            res["dispensed"] = self.ctrl.dispensed[-1]
        res["log"] = self.log_since(m0)
        return res
