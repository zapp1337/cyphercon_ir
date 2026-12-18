#!/usr/bin/env python3
"""vendo_bench: the 2022 vending machine on the PC, with a real badge (or an emulated one) in its socket.

The real Vendo_server.pl (or the Python port) runs unmodified against the emulated controller board
(proto/vendo_ctrl.py). The controller's IR goes out through one channel (Tigard + HackIR, or the Cyphercon 9
bridge) to the badge in front of it; you type on the keypad.

    vendo_bench.py --socket tigard                    # real badge via the Tigard; type codes, Enter to buy
    vendo_bench.py --socket c9                        # via the Cyphercon 9 bridge
    vendo_bench.py --socket model:0x01b5              # no hardware: firmware model in the socket
    vendo_bench.py --socket tigard --script "insert wait:8 press:42Z wait:15 remove"   # scripted run
    vendo_bench.py --socket tigard --server-args --red-price=4096   # flagged server (see vendo_server_flags)

Keys (interactive): 0-9 A-H as on the keypad, Enter = Z (down arrow, enter), Up arrow = U, Tab = badge in/out
of the socket, Ctrl-C quits. The terminal shows the 4-digit display and its LEDs, the server's own log lines,
dispensed slots and what the server tells the display computer.
"""
import argparse
import os
import queue
import select
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, os.path.join(ROOT, "portable"))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import cyphercon53 as cc  # noqa: E402
from sim import FLAGGED, Sim  # noqa: E402

# Vendo_server.pl update_display (srv:1579-1650): character -> segments. Reversed, first spelling wins.
_SEG = {" ": 0x00, "0": 0x7E, "1": 0x30, "2": 0x6D, "3": 0x79, "4": 0x33, "5": 0x5B, "6": 0x5F, "7": 0x70, "8": 0x7F,
        "9": 0x7B, "A": 0x77, "b": 0x1F, "C": 0x4E, "c": 0x0D, "d": 0x3D, "E": 0x4F, "F": 0x47, "G": 0x5E, "H": 0x37,
        "h": 0x17, "I": 0x06, "J": 0x3C, "K": 0x57, "L": 0x0E, "M": 0x55, "n": 0x15, "o": 0x1D, "P": 0x67, "q": 0x73,
        "r": 0x05, "t": 0x0F, "U": 0x3E, "u": 0x1C, "v": 0x18, "W": 0x2A, "X": 0x49, "y": 0x3B, "_": 0x08, "-": 0x01,
        "]": 0x78, "=": 0x41, "'": 0x02}
SEG2CH = {}
for _c, _s in _SEG.items():
    SEG2CH.setdefault(_s, _c)


def decode_display(p):
    """Five display bytes (PROTOCOL.md 13.7) -> ("TEXT", decimal points, make-another-selection LED, exact-change LED)."""
    if len(p) != 5:
        return None
    digits = [p[0] & 0x7F, p[1] & 0x7F, p[2] & 0x7F, p[3] & 0x7F]
    dps = [bool(p[1] & 0x80), bool(p[2] & 0x80), bool(p[3] & 0x80), bool(p[4] & 0x80)]
    text = "".join(SEG2CH.get(s, "?") + ("." if dp else "") for s, dp in zip(digits, dps))
    return text, bool(p[4] & 0x40), bool(p[4] & 0x20)


class ChannelSocket:
    """A real badge in the machine's socket, reached through one IR channel.

    on_ir() only queues the frame and returns [] at once, so the controller answers the server in time; a
    reader thread hands the badge's replies to sim.ir_inject() when they arrive."""

    def __init__(self, port_name, sim, log):
        from transport import SerialTransport, open_bridge
        self.sim = sim
        self.tr = SerialTransport(open_bridge(port_name), 4800, transmit=True, log=log)
        self.q = queue.Queue()
        self._stop = False
        self._sent = []
        threading.Thread(target=self._tx, daemon=True).start()
        threading.Thread(target=self._rx, daemon=True).start()

    def on_ir(self, raw):
        self.q.put(bytes(raw))
        return []

    def _tx(self):
        while not self._stop:
            try:
                raw = self.q.get(timeout=0.1)
            except queue.Empty:
                continue
            self._sent = (self._sent + [raw])[-4:]
            self.tr.send(raw)

    def _rx(self):
        while not self._stop:
            frames, _ = self.tr.read(0.05)
            for f in frames:
                raw = f.encode()
                if raw in self._sent or f.badge_id == cc.VENDO_ID:
                    continue                        # our own echo
                self.sim.ir_inject(raw)

    def close(self):
        self._stop = True
        time.sleep(0.2)
        self.tr.close()


def make_model_socket(spec, keys):
    """model:0xID (firmware model) or evil:0xID:PLAN (proto/evil.py)."""
    kind, rest = spec.split(":", 1)
    if kind == "model":
        from proto.badge import Badge
        from proto import frame
        bid = int(rest, 0)
        b = Badge(bid, keys[bid])
        for i in range(1, 140):
            b.on_ir(frame.Frame(1, 0, i).encode())
        return b
    if kind == "evil":
        from proto.evil import EvilBadge
        bid, plan = rest.split(":") if ":" in rest else (rest, "0")
        bid = int(bid, 0)
        return EvilBadge(bid, keys[bid], plan=int(plan))
    raise SystemExit("unknown socket %r" % spec)


class Bench:
    def __init__(self, sim, socketed, out=print):
        self.sim, self.socketed, self.out = sim, socketed, out
        self.inserted = False
        self._display = None
        self._log_mark = 0
        self._whixr_mark = 0
        self._dispensed = 0

    def toggle(self):
        if self.inserted:
            self.sim.remove(wait=False)
            self.inserted = False
            self.out("-- badge out of the socket")
        else:
            self.sim.insert(self.socketed)
            self.inserted = True
            self.out("-- badge in the socket")

    def press(self, text):
        self.sim.press(text)
        self.out("-- keypad: %s" % text)

    def poll(self):
        """Print whatever changed: display, server log lines, dispenser, display-computer messages."""
        with self.sim.lock:
            raw = self.sim.ctrl.display_raw
            log_new = self.sim.log[self._log_mark:]
            self._log_mark = len(self.sim.log)
            wx = self.sim.whixr_rx[self._whixr_mark:]
            self._whixr_mark = len(self.sim.whixr_rx)
            disp = self.sim.ctrl.dispensed[self._dispensed:]
            self._dispensed = len(self.sim.ctrl.dispensed)
        if raw != self._display and raw:
            self._display = raw
            d = decode_display(raw)
            if d:
                self.out("[display] |%s|%s%s" % (d[0], "  (make another selection)" if d[1] else "",
                                                  "  (exact change)" if d[2] else ""))
        for line in log_new.splitlines():
            if line.strip():
                self.out("[server] " + line.rstrip())
        for row, col in disp:
            self.out("[DISPENSE] row %d col %d" % (row, col))
        i = wx.find(b"Disp:")
        while i >= 0 and len(wx) >= i + 6:
            if wx[i + 5] == 1 and len(wx) >= i + 144:
                body = wx[i + 6:i + 144]
                d = cc.unpack_dump(body[4:138])
                self.out("[display computer] badge 0x%02x%02x in: seen %d spent %d credits %d" % (
                    body[2], body[3], cc.seen_count(d["bitmap"]), d["spent"], cc.server_credits(d)))
            elif wx[i + 5] == 0:
                self.out("[display computer] badge out")
            i = wx.find(b"Disp:", i + 5)


def run_script(bench, script):
    for tok in script.split():
        if tok == "insert" and not bench.inserted or tok == "remove" and bench.inserted:
            bench.toggle()
        elif tok.startswith("press:"):
            bench.press(tok[6:])
        elif tok.startswith("wait:"):
            end = time.time() + float(tok[5:])
            while time.time() < end:
                bench.poll()
                time.sleep(0.05)
        bench.poll()


def run_interactive(bench):
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    keymap = {"\r": "Z", "\n": "Z"}
    try:
        esc = ""
        while bench.sim.alive():
            bench.poll()
            if not select.select([sys.stdin], [], [], 0.05)[0]:
                continue
            c = sys.stdin.read(1)
            if esc or c == "\x1b":
                esc += c
                if esc == "\x1b[A":
                    bench.press("U")
                    esc = ""
                elif len(esc) >= 3:
                    esc = ""
                continue
            if c == "\t":
                bench.toggle()
            elif c in keymap:
                bench.press(keymap[c])
            elif c.upper() in "0123456789ABCDEFGH":
                bench.press(c.upper())
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--socket", default="tigard", help="tigard, c9, model:0xID or evil:0xID:PLAN")
    ap.add_argument("--server", choices=("py", "perl"), default="py", help="py: the Python port (default); perl: the 2022 original")
    ap.add_argument("--flagged", action="store_true", help="the flag-controlled Perl copy (vendo_server_flags)")
    ap.add_argument("--script", help="scripted: insert remove press:CODE wait:SECONDS ...")
    ap.add_argument("--server-args", nargs=argparse.REMAINDER, default=[], help="passed to the server (implies --flagged for perl)")
    a = ap.parse_args(argv)

    from badgectl import DEFAULT_KEYFILE, load_keys
    keys = load_keys(DEFAULT_KEYFILE)
    if a.server == "py":
        from pysim import PySim
        sim = PySim(flags=a.server_args)
    elif a.flagged or a.server_args:
        sim = Sim(server=FLAGGED, server_args=a.server_args)
    else:
        sim = Sim()
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    log = open(os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_vendo_%s.log" % a.socket.replace(":", "-")), "a")
    sim.start()
    rows_before = len(sim.spending_rows())          # the copied 2022 database already has the event's sales
    socketed = make_model_socket(a.socket, keys) if ":" in a.socket else ChannelSocket(a.socket, sim, log)
    bench = Bench(sim, socketed)
    print("vending server (%s%s) running; socket: %s. Tab = insert/remove badge, Enter = Z, Ctrl-C quits." % (
        a.server, " flagged " + " ".join(a.server_args) if a.server_args else "", a.socket))
    try:
        if a.script:
            run_script(bench, a.script)
        else:
            run_interactive(bench)
    except KeyboardInterrupt:
        pass
    finally:
        rows = sim.spending_rows()[rows_before:]
        print("sales this session (id, item, cost): %s" % (rows or "none"))
        if hasattr(socketed, "close"):
            socketed.close()
        sim.stop()
        log.close()


if __name__ == "__main__":
    main()
