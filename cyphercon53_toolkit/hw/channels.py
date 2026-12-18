"""Two IR channels to one badge: the Tigard + HackIR and the Cyphercon 9 badge bridge (portable/c9/hackir_bridge.py).

Rules of the bench:
  * exactly one channel transmits; the other is opened receive-only (transmit=False), so the code cannot make
    both transmit at once;
  * every channel receives all the time; a Monitor records what each one hears, timestamped, frame by frame.

    with Channels(tx="tigard", names=("tigard", "c9")) as ch:
        ctl = badgectl.Ctl(ch.tx, keys)          # any existing tool drives ch.tx as a normal transport
        ...
        report = ch.agreement()                  # did the other channel hear the same frames, byte for byte?
"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "portable"))
sys.path.insert(0, HERE)

import cyphercon53 as cc  # noqa: E402
from proto import frame as pframe  # noqa: E402
from transport import SerialTransport, Transport, open_bridge  # noqa: E402


class Monitor:
    """Receive-only reader on its own serial port: [(time, raw frame)] of everything heard."""

    def __init__(self, name, port, log):
        import serial
        self.name, self.log = name, log
        self.ser = serial.Serial(port, 4800, timeout=0.01)
        self.ser.reset_input_buffer()
        self.frames = []
        self._p = cc.Parser()
        self._stop = False
        self._th = threading.Thread(target=self._run, daemon=True)
        self._th.start()

    def _run(self):
        while not self._stop:
            c = self.ser.read(512)
            if not c:
                continue
            t = time.time()
            self.log.write("MON %s RAW %.4f %s\n" % (self.name, t, c.hex()))
            for f in self._p.feed(c):
                self.frames.append((t, bytes(f)))

    def close(self):
        self._stop = True
        self._th.join()
        self.ser.close()


class Diversity(Transport):
    """One channel transmits; replies are taken from whichever channel heard them intact.

    Measured 2026-12-17: the HackIR misreads some 0x00 bytes of the badge's 145-byte dumps as 0x80 (mid-bit
    sampling of carrier bursts its receiver shortens), so it can lose a dump the Cyphercon 9 bridge heard
    perfectly, and the other way round. With both listening a frame is lost only if both miss it."""

    def __init__(self, tx, monitors):
        self.tx, self.monitors = tx, monitors
        self.transmit = True
        self.verify_echo = True
        self.log = tx.log
        self._seen = {m.name: 0 for m in monitors}
        self._recent = []                 # (time, raw) returned lately, to drop the second copy of a frame

    def send(self, raw):
        self.tx.send(raw)

    def _fresh(self, raw, t):
        self._recent = [(t2, r) for t2, r in self._recent if t - t2 < 1.0]
        if any(r == raw for _, r in self._recent):
            return False
        self._recent.append((t, raw))
        return True

    def read(self, seconds, stop_on=None):
        end = time.time() + seconds
        out = []
        while True:
            frames, _ = self.tx.read(0.05)
            for f in frames:
                if self._fresh(f.encode(), time.time()):
                    out.append(f)
            for m in self.monitors:
                new = m.frames[self._seen[m.name]:]
                self._seen[m.name] += len(new)
                for t, raw in new:
                    if self._fresh(raw, t):
                        out.append(pframe.decode(raw))
                        self.log.write("RX-%s %.3f %s\n" % (m.name, t, raw.hex()))
            if stop_on and any(f.type in stop_on for f in out):
                break
            if time.time() >= end:
                break
        return out, b""



class Channels:
    def __init__(self, tx, names=("tigard", "c9"), log_path=None, guard=0.25):
        os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
        self.log_path = log_path or os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_channels_tx-%s.log" % tx)
        self.log = open(self.log_path, "a")
        self.tx_name = tx
        ports = {n: open_bridge(n) for n in names}       # all bridges checked before anything transmits
        self.tx = SerialTransport(ports[tx], 4800, transmit=True, log=self.log, guard=guard)
        self.monitors = [Monitor(n, ports[n], self.log) for n in names if n != tx]
        self.both = Diversity(self.tx, self.monitors)      # transmit on tx, receive on every channel

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def close(self):
        for m in self.monitors:
            m.close()
        self.tx.close()
        self.log.close()

    def agreement(self, since=0.0, window=0.5):
        """For every frame the transmitting channel heard (its echo and the badge's replies), did each monitor
        hear the identical bytes within `window` seconds? {monitor: {heard, matched, missing: [hex...]}}"""
        tx_frames = []
        for line in open(self.log_path):
            p = line.split()
            if len(p) >= 3 and p[0] == "RX" and float(p[1]) >= since:
                tx_frames.append((float(p[1]), bytes.fromhex(p[2])))
        out = {}
        for m in self.monitors:
            missing = []
            for t, f in tx_frames:
                if not any(abs(t2 - t) <= window and f2 == f for t2, f2 in m.frames):
                    missing.append(f.hex())
            extra = [f.hex() for t2, f in m.frames if t2 >= since and not any(abs(t2 - t) <= window and f == f1 for t, f1 in tx_frames)]
            out[m.name] = {"tx_heard": len(tx_frames), "matched": len(tx_frames) - len(missing), "missing": missing,
                           "monitor_only": extra}
        return out
