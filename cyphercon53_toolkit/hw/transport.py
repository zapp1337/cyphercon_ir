"""Transports for talking to real badges, and a stand-in that talks to the firmware model.

Real hardware path: PC --(4800 8N1 serial)--> HackIR bridge --(3000 baud on 38 kHz IR)--> badge.
The HackIR is a dumb byte pipe, so the same frames used in emulation go out unchanged.

Nothing in this module transmits unless the caller constructs a transport with transmit=True.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from proto import frame  # noqa: E402


class TransmitDisabled(Exception):
    pass


class Transport:
    transmit = False

    def send(self, raw):
        raise NotImplementedError

    def read(self, seconds):
        """Collect bytes for up to `seconds`; return list of decoded frame.Frame plus raw bytes."""
        raise NotImplementedError

    def close(self):
        pass

    # helper shared by both transports
    verify_echo = False     # real bridges hear their own frame; SerialTransport turns this on
    echo_retries = 2
    echo_backoff = 1.5      # seconds; the Tigard+HackIR channel's damaged-transmission spells last 1 to 2 s
    echo_failures = 0       # count of sends whose echo came back damaged or missing

    def exchange(self, raw, wait=1.2, want_types=None):
        """Send one frame, return frames heard afterwards (our own echo removed).

        With verify_echo, the frame counts as sent only if its echo came back intact. A missing or damaged echo
        means the frame went out damaged (measured on the Tigard+HackIR channel, 2026-12-17: periodic spells
        in which its transmissions carry solid carrier mid-frame, so the badge ignores them); it is sent again
        after echo_backoff seconds, up to echo_retries times. Resending is safe for spends too: a badge that did
        accept the first copy has a new once and refuses the second."""
        raw = bytes(raw)
        for attempt in range(self.echo_retries + 1 if self.verify_echo else 1):
            self.send(raw)
            frames, _ = self.read(wait, stop_on=want_types)
            others = [f for f in frames if f.encode() != raw]
            if not self.verify_echo or len(others) < len(frames) or others:
                return others        # echo intact, or a reply arrived anyway
            self.echo_failures += 1
            if getattr(self, "log", None):
                self.log.write("ECHO-BAD %.3f attempt %d; resending in %.1f s\n" % (time.time(), attempt, self.echo_backoff))
            time.sleep(self.echo_backoff)
        return []


BRIDGES = {
    # name: (USB VID, PID or None, serial-number prefix or None, which of the matching ports)
    "tigard": (0x0403, 0x6010, "TG", 0),     # Tigard FT2232H: interface A (port ending in 0) is the UART
    "c9": (0x2E8A, 0x0005, None, 0),         # Cyphercon 9 badge; open_bridge() pushes portable/c9/hackir_tiny.py into its RAM
}


def find_port(name="auto"):
    """Device path for a bridge name ("tigard", "c9"), a path (returned as is), or "auto": the Tigard if
    present, else the Cyphercon 9 badge, else the only USB serial port. None if nothing fits."""
    if name not in BRIDGES and name != "auto":
        return name
    from serial.tools import list_ports
    ports = list(list_ports.comports())

    def match(spec):
        vid, pid, ser, idx = spec
        hits = sorted(p.device for p in ports if p.vid == vid and (pid is None or p.pid == pid)
                      and (ser is None or (p.serial_number or "").startswith(ser)))
        return hits[idx] if len(hits) > idx else None

    if name != "auto":
        return match(BRIDGES[name])
    for spec in BRIDGES.values():
        hit = match(spec)
        if hit:
            return hit
    usb = [p.device for p in ports if p.vid is not None]
    return usb[0] if len(usb) == 1 else None


class SerialTransport(Transport):
    """HackIR (or any transparent IR<->serial bridge) on a serial port.

    guard: seconds to wait after the last frame heard from someone else before transmitting. Measured on
    badge 437 (2026-12-17, hw/runs/): requests sent less than 0.1 s after the badge's last frame were answered
    23/30, from 0.1 s to 1 s 24/24. The user's own figure is about 250 ms, which is the default."""

    def __init__(self, port, baud=4800, transmit=False, log=None, guard=0.25):
        try:
            import serial  # pyserial
        except ImportError:
            raise SystemExit("pyserial is not installed. In analysis/hw:  python3 -m venv .venv && "
                             ".venv/bin/pip install -r requirements.txt  (then run with .venv/bin/python3)")
        self.ser = serial.Serial(port, baud, timeout=0.05)
        self.transmit = transmit
        self.log = log
        self.verify_echo = True
        self.guard = guard
        self.last_heard = 0.0           # time of the last complete frame that was not our own echo
        self._sent = []                 # recent frames we sent, to tell echo from traffic
        self._buf = b""
        self.ser.reset_input_buffer()

    def send(self, raw):
        if not self.transmit:
            raise TransmitDisabled("refusing to transmit without --transmit")
        raw = bytes(raw)
        wait = self.last_heard + self.guard - time.time()
        if wait > 0:
            time.sleep(wait)
        self._sent = (self._sent + [raw])[-8:]
        self.ser.write(raw)
        self.ser.flush()
        if self.log:
            self.log.write("TX %.3f %s\n" % (time.time(), raw.hex()))
            self.log.flush()
        # 3000 baud on the IR side: 10 bits per byte. Let the bridge drain before anything else is queued.
        time.sleep(len(raw) * 10 / 3000.0 + 0.01)

    def read(self, seconds, stop_on=None):
        end = time.time() + seconds
        raw_all = b""
        frames = []
        while time.time() < end:
            chunk = self.ser.read(256)
            if chunk:
                raw_all += chunk
                if self.log:
                    self.log.write("RAW %.3f %s\n" % (time.time(), chunk.hex()))   # every byte, frame or not
                self._buf += chunk
                got, self._buf = frame.split_stream(self._buf)
                for f in got:
                    enc = f.encode()
                    if enc in self._sent:
                        self._sent.remove(enc)          # our own echo
                    else:
                        self.last_heard = time.time()
                    if self.log:
                        self.log.write("RX %.3f %s\n" % (time.time(), enc.hex()))
                        self.log.flush()
                frames += got
                if stop_on and any(f.type in stop_on for f in got):
                    break
        return frames, raw_all

    def close(self):
        self.ser.close()


class ModelTransport(Transport):
    """No hardware: frames go to one or more proto.badge.Badge objects. Used by --simulate and the tests."""

    def __init__(self, badges, transmit=True, echo=True):
        self.badges = list(badges)
        self.transmit = transmit
        self.echo = echo            # a HackIR hears its own IR, so model that
        self._pending = []
        self.sent = []

    def send(self, raw):
        if not self.transmit:
            raise TransmitDisabled("refusing to transmit without --transmit")
        raw = bytes(raw)
        self.sent.append(raw)
        if self.echo:
            self._pending.append(raw)
        for b in self.badges:
            for r in b.on_ir(raw) or []:
                self._pending.append(bytes(r))

    def read(self, seconds, stop_on=None):
        raws, self._pending = self._pending, []
        frames = []
        for r in raws:
            try:
                frames.append(frame.decode(r))
            except ValueError:
                pass                    # raw bytes such as the 20 x 0x00 resync: echoed, but not a frame
        return frames, b"".join(raws)


MPREMOTE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv", "bin", "mpremote")
# The bridge the PC pushes into the badge's RAM each time (nothing is written to its flash).
C9_BRIDGE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portable", "c9", "hackir_tiny.py")


def ensure_c9_bridge(port, log=print):
    """Make sure the Cyphercon 9 badge on `port` is running a bridge; if not, push portable/c9/hackir_tiny.py into its
    RAM (mpremote run --no-follow) so the flash stays stock. Starts it if the badge
    is at the MicroPython prompt or running its stock firmware. Call before anything transmits: the probe puts
    three bytes (03 03 0D) on IR if the bridge is running (harmless, not a frame). Returns the bridge's last exit note when it had to restart it."""
    import subprocess
    import serial
    s = serial.Serial(port, 115200, timeout=0.05)
    s.reset_input_buffer()
    s.write(b"\x03\x03\r")      # stock firmware or REPL: interrupted, prompt shown. Bridge: 3 junk bytes on IR
    time.sleep(0.5)
    got = s.read(512)
    s.close()
    if b">>>" not in got:
        return None                                  # bridge running (it echoed or stayed silent)
    note = subprocess.run([MPREMOTE, "connect", port, "exec",
                           "import os\ntry:\n print(open('hackir_exit.txt').read())\nexcept OSError:\n print('no exit note')"],
                          capture_output=True, text=True, timeout=20).stdout.strip()
    log("c9 bridge was not running (last exit: %s); starting it from RAM" % note)
    subprocess.run([MPREMOTE, "connect", port, "run", "--no-follow", C9_BRIDGE], capture_output=True, text=True, timeout=20)
    time.sleep(1.5)                                  # the bridge discards host bytes for its first second
    return note


def open_bridge(name):
    """Device path for a bridge name, with the C9 bridge started if needed."""
    port = find_port(name)
    if port and (name == "c9" or "usbmodem" in port):
        ensure_c9_bridge(port)
    return port
