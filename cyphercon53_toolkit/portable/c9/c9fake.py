# c9fake.py - a stand-in for c9hw.HW with no hardware: same attributes, simulated pins, panel and IR air.
#
# Used by tests/test_c9_app.py (CPython) and mp_heap_run.py (unix MicroPython). Not copied to the badge.
#
# Time is virtual: sleep_ms() advances a counter, so a 100-second farm run costs no real time.
# The IR side is modelled at byte level:
#   * a written byte is on the air for 3.333 ms (3000 baud, 10 bits); flush() returns when the frame has left;
#   * with echo=True every written byte comes back into the receiver while it is being sent;
#   * received bytes reach read() the way the RP2040 UART hands them over in the worst case: in groups of
#     four, the last one to three bytes of a burst only 10.7 ms (32 bit times) after the burst ended;
#   * the receive buffer holds rxbuf bytes; more than that between two reads is lost and counted in overruns;
#   * any() says how many bytes read() would return now; read() itself never waits (a model of the UART whose
#     read() does wait for missing bytes is Rp2Uart in tests/test_c9_app.py);
#   * a Peer answers 25 ms after the end of a frame, one byte per 3.333 ms;
#   * page_ms makes every page written to the panel take that long, during which nothing reads the UART.
# Not modelled: collisions (two transmitters at once), bit errors, range, the carrier itself.

import cyphercon53 as cc
from c9drv import Buttons, IRLink, TextLCD

BYTE_US = 3333
FIFO_LAG_US = 10700
REPLY_DELAY_US = 25000


class Clock:
    def __init__(self, start_ms=5000):
        self.us = start_ms * 1000
        self.on_sleep = None             # called after every sleep (the heap runner samples memory here)

    def ticks_ms(self):
        return self.us // 1000

    def ticks_diff(self, a, b):
        return a - b

    def sleep_ms(self, n):
        self.us += n * 1000
        if self.on_sleep:
            self.on_sleep()


class FakeUart:
    def __init__(self, clock, echo=True, rxbuf=1024, fifo_lag=True):
        self.clock = clock
        self.echo = echo
        self.rxbuf = rxbuf
        self.fifo_lag = fifo_lag
        self.peers = []
        self.keep_log = True
        self.tx_log = []                 # every write, as bytes (only while keep_log is set)
        self.tx_count = 0
        self.tx_bytes = 0
        self.busy_until = 0
        self.overruns = 0
        self._rx = []                    # (time available in us, bytes), in time order
        self._inject_until = 0

    # ---- the air
    def arrive(self, data, t_start):
        """Bytes that start arriving at the receiver at t_start (us). Returns when the last one has arrived."""
        data = bytes(data)
        n = len(data)
        end = t_start + n * BYTE_US
        rx = self._rx
        prev = rx[-1][0] if rx else 0
        unsorted = False
        i = 0
        while i < n:
            j = min(i + 4, n)
            if self.fifo_lag and j - i < 4:
                t = end + FIFO_LAG_US
            else:
                t = t_start + j * BYTE_US
            if t < prev:
                unsorted = True
            prev = t
            rx.append((t, data[i:j]))
            i = j
        if unsorted:
            rx.sort(key=lambda g: g[0])
        return end

    def inject(self, data):
        """A frame from somebody else, starting now, or when the previous injected frame has ended."""
        self._inject_until = self.arrive(data, max(self.clock.us, self.busy_until, self._inject_until))
        return self._inject_until

    # ---- what machine.UART offers
    def write(self, data):
        data = bytes(data)
        start = max(self.clock.us, self.busy_until)
        end = start + len(data) * BYTE_US
        self.busy_until = end
        self.tx_count += 1
        self.tx_bytes += len(data)
        if self.keep_log:
            self.tx_log.append(data)
        if self.echo:
            self.arrive(data, start)
        for p in self.peers:
            p.heard(data, end, self)

    def flush(self):
        if self.busy_until > self.clock.us:
            self.clock.us = self.busy_until
            if self.clock.on_sleep:
                self.clock.on_sleep()

    def any(self):
        now = self.clock.us
        size = 0
        for g in self._rx:
            if g[0] > now:
                break
            size += len(g[1])
        return size if size < self.rxbuf else self.rxbuf

    def read(self, n):
        now = self.clock.us
        rx = self._rx
        k = 0
        size = 0
        while k < len(rx) and rx[k][0] <= now:
            size += len(rx[k][1])
            k += 1
        if k == 0:
            return None
        out = b""
        for g in rx[:k]:
            out += g[1]
        self._rx = rx[k:]
        if size > self.rxbuf:                        # the ring buffer was full: the newest bytes never got in
            self.overruns += size - self.rxbuf
            out = out[:self.rxbuf]
        if len(out) > n:
            self._rx.insert(0, (now, out[n:]))
            out = out[:n]
        return out


class Peer:
    """Something on the other side of the IR link: any object with on_ir(raw) or on_frame(raw) -> reply frames.

    It hears whole frames (through its own cc.Parser) and answers delay_us after the frame ended.
    An exception named BadgeHung from the device (the firmware model's "locked up") is recorded in .hung.
    """

    def __init__(self, device, delay_us=REPLY_DELAY_US):
        self.device = device
        self.delay_us = delay_us
        self._on = getattr(device, "on_frame", None) or device.on_ir
        self.parser = cc.Parser()
        self.free_at = 0
        self.heard_frames = 0
        self.hung = False

    def heard(self, data, t_end, uart):
        for raw in self.parser.feed(data):
            self.heard_frames += 1
            try:
                replies = self._on(raw) or []
            except Exception as e:
                if e.__class__.__name__ != "BadgeHung":
                    raise
                self.hung = True
                replies = []
            t = max(t_end, self.free_at) + self.delay_us
            for r in replies:
                t = uart.arrive(r, t)
            if replies:
                self.free_at = t


class FakeHW:
    def __init__(self, root, font_path, echo=True, rxbuf=1024, fifo_lag=True, page_ms=0):
        self.root = root                             # folder that plays the badge's flash file system
        self.page_ms = page_ms                       # time one page write to the panel takes (4 pages a redraw)
        self.clock = Clock()
        self.ticks_ms = self.clock.ticks_ms
        self.ticks_diff = self.clock.ticks_diff
        self.sleep_ms = self.clock.sleep_ms
        self.uart = FakeUart(self.clock, echo, rxbuf, fifo_lag)
        self.ir = IRLink(self.uart, self.ticks_ms, self.ticks_diff, self.sleep_ms)
        self.down = 0                                # bit n set = button n held (c9drv.B_*)
        self.buttons = Buttons(self._read_buttons, self.ticks_ms, self.ticks_diff)
        f = open(font_path, "rb")
        self.font = f.read()
        f.close()
        self.panel = bytearray(528)                  # what the display's memory holds
        self.flushes = 0
        self.lcd = TextLCD(self.font, self._flush_page)
        self.leds = [0] * 7
        self.vib_ms = 0

    def _read_buttons(self):
        return self.down

    def open(self, name, mode="r"):
        return open(self.root + "/" + name, mode)

    def led(self, i, on):
        self.leds[i] = 1 if on else 0

    def vibrate(self, ms):
        self.vib_ms += ms
        self.clock.sleep_ms(ms)

    def _flush_page(self, fb, page, x0, x1):
        o = page * 132
        self.panel[o + x0:o + x1 + 1] = fb[o + x0:o + x1 + 1]
        self.flushes += 1
        if self.page_ms:
            self.clock.sleep_ms(self.page_ms)

    # ---- reading the panel back
    def _cell(self, row, col):
        """The 8 column values of one character cell as the panel shows them (13 or 12 bits each)."""
        p = self.panel
        out = []
        for x in range(col * 8, col * 8 + 8):
            if row == 0:
                out.append((p[x] >> 7) | (p[132 + x] << 1) | ((p[264 + x] & 0x0F) << 9))
            else:
                out.append((p[264 + x] >> 4) | (p[396 + x] << 4))
        return out

    def panel_shows(self, top, bottom):
        """True if the pixels on the panel are exactly these two rows of text in the badge font."""
        f = self.font
        for row in (0, 1):
            s = bottom if row else top
            mask = 0x0FFF if row else 0x1FFF
            for col in range(16):
                ch = ord(s[col]) if col < len(s) else 32
                o = (ch - 32) * 16
                want = [(f[o + 2 * c] | (f[o + 2 * c + 1] << 8)) & mask for c in range(8)]
                if self._cell(row, col) != want:
                    return False
        return True

    def strip_boxes(self):
        """The strip decoded: (index of the filled box, number of boxes, flag shown)."""
        p = self.panel
        n = 0
        sel = None
        for i in range(15):
            if (p[i * 8] & 0x3F) == 0x3F and (p[i * 8 + 5] & 0x3F) == 0x3F:
                n += 1
                if (p[i * 8 + 2] & 0x3F) == 0x3F:
                    sel = i
        return sel, n, (p[122] & 0x3F) == 0x3F


class Driver:
    """Fingers for a FakeHW: holds buttons down and runs the app's loop in virtual time."""

    STEP_MS = 5

    def __init__(self, hw, app):
        self.hw, self.app = hw, app

    def run(self, ms):
        end = self.hw.clock.us + ms * 1000
        while self.hw.clock.us < end:
            self.app.step()
            self.hw.clock.sleep_ms(self.STEP_MS)

    def until(self, pred, ms):
        end = self.hw.clock.us + ms * 1000
        while self.hw.clock.us < end:
            if pred():
                return True
            self.app.step()
            self.hw.clock.sleep_ms(self.STEP_MS)
        return pred()

    def hold(self, button, ms):
        self.hw.down |= 1 << button
        self.run(ms)
        self.hw.down &= ~(1 << button)
        self.run(60)

    def tap(self, button, times=1):
        for _ in range(times):
            self.hold(button, 80)

    def rows(self):
        """The two rows the app shows, without the blinking cursor."""
        return self.app.text()
