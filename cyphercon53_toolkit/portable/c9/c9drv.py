# c9drv.py - the hardware-independent halves of the Cyphercon 9 badge drivers.
#
# Nothing in here imports machine or rp2. c9hw.py (the real badge) and c9fake.py (tests) hand these classes
# the pins, the SPI write and the UART; the logic that can go wrong (debounce, echo removal, glyph placement)
# is therefore the same code on the badge and under test.
#
# Runs on MicroPython and CPython.

B_RED, B_S1U, B_S1D, B_S1P, B_S2U, B_S2D, B_S2P = 0, 1, 2, 3, 4, 5, 6
N_BUTTONS = 7
E_PRESS, E_RELEASE, E_REPEAT, E_LONG = 0x00, 0x10, 0x20, 0x30      # event = button | kind


class Buttons:
    """Debounce, auto-repeat and long-press for the seven inputs.

    read_raw() returns a bit mask of the buttons that are down right now (bit n = button n).
    poll() returns the events since the last call as a list of ints: button | kind.
    A button that is already down when this object is created (the launcher's hold-at-power-up) produces no
    events until it has been released once.
    """

    DEBOUNCE_MS = 25
    REPEAT_AFTER_MS = 500
    REPEAT_MS = 120
    LONG_MS = 1000
    WATCH_GAP_MS = 50        # two polls further apart than this break a watched hold (watched_ms)

    def __init__(self, read_raw, ticks_ms, ticks_diff):
        self._read, self._now, self._diff = read_raw, ticks_ms, ticks_diff
        raw = read_raw()
        t = ticks_ms()
        self.state = raw                    # debounced
        self._muted = raw
        self._cand = raw                    # last raw level, per bit
        self._since = [t] * N_BUTTONS       # when the raw level last changed
        self._down = [t] * N_BUTTONS        # when the debounced press began
        self._rep = [t] * N_BUTTONS
        self._long = 0
        self._last = t                      # when poll() last looked
        self._seen = 0                      # the raw levels it saw then
        self._first = [t] * N_BUTTONS       # first poll of the unbroken run of polls that saw the button down

    def poll(self):
        ev = []
        raw = self._read()
        now = self._now()
        # a watched hold starts again when the button was not down at the last poll, or nobody looked for a while
        fresh = raw if self._diff(now, self._last) > self.WATCH_GAP_MS else raw & ~self._seen
        self._last = now
        self._seen = raw
        for i in range(N_BUTTONS):
            bit = 1 << i
            r = raw & bit
            if fresh & bit:
                self._first[i] = now
            if r != (self._cand & bit):
                self._cand ^= bit
                self._since[i] = now
            elif r != (self.state & bit):
                if self._diff(now, self._since[i]) >= self.DEBOUNCE_MS:
                    self.state ^= bit
                    if r:
                        self._down[i] = self._rep[i] = now
                        self._long &= ~bit
                        ev.append(i | E_PRESS)
                    elif self._muted & bit:
                        self._muted &= ~bit
                    else:
                        ev.append(i | E_RELEASE)
            elif r and not (self._muted & bit):
                held = self._diff(now, self._down[i])
                if held >= self.LONG_MS and not (self._long & bit):
                    self._long |= bit
                    ev.append(i | E_LONG)
                if held >= self.REPEAT_AFTER_MS and self._diff(now, self._rep[i]) >= self.REPEAT_MS:
                    self._rep[i] = now
                    ev.append(i | E_REPEAT)
        return ev

    def held_ms(self, i):
        """How long button i has been (debounced) down; 0 if it is up."""
        bit = 1 << i
        if self.state & bit and not self._muted & bit:
            return self._diff(self._now(), self._down[i])
        return 0

    def watched_ms(self, i):
        """How long button i has been SEEN down without a break, for decisions that must not be guessed.

        Counts only what poll() observed: the raw level was down at every poll, no two of those polls were
        more than WATCH_GAP_MS apart, and the count ends at the last poll, not at "now". Time during which
        nobody looked (a blocked main loop) is never counted: after such a gap the count starts again.
        0 if the button is up, muted, or not yet debounced.
        """
        bit = 1 << i
        if self._seen & self.state & bit and not self._muted & bit:
            return self._diff(self._last, self._first[i])
        return 0

    def down(self, i):
        """The raw level of button i at this very moment (no debounce, no history)."""
        return bool(self._read() & (1 << i))


class IRLink:
    """Byte transport over the badge's IR UART, with the badge's own echo taken out.

    uart needs write(bytes), read(n) -> bytes or None without blocking, and optionally flush() and any().
    If the UART has any() (the number of bytes waiting), read() is only ever asked for that many: MicroPython's
    rp2 UART.read(n) is believed to wait for the bytes it does not have yet (see c9hw.py), any() never does.
    The IR receiver sees the badge's own LED, so every transmitted byte normally comes straight back. write()
    blocks until the frame has left, then waits a short while for that echo and drops it. The bytes are only
    dropped once the whole written frame has been matched; if the echo is missing, short or damaged, whatever
    was held back is released as ordinary received data, so a link without echo works the same.

    This object has the two methods cyphercon53 wants from a transport: write(data) and read(timeout_ms).
    stale() hands over what had been received by the time the last written frame had left the LED: those
    bytes cannot be an answer to that frame.
    """

    ECHO_WAIT_MS = 20        # the RP2040 UART can sit on the last 1-3 received bytes for 32 bit times (10.7 ms)
    MAX_IN = 2048

    def __init__(self, uart, ticks_ms, ticks_diff, sleep_ms):
        self.u = uart
        self._now, self._diff, self._sleep = ticks_ms, ticks_diff, sleep_ms
        self._flush = getattr(uart, "flush", None)
        self._any = getattr(uart, "any", None)
        self._in = bytearray()
        self._mark = 0           # how many bytes at the head of _in arrived before the last written frame had left
        self._echo = None
        self._held = 0
        self.tx_frames = 0       # writes ever made
        self.tx_bytes = 0
        self.echo_ok = 0         # writes whose echo was seen and removed
        self.echo_miss = 0       # writes whose echo did not arrive (complete)

    def _pump(self):
        if self._any is None:
            chunk = self.u.read(256)
        else:
            n = self._any()
            chunk = self.u.read(n if n < 256 else 256) if n else None
        if not chunk:
            return 0
        e = self._echo
        if e is None:
            self._in += chunk
        else:
            h = self._held
            buf = self._in
            for b in chunk:
                if e is not None:
                    if b == e[h]:
                        h += 1
                        if h == len(e):
                            e = None
                            self.echo_ok += 1
                        continue
                    if h:                           # a partial match was something else after all
                        buf += e[:h]
                        h = 1 if b == e[0] else 0
                        if h:
                            continue
                buf.append(b)
            self._echo, self._held = e, h
        if len(self._in) > self.MAX_IN:
            self._in = self._in[-self.MAX_IN:]
            self._mark = 0
        return len(chunk)

    def write(self, data):
        self._pump()                                # what arrived before we started is not echo
        data = bytes(data)
        t0 = self._now()
        self._echo, self._held = data, 0
        self.u.write(data)
        self.tx_frames += 1
        self.tx_bytes += len(data)
        if self._flush:
            self._flush()
        air = (len(data) * 10 + 2) // 3             # ms at 3000 baud, 10 bits a byte
        mark = -1
        while True:
            self._pump()
            d = self._diff(self._now(), t0)
            if mark < 0 and d >= air:               # the frame has left: what is here now came before that
                mark = len(self._in)
            if (self._echo is None and d >= air) or d >= air + self.ECHO_WAIT_MS:
                break
            self._sleep(1)
        self._mark = mark
        if self._echo is not None:
            if self._held:
                self._in += self._echo[:self._held]
            self._echo = None
            self.echo_miss += 1

    def read(self, timeout_ms=0):
        """Whatever has arrived (own echo excluded); waits up to timeout_ms for the first byte."""
        t0 = self._now()
        while True:
            self._pump()
            if self._in:
                out = bytes(self._in)
                self._in = bytearray()
                self._mark = 0
                return out
            if self._diff(self._now(), t0) >= timeout_ms:
                return b""
            self._sleep(1)

    def stale(self):
        """The bytes that had arrived when the frame last written had left the LED; they are taken out.

        Whatever read() returns after this arrived later. Call it straight after write()."""
        n = self._mark
        self._mark = 0
        if n <= 0:
            return b""
        out = bytes(self._in[:n])
        self._in = self._in[n:]
        return out


class TextLCD:
    """Two rows of 16 characters plus a 6-pixel strip on the 132x32 display.

    The frame buffer is the panel's layout: 4 pages of 132 columns, one byte per column, bit 0 at the top.
        y 0..5    strip (page 0, bits 0..5)
        y 7..19   top text row, 13 pixel rows of each glyph
        y 20..31  bottom text row, 12 pixel rows of each glyph
    which is where the stock firmware puts them. font is 96 glyphs x 16 bytes (characters 32..127): eight
    columns, each a low byte and a high byte, bit 0 at the top.
    flush_page(fb, page, x0, x1) must send fb[page*132+x0 .. page*132+x1] to the panel at that position.
    """

    W = 132

    def __init__(self, font, flush_page):
        self.font = font
        self._send = flush_page
        self.fb = bytearray(4 * self.W)
        self._cur = [bytearray(b" " * 16), bytearray(b" " * 16)]
        self._lo = [self.W] * 4
        self._hi = [-1] * 4

    def _touch(self, page, x0, x1):
        if x0 < self._lo[page]:
            self._lo[page] = x0
        if x1 > self._hi[page]:
            self._hi[page] = x1

    def _glyph(self, row, col, ch):
        o = (ch - 32) * 16
        f, fb = self.font, self.fb
        x = col * 8
        if row == 0:
            for c in range(8):
                v = f[o] | (f[o + 1] << 8)
                o += 2
                fb[x] = (fb[x] & 0x7F) | ((v & 1) << 7)
                fb[132 + x] = (v >> 1) & 0xFF
                fb[264 + x] = (fb[264 + x] & 0xF0) | ((v >> 9) & 0x0F)
                x += 1
            self._touch(0, x - 8, x - 1)
            self._touch(1, x - 8, x - 1)
        else:
            for c in range(8):
                v = f[o] | (f[o + 1] << 8)
                o += 2
                fb[264 + x] = (fb[264 + x] & 0x0F) | ((v & 0x0F) << 4)
                fb[396 + x] = (v >> 4) & 0xFF
                x += 1
            self._touch(3, x - 8, x - 1)
        self._touch(2, x - 8, x - 1)

    def show(self, top, bottom):
        """Draw both rows; only characters that changed are redrawn. Call flush() afterwards."""
        for row in (0, 1):
            s = bottom if row else top
            cur = self._cur[row]
            n = len(s)
            for col in range(16):
                ch = ord(s[col]) if col < n else 32
                if ch < 32 or ch > 127:
                    ch = 63                         # not in the font: a question mark
                if cur[col] != ch:
                    cur[col] = ch
                    self._glyph(row, col, ch)

    def strip(self, sel, n, flag):
        """The strip: n small boxes with box sel filled, and a diamond at the right edge when flag is set."""
        fb = self.fb
        for i in range(16):
            x = i * 8
            for c in range(6):
                if i < n:
                    p = 0x3F if (c == 0 or c == 5 or i == sel) else 0x21
                elif i == 15 and flag:
                    p = (0x0C, 0x1E, 0x3F, 0x3F, 0x1E, 0x0C)[c]
                else:
                    p = 0
                v = (fb[x + c] & 0xC0) | p
                if fb[x + c] != v:
                    fb[x + c] = v
                    self._touch(0, x + c, x + c)

    def rows(self):
        """The two rows as currently drawn, as strings."""
        return bytes(self._cur[0]).decode(), bytes(self._cur[1]).decode()

    def flush(self):
        for page in range(4):
            if self._hi[page] >= self._lo[page]:
                self._send(self.fb, page, self._lo[page], self._hi[page])
                self._lo[page] = self.W
                self._hi[page] = -1
