# cyphercon53.py - Cyphercon 5.3 (2022) badge / vending-machine protocol, one file, no dependencies.
#
# Runs unchanged on CPython 3, MicroPython and CircuitPython. Nothing in here touches hardware:
# you give it a "transport" with two methods and it does the rest.
#
#     class MyTransport:
#         def write(self, data): ...        # send these bytes over IR (3000 baud 8N1 on ~38 kHz, carrier on = 0)
#         def read(self, timeout_ms): ...   # return whatever bytes arrived (may be b""), waiting at most timeout_ms
#
# Three things you can be:
#
#     Badge(my_id, key)          a well-behaved badge (follows the 2022 firmware's rules)
#     EvilBadge(my_id, key)      a device for the vending socket that reports whatever suits it
#     Vendo(transport, keys)     a vending machine: scan a badge, sell it something
#
# Badge and EvilBadge are passive:  for reply in badge.on_frame(frame_bytes): transport.write(reply)
# or simply                         serve(badge, transport)
#
# Byte-level details are in PROTOCOL.md. Test vectors: vectors/protocol_vectors.json.

try:
    import os
    _urandom = os.urandom
except (ImportError, AttributeError):          # very small builds
    import random

    def _urandom(n):
        return bytes([random.getrandbits(8) for _ in range(n)])

try:
    import time
    if hasattr(time, "ticks_ms"):               # MicroPython
        _now_ms = time.ticks_ms
        _diff_ms = time.ticks_diff
    else:                                       # CPython, CircuitPython
        def _now_ms():
            return int(time.monotonic() * 1000)

        def _diff_ms(a, b):
            return a - b
except ImportError:
    time = None

HEADER = b"Smash?"
VENDO_ID = 0x02FF
START_BUTTON_ID = 0x02FE
RESET_ID = 0xADBE
RESET_DATA = b"\xef\x29\xd6\xa2"

T_PING, T_DUMP_REQ, T_DUMP, T_SPEND, T_CONFIRM, T_HYRON = 0x00, 0x01, 0x02, 0x03, 0x04, 0x05
T_QUEST_START, T_FOOD_REQ, T_FOOD_OK, T_CLEAR_EGG, T_UBER, T_QUEST_DONE, T_MINE, T_RESET = 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0xDE

# data bytes that follow status/type/id, by type
DATA_LEN = {0x00: 0, 0x01: 0, 0x02: 134, 0x03: 10, 0x04: 10, 0x05: 2, 0x06: 2, 0x07: 3, 0x08: 1, 0x09: 4,
            0x0A: 2, 0x0B: 2, 0x0C: 0, 0xDE: 4}
BADGE_ACCEPTS = (0x00, 0x01, 0x03, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x0B, 0x0C, 0xDE)   # a badge drops 02, 04, 08

ST_CON_START, ST_SICK = 0x01, 0x02
F_CON_START, F_PINK_EYE, F_CURED, F_EGG, F_QUEST_START, F_QUEST_DONE, F_UBER, F_DEAD = 1, 2, 4, 8, 16, 32, 64, 128
MODE_DEAD, MODE_SLEEP, MODE_ACTIVE, MODE_HYPER = 0, 1, 2, 3


# ---------------------------------------------------------------------------------------------- frames
def build(status, ftype, sender_id, data=b""):
    """One complete frame, checksum included."""
    body = HEADER + bytes([status & 0xFF, ftype & 0xFF, (sender_id >> 8) & 0xFF, sender_id & 0xFF]) + bytes(data)
    return body + bytes([(-sum(body)) & 0xFF])


def parse(raw):
    """(status, type, sender_id, data) for one complete frame, or None if it is not valid."""
    raw = bytes(raw)
    if len(raw) < 11 or raw[0:6] != HEADER or sum(raw) & 0xFF:
        return None
    n = DATA_LEN.get(raw[7])
    if n is None or len(raw) != 11 + n:
        return None
    return raw[6], raw[7], (raw[8] << 8) | raw[9], raw[10:-1]


class Parser:
    """Turns a byte stream into frames. feed() returns a list of raw frames (bytes) completed by this chunk.

    Frames with an unknown type or a wrong checksum are skipped and the search resumes one byte later.
    """

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += bytes(data)
        out = []
        while True:
            i = self.buf.find(HEADER)
            if i < 0:
                self.buf = self.buf[-5:]            # keep a possible partial header
                return out
            if len(self.buf) < i + 8:
                self.buf = self.buf[i:]
                return out
            n = DATA_LEN.get(self.buf[i + 7])
            if n is None:
                self.buf = self.buf[i + 1:]
                continue
            end = i + 11 + n
            if len(self.buf) < end:
                self.buf = self.buf[i:]
                return out
            raw = self.buf[i:end]
            if sum(raw) & 0xFF == 0:
                out.append(raw)
                self.buf = self.buf[end:]
            else:
                self.buf = self.buf[i + 1:]


def reset_frame():
    return build(0, T_RESET, RESET_ID, RESET_DATA)


# ---------------------------------------------------------------------------------------------- IR timing
# On air a frame is plain UART: 3000 baud, 8 data bits LSB first, no parity, one stop bit, on a ~38 kHz carrier.
# Carrier ON ("mark") is logic 0, so the start bit and every 0 bit light the LED; idle and 1 bits are dark.
# A demodulating receiver (TSOP style) pulls its output low while it sees carrier, so its output pin can be fed
# straight into a UART RX at 3000 baud. For transmitters that take mark/space lists (ESP32 RMT, CircuitPython
# pulseio.PulseOut, Linux lirc, Flipper raw files) use these two helpers.
BIT_US = 333


def to_pulses(data, bit_us=BIT_US):
    """Bytes -> [mark, space, mark, ...] durations in microseconds, starting with a mark."""
    levels = []                                  # 0 = mark (carrier on), 1 = space
    for b in data:
        levels.append(0)
        for i in range(8):
            levels.append((b >> i) & 1)
        levels.append(1)
    out = []
    run, cur = 0, 0
    for lv in levels:
        if lv == cur:
            run += 1
        else:
            out.append(run * bit_us)
            run, cur = 1, lv
    if cur == 0:
        out.append(run * bit_us)                 # a trailing space is just the idle line: not emitted
    return out


def from_pulses(durations, bit_us=BIT_US):
    """[mark, space, mark, ...] microseconds (starting with a mark) -> bytes. Bytes with a bad stop bit are dropped."""
    bits = []
    level = 0
    for d in durations:
        n = (d + bit_us // 2) // bit_us
        bits.extend([level] * n)
        level ^= 1
    bits.extend([1] * 10)                        # idle after the last mark
    out = bytearray()
    i = 0
    while i + 10 <= len(bits):
        if bits[i] == 1:
            i += 1
            continue
        v = 0
        for k in range(8):
            v |= bits[i + 1 + k] << k
        if bits[i + 9] == 1:
            out.append(v)
            i += 10
        else:
            i += 1
    return bytes(out)


# ---------------------------------------------------------------------------------------------- cipher
# Speck round function on two 40-bit words, 80-bit key, 26 rounds, worked a byte at a time so it needs no
# integers wider than 16 bits. block[0..4] and block[5..9] are the two words, little-endian; key likewise.
def _schedule_step(k, i):
    k0 = k[5]
    a = 0
    for j in range(4):
        a += k[j] + k[j + 6]
        k[j + 5] = a & 0xFF
        a >>= 8
    a += k[4] + k0
    k[9] = a & 0xFF
    k[5] ^= i
    k0 = k[4]
    for j in range(4, 0, -1):
        k[j] = (((k[j] << 3) | (k[j - 1] >> 5)) ^ k[j + 5]) & 0xFF
    k[0] = (((k[0] << 3) | (k0 >> 5)) ^ k[5]) & 0xFF


def encrypt(key, block):
    k = list(key)
    c = list(block)
    for i in range(26):
        c0 = c[5]
        a = 0
        for j in range(4):
            a += c[j] + c[j + 6]
            c[j + 5] = (a ^ k[j]) & 0xFF
            a >>= 8
        a += c[4] + c0
        c[9] = (a ^ k[4]) & 0xFF
        _schedule_step(k, i)
        c0 = c[4]
        for j in range(4, 0, -1):
            c[j] = (((c[j] << 3) | (c[j - 1] >> 5)) ^ c[j + 5]) & 0xFF
        c[0] = (((c[0] << 3) | (c0 >> 5)) ^ c[5]) & 0xFF
    return bytes(c)


def decrypt(key, block):
    k = list(key)
    c = list(block)
    for i in range(26):
        _schedule_step(k, i)
    for i in range(25, -1, -1):
        for j in range(5):
            k[j] ^= k[j + 5]
            c[j] ^= c[j + 5]
        k0, c0 = k[0], c[0]
        for j in range(4):
            k[j] = ((k[j] >> 3) | (k[j + 1] << 5)) & 0xFF
            c[j] = ((c[j] >> 3) | (c[j + 1] << 5)) & 0xFF
        k[4] = ((k[4] >> 3) | (k0 << 5)) & 0xFF
        c[4] = ((c[4] >> 3) | (c0 << 5)) & 0xFF
        k[5] ^= i
        for j in range(5):
            c[j + 5] ^= k[j]
        bk = bc = 0                              # borrows
        for j in range(5):
            d = k[j + 5] - k[j] - bk
            bk = 1 if d < 0 else 0
            k[j + 5] = d & 0xFF
            d = c[j + 5] - c[j] - bc
            bc = 1 if d < 0 else 0
            c[j + 5] = d & 0xFF
        k0, c0 = k[9], c[9]
        for j in range(4, 0, -1):
            k[j + 5] = k[j + 4]
            c[j + 5] = c[j + 4]
        k[5], c[5] = k0, c0
    return bytes(c)


# ---------------------------------------------------------------------------------------------- dump
# (name, offset, size) in the 134 data bytes of a type-02 frame; multi-byte numbers are big-endian
DUMP_FIELDS = (("flags", 0, 1), ("spent", 1, 2), ("sick_from", 3, 2), ("egg_from", 5, 2), ("clicks", 7, 3),
               ("sleep_time", 10, 3), ("active_time", 13, 3), ("hyper_time", 16, 3), ("prego_time", 19, 3),
               ("died", 22, 2), ("ate", 24, 2), ("pooped", 26, 2), ("knocked_up", 28, 2), ("quest_id", 30, 2),
               ("food", 128, 1), ("poop", 129, 1), ("state", 130, 2), ("once", 132, 2))


def unpack_dump(data):
    """134 data bytes -> dict. 'bitmap' is 96 bytes; id n is bit (n & 7) of byte (n >> 3)."""
    if len(data) != 134:
        raise ValueError("a dump has 134 data bytes")
    d = {"bitmap": bytes(data[32:128])}
    for name, off, size in DUMP_FIELDS:
        v = 0
        for b in data[off:off + size]:
            v = (v << 8) | b
        d[name] = v
    return d


def pack_dump(d):
    out = bytearray(134)
    for name, off, size in DUMP_FIELDS:
        v = d.get(name, 0)
        for i in range(size):
            out[off + size - 1 - i] = (v >> (8 * i)) & 0xFF
    bm = d.get("bitmap", b"")
    out[32:32 + len(bm)] = bm
    return bytes(out)


def seen_count(bitmap):
    n = 0
    for b in bitmap:
        while b:
            n += b & 1
            b >>= 1
    return n


def bitmap_first(n):
    """A bitmap with ids 0..n-1 set."""
    out = bytearray(96)
    for i in range(n):
        out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def server_credits(d):
    """What the 2022 vending server computes from a dump: seen ids minus spent, signed (-65535..768)."""
    return seen_count(d["bitmap"]) - d["spent"]


def request_plain(badge_id, once, credits, vendo_once):
    b = bytes([badge_id >> 8, badge_id & 0xFF, once >> 8, once & 0xFF, (credits >> 8) & 0xFF, credits & 0xFF]) + bytes(vendo_once)
    return b + bytes([(-sum(b)) & 0xFF])


def confirm_plain(badge_id, vendo_once, credits, not_once):
    b = bytes([badge_id >> 8, badge_id & 0xFF]) + bytes(vendo_once) + bytes([(credits >> 8) & 0xFF, credits & 0xFF,
                                                                           not_once >> 8, not_once & 0xFF])
    return b + bytes([(-sum(b)) & 0xFF])


def price_to_request(price):
    """The 2022 server's price serialisation, bug included: the first four characters of '%04X' % price.
    Every price up to 65535 is unchanged; 65536 becomes 0x1000."""
    s = "%04X" % price
    return (int(s[0:2], 16) << 8) | int(s[2:4], 16)


# ---------------------------------------------------------------------------------------------- badge
class Badge:
    """A badge that follows the rules of the 2022 firmware, as seen from the IR side.

    State is kept the way a dump shows it. Time is not simulated: call button() when the user presses the
    button (awake for 15 minutes on a real badge), sleep() when that time is up, power_cycle() for a reboot.
    """

    def __init__(self, badge_id, key, con_started=True, awake=True):
        self.id = badge_id
        self.key = bytes(key)
        self.flags = F_CON_START if con_started else 0
        self.spent = 0
        self.sick_from = self.egg_from = self.quest_id = 0
        self.clicks = self.died = self.ate = self.pooped = self.knocked_up = 0
        self.bitmap = bytearray(96)
        self.power_cycle()
        if awake and con_started:
            self.mode = MODE_ACTIVE

    # ---- things that are not IR
    def power_cycle(self):
        self.lfsr = ((self.id & 0xFF) | 0x10) | ((self.id >> 8) << 8) | ((self.id & 0xFF) << 16) | ((self.id >> 8) << 24)
        self.once = 0                                   # until the first dump
        self.hyron = None
        self.food, self.poop = 255, 0
        self._set_seen(self.id)                         # a badge counts itself, at boot only
        self.count = seen_count(self.bitmap)            # the firmware's running count: recomputed only here
        self.mode = MODE_SLEEP if (self.flags & F_CON_START and not self.flags & F_DEAD) else MODE_DEAD
        self._nap = False
        self.hung = False

    def button(self):
        if self.flags & F_CON_START and not self.flags & F_DEAD:
            self.mode = MODE_HYPER
            self._nap = False
            self.clicks = min(self.clicks + 1, 0xFFFFFF)
            return build(self._status(), T_PING, self.id)   # a press also sends a ping
        return None

    def sleep(self):
        if self.mode in (MODE_ACTIVE, MODE_HYPER):
            self.mode = MODE_SLEEP

    # ---- helpers
    def _seen(self, i):
        return (self.bitmap[i >> 3] >> (i & 7)) & 1

    def _set_seen(self, i):
        self.bitmap[i >> 3] |= 1 << (i & 7)

    def _status(self):
        s = ST_CON_START if self.flags & F_CON_START else 0
        if self.flags & F_PINK_EYE and not self.flags & F_CURED:
            s |= ST_SICK
        return s

    def _lfsr(self, n):
        s = self.lfsr
        for _ in range(n):
            fb = (s ^ (s >> 2) ^ (s >> 6) ^ (s >> 7)) & 1
            s = (s >> 1) | (fb << 31)
        self.lfsr = s
        return s & 0xFF

    def _wake_one_frame(self):
        self.mode, self.food, self.poop = MODE_ACTIVE, 255, 0
        self._nap = True

    def dump(self):
        """Build a type-02 frame. Every dump draws a new once."""
        self._lfsr(16)
        self.once = ((self.lfsr & 0xFF) << 8) | ((self.lfsr >> 8) & 0xFF)
        d = {"flags": self.flags, "spent": self.spent, "sick_from": self.sick_from, "egg_from": self.egg_from,
             "clicks": self.clicks, "died": self.died, "ate": self.ate, "pooped": self.pooped,
             "knocked_up": self.knocked_up, "quest_id": self.quest_id, "bitmap": bytes(self.bitmap),
             "food": self.food, "poop": self.poop, "state": (self.mode << 8) | 0x01, "once": self.once}
        return build(self._status(), T_DUMP, self.id, pack_dump(d))

    def available(self):
        return self.count - self.spent

    # ---- the receive path, in the firmware's order
    def on_frame(self, raw):
        """Feed one raw frame. Returns the list of raw frames to transmit in reply (usually empty)."""
        if self.hung:
            return []
        if self._nap:                                   # the main loop ran since the last frame
            self._nap = False
            if self.mode == MODE_ACTIVE and self.flags & F_CON_START:
                self.mode = MODE_SLEEP
        f = parse(raw)
        if f is None:
            return []
        status, ftype, sid, data = f
        if ftype not in BADGE_ACCEPTS or sid == self.id:
            return []
        out = []
        want_dump = False

        if ftype == T_RESET and sid == RESET_ID and data == RESET_DATA:
            self.flags = 0
            self.spent = 0
            self.sick_from = self.egg_from = self.quest_id = 0
            self.clicks = self.died = self.ate = self.pooped = self.knocked_up = 0
            self.bitmap = bytearray(96)
            self.mode, self.food, self.poop = MODE_DEAD, 0, 0
            # self.count is NOT cleared: the 2022 firmware keeps it until the next power-up
        if sid > 0x02FF:
            return out

        if ftype == T_HYRON:
            self.hyron = (data[0] << 8) | data[1]
        if self.hyron is not None and sid == self.hyron and self.flags & F_DEAD:
            self.flags &= ~F_DEAD
            self._wake_one_frame()
        if status & ST_CON_START and not self.flags & F_CON_START:
            self.flags |= F_CON_START
            self._wake_one_frame()

        if sid == VENDO_ID:
            target = ((data[0] << 8) | data[1]) if len(data) >= 2 else None
            if ftype == T_DUMP_REQ:
                want_dump = True                        # sent after everything below has been applied
            elif ftype == T_SPEND:
                r = self._spend(data)
                if r:
                    out.append(r)
            elif ftype == T_QUEST_START and target == self.id:
                self.flags |= F_QUEST_START
            elif ftype == T_CLEAR_EGG and target == self.id:
                if ((data[2] << 8) | data[3]) == self.egg_from and self.flags & F_EGG:
                    self.flags &= ~F_EGG
                    self.egg_from = VENDO_ID
            elif ftype == T_UBER and target == self.id:
                if self.flags & F_UBER:
                    self.hung = True                    # the 2022 firmware loops forever here until power-cycled
                    return []
                self.flags |= F_UBER
            elif ftype == T_QUEST_DONE and target == self.id:
                if (self.quest_id >> 8) == 0x02 and (self.quest_id & 0xFF) != 0:
                    self.flags |= F_QUEST_DONE

        if self.flags & F_DEAD:
            founder = 0x0240 <= sid < 0x0280
            if founder and self.flags & F_QUEST_START and not self.flags & F_QUEST_DONE:
                self.quest_id = sid
            if founder or 0x02E0 <= sid < 0x02FF:
                self.flags &= ~F_DEAD
                self._wake_one_frame()

        if self.flags & F_CON_START and not self.flags & F_DEAD and self.mode != MODE_SLEEP:
            if not self._seen(sid):                     # any frame type from a new id earns a credit
                self.count = (self.count + 1) & 0xFFFF
                if not self.flags & F_PINK_EYE and (self.count & 0xFF) > 50:
                    self.flags |= F_PINK_EYE
                    self.sick_from = self.id
                self._set_seen(sid)
            if status & ST_SICK and not self.flags & F_PINK_EYE:
                self.flags |= F_PINK_EYE
                self.sick_from = sid
            if 0x0200 <= sid < 0x0240:
                if not self.flags & F_EGG:
                    self.flags |= F_EGG
                    self.egg_from = sid
                    self.knocked_up = min(self.knocked_up + 1, 0xFFFF)
            elif 0x0280 <= sid < 0x02A0:
                self.food = 255 - self.poop
                self.ate = min(self.ate + 1, 0xFFFF)
            elif 0x02A0 <= sid < 0x02C0:
                self.poop = 0
                self.pooped = min(self.pooped + 1, 0xFFFF)
            elif 0x02C0 <= sid < 0x02E0:
                if self.flags & F_PINK_EYE and not self.flags & F_CURED:
                    self.flags |= F_CURED
            elif sid >= 0x02E0 and ftype == T_FOOD_REQ:
                if self.food >= 81 and data[2] < self.food - 81 and ((data[0] << 8) | data[1]) == self.id:
                    self.food -= data[2]
                    out.append(build(self._status(), T_FOOD_OK, self.id, bytes([data[2]])))
        if want_dump:
            out.insert(0, self.dump())
        return out

    def _spend(self, block):
        p = decrypt(self.key, block)
        if p[0] != self.id >> 8 or p[1] != self.id & 0xFF:
            return None
        if p[2] != self.once >> 8 or p[3] != self.once & 0xFF:
            return None
        if sum(p) & 0xFF:
            return None
        want = (p[4] << 8) | p[5]
        avail = self.count - self.spent
        if avail < 0 or avail < want:
            return None                                 # not enough: stay silent
        self.spent = (self.spent + want) & 0xFFFF
        old_h, old_l = self.once >> 8, self.once & 0xFF
        self.once = (~old_l) & 0xFF                     # high byte 0, low byte inverted
        n1 = self._lfsr(8)
        if n1 == old_h:
            n1 = (n1 + 1) & 0xFF
        n0 = self._lfsr(8)
        if n0 == old_l:
            n0 = (n0 + 1) & 0xFF
        return build(self._status(), T_CONFIRM, self.id, encrypt(self.key, confirm_plain(self.id, p[6:9], want, (n1 << 8) | n0)))


class EvilBadge:
    """Not a badge. Answers the vending machine with whatever numbers suit it and a correct handshake.

    plan 0 "plain":      show 768 credits; after paying R show 768 - R.
    plan 1 "red-65536":  show 768; if asked for 0x1000 (how the server writes 65536), then show 767 seen and
                         spent 0xFFFF, i.e. 768 - 65536.
    plan 2 "wrap":       show 0 seen and spent 1 (65535 to a server with 16-bit credits); after paying R show spent 1 + R.
    """

    PLANS = ("plain", "red-65536", "wrap")

    def __init__(self, badge_id, key, plan=0, flags=F_CON_START):
        self.id, self.key, self.flags = badge_id, bytes(key), flags
        self.once = 0
        self.requests = []
        self.set_plan(plan)

    def set_plan(self, plan):
        self.plan = plan % 3
        self.seen, self.spent = (0, 1) if self.plan == 2 else (768, 0)

    def next_plan(self):
        self.set_plan(self.plan + 1)
        return self.PLANS[self.plan]

    def on_frame(self, raw):
        f = parse(raw)
        if f is None or f[2] != VENDO_ID:
            return []
        status, ftype, sid, data = f
        if ftype == T_DUMP_REQ:
            r = _urandom(2)
            self.once = ((r[0] << 8) | r[1]) or 1
            d = {"flags": self.flags, "spent": self.spent & 0xFFFF, "bitmap": bitmap_first(self.seen), "food": 255,
                 "state": 0x0201, "once": self.once}
            return [build(ST_CON_START, T_DUMP, self.id, pack_dump(d))]
        if ftype == T_SPEND:
            p = decrypt(self.key, data)
            if sum(p) & 0xFF or p[0] != self.id >> 8 or p[1] != self.id & 0xFF:
                return []                               # not for the id we claim (wrong key): stay quiet
            want = (p[4] << 8) | p[5]
            self.requests.append(want)
            if self.plan == 1 and want == 0x1000:
                self.seen, self.spent = 767, 0xFFFF
            else:
                self.spent = (self.spent + want) & 0xFFFF
            not_once = (((self.once >> 8) ^ 0xA5) << 8) | ((self.once & 0xFF) ^ 0x5A)   # both bytes must differ
            return [build(ST_CON_START, T_CONFIRM, self.id, encrypt(self.key, confirm_plain(self.id, p[6:9], want, not_once)))]
        return []


def serve(device, transport, duration_ms=None, reply_delay_ms=25):
    """Run a Badge or EvilBadge on a transport. Returns the number of frames answered."""
    p = Parser()
    n = 0
    t0 = _now_ms()
    while duration_ms is None or _diff_ms(_now_ms(), t0) < duration_ms:
        for raw in p.feed(transport.read(50)):
            for reply in device.on_frame(raw):
                if reply_delay_ms and time:
                    time.sleep(reply_delay_ms / 1000)   # a real badge waits about 25 ms before answering
                transport.write(reply)
                n += 1
    return n


# ---------------------------------------------------------------------------------------------- vendo
# index: (keypad code, price, row, col)   -- Vendo_server.pl lines 36-80, the table in force at the end of the 2022 event
ITEMS = {1: ("998001", 37, 1, 4), 2: ("ED209", 37, 2, 4), 3: ("42", 25, 0, 0), 4: ("2125554240", 37, 4, 0),
         5: ("5558632", 10, 2, 6), 6: ("3119362364", 37, 1, 3), 7: ("5663", 1, 4, 3), 8: ("CHEE5E", 1, 2, 1),
         9: ("53203", 1, 1, 0), 10: ("2", 10, 4, 2), 11: ("8675309", 50, 3, 0), 12: ("BEE5", 50, 2, 5),
         13: ("44556767103", 10, 2, 3), 14: ("DEADBEEF", 50, 3, 1), 15: ("CHE55", 1, 2, 2), 16: ("127001", 37, 3, 4),
         17: ("3125550690", 15, 3, 8), 18: ("1", 1, 3, 5), 19: ("9", 1, 3, 3), 20: ("C2", 37, 3, 2), 21: ("2600", 37, 4, 4),
         22: ("007", 1, 0, 1), 23: ("AE35", 25, 2, 0), 24: ("6387", 10, 4, 7), 25: ("5912535122535", 37, 1, 2),
         26: ("75", 50, 4, 6), 27: ("4152739164", 10, 3, 6), 28: ("80", 1, 4, 5), 29: ("2375345200", 10, 4, 1),
         30: ("47688283", 75, 4, 8), 31: ("101", 25, 3, 7), 32: ("7446", 25, 0, 2), 33: ("1337", 65536, 1, 1),
         34: ("A310D8D410", -1, -1, -1), 35: ("U4A102BC10E", -2, -2, -2), 36: ("A473D10D1C", -3, -3, -3),
         37: ("1086710A20U", -4, -4, -4), 38: ("101234CDEF", -5, -5, -5)}


class Vendo:
    """The vending machine's side: scan whatever is in front of it and sell to it.

    With the defaults it makes the same decisions as the 2022 Vendo_server.pl, quirks included.
    The options change one rule each (see RED_BADGE.md for why you might):

        gate=False            do not compare the price with the dump's credits before asking
        rescan="credits"      after the sale the balance must have fallen by the table price   (2022 server)
               "spent"        ... spent must have risen by the amount that was requested      (design notes)
               "none"         a valid confirmation is enough                                  (designer's test tool)
        credits_bits=16       keep credits as an unsigned 16-bit number instead of signed
        quirks=False          drop two 2022 bugs: ids containing byte 0x0A cannot buy, and a missing key ends the program

    keys maps badge id -> 10 key bytes. on_dispense(row, col) is called when something is sold.
    """

    def __init__(self, transport, keys, items=None, gate=True, rescan="credits", credits_bits=None, quirks=True,
                 on_dispense=None, timeout_ms=3000):
        self.t, self.keys = transport, keys
        self.items = dict(items or ITEMS)
        self.codes = {}
        for idx in self.items:
            self.codes[self.items[idx][0]] = idx
        self.gate, self.rescan, self.credits_bits, self.quirks = gate, rescan, credits_bits, quirks
        self.on_dispense = on_dispense
        self.timeout_ms = timeout_ms
        self.parser = Parser()
        self.badge = None                 # last successful scan: dict with id, credits, once, flags, ...
        self.sales = []                   # (badge id, item index, price)
        self.log = []                     # raw frames, ("tx"|"rx", bytes)

    # ---- IR helpers
    def _send(self, ftype, data=b""):
        raw = build(0, ftype, VENDO_ID, data)
        self.log.append(("tx", raw))
        self.t.write(raw)
        return raw

    def _wait(self, ftype):
        """First frame of this type from anyone but us, within the timeout; else None."""
        t0 = _now_ms()
        while True:
            left = self.timeout_ms - _diff_ms(_now_ms(), t0)
            for raw in self.parser.feed(self.t.read(max(1, min(left, 50)))):
                f = parse(raw)
                if f and f[2] != VENDO_ID and f[1] in (T_DUMP, T_CONFIRM, T_FOOD_OK):   # the controller keeps only these
                    self.log.append(("rx", raw))
                    return raw if f[1] == ftype else None
            if left <= 0:
                return None

    def credits(self, d):
        c = seen_count(d["bitmap"]) - d["spent"]
        return c & ((1 << self.credits_bits) - 1) if self.credits_bits else c

    # ---- what the server does
    def scan(self, tries=10):
        """Ask for a dump and record the badge. Returns the badge dict or None."""
        for _ in range(tries):
            self._send(T_DUMP_REQ)
            raw = self._wait(T_DUMP)
            if raw:
                status, ftype, sid, data = parse(raw)
                d = unpack_dump(data)
                d["id"], d["status"] = sid, status
                d["seen"] = seen_count(d["bitmap"])
                d["credits"] = self.credits(d)
                self.badge = d
                # quest: started, not done, token held -> the server sends "quest done" on every scan
                if d["flags"] & F_QUEST_START and not d["flags"] & F_QUEST_DONE and d["quest_id"] not in (0, 0xFFFF):
                    self._send(T_QUEST_DONE, bytes([sid >> 8, sid & 0xFF]))
                return d
        self.badge = None
        return None

    def buy(self, code):
        """A keypad code (without the enter key). Returns a dict: result, plus item/price/row/col when relevant.

        result is one of: invalid, no_badge, quest_not_done, special, insufficient, crashed, no_reply,
        bad_confirm, rescan_failed, not_reduced, vended.
        """
        idx = self.codes.get(code)
        if idx is None:
            return {"result": "invalid"}
        code_, price, row, col = self.items[idx]
        r = {"item": idx, "price": price, "row": row, "col": col}
        b = self.badge
        if b is None:
            r["result"] = "no_badge"
            return r
        if idx == 30 and not b["flags"] & F_QUEST_DONE:
            r["result"] = "quest_not_done"
            return r
        if 34 <= idx <= 38:
            r["result"] = "special"
            return r
        if not ((not self.gate or price <= b["credits"]) and price > 0 and row >= 0 and col >= 0):
            r["result"] = "insufficient"
            return r
        key = self.keys.get(b["id"])
        if key is None:
            r["result"] = "crashed" if self.quirks else "insufficient"   # the 2022 script dies here
            return r
        req = price_to_request(price)
        vonce = bytes([x % 255 for x in _urandom(3)])                    # int(rand(255)): never 0xFF
        self._send(T_SPEND, encrypt(key, request_plain(b["id"], b["once"], req, vonce)))
        r["requested"] = req
        raw = self._wait(T_CONFIRM)
        if raw is None:
            r["result"] = "no_reply"
            return r
        status, ftype, sid, data = parse(raw)
        if self.quirks and 0x0A in (status, ftype, sid >> 8, sid & 0xFF):
            # line 528: '.' does not match a newline, the header is not stripped, the wrong ten bytes are decrypted
            data = (b"\x15" + raw)[0:10]
        p = decrypt(key, data)
        why = None
        if sum(p) & 0xFF:
            why = "checksum"
        elif ((p[0] << 8) | p[1]) != b["id"]:
            why = "id"
        elif p[2:5] != vonce:
            why = "vendo once"
        elif ((p[5] << 8) | p[6]) != req:
            why = "credits"
        elif p[7] == b["once"] >> 8 or p[8] == b["once"] & 0xFF:
            why = "once unchanged"
        if why:
            r["result"], r["why"] = "bad_confirm", why
            return r
        old_credits, old_spent = b["credits"], b["spent"]
        if self.scan() is None:
            r["result"] = "rescan_failed"
            return r
        nb = self.badge
        if self.rescan == "credits":
            ok = (old_credits - price) == nb["credits"]
        elif self.rescan == "spent":
            ok = (nb["spent"] - old_spent) == req
        else:
            ok = True
        if not ok:
            r["result"] = "not_reduced"
            r["credits_before"], r["credits_after"] = old_credits, nb["credits"]
            return r
        self.sales.append((nb["id"], idx, price))      # logged against whoever answered the rescan
        if self.on_dispense:
            self.on_dispense(row, col)
        r["result"] = "vended"
        return r

    # ---- other things the machine can say (unauthenticated on the badge side)
    def start_quest(self, badge_id):
        self._send(T_QUEST_START, bytes([badge_id >> 8, badge_id & 0xFF]))

    def clear_egg(self, badge_id, egg_from):
        self._send(T_CLEAR_EGG, bytes([badge_id >> 8, badge_id & 0xFF, egg_from >> 8, egg_from & 0xFF]))


def load_keys(text):
    """Parse the key-file format: 'decimal_id,20 hex digits' per line; the last line for an id wins."""
    keys = {}
    for line in text.split("\n"):
        line = "".join(line.split())
        if not line or line[0] == "#":
            continue
        parts = line.split(",")
        k = parts[1]
        keys[int(parts[0])] = bytes([int(k[i:i + 2], 16) for i in range(0, 20, 2)])
    return keys


def vendo_options(flags, items=None):
    """Turn command-line flags of Vendo_server_flags.pl into the keyword options of Vendo.

        v = Vendo(transport, keys, **vendo_options("--no-credit-gate --postcheck=spent"))

    flags is a list of strings or one string with spaces between the flags. No flags gives the 2022 server.

        --no-credit-gate                  gate=False
        --red-price=N                     items: item 33 (code 1337) costs N
        --unsigned                       credits_bits=16
        --postcheck=credits|spent|none    rescan=...
        --fix-missing-key and --fix-newline-regex, both together    quirks=False

    A command line is accepted or refused (ValueError) as the Perl server accepts or refuses it: only "--name",
    "--name=value" and "--name value" are flags, with no abbreviations; N is 1 to 4294967295 written with digits
    only; a value may not be empty or begin with "--"; --vendo-serial-sn is letters, digits, "_" and "-".
    Three differences, all on purpose:
      - Vendo has one switch for the two fixes above, so one without the other is refused, and so are the server
        flags Vendo cannot follow (--fix-notonce-and, --fix-rescan-id, --fix-rescan-seen);
      - --key-file, --db-file, --display-port, --vendo-port, --vendo-serial-sn and --any-os mean nothing here and
        are skipped; the Perl server also refuses a --key-file or --db-file that does not exist, this does not look;
      - --help is refused: it is a flag of the Perl program only.
    """
    if isinstance(flags, str):
        flags = flags.split()
    opts = {"gate": True, "rescan": "credits", "credits_bits": None, "quirks": True}
    if items is not None:
        opts["items"] = dict(items)
    fixes = []
    flags = list(flags)
    for f in flags:
        if f == "" or f == "--":
            raise ValueError("'--' and '' are not flags or values")
    i = 0
    while i < len(flags):
        name, value = flags[i], None
        i += 1
        if name[0:2] != "--":
            raise ValueError("not a flag: " + name)
        if "=" in name:
            eq = name.index("=")
            name, value = name[:eq], name[eq + 1:]
        if name in ("--red-price", "--postcheck", "--key-file", "--db-file", "--display-port", "--vendo-port",
                    "--vendo-serial-sn"):
            if value is None:                       # "--red-price 4096" is accepted as well as "--red-price=4096"
                if i >= len(flags):
                    raise ValueError("flag needs a value: " + name)
                value = flags[i]
                i += 1
            if value == "":
                raise ValueError("flag needs a value: " + name)
            if value[0:2] == "--" and name not in ("--red-price", "--postcheck"):
                raise ValueError("the value given to " + name + " begins with '--'")
        elif value is not None:
            raise ValueError("flag takes no value: " + name)
        if name == "--no-credit-gate":
            opts["gate"] = False
        elif name == "--red-price":
            digits = value.lstrip("0")
            for c in value:
                if c not in "0123456789":
                    digits = ""
            if digits == "" or len(digits) > 10 or int(digits) > 4294967295:
                raise ValueError("--red-price is a whole number from 1 to 4294967295, written with digits only")
            table = dict(opts.get("items") or ITEMS)
            table[33] = (table[33][0], int(digits), table[33][2], table[33][3])
            opts["items"] = table
        elif name == "--unsigned":
            opts["credits_bits"] = 16
        elif name == "--postcheck":
            if value not in ("credits", "spent", "none"):
                raise ValueError("--postcheck is one of credits, spent, none")
            opts["rescan"] = value
        elif name in ("--fix-missing-key", "--fix-newline-regex"):
            if name not in fixes:
                fixes.append(name)
        elif name == "--vendo-serial-sn":
            for c in value:
                if c not in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-":
                    raise ValueError("--vendo-serial-sn is letters, digits, '_' and '-' only")
        elif name in ("--key-file", "--db-file", "--display-port", "--vendo-port", "--any-os"):
            pass
        elif name in ("--fix-notonce-and", "--fix-rescan-id", "--fix-rescan-seen"):
            raise ValueError("Vendo has no option for " + name)
        elif name == "--help":
            raise ValueError("--help is a flag of the Perl server only")
        else:
            raise ValueError("unknown flag: " + name)
    if len(fixes) == 1:
        raise ValueError("Vendo drops both 2022 bugs or neither: give --fix-missing-key and --fix-newline-regex together")
    if fixes:
        opts["quirks"] = False
    return opts
