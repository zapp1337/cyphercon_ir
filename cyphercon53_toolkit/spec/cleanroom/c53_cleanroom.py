"""Clean-room implementation of the Cyphercon 5.3 (2022) badge / vending IR protocol.

Written only from analysis/spec/*.yaml, analysis/spec/README.md and the vector files.
Python 3 standard library only. Spec key paths are cited as FILE:key.path.
"""

# --------------------------------------------------------------------------------------------
# Frame layer (frames.yaml: frame_grammar, checksum, data_length_by_type, host_stream_splitter)
# --------------------------------------------------------------------------------------------
HEADER = bytes.fromhex("536d6173683f")
VENDO_ID = 0x02FF
START_BUTTON_ID = 0x02FE
RESET_ID = 0xADBE
RESET_DATA = bytes.fromhex("ef29d6a2")

DATA_LEN = {0x00: 0, 0x01: 0, 0x02: 134, 0x03: 10, 0x04: 10, 0x05: 2, 0x06: 2,
            0x07: 3, 0x08: 1, 0x09: 4, 0x0A: 2, 0x0B: 2, 0x0C: 0, 0xDE: 4}
# badge parser accepts only these (frames.yaml:badge_parser.rx_data_len)
RX_LEN = {0x00: 0, 0x01: 0, 0x03: 10, 0x05: 2, 0x06: 2, 0x07: 3, 0x09: 4,
          0x0A: 2, 0x0B: 2, 0x0C: 0, 0xDE: 4}
TYPE_NAMES = {0x00: "ping", 0x01: "dump_request", 0x02: "dump", 0x03: "spend_request",
              0x04: "spend_confirm", 0x05: "hyr0n_set", 0x06: "quest_start", 0x07: "food_request",
              0x08: "food_confirm", 0x09: "egg_clear", 0x0A: "uber", 0x0B: "quest_done",
              0x0C: "mine", 0xDE: "reset"}


def checksum(body: bytes) -> int:
    return (-sum(body)) & 0xFF


def build_frame(status: int, ftype: int, sender_id: int, data: bytes = b"") -> bytes:
    if ftype in DATA_LEN and len(data) != DATA_LEN[ftype]:
        raise ValueError("data length %d wrong for type %02x" % (len(data), ftype))
    body = HEADER + bytes([status & 0xFF, ftype & 0xFF, (sender_id >> 8) & 0xFF, sender_id & 0xFF]) + bytes(data)
    return body + bytes([checksum(body)])


class FrameError(ValueError):
    pass


def parse_frame(raw: bytes) -> dict:
    raw = bytes(raw)
    if len(raw) < 11 or raw[:6] != HEADER:
        raise FrameError("header")
    t = raw[7]
    if t not in DATA_LEN:
        raise FrameError("unknown type %02x" % t)
    if len(raw) != 11 + DATA_LEN[t]:
        raise FrameError("length")
    if sum(raw) & 0xFF != 0:
        raise FrameError("checksum")
    return {"status": raw[6], "type": t, "sender_id": (raw[8] << 8) | raw[9],
            "data": raw[10:-1], "checksum": raw[-1]}


def split_stream(buf: bytes):
    """frames.yaml:badge_parser.host_stream_splitter.pseudocode. Returns (frames, leftover)."""
    out, i = [], 0
    while True:
        j = buf.find(HEADER, i)
        if j < 0:
            return out, buf[max(i, len(buf) - 5):]
        if len(buf) < j + 8:
            return out, buf[j:]
        n = DATA_LEN.get(buf[j + 7])
        if n is None:
            i = j + 1
            continue
        end = j + 11 + n
        if len(buf) < end:
            return out, buf[j:]
        raw = buf[j:end]
        if sum(raw) & 0xFF == 0:
            out.append(bytes(raw))
            i = end
        else:
            i = j + 1


RESYNC = bytes(20)  # frames.yaml:badge_parser.resynchronisation

# --------------------------------------------------------------------------------------------
# Cipher (crypto.yaml: cipher.algorithm.word_level and bytewise)
# --------------------------------------------------------------------------------------------
MASK40 = (1 << 40) - 1
ROUNDS = 26


def rol40(v, r):
    return ((v << r) | (v >> (40 - r))) & MASK40


def ror40(v, r):
    return ((v >> r) | (v << (40 - r))) & MASK40


def _words(b10):
    if len(b10) != 10:
        raise ValueError("need 10 bytes")
    return int.from_bytes(b10[0:5], "little"), int.from_bytes(b10[5:10], "little")


def _unwords(a, b):
    return a.to_bytes(5, "little") + b.to_bytes(5, "little")


def round_keys(key):
    k, l = _words(bytes(key))
    rk = []
    for i in range(ROUNDS):
        rk.append(k)
        l = ((k + ror40(l, 8)) & MASK40) ^ i
        k = rol40(k, 3) ^ l
    return rk


def encrypt_block(key, block):
    y, x = _words(bytes(block))
    for r in round_keys(key):
        x = ((y + ror40(x, 8)) & MASK40) ^ r
        y = rol40(y, 3) ^ x
    return _unwords(y, x)


def decrypt_block(key, block):
    y, x = _words(bytes(block))
    for r in reversed(round_keys(key)):
        y = ror40(y ^ x, 3)
        x = rol40(((x ^ r) - y) & MASK40, 8)
    return _unwords(y, x)


def _schedule_step_bytes(k, i):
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


def encrypt_block_bytewise(key, block):
    k, c = list(key), list(block)
    for i in range(26):
        c0 = c[5]
        a = 0
        for j in range(4):
            a += c[j] + c[j + 6]
            c[j + 5] = (a ^ k[j]) & 0xFF
            a >>= 8
        a += c[4] + c0
        c[9] = (a ^ k[4]) & 0xFF
        _schedule_step_bytes(k, i)
        c0 = c[4]
        for j in range(4, 0, -1):
            c[j] = (((c[j] << 3) | (c[j - 1] >> 5)) ^ c[j + 5]) & 0xFF
        c[0] = (((c[0] << 3) | (c0 >> 5)) ^ c[5]) & 0xFF
    return bytes(c)


def decrypt_block_bytewise(key, block):
    k, c = list(key), list(block)
    for i in range(26):
        _schedule_step_bytes(k, i)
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
        bk = bc = 0
        for j in range(5):
            bk += k[j + 5] - k[j]
            k[j + 5] = bk & 0xFF
            bk >>= 8
            bc += c[j + 5] - c[j]
            c[j + 5] = bc & 0xFF
            bc >>= 8
        k0, c0 = k[9], c[9]
        for j in range(4, 0, -1):
            k[j + 5] = k[j + 4]
            c[j + 5] = c[j + 4]
        k[5], c[5] = k0, c0
    return bytes(c)


# --------------------------------------------------------------------------------------------
# LFSR (crypto.yaml: spend_handshake.lfsr)
# --------------------------------------------------------------------------------------------
def lfsr_seed(own_id):
    idh, idl = (own_id >> 8) & 0xFF, own_id & 0xFF
    return (idl | 0x10) | (idh << 8) | (idl << 16) | (idh << 24)


def lfsr_clock(state, n):
    for _ in range(n):
        fb = (state ^ (state >> 2) ^ (state >> 6) ^ (state >> 7)) & 1
        state = (state >> 1) | (fb << 31)
    return state


# --------------------------------------------------------------------------------------------
# Spend handshake plaintexts (crypto.yaml: spend_handshake.request_plaintext, confirm_plaintext,
# server_build_request, server_confirm_checks)
# --------------------------------------------------------------------------------------------
def credit_bytes(cost):
    s = "%04X" % cost
    return int(s[0:2], 16), int(s[2:4], 16)


def build_request_plain(target_id, once, credits_hi_lo, vendo_once3):
    ch, cl = credits_hi_lo
    p = bytearray([target_id >> 8 & 0xFF, target_id & 0xFF, once >> 8 & 0xFF, once & 0xFF, ch, cl])
    p += bytes(vendo_once3)
    p.append((-sum(p)) & 0xFF)
    return bytes(p)


def server_build_request(dump_id, dump_once, cost, vendo_once3):
    return build_request_plain(dump_id, dump_once, credit_bytes(cost), vendo_once3)


def parse_request_plain(p):
    return {"target_id": (p[0] << 8) | p[1], "once": (p[2] << 8) | p[3],
            "credits": (p[4] << 8) | p[5], "vendo_once": bytes(p[6:9]),
            "sum_zero": sum(p) & 0xFF == 0}


def build_confirm_plain(req_plain, n0, n1):
    p = req_plain
    c = bytearray([p[0], p[1], p[6], p[7], p[8], p[4], p[5], n0 & 0xFF, n1 & 0xFF])
    c.append((-sum(c)) & 0xFF)
    return bytes(c)


def parse_confirm_plain(c):
    return {"badge_id": (c[0] << 8) | c[1], "vendo_once": bytes(c[2:5]),
            "credits": (c[5] << 8) | c[6], "not_once": (c[7] << 8) | c[8],
            "sum_zero": sum(c) & 0xFF == 0}


def build_spend_request_frame(key, target_id, once, cost, vendo_once3, status=0x00):
    plain = server_build_request(target_id, once, cost, vendo_once3)
    return build_frame(status, 0x03, VENDO_ID, encrypt_block(key, plain)), plain


def server_check_confirm_plain(key, block10, dump_id, dump_once, vendo_once3, credit_h, credit_l):
    """crypto.yaml:spend_handshake.server_confirm_checks.pseudo_code (checks 11-15)."""
    p = decrypt_block(key, bytes(block10))
    if (sum(p) & 0xFF) != 0:
        return "checksum"
    if p[0] != dump_id >> 8 or p[1] != dump_id & 0xFF:
        return "badge id"
    if bytes(p[2:5]) != bytes(vendo_once3):
        return "vendo once"
    if p[5] != credit_h or p[6] != credit_l:
        return "credits requested"
    if p[7] == dump_once >> 8 or p[8] == dump_once & 0xFF:
        return "badge once matched"
    return None


def confirm_checks_dict(confirm_plain, req_plain):
    """The five named checks of hardware.json confirm_checks (check 15 against the request's once)."""
    c, p = confirm_plain, req_plain
    return {"plain_sum_zero": sum(c) & 0xFF == 0,
            "id_matches": c[0:2] == p[0:2],
            "vendo_once_matches": c[2:5] == p[6:9],
            "credits_match": c[5:7] == p[4:6],
            "not_once_differs": c[7] != p[2] and c[8] != p[3]}


def strip_controller_confirm_reply(reply: bytes):
    """vendo.yaml checks 5-9 incl. the D16(a) no-/s header strip quirk. Returns 10 bytes or None."""
    if len(reply) != 30 or reply[0] != 0x15 or reply[1:7] != HEADER or reply[8] != 0x04:
        return None
    body = reply
    # s/^\x15Smash\?....// : '.' does not match 0x0a
    if not any(b == 0x0A for b in body[7:11]):
        body = body[11:]
    # s/.\r\nDone\r\n$// : the '.' (frame checksum) must not be 0x0a
    trailer = b"\r\nDone\r\n"
    if body.endswith(trailer) and len(body) > len(trailer) and body[-len(trailer) - 1] != 0x0A:
        body = body[:-len(trailer) - 1]
    return body[:10]


# --------------------------------------------------------------------------------------------
# Dump codec (frames.yaml:messages[02].dump_data_layout; badge.yaml:dump.layout)
# --------------------------------------------------------------------------------------------
DUMP_LAYOUT = [("flags", 0, 1), ("spent", 1, 2), ("sick_from", 3, 2), ("egg_from", 5, 2),
               ("clicks", 7, 3), ("sleep_time", 10, 3), ("active_time", 13, 3), ("hyper_time", 16, 3),
               ("prego_time", 19, 3), ("died", 22, 2), ("ate", 24, 2), ("pooped", 26, 2),
               ("knocked_up", 28, 2), ("quest_id", 30, 2), ("bitmap", 32, 96), ("food", 128, 1),
               ("poop", 129, 1), ("state", 130, 2), ("once", 132, 2)]
FLAG_BITS = ["con_started", "pink_eye", "cured", "egg", "quest_started", "quest_done", "uber", "dead"]


def popcount(b: bytes) -> int:
    return sum(bin(x).count("1") for x in b)


def decode_dump_data(data: bytes) -> dict:
    if len(data) != 134:
        raise ValueError("dump data must be 134 bytes")
    f = {}
    for name, idx, size in DUMP_LAYOUT:
        if name == "bitmap":
            f[name] = bytes(data[idx:idx + size])
        else:
            f[name] = int.from_bytes(data[idx:idx + size], "big")
    f["mode_byte"] = data[130]
    f["ctrl_byte"] = data[131]
    f["mode"] = data[130] & 3
    f["seen_count"] = popcount(f["bitmap"])
    f["server_credits"] = server_credits(data)
    f["seen_ids"] = [n for n in range(768) if f["bitmap"][n >> 3] >> (n & 7) & 1]
    f["flag_names"] = [FLAG_BITS[i] for i in range(8) if f["flags"] >> i & 1]
    return f


def encode_dump_data(fields: dict) -> bytes:
    out = bytearray(134)
    for name, idx, size in DUMP_LAYOUT:
        v = fields[name]
        if name == "bitmap":
            v = bytes.fromhex(v) if isinstance(v, str) else bytes(v)
            if len(v) != 96:
                raise ValueError("bitmap must be 96 bytes")
            out[idx:idx + size] = v
        else:
            out[idx:idx + size] = int(v).to_bytes(size, "big")
    return bytes(out)


def server_credits(dump_data: bytes) -> int:
    """crypto.yaml:credits.server_formula (signed)."""
    return popcount(dump_data[32:128]) - ((dump_data[1] << 8) | dump_data[2])


def server_gate(price, credits, row, col):
    """vendo.yaml keypad_entry gate (srv:429)."""
    return price <= credits and price > 0 and row >= 0 and col >= 0


# vendo.yaml:server.items.table (index: code, cost, row, col)
ITEMS = {
    1: ("998001", 37, 1, 4), 2: ("ED209", 37, 2, 4), 3: ("42", 25, 0, 0), 4: ("2125554240", 37, 4, 0),
    5: ("5558632", 10, 2, 6), 6: ("3119362364", 37, 1, 3), 7: ("5663", 1, 4, 3), 8: ("CHEE5E", 1, 2, 1),
    9: ("53203", 1, 1, 0), 10: ("2", 10, 4, 2), 11: ("8675309", 50, 3, 0), 12: ("BEE5", 50, 2, 5),
    13: ("44556767103", 10, 2, 3), 14: ("DEADBEEF", 50, 3, 1), 15: ("CHE55", 1, 2, 2), 16: ("127001", 37, 3, 4),
    17: ("3125550690", 15, 3, 8), 18: ("1", 1, 3, 5), 19: ("9", 1, 3, 3), 20: ("C2", 37, 3, 2),
    21: ("2600", 37, 4, 4), 22: ("007", 1, 0, 1), 23: ("AE35", 25, 2, 0), 24: ("6387", 10, 4, 7),
    25: ("5912535122535", 37, 1, 2), 26: ("75", 50, 4, 6), 27: ("4152739164", 10, 3, 6), 28: ("80", 1, 4, 5),
    29: ("2375345200", 10, 4, 1), 30: ("47688283", 75, 4, 8), 31: ("101", 25, 3, 7), 32: ("7446", 25, 0, 2),
    33: ("1337", 65536, 1, 1), 34: ("A310D8D410", -1, -1, -1), 35: ("U4A102BC10E", -2, -2, -2),
    36: ("A473D10D1C", -3, -3, -3), 37: ("1086710A20U", -4, -4, -4), 38: ("101234CDEF", -5, -5, -5),
}
# vendo.yaml:controller_link.key_codes.table
KEY_CODES = {0x01: "1", 0x02: "2", 0x03: "3", 0x04: "4", 0x05: "5", 0x06: "6", 0x07: "7", 0x08: "8",
             0x09: "9", 0x0A: "0", 0x0B: "A", 0x0C: "B", 0x0D: "C", 0x0E: "D", 0x0F: "E", 0x10: "F",
             0x11: "G", 0x12: "H", 0x13: "U", 0x14: "Z"}
IR_REPLY_LEN = {"dump": 1 + 145 + 8, "confirm": 1 + 21 + 8}  # len byte + frame + CR LF Done CR LF


# --------------------------------------------------------------------------------------------
# Key generation (crypto.yaml:key_generation.rng)
# --------------------------------------------------------------------------------------------
A48, C48, MASK48 = 0x5DEECE66D, 0xB, (1 << 48) - 1


def perl_srand_state(seed32):
    return ((seed32 & 0xFFFFFFFF) << 16) | 0x330E


def perl_rand_step(state):
    return (state * A48 + C48) & MASK48


def session_keys(seed32, nkeys, skip_keys=0):
    state = perl_srand_state(seed32)
    for _ in range(10 * skip_keys):
        state = perl_rand_step(state)
    out = []
    for _ in range(nkeys):
        kb = bytearray()
        for _ in range(10):
            state = perl_rand_step(state)
            kb.append((state * 255) >> 48)
        out.append(bytes(kb))
    return out


# --------------------------------------------------------------------------------------------
# Badge emulator (badge.yaml + frames.yaml:processing_order + crypto.yaml:badge_processing)
# --------------------------------------------------------------------------------------------
class Hung(Exception):
    """frames.yaml messages[0a] defect D1: second uber; the firmware never returns."""


def counter_add(value, k, size):
    return min(value + k, (1 << (8 * size)) - 1)


class Badge:
    def __init__(self, own_id, key, flash_store_wire=None, postcon=False):
        self.own_id = own_id
        self.key = bytes(key)
        self.store = bytearray(flash_store_wire if flash_store_wire is not None else bytes(128))
        self.postcon = postcon
        self.hung = False
        self.boot()

    # ---- store accessors (wire polarity) ----
    def _get(self, off, size):
        return int.from_bytes(self.store[off:off + size], "big")

    def _set(self, off, size, v):
        self.store[off:off + size] = int(v).to_bytes(size, "big")

    def flag(self, name):
        return bool(self.store[0] >> FLAG_BITS.index(name) & 1)

    def set_flag(self, name, on=True):
        m = 1 << FLAG_BITS.index(name)
        self.store[0] = (self.store[0] | m) if on else (self.store[0] & ~m & 0xFF)

    spent = property(lambda s: s._get(1, 2), lambda s, v: s._set(1, 2, v))
    sick_from = property(lambda s: s._get(3, 2), lambda s, v: s._set(3, 2, v))
    egg_from = property(lambda s: s._get(5, 2), lambda s, v: s._set(5, 2, v))
    clicks = property(lambda s: s._get(7, 3), lambda s, v: s._set(7, 3, v))
    sleep_time = property(lambda s: s._get(10, 3), lambda s, v: s._set(10, 3, v))
    active_time = property(lambda s: s._get(13, 3), lambda s, v: s._set(13, 3, v))
    hyper_time = property(lambda s: s._get(16, 3), lambda s, v: s._set(16, 3, v))
    prego_time = property(lambda s: s._get(19, 3), lambda s, v: s._set(19, 3, v))
    died = property(lambda s: s._get(22, 2), lambda s, v: s._set(22, 2, v))
    ate = property(lambda s: s._get(24, 2), lambda s, v: s._set(24, 2, v))
    pooped = property(lambda s: s._get(26, 2), lambda s, v: s._set(26, 2, v))
    knocked_up = property(lambda s: s._get(28, 2), lambda s, v: s._set(28, 2, v))
    quest_id = property(lambda s: s._get(30, 2), lambda s, v: s._set(30, 2, v))

    @property
    def mode(self):
        return self.mode_byte & 3

    @mode.setter
    def mode(self, m):
        self.mode_byte = (self.mode_byte & 0xFC) | (m & 3)

    def seen(self, sid):
        idx = (sid & 0x3FF) >> 3
        return idx < 96 and bool(self.store[32 + idx] >> (sid & 7) & 1)

    def set_seen(self, sid):
        idx = (sid & 0x3FF) >> 3
        if idx < 96:  # D12: outside the bitmap for idH&3 == 3; not modelled further
            self.store[32 + idx] |= 1 << (sid & 7)

    def seen_count(self):
        return popcount(self.store[32:128])

    # ---- boot (badge.yaml:boot.pseudo_code) ----
    def boot(self):
        self.once = 0
        self.hyron_id = 0
        self.hyron_set = False
        self.mode_byte = 0
        self.ctrl_byte = 0
        self.mode_timer = 0
        self.game_tick = 0
        self.time_passed = 0
        self.poop_rem = 0
        self.flash_save = False
        self.button_debounce = 0
        self.tx_busy = False
        self.tx_type = None
        self.tx_delay = False
        self.tx_buffer = b""
        self.parser = BadgeParser(self)
        self.food, self.poop = 255, 0
        self.lfsr = lfsr_seed(self.own_id)
        self.set_seen(self.own_id)
        self.count = self.seen_count()
        self.mode_byte = 1 if (self.flag("con_started") and not self.flag("dead")) else 0
        self.undead = self.own_id >= 0x0240
        if self.postcon:
            self.ctrl_byte |= 0x04
        self.hung = False

    def power_cycle(self):
        self.boot()

    # ---- transmit ----
    def tx_status(self):
        s = 0
        if self.flag("con_started"):
            s |= 0x01
        if self.flag("pink_eye") and not self.flag("cured"):
            s |= 0x02
        return s

    def arm(self, t, data=b""):
        self.tx_busy = True
        self.tx_type = t
        self.tx_delay = t in (0x02, 0x04, 0x08)
        self.tx_buffer = bytes(data)

    def build_dump(self):
        body = HEADER + bytes([self.tx_status(), 0x02, self.own_id >> 8, self.own_id & 0xFF])
        body += bytes(self.store[0:128])
        body += bytes([self.food & 0xFF, self.poop & 0xFF, self.mode_byte & 0xFF, self.ctrl_byte & 0xFF])
        self.lfsr = lfsr_clock(self.lfsr, 16)
        hi = self.lfsr & 0xFF
        lo = (self.lfsr >> 8) & 0xFF
        self.once = (hi << 8) | lo
        body += bytes([hi, lo])
        return body + bytes([checksum(body)])

    def flush_tx(self):
        """Send the armed frame (if any); returns list of frames put on air."""
        if not self.tx_busy:
            return []
        t = self.tx_type
        self.tx_busy = False
        self.tx_type = None
        if self.postcon:
            return []  # aborted before the first byte; dump once not redrawn
        if t == 0x02:
            return [self.build_dump()]
        if t == 0x04:
            return [build_frame(self.tx_status(), 0x04, self.own_id, self.tx_buffer)]
        if t == 0x08:
            return [build_frame(self.tx_status(), 0x08, self.own_id, bytes([self.parser.buf[0]]))]
        if t == 0x00:
            return [build_frame(self.tx_status(), 0x00, self.own_id)]
        return []

    # ---- receive ----
    def receive(self, raw: bytes):
        """Feed bytes through the badge parser; returns frames transmitted afterwards."""
        if self.hung:
            return []
        for b in raw:
            self.parser.on_byte(b)
            if self.hung:
                break
        return self.flush_tx()

    def revive(self):
        self.set_flag("dead", False)
        self.mode_byte = 0x02
        self.mode_timer = 0
        self.food, self.poop, self.poop_rem = 255, 0, 0
        self.flash_save = True

    def wipe_store(self):
        self.store = bytearray(128)

    def spend(self, data):
        """crypto.yaml:spend_handshake.badge_processing.pseudo_code."""
        p = decrypt_block(self.key, bytes(data))
        if self.tx_busy:
            return None
        if p[0] != (self.own_id >> 8) & 0xFF or p[1] != self.own_id & 0xFF:
            return None
        if p[2] != self.once >> 8 or p[3] != self.once & 0xFF:
            return None
        if sum(p) & 0xFF != 0:
            return None
        if self.count < self.spent:
            return None
        requested = (p[4] << 8) | p[5]
        if self.count - self.spent < requested:
            return None
        self.spent = self.spent + requested
        self.flash_save = True
        self.once = (~self.once) & 0x00FF
        self.lfsr = lfsr_clock(self.lfsr, 8)
        n0 = self.lfsr & 0xFF
        if n0 == p[2]:
            n0 = (n0 + 1) & 0xFF
        self.lfsr = lfsr_clock(self.lfsr, 8)
        n1 = self.lfsr & 0xFF
        if n1 == p[3]:
            n1 = (n1 + 1) & 0xFF
        c = build_confirm_plain(p, n0, n1)
        cipher = encrypt_block(self.key, c)
        self.arm(0x04, cipher)
        return cipher

    def process_frame(self, status, ftype, sid, data):
        """frames.yaml:processing_order.pseudocode."""
        if ftype == 0xDE and sid == RESET_ID and bytes(data) == RESET_DATA:          # 1
            self.wipe_store()
            self.flash_save = True
            self.mode_byte = 0
            self.food = self.poop = self.poop_rem = 0
        if sid >> 8 >= 0x03:                                                          # 2
            return
        if ftype == 0x05:                                                             # 3
            self.hyron_id = data[0] << 8 | data[1]
            self.hyron_set = True
        if self.hyron_set and sid == self.hyron_id:                                   # 4
            if self.flag("dead"):
                self.revive()
        if status & 0x01 and not self.flag("con_started"):                            # 5
            self.set_flag("con_started")
            self.mode_byte = 0x02
            self.mode_timer = 0
            self.food, self.poop, self.poop_rem = 255, 0, 0
            self.flash_save = True
        if sid == VENDO_ID:                                                           # 6
            if ftype == 0x01 and not self.tx_busy:
                self.arm(0x02)
            if ftype == 0x03:
                self.spend(data)
            tgt = data[0] << 8 | data[1] if len(data) >= 2 else None
            if ftype == 0x06 and tgt == self.own_id and not self.flag("quest_started"):
                self.set_flag("quest_started")
                self.flash_save = True
            if ftype == 0x09 and tgt == self.own_id and (data[2] << 8 | data[3]) == self.egg_from \
                    and self.flag("egg"):
                self.set_flag("egg", False)
                self.egg_from = VENDO_ID
                self.flash_save = True
            if ftype == 0x0A and tgt == self.own_id:
                if self.flag("uber"):
                    self.hung = True
                    raise Hung()
                self.set_flag("uber")
                self.flash_save = True
            if ftype == 0x0B and tgt == self.own_id and (self.quest_id >> 8) == 0x02 \
                    and (self.quest_id & 0xFF) != 0 and not self.flag("quest_done"):
                self.set_flag("quest_done")
                self.flash_save = True
        if self.flag("dead"):                                                         # 7
            if 0x0240 <= sid <= 0x027F:
                if self.flag("quest_started") and not self.flag("quest_done"):
                    self.quest_id = sid
                    self.flash_save = True
                self.revive()
            elif 0x02E0 <= sid <= 0x02FE:
                self.revive()
        if not self.flag("con_started") or self.flag("dead"):                         # 8
            return
        # 9: type 0c animation only
        if self.mode == 1:                                                            # 10
            return
        if not self.seen(sid):                                                        # 11
            self.count = (self.count + 1) & 0xFFFF
            if not self.flag("pink_eye") and (self.count & 0xFF) > 50:
                self.set_flag("pink_eye")
                self.sick_from = self.own_id
            self.set_seen(sid)
            self.flash_save = True
        if status & 0x02 and not self.flag("pink_eye"):                               # 12
            self.set_flag("pink_eye")
            self.sick_from = sid
            self.flash_save = True
        if 0x0200 <= sid <= 0x023F:                                                   # 13
            if not self.flag("egg"):
                self.set_flag("egg")
                self.egg_from = sid
                self.knocked_up = counter_add(self.knocked_up, 1, 2)
                self.flash_save = True
        elif 0x0280 <= sid <= 0x029F:
            self.food = 255 - self.poop
            self.ate = counter_add(self.ate, 1, 2)
        elif 0x02A0 <= sid <= 0x02BF:
            self.poop = 0
            self.poop_rem = 0
            self.pooped = counter_add(self.pooped, 1, 2)
        elif 0x02C0 <= sid <= 0x02DF:
            if self.flag("pink_eye") and not self.flag("cured"):
                self.set_flag("cured")
                self.flash_save = True
        elif 0x02E0 <= sid <= 0x02FF and ftype == 0x07:
            tgt, amount = data[0] << 8 | data[1], data[2]
            if self.food >= 81 and amount < self.food - 81 and tgt == self.own_id and not self.tx_busy:
                self.food -= amount
                self.arm(0x08)

    # ---- main loop (badge.yaml:main_loop_pass) ----
    def main_pass(self, elapsed=0, clock_lfsr=False, run_game_tick=False):
        if self.hung:
            return
        if self.flash_save and not self.postcon:
            self.flash_save = False
        if clock_lfsr:
            self.lfsr = lfsr_clock(self.lfsr, 8)
        if elapsed:
            self._time_counters(elapsed)
        if not self.flag("con_started") or self.flag("dead"):
            return
        if self.mode_timer == 0:                                     # mode_timer_transition
            if self.mode == 3:
                self.mode = 2
                self.mode_timer = 600
            elif self.mode == 2:
                self.mode = 1
                self.flash_save = True
        if run_game_tick:
            self._game_tick()

    def _time_counters(self, elapsed):
        if not self.flag("con_started"):
            return
        if self.flag("egg"):
            self.prego_time = counter_add(self.prego_time, elapsed, 3)
        if self.mode == 1:
            self.sleep_time = counter_add(self.sleep_time, elapsed, 3)
        if self.mode == 2:
            self.active_time = counter_add(self.active_time, elapsed, 3)
        if self.mode == 3:
            self.hyper_time = counter_add(self.hyper_time, elapsed, 3)

    def _game_tick(self):
        if self.game_tick != 0 or self.mode == 1:
            return
        self.game_tick = 45
        sick = self.flag("pink_eye") and not self.flag("cured")
        rate = (6 if sick else 4) if self.mode == 3 else (2 if sick else 1)
        if self.food >= rate:
            self.food -= rate
            self.poop_rem += rate
        else:
            self.food = (self.food - rate) & 0xFF
            if not self.undead:
                self.food = 0
                self.set_flag("dead")
                self.mode = 0
                self.died = counter_add(self.died, 1, 2)
                self.flash_save = True
        while self.poop_rem >= 3:
            self.poop_rem -= 3
            self.poop = min(self.poop + 1, 255)

    def timers_expire(self):
        """Let the mode timer run out until the badge is asleep (no LFSR clocks)."""
        for _ in range(3):
            if not self.flag("con_started") or self.flag("dead") or self.mode in (0, 1):
                break
            self.mode_timer = 0
            self.main_pass()

    def button(self):
        """badge.yaml:button.pseudo_code after debounce; returns frames sent."""
        if self.hung or self.flag("dead"):
            return []
        if not self.flag("con_started"):
            return []
        self.mode_byte |= 0x03
        self.mode_timer = 300
        self.clicks = counter_add(self.clicks, 1, 3)
        if not self.tx_busy:
            self.arm(0x00)
        return self.flush_tx()

    # ---- helpers for emulation from a dump ----
    @classmethod
    def from_dump(cls, own_id, key, dump_data: bytes, count=None, mode_timer=600):
        b = cls(own_id, key, flash_store_wire=bytes(dump_data[0:128]))
        # boot() set the own bit; a dump is authoritative, so restore its bitmap exactly
        b.store = bytearray(dump_data[0:128])
        b.food, b.poop = dump_data[128], dump_data[129]
        b.mode_byte, b.ctrl_byte = dump_data[130], dump_data[131]
        b.once = (dump_data[132] << 8) | dump_data[133]
        b.count = b.seen_count() if count is None else count
        b.mode_timer = mode_timer if b.mode in (2, 3) else 0
        b.game_tick = 45
        return b

    def dump_fields(self):
        data = bytes(self.store[0:128]) + bytes([self.food, self.poop, self.mode_byte, self.ctrl_byte,
                                                 self.once >> 8, self.once & 0xFF])
        return decode_dump_data(data)


class BadgeParser:
    """frames.yaml:badge_parser.pseudocode."""

    def __init__(self, badge):
        self.badge = badge
        self.seq = 0
        self.sum = 0
        self.remaining = 0
        self.status = self.type = self.idH = self.idL = 0
        self.buf = bytearray(10)
        self.accepted = []  # frames passed to process_frame (for tests)

    def reset(self):
        self.seq = 0
        self.sum = 0

    def on_byte(self, b):
        if self.seq <= 5:
            if b == HEADER[self.seq]:
                self.seq += 1
                if self.seq == 6:
                    self.sum = 0x3B
            else:
                self.reset()
            return
        if self.seq == 6:
            self.status = b
            self.sum = (self.sum + b) & 0xFF
            self.seq = 7
            return
        if self.seq == 7:
            self.type = b
            self.sum = (self.sum + b) & 0xFF
            if b not in RX_LEN:
                self.reset()
                return
            self.remaining = RX_LEN[b]
            self.seq = 8
            return
        if self.seq == 8:
            self.idH = b
            self.sum = (self.sum + b) & 0xFF
            self.seq = 9
            return
        if self.seq == 9:
            self.idL = b
            self.sum = (self.sum + b) & 0xFF
            self.seq = 10
            if (self.idH << 8 | self.idL) == self.badge.own_id:
                self.reset()
            return
        if self.seq == 10:
            if self.remaining != 0:
                self.buf[self.remaining - 1] = b
                self.sum = (self.sum + b) & 0xFF
                self.remaining -= 1
                if self.remaining == 0:
                    self.seq = 11
                return
            self.seq = 11
        if self.seq == 11:
            self.sum = (self.sum + b) & 0xFF
            if self.sum == 0:
                n = RX_LEN[self.type]
                data = bytes(reversed(self.buf[:n]))
                sid = self.idH << 8 | self.idL
                self.accepted.append(build_frame(self.status, self.type, sid, data))
                self.reset()
                self.badge.process_frame(self.status, self.type, sid, data)
                return
            self.reset()
            return
        self.reset()


def badge_parser_frames(stream: bytes, own_id=0x0123):
    """Frames a badge parser accepts from a byte stream (no state effects reported)."""
    b = Badge(own_id, bytes(10))
    b.store[0] = 0  # pre-con: no side effects of interest
    for x in stream:
        b.parser.on_byte(x)
        b.tx_busy = False
    return b.parser.accepted
