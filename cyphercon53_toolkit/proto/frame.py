"""IR frame layer: "Smash?" + status + type + id(2) + data + checksum.

The checksum byte makes the sum of every byte in the frame zero mod 256.
Physical layer (not modelled here): 3000 baud 8N1 on a ~38 kHz carrier (badge asm 2291-2313).
The HackIR bridge speaks 4800 8N1 to its host and re-clocks to 3000 on the IR side, so a
PC sees plain bytes at 4800; anything driving an IR LED directly must use 3000.
"""
from dataclasses import dataclass

HEADER = b"Smash?"
VENDO_ID = 0x02FF
START_BUTTON_ID = 0x02FE

T_PING, T_DUMP_REQ, T_DUMP, T_SPEND, T_CONFIRM = 0x00, 0x01, 0x02, 0x03, 0x04
T_HBDH, T_QUEST_START, T_FOOD_REQ, T_FOOD_OK, T_CLEAR_EGG = 0x05, 0x06, 0x07, 0x08, 0x09
T_UBER, T_QUEST_DONE, T_MINE, T_RESET = 0x0A, 0x0B, 0x0C, 0xDE

# data length by type, for frames a badge will accept or emit
DATA_LEN = {
    T_PING: 0, T_DUMP_REQ: 0, T_DUMP: 134, T_SPEND: 10, T_CONFIRM: 10,
    T_HBDH: 2, T_QUEST_START: 2, T_FOOD_REQ: 3, T_FOOD_OK: 1, T_CLEAR_EGG: 4,
    T_UBER: 2, T_QUEST_DONE: 2, T_MINE: 0, T_RESET: 4,
}

STATUS_CON_START = 0x01
STATUS_SICK = 0x02


@dataclass
class Frame:
    status: int
    type: int
    badge_id: int
    data: bytes = b""

    def encode(self):
        body = HEADER + bytes([self.status & 0xFF, self.type & 0xFF,
                               (self.badge_id >> 8) & 0xFF, self.badge_id & 0xFF]) + bytes(self.data)
        return body + bytes([(-sum(body)) & 0xFF])


def checksum_ok(raw):
    return sum(raw) & 0xFF == 0


def decode(raw, strict_len=True):
    """Decode one complete frame. Raises ValueError on any malformation."""
    raw = bytes(raw)
    if len(raw) < 11 or raw[:6] != HEADER:
        raise ValueError("bad header")
    if not checksum_ok(raw):
        raise ValueError("bad checksum")
    f = Frame(raw[6], raw[7], (raw[8] << 8) | raw[9], raw[10:-1])
    if strict_len and f.type in DATA_LEN and len(f.data) != DATA_LEN[f.type]:
        raise ValueError("bad length %d for type 0x%02x" % (len(f.data), f.type))
    return f


def split_stream(buf):
    """Split a byte stream into frames using the per-type lengths. Returns (frames, leftover).

    Frames with unknown types or bad checksums are skipped by resyncing on the next header.
    """
    buf = bytes(buf)
    out = []
    i = 0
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
        end = j + 10 + n + 1
        if len(buf) < end:
            return out, buf[j:]
        raw = buf[j:end]
        if checksum_ok(raw):
            out.append(decode(raw))
            i = end
        else:
            i = j + 1


def reset_frame():
    """Unauthenticated factory reset: type 0xDE, id 0xADBE, data EF 29 D6 A2."""
    return Frame(0x00, T_RESET, 0xADBE, bytes.fromhex("ef29d6a2")).encode()
