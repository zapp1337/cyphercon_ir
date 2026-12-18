"""Clean-room implementation of the Cyphercon 9 badge IR protocol.

Written only from analysis/spec_c9/ (README.md, network.yaml, messages.yaml).
Standard library only.

Levels:
  link          LINK constants
  packet_codec  checksum(), build_tx_buffer(), build_wire(), decode_wire()
  receiver      RxRing (48-byte ring, end-anchored acceptance checks)
  full_badge    Badge (dispatch, alias/social memory, inbox, relay queues,
                echo counting, tx_page/tx_broadcast, announce, compose)
"""

SYNC = 0x16
SYNCWORD = bytes([SYNC] * 4)
HEADER_LEN = 15
MAX_BODY = 32
RX_BUFFER_LEN = 48
TX_BUFFER_LEN = 48
MATCH_LEN = 47

# --- link (network.yaml physical) -------------------------------------------
LINK = {
    "uart": 0,
    "baudrate": 3000,
    "tx_pin": 16,
    "rx_pin": 17,
    "bits": 8,
    "parity": None,
    "stop": 1,
    "bit_order": "lsb_first",
    "carrier_sm_freq_hz": 152000,
    "carrier_set_base_pin": 18,
    "carrier_jmp_pin": 16,
    "carrier_in_base_pin": 16,
    "carrier_clocks_per_period": 4,
    "carrier_high_clocks": 2,
    "carrier_hz": 38000,
    "carrier_on_when_uart_line": 0,
    "writes_per_byte": 1,
    "flush_per_byte": 1,
    "boot_transmits_nothing": True,
}

# --- badge types (README section 2, network.yaml source_id.serial_ranges) ---


def serial_to_type(index):
    if index == 0:
        return 0
    if 1 <= index <= 25:
        return 1
    if 26 <= index <= 100:
        return 2
    if 101 <= index <= 110:
        return 3
    if 111 <= index <= 220:
        return 4
    if 221 <= index <= 660:
        return 5
    if 661 <= index <= 675:
        return 6
    return 0


# --- packet codec ------------------------------------------------------------


def checksum(event_id, to_index, from_index, body):
    """Plain integer sum of body_length(2) event(1) from(2) to(2) body(n)."""
    n = len(body)
    s = (n >> 8) + (n & 0xFF) + (event_id & 0xFF)
    s += (from_index >> 8) + (from_index & 0xFF)
    s += (to_index >> 8) + (to_index & 0xFF)
    s += sum(body)
    return s


def build_tx_buffer(event_id, to_index, from_index, body):
    """tx_buffer[0:15+n] in index order (big-endian fields)."""
    body = bytes(body)
    n = len(body)
    buf = bytearray()
    buf += SYNCWORD
    buf += checksum(event_id, to_index, from_index, body).to_bytes(4, "big")
    buf += n.to_bytes(2, "big")
    buf.append(event_id & 0xFF)
    buf += from_index.to_bytes(2, "big")
    buf += to_index.to_bytes(2, "big")
    buf += body
    return bytes(buf)


def build_wire(event_id, to_index, from_index, body):
    """Bytes in transmit order: tx_buffer reversed (body reversed first, sync last)."""
    return build_tx_buffer(event_id, to_index, from_index, body)[::-1]


class RxRing:
    """The firmware's 48-byte circular receive buffer; pointer = newest byte."""

    def __init__(self):
        self.buf = bytearray(RX_BUFFER_LEN)
        self.pointer = 0

    def push(self, b):
        self.pointer = (self.pointer + 1) % RX_BUFFER_LEN
        self.buf[self.pointer] = b

    def peek(self, d):
        return self.buf[(self.pointer + d) % RX_BUFFER_LEN]

    def check_syncword(self):
        return all(self.peek(-k) == SYNC for k in range(4))

    def body_length(self):
        return self.peek(-9) + 256 * self.peek(-8)

    def checksum_field(self):
        return (self.peek(-7) + 256 * self.peek(-6)
                + 65536 * self.peek(-5) + 16777216 * self.peek(-4))

    def tally(self, n):
        return sum(self.peek(-k) for k in range(8, 15 + n))

    def check_checksum(self):
        n = self.body_length()
        if n > MAX_BODY:
            return False
        return self.checksum_field() == self.tally(n)

    def event_id(self):
        return self.peek(-10)

    def from_index(self):
        return self.peek(-12) + 256 * self.peek(-11)

    def to_index(self):
        return self.peek(-14) + 256 * self.peek(-13)

    def body(self, n=None):
        if n is None:
            n = self.body_length()
        # peek has a single wrap correction: indices beyond -48 are not defined;
        # n <= 33 keeps -15-i >= -47.
        n = min(n, RX_BUFFER_LEN - 15)
        return bytes(self.peek(-15 - i) for i in range(n))

    def decode(self):
        n = self.body_length()
        return {
            "check_syncword": self.check_syncword(),
            "check_checksum": self.check_checksum(),
            "event_id": self.event_id(),
            "to_index": self.to_index(),
            "from_index": self.from_index(),
            "body_length": n,
            "checksum_field": self.checksum_field(),
            "body": self.body(n).hex(),
        }


def decode_wire(wire):
    """Feed wire bytes into a fresh (zeroed) ring and decode at the last byte."""
    r = RxRing()
    for b in wire:
        r.push(b)
    return r.decode()


class Sniffer:
    """Receiver level: check after every byte (bytewise), no own-tx filter."""

    def __init__(self):
        self.ring = RxRing()

    def feed(self, data):
        out = []
        for b in data:
            self.ring.push(b)
            if self.ring.check_syncword():
                ok = self.ring.check_checksum()
                rec = {"checksum_and_length": ok}
                if ok:
                    d = self.ring.decode()
                    rec.update({k: d[k] for k in ("event_id", "to_index", "from_index", "body_length", "body")})
                out.append(rec)
        return out


# --- full badge --------------------------------------------------------------


class BadgeCrash(Exception):
    def __init__(self, etype, raised_at):
        super().__init__("%s at %s" % (etype, raised_at))
        self.etype = etype
        self.raised_at = raised_at


class MemFile:
    """Flash file: writes past the end extend it with 00; reads past end give 00."""

    def __init__(self, size):
        self.data = bytearray(size)

    def write_byte(self, offset, value):
        if offset >= len(self.data):
            self.data.extend(bytes(offset + 1 - len(self.data)))
        self.data[offset] = value

    def read_byte(self, offset):
        return self.data[offset] if offset < len(self.data) else 0

    def read(self, offset, n):
        return bytes(self.read_byte(offset + i) for i in range(n))


def pad(text, fill=0x20, n=16):
    b = text.encode("ascii") if isinstance(text, str) else bytes(text)
    return (b + bytes([fill]) * n)[:n]


SOCIAL_SIZE = 676
ALIAS_SIZE = 676 * 16
INBOX_SIZE = 705
INBOX_LAST = 704
QUEUE_SIZE = 176
ENTRY = 22


class Badge:
    def __init__(self, serial, own_alias):
        self.serial = serial
        self.social = MemFile(SOCIAL_SIZE)
        self.alias = MemFile(ALIAS_SIZE)
        self.inbox = MemFile(INBOX_SIZE)
        # boot: slot 0 label, own alias
        label = "BROADCAST" if serial_to_type(serial) in (1, 2) else "/dev/null"
        self._write_alias_raw(0, pad(label))
        self._write_alias_raw(serial, pad(own_alias) if isinstance(own_alias, str) else bytes(own_alias))
        self.queue = bytearray(QUEUE_SIZE)
        self.queue_pointer = 0
        self.tx_buffer = bytearray(TX_BUFFER_LEN)
        self.ring = RxRing()
        self.idle_scroll_15 = 0
        self.calls = []
        self.sleep = 0.0
        self.transmitted = []
        self.stopped = False
        self.crash = None

    # ---- files
    def _write_alias_raw(self, index, alias16):
        for k in range(16):
            self.alias.write_byte(index * 16 + k, alias16[k])

    def read_alias_memory(self, index):
        return self.alias.read(index * 16, 16)

    def write_social_memory(self, index, value):
        self.social.write_byte(index, value)

    def read_social_memory(self, index):
        return self.social.read_byte(index)

    def write_alias_memory(self, index, alias):
        for k in range(16):
            if k >= len(alias):
                raise BadgeCrash("IndexError", "main.py:1266 write_alias_memory")
            self.alias.write_byte(index * 16 + k, alias[k])

    # ---- timing side effects
    def led_pulse(self):
        self.sleep += 0.02

    def ring_motor(self):
        self.sleep += 0.2

    def pico_pulse(self):
        self.sleep += 0.02

    # ---- transmit
    def write_packet(self, event_id, to_index, from_index, body):
        b = self.tx_buffer
        n = len(body)
        b[0:4] = SYNCWORD
        b[8:10] = n.to_bytes(2, "big")
        b[10] = event_id & 0xFF
        b[11:13] = from_index.to_bytes(2, "big")
        b[13:15] = to_index.to_bytes(2, "big")
        b[15:15 + n] = body
        b[4:8] = sum(b[8:15 + n]).to_bytes(4, "big")

    def tx(self, body_len):
        self.idle_scroll_15 = 5
        last = 15 + body_len - 1
        wire = bytes(self.tx_buffer[last - i] for i in range(15 + body_len))
        self.transmitted.append(wire)
        self.pico_pulse()
        return wire

    def tx_page(self, to_index, from_index, alias, text):
        body = bytearray(32)
        body[0:16] = alias
        body[16:32] = text
        event = 4 if to_index == 0 else 3
        self.write_packet(event, to_index, from_index, bytes(body))
        return self.tx(32)

    def tx_broadcast(self, to_index, from_index, alias, text):
        body = bytearray(32)
        body[0:16] = alias
        body[16:32] = text
        self.write_packet(4, to_index, from_index, bytes(body))
        return self.tx(32)

    def announce(self):
        """Idle mode, red button released."""
        return self.tx_page(self.serial, self.serial, self.read_alias_memory(self.serial), bytes(16))

    def compose_send(self, contact, text16):
        """Compose II + red button: queued in queue 0 as event 3."""
        self.add_queue_entry(0, 0, 3, contact, self.serial, bytes(text16))

    # ---- queues
    def _eo(self, q, i):
        return q * 88 + i * ENTRY

    def read_entry(self, q, i):
        o = self._eo(q, i)
        qb = self.queue
        return {
            "count": qb[o],
            "event_id": qb[o + 1],
            "to_index": int.from_bytes(qb[o + 2:o + 4], "big"),
            "from_index": int.from_bytes(qb[o + 4:o + 6], "big"),
            "text": bytes(qb[o + 6:o + 22]),
        }

    def write_queue_entry(self, q, i, count, event_id, to_index, from_index, text):
        o = self._eo(q, i)
        qb = self.queue
        qb[o] = count
        qb[o + 1] = event_id
        qb[o + 2:o + 4] = to_index.to_bytes(2, "big")
        qb[o + 4:o + 6] = from_index.to_bytes(2, "big")
        qb[o + 6:o + 22] = text  # slice assignment: may resize (defect D4)

    def add_queue_entry(self, q, count, event_id, to_index, from_index, text):
        for i in (2, 1, 0):
            e = self.read_entry(q, i)
            self.write_queue_entry(q, i + 1, e["count"], e["event_id"], e["to_index"], e["from_index"], e["text"])
        self.write_queue_entry(q, 0, count, event_id, to_index, from_index, text)

    def match_queue_entry(self, q, event_id, from_index, to_index, text):
        for i in range(4):
            e = self.read_entry(q, i)
            if (e["event_id"], e["from_index"], e["to_index"], e["text"]) == (event_id, from_index, to_index, bytes(text)):
                return i
        return None

    def increment_queue_count(self, q, i):
        self.calls.append("increment_queue_count")
        o = self._eo(q, i)
        self.queue[o] = min(self.queue[o] + 1, 255)

    def relay_add_entry(self, event_id, from_index, to_index, text):
        self.calls.append("relay_add_entry")
        q = 0 if from_index == self.serial else 1
        i = self.match_queue_entry(q, event_id, from_index, to_index, text)
        if i is not None:
            self.increment_queue_count(q, i)
        else:
            self.add_queue_entry(q, 0, event_id, to_index, from_index, text)
            self.led_pulse()
            self.led_pulse()

    def queue_step(self):
        p = self.queue_pointer
        e = self.read_entry(0, p)
        if e["count"] < 4 and e["from_index"] == self.serial:
            self._send_entry(e)
        e = self.read_entry(1, p)
        if e["count"] < 4:
            self._send_entry(e)
        self.queue_pointer = (p + 1) % 4

    def _send_entry(self, e):
        alias = self.read_alias_memory(e["from_index"])
        if e["event_id"] == 3:
            self.tx_page(e["to_index"], e["from_index"], alias, e["text"])
        elif e["event_id"] == 4:
            self.tx_broadcast(e["to_index"], e["from_index"], alias, e["text"])

    # ---- inbox
    def inbox_next_entry(self):
        slot = self.inbox.read_byte(INBOX_LAST) + 1
        if slot > 31:
            slot = 0
        self.inbox.write_byte(INBOX_LAST, slot)
        return slot

    def write_inbox_memory(self, slot, unread, event_id, from_index, to_index, text):
        o = slot * 22
        hdr = bytes([unread, event_id]) + from_index.to_bytes(2, "big") + to_index.to_bytes(2, "big")
        for k, v in enumerate(hdr):
            self.inbox.write_byte(o + k, v)
        for k in range(16):
            if k >= len(text):
                raise BadgeCrash("IndexError", "main.py:1342 write_inbox_memory")
            self.inbox.write_byte(o + 6 + k, text[k])

    def inbox_duplicate(self, event_id, from_index, to_index, text):
        for s in range(32):
            o = s * 22
            r = self.inbox.read(o, 22)
            if (r[1] == event_id and int.from_bytes(r[2:4], "big") == from_index
                    and int.from_bytes(r[4:6], "big") == to_index and r[6:22] == bytes(text)):
                return True
        return False

    def inbox_add_entry(self, event_id, from_index, to_index, text):
        self.calls.append("inbox_add_entry")
        if self.inbox_duplicate(event_id, from_index, to_index, text):
            return
        slot = self.inbox_next_entry()
        self.write_inbox_memory(slot, 1, event_id, from_index, to_index, text)
        self.ring_motor()
        self.led_pulse()

    # ---- handlers
    def note_alias(self, from_index, alias):
        self.calls.append("note_alias")
        if from_index == 0:
            return  # "ghosts are not real"
        self.write_social_memory(from_index, 1)
        self.write_alias_memory(from_index, alias)

    def handle_page(self, to_index, from_index, body):
        self.calls.append("handle_page")
        alias = body[0:16]
        text = body[16:32]
        self.note_alias(from_index, alias)
        if to_index == self.serial:
            self.inbox_add_entry(3, from_index, to_index, text)
        else:
            self.relay_add_entry(3, from_index, to_index, text)

    def handle_broadcast(self, origin, to_index, from_index, body):
        self.calls.append("handle_broadcast")
        alias = body[0:16]
        text = body[16:32]
        if origin:
            self.note_alias(from_index, alias)
        elif self.read_social_memory(from_index) == 0:
            self.note_alias(from_index, alias)
        if serial_to_type(from_index) in (1, 2):
            self.inbox_add_entry(4, from_index, to_index, text)
        self.relay_add_entry(4, from_index, to_index, text)

    def handle_echo(self, to_index, from_index, body):
        self.calls.append("handle_echo")
        text = body[16:32]
        i = self.match_queue_entry(0, 3, from_index, to_index, text)
        if i is not None:
            self.increment_queue_count(0, i)

    def handle(self, event_id, to_index, from_index, body_length, body):
        self.idle_scroll_15 = 6
        if from_index == self.serial:
            self.handle_echo(to_index, from_index, body)
            return
        if event_id == 3:
            if to_index == 0:
                self.handle_broadcast(True, 0, from_index, body)
            else:
                self.handle_page(to_index, from_index, body)
        elif event_id == 4:
            self.handle_broadcast(False, to_index, from_index, body)
        elif event_id == 5:
            self.calls.append("handle_command")
            raise BadgeCrash("TypeError", "main.py:783 handle")
        elif event_id == 7:
            self.calls.append("handle_chat")
            raise BadgeCrash("TypeError", "main.py:785 handle")

    # ---- receive
    def tx_buffer_match(self):
        match = True
        for i in range(MATCH_LEN):
            if self.tx_buffer[i] != self.ring.peek(-i):
                match = False
            self.tx_buffer[i] = 0
        return match

    def network_step(self, new_bytes):
        """One main-loop network_step with the bytes the UART had waiting.

        Returns None if nothing was read, 'miss' if the newest byte does not end a
        sync word, else a hit dict. Raises BadgeCrash (badge stops)."""
        if self.stopped:
            raise RuntimeError("badge stopped")
        if not new_bytes:
            return None
        for b in new_bytes:
            self.ring.push(b)
        if not self.ring.check_syncword():
            return "miss"
        hit = {"syncword": True}
        if not self.ring.check_checksum():
            hit["checksum_and_length"] = False
            hit["verdict"] = "rejected"
            return hit
        hit["checksum_and_length"] = True
        m = self.tx_buffer_match()
        hit["matches_own_tx_buffer"] = m
        if m:
            hit["verdict"] = "dropped_own_transmission"
            return hit
        hit["verdict"] = "handled"
        r = self.ring
        n = r.body_length()
        pkt = {"event_id": r.event_id(), "to_index": r.to_index(), "from_index": r.from_index(),
               "body_length": n, "body": r.body(n)}
        hit["packet"] = pkt
        try:
            self.handle(pkt["event_id"], pkt["to_index"], pkt["from_index"], n, pkt["body"])
        except BadgeCrash as e:
            self.stopped = True
            self.crash = e
            hit["crash"] = e
        return hit

    # ---- state snapshot (vector state_after format)
    def snapshot(self):
        inbox = []
        for s in range(32):
            r = self.inbox.read(s * 22, 22)
            if r[0] != 0:
                inbox.append({"slot": s, "unread": r[0], "event_id": r[1],
                              "from_index": int.from_bytes(r[2:4], "big"),
                              "to_index": int.from_bytes(r[4:6], "big"),
                              "text": r[6:22].hex()})
        ones = [i for i, v in enumerate(self.social.data) if v == 1]

        def qlist(q):
            out = []
            for i in range(4):
                o = self._eo(q, i)
                if o + ENTRY > len(self.queue):
                    out.append({"slot": i, "note": "slot no longer complete: queue bytearray is %d bytes" % len(self.queue)})
                    continue
                if not any(self.queue[o:o + ENTRY]):
                    continue
                e = self.read_entry(q, i)
                out.append({"slot": i, "count": e["count"], "event_id": e["event_id"],
                            "to_index": e["to_index"], "from_index": e["from_index"],
                            "text": e["text"].hex(), "stale": e["count"] >= 4})
            return out

        return {
            "inbox": inbox,
            "inbox_last": self.inbox.read_byte(INBOX_LAST),
            "social_memory_ones": ones,
            "aliases_written": {str(i): self.read_alias_memory(i).hex() for i in ones},
            "queue0_own": qlist(0),
            "queue1_relay": qlist(1),
            "queue_bytearray_length": len(self.queue),
            "file_sizes": {"alias_memory": len(self.alias.data), "inbox_memory": len(self.inbox.data),
                           "social_memory": len(self.social.data)},
            "tx_buffer_all_zero": not any(self.tx_buffer[:MATCH_LEN]),
            "idle_scroll_15": self.idle_scroll_15,
        }
