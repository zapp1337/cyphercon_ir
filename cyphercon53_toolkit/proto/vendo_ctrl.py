"""Model of the vending-machine controller board as seen from the Perl server.

Source of truth: workbook sheet "Vendo coms" and how Vendo_server.pl / Vendo_test.pl
use the port. The controller firmware itself is not in the published repo, so anything
the server never exercises is an assumption and is marked ASSUMED.

Host side: 57600 8N1, commands are  "Vendo" cmd len data[len] CR LF.
"""
from . import frame

KEY_CODES = {**{str(d): d for d in range(1, 10)}, "0": 10, "A": 11, "B": 12, "C": 13, "D": 14,
             "E": 15, "F": 16, "G": 17, "H": 18, "U": 19, "Z": 20}   # U = up, Z = down/enter

ST_KEYS, ST_BADGE, ST_IRBUF = 0x01, 0x02, 0x04
RX_TYPES = (frame.T_DUMP, frame.T_CONFIRM, frame.T_FOOD_OK)   # "only supports rcv of message types 2, 4, and 8"


class VendoController:
    def __init__(self):
        self._in = b""
        self.keys = []            # pending key codes
        self.badge_present = False
        self.ir_buffer = None     # one raw frame, or None
        self.display_raw = b""
        self.dispensed = []       # (row, col)
        self.ir_sent = []         # raw frames the controller transmitted
        self.ir_tx = lambda raw: []   # medium: called with a raw frame, returns raw frames heard back

    # ---- front panel / socket -------------------------------------------------
    def press(self, text):
        self.keys.extend(KEY_CODES[c] for c in text)

    def ir_receive(self, raw):
        """A frame arrives at the socket's IR receiver."""
        raw = bytes(raw)
        if raw[:6] != frame.HEADER or not frame.checksum_ok(raw):
            return False                      # "If invalid the packet is tossed"
        if raw[7] not in RX_TYPES:
            return False
        if self.ir_buffer is None:            # ASSUMED: a full buffer keeps its first packet
            self.ir_buffer = raw
        return True

    # ---- host serial ----------------------------------------------------------
    def status(self):
        return (ST_KEYS if self.keys else 0) | (ST_BADGE if self.badge_present else 0) | \
               (ST_IRBUF if self.ir_buffer is not None else 0)

    def feed(self, data):
        """Bytes from the server in, reply bytes out."""
        self._in += data
        out = b""
        while True:
            i = self._in.find(b"Vendo")
            if i < 0:
                self._in = self._in[-4:]
                break
            if len(self._in) < i + 7:
                break
            cmd, n = self._in[i + 5], self._in[i + 6]
            if len(self._in) < i + 7 + n + 2:
                break
            payload = self._in[i + 7:i + 7 + n]
            self._in = self._in[i + 7 + n + 2:]
            out += self._command(cmd, payload)
        return out

    def _command(self, cmd, p):
        if cmd == 0x00:
            return b"Reset\r\n"
        if cmd == 0x01 and len(p) == 5:
            self.display_raw = p
            return b"Done\r\n"
        if cmd == 0x02 and len(p) == 2:
            if p[0] > 7 or p[1] > 9:
                return b"Error\r\n"           # ASSUMED wording; sheet says "returns error"
            self.dispensed.append((p[0], p[1]))
            return b"Done\r\n"            # ASSUMED immediate; the server waits up to 20 s for it (srv 596-602)
        if cmd == 0x03:
            return bytes([self.status()]) + b"Done\r\n"
        if cmd == 0x04:
            if not self.keys:
                return b"Error\r\n"           # sheet: "if buffer is empty this command returns an error"
            k, self.keys = self.keys, []
            return bytes([len(k)]) + bytes(k) + b"\r\nDone\r\n"
        if cmd == 0x05 and 1 <= len(p) <= 16:
            raw = frame.Frame(0x00, p[0], frame.VENDO_ID, p[1:]).encode()
            self.ir_sent.append(raw)
            for reply in self.ir_tx(raw) or []:
                self.ir_receive(reply)
            return b"Done\r\n"
        if cmd == 0x06:
            raw, self.ir_buffer = self.ir_buffer, None
            if raw is None:
                return b"\r\nDone\r\n"        # ASSUMED: empty buffer returns just the trailer
            return bytes([len(raw)]) + raw + b"\r\nDone\r\n"
        return b"Error\r\n"
