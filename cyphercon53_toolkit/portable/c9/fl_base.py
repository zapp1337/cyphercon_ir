# fl_base.py - flamingo tool, part 1 of 4: constants, menu tables, the transmit gate and the key store.
#
# The app is split over fl_base.py, fl_act.py, fl_view.py and flamingo.py only so that each file is small
# enough to be compiled on the badge with memory to spare. See flamingo.py for the overview.

import cyphercon53 as cc

S_SNIFF, S_READ, S_FARM, S_PING, S_FLAGS, S_DEBIT, S_BADGE, S_VENDO, S_DANGER = 0, 1, 2, 3, 4, 5, 6, 7, 8
N_SCREENS = 9
BUSY_FARM, BUSY_SERVE, BUSY_CONFIRM = 1, 2, 3

TYPE_NAMES = {0: "PING", 1: "DREQ", 2: "DUMP", 3: "SPEND", 4: "CONF", 5: "HYR0N", 6: "QSTRT", 7: "FREQ", 8: "FOK",
              9: "CLEGG", 0x0A: "UBER", 0x0B: "QDONE", 0x0C: "MINE", 0xDE: "RESET"}
MODES = ("dead", "slep", "actv", "hypr")
PLANS = ("honst", "plain", "red", "wrap")       # cc.Badge, then cc.EvilBadge plans 0, 1, 2

# FLAGS menu: (label, kind, frame type or sender id)
#   t  frame from 0x02FF with the target id as data      e  clear egg (needs the egg's origin from a dump)
#   f  food request, answered with a type 08             h  set the Hyr0n id (sender = that id, so it also matches)
#   m  mine animation                                    p  a ping from an id whose class has an effect
FLAG_MENU = (("quest start", "t", 0x06), ("quest done", "t", 0x0B), ("clear egg", "e", 0x09), ("food req", "f", 0x07),
             ("set hyr0n", "h", 0x05), ("mine anim", "m", 0x0C), ("egg   0200", "p", 0x0200),
             ("token 0240", "p", 0x0240), ("feed  0280", "p", 0x0280), ("flush 02A0", "p", 0x02A0),
             ("cure  02C0", "p", 0x02C0), ("rez   02E0", "p", 0x02E0))

# cursor stops: (attribute, step, low, high, wraps, row, column)
_FARM_STOPS = (("farm_first", 256, 0, 0x2FF, 0, 0, 5), ("farm_first", 16, 0, 0x2FF, 0, 0, 6),
               ("farm_first", 1, 0, 0x2FF, 0, 0, 7), ("farm_last", 256, 0, 0x2FF, 0, 0, 9),
               ("farm_last", 16, 0, 0x2FF, 0, 0, 10), ("farm_last", 1, 0, 0x2FF, 0, 0, 11),
               ("farm_rep", 1, 1, 3, 0, 0, 14))
_PING_STOPS = (("ping_what", 1, 0, 1, 1, 0, 6), ("ping_id", 256, 0, 0x2FF, 0, 1, 4), ("ping_id", 16, 0, 0x2FF, 0, 1, 5),
               ("ping_id", 1, 0, 0x2FF, 0, 1, 6), ("ping_st", 1, 0, 3, 1, 1, 11))
_FLAG_T = (("flag_sel", 1, 0, len(FLAG_MENU) - 1, 1, 0, 5), ("target", 256, 0, 0x2FF, 0, 1, 4),
           ("target", 16, 0, 0x2FF, 0, 1, 5), ("target", 1, 0, 0x2FF, 0, 1, 6))
_FLAG_F = _FLAG_T + (("flag_amt", 10, 1, 173, 0, 1, 13), ("flag_amt", 1, 1, 173, 0, 1, 14))
_FLAG_H = (_FLAG_T[0], ("flag_hid", 256, 0, 0x2FF, 0, 1, 10), ("flag_hid", 16, 0, 0x2FF, 0, 1, 11),
           ("flag_hid", 1, 0, 0x2FF, 0, 1, 12))
_DEBIT_STOPS = (("debit_n", 10000, 0, 65535, 0, 0, 11), ("debit_n", 1000, 0, 65535, 0, 0, 12),
                ("debit_n", 100, 0, 65535, 0, 0, 13), ("debit_n", 10, 0, 65535, 0, 0, 14),
                ("debit_n", 1, 0, 65535, 0, 0, 15))
_BADGE_STOPS = (("badge_id", 256, 0, 0x2FF, 0, 0, 7), ("badge_id", 16, 0, 0x2FF, 0, 0, 8),
                ("badge_id", 1, 0, 0x2FF, 0, 0, 9), ("badge_plan", 1, 0, 3, 1, 0, 11),
                ("badge_seen", 100, 1, 767, 0, 1, 5), ("badge_seen", 10, 1, 767, 0, 1, 6),
                ("badge_seen", 1, 1, 767, 0, 1, 7))
_VENDO_STOPS = (("vendo_act", 1, 0, 1, 1, 0, 0), ("vendo_item", 1, 1, 38, 1, 1, 2))
_DANGER_STOPS = (("danger_sel", 1, 0, 1, 1, 0, 7),)


def _hex(b):
    return "".join(["%02x" % x for x in b])


def _flags(v):
    return "".join(["CPHEQDUX"[i] if v & (1 << i) else "-" for i in range(8)])


def _st(v):
    return ("C" if v & 1 else "-") + ("S" if v & 2 else "-")


class TxBlocked(Exception):
    pass


class Gate:
    """The only way to the IR LED.

    Shut except while a red-button action is running; passes only single valid frames; passes a type 0xDE
    (reset) or 0x0A (uber) frame only against a one-shot permit, which the DANGER screen grants after the red
    button has been seen held for three seconds on its confirmation screen and is still down.
    """

    def __init__(self, ir):
        self.ir = ir
        self.open = False        # True only while a red-button action is running
        self.danger = 0          # how many type 0xDE / 0x0A frames may pass
        self.sent = 0            # frames passed since start-up

    def write(self, data):
        if not self.open:
            raise TxBlocked("no user action is running")
        f = cc.parse(data)
        if f is None:
            raise TxBlocked("not one valid frame")
        if f[1] == cc.T_RESET or f[1] == cc.T_UBER:
            if self.danger <= 0:
                raise TxBlocked("destructive frame without confirmation")
            self.danger -= 1
        self.ir.write(data)
        self.sent += 1

    def read(self, timeout_ms):
        return self.ir.read(timeout_ms)

    def stale(self):
        return self.ir.stale()


class KeyStore:
    """Keys by badge id from the file tools/pack_keys.py makes: one seek and one 11-byte read per lookup."""

    MAGIC = b"C53KEYS1"

    def __init__(self, opener, name="keys.bin"):
        self._open, self.name = opener, name
        self.ok = False
        try:
            f = opener(name, "rb")
            self.ok = f.read(8) == self.MAGIC
            f.close()
        except OSError:
            pass

    def get(self, badge_id, default=None):
        if not self.ok or badge_id < 0 or badge_id > 0x2FF:
            return default
        f = self._open(self.name, "rb")
        f.seek(8 + 11 * badge_id)
        r = f.read(11)
        f.close()
        if len(r) != 11 or r[0] != 1:
            return default
        return bytes(r[1:])


class _Frames:
    """Transport for cc.serve: read() hands over whole frames only, so nothing is lost between its calls."""

    def __init__(self, app):
        self.app = app

    def read(self, timeout_ms):
        a = self.app
        out = b""
        for raw in a.parser.feed(a.gate.read(timeout_ms)):
            out += raw
        return out

    def write(self, data):
        a = self.app
        if a.REPLY_DELAY_MS:
            a.hw.sleep_ms(a.REPLY_DELAY_MS)
        a.gate.write(data)


class _Dev:
    """The emulated badge, with counters for the display.

    It hears every frame, but only its replies to a dump request and to a spend request are transmitted
    (cyphercon53.Badge, like a real badge, would also answer a food request with a type 08: not sent here).
    """

    def __init__(self, app, dev):
        self.app, self.dev = app, dev

    def on_frame(self, raw):
        r = self.dev.on_frame(raw)
        if r:
            a = self.app
            if raw[7] == cc.T_DUMP_REQ:
                a.srv_dumps += 1
            elif raw[7] == cc.T_SPEND:
                a.srv_spends += 1
            else:
                return ()
            a.dirty = True
        return r


class _Asker:
    """Transport for cc.Vendo: each frame it sends is a request, so nothing received before it counts (App._tx)."""

    def __init__(self, app):
        self.app = app

    def read(self, timeout_ms):
        return self.app.gate.read(timeout_ms)

    def write(self, data):
        self.app._tx(data)


class _Vendo(cc.Vendo):
    def scan(self, tries=2):                 # the 2022 server tries ten times; that is 15 s of a frozen screen
        return cc.Vendo.scan(self, tries)
