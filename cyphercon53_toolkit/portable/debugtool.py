"""The designers' IR test tool (perl/Cyphercon_2020_test.pl) as an I/O-free menu.

Same single-key menu, same bytes on the wire, same "remember the last dump" behaviour. The host program supplies
the transport and the keyboard; this module only turns a key into frames and a received frame into text.
Written to the subset of Python that CPython, MicroPython and CircuitPython share, like cyphercon53.py, so the
Cyphercon 9, Tengucon and Cardputer ports can carry the same menu.

    tool = DebugTool(keys)                 # keys: {badge id: 10 key bytes}, e.g. cyphercon53.load_keys(text)
    for raw in tool.press("r"): ir.write(raw)
    for raw in parser.feed(ir.read(50)): print("\n".join(tool.describe(raw)))

Line numbers (test:N) refer to Cyphercon_2020_test.pl.
"""
try:
    import cyphercon53 as cc
except ImportError:                       # imported as a package module
    from . import cyphercon53 as cc

try:
    import os
    _urandom = os.urandom
except (ImportError, AttributeError):
    _urandom = None

# risk: what the key can do to a badge that hears it
SAFE, STATE, DEBIT, WIPE, HANG = "safe", "changes state", "debits credits", "WIPES every badge in view", "HANGS an uber badge"


def _raw(*b):
    return bytes(b"Smash?" + bytes(b))


# key, help text as the Perl prints it (test:892-929), risk, how it is sent, source line
# how: ("packet", status, type, id, data)    built with a correct checksum (the Perl's send_packet)
#      ("raw", bytes)                        sent byte for byte (the Perl's sendraw)
#      ("need_dump", type, extra)            vendo frame to the badge id of the last dump, data = id + extra
#      ("spend", credits)                    type 03 for the last dump's badge and once
MENU = (
    ("a", "send social ping from ID 0x02FE (start button) with start of con set", STATE, ("packet", 0x01, 0x00, 0x02FE, b""), 23),
    ("b", "send social ping from ID 0x0001 with sick bit set", STATE, ("raw", _raw(0x02, 0x00, 0x00, 0x01, 0xC2)), 27),
    ("c", "send social ping from ID 0x0000 with clear status", STATE, ("packet", 0x00, 0x00, 0x0000, b""), 31),
    ("d", "send social ping from ID 0x01FF with clear status end of normal", STATE, ("raw", _raw(0x00, 0x00, 0x01, 0xFF, 0xC5)), 35),
    ("e", "send social ping from ID 0x0200 with clear status start of speaker", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0x00, 0xC3)), 39),
    ("f", "send social ping from ID 0x023F with clear status end of speaker", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0x3F, 0x84)), 43),
    ("g", "send social ping from ID 0x0240 with clear status start of founder", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0x40, 0x83)), 47),
    ("h", "send social ping from ID 0x025F with clear status end of founder", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0x7F, 0x44)), 51),
    ("i", "send social ping from ID 0x0260 with clear status start of vendor", STATE, ("packet", 0x00, 0x00, 0x0280, b""), 55),
    ("j", "send social ping from ID 0x029F with clear status end of vendor", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0x9F, 0x24)), 59),
    ("k", "send social ping from ID 0x02A0 with clear status start of outhouse", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xA0, 0x23)), 63),
    ("l", "send social ping from ID 0x02BF with clear status end of outhouse", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xBF, 0x04)), 67),
    ("m", "send social ping from ID 0x02C0 with clear status start of snake oil", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xC0, 0x03)), 71),
    ("n", "send social ping from ID 0x02DF with clear status end of snake oil", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xDF, 0xE4)), 75),
    ("o", "send social ping from ID 0x02E0 with clear status start of necrollamacon", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xE0, 0xE3)), 79),
    ("p", "send social ping from ID 0x02FE with clear status end of necrollamacon", STATE, ("raw", _raw(0x00, 0x00, 0x02, 0xFE, 0xC5)), 83),
    ("q", "send social ping from ID 0x02FF with clear status start of vendo", STATE, ("packet", 0x00, 0x00, 0x02FF, b""), 87),
    ("r", "send dump request from ID 0x02FF(Vendo) with clear status", SAFE, ("packet", 0x00, 0x01, 0x02FF, b""), 91),
    ("s", "send dump request from ID 0x0012(Normal) with clear status", SAFE, ("packet", 0x00, 0x01, 0x0012, b""), 95),
    ("t", "send clear egg based off last dump return", STATE, ("need_dump", 0x09, "egg"), 99),
    ("u", "clear badge to defaults", WIPE, ("packet", 0x00, 0xDE, 0xADBE, b"\xef\x29\xd6\xa2"), 103),
    ("v", "send uber", HANG, ("need_dump", 0x0A, ""), 107),
    ("w", "start quest", STATE, ("need_dump", 0x06, ""), 111),
    ("y", "end quest", STATE, ("need_dump", 0x0B, ""), 119),
    ("z", "send 0s to get badge and app back in sync", SAFE, ("raw", bytes(20)), 123),
    ("A", "send request 0x80 food based off last dump return", STATE, ("need_dump", 0x07, "\x80"), 127),
    ("B", "send request 0x10 food based off last dump return", STATE, ("need_dump", 0x07, "\x10"), 131),
    ("C", "send spend 1 credit based off last dump return", DEBIT, ("spend", 1), 135),
    ("D", "send spend 2 credits based off last dump return", DEBIT, ("spend", 2), 157),
    ("E", "send set Hyr0n 0x0005", STATE, ("packet", 0x00, 0x05, 0x02FF, b"\x00\x05"), 179),
    ("F", "send social ping from 0x0005 with clear status", STATE, ("packet", 0x00, 0x00, 0x0005, b""), 183),
    ("G", "send mine? from 0x0006 with clear status", STATE, ("packet", 0x00, 0x0C, 0x0006, b""), 187),
)
# Help-text errors in the Perl (the bytes win): h sends 0x027F, i sends 0x0280.
HELP_DIFFERS = {"h": "sends 0x027F", "i": "sends 0x0280"}
BY_KEY = {}
for _m in MENU:
    BY_KEY[_m[0]] = _m

TYPE_NAMES = {0x00: "Social ping", 0x01: "Request dump", 0x02: "Data dump", 0x03: "Request credits",
              0x04: "Confirm credits", 0x05: "HBDH", 0x06: "Start quest", 0x07: "Request food", 0x08: "Confirm food",
              0x09: "Clear egg", 0x0A: "Uber", 0x0B: "End quest", 0x0C: "mine?", 0xDE: "Reset"}


def id_class(i):
    """test:400-420"""
    for top, name in ((0x200, "Standard badge"), (0x240, "Speaker or turkey baster"), (0x280, "Founder"),
                      (0x2A0, "Vendor or bird seed bag"), (0x2C0, "Outhouse or port-a-potty"), (0x2E0, "Snake oil"),
                      (0x2FE, "Necrollamacon")):
        if i < top:
            return name
    return {0x2FE: "Start button", 0x2FF: "Vendo"}.get(i, "Unknown badge type")


def perl_checksum_256(status, ftype, sender_id, data=b""):
    """True where the Perl's send_packet (test:592-614) computes 0xFF - 0 + 1 = 256 and so sends no valid
    checksum byte (PROTOCOL.md D27). Our frames always carry the correct byte 0x00 there."""
    body = cc.HEADER + bytes([status, ftype, sender_id >> 8, sender_id & 0xFF]) + bytes(data)
    return sum(body) & 0xFF == 0


class NeedDump(Exception):
    pass


class Refused(Exception):
    pass


class DebugTool:
    def __init__(self, keys=None, rand_bytes=None, allow=(SAFE, STATE, DEBIT, WIPE)):
        self.keys = keys or {}
        self.rand_bytes = rand_bytes or _urandom
        self.allow = allow                # risks a press() may send; HANG is off unless the host adds it
        self.badge_id = None              # $badge_idH/L: id of the last type-02 frame (test:349-362)
        self.once = None                  # $onceH/L (test:529-530)
        self.egg_from = None              # $egg_idH/L, only when the dump's egg flag is set (test:457-461)
        self.flags = None
        self.spend = None                 # (credits, vendo once) of the last C/D (test:137-156)

    # ---------------------------------------------------------------- keys -> frames
    def press(self, key):
        """Frames to send for one key. Raises NeedDump when the key needs a dump first (the Perl would send
        empty id bytes), Refused when its risk is not allowed, KeyError for keys not in the menu."""
        m = BY_KEY[key]
        risk, how = m[2], m[3]
        if risk not in self.allow:
            raise Refused("%s: %s (risk: %s)" % (key, m[1], risk))
        kind = how[0]
        if kind == "packet":
            return [cc.build(how[1], how[2], how[3], how[4])]
        if kind == "raw":
            return [how[1]]
        if self.badge_id is None:
            raise NeedDump("'%s' uses the last dump: press r first" % key)
        bid = bytes([self.badge_id >> 8, self.badge_id & 0xFF])
        if kind == "need_dump":
            ftype, extra = how[1], how[2]
            if ftype == cc.T_UBER and self.flags is not None and self.flags & cc.F_UBER:
                raise Refused("last dump shows uber already: a second uber frame hangs the firmware")
            if extra == "egg":
                if self.egg_from is None:
                    raise NeedDump("'t' needs a dump with the egg flag set")
                extra = bytes([self.egg_from >> 8, self.egg_from & 0xFF])
            return [cc.build(0, ftype, cc.VENDO_ID, bid + bytes([ord(c) for c in extra]) if isinstance(extra, str) else bid + extra)]
        if kind == "spend":
            key_bytes = self.keys.get(self.badge_id)
            if key_bytes is None:
                raise Refused("no key for badge 0x%04x" % self.badge_id)
            # int(rand(255)): each byte 0..254 (test:141-143)
            vonce = bytes([b % 255 for b in self.rand_bytes(3)])
            self.spend = (how[1], vonce)
            plain = cc.request_plain(self.badge_id, self.once, how[1], vonce)
            return [cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(key_bytes, plain))]
        raise ValueError(kind)

    # ---------------------------------------------------------------- frame -> text
    def describe(self, raw):
        """The Perl's printout for one valid frame (test:363-588), as a list of lines. Updates the remembered
        badge id, once and egg id from dumps, as the Perl does."""
        f = cc.parse(raw)
        if f is None:
            return ["invalid frame %s" % bytes(raw).hex()]
        status, ftype, sid, data = f
        out = ["Status = 0x%02X%s%s" % (status, " Con_start," if status & 1 else "", " sick," if status & 2 else ""),
               "type = 0x%02X %s" % (ftype, TYPE_NAMES.get(ftype, "unknown packet")),
               "Badge ID = 0x%04x / %d %s" % (sid, sid, id_class(sid)),
               "Checksum = 0x00 [ok]"]
        if ftype == cc.T_DUMP:
            self.badge_id = sid
            out += self._dump(data)
        elif ftype in (cc.T_SPEND, cc.T_CONFIRM):
            out += self._crypt(ftype, data)
        elif ftype in (cc.T_QUEST_START, cc.T_FOOD_REQ):
            out.append("\tTarget badge 0x%02x%02x" % (data[0], data[1]))
            if ftype == cc.T_FOOD_REQ:
                out.append("\tRequested 0x%02x food" % data[2])
        elif ftype == cc.T_FOOD_OK:
            out.append("\tConfirm 0x%02x food" % data[0])
        return out

    def _dump(self, data):
        d = cc.unpack_dump(data)
        fl = d["flags"]
        self.flags = fl
        out = ["Dump decode", "\tStatus byte 0x%02X" % fl]
        for bit, txt in ((1, "Con started"), (2, "Has / Had pink eye"), (4, "Pink eye cured"), (8, "Has a egg"),
                         (16, "Quest started"), (32, "Quest done"), (64, "Uber!"), (128, "Is dead")):
            if fl & bit:
                out.append("\t\t" + txt)
        out.append("\tSpent %d" % d["spent"])
        if fl & 2:
            out.append("\tGot sick from 0x%04x" % d["sick_from"])
        if fl & 8:
            out.append("\tGot knocked up by 0x%04x" % d["egg_from"])
            self.egg_from = d["egg_from"]
        out += ["\tSent %d social pings" % d["clicks"], "\tSlept %ds" % d["sleep_time"], "\tActive %ds" % d["active_time"],
                "\tHyper %ds" % d["hyper_time"], "\tPrego %ds" % d["prego_time"], "\tDied %d times" % d["died"],
                "\tGot food %d times" % d["ate"], "\tPooped %d times" % d["pooped"], "\tGot knocked up %d times" % d["knocked_up"]]
        if fl & 16:
            out.append("\tGot quest item from 0x%04x" % d["quest_id"])
        seen = cc.seen_count(d["bitmap"])
        out += ["\tSeen IDs: " + d["bitmap"].hex(),
                "\tBadge has:", "\t\tSeen %d other badges" % seen, "\t\tHas spent %d" % d["spent"],
                "\t\t%d credits left." % (seen - d["spent"]),
                "\tFood level %d units" % d["food"], "\tPoop level %d units" % d["poop"],
                "\tState byte 0x%04X" % d["state"]]
        hi, lo = d["state"] >> 8, d["state"] & 0xFF
        out.append("\t\t" + ("Badge is dead or precon", "Badge is sleeping", "Badge is active", "Badge is hyper")[hi & 3])
        for bit, txt in ((4, "egg led on"), (8, "stomach led on"), (16, "inc amber logo"), (32, "inc red logo"),
                         (64, "inc green logo"), (128, "inc blue logo")):
            if hi & bit:
                out.append("\t\t" + txt)
        for bit, txt in ((1, "Logo tick"), (2, "poo led on"), (4, "!!PostCon enabled!!"), (8, "egg up")):
            if lo & bit:
                out.append("\t\t" + txt)
        out.append("\tonce = 0x%04x" % d["once"])
        self.once = d["once"]
        return out

    def _crypt(self, ftype, data):
        out = ["Dump decode", "\tRaw string 0x" + bytes(data).hex()]
        key = self.keys.get(self.badge_id) if self.badge_id is not None else None
        if key is None:
            return out + ["\t(no key: decrypting needs a dump from a badge whose key is known)"]
        p = cc.decrypt(key, data)
        out.append("\tPacket contents:")
        if ftype == cc.T_SPEND:
            return out + ["\t\t0x%s badge ID" % p[0:2].hex(), "\t\t0x%s badge ONCE" % p[2:4].hex(),
                          "\t\t0x%s requested credits" % p[4:6].hex(), "\t\t0x%s vendo ONCE" % p[6:9].hex(),
                          "\t\t0x%s checksum" % p[9:10].hex()]
        out += ["\t\t0x%s badge ID" % p[0:2].hex(), "\t\t0x%s vendo ONCE" % p[2:5].hex(),
                "\t\t0x%s requested credits" % p[5:7].hex(), "\t\t0x%s NOT badge ONCE" % p[7:9].hex(),
                "\t\t0x%s checksum" % p[9:10].hex()]
        out.append("\t" + self.check_confirm(p))
        return out

    def check_confirm(self, p):
        """test:542-557, in the same order."""
        credits, vonce = self.spend if self.spend else (None, None)
        if sum(p) & 0xFF:
            return "Packet ERROR checksum wrong"
        if self.badge_id is None or p[0:2] != bytes([self.badge_id >> 8, self.badge_id & 0xFF]):
            return "Packet ERROR badge ID wrong"
        if vonce is None or p[2:5] != vonce:
            return "Packet ERROR vendo ONCE wrong"
        if p[5:7] != bytes([credits >> 8, credits & 0xFF]):
            return "Packet ERROR credits requeted wrong"
        if self.once is not None and (p[7] == self.once >> 8 or p[8] == self.once & 0xFF):
            return "Packet ERROR badge ONCE matched"
        return "Packet all good. Vend the LOOT!!"

    def help(self):
        out = []
        for m in MENU:
            note = " [%s]" % HELP_DIFFERS[m[0]] if m[0] in HELP_DIFFERS else ""
            out.append("%s = %s%s   (%s)" % (m[0], m[1], note, m[2]))
        return out
