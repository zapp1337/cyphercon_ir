"""Type-2 "dump" payload: the badge's whole persistent state, sent in the clear.

Layout is the 134 data bytes that follow status/type/id, as parsed by
Vendo_server.pl scan_badge() (lines 906-939). All values are as transmitted
(the firmware stores most of them complemented in flash and un-complements on send).
"""
from dataclasses import dataclass, field

BITMAP_BYTES = 96           # 768 badge ids
DATA_LEN = 134

FLAG_CON_START, FLAG_PINK_EYE, FLAG_CURED, FLAG_EGG = 0x01, 0x02, 0x04, 0x08
FLAG_QUEST_START, FLAG_QUEST_DONE, FLAG_UBER, FLAG_DEAD = 0x10, 0x20, 0x40, 0x80


@dataclass
class Dump:
    flags: int = 0
    spent: int = 0
    sick_from: int = 0
    egg_from: int = 0
    clicks: int = 0
    sleep_time: int = 0
    active_time: int = 0
    hyper_time: int = 0
    prego_time: int = 0
    died: int = 0
    ate: int = 0
    pooped: int = 0
    knocked_up: int = 0
    quest_id: int = 0
    bitmap: bytes = field(default_factory=lambda: bytes(BITMAP_BYTES))
    food: int = 0
    poop: int = 0
    state: int = 0
    once: int = 0

    @property
    def interaction_cnt(self):
        return sum(bin(b).count("1") for b in self.bitmap)

    @property
    def credits(self):
        """What the vending server computes: can be negative."""
        return self.interaction_cnt - self.spent

    def encode(self):
        if len(self.bitmap) != BITMAP_BYTES:
            raise ValueError("bitmap must be 96 bytes")
        out = bytes([self.flags & 0xFF])
        out += self.spent.to_bytes(2, "big") + self.sick_from.to_bytes(2, "big") + self.egg_from.to_bytes(2, "big")
        out += self.clicks.to_bytes(3, "big") + self.sleep_time.to_bytes(3, "big")
        out += self.active_time.to_bytes(3, "big") + self.hyper_time.to_bytes(3, "big") + self.prego_time.to_bytes(3, "big")
        out += self.died.to_bytes(2, "big") + self.ate.to_bytes(2, "big") + self.pooped.to_bytes(2, "big")
        out += self.knocked_up.to_bytes(2, "big") + self.quest_id.to_bytes(2, "big")
        out += bytes(self.bitmap) + bytes([self.food & 0xFF, self.poop & 0xFF])
        out += self.state.to_bytes(2, "big") + self.once.to_bytes(2, "big")
        assert len(out) == DATA_LEN
        return out

    @classmethod
    def decode(cls, d):
        d = bytes(d)
        if len(d) != DATA_LEN:
            raise ValueError("dump payload must be 134 bytes, got %d" % len(d))
        be = lambda a, b: int.from_bytes(d[a:b], "big")
        return cls(flags=d[0], spent=be(1, 3), sick_from=be(3, 5), egg_from=be(5, 7), clicks=be(7, 10),
                   sleep_time=be(10, 13), active_time=be(13, 16), hyper_time=be(16, 19), prego_time=be(19, 22),
                   died=be(22, 24), ate=be(24, 26), pooped=be(26, 28), knocked_up=be(28, 30), quest_id=be(30, 32),
                   bitmap=d[32:128], food=d[128], poop=d[129], state=be(130, 132), once=be(132, 134))


def spend_request_plain(badge_id, badge_once, credits, vendo_once):
    """Plaintext of the type-3 block (Vendo_server.pl:447-450)."""
    b = bytes([(badge_id >> 8) & 0xFF, badge_id & 0xFF, (badge_once >> 8) & 0xFF, badge_once & 0xFF,
               (credits >> 8) & 0xFF, credits & 0xFF]) + bytes(vendo_once)
    return b + bytes([(-sum(b)) & 0xFF])


def spend_confirm_plain(badge_id, vendo_once, credits, new_once):
    """Plaintext of the type-4 block (firmware asm 5749-5821)."""
    b = bytes([(badge_id >> 8) & 0xFF, badge_id & 0xFF]) + bytes(vendo_once) + \
        bytes([(credits >> 8) & 0xFF, credits & 0xFF, (new_once >> 8) & 0xFF, new_once & 0xFF])
    return b + bytes([(-sum(b)) & 0xFF])
