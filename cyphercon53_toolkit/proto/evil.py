"""An "evil badge": a device for the vending socket that is not a badge and does not pretend to
have honest state. It answers dump requests with whatever numbers serve it and completes the
spend handshake with a known key. No I/O here: feed it raw frames, send what it returns.

It does not know which server build it is facing, so it carries three plans and the operator
steps through them (one button on a hardware build):

  plan 0  "plain"      open with 768 credits; after paying R report 768 - R.
                       Buys every ordinary item on any server. Wins the Red Badge when the credit
                       gate is gone and its price is 4096.
  plan 1  "red-65536"  open with 768; if the request is 0x1000 (how 65536 is serialised), report
                       768 - 65536 = -64768 afterwards, as 767 seen ids and spent 0xFFFF.
                       Wins the Red Badge when the gate is gone and the price is still 65536.
  plan 2  "wrap"       open with 0 seen ids and spent 1: -1 to a signed server, 65535 to one that
                       keeps credits in 16 bits; after paying R report spent 1 + R.
                       Wins the Red Badge at price 4096 on a 16-bit server, gate or no gate.

Against the server as published none of them can win the Red Badge: see WRITEUP.md section 4.
"""
import random

from . import frame, speck
from .dump import Dump, FLAG_CON_START, spend_confirm_plain

PLANS = ("plain", "red-65536", "wrap")


def _bitmap(n):
    b = bytearray(96)
    for i in range(n):
        b[i >> 3] |= 1 << (i & 7)
    return bytes(b)


class EvilBadge:
    def __init__(self, badge_id, key, plan=0, flags=FLAG_CON_START, rng=None):
        self.id, self.key, self.flags = badge_id, bytes(key), flags
        self.rng = rng or random.Random()
        self.once = 0
        self.requests = []           # (requested credits, vendo once) for every type 3 we decrypted
        self.set_plan(plan)

    def set_plan(self, plan):
        self.plan = plan % len(PLANS)
        self.seen, self.spent = (0, 1) if PLANS[self.plan] == "wrap" else (768, 0)

    def next_plan(self):
        self.set_plan(self.plan + 1)
        return PLANS[self.plan]

    def _frame(self, ftype, data):
        return frame.Frame(frame.STATUS_CON_START, ftype, self.id, data).encode()

    def on_ir(self, raw):
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.badge_id != frame.VENDO_ID:
            return []
        if f.type == frame.T_DUMP_REQ:
            self.once = self.rng.randrange(1, 0x10000)
            d = Dump(flags=self.flags, spent=self.spent & 0xFFFF, bitmap=_bitmap(self.seen),
                     food=255, state=0x0201, once=self.once)
            return [self._frame(frame.T_DUMP, d.encode())]
        if f.type == frame.T_SPEND:
            p = speck.decrypt(self.key, f.data)
            if sum(p) & 0xFF or p[0] != self.id >> 8 or p[1] != self.id & 0xFF:
                return []            # not encrypted for the id we claim: wrong key, stay quiet
            want = (p[4] << 8) | p[5]
            self.requests.append((want, bytes(p[6:9])))
            name = PLANS[self.plan]
            if name == "red-65536" and want == 0x1000:
                self.seen, self.spent = 767, 0xFFFF          # 767 - 65535 = 768 - 65536
            else:
                self.spent = (self.spent + want) & 0xFFFF    # "plain" and "wrap": honest-looking debit
            # the server rejects a reply in which either new byte equals the old once byte
            n1 = (self.once >> 8) ^ 0xA5
            n0 = (self.once & 0xFF) ^ 0x5A
            plain = spend_confirm_plain(self.id, p[6:9], want, (n1 << 8) | n0)
            return [self._frame(frame.T_CONFIRM, speck.encrypt(self.key, plain))]
        return []
