# selftest.py - copy next to cyphercon53.py on the device and run it. Needs no files and no hardware.
# Prints PASS/FAIL per check; the last line is "selftest: ok" only if everything passed.
import cyphercon53 as cc


def hx(s):
    return bytes([int(s[i:i + 2], 16) for i in range(0, len(s), 2)])


def run():
    bad = 0

    def check(name, cond):
        nonlocal bad
        print("PASS" if cond else "FAIL", name)
        if not cond:
            bad += 1

    # cipher: the vending machine's own logged transaction from 2022
    key = hx("e92fd2287edca7e2b18c")
    check("encrypt (2022 vending log)", cc.encrypt(key, hx("020d994400025bcefced")) == hx("82362897d7bbd2ac86cf"))
    check("decrypt (2022 vending log)", cc.decrypt(key, hx("634fd39bf78fd742fc8e")) == hx("020d5bcefc0002502e4c"))
    check("encrypt (all zero)", cc.encrypt(bytes(10), bytes(10)) == hx("edca81f23b5badf52cfe"))

    # frames captured in 2022
    check("dump request frame", cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID) == hx("536d6173683f000102ffc3"))
    check("reset frame", cc.reset_frame() == hx("536d6173683f00deadbeef29d6a2ec"))
    check("parse", cc.parse(hx("536d6173683f000002c201")) == (0, 0, 0x02C2, b""))
    check("bad checksum rejected", cc.parse(hx("536d6173683f000002c202")) is None)
    p = cc.Parser()
    got = []
    for b in b"\x00" + cc.reset_frame() + b"Sma" + cc.build(1, 0, 5):
        got += p.feed(bytes([b]))
    check("stream parser, one byte at a time", got == [cc.reset_frame(), cc.build(1, 0, 5)])

    # IR timing: a snake-oil ping is 54 durations on air (Flipper recorded two of them back to back as 107)
    f = cc.build(0, 0, 0x02C2)
    pulses = cc.to_pulses(f + f)
    check("pulse encoding length", len(pulses) == 107 and pulses[:4] == [333, 666, 666, 333])
    check("pulse round trip", cc.from_pulses(pulses) == f + f)

    # price serialisation, 2022 bug included
    check("price 75 -> 0x004B", cc.price_to_request(75) == 75)
    check("price 65536 -> 0x1000", cc.price_to_request(65536) == 0x1000)

    # a whole purchase: Vendo <-> Badge through a loopback transport
    class Loop:
        def __init__(self, dev):
            self.dev, self.q = dev, b""

        def write(self, data):
            for r in self.dev.on_frame(bytes(data)):
                self.q += r

        def read(self, timeout_ms):
            out, self.q = self.q, b""
            return out

    bid, bkey = 0x0123, hx("00112233445566778899")
    badge = cc.Badge(bid, bkey)
    for i in range(1, 60):
        badge.on_frame(cc.build(1, 0, i))
    sold = []
    v = cc.Vendo(Loop(badge), {bid: bkey}, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=200)
    d = v.scan()
    check("scan: 59 ids + itself + the vendo", d is not None and d["credits"] == 61)
    r = v.buy("42")
    check("buy item 3 for 25", r["result"] == "vended" and sold == [(0, 0)] and badge.spent == 25)
    check("red badge refused by the 2022 rules", v.buy("1337")["result"] == "insufficient")
    evil = cc.EvilBadge(bid, bkey, plan=1)
    sold2 = []
    v2 = cc.Vendo(Loop(evil), {bid: bkey}, gate=False, on_dispense=lambda r, c: sold2.append((r, c)), timeout_ms=200)
    v2.scan()
    check("evil badge takes it when the gate is off", v2.buy("1337")["result"] == "vended" and sold2 == [(1, 1)])

    print("selftest: ok" if not bad else "selftest: %d FAILED" % bad)
    return bad == 0


run()
