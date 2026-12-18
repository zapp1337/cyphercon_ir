"""portable/cyphercon53.py (the single-file MicroPython/CircuitPython/CPython core) checked four ways:

1. against vectors/protocol_vectors.json;
2. its Badge against the firmware model (proto/badge.py), frame for frame, on random traffic;
3. its Badge and EvilBadge in the socket of the real, unmodified Vendo_server.pl;
4. its Vendo against the real Perl: same devices, same key presses, same decisions, on eight server variants.
"""
import json
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, os.path.join(ROOT, "portable"))

import cyphercon53 as cc  # noqa: E402
import attacks  # noqa: E402
from attacks import KEYS, ME, Sim, server_variant  # noqa: E402
from proto import frame  # noqa: E402
from proto.badge import Badge as ModelBadge, BadgeHung  # noqa: E402
from proto.evil import EvilBadge as ModelEvil  # noqa: E402

VEC = json.load(open(os.path.join(ROOT, "vectors", "protocol_vectors.json")))
H = bytes.fromhex


class Vectors(unittest.TestCase):
    def test_frames(self):
        for v in VEC["frames"]:
            raw = cc.build(v["status"], v["type"], v["sender_id"], H(v["data"]))
            self.assertEqual(raw.hex(), v["frame"], v["note"])
            self.assertEqual(cc.parse(raw), (v["status"], v["type"], v["sender_id"], H(v["data"])))
        for v in VEC["bad_frames"]:
            self.assertIsNone(cc.parse(H(v["frame"])), v["why"])
        self.assertEqual({("%02x" % k): n for k, n in cc.DATA_LEN.items()}, VEC["data_length_by_type"])

    def test_streams(self):
        for v in VEC["streams"]:
            data = H(v["bytes"])
            self.assertEqual([r.hex() for r in cc.Parser().feed(data)], v["frames"], v["note"])
            p, got = cc.Parser(), []
            for i in range(len(data)):                      # one byte at a time must give the same result
                got += [r.hex() for r in p.feed(data[i:i + 1])]
            self.assertEqual(got, v["frames"], v["note"] + " (bytewise)")

    def test_cipher(self):
        for v in VEC["cipher"]["vectors"]:
            self.assertEqual(cc.encrypt(H(v["key"]), H(v["plain"])).hex(), v["cipher"], v["source"])
            self.assertEqual(cc.decrypt(H(v["key"]), H(v["cipher"])).hex(), v["plain"], v["source"])

    def test_dumps(self):
        for v in VEC["dumps"]:
            d = cc.unpack_dump(H(v["data"]))
            for k, val in v["fields"].items():
                self.assertEqual(d[k].hex() if k == "bitmap" else d[k], val, k)
            self.assertEqual(cc.seen_count(d["bitmap"]), v["seen_count"])
            self.assertEqual(cc.server_credits(d), v["server_credits"])
            self.assertEqual(cc.pack_dump(d).hex(), v["data"])

    def test_handshakes(self):
        for v in VEC["handshakes"]:
            p3 = cc.request_plain(v["badge_id"], v["once_in_last_dump"], v["requested_credits"], H(v["vendo_once"]))
            self.assertEqual(p3.hex(), v["request_plain"])
            self.assertEqual(cc.build(0, 3, cc.VENDO_ID, cc.encrypt(H(v["key"]), p3)).hex(), v["request_frame"])
            p4 = cc.confirm_plain(v["badge_id"], H(v["vendo_once"]), v["requested_credits"], v["not_once"])
            self.assertEqual(cc.build(1, 4, v["badge_id"], cc.encrypt(H(v["key"]), p4)).hex(), v["confirm_frame"])
        for v in VEC["price_to_request"]:
            self.assertEqual(cc.price_to_request(v["price"]), v["request_field"])

    def test_item_table(self):
        for it in VEC["server"]["items"]:
            self.assertEqual(cc.ITEMS[it["index"]], (it["code"], it["price"], it["row"], it["col"]))
        self.assertEqual(len(cc.ITEMS), len(VEC["server"]["items"]))

    def test_key_file(self):
        text = open(os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")).read()
        self.assertEqual(cc.load_keys(text), KEYS)


def state(b, portable):
    if portable:
        return (b.flags, b.spent, cc.seen_count(b.bitmap), b.count, b.mode, b.once, b.food, b.poop, b.egg_from, b.sick_from, b.quest_id, b.hung)
    return (b.flags, b.spent, len(b.seen), b.count, b.mode, b.once, b.food, b.poop, b.egg_from, b.sick_from, b.quest_id, b.hung)


class BadgeAgainstFirmwareModel(unittest.TestCase):
    def test_random_traffic(self):
        r = random.Random(53)
        for trial in range(60):
            bid = r.choice([0x0123, 0x01B5, 0x000A, 0x0200, 0x0250])
            key = KEYS[bid]
            a, b = ModelBadge(bid, key), cc.Badge(bid, key)
            for step in range(250):
                what = r.random()
                if what < 0.04:
                    a.wake(); b.button()
                elif what < 0.07:
                    a.sleep(); b.sleep()
                elif what < 0.09:
                    a.power_cycle(); b.power_cycle()
                else:
                    t = r.choice([0, 0, 0, 0, 1, 1, 3, 5, 6, 7, 9, 0x0A, 0x0B, 0x0C, 0xDE])
                    sid = r.choice([cc.VENDO_ID, cc.VENDO_ID, r.randrange(0x300), r.choice([0x200, 0x240, 0x289, 0x2A3, 0x2C1, 0x2E0, 0x2FE]), bid])
                    n = cc.DATA_LEN[t]
                    data = bytes(r.randrange(256) for _ in range(n))
                    if t in (5, 6, 7, 9, 0x0A, 0x0B) and r.random() < 0.7:
                        data = bytes([bid >> 8, bid & 0xFF]) + data[2:]
                    if t == 0xDE and r.random() < 0.5:
                        sid, data = cc.RESET_ID, cc.RESET_DATA
                    if t == 3 and r.random() < 0.8:        # a correctly keyed request, sometimes for too much
                        amount = r.choice([0, 1, 5, 50, 5000])
                        data = cc.encrypt(key, cc.request_plain(bid, a.once, amount, bytes(r.randrange(255) for _ in range(3))))
                    raw = cc.build(r.choice([0, 1, 1, 2, 3]), t, sid, data)
                    try:
                        ra = [bytes(x) for x in a.on_ir(raw)]
                    except BadgeHung:
                        ra = []
                    rb = b.on_frame(raw)
                    self.assertEqual([x.hex() for x in rb], [x.hex() for x in ra], "trial %d step %d frame %s" % (trial, step, raw.hex()))
                self.assertEqual(state(b, True), state(a, False), "trial %d step %d" % (trial, step))

    def test_badge_scenarios_from_vectors(self):
        for sc in VEC["badge_scenarios"]:
            if "spend" in sc["name"]:
                continue                                   # that one starts from a prepared badge; covered by random traffic
            b = cc.Badge(sc["badge_id"], H(sc["key"]))
            for st in sc["steps"]:
                if "rx" in st:
                    tx = [x.hex() for x in b.on_frame(H(st["rx"]))]
                    self.assertEqual(tx, st["tx"], sc["name"])
                    if st.get("hung"):
                        self.assertTrue(b.hung)
                        continue
                elif st.get("button"):
                    b.button()
                elif st.get("timers_expire"):
                    b.sleep()
                elif st.get("power_cycle"):
                    b.power_cycle()
                a = st.get("after")
                if a:
                    self.assertEqual((b.flags, b.spent, cc.seen_count(b.bitmap), b.count, b.mode, b.once),
                                     (a["flags"], a["spent"], a["seen_count"], a["firmware_count"], a["mode"], a["once"]), sc["name"])


class Adapter:
    """Lets a portable device sit in the harness socket (the harness calls on_ir)."""

    def __init__(self, dev):
        self.dev = dev

    def on_ir(self, raw):
        return self.dev.on_frame(raw)


class InSocketOfRealServer(unittest.TestCase):
    def test_portable_badge_buys_from_real_perl(self):
        b = cc.Badge(ME, KEYS[ME])
        for i in range(1, 60):
            b.on_frame(cc.build(1, 0, i))
        with Sim() as s:
            self.assertTrue(s.insert_and_wait(Adapter(b)))
            r = s.buy("42")
            self.assertEqual((r["outcome"], r["dispensed"]), ("vended", (0, 0)))
            self.assertEqual(b.spent, 25)
            self.assertEqual(s.buy("1337")["outcome"], "insufficient")

    def test_portable_evil_badge_on_real_perl_variants(self):
        for gate, price, wrap16, plan in ((False, 65536, False, 1), (False, 4096, False, 0), (True, 4096, True, 2)):
            with Sim(server=server_variant(gate=gate, red_cost=price, wrap16=wrap16)) as s:
                e = cc.EvilBadge(ME, KEYS[ME], plan=plan)
                self.assertTrue(s.insert_and_wait(Adapter(e)))
                self.assertEqual(s.buy("1337")["dispensed"], (1, 1), (gate, price, wrap16))
        with Sim() as s:                                   # and the published server refuses, whatever the plan
            for plan in range(3):
                e = cc.EvilBadge(ME, KEYS[ME], plan=plan)
                self.assertTrue(s.insert_and_wait(Adapter(e)))
                self.assertIsNone(s.buy("1337", timeout=8)["dispensed"])
                s.remove()


class Loop:
    """A transport that delivers what Vendo sends straight to one device and queues the replies."""

    def __init__(self, device):
        self.device, self.q = device, b""

    def write(self, data):
        on = getattr(self.device, "on_frame", None) or self.device.on_ir
        try:
            for reply in on(bytes(data)) or []:
                self.q += bytes(reply)
        except BadgeHung:
            pass

    def read(self, timeout_ms):
        out, self.q = self.q, b""
        return out


PERL_TO_PORTABLE = {"vended": "vended", "insufficient": "insufficient", "crashed": "crashed", "crypto_error": None}


class VendoAgainstRealPerl(unittest.TestCase):
    """Same socket device and same keypad code into the real Perl and into cc.Vendo: same outcome and same slot."""

    def devices(self):
        def stock(n):
            b = ModelBadge(ME, KEYS[ME])
            for i in range(1, n):
                b.on_ir(frame.Frame(1, 0, i).encode())
            return b

        def bad_id():
            b = ModelBadge(0x000A, KEYS[0x000A])
            for i in range(0x20, 0x60):
                b.on_ir(frame.Frame(1, 0, i).encode())
            return b
        missing = [i for i in range(0x300) if i not in KEYS][0]
        return [("stock badge, 40 seen", lambda: stock(40)), ("stock badge, 2 seen", lambda: stock(2)),
                ("evil plain", lambda: ModelEvil(ME, KEYS[ME], plan=0)), ("evil red-65536", lambda: ModelEvil(ME, KEYS[ME], plan=1)),
                ("evil wrap", lambda: ModelEvil(ME, KEYS[ME], plan=2)), ("badge id 0x000A", bad_id),
                ("evil with an id that has no key", lambda: ModelEvil(missing, bytes(10), plan=0))]

    def run_perl(self, srv, make, code):
        with Sim(server=srv) as s:
            if not s.insert_and_wait(make()):
                return ("no_scan", None)
            r = s.buy(code, timeout=12)
            return (r["outcome"], r["dispensed"])

    def run_portable(self, opts, make, code):
        sold = []
        v = cc.Vendo(Loop(make()), KEYS, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=200, **opts)
        if v.scan(tries=2) is None:
            return ("no_scan", None)
        r = v.buy(code)
        return (r["result"], sold[-1] if sold else None)

    def test_same_decisions(self):
        variants = [dict(gate=True, red_cost=65536, wrap16=False, postcheck="credits"),
                    dict(gate=False, red_cost=65536, wrap16=False, postcheck="credits"),
                    dict(gate=False, red_cost=4096, wrap16=False, postcheck="credits"),
                    dict(gate=True, red_cost=4096, wrap16=True, postcheck="credits"),
                    dict(gate=False, red_cost=65536, wrap16=False, postcheck="spent"),
                    dict(gate=False, red_cost=65536, wrap16=True, postcheck="none")]
        n = 0
        for v in variants:
            srv = server_variant(**v)
            items = dict(cc.ITEMS)
            items[33] = ("1337", v["red_cost"], 1, 1)
            opts = dict(items=items, gate=v["gate"], rescan=v["postcheck"], credits_bits=16 if v["wrap16"] else None)
            for name, make in self.devices():
                for code in ("1337", "42", "5663"):
                    if v is not variants[0] and name in ("badge id 0x000A", "evil with an id that has no key") and code != "42":
                        continue                            # the two server bugs are variant-independent: test once each elsewhere
                    perl = self.run_perl(srv, make, code)
                    port = self.run_portable(opts, make, code)
                    self.assertEqual(port[1], perl[1], "dispense differs: %s / %s / %s: perl %s, portable %s" % (v, name, code, perl, port))
                    want = PERL_TO_PORTABLE.get(perl[0], perl[0])
                    if want is None:                        # the Perl folds every handshake failure into one message
                        self.assertIn(port[0], ("no_reply", "bad_confirm", "not_reduced", "rescan_failed"), (v, name, code, perl, port))
                    else:
                        self.assertEqual(port[0], want, (v, name, code, perl, port))
                    n += 1
        self.assertGreater(n, 60)


class VendoWithFirmwareModel(unittest.TestCase):
    def test_sells_to_a_stock_badge_and_logs_it(self):
        b = ModelBadge(ME, KEYS[ME])
        for i in range(1, 100):
            b.on_ir(frame.Frame(1, 0, i).encode())
        sold = []
        v = cc.Vendo(Loop(b), KEYS, on_dispense=lambda r, c: sold.append((r, c)), timeout_ms=100)
        d = v.scan()
        self.assertEqual((d["id"], d["credits"]), (ME, 101))       # 99 ids + itself + the vendo's own id
        self.assertEqual(v.buy("8675309")["result"], "vended")
        self.assertEqual((sold, b.spent, v.sales), ([(3, 0)], 50, [(ME, 11, 50)]))
        self.assertEqual(v.buy("1337")["result"], "insufficient")
        self.assertEqual(v.buy("nope")["result"], "invalid")


if __name__ == "__main__":
    unittest.main()
