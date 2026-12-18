#!/usr/bin/env python3
"""Generate vectors/protocol_vectors.json: language-neutral test vectors for anyone porting the protocol.

Everything is produced by the Python reference in proto/ (itself checked against real captures, the real
server's log, and the firmware). All byte strings are lowercase hex with no separators. Run from analysis/:
    python3 tools/gen_vectors.py
"""
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "harness"))

from proto import drand48, frame, speck  # noqa: E402
from proto.badge import Badge, BadgeHung  # noqa: E402
from proto.dump import Dump, spend_confirm_plain, spend_request_plain  # noqa: E402
from proto.evil import PLANS, EvilBadge  # noqa: E402
from sim import load_keys  # noqa: E402

R = random.Random(2022)
KEYS = load_keys()
V = frame.VENDO_ID
h = lambda b: bytes(b).hex()
out = {"about": "Cyphercon 5.3 (2022) badge / vending protocol test vectors. See PROTOCOL.md. Hex is lowercase, no separators.",
       "conventions": {"frame": "536d6173683f status type idH idL data... checksum; all bytes sum to 0 mod 256",
                       "block": "10 bytes; y = bytes 0..4 little-endian, x = bytes 5..9 little-endian",
                       "ids": "integers", "bitmap": "96 bytes; id n is bit (n & 7) of byte (n >> 3); 1 = seen (wire polarity)"}}

# ---- 1. frames ------------------------------------------------------------------------------------------
fr = []
for status, ftype, bid, data, note in [
        (1, 0x00, 0x0123, b"", "ping from badge 0x0123, con-started"),
        (0, 0x00, 0x02C2, b"", "snake-oil button ping (real capture)"),
        (1, 0x00, 0x02FE, b"", "con-start button (real capture)"),
        (0, 0x01, V, b"", "dump request from the vending machine (real capture)"),
        (0, 0x05, 0x0005, bytes.fromhex("0005"), "set Hyr0n id 0x0005"),
        (0, 0x06, V, bytes.fromhex("0123"), "quest start for badge 0x0123"),
        (0, 0x07, V, bytes.fromhex("012310"), "food request: badge 0x0123, 0x10 food"),
        (1, 0x08, 0x0123, bytes.fromhex("10"), "food confirm"),
        (0, 0x09, V, bytes.fromhex("01230200"), "clear egg on 0x0123 given by 0x0200"),
        (0, 0x0A, V, bytes.fromhex("0123"), "uber for 0x0123 (send at most once: a second one hangs real firmware)"),
        (0, 0x0B, V, bytes.fromhex("0123"), "quest done for 0x0123"),
        (0, 0x0C, 0x0006, b"", "mine animation"),
        (0, 0xDE, 0xADBE, bytes.fromhex("ef29d6a2"), "factory reset (real capture)")]:
    raw = frame.Frame(status, ftype, bid, data).encode()
    fr.append({"note": note, "status": status, "type": ftype, "sender_id": bid, "data": h(data), "frame": h(raw), "checksum": raw[-1]})
out["frames"] = fr
out["data_length_by_type"] = {("%02x" % k): v for k, v in sorted(frame.DATA_LEN.items())}
out["bad_frames"] = [
    {"frame": "536d6173683f000102ffc4", "why": "checksum off by one"},
    {"frame": "536d6173683e000102ffc4", "why": "header is not Smash?"}]

# ---- 2. stream parsing -------------------------------------------------------------------------------------
a, b_, c = (frame.Frame(1, 0, 0x0011).encode(), frame.Frame(0, 1, V).encode(), frame.reset_frame())
out["streams"] = [
    {"note": "three frames back to back", "bytes": h(a + b_ + c), "frames": [h(a), h(b_), h(c)]},
    {"note": "garbage before, between and after", "bytes": h(b"\x00\xff" + a + b"Smas" + b_ + b"\x53"), "frames": [h(a), h(b_)]},
    {"note": "a frame with a bad checksum is skipped, the next is still found", "bytes": h(a[:-1] + b"\x00" + b_), "frames": [h(b_)]}]

# ---- 3. cipher ---------------------------------------------------------------------------------------------
kat = [{"source": "vending log, cyphercon_ir/decoded_credit_spent (type 3)", "key": "e92fd2287edca7e2b18c",
        "plain": "020d994400025bcefced", "cipher": "82362897d7bbd2ac86cf"},
       {"source": "same log (type 4)", "key": "e92fd2287edca7e2b18c", "plain": "020d5bcefc0002502e4c", "cipher": "634fd39bf78fd742fc8e"},
       {"source": "go_drand48_oracle_scan/example.txt (type 3)", "key": "bcef2dd267562918292c", "plain": "01b56ca30001b281b552", "cipher": "758f477dd59482a8c5bb"},
       {"source": "all zero", "key": "00" * 10, "plain": "00" * 10, "cipher": h(speck.encrypt(bytes(10), bytes(10)))},
       {"source": "firmware default key", "key": "0102030405f0e0d0c0a0", "plain": "00010203040506070809",
        "cipher": h(speck.encrypt(bytes.fromhex("0102030405f0e0d0c0a0"), bytes(range(10))))}]
for v in kat:
    assert speck.encrypt(bytes.fromhex(v["key"]), bytes.fromhex(v["plain"])) == bytes.fromhex(v["cipher"]), v
    assert speck.decrypt(bytes.fromhex(v["key"]), bytes.fromhex(v["cipher"])) == bytes.fromhex(v["plain"])
for _ in range(40):
    k, p = bytes(R.randrange(256) for _ in range(10)), bytes(R.randrange(256) for _ in range(10))
    kat.append({"source": "random", "key": h(k), "plain": h(p), "cipher": h(speck.encrypt(k, p))})
k = bytes.fromhex("e92fd2287edca7e2b18c")
out["cipher"] = {"rounds": 26, "word_bits": 40, "vectors": kat,
                 "round_keys_for_first_vector": ["%010x" % x for x in speck.round_keys(k)]}

# ---- 4. dump codec -------------------------------------------------------------------------------------------
dumps = []
for _ in range(6):
    d = Dump(flags=R.randrange(256), spent=R.randrange(65536), sick_from=R.randrange(768), egg_from=R.randrange(768),
             clicks=R.randrange(1 << 24), sleep_time=R.randrange(1 << 24), active_time=R.randrange(1 << 24),
             hyper_time=R.randrange(1 << 24), prego_time=R.randrange(1 << 24), died=R.randrange(65536), ate=R.randrange(65536),
             pooped=R.randrange(65536), knocked_up=R.randrange(65536), quest_id=R.randrange(768),
             bitmap=bytes(R.randrange(256) for _ in range(96)), food=R.randrange(256), poop=R.randrange(256),
             state=R.randrange(65536), once=R.randrange(65536))
    fields = {k2: (h(v2) if isinstance(v2, bytes) else v2) for k2, v2 in d.__dict__.items()}
    bid = R.randrange(768)
    dumps.append({"sender_id": bid, "status": 1, "fields": fields, "seen_count": d.interaction_cnt, "server_credits": d.credits,
                  "data": h(d.encode()), "frame": h(frame.Frame(1, 2, bid, d.encode()).encode())})
real = bytes.fromhex(open(os.path.join(ROOT, "vectors", "captures.json")).read().split('"hex": "536d6173683f0102020d0702dc')[1].split('"')[0]) \
    if False else None
out["dumps"] = dumps
out["dump_layout"] = [["flags", 0, 1], ["spent", 1, 2], ["sick_from", 3, 2], ["egg_from", 5, 2], ["clicks", 7, 3], ["sleep_time", 10, 3],
                      ["active_time", 13, 3], ["hyper_time", 16, 3], ["prego_time", 19, 3], ["died", 22, 2], ["ate", 24, 2],
                      ["pooped", 26, 2], ["knocked_up", 28, 2], ["quest_id", 30, 2], ["bitmap", 32, 96], ["food", 128, 1],
                      ["poop", 129, 1], ["state", 130, 2], ["once", 132, 2]]

# ---- 5. spend handshake transcripts ------------------------------------------------------------------------------
hs = []
for bid, once, price, vonce, newonce in [(0x020D, 0x9944, 2, "5bcefc", 0x502E), (0x01B5, 0x6CA3, 1, "b281b5", 0x5EEF),
                                         (0x0123, 0xBEEF, 75, "0a0b0c", 0x1234), (0x01B5, 0x1234, 0x1000, "010203", 0xA5A5)]:
    key = KEYS[bid]
    p3 = spend_request_plain(bid, once, price, bytes.fromhex(vonce))
    p4 = spend_confirm_plain(bid, bytes.fromhex(vonce), price, newonce)
    hs.append({"badge_id": bid, "key": h(key), "once_in_last_dump": once, "requested_credits": price, "vendo_once": vonce,
               "request_plain": h(p3), "request_block": h(speck.encrypt(key, p3)),
               "request_frame": h(frame.Frame(0, 3, V, speck.encrypt(key, p3)).encode()),
               "not_once": newonce, "confirm_plain": h(p4), "confirm_block": h(speck.encrypt(key, p4)),
               "confirm_frame": h(frame.Frame(1, 4, bid, speck.encrypt(key, p4)).encode()),
               "server_accepts_confirm": (newonce >> 8) != (once >> 8) and (newonce & 0xFF) != (once & 0xFF)})
hs.append(dict(hs[2], not_once=0xBE34, confirm_plain=h(spend_confirm_plain(0x0123, bytes.fromhex("0a0b0c"), 75, 0xBE34)),
               confirm_block=h(speck.encrypt(KEYS[0x0123], spend_confirm_plain(0x0123, bytes.fromhex("0a0b0c"), 75, 0xBE34))),
               confirm_frame=h(frame.Frame(1, 4, 0x0123, speck.encrypt(KEYS[0x0123], spend_confirm_plain(0x0123, bytes.fromhex("0a0b0c"), 75, 0xBE34))).encode()),
               server_accepts_confirm=False, note="high not-once byte equals the old once high byte: the server rejects (line 563)"))
out["handshakes"] = hs
out["price_to_request"] = [{"price": p, "sprintf_04X": "%04X" % p, "request_field": int(("%04X" % p)[0:4], 16)}
                           for p in (1, 10, 15, 25, 37, 50, 75, 255, 256, 4096, 65535, 65536)]

# ---- 6. key generation -----------------------------------------------------------------------------------------------
out["keygen"] = {"rng": "x = (x * 0x5DEECE66D + 0xB) mod 2^48; srand(s): x = (s << 16) | 0x330E; byte = (x * 255) >> 48 after each step",
                 "vectors": [{"seed32": s, "first_keys": [h(k2) for _, k2 in drand48.key_stream(s, 4)]}
                             for s in (4245513479, 2196460210, 0, 0xFFFFFFFF, 1)],
                 "note": "seed 4245513479 key 0 is key-file entry 428,27de614313f70a4147ea; key 9 is badge 437 (0x01b5)"}

# ---- 7. badge behaviour scenarios (firmware model) --------------------------------------------------------------------
def snap(b):
    return {"flags": b.flags, "spent": b.spent, "seen_count": len(b.seen), "firmware_count": b.count, "mode": b.mode, "once": b.once,
            "food": b.food, "poop": b.poop, "egg_from": b.egg_from, "sick_from": b.sick_from, "quest_id": b.quest_id}

def scenario(name, bid, steps, note=""):
    b = Badge(bid, KEYS.get(bid, bytes(10)))
    rec = []
    for st in steps:
        if st[0] == "rx":
            try:
                replies = [h(x) for x in b.on_ir(st[1])]
                rec.append({"rx": h(st[1]), "tx": replies, "after": snap(b), **({"note": st[2]} if len(st) > 2 else {})})
            except BadgeHung:
                rec.append({"rx": h(st[1]), "tx": [], "hung": True, "note": "firmware never returns from its interrupt handler"})
        elif st[0] == "button":
            b.wake(); rec.append({"button": True, "after": snap(b)})
        elif st[0] == "sleep":
            b.sleep(); rec.append({"timers_expire": True, "after": snap(b)})
        elif st[0] == "power_cycle":
            b.power_cycle(); rec.append({"power_cycle": True, "after": snap(b)})
    return {"name": name, "badge_id": bid, "key": h(b.key), "initial": "con started, alive, active, has seen only itself", "note": note, "steps": rec}

P = lambda i, s=1: frame.Frame(s, 0, i).encode()
dreq = frame.Frame(0, 1, V).encode()
bid = 0x0123
sc = [scenario("pings set seen bits; own id and out-of-range ids are ignored", bid,
               [("rx", P(0x0001)), ("rx", P(0x0001), "repeat: no change"), ("rx", P(0x0123), "own id: dropped"),
                ("rx", frame.Frame(1, 0, 0x0300).encode(), "id above 0x2FF: dropped"), ("rx", P(0x02FF), "the vendo's id counts too")]),
      scenario("a sleeping badge ignores pings but still answers a dump request", bid,
               [("sleep",), ("rx", P(0x0001)), ("rx", dreq), ("button",), ("rx", P(0x0001))]),
      scenario("sender classes", bid,
               [("rx", P(0x0200), "speaker: egg"), ("rx", P(0x0289, 3), "vendor with sick bit: food refilled and infected"),
                ("rx", P(0x02A3), "outhouse"), ("rx", P(0x02C1), "snake oil: cured")]),
      scenario("reset, then con-start wakes for one frame only", bid,
               [("rx", P(0x0001)), ("rx", P(0x0002)), ("rx", frame.reset_frame(), "state wiped; firmware_count is NOT cleared"),
                ("rx", P(0x02FE), "con-start: logged, badge then falls asleep"), ("rx", P(0x0003), "asleep: ignored"),
                ("button",), ("rx", P(0x0003)), ("power_cycle",)],
               note="after the power cycle the own bit is back and firmware_count equals seen_count again"),
      scenario("uber twice hangs the firmware", bid,
               [("rx", frame.Frame(0, 0x0A, V, bytes([1, 0x23])).encode()), ("rx", frame.Frame(0, 0x0A, V, bytes([1, 0x23])).encode())]),
      scenario("quest: start, die elsewhere, founder ping revives and records the token, done", bid,
               [("rx", frame.Frame(0, 6, V, bytes([1, 0x23])).encode()), ("rx", frame.Frame(0, 0x0B, V, bytes([1, 0x23])).encode(), "no token yet: ignored")])]
# spend scenario with exact frames
b = Badge(bid, KEYS[bid])
for i in range(1, 41):
    b.on_ir(P(i))
steps = []
d1 = frame.decode(b.on_ir(dreq)[0]); dd = Dump.decode(d1.data)
steps.append({"rx": h(dreq), "tx": [h(d1.encode())], "after": snap(b)})
def spend(once, amount, vonce, note):
    blk = speck.encrypt(KEYS[bid], spend_request_plain(bid, once, amount, vonce))
    raw = frame.Frame(0, 3, V, blk).encode()
    tx = [h(x) for x in b.on_ir(raw)]
    steps.append({"rx": h(raw), "tx": tx, "after": snap(b), "note": note})
spend(dd.once ^ 0x0100, 5, b"\x01\x02\x03", "wrong once: silence, nothing changes")
spend(dd.once, 5000, b"\x01\x02\x03", "more than available: silence")
spend(dd.once, 5, b"\x01\x02\x03", "accepted: spent +5, once becomes 00:~onceL")
spend((~dd.once) & 0xFF, 0, b"\x04\x05\x06", "second request with the post-spend once and no dump in between: accepted")
sc.append({"name": "spend handshake on the firmware model", "badge_id": bid, "key": h(KEYS[bid]),
           "initial": "con started, active, has seen ids 1..40 and itself", "steps": steps})
out["badge_scenarios"] = sc

# ---- 8. server decisions (taken from running the real Perl lines, see harness/perl_conditions.pl) -------------------
out["server"] = {
    "credits": "seen_count - spent, signed; range -65535..768",
    "gate": "price <= credits and price > 0 and row >= 0 and col >= 0 (line 429)",
    "request_field": "first four characters of sprintf('%04X', price), as two bytes (lines 436-437)",
    "confirm_checks_in_order": ["byte sum of the 10 plaintext bytes is 0", "bytes 0-1 equal the id from the dump",
                                "bytes 2-4 equal the three vendo-once bytes", "bytes 5-6 equal the two request bytes",
                                "byte 7 differs from the old once high byte AND byte 8 differs from the old once low byte"],
    "rescan_rule": "credits before - table price == credits after (line 573)",
    "ir_buffer_reply_lengths": {"dump": 154, "confirm": 30},
    "items": None}
import re
src = open(os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Vendo_server.pl"), encoding="latin-1").read()
codes = dict((m[0], int(m[1])) for m in re.findall(r'"([0-9A-Z]+)" => (\d+),', src))
nums = lambda name: [int(x) for x in re.search(r"^my @%s = \(([^)]*)\);" % name, src, re.M).group(1).split(",")]
costs, rows_, cols = nums("vend_costs"), nums("vend_row"), nums("vend_col")
out["server"]["items"] = [{"index": i, "code": c, "price": costs[i], "row": rows_[i], "col": cols[i]} for c, i in sorted(codes.items(), key=lambda kv: kv[1])]
out["server"]["keypad_codes"] = {"1-9": "1..9", "0": 10, "A-H": "11..18", "U (up)": 19, "Z (down = enter)": 20}

# ---- 9. evil badge plans ---------------------------------------------------------------------------------------------
ev = []
for i, name in enumerate(PLANS):
    e = EvilBadge(0x01B5, KEYS[0x01B5], plan=i, rng=random.Random(7))
    d1 = Dump.decode(frame.decode(e.on_ir(dreq)[0]).data)
    t3 = frame.Frame(0, 3, V, speck.encrypt(KEYS[0x01B5], spend_request_plain(0x01B5, d1.once, 0x1000, b"\x0a\x0b\x0c"))).encode()
    t4 = e.on_ir(t3)[0]
    d2 = Dump.decode(frame.decode(e.on_ir(dreq)[0]).data)
    ev.append({"plan": name, "dump_before": {"seen": d1.interaction_cnt, "spent": d1.spent, "signed_credits": d1.credits, "credits_16bit": d1.credits & 0xFFFF},
               "request_frame": h(t3), "confirm_frame": h(t4),
               "dump_after": {"seen": d2.interaction_cnt, "spent": d2.spent, "signed_credits": d2.credits, "credits_16bit": d2.credits & 0xFFFF}})
out["evil_badge_plans"] = ev

path = os.path.join(ROOT, "vectors", "protocol_vectors.json")
with open(path, "w") as fh:
    json.dump(out, fh, indent=1)
print("wrote", path, os.path.getsize(path), "bytes;", {k: (len(v) if isinstance(v, list) else "-") for k, v in out.items()})
