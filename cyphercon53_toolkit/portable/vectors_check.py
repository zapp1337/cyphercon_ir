# vectors_check.py - run ../vectors/protocol_vectors.json against cyphercon53.py.
# Works under CPython and MicroPython:   micropython vectors_check.py [path/to/protocol_vectors.json]
import sys
import json
import cyphercon53 as cc

path = sys.argv[1] if len(sys.argv) > 1 else "../vectors/protocol_vectors.json"
with open(path) as fh:
    V = json.load(fh)


def hx(s):
    return bytes([int(s[i:i + 2], 16) for i in range(0, len(s), 2)])


def tohex(b):
    return "".join(["%02x" % x for x in b])


n = bad = 0


def check(cond, what):
    global n, bad
    n += 1
    if not cond:
        bad += 1
        print("FAIL", what)


for v in V["frames"]:
    raw = cc.build(v["status"], v["type"], v["sender_id"], hx(v["data"]))
    check(tohex(raw) == v["frame"], "frame " + v["note"])
    check(cc.parse(raw) == (v["status"], v["type"], v["sender_id"], hx(v["data"])), "parse " + v["note"])
for v in V["bad_frames"]:
    check(cc.parse(hx(v["frame"])) is None, "bad frame " + v["why"])
for v in V["streams"]:
    data = hx(v["bytes"])
    check([tohex(r) for r in cc.Parser().feed(data)] == v["frames"], "stream " + v["note"])
    p, got = cc.Parser(), []
    for i in range(len(data)):
        got += [tohex(r) for r in p.feed(data[i:i + 1])]
    check(got == v["frames"], "stream bytewise " + v["note"])
for v in V["cipher"]["vectors"]:
    check(tohex(cc.encrypt(hx(v["key"]), hx(v["plain"]))) == v["cipher"], "encrypt " + v["source"])
    check(tohex(cc.decrypt(hx(v["key"]), hx(v["cipher"]))) == v["plain"], "decrypt " + v["source"])
for v in V["dumps"]:
    d = cc.unpack_dump(hx(v["data"]))
    ok = True
    for k in v["fields"]:
        ok = ok and ((tohex(d[k]) if k == "bitmap" else d[k]) == v["fields"][k])
    check(ok, "dump fields")
    check(cc.seen_count(d["bitmap"]) == v["seen_count"] and cc.server_credits(d) == v["server_credits"], "dump credits")
    check(tohex(cc.pack_dump(d)) == v["data"], "dump pack")
for v in V["handshakes"]:
    p3 = cc.request_plain(v["badge_id"], v["once_in_last_dump"], v["requested_credits"], hx(v["vendo_once"]))
    check(tohex(cc.build(0, 3, cc.VENDO_ID, cc.encrypt(hx(v["key"]), p3))) == v["request_frame"], "request frame")
    p4 = cc.confirm_plain(v["badge_id"], hx(v["vendo_once"]), v["requested_credits"], v["not_once"])
    check(tohex(cc.build(1, 4, v["badge_id"], cc.encrypt(hx(v["key"]), p4))) == v["confirm_frame"], "confirm frame")
for v in V["price_to_request"]:
    check(cc.price_to_request(v["price"]) == v["request_field"], "price %d" % v["price"])
for it in V["server"]["items"]:
    check(cc.ITEMS[it["index"]] == (it["code"], it["price"], it["row"], it["col"]), "item %d" % it["index"])
for sc in V["badge_scenarios"]:
    if "spend" in sc["name"]:
        b = cc.Badge(sc["badge_id"], hx(sc["key"]))
        for i in range(1, 41):
            b.on_frame(cc.build(1, 0, i))
    else:
        b = cc.Badge(sc["badge_id"], hx(sc["key"]))
    for st in sc["steps"]:
        if "rx" in st:
            tx = [tohex(x) for x in b.on_frame(hx(st["rx"]))]
            check(tx == st["tx"], "scenario '%s' replies" % sc["name"])
            if st.get("hung"):
                check(b.hung, "scenario hang")
                continue
        elif st.get("button"):
            b.button()
        elif st.get("timers_expire"):
            b.sleep()
        elif st.get("power_cycle"):
            b.power_cycle()
        a = st.get("after")
        if a:
            got = (b.flags, b.spent, cc.seen_count(b.bitmap), b.count, b.mode, b.once)
            check(got == (a["flags"], a["spent"], a["seen_count"], a["firmware_count"], a["mode"], a["once"]), "scenario '%s' state" % sc["name"])

print("%d checks, %d failed, on %s" % (n, bad, sys.implementation.name if hasattr(sys, "implementation") else "?"))
if bad:
    sys.exit(1)
