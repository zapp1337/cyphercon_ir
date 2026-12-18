#!/usr/bin/env python3
"""Check c53_cleanroom.py against analysis/vectors/protocol_vectors.json and analysis/spec/vectors/hardware.json.

usage: python3 run_vectors.py [ANALYSIS_DIR]   (default: ../.. relative to this file if it sits in spec/cleanroom,
       else the repo path below). Prints per-group pass/fail counts and every failure.
"""
import collections
import json
import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c53_cleanroom as C  # noqa: E402

DEFAULT_ANALYSIS = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # analysis/


def analysis_dir():
    if len(sys.argv) > 1:
        return sys.argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.abspath(os.path.join(here, "..", ".."))
    if os.path.exists(os.path.join(cand, "vectors", "protocol_vectors.json")):
        return cand
    return DEFAULT_ANALYSIS


RESULTS = collections.OrderedDict()   # group -> [pass, fail, notjudged]
FAILS = []
NOTES = collections.defaultdict(list)


def rec(group, ok, label="", expected=None, got=None, notjudged=False):
    r = RESULTS.setdefault(group, [0, 0, 0])
    if notjudged:
        r[2] += 1
        NOTES[group].append(label)
        return
    if ok:
        r[0] += 1
    else:
        r[1] += 1
        FAILS.append((group, label, expected, got))


def check(group, label, expected, got):
    rec(group, expected == got, label, expected, got)


def guarded(group, label, fn):
    try:
        fn()
    except Exception as e:  # an exception is a failure of that vector
        rec(group, False, label, "no exception", "%s: %s" % (type(e).__name__, e))
        traceback.print_exc(limit=2, file=sys.stderr)


H = bytes.fromhex


# ============================================================================== protocol_vectors
def pv_frames(pv):
    g = "pv.frames"
    for i, f in enumerate(pv["frames"]):
        def t(f=f, i=i):
            built = C.build_frame(f["status"], f["type"], f["sender_id"], H(f["data"]))
            check(g, "frames[%d] build" % i, f["frame"], built.hex())
            p = C.parse_frame(H(f["frame"]))
            check(g, "frames[%d] parse" % i,
                  (f["status"], f["type"], f["sender_id"], f["data"], f["checksum"]),
                  (p["status"], p["type"], p["sender_id"], p["data"].hex(), p["checksum"]))
        guarded(g, "frames[%d]" % i, t)


def pv_dlbt(pv):
    g = "pv.data_length_by_type"
    for k, v in pv["data_length_by_type"].items():
        check(g, "type %s" % k, v, C.DATA_LEN.get(int(k, 16)))
    check(g, "no extra types", sorted(int(k, 16) for k in pv["data_length_by_type"]), sorted(C.DATA_LEN))


def pv_bad(pv):
    g = "pv.bad_frames"
    for i, f in enumerate(pv["bad_frames"]):
        try:
            C.parse_frame(H(f["frame"]))
            rec(g, False, "bad_frames[%d] %s" % (i, f["why"]), "rejected", "accepted")
        except C.FrameError:
            rec(g, True)
        acc = C.badge_parser_frames(H(f["frame"]))
        check(g, "bad_frames[%d] badge parser" % i, [], [x.hex() for x in acc])


def pv_streams(pv):
    g = "pv.streams"
    for i, s in enumerate(pv["streams"]):
        frames, _ = C.split_stream(H(s["bytes"]))
        check(g, "streams[%d] host splitter" % i, s["frames"], [f.hex() for f in frames])
    # frames.yaml:frame_test_vectors.streams.cases (badge_parser column)
    g2 = "spec.frames_yaml.streams_badge_parser"
    expect_bp = [["536d6173683f01000011b3", "536d6173683f000102ffc3", "536d6173683f00deadbeef29d6a2ec"],
                 ["536d6173683f01000011b3"],
                 ["536d6173683f000102ffc3"]]
    for i, s in enumerate(pv["streams"]):
        acc = C.badge_parser_frames(H(s["bytes"]))
        check(g2, "streams[%d] badge parser" % i, expect_bp[i], [x.hex() for x in acc])


def pv_cipher(pv):
    g = "pv.cipher"
    cv = pv["cipher"]
    check(g, "rounds", 26, cv["rounds"])
    check(g, "word_bits", 40, cv["word_bits"])
    v0 = cv["vectors"][0]
    rk = ["%010x" % k for k in C.round_keys(H(v0["key"]))]
    check(g, "round_keys_for_first_vector", cv["round_keys_for_first_vector"], rk)
    for i, v in enumerate(cv["vectors"]):
        k, p, c = H(v["key"]), H(v["plain"]), H(v["cipher"])
        check(g, "vectors[%d] encrypt word" % i, v["cipher"], C.encrypt_block(k, p).hex())
        check(g, "vectors[%d] decrypt word" % i, v["plain"], C.decrypt_block(k, c).hex())
        check(g, "vectors[%d] encrypt bytewise" % i, v["cipher"], C.encrypt_block_bytewise(k, p).hex())
        check(g, "vectors[%d] decrypt bytewise" % i, v["plain"], C.decrypt_block_bytewise(k, c).hex())


def pv_dumps(pv):
    g = "pv.dumps"
    for i, d in enumerate(pv["dumps"]):
        def t(d=d, i=i):
            data = H(d["data"])
            f = C.decode_dump_data(data)
            for name, _, _ in C.DUMP_LAYOUT:
                exp = d["fields"][name]
                got = f[name].hex() if name == "bitmap" else f[name]
                check(g, "dumps[%d].%s decode" % (i, name), exp, got)
            check(g, "dumps[%d] seen_count" % i, d["seen_count"], f["seen_count"])
            check(g, "dumps[%d] server_credits" % i, d["server_credits"], f["server_credits"])
            enc = C.encode_dump_data(d["fields"])
            check(g, "dumps[%d] encode data" % i, d["data"], enc.hex())
            fr = C.build_frame(d["status"], 0x02, d["sender_id"], enc)
            check(g, "dumps[%d] frame" % i, d["frame"], fr.hex())
        guarded(g, "dumps[%d]" % i, t)


def pv_dump_layout(pv):
    g = "pv.dump_layout"
    mine = {n: (i, s) for n, i, s in C.DUMP_LAYOUT}
    for name, idx, size in pv["dump_layout"]:
        check(g, "dump_layout %s" % name, (idx, size), mine.get(name))
    check(g, "dump_layout field count", len(pv["dump_layout"]), len(C.DUMP_LAYOUT))


def pv_handshakes(pv):
    g = "pv.handshakes"
    for i, h in enumerate(pv["handshakes"]):
        def t(h=h, i=i):
            key = H(h["key"])
            rp = C.server_build_request(h["badge_id"], h["once_in_last_dump"], h["requested_credits"], H(h["vendo_once"]))
            check(g, "hs[%d] request_plain" % i, h["request_plain"], rp.hex())
            rb = C.encrypt_block(key, rp)
            check(g, "hs[%d] request_block" % i, h["request_block"], rb.hex())
            check(g, "hs[%d] request_frame" % i, h["request_frame"], C.build_frame(0, 3, C.VENDO_ID, rb).hex())
            cp = C.build_confirm_plain(rp, h["not_once"] >> 8, h["not_once"] & 0xFF)
            check(g, "hs[%d] confirm_plain" % i, h["confirm_plain"], cp.hex())
            cb = C.encrypt_block(key, cp)
            check(g, "hs[%d] confirm_block" % i, h["confirm_block"], cb.hex())
            # status of a con-started, not sick badge = 01 (vectors' convention)
            check(g, "hs[%d] confirm_frame" % i, h["confirm_frame"], C.build_frame(1, 4, h["badge_id"], cb).hex())
            ch, cl = C.credit_bytes(h["requested_credits"])
            res = C.server_check_confirm_plain(key, H(h["confirm_block"]), h["badge_id"], h["once_in_last_dump"],
                                               H(h["vendo_once"]), ch, cl)
            check(g, "hs[%d] server_accepts_confirm" % i, h["server_accepts_confirm"], res is None)
        guarded(g, "hs[%d]" % i, t)


def pv_price(pv):
    g = "pv.price_to_request"
    for v in pv["price_to_request"]:
        check(g, "price %d sprintf" % v["price"], v["sprintf_04X"], "%04X" % v["price"])
        ch, cl = C.credit_bytes(v["price"])
        check(g, "price %d field" % v["price"], v["request_field"], (ch << 8) | cl)


def pv_keygen(pv):
    g = "pv.keygen"
    for v in pv["keygen"]["vectors"]:
        keys = [k.hex() for k in C.session_keys(v["seed32"], len(v["first_keys"]))]
        for j, (e, k) in enumerate(zip(v["first_keys"], keys)):
            check(g, "seed %d key %d" % (v["seed32"], j), e, k)


SCEN_FIELDS = ["flags", "spent", "seen_count", "firmware_count", "mode", "once", "food", "poop",
               "egg_from", "sick_from", "quest_id"]


def scen_state(b):
    return {"flags": b.store[0], "spent": b.spent, "seen_count": b.seen_count(), "firmware_count": b.count,
            "mode": b.mode, "once": b.once, "food": b.food, "poop": b.poop, "egg_from": b.egg_from,
            "sick_from": b.sick_from, "quest_id": b.quest_id}


def scen_initial(s):
    b = C.Badge(s["badge_id"], H(s["key"]))
    b.store[0] = 0x01
    if "1..40" in s["initial"]:
        for n in range(1, 41):
            b.set_seen(n)
    b.count = b.seen_count()
    # ASSUMED (gap): "active" = mode byte 02 with a running mode timer; ctrl byte 01 (as the dumps show)
    b.mode_byte = 0x02
    b.mode_timer = 600
    b.ctrl_byte = 0x01
    return b


def pv_scenarios(pv):
    g = "pv.badge_scenarios"
    for si, s in enumerate(pv["badge_scenarios"]):
        b = scen_initial(s)
        for k, st in enumerate(s["steps"]):
            label = "scen[%d] '%s' step %d" % (si, s["name"][:40], k)
            tx = None
            hung = False
            try:
                if st.get("timers_expire"):
                    b.timers_expire()
                elif st.get("button"):
                    b.main_pass()
                    b.button()
                elif st.get("power_cycle"):
                    b.power_cycle()
                elif "rx" in st:
                    b.main_pass()
                    tx = [f.hex() for f in b.receive(H(st["rx"]))]
            except C.Hung:
                hung = True
            if st.get("hung"):
                check(g, label + " hung", True, hung)
                continue
            check(g, label + " not hung", False, hung)
            if "tx" in st:
                check(g, label + " tx", st["tx"], tx)
            if "after" in st:
                got = scen_state(b)
                for f in SCEN_FIELDS:
                    if f in st["after"]:
                        check(g, label + " after." + f, st["after"][f], got[f])


def pv_server(pv):
    g = "pv.server"
    sv = pv["server"]
    for it in sv["items"]:
        mine = C.ITEMS.get(it["index"])
        check(g, "item %d" % it["index"], (it["code"], it["price"], it["row"], it["col"]),
              mine if mine is None else tuple(mine))
    check(g, "item count", len(sv["items"]), len(C.ITEMS))
    kc = sv["keypad_codes"]
    inv = {v: k for k, v in C.KEY_CODES.items()}
    check(g, "keypad 1-9", [i for i in range(1, 10)], [inv[str(i)] for i in range(1, 10)])
    check(g, "keypad 0", kc["0"], inv["0"])
    check(g, "keypad A-H", list(range(11, 19)), [inv[c] for c in "ABCDEFGH"])
    check(g, "keypad U", kc["U (up)"], inv["U"])
    check(g, "keypad Z", kc["Z (down = enter)"], inv["Z"])
    check(g, "ir_buffer_reply_lengths", sv["ir_buffer_reply_lengths"], C.IR_REPLY_LEN)
    check(g, "confirm_checks count", 5, len(sv["confirm_checks_in_order"]))
    for k in ("credits", "gate", "request_field", "rescan_rule"):
        rec(g, True, notjudged=True, label="server.%s is prose; implemented, not machine-checked" % k)


def pv_evil(pv, key437):
    g = "pv.evil_badge_plans"
    for p in pv["evil_badge_plans"]:
        def t(p=p):
            name = p["plan"]
            rq = C.parse_frame(H(p["request_frame"]))
            cf = C.parse_frame(H(p["confirm_frame"]))
            rp = C.decrypt_block(key437, rq["data"])
            cp = C.decrypt_block(key437, cf["data"])
            r = C.parse_request_plain(rp)
            check(g, name + " request sum0", True, r["sum_zero"])
            check(g, name + " request target", cf["sender_id"], r["target_id"])
            check(g, name + " request credits 1000", 0x1000, r["credits"])
            res = C.server_check_confirm_plain(key437, cf["data"], r["target_id"], r["once"], r["vendo_once"],
                                               rp[4], rp[5])
            check(g, name + " confirm accepted", None, res)
            for which in ("dump_before", "dump_after"):
                d = p[which]
                check(g, name + " %s signed credits" % which, d["seen"] - d["spent"], d["signed_credits"])
                check(g, name + " %s credits_16bit" % which, (d["seen"] - d["spent"]) & 0xFFFF, d["credits_16bit"])
            b, a = p["dump_before"], p["dump_after"]
            outcomes = []
            for price in (4096, 65536):
                for mode in ("signed", "credits_16bit"):
                    bb = b["signed_credits"] if mode == "signed" else b["credits_16bit"]
                    aa = a["signed_credits"] if mode == "signed" else a["credits_16bit"]
                    bb2 = bb - price if mode == "signed" else (bb - price) & 0xFFFF
                    if bb2 == aa:
                        outcomes.append("%s price %d" % (mode, price))
            NOTES[g].append("%s: rescan rule holds for %s (vectors give no expected verdict)" % (name, outcomes or "none"))
        guarded(g, p["plan"], t)


# ============================================================================== hardware.json
def decode_check(g, label, fr, exp, key):
    """Compare my decode of frame exp['frame'] with the vector's decoded fields."""
    p = C.parse_frame(H(exp["frame"]))
    check(g, label + " status/type/sender/data/ck",
          (exp["status"], exp["type"], exp["sender_id"], exp["data"], exp["checksum"]),
          (p["status"], p["type"], p["sender_id"], p["data"].hex(), p["checksum"]))
    if "type_name" in exp:
        check(g, label + " type_name", exp["type_name"], C.TYPE_NAMES[p["type"]])
    check(g, label + " re-encode", exp["frame"], C.build_frame(p["status"], p["type"], p["sender_id"], p["data"]).hex())
    if "dump" in exp:
        dd = exp["dump"]
        f = C.decode_dump_data(p["data"])
        for k in ("flags", "spent", "sick_from", "egg_from", "clicks", "sleep_time", "active_time", "hyper_time",
                  "prego_time", "died", "ate", "pooped", "knocked_up", "quest_id", "food", "poop", "state", "once",
                  "mode_byte", "ctrl_byte", "mode", "seen_count", "seen_ids", "server_credits"):
            check(g, label + " dump." + k, dd[k], f[k])
        check(g, label + " dump.bitmap", dd["bitmap"], f["bitmap"].hex())
        check(g, label + " dump.once_hex", dd["once_hex"], "%04x" % f["once"])
        enc = dict(dd)
        check(g, label + " dump re-encode", exp["data"], C.encode_dump_data(enc).hex())
    if "spend_request" in exp:
        sp = exp["spend_request"]
        pl = C.decrypt_block(key, p["data"])
        r = C.parse_request_plain(pl)
        check(g, label + " spend_request", (sp["plain"], sp["target_id"], sp["once"], sp["once_hex"], sp["credits"],
                                            sp["vendo_once"], sp["plain_sum_zero"]),
              (pl.hex(), r["target_id"], r["once"], "%04x" % r["once"], r["credits"], r["vendo_once"].hex(), r["sum_zero"]))
        check(g, label + " spend_request re-encrypt", p["data"].hex(), C.encrypt_block(key, pl).hex())
    if "spend_confirm" in exp:
        sc = exp["spend_confirm"]
        pl = C.decrypt_block(key, p["data"])
        c = C.parse_confirm_plain(pl)
        check(g, label + " spend_confirm", (sc["plain"], sc["badge_id"], sc["vendo_once"], sc["credits"], sc["not_once"],
                                            sc["plain_sum_zero"]),
              (pl.hex(), c["badge_id"], c["vendo_once"].hex(), c["credits"], "%04x" % c["not_once"], c["sum_zero"]))
        check(g, label + " spend_confirm re-encrypt", p["data"].hex(), C.encrypt_block(key, pl).hex())
    return p


def hw_corpus(hw, key):
    g = "hw.corpus.frames_sent"
    for i, e in enumerate(hw["corpus"]["frames_sent"]):
        def t(e=e, i=i):
            p = C.parse_frame(H(e["frame"]))
            check(g, "frames_sent[%d] re-encode" % i, e["frame"],
                  C.build_frame(p["status"], p["type"], p["sender_id"], p["data"]).hex())
            if p["type"] == 0x03:
                pl = C.decrypt_block(key, p["data"])
                check(g, "frames_sent[%d] spend plaintext sum 0" % i, True, sum(pl) & 0xFF == 0)
        guarded(g, "frames_sent[%d]" % i, t)
    g = "hw.corpus.frames_from_badge"
    bytype = collections.Counter()
    for i, e in enumerate(hw["corpus"]["frames_from_badge"]):
        def t(e=e, i=i):
            p = C.parse_frame(H(e["frame"]))
            bytype["%02x" % p["type"]] += 1
            check(g, "frames_from_badge[%d] sender" % i, 437, p["sender_id"])
            check(g, "frames_from_badge[%d] re-encode" % i, e["frame"],
                  C.build_frame(p["status"], p["type"], p["sender_id"], p["data"]).hex())
            if p["type"] == 0x02:
                f = C.decode_dump_data(p["data"])
                enc = {k: f[k] for k, _, _ in C.DUMP_LAYOUT}
                check(g, "frames_from_badge[%d] dump re-encode" % i, p["data"].hex(), C.encode_dump_data(enc).hex())
                # status byte rule: tx_status from flags
                fl = f["flags"]
                st = (fl & 1) | (2 if (fl & 2 and not fl & 4) else 0)
                check(g, "frames_from_badge[%d] dump status == tx_status(flags)" % i, st, p["status"])
            if p["type"] == 0x04:
                pl = C.decrypt_block(key, p["data"])
                check(g, "frames_from_badge[%d] confirm sum 0" % i, True, sum(pl) & 0xFF == 0)
        guarded(g, "frames_from_badge[%d]" % i, t)
    check(g, "frames_from_badge_by_type", hw["corpus"]["frames_from_badge_by_type"], dict(bytype))

    g = "hw.corpus.spend_pairs"
    for i, sp in enumerate(hw["corpus"]["spend_pairs"]):
        def t(sp=sp, i=i):
            rq = decode_check(g, "pairs[%d] request" % i, None,
                              dict(frame=sp["request_frame"], **_fields(sp["request_frame"]),
                                   spend_request=sp["request"]), key)
            cf = decode_check(g, "pairs[%d] confirm" % i, None,
                              dict(frame=sp["confirm_frame"], **_fields(sp["confirm_frame"]),
                                   spend_confirm=sp["confirm"]), key)
            rp = C.decrypt_block(key, rq["data"])
            cp = C.decrypt_block(key, cf["data"])
            check(g, "pairs[%d] confirm_checks" % i, sp["confirm_checks"], C.confirm_checks_dict(cp, rp))
            r = C.parse_request_plain(rp)
            res = C.server_check_confirm_plain(key, cf["data"], r["target_id"], r["once"], r["vendo_once"], rp[4], rp[5])
            check(g, "pairs[%d] server accepts" % i, None, res)
            reply = bytes([0x15]) + H(sp["confirm_frame"]) + b"\r\nDone\r\n"
            stripped = C.strip_controller_confirm_reply(reply)
            check(g, "pairs[%d] controller reply strip" % i, cf["data"].hex(), stripped.hex() if stripped else None)
            # confirm layout: id, vendo once, credits echo from the request
            check(g, "pairs[%d] confirm layout" % i, (rp[0:2], rp[6:9], rp[4:6]), (cp[0:2], cp[2:5], cp[5:7]))
        guarded(g, "pairs[%d]" % i, t)

    g = "hw.corpus.spend_requests_without_reply"
    for i, sp in enumerate(hw["corpus"]["spend_requests_without_reply"]):
        def t(sp=sp, i=i):
            rq = decode_check(g, "noreply[%d] request" % i, None,
                              dict(frame=sp["request_frame"], **_fields(sp["request_frame"]),
                                   spend_request=sp["request"]), key)
            ctx = sp["context"]
            rp = C.decrypt_block(key, rq["data"])
            r = C.parse_request_plain(rp)
            if ctx.get("badge_once_tracked") not in (None, "unknown"):
                check(g, "noreply[%d] context.once_matches" % i, ctx["once_matches"],
                      ("%04x" % r["once"]) == ctx["badge_once_tracked"])
            if isinstance(ctx.get("server_credits_tracked"), int):
                check(g, "noreply[%d] context.request_within_credits" % i, ctx["request_within_credits"],
                      r["credits"] <= ctx["server_credits_tracked"])
            explained = (ctx.get("once_matches") is False) or (ctx.get("request_within_credits") is False)
            if "damaged_confirm_repaired" in sp:
                cf = decode_check(g, "noreply[%d] repaired confirm" % i, None,
                                  dict(frame=sp["damaged_confirm_repaired"], **_fields(sp["damaged_confirm_repaired"]),
                                       spend_confirm=sp["confirm"]), key)
                cp = C.decrypt_block(key, cf["data"])
                check(g, "noreply[%d] repaired confirm_checks" % i, sp["confirm_checks"], C.confirm_checks_dict(cp, rp))
                NOTES[g].append("noreply[%d]: badge accepted (repaired confirm)" % i)
            elif not explained:
                NOTES[g].append("noreply[%d] (%s t %s): once matches and within credits; raw_logged=%s damaged=%s: "
                                "refusal not explained by spec rules" % (i, sp["log"].split("/")[-1], sp["t_request"],
                                                                        sp["raw_logged"], sp["badge_reply_damaged"]))
        guarded(g, "noreply[%d]" % i, t)


def _fields(frame_hex):
    p = C.parse_frame(H(frame_hex))
    return {"status": p["status"], "type": p["type"], "sender_id": p["sender_id"], "data": p["data"].hex(),
            "checksum": p["checksum"]}


def hw_examples_decode(hw, key):
    g = "hw.examples.decode"
    for ex in hw["examples"]:
        for k, st in enumerate(ex["steps"]):
            lab = "%s step %d" % (ex["name"], k)

            def t(st=st, lab=lab):
                rq = decode_check(g, lab + " request", None, st["request"], key)
                for j, r in enumerate(st.get("replies", [])):
                    decode_check(g, lab + " reply %d" % j, None, r, key)
                for j, d in enumerate(st.get("damaged_badge_frames", [])):
                    if d.get("repaired"):
                        decode_check(g, lab + " repaired %d" % j, None, d["repaired"], key)
                if "confirm_checks" in st:
                    conf = [r for r in st["replies"] if r["type"] == 4]
                    if conf:
                        cp = C.decrypt_block(key, C.parse_frame(H(conf[0]["frame"]))["data"])
                        rp = C.decrypt_block(key, rq["data"])
                        check(g, lab + " confirm_checks", st["confirm_checks"], C.confirm_checks_dict(cp, rp))
            guarded(g, lab, t)


COMPARE_DUMP = ["flags", "spent", "sick_from", "egg_from", "died", "ate", "pooped", "knocked_up", "quest_id",
                "food", "poop", "mode", "bitmap"]


def expected_reply_types(st, own=437):
    types = [r["type"] for r in st.get("replies", []) if r["sender_id"] == own]
    types += [d["type"] for d in st.get("damaged_badge_frames", [])]
    return sorted(types)


def hw_examples_badge(hw, key):
    g = "hw.examples.badge_emulator"
    own = hw["badge"]["id"]
    for ex in hw["examples"]:
        steps = ex["steps"]
        name = ex["name"]
        # starting state: last valid dump in a 'before' step
        start = None
        for k, st in enumerate(steps):
            if st.get("role") == "before":
                for r in st.get("replies", []):
                    if r["type"] == 2 and r["sender_id"] == own:
                        start = (k, H(r["data"]))
        derived = ""
        if start is None:
            # no before dump: use the first dump of the example (gap, recorded)
            for k, st in enumerate(steps):
                for r in st.get("replies", []):
                    if r["type"] == 2 and r["sender_id"] == own:
                        start = (k, H(r["data"]))
                        break
                if start:
                    break
            if start is None:
                rec(g, True, notjudged=True, label="%s: no dump in example" % name)
                continue
            derived = " (no 'before' dump; state taken from step %d)" % start[0]
            k0 = -1
            first_spend = next((s for s in steps if s["request"]["type"] == 3), None)
            data = bytearray(start[1])
            if first_spend:
                o = first_spend["request"]["spend_request"]["once"]
                data[132], data[133] = o >> 8, o & 0xFF
            start = (k0, bytes(data))
            NOTES[g].append(name + derived)
        k0, data = start
        b = C.Badge.from_dump(own, key, data)
        last_dump_emul = last_dump_real = None
        for k in range(k0 + 1, len(steps)):
            st = steps[k]
            b.main_pass()
            try:
                tx = b.receive(H(st["request"]["frame"]))
            except C.Hung:
                tx = []
            got_types = sorted(f[7] for f in tx)
            exp_types = expected_reply_types(st, own)
            lab = "%s step %d (%s %s)%s" % (name, k, st.get("role"), st["request"]["type_name"], derived)
            if st.get("role") == "anchor":
                if exp_types:
                    check(g, lab + " reply types", exp_types, got_types)
                elif st.get("badge_reply_damaged") is False:
                    check(g, lab + " silence", [], got_types)
                else:
                    rec(g, True, notjudged=True,
                        label=lab + ": no reply and no raw bytes; emulator types %s" % got_types)
                # spend: emulator confirm bytes 0-6 equal the real confirm's
                conf = [r for r in st.get("replies", []) if r["type"] == 4]
                emu = [f for f in tx if f[7] == 4]
                if conf and emu:
                    rc = C.decrypt_block(key, H(conf[0]["data"]))
                    ec = C.decrypt_block(key, emu[0][10:20])
                    check(g, lab + " confirm plaintext bytes 0-6", rc[:7].hex(), ec[:7].hex())
            dumps_real = [r for r in st.get("replies", []) if r["type"] == 2 and r["sender_id"] == own]
            dumps_emul = [f for f in tx if f[7] == 2]
            if dumps_real:
                last_dump_real = (k, dumps_real[-1])
                last_dump_emul = dumps_emul[-1] if dumps_emul else None
        if last_dump_real is None or last_dump_real[0] <= max(k0, 0) and not derived:
            continue
        k, real = last_dump_real
        lab = "%s final dump (step %d)" % (name, k)
        if last_dump_emul is None:
            rec(g, False, lab, "emulator dump", "no dump from emulator")
            continue
        fr = C.decode_dump_data(H(real["data"]))
        fe = C.decode_dump_data(last_dump_emul[10:144])
        diff = {f: (fr[f].hex() if f == "bitmap" else fr[f], fe[f].hex() if f == "bitmap" else fe[f])
                for f in COMPARE_DUMP if fr[f] != fe[f]}
        if "bitmap" in diff:
            diff["bitmap"] = {"real_only": sorted(set(fr["seen_ids"]) - set(fe["seen_ids"])),
                              "emul_only": sorted(set(fe["seen_ids"]) - set(fr["seen_ids"]))}
        check(g, lab + " fields (real, emulated) that differ", {}, diff)
        check(g, lab + " status byte", real["status"], last_dump_emul[6])


def hw_server_rebuild(hw, key):
    g = "hw.server_rebuild"
    own = hw["badge"]["id"]
    for ex in hw["examples"]:
        if ex["name"] not in ("spend_zero_credits", "spend_one_credit"):
            continue
        dump = None
        for st in ex["steps"]:
            if st.get("role") == "before":
                for r in st.get("replies", []):
                    if r["type"] == 2:
                        dump = r
            if st.get("role") == "anchor":
                sr = st["request"]["spend_request"]
                f = C.decode_dump_data(H(dump["data"]))
                frame, plain = C.build_spend_request_frame(key, dump["sender_id"], f["once"], sr["credits"],
                                                           H(sr["vendo_once"]))
                check(g, ex["name"] + " request from before dump", st["request"]["frame"], frame.hex())
    reqs = [(sp["request_frame"], sp["request"]) for sp in hw["corpus"]["spend_pairs"]]
    reqs += [(sp["request_frame"], sp["request"]) for sp in hw["corpus"]["spend_requests_without_reply"]]
    for i, (fh, r) in enumerate(reqs):
        frame, _ = C.build_spend_request_frame(key, r["target_id"], r["once"], r["credits"], H(r["vendo_once"]))
        check(g, "corpus request[%d] rebuild" % i, fh, frame.hex())
    # also every type 03 in frames_sent
    for i, e in enumerate(hw["corpus"]["frames_sent"]):
        p = C.parse_frame(H(e["frame"]))
        if p["type"] != 3:
            continue
        r = C.parse_request_plain(C.decrypt_block(key, p["data"]))
        frame, _ = C.build_spend_request_frame(key, r["target_id"], r["once"], r["credits"], r["vendo_once"],
                                               status=p["status"])
        check(g, "frames_sent[%d] type 03 rebuild" % i, e["frame"], frame.hex())


# ============================================================================== spec inline vectors (transcribed)
def spec_inline():
    g = "spec.inline"
    # crypto.yaml:cipher.round_key_vectors
    for key, rks in [("e92fd2287edca7e2b18c", {0: "7e28d22fe9", 1: "abf3156ddb", 2: "63d5619f31", 3: "4ebaa393ab", 25: "f19423ef82"}),
                     ("00000000000000000000", {0: "0000000000", 1: "0000000000", 2: "0000000001", 3: "010000000b", 25: "ed170cd5ef"})]:
        rk = C.round_keys(H(key))
        for i, v in rks.items():
            check(g, "crypto round_key %s[%d]" % (key[:6], i), v, "%010x" % rk[i])
    # crypto.yaml:cipher.test_vectors.rows
    rows = [("e92fd2287edca7e2b18c", "020d994400025bcefced", "82362897d7bbd2ac86cf"),
            ("e92fd2287edca7e2b18c", "020d5bcefc0002502e4c", "634fd39bf78fd742fc8e"),
            ("ad5851a5f0f05e0876f3", "0282d762004b6096fa08", "99df1510a9d149ae6eff"),
            ("ad5851a5f0f05e0876f3", "02826096fa004be7e377", "6dd6d281c5b01a90893b"),
            ("bcef2dd267562918292c", "01b56ca30001b281b552", "758f477dd59482a8c5bb"),
            ("bcef2dd267562918292c", "01b5b281b500015eef14", "76460019673a1704f875"),
            ("950efe9e3f765be4afe0", "0220274f7b00008a5112", "daa5425e10aeb6451d4a"),
            ("00000000000000000000", "00000000000000000000", "edca81f23b5badf52cfe"),
            ("0102030405f0e0d0c0a0", "00010203040506070809", "7758495ece2cb89e227f"),
            ("ffffffffffffffffffff", "ffffffffffffffffffff", "8ee24064699061e9ae1d"),
            ("bcef2dd267562918292c", "01b5740a001943de454d", "4a0983aa1bb2fbacc315"),
            ("bcef2dd267562918292c", "01b543de45001940b3d8", "c08be67e4da6b93fc4c9")]
    for k, p, c in rows:
        check(g, "crypto test_vector %s/%s" % (k[:6], p[:6]), c, C.encrypt_block(H(k), H(p)).hex())
    # worked example word split
    k, l = C._words(H("e92fd2287edca7e2b18c"))
    check(g, "crypto worked_example k,l", ("7e28d22fe9", "8cb1e2a7dc"), ("%010x" % k, "%010x" % l))
    y, x = C._words(H("020d994400025bcefced"))
    check(g, "crypto worked_example y,x", ("0044990d02", "edfcce5b02"), ("%010x" % y, "%010x" % x))
    # crypto.yaml:lfsr.vectors.rows
    for oid, seed, a8, a16 in [(0x0123, "01230133", "79012301", "0b790123"), (0x0000, "00000010", "14000000", "00140000"),
                               (0x020d, "020d021d", "96020d02", "6c96020d")]:
        s = C.lfsr_seed(oid)
        check(g, "lfsr %04x" % oid, (seed, a8, a16), ("%08x" % s, "%08x" % C.lfsr_clock(s, 8), "%08x" % C.lfsr_clock(s, 16)))
    # crypto.yaml:once_lifecycle.vectors[0] (model, no main-loop clocks)
    b = C.Badge(0x0123, H("297e3d00e91c79b15684"))
    b.store[0] = 1
    b.mode_byte = 2
    b.mode_timer = 600
    for n in range(1, 41):
        b.set_seen(n)
    b.count = b.seen_count()
    b.receive(H("536d6173683f000102ffc3"))
    check(g, "once after first dump 0123", 0x2301, b.once)
    # crypto.yaml:credit_check_vectors
    for count, spent, req, res in [(10, 3, 2, 5), (10, 3, 7, 10), (10, 3, 8, None), (10, 10, 0, 10),
                                   (5, 6, 0, None), (300, 0, 300, 300), (65535, 0, 65535, 65535)]:
        bb = C.Badge(0x0123, H("297e3d00e91c79b15684"))
        bb.count, bb.spent, bb.once = count, spent, 0x1234
        plain = C.build_request_plain(0x0123, 0x1234, (req >> 8, req & 0xFF), b"\x01\x02\x03")
        out = bb.spend(C.encrypt_block(bb.key, plain))
        check(g, "credit_check count %d spent %d req %d" % (count, spent, req), res, bb.spent if out else None)
    # crypto.yaml:exchange_vectors.built (n0 n1 aa55 stand-in)
    for key, rblock, rframe, cblock, cframe, reply in [
            ("0102030405f0e0d0c0a0", "5a0be9ce171845a3d399", "536d6173683f000302ff5a0be9ce171845a3d39922",
             "f5d56b539cfbe22aebd4", "536d6173683f01040123f5d56b539cfbe22aebd4b2",
             "15536d6173683f01040123f5d56b539cfbe22aebd4b20d0a446f6e650d0a"),
            ("297e3d00e91c79b15684", "326fb7ebdbd6810c88d6", "536d6173683f000302ff326fb7ebdbd6810c88d6e2",
             "ff7e5203a60802b3acb3", "536d6173683f01040123ff7e5203a60802b3acb308",
             "15536d6173683f01040123ff7e5203a60802b3acb3080d0a446f6e650d0a")]:
        rp = C.server_build_request(0x0123, 0x0000, 1, H("112233"))
        check(g, "built exchange request_plain", "01230000000111223375", rp.hex())
        check(g, "built exchange request_block " + key[:6], rblock, C.encrypt_block(H(key), rp).hex())
        check(g, "built exchange request_frame " + key[:6], rframe, C.build_frame(0, 3, 0x2FF, H(rblock)).hex())
        cp = C.build_confirm_plain(rp, 0xAA, 0x55)
        check(g, "built exchange confirm_plain", "01231122330001aa5576", cp.hex())
        check(g, "built exchange confirm_block " + key[:6], cblock, C.encrypt_block(H(key), cp).hex())
        check(g, "built exchange confirm_frame " + key[:6], cframe, C.build_frame(1, 4, 0x0123, H(cblock)).hex())
        check(g, "built exchange controller_reply " + key[:6], reply, (b"\x15" + H(cframe) + b"\r\nDone\r\n").hex())
        check(g, "built exchange server_to_controller " + key[:6], "56656e646f050b03" + rblock + "0d0a",
              (b"Vendo\x05\x0b\x03" + H(rblock) + b"\r\n").hex())
    # crypto.yaml:key_generation.rng.vectors
    st = C.perl_srand_state(4245513479)
    check(g, "drand48 state after seeding", "fd0d6507330e", "%012x" % st)
    st = C.perl_rand_step(st)
    check(g, "drand48 state after first step", "27a7b0d75101", "%012x" % st)
    for seed, idx, key in [(4245513479, 0, "27de614313f70a4147ea"), (4245513479, 9, "bcef2dd267562918292c"),
                           (2196460210, 13, "e92fd2287edca7e2b18c"), (2851492325, 2, "ad5851a5f0f05e0876f3"),
                           (0, 0, "2bbf18dd93c8b05edebd")]:
        check(g, "keygen seed %d idx %d" % (seed, idx), key, C.session_keys(seed, 1, skip_keys=idx)[0].hex())
    # frames.yaml checksum worked example and examples
    check(g, "checksum worked example", "536d6173683f000102ffc3", C.build_frame(0, 1, 0x2FF).hex())
    # badge.yaml dump worked example
    fr = H("536d6173683f0102020d07004b013b02ff0001600009ec00152800279f000b2600020026000a000700000004c0d20440300118000000000000000000020000022002000042220000000109010400000c81080201030081024216032e44000001c01a0004000000000000012000083a00000004b5080000000008012b00001a00000002000000000000c0cc1302097b9da5")
    p = C.parse_frame(fr)
    f = C.decode_dump_data(p["data"])
    check(g, "badge.yaml dump worked example",
          (0x07, 75, 0x013b, 0x02ff, 352, 2540, 5416, 10143, 2854, 2, 38, 10, 7, 0, 85, 1, 204, 19, 0x02, 0x09, 0x7b9d, 10),
          (f["flags"], f["spent"], f["sick_from"], f["egg_from"], f["clicks"], f["sleep_time"], f["active_time"],
           f["hyper_time"], f["prego_time"], f["died"], f["ate"], f["pooped"], f["knocked_up"], f["quest_id"],
           f["seen_count"], int(767 in f["seen_ids"]), f["food"], f["poop"], f["mode_byte"], f["ctrl_byte"], f["once"],
           f["server_credits"]))
    # frames.yaml messages 02 example 2: badge 021b after reset + one con-start frame from 02fe
    fr2 = H("536d6173683f0302021b030000021b00000000000000a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040ff000101e0a121")
    p2 = C.parse_frame(fr2)
    f2 = C.decode_dump_data(p2["data"])
    check(g, "frames.yaml 021b dump decode", (3, 0x021b, 160, [0x02fe], 0xff, 0, 1, 1, 0xe0a1),
          (f2["flags"], f2["sick_from"], f2["sleep_time"], f2["seen_ids"], f2["food"], f2["poop"], f2["mode_byte"],
           f2["ctrl_byte"], f2["once"]))
    # emulate that: badge 021b with a count large enough that the first new id infects (stale count after reset)
    # frames.yaml frame_test_vectors.accepted / dropped on receiver 0123 (awake)
    def awake0123():
        bb = C.Badge(0x0123, bytes(10))
        bb.store[0] = 1
        bb.mode_byte = 2
        bb.mode_timer = 600
        return bb
    for fhex in ["536d6173683f010001b90a", "536d6173683f0300028937", "536d6173683f000002c102", "536d6173683f000002a320",
                 "536d6173683f0000023f84", "536d6173683f000102ffc3", "536d6173683f000502ff0005ba",
                 "536d6173683f00000005c0", "536d6173683f000602ff01239a", "536d6173683f000702ff01231089",
                 "536d6173683f000702e0012310a8", "536d6173683f000902ff0123020095", "536d6173683f000b02ff012395",
                 "536d6173683f000c0006b3", "536d6173683f00deadbeef29d6a2ec", "536d6173683f01deadbeef29d6a2eb",
                 "536d6173683f01de000500000000e1", "536d6173683f00010012b2", "536d6173683f01000001c3",
                 "536d6173683f0000024083", "536d6173683f010002fec4", "536d6173683f000a02ff012396"]:
        bb = awake0123()
        bb.receive(H(fhex))
        check(g, "frame_test_vectors.accepted %s parsed by badge" % fhex, [fhex], [x.hex() for x in bb.parser.accepted])
    bb = awake0123()
    tx = bb.receive(H("536d6173683f000702ff01231089"))
    check(g, "food request reply", (["536d6173683f010801231088"], 239), ([t.hex() for t in tx], bb.food))
    bb = awake0123()
    bb.receive(H("536d6173683f01de000500000000e1"))
    check(g, "de from 0005: no wipe, seen 0005", (1, True), (bb.store[0], bb.seen(5)))
    bb = awake0123()
    bb.receive(H("536d6173683f01000123a0"))
    check(g, "dropped: own id", [], bb.parser.accepted)
    for fhex in ["536d6173683f000102ffc4", "536d6173683e000102ffc4", "536d6173683f0102" + "00" * 137,
                 "53536d6173683f000102ffc3", "536d6173683f410101b90e", "536d6173683f030002b70a"]:
        bb = awake0123()
        bb.receive(H(fhex))
        check(g, "frame_test_vectors.dropped %s" % fhex[:30], [], [x.hex() for x in bb.parser.accepted])
    bb = awake0123()
    seen_before = bb.seen_count()
    bb.receive(H("536d6173683f01000300c1"))
    check(g, "dropped: idH 03 (parsed, no effect)", seen_before, bb.seen_count())
    # resync: 20 zero bytes from every parser state return it to state 0
    ok = True
    for prefix_len in range(0, 21):
        bb = awake0123()
        bb.receive(H("536d6173683f000302ff82362897d7bbd2ac86cfe5")[:prefix_len])
        bb.receive(C.RESYNC)
        ok &= bb.parser.seq == 0
    check(g, "resync 20 zero bytes -> parser state 0", True, ok)


def main():
    ad = analysis_dir()
    pv = json.load(open(os.path.join(ad, "vectors", "protocol_vectors.json")))
    hw = json.load(open(os.path.join(ad, "spec", "vectors", "hardware.json")))
    key = H(hw["badge"]["key"])
    for fn in (pv_frames, pv_dlbt, pv_bad, pv_streams, pv_cipher, pv_dumps, pv_dump_layout, pv_handshakes,
               pv_price, pv_keygen, pv_scenarios, pv_server):
        guarded(fn.__name__, fn.__name__, lambda fn=fn: fn(pv))
    guarded("pv.evil_badge_plans", "evil", lambda: pv_evil(pv, key))
    for fn in (hw_corpus, hw_examples_decode, hw_examples_badge, hw_server_rebuild):
        guarded(fn.__name__, fn.__name__, lambda fn=fn: fn(hw, key))
    guarded("spec.inline", "spec_inline", spec_inline)

    print("%-48s %7s %7s %10s" % ("group", "passed", "failed", "not_judged"))
    tp = tf = 0
    for gname, (p, f, n) in RESULTS.items():
        print("%-48s %7d %7d %10d" % (gname, p, f, n))
        tp += p
        tf += f
    print("%-48s %7d %7d" % ("TOTAL", tp, tf))
    if FAILS:
        print("\nFAILURES")
        for gname, label, exp, got in FAILS:
            print("- [%s] %s\n    expected: %s\n    got:      %s" % (gname, label, str(exp)[:600], str(got)[:600]))
    if NOTES:
        print("\nNOTES")
        for gname, items in NOTES.items():
            for it in items:
                print("- [%s] %s" % (gname, it))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
