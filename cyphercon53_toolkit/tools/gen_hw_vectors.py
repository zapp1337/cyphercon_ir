#!/usr/bin/env python3
"""Generate spec/vectors/hardware.json: frames exchanged with the real badge 0x01B5 on 2026-12-17.

Reads only files (no serial port, no hardware): the raw logs hw/runs/2026-12-17_*.log and the published key file.
Run from anywhere:
    python3 tools/gen_hw_vectors.py

Log line kinds (written by the tools in hw/):
    TX <t> <hex>        bytes the host wrote to the IR bridge (a frame, or e.g. 20 x 00 for key 'z')
    RX <t> <hex>        a frame the tool split out of what it heard (includes the echo of our own TX); in the
                        c9bridge_* logs RX is a raw chunk instead of a frame
    RAW <t> <hex>       raw bytes heard, in arrival order
    RXB <t> <hex>       raw bytes heard during one exchange (timing.py)
    MON <ch> RAW <t> <hex>  raw bytes heard by a second, listen-only channel (channels.py): kept per exchange as
                        second-receiver evidence only, never as a source of frames
    RX-c9 ..., KEY, MARK, ECHO-BAD, OPEN, PRE   tool annotations; ignored here

Source of heard frames per log: the RX frames when the log has any RX line that is a valid frame; otherwise the RAW
stream, then the RXB chunks, then the RX chunks, reassembled with proto.frame.split_stream. Only frames whose
checksum is valid (and whose length matches the type) are kept. An exchange is one transmitted frame plus every
frame heard after it and before the next transmission. A heard frame byte-identical to the transmitted frame is
its echo.

Damaged badge frames: in every exchange whose raw bytes were logged (RAW lines, and MON lines for the second
receiver; RXB lines count as RAW), every place where the bytes 3f <status 00-03> <known type> 01 b5 (frame offsets 5 to 9 of a frame from
the badge) occur outside a valid frame is a frame the badge sent that did not arrive intact. When the bytes at
offsets 1 to 5 read "mash?" and restoring offset 0 to 0x53 gives a frame whose checksum holds, the repaired frame is
given too (header byte lost on receive; the other 144 or 20 bytes are as heard). Repaired frames are never put in
the corpus; they are used for the once and credit context, and listed where they occur.
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from proto import frame, speck  # noqa: E402
from proto.dump import Dump  # noqa: E402

RUNS = os.path.join(ROOT, "hw", "runs")
KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
OUT = os.path.join(ROOT, "spec", "vectors", "hardware.json")
BADGE_ID = 0x01B5
ECHO_WINDOW_S = 2.0
h = lambda b: bytes(b).hex()

TYPE_NAMES = {0x00: "ping", 0x01: "dump_request", 0x02: "dump", 0x03: "spend_request", 0x04: "spend_confirm",
              0x05: "hyron_set", 0x06: "quest_start", 0x07: "food_request", 0x08: "food_confirm",
              0x09: "egg_clear", 0x0A: "uber", 0x0B: "quest_done", 0x0C: "mine", 0xDE: "reset"}
FLAG_NAMES = ["con_started", "pink_eye", "cured", "egg", "quest_started", "quest_done", "uber", "dead"]   # spec/badge.yaml persistent_store.flags_byte.bits


def load_key(bid):
    """Key file semantics of Vendo_server.pl:204-212: 'decimal id,20 hex digits', last entry wins."""
    key, line_no = None, None
    for n, line in enumerate(open(KEYFILE), 1):
        line = "".join(line.split())
        if not line or line.startswith("#"):
            continue
        a, b = line.split(",")[:2]
        if int(a) == bid:
            key, line_no = bytes.fromhex(b), n
    return key, line_no


KEY, KEY_LINE = load_key(BADGE_ID)


# ---------------------------------------------------------------------------------------------------- parsing
def _valid(hexstr):
    try:
        frame.decode(bytes.fromhex(hexstr))
        return True
    except ValueError:
        return False


def parse_log(path):
    rows = [ln.split() for ln in open(path) if ln.strip()]
    rows = [r for r in rows if len(r) >= 3 or r[0] not in ("TX", "RX", "RAW", "RXB")]
    if any(r[0] == "RX" and _valid(r[2]) for r in rows):
        source = "RX"
    elif any(r[0] == "RAW" for r in rows):
        source = "RAW"
    elif any(r[0] == "RXB" for r in rows):
        source = "RXB"
    else:
        source = "RX-chunks"
    events, buf, skipped_tx = [], b"", 0
    for r in rows:
        kind = r[0]
        if kind in ("RAW", "RXB"):
            events.append(("RAWB", float(r[1]), bytes.fromhex(r[2])))
        elif kind == "MON" and len(r) >= 5 and r[2] == "RAW":
            events.append(("MONB", float(r[3]), bytes.fromhex(r[4])))
        if kind == "TX":
            raw = bytes.fromhex(r[2])
            frames, _ = frame.split_stream(raw)
            if frames and b"".join(f.encode() for f in frames) == raw:
                for f in frames:
                    events.append(("TX", float(r[1]), f.encode()))
            else:
                skipped_tx += 1
                events.append(("TX-other", float(r[1]), raw))
        elif kind == "RX" and source == "RX":
            if _valid(r[2]):
                events.append(("RX", float(r[1]), bytes.fromhex(r[2])))
        elif (kind == "RAW" and source == "RAW") or (kind == "RX" and source == "RX-chunks"):
            buf += bytes.fromhex(r[2])
            frames, buf = frame.split_stream(buf)
            events.extend(("RX", float(r[1]), f.encode()) for f in frames)
        elif kind == "RXB" and source == "RXB":
            frames, _ = frame.split_stream(bytes.fromhex(r[2]))
            events.extend(("RX", float(r[1]), f.encode()) for f in frames)
    return source, events, skipped_tx


def to_exchanges(events):
    """Group events into exchanges. A heard frame byte-identical to a transmitted frame that has not had its echo
    yet, sent at most ECHO_WINDOW_S earlier, is that frame's echo: in fast streams (ping farms) the echo of one
    frame can arrive after the next frame was written."""
    out, cur, pending = [], None, []
    for kind, t, raw in events:
        if kind in ("RAWB", "MONB"):
            if cur is not None:
                cur.setdefault(kind, bytearray()).extend(raw)
            continue
        pending = [x for x in pending if not x["echo"] and t - x["t"] <= ECHO_WINDOW_S]
        if kind == "TX":
            cur = {"t": t, "tx": raw, "echo": False, "rx": []}
            out.append(cur)
            pending.append(cur)
        elif kind == "TX-other":
            cur = None                       # not a frame: whatever follows is not a reply to the previous frame
        elif any(x["tx"] == raw for x in pending):
            next(x for x in pending if x["tx"] == raw)["echo"] = True
        elif cur is not None:
            cur["rx"].append((t, raw))
        else:
            out.append({"t": t, "tx": None, "echo": False, "rx": [(t, raw)]})
    return out


# ---------------------------------------------------------------------------------------------------- decoding
def dump_fields(data):
    d = Dump.decode(data)
    f = {k: (h(v) if isinstance(v, bytes) else v) for k, v in d.__dict__.items()}
    f["flags_set"] = [FLAG_NAMES[i] for i in range(8) if d.flags >> i & 1]
    f["mode_byte"], f["ctrl_byte"] = d.state >> 8, d.state & 0xFF
    f["mode"] = (d.state >> 8) & 3
    f["seen_count"] = d.interaction_cnt
    f["seen_ids"] = [i for i in range(768) if d.bitmap[i >> 3] >> (i & 7) & 1]
    f["server_credits"] = d.credits
    f["once_hex"] = "%04x" % d.once
    return f


def spend_request_fields(block):
    p = speck.decrypt(KEY, block)
    return {"plain": h(p), "target_id": p[0] << 8 | p[1], "once": p[2] << 8 | p[3], "once_hex": h(p[2:4]),
            "credits": p[4] << 8 | p[5], "vendo_once": h(p[6:9]), "plain_sum_zero": sum(p) & 0xFF == 0}


def spend_confirm_fields(block):
    p = speck.decrypt(KEY, block)
    return {"plain": h(p), "badge_id": p[0] << 8 | p[1], "vendo_once": h(p[2:5]), "credits": p[5] << 8 | p[6],
            "not_once": h(p[7:9]), "plain_sum_zero": sum(p) & 0xFF == 0}


def decode_frame(raw):
    f = frame.decode(raw)
    d = {"frame": h(raw), "status": f.status, "type": f.type, "type_hex": "%02x" % f.type,
         "type_name": TYPE_NAMES.get(f.type, "unknown"), "sender_id": f.badge_id, "sender_id_hex": "%04x" % f.badge_id,
         "data": h(f.data), "checksum": raw[-1]}
    if f.type == 0x02:
        d["dump"] = dump_fields(f.data)
    elif f.type == 0x03:
        d["spend_request"] = spend_request_fields(f.data)
    elif f.type == 0x04:
        d["spend_confirm"] = spend_confirm_fields(f.data)
    elif f.type == 0x05:
        d["hyron_id"] = f.data[0] << 8 | f.data[1]          # the id to store, not a target (PROTOCOL.md 5.6)
    elif f.type in (0x06, 0x0A, 0x0B):
        d["target_id"] = f.data[0] << 8 | f.data[1]
    elif f.type == 0xDE:
        d["reset_wipes"] = f.badge_id == 0xADBE and f.data == bytes.fromhex("ef29d6a2")   # PROTOCOL.md 5.14
    elif f.type == 0x07:
        d["food_request"] = {"target_id": f.data[0] << 8 | f.data[1], "amount": f.data[2]}
    elif f.type == 0x08:
        d["food_confirm"] = {"amount": f.data[0]}
    elif f.type == 0x09:
        d["egg_clear"] = {"target_id": f.data[0] << 8 | f.data[1], "egg_from": f.data[2] << 8 | f.data[3]}
    return d


_BADGE_TAIL = re.compile(rb"\x3f[\x00-\x03](.)" + re.escape(bytes([BADGE_ID >> 8, BADGE_ID & 0xFF])), re.S)


def damaged_badge_frames(buf):
    """Frames from the badge in a raw byte stream that did not arrive intact (see the module docstring)."""
    buf = bytes(buf)
    spans, i = [], 0
    while True:
        j = buf.find(frame.HEADER, i)
        if j < 0 or j + 8 > len(buf):
            break
        n = frame.DATA_LEN.get(buf[j + 7])
        if n is not None and j + 11 + n <= len(buf) and frame.checksum_ok(buf[j:j + 11 + n]):
            spans.append((j, j + 11 + n))
            i = j + 11 + n
        else:
            i = j + 1
    out = []
    for m in _BADGE_TAIL.finditer(buf):
        ftype = m.group(1)[0]
        if ftype not in frame.DATA_LEN or any(a <= m.start() < b for a, b in spans):
            continue
        s, size = m.start() - 5, 11 + frame.DATA_LEN[ftype]
        got = buf[max(s, 0):s + size]
        rec = {"bytes_heard": h(got), "first_frame_offset": max(0, -s), "type": ftype, "type_hex": "%02x" % ftype,
               "header_byte_lost": False}
        if s >= 0 and len(got) == size and buf[s + 1:s + 6] == frame.HEADER[1:]:
            fixed = frame.HEADER[:1] + got[1:]
            if frame.checksum_ok(fixed):
                rec["header_byte_lost"] = True
                rec["repaired"] = decode_frame(fixed)
        out.append(rec)
    return out


def damage(x, key="RAWB"):
    """None when no raw bytes were logged for the exchange, else the list of damaged badge frames."""
    return None if key not in x else damaged_badge_frames(x[key])


def repaired(x, ftype):
    for d in damage(x) or []:
        if "repaired" in d and d["type"] == ftype:
            return bytes.fromhex(d["repaired"]["frame"])
    return None


def badge_replies(x):
    return [(t, raw) for t, raw in x["rx"] if frame.decode(raw).badge_id == BADGE_ID]


def first_reply(x, ftype):
    for t, raw in badge_replies(x):
        if frame.decode(raw).type == ftype:
            return t, raw
    return None


# ---------------------------------------------------------------------------------------------------- per-log state
def annotate(exs):
    """For each spend request, what the captures before it say about the badge's once and credits.

    once: from the last dump; after a confirm, 00:~L with L the low once byte of the request it confirms (PROTOCOL.md
    10.4); unchanged after a request that got no reply; unknown after an unanswered dump request (the badge may have
    sent a dump we did not decode) and after a badge frame that arrived damaged beyond repair. A dump or confirm whose
    only damage is the lost first byte is used as if intact. Credits: seen - spent of the last dump, minus the credits
    of every confirm since (the server's formula; the firmware uses its RAM count, PROTOCOL.md 9); unknown after a
    reset frame until the next dump. Pings that add seen bits are not tracked."""
    once, avail = None, None
    for x in exs:
        tx = frame.decode(x["tx"]) if x["tx"] is not None else None
        if tx is not None and tx.type == 0x03:
            p = speck.decrypt(KEY, tx.data)
            want = p[4] << 8 | p[5]
            x["ctx"] = {"badge_once_tracked": None if once is None else "%04x" % once,
                        "once_matches": None if once is None else (p[2] << 8 | p[3]) == once,
                        "server_credits_tracked": avail,
                        "credits_requested": want,
                        "request_within_credits": None if avail is None else want <= avail}
        d = first_reply(x, 0x02)
        d = d[1] if d else repaired(x, 0x02)
        c = first_reply(x, 0x04)
        c = c[1] if c else repaired(x, 0x04)
        lost = any("repaired" not in r for r in damage(x) or [])
        if d:
            dd = Dump.decode(frame.decode(d).data)
            once, avail = dd.once, dd.interaction_cnt - dd.spent
        elif c:
            if tx is not None and tx.type == 0x03:
                once = (~speck.decrypt(KEY, tx.data)[3]) & 0xFF
            else:
                once = None if once is None else (~once) & 0xFF
            if avail is not None:
                avail -= spend_confirm_fields(frame.decode(c).data)["credits"]
        elif lost:
            once, avail = None, None
        elif tx is not None and tx.type == 0x01 and tx.badge_id == frame.VENDO_ID:
            once = None
        elif tx is not None and tx.type == 0xDE and tx.badge_id == 0xADBE and tx.data == bytes.fromhex("ef29d6a2"):
            avail = None


def confirm_checks(req_block, conf_block):
    """The server's checks of a confirm against its request (PROTOCOL.md 10.6 checks 11-15), as booleans."""
    q, c = speck.decrypt(KEY, req_block), speck.decrypt(KEY, conf_block)
    return {"plain_sum_zero": sum(c) & 0xFF == 0, "id_matches": c[0:2] == q[0:2], "vendo_once_matches": c[2:5] == q[6:9],
            "credits_match": c[5:7] == q[4:6], "not_once_differs": c[7] != q[2] and c[8] != q[3]}


def render_exchange(x):
    r = {"t_request": x["t"], "request": decode_frame(x["tx"]) if x["tx"] else None, "echo_seen": x["echo"],
         "replies": [dict(decode_frame(raw), t=t, latency_s=round(t - x["t"], 3)) for t, raw in x["rx"]]}
    r["badge_replied"] = bool(badge_replies(x))
    dmg = damage(x)
    r["raw_logged"] = dmg is not None
    r["badge_reply_damaged"] = None if dmg is None else bool(dmg)
    if dmg:
        r["damaged_badge_frames"] = dmg
    if "MONB" in x:
        mon, _ = frame.split_stream(bytes(x["MONB"]))
        r["second_receiver"] = {"badge_frames": [h(f.encode()) for f in mon if f.badge_id == BADGE_ID],
                                "damaged_badge_frames": damage(x, "MONB")}
    c = first_reply(x, 0x04)
    if x["tx"] is not None and frame.decode(x["tx"]).type == 0x03 and c:
        r["confirm_checks"] = confirm_checks(frame.decode(x["tx"]).data, frame.decode(c[1]).data)
    if "ctx" in x:
        r["context"] = x["ctx"]
    return r


# ---------------------------------------------------------------------------------------------------- examples
DUMP_LIKE_BYTES = 130


def heard_after_echo(x):
    """Raw bytes heard after the end of the request's own echo (the whole raw stream when the echo is not in it)."""
    raw = bytes(x.get("RAWB", b""))
    i = raw.find(x["tx"]) if x["tx"] is not None else -1
    return raw[i + len(x["tx"]):] if i >= 0 else raw


def has_dump(x):
    return first_reply(x, 0x02) is not None


def any_badge_reply(x):
    return bool(badge_replies(x))


def silent(x):
    """Raw bytes were logged and no frame from the badge, intact or damaged, was heard by either receiver."""
    if badge_replies(x) or damage(x) != []:
        return False
    if "MONB" in x:
        mon, _ = frame.split_stream(bytes(x["MONB"]))
        return not any(f.badge_id == BADGE_ID for f in mon) and damage(x, "MONB") == []
    return True


def req(x, ftype, sender=None, pred=None):
    if x["tx"] is None:
        return False
    f = frame.decode(x["tx"])
    return f.type == ftype and (sender is None or f.badge_id == sender) and (pred is None or pred(f))


def spend_plain(f):
    return speck.decrypt(KEY, f.data)


def pick(exs, anchor, before=has_dump, after=has_dump, n_anchor=1, nth=0):
    """Exchanges from the last `before` match ahead of the anchor through the first `after` match past it."""
    hits = [i for i, x in enumerate(exs) if anchor(x)]
    if len(hits) <= nth:
        raise LookupError("anchor not found")
    i = hits[nth]
    j = i + n_anchor - 1
    s = i
    if before:
        s = max(k for k in range(i) if before(exs[k]))
    e = j
    if after:
        e = min(k for k in range(j + 1, len(exs)) if after(exs[k]))
    return s, i, j, e


def dump_diff(a, b):
    """Dump fields that differ between two dumps (bitmap given as seen_count and ids gained/lost)."""
    da, db = Dump.decode(a), Dump.decode(b)
    out = {}
    for k in da.__dict__:
        if k in ("bitmap", "once"):
            continue
        va, vb = getattr(da, k), getattr(db, k)
        if va != vb:
            out[k] = [va, vb]
    sa = {i for i in range(768) if da.bitmap[i >> 3] >> (i & 7) & 1}
    sb = {i for i in range(768) if db.bitmap[i >> 3] >> (i & 7) & 1}
    if sa != sb:
        out["seen_count"] = [len(sa), len(sb)]
        out["seen_ids_gained"] = sorted(sb - sa)
        out["seen_ids_lost"] = sorted(sa - sb)
    return out


EXAMPLES = [
    # name, log, anchor, kwargs, what it shows, sources
    ("dump_request_dump", "badgectl",
     lambda x: req(x, 0x01, frame.VENDO_ID) and has_dump(x), dict(before=has_dump, after=None, nth=1),
     "type 01 from 0x02ff answered by a 145-byte type 02 dump", "HARDWARE.md 4 (dump request); PROTOCOL.md 5.2, 8"),
    ("dump_request_wrong_sender", "180432_perltool_c9",
     lambda x: req(x, 0x01, 0x0012) and x["echo"] and silent(x), dict(before=has_dump, after=has_dump),
     "type 01 from 0x0012 (test-tool key s) to an awake badge: no dump", "HARDWARE.md 4; PROTOCOL.md 5.2"),
    ("spend_zero_credits", "badgectl",
     lambda x: req(x, 0x03, pred=lambda f: spend_plain(f)[4:6] == b"\x00\x00") and first_reply(x, 0x04),
     dict(before=has_dump, after=has_dump),
     "0-credit spend request with the dump's once: confirmed, spent unchanged", "HARDWARE.md 4; PROTOCOL.md 10.3 fact 3"),
    ("spend_one_credit", "164725_irtool",
     lambda x: req(x, 0x03, pred=lambda f: spend_plain(f)[4:6] == b"\x00\x01") and first_reply(x, 0x04),
     dict(before=has_dump, after=has_dump),
     "1-credit spend (test-tool key C): confirmed, spent +1 in the next dump", "HARDWARE.md 4; PROTOCOL.md 10"),
    ("spend_chained_once", "once_after_spend",
     lambda x: req(x, 0x03, pred=lambda f: spend_plain(f)[2] != 0x00) and first_reply(x, 0x04),
     dict(before=has_dump, after=has_dump, n_anchor=2),
     "spend with the dump's once confirmed, then a second spend with once 00:~L and no dump in between: confirmed",
     "HARDWARE.md 4 (once after an accepted spend); PROTOCOL.md 10.4"),
    ("spend_refused_wrong_once", "170302_channels_tx-tigard",
     lambda x: req(x, 0x03) and x["echo"] and silent(x) and x.get("ctx", {}).get("once_matches") is False,
     dict(before=has_dump, after=any_badge_reply),
     "spend request whose once is the dump's once XOR 0101: silence on both receivers (raw bytes logged, second "
     "receiver listening); the next request, with the dump's once, is confirmed",
     "HARDWARE.md 4 (wrong once: silence); PROTOCOL.md 10.3 step 3"),
    ("spend_refused_over_credit", "170302_channels_tx-tigard",
     lambda x: req(x, 0x03) and x["echo"] and silent(x) and x.get("ctx", {}).get("once_matches") is True
     and x["ctx"]["request_within_credits"] is False,
     dict(before=has_dump, after=has_dump),
     "spend request for 1000 more credits than the dump shows, with the dump's once: silence on both receivers, "
     "spent unchanged",
     "HARDWARE.md 4 (more than available: silence); PROTOCOL.md 10.3 step 6"),
    ("spend_chained_no_reply", "badgectl",
     lambda x: req(x, 0x03, pred=lambda f: spend_plain(f)[2] == 0x00) and x["echo"] and not any_badge_reply(x),
     dict(before=has_dump, after=has_dump),
     "chained spend with once 00:~L, sent 0.055 s after the previous confirm was heard: no valid reply. The only one "
     "of 23 captured chained spends without a confirm; five others sent 0.054 to 0.055 s after a confirm were confirmed "
     "(spend_chained_once, hw/runs/2026-12-17_deaf_window.log, hw/runs/2026-12-17_awake.log). No raw bytes were "
     "logged, so a reply lost on receive is not excluded",
     "HARDWARE.md 3 (23 of 30 requests answered when sent within 0.1 s of the badge's last frame), 5a; open question "
     "spec/frames.yaml OQ4"),
    ("food_request_confirm", "174840_quest",
     lambda x: req(x, 0x07) and first_reply(x, 0x08), dict(before=has_dump, after=has_dump),
     "type 07 food request (amount 0xa7 = 167, food 249) to an awake badge: type 08 food confirm whose data byte is "
     "the amount, food 249 -> 82",
     "HARDWARE.md 4, 4a; PROTOCOL.md 5.8, 5.9"),
    ("speaker_ping_egg", "172902_perltool_tigard",
     lambda x: req(x, 0x00, 0x0200), dict(before=has_dump, after=has_dump),
     "ping from speaker id 0x0200 to an awake badge without egg: egg flag set, egg_from = 0x0200, knocked_up + 1",
     "HARDWARE.md 4 (speaker ping); PROTOCOL.md 6"),
    ("egg_clear", "172902_perltool_tigard",
     lambda x: req(x, 0x09), dict(before=has_dump, after=has_dump),
     "type 09 egg clear with the dump's egg_from: egg flag cleared, egg_from = 0x02ff",
     "HARDWARE.md 4 (egg clear); PROTOCOL.md 5.10"),
    ("outhouse_ping", "172902_perltool_tigard",
     lambda x: req(x, 0x00, 0x02A0), dict(before=has_dump, after=has_dump),
     "ping from outhouse id 0x02a0 to an awake badge: poop = 0, pooped + 1",
     "HARDWARE.md 4 (outhouse ping); PROTOCOL.md 6"),
    ("quest_start", "174840_quest",
     lambda x: req(x, 0x06), dict(before=has_dump, after=has_dump),
     "type 06 quest start: quest_start flag set", "HARDWARE.md 4a; PROTOCOL.md 5.7"),
    ("quest_token", "174840_quest",
     lambda x: req(x, 0x00, 0x0240), dict(before=has_dump, after=has_dump),
     "ping from founder id 0x0240 to a dead badge with quest started: quest_id = 0x0240, revived (dead flag clear, "
     "food 255, poop 0, then asleep: mode byte 01)",
     "HARDWARE.md 4a; PROTOCOL.md 6 step 7"),
    ("quest_done", "174840_quest",
     lambda x: req(x, 0x0B), dict(before=has_dump, after=has_dump),
     "type 0b quest done after the token: quest_done flag set", "HARDWARE.md 4a; PROTOCOL.md 5.12"),
    ("factory_reset", "171826_perltool_c9",
     lambda x: req(x, 0xDE), dict(before=has_dump, after=has_dump),
     "reset frame: flags, spent, sick_from, seen bitmap, mode byte, food, poop zero in the next dump. The badge did "
     "answer the first dump request after it: the dump's first byte 53 was heard as 02 (damaged_badge_frames); with "
     "it restored the frame's checksum holds and the dump is the same all-zero state",
     "HARDWARE.md 4 (factory reset; first dump request right after the reset: answered, first byte lost on "
     "receive); PROTOCOL.md 5.14"),
]


def main():
    logs = sorted(glob.glob(os.path.join(RUNS, "2026-12-17_*.log")))
    per_log, sources = {}, []
    for p in logs:
        name = os.path.basename(p)[len("2026-12-17_"):-len(".log")]
        source, events, skipped = parse_log(p)
        exs = to_exchanges(events)
        annotate(exs)
        per_log[name] = exs
        n_tx = sum(1 for x in exs if x["tx"] is not None)
        n_rx = sum(len(x["rx"]) for x in exs)
        n_echo = sum(1 for x in exs if x["tx"] is not None and x["echo"])
        n_raw = sum(1 for x in exs if x["tx"] is not None and "RAWB" in x)
        n_dmg = sum(len(damage(x) or []) for x in exs)
        sources.append({"log": "hw/runs/" + os.path.basename(p), "heard_from": source, "frames_sent": n_tx,
                        "frames_sent_echo_seen": n_echo, "non_frame_writes": skipped, "frames_heard_not_echo": n_rx,
                        "exchanges_with_raw_bytes": n_raw, "damaged_badge_frames": n_dmg})

    examples = []
    for name, log, anchor, kw, shows, src in EXAMPLES:
        exs = per_log[log]
        s, i, j, e = pick(exs, anchor, **kw)
        steps = [dict(render_exchange(exs[k]), role=("anchor" if i <= k <= j else ("before" if k < i else "after")))
                 for k in range(s, e + 1)]
        dumps = [st for st in steps if any(r["type"] == 2 and r["sender_id"] == BADGE_ID for r in st["replies"])]
        ex = {"name": name, "shows": shows, "source": src + "; hw/runs/2026-12-17_%s.log" % log, "status": "measured",
              "log": "hw/runs/2026-12-17_%s.log" % log, "steps": steps}
        pre = [st for st in steps if st["role"] == "before"]
        post = [st for st in steps if st["role"] == "after"]

        def dump_of(st):
            for r in st["replies"]:
                if r["type"] == 2 and r["sender_id"] == BADGE_ID:
                    return bytes.fromhex(r["data"])
        last = post[-1] if post else steps[-1]          # no 'after' step: the anchor's own dump (dump_request_dump)
        if pre and last is not pre[0] and dump_of(pre[0]) and dump_of(last):
            ex["dump_change"] = dump_diff(dump_of(pre[0]), dump_of(last))
        examples.append(ex)

    # corpus: every distinct valid frame sent to / heard from the badge, and every spend pair
    sent, heard, pairs, refused = {}, {}, [], []
    for log, exs in per_log.items():
        for x in exs:
            if x["tx"] is not None:
                sent.setdefault(h(x["tx"]), "hw/runs/2026-12-17_%s.log" % log)
            for t, raw in badge_replies(x):
                heard.setdefault(h(raw), "hw/runs/2026-12-17_%s.log" % log)
            if x["tx"] is not None and frame.decode(x["tx"]).type == 0x03:
                c = first_reply(x, 0x04)
                rec = {"log": "hw/runs/2026-12-17_%s.log" % log, "t_request": x["t"], "request_frame": h(x["tx"]),
                       "request": spend_request_fields(frame.decode(x["tx"]).data)}
                if c:
                    rec.update(confirm_frame=h(c[1]), confirm=spend_confirm_fields(frame.decode(c[1]).data),
                               confirm_checks=confirm_checks(frame.decode(x["tx"]).data, frame.decode(c[1]).data))
                    pairs.append(rec)
                elif x["echo"]:
                    rec["context"] = x.get("ctx", {})
                    dmg = damage(x)
                    rec["raw_logged"] = dmg is not None
                    rec["badge_reply_damaged"] = None if dmg is None else bool(dmg)
                    rc = repaired(x, 0x04)
                    if rc:
                        rec.update(damaged_confirm_repaired=h(rc), confirm=spend_confirm_fields(frame.decode(rc).data),
                                   confirm_checks=confirm_checks(frame.decode(x["tx"]).data, frame.decode(rc).data))
                    refused.append(rec)
    outcomes = {"valid_dump": 0, "dump_damaged": 0, "dump_damaged_unrecognised": 0, "silent": 0, "no_raw_logged": 0}
    for log, exs in per_log.items():
        for x in exs:
            if x["tx"] is None or not x["echo"]:
                continue
            f = frame.decode(x["tx"])
            if f.type != 0x01 or f.badge_id != frame.VENDO_ID:
                continue
            if first_reply(x, 0x02):
                outcomes["valid_dump"] += 1
            elif damage(x) is None:
                outcomes["no_raw_logged"] += 1
            elif damage(x):
                outcomes["dump_damaged"] += 1
            elif len(heard_after_echo(x)) >= DUMP_LIKE_BYTES:
                outcomes["dump_damaged_unrecognised"] += 1
            else:
                outcomes["silent"] += 1
    count_by_type = {}
    for hx in heard:
        k = hx[14:16]
        count_by_type[k] = count_by_type.get(k, 0) + 1

    out = {
        "spec": "vectors/hardware.json",
        "version": "1.0",
        "scope": "Frames captured from one real Cyphercon 5.3 badge (id 0x01b5 = 437, published key) and the frames "
                 "sent to it on 2026-12-17 through two IR bridges, decoded. Generated by tools/gen_hw_vectors.py from "
                 "hw/runs/2026-12-17_*.log; do not edit by hand.",
        "conventions": {
            "hex": "lowercase, no separators, first byte on the wire first",
            "ids": "integers; *_hex fields are 4 hex digits",
            "times": "t_request and t are host clock seconds from the log (Unix epoch); latency_s = reply t - request t "
                     "and includes host and bridge buffering (not the badge's pre-reply delay)",
            "frame_fields": "status, type, sender_id, data, checksum as in spec/frames.yaml",
            "dump_fields": "the field names of spec/badge.yaml dump.layout (= vectors/protocol_vectors.json "
                           "dump_layout), except: bitmap is seen_bitmap; state is the server's name for data index "
                           "130-131 (dump.server_names: mode_byte << 8 | ctrl_byte); once is once_high << 8 | "
                           "once_low. mode_byte and ctrl_byte are also given apart; mode = mode_byte & 3; flags_set "
                           "lists the set bits by the names of spec/badge.yaml persistent_store.flags_byte.bits; "
                           "seen_count = popcount of the bitmap (seen_bitmap_and_count); server_credits = seen_count - "
                           "spent (badge.yaml credits, vendo.yaml dump_decode)",
            "spend": "request and confirm data decrypted with the badge key; plain is the 10-byte block",
            "echo_seen": "the bridge returned our own frame unchanged (a damaged echo means the frame may not have "
                         "gone out intact)",
            "badge_replied": "a valid frame with sender id 0x01b5 was heard before the next transmission",
            "raw_logged": "the log has the raw bytes heard during this exchange (RAW or RXB lines); only then can silence be "
                          "told from a reply damaged on receive",
            "badge_reply_damaged": "null when raw_logged is false; else true when the raw bytes hold a frame from 0x01b5 "
                                   "(bytes 3f <status 00-03> <known type> 01b5 at frame offsets 5-9) outside every "
                                   "valid frame. false is not proof of silence: a reply whose damage falls on frame "
                                   "offsets 5-9 is not recognised (corpus.dump_request_outcomes.dump_damaged_unrecognised)",
            "damaged_badge_frames": "those frames: bytes_heard (from frame offset 0, cut at the type's length), type; "
                                    "first_frame_offset is the frame offset of the first byte heard (non-zero when the "
                                    "start was not heard); header_byte_lost true when offsets 1-5 read 6d6173683f and restoring offset 0 to "
                                    "53 makes the checksum hold, with the repaired frame decoded under repaired. "
                                    "Repaired frames are not in the corpus",
            "second_receiver": "present when a second, listen-only channel logged raw bytes (MON lines): the valid "
                               "frames from 0x01b5 it heard and its damaged ones",
            "noise": "receive bit flips (00->80, 01->21) can cancel in the 8-bit checksum, so a valid dump may still "
                     "carry extra seen bits or a flipped byte (HARDWARE.md 2). The first byte of a badge frame (53) is "
                     "sometimes heard as another byte (seen: 02, 06, 42, 52, a2) or not at all, which makes an "
                     "otherwise intact reply look like silence to a parser that needs the whole header; more often "
                     "the damage is inside the frame (see damaged_badge_frames)",
            "confirm_checks": "the server's checks 11-15 of a confirm against its request (spec/vendo.yaml "
                              "server.spend_confirm_checks; PROTOCOL.md 10.6), evaluated on the captured pair; check 15 "
                              "(not_once_differs) compares confirm bytes 7 and 8 with request bytes 2 and 3, the once "
                              "the request carried (the server compares with the dumped once, which its own request "
                              "carries)",
            "context": "for a spend request: the badge's once and the server credits as the earlier frames of the same "
                       "log imply them. once: from the last dump; after a confirm 00:~L, L the once low byte of the "
                       "confirmed request; unchanged after a spend request with no reply; unknown after an unanswered "
                       "dump request or a badge frame damaged beyond repair; a dump or confirm with only its first "
                       "byte lost counts as heard. credits: seen - spent of the last dump minus confirmed credits "
                       "since; unknown after a reset frame until the next dump; pings are not tracked. The badge "
                       "itself checks its RAM count, not these credits (PROTOCOL.md 9)",
            "status": "every frame here is measured",
        },
        "badge": {"id": BADGE_ID, "id_hex": "%04x" % BADGE_ID, "key": h(KEY),
                  "key_source": "Cyphercon-5_3-2022/perl/Tymkrs_Cyphercon_2020_keys.txt line %d" % KEY_LINE},
        "source_logs": sources,
        "examples": examples,
        "corpus": {
            "note": "every distinct valid frame; an implementation must decode each (frame checksum, type, length), "
                    "decrypt every spend with the key above and get plaintexts whose byte sum is 0",
            "frames_sent": [{"frame": k, "log": v} for k, v in sorted(sent.items())],
            "frames_from_badge": [{"frame": k, "log": v} for k, v in sorted(heard.items())],
            "frames_from_badge_by_type": count_by_type,
            "dump_request_outcomes": dict(outcomes, note="every dump request from 0x02ff with a clean echo, by what was "
                                          "heard before the next transmission: a valid dump; a dump from 0x01b5 damaged "
                                          "on receive and recognised by its frame offsets 5-9 (damaged_badge_frames); "
                                          "a reply damaged in those bytes themselves, so not recognised: at least %d "
                                          "raw bytes after the request's echo with no valid frame among them (a dump "
                                          "is 145 bytes; between requests idle noise was at most 20 bytes in these "
                                          "logs); nothing from 0x01b5 in the raw bytes; raw bytes not logged"
                                          % DUMP_LIKE_BYTES),
            "spend_pairs": pairs,
            "spend_requests_without_reply": refused,
            "spend_requests_without_reply_note": "spend requests with a clean echo and no valid confirm. raw_logged "
                                                 "and badge_reply_damaged as in conventions; when the confirm arrived "
                                                 "with only its first byte lost, damaged_confirm_repaired, confirm and "
                                                 "confirm_checks give it (the badge accepted the request)",
        },
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as fh:
        json.dump(out, fh, indent=1)
    verify(OUT)


def verify(path):
    """Re-decode every frame in the written file from its hex and compare with the stored fields."""
    d = json.load(open(path))
    key = bytes.fromhex(d["badge"]["key"])
    n = {"frames": 0, "dumps": 0, "spend_blocks": 0}

    def check(fr):
        raw = bytes.fromhex(fr["frame"])
        f = frame.decode(raw)
        assert (f.status, f.type, f.badge_id, h(f.data), raw[-1]) == \
            (fr["status"], fr["type"], fr["sender_id"], fr["data"], fr["checksum"]), fr["frame"]
        assert frame.Frame(f.status, f.type, f.badge_id, f.data).encode() == raw
        n["frames"] += 1
        if "dump" in fr:
            dd = Dump.decode(f.data)
            assert dd.encode() == f.data
            for k, v in dd.__dict__.items():
                assert fr["dump"][k] == (h(v) if isinstance(v, bytes) else v), k
            assert fr["dump"]["seen_count"] == dd.interaction_cnt == len(fr["dump"]["seen_ids"])
            n["dumps"] += 1
        for k in ("spend_request", "spend_confirm"):
            if k in fr:
                p = bytes.fromhex(fr[k]["plain"])
                assert speck.decrypt(key, f.data) == p and speck.encrypt(key, p) == f.data
                assert fr[k]["plain_sum_zero"] == (sum(p) & 0xFF == 0)
                n["spend_blocks"] += 1

    def check_damaged(dm):
        for dmg in dm:
            heard = bytes(dmg["first_frame_offset"]) + bytes.fromhex(dmg["bytes_heard"])
            assert heard[5] == 0x3F and heard[7] == dmg["type"] and heard[8:10] == bytes([BADGE_ID >> 8, BADGE_ID & 0xFF])
            if dmg["header_byte_lost"]:
                fixed = bytes.fromhex(dmg["repaired"]["frame"])
                assert fixed[0] == 0x53 and fixed[1:] == heard[1:] and heard[0] != 0x53
                check(dmg["repaired"])
            else:
                assert "repaired" not in dmg

    for ex in d["examples"]:
        for st in ex["steps"]:
            if st["request"]:
                check(st["request"])
            for r in st["replies"]:
                check(r)
            assert st["raw_logged"] == (st["badge_reply_damaged"] is not None)
            assert bool(st.get("damaged_badge_frames")) == bool(st["badge_reply_damaged"])
            check_damaged(st.get("damaged_badge_frames", []))
            if "second_receiver" in st:
                for fx in st["second_receiver"]["badge_frames"]:
                    assert frame.decode(bytes.fromhex(fx)).badge_id == BADGE_ID
                check_damaged(st["second_receiver"]["damaged_badge_frames"])
    for sec in ("frames_sent", "frames_from_badge"):
        for fr in d["corpus"][sec]:
            frame.decode(bytes.fromhex(fr["frame"]))
            n["frames"] += 1
    for rec in d["corpus"]["spend_pairs"] + d["corpus"]["spend_requests_without_reply"]:
        for fk, pk in (("request_frame", "request"), ("confirm_frame", "confirm"), ("damaged_confirm_repaired", "confirm")):
            if fk in rec:
                f = frame.decode(bytes.fromhex(rec[fk]))
                p = bytes.fromhex(rec[pk]["plain"])
                assert speck.decrypt(key, f.data) == p and speck.encrypt(key, p) == f.data
                n["spend_blocks"] += 1
        if "confirm_checks" in rec:
            q = speck.decrypt(key, frame.decode(bytes.fromhex(rec["request_frame"])).data)
            c = bytes.fromhex(rec["confirm"]["plain"])
            assert rec["confirm_checks"] == {"plain_sum_zero": sum(c) & 0xFF == 0, "id_matches": c[0:2] == q[0:2],
                                             "vendo_once_matches": c[2:5] == q[6:9], "credits_match": c[5:7] == q[4:6],
                                             "not_once_differs": c[7] != q[2] and c[8] != q[3]}
    print("wrote %s (%d bytes): %d examples, %d frames sent, %d frames from badge, %d spend pairs, %d spends "
          "without reply" % (os.path.relpath(path, ROOT), os.path.getsize(path), len(d["examples"]),
                             len(d["corpus"]["frames_sent"]), len(d["corpus"]["frames_from_badge"]),
                             len(d["corpus"]["spend_pairs"]), len(d["corpus"]["spend_requests_without_reply"])))
    print("re-decoded: %(frames)d frames, %(dumps)d dumps, %(spend_blocks)d spend blocks: all match" % n)


if __name__ == "__main__":
    main()
