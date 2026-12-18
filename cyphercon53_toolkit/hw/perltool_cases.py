#!/usr/bin/env python3
"""perltool_cases: every function of the designers' IR test tool (Cyphercon_2020_test.pl), run on a real badge
through ONE channel, each checked against the firmware model.

    perltool_cases.py --port tigard                 # all keys, then uber / reset / con-start / farm
    perltool_cases.py --port c9 --keys "r C A"      # some keys only (no destructive tail)
    perltool_cases.py --port tigard --no-wipe       # all non-destructive keys only

One test case per key:
  1. dump the real badge; load the firmware model (proto/badge.py) from that dump
  2. press the key in portable/debugtool.py (the Perl's bytes) and send the frame(s) on the channel; give the
     same frame(s) to the model
  3. replies: the real badge's frame types must equal the model's (dump for r, none for s, 04 for C/D, ...)
  4. dump again (both); state must match: flags, spent, seen bitmap, mode, sick/egg/quest ids, counters;
     food and poop (tolerance 4, they drift with time) only for keys that change them
Time-driven fields (timers, once, LED bits) are not compared. Results: hw/runs/<time>_perltool_<port>.json.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "portable"))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import cyphercon53 as cc  # noqa: E402
import debugtool as dt  # noqa: E402
from proto import frame as pframe  # noqa: E402
from proto.badge import Badge  # noqa: E402
from proto.dump import Dump  # noqa: E402
from transport import SerialTransport, open_bridge  # noqa: E402

# non-destructive keys, setups first (e: speaker ping gives an egg, then t clears it)
SAFE_ORDER = "z r s c d e t f g h i j k l m n o p q F G E w y A B C D b".split()
WIPE_ORDER = ["v", "u", "a"]
FIELDS = ("flags", "spent", "sick_from", "egg_from", "quest_id", "died", "ate", "pooped", "knocked_up", "clicks")
FOOD_KEYS = {"i": "refill", "j": "refill", "k": "poop", "l": "poop", "A": "food", "B": "food"}
MODES = ["dead/pre-con", "asleep", "active", "hyper"]


def model_from_dump(bid, key, d, m=None):
    """Load the dump-visible state into a model. With `m`, update that model in place and keep what a dump does
    not show: the RAM seen-count (a reset does not clear it, and it drives pink-eye), the Hyr0n id, the LFSR."""
    if m is None:
        m = Badge(bid, key, con_started=bool(d.flags & 1))
        m.count = None
    for f in FIELDS:
        setattr(m, f, getattr(d, f))
    m.seen = {i for i in range(768) if d.bitmap[i >> 3] >> (i & 7) & 1}
    if m.count is None:
        m.count = len(m.seen)              # true after power-up (asm 2218-2242)
    m.mode, m.ctrl_byte = (d.state >> 8) & 3, d.state & 0xFF
    m.food, m.poop, m.once = d.food, d.poop, d.once
    m._nap = False
    return m


def model_dump(m):
    return Dump.decode(pframe.decode(m.dump_frame()).data)


def compare(real, pred, key):
    diffs = []
    for f in FIELDS:
        if getattr(real, f) != getattr(pred, f):
            diffs.append("%s real %s model %s" % (f, getattr(real, f), getattr(pred, f)))
    if real.bitmap != pred.bitmap:
        extra = [i for i in range(768) if (real.bitmap[i >> 3] >> (i & 7) & 1) != (pred.bitmap[i >> 3] >> (i & 7) & 1)]
        diffs.append("seen bits differ at %s" % ", ".join("0x%03x%s" % (i, "+" if real.bitmap[i >> 3] >> (i & 7) & 1 else "-")
                                                         for i in extra[:8]))
    if (real.state >> 8) & 3 != (pred.state >> 8) & 3:
        diffs.append("mode real %s model %s" % (MODES[(real.state >> 8) & 3], MODES[(pred.state >> 8) & 3]))
    if key in FOOD_KEYS:
        for f in ("food", "poop"):
            if abs(getattr(real, f) - getattr(pred, f)) > 4:
                diffs.append("%s real %d model %d" % (f, getattr(real, f), getattr(pred, f)))
    return diffs


class Runner:
    def __init__(self, tr, keys, verbose=False):
        self.tr, self.keys, self.verbose = tr, keys, verbose
        self.tool = dt.DebugTool(keys, allow=(dt.SAFE, dt.STATE, dt.DEBIT, dt.WIPE, dt.HANG))
        self.parser = cc.Parser()
        self.cases = []
        self.shadow = None                  # one model for the whole run (hidden state carried across cases)

    def listen(self, seconds, sent=b"", want=None):
        """(our echo seen?, [raw replies from other senders]) within `seconds`, or until a reply of type `want`.
        Every reply also goes through the Perl tool's decoder, which remembers the last dump's id, once, egg."""
        echo, out, end = False, [], time.time() + seconds
        while time.time() < end:
            frames, _ = self.tr.read(0.05)
            for f in frames:
                raw = f.encode()
                if raw == bytes(sent):
                    echo = True
                    continue
                if f.badge_id == cc.VENDO_ID:
                    continue                       # an earlier echo of ours
                lines = self.tool.describe(raw)
                if f.type == cc.T_CONFIRM:
                    self.confirm_check = lines[-1].strip()
                out.append(raw)
                if want is not None and f.type == want:
                    return echo, out
        return echo, out

    def send(self, raw, want=None, wait=1.2, tries=3):
        """Send one frame; resend (after 1.5 s) only if neither our echo nor a reply came back."""
        out = []
        for i in range(tries):
            self.tr.send(raw)
            echo, out = self.listen(wait, raw, want)
            if echo or out or raw[:6] != cc.HEADER:
                return out
            time.sleep(1.5)
        return out

    def dump_once(self, tries=4):
        req = cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
        for i in range(tries):
            got = [r for r in self.send(req, want=cc.T_DUMP, wait=1.4) if r[7] == cc.T_DUMP]
            if got:
                return Dump.decode(cc.parse(got[-1])[3]), got[-1]
            time.sleep(1.0)
        return None, None

    def dump(self, tries=4):
        """Two reads, seen bits ANDed (see badgectl.Ctl.request_dump clean=True: HackIR 0x00->0x80 flips)."""
        d1, _ = self.dump_once(tries)
        d2, raw = self.dump_once(tries)
        if d1 is None or d2 is None:
            return (d2, raw) if d2 is not None else (d1, None)
        d2.bitmap = bytes(a & b for a, b in zip(d1.bitmap, d2.bitmap))
        return d2, raw

    def case(self, key):
        label = dt.BY_KEY[key][1]
        res = {"key": key, "label": label}
        before, raw = self.dump()
        if before is None:
            res.update(status="FAIL", detail="no dump before the key")
            return self.done(res)
        bid = cc.parse(raw)[2]
        model = self.shadow = model_from_dump(bid, self.keys[bid], before, self.shadow)
        if key == "v" and before.flags & cc.F_UBER:
            res.update(status="SKIP", detail="already uber: a second uber frame hangs the badge")
            return self.done(res)
        try:
            frames = self.tool.press(key)
        except (dt.NeedDump, dt.Refused) as e:
            res.update(status="SKIP", detail=str(e))
            return self.done(res)
        want = {"r": cc.T_DUMP, "C": cc.T_CONFIRM, "D": cc.T_CONFIRM, "A": cc.T_FOOD_OK, "B": cc.T_FOOD_OK}.get(key)
        predicted, real = [], []
        self.confirm_check = None
        for raw_tx in frames:
            predicted += [r[7] for r in model.on_ir(raw_tx) or []]
            # never resend uber: a damaged echo can also mean OUR receiver misread an intact frame, and a second
            # intact uber hangs the badge (PROTOCOL.md D1)
            tries = 1 if raw_tx[7:8] == bytes([cc.T_UBER]) else 3
            real += [r[7] for r in self.send(raw_tx, want=want, tries=tries) if cc.parse(r)[2] == bid]
        res["replies"] = {"real": ["%02x" % t for t in real], "model": ["%02x" % t for t in predicted]}
        diffs = []
        if real != predicted:
            diffs.append("replies real %s model %s" % (res["replies"]["real"], res["replies"]["model"]))
        if key in ("C", "D"):
            res["confirm_check"] = self.confirm_check
            if self.confirm_check != "Packet all good. Vend the LOOT!!":
                diffs.append("confirm check: %s" % self.confirm_check)
        after, _ = self.dump()
        if after is None:
            res.update(status="FAIL", detail="; ".join(diffs + ["no dump after the key"]))
            return self.done(res)
        for _ in range(2):                                        # the after-dump requests reach the model too
            model.on_ir(cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID))
        diffs += compare(after, model_dump(model), key)
        res["before"] = {"flags": "%02x" % before.flags, "spent": before.spent, "seen": before.interaction_cnt,
                         "mode": MODES[(before.state >> 8) & 3], "food": before.food, "poop": before.poop}
        res["after"] = {"flags": "%02x" % after.flags, "spent": after.spent, "seen": after.interaction_cnt,
                        "mode": MODES[(after.state >> 8) & 3], "food": after.food, "poop": after.poop}
        res.update(status="PASS" if not diffs else "FAIL", detail="; ".join(diffs))
        return self.done(res)

    def done(self, res):
        self.cases.append(res)
        b, a = res.get("before", {}), res.get("after", {})
        change = ""
        if b and a:
            change = " ".join("%s %s->%s" % (k, b[k], a[k]) for k in b if b[k] != a[k])
        print("  [%s] %s  %-62s %s%s" % (res["status"], res["key"], res["label"][:62], change,
                                         ("  | " + res["detail"]) if res.get("detail") else ""))
        return res

    def farm(self, bid):
        """One ping from every id: restores credits after a reset if the badge logs pings in its current mode.
        Judged against the model's prediction like every other case."""
        res = {"key": "farm", "label": "one ping from every id 0x000..0x2FF (restores credits)"}
        before, raw = self.dump()
        if before is None:
            res.update(status="FAIL", detail="no dump before the farm")
            return self.done(res)
        model = self.shadow = model_from_dump(bid, self.keys[bid], before, self.shadow)
        for i in range(0, 0x300):
            if i != bid:
                ping = cc.build(cc.ST_CON_START, cc.T_PING, i)
                model.on_ir(ping)
                self.tr.send(ping)
        self.tr.read(0.5)
        after, _ = self.dump()
        if after is None:
            res.update(status="FAIL", detail="no dump after the farm")
            return self.done(res)
        model.on_ir(cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID))
        diffs = compare(after, model_dump(model), "farm")
        res["before"] = {"seen": before.interaction_cnt, "mode": MODES[(before.state >> 8) & 3]}
        res["after"] = {"seen": after.interaction_cnt, "mode": MODES[(after.state >> 8) & 3]}
        res.update(status="PASS" if not diffs else "FAIL",
                   detail="credits now %d; %s" % (after.credits, "; ".join(diffs) or "as the model predicts"))
        return self.done(res)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True, help="tigard, c9 or a device path")
    ap.add_argument("--keys", help="space-separated keys to run instead of the full list")
    ap.add_argument("--no-wipe", action="store_true", help="skip uber, reset, con-start and farm")
    a = ap.parse_args(argv)
    from badgectl import DEFAULT_KEYFILE, load_keys
    keys = load_keys(DEFAULT_KEYFILE)
    stamp = time.strftime("%Y-%m-%d_%H%M%S") + "_perltool_%s" % a.port
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    log = open(os.path.join(HERE, "runs", stamp + ".log"), "a")
    tr = SerialTransport(open_bridge(a.port), 4800, transmit=True, log=log)
    r = Runner(tr, keys)
    order = a.keys.split() if a.keys else SAFE_ORDER + ([] if a.no_wipe else WIPE_ORDER)
    print("== Perl test tool functions through channel %s (%d keys)" % (a.port, len(order)))
    try:
        for k in order:
            r.case(k)
            time.sleep(0.3)
        if not a.keys and not a.no_wipe and r.tool.badge_id is not None:
            r.farm(r.tool.badge_id)
    finally:
        tr.close()
        log.close()
    json.dump(r.cases, open(os.path.join(HERE, "runs", stamp + ".json"), "w"), indent=1)
    n = {s: sum(c["status"] == s for c in r.cases) for s in ("PASS", "FAIL", "SKIP")}
    print("%d cases: %d pass, %d fail, %d skip   (hw/runs/%s.json)" % (len(r.cases), n["PASS"], n["FAIL"], n["SKIP"], stamp))
    return 1 if n["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
