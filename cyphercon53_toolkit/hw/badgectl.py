#!/usr/bin/env python3
"""badgectl: drive a real Cyphercon 5.3 badge through a HackIR bridge (or the firmware model).

Run against a real badge (0x01B5) through a Tigard + HackIR and a Cyphercon 9 bridge on 2026-12-17:
dump, spend, conformance, ping, farm, reset (see ../HARDWARE.md). uber and quest-start/quest-done were
exercised through the test-tool port (perltool_cases.py, quest.py), listen only briefly.

    badgectl.py --port /dev/cu.usbserial-XXXX listen                 # passive, never transmits
    badgectl.py --port ... --transmit dump                           # ask the badge for its state
    badgectl.py --port ... --transmit spend --credits 0              # full handshake, costs nothing
    badgectl.py --port ... --transmit conformance                    # compare the badge with the model
    badgectl.py --simulate 0x01b5 conformance                        # same, no hardware at all

Safety rules built in:
  * nothing transmits without --transmit;
  * commands that change a badge permanently or can lock it up need an extra flag named after
    the risk (--yes-wipe, --yes-may-hang), and say what they will do first;
  * 'uber' refuses a badge whose last dump already shows uber, because a second uber frame puts
    the firmware into an infinite loop inside its interrupt handler (battery pull to recover,
    and it will hang again on the next uber frame until the badge is factory-reset).
IR is a broadcast: every badge in view of the bridge hears every frame. Point it at one badge.
"""
import argparse
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from proto import frame, speck  # noqa: E402
from proto.dump import (Dump, FLAG_CON_START, FLAG_CURED, FLAG_DEAD, FLAG_EGG, FLAG_PINK_EYE,  # noqa: E402
                        FLAG_QUEST_DONE, FLAG_QUEST_START, FLAG_UBER, spend_request_plain)
from transport import ModelTransport, SerialTransport, TransmitDisabled  # noqa: E402

DEFAULT_KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
V = frame.VENDO_ID
FLAG_NAMES = [(FLAG_CON_START, "con-started"), (FLAG_PINK_EYE, "pink-eye"), (FLAG_CURED, "cured"), (FLAG_EGG, "egg"),
              (FLAG_QUEST_START, "quest-started"), (FLAG_QUEST_DONE, "quest-done"), (FLAG_UBER, "uber"), (FLAG_DEAD, "dead")]
MODES = ["dead/pre-con", "asleep", "active", "hyper"]


def load_keys(path):
    keys = {}
    with open(path) as fh:
        for line in fh:
            line = "".join(line.split())
            if line and not line.startswith("#"):
                a, b = line.split(",")[:2]
                keys[int(a)] = bytes.fromhex(b)     # last entry wins, like the server
    return keys


def describe_dump(f):
    d = Dump.decode(f.data)
    flags = ", ".join(n for bit, n in FLAG_NAMES if d.flags & bit) or "none"
    return ("badge 0x%04x  seen %d  spent %d  credits %d  once %04x  mode %s  food %d  poop %d\n"
            "  flags: %s   sick_from %04x  egg_from %04x  quest_id %04x  clicks %d  died %d" % (
                f.badge_id, d.interaction_cnt, d.spent, d.credits, d.once, MODES[(d.state >> 8) & 3], d.food, d.poop,
                flags, d.sick_from, d.egg_from, d.quest_id, d.clicks, d.died)), d


def describe(f):
    if f.type == frame.T_DUMP:
        return "type 02 dump: " + describe_dump(f)[0]
    names = {0: "ping", 1: "dump request", 3: "spend request", 4: "spend confirm", 5: "set-Hyr0n", 6: "quest start",
             7: "food request", 8: "food confirm", 9: "clear egg", 0x0A: "uber", 0x0B: "quest done", 0x0C: "mine", 0xDE: "reset"}
    return "type %02x %-13s from 0x%04x status %02x data %s" % (f.type, names.get(f.type, "?"), f.badge_id, f.status, f.data.hex())


class Ctl:
    def __init__(self, tr, keys, verbose=True):
        self.tr, self.keys, self.verbose = tr, keys, verbose
        self.last_dump = None       # (frame, Dump)

    def say(self, *a):
        if self.verbose:
            print(*a)

    # ---- primitives ---------------------------------------------------------------------
    def request_dump(self, tries=3, clean=False):
        """Type 1 from id 0x02FF. Any badge in view answers and draws a fresh once.

        clean=True reads two dumps and keeps only the seen bits present in both. Measured 2026-12-17 on the
        Tigard+HackIR channel: its receiver misreads some 0x00 bytes as 0x80 (and 0x01 as 0x21); two such flips
        cancel in the 8-bit checksum, so a dump can arrive "valid" with extra seen bits. The flips only add
        bits, so the AND of two reads removes them. The returned frame and once are those of the second read."""
        if clean:
            first = self.request_dump(tries)
            second = self.request_dump(tries) if first else None
            if not second:
                return first
            d = second[1]
            d.bitmap = bytes(a & b for a, b in zip(first[1].bitmap, d.bitmap))
            self.last_dump = (second[0], d)
            return self.last_dump
        for i in range(tries):
            if i:
                time.sleep(1.0)
            frames = self.tr.exchange(frame.Frame(0, frame.T_DUMP_REQ, V).encode(), wait=1.5, want_types=(frame.T_DUMP,))
            dumps = [f for f in frames if f.type == frame.T_DUMP]
            if len(dumps) > 1:
                self.say("  note: %d badges answered; using the first. Shield the others." % len(dumps))
            if dumps:
                self.last_dump = (dumps[0], Dump.decode(dumps[0].data))
                return self.last_dump
        return None

    def key_for(self, badge_id, override=None):
        if override:
            return bytes.fromhex(override)
        if badge_id not in self.keys:
            raise SystemExit("no key for badge 0x%04x in the key file; pass --key" % badge_id)
        return self.keys[badge_id]

    def spend(self, credits, key=None, once=None, vonce=None, badge_id=None):
        """One type-3 / type-4 handshake as the vending machine. Returns dict with what happened."""
        if once is None or badge_id is None:
            got = self.request_dump()
            if not got:
                return {"ok": False, "why": "no dump"}
            f, d = got
            badge_id, once = f.badge_id, d.once
        key = self.key_for(badge_id, key)
        vonce = bytes(vonce or (random.randrange(255) for _ in range(3)))
        plain = spend_request_plain(badge_id, once, credits, vonce)
        t3 = frame.Frame(0, frame.T_SPEND, V, speck.encrypt(key, plain)).encode()
        frames = self.tr.exchange(t3, wait=1.0, want_types=(frame.T_CONFIRM,))
        t4 = [f for f in frames if f.type == frame.T_CONFIRM and f.badge_id == badge_id]
        res = {"badge_id": badge_id, "once": once, "type3": t3, "vonce": vonce, "credits": credits, "ok": False}
        if not t4:
            res["why"] = "badge stayed silent (wrong key, stale once, or not enough credits)"
            return res
        p = speck.decrypt(key, t4[0].data)
        res.update(type4=t4[0].encode(), reply_plain=p)
        problems = []
        if sum(p) & 0xFF:
            problems.append("checksum")
        if p[0:2] != bytes([badge_id >> 8, badge_id & 0xFF]):
            problems.append("id")
        if p[2:5] != vonce:
            problems.append("vendo once not echoed")
        if p[5:7] != bytes([credits >> 8, credits & 0xFF]):
            problems.append("credits not echoed")
        if p[7] == once >> 8 or p[8] == once & 0xFF:
            problems.append("a new-once byte equals the old one (the server would reject this reply)")
        res["ok"] = not problems
        res["why"] = "; ".join(problems) or "valid confirmation"
        return res


# ---------------------------------------------------------------------------------------------
def cmd_listen(c, a):
    print("listening (no transmission). Ctrl-C to stop.")
    last_dump, t3 = {}, None
    end = time.time() + a.seconds if a.seconds else None
    try:
        while end is None or time.time() < end:
            frames, _ = c.tr.read(0.5)
            for f in frames:
                print(time.strftime("%H:%M:%S"), describe(f))
                if f.type == frame.T_DUMP:
                    last_dump[f.badge_id] = Dump.decode(f.data)
                elif f.type == frame.T_SPEND:
                    t3 = f
                elif f.type == frame.T_CONFIRM and t3 is not None and f.badge_id in last_dump:
                    print("  complete purchase captured for badge 0x%04x. Offline key recovery:" % f.badge_id)
                    print("    %s --type3 %s --type4 %s --badge-id 0x%04x --dump-once %04x" % (
                        os.path.join(ROOT, "cracker", "gpu_scan"), t3.encode().hex(), f.encode().hex(), f.badge_id,
                        last_dump[f.badge_id].once))
                    t3 = None
            if isinstance(c.tr, ModelTransport) and not frames:
                break
    except KeyboardInterrupt:
        pass


def cmd_dump(c, a):
    got = c.request_dump()
    if not got:
        raise SystemExit("no dump received")
    print(describe_dump(got[0])[0])


def cmd_ping(c, a):
    c.tr.send(frame.Frame(a.status, frame.T_PING, a.id).encode())
    print("sent ping from 0x%04x status %02x" % (a.id, a.status))


def cmd_constart(c, a):
    c.tr.send(frame.Frame(frame.STATUS_CON_START, frame.T_PING, frame.START_BUTTON_ID).encode())
    print("sent con-start ping from 0x02FE. The badge is awake for this one frame only; press its button next.")


def cmd_farm(c, a):
    print("Spoofing one ping from every id 0x%03x..0x%03x. Press the badge's button first: a sleeping badge ignores pings." % (a.first, a.last))
    n = 0
    for i in range(a.first, a.last + 1):
        raw = frame.Frame(frame.STATUS_CON_START, frame.T_PING, i).encode()
        for _ in range(a.repeat):
            c.tr.send(raw)
            if a.delay:
                time.sleep(a.delay)
        c.tr.read(0)            # drain our own echo
        n += 1
    print("sent %d ids x %d" % (n, a.repeat))
    got = c.request_dump()
    if got:
        print(describe_dump(got[0])[0])


def cmd_spend(c, a):
    r = c.spend(a.credits, key=a.key)
    print("spend %d: %s" % (a.credits, r["why"]))
    if r.get("reply_plain"):
        print("  type3 %s\n  type4 %s\n  reply plaintext %s" % (r["type3"].hex(), r["type4"].hex(), r["reply_plain"].hex()))
    if r["ok"] and a.crack:
        tool = os.path.join(ROOT, "cracker", "gpu_scan" if a.crack == "gpu" else "oracle_scan")
        cmd = [tool, "--type3", r["type3"].hex(), "--type4", r["type4"].hex(), "--badge-id", "0x%04x" % r["badge_id"],
               "--dump-once", "%04x" % r["once"], "--credits", str(a.credits)]
        print("  recovering the key from the captured frames alone (no key file):\n   ", " ".join(cmd))
        out = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        print("   ", out or "no match")
        print("    key file says: %s" % c.key_for(r["badge_id"], a.key).hex())
    return 0 if r["ok"] else 1


def _targeted(c, a, ftype, extra=b""):
    tid = a.target
    if tid is None:
        got = c.request_dump()
        if not got:
            raise SystemExit("no dump received; pass --target")
        tid = got[0].badge_id
    return tid, frame.Frame(0, ftype, V, bytes([tid >> 8, tid & 0xFF]) + extra).encode()


def cmd_quest_start(c, a):
    tid, raw = _targeted(c, a, frame.T_QUEST_START)
    c.tr.send(raw)
    print("sent quest-start to 0x%04x" % tid)


def cmd_quest_done(c, a):
    tid, raw = _targeted(c, a, frame.T_QUEST_DONE)
    c.tr.send(raw)
    print("sent quest-done to 0x%04x (only takes effect if the badge holds a founder quest token)" % tid)


def cmd_uber(c, a):
    got = c.request_dump()
    if not got:
        raise SystemExit("could not read the badge first; refusing to send uber blind")
    f, d = got
    if d.flags & FLAG_UBER:
        raise SystemExit("badge 0x%04x is ALREADY uber. A second uber frame hangs the firmware (battery pull, and it stays "
                         "booby-trapped until factory reset). Refusing." % f.badge_id)
    if not a.yes_may_hang:
        raise SystemExit("uber is persistent and makes any later uber frame hang this badge. Re-run with --yes-may-hang to send it once.")
    c.tr.send(frame.Frame(0, frame.T_UBER, V, bytes([f.badge_id >> 8, f.badge_id & 0xFF])).encode())
    print("sent ONE uber frame to 0x%04x. Do not send another. To undo: reset --yes-wipe." % f.badge_id)


def cmd_reset(c, a):
    if not a.yes_wipe:
        raise SystemExit("reset erases spent, the seen bitmap, counters and all flags on EVERY badge in view, and un-starts "
                         "the con on them. Re-run with --yes-wipe.")
    c.tr.send(frame.reset_frame())
    print("sent factory reset. Next: constart, press the badge button, then farm.")


def cmd_conformance(c, a):
    """Does this badge behave the way analysis/proto/badge.py says? Read-mostly: the only state it
    changes is the once, the vendo's own seen-bit, and (with --key available) zero-credit spends."""
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond)))
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, (": " + detail) if detail else ""))

    g1 = c.request_dump()
    if not g1:
        raise SystemExit("no dump received")
    f1, d1 = g1
    print(describe_dump(f1)[0])
    bid = f1.badge_id
    check("dump is 145 bytes with a valid checksum", len(f1.encode()) == 145)
    if d1.bitmap[bid >> 3] >> (bid & 7) & 1:
        check("own id bit is set in the bitmap", True)
    else:   # a factory reset clears it and only the next power-up sets it again (PROTOCOL.md 5.14, asm 2145-2216)
        print("  [info] own id bit is clear: normal after a factory reset until the badge is power-cycled")
    awake = ((d1.state >> 8) & 3) in (2, 3)
    g2 = c.request_dump()
    if not g2:
        check("second dump received", False)
        return 1
    f2, d2 = g2
    check("once changes on every dump", d2.once != d1.once, "%04x -> %04x" % (d1.once, d2.once))
    vbit = d2.bitmap[V >> 3] >> (V & 7) & 1
    if awake:
        check("awake badge logged the vendo id 0x02FF as seen", vbit)
    else:
        print("  [info] badge is %s: seen bits (including 0x02FF=%d) do not change until its button is pressed" % (MODES[(d2.state >> 8) & 3], vbit))
    check("spent and seen count stable across dumps", d2.spent == d1.spent and d2.interaction_cnt - d1.interaction_cnt in (0, 1))

    have_key = a.key or bid in c.keys
    if not have_key:
        print("  [skip] no key for 0x%04x: handshake checks skipped" % bid)
    else:
        r = c.spend(0, key=a.key, once=d2.once, badge_id=bid)
        check("zero-credit spend is confirmed with a valid type 4", r["ok"], r["why"])
        g3 = c.request_dump()
        if not g3:
            check("dump after the zero-credit spend received", False)
            return 1
        d3 = g3[1]
        check("zero-credit spend did not change spent", d3.spent == d2.spent)
        # a wrong once must be ignored
        r = c.spend(0, key=a.key, once=d3.once ^ 0x0101, badge_id=bid)
        check("request with a wrong once gets no reply", not r.get("type4"))
        # after a successful spend the once becomes 00:~onceL, so a key holder can chain without a dump
        r = c.spend(0, key=a.key, once=d3.once, badge_id=bid)
        chained = c.spend(0, key=a.key, once=(~d3.once) & 0xFF, badge_id=bid) if r["ok"] else {"ok": False, "why": "first spend failed"}
        check("second spend accepted with once = 00:~onceL and no dump in between", chained["ok"], chained["why"])
        # insufficient funds: silence
        too_much = d3.credits + 1000
        if too_much <= 0xFFFF:
            g4 = c.request_dump()
            if not g4:
                check("dump before the over-limit spend received", False)
                return 1
            r = c.spend(too_much, key=a.key, once=g4[1].once, badge_id=bid)
            check("request for more than available (%d) gets no reply" % too_much, not r.get("type4"))
            g5 = c.request_dump()
            check("...and spent is unchanged", bool(g5) and g5[1].spent == d3.spent)
    bad = [n for n, ok in results if not ok]
    print("%d checks, %d failed%s" % (len(results), len(bad), (": " + "; ".join(bad)) if bad else ""))
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help="bridge: tigard, c9, auto, or a device path")
    ap.add_argument("--baud", type=int, default=4800, help="host side of the bridge (default 4800)")
    ap.add_argument("--simulate", metavar="ID", help="no hardware: talk to the firmware model of this badge id (e.g. 0x01b5)")
    ap.add_argument("--transmit", action="store_true", help="allow sending IR. Without it only 'listen' works")
    ap.add_argument("--keyfile", default=DEFAULT_KEYFILE)
    ap.add_argument("--log", help="append raw TX/RX frames to this file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("listen", help="passive sniff and decode"); p.add_argument("--seconds", type=float, default=0); p.set_defaults(fn=cmd_listen)
    p = sub.add_parser("dump", help="request and decode a dump (changes the badge's once)"); p.set_defaults(fn=cmd_dump)
    p = sub.add_parser("ping", help="one social ping from a chosen id"); p.add_argument("--id", type=lambda x: int(x, 0), required=True)
    p.add_argument("--status", type=lambda x: int(x, 0), default=1); p.set_defaults(fn=cmd_ping)
    p = sub.add_parser("constart", help="con-start ping from 0x02FE"); p.set_defaults(fn=cmd_constart)
    p = sub.add_parser("farm", help="ping from every id: fills the seen bitmap (768 credits)")
    p.add_argument("--first", type=lambda x: int(x, 0), default=0); p.add_argument("--last", type=lambda x: int(x, 0), default=0x2FE)
    p.add_argument("--repeat", type=int, default=2); p.add_argument("--delay", type=float, default=0.03); p.set_defaults(fn=cmd_farm)
    p = sub.add_parser("spend", help="act as the vending machine: debit N credits (0 is a free test)")
    p.add_argument("--credits", type=lambda x: int(x, 0), required=True); p.add_argument("--key", help="20 hex digits; default: key file")
    p.add_argument("--crack", choices=["cpu", "gpu"], help="afterwards recover the key from the captured frames only"); p.set_defaults(fn=cmd_spend)
    for name, fn, hlp in (("quest-start", cmd_quest_start, "type 6"), ("quest-done", cmd_quest_done, "type 0x0B")):
        p = sub.add_parser(name, help=hlp); p.add_argument("--target", type=lambda x: int(x, 0)); p.set_defaults(fn=fn)
    p = sub.add_parser("uber", help="type 0x0A, ONCE. Dangerous: see module docstring"); p.add_argument("--yes-may-hang", action="store_true"); p.set_defaults(fn=cmd_uber)
    p = sub.add_parser("reset", help="factory-reset every badge in view"); p.add_argument("--yes-wipe", action="store_true"); p.set_defaults(fn=cmd_reset)
    p = sub.add_parser("conformance", help="compare a real badge with the model (read-mostly)"); p.add_argument("--key"); p.set_defaults(fn=cmd_conformance)
    a = ap.parse_args(argv)

    keys = load_keys(a.keyfile) if os.path.exists(a.keyfile) else {}
    log = open(a.log, "a") if a.log else None
    if a.simulate:
        from proto.badge import Badge
        bid = int(a.simulate, 0)
        badge = Badge(bid, keys.get(bid, bytes(10)))
        for i in range(1, 30):
            badge.on_ir(frame.Frame(1, 0, i).encode())
        tr = ModelTransport([badge], transmit=True)
        print("[simulation: firmware model of badge 0x%04x, no hardware]" % bid)
    else:
        if not a.port:
            ap.error("give --port or --simulate")
        from transport import open_bridge
        port = open_bridge(a.port)
        if not port:
            ap.error("no bridge found for --port %s" % a.port)
        tr = SerialTransport(port, a.baud, transmit=a.transmit, log=log)
    try:
        return a.fn(Ctl(tr, keys), a) or 0
    except TransmitDisabled as e:
        raise SystemExit("%s. '%s' needs to send IR; re-run with --transmit once you have read what it does." % (e, a.cmd))
    finally:
        tr.close()
        if log:
            log.close()


if __name__ == "__main__":
    sys.exit(main())
