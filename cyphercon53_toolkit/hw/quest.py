#!/usr/bin/env python3
"""quest: drive a real badge through the firmware's built-in quest, over one IR channel.

The quest (PROTOCOL.md 5.7, 5.12, 6, 7.5, 14.9):
  1. quest start (type 06 from 0x02FF to the badge's id)                     -> quest-started flag
  2. the badge must DIE: starvation is the only way (food would go below 0 on a game tick; ticks every 45 s,
     only while awake: hyper eats 4 per tick, 6 if sick; active 1, or 2 if sick). A food request (type 07)
     takes food down to 82 at once; after that it is hunger alone, so the badge must stay awake (button)
  3. while dead with quest started: a frame from a founder id (0x0240..0x027F)  -> quest_id = that id, revived
  4. quest done (type 0B from 0x02FF)                                         -> quest-done flag (vending item 30)

    quest.py --port tigard          # does every step it can; tells you when to press the badge's button

Every step is checked in a dump; any disagreement is printed and the tool stops. Log in hw/runs/.
"""
import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "portable"))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import cyphercon53 as cc  # noqa: E402
import badgectl  # noqa: E402
from transport import SerialTransport, open_bridge  # noqa: E402

MODES = ["pre-con/dead", "asleep", "active", "hyper"]
FOUNDER = 0x0240


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def flags_text(f):
    return ",".join(n for b, n in ((1, "con"), (2, "pink-eye"), (4, "cured"), (8, "egg"), (16, "quest-started"),
                                   (32, "QUEST-DONE"), (64, "uber"), (128, "DEAD")) if f & b) or "none"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="tigard")
    ap.add_argument("--timeout", type=float, default=30, help="minutes to wait for the badge to starve")
    a = ap.parse_args(argv)
    log = open(os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_quest.log"), "a")
    tr = SerialTransport(open_bridge(a.port), 4800, transmit=True, log=log)
    c = badgectl.Ctl(tr, badgectl.load_keys(badgectl.DEFAULT_KEYFILE), verbose=False)

    def dump():
        g = c.request_dump(tries=5, clean=True)
        if not g:
            say("no dump")
            return None, None
        d = g[1]
        say("dump: mode %-12s food %3d poop %3d flags %-40s quest_id %04x died %d" % (
            MODES[(d.state >> 8) & 3], d.food, d.poop, flags_text(d.flags), d.quest_id, d.died))
        return g[0].badge_id, d

    def vendo(ftype, data):
        tr.exchange(cc.build(0, ftype, cc.VENDO_ID, data), wait=0.6)

    try:
        bid, d = dump()
        if d is None:
            return 1
        me = bytes([bid >> 8, bid & 0xFF])
        if d.flags & cc.F_QUEST_DONE:
            say("quest already done")
            return 0
        if not d.flags & cc.F_CON_START:
            say("con not started: sending con-start ping from 0x02FE")
            tr.send(cc.build(cc.ST_CON_START, cc.T_PING, cc.START_BUTTON_ID))
            time.sleep(1)
            bid, d = dump()

        # 1. quest start
        if not d.flags & cc.F_QUEST_START:
            say("step 1: quest start (type 06)")
            vendo(cc.T_QUEST_START, me)
            bid, d = dump()
            if not d or not d.flags & cc.F_QUEST_START:
                say("STOP: quest-started flag not set")
                return 1
        say("step 1 ok: quest started")

        # 2. starve
        fed = False
        end = time.time() + a.timeout * 60
        last_prompt = 0
        while not d.flags & cc.F_DEAD:
            m = (d.state >> 8) & 3
            if m in (2, 3) and not fed and d.food > 82:
                amount = min(d.food - 82, 0xFF)          # the badge accepts amount < food - 81
                say("step 2: food request type 07, amount %d (food %d -> %d)" % (amount, d.food, d.food - amount))
                vendo(cc.T_FOOD_REQ, me + bytes([amount]))
                fed = True
            elif m != 3 and time.time() - last_prompt > 20:
                say(">>> PRESS THE BADGE'S BUTTON (mode is %s; it only starves while awake, fastest in hyper)" % MODES[m])
                last_prompt = time.time()
            if time.time() > end:
                say("STOP: not dead after %d minutes" % a.timeout)
                return 1
            time.sleep(15)
            bid, d = dump()
            while d is None:
                time.sleep(5)
                bid, d = dump()
        say("step 2 ok: the badge is DEAD (died %d), quest-started %s" % (d.died, bool(d.flags & cc.F_QUEST_START)))

        # 3. founder ping while dead
        say("step 3: ping from founder 0x%04x" % FOUNDER)
        tr.exchange(cc.build(0, cc.T_PING, FOUNDER), wait=0.6)
        time.sleep(0.5)
        bid, d = dump()
        if not d or d.quest_id != FOUNDER:
            say("STOP: quest_id is %s, expected %04x" % ("%04x" % d.quest_id if d else "?", FOUNDER))
            return 1
        say("step 3 ok: quest token %04x, revived (%s)" % (d.quest_id, "dead" if d.flags & cc.F_DEAD else "alive"))

        # 4. quest done
        say("step 4: quest done (type 0B)")
        vendo(cc.T_QUEST_DONE, me)
        bid, d = dump()
        if not d or not d.flags & cc.F_QUEST_DONE:
            say("STOP: quest-done flag not set")
            return 1
        say("QUEST COMPLETE: flags %s, token %04x. Vending item 30 (code 47688283) is now allowed" % (
            flags_text(d.flags), d.quest_id))
        return 0
    finally:
        tr.close()
        log.close()


if __name__ == "__main__":
    sys.exit(main())
