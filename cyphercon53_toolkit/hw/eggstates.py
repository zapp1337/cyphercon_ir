#!/usr/bin/env python3
"""eggstates: does the badge take the egg from a speaker ping, in each of its states? Hammered, on the real badge.

Each round: clean dump (mode, egg) -> if it has an egg, clear it (type 09) and check -> one ping from a speaker id
(0x0200..0x023F, rotating, so both already-seen and unseen ids are used) -> clean dump: egg taken or not.

    eggstates.py --port tigard --minutes 15            # follow the badge as it goes hyper -> active -> asleep
    eggstates.py --port tigard --rounds 10 --reset     # factory-reset first: pre-con rounds
    eggstates.py --port tigard --rounds 10 --constart  # con-start ping first (after a reset)

Modes from the dump's state byte: 0 dead/pre-con, 1 asleep, 2 active, 3 hyper. Results per round in
hw/runs/<time>_eggstates.json, and a tally per mode.
"""
import argparse
import json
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


def mode(d):
    return (d.state >> 8) & 3


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="tigard")
    ap.add_argument("--minutes", type=float, default=0)
    ap.add_argument("--rounds", type=int, default=0)
    ap.add_argument("--interval", type=float, default=10.0, help="seconds between rounds")
    ap.add_argument("--reset", action="store_true", help="send the factory reset first")
    ap.add_argument("--constart", action="store_true", help="send a con-start ping from 0x02FE first")
    a = ap.parse_args(argv)
    stamp = time.strftime("%Y-%m-%d_%H%M%S") + "_eggstates"
    log = open(os.path.join(HERE, "runs", stamp + ".log"), "a")
    tr = SerialTransport(open_bridge(a.port), 4800, transmit=True, log=log)
    c = badgectl.Ctl(tr, badgectl.load_keys(badgectl.DEFAULT_KEYFILE), verbose=False)
    if a.reset:
        tr.send(cc.reset_frame())
        print("sent factory reset")
        time.sleep(2)
    if a.constart:
        tr.send(cc.build(cc.ST_CON_START, cc.T_PING, cc.START_BUTTON_ID))
        print("sent con-start ping")
        time.sleep(1)
    rows, tally = [], {}
    end = time.time() + a.minutes * 60 if a.minutes else None
    speaker = 0x0200
    i = 0
    try:
        while (end and time.time() < end) or (a.rounds and i < a.rounds):
            t0 = time.time()
            g = c.request_dump(tries=4, clean=True)
            if not g:
                print("%3d no dump" % i)
                rows.append({"round": i, "result": "no dump"})
                i += 1
                time.sleep(a.interval)
                continue
            bid, d = g[0].badge_id, g[1]
            me = bytes([bid >> 8, bid & 0xFF])
            row = {"round": i, "t": t0, "mode_before": MODES[mode(d)], "flags_before": "%02x" % d.flags}
            if d.flags & cc.F_EGG:
                tr.exchange(cc.build(0, cc.T_CLEAR_EGG, cc.VENDO_ID, me + bytes([d.egg_from >> 8, d.egg_from & 0xFF])), wait=0.6)
                g = c.request_dump(tries=4, clean=True)
                row["egg_cleared"] = bool(g) and not g[1].flags & cc.F_EGG
                d = g[1] if g else d
            seen_before = bool(d.bitmap[speaker >> 3] >> (speaker & 7) & 1)
            tr.exchange(cc.build(0, cc.T_PING, speaker), wait=0.6)
            g2 = c.request_dump(tries=4, clean=True)
            if not g2:
                row["result"] = "no dump after the ping"
            else:
                d2 = g2[1]
                took = bool(d2.flags & cc.F_EGG)
                row.update(speaker="%04x" % speaker, speaker_seen_before=seen_before, egg_taken=took,
                           egg_from="%04x" % d2.egg_from, mode_after=MODES[mode(d2)],
                           speaker_seen_after=bool(d2.bitmap[speaker >> 3] >> (speaker & 7) & 1))
                key = row["mode_before"] if row["mode_before"] == row["mode_after"] else "%s->%s" % (row["mode_before"], row["mode_after"])
                tk = tally.setdefault(key, [0, 0])
                tk[0] += took
                tk[1] += 1
            rows.append(row)
            print("%3d %-12s egg-clear %-5s ping from %s (%s) -> egg %s (from %s), id logged %s, mode after %s" % (
                i, row["mode_before"], row.get("egg_cleared", "-"), row.get("speaker", "?"),
                "seen" if seen_before else "new", row.get("egg_taken", "?"), row.get("egg_from", "?"),
                row.get("speaker_seen_after", "?"), row.get("mode_after", "?")))
            if i % 10 == 9:
                print("    tally so far: %s" % {k: "%d/%d took the egg" % tuple(v) for k, v in tally.items()})
            speaker = 0x0200 + ((speaker - 0x0200 + 1) % 0x40)
            i += 1
            time.sleep(max(0, a.interval - (time.time() - t0)))
    finally:
        tr.close()
        log.close()
        json.dump({"rows": rows, "tally": tally}, open(os.path.join(HERE, "runs", stamp + ".json"), "w"), indent=1)
    print("tally: %s" % {k: "%d/%d took the egg" % tuple(v) for k, v in tally.items()})


if __name__ == "__main__":
    main()
