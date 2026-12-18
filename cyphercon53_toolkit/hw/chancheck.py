#!/usr/bin/env python3
"""chancheck: are the two IR channels to the badge (Tigard + HackIR, Cyphercon 9 bridge) equivalent?

Each channel in turn transmits the same script while the other only receives:
  1. N dump requests (one try each, so the answer rate is the channel's raw reliability)
  2. a zero-credit spend (crypto round trip, costs nothing)
  3. badgectl conformance (11 checks against the firmware model)
Then: did the receive-only channel hear every frame the transmitting channel heard, byte for byte?

    chancheck.py                         # both channels, 20 dumps each
    chancheck.py --order c9 --n 40       # only the C9 as transmitter

Writes hw/runs/<time>_chancheck.json (and one raw log per transmitting channel). Exit status 0 only if every
channel answered every dump within its retries, passed conformance, and was heard in full by the other.
"""
import argparse
import argparse as _ap
import contextlib
import io
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import badgectl  # noqa: E402
from channels import Channels  # noqa: E402


def run_one(tx, names, n, keys, retries, diversity=False):
    res = {"tx": tx, "receive": "all channels" if diversity else tx}
    with Channels(tx=tx, names=names) as ch:
        t0 = time.time()
        ctl = badgectl.Ctl(ch.both if diversity else ch.tx, keys, verbose=False)
        first_try = answered = 0
        for i in range(n):
            got = None
            for attempt in range(retries + 1):
                got = ctl.request_dump(tries=1)
                if got:
                    first_try += attempt == 0
                    break
                time.sleep(1.0)
            answered += bool(got)
        res["dumps"] = {"sent": n, "answered_first_try": first_try, "answered_with_retries": answered}
        r = ctl.spend(0)
        res["zero_spend"] = r["why"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = badgectl.cmd_conformance(ctl, _ap.Namespace(key=None))
        res["conformance"] = {"failed": bool(code), "text": out.getvalue()}
        time.sleep(0.5)
        res["agreement"] = ch.agreement(since=t0)
        res["log"] = os.path.relpath(ch.log_path, HERE)
        res["echo_resends"] = ctl.tr.echo_failures
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--order", default="tigard,c9", help="channels to use as transmitter, in order")
    ap.add_argument("--names", default="tigard,c9", help="all channels (the others only receive)")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--diversity", action="store_true", help="receive on every channel, not only the transmitting one")
    a = ap.parse_args(argv)
    keys = badgectl.load_keys(badgectl.DEFAULT_KEYFILE)
    names = tuple(a.names.split(","))
    results = []
    for tx in a.order.split(","):
        r = run_one(tx, names, a.n, keys, a.retries, a.diversity)
        results.append(r)
        d = r["dumps"]
        print("== %s transmits, receiving on %s" % (tx, r["receive"]))
        print("  dumps: %d/%d first try, %d/%d with retries" % (d["answered_first_try"], d["sent"], d["answered_with_retries"], d["sent"]))
        print("  frames resent after a damaged echo: %d" % r["echo_resends"])
        print("  zero-credit spend: %s" % r["zero_spend"])
        print("  conformance: %s" % r["conformance"]["text"].strip().splitlines()[-1])
        for m, ag in r["agreement"].items():
            print("  %s (receive only) heard %d/%d of %s's frames byte for byte; %d frames only %s heard" % (
                m, ag["matched"], ag["tx_heard"], tx, len(ag["monitor_only"]), m))
        time.sleep(1.0)
    path = os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_chancheck.json")
    json.dump(results, open(path, "w"), indent=1)
    print("results: %s" % os.path.relpath(path, HERE))
    ok = all(r["dumps"]["answered_with_retries"] == r["dumps"]["sent"] and not r["conformance"]["failed"]
             and all(not ag["missing"] for ag in r["agreement"].values()) for r in results)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
