#!/usr/bin/env python3
"""red_matrix: which vending-server variants give up the Red Badge, and to whom.

    python3 harness/red_matrix.py              # all 24 server variants x 4 attackers (about 15 minutes)
    python3 harness/red_matrix.py --quick      # the 8 variants that keep the shipped post-check
    python3 harness/red_matrix.py --evil-only  # 24 variants, evil badge only (about 4 minutes)
    python3 harness/red_matrix.py --flagged    # the same matrix against the one flagged server and its flags
                                               # (cyphercon_ir/vendo_server_flags); written to build/red_matrix_flagged*.json
    python3 harness/red_matrix.py --jobs=6     # that many variants at a time, one process each (default 1)

Server variants (harness/attacks.py server_variant): price of item 33 (65536 as published, or 4096), the credit
gate at line 429 (present or removed), the server's credit arithmetic at line 935 (signed as published, or
16-bit), and the rule applied to the rescan at line 573 ("credits" as published, "spent" as the design workbook
words it, "none" as the designer's IR test tool does it). The first row is the published server.

Attackers:
  stock      an unmodified badge and an IR transmitter; knows no key. Its only tricks are spoofed pings and the
             reset frame, used to inflate the firmware's internal count (asm 776-796 never clears it) and,
             fired at the badge while it sits in the socket, to overdraw it.
  relay      the same badge, plus a keyless device in the socket that forwards the encrypted frames to it
             untouched and rewrites the cleartext dump.
  stock+key  an unmodified badge whose own key is known, so it can also be debited at will.
  evil       no badge at all: proto.evil.EvilBadge with one key, writing any dump it likes.
"won" = the emulated controller board received dispense (1, 1). Results are written to build/red_matrix.json.
"""
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import attacks  # noqa: E402
from attacks import (KEYS, ME, Sim, flagged_server, self_debit, server_variant,  # noqa: E402
                     stock_badge_with_inflated_count)
from attacker import RelayDevice  # noqa: E402
from proto.evil import PLANS, EvilBadge  # noqa: E402

ATTACKERS = ("stock", "relay", "stock+key", "evil")


class HarnessError(Exception):
    """Something other than the server refusing: never to be counted as 'attacker loses'."""


def attempt(sim, device):
    if not sim.insert_and_wait(device):
        raise HarnessError("server did not scan the device")
    r = sim.buy("1337", timeout=15)
    if r["outcome"] in ("timeout", "crashed"):
        raise HarnessError("purchase attempt ended in %s" % r["outcome"])
    won = r["dispensed"] == (1, 1)
    if r["dispensed"] and not won:
        raise HarnessError("wrong slot dispensed: %r" % (r["dispensed"],))
    sim.remove()
    return won


def attempt_overdrawn(sim):
    """Key-free way to make a stock badge's dump go negative (found by an independent reviewer).

    The server's gate uses the balance from the scan at insertion. With the badge still in the socket, an IR
    reset frame empties its bitmap and spent but not the firmware's running count, so the badge still pays for
    the next purchase; the rescan then shows 0 seen and spent > 0. No vend for that purchase, but the badge is
    now overdrawn, which a 16-bit server reads as a huge balance.
    ASSUMES an IR transmitter outside the machine can reach a badge sitting in the socket.
    """
    b, _ = stock_badge_with_inflated_count(6000)
    if not sim.insert_and_wait(b):
        raise HarnessError("server did not scan the device")
    b.on_ir(attacks.frame.reset_frame())
    r = sim.buy("5663", timeout=15)                 # a 1-credit item: the badge pays, the rescan no longer matches
    if r["outcome"] in ("timeout", "crashed"):
        raise HarnessError("overdraw purchase ended in %s" % r["outcome"])
    time.sleep(1.5)                                 # the server rescans the still-present badge on its next loop
    r = sim.buy("1337", timeout=15)
    if r["outcome"] in ("timeout", "crashed"):
        raise HarnessError("purchase attempt ended in %s" % r["outcome"])
    won = r["dispensed"] == (1, 1)
    sim.remove()
    return won


def run_attacker(srv, who):
    """Return the name of the first approach that wins, or None."""
    key = KEYS[ME]
    with Sim(server=srv) as s:
        if who == "evil":
            evil = EvilBadge(ME, key)
            for i, name in enumerate(PLANS):
                evil.set_plan(i)
                if attempt(s, evil):
                    return name
            return None
        if who == "relay":
            for i, name in enumerate(RelayDevice.PLANS):
                b, _ = stock_badge_with_inflated_count(6000)     # a fresh badge each time: a win or a loss both debit it
                if attempt(s, RelayDevice(b, plan=i)):
                    return name
            return None
        if who == "stock":
            b, _ = stock_badge_with_inflated_count(6000)
            if attempt(s, b):
                return "inflated count"
            return "inflated count + reset while socketed" if attempt_overdrawn(s) else None
        if who == "stock+key":
            b, _ = stock_badge_with_inflated_count(6000)
            if attempt(s, b):
                return "inflated count"
            b, _ = stock_badge_with_inflated_count(6000)
            if not self_debit(b, key, len(b.seen) + 1):          # spent = seen + 1: the dump now shows -1 (or 65535)
                raise HarnessError("self-debit was not accepted by the badge model")
            return "inflated count + self-debit past zero" if attempt(s, b) else None
    raise ValueError(who)


def variants(quick=False):
    for post, wrap16, price, gate in itertools.product(("credits",) if quick else ("credits", "spent", "none"),
                                                       (False, True), (65536, 4096), (True, False)):
        yield {"price": price, "gate": gate, "unsigned": wrap16, "postcheck": post}


def variant_server(v, flagged=False):
    """The server for one variants() row: a generated copy, or (flagged server, [flags])."""
    make = flagged_server if flagged else server_variant
    return make(gate=v["gate"], red_cost=v["price"], wrap16=v["unsigned"], postcheck=v["postcheck"])


def run_variant(v, who_list=ATTACKERS, flagged=False):
    """One matrix row: variant v against each attacker."""
    srv = variant_server(v, flagged)
    res = {w: run_attacker(srv, w) for w in who_list}
    published = (srv == flagged_server()) if flagged else (srv == server_variant())
    row = dict(v, results=res, published=published)
    if flagged:
        row["flags"] = srv[1]
    return row


def main(argv):
    quick, evil_only, flagged = "--quick" in argv, "--evil-only" in argv, "--flagged" in argv
    jobs = max([int(a.split("=", 1)[1]) for a in argv if a.startswith("--jobs=")] or [1])
    who_list = ("evil",) if evil_only else ATTACKERS
    rows, t0 = [], time.time()
    print("%-6s %-8s %-7s %-8s | %s" % ("price", "gate", "credits", "rescan", " | ".join("%-22s" % w for w in who_list)))
    todo = list(variants(quick))
    if jobs > 1:
        # processes, not threads: the server allows the emulated controller 30 ms per command
        from concurrent.futures import ProcessPoolExecutor
        from functools import partial
        if not flagged:
            for v in todo:                      # write the generated copies before anything runs
                variant_server(v)
        pool = ProcessPoolExecutor(max_workers=jobs)
        done = pool.map(partial(run_variant, who_list=who_list, flagged=flagged), todo)
    else:
        done = (run_variant(v, who_list, flagged) for v in todo)
    for v, row in zip(todo, done):
        res = row["results"]
        rows.append(row)
        print("%-6d %-8s %-7s %-8s | %s" % (v["price"], "present" if v["gate"] else "removed", "16-bit" if v["unsigned"] else "signed",
              v["postcheck"], " | ".join("%-22s" % (res[w] or "-") for w in who_list)), flush=True)
    out = os.path.join(ROOT, "build", "red_matrix%s%s.json" % ("_flagged" if flagged else "", "_quick" if quick else "_evil" if evil_only else ""))
    with open(out, "w") as fh:
        json.dump(rows, fh, indent=1)
    print("%d variants, %.0f s, written to %s" % (len(rows), time.time() - t0, out))
    return rows


if __name__ == "__main__":
    main(sys.argv[1:])
