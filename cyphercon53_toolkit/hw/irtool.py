#!/usr/bin/env python3
"""irtool: the designers' IR test tool (perl/Cyphercon_2020_test.pl) on a HackIR bridge, in Python.

The menu and the decoding live in ../portable/debugtool.py (no I/O, ports to the badge apps); this file is the
PC host: serial port, keyboard, printing, logging.

    irtool.py                              # interactive: single keys as in the Perl tool, ? for the list, x quits
    irtool.py --keys "z r C r"             # scripted: send these keys in order, print what comes back
    irtool.py --keys "r" --retries 3       # re-send a request that got no reply (dump, spend, food)
    irtool.py --list                       # the menu with each key's risk

Differences from the Perl, all deliberate:
  * frames always carry a correct checksum (the Perl sends no valid byte when it computes 256, PROTOCOL.md D27);
  * keys that use the last dump (t v w y A B C D) refuse until a dump has been seen (the Perl sends empty id bytes);
  * v (uber) needs --allow-uber and refuses a badge whose last dump already shows uber (a second uber frame hangs it);
  * our own echo is shown as one line, not decoded;
  * the transport waits 0.25 s after the badge's last frame before sending (measured; see transport.py).
Every byte in and out is logged with a timestamp to hw/runs/ unless --log is given.
"""
import argparse
import os
import select
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "portable"))
sys.path.insert(0, HERE)

import cyphercon53 as cc  # noqa: E402
import debugtool as dt  # noqa: E402

DEFAULT_KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
EXPECT = {"r": cc.T_DUMP, "s": cc.T_DUMP, "C": cc.T_CONFIRM, "D": cc.T_CONFIRM, "A": cc.T_FOOD_OK, "B": cc.T_FOOD_OK}


class Tool:
    def __init__(self, tr, tool, out=print):
        self.tr, self.tool, self.out = tr, tool, out
        self.parser = cc.Parser()

    def poll(self, seconds, want=None):
        """Read for up to `seconds`, print every frame; return True as soon as a frame of type `want` arrives."""
        end = time.time() + seconds
        while time.time() < end:
            _, raw = self.tr.read(0.05)
            for f in self.parser.feed(raw):
                if f[8:10] == b"\x02\xff" and f[7] in (cc.T_PING, cc.T_DUMP_REQ, cc.T_SPEND, cc.T_HYRON, cc.T_QUEST_START,
                                                     cc.T_FOOD_REQ, cc.T_CLEAR_EGG, cc.T_UBER, cc.T_QUEST_DONE) \
                        or f in self.tr_sent():
                    self.out("  (echo) %s" % f.hex())
                    continue
                self.out("")
                self.out("\n".join(self.tool.describe(f)))
                if want is not None and f[7] == want:
                    return True
        return False

    def tr_sent(self):
        return getattr(self.tr, "recent_tx", [])

    def key(self, k, wait=1.5, retries=0):
        if k == "?":
            self.out("\n".join(self.tool.help()))
            return True
        try:
            frames = self.tool.press(k)
        except KeyError:
            self.out("no such key %r" % k)
            return False
        except (dt.NeedDump, dt.Refused) as e:
            self.out("refused: %s" % e)
            return False
        label = dt.BY_KEY[k][1]
        want = EXPECT.get(k)
        for attempt in range(retries + 1):
            self.out("\nsending %s: %s%s" % (k, label, "" if attempt == 0 else "  (retry %d)" % attempt))
            for raw in frames:
                self.tr_sent().append(bytes(raw))
                del self.tr_sent()[:-8]
                self.tr.send(raw)
            got = self.poll(wait, want)
            if want is None or got:
                return True
            if k in "CD":
                self.out("  no confirm. Not retried: if the badge accepted it and the reply was lost, its once is now "
                         "00:~onceL and a resend would be refused. Press r for a fresh dump.")
                return False
            self.out("  no reply")
        return False


def raw_keys():
    """Single keypresses from the terminal without Enter; restores the terminal on exit."""
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    try:
        while True:
            r, _, _ = select.select([sys.stdin], [], [], 0.05)
            yield sys.stdin.read(1) if r else None
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="auto", help="bridge: tigard, c9, auto (default: Tigard, else C9) or a device path")
    ap.add_argument("--baud", type=int, default=4800)
    ap.add_argument("--keyfile", default=DEFAULT_KEYFILE)
    ap.add_argument("--keys", help="scripted: space-separated keys to send in order (e.g. \"z r C r\")")
    ap.add_argument("--wait", type=float, default=1.5, help="seconds to listen after each scripted key")
    ap.add_argument("--retries", type=int, default=2, help="re-sends of r/s/A/B when nothing answers")
    ap.add_argument("--guard", type=float, default=0.25, help="seconds of quiet after the badge's last frame before sending")
    ap.add_argument("--allow-uber", action="store_true", help="enable key v (uber). A second uber frame hangs a badge")
    ap.add_argument("--log", help="log file (default hw/runs/<time>_irtool.log)")
    ap.add_argument("--list", action="store_true", help="print the menu and exit")
    a = ap.parse_args(argv)

    allow = (dt.SAFE, dt.STATE, dt.DEBIT, dt.WIPE) + ((dt.HANG,) if a.allow_uber else ())
    keys = cc.load_keys(open(a.keyfile).read()) if os.path.exists(a.keyfile) else {}
    tool = dt.DebugTool(keys, allow=allow)
    if a.list:
        print("\n".join(tool.help()))
        return 0

    from transport import SerialTransport, open_bridge
    port = open_bridge(a.port)
    if not port:
        raise SystemExit("no HackIR port found; pass --port")
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    log_path = a.log or os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_irtool.log")
    log = open(log_path, "a")
    tr = SerialTransport(port, a.baud, transmit=True, log=log, guard=a.guard)
    tr.recent_tx = []
    t = Tool(tr, tool)
    print("irtool on %s, log %s" % (port, os.path.relpath(log_path)))
    try:
        if a.keys is not None:
            ok = True
            for k in a.keys.split():
                log.write("KEY %.3f %s\n" % (time.time(), k))
                ok = t.key(k, a.wait, a.retries) and ok
            return 0 if ok else 1
        print("\n".join(tool.help()))
        print("init done")
        for k in raw_keys():
            if k is None:
                t.poll(0.05)
                continue
            if k == "x":
                print("got x exiting")
                return 0
            if k in ("\r", "\n"):
                print()
                continue
            log.write("KEY %.3f %s\n" % (time.time(), k))
            t.key(k, a.wait, 0)
    except KeyboardInterrupt:
        return 0
    finally:
        tr.close()
        log.close()


if __name__ == "__main__":
    sys.exit(main())
