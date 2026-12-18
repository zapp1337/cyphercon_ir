#!/usr/bin/env python3
"""timing: byte-level IR timing of a real badge through a HackIR.

Every received byte is timestamped as it arrives (polling, not 50 ms reads). The HackIR forwards each IR byte
to the host as soon as its stop bit is in, and the host side (4800 baud) is faster than the IR side (3000), so
arrival times track the air with a constant lag of about one host byte time (2.1 ms).

    timing.py --n 30                  # 30 dump requests
    timing.py --n 10 --spend          # 10 zero-credit spends (dump, then spend; key from the key file)

Reported per exchange:
  gap_ms     last byte of our echo -> first byte of the reply, minus one IR byte time (3.33 ms): the badge's
             pre-reply delay as seen on air (PROTOCOL.md 2.3 says about 25 ms)
  air_ms     first -> last byte of the reply, plus one byte time: the reply's air time (PROTOCOL.md 2.2)
  echo_ms    write -> last echo byte: host + bridge + air time of our own frame
"""
import argparse
import json
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from proto import frame, speck  # noqa: E402
from proto.dump import Dump, spend_request_plain  # noqa: E402
import badgectl  # noqa: E402

IR_BYTE = 10 / 3000.0


class ByteClock:
    def __init__(self, port, log):
        import serial
        self.ser = serial.Serial(port, 4800, timeout=0)
        self.ser.reset_input_buffer()
        self.log = log

    def send(self, raw):
        t = time.perf_counter()
        self.ser.write(raw)
        self.log.write("TX %.6f %s\n" % (time.time(), raw.hex()))
        return t

    def collect(self, seconds, quiet=0.15):
        """[(perf_counter, byte)] until `seconds` pass or `quiet` s of silence after the first byte."""
        out, end, last = [], time.perf_counter() + seconds, None
        while True:
            now = time.perf_counter()
            if now > end or (last is not None and now - last > quiet):
                break
            n = self.ser.in_waiting
            if n:
                data = self.ser.read(n)
                now = time.perf_counter()
                out += [(now, b) for b in data]
                last = now
            else:
                time.sleep(0.0003)
        if out:
            self.log.write("RXB %.6f %s\n" % (time.time(), bytes(b for _, b in out).hex()))
        return out


def split_reply(sent, got):
    """Index in `got` where the echo of `sent` ends, or None."""
    data = bytes(b for _, b in got)
    i = data.find(sent)
    return None if i < 0 else i + len(sent)


def measure(clock, raw, want_len):
    """One exchange. Classifies the echo (clean / damaged / none) and the reply (ok / bad checksum / none)."""
    t0 = clock.send(raw)
    t_wall = time.time()
    got = clock.collect(1.5)
    data_all = bytes(b for _, b in got)
    e = split_reply(raw, got)
    res = {"t": t_wall}
    if e is None:
        res["echo"] = "damaged" if len(data_all) >= len(raw) else "none"
        res["echo_bytes"] = data_all[:len(raw)].hex()
        e = min(len(raw), len(got))             # assume the echo slot, look for a reply after it
    else:
        res["echo"] = "clean"
        res["echo_ms"] = (got[e - 1][0] - t0) * 1000
    rest = got[e:]
    data = bytes(b for _, b in rest)
    j = data.find(b"Smash?")
    if j < 0 or len(data) < j + want_len:
        res.update(ok=False, why="no reply")
        return res
    reply = data[j:j + want_len]
    first, last = rest[j][0], rest[j + want_len - 1][0]
    res.update(reply=reply, air_ms=(last - first + IR_BYTE) * 1000, checksum_ok=sum(reply) & 0xFF == 0)
    if res["echo"] == "clean":
        res["gap_ms"] = (first - got[e - 1][0] - IR_BYTE) * 1000
    res["ok"] = res["checksum_ok"]
    res["why"] = "" if res["ok"] else "reply checksum bad"
    return res


def flips(good, other):
    """Bytes of `other` that differ from `good`, ignoring the once (data 132-133, frame 142-143) and the frame
    checksum (144): [(frame offset, good byte, other byte)]."""
    return [(i, a, b) for i, (a, b) in enumerate(zip(good, other)) if a != b and i not in (142, 143, 144)]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="tigard", help="tigard, c9 or a device path")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--spend", action="store_true", help="measure zero-credit spends instead of dumps")
    ap.add_argument("--spacing", type=float, default=0.6)
    a = ap.parse_args(argv)
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    stamp = os.path.join(HERE, "runs", time.strftime("%Y-%m-%d_%H%M%S") + "_timing%s" % ("_spend" if a.spend else ""))
    log = open(stamp + ".log", "a")
    from transport import open_bridge
    clock = ByteClock(open_bridge(a.port), log)
    keys = badgectl.load_keys(badgectl.DEFAULT_KEYFILE)
    req = frame.Frame(0, frame.T_DUMP_REQ, frame.VENDO_ID).encode()
    rows, misses, damaged, flipped, sub = [], 0, [], 0, {}
    last_good = None
    t_start = time.time()
    for i in range(a.n):
        time.sleep(a.spacing)
        r = measure(clock, req, 145)
        if r["echo"] != "clean":
            damaged.append((r["t"] - t_start, r["echo"], r.get("echo_bytes", "")))
        if a.spend and r.get("ok"):
            f = frame.decode(r["reply"])
            d = Dump.decode(f.data)
            plain = spend_request_plain(f.badge_id, d.once, 0, b"\x01\x02\x03")
            t3 = frame.Frame(0, frame.T_SPEND, frame.VENDO_ID, speck.encrypt(keys[f.badge_id], plain)).encode()
            time.sleep(0.3)
            r = measure(clock, t3, 21)
        elif r.get("reply") and len(r["reply"]) == 145:
            if last_good is not None:
                fl = flips(last_good, r["reply"])
                fl = [x for x in fl if not (10 <= x[0] <= 32 or 138 <= x[0] <= 141)]   # timers, food, poop, state drift
                if fl:
                    flipped += 1
                    for _, g, o in fl:
                        sub["%02x->%02x" % (g, o)] = sub.get("%02x->%02x" % (g, o), 0) + 1
                    r["flips"] = fl
            if r["ok"] and not r.get("flips"):
                last_good = r["reply"]
        if r.get("ok"):
            rows.append(r)
        else:
            misses += 1
        print("%3d %6.1fs echo %-7s %s%s" % (i, r["t"] - t_start, r["echo"],
              ("gap %6.2f ms  air %6.1f ms" % (r["gap_ms"], r["air_ms"])) if r.get("gap_ms") is not None and r.get("ok") else r.get("why", ""),
              ("  flips %s" % ["@%d %02x->%02x" % x for x in r["flips"]]) if r.get("flips") else ""))
    for k in ("gap_ms", "air_ms", "echo_ms"):
        v = [r[k] for r in rows if r.get(k) is not None]
        if v:
            print("%-8s n=%d min %.2f median %.2f max %.2f" % (k, len(v), min(v), statistics.median(v), max(v)))
    print("answered with a valid checksum: %d/%d" % (a.n - misses, a.n))
    print("echo damaged or missing: %d at %s" % (len(damaged), ["%.1fs" % t for t, _, _ in damaged]))
    print("dumps with flipped bytes vs the previous good dump: %d (substitutions %s)" % (flipped, sub))
    every = [{k: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for k, v in r.items()} for r in rows]
    json.dump({"exchanges": every, "missed": misses, "damaged_echo": damaged, "dumps_with_flips": flipped,
               "substitutions": sub}, open(stamp + ".json", "w"), indent=1)
    print("per-exchange results: %s.json" % os.path.relpath(stamp, HERE))

if __name__ == "__main__":
    main()
