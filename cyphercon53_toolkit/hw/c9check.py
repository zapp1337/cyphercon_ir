"""Check spec_c9 against a real Cyphercon 9 badge.

Transmitter: Tigard + HackIR (the only IR transmitter used). It sends receive vectors from
spec_c9/vectors/c9_vectors.json to the badge exactly as the spec gives them (stream_hex, wire order).
Observers, both passive:
  - the badge's USB console: the firmware prints its own "network:" debug lines (DEBUG = True in stock and in
    the patched fork). The port is opened read-only: nothing is ever written to it (a byte there would reach
    the MicroPython REPL).
  - the HackIR receiver: our own echo, and the badge's relays (decoded as C9 packets, compared with the vector's
    relay_after_4_queue_steps_wire_hex).
Only lines starting with "network:" are kept from the console, and only for the synthetic ids the vectors use.

Usage (from analysis/):  hw/.venv/bin/python3 hw/c9check.py [--cases rx-017,rx-003] [--baseline 10]
"""
import argparse
import json
import os
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "spec_c9", "vectors", "c9_vectors.json")

# Order matters: cases that leave nothing behind first; relay-producing cases last (relays repeat forever,
# about every 16 main-loop passes, and keep the IR busy until the badge reboots).
DEFAULT = ("rx-017 rx-019 rx-021 rx-023 rx-025 rx-033 rx-040 rx-045 rx-036 rx-038 "
           "rx-029 rx-003 rx-003dup rx-007 rx-015 rx-064 rx-027 rx-005").split()

# Lines whose value depends on the receiving badge (not on the packet): never compared.
RECEIVER_DEPENDENT = ("adding inbox entry", "adding relay entry", "wrote page or broadcast", "relay entry",
                      "inbox", "echo", "write_tx", "tally_tx_checksum")
# Debug lines without the "network:" prefix that carry no buffer contents; kept with the network lines.
KEEP = ("ghosts are not real", "echo match?", "tx buffer match check:", "True", "False", "pre check packet rx:")


def kept(s):
    return s.startswith("network:") or s.strip() in KEEP


class Reader(threading.Thread):
    def __init__(self, ser, lines):
        super().__init__(daemon=True)
        self.ser, self.lines = ser, lines
        self.items = []          # (time, bytes) for raw, (time, str) for lines
        self.lock = threading.Lock()
        self.stop = False

    def run(self):
        buf = b""
        while not self.stop:
            chunk = self.ser.read(256)
            if not chunk:
                continue
            t = time.time()
            if not self.lines:
                with self.lock:
                    self.items.append((t, chunk))
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                s = line.decode("latin-1").rstrip("\r")
                with self.lock:
                    self.items.append((t, s))

    def since(self, t0):
        with self.lock:
            return [it for it in self.items if it[0] >= t0]


def decode_packets(stream):
    """Find C9 packets in an IR byte stream (wire order). Returns list of (end_offset, dict)."""
    out = []
    i = stream.find(b"\x16\x16\x16\x16")
    while i >= 0:
        end = i + 4
        if i >= 11:
            ck = int.from_bytes(stream[i - 4:i], "little")
            n = int.from_bytes(stream[i - 6:i - 4], "little")
            ev = stream[i - 7]
            frm = int.from_bytes(stream[i - 9:i - 7], "little")
            to = int.from_bytes(stream[i - 11:i - 9], "little")
            start = i - 11 - n
            if n <= 32 and start >= 0:
                body = stream[start:i - 11][::-1]
                hdr = n.to_bytes(2, "big") + bytes([ev]) + frm.to_bytes(2, "big") + to.to_bytes(2, "big")
                ok = (sum(hdr) + sum(body)) == ck
                out.append((end, {"event": ev, "from": frm, "to": to, "len": n, "checksum_ok": ok,
                                  "wire": stream[start:end].hex()}))
        i = stream.find(b"\x16\x16\x16\x16", i + 1)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ir", default="/dev/cu.usbserial-TG1101910")
    ap.add_argument("--usb", default="/dev/cu.usbmodem20101")
    ap.add_argument("--cases", default=",".join(DEFAULT))
    ap.add_argument("--baseline", type=float, default=10.0, help="seconds of passive listening first")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to collect after each send")
    ap.add_argument("--relay-watch", type=float, default=20.0, help="seconds to watch IR after the last case")
    args = ap.parse_args()
    import serial   # pyserial; imported here so the packet decoder can be used without it

    vec = {r["id"]: r for r in json.load(open(VECTORS))["rx_vectors"]}
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    stamp = time.strftime("%Y-%m-%d_%H%M%S")
    logp = os.path.join(HERE, "runs", stamp + "_c9check.log")
    resp = os.path.join(HERE, "runs", stamp + "_c9check.json")
    log = open(logp, "w")

    ir = serial.Serial(args.ir, 4800, timeout=0.05)
    usb = serial.Serial(args.usb, 115200, timeout=0.05, dsrdtr=False, rtscts=False)
    ir.reset_input_buffer()
    usb.reset_input_buffer()
    irr, usbr = Reader(ir, False), Reader(usb, True)
    irr.start(), usbr.start()
    t_start = time.time()

    def ir_bytes(t0, t1=None):
        return b"".join(c for t, c in irr.since(t0) if t1 is None or t < t1)

    def net_lines(t0, t1=None):
        return [s for t, s in usbr.since(t0) if kept(s) and (t1 is None or t < t1)]

    def other_line_count(t0, t1=None):
        return sum(1 for t, s in usbr.since(t0) if not kept(s) and (t1 is None or t < t1))

    def wait_quiet(q=0.6, limit=15.0):
        end = time.time() + limit
        while time.time() < end:
            last = max([t for t, _ in irr.since(time.time() - q)] or [0])
            if last == 0:
                return True
            time.sleep(0.05)
        return False

    results = {"started": stamp, "ir_port": args.ir, "usb_port": args.usb, "cases": []}

    if args.baseline:
        print("baseline: %.0f s passive on both ports" % args.baseline)
        t0 = time.time()
        time.sleep(args.baseline)
        b = ir_bytes(t0)
        nl = net_lines(t0)
        results["baseline"] = {"seconds": args.baseline, "ir_bytes": len(b), "ir_packets": [p for _, p in decode_packets(b)],
                               "network_lines": nl, "other_console_lines": other_line_count(t0)}
        log.write("BASELINE ir=%s\nBASELINE net=%r other=%d\n" % (b.hex(), nl, other_line_count(t0)))
        print("  IR bytes %d, packets %d, network lines %d, other console lines %d"
              % (len(b), len(results["baseline"]["ir_packets"]), len(nl), other_line_count(t0)))

    for cid in args.cases.split(","):
        cid = cid.strip()
        base = cid.split("#")[0].replace("dup", "")
        r = vec[base]
        raw = bytes.fromhex(r["stream_hex"])
        quiet = wait_quiet()
        res = {"case": cid, "note": r["note"], "vector_delivery": r["delivery"], "quiet_before": quiet}
        for attempt in range(3):
            t0 = time.time()
            ir.write(raw)
            ir.flush()
            log.write("TX %.3f %s %s\n" % (t0, cid, raw.hex()))
            time.sleep(len(raw) * 10 / 3000.0 + 0.4)
            echo = ir_bytes(t0)
            echo_ok = raw in echo
            if echo_ok:
                break
            log.write("ECHO-BAD %.3f %s heard %s\n" % (time.time(), cid, echo.hex()))
            # a damaged copy reached the badge: let its log of it pass, then resend
            time.sleep(1.5)
            wait_quiet()
        res["attempts"] = attempt + 1
        res["echo_ok"] = echo_ok
        time.sleep(args.settle)
        t1 = time.time()
        got = net_lines(t0, t1)
        heard = ir_bytes(t0, t1)
        want = r["firmware_log"]
        cmp_want = [l for l in want if not any(k in l for k in RECEIVER_DEPENDENT)]
        cmp_got = [l for l in got if (l.startswith("network:") or "ghosts" in l)
                   and not any(k in l for k in RECEIVER_DEPENDENT)]
        res.update({"expected_log": want, "badge_log": got,
                    "packet_lines_match": cmp_got == cmp_want,
                    "ir_after": [p for _, p in decode_packets(heard)],
                    "expected_relay": r.get("relay_after_4_queue_steps_wire_hex"),
                    "expected_exception_stock": r["exception"]})
        for l in got:
            log.write("NET %s %s\n" % (cid, l))
        log.write("IR %s %s\n" % (cid, heard.hex()))
        log.flush()
        results["cases"].append(res)
        mark = "MATCH" if res["packet_lines_match"] else "DIFF"
        print("%-9s echo=%s tries=%d %s  (%d lines; vector %d)  %s"
              % (cid, "ok" if echo_ok else "BAD", res["attempts"], mark, len(got), len(want), r["note"][:70]))
        if not res["packet_lines_match"]:
            print("    want:", cmp_want)
            print("    got: ", cmp_got)

    print("watching IR for relays: %.0f s" % args.relay_watch)
    t0 = time.time()
    time.sleep(args.relay_watch)
    b = ir_bytes(t0)
    pk = decode_packets(b)
    stamps = [t for t, c in irr.since(t0)]
    results["relay_watch"] = {"seconds": args.relay_watch, "packets": [p for _, p in pk], "ir_hex": b.hex()}
    log.write("RELAYWATCH %s\n" % b.hex())
    for _, p in pk:
        print("  relay", p)

    # whole-run IR packet timeline for interval measurement
    allraw = irr.since(t_start)
    results["ir_timeline"] = [(round(t - t_start, 3), c.hex()) for t, c in allraw]
    results["network_lines_all"] = net_lines(t_start)
    irr.stop = usbr.stop = True
    time.sleep(0.1)
    json.dump(results, open(resp, "w"), indent=1)
    print("log:", logp)
    print("json:", resp)


if __name__ == "__main__":
    main()
