"""Run the clean-room implementation against spec_c9/vectors/c9_vectors.json.

usage: python3 run_vectors.py [path/to/c9_vectors.json]
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c9_cleanroom as c9  # noqa: E402

DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "c9_vectors.json")
PATH = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
V = json.load(open(PATH))

RESULTS = {}   # group -> [passed, failed]
FAILS = []


def record(group, vid, ok, diffs):
    RESULTS.setdefault(group, [0, 0])
    RESULTS[group][0 if ok else 1] += 1
    if not ok:
        FAILS.append((group, vid, diffs))


def cmp(diffs, key, expected, got):
    if expected != got:
        diffs.append({"key": key, "expected": expected, "got": got})


# ---------------------------------------------------------------- link
def run_link():
    L = V["link"]
    d = []
    cmp(d, "uart0_constructor.uart", L["uart0_constructor"]["uart"], c9.LINK["uart"])
    cmp(d, "uart0_constructor.baudrate", L["uart0_constructor"]["baudrate"], c9.LINK["baudrate"])
    cmp(d, "uart0_constructor.tx_pin", L["uart0_constructor"]["tx_pin"], c9.LINK["tx_pin"])
    cmp(d, "uart0_constructor.rx_pin", L["uart0_constructor"]["rx_pin"], c9.LINK["rx_pin"])
    cs = L["carrier_state_machine"]
    cmp(d, "carrier_state_machine.freq_hz", cs["freq_hz"], c9.LINK["carrier_sm_freq_hz"])
    cmp(d, "carrier_state_machine.set_base_pin", cs["set_base_pin"], c9.LINK["carrier_set_base_pin"])
    cmp(d, "carrier_state_machine.jmp_pin", cs["jmp_pin"], c9.LINK["carrier_jmp_pin"])
    cmp(d, "carrier_state_machine.in_base_pin", cs["in_base_pin"], c9.LINK["carrier_in_base_pin"])
    cd = L["carrier_derived"]
    cmp(d, "carrier_derived.carrier_hz", cd["carrier_hz"], c9.LINK["carrier_hz"])
    cmp(d, "carrier_derived.clocks", cd["clocks_per_carrier_period_while_jmp_pin_low"], c9.LINK["carrier_clocks_per_period"])
    cmp(d, "carrier_derived.high_clocks", cd["high_clocks"], c9.LINK["carrier_high_clocks"])
    cmp(d, "carrier_hz == freq/clocks", cd["carrier_hz"], c9.LINK["carrier_sm_freq_hz"] // c9.LINK["carrier_clocks_per_period"])
    cmp(d, "boot_transmits_nothing", L["boot_transmits_nothing"], c9.LINK["boot_transmits_nothing"])
    record("link", "link", not d, d)


# ---------------------------------------------------------------- tx vectors
def run_tx():
    for v in V["tx_vectors"]:
        d = []
        body = bytes.fromhex(v["body"])
        cmp(d, "body_length", v["body_length"], len(body))
        cmp(d, "checksum", v["checksum"], c9.checksum(v["event_id"], v["to_index"], v["from_index"], body))
        buf = c9.build_tx_buffer(v["event_id"], v["to_index"], v["from_index"], body)
        cmp(d, "tx_buffer_hex", v["tx_buffer_hex"], buf.hex())
        wire = c9.build_wire(v["event_id"], v["to_index"], v["from_index"], body)
        cmp(d, "wire_hex", v["wire_hex"], wire.hex())
        cmp(d, "wire_length", v["wire_length"], len(wire))
        cmp(d, "uart_writes", v["uart_writes"], len(wire) * c9.LINK["writes_per_byte"])
        cmp(d, "uart_flushes", v["uart_flushes"], len(wire) * c9.LINK["flush_per_byte"])
        cmp(d, "wire_is_tx_buffer_reversed", v["wire_is_tx_buffer_reversed"], wire == buf[::-1])
        # badge-level write_packet into a 48-byte tx_buffer must give the same bytes
        b = c9.Badge(400, "TEST ALIAS 1")
        b.write_packet(v["event_id"], v["to_index"], v["from_index"], body)
        cmp(d, "Badge.write_packet tx_buffer", v["tx_buffer_hex"], bytes(b.tx_buffer[:15 + len(body)]).hex())
        dec = c9.decode_wire(bytes.fromhex(v["wire_hex"]))
        cmp(d, "decoded_by_firmware_receiver", v["decoded_by_firmware_receiver"], dec)
        record("tx_vectors", v["id"], not d, d)


# ---------------------------------------------------------------- tx flows
def run_flows():
    for f in V["tx_flows"]:
        d = []
        exp_dec = f["decoded_by_firmware_receiver"]
        # inputs are not given in the vector: take alias/text/to from the decoded packet
        first = exp_dec[0]
        body = bytes.fromhex(first["body"])
        alias, text = body[0:16], body[16:32]
        s = f["sender_serial"]
        b = c9.Badge(s, alias)
        fid = f["id"]
        if fid == "flow-001":
            b.tx_page(first["to_index"], s, alias, text)
        elif fid == "flow-002":
            b.tx_page(0, s, alias, text)
        elif fid == "flow-003":
            b.tx_broadcast(0, s, alias, text)
        elif fid == "flow-004":
            b.announce()
        elif fid in ("flow-005", "flow-006"):
            b.compose_send(first["to_index"] if fid == "flow-005" else 0, text)
            b.queue_step()
        elif fid == "flow-007":
            b.compose_send(first["to_index"], text)
            for _ in range(5):
                b.queue_step()
        got = [w.hex() for w in b.transmitted]
        cmp(d, "packets_wire_hex", f["packets_wire_hex"], got)
        cmp(d, "decoded_by_firmware_receiver", exp_dec,
            [c9.decode_wire(bytes.fromhex(w)) for w in f["packets_wire_hex"]])
        record("tx_flows", fid, not d, d)


# ---------------------------------------------------------------- rx vectors
PAGE_ALIAS1 = c9.pad("TEST ALIAS 1")


def text16(s):
    return c9.pad(s, fill=0x00)


def page_me():
    return c9.build_wire(3, 300, 400, PAGE_ALIAS1 + text16("TEST MSG 1"))


def page_other():
    return c9.build_wire(3, 500, 400, PAGE_ALIAS1 + text16("TEST MSG 1"))


def receive_batch(b, wire):
    b.network_step(wire)


PREP_FAILS = []


def apply_prep(b, v):
    """prep: null or a list of actions (vectors conventions.prep_actions, README section 4)."""
    p = v["prep"]
    if p is None:
        return
    gvars = {}   # firmware globals set by 'set' actions (mode, compose_contact, compose_text)
    for a in p:
        before = len(b.transmitted)
        k = a["action"]
        if k == "receive":
            data = bytes.fromhex(a["stream_hex"])
            for ch in ([data] if a["delivery"] == "batch" else [bytes([x]) for x in data]):
                b.network_step(ch)
        elif k == "set":
            val = a["value"]
            val = bytes.fromhex(val["hex"]) if isinstance(val, dict) else val
            if a["variable"] == "queue_pointer":
                b.queue_pointer = val
            else:
                gvars[a["variable"]] = val
        elif k == "red_button":
            if gvars.get("mode", 0) == 0:
                b.announce()
            elif gvars["mode"] == 4:
                b.compose_send(gvars["compose_contact"], gvars["compose_text"])
                gvars["mode"] = 0
            else:
                raise RuntimeError("red_button in mode %r" % gvars["mode"])
        elif k == "queue_step":
            for _ in range(a["calls"]):
                b.queue_step()
        elif k == "call":
            g = a["args"]
            getattr(b, a["function"])(g["to_index"], g["from_index"], bytes.fromhex(g["alias_hex"]), bytes.fromhex(g["text_hex"]))
        else:
            raise RuntimeError("unknown prep action %r in %s" % (k, v["id"]))
        got = [w.hex() for w in b.transmitted[before:]]
        if got != a["transmits_wire_hex"]:
            PREP_FAILS.append((v["id"], k, a["transmits_wire_hex"], got))
    # prep effects are not part of the measured run
    b.calls = []
    b.sleep = 0.0
    b.transmitted = []


def run_rx_one(v):
    b = c9.Badge(v["receiver_serial"], "TEST ALIAS 0")
    apply_prep(b, v)
    stream = bytes.fromhex(v["stream_hex"])
    chunks = [stream] if v["delivery"] == "batch" else [bytes([x]) for x in stream]
    calls = 0
    misses = 0
    hits = []
    handled = []
    for ch in chunks:
        if b.stopped:
            break
        r = b.network_step(ch)
        calls += 1
        if r == "miss":
            misses += 1
        elif isinstance(r, dict):
            h = {k: r[k] for k in ("syncword", "checksum_and_length", "matches_own_tx_buffer", "verdict") if k in r}
            hits.append(h)
            if "packet" in r:
                p = r["packet"]
                handled.append({"event_id": p["event_id"], "to_index": p["to_index"], "from_index": p["from_index"],
                                "body_length": p["body_length"], "body": p["body"].hex()})
    got = {
        "network_step_calls": calls,
        "syncword_misses": misses,
        "syncword_hits": hits,
        "handled": handled,
        "handler_calls": list(b.calls),
        "exception": None if b.crash is None else {"type": b.crash.etype, "raised_at": b.crash.raised_at},
        "badge_stops": b.stopped,
        "blocking_sleep_s": round(b.sleep, 6),
        "state_after": b.snapshot(),
    }
    if "relay_after_4_queue_steps_wire_hex" in v:
        b.transmitted = []
        for _ in range(4):
            b.queue_step()
        got["relay_after_4_queue_steps_wire_hex"] = [w.hex() for w in b.transmitted]
        got["relay_decoded_by_firmware_receiver"] = [c9.decode_wire(w) for w in b.transmitted]
    return got


def run_rx():
    for v in V["rx_vectors"]:
        got = run_rx_one(v)
        # receiver level
        d = []
        cmp(d, "network_step_calls", v["network_step_calls"], got["network_step_calls"])
        cmp(d, "syncword_misses", v["syncword_misses"], got["syncword_misses"])
        cmp(d, "syncword_hits", v["syncword_hits"], got["syncword_hits"])
        cmp(d, "handled", v["handled"], got["handled"])
        record("rx_vectors/receiver", v["id"], not d, d)
        # independent sniffer (bytewise, no own-tx filter): handled packets must be what it accepts
        if v["delivery"] == "bytewise" and not v["badge_stops"]:
            sd = []
            sn = c9.Sniffer()
            acc = [r for r in sn.feed(bytes.fromhex(v["stream_hex"])) if r["checksum_and_length"]]
            acc = [{k: r[k] for k in ("event_id", "to_index", "from_index", "body_length", "body")} for r in acc]
            cmp(sd, "sniffer accepted == handled", v["handled"], acc)
            record("rx_vectors/sniffer_bytewise", v["id"], not sd, sd)
        if "full_badge" in v["levels"]:
            d = []
            for k in ("handler_calls", "badge_stops", "blocking_sleep_s", "state_after"):
                if k == "state_after":
                    for sk in v["state_after"]:
                        cmp(d, "state_after." + sk, v["state_after"][sk], got["state_after"].get(sk))
                else:
                    cmp(d, k, v[k], got[k])
            ex = v["exception"]
            cmp(d, "exception", None if ex is None else {"type": ex["type"], "raised_at": ex["raised_at"]}, got["exception"])
            if "relay_after_4_queue_steps_wire_hex" in v:
                cmp(d, "relay_after_4_queue_steps_wire_hex", v["relay_after_4_queue_steps_wire_hex"],
                    got["relay_after_4_queue_steps_wire_hex"])
                cmp(d, "relay_decoded_by_firmware_receiver", v["relay_decoded_by_firmware_receiver"],
                    got["relay_decoded_by_firmware_receiver"])
            record("rx_vectors/full_badge", v["id"], not d, d)
        else:
            # receiver-only vectors: state must still be untouched (informational group)
            d = []
            for sk in v["state_after"]:
                cmp(d, "state_after." + sk, v["state_after"][sk], got["state_after"].get(sk))
            record("rx_vectors/receiver_only_state", v["id"], not d, d)


def main():
    # self-check: prep packets built here equal the vectors' own streams
    by = {v["id"]: v for v in V["rx_vectors"]}
    assert page_me().hex() == by["rx-001"]["stream_hex"], "page_me != rx-001 stream"
    assert page_other().hex() == by["rx-003"]["stream_hex"], "page_other != rx-003 stream"
    run_link()
    run_tx()
    run_flows()
    run_rx()
    # prep actions' transmits_wire_hex (an output of each action) must match too
    failed_prep = {f[0] for f in PREP_FAILS}
    for v in V["rx_vectors"]:
        if v["prep"] is not None:
            record("rx_vectors/prep_transmits", v["id"], v["id"] not in failed_prep,
                   [{"key": "prep[%s].transmits_wire_hex" % f[1], "expected": f[2], "got": f[3]} for f in PREP_FAILS if f[0] == v["id"]])
    print("GROUP RESULTS (passed/failed)")
    for g, (p, f) in RESULTS.items():
        print("  %-32s %3d passed %3d failed" % (g, p, f))
    if FAILS:
        print("\nFAILURES")
        for g, vid, diffs in FAILS:
            for x in diffs:
                print("  [%s] %s %s\n     expected: %s\n     got:      %s" % (g, vid, x["key"], json.dumps(x["expected"]), json.dumps(x["got"])))
    total_fail = sum(f for _, f in RESULTS.values())
    print("\nTOTAL: %d checks groups-items passed, %d failed" % (sum(p for p, _ in RESULTS.values()), total_fail))
    return 1 if total_fail else 0


if __name__ == "__main__":
    sys.exit(main())
