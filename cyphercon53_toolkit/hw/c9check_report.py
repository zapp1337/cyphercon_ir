"""Judge c9check runs: split the badge's console log into one block per packet the badge decoded, find the block
for the packet we sent (same get_checksum as the vector), compare it with the vector's firmware_log, and compare
the relays heard on IR with the vector's relay wire.

Usage (from analysis/): python3 hw/c9check_report.py hw/runs/*_c9check.json
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from c9check import decode_packets  # noqa: E402

VEC = {r["id"]: r for r in json.load(open(os.path.join(HERE, "..", "spec_c9", "vectors", "c9_vectors.json")))["rx_vectors"]}
OWN_TX = ("write_tx", "tally_tx_checksum")
NOT_COMPARED = ("adding inbox entry", "adding relay entry", "wrote page or broadcast", "inbox")


def blocks(lines):
    """Split into decode blocks. A block starts at a get_body_length line that is followed by get_checksum or by
    check_checksum (the too-long path); own-transmission lines are dropped."""
    out, cur = [], None
    ls = [l for l in lines if not any(k in l for k in OWN_TX)]
    for i, l in enumerate(ls):
        nxt = ls[i + 1] if i + 1 < len(ls) else ""
        starts = l.startswith("network: get_body_length") and (nxt.startswith("network: get_checksum")
                                                                or nxt.startswith("network: check_checksum"))
        if starts and (cur is None or any("check_checksum" in x for x in cur)):
            cur = []
            out.append(cur)
        if cur is not None:
            cur.append(l)
    return out


def summary(block):
    g = lambda key: next((l.split(key, 1)[1].strip() for l in block if key in l), None)  # noqa: E731
    echo = None
    for i, l in enumerate(block):
        if l.strip() == "echo match?" and i + 1 < len(block):
            echo = block[i + 1].strip() == "True"
    return {"checksum": g("get_checksum:"), "ok": g("check_checksum:"), "own_tx_dropped": echo,
            "handled": next((l for l in block if "handle |" in l), None)}


def judge(case, res):
    vid = case.split("#")[0].replace("dup", "")
    v = VEC[vid]
    want = [l for l in v["firmware_log"] if not any(k in l for k in NOT_COMPARED)]
    want_ck = next((l.split(":", 2)[2].strip() for l in v["firmware_log"] if "get_checksum" in l), None)
    bl = blocks(res["badge_log"])
    mine = [b for b in bl if summary(b)["checksum"] == want_ck] if want_ck else []
    if not v["firmware_log"]:
        verdict = "MATCH" if not bl or all(summary(b)["checksum"] != None and summary(b)["own_tx_dropped"] for b in bl) else "CHECK"
        if bl and not all(summary(b)["own_tx_dropped"] for b in bl):
            verdict = "DIFF"
        return verdict, "vector: nothing decoded; badge blocks: %s" % [summary(b) for b in bl]
    if not mine:
        if not want_ck:          # too-long path has no get_checksum line
            mine = [b for b in bl if b and b[0] == want[0] and "check_checksum: False" in " ".join(b)]
        if not mine:
            return "LOST", "no decode block with checksum %s (blocks: %s)" % (want_ck, [summary(b) for b in bl])
    b = mine[0]
    cmp_b = [l for l in b if (l.startswith("network:") or "ghosts" in l) and not any(k in l for k in NOT_COMPARED)]
    if cmp_b[:len(want)] == want:
        extra = summary(b)
        return "MATCH", "first decode block = vector log (%d lines); own_tx_dropped=%s" % (len(want), extra["own_tx_dropped"])
    s = summary(b)
    if s["own_tx_dropped"] and cmp_b == want[:len(cmp_b)]:
        return "OWN-TX", "identical to the badge's last transmission: dropped by tx_buffer_match (spec rule)"
    return "DIFF", "want %s got %s" % (want, cmp_b)


def main(paths):
    for p in paths:
        d = json.load(open(p))
        print("==", os.path.basename(p))
        if "baseline" in d:
            print("  baseline %.0f s: IR bytes %d, packets %d" % (d["baseline"]["seconds"], d["baseline"]["ir_bytes"],
                                                                   len(d["baseline"]["ir_packets"])))
        stream = b"".join(bytes.fromhex(h) for _, h in d["ir_timeline"])
        heard = {}
        for _, pk in decode_packets(stream):
            heard[pk["wire"]] = heard.get(pk["wire"], 0) + 1
        sent = {}           # copies we transmitted ourselves (a relay is byte-identical to the original)
        for c in d["cases"]:
            w = VEC[c["case"].split("#")[0].replace("dup", "")]["stream_hex"]
            sent[w] = sent.get(w, 0) + c["attempts"]
        for c in d["cases"]:
            verdict, why = judge(c["case"], c)
            v = VEC[c["case"].split("#")[0].replace("dup", "")]
            rel = v.get("relay_after_4_queue_steps_wire_hex") or []
            rtxt = ""
            if rel:
                extra = min(heard.get(w, 0) - sent.get(w, 0) for w in rel)
                rtxt = " relay=" + ("identical x%d" % extra if extra > 0 else "NOT-HEARD")
            print("  %-12s tries=%d %-6s%-20s %s" % (c["case"], c["attempts"], verdict, rtxt, why[:110]))


if __name__ == "__main__":
    main(sys.argv[1:])
