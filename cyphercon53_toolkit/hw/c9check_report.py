"""Judge c9check runs: split the badge's console log into one block per packet the badge decoded, find the block
for the packet we sent (same get_checksum as the vector), compare it with the vector's firmware_log, and compare
the relays heard on IR with the vector's relay wire.

Usage (from analysis/): python3 hw/c9check_report.py [--strict] [--vectors PATH] hw/runs/*_c9check.json
--strict also compares the inbox and relay-entry lines; use it with vectors made from the badge's own files, one
case per run from restored files (each prediction starts from those files, so in a run of several cases the inbox
slot numbers move on and a repeated page is dropped as already in the inbox).
A run made with the spec's vectors is judged against spec_c9/vectors/c9_vectors.json; a run made with another
vectors file (its "vectors" field names it) needs --vectors PATH to that file.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from c9check import decode_packets  # noqa: E402

SPEC_VECTORS = os.path.join(HERE, "..", "spec_c9", "vectors", "c9_vectors.json")
VEC = {}


def load_vectors(path):
    VEC.clear()
    VEC.update({r["id"]: r for r in json.load(open(path))["rx_vectors"]})
OWN_TX = ("write_tx", "tally_tx_checksum")
NOT_COMPARED = ("adding inbox entry", "adding relay entry", "wrote page or broadcast", "inbox")
STRICT = {"on": False}     # --strict: compare those lines too (vectors made for this badge's own files)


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
    NOT_COMPARED = () if STRICT["on"] else globals()["NOT_COMPARED"]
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
    # a copy damaged in the air can carry the right checksum field and fail tally_checksum: prefer an intact copy
    mine.sort(key=lambda b: summary(b)["ok"] != "True")
    b = mine[0]
    cmp_b = [l for l in b if (l.startswith("network:") or "ghosts" in l) and not any(k in l for k in NOT_COMPARED)]
    if cmp_b[:len(want)] == want:
        extra = summary(b)
        return "MATCH", "first decode block = vector log (%d lines); own_tx_dropped=%s" % (len(want), extra["own_tx_dropped"])
    s = summary(b)
    if s["own_tx_dropped"] and cmp_b == want[:len(cmp_b)]:
        return "OWN-TX", "identical to the badge's last transmission: dropped by tx_buffer_match (spec rule)"
    return "DIFF", "want %s got %s" % (want, cmp_b)


def stop_verdict(v, c):
    """For a vector whose firmware raises: did the badge print the same exception type?"""
    want = (v.get("exception") or {}).get("type")
    got = [l.split(":", 1)[0] for l in c.get("badge_errors", []) if not l.startswith(("Traceback", "  File"))]
    if not want:
        return " STOPPED-UNEXPECTED(%s)" % got if got else ""
    return " stopped=%s" % ("as-predicted(%s)" % want if want in got else "NO (want %s, got %s)" % (want, got))


def main(argv):
    import argparse
    import hashlib
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--strict", action="store_true", help="also compare inbox and relay-entry lines")
    ap.add_argument("--vectors", default=SPEC_VECTORS, help="vectors file for runs made with c9check.py --vectors")
    ap.add_argument("runs", nargs="+")
    args = ap.parse_args(argv)
    STRICT["on"] = args.strict
    for p in args.runs:
        d = json.load(open(p))
        # a run records its vectors file by name and sha256: the spec's own file, or a badge-specific one (--vectors)
        vp = args.vectors if d.get("vectors") and d["vectors"] != "c9_vectors.json" else SPEC_VECTORS
        want_sha = d.get("vectors_sha256")
        if want_sha and hashlib.sha256(open(vp, "rb").read()).hexdigest() != want_sha:
            print("== %s: SKIPPED, run used %s sha256 %s..., %s differs (give the run's file with --vectors)"
                  % (os.path.basename(p), d.get("vectors"), want_sha[:12], vp))
            continue
        load_vectors(vp)
        print("==", os.path.basename(p), "(vectors: %s)" % os.path.basename(vp))
        if "baseline" in d:
            print("  baseline %.0f s: IR bytes %d, packets %d" % (d["baseline"]["seconds"], d["baseline"]["ir_bytes"],
                                                                   len(d["baseline"]["ir_packets"])))
        stream = b"".join(bytes.fromhex(h) for _, h in d["ir_timeline"])
        heard = {}
        for _, pk in decode_packets(stream):
            heard[pk["wire"]] = heard.get(pk["wire"], 0) + 1
        # copies we transmitted ourselves that decode intact on IR (a relay is byte-identical to the original): only
        # an attempt whose echo came back exact; send() stops at the first such attempt, damaged ones do not decode
        sent = {}
        for c in d["cases"]:
            w = VEC[c["case"].split("#")[0].replace("dup", "")]["stream_hex"]
            sent[w] = sent.get(w, 0) + (1 if c.get("echo_ok", True) else 0)
            for ps in c.get("prep_sent", []):
                sent[ps["stream_hex"]] = sent.get(ps["stream_hex"], 0) + (1 if ps["echo_ok"] else 0)
        for c in d["cases"]:
            verdict, why = judge(c["case"], c)
            v = VEC[c["case"].split("#")[0].replace("dup", "")]
            rel = v.get("relay_after_4_queue_steps_wire_hex") or []
            rtxt = ""
            if rel:
                extra = min(heard.get(w, 0) - sent.get(w, 0) for w in rel)
                rtxt = " relay=" + ("identical x%d" % extra if extra > 0 else "NOT-HEARD")
            rtxt += stop_verdict(v, c)
            print("  %-12s tries=%d %-6s%-20s %s" % (c["case"], c["attempts"], verdict, rtxt, why[:110]))


load_vectors(SPEC_VECTORS)

if __name__ == "__main__":
    main(sys.argv[1:])
