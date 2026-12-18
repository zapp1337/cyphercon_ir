"""Do the tests in test_c_core.py notice a broken C core?

Each entry below is one small, deliberate bug: a piece of portable/c/cyphercon53.c and what to replace it with.
For each one a mutated copy of the core is built (in portable/c/build/mutants/, the real source is not touched)
and test_c_core.py is run against it. A mutant is "killed" when the tests fail (or do not finish in two minutes:
one mutant makes a wait endless). The unmutated core goes through the same path first and must pass.

    python3 tests/c_core_mutants.py          (or: make -C portable/c mutants)

Exit status 0 only if the control passes and every mutant is killed.
"""
import concurrent.futures
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CDIR = os.path.join(ROOT, "portable", "c")
OUT = os.path.join(CDIR, "build", "mutants")
SO = ".dylib" if sys.platform == "darwin" else ".so"
CLANG = os.environ.get("CC", "clang")

MUTANTS = [
    # --- frames and parser
    ("parse: length not checked against the type",
     "if (n < 0 || len != (size_t)(CC53_FRAME_MIN + n) || byte_sum(raw, len) != 0)",
     "if (n < 0 || byte_sum(raw, len) != 0)"),
    ("build: checksum is the sum, not its negative",
     "out[n] = (uint8_t)((0x100u - byte_sum(out, n)) & 0xFFu);",
     "out[n] = byte_sum(out, n);"),
    ("parser: keeps 4 bytes of a partial header instead of 5",
     "if (p->len > 5)\n                parser_drop(p, (size_t)p->len - 5);",
     "if (p->len > 4)\n                parser_drop(p, (size_t)p->len - 4);"),
    ("parser: after a bad checksum skips the whole candidate instead of one byte",
     "            parser_drop(p, end);\n            return end - i;\n        }\n        parser_drop(p, i + 1);",
     "            parser_drop(p, end);\n            return end - i;\n        }\n        parser_drop(p, end);"),
    # --- pulses
    ("to_pulses: data bits MSB first",
     "unsigned lv = (bits >> k) & 1u;",
     "unsigned lv = (k == 0 || k == 9) ? (bits >> k) & 1u : (bits >> (9 - k)) & 1u;"),
    ("from_pulses: truncates instead of rounding",
     "k = d / bit_us + (d % bit_us + bit_us / 2) / bit_us;",
     "k = d / bit_us;"),
    ("from_pulses: long runs clipped at 8 bits (9 is the least that changes nothing)",
     "if (k > 32)\n                k = 32;",
     "if (k > 8)\n                k = 8;"),
    ("from_pulses: a bad stop bit drops ten bits instead of one",
     "} else {                                /* idle, or a bad stop bit: slide by one bit */\n                win >>= 1;\n                nb = 9;",
     "} else if (win & 1u) {\n                win >>= 1;\n                nb = 9;\n            } else {\n                win = 0;\n                nb = 0;"),
    # --- cipher
    ("cipher: round constant left out of the key schedule",
     "    k[5] ^= (uint8_t)i;\n    k0 = k[4];",
     "    k0 = k[4];"),
    ("cipher: 25 rounds",
     "for (i = 0; i < 26; i++) {\n        c0 = c[5];",
     "for (i = 0; i < 25; i++) {\n        c0 = c[5];"),
    ("cipher: decrypt ignores the borrow",
     "d = (int)c[j + 5] - (int)c[j] - (int)bc;",
     "d = (int)c[j + 5] - (int)c[j];"),
    # --- dump and helpers
    ("dump: food and poop swapped when packing",
     "    data[128] = d->food;\n    data[129] = d->poop;",
     "    data[128] = d->poop;\n    data[129] = d->food;"),
    ("dump: clicks unpacked as 2 bytes",
     "d->clicks = get_be(data + 7, 3);",
     "d->clicks = get_be(data + 8, 2);"),
    ("price_to_request: shifts a byte at a time",
     "        price >>= 4;",
     "        price >>= 8;"),
    ("confirm_plain: not-once bytes swapped",
     "    out[7] = (uint8_t)(not_once >> 8);\n    out[8] = (uint8_t)(not_once & 0xFF);",
     "    out[8] = (uint8_t)(not_once >> 8);\n    out[7] = (uint8_t)(not_once & 0xFF);"),
    ("key line: 19 hex digits accepted",
     "if (nibbles < 2 * CC53_BLOCK_LEN)\n        return -1;",
     "if (nibbles < 2 * CC53_BLOCK_LEN - 1)\n        return -1;"),
    # --- badge
    ("badge: pink eye threshold on the whole count, not its low byte",
     "(b->count & 0xFF) > 50",
     "b->count > 50"),
    ("badge: reset also clears the running count",
     "        b->food = 0;\n        b->poop = 0;\n        /* b->count is NOT cleared",
     "        b->food = 0;\n        b->poop = 0;\n        b->count = 0;\n        /* b->count is NOT cleared"),
    ("badge: ids above 0x2FF are not dropped",
     "    if (sid > 0x02FF)\n        return 0;\n\n    if (type == CC53_T_HYRON) {",
     "    if (sid > 0x0300)\n        return 0;\n\n    if (type == CC53_T_HYRON) {"),
    ("badge: its own echo is not dropped",
     "type == CC53_T_FOOD_OK || sid == b->id)",
     "type == CC53_T_FOOD_OK)"),
    ("badge: the one-frame nap is forgotten",
     "        if (b->mode == CC53_MODE_ACTIVE && (b->flags & CC53_F_CON_START))\n            b->mode = CC53_MODE_SLEEP;",
     "        (void)0;"),
    ("badge: a sleeping badge still counts ids",
     "!(b->flags & CC53_F_DEAD) && b->mode != CC53_MODE_SLEEP) {",
     "!(b->flags & CC53_F_DEAD)) {"),
    ("badge: Hyr0n matches before any Hyr0n frame was heard",
     "if (b->hyron_set && sid == b->hyron && (b->flags & CC53_F_DEAD)) {",
     "if (sid == b->hyron && (b->flags & CC53_F_DEAD)) {"),
    ("badge: food request limit off by one",
     "d[2] < b->food - 81 && target == b->id",
     "d[2] <= b->food - 81 && target == b->id"),
    ("badge: spend does not check the once",
     "    if (p[2] != (b->once >> 8) || p[3] != (b->once & 0xFF))\n        return 0;",
     ""),
    ("badge: spend with a bad checksum is honoured",
     "    if (byte_sum(p, sizeof p) != 0)\n        return 0;\n    want = be16(p[4], p[5]);\n    avail",
     "    want = be16(p[4], p[5]);\n    avail"),
    ("badge: spend allowed when funds are short",
     "if (avail < 0 || avail < (int32_t)want)",
     "if (avail < 0)"),
    ("badge: new once byte may equal the old one",
     "    if (n1 == old_h)\n        n1 = (uint8_t)(n1 + 1);",
     ""),
    ("badge: once after a spend keeps a high byte",
     "b->once = (uint8_t)~old_l;",
     "b->once = (uint16_t)~b->once;"),
    ("badge: dump once bytes swapped",
     "b->once = be16((uint8_t)(b->lfsr & 0xFFu), (uint8_t)((b->lfsr >> 8) & 0xFFu));",
     "b->once = (uint16_t)(b->lfsr & 0xFFFFu);"),
    ("badge: LFSR tap moved",
     "uint32_t fb = (s ^ (s >> 2) ^ (s >> 6) ^ (s >> 7)) & 1u;",
     "uint32_t fb = (s ^ (s >> 2) ^ (s >> 5) ^ (s >> 7)) & 1u;"),
    ("badge: second uber does not hang",
     "                b->hung = 1;                        /* the 2022 firmware loops forever here until power-cycled */\n                return 0;",
     "                return 0;"),
    ("badge: quest done without a token",
     "if ((b->quest_id >> 8) == 0x02 && (b->quest_id & 0xFF) != 0)",
     "if ((b->quest_id >> 8) == 0x02)"),
    ("badge: founder range one id too wide",
     "int founder = sid >= 0x0240 && sid < 0x0280;",
     "int founder = sid >= 0x0240 && sid <= 0x0280;"),
    ("badge: clear egg ignores who gave it",
     "if (be16(d[2], d[3]) == b->egg_from && (b->flags & CC53_F_EGG)) {",
     "if (b->flags & CC53_F_EGG) {"),
    ("badge: counters wrap instead of saturating",
     "                if (b->knocked_up < 0xFFFFu)\n                    b->knocked_up++;",
     "                b->knocked_up++;"),
    ("badge: power cycle does not recount",
     "    b->count = (uint16_t)cc53_seen_count(b->bitmap, sizeof b->bitmap);\n",
     ""),
    ("badge: button does not send the sick bit",
     "return cc53_build(out, badge_status(b), CC53_T_PING, b->id, NULL, 0);",
     "return cc53_build(out, CC53_ST_CON_START, CC53_T_PING, b->id, NULL, 0);"),
    ("badge: a hung badge still answers",
     "    if (b->hung)\n        return 0;\n    if (b->nap) {",
     "    if (b->nap) {"),
    ("badge: a dead badge still counts ids",
     "if ((b->flags & CC53_F_CON_START) && !(b->flags & CC53_F_DEAD) && b->mode != CC53_MODE_SLEEP) {",
     "if ((b->flags & CC53_F_CON_START) && b->mode != CC53_MODE_SLEEP) {"),
    ("badge: pink eye caught from a sender is blamed on the badge itself",
     "            b->flags |= CC53_F_PINK_EYE;\n            b->sick_from = sid;",
     "            b->flags |= CC53_F_PINK_EYE;\n            b->sick_from = b->id;"),
    ("badge: waking for one frame does not refill the food",
     "    b->mode = CC53_MODE_ACTIVE;\n    b->food = 255;",
     "    b->mode = CC53_MODE_ACTIVE;\n    b->food = 254;"),
    # --- evil badge
    ("evil: a request with a bad checksum is answered",
     "if (byte_sum(p, sizeof p) != 0 || p[0] != (e->id >> 8) || p[1] != (e->id & 0xFF))",
     "if (p[0] != (e->id >> 8) || p[1] != (e->id & 0xFF))"),
    ("evil: a once of 0 is allowed",
     "        if (e->once == 0)\n            e->once = 1;",
     ""),
    ("evil: plan 1 behaves like plan 0",
     "if (e->plan == 1 && want == 0x1000) {",
     "if (e->plan == 9 && want == 0x1000) {"),
    ("evil: plan 2 starts like the others",
     "    if (e->plan == 2) {\n        e->seen = 0;\n        e->spent = 1;",
     "    if (e->plan == 2) {\n        e->seen = 768;\n        e->spent = 0;"),
    ("evil: answers other senders than the vendo",
     "if (!cc53_parse(raw, len, &f) || f.sender_id != CC53_VENDO_ID)\n        return 0;\n    if (f.type == CC53_T_DUMP_REQ) {\n        cc53_dump d;",
     "if (!cc53_parse(raw, len, &f))\n        return 0;\n    if (f.type == CC53_T_DUMP_REQ) {\n        cc53_dump d;"),
    ("evil: not-once high byte may equal the once",
     "be16((uint8_t)((e->once >> 8) ^ 0xA5),",
     "be16((uint8_t)((e->once >> 8) ^ 0x00),"),
    # --- serve
    ("serve: the reply delay is ignored",
     "if (waited < s->reply_delay_ms) {",
     "if (waited + 1000 < s->reply_delay_ms) {"),
    ("serve: frames are handled while a reply is still waiting",
     "            if (len) {\n                s->reply_len = (uint16_t)len;\n                if (s->reply_delay_ms)\n                    s->reply_at = io->now_ms(io->ctx);\n            }\n            continue;",
     "            if (len) {\n                s->reply_len = (uint16_t)len;\n                if (s->reply_delay_ms)\n                    s->reply_at = io->now_ms(io->ctx);\n                len = cc53_parser_next(&s->parser, s->reply);\n            }\n            continue;"),
    # --- vendo
    ("vendo: vendo-once bytes may be 0xFF",
     "v->vonce[i] = (uint8_t)(v->vonce[i] % 255u);",
     "v->vonce[i] = (uint8_t)(v->vonce[i]);"),
    ("vendo: the 0x0A quirk is missing",
     "if (v->quirks && (v->frame[6] == 0x0A",
     "if (0 && (v->frame[6] == 0x0A"),
    ("vendo: the 0x0A quirk forgets the low id byte",
     "v->frame[8] == 0x0A || v->frame[9] == 0x0A)) {",
     "v->frame[8] == 0x0A)) {"),
    ("vendo: frames left over from the same read are kept",
     "        while (cc53_parser_next(&v->parser, NULL) != 0) {",
     "        while (0) {"),
    ("vendo: its own echo is taken for a reply",
     "if (!cc53_parse(v->frame, n, &f) || f.sender_id == CC53_VENDO_ID)",
     "if (!cc53_parse(v->frame, n, &f))"),
    ("vendo: a food confirmation does not end the wait",
     "if (f.type != CC53_T_DUMP && f.type != CC53_T_CONFIRM && f.type != CC53_T_FOOD_OK)",
     "if (f.type != CC53_T_DUMP && f.type != CC53_T_CONFIRM)"),
    ("vendo: the gate uses < instead of <=",
     "(!v->gate || it->price <= b->credits)",
     "(!v->gate || it->price < b->credits)"),
    ("vendo: the gate cannot be switched off",
     "(!v->gate || it->price <= b->credits)",
     "(it->price <= b->credits)"),
    ("vendo: rescan 'spent' compares modulo 65536",
     "ok = (int32_t)v->badge.dump.spent - (int32_t)v->old_spent == (int32_t)r->requested;",
     "ok = (uint16_t)(v->badge.dump.spent - v->old_spent) == r->requested;"),
    ("vendo: rescan 'credits' compares the requested amount, not the table price",
     "ok = (int64_t)v->old_credits - (int64_t)r->price == (int64_t)v->badge.credits;",
     "ok = (int64_t)v->old_credits - (int64_t)r->requested == (int64_t)v->badge.credits;"),
    ("vendo: one dump request too many",
     "if (v->tries_left > 1) {",
     "if (v->tries_left > 0) {"),
    ("vendo: read slices of 49 ms",
     "left > 50 ? 50 : (left < 1 ? 1 : left)",
     "left > 49 ? 49 : (left < 1 ? 1 : left)"),
    ("vendo: no last look when the time is up",
     "    size_t n;\n    read_into(&v->parser, io, left > 50 ? 50 : (left < 1 ? 1 : left));",
     "    size_t n;\n    if (left == 0)\n        return 2;\n    read_into(&v->parser, io, left > 50 ? 50 : (left < 1 ? 1 : left));"),
    ("vendo: credits_bits mask one bit short",
     "c = (int32_t)((uint32_t)c & (((uint32_t)1 << bits) - 1u));",
     "c = (int32_t)((uint32_t)c & (((uint32_t)1 << (bits - 1)) - 1u));"),
    ("vendo: confirmation checks in another order",
     "    else if (be16(p[0], p[1]) != b->id)\n        r->why = CC53_WHY_ID;\n    else if (memcmp(p + 2, v->vonce, 3) != 0)\n        r->why = CC53_WHY_VENDO_ONCE;",
     "    else if (memcmp(p + 2, v->vonce, 3) != 0)\n        r->why = CC53_WHY_VENDO_ONCE;\n    else if (be16(p[0], p[1]) != b->id)\n        r->why = CC53_WHY_ID;"),
    ("vendo: only the low not-once byte is checked",
     "else if (p[7] == (b->dump.once >> 8) || p[8] == (b->dump.once & 0xFF))",
     "else if (p[8] == (b->dump.once & 0xFF))"),
    ("vendo: item 30 sold without the quest",
     "if (idx == 30 && !(b->dump.flags & CC53_F_QUEST_DONE)) {",
     "if (idx == 31 && !(b->dump.flags & CC53_F_QUEST_DONE)) {"),
    ("vendo: a duplicated code resolves to the first entry",
     "        for (i = v->n_items; i > 0 && !idx; i--)\n            if (v->items[i - 1].code && strcmp(v->items[i - 1].code, code) == 0)\n                idx = i;",
     "        for (i = 1; i <= v->n_items && !idx; i++)\n            if (v->items[i - 1].code && strcmp(v->items[i - 1].code, code) == 0)\n                idx = i;"),
    ("vendo: quest done sent even with token 0xFFFF",
     "&& b->dump.quest_id != 0 && b->dump.quest_id != 0xFFFF) {",
     "&& b->dump.quest_id != 0) {"),
    ("vendo: a failed rescan keeps the old badge",
     "    v->has_badge = 0;\n    return vendo_scan_end(v, 0);",
     "    return vendo_scan_end(v, 0);"),
    ("vendo: a missing key is 'insufficient' even with quirks",
     "vendo_buy_end(v, v->quirks ? CC53_CRASHED : CC53_INSUFFICIENT);",
     "vendo_buy_end(v, CC53_INSUFFICIENT);"),
    ("vendo: the sale is logged against the badge that was asked",
     "    b->id = be16(v->frame[8], v->frame[9]);\n    cc53_unpack_dump",
     "    if (v->op != OP_BUY_RESCAN)\n        b->id = be16(v->frame[8], v->frame[9]);\n    cc53_unpack_dump"),
    ("vendo: timeout measured with a 16-bit difference",
     "uint32_t elapsed = (uint32_t)(io->now_ms(io->ctx) - v->t0);",
     "uint32_t elapsed = (uint16_t)(io->now_ms(io->ctx) - v->t0);"),
]


def run_one(index, name, old, new):
    """Returns (index, name, verdict, detail). verdict: killed / SURVIVED / BROKEN (did not build or apply)."""
    src = open(os.path.join(CDIR, "cyphercon53.c")).read()
    if index >= 0:
        if src.count(old) != 1:
            return index, name, "BROKEN", "pattern found %d times" % src.count(old)
        src = src.replace(old, new)
    base = os.path.join(OUT, "m%02d" % index if index >= 0 else "control")
    with open(base + ".c", "w") as fh:
        fh.write(src)
    build = subprocess.run([CLANG, "-std=c99", "-O2", "-fPIC", "-shared", "-w", "-I", CDIR, "-o", base + SO, base + ".c",
                            os.path.join(HERE, "c_core_layout.c")], capture_output=True, text=True)
    if build.returncode:
        return index, name, "BROKEN", build.stderr.strip().split("\n")[0]
    env = dict(os.environ, CC53_LIB=base + SO)
    env.pop("CC53_SANITIZE", None)
    try:
        test = subprocess.run([sys.executable, os.path.join(HERE, "test_c_core.py")], capture_output=True, text=True,
                              env=env, timeout=120)
    except subprocess.TimeoutExpired:
        return index, name, "killed", "timeout"
    tail = test.stderr.strip().split("\n")[-1]
    failed = [ln.split(" ", 1)[1].split(" ")[0] for ln in test.stderr.split("\n") if ln.startswith(("FAIL: ", "ERROR: "))]
    if test.returncode == 0:
        return index, name, "SURVIVED" if index >= 0 else "passes", tail
    return index, name, "killed" if index >= 0 else "FAILS", ", ".join(sorted(set(failed))) or tail


def main():
    os.makedirs(OUT, exist_ok=True)
    i, name, verdict, detail = run_one(-1, "control: the core as it is", "", "")
    print("%-9s %s   [%s]" % (verdict, name, detail))
    if verdict != "passes":
        return 1
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as pool:
        jobs = [pool.submit(run_one, i, *m) for i, m in enumerate(MUTANTS)]
        for job in jobs:
            i, name, verdict, detail = job.result()
            bad += verdict != "killed"
            print("%-9s %2d %s   [%s]" % (verdict, i, name, detail))
    print("%d mutants, %d killed, %d not killed" % (len(MUTANTS), len(MUTANTS) - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
