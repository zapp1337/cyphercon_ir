#!/usr/bin/env python3
"""Does tests/test_tengu_app.py notice when the Tengucon app is broken?

Copies portable/tengu and portable/c to a temporary folder, breaks the copy in one known way at a time (a guard
removed, a constant changed), rebuilds the host binary there and runs the tests against it (TENGU_TREE). Every
mutant must make the tests fail. The untouched copy must pass first.

    python3 tests/tengu_app_mutants.py [-v] [name-substring ...]

Exit code 0 only if the control passes and every mutant is caught. The Perl server tests are part of each run.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
LINK, SCREENS, UI, MAINC = "fl_link.c", "fl_screens.c", "fl_ui.c", "flamingo.c"

# (name, file, text to find exactly once, replacement)
MUTANTS = [
    # ---- the gate
    ("gate open when nothing runs", LINK, "if (!fl_l.tx_open || !cc53_parse(raw, len, &f)) {", "if (!cc53_parse(raw, len, &f)) {"),
    ("gate passes anything while open", LINK, "if (!fl_l.tx_open || !cc53_parse(raw, len, &f)) {",
     "if (!fl_l.tx_open || (cc53_parse(raw, len, &f), 0)) {"),
    ("destructive frames need no permit", LINK, "        if (fl_l.permit != f.type) {", "        if (0) {"),
    ("uber is not treated as destructive", LINK, "    if (cc53_is_destructive(f.type)) {", "    if (f.type == CC53_T_RESET) {"),
    ("a permit lasts for ever", LINK, "        fl_l.permit = 0;                    /* one frame per permit */", "        ;"),
    # ---- the link
    ("own echo is listed as heard", LINK, "    if (fl_l.echo_len == len && ", "    if (0 && fl_l.echo_len == len && "),
    ("the read asks once", LINK, "attempt < FL_READ_TRIES; attempt++", "attempt < 1; attempt++"),
    ("any frame counts as the answer", LINK, "f.type == type && (from == 0xFFFFu || f.sender_id == from)", "1"),
    ("the confirm may come from anyone", LINK, "(from == 0xFFFFu || f.sender_id == from)", "1"),
    ("pairs are not counted", LINK, "        fl_l.pairs++;", "        ;"),
    ("wrong row of the key table", LINK, "    return fl_key_table[badge_id];", "    return fl_key_table[badge_id ^ 1];"),
    ("ids without a key get the zero key", LINK,
     "    if (badge_id >= FL_KEY_IDS || !((fl_key_present[badge_id >> 3] >> (badge_id & 7)) & 1))", "    if (badge_id >= FL_KEY_IDS)"),
    ("credits are the seen count", LINK, "            b->credits = cc53_server_credits(&b->d);", "            b->credits = b->seen;"),
    ("the once of a pair is the newest dump's", LINK, "        memcpy(p->t3, fl_l.t3, sizeof p->t3);",
     "        p->once ^= 1; memcpy(p->t3, fl_l.t3, sizeof p->t3);"),
    # ---- DANGER
    ("hold is one second", SCREENS, "#define HOLD_MS            3000u", "#define HOLD_MS            1000u"),
    ("keys need not be let go first", SCREENS, "        if (!ok && !fl_ui_a_held()) {", "        if (1) {"),
    ("only OK must be up, A may still be down", SCREENS, "        if (!ok && !fl_ui_a_held()) {", "        if (!ok) {"),
    ("other keys do not cancel", SCREENS, "        if (key != FL_K_OK)                 /* OK itself is watched as a held key, not as a press */",
     "        if (0)"),
    ("letting go early does not cancel", SCREENS, "        if (!ok)\n            confirm_cancel(\"cancelled: OK was let go early\");",
     "        if (0)\n            confirm_cancel(\"cancelled: OK was let go early\");"),
    ("confirmation never times out", SCREENS, "#define CONFIRM_TIMEOUT_MS 15000u", "#define CONFIRM_TIMEOUT_MS 150000u"),
    ("A fires at once", SCREENS, "    case FL_DANGER: confirm_start(); return;", "    case FL_DANGER: danger_fire(); return;"),
    ("uber ignores the badge's uber flag", SCREENS, "        } else if (scratch.d.flags & CC53_F_UBER) {", "        } else if (0) {"),
    ("uber forgets whom it was sent to", SCREENS, "            if (i < S.n_ubered || S.n_ubered >= UBER_MEMORY) {", "            if (0) {"),
    ("uber is sent blind", SCREENS, "        s = res_sb(0);\n        if (!fl_read_badge(&scratch)) {\n            fl_sb_str(&s, \"no badge read: uber NOT sent\");",
     "        s = res_sb(0);\n        if (fl_read_badge(&scratch), 0) {\n            fl_sb_str(&s, \"no badge read: uber NOT sent\");"),
    ("wipe sends two frames", SCREENS, "        if (fl_tx(raw, len)) {\n            res_set(0, \"sent the reset frame (type DE)\");",
     "        fl_l.permit = CC53_T_RESET; fl_tx(raw, len); fl_l.permit = CC53_T_RESET;\n        if (fl_tx(raw, len)) {\n            res_set(0, \"sent the reset frame (type DE)\");"),
    # ---- the other screens
    ("farm pings carry status 0", SCREENS, "        if (fl_tx_build(CC53_ST_CON_START, CC53_T_PING, (uint16_t)S.farm_id, NULL, 0))",
     "        if (fl_tx_build(0, CC53_T_PING, (uint16_t)S.farm_id, NULL, 0))"),
    ("farm gap is 3 ms", SCREENS, "#define FARM_GAP_MS        30u", "#define FARM_GAP_MS        3u"),
    ("farm ignores the repeat count", SCREENS, "        if (++S.farm_rep >= S.farm_reps) {", "        if (1) {"),
    ("farm stops one id early", SCREENS, "    if (S.farm_id <= S.farm_last) {\n        if (fl_tx_build", "    if (S.farm_id < S.farm_last) {\n        if (fl_tx_build"),
    ("farm keeps going after B", SCREENS, "        if (key == FL_K_B || key == FL_K_ESC)\n            stop_activity(\"stopped\");",
     "        if (key == FL_K_B || key == FL_K_ESC)\n            res_set(0, \"stopped\");"),
    ("farm does not read at the end", SCREENS, "    if (fl_read_badge(&scratch))\n        res_badge(1, &scratch);\n    else\n        res_set(1, \"no badge answered the read\");\n    stop_activity(NULL);",
     "    res_badge(1, &scratch);\n    stop_activity(NULL);"),
    ("con-start comes from the chosen id", SCREENS, "    uint16_t id = S.ping_what ? CC53_START_BUTTON_ID : (uint16_t)S.ping_id;", "    uint16_t id = (uint16_t)S.ping_id;"),
    ("ping status is always C", SCREENS, "    uint8_t status = S.ping_what ? CC53_ST_CON_START : (uint8_t)S.ping_status;", "    uint8_t status = CC53_ST_CON_START;"),
    ("clear egg names no origin", SCREENS, "        d[3] = (uint8_t)(scratch.d.egg_from & 0xFF);", "        d[3] = 0xEE;"),
    ("clear egg is sent without an egg", SCREENS, "        if (!(scratch.d.flags & CC53_F_EGG)) {", "        if (0) {"),
    ("explicit target skips the who-is-there check", SCREENS, "        else if (scratch.id != target) {", "        else if (0) {"),
    ("food amount is fixed", SCREENS, "        d[2] = (uint8_t)S.flag_amount;", "        d[2] = 1;"),
    ("hyr0n frame comes from the vendo id", SCREENS, "        sent = fl_tx_build(0, CC53_T_HYRON, target, d, 2);", "        sent = fl_tx_build(0, CC53_T_HYRON, CC53_VENDO_ID, d, 2);"),
    ("quest done sends quest start", SCREENS, "        sent = fl_tx_build(0, CC53_T_QUEST_DONE, CC53_VENDO_ID, d, 2);", "        sent = fl_tx_build(0, CC53_T_QUEST_START, CC53_VENDO_ID, d, 2);"),
    ("role pings are off by one", SCREENS, "        target = FLAG_PING_ID[e - FLAG_PING_FIRST];", "        target = FLAG_PING_ID[(e - FLAG_PING_FIRST + 1) % 6];"),
    ("debit sends for a key-less id", SCREENS, "    if (!key) {\n        s = res_sb(0);\n        fl_sb_str(&s, \"no key for \");\n        fl_sb_hex(&s, id, 4);\n        fl_sb_str(&s, \" in the table\");",
     "    if (!key && (key = fl_key_for(NULL, 0)) == NULL) {\n        s = res_sb(0);\n        fl_sb_str(&s, \"no key for \");\n        fl_sb_hex(&s, id, 4);\n        fl_sb_str(&s, \" in the table\");"),
    ("debit uses a stale once", SCREENS, "    once = scratch.d.once;", "    once = (uint16_t)(scratch.d.once + 1);"),
    ("debit amount is off by one", SCREENS, "    cc53_request_plain(block, id, once, amount, vonce);", "    cc53_request_plain(block, id, once, (uint16_t)(amount + 1), vonce);"),
    ("debit skips the checksum check", SCREENS, "    if (byte_sum(p, sizeof p) != 0)\n        why = \"checksum\";", "    if (byte_sum(p, sizeof p) > 0xFFFu)\n        why = \"checksum\";"),
    ("debit skips the id check", SCREENS, "    else if (p[0] != (id >> 8) || p[1] != (id & 0xFF))\n        why = \"id\";\n", ""),
    ("debit skips the vendo once check", SCREENS, "    else if (memcmp(p + 2, vonce, sizeof vonce) != 0)\n        why = \"vendo once\";\n", ""),
    ("debit skips the credits check", SCREENS, "    else if (p[5] != (amount >> 8) || p[6] != (amount & 0xFF))\n        why = \"credits\";\n", ""),
    ("debit skips the once check", SCREENS, "    else if (p[7] == (once >> 8) || p[8] == (once & 0xFF))\n        why = \"once unchanged\";\n", ""),
    ("debit does not read afterwards", SCREENS, "    s = res_sb(1);\n    if (fl_read_badge(&scratch)) {\n        fl_sb_str(&s, \"spent \");", "    s = res_sb(1);\n    if (1) {\n        fl_sb_str(&s, \"spent \");"),
    ("badge serves an id that has no key", SCREENS, "    fl_sb s;\n    res_clear();\n    if (!key) {", "    fl_sb s;\n    res_clear();\n    if (!key && (key = fl_key_for(NULL, 0)) == NULL) {"),
    ("honest badge counts one id too many", SCREENS, "            cc53_bitmap_first(S.badge.bitmap, id < n ? n : n - 1u);", "            cc53_bitmap_first(S.badge.bitmap, n);"),
    ("honest badge starts asleep", SCREENS, "        S.badge.mode = CC53_MODE_ACTIVE;\n", ""),
    ("evil plans are shifted", SCREENS, "(unsigned)S.badge_plan - 1u, CC53_F_CON_START", "(unsigned)S.badge_plan, CC53_F_CON_START"),
    ("badge keeps answering after B", SCREENS, "    S.act = ACT_NONE;\n    fl_l.tx_open = 0;\n    fl_l.permit = 0;\n    if (why)", "    if (why)"),
    ("vendo sells the next item", SCREENS, "    r = cc53_vendo_buy(v, cc53_items[S.vendo_item - 1u].code);", "    r = cc53_vendo_buy(v, cc53_items[S.vendo_item].code);"),
    ("vendo waits the core's 3 s", SCREENS, "    S.vendo.timeout_ms = FL_REPLY_WAIT_MS;\n", ""),
    ("vendo has no keys", SCREENS, "    return fl_key_for(user, badge_id);\n}\n\nvoid fl_screens_init", "    (void)user; (void)badge_id; return NULL;\n}\n\nvoid fl_screens_init"),
    # ---- fields and keys
    ("ids may exceed 02FF", SCREENS, "            if (v + d * unit > f->max)\n                d = 0;", "            ;"),
    ("hidden fields are cursor stops", SCREENS, "        if (!hidden(S.screen, *c))\n            return;", "        return;"),
    ("number fields do not wrap", SCREENS, "            v = v >= f->max ? f->min : v + 1u;", "            v = v >= f->max ? f->max : v + 1u;"),
    ("LEFT goes right", SCREENS, "        S.screen = (uint8_t)((S.screen + FL_SCREENS - 1u) % FL_SCREENS);", "        S.screen = (uint8_t)((S.screen + 1u) % FL_SCREENS);"),
    ("no auto-repeat", UI, "            ui.rep_key = k;", "            ui.rep_key = 0;"),
    ("B is read as A", UI, "    case BADGE_KEY_B:     return FL_K_B;", "    case BADGE_KEY_B:     return FL_K_A;"),
    ("OK is read as A", UI, "    case BADGE_KEY_OK:    return FL_K_OK;", "    case BADGE_KEY_OK:    return FL_K_A;"),
    ("text runs off the screen", SCREENS, "    fl_sb_str(&s, \"SERVING  dumps \");", "    fl_sb_str(&s, \"SERVING THE MACHINE NOW   dumps \");"),
    # ---- start-up
    ("a dump request at start-up", MAINC, "    badge_ir_flush();                       /* starts the receiver; whatever came before is not ours */",
     "    badge_ir_flush(); fl_l.tx_open = 1; fl_tx_build(0, CC53_T_DUMP_REQ, CC53_VENDO_ID, NULL, 0); fl_l.tx_open = 0;"),
    ("serving also listens on its own", SCREENS, "    case ACT_BADGE:                         /* the served device reads the link itself: nothing else may */\n",
     "    case ACT_BADGE:\n        fl_listen();\n"),
]


def copy_tree(dst):
    os.makedirs(os.path.join(dst, "analysis", "portable"))
    for name in ("tengu", "c"):
        shutil.copytree(os.path.join(ROOT, "portable", name), os.path.join(dst, "analysis", "portable", name),
                        ignore=shutil.ignore_patterns("build", "__pycache__"))
    os.makedirs(os.path.join(dst, "Cyphercon-5_3-2022", "perl"))
    shutil.copy(KEYFILE, os.path.join(dst, "Cyphercon-5_3-2022", "perl"))
    return os.path.join(dst, "analysis", "portable", "tengu")


def run_tests(tree):
    env = dict(os.environ, TENGU_TREE=tree)
    env.pop("TENGU_FIRMWARE", None)
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "test_tengu_app.py")], env=env, capture_output=True,
                       text=True)
    return p.returncode == 0, p.stdout + p.stderr


def main(argv):
    verbose = "-v" in argv
    only = [a for a in argv if not a.startswith("-")]
    names = [m[0] for m in MUTANTS]
    assert len(set(names)) == len(names), "duplicate mutant names"
    base = tempfile.mkdtemp(prefix="tengu_mutants_")
    survivors, broken = [], []
    try:
        tree = copy_tree(base)
        main_dir = os.path.join(tree, "app", "flamingo", "main")
        ok, out = run_tests(tree)
        print("control (unchanged copy): %s" % ("passes" if ok else "FAILS"))
        if not ok:
            print(out[-3000:])
            return 1
        for name, fname, old, new in MUTANTS:
            if only and not any(o in name for o in only):
                continue
            path = os.path.join(main_dir, fname)
            with open(path) as fh:
                original = fh.read()
            if original.count(old) != 1:
                broken.append(name)
                print("  NOT APPLIED  %s (text found %d times)" % (name, original.count(old)))
                continue
            with open(path, "w") as fh:
                fh.write(original.replace(old, new))
            ok, out = run_tests(tree)
            with open(path, "w") as fh:
                fh.write(original)
            if ok:
                survivors.append(name)
            print("  %s  %s" % ("SURVIVED" if ok else "caught  ", name))
            if verbose and not ok:
                lines = [x for x in out.split("\n") if x.startswith(("FAIL:", "ERROR:")) or "host build failed" in x]
                print("            " + "; ".join(lines[:3]))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    tried = len([m for m in MUTANTS if not only or any(o in m[0] for o in only)])
    print("%d mutants, %d caught, %d survived, %d not applied" % (tried, tried - len(survivors) - len(broken),
                                                                  len(survivors), len(broken)))
    return 1 if survivors or broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
