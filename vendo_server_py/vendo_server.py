#!/usr/bin/env python3
###########################################################################################################
# vendo_server.py
#
# A PORT TO PYTHON 3 of perl/Vendo_server.pl from the Cyphercon 5.3 (2022) badge release,
# upstream commit 211c0a6d4745c434b7796604d24386b4ffede251.
#
# The port keeps the defects of the published file. Each one is marked in the source with a comment
#     BUG-COMPAT (Perl line N): what the Perl does and why it matters
# and listed in README.md next to the test that shows the Perl and this file doing the same thing.
# "Perl line N" always means line N of the published Vendo_server.pl (1953 lines).
#
# Layout: the Perl's file-scope code and its eleven subs, in the Perl's order, each carrying the Perl line
# range it translates. Two things are added and kept apart from the translation:
#   - "Line-addressable pieces": expressions that are inline in the Perl, given a name here so that each can
#     be run against the same Perl line cut out of the published file (tests/test_pyserver.py).
#   - "Perl interpreter semantics", at the end: what perl itself does (numeric strings, hex(), sprintf,
#     rand(), arrays, regular expressions on byte strings, DBI, Device::SerialPort) and Python does not.
# Python 3 standard library only.
#
# The published file is distributed under the licence below, which is carried here as it requires.
#
# MIT License
#
# Copyright (c) 2022 Wire
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
###########################################################################################################
import os
import re
import select
import signal
import sqlite3
import subprocess
import sys
import time

UPSTREAM_COMMIT = "211c0a6d4745c434b7796604d24386b4ffede251"
PERL_SCRIPT = "Vendo_server.pl"          # the name used in messages that perl itself would print ("... at X line N.")

###########################################################################################################
# Flags. All off by default: with none given this program is the published server.
# The names and meanings are those of the flagged Perl copy, cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl.
#   name, takes a value, default, what it does
###########################################################################################################
FLAG_SPEC = [
    # Group A: the four changes that decide whether item 33 (code 1337) can be vended
    ["no-credit-gate",    "",   0,          "line 429: do not compare the price with the credits from the dump"],
    ["red-price",         "=i", 65536,      "line 78: price of item 33 in the live cost table"],
    ["unsigned",         "",   0,          "line 935: keep credits as an unsigned 16-bit value"],
    ["postcheck",         "=s", "credits",  "line 573: rule applied to the rescan: credits | spent | none"],
    # Group B: fixes for defects, one flag each
    ["fix-missing-key",   "",   0,          "line 429: refuse the sale when the id has no key (published: perl dies at line 467)"],
    ["fix-newline-regex", "",   0,          "lines 528, 747, 877: let '.' match byte 0x0A"],
    ["fix-notonce-and",   "",   0,          "line 563: reject the confirm only if both not-once bytes are unchanged"],
    ["fix-rescan-id",     "",   0,          "line 573: the rescan must be answered by the id that was charged"],
    ["fix-rescan-seen",   "",   0,          "line 573: ids first seen between the two scans do not fail the sale"],
    # Group C: settings that are hard-coded in the published file; the defaults are the published values
    ["key-file",          "=s", "/home/pi/Tymkrs_Cyphercon_2020_keys.txt", "line 16: key file"],
    ["db-file",           "=s", "/home/pi/cyphercon2022.db",               "line 11: SQLite database"],
    ["display-port",      "=s", "/dev/ttyAMA0",                            "line 9: serial device of the display computer"],
    ["vendo-port",        "=s", "",         "lines 8, 217: serial device of the controller board; empty = find it by serial number"],
    ["vendo-serial-sn",   "=s", "A6006ZRY", "line 7: USB serial number looked for when --vendo-port is empty"],
    ["any-os",            "",   0,          "line 1904: do not refuse to run when the OS is not Linux"],
]
# Options of this port only (the Perl has no counterpart).
PORT_SPEC = [
    ["seed",              "=i", None,       "srand(N) before anything else: with the Perl started under the same srand both choose the same phrases and once bytes"],
    ["flags-line",        "",   0,          "print the 'Flags: ...' start-up line of Vendo_server_flags.pl (the published server prints none)"],
]
FLAG = dict((spec[0], spec[2]) for spec in FLAG_SPEC + PORT_SPEC)

###########################################################################################################
# Perl lines 7-16: settings
###########################################################################################################
vendo_serial_sn = "A6006ZRY"
vendo_serial_port = ""
display_serial_port = "/dev/ttyAMA0"
keypad_timeout = 20
dbfile = "/home/pi/cyphercon2022.db"
dsn = "dbi:SQLite:dbname=" + dbfile
db_user = ""
db_password = ""
dump_dump = 0
key_file = "/home/pi/Tymkrs_Cyphercon_2020_keys.txt"

###########################################################################################################
# Perl lines 19-33: display phrases
###########################################################################################################
insert_badge_strings = ["insert badge", "Present bird", "Insert Bird", "Vendo Check-in", "Put it in", "don't be scared", "nothing to see here", "are you sure", "is it safe", "give me your eldest"]
invalid_selection_strings = ["invalid selection", "nope", "negatory", "nopnopnop", "are you even trying", "try again later", "try harder", "back to school", "not quite", "close but no"]
cost_display_strings = ["credits", "bazingas", "floppies", "telephones", "ucks", "ducks", "bottles of beer", "billion dollars", "forget me nots"]
badge_not_loaded_strings = ["Badge not detected", "Your missing something", "Who are you", "What's your number", "PC LOAD LETTER", "You pulled out", "Come back", "Where did you go", "Don't leave me", "You will be back"]
badge_scan_strings = ["Scan", "Wait", "Read", "Busy"]  # limit to 4 char due to no update during scan
badge_read_error_strings = ["Error badge communication failed  Unplug and try again"]
badge_select_item_strings = ["Select item", "Pick something already", "What do you want", "others are waiting", "lets go", "come on", "chop chop", "decide already", "there's a line"]
insufficient_credits_strings = ["insufficient credits", "No deal", "Trade's off", "Come back when you have more credits", "are you broke", "where's your money", "do i look that cheap", "better luck next time", "need dolla dollas yall", "we don't accept Ious", "You need more friends"]
quest_not_done_strings = ["Quest not done", "See your spiritual advisor", "The cult is calling", "forget about teh quest", "is this a quest", "could this be a quest", "close to a quest", "i quest you", "questerrific"]
flamingo_strings = ["Why did you do that to that poor flamingo", "flamin go bye bye", "How did you get this number", "destructoflamingo", "That badge has gone the way of the dodo", "bye flamingo bye", "bye bye birdie"]
coyote_strings = ["Why did you do that to that poor coyote", "coyote go bye bye", "How did you get this number", "destructocoyote", "That badge has gone the way of the dodo", "bye coyote bye", "bye bye birdie"]
llama_strings = ["Why did you do that to that poor llama", "llama go bye bye", "How did you get this number", "destructollama", "That badge has gone the way of the dodo", "bye llama bye", "bye bye birdie"]
Parrot_strings = ["Why did you do that to that poor Parrot", "Parrot go bye bye", "How did you get this number", "destructoParrot", "That badge has gone the way of the dodo", "bye Parrot bye", "bye bye birdie"]
Peacock_strings = ["Why did you do that to that poor Peacock", "Peacock go bye bye", "How did you get this number", "destructoPeacock", "That badge has gone the way of the dodo", "bye Peacock bye", "bye bye birdie"]
vend_strings = ["Vend", "Poop", "Drop", "Plop", "Whee"]


###########################################################################################################
# Perl lines 36-80: the item tables. PerlHash / PerlArray (defined at the end) read the way a Perl hash and
# a Perl array do: a missing key or an index past the end gives undef (None), a negative index counts from
# the end. With the published tables every index used is 1..38 and in range.
###########################################################################################################
def _tables():
    global vend_inputs, vend_costs, vend_row, vend_col
    vend_inputs = PerlHash([
        ("998001", 1),
        ("ED209", 2),
        ("42", 3),
        ("2125554240", 4),
        ("5558632", 5),
        ("3119362364", 6),
        ("5663", 7),
        ("CHEE5E", 8),
        ("53203", 9),
        ("2", 10),
        ("8675309", 11),
        ("BEE5", 12),
        ("44556767103", 13),
        ("DEADBEEF", 14),
        ("CHE55", 15),
        ("127001", 16),
        ("3125550690", 17),
        ("1", 18),
        ("9", 19),
        ("C2", 20),
        ("2600", 21),
        ("007", 22),
        ("AE35", 23),
        ("6387", 24),
        ("5912535122535", 25),
        ("75", 26),
        ("4152739164", 27),
        ("80", 28),
        ("2375345200", 29),
        ("47688283", 30),    # necrollamacon
        ("101", 31),
        ("7446", 32),
        ("1337", 33),
        ("A310D8D410", 34),  # flamingo
        ("U4A102BC10E", 35),  # coyote
        ("A473D10D1C", 36),  # llama
        ("1086710A20U", 37),  # Parrot
        ("101234CDEF", 38),  # Peacock
    ])

    # Perl line 77 (commented out in the Perl; the table in use before prices were halved during the event):
    # vend_costs = (-6, 75, 75, 50, 75, 30, 75, 10, 10, 10, 30, 100, 100, 20, 100, 10, 75, 25, 10, 10, 75, 75, 10, 50, 30, 75, 100, 30, 10, 30, 200, 50, 50, 65536, -1, -2, -3, -4, -5)
    # BUG-COMPAT (Perl line 78): item 33 (code 1337, the "Red Badge") costs 65536, one more than a 16-bit
    # field holds and far more than the 768 credits a dump can show. With lines 429 and 436 this makes the
    # item unbuyable on the published server. --red-price=N changes this one entry.
    vend_costs = PerlArray([-6, 37, 37, 25, 37, 10, 37,  1,  1,  1, 10,  50,  50, 10,  50,  1, 37, 15,  1,  1, 37, 37,  1, 25, 10, 37,  50, 10,  1, 10,  75, 25, 25, FLAG["red-price"], -1, -2, -3, -4, -5])
    vend_row = PerlArray([-6, 1, 2, 0, 4, 2, 1, 4, 2, 1, 4, 3, 2, 2, 3, 2, 3, 3, 3, 3, 3, 4, 0, 2, 4, 1, 4, 3, 4, 4, 4, 3, 0, 1, -1, -2, -3, -4, -5])
    vend_col = PerlArray([-6, 4, 4, 0, 0, 6, 3, 3, 1, 0, 2, 0, 5, 3, 1, 2, 4, 8, 5, 3, 2, 4, 1, 0, 7, 2, 6, 6, 5, 1, 8, 7, 2, 1, -1, -2, -3, -4, -5])


###########################################################################################################
# Perl lines 84-121: file-scope variables. The subs below read and write several of them (parts, i, count,
# rc, keys), exactly as the Perl subs do, so they are module globals here.
###########################################################################################################
def _globals():
    global cmd, rc, temp, line, vendo, vendo_display, vendo_status, keypad_buffer, keypad_timer
    global last_badge_pres_status, retry_cnt, error, cmd_timer, badge_dump, display_comm_error, chars, badge_info
    global dbh, sql, i, msg, count, sth, row, found, display, badge_ready, creditH, creditL, vonceH, vonceM, vonceL
    global checksum, crypt_a, keys, parts, rcvstring, whixr_buffer
    cmd = ""
    rc = ""
    temp = ""
    line = ""
    vendo = ""
    vendo_display = PerlHash()
    vendo_status = 0
    keypad_buffer = ""
    keypad_timer = 0
    last_badge_pres_status = 0
    retry_cnt = 0
    error = 0
    cmd_timer = 0
    badge_dump = ""
    display_comm_error = [0]      # passed to scan_badge() by reference in the Perl: a one-element list here
    chars = [""]
    badge_info = PerlHash()
    dbh = ""
    sql = ""
    i = 0
    msg = ""
    count = 0
    sth = ""
    row = []
    found = ""
    display = ""
    badge_ready = 0
    creditH = 0
    creditL = 0
    vonceH = 0
    vonceM = 0
    vonceL = 0
    checksum = 0
    crypt_a = []                 # the Perl array @crypt (the sub of the same name is crypt() below)
    keys = PerlArray()
    parts = []
    rcvstring = ""
    whixr_buffer = ""


###########################################################################################################
# Line-addressable pieces of the file-scope code. In the Perl each of these is inline text at the line(s)
# in its name; here each is a function so that tests/test_pyserver.py can give it and the cut Perl line the
# same inputs and compare whole tables. main_program() below calls them where the Perl has the text.
###########################################################################################################
def L204_212_load_keys(lines):
    """Perl lines 204-212: the key-file loop. lines: the file's lines as read by <IN>. Returns @keys."""
    global line, parts, keys
    keys = PerlArray()
    nlines = len(lines)
    for line in lines:
        line = chomp(line)
        line = re.sub(r"\s+", "", line, flags=re.ASCII)
        if not re.search(r"^#", line, re.I):
            parts = perl_split(",", line)
            # BUG-COMPAT (Perl line 209): the id is whatever perl makes of the text before the first comma as an
            # array index. An empty line, or one with no number, is index 0, so a blank line anywhere after the
            # line for id 0 erases key 0 (the value stored is undef). A later line for the same id replaces an
            # earlier one. Nothing checks the key here; a bad key is only found when a purchase needs it (1376).
            # Matters because a badge whose id has no usable key ends the server at line 467.
            keys.store(aget(parts, 0), aget(parts, 1), 209, ", <IN> line %d" % nlines, "$parts[0]")
            # print(parts[0], " = ", parts[1], "\n")
    return keys


def L429_gate(cost, credits, row, col, badge_id=None, keys_=None):
    """Perl line 429: the condition that starts a purchase."""
    # BUG-COMPAT (Perl line 429): the first clause compares the price with the credits computed from the
    # cleartext dump (at most 768), before any handshake. The design notes say not to do this. It is the
    # reason item 33 (65536) can never be bought on the published server, and the reason a device that
    # writes its own dump buys everything else. --no-credit-gate removes this one clause.
    return bool((FLAG["no-credit-gate"] or num_le(cost, credits))
                and (not FLAG["fix-missing-key"] or flag_has_key(badge_id, keys_))
                and num_gt(cost, 0) and num_ge(row, 0) and num_ge(col, 0))


def L436_437_credit_bytes(cost):
    """Perl lines 436-437: the price as the two request bytes. Returns (creditH, creditL), one character each."""
    # BUG-COMPAT (Perl lines 436-437): the price is printed with sprintf("%04X") and characters 0-1 and 2-3
    # are taken. "%04X" is a minimum width: 65536 prints as "10000", so the bytes are 0x10 0x00 and the badge
    # is asked for 4096. Line 573 still subtracts the table price, 65536. Any price above 65535 is sent as
    # its first four hex digits; a negative price prints as 16 digits and is sent as 0xFFFF.
    cH = perl_chr(perl_hex(perl_substr(perl_sprintf_X(4, cost), 0, 2)))
    cL = perl_chr(perl_hex(perl_substr(perl_sprintf_X(4, cost), 2, 2)))
    return cH, cL


def L448_checksum(checksum_):
    """Perl line 448: chr((256 - $checksum & 0xFF) & 0xFF). '-' binds tighter than '&'."""
    return perl_chr(perl_and(perl_and(num_sub(256, checksum_), 0xFF), 0xFF))  # convert to zero sum


def L528_529_strip(rc_):
    """Perl lines 527-529: cut the 30-character confirm reply down to the ten cipher bytes."""
    badge_dump_ = rc_
    # BUG-COMPAT (Perl line 528): no /s, so "." does not match byte 0x0A. The four dots cover the frame's
    # status, type, id high and id low. When any of them is 0x0A the header stays on, decrypt() is given
    # 15 53 6D 61 73 68 3F st 04 idH and the checksum test at 550 fails: a badge whose id ends in 0x0A
    # (0x000A, 0x010A, 0x020A) is debited and gets nothing. --fix-newline-regex adds (?s).
    badge_dump_ = re.sub(FLAG_DOTALL() + r"^\x15\x53\x6d\x61\x73\x68\x3f....", "", badge_dump_, count=1)
    # BUG-COMPAT (Perl line 529): the same "." on the frame checksum byte: when it is 0x0A the trailer stays
    # on. Harmless here (only elements 0-9 are used), and not changed by --fix-newline-regex.
    badge_dump_ = re.sub(r".\x0d\x0a\x44\x6f\x6e\x65\x0d\x0a$", "", badge_dump_, count=1)
    return badge_dump_


def L563_once_unchanged(temp_, once):
    """Perl line 563: true when the confirm is to be rejected for carrying the old once."""
    # BUG-COMPAT (Perl line 563): "||", so the confirm is rejected when EITHER not-once byte equals the
    # corresponding byte of the once from the dump. A badge that changed its once, but not both bytes of it,
    # has already been debited and is refused. --fix-notonce-and makes it "both".
    return flag_once_unchanged(perl_chr(temp_[7]) == perl_chr(perl_hex(perl_substr(once, 0, 2))),
                               perl_chr(temp_[8]) == perl_chr(perl_hex(perl_substr(once, 2, 2))))


def L573_postcheck(temp_, cost, badge_info_, flag_first_scan, request):
    """Perl line 573: the comparison after the rescan. temp_: the credits remembered at line 570."""
    # BUG-COMPAT (Perl line 573): the sale is confirmed by comparing two balances, each computed from a
    # cleartext dump: old credits - table price == new credits. (a) The price is the table's, not the amount
    # requested at 436-437, so for item 33 the rescan must show 65536 less, which only a device writing its
    # own dump can show (as a negative number, line 935). (b) Credits include the seen-id count, so one new
    # id seen between the two scans fails the sale after the badge has paid. (c) Nothing ties the rescan to
    # the id that was charged. --postcheck, --fix-rescan-id and --fix-rescan-seen change this line.
    return bool(flag_postcheck(num_eq(num_sub(temp_, cost), badge_info_["credits"]), flag_first_scan, badge_info_, cost, request))


def L875_877_strip(rc_):
    """Perl lines 875-877: cut the 154-character dump reply down to the 138 dump bytes."""
    badge_dump_ = rc_
    badge_dump_ = re.sub(r"^\x91\x53\x6d\x61\x73\x68\x3f", "", badge_dump_, count=1)
    # BUG-COMPAT (Perl line 877): "." does not match 0x0A. When the dump frame's checksum byte is 0x0A the
    # nine trailer characters stay on: parsing is unaffected, but the message to the display computer at
    # line 1134 is 154 bytes instead of 145. --fix-newline-regex adds (?s).
    badge_dump_ = re.sub(FLAG_DOTALL() + r".\x0d\x0a\x44\x6f\x6e\x65\x0d\x0a$", "", badge_dump_, count=1)
    return badge_dump_


def L935_credits(interaction_cnt, spent):
    """Perl line 935: credits from the seen count and the spent field (four hex digits as text)."""
    # BUG-COMPAT (Perl line 935): credits = (bits set in the 96 bitmap bytes) - (the two spent bytes), in
    # perl's signed arithmetic and with no lower bound. The range is -65535 .. 768. A negative balance is
    # stored in the database as a negative number and shown on the display with its minus sign, which the
    # 7-segment table has a glyph for. Both operands come from a cleartext, unchecked dump. The design notes
    # assume a 16-bit unsigned value; --unsigned makes it one (a balance of -1 then reads 65535).
    return flag_credits(num_sub(interaction_cnt, perl_hex(spent)))


def L906_939_parse(badge_dump_, badge_info_):
    """Perl lines 906-939: the dump as upper-case hex strings in %badge_info, the seen count and credits."""
    chars_ = perl_split("", badge_dump_)
    badge_info_["status"] = perl_sprintf_X(2, perl_ord(aget(chars_, 0)))
    badge_info_["type"] = perl_sprintf_X(2, perl_ord(aget(chars_, 1)))
    badge_info_["id"] = perl_sprintf_X(2, perl_ord(aget(chars_, 2))) + perl_sprintf_X(2, perl_ord(aget(chars_, 3)))
    badge_info_["flags"] = perl_sprintf_X(2, perl_ord(aget(chars_, 4)))
    badge_info_["spent"] = perl_sprintf_X(2, perl_ord(aget(chars_, 5))) + perl_sprintf_X(2, perl_ord(aget(chars_, 6)))
    badge_info_["sick_from"] = perl_sprintf_X(2, perl_ord(aget(chars_, 7))) + perl_sprintf_X(2, perl_ord(aget(chars_, 8)))
    badge_info_["egg_from"] = perl_sprintf_X(2, perl_ord(aget(chars_, 9))) + perl_sprintf_X(2, perl_ord(aget(chars_, 10)))
    badge_info_["clicks"] = perl_sprintf_X(2, perl_ord(aget(chars_, 11))) + perl_sprintf_X(2, perl_ord(aget(chars_, 12))) + perl_sprintf_X(2, perl_ord(aget(chars_, 13)))
    badge_info_["sleep_time"] = perl_sprintf_X(2, perl_ord(aget(chars_, 14))) + perl_sprintf_X(2, perl_ord(aget(chars_, 15))) + perl_sprintf_X(2, perl_ord(aget(chars_, 16)))
    badge_info_["active_time"] = perl_sprintf_X(2, perl_ord(aget(chars_, 17))) + perl_sprintf_X(2, perl_ord(aget(chars_, 18))) + perl_sprintf_X(2, perl_ord(aget(chars_, 19)))
    badge_info_["hyper_time"] = perl_sprintf_X(2, perl_ord(aget(chars_, 20))) + perl_sprintf_X(2, perl_ord(aget(chars_, 21))) + perl_sprintf_X(2, perl_ord(aget(chars_, 22)))
    badge_info_["prego_time"] = perl_sprintf_X(2, perl_ord(aget(chars_, 23))) + perl_sprintf_X(2, perl_ord(aget(chars_, 24))) + perl_sprintf_X(2, perl_ord(aget(chars_, 25)))
    badge_info_["died"] = perl_sprintf_X(2, perl_ord(aget(chars_, 26))) + perl_sprintf_X(2, perl_ord(aget(chars_, 27)))
    badge_info_["ate"] = perl_sprintf_X(2, perl_ord(aget(chars_, 28))) + perl_sprintf_X(2, perl_ord(aget(chars_, 29)))
    badge_info_["pooped"] = perl_sprintf_X(2, perl_ord(aget(chars_, 30))) + perl_sprintf_X(2, perl_ord(aget(chars_, 31)))
    badge_info_["knocked_up"] = perl_sprintf_X(2, perl_ord(aget(chars_, 32))) + perl_sprintf_X(2, perl_ord(aget(chars_, 33)))
    badge_info_["quest_id"] = perl_sprintf_X(2, perl_ord(aget(chars_, 34))) + perl_sprintf_X(2, perl_ord(aget(chars_, 35)))
    badge_info_["interaction_cnt"] = 0
    msg_ = ""
    for i_ in range(36, 131 + 1):
        msg_ += perl_sprintf_X(2, perl_ord(aget(chars_, i_)))
        for temp_ in perl_split("", perl_unpack_b(aget(chars_, i_))):
            if num_eq(temp_, 1):
                badge_info_["interaction_cnt"] += 1
    badge_info_["interactions"] = msg_
    badge_info_["credits"] = L935_credits(badge_info_["interaction_cnt"], badge_info_["spent"])
    badge_info_["food"] = perl_sprintf_X(2, perl_ord(aget(chars_, 132)))
    badge_info_["poop"] = perl_sprintf_X(2, perl_ord(aget(chars_, 133)))
    badge_info_["state"] = perl_sprintf_X(2, perl_ord(aget(chars_, 134))) + perl_sprintf_X(2, perl_ord(aget(chars_, 135)))
    badge_info_["once"] = perl_sprintf_X(2, perl_ord(aget(chars_, 136))) + perl_sprintf_X(2, perl_ord(aget(chars_, 137)))
    return badge_info_


# The SQL text, statement by statement (Perl line of the assignment to $sql in the name). Values are pasted
# into the text between quotes, as in the Perl; they are hex strings and numbers produced by the code above.
def sql_373_421(column, badge_id):
    """Perl lines 373, 385, 397, 409, 421."""
    return 'UPDATE badge_data SET ' + column + ' =  1 WHERE id = \'' + S(badge_id) + '\''


def sql_577(badge_id, item, cost):
    return 'INSERT INTO spending (id, item, cost) VALUES(\'' + S(badge_id) + '\', \'' + S(item) + '\', \'' + S(cost) + '\')'


def sql_1079(bi):
    return 'SELECT id FROM badge_data WHERE id = \'' + S(bi["id"]) + '\''


def sql_1091(bi):
    return ('INSERT INTO badge_data (id, active_time, ate, clicks, credits, died, egg_from, flags, food, hyper_time, interaction_cnt, interactions, knocked_up, poop, pooped, prego_time, quest_id, sick_from, sleep_time, spent, state, status, flamingo_code, coyote_code, llama_code, Parrot_code, Peacock_code)\n'
            '\t\t\t\tVALUES(\'' + S(bi["id"]) + '\', \'' + S(bi["active_time"]) + '\', \'' + S(bi["ate"]) + '\', \'' + S(bi["clicks"]) + '\', \'' + S(bi["credits"]) + '\', \'' + S(bi["died"]) + '\', \'' + S(bi["egg_from"]) + '\', \'' + S(bi["flags"]) + '\', \'' + S(bi["food"]) + '\', \'' + S(bi["hyper_time"]) + '\', \'' + S(bi["interaction_cnt"]) + '\', \'' + S(bi["interactions"]) + '\', \'' + S(bi["knocked_up"]) + '\', \'' + S(bi["poop"]) + '\', \'' + S(bi["pooped"]) + '\', \'' + S(bi["prego_time"]) + '\', \'' + S(bi["quest_id"]) + '\', \'' + S(bi["sick_from"]) + '\', \'' + S(bi["sleep_time"]) + '\', \'' + S(bi["spent"]) + '\', \'' + S(bi["state"]) + '\', \'' + S(bi["status"]) + '\',0,0,0,0,0)')


def sql_1096(bi):
    return ('UPDATE badge_data SET active_time = \'' + S(bi["active_time"]) + '\', ate = \'' + S(bi["ate"]) + '\', clicks = \'' + S(bi["clicks"]) + '\', credits = \'' + S(bi["credits"]) + '\', \n'
            '\t\t\t\tdied = \'' + S(bi["died"]) + '\', egg_from = \'' + S(bi["egg_from"]) + '\', flags = \'' + S(bi["flags"]) + '\', food = \'' + S(bi["food"]) + '\', hyper_time = \'' + S(bi["hyper_time"]) + '\', \n'
            '\t\t\t\tinteraction_cnt = \'' + S(bi["interaction_cnt"]) + '\', interactions = \'' + S(bi["interactions"]) + '\', knocked_up = \'' + S(bi["knocked_up"]) + '\', poop = \'' + S(bi["poop"]) + '\', \n'
            '\t\t\t\tpooped = \'' + S(bi["pooped"]) + '\', prego_time = \'' + S(bi["prego_time"]) + '\', quest_id = \'' + S(bi["quest_id"]) + '\', sick_from = \'' + S(bi["sick_from"]) + '\', \n'
            '\t\t\t\tsleep_time = \'' + S(bi["sleep_time"]) + '\', spent = \'' + S(bi["spent"]) + '\', state = \'' + S(bi["state"]) + '\', status = \'' + S(bi["status"]) + '\'\n'
            '\t\t\t\tWHERE id = \'' + S(bi["id"]) + '\'')


def sql_1154(bi):
    return 'SELECT id FROM eggs WHERE id = \'' + S(bi["egg_from"]) + '\''


def sql_1165(bi):
    return 'INSERT INTO eggs (id, count) VALUES(\'' + S(bi["egg_from"]) + '\', 1)'


def sql_1169(bi):
    return 'UPDATE eggs SET count = count + 1 WHERE id = \'' + S(bi["egg_from"]) + '\''


# ---- the helper subs of the flagged Perl copy (its added block), same names ---------------------------
def FLAG_DOTALL():
    """--fix-newline-regex: "(?s)" in front of a pattern makes '.' match 0x0A as well."""
    return "(?s)" if FLAG["fix-newline-regex"] else ""


def flag_credits(v):
    """--unsigned (line 935)."""
    return perl_and(v, 0xFFFF) if FLAG["unsigned"] else v


def flag_has_key(badge_id, keys_):
    """--fix-missing-key (line 429): the same test crypt() and decrypt() make at lines 1376 and 1238."""
    key = aget(keys_, perl_hex(badge_id))
    return key is not None and re.search(r"^[a-f0-9]{20}$", S(key), re.I) is not None


def flag_once_unchanged(high_unchanged, low_unchanged):
    """--fix-notonce-and (line 563)."""
    return (high_unchanged and low_unchanged) if FLAG["fix-notonce-and"] else (high_unchanged or low_unchanged)


def flag_postcheck(published, before, after, price, request):
    """--postcheck, --fix-rescan-id, --fix-rescan-seen (line 573).
    published: result of the published comparison; before / after: badge info of the first scan and of the
    rescan; price: the table price; request: the 16-bit amount that was requested from the badge."""
    if FLAG["fix-rescan-id"] and S(before["id"]) != S(after["id"]):
        P("\t[fix-rescan-id] charged " + S(before["id"]) + " but the rescan was answered by " + S(after["id"]) + "\n")
        return 0
    if FLAG["postcheck"] == "none":
        return 1
    if FLAG["postcheck"] == "spent":
        return num_eq(num_sub(perl_hex(after["spent"]), perl_hex(before["spent"])), request)
    if FLAG["fix-rescan-seen"]:
        # the published comparison, with the rescan's balance computed from the seen count of the first scan
        return num_eq(num_sub(before["credits"], price), flag_credits(num_sub(before["interaction_cnt"], perl_hex(after["spent"]))))
    return published


###########################################################################################################
# Perl lines 124-765: the file-scope program (start-up, then the main loop)
###########################################################################################################
def main_program():
    global cmd, rc, temp, line, vendo, vendo_display, vendo_status, keypad_buffer, keypad_timer
    global last_badge_pres_status, retry_cnt, error, cmd_timer, badge_dump, display_comm_error, chars, badge_info
    global dbh, sql, i, msg, count, sth, row, found, display, badge_ready, creditH, creditL, vonceH, vonceM, vonceL
    global checksum, crypt_a, keys, parts, rcvstring, whixr_buffer, vendo_serial_port

    # ---- Perl lines 124-135 ----
    P("Connect to DB\n")
    dbh = DBI_connect(dsn, db_user, db_password, 125)    # PrintError => 0, RaiseError => 1, AutoCommit => 1

    if not isinstance(dbh, DBI_db):
        P("Error unable to connect to DB exiting.\n")
        perl_exit(-1)

    # ---- Perl lines 137-200: "if(0)" block that drops and creates the three tables. Never runs; the
    # ---- schema it documents is in README.md. The tables must already exist in the database file.

    # ---- Perl lines 202-213 ----
    P("Loading keys\n")
    IN = perl_open_read(key_file)
    if IN is None:
        die("Error unable to open " + key_file, 203, errno=LAST_ERRNO[0])
    L204_212_load_keys(IN)

    # ---- Perl lines 216-235 ----
    cmd = "ls /dev/ttyUSB*"
    rc = "" if FLAG["vendo-port"] != "" else readpipe(cmd)
    # print(rc, "\n")

    P("Finding vendo serial port\n")
    for line in perl_split("\n", rc):
        # print(line, "\n")
        cmd = "udevadm info --name=" + line + " --attribute-walk | grep ATTRS{serial}"
        temp = readpipe(cmd)
        # print(temp, "\n")
        if re.search('"' + vendo_serial_sn + '"', temp, re.I):     # the serial number is used as a pattern, as in the Perl
            P("\tFound vendo USB to serial adapter at " + line + "\n")
            vendo_serial_port = line
    if vendo_serial_port is None or vendo_serial_port == "":
        P("error vendo serial port with SN " + vendo_serial_sn + " not found exiting\n")
        perl_exit(-1)

    # ---- Perl lines 238-240 ----
    P("opening ports\n")
    vendo = open_serial(vendo_serial_port, 57600)
    display = open_serial(display_serial_port, 115200)

    # ---- Perl lines 244-260 ----
    P("Starting main loop\n")

    vendo_display["clear"] = 0
    vendo_display["string"] = "    " + insert_badge_strings[0]
    vendo_display["time"] = 0
    vendo_display["delay"] = 0.25
    vendo_display["count"] = 0
    vendo_display["last"] = ""
    vendo_display["dp1"] = 0
    vendo_display["dp2"] = 0
    vendo_display["dp3"] = 0
    vendo_display["dp4"] = 0
    vendo_display["change"] = 0
    vendo_display["another"] = 0
    vendo_display["countdown"] = 1
    vendo_display["now"] = 0

    # ---- Perl lines 264-760: the main loop ----
    while 1:
        # update display
        update_display(vendo, vendo_display)

        # pick next string to display if counters are up
        # BUG-COMPAT (Perl lines 299, 306, 439-441, 1561): one rand() stream, never seeded by the script,
        # supplies the idle display roll, every phrase choice and the three "vendo once" bytes of a
        # purchase. Whoever watches the display learns the stream's state and so the next once.
        if keypad_buffer != "":
            # do nothing keypad entry screen up
            pass
        elif last_badge_pres_status == 1:
            if display_comm_error[0] == 1 and vendo_display["countdown"] == 0:
                vendo_display["string"] = "    " + pick_random_string(badge_read_error_strings)  # 4 char so no scroll
                vendo_display["dp1"] = 0
                vendo_display["dp2"] = 0
                vendo_display["dp3"] = 0
                vendo_display["dp4"] = 0
                vendo_display["change"] = 0
                vendo_display["another"] = 0
                vendo_display["countdown"] = 1
            elif badge_ready == 1 and vendo_display["countdown"] == 0:
                vendo_display["string"] = "    " + pick_random_string(badge_select_item_strings)  # 4 char so no scroll
                vendo_display["dp1"] = 0
                vendo_display["dp2"] = 0
                vendo_display["dp3"] = 0
                vendo_display["dp4"] = 0
                vendo_display["change"] = 0
                vendo_display["another"] = 0
                vendo_display["countdown"] = 1
            else:
                # do nothing badge plugged in
                pass

        elif vendo_display["countdown"] == 0:
            if perl_int(rand(150)) == 0:
                vendo_display["string"] = "    H00100V00"
                vendo_display["dp1"] = 1
                vendo_display["dp2"] = 1
                vendo_display["dp3"] = 1
                vendo_display["dp4"] = 1
            else:
                vendo_display["string"] = "    " + pick_random_string(insert_badge_strings)
                vendo_display["dp1"] = 0
                vendo_display["dp2"] = 0
                vendo_display["dp3"] = 0
                vendo_display["dp4"] = 0
            vendo_display["countdown"] = 1
            vendo_display["change"] = 0
            vendo_display["another"] = 0

        # check if badge is there
        vendo_status = check_status(vendo)
        # print("Vendo status: " + vendo_status + "\n")

        # check keypad
        if (vendo_status & 0x01) != 0:
            # print("Keypress detected\n")
            keypad_buffer += get_keypad(vendo)
            if keypad_buffer != "":
                if vendo_display["another"] == 0:
                    vendo_display["clear"] = 1
                vendo_display["another"] = 1
                keypad_timer = perl_time()
                vendo_display["string"] = "    " + keypad_buffer

                # enter (down arrow / Z) pressed?
                if perl_substr(keypad_buffer, -1, 1) == "Z":
                    # print(keypad_buffer, "\n")
                    keypad_buffer = keypad_buffer[:-1]      # chop
                    if vend_inputs[keypad_buffer] is not None and S(vend_inputs[keypad_buffer]) != "":
                        # print("Selected item " + vend_inputs[keypad_buffer] + "\n")

                        # badge not present
                        # BUG-COMPAT (Perl line 342): the test is the ready flag of the last scan, not the
                        # presence bit. After a gate-passing attempt that ended with the badge gone (line 627
                        # clears the latch, 661-696 then skip the unplug branch) the flag stays 1 with nobody in
                        # the socket, and the keypad keeps acting on the last badge's data.
                        if badge_ready != 1:
                            if num_gt(vend_costs[vend_inputs[keypad_buffer]], 0):
                                # items that can be dispensed
                                vendo_display["string"] = "    " + S(vend_costs[vend_inputs[keypad_buffer]]) + " " + pick_random_string(cost_display_strings)
                                vendo_display["countdown"] = 3  # note +1 due to clear below
                                vendo_display["change"] = 1
                            elif num_gt(vend_costs[vend_inputs[keypad_buffer]], -6):
                                # badge codes
                                vendo_display["string"] = "    " + pick_random_string(badge_not_loaded_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                        else:
                            # badge present see if conditons met to dispense
                            # BUG-COMPAT (Perl line 355): the quest item is gated on one flag bit of the
                            # cleartext dump, which unauthenticated IR frames can set on a real badge.
                            if num_eq(vend_inputs[keypad_buffer], 30) and (perl_hex(badge_info["flags"]) & 0x20) == 0:
                                # badge has not completed the quest....
                                vendo_display["string"] = "    " + pick_random_string(quest_not_done_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                            elif num_eq(vend_inputs[keypad_buffer], 34):
                                vendo_display["string"] = "    " + pick_random_string(flamingo_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                                # Update table with info
                                # BUG-COMPAT (Perl lines 373-421): codes 34-38 write a flag into the row of
                                # whatever id the last accepted dump named; the dump is not authenticated.
                                sql = sql_373_421("flamingo_code", badge_info["id"])
                                dbh.do(sql, 374)

                            elif num_eq(vend_inputs[keypad_buffer], 35):
                                vendo_display["string"] = "    " + pick_random_string(coyote_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                                # Update table with info
                                sql = sql_373_421("coyote_code", badge_info["id"])
                                dbh.do(sql, 386)

                            elif num_eq(vend_inputs[keypad_buffer], 36):
                                vendo_display["string"] = "    " + pick_random_string(llama_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                                # Update table with info
                                sql = sql_373_421("llama_code", badge_info["id"])
                                dbh.do(sql, 398)

                            elif num_eq(vend_inputs[keypad_buffer], 37):
                                vendo_display["string"] = "    " + pick_random_string(Parrot_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                                # Update table with info
                                sql = sql_373_421("Parrot_code", badge_info["id"])
                                dbh.do(sql, 410)

                            elif num_eq(vend_inputs[keypad_buffer], 38):
                                vendo_display["string"] = "    " + pick_random_string(Peacock_strings)
                                vendo_display["countdown"] = 2  # note +1 due to clear below
                                vendo_display["another"] = 0
                                vendo_display["clear"] = 1
                                vendo_display["now"] = 1
                                keypad_buffer = ""

                                # Update table with info
                                sql = sql_373_421("Peacock_code", badge_info["id"])
                                dbh.do(sql, 422)

                            else:

                                # print("Item cost = " + vend_costs[vend_inputs[keypad_buffer]] + " credits\n")
                                # print("Badge has = " + badge_info["credits"] + " credits\n")

                                if L429_gate(vend_costs[vend_inputs[keypad_buffer]], badge_info["credits"], vend_row[vend_inputs[keypad_buffer]], vend_col[vend_inputs[keypad_buffer]], badge_info["id"], keys):
                                    # print("Start Crypto\n")

                                    error = 0

                                    # build up credit packet
                                    # print(sprintf("%04X", vend_costs[vend_inputs[keypad_buffer]]), "\n")
                                    creditH, creditL = L436_437_credit_bytes(vend_costs[vend_inputs[keypad_buffer]])

                                    # BUG-COMPAT (Perl lines 439-441): int(rand(255)) gives 0..254, never 255,
                                    # and the three bytes are the next three draws of the display's stream.
                                    vonceH = perl_chr(perl_int(rand(255)))
                                    vonceM = perl_chr(perl_int(rand(255)))
                                    vonceL = perl_chr(perl_int(rand(255)))
                                    # print("\tPacket contents:\n")
                                    # print("\t\t0x" + badge_info["id"], " badge ID\n")
                                    # print("\t\t0x" + badge_info["once"], " badge ONCE\n")
                                    # print("\t\t0x" + unpack("H*", creditH + creditL), " requested credits\n")
                                    # print("\t\t0x" + unpack("H*", vonceH + vonceM + vonceL), " vendo ONCE\n")
                                    checksum = perl_hex(perl_substr(badge_info["id"], 0, 2)) + perl_hex(perl_substr(badge_info["id"], 2, 2)) + perl_hex(perl_substr(badge_info["once"], 0, 2)) + perl_hex(perl_substr(badge_info["once"], 2, 2)) + perl_ord(creditH) + perl_ord(creditL) + perl_ord(vonceH) + perl_ord(vonceM) + perl_ord(vonceL)
                                    checksum = L448_checksum(checksum)  # convert to zero sum
                                    # print("\t\t0x" + unpack("H*", checksum), " checksum\n")
                                    crypt_a = [perl_chr(perl_hex(perl_substr(badge_info["id"], 0, 2))), perl_chr(perl_hex(perl_substr(badge_info["id"], 2, 2))), perl_chr(perl_hex(perl_substr(badge_info["once"], 0, 2))), perl_chr(perl_hex(perl_substr(badge_info["once"], 2, 2))), creditH, creditL, vonceH, vonceM, vonceL, checksum]
                                    # BUG-COMPAT (Perl line 451): the request is encrypted for whatever id the
                                    # cleartext dump named, with whatever once it named, before the device in the
                                    # socket has proven anything: the server is an encryption oracle.
                                    temp = crypt(badge_info["id"], crypt_a, keys)
                                    # badge id in hex (for key lookup), data to encrypt, array of badge keys

                                    # print("message length = ", length(join("", temp)), "\n")

                                    vendo_display["string"] = pick_random_string(badge_scan_strings)  # 4 char so no scroll
                                    vendo_display["clear"] = 1
                                    # vendo_display["dp1"] = 0
                                    vendo_display["dp2"] = 0
                                    vendo_display["dp3"] = 0
                                    vendo_display["dp4"] = 1
                                    vendo_display["change"] = 0
                                    vendo_display["another"] = 0
                                    vendo_display["now"] = 1
                                    update_display(vendo, vendo_display)  # force a update right now

                                    # BUG-COMPAT (Perl line 467): crypt() returned "" when the id has no usable
                                    # key (1376-1379). @{""} under "use strict" is a fatal error and nothing
                                    # catches it: the server process ends here, after the display update of
                                    # line 465 and before any IR command is sent. 217 of the 768 ids have no
                                    # key in the published key file, and the id comes from a cleartext dump.
                                    rc = send_packet(vendo, perl_chr(0x05) + perl_chr(0x0B) + perl_chr(0x03) + "".join(aref(temp, 467)))
                                    # SPH, ir send command - vendo data len - IR cmd  - data
                                    # BUG-COMPAT (Perl lines 469, 489, 604, 814, 835, 1482, 1542): "$" also matches
                                    # before a final 0x0A, so a reply with one extra newline after "Done\r\n" passes
                                    # these seven tests (the four that use "ne", 726, 737, 1111 and 1806, refuse it).
                                    if not re.search(r"^Done\r\n$", rc):
                                        P("Warning bad packet detected on send crypto got: " + perl_unpack_H(rc) + "\n")
                                        error = 1

                                    # print("Wait for badge to respond\n")
                                    # BUG-COMPAT (Perl lines 475-488): the IR buffer is not emptied before the
                                    # request, so a frame already waiting ends this wait at its first poll and
                                    # is taken as the reply; and nothing below stops the badge acting on the
                                    # request when the server gives up on it.
                                    cmd_timer = perl_time()
                                    while True:
                                        vendo_status = check_status(vendo)
                                        if not ((perl_time() - cmd_timer) < 3 and (vendo_status & 0x02) != 0 and (vendo_status & 0x04) == 0):
                                            break

                                    if (vendo_status & 0x02) == 0 or (vendo_status & 0x04) == 0:
                                        P("Error detected in wait for crypto got status " + S(vendo_status) + "\n")
                                        error = 1

                                    if (vendo_status & 0x04) != 0:
                                        # print("Dump IR buffer\n")
                                        rc = send_packet(vendo, perl_chr(0x06) + perl_chr(0x00))  # get IR buffer 1
                                        if not re.search(r"\r\nDone\r\n$", rc):
                                            P("Warning bad packet detected on get IR buffer got: " + perl_unpack_H(rc) + "\n")
                                            error = 1

                                        if error == 0:
                                            # print("check dump packet\n")
                                            # print("len = " + length(rc) + "\n")
                                            # print(unpack("H*", rc) + "\n")

                                            # len = 154
                                            # 91536d6173683f0102022009000000000200000001000c6200025700012c000f89000000020002000100000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008001000000010000800100000000000080010000800100008000000000010000c0d90c05013028790d0a446f6e650d0a
                                            if len(rc) == 30:
                                                # print("\nDecoding badge dump packet\n")
                                                chars = perl_split("", rc)

                                                if chars[0] != perl_chr(0x15):
                                                    P("Warning packet length incorrect 0x" + perl_sprintf_X(2, perl_ord(chars[0])), "\n")
                                                    error = 1
                                                temp = ""
                                                if error == 0:
                                                    for i in range(1, 6 + 1):
                                                        temp += chars[i]
                                                    i = 7
                                                    if temp != "Smash?":
                                                        P("Warning error on Smash? header\n")
                                                        error = 1
                                                if error == 0:
                                                    if chars[8] != perl_chr(0x04):
                                                        P("Warning packet type incorrect 0x" + perl_sprintf_X(2, perl_ord(chars[8])), "\n")
                                                        error = 1

                                                if error == 0:
                                                    badge_dump = L528_529_strip(rc)

                                                    # print(unpack("H*", rc) + "\n")
                                                    # print("Returned packet = ", unpack("H*", badge_dump) + "\n")

                                                    # 01040220 daa5425e10aeb6451d4a

                                                    crypt_a = perl_split("", badge_dump)
                                                    temp = decrypt(badge_info["id"], crypt_a, keys)
                                                    # print("decrypt = ", unpack("H*", join("", crypt_a)), "\n")
                                                    # print("\tPacket contents:\n")
                                                    # print("\t\t0x" + unpack("H*", chr(temp[0]) + chr(temp[1])), " badge ID\n")
                                                    # print("\t\t0x" + unpack("H*", chr(temp[2]) + chr(temp[3]) + chr(temp[4])), " vendo ONCE\n")
                                                    # print("\t\t0x" + unpack("H*", chr(temp[5]) + chr(temp[6])), " requested credits\n")
                                                    # print("\t\t0x" + unpack("H*", chr(temp[7]) + chr(temp[8])), " NOT badge ONCE\n")
                                                    # print("\t\t0x" + unpack("H*", chr(temp[9])), " checksum\n")
                                                    checksum = 0
                                                    for i in range(0, 10):
                                                        checksum += aref(temp, 548)[i]
                                                    i = 10
                                                    if (checksum & 0xFF) != 0:
                                                        P("\tPacket ERROR checksum wrong\n")
                                                        error = 1
                                                    elif perl_uc(perl_unpack_H(perl_chr(temp[0]) + perl_chr(temp[1]))) != perl_uc(badge_info["id"]):
                                                        P("\tPacket ERROR badge ID wrong\n")
                                                        P(perl_unpack_H(perl_chr(temp[0]) + perl_chr(temp[1])) + " ne " + S(badge_info["id"]) + "\n")
                                                        error = 1
                                                    elif perl_chr(temp[2]) + perl_chr(temp[3]) + perl_chr(temp[4]) != vonceH + vonceM + vonceL:
                                                        P("\tPacket ERROR vendo ONCE wrong\n")
                                                        error = 1
                                                    elif perl_chr(temp[5]) + perl_chr(temp[6]) != creditH + creditL:
                                                        P("\tPacket ERROR credits requeted wrong\n")
                                                        error = 1
                                                    elif L563_once_unchanged(temp, badge_info["once"]):
                                                        P("\tPacket ERROR badge ONCE matched (should be different now)\n")
                                                        error = 1
                                                    else:

                                                        P("rescan badge and verify credits taken off\n")

                                                        temp = badge_info["credits"]
                                                        flag_first_scan = PerlHash(badge_info)
                                                        # BUG-COMPAT (Perl line 571): a complete new scan, which
                                                        # overwrites %badge_info. Whatever answers it becomes "the
                                                        # badge": its id is the one written to the spending table
                                                        # at 577, not the id that was charged.
                                                        badge_ready = scan_badge(vendo_display, vendo, badge_info, dump_dump, dbh, display_comm_error, display)

                                                        if L573_postcheck(temp, vend_costs[vend_inputs[keypad_buffer]], badge_info, flag_first_scan, (perl_ord(creditH) << 8) | perl_ord(creditL)):
                                                            P("\tPacket all good. Vend the LOOT!! " + S(vend_inputs[keypad_buffer]) + "\n")

                                                            # update the spending table
                                                            sql = sql_577(badge_info["id"], vend_inputs[keypad_buffer], vend_costs[vend_inputs[keypad_buffer]])
                                                            dbh.do(sql, 578)

                                                            ### Vend stuff here ###
                                                            vendo_display["string"] = pick_random_string(vend_strings)  # 4 char so no scroll
                                                            vendo_display["clear"] = 1
                                                            vendo_display["dp1"] = 0
                                                            vendo_display["dp2"] = 0
                                                            vendo_display["dp3"] = 0
                                                            vendo_display["dp4"] = 0
                                                            vendo_display["change"] = 0
                                                            vendo_display["another"] = 0
                                                            vendo_display["now"] = 1
                                                            update_display(vendo, vendo_display)  # force a update right now

                                                            P("\t\t" + S(vend_row[vend_inputs[keypad_buffer]]) + " " + S(vend_col[vend_inputs[keypad_buffer]]) + "\n")
                                                            rc = send_packet(vendo, perl_chr(0x02) + perl_chr(0x02) + perl_chr(vend_row[vend_inputs[keypad_buffer]]) + perl_chr(vend_col[vend_inputs[keypad_buffer]]))

                                                            # BUG-COMPAT (Perl lines 596-607): the sale is already in
                                                            # the spending table; a dispense that fails or is never
                                                            # confirmed only prints a warning.
                                                            cmd_timer = perl_time()
                                                            while True:
                                                                (count, rcvstring) = vendo.read(1)  # actual read
                                                                if count != 0:
                                                                    rc += rcvstring
                                                                if not (len(rc) < 6 and (perl_time() - cmd_timer) < 20):
                                                                    break

                                                            if not re.search(r"^Done\r\n$", rc):
                                                                P("Warning error detected on dispense got: " + perl_unpack_H(rc) + "\n")
                                                                error = 1

                                                        else:
                                                            P("Error credits not reduced by apropriate ammount post vend\n" + S(temp) + " - " + S(vend_costs[vend_inputs[keypad_buffer]]) + " != " + S(badge_info["credits"]) + "\n")
                                                            error = 1
                                            else:
                                                error = 1

                                    if error != 0:
                                        P("Warning cyrpto error detected\n")

                                    # BUG-COMPAT (Perl line 627): the presence latch is cleared after every
                                    # attempt that passed the gate, so the badge is scanned again on this pass
                                    # (a second rescan per sale: the egg counter at 1150-1171 counts scans, and
                                    # the display computer is sent the dump again). If the last status read at
                                    # 477 had the presence bit clear, the unplug branch at 674 is skipped and the
                                    # ready flag stays 1 with nothing in the socket.
                                    last_badge_pres_status = 0   # rescan badge

                                else:
                                    P("Insuffcient credits\n")
                                    vendo_display["string"] = "    " + S(vend_costs[vend_inputs[keypad_buffer]]) + " credits  " + pick_random_string(insufficient_credits_strings)
                                    vendo_display["countdown"] = 2  # note +1 due to clear below
                                    vendo_display["change"] = 1
                    else:
                        P("invalid entry\n")
                        vendo_display["string"] = "    " + pick_random_string(invalid_selection_strings)
                        vendo_display["countdown"] = 2  # note +1 due to clear below
                    vendo_display["another"] = 0
                    vendo_display["clear"] = 1
                    vendo_display["now"] = 1
                    keypad_buffer = ""

        # check keypad timeout
        if keypad_buffer != "" and keypad_timer + keypad_timeout < perl_time():
            # print("keypad timeout\n")
            vendo_display["another"] = 0
            vendo_display["clear"] = 1
            keypad_buffer = ""

        # check badge present
        # BUG-COMPAT (Perl lines 661-703): these three tests use the status byte of line 318, or the last one
        # read inside a purchase attempt (477). A scan does not refresh it (scan_badge has its own variable).
        if (vendo_status & 0x02) != 0:

            if last_badge_pres_status == 0:
                # print("Badge plug detected\n")

                badge_ready = scan_badge(vendo_display, vendo, badge_info, dump_dump, dbh, display_comm_error, display)
                # BUG-COMPAT (Perl line 668): only the server's string is cleared. Keys pressed during the
                # scan are still queued in the controller and are fetched on the next pass, where they act on
                # the badge just read.
                keypad_buffer = ""  # flush the buffer to prevent accidental vends

                last_badge_pres_status = 1

        else:
            if last_badge_pres_status == 1:
                # print("Badge unplug detected\n")

                # signal whixr badge gone
                temp = "Disp:" + perl_chr(0x00)
                for i in range(0, 138):
                    temp += perl_chr(0x00)
                i = 138
                temp += "\n"
                sendraw(display, temp)

                # print(length(badge_dump), " ", length(temp), "\n")
                # print(unpack("H*", temp), "\n")

                # BUG-COMPAT (Perl lines 689-694): %badge_info is not cleared here or anywhere else. The
                # display-computer commands at 716-740 go on using the last badge's id, flags and egg_from.
                error = 0
                badge_ready = 0
                last_badge_pres_status = 0
                vendo_display["now"] = 1
                vendo_display["clear"] = 1
                vendo_display["countdown"] = 1  # clear will move this to 0

        # check IR buffer full
        if (vendo_status & 0x04) != 0:
            # if there is anyting in the IR buffer at this point just purge it
            # print("IR buffer full\n")
            send_packet(vendo, perl_chr(0x06) + perl_chr(0x00))  # get IR buffer 1

        # check for data from Whixr
        # BUG-COMPAT (Perl lines 706-711): reads until one read times out. A device that keeps sending
        # one byte per read timeout holds the main loop here.
        while True:
            (count, rcvstring) = display.read(1)  # actual read
            if count != 0:
                whixr_buffer += rcvstring
            if not (count != 0):
                break

        # "Vendo:X\n"

        m = re.search(r"Vendo:(.)\n", whixr_buffer)
        if m:
            P("Whixr buffer = 0x" + perl_unpack_H(m.group(1)) + "\n")
            temp = m.group(1)

            if temp == perl_chr(0x01):
                # drop the egg from badge
                # BUG-COMPAT (Perl lines 722-724): no test that a badge is ready or was ever scanned. Before
                # the first scan the fields are undef: perl warns and sends id 0000, egg 0000. After a badge
                # has left, its id and egg_from are still the ones sent.
                P("\nsending clear egg to badge 0x", badge_info.get_warn("id", 'in print', 722), " for egg id 0x", badge_info.get_warn("egg_from", 'in print', 722), "\n")
                temp = perl_chr(perl_hex(perl_substr(badge_info["id"], 0, 2, 723), 723)) + perl_chr(perl_hex(perl_substr(badge_info["id"], 2, 2, 723), 723)) + perl_chr(perl_hex(perl_substr(badge_info["egg_from"], 0, 2, 723), 723)) + perl_chr(perl_hex(perl_substr(badge_info["egg_from"], 2, 2, 723), 723))
                rc = send_packet(vendo, perl_chr(0x05) + perl_chr(0x05) + perl_chr(0x09) + temp)
                # SPH, ir send command - vendo data len - IR cmd  - data
                if rc != "Done\r\n":
                    P("Warning bad packet detected at drop egg got: " + perl_unpack_H(rc) + "\n")
            elif temp == perl_chr(0x02):
                # start the quest

                if (perl_hex(badge_info["flags"], 732, '$badge_info{"flags"} ') & 0x80) != 0 and (perl_hex(badge_info["flags"], 732, '$badge_info{"flags"} ') & 0x10) == 0:
                    P("\nsending start quest to badge 0x", badge_info["id"], "\n")
                    temp = perl_chr(perl_hex(perl_substr(badge_info["id"], 0, 2))) + perl_chr(perl_hex(perl_substr(badge_info["id"], 2, 2)))
                    rc = send_packet(vendo, perl_chr(0x05) + perl_chr(0x03) + perl_chr(0x06) + temp)
                    # SPH, ir send command - vendo data len - IR cmd  - data
                    if rc != "Done\r\n":
                        P("Warning bad packet detected at drop egg got: " + perl_unpack_H(rc) + "\n")

            else:
                # do nothing
                pass

            # purge the buffer
            # BUG-COMPAT (Perl line 747): "^.*" cannot cross a newline. If the buffer holds a 0x0A before
            # "Vendo:", the match at 716 succeeds but this cut does not, and the command is acted on again on
            # every loop pass until more than 20 bytes arrive (750). --fix-newline-regex adds (?s).
            whixr_buffer = re.sub(FLAG_DOTALL() + r"^.*Vendo:(.)\n", "", whixr_buffer, count=1)

        if len(whixr_buffer) > 20:
            whixr_buffer = perl_substr(whixr_buffer, -8)

    # ---- Perl lines 763-765: never reached, the loop above has no exit ----
    dbh.disconnect()
    P("Script done.\n")
    perl_exit(0)


###########################################################################################################
# Perl lines 771-1212
###########################################################################################################
def scan_badge(vendo_display, vendo, badge_info, dump_dump, dbh, display_comm_error, display):
    retry_cnt = 0
    badge_dump = ""
    error = 0
    rc = ""
    cmd_timer = 0
    vendo_status = ""
    chars = []
    temp = ""
    i = 0
    msg = ""
    sql = ""
    sth = ""
    found = 0
    row = []
    badge_ready = 0

    # BUG-COMPAT (Perl lines 797-897): up to ten attempts, each a 2-3 s wait and a 1 s sleep, during which
    # nothing else is served: anything in the socket that does not answer stalls the machine about 40 s.
    while True:
        error = 0

        vendo_display["string"] = pick_random_string(badge_scan_strings)  # 4 char so no scroll
        vendo_display["clear"] = 1
        # vendo_display["dp1"] = 0
        vendo_display["dp2"] = 0
        vendo_display["dp3"] = 0
        vendo_display["dp4"] = 1
        vendo_display["change"] = 0
        vendo_display["another"] = 0
        vendo_display["now"] = 1
        update_display(vendo, vendo_display)  # force a update right now

        # BUG-COMPAT (Perl lines 812-834): the IR buffer is not emptied before the dump request. A type-2
        # frame already in it is taken as this badge's dump.
        rc = send_packet(vendo, perl_chr(0x05) + perl_chr(0x01) + perl_chr(0x01))  # send dump command
        # SPH, command - data len - data
        if not re.search(r"^Done\r\n$", rc):
            P("Warning bad packet detected on send dump got: " + perl_unpack_H(rc) + " " + rc + "\n")
            error = 1

        # print("Wait for badge to respond\n")
        cmd_timer = perl_time()
        while True:
            vendo_status = check_status(vendo)

            if not ((perl_time() - cmd_timer) < 3 and (vendo_status & 0x02) != 0 and (vendo_status & 0x04) == 0):
                break

        if (vendo_status & 0x02) == 0 or (vendo_status & 0x04) == 0:
            P("Error detected in scan got status " + S(vendo_status) + "\n")
            error = 1

        if (vendo_status & 0x04) != 0:
            # print("Dump IR buffer\n")
            rc = send_packet(vendo, perl_chr(0x06) + perl_chr(0x00))  # get IR buffer 1
            if not re.search(r"\r\nDone\r\n$", rc):
                P("Warning bad packet detected on get IR buffer got: " + perl_unpack_H(rc) + "\n")
                error = 1

            if error == 0:
                # print("check dump packet\n")
                # print("len = " + length(rc) + "\n")
                # print(unpack("H*", rc) + "\n")

                vendo_display["dp1"] = 1

                # len = 154
                # 91536d6173683f0102022009000000000200000001000c6200025700012c000f89...0d0a446f6e650d0a
                # BUG-COMPAT (Perl lines 849-877): a dump is accepted on length, header and type alone. The
                # frame checksum is not verified, the id is not range-checked or tied to a key, and nothing
                # says the frame answers this request.
                if len(rc) == 154:
                    # print("\nDecoding badge dump packet\n")
                    chars = perl_split("", rc)

                    if chars[0] != perl_chr(0x91):
                        P("Warning packet length incorrect 0x" + perl_sprintf_X(2, perl_ord(chars[0])), "\n")
                        error = 1
                    temp = ""
                    if error == 0:
                        for i in range(1, 6 + 1):
                            temp += chars[i]
                        if temp != "Smash?":
                            P("Warning error on Smash? header\n")
                            error = 1
                    if error == 0:
                        if chars[8] != perl_chr(0x02):
                            P("Warning packet type incorrect 0x" + perl_sprintf_X(2, perl_ord(chars[8])), "\n")
                            error = 1

                    if error == 0:
                        badge_dump = L875_877_strip(rc)

                        # print(unpack("H*", rc) + "\n")
                        # print(unpack("H*", badge_dump) + "\n")
                else:
                    error = 1
            else:
                vendo_display["dp1"] = 0

        if error != 0:
            P("Warning dump error detected\n")
            perl_sleep(1)

        retry_cnt += 1
        if not (retry_cnt < 10 and (vendo_status & 0x02) != 0 and badge_dump == ""):
            break

    # print("exit dump loop\n")

    # dump done decode it or pop up comm error message
    if badge_dump != "":
        # print("Valid dump decode it \n")

        L906_939_parse(badge_dump, badge_info)

        if dump_dump:
            _dump_dump(badge_info)       # Perl lines 944-1075, off in the published file ($dump_dump = 0)

        # check if record exists
        # BUG-COMPAT (Perl lines 1079-1103): every accepted dump creates or overwrites the database row of
        # the id it names, so a device in the socket can write a row for any id.
        sql = sql_1079(badge_info)
        sth = dbh.prepare(sql, 1080)
        sth.execute(1081)
        found = 0
        while True:
            row = sth.fetchrow_array()
            if not row:
                break
            if S(row[0]) == badge_info["id"]:
                found = 1

        if found == 0:
            # insert into table
            sql = sql_1091(badge_info)
            dbh.do(sql, 1093)
        else:
            # Update table with info
            sql = sql_1096(badge_info)
            dbh.do(sql, 1102)

        if (perl_hex(badge_info["flags"]) & 0x10) != 0 and (perl_hex(badge_info["flags"]) & 0x20) == 0 and badge_info["quest_id"] != "0000" and badge_info["quest_id"] != "FFFF":
            # quest started, not complete, and quest id set. Send quest done.
            # (the Perl reads the file-scope %badge_info here, not the reference it was passed; they are the
            # same hash at both call sites)
            temp = perl_chr(perl_hex(perl_substr(badge_info["id"], 0, 2))) + perl_chr(perl_hex(perl_substr(badge_info["id"], 2, 2)))
            rc = send_packet(vendo, perl_chr(0x05) + perl_chr(0x03) + perl_chr(0x0B) + temp)
            # SPH, ir send command - vendo data len - IR cmd  - data
            if rc != "Done\r\n":
                P("Warning bad packet detected at end quest got: " + perl_unpack_H(rc) + "\n")

        display_comm_error[0] = 0

        # signal whixr badge plugged
        # print("to whixr\n")
        temp = "Disp:" + perl_chr(0x01) + badge_dump + "\n"
        # print("Sending " + length(temp) + " bytes total\n")
        sendraw(display, temp)

        # print(length(badge_dump), " ", length(temp), "\n")
        # print(unpack("H*", temp), "\n")

        vendo_display["string"] = "    You have " + S(badge_info["credits"]) + " " + pick_random_string(cost_display_strings)
        vendo_display["dp1"] = 0
        vendo_display["dp4"] = 0
        vendo_display["countdown"] = 3  # note +1 due to clear below
        vendo_display["change"] = 1
        vendo_display["now"] = 1
        vendo_display["clear"] = 1

        if (perl_hex(badge_info["flags"]) & 0x08) != 0:
            # print("Badge was prego from " + badge_info["egg_from"] + "\n")

            # check if record exists
            # BUG-COMPAT (Perl lines 1150-1171): the egg counter counts scans, not eggs: once at insertion
            # and twice more for every purchase attempt that reaches the rescan.
            sql = sql_1154(badge_info)
            sth = dbh.prepare(sql, 1155)
            sth.execute(1156)
            found = 0
            while True:
                row = sth.fetchrow_array()
                if not row:
                    break
                if S(row[0]) == badge_info["egg_from"]:
                    found = 1
            if found == 0:
                # print("Record not found\n")
                sql = sql_1165(badge_info)
                dbh.do(sql, 1166)
            else:
                # print("Record found\n")
                sql = sql_1169(badge_info)
                dbh.do(sql, 1170)

        badge_ready = 1

    else:
        P("Dump failed\n")
        # BUG-COMPAT (Perl lines 1193-1209): %badge_info keeps the previous badge's values after a failed
        # scan; only the ready flag (the return value) says they are stale.
        display_comm_error[0] = 1
        vendo_display["string"] = "    " + pick_random_string(badge_read_error_strings)  # 4 char so no scroll
        vendo_display["clear"] = 1
        vendo_display["dp1"] = 0
        vendo_display["dp2"] = 0
        vendo_display["dp3"] = 0
        vendo_display["dp4"] = 0
        vendo_display["change"] = 0
        vendo_display["another"] = 0
        vendo_display["now"] = 1
        vendo_display["countdown"] = 2  # due to clear above
        update_display(vendo, vendo_display)  # force a update right now

        badge_ready = 0

    return badge_ready
# end sub scan_badge()


def _dump_dump(badge_info):
    """Perl lines 944-1075: the debug listing of a dump, printed only when $dump_dump is set (it is 0)."""
    for temp in sorted(badge_info.keys()):
        P("\t", temp, " => 0x" + S(badge_info[temp]))
        if temp == "status":
            if (perl_hex(badge_info[temp]) & 0x01) != 0:
                P(" Con_start,")
            if (perl_hex(badge_info[temp]) & 0x02) != 0:
                P(" sick")
        elif temp == "type":
            names = {0x00: " Social ping", 0x01: " Request dump", 0x02: " Data dump", 0x03: " Request credits", 0x04: " Confirm credits",
                     0x05: " HBDH", 0x06: " Start quest", 0x07: " Request food", 0x08: " Confirm food", 0x09: " Clear egg",
                     0x0A: " Uber", 0x0B: " End quest", 0x0C: " mine?"}
            P(names.get(perl_hex(badge_info[temp]), " unknown packet"))
        elif temp == "id":
            v = perl_hex(badge_info[temp])
            if v < 0x200:
                P(" Standard badge")
            elif v < 0x240:
                P(" Speaker or turkey baster")
            elif v < 0x280:
                P(" Founder")
            elif v < 0x2A0:
                P(" Vendor or bird seed bag")
            elif v < 0x2C0:
                P(" Outhouse or port-a-potty")
            elif v < 0x2E0:
                P(" Snake oil")
            elif v < 0x2FE:
                P(" Necrollamacon")
            elif v == 0x2FE:
                P(" Start button")
            elif v == 0x2FF:
                P(" Vendo")
            else:
                P(" Unknown badge type")
        elif temp == "flags":
            v = perl_hex(badge_info[temp])
            for bit, text in ((0x01, " Con started,"), (0x02, " Has / Had pink eye,"), (0x04, " Pink eye cured,"), (0x08, " Has a egg,"),
                              (0x10, " Quest started,"), (0x20, " Quest done,"), (0x40, " Uber!,"), (0x80, " Is dead")):
                if (v & bit) != 0:
                    P(text)
        elif temp == "state":
            v = perl_hex(perl_substr(badge_info[temp], 0, 2))
            if (v & 0x03) == 0:
                P(" Badge is dead or precon,")
            elif (v & 0x03) == 1:
                P("\t\tBadge is sleeping,")
            elif (v & 0x03) == 2:
                P(" Badge is active,")
            else:
                P(" Badge is hyper,")
            for bit, text in ((0x04, " egg led on,"), (0x08, " stomach led on,"), (0x10, " inc amber logo,"), (0x20, " inc red logo,"),
                              (0x40, " inc green logo,"), (0x80, " inc blue logo,"), (0x01, " Logo tick,"), (0x02, " poo led on,"),
                              (0x04, " !!PostCon enabled!!,"), (0x08, " egg up,")):     # all read the first state byte, as in the Perl
                if (v & bit) != 0:
                    P(text)
        P("\n")


###########################################################################################################
# Perl lines 1215-1349
###########################################################################################################
def decrypt(badge_id_hex, temp, keys_in):
    global parts, i
    badge_id = perl_hex(badge_id_hex)
    keys = PerlArray(keys_in)

    key = PerlArray()           # byte array # const_bbytes long
    crypt = PerlArray(temp)     # # const_bbytes long
    line = ""

    # Speck 80 bit key / block constants
    const_wbytes = 5
    const_bbytes = 2 * const_wbytes
    const_rounds = 26

    # variables needed
    byte_i = 0
    byte_j = 0
    byte_c0 = ""
    byte_k0 = ""
    int32_ac = 0
    int32_ak = 0

    # print("\tdecrypt data\n\t\tGet badge key\n")
    if keys[badge_id] is None or not re.search(r"^[a-f0-9]{20}$", S(keys[badge_id]), re.I):
        P("Error key for badge " + S(badge_id) + " missing or corrupt\n")
        return ""
    # print("\t\tkey = " + keys[badge_id] + "\n")
    keys[badge_id] = re.sub(r"0x", "", keys[badge_id], count=1, flags=re.I)
    parts = perl_split("", keys[badge_id])
    i = 0
    while i < len(keys[badge_id]):
        key.store(i // 2, perl_hex(S(aget(parts, i)) + S(aget(parts, i + 1))))
        i += 2

    #######################################
    ### NOTE the key and crypt arrays will get scrambled as part of this function
    #######################################

    # convert from char to decimal values (perl thing)
    for byte_i in range(0, len(crypt)):
        crypt[byte_i] = perl_ord(crypt[byte_i])

    # cycle key
    for byte_i in range(0, const_rounds):
        byte_k0 = key[0 + const_wbytes]
        int32_ak = 0

        for byte_j in range(0, const_wbytes - 1):
            int32_ak += key[byte_j] + key[byte_j + 1 + const_wbytes]
            key[byte_j + const_wbytes] = (int32_ak)
            key[byte_j + const_wbytes] = key[byte_j + const_wbytes] & 0xFF  # only needed due to perl not having byte vars
            int32_ak = perl_shr(int32_ak, 8)
        int32_ak += key[const_wbytes - 1] + byte_k0
        key[const_wbytes - 1 + const_wbytes] = int32_ak
        key[const_wbytes - 1 + const_wbytes] = key[const_wbytes - 1 + const_wbytes] & 0xFF  # only needed due to perl not having byte vars
        key[const_wbytes] = key[const_wbytes] ^ byte_i
        key[const_wbytes] = key[const_wbytes] & 0xFF  # only needed due to perl not having byte vars
        byte_k0 = key[const_wbytes - 1]
        for byte_j in range(const_wbytes - 1, 0, -1):
            key[byte_j] = ((key[byte_j] << 3) | (key[byte_j - 1] >> 5)) ^ key[byte_j + const_wbytes]
            key[byte_j] = key[byte_j] & 0xFF  # only needed due to perl not having byte vars
        key[0] = ((key[0] << 3) | (byte_k0 >> 5)) ^ key[0 + const_wbytes]
        key[0] = key[0] & 0xFF  # only needed due to perl not having byte vars

    # start decrypt
    for byte_i in range(const_rounds - 1, -1, -1):
        for byte_j in range(0, const_wbytes):
            key[byte_j] = key[byte_j] ^ key[byte_j + const_wbytes]
            crypt[byte_j] = crypt[byte_j] ^ crypt[byte_j + const_wbytes]

        byte_k0 = key[0]
        byte_c0 = crypt[0]
        for byte_j in range(0, const_wbytes - 1):
            key[byte_j] = ((key[byte_j] >> 3) | (key[byte_j + 1] << 5))
            key[byte_j] = key[byte_j] & 0xFF  # only needed due to perl not having byte vars
            crypt[byte_j] = ((crypt[byte_j] >> 3) | (crypt[byte_j + 1] << 5))
            crypt[byte_j] = crypt[byte_j] & 0xFF  # only needed due to perl not having byte vars

        key[const_wbytes - 1] = ((key[const_wbytes - 1] >> 3) | (byte_k0 << 5))
        key[const_wbytes - 1] = key[const_wbytes - 1] & 0xFF  # only needed due to perl not having byte vars
        crypt[const_wbytes - 1] = ((crypt[const_wbytes - 1] >> 3) | (byte_c0 << 5))
        crypt[const_wbytes - 1] = crypt[const_wbytes - 1] & 0xFF  # only needed due to perl not having byte vars
        key[0 + const_wbytes] = key[0 + const_wbytes] ^ byte_i
        key[0 + const_wbytes] = key[0 + const_wbytes] & 0xFF  # only needed due to perl not having byte vars

        for byte_j in range(0, const_wbytes):
            crypt[byte_j + const_wbytes] = crypt[byte_j + const_wbytes] ^ key[byte_j]
            crypt[byte_j + const_wbytes] = crypt[byte_j + const_wbytes] & 0xFF  # only needed due to perl not having byte vars

        int32_ak = 0
        int32_ac = 0
        for byte_j in range(0, const_wbytes):
            # the two running differences go negative; perl's ">>" and "&" then work on the value as an
            # unsigned 64-bit number (perl_shr, perl_and), which is what makes the borrow come out right
            int32_ak += key[byte_j + const_wbytes] - key[byte_j]
            key[byte_j + const_wbytes] = int32_ak
            key[byte_j + const_wbytes] = perl_and(key[byte_j + const_wbytes], 0xFF)  # only needed due to perl not having byte vars
            int32_ak = perl_shr(int32_ak, 8)

            int32_ac += crypt[byte_j + const_wbytes] - crypt[byte_j]
            crypt[byte_j + const_wbytes] = int32_ac
            crypt[byte_j + const_wbytes] = perl_and(crypt[byte_j + const_wbytes], 0xFF)  # only needed due to perl not having byte vars
            int32_ac = perl_shr(int32_ac, 8)

        byte_k0 = key[const_wbytes - 1 + const_wbytes]
        byte_c0 = crypt[const_wbytes - 1 + const_wbytes]
        for byte_j in range(const_wbytes - 1, 0, -1):
            key[byte_j + const_wbytes] = key[byte_j - 1 + const_wbytes]
            crypt[byte_j + const_wbytes] = crypt[byte_j - 1 + const_wbytes]
        key[0 + const_wbytes] = byte_k0
        crypt[0 + const_wbytes] = byte_c0

    # print("\t\tdecrypt = ")
    # print_array(crypt)

    return crypt
# end sub decrypt()


###########################################################################################################
# Perl lines 1352-1451
###########################################################################################################
def crypt(badge_id_hex, temp, keys_in):
    global parts, i
    badge_id = perl_hex(badge_id_hex)
    keys = PerlArray(keys_in)

    key = PerlArray()           # byte array # const_bbytes long
    crypt = PerlArray(temp)     # # const_bbytes long
    line = ""

    # Speck 80 bit key / block constants
    const_wbytes = 5
    const_bbytes = 2 * const_wbytes
    const_rounds = 26

    # variables needed
    byte_i = 0
    byte_j = 0
    byte_c0 = ""
    byte_k0 = ""
    int32_ac = 0
    int32_ak = 0

    # print("\tencrypt data\n\t\tGet badge key\n")
    # BUG-COMPAT (Perl lines 1376-1379): a missing or malformed key is reported with a print and the empty
    # string; the caller at 451/467 does not look (see line 467).
    if keys[badge_id] is None or not re.search(r"^[a-f0-9]{20}$", S(keys[badge_id]), re.I):
        P("Error key for badge " + S(badge_id) + " missing or corrupt\n")
        return ""
    # print("\t\tkey = " + keys[badge_id] + "\n")
    parts = perl_split("", keys[badge_id])
    i = 0
    while i < len(keys[badge_id]):
        key.store(i // 2, perl_hex(S(aget(parts, i)) + S(aget(parts, i + 1))))
        i += 2

    #######################################
    ### NOTE the key and crypt arrays will get scrambled as part of this function
    #######################################

    # convert from char to decimal values (perl thing)
    for byte_i in range(0, len(crypt)):
        crypt[byte_i] = perl_ord(crypt[byte_i])

    for byte_i in range(0, const_rounds):
        byte_c0 = crypt[0 + const_wbytes]
        byte_k0 = key[0 + const_wbytes]
        int32_ac = 0
        int32_ak = 0

        for byte_j in range(0, const_wbytes - 1):
            int32_ac += crypt[byte_j] + crypt[(byte_j + 1) + const_wbytes]
            crypt[byte_j + const_wbytes] = int32_ac ^ key[byte_j]
            crypt[byte_j + const_wbytes] = crypt[byte_j + const_wbytes] & 0xFF  # only needed due to perl not having byte vars
            int32_ac = perl_shr(int32_ac, 8)

            int32_ak += key[byte_j] + key[(byte_j + 1) + const_wbytes]
            key[byte_j + const_wbytes] = int32_ak
            key[byte_j + const_wbytes] = key[byte_j + const_wbytes] & 0xFF  # only needed due to perl not having byte vars
            int32_ak = perl_shr(int32_ak, 8)

        int32_ac += crypt[const_wbytes - 1] + byte_c0
        crypt[(const_wbytes - 1) + const_wbytes] = int32_ac ^ key[const_wbytes - 1]
        crypt[(const_wbytes - 1) + const_wbytes] = crypt[(const_wbytes - 1) + const_wbytes] & 0xFF  # only needed due to perl not having byte vars

        int32_ak += key[const_wbytes - 1] + byte_k0
        key[(const_wbytes - 1) + const_wbytes] = int32_ak
        key[(const_wbytes - 1) + const_wbytes] = key[(const_wbytes - 1) + const_wbytes] & 0xFF  # only needed due to perl not having byte vars
        key[const_wbytes] = key[const_wbytes] ^ byte_i
        key[const_wbytes] = key[const_wbytes] & 0xFF  # only needed due to perl not having byte vars

        byte_c0 = crypt[const_wbytes - 1]
        byte_k0 = key[const_wbytes - 1]
        for byte_j in range(const_wbytes - 1, 0, -1):
            crypt[byte_j] = (crypt[byte_j] << 3 | (crypt[byte_j - 1] >> 5)) ^ crypt[byte_j + const_wbytes]
            crypt[byte_j] = crypt[byte_j] & 0xFF  # only needed due to perl not having byte vars
            key[byte_j] = ((key[byte_j] << 3) | (key[(byte_j - 1)] >> 5)) ^ key[byte_j + const_wbytes]
            key[byte_j] = key[byte_j] & 0xFF  # only needed due to perl not having byte vars
        crypt[0] = ((crypt[0] << 3) | (byte_c0 >> 5)) ^ crypt[0 + const_wbytes]
        crypt[0] = crypt[0] & 0xFF  # only needed due to perl not having byte vars
        key[0] = ((key[0] << 3) | (byte_k0 >> 5)) ^ key[0 + const_wbytes]
        key[0] = key[0] & 0xFF  # only needed due to perl not having byte vars
    # print("\t\tcrypt = ")
    # print_array(crypt)

    # convert from decimal values to char (perl thing)
    for byte_i in range(0, len(crypt)):
        crypt[byte_i] = perl_chr(crypt[byte_i])

    return crypt
# end sub crypt()


###########################################################################################################
# Perl lines 1454-1466
###########################################################################################################
def print_array(byte_input):
    byte_i = 0

    P("0x")
    for byte_i in range(0, len(byte_input)):
        P(perl_sprintf_X(2, byte_input[byte_i]))
    P("\n")

    return
# end sub print_array()


###########################################################################################################
# Perl lines 1469-1529
###########################################################################################################
def get_keypad(sph):
    rc = ""
    cmd = perl_chr(0x04) + perl_chr(0x00)
    parts = []
    part = ""
    data = ""
    i = 0
    cnt = 0

    rc = send_packet(sph, cmd)
    # SPH, command - data len - data
    if not re.search(r"\r\nDone\r\n$", rc):
        P("Warning bad packet detected got: " + perl_unpack_H(rc) + "\n")
    else:
        parts = perl_split("", rc)
        # BUG-COMPAT (Perl lines 1486-1519): every byte between the count byte and the last eight is taken
        # as a key code, whatever the count byte says; a mismatch only prints a warning. Only the end of
        # the reply is checked, so any reply that ends "\r\nDone\r\n" is read as keys.
        i = 1
        while i < len(parts) - 8:
            cnt += 1
            part = perl_ord(parts[i])
            if part > 0 and part <= 9:
                data += S(part)
            elif part == 10:
                data += S(0)
            elif part == 11:
                data += "A"
            elif part == 12:
                data += "B"
            elif part == 13:
                data += "C"
            elif part == 14:
                data += "D"
            elif part == 15:
                data += "E"
            elif part == 16:
                data += "F"
            elif part == 17:
                data += "G"
            elif part == 18:
                data += "H"
            elif part == 19:
                data += "U"
            elif part == 20:
                data += "Z"
            else:
                P("Warning invalid key value detected: " + S(part) + "\n")
            i += 1
        if cnt != perl_ord(aget(parts, 0)):
            P("Warning key count recvd (" + S(cnt) + ") does not match expected value: " + S(perl_ord(aget(parts, 0))) + "\n")
    # print(data + " => " + unpack("H*", rc) + "\n")

    # bit 0 = key presses
    # bit 1 = Badge present
    # bit 2 = IR buffer 1 full

    return data
# end sub get_keypad()


###########################################################################################################
# Perl lines 1532-1555
###########################################################################################################
def check_status(sph):
    rc = ""
    cmd = perl_chr(0x03) + perl_chr(0x00)
    data = 0

    rc = send_packet(sph, cmd)
    # SPH, command - data len - data
    # BUG-COMPAT (Perl line 1542): a reply that does not match reads as status 0: no keys, no badge, no
    # frame. One bad reply with a badge in the socket is taken as an unplug (674), and inside a wait it ends
    # the wait as an error. "." does not match 0x0A, so a status byte of 0x0A is such a reply; "$" lets one
    # extra trailing 0x0A through.
    if not re.search(r"^(.)Done\r\n$", rc):
        P("Warning bad packet detected got: " + perl_unpack_H(rc) + "\n")
    else:
        data = perl_ord(perl_substr(rc, 0, 1))
    # print(data + " => " + unpack("H*", rc) + "\n")

    # bit 0 = key presses
    # bit 1 = Badge present
    # bit 2 = IR buffer 1 full

    return data
# end sub check_status()


###########################################################################################################
# Perl lines 1558-1564
###########################################################################################################
def pick_random_string(string_array):
    string_array = list(string_array)

    i = perl_int(rand(len(string_array)))

    return string_array[i]
# end sub pick_random_string()


###########################################################################################################
# Perl lines 1567-1821
###########################################################################################################
def update_display(sph, display):
    global rc        # BUG-COMPAT (Perl line 1804): the sub assigns the file-scope $rc (no "my"). Every
    #                  reader of $rc in the file-scope code reassigns it first, so nothing observable follows.

    translate = PerlHash()
    parts = []
    cmd = ""
    temp = ""

    # Translation table
    translate[" "] = 0b00000000
    translate["0"] = 0b01111110
    translate["1"] = 0b00110000
    translate["2"] = 0b01101101
    translate["3"] = 0b01111001
    translate["4"] = 0b00110011
    translate["5"] = 0b01011011
    translate["6"] = 0b01011111
    translate["7"] = 0b01110000
    translate["8"] = 0b01111111
    translate["9"] = 0b01111011
    translate["A"] = 0b01110111
    translate["a"] = 0b01110111
    translate["B"] = 0b00011111  # top, top right, bottom right, bottom, bottom left, top left, middle
    translate["b"] = 0b00011111
    translate["C"] = 0b01001110
    translate["c"] = 0b00001101
    translate["D"] = 0b00111101
    translate["d"] = 0b00111101
    translate["E"] = 0b01001111
    translate["e"] = 0b01001111
    translate["F"] = 0b01000111
    translate["f"] = 0b01000111
    translate["G"] = 0b01011110
    translate["g"] = 0b01011110
    translate["H"] = 0b00110111
    translate["h"] = 0b00010111
    translate["I"] = 0b00000110
    translate["i"] = 0b00000110
    translate["J"] = 0b00111100
    translate["j"] = 0b00111100
    translate["K"] = 0b01010111
    translate["k"] = 0b01010111
    translate["L"] = 0b00001110
    translate["l"] = 0b00001110
    translate["M"] = 0b01010101
    translate["m"] = 0b01010101
    translate["N"] = 0b00010101
    translate["n"] = 0b00010101
    translate["O"] = 0b01111110
    translate["o"] = 0b00011101
    translate["P"] = 0b01100111
    translate["p"] = 0b01100111
    translate["Q"] = 0b01110011
    translate["q"] = 0b01110011
    translate["R"] = 0b00000101
    translate["r"] = 0b00000101
    translate["S"] = 0b01011011
    translate["s"] = 0b01011011
    translate["T"] = 0b01000110
    translate["t"] = 0b00001111
    translate["U"] = 0b00111110
    translate["u"] = 0b00011100
    translate["V"] = 0b00011000
    translate["v"] = 0b00011000
    translate["W"] = 0b00101010
    translate["w"] = 0b00101010
    translate["X"] = 0b01001001
    translate["x"] = 0b01001001
    translate["Y"] = 0b00111011
    translate["y"] = 0b00111011
    translate["Z"] = 0b01101101
    translate["z"] = 0b01101101
    translate["_"] = 0b00001000
    translate["-"] = 0b00000001
    translate["["] = 0b01001110
    translate["]"] = 0b01111000
    translate["("] = 0b01001110
    translate[")"] = 0b01111000
    translate["|"] = 0b00000110
    translate["="] = 0b01000001
    translate["\'"] = 0b00000010

    # top, top right, bottom right, bottom, bottom left, top left, middle

    if perl_hires_time() > display["time"] or display["now"] == 1:
        # print("Updating display\n")

        display["now"] = 0

        if len(display["string"]) <= 4 or display["count"] - 1 > len(display["string"]) or display["clear"] == 1:
            # print("clear display counter\n")
            display["count"] = 0
            display["clear"] = 0
            if display["countdown"] > 0:
                display["countdown"] -= 1
        elif display["count"] - 1 > len(display["string"]) or display["clear"] == 1:
            # (the Perl repeats two of the three tests here; this branch cannot be taken)
            # print("clear display counter\n")
            display["count"] = 0
            display["clear"] = 0
            if display["countdown"] > 0:
                display["countdown"] -= 1

        parts = perl_split("", display["string"])

        # load command and length
        cmd = perl_chr(0x01) + perl_chr(0x05)

        #	byte 0   bit 7 N/U, bits 6-0 digit 1 (left): top, top right, bottom right, bottom, bottom left, top left, middle
        #	byte 1   bit 7 digit 1 decimal point, bits 6-0 digit 2
        #	byte 2   bit 7 digit 2 decimal point, bits 6-0 digit 3
        #	byte 3   bit 7 digit 3 decimal point, bits 6-0 digit 4 (right)
        #	byte 4   bit 7 digit 4 decimal point, bit 6 lower led, bit 5 upper led, bits 4-0 N/U

        # load left most byte (bit 7 unused no decimal point)
        if aget(parts, display["count"]) is None or aget(parts, display["count"]) == "":
            temp = translate[" "]
        else:
            temp = translate[aget(parts, display["count"])]
        if temp is None or S(temp) == "":
            temp = translate[" "]
        cmd += perl_chr(temp)

        # load left mid byte (bit 7 dp 1)
        if aget(parts, display["count"] + 1) is None or aget(parts, display["count"] + 1) == "":
            temp = translate[" "]
        else:
            temp = translate[aget(parts, display["count"] + 1)]
        if temp is None or S(temp) == "":
            temp = translate[" "]
        # tack on the DP led value
        if display["dp1"] != 0:
            temp = temp | 0x80
        cmd += perl_chr(temp)

        # load right mid byte (bit 7 dp 1)
        if aget(parts, display["count"] + 2) is None or aget(parts, display["count"] + 2) == "":
            temp = translate[" "]
        else:
            temp = translate[aget(parts, display["count"] + 2)]
        if temp is None or S(temp) == "":
            temp = translate[" "]
        # tack on the DP led value
        if display["dp2"] != 0:
            temp = temp | 0x80
        cmd += perl_chr(temp)

        # load right most byte (bit 7 dp 1)
        if aget(parts, display["count"] + 3) is None or aget(parts, display["count"] + 3) == "":
            temp = translate[" "]
        else:
            temp = translate[aget(parts, display["count"] + 3)]
        if temp is None or S(temp) == "":
            temp = translate[" "]
        # tack on the DP led value
        if display["dp3"] != 0:
            temp = temp | 0x80
        cmd += perl_chr(temp)

        # load extra leds (bit 7 dp 1, bit 6 lower led, bit 5 upper led)
        temp = 0x00
        # tack on the DP led value
        if display["dp4"] != 0:
            temp = temp | 0x80
        # tack on the make another selection led value
        if display["another"] != 0:
            temp = temp | 0x40
        # tack on the exact change led value
        if display["change"] != 0:
            temp = temp | 0x20
        cmd += perl_chr(temp)

        if cmd != display["last"]:
            rc = send_packet(sph, cmd)
            # SPH, command - data len - data
            if rc != "Done\r\n":
                P("Warning bad packet detected got: " + perl_unpack_H(rc) + "\n")

        else:
            # print("String same no update\n")
            pass

        display["last"] = cmd
        display["count"] += 1
        display["time"] = display["delay"] + perl_hires_time()

    return
# end sub update_display()


###########################################################################################################
# Perl lines 1826-1845
###########################################################################################################
def send_packet(sph, payload):
    global count     # the Perl sub uses the file-scope $count

    string = ""
    rcvstring = ""

    payload = "Vendo" + payload + perl_chr(0x0D) + perl_chr(0x0A)
    sendraw(sph, payload)

    # BUG-COMPAT (Perl lines 1836-1842): a reply is "whatever arrives until one read times out". There is
    # no length or terminator, so a late reply is read as the answer to the next command, and a reply that
    # pauses longer than the read timeout is cut in two.
    string = ""
    while True:
        (count, rcvstring) = sph.read(1)  # actual read
        if count != 0:
            string += rcvstring
        if not (count != 0):
            break

    return string
# end sub send_packet()


###########################################################################################################
# Perl lines 1848-1860
###########################################################################################################
def sendraw(sph, raw):
    global count     # the Perl sub uses the file-scope $count

    count = sph.write(raw)
    if count != len(raw):
        P("Error on send of: " + raw + "\n")
        perl_exit(-1)

    return
# end sub sendraw()


###########################################################################################################
# Perl lines 1869-1952
# this function configures and opens the serial port.
# arguments
# 	serial port
# returns
# 	serial port handle
###########################################################################################################
def open_serial(serial_port, baud_rate):
    count = 0
    string = ""
    serial_handle = ""

    P("Opening the serial port ", serial_port, "\n")

    if FLAG["any-os"] or re.search(r"linux", OSNAME, re.I):
        # For Linux
        serial_handle = DeviceSerialPort.new(serial_port)     # actualy opens the serial port
        if not serial_handle:
            die("Can't open " + serial_port + ": " + perl_os_error() + "\n", 1907, errno=LAST_ERRNO[0])

        # configure the port
        serial_handle.baudrate(baud_rate)
        serial_handle.databits(8)
        serial_handle.stopbits(1)
        serial_handle.handshake("none")
        serial_handle.binary("T")  # just say Yes (Win 3.x option)
        serial_handle.parity_enable(0)
        serial_handle.parity("none")
        serial_handle.debug(0)
        serial_handle.read_char_time(5)  # needed for read timeouts avg time between read char
        serial_handle.read_const_time(100)  # needed for read timeouts total = (avg * bytes) + const
        serial_handle.buffers(4096, 4096)
        serial_handle.write_settings()  # actualy use the settings above

    else:
        P("Error unsupported OS detected got: ", OSNAME, "\n")
        perl_exit(-1)

    # this code clears the read buffer (just read all the chars in until its empty)
    count = 1  # inital value to start while loop
    while count == 1:
        (count, string) = serial_handle.read(1)  # read 1 byte
        # print(string)

    return serial_handle
# end sub open_serial()


###########################################################################################################
###########################################################################################################
# Perl interpreter semantics. Nothing below is in Vendo_server.pl: it is what perl 5 (64-bit integers,
# 8-byte doubles) does with the lines above. Strings are Python str holding one character per byte
# (code points 0-255), which is how perl treats the bytes read from a serial port.
###########################################################################################################
###########################################################################################################
IV_MIN = -(1 << 63)
IV_MAX = (1 << 63) - 1
UV_MAX = (1 << 64) - 1
_INF = float("inf")

OSNAME = "linux" if sys.platform.startswith("linux") else sys.platform      # perl's $^O
STDOUT_AUTOFLUSH = [False]                                                  # perl's $|
LAST_ERRNO = [0]                                                            # perl's $!


class PerlDie(Exception):
    """perl's die(): message on stderr, then exit with $! if that is non-zero, else 255."""

    def __init__(self, message, errno=0):
        Exception.__init__(self, message)
        self.message = message
        self.errno = errno


def die(message, perl_line, errno=0, suffix=""):
    if not message.endswith("\n"):
        message += " at " + PERL_SCRIPT + " line " + str(perl_line) + suffix + ".\n"
    raise PerlDie(message, errno)


def warn(message, perl_line, suffix=""):
    """A warning perl prints under "use warnings" and carries on."""
    sys.stderr.write(message + " at " + PERL_SCRIPT + " line " + str(perl_line) + suffix + ".\n")
    sys.stderr.flush()


def perl_exit(n):
    raise SystemExit(n & 0xFF)


def S(v):
    """A value as perl prints it: undef is "", an integer its digits, a float %.15g."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "1" if v else ""
    if isinstance(v, int):
        return str(v)
    if v != v:
        return "NaN"
    if v == _INF:
        return "Inf"
    if v == -_INF:
        return "-Inf"
    return "%.15g" % v


def P(*args):
    """perl's print(LIST) to STDOUT: the items joined with nothing between them, as bytes."""
    data = "".join(S(a) for a in args).encode("latin-1", "replace")
    sys.stdout.buffer.write(data)
    if STDOUT_AUTOFLUSH[0] or (b"\n" in data and sys.stdout.isatty()):
        sys.stdout.buffer.flush()


_WS = r"[ \t\n\r\f\v]*"
_INT_RE = re.compile(_WS + r"([+-]?\d+)" + _WS + r"\Z")
_EXP_RE = re.compile(_WS + r"([+-]?(?:\d+\.?\d*|\.\d+)[eE][+-]?\d+)" + _WS + r"\Z")
_PREFIX_RE = re.compile(_WS + r"([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)")
_INFNAN_RE = re.compile(_WS + r"([+-]?)(?:(inf(?:inity)?)|(nan))", re.I)


def _scalar(v):
    """A perl scalar as perl's numeric operators see it: (i, f). i is the integer perl works with exactly
    (IV or UV), or None when perl works with the double f.
      undef                       the double 0.0
      integer                     itself while it fits 64 bits
      double                      an integer if it is one and below 2**53 in size, otherwise the double
      string of digits            the integer, with optional sign and surrounding white space ("0 but true" is 0)
      string with an exponent     an integer if its value is one and fits 64 bits, otherwise a double
      any other string            the double perl reads from its start ("12.0" is 12.0, "12abc" is 12.0,
                                  "0x10" is 0.0, "abc" and "" are 0.0); perl warns for all but the first form"""
    if v is None:
        return None, 0.0
    if isinstance(v, bool):
        return (1 if v else 0), None
    if isinstance(v, int):
        return (v, None) if IV_MIN <= v <= UV_MAX else (None, float(v))
    if isinstance(v, float):
        if v == v and abs(v) < 9007199254740992.0 and v == int(v):
            return int(v), None
        return None, v
    if len(v) == 1 and "0" <= v <= "9":
        return ord(v) - 48, None
    m = _INT_RE.match(v)
    if m:
        n = int(m.group(1))
        return (n, None) if IV_MIN <= n <= UV_MAX else (None, float(n))
    if v == "0 but true":
        return 0, None
    m = _EXP_RE.match(v)
    if m:
        f = _atof(m.group(1))
        if f == f and -9223372036854775808.0 <= f < 18446744073709551615.0 and f == int(f):
            return int(f), None
        return None, f
    m = _PREFIX_RE.match(v)
    if m:
        return None, _atof(m.group(1))
    m = _INFNAN_RE.match(v)
    if m:
        if m.group(3):
            return None, float("nan")
        return None, (-_INF if m.group(1) == "-" else _INF)
    return None, 0.0


def _atof(text):
    try:
        return float(text)
    except (ValueError, OverflowError):
        return 0.0


def num(v):
    """perl's numeric value of a scalar: an int (IV/UV) or a float (NV). See _scalar()."""
    i, f = _scalar(v)
    return i if i is not None else f


def _cmp2(a, b):
    ia, fa = _scalar(a)
    ib, fb = _scalar(b)
    if ia is not None and ib is not None:
        return ia, ib
    return (float(ia) if ia is not None else fa), (float(ib) if ib is not None else fb)


def num_lt(a, b):
    a, b = _cmp2(a, b)
    return a < b


def num_le(a, b):
    a, b = _cmp2(a, b)
    return a <= b


def num_gt(a, b):
    a, b = _cmp2(a, b)
    return a > b


def num_ge(a, b):
    a, b = _cmp2(a, b)
    return a >= b


def num_eq(a, b):
    a, b = _cmp2(a, b)
    return a == b


def num_sub(a, b):
    """perl's binary minus: exact on integers while the result fits 64 bits, otherwise in doubles."""
    ia, fa = _scalar(a)
    ib, fb = _scalar(b)
    if ia is not None and ib is not None:
        r = ia - ib
        if IV_MIN <= r <= UV_MAX:
            return r
        if -UV_MAX <= r < IV_MIN:
            return -float(-r)            # valid but out of range for a signed integer: the double nearest to it
    return (float(ia) if ia is not None else fa) - (float(ib) if ib is not None else fb)


def perl_int(v):
    """int(): truncation toward zero. A double too large for a 64-bit integer stays a double."""
    v = num(v)
    if isinstance(v, int):
        return v
    if v != v or v in (_INF, -_INF):
        return v
    if -9223372036854775808.5 < v < 18446744073709551615.5:
        return int(v)
    return float(int(v))


def _index(v):
    """The integer perl makes of a value used as an array subscript (a C cast, clamped at the ends)."""
    v = num(v)
    if isinstance(v, int):
        return v
    if v != v:
        return 0
    if v >= 9223372036854775807.0:
        return IV_MAX
    if v <= -9223372036854775808.0:
        return IV_MIN
    return int(v)


def _uv(v):
    """A number as the unsigned 64-bit value perl's bit operators work on."""
    v = num(v)
    if isinstance(v, float):
        if v != v:
            return 0
        if v >= 18446744073709551616.0:
            return UV_MAX
        if v <= -9223372036854775808.0:
            return 1 << 63
        v = int(v)
    return v & UV_MAX


def perl_and(a, b):
    return _uv(a) & _uv(b)


def perl_shr(a, n):
    return _uv(a) >> n


def perl_hex(s, warn_line=None, warn_name=""):
    """hex(): optional "0x" or "x", then hex digits; a single "_" between digits is skipped; the first
    other character ends the number (perl warns). Past 64 bits the result is a double."""
    if s is None:
        if warn_line is not None:
            warn("Use of uninitialized value " + warn_name + "in hex", warn_line)
        return 0
    s = S(s)
    if s[:1] in ("x", "X"):
        s = s[1:]
    elif s[:2] in ("0x", "0X"):
        s = s[2:]
    value = 0
    overflowed = False
    k = 0
    while k < len(s):
        c = s[k]
        if c in "0123456789abcdefABCDEF":
            if not overflowed:
                if value <= (UV_MAX >> 4):
                    value = (value << 4) | int(c, 16)
                else:
                    overflowed = True
                    value = float(value) * 16.0 + int(c, 16)
            else:
                value = value * 16.0 + int(c, 16)
        elif c == "_" and k + 1 < len(s) and s[k + 1] in "0123456789abcdefABCDEF":
            pass
        else:
            break
        k += 1
    return value


def perl_sprintf_X(width, v):
    """sprintf("%0<width>X"): a minimum width; a negative number prints as its 64-bit two's complement."""
    v = num(v)
    if isinstance(v, float):
        if v != v or v in (_INF, -_INF):
            return S(v).rjust(width, "0")            # perl prints the word, zero-padded: "0Inf", "0NaN", "-Inf"
        if v >= 18446744073709551616.0:
            v = UV_MAX
        elif v < -9223372036854775808.0:
            v = IV_MIN
        else:
            v = int(v)
    if v < 0:
        v += 1 << 64
    return "%0*X" % (width, v)


def perl_substr(s, offset, length=None, warn_line=None):
    """substr() as an rvalue, with perl's offset rules (pp_substr). undef is the empty string (perl warns);
    a start beyond the end gives undef (perl warns)."""
    if s is None and warn_line is not None:
        warn("Use of uninitialized value in substr", warn_line)
    s = S(s)
    curlen = len(s)
    pos1 = offset
    if pos1 < 0 and curlen:
        pos1 += curlen
    outside = pos1 > curlen
    if not outside:
        if length is None:
            pos2 = curlen
        elif length < 0:
            pos2 = curlen + length
        else:
            pos2 = pos1 + length
        if pos2 < 0:
            if pos1 < 0:
                outside = True
            pos2 = 0
        elif pos1 < 0:
            pos1 = 0
    if outside:
        if warn_line is not None:
            warn("substr outside of string", warn_line)
        return None
    if pos2 < pos1:
        pos2 = pos1
    if pos2 > curlen:
        pos2 = curlen
    return s[pos1:pos2]


def perl_chr(v):
    """chr(): the number truncated to an integer; a negative number gives U+FFFD."""
    n = num(v)
    if n < 0:
        return "\ufffd"
    return chr(_index(n))


def perl_ord(s):
    """ord(): code of the first character; 0 for the empty string and for undef."""
    s = S(s)
    return ord(s[0]) if s else 0


def perl_uc(s):
    """uc() on a byte string: only a-z change."""
    return "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in S(s))


def perl_unpack_H(s):
    """unpack("H*", s): two lower-case hex digits per byte."""
    return "".join("%02x" % (ord(c) & 0xFF) for c in S(s))


def perl_unpack_b(s):
    """unpack("b*", s): eight characters "0"/"1" per byte, lowest bit first."""
    return "".join("".join("1" if (ord(c) >> k) & 1 else "0" for k in range(8)) for c in S(s))


def chomp(s):
    return s[:-1] if s.endswith("\n") else s


def perl_split(sep, s):
    """split("SEP", s) for a literal separator: trailing empty fields are dropped; "" splits into characters."""
    s = S(s)
    if sep == "":
        return list(s)
    if s == "":
        return []
    out = s.split(sep)
    while out and out[-1] == "":
        out.pop()
    return out


def aget(array, idx):
    """$array[idx] on a plain list, the way perl reads it: undef (None) outside the array."""
    n = _index(idx)
    if n < 0:
        n += len(array)
    if n < 0 or n >= len(array):
        return None
    return list.__getitem__(array, n)


def aref(v, perl_line):
    """@{$v} / ${$v}[...] under "use strict": fatal unless $v is an array reference."""
    if isinstance(v, list):
        return v
    die("Can't use string (\"" + S(v) + "\") as an ARRAY ref while \"strict refs\" in use", perl_line)


class PerlHash(dict):
    """A perl hash: a key that is not there reads as undef (None)."""

    def __missing__(self, key):
        return None

    def get_warn(self, key, where, perl_line):
        v = self[key]
        if v is None:
            warn("Use of uninitialized value " + where, perl_line)
        return v


class PerlArray(list):
    """A perl array: reading outside it gives undef, a negative index counts from the end, storing past
    the end grows it with undef, and the index is whatever number perl makes of the value used."""

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            return list.__getitem__(self, idx)
        return aget(self, idx)

    def __setitem__(self, idx, value):
        if isinstance(idx, slice):
            return list.__setitem__(self, idx, value)
        self.store(idx, value)

    def store(self, idx, value, perl_line=0, suffix="", name=""):
        if idx is None and perl_line:
            warn("Use of uninitialized value " + name + " in array element", perl_line, suffix)
        elif isinstance(idx, str) and perl_line and not _looks_like_number(idx):
            warn("Argument \"" + _display(idx) + "\" isn't numeric in array element", perl_line, suffix)
        n = _index(idx)
        if n < 0:
            if n + len(self) < 0:
                die("Modification of non-creatable array value attempted, subscript " + str(n), perl_line, suffix=suffix)
            n += len(self)
        while len(self) <= n:
            list.append(self, None)
        list.__setitem__(self, n, value)


_LOOKS_RE = re.compile(r"[ \t\n\r\f\v]*[+-]?(?:(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|inf(?:inity)?|nan)[ \t\n\r\f\v]*\Z", re.I)


def _display(s):
    """A string as perl shows it in the "isn't numeric" warning: control characters as ^X, bytes 0x80-0x9F as
    M-^X, at most 56 characters and then "...". (perl asks the C locale which high bytes are printable; this
    is its answer in a Latin-1 or UTF-8 locale.)"""
    out = ""
    for k, c in enumerate(s):
        if len(out) >= 56:
            return out + "..."
        ch = ord(c) & 0xFF
        if 0x80 <= ch < 0xA0:
            out += "M-"
            ch &= 127
        if ch == 10:
            out += "\\n"
        elif ch == 13:
            out += "\\r"
        elif ch == 12:
            out += "\\f"
        elif ch == 92:
            out += "\\\\"
        elif ch == 0:
            out += "\\0"
        elif 32 <= ch < 127 or ch >= 0xA0:
            out += chr(ch)
        else:
            out += "^" + chr(ch ^ 64)
    return out


def _looks_like_number(s):
    return _LOOKS_RE.match(s) is not None


# ---- rand(): perl >= 5.20 carries its own drand48 ----------------------------------------------------
_RAND_A = 0x5DEECE66D
_RAND_C = 0xB
_RAND_MASK = (1 << 48) - 1
_rand_state = [None]


def srand(seed):
    """srand(N): X = (N mod 2**32) << 16 | 0x330E. perl reads N as text and drops a minus sign."""
    seed = num(seed)
    seed = UV_MAX if isinstance(seed, float) else abs(seed)
    _rand_state[0] = ((seed & 0xFFFFFFFF) << 16) | 0x330E


def rand(n):
    """rand(N): X = (X * 0x5DEECE66D + 0xB) mod 2**48, value N * X / 2**48 as a double. The first call
    without srand() seeds from the operating system, as perl does."""
    if _rand_state[0] is None:
        srand(int.from_bytes(os.urandom(4), "big"))
    _rand_state[0] = (_rand_state[0] * _RAND_A + _RAND_C) & _RAND_MASK
    return n * (_rand_state[0] / 281474976710656.0)


# ---- time, sleep, backticks, open ---------------------------------------------------------------------
def perl_time():
    """time(): whole seconds."""
    return int(time.time())


def perl_hires_time():
    """Time::HiRes::time(): seconds as a double."""
    return time.time()


def perl_sleep(n):
    time.sleep(n)


def readpipe(command):
    """`command`: run by /bin/sh, standard output returned, standard error left alone."""
    try:
        p = subprocess.run(command, shell=True, stdout=subprocess.PIPE)
    except OSError:
        return ""
    return p.stdout.decode("latin-1")


def perl_open_read(path):
    """open(IN, "<", path) followed by <IN> in list context: the lines, each with its "\\n"; None on failure."""
    try:
        with open(path, "rb") as fh:
            data = fh.read().decode("latin-1")
    except OSError as e:
        LAST_ERRNO[0] = e.errno or 0
        return None
    return re.findall(r"[^\n]*\n|[^\n]+", data)


def perl_os_error():
    return os.strerror(LAST_ERRNO[0]) if LAST_ERRNO[0] else ""


# ---- DBI with DBD::SQLite, as the Perl uses it: RaiseError, AutoCommit, SQL as complete text ------------
# A failed statement is fatal (RaiseError) and perl exits with $!. In the emulation harness that is 2 (ENOENT,
# left by SQLite looking for a journal file), so that is what is used here.
DBD_ERRNO = 2

class DBI_db:
    def __init__(self, con):
        self.con = con

    def do(self, sql, perl_line):
        try:
            self.con.execute(sql)
        except sqlite3.Error as e:
            die("DBD::SQLite::db do failed: " + str(e), perl_line, errno=DBD_ERRNO)

    def prepare(self, sql, perl_line):
        return DBI_st(self, sql, perl_line)

    def disconnect(self):
        self.con.close()


class DBI_st:
    def __init__(self, dbh, sql, perl_line):
        self.cursor = None
        try:
            self.cursor = dbh.con.execute(sql)       # DBD::SQLite compiles here; a SELECT has no effect until read
        except sqlite3.Error as e:
            die("DBD::SQLite::db prepare failed: " + str(e), perl_line, errno=DBD_ERRNO)

    def execute(self, perl_line):
        return 1

    def fetchrow_array(self):
        r = self.cursor.fetchone()
        return list(r) if r is not None else []


def DBI_connect(dsn_, user, password, perl_line):
    path = dsn_.split("dbname=", 1)[1] if "dbname=" in dsn_ else dsn_
    try:
        con = sqlite3.connect(path, isolation_level=None, timeout=3.0)
        con.execute("PRAGMA schema_version").fetchall()
    except sqlite3.Error as e:
        errno = 0
        try:                                         # perl exits with $!, which the failed open left set
            open(path, "rb").close()
        except OSError as oe:
            errno = oe.errno or 0
        die("DBI connect('" + dsn_.split(":", 2)[-1] + "','',...) failed: " + str(e), perl_line, errno=errno)
    return DBI_db(con)


# ---- Device::SerialPort, the part of it the Perl uses. UNTESTED ON A REAL PORT. ---------------------------
class DeviceSerialPort:
    """A serial device opened and configured with termios; read(n) waits read_const_time + n * read_char_time
    milliseconds for data, as Device::SerialPort does."""

    @classmethod
    def new(cls, port):
        try:
            fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as e:
            LAST_ERRNO[0] = e.errno or 0
            return None
        self = cls()
        self.fd = fd
        self.baud = 9600
        self.rconst = 0
        self.rtot = 0
        return self

    def baudrate(self, baud):
        self.baud = baud
        return baud

    def databits(self, n):
        return n

    def stopbits(self, n):
        return n

    def handshake(self, name):
        return name

    def binary(self, flag):
        return 1

    def parity_enable(self, flag):
        return flag

    def parity(self, name):
        return name

    def debug(self, flag):
        return flag

    def read_char_time(self, ms):
        self.rtot = ms
        return ms

    def read_const_time(self, ms):
        self.rconst = ms
        return ms

    def buffers(self, rx, tx):
        return 1

    def write_settings(self):
        import termios
        speed = getattr(termios, "B%d" % self.baud)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = termios.IGNBRK                                   # iflag: raw, no flow control
        attrs[1] = 0                                                # oflag: raw
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL     # cflag: 8N1, no modem control
        attrs[3] = 0                                                # lflag: raw
        attrs[4] = speed
        attrs[5] = speed
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        return 1

    def read(self, wanted):
        result = b""
        if wanted <= 0:
            return (0, "")
        while True:
            size = wanted - len(result)
            try:
                ready, _, _ = select.select([self.fd], [], [], (self.rconst + self.rtot * size) / 1000.0)
            except (OSError, ValueError):
                break
            if not ready:
                break
            try:
                got = os.read(self.fd, size)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not got:
                break
            result += got
            if len(result) >= wanted:
                break
        return (len(result), result.decode("latin-1"))

    def write(self, data):
        raw = data.encode("latin-1", "replace")
        try:
            return os.write(self.fd, raw)
        except OSError:
            return 0

    def close(self):
        os.close(self.fd)
        return 1


###########################################################################################################
# Command line and entry point
###########################################################################################################
def flag_usage():
    text = "usage: python3 vendo_server.py [flags]     (no flags = the published server)\n"
    for spec in FLAG_SPEC + PORT_SPEC:
        text += "  --%-22s %s%s\n" % (spec[0] + ("=..." if spec[1] != "" else ""), spec[3],
                                      (" (default: \"" + S(spec[2]) + "\")") if spec[1] != "" and spec[2] is not None else "")
    return text


def parse_flags(argv):
    """The command line as Getopt::Long reads it for the flagged Perl copy: --name, --name=value or
    --name value; no abbreviations. Returns None for a usage error."""
    specs = dict((spec[0], spec) for spec in FLAG_SPEC + PORT_SPEC)
    flags = dict((spec[0], spec[2]) for spec in FLAG_SPEC + PORT_SPEC)
    flags["help"] = 0
    k = 0
    while k < len(argv):
        arg = argv[k]
        k += 1
        if arg == "--":
            if k < len(argv):
                return None
            break
        if not arg.startswith("-") or arg == "-":
            return None
        name = arg[2:] if arg.startswith("--") else arg[1:]
        value = None
        if "=" in name:
            name, value = name.split("=", 1)
        if name == "help" and value is None:
            flags["help"] = 1
            continue
        if name not in specs:
            return None
        kind = specs[name][1]
        if kind == "":
            if value is not None:
                return None
            flags[name] = 1
            continue
        if value is None:
            if k >= len(argv):
                return None
            value = argv[k]
            k += 1
        if kind == "=i":
            # Getopt::Long "=i": optional sign, digits, "_" allowed between them and dropped; the value is
            # then made a number ("007" is 7; one too large for 64 bits becomes a double and prints as 1e+20)
            if not re.match(r"[-+]?_*[0-9][0-9_]*\Z", value):
                return None
            value = num(value.replace("_", ""))
        flags[name] = value
    if flags["postcheck"] not in ("credits", "spent", "none"):
        return None
    return flags


def configure(flags):
    """Apply parsed flags to the settings of Perl lines 7-16 and 78 and reset the file-scope variables."""
    global vendo_serial_sn, vendo_serial_port, display_serial_port, dbfile, dsn, key_file
    FLAG.update(flags)
    vendo_serial_sn = FLAG["vendo-serial-sn"]
    vendo_serial_port = FLAG["vendo-port"]
    display_serial_port = FLAG["display-port"]
    dbfile = FLAG["db-file"]
    dsn = "dbi:SQLite:dbname=" + dbfile
    key_file = FLAG["key-file"]
    _tables()
    _globals()


def run(argv):
    signal.signal(signal.SIGINT, signal.SIG_DFL)       # perl has no handlers: these end the process
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    flags = parse_flags(list(argv))
    if flags is None:
        sys.stderr.write(flag_usage())
        return 2
    if flags["help"]:
        sys.stdout.write(flag_usage())
        return 0
    configure(flags)
    if FLAG["flags-line"]:
        # the active flags, printed once (the start-up line of Vendo_server_flags.pl)
        active = [("--" + s[0] + "=" + S(FLAG[s[0]])) if s[1] != "" else ("--" + s[0]) for s in FLAG_SPEC if S(FLAG[s[0]]) != S(s[2])]
        P("Flags: " + (" ".join(active) or "none (published behaviour)") + "\n")
    if FLAG["seed"] is not None:
        srand(num(FLAG["seed"]))
    try:
        main_program()
    except PerlDie as e:
        sys.stderr.write(e.message)      # stderr first; buffered standard output follows at exit, as with perl
        sys.stderr.flush()
        return e.errno if e.errno else 255
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 0
    return 0


_tables()
_globals()

if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
