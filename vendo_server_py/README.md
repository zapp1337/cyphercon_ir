# vendo_server.py: the Cyphercon 5.3 vending-machine server, ported to Python with its bugs

`vendo_server.py` is a port to Python 3 (standard library only) of `perl/Vendo_server.pl` from the Cyphercon 5.3
(2022) badge release, upstream commit `211c0a6d4745c434b7796604d24386b4ffede251`, MIT licence (carried in the
file's header).

It is meant as a drop-in replacement whose observable behaviour is the Perl's, defect for defect: the same bytes
to the vending controller and to the display computer, the same SQLite statements, the same key-file format, the
same timing constants, the same output, the same ways of dying. Every reproduced defect is marked in the source
with a comment `BUG-COMPAT (Perl line N): ...` and listed in the table below. "Perl line N" always means line N of
the published 1953-line file.

It takes the same flags as the flagged Perl copy in `../vendo_server_flags/` (`Vendo_server_flags.pl`). With no
flags it is the published server.

## Layout

One file, in the Perl's order, so the two can be read side by side.

| Perl | Perl lines | Python |
|---|---|---|
| settings, phrases, tables, file-scope variables | 7-121 | module level, `_tables()`, `_globals()` |
| start-up and main loop | 124-765 | `main_program()` (line 456) |
| scan_badge | 771-1212 | `scan_badge()`, `_dump_dump()` (line 1026) |
| decrypt | 1215-1349 | `decrypt()` (line 1311) |
| crypt | 1352-1451 | `crypt()` (line 1433) |
| print_array | 1454-1466 | `print_array()` (line 1528) |
| get_keypad | 1469-1529 | `get_keypad()` (line 1543) |
| check_status | 1532-1555 | `check_status()` (line 1607) |
| pick_random_string | 1558-1564 | `pick_random_string()` (line 1635) |
| update_display | 1567-1821 | `update_display()` (line 1647) |
| send_packet | 1826-1845 | `send_packet()` (line 1841) |
| sendraw | 1848-1860 | `sendraw()` (line 1868) |
| open_serial | 1869-1952 | `open_serial()` (line 1888) |

Two things are added and kept apart from the translation:

- **Line-addressable pieces** (`L204_212_load_keys`, `L429_gate`, `L436_437_credit_bytes`, `L448_checksum`,
  `L528_529_strip`, `L563_once_unchanged`, `L573_postcheck`, `L875_877_strip`, `L906_939_parse`, `L935_credits`,
  `sql_*`): expressions that are inline in the Perl, given a name so that each can be run against the same Perl
  line cut out of the published file.
- **Perl interpreter semantics**, at the end of the file: what perl itself does and Python does not. Numeric
  value of strings and undef (`_scalar`, `num`), integer-or-double comparison and subtraction (`num_le`, `num_eq`,
  `num_sub`, ...), `hex()`, `sprintf("%02X")`/`("%04X")`, `substr`, `chr`/`ord`, `split`, `unpack("b*")`/`("H*")`,
  `&` and `>>` on negative numbers, arrays and hashes that give undef outside their bounds, `rand`/`srand`
  (perl's own drand48: `X = X * 0x5DEECE66D + 0xB mod 2**48`, seeded `(N mod 2**32) << 16 | 0x330E`), `die` and
  its exit status, warnings, DBI/DBD::SQLite as used, and a termios replacement for `Device::SerialPort`.
  Strings are Python `str` with one character per byte (Latin-1), which is how perl treats serial data.

## Running it

### Emulated (tested)

From `analysis/` of this repository; nothing is transmitted and no serial port is opened:

```
python3 harness/pysim.py attacks              # the proofs of harness/attacks.py against the port
python3 harness/pysim.py attacks E4 E8        # some of them
python3 harness/pysim.py red_matrix --quick   # harness/red_matrix.py against the port
python3 -W ignore -m unittest tests.test_pyserver     # port against the Perl (about seven minutes)
```

In Python: `from pysim import PySim` gives a `harness/sim.py` `Sim` whose server process is the port
(`PySim()`, `PySim(flags=["--no-credit-gate"])`, `PySim(server=attacks.server_variant(gate=False))`).
`with pysim.python_server(): ...` makes every `Sim(...)` created by `harness/attacks.py` and
`harness/red_matrix.py` start the port, without editing them.

The port is started unmodified through `analysis/harness/pyshim.py`, which is to it what `lib/HarnessShim.pm` and
`lib/Device/SerialPort.pm` are to the Perl: the OS is reported as linux, the two shell probes get canned answers,
the two `/home/pi` paths are redirected, and the serial ports are unix sockets.

### On a Raspberry Pi with the real ports (UNTESTED)

This path has not been run. What the code expects is what the Perl expects:

- Linux (the program refuses any other OS unless `--any-os` is given), Python 3 (standard library only; no
  pyserial).
- The SQLite database at `/home/pi/cyphercon2022.db` with the three tables already created (the Perl's
  table-creating block is disabled with `if(0)` and is not ported as code):

  ```
  CREATE TABLE badge_data (id char(4) PRIMARY KEY, active_time char(6), ate char(4), clicks char(6), credits int,
      died char(4), egg_from char(4), flags char(2), food char(2), hyper_time char(6), interaction_cnt int,
      interactions char(192), knocked_up char(4), poop char(2), pooped char(4), prego_time char(6), quest_id char(4),
      sick_from char(4), sleep_time char(6), spent char(4), state char(4), status char(2), flamingo_code bit(1),
      coyote_code bit(1), llama_code bit(1), Parrot_code bit(1), Peacock_code bit(1));
  CREATE TABLE spending (ts timestamp NOT NULL default CURRENT_TIMESTAMP, id char(4), item int, cost int);
  CREATE TABLE eggs (id char(4), count int);
  ```
- The key file at `/home/pi/Tymkrs_Cyphercon_2020_keys.txt`: one `decimal id,20 hex digits` per line, `#` comments.
- The controller board on a USB serial adapter whose serial number is `A6006ZRY` (found with
  `ls /dev/ttyUSB*` and `udevadm info`), 57600 8N1; the display computer on `/dev/ttyAMA0`, 115200 8N1.

```
python3 vendo_server.py                                    # everything as published
python3 vendo_server.py --vendo-port=/dev/ttyUSB0 --key-file=keys.txt --db-file=vendo.db
```

The serial class (`DeviceSerialPort`) opens the device with termios in raw mode and gives `read(1)` the
`read_const_time(100) + read_char_time(5)` = 105 ms timeout of `Device::SerialPort`. It has been driven through a
pseudo-terminal pair only.

## Options

All off by default. Names and meanings are those of `../vendo_server_flags/Vendo_server_flags.pl`
(`--name`, `--name=value` or `--name value`; no abbreviations; a usage error exits with status 2).

| Option | Perl line | Effect |
|---|---|---|
| `--no-credit-gate` | 429 | do not compare the price with the credits from the dump |
| `--red-price=N` | 78 | price of item 33 in the live cost table (default 65536) |
| `--unsigned` | 935 | keep credits as an unsigned 16-bit value |
| `--postcheck=credits\|spent\|none` | 573 | rule applied to the rescan: as published; spent rose by the amount requested; none |
| `--fix-missing-key` | 429 | refuse the sale when the id has no key (published: the process ends at line 467) |
| `--fix-newline-regex` | 528, 747, 877 | let `.` match byte 0x0A |
| `--fix-notonce-and` | 563 | reject the confirm only if both not-once bytes are unchanged |
| `--fix-rescan-id` | 573 | the rescan must be answered by the id that was charged |
| `--fix-rescan-seen` | 573 | ids first seen between the two scans do not fail the sale |
| `--key-file=PATH` | 16 | key file (default `/home/pi/Tymkrs_Cyphercon_2020_keys.txt`) |
| `--db-file=PATH` | 11 | SQLite database (default `/home/pi/cyphercon2022.db`) |
| `--display-port=DEV` | 9 | serial device of the display computer (default `/dev/ttyAMA0`) |
| `--vendo-port=DEV` | 8, 217 | serial device of the controller; empty (default) = find it by serial number |
| `--vendo-serial-sn=SN` | 7 | USB serial number looked for (default `A6006ZRY`; used as a pattern, as in the Perl) |
| `--any-os` | 1904 | do not refuse to run when the OS is not Linux |
| `--seed=N` | - | **this port only.** `srand(N)` before anything else. The Perl never seeds; started under `srand(N)` (`analysis/harness/libdet/HarnessDet.pm` does that from `HARNESS_SRAND`) it draws the same numbers, so both choose the same phrases and once bytes |
| `--flags-line` | - | **this port only.** Print the `Flags: ...` start-up line that `Vendo_server_flags.pl` always prints. Without it the port prints no such line, like the published file |

The four certain modifications are the first four rows; they have the semantics of `server_variant()` in
`analysis/harness/attacks.py` (`gate=False`, `red_cost=N`, `wrap16=True`, `postcheck=...`).

## Reproduced defects

One row per `BUG-COMPAT` marker in the source (39). "Ref" is the entry in `analysis/PROTOCOL.md` section 16
(D..) or `analysis/WRITEUP.md` section 2.1 (S..). Tests are in `analysis/tests/test_pyserver.py`; each one named
runs the Perl and the port on the same inputs and requires the same result.

| Perl line | Behaviour | Ref | In `vendo_server.py` | Test showing both programs doing it |
|---|---|---|---|---|
| 78 | Item 33 (code 1337) is priced 65536: more than the 16-bit request field holds and more than the 768 credits a dump can show. | D18, S9 | `_tables()`, line 173 | LineLevel.test_036_080_tables; Sessions.test_scripted_sessions, session "code 1337: no badge, honest badge, farmed real badge, emulated badge with 768"; Proofs (E4) |
| 204-212 | Key-file loader: the id is perl's number for the text before the first comma, so a blank or non-numeric line is id 0 (a blank line erases key 0); a later line replaces an earlier one; the key itself is not checked. | D28 | `L204_212_load_keys()`, line 245 | LineLevel.test_204_212_key_file; Sessions.test_key_file_oddities_in_a_session |
| 429 | The purchase gate compares the table price with credits computed from the cleartext dump, before any handshake. Item 33 can never pass; a device that writes its own dump passes for everything else. | D19, S1, S9 | `L429_gate()`, line 257 | LineLevel.test_429_gate_odd_values; LineLevel.test_429_gate_every_item_every_credit_value; LineLevel.test_perl_conditions_report; Proofs (E0, E1, E4); Matrix.test_quick_matrix_8_rows |
| 436-437 | sprintf("%04X") then two-character slices: 65536 prints as "10000" and is requested as 0x10 0x00 = 4096; every price above 65535 is sent as its first four hex digits; a negative price as 0xFFFF. | D18 | `L436_437_credit_bytes()`, line 268 | LineLevel.test_436_437_price_to_request_bytes; Sessions.test_scripted_sessions, session "variant, evil badge: price 65536, gate removed, signed credits, rescan credits"; Proofs (E4) |
| 528 | Confirm header strip without /s: "." does not match 0x0A. A badge whose status, type or id byte is 0x0A (ids 0x000A, 0x010A, 0x020A) is debited and gets nothing ("Packet ERROR checksum wrong"). | D16a, S12 | `L528_529_strip()`, line 285 | LineLevel.test_527_529_and_875_877_strip; Sessions.test_scripted_sessions, session "byte 0x0A: an id ending in 0A buys (paid, nothing vended); its neighbour buys normally"; Sessions.test_scripted_sessions, session "byte 0x0A as status, type and frame checksum of the dump and of the confirm"; Proofs (E8) |
| 529 | Confirm trailer strip: a frame checksum of 0x0A leaves the trailer on. No effect on the sale (only elements 0-9 are used). | D16b | `L528_529_strip()`, line 290 | LineLevel.test_527_529_and_875_877_strip; Sessions.test_scripted_sessions, session "byte 0x0A as status, type and frame checksum of the dump and of the confirm" |
| 563 | The confirm is rejected when either not-once byte equals the corresponding old once byte ("\|\|"): 511 of 65536 honest replies are refused after the debit. | - | `L563_once_unchanged()`, line 298 | LineLevel.test_563_not_once; Sessions.test_scripted_sessions, session "bad confirms from the badge: checksum, wrong id, wrong vendo once, wrong amount, one once byte unchanged, wrong type, wrong length" |
| 573 | The sale is verified by old credits - table price == new credits, both from cleartext dumps: (a) the table price, not the amount requested; (b) a new seen id between the scans fails it after the debit; (c) the rescan need not come from the id that paid. | D18, D20, D21, S13, S14 | `L573_postcheck()`, line 307 | LineLevel.test_573_post_check_odd_values; Sessions.test_scripted_sessions, session "the rescan is answered by another id; a new id is seen between the two scans; spent changes by another amount"; Sessions.test_scripted_sessions, session "a real badge reset by IR while it sits in the socket, then two purchases"; Proofs (E4, E9); Matrix.test_quick_matrix_8_rows |
| 877 | Dump trailer strip: a dump frame checksum of 0x0A leaves nine bytes on; the message to the display computer is 154 bytes instead of 145. | D16c | `L875_877_strip()`, line 320 | LineLevel.test_527_529_and_875_877_strip; LineLevel.test_906_939_dump_parser; Sessions.test_scripted_sessions, session "byte 0x0A as status, type and frame checksum of the dump and of the confirm" |
| 935 | credits = seen bits - spent in signed arithmetic, range -65535..768, stored in the database and shown on the display as a negative number. | S9, S15 | `L935_credits()`, line 329 | LineLevel.test_935_credits_every_seen_count_every_spent; LineLevel.test_906_939_dump_parser; Sessions.test_scripted_sessions, session "an id far outside the badge range, an id with a malformed key, credits below zero"; Proofs (E4) |
| 299, 306, 439-441, 1561 | One never-seeded rand() stream supplies the idle roll, every phrase choice and the vendo once bytes: the display leaks the state the once comes from. | S17 | `main_program()`, line 527 | LineLevel.test_019_033_phrases_and_rand; Sessions.test_same_seed_same_phrases_and_once; Sessions.test_seeded_random_sessions |
| 342 | The keypad acts on the ready flag of the last scan, not on presence: after a gate-passing attempt that ended with the badge gone the flag stays 1 and codes still act on the last badge's data. | D23 | `main_program()`, line 596 | Sessions.test_scripted_sessions, session "badge pulled out during the scan, during the wait for the confirm, and during dispensing"; Sessions.test_scripted_sessions, session "badge removed by its own reply: gone when the confirm is read, gone before the rescan" |
| 355 | The quest item (30) is gated on one flag bit of the cleartext dump. | S11 | `main_program()`, line 612 | Sessions.test_scripted_sessions, session "quest item: refused without the flag, sold with it; quest-done sent to a badge that started the quest"; Proofs (E6) |
| 373-421 | Codes 34-38 set a database flag on the row of whatever id the last accepted dump named. | D22, S18 | `main_program()`, line 632 | LineLevel.test_sql_statements; Sessions.test_scripted_sessions, session "the five bird codes with a badge (database flags) and without"; Sessions.test_scripted_sessions, session "badge pulled out during the scan, during the wait for the confirm, and during dispensing" |
| 439-441 | int(rand(255)): each vendo once byte is 0..254, never 255, and is the next draw of the display's stream. | D29, S17 | `main_program()`, line 699 | LineLevel.test_019_033_phrases_and_rand; Sessions.test_seeded_random_sessions |
| 451 | The request is encrypted for whatever id and once the cleartext dump named, before the device has proven anything. | S4-S7 | `main_program()`, line 713 | LineLevel.test_1215_1451_cipher; Sessions.test_scripted_sessions, session "every item code typed with a full emulated badge: one sale or refusal after another"; Proofs (E3) |
| 467 | crypt() returns "" for an id with no usable key and line 467 dereferences it: the process ends ("Can't use string ("") as an ARRAY ref while "strict refs" in use at ... line 467."), exit status 255, after the display update of line 465 and before any IR command. | D17, S10 | `main_program()`, line 732 | Sessions.test_scripted_sessions, session "an id with no key: the server ends at the first purchase that passes the gate"; Sessions.test_key_file_oddities_in_a_session; Sessions.test_seeded_random_sessions; Proofs (E5) |
| 469, 489, 604, 814, 835, 1482, 1542 | "$" also matches before a final 0x0A: a reply with one extra newline passes these tests; the four "ne" comparisons refuse it. | D16f | `main_program()`, line 739 | LineLevel.test_1469_1555_keypad_and_status_replies; Sessions.test_scripted_sessions, session "garbage and truncated replies from the controller, one command at a time"; Sessions.test_scripted_sessions, session "dispense: controller refuses the slot, answers late, answers in two pieces, never answers" |
| 475-488 | The IR buffer is not emptied before the spend request: a frame already waiting is taken as the reply, and the badge may still act on the request. | D25 | `main_program()`, line 747 | Sessions.test_scripted_sessions, session "frames already in the IR buffer: a stray dump read as this badge's dump, a stray frame read as the confirm" |
| 571 | The verify rescan is a full scan that overwrites %badge_info: the spending row carries the id that answered the rescan. | D21, S13 | `main_program()`, line 838 | Sessions.test_scripted_sessions, session "the rescan is answered by another id; a new id is seen between the two scans; spent changes by another amount"; Proofs (E9) |
| 596-607 | The spending row is written before the dispense command; a refused or unanswered dispense (up to 20 s wait) only prints a warning. | - | `main_program()`, line 866 | Sessions.test_scripted_sessions, session "dispense: controller refuses the slot, answers late, answers in two pieces, never answers" |
| 627 | The presence latch is cleared after every gate-passing attempt: a second rescan per sale, and with the badge gone the unplug branch is skipped. | D23, D24 | `main_program()`, line 890 | Sessions.test_scripted_sessions, session "badge removed by its own reply: gone when the confirm is read, gone before the rescan"; Sessions.test_scripted_sessions, session "display computer: commands before any badge, with a ready badge, after it left, and unknown commands" |
| 661-703 | Presence, unplug and IR-purge tests use the status byte read before the keypad handling (or the last one inside a purchase); a scan does not refresh it. | D23 | `main_program()`, line 920 | Sessions.test_scripted_sessions, session "badge pulled out during the scan, during the wait for the confirm, and during dispensing" |
| 668 | After a scan only the server's own string is cleared: keys pressed during the scan are fetched on the next pass and act on the badge just read. | D26b, S16 | `main_program()`, line 928 | Sessions.test_scripted_sessions, session "keys pressed while the machine is scanning act on the badge just read" |
| 689-694 | %badge_info is never cleared: after an unplug the last badge's id, flags and egg_from are still used. | D22 | `main_program()`, line 950 | Sessions.test_scripted_sessions, session "display computer: commands before any badge, with a ready badge, after it left, and unknown commands" |
| 706-711 | The display-computer port is read until one read times out: bytes arriving faster than the read timeout hold the main loop. | S19 | `main_program()`, line 966 | RealClock.test_trickle_from_the_display_computer_holds_the_main_loop |
| 716-740 | Display-computer commands do not test that a badge is ready: before any scan perl warns about undefined values and sends egg-clear for id 0000; afterwards the last badge's id is used. | D22 | `main_program()`, line 984 | Sessions.test_scripted_sessions, session "display computer: commands before any badge, with a ready badge, after it left, and unknown commands" |
| 747 | The buffer cut "^.*Vendo:(.)\n" cannot cross a newline: a 0x0A before the command makes it repeat on every pass until 20 more bytes arrive. | D16e, S19 | `main_program()`, line 1009 | Sessions.test_scripted_sessions, session "display computer: a newline before the command repeats it every pass; long junk; a command split in two" |
| 797-897 | A scan is up to ten attempts of a 2-3 s wait plus 1 s sleep with nothing else served: a silent object in the socket stalls the machine about 40 s. | S20 | `scan_badge()`, line 1043 | Sessions.test_scripted_sessions, session "nothing answers in the socket: ten scan attempts, then keys, then removal" |
| 812-834 | The IR buffer is not emptied before a dump request: a type-2 frame already in it is taken as this badge's dump. | D25 | `scan_badge()`, line 1059 | Sessions.test_scripted_sessions, session "frames already in the IR buffer: a stray dump read as this badge's dump, a stray frame read as the confirm" |
| 849-877 | A dump is accepted on length, header and type only: no frame checksum, no id range, no key check. | D21 | `scan_badge()`, line 1095 | Sessions.test_scripted_sessions, session "an id far outside the badge range, an id with a malformed key, credits below zero"; Sessions.test_scripted_sessions, session "garbage and truncated replies from the controller, one command at a time" |
| 1079-1103 | Every accepted dump inserts or overwrites the database row of the id it names. | S18 | `scan_badge()`, line 1147 | LineLevel.test_sql_statements; Sessions.test_scripted_sessions, session "frames already in the IR buffer: a stray dump read as this badge's dump, a stray frame read as the confirm"; Sessions.test_scripted_sessions, session "an id far outside the badge range, an id with a malformed key, credits below zero" |
| 1150-1171 | The egg counter counts scans: once at insertion and twice more per attempt that reaches the rescan. | D24 | `scan_badge()`, line 1202 | Sessions.test_scripted_sessions, session "display computer: commands before any badge, with a ready badge, after it left, and unknown commands" |
| 1193-1209 | After a failed scan %badge_info still holds the previous badge. | D22 | `scan_badge()`, line 1227 | Sessions.test_scripted_sessions, session "nothing answers in the socket: ten scan attempts, then keys, then removal"; Sessions.test_seeded_random_sessions |
| 1376-1379 | A missing or malformed key is only reported by a print and an empty return value at purchase time ("Error key for badge N missing or corrupt"). | D17 | `crypt()`, line 1456 | LineLevel.test_1215_1451_cipher; Sessions.test_scripted_sessions, session "an id with no key: the server ends at the first purchase that passes the gate" |
| 1486-1519 | Every byte between the count byte and the last eight of a keypad reply is a key code, whatever the count says; only the end of the reply is checked. | - | `get_keypad()`, line 1558 | LineLevel.test_1469_1555_keypad_and_status_replies; Sessions.test_scripted_sessions, session "bad keypad replies: no trailer, wrong count, unknown key codes, a dump where keys were expected" |
| 1542 | A status reply that does not match (empty, garbage, or status byte 0x0A) reads as status 0: taken as an unplug in the main loop, as an error inside a wait. | D16d, D26a | `check_status()`, line 1614 | LineLevel.test_1469_1555_keypad_and_status_replies; Sessions.test_scripted_sessions, session "bad status replies: empty, garbage, a status byte of 0x0A, an extra newline; idle, during a scan, during a sale" |
| 1804 | update_display() assigns the file-scope $rc. Every reader reassigns it first: nothing observable follows. | D26 | `update_display()`, line 1648 | none possible (no observable effect); the sub itself: LineLevel.test_1567_1821_update_display |
| 1836-1842 | A controller reply is whatever arrives until one read times out: a late reply is read as the answer to the next command and a paused reply is cut in two. | - | `send_packet()`, line 1850 | Sessions.test_scripted_sessions, session "garbage and truncated replies from the controller, one command at a time"; Sessions.test_scripted_sessions, session "dispense: controller refuses the slot, answers late, answers in two pieces, never answers"; Sessions.test_seeded_random_sessions |

## Where perl's own semantics were reproduced

Each was checked by running the Perl line or built-in, not from memory (`analysis/tests/pyserver_tables.pl`).

| Matter | What perl does | Test |
|---|---|---|
| `sprintf("%04X")` then `substr` (lines 436-437) | minimum width: 65536 gives "10000", bytes 0x10 0x00; negative numbers print as 16 digits | `LineLevel.test_436_437_price_to_request_bytes` (every integer 0..1114111 and odd values) |
| signed credits (line 935) | integer, -65535..768; 66304 distinct values over 769 x 65536 inputs | `LineLevel.test_935_credits_every_seen_count_every_spent` |
| `.` and `$` in the patterns of lines 528, 529, 877, 1542, 716, 747 | `.` does not match 0x0A; `$` matches before a final 0x0A | `LineLevel.test_527_529_and_875_877_strip` (every byte value at every position), `test_1469_1555_keypad_and_status_replies` |
| line 563 | `||` of two one-byte comparisons | `LineLevel.test_563_not_once` (all 65536 byte pairs, 8 once values) |
| lines 429 and 573 with odd operands | integers compared and subtracted exactly; undef, numeric strings, strings with trailing text, doubles, Inf, NaN as perl takes them | `LineLevel.test_429_gate_odd_values`, `test_573_post_check_odd_values` |
| `hex()` | optional `0x`/`x`, `_` between digits, stops at the first other character, double beyond 64 bits | `LineLevel.test_hex` |
| tables with negative entries; reads outside an array | negative index counts from the end; outside gives undef | `LineLevel.test_036_080_tables` |
| `int(rand(n))` phrase choice | drand48; `--seed N` equals `srand(N)` | `LineLevel.test_019_033_phrases_and_rand` |
| `&`, `>>` on negative numbers in the cipher | unsigned 64-bit | `LineLevel.test_1215_1451_cipher`, `test_perl_builtins` |
| id with no key | fatal at line 467, exit status 255, message naming the line | `Sessions.test_scripted_sessions` |
| uninitialised and non-numeric values that only warn | same values, same warnings on standard error (lines 209, 722, 723, 732) | `LineLevel.test_204_212_key_file`, `Sessions.test_scripted_sessions` |
| `die` exit status | `$!` when set (2 for a missing key file or a failed SQL statement, 13 for an unreadable key file, 21 when the database path is a directory), else 255 | `Sessions.test_start_up_failures`, `Bare.test_started_with_nothing_redirected` |

## What was tested

Everything in this section is a result of `analysis/tests/test_pyserver.py` unless it says otherwise. Each
comparison runs the published Perl (unmodified, perl 5.34.1, DBI 1.643, DBD::SQLite 1.64) and the port
(Python 3.15.2) on the same inputs, on one macOS machine, in emulation.

| Run | Command (from `analysis/`) | Result |
|---|---|---|
| default | `python3 -W ignore -m unittest tests.test_pyserver` | 39 tests: 38 passed, 1 skipped (the 24-row matrix), 406 s |
| long | `PYSERVER_LONG=1 python3 -W ignore -m unittest tests.test_pyserver` | 39 tests: 39 passed, 534 s |
| more random sessions, once | `PYSERVER_SESSIONS=2500 python3 -W ignore -m unittest tests.test_pyserver.Sessions.test_seeded_random_sessions` | passed, 229 s |

**Line level.** The named Perl lines are cut out of the published file as text and evaluated by perl
(`tests/pyserver_tables.pl`); the port's function gets the same inputs; every row is compared.

| Perl lines | Port function | Inputs (all compared, all equal) |
|---|---|---|
| 36-80 | the four tables | 38 codes, 3 x 39 entries, and 15 reads at negative, out-of-range and non-integer indices |
| 204-212 | `L204_212_load_keys` | the published key file (655 slots, 551 usable keys) and four malformed files; resulting array and perl's warnings |
| 429 | `L429_gate` | 6,952 combinations of 83 odd values (integers to 2**64-1, doubles, numeric and non-numeric strings, undef, Inf, NaN); and all 38 codes at every credit value, on the published file and five variants |
| 436-437 | `L436_437_credit_bytes` | every integer 0..1,114,111 and 111 other values |
| 448 | `L448_checksum` | sums 0..2295 and 9 odd values |
| 527-529, 875-877 | `L528_529_strip`, `L875_877_strip` | 7,658 and 39,278 replies: every byte value at every position |
| 563 | `L563_once_unchanged` | all 65,536 byte pairs for 8 once values |
| 573 | `L573_postcheck` | 27,565 (old credits, price, new credits) |
| 906-939 | `L906_939_parse` | 110,390 dumps: all 65,536 spent values, every byte at each bitmap position, 20,000 random, short and long |
| 935 | `L935_credits` | 769 x 65,536 = 50,397,184 inputs, published and `--unsigned` |
| 1079-1169, 373-421, 577 | `sql_*` | the 12 SQL statements for 303 dumps: identical text |
| 1215-1349, 1352-1451 | `decrypt`, `crypt` | 4,984 (id, key, block): every id of the key file, 3,000 random keys, missing and malformed keys |
| 1469-1529, 1532-1555 | `get_keypad`, `check_status` | 291 and 265 controller replies, value and printed warnings |
| 1558-1564, 19-33 | `pick_random_string`, phrase tables | 15 tables (113 phrases); 13 seeds x 3,000 choices; 13 seeds x 6,000 `int(rand(n))` |
| 1567-1821 | `update_display` | 248 display scenarios stepped through time: bytes sent and state after every step |
| - | `perl_hex`, `perl_substr`, `perl_sprintf_X`, `perl_chr`, ... | 66,682 strings through `hex()`; 1,092 `substr` calls; `sprintf`, `chr`, `ord`, `int`, `split`, `unpack`, `uc`, `&`, `>>`, `-` on odd operands |
| `harness/perl_conditions.pl` | report rebuilt on the port's functions | 8 variants: every line of the report except the four that quote Perl source, and the `--json` summary |

**Sessions.** Repeatable mode of `harness/pysim.py`: rand seeded (`--seed N` / `srand(N)` from
`harness/libdet/HarnessDet.pm`), a virtual clock in both programs, a synchronous serial exchange, and events
scheduled against the server's own status polls. Phrases are not normalised: with the same seed both programs
choose the same ones. Compared per session: every byte sent to the controller, every byte sent to the display
computer, standard output and standard error (the script's own path in perl's messages normalised), the three
database tables in full (timestamps as present/absent), the exit status, and the number of status polls.

- 85 scripted sessions, all identical: 25 scenarios on the published server (honest purchases, refusals, invalid
  codes, code 1337, the quest item, bird codes, keypad timeout, a silent socket, the badge pulled out mid-scan /
  mid-sale / mid-dispense, garbage, truncated and late controller replies, bad status and keypad replies, bad
  confirms, byte 0x0A in five places, an id with no key, display-computer commands, stray IR frames, keys during
  a scan, a different id at the rescan, dispense failures); 48 sessions of two attacker tours on each of the 24
  variants (port with flags against the generated Perl copy of `server_variant()`); 12 sessions with item 33
  priced 0, 1, 768, 769, 4095, 65535, 65537, 131072, 1048576, -1, -6 and 4294967296.
- Seeded-random sessions, all identical: 150 in the default run, 600 in the long run, 2,500 in one extra run.
  Every fourth runs on a random variant.
- 6 start-up failures (no key file, unreadable key file, empty database, database path is a directory, missing
  `spending` table, missing `eggs` table): identical, exit statuses 2, 13, 2, 21, 2 and 2 in both programs. 2 key-file
  sessions (a blank line after the line for id 0; the published file): identical, exit statuses 255 and 0.
- In these sessions the id with no key ends both programs at the same point with
  `Can't use string ("") as an ARRAY ref while "strict refs" in use at ... line 467.` and exit status 255.

**Existing proofs** (`harness/attacks.py`, unedited, real clock). E0 to E11 each pass against the Perl and against
the port, with the same printed account (durations, scratch paths and the randomly keyed sniffed frames of E3
left out).

**Attacker matrix** (`harness/red_matrix.py`, unedited, real clock). The port with flags against the generated
Perl copy, attacker by attacker: 8 rows x 4 attackers in the default run, 24 rows x 4 in the long run: 96 of 96
cells equal; the evil badge wins 14 of the 24 on both; the port's column equals the saved Perl results in
`analysis/build/red_matrix.json`. Written to `analysis/build/red_matrix_pyserver_vs_perl.json`.

**Flagged Perl copy** (`../vendo_server_flags/Vendo_server_flags.pl`, same flags to both, repeatable mode): 27
sessions with no flags, 60 with the group A flags, 88 with the group B fix flags (each alone and combined), 13
with group C flags and odd spellings of `--red-price`, 150 random sessions with random flag sets (600 in the long
run), and 8 command lines (usage errors, `--help`): all identical.

**Real clock.** A trickle of bytes from the display computer holds the main loop of both programs (Perl lines
706-711). Both seeded launchers scan a badge and sell an item.

**Without the harness shims.** Started as published on this machine, both programs fail at the database open with
the same message (naming line 125), the same standard output and exit status 2. With paths given as flags and no
OS shim both refuse the OS at line 1904. The port's termios serial class passes a read/write/timeout check
through a pseudo-terminal pair.

**Not part of the test file, run once:** the `sequence` battery of the earlier Perl review (scratch, 213 scripted
real-time runs with its own controller hooks) was pointed at the port by changing one import. Groups 1-7 and X:
196 of 196 records identical to the saved Perl output and to a fresh Perl run. Group T (timing races, 17
records): 11 identical, 6 different; the Perl against its own saved output: 10 identical, 7 different.

## Not tested, and assumptions

- **Real hardware.** No real serial port, controller board, display computer or badge was used. The termios
  serial class was driven through a pseudo-terminal pair only. `udevadm` discovery was answered by the harness.
- **Exit status after a fatal error.** perl exits with `$!` if it is set at that moment. In emulation that was 255
  at line 467 and 2 for a failed SQL statement; the port uses those values. On a Pi with the real
  `Device::SerialPort` the Perl's value could differ.
- **Warning text for non-ASCII bytes** in a malformed key-file line follows perl in a Latin-1/UTF-8 locale.
- **Doubles of magnitude 2**53 or more as operands** of lines 429/573 are compared the way a perl double of that
  size compares; perl scalars that carry both an integer and a double (possible only from arithmetic the server
  never does) were not explored. Prices, credits and table entries are integers in both programs.
- **Wide characters** (above 255) in a dump cannot occur: both programs read bytes.
- **`$dump_dump`** (Perl lines 944-1075, a debug listing that is off in the published file) is ported
  (`_dump_dump`) but not exercised.
- **Table-creation block** (Perl lines 137-200, `if(0)`) is not ported as code; the schema is above.
- **SIGINT/SIGPIPE/SIGTERM** are left at their defaults, as in perl; not compared.
- Time-of-day: the repeatable comparisons use a virtual clock in both programs. On the real clock the two were
  compared through the existing proofs and the attacker matrix, not byte for byte.

## Licence

MIT, as the published file (`Copyright (c) 2022 Wire`); the full text is at the top of `vendo_server.py`.
