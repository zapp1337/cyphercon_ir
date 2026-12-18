# Cyphercon 5.3 badge on real hardware: bench, channels and measured behaviour

Everything here was measured on 2026-12-17 against one real flamingo badge, id `0x01B5` (437), whose key is the
published one (`perl/Tymkrs_Cyphercon_2020_keys.txt`, line 556). The evidence is in `hw/runs/` (file names start
with `2026-12-17_`); each row below names its file. Where this document and `PROTOCOL.md` disagree, this document
wins: the real badge is the oracle, the firmware model (`proto/badge.py`) and the protocol text describe it.

## 1. Bench

| Part | What | Notes |
|---|---|---|
| Host | macOS, Python 3, pyserial and mpremote (`hw/.venv`) | open `/dev/cu.*`, not `/dev/tty.*` (the `tty` device waits for carrier detect) |
| Channel 1 | Tigard V1.1 (FT2232H, serial `TG110191`) + HackIR | Tigard interface A is the UART: `/dev/cu.usbserial-TG1101910`. HackIR J2: 1 V+ (3.3 to 5 V from the Tigard), 2 HackIR TX -> Tigard RX, 3 Tigard TX -> HackIR RX, 4 GND. 4800 8N1 |
| Channel 2 | Cyphercon 9 badge as a bridge | USB CDC `/dev/cu.usbmodem*` (VID 2E8A), any baud. Two bridge programs were used: `portable/c9/hackir_bridge.py` (on the badge's flash, with `c9hw.py`, `c9drv.py`, `font_c9.bin`) for every Cyphercon 9 run up to 18:08, and from 18:17 `portable/c9/hackir_tiny.py` (81 lines, no other file), which the tools push into RAM when they open `--port c9` (`mpremote run --no-follow`). After the change the badge's flash was hashed: identical to the stock backup (`181700_c9_flash_hashes.txt`). Power-cycle or hold red 2 s for the stock firmware. Never send REPL commands (mpremote) while a bridge runs: Ctrl-C is off and the bytes go out on IR |
| Target | flamingo `0x01B5`, a water bottle behind it reflects IR | |

**Only one channel is powered at a time.** IR is a broadcast; two transmitters at once garble each other.

## 2. The two channels

Both are byte-transparent IR bridges with the HackIR contract (PROTOCOL.md 2.4): host bytes go out on IR
unchanged, every byte heard on IR comes back to the host, including the bridge's own transmission (echo).

| Property | Tigard + HackIR | Cyphercon 9 bridge | Evidence |
|---|---|---|---|
| Echo of own frame | yes: the last echo byte of an 11-byte request arrives about 45 ms after the write (section 3) | yes | `bridgecheck`, `c9bridge_echo`, `172603_timing_summary.txt` |
| Receives the badge's frames | yes, see receive errors | yes. In a 20 s window, 34 of 35 frames were identical to the Tigard's copies; the 35th (mid-window) arrived with 3 wrong bytes (offsets 142 to 144, bad checksum) | `c9_passive_vs_tigard`, `timing_150` |
| Receive errors | **frequent.** `0x00` read as `0x80` and `0x01` as `0x21` (the IR receiver module ends long carrier bursts early and the HackIR's PIC samples mid-bit), sometimes with bytes dropped from long runs of `0x00`. In one run 17 frames the Cyphercon 9 bridge heard were missing from the Tigard's decoded stream: in the raw stream 2 differed by a single `00`->`80`, 13 also had bytes dropped, and 2 had other substitutions only (one of them a spend confirm whose flips removed bits). Two flips add `0x100` and cancel in the 8-bit checksum, so a dump can arrive *valid* with extra seen bits: every failure in the Tigard's full test-tool run was this | **rare.** The PIO receiver samples 0.3 bit into each bit and ignores pulses under 0.69 bit; with the RP2040 UART instead, the same bridge read 22 bytes as `0x80` (`c9bridge_rawdump`) against 0 with the PIO receiver (`c9bridge_pio_rawdump`). Some frames still fail: 22 of 303 frame starts in `180432_perltool_c9` did not decode (bit errors) | `170650_chancheck.json`, `170614_channels_tx-c9`, `171256_perltool_tigard.json`, `180432_perltool_c9` |
| Mitigation | `badgectl.Ctl.request_dump(clean=True)` reads two dumps and keeps the seen bits present in both (flips only add bits); a dump with a bad checksum is simply requested again | the same | |
| Transmit damage | **periodic spells in which its frames go out garbled** (the echo comes back with bytes turned to `0x00`, i.e. solid carrier), and the badge ignores them. With the Cyphercon 9 badge unplugged: every ~32 s, each spell spoiling 2 to 3 sends (13 of 120 requests; spells starting at 2, 33, 65, 99, 130, 160 s). Cause not found (HackIR or its supply from the Tigard; powering it from 5 V is the first thing to try) | none seen (20/20 first try) | `172603_timing_summary.txt`, `170650_chancheck.json` |
| Mitigation | `Transport.exchange()` compares the echo with what was sent and resends after 1.5 s, up to twice (safe for spends: a badge that accepted the first copy has a new once and refuses the second). Used for dump requests, spends and the quest and egg frames; frames sent with plain `send()` (`irtool.py` keys, `badgectl` pings, reset and uber, the vending bench) are not checked. `perltool_cases.py` has its own resend (after 1.5 s, up to 3 tries, when neither the echo nor a reply came back): in `171256_perltool_tigard` it sent the uber frame three times, the first two came back damaged, and the badge took one intact copy. It no longer resends uber: a damaged echo can also be our own receiver misreading an intact frame, and a second intact uber hangs the badge | the same code | |
| Noise | stray `ff`/`fd`/`df` bytes while idle, never a valid frame | the PIO receiver drops them | `passive60_raw` |

## 3. Timing

From `hw/timing.py`, which timestamps every received byte as it arrives (the HackIR forwards each IR byte as its
stop bit ends, and its 4800 baud host side is faster than the 3000 baud IR side). 120 dump requests through the
Tigard, badge awake, 104 clean exchanges. **The timing figures come from the printed
summary** (`172603_timing_summary.txt`): that version of `timing.py` did not save per-byte times. The run's raw log
(`172603_timing.log`) has every byte sent and received, without per-byte times. `timing.py` now saves every exchange as JSON.

| Quantity | Measured (summary) | PROTOCOL.md |
|---|---|---|
| Badge pre-reply delay (end of our frame on air to start of its reply) | median 28.7 ms, range 12.6 to 29.2 ms | 2.3 says about 25 ms |
| Dump air time (145 bytes) | median 483.3 ms (range 482.9 to 483.6) = 145 x 3.333 ms: 3000 baud, no gaps between bytes | 2.2 gives 484.3 ms (3.34 ms per byte, rounded) |
| Host write to the last echo byte of an 11-byte request | median 44.7 ms | |

Requests sent less than 0.1 s after the badge's last frame were answered 23/30; from 0.1 s to 1 s, 24/24. The
tools wait 0.25 s after the badge's last frame before sending (`transport.SerialTransport(guard=0.25)`).
Logs: `badgectl`, `once_after_spend`, `deaf_window`.

## 4. Badge behaviour, measured

Every function of the designers' test tool (`perl/Cyphercon_2020_test.pl`, ported in `portable/debugtool.py`)
was run on the badge through each channel by `hw/perltool_cases.py`, one test case per key, each compared with
the firmware model loaded from the badge's own dump. Logs: `171256_perltool_tigard` (22 pass, 10 fail: all
receive flips, 1 skip), `171826_perltool_c9` (29 pass, 3 fail, 1 skip), `172902_perltool_tigard` (eggs and
outhouse, badge awake, 5 pass), `180432_perltool_c9` (badge awake, 28 pass, 1 fail: the hyper timer ran out).

| Behaviour | Result on the badge | PROTOCOL.md |
|---|---|---|
| Dump request from `0x02FF` | 145-byte dump, valid checksum, in every mode. Not every request gets a valid reply, and most that do not were answered and damaged on receive: of the 1007 requests with a clean echo whose raw bytes were logged, 101 hold a damaged dump from the badge (81 recognised by the header bytes, 20 damaged in the header itself) and 26 hold nothing from the badge (18 of them in `172603_timing`, `timing_150` and `clean60`); `spec/vectors/hardware.json` `corpus.dump_request_outcomes`. Test-tool key `r` in `171826_perltool_c9`, logged as lost, was answered each time it was sent (t 1797549511.089, 512.350, 514.823), each dump damaged on receive. The tools ask again | 5.2, confirmed |
| Dump request from `0x0012` (key `s`) | no dump | 5.2, confirmed |
| Once | changes on every dump | 10.4, confirmed |
| Spend (type 03/04), published key | confirmed; spent rises by the amount; the confirm passes the test tool's checks ("Vend the LOOT") | 10, confirmed |
| Spend with a wrong once | silence | 10.3, confirmed |
| Spend for more than available | silence, spent unchanged | 10.3, confirmed |
| Once after an accepted spend | `00:~L`: a second spend with that once and no dump in between is accepted | 10.4, confirmed (`once_after_spend`) |
| Spend after a factory reset | **accepted beyond the credits the dump shows.** The badge checks its RAM seen-count, which the reset does not clear (after the reset and a 1-credit spend the dump showed seen 1, spent 1, credits 0; a 2-credit spend was then confirmed, key `D` in `171826_perltool_c9`) | 7.7 and 5.14 ("not changed: count"), confirmed |
| Pink-eye right after reset + con-start | set at once, `sick_from` = own id: the surviving RAM count passes the pink-eye threshold on the next new id | 7.7 / 5.14, confirmed |
| Own seen bit after a reset | clear until the next power-up | 5.14, confirmed (`c9tiny`) |
| Button press | mode hyper, clicks + 1, food and poop tick on | 5.1, confirmed (`awake`) |
| Pings while **asleep** | not logged: a 767-ping farm logged 0 ids while asleep, 686 ids while awake (hyper) after one button press. Egg (speaker id `0x0200`) not taken while asleep | 6 step 10 (Gate 2), confirmed (`171256_perltool_tigard` farm, `wake_farm`) |
| Food request (`A`, `B`) while asleep | no type 08 | 5.8 "awake only", confirmed |
| Food request while awake | type 08 reply, food minus the amount (244 -> 116 -> 100) | 5.8, confirmed (`180432_perltool_c9`) |
| Speaker ping (`e` `0x0200`, `f` `0x023F`) while **awake** | egg flag set, `egg_from` = the sender | 6 (speaker), confirmed (`172902_perltool_tigard`, `180432_perltool_c9`) |
| Egg clear (`t`, type 09) with the dump's `egg_from` | egg flag cleared (flags `0f` -> `07`) | 5.10, confirmed (`172902_perltool_tigard`) |
| Vendor ping (`i` `0x0260`... sends `0x0280`) while awake | food = 255 - poop | 6 (vendor), confirmed (`180432_perltool_c9`) |
| Outhouse ping (`k` `0x02A0`, `l` `0x02BF`) while awake | poop -> 0, `pooped` + 1 | 6 (outhouse), confirmed (`172902_perltool_tigard`) |
| Snake-oil ids while awake (during a farm) | pink-eye cured flag set | 6 (snake oil), confirmed (`wake_farm` then flags `07`) |
| Quest start (`w`) | quest-started flag set | 5.7, confirmed |
| Quest done (`y`) without a quest token | no change | 5.12, confirmed |
| Uber (`v`), once | uber flag set | 5.11, confirmed. The badge received one intact uber frame (the two earlier copies were garbled on air, see section 2); a second intact one (hang, D1) was not sent |
| Factory reset (`u`) | flags, spent, seen bitmap, mode, food, poop all zero | 5.14, confirmed |
| First dump request right after the reset | answered, received damaged: in `171826_perltool_c9` the request at t 1797549621.543 (1.3 s after the reset frame, clean echo) got the 145-byte dump with its first byte `53` heard as `02`; with `53` restored the checksum holds and the dump is the wiped state (flags, spent, ids, bitmap, food, poop, mode byte all 0; ctrl `01`). The tool's parser needs the whole header, so it logged no reply; the raw bytes show the reply (`spec/vectors/hardware.json` `factory_reset`). In `founder_wake` the first three requests after the reset had damaged echoes and nothing from the badge; the first with a clean echo (t 1797549701.624) was answered, received with a damaged header | not in PROTOCOL.md |
| Con-start ping from `0x02FE` (`a`) after reset | con started, badge asleep | 6, confirmed |
| Con-start ping from founder `0x0240` after reset | `died` = 1 was already there before the ping. The two dumps between the reset (t 1797549690.593) and the ping (t 1797549705.943), answers to the requests at t 1797549701.624 (first seven bytes heard as `5358eb`) and t 1797549704.245 (header intact, byte sum `80`: three `00`->`80` flips in the bitmap), both received damaged, show flags `80` (dead), `died` 1, spent 0, `sick_from` 0, food 0, poop 0, mode byte `00`, ctrl `01`. The answers to the three requests after the ping (t 1797549706.422 and 709.046 damaged, 711.665 valid) show flags `03` (con started, pink eye; dead clear), `sick_from` = own id, `died` 1, food 255, poop 0, mode byte `01` (asleep), `0x0240` seen: the ping revived the dead badge and started the con. Why the reset left it dead is open (`spec/badge.yaml` Q4) | 6 step 7 (revival), confirmed (`founder_wake`) |
| Same ping to a con-started, asleep badge | no change | 6, confirmed |

## 4a. The built-in quest, completed on the badge

`hw/quest.py --port tigard`, 17:48 to 17:59, log `174840_quest.log`. Every step and rate matched PROTOCOL.md:

| Step | Sent on IR | Badge |
|---|---|---|
| quest start | type 06 from `0x02FF` to the badge | quest-started flag (works asleep) |
| feed it down | type 07 from `0x02FF`, amount 167 (must be < food - 81) | food 249 -> 82, type 08 reply |
| starve | nothing; the button kept it in hyper | food -6 per tick (sick + hyper), one tick per about 43 s, poop +2 per tick; 82 -> 4 in 13 ticks |
| death | | next tick borrows: dead flag, mode 0, food 0, died + 1 (PROTOCOL.md 7.5 step 7) |
| quest token | ping from founder `0x0240` while dead | `quest_id` = `0x0240`, revived (food 255, poop 0, asleep) |
| quest done | type 0B from `0x02FF` | quest-done flag: vending item 30 (code `47688283`) is allowed |

Then the reward (`180237_vendo_tigard` log): farm after a button press (675 credits), badge in the bench, keypad
`47688283` + Enter: the server accepted item 30 (quest-done flag), the badge confirmed the 75-credit spend,
dispenser row 4 column 8, rescan spent 75, sale `('01B5', 30, 75)`. Three of the server's later scans got no
reply (status 2) before the next one worked: their echoes were damaged, i.e. Tigard transmit damage (section 2). The
server retries on its own.

The only way to die is starvation while awake (a sleeping badge does not tick), so the button is needed to keep
it awake; a pink-eyed badge starves fastest (6 per tick in hyper). About 10 minutes from food 82.

## 5. Vending machine with the real badge

`hw/vendo_bench.py --socket tigard` runs the vending server (Python port, `cyphercon_ir/vendo_server_py`)
against the emulated controller board, with the controller's IR going out through the Tigard channel. Real
purchase (`172343_vendo_tigard` log): badge scanned (seen 687, credits 687), keypad `42` + Enter, spend confirmed
by the badge, dispenser row 0 column 0, rescan spent 25, credits 662, sale `('01B5', 3, 25)` in the server's
database.

The socket object (`ChannelSocket`) returns from the controller's IR command at once and hands the badge's
reply to the server later (`Sim.ir_inject`), because the server gives up on the controller after about 105 ms
(PROTOCOL.md 13.1) and a dump takes about 0.6 s to arrive.

## 5a. Cyphercon 9 channel: same functions, same results

Runs through `hackir_bridge.py`: `180432_perltool_c9` (badge awake), 28 of 29 test-tool cases pass with real
effects: egg cleared and given (speaker `0x023F`), vendor refill (food = 255 - poop), outhouse (poop 5 -> 1 -> 0),
new ids logged, food requests answered (type 08; food 244 -> 116 -> 100), spends of 1 and 2. The one failure is
the hyper timer running out mid-case (mode hyper -> active on schedule). Vending (`180810_vendo_c9` log): item 42
bought, dispensed row 0 column 0, spent 78 -> 103. Uber, reset and con-start went through this channel earlier
(`171826_perltool_c9`).

Runs through `hackir_tiny.py` (from RAM): `badgectl conformance` (10 checks, the only failure the own seen bit,
correctly clear after the reset; console output, `c9tiny` holds the frames), and the test-tool cases `r C D e t` (5 pass; `181841_perltool_c9`).

**After an accepted spend the badge answers the next request; the raw bytes do not show it missing requests.**
The server's first rescan after the sale in `180810_vendo_c9` (t 1797552501.892, 0.256 s after the confirm, clean
echo) was answered: its raw bytes hold a 145-byte dump from `0x01B5` with an intact header and a bad checksum
(byte sum `fe`); against the dump 3.1 s later it differs in the time counters, the once and one seen-bitmap byte
(frame offset 98: `f8` against `f9`). A receive error, not silence; the server's retry got a valid dump.

Over all logs, the first request with a clean echo sent within 1 s after a confirmed spend (67 cases): 58 valid
replies; 4 replies damaged on receive (`170532_channels_tx-c9` t 1797548756.257, `170758_channels_tx-tigard`
t 1797548905.475, `180810_vendo_c9` above, and `170450_channels_tx-tigard` t 1797548726.3, where the Tigard heard
the dump's first seven bytes as `40b585cda1` and the listen-only Cyphercon 9 receiver heard the same dump with
only `53` read as `52`); 1 silence with raw bytes logged (`171826_perltool_c9` t 1797549607.745, 0.255 s after
the confirm: only idle noise bytes until the next request, which was answered); 4 without a valid reply and
without raw bytes, so a reply lost on receive is not excluded (`badgectl` t 1797546663.769 and t 1797546667.375,
`awake` t 1797546907.995, all 0.029 to 0.055 s after the confirm; `164725_irtool` t 1797547650.19). Of the 9
sent within 0.1 s, 6 were answered and 3 are those without raw bytes. One silence in 36 cases with raw bytes is
not more than dump requests in general (26 silent of the 1007 dump requests with a clean echo and raw bytes;
`spec/vectors/hardware.json` `corpus.dump_request_outcomes`). The unexplained case is the chained spend at
t 1797546667.375 (`hardware.json` `spend_chained_no_reply`): open, not a rule. (The unanswered scans after the
quest-reward sale through the Tigard had damaged echoes: transmit damage.) The server retries scans on its own.

## 6. Recovering a badge

The user's procedure, refined: escalate one step at a time and check with a dump request after each step.
(1) 20 x `0x00` (key `z`), (2) one reset frame and a con-start ping, (3) a second reset only if still silent,
then a button press and a farm to bring the seen list back: one ping per id took about 60 s (`wake_farm`);
`badgectl.py farm` sends each id twice by default (about 2 minutes; `--repeat 1` halves it). A badge that is
asleep logs no pings, so farm only after the button press.
