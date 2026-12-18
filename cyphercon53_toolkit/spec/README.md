# spec/: the Cyphercon 5.3 (2022) badge and vending protocol, machine-readable

This folder, plus `../vectors/protocol_vectors.json`, is meant to be enough to write a compatible badge, vending
machine, IR bridge or debug tool in any language, without the firmware, the Perl or the prose references. The
prose references they were derived from (`../PROTOCOL.md`, `../HARDWARE.md`) and the upstream sources are
provenance only: each rule names them in its `source:` key.

## 1. Index

| File | Specifies | Needed by |
|---|---|---|
| `link.yaml` | the IR link: carrier, modulation, bit rate, framing, bit order, air time; the badge's reply timing; receiver behaviour and how to sample; echo and self-hearing; timing rules (guard, retries, what was measured after an accepted spend and after a reset); the bridge contract (2022 HackIR, Cyphercon 9 badge running `hackir_tiny.py`, the vending controller as an IR endpoint); transmit-only devices | bridge, anything that drives IR |
| `frames.yaml` | frame grammar, checksum, data length by type, status byte, id ranges and classes, the badge's byte-level parser and resync, what the badge transmits, every message type (`00` to `0c`, `de`) with direction, layout, checks in order, states handled, effects, reply and example frames (the badge side of the spend request and the confirm layout included), and the per-frame processing order | everyone |
| `badge.yaml` | the badge as a state machine: 128-byte persistent store and its polarity, volatile RAM state (including the count a reset does not clear), key and own id, the dump byte by byte, the four states and their transitions and timers, the main-loop pass, LFSR, game tick (food, poop, death, undead ids), flags, quest token, seen bitmap and count, boot, factory reset, post-con mode, flash writes, the button, credits as the badge computes them, hardware observations | badge emulator, vending machine (to read a dump), debug tool |
| `crypto.yaml` | the block cipher (40-bit-word Speck variant, 80-bit key, 26 rounds), byte and word layout, key generation (drand48), key file format | cipher and handshake level and above |
| `vendo.yaml` | vending server behaviour (scan, keypad, purchase steps, checks of the confirm, item table, timing), the controller board serial protocol, the display-computer link | vending machine |
| `vectors/hardware.json` | frames exchanged with a real badge (`0x01b5`), decoded; see section 3 | every level |
| `../vectors/protocol_vectors.json` | vectors from the reference code; see section 4 | every level |

Each YAML file's own `scope` key is authoritative for what it covers. When two files seem to state the same rule,
the file whose scope names the topic wins, and the overlap is a spec gap (section 6).

## 2. Conventions shared by all files

| Item | Rule |
|---|---|
| Format | YAML. Every file must load: `ruby -ryaml -e 'YAML.load_file(ARGV[0]); puts "ok"' FILE` prints `ok` |
| Top-level keys | `spec` (file name), `version: "1.0"`, `scope` (one paragraph), `conventions`, then the content sections, and `open_questions` where there are gaps |
| Byte strings | lowercase hex, no separators, quoted, first byte on the wire first (`"536d6173683f"`) |
| Multi-byte fields | big-endian (high byte first) everywhere on the wire. Only exception: inside the cipher a 10-byte block is two 40-bit little-endian words (`crypto.yaml`) |
| Bits | bit 0 is the least significant bit |
| Ids | 16-bit; written as integers or as 4-digit hex strings (`"01b5"`); the vendo is `0x02ff` |
| Offsets | frame offset counts from the `S` of `Smash?`; data index = frame offset - 10; server index = frame offset - 6 (the server's view after it strips the controller prefix) |
| Polarity | values are in wire polarity (as transmitted) unless a rule says stored polarity (the badge keeps its persistent store complemented) |
| Pseudo-code | YAML literal block scalars (`|`), Python-like, integer arithmetic, every truncation written out (`& 0xff`, `& 0xffff`) |
| Provenance | every rule carries `source:` (e.g. `"PROTOCOL.md 10.3; asm:5659-5676"`, `"HARDWARE.md 4; hw/runs/2026-12-17_badgectl.log"`) and `status:` |
| Status values | `measured`: seen on the real badge 0x01b5 on 2026-12-17. `source`: read from the firmware, server or tool code. `assumed`: not evidenced (e.g. the unpublished controller board firmware, the display program) |
| Precedence | measured > source > assumed. Where `HARDWARE.md` and `PROTOCOL.md` disagree, the measured rule is the one in the spec |
| Source tags | `asm:N` badge firmware `Tymkrs_Cyphercon_2020_badge.asm`; `srv:N` `perl/Vendo_server.pl`; `test:N` `perl/Cyphercon_2020_test.pl`; `keys:N` `perl/Tymkrs_Cyphercon_2020_keys.txt`; `PROTOCOL.md S`, `HARDWARE.md S` section S; `hw/runs/FILE` a raw hardware log |
| Gaps | listed under `open_questions` in the file concerned; never filled by guessing |

Terms (one meaning each): **badge** a device running the badge firmware; **vendo** the vending machine as an IR
participant, id `0x02ff`; **controller** the vending machine's controller board; **server** `Vendo_server.pl`;
**frame** one IR message from `Smash?` through the checksum; **once** the badge's 16-bit nonce sent in a dump;
**vendo once** the server's 3-byte nonce in a spend request; **not-once bytes** bytes 7 and 8 of the confirm
plaintext; **credits** popcount of the seen bitmap minus spent (the server's formula); **count** the badge's RAM
counter that its own spend check uses.

## 3. `vectors/hardware.json`

Generated, never edited: `python3 tools/gen_hw_vectors.py` (from `analysis/`) reads the raw logs
`hw/runs/2026-12-17_*.log` and the published key of id 437, writes the file and then re-decodes every frame in it
(frame fields, dump fields and re-encoding, spend decryption and re-encryption, confirm checks, repaired frames)
and fails on any mismatch. Same inputs give a byte-identical file; a log added to `hw/runs/` changes it, so
regenerate after every bench session. Only frames with a valid checksum and the right length for their type are
in `replies` and `corpus`. Frames from the badge that arrived damaged are listed apart (`damaged_badge_frames`);
when the only damage is a lost first byte, the frame with byte 0 restored to `53` is given under `repaired` and is
never put in the corpus. Everything in it has status `measured` (a repaired frame: measured except that one byte).

| Key | Contents | Tests |
|---|---|---|
| `badge` | id `0x01b5`, its 10-byte key, the key-file line | - |
| `source_logs` | per log: where heard frames came from (`RX`, `RAW`, `RXB` or `RX-chunks`), frames sent, frames sent whose echo was seen, non-frame writes, frames heard, exchanges with raw bytes, damaged badge frames. Logs with frames sent and no echo seen: the bridge did not transmit (`165855_channels_tx-c9`) or the tool did not read while sending (ping farms) | - |
| `examples` | 16 named sequences of exchanges; each step is one transmitted frame (`request`) with `echo_seen`, every valid frame heard before the next transmission (`replies`, with `latency_s`), `badge_replied`, `raw_logged`, `badge_reply_damaged` (`null` when no raw bytes were logged), `damaged_badge_frames` when any, `second_receiver` when a listen-only channel was logging, and `role` (`before`, `anchor`, `after`). Every example starts with a `before` step whose reply is a valid dump (the replay seed, section 5 level 4). Spend steps add `context` (the once and credits the earlier frames of the log imply) and, when confirmed, `confirm_checks`. `dump_change` lists the dump fields that differ between the `before` dump and the last dump of the sequence (absent when the sequence ends without a dump) | badge reactions, real byte strings |
| `corpus.frames_sent` | every distinct valid frame written to a bridge (900) | encoder and decoder |
| `corpus.frames_from_badge` | every distinct valid frame heard from `0x01b5` (1072: dumps, confirms, food confirms, a ping); `frames_from_badge_by_type` counts them | decoder, dump codec |
| `corpus.spend_pairs` | 76 real request/confirm pairs, both decrypted, with the server's confirm checks (all pass) | cipher, both plaintext layouts, server checks |
| `corpus.spend_requests_without_reply` | 20 requests with a clean echo and no valid confirm, with `context` (once mismatch, more than the credits, or neither), `raw_logged`, `badge_reply_damaged`; one (`c9_conformance`, t 1797548050.634) has `damaged_confirm_repaired`: the badge accepted it and its confirm lost the first byte | badge refusal rules |
| `corpus.dump_request_outcomes` | every dump request from `0x02ff` with a clean echo: 945 valid dumps; 81 dumps damaged on receive and recognised by frame offsets 5-9 (`dump_damaged`); 20 replies damaged in those bytes themselves, counted because at least 130 bytes and no valid frame followed the echo (`dump_damaged_unrecognised`); 26 with nothing from the badge in the raw bytes (`silent`); 15 without raw bytes | link and retry rules |

Examples: `dump_request_dump` (two answered requests 6.5 s apart; the first is the `before` dump),
`dump_request_wrong_sender` (type 01 from `0x0012`: silence in the raw bytes),
`spend_zero_credits`, `spend_one_credit`, `spend_chained_once` (second spend with once `00:~L`, no dump between,
confirmed), `spend_refused_wrong_once` and `spend_refused_over_credit` (silence on both receivers, raw bytes
logged), `spend_chained_no_reply` (from the dump before the first chained spend: a refused wrong-once spend, a confirmed
spend, then the anchor, the only one of 23 chained spends without a confirm, at the same 0.055 s spacing after
the confirm as five that were confirmed; no raw bytes logged), `food_request_confirm`,
`speaker_ping_egg`, `egg_clear`, `outhouse_ping`, `quest_start`, `quest_token` (founder ping to a dead badge),
`quest_done`, `factory_reset` (the dump after it is all zero; the reply to the first dump request after it lost
its first byte on receive and is given repaired).

Reading the hardware vectors:

- Receive bit flips (`00` read as `80`, `01` as `21`) can cancel in the 8-bit checksum, so a valid dump may still
  carry an extra seen bit or a flipped byte (one corpus dump has ctrl byte `a5`). Compare bitmaps only across dumps
  that agree.
- No valid reply is not silence. Where raw bytes were logged, 101 of 127 dump requests without a valid reply had a
  damaged dump from the badge in them (81 recognised by frame offsets 5-9, 20 damaged in those bytes), and 12
  dumps and 1 confirm were complete except for the first byte (`53` heard as `02`, `06`, `42`, `52`, `a2`, or not
  heard). Treat `badge_replied: false` as silence only when `badge_reply_damaged` is `false`, and remember that
  `false` cannot see a reply damaged in its offsets 5-9 (`conventions.badge_reply_damaged`).
- The once, the not-once bytes and the time counters depend on timing; they are evidence of format, not values to
  reproduce.
- `clicks` changes when a person pressed the badge's button during a run (e.g. `food_request_confirm`).
- Dump field names are those of `badge.yaml` `dump.layout` (`conventions.dump_fields` gives the three server
  names used instead); `flags_set` uses the flag names of `badge.yaml` `persistent_store.flags_byte.bits`, the
  same as `frames.yaml`.
- `latency_s` includes host and bridge buffering; the badge's own pre-reply delay is in `link.yaml`.

## 4. `../vectors/protocol_vectors.json`

Generated by `tools/gen_vectors.py` from the reference code (`proto/`). Status `source`, except entries whose note
says "real capture" or names a log, which are measured by others in 2022 or 2026.

| Key | Contents | Tests |
|---|---|---|
| `conventions` | frame, block, id and bitmap notation | - |
| `frames` | 13 frames covering types `00` (three pings), `01`, `05` to `0c` and `de`, with status, type, sender id, data and checksum; four are real captures | frame encoder |
| `data_length_by_type` | data length for each of the 14 types | parser, stream splitter |
| `bad_frames` | checksum off by one; wrong header | decoder rejects |
| `streams` | three byte streams with the frames they must split into (back to back; garbage around; a bad checksum skipped and the next frame found) | stream splitter, resync |
| `cipher` | 45 key/plain/cipher triples (3 taken from logs of real spends, all-zero, the firmware default key, 40 random) and the 26 round keys of the first | cipher, key schedule |
| `dumps` | 6 random dumps: fields, seen count, server credits, data and full frame | dump codec, credit formula |
| `dump_layout` | field name, data index, size for the 19 dump fields | dump codec |
| `handshakes` | 5 spend transcripts: key, once, credits, vendo once, request plaintext/block/frame, not-once, confirm plaintext/block/frame, whether the server accepts (the fifth is rejected by the not-once check). Request frames have status `00`; confirm frames have status `01`, an assumed badge state (con started, not sick): `crypto.yaml` `spend_handshake.exchange_vectors.handshakes_frame_status` | spend plaintexts, server confirm checks |
| `price_to_request` | 12 prices and the request field the server derives (`sprintf('%04X')`, first four characters) | server price encoding |
| `keygen` | drand48 definition and the first keys for 5 seeds | key generation |
| `badge_scenarios` | 7 frame-by-frame runs of the firmware model: received frame, transmitted frames, state after (pings and seen bits, sleeping badge, sender classes, reset then con-start, uber twice hangs, quest, spend handshake). Stepping model and initial state: below. `badge_scenarios[5]` is named for the whole quest but holds only quest start and a quest done without token (`badge.yaml` `test_vectors.keys[badge_scenarios].naming_mismatch`) | badge emulator |
| `server` | credit formula, purchase gate, request field, confirm checks in order, rescan rule, IR-buffer reply lengths, the 38-item table, keypad codes. `credits`, `gate`, `request_field`, `rescan_rule` and `confirm_checks_in_order` are prose that restates `vendo.yaml` rules; only `items`, `keypad_codes` and `ir_buffer_reply_lengths` are data. `items` holds indices 1-38; `vendo.yaml` `server.items.table` also has the unreachable placeholder index 0 (`vendo.yaml` `test_vectors.protocol_vectors_server`) | vending machine |
| `evil_badge_plans` | 3 hostile-badge plans with the dump before, request, confirm and dump after. What each plan does, the key, and the expected server verdict per price and credit mode (no verdict is in the vector; `wrap` needs `--unsigned`): `vendo.yaml` `test_vectors.evil_badge_plans` | vending machine robustness |

The once and not-once values in `badge_scenarios` and `handshakes` come from the model's LFSR with no main-loop
clocking. A real badge clocks its LFSR in the main loop too (`badge.yaml`), so those bytes match only an
implementation that reproduces the model exactly; every other byte must match.

How `badge_scenarios` steps (from `tools/gen_vectors.py` section 7 and the model it drives; full text in
`badge.yaml` `test_vectors.keys[badge_scenarios].stepping_model`):

- Initial state "con started, alive, active, has seen only itself": flags `01`, every other store field 0, seen
  bitmap = own id only (spend scenario: ids 1-40 and own id), count = popcount, mode byte `02` (no LED bits),
  ctrl byte `01`, mode timer running, food 255, poop 0, poop remainder 0, once `0000`, LFSR = the own id's boot
  seed, no Hyr0n id, transmitter idle.
- No time passes: no seconds are accounted, the game tick never runs, the mode timer never counts down.
- `rx` step: one main-loop pass, then the frame. The pass is `main_loop_pass` step 5 only: mode 2 with mode timer 0
  (left by con start or revival) goes to sleep; otherwise nothing. No LFSR clocks. The previous transmission has
  always finished.
- `button` step: the same pass, then the button (mode 3, clicks + 1); its ping is not listed.
- `timers_expire`: the mode timer runs out with no time accounted: mode 3 or 2 becomes 1, nothing else changes.
- `power_cycle`: boot. `hung`: the firmware never returns (second uber); no state after.

## 5. Conformance levels

Each level includes the vectors of the levels it depends on. "Pass" means every listed vector reproduces exactly,
except where the vector's own conventions say a value is timing-dependent.

| Level | Must do | Spec | Vectors to pass |
|---|---|---|---|
| 1. Bridge | host side to IR and back, byte-transparent, own transmission echoed to the host, HackIR host parameters | `link.yaml` | `hardware.json`: each `corpus.frames_sent` frame written by the host comes back as an identical echo; with a badge in view, the `anchor` requests of `examples` give replies of the same type as `replies`. Tested on hardware only |
| 2. Frame codec | build and check frames, split a byte stream, encode and decode dumps | `frames.yaml`, dump layout in `badge.yaml` | `protocol_vectors`: `frames`, `data_length_by_type`, `bad_frames`, `streams`, `dumps`, `dump_layout`. `hardware.json`: decode and re-encode every frame of `corpus.frames_sent` and `corpus.frames_from_badge`; reproduce every `request` and `replies` entry of `examples`, including `dump` fields |
| 3. Cipher and handshake | encrypt/decrypt blocks, build and parse both spend plaintexts, apply the server's confirm checks | `crypto.yaml`, types `03`/`04` in `frames.yaml` `messages`, confirm checks in `vendo.yaml` | level 2; `protocol_vectors`: `cipher`, `handshakes`, `price_to_request`, `keygen` (only if generating keys). `hardware.json`: every `corpus.spend_pairs` entry (decrypt both, re-encrypt, all `confirm_checks` true) and every `corpus.spend_requests_without_reply` plaintext |
| 4. Badge emulator | everything a badge does on IR: processing order, message handlers, state, dump, spend side, game rules | `badge.yaml`, `frames.yaml`, `crypto.yaml`, `link.yaml` timing | level 3; `protocol_vectors`: `badge_scenarios` (once and not-once bytes as in section 4). `hardware.json` `examples`: starting from the `before` dump's state (state the dump does not carry: below the table), the `anchor` frames give replies of the same types (a damaged or repaired frame in `damaged_badge_frames` counts as a reply of its type; silence only where `badge_reply_damaged` is `false`), and the next dump differs in the `dump_change` fields, ignoring once, clicks, time counters, `mode_byte` bits 2-7 and `ctrl_byte` (LED and logo state of the main loop: `badge.yaml` `volatile_state.mode_byte_bits`, `ctrl_byte_bits`). `spend_chained_no_reply` has no raw bytes and is unexplained (section 6); answering it is not a failure. Compare the last dump with the `before` dump's `dump_change` only for fields the replay can know (the list above) |
| 5. Vending machine | scan a badge, take a keypad entry, gate the price, send a spend request, check the confirm, rescan, dispense | `vendo.yaml`, `frames.yaml`, `crypto.yaml`, dump and credits in `badge.yaml` | level 3; `protocol_vectors`: `server`, `price_to_request`, `handshakes` (`server_accepts_confirm`), `evil_badge_plans`. `hardware.json`: from the `before` dump (id, once) and the request's credits and vendo once, build the `spend_zero_credits` and `spend_one_credit` requests byte-identical (status `00`, sender `02ff`); for every request in `corpus` rebuild the frame from its decoded `request` fields byte-identical (the `spend_refused_*` and chained requests are test-tool frames a server would not send: wrong once, cost above credits, once not from a dump); accept every `corpus.spend_pairs` confirm; treat `spend_requests_without_reply` as no answer (time out), including the one with `damaged_confirm_repaired` (the badge debited it; PROTOCOL.md 10.7). Controller-board behaviour marked `assumed` is untested |
| 6. Debug tool | send any frame type with chosen fields, show any frame heard (dump fields, credits, decrypted spends given the key file), track the last dump's once for spends | `frames.yaml` (messages, including the uber hazard), `badge.yaml` (dump, once, credits), `crypto.yaml` (key file) | level 3; `protocol_vectors`: `frames`; `hardware.json`: produce the frames of `corpus.frames_sent` and describe every `examples` step with the same field values. Must not send a type `0a` to a badge whose last dump shows the uber flag (`frames.yaml` `messages`, uber) |

Replaying `hardware.json` `examples` at level 4. Seed the emulator from the dump of the last `before` step that
has one (every example has one) and send every later step's `request` in order. A dump carries the 128-byte store,
food, poop, mode byte, ctrl byte and once; fill the rest of `badge.yaml` `volatile_state` as follows. These are
replay conventions, not measurements; the hardware values are unknown.

| State | Fill with | Why it is safe for these examples |
|---|---|---|
| count | popcount of the dump's bitmap | no example contains a reset followed by a spend or a new id without a power cycle, where the real count is larger (`badge.yaml` `seen_bitmap_and_count`) |
| mode timer | running (non-zero) when the dump's mode is 2 or 3; 0 otherwise | the examples span seconds; the timers are 300 s and 600 s |
| game tick | no tick between frames (treat `game_tick` as non-zero) | no `dump_change` in the examples comes from a tick (ticks are about 43 s apart, awake only) |
| poop remainder | 0 | used only by the game tick |
| Hyr0n id | none | no example sends type `05` |
| LFSR | any value, e.g. the own id's boot seed | it only feeds once and not-once bytes, which are not compared; the next spend's once comes from the dump or from the `00:~L` rule |
| tx_busy | false at every request | every request was written after the host had received the badge's previous frame in full (shortest gap 0.029 s); open question `frames.yaml` OQ2 covers the last byte still on air |
| flash save flag, button debounce, time_passed | false / 0 / 0 | no observable effect on IR within an example |

Between two requests run one main-loop pass as in `badge_scenarios` (section 4): `main_loop_pass` step 5 only, no
elapsed time, no LFSR clocks, no game tick. It ends the one-frame awake state after a con start or revival
(`quest_token`, the founder ping in `badge.yaml` Q4) before the next frame. The real badge runs many passes between
frames; with no time accounted they have no other effect a dump shows, except the mode byte's LED bits and the
ctrl byte, which level 4 does not compare.

## 6. Reporting a spec gap

A gap is anything an implementation needs that the spec leaves open, states twice, or states differently from a
vector. Do not fill it by guessing in the implementation silently.

1. Check precedence first: a `measured` rule or a `hardware.json` vector beats a `source` rule, which beats an
   `assumed` one. A conflict between them is still a gap to report.
2. Add an entry under `open_questions` in the file whose `scope` covers the topic:

   ```yaml
   open_questions:
     - id: badge-oq-NN              # file prefix + next free number
       question: "one sentence: what is unknown or contradictory"
       needed_for: [badge_emulator]  # conformance levels affected
       evidence:                    # what was looked at, each with a location
         - "hardware.json examples.spend_chained_no_reply"
         - "asm:5746-5748"
       observed: "what the vector or code shows, if anything"
       spec_says: "the rule as written, with its key path, or 'nothing'"
       status: open
   ```
3. If an implementation must decide before the gap is closed, record the decision as a rule with
   `status: assumed` and a `source:` pointing at the open question, so it can be found and replaced.
4. To close a gap: cite new evidence (an `asm`/`srv` line, or a log in `hw/runs/` regenerated into
   `hardware.json`), change the rule, set its `status`, and mark the question `status: closed` with the rule's key.

Gaps and corrections already visible in `hardware.json`:

- The mode byte values seen in dumps (`00 01 02 03 06 07 08 0b 21 22 23 28 2b 41 43 45 46 47`) fit the bit
  meanings in `badge.yaml` `volatile_state.mode_byte_bits` (PROTOCOL.md 7.3, asm:210): bits 0-1 mode, bit 2 egg
  LED, bit 3 stomach LED, bits 4-7 logo direction (only `2x` and `4x` seen). Not a gap.
- Corrected: "the first dump request after a reset is not answered" (HARDWARE.md 4). The request at t 1797549621.543
  in `hw/runs/2026-12-17_171826_perltool_c9.log` was answered; the dump lost its first byte on receive
  (`factory_reset`, repaired). The 0-credit spend at t 1797548050.634 in `hw/runs/2026-12-17_c9_conformance.log`
  was confirmed the same way. Now stated in HARDWARE.md 4, `link.yaml` `timing_rules.post_reset`, `frames.yaml`
  `badge_transmit.peer_timing_advice` and OQ4, `badge.yaml` `factory_reset.measured_after_effects`,
  `hardware_observations` and Q3.
- Corrected: "right after an accepted spend the badge sometimes misses requests" (HARDWARE.md 5a). Its evidence,
  the server's first rescan after the sale in `hw/runs/2026-12-17_180810_vendo_c9.log` (t 1797552501.892), was
  answered: the raw bytes hold a 145-byte dump from `0x01b5` with a bad checksum. Over all logs the first
  clean-echo request within 1 s after a confirm got a valid reply 58 of 67 times, a damaged one 4 times, silence
  once with raw bytes (`171826_perltool_c9` t 1797549607.745) and no reply without raw bytes 4 times. Now stated in
  HARDWARE.md 5a, `link.yaml` `timing_rules.post_spend` and L7, `frames.yaml` `badge_transmit.peer_timing_advice`,
  `crypto.yaml` `spend_handshake.failure_behaviour` and Q6, `badge.yaml` `flash_writes.measured` and
  `hardware_observations`, `vendo.yaml` `server.scan_badge.rules`.
- Open: `spend_chained_no_reply`, sent 0.055 s after the confirm was heard, as five confirmed chained spends were
  (`deaf_window`, `awake`, `once_after_spend`), so the timing alone does not explain it; no raw bytes were logged
  (`frames.yaml` OQ4, `crypto.yaml` Q6, `link.yaml` L7).
- Corrected: the generator's `badge_reply_damaged` recognises a damaged badge frame by its frame offsets 5-9; 20 of
  the 46 clean-echo dump requests it had counted as silent hold a 145-byte reply damaged in those bytes (e.g.
  `171826_perltool_c9` t 1797549514.823, the test tool's "lost" key `r`). `corpus.dump_request_outcomes` now
  counts them as `dump_damaged_unrecognised`; real silence with raw bytes is 26 of 1007.
- Open: `badge.yaml` Q4. In `hw/runs/2026-12-17_founder_wake.log` the dumps after the reset frame already show
  flags `80` (dead) and `died` 1, before the founder ping; no rule in the spec kills a reset badge.
