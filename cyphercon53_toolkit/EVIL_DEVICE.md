# Evil-device catalogue: what a fake badge can do to the Cyphercon 5.3 vending machine

For someone deciding whether to reuse this game. The attacker here is a **device that pretends to be a badge**
(a Flipper Zero, an IR-serial bridge, any emulator) attacking the IR protocol and the published vending server,
`Cyphercon-5_3-2022/perl/Vendo_server.pl`. The cipher is taken as sound. An unmodified badge appears only as a
victim or as the honest side of a test.

Every statement below is backed by a function in `harness/evil_proofs.py` that passes; the function is named
next to the statement. Where a number comes from a one-off measurement and not from a proof, the text says
so. All of it is **emulation**: the unmodified Perl server runs against an emulated controller board, and
victims are the firmware model `proto/badge.py`. Nothing was run on hardware. Section 9 lists what a real
machine could change.

Line numbers are those of the published `Vendo_server.pl` (sha256 `11a134ad...c9405`, checked by every proof
that runs it).

What the proofs let the attacker know is stated at the top of `harness/evil_proofs.py`: frames on the IR
link, the keypad, the display, the public server source and, in sections 5 and 7, one key, which each run
recovers from a sniffed purchase first. The machine's key file is read by the tests only to build the honest
side, for lines printed as "final check" or "for scale", and to measure effects.

## 1. The honest exchange, for reference

| Frame | Direction | Content |
|---|---|---|
| type 1, dump request | machine to badge | sender id `02FF`, no data, no authentication |
| type 2, dump | badge to machine | 134 bytes in the clear: flags, `spent` (2), counters, 96-byte bitmap of ids seen, `once` (2) |
| type 3, spend request | machine to badge | one block `E_k(id, once, amount, v0 v1 v2, checksum)`; `k` is the key of the id named in the last dump |
| type 4, spend confirm | badge to machine | one block `E_k(id, v0 v1 v2, amount, new once, checksum)`; the sender id in its header is in the clear |

The server computes credits as (bits set in the bitmap) minus `spent`, at most 768. A purchase is:
type 1, type 2 (scan on insertion); keypad code and enter; gate `price <= credits` (line 429); type 3, type 4;
type 1, type 2 (rescan, must show old credits minus price, line 573); dispense; type 1, type 2 (next pass).

## 2. (a) An IR receiver near the machine

**Yields: the key of any badge heard making one purchase.** Buying with that key needs the equipment of
section 5.

What has to be heard is the machine's spend request (type 3) and one of the two frames around it: the badge's
dump before it (type 2: id and once in the clear) or the badge's reply after it (type 4: id in the clear in
its header). Either pair pins the key.

| Heard | Search | Result | Proof |
|---|---|---|---|
| type 2, type 3 and type 4 of one honest purchase | `gpu_scan`, whole 2^32 seed space, no hint | key in **14.8 s** (session position 9). The device then claimed that id with 768 credits and bought 16 items of 50: 800 credits, more than a dump can show. The real badge was not debited again | `A1_sniff_chain` |
| type 2 and type 3; reply missed; item bought not known | `gpu_scan` as shipped; it tries every price of the 2022 table | same key, 14.9 s | `A3_two_frames_are_enough` (i) |
| type 3 and type 4; dump missed | `harness/noonce_scan.py` | same key, 15.1 s. Control: with one bit of the reply changed, no key | `A3_two_frames_are_enough` (ii) |
| **the two frames captured at the event in 2022** with a HackIR bridge (`vectors/captures.json` C035, C036): a type 3 and its type 4, no dump | `harness/noonce_scan.py`, whole seed space, no hint | key of badge `0282` in **5.1 s** (session position 2). On the published server a device claiming `0282` with that key and 768 credits bought 16 items of 50 | `A2_event_capture_gives_a_key` |

The last row is the only one that starts from real traffic: a receiver near the real machine heard enough,
once, to give a working key.

Cost of the search. A key is fixed by a 32-bit seed and its position in the flashing session. The scanners go
through positions in order (all seeds at positions 0 to 7, then 8 to 15, and so on), so the time grows with
the position: the figures above are for positions 9 and 2. The scanners try positions 0 to 103 by default;
that bound is taken from the 2022 key file, whose largest position is 99. Of its 551 badge ids that have a
key, 38% sit at positions 0 to 7, 60% at 0 to 15, 93% at 0 to 63; the median is 12. The whole space, 2^32
seeds times 104 positions, took **96.7 s** on `gpu_scan` in the one run that needed it
(`C11_key_not_from_generator`). A key beyond position 103 is missed unless the scanner is told to go
further (`C10_key_search_follows_the_key_file`, part b: position 150, missed with the default, found with
`--keys-per-seed 160`).

The scanners in `cracker/` insist on `--dump-once`. `harness/noonce_scan.py` leaves those files alone: it
builds copies of both in `build/` with the comparison of the once left out (16 known bits, the id, instead of
32), and relies on the scanners' own confirmation step, which checks 72 further bits across the two blocks.

Fix: generate each badge key from the operating system's random source, or derive it from a master secret
and the badge id; a 32-bit seed is searchable whatever the cipher. `C11_key_not_from_generator` is the
control: with a key that is not generator output on the machine, the same chain ends with no key.

## 3. (b) An IR transmitter (with a receiver)

**Yields: any badge's state and current once on demand; any badge in range loses its credits; and, if its
light reaches a badge sitting in the socket, a victim who pays and receives nothing, or whose purchase
fails.** Nothing is bought with a transmitter alone.

| What | Frames | Proof | Fix |
|---|---|---|---|
| Read a badge, awake or asleep: id, balance, and the once its next spend request must carry. A sleeping badge changes only its once; an awake badge also counts the reader's sender id `02FF` as a badge met (120 ids seen became 121) | send type 1 with sender id `02FF`; receive type 2 | `B1_read_any_badge` | none by itself: the dump is public by design. The damage comes through 4.1 and 4.2 |
| S15 outside the socket: a badge anywhere in range, asleep in a pocket, loses its credits. The server later records 0 for it and refuses a 25-credit item; after a battery change it has 1 credit | one frame: type `DE`, id `ADBE`, data `EF 29 D6 A2` (the reset frame) | `B4_reset_frame_anywhere` | remove or authenticate the reset frame in the badge firmware |
| S14: victim pays, nothing vended | type 0 pings from four sender ids at an awake badge in the socket, between the machine's scan and the end of the purchase. The attacker need not know which ids the badge has met; one new id among them is enough | `B2_paid_not_vended` | verify the sale by `spent` rising by the amount, not by comparing balances |
| S15 in the socket: victim pays, nothing vended, database balance -25 | the reset frame at the badge in the socket, then its next purchase | `B3_reset_in_socket` | as for B4 |
| A purchase fails with a crypto error; nobody pays | one type 1 with sender id `02FF` at the badge in the socket, between the machine's scan and its spend request; no receiver needed. The badge draws a new once and the machine still holds the old one | `B5_dump_request_blocks_purchase` | have the machine take a fresh dump immediately before it builds the request |

B2, B3 and B5 **assume** IR from outside reaches a badge in the socket. In the emulation the frame is simply
handed to the badge model; only a real machine can confirm the optics. B4 needs no such assumption. The fix
listed for B5 was not run.

Out of scope here: filling one's own unmodified badge with spoofed pings, resetting it, setting its quest flag
(WRITEUP S1, S2, S11; `harness/attacks.py` E1, E2, E6). Those are things an unmodified badge is made to do for
its owner.

## 4. (c) A device in the socket and the keypad, no key

**Yields: any keyed badge's key from one frame, hence everything in section 5; debits on other people's badges;
purchases on their accounts; a dead server; forged database rows.** This is the level at which the game breaks,
and it needs no secret. It does need both things named: with nobody at the keypad the device is sent a dump
request and nothing else, and a device that answers IR without closing the socket's presence contact is sent
nothing (one-off measurements during review, not proofs).

### 4.1 The machine encrypts for whoever is in the socket (S4, S5, S7)

1. machine: type 1. device: type 2 claiming id `0030`, once `C0DE` (its own choice), all 768 bits, spent 0.
2. keypad: `5663` enter (price 1).
3. machine: type 3 = `E_k(00 30, C0 DE, 00 01, v0 v1 v2, ck)` under the key of badge `0030`. The device cannot
   answer; the server logs a crypto error. The device now holds one block whose plaintext it knows except
   for three bytes.
4. offline: `gpu_scan --type3 <frame> --badge-id 0x0030 --dump-once c0de --credits 1`. Measured: whole seed
   space, no hint, **12.7 s**. The key of `0030` sits at session position 11; see section 2 for how the time
   depends on the position.
5. device: type 2 as before; on type 3 it answers type 4 = `E_k(id, v0 v1 v2, amount, two bytes unlike the
   once, ck)`; on the rescan it reports `spent = amount`. The server dispenses. 16 further purchases of 50
   followed.

The recovered key is compared with the key file only as the last line of the proof.
Proof: `C1_zero_knowledge_chain`. The id must be one that has a key on the machine (551 of the 768 badge ids
do); the id of any badge read (B1) or heard (section 2) will do, and a wrong guess ends the server (S10 in
4.3). The id `0030` was picked by the authors with the key file open, as an id that has a key.

That the search follows the machine's key file and not anything built into the tools is shown by
`C10_key_search_follows_the_key_file`, part a: with the entry for `0030` replaced by the key at position 5 of
another seed, the blind search returned that key and the device bought with it.

Fix: never encrypt under a badge's key for a device that has not first proven it holds that key (badge
answers a machine nonce before the machine sends anything encrypted).

### 4.2 Somebody else's badge is debited with no key (S6)

1. transmitter to victim: type 1. victim: type 2 with id and once `O`.
2. socket device: type 2 claiming (victim id, `O`, 768 credits). keypad: `8675309` enter (price 50).
3. machine: type 3 for (victim id, `O`, 50). Nothing is vended.
4. transmitter to victim: that type 3, unchanged. The victim's badge accepts it, adds 50 to `spent`, and sends
   a type 4 that nobody needs.
5. Chained: after a spend the badge sets its once to `00 : ~low byte` (firmware lines 5746-5748). The device
   claimed that predicted once and the one after it and obtained two more requests (75 each: the quest item,
   whose gate is a flag in the dump) before delivering anything. Both were accepted.
6. Replay: from then on the once only alternates between two values, so those two frames stay valid in turn.
   Sent alternately with no machine involved, they were accepted until the badge could not pay: 350 of the
   victim's 400 credits gone. A copy of the badge that first answered another dump request accepted neither.
7. Without the receiver: in the badge model a badge that has not been asked for a dump since power-up holds
   once `0000`. A device that claimed (another id, once `0000`) without reading that badge obtained a request
   for 50, and that badge accepted it. So step 1 is not needed against a badge that has never been in the
   machine or been read.

The device has no key attribute at any point. Proof: `C2_victim_debit`.
Fix: in the badge, draw a fresh random once after every spend and at power-up; and fix 4.1 so the machine
never issues a request for an unproven device.

### 4.3 The rest

| What | Frames and keys | Proof | Fix |
|---|---|---|---|
| S8: relay. The device forwards every frame to a real badge elsewhere and every answer back; the item drops at the machine, the far badge pays, the sale is logged against it | type 1, 2, 3, 4, 1, 2 forwarded unchanged; keypad `8675309` | `C3_keyless_relay` (no delay), `C9_relay_time_budget` (with delay) | cryptography cannot close this; a tight bound on the reply time would, and the server's is loose (below) |
| S10: the server process ends | type 2 claiming id `FFFF`; keypad `5663` enter; perl dies at line 467 | `C4_server_ended` | check the return value of `crypt()`, or refuse at scan time an id with no key |
| S16: keys pressed while the machine is busy with a badge are acted on against that badge. An honest badge paid 50 for an item its owner did not choose | attacker sends no frame; keys `75` enter, pressed during the insertion scan, or during the owner's own purchase. The second was shown at two moments, the spend request and the verify rescan: the owner got the item chosen, then the attacker's item dropped too and the badge paid 25 + 50. The server fetches keys once per pass of its main loop and a purchase is one pass, so the window should run from the fetch of the owner's entry to the end of the scan after the purchase; only those two moments were run | `C5_keys_during_scan` | after every scan fetch and discard the controller's key buffer (line 668 clears only the server's copy) |
| S17: the three random bytes of the next request, predicted from the display | no frame; enter pressed 29 times, messages read | `C6_predict_vendo_once` | take the three bytes from the OS random source, not from the stream that picks display messages |
| S18: database rows overwritten or created for any id; a speaker's egg count raised by one per scan; a keypad code marks the row | type 2 claiming the id, any numbers, egg flag and `egg_from`; keypad `A310D8D410` enter. The row overwritten in the proof is that of `0282`, the id named in the 2022 capture | `C7_database_rows` | write a badge's row only after a completed handshake for that id |
| S20: the machine is stalled about 40 s per insertion and reads no keys meanwhile | no frame at all: 10 type 1 requests go unanswered | `C8_silent_object_stalls` | one scan attempt per insertion; keep polling the keypad |

Detail on the relay's time budget (`C9_relay_time_budget`). The server waits for the reply in a loop that ends
when `time()`, a whole-second clock, has advanced by 3 (lines 475-478). A request sent `f` seconds into a
second is therefore given `3 - f` seconds: between 2 and 3. With every answer 1.5 s late the relay worked. With
the reply 2.5 s late the same delay was accepted when the request went out early in a second and refused when
it went out late; in the refused case the far badge had already been debited and nothing was vended. So a
relay has about 2 s for the round trip of a 21-byte frame, and a relay slower than that costs the far badge
its credits. The scan has no effective limit: with every dump 3.5 s late the device was still scanned, on the
server's second request.

Detail on S17 (`C6_predict_vendo_once`). The server never seeds `rand()`, and one stream picks every display
message and the three request bytes (lines 439-441, 1561). Each "invalid selection" message is `int(rand(10))`,
and enter alone produces one. From 20 messages read off the display (21 s of pressing enter) the 48-bit
generator state was recovered in 1.3 s by `harness/drand48_state.c`, with no knowledge of the seed or of
how long the server had been running. After 15 s away (6 unseen draws by the idle display) six more
messages gave the position in the stream again. The next three messages were then named before they appeared,
and the three bytes of the next request before it was sent; with the id and once the device had chosen, all
ten plaintext bytes of that request were known in advance. The test confirms this by decrypting the request
with the key-file entry, which the attacker cannot do. What the prediction is worth while the cipher holds was
not established: no purchase was obtained from it.

## 5. (d) The same, with one recovered key

**Yields: unlimited purchases as that badge, sales booked to other people, and the keys of the badges flashed
in the same session. Item 33 stays out of reach on the published server.**

The one key is that of badge `01B5`. Each run recovers it first, from a sniffed honest purchase, the way
`A1_sniff_chain` does (in a seed window, to save time; A1 is the blind version).

| What | Frames and keys | Proof | Fix |
|---|---|---|---|
| S7: purchases without limit. 16 items of 50 in a row from a device claiming 768 credits each time | as 4.1 step 5 | `A1_sniff_chain`, `A2_event_capture_gives_a_key`, `C1_zero_knowledge_chain` | as 2 and 4.1 |
| S13: a sale logged against an id that did not pay and whose key the device does not have | type 2 as own id; type 3 and 4 under own key; rescan answered with type 2 claiming the other id and (old credits - price) | `D1_sale_logged_against_other_id` | require the rescan to carry the id that was charged |
| State-campaign result c3 ("stale record"), for a device: it changes its claim between the digits and the enter key instead of after its reply. The server asks for no dump in between, so the six frames on the link are the same as in S13, and so is the outcome | as S13 | `D1_sale_logged_against_other_id`, part 2 | as S13. A fresh dump before the gate would not help: the device would answer it as its own id |
| The same result as two objects: the device is exchanged for somebody's honest badge between two status polls. The server sends its request for the device's record to the badge without scanning again. The badge ignores it: crypto error, nothing vended, nobody debited. An object that cannot answer for the first id gains nothing | type 2 as own id; keys `42`; objects exchanged; enter; type 3 names the first id and its once | `D2_stale_record_two_objects` | take a fresh dump between enter and the gate at line 429 |
| State-campaign result g3: the device leaves during the wait for its reply; the server never runs its unplug branch and stays ready with that record and an empty socket. The next entry is charged on the old record without a scan, and the sale is logged against whatever id answers the rescan | type 2 as own id; `5663` enter; type 3; device gone, no answer; later `5663` enter; type 3 names the old id and old once; type 4; rescan answered as another id | `D3_stale_record_after_pull` | clear the ready flag whenever the presence bit reads low, including inside the wait at lines 475-481 |
| One key gives its session: `keyseed.py` turns the key into the seed and position in about a second; one oracle frame for the neighbouring id (as 4.1 steps 1-3) picked its key out of the 104 of that session; the device bought as that badge. 15 badges share that session | type 2 claiming the next id; `5663` enter; type 3 | `D4_one_key_gives_its_session` | as 2 |

Detail on g3 (`D3_stale_record_after_pull`). Two cases were run.

- A device that controls its presence contact needs no timing. It sits in front of the IR window with the
  contact open and closes it when it hears the spend request: the server sends the request on the old record
  (line 467) before it looks at the socket again (line 477). Dispensed and logged against the other id on
  both runs, with the keys pressed at unrelated moments. This **assumes** a device can hear the machine's IR
  with the contact open and close the contact at will; how the controller senses presence is not published.
- An object put in by hand has to arrive in the same status poll as the enter key. The proof makes that
  happen with a lock in the harness, and shows that half a second either side nothing is dispensed. A one-off
  measurement during review found it also working 0.05 s either side on some runs and never at 0.2 s.

D1, D2 and D3 have one root: the record the server gates on and encrypts for (its last scan, which may be
stale) and the record it logs (the rescan) are tied neither to each other nor to what is in the socket. For an
attacker who already holds a key, what they were shown to add over S7 is the false log entry. The state
campaign ran c3 and g3 as two objects exchanged in the socket, the second holding every key; its saved outputs
in `lenses/state/` show the same outcome as D1 and D3 (item dispensed, sale logged against the second id).

## 6. Table of proofs

Results are from the run recorded in section 8.

| Proof | Finding | Attacker has | Result |
|---|---|---|---|
| `A1_sniff_chain` | S3, S7 | (a), then (d) | pass: key in 14.8 s blind on `gpu_scan`; 16 of 16 purchases |
| `A2_event_capture_gives_a_key` | S3, S7 | (a) with the 2022 capture, then (d) | pass: key of `0282` in 5.1 s blind from a type 3 and its type 4; 16 of 16 purchases |
| `A3_two_frames_are_enough` | S3 | (a) | pass: dump + request 14.9 s, request + reply 15.1 s, same key |
| `B1_read_any_badge` | B1, B6 | (b) | pass (firmware model only) |
| `B2_paid_not_vended` | S14 | (b), IR into the socket assumed | pass |
| `B3_reset_in_socket` | S15 | (b), IR into the socket assumed | pass |
| `B4_reset_frame_anywhere` | S15 | (b) | pass |
| `B5_dump_request_blocks_purchase` | none in WRITEUP | (b), IR into the socket assumed | pass |
| `C1_zero_knowledge_chain` | S4, S5, S7 | (c) | pass: key in 12.7 s blind on `gpu_scan` from one frame; 17 of 17 purchases |
| `C2_victim_debit` | S6 | (c) + (b); part 4 without the receiver | pass: single debit, chained, replay, and once `0000` |
| `C3_keyless_relay` | S8 | (c) + IR link to a badge | pass |
| `C4_server_ended` | S10 | (c) | pass |
| `C5_keys_during_scan` | S16 | keypad only | pass: during the scan and during the owner's own purchase |
| `C6_predict_vendo_once` | S17 | sight of the display, keypad, any scannable object | pass |
| `C7_database_rows` | S18 | (c) | pass |
| `C8_silent_object_stalls` | S20 | anything in the socket | pass: 40 s |
| `C9_relay_time_budget` | S8 | (c) + slow IR link to a badge | pass: 1.5 s lag vends; 2.5 s vends or debits without vending, by clock phase |
| `C10_key_search_follows_the_key_file` | S5 | (c), other key files | pass: other seed found blind; position 150 missed at 104, found at 160 |
| `C11_key_not_from_generator` | S5 control | (c), other key file | pass: no key after the whole space, 96.7 s (long) |
| `D1_sale_logged_against_other_id` | S13, state c3 | (d) | pass |
| `D2_stale_record_two_objects` | state c3 | (d) and an honest badge | pass: nothing gained |
| `D3_stale_record_after_pull` | state g3 | (d) | pass: no timing needed with a controlled presence contact; one poll by hand |
| `D4_one_key_gives_its_session` | S3, S5 | (d) | pass |
| `R1_item33_published_refused` | S9 | (d) | pass: refused on the published server |
| `R2_item33_gate_removed` | S9 | (d), server variant | pass: dispensed, plan `red-65536` |
| `R3_item33_price4096_16bit` | S9 | (d), server variant | pass: dispensed, plan `wrap` |
| `R4_item33_price4096_alone_refused` | S9 | (d), server variant | pass: refused |
| `R5_item33_rule_matches_matrix` | S9 | stored results | pass: rule fits 24 of 24 rows, both columns |
| `R6_item33_all_variants_live` | S9 | (d) and relay, 24 server variants | pass: 14 of 24 each (long) |

Not covered here: S19 (needs the serial line to the display computer, which a badge-shaped device does not
have) and S12 (a server bug with no attacker). No proof is marked as an expected failure.

## 7. Item 33 for an evil device

Item 33 is the "Red Badge": code `1337`, slot (1, 1), price 65536.

**On the published server it is refused**, for a device holding a key and writing any dump it likes
(`R1_item33_published_refused`): the gate at line 429 compares the price with a balance that cannot exceed
768, and no spend request is ever sent.

The device (`proto.evil.EvilBadge`) carries three plans and steps through them:

| Plan | Dump at the scan | After paying |
|---|---|---|
| `plain` | 768 seen, spent 0 | spent = amount paid |
| `red-65536` | 768 seen, spent 0 | 767 seen, spent `FFFF` (a balance of 768 - 65536) |
| `wrap` | 0 seen, spent 1 (-1, or 65535 in 16 bits) | spent = 1 + amount paid |

The smallest changes to the server, run here with `server_variant()` from `harness/attacks.py`:

| Change | Result | Plan used | Proof |
|---|---|---|---|
| credit gate removed, nothing else | **dispensed**. The request asks for 4096 (65536 does not fit two bytes); the server records a balance of -64768 | `red-65536` | `R2_item33_gate_removed` |
| price 4096 and 16-bit credits, gate kept | **dispensed**. The dump reads as 65535 credits | `wrap` | `R3_item33_price4096_16bit` |
| price 4096, nothing else | refused: 768 is less than 4096 | none | `R4_item33_price4096_alone_refused` |

**The rule**, over the 24 variants of `build/red_matrix.json` (price 65536 or 4096; gate kept or removed;
credits signed or 16-bit; rescan rule `credits`, `spent` or `none`), columns `evil` and `relay` only. The two
columns are identical. Item 33 is dispensed exactly when:

1. credits are kept in 16 bits and the price is 4096 (gate or no gate, any rescan rule); or
2. the gate is removed, except in the one combination 16-bit credits, price 65536, rescan rule `credits`.

Otherwise it is refused. Every variant that keeps the gate with signed credits refuses, at either price.
That is 14 of 24 for each column. `R5_item33_rule_matches_matrix` checks the rule against the stored file;
`R6_item33_all_variants_live` re-ran all 24 for both attackers and got the same 14.

| Gate | Credits | Price | rescan `credits` (published) | rescan `spent` | rescan `none` |
|---|---|---|---|---|---|
| kept | signed | 65536 | refused (the published server) | refused | refused |
| kept | signed | 4096 | refused | refused | refused |
| kept | 16-bit | 65536 | refused | refused | refused |
| kept | 16-bit | 4096 | `wrap` | `wrap` | `wrap` |
| removed | signed | 65536 | `red-65536` | `plain` | `plain` |
| removed | signed | 4096 | `plain` | `plain` | `plain` |
| removed | 16-bit | 65536 | refused | `plain` | `plain` |
| removed | 16-bit | 4096 | `wrap` | `plain` | `plain` |

The `relay` column is a keyless device in front of a real badge. It wins the same rows only because the badge
behind it can pay 4096, which no honest badge can: in the matrix that badge's internal count had been inflated
with spoofed frames.

## 8. Reproduce

```
cd analysis
make -C cracker
python3 harness/evil_proofs.py --long        # every proof, blind key searches, plus the two long proofs
python3 harness/evil_proofs.py C2 D3         # some, by tag;  --list names them;  --fast is NOT blind
python3 -W ignore -m unittest tests.test_evil_device -v
EVIL_DEVICE_BLIND=1 EVIL_DEVICE_LONG=1 python3 -W ignore -m unittest tests.test_evil_device -v
```

The unit test has one test per proof, plus a `_fast` twin for each of the four proofs that contain a key
search (A1, A2, A3, C1). The twins cut the search to a seed window around the answer and always run; the
blind versions run with `EVIL_DEVICE_BLIND=1`. The long proofs (C11, R6) run with `EVIL_DEVICE_LONG=1`.

Recorded run (Apple silicon, 15 cores, Metal available, Perl 5.34, Python 3.15; load average under 3 from
other jobs while it ran):

| Command | Result |
|---|---|
| `python3 -W ignore -m unittest tests.test_evil_device` | 33 tests, OK, 6 skipped (the four blind searches and the two long proofs), 290 s |
| the same with `EVIL_DEVICE_BLIND=1 EVIL_DEVICE_LONG=1` | 33 tests, OK, none skipped, 650 s |

Times inside the second run, all on the Metal scanners over the whole seed space: A1 14.8 s; A2 5.1 s; A3
14.9 s and 15.1 s; C1 12.7 s; C11 (whole space, nothing found) 96.7 s. Generator state from the display
1.3 s after 21 s of reading (C6); stall 40 s (C8). The messages C6 reads differ from run to run,
because the server's seed does.

One failure was seen before this recorded run. The blind-and-long command was run three times while the
review fixes were applied. The first time, with other jobs holding the machine's load average near 30,
`A2_event_capture_gives_a_key` failed at its last step with 15 of 16 purchases dispensed; the other 32 tests
passed. The server log of the missed purchase was not printed then, so the cause was not established. It did
not recur in 140 further purchases by the same device (60 of them under an artificial load of 45 busy
processes) or in the two later full runs, the second of which is the one recorded above. `buy_without_limit`
now prints the server's log for any purchase that does not go through.

## 9. Limits

- **Emulation only.** No badge, IR hardware or vending machine was used. The controller board's firmware is
  not published; `proto/vendo_ctrl.py` models it from the design workbook. A real board could differ in the
  points the proofs lean on: how presence in the socket is sensed (C8, D2, D3), whether IR is heard with the
  presence contact open (D3 part 1), that keys pressed while the server is busy are buffered (C5), and how
  fast it answers. Its assumptions are marked ASSUMED in that file.
- **Optics are not modelled.** A1 and A3 treat the socket's IR link as audible to a nearby receiver; the 2022
  capture (A2) shows that happened at least once, for the request and the reply. B2, B3 and B5 assume outside
  light reaches a badge in the socket. B4, C2 and C3 assume the attacker's transmitter reaches the victim's
  badge.
- **Victims are a model.** `proto/badge.py` was compared with the firmware by earlier reviewers (WRITEUP
  section 2); that comparison was not repeated here. The replay in C2 rests on firmware lines 5746-5748
  (`clrf onceH`, `comf onceL`), and part 4 of C2 on the once being zero after power-up; both were read from
  the published source or its model and not run on a badge. B4 rests on the model of the reset frame.
- **Timing.** The harness gives the server a 30 ms serial read timeout; the real one is 100 ms, so the real
  main loop is slower and its status polls further apart. C9's limit follows from the server's whole-second
  clock and does not depend on that. A one-off measurement during review (4 purchases per delay, not a proof)
  gave: reply up to 1.9 s late, 4 of 4 vended; 2.1 to 2.9 s, between 1 and 3 of 4; 3.1 s and more, 0 of 4. The
  emulated dispenser answers at once; a real motor takes time, during which the window of C5 stays open (the
  server waits up to 20 s for it, lines 596-602). D2 and part 2 of D3 use a harness lock to place two events
  between two status polls; by hand that is a narrow window.
- **Key search.** Times are for this computer's GPU and for the positions named. The CPU scanners (`oracle_scan`
  and the derived no-once one) are used automatically where Metal is missing; they were not timed here.
  `cracker/README.md` estimates about 9 minutes for the whole space on CPU. The no-once scanners are built
  from the cracker sources by text substitution and stop with an error if those sources change shape.
- **C6** needs Perl 5.20 or later on the machine (its own `rand`); the event machine's Perl version is not
  known. Reading idle messages without touching the keypad was not run.
- **C4**: whether anything restarts the server on a real machine is not known.
- **Fixes** are stated, not implemented. Some were checked against the proofs with scratch patches during
  review (not kept as tests): with the rescan rule `spent`, B2 and B3 fail while D1 and D3 still pass, as they
  should, since that is not their fix; with a badge model that draws a random once after a spend, C2 fails at
  part 2; with the gate removed, R1 fails. The fixes listed for B5, C5, D1, D2 and D3 were not run.
- **The server at the event may not have been the published file.**
- `R2` to `R4` and `R6` write generated server copies into `build/`, as `harness/attacks.py` does;
  `harness/noonce_scan.py` writes its derived scanners there too. C10 and C11 start the published server with
  a temporary key file.
