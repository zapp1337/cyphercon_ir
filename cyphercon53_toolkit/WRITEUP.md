# Cyphercon 5.3 (2022) badge and vending machine: analysis summary

This is the summary. The detail lives in the companion documents:

| Document | What it is for |
|---|---|
| `PROTOCOL.md` | Byte-level reference for the IR protocol, the badge's behaviour and the vending server, with source line citations |
| `RED_BADGE.md` | The vending server's winning conditions for the locked prize, evaluated from the server's own lines, and every server variant under which it can be won |
| `portable/README.md` | How to build a badge emulator or a vending-machine emulator on other hardware, using the single-file core in `portable/` |
| `HARDWARE.md` | What a real badge did on the bench (2026-12-17): the two IR channels, timing, every test-tool function, the quest, real purchases. Where it and `PROTOCOL.md` disagree, `HARDWARE.md` wins |
| `hw/README.md` | The PC tools that drive a real badge: setup, channels, what each tool does |
| `spec/README.md` | Machine-readable spec of the 2022 protocol (YAML: IR link, frames, badge, crypto, vending machine) with test vectors from the reference code and from the real badge. An implementation written from `spec/` alone passes all 8,688 vector checks (`spec/cleanroom/`) |
| `spec_c9/README.md` | The same for the Cyphercon 9 (2026) badge's IR pager protocol, with vectors produced by running its stock firmware's own code; clean-room implementation passes 217/217 (`spec_c9/cleanroom/`) |

Scope: the designer's open-sourced release (`Cyphercon-5_3-2022/`) and the 2022 attack notes (`cyphercon_ir/`).
The analysis was done from source and in emulation; it was then checked on a real flamingo badge through two IR
bridges (`HARDWARE.md`). No real vending machine was used: its controller board is emulated.

Evidence tags used below:

- **[run]** demonstrated by a script against the unmodified `Vendo_server.pl` (`harness/attacks.py`, or a
  reviewer's script).
- **[fw]** badge firmware behaviour. The Python model of the badge was compared with the firmware's production
  machine code in a PIC emulator by two reviewers (16,480 random frames on the receive path, 1,907 cases on the
  spend path); differences found were fixed or are listed in section 8.
- **[db]** from the vending machine's database dump or the 2022 IR captures.

---

## 1. Answers first

**The locked prize (the "Red Badge", code `1337`, price 65536).** The published server cannot be made to
dispense it, by any device, including an "evil badge" that holds every key and sends whatever it likes. The
server computes at most 768 credits from a badge's state dump and compares the price with that before anything
else (line 429). The reported "Perl overflow, negative credits shown as positive" is real and is a complete win,
but on a server written the way the designer's notes describe, which differs from the published file in two
lines. `RED_BADGE.md` has the evaluation and a 24-variant table of who wins where; the evil badge wins 14 of the 24.

**Everything else in the machine is open** to someone with an IR transmitter, and more so with a device in the
badge socket (section 2).

**Keys.** All 589 entries of the 2022 key file are explained (48 flashing sessions). A key can be recovered from
one sniffed purchase in seconds, and the vending machine itself will hand over the material needed for any
badge's key to a device in its socket.

**Emulators.** `portable/cyphercon53.py` is the whole protocol in one dependency-free file with badge mode, evil
mode and vendo mode. Its vending side makes the same decisions as the real Perl server in every case tested.

---

## 2. Findings

### 2.1 Vending server and protocol

| # | Finding | Needs | Evidence |
|---|---|---|---|
| S1 | Credits come from the cleartext dump; spoofed sender ids fill it to 768 | IR transmitter, own badge awake | E1 **[run]**, **[db]** |
| S2 | The reset frame zeroes `spent`: unlimited refills | the same | E2 **[run]**, **[db]** |
| S3 | Keys are ten outputs of a 32-bit-seeded generator; one sniffed purchase yields the key | IR receiver | E3 **[run]** |
| S4 | **The server is an encryption oracle.** A keyless device in the socket claims any keyed id and any once, picks an item, and receives a correctly encrypted request under that badge's key | device in the socket | reviewer **[run]** |
| S5 | From S4: key recovery for any badge without ever sniffing it | S4 | reviewer **[run]** |
| S6 | From S4: other players' badges can be debited with no key. Read the victim's once with a dump request, obtain a request for it from the machine, deliver it. The once after a spend is predictable (`00 : ~low byte`), so requests can be chained | S4, IR reach to the victim | reviewer **[run]** on the model |
| S7 | With one key, a non-badge device buys without limit | S3 or S5 | E3 **[run]** |
| S8 | A relay in the socket, forwarding to a real badge elsewhere, buys on that badge's account with no key | device in the socket, IR reach to a badge | reviewer **[run]** |
| S9 | Red Badge: unreachable on the published file; reachable on 14 of 24 variants | see `RED_BADGE.md` | E4, E10 **[run]** |
| S10 | A dump claiming an id with no key ends the server process (217 of 768 ids have none) | device in the socket | E5 **[run]** |
| S11 | The quest item is gated on a dump flag that spoofed frames can set | IR transmitter | E6 **[run]** |
| S12 | Badges whose id has low byte `0x0A` pay and receive nothing | nothing: a server bug | E8 **[run]**, **[db]** |
| S13 | A sale can be logged against an id that did not pay | a key | E9 **[run]** |
| S14 | **Paid, not vended.** If the badge logs one new sender id between the server's two scans, the sale is refused after the debit. A bystander's ping does it; so does pressing the badge's button while it is in the socket | nothing, or one IR frame | reviewers **[run]**, **[db]** |
| S15 | A reset frame fired at a badge sitting in the socket leaves it with a negative balance after its next purchase | IR reach into the socket | reviewer **[run]** |
| S16 | Keys pressed while the machine is scanning are acted on afterwards, against the badge just read | keypad | reviewer **[run]** |
| S17 | The vending machine's three random bytes come from the same generator as its display messages and are predictable from the display | watching the display | reviewer **[run]** |
| S18 | Database rows can be created or overwritten for any id by a keyless socket device | device in the socket | reviewer **[run]** |
| S19 | Display-computer link: one stray newline repeats a command every loop; a slow trickle of bytes stalls the machine | access to that serial line | reviewer **[run]** |
| S20 | A silent object in the socket stalls the machine about 40 s per insertion | anything in the socket | reviewer **[run]** |

Notes on the ones that matter most for anyone re-implementing the server:

- **S4 is the structural flaw.** The server will encrypt for whoever is in the socket, using the key of whatever
  id the dump claims, before that device has proven anything. The only thing the cipher protects is the reply.
- **S14 is the most likely cause of honest complaints.** The server verifies a sale by comparing two balances
  computed from the seen-id bitmap, so anything that adds a seen id mid-sale breaks it. The design notes say to
  compare `spent` instead.
- **S1 is the designer's "easy hack"** (the notes name only spoofing; the reset frame, S2, is not mentioned as
  a hack). Both were used at the event: one badge reached all 768 ids, and twelve badges show the signature of a
  reset. `DESIGNER_INTENT.md` has the designers' own words on both hacks.

### 2.2 Badge firmware

| # | Finding | Evidence |
|---|---|---|
| B1 | Nothing but the spend request is authenticated. Sender id and status are self-declared | **[fw]** |
| B2 | A second "uber" frame (type `0A`) puts the firmware in an infinite loop inside its interrupt handler; only a battery pull recovers, and the badge stays primed until factory-reset | **[fw]** (loop confirmed in the machine code) |
| B3 | The reset frame is a broadcast and clears everything except the running count the firmware checks spends against | **[fw]**, **[db]** |
| B4 | After a con-start or revive frame the badge is awake for one frame only; farming needs a button press | **[fw]**, **[db]** |
| B5 | The food-request sender check tests the wrong CPU flag, so any id from `0x2E0` can drain food (never below 82) | **[fw]** |
| B6 | The once is `0000` at power-up and `00 : ~low byte` after a spend | **[fw]** |
| B7 | A shared scratch byte lets an interrupt corrupt a flash update in progress; in a forced interleaving the key row was erased. Not shown to be triggerable in normal use | reviewer, forced **[fw]** |
| B8 | The parser has no inter-byte timeout: ten bytes of a truncated frame make every badge in view swallow the next frame | **[fw]** |

No weakness was found in the cipher itself (Speck's round function on 40-bit words, 80-bit key, 26 rounds).
Firmware and Perl compute the same function.

---

## 3. What happened at the event

From the database dump and the 2022 captures **[db]**:

- 215 sales, 6311 credits, 79 badges. Ordinary prices were halved partway through (sales 1-47 use the older
  table). Both published price tables list the Red Badge at 65536.
- The Red Badge was never sold. No stored balance is negative.
- One badge shows all 768 ids seen, including ids that were never built; five more are above 500.
- Twelve badges were reset between visits. Seven paid for something that was not vended.
- Three complete sniffed purchases are in the 2022 notes; all decrypt under the published keys.

---

## 4. Key recovery

In `cracker/`; `make` builds the two scanners.

| Tool | Input | Whole keyspace | Typical 2022 badge |
|---|---|---|---|
| `gpu_scan` (Metal) | one sniffed purchase | 98 s | 11 s median, 20 s mean |
| `oracle_scan` (C, NEON, 15 cores) | one sniffed purchase | 9.4 min | 1 min median |
| `keyseed.py` (lattice) | one known key | - | milliseconds; returns the whole flashing session |
| Go scanner from 2026 (not installed; estimated from a C port) | one sniffed purchase | 3 to 5 h at 100 positions | reaches 66.6% of badges at its default of 20 positions |

Measured end to end from sniffed frames with no hints, for a badge at session position 9: 15 s on the GPU, 80 s
on the CPU. Rates: 4.6 billion and 0.85 billion keys per second.

What makes the new scanners faster: the cipher on 40-bit words with stored round keys; byte rotations as a
single table shuffle; a search order that tries early session positions for every seed first (real badges sit
early: median position 12); and a generator stepped with one addition per draw.

**Key file coverage: 589 of 589** (was 524). All entries come from 48 seeds. The 65 that were missing: 24 were
short sessions whose seeds earlier sweeps had found but left out, and 41 were one block starting at position 11
of a known seed, which every earlier sweep missed because they only looked at the start of each seed's stream.
On average a 2022 badge shares its seed with about 40 others, so one recovered key exposes that many.

No further optimisation is planned.

---

## 5. Reuse assessment

**Worth keeping.** The layering is good: a cleartext state dump anyone can read, an unauthenticated social
mechanic that is the obvious first break, a state reset that is the second, and a real cipher whose weakness is
in key generation, not the algorithm. Each tier needs a different skill.

**It runs without hardware.** `harness/sim.py` drives the unmodified server with emulated badges, and
`portable/cyphercon53.py` is a second, independent vending side. Exposing a badge socket as a network service,
with a capture of one honest purchase as the hand-out, gives the whole challenge to remote players.

**What must change for it to be fair.**

1. **Make the top prize reachable, on purpose.** Pick one row of the table in `RED_BADGE.md` section 7 and
   build to it. The designer's own notes point at "no balance gate, verify that spent rose by the amount asked".
2. **Make the price fit the 16-bit field.** 4096 deliberately, not 65536 by string slicing.
3. **Give solvers a way to learn the key weakness**: publish the programmer script, or hand out two keys from
   one session.
4. **Do not encrypt for an unproven device (S4)** unless that is meant to be a tier.
5. **Fix what costs bystanders**: S12, S14, S10, B2, and the broadcast reset.

**Suggested tiers.**

| Tier | Task | Skill |
|---|---|---|
| 1 | Decode the capture; explain the dump | framing, checksums |
| 2 | Reach 768 credits and buy something | spoofing |
| 3 | Buy more than 768 credits' worth | finding the reset; state machines |
| 4 | Buy with no badge | weak generator; brute force, or the oracle |
| 5 | Take the Red Badge | integer truncation and signed arithmetic across two programs |

---

## 6. What is in this folder

```
PROTOCOL.md  RED_BADGE.md  WRITEUP.md  DESIGNER_INTENT.md  EVIL_DEVICE.md  VALIDATE_PROMPT.md
proto/        reference protocol code: frame, dump, cipher, generator, badge firmware model, controller model, evil badge
portable/     one-file core for CPython / MicroPython / CircuitPython, transports, examples, on-device self-test
harness/      runs the unmodified Vendo_server.pl; attacker toolkit; proofs (attacks.py); variant matrix (red_matrix.py);
              the server's own conditions evaluated (perl_conditions.pl)
cracker/      oracle_scan (CPU), gpu_scan (Metal), keyseed.py (lattice)
hw/           PC tools for a real badge through an IR bridge (Tigard + HackIR, or a Cyphercon 9 badge); run logs in hw/runs/
vectors/      protocol_vectors.json (language-neutral test vectors), captures.json (every 2022 frame, decoded)
spec/         machine-readable protocol spec + hardware vectors + clean-room check (spec_c9/: the Cyphercon 9 pager)
tests/        python3 -W ignore -m unittest discover -s tests
build/        generated: server variants, matrix results, full session map
```

Reproduce:

```
cd analysis
make -C cracker
python3 -W ignore -m unittest discover -s tests            # several minutes
python3 harness/attacks.py                                  # the proofs, narrated
python3 harness/red_matrix.py                               # 24 server variants x 4 attackers
perl harness/perl_conditions.pl ../Cyphercon-5_3-2022/perl/Vendo_server.pl
python3 cracker/keyseed.py --keyfile ../Cyphercon-5_3-2022/perl/Tymkrs_Cyphercon_2020_keys.txt
python3 portable/selftest.py        # also: micropython portable/selftest.py
```

Needs Perl with DBI and DBD::SQLite, Python 3 and clang. `gpu_scan` needs macOS.

The `RED_BADGE.md` variants are also flags of one server, `../cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl` (all off by default; README beside it): price `--red-price=4096`, gate `--no-credit-gate`, credits `--unsigned`, rescan rule `--postcheck=spent` or `--postcheck=none`; `python3 harness/red_matrix.py --flagged` runs the matrix on it.

---

## 7. Hardware

Checked on a real flamingo badge (`0x01B5`, published key) on 2026-12-17; `HARDWARE.md` has every measurement and
names the raw log behind it.

- **Two IR channels to the badge**, used one at a time: a Tigard driving a HackIR, and a Cyphercon 9 (2026) badge
  acting as one. The Cyphercon 9 runs used `portable/c9/hackir_bridge.py` (on the badge's flash); its successor
  `portable/c9/hackir_tiny.py`, 81 lines that the PC pushes into the badge's RAM so its flash stays stock, has
  passed conformance and a set of test-tool cases. Every test-tool function and a vending purchase worked through
  both channels. The HackIR now and then garbles a transmission, and often misreads `0x00` bytes as `0x80`: most
  such dumps fail the checksum and are asked for again, but two flips cancel and pass it. `Transport.exchange()`
  resends on a bad echo, and `badgectl`'s `request_dump(clean=True)` reads dumps twice and keeps only the seen bits
  both reads agree on.
- **Every function of the designers' test tool** (`hw/irtool.py`, a Python port of `Cyphercon_2020_test.pl`) works
  on the badge, each run as a test case against the firmware model (`hw/perltool_cases.py`): dumps, spends,
  pings, eggs, food, outhouse, quest frames, uber, reset.
- **The vending machine with a real badge in its socket** (`hw/vendo_bench.py`): real purchases through both
  channels, including the quest reward, item 30.
- **The built-in quest**, completed over IR (`hw/quest.py`): quest start, a food request down to 82, starvation in
  hyper (the button keeps it awake), the founder token while dead, quest done.
- Measured timing: the badge replies 28.7 ms after a request ends; a dump is 483.3 ms on air (3000 baud, no gaps).
- The model was right where it was tested, including two non-obvious points: a sleeping badge logs no pings, and
  after a factory reset the badge spends against a RAM count the reset does not clear.

Next, not started: the Tengucon badge app, the Cardputer Zero, and the Cyphercon 9 standalone app
(`portable/c9/`, written but not yet run on the badge; the bridge above is what has been run).

---

## 8. Limits

- **One real badge, two bridges, no real vending machine.** The hardware checks (`HARDWARE.md`) used one flamingo
  badge. `portable/cyphercon53.py` passes its self-test and all 260 shared-vector checks under CPython and
  MicroPython 1.29 (unix port); on a device only the Cyphercon 9 bridge has run, not the full core.
- **The vending controller board is modelled from the design workbook.** Its firmware is not published.
  Assumptions are marked `ASSUMED` in `proto/vendo_ctrl.py`. Several findings need IR from outside the machine
  to reach a badge in the socket (S14, S15), which only the real machine can confirm.
- **Badge model versus firmware.** Known remaining differences, none affecting a finding: the model treats
  frames one at a time, while the firmware's parser can lose the frame after one it abandons; LED bits in two
  dump bytes are not modelled; the status byte of a spend confirmation is computed slightly earlier.
- **The server at the event may not have been the published file.**
- **Go was not installed**, so the old scanner's speed is an estimate.
- **Independent checks of the Red Badge verdict.** Besides the two reviewers and the negative-balance check
  described in `RED_BADGE.md` section 9, four further test campaigns were run against the byte-identical
  published server (sha256 `11a134ad...c9405`), each from a different angle. None dispensed slot (1, 1) and none
  made the server send a spend request for 4096. Scripts and saved outputs are in `lenses/`.
  - *Numeric* (`lenses/numeric/`): every arithmetic line on the `1337` path cut from the file by line number and
    run on edge values. Credits take exactly the 66,304 integers from -65535 to 768; the gate at line 429 is true
    for none of them at price 65536 and for none at 4096.
  - *Sequence* (`lenses/sequence/`): 225 scripted and 486 random sessions with replies reordered, delayed,
    duplicated, pre-loaded and swapped between badges; 1,743 entries of `1337`.
  - *Cap* (`lenses/cap/`): 105 runs with dump replies split, padded, truncated, concatenated, stale and
    re-encoded, and 80,546 parse evaluations. The largest credit value the server ever stored was 768.
  - *State* (`lenses/state/`): 122 runs over 31 stale-state scenarios (badge swapped unseen, keys pressed during
    scans, silent badges), with direct reads of the variables at lines 429 and 593.
  The campaigns added four small defects, none of which reaches item 33: the reply-trailer test at line 843
  accepts one extra trailing newline, which shifts every parsed field by one byte; a badge swapped between two
  status polls is charged on the previous badge's record (line 429 runs without a rescan); the same happens when
  a badge is pulled during the 3-second wait at lines 475-478 and another is inserted in the same poll as the
  keypress; and a controller that answers later than the read timeout has its reply read as keypad data.
