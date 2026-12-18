# Cyphercon 5.3 (2022) badge and vending machine: protocol reference

This document specifies what the published system does, bugs included. Findings, attacks and recommendations are in
`WRITEUP.md` and are not repeated here.

---

Measured on a real badge (2026-12-17): see `HARDWARE.md`. Where the two disagree, `HARDWARE.md` wins.

## 1. Scope and conventions

**Scope.** The badge firmware, the IR link, the vending server, the server's link to the vending controller board and
the server's link to the display computer, as published in `Cyphercon-5_3-2022/`.

**No hardware was used.** Every statement comes from reading source, from the design workbook, or from captures that
other people recorded on real hardware in 2022 and 2026. Nothing was transmitted and no serial port was opened.

**Order of authority.** Code first, then the design workbook. Captures are used as measured data. Where the workbook
disagrees with the code, the code is given and the difference is listed in section 16.

**Citations.** Every normative statement names its source.

| Tag | Source |
|---|---|
| `(asm:N)` | badge firmware `mplab/Tymkrs_Cyphercon_2020_badge/Tymkrs_Cyphercon_2020_badge.X/Tymkrs_Cyphercon_2020_badge.asm`, line N |
| `(srv:N)` | `perl/Vendo_server.pl` |
| `(test:N)` | `perl/Cyphercon_2020_test.pl`, the designer's IR test tool |
| `(vtest:N)` | `perl/Vendo_test.pl`, the designer's controller test tool |
| `(pgm:N)` | `perl/cyphercon2020-pgm.pl`, the programmer |
| `(keys:N)` | `perl/Tymkrs_Cyphercon_2020_keys.txt` |
| `(irhack:N)`, `(irbutton:N)`, `(irblaster:N)` | the three small firmwares under `mplab/` |
| `(wb:Sheet)` | design workbook `Cyphercon 2020.xlsx`, named sheet |
| `(capture: file)` | a file in `cyphercon_ir/`; decoded copies are in `analysis/vectors/captures.json` (record ids `Cnnn`) |

**Two markers.**

- **ASSUMED**: a statement about a component whose source is not published (the controller board firmware, the display
  program). It is taken from the workbook or from what the server expects. The real device may differ.
- **UNVERIFIED ON HARDWARE**: a figure or behaviour derived from source constants with datasheet semantics or
  arithmetic (timings, register decodes, instruction semantics). It was not measured by this project.

**Notation.**

- Hex values in prose carry `0x`. Frames and blocks are written as hex bytes without a prefix, first byte sent on the
  left.
- Bit 0 is the least significant bit.
- Multi-byte protocol fields are big-endian (high byte first). The only exception is inside the cipher, where a
  40-bit word is little-endian (section 11).
- `idH`, `idL` are the high and low byte of a 16-bit id.

**Offsets.** Five coordinate systems are used for the same bytes. Tables give all that apply.

| Name | Zero point | Relation |
|---|---|---|
| frame offset | the `S` of `Smash?` | |
| data index | first data byte | frame offset - 10 |
| store offset | first byte of the badge's 128-byte persistent store | equals data index for 0..127 of a dump |
| server index | the status byte, as in the server's `@chars` at (srv:906), after the strip | frame offset - 6 |
| reply offset | the length byte of the controller's reply to `06 00`, as in the server's `@chars` at (srv:503) and (srv:851), before the strip | frame offset + 1 |

**Terms.** Each is used with one meaning throughout.

| Term | Meaning |
|---|---|
| badge | a device running the badge firmware |
| vendo | the vending machine as an IR participant, id `0x02FF` |
| controller | the vending machine's controller board (firmware unpublished) |
| server | `Vendo_server.pl` |
| display computer | the program on the server's second serial port ("Whixr"; unpublished) |
| frame | one IR message, `Smash?` through checksum |
| sender id | the 16-bit id field of a frame |
| own id | the id a badge reads from its User ID word at boot |
| status byte | frame offset 6 |
| flags byte | data index 0 of a dump; the badge's persistent flag bits |
| mode | low two bits of the firmware's `badge_status`: 0 dead or pre-con, 1 asleep, 2 active, 3 hyper |
| pre-con, dead, asleep, awake | the four badge states of section 7.4. Awake means mode 2 or 3 |
| seen bitmap | 768 bits, one per id |
| popcount | number of 1 bits in the seen bitmap as transmitted |
| count | the firmware's 16-bit RAM counter `countH:countL` |
| transmission in progress | the badge's transmit interrupt enable `TX1IE` is set (section 5.2) |
| spent | the badge's 16-bit spent-credits field |
| credits | popcount minus spent, as the server computes it |
| once | the badge's 16-bit nonce, sent in a dump |
| vendo once | the server's 3-byte nonce in a spend request |
| not-once bytes | bytes 7 and 8 of the spend confirm plaintext |
| wire polarity | a value as transmitted |
| stored polarity | a value as held in the badge's RAM and flash (bitwise complement of wire polarity for the persistent store) |

---

## 2. Physical layer

### 2.1 Parameters

| Parameter | Value | Source |
|---|---|---|
| Clock | 32 MHz internal oscillator, 8 MHz instruction clock | (asm:67), comment (asm:2446) |
| Carrier frequency | Timer2 period register `0xD3` on Fosc/4: 8 MHz / 212 = 37.74 kHz. Source comment: "38kHz period (37.9 something)" | (asm:2291-2300). Arithmetic is UNVERIFIED ON HARDWARE |
| Carrier duty | PWM5 duty registers `0x15`, `0xC0`: 87 / 848 = 10.3 %. Source comment: "10%" | (asm:92), (asm:2318-2324). UNVERIFIED ON HARDWARE |
| Bit rate | `SP1BRGL = 0xA6`, `SP1BRGH = 0`, `TX1STA = 0x20`, `BAUD1CON = 0`: 32 MHz / (64 x 167) = 2994 baud. Source comment: "3000 baud -0.2% off" | (asm:2305-2313). Formula is UNVERIFIED ON HARDWARE |
| Bit time | 334 us. One byte (10 bits) is 3.34 ms | from the bit rate |
| Framing | 1 start bit, 8 data bits least significant first, no parity, 1 stop bit | (asm:2306-2313); (capture: Beard_Oil_flipper_research.md:7), (capture: cyphercon.ir) |
| Modulation | carrier is emitted while the UART transmit line is at logic 0 (start bit and 0 data bits). No carrier at idle, on 1 bits and on the stop bit | (capture: Beard_Oil_flipper_research.md:7) decodes with zero framing errors only under this mapping; (asm:2360-2380) CLC3 gates PWM5 with TX1, `CLC3POL = 0x8E` |
| Transmit pin | CLC3 output on RB7 drives the IR LED | (asm:2413-2414) |
| Receive pin | RB6 is the UART1 receive input | (asm:2393-2394) |
| Idle gap between frames | none required. Two frames may be separated by a single stop bit | (irbutton:642-668); (capture: Beard_Oil_flipper_research.md:7) |

The register decode of `CLC3POL` rests on datasheet semantics and the source comment on (asm:2378) does not match the
value written. The modulation row is therefore anchored on the captures. Captures recorded at 3000 baud with carrier =
logic 0 decode cleanly; the same recordings do not decode at 4800 baud or with the opposite mapping
(capture: raw0.txt, cyphercon.ir, Beard_Oil_flipper_research.md; analysis in notes R4 section 4).

The IRhack, IRbutton and IRblaster use the same IR bit rate (irhack:343-348), (irbutton:433-438), (irblaster:206-211).

A byte `0x00` is nine bit times of continuous carrier (about 3.0 ms) followed by one bit time of silence
(capture: cyphercon.ir:8).

For a new transmitter: 3000 baud 8N1, carrier (about 38 kHz) gated on while the UART line is low. For a new receiver: a
demodulating 38 kHz receiver whose output is low during carrier feeds a UART directly (receiver output polarity is
UNVERIFIED ON HARDWARE; it follows from the modulation row and the badge's non-inverted UART, (asm:2308)).

### 2.2 Frame air time

Measured on badge `0x01B5` (HARDWARE.md 3): a 145-byte dump is 483.3 ms on air, 145 x 3.333 ms, with no gaps between
bytes. The figures below round the byte time to 3.34 ms.

A frame is 11 + N bytes, N being the data length of its type (section 3.3). Air time is bytes x 3.34 ms. Only the
145-byte dump was measured (483.3 ms); the other rows are computed.

| Types | Data bytes | Frame bytes | Air time |
|---|---|---|---|
| `00`, `01`, `0C` | 0 | 11 | 36.7 ms |
| `08` | 1 | 12 | 40.1 ms |
| `05`, `06`, `0A`, `0B` | 2 | 13 | 43.4 ms |
| `07` | 3 | 14 | 46.8 ms |
| `09`, `DE` | 4 | 15 | 50.1 ms |
| `03`, `04` | 10 | 21 | 70.1 ms |
| `02` | 134 | 145 | 484.3 ms |

### 2.3 Pre-reply delay of the badge

Measured on badge `0x01B5` through a HackIR: median 28.7 ms from the end of the request on air to the start of the reply (HARDWARE.md 3).

Before the first byte of a type `02`, `04` or `08` frame the transmit interrupt runs a 256 x 256 iteration busy loop
(asm:1746-1757). The loop is selected by flag `g_flags.3`, which is set where those three replies are armed
(asm:966), (asm:1595), (asm:6145) and cleared after the loop (asm:1757). The loop is about 197,000 instruction cycles,
24.6 ms at 8 MHz. UNVERIFIED ON HARDWARE.

Purpose, from the source comment: "check if this is a response to another packet if so delay a bit before starting so
RX path does not get confused" (asm:1746). The comment does not say whose receive path is meant. A type `02` or `08`
reply whose first byte starts about 25 ms after the request's checksum byte matches a real badge; a type `04` starts
later (section 10.7). That the controller needs this gap is ASSUMED. Whether the controller accepts a reply that
starts earlier is not known (controller firmware unpublished).

The delay starts in the same interrupt that received the request's checksum byte: the receive section ends at
(asm:1716-1720) and the transmit section follows at (asm:1723-1760). This relies on the transmit interrupt flag being
set whenever the transmit register is empty (datasheet semantics; UNVERIFIED ON HARDWARE). For type `03` the decryption and encryption
(sections 10, 11) run before the delay, inside that interrupt (asm:981-982), (asm:6150-6155).

The button ping (type `00`) is sent without the delay (asm:4980-4993).

Interrupts are not serviced during the loop, which lasts 7.4 byte times. Up to two bytes received during the loop are
held by the UART and parsed afterwards. A third byte sets the overrun flag; the handler clears it by toggling `CREN`
without reading a byte and without changing the parser state (asm:464-468). Whether the two held bytes survive the
`CREN` toggle is datasheet behaviour. UNVERIFIED ON HARDWARE.

### 2.4 The HackIR bridge

The HackIR (firmware name IRhack) is a byte-transparent serial-to-IR bridge.

| Property | Behaviour | Source |
|---|---|---|
| Host side | UART1, 4800 baud 8N1, no flow control | (irhack:284-294); `kicad/tymkrs_Cyphercon_2020_IRhack/HackIR.txt:3` |
| IR side | UART2, same 3000 baud link as section 2.1 | (irhack:342-350), (irhack:356-376) |
| Host to IR | each host byte is appended to a ring buffer on RAM page `0x21` with 8-bit head and tail indices. The UART2 transmit interrupt drains it | (irhack:148-165), (irhack:214-238) |
| Ring capacity | 255 bytes. When head + 1 equals tail the incoming byte is read and discarded | (irhack:149-152), (irhack:167-169) |
| Host framing error | the byte is discarded | (irhack:140-141), (irhack:167-169) |
| IR to host | each received IR byte is written straight to the host UART | (irhack:197-204) |
| Own id, own traffic | none. The main loop is empty | (irhack:436-437) |
| Echo | the host receives its own transmitted bytes back. The IR receiver is always enabled | (irhack:349-350); (capture: badge_notes.txt and others: dumps are preceded by the 11-byte request) |

The host side is faster than the IR side (480 against 299 bytes per second). A continuous host burst longer than about
680 bytes overflows the ring. UNVERIFIED ON HARDWARE (arithmetic).

A host program opens the bridge at 4800 baud (test:1000). Software that drives an IR LED directly must use 3000.

### 2.5 Transmit-only devices

**IR button** (seed bags, outhouses, snake oil, quest items).

- Sends one type `00` frame: `Smash?`, status, `00`, idH, idL, checksum. Status is the build constant `status_byte`,
  `0x00` in the published source (irbutton:73), (irbutton:307), (irbutton:373-382).
- The id is read from the User ID word at start-up (irbutton:499-519). The source default is `0x02C0` (irbutton:69-70).
- **Each trigger sends the frame twice**, the second immediately after the first has finished
  (irbutton:642-668). Captures show two identical frames with one stop bit between them
  (capture: raw0.txt:98, Beard_Oil_flipper_research.md:7).
- Button build: after transmitting it waits for the button input to return high, then a cooldown of 15 timer ticks
  that restarts while the input is low (irbutton:72), (irbutton:675-690).
- Outhouse build (`#ifdef outhouse`): the input must stay low for 5 timer ticks, then the frame is sent twice
  (irbutton:67), (irbutton:693-757). The workbook says 10 s (wb:Function by card types).

**Start button** (IRblaster). It sends the fixed frame `53 6D 61 73 68 3F 01 00 02 FE C4` (type `00`, status `01`,
id `0x02FE`), then a software delay, and repeats until its key switch is turned off (irblaster:341-371). Its receiver
is disabled (irblaster:212-213).

**Badge button ping.** One frame per debounced press (asm:4944-4993). One capture shows two pings from the same badge
57 ms apart (capture: raw0.txt:74).

### 2.6 Receiver damage seen in captures

These are observations on the type `02` records of `captures.json`, most of them dumps captured through a HackIR in
2022 (capture: badge_notes.txt, new 2.txt, zapp0.txt to zapp4.txt and others; record flags in `captures.json`). Causes
are not established.

- `captures.json` holds 29 type `02` records; 9 are intact (length 145, byte sum zero): C029, C033, C039, C041 to
  C044, C046, C051. Of the 19 records from badge_notes.txt, new 2.txt and zapp0.txt to zapp4.txt, 3 are intact (C029,
  C033, C051).
- Four of the 29 are not receiver captures: C040 is a constant in a script (capture: badge_spoof.py:45), C052 is a
  reconstructed record, C072 and C073 are abbreviated excerpts.
- C020 and C025 lack the same 12 bytes at frame offset 46 and become valid (length 145, byte sum zero) when those are
  re-inserted, so that loss is in the pasted text, not at the receiver (notes R4, V9).
- In the other damaged records that can be aligned with an intact dump of the same badge, the changed or missing
  bytes lie at frame offsets 109 to 137, from offset 97 in C030 (alignment against C029, C033 and C051). C030, C031,
  C034 and C037 also lack their last 6 bytes (frame offsets 139 to 144).
- All five dumps whose bitmap is almost entirely `FF` are intact. Of the zero-rich dumps, most are damaged.
- Typical damage sits in the last 35 bytes of the 145-byte frame: a byte reads with bit 7 set (`00` as `80`, `08` as
  `88`, `3A` as `BA`), or 1 to 30 bytes are missing.
- Some captures are simply cut short.
- The server never sees such frames if the controller validates the checksum as the workbook states (section 13.6).

A receiver implementation should expect errors late in long runs of `0x00` and should verify the checksum.

---

## 3. Frame format

### 3.1 Grammar

```
frame    = header status type idH idL data checksum
header   = 53 6D 61 73 68 3F            ; ASCII "Smash?"
status   = 1 byte                        ; section 3.5
type     = 1 byte                        ; section 3.3
idH idL  = sender id, high byte first    ; section 3.4
data     = N bytes, N fixed by type      ; section 3.3
checksum = 1 byte                        ; section 3.2
```

There is no length field and no trailer. (asm:470-735), (asm:1742-1868), (test:592-614).

### 3.2 Checksum

The checksum byte makes the sum of every byte of the frame, header included, equal to zero modulo 256.

- Receiver: a running sum is set to `0x3B` when the `?` is matched, every later byte is added, and the result after
  the checksum byte must be zero (asm:534-535), (asm:545), (asm:556), (asm:678), (asm:688), (asm:718), (asm:731-735).
- Transmitter: the same sum is two's-complemented and sent (asm:1807-1808), (asm:2041-2043).
- `0x3B` is the low byte of `53 + 6D + 61 + 73 + 68 + 3F = 0x23B`.

Worked example, the dump request `53 6D 61 73 68 3F 00 01 02 FF C3`:

```
header sum            0x23B  -> low byte 0x3B
+ status 00           0x3B
+ type   01           0x3C
+ idH    02           0x3E
+ idL    FF           0x13D  -> low byte 0x3D
checksum = (0x100 - 0x3D) AND 0xFF = 0xC3
check: 0x3D + 0xC3 = 0x100 -> 0x00
```

### 3.3 Types and data lengths

| Type | Name | Data bytes | Badge receives | Badge sends | Source of length |
|---|---|---|---|---|---|
| `00` | ping | 0 | yes | yes | (asm:558-562) |
| `01` | dump request | 0 | yes | no | (asm:563-569) |
| `02` | dump | 134 | no | yes | (asm:571-578) commented out; (asm:1891-1990); (test:247-249) |
| `03` | spend request | 10 | yes | no | (asm:579-585) |
| `04` | spend confirm | 10 | no | yes | (asm:587-594) commented out; (asm:2007-2022); (test:253-255) |
| `05` | Hyr0n set ("HBDH") | 2 | yes | no | (asm:595-601) |
| `06` | quest start | 2 | yes | no | (asm:603-609) |
| `07` | food request | 3 | yes | no | (asm:611-617) |
| `08` | food confirm | 1 | no | yes | (asm:619-626) commented out; (asm:2024-2034); (test:265-267) |
| `09` | egg clear | 4 | yes | no | (asm:627-633) |
| `0A` | uber | 2 | yes | no | (asm:635-641) |
| `0B` | quest done | 2 | yes | no | (asm:643-649) |
| `0C` | mine | 0 | yes | no | (asm:651-656) |
| `DE` | reset | 4 | yes | no | (asm:659-665) |
| any other | - | - | no | no | (asm:668) |

The workbook gives 132 data bytes for type `02` (wb:Coms). The code sends 134 (section 16, D30).

### 3.4 Sender id field

The two bytes after the type are the id of the device that sent the frame, high byte first (asm:1848-1868),
(asm:670-689). They are never the destination. Frames with a destination carry it in the data (types `06`, `07`,
`09`, `0A`, `0B`) or inside the ciphertext (type `03`). In a reset frame the field holds the constant `0xADBE`
(asm:747-754).

### 3.5 Status byte

| Bit | Meaning on receive | Set on transmit by a badge when |
|---|---|---|
| 0 | "the con has started": starts the con on a receiving badge (section 6 step 5) | its own con-started flag is set (asm:1822-1823) |
| 1 | "I am sick": infects an awake receiving badge (section 6 step 12) | it has pink eye and is not cured (asm:1824-1827) |
| 2 to 7 | not tested by the badge. Only bits 0 and 1 are read (asm:911), (asm:1442) | always 0 (asm:1821) |

A badge rebuilds its status byte for every frame it sends, at the moment the byte is loaded (asm:1816-1834).
IR buttons send `00` (irbutton:73). The start button sends `01` (irblaster:356). The controller sends `00`
(wb:Vendo coms; ASSUMED).

### 3.6 The badge's parser

The parser is a byte-driven state machine inside the receive interrupt. Its state is `ir_rx_seq` (asm:253).

| `ir_rx_seq` | Expects | Action | Source |
|---|---|---|---|
| 0 | `53` | equal: state 1. Not equal: reset | (asm:470-479) |
| 1 | `6D` | equal: state 2. Not equal: reset | (asm:480-490) |
| 2 | `61` | equal: state 3. Not equal: reset | (asm:491-501) |
| 3 | `73` | equal: state 4. Not equal: reset | (asm:502-512) |
| 4 | `68` | equal: state 5. Not equal: reset | (asm:513-523) |
| 5 | `3F` | equal: state 6, sum = `0x3B`. Not equal: reset | (asm:524-536) |
| 6 | status | store, add to sum, state 7 | (asm:537-547) |
| 7 | type | store, add to sum, state 8. Set the remaining-data counter from section 3.3. Unknown type: reset | (asm:548-668) |
| 8 | idH | store, add to sum, state 9 | (asm:670-680) |
| 9 | idL | store, add to sum, state 10. If the sender id equals the own id: reset | (asm:681-699) |
| 10 | data | counter not zero: store the byte at buffer index counter - 1, add to sum, decrement the counter, and go to state 11 when it reaches zero. Counter already zero on entry: go to state 11 and treat this same byte as the checksum | (asm:700-724) |
| 11 | checksum | add to sum. Sum not zero: reset. Sum zero: process the frame (section 6), then reset | (asm:725-735), (asm:1716-1719) |
| any other value | - | reset | (asm:727-730) |

"Reset" clears `ir_rx_seq` and the sum (asm:1716-1719). The byte that caused it is discarded.

Exact behaviours an implementation must match to behave like a badge:

1. **Reverse fill of the data buffer.** The first data byte on the wire is stored at buffer index N - 1 and the last
   at index 0 (asm:709-719). Handlers index the buffer, so "buffer index 0" is always the last data byte sent. The
   type `03` handler copies the buffer back into wire order before decrypting (asm:5076-5093).
2. **Own-id drop.** A frame whose sender id equals the own id is abandoned after the idL byte (asm:690-699). Its
   remaining bytes are fed to state 0.
3. **Unknown types.** Types `02`, `04`, `08` and every value not in section 3.3 reset the parser at the type byte
   (asm:668). The rest of that frame is fed to state 0, so a `Smash?` sequence inside it starts a new frame.
4. **A mismatching header byte is not re-examined.** A byte that fails the header match resets the parser and is
   not tested as a possible `53` (asm:474-479). The sequence `53 53 6D ...` therefore fails.
5. **No inter-byte timeout.** `ir_rx_seq` is written only by the increments in the table and by the reset
   (asm:471-727), (asm:1718). A truncated frame leaves the parser waiting, and the bytes of the next frame are
   consumed as the remainder of the broken one.
6. **Framing error.** The byte is read and discarded. The parser state is unchanged (asm:459-462).
7. **Overrun.** `CREN` is toggled. The parser state is unchanged (asm:464-468).
8. **Id range check.** After the checksum, and after the reset-frame check, a sender id with high byte 3 or greater
   is rejected (asm:805-811). Accepted sender ids are `0x0000` to `0x02FF`. The low byte is not checked.
9. **The reset frame bypasses the range check.** Type `DE` with id `0xADBE` and the right data is acted on at
   (asm:742-800), before the range check. The frame is then dropped by the range check, so none of the later steps
   run for it.
10. **Boot state.** All parser variables are zero after power-up (asm:2094-2105).
11. **Back-to-back frames.** The parser is at state 0 immediately after a checksum byte, so a second frame may
    follow after one stop bit (asm:1716-1719).

The designer's test tool resynchronises a badge by sending 20 bytes of `0x00` (test:134-136). From any parser state
that many zero bytes return the parser to state 0: a zero fails the header match, and a pending frame needs at most
13 more bytes to reach its checksum byte, where the parser returns to state 0. If the sum happens to be zero the
completed frame is processed first (section 6); otherwise it is dropped (asm:725-735), (asm:1716-1719).

---

## 4. Identifiers

An id is 16 bits. A badge reads its own id from the User ID word at flash address `0x8000` at boot
(asm:2147-2180). The class of an id is decided by range only (asm:154-162).

| Id range | Class | Frame from this id, receiver awake (section 6 step 13) | Frame from this id, receiver dead (step 7) | As a badge's own id |
|---|---|---|---|---|
| `0x0000`-`0x01FF` | standard | none | none | can die |
| `0x0200`-`0x023F` | speaker | gives an egg if the receiver has none | none | can die |
| `0x0240`-`0x027F` | founder | none | records a quest token if the quest is started and not done; revives | cannot die |
| `0x0280`-`0x029F` | vendor, seed bag | food = 255 - poop | none | cannot die |
| `0x02A0`-`0x02BF` | outhouse | poop = 0 | none | cannot die |
| `0x02C0`-`0x02DF` | snake oil | cures pink eye | none | cannot die |
| `0x02E0`-`0x02FD` | necrollamacon (quest item) | type `07` is honoured (section 16, D2) | revives | cannot die |
| `0x02FE` | start button | same as `0x02E0`-`0x02FD` | revives | cannot die |
| `0x02FF` | vendo | type `07` is honoured | none | cannot die |
| `0x0300` and above | - | frame dropped | frame dropped | not range-checked (section 16, D12) |

Sources: receiver-awake dispatch (asm:1463-1542) and handlers (asm:1544-1709); dead-receiver ranges (asm:1150-1223);
"cannot die" is own id `0x0240` or greater (asm:2259-2271), (asm:4869-4871). Class names: (asm:154-162),
(srv:985-1005). The workbook subdivides some ranges (bees from `0x023B`, lifetime from `0x0276`, bird seed bag from
`0x029B`, port-a-potty from `0x02BA`); the firmware does not distinguish them (wb:Coms).

Every in-range sender id other than the receiver's own also sets its bit in the seen bitmap when the receiver is awake
(section 6 step 11).

**Special ids.**

| Id | Role | Source |
|---|---|---|
| own id | frames carrying it are dropped by the parser | (asm:690-699) |
| `0x02FF` | the only sender id for which types `01`, `03`, `06`, `09`, `0A`, `0B` are handled | (asm:937-945) |
| `0x02FE` | the start button. Its con-start effect comes from status bit 0 of its frame, not from the id | (irblaster:343-365), (asm:906-934) |
| Hyr0n id | a volatile id set by type `05`; a frame from it plays an animation and revives a dead badge | (asm:816-902) |
| `0xADBE` | not an id. Constant in the id field of the reset frame | (asm:747-754) |

The firmware constant `start_button` is `0x02EF` (asm:161). It is not referenced anywhere in the code. The start
button's id on the wire is `0x02FE` (irblaster:360-363), (srv:999), (wb:Coms).

Ids present in the published key file: `0x000`-`0x1CC`, `0x200`-`0x22C`, `0x240`-`0x253`, `0x276`-`0x28E`
(keys:1-589). The other 217 ids in `0x000`-`0x2FF` have no key.

---

## 5. Packet catalogue

Conventions for this section:

- "Sender check" is the firmware's comparison against the sender id field. Nothing authenticates that field.
- "States" lists which of pre-con, dead, asleep, awake (section 7.4) let the type's own handler run.
- Every received frame also goes through the type-independent steps of section 6. They are not repeated here.
- Wire layouts start at frame offset 6. `cc` is the checksum.
- The example target badge is `0x0123`. Every example was generated and its checksum verified with
  `analysis/proto/frame.py`, or is a real capture as marked.

### 5.1 Type `00`: ping

| Item | Value |
|---|---|
| Direction | any device to all badges in view |
| Layout | `st 00 idH idL cc` (11 bytes) |
| Sender check | none |
| Target check | none |
| States | no handler of its own |
| Effect | only the steps of section 6 |
| Reply | none |
| Sent by a badge | on a button press when the con is started, the badge is alive and no transmission is in progress. The press also sets mode 3 (hyper) and a 300 s timer, and adds 1 to clicks (asm:4721-4734), (asm:4944-4993) |
| Example | `53 6D 61 73 68 3F 01 00 01 23 A0` (badge `0x0123`, con started). Real: `53 6D 61 73 68 3F 01 00 01 B9 0A` (capture: raw0.txt:56) |

There is no periodic beacon. `tx_type` is written only at (asm:965), (asm:1594), (asm:4988), (asm:6144).

### 5.2 Type `01`: dump request

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 01 02 FF cc` (11 bytes) |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Target check | none. Every badge that hears it answers |
| States | pre-con, dead, asleep, awake (asm:948-970 precede the gates at asm:1268-1321) |
| Effect | if no transmission is in progress (`TX1IE` clear): clear the transmit sequence and sum, set `tx_type = 2`, set the pre-reply delay flag, enable the transmit interrupt (asm:956-970). If a transmission is in progress the request is ignored (asm:956-957) |
| Reply | type `02` after the pre-reply delay (section 2.3). The dump bytes are read from RAM while they are sent, so they include the effects this same frame had in section 6 steps 5 to 13 |
| Example | `53 6D 61 73 68 3F 00 01 02 FF C3` (capture: badge_notes.txt:17; sent by the test tool at test:101-103) |

A dump request from any other sender id gets no dump. `53 6D 61 73 68 3F 00 01 00 12 B2` (test:105-107) is such a
frame.

**Transmission in progress** means `TX1IE` set. The bit is set when a frame is armed (asm:970), (asm:1599),
(asm:4993), (asm:6149). It stays set through the pre-reply delay and every byte, and is cleared in the same interrupt
that loads the checksum byte into `TX1REG` (asm:2041-2050). An aborted transmission clears it at once
(asm:1736-1738), (asm:2046-2050). When the checksum byte is loaded the last data byte is still being shifted out, so
the bit clears up to two byte times (about 6.7 ms) before the frame ends on the air. A type `01`, `03` or `07` whose
checksum byte is processed in that window passes the test, as does a button press (asm:956-957), (asm:5648-5653),
(asm:1579-1580), (asm:4980-4981). UNVERIFIED ON HARDWARE (transmit shift register timing). The same meaning applies
in sections 5.1, 5.8, 10.3 and 10.4.

In post-con mode (section 7.9) nothing is transmitted (asm:1736-1738).

### 5.3 Type `02`: dump

| Item | Value |
|---|---|
| Direction | badge to vendo |
| Layout | `st 02 idH idL` + 134 data bytes + `cc` (145 bytes). Section 8 gives every byte |
| Sender check | not applicable: a badge resets its parser at the type byte (asm:571-578), (asm:668) |
| Sent when | a type `01` was accepted (section 5.2) |
| Side effect of sending | a new once is drawn and stored while data indices 132 and 133 are sent (asm:1955-1990) |
| Example | section 17.3, a real 145-byte dump (capture: zapp_reset_state.txt:12-156) |

### 5.4 Type `03`: spend request

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 03 02 FF c0 c1 c2 c3 c4 c5 c6 c7 c8 c9 cc` (21 bytes). `c0..c9` is one cipher block |
| Plaintext | `idH idL onceH onceL creditH creditL v0 v1 v2 ck` (section 10.2) |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Target check | plaintext bytes 0-1 must equal the own id (asm:5659-5667) |
| States | pre-con, dead, asleep, awake (asm:976-982) |
| Effect | section 10. On success spent increases by the requested amount and the once changes |
| Reply | type `04` on success. Nothing otherwise |
| Example | `53 6D 61 73 68 3F 00 03 02 FF 82 36 28 97 D7 BB D2 AC 86 CF E5` (capture: decoded_credit_spent:15). Plaintext `02 0D 99 44 00 02 5B CE FC ED` under key `e92fd2287edca7e2b18c` (keys:63) |

### 5.5 Type `04`: spend confirm

| Item | Value |
|---|---|
| Direction | badge to vendo |
| Layout | `st 04 idH idL c0 .. c9 cc` (21 bytes). The id is the badge's own |
| Plaintext | `idH idL v0 v1 v2 creditH creditL n0 n1 ck` (section 10.2) |
| Sender check | not applicable: a badge resets its parser at the type byte (asm:587-594), (asm:668) |
| Sent when | a type `03` passed every check of section 10.3 |
| Example | `53 6D 61 73 68 3F 01 04 02 0D 63 4F D3 9B F7 8F D7 42 FC 8E 68` (capture: decoded_credit_spent:35). Plaintext `02 0D 5B CE FC 00 02 50 2E 4C`, same key |

### 5.6 Type `05`: Hyr0n set

| Item | Value |
|---|---|
| Direction | any device to all badges in view |
| Layout | `st 05 idH idL hyH hyL cc` (13 bytes). `hyH hyL` is the Hyr0n id to store |
| Sender check | none (asm:816-829 follow only the range check) |
| Target check | none |
| States | pre-con, dead, asleep, awake |
| Effect | `Hyr0nH = hyH`, `Hyr0nL = hyL`, flag `g_flags.4` set (asm:821-829). RAM only: forgotten at power-up (asm:2094-2105). The Hyr0n match of section 6 step 4 then runs in the same frame |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 05 02 FF 00 05 BA` (sets Hyr0n id `0x0005`; test:188-190; capture: cyphercon.ir:14) |

### 5.7 Type `06`: quest start

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 06 02 FF tH tL cc` (13 bytes). `tH tL` is the target id |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Target check | `tL` equals own idL and `tH` equals own idH (asm:991-1002) |
| States | pre-con, dead, asleep, awake. The firmware does not test whether the badge is dead |
| Effect | if the quest-started flag is clear: set it and flag a flash save (asm:1003-1011). Otherwise nothing |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 06 02 FF 01 23 9A` |

### 5.8 Type `07`: food request

| Item | Value |
|---|---|
| Direction | a device with sender id `0x02E0`-`0x02FF` to badge |
| Layout | `st 07 idH idL tH tL amount cc` (14 bytes) |
| Sender check | as written, `0x02FF`. As built, any sender id from `0x02E0` to `0x02FF` (asm:1522-1542); section 16, D2 |
| Target check | `tL` equals own idL and `tH` equals own idH (asm:1567-1574) |
| States | awake only (handler is in step 13 of section 6) |
| Conditions, in order | food >= 81 (asm:1554-1563); amount < food - 81 (asm:1564-1566); target check; no transmission in progress (asm:1579-1580) |
| Effect | food = food - amount; arm a type `08` reply with the pre-reply delay (asm:1584-1599). Food after the request is at least 82 |
| Reply | type `08` |
| Example | `53 6D 61 73 68 3F 00 07 02 FF 01 23 10 89` (amount `0x10`; test:142-144) |

### 5.9 Type `08`: food confirm

| Item | Value |
|---|---|
| Direction | badge to the requester |
| Layout | `st 08 idH idL amount cc` (12 bytes). The id is the badge's own |
| Data | the byte at receive-buffer index 0, read when the data byte is loaded for transmission (asm:2024-2030). Normally the amount of the request |
| Sender check | not applicable: a badge resets its parser at the type byte (asm:619-626), (asm:668) |
| Example | `53 6D 61 73 68 3F 01 08 01 23 10 88` |

### 5.10 Type `09`: egg clear

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 09 02 FF tH tL eH eL cc` (15 bytes). `eH eL` is the id the egg came from |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Checks, in order | `eL` equals stored egg_from low byte; `eH` equals stored egg_from high byte (asm:1020-1038); `tL` equals own idL; `tH` equals own idH (asm:1039-1046); the egg flag is set (asm:1047-1052) |
| States | pre-con, dead, asleep, awake |
| Effect | egg flag cleared; egg_from set to `0x02FF`; flash save flagged (asm:1053-1064) |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 09 02 FF 01 23 02 00 95` (egg from `0x0200`) |

### 5.11 Type `0A`: uber

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 0A 02 FF tH tL cc` (13 bytes) |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Target check | `tL` equals own idL and `tH` equals own idH (asm:1073-1084) |
| States | pre-con, dead, asleep, awake |
| Effect, uber flag clear | set the uber flag; flag a flash save (asm:1089-1093) |
| Effect, uber flag already set | the handler jumps to a label above itself and repeats without end inside the interrupt (asm:1089-1090), (asm:1065-1068). The badge stops responding until power is removed. Section 16, D1 |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 0A 02 FF 01 23 96` |

The server never sends this type (srv:467), (srv:724), (srv:735), (srv:812), (srv:1109).

### 5.12 Type `0B`: quest done

| Item | Value |
|---|---|
| Direction | vendo to badge |
| Layout | `st 0B 02 FF tH tL cc` (13 bytes) |
| Sender check | sender id must be `0x02FF` (asm:937-945) |
| Target check | `tL` equals own idL and `tH` equals own idH (asm:1102-1113) |
| Further checks | quest_id high byte equals `0x02` and quest_id low byte is not `0x00` (asm:1114-1125); the quest-done flag is clear (asm:1126-1131). The quest-started flag is not tested |
| States | pre-con, dead, asleep, awake |
| Effect | quest-done flag set; flash save flagged (asm:1132-1134) |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 0B 02 FF 01 23 95` |

### 5.13 Type `0C`: mine

| Item | Value |
|---|---|
| Direction | any device to all badges in view |
| Layout | `st 0C idH idL cc` (11 bytes) |
| Sender check | none |
| Target check | none |
| States | asleep and awake. Not pre-con, not dead (handler is after the first gate and before the second, asm:1268-1321) |
| Effect | starts one-shot display animation `0x0C` (asm:1283-1308). No game state changes |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 0C 00 06 B3` (test:196-198; capture: cyphercon.ir:104) |

### 5.14 Type `DE`: reset

| Item | Value |
|---|---|
| Direction | any device to all badges in view |
| Layout | `st DE AD BE EF 29 D6 A2 cc` (15 bytes) |
| Sender check | the id field must be `0xADBE` (asm:747-754) |
| Data check | buffer index 0 to 3 must be `A2 D6 29 EF`, which is wire order `EF 29 D6 A2` (asm:755-774) |
| Target check | none. Every badge that hears it is reset |
| States | pre-con, dead, asleep, awake |
| Effect | all 128 bytes of the persistent store in RAM are set to `0xFF`; a flash save is flagged; `badge_status`, food, poop and the poop remainder are set to 0 (asm:776-795) |
| Not changed | count, once, Hyr0n id and its flag, the LFSR, the mode timer (asm:776-801) |
| Reply | none |
| Example | `53 6D 61 73 68 3F 00 DE AD BE EF 29 D6 A2 EC` (test:113-115; capture: reset to default:1) |

State after the frame, in wire polarity: flags `0x00` (con not started, alive), spent 0, all id fields and counters
0, seen bitmap empty including the own bit, mode 0, food 0, poop 0.

The frame is dropped by the range check right after the wipe (asm:805-811). Its status byte therefore has no effect:
`53 6D 61 73 68 3F 01 DE AD BE EF 29 D6 A2 EB` resets but does not start the con.

A type `DE` frame with id `0xADBE` and other data wipes nothing and is dropped by the range check (asm:755-774),
(asm:805-811). A type `DE` frame with an in-range sender id wipes nothing and is processed as an ordinary frame with
4 data bytes: steps 3 to 13 of section 6 apply (asm:743-754), (asm:805).

---

## 6. Per-frame processing order in the badge

Every frame that passes the parser (correct header, known type, sender id not the own id, checksum zero) goes through
these steps in this order, inside the receive interrupt. A step that says "stop" jumps to the parser reset
(step 14).

| Step | What | Condition | Action | Source |
|---|---|---|---|---|
| 1 | Reset check | type `DE`, id `0xADBE`, data `EF 29 D6 A2` | wipe as in section 5.14, then continue to step 2 | (asm:742-800) |
| 2 | Range check | sender idH >= 3 | stop | (asm:805-811) |
| 3 | Hyr0n set | type `05` | store the Hyr0n id, set its flag | (asm:816-829) |
| 4 | Hyr0n match | Hyr0n flag set and sender id equals the Hyr0n id | start animation 13. If the badge is dead: revive (below) | (asm:833-902) |
| 5 | Con start | status bit 0 set and the con-started flag clear | set the con-started flag; mode byte = `0x02`; mode timer = 0; food = 255; poop = 0; poop remainder = 0; flag a flash save | (asm:906-934) |
| 6 | Vendo-only handlers | sender id equals `0x02FF` | in this order: type `01`, `03`, `06`, `09`, `0A`, `0B` (section 5) | (asm:937-1135) |
| 7 | Dead-badge revival | the badge is dead | sender id `0x0240`-`0x027F`: if quest started and quest not done, store quest_id = sender id and flag a flash save; then revive. Sender id `0x02E0`-`0x02FE`: revive | (asm:1141-1264) |
| 8 | Gate 1 | con not started, or dead | stop | (asm:1268-1281) |
| 9 | Mine | type `0C` | start animation `0x0C` | (asm:1283-1308) |
| 10 | Gate 2 | mode equals 1 (asleep) | stop | (asm:1310-1321) |
| 11 | Seen bit | the sender's bit in the seen bitmap is not yet set | count = count + 1 (16-bit). If the badge never had pink eye and the low byte of count is greater than 50: set the pink-eye flag and sick_from = own id. Set the sender's bit. Flag a flash save | (asm:1327-1435) |
| 12 | Infection | status bit 1 set and the badge never had pink eye | set the pink-eye flag; sick_from = sender id; flag a flash save | (asm:1437-1461) |
| 13 | Sender-class effect | by sender id range | table below | (asm:1463-1711) |
| 14 | Parser reset | always | `ir_rx_seq = 0`, sum = 0 | (asm:1716-1719) |

**Revive** (steps 4 and 7): clear the dead flag; mode byte = `0x02`; mode timer = 0; food = 255; poop = 0; poop
remainder = 0; flag a flash save; set the flags that force the stomach and poop LEDs off (asm:869-900),
(asm:1224-1261). Revival does not require the con to be started.

**Step 13 by sender class.**

| Sender id | Effect | Flash save flagged | Source |
|---|---|---|---|
| `0x0000`-`0x01FF` | none | - | (asm:1463-1473) |
| `0x0200`-`0x023F` | if the egg flag is clear: set it, egg_from = sender id, knocked_up + 1 | yes | (asm:1606-1634) |
| `0x0240`-`0x027F` | none | - | (asm:1637-1638) |
| `0x0280`-`0x029F` | food = 255 - poop; start animation `0x0C`; ate + 1 | no | (asm:1640-1671) |
| `0x02A0`-`0x02BF` | poop = 0; poop remainder = 0; pooped + 1 | no | (asm:1673-1691) |
| `0x02C0`-`0x02DF` | if the pink-eye flag is set and the cured flag is clear: set the cured flag | yes | (asm:1693-1709) |
| `0x02E0`-`0x02FF` | if the type is `07`: section 5.8. Otherwise none | no | (asm:1534-1604) |

**Notes on the order.**

1. Steps 3 to 7 run in every badge state. Steps 9 to 13 need the con started and the badge alive. Steps 11 to 13 also
   need the badge not asleep.
2. Step 2 compares only the high byte. All ids `0x0000`-`0x02FF` pass.
3. Step 5 does not test the dead flag or the frame type. Any in-range sender can start the con.
4. Steps 4, 5 and 7 set the mode to 2 before gate 2. The frame that starts the con or revives the badge therefore
   also passes gate 2: its sender's bit is set in step 11 and its class effect applies in step 13, provided the con
   is started.
5. That mode 2 lasts until the next main-loop pass (section 7.4). Later frames are stopped at gate 2 until the
   button is pressed.
6. Step 6 runs before step 11. A type `03` is checked against the count as it was before this frame. The seen bit of
   `0x02FF` is set afterwards, in step 11, and only if the badge is awake.
7. Every frame from `0x02FF`, including a rejected type `03`, continues from step 6 to step 7 and onward
   (asm:6150-6155), (asm:983).
8. A type `01` only arms the transmitter in step 6. The dump is read from RAM afterwards, so it shows the results of
   steps 5 to 13 of the same frame (section 5.2).
9. A type `05` whose data equals its own sender id passes step 3 and then matches in step 4 in the same frame.
10. Step 11 has no type filter. Any accepted type from any in-range sender sets the bit, including types `01`, `03`
    and an in-range `DE` (asm:1321-1327).
11. In step 11 the pink-eye test reads only the low byte of count (asm:1372-1376).
12. When step 6 enters the type `0A` loop (section 5.11) no later step runs and the interrupt never returns.
13. The transmit section of the same interrupt follows step 14. A reply armed in step 6 or step 13 begins its
    pre-reply delay there (asm:1723-1757).

---

## 7. Badge state

### 7.1 Persistent store

The persistent store is 128 bytes. In RAM it is `0x2370`-`0x23EF` (asm:128-145). In flash it is program words
`0x1F80`-`0x1FFF`, one store byte in the low 8 bits of each word, the upper bits written as `0x3F` (asm:104-105),
(asm:2720-2724).

**Polarity.** RAM and flash hold the bitwise complement of the wire value for all 128 bytes. The dump complements each
byte as it is sent (asm:1991-2005). Erased flash (`0xFF`) is wire `0x00`. An implementation may store wire values
directly; it needs the complement only if it reads or writes a real badge's flash.

| Store offset | Size | RAM address | Firmware name | Field | Wire meaning | Source of writes |
|---|---|---|---|---|---|---|
| 0 | 1 | `0x2370` | `ram_status` | flags | bit table below | see section 7.7 |
| 1 | 2 | `0x2371` | `ram_spent` | spent | credits spent, big-endian | (asm:5735-5743) |
| 3 | 2 | `0x2373` | `ram_sickID` | sick_from | id that gave pink eye; own id if self-inflicted; `0x0000` if never | (asm:1380-1391), (asm:1450-1458) |
| 5 | 2 | `0x2375` | `ram_eggID` | egg_from | id that gave the egg; `0x02FF` after an egg clear; `0x0000` if never | (asm:1617-1625), (asm:1054-1062) |
| 7 | 3 | `0x2377` | `ram_button` | clicks | button presses | (asm:4959-4965) |
| 10 | 3 | `0x237A` | `ram_sleep` | sleep_time | seconds asleep | (asm:4678-4689) |
| 13 | 3 | `0x237D` | `ram_active` | active_time | seconds in mode 2 | (asm:4691-4701) |
| 16 | 3 | `0x2380` | `ram_hyper` | hyper_time | seconds in mode 3 | (asm:4703-4713) |
| 19 | 3 | `0x2383` | `ram_prego` | prego_time | seconds with the egg flag set | (asm:4668-4676) |
| 22 | 2 | `0x2386` | `ram_died` | died | deaths | (asm:4902-4907) |
| 24 | 2 | `0x2388` | `ram_food` | ate | feeds from vendor-class senders | (asm:1666-1670) |
| 26 | 2 | `0x238A` | `ram_poops` | pooped | outhouse-class frames received | (asm:1684-1689) |
| 28 | 2 | `0x238C` | `ram_knocked` | knocked_up | eggs received | (asm:1626-1631) |
| 30 | 2 | `0x238E` | `ram_questID` | quest_id | founder id recorded as quest token; `0x0000` if none | (asm:1185-1193) |
| 32 | 96 | `0x2390` | `start_buffer_objs` | seen bitmap | id n is byte n >> 3, bit n AND 7; 1 = seen | (asm:1396-1431), (asm:2181-2215) |

All multi-byte fields are big-endian on the wire.

**Counters.** clicks, the four time fields, died, ate, pooped and knocked_up are stored as down-counters that start at
all ones. Adding 1 on the wire is subtracting 1 in stored polarity. A counter that reaches stored zero stops, so wire
values saturate at `0xFFFF` or `0xFFFFFF` (asm:2659-2680), (asm:3585-3619).

**Flags byte** (store offset 0), wire polarity. Stored polarity is inverted: a stored 0 bit means the flag is set
(asm:865).

| Bit | Mask | Flag |
|---|---|---|
| 0 | `0x01` | con started |
| 1 | `0x02` | has or had pink eye |
| 2 | `0x04` | cured |
| 3 | `0x08` | has an egg |
| 4 | `0x10` | quest started |
| 5 | `0x20` | quest done |
| 6 | `0x40` | uber |
| 7 | `0x80` | dead |

(asm:865), (srv:1006-1030).

### 7.2 Key and own id

| Item | Location | Notes | Source |
|---|---|---|---|
| key | flash words `0x1F70`-`0x1F79`, one key byte in the low 8 bits of each word; the other six words of the row are `0xFF` | read through linear address `0x9F70` on every type `03`. Not complemented. Never transmitted | (asm:97-100), (asm:5095-5110) |
| default key | `01 02 03 04 05 F0 E0 D0 C0 A0` | the value in the source and in the released hex file | (asm:100) |
| own id | User ID word at `0x8000`; low byte is idL, high bits are idH | default `0x0000` in the source | (asm:93-95), (asm:2147-2180) |

The key row is the flash row immediately below the persistent store.

### 7.3 Volatile state

| Item | Firmware name | Value at boot | Source |
|---|---|---|---|
| mode byte | `badge_status` | 1 if con started and alive, else 0 | (asm:210), (asm:2244-2253) |
| ctrl byte | `badge_ctrl` | 0; bit 0 is set by every timer interrupt (about every 0.25 s); bit 2 is post-con mode | (asm:223), (asm:379), (asm:2476-2478) |
| food | `food_cnt` | 255 | (asm:2130-2132) |
| poop | `poo_cnt` | 0 | (asm:2133-2134) |
| poop remainder | `poo_temp` | 0 | (asm:2082-2092) |
| count | `countH:countL` | number of seen bits after the own bit is set | (asm:2218-2242) |
| once | `onceH:onceL` | `0x0000` | (asm:2094-2105), (asm:295-296) |
| Hyr0n id and flag | `Hyr0nH:Hyr0nL`, `g_flags.4` | cleared | (asm:2080), (asm:2094-2105) |
| LFSR | `LFSR_3..LFSR_0` | seeded from the own id (section 10.5) | (asm:2155-2180) |
| mode timer | `delay_downH:delay_downL` | 0, in seconds | (asm:2082-2092) |
| game tick timer | `game_tick` | 0, in seconds | (asm:2082-2092) |
| undead flag | `g_flags.5` | set if own id >= `0x0240` | (asm:2259-2271) |
| flash-save flag | `g_flags.0` | 0 | (asm:2080) |

Mode byte bits: 0-1 mode; 2 egg LED state; 3 stomach LED state; 4-7 logo direction bits (asm:210). Ctrl byte bits:
0 logo tick; 1 poop LED; 2 post-con mode; 3 egg direction (asm:223). Both bytes are sent raw in the dump (section 8).
Real dumps show ctrl byte `01` or `09` (capture: car_fucker_notes, zapp2.txt, zapp_reset_state.txt).

When these bits change:

- Ctrl bit 0 is set by every timer interrupt (asm:379). It is cleared only in the logo path taken when the quest is
  started, not done, and quest_id is non-zero (asm:4074-4098). In every other state it reads 1 from the first timer
  interrupt after boot.
- Ctrl bit 1 toggles once per second while poop is 128 or more, the con is started and the badge is alive
  (asm:179), (asm:4588-4602), (asm:4633-4657). It keeps its last value otherwise.
- Ctrl bit 3 is written only while the egg flag is set (asm:4020-4047). It keeps its last value after the egg is
  cleared.
- A normal dump therefore has ctrl byte `01`, plus `08` with the egg direction bit, plus `02` while the poop LED is
  lit.
- Mode-byte bit 2 is set on each main-loop pass while the egg flag is set and cleared on the first pass after it
  clears (asm:4020-4024), (asm:4056-4065).
- Mode-byte bit 3 toggles once per second while food is below 81, the con is started and the badge is alive
  (asm:178), (asm:4588-4602), (asm:4607-4630).
- Con start and revival write the whole mode byte with `0x02` and the reset frame clears it (section 16, D15),
  (asm:792).

### 7.4 The four states and every transition

| State | Definition |
|---|---|
| pre-con | con-started flag clear |
| dead | dead flag set |
| asleep | con started, alive, mode 1 |
| awake | con started, alive, mode 2 (active) or mode 3 (hyper) |

Mode 0 is the mode value of a dead badge and of a badge that booted pre-con (asm:210), (asm:2244-2253).

| From | Event | To | Details | Source |
|---|---|---|---|---|
| any | power-up | asleep if con started and alive; otherwise mode 0 | section 7.10 | (asm:2244-2253) |
| pre-con | a frame with status bit 0 | mode 2 with mode timer 0 | section 6 step 5 | (asm:906-934) |
| mode 2, timer 0 | next main-loop pass | asleep; flash save flagged | applies after con start and after revival | (asm:4741-4746), (asm:4762-4771) |
| asleep or awake | button press | mode 3, mode timer 300 s | also clicks + 1 and a ping | (asm:4944-4993), (asm:169) |
| mode 3 | mode timer reaches 0 | mode 2, mode timer 600 s | | (asm:4747-4757), (asm:170) |
| mode 2 | mode timer reaches 0 | asleep; flash save flagged | | (asm:4762-4771) |
| awake, own id below `0x0240` | game tick that takes food below 0 | dead, mode 0 | section 7.5 | (asm:4868-4912) |
| dead | frame from the Hyr0n id, from `0x0240`-`0x027F`, or from `0x02E0`-`0x02FE` | alive, mode 2 with mode timer 0 | section 6 steps 4 and 7 | (asm:865-900), (asm:1141-1261) |
| any | reset frame | pre-con, alive, mode 0 | section 5.14 | (asm:776-795) |

Rules that follow from the table:

1. **Con start and revival leave the badge awake for one frame only.** They set mode 2 and clear the mode timer. The
   next main-loop pass sees mode 2 with a zero timer and moves the badge to asleep. The firmware comment says "it
   will instantly pop to sleeping since delay counters are cleared" (asm:919). Whether a second frame can arrive
   before that main-loop pass is UNVERIFIED ON HARDWARE. A capture taken after a reset and one con-start frame shows
   mode 1 and exactly one seen id (capture: zapp_reset_state.txt:12-156).
2. **The button is the only lasting wake source.** Nothing else writes mode 3 or a non-zero mode timer
   (asm:4753-4757), (asm:4953-4957). After a press the badge is awake for 300 s + 600 s unless the button is pressed
   again.
3. **The button works only when the con is started and the badge is alive** (asm:4721-4734). Pre-con it only starts a
   display animation (asm:5010-5039). On a dead badge it does nothing.
4. **The mode timer counts in the timer interrupt** once per second in every state (asm:399-412). The "second" is four
   Timer0 interrupts (asm:381-387); Timer0 is the 31 kHz oscillator divided by 32 with period `0xF2`
   (asm:2329-2336), about 0.251 s per interrupt and 1.003 s per "second". UNVERIFIED ON HARDWARE.
5. **Pre-con the main loop does not run the mode timer logic** (asm:4726-4729). A badge revived while pre-con keeps
   mode 2; gate 1 of section 6 still stops steps 9 to 13. Pre-con and dead together are not reachable in normal
   operation: the dead flag is set only by the game tick, which needs the con started (asm:4726-4734), (asm:4878),
   and the reset frame clears both flags. They can occur together only through the post-con randomiser
   (asm:3909-3914) or a modified flash image. For such a store, gate 1 stops on either flag (asm:1268-1281) and the
   main loop takes the pre-con branch first (asm:4726-4729).

**One main-loop pass, in order.**

| # | Work | Source |
|---|---|---|
| 1 | flash save, if `g_flags.0` is set and the badge is not in post-con mode | (asm:2637-2643) |
| 2 | display and LED work, including 8 LFSR clocks | (asm:3958-4575), (asm:4422-4423) |
| 3 | time counters, once per elapsed second | (asm:4577-4717) |
| 4 | pre-con: button animation only, then end of pass. Dead: end of pass | (asm:4726-4729), (asm:5010-5039); (asm:4731-4734) |
| 5 | mode-timer transition | (asm:4740-4776) |
| 6 | game tick | (asm:4778-4931) |
| 7 | button | (asm:4933-4993) |

In post-con mode step 1 is replaced by the randomiser of section 7.9 (asm:2648-2650), (asm:3856-3955), and a pass
that has an elapsed second to account for ends after the warning LEDs, before step 4 (asm:4584-4586),
(asm:4663-4665).

### 7.5 Game tick: food, poop, death

The game tick runs in the main loop, only when the con is started and the badge is alive (asm:4721-4734).

1. `game_tick` is decremented once per second in every state until it is zero (asm:392-396).
2. A tick happens when `game_tick` is zero and the mode is not 1 (asm:4778-4787). `game_tick` is then reloaded with 45
   (asm:171), (asm:4788-4790). It is zero at boot. It counts down in every state, so it is usually zero when a
   sleeping badge is woken. The step numbers below are those of the main-loop pass in section 7.4. The mode 2 set by
   con start or revival is turned into mode 1 in step 5, before the tick test, and does not tick. A button press sets
   mode 3 in step 7; the first tick is on the next pass, at the hyper rate. When the 3-to-2 transition and a tick
   fall in the same pass the active rate applies.
3. The badge is **sick** when the pink-eye flag is set and the cured flag is clear (asm:4796-4799).
4. Food rate per tick:

   | | Not sick | Sick |
   |---|---|---|
   | mode 3 (hyper) | 4 | 6 |
   | otherwise | 1 | 2 |

   (asm:172-175), (asm:4800-4867).
5. food = food - rate.
6. **No borrow:** poop remainder = poop remainder + rate. While the remainder is 3 or more: remainder - 3, poop + 1,
   poop saturating at 255 (asm:180), (asm:4916-4930).
7. **Borrow** (food would go below zero), own id below `0x0240`: food = 0; dead flag set; mode = 0; died + 1; flash
   save flagged; death animation (asm:4868-4912). Food equal to 0 is alive; only a borrow kills (asm:4872).
8. **Borrow, own id `0x0240` or above:** no death. Food keeps its wrapped value and the poop remainder is not
   increased on that tick (asm:4869-4871).
9. A sleeping badge does not tick and cannot starve.

Other writers of food and poop: con start and revival (food 255, poop 0); vendor-class sender (food = 255 - poop);
outhouse-class sender (poop 0); type `07` (food - amount); reset frame (both 0); power-up (food 255, poop 0)
(asm:792-795), (asm:888-892), (asm:923-927), (asm:1249-1253), (asm:1586), (asm:1645-1647), (asm:1678-1679),
(asm:2130-2134).

### 7.6 Time counters

Once per elapsed second, when the con is started and the badge is not in post-con mode (asm:4577-4597):

- prego_time advances while the egg flag is set. It also advances while the badge is dead (asm:4668-4676).
- sleep_time, active_time or hyper_time advances according to the mode, while the badge is alive (asm:4678-4713).

These updates do not flag a flash save. They reach flash with the next save (section 7.11).

### 7.7 Flags: pink eye, egg, quest, uber

| Flag | Set by | Cleared by | Effect in the protocol |
|---|---|---|---|
| con started | section 6 step 5 | reset frame | gate 1; status bit 0 of sent frames; enables button, mode timer, game tick |
| pink eye | section 6 step 11 (count low byte above 50, sick_from = own id) or step 12 (status bit 1, sick_from = sender) | reset frame | with cured clear: status bit 1 of sent frames, higher food rates. Once set, steps 11 and 12 cannot set it again |
| cured | snake-oil-class sender in step 13, if pink eye is set | reset frame | ends the sick condition |
| egg | speaker-class sender in step 13 | type `09`; reset frame | prego_time runs; the server counts it (section 14.10) |
| quest started | type `06` | reset frame | enables quest token recording in step 7 |
| quest done | type `0B` with a valid quest_id | reset frame | the server's gate for item 30 (section 14.5) |
| uber | type `0A` | reset frame | LED speed only (asm:4158-4164). A second type `0A` hangs the badge (section 5.11) |
| dead | game tick (section 7.5) | revival (section 6 steps 4, 7); reset frame | gate 1 |

Pink-eye limit: 50 (asm:151). The count includes the own bit, so a badge that boots with a count of 1 infects itself
when it records its 50th other id. After a reset frame count is stale (section 9.3), so the first newly seen id
infects the badge whenever (count + 1) AND `0xFF` is above 50 (asm:776-795), (asm:1355-1391).

The quest token (quest_id) is recorded only in step 7: the badge must be dead, the sender must be in
`0x0240`-`0x027F`, the quest must be started and not done (asm:1176-1195).

### 7.8 Seen bitmap and own bit

- A bit is set only in section 6 step 11 and at boot (asm:1396-1431), (asm:2181-2215).
- **Own bit.** Set at every boot from the own id (asm:2181-2215). It cannot be set over IR because frames with the
  own id are dropped (asm:690-699). Setting it does not flag a flash save.
- The reset frame clears the own bit. It returns at the next boot.
- Ids `0x0000`-`0x02FF` map to 768 bits. An id's byte index is (idH AND 3):idL shifted right by 3; its bit is idL
  AND 7 (asm:1328-1354), (asm:1397-1430).

### 7.9 Post-con mode

Bit 2 of the ctrl byte is sampled from pin RC7 once at boot (asm:2476-2478). When set:

- nothing is transmitted: every transmit attempt is aborted before the first byte (asm:1736-1738);
- flash is not written (asm:2637-2639);
- every 255 s the main loop overwrites food, poop, the mode bits, and the con-started, egg, uber and quest flags in
  RAM with LFSR-derived values, for display (asm:188), (asm:3856-3955);
- the receive path still runs. All steps of section 6 apply to RAM. Every armed transmission is aborted at once, so
  `TX1IE` is clear and a type `03` can pass every check of section 10.3. An accepted type `03` adds to spent, changes
  the once and flags a save (asm:5735-5748), but its type `04` is aborted (asm:1736-1738), (asm:2046-2050) and the
  save never happens (asm:2637-2639), so the debit lasts until power-off. A type `01` arms and is aborted before the
  once is redrawn.

### 7.10 Boot

In this order (asm:2059-2478):

1. Clear `g_flags`, RAM `0x20`-`0x6F` and RAM `0x120`-`0x16F` (asm:2080-2105). This zeroes the parser, once, Hyr0n
   id, count, mode byte, timers.
2. Copy the 128 persistent bytes from flash to RAM (asm:2107-2124).
3. food = 255, poop = 0 (asm:2130-2134).
4. Read the own id from the User ID word; seed the LFSR from it (asm:2147-2180).
5. Set the own bit in the seen bitmap (asm:2181-2215).
6. count = number of set bits in the seen bitmap (asm:2218-2242).
7. Mode = 1 if con started and alive; otherwise 0 (asm:2244-2253).
8. Undead flag if own id >= `0x0240` (asm:2259-2271).
9. Configure timers, UART, carrier, interrupts (asm:2274-2455).
10. Post-con flag from RC7 (asm:2476-2478).

A power cycle therefore refills food, clears poop, zeroes the once, forgets the Hyr0n id, puts a live con-started
badge to sleep, and makes count equal the popcount again. It keeps every field of the persistent store that had
reached flash.

### 7.11 Flash writes

- The main loop writes the whole store to flash when `g_flags.0` is set and the badge is not in post-con mode
  (asm:2637-2643).
- The writer clears the flag first, then for each of four rows of 32 words: erase the row, load 32 latches from RAM,
  write the row (asm:2685-2748). Row 0 holds store offsets 0-31; rows 1-3 hold the seen bitmap.
- Events that set `g_flags.0`: reset frame (asm:788); Hyr0n revival (asm:898); con start (asm:933); quest start
  (asm:1011); egg clear (asm:1064); uber (asm:1093); quest done (asm:1134); quest token (asm:1195); revival
  (asm:1259); new seen id (asm:1434); infection (asm:1460); egg received (asm:1633); cure (asm:1709); active to asleep
  (asm:4771); death (asm:4909); accepted spend (asm:5745).
- Changed in RAM without flagging a save: ate, pooped, clicks, the time counters, the own bit set at boot. They are
  written with the next save.
- Never stored: food, poop, poop remainder, mode byte, ctrl byte, count, once, Hyr0n id, LFSR.

---

## 8. The dump (type `02`) byte by byte

145 bytes. Data indices 0-127 are the persistent store, complemented from stored polarity as each byte is sent
(asm:1991-2005). Data indices 128-133 are volatile values sent as they are.

| Frame offset | Data index | Server index | Size | Field | Value | Source |
|---|---|---|---|---|---|---|
| 0 | - | - | 6 | header | `53 6D 61 73 68 3F` | (asm:1742-1809) |
| 6 | - | 0 | 1 | status byte | section 3.5, built when sent | (asm:1810-1835) |
| 7 | - | 1 | 1 | type | `02` | (asm:1836-1847) |
| 8 | - | 2 | 2 | own id | idH, idL | (asm:1848-1868) |
| 10 | 0 | 4 | 1 | flags | section 7.1 bit table | (asm:1991-2005), (srv:910) |
| 11 | 1 | 5 | 2 | spent | | (srv:911) |
| 13 | 3 | 7 | 2 | sick_from | | (srv:912) |
| 15 | 5 | 9 | 2 | egg_from | | (srv:913) |
| 17 | 7 | 11 | 3 | clicks | | (srv:914) |
| 20 | 10 | 14 | 3 | sleep_time | seconds | (srv:915) |
| 23 | 13 | 17 | 3 | active_time | seconds | (srv:916) |
| 26 | 16 | 20 | 3 | hyper_time | seconds | (srv:917) |
| 29 | 19 | 23 | 3 | prego_time | seconds | (srv:918) |
| 32 | 22 | 26 | 2 | died | | (srv:919) |
| 34 | 24 | 28 | 2 | ate | | (srv:920) |
| 36 | 26 | 30 | 2 | pooped | | (srv:921) |
| 38 | 28 | 32 | 2 | knocked_up | | (srv:922) |
| 40 | 30 | 34 | 2 | quest_id | | (srv:923) |
| 42 | 32 | 36 | 96 | seen bitmap | id n: frame offset 42 + (n >> 3), bit n AND 7, 1 = seen | (srv:924-934) |
| 138 | 128 | 132 | 1 | food | `food_cnt` | (asm:1891-1906), (srv:936) |
| 139 | 129 | 133 | 1 | poop | `poo_cnt` | (asm:1907-1922), (srv:937) |
| 140 | 130 | 134 | 1 | mode byte | `badge_status` | (asm:1923-1938), (srv:938) |
| 141 | 131 | 135 | 1 | ctrl byte | `badge_ctrl` | (asm:1939-1954), (srv:938) |
| 142 | 132 | 136 | 1 | once high | `LFSR_0` after 16 LFSR clocks; also stored as the once high byte | (asm:1955-1972), (srv:939) |
| 143 | 133 | 137 | 1 | once low | `LFSR_1` as it stands one transmit interrupt later; also stored as the once low byte | (asm:1973-1990), (srv:939) |
| 144 | - | - | 1 | checksum | section 3.2 | (asm:2036-2043) |

The server names data indices 130-131 together as `state` and indices 132-133 as `once` (srv:938-939).

Properties:

1. Each data byte is read at the moment it is loaded for transmission (asm:1891-2005). The dump is not a snapshot;
   the receive interrupt can change RAM between bytes.
2. Every completed dump changes the once (section 10.4).
3. A dump from an awake badge always has the bit of `0x02FF` set (frame offset 137, bit 7), because the request
   itself set it in section 6 step 11. A dump from a pre-con, dead or asleep badge shows that bit only if it was set
   earlier.
4. After any boot the own bit is set.

Worked decode of a real dump (capture: badge_notes.txt:183-189, record C029, checksum valid):

```
53 6D 61 73 68 3F 01 02 02 0D 07 00 4B 01 3B 02
FF 00 01 60 00 09 EC 00 15 28 00 27 9F 00 0B 26
00 02 00 26 00 0A 00 07 00 00 00 04 C0 D2 04 40
30 01 18 00 00 00 00 00 00 00 00 00 02 00 00 02
20 02 00 00 42 22 00 00 00 01 09 01 04 00 00 0C
81 08 02 01 03 00 81 02 42 16 03 2E 44 00 00 01
C0 1A 00 04 00 00 00 00 00 00 01 20 00 08 3A 00
00 00 04 B5 08 00 00 00 00 08 01 2B 00 00 1A 00
00 00 02 00 00 00 00 00 00 C0 CC 13 02 09 7B 9D
A5
```

| Field | Bytes | Value |
|---|---|---|
| status byte | `01` | con started |
| own id | `02 0D` | `0x020D` |
| flags | `07` | con started, pink eye, cured |
| spent | `00 4B` | 75 |
| sick_from | `01 3B` | `0x013B` |
| egg_from | `02 FF` | `0x02FF` (egg cleared by the vendo) |
| clicks | `00 01 60` | 352 |
| sleep_time, active_time, hyper_time, prego_time | `00 09 EC`, `00 15 28`, `00 27 9F`, `00 0B 26` | 2540, 5416, 10143, 2854 s |
| died, ate, pooped, knocked_up | `00 02`, `00 26`, `00 0A`, `00 07` | 2, 38, 10, 7 |
| quest_id | `00 00` | none |
| seen bitmap | 96 bytes | popcount 85 |
| food, poop | `CC`, `13` | 204, 19 |
| mode byte, ctrl byte | `02`, `09` | mode 2 (active); ctrl bits 0 and 3 |
| once | `7B 9D` | `0x7B9D` |
| credits (server) | - | 85 - 75 = 10 |

---

## 9. Credits

Two numbers exist. The server uses one, the badge uses the other.

### 9.1 The server's formula

```
interaction_cnt = number of 1 bits in dump data indices 32..127      (srv:924-933)
credits         = interaction_cnt - spent                             (srv:935)
```

`interaction_cnt` is 0 to 768. `spent` is 0 to 65535. `credits` is therefore -65535 to 768. It is a signed Perl
number and is compared as such (srv:429), (srv:573).

The server uses credits for the display (srv:1141), for the purchase gate (srv:429) and for the post-spend check
(srv:573). It stores it in the database (srv:1091-1102).

### 9.2 The firmware's running count

- count is a 16-bit RAM value (asm:204-205).
- Boot: zeroed, then set to the number of seen bits, after the own bit has been set (asm:2082-2092),
  (asm:2181-2242). A badge with empty flash boots with count 1.
- Increment: by 1 each time section 6 step 11 finds a sender bit not yet set (asm:1355-1362). The low byte is
  incremented and the high byte follows on rollover, so the count wraps from 65535 to 0.
- No other code writes count. It is never decremented. The reset frame does not clear it (asm:776-795).
- Use 1: the self pink-eye test on the low byte (asm:1375-1379).
- Use 2: the spend check. available = count - spent, computed as 16-bit unsigned with borrow detection; a type `03`
  is honoured when count >= spent and count - spent >= requested (asm:5691-5734).

The badge never computes a popcount after boot and never sends count.

### 9.3 When the two differ

| Situation | count | popcount in the dump |
|---|---|---|
| since the last boot, no reset frame received | equal | equal |
| after a reset frame, before the next boot | unchanged by the reset; keeps growing with each newly seen id | restarts from 0; the own bit is absent |
| after the next boot | recomputed: popcount including the own bit | same |

After a reset frame the badge's available amount (count - spent, with spent now 0) can exceed the credits the server
computes from the same badge's dump. Each time the bitmap is filled again after a reset frame, without a power cycle
in between, count grows by up to 767.

The workbook states that a badge starts with 1 credit for seeing itself (wb:crypto and credits), which is the own
bit.

---

## 10. Spend handshake

### 10.1 Message sequence

| # | From | Message | Checks and actions | Source |
|---|---|---|---|---|
| 1 | server to controller | `Vendo 05 01 01` | controller transmits type `01` from `0x02FF` | (srv:812); wrapping ASSUMED (section 13.5) |
| 2 | badge | type `02` | section 5.2. A new once is stored while the dump is sent | (asm:948-970), (asm:1955-1990) |
| 3 | server | reads the dump | waits up to 3 s; length 154, first byte `0x91`, `Smash?`, type `02`. Extracts id, spent, bitmap, once; computes credits | (srv:820-877), (srv:906-939) |
| 4 | server | purchase gate | cost <= credits, cost > 0, row >= 0, column >= 0. Fails: nothing is sent | (srv:429) |
| 5 | server | builds the plaintext | `idH idL onceH onceL creditH creditL v0 v1 v2 ck`; id and once from the dump; credit bytes from `sprintf("%04X", cost)` characters 0-1 and 2-3; `v0 v1 v2` each `int(rand(255))`; `ck` makes the ten bytes sum to zero | (srv:436-450) |
| 6 | server | encrypts | with the key of the dumped id | (srv:451) |
| 7 | server to controller | `Vendo 05 0B 03 <10 bytes>` | controller transmits type `03` from `0x02FF` with status `00` | (srv:467); wrapping ASSUMED |
| 8 | badge | receives type `03` | section 10.3. On failure: silence | (asm:976-982), (asm:5070-5734) |
| 9 | badge | commits | spent + requested; flash save flagged; once = `00` : complement of once low | (asm:5735-5748) |
| 10 | badge | type `04` | plaintext `idH idL v0 v1 v2 creditH creditL n0 n1 ck`, encrypted, sent after the pre-reply delay | (asm:5749-5821), (asm:5824-6149) |
| 11 | server | reads the reply | waits up to 3 s; section 10.6 checks | (srv:475-565) |
| 12 | server to controller | `Vendo 05 01 01` | second dump (a full scan, section 14.4) | (srv:570-571) |
| 13 | server | post-spend check | credits before - cost must equal credits from the second dump | (srv:573) |
| 14 | server | records and dispenses | `INSERT INTO spending`, then `Vendo 02 02 row col` | (srv:577-593) |
| 15 | server | forces another scan | sets its presence latch to 0; the same loop iteration scans again if bit 1 was set in the last status read at (srv:477) | (srv:627), (srv:661-670) |

### 10.2 Plaintext layouts

Type `03` request (srv:447-450), (test:159-162), (asm:5659-5676), (asm:5724-5732), (asm:5754-5767):

| Byte | Field |
|---|---|
| 0, 1 | target badge id, high, low |
| 2, 3 | once from the last dump, high, low |
| 4, 5 | requested credits, high, low |
| 6, 7, 8 | vendo once, `v0 v1 v2` |
| 9 | checksum: makes bytes 0-9 sum to zero modulo 256 |

Type `04` confirm (asm:5749-5821), (srv:541-565), (test:527-531):

| Byte | Field | How the badge fills it |
|---|---|---|
| 0, 1 | badge id | left in place from the request (asm:5750-5753) |
| 2, 3, 4 | vendo once | request bytes 6, 7, 8 (asm:5762-5777) |
| 5, 6 | requested credits | request bytes 4, 5 (asm:5758-5761), (asm:5778-5781) |
| 7 | not-once byte n0 | section 10.5 (asm:5782-5794) |
| 8 | not-once byte n1 | section 10.5 (asm:5795-5807) |
| 9 | checksum | two's complement of the sum of bytes 0-8 (asm:5808-5821) |

The confirm echoes the requested amount. It does not carry a balance.

Both blocks are single cipher blocks under the same key (section 11). The 10 data bytes of the frame are the block in
order: data byte 0 is block byte 0 (asm:5076-5093), (asm:2007-2022), (srv:467), (srv:537).

### 10.3 Badge-side processing of type `03`, in order

Preconditions already applied by the parser and section 6: frame checksum, sender id `0x02FF`, type `03`.

| # | Step | Failure | Source |
|---|---|---|---|
| 0 | copy the 10 bytes into wire order; copy the key from flash; decrypt in place | - | (asm:5070-5646) |
| 1 | no transmission in progress (`TX1IE` clear; section 5.2) | silent exit | (asm:5648-5653) |
| 2 | plaintext bytes 0, 1 equal own idH, idL | silent exit | (asm:5659-5667) |
| 3 | plaintext bytes 2, 3 equal the stored once high, low | silent exit | (asm:5668-5676) |
| 4 | sum of plaintext bytes 0-9 is zero modulo 256 | silent exit | (asm:5677-5690) |
| 5 | count >= spent | silent exit | (asm:5691-5723) |
| 6 | count - spent >= requested | silent exit | (asm:5724-5734) |
| 7 | spent = spent + requested; stored complemented | - | (asm:5735-5743) |
| 8 | flag a flash save | - | (asm:5745) |
| 9 | once high = `00`; once low = complement of once low | - | (asm:5746-5748) |
| 10 | build the confirm plaintext, encrypt, arm the type `04` reply with the pre-reply delay | - | (asm:5749-6149) |

Facts:

1. The decryption always runs first, for every type `03` from `0x02FF`, before any check.
2. Every failure takes the same exit (asm:6150-6155). No frame is sent and no stored state changes: spent, once,
   LFSR and the flash-save flag are untouched. The decrypt buffer `temp_crypt` is overwritten.
3. A request for 0 credits passes steps 5 and 6. It leaves spent unchanged, flags a flash save, changes the once and
   produces a normal type `04`.
4. A request equal to count - spent is accepted.
5. spent cannot wrap through this path: after step 6, spent + requested <= count <= 65535.
6. The handler does not depend on pre-con, dead, asleep or awake.
7. After the handler, the frame continues with section 6 step 7 onward (asm:6150-6155), (asm:983).
8. The key in RAM is not reloaded between decryption and encryption. The decryption returns the key bytes to their
   original values (asm:5827-5843 commented out).

### 10.4 The once lifecycle

| Event | once becomes | Source |
|---|---|---|
| power-up | `0x0000` | (asm:2094-2105) |
| each dump actually sent | high = `LFSR_0` after 16 LFSR clocks, taken when data index 132 is loaded; low = `LFSR_1` when data index 133 is loaded | (asm:1955-1990) |
| accepted type `03` | high = `0x00`, low = complement of the previous low byte | (asm:5746-5748) |
| rejected type `03` | unchanged | (asm:6150-6155) |
| reset frame | unchanged | (asm:776-801) |
| dump request ignored (transmission in progress, post-con mode) | unchanged | (asm:956-957), (asm:1736-1738) |

These are the only writers of the once: (asm:1968), (asm:1985), (asm:5747), (asm:5748).

Consequences an implementation must reproduce:

1. A type `03` must carry the once of the most recent dump, or `0x0000` if no dump was sent since power-up, or
   `00:~L` if the last event was an accepted spend whose once low byte was L.
2. After an accepted spend the once alternates with each further accepted spend: `00:~L`, `00:L`, `00:~L`, ...
   From boot without dumps: `0000`, `00FF`, `0000`, ...
3. An immediate repeat of an accepted type `03` fails step 3, because the low byte changed.
4. The badge keeps no list of used onces.
5. A dump requested by anyone between the server's dump and its type `03` changes the once and makes step 3 fail.

### 10.5 The LFSR and the not-once bytes

**LFSR.** 32 bits, `LFSR_3:LFSR_2:LFSR_1:LFSR_0`, `LFSR_0` least significant (asm:216-219).

```
one clock:   fb = bit0 XOR bit2 XOR bit6 XOR bit7          (of the 32-bit state)
             state = (state >> 1) OR (fb << 31)
seed (boot): LFSR_0 = idL OR 0x10, LFSR_1 = idH, LFSR_2 = idL, LFSR_3 = idH
```

(asm:3637-3663), (asm:2155-2180). Example: own id `0x0123` seeds `0x01230133`; after 8 clocks `0x79012301`; after 16
clocks `0x0B790123`.

The routine that clocks 8 times returns `LFSR_0`; the 16-clock variant shares the loop (asm:3624-3665).

| Clocked by | Clocks | Source |
|---|---|---|
| every main-loop pass | 8 | (asm:4422-4423) |
| LED sparkle code, display sequence pick, post-con randomiser | 8 per call | (asm:4511-4540), (asm:6976), (asm:3865-3949) |
| dump, at data index 132 | 16 | (asm:1963) |
| accepted spend | 8, then 8 | (asm:5785), (asm:5798) |

The number of main-loop passes between two events depends on timing, so the once is not a fixed function of the id
and an event count. The dump path, the spend path and the main loop clock the same LFSR without locking (asm:1963),
(asm:5785), (asm:5798), (asm:4423). The loop counter is shared too: an interrupt-side call that lands inside the main
loop's call leaves the counter at 0, and the main loop's call then clocks 255 more times (section 16, D11).

**Not-once bytes.** For an accepted spend (asm:5782-5807):

```
n0 = LFSR_0 after 8 clocks;  if n0 == request byte 2 (once high): n0 = n0 + 1 (mod 256)
n1 = LFSR_0 after 8 more;    if n1 == request byte 3 (once low):  n1 = n1 + 1 (mod 256)
```

Request bytes 2 and 3 equal the once from the dump, because step 3 passed. So n0 always differs from that once's
high byte and n1 always differs from its low byte. A confirm built by this firmware therefore always passes check 15
of section 10.6. The two bytes are not stored in the badge and are not its next once.

Eight clocks shift the register down one byte and both calls run inside one interrupt, so n0 and n1 are always the
values `LFSR_1` and `LFSR_2` had when the interrupt was entered, each plus 1 if it equals the corresponding once byte
(asm:5782-5807). Likewise the once high byte of a dump is the `LFSR_2` value at the start of the transmit interrupt
for data index 132 (asm:1963-1968). The once low byte is `LFSR_1` one byte time (3.34 ms) later, after any main-loop
clocks in between (asm:1981-1985).

### 10.6 Server-side checks of the confirm, in order

| # | Check | On failure | Source |
|---|---|---|---|
| 1 | controller answered the send command with exactly `Done\r\n` | error flag; continues | (srv:467-472) |
| 2 | wait while less than 3 s have passed, the badge-present bit is set and the IR-buffer bit is clear | - | (srv:475-478) |
| 3 | badge-present bit set and IR-buffer bit set | error | (srv:481-484) |
| 4 | read the IR buffer; reply ends with `\r\nDone\r\n` | error | (srv:486-492) |
| 5 | reply length is exactly 30 | error | (srv:501), (srv:616-618) |
| 6 | reply byte 0 is `0x15` | error | (srv:505-508) |
| 7 | reply bytes 1-6 are `Smash?` | error | (srv:510-517) |
| 8 | reply byte 8 is `0x04` | error | (srv:519-523) |
| 9 | strip the first 11 bytes and the last 9 bytes by regular expression (section 16, D16) | - | (srv:527-529) |
| 10 | decrypt with the key of the dumped id | - | (srv:537-538) |
| 11 | plaintext bytes 0-9 sum to zero modulo 256 | error | (srv:546-552) |
| 12 | plaintext bytes 0-1 equal the dumped id | error | (srv:553-556) |
| 13 | plaintext bytes 2-4 equal the vendo once | error | (srv:557-559) |
| 14 | plaintext bytes 5-6 equal the credit bytes sent | error | (srv:560-562) |
| 15 | error if plaintext byte 7 equals the dumped once high byte, or byte 8 equals the dumped once low byte | error | (srv:563-565) |
| 16 | rescan; credits before - cost equals credits after | error | (srv:570-573), (srv:610-612) |

In checks 5 to 8 "reply byte n" is reply offset n (section 1). Not checked by the server: the frame checksum, the
status byte, and the sender id of the type `04` frame.

### 10.7 Failure behaviour and timing

- **Badge:** silence on every failure (section 10.3).
- **Server:** an error prints a warning. Nothing is sent to the badge to undo a debit. If the badge has already
  committed (step 9 of 10.1) and a later server check fails, the badge stays debited and nothing is dispensed.
- **Server wait for a reply:** the loop at (srv:475-478) and (srv:820-824) compares integer seconds, so the wait is
  between 2 and 3 s.
- **No retry of the type `03`.** One request per purchase attempt (srv:467).
- **Dump retries:** up to 10 attempts per scan, 1 s sleep after each failed attempt (srv:797-897).
- **After every attempt that passed the gate at (srv:429)** the latch is cleared (srv:627). The same loop pass then
  scans again if bit 1 was set in the last status read at (srv:477) (srv:661-670). An entry that fails the gate
  leaves the latch unchanged and causes no scan (srv:631-636).
- **Badge turnaround:** decrypt, checks, encrypt and the pre-reply delay run before the first byte of the type `04`.
  The reply's first byte follows the request's last byte by roughly 30 to 35 ms, and the 21-byte reply takes
  70 ms. UNVERIFIED ON HARDWARE.

---

## 11. Cipher

### 11.1 Parameters

| Item | Value | Source |
|---|---|---|
| structure | the Speck round function and key schedule | (srv:1224), (srv:1401-1441) |
| word size | 40 bits (5 bytes) | (asm:165), (srv:1225), (srv:1362) |
| block | 80 bits (10 bytes), two words | (asm:166), (srv:1226) |
| key | 80 bits (10 bytes), two words | (asm:100), (asm:5104), (srv:1238) |
| rounds | 26 | (asm:164), (srv:1227), (srv:1364) |
| rotations | right by 8, left by 3 | (srv:1408), (srv:1432) |
| round constant | the round index 0..25 | (srv:1426), (asm:5985-5991) |
| mode | one block, no chaining, same key in both directions | (srv:451), (srv:538) |

Speck is not defined for 40-bit words, so no published test vectors apply.

### 11.2 Byte layout

```
block[0..4] = y   40-bit word, little-endian (block[0] is the least significant byte)
block[5..9] = x   40-bit word, little-endian (block[5] is the least significant byte)
key[0..4]   = k   40-bit word, little-endian; k is round key 0
key[5..9]   = l   40-bit word, little-endian
```

`block[0]` is the first data byte of the frame. `key[j]` is the j-th byte pair of the 20-hex-digit string in the key
file, and the byte at flash word `0x1F70 + j` (srv:1244-1247), (pgm:72-99), (asm:5095-5110).

Example: key `e92fd2287edca7e2b18c` is k = `0x7E28D22FE9`, l = `0x8CB1E2A7DC`. Plaintext `020d994400025bcefced` is
y = `0x0044990D02`, x = `0xEDFCCE5B02`.

### 11.3 Algorithm

All arithmetic is modulo 2^40. `ROR(v, r)` and `ROL(v, r)` rotate a 40-bit word.

```
round keys:
    for i = 0 .. 25:
        rk[i] = k
        l = ((k + ROR(l, 8)) mod 2^40) XOR i
        k = ROL(k, 3) XOR l

encrypt(y, x):
    for i = 0 .. 25:
        x = ((y + ROR(x, 8)) mod 2^40) XOR rk[i]
        y = ROL(y, 3) XOR x

decrypt(y, x):
    for i = 25 .. 0:
        y = ROR(y XOR x, 3)
        x = ROL(((x XOR rk[i]) - y) mod 2^40, 8)
```

(srv:1401-1441) for encryption, (srv:1263-1342) for decryption; the firmware is (asm:5113-5646) and (asm:5856-6137).
`analysis/proto/speck.py` implements exactly this and also carries a literal byte-wise port of the Perl.

Points that matter in a port:

1. The round key is k as it stands at the start of the round, before that round's key update (srv:1409), (srv:1434).
2. The round index is XORed into the least significant byte of l after the addition (srv:1426).
3. The Perl and the firmware do not store round keys. Decryption first runs the key schedule forward 26 steps, then
   undoes it one step per round together with the data (srv:1263-1342), (asm:5113-5646). The result is the same.
4. 40-bit words need 64-bit integers. In a byte-wise port of the decryption the running difference goes negative and
   the shift by 8 must keep the borrow (srv:1320-1332).
5. The firmware decrypts in the receive interrupt and encrypts the reply in the same interrupt (asm:981-982),
   (asm:6150-6155).

### 11.4 Test vectors

All verified with `analysis/proto/speck.py` in both directions, and against its byte-wise Perl port.

| Key | Plaintext | Ciphertext | Origin |
|---|---|---|---|
| `e92fd2287edca7e2b18c` | `020d994400025bcefced` | `82362897d7bbd2ac86cf` | real type `03`, badge `0x020D` (capture: decoded_credit_spent:11-15); key (keys:63) |
| `e92fd2287edca7e2b18c` | `020d5bcefc0002502e4c` | `634fd39bf78fd742fc8e` | real type `04`, same exchange (capture: decoded_credit_spent:35-47) |
| `ad5851a5f0f05e0876f3` | `0282d762004b6096fa08` | `99df1510a9d149ae6eff` | real type `03`, badge `0x0282`, 75 credits (capture: maybe_debit.txt:1-21); key (keys:13) |
| `ad5851a5f0f05e0876f3` | `02826096fa004be7e377` | `6dd6d281c5b01a90893b` | real type `04`, same exchange (capture: maybe_debit.txt:22-42) |
| `bcef2dd267562918292c` | `01b56ca30001b281b552` | `758f477dd59482a8c5bb` | real type `03`, badge `0x01B5` (capture: go_drand48_oracle_scan/example.txt:2); key (keys:556) |
| `bcef2dd267562918292c` | `01b5b281b500015eef14` | `76460019673a1704f875` | real type `04`, same exchange (capture: go_drand48_oracle_scan/example.txt:3) |
| `950efe9e3f765be4afe0` | `0220274f7b00008a5112` | `daa5425e10aeb6451d4a` | designer's sample type `04` in a server comment (srv:535); key (keys:82) |
| `00000000000000000000` | `00000000000000000000` | `edca81f23b5badf52cfe` | computed |
| `0102030405f0e0d0c0a0` | `00010203040506070809` | `7758495ece2cb89e227f` | computed; key is the firmware default (asm:100) |
| `ffffffffffffffffffff` | `ffffffffffffffffffff` | `8ee24064699061e9ae1d` | computed |

Every real plaintext sums to zero modulo 256.

Round keys for debugging:

```
key e92fd2287edca7e2b18c : rk0 7e28d22fe9  rk1 abf3156ddb  rk2 63d5619f31  rk3 4ebaa393ab  ...  rk25 f19423ef82
key 00000000000000000000 : rk0 0000000000  rk1 0000000000  rk2 0000000001  rk3 010000000b  ...  rk25 ed170cd5ef
```

---

## 12. Key generation

### 12.1 The programmer's algorithm

`cyphercon2020-pgm.pl` programs one badge per loop pass.

| Step | Action | Source |
|---|---|---|
| 1 | loop counter `i` runs from 0 to 1000. Before each badge the operator presses enter, or types a number that replaces `i` | (pgm:15-16), (pgm:28-34) |
| 2 | copy the production hex file line by line to a temporary file, with three substitutions | (pgm:46-104) |
| 2a | the User ID record `:020000000000FE` that follows `:020000040001F9` is replaced by a record holding `i`, low byte first. This is the badge's own id | (pgm:51-56) |
| 2b | when the record for byte address `0x3EE0` (flash words `0x1F70`-`0x1F77`) is reached: generate ten key bytes, each `sprintf("%02x", int(rand(255)))`; append the line `i,<20 hex digits>` to the key file, `i` in decimal; write key bytes 0-7 into the record | (pgm:57-81) |
| 2c | the record for byte address `0x3EF0`: key bytes 8 and 9, then six words `FF00` | (pgm:84-99) |
| 3 | erase the device. Failure: exit | (pgm:139-147) |
| 4 | wait for the operator ("Program SPI then press enter") | (pgm:151-152) |
| 5 | program the temporary file. Failure: exit | (pgm:155-162) |

Facts:

1. `rand` is called only at (pgm:62). There is no `srand` in the script. Each key consumes exactly ten draws.
2. The key line is appended before the erase and program steps. A line can therefore exist for a badge that was not
   programmed.
3. The id in the key file is whatever the loop counter or the operator supplied. Ids can repeat and can go out of
   order.
4. Each key byte is 0 to 254. `0xFF` never occurs (pgm:62). The 5890 key bytes of the published file contain no `0xFF`
   (keys:1-589).

### 12.2 The random number generator

The script uses Perl's built-in `rand`. The model below is Perl's generator for Perl 5.20 and later; it is not in the
repository. It is confirmed by the data: every one of the 589 key-file lines is regenerated by it
(`analysis/build/session_map_full.json`, `analysis/proto/drand48.py`).

```
state      48 bits
seeding    state = (seed32 << 16) OR 0x330E              seed32 is 32 bits
step       state = (state * 0x5DEECE66D + 0xB) mod 2^48
rand(255)  255 * state / 2^48, after the step
key byte   (state * 255) >> 48                           0x00 .. 0xFE
```

Key number j of one run of the script (j from 0), byte b (0 to 9), uses draw number 10 j + b + 1.

Perl seeds itself once per process with a 32-bit value when `rand` is first called without `srand`. The script ran
on Windows: the programming tool path is `C:\Program Files (x86)\Microchip\MPLABX\v5.35\...\ipecmd.exe` (pgm:6)
and the temporary file is `c:\temp\SQTP.hex` (pgm:12). How the designer's Perl build chose that value is not known.

Vectors:

| seed32 | Key index | Key | Key-file line |
|---|---|---|---|
| 4245513479 | 0 | `27de614313f70a4147ea` | (keys:547), id 428 |
| 4245513479 | 9 | `bcef2dd267562918292c` | (keys:556), id 437 |
| 2196460210 | 13 | `e92fd2287edca7e2b18c` | (keys:63), id 525 |
| 2851492325 | 2 | `ad5851a5f0f05e0876f3` | (keys:13), id 642 |

For seed 4245513479: state after seeding `0xFD0D6507330E`; after one step `0x27A7B0D75101`; first key byte `0x27`.

### 12.3 Sessions

A **session** is one run of the programmer script: one seed and a stream of consecutive keys.

- The published key file holds 589 lines from 48 seeds, in 49 contiguous runs of lines.
- Session lengths in the file range from 1 key to 100 keys. Fourteen sessions have one key. Every failed erase or
  program step ends a session (section 12.1 steps 3 and 5).
- One session (seed 3754945813) appears as two runs: its keys 0-6 at (keys:454-460) and its keys 11-51 at
  (keys:461-501). Its keys 7-10 are not in the file.
- The key index of a live key within its session is 0 to 98.
- The key index is not the id offset from the first id of the session. Ids were entered by hand in places and five ids
  repeat inside a running session (keys:189-190), (keys:248-249), (keys:289-290), (keys:435-436), (keys:587-588).
  Lines 587 and 588 (both id 294) are keys 0 and 1 of seed 2838917246, so the live key of id 294 has key index 1
  (`analysis/build/session_map_full.json` entries 586-587; regenerated with `analysis/proto/drand48.py`).
- With no typed ids one run emits at most 1001 keys, ids 0..1000 (pgm:15-16), (pgm:28). A typed id replaces the loop
  counter (pgm:31-34), so with typed ids the number of keys in one run is not bounded. A typed id above 1000 is
  programmed and then ends the run (pgm:28). The typed id itself has no upper limit. Typed ids are evidenced by the
  in-session repeats and by the id order 344, 348, 347, 346, 345, 349 at (keys:460-465).

The complete map of line to seed and key index is `analysis/build/session_map_full.json`.

### 12.4 Firmware default key

The source and the released production hex contain own id `0x0000` and key `01 02 03 04 05 F0 E0 D0 C0 A0`
(asm:93-100). A badge flashed from that hex without the programmer script has both.

The published key file holds `7c38eeca46bb9785b152` for id 0 (keys:584), its only line for that id, not the default
key. No line of the file holds the default key (keys:1-589). A server loaded with that file encrypts a request for a
dump naming id `0x0000` under (keys:584) (srv:209), (srv:451); a badge holding the default key fails the checks of
section 10.3 (steps 2 to 4) and stays silent.

### 12.5 Key file and duplicate ids

- Format: one line per key, `<id in decimal>,<20 hex digits>` (pgm:67), (keys:1).
- Server load: all whitespace is removed from the line; a line that starts with `#` is skipped; the rest is split on
  the comma and stored as `$keys[$parts[0]] = $parts[1]` (srv:202-213), (srv:208-209).
- The id field is a Perl array index: leading decimal digits are used, a field such as `0x10` indexes 0, and there
  is no range check. A line that is empty after whitespace removal sets the entry for id 0 to undefined. The
  published file has no empty line and no `#` line (keys:1-589).
- **The last line for an id is the live key.** Each later line overwrites the earlier one (srv:209).
- The key is used only if it matches 20 hex digits; otherwise it is treated as missing (srv:1238), (srv:1376).
  Upper-case hex digits are accepted (the match is case-insensitive).
- The file has 589 lines, 551 distinct ids, 31 ids with more than one line and 38 superseded lines (keys:1-589).

| Id | Lines in the file | Live line |
|---|---|---|
| 294 (`0x0126`) | 5 | (keys:588) `4824dc3aa863ccec6729` |
| 512 (`0x0200`) | 5 | (keys:50) `edcd78d7ea75ece78b81` |
| 583 (`0x0247`) | 2 | (keys:589) `3698b3767e72bf567e4e` |
| 10 (`0x000A`) | 2 | (keys:106) `19cdfbc3255cebc0a94e` |

A badge holds the key that was written when it was last programmed. The server uses the last line. Nothing in the
protocol tells either side when the two differ. A request encrypted under a different key decrypts to unrelated
bytes in the badge, so the checks of section 10.3 fail and the badge stays silent.

---

## 13. Vending controller serial protocol

The controller's firmware is not published. Each row says whether it is evidenced by server code or ASSUMED from the
workbook sheet "Vendo coms".

### 13.1 Link and framing

| Item | Value | Evidence |
|---|---|---|
| Link | 57600 baud, 8 data bits, 1 stop bit, no parity, no handshake | (srv:239), (srv:1910-1916) |
| Request | `56 65 6E 64 6F` (`Vendo`), command byte, length byte, that many data bytes, `0D 0A` | (srv:1833) for the bytes sent; (srv:813), (wb:Vendo coms) for the length byte; how the controller parses it is ASSUMED |
| End of reply | the server reads one byte at a time until a read returns nothing | (srv:1837-1842) |
| Read timeout | `read_const_time(100)`, `read_char_time(5)`: a one-byte read gives up after about 105 ms | (srv:1921-1922); the figure is UNVERIFIED ON HARDWARE |

A reply is therefore everything the controller sends until its first silence of about 105 ms. A controller
implementation must send each reply without such a gap and must send nothing unsolicited.

The first byte of a reply must also arrive within about 105 ms of the end of the request: the server starts reading
as soon as the write returns and stops at the first read that returns nothing (srv:1834-1842). Otherwise the server
sees an empty reply and the late bytes are taken as the start of the next reply. Exception: after the dispense
command the server keeps reading until 6 bytes have arrived or 19 to 20 s have passed (srv:596-602). The 105 ms
figure is UNVERIFIED ON HARDWARE (`Device::SerialPort` is not in the repository).

### 13.2 Commands

| Cmd | Bytes after `Vendo` | Sent at | Reply the server requires | Controller semantics |
|---|---|---|---|---|
| `00` reset | `00 00` | not sent by the server; (vtest:35) | - | replies `Reset\r\n`. ASSUMED (wb:Vendo coms) |
| `01` display | `01 05 b0 b1 b2 b3 b4` | (srv:1682-1804) | exactly `Done\r\n`; otherwise a warning | section 13.7 |
| `02` dispense | `02 02 row col` | (srv:593) | `Done\r\n`, matched by `/^Done\r\n$/` after reading until 6 bytes have arrived or 19 to 20 s have passed; otherwise a warning | (srv:596-607). Rows 0-7 and columns 0-9 are valid, other values return an error: ASSUMED (wb:Vendo coms) |
| `03` status | `03 00` | (srv:1536-1540) | one status byte followed by `Done\r\n`, matched by `/^(.)Done\r\n$/`; on a mismatch the server uses status 0 | (srv:1542-1554) |
| `04` read keys | `04 00` | (srv:1473-1480) | ends with `\r\nDone\r\n`. Byte 0 is the key count, bytes 1 to length - 9 are key codes | (srv:1482-1519). An empty key buffer returns an error: ASSUMED (wb:Vendo coms) |
| `05` IR send | `05 len type data...` | (srv:467), (srv:724), (srv:735), (srv:812), (srv:1109) | `Done\r\n`. Spend request (srv:469) and dump request (srv:814): matched by `/^Done\r\n$/`; a mismatch sets the error flag and the IR reply is then read but not parsed (srv:494), (srv:840). Egg clear, quest start, quest done (srv:726), (srv:737), (srv:1111): compared with `ne`; a mismatch only prints a warning | section 13.5 |
| `06` IR receive | `06 00` | (srv:488), (srv:702), (srv:834) | ends with `\r\nDone\r\n` | section 13.6 |

The server sends the status command once per main-loop pass (srv:318) and repeatedly inside its two wait loops
(srv:477), (srv:822). It sends the read-keys command only when status bit 0 is set (srv:323-325).

### 13.3 Status byte

| Bit | Meaning | Server use |
|---|---|---|
| 0 | key presses are waiting | (srv:323) |
| 1 | a badge is present in the socket (a physical switch per the workbook) | (srv:478), (srv:481), (srv:661), (srv:824), (srv:827), (srv:897) |
| 2 | IR buffer 1 holds a frame | (srv:478), (srv:486), (srv:699), (srv:824), (srv:832) |

(srv:1550-1552), (wb:Vendo coms). That reading the IR buffer clears bit 2 is ASSUMED. That the read-keys command
clears bit 0 and empties the key buffer is ASSUMED. Bit 1 as a physical switch is ASSUMED (wb:Vendo coms).

### 13.4 Key codes

| Code | Key | Code | Key |
|---|---|---|---|
| 1-9 | `1`-`9` | 15 | `E` |
| 10 | `0` | 16 | `F` |
| 11 | `A` | 17 | `G` |
| 12 | `B` | 18 | `H` |
| 13 | `C` | 19 | `U` (up arrow) |
| 14 | `D` | 20 | `Z` (down arrow, enter) |

Codes 0 and 21-255 are dropped with a warning (srv:1488-1515). The count byte is only compared for a warning
(srv:1517-1519).

### 13.5 IR send wrapping

The server supplies the type and the data. The controller builds the frame. ASSUMED (wb:Vendo coms):

| Frame part | Value |
|---|---|
| header | `Smash?`, fixed |
| status byte | `0x00`, fixed |
| type | first byte of the command data |
| sender id | `0x02FF`, fixed |
| data | remaining bytes of the command data |
| checksum | computed by the controller |

Command length: 1 to 16 (wb:Vendo coms). The five payloads the server uses:

| Purpose | Bytes after `Vendo` | Frame on IR (under the assumption above) | Source |
|---|---|---|---|
| dump request | `05 01 01` | `53 6D 61 73 68 3F 00 01 02 FF C3` | (srv:812) |
| spend request | `05 0B 03` + 10 ciphertext bytes | `53 6D 61 73 68 3F 00 03 02 FF` + 10 bytes + `cc` | (srv:467) |
| quest start | `05 03 06 idH idL` | `53 6D 61 73 68 3F 00 06 02 FF idH idL cc` | (srv:735) |
| egg clear | `05 05 09 idH idL eH eL` | `53 6D 61 73 68 3F 00 09 02 FF idH idL eH eL cc` | (srv:724) |
| quest done | `05 03 0B idH idL` | `53 6D 61 73 68 3F 00 0B 02 FF idH idL cc` | (srv:1109) |

The three real type `03` frames in the captures carry status `00` and sender id `0x02FF`, consistent with the
assumption (capture: decoded_credit_spent:15, maybe_debit.txt:1-21, go_drand48_oracle_scan/example.txt:2).

Whether the controller answers `Done` before or after the frame has left is not known.

### 13.6 IR receive

ASSUMED (wb:Vendo coms): the controller validates header and checksum before a frame enters the buffer, drops
invalid frames, and accepts only types `02`, `04` and `08`. The command returns the raw frame.

Evidenced by server code: the reply is one length byte, the frame, then `0D 0A 44 6F 6E 65 0D 0A`. The server
accepts exactly two total lengths.

**Dump reply, 154 bytes** (srv:849-877):

| Reply offset | Size | Content | Server check |
|---|---|---|---|
| 0 | 1 | `0x91` (145, the frame length) | (srv:853) |
| 1 | 6 | `Smash?` | (srv:859-865) |
| 7 | 1 | status byte | none |
| 8 | 1 | type `02` | (srv:868) |
| 9 | 2 | badge id | none |
| 11 | 134 | dump data (section 8) | none |
| 145 | 1 | frame checksum | none; removed (srv:877) |
| 146 | 8 | `0D 0A 44 6F 6E 65 0D 0A` | (srv:835) |

Reply offset = frame offset + 1. Server index = reply offset - 7.

**Confirm reply, 30 bytes** (srv:501-529):

| Reply offset | Size | Content | Server check |
|---|---|---|---|
| 0 | 1 | `0x15` (21, the frame length) | (srv:505) |
| 1 | 6 | `Smash?` | (srv:511-517) |
| 7 | 1 | status byte | none |
| 8 | 1 | type `04` | (srv:520) |
| 9 | 2 | badge id | none |
| 11 | 10 | ciphertext | section 10.6 |
| 21 | 1 | frame checksum | none; removed (srv:529) |
| 22 | 8 | `0D 0A 44 6F 6E 65 0D 0A` | (srv:489) |

A real 154-byte reply is quoted in a server comment (srv:500): first byte `91`, the 145 frame bytes sum to zero, tail
`0D 0A 44 6F 6E 65 0D 0A`, badge `0x0220`, once `0x3028`.

Not known: the reply to `06 00` when the buffer is empty; the text of an error reply; whether a full buffer keeps the
first frame or the latest; what the second IR buffer mentioned in the workbook holds (wb:Vendo calcs). The server
ignores the reply of its purge call (srv:702).

### 13.7 Display command

Five data bytes (srv:1682-1800), (wb:Vendo coms):

```
b0 = segments of digit 1 (leftmost)
b1 = segments of digit 2, bit 7 = decimal point 1
b2 = segments of digit 3, bit 7 = decimal point 2
b3 = segments of digit 4, bit 7 = decimal point 3
b4 = bit 7 decimal point 4, bit 6 "make another selection" LED, bit 5 "exact change" LED
```

Segment bits: 6 top, 5 top right, 4 bottom right, 3 bottom, 2 bottom left, 1 top left, 0 middle (srv:1684-1692).
The mapping of bits to segments and LEDs is ASSUMED: it comes from server comments (srv:1684-1728), (srv:1786-1798)
and from (wb:Vendo coms), which calls bit 6 of `b4` the lower LED and bit 5 the upper LED.
The character table is at (srv:1579-1650). The server scrolls its string one character per 0.25 s and sends the
command only when the seven command bytes changed (srv:250), (srv:1658), (srv:1803-1816). Known-good payloads:
`3D 4F 77 3D 20` and `1F 4F 4F 47 40` (vtest:40), (vtest:45).

---

## 14. Vending server behaviour

### 14.1 Start-up

| Step | Action | Source |
|---|---|---|
| 1 | open SQLite database `/home/pi/cyphercon2022.db`; SQL errors raise exceptions | (srv:11-12), (srv:124-135) |
| 2 | table creation is disabled (`if(0)`); the tables must exist | (srv:137-200) |
| 3 | load the key file `/home/pi/Tymkrs_Cyphercon_2020_keys.txt`; exit if it cannot be opened | (srv:16), (srv:202-213) |
| 4 | find the controller's USB serial port by adapter serial number `A6006ZRY`; exit if not found | (srv:7), (srv:216-235) |
| 5 | open the controller port at 57600 and the display port `/dev/ttyAMA0` at 115200. Linux only | (srv:9), (srv:239-240), (srv:1904-1929) |

`rand` is never seeded by the script. One stream supplies the vendo once (srv:439-441), every display string choice
(srv:1561) and the idle display roll (srv:299).

The stream is the generator of section 12.2, seeded automatically with 32 bits (Perl 5.20 or later is assumed for
the server host; not evidenced in the repository). `v0 v1 v2` are three consecutive draws of `int(rand(255))`
(srv:439-441). Every other draw is `int(rand(n))` with n fixed by the code; the array sizes are at (srv:19-33).

| Event | Draws, in order | Source |
|---|---|---|
| idle string change, no badge | `rand(150)`, then `rand(10)` unless the first gave 0 | (srv:299), (srv:306) |
| prompt string change, badge ready | `rand(9)` | (srv:282) |
| each scan attempt | `rand(4)` | (srv:800) |
| scan success | `rand(9)` | (srv:1141) |
| scan failure | `rand(1)`, and again at each error string change | (srv:1196), (srv:273) |
| price shown, no badge ready | `rand(9)` | (srv:345) |
| purchase | `rand(255)` three times, `rand(4)`; rescan `rand(4)`, `rand(9)`; `rand(5)`; next scan `rand(4)`, `rand(9)` | (srv:439-441), (srv:456), (srv:800), (srv:1141), (srv:581) |
| insufficient credits, invalid entry | `rand(11)`, `rand(10)` | (srv:633), (srv:641) |
| badge not loaded, quest not done, codes 34 to 38 | `rand(10)`, `rand(9)`, `rand(7)` | (srv:350), (srv:357), (srv:365-413) |

The purchase row assumes each scan succeeds at its first attempt. No draw is made while keys are being typed
(srv:269-270).

### 14.2 State kept between loop passes

| Variable | Meaning | Set | Cleared |
|---|---|---|---|
| `%badge_info` | fields of the last good dump | (srv:907-939) | never |
| `$badge_ready` | 1 when the purchase path is enabled | return value of `scan_badge` (srv:571), (srv:667) | on unplug (srv:690) |
| `$last_badge_pres_status` | presence latch | 1 after a scan (srv:670) | 0 on unplug (srv:691); 0 after every attempt that passed the gate at (srv:429) (srv:627). An entry that fails the gate leaves it unchanged (srv:631-636) |
| `$keypad_buffer` | keys typed so far | (srv:325) | after `Z` (srv:647); keypad timeout (srv:653-658); after a plug-in scan (srv:668) |
| `$display_comm_error` | last scan failed | (srv:1195) | (srv:1130) |
| `$whixr_buffer` | bytes from the display computer | (srv:709) | (srv:747), (srv:750-752) |
| `$vendo_status` | last status byte | (srv:318), (srv:477) | - |

### 14.3 One main-loop pass, in order

| # | Action | Source |
|---|---|---|
| 1 | update the display | (srv:266) |
| 2 | choose the next display string when the current one has finished | (srv:269-315) |
| 3 | read the controller status | (srv:318) |
| 4 | if status bit 0: read keys and append them to the keypad buffer. If the last character is `Z`: section 14.5 | (srv:323-650) |
| 5 | keypad timeout: clear the buffer 20 to 21 s after the last key | (srv:10), (srv:653-658) |
| 6 | status bit 1 set and latch 0: `scan_badge`, clear the keypad buffer, latch = 1 | (srv:661-670) |
| 7 | status bit 1 clear and latch 1: send the "badge gone" message to the display computer; ready = 0; latch = 0 | (srv:674-695) |
| 8 | status bit 2 set: read the IR buffer and discard it | (srv:699-703) |
| 9 | read bytes from the display computer and act on a complete command (section 15) | (srv:706-752) |

Steps 6 to 8 use the status byte of step 3, or the last one read inside a purchase attempt (srv:477). A scan does
not refresh it: the status inside `scan_badge` is a local variable (srv:786). The keypad (step 4) is handled before
the presence change (steps 6, 7) of the same pass.

Server states:

| State | Latch | Ready | Entered by |
|---|---|---|---|
| idle | 0 | 0 | start; unplug (srv:674-695) |
| ready | 1 | 1 | a scan that returned 1 (srv:667) |
| unread | 1 | 0 | a scan that returned 0 (srv:1193-1209) |
| purchase | - | 1 | blocking inside (srv:429-627) |
| stale ready | 0 | 1 | a gate-passing attempt whose last status at (srv:477) had bit 1 clear (srv:627), (srv:661-696). Left by the next insertion scan (srv:667) |

In the stale ready state no badge is present, and the keypad still takes the badge-ready branch (srv:342),
(srv:353):

- codes 34 to 38 write to the row of the badge that was last scanned (srv:364-421);
- item 30 is judged on that badge's flags (srv:355);
- a code that passes the gate at (srv:429) sends a type `03` (srv:467).

A badge removed after the wait of (srv:475-478), for example during dispensing, is still scanned once from the
stale status (srv:661-667). That scan fails at its first status poll and returns 0 (srv:824), (srv:897), so the
state is unread, and the next pass takes the unplug branch of step 7.

### 14.4 `scan_badge`

A do-while loop (srv:797-897): the first attempt always runs, including its dump request. A further attempt runs
while fewer than 10 have been made, the presence bit of that attempt's last status poll is set, and no dump has been
accepted. The status inside `scan_badge` is a local variable (srv:786); the main loop's `$vendo_status` keeps the
value from (srv:318) or (srv:477).

| # | Action | Source |
|---|---|---|
| 1 | show a 4-character busy string | (srv:800-809) |
| 2 | send `05 01 01`; reply must be `Done\r\n` | (srv:812-817) |
| 3 | poll status while less than 3 s have passed, bit 1 is set and bit 2 is clear | (srv:820-824) |
| 4 | error if bit 1 or bit 2 is clear | (srv:827-830) |
| 5 | if bit 2 is set: send `06 00`; reply must end `\r\nDone\r\n` | (srv:832-838) |
| 6 | if no error: length exactly 154, byte 0 `0x91`, bytes 1-6 `Smash?`, byte 8 `0x02` | (srv:849-872) |
| 7 | strip `91` and `Smash?` from the front and the checksum byte plus `\r\nDone\r\n` from the end, by regular expression | (srv:875-877) |
| 8 | on error: `sleep(1)` | (srv:890-893) |

Byte numbers in step 6 are reply offsets (section 1).

On success (srv:903-1190):

| # | Action | Source |
|---|---|---|
| 1 | decode the fields of section 8 into `%badge_info` as upper-case hex strings | (srv:906-939) |
| 2 | interaction_cnt and credits (section 9.1) | (srv:924-935) |
| 3 | insert or update the `badge_data` row for this id | (srv:1079-1103) |
| 4 | if quest started, quest not done, and quest_id is neither `0000` nor `FFFF`: send `05 03 0B idH idL` (quest done) | (srv:1106-1113) |
| 5 | send `Disp:` + `01` + the dump + `0A` to the display computer | (srv:1130-1136) |
| 6 | show "You have N <unit>" | (srv:1141-1147) |
| 7 | if the egg flag is set: add 1 to the `eggs` row of egg_from, creating it if needed | (srv:1150-1171) |
| 8 | return 1 | (srv:1190) |

On failure: `$display_comm_error = 1`, show the error string, return 0 (srv:1193-1209). `%badge_info` keeps the
previous badge's values.

The IR buffer is not purged before step 2. A frame already in the buffer is taken as the reply: any 154-byte type
`02` frame that is in the buffer at the poll is accepted, with no check that it answers the request (srv:820-877);
section 16, D25.

### 14.5 Keypad entry

An entry is complete when the last character of the keypad buffer is `Z` (srv:335). The `Z` is removed and the rest
is looked up in the code table (srv:337-338).

```
code not in the table                         -> "invalid entry" string                    (srv:639-643)
badge not ready:
    cost > 0                                  -> show "<cost> <unit>"                      (srv:343-347)
    -6 < cost <= 0   (items 34-38)            -> "badge not loaded" string                 (srv:348-352)
badge ready:
    item 30 and flags bit 0x20 clear          -> "quest not done" string                   (srv:355-362)
    item 34 .. 38                             -> set a database flag (section 14.8)        (srv:364-422)
    cost <= credits and cost > 0
        and row >= 0 and column >= 0          -> purchase (section 14.6)                   (srv:429)
    otherwise                                 -> "Insuffcient credits", show the cost      (srv:631-636)
afterwards                                    -> clear the keypad buffer                   (srv:644-647)
```

Only the last character is tested for `Z`. There is no delete key. `U` is an ordinary character.

### 14.6 Purchase, step by step

| # | Lines | Action | On failure |
|---|---|---|---|
| 1 | 432 | error flag = 0 | |
| 2 | 436-437 | credit bytes from `sprintf("%04X", cost)`: characters 0-1 and characters 2-3 | section 16, D18 |
| 3 | 439-441 | vendo once: three bytes, each `int(rand(255))`, so 0 to 254 | |
| 4 | 447-448 | checksum = (256 - sum of the nine bytes) AND `0xFF` | |
| 5 | 450-451 | encrypt the plaintext with the key of `$badge_info{"id"}` | no key: the process ends at step 7 (section 16, D17) |
| 6 | 456-465 | show a 4-character busy string | |
| 7 | 467-472 | send `05 0B 03` + ciphertext; reply must be `Done\r\n` | error flag, continue |
| 8 | 475-478 | poll status while less than 3 s have passed, bit 1 set, bit 2 clear | |
| 9 | 481-484 | error if bit 1 or bit 2 is clear | |
| 10 | 486-492 | if bit 2 is set: send `06 00`; reply must end `\r\nDone\r\n` | error flag |
| 11 | 494-524 | only without error: length 30, byte 0 `0x15`, `Smash?`, byte 8 `0x04` | error flag |
| 12 | 527-529 | strip header and trailer | |
| 13 | 537-565 | decrypt and apply checks 11 to 15 of section 10.6 | error flag |
| 14 | 570-571 | remember the old credits; `scan_badge` (a full scan, overwriting `%badge_info`) | |
| 15 | 573 | old credits - cost must equal the new credits | error flag, message at 610-612 |
| 16 | 577-578 | `INSERT INTO spending (id, item, cost)` with the id from the rescan | |
| 17 | 581-590 | show a 4-character vend string | |
| 18 | 592-593 | send `02 02 row col` | |
| 19 | 596-607 | read until 6 bytes or 19 to 20 s; must be `Done\r\n` | warning only |
| 20 | 622-627 | print a warning on error; presence latch = 0 | |

After step 20 the same loop pass continues with section 14.3 steps 6 to 8. The status byte is the last one read in
step 8 of the purchase, so with the badge still present another scan follows immediately, and one more `06 00` purge
is sent if bit 2 was set.

A successful purchase causes two scans (srv:571) and (srv:667) via (srv:627), each with a dump request, a `Disp:`
message and a `badge_data` update. With the insertion scan that is three for insert, buy once, remove; each further
purchase adds two. A gate-passing attempt that fails before (srv:571) adds one, if the presence bit was set in the
last status read at (srv:477).

### 14.7 What the server checks of the device in the socket

This is the complete set of conditions the server code applies to whatever answers in the socket. Each is a fact of
the code, listed so that an implementation of either side can be tested against it.

**Checked:**

1. The controller's badge-present bit is set at each scan attempt and at the end of each wait (srv:827), (srv:481).
2. A reply reaches the controller's IR buffer within the wait window of 2 to 3 s (srv:475-478), (srv:820-824).
3. Dump reply: total length 154, length byte `0x91`, `Smash?`, type `02` (srv:849-868).
4. Purchase gate: cost <= popcount - spent from the dump (srv:429), (srv:924-935).
5. Item 30 only: flags bit `0x20` in the dump (srv:355).
6. A key exists for the dumped id (srv:1376-1379).
7. Confirm reply: total length 30, length byte `0x15`, `Smash?`, type `04` (srv:501-520).
8. Confirm plaintext under the dumped id's live key: zero byte sum; bytes 0-1 equal the dumped id; bytes 2-4 equal
   the vendo once; bytes 5-6 equal the credit bytes sent; byte 7 differs from the dumped once high byte and byte 8
   differs from the dumped once low byte (srv:546-565).
9. The header strip succeeds only if none of the confirm frame's status, type, idH, idL bytes is `0x0A` (srv:528).
10. The dump of the rescan gives credits exactly equal to the earlier credits minus the cost (srv:573).

**Not checked:**

1. The frame checksum of either reply (srv:877), (srv:529). The controller is ASSUMED to have checked it.
2. The status byte and the sender id of the confirm frame.
3. That the dumped id is in `0x0000`-`0x02FF`.
4. That the rescan reports the same id as the first scan. The spending row uses the rescanned id (srv:577).
5. Any field of the dump other than those named above. All of it is stored in the database and forwarded to the
   display computer as received.
6. The once of any dump. The server copies it into the request.
7. The spent field by itself. Only popcount minus spent is compared.
8. The seen bitmap's content. Only its popcount is used.
9. That a dump was sent in answer to the server's request (section 16, D25).

For the comparison in checked item 10 to hold, the popcount must not change between the two dumps unless spent
changes to compensate.

Before the server sees any reply, the controller is ASSUMED to require a valid header, a valid frame checksum and a
type of `02`, `04` or `08` (section 13.6). The badge-present bit comes from a physical switch in the socket
(wb:Vendo coms; ASSUMED).

### 14.8 Item table

Sources: codes (srv:36-75), costs (srv:78), earlier costs in a comment (srv:77), rows (srv:79), columns (srv:80).
Product names are from the workbook (wb:Vending price sheet). Row and column are the bytes sent in the dispense
command.

| Index | Code | Cost | Earlier cost | Row | Col | Product |
|---|---|---|---|---|---|---|
| 0 | (none) | -6 | -6 | -6 | -6 | placeholder, unreachable |
| 1 | `998001` | 37 | 75 | 1 | 4 | Donated Badges |
| 2 | `ED209` | 37 | 75 | 2 | 4 | Defcon PCBs |
| 3 | `42` | 25 | 50 | 0 | 0 | Books |
| 4 | `2125554240` | 37 | 75 | 4 | 0 | Challenge coins |
| 5 | `5558632` | 10 | 30 | 2 | 6 | Rand Electronics |
| 6 | `3119362364` | 37 | 75 | 1 | 3 | Donated Badges |
| 7 | `5663` | 1 | 10 | 4 | 3 | Kazoo |
| 8 | `CHEE5E` | 1 | 10 | 2 | 1 | Lasered WI |
| 9 | `53203` | 1 | 10 | 1 | 0 | Lasered WI |
| 10 | `2` | 10 | 30 | 4 | 2 | Scissors |
| 11 | `8675309` | 50 | 100 | 3 | 0 | The Cure |
| 12 | `BEE5` | 50 | 100 | 2 | 5 | Game Bees |
| 13 | `44556767103` | 10 | 20 | 2 | 3 | Games |
| 14 | `DEADBEEF` | 50 | 100 | 3 | 1 | Bird Seed |
| 15 | `CHE55` | 1 | 10 | 2 | 2 | Kazoo |
| 16 | `127001` | 37 | 75 | 3 | 4 | IR Hack |
| 17 | `3125550690` | 15 | 25 | 3 | 8 | PCB Bits |
| 18 | `1` | 1 | 10 | 3 | 5 | Kazoo |
| 19 | `9` | 1 | 10 | 3 | 3 | Kazoo |
| 20 | `C2` | 37 | 75 | 3 | 2 | IR Hack |
| 21 | `2600` | 37 | 75 | 4 | 4 | Phone Badges |
| 22 | `007` | 1 | 10 | 0 | 1 | Flamingo Straws |
| 23 | `AE35` | 25 | 50 | 2 | 0 | SAO |
| 24 | `6387` | 10 | 30 | 4 | 7 | Scissors |
| 25 | `5912535122535` | 37 | 75 | 1 | 2 | Donated Badges |
| 26 | `75` | 50 | 100 | 4 | 6 | Toilet |
| 27 | `4152739164` | 10 | 30 | 3 | 6 | Rubber Duckies |
| 28 | `80` | 1 | 10 | 4 | 5 | Kazoo |
| 29 | `2375345200` | 10 | 30 | 4 | 1 | Scissors |
| 30 | `47688283` | 75 | 200 | 4 | 8 | Necrollamacon; needs the quest-done flag (srv:355) |
| 31 | `101` | 25 | 50 | 3 | 7 | Balls |
| 32 | `7446` | 25 | 50 | 0 | 2 | Stuffed Animals |
| 33 | `1337` | 65536 | 65536 | 1 | 1 | Red Badge |
| 34 | `A310D8D410` | -1 | -1 | -1 | -1 | flamingo code |
| 35 | `U4A102BC10E` | -2 | -2 | -2 | -2 | coyote code |
| 36 | `A473D10D1C` | -3 | -3 | -3 | -3 | llama code |
| 37 | `1086710A20U` | -4 | -4 | -4 | -4 | Parrot code |
| 38 | `101234CDEF` | -5 | -5 | -5 | -5 | Peacock code |

Notes:

- The code of item 25 in the workbook is `5912535152535`, one digit different from the server's
  (wb:Vending price sheet), (srv:61).
- Item 33: the cost 65536 is greater than any value credits can take (section 9.1), so the gate at (srv:429) is
  never true for it. With no badge ready, `1337` + `Z` displays the cost (srv:343-347).
- If the gate were passed, the credit bytes for 65536 would be `10 00` (section 16, D18).

**Codes 34 to 38.** With a badge ready, each sets one column of that badge's `badge_data` row to 1:
`flamingo_code`, `coyote_code`, `llama_code`, `Parrot_code`, `Peacock_code` (srv:364-422). Nothing is sent to the
badge and nothing is dispensed. With no badge ready they show a "badge not loaded" string (srv:348-352). Their
negative costs and positions are sentinels and never reach the purchase gate.

### 14.9 Quest and egg interactions

| Trigger | Condition (from `%badge_info`) | Server action | Source |
|---|---|---|---|
| display computer sends `Vendo:` `01` `0A` | none | send egg clear `05 05 09 idH idL eH eL` with the stored id and egg_from | (srv:720-728) |
| display computer sends `Vendo:` `02` `0A` | flags bit `0x80` (dead) set and bit `0x10` (quest started) clear | send quest start `05 03 06 idH idL` | (srv:729-740) |
| every successful scan | flags bit `0x10` set, bit `0x20` clear, quest_id not `0000` and not `FFFF` | send quest done `05 03 0B idH idL` | (srv:1106-1113) |
| keypad code of item 30 | flags bit `0x20` set | allow the purchase path | (srv:355) |
| every successful scan | flags bit `0x08` set | `eggs` count + 1 for egg_from | (srv:1150-1171) |

The quest as the code implements it:

1. On the display computer's command the server sends quest start, only if the last dump shows the badge dead and the
   quest not started.
2. The badge, while dead, receives a frame from a founder-class id. It records the quest token and is revived
   (section 6 step 7).
3. At a later scan the server sees quest started, quest not done and a token, and sends quest done.
4. The scan after that shows the quest-done flag. Item 30 can then be bought.

The flags used for the item 30 test are those copied at (srv:910), before the quest-done frame of the same scan is
sent. The flag is therefore seen one scan later.

The two display-computer commands do not test `$badge_ready` or the presence bit.

### 14.10 Database

Schema (srv:149-196):

| Table | Columns |
|---|---|
| `badge_data` | `id char(4) PRIMARY KEY`, `active_time`, `ate`, `clicks`, `credits int`, `died`, `egg_from`, `flags`, `food`, `hyper_time`, `interaction_cnt int`, `interactions char(192)`, `knocked_up`, `poop`, `pooped`, `prego_time`, `quest_id`, `sick_from`, `sleep_time`, `spent`, `state`, `status`, `flamingo_code`, `coyote_code`, `llama_code`, `Parrot_code`, `Peacock_code` |
| `spending` | `ts timestamp default CURRENT_TIMESTAMP`, `id char(4)`, `item int`, `cost int` |
| `eggs` | `id char(4)`, `count int` |

All dump fields are stored as upper-case hex strings. `credits` and `interaction_cnt` are numbers. The once and the
frame type are not stored.

| Write | When | Source |
|---|---|---|
| `badge_data` insert (five code columns 0) or update (code columns untouched) | every successful scan | (srv:1079-1103) |
| `badge_data` code column = 1 | codes 34-38 with a badge ready | (srv:373), (srv:385), (srv:397), (srv:409), (srv:421) |
| `spending` insert | after the post-spend check passes, before the dispense command | (srv:577-578) |
| `eggs` insert or count + 1 | every successful scan of a badge with the egg flag | (srv:1150-1171) |

### 14.11 Timing constants

| What | Value | Source |
|---|---|---|
| keypad timeout | 20 to 21 s (whole seconds, strict comparison) | (srv:10), (srv:331), (srv:653) |
| wait for an IR reply | less than 3 integer seconds, so 2 to 3 s | (srv:478), (srv:824) |
| scan attempts | 10, with 1 s sleep after each failure | (srv:892), (srv:897) |
| dispense wait | 19 to 20 s | (srv:596-602) |
| display scroll step | 0.25 s | (srv:250) |

Whole-second `time()` is used because (srv:4) imports no function; the display uses `Time::HiRes::time()`
(srv:1658), (srv:1816).

---

## 15. Display-computer ("Whixr") link

115200 baud 8N1 on `/dev/ttyAMA0` (srv:9), (srv:240). The program on the other end is not published.

### 15.1 Server to display computer

Sent after every successful scan (srv:1134-1136):

| Offset | Size | Content |
|---|---|---|
| 0 | 5 | `Disp:` |
| 5 | 1 | `0x01`: badge plugged in, data valid |
| 6 | 138 | the dump from the status byte through the once: frame offsets 6 to 143 of section 8 |
| 144 | 1 | `0x0A` |

Offsets 6 to 143 of this message equal the frame offsets of section 8 (wb:Whixr coms).

Sent when the badge leaves (srv:679-684): `Disp:`, `0x00`, 138 bytes of `0x00`, `0x0A`. Also 145 bytes.

The message is binary and can contain `0x0A` anywhere. A reader must use the fixed length. When the dump's frame
checksum byte is `0x0A` the server sends 154 bytes instead of 145 (section 16, D16).

### 15.2 Display computer to server

8 bytes: `Vendo:`, one command byte, `0x0A` (srv:716), (wb:Whixr coms).

| Command byte | Action | Source |
|---|---|---|
| `0x01` | egg clear (section 14.9) | (srv:720-728) |
| `0x02` | quest start if the stored flags show dead and quest not started (section 14.9) | (srv:729-740) |
| other | ignored | (srv:742-744) |

Buffer handling: received bytes are appended to a buffer; a match of `Vendo:(.)\n` anywhere in it triggers the
command; the buffer is then cut through the match by `s/^.*Vendo:(.)\n//`; a buffer longer than 20 bytes is cut to
its last 8 (srv:706-752).

---

## 16. Known deviations and defects

Each entry is a behaviour of the published code. An implementer either reproduces it or deliberately departs from it.

### Badge firmware

| # | Behaviour | Source |
|---|---|---|
| D1 | **Type `0A` loop.** When the uber flag is already set, `btfss INDF1, 6` / `goto IRQ_RX1_not_type9` jumps to the label that precedes the type `0A` test. The test matches again and the interrupt never returns. The watchdog is disabled. The uber flag is in flash, so after a power cycle the next type `0A` for this badge does the same | (asm:1089-1090), (asm:1065-1068), (asm:74) |
| D2 | **Type `07` sender check.** The comparison with `0x02FF` uses `xorwf` and then tests the carry flag, which `xorwf` does not change. The carry is set by the preceding range subtraction, so both tests pass for every sender id `0x02E0`-`0x02FF`. Instruction semantics are UNVERIFIED ON HARDWARE | (asm:1530-1542) |
| D3 | **count is not cleared by the reset frame.** The reset writes the 128-byte store and four RAM bytes. count keeps its value until power-up and continues to grow. The pink-eye flag has been cleared by the reset, so the first newly seen id after it sets pink eye with sick_from = own id whenever (count + 1) AND `0xFF` is above 50 (section 17.3) | (asm:776-795), (asm:1360-1362), (asm:1368-1391), (asm:2218-2242) |
| D4 | **After a reset frame the own bit is absent** until the next boot, and the reset frame's status bit 0 does not start the con | (asm:776-786), (asm:805-811), (asm:2181-2215) |
| D5 | **The pink-eye test reads only the low byte of count.** The test is false whenever count AND `0xFF` is 50 or less: 256 to 306, 512 to 562, 768 to 818, and so on. count can exceed 768 after reset frames (D3) | (asm:1372-1379) |
| D6 | **The once is `0x0000` after power-up and `00:~low` after an accepted spend.** No list of used values is kept | (asm:2094-2105), (asm:5746-5748) |
| D7 | **No inter-byte timeout; no parser reset on framing error or overrun.** A partial frame holds the parser until enough further bytes arrive | (asm:459-468), (asm:1716-1719) |
| D8 | **A byte that fails the header match is not re-tested as `S`.** After an unknown type the rest of the frame is scanned for a header | (asm:474-479), (asm:668) |
| D9 | **Type `06` does not test the dead flag and type `0B` does not test the quest-started flag.** The workbook says the quest "does not work on a living badge"; that test exists only in the server | (asm:1003-1011), (asm:1114-1132), (srv:732), (wb:Whixr coms) |
| D10 | **The type `08` data byte is read from the receive buffer at transmit time**, and the type `04` reply is sent from the buffer that a later type `03` is decrypted into before the transmission-in-progress test | (asm:2024-2030), (asm:2007-2022), (asm:5076-5093), (asm:5648-5653) |
| D11 | **The LFSR routine uses the shared byte `g_temp` as scratch and is called from the interrupt** (dump, accepted spend). The flash writer in the main loop keeps its row offset in `g_temp` with interrupts enabled. The loop counter `LFSR_count` is shared too (asm:3625-3626), (asm:3635-3636), (asm:3662-3663): an interrupt call inside the main loop's call leaves it 0 and the main loop then clocks 255 more times. `g_temp` is also the operand of `_2_3BYTE_SUB_N_STOP` (asm:3586), (asm:3600), so clicks and time counters can be changed by a wrong amount. In the flash writer the erase and write address is `0x1F80` + `g_temp`, an 8-bit add (asm:2696-2700), (asm:2712-2716); a complemented offset `0x00` gives `0x1F7E` or `0x1F7F`, inside the flash row `0x1F60`-`0x1F7F` that holds the key. Interrupts are re-enabled right after each unlock (asm:2755-2761). UNVERIFIED ON HARDWARE | (asm:3639-3655), (asm:1963), (asm:5785), (asm:5798), (asm:2689-2744) |
| D12 | **The own id is not range-checked.** For an own id of `0x0300` or more the boot code still sets a bit, at a byte index derived from the id's low 10 bits. That index can lie outside the 96-byte bitmap | (asm:2181-2215) |
| D13 | **The flash save is not atomic.** Each row is erased and then rewritten. Row 0 (flags, spent, counters) is done before the bitmap rows | (asm:2685-2748) |
| D14 | **The constant `start_button` is `0x02EF` and unused.** The start button's id is `0x02FE` | (asm:161), (irblaster:360-363) |
| D15 | **Con start and revival write the whole mode byte with `0x02`**, clearing its LED-state bits. In the founder path, `bsf INDF1, 5` on an already set bit changes nothing | (asm:919-920), (asm:1245-1246), (asm:1182-1184) |

### Server

| # | Behaviour | Source |
|---|---|---|
| D16 | **Regular expressions without `/s`.** `.` does not match `0x0A`. (a) Confirm header strip `s/^\x15Smash?....//`: fails when the status, type, idH or idL byte is `0x0A`; the ten bytes then decrypted are `15 53 6D 61 73 68 3F st 04 idH` and the checksum test fails. Badges whose idL is `0x0A` (`0x000A`, `0x010A`, `0x020A`) cannot complete a purchase; the badge has already added the cost to spent. (b) Trailer strip `s/.\r\nDone\r\n$//` on the confirm: fails when the frame checksum is `0x0A`; harmless, only indices 0-9 are used. (c) The same trailer strip on the dump: fails when the dump's frame checksum is `0x0A`; parsing is unaffected but the `Disp:` message becomes 154 bytes. (d) Status reply `/^(.)Done\r\n$/`: a status byte `0x0A` reads as 0. (e) `s/^.*Vendo:(.)\n//`: a newline before `Vendo:` in the buffer prevents the cut while the match keeps succeeding, so the command repeats each loop pass until the buffer is trimmed. (f) `$` also matches before a final `0A`, so `Done\r\n\n` passes the patterns at (srv:469), (srv:489), (srv:604), (srv:814), (srv:835), (srv:1482), and a status reply with one extra trailing `0A` passes (srv:1542). The comparisons with `ne` do not accept it (srv:726), (srv:737), (srv:1111), (srv:1806) | (srv:528), (srv:529), (srv:877), (srv:1542), (srv:716), (srv:747-752) |
| D17 | **Missing key ends the process.** `crypt` returns the empty string when the id has no valid key; the caller dereferences it as an array under `use strict`. There is no `eval`. It is reached when a dump names an id without a key and the purchase gate passes | (srv:2), (srv:1376-1379), (srv:451), (srv:467) |
| D18 | **The price 65536 does not fit the credit field.** `sprintf("%04X", 65536)` is `10000`; characters 0-1 and 2-3 give credit bytes `10 00`, a request for 4096. The post-spend check would still subtract 65536 | (srv:78), (srv:436-437), (srv:573) |
| D19 | **The purchase gate uses the dump.** `cost <= credits` is tested before the handshake. The workbook says not to verify credits with this number and to rely on the handshake | (srv:429), (wb:crypto and credits) |
| D20 | **The post-spend check compares credits, not spent.** The workbook says to verify that the spent counter rose by the requested amount. Any change of the popcount between the two dumps fails the check after the badge has committed. One way this happens without interference: the badge is asleep at the first dump and awake at the rescan, so the bit of `0x02FF` is new | (srv:573), (wb:crypto and credits), (asm:1310-1434) |
| D21 | **A dump is not validated beyond length, header and type.** No checksum, id range, or key check at scan time; the rescan's id is not compared with the first scan's; the spending row carries the rescanned id | (srv:849-877), (srv:571-577) |
| D22 | **`%badge_info` is never cleared and the display-computer commands do not test readiness.** After a failed scan or an unplug the previous badge's id, flags and egg_from are still used by `Vendo:01` and `Vendo:02` | (srv:716-740), (srv:1193-1209) |
| D23 | **The presence latch is cleared after every attempt that passed the gate at (srv:429).** An entry that fails the gate leaves the latch unchanged and causes no scan (srv:631-636). If the badge is removed during the wait, so that bit 1 is clear in the last status read at (srv:477), the unplug branch is skipped: ready stays 1, `%badge_info` stays populated and no "badge gone" message is sent, until the next insertion (the stale ready state of section 14.3). A badge removed after the wait, for example during dispensing, is still scanned once from the stale status; that scan fails at its first poll and returns 0, and the next pass takes the unplug branch (srv:667), (srv:824), (srv:897) | (srv:627), (srv:661-696) |
| D24 | **The egg counter counts scans.** It increases on every successful scan of a badge with the egg flag, once at insertion and twice per successful purchase | (srv:1150-1171), (srv:571), (srv:667) |
| D25 | **The IR buffer is not purged before a dump request** (srv:812-834) **or before a spend request** (srv:467-488). The only purge is once per loop pass, after the keypad and presence handling (srv:699-703). A frame already in the buffer ends the wait at its first poll and is parsed as the reply. A type `02` frame is accepted as the dump of the socketed badge with no check that it answers the request; a stale frame in the confirm path fails section 10.6 while the badge may still act on the type `03`. That bit 2 stays set until the buffer is read is ASSUMED | (srv:812-834), (srv:467-488), (srv:699-703), (srv:820-877) |
| D26 | **`update_display` assigns the global `$rc`.** Every user reassigns it before reading | (srv:1804) |
| D26a | **One unmatched status reply is treated as status 0.** In the main loop that reads as no keys, no badge and no frame: with the latch at 1 the unplug branch runs ("badge gone" message, ready 0), and a full scan follows on the next pass that reads bit 1 set (srv:1542-1554), (srv:674-695), (srv:661-670). In a wait loop it ends the wait with an error (srv:481), (srv:827), and in `scan_badge` it also ends the retries (srv:897) | (srv:1542-1554) |
| D26b | **The keypad flush after a scan does not send a read-keys command.** It clears only the server's string (srv:668). Keys pressed during the scan are fetched on the next pass (srv:323-325). That the controller queues them is ASSUMED | (srv:668), (srv:323-325) |

### Tools, key file and workbook

| # | Behaviour | Source |
|---|---|---|
| D27 | **Test tool checksum.** `0xFF - (sum AND 0xFF) + 1` yields 256 when the sum is already zero | (test:606-609) |
| D28 | **Key line written before programming; ids entered by hand.** The key file can hold lines for badges that were not programmed and several lines per id | (pgm:31-34), (pgm:66-68), (pgm:139-162) |
| D29 | **`int(rand(255))`** gives 0 to 254 for key bytes and vendo once bytes | (pgm:62), (srv:439-441) |
| D30 | **Workbook differences from the code.** Type `02` data length 132 (code: 134). Key file format "0x id, 0x key" (code: decimal id, bare hex). Mode byte LED bits given as bits 3 and 4 (code: bits 2 and 3). Outhouse delay 10 s (code: 5 ticks). Item 25 code. "65536 (0xFFFF)". Item 14 code `DEAD BEEF` with a space (code: `DEADBEEF`). Key code `0x0A` labelled 10 (code: character `0`). A grid slot "Ambrosia" at sheet row 1, column 4 (dispense row 0, column 3), cost 65537, no code (code: no such item) | (wb:Coms), (wb:crypto and credits), (wb:Whixr coms), (wb:Function by card types), (wb:Vending price sheet) cells L14, Q33, N3, N4, (wb:Vendo coms) cell H114; (asm:1891-1990), (srv:208-209), (asm:210), (irbutton:67), (srv:61), (srv:50), (srv:1491-1492), (srv:36-80) |

---

## 17. Test vectors

All frames below have a zero byte sum unless marked. "Real" means taken from a capture; "built" means generated
with `analysis/proto` and verified there.

### 17.1 Frames a badge accepts

Receiver: badge `0x0123`, con started, alive, awake, unless stated.

| # | Frame | Decode | Expected effect | Origin |
|---|---|---|---|---|
| 1 | `53 6D 61 73 68 3F 01 00 01 B9 0A` | type `00`, status `01`, id `0x01B9` | seen bit of `0x01B9` (data index 87, bit 1) | real (capture: raw0.txt:56) |
| 2 | `53 6D 61 73 68 3F 01 00 02 FE C4` | type `00`, status `01`, id `0x02FE` | pre-con receiver: con starts, seen bit of `0x02FE` (data index 127, bit 6). Dead receiver: revived | real (capture: raw0.txt:38); (irblaster:343-365) |
| 3 | `53 6D 61 73 68 3F 03 00 02 89 37` | type `00`, status `03`, id `0x0289` | seen bit; pink eye with sick_from `0x0289` if never had it; food = 255 - poop; ate + 1 | real (capture: badge_notes.txt:63) |
| 4 | `53 6D 61 73 68 3F 00 00 02 C1 02` | type `00`, id `0x02C1` | seen bit; cured flag if pink eye set | real (capture: badge_notes.txt:67) |
| 5 | `53 6D 61 73 68 3F 00 00 02 A3 20` | type `00`, id `0x02A3` | seen bit; poop = 0; pooped + 1 | real (capture: raw0.txt:98) |
| 6 | `53 6D 61 73 68 3F 00 00 02 3F 84` | type `00`, id `0x023F` | seen bit; egg with egg_from `0x023F` if none | real (capture: bee.txt); (test:53-55) |
| 7 | `53 6D 61 73 68 3F 00 00 02 40 83` | type `00`, id `0x0240` | seen bit. Dead receiver: revived; quest token if quest started and not done | built; (test:57-59) |
| 8 | `53 6D 61 73 68 3F 00 01 02 FF C3` | type `01` from `0x02FF` | seen bit of `0x02FF`; type `02` reply | real (capture: badge_notes.txt:17) |
| 9 | `53 6D 61 73 68 3F 00 05 02 FF 00 05 BA` | type `05`, Hyr0n id `0x0005` | Hyr0n id stored; seen bit of `0x02FF` | real (capture: cyphercon.ir:14) |
| 10 | `53 6D 61 73 68 3F 00 00 00 05 C0` | type `00`, id `0x0005` | after #9: Hyr0n animation; a dead receiver is revived | real (capture: cyphercon.ir:98) |
| 11 | `53 6D 61 73 68 3F 00 06 02 FF 01 23 9A` | type `06`, target `0x0123` | quest-started flag | built |
| 12 | `53 6D 61 73 68 3F 00 07 02 FF 01 23 10 89` | type `07`, target `0x0123`, amount 16 | with food 255: food 239; reply `53 6D 61 73 68 3F 01 08 01 23 10 88` | built |
| 13 | `53 6D 61 73 68 3F 00 07 02 E0 01 23 10 A8` | type `07` from `0x02E0` | same as #12 (D2) | built |
| 14 | `53 6D 61 73 68 3F 00 09 02 FF 01 23 02 00 95` | type `09`, target `0x0123`, egg from `0x0200` | if egg flag set and egg_from `0x0200`: egg cleared, egg_from `0x02FF` | built |
| 15 | `53 6D 61 73 68 3F 00 0A 02 FF 01 23 96` | type `0A`, target `0x0123` | uber flag set. Delivered a second time: the badge hangs (D1) | built |
| 16 | `53 6D 61 73 68 3F 00 0B 02 FF 01 23 95` | type `0B`, target `0x0123` | quest-done flag if quest_id is `0x02xx` with a non-zero low byte | built |
| 17 | `53 6D 61 73 68 3F 00 0C 00 06 B3` | type `0C`, id `0x0006` | animation; seen bit of `0x0006` | real (capture: cyphercon.ir:104) |
| 18 | `53 6D 61 73 68 3F 00 DE AD BE EF 29 D6 A2 EC` | reset | section 5.14 | real (capture: reset to default:1) |
| 19 | `53 6D 61 73 68 3F 01 DE AD BE EF 29 D6 A2 EB` | reset with status `01` | same as #18; the con is not started | built |
| 20 | `53 6D 61 73 68 3F 01 DE 00 05 00 00 00 00 E1` | type `DE`, in-range id, wrong data | no wipe; seen bit of `0x0005` | built |
| 21 | `53 6D 61 73 68 3F 00 01 00 12 B2` | type `01` from `0x0012` | seen bit of `0x0012`; no dump | real (capture: cyphercon.ir:86) |

### 17.2 Frames a badge drops

| # | Bytes | Reason | Origin |
|---|---|---|---|
| 1 | `53 6D 61 73 68 3F 00 01 02 FF C4` | checksum (sum is 1) | built |
| 2 | `53 6D 61 73 68 3F 01 00 03 00 C1` | sender idH is 3 (range check) | built |
| 3 | `53 6D 61 73 68 3F 01 00 01 23 A0` sent to badge `0x0123` | own id | built |
| 4 | `53 6D 61 73 68 3F 01 02 ...` | type `02`: parser reset at the type byte | built |
| 5 | `53 53 6D 61 73 68 3F 00 01 02 FF C3` | the second `53` resets the parser and is not re-tested | built |
| 6 | `53 6D 61 73 68 3F 41 01 01 B9 0E` | checksum (sum is `0x45`); a noisy recording | real (capture: raw0.txt:62) |
| 7 | `53 6D 61 73 68 3F 03 00 02 B7 0A` | checksum (sum is 1); hand-edited id | real (capture: badge_notes.txt:15) |

### 17.3 A real dump

(capture: zapp_reset_state.txt:12-156), record C046. Badge `0x021B` after a reset frame and one con-start frame from
`0x02FE`.

Precondition: the low byte of count was between 50 and 254 before the reset. The same badge has popcount 87 in
record C033, and a count of 87 reproduces the flags, status byte and sick_from of this dump
(`analysis/proto/badge.py`). The reset left count unchanged (asm:776-795); the `0x02FE` frame made it 88, low byte
above 50, so step 11 of section 6 set pink eye with sick_from = own id (asm:1355-1391). With a count low byte below
50 before the reset the same two frames give flags `01`, status `01`, sick_from `0000`.

```
53 6D 61 73 68 3F 03 02 02 1B 03 00 00 02 1B 00
00 00 00 00 00 00 A0 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 40 FF 00 01 01 E0 A1
21
```

| Field | Value |
|---|---|
| status byte | `03`: con started, sick |
| own id | `0x021B` |
| flags | `03`: con started, pink eye |
| spent | 0 |
| sick_from | `0x021B`, the own id |
| sleep_time | 160 s; all other counters 0 |
| seen bitmap | one bit: frame offset 137 is `40`, id `0x02FE`. The own bit is absent |
| food, poop | 255, 0 |
| mode byte, ctrl byte | `01` asleep, `01` |
| once | `0xE0A1` |
| checksum | `21` |
| credits (server) | 1 - 0 = 1 |

Other real dumps with valid checksums are records C029, C033, C039, C041 to C044 and C051 in `captures.json`.
Expected values: C029 popcount 85, spent 75, credits 10, once `0x7B9D`; C033 popcount 87, spent 75, credits 12, once
`0x9BEA`; C039 popcount 760, spent 732, credits 28, once `0x5835`; C041 popcount 768, spent 732, credits 36, once
`0xD092`.

### 17.4 Spend handshake

Real exchanges. Each row decrypts under the live key of the badge id.

| Badge | Key | Type `03` frame | Type `03` plaintext | Type `04` frame | Type `04` plaintext | Origin |
|---|---|---|---|---|---|---|
| `0x020D` | `e92fd2287edca7e2b18c` | `53 6D 61 73 68 3F 00 03 02 FF 82 36 28 97 D7 BB D2 AC 86 CF E5` | `02 0D 99 44 00 02 5B CE FC ED` | `53 6D 61 73 68 3F 01 04 02 0D 63 4F D3 9B F7 8F D7 42 FC 8E 68` | `02 0D 5B CE FC 00 02 50 2E 4C` | (capture: decoded_credit_spent:15, 35) |
| `0x0282` | `ad5851a5f0f05e0876f3` | `53 6D 61 73 68 3F 00 03 02 FF 99 DF 15 10 A9 D1 49 AE 6E FF 46` | `02 82 D7 62 00 4B 60 96 FA 08` | `53 6D 61 73 68 3F 01 04 02 82 6D D6 D2 81 C5 B0 1A 90 89 3B C3` | `02 82 60 96 FA 00 4B E7 E3 77` | (capture: maybe_debit.txt) |
| `0x01B5` | `bcef2dd267562918292c` | `53 6D 61 73 68 3F 00 03 02 FF 75 8F 47 7D D5 94 82 A8 C5 BB E6` | `01 B5 6C A3 00 01 B2 81 B5 52` | `53 6D 61 73 68 3F 03 04 01 B5 76 46 00 19 67 3A 17 04 F8 75 0A` | `01 B5 B2 81 B5 00 01 5E EF 14` | (capture: go_drand48_oracle_scan/example.txt:2-3) |

In each pair: both plaintexts sum to zero; the vendo once is echoed; the credit bytes are echoed; byte 7 of the
confirm differs from the request's once high byte and byte 8 from its low byte. The third type `04` frame has frame
checksum `0x0A` (D16 case b).

Expected badge state for the first row, from section 10.3: once before `0x9944`; after the accepted request the once
is `0x00BB` and spent is 2 higher.

Built exchange for the firmware default key `0102030405f0e0d0c0a0`, badge `0x0123`, once `0x0000` (no dump since
power-up), cost 1, vendo once `11 22 33`. The rows "server to controller" and "controller reply" hold only for a
server whose key file contains the line `291,0102030405f0e0d0c0a0`. The published key file gives id 291 (`0x0123`)
the key `297e3d00e91c79b15684` (keys:404); a server loaded with it sends the ciphertext of the second table and
rejects the confirm of this one at the checksum test (srv:550).

| Item | Bytes |
|---|---|
| request plaintext | `01 23 00 00 00 01 11 22 33 75` |
| request ciphertext | `5A 0B E9 CE 17 18 45 A3 D3 99` |
| server to controller | `56 65 6E 64 6F 05 0B 03 5A 0B E9 CE 17 18 45 A3 D3 99 0D 0A` |
| type `03` frame | `53 6D 61 73 68 3F 00 03 02 FF 5A 0B E9 CE 17 18 45 A3 D3 99 22` |
| confirm plaintext, with n0 n1 = `AA 55` | `01 23 11 22 33 00 01 AA 55 76` |
| confirm ciphertext | `F5 D5 6B 53 9C FB E2 2A EB D4` |
| type `04` frame (status `01`) | `53 6D 61 73 68 3F 01 04 01 23 F5 D5 6B 53 9C FB E2 2A EB D4 B2` |
| controller reply to `06 00` (30 bytes) | `15 53 6D 61 73 68 3F 01 04 01 23 F5 D5 6B 53 9C FB E2 2A EB D4 B2 0D 0A 44 6F 6E 65 0D 0A` |
| badge state after | spent + 1; once `0x00FF` |

The same exchange under the live key of id 291, `297e3d00e91c79b15684` (keys:404), computed with
`analysis/proto/speck.py` (encrypt, decrypt and the byte-wise Perl port agree):

| Item | Bytes |
|---|---|
| request plaintext | `01 23 00 00 00 01 11 22 33 75` |
| request ciphertext | `32 6F B7 EB DB D6 81 0C 88 D6` |
| server to controller | `56 65 6E 64 6F 05 0B 03 32 6F B7 EB DB D6 81 0C 88 D6 0D 0A` |
| type `03` frame | `53 6D 61 73 68 3F 00 03 02 FF 32 6F B7 EB DB D6 81 0C 88 D6 E2` |
| confirm plaintext, with n0 n1 = `AA 55` | `01 23 11 22 33 00 01 AA 55 76` |
| confirm ciphertext | `FF 7E 52 03 A6 08 02 B3 AC B3` |
| type `04` frame (status `01`) | `53 6D 61 73 68 3F 01 04 01 23 FF 7E 52 03 A6 08 02 B3 AC B3 08` |
| controller reply to `06 00` (30 bytes) | `15 53 6D 61 73 68 3F 01 04 01 23 FF 7E 52 03 A6 08 02 B3 AC B3 08 0D 0A 44 6F 6E 65 0D 0A` |
| badge state after | spent + 1; once `0x00FF` |

A real badge chooses n0 and n1 itself (section 10.5); `AA 55` is a stand-in that satisfies the server's rule.

Credit-check cases for section 10.3, with a correct key, id, once and checksum:

| count | spent | requested | Result |
|---|---|---|---|
| 10 | 3 | 2 | accepted; spent 5 |
| 10 | 3 | 7 | accepted; spent 10 |
| 10 | 3 | 8 | silent |
| 10 | 10 | 0 | accepted; spent 10; once still changes |
| 5 | 6 | 0 | silent (count below spent) |
| 300 | 0 | 300 | accepted; spent 300 |
| 65535 | 0 | 65535 | accepted; spent 65535 |

### 17.5 Controller exchanges

| Direction | Bytes | Meaning |
|---|---|---|
| server to controller | `56 65 6E 64 6F 03 00 0D 0A` | status |
| controller to server | `02 44 6F 6E 65 0D 0A` | status `02`: badge present |
| server to controller | `56 65 6E 64 6F 04 00 0D 0A` | read keys |
| controller to server | `03 04 02 14 0D 0A 44 6F 6E 65 0D 0A` | three keys: `4`, `2`, `Z` |
| server to controller | `56 65 6E 64 6F 05 01 01 0D 0A` | IR send: dump request |
| controller to server | `44 6F 6E 65 0D 0A` | `Done` |
| server to controller | `56 65 6E 64 6F 06 00 0D 0A` | IR receive |
| controller to server | `91` + 145 frame bytes + `0D 0A 44 6F 6E 65 0D 0A` | dump reply, 154 bytes |
| server to controller | `56 65 6E 64 6F 02 02 01 04 0D 0A` | dispense row 1, column 4 (item 1) |
| server to controller | `56 65 6E 64 6F 01 05 3D 4F 77 3D 20 0D 0A` | display "dEAd" with the "exact change" LED (vtest:40) |

The request bytes are fixed by server code. The controller replies shown are the forms the server's checks accept
(section 13.2).

### 17.6 Key generation

See the table in section 12.2. Additional check: seed 0, key index 0 gives `2bbf18dd93c8b05edebd`.

### 17.7 LFSR

| Own id | Seed | After 8 clocks | After 16 clocks |
|---|---|---|---|
| `0x0123` | `0x01230133` | `0x79012301` | `0x0B790123` |
| `0x0000` | `0x00000010` | - | `0x00140000` |
| `0x020D` | `0x020D021D` | - | - |

### 17.8 Server arithmetic

| Input | Result | Source |
|---|---|---|
| `sprintf("%04X", 37)` | `0025`: credit bytes `00 25` | (srv:436-437) |
| `sprintf("%04X", 65536)` | `10000`: credit bytes `10 00` | (srv:436-437) |
| 30-byte confirm reply, idL `0x0A` | 30 bytes after the header strip (nothing removed), 21 after the trailer strip | (srv:528-529) |
| 30-byte confirm reply, idL `0x0B` | 19 bytes after the header strip, 10 after the trailer strip | (srv:528-529) |
| dump with popcount 768 and spent 732 | credits 36 | (srv:924-935) |
| dump with popcount 0 and spent 65535 | credits -65535 | (srv:924-935) |

