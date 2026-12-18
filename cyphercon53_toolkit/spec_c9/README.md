# spec_c9/: the Cyphercon 9 (2026) badge IR protocol, machine-readable

The Cyphercon 9 badge (Raspberry Pi Pico, MicroPython, "pager" firmware by tymkrs) sends pages and broadcasts to
other badges over infrared. This folder is meant to be enough to write a compatible implementation in any language
(another badge, a PC tool, a sniffer) without reading the firmware. The firmware it describes is one file:

| Item | Value |
|---|---|
| File | `../portable/c9/stock_backup_e66480454f256632/main.py` (backup of a real badge, MicroPython 1.27.0) |
| Size, sha256 | 83112 bytes, `2045be0ba96cc6cb029fed3ee9144df5fcb477ff2a50310eab2014ebdb2075a9` |
| Public copy | `SomewhatParticular/cyphercon2026` `base-badge/main.py`, byte-identical (git blob `9ced912030cb0c68e1b0589b21f9f59057c63d5c` for both) |
| Patched fork | `NathanFrasier/pager`: its README describes two remote crashes. Event 5/7 (`TypeError`) is reproduced by rx-036 to rx-039. Out-of-range sender id: the out-of-range writes are reproduced by rx-049/rx-050, but the crash it reports is not (it depends on the flash file system; the in-memory one here has no limit). The fork fixes only those two (diff: `main.py:804, 807, 1263`); the short-body crashes rx-046, rx-047, rx-063 and the `social_memory` growth of rx-049 are still present in it (generator run on the fork's `main.py`) |
| Hardware badge now runs | **the patched fork, not stock**: since 2026-12-17 the project's Cyphercon 9 badge (an engineering spare) runs `NathanFrasier/pager` `main.py`, sha256 `0fb0c2616a790a2cf74c19013d39858e995c714279e98f351ec806ffd77e21c9` (commits `af096616d8` "Patch badge_bricking buffer overwrite" and `13cb624cc1` "Patch crashing commands"). Differences from stock: `handle_command()` and `handle_chat()` take no argument (fork `main.py:804, 807`, matching the stock callers at `main.py:783, 785`), so events 5 and 7 are ignored instead of raising `TypeError`; `write_alias_memory()` writes only when `remote_index <= 700` (fork `main.py:1263`); a trailing newline. Everything else, and every vector here, is the stock file above. Hardware observations made from that date on are of the patched firmware. Evidence: `../hw/runs/2026-12-17_c9_enospc_fix.txt`; why it was needed: `messages.yaml` defect D8 |

## 1. Index

| File | Specifies | Needed by |
|---|---|---|
| `network.yaml` | physical IR layer and network driver: pins, UART, PIO 38 kHz carrier, receive path and buffers, packet layout in memory and on the wire, checksum, transmission order, how a receiver finds, validates and accepts a packet, addressing (ids, broadcast, self echo), relay and retransmission queues, timing, receiver failure modes | `link`, `packet_codec`, `receiver` levels; sniffers, PC tools |
| `messages.yaml` | every event type the stock firmware sends or handles (page, announce, broadcast, origin broadcast, command, chat, echo, other ids): body layout, receiver checks and actions, relays, the user actions that send them; formats of the flash files (`serial`, `social_memory`, `alias_memory`, `inbox_memory`) and the in-RAM relay queue; known defects | `full_badge` level; badge emulators |
| `vectors/c9_vectors.json` | test vectors computed by **running the stock firmware's own code** (section 4): the link parameters the firmware configures, 46 encoded packets, 7 firmware transmit paths (with their inputs as actions), 67 receive cases (with machine-readable `prep` actions) with accept/reject, decoded fields, handler calls, state changes, relays and crashes | every conformance level |
| `README.md` | this file: index, conventions, conformance levels, privacy, relation to the 2022 link | everyone |

Each YAML file's own `scope` key is authoritative for what it covers; a YAML file added later belongs in this
table. Where a YAML rule and a vector disagree, the vector is what the firmware does (it was produced by the
firmware's code) and the YAML rule is the bug. `network.yaml` also carries a few hand-computed examples under
`frame.test_vectors`; `vectors/c9_vectors.json` is the normative set.

## 2. Conventions shared by all files

| Item | Rule |
|---|---|
| Format | YAML. Every file must load: `ruby -ryaml -e 'YAML.load_file(ARGV[0]); puts "ok"' FILE` prints `ok` |
| Top-level keys | `spec` (file name), `version: "1.0"`, `scope` (one paragraph), `conventions`, then the content sections, and `open_questions` where there are gaps |
| Byte strings | lowercase hex, no separators, quoted. A **wire** string lists bytes in transmit order, first byte sent on the left. A **buffer** string (`tx_buffer_hex`) lists the firmware's `tx_buffer` in index order. They are reverses of each other (section 3) |
| Multi-byte fields | big-endian in `tx_buffer`, therefore **little-endian on the wire** (low byte sent first). Say which view a rule uses |
| Ids | 16-bit unsigned integers (0..65535). Serial ranges by badge type: 0 ghost, 1..25 founder, 26..100 extreme, 101..110 lifetime, 111..220 speaker, 221..660 general, 661..675 vendor, anything else type 0 (`main.py:1139-1171`) |
| Pseudo-code | YAML literal block scalars (`|`), Python-like, integer arithmetic, every truncation written out |
| Provenance | every rule carries `source:` and `status:`. Source tags: `main.py:N` the stock firmware above, line N; `pager:README` the `NathanFrasier/pager` README; `HARDWARE.md S`, `../spec/link.yaml#key` for the 2022 bench and link |
| Status values | `source`: read from or computed by executing the firmware. `measured`: seen on real hardware (HARDWARE.md, the backup's MANIFEST). `assumed`: not evidenced |
| Precedence | measured > source > assumed |
| Gaps | listed under `open_questions` in the file concerned; never filled by guessing |
| Privacy | see section 6 |

Terms (one meaning each): **serial** a badge's own id (from its `serial` file); **to_index / from_index** the
destination and sender ids in a packet; **page** event 3 to a non-zero id; **broadcast** event 3 to id 0 (origin)
or event 4 (relayed); **announce** the idle red-button transmission, event 3 from the badge to its own serial with
text all `00`, sent at once and never queued (`main.py:1627-1629`; also called beacon); **relay** re-transmission by
a badge that is neither sender nor destination; it carries the relaying badge's **stored** alias for `from_index`,
not the alias it received (`main.py:1963-1965`, vectors rx-015, rx-061); **queue 0 / 1** the badge's 4-slot queues
of own and relayed packets; **echo** a packet whose `from_index` is the receiver's own serial.

## 3. The packet in one paragraph (details belong to the topic YAML files)

`write_packet` (`main.py:1027`) fills `tx_buffer[0:15+n]` as `16161616` sync, a 4-byte checksum, body length
(2), event id (1), from_index (2), to_index (2), body (n), multi-byte fields big-endian; the checksum is the
plain integer sum of `tx_buffer[8:15+n]` (length, event, ids, body) (`main.py:1080`). `tx` (`main.py:690`) then
sends the buffer **from its last byte down to byte 0**, one `uart0.write` + `uart0.flush` per byte. So on the
wire: body reversed, to_index low/high, from_index low/high, event, length low/high, checksum least significant
byte first, then `16 16 16 16`. The receiver (`main.py:707-1003`) is anchored on the end. Once per main-loop pass
(`main.py:2101`), if the UART had new bytes, it copies all of them into a 48-byte ring buffer (`rx_buffer`, starts
zeroed, older bytes overwritten) and then looks only at the position of the last byte: it checks that the last four
bytes received are `16`, rejects a body length above 32, compares the checksum, then compares the last 47 bytes
received with `tx_buffer[0:47]` (in reverse order) and **zeroes `tx_buffer[0:47]` whatever the result**; a match
drops the packet as the badge's own transmission (`tx_buffer_match`, `main.py:724-742`). Otherwise `handle` runs:
a packet whose `from_index` equals the receiver's serial goes to `handle_echo` for every event id (`main.py:771-774`),
the rest are dispatched on the event id (`main.py:775-785`). Example, `tx-013` (event 3, to 0x0100, from 0x0200,
empty body): wire `000100020300000600000016161616`.

The checksum is a plain 32-bit sum, so the measured receive error (`00` read as `80`, which only adds) is always
caught when it hits the summed bytes only; the same error in a checksum byte can cancel it (rx-058/059: accepted
with a corrupted body).

## 4. `vectors/c9_vectors.json`

Generated, never edited: `python3 tools/gen_c9_vectors.py` (from `analysis/`). The generator checks the
firmware's sha256, executes every top-level statement of `main.py` except the final `init()` call and the
`while True` main loop, with minimal stand-ins (`machine` pins/SPI as no-ops and a recording UART, `rp2` that
records the PIO and state-machine setup, `utime.sleep` that only counts, an in-memory file system for `open`),
then calls the firmware's own `init()`, `write_packet()`, `tx()`, `network_step()`, `queue_step()`,
`handle_sw_0_i()` and so on. It does not reimplement any algorithm: every wire byte, checksum, decoded field and
accept/reject decision is the firmware's. One CPython-only change is applied and recorded in the file
(`firmware.cpython_compat_transform`): `global` statements are hoisted to the top of each function, because
CPython rejects a `global` statement after the name was used: `main.py:1634` (`handle_sw_0_i`, `serial` used at
1629) and `main.py:1793` (`alias_animate`, `alias_cpos` used at 1789-1791); the meaning is unchanged. The simulated
`serial` file is 2 bytes (the firmware reads only the first 2, `main.py:1152`; the backed-up one is 18 bytes per
MANIFEST.txt). Two runs give a byte-identical file. Status of every value: `source` (computed, not measured on a
badge). `exception.message` is CPython's wording; only `exception.type` and `exception.raised_at` are normative
(MicroPython words the missing-argument `TypeError` differently). The in-memory files keep every write at once,
including writes made before an exception skipped `f.close()` (rx-047): whether such a write reaches flash on the
badge is an open question.

| Key | Contents |
|---|---|
| `firmware` | path, sha256, size, skipped statements, the stand-ins, the CPython transform |
| `conventions` | hex, wire vs buffer order, delivery modes, receiver badge used, which `exception` fields are normative, the zeroed receive history |
| `link` | the UART0 constructor as the firmware calls it (3000 baud, TX GP16, RX GP17), the carrier state machine (152000 Hz, set pin GP18, jmp pin GP16), the `asm_pio` arguments (`rp2.PIO.OUT_LOW`, `rp2.PIO.SHIFT_LEFT`), the carrier PIO program as traced, derived 38000 Hz / 2 of 4 clocks high, the one-write-plus-flush-per-byte transmit pattern, and that boot transmits nothing |
| `tx_vectors` (46) | `write_packet` + `tx` for events 3 and 4 (the only ones the stock firmware sends) and for 0, 5, 6, 7, 255 (built with its encoder; nothing in the firmware sends them), id byte-order checks, ids 0/1/675/65535, a body containing the sync word, a 0x00 text, body lengths 0..32 (sweep) and 33 (15 + 33 = 48 bytes fills `tx_buffer` exactly; receivers reject it). Each: inputs, `checksum`, `tx_buffer_hex`, `wire_hex`, `wire_is_tx_buffer_reversed`, number of UART writes and flushes, and `decoded_by_firmware_receiver` (the firmware's own getters run on the wire bytes) |
| `tx_flows` (7) | higher-level transmit paths: `tx_page` to a badge (event 3) and to 0 (sent as **event 4**), `tx_broadcast`, the red button in idle mode (page to self from self, text all `00`), compose + red then `queue_step` (event 3), compose to contact 0 (queued as event 3, sent as event 4; any badge type can do this, contact 0 is labelled BROADCAST only on types 1 and 2, `main.py:2073-2078`), periodic re-sending of an own queued page. Inputs: `sender_serial`, `sender_alias` and `sender_alias_hex` (as stored, section 4.1), `actions` (every input: function arguments, alias, text, `to_index`/contact, mode and button actions, `queue_pointer`, number of `queue_step` calls; section 4.1) and `queue_step_calls` (total). Outputs: each action's `transmits_wire_hex`, `packets_wire_hex` (all of them in order), `decoded_by_firmware_receiver` |
| `rx_vectors` (67) | byte streams fed to `network_step()` on a badge with serial 300 (after the vector's `prep` actions, if any; `prep_note` says the same in prose), in `batch` delivery (all bytes waiting before one call) and/or `bytewise` delivery (a call after every byte). Each: `stream_hex`, `syncword_hits` (per sync-word sighting: checksum-and-length result, own-transmission match, `verdict` = `handled`, `rejected` or `dropped_own_transmission`), `syncword_misses`, `handled` (decoded event, ids, length, body), `handler_calls`, `exception` (type, message, `main.py` line) and `badge_stops`, `blocking_sleep_s` (vibrator/LED delays), `state_after` (inbox slots, inbox_last, social and alias memory written, both queues, file sizes, tx_buffer cleared, last activity icon), `firmware_log` (the firmware's own `network:` debug lines), and for relayable packets `relay_after_4_queue_steps_wire_hex` with the relay decoded |
| `privacy` | statement that only synthetic data was used |
| `function_lines` | every firmware function and its `main.py` line |

Cases covered by `rx_vectors`: page to the receiver; page to another badge (accepted, not delivered, relayed);
origin broadcast from a founder, an extreme and a general badge (inbox only for types 1 and 2, relay for all, relay
sent as event 4); event 4 with a non-zero to_index; sender id 0 ("ghosts are not real"); bad checksum (checksum
byte, body byte, the measured `00`->`80` receive error); too long (33-byte body with a correct checksum; length
field `ffff`); garbage before the packet (accepted); garbage after the sync word in the same batch (missed in
batch delivery); two packets in one batch (only the last one seen); truncated; four sync bytes alone (accepted as
an empty event 0); events 5 and 7 (`TypeError`, badge stops); events 0, 1, 2, 6, 8, 255 (accepted, ignored);
short bodies (`IndexError` in alias or inbox write; a 4-byte text shrinking the relay queue); sender 65535 and 676
(memory files written past their end); duplicate page (inbox duplicate check); duplicate relay (count increments,
stale at 4); own transmission heard back (dropped); own page relayed back (`handle_echo`, own queue count +1); a
body containing `16161616` (bytewise delivery sights a false sync word inside the body first). Added in review
(rx-058 to rx-066): two `00`->`80` errors that cancel in the checksum (accepted, corrupted body); event 5 from the
receiver's own serial (echo check first, no crash); event 4 from a known sender with a new alias (alias not updated,
relay carries the stored alias); event 4 with a 0-byte body from a known sender (no crash, relay queue shrinks to
160 bytes) and from an unknown sender (`IndexError`, badge stops); an announce heard by another badge (alias noted,
relayed as event 3 to the announcer's id); a fifth different relayable packet (oldest queue-1 entry dropped); the
badge's own relay heard back after `tx_buffer` was cleared (not recognised, counted as an echo: count +1).
rx-067: a full-length relayable page after a short-text shrink (queue 160 -> 176 bytes again, shift kept; see
`messages.yaml#relay_queue.fifo_move`).

What the vectors imply for the network as a whole (all `source`): the destination of a page puts it in its inbox
and does not relay it (`main.py:822-825`), so an own queued page's count rises only when some *other* badge relays
it back (`handle_echo`, `main.py:787-802`); with nobody else in range the sender keeps re-sending it until four newer
own entries push it out of queue 0 (`main.py:1984-1992`), and every repeat is dropped by the destination's inbox
duplicate check (rx-051). The badge's own transmissions heard straight back are dropped only while `tx_buffer` still
holds them; any other valid packet received in between zeroes it (rx-055, rx-066).

### 4.1 Field rules (also in the vector file's own `conventions`)

**Receiver set-up** (`conventions.receiver`). Serial 300 (type 5): `serial` file `012c`; `social_memory` 676,
`inbox_memory` 705 and `alias_memory` 10816 bytes of `00` from the firmware's `create_empty_*`; then
`alias_memory[300]` = `text_to_array("TEST ALIAS 0")`, i.e. the ASCII text **padded with `20` (space)** to 16 bytes:
`5445535420414c494153203020202020` (`main.py:548-560`); then `init()` writes `alias_memory[0]` =
`text_to_array("/dev/null")` = `2f6465762f6e756c6c20202020202020` (`main.py:2077`; `BROADCAST` on types 1 and 2).
`social_memory[300]` stays `00`. Sender aliases in streams (`TEST ALIAS n`) are padded with `20` the same way; message
texts (`TEST MSG n`) are padded with `00` (compose starts from `bytearray(16)`). `tx_flows` boot the same way with
their own `sender_serial` and `sender_alias`.

**Actions** (`conventions.prep_actions`): `rx_vectors[*].prep` (null or a list) runs on the freshly booted receiver
before the stream; `tx_flows[*].actions` uses the same vocabulary. Each action carries `transmits_wire_hex`, the
packets transmitted during it (an output to check). After `prep`, the handler-call record, syncword counts,
`blocking_sleep_s`, `firmware_log` and the transmit record start empty; all other state (files, queues,
`queue_pointer`, `tx_buffer`, `rx_buffer` and its position, `idle_scroll`) carries over.

| Action | Meaning |
|---|---|
| `{action: receive, delivery, stream_hex}` | feed the bytes as a vector's stream (`batch`: one `network_step()`; `bytewise`: one per byte); never raises in a prep |
| `{action: set, variable, value}` | assign a firmware global directly (no `mode_init`); `value` is an integer or `{hex: ...}`. Used: `mode` (0 idle, 4 compose II), `compose_contact`, `compose_text` (16 bytes), `queue_pointer` |
| `{action: red_button, function: handle_sw_0_i}` | red button released (`main.py:1626`). Mode 0: announce, sent at once. Mode 4: `add_queue_entry(0, 0, 3, compose_contact, serial, compose_text)`, nothing sent, back to mode 0 |
| `{action: queue_step, calls: n}` | `queue_step()` n times (`main.py:1948`) |
| `{action: call, function: tx_page or tx_broadcast, args: {to_index, from_index, alias_hex, text_hex}}` | call the firmware function with these arguments |

**`network_step_calls`**: `network_step()` calls actually made: 1 for `batch`; for `bytewise` one per byte up to and
including the call that raised, none after an exception. Every exception in the current vectors happens on the
stream's last byte, so it equals `stream_length` for every `bytewise` vector.

**`syncword_misses`**: calls in which `rx()` read new bytes and `check_syncword()` returned false.
`syncword_misses + len(syncword_hits) == network_step_calls` in every vector (a call with no new byte checks
nothing; none occurs here).

**`syncword_hits[*].matches_own_tx_buffer`**: present only when `checksum_and_length` is true, because
`tx_buffer_match()` runs only after the sync, length and checksum checks pass (`main.py:709-714`). A rejected hit has
no such key and does **not** zero `tx_buffer`.

**`handler_calls`**: in call order, every call to `handle_echo`, `handle_page`, `handle_broadcast`, `handle_command`,
`handle_chat`, `note_alias`, `inbox_add_entry`, `relay_add_entry`, `increment_queue_count` made while the stream is
processed (not during `prep`, not during the relay `queue_step` run). A call is listed when made, before its body:
so `handle_command`/`handle_chat` are listed although the call raises at argument binding, `note_alias` is listed for
`from_index` 0, `inbox_add_entry` for a page the duplicate check then drops, and `increment_queue_count` from both
`relay_add_entry` and `handle_echo`. Not listed: `handle` (its arguments are `handled`), `check_syncword`,
`check_checksum`, `tx_buffer_match` (they are `syncword_hits`), and every other function (file drivers,
`match_queue_entry`, `add_queue_entry`, `fifo_queue`, `write_queue_entry`, `led_pulse`, `ring`, ...).

**`state_after`** (after the stream and any exception, before the relay run):

| Key | Rule |
|---|---|
| `inbox` | every `inbox_memory` slot 0..31 whose `unread` byte (offset `slot*22`) is non-zero, in slot order: `{slot, unread, event_id, from_index, to_index, text}`; slots with `unread` 0 are omitted even if other bytes are set |
| `inbox_last` | byte 704 of `inbox_memory` (0 on a fresh file) |
| `social_memory_ones` | every offset of `social_memory` whose byte is non-zero (the firmware only writes `01`), ascending, over the file's whole current length (ids past 675 appear when it grew) |
| `aliases_written` | for exactly the ids in `social_memory_ones`: decimal id -> the 16 bytes `read_alias_memory(id)` returns (bytes past the end read as `00`). Records of other ids are not listed: never the receiver's own alias, never record 0 |
| `queue0_own`, `queue1_relay` | queue 0 (bytes 0..87) and queue 1 (88 + slot*22), slots 0..3 in order. A slot whose 22 bytes are all `00` is omitted; otherwise `{slot, count, event_id, to_index, from_index, text, stale = count >= 4}`. If `offset + 22 > queue_bytearray_length` the slot is listed as `{slot, note: "slot no longer complete: queue bytearray is N bytes"}` with no fields |
| `queue_bytearray_length` | `len(queue)`: 176 at boot, smaller after a short text was written (defect D4) |
| `file_sizes` | current lengths of `alias_memory`, `inbox_memory`, `social_memory` (not `serial`) |
| `tx_buffer_all_zero` | all **48** bytes of `tx_buffer` are `00`. `tx_buffer_match()` zeroes bytes 0..46 only; byte 47 is written only by a 33-byte body, which nothing builds and no rx vector sends, so a 47-byte check gives the same results |
| `idle_scroll_15` | `idle_scroll[15]`: **0 after boot** (`idle_scroll = bytearray(16)`, `main.py:1733`; `init()` does not touch it); `tx()` sets 5 (`main.py:692`), `handle()` sets 6 (`main.py:770`). The generator never runs the main loop, so `idle_animate()` (`main.py:1752`, which resets it to 0 each idle pass) never runs: the value is the last write, and a prep's write carries over (rx-054: 5) |

**`firmware_log`**: non-normative, never compared. The lines the firmware printed (`DEBUG = True`) while the stream
was processed, keeping only those starting with `network:` or `ghosts`; buffer dumps and queue read/write debug lines
are dropped; lines printed during `prep` are not included.

## 5. Conformance levels

Each vector lists in `levels` the levels that must reproduce it. A level includes the ones above it in this table.

| Level | For | Must do | Must pass |
|---|---|---|---|
| `link` | anything that touches IR | transmit and receive 3000 baud 8N1, least significant bit first; carrier near 38 kHz on while the UART line is low (start bit and 0 bits) and off while it is high (idle, 1 bits, stop bit); receiver output low = carrier | the `link` object: same baud, framing and carrier rule; a stock badge must accept `tx-001`'s `wire_hex` sent by the implementation (hardware test, no vector can show it) |
| `packet_codec` | PC tools, sniffers, encoders | build the wire bytes from (event id, to_index, from_index, body) and parse them back; checksum as a plain sum written as 4 bytes | all 46 `tx_vectors`: `wire_hex` byte for byte from the inputs, `checksum`, and `decoded_by_firmware_receiver` from `wire_hex` (including `check_checksum: false` for the 33-byte body of `tx-046`); the decoded packets of all 7 `tx_flows` |
| `receiver` | sniffers, anything that listens | find packets in a byte stream by their trailing sync word; apply the length and checksum checks in the firmware's order; treat bytes before the start of the stream as `00` (the firmware's 48-byte ring starts zeroed: rx-035 depends on it) | all 67 `rx_vectors`: `syncword_hits[*].checksum_and_length` and `handled` (event, ids, length, body). A sniffer should check after every byte and therefore reproduce the `bytewise` results; reproducing `batch` results (packets lost when more bytes follow in the same batch) is only needed to emulate the stock badge's timing. `matches_own_tx_buffer` applies only to a transmitting badge. A sniffer passes rx-058/059 by accepting the corrupted packet, as the badge does; it may flag it only by means outside this protocol |
| `full_badge` | a badge or emulator that interoperates with stock badges | everything the stock badge does on receive and transmit: echo drop, dispatch by event id, alias and social memory, inbox with duplicate check, relay queue with counts and staleness, own queue and echo counting, `tx_page` choosing event 4 for id 0, the idle red-button announce | all 54 `rx_vectors` tagged `full_badge` (`handler_calls`, `state_after`, relays) and all 7 `tx_flows`. An emulator **of the stock firmware** must also reproduce `exception.type`, `exception.raised_at` and `badge_stops` (rx-036 to rx-039, rx-046, rx-047, rx-063), the short-body relay-queue corruption (rx-048, rx-062) and the writes past the end of the memory files for ids above 675 (rx-049, rx-050). A **compatible, fixed** badge may instead handle those packets safely; it must say which vectors it departs from and must reproduce every other vector. For reference, `NathanFrasier/pager` departs only on rx-036 to rx-039 (events 5/7 accepted and ignored) and on the `alias_memory` write for ids above 700 (rx-049: `alias_memory` stays 10816 bytes, but `social_memory` still grows to 65536); it still crashes on rx-046, rx-047, rx-063 |

## 6. Privacy

The backup folder `../portable/c9/stock_backup_e66480454f256632/` also holds the badge's `alias_memory`,
`social_memory`, `inbox_memory` and `serial` files, which contain real people's aliases, messages and a serial
number. None of them was opened for this folder: their **formats** are described only from the firmware code that
reads and writes them, and the generator redirects the firmware's `open()` to an in-memory file system. Only
`main.py` and `MANIFEST.txt` (hashes and sizes) were read. Every alias, message and id in this folder is synthetic
(`TEST ALIAS n`, `TEST MSG n`, byte patterns, ids such as 300, 400, 500). Anyone adding to this folder must keep it
that way: document formats, never copy a real alias, message or serial number.

## 7. Relation to the Cyphercon 5.3 (2022) physical layer (`../spec/link.yaml`)

The stock Cyphercon 9 firmware uses the same physical layer parameters as the 2022 flamingo badge (3000 baud 8N1
on a 38 kHz carrier). Separately, the same hardware running *our* bridge code (not the stock firmware) works as a
2022 IR bridge (`../spec/link.yaml#bridge_contract`, `../portable/c9/`). The packet layers have nothing in common.

| Aspect | Cyphercon 5.3 (2022), `../spec/link.yaml` | Cyphercon 9 stock firmware | Status (C9) |
|---|---|---|---|
| Bit rate, framing | 3000 baud nominal (badge divider 2994), 8N1, LSB first | `machine.UART(0, baudrate=3000)`, MicroPython defaults 8N1 (`main.py:655`); actual rate from the RP2040 divider not measured | source |
| Modulation | carrier on while the UART line is low (start and 0 bits) | same: PIO gate on the TX pin (`main.py:657-670`) | source |
| Carrier | 37.74 kHz, about 10 % duty (PIC PWM) | 38.0 kHz, 50 % duty: PIO at 152 kHz, 4 clocks per period, 2 high | source |
| Receiver | demodulating 38 kHz module into a UART | same module into the RP2040 UART (`main.py:653-655`). Measured on this badge's hardware with the RP2040 UART (our bridge code, receiving the 2022 badge's 37.7 kHz, 10 % duty carrier): 22 bytes read as `80` instead of `00` (HARDWARE.md 2, `c9bridge_rawdump`); between two Cyphercon 9 badges (50 % duty) not measured. The checksum rejects a single such error (rx-021/022) but not one cancelled by the same error in a checksum byte (rx-058/059) | measured / source |
| Byte spacing | frames go out back to back, no gaps | one `write` + `flush` per byte: the gap between bytes is the interpreter loop time, not measured | open question |
| Frame | `536d6173683f` header first, 11 + N bytes, 8-bit sum checksum | trailer sync `16161616` last, 15 + n bytes (n <= 32), 32-bit plain sum, body reversed on the wire | source |
| Air time | 11-byte ping 36.7 ms (computed), 145-byte dump 483.3 ms (measured) | 47-byte page or broadcast at least 156.7 ms (47 x 3.333 ms), plus any inter-byte gaps | source (lower bound) |
| Medium | broadcast, no carrier sense, no collision detection | same; stock badges re-send queued packets at random (`queue_step` on about one main-loop pass in four, `main.py:2102`) | source |

Consequences for anything that shares the room with both badges: the two protocols do not accept each other's
packets in normal traffic (a 2022 badge waits for `Smash?`, a Cyphercon 9 badge for a trailing `16161616`), but
they collide on air, and Cyphercon 9 badges keep re-sending pages and broadcasts until each has been heard back
four times (own packets: relayed back by others; relays: heard again from anyone) or pushed out of its 4-slot queue
by newer entries (`main.py:1948-1992`). A Cyphercon 9 body is 32 arbitrary bytes, so it can carry a complete 2022 frame (reversed body order
must be accounted for); whether a 2022 badge acts on one embedded that way has not been tried (assumed possible from
`../spec/link.yaml#receiver.stream_splitting`). The bridge and sniffer code in `../portable/c9/` (PIO receiver,
glitch filter) is ours, not the stock firmware's; the stock receiver is the plain RP2040 UART.

## 8. Open questions (README scope)

- Inter-byte gap of the stock transmitter (`write` + `flush` per byte, `main.py:695-697`): not measured.
- How many bytes the stock badge drains per `network_step()` on hardware (it depends on the display redraw time
  of each main-loop pass). It decides how often `batch`-type losses happen (rx-029, rx-031). Measured since
  (section 9): a main-loop pass averages about 0.17 to 0.27 s on the patched badge with DEBUG on, longer than a
  47-byte frame (157 ms), and rx-029 (3 of 3 copies) and rx-031 behaved as `batch`. Still open: the exact pass time
  of a stock badge without a USB console.
- What a real badge does when a sender id above 675 makes it write `social_memory` / `alias_memory` past their
  end (vectors rx-049, rx-050 grow the in-memory files; on flash the 65535 case needs about 1 MB). The backed-up
  badge's MANIFEST shows `social_memory` 46956 bytes and `alias_memory` 751296 bytes (= 46956 x 16) instead of the
  676 and 10816 bytes `create_empty_*` writes (`main.py:1212-1251`): consistent with a packet from id 46955 having
  been received (measured from file sizes only; contents not read). Measured since: with that 751296-byte file the
  stock firmware fails at **every boot** with `OSError: 28` (ENOSPC) in `write_alias_memory` (`main.py:2077` ->
  `main.py:1268`) before `initLCD()`, display blank; truncating `alias_memory` to 10816 bytes fixed it
  (`messages.yaml` defect D8). Still open: what a receive-time write for an id such as 65535 does on flash.
- Whether writes made before an exception skips `f.close()` reach flash (rx-047: header and 4 text bytes of an inbox
  entry written, then `IndexError` at `main.py:1342`; the vector keeps them).
- MicroPython and CPython are assumed to agree where the vectors depend on them: `bytearray` slice assignment that
  changes length (rx-048, rx-062, `main.py:2012`), `IndexError`/`TypeError` raising (type and line, not message
  text), file writes past the end filling with zeros (LittleFS).

## 9. Hardware check on a real badge (2026-12-17)

The receive vectors were sent, byte for byte as `stream_hex` gives them, to a real Cyphercon 9 badge (the
project's engineering spare, running the `NathanFrasier/pager` fork, see section 1) through a Tigard + HackIR
bridge, the only IR transmitter on the bench. The badge's own debug output (`DEBUG = True`, USB console opened
read-only) was compared with each vector's `firmware_log`, and relays heard on IR with
`relay_after_4_queue_steps_wire_hex`. Tools: `../hw/c9check.py` (send and record) and `../hw/c9check_report.py`
(judge). Evidence: `../hw/runs/2026-12-17_c9check_summary.txt` and the five `2026-12-17_21*_c9check.{log,json}`
runs. Only synthetic ids and aliases were used; every intact packet heard on IR carried a `TEST ALIAS n` or the
firmware's own `/dev/null` for id 0.

| Result | Vectors | Status |
|---|---|---|
| Decoding: the badge's log for the packet equals the vector's (checksum, length, event, ids, dispatch, alias noting) | rx-003, 005, 007, 015, 017, 019, 021, 023, 025, 027, 029, 031, 033, 035, 036, 038, 040, 041, 042, 043, 044, 045, 056, 058, 061, 064 (all lines); rx-011, 013 (all but `note_alias`, see below) | measured |
| Relay wire byte-identical to the vector, re-sent until stale; an origin broadcast is relayed as event 4 | rx-003, 005, 007, 015, 061, 064 | measured |
| The badge hears its own transmission and `tx_buffer_match` drops it; an identical copy from another sender that arrives first is dropped the same way | all relaying cases; rx-003 duplicates | measured |
| A relayed page heard again counts up and stops being relayed at count 4 | rx-052, rx-053 (5 handled copies, then no relays) | measured |
| Queue 1 keeps the 4 newest relay entries and sends them in pointer order | rx-065 rule (5 entries, the oldest dropped) | measured |
| Event 4 from a sender already in `social_memory` does not change the stored alias, and its relay carries the stored alias | rx-061; rx-011 and rx-013 on this badge, where 400 and 5 were already known (the vectors assume a blank receiver) | measured |
| Garbage after the sync word in the same pass, and the first of two back-to-back frames, are missed (`batch` behaviour) | rx-029 (3 of 3), rx-031 | measured |
| Four sync bytes into a fresh (just booted) buffer are an empty event 0 from 0 to 0; in a used buffer they are rejected | rx-035 | measured |
| Events 5 and 7 are decoded and ignored by the patched fork; the badge keeps running | rx-036, rx-038 (stock: `TypeError`, per the vectors) | measured (fork) |
| An idle badge transmits nothing | `link.boot_transmits_nothing` | measured |
| Radio damage is caught by the checksum; short frames are lost more often (4 and 15 bytes) | rx-040, rx-064, rx-009 first copies | measured |

### 9.1 The remaining vectors, predicted for this badge (second session, same day)

The badge holds only test data, so its own id and files could be used. The vectors above assume receiver 300 with
empty files; for the rest, `../tools/gen_c9_vectors.py` was run with its bench overrides (`C9_FW_SHA256`, `C9_ME`,
`C9_SEED_FS`, `C9_OUT`): the fork's `main.py`, receiver id 328 (this badge), booting from the badge's own
`serial`, `social_memory`, `alias_memory` and `inbox_memory`. `c9check.py --vectors ... --prep` sent each case's
prep packets first, the badge's files were restored and the badge rebooted before every run, and
`c9check_report.py --strict` also compared the inbox and relay-entry lines. The badge-specific vectors file and the
copied files are not in the repository (they hold the badge's contact list); with no override set the generator
still writes `vectors/c9_vectors.json` byte for byte. Evidence: the second part of
`../hw/runs/2026-12-17_c9check_summary.txt`, runs `2026-12-17_2303*` to `2026-12-17_2318*`; the restore-and-reboot wrapper `../hw/c9group.sh`; reads made over the badge's USB REPL (file sizes after rx-049, the final comparison with the copy, the MicroPython version, the rx-048 model relay): `../hw/runs/2026-12-17_c9_bench328_badge_io.txt`.

| Result (badge 328, fork, its own files) | Vectors | Status |
|---|---|---|
| Page to the badge: inbox entry; the same page again is dropped by the inbox duplicate check | rx-001, rx-051 | measured |
| Event 5 from the badge's own id: `handle_echo` runs before event dispatch | rx-060 | measured |
| Page from 676 is noted; page from 65535 grows `social_memory` to 65536 bytes (byte 65535 = 01) and, on the fork, leaves `alias_memory` alone (alias writes stop at id 700) | rx-050, rx-049 | measured (flash read back) |
| Event 4 from an extreme badge (type 2): noted, inbox, relayed as event 4 | rx-009 (relay identical x10) | measured |
| A 20-byte page shrinks its queue entry; the relay is a 32-byte body with the 4 text bytes then 12 x 00, as the firmware model gives it | rx-048 (relay identical to the model x10) | measured |
| Event 4 with a 0-byte body from a known sender: no crash, relayed with an empty text | rx-062 (relay identical x6) | measured |
| Queue 1 keeps the 4 newest entries: after a fifth page the oldest stops being relayed | rx-065 | measured |
| After a short-text entry, `fifo_queue`'s field-by-field move relays shifted bytes | rx-067 (relay identical x6) | measured |
| The badge's own relay sent back after `tx_buffer` was cleared is handled as another badge's page | rx-066 | measured |
| A 0-byte page stops the badge (`IndexError`, `write_alias_memory`, main.py:1267); a 20-byte page to it stops it (`IndexError`, `write_inbox_memory`, main.py:1343); the fork does not fix either | rx-046, rx-047 | measured (traceback on the console) |
| Event 4 with a 0-byte body does not crash when the sender is already a contact | rx-063 on this badge (the stock vector's crash needs an unknown sender) | measured |

Still not run: rx-054 and rx-055 (the badge must compose and send its own page, which needs its buttons) and
rx-002 (bytewise delivery: the badge reads whatever its UART holds, so a HackIR cannot force one byte per pass).

