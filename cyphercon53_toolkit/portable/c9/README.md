# Flamingo tool for the Cyphercon 9 badge

A MicroPython app that turns the Cyphercon 9 (2026) badge into a tool for the Cyphercon 5.3 (2022) "flamingo"
badge and its vending machine: listen, read a badge, fill its contact list, send it any of the frames its
firmware acts on, act as the vending machine toward it, or sit in a vending machine's socket as a badge.

The Cyphercon 9 badge is a Raspberry Pi Pico with an IR LED driven from a 3000 baud UART through a 38 kHz
gate, and a demodulating IR receiver on the UART's input. That is the 2022 badge's physical layer, so no
hardware change is needed.

**Status: the app below has never run on a badge.** Everything in sections 1 to 7 was exercised off the badge
only (section 7). The protocol core `../cyphercon53.py` is used unmodified. Treat the first run of each screen on
real hardware as a test. What **has** run on a real Cyphercon 9 badge is the bridge in section 0.

## 0. Bridge mode: the badge as a HackIR (run on a badge)

`hackir_tiny.py` turns the badge into a byte-transparent IR bridge for a PC, a drop-in replacement for the 2022
HackIR: bytes from USB go out on IR unchanged, everything the receiver hears comes back, including the badge's own
transmission. 81 lines, no other file. It runs from RAM, so the badge's flash and stock firmware stay untouched:

```
mpremote connect /dev/cu.usbmodemXXXX run --no-follow hackir_tiny.py
```

The PC tools in `../../hw/` do this themselves when given `--port c9`. Hold the red button for 2 s, or power-cycle,
to get the stock firmware back. While it runs, Ctrl-C is off (flamingo frames contain byte `0x03`), so do not send
REPL commands to the badge: their bytes go out on IR.

Receiving uses a PIO program instead of the UART's own receiver: the IR module shortens long carrier bursts and
the RP2040 UART, sampling mid-bit, read some `0x00` bytes as `0x80`; the PIO receiver samples 0.3 bit into each bit
and ignores pulses shorter than 0.69 bit, which cut the `0x80` misreads to none in a raw comparison (a few frames
still arrive with bit errors). On badge `0x01B5` (2026-12-17) `hackir_tiny.py` passed `badgectl conformance` and the
test-tool cases `r C D e t`; every function of the 2022 test tool and a vending purchase had already worked through
`hackir_bridge.py`, which uses the same receiver and transmitter code (`../../HARDWARE.md`).

`hackir_bridge.py` is the fuller first version (byte counters on the LCD, LEDs on traffic, a USB escape sequence
`ESC ESC HACKIR-EXIT ESC ESC ESC ESC` that resets the badge). It is imported from the badge's flash and needs
`c9hw.py`, `c9drv.py` and `font_c9.bin` there.

## 1. Safety

- **Nothing is transmitted at start-up.** The tool starts on the SNIFF screen and only listens. The IR carrier
  generator is not even started until the first frame is sent.
- **Only the red button transmits**, and only its action on the screen you are looking at. Moving between
  screens and editing values never sends anything. The small diamond at the top right of the display appears
  once the tool has transmitted at least one frame since power-up.
- **IR is a broadcast.** Every 2022 badge that can see the LED hears every frame. Point at one badge and shield
  the others.
- **Two frames can hurt a 2022 badge.** They are only on the DANGER screen and each needs a separate
  confirmation: press red (a confirmation screen appears, nothing is sent), let go, then press and **hold red
  for three seconds**. Letting go early, pressing any other button, or waiting 15 seconds cancels. (A button
  that was already held down when the confirmation screen opened is not a press and does not cancel.)
  - The hold counts only while the tool sees the button down. It looks at the button on every pass of its
    main loop; if two looks are more than 50 ms apart (the tool was busy, for example writing a spend pair
    to flash), the count starts again from zero, and the countdown on the display shows that. Time during
    which the tool could not look is never counted as holding.
  - The button must also be down at the moment the frame goes out. For *uber* that is after the badge has
    been read, about half a second after the countdown ends (the display says `UBER: keep RED`): keep red
    held until the result appears. Letting go during the read gives `UBER cancelled`, and no uber frame.
  - *wipe ALL* (type `DE`, the reset frame): erases spent, the seen list, counters and all flags on **every**
    2022 badge in view and un-starts the con on them. No undo.
  - *uber* (type `0A`): sets a persistent flag. A **second** type `0A` frame to the same badge locks its
    firmware until the battery is pulled, and it locks again on the next one until the badge is reset. The
    tool reads the badge first and refuses if the uber flag is already set, if the badge cannot be read, or
    if it already sent uber to that id since power-up. Do not work around that.
- The code enforces the above in one place (`fl_base.Gate`): every byte for the LED passes through it, it is
  shut unless a red-button action is running, it passes single valid frames only, and it passes a type `DE`
  or `0A` frame only against a one-shot permit that only the three-second hold grants.
- Other things that change a real badge for good: DEBIT and VENDO with an amount above zero really raise its
  spent counter; FARM and the role pings on the FLAGS screen set seen bits and with them the game effects of
  those ids (egg, pink eye, cure); a con-start ping starts the con on a badge that has not started.

## 2. Install

You need `mpremote` on a computer and a USB cable. From this folder:

```
./install.sh
```

The script (written, not run: read it first) does this, and you can do the same by hand:

1. Copies every file on the badge into a new `backup-<date>` folder here. **Keep that folder.**
2. Stores the badge's stock `main.py` on the badge as `stock_main.py`.
3. Packs the public 2022 key file into `build/keys.bin` (`python3 tools/pack_keys.py`; add a recovered key
   with `--add 437,<20 hex digits>`).
4. Copies `../cyphercon53.py`, `c9drv.py`, `c9hw.py`, `fl_base.py`, `fl_act.py`, `fl_view.py`, `flamingo.py`,
   `font_c9.bin`, `font_c9.NOTICE.txt`, `build/keys.bin` (as `keys.bin`) and last of all the launcher `main.py`.

After that the badge has two personalities:

- **power up normally:** the stock pager firmware (`stock_main.py`), as before;
- **hold switch 1 pushed in while powering up:** the flamingo tool.

To go back: `mpremote fs cp backup-<date>/main.py :main.py`.

If the tool will not start for lack of memory (a `MemoryError` on the USB console at import), compile the
modules on the computer instead of on the badge: `mpy-cross -march=armv6m file.py` for each `.py` except
`main.py`, copy the `.mpy` files and remove the `.py` ones from the badge. The `mpy-cross` version must match
the badge's MicroPython version. Not tried on a badge.

## 3. Controls

| Control | Does |
|---|---|
| switch 1 up / down | previous / next screen |
| switch 1 push | back: dismiss a result, cursor to the first field; **stop** while FARM or BADGE is running |
| switch 2 push | move the cursor to the next field or digit (the cursor blinks as an underscore) |
| switch 2 up / down | change the value at the cursor; hold to repeat. On SNIFF and READ: scroll |
| red button | the screen's action. The only control that makes the badge transmit |

The strip above the text shows nine boxes, the current screen filled in, in this order:
SNIFF, READ, FARM, PING, FLAGS, DEBIT, BADGE, VENDO, DANGER.

A result stays on the display until the next button press. Ids are shown as four hex digits.

## 4. Screens

### SNIFF (start screen, never transmits)

```
SNIFF f: 12 p: 1        f = frames heard, p = spend pairs stored
DUMP  01B5 st:C-        newest frame: type, sender id, status bits (C = con started, S = sick)
```

Switch 2 up / down scrolls through the last eight frames; switch 2 push steps a dump's line through
`seen / spent` and `once / credits`. Frames heard while you are on other screens are collected too
(not while BADGE is running: there the machine's frames are answered, not listed).

When a spend request (type `03`) from the vending machine is followed within three seconds by a spend confirm
(type `04`), the pair is appended to `flamingo_pairs.txt` on the badge's flash, with the once from that badge's
last dump if one was heard (a confirm that comes later than that belongs to some other request and is not
stored):

```
id=01b5 once=1a2b t3=<the type 03 frame, hex> t4=<the type 04 frame, hex>
```

Fetch it with `mpremote fs cp :flamingo_pairs.txt .` and run `python3 tools/pairs_to_cmd.py flamingo_pairs.txt`
to get the key-recovery command for each line (`../../cracker/oracle_scan`).

### READ

Red sends one dump request (type `01` from id `02FF`, twice at most) and shows the dump. Switch 2 pages:

```
RD 01B5 cr   768        id, credits as the 2022 server computes them (seen minus spent)
seen768 sp     0        ids seen, spent
once 1A2B m:actv        once, mode (dead, slep, actv, hypr)
fl:C------- 01          flags: C con started, P pink eye, H cured, E egg, Q quest started,
                               D quest done, U uber, X dead; then the flag byte in hex
food255 poop  0
ck      12 q0000        button clicks, quest token id
sick0000 egg0000        who gave it pink eye, who gave it the egg
died    0 st:C-         deaths, status bits of the dump frame
```

Side effects on the badge: it draws a new once; if it is awake it also marks `02FF` as seen (one credit).
The id that answered becomes the target for the FLAGS screen.

Only a dump that arrives after the request has left counts as the answer. A dump from a moment earlier
(another reader next to you) goes to the SNIFF list and is not shown here. The same holds for every other
request the tool makes: FLAGS, DEBIT, VENDO and the check before *uber*.

### FARM

```
FARM 000-2FE x2         first id, last id, frames per id (1-3)
RED=go   ~120 s
```

Red sends one ping (type `00`, status con-started) from every id in the range, each `x` times with 30 ms
between frames, then reads the badge and shows `seen` and `cr`. The full range gives 768 credits. Switch 1
push cancels. **Press the 2022 badge's button first:** a sleeping badge ignores pings (it stays awake for 15
minutes after a press). Ids `0200` and up are speakers, vendors, outhouses and so on, so a full farm also
hands the badge an egg, food, a cure and, past 50 contacts, pink eye.

### PING

`PING one ping`: a ping from the id and with the status bits you set (`C-`, `-S`, `CS`, `--`).
`PING con-start`: the start button's frame, a ping from `02FE` with status con-started. A badge whose con has
not started is awake for that one frame only; press its button next.

### FLAGS

Switch 2 up / down on the first field picks the entry; red sends it and then reads the badge and shows its
flags (one extra dump request; `food req` shows the badge's answer instead). `to auto` means: read the badge
in view first and use its id.

| Entry | Sends | Effect on a 2022 badge |
|---|---|---|
| quest start | type `06` from `02FF`, target id | sets quest-started |
| quest done | type `0B` from `02FF`, target id | sets quest-done, only if it holds a founder's quest token |
| clear egg | dump request, then type `09` from `02FF`, target id, egg origin | clears the egg (not sent if there is none) |
| food req | type `07` from `02FF`, target id, amount | badge gives up food and answers with type `08` |
| set hyr0n | type `05` from the chosen id, data = that id | sets its Hyr0n id; revives it if dead |
| mine anim | type `0C` from `02FF` | plays an animation |
| egg 0200 | ping from `0200` | gives an egg |
| token 0240 | ping from `0240` | on a dead badge: revives it and, if the quest is started and not done, records the quest token; on a live badge only the seen bit |
| feed 0280 | ping from `0280` | refills food |
| flush 02A0 | ping from `02A0` | empties poop |
| cure 02C0 | ping from `02C0` | cures pink eye |
| rez 02E0 | ping from `02E0` | revives a dead badge |

### DEBIT

```
DEBIT amt     25        amount, 0-65535, digit by digit
RED: read+spend
```

Red acts as the vending machine toward the badge in view: dump request, then a spend request (type `03`)
encrypted with that badge's key from `keys.bin`, then checks the confirm (type `04`) and reads the badge again:
`DEBIT ok 01B5 / sp 25 cr 743`. The badge's spent counter rises by the amount. Amount 0 is a free test of the
whole handshake. `DEBIT refused` means the badge stayed silent: not enough credits, or it does not hold the
key in the file. `DEBIT no key`: the id has no key in the file (217 of the 768 ids have none).
`DEBIT bad confrm` and a reason means the badge answered but its confirm does not check out: `checksum`, `id`,
`vendo once`, `amount`, or `once same` (the new once repeats a byte of the old one; a real badge never sends
that, and `cyphercon53.Vendo` and `hw/badgectl.py` reject it too).

### BADGE

```
BADGE 01B5 honst        id to be, plan
seen 100 RED=run        (honst only) how many ids it has seen: its credits
```

Red starts answering as that badge; hold the IR window against a vending machine's socket. It transmits only
replies to the machine's dump requests and spend requests, about 25 ms after each. The emulated badge hears
every other frame as well, but nothing else is sent: a food request (type `07`), which a real badge answers
with a type `08`, is not answered. Switch 1 push stops it.
While running: `d` dumps sent, `s` spends confirmed, `sp` total spent (honst) or `rq` the last amount asked for.

| Plan | Is | Shows the machine |
|---|---|---|
| honst | `cyphercon53.Badge`: follows the 2022 firmware's rules | the credits you set, really debited |
| plain | `cyphercon53.EvilBadge` plan 0 | 768 credits; after paying R, 768 - R |
| red | plan 1 | 768; if asked for `0x1000`, then 767 seen and spent `FFFF` |
| wrap | plan 2 | 0 seen and spent 1 (65535 to a 16-bit server) |

The id needs a key in `keys.bin`. What each plan can and cannot get from the 2022 server is in
`../../RED_BADGE.md`.

### VENDO

```
SCAN      RED=tx        action: scan or sell
#03 42        25        item number, keypad code (first six characters), price
```

`cyphercon53.Vendo` with the 2022 server's rules. Red on SCAN reads the badge in view (it also sends the
quest-done frame the 2022 server sends when a badge holds a token). Then the top line shows `SELL <id>
<credits>`: pick an item with switch 2 on the second field and press red. `VENDED #03 r0 c0 / cost 25 76`
means the handshake and the re-scan passed; the badge buzzes instead of turning a motor. Otherwise `NO SALE`
and the reason: `insufficient`, `no_reply`, `bad_confirm`, `not_reduced`, `rescan_failed`, `special`,
`quest_not_done`, `crashed` (no key for that id: the 2022 script dies there).

### DANGER

`wipe ALL` and `uber 1x`. See section 1.

## 5. Files

| File | On the badge | What |
|---|---|---|
| `main.py` | yes | launcher: stock firmware, or the tool if switch 1 is held at power-up |
| `flamingo.py`, `fl_act.py`, `fl_view.py`, `fl_base.py` | yes | the app (four files, so that each is a smaller job for the compiler on the badge; whether they compile within its memory is not measured on the badge) |
| `c9drv.py` | yes | button debounce, IR byte transport with echo removal, text on the 132x32 panel; no hardware imports |
| `c9hw.py` | yes | the only file that imports `machine` and `rp2`: pins, SPI, UART, PIO |
| `font_c9.bin`, `font_c9.NOTICE.txt` | yes | glyphs 32..127 of the stock firmware's font, and its copyright notice |
| `build/keys.bin` | yes, as `keys.bin` | made by `tools/pack_keys.py`: 8-byte magic, then 768 records of 1 + 10 bytes |
| `../cyphercon53.py` | yes | the protocol, unmodified |
| `c9fake.py`, `mp_heap_run.py`, `mp_heap_steps.py` | no | fake hardware for the tests; the MicroPython memory run |
| `tools/extract_font.py`, `tools/pack_keys.py`, `tools/pairs_to_cmd.py` | no | host scripts |
| `install.sh` | no | backup and install with mpremote |
| `hackir_tiny.py` | no (pushed into RAM) | the HackIR replacement of section 0 |
| `hackir_bridge.py` | yes, if used | the fuller bridge of section 0 |

The tool writes one file on the badge: `flamingo_pairs.txt`. It does not touch the stock firmware's files
(`serial`, `alias_memory`, `social_memory`, `inbox_memory`).

## 6. Timing

- A dump is 145 bytes: 0.48 s on the air, starting about 25 ms after the request. The tool waits 1.5 s for it
  and asks twice. A spend confirm (about 0.1 s) also gets 1.5 s.
- The UART receive buffer is 1024 bytes (a dump plus the echo of our own request is 156), so nothing is lost
  while the display is being redrawn.
- The badge hears its own LED. `c9drv.IRLink` waits for the echo of each frame it sends and drops it only
  when the whole frame came back; if no echo arrives within 20 ms the link carries on without it.
- An answer must arrive entirely after the request has left the LED. Frames that were complete by then go to
  the sniffer; the beginning of a frame that was still arriving is dropped (on the air it would have collided
  with the request anyway).
- The tool asks the UART how many bytes are waiting (`any()`) and reads only that many, as the stock firmware
  does. Asked for more, MicroPython's UART is believed to wait for them, which would stop the buttons from
  being looked at while a frame arrives (see section 7).

## 7. What was tested, and what was not

From the `analysis` folder:

```
python3 -m unittest tests.test_c9_app
python3 portable/c9/tools/pack_keys.py /tmp/c9run/keys.bin
micropython -X heapsize=160k portable/c9/mp_heap_run.py /tmp/c9run
micropython -X heapsize=136k -c "import sys; sys.path.append('portable'); sys.path.append('portable/c9'); import cyphercon53; import flamingo"
```

`tests/test_c9_app.py` presses buttons on a fake hardware layer (`c9fake.py`: virtual clock, IR link simulated
byte by byte with air time, echo, receive buffer and reply delay) and checks the effect on the peer:

- against `proto/badge.py`, the model of the 2022 badge firmware: READ, FARM (768 seen, READ shows 768),
  PING, every FLAGS entry, DEBIT (spent rises by the amount), VENDO (item sold, spent rises by the price),
  DANGER (nothing without the hold; reset and one uber with it; a second uber refused), with echo and without;
- the DANGER hold when the main loop is held up (a 0.4 s flash write, a UART read that waits, a plain stall of
  0.06 to 5 s): a release during the hold-up sends nothing, and with red still down the count starts again;
- requests made just after, or during, a frame from somebody else: a dump, a food reply or a "not uber" dump
  that arrived before the request had left is never taken for its answer;
- every screen on a second model of the UART (`Rp2Uart` in the test file) whose `read(n)` waits for missing
  bytes the way MicroPython's is believed to: no read ever waits and the buttons are looked at on every pass;
- against the unmodified 2022 `Vendo_server.pl` through `harness/sim.py`: the BADGE screen gets an item
  dispensed as an honest badge and as plan `plain`;
- `c9hw.py` and `main.py` on stand-ins for `machine` and `rp2`: the display start-up bytes and the PIO program
  equal the stock firmware's (as copied into the test), the pins are the documented ones, nothing is sent at
  start-up;
- `mp_heap_run.py` runs the same app files under unix MicroPython 1.29 in a 160 KB heap, every screen. Memory
  in use peaks at 109 312 bytes there (106.8 KB of 1024 bytes, on the VENDO screen), of which about 22 KB is
  test scaffolding. That run completes in a 142 KB heap and not in a 141 KB heap. The app alone
  imports in a 136 KB heap and not in a 132 KB heap (last command above); neither does `cyphercon53.py` by
  itself: the floor is the compilation of that file (about 35 KB of source), which is why `main.py` imports
  it first.

Not checked, because it needs the badge:

- anything in `c9hw.py` on a real RP2040, and `install.sh`;
- MicroPython's `machine.UART` on the RP2040: that `read(n)` waits when asked for more bytes than are there,
  and that `any()` counts what the receive interrupt has handed over. Both are from memory of the MicroPython
  source, which was not at hand; the badge's MicroPython version is not known either. The tests model the UART
  both ways;
- how long one pass of the main loop takes on the badge (redraw, garbage collection, a flash write). The
  DANGER hold counts only passes that are no more than 50 ms apart. If a pass takes longer than that on the
  badge, the countdown stays at 3.0 s and nothing is ever sent: safe, but then DANGER does not work;
- whether the tool's files compile within the badge's free memory. The 160 KB run above is on a 64-bit build,
  whose objects are about twice the size of the RP2040's, so it should be the harder case, but it is not the
  badge;
- RP2040 UART behaviour at 3000 baud: when the last one to three received bytes are handed over (the fake
  assumes 10.7 ms late, the UART's receive timeout of 32 bit times; that figure is from memory of the chip's
  documentation, not measured), and that `flush()` returns only when the last bit has left;
- how long the cipher takes in MicroPython on the RP2040 (the BADGE screen's reply to a spend request comes
  after one decryption and one encryption plus the 25 ms delay; the 2022 server waits 2 to 3 s);
- how long a display redraw and a garbage collection take, and so how quickly buttons respond while FARM or
  BADGE is running;
- whether a real 2022 badge needs the 30 ms gap and the two frames per id that FARM uses, or would take less;
- whether the Cyphercon 9 receiver follows a 0.48 s dump without errors (the stock firmware's own packets
  are 48 bytes at most), range, aiming, and two transmitters at once;
- whether a real vending machine's controller board accepts replies with this timing.
