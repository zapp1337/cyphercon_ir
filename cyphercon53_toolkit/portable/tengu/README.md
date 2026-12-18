# Flamingo tool for the Tengucon 3.0 badge

**Nothing here was compiled for the ESP32-S3 or run on a badge.** No ESP-IDF, no Rust toolchain and no badge
were available. What was tested is a build of the same C sources for a computer, with a stand-in for the badge
(section 7). The firmware change in `firmware-patch/` has not even been compiled. Treat the first build and
the first run of every screen on real hardware as a test.

A badge program (a loadable ELF, run from the SD card through the badge's Files app) that turns the Tengucon
3.0 badge into a tool for the Cyphercon 5.3 (2022) "flamingo" badge and its vending machine: listen, read a
badge, fill its contact list, send it the frames its firmware acts on, act as the vending machine toward it,
or sit in a vending machine's socket as a badge. The protocol is `../c/cyphercon53.c`, unmodified.

It needs a firmware change first. The stock firmware gives programs a screen, keys and a clock but no IR
(`firmware/sdk/badge.h`: ten functions). `firmware-patch/` adds four (`badge_ir.h`). On stock firmware the
app does not start: Files shows `unknown symbol (-88)`.

## 1. Safety

- **Nothing is transmitted at start-up.** The app starts on the SNIFF screen and listens.
- **Only the A key transmits**, and only the action of the screen you are looking at. Moving between screens
  and editing values never sends anything. `TX n` appears under the screen dots at the top right with the
  first frame sent and counts frames from then on. The badge's own IR activity LED also flashes on each frame.
- **IR is a broadcast.** Every 2022 badge that can see the LEDs hears every frame. Point at one badge and
  shield the others.
- **Two frames can hurt a 2022 badge.** They are only on the DANGER screen and need a separate confirmation:
  press A (a confirmation screen appears; nothing is sent), let go of the keys, then **hold OK for three
  seconds** while the bar fills. Letting go early, any other key, or 15 seconds without OK cancels.
  - *wipe ALL* (type `DE`, the reset frame): erases spent, the seen list, counters and all flags on **every**
    2022 badge in view and un-starts the con on them. No undo.
  - *uber once* (type `0A`): sets a flag for good. A **second** type `0A` frame to the same badge hangs its
    firmware until the battery is pulled, and again on every later one until the badge is wiped. After the
    hold the app reads the badge and refuses if its uber flag is already set, if no badge answers, or if the
    app already sent uber to that id since it was started. Do not work around that.
- The code enforces this in one place, `fl_tx()` in `app/flamingo/main/fl_link.c`: every byte for the LEDs
  passes through it; it is shut unless an action started with A is running; it passes single valid frames
  only; it passes a type `DE` or `0A` frame only against a one-shot permit that only the completed hold grants.
- Other things that change a real badge for good: DEBIT and VENDO with an amount above zero really raise its
  spent counter; FARM and the role pings on the FLAGS screen set seen bits and with them the game effects of
  those ids (egg, food, cure, and past 50 contacts pink eye); a con-start ping starts the con on a badge that
  has not started.

## 2. Build and install (once the toolchains are present)

You need a checkout of the badge repository (`https://github.com/Maka8295/Badge2026`; this was written against
commit `595a286`) and what its `firmware/README.md` lists under "Build from source": ESP-IDF v6.0.3 in
`~/esp/esp-idf`, the Rust Xtensa toolchain (`espup`), `ldproxy`, `espflash`, `uv`.

1. **Back the badge up**: in `Badge2026/firmware`, `make dump` (writes the whole flash to `dumps/`).
2. **Firmware**: apply `firmware-patch/badge-ir-api.patch`, build and flash. Details, the files it touches and
   what to expect from the first compile: `firmware-patch/README.md`.

   ```
   cd Badge2026 && git apply <analysis>/portable/tengu/firmware-patch/badge-ir-api.patch
   cd firmware && make rs-build && make rs-flash
   ```
3. **App**: from the `analysis` folder, stage the sources into the firmware tree, then build with the
   firmware's own Makefile:

   ```
   sh portable/tengu/tools/stage.sh <path to Badge2026>/firmware
   cd <path to Badge2026>/firmware && make app APP=flamingo
   ```

   `stage.sh` creates `apps/flamingo` (laid out like `apps/hello`), copies `../c/cyphercon53.[ch]` into its
   `main/`, generates `main/keys_table.c` from the public 2022 key file and copies `badge_ir.h` to `sdk/`.
   To include a key you recovered yourself: `sh portable/tengu/tools/stage.sh <firmware> --add 437,<20 hex digits>`.
   `make app` prints the path of `apps/flamingo/build/flamingo.app.elf`.
4. **Install**: copy that file to the SD card (FAT32) as `flamingo.elf`. On the badge: Files, select it, A.
   ESC inside the app returns to Files.

If Files says `unknown symbol (-88)`: either the badge still runs stock firmware, or the compiler emitted a
call to a C function the loader does not export; the serial log (`make rs-monitor`) names it. See section 6.

## 3. Controls

| Key | Does |
|---|---|
| LEFT / RIGHT | previous / next screen |
| TAB | next field or digit (the underlined one). On SNIFF: frame list / newest spend pair. On READ: second page |
| UP / DOWN | change the value at the cursor; hold to repeat. On SNIFF: scroll |
| **A** | the screen's action. The only key that makes the badge transmit |
| B | dismiss a result and put the cursor on the first field; **stop** while FARM or BADGE is running |
| OK | only on the DANGER confirmation: hold three seconds |
| ESC | leave the app (while FARM or BADGE is running: stop it first) |

The nine dots at the top right show which screen you are on, in this order:
SNIFF, READ, FARM, PING, FLAGS, DEBIT, BADGE, VENDO, DANGER. Ids are shown as four hex digits and cannot be
set above `02FF`. During an action that waits for a badge (up to a few seconds) keys are not read.

## 4. Screens

### SNIFF (start screen, never transmits)

```
heard 12   pairs 1
  12 DUMP  01B5 C- s41 sp0 o1A2B f01      number, type, sender, status (C con started, S sick), then for a dump:
  11 DREQ  02FF --                        seen, spent, once, flags; for other types the data bytes in hex
```

The six newest frames, newest first; UP / DOWN scroll through the last 16. Frames heard while you are on
other screens are listed too (the app's own frames coming back through its receiver are not).

TAB shows the newest *spend pair*: a spend request (type `03`) from the vending machine followed by a spend
confirm (type `04`), as two lines of 42 hex digits, with the badge's id and the once from its last dump if
one was heard. That is the input of the key-recovery tools in `../../cracker`
(`--type3 <hex> --type4 <hex> --badge-id <id> --dump-once <once>`). A badge program cannot write files, so
copy them from the screen (a photo works).

### READ

A sends one dump request (type `01` from id `02FF`, a second one if nothing answers within 1.5 s) and shows
the dump:

```
badge 01B5  credits 41          credits as the 2022 server computes them: seen minus spent
seen 41   spent 0
once 1A2B   mode actv           mode: dead, slep, actv, hypr
flags C------- 01  st C-        C con started, P pink eye, H cured, E egg, Q quest started, D quest done,
food 255   poop 0                 U uber, X dead; the flag byte in hex; the dump frame's status bits
quest 0000  sick from 0000  egg from 0000
clicks 3  died 0
```

TAB shows the remaining counters. Side effects on the badge: it draws a new once; if it is awake it also
marks `02FF` as seen (one credit). The id that answered becomes the id on the FLAGS screen.

### FARM

```
from 000  to 2FE  x 2           first id, last id, frames per id (1 to 3)
767 ids, about 119 s
```

A sends one ping (type `00`, status con-started) from every id in the range, each `x` times with 30 ms between
frames, then reads the badge and shows `seen` and `credits`. The full range gives 768 credits. B stops.
**Press the 2022 badge's button first:** a sleeping badge ignores pings (it stays awake for 15 minutes after
a press). Ids `0200` and up are speakers, vendors, outhouses and so on, so a full farm also hands the badge an
egg, food, a cure and, past 50 contacts, pink eye.

### PING

`send: one ping`: a ping from the id and with the status bits you set (`--`, `C-`, `-S`, `CS`).
`send: con-start`: the start button's frame, a ping from `02FE` with status con-started. A badge whose con has
not started is awake for that one frame only; press its button next.

### FLAGS

UP / DOWN on the first field picks the entry. A sends it, then reads the badge and shows its flags.
`to: badge in view` means: read the badge first and use its id; `to: id xxxx` addresses an id you set.

| Entry | Sends | Effect on a 2022 badge |
|---|---|---|
| quest start | type `06` from `02FF`, target id | sets quest-started |
| quest done | type `0B` from `02FF`, target id | sets quest-done, only if it holds a founder's quest token |
| clear egg | dump request, then type `09` from `02FF`, target id, egg origin | clears the egg (nothing is sent if it has none, or if the badge in view is not the target) |
| food req | type `07` from `02FF`, target id, amount | the badge gives up food and answers with type `08` |
| set hyr0n | type `05` from the id you set, data = that id | sets its Hyr0n id |
| mine anim | type `0C` from `02FF` | plays an animation |
| egg 0200 | ping from `0200` | gives an egg |
| token 0240 | ping from `0240` | revives a dead badge; records a quest token if the quest is started |
| feed 0280 | ping from `0280` | refills food |
| flush 02A0 | ping from `02A0` | empties poop |
| cure 02C0 | ping from `02C0` | cures pink eye |
| rez 02E0 | ping from `02E0` | revives a dead badge |

### DEBIT

`amount 00025`, digit by digit, 0 to 65535. A acts as the vending machine toward the badge in view: dump
request, a spend request (type `03`) encrypted with that badge's key from the compiled-in table, a check of the
confirm (type `04`), and a second read: `DEBIT ok 01B5 amount 25` / `spent 25 credits 76`. The badge's spent
counter rises by the amount. Amount 0 is a free test of the whole handshake. `refused: badge stayed silent`:
not enough credits, or the badge does not hold the key in the table. `no key for xxxx in the table`: nothing
further was sent (217 of the 768 ids have no public key). `bad confirm: ...` names the check that failed
(checksum, id, vendo once, credits, once unchanged).

### BADGE

```
be id 01B5  plan honest         id to be, plan
seen 100 (its credits)          honest only: how many ids it has seen
```

A starts answering as that badge; hold the badge's IR window against a vending machine's socket. It transmits
only replies to the machine's dump requests and spend requests, about 25 ms after each. B stops it. While it
runs: `SERVING  dumps 2  spends 1`, then `spent 25  left 76` (honest) or `asked 1 times, last for 25`.

| Plan | Is | Shows the machine |
|---|---|---|
| honest | `cc53_badge`: follows the 2022 firmware's rules | the credits you set (plus one when it first hears the machine's id), really debited |
| plain | `cc53_evil` plan 0 | 768 credits; after paying R, 768 - R |
| red | plan 1 | 768; if asked for `0x1000`, then 767 seen and spent `FFFF` |
| wrap | plan 2 | 0 seen and spent 1 (65535 to a server with 16-bit credits) |

The id needs a key in the table. What each plan can and cannot get from the 2022 server: `../../RED_BADGE.md`.

### VENDO

`cc53_vendo` with the 2022 server's rules and its item table. `do: scan` + A reads the badge in view (and, as
the 2022 server does, sends the quest-done frame to a badge that holds a token). `do: sell`: pick an item
number (1 to 38; its keypad code, price and slot are shown) and press A. `VENDED #03 row 0 col 0` /
`cost 25  credits now 76` means the handshake and the re-scan passed; nothing turns a motor. Otherwise
`NO SALE:` and the reason: `insufficient`, `no_badge`, `no_reply`, `bad_confirm`, `not_reduced`,
`rescan_failed`, `special`, `quest_not_done`, `crashed` (no key for that id: the 2022 script dies there).
If the badge is taken away after it has paid, the app looks for it ten times, 1.5 s each, before it shows
`rescan_failed`; no key is read during those 15 seconds.

### DANGER

`wipe ALL (type DE)` and `uber once (type 0A)`. See section 1.

## 5. Keys

The keys are **compiled into the program** as a table, generated by `tools/gen_keys.py` from the public key
file `Cyphercon-5_3-2022/perl/Tymkrs_Cyphercon_2020_keys.txt` (the path `hw/badgectl.py` uses, next to the
`analysis` folder): 551 of the 768 badge ids have a key there. Not a file on the SD card, because a program
has no way to read one: `badge.h` has no file functions, and the C library the loader exports has `fwrite`
and `close` but no `fopen`, `open` or `read` (next section). To add a key, re-run `stage.sh` with
`--add ID,HEXKEY` and rebuild.

## 6. What a badge program may call, and how this app stays inside it

Facts read from the badge repository at commit `595a286`, with corrections to what was assumed going in:

- `badge.h` declares **10** functions; the table in `rs/src/elf/api.rs` has 11 entries because the last is the
  terminator (`SYMBOL_COUNT = 11`, lines 19 and 33-45). None is about IR or files.
- IR receiver TSOP38238 on GPIO43, IR LEDs through a transistor on GPIO44 (`HARDWARE.md`, `rs/src/board.rs:67`).
- The firmware's own IR receive path (RMT) keeps at most 192 mark/space pairs and ends a capture after 12 ms of
  silence (`rs/src/ir/signal.rs:3`, `rs/src/ir/rmt.rs:20`). A 2022 dump frame is 145 bytes and 0.48 s on the
  air. Its pair count depends on its contents: 173 to 181 for a badge with an empty or a full contact list
  (just under the limit), about 260 for one that has met 100 badges, 725 at worst. So the limit is too small in
  general, though not for every dump.
- A program is linked without a C library: the published games import nothing but `badge_*` and `memcpy`.
  Other names are filled in by the loader from its own table. The names in that table, read from the strings
  of `firmware/release/badge2026.bin`, are: `strerror memset memcpy strlen strtod strrchr strchr strcmp strtol
  strcspn strncat`, `putchar fputc fputs vfprintf fwrite` (and by the look of it `puts printf fprintf`),
  `usleep close malloc calloc realloc` (and `sleep exit free`), `clock_gettime strftime`, some `pthread_*`,
  `lwip_*` sockets, `setjmp longjmp`, a few soft-float helpers. **No `fopen`/`open`/`read`, no `memmove`, no
  `memcmp`, no `snprintf`, no `rand`.** This list comes from a binary's strings, not from the loader's source.

So the app uses only `badge.h`, `badge_ir.h`, `memcpy`, `memset`, `strcmp` and `strlen`; brings its own
`memmove` and `memcmp` (`fl_libc.c`; the protocol core needs them); formats its own numbers; has no `malloc`
(all state is static, about 5.5 KB) and no 64-bit multiply or divide; and draws its random bytes (the vending
machine's once, an emulated badge's once) from key-press and receive timing. Compiled for a 32-bit ARM
microcontroller as a stand-in, the whole program is about 20 KB of code and 11 KB of tables.

## 7. What was tested, and what was not

From the `analysis` folder:

```
python3 tests/test_tengu_app.py                  # or: make -C portable/tengu/host test
TENGU_FIRMWARE=<path to Badge2026>/firmware python3 tests/test_tengu_app.py     # adds the firmware-tree checks
python3 tests/tengu_app_mutants.py               # breaks the app in 67 ways; the tests must notice each
```

`make -C portable/tengu/host` builds `host/build/flamingo_host`: the app sources unchanged, compiled with
clang (`-std=c99 -Wall -Wextra -Wpedantic -Werror`, and again with `-fsanitize=address,undefined`) against
`host/badge_host.c`. That stand-in keeps the screen as text, takes key presses from a script, runs on a
virtual clock whose waits end on a 10 ms tick (as on the badge), and passes IR bytes over a pipe to the test,
which plays the air: byte timing at 3000 baud, the 25 ms a 2022 badge waits before it answers, and (in part
of the runs) the badge hearing its own frames. `flamingo_host --script FILE --no-peer --log -` runs a key
script by hand and prints every screen; the script commands are listed at the top of `host/badge_host.c`.

`tests/test_tengu_app.py` (47 tests) presses keys and checks the effect on the other end:

- against `proto/badge.py`, the model of the 2022 badge firmware: READ; FARM (768 seen, the exact 1534 pings,
  the 30 ms gaps, stop with B, a sleeping badge unaffected); PING (one ping, con-start); every FLAGS entry
  (the frames on the air and the flags, egg, food, Hyr0n id on the model); DEBIT (spent rises by the amount;
  zero; too much; wrong key; no key; each kind of bad confirmation named); VENDO (scan, a sale that raises
  spent by the price, refusals, a badge that leaves after paying);
- DANGER: seven ways of not completing the hold, each sending nothing; the reset frame after the hold and the
  model wiped; one uber, the second refused, also when only the app's own memory says so; no uber without a read;
- the gate itself, called directly: 24 checks; exactly the four permitted frames get out;
- start-up and every key except A on every screen, while a recorded 2022 purchase goes by: zero frames sent,
  six frames and one spend pair listed;
- against the unmodified 2022 `Vendo_server.pl` through `harness/sim.py` (two server runs): the BADGE screen
  as an honest badge gets item `42` dispensed, is debited 25 and is refused `1337`; as plan `plain` it gets
  `8675309`. All four plans also against the Python vending core with the options that let each through;
- the generated key table equals the key file; `fl_libc.c` against the host's `memmove`/`memcmp`; the
  optimised and the sanitised build produce the same log; no text is drawn past the screen edge in any run,
  and no fixed string in the source is longer than its line; the badge's source set also passes clang's front
  end as GNU C17 and C23 (the host build is C99);
- the names the program would ask the loader for, by compiling the badge's source set for ARMv7-M (this
  clang has no Xtensa back end): only `badge_*`, `badge_ir_*`, `memcpy`, `memset`, `strcmp`, `strlen`;
- with `TENGU_FIRMWARE`: the patch applies to the checkout's files, `stage.sh` produces the `apps/hello`
  layout, the staged sources compile against the firmware's own `badge.h` and run, and `host/badge.h`
  declares what the firmware's `badge.h` declares.

Not tested, because it needs the toolchains or a badge:

- that the firmware patch compiles (Rust), and everything it does on hardware (`firmware-patch/README.md`);
- that `make app APP=flamingo` builds: the ESP-IDF compiler for Xtensa was never run on these sources. The
  list of names it leaves for the loader may differ from clang's for ARM (for example a libgcc helper);
- that the loader accepts the result (relocations of the tables of pointers the app and the core contain);
- stack use on the badge's main task (16 KB). The largest things the app puts on the stack are 145-byte
  frame buffers, a few at a time; not measured;
- IR on real parts: whether the TSOP38238 follows a 0.48 s dump, range, aiming, two transmitters at once,
  whether the badge hears its own LEDs (the tests cover both cases, but in a model);
- timing on the badge: receive timeouts have 10 ms resolution there; `badge_delay_ms(2)` is probably one
  10 ms tick; how long a screen redraw takes; and so how quickly a reply to a vending machine really goes out
  (the 2022 server waits 2 to 3 s);
- whether a real 2022 badge needs the 30 ms gap and the two frames per id FARM uses;
- whether a real vending machine's controller board accepts replies with this timing.

## 8. Files

| Path | What |
|---|---|
| `badge_ir.h` | the IR API for programs: send bytes, receive with a timeout, flush, version |
| `firmware-patch/badge-ir-api.patch`, `README.md` | the firmware change that implements it; what it touches and assumes |
| `app/flamingo/` | the app, laid out like the firmware's `apps/hello` (`CMakeLists.txt`, `sdkconfig.defaults`, `main/`) |
| `app/flamingo/main/flamingo.c` | `app_main`: the loop |
| `app/flamingo/main/fl_screens.c` | the nine screens, their fields and actions, the DANGER confirmation |
| `app/flamingo/main/fl_link.c` | the transmit gate, the receive path, read-a-badge, the key lookup |
| `app/flamingo/main/fl_ui.c`, `fl_text.c` | drawing lines that changed; keys with auto-repeat; number formatting |
| `app/flamingo/main/fl_libc.c` | `memmove`, `memcmp` for the badge |
| `app/flamingo/main/fl.h`, `fl_keys.h` | declarations |
| `tools/gen_keys.py` | key file to `keys_table.c` |
| `tools/stage.sh` | copies the app, the core, the key table and `badge_ir.h` into a firmware checkout |
| `host/badge_host.c`, `host/badge.h`, `host/Makefile` | the stand-in badge and the host build (`badge.h` there re-declares the firmware's API; the firmware's file is CC BY 4.0) |
| `host/gate_check.c` | the gate called directly |
| `../../tests/test_tengu_app.py`, `../../tests/tengu_app_mutants.py` | the tests and the mutation check |

Not kept in `app/flamingo/main/` and put there by `stage.sh`: `cyphercon53.c`, `cyphercon53.h`, `keys_table.c`.
