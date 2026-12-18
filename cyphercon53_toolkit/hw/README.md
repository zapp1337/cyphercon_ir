# Hardware tools: driving a real Cyphercon 5.3 badge over IR

These tools drive a real flamingo badge from a PC through an IR bridge. All of them except `evil_socket.py` were
run against a real badge (id `0x01B5`) on 2026-12-17; what was measured is in `../HARDWARE.md`, and the evidence is
in `runs/`. (`evil_socket.py` plays a badge toward a real vending machine; it has only run in emulation.)

## Setup

```
cd analysis/hw
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

`pyserial` is the only requirement for the Tigard/HackIR channel; `mpremote` is needed for the Cyphercon 9 one.
Run every tool with `.venv/bin/python3`.

## Channels

A channel is an IR bridge with the HackIR contract: bytes from the PC go out on IR unchanged, every byte heard on
IR comes back, including the bridge's own transmission (echo). The tools take `--port` (`vendo_bench.py` takes
`--socket`, which also accepts `model:0xID` and `evil:0xID:PLAN`; `chancheck.py` takes `--order`/`--names`):

| `--port` | Bridge | Notes |
|---|---|---|
| `tigard` | Tigard (FT2232H) UART, interface A, + HackIR at 4800 8N1 | HackIR J2: 1 V+ (3.3-5 V), 2 HackIR TX -> Tigard RX, 3 Tigard TX -> HackIR RX, 4 GND |
| `c9` | Cyphercon 9 badge on USB | the tool pushes `../portable/c9/hackir_tiny.py` into the badge's RAM; its flash is not touched. Power-cycle (or hold red 2 s) for the stock firmware |
| a path | any byte-transparent bridge | e.g. `/dev/cu.usbserial-XXXX` |

`auto` picks the Tigard, then the Cyphercon 9 badge, then the only USB serial port. It is `irtool.py`'s default;
`quest.py`, `eggstates.py`, `timing.py` and `vendo_bench.py` default to `tigard`; `badgectl.py`, `perltool_cases.py`
and `evil_socket.py` need it given.

**Rules.** Power one channel at a time: IR is a broadcast, two transmitters garble each other, and every badge in
view hears every frame. While the Cyphercon 9 bridge runs, do not send it REPL commands (`mpremote ls` and the
like): Ctrl-C is off and the bytes go out on IR.

What the transport does for you (`transport.py`): waits 0.25 s after the badge's last frame before sending (a
badge that has just transmitted misses requests sent sooner). `Transport.exchange()`, which badgectl's dumps and
spends, `quest.py` and `eggstates.py` use, also compares the echo with what was sent and resends after 1.5 s, up to
twice, if it came back damaged (the HackIR channel garbles a frame now and then); frames sent with plain `send()`
(`irtool.py` keys, pings, reset, uber, the vending bench) are not checked. Logging: `irtool.py`, `perltool_cases.py`,
`vendo_bench.py`, `quest.py`, `eggstates.py`, `timing.py`, `channels.py`, `chancheck.py` and `c9check.py` write their own file in `runs/`;
`badgectl.py` only with `--log FILE`; `evil_socket.py` does not log.

## Tools

| Tool | What it is | Typical use |
|---|---|---|
| `irtool.py` | the designers' IR test tool (`perl/Cyphercon_2020_test.pl`) in Python: same keys and decoding, the same bytes except where the Perl's checksum is invalid; it refuses keys that need a dump before one was seen, and a second uber (its docstring lists the deliberate differences) | `irtool.py` (interactive, `?` lists the keys) or `irtool.py --keys "r C r"` |
| `badgectl.py` | one command per job | `dump`, `spend --credits 0`, `conformance`, `farm`, `ping --id 0x0240 --status 1`, `reset --yes-wipe`, `uber --yes-may-hang`, `listen` |
| `vendo_bench.py` | the 2022 vending machine on the PC with a real badge in its socket: the server (Python port by default, `--server perl` for the original) runs against an emulated controller board whose IR goes out through a channel; you type on the keypad | `vendo_bench.py --socket tigard`: Tab puts the badge in the socket, type a code, Enter buys |
| `quest.py` | completes the badge's built-in quest: quest start, food request, starvation (press the badge's button every few minutes), founder token, quest done | `quest.py --port tigard` (about 11 minutes) |
| `perltool_cases.py` | every key of the test tool as a test case on the real badge, each compared with the firmware model | `perltool_cases.py --port c9 --no-wipe` |
| `eggstates.py` | the egg ping (and egg clear) per badge state | `eggstates.py --port tigard --rounds 5` |
| `timing.py` | byte-level timing: the badge's pre-reply delay, frame air time, damaged echoes, receive errors | `timing.py --port tigard --n 120` |
| `evil_socket.py` | an emulated badge (`proto/evil.py`) answering a real vending machine | `evil_socket.py --port tigard --id 0x01b5 --transmit` |
| `channels.py`, `chancheck.py` | both channels at once: one transmits, the other only listens. Only when both are deliberately plugged in | `chancheck.py --n 20` |
| `c9check.py`, `c9check_report.py` | **Cyphercon 9 badge, not the flamingo**: sends `../spec_c9` receive vectors to a C9 badge running its pager firmware through the Tigard + HackIR, reads the badge's own debug log from its USB port (read-only, never written) and its relays on IR; the report compares both with the vectors. Run 2026-12-17, results in `runs/2026-12-17_c9check_summary.txt` and `../spec_c9/README.md` section 9. For one badge's own id, files and firmware: make a vectors file with `../tools/gen_c9_vectors.py` and its overrides `C9_ME`, `C9_SEED_FS` (a folder with the badge's `serial`, `social_memory`, `alias_memory`, `inbox_memory`), `C9_FW_SHA256` with `--firmware`, and `C9_OUT`; run with `--vectors` and `--prep` (sends each case's prep packets first); judge with `--strict` (also compares inbox and relay-entry lines; one case per run). `c9group.sh` restores the badge's files from a copy, reboots it and runs `c9check.py` that way. Traceback lines are kept, so a case that stops the badge is judged too | `c9check.py --cases rx-017,rx-003`, then `c9check_report.py runs/*_c9check.json`; per badge: `c9check.py --vectors F --prep --cases rx-046`, then `c9check_report.py --strict --vectors F runs/X_c9check.json` |

`vendo_bench.py` scripted: `--script "insert wait:10 press:42Z wait:25 remove"`. Item codes are in
`../portable/cyphercon53.py` (`ITEMS`); item 30 (`47688283`) needs the quest done.

## A first session

```
.venv/bin/python3 badgectl.py --port tigard --transmit dump        # IR works?
.venv/bin/python3 badgectl.py --port tigard --transmit conformance # badge behaves like the spec?
.venv/bin/python3 irtool.py --port tigard                          # the test tool, interactively
.venv/bin/python3 vendo_bench.py --socket tigard                   # buy something
```

## What a badge needs, and what can hurt it

- A badge answers dump requests and spends in any state. It only **logs pings, takes an egg, accepts food
  requests and starves** while awake, and only the button wakes it for long (hyper 5 min, then active 10 min).
  Press the button before `farm`.
- `spend --credits N` (N > 0), `C`/`D` in the test tool and every vending purchase really debit the badge.
- `reset --yes-wipe` (test-tool key `u`) erases spent, the seen list, counters and all flags of **every badge in
  view**. Afterwards: con-start ping, button, `farm` to bring the credits back.
- `uber --yes-may-hang` (key `v`) sets a persistent flag. A **second** uber frame locks the firmware until the
  battery is pulled; the tools refuse it when the last dump shows uber and never resend an uber frame, even when
  its echo came back damaged (until 2026-12-17 `perltool_cases.py` did, see `../HARDWARE.md` section 2).
- The badge spends against a RAM seen-count that a reset does not clear and a dump does not show, so right after a
  reset it can spend more than its dump says it has.
- `badgectl.py farm` sends every id twice by default: about 2 minutes (`--repeat 1`: about 60 s).

Recovery when a badge stops answering, one step at a time with a dump request after each: `irtool --keys z`
(20 x `0x00`), then one reset plus a con-start ping, then a second reset only if still silent, then the button and
a farm.

## Tests

`../tests/test_hw_sim.py`, `test_irtool.py` and `test_vendo_bench.py` run the same code against the firmware model
without hardware. They check the code paths; the real badge is what counts (`../HARDWARE.md`).
