# Building a badge or a vending machine on your own hardware

`cyphercon53.py` is the whole Cyphercon 5.3 (2022) protocol in one file with no dependencies, written to the
subset that CPython, MicroPython and CircuitPython share.

| Where | Status |
|---|---|
| CPython 3 | tested against the real 2022 vending server, the 2022 firmware model and the shared vectors |
| MicroPython 1.29 (unix port) | `selftest.py` passes; all 260 shared-vector checks pass (`vectors_check.py`) |
| CircuitPython | not run yet |
| Any real hardware | the core itself not run on a device yet; the transports in `transports/` are untested starting points. The PC tools in `../hw/` (which use `proto/`, `portable/debugtool.py` and the vending server) have driven a real badge: `../HARDWARE.md` |

The byte-level reference is `../PROTOCOL.md`. This page is the short version: what to copy, what to call, what
to watch for.

## 1. Put it on the device

Copy `cyphercon53.py` and `selftest.py` to the device and run `selftest.py`. It needs no hardware and no other
files. The last line must be `selftest: ok`. If it is not, stop and look at which check failed: the cipher and
frame checks use values captured in 2022, so a failure there is a real incompatibility.

## 2. Give it a transport

Anything with these two methods:

```python
class MyIR:
    def write(self, data): ...        # send bytes over IR
    def read(self, timeout_ms): ...   # bytes that arrived, b"" if none within timeout_ms
```

Starting points for ESP32 MicroPython, CircuitPython, Linux lirc and the HackIR bridge are in `transports/`.
They are untested on hardware and take pin numbers as arguments. What has run on hardware: the PC tools in
`../hw/` (their own transport, `hw/transport.py`) through a HackIR and through a Cyphercon 9 badge acting as one
(`c9/hackir_bridge.py`, then `c9/hackir_tiny.py`); measured timing and the quirks of each are in `../HARDWARE.md`.

The IR layer in one paragraph: 3000 baud, 8N1, least significant bit first, on a carrier of about 38 kHz, where
carrier on means logic 0. A demodulating IR receiver's output is therefore a plain UART line at 3000 baud,
with one catch measured on real hardware: the receiver module ends long carrier bursts early, so a UART that
samples mid-bit reads some `0x00` bytes as `0x80`. Sample earlier in the bit (`c9/hackir_tiny.py` does it with a
PIO program on the RP2040), or expect checksum failures and ask again. To
transmit from hardware that wants on/off durations, `cc.to_pulses(frame)` gives them in microseconds starting
with "on"; `cc.from_pulses(durations)` goes the other way. Both are checked against Flipper recordings of real
2022 devices.

## 3. Pick a mode

### Badge mode

```python
import cyphercon53 as cc
badge = cc.Badge(my_id, my_key)       # id 0x000-0x1FF for a standard badge; key = 10 bytes
ir.write(badge.button())              # a button press: wakes the badge and sends a ping
cc.serve(badge, ir)                   # answers until interrupted
```

`Badge` follows the 2022 firmware's rules, including the ones that matter to a real vending machine:

- it answers a dump request from id `0x02FF` with its whole state and a fresh once;
- it confirms a spend request only if the id, the once from its last dump, the checksum and its funds all check;
- it earns one credit per new sender id, but only while awake. On a real badge that is 15 minutes after a
  button press: call `badge.button()` on a press and `badge.sleep()` when your timer runs out;
- `badge.power_cycle()` does what a reboot does (state kept, once back to zero, asleep).

Keys: each 2022 badge id has a key in `Tymkrs_Cyphercon_2020_keys.txt` (`cc.load_keys(text)`). A real 2022
vending machine only accepts a spend confirmation made with the key it holds for the id you claim.

### Vendo mode

```python
vendo = cc.Vendo(ir, keys, on_dispense=lambda row, col: motor(row, col))
badge = vendo.scan()                  # None if nothing answered
print(badge["id"], badge["credits"])
result = vendo.buy("42")              # the keypad code, without the enter key
```

`buy()` returns a dict whose `result` is one of `vended`, `insufficient`, `invalid`, `no_badge`,
`quest_not_done`, `special`, `no_reply`, `bad_confirm`, `rescan_failed`, `not_reduced`, `crashed`.

With no options `Vendo` makes the same decisions as the 2022 `Vendo_server.pl`. That was tested by putting the
same devices and key presses in front of both and comparing outcome and dispensed slot, across six server
variants. The options each change one rule:

| Option | Effect |
|---|---|
| `gate=False` | do not compare the price with the dump's balance before asking the badge |
| `rescan="spent"` | after the sale, require that spent rose by the amount requested |
| `rescan="none"` | a valid confirmation is enough |
| `credits_bits=16` | keep the balance as an unsigned 16-bit number |
| `quirks=False` | drop two 2022 bugs: ids containing byte `0x0A` cannot buy; a missing key ends the program |
| `items={...}` | your own price list: `index: (code, price, row, col)` |

Why you might want those is in `../RED_BADGE.md`.

### Evil mode

```python
evil = cc.EvilBadge(claimed_id, key_for_that_id, plan=0)
cc.serve(evil, ir)
```

Not a badge: it reports whatever balance suits it and completes the handshake correctly. Plans 0 to 2 are
described in the class docstring and in `../RED_BADGE.md` section 7.

## 4. Things that will bite you

1. **You hear yourself.** IR receivers see your own LED. `Vendo` drops frames from `0x02FF` and `Badge` drops
   frames from its own id; anything else you write must filter its own echo.
2. **Reply timing.** The 2022 badge waits about 25 ms before answering and a dump takes about half a second on
   air. The 2022 server waits 3 s for each reply. `serve()` adds the 25 ms.
3. **Both "not once" bytes must differ.** In a spend confirmation, bytes 7 and 8 must each differ from the
   corresponding byte of the once you last sent, or the server rejects it after you have debited.
4. **The seen bitmap must not change mid-purchase.** The server compares balances before and after. If your
   badge logs a new id between the two dumps, the sale is refused after the debit. This includes the vending
   machine's own id `0x02FF` the first time a waking badge hears it.
5. **Ids whose low byte is `0x0A`** cannot buy from the 2022 server at all (a regex bug on its side). Pick
   another id.
6. **An id with no key crashes the 2022 server.** 217 of the 768 ids have none. Do not claim one at a machine
   you care about.
7. **Do not send type `0A` (uber) twice to a real 2022 badge.** The second one locks its firmware until the
   battery is pulled, and it stays primed until the badge is factory-reset.
8. **The reset frame is a broadcast.** `cc.reset_frame()` wipes every real badge that can see your LED.

## 5. Check your port against the vectors

`python3 vectors_check.py` (or `micropython vectors_check.py`) runs the shared vectors against the core.
`../vectors/protocol_vectors.json` has frames, stream-parsing cases, cipher vectors (three from real 2022
traffic), dump layouts, complete handshakes with fixed random bytes, key-generation outputs, badge behaviour
scenarios and the item table. `../tests/test_portable.py` shows how each section is meant to be used. If you
port to another language, those vectors are the contract.

## 6. What is in the file

| Name | What it is |
|---|---|
| `build`, `parse`, `Parser` | frames: make one, check one, split a byte stream |
| `to_pulses`, `from_pulses` | bytes to and from IR on/off durations |
| `encrypt`, `decrypt` | the cipher (Speck round function, 40-bit words, 80-bit key, 26 rounds) |
| `pack_dump`, `unpack_dump`, `seen_count`, `server_credits` | the type-02 state dump |
| `request_plain`, `confirm_plain`, `price_to_request` | the spend handshake's plaintexts |
| `Badge`, `EvilBadge`, `serve` | badge side |
| `Vendo`, `ITEMS`, `load_keys` | vending side |
