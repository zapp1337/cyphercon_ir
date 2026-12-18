# Firmware change: a byte-level IR link for badge programs

**Not compiled, not run.** No Rust or ESP-IDF toolchain was available where this was written. The diff was
made by editing a private copy of the firmware sources and has only been checked to apply cleanly to commit
`595a286` of the Tengucon 3.0 badge repository (`https://github.com/Maka8295/Badge2026`). Expect to fix a
compile error or two; section 5 lists where they are most likely.

`badge-ir-api.patch` adds four functions to the API the firmware offers to programs loaded from the SD card
(`../badge_ir.h`): `badge_ir_version`, `badge_ir_send`, `badge_ir_recv`, `badge_ir_flush`. They carry bytes as
3000 baud 8N1 on a 38 kHz carrier, carrier on = logic 0: the physical layer of the Cyphercon 5.3 (2022) badge.
The stock firmware gives programs no IR at all, so the flamingo app (`../app/flamingo`) cannot load without
this change.

## 1. Files the patch changes

Paths are from the repository root; apply with `git apply badge-ir-api.patch` (or `patch -p1`) there.

| File | Change |
|---|---|
| `firmware/rs/src/elf/ir_link.rs` | **new** (204 lines): `encode()` turns bytes into carrier on/off times; `Receiver` owns UART1 on the IR-IN pad |
| `firmware/rs/src/elf/api.rs` | four `extern "C"` functions, four entries in `SYMBOLS`, `SYMBOL_COUNT` 11 -> 15 |
| `firmware/rs/src/elf/context.rs` | the context a running program sees also holds the firmware's `Ir` and a `Receiver`; new `with_ir()` |
| `firmware/rs/src/elf/mod.rs` | `mod ir_link;` and `elf::run(path, display, keys, ir)` takes the IR driver |
| `firmware/rs/src/explorer/mod.rs` | `key`, `list_key`, `open_selected`, `run` pass `ir: &mut Ir` down to `elf::run` |
| `firmware/rs/src/main.rs` | one line: the Files app's key handler is given `&mut self.ir` |
| `firmware/sdk/badge_ir.h` | **new**: the header for programs (identical to `../badge_ir.h`) |
| `firmware/sdk/README.md` | one paragraph about `badge_ir.h` |

Nothing else changes: no new crate, no `Cargo.toml` or `sdkconfig` change, `ir/rmt.rs` is untouched.

## 2. How it works, and the firmware lines it follows

**Sending** goes through the firmware's own IR driver, unchanged. `badge_ir_send` builds a list of
(mark, space) pairs in microseconds and calls `ir::Ir::send(&signal, 38_000)`
(`rs/src/ir/rmt.rs:60-72`): that function applies the carrier (line 62), converts the pairs to RMT symbols
(63, 106-116), pads the one length that trips the RMT interrupt (64, `rs/src/rmt_padding.rs`), transmits and
waits (65-71), and flashes the activity LED (61). The badge's own apps call it the same way, with
microsecond values as ticks (`rs/src/hunt/ir_swap.rs:10-15, 41`). A byte becomes a start bit (mark), eight
data bits least significant first (0 = mark) and a stop bit (space); neighbouring equal bits merge, so a mark
or a space is at most 9 bits = 3000 us, inside the `u16` ticks and the 32 767-tick limit (`rmt.rs:15, 128-130`).
Edges are rounded on the ideal 333.33 us grid, so a 145-byte frame is 483 333 us long, not 482 850. The
longest frame (145 bytes of `0x55`) is 725 pairs and 0.48 s, inside `SEND_TIMEOUT` (2 s, `rmt.rs:18`).

**Receiving** does not use RMT. The firmware's receive path stores at most `MAX_PAIRS` = 192 pairs
(`rs/src/ir/signal.rs:3`, `rmt.rs:49`), ends a capture after 12 ms of silence (`rmt.rs:20`) and has to be
re-armed by a poll after each capture (`rmt.rs:74-82`). A 2022 state dump is 145 bytes: 173 to 181 pairs for
a badge with an almost empty or a completely full contact list, about 260 for one that has met 100 badges,
725 at worst. And a reply starts 25 ms after the request, while the capture of the request's own echo is
still waiting for its 12 ms of silence. So instead: the TSOP38238's output (idle high, low while it sees
carrier) is already a UART line at 3000 baud, and the patch attaches UART1's receiver to that pad
(`uart_driver_install`, `uart_param_config`, `uart_set_pin(1, none, 43, none, none)`), with a 1024-byte
driver buffer, the receive threshold set to 1 byte and the idle timeout to 2 byte times so bytes are
available a few milliseconds after they arrive. `badge_ir_recv` is `uart_read_bytes` for one byte with the
timeout, then whatever else `uart_get_buffered_data_len` reports.

**Reaching the driver from a program.** Programs run on the main task inside `elf::run`
(`rs/src/elf/mod.rs:15-20`), which the Files app calls (`rs/src/explorer/mod.rs:158`). The API functions
find the screen and the keys through a thread-local context that exists only while a program runs
(`rs/src/elf/context.rs:59-76`). The patch adds the IR driver to that context the same way (a raw pointer made
from a `&mut` borrow that outlives the program), which is why `&mut self.ir` has to travel from
`rs/src/main.rs:295` through the four explorer functions.

## 3. Coexistence with the firmware's own IR use

- **GPIO44 (IR-OUT)** keeps its single owner, the RMT transmit channel created first thing in `main()`
  (`rs/src/main.rs:134-138`, HARDWARE.md "IR"). The patch transmits only through `Ir::send`.
- **GPIO43 (IR-IN)** stays attached to the RMT receive channel. UART1's receive signal is routed to the same
  pad through the GPIO matrix, which feeds one pad to any number of peripheral inputs; the RMT channel's
  input inversion (`rmt.rs:40-44`) is a property of its own signal, not of the pad, so the UART sees the line
  uninverted. The UART exists only from a program's first `badge_ir_*` call until the program returns: the
  `Receiver` is dropped with the program's context and its `Drop` calls `uart_driver_delete`.
- **The pad stays input-only.** HARDWARE.md and `rmt.rs:51-56` explain why GPIO43's output must be off. After
  attaching and after removing the UART the patch repeats the firmware's own call,
  `gpio_set_direction(43, GPIO_MODE_INPUT)` (`rmt.rs:55`), which also keeps the pad's input enabled for RMT.
- **UART0 is not touched.** Its pins are the IR pins and the console is USB Serial/JTAG
  (`rs/sdkconfig.defaults:1`, HARDWARE.md line 25). No firmware source uses a UART at this commit, so UART1 is
  free. Its transmit, RTS and CTS signals are given no pad (`UART_PIN_NO_CHANGE`), so GPIO17/18 (keyboard
  mux) are not affected.
- **Stale captures.** While a program uses the link, an RMT capture left armed by the IR blaster or the
  badge swap app can fill with what the program sends or hears. Both apps already discard what they cannot
  use: learning starts by draining captures (`rs/src/irapp/learn.rs:24`) and badge swap checks a header, a
  magic byte and a checksum (`rs/src/hunt/ir_swap.rs:76-88`).
- One difference that may remain after a program has used the link: depending on the ESP-IDF version,
  `uart_set_pin` switches on GPIO43's internal pull-up (about 45 kOhm). The TSOP38238's output has its own
  pull-up to the same 3.3 V rail (30 kOhm in the part's data sheet, from memory), so this should not matter;
  the patch does not try to restore the previous pull setting because it cannot read it portably.

## 4. Build and flash, with the upstream Makefile

Needs what `firmware/README.md` ("Build from source") lists: ESP-IDF v6.0.3 in `~/esp/esp-idf`, the Rust
Xtensa toolchain from `espup`, `ldproxy`, `espflash`, `uv`. None of this was available here. **Back the badge
up first** (`make dump` writes the whole flash to `dumps/`).

```
cd Badge2026
git apply /path/to/analysis/portable/tengu/firmware-patch/badge-ir-api.patch
cd firmware
make rs-build        # hunt, then cargo build --release          (Makefile lines 12-18)
make rs-flash        # espflash flash --monitor                  (Makefile lines 31-32)
```

or, to keep saved settings on a badge in use, `make release` then `make flash-app` (Makefile lines 25-29 and
55-58). Then build the app (`../README.md`, "Build and install").

## 5. ESP-IDF facilities relied on, and what was assumed about them

| Facility | Used as | Assumption that could not be checked here |
|---|---|---|
| RMT TX with carrier, through esp-idf-hal `TxChannelDriver` | `Ir::send`, existing code | none new; transmit accuracy at 333 us per bit is what RMT's 1 us tick gives |
| UART driver: `uart_driver_install`, `uart_param_config`, `uart_set_pin`, `uart_set_rx_full_threshold`, `uart_set_rx_timeout`, `uart_flush_input`, `uart_read_bytes`, `uart_get_buffered_data_len`, `uart_driver_delete` | raw calls through `esp_idf_svc::sys`, the way `rs/src/sd.rs` calls FatFs | that esp-idf-sys generates these names for ESP-IDF 6.0.3 (they are long-standing driver functions, but the generated bindings were not seen) |
| `sys::uart_config_t { baud_rate, data_bits, parity, stop_bits, flow_ctrl, ..Default::default() }` | 3000 baud 8N1 | that the struct has these five fields and derives `Default` (`esp_elf_t::default()` in `rs/src/elf/loader.rs:99` shows the bindings derive it); that a zero clock-source field selects the default clock (how `uart_param_config` treated it in ESP-IDF 5.x, from memory; 6.0.3 was not read). If 6.0.3 rejects it, set the clock source field to the APB or XTAL clock explicitly |
| constants `uart_word_length_t_UART_DATA_8_BITS`, `uart_parity_t_UART_PARITY_DISABLE`, `uart_stop_bits_t_UART_STOP_BITS_1`, `uart_hw_flowcontrol_t_UART_HW_FLOWCTRL_DISABLE`, `gpio_mode_t_GPIO_MODE_INPUT` | config values | bindgen's `<enum>_<name>` naming, as in the existing `sys::gpio_mode_t_GPIO_MODE_INPUT` (`rmt.rs:55`) |
| `sys::uart_port_t` given as the literal `1` | UART1 | works whether the type is generated as an integer alias of an enum or of `int` |
| `sys::configTICK_RATE_HZ`, `sys::TickType_t` | milliseconds to RTOS ticks | that the constant is generated (esp-idf-hal's own delay code depends on it). Timeouts have tick resolution: 10 ms |
| GPIO matrix: one pad to two peripheral inputs | UART1 RX and RMT RX on GPIO43 | standard on the ESP32-S3; ESP-IDF may log a "GPIO 43 is not usable, maybe conflict with others" warning when the second driver claims the pad |
| 3000 baud on UART1 | receive | the ESP32-S3 UART divider reaches it from the 80 MHz clock through its pre-divider |

Rust details most likely to need a touch-up: the type of `sys::uart_port_t` in `const UART_PORT`, the exact
integer types of the `uart_*` arguments (`c_int` vs `u32`), and `u64::div_ceil` (stable since Rust 1.73).

## 6. What was checked here, and what was not

Checked (`tests/test_tengu_app.py`, class `FirmwarePatch`):

- the patch applies cleanly to a copy of the files from commit `595a286`, without fuzz; after it, `SYMBOL_COUNT`
  equals the number of table entries plus the terminator (15 = 14 + 1); the header it adds is `../badge_ir.h`;
- `encode()`'s algorithm, transliterated line for line into Python: its output decodes back to the same bytes
  with the protocol core's `from_pulses`, every mark and space is 1 to 3000 us, a frame's total length is exact,
  each duration is within 4 us of the core's `to_pulses`, and 145 bytes of `0x55` give 725 pairs.

Not checked: that the Rust compiles; anything on a badge. In particular not measured: whether the TSOP38238
follows a 0.48 s dump without errors (it is built for short remote-control bursts; its gain control may cut
range on long frames), whether the badge hears its own LEDs (the app works either way), how early after a
request `uart_read_bytes` hands over the last byte, and whether a 2022 badge accepts RMT-timed bits (333 us
+/- 1 us).
