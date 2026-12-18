# The protocol core in C99

`cyphercon53.h` and `cyphercon53.c` are a port of `../cyphercon53.py`: frames and the stream parser, IR pulse
trains, the cipher, the dump layout, the badge model, the evil badge and its plans, a serve step function and
the vending-machine logic with the same options. Copy the two files into a firmware project; nothing else is
needed.

- No `malloc`, no `stdio`, no globals. The only headers are `<stdint.h>`, `<stddef.h>`, `<string.h>` (for
  `memcpy`, `memmove`, `memset`, `memcmp`, `strcmp`).
- All state is in structs you own, so several badges or machines can run side by side.
- Nothing touches hardware and nothing sleeps. You supply four callbacks in a `cc53_io`: `read`, `write`,
  a millisecond clock, and a random source.
- Sizes on a 64-bit host: `cc53_badge` 152 bytes, `cc53_evil` 48, `cc53_server` 464, `cc53_vendo` 728
  (smaller where pointers are 32 bits). The largest thing the core puts on the stack is one decoded dump,
  140 bytes.

The header is the reference; it is meant to be read top to bottom. `examples/loopback.c` shows the wiring:
a vendo, a badge and an evil badge in one program with a byte queue for a link.

## Safety rules the core keeps, and the ones your app must keep

The core never transmits on its own: `cc53_vendo_init`, `cc53_serve_badge` and `cc53_serve_evil` send nothing,
a served device writes only in answer to a frame it received, and the vendo writes only inside
`scan`, `buy`, `start_quest` and `clear_egg`.

Two frame types damage real 2022 badges, and the core will build either if asked:

- type `0xDE`, `cc53_reset_frame()`: a broadcast that factory-resets every badge that can see your LED;
- type `0x0A`: the second one a badge receives hangs it until its battery is pulled, and it stays primed.

Keep them off by default and behind a separate, deliberate confirmation. `cc53_is_destructive(type)` names the
two types; `guarded_tx()` in `examples/loopback.c` is the pattern (one transmit routine, an `armed` flag that a
long button hold sets and one transmission clears).

## Differences from the Python core

| Python | C |
|---|---|
| `Badge.on_frame` returns a list | at most one reply frame, written to `out`; the return value is its length (the Python badge never returns more than one either: the tests assert it) |
| `serve()` loops and sleeps 25 ms before a reply | `cc53_serve_step()` does one read and returns; a reply is held until the clock says 25 ms have passed |
| `Vendo.scan` / `Vendo.buy` block | `cc53_vendo_scan` / `cc53_vendo_buy` block the same way (waiting only inside your `read`); `..._begin` + `cc53_vendo_poll` do the same work one read at a time |
| `buy()` returns a dict | a `cc53_result`; the details are in `vendo.sale` |
| `Vendo.sales`, `Vendo.log` lists | `vendo.n_sales`, `vendo.sale.sold_to`, and an optional `on_trace` callback per frame |
| `EvilBadge.requests` list | `evil.last_request`, `evil.n_requests` |
| `keys` dict, `load_keys(text)` | a `key_for(user, id)` callback; `cc53_parse_key_line` reads one line of the key file |
| item table: dict by index | array, item `i` at `[i - 1]`; a `NULL` code leaves a hole |
| `to_pulses(b"")` is `[0]` | no bytes give no pulses |
| `price_to_request` takes any integer | takes a `uint32_t` (a price is never negative when it is used) |
| `credits_bits` any size | 0 (signed) or 1 to 31 |
| ids above `0x2FF` make `Badge()` raise | accepted; such a badge never sets its own seen bit |

## Tests

From the `analysis` folder:

```
make -C portable/c            # build/libcyphercon53.a and the shared library, -std=c99 -Wall -Wextra -Wpedantic -Werror
make -C portable/c test       # tests/test_c_core.py: shared vectors, then C against the Python core
make -C portable/c sanitize   # the same tests and the example under -fsanitize=address,undefined
make -C portable/c example    # examples/loopback.c
make -C portable/c targets    # compile-only: 16-bit int, big-endian, ARM, RISC-V, Xtensa
make -C portable/c mutants    # 73 deliberate bugs, one at a time: the tests must fail for each
```

`tests/test_c_core.py` drives the shared library through `ctypes`. It checks every section of
`../../vectors/protocol_vectors.json` that either core implements, then feeds the same random input to both
cores and compares bytes and state: frames, the parser under arbitrary chunking, pulse trains, the cipher,
dumps, the badge, the evil badge with a shared random source, serve, and purchases through all four pairings
of C or Python vendo with C or Python device.

Not run anywhere yet: real hardware, a big-endian machine, a 16-bit machine (the last two are compile-checked
only).
