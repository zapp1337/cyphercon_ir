# Key recovery for Cyphercon 5.3 badge keys

Every badge key in the 2022 game came from ten calls to Perl's `int(rand(255))` in the flashing script
(`cyphercon2020-pgm.pl`), with no `srand`. Perl's `rand` is `drand48` seeded with a 32-bit value, so a
whole flashing session is fixed by one 32-bit number, and a badge's key is fixed by (seed, position in
the session). Three tools use that:

| Tool | Input | Output | Time |
|---|---|---|---|
| `keyseed.py` | one known key (or a key file) | generator state, seed, position, every other key of that session | milliseconds |
| `oracle_scan` (C, CPU) | one sniffed spend request (type 3), ideally with its reply (type 4) | seed, position, key | minutes |
| `gpu_scan` (Metal, macOS) | same | same | seconds |

None of them attacks the cipher. The cipher (a Speck variant: 40-bit words, 80-bit key, 26 rounds) is
used as-is; the weakness is the key generator.

## Build

    make            # oracle_scan everywhere; gpu_scan as well on macOS
    ./oracle_scan --selftest

`oracle_scan` is plain C with pthreads. It uses NEON on arm64 and falls back to scalar code elsewhere
(or with `-DNO_NEON`). `gpu_scan` needs macOS with Metal; the shader is compiled at run time, so Xcode is
not required.

## 1. From one key to the whole session: `keyseed.py`

    python3 keyseed.py 27de614313f70a4147ea
    python3 keyseed.py --keyfile Tymkrs_Cyphercon_2020_keys.txt --json sessions.json

The ten key bytes pin ten consecutive generator states to narrow intervals. The states are linked by
the generator's recurrence, so they form a point of a 10-dimensional lattice; LLL reduction and Babai
rounding find it directly. Walking the generator backwards to a state ending in `0x330E` gives the seed
and the position.

On the published key file: 589 of 589 entries are explained, in 49 sessions from 48 distinct seeds, in
about 3 seconds. The longest session has a key at position 99.

A key that did not come from the generator (for example the firmware's built-in default
`0102030405f0e0d0c0a0`) is reported as such.

## 2. From sniffed traffic to a key: `oracle_scan` and `gpu_scan`

What you need from the air (all of it is sent in the clear or is the encrypted block itself):

- the badge id and the two "once" bytes from the dump (type 2) the badge sent just before the sale,
- the spend request (type 3) the vending machine sent,
- optionally the badge's reply (type 4), which removes any doubt about a hit.

Example (the frames are from a 2022 capture; the answer is seed 4245513479, position 9):

    ./oracle_scan --type3 536d6173683f000302ff758f477dd59482a8c5bbe6 \
                  --type4 536d6173683f030401b576460019673a1704f8750a \
                  --badge-id 0x01b5 --dump-once 6ca3
    MATCH seed32=4245513479 (0xfd0d6507) key_index=9 key=bcef2dd267562918292c type3_plain=01b56ca30001b281b552 credits=1 vendo_once=b281b5

For every (seed, position) the tool regenerates the candidate key, decrypts the request and checks that
the plaintext carries the right badge id and once bytes and a valid checksum. Without a type-4 frame it
also requires the price to be one from the 2022 table (`--credits` overrides the list).

The search runs position-major: position 0 for every seed, then position 1, and so on, because most
badges sit early in their session. `--seed-major` restores the old order. A run can be split
(`--start`, `--end`, `--first-key`, `--keys-per-seed`) and resumed (`--skip-units`).

`gpu_scan` takes the same inputs and prints the same result lines.

### Measured

On an Apple M5 Pro (15 cores), searching all 2^32 seeds and 104 positions (the CPU tool works in
groups of 16 positions, so it actually covers 0..111):

| | Rate | Blind recovery of the example above | Whole space (worst case) |
|---|---|---|---|
| `oracle_scan` | about 850 million keys/s | 79.8 s | about 9 minutes |
| `gpu_scan` | about 4.56 billion keys/s | 15.0 s | about 98 s |

"Whole space" is 2^32 x 104 candidates divided by the measured rate; it was not timed as one run.

## What this means for a challenge designer

- A 32-bit seed is searchable in seconds whatever the cipher is. Seed the key generator from the
  operating system's random source (`/dev/urandom`), or derive each key from a secret master key and
  the badge id with a real KDF.
- If the weak generator is the intended puzzle, it works well as one: one sniffed sale is enough, the
  search is embarrassingly parallel, and the lattice step makes a satisfying second stage (one key
  leaks every badge flashed in the same session).
- Tests for these tools are in `../tests/test_cracker.py`.
