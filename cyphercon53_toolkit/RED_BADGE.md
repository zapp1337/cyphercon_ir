# Red Badge: the vending server's winning conditions

The attacker throughout is an **evil badge**: a device in the badge socket that is not a badge, holds every
per-badge key (they are public), keeps the cryptography valid, and sends whatever the server's Perl will accept.
Real badge firmware does not matter here. Line numbers are `Cyphercon-5_3-2022/perl/Vendo_server.pl` as published.

Every number in this document comes from running the server's own source lines
(`harness/perl_conditions.pl` cuts them out of the file and evaluates them) or from running the whole unmodified
server against the evil badge (`harness/attacks.py`). Nothing was run against a real machine.

## 1. Bottom line

1. There is exactly one way the server sends "dispense row 1 column 1": the keypad code `1337` taking the purchase
   branch. That branch has three conditions in sequence: the **gate** (line 429), the **handshake** (467-565), and
   the **rescan check** (573).
2. The Perl overflow is real. Lines 436-437 turn the price 65536 into a request for 4096 credits. Whoever pays
   that request ends with a negative balance, and a negative balance shows on the 7-segment display with the minus
   as one small segment, so it reads as positive.
3. On the published file none of that is reached. The gate comes first, and no device can pass it: the dump
   format tops out at 768 credits and the gate wants 65536 (or 4096). This holds for an evil badge with every key.
4. The published file differs from the designer's own notes in exactly the two lines that block the win. The
   design workbook says not to gate on the balance, and to verify afterwards that *spent went up by the amount
   requested*. On a server written that way the reported finding works as described, with an unmodified badge and
   no key (section 6).
5. Across 24 server variants the evil badge takes the Red Badge on 14. On every variant that keeps the gate with
   signed credits, nobody takes it, whatever the price and whatever the rescan rule (section 7).

Whether the machine at the event ran the published file cannot be settled from the published files. Section 8
gives a two-minute, non-destructive test for a live machine.

## 2. The only path to the dispense command

The server writes to the controller board through one function, and builds a dispense command on one line (593).
The row and column come from two constant arrays indexed by the item number. Only item 33 has (1, 1), and only the
string `1337` maps to item 33.

For a badge that has been scanned (`$badge_ready == 1`) and the keys `1 3 3 7 enter`:

| Step | Lines | What the server does | Who decides the outcome |
|---|---|---|---|
| 0 | 812-939 | Scan: asks for a dump, parses 138 bytes, computes `credits` | evil badge writes the dump |
| 1 | 355-422 | Item 30 and codes 34-38 are handled separately; item 33 falls through | constant |
| 2 | **429** | **Gate:** `price <= credits && price > 0 && row >= 0 && col >= 0` | credits from step 0 |
| 3 | 436-437 | Price to two request bytes | constant: 65536 becomes `10 00` |
| 4 | 439-451 | Three random bytes, checksum, encrypt with the key of the id in the dump | server |
| 5 | 467-524 | Send type `03`; wait up to 3 s for a reply of exactly 30 characters, type `04` | evil badge replies |
| 6 | 537-565 | Decrypt; checksum, id, the three random bytes, the two price bytes must match; two bytes must differ from the old once | evil badge, needs the key |
| 7 | 570-571 | Remember old credits; scan again | evil badge writes a second dump |
| 8 | **573** | **Post-check:** `old credits - price == new credits` | second dump |
| 9 | 577-593 | Log the sale; send dispense (row, col) | server |

Steps 5 to 8 are entirely in the evil badge's hands once it has the key. Step 2 is the only one it cannot satisfy.

## 3. Each condition, evaluated

### 3.1 Credits (step 0, line 935)

```perl
${$badge_info}{"credits"} = ${$badge_info}{"interaction_cnt"} - hex(${$badge_info}{"spent"});
```

`interaction_cnt` is the number of 1 bits in dump bytes 36 to 131 (96 bytes, lines 924-933). `spent` is two bytes
printed as four hex digits (line 911). Run on 20,005 dumps with every other byte random, and on the four corner
cases, credits depended on nothing else. Evaluated over every possible input, 769 bit counts by 65,536 spent
values, the line takes 66,304 distinct values:

**-65535 to 768.**

Perl does this subtraction in signed arithmetic. It does not wrap.

### 3.2 The gate (step 2, line 429)

```perl
if($vend_costs[$vend_inputs{$keypad_buffer}] <= $badge_info{"credits"} && $vend_costs[...] > 0 && $vend_row[...] >= 0 && $vend_col[...] >= 0){
```

Evaluated for all 38 codes at all 66,304 reachable credit values:

- items 1 to 32: true exactly when credits >= price;
- **item 33: true for no credit value**, at price 65536 and equally at price 4096;
- a negative credit value passes the gate for no item.

This is where the evil badge stops. It is not a matter of cleverness in the dump: the largest number line 935 can
produce is 768.

### 3.3 The overflow (step 3, lines 436-437)

```perl
$creditH = chr(hex(substr(sprintf("%04X",$vend_costs[...]), 0, 2)));
$creditL = chr(hex(substr(sprintf("%04X",$vend_costs[...]), 2, 2)));
```

`%04X` is a minimum width. `sprintf("%04X", 65536)` is `"10000"`, five characters. Characters 0-1 are `10`,
characters 2-3 are `00`, and the fifth is dropped: **the request asks for `0x1000` = 4096 credits.** Every price
from 0 to 65535 is sent unchanged; 65536 is the only reachable price that is not.

(The same lines would turn the negative prices of codes 34-38 into `0xFFFF`, because `%X` prints a negative
number as its two's complement. Those codes are handled at lines 364-422 and never get here.)

### 3.4 The handshake (steps 5-6)

With the key, the evil badge decrypts the request, reads the three random bytes and the price bytes, and builds
the reply the server expects. Nothing here limits it. Without the key it cannot: the reply must echo three random
bytes inside a block encrypted under the server's copy of the key.

### 3.5 The post-check (step 8, line 573)

```perl
if(($temp - $vend_costs[$vend_inputs{$keypad_buffer}])  == $badge_info{"credits"}){
```

The server compares against the table price, 65536, not the 4096 it asked for. So:

| Credits before | Credits the second dump must show |
|---|---|
| 768 | **-64768** |
| 767 | -64769 |
| 100 | -65436 |
| 0 | not expressible (below -65535) |

-64768 is expressible: 767 seen ids and spent `0xFFFF` gives 767 - 65535. This is the "negative credits" of the
reported finding. A badge that honestly paid the 4096 it was asked for would show 768 - 4096 = -3328 and fail.

### 3.6 How a negative balance is displayed

Fed a dump with 768 seen and spent `0xFFFF`, the unmodified server:

- stores `-64767` in the database;
- scrolls `you hAvE -64767` across the four-digit display. The minus is the single middle segment of one digit
  (`$translate{"-"} = 0b00000001`, line 1643). It is on the glass for four scroll steps of a quarter second and
  then the panel shows bare digits: `6476`, `4767`. A balance of -4096 fills the panel with exactly `4096`;
- sends the raw dump to the display computer, whose software is not published. If that program computes the
  balance itself in 16-bit arithmetic it would show a large positive number.

None of these feed back into the gate. The gate reads the signed number.

## 4. Where a negative number becomes positive in this file

| Lines | Expression | Applies to | Reaches the credit comparison? |
|---|---|---|---|
| 436-437 | `sprintf("%04X", n)` | the price | no; it produces the request bytes |
| 448 | `(256 - $checksum & 0xFF) & 0xFF` | packet checksum | no |
| 1272, 1326, 1331 | `$int32_ak >> 8` on a negative accumulator | cipher borrow | no |
| 1643 | `-` drawn as one segment | what a person reads | no |

There is no bitwise operation, `%X`, `chr`, `hex` or unsigned conversion anywhere on the path from the dump bytes
to line 429.

## 5. The evil badge against the published file

Run (`attacks.py E4`, part a): evil badge claims 768 seen, spent 0, id `0x01B5`, key known.

1. Server scans: credits 768.
2. `1337` enter. Server prints `Insuffcient credits`, shows `65536 credits ...` on the display.
3. No type `03` frame is sent. The evil badge is never asked anything it could answer.

The same happens for every dump tried. An independent reviewer also replaced the whole controller board with a
hostile one that fuzzed every reply to the server (two 70-second runs): ordinary items were dispensed, slot
(1, 1) never.

## 6. The reported finding, reconciled

"An overflow in the Perl; Perl has shenanigans and the IR protocol has shenanigans; you end up with negative
credits that are displayed as positive."

Each part is real, and together they are a complete win on one particular server: the one the design workbook
describes. That server has no line-429 gate ("do NOT verify the badge has enough credits using this number ...
use for display only") and its rescan rule is "verify the 'spent credits' counter went up by the requested
amount" (workbook, "crypto and credits", step 9). Run against a copy of the real server changed in just those two
places, with the price left at 65536 (variant 10 below), an **unmodified badge with no key** wins:

1. *IR shenanigan.* The reset frame (type `DE`) clears a badge's seen bitmap but not the running count its
   firmware checks spends against. Reset, con-start, button press, re-farm, six times without a power cycle, and
   that count passes 4096 while the dump still shows 767.
2. Type `1337`. With no gate the server builds the request.
3. *Perl shenanigan.* 65536 goes out as `10 00`: 4096.
4. The badge sees `count - spent >= 4096`, debits 4096 and confirms.
5. Rescan: spent rose by 4096, which is the amount requested. The server vends.
6. *Negative shown as positive.* The badge now reports 767 seen and 4096 spent: -3329 credits, which the display
   scrolls with a one-segment minus.

On the published file the same attempt stops at step 2 (line 429). If only the gate were removed it would stop
at step 5, because the published line 573 checks the balance against the table price, 65536, and an honest badge
that paid 4096 does not match; that is the case where the dump has to lie, either from an evil badge or from a keyless relay in front of a
real one (variant 2).

| Claim | On the published file |
|---|---|
| The price overflows | True, but unreachable: lines 436-437 run only after the gate |
| The IR protocol lets a badge honour 4096 | True of the firmware; irrelevant while the server never asks |
| Negative credits look positive | True on the 7-segment display (3.6) |
| The Red Badge can be bought | No. Line 429 is false for every dump |

## 7. Winning, by server variant

Four things were varied, each a one-line edit to a generated copy of the real server
(`harness/attacks.py server_variant`), and every combination was run against four attackers
(`harness/red_matrix.py`, results in `build/red_matrix.json`):

- **Price** of item 33: 65536 (published) or 4096.
- **Gate** at line 429: present (published) or removed (design workbook).
- **Credits** at line 935: signed (published) or 16-bit, `& 0xFFFF` (what the workbook's "65536 (0xFFFF)" assumes).
- **Rescan rule** at line 573: the balance fell by the table price (published); spent rose by the amount
  requested (workbook); or no rescan rule at all, a valid reply is enough (the designer's IR test tool,
  `Cyphercon_2020_test.pl:532-548`).

Attackers: a **stock badge** with an IR transmitter and no key (its tricks are spoofed pings and the reset
frame, including a reset fired at it while it sits in the socket); a **keyless relay** (a socket device that
forwards the encrypted frames to that stock badge and rewrites only the cleartext dump); a **stock badge whose
own key is known**; and the **evil badge** (no badge at all, one key, any dump).

| # | Price | Gate (429) | Credits (935) | Rescan rule (573) | Stock badge | Keyless relay | Stock badge + own key | Evil badge |
|---|---|---|---|---|---|---|---|---|
| 1 (published) | 65536 | present | signed | balance (published) | no | no | no | no |
| 2 | 65536 | removed | signed | balance (published) | no | **yes** | no | **yes** |
| 3 | 4096 | present | signed | balance (published) | no | no | no | no |
| 4 | 4096 | removed | signed | balance (published) | **yes** | **yes** | **yes** | **yes** |
| 5 | 65536 | present | 16-bit | balance (published) | no | no | no | no |
| 6 | 65536 | removed | 16-bit | balance (published) | no | no | no | no |
| 7 | 4096 | present | 16-bit | balance (published) | **yes** | **yes** | **yes** | **yes** |
| 8 | 4096 | removed | 16-bit | balance (published) | **yes** | **yes** | **yes** | **yes** |
| 9 | 65536 | present | signed | spent (workbook) | no | no | no | no |
| 10 | 65536 | removed | signed | spent (workbook) | **yes** | **yes** | **yes** | **yes** |
| 11 | 4096 | present | signed | spent (workbook) | no | no | no | no |
| 12 | 4096 | removed | signed | spent (workbook) | **yes** | **yes** | **yes** | **yes** |
| 13 | 65536 | present | 16-bit | spent (workbook) | no | no | no | no |
| 14 | 65536 | removed | 16-bit | spent (workbook) | **yes** | **yes** | **yes** | **yes** |
| 15 | 4096 | present | 16-bit | spent (workbook) | **yes** | **yes** | **yes** | **yes** |
| 16 | 4096 | removed | 16-bit | spent (workbook) | **yes** | **yes** | **yes** | **yes** |
| 17 | 65536 | present | signed | none (test tool) | no | no | no | no |
| 18 | 65536 | removed | signed | none (test tool) | **yes** | **yes** | **yes** | **yes** |
| 19 | 4096 | present | signed | none (test tool) | no | no | no | no |
| 20 | 4096 | removed | signed | none (test tool) | **yes** | **yes** | **yes** | **yes** |
| 21 | 65536 | present | 16-bit | none (test tool) | no | no | no | no |
| 22 | 65536 | removed | 16-bit | none (test tool) | **yes** | **yes** | **yes** | **yes** |
| 23 | 4096 | present | 16-bit | none (test tool) | **yes** | **yes** | **yes** | **yes** |
| 24 | 4096 | removed | 16-bit | none (test tool) | **yes** | **yes** | **yes** | **yes** |

Reading it:

- **Gate present, signed credits (rows 1, 3, 9, 11, 17, 19): nobody, ever.** Price and rescan rule make no
  difference. This is the published server's situation.
- **Gate removed:** the evil badge wins every time except row 6 (16-bit credits can never fall by 65536).
- **Gate present but 16-bit credits, price 4096 (rows 7, 15, 23):** winnable by everyone, including a stock badge
  with no key. The trick is to get the dump to show more spent than seen, which 16 bits reads as about 65535
  credits. An evil badge just says so. A stock badge gets there by being hit with the reset frame *while it sits
  in the socket* and then buying a 1-credit item: the server's gate uses the balance from the scan at insertion,
  the firmware still has its old count and pays, and the next dump shows 0 seen, 1 spent.
- **Rescan rule "spent" or "none" with the gate removed:** even a stock badge with no key wins, at either price.
- **Price 4096 alone (row 3) changes nothing.**

Of the 24 variants the evil badge wins 14, the keyless relay 14, a stock badge with its own key 13 and a stock
badge alone 13.

What the evil badge sends on each kind of winning server (`proto/evil.py`; it steps through these itself):

| Plan | Dump before | Confirms request | Dump after | Wins rows |
|---|---|---|---|---|
| plain | 768 seen, spent 0 | whatever is asked | 768 seen, spent + request | 4, 10, 12, 14, 16, 18, 20, 22, 24 |
| red-65536 | 768 seen, spent 0 | `10 00` | 767 seen, spent `FFFF` (-64768 = 768 - 65536) | 2 |
| wrap | 0 seen, spent 1 (65535 in 16 bits) | whatever is asked | 0 seen, spent 1 + request | 7, 8, 15, 23 |

The edits themselves:

```
gate      line 429   if($vend_costs[...] <= $badge_info{"credits"} && $vend_costs[...] > 0 ...
                ->   if($vend_costs[...] > 0 ...
price     line 78    ..., 25, 25, 65536, -1, ...   ->   ..., 25, 25, 4096, -1, ...
credits   line 935   ... = ...{"interaction_cnt"} - hex(...{"spent"});   ->   ... = (... - hex(...)) & 0xFFFF;
rescan    line 573   ($temp - $vend_costs[...]) == $badge_info{"credits"}
                ->   (hex($badge_info{"spent"}) - $old_spent) == ((ord($creditH) << 8) | ord($creditL))     [spent]
                ->   1                                                                                      [none]
```

### 7.1 The same variants as flags of one server

The four edits also exist as command-line flags of one file,
`../cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl`: a copy of the published server in which every change
is off by default, so that no flags is the published server. Its `README.md` gives, for each flag, the published
line, the code before and after, and the reason; `flags.diff` beside it is the whole difference.

| Matrix column | Published value (no flag) | Other value and its flag |
|---|---|---|
| Price | 65536 | 4096: `--red-price=4096` |
| Gate (429) | present | removed: `--no-credit-gate` |
| Credits (935) | signed | 16-bit: `--unsigned` |
| Rescan rule (573) | balance | spent (workbook): `--postcheck=spent`; none (test tool): `--postcheck=none` |

Row 1 is no flags; row 10, the workbook's server, is `--no-credit-gate --postcheck=spent`.
`python3 harness/red_matrix.py --flagged` runs the matrix on that file with flags in place of generated copies;
all 24 rows came out as in the table above (`build/red_matrix_flagged.json`). `tests/test_server_flags.py`
re-runs all 24 when `FLAGS_FULL_MATRIX=1` is set; a default run re-runs 11 of them and compares the stored
results. In the harness, `flagged_server(...)` in `harness/attacks.py` takes the arguments
of `server_variant(...)`. The flagged file also has five defect fixes and the path and port settings as flags;
none of those is a matrix column.

## 8. Which server is a live machine running?

Neither test changes anything on the machine.

1. No badge inserted, type `1337` enter. The display shows the price (line 345): `65536` or `4096`.
2. Insert the evil badge on plan "plain" (768 credits), type `1337` enter, and watch the IR:
   - no frame, and "insufficient" on the display: the gate is present and the balance is signed. Variant A or B.
     Nothing sent over IR can win.
   - a type `03` frame: the gate is gone. Variant C or D. Step plans until it vends.
3. If step 2 showed "insufficient", re-insert on plan "wrap" (the display should read 65535 on a 16-bit server,
   `-1` on a signed one) and try again. A type `03` frame now means variant E.

## 9. What could still overturn section 5

- **The controller board's firmware is not published.** Everything the server hears passes through it. The model
  here follows the design workbook; a parsing fault in the real board is outside what could be tested.
- **The display computer's software is not published.** It receives raw dumps and can ask the server for exactly
  two things (clear an egg, start a quest), neither of which dispenses.
- **The server at the event may not have been this file.** The published price tables both say 65536.
- **Independent checks so far.** One reviewer read every path to the dispense command and replaced the controller
  board with a hostile one that fuzzed every reply: no route to slot (1, 1). A second re-ran that work and added a
  line-execution trace of the unmodified server: on every `1337` attempt line 429 ran, the "insufficient" branch
  ran, and none of lines 430 to 627 ran. A further panel of five was asked to assume the bug exists and find it,
  each from one angle, reporting only tests, commands and observed output:
  - *Negative balances*: the source of the in-socket reset trick above.
  - *Perl number semantics* (`lenses/numeric/`): lines 429, 436-437, 448, 573 and 906-939 cut from the file and
    run on edge values (strings, floats, infinities, undef, wide characters). Line 935 yields exactly the 66,304
    integers -65535..768; line 429 is true for none of them at price 65536, and for none at 4096.
  - *Shared variables* (`lenses/state/`): every file-scope variable each sub touches, then 122 runs over 31
    stale-state scenarios with the variables read directly at lines 429 and 593. Largest credits at 429: 768.
  - *Sequencing* (`lenses/sequence/`): 711 sessions (225 scripted, 486 random) with replies reordered, late,
    duplicated, pre-loaded or from another badge; 1,743 entries of `1337`. The server never sent a spend request
    for 0x1000.
  - *Breaking the 768 cap* (`lenses/cap/`): 105 runs and 80,546 parse evaluations with dump replies split, padded,
    truncated, concatenated, stale and re-encoded. Largest credits ever stored: 768.

  None dispensed slot (1, 1) on the published file. What they did find is listed in `WRITEUP.md` section 8: a
  trailer test that tolerates one extra newline (line 843), two ways to have a sale charged on the previous
  badge's record, and a late controller reply being read as keypad data. Results marked as depending on an
  assumption (a controller that queues or replaces IR frames differently from the model, a serial port that
  decodes UTF-8) are labelled as such in each campaign's output; none of those produced a win either.

## 10. Reproduce

```
cd analysis
perl harness/perl_conditions.pl ../Cyphercon-5_3-2022/perl/Vendo_server.pl     # sections 3 and 4, from the file's own lines
python3 harness/attacks.py E4 E10 E11                                          # sections 5 and 7, whole server
perl harness/perl_conditions.pl build/Vendo_server_nogate_red65536.pl          # any generated variant
```
