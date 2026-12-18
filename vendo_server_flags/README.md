# Vendo_server_flags.pl: the 2022 vending server with its modifications as flags

`Vendo_server_flags.pl` is a modified copy of `perl/Vendo_server.pl` from the Cyphercon 5.3 (2022) badge
release: upstream repository `Cyphercon-5_3-2022`, commit `211c0a6d4745c434b7796604d24386b4ffede251`, MIT
licence. The upstream copyright and permission notice is the comment block at the top of the file.

The published server never dispenses its top prize, item 33 (keypad code `1337`, slot row 1 column 1, the
"Red Badge"). Our analysis found which code changes make it obtainable and a number of defects. Here every
one of those changes is a command-line flag, off by default. With no flags the program is the published
server.

| File | What it is |
|---|---|
| `Vendo_server_flags.pl` | the server |
| `flags.diff` | `diff -u`, published file to this file |
| `red_matrix_flagged.json` | the raw results behind the table in section 5 |
| `README.md` | this file |

Paths below are relative to a folder that holds `Cyphercon-5_3-2022/`, `cyphercon_ir/` and, for sections 7
and 8, our emulation harness `analysis/`. "Line N" always means line N of the published `Vendo_server.pl`.
Nothing here was run on a real vending machine, badge or serial port.

## 1. Layout of the file

- Lines 1 to 174 are added: the licence, the flag table, the parsing and the checks of the command line
  (`flag_check`), four small helpers (`flag_credits`, `flag_has_key`, `flag_once_unchanged`, `flag_postcheck`)
  and the two strings `$FLAG_DOTALL` and `$FLAG_BEFORE_COMMAND`.
- From line 175 on it is the published file, complete and in its original order. **Published line N is line
  N + 174 here.** Sixteen published lines are changed in place (7, 8, 9, 11, 16, 78, 217, 429, 528, 563, 570,
  573, 747, 877, 935, 1904). No other line is added, removed, moved or reformatted. Every changed line
  contains `FLAG` or `flag_`.
- `flags.diff` has 10 hunks: the added block together with lines 7-16, then 78, 217, 429, 528, 563-573, 747,
  877, 935 and 1904.

With no flags there are two visible differences from the published file: one extra line at start-up,
`Flags: none (published behaviour)`, and command-line arguments are checked (the published file ignores
its arguments; this one refuses a command line it does not understand, see section 2). Perl's own warnings
and error messages name a line 174 higher. Section 8 says what was compared.

To check the diff with nothing but the upstream repository:

```
diff -u --label Cyphercon-5_3-2022/perl/Vendo_server.pl --label cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl \
     Cyphercon-5_3-2022/perl/Vendo_server.pl cyphercon_ir/vendo_server_flags/Vendo_server_flags.pl \
  | cmp - cyphercon_ir/vendo_server_flags/flags.diff
```

## 2. The flags at a glance

| Flag | Default | Published line(s) | Group |
|---|---|---|---|
| `--no-credit-gate` | off (gate present) | 429 | A: decides whether item 33 can be vended |
| `--red-price=N` (1 to 4294967295) | 65536 | 78 | A |
| `--unsigned` | off (signed credits) | 935 | A |
| `--postcheck=credits\|spent\|none` | `credits` | 570, 573 | A |
| `--fix-missing-key` | off | 429 (the crash is at 467) | B: defect fix |
| `--fix-newline-regex` | off | 528, 747, 877 | B |
| `--fix-notonce-and` | off | 563 | B |
| `--fix-rescan-id` | off | 570, 573 | B |
| `--fix-rescan-seen` | off | 570, 573 | B |
| `--key-file=PATH` | `/home/pi/Tymkrs_Cyphercon_2020_keys.txt` | 16 | C: run anywhere |
| `--db-file=PATH` | `/home/pi/cyphercon2022.db` | 11 | C |
| `--display-port=DEV` | `/dev/ttyAMA0` | 9 | C |
| `--vendo-port=DEV` | empty: find the adapter by its USB serial number | 8, 217 | C |
| `--vendo-serial-sn=SN` | `A6006ZRY` | 7 | C |
| `--any-os` | off (Linux only) | 1904 | C |

`--help` prints this list. The flags that are in force are printed once at start-up, for example
`Flags: --no-credit-gate --postcheck=spent`. Flags are independent and can be combined freely.

How the command line is read:

- A flag is written `--name`, `--name=value` or `--name value`, exactly as in the table. There are no
  abbreviations, no single-dash or `+` forms, and upper and lower case differ. A flag given twice counts once;
  for a flag with a value the last value is used.
- A command line that is not understood is refused: one line with the reason and the usage text on standard
  error, exit status 2, before anything is printed, connected or opened. Refused are: an unknown flag; a word
  that is not a flag; a bare `--`; a value on a flag that takes none; a missing or empty value; a `--postcheck`
  value that is not exactly `credits`, `spent` or `none`; a `--red-price` that is not written with digits only
  or is outside 1 to 4294967295 (leading zeros are allowed); a value that begins with `--` on `--key-file`,
  `--db-file`, `--display-port`, `--vendo-port` or `--vendo-serial-sn` (the next flag was probably taken for the
  value; write `./--name` for a file that is really called that); a `--vendo-serial-sn` with anything but
  letters, digits, `_` and `-`; a `--key-file` that is not an existing, readable file; a `--db-file` that is not
  an existing, readable, writable, non-empty file.
- The two files are looked at only when their flag is given. With no flags the published paths are used as
  the published file uses them, unchecked.

"Design workbook" below is `Cyphercon 2020.xlsx` in the upstream repository, sheet "crypto and credits";
quotes are given with their cell and their original spelling.

## 3. Group A: the four changes that decide the Red Badge

The purchase of item 33 passes three conditions in order: the gate at line 429, the encrypted handshake at
lines 467-565, and the check of the rescan at line 573. Lines 436-437 turn the price into the two request
bytes with `sprintf("%04X", ...)`, so the price 65536 (`"10000"`) is sent to the badge as `10 00`, a request
for 4096 credits.

### `--no-credit-gate` (line 429)

Before:

```perl
if($vend_costs[$vend_inputs{$keypad_buffer}] <= $badge_info{"credits"} && $vend_costs[...] > 0 && $vend_row[...] >= 0 && $vend_col[...] >= 0){
```

After (the middle clause belongs to `--fix-missing-key`, section 4):

```perl
if(($FLAG{"no-credit-gate"} || $vend_costs[$vend_inputs{$keypad_buffer}] <= $badge_info{"credits"}) && (!$FLAG{"fix-missing-key"} || flag_has_key($badge_info{"id"}, \@keys)) && $vend_costs[...] > 0 && $vend_row[...] >= 0 && $vend_col[...] >= 0){
```

Why: the workbook says this comparison should not exist. Cell C18: "NOTE do NOT verify the badge has enough
credits using this number (use for display only) instead use the update credit handshake to validate
credits." Cell C19: "This allows the handshake to be hacked and a larger value than 768 to be spent."

For an attacker: the dump can express at most 768 credits, so with the gate present and signed credits no
device ever gets a request for item 33. With the flag the request is always sent and the badge decides.
Alone (row 2 of section 5) a device that writes its own dump takes item 33, with a key (evil badge) or
without one (keyless relay in front of a real badge); an unmodified badge does not.

### `--red-price=N` (line 78)

Before and after, in the live cost table (item 33 is the 34th entry):

```perl
my @vend_costs = (-6, 37, 37, ..., 75, 25, 25, 65536, -1, -2, -3, -4, -5);
my @vend_costs = (-6, 37, 37, ..., 75, 25, 25, $FLAG{"red-price"}, -1, -2, -3, -4, -5);
```

Why: 65536 does not fit the 16-bit request field. The badge is asked for 4096 while line 573 still subtracts
65536, so an honest payment can never satisfy the published check. `--red-price=4096` makes the table say
what the badge is actually asked for. N is a whole number from 1 to 4294967295, written with digits only.
Zero and negative prices are refused because line 429 never sells an entry whose price is not above zero;
prices from 2^64 would become floating-point numbers in Perl; 4294967295 is where this file draws the line.
A value above 65535 reaches the badge as its first four hex digits (lines 436-437): 65537 asks for 4096,
4294967295 asks for 65535. Section 8 lists the prices that were run.

For an attacker: alone it changes nothing (row 3). Together with `--no-credit-gate` (row 4) an unmodified
badge wins with no key and no socket device, because paying the 4096 it is asked for now satisfies line 573.

### `--unsigned` (line 935)

Before and after:

```perl
${$badge_info}{"credits"} = ${$badge_info}{"interaction_cnt"} - hex(${$badge_info}{"spent"});
${$badge_info}{"credits"} = flag_credits(${$badge_info}{"interaction_cnt"} - hex(${$badge_info}{"spent"}));
```

`flag_credits($n)` returns `$n & 0xFFFF` with the flag and `$n` without it.

Why: the workbook's ceiling assumes a 16-bit balance. Cell B6: "Max credits if credit handshake (crypto) is
broken (hard hack red badge?) = 65536 (0xFFFF)". Perl as published keeps the balance signed, from -65535 to
768.

For an attacker: a dump with more spent than seen reads as a large balance (0 seen and spent 1 is 65535).
Alone (row 5) nobody takes item 33, because 65536 is one more than 16 bits can hold. With `--red-price=4096`
and the gate still present (row 7) everyone does, including an unmodified badge with no key that is hit by
the reset frame while it sits in the socket.

### `--postcheck=credits|spent|none` (lines 570 and 573)

Before:

```perl
$temp = $badge_info{"credits"};
$badge_ready = scan_badge(...);

if(($temp - $vend_costs[$vend_inputs{$keypad_buffer}])  == $badge_info{"credits"}){
```

After (line 571, the rescan, is unchanged):

```perl
$temp = $badge_info{"credits"}; my %flag_first_scan = %badge_info;
$badge_ready = scan_badge(...);

if(flag_postcheck(($temp - $vend_costs[$vend_inputs{$keypad_buffer}])  == $badge_info{"credits"}, \%flag_first_scan, \%badge_info, $vend_costs[$vend_inputs{$keypad_buffer}], (ord($creditH) << 8) | ord($creditL))){
```

`flag_postcheck` receives the result of the published comparison as its first argument and returns it
unchanged for `credits`. The other two rules:

| Value | Rule applied to the rescan | Source |
|---|---|---|
| `credits` | old credits - table price == new credits | published line 573 |
| `spent` | new spent - old spent == the 16-bit amount that was requested | workbook, cell C85: "Verify the "spent credits" counter went up by the requested amount." |
| `none` | no rule: a valid type `04` reply is enough | the designer's IR test tool, `perl/Cyphercon_2020_test.pl` lines 532-548, which prints "Packet all good. Vend the LOOT!!" straight after the reply checks |

For an attacker: alone neither value opens item 33 (rows 9 and 17), because the gate still stops the request.
With the gate removed, `spent` and `none` both let an unmodified badge with no key win at either price (rows
10, 12, 18, 20). On ordinary items `spent` refuses a device that lowers its seen count instead of raising
spent, and `none` vends to a device that confirms the request and changes nothing in its dump.

## 4. Group B: fixes for defects

Each flag fixes one defect and nothing else. S and D numbers refer to our analysis (`analysis/WRITEUP.md`
section 2.1 and `analysis/PROTOCOL.md` section 16).

### `--fix-missing-key` (line 429; the published crash is at line 467) [S10, D17]

Defect: `crypt()` returns an empty string for an id with no usable key (line 1376) and line 467 dereferences
it as an array under `use strict`. The process ends with `Can't use string ("") as an ARRAY ref`. 217 of the
768 ids have no key, and a dump is not authenticated, so any device in the socket can end the server by
claiming one of them and entering a code it can afford.

Change: the middle clause in the line 429 excerpt of section 3. `flag_has_key` makes the same test as
`crypt()` (key defined, 20 hex digits). An id without a key now takes the existing refusal branch (the log
line `Insuffcient credits` and the price on the display); nothing is sent to the badge.

For an attacker: the one-insertion denial of service is gone. Nothing else changes; the server still
encrypts for any id that does have a key.

### `--fix-newline-regex` (lines 528, 747, 877) [S12, S19, D16]

Defect: three substitutions use `.` without the `/s` modifier, and `.` does not match byte `0x0A`.

```perl
$badge_dump =~ s/^\x15\x53\x6d\x61\x73\x68\x3f....//;              # 528: header of the type 04 reply
$whixr_buffer =~ s/^.*Vendo:(.)\n//;                                # 747: command from the display computer
$badge_dump =~ s/.\x0d\x0a\x44\x6f\x6e\x65\x0d\x0a$//;              # 877: trailer of the dump
```

- 528: when the status, type or either id byte of the reply is `0x0A` the header is not removed, the wrong
  ten bytes are decrypted and the checksum test fails. A badge whose id has low byte `0x0A` has already
  debited itself and gets nothing.
- 877: when the dump's frame checksum is `0x0A` the trailer stays on, and the message passed to the display
  computer is 154 bytes long, not 145.
- 747: when a newline precedes the command in the buffer (a stray `\n`, or `Vendo:` followed by two
  newlines) the command is not removed after it has been carried out, so it is carried out again on every
  pass of the main loop, and a command waiting behind it is never reached.

Change: lines 528 and 877 get `${FLAG_DOTALL}` in front, which is `(?s)` with the flag and empty without it.
Line 747 gets `${FLAG_BEFORE_COMMAND}` in place of its `.*`; that string is `.*` without the flag and
`(?s:.*?)` with it:

```perl
$badge_dump =~ s/${FLAG_DOTALL}^\x15\x53\x6d\x61\x73\x68\x3f....//;      # 528
$whixr_buffer =~ s/^${FLAG_BEFORE_COMMAND}Vendo:(.)\n//;                 # 747
$badge_dump =~ s/${FLAG_DOTALL}.\x0d\x0a\x44\x6f\x6e\x65\x0d\x0a$//;       # 877
```

With the flag, line 747 removes everything up to and including the first `Vendo:X\n` in the buffer, which is
the command that line 715 has just found and carried out, and nothing after it. Commands that arrive together
are therefore still carried out one per pass, in order, each once, as the published server does when no
newline is in the way. (A greedy `(?s)^.*Vendo:(.)\n` would also stop the repeat, but it removes through the
last command in the buffer, so commands that have not been carried out yet would be lost. Commands can queue:
the main loop does not read the display computer's line during a scan or a sale.)

The same pattern at line 529 (trailer of the reply) is left alone: only the first ten bytes are used there.

For an attacker: nothing is gained or lost at the Red Badge. Badges with ids such as `0x000A` and `0x010A`
can buy; a device with access to the display computer's serial line can no longer make a command repeat,
or block the commands behind it, with one stray newline.

### `--fix-notonce-and` (line 563)

Before and after:

```perl
}elsif(chr(${$temp}[7]) eq chr(hex(substr($badge_info{"once"}, 0, 2))) || chr(${$temp}[8]) eq chr(hex(substr($badge_info{"once"}, 2, 2)))){
}elsif(flag_once_unchanged(chr(${$temp}[7]) eq chr(hex(substr($badge_info{"once"}, 0, 2))), chr(${$temp}[8]) eq chr(hex(substr($badge_info{"once"}, 2, 2))))){
```

`flag_once_unchanged(a, b)` is `a || b` without the flag and `a && b` with it.

Defect: the published test refuses a reply when either of its two "not once" bytes equals the matching byte
of the once in the dump. The workbook lists what to validate as "Badge ONCE DOES NOT equal the one you sent"
(cell D81), which is the 16-bit value. The 2022 badge firmware always changes both bytes, so real badges
never meet this; a re-implemented badge that changes the once but keeps one of its bytes is refused after it
has debited itself. (The workbook's byte list, cells D73 and D74, does ask for each byte to differ, so this
is a difference between two statements of the design, not a clear coding slip.)

For an attacker: nothing; it only relaxes what an emulated badge must send. A reply with both bytes
unchanged is still refused.

### `--fix-rescan-id` (lines 570 and 573) [S13, D21]

Defect: after the handshake the server rescans and records the sale against whatever id answers the rescan.
A device with one key can pay as its own id and answer the rescan as another, and the spending table then
names an id that took no part in the handshake.

Change: in `flag_postcheck` (the line 573 excerpt of section 3), before any other rule:

```perl
if($FLAG{"fix-rescan-id"} && ${$before}{"id"} ne ${$after}{"id"}){
	print("	[fix-rescan-id] charged ".${$before}{"id"}." but the rescan was answered by ".${$after}{"id"}."\n");
	return(0);
}
```

For an attacker: a sale can no longer be logged against a third party. The rescan itself still writes a
`badge_data` row for any id it is shown (S18); that is not changed.

### `--fix-rescan-seen` (lines 570 and 573) [S14, D20]

Defect: line 573 compares two balances, and a balance is the seen-id count minus spent. If the badge logs
one new id between the two scans (a bystander's ping, or its owner pressing the button in the socket) the
balance does not fall by the price and the sale is refused after the badge has paid.

Change: in `flag_postcheck`, for `--postcheck=credits` only:

```perl
if($FLAG{"fix-rescan-seen"}){
	# the published comparison, with the rescan's balance computed from the seen count of the first scan
	return((${$before}{"credits"} - $price) == flag_credits(${$before}{"interaction_cnt"} - hex(${$after}{"spent"})));
}
```

`--postcheck=spent` does not have the defect and is unaffected by this flag.

For an attacker: the only winning dump in row 2 (gate removed, price 65536) lowers its seen count by one to
reach 768 - 65536; with this flag that row is closed to the evil badge and to the keyless relay. A device
whose dump shows no debit is still refused.

## 5. Who obtains item 33, by combination of the Group A flags

Regenerated from the flagged server (`python3 harness/red_matrix.py --flagged` in `analysis/`; raw output in
`red_matrix_flagged.json`). 24 combinations, 4 kinds of attacker. "yes" means the emulated controller board
received the command to dispense row 1 column 1.

- **Stock badge**: an unmodified badge and an IR transmitter; no key. It can send spoofed pings and the reset
  frame, also at the badge while it sits in the socket.
- **Keyless relay**: the same badge, plus a device in the socket that forwards the encrypted frames to it
  untouched and rewrites the cleartext dump.
- **Stock badge + own key**: an unmodified badge whose own key is known, so it can also be debited at will.
- **Evil badge**: no badge at all; a socket device with one key that writes any dump it likes.

| # | Flags | Stock badge | Keyless relay | Stock badge + own key | Evil badge | How (stock / relay / stock+key / evil) |
|---|---|---|---|---|---|---|
| 1 | (none) | no | no | no | no |  |
| 2 | `--no-credit-gate` | no | **yes** | no | **yes** | - / red-65536 / - / red-65536 |
| 3 | `--red-price=4096` | no | no | no | no |  |
| 4 | `--no-credit-gate` `--red-price=4096` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 5 | `--unsigned` | no | no | no | no |  |
| 6 | `--no-credit-gate` `--unsigned` | no | no | no | no |  |
| 7 | `--red-price=4096` `--unsigned` | **yes** | **yes** | **yes** | **yes** | inflated count + reset while socketed / wrap / inflated count + self-debit past zero / wrap |
| 8 | `--no-credit-gate` `--red-price=4096` `--unsigned` | **yes** | **yes** | **yes** | **yes** | inflated count + reset while socketed / wrap / inflated count + self-debit past zero / wrap |
| 9 | `--postcheck=spent` | no | no | no | no |  |
| 10 | `--no-credit-gate` `--postcheck=spent` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 11 | `--red-price=4096` `--postcheck=spent` | no | no | no | no |  |
| 12 | `--no-credit-gate` `--red-price=4096` `--postcheck=spent` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 13 | `--unsigned` `--postcheck=spent` | no | no | no | no |  |
| 14 | `--no-credit-gate` `--unsigned` `--postcheck=spent` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 15 | `--red-price=4096` `--unsigned` `--postcheck=spent` | **yes** | **yes** | **yes** | **yes** | inflated count + reset while socketed / wrap / inflated count + self-debit past zero / wrap |
| 16 | `--no-credit-gate` `--red-price=4096` `--unsigned` `--postcheck=spent` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 17 | `--postcheck=none` | no | no | no | no |  |
| 18 | `--no-credit-gate` `--postcheck=none` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 19 | `--red-price=4096` `--postcheck=none` | no | no | no | no |  |
| 20 | `--no-credit-gate` `--red-price=4096` `--postcheck=none` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 21 | `--unsigned` `--postcheck=none` | no | no | no | no |  |
| 22 | `--no-credit-gate` `--unsigned` `--postcheck=none` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |
| 23 | `--red-price=4096` `--unsigned` `--postcheck=none` | **yes** | **yes** | **yes** | **yes** | inflated count + reset while socketed / wrap / inflated count + self-debit past zero / wrap |
| 24 | `--no-credit-gate` `--red-price=4096` `--unsigned` `--postcheck=none` | **yes** | **yes** | **yes** | **yes** | inflated count / plain / inflated count / plain |

Totals: stock badge 13 of 24, keyless relay 14, stock badge + own key 13, evil badge 14.

The last column names the first approach that worked for each attacker:

| Name | What is done |
|---|---|
| inflated count | reset frame, con-start, button press and re-farming, repeated without a power cycle, until the firmware's own count passes 4096 while its dump still shows at most 767 ids |
| inflated count + reset while socketed | the same badge is reset while in the socket and then buys a 1-credit item, so its next dump shows 0 seen and 1 spent |
| inflated count + self-debit past zero | the same badge is debited with its own key until spent exceeds seen |
| plain | dump: 768 seen, spent 0; after paying a request R: spent R |
| red-65536 | dump: 768 seen, spent 0; after the request `10 00`: 767 seen, spent `FFFF` (768 - 65536) |
| wrap | dump: 0 seen, spent 1; after paying R: spent 1 + R |

Three combinations to know:

- **The published server** is row 1, no flags. Nobody obtains item 33.
- **The designers' stated intent** (workbook cells C18 and C85: no gate, verify that spent rose by the amount
  requested) is row 10, `--no-credit-gate --postcheck=spent`. All four attackers obtain it, an unmodified badge
  with no key included. Adding the workbook's 16-bit ceiling (`--unsigned`, row 14) gives the same result.
- **A price of 4096** is `--red-price=4096`. Alone it is row 3 and nobody obtains item 33; the rows with it are
  3, 4, 7, 8, 11, 12, 15, 16, 19, 20, 23 and 24.

With the gate present and signed credits (rows 1, 3, 9, 11, 17, 19) nobody obtains item 33 whatever the
other two flags say.

## 6. Group C: run it somewhere other than the 2022 machine

The published file has its paths, its ports and its operating system written in.

| Flag | Before | After |
|---|---|---|
| `--key-file=PATH` | line 16: `my $key_file = "/home/pi/Tymkrs_Cyphercon_2020_keys.txt";` | `my $key_file = $FLAG{"key-file"};` |
| `--db-file=PATH` | line 11: `my $dbfile = "/home/pi/cyphercon2022.db";` | `my $dbfile = $FLAG{"db-file"};` |
| `--display-port=DEV` | line 9: `my $display_serial_port = "/dev/ttyAMA0";` | `my $display_serial_port = $FLAG{"display-port"};` |
| `--vendo-port=DEV` | line 8: `my $vendo_serial_port = "";` and line 217: ``$rc = `$cmd`;`` (`ls /dev/ttyUSB*`, then `udevadm` for each) | `my $vendo_serial_port = $FLAG{"vendo-port"};` and ``$rc = ($FLAG{"vendo-port"} ne "") ? "" : `$cmd`;`` |
| `--vendo-serial-sn=SN` | line 7: `my $vendo_serial_sn = "A6006ZRY";` | `my $vendo_serial_sn = $FLAG{"vendo-serial-sn"};` |
| `--any-os` | line 1904: `if($^O =~ m/linux/i){` | `if($FLAG{"any-os"} \|\| $^O =~ m/linux/i){` |

The defaults are the published values. With `--vendo-port` the two shell commands are not run. These flags
change nothing for an attacker.

- `--db-file` must name an existing, readable, writable, non-empty file, and `--key-file` an existing,
  readable file; otherwise the server exits with status 2 before it connects to anything (section 2). The
  published server would let SQLite create an empty database under a mistyped name, open both ports and die
  at the first badge scan. The tables themselves are not looked at: a file that is not the published database
  is still only found out at the first scan (`no such table: badge_data`). The upstream repository ships the
  database as `perl/cyphercon2022.db`.
- `--vendo-serial-sn` is put inside a regular expression at line 227, as the published value is. It is
  therefore limited to letters, digits, `_` and `-`; for an adapter whose serial number has other characters
  use `--vendo-port`.
- `--vendo-port` and `--display-port` are passed to the serial module as given. Nothing checks that the
  device exists before it is opened.

## 7. Running it in emulation

The harness in `analysis/harness` runs the server as a child process. Its two serial ports are unix sockets:
one leads to an emulated controller board (keypad, display, dispenser, IR bridge), the other records what
the display computer would receive. Whatever "sits in the socket" is a Python object. Needs Perl with DBI
and DBD::SQLite, and Python 3.

```
cd analysis
python3 harness/red_matrix.py --flagged            # the table of section 5; writes build/red_matrix_flagged.json
python3 harness/red_matrix.py --flagged --jobs=6   # the same, six rows at a time
python3 -W ignore -m unittest tests.test_server_flags                                        # section 8
FLAGS_FULL_MATRIX=1 python3 -W ignore -m unittest tests.test_server_flags.GroupA             # adds all 24 rows
python3 harness/lockstep.py noflags 1000 2000      # published file against this file with no flags, 2000 sessions
python3 harness/lockstep.py variants 5000 40       # generated copies against this file with the matching flags
python3 harness/lockstep.py oneflag 20000 100      # how many sessions each single flag changes
```

`harness/lockstep.py` is the byte-for-byte comparison of section 8. It starts a server with a virtual clock
and a pinned `rand()` (`harness/liblockstep/Lockstep.pm`) and serves every serial read and write itself, so
two servers given the same seed can be compared exactly. A seed fixes one session of 6 to 12 episodes: a
scripted device in the socket that is honest or misbehaves in one of 21 ways, keypad presses, removals in the
middle of a sale, faults on the controller link, bytes from the display computer.

From Python, in `analysis/`:

```python
import sys; sys.path[:0] = ["harness", "."]
from attacks import KEYS, ME, Sim, flagged_server, honest_badge
from sim import FLAGGED, RUN_ANYWHERE_ARGS
from proto.evil import EvilBadge

with Sim(server=flagged_server(gate=False, postcheck="spent")) as s:     # --no-credit-gate --postcheck=spent
    s.insert_and_wait(EvilBadge(ME, KEYS[ME], plan=0))
    print(s.buy("1337")["dispensed"])                                    # (1, 1): item 33 dispensed

with Sim(server=(FLAGGED, ["--red-price=4096", "--unsigned"])) as s:    # any flags, as a list
    s.insert_and_wait(EvilBadge(ME, KEYS[ME], plan=2))
    print(s.buy("1337")["dispensed"])                                    # (1, 1)

with Sim(server=FLAGGED, shim=False, server_args=RUN_ANYWHERE_ARGS) as s:
    s.insert_and_wait(honest_badge(40))
    print(s.buy("42")["dispensed"])                                      # (0, 0): an honest purchase
```

`flagged_server()` takes the same four arguments as `server_variant()` in `harness/attacks.py` (`gate`,
`red_cost`, `wrap16`, `postcheck`) and returns this file with the matching flags, so nothing is generated.
`server_variant()` still writes its patched copies to `analysis/build/`; they are kept as a cross-check.

By default the harness loads `harness/lib/HarnessShim.pm`, which reports the OS as Linux, answers the two
shell commands and redirects the two `/home/pi` paths. The third example runs without it: `RUN_ANYWHERE_ARGS`
is `--key-file`, `--db-file`, `--vendo-port`, `--display-port` and `--any-os`. The serial ports are emulated
in both cases (`harness/lib/Device/SerialPort.pm` stands in for the real module).

The same vocabulary configures the Python vending machine in `analysis/portable/cyphercon53.py`, which also
runs on MicroPython:

```python
import cyphercon53 as cc
v = cc.Vendo(transport, keys, **cc.vendo_options("--no-credit-gate --postcheck=spent"))
```

`vendo_options` understands the four Group A flags, and `--fix-missing-key` with `--fix-newline-regex` as a
pair (the class has one switch for both). It accepts and refuses command lines by the rules of section 2 and
raises `ValueError` where the Perl program exits with status 2. Three differences are deliberate: it raises
`ValueError` for the other three Group B flags, which the class cannot follow, and for one of the pair
without the other; it skips the Group C flags and does not look whether `--key-file` and `--db-file` exist;
and it refuses `--help`.

## 8. What was tested

All of it in emulation, by `analysis/tests/test_server_flags.py`
(44 tests: 43 run by default, in about four to five minutes here with six worker processes; the
other one, the full 24-row matrix, runs when `FLAGS_FULL_MATRIX=1` is set). What those tests show:

- **It compiles** (`perl -c`), and line by line it differs from the published file only in the added block
  and the sixteen lines listed in section 1; `flags.diff` is the current diff and has 10 hunks.
- **No flags is the published server, scripted.** Two sessions were run on both files. First: a price query
  and a wrong code with no badge; then an honest badge buys item 3, is refused item 11 for lack of credits, is
  refused code `1337`, is removed and re-inserted, and buys item 7. Second: a device claiming an id with no
  key enters a code, which ends both processes. Compared and found identical: every command sent to the
  controller board other than display updates and status polls (IR sends, with the three random bytes of
  each spend request left out; dispense commands; keypad and IR-buffer reads); the display text with the
  randomly chosen phrases left out (prices, balances, "N credits", and the scan and vend words); the bytes
  sent to the display computer; the server's log; and all rows of the `badge_data`, `spending` and `eggs`
  tables. The perl error in the second session names line 467 on the published file and line 641 here.
- **No flags is the published server, byte for byte.** `harness/lockstep.py`: 2000 seeded sessions were run on
  the published file and on this file with no flags (38,939,946 serial requests on each). Compared: exit
  status, standard output apart from the `Flags:` line, standard error with its line numbers less 174, every
  byte written to the controller board, every byte written to the display computer, the whole sequence of
  serial requests with its virtual time and the number of `rand()` calls made so far, all database rows, and
  the dispense list. Sessions that differ in any of these: 0. The sessions reached 1289 vends, 14785 refusals
  for lack of credits, 3648 invalid codes, 960 failed scans, 924 refusals after the rescan, 1517 replies with a
  wrong checksum, 268 unchanged-once refusals, 316 deaths at line 467 and 158000 commands from the display
  computer. Also 0 of 300 sessions differ with a key file that has missing, short, non-hex and malformed
  entries and a 0.03 s read timeout, and 0 of 300 with Perl's own `rand()` seeded by `srand()`. The test file
  repeats the first 120 of the 2000 sessions on every run.
- **Group A.** For 11 combinations (none; each flag alone, both `--postcheck` values; rows 4, 6, 7, 10 and 24)
  the flagged server and the copy generated by `server_variant()` gave the same outcome, down to the
  approach that won, for each of the four attackers, and both agreed with `analysis/build/red_matrix.json`.
  The full 24 rows from the flagged server were run separately and are equal to that file. The three
  `--postcheck` rules were also told apart on an ordinary item with three devices.
- **Group A, byte for byte.** The same comparison between each copy generated by `server_variant()`
  and this file with the matching flags: the 24 combinations and 8 further prices (1, 255, 256, 768, 4097,
  65535, 65537 and 100000, each with some of the other three flags), 40 sessions each. Of the 1280 pairs, 0
  differ; each combination reached between 16 and 159 vends. That the sessions can see each change was
  checked by comparing the published file with this file under one flag, 100 sessions each; the number of
  sessions that differ is 98 for `--no-credit-gate`, 94 for `--red-price=4096`, 94 for `--unsigned`, 6 for
  `--postcheck=spent`, 34 for `--postcheck=none`, 15 for `--fix-missing-key`, 83 for `--fix-newline-regex`, 5
  for `--fix-notonce-and`, 6 for `--fix-rescan-id` and 6 for `--fix-rescan-seen`. The test file repeats 3
  sessions per combination and, for each flag, one session known to differ.
- **Group B.** For each flag, the defect was reproduced on this file without the flag and was absent with
  it: the server dies on an id with no key, and with the fix refuses it and then serves the next customer;
  badges `0x000A` and `0x010A` pay and get nothing, and with the fix are served; a dump with frame checksum
  `0x0A` gives a 154-byte display message, and 145 with the fix; `\nVendo:\x01\n` from the display computer
  makes the clear-egg frame go out more than five times in two seconds, and once with the fix; two commands
  in one burst (`Vendo:\x01\nVendo:\x02\n`) are both carried out, once each, with and without the fix, and
  so are three; with a newline in front of the two the published server repeats the first and never reaches
  the second, and with the fix carries out both once; `Vendo:\n\nVendo:\x01\n` likewise; a reply with
  one unchanged once byte is refused, and accepted with the fix, while a reply with both unchanged is
  refused either way; a sale is logged against id `0123` that never took part, and is refused with the fix; a
  badge that hears one new id between the scans pays 25 and gets nothing, and is served with the fix. Row 2
  with `--fix-rescan-seen` added: evil badge and keyless relay no longer win.
- **Group C.** Without the harness shim and with the Group C flags the server starts and completes an
  honest purchase into the database named by `--db-file`; a different key file and database are the ones
  used; the port names given reach the open call; a wrong `--vendo-serial-sn` ends with the published "not
  found" message.
- **The command line.** `--postcheck=none` and `--postcheck=spent` followed by a newline or a blank, and six
  other near misses, are refused (an earlier version of this file accepted a trailing newline, printed
  `Flags: --postcheck=none` and applied the published rule). `--red-price` 0, -5, 4294967296, 2^64 and above,
  `+4096`, `4_096`, `0x1000`, `1e3`, `4096.5` and values with a blank or newline are refused; 1, 4096,
  `04096`, 65535, 65537 and 4294967295 are accepted. `--db-file=typo.db`, a directory, an empty file, a
  read-only file, `--db-file --any-os` and the same mistakes with `--key-file` are refused, with no file
  created and before "Connect to DB". Every refusal was checked for exit status 2, the usage text, no `Flags:`
  line and nothing connected or opened. With no flags the published paths are not checked.
- **The Python emulator** configured through `vendo_options()` made the same sale decision as this server
  with the same flags in 120 cases (12 flag combinations, 5 devices, codes `1337` and `42`), in 6 cases
  for the two fixes it can follow, and for item 33 at prices 1, 65535, 65537 and 4294967295 (sold on both;
  the last is requested as `FF FF` and logged in the `spending` table as the integer 4294967295).
  81 command lines were given to both parsers: each was accepted by both with the same meaning or
  refused by both. `vendo_options()` gave the same answers under MicroPython.

## 9. Not done, not tested

- No real hardware. The server was never run against a real controller board, serial port, badge or
  Raspberry Pi, and never with the real `Device::SerialPort` module. `--display-port`, `--vendo-port` and
  `--any-os` were exercised only as far as the emulated port.
- `--vendo-serial-sn` was tested only for the "not found" case; the harness cannot present a second adapter.
- The run without the shim was done on macOS with Perl 5.34. No other OS was tried.
- The two scripted sessions leave out the random phrases, the decimal points and the three random bytes of a
  spend request. The byte-for-byte runs compare all of that, but under a replaced clock and a replaced
  `rand()`; a run on the real clock is not repeatable and was not compared at that level. Their sessions are
  random, not exhaustive: a difference that needs an input the generator never produces would not be seen.
- The byte-for-byte runs cover no flags and the Group A flags (against the generated copies). For the Group B
  and Group C flags there is nothing published to be equal to; they are tested by the cases in section 8 and
  by the count of sessions each one changes.
- `--db-file` is checked as a file, not as a database: its tables are not looked at before the first scan.
- Group B fixes were tested one at a time and all five together for an honest purchase and a refusal. Other
  combinations of Group B with Group A flags were not run, apart from `--no-credit-gate --fix-rescan-seen`.
- Defects from the analysis that have no flag here: the server encrypts a request for whatever id an
  unauthenticated dump claims (S4); a rescan writes a database row for any id (S18); keys pressed during a
  scan are acted on afterwards (S16); the server's random bytes share a generator with its display phrases
  (S17); a slow trickle of bytes on the display computer's line stalls the main loop (S19, second part); a
  silent object in the socket stalls it for about 40 s (S20); the price is serialised with `%04X` (lines
  436-437; use `--red-price`). The regular expressions at lines 529 and 1542 still lack `/s`.
- `analysis/harness/perl_conditions.pl`, which cuts conditions out of the published file by their text, was
  not run on this file.
