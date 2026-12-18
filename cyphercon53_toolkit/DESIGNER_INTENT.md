# What the designers said the system was meant to do

This document collects the designers' own words about how the Cyphercon 5.3 (2022) badge credits, the vending
machine ("vendo") and the Red Badge were meant to work, and sets each statement beside what the published code
does. It exists because the published server and the designers' notes disagree in the two lines that decide
whether the hardest challenge can be won.

Text in quotation marks is copied from the designers' release (`Cyphercon-5_3-2022`, upstream commit `211c0a6`),
spelling mistakes included, with trailing spaces dropped. A locator goes with each quote: workbook sheet and
cell, or file and line. Anything that is our reading and not their words is marked **Reading**.

Terms used below:

| Term | Meaning |
|---|---|
| Dump | The unencrypted frame a badge sends on request: its id, its spent counter, the 768-bit map of ids it has seen, and its current ONCE. |
| ONCE | The designers' term, kept as they wrote it, and not the same thing as a nonce. A ONCE is a value that is handed out and then accepted back exactly one time. The badge ONCE is issued in a dump, accepted in one spend request, then invalidated. The vendo ONCE is three bytes sent in a spend request and expected back in the one reply to it. |
| Handshake | The encrypted spend request (frame type 0x03) from the machine and the badge's encrypted confirmation (type 0x04). |
| Item 33 | The Red Badge's slot in the machine, keypad code 1337. |
| Outhouses, IR buttons | Fixed IR beacons in the venue. Each has an id, so hearing one earns a credit. |
| Uber | A badge mode that makes the LEDs animate faster. |
| Flagged server | A copy of the published server in this toolkit in which each departure from the notes can be switched with a command-line flag (`RED_BADGE.md` section 7.1). |

## 1. Short version

1. **The notes anticipate two hacks and name them.** The "easy hack" is spoofing badge ids, worth at most 768
   credits. The "hard hack" is breaking the encrypted credit handshake; its ceiling is written as 65536, which
   is the Red Badge's price, and the Red Badge is attached to it with a question mark. Calling them tiers is our
   shorthand.
2. **The server was not supposed to check the balance.** The notes say the counted balance is "for display
   only", that the encrypted handshake is the check, and that this is on purpose: "This allows the handshake to
   be hacked and a larger value than 768 to be spent."
3. **Attendees could buy a raw IR transceiver from the machine.** The "IR Hack" board is described as a "Dumb IR
   <-> 4800 TTL serial adapter" with "No other functions". The price sheet lists it in two slots at 75 credits,
   and the event database logs 17 sales in those slots.
4. **The published server does check the balance**, at `perl/Vendo_server.pl:429`, before the handshake starts.
   A balance read from a dump cannot exceed 768, so item 33, the only item priced above 768, cannot be bought on
   that file whatever the attacker holds. A device with a key can still buy items 1 to 32 without limit.
5. **The price does not fit the protocol.** The price cells say 65536, and the notes write the same number as
   "65536 (0xFFFF)". Those are different numbers, the request field is two bytes, and the server's formatting
   turns 65536 into a request for 4096.
6. **The event database has no sale of item 33.** It has 215 sales, items 1 to 32 only.

**Reading.** The notes expect the handshake to be broken and tell the server to let that pay off. They do not
say how, or with what. A device that holds a recovered key and answers in a badge's place is one such attacker,
and the one this toolkit concentrates on. It is not the only one: on the server the notes describe, a real badge
with no key also takes item 33, because the reset frame inflates the count its firmware checks spends against
(`RED_BADGE.md` sections 6 and 7).

## 2. Where the words come from

| Source | What it is | Weight |
|---|---|---|
| `Cyphercon 2020.xlsx` | The design workbook, 25 sheets. The README calls it the "Master document used for badge development" (line 19). Cells are unsigned; the to-do sheet names three people (Wire, Atdiy, Whixr). | The only place intent is written out in sentences. |
| Firmware comments, `mplab/` | PIC assembly for the badge, the IR Hack board, the IR button and the start button. | Says what each check is for, one line at a time. |
| Perl, `perl/` | The vending server, the badge programmer, two bench test tools, a database export script and the animation builder. | Mostly code, few comments. Two price tables, one commented out. |
| `README.md` | The release notes. | States what was withheld and what each file is. |
| `perl/cyphercon2022.db` | The README calls it a "database dump from the vending machine" (line 66). | Shows what happened, not what was meant. |
| Public web | Repository page, commit messages, conference pages, one 2017 comment signed with the same handle. | Nothing found on the web by the designers describes the credit system or the two hacks (section 9). |

The workbook is a working document. Some of it is early ideas that did not ship: the first two of three
versions of the game rules, and an "AES coms for credits" line where the Speck cipher shipped. The sheet that
matters here, "crypto and credits", is a numbered procedure that points its reader at existing code ("See perl
code..."). Who that reader was is not stated, and the release has no history that says whether the notes or the
server came first.

## 3. The two hacks

Sheet "crypto and credits". All but C4 are repeated word for word on "Vending price sheet" (cells H27, H28,
H30, H31), beside the price list:

| Cell | Designers' words |
|---|---|
| B2 | "All badges start with 1 credit for seeing themselves." |
| B3 | "Natural max (badges we built) = 592 (verify with atdiy and final count)" |
| C4 | "Includes all the outhouses and IR buttons" |
| B5 | "Max credits if badges are spoofed (easy hack) = 768" |
| B6 | "Max credits if credit handshake (crypto) is broken (hard hack red badge?) = 65536 (0xFFFF)" |

The three ceilings are 592 by playing fair, 768 by spoofing, and 65536 by breaking the crypto.

**Easy hack, as published: works.** A badge that has had the con-start signal and is alive and awake earns a
credit for every new sender id below 0x300 that it hears, other than its own, in any valid frame. The id is read
from the unencrypted frame and nothing authenticates the sender. The firmware comment is "; 96 bytes to store
found objects (max 768 badges)" (badge `.asm` line 120).

**Hard hack, as published: item 33 cannot be reached.** Sections 4 and 5 show why. What a broken handshake does
give on the published file is unlimited purchases of items 1 to 32 (`WRITEUP.md` finding S7), so "a larger
value than 768" can be spent in total, but never in one purchase.

No other text in the release names a hack or a prize for one. The words "easy hack" and "hard hack" appear only
in B5, B6 and their copies. The only awards listed are for game statistics ("Awards" sheet: "most deaths",
"most button presses while not dead").

## 4. How a sale was meant to work

### 4.1 The balance is for display, the handshake is the check

Sheet "crypto and credits", under "Computing # of credits a badge has." (A13):

| Cell | Designers' words |
|---|---|
| B14 | "Dump badge and convert the "seen IDs" string to binary" |
| B15 | "Count the number of 1s in that binary string" |
| B16 | "Subtract the value of "spent" credits in from the dump" |
| B17 | "This is the available credits to spend" |
| C18 | "NOTE do NOT verify the badge has enough credits using this number (use for display only) instead use the update credit handshake to validate credits." |
| C19 | "This allows the handshake to be hacked and a larger value than 768 to be spent." |

**Reading.** C18 and C19 are the two cells on which the rest of this document turns. The server shows the
balance, sends the encrypted request for the price, and lets the badge decide.

The badge's side is written down too (cells C54 and C55):

> "If vaild and sufficent credits are present the badge will  return a command 0x04 packet"
>
> "If there is any errors or insuffcient credits the badge will not return anything."

The badge firmware does this. It subtracts spent from its count, subtracts the requested amount, and stops if
the result is negative: "; if negitive there was not enough funds so abort" (badge `.asm` line 5733). It handles
a spend request only when the frame's id field is 0x02FF: "; check packet is from Vendo else ignore" (line 937).

**Published server: differs.** Line 429 tests the price against the counted balance before anything is
encrypted:

```perl
if($vend_costs[$vend_inputs{$keypad_buffer}] <= $badge_info{"credits"} && $vend_costs[$vend_inputs{$keypad_buffer}] > 0 && ...
```

and the other branch prints "Insuffcient credits" (line 632). The number the notes call display-only is the
first affordability test, and the handshake runs only if it passes.

### 4.2 The ten steps

The same sheet numbers the procedure.

| Step | Cells | Designers' words | Published code |
|---|---|---|---|
| 1 | B23, D24, D25 | "Dump the badge", "Capture badge number", "Capture ONCE value. NOTE this value updates every time a dump is sent. Only the current value is valid" | Partly. The id and ONCE come from the dump taken when the badge is inserted (lines 909, 939). No dump is taken when the purchase starts. |
| 2 | C28, C29 | "Generate 3 bytes of random data via any method to prevent packet playback spoof." and "Store these 3 bytes for used in validation of the return packet from the badge." | Matches. Three calls to `chr(int(rand(255)))` (lines 439-441), compared with the reply at line 557. |
| 3 | B31, D37, D38, D42 | "Build up spend credit packet for command 0x03", with "High byte of # of requested credits", "Low byte of # of requested credits" and "Checksum (zero sum including this byte)" | Matches. The amount is two bytes (lines 436-437). |
| 4 | B44 | "Encrypt the packet using Speck 80 bit" | Matches. Two 5-byte words, 26 rounds, in the server and in the badge. |
| 5 | B51 | "Build up standard command (see Coms tab) for command 0x03 using the 10 bytes from the encryption as the data payload" | Matches (line 467). |
| 6 | B53 | "badge will process and validate this packet." | Matches (badge `.asm` lines 5659-5745). |
| 7 | B57 | "If command 0x04 packet is returned decrypt it" | Matches. |
| 8 | C77, D81, D82 | "What needs to be validated": id, vendo ONCE, credit value, "Badge ONCE DOES NOT equal the one you sent (updated to new random value to prevent echo bug)", "sum of all bytes are 0 (checksum)" | Matches. Five tests at lines 550-563. |
| 9 | B84, C85 | "Dump the badge" and "Verify the "spent credits" counter went up by the requested amount." | Partly. Line 573 compares the balance (seen minus spent) before and after with the price from the table, not the spent counter with the amount that was requested. |
| 10 | B87 | "Dispense the loot!!!" | Matches (line 593). |

One more instruction sits above the steps (cell B22): "!!! NOTE do NOT vend or spend the credits unit you get a
responece back from the badge that the credits were updated !!!". The published server keeps to it: the
dispense command is inside the branch that follows every reply check and the rescan.

So the published server is this procedure plus one test the notes forbid (line 429), with step 1 taken earlier
than the notes say and step 9 checking a different quantity.

### 4.3 Their own bench tool has neither check

`perl/Cyphercon_2020_test.pl`, which the README describes as a "test utility to be use with a IR hack" (line
67), sends a spend request for 1 or 2 credits with no balance test, runs the same five reply checks, and prints
"Packet all good. Vend the LOOT!!" (line 547). It does not rescan. It is a bench tool and dispenses nothing, but
it is the handshake as the notes describe it.

## 5. The Red Badge

| Fact | Designers' words | Locator |
|---|---|---|
| Name, code, price | "Red badge", "1337", "65536" under the headings "Item", "Dispense code", "Cost" | "Vending price sheet" A3, B3, E3 |
| Slot | "Red Badge", "65536", "33 - 1337" | same sheet, L6, L7, L8 |
| Quiz row | item "33", question "Guess", answer "1337", cost "65536", row "2", column "2" counted from 1 | same sheet, K52 to T52, under the headings "Questions:", "Answer:", "cost:" |
| Hack | "(hard hack red badge?)" | "crypto and credits" B6 |
| Server | `"1337" => 33,` and a cost of 65536 in both price tables; dispenser row 1, column 1 counted from 0, which is the same slot | `perl/Vendo_server.pl` lines 69, 77, 78, 79-80 |

Each of items 1 to 32 has a quiz question whose answer is its keypad code ("Jenny's Number" is 8675309). The Red
Badge's question is "Guess".

The server has a real dispenser slot for item 33, and no other item uses that slot. The Perl has no comment
about item 33 and never uses the words "red badge".

**What the prize was.** The "Art" sheet lists the badge classes, and row 7 reads "Red", "Peacock", "Extra fancy
and fragile (Real peacock feathers?)". The "Coms" sheet's badge-type table pairs "Lifetime" with "Peacocks" (A42,
H42). The README says "Peacock board files and data pulled out to make the lifetime badges a bit harder to
forge." (line 3). **Reading:** the Red Badge in the machine was a Peacock, the lifetime badge. No single cell or
sentence joins the three, and the release does not say what a lifetime badge entitled its holder to.

**The price as written cannot be paid.** The price cells say 65536 (E3, L7, R52). The same number appears in B6
as the hard hack's credit ceiling, written "65536 (0xFFFF)"; 0xFFFF is 65535. The request field is two bytes in
the notes, in the server and in the badge. The server formats the price with `sprintf("%04X")` and takes the
first two character pairs, so 65536 ("10000") goes out as `10 00`, a request for 4096. The gate at line 429 and
the rescan at line 573 both use the full 65536.

**Reading.** 65536 is one more than a two-byte field can hold, and the notes equate it with 0xFFFF. A second
slot on the map, "Ambrosia", is priced "65537" (same sheet, N3 and N4); it has no keypad code and is not in the
server. So prices above the field were used more than once. They may be placeholders for "cannot be bought with
honest credits" as much as a deliberate price for the hard hack. Nothing in the workbook shows the designers
knew 65536 does not fit two bytes.

**The question mark.** "(hard hack red badge?)" is the only link in words between the hard hack and the prize,
and it is phrased as a question. Whether the Red Badge was ever settled as the hard hack's reward is not
recorded.

## 6. What the encryption was for

The designers name two things the handshake guards against, both in the "crypto and credits" sheet. The third
row is our summary of a cell and a firmware comment, not their words.

| Guarded against | Counter-measure | Published code |
|---|---|---|
| "packet playback spoof" (C28) | A 3-byte random value from the vendo in each request, which the reply must carry back. | Matches. Each byte is `int(rand(255))`, so 0 to 254. |
| "echo bug" (D81) | The reply's last two data bytes must differ from the badge ONCE that was sent. | Matches (line 563), and is stricter than the note: each byte must differ. The firmware has its own version for a badge hearing itself: "; check if this is a echo from this badge if so drop it like it is hot." (badge `.asm` line 690). |
| A stale or guessable badge ONCE. The sheet says "Only the current value is valid" (D25); the firmware says "Prevent predictive ONCE values even in that case." (badge `.asm` line 1963) | A new ONCE with every dump. | Partly. The generator is seeded from the badge id at power-up. After a spend the firmware does "; invalidate the badge once" by setting it to 00 and the inverse of the old low byte (lines 5746-5748), a value fixed by the old one. |

Only the spend request and its confirmation are encrypted. The "Coms" sheet marks every other frame type "no"
in its crypto column, including the dump that carries the balance.

No sentence anywhere says what the encryption is meant to keep secret or from whom. Another sheet, which reads
as an earlier plan because it names AES where Speck shipped, says only "Store credits" and "AES coms for
credits" ("Function by card types", B24 and B25).

## 7. Keys

| Point | Designers' words or settings | Locator |
|---|---|---|
| One random key per badge, made at programming time | "programing script for the PIC generate random key for crypto" | `README.md` line 65 |
| How | `$key[$j] = sprintf("%02x",int(rand(255)));`, ten times, under "# generate new key" | `perl/cyphercon2020-pgm.pl` lines 59-63 |
| The vending machine holds every key | "Master list of keys used in the vending machine. Use the last one in the file when duplicates badge IDs are found." | `README.md` line 73 |
| Read-out protection is on | `__CONFIG _CONFIG5, _CP_ON` unless a debug define is set; the define is commented out under "; enable debug code TODO comment out all before final build"; the production image's CONFIG5 word is 0x3FFE | badge `.asm` lines 29-30 and 80-84; production `.hex` |
| The key is never transmitted | The key row is at flash 0x1F70, outside the 128-byte block a dump sends | badge `.asm` lines 97-100 |

The release contains no statement on whether players were meant to recover a key, or how. The settings show
that read-out protection was switched on for the production build. The key list first appears in the release,
committed in the first days of May 2022, after the event.

**Reading.** With read-out protection on and the key never sent, the routes left to a player are the ones this
toolkit uses: the key generator (`rand()` from a 32-bit seed) and the server's willingness to encrypt on
request. Neither is mentioned by the designers. Whether the weak generator was the planned way in or an
accident cannot be told from the release.

Background, not about this badge: a Hackaday comment signed "Wire", the handle the workbook's to-do list gives
the firmware's owner, dated April 9, 2017 under "The Cubic Cyphercon Badge"
(`hackaday.com/2017/04/09/the-cubic-cyphercon-badge/`), says of the Cyphercon 2.0 badge: "The PIC firmware is
read protected (requested by cyphercon to protect the crypto key) but the Prop code is not."

## 8. The IR Hack board, and the unencrypted commands

### 8.1 A transceiver sold from the machine

| Point | Designers' words | Locator |
|---|---|---|
| What it is | "IRhack", "Dumb IR <-> 4800 TTL serial adapter", "No other functions" | "Function by card types" A1, B2, B3 |
| Where players got it | "IR Hack", "75", "20 - C2" and "IR Hack", "75", "16 - 127001" on the vending machine's slot map | "Vending price sheet" M12 to M14 and O12 to O14 |
| The quiz for one of them | "What IP should you hack to shut down your computer?", answer "127001" | same sheet, row 35 |
| Named as a source of mode-change packets | "change modes via command packet", then "Vending machine (complete quests)" and "IRHack" | "Game Mech V3" A27, B28, B29 |
| It was built | "Hack IR", "Done" and "Hack IR can stickers", "Done" | "TODO list" rows 22 and 23 |

The firmware matches the description. It copies bytes between a 4800 baud serial port and the 3000 baud IR
link and compares nothing: no frame type, id or length is filtered.

The server's live price table has 37, not 75, for both slots. The event database records 17 sales in them, 7 at
75 and 10 at 37.

**Reading.** The designers sold players a raw transmitter and receiver for the badge protocol, from the machine
that the protocol protects, so sending arbitrary frames to badges was within reach of any buyer. The name and
the placement suggest it was meant for attacking the protocol; no cell says so. Whether they expected one to be
used against the machine itself is not recorded. The only documented use is their own bench tool.

### 8.2 Reset, uber and the other unencrypted commands

| Frame | Designers' words | Who can send it, in the published firmware |
|---|---|---|
| 0xDE | "reset badge to factory", "badge id = 0xadbe, data = 0xef29d6a2" ("Coms" row 32); "; Weird packets (id out of range like badge reset)" and "; clear badge ram" (badge `.asm` lines 740, 742) | Anyone. It is handled before the id range check and the vendo check, and needs only the fixed id and the fixed four data bytes, no key. |
| 0x0A | "go uber", "dest badge id" ("Coms" row 28) | Any sender that puts 0x02FF in the id field. |
| 0x06, 0x09, 0x0B | "set quest", "clear egg", "complete quest" ("Coms" rows 24, 27, 29) | The same. |
| 0x01 | "request dump see below for byte order and description" ("Coms" row 19) | The same. |

The firmware's test for a packet "from Vendo" (line 937) is that the cleartext id field equals 0x02FF. Nothing
else identifies the machine.

The designers' bench tool sends both special frames through an IR Hack: its menu has "u = clear badge to
defaults" and "v = send uber" (`perl/Cyphercon_2020_test.pl` lines 915-916). The production server never sends
either. No sentence says whether the reset frame was meant for players.

**Reading.** The notes plan for a badge's LED mode to be switched to uber by a command packet from the vending
machine or from an IR Hack. They do not say who would hold the IR Hack. The "Art" sheet ties "Uber" to "(VIP
buys before Nov1 and Vendors)" (A3, E3), and the bench tool sends uber through an IR Hack, so staff use is at
least as likely as player use.

## 9. What the designers did not say

Searched for and not found, in the workbook, the firmware, the Perl, the README and the public web pages that
could be read:

- How the handshake was expected to be broken.
- Whether players were meant to recover keys.
- Whether the Red Badge was confirmed as the hard hack's prize (the notes have "red badge?").
- Why the server tests the balance at line 429 against the notes, and which of the two was written first.
- Any anti-cheat measure for credits, the vending machine or the crypto. The one cell that uses the word is
  about the game's sleep timer ("cheat protect", "Game mechanics" D14), and that timer did not ship.
- What the reset frame was for outside the bench.

Two public sources most likely to hold more of the designers' own words were **not read**: the tymkrs thread
`reddit.com/r/Tymkrs/comments/129sqlv/cyphercon_badge_2022_cyphercon_50/`, which could not be fetched, and the
46-minute recorded badge panel from the conference (YouTube id `R0qsBhglN1s`), whose captions could not be
retrieved. A person can check both in a few minutes.

## 10. Stated design against published code

| # | The notes say | The published code does | Effect |
|---|---|---|---|
| 1 | Do not test the balance on the server; the handshake is the check (C18) | Tests it first, `Vendo_server.pl:429` | Item 33 cannot be bought. A dump cannot show more than 768 credits, so no price above 768 ever reaches the handshake, and item 33 is the only such price. |
| 2 | That is deliberate, so more than 768 can be spent (C19) | Same line | More than 768 can be spent only across several purchases of items 1 to 32, by a device with a key. |
| 3 | The hard hack's ceiling is "65536 (0xFFFF)" (B6) | Price 65536 in the table; two-byte field; request goes out as 4096 (lines 436-437) | Two numbers are in play: 65536 at the gate (line 429) and in the rescan (line 573), 4096 in the request and in the reply comparison (line 560). |
| 4 | After the reply, check that spent rose by the amount requested (C85) | Checks that the balance fell by the table price (line 573) | Even with the gate gone, a badge that honestly pays the 4096 it was asked for fails the check for a 65536 item. |
| 5 | Vendo ONCE is "3 bytes of random data via any method" (C28) | Perl `rand()`, never seeded by the script, shared with the display messages | The value can be predicted from the display (`WRITEUP.md` finding S17). |
| 6 | Prices as on the price sheet | The sheet's prices are the commented-out table at line 77. The live table at line 78 is lower for every item except 33: half for 17 items, 10 down to 1 for eight, 30 down to 10 for five, 25 to 15 and 200 to 75 for one each | The event database's first 47 sales are at the sheet's prices and the other 168 at the lower ones. Item 33 stayed at 65536 in both. |
| 7 | The badge refuses when it has "insuffcient credits" (C55) | It does (badge `.asm` lines 5717-5745) | An honest badge with an honest count cannot pay for the hard hack's prize. The count itself can be inflated by the reset frame (`RED_BADGE.md` section 6). |

Rows 1 and 4 are the two lines that the flagged server can switch back: `--no-credit-gate` and
`--postcheck=spent` give the server the notes describe. `RED_BADGE.md` section 7 lists who takes item 33 on each
of the 24 combinations, and `EVIL_DEVICE.md` section 7 gives the same for a device that is not a badge.

## 11. What happened at the event

From `perl/cyphercon2022.db`, queried on a copy.

**Reading.** The log is from the event and the machine's clock was not set. Its timestamps run from 2022-02-07
08:39:48 to 2022-02-08 00:33:15, before the badge firmware's own build date ("29Mar2022"), while the conference
pages (`cyphercon.com/history/`) give 28 and 29 April 2022.

| Measure | Value |
|---|---|
| Sales logged | 215, by 79 badges, 6311 credits in total |
| Items sold | 1 to 32, each at least once |
| Sales of item 33, or at a cost of 65536 or 4096 | 0 |
| Highest single price paid | 100 |
| Badges that visited the machine | 211 |
| Highest seen-id count | 768, one badge (id 020D), which had spent 732 |
| Highest balance | 697 |
| Sales at the price sheet's prices | 47: the first 47 rows of the log |
| Sales at the lower prices | 168: every row after that |
| Sales in the two IR Hack slots | 17 |
| Badges credited for badge ids that have no line in the key file | 16 of 211; three of them for more than 100 such ids |
| Badges whose spent counter was lower than their logged purchases | 12 |

- **The easy hack was used.** 16 badges held credit for ids in the badge ranges that were never programmed. The
  count leaves out ids from 0x2A0 up (outhouses and IR buttons, which have no key) and ten ids that the "Coms"
  sheet gives to IR buttons inside the speaker and vendor ranges (0x23B to 0x23F and 0x29B to 0x29F). With those
  ten counted as unprogrammed the figure is 27. It assumes every real badge has a line in the key file.
- **Twelve badges show less spent than the machine logged for them.** One had 766 credits of logged purchases
  against a counter of 160. **Reading:** they were reset with the 0xDE frame, the only path in the firmware that
  lowers the counter. A badge re-flashed during the event would look the same, and one of the twelve has two
  lines in the key file.
- **Prices were cut during the event.** Every sale matches one of the two tables exactly, and in row order the
  two groups do not mix.
- **Nobody bought item 33 through the server.** The log cannot show a dispense triggered by hand or over the
  controller's serial port, and on the published file the server could not have logged one in any case.

## 12. For anyone reusing this design

1. **Write the intended exploit down as a test.** The notes describe the hard hack in two sentences; one line in
   the server that tests the balance removes its prize, and nothing would have caught that.
2. **A prize price has to fit the field that carries it.** With a two-byte field, use 65535 at most, or a
   deliberately chosen lower price such as 4096 (`WRITEUP.md` section 5). Not one above the field.
3. **Check one quantity in one place.** The notes check spent against the amount requested. The server checks
   the balance against the table price. With a price that does not fit the field, those two disagree.
4. **Decide who enforces the balance, and check that it can.** The notes pick the badge. That holds only if the
   keys are hard to get and the badge's own count cannot be inflated; here neither is true (`WRITEUP.md`).
5. **If players are sold a transmitter, every unencrypted command is theirs.** That includes the reset frame,
   which undoes the spent counter: the machine logs every sale but computes the balance from the badge's dump
   alone and never consults its own log.

## 13. How this was checked

Five readers each took one group of sources (two halves of the workbook, the firmware, the Perl and database,
the public web) and returned quotes with locators. For the four local groups a second reader then opened every
locator, compared the text, looked up what the published code does on the same point, and searched again for
anything missed. Three further reviewers then checked this document itself: every workbook quote against its
cell, every code reference and database figure, and every sentence that states intent without a quote. Their
corrections are applied.

| Measure | Count |
|---|---|
| Statements collected from the release | 227 |
| Confirmed word for word | 222 (220 at the stated cell or line; the other two had their locators corrected) |
| Not word for word | 5, all in the Perl and database group: three annotated lists of print strings, one set of line fragments, and one description of the key file that quotes nothing. The fragments were found on the lines named. |
| Further statements found by the second readers | 86 |
| Compared with the published code: matches / partly / differs / cannot be checked / not applicable | 145 / 39 / 11 / 10 / 22 |
| Statements from public web pages | 28. The Hackaday comment and the event dates were fetched a second time and confirmed; the rest were read once. |
| Review of this document, first draft | 328 of 382 checked items right. Eight reports of a wrong statement, all corrected; the rest tightened. |

Of the ten "cannot be checked" rows, four are about the vending machine's controller board, whose firmware is
not in the release. The others are build counts with no device list to compare, the withheld Peacock files and
the machine's display program.

The comparisons with published code were made by reading the source; nothing from the release was executed for
this document. Results that come from running the server are in `RED_BADGE.md` and `EVIL_DEVICE.md`.
