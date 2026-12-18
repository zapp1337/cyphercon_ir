"""Behavioural model of the Cyphercon 5.3 badge firmware's IR protocol handling.

Written from Tymkrs_Cyphercon_2020_badge.asm (line numbers in comments refer to it).
It models what an IR peer can observe or change. It does not model the display, LEDs,
timers or the food/poop tick: time-driven state is set through explicit methods.

Polarity note: the firmware keeps persistent state complemented in RAM/flash (0xFF = "zero",
status bits active-low, seen bit = 0). This model keeps everything in the *transmitted*
polarity, i.e. what a type-2 dump shows, which is also what the vending server sees.
"""
from . import frame, speck
from .dump import (Dump, FLAG_CON_START, FLAG_CURED, FLAG_DEAD, FLAG_EGG, FLAG_PINK_EYE,
                   FLAG_QUEST_DONE, FLAG_QUEST_START, FLAG_UBER, spend_confirm_plain)

MODE_DEAD, MODE_SLEEP, MODE_ACTIVE, MODE_HYPER = 0, 1, 2, 3
PINK_EYE_LIMIT = 50
FOOD_WARN = 81
FOOD_STARTUP = 255


class BadgeHung(Exception):
    """The firmware's interrupt handler has entered an infinite loop (see type 0x0A below)."""


class Lfsr32:
    """_2_CYCLE_LFSR (asm 3634-3661): 32-bit right-shifting LFSR, taps on bits 0, 2, 6, 7."""

    def __init__(self, badge_id):
        lo, hi = badge_id & 0xFF, (badge_id >> 8) & 0xFF
        # asm 2160-2180: LFSR_0 = idL | 0x10, LFSR_1 = idH, LFSR_2 = idL, LFSR_3 = idH
        self.state = (lo | 0x10) | (hi << 8) | (lo << 16) | (hi << 24)

    def cycle(self, n):
        s = self.state
        for _ in range(n):
            fb = (s ^ (s >> 2) ^ (s >> 6) ^ (s >> 7)) & 1
            s = (s >> 1) | (fb << 31)
        self.state = s
        return s & 0xFF

    def byte(self, i):
        return (self.state >> (8 * i)) & 0xFF


class Badge:
    def __init__(self, badge_id, key, con_started=True, mode=MODE_ACTIVE):
        self.id = badge_id
        self.key = bytes(key)
        # ---- persistent store (128 bytes of flash) ----
        self.flags = FLAG_CON_START if con_started else 0
        self.spent = 0
        self.sick_from = self.egg_from = self.quest_id = 0
        self.clicks = self.sleep_time = self.active_time = self.hyper_time = self.prego_time = 0
        self.died = self.ate = self.pooped = self.knocked_up = 0
        self.seen = set()
        # ---- volatile ----
        self.hung = False
        self.tx_busy = False
        self._boot(mode)

    # ------------------------------------------------------------------ power / time
    def _boot(self, mode=None):
        """START (asm 2059-2272)."""
        self.lfsr = Lfsr32(self.id)
        self.once = 0x0000                 # bank-2 RAM is zeroed at init; no dump sent yet
        self.hyron = None
        self.food, self.poop = FOOD_STARTUP, 0
        self.ctrl_byte = 0x01              # badge_ctrl bit 0 is set by the timer within 0.25 s of boot
        self._nap = False                  # set when con-start/rez leave the badge 'active' with zero timers
        self.seen.add(self.id)             # 2145-2216: own bit is set on every boot
        self.count = len(self.seen)        # 2218-2242: recounted from the bitmap only here
        if mode is None:
            mode = MODE_SLEEP if (self.flags & FLAG_CON_START and not self.flags & FLAG_DEAD) else MODE_DEAD
        self.mode = mode
        self.hung = False

    def power_cycle(self):
        self._boot()

    def wake(self, mode=MODE_HYPER):
        """The physical button (asm 4944-4957): hyper for 300 s, then active for 600 s, then asleep.
        This is the ONLY way an alive, con-started badge becomes awake for more than one frame."""
        if self.flags & FLAG_CON_START and not self.flags & FLAG_DEAD:
            self.mode = mode
            self._nap = False
            self.clicks = min(self.clicks + 1, 0xFFFFFF)   # the press is counted (asm 4959-4965)

    def sleep(self):
        """Timers ran out (or 15 minutes passed since the last button press)."""
        if self.mode in (MODE_ACTIVE, MODE_HYPER):
            self.mode = MODE_SLEEP

    def _awake_one_frame(self):
        # asm 919-922, 884-887, 1245-1248: badge_status = 2 but delay_down = 0, so the next main-loop
        # pass (long before another 37 ms frame can arrive) drops it to sleep (asm 4741-4775).
        self.mode, self.food, self.poop = MODE_ACTIVE, FOOD_STARTUP, 0
        self._nap = True

    def kill(self):
        """Starvation (asm 4868-4912). Founder, vendor and higher ids are 'undead' and never die (asm 2259-2271)."""
        if self.id >= 0x0240:
            return
        self.flags |= FLAG_DEAD
        self.mode = MODE_DEAD
        self.food = 0
        self.died = min(self.died + 1, 0xFFFF)

    # ------------------------------------------------------------------ views
    def bitmap(self):
        b = bytearray(96)
        for i in self.seen:
            b[i >> 3] |= 1 << (i & 7)      # asm 1328-1352: byte = id >> 3, bit = id & 7
        return bytes(b)

    def tx_status(self):
        """Status byte of every frame this badge sends (asm 1816-1827)."""
        s = frame.STATUS_CON_START if self.flags & FLAG_CON_START else 0
        if self.flags & FLAG_PINK_EYE and not self.flags & FLAG_CURED:
            s |= frame.STATUS_SICK
        return s

    def _frame(self, ftype, data=b""):
        return frame.Frame(self.tx_status(), ftype, self.id, data).encode()

    def ping(self):
        """A social-button press: wakes the badge, counts the click, transmits a ping (asm 4944-4993)."""
        if not self.flags & FLAG_CON_START or self.flags & FLAG_DEAD:
            return None
        self.wake()
        return self._frame(frame.T_PING)

    def dump_frame(self):
        """Type-2 reply (asm 1891-2005). Generating it draws a fresh once from the LFSR."""
        self.lfsr.cycle(16)                              # 1963
        self.once = (self.lfsr.byte(0) << 8) | self.lfsr.byte(1)   # 1964-1985
        d = Dump(flags=self.flags, spent=self.spent, sick_from=self.sick_from, egg_from=self.egg_from,
                 clicks=self.clicks, sleep_time=self.sleep_time, active_time=self.active_time,
                 hyper_time=self.hyper_time, prego_time=self.prego_time, died=self.died, ate=self.ate,
                 pooped=self.pooped, knocked_up=self.knocked_up, quest_id=self.quest_id, bitmap=self.bitmap(),
                 food=self.food, poop=self.poop, state=(self.mode << 8) | self.ctrl_byte, once=self.once)
        return self._frame(frame.T_DUMP, d.encode())

    # ------------------------------------------------------------------ receive path
    def on_ir(self, raw):
        """Feed one raw frame; returns the list of raw frames transmitted in response."""
        if self.hung:
            return []
        if self._nap:                                    # the main loop ran since the last frame
            self._nap = False
            if self.mode == MODE_ACTIVE and self.flags & FLAG_CON_START:
                self.mode = MODE_SLEEP
        try:
            f = frame.decode(raw)
        except ValueError:
            return []
        if f.type not in (0x00, 0x01, 0x03, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x0B, 0x0C, 0xDE):
            return []                                    # 558-668: any other type byte aborts the parse
        if f.badge_id == self.id:
            return []                                    # 690-699: own echo dropped
        out = []
        send_dump = False

        # --- factory reset, checked before the id range test (742-800) ---
        if f.type == frame.T_RESET and f.badge_id == 0xADBE and f.data == bytes.fromhex("ef29d6a2"):
            self.flags = 0                               # con NOT started, alive, nothing else
            self.spent = 0
            self.sick_from = self.egg_from = self.quest_id = 0
            self.clicks = self.sleep_time = self.active_time = self.hyper_time = self.prego_time = 0
            self.died = self.ate = self.pooped = self.knocked_up = 0
            self.seen = set()                            # own bit comes back only at next boot
            self.mode, self.food, self.poop = MODE_DEAD, 0, 0
            # NOTE: countH:countL is *not* cleared here. It stays at its old value until power-up.

        if f.badge_id > 0x02FF:
            return out                                   # 805-811

        # --- type 5: set "Hyr0n" id, from anyone (816-829). data = idH idL as sent ---
        if f.type == frame.T_HBDH:
            self.hyron = (f.data[0] << 8) | f.data[1]
        if self.hyron is not None and f.badge_id == self.hyron:   # 833-902
            if self.flags & FLAG_DEAD:
                self.flags &= ~FLAG_DEAD
                self._awake_one_frame()

        # --- con start: status bit 0 from any sender (906-934) ---
        if f.status & frame.STATUS_CON_START and not self.flags & FLAG_CON_START:
            self.flags |= FLAG_CON_START
            self._awake_one_frame()

        # --- packets the firmware only honours from id 0x02FF (937-1135) ---
        if f.badge_id == frame.VENDO_ID:
            target = (f.data[0] << 8) | f.data[1] if len(f.data) >= 2 else None
            if f.type == frame.T_DUMP_REQ and not self.tx_busy:
                # 948-970 only arms the transmitter. The bytes are read out of RAM by the TX interrupt
                # after this handler has finished, so the dump reflects everything done below
                # (including the seen-bit this very frame earns for id 0x02FF).
                send_dump = True
            elif f.type == frame.T_SPEND:
                reply = self._spend(f.data)
                if reply:
                    out.append(reply)
            elif f.type == frame.T_QUEST_START and target == self.id:
                self.flags |= FLAG_QUEST_START
            elif f.type == frame.T_CLEAR_EGG and target == self.id:
                egg = (f.data[2] << 8) | f.data[3]
                if egg == self.egg_from and self.flags & FLAG_EGG:
                    self.flags &= ~FLAG_EGG
                    self.egg_from = 0x02FF               # 1059-1062
            elif f.type == frame.T_UBER and target == self.id:
                if self.flags & FLAG_UBER:
                    # 1089-1090: "btfss INDF1,6 / goto IRQ_RX1_not_type9" jumps *backwards* to the
                    # label above this very test, with nothing changed. The ISR never returns and the
                    # watchdog is disabled (CONFIG3 WDTE_OFF). Only a power cycle recovers, and the
                    # uber bit is already in flash, so the next such packet hangs it again.
                    self.hung = True
                    raise BadgeHung("type 0x0A to an already-uber badge")
                self.flags |= FLAG_UBER
            elif f.type == frame.T_QUEST_DONE and target == self.id:
                if (self.quest_id >> 8) == 0x02 and (self.quest_id & 0xFF) != 0x00:   # 1114-1125
                    self.flags |= FLAG_QUEST_DONE

        # --- everything below runs for every sender, vendo included (1138 on) ---
        sid = f.badge_id
        if self.flags & FLAG_DEAD:                       # 1141-1264: resurrection paths
            founder = 0x0240 <= sid < 0x0280
            necro = 0x02E0 <= sid < 0x02FF
            if founder and self.flags & FLAG_QUEST_START and not self.flags & FLAG_QUEST_DONE:
                self.quest_id = sid
            if founder or necro:
                self.flags &= ~FLAG_DEAD
                self._awake_one_frame()

        if not self.flags & FLAG_CON_START or self.flags & FLAG_DEAD or self.mode == MODE_SLEEP:
            if send_dump:
                out.insert(0, self.dump_frame())
            return out                                   # 1268-1321

        if sid not in self.seen:                         # 1327-1434: any frame type earns the bit
            self.count = (self.count + 1) & 0xFFFF
            if not self.flags & FLAG_PINK_EYE and (self.count & 0xFF) > PINK_EYE_LIMIT:
                self.flags |= FLAG_PINK_EYE
                self.sick_from = self.id
            self.seen.add(sid)
        if f.status & frame.STATUS_SICK and not self.flags & FLAG_PINK_EYE:   # 1442-1460
            self.flags |= FLAG_PINK_EYE
            self.sick_from = sid

        if 0x0200 <= sid < 0x0240:                       # speaker: egg (1606-1634)
            if not self.flags & FLAG_EGG:
                self.flags |= FLAG_EGG
                self.egg_from = sid
                self.knocked_up = min(self.knocked_up + 1, 0xFFFF)
        elif 0x0280 <= sid < 0x02A0:                     # vendor / seed bag: refill (1640-1671)
            self.food = 255 - self.poop
            self.ate = min(self.ate + 1, 0xFFFF)
        elif 0x02A0 <= sid < 0x02C0:                     # outhouse (1673-1691)
            self.poop = 0
            self.pooped = min(self.pooped + 1, 0xFFFF)
        elif 0x02C0 <= sid < 0x02E0:                     # snake oil: cure (1693-1709)
            if self.flags & FLAG_PINK_EYE and not self.flags & FLAG_CURED:
                self.flags |= FLAG_CURED
        elif sid >= 0x02E0:
            # 1534-1604. The "is this the vendo" test uses XOR then tests Carry, which XOR does not
            # set, so every id >= 0x2E0 reaches the food-request handler.
            if f.type == frame.T_FOOD_REQ and len(f.data) == 3:
                tgt, want = (f.data[0] << 8) | f.data[1], f.data[2]
                if self.food >= FOOD_WARN and want < self.food - FOOD_WARN and tgt == self.id and not self.tx_busy:
                    self.food -= want
                    out.append(self._frame(frame.T_FOOD_OK, bytes([want])))
        if send_dump:
            out.insert(0, self.dump_frame())
        return out

    # ------------------------------------------------------------------ credits
    def available(self):
        """What the firmware believes it can spend: countH:countL - spent (asm 5691-5723)."""
        return self.count - self.spent

    def _spend(self, block):
        """DECRYPT_PACKET .. ENCRYPT_PACKET (asm 5070-6149). Returns a type-4 frame or None."""
        p = speck.decrypt(self.key, block)
        if self.tx_busy:
            return None                                  # 5650-5653
        if p[0] != (self.id >> 8) or p[1] != (self.id & 0xFF):
            return None                                  # 5659-5667
        if p[2] != (self.once >> 8) or p[3] != (self.once & 0xFF):
            return None                                  # 5668-5676
        if sum(p) & 0xFF:
            return None                                  # 5677-5690
        want = (p[4] << 8) | p[5]
        avail = self.count - self.spent
        if avail < 0 or avail - want < 0:
            return None                                  # 5717-5734: silent on insufficient funds
        self.spent = (self.spent + want) & 0xFFFF        # 5735-5743
        old_h, old_l = self.once >> 8, self.once & 0xFF
        self.once = (~old_l) & 0xFF                      # 5746-5748: onceH = 0, onceL = ~onceL
        n1 = self.lfsr.cycle(8)                          # 5782-5807: two fresh bytes, nudged if equal to the old once
        if n1 == old_h:
            n1 = (n1 + 1) & 0xFF
        n2 = self.lfsr.cycle(8)
        if n2 == old_l:
            n2 = (n2 + 1) & 0xFF
        plain = spend_confirm_plain(self.id, p[6:9], want, (n1 << 8) | n2)
        return self._frame(frame.T_CONFIRM, speck.encrypt(self.key, plain))
