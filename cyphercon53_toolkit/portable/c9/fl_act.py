# fl_act.py - flamingo tool, part 2 of 4: what the red button does on each screen.
#
# A mix-in for flamingo.App. Every method here that transmits does so through self.gate (fl_base.Gate).

import cyphercon53 as cc
from c9drv import B_RED, E_PRESS, E_RELEASE
from fl_base import (S_SNIFF, S_READ, S_FARM, S_PING, S_FLAGS, S_DEBIT, S_BADGE, S_VENDO, S_DANGER, BUSY_FARM,
                     BUSY_SERVE, BUSY_CONFIRM, FLAG_MENU, MODES, TxBlocked, _Asker, _Dev, _Frames, _Vendo, _flags,
                     _st)


class Actions:
    def _go(self):
        s = self.scr
        if s == S_SNIFF:
            self.res = ("SNIFF is passive", "nothing to send")
            return
        if s == S_DANGER:                        # no transmission yet: this only opens the confirmation screen
            self.busy = BUSY_CONFIRM
            self._ready = self._hold = False
            self._t_confirm = self.hw.ticks_ms()
            return
        self.gate.open = True
        self.hw.led(0, 1)
        try:
            if s == S_READ:
                self._go_read()
            elif s == S_FARM:
                self._go_farm()
            elif s == S_PING:
                self._go_ping()
            elif s == S_FLAGS:
                self._go_flags()
            elif s == S_DEBIT:
                self._go_debit()
            elif s == S_BADGE:
                self._go_badge()
            elif s == S_VENDO:
                self._go_vendo()
        except TxBlocked:
            self.res = ("TX BLOCKED", "see README")
        finally:
            if not self.busy:
                self._close()

    def _close(self):
        self.gate.open = False
        self.gate.danger = 0
        self.hw.led(0, 0)
        self.dirty = True

    def _stop(self):
        """Switch 1 push while FARM or BADGE is running."""
        if self.busy == BUSY_FARM:
            self.res = ("FARM stop @%03X" % self.farm_i, "%d ids sent" % self.farm_n)
        elif self.busy == BUSY_SERVE:
            self.res = ("BADGE stopped", "d%2d s%2d" % (self.srv_dumps, self.srv_spends))
            self._dev = self._frames = None
        self.busy = None
        self._close()

    def _go_read(self):
        self._say("READ  asking...", "wait up to 3 s")
        self.page = 0
        if self._read_badge(2, True) is None:
            self.badge = None
            self.res = ("READ  no reply", "aim + RED again")

    def _go_ping(self):
        if self.ping_what:
            sid, status = cc.START_BUTTON_ID, cc.ST_CON_START
        else:
            sid, status = self.ping_id, self.ping_st
        self.gate.write(cc.build(status, cc.T_PING, sid))
        self.res = ("PING sent", "from %04X st:%s" % (sid, _st(status)))

    def _go_farm(self):
        if self.farm_last < self.farm_first:
            self.res = ("FARM range?", "first > last")
            return
        self.busy = BUSY_FARM
        self.farm_i, self.farm_k, self.farm_n = self.farm_first, 0, 0
        self.farm_next = self.hw.ticks_ms()

    def _farm_tick(self):
        hw = self.hw
        self._poll_ir()
        if hw.ticks_diff(hw.ticks_ms(), self.farm_next) < 0:
            return
        if self.farm_i > self.farm_last:
            self.busy = None
            hw.led(1 + self.farm_n % 6, 0)
            self._say("FARM done %3d id" % self.farm_n, "reading badge...")
            d = self._read_badge()
            self.res = ("FARM done %3d id" % self.farm_n,
                        "no reply to read" if d is None else "seen%3d cr%6d" % (d["seen"], d["credits"]))
            self._close()
            return
        self.gate.write(cc.build(cc.ST_CON_START, cc.T_PING, self.farm_i))
        self.farm_next = hw.ticks_ms() + self.FARM_GAP_MS
        self.farm_k += 1
        if self.farm_k >= self.farm_rep:
            self.farm_k = 0
            hw.led(1 + self.farm_n % 6, 0)
            self.farm_i += 1
            self.farm_n += 1
            hw.led(1 + self.farm_n % 6, 1)
        self.dirty = True

    def _go_flags(self):
        label, kind, x = FLAG_MENU[self.flag_sel]
        V = cc.VENDO_ID
        if kind == "p":
            raw = cc.build(cc.ST_CON_START, cc.T_PING, x)
        elif kind == "m":
            raw = cc.build(0, cc.T_MINE, V)
        elif kind == "h":
            h = self.flag_hid
            raw = cc.build(0, cc.T_HYRON, h, bytes([h >> 8, h & 0xFF]))
        else:
            d = None
            if self.target is None or kind == "e":
                self._say("FLAG %s" % label, "reading badge...")
                d = self._read_badge()
                if d is None:
                    self.res = ("FLAG no badge", "nothing sent")
                    return
            tid = self.target
            t2 = bytes([tid >> 8, tid & 0xFF])
            if kind == "e":
                if d["id"] != tid:
                    self.res = ("FLAG %04X here" % d["id"], "not %04X: unsent" % tid)
                    return
                if not d["flags"] & cc.F_EGG:
                    self.res = ("FLAG no egg", "nothing sent")
                    return
                raw = cc.build(0, cc.T_CLEAR_EGG, V, t2 + bytes([d["egg_from"] >> 8, d["egg_from"] & 0xFF]))
            elif kind == "f":
                f = self._request(cc.build(0, cc.T_FOOD_REQ, V, t2 + bytes([self.flag_amt])), cc.T_FOOD_OK,
                                  self.FOOD_MS, tid)
                if f is None:
                    self.res = ("FOOD no reply", "asleep/low food?")
                else:
                    self.res = ("FOOD ok  %04X" % tid, "gave up %d" % f[3][0])
                return
            else:
                raw = cc.build(0, x, V, t2)
        self.gate.write(raw)
        self._say("sent %s" % label, "reading badge...")
        d = self._read_badge(1)
        self.res = ("sent %s" % label,
                    "sent; no re-read" if d is None else "fl:%s %s" % (_flags(d["flags"]), MODES[(d["state"] >> 8) & 3]))

    def _go_debit(self):
        if not self.keys.ok:
            self.res = ("DEBIT no keys", "keys.bin missing")
            return
        self._say("DEBIT %5d" % self.debit_n, "reading badge...")
        d = self._read_badge()
        if d is None:
            self.res = ("DEBIT no badge", "aim + RED again")
            return
        bid = d["id"]
        key = self.keys.get(bid)
        if key is None:
            self.res = ("DEBIT no key", "for id %04X" % bid)
            return
        n = self.debit_n
        r = cc._urandom(3)
        vonce = bytes([r[0] % 255, r[1] % 255, r[2] % 255])
        raw = cc.build(0, cc.T_SPEND, cc.VENDO_ID, cc.encrypt(key, cc.request_plain(bid, d["once"], n, vonce)))
        f = self._request(raw, cc.T_CONFIRM, self.CONFIRM_MS, bid)
        if f is None:
            self.res = ("DEBIT refused", "silent:funds/key")
            return
        p = cc.decrypt(key, f[3])
        why = None
        if sum(p) & 0xFF:
            why = "checksum"
        elif p[0] != bid >> 8 or p[1] != bid & 0xFF:
            why = "id"
        elif p[2:5] != vonce:
            why = "vendo once"
        elif ((p[5] << 8) | p[6]) != n:
            why = "amount"
        elif p[7] == d["once"] >> 8 or p[8] == d["once"] & 0xFF:     # as cc.Vendo.buy and hw/badgectl.py
            why = "once same"
        if why:
            self.res = ("DEBIT bad confrm", why)
            return
        d = self._read_badge()
        self.res = ("DEBIT ok   %04X" % bid,
                    "re-read failed" if d is None else "sp%5d cr%6d" % (d["spent"], d["credits"]))

    def _go_badge(self):
        bid = self.badge_id
        key = self.keys.get(bid)
        if key is None:
            self.res = ("BADGE no key", "for id %04X" % bid)
            return
        if self.badge_plan == 0:
            self._say("BADGE %04X" % bid, "preparing...")
            dev = cc.Badge(bid, key)
            i = 0
            while dev.count < self.badge_seen and i < 0x2FF:     # earn credits the way a badge does
                if i != bid:
                    dev.on_frame(cc.build(cc.ST_CON_START, cc.T_PING, i))
                i += 1
        else:
            dev = cc.EvilBadge(bid, key, self.badge_plan - 1)
        self._dev = _Dev(self, dev)
        self._frames = _Frames(self)
        self.srv_dumps = self.srv_spends = 0
        self.busy = BUSY_SERVE

    def _go_vendo(self):
        if self.vendo is None:
            self.vendo = _Vendo(_Asker(self), self.keys, None, True, "credits", None, True, self._dispense,
                                self.READ_MS)
        v = self.vendo
        idx = self.vendo_item
        if self.vendo_act == 0:
            self._say("SCAN  asking...", "wait up to 3 s")
            if v.scan() is None:
                self.res = ("SCAN  no badge", "aim + RED again")
            else:
                self.vendo_act = 1
                self.cur = 1
        elif v.badge is None:
            self.res = ("SELL  no badge", "SCAN first")
        else:
            self._say("SELL #%02d ..." % idx, "do not move")
            r = v.buy(cc.ITEMS[idx][0])
            if r["result"] == "vended":
                self.res = ("VENDED #%02d r%d c%d" % (idx, r["row"], r["col"]),
                            "cost%5d %6d" % (r["price"], v.badge["credits"]))
            else:
                self.res = ("NO SALE #%02d" % idx, r["result"] + ((":" + r["why"]) if "why" in r else ""))
            if len(self.dispensed) > 20:
                self.dispensed = self.dispensed[-20:]
        v.log = []                               # cc.Vendo keeps every frame; a badge has no room for that
        if len(v.sales) > 20:
            v.sales = v.sales[-20:]

    def _dispense(self, row, col):
        """There is no motor here: buzz and flash instead."""
        self.dispensed.append((row, col))
        for i in range(1, 7):
            self.hw.led(i, 1)
        self.hw.vibrate(80)
        for i in range(1, 7):
            self.hw.led(i, 0)

    # ------------------------------------------------------------------------------------------ danger
    def _confirm_event(self, b, k):
        if b == B_RED:
            if k == E_RELEASE:
                if self._hold:
                    self._confirm_end("cancelled", "nothing sent")       # let go before the three seconds
                else:
                    self._ready = True                                   # the press that opened this screen ended
            elif k == E_PRESS and self._ready:
                self._hold = True
                self.dirty = True
        elif k == E_PRESS:
            self._confirm_end("cancelled", "nothing sent")

    def _confirm_tick(self):
        hw = self.hw
        if self._hold:
            # watched_ms, not "time since the press": only what the loop has seen counts, so a release that
            # happened while the loop was held up (flash write, UART read) is never taken for a hold
            if hw.buttons.watched_ms(B_RED) >= self.HOLD_MS:
                self._fire()
        elif hw.ticks_diff(hw.ticks_ms(), self._t_confirm) > self.CONFIRM_SCREEN_MS:
            self._confirm_end("timed out", "nothing sent")

    def _confirm_end(self, top, bottom):
        self.busy = None
        self._ready = self._hold = False
        self.res = (top, bottom)
        self._close()

    def _still_red(self, top, bottom):
        """The last look before a DANGER frame goes out: the red button must be down at this very moment."""
        if self.hw.buttons.down(B_RED):
            return True
        self._confirm_end(top, bottom)
        return False

    def _fire(self):
        """The red button has been seen down for HOLD_MS without a break on the confirmation screen."""
        self.gate.open = True
        self.hw.led(0, 1)
        try:
            if self.danger_sel == 0:
                if self._still_red("cancelled", "nothing sent"):
                    self.gate.danger = 1
                    self.gate.write(cc.reset_frame())
                    self._confirm_end("RESET SENT", "all badges wiped")
            else:
                self._say("UBER: keep RED", "reading badge...")
                d = self._read_badge()
                if d is None:
                    self._confirm_end("UBER REFUSED", "no read: unsent")
                elif d["flags"] & cc.F_UBER or d["id"] in self._ubered:
                    self._confirm_end("UBER REFUSED", "already uber!")
                elif self._still_red("UBER cancelled", "RED let go"):
                    bid = d["id"]
                    self._ubered.append(bid)
                    self.gate.danger = 1
                    self.gate.write(cc.build(0, cc.T_UBER, cc.VENDO_ID, bytes([bid >> 8, bid & 0xFF])))
                    self._confirm_end("UBER SENT %04X" % bid, "never send again")
            self.hw.vibrate(60)
        except TxBlocked:
            self._confirm_end("TX BLOCKED", "see README")
