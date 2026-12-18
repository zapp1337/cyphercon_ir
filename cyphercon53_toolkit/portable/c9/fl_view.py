# fl_view.py - flamingo tool, part 3 of 4: what each screen shows.
#
# A mix-in for flamingo.App. Two rows of 16 characters; README.md explains every line.

import cyphercon53 as cc
from c9drv import B_RED
from fl_base import (S_SNIFF, S_READ, S_FARM, S_PING, S_FLAGS, S_DEBIT, S_BADGE, S_VENDO, N_SCREENS, BUSY_FARM,
                     BUSY_SERVE, BUSY_CONFIRM, TYPE_NAMES, MODES, PLANS, FLAG_MENU, _flags, _st)


class Views:
    def _view(self):
        s = self.scr
        cur = None
        st = self._stops()
        if st:
            c = st[self.cur] if self.cur < len(st) else st[0]
            cur = (c[5], c[6])
        if s == S_SNIFF:
            top = "SNIFF f:%3d p:%2d" % (self.n_frames % 1000, self.n_pairs % 100)
            if not self.hist:
                return top, "listening...", None
            if self.hidx:
                top = "SNIFF #-%d   p:%2d" % (self.hidx, self.n_pairs % 100)
            t, sid, status, ex = self.hist[self.hidx]
            if ex is not None and self.sdetail == 1:
                return top, "seen%3d sp%6d" % (ex[0], ex[1]), None
            if ex is not None and self.sdetail == 2:
                return top, "once %04X %6d" % (ex[2], ex[0] - ex[1]), None
            return top, "%-5s %04X st:%s" % (TYPE_NAMES.get(t, "T%02X" % t), sid, _st(status)), None
        if s == S_READ:
            d = self.badge
            if d is None:
                return "READ  RED = read", "sends 1 dump req", None
            p = self.page
            if p == 0:
                return "RD %04X cr%6d" % (d["id"], d["credits"]), "seen%3d sp%6d" % (d["seen"], d["spent"]), None
            if p == 1:
                return ("once %04X m:%s" % (d["once"], MODES[(d["state"] >> 8) & 3]),
                        "fl:%s %02X" % (_flags(d["flags"]), d["flags"]), None)
            if p == 2:
                return "food%3d poop%3d" % (d["food"], d["poop"]), "ck%8d q%04X" % (d["clicks"], d["quest_id"]), None
            return ("sick%04X egg%04X" % (d["sick_from"], d["egg_from"]),
                    "died%5d st:%s" % (d["died"], _st(d["status"])), None)
        if s == S_FARM:
            if self.busy == BUSY_FARM:
                n = self.farm_last - self.farm_first + 1
                return ("FARM %03X/%03X%3d%%" % (self.farm_i, self.farm_last, (self.farm_i - self.farm_first) * 100 // n),
                        "S1 push = cancel", None)
            n = max(0, self.farm_last - self.farm_first + 1) * self.farm_rep
            return ("FARM %03X-%03X x%d" % (self.farm_first, self.farm_last, self.farm_rep),
                    "RED=go   ~%3d s" % ((n * (48 + self.FARM_GAP_MS) + 999) // 1000), cur)    # 78 ms a frame
        if s == S_PING:
            if self.ping_what:
                return "PING  con-start", "id 02FE st:C-", cur
            return "PING  one ping", "id %04X st:%s" % (self.ping_id, _st(self.ping_st)), cur
        if s == S_FLAGS:
            label, kind, x = FLAG_MENU[self.flag_sel]
            tg = "auto" if self.target is None else "%04X" % self.target
            if kind == "t":
                bottom = "to %s RED=send" % tg
            elif kind == "e":
                bottom = "to %s +1 read" % tg
            elif kind == "f":
                bottom = "to %s amt %3d" % (tg, self.flag_amt)
            elif kind == "h":
                bottom = "hyr0n id %04X" % self.flag_hid
            else:
                bottom = "from %04X RED=tx" % (cc.VENDO_ID if kind == "m" else x)
            return "FLAG %s" % label, bottom, cur
        if s == S_DEBIT:
            return "DEBIT amt  %5d" % self.debit_n, "RED: read+spend" if self.keys.ok else "no keys.bin!", cur
        if s == S_BADGE:
            if self.busy == BUSY_SERVE:
                d = self._dev.dev
                if self.badge_plan == 0:
                    bottom = "d%2d s%2d sp%5d" % (self.srv_dumps % 100, self.srv_spends % 100, d.spent)
                else:
                    bottom = "d%2d s%2d rq%5d" % (self.srv_dumps % 100, self.srv_spends % 100,
                                                  d.requests[-1] if d.requests else 0)
                return "RUN %04X S1=stop" % self.badge_id, bottom, None
            top = "BADGE %04X %s" % (self.badge_id, PLANS[self.badge_plan])
            if not self.keys.ok:
                return top, "no keys.bin!", cur
            return top, ("seen %3d RED=run" % self.badge_seen) if self.badge_plan == 0 else "RED=run  S1=stop", cur
        if s == S_VENDO:
            idx = self.vendo_item
            it = cc.ITEMS[idx]
            b = self.vendo.badge if self.vendo else None
            if self.vendo_act == 0 or b is None:
                top = "SCAN      RED=tx" if self.vendo_act == 0 else "SELL  scan first"
            else:
                top = "SELL %04X %6d" % (b["id"], b["credits"])
            return top, "#%02d %-6s%6d" % (idx, it[0][:6], it[1]), cur
        # S_DANGER
        if self.busy == BUSY_CONFIRM:
            top = "UBER badge ONCE?" if self.danger_sel else "WIPE ALL BADGES?"
            if self._hold:
                left = max(0, self.HOLD_MS - self.hw.buttons.watched_ms(B_RED))
                return top, "sending in %d.%d s" % (left // 1000, (left % 1000) // 100), None
            return top, "HOLD RED 3 s=yes", None
        return "DANGER uber 1x" if self.danger_sel else "DANGER wipe ALL", "RED = next step", cur

    def _paint(self, top, bottom):
        lcd = self.hw.lcd
        lcd.show(top, bottom)
        lcd.strip(self.scr, N_SCREENS, self.gate.sent > 0)
        lcd.flush()

    def _draw(self):
        ph = (self.hw.ticks_ms() >> 9) & 1
        if not self.dirty and ph == self._ph and self.busy != BUSY_CONFIRM:
            return
        self._ph = ph
        self.dirty = False
        if self.res is not None:
            top, bottom = self.res
        else:
            top, bottom, cur = self._view()
            if cur is not None and ph and not self.busy:      # the cursor: blink an underscore
                c = cur[1]
                if cur[0]:
                    bottom = ("%-16s" % bottom)[:c] + "_" + bottom[c + 1:]
                else:
                    top = ("%-16s" % top)[:c] + "_" + top[c + 1:]
        self._paint(top, bottom)

    def text(self):
        """The two rows as shown, without the blinking cursor."""
        if self.res is not None:
            top, bottom = self.res
        else:
            top, bottom, cur = self._view()
        return "%-16s" % top[:16], "%-16s" % bottom[:16]

    def _say(self, top, bottom):
        """Put a message up now, before something that blocks."""
        self._paint(top, bottom)
        self.dirty = True
