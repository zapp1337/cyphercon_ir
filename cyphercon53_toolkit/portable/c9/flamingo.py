# flamingo.py - "flamingo tool": a Cyphercon 5.3 (2022) badge / vending-machine tool for the Cyphercon 9 badge.
#
# The app never touches hardware itself. It is given an object (c9hw.HW on the badge, c9fake.FakeHW in tests)
# with: lcd, buttons, ir, led(i, on), vibrate(ms), ticks_ms(), ticks_diff(a, b), sleep_ms(n), open(name, mode).
# The protocol is cyphercon53.py, unmodified.
#
# Controls (README.md has the per-screen detail):
#   switch 1 up / down   previous / next screen          switch 1 push   back, cancel, stop
#   switch 2 up / down   change the value at the cursor   switch 2 push   move the cursor
#   red button           the screen's action. Nothing is ever transmitted except from a red-button action.
#
# Safety: every byte for the IR LED goes through Gate.write(). The gate is shut except while a red-button
# action is running, passes only single valid frames, and passes a type 0xDE (reset) or 0x0A (uber) frame only
# with a one-shot permit that the DANGER screen grants after the red button has been seen held for three
# seconds on its confirmation screen (seen: at every pass of the loop, see c9drv.Buttons.watched_ms) and is
# still down at the moment the frame goes out.

import gc
import cyphercon53 as cc
from c9drv import B_RED, B_S1U, B_S1D, B_S1P, B_S2U, B_S2D, B_S2P, E_PRESS, E_REPEAT
from fl_base import (S_SNIFF, S_READ, S_FARM, S_PING, S_FLAGS, S_DEBIT, S_BADGE, S_VENDO, S_DANGER, N_SCREENS,
                     BUSY_FARM, BUSY_SERVE, BUSY_CONFIRM, FLAG_MENU, _FARM_STOPS, _PING_STOPS, _FLAG_T, _FLAG_F,
                     _FLAG_H, _DEBIT_STOPS, _BADGE_STOPS, _VENDO_STOPS, _DANGER_STOPS, Gate, KeyStore, _hex)
gc.collect()
from fl_act import Actions
gc.collect()
from fl_view import Views
gc.collect()


class App(Actions, Views):
    READ_MS = 1500           # wait for a dump: it starts about 25 ms after the request and lasts 484 ms
    CONFIRM_MS = 1500        # wait for a spend confirm (about 35 ms + 70 ms on a real badge)
    FOOD_MS = 600
    FARM_GAP_MS = 30         # pause after each farm ping (hw/badgectl.py uses the same)
    HOLD_MS = 3000           # red button hold that confirms a DANGER frame (counted by Buttons.watched_ms)
    CONFIRM_SCREEN_MS = 15000
    SLICE_MS = 40            # how long BADGE mode serves before looking at the buttons again
    REPLY_DELAY_MS = 25      # a real badge starts its reply about 25 ms after the request
    MAX_PAIRS = 500
    PAIR_MS = 3000           # a confirm heard later than this after a spend request is not its answer
    GC_EVERY = 1             # collect garbage every n-th pass of the loop (0 = never; the CPython tests use that)

    def __init__(self, hw, keys_name="keys.bin", pairs_name="flamingo_pairs.txt"):
        self.hw = hw
        self.gate = Gate(hw.ir)
        self.keys = KeyStore(hw.open, keys_name)
        self.pairs_name = pairs_name
        self.parser = cc.Parser()
        self.scr = S_SNIFF
        self.cur = 0
        self.busy = None
        self.res = None              # (top, bottom) shown until the next button press
        self.dirty = True
        self._ph = 0
        # sniffer
        self.hist = []               # newest first: (type, sender id, status, None or (seen, spent, once))
        self.hidx = 0
        self.sdetail = 0
        self.n_frames = 0
        self.n_pairs = 0
        self._t3 = None
        self._t3_at = 0
        self._onces = {}
        # values the screens edit
        self.badge = None            # last dump read, as a dict
        self.page = 0
        self.target = None
        self.farm_first, self.farm_last, self.farm_rep = 0x000, 0x2FE, 2
        self.farm_i = self.farm_k = self.farm_n = self.farm_next = 0
        self.ping_what, self.ping_id, self.ping_st = 0, 0, 1
        self.flag_sel, self.flag_amt, self.flag_hid = 0, 16, 0
        self.debit_n = 0
        self.badge_id, self.badge_plan, self.badge_seen = 0, 0, 100
        self.vendo_act, self.vendo_item = 0, 3
        self.danger_sel = 0
        self.vendo = None
        self.dispensed = []
        self._dev = self._frames = None
        self.srv_dumps = self.srv_spends = 0
        self._ready = self._hold = False
        self._t_confirm = 0
        self._ubered = []
        self._steps = 0
        self._draw()

    # ------------------------------------------------------------------------------------------ main loop
    def run(self):
        while True:
            self.step()
            self.hw.sleep_ms(5)

    def step(self):
        for ev in self.hw.buttons.poll():
            self.on_event(ev)
        b = self.busy
        if b == BUSY_FARM:
            self._farm_tick()
        elif b == BUSY_SERVE:
            cc.serve(self._dev, self._frames, self.SLICE_MS, 0)
        else:
            if b == BUSY_CONFIRM:
                self._confirm_tick()
            self._poll_ir()
        self._draw()
        self._steps += 1
        if self.GC_EVERY and self._steps % self.GC_EVERY == 0:
            gc.collect()

    # ------------------------------------------------------------------------------------------ buttons
    def on_event(self, ev):
        b, k = ev & 0x0F, ev & 0xF0
        if self.busy == BUSY_CONFIRM:
            return self._confirm_event(b, k)
        if self.busy:
            if b == B_S1P and k == E_PRESS:
                self._stop()
            return
        if k != E_PRESS and not (k == E_REPEAT and (b == B_S2U or b == B_S2D)):
            return
        self.dirty = True
        if self.res is not None:                 # any press clears a result; all but "back" then act as usual
            self.res = None
            if b == B_S1P:
                return
        if b == B_S1U:
            self._goto(self.scr - 1)
        elif b == B_S1D:
            self._goto(self.scr + 1)
        elif b == B_S1P:
            self.cur = 0
        elif b == B_S2P:
            if self.scr == S_SNIFF:
                self.sdetail = (self.sdetail + 1) % 3
            else:
                n = len(self._stops())
                self.cur = (self.cur + 1) % n if n else 0
        elif b == B_S2U:
            self._adjust(1)
        elif b == B_S2D:
            self._adjust(-1)
        elif b == B_RED:
            self._go()

    def _goto(self, i):
        self.scr = i % N_SCREENS
        self.cur = 0
        self.page = 0

    def _stops(self):
        s = self.scr
        if s == S_FARM:
            return _FARM_STOPS
        if s == S_PING:
            return _PING_STOPS if self.ping_what == 0 else _PING_STOPS[:1]
        if s == S_FLAGS:
            k = FLAG_MENU[self.flag_sel][1]
            if k == "t" or k == "e":
                return _FLAG_T
            if k == "f":
                return _FLAG_F
            if k == "h":
                return _FLAG_H
            return _FLAG_T[:1]
        if s == S_DEBIT:
            return _DEBIT_STOPS
        if s == S_BADGE:
            return _BADGE_STOPS if self.badge_plan == 0 else _BADGE_STOPS[:4]
        if s == S_VENDO:
            return _VENDO_STOPS
        if s == S_DANGER:
            return _DANGER_STOPS
        return ()

    def _adjust(self, d):
        st = self._stops()
        if not st:
            if self.scr == S_SNIFF:              # up = newer, down = older
                self.hidx = max(0, min(self.hidx - d, len(self.hist) - 1))
            elif self.scr == S_READ:
                self.page = (self.page - d) % 4
            return
        if self.cur >= len(st):
            self.cur = 0
        attr, step, lo, hi, wraps, row, col = st[self.cur]
        v = getattr(self, attr)
        v = (0 if v is None else v) + d * step
        if v > hi:
            v = lo if wraps else hi
        elif v < lo:
            v = hi if wraps else lo
        setattr(self, attr, v)

    # ------------------------------------------------------------------------------------------ receiving
    def _poll_ir(self):
        for raw in self.parser.feed(self.gate.read(0)):
            self._sniffed(raw, cc.parse(raw))

    def _sniffed(self, raw, f):
        status, t, sid, data = f
        self.n_frames += 1
        ex = None
        if t == cc.T_DUMP:
            d = cc.unpack_dump(data)
            ex = (cc.seen_count(d["bitmap"]), d["spent"], d["once"])
            if sid not in self._onces and len(self._onces) >= 4:
                self._onces = {}
            self._onces[sid] = d["once"]
        elif t == cc.T_SPEND and sid == cc.VENDO_ID:
            self._t3 = raw
            self._t3_at = self.hw.ticks_ms()
        elif t == cc.T_CONFIRM and self._t3 is not None:
            if self.hw.ticks_diff(self.hw.ticks_ms(), self._t3_at) <= self.PAIR_MS:
                self._store_pair(sid, self._t3, raw)
            self._t3 = None
        self.hist.insert(0, (t, sid, status, ex))
        if len(self.hist) > 8:
            self.hist.pop()
        if self.hidx and self.hidx < len(self.hist) - 1:
            self.hidx += 1                       # keep showing the frame the user scrolled to
        self.dirty = True

    def _store_pair(self, sid, t3, t4):
        """A spend request and its confirm, with the once from that badge's last dump: enough to recover its key."""
        if self.n_pairs >= self.MAX_PAIRS:
            return
        once = self._onces.get(sid)
        line = "id=%04x once=%s t3=%s t4=%s\n" % (sid, "----" if once is None else "%04x" % once, _hex(t3), _hex(t4))
        try:
            f = self.hw.open(self.pairs_name, "a")
            f.write(line)
            f.close()
            self.n_pairs += 1
        except OSError:
            pass

    def _tx(self, raw):
        """Send one frame as a request: nothing that was received before it had left the LED can answer it.

        Frames complete by then go to the sniffer; the start of a frame still arriving is dropped."""
        self._poll_ir()
        self.gate.write(raw)
        for r in self.parser.feed(self.gate.stale()):
            self._sniffed(r, cc.parse(r))
        self.parser.buf = b""

    def _request(self, raw, want, timeout_ms, sender=None):
        """Send one frame, return the first frame of type want (from sender, if given) as a parsed tuple.

        Only a frame that arrived entirely after the request had left counts (see _tx)."""
        self._tx(raw)
        hw = self.hw
        t0 = hw.ticks_ms()
        while hw.ticks_diff(hw.ticks_ms(), t0) < timeout_ms:
            for r in self.parser.feed(self.gate.read(20)):
                f = cc.parse(r)
                if f[1] == want and f[2] != cc.VENDO_ID and (sender is None or f[2] == sender):
                    return f
                self._sniffed(r, f)
        return None

    def _read_badge(self, tries=2, retarget=False):
        """Dump request from 0x02FF. Returns the dump as a dict (also kept in self.badge) or None."""
        raw = cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID)
        for _ in range(tries):
            f = self._request(raw, cc.T_DUMP, self.READ_MS)
            if f is not None:
                d = cc.unpack_dump(f[3])
                d["id"], d["status"] = f[2], f[0]
                d["seen"] = cc.seen_count(d["bitmap"])
                d["credits"] = d["seen"] - d["spent"]
                d["bitmap"] = None
                self.badge = d
                if retarget or self.target is None:
                    self.target = f[2]
                return d
        return None


def main():
    from c9hw import HW
    hw = HW()
    try:
        App(hw).run()
    except Exception as e:                   # say so on the panel, then let the REPL show the traceback
        hw.lcd.show("flamingo stopped", repr(e))
        hw.lcd.flush()
        raise
