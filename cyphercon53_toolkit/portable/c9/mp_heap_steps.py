# mp_heap_steps.py - the screen-by-screen run for mp_heap_run.py (see there). Not copied to the badge.

import gc
import sys

MP = hasattr(gc, "mem_alloc")


def mem():
    return gc.mem_alloc() if MP else 0


gc.collect()
M2 = mem()
import flamingo  # noqa: E402  (pulls in c9drv, fl_base, fl_act and fl_view)
gc.collect()
M3 = mem()
import c9fake  # noqa: E402
gc.collect()
M4 = mem()
import cyphercon53 as cc  # noqa: E402
from c9drv import B_RED, B_S1D, B_S1P, B_S2U, B_S2P  # noqa: E402

ME = 0x01B5


class Tap:
    """Hears what the app transmits."""

    def __init__(self):
        self.frames = []

    def heard(self, data, t_end, uart):
        self.frames.append(bytes(data))
        if len(self.frames) > 8:
            self.frames.pop(0)


def run(root, here, m0, m1):
    hw = c9fake.FakeHW(root, here + "/font_c9.bin")
    hw.uart.keep_log = False
    cc._now_ms, cc._diff_ms = hw.ticks_ms, hw.ticks_diff       # cyphercon53's waits follow the virtual clock
    peak = [0, 0, 0]                                           # raw high-water, live high-water, sample counter

    def sample():
        if MP:
            a = gc.mem_alloc()
            if a > peak[0]:
                peak[0] = a
            peak[2] += 1
            if peak[2] & 7 == 0:
                gc.collect()
                a = gc.mem_alloc()
                if a > peak[1]:
                    peak[1] = a

    hw.clock.on_sleep = sample
    tap = Tap()
    hw.uart.peers.append(tap)
    app = flamingo.App(hw)
    drv = c9fake.Driver(hw, app)
    key = app.keys.get(ME)
    badge = cc.Badge(ME, key)
    peer = c9fake.Peer(badge)
    hw.uart.peers.append(peer)
    failed = []

    def report(name, ok, what):
        raw, live = peak[0], peak[1]
        gc.collect()
        end = mem()
        peak[0] = peak[1] = end
        print("%-6s %-4s raw %6d live %6d end %6d  %s" % (name, "ok" if ok else "FAIL", raw, max(live, end), end, what))
        if not ok:
            failed.append(name)

    def goto(screen):
        while app.scr != screen:
            drv.tap(B_S1D)

    print("import  in use after collect: cyphercon53 +%d, this script +%d, app +%d, fake hardware +%d"
          % (m1 - m0, M2 - m1, M3 - M2, M4 - M3))
    gc.collect()
    peak[0] = peak[1] = mem()
    print("start   in use %d, free %d" % (peak[0], gc.mem_free() if MP else 0))

    # SNIFF: frames from somebody else; nothing is sent
    drv.run(300)
    hw.uart.inject(cc.build(3, cc.T_PING, 0x0123))
    drv.run(300)
    hw.uart.inject(cc.Badge(0x0042, bytes(10)).dump())
    drv.run(900)
    report("SNIFF", app.n_frames == 2 and hw.uart.tx_count == 0 and drv.rows()[1].startswith("DUMP  0042"),
           "2 frames heard, 0 sent, shows %r" % drv.rows()[1])

    goto(flamingo.S_READ)
    drv.tap(B_RED)
    report("READ", app.badge is not None and app.badge["id"] == ME and app.badge["once"] == badge.once,
           "id and once match the peer: %r" % drv.rows()[0])

    goto(flamingo.S_FARM)
    drv.tap(B_RED)
    drv.until(lambda: app.busy is None, 300000)
    report("FARM", cc.seen_count(badge.bitmap) == 768 and drv.rows()[1] == "seen768 cr   768",
           "peer seen %d, shows %r" % (cc.seen_count(badge.bitmap), drv.rows()[1]))

    goto(flamingo.S_PING)
    drv.tap(B_RED)
    report("PING", tap.frames[-1] == cc.build(1, cc.T_PING, 0), "last frame sent is a ping from 0000")

    goto(flamingo.S_FLAGS)
    drv.tap(B_RED)
    report("FLAGS", bool(badge.flags & cc.F_QUEST_START), "peer has quest-start, shows %r" % drv.rows()[1])

    goto(flamingo.S_DEBIT)
    drv.tap(B_S2P, 3)
    drv.tap(B_S2U, 2)
    drv.tap(B_S2P)
    drv.tap(B_S2U, 5)
    drv.tap(B_RED)
    report("DEBIT", badge.spent == 25 and app.debit_n == 25, "peer spent %d, shows %r" % (badge.spent, drv.rows()[1]))

    goto(flamingo.S_VENDO)
    drv.tap(B_RED)
    drv.tap(B_RED)
    report("VENDO", badge.spent == 50 and app.dispensed == [(0, 0)],
           "peer spent %d, dispensed %r, %r" % (badge.spent, app.dispensed, drv.rows()[0]))

    # BADGE: the app is the device in the socket, this script plays the vending machine by hand
    hw.uart.peers.remove(peer)
    goto(flamingo.S_BADGE)
    drv.tap(B_S2U)                    # id 0100
    drv.tap(B_S2P)
    drv.tap(B_S2U, 11)                # id 01B0
    drv.tap(B_S2P)
    drv.tap(B_S2U, 5)                 # id 01B5
    drv.tap(B_S2P)
    drv.tap(B_S2U, 3)                 # plan: wrap
    drv.tap(B_RED)
    hw.uart.inject(cc.build(0, cc.T_DUMP_REQ, cc.VENDO_ID))
    drv.run(900)
    f = cc.parse(tap.frames[-1])
    ok = f is not None and f[1] == cc.T_DUMP and f[2] == ME
    shown = -1
    if ok:
        d = cc.unpack_dump(f[3])
        shown = (cc.seen_count(d["bitmap"]) - d["spent"]) & 0xFFFF
        vonce = b"\x01\x02\x03"
        hw.uart.inject(cc.build(0, cc.T_SPEND, cc.VENDO_ID,
                                cc.encrypt(key, cc.request_plain(ME, d["once"], 37, vonce))))
        drv.run(600)
        f = cc.parse(tap.frames[-1])
        ok = (f is not None and f[1] == cc.T_CONFIRM
              and cc.decrypt(key, f[3])[0:7] == bytes([ME >> 8, ME & 0xFF]) + vonce + b"\x00\x25")
    report("BADGE", ok and shown == 65535, "plan wrap shows 16-bit credits %d, confirms a spend of 37" % shown)
    drv.tap(B_S1P)

    # DANGER: without the hold nothing goes out; with it the reset frame does
    hw.uart.peers.append(peer)
    goto(flamingo.S_DANGER)
    n = hw.uart.tx_count
    drv.tap(B_RED)
    drv.run(1000)
    drv.hold(B_RED, 2000)
    none_sent = hw.uart.tx_count == n
    drv.tap(B_RED)
    drv.hold(B_RED, 3300)
    report("DANGER", none_sent and tap.frames[-1] == cc.reset_frame() and badge.flags == 0 and hw.uart.tx_count == n + 1,
           "2 s hold sent nothing; 3 s hold sent the reset")

    print("frames sent %d, echoes removed %d, receive overruns %d, virtual time %d s"
          % (hw.uart.tx_count, hw.ir.echo_ok, hw.uart.overruns, hw.clock.us // 1000000))
    if failed:
        print("FAILED: " + " ".join(failed))
        sys.exit(1)
    print("all ok")
