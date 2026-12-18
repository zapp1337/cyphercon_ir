# hackir_bridge.py - the Cyphercon 9 badge as a HackIR: a byte-transparent USB <-> IR bridge.
#
# Same contract as the 2022 HackIR (analysis/PROTOCOL.md section 2.4): every byte the host sends goes out on
# IR unchanged; every byte the IR receiver hears goes to the host unchanged, including the badge's own
# transmissions (echo). No framing, no added bytes. The USB CDC baud rate is ignored, so the PC tools
# (analysis/hw/badgectl.py, transport.py) can open the badge's port at 4800 as they would a HackIR.
#
# IR out: UART0 TX at 3000 baud 8N1 on GP16 and the 38 kHz PIO gate on GP18, both from c9hw.py (c9hw._Uart:
# the carrier starts with the first byte sent). Needs c9hw.py, c9drv.py and font_c9.bin on the badge.
#
# IR in: a PIO receiver on GP17 (state machine 4), not UART0's own receiver. Measured on this badge
# (runs/2026-12-17_c9scope_1.txt): the IR receiver module shortens long carrier bursts by up to half a bit, so
# a 0x00 byte (9 bit times of carrier) often ends before the middle of bit 7, and the RP2040 UART, which
# samples mid-bit, reads it as 0x80. The PIO receiver samples each bit 0.3 bit times after its start
# instead (offline on the captured waveform every offset from 0.10 to 0.45 decodes the dump correctly,
# 0.50 gives the UART's 0x80 errors), and ignores low pulses shorter than 0.69 bit (real start bits measured 0.9 bit or longer; noise seen on this
# badge's receiver: 0.3..0.7 bit pulses, roughly 10..70 a second, which the UART delivers as 0xFF/0xFB/...).
# A byte whose stop bit reads low is still delivered (as a UART would). RX_PIO = False uses UART0 instead.
#
# Start (leaves the stock main.py untouched and the USB port free for the PC tools):
#     mpremote connect /dev/cu.usbmodemXXXX exec --no-follow "import hackir_bridge"
#
# Ways out, back to the stock firmware:
#   - hold the red button for 2 s while the bridge runs: machine.reset(), which boots the stock main.py
#     (the USB port disappears for a second and comes back);
#   - the host sends the 16-byte escape EXIT below: same reset (these 16 bytes never go out on IR; any
#     shorter prefix of it that is not completed within 50 ms is sent on unchanged);
#   - power-cycle the badge (USB unplug / battery switch);
#   - holding the red button at the moment the bridge is imported: it does not start at all.
# Host bytes arriving in the first second after start are discarded (mpremote's raw-REPL exit bytes).
# Ctrl-C does not stop it (keyboard interrupt is off: flamingo frames contain 0x03), so "mpremote reset"
# and similar REPL commands do NOT work while it runs: their bytes would go out on IR. Use EXIT instead.
#
# Display: "HACKIR bridge" and the byte counts, refreshed at most twice a second while idle.
# Pico LED (GP25): on while bytes are being sent. Badge LED 1: toggles on each received burst.

import sys
import select
import micropython
import machine
import time
import rp2

EXIT = b"\x1b\x1bHACKIR-EXIT\x1b\x1b\x1b\x1b"     # 16 bytes; reserved, never forwarded to IR
HOLD_MS = 50          # how long a partial EXIT prefix is held back before it is sent on as data
RED_EXIT_MS = 2000
LCD_EVERY_MS = 500
GRACE_MS = 1000
RX_PIO = True


@rp2.asm_pio(in_shiftdir=rp2.PIO.SHIFT_RIGHT, fifo_join=rp2.PIO.JOIN_RX)
def _rx_early():
    # clock = 16 x 3000 Hz. Cycle 0 = the cycle wait() sees the line low.
    wrap_target()
    label("start")
    wait(0, pin, 0)
    nop()                       [9]     # cycles 1..10
    jmp(pin, "start")                   # cycle 11 (0.69 bit): high again -> a glitch, not a start bit
    set(x, 7)                   [8]     # cycles 12..20
    label("bitloop")
    in_(pins, 1)                        # cycle 21 + 16k: bit k sampled 1.31 bit times after the edge
    jmp(x_dec, "bitloop")       [14]
    jmp(pin, "good")                    # stop bit, sampled at 9.31 bit times
    push(block)                         # framing error: deliver the byte anyway,
    wait(1, pin, 0)                     # then wait for the line to go idle
    jmp("start")
    label("good")
    push(block)
    wrap()


def _red_down():
    return not machine.Pin(1, machine.Pin.IN, machine.Pin.PULL_UP).value()


def run():
    if _red_down():
        print("hackir_bridge: red button held at start, not starting")
        return

    import c9hw
    hw = c9hw.HW()
    uart = hw._uart                 # c9hw._Uart: UART0 3000 baud + 38 kHz gate on GP18
    u = uart.uart                   # the machine.UART itself
    rxpin = machine.Pin(17, machine.Pin.IN)
    sm = None
    if RX_PIO:
        sm = rp2.StateMachine(4, _rx_early, freq=16 * 3000, in_base=rxpin, jmp_pin=rxpin)
        sm.active(1)
    try:
        hw.lcd.show("HACKIR bridge", "tx 0  rx 0")
        hw.lcd.flush()
    except Exception:
        pass

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    poller = select.poll()
    poller.register(sys.stdin, select.POLLIN)
    ticks_ms, ticks_diff = time.ticks_ms, time.ticks_diff
    rxbuf = bytearray(256)
    rxmv = memoryview(rxbuf)
    out = bytearray(64)
    n_tx = n_rx = 0
    held = 0                        # bytes of EXIT matched so far (held back, not yet sent)
    held_t = 0
    red_t = None
    lcd_t = ticks_ms()
    lcd_dirty = False
    rx_led = False

    def rx_pump():
        # bytes heard on IR into rxbuf; returns how many
        if sm is not None:
            if u.any():
                u.read(u.any())     # UART0's own receiver also hears everything: discard
            n = 0
            while n < len(rxbuf) and sm.rx_fifo():
                rxbuf[n] = sm.get() >> 24
                n += 1
            return n
        a = u.any()
        if not a:
            return 0
        return u.readinto(rxmv[:min(a, len(rxbuf))]) or 0

    micropython.kbd_intr(-1)        # from here on 0x03 from the host is data, not KeyboardInterrupt
    try:
        # Start-up grace: host bytes in the first GRACE_MS are discarded, not sent. mpremote writes "\r\x02"
        # (leave raw REPL) as it disconnects after "exec --no-follow"; those must not go out on IR.
        t0 = ticks_ms()
        while ticks_diff(ticks_ms(), t0) < GRACE_MS:
            while poller.poll(0):
                if not stdin.read(1):
                    break
            n = rx_pump()
            if n:
                stdout.write(rxmv[:n])
                n_rx += n
        while True:
            # host -> IR
            k = 0
            while k < len(out) and poller.poll(0):
                c = stdin.read(1)
                if not c:
                    break
                b = c[0]
                if b == EXIT[held]:
                    held += 1
                    held_t = ticks_ms()
                    if held == len(EXIT):
                        return "exit"
                    continue
                if held:
                    # mismatch: the held prefix was data after all
                    for i in range(held):
                        if k == len(out):
                            uart.write(out)
                            n_tx += k
                            k = 0
                        out[k] = EXIT[i]
                        k += 1
                    held = 0
                    if b == EXIT[0]:
                        held = 1
                        held_t = ticks_ms()
                        continue
                if k == len(out):
                    break
                out[k] = b
                k += 1
            if held and ticks_diff(ticks_ms(), held_t) > HOLD_MS:
                for i in range(held):
                    if k < len(out):
                        out[k] = EXIT[i]
                        k += 1
                held = 0
            if k:
                hw.led(0, True)
                uart.write(memoryview(out)[:k])
                n_tx += k
                lcd_dirty = True
            elif hw._leds[0].value() and u.txdone():
                hw.led(0, False)

            # IR -> host
            a = rx_pump()
            if a:
                stdout.write(rxmv[:a])
                n_rx += a
                lcd_dirty = True
                rx_led = not rx_led
                hw.led(1, rx_led)

            # red button held: leave
            if _red_down():
                if red_t is None:
                    red_t = ticks_ms()
                elif ticks_diff(ticks_ms(), red_t) > RED_EXIT_MS:
                    return "red"
            else:
                red_t = None

            # display, only while nothing is moving
            if lcd_dirty and not k and not a and ticks_diff(ticks_ms(), lcd_t) > LCD_EVERY_MS:
                lcd_t = ticks_ms()
                lcd_dirty = False
                try:
                    hw.lcd.show("HACKIR bridge", "tx %d rx %d" % (n_tx, n_rx))
                    hw.lcd.flush()
                except Exception:
                    pass
    finally:
        micropython.kbd_intr(3)
        try:
            if sm is not None:
                sm.active(0)
            if uart.sm is not None:
                uart.sm.active(0)
            machine.Pin(18, machine.Pin.OUT, value=0)       # IR LED off
            hw.led(0, False)
            hw.led(1, False)
            hw.lcd.show("HACKIR stopped", "resetting")
            hw.lcd.flush()
        except Exception:
            pass


def _note(why):
    # one line on the badge's flash saying why the bridge stopped; the PC reads it before restarting
    try:
        with open("hackir_exit.txt", "w") as fh:
            fh.write("%d %s\n" % (time.ticks_ms(), why))
    except Exception:
        pass


try:
    _why = run()
except BaseException as e:                  # anything, including a KeyboardInterrupt that got through
    import io
    buf = io.StringIO()
    sys.print_exception(e, buf)
    _note("exception: " + buf.getvalue().replace("\n", " | "))
    raise
_note("returned: %s" % (_why,))
if _why in ("exit", "red"):
    time.sleep_ms(100)
    # machine.reset(), not soft_reset(): after "mpremote exec" the REPL is in raw mode, and a soft reset
    # there does not run main.py.
    machine.reset()
