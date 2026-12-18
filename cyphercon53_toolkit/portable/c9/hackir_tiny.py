# hackir_tiny.py: the Cyphercon 9 badge as a HackIR. Byte-transparent USB <-> IR (3000 baud 8N1 on 38 kHz),
# own transmissions echoed, like the 2022 HackIR (PROTOCOL.md 2.4). Standalone: no other file needed.
#
# Runs from RAM; the badge's flash and its stock firmware are not touched:
#     mpremote connect /dev/cu.usbmodemXXXX run --no-follow hackir_tiny.py
# (hw/transport.py open_bridge("c9") does this.) To leave: hold the red button 2 s, or power-cycle.
#
# IR out: UART0 TX on GP16; a PIO program puts 38 kHz on the LED (GP18) while TX is low.
# IR in: a PIO receiver on GP17 that samples 0.3 bit into each bit and ignores low pulses under 0.69 bit. The
# RP2040 UART samples mid-bit and misreads carrier bursts the IR module shortens (0x00 as 0x80), measured on this
# badge; this receiver does not (hw/runs 2026-12-17).
import sys, select, micropython, machine, rp2, time
from machine import Pin


@rp2.asm_pio(set_init=rp2.PIO.OUT_LOW)
def carrier():
    wrap_target()
    label("l")
    set(pins, 0)
    jmp(pin, "l")
    set(pins, 1)[1]
    wrap()


@rp2.asm_pio(in_shiftdir=rp2.PIO.SHIFT_RIGHT, fifo_join=rp2.PIO.JOIN_RX)
def receiver():                        # clock 16 x 3000 Hz
    wrap_target()
    label("start")
    wait(0, pin, 0)
    nop()[9]
    jmp(pin, "start")                  # high again at 0.69 bit: noise
    set(x, 7)[8]
    label("bit")
    in_(pins, 1)                       # bit k sampled 1.31 + k bit times after the start edge
    jmp(x_dec, "bit")[14]
    jmp(pin, "good")
    push(block)                        # framing error: deliver the byte anyway,
    wait(1, pin, 0)                    # then wait for idle
    jmp("start")
    label("good")
    push(block)
    wrap()


uart = machine.UART(0, 3000, tx=Pin(16), rx=Pin(17), txbuf=256, rxbuf=256)
rp2.StateMachine(0, carrier, freq=38000 * 4, set_base=Pin(18, Pin.OUT, value=0), in_base=Pin(16), jmp_pin=Pin(16)).active(1)
sm = rp2.StateMachine(4, receiver, freq=16 * 3000, in_base=Pin(17, Pin.IN), jmp_pin=Pin(17))
sm.active(1)
red = Pin(1, Pin.IN, Pin.PULL_UP)
inp, out = sys.stdin.buffer, sys.stdout.buffer
poll = select.poll()
poll.register(sys.stdin, select.POLLIN)
tx, rxb = bytearray(64), bytearray(256)
micropython.kbd_intr(-1)               # frames contain 0x03: it must be data, not Ctrl-C
t0 = time.ticks_ms()
red_t = None
while True:
    n = 0
    while n < 64 and poll.poll(0):
        c = inp.read(1)
        if not c:
            break
        tx[n] = c[0]
        n += 1
    if n and time.ticks_diff(time.ticks_ms(), t0) > 1000:   # first second: mpremote's own exit bytes, dropped
        uart.write(tx[:n])
    if uart.any():
        uart.read()                    # the UART's receiver hears the same line: discarded
    k = 0
    while k < 256 and sm.rx_fifo():
        rxb[k] = sm.get() >> 24
        k += 1
    if k:
        out.write(rxb[:k])
    if red.value():
        red_t = None
    elif red_t is None:
        red_t = time.ticks_ms()
    elif time.ticks_diff(time.ticks_ms(), red_t) > 2000:
        machine.reset()
