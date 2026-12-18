# c9hw.py - the Cyphercon 9 (2026) badge itself: Raspberry Pi Pico (RP2040), MicroPython.
#
# The only file of the flamingo tool that imports machine and rp2. NOT RUN ON HARDWARE by its author: the
# pin numbers, the display initialisation sequence and the PIO carrier program follow the badge's stock
# firmware (see font_c9.NOTICE.txt), everything above them is in c9drv.py and is tested off the badge.
#
#   IR out   UART0 TX on GP16 at 3000 baud; a PIO program on GP18 lights the IR LED with 38 kHz, 50 % duty,
#            while GP16 is low. So the LED is on for start bits and 0 bits: the Cyphercon 5.3 physical layer.
#   IR in    UART0 RX on GP17 (demodulated, idle high). The receiver also sees the badge's own LED.
#   LCD      132x32, SPI1: CS GP7, reset GP8, D/C GP9, SCK GP10, MOSI GP11, MISO GP12.
#   Buttons  active low: red GP1; switch 1 up GP15, down GP3, push GP14; switch 2 up GP26, down GP21, push GP22.
#   LEDs     GP25 on the Pico (high = on); GP0, 6, 27, 13, 20, 19 (low = on).  Vibrator GP2.
#   GP28     chip select of the unpopulated radio, held high.
#
# Nothing is transmitted by creating HW(): the UART is set up first (its TX line idles high, LED off) and the
# carrier generator is not started at all until the first write().

import machine
import rp2
import time

from c9drv import Buttons, IRLink, TextLCD


@rp2.asm_pio(set_init=rp2.PIO.OUT_LOW)
def _carrier():
    # one pass with the jump pin low is 4 clocks: 2 low, 2 high. At 152 kHz that is 38 kHz at 50 %.
    wrap_target()
    label("loop_start")
    set(pins, 0)
    jmp(pin, "loop_start")
    set(pins, 1)[1]
    wrap()


class _Uart:
    """UART0 plus the carrier generator, which is switched on by the first write and not before."""

    def __init__(self):
        self.mod = machine.Pin(18, machine.Pin.OUT, value=0)
        self.tx = machine.Pin(16)
        self.rx = machine.Pin(17)
        # rxbuf: a 145-byte dump plus our own echo plus anything else that arrives while the display is
        # being redrawn must fit, with room to spare.
        self.uart = machine.UART(0, baudrate=3000, bits=8, parity=None, stop=1, tx=self.tx, rx=self.rx,
                                 rxbuf=1024, txbuf=256, timeout=0)
        self.sm = None

    def write(self, data):
        if self.sm is None:
            self.sm = rp2.StateMachine(0, _carrier, freq=38000 * 4, set_base=self.mod, in_base=self.tx,
                                        jmp_pin=self.tx)
            self.sm.active(1)
        self.uart.write(data)

    def flush(self):
        self.uart.flush()

    def any(self):
        return self.uart.any()         # bytes waiting in the driver's buffer; never waits

    def read(self, n):
        # c9drv.IRLink asks any() first and reads no more than that. UART.read(n) for more than is waiting is
        # believed to block until n bytes are in or 5 ms pass without one (from memory of MicroPython's
        # ports/rp2/machine_uart.c: timeout_char is at least 13000 // baudrate + 1 ms; not checked on a badge).
        # The stock firmware reads the same way: "while uart0.any() > 0: ... uart0.read(1)".
        return self.uart.read(n)


class HW:
    def __init__(self, font_name="font_c9.bin"):
        machine.Pin(28, machine.Pin.OUT, value=1)                  # unpopulated radio: chip select high
        self.ticks_ms = time.ticks_ms
        self.ticks_diff = time.ticks_diff
        self.sleep_ms = time.sleep_ms
        self.open = open

        self._uart = _Uart()                                       # first: TX idle high before anything else
        self.ir = IRLink(self._uart, self.ticks_ms, self.ticks_diff, self.sleep_ms)

        P = machine.Pin
        self._leds = (P(25, P.OUT, value=0), P(0, P.OUT, value=1), P(6, P.OUT, value=1), P(27, P.OUT, value=1),
                      P(13, P.OUT, value=1), P(20, P.OUT, value=1), P(19, P.OUT, value=1))
        self._vib = P(2, P.OUT, value=0)
        # order: red, s1 up, s1 down, s1 push, s2 up, s2 down, s2 push (c9drv.B_*)
        self._btn = tuple(P(n, P.IN, P.PULL_UP) for n in (1, 15, 3, 14, 26, 21, 22))
        self.buttons = Buttons(self._read_buttons, self.ticks_ms, self.ticks_diff)

        self._cs = P(7, P.OUT, value=1)
        self._rst = P(8, P.OUT, value=0)
        self._dc = P(9, P.OUT, value=0)
        self._spi = machine.SPI(1, baudrate=5000000, polarity=1, phase=1, bits=8, firstbit=machine.SPI.MSB,
                                sck=P(10), mosi=P(11), miso=P(12))
        self._b1 = bytearray(1)
        self._b2 = bytearray(2)
        self._lcd_init()
        with open(font_name, "rb") as f:
            font = f.read()
        self.lcd = TextLCD(font, self._flush_page)

    # ---- inputs and outputs
    def _read_buttons(self):
        m = 0
        bit = 1
        for p in self._btn:
            if not p.value():
                m |= bit
            bit <<= 1
        return m

    def led(self, i, on):
        """LED 0 is the one on the Pico, 1..6 are the badge's."""
        self._leds[i].value((1 if on else 0) if i == 0 else (0 if on else 1))

    def vibrate(self, ms):
        self._vib.on()
        time.sleep_ms(ms)
        self._vib.off()

    # ---- display
    def _cmd(self, a, b=None):
        self._dc.value(0)
        self._cs.off()
        if b is None:
            self._b1[0] = a
            self._spi.write(self._b1)
        else:
            self._b2[0] = a
            self._b2[1] = b
            self._spi.write(self._b2)
        self._cs.on()

    def _lcd_init(self):
        # Byte for byte what the stock firmware sends, including its 0xC8 going out with D/C high (as a data
        # byte, not as the "reverse row order" command): the panel's orientation depends on that.
        time.sleep_ms(100)
        self._rst.value(0)
        time.sleep_ms(100)
        self._rst.value(1)
        time.sleep_ms(100)
        self._cmd(0xE2)              # soft reset
        time.sleep_ms(100)
        self._cmd(0xF8, 0x01)        # booster 5x
        for c in (0x23, 0x2C, 0x2E, 0x2F, 0xA2, 0xA1):         # regulation, power stages, bias, column order
            self._cmd(c)
        self._b1[0] = 0xC8
        self._dc.value(1)
        self._cs.off()
        self._spi.write(self._b1)
        self._cs.on()
        self._cmd(0x81, 0x12)        # contrast
        for c in (0x40, 0xA6, 0xAF, 0x00, 0x10, 0xB0, 0xAF):   # start line, normal, on, column 0, page 0, on
            self._cmd(c)
        blank = bytearray(132)
        for page in range(4):
            self._send(page, 0, blank)

    def _send(self, page, x0, data):
        self._cmd(((x0 >> 4) & 0x0F) | 0x10, x0 & 0x0F)            # column address, high then low nibble
        self._cmd((page & 0x0F) | 0xB0)                            # page address
        self._dc.value(1)
        self._cs.off()
        self._spi.write(data)
        self._cs.on()

    def _flush_page(self, fb, page, x0, x1):
        o = page * 132
        self._send(page, x0, memoryview(fb)[o + x0:o + x1 + 1])
