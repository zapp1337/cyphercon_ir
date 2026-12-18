# MicroPython on ESP32: IR out through the RMT peripheral, IR in through a UART on the receiver's output.
# Not run on hardware. tx_pin drives the IR LED (through its transistor); rx_pin is the demodulator output.
import time
from machine import Pin, UART
import esp32
import cyphercon53 as cc


class EspIR:
    def __init__(self, tx_pin, rx_pin, uart_id=1, rmt_channel=0, duty_percent=33):
        # 1 MHz tick so durations are microseconds; carrier on while the RMT output is high
        self.rmt = esp32.RMT(rmt_channel, pin=Pin(tx_pin), clock_div=80, tx_carrier=(38000, duty_percent, 1))
        self.uart = UART(uart_id, baudrate=3000, bits=8, parity=None, stop=1, rx=rx_pin, timeout=0)

    def write(self, data):
        # to_pulses starts with a mark, so the first duration is sent with the output high
        self.rmt.write_pulses(tuple(cc.to_pulses(data)), 1)
        self.rmt.wait_done(timeout=2000)

    def read(self, timeout_ms):
        t0 = time.ticks_ms()
        out = b""
        while True:
            chunk = self.uart.read()
            if chunk:
                out += chunk
            elif out or time.ticks_diff(time.ticks_ms(), t0) >= timeout_ms:
                return out
            time.sleep_ms(2)
