# CircuitPython: IR out through pulseio.PulseOut, IR in through busio.UART on the receiver's output.
# Not run on hardware. tx_pin / rx_pin are board pins, e.g. board.IR_TX (names vary by board).
import array
import time
import busio
import pulseio
import cyphercon53 as cc


class CircuitIR:
    def __init__(self, tx_pin, rx_pin):
        self.out = pulseio.PulseOut(tx_pin, frequency=38000, duty_cycle=2 ** 15 // 3)
        self.uart = busio.UART(None, rx_pin, baudrate=3000, bits=8, parity=None, stop=1, timeout=0, receiver_buffer_size=512)

    def write(self, data):
        # PulseOut.send takes on/off durations in microseconds, starting with "on"
        self.out.send(array.array("H", cc.to_pulses(data)))

    def read(self, timeout_ms):
        end = time.monotonic() + timeout_ms / 1000
        out = b""
        while True:
            chunk = self.uart.read(64)
            if chunk:
                out += chunk
            elif out or time.monotonic() >= end:
                return out
            time.sleep(0.002)
