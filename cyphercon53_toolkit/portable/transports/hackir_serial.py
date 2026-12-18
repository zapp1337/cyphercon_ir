# HackIR bridge on a serial port (CPython with pyserial). The bridge re-clocks 4800 baud to 3000 on the IR side.
# Not run on hardware.
import time


class HackIR:
    def __init__(self, port, baud=4800):
        import serial
        self.ser = serial.Serial(port, baud, timeout=0)

    def write(self, data):
        self.ser.write(bytes(data))
        self.ser.flush()
        time.sleep(len(data) * 10 / 3000.0)      # let the bridge drain at the IR bit rate

    def read(self, timeout_ms):
        end = time.time() + timeout_ms / 1000.0
        out = b""
        while True:
            chunk = self.ser.read(256)
            if chunk:
                out += chunk
                end = min(end, time.time() + 0.02)   # a frame is in flight: collect it, then return
            elif time.time() >= end:
                return out
            else:
                time.sleep(0.002)
