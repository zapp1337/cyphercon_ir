# Transports

`cyphercon53.py` needs an object with two methods:

```python
write(data)          # send these bytes over IR
read(timeout_ms)     # return bytes that arrived (b"" if none), waiting at most timeout_ms
```

The files here are starting points. **None has been run on hardware.** (The PC tools in `../../hw/` have, with their own
transport; `../c9/hackir_tiny.py` is the receiver to copy for an RP2040: `../../HARDWARE.md` explains why.) Pin numbers are parameters because they
depend on the board; fill them in from the board's schematic.

| File | For | How it sends | How it receives |
|---|---|---|---|
| `hackir_serial.py` | a PC or Linux board with a HackIR bridge | serial, 4800 8N1 | serial, 4800 8N1 |
| `micropython_esp32.py` | ESP32 family under MicroPython | `esp32.RMT` with a 38 kHz carrier | `machine.UART` at 3000 baud on the demodulator's output |
| `circuitpython.py` | CircuitPython boards | `pulseio.PulseOut` at 38 kHz | `busio.UART` at 3000 baud on the demodulator's output |
| `linux_lirc.py` | Linux with kernel IR (`/dev/lirc*`), e.g. a Raspberry Pi based device | raw pulse list through `ir-ctl` | raw pulse list from `ir-ctl -r` |

Facts they all rely on (PROTOCOL.md section 2):

- 3000 baud, 8N1, least significant bit first, carrier about 38 kHz.
- Carrier on means logic 0. A demodulating receiver's output is low while it sees carrier, which is a UART line
  at 3000 baud. Measured on real hardware: the receiver ends long carrier bursts early, so a UART sampling mid-bit
  reads some `0x00` bytes as `0x80` (bad checksums; two such flips can pass). Sampling earlier in each bit avoids
  it: see the PIO receiver in `../c9/hackir_tiny.py` and `../../HARDWARE.md` section 2.
- A device hears its own transmissions. `Vendo` ignores frames from id 0x02FF; a `Badge` ignores frames from its
  own id. If you add other senders, filter your own echo.
- Leave about 25 ms before replying, as the 2022 badges do (measured: 28.7 ms). `serve()` does this.
