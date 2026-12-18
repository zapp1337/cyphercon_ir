# Linux kernel IR (rc-core / lirc), for boards whose IR LED and receiver appear as /dev/lirc devices.
# Uses the ir-ctl tool from v4l-utils. Not run on hardware. Device paths depend on the board:
# list them with  ir-ctl -f -d /dev/lirc0  (features line shows "send" or "receive").
import os
import select
import subprocess
import tempfile
import cyphercon53 as cc


class LircIR:
    def __init__(self, tx_dev="/dev/lirc0", rx_dev="/dev/lirc1"):
        self.tx_dev = tx_dev
        self.rx = subprocess.Popen(["ir-ctl", "-d", rx_dev, "-r", "--mode2"], stdout=subprocess.PIPE)
        self.durations = []

    def write(self, data):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("carrier 38000\n")
            for i, d in enumerate(cc.to_pulses(data)):
                fh.write("%s %d\n" % ("pulse" if i % 2 == 0 else "space", d))
            name = fh.name
        subprocess.run(["ir-ctl", "-d", self.tx_dev, "--send=" + name], check=True)
        os.unlink(name)

    def read(self, timeout_ms):
        # mode2 lines look like "pulse 333" / "space 666" / "timeout 12345"
        fd = self.rx.stdout.fileno()
        out = b""
        while select.select([fd], [], [], timeout_ms / 1000.0)[0]:
            line = self.rx.stdout.readline().decode().split()
            if len(line) == 2 and line[0] in ("pulse", "space"):
                if line[0] == "pulse" or self.durations:
                    self.durations.append(int(line[1]))
            if line and line[0] == "timeout" and self.durations:
                out += cc.from_pulses(self.durations)
                self.durations = []
                timeout_ms = 5
        return out
