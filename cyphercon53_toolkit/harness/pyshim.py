#!/usr/bin/env python3
"""pyshim: what lib/HarnessShim.pm and lib/Device/SerialPort.pm are to Vendo_server.pl, for the Python port.

    python3 -u pyshim.py /path/to/vendo_server.py [flags of vendo_server.py]

The port (cyphercon_ir/vendo_server_py/vendo_server.py) is loaded unmodified and run with its own run().
Before that, the same things HarnessShim.pm does to the Perl are done to it, from the same environment
variables, so harness/pysim.py starts either server the same way:

    HARNESS_DIR            directory holding ttyUSB0.sock and ttyAMA0.sock (the two "serial ports")
    HARNESS_DB             scratch copy of the database, used in place of /home/pi/cyphercon2022.db
    HARNESS_KEYS           scratch copy of the key file, used in place of /home/pi/Tymkrs_Cyphercon_2020_keys.txt
    HARNESS_READ_TIMEOUT   seconds a serial read waits for data (default 0.05)
    HARNESS_NOSHIM         if set: only the serial ports and unbuffered output (lib/HarnessUnbuffered.pm);
                           no OS, shell or path shims
    HARNESS_DET            if set: the repeatable mode of lib/../libdet (virtual clock, synchronous serial
                           exchange); HARNESS_VTICK_MS and HARNESS_VEPOCH as in libdet/HarnessDet.pm

Shims (HARNESS_NOSHIM unset): the OS is reported as linux; the two shell probes (ls /dev/ttyUSB*, udevadm) get
canned answers; the two hard-coded /home/pi paths are redirected. Nothing in the port's own logic is touched:
only the functions in its "Perl interpreter semantics" section that reach the operating system are replaced.
"""
import importlib.util
import os
import select
import socket
import struct
import sys


def load(path):
    spec = importlib.util.spec_from_file_location("vendo_server", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vendo_server"] = mod
    spec.loader.exec_module(mod)
    return mod


CLOCK_MS = [0]
TICK_MS = [105]


def _closed():
    sys.stdout.buffer.write(b"harness: emulator closed the port, exiting\n")
    sys.stdout.buffer.flush()
    raise SystemExit(0)


class SocketPort:
    """lib/Device/SerialPort.pm (and libdet/Device/SerialPort.pm when HARNESS_DET is set) in Python."""
    det = False
    timeout = 0.05

    @classmethod
    def new(cls, port):
        path = os.path.join(os.environ["HARNESS_DIR"], os.path.basename(port) + ".sock")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(path)
        except OSError as e:
            sys.stderr.write("harness: cannot connect %s: %s\n" % (path, e.strerror))
            raise SystemExit(e.errno or 255)
        self = cls()
        self.sock = sock
        self.buf = b""
        return self

    # configuration calls the server makes; nothing to do for a socket
    def baudrate(self, *a): return 1
    def databits(self, *a): return 1
    def stopbits(self, *a): return 1
    def handshake(self, *a): return 1
    def binary(self, *a): return 1
    def parity_enable(self, *a): return 1
    def parity(self, *a): return 1
    def debug(self, *a): return 1
    def read_char_time(self, *a): return 1
    def read_const_time(self, *a): return 1
    def buffers(self, *a): return 1
    def write_settings(self, *a): return 1

    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                got = self.sock.recv(n - len(buf))
            except OSError:
                got = b""
            if not got:
                _closed()
            buf += got
        return buf

    def _frame(self):
        kind, n = struct.unpack(">cI", self._exact(5))
        if n:
            self.buf += self._exact(n)
        return kind

    def read(self, n):
        if self.det:
            while select.select([self.sock], [], [], 0)[0]:
                self._frame()
            if self.buf:
                out, self.buf = self.buf[:n], self.buf[n:]
                return (len(out), out.decode("latin-1"))
            CLOCK_MS[0] += TICK_MS[0]
            return (0, "")
        if select.select([self.sock], [], [], self.timeout)[0]:
            try:
                got = self.sock.recv(n)
            except OSError:
                got = b""
            if not got:
                _closed()
            return (len(got), got.decode("latin-1"))
        return (0, "")

    def write(self, data):
        raw = data.encode("latin-1")
        if not self.det:
            self.sock.sendall(raw)
            return len(raw)
        self.sock.sendall(struct.pack(">I", len(raw)) + raw)
        while self._frame() != b"A":
            pass
        return len(raw)

    def close(self):
        self.sock.close()
        return 1


def install(vs):
    env = os.environ
    vs.STDOUT_AUTOFLUSH[0] = True                    # $| = 1
    SocketPort.timeout = float(env.get("HARNESS_READ_TIMEOUT", "0.05"))
    SocketPort.det = bool(env.get("HARNESS_DET"))
    vs.DeviceSerialPort = SocketPort

    if SocketPort.det:
        CLOCK_MS[0] = int(env.get("HARNESS_VEPOCH", "1650000000")) * 1000
        TICK_MS[0] = int(env.get("HARNESS_VTICK_MS", "105"))

        def vsleep(n):
            CLOCK_MS[0] += 1000 * n

        vs.perl_time = lambda: CLOCK_MS[0] // 1000
        vs.perl_hires_time = lambda: CLOCK_MS[0] / 1000
        vs.perl_sleep = vsleep

    if env.get("HARNESS_NOSHIM"):
        return

    vs.OSNAME = "linux"                              # $^O = 'linux'

    def readpipe(cmd):
        if cmd.startswith("ls /dev/ttyUSB"):
            return "/dev/ttyUSB0\n"
        if cmd.startswith("udevadm info"):
            return '    ATTRS{serial}=="A6006ZRY"\n'
        sys.stderr.write("harness: unexpected shell command: %s\n" % cmd)
        raise SystemExit(255)

    vs.readpipe = readpipe

    real_open = vs.perl_open_read

    def open_read(path):
        if path == "/home/pi/Tymkrs_Cyphercon_2020_keys.txt":
            path = env["HARNESS_KEYS"]
        return real_open(path)

    vs.perl_open_read = open_read

    real_connect = vs.DBI_connect

    def connect(dsn, *rest):
        return real_connect(dsn.replace("/home/pi/cyphercon2022.db", env["HARNESS_DB"]), *rest)

    vs.DBI_connect = connect


def main(argv):
    if not argv:
        sys.stderr.write("usage: pyshim.py /path/to/vendo_server.py [flags]\n")
        return 2
    vs = load(argv[0])
    install(vs)
    return vs.run(argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
