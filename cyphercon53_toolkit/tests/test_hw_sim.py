"""The hardware control script, run against the firmware model only (no serial port is opened)."""
import contextlib
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hw"))
sys.path.insert(0, ROOT)

import badgectl  # noqa: E402


def run(*args):
    out = io.StringIO()
    code = None
    with contextlib.redirect_stdout(out):
        try:
            code = badgectl.main(list(args))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


class Simulated(unittest.TestCase):
    def test_conformance_against_model(self):
        code, out = run("--simulate", "0x01b5", "conformance")
        self.assertEqual(code, 0, out)
        self.assertIn("0 failed", out)

    def test_spend_zero(self):
        code, out = run("--simulate", "0x01b5", "spend", "--credits", "0")
        self.assertEqual(code, 0, out)

    def test_dangerous_commands_need_their_flag(self):
        code, _ = run("--simulate", "0x01b5", "reset")
        self.assertNotEqual(code, 0)
        code, _ = run("--simulate", "0x01b5", "uber")
        self.assertNotEqual(code, 0)

    def test_uber_refuses_second_send(self):
        from proto import frame
        from proto.badge import Badge
        from transport import ModelTransport
        b = Badge(0x0123, bytes(10))
        c = badgectl.Ctl(ModelTransport([b]), {}, verbose=False)

        class A:
            yes_may_hang = True
        with contextlib.redirect_stdout(io.StringIO()):
            badgectl.cmd_uber(c, A)
            with self.assertRaises(SystemExit):
                badgectl.cmd_uber(c, A)
        self.assertFalse(b.hung)

    def test_no_transmit_without_flag(self):
        from proto.badge import Badge
        from transport import ModelTransport, TransmitDisabled
        tr = ModelTransport([Badge(0x0123, bytes(10))], transmit=False)
        with self.assertRaises(TransmitDisabled):
            badgectl.Ctl(tr, {}, verbose=False).request_dump()


if __name__ == "__main__":
    unittest.main()
