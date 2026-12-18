"""Runs every proof in harness/attacks.py as a unit test (emulation only; nothing is transmitted)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, ROOT)

import attacks  # noqa: E402


class Proofs(unittest.TestCase):
    pass


def _make(fn):
    def test(self):
        try:
            fn()
        except attacks.Fail as e:
            self.fail(str(e))
    test.__doc__ = fn.__doc__
    return test


for _fn in attacks.ALL:
    setattr(Proofs, "test_" + _fn.__name__, _make(_fn))

if __name__ == "__main__":
    unittest.main()
