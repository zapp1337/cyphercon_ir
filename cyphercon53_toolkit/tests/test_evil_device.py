"""Runs every proof in harness/evil_proofs.py as a unit test (emulation only; nothing is transmitted).

From analysis/:

    python3 -W ignore -m unittest tests.test_evil_device -v
    EVIL_DEVICE_BLIND=1 python3 -W ignore -m unittest tests.test_evil_device -v     # + key searches over all 2^32 seeds
    EVIL_DEVICE_LONG=1  python3 -W ignore -m unittest tests.test_evil_device -v     # + the long proofs (below)

One test per proof. The four proofs that contain a key search (A1, A2, A3, C1) each have two tests:
  test_<name>        the proof as stated: the scanner searches the whole seed space with no hint.
                     Skipped unless EVIL_DEVICE_BLIND=1 (5 to 30 s each on the Metal scanner, minutes on CPU).
  test_<name>_fast   the same chain with the search cut to a window around the known answer. Always runs.
                     It exercises every step but is NOT a zero-knowledge run.
Long proofs, skipped unless EVIL_DEVICE_LONG=1: C11 (a whole-space search that must find nothing, about 100 s
on the Metal scanner) and R6 (the 24-variant item-33 sweep, about 2 minutes).
A proof listed in evil_proofs.EXPECTED_FAILURES is run as an expected failure.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, ROOT)

import evil_proofs  # noqa: E402

BLIND = os.environ.get("EVIL_DEVICE_BLIND") == "1"
LONG = os.environ.get("EVIL_DEVICE_LONG") == "1"


class EvilDevice(unittest.TestCase):
    pass


def _make(fn, **kw):
    def test(self):
        try:
            fn(**kw)
        except evil_proofs.Fail as e:
            self.fail(str(e))
    test.__doc__ = evil_proofs.headline(fn)
    if fn.__name__ in evil_proofs.EXPECTED_FAILURES:
        test = unittest.expectedFailure(test)
    return test


for _fn in evil_proofs.PROOFS:
    if _fn in evil_proofs.TAKES_BLIND:
        _blind = unittest.skipUnless(BLIND, "blind key search: set EVIL_DEVICE_BLIND=1")(_make(_fn, blind=True))
        setattr(EvilDevice, "test_" + _fn.__name__, _blind)
        setattr(EvilDevice, "test_" + _fn.__name__ + "_fast", _make(_fn, blind=False))
    else:
        setattr(EvilDevice, "test_" + _fn.__name__, _make(_fn))
for _fn in evil_proofs.LONG:
    setattr(EvilDevice, "test_" + _fn.__name__, unittest.skipUnless(LONG, "long proof: set EVIL_DEVICE_LONG=1")(_make(_fn)))

if __name__ == "__main__":
    unittest.main()
