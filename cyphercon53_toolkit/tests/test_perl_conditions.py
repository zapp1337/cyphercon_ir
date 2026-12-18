"""The server's own gate, price serialisation and post-check, cut out of Vendo_server.pl and evaluated."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))
sys.path.insert(0, ROOT)
SCRIPT = os.path.join(ROOT, "harness", "perl_conditions.pl")

import attacks  # noqa: E402


def run(server):
    out = subprocess.run(["perl", SCRIPT, server, "--json"], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


class Conditions(unittest.TestCase):
    def test_published_server(self):
        r = run(attacks.server_variant())
        self.assertEqual((r["min_credits"], r["max_credits"]), (-65535, 768))
        self.assertEqual(r["parse_mismatches"], 0)
        self.assertEqual((r["price33"], r["request33"]), (65536, 0x1000))
        self.assertEqual(r["gate33_satisfiable"], 0)

    def test_price_4096_alone_changes_nothing(self):
        r = run(attacks.server_variant(red_cost=4096))
        self.assertEqual((r["price33"], r["request33"], r["gate33_satisfiable"]), (4096, 4096, 0))

    def test_gate_removed(self):
        self.assertEqual(run(attacks.server_variant(gate=False))["gate33_satisfiable"], 1)

    def test_sixteen_bit_credits(self):
        r = run(attacks.server_variant(red_cost=4096, wrap16=True))
        self.assertEqual((r["min_credits"], r["max_credits"], r["gate33_satisfiable"]), (0, 65535, 1))
        self.assertEqual(run(attacks.server_variant(wrap16=True))["gate33_satisfiable"], 0)   # 65536 > 65535


if __name__ == "__main__":
    unittest.main()
