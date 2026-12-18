"""Key-recovery tools. Run from analysis/: python3 -m unittest discover -s tests -v"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "cracker"))
KEYFILE = os.path.join(os.path.dirname(ROOT), "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
SCAN = os.path.join(ROOT, "cracker", "oracle_scan")

import keyseed  # noqa: E402
from proto.drand48 import key_stream  # noqa: E402


class Lattice(unittest.TestCase):
    def test_every_key_file_entry_is_explained(self):
        entries, sessions, bad = keyseed.map_keyfile(KEYFILE)
        self.assertEqual(len(entries), 589)
        self.assertEqual(bad, [], "entries with no drand48 state")
        for e in entries:                       # regenerate each key from nothing but (seed, position)
            self.assertEqual(e["draws_before"] % 10, 0)
            k = next(key_stream(e["seed32"], 1, skip_keys=e["draws_before"] // 10))[1]
            self.assertEqual(k.hex(), e["key"])
        self.assertEqual(len({s["seed32"] for s in sessions}), 48)

    def test_one_key_gives_its_neighbours(self):
        ids, keys = keyseed.load_keyfile(KEYFILE)
        i = 555                                 # badge 437, inside the 16-badge session that starts at file index 546
        loc = keyseed.locate(keys[i])
        sib = dict(keyseed.siblings(loc["state_before"], 9, 6))
        for rel in range(-9, 7):
            self.assertEqual(sib[rel], keys[i + rel], "neighbour %+d" % rel)

    def test_non_generator_key_is_rejected(self):
        self.assertIsNone(keyseed.locate(bytes.fromhex("0102030405f0e0d0c0a0")))   # firmware's built-in default key
        self.assertIsNone(keyseed.locate(bytes.fromhex("ff" * 10)))                 # 0xff cannot come from int(rand(255))


@unittest.skipUnless(os.path.exists(SCAN), "build cracker first: make -C cracker")
class OracleScan(unittest.TestCase):
    EX = ["--type3", "536d6173683f000302ff758f477dd59482a8c5bbe6", "--type4", "536d6173683f030401b576460019673a1704f8750a",
          "--dump-once", "6ca3", "--badge-id", "0x01b5", "--quiet"]

    def test_selftest(self):
        self.assertEqual(subprocess.run([SCAN, "--selftest"], capture_output=True, text=True).stdout.strip(), "selftest: ok")

    def test_documented_example_single_seed(self):
        p = subprocess.run([SCAN] + self.EX + ["--seeds", "4245513479"], capture_output=True, text=True)
        self.assertIn("MATCH seed32=4245513479", p.stdout)
        self.assertIn("key=bcef2dd267562918292c", p.stdout)

    def test_range_scan_finds_only_the_right_key(self):
        p = subprocess.run([SCAN] + self.EX + ["--start", "4241000000", "--end", "4247000000", "--all"],
                           capture_output=True, text=True)
        hits = [l for l in p.stdout.splitlines() if l.startswith(("MATCH", "CANDIDATE"))]
        self.assertEqual(len(hits), 1, p.stdout)
        self.assertIn("key_index=9", hits[0])

    def test_type3_only_no_price_hint(self):
        args = [a for a in self.EX]
        i = args.index("--type4"); del args[i:i + 2]
        p = subprocess.run([SCAN] + args + ["--start", "4245000000", "--end", "4246000000", "--all"], capture_output=True, text=True)
        hits = [l for l in p.stdout.splitlines() if l.startswith("MATCH")]
        self.assertEqual(len(hits), 1, p.stdout)

    def test_scalar_build_agrees(self):
        out = os.path.join(ROOT, "build", "oracle_scan_scalar")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        subprocess.run(["cc", "-O2", "-pthread", "-DNO_NEON", "-o", out, os.path.join(ROOT, "cracker", "oracle_scan.c")], check=True)
        p = subprocess.run([out] + self.EX + ["--start", "4245500000", "--end", "4245520000"], capture_output=True, text=True)
        self.assertIn("key=bcef2dd267562918292c", p.stdout)


GPU = os.path.join(ROOT, "cracker", "gpu_scan")


@unittest.skipUnless(os.path.exists(GPU), "GPU scanner not built (macOS + Metal only)")
class GpuScan(unittest.TestCase):
    def test_agrees_with_cpu_scanner(self):
        args = OracleScan.EX + ["--start", "4241000000", "--end", "4247000000", "--all"]
        cpu = subprocess.run([SCAN] + args, capture_output=True, text=True).stdout
        gpu = subprocess.run([GPU] + args, capture_output=True, text=True).stdout
        self.assertTrue(cpu.startswith("MATCH"))
        self.assertEqual(cpu, gpu)


if __name__ == "__main__":
    unittest.main()
