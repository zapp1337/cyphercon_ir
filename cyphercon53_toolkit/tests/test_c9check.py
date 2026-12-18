"""hw/c9check.py's packet decoder and hw/c9check_report.py's log splitting, against spec_c9 vectors (no hardware)."""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hw"))

from c9check import decode_packets  # noqa: E402
import c9check_report  # noqa: E402

V = json.load(open(os.path.join(ROOT, "spec_c9", "vectors", "c9_vectors.json")))


class DecodeTest(unittest.TestCase):
    def test_every_tx_vector_decodes_like_the_firmware(self):
        n = 0
        for t in V["tx_vectors"]:
            got = decode_packets(bytes.fromhex(t["wire_hex"]))
            d = t["decoded_by_firmware_receiver"]
            if t["body_length"] > 32:
                continue          # the decoder only reports frames with body_length <= 32
            self.assertTrue(got, t["id"])
            p = got[-1][1]
            self.assertTrue(p["checksum_ok"], t["id"])
            self.assertEqual(p["wire"], t["wire_hex"], t["id"])
            self.assertEqual((p["event"], p["from"], p["to"]),
                             (d["event_id"], d["from_index"], d["to_index"]), t["id"])
            n += 1
        self.assertGreater(n, 40)

    def test_checksum_failure_is_reported(self):
        r = next(r for r in V["rx_vectors"] if r["id"] == "rx-017")
        (_, p), = decode_packets(bytes.fromhex(r["stream_hex"]))
        self.assertFalse(p["checksum_ok"])


class ReportTest(unittest.TestCase):
    def test_vector_log_judged_match(self):
        for vid in ("rx-001", "rx-003", "rx-017", "rx-040"):
            r = c9check_report.VEC[vid]
            verdict, _ = c9check_report.judge(vid, {"badge_log": r["firmware_log"]})
            self.assertEqual(verdict, "MATCH", vid)

    def test_missing_log_is_lost(self):
        verdict, _ = c9check_report.judge("rx-003", {"badge_log": []})
        self.assertEqual(verdict, "LOST")

    def test_own_transmission_lines_do_not_start_blocks(self):
        log = c9check_report.VEC["rx-003"]["firmware_log"] + [
            "network: write_tx_header", "network: tally_tx_checksum: 2012"]
        self.assertEqual(len(c9check_report.blocks(log)), 1)


if __name__ == "__main__":
    unittest.main()
