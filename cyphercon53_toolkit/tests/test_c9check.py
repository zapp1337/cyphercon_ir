"""hw/c9check.py's packet decoder and hw/c9check_report.py's log splitting, against spec_c9 vectors (no hardware)."""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hw"))

from c9check import decode_packets, is_error, kept  # noqa: E402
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

    def test_damaged_copy_with_right_checksum_field_loses_to_intact_copy(self):
        r = c9check_report.VEC["rx-001"]["firmware_log"]
        damaged = [l.replace("tally_checksum: 1840", "tally_checksum: 3513").replace("check_checksum: True",
                                                                                     "check_checksum: False")
                   for l in r[:4]]
        verdict, _ = c9check_report.judge("rx-001", {"badge_log": damaged + r})
        self.assertEqual(verdict, "MATCH")

    def test_strict_compares_inbox_lines(self):
        r = c9check_report.VEC["rx-001"]["firmware_log"]
        other_slot = [l.replace("inbox_memory slot 1", "inbox_memory slot 7") for l in r]
        self.assertNotEqual(other_slot, r)
        self.assertEqual(c9check_report.judge("rx-001", {"badge_log": other_slot})[0], "MATCH")
        c9check_report.STRICT["on"] = True
        try:
            self.assertEqual(c9check_report.judge("rx-001", {"badge_log": other_slot})[0], "DIFF")
            self.assertEqual(c9check_report.judge("rx-001", {"badge_log": r})[0], "MATCH")
        finally:
            c9check_report.STRICT["on"] = False


class StopTest(unittest.TestCase):
    TB = ['Traceback (most recent call last):', '  File "main.py", line 2102, in <module>',
          '  File "main.py", line 1267, in write_alias_memory', 'IndexError: bytearray index out of range']

    def test_traceback_lines_are_kept(self):
        self.assertTrue(all(is_error(l) and kept(l) for l in self.TB))
        for l in ("network: get_body_length: 32", "TEST ALIAS 1", "network: handle | page from address: 400 to address: 300"):
            self.assertFalse(is_error(l), l)

    def test_bare_exception_name_and_debug_lines(self):
        self.assertTrue(is_error("KeyboardInterrupt"))
        self.assertTrue(is_error("MemoryError: memory allocation failed"))
        lines = {l for r in V["rx_vectors"] for l in r["firmware_log"]}
        self.assertFalse([l for l in lines if is_error(l)])

    def test_stop_verdict(self):
        v = c9check_report.VEC["rx-046"]
        self.assertEqual(v["exception"]["type"], "IndexError")
        self.assertIn("as-predicted", c9check_report.stop_verdict(v, {"badge_errors": self.TB}))
        self.assertIn("NO", c9check_report.stop_verdict(v, {"badge_errors": []}))
        self.assertIn("UNEXPECTED", c9check_report.stop_verdict(c9check_report.VEC["rx-001"], {"badge_errors": self.TB}))


class ReportCliTest(unittest.TestCase):
    def run_report(self, argv):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            c9check_report.main(argv)
        c9check_report.STRICT["on"] = False
        return buf.getvalue()

    def test_flags_in_any_order_and_vectors_hash_checked(self):
        import hashlib
        import tempfile
        spec = os.path.join(ROOT, "spec_c9", "vectors", "c9_vectors.json")
        r = c9check_report.VEC["rx-001"]
        run = {"vectors": "badge.json", "vectors_sha256": hashlib.sha256(open(spec, "rb").read()).hexdigest(),
               "ir_timeline": [], "cases": [{"case": "rx-001", "attempts": 1, "echo_ok": True, "badge_log": r["firmware_log"]}]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(run, f)
        try:
            out = self.run_report(["--vectors", spec, "--strict", f.name])
            self.assertIn("rx-001", out)
            self.assertIn("MATCH", out)
            run["vectors_sha256"] = "0" * 64
            json.dump(run, open(f.name, "w"))
            self.assertIn("SKIPPED", self.run_report([f.name, "--vectors", spec]))
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
