"""Protocol-layer checks against real data. Run: python3 -m unittest discover -s tests -v (from analysis/)."""
import os
import random
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
CYPHER = os.path.dirname(ROOT)

from proto import drand48, dump, frame, speck  # noqa: E402


class Speck(unittest.TestCase):
    KEY = bytes.fromhex("e92fd2287edca7e2b18c")      # badge 0x020d, vending log in cyphercon_ir/decoded_credit_spent

    def test_logged_request(self):
        self.assertEqual(speck.encrypt(self.KEY, bytes.fromhex("020D994400025BCEFCED")).hex().upper(), "82362897D7BBD2AC86CF")

    def test_logged_confirm(self):
        self.assertEqual(speck.decrypt(self.KEY, bytes.fromhex("634FD39BF78FD742FC8E")).hex().upper(), "020D5BCEFC0002502E4C")

    def test_word_form_equals_literal_perl_port(self):
        r = random.Random(53)
        for _ in range(3000):
            k = bytes(r.randrange(256) for _ in range(10))
            b = bytes(r.randrange(256) for _ in range(10))
            self.assertEqual(speck.perl_crypt(k, b), speck.encrypt(k, b))
            self.assertEqual(speck.perl_decrypt(k, b), speck.decrypt(k, b))
            self.assertEqual(speck.decrypt(k, speck.encrypt(k, b)), b)

    def test_go_scanner_example(self):
        # go_drand48_oracle_scan/example.txt: seed 4245513479, badge 0x01b5 is the 10th key of that session
        key = list(drand48.key_stream(4245513479, 10))[9][1]
        p3 = speck.decrypt(key, bytes.fromhex("758f477dd59482a8c5bb"))
        self.assertEqual(p3[:6].hex(), "01b56ca30001")
        self.assertEqual(sum(p3) & 0xFF, 0)
        p4 = speck.decrypt(key, bytes.fromhex("76460019673a1704f875"))
        self.assertEqual(p4[:2], p3[:2])
        self.assertEqual(p4[2:5], p3[6:9])       # vendo once echoed back
        self.assertEqual(sum(p4) & 0xFF, 0)


class Rng(unittest.TestCase):
    def test_matches_local_perl(self):
        self.assertEqual(next(drand48.key_stream(4245513479, 1))[1].hex(), "27de614313f70a4147ea")

    def test_session_map_regenerates_key_file(self):
        import json
        keyfile = os.path.join(CYPHER, "Cyphercon-5_3-2022", "perl", "Tymkrs_Cyphercon_2020_keys.txt")
        entries = [l.strip().split(",") for l in open(keyfile) if l.strip() and not l.startswith("#")]
        smap = json.load(open(os.path.join(CYPHER, "cyphercon_ir", "session_map_exact_keygen_package", "complete_session_map_v1.json")))
        covered = 0
        for seg in smap["segments"]:
            lo, hi = seg["file_start"], seg["file_end"]
            for n, (idx, kb) in zip(range(lo, hi + 1), drand48.key_stream(seg["seed32"], hi - lo + 1)):
                self.assertEqual(entries[n][1].lower(), kb.hex(), "segment %s entry %d" % (seg.get("label"), n))
                covered += 1
        self.assertEqual(covered, 524)

    def test_unstep(self):
        x = drand48.seed_state(12345)
        self.assertEqual(drand48.unstep(drand48.step(x)), x)


class Frames(unittest.TestCase):
    def test_known_frames_roundtrip(self):
        for h in ["536D6173683F000102ffc3", "536D6173683F0300028937", "536d6173683f00deadbeef29d6a2ec",
                  "536d6173683f010002fec4", "536d6173683f000302ff82362897d7bbd2ac86cfe5",
                  "536d6173683f0104020d634fd39bf78fd742fc8e68", "536d6173683f000002c201"]:
            raw = bytes.fromhex(h)
            self.assertEqual(frame.decode(raw).encode(), raw)

    def test_reset_frame(self):
        self.assertEqual(frame.reset_frame().hex(), "536d6173683f00deadbeef29d6a2ec")

    def test_captured_dump(self):
        txt = open(os.path.join(CYPHER, "cyphercon_ir", "random_notes.txt"), errors="replace").read()
        buf = bytes(int(t, 16) for t in re.findall(r"\b[0-9A-Fa-f]{2}\b", txt))
        frames, _ = frame.split_stream(buf)
        dumps = [f for f in frames if f.type == frame.T_DUMP]
        self.assertTrue(dumps)
        d = dump.Dump.decode(dumps[0].data)
        self.assertEqual(dumps[0].badge_id, 0x020D)
        self.assertEqual((d.spent, d.interaction_cnt, d.credits), (732, 760, 28))
        self.assertEqual(d.encode(), dumps[0].data)

    def test_spend_plaintexts(self):
        self.assertEqual(dump.spend_request_plain(0x020D, 0x9944, 2, bytes.fromhex("5bcefc")).hex().upper(), "020D994400025BCEFCED")
        self.assertEqual(dump.spend_confirm_plain(0x020D, bytes.fromhex("5bcefc"), 2, 0x502E).hex().upper(), "020D5BCEFC0002502E4C")


if __name__ == "__main__":
    unittest.main()
