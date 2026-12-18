"""Key search from a spend request and its reply alone: no dump, so no "once".

The scanners in cracker/ (oracle_scan, gpu_scan) filter candidates on 32 known plaintext bits of the type-3
block, the badge id and the once from the dump, and insist on --dump-once. When the type-4 reply was captured
too, the once is not needed: the id is in the clear in the type-4 header, 16 known bits are enough for the
filter, and the scanners' own confirm() step (checksums of both blocks, same id, same three random bytes, same
amount: 72 more bits) removes every false hit.

This module does not change the files in cracker/. On first use it writes copies of the two sources into
build/ with that one comparison narrowed from 32 bits to the 16 id bits, compiles them, and runs them. If the
cracker sources no longer contain the lines it expects, it refuses instead of guessing.

    from noonce_scan import scan
    key, seed, position, tool, output = scan(type3_frame, type4_frame)

    python3 harness/noonce_scan.py TYPE3_HEX TYPE4_HEX [start end]
"""
import os
import platform
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CRACKER = os.path.join(ROOT, "cracker")
BUILD = os.path.join(ROOT, "build")

# (text that must occur exactly once in the source, its replacement)
GPU_EDITS = [
    ('"        if (al == p.want) {\\n"',
     '"        if ((al & 0xFFFFu) == (p.want & 0xFFFFu)) {\\n"'),
]
CPU_EDITS = [
    ("const uint32x4_t w = vdupq_n_u32((uint32_t)want);",
     "const uint16x8_t w = vdupq_n_u16((uint16_t)want);"),
    ("uint32x4_t eq = vceqq_u32(vreinterpretq_u32_u64(va[j]), w);\n"
     "                        any |= (uint64_t)(vgetq_lane_u32(eq, 0) & 1) << (2 * j);\n"
     "                        any |= (uint64_t)(vgetq_lane_u32(eq, 2) & 1) << (2 * j + 1);",
     "uint16x8_t eq = vceqq_u16(vreinterpretq_u16_u64(va[j]), w);   /* the 16 id bits only */\n"
     "                        any |= (uint64_t)(vgetq_lane_u16(eq, 0) & 1) << (2 * j);\n"
     "                        any |= (uint64_t)(vgetq_lane_u16(eq, 4) & 1) << (2 * j + 1);"),
    ("any |= (uint64_t)(((a[j] ^ want) & 0xFFFFFFFFull) == 0) << j;",
     "any |= (uint64_t)(((a[j] ^ want) & 0xFFFFull) == 0) << j;"),
]


class NoOnceError(Exception):
    pass


def _derive(src_name, dst_name, edits):
    src_path, dst_path = os.path.join(CRACKER, src_name), os.path.join(BUILD, dst_name)
    text = open(src_path).read()
    for old, new in edits:
        if text.count(old) != 1:
            raise NoOnceError("%s has changed: expected exactly one occurrence of %r" % (src_name, old[:60]))
        text = text.replace(old, new)
    os.makedirs(BUILD, exist_ok=True)
    if not os.path.exists(dst_path) or open(dst_path).read() != text:
        with open(dst_path, "w") as f:
            f.write(text)
    return src_path, dst_path


def _stale(exe, *sources):
    return not os.path.exists(exe) or any(os.path.getmtime(exe) < os.path.getmtime(s) for s in sources)


def build_cpu():
    """build/noonce_oracle_scan, from cracker/oracle_scan.c."""
    src, dst = _derive("oracle_scan.c", "noonce_oracle_scan.c", CPU_EDITS)
    exe = os.path.join(BUILD, "noonce_oracle_scan")
    if _stale(exe, dst, os.path.join(CRACKER, "speck40.h")):
        base = [os.environ.get("CC", "cc"), "-O3", "-pthread", "-I", CRACKER, "-o", exe, dst]
        p = subprocess.run(base[:2] + ["-mcpu=native"] + base[2:], capture_output=True, text=True)
        if p.returncode != 0:
            p = subprocess.run(base, capture_output=True, text=True)
        if p.returncode != 0:
            raise NoOnceError("could not compile %s: %s" % (dst, p.stderr[-300:]))
    return exe


def build_gpu():
    """build/noonce_gpu_scan, from cracker/gpu_scan.m; None where there is no Metal."""
    if platform.system() != "Darwin":
        return None
    src, dst = _derive("gpu_scan.m", "noonce_gpu_scan.m", GPU_EDITS)
    exe = os.path.join(BUILD, "noonce_gpu_scan")
    if _stale(exe, dst, os.path.join(CRACKER, "speck40.h")):
        p = subprocess.run(["clang", "-O2", "-fobjc-arc", "-framework", "Metal", "-framework", "Foundation", "-I", CRACKER,
                            "-o", exe, dst], capture_output=True, text=True)
        if p.returncode != 0:
            return None
    return exe


def _run(exe, type3, type4, badge_id, start, end, keys_per_seed, extra=()):
    # --dump-once is still demanded by the option parser; its value is not compared any more.
    cmd = [exe, "--type3", bytes(type3).hex(), "--type4", bytes(type4).hex(), "--badge-id", "0x%04x" % badge_id,
           "--dump-once", "0000", "--start", str(start), "--end", str(end), "--keys-per-seed", str(keys_per_seed),
           "--quiet"] + list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True)
    for line in p.stdout.splitlines():
        if line.startswith("MATCH"):
            kv = dict(tok.split("=", 1) for tok in line.split()[1:] if "=" in tok)
            return bytes.fromhex(kv["key"]), int(kv["seed32"]), int(kv["key_index"]), p.stdout + p.stderr
    return None, None, None, p.stdout + p.stderr


_gpu_ok = None


def gpu_usable():
    """True if the derived Metal scanner builds and finds a key it was given, on this machine."""
    global _gpu_ok
    if _gpu_ok is None:
        _gpu_ok = False
        exe = build_gpu()
        if exe:
            sys.path.insert(0, ROOT)
            from proto import frame, speck
            from proto.drand48 import key_stream
            from proto.dump import spend_confirm_plain
            key = dict(key_stream(4242, 3))[2]
            req = bytes([0x00, 0x07, 0x5A, 0xA5, 0x00, 0x0A, 0x11, 0x22, 0x33])
            req += bytes([(-sum(req)) & 0xFF])
            t3 = frame.Frame(0x00, frame.T_SPEND, frame.VENDO_ID, speck.encrypt(key, req)).encode()
            t4 = frame.Frame(0x01, frame.T_CONFIRM, 0x0007, speck.encrypt(key, spend_confirm_plain(0x0007, req[6:9], 10, 0x1234))).encode()
            try:
                _gpu_ok = _run(exe, t3, t4, 0x0007, 0, 9999, 8)[:3] == (key, 4242, 2)
            except OSError:
                _gpu_ok = False
    return _gpu_ok


def scan(type3, type4, start=0, end=0xFFFFFFFF, keys_per_seed=104, gpu=None):
    """Search for the key that explains a type-3 frame and its type-4 reply (both 21 bytes, as heard).
    The badge id is read from the cleartext header of the type 4. Returns (key, seed32, position, tool, output);
    key is None when nothing in the range fits."""
    type3, type4 = bytes(type3), bytes(type4)
    if len(type3) != 21 or len(type4) != 21 or type3[7] != 3 or type4[7] != 4:
        raise NoOnceError("need a whole type-3 frame and a whole type-4 frame")
    badge_id = (type4[8] << 8) | type4[9]
    if gpu is None:
        gpu = gpu_usable()
    if gpu:
        # 2^23 seeds x 8 positions per pass: about 1000 of them pass the 16-bit filter, well inside the hit buffer
        key, seed, pos, out = _run(build_gpu(), type3, type4, badge_id, start, end, keys_per_seed, ["--batch-bits", "23"])
        return key, seed, pos, "noonce_gpu_scan", out
    key, seed, pos, out = _run(build_cpu(), type3, type4, badge_id, start, end, keys_per_seed)
    return key, seed, pos, "noonce_oracle_scan", out


if __name__ == "__main__":
    if len(sys.argv) not in (3, 5):
        sys.exit(__doc__)
    lo, hi = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) == 5 else (0, 0xFFFFFFFF)
    k, s, i, tool, _ = scan(bytes.fromhex(sys.argv[1]), bytes.fromhex(sys.argv[2]), lo, hi)
    print("%s: %s" % (tool, "no key in that range" if k is None else "key %s seed %d position %d" % (k.hex(), s, i)))
    sys.exit(0 if k else 1)
