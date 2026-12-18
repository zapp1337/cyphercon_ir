#!/usr/bin/env python3
"""keyseed: one badge key -> generator state -> seed -> every other key of that flashing session.

A key is ten consecutive outputs b_i = floor(255 * X_i / 2^48) of Perl's drand48, so each byte
pins X_i to an interval 2^48/255 wide. The ten states are linked by X_{i+1} = A*X_i + C mod 2^48,
which makes (X_0..X_9) a point of a 10-dimensional lattice shifted by a known vector. The ten
intervals are far smaller than that lattice's spacing, so the point is unique and Babai rounding
on an LLL-reduced basis finds it. No search over seeds is involved; it takes milliseconds.

Once X is known the stream runs both ways. Walking backwards to a state whose low 16 bits are
0x330E gives the srand() seed and the key's position in the session.

    keyseed.py 27de614313f70a4147ea            # one key: state, seed, index, neighbours
    keyseed.py --keyfile KEYS.txt              # map a whole key file into sessions
    keyseed.py --keyfile KEYS.txt --json out.json
"""
import argparse
import json
import os
import sys
from fractions import Fraction

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from proto.drand48 import A, C, MASK48, step, unstep  # noqa: E402

M = 1 << 48
N = 10


# ------------------------------------------------------------------ small exact LLL
def _lll(B, delta=Fraction(3, 4)):
    B = [list(r) for r in B]
    n = len(B)

    def gso():
        Bs, mu = [], [[Fraction(0)] * n for _ in range(n)]
        for i in range(n):
            v = [Fraction(x) for x in B[i]]
            for j in range(i):
                d = sum(a * a for a in Bs[j])
                mu[i][j] = sum(Fraction(a) * b for a, b in zip(B[i], Bs[j])) / d
                v = [a - mu[i][j] * b for a, b in zip(v, Bs[j])]
            Bs.append(v)
        return Bs, mu

    Bs, mu = gso()
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            q = round(mu[k][j])
            if q:
                B[k] = [a - q * b for a, b in zip(B[k], B[j])]
                Bs, mu = gso()
        nk = sum(a * a for a in Bs[k])
        nk1 = sum(a * a for a in Bs[k - 1])
        if nk >= (delta - mu[k][k - 1] ** 2) * nk1:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            Bs, mu = gso()
            k = max(k - 1, 1)
    return B


def _inverse(B):
    n = len(B)
    aug = [[Fraction(x) for x in row] + [Fraction(int(i == j)) for j in range(n)] for i, row in enumerate(B)]
    for c in range(n):
        p = next(r for r in range(c, n) if aug[r][c] != 0)
        aug[c], aug[p] = aug[p], aug[c]
        pv = aug[c][c]
        aug[c] = [x / pv for x in aug[c]]
        for r in range(n):
            if r != c and aug[r][c] != 0:
                f = aug[r][c]
                aug[r] = [x - f * y for x, y in zip(aug[r], aug[c])]
    return [row[n:] for row in aug]


class _Solver:
    """Precomputed pieces for keys of N bytes."""

    def __init__(self, n=N):
        self.n = n
        rows = [[pow(A, i, M) for i in range(n)]]
        for i in range(1, n):
            r = [0] * n
            r[i] = M
            rows.append(r)
        self.B = _lll(rows)
        self.Binv = _inverse(self.B)
        # X_i = A^i * X_0 + s_i  (mod M), X_0 = state after the draw that made byte 0
        s = [0]
        for _ in range(1, n):
            s.append((A * s[-1] + C) % M)
        self.s = s

    def recover(self, key):
        """All X_0 (state right after the first of the ten draws) consistent with every byte."""
        n = self.n
        t = [Fraction((2 * key[i] + 1) * M, 510) - self.s[i] for i in range(n)]   # interval centres, shifted
        u = [round(sum(t[i] * self.Binv[i][j] for i in range(n))) for j in range(n)]
        found = []

        def try_u(uu):
            x0 = sum(uu[j] * self.B[j][0] for j in range(n)) % M
            if key_from_state(x0, len(key)) == bytes(key) and x0 not in found:
                found.append(x0)

        try_u(u)
        if not found:                       # rounding can be off by one in a coordinate near an edge
            for j in range(n):
                for d in (-1, 1):
                    v = list(u)
                    v[j] += d
                    try_u(v)
        if not found:
            import itertools
            for d in itertools.product((-1, 0, 1), repeat=n):
                try_u([a + b for a, b in zip(u, d)])
        return found


_solver = None


def solver():
    global _solver
    if _solver is None:
        _solver = _Solver()
    return _solver


# ------------------------------------------------------------------ stream helpers
def key_from_state(x0, n=N):
    """Key bytes when x0 is the state that produced byte 0."""
    out = bytearray()
    x = x0
    for _ in range(n):
        out.append((x * 255) >> 48)
        x = step(x)
    return bytes(out)


def seed_candidates(x_before, max_draws=20000):
    """Walk backwards from the state *before* a key's first draw.

    Yields (seed32, draws_before_key) for the state on the way whose low 16 bits are 0x330E, i.e. the
    srand() value that reaches this key after that many rand() calls. The low 16 bits of the state
    have period exactly 65536, so EVERY state has exactly one such ancestor within 65536 steps: there
    is at most one candidate in the window, and a key unrelated to any session still gets one about
    max_draws/65536 of the time. Callers must therefore also require a multiple of ten draws and a
    plausible position (see map_keyfile).
    """
    x = x_before
    for k in range(max_draws + 1):
        if x & 0xFFFF == 0x330E:
            yield x >> 16, k
        x = unstep(x)


def locate(key, max_draws=20000):
    """Return dict(state_before, candidates=[(seed32, draws_before)]) or None if not drand48 output."""
    sols = solver().recover(bytes(key))
    if not sols:
        return None
    xb = unstep(sols[0])
    return {"state_before": xb, "candidates": list(seed_candidates(xb, max_draws)), "n_states": len(sols)}


def session_keys(seed32, first_index, count):
    from proto.drand48 import key_stream
    return list(key_stream(seed32, count, skip_keys=first_index))


def siblings(state_before, before, after):
    """Keys adjacent to a recovered state: indices -before..+after relative to the known key (0)."""
    x = state_before
    for _ in range(10 * before):
        x = unstep(x)
    out = []
    for rel in range(-before, after + 1):
        x = step(x)
        k = key_from_state(x)
        out.append((rel, k))
        for _ in range(9):
            x = step(x)
    return out


# ------------------------------------------------------------------ whole key file
def load_keyfile(path):
    ids, keys = [], []
    with open(path) as fh:
        for line in fh:
            line = "".join(line.split())
            if not line or line.startswith("#"):
                continue
            a, b = line.split(",")[:2]
            ids.append(int(a))
            keys.append(bytes.fromhex(b))
    return ids, keys


def map_keyfile(path, max_session=1001):
    """Assign every entry (seed32, draws_before). Returns (entries, sessions, unexplained)."""
    ids, keys = load_keyfile(path)
    entries, unexplained = [], []
    prev = None
    for i, k in enumerate(keys):
        loc = locate(k)
        pick = None
        if loc and loc["candidates"]:
            c = loc["candidates"]
            if prev and (prev[0], prev[1] + 10) in c:          # continues the previous entry's session
                pick = (prev[0], prev[1] + 10)
            else:
                aligned = [x for x in c if x[1] % 10 == 0]
                same_seed = [x for x in c if prev and x[0] == prev[0]]
                pick = (same_seed or aligned or c)[0]
        # a genuine entry sits a whole number of keys into its session and either continues the previous
        # entry or is within a plausible session length; anything else is a coincidence, not an explanation
        if pick is not None and not (pick[1] % 10 == 0 and ((prev and (prev[0], prev[1] + 10) == pick) or pick[1] <= 10 * max_session)):
            pick = None
        if pick is None:
            unexplained.append(i)
            entries.append({"index": i, "badge_id": ids[i], "key": k.hex(), "seed32": None, "draws_before": None})
            prev = None
            continue
        entries.append({"index": i, "badge_id": ids[i], "key": k.hex(), "seed32": pick[0], "draws_before": pick[1]})
        prev = pick
    sessions = []
    for e in entries:
        if e["seed32"] is None:
            continue
        s = sessions[-1] if sessions else None
        if s and s["seed32"] == e["seed32"] and s["last_draws_before"] + 10 == e["draws_before"] and s["file_end"] + 1 == e["index"]:
            s["file_end"] = e["index"]
            s["last_draws_before"] = e["draws_before"]
            s["badge_id_end"] = e["badge_id"]
        else:
            sessions.append({"file_start": e["index"], "file_end": e["index"], "seed32": e["seed32"],
                             "first_draws_before": e["draws_before"], "last_draws_before": e["draws_before"],
                             "badge_id_start": e["badge_id"], "badge_id_end": e["badge_id"]})
    return entries, sessions, unexplained


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("key", nargs="?", help="20 hex digits")
    ap.add_argument("--keyfile")
    ap.add_argument("--json")
    ap.add_argument("--before", type=int, default=3)
    ap.add_argument("--after", type=int, default=3)
    a = ap.parse_args()

    if a.keyfile:
        entries, sessions, bad = map_keyfile(a.keyfile)
        for s in sessions:
            n = s["file_end"] - s["file_start"] + 1
            print("file %3d..%3d  len %3d  badge ids %3d..%3d  seed32 %10d (0x%08x)  first key index %g" % (
                s["file_start"], s["file_end"], n, s["badge_id_start"], s["badge_id_end"], s["seed32"], s["seed32"],
                s["first_draws_before"] / 10))
        print("%d entries, %d explained (%.1f%%), %d sessions (distinct seeds: %d)" % (
            len(entries), len(entries) - len(bad), 100.0 * (len(entries) - len(bad)) / len(entries), len(sessions),
            len({s["seed32"] for s in sessions})))
        if bad:
            print("unexplained file indices:", bad)
        if a.json:
            with open(a.json, "w") as fh:
                json.dump({"model": "perl>=5.20 drand48, srand(seed32), int(rand(255)) x10 per key",
                           "entries": entries, "sessions": sessions, "unexplained": bad}, fh, indent=1)
        return 1 if bad else 0

    if not a.key:
        ap.error("give a key or --keyfile")
    key = bytes.fromhex(a.key)
    loc = locate(key)
    if not loc:
        print("no drand48 state produces this key: it did not come from ten consecutive int(rand(255)) draws")
        return 1
    print("state before first draw: 0x%012x" % loc["state_before"])
    if not loc["candidates"]:
        print("no seed within 20000 draws; the neighbours below are still exact")
    for seed, k in loc["candidates"]:
        print("seed32 %d (0x%08x), %d draws before this key%s" % (
            seed, seed, k, " = session key index %d" % (k // 10) if k % 10 == 0 else " (not a multiple of 10)"))
    print("neighbouring keys in the same stream (0 = the key you gave):")
    for rel, k in siblings(loc["state_before"], a.before, a.after):
        print("  %+3d  %s" % (rel, k.hex()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
