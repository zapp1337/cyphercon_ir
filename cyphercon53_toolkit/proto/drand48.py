"""Perl >= 5.20 rand(): a private drand48 with a 32-bit seed.

State is 48 bits. srand(s) sets X = (s << 16) | 0x330E. Each rand() advances
X = (X * 0x5DEECE66D + 0xB) mod 2**48 and returns X / 2**48.

cyphercon2020-pgm.pl line 62 draws each key byte as int(rand(255)), ten per badge,
with no other rand() calls in the script, so badge n of a flashing session uses
draws 10n .. 10n+9.
"""

A = 0x5DEECE66D
C = 0xB
MASK48 = (1 << 48) - 1
A_INV = pow(A, -1, 1 << 48)


def seed_state(seed32):
    return ((seed32 & 0xFFFFFFFF) << 16) | 0x330E


def step(x):
    return (x * A + C) & MASK48


def unstep(x):
    return ((x - C) * A_INV) & MASK48


def byte_from_state(x):
    """int(rand(255)) for the state *after* the step."""
    return (x * 255) >> 48


def key_stream(seed32, nkeys, skip_keys=0):
    """Yield (index, key bytes) for consecutive 10-byte keys of one session."""
    x = seed_state(seed32)
    for _ in range(skip_keys * 10):
        x = step(x)
    for n in range(nkeys):
        kb = bytearray(10)
        for i in range(10):
            x = step(x)
            kb[i] = byte_from_state(x)
        yield skip_keys + n, bytes(kb)
