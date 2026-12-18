"""The badge cipher: Speck round function on 40-bit words, 80-bit key, 26 rounds.

Derived from Vendo_server.pl subs crypt()/decrypt() (lines 1215-1451) and the badge
firmware DECRYPT_PACKET/ENCRYPT_PACKET. Standard Speck does not define a 40-bit word
size; everything else (alpha=8, beta=3, m=2 key schedule, round counter as constant) is
textbook Speck.

Byte layout: a 10-byte block b[0..9] is two little-endian 40-bit words,
    y = b[0..4]   (the word that is rotated left by 3)
    x = b[5..9]   (the word that is rotated right by 8 and added)
and the key k[0..9] likewise: round key word = k[0..4], schedule word = k[5..9].
"""

MASK40 = (1 << 40) - 1
ROUNDS = 26


def _ror8(v):
    return ((v >> 8) | (v << 32)) & MASK40


def _rol8(v):
    return ((v << 8) | (v >> 32)) & MASK40


def _rol3(v):
    return ((v << 3) | (v >> 37)) & MASK40


def _ror3(v):
    return ((v >> 3) | (v << 37)) & MASK40


def _split(b):
    if len(b) != 10:
        raise ValueError("need exactly 10 bytes")
    return int.from_bytes(b[0:5], "little"), int.from_bytes(b[5:10], "little")


def _join(y, x):
    return y.to_bytes(5, "little") + x.to_bytes(5, "little")


def round_keys(key):
    """Return the 26 round-key words for a 10-byte key."""
    k, l = _split(key)
    out = []
    for i in range(ROUNDS):
        out.append(k)
        l = ((k + _ror8(l)) & MASK40) ^ i
        k = _rol3(k) ^ l
    return out


def encrypt(key, block):
    y, x = _split(block)
    for rk in round_keys(key):
        x = ((y + _ror8(x)) & MASK40) ^ rk
        y = _rol3(y) ^ x
    return _join(y, x)


def decrypt(key, block):
    y, x = _split(block)
    for rk in reversed(round_keys(key)):
        y = _ror3(y ^ x)
        x = _rol8(((x ^ rk) - y) & MASK40)
    return _join(y, x)


# ---------------------------------------------------------------------------
# Literal byte-array port of the Perl, kept only to cross-check the word form.
# ---------------------------------------------------------------------------

def perl_crypt(key, block):
    W = 5
    k = list(key)
    c = list(block)
    for i in range(ROUNDS):
        c0 = c[W]
        k0 = k[W]
        ac = ak = 0
        for j in range(W - 1):
            ac += c[j] + c[j + 1 + W]
            c[j + W] = (ac ^ k[j]) & 0xFF
            ac >>= 8
            ak += k[j] + k[j + 1 + W]
            k[j + W] = ak & 0xFF
            ak >>= 8
        ac += c[W - 1] + c0
        c[2 * W - 1] = (ac ^ k[W - 1]) & 0xFF
        ak += k[W - 1] + k0
        k[2 * W - 1] = ak & 0xFF
        k[W] = (k[W] ^ i) & 0xFF
        c0 = c[W - 1]
        k0 = k[W - 1]
        for j in range(W - 1, 0, -1):
            c[j] = (((c[j] << 3) | (c[j - 1] >> 5)) ^ c[j + W]) & 0xFF
            k[j] = (((k[j] << 3) | (k[j - 1] >> 5)) ^ k[j + W]) & 0xFF
        c[0] = (((c[0] << 3) | (c0 >> 5)) ^ c[W]) & 0xFF
        k[0] = (((k[0] << 3) | (k0 >> 5)) ^ k[W]) & 0xFF
    return bytes(c)


def perl_decrypt(key, block):
    W = 5
    k = list(key)
    c = list(block)
    for i in range(ROUNDS):
        k0 = k[W]
        ak = 0
        for j in range(W - 1):
            ak += k[j] + k[j + 1 + W]
            k[j + W] = ak & 0xFF
            ak >>= 8
        ak += k[W - 1] + k0
        k[2 * W - 1] = ak & 0xFF
        k[W] = (k[W] ^ i) & 0xFF
        k0 = k[W - 1]
        for j in range(W - 1, 0, -1):
            k[j] = (((k[j] << 3) | (k[j - 1] >> 5)) ^ k[j + W]) & 0xFF
        k[0] = (((k[0] << 3) | (k0 >> 5)) ^ k[W]) & 0xFF
    for i in range(ROUNDS - 1, -1, -1):
        for j in range(W):
            k[j] ^= k[j + W]
            c[j] ^= c[j + W]
        k0 = k[0]
        c0 = c[0]
        for j in range(W - 1):
            k[j] = ((k[j] >> 3) | (k[j + 1] << 5)) & 0xFF
            c[j] = ((c[j] >> 3) | (c[j + 1] << 5)) & 0xFF
        k[W - 1] = ((k[W - 1] >> 3) | (k0 << 5)) & 0xFF
        c[W - 1] = ((c[W - 1] >> 3) | (c0 << 5)) & 0xFF
        k[W] = (k[W] ^ i) & 0xFF
        for j in range(W):
            c[j + W] = (c[j + W] ^ k[j]) & 0xFF
        ak = ac = 0
        for j in range(W):
            ak += k[j + W] - k[j]
            k[j + W] = ak & 0xFF
            ak >>= 8
            ac += c[j + W] - c[j]
            c[j + W] = ac & 0xFF
            ac >>= 8
        k0 = k[2 * W - 1]
        c0 = c[2 * W - 1]
        for j in range(W - 1, 0, -1):
            k[j + W] = k[j - 1 + W]
            c[j + W] = c[j - 1 + W]
        k[W] = k0
        c[W] = c0
    return bytes(c)
