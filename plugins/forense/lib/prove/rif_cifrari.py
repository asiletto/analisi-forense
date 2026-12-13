"""Implementazioni di RIFERIMENTO per le prove, scritte "da manuale" e volutamente diverse da `cifrari.py`
(niente bitslice a interi grandi, niente tabelle fuse): un bit alla volta per le S-box di Serpent, `h` chiamata a ogni
`g` per Twofish. Sono lentissime: servono solo a costruire volumi sintetici indipendenti dal lettore sotto prova.
Non è un file di prova (nessun `prova_` nel nome)."""
import hashlib
import struct

M32 = 0xFFFFFFFF


def rol(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def ror(x, r):
    return rol(x, 32 - r)


# ---------------------------------------------------------------------------------------------- Serpent
SB = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12], [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2], [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13], [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0], [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
]


def _s(tab, w):
    """Applica la S-box `tab` a ciascuna delle 32 colonne di bit (parole w0..w3, w0 = bit meno significativo)."""
    r = [0, 0, 0, 0]
    for b in range(32):
        n = sum(((w[j] >> b) & 1) << j for j in range(4))
        m = tab[n]
        for j in range(4):
            r[j] |= ((m >> j) & 1) << b
    return r


class SerpentRif:
    def __init__(self, chiave):
        w = list(struct.unpack(f"<{len(chiave) // 4}I", chiave))
        if len(chiave) < 32:
            w += [1] + [0] * (7 - len(w))
        for i in range(132):
            w.append(rol(w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ 0x9E3779B9 ^ i, 11))
        w = w[8:]
        self.k = [_s(SB[(3 - i) % 8], w[4 * i:4 * i + 4]) for i in range(33)]

    @staticmethod
    def _lt(x):
        x0, x1, x2, x3 = x
        x0, x2 = rol(x0, 13), rol(x2, 3)
        x1 ^= x0 ^ x2
        x3 ^= x2 ^ ((x0 << 3) & M32)
        x1, x3 = rol(x1, 1), rol(x3, 7)
        x0 ^= x1 ^ x3
        x2 ^= x3 ^ ((x1 << 7) & M32)
        return [rol(x0, 5), x1, rol(x2, 22), x3]

    @staticmethod
    def _lt_inv(x):
        x0, x1, x2, x3 = x
        x2, x0 = ror(x2, 22), ror(x0, 5)
        x2 ^= x3 ^ ((x1 << 7) & M32)
        x0 ^= x1 ^ x3
        x3, x1 = ror(x3, 7), ror(x1, 1)
        x3 ^= x2 ^ ((x0 << 3) & M32)
        x1 ^= x0 ^ x2
        return [ror(x0, 13), x1, ror(x2, 3), x3]

    def cifra(self, blocco):
        x = list(struct.unpack("<4I", blocco))
        for i in range(32):
            x = [a ^ b for a, b in zip(x, self.k[i])]
            x = _s(SB[i % 8], x)
            x = self._lt(x) if i < 31 else [a ^ b for a, b in zip(x, self.k[32])]
        return struct.pack("<4I", *x)

    def decifra(self, blocco):
        x = list(struct.unpack("<4I", blocco))
        inv = [[t.index(v) for v in range(16)] for t in SB]
        x = [a ^ b for a, b in zip(x, self.k[32])]
        for i in range(31, -1, -1):
            if i < 31:
                x = self._lt_inv(x)
            x = _s(inv[i % 8], x)
            x = [a ^ b for a, b in zip(x, self.k[i])]
        return struct.pack("<4I", *x)


# ---------------------------------------------------------------------------------------------- Twofish
T4 = {0: [[8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4], [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
          [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1], [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10]],
      1: [[2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5], [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
          [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15], [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10]]}


def q(n, x):
    t = T4[n]
    ror4 = lambda v: ((v >> 1) | ((v & 1) << 3))
    a, b = x >> 4, x & 15
    a, b = a ^ b, a ^ ror4(b) ^ ((8 * a) & 15)
    a, b = t[0][a], t[1][b]
    a, b = a ^ b, a ^ ror4(b) ^ ((8 * a) & 15)
    a, b = t[2][a], t[3][b]
    return 16 * b + a


def gfm(a, b, p):
    r = 0
    for i in range(8):
        if (b >> i) & 1:
            r ^= a << i
    for i in range(15, 7, -1):
        if (r >> i) & 1:
            r ^= p << (i - 8)
    return r


MDS = [[1, 0xEF, 0x5B, 0x5B], [0x5B, 0xEF, 0xEF, 1], [0xEF, 0x5B, 1, 0xEF], [0xEF, 1, 0xEF, 0x5B]]
RS = [[1, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E], [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
      [2, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19], [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 3]]


def h(x, l):
    k = len(l)
    by = lambda v: [(v >> (8 * i)) & 255 for i in range(4)]
    y = by(x)
    L = [by(v) for v in l]
    if k == 4:
        y = [q(1, y[0]) ^ L[3][0], q(0, y[1]) ^ L[3][1], q(0, y[2]) ^ L[3][2], q(1, y[3]) ^ L[3][3]]
    if k >= 3:
        y = [q(1, y[0]) ^ L[2][0], q(1, y[1]) ^ L[2][1], q(0, y[2]) ^ L[2][2], q(0, y[3]) ^ L[2][3]]
    y = [q(1, q(0, q(0, y[0]) ^ L[1][0]) ^ L[0][0]), q(0, q(0, q(1, y[1]) ^ L[1][1]) ^ L[0][1]),
         q(1, q(1, q(0, y[2]) ^ L[1][2]) ^ L[0][2]), q(0, q(1, q(1, y[3]) ^ L[1][3]) ^ L[0][3])]
    z = [0] * 4
    for r in range(4):
        for c in range(4):
            z[r] ^= gfm(MDS[r][c], y[c], 0x169)
    return sum(z[i] << (8 * i) for i in range(4))


class TwofishRif:
    def __init__(self, chiave):
        k = len(chiave) // 8
        m = struct.unpack(f"<{2 * k}I", chiave)
        me, mo = [m[2 * i] for i in range(k)], [m[2 * i + 1] for i in range(k)]
        self.s = []
        for i in range(k):
            b = chiave[8 * i:8 * i + 8]
            self.s.append(sum(_xor_riga(RS[r], b) << (8 * r) for r in range(4)))
        self.s = self.s[::-1]
        self.k = []
        for i in range(20):
            a = h(2 * i * 0x01010101, me)
            b = rol(h((2 * i + 1) * 0x01010101, mo), 8)
            self.k += [(a + b) & M32, rol((a + 2 * b) & M32, 9)]

    def g(self, x):
        return h(x, self.s)

    def cifra(self, blocco):
        r = [a ^ b for a, b in zip(struct.unpack("<4I", blocco), self.k[:4])]
        for n in range(16):
            t0, t1 = self.g(r[0]), self.g(rol(r[1], 8))
            f0, f1 = (t0 + t1 + self.k[2 * n + 8]) & M32, (t0 + 2 * t1 + self.k[2 * n + 9]) & M32
            c2, c3 = ror(r[2] ^ f0, 1), rol(r[3], 1) ^ f1
            r = [c2, c3, r[0], r[1]]
        return struct.pack("<4I", r[2] ^ self.k[4], r[3] ^ self.k[5], r[0] ^ self.k[6], r[1] ^ self.k[7])

    def decifra(self, blocco):
        c = struct.unpack("<4I", blocco)
        r = [c[2] ^ self.k[6], c[3] ^ self.k[7], c[0] ^ self.k[4], c[1] ^ self.k[5]]
        for n in range(15, -1, -1):
            r = [r[2], r[3], r[0], r[1]]
            t0, t1 = self.g(r[0]), self.g(rol(r[1], 8))
            f0, f1 = (t0 + t1 + self.k[2 * n + 8]) & M32, (t0 + 2 * t1 + self.k[2 * n + 9]) & M32
            r[2] = rol(r[2], 1) ^ f0
            r[3] = ror(r[3] ^ f1, 1)
        return struct.pack("<4I", *[a ^ b for a, b in zip(r, self.k[:4])])


def _xor_riga(riga, b):
    v = 0
    for c in range(8):
        v ^= gfm(riga[c], b[c], 0x14D)
    return v


# ---------------------------------------------------------------------------------------------- modi (un blocco alla volta)
def _x(a, b):
    return bytes(i ^ j for i, j in zip(a, b))


def xts(cls, chiave, dati, settore0, dim_settore, cifra=True, cls_tweak=None):
    """XTS (IEEE 1619) con il cifrario `cls` (classe con .cifra/.decifra su 16 byte), IV = numero di settore LE64."""
    m = len(chiave) // 2
    c1, c2 = cls(chiave[:m]), (cls_tweak or cls)(chiave[m:])
    out = b""
    for s in range(len(dati) // dim_settore):
        t = int.from_bytes(c2.cifra(struct.pack("<QQ", settore0 + s * (dim_settore // 512), 0)), "little")
        for b in range(dim_settore // 16):
            tb = t.to_bytes(16, "little")
            blocco = dati[s * dim_settore + 16 * b:s * dim_settore + 16 * b + 16]
            out += _x((c1.cifra if cifra else c1.decifra)(_x(blocco, tb)), tb)
            t = ((t << 1) & ((1 << 128) - 1)) ^ (0x87 if t >> 127 else 0)
    return out


def cbc(cls, chiave, dati, settore0, dim_settore, essiv=False, cifra=True):
    """CBC per settore, IV plain64 o essiv:sha256 (cifrario del sale = lo stesso cifrario con chiave sha256(chiave))."""
    c = cls(chiave)
    sale = cls(hashlib.sha256(chiave).digest()) if essiv else None
    out = b""
    for s in range(len(dati) // dim_settore):
        iv = struct.pack("<QQ", settore0 + s * (dim_settore // 512), 0)
        if sale:
            iv = sale.cifra(iv)
        prev = iv
        for b in range(dim_settore // 16):
            blocco = dati[s * dim_settore + 16 * b:s * dim_settore + 16 * b + 16]
            if cifra:
                prev = c.cifra(_x(blocco, prev))
                out += prev
            else:
                out += _x(c.decifra(blocco), prev)
                prev = blocco
    return out
