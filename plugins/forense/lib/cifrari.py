"""Cifrari a blocchi per i volumi cifrati (dm-crypt/LUKS): Serpent, Twofish e Camellia, con i modi XTS e CBC.

AES non richiede codice proprio (lo fa `cryptography`); Camellia nemmeno (c'è in `cryptography`, ma solo in ECB/CBC:
l'XTS è costruito qui sopra il blocco). Serpent e Twofish non esistono in nessuna libreria con ruote arm64 affidabili
(su PyPI `twofish` è solo un sorgente C, `pyserpent` è un pacchetto sconosciuto), quindi sono scritti in Python puro
secondo le specifiche ufficiali. Nessuna dipendenza esterna per questi due.

- Serpent (Anderson, Biham, Knudsen): formato "bitslice" a parole little-endian, lo stesso del kernel Linux e dei
  vettori NESSIE. Per la velocità le S-box lavorano su parole a 32 bit e il cifrario elabora molti blocchi insieme:
  ogni parola di stato di N blocchi è un unico intero Python grande (N corsie da 32 bit), così le operazioni
  logiche dell'S-box e le rotazioni della trasformazione lineare valgono per tutte le corsie in una volta.
  Le S-box sono tabelle della specifica; le loro formule logiche (forma algebrica normale) sono ricavate dalle tabelle
  all'importazione, senza trascrivere a mano formule.
- Twofish (Schneier, Kelsey, Whiting, Wagner, Hall, Ferguson): implementazione a tabelle (S-box dipendenti dalla
  chiave fuse con la matrice MDS), un blocco alla volta.
- XTS è IEEE 1619 (settori multipli di 16 byte, quindi senza "ciphertext stealing"), CBC con IV `plain64` o
  `essiv:sha256` come in dm-crypt: il numero di settore dell'IV è sempre in unità da 512 byte, anche con settori
  da 4096.

Prestazioni (Mac arm64, Python 3.12, un solo thread, XTS, misurate con `misura()`): AES via cryptography circa 280 MB/s;
Camellia (XTS costruito qui sopra l'ECB di cryptography) circa 65 MB/s; Serpent in Python puro circa 16 MB/s; Twofish in
Python puro circa 1,6 MB/s. Un disco di 100 GB richiede circa 2 ore con Serpent e circa 17 ore con Twofish:
prepara-immagine.py lo scrive negli avvisi con una stima.
"""
from __future__ import annotations

import hashlib
import struct
import sys
from array import array

# MB/s prudenziali (Mac arm64) dei cifrari in Python puro, per l'avviso di prepara-immagine.py.
CIFRARI_LENTI = {"serpent": 10.0, "twofish": 1.2}
CIFRARI_ANNUNCIATI = ("aes", "serpent", "twofish", "camellia")
_MSG_AMMESSI = ("ammessi: aes, serpent, twofish, camellia in xts-plain64, cbc-plain64, cbc-essiv:sha256 "
                "(XTS solo plain64)")


class ErroreCifrario(Exception):
    """Cifrario o chiave non utilizzabile: il messaggio dice perché."""


def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


# --------------------------------------------------------------------------- Serpent

_SERPENT_SBOX = (
    (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),
    (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),
    (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),
    (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),
    (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),
    (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),
    (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),
    (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),
)
_PHI = 0x9E3779B9


def _forma_algebrica(tabella, bit: int) -> list[int]:
    """Monomi (maschere sulle 4 variabili d'ingresso) della forma algebrica normale del bit `bit` d'uscita."""
    f = [(tabella[x] >> bit) & 1 for x in range(16)]
    for i in range(4):                                  # trasformata di Möbius
        for x in range(16):
            if x & (1 << i):
                f[x] ^= f[x ^ (1 << i)]
    return [m for m in range(16) if f[m]]


def _genera_sbox(tabella) -> "callable":
    """Una funzione (a, b, c, d, F) -> (y0, y1, y2, y3) che applica l'S-box in bitslice a quattro parole (di qualunque
    larghezza: F è la maschera di tutti uni, serve per il NOT)."""
    nomi = {1: "a", 2: "b", 4: "c", 8: "d"}
    righe = ["def sbox(a, b, c, d, F):"]
    prodotti = {3: "a & b", 5: "a & c", 6: "b & c", 9: "a & d", 10: "b & d", 12: "c & d",
                7: "m3 & c", 11: "m3 & d", 13: "m5 & d", 14: "m6 & d", 15: "m7 & d"}
    for m in sorted(prodotti):
        righe.append(f"    m{m} = {prodotti[m]}")
    uscite = []
    for bit in range(4):
        termini = []
        for m in _forma_algebrica(tabella, bit):
            termini.append("F" if m == 0 else nomi.get(m, f"m{m}"))
        uscite.append(" ^ ".join(termini) if termini else "0")
    righe.append(f"    return ({', '.join(uscite)})")
    spazio: dict = {}
    exec("\n".join(righe), spazio)                      # codice generato da tabelle interne, non da dati esterni
    return spazio["sbox"]


_SBOX_DIRETTE = [_genera_sbox(t) for t in _SERPENT_SBOX]
_SBOX_INVERSE = [_genera_sbox(tuple(t.index(x) for x in range(16))) for t in _SERPENT_SBOX]


class Serpent:
    """Serpent con chiave da 128, 192 o 256 bit, formato bitslice little-endian (Linux/NESSIE)."""
    dim_blocco = 16
    BLOCCHI_PER_GIRO = 2048                              # corsie per volta: 32 KiB

    def __init__(self, chiave: bytes):
        if sys.byteorder != "little" or array("I").itemsize != 4:
            raise ErroreCifrario("Serpent in Python puro richiede una piattaforma little-endian con interi da 32 bit")
        if len(chiave) not in (16, 24, 32):
            raise ErroreCifrario(f"chiave Serpent di {len(chiave)} byte non valida (ammessi 16, 24, 32)")
        w = list(struct.unpack(f"<{len(chiave) // 4}I", chiave))
        if len(chiave) < 32:                              # padding della specifica: un bit a 1 e poi zeri
            w.append(1)
            w += [0] * (8 - len(w))
        pre = w
        for i in range(132):
            pre.append(_rotl32(pre[i] ^ pre[i + 3] ^ pre[i + 5] ^ pre[i + 7] ^ _PHI ^ i, 11))
        pre = pre[8:]
        self._k = []
        for i in range(33):
            self._k.append(_SBOX_DIRETTE[(3 - i) % 8](*pre[4 * i:4 * i + 4], 0xFFFFFFFF))
        self._masc: dict[int, tuple] = {}

    def _maschere(self, n: int):
        m = self._masc.get(n)
        if m is None:
            rep = int.from_bytes(b"\x01\x00\x00\x00" * n, "little")
            ruote = (1, 3, 5, 7, 10, 13, 19, 22, 25, 27, 29, 31)
            hi = {r: ((0xFFFFFFFF << r) & 0xFFFFFFFF) * rep for r in ruote}
            lo = {r: ((1 << r) - 1) * rep for r in ruote}
            m = (rep, (1 << (32 * n)) - 1, hi, lo)
            if len(self._masc) > 4:
                self._masc.clear()
            self._masc[n] = m
        return m

    def _blocchi(self, dati: bytes, cifra: bool) -> bytes:
        n = len(dati) // 16
        rep, F, hi, lo = self._maschere(n)
        w = array("I")
        w.frombytes(dati)
        x0, x1, x2, x3 = (int.from_bytes(w[j::4].tobytes(), "little") for j in range(4))
        k = [[kk * rep for kk in sk] for sk in self._k]

        def rotl(x, r):
            return ((x << r) & hi[r]) | ((x >> (32 - r)) & lo[r])

        if cifra:
            for i in range(32):
                x0 ^= k[i][0]
                x1 ^= k[i][1]
                x2 ^= k[i][2]
                x3 ^= k[i][3]
                x0, x1, x2, x3 = _SBOX_DIRETTE[i % 8](x0, x1, x2, x3, F)
                if i < 31:
                    x0 = rotl(x0, 13)
                    x2 = rotl(x2, 3)
                    x1 ^= x0 ^ x2
                    x3 ^= x2 ^ ((x0 << 3) & hi[3])
                    x1 = rotl(x1, 1)
                    x3 = rotl(x3, 7)
                    x0 ^= x1 ^ x3
                    x2 ^= x3 ^ ((x1 << 7) & hi[7])
                    x0 = rotl(x0, 5)
                    x2 = rotl(x2, 22)
            x0 ^= k[32][0]
            x1 ^= k[32][1]
            x2 ^= k[32][2]
            x3 ^= k[32][3]
        else:
            x0 ^= k[32][0]
            x1 ^= k[32][1]
            x2 ^= k[32][2]
            x3 ^= k[32][3]
            for i in range(31, -1, -1):
                if i < 31:
                    x2 = rotl(x2, 10)                    # rotr 22
                    x0 = rotl(x0, 27)                    # rotr 5
                    x2 ^= x3 ^ ((x1 << 7) & hi[7])
                    x0 ^= x1 ^ x3
                    x3 = rotl(x3, 25)                    # rotr 7
                    x1 = rotl(x1, 31)                    # rotr 1
                    x3 ^= x2 ^ ((x0 << 3) & hi[3])
                    x1 ^= x0 ^ x2
                    x2 = rotl(x2, 29)                    # rotr 3
                    x0 = rotl(x0, 19)                    # rotr 13
                x0, x1, x2, x3 = _SBOX_INVERSE[i % 8](x0, x1, x2, x3, F)
                x0 ^= k[i][0]
                x1 ^= k[i][1]
                x2 ^= k[i][2]
                x3 ^= k[i][3]
        uscita = array("I", bytes(4 * 4 * n))
        for j, x in enumerate((x0, x1, x2, x3)):
            a = array("I")
            a.frombytes(x.to_bytes(4 * n, "little"))
            uscita[j::4] = a
        return uscita.tobytes()

    def _ecb(self, dati: bytes, cifra: bool) -> bytes:
        if len(dati) % 16:
            raise ErroreCifrario("dati non multipli di 16 byte")
        passo = 16 * self.BLOCCHI_PER_GIRO
        return b"".join(self._blocchi(dati[i:i + passo], cifra) for i in range(0, len(dati), passo))

    def cifra_ecb(self, dati: bytes) -> bytes:
        return self._ecb(dati, True)

    def decifra_ecb(self, dati: bytes) -> bytes:
        return self._ecb(dati, False)


# --------------------------------------------------------------------------- Twofish

_TF_T = (
    ((8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4), (14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13),
     (11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1), (13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10)),
    ((2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5), (1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8),
     (4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15), (11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10)),
)
_TF_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01), (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_TF_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E), (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
          (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19), (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))


def _gf(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


def _tf_q(n: int, x: int) -> int:
    t0, t1, t2, t3 = _TF_T[n]
    a0, b0 = x >> 4, x & 15
    a1 = a0 ^ b0
    b1 = a0 ^ (((b0 >> 1) | (b0 << 3)) & 15) ^ ((8 * a0) & 15)
    a2, b2 = t0[a1], t1[b1]
    a3 = a2 ^ b2
    b3 = a2 ^ (((b2 >> 1) | (b2 << 3)) & 15) ^ ((8 * a2) & 15)
    return 16 * t3[b3] + t2[a3]


_Q = ([_tf_q(0, x) for x in range(256)], [_tf_q(1, x) for x in range(256)])

def _tf_h(x: int, parole: list[int]) -> int:
    """La funzione h della specifica: x e `parole` (l0..l(k-1)) sono parole da 32 bit."""
    k = len(parole)
    y = [(x >> (8 * j)) & 255 for j in range(4)]
    lb = [[(p >> (8 * j)) & 255 for j in range(4)] for p in parole]
    q = _Q
    if k == 4:
        y = [q[1][y[0]] ^ lb[3][0], q[0][y[1]] ^ lb[3][1], q[0][y[2]] ^ lb[3][2], q[1][y[3]] ^ lb[3][3]]
    if k >= 3:
        y = [q[1][y[0]] ^ lb[2][0], q[1][y[1]] ^ lb[2][1], q[0][y[2]] ^ lb[2][2], q[0][y[3]] ^ lb[2][3]]
    y = [q[1][q[0][q[0][y[0]] ^ lb[1][0]] ^ lb[0][0]],
         q[0][q[0][q[1][y[1]] ^ lb[1][1]] ^ lb[0][1]],
         q[1][q[1][q[0][y[2]] ^ lb[1][2]] ^ lb[0][2]],
         q[0][q[1][q[1][y[3]] ^ lb[1][3]] ^ lb[0][3]]]
    z = 0
    for i in range(4):
        v = 0
        for j in range(4):
            v ^= _gf(_TF_MDS[i][j], y[j], 0x169)
        z |= v << (8 * i)
    return z


class Twofish:
    """Twofish con chiave da 128, 192 o 256 bit."""
    dim_blocco = 16

    def __init__(self, chiave: bytes):
        if len(chiave) not in (16, 24, 32):
            raise ErroreCifrario(f"chiave Twofish di {len(chiave)} byte non valida (ammessi 16, 24, 32)")
        k = len(chiave) // 8
        m = struct.unpack(f"<{2 * k}I", chiave)
        me, mo = list(m[0::2]), list(m[1::2])
        s = []
        for i in range(k):
            blocco = chiave[8 * i:8 * i + 8]
            r = 0
            for j in range(4):
                v = 0
                for c in range(8):
                    v ^= _gf(_TF_RS[j][c], blocco[c], 0x14D)
                r |= v << (8 * j)
            s.append(r)
        s.reverse()                                       # g(X) = h(X, (S_{k-1}, ..., S_0))
        sk = []
        for i in range(20):
            a = _tf_h(2 * i * 0x01010101, me)
            b = _rotl32(_tf_h((2 * i + 1) * 0x01010101, mo), 8)
            sk.append((a + b) & 0xFFFFFFFF)
            sk.append(_rotl32((a + 2 * b) & 0xFFFFFFFF, 9))
        self._k = sk
        self._t = self._tabelle(s)          # tabelle g: S-box dipendenti dalla chiave fuse con la matrice MDS

    @staticmethod
    def _tabelle(s: list[int]) -> list[list[int]]:
        k = len(s)
        lb = [[(p >> (8 * j)) & 255 for j in range(4)] for p in s]
        q = _Q
        tabelle = []
        for j in range(4):
            tab = []
            for x in range(256):
                y = x
                if k == 4:
                    y = q[(1, 0, 0, 1)[j]][y] ^ lb[3][j]
                if k >= 3:
                    y = q[(1, 1, 0, 0)[j]][y] ^ lb[2][j]
                if j == 0:
                    y = q[1][q[0][q[0][y] ^ lb[1][0]] ^ lb[0][0]]
                elif j == 1:
                    y = q[0][q[0][q[1][y] ^ lb[1][1]] ^ lb[0][1]]
                elif j == 2:
                    y = q[1][q[1][q[0][y] ^ lb[1][2]] ^ lb[0][2]]
                else:
                    y = q[0][q[1][q[1][y] ^ lb[1][3]] ^ lb[0][3]]
                z = 0
                for i in range(4):
                    z |= _gf(_TF_MDS[i][j], y, 0x169) << (8 * i)
                tab.append(z)
            tabelle.append(tab)
        return tabelle

    def _cifra_blocco(self, p0, p1, p2, p3):
        k, t0, t1, t2, t3 = self._k, *self._t
        r0, r1, r2, r3 = p0 ^ k[0], p1 ^ k[1], p2 ^ k[2], p3 ^ k[3]
        for r in range(16):
            a = t0[r0 & 255] ^ t1[(r0 >> 8) & 255] ^ t2[(r0 >> 16) & 255] ^ t3[r0 >> 24]
            rr = ((r1 << 8) | (r1 >> 24)) & 0xFFFFFFFF
            b = t0[rr & 255] ^ t1[(rr >> 8) & 255] ^ t2[(rr >> 16) & 255] ^ t3[rr >> 24]
            f0 = (a + b + k[2 * r + 8]) & 0xFFFFFFFF
            f1 = (a + 2 * b + k[2 * r + 9]) & 0xFFFFFFFF
            x = r2 ^ f0
            r2 = ((x >> 1) | (x << 31)) & 0xFFFFFFFF
            r3 = (((r3 << 1) | (r3 >> 31)) & 0xFFFFFFFF) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        return r2 ^ k[4], r3 ^ k[5], r0 ^ k[6], r1 ^ k[7]

    def _decifra_blocco(self, c0, c1, c2, c3):
        k, t0, t1, t2, t3 = self._k, *self._t
        r2, r3, r0, r1 = c0 ^ k[4], c1 ^ k[5], c2 ^ k[6], c3 ^ k[7]
        for r in range(15, -1, -1):
            r0, r1, r2, r3 = r2, r3, r0, r1
            a = t0[r0 & 255] ^ t1[(r0 >> 8) & 255] ^ t2[(r0 >> 16) & 255] ^ t3[r0 >> 24]
            rr = ((r1 << 8) | (r1 >> 24)) & 0xFFFFFFFF
            b = t0[rr & 255] ^ t1[(rr >> 8) & 255] ^ t2[(rr >> 16) & 255] ^ t3[rr >> 24]
            f0 = (a + b + k[2 * r + 8]) & 0xFFFFFFFF
            f1 = (a + 2 * b + k[2 * r + 9]) & 0xFFFFFFFF
            r2 = (((r2 << 1) | (r2 >> 31)) & 0xFFFFFFFF) ^ f0
            x = r3 ^ f1
            r3 = ((x >> 1) | (x << 31)) & 0xFFFFFFFF
        return r0 ^ k[0], r1 ^ k[1], r2 ^ k[2], r3 ^ k[3]

    def _ecb(self, dati: bytes, cifra: bool) -> bytes:
        if len(dati) % 16:
            raise ErroreCifrario("dati non multipli di 16 byte")
        parole = struct.unpack(f"<{len(dati) // 4}I", dati)
        f = self._cifra_blocco if cifra else self._decifra_blocco
        uscita = []
        for i in range(0, len(parole), 4):
            uscita.extend(f(*parole[i:i + 4]))
        return struct.pack(f"<{len(uscita)}I", *uscita)

    def cifra_ecb(self, dati: bytes) -> bytes:
        return self._ecb(dati, True)

    def decifra_ecb(self, dati: bytes) -> bytes:
        return self._ecb(dati, False)


# --------------------------------------------------------------------------- AES e Camellia (cryptography)

class _BloccoCryptography:
    """Un cifrario a blocchi di `cryptography` in ECB (AES o Camellia)."""
    dim_blocco = 16

    def __init__(self, nome: str, chiave: bytes):
        if len(chiave) not in (16, 24, 32):
            raise ErroreCifrario(f"chiave {nome} di {len(chiave)} byte non valida (ammessi 16, 24, 32)")
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            if nome == "aes":
                algo = algorithms.AES
            else:
                try:           # dalle versioni recenti di cryptography Camellia sta in "decrepit"
                    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia as algo
                except ImportError:
                    algo = algorithms.Camellia
            self._e = Cipher(algo(chiave), modes.ECB())
            self._e.encryptor()
        except ImportError as e:
            raise ErroreCifrario("la libreria Python cryptography non è disponibile") from e
        except UnsupportedAlgorithm:
            raise ErroreCifrario(f"{nome} non è disponibile nella libreria crittografica installata") from None

    def cifra_ecb(self, dati: bytes) -> bytes:
        return self._e.encryptor().update(dati)

    def decifra_ecb(self, dati: bytes) -> bytes:
        return self._e.decryptor().update(dati)


def crea_blocco(nome: str, chiave: bytes):
    """Il cifrario a blocchi `nome` (aes, serpent, twofish, camellia) con la chiave data."""
    if nome == "serpent":
        return Serpent(chiave)
    if nome == "twofish":
        return Twofish(chiave)
    if nome in ("aes", "camellia"):
        return _BloccoCryptography(nome, chiave)
    raise ErroreCifrario(f"cifrario {nome!r} non supportato")


# --------------------------------------------------------------------------- XTS, CBC e specifica dm-crypt

def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def sequenza_tweak(t0: bytes, n_blocchi: int) -> bytes:
    """I tweak XTS di `n_blocchi` blocchi consecutivi di un settore: T, T*alfa, T*alfa^2 ... in GF(2^128)
    (polinomio x^128 + x^7 + x^2 + x + 1, rappresentazione little-endian di IEEE 1619)."""
    t = int.from_bytes(t0, "little")
    uscita = []
    for _ in range(n_blocchi):
        uscita.append(t.to_bytes(16, "little"))
        t = ((t << 1) & ((1 << 128) - 1)) ^ (0x87 if t >> 127 else 0)
    return b"".join(uscita)


class CifrarioSettori:
    """Decifra settori con un cifrario dm-crypt `cifrario-modo-iv`: AES, Serpent, Twofish o Camellia con xts-plain64,
    cbc-plain64 o cbc-essiv:sha256 (XTS solo con plain64). Il numero di settore dell'IV è in unità da 512 byte."""

    def __init__(self, specifica, chiave: bytes):
        if not isinstance(specifica, str):
            raise ErroreCifrario("cifrario mancante nell'intestazione")
        self.specifica = specifica
        parti = specifica.split("-", 2)
        if len(parti) != 3 or parti[0] not in CIFRARI_ANNUNCIATI or (parti[1], parti[2]) not in (
                ("xts", "plain64"), ("cbc", "plain64"), ("cbc", "essiv:sha256")):
            raise ErroreCifrario(f"cifrario {specifica!r} non supportato ({_MSG_AMMESSI}): aprire il volume con "
                                 f"`cryptsetup open --readonly` in un Linux isolato")
        self.nome, self.modo, iv = parti
        self.chiave = chiave
        self.essiv = None
        if self.modo == "xts":
            if len(chiave) not in (32, 64):
                raise ErroreCifrario(f"chiave di {len(chiave)} byte non valida per {specifica}")
            m = len(chiave) // 2
            self._dati = crea_blocco(self.nome, chiave[:m])
            self._tweak = crea_blocco(self.nome, chiave[m:])
        else:
            if len(chiave) not in (16, 24, 32):
                raise ErroreCifrario(f"chiave di {len(chiave)} byte non valida per {specifica}")
            self._dati = crea_blocco(self.nome, chiave)
            if iv != "plain64":
                self.essiv = crea_blocco(self.nome, hashlib.sha256(chiave).digest())
        self._nativo_aes = self.nome == "aes"
        if self._nativo_aes:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            self._Cipher, self._algo, self._modes = Cipher, algorithms, modes

    @property
    def lento(self) -> float | None:
        """MB/s indicativi se il cifrario è in Python puro, altrimenti None."""
        return CIFRARI_LENTI.get(self.nome)

    def iv(self, numero: int) -> bytes:
        """L'IV a 16 byte del settore `numero` (in unità da 512 byte), come lo genera dm-crypt: plain64 o ESSIV."""
        v = struct.pack("<Q", numero) + bytes(8)
        return self.essiv.cifra_ecb(v) if self.essiv else v

    def decifra(self, dati: bytes, settore0: int, dim_settore: int) -> bytes:
        if self._nativo_aes:
            return self._decifra_aes(dati, settore0, dim_settore)
        passo = dim_settore // 512
        n = len(dati) // dim_settore
        numeri = b"".join(struct.pack("<Q", settore0 + i * passo) + bytes(8) for i in range(n))
        if self.modo == "xts":
            t0 = self._tweak.cifra_ecb(numeri)
            tweak = b"".join(sequenza_tweak(t0[i * 16:(i + 1) * 16], dim_settore // 16) for i in range(n))
            return _xor(self._dati.decifra_ecb(_xor(dati[:n * dim_settore], tweak)), tweak)
        ivs = self.essiv.cifra_ecb(numeri) if self.essiv else numeri
        chiaro = self._dati.decifra_ecb(dati[:n * dim_settore])
        precedenti = b"".join(ivs[i * 16:(i + 1) * 16] + dati[i * dim_settore:(i + 1) * dim_settore - 16] for i in range(n))
        return _xor(chiaro, precedenti)

    def _decifra_aes(self, dati: bytes, settore0: int, dim_settore: int) -> bytes:
        passo = dim_settore // 512
        n = len(dati) // dim_settore
        numeri = [struct.pack("<Q", settore0 + i * passo) + bytes(8) for i in range(n)]
        ivs = numeri
        if self.essiv:     # IV = AES(sha256(chiave), numero di settore): una sola chiamata ECB per tutto il blocco
            cifrati = self.essiv.cifra_ecb(b"".join(numeri))
            ivs = [cifrati[i * 16:(i + 1) * 16] for i in range(n)]
        uscita = []
        for i in range(n):
            modo = self._modes.XTS(ivs[i]) if self.modo == "xts" else self._modes.CBC(ivs[i])
            d = self._Cipher(self._algo.AES(self.chiave), modo).decryptor()
            uscita.append(d.update(dati[i * dim_settore:(i + 1) * dim_settore]) + d.finalize())
        return b"".join(uscita)


def misura(nome: str, megabyte: float = 0.25) -> float:
    """MB/s di decifratura XTS (settori da 512 byte) per il cifrario `nome`: serve alle prove e agli avvisi."""
    import time
    c = CifrarioSettori(f"{nome}-xts-plain64", bytes(range(64)))
    dati = bytes(range(256)) * int(megabyte * 4096)
    t = time.perf_counter()
    c.decifra(dati, 0, 512)
    return len(dati) / (1 << 20) / (time.perf_counter() - t)
