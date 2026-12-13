# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "cryptography",
# ]
# ///
"""Prove di `cifrari.py` (Serpent e Twofish in Python puro, Camellia, XTS e CBC/ESSIV costruiti sopra il blocco).

    uv run plugins/forense/lib/prove/prova_cifrari.py
    uv run --with coverage coverage run --include='*/lib/cifrari.py' plugins/forense/lib/prove/prova_cifrari.py

Che cosa si controlla e con quali riferimenti:
- vettori UFFICIALI: Twofish (test degli autori, `ecb_ival`: chiave nulla da 128 bit e le chiavi 0123456789ABCDEF... da
  192 e 256 bit) e Serpent (NESSIE/AES-submission: chiave 000102..., chiave 80 in coda), gli stessi che il kernel Linux
  usa in `crypto/testmgr.h`; più il primo vettore XTS di Twofish dello stesso file;
- vettori generati dal kernel Linux 6.8 (AF_ALG, `ecb/xts/cbc` di serpent, twofish, camellia) con chiavi e testi
  deterministici (K(n)[i] = (7i+3) mod 256, P(n)[i] = (13i+5) mod 256, IV = settore 7): ECB per tutte le lunghezze di
  chiave e SHA-256 del settore da 512 byte cifrato in XTS e in CBC;
- implementazioni di riferimento "da manuale" (rif_cifrari.py), volutamente diverse, confrontate su dati casuali;
- XTS/CBC/ESSIV, settori da 512 e 4096, blocchi grandi e piccoli, tutti gli errori.
"""
import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

LIB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LIB))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cifrari as C            # noqa: E402
import rif_cifrari as R        # noqa: E402


def K(n):
    return bytes((i * 7 + 3) % 256 for i in range(n))


def P(n):
    return bytes((i * 13 + 5) % 256 for i in range(n))


H = bytes.fromhex
VETTORI_TWOFISH = [        # (chiave, testo in chiaro, cifrato): test ufficiali degli autori
    (bytes(16), bytes(16), H("9f589f5cf6122c32b6bfec2f2ae8c35a")),
    (H("0123456789abcdeffedcba98765432100011223344556677"), bytes(16), H("cfd1d2e5a9be9cdf501f13b892bd2248")),
    (H("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"), bytes(16), H("37527be0052334b89f0cfccae87cfa20")),
]
VETTORI_SERPENT = [        # NESSIE / sottomissione AES, formato bitslice little-endian come il kernel
    (bytes(range(16)), bytes(range(16)), H("4c7d8a328072a22c823e4a1f3acda16d")),
    (bytes(range(32)), bytes(range(16)), H("de269ff833e432b85b2e88d2701ce75c")),
    (bytes(15) + b"\x80", bytes(16), H("ddd26b98a5ffd82c05345a9dadbfaf49")),
]
KERNEL_ECB = {      # ECB generato dal kernel Linux: (cifrario, lunghezza chiave) -> cifrato di P(32)
    ("serpent", 16): "604dd55045bf5c1cd235defddfc0f7fd38d5f9ea5b38eb06f9cbe3a3819cb35e",
    ("serpent", 24): "e86f8308b0352e9f09a7a8f3ed4ad902636b74bd11cebdc9d84dcc26dda1abb3",
    ("serpent", 32): "a37da8704a4aa1aedba824ff5dc388218a56705bc2cd81ffd4b4ffe9f1ed4a46",
    ("twofish", 16): "695a2d03577e31fb61cd9d6aa102b90892377b643b7a9db5d2f2b032ad4b552d",
    ("twofish", 24): "740efb89f96d38050ad930fe571df6f47b00ad3da71a4795c29b3b1b9f18ae20",
    ("twofish", 32): "90883d32930ed1d8d960ada0e18a58d5df9518c64b236e0e9a5a00ef794a0a5a",
}
KERNEL_XTS_SHA = {"serpent": "fd0769bf4a44a73645856a7d81fcec07ef85a3190f0acf099f08cd17730bf9e0",
                  "twofish": "8187167b4c423a20ec798d1c301c4d1f1b39d20f4c4192bfcaea58d237a0c601",
                  "camellia": "c1e7e9c68c881503568ac005244486dfba0499b9385f68cf144bb5b7d98e46b5"}
KERNEL_CBC_SHA = {"serpent": "5bb746928458cff2360c2d6565b079bbcbd87a08681e70cd987669e2da976a7b",
                  "twofish": "644c5dc08766aef0c55cbceb20f0fcc9203070ac0ad0e409436e57919618dd8d",
                  "camellia": "b6e138f9f0fc9ce715030654905ffd5f3a2f5b4dd09b913ae45ebb0f8e7872ad"}


class RifCamellia:
    """Camellia a blocco singolo con cryptography, per costruire XTS/CBC di riferimento."""
    def __init__(self, chiave):
        self.b = C.crea_blocco("camellia", chiave)

    def cifra(self, x):
        return self.b.cifra_ecb(x)

    def decifra(self, x):
        return self.b.decifra_ecb(x)


RIF = {"serpent": R.SerpentRif, "twofish": R.TwofishRif, "camellia": RifCamellia}


class ProvaBlocchi(unittest.TestCase):
    def test_vettori_ufficiali(self):
        for classe, vettori in ((C.Twofish, VETTORI_TWOFISH), (C.Serpent, VETTORI_SERPENT)):
            for chiave, chiaro, cifrato in vettori:
                with self.subTest(classe.__name__, chiave=len(chiave)):
                    c = classe(chiave)
                    self.assertEqual(c.cifra_ecb(chiaro), cifrato)
                    self.assertEqual(c.decifra_ecb(cifrato), chiaro)

    def test_vettori_del_kernel_ecb(self):
        for (nome, kl), atteso in KERNEL_ECB.items():
            with self.subTest(cifrario=nome, chiave=kl):
                c = C.crea_blocco(nome, K(kl))
                self.assertEqual(c.cifra_ecb(P(32)).hex(), atteso)
                self.assertEqual(c.decifra_ecb(H(atteso)), P(32))

    def test_riferimenti_da_manuale_coincidono(self):
        for nome in ("serpent", "twofish"):
            for kl in (16, 24, 32):
                chiave, dati = os.urandom(kl), os.urandom(16 * 5)
                rif = RIF[nome](chiave)
                atteso = b"".join(rif.cifra(dati[i:i + 16]) for i in range(0, len(dati), 16))
                c = C.crea_blocco(nome, chiave)
                self.assertEqual(c.cifra_ecb(dati), atteso)
                self.assertEqual(c.decifra_ecb(atteso), dati)
                self.assertEqual(b"".join(rif.decifra(atteso[i:i + 16]) for i in range(0, len(atteso), 16)), dati)

    def test_serpent_a_giri_piccoli_e_cache_delle_maschere(self):
        chiave = os.urandom(32)
        s = C.Serpent(chiave)
        rif = R.SerpentRif(chiave)
        s.BLOCCHI_PER_GIRO = 3                                   # 8 blocchi = 3 + 3 + 2
        dati = os.urandom(16 * 8)
        atteso = b"".join(rif.cifra(dati[i:i + 16]) for i in range(0, len(dati), 16))
        self.assertEqual(s.cifra_ecb(dati), atteso)
        s.BLOCCHI_PER_GIRO = 2048
        for n in (1, 2, 3, 4, 5, 6, 7):                          # più di 4 larghezze diverse: la cache si svuota
            self.assertEqual(s.decifra_ecb(s.cifra_ecb(dati[:16 * n])), dati[:16 * n])
        self.assertEqual(s.cifra_ecb(b""), b"")

    def test_errori_dei_blocchi(self):
        for nome in ("serpent", "twofish", "aes", "camellia"):
            for kl in (0, 15, 20, 33):
                with self.assertRaisesRegex(C.ErroreCifrario, "non valida"):
                    C.crea_blocco(nome, bytes(kl))
        for nome in ("serpent", "twofish"):
            with self.assertRaisesRegex(C.ErroreCifrario, "multipli di 16"):
                C.crea_blocco(nome, bytes(16)).cifra_ecb(bytes(17))
        with self.assertRaisesRegex(C.ErroreCifrario, "non supportato"):
            C.crea_blocco("blowfish", bytes(16))

    def test_serpent_solo_little_endian(self):
        with mock.patch.object(sys, "byteorder", "big"):
            with self.assertRaisesRegex(C.ErroreCifrario, "little-endian"):
                C.Serpent(bytes(16))

    def test_cryptography_assente_o_senza_algoritmo(self):
        with mock.patch.dict(sys.modules, {"cryptography.hazmat.primitives.ciphers": None}):
            with self.assertRaisesRegex(C.ErroreCifrario, "cryptography non è disponibile"):
                C.crea_blocco("aes", bytes(16))
        from cryptography.exceptions import UnsupportedAlgorithm
        import cryptography.hazmat.primitives.ciphers as cifrari_c
        with mock.patch.object(cifrari_c, "Cipher", side_effect=UnsupportedAlgorithm("no")):
            with self.assertRaisesRegex(C.ErroreCifrario, "non è disponibile nella libreria"):
                C.crea_blocco("camellia", bytes(16))

    def test_camellia_ripiego_sulla_posizione_vecchia(self):
        from cryptography.hazmat.primitives.ciphers import algorithms
        if not hasattr(algorithms, "Camellia"):
            self.skipTest("cryptography senza Camellia nella posizione storica")
        atteso = C.crea_blocco("camellia", bytes(16)).cifra_ecb(bytes(16))
        with mock.patch.dict(sys.modules, {"cryptography.hazmat.decrepit.ciphers.algorithms": None}):
            self.assertEqual(C.crea_blocco("camellia", bytes(16)).cifra_ecb(bytes(16)), atteso)

    def test_vettore_ufficiale_camellia_rfc3713(self):
        c = C.crea_blocco("camellia", H("0123456789abcdeffedcba9876543210"))
        self.assertEqual(c.cifra_ecb(H("0123456789abcdeffedcba9876543210")), H("67673138549669730857065648eabe43"))


class ProvaModi(unittest.TestCase):
    def test_tweak_xts_ieee1619(self):
        t = C.sequenza_tweak(bytes(15) + b"\x80", 3)             # 2^127 * alfa = 0x87
        self.assertEqual(t[:16], bytes(15) + b"\x80")
        self.assertEqual(t[16:32], b"\x87" + bytes(15))
        self.assertEqual(t[32:48], b"\x0e\x01" + bytes(14))

    def test_xts_vettore_twofish_del_kernel(self):
        c = C.CifrarioSettori("twofish-xts-plain64", bytes(32))
        cifrato = H("4bc9444a11a3efac3074e44452779743a760b2452ef900909faafd896e9d4ae0")
        self.assertEqual(R.xts(R.TwofishRif, bytes(32), bytes(32), 0, 32), cifrato)       # il riferimento coincide
        self.assertEqual(c.decifra(cifrato, 0, 32), bytes(32))      # un "settore" da 32 byte: due blocchi

    def test_xts_e_cbc_contro_il_kernel(self):
        for nome in ("serpent", "twofish", "camellia"):
            with self.subTest(nome):
                chiaro = P(512)
                cifrato_xts = R.xts(RIF[nome], K(64), chiaro, 7, 512)
                self.assertEqual(hashlib.sha256(cifrato_xts).hexdigest(), KERNEL_XTS_SHA[nome])
                self.assertEqual(C.CifrarioSettori(f"{nome}-xts-plain64", K(64)).decifra(cifrato_xts, 7, 512), chiaro)
                cifrato_cbc = R.cbc(RIF[nome], K(32), chiaro, 7, 512)
                self.assertEqual(hashlib.sha256(cifrato_cbc).hexdigest(), KERNEL_CBC_SHA[nome])
                self.assertEqual(C.CifrarioSettori(f"{nome}-cbc-plain64", K(32)).decifra(cifrato_cbc, 7, 512), chiaro)

    def test_tutti_i_modi_contro_i_riferimenti(self):
        for nome in ("serpent", "twofish", "camellia", "aes"):
            rif = RIF.get(nome) or _RifAes
            for ds in (512, 4096):
                for specifica, kl in ((f"{nome}-xts-plain64", 64), (f"{nome}-xts-plain64", 32),
                                      (f"{nome}-cbc-plain64", 32), (f"{nome}-cbc-plain64", 16),
                                      (f"{nome}-cbc-essiv:sha256", 32), (f"{nome}-cbc-essiv:sha256", 24)):
                    with self.subTest(spec=specifica, kl=kl, ds=ds):
                        chiave = os.urandom(kl)
                        chiaro = os.urandom(ds * 2)
                        s0 = 1000003
                        if "xts" in specifica:
                            cifrato = R.xts(rif, chiave, chiaro, s0, ds)
                        else:
                            cifrato = R.cbc(rif, chiave, chiaro, s0, ds, essiv="essiv" in specifica)
                        c = C.CifrarioSettori(specifica, chiave)
                        self.assertEqual(c.decifra(cifrato, s0, ds), chiaro)

    def test_iv_e_velocita(self):
        c = C.CifrarioSettori("serpent-cbc-essiv:sha256", K(32))
        self.assertEqual(c.iv(5), R.SerpentRif(hashlib.sha256(K(32)).digest()).cifra(struct.pack("<QQ", 5, 0)))
        self.assertEqual(C.CifrarioSettori("twofish-xts-plain64", K(64)).iv(9), struct.pack("<QQ", 9, 0))
        self.assertEqual(C.CifrarioSettori("serpent-xts-plain64", K(64)).lento, C.CIFRARI_LENTI["serpent"])
        self.assertIsNone(C.CifrarioSettori("aes-xts-plain64", K(64)).lento)
        self.assertIsNone(C.CifrarioSettori("camellia-xts-plain64", K(64)).lento)

    def test_errori_della_specifica(self):
        for spec in ("blowfish-xts-plain64", "aes-xts-essiv:sha256", "serpent-lrw-plain64", "aes", "twofish-xts", "aes-cbc-plain"):
            with self.assertRaisesRegex(C.ErroreCifrario, "non supportato"):
                C.CifrarioSettori(spec, bytes(64))
        for spec in (None, 12):
            with self.assertRaisesRegex(C.ErroreCifrario, "mancante"):
                C.CifrarioSettori(spec, bytes(64))
        with self.assertRaisesRegex(C.ErroreCifrario, "chiave di 48 byte"):
            C.CifrarioSettori("serpent-xts-plain64", bytes(48))
        with self.assertRaisesRegex(C.ErroreCifrario, "chiave di 20 byte"):
            C.CifrarioSettori("twofish-cbc-plain64", bytes(20))

    def test_misura_velocita(self):
        for nome in ("serpent", "twofish", "camellia", "aes"):
            self.assertGreater(C.misura(nome, 0.03), 0.05)


class _RifAes:
    def __init__(self, chiave):
        self.b = C.crea_blocco("aes", chiave)

    def cifra(self, x):
        return self.b.cifra_ecb(x)

    def decifra(self, x):
        return self.b.decifra_ecb(x)


if __name__ == "__main__":
    unittest.main(verbosity=1)
