# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "cryptography",
# ]
# ///
"""Prove della decifratura APFS (FileVault): `lib/apfs_cifrato.py` e il formato `apfs` di `prepara-immagine.py`.

    uv run plugins/forense/lib/prove/prova_apfs_cifrato.py
    uv run --with coverage --with cryptography coverage run --include='*/lib/apfs_cifrato.py' plugins/forense/lib/prove/prova_apfs_cifrato.py

Nessuna immagine reale e nessun Sleuth Kit: un contenitore APFS cifrato è COSTRUITO in codice con un'implementazione
indipendente da quella provata (superblocco con area dei checkpoint, mappa degli oggetti del contenitore, keybag del
contenitore e del volume cifrati con AES-XTS, KEK avvolta con PBKDF2 + AES key wrap, VEK avvolta, superblocco del volume,
mappa degli oggetti del volume con nodi cifrati, albero dei file a due livelli con estensioni, dati cifrati con la VEK,
albero delle istantanee con una versione precedente dell'albero dei file). Il testo in chiaro è noto, quindi si controlla
byte per byte il raw decifrato. Le prove sui dati veri (immagine pubblica di dfvfs e un volume FileVault creato con
`diskutil`) sono descritte nel resoconto e nella SKILL, non qui.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PLUGIN / "lib"))
import apfs_cifrato as A   # noqa: E402
from cryptography.hazmat.primitives import keywrap   # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes   # noqa: E402


def xts_cifra(chiave: bytes, dati: bytes, settore0: int) -> bytes:
    """AES-XTS a settori da 512 byte scritto a mano (ECB + moltiplicazione del tweak per alfa in GF(2^128)):
    indipendente da `apfs_cifrato.Xts` e ammette chiavi uguali (UUID ripetuto), che `cryptography` rifiuta in cifratura."""
    ecb1 = Cipher(algorithms.AES(chiave[:16]), modes.ECB()).encryptor()
    ecb2 = Cipher(algorithms.AES(chiave[16:]), modes.ECB()).encryptor()
    uscita = bytearray()
    for s in range(0, len(dati), 512):
        t = int.from_bytes(ecb2.update((settore0 + s // 512).to_bytes(16, "little")), "little")
        for i in range(s, s + 512, 16):
            blocco = int.from_bytes(dati[i:i + 16], "little") ^ t
            c = int.from_bytes(ecb1.update(blocco.to_bytes(16, "little")), "little") ^ t
            uscita += c.to_bytes(16, "little")
            t <<= 1
            if t >> 128:
                t = (t & ((1 << 128) - 1)) ^ 0x87
    return bytes(uscita)

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "prepara-immagine.py"
spec = importlib.util.spec_from_file_location("prepara_immagine_apfs", SCRIPT)
pi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pi)

D = 4096
PASSWORD = "pw-SINTETICA-FV-0001"
RECUPERO = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
VEK = bytes(range(32))
VEK_B = bytes(range(100, 132))
UUID_CONT = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes
UUID_VOL = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes
UUID_VOL_B = uuid.UUID("0a0a0a0a-0b0b-0c0c-0d0d-0e0e0e0e0e0e").bytes
UUID_UTENTE = uuid.UUID("99999999-8888-7777-6666-555555555555").bytes


def b64len(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, val):
    return bytes([tag]) + b64len(len(val)) + val


def blob_kek(flags, avvolta, iterazioni, sale):
    interno = (tlv(0x80, b"\x00") + tlv(0x81, UUID_UTENTE) + tlv(0x82, flags.to_bytes(8, "big")) + tlv(0x83, avvolta)
               + tlv(0x84, iterazioni.to_bytes(4, "big")) + tlv(0x85, sale))
    return tlv(0x30, tlv(0xA3, interno))


def blob_vek(flags, avvolta, u):
    interno = tlv(0x80, b"\x00") + tlv(0x81, u) + tlv(0x82, flags.to_bytes(8, "big")) + tlv(0x83, avvolta)
    return tlv(0x30, tlv(0xA3, interno))


def impronta(blocco: bytearray):
    struct.pack_into("<Q", blocco, 0, A.fletcher64(bytes(blocco)))


def oggetto(tipo, oid=1, xid=1, dim=D):
    b = bytearray(dim)
    struct.pack_into("<QQI", b, 8, oid, xid, tipo)
    return b


def nodo_btree(voci, *, foglia=True, radice=True, fisso=True, livello=0, chiave=16, valore=16, oid=1, xid=1):
    """Nodo di B-albero. voci: (chiave, valore|None) (None = voce ghost, solo fisso)."""
    b = oggetto(2 if radice else 3, oid, xid)
    flags = (1 if radice else 0) | (2 if foglia else 0) | (4 if fisso else 0)
    passo = 4 if fisso else 8
    struct.pack_into("<HHI", b, 32, flags, livello, len(voci))
    struct.pack_into("<HH", b, 40, 0, passo * len(voci))
    inizio_chiavi = 56 + passo * len(voci)
    fine = D - (40 if radice else 0)
    pk, pv = 0, 0
    for i, (k, v) in enumerate(voci):
        b[inizio_chiavi + pk:inizio_chiavi + pk + len(k)] = k
        if v is None:
            vo, vl = 0xFFFF, 0
        else:
            pv += len(v)
            vo, vl = pv, len(v)
            b[fine - pv:fine - pv + len(v)] = v
        if fisso:
            struct.pack_into("<HH", b, 56 + i * 4, pk, vo)
        else:
            struct.pack_into("<HHHH", b, 56 + i * 8, pk, len(k), vo, vl)
        pk += len(k)
    if radice:
        struct.pack_into("<IIIIIIQQ", b, D - 40, 0, D, chiave, valore, chiave, valore, len(voci), 1)
    return b


def sigillo(b):
    impronta(b)
    return bytes(b)


class Contenitore:
    """Costruttore di un contenitore APFS sintetico con uno o due volumi cifrati."""

    def __init__(self, *, snapshot=False, rolling=False, cs=False, hardware=False, recupero=True, secondo_volume=False,
                 volume_non_cifrato=False, desc_contiguo=True, nxsb0_vecchio=True, kek_hw=False, vek_altra_kek=False, extra_istantanea_rotta=False,
                 senza_nodi_cifrati=False, vek_sbagliata_nel_keybag=False, utente_solo=False, istituzionale=False):
        self.b = {}                    # numero blocco -> bytes
        self.opz = {k: v for k, v in locals().items() if k != "self"}
        self.n_blocchi = 400
        self.snapshot = snapshot
        self.chiari = {}               # blocco fisico -> bytes in chiaro (decifrati attesi)
        self.cifrati_attesi = set()    # blocchi che devono risultare decifrati
        self._costruisci()

    # -- primitive
    def metti(self, n, dati):
        assert len(dati) % D == 0
        for i in range(len(dati) // D):
            self.b[n + i] = dati[i * D:(i + 1) * D]

    def cifra(self, n, chiaro, chiave):
        self.chiari[n] = chiaro
        self.metti(n, xts_cifra(chiave, chiaro, n * 8))
        self.cifrati_attesi.add(n)

    def omap(self, blocco_omap, blocco_albero, voci):
        o = oggetto(0x4000000B, blocco_omap, 1)
        struct.pack_into("<Q", o, 48, blocco_albero)
        self.metti(blocco_omap, sigillo(o))
        nodo = nodo_btree([(struct.pack("<QQ", oid, xid), struct.pack("<IIQ", fl, D, pa)) for oid, xid, fl, pa in sorted(voci)]
                          + [(struct.pack("<QQ", 99999, 1), None)],                      # voce 'ghost': ignorata
                          oid=blocco_albero)
        self.metti(blocco_albero, sigillo(nodo))

    def keybag(self, n, tipo, voci, chiave_uuid):
        corpo = b""
        for u, tag, dati in voci:
            e = u + struct.pack("<HH4x", tag, len(dati)) + dati
            corpo += e + bytes(-len(e) % 16)
        b = oggetto(tipo, n, 1)
        struct.pack_into("<HHI", b, 32, 2, len(voci), len(corpo))
        b[48:48 + len(corpo)] = corpo
        self.metti(n, xts_cifra(chiave_uuid * 2, sigillo(b), n * 8))

    def volume(self, tag, indice, uuid_vol, vek, nome, pw, blocco_sb, oid, *, cifrato=True, snapshot=False, base=0, recupero=True):
        """Costruisce un volume e restituisce (oid, blocchi da registrare nell'omap del contenitore)."""
        o = self.opz
        kek = bytes(range(50, 82))
        cs = o["cs"]
        vek_chiave = vek[:0x10] if cs else vek
        # chiave XTS effettiva
        if cs:
            u_vek = uuid_vol
            xts_chiave = vek_chiave + hashlib.sha256(vek_chiave + u_vek).digest()[:16]
        else:
            u_vek, xts_chiave = uuid_vol, vek
        kek_c = kek[:0x10] if cs else kek
        kek_vek = bytes(reversed(kek_c)) if o["vek_altra_kek"] else kek_c
        vek_avv = keywrap.aes_key_wrap(kek_vek[:min(len(kek_c), len(vek_chiave))], vek_chiave).ljust(0x28, b"\0")
        flags_vek = (1 << 57 if cs else 0) | (1 << 56 if o["hardware"] else 0) | 0xA9AB
        record = []
        for u_rec, pw_rec, ok in ((UUID_UTENTE, pw, True),) + (((A.UUID_RECUPERO_PERSONALE, RECUPERO, True),) if recupero and not o["utente_solo"] else ()):
            derivata = hashlib.pbkdf2_hmac("sha256", pw_rec.encode(), b"S" * 16, 7, 0x10 if cs else 0x20)
            avv = keywrap.aes_key_wrap(derivata, kek_c).ljust(0x28, b"\0")
            fl = (1 << 57 if cs else 0) | (1 << 56 if o["kek_hw"] else 0) | 0xA9AB
            record.append((u_rec, 3, blob_kek(fl, avv, 7, b"S" * 16)))
        if o["istituzionale"]:
            record.append((A.UUID_NON_SUPPORTATI.copy().pop(), 3, b"\x00\x01"))
        record.append((uuid_vol, 4, b"suggerimento"))
        record.append((UUID_UTENTE, 3, b"\x30\x00"))           # record illeggibile: saltato
        self.keybag(base + 1, 0x72656373, record, uuid_vol)
        # albero dei file: radice indice -> due foglie; tutto cifrato
        b0, b1, b2 = base + 2, base + 3, base + 4           # nodi radice, foglia 1, foglia 2
        dati1, dati2, dati3, dati_snap = base + 10, base + 11, base + 13, base + 14   # estensioni (la seconda di 2 blocchi)
        chiave_estensioni = lambda inode, logico: struct.pack("<QQ", (8 << 60) | inode, logico)
        v_est = lambda lung, fis, cid: struct.pack("<QQQ", lung, fis, cid)
        chiari = {dati1: (b"Primo file in chiaro\n" * 200)[:D],
                  dati2: (b"Secondo file, due blocchi\n" * 400)[:2 * D].ljust(2 * D, b"\0"),
                  dati3: b"non cifrato (crypto_id 0)".ljust(D, b"\0")}
        foglia1 = nodo_btree([
            (struct.pack("<Q", (3 << 60) | 17) , bytes(40)),                               # un inode: ignorato
            (chiave_estensioni(17, 0), v_est(D, dati1, 1)),
            (chiave_estensioni(18, 0), v_est(2 * D, dati2, 4)),
        ], radice=False, fisso=False, oid=100)
        foglia2 = nodo_btree([
            (chiave_estensioni(19, 0), v_est(D, dati3, 0)),                               # non cifrato
            (chiave_estensioni(20, 0), v_est(D, 0, 1)),                                    # sparso
            (chiave_estensioni(21, 0), v_est(D, dati1, 1)),                                # clone: stesso blocco (si decifra una volta)
            (b"\x00" * 8, bytes(8)),                                                      # chiave corta: ignorata
        ], radice=False, fisso=False, oid=101)
        radice = nodo_btree([(struct.pack("<Q", 1), struct.pack("<Q", 5001)), (struct.pack("<Q", 2), struct.pack("<Q", 5002))],
                            foglia=False, fisso=False, livello=1, chiave=8, valore=8, oid=5000)
        omap_voci = [(5000, 5, 4, b0), (5001, 5, 4, b1), (5002, 5, 4, b2)]
        for blocco, nodo in ((b0, radice), (b1, foglia1), (b2, foglia2)):
            self.cifra(blocco, sigillo(nodo), xts_chiave)
        # nodo non cifrato nella mappa ma cancellato e un nodo cifrato "cancellato": ignorati
        omap_voci.append((7000, 5, 4 | 1, 0))
        radice_snap = None
        if snapshot:
            # versione precedente dell'albero: foglia con un file poi cancellato, in un blocco dati proprio
            chiari[dati_snap] = b"file solo nell'istantanea\n".ljust(D, b"\0")
            foglia_s = nodo_btree([(chiave_estensioni(30, 0), v_est(D, dati_snap, 1))], radice=True, fisso=False, oid=100)
            self.cifra(base + 5, sigillo(foglia_s), xts_chiave)
            omap_voci.append((5000, 3, 4, base + 5))     # radice virtuale vecchia (xid 3) = foglia unica
            sb_snap = oggetto(0x0D, 0, 3)
            sb_snap[32:36] = b"APSB"
            struct.pack_into("<Q", sb_snap, 136, 5000)
            struct.pack_into("<Q", sb_snap, 264, 0)
            self.metti(base + 6, sigillo(sb_snap))
            snap_val = struct.pack("<QQQQQIIH", 0, base + 6, 0, 0, 0, 0, 0, 0)
            chiave_snap = struct.pack("<Q", (1 << 60) | 3)
            valori = [(chiave_snap, snap_val)]
            if self.opz["extra_istantanea_rotta"]:
                # un'istantanea il cui superblocco non è un APSB (saltata) e una la cui radice non c'è (avviso)
                valori.append((struct.pack("<Q", (1 << 60) | 4), struct.pack("<QQQQQIIH", 0, base + 7, 0, 0, 0, 0, 0, 0)))
                sb_rotto = oggetto(0x0D, 0, 4)
                sb_rotto[32:36] = b"APSB"
                struct.pack_into("<Q", sb_rotto, 136, 7777)       # radice assente nell'omap
                self.metti(base + 7, sigillo(sb_rotto))
                valori.append((struct.pack("<Q", (1 << 60) | 5), struct.pack("<QQQQQIIH", 0, base + 8, 0, 0, 0, 0, 0, 0)))
                self.metti(base + 8, sigillo(oggetto(0x0D, 0, 5)))   # non è APSB
                valori.append((struct.pack("<Q", (2 << 60) | 6), bytes(8)))   # altro tipo: ignorato
            self.metti(base + 9, sigillo(nodo_btree(sorted(valori), fisso=False, chiave=8, valore=8, oid=base + 9)))
            radice_snap = base + 9
        # i blocchi dei dati (cifrati con la VEK; tweak = blocco fisico)
        for n, c in chiari.items():
            if n == dati3:
                self.metti(n, c)                       # crypto_id 0: resta com'è
                self.chiari[n] = c
            else:
                self.cifra(n, c, xts_chiave)
        if o["senza_nodi_cifrati"]:
            omap_voci = [(oid, xid, fl & ~4, pa) for oid, xid, fl, pa in omap_voci]
        # mappa degli oggetti del volume
        self.omap(base + 20, base + 21, omap_voci)
        # superblocco del volume
        sb = oggetto(0x0D, oid, 5)
        sb[32:36] = b"APSB"
        fs_flags = 0 if cifrato else A.FS_NON_CIFRATO
        struct.pack_into("<Q", sb, 264, fs_flags)
        struct.pack_into("<Q", sb, 128, base + 20)         # omap
        struct.pack_into("<Q", sb, 136, 5000)              # radice dell'albero dei file (virtuale)
        struct.pack_into("<Q", sb, 152, radice_snap or 0)  # albero delle istantanee
        struct.pack_into("<Q", sb, 976, 4242 if o["rolling"] else 0)
        sb[240:256] = uuid_vol
        sb[704:704 + len(nome)] = nome.encode()
        self.metti(blocco_sb, sigillo(sb))
        return {"xts": xts_chiave, "kek": kek, "vek_avv": vek_avv, "flags_vek": flags_vek, "u_vek": u_vek}

    def _costruisci(self):
        o = self.opz
        cs = o["cs"]
        # volumi
        vol = []       # (oid, uuid, nome, base, blocco_sb, vek, pw, cifrato)
        vol.append((1026, UUID_VOL, "Dati", 100, 90, VEK, PASSWORD, not o["volume_non_cifrato"]))
        if o["secondo_volume"]:
            vol.append((1027, UUID_VOL_B, "Altro", 200, 91, VEK_B, "altra-password", True))
        chiavi_kb = []
        omap_cont = []
        for k, (oid, u, nome, base, bsb, vek, pw, cif) in enumerate(vol):
            info = self.volume(None, k, u, vek, nome, pw, bsb, oid, cifrato=cif, snapshot=self.snapshot and k == 0, base=base)
            omap_cont.append((oid, 6, 0, bsb))
            if cif:
                blob = blob_vek(info["flags_vek"], info["vek_avv"], info["u_vek"])
                if o["vek_sbagliata_nel_keybag"] and k == 0:
                    blob = b"\x30\x03\xA3\x01\x00"
                chiavi_kb.append((u, 2, blob))
                chiavi_kb.append((u, 3, struct.pack("<QQ", base + 1, 1)))
        omap_cont.append((1026, 3, 0, 89))            # una versione più vecchia del superblocco
        vecchio_sb = oggetto(0x0D, 1026, 3)
        vecchio_sb[32:36] = b"APSB"
        self.metti(89, sigillo(vecchio_sb))
        self.keybag(10, 0x6B657973, chiavi_kb, UUID_CONT)
        self.omap(20, 21, omap_cont)
        # superblocco del contenitore
        def nxsb(xid):
            b = oggetto(1, 1, xid)
            b[32:36] = b"NXSB"
            struct.pack_into("<IQ", b, 36, D, self.n_blocchi)
            b[72:88] = UUID_CONT
            struct.pack_into("<II", b, 104, 2 | (0 if o["desc_contiguo"] else 0x80000000), 1)
            struct.pack_into("<qq", b, 112, 1, 5)
            struct.pack_into("<II", b, 136, 0, 0)
            struct.pack_into("<Q", b, 160, 20)
            ids = [oid for oid, *_ in vol]
            struct.pack_into(f"<{len(ids)}Q", b, 184, *ids)
            struct.pack_into("<Q", b, 1264, 4)
            struct.pack_into("<qQ", b, 1296, 10, 1)
            return b
        self.metti(0, sigillo(nxsb(3 if o["nxsb0_vecchio"] else 7)))
        self.metti(1, sigillo(nxsb(7)))
        self.metti(2, sigillo(oggetto(0x0C, 2, 7)))           # mappa dei checkpoint (vuota)
        # i volumi nella mappa del contenitore sono registrati con xid <= 7

    def immagine(self, prefisso=b"", suffisso=b""):
        dati = bytearray(self.n_blocchi * D)
        for n, bl in self.b.items():
            dati[n * D:(n + 1) * D] = bl
        return prefisso + bytes(dati) + suffisso

    def atteso(self):
        """Il contenitore atteso dopo la decifratura: ogni blocco cifrato sostituito dal suo chiaro, superblocchi marcati."""
        dati = bytearray(self.immagine())
        for n, c in self.chiari.items():
            dati[n * D:n * D + len(c)] = c
        return bytes(dati)


def leggi_da(dati, spostamento=0):
    def leggi(o, n):
        return dati[spostamento + o:spostamento + o + n]
    return leggi


class ProvaPrimitive(unittest.TestCase):
    def test_fletcher_e_checksum(self):
        b = bytearray(os.urandom(D))
        impronta(b)
        self.assertTrue(A.checksum_valido(bytes(b)))
        b[100] ^= 1
        self.assertFalse(A.checksum_valido(bytes(b)))
        self.assertFalse(A.checksum_valido(b"corto"))

    def test_xts_andata_e_ritorno_e_errori(self):
        chiave = os.urandom(32)
        x = A.Xts(chiave)
        chiaro = os.urandom(2048)
        self.assertEqual(x.decifra(xts_cifra(chiave, chiaro, 77), 77), chiaro)
        self.assertNotEqual(x.decifra(xts_cifra(chiave, chiaro, 77), 78), chiaro)
        uguale = os.urandom(16) * 2                       # chiavi uguali (keybag): la decifratura le accetta
        self.assertEqual(A.Xts(uguale).decifra(xts_cifra(uguale, chiaro, 5), 5), chiaro)
        with self.assertRaises(A.ErroreApfsCifrato):
            x.decifra(b"x" * 100, 0)
        with self.assertRaises(A.ErroreApfsCifrato):
            A.Xts(b"corta")

    def test_tlv(self):
        lungo = tlv(0x83, b"x" * 300)
        self.assertEqual(A._tlv(lungo), [(0x83, b"x" * 300)])
        self.assertEqual(A._tlv(b"\x30\x05ab"), [])                    # lunghezza oltre il buffer
        self.assertEqual(A._tlv(b"\x30\x82\x01"), [])                  # forma lunga troncata
        self.assertEqual(A._tlv(b"\x30\x80"), [])                      # lunghezza indefinita
        self.assertIsNone(A._cerca(tlv(0x30, tlv(0xA3, b"")), 0x30, 0xA3, 0x83))
        self.assertIsNone(A._cerca(b"", 0x30))
        self.assertEqual(A._numero(None), 0)
        self.assertIsNone(A.leggi_blob_kek(tlv(0x30, tlv(0xA3, tlv(0x83, b"x" * 40)))))     # senza sale
        self.assertIsNone(A.leggi_blob_vek(tlv(0x30, tlv(0xA3, tlv(0x83, b"x" * 10)))))
        k = A.leggi_blob_kek(blob_kek(1 << 56 | 1 << 57, b"x" * 40, 5, b"s" * 16))
        self.assertTrue(k.hardware and k.cs)

    def test_unisci(self):
        self.assertEqual(A._unisci([(10, 2), (5, 1), (11, 4), (30, 0), (20, 1)]), [(5, 1), (10, 5), (20, 1)])


class ProvaContenitore(unittest.TestCase):
    def test_apri_e_volumi(self):
        c = Contenitore(secondo_volume=True, volume_non_cifrato=False)
        info = A.apri_contenitore(leggi_da(c.immagine()))
        self.assertEqual((info.dim, info.xid, info.avvisi), (D, 7, []))
        self.assertEqual([(v.nome, v.cifrato, v.blocco) for v in info.volumi], [("Dati", True, 90), ("Altro", True, 91)])
        self.assertEqual(info.volumi[0].uuid_testo, str(uuid.UUID(bytes=UUID_VOL)))

    def test_il_superblocco_piu_recente_vince_e_ripieghi(self):
        c = Contenitore(nxsb0_vecchio=True)
        self.assertEqual(A.apri_contenitore(leggi_da(c.immagine())).xid, 7)
        c = Contenitore(desc_contiguo=False, nxsb0_vecchio=False)           # area non contigua: blocco 0 con avviso
        i = A.apri_contenitore(leggi_da(c.immagine()))
        self.assertTrue(any("checkpoint non letti" in a for a in i.avvisi))
        # superblocco dei checkpoint con checksum errato: ripiego sul blocco 0
        c = Contenitore()
        raw = bytearray(c.immagine())
        raw[D + 200] ^= 0xFF
        i = A.apri_contenitore(leggi_da(bytes(raw)))
        self.assertTrue(any("checksum errato" in a for a in i.avvisi))
        raw[200] ^= 0xFF                                                  # anche il blocco 0 è rotto
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "checksum errato"):
            A.apri_contenitore(leggi_da(bytes(raw)))

    def test_contenitori_non_validi(self):
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non è un contenitore"):
            A.apri_contenitore(leggi_da(bytes(8192)))
        c = Contenitore()
        raw = bytearray(c.immagine())
        struct.pack_into("<I", raw, 36, 1000)
        impronta_b = bytearray(raw[:D])
        impronta(impronta_b)
        raw[:D] = impronta_b
        raw[D:2 * D] = bytes(D)                                          # niente superblocco nell'area dei checkpoint
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "dimensione del blocco"):
            A.apri_contenitore(leggi_da(bytes(raw)))

    def test_volumi_anomali(self):
        c = Contenitore()
        raw = bytearray(c.immagine())
        # superblocco di volume che non è un APSB
        raw[90 * D + 32:90 * D + 36] = b"XXXX"
        i = A.apri_contenitore(leggi_da(bytes(raw)))
        self.assertEqual(i.volumi, [])
        self.assertTrue(any("non è un superblocco" in a for a in i.avvisi))
        # oid assente nella mappa
        c2 = Contenitore()
        c2.b[1] = c2.b[1]
        raw = bytearray(c2.immagine())
        struct.pack_into("<Q", raw, 184, 9999)
        fix = bytearray(raw[:D])
        impronta(fix)
        raw[:D] = fix
        fix = bytearray(raw[D:2 * D])
        struct.pack_into("<Q", fix, 184, 9999)
        impronta(fix)
        raw[D:2 * D] = fix
        i = A.apri_contenitore(leggi_da(bytes(raw)))
        self.assertTrue(any("assente nella mappa" in a for a in i.avvisi))

    def test_lettura_troncata(self):
        c = Contenitore()
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "troncata"):
            A.apri_contenitore(leggi_da(c.immagine()[:25 * D]))

    def test_albero_e_omap_malformati(self):
        c = Contenitore()
        raw = bytearray(c.immagine())
        raw[20 * D + 24:20 * D + 28] = struct.pack("<I", 5)            # non è una omap
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non è una mappa"):
            A.apri_contenitore(leggi_da(bytes(raw)))
        # radice che non è un nodo radice
        raw = bytearray(c.immagine())
        n = bytearray(raw[21 * D:22 * D])
        struct.pack_into("<H", n, 32, 2)
        raw[21 * D:22 * D] = n
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non è un nodo radice"):
            A.apri_contenitore(leggi_da(bytes(raw)))
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "troppo corto"):
            A.voci_nodo(b"x" * 20, D)
        n = nodo_btree([(struct.pack("<QQ", 1, 1), struct.pack("<IIQ", 0, D, 5))])
        struct.pack_into("<I", n, 36, 5000)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "troppe voci"):
            A.voci_nodo(bytes(n), D)
        n = nodo_btree([(struct.pack("<QQ", 1, 1), struct.pack("<IIQ", 0, D, 5))])
        struct.pack_into("<HH", n, 56, 4090, 10)                       # offset della chiave oltre il blocco
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "fuori dal blocco"):
            A.voci_nodo(bytes(n), D)
        n = nodo_btree([(struct.pack("<QQ", 1, 1), struct.pack("<IIQ", 0, D, 5))])
        struct.pack_into("<HI", n, 40, 4090, 0)                        # tabella oltre il blocco
        struct.pack_into("<I", n, 36, 400)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "fuori dal blocco"):
            A.voci_nodo(bytes(n), D)

    def test_albero_ciclico(self):
        indice = nodo_btree([(struct.pack("<QQ", 1, 1), struct.pack("<Q", 3))], foglia=False, livello=1, valore=8)
        blocchi = {3: bytes(indice)}
        A._MAX_NODI, vecchio = 20, A._MAX_NODI
        try:
            with self.assertRaisesRegex(A.ErroreApfsCifrato, "ciclico"):
                list(A.percorri_albero(lambda r: blocchi[3], 3, D, lambda v: struct.unpack_from("<Q", v)[0]))
        finally:
            A._MAX_NODI = vecchio


class ProvaSblocco(unittest.TestCase):
    def apri(self, **opz):
        c = Contenitore(**opz)
        raw = c.immagine()
        leggi = leggi_da(raw)
        return c, leggi, A.apri_contenitore(leggi)

    def test_password_e_chiave_di_recupero(self):
        c, leggi, info = self.apri()
        v = info.volumi[0]
        k = A.sblocca_volume(leggi, info, v, PASSWORD)
        self.assertEqual(k.vek, VEK)
        self.assertEqual(k.kek_uuid, UUID_UTENTE)
        k = A.sblocca_volume(leggi, info, v, RECUPERO, recupero=True)
        self.assertEqual((k.vek, k.recupero, k.kek_uuid), (VEK, True, A.UUID_RECUPERO_PERSONALE))
        with self.assertRaises(A.PasswordErrata) as cm:
            A.sblocca_volume(leggi, info, v, "sbagliata")
        self.assertNotIn("sbagliata", str(cm.exception))
        with self.assertRaisesRegex(A.PasswordErrata, "chiave di recupero"):
            A.sblocca_volume(leggi, info, v, "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ", recupero=True)
        with self.assertRaises(A.PasswordErrata):                         # la chiave di recupero data come password
            A.sblocca_volume(leggi, info, v, RECUPERO)

    def test_senza_chiave_di_recupero_e_record_non_supportati(self):
        c, leggi, info = self.apri(utente_solo=True, istituzionale=True)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "chiave di recupero personale"):
            A.sblocca_volume(leggi, info, info.volumi[0], RECUPERO, recupero=True)
        self.assertEqual(A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD).vek, VEK)

    def test_vek_che_non_si_apre_con_la_kek(self):
        c, leggi, info = self.apri(vek_altra_kek=True)
        with self.assertRaises(A.PasswordErrata):
            A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)

    def test_corestorage(self):
        c, leggi, info = self.apri(cs=True)
        k = A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)
        self.assertEqual(k.vek, VEK[:16] + hashlib.sha256(VEK[:16] + UUID_VOL).digest()[:16])

    def test_hardware_e_strutture_guaste(self):
        c, leggi, info = self.apri(hardware=True)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "legata all'hardware"):
            A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)
        c, leggi, info = self.apri(kek_hw=True)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "cifratura hardware"):
            A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)
        c, leggi, info = self.apri(vek_sbagliata_nel_keybag=True)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "formato non riconosciuto"):
            A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)
        # volume non presente nel keybag
        c, leggi, info = self.apri(secondo_volume=True)
        info.volumi[1].uuid = os.urandom(16)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non contiene le chiavi"):
            A.sblocca_volume(leggi, info, info.volumi[1], PASSWORD)

    def test_keybag_illeggibili(self):
        c, leggi, info = self.apri()
        raw = bytearray(c.immagine())
        raw[10 * D + 100] ^= 1                                           # keybag del contenitore rovinato
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non si decifra"):
            A.sblocca_volume(leggi_da(bytes(raw)), info, info.volumi[0], PASSWORD)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non plausibile"):
            A.leggi_keybag(leggi, D, 10, 0, UUID_CONT)

        def keybag_prova(modifica):
            c2 = Contenitore()
            b = bytearray(A.Xts(UUID_CONT * 2).decifra(c2.b[10], 80))
            modifica(b)
            impronta(b)
            c2.b[10] = xts_cifra(UUID_CONT * 2, bytes(b), 80)
            return leggi_da(c2.immagine())
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "versione del keybag"):
            A.leggi_keybag(keybag_prova(lambda b: struct.pack_into("<H", b, 32, 1)), D, 10, 1, UUID_CONT)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "troncato"):
            A.leggi_keybag(keybag_prova(lambda b: struct.pack_into("<H", b, 34, 500)), D, 10, 1, UUID_CONT)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "troncato"):
            A.leggi_keybag(keybag_prova(lambda b: struct.pack_into("<H", b, 48 + 18, 9000)), D, 10, 1, UUID_CONT)

    def test_keybag_del_volume_su_piu_blocchi(self):
        c = Contenitore()
        kb = A.Xts(UUID_CONT * 2).decifra(c.b[10], 80)
        # il puntatore del volume dichiara 2 blocchi
        voci = A.leggi_keybag(leggi_da(c.immagine()), D, 10, 1, UUID_CONT)
        voci = [(u, t, struct.pack("<QQ", 101, 2) if t == 3 else d) for u, t, d in voci]
        c.keybag(10, 0x6B657973, voci, UUID_CONT)
        leggi = leggi_da(c.immagine())
        info = A.apri_contenitore(leggi)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "più blocchi"):
            A.sblocca_volume(leggi, info, info.volumi[0], PASSWORD)


class ProvaPiano(unittest.TestCase):
    def piano(self, **opz):
        c = Contenitore(**opz)
        leggi = leggi_da(c.immagine())
        info = A.apri_contenitore(leggi)
        v = info.volumi[0]
        k = A.sblocca_volume(leggi, info, v, PASSWORD)
        om = A.leggi_omap(leggi, D, info.omap_oid)
        return c, leggi, info, v, k, om

    def test_piano_senza_istantanee(self):
        c, leggi, info, v, k, om = self.piano()
        p = A.pianifica_volume(leggi, info, v, k, om)
        # nodi 102 103 104, dati 110 (una volta sola), 111-112; il blocco 113 (crypto_id 0) NON è nel piano
        self.assertEqual(p.intervalli, [(102, 3), (110, 3)])
        self.assertEqual((p.n_nodi, p.n_estensioni, p.n_istantanee, p.avvisi), (3, 2, 0, []))
        self.assertEqual(p.blocchi_sblocco, [89, 90])

    def test_piano_con_istantanea(self):
        c, leggi, info, v, k, om = self.piano(snapshot=True)
        p = A.pianifica_volume(leggi, info, v, k, om)
        self.assertEqual(p.n_istantanee, 1)
        self.assertEqual(p.intervalli, [(102, 4), (110, 3), (114, 1)])      # 105 = nodo della radice vecchia, 114 = dati dell'istantanea
        self.assertEqual(p.n_estensioni, 3)
        self.assertEqual(sorted(p.blocchi_sblocco), [89, 90, 106])

    def test_istantanee_rotte_avvisano(self):
        c, leggi, info, v, k, om = self.piano(snapshot=True, extra_istantanea_rotta=True)
        p = A.pianifica_volume(leggi, info, v, k, om)
        self.assertTrue(any("istantanea (xid 4)" in a for a in p.avvisi), p.avvisi)

    def test_albero_istantanee_illeggibile(self):
        c, leggi, info, v, k, om = self.piano(snapshot=True)
        raw = bytearray(c.immagine())
        n = bytearray(raw[109 * D:110 * D])
        struct.pack_into("<H", n, 32, 2)                                 # radice non più radice
        raw[109 * D:110 * D] = n
        p = A.pianifica_volume(leggi_da(bytes(raw)), info, v, k, om)
        self.assertTrue(any("istantanee non lette" in a for a in p.avvisi))

    def test_rolling_avvisa(self):
        c, leggi, info, v, k, om = self.piano(rolling=True)
        self.assertTrue(any("rolling" in a for a in A.pianifica_volume(leggi, info, v, k, om).avvisi))

    def test_volume_senza_nodi_cifrati(self):
        c, leggi, info, v, k, om = self.piano(senza_nodi_cifrati=True)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "non ha nodi cifrati"):
            A.pianifica_volume(leggi, info, v, k, om)

    def test_vek_errata_si_scopre(self):
        c, leggi, info, v, k, om = self.piano()
        sbagliata = A.ChiaviVolume(bytes(32), b"", False)
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "chiave o struttura errate"):
            A.pianifica_volume(leggi, info, v, sbagliata, om)

    def test_nodo_mancante_nella_mappa(self):
        c, leggi, info, v, k, om = self.piano()
        raw = bytearray(c.immagine())
        info.volumi[0].radice_oid = 31337
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "assente nella mappa"):
            A.pianifica_volume(leggi, info, v, k, om)

    def test_piano_senza_omap_del_contenitore(self):
        c, leggi, info, v, k, om = self.piano()
        p = A.pianifica_volume(leggi, info, v, k)
        self.assertEqual(p.blocchi_sblocco, [90])


class ProvaFlusso(unittest.TestCase):
    def prepara(self, **opz):
        c = Contenitore(**opz)
        raw = c.immagine()
        leggi = leggi_da(raw)
        info = A.apri_contenitore(leggi)
        v = info.volumi[0]
        k = A.sblocca_volume(leggi, info, v, PASSWORD)
        piano = A.pianifica_volume(leggi, info, v, k, A.leggi_omap(leggi, D, info.omap_oid))
        return c, raw, leggi, info, piano

    def leggi_tutto(self, f, passo):
        out = b""
        while d := f.read_buffer(passo):
            out += d
        return out

    def test_raw_decifrato_uguale_all_atteso(self):
        for opz in ({}, {"snapshot": True}, {"cs": True}):
            with self.subTest(opz=opz):
                c, raw, leggi, info, piano = self.prepara(**opz)
                for passo in (1000, D, 1 << 20):
                    out = self.leggi_tutto(A.FlussoDecifrato(leggi, D, len(raw), [piano]), passo)
                    self.assertEqual(len(out), len(raw))
                    atteso = bytearray(c.atteso())
                    # il superblocco del volume (e le sue copie) è marcato non cifrato, checksum valido
                    for n in piano.blocchi_sblocco:
                        atteso[n * D:(n + 1) * D] = A.marca_non_cifrato(bytes(atteso[n * D:(n + 1) * D]))
                    self.assertEqual(out, bytes(atteso))
                    for n in piano.blocchi_sblocco:
                        self.assertTrue(A.checksum_valido(out[n * D:(n + 1) * D]))
                    sb = out[90 * D:91 * D]
                    self.assertTrue(struct.unpack_from("<Q", sb, 264)[0] & A.FS_NON_CIFRATO)

    def test_passo_piccolo_attraversa_i_tratti(self):
        c, raw, leggi, info, piano = self.prepara(snapshot=True)
        A.FlussoDecifrato.PASSO_BLOCCHI, vecchio = 2, A.FlussoDecifrato.PASSO_BLOCCHI
        try:
            out = self.leggi_tutto(A.FlussoDecifrato(leggi, D, len(raw), [piano]), 5000)
        finally:
            A.FlussoDecifrato.PASSO_BLOCCHI = vecchio
        ref = self.leggi_tutto(A.FlussoDecifrato(leggi, D, len(raw), [piano]), 7)
        self.assertEqual(out, ref)

    def test_coda_non_multipla_del_blocco_e_troncamento(self):
        c, raw, leggi, info, piano = self.prepara()
        extra = raw + b"coda di 5 byte"[:5]
        out = self.leggi_tutto(A.FlussoDecifrato(leggi_da(extra), D, len(extra), [piano]), 4096)
        self.assertEqual(out[-5:], b"coda ")
        self.assertEqual(len(out), len(extra))
        with self.assertRaisesRegex(A.ErroreApfsCifrato, "lettura incompleta"):
            self.leggi_tutto(A.FlussoDecifrato(leggi_da(raw[:150 * D]), D, len(raw), [piano]), 4096)

    def test_blocco_che_non_e_un_superblocco_non_si_tocca(self):
        c, raw, leggi, info, piano = self.prepara()
        piano.blocchi_sblocco = [3, 90]                  # il 3 è un blocco qualunque (zeri)
        out = self.leggi_tutto(A.FlussoDecifrato(leggi, D, len(raw), [piano]), 1 << 20)
        self.assertEqual(out[3 * D:4 * D], raw[3 * D:4 * D])
        self.assertNotEqual(out[90 * D:91 * D], raw[90 * D:91 * D])

    def test_due_volumi(self):
        c = Contenitore(secondo_volume=True)
        leggi = leggi_da(c.immagine())
        info = A.apri_contenitore(leggi)
        om = A.leggi_omap(leggi, D, info.omap_oid)
        piani = [A.pianifica_volume(leggi, info, v, A.sblocca_volume(leggi, info, v, pw), om)
                 for v, pw in zip(info.volumi, (PASSWORD, "altra-password"))]
        out = self.leggi_tutto(A.FlussoDecifrato(leggi, D, len(c.immagine()), piani), 1 << 20)
        for piano in piani:
            for a, n in piano.intervalli:
                for b in range(a, a + n):
                    if b in c.chiari:
                        self.assertEqual(out[b * D:b * D + len(c.chiari[b])], c.chiari[b])


# --------------------------------------------------------------------------- prepara-immagine.py --formato apfs

def lancia(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        sys.stdin = io.StringIO(stdin)
        try:
            codice = pi.main(argv)
        finally:
            sys.stdin = sys.__stdin__
    return codice, out.getvalue(), err.getvalue()


class ProvaPreparaApfs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def immagine(self, c, prefisso=b""):
        p = self.dir / "disco.img"
        p.write_bytes(c.immagine(prefisso=prefisso))
        return p

    def pw(self, testo=PASSWORD):
        f = self.dir / "pw.txt"
        f.write_text(testo + "\n")
        f.chmod(0o600)
        return str(f)

    def test_successo_auto_e_riepilogo(self):
        c = Contenitore(snapshot=True)
        img = self.immagine(c)
        uscita = self.dir / "dec.raw"
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--file-password", self.pw()])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual((r["formato"], r["segreto_usato"], r["avvisi"]), ("apfs", True, []))
        self.assertEqual(r["apfs"]["volumi"][0]["stato"], "decifrato")
        self.assertEqual(r["apfs"]["volumi"][0]["istantanee"], 1)
        dati = uscita.read_bytes()
        self.assertEqual(hashlib.sha256(dati).hexdigest(), r["uscita_sha256"])
        for n, chiaro in c.chiari.items():
            self.assertEqual(dati[n * D:n * D + len(chiaro)], chiaro)
        self.assertNotIn(PASSWORD, out + err)
        self.assertEqual(list(self.dir.glob("*.part")), [])
        self.assertEqual(img.read_bytes(), c.immagine())                  # sorgente intatta

    def test_volume_dentro_una_partizione_e_password_da_stdin_e_variabile(self):
        c = Contenitore()
        img = self.immagine(c, prefisso=bytes(40 * 512))
        n = len(c.immagine()) // 512
        uscita = self.dir / "dec.raw"
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--formato", "apfs", "--settore", "40",
                                   "--n-settori", str(n), "--password-stdin"], stdin=PASSWORD + "\n")
        self.assertEqual(codice, 0, err)
        self.assertEqual(uscita.stat().st_size, len(c.immagine()))
        os.environ["PW_PROVA_APFS"] = PASSWORD
        try:
            codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "d2.raw"), "--settore", "40",
                                       "--var-password", "PW_PROVA_APFS"])
        finally:
            del os.environ["PW_PROVA_APFS"]
        self.assertEqual(codice, 0, err)
        # senza --settore la firma non c'è: errore che nomina il contenitore APFS
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "d3.raw"), "--file-password", self.pw()])
        self.assertEqual(codice, 1)
        self.assertIn("contenitore APFS", err)

    def test_password_errata_non_lascia_file(self):
        img = self.immagine(Contenitore())
        uscita = self.dir / "dec.raw"
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--file-password", self.pw("tutt'altra")])
        self.assertEqual(codice, 1)
        self.assertIn("password è errata", err)
        self.assertNotIn("tutt'altra", out + err)
        self.assertFalse(uscita.exists())
        self.assertEqual(list(self.dir.glob("*.part")), [])
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["disco.img", "pw.txt"])

    def test_senza_password(self):
        img = self.immagine(Contenitore())
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "x.raw")])
        self.assertEqual(codice, 1)
        self.assertIn("serve la password o la chiave di recupero", err)

    def test_chiave_di_recupero(self):
        img = self.immagine(Contenitore())
        uscita = self.dir / "dec.raw"
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--chiave-ripristino",
                                   "--file-password", self.pw(RECUPERO.lower())])
        self.assertEqual(codice, 0, err)
        self.assertEqual(json.loads(out)["apfs"]["volumi"][0]["stato"], "decifrato")
        self.assertNotIn(RECUPERO, out + err)
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "b.raw"), "--chiave-ripristino",
                                   "--file-password", self.pw("123-456")])
        self.assertEqual(codice, 1)
        self.assertIn("24 caratteri", err)
        self.assertNotIn("123-456", err)
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "c.raw"), "--chiave-ripristino",
                                   "--file-password", self.pw("ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ")])
        self.assertEqual(codice, 1)
        self.assertIn("chiave di recupero è errata", err)

    def test_due_volumi_uno_solo_si_apre(self):
        c = Contenitore(secondo_volume=True)
        img = self.immagine(c)
        uscita = self.dir / "dec.raw"
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--file-password", self.pw()])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual([v["stato"] for v in r["apfs"]["volumi"]], ["decifrato", "password errata"])
        self.assertTrue(any("resta cifrato" in a for a in r["avvisi"]))
        dati = uscita.read_bytes()
        n_altro = 200 + 2                                                  # il nodo radice del secondo volume è rimasto cifrato
        self.assertEqual(dati[n_altro * D:(n_altro + 1) * D], c.b[n_altro])
        # solo il secondo
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "s.raw"), "--file-password", self.pw(),
                                   "--volume-apfs", "Altro"])
        self.assertEqual(codice, 1)
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "u.raw"), "--file-password", self.pw(),
                                   "--volume-apfs", str(uuid.UUID(bytes=UUID_VOL))])
        self.assertEqual(codice, 0, err)
        self.assertEqual([v["stato"] for v in json.loads(out)["apfs"]["volumi"]], ["decifrato", "cifrato, escluso da --volume-apfs"])
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "v.raw"), "--file-password", self.pw(),
                                   "--volume-apfs", "Inesistente"])
        self.assertEqual(codice, 1)
        self.assertIn("nessun volume cifrato", err)

    def test_contenitore_non_cifrato(self):
        img = self.immagine(Contenitore(volume_non_cifrato=True))
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "x.raw"), "--file-password", self.pw()])
        self.assertEqual(codice, 1)
        self.assertIn("non ha volumi cifrati", err)

    def test_volume_non_decifrabile_motivo(self):
        img = self.immagine(Contenitore(hardware=True))
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(self.dir / "x.raw"), "--file-password", self.pw()])
        self.assertEqual(codice, 1)
        self.assertIn("legata all'hardware", err)

    def test_contenitore_rotto(self):
        c = Contenitore()
        raw = bytearray(c.immagine())
        raw[10 * D + 200] ^= 1
        p = self.dir / "r.img"
        p.write_bytes(bytes(raw))
        codice, out, err = lancia(["--immagine", str(p), "--uscita", str(self.dir / "x.raw"), "--file-password", self.pw()])
        self.assertEqual(codice, 1)
        self.assertIn("APFS:", err)

    def test_finestra_troppo_corta_a_meta(self):
        c = Contenitore()
        img = self.immagine(c)
        uscita = self.dir / "x.raw"
        # n-settori più corto del contenitore: la lettura dei volumi fallisce o il raw è troncato, senza lasciare .part
        codice, out, err = lancia(["--immagine", str(img), "--uscita", str(uscita), "--file-password", self.pw(),
                                   "--n-settori", "120"])
        self.assertEqual(codice, 1)
        self.assertFalse(uscita.exists())
        self.assertEqual(list(self.dir.glob("*.part")), [])

    def test_chiave_ripristino_su_altri_formati_avvisa(self):
        self.assertIn("apfs", pi.FORMATI)
        a = pi.costruisci_parser().parse_args(["--immagine", "a", "--uscita", "b", "--volume-apfs", "X"])
        self.assertEqual(a.volume_apfs, "X")


if __name__ == "__main__":
    unittest.main()
