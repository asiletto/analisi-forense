# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "argon2-cffi",
#   "cryptography",
# ]
# ///
"""Prove del LUKS2 con cifrari non AES (Serpent, Twofish, Camellia) e con integrità (dm-integrity) di prepara-immagine.py.

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_luks_cifrari_integrita.py
    uv run --with coverage --with cryptography --with argon2-cffi coverage run \
        --include='*/lib/cifrari.py,*/lib/dm_integrity.py,*/elabora-disco-windows/scripts/prepara-immagine.py' \
        plugins/forense/skills/elabora-disco-windows/prove/prova_luks_cifrari_integrita.py

Tutti i volumi sono SINTETICI e costruiti qui con un'implementazione indipendente dal lettore:
- Serpent e Twofish con i riferimenti "da manuale" di lib/prove/rif_cifrari.py (lentissimi: payload di pochi KiB);
  AES e Camellia con `cryptography`; XTS e CBC/ESSIV scritti un blocco alla volta;
- dm-integrity costruito dalla specifica del kernel (superblocco, giornale con identificativi di commit, aree
  interleaved con tag); tag HMAC (sha1/sha256/sha512) o AES-GCM calcolati con `hmac` e `AESGCM` di cryptography,
  mai con il codice sotto prova; tag corretti e corrotti, blocchi mai scritti, giornale con voci da riprodurre,
  giornale danneggiato, superblocco con valori assurdi.
I volumi creati da cryptsetup reale (serpent, twofish, camellia, integrità hmac) sono provati a mano nel contenitore
Docker, non qui: questa prova gira ovunque e senza rete.
"""
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

QUI = Path(__file__).resolve().parent
PLUGIN = QUI.parents[2]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(PLUGIN / "lib" / "prove"))
import rif_cifrari as R             # noqa: E402
import cifrari                      # noqa: E402
import dm_integrity as DM           # noqa: E402

_s = importlib.util.spec_from_file_location("prova_pi_base", QUI / "prova_prepara_immagine.py")
PB = importlib.util.module_from_spec(_s)
_s.loader.exec_module(PB)
pi = PB.pi

PASSWORD = PB.PASSWORD
OFFSET = PB.OFFSET_DATI


# --------------------------------------------------------------------------- cifratura indipendente

class _Aes:
    def __init__(self, chiave):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        self.c = Cipher(algorithms.AES(chiave), modes.ECB())

    def cifra(self, x):
        return self.c.encryptor().update(x)

    def decifra(self, x):
        return self.c.decryptor().update(x)


class _Cam(_Aes):
    def __init__(self, chiave):
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.algorithms import Camellia
        self.c = Cipher(Camellia(chiave), modes.ECB())


CLASSI = {"aes": _Aes, "serpent": R.SerpentRif, "twofish": R.TwofishRif, "camellia": _Cam}


def cifra_settori(spec, chiave, dati, settore0=0, ds=512):
    nome, modo, iv = spec.split("-", 2)
    if modo == "xts":
        return R.xts(CLASSI[nome], chiave, dati, settore0, ds)
    return R.cbc(CLASSI[nome], chiave, dati, settore0, ds, essiv=iv.startswith("essiv"))


def iv_plain64(n):
    return struct.pack("<QQ", n, 0)


# --------------------------------------------------------------------------- dm-integrity indipendente

ID = (0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444)


def arrotonda(n, m):
    return -(-n // m) * m


class Dmi:
    """Un dispositivo dm-integrity costruito dalla specifica; tiene i parametri per manipolare il giornale."""

    def __init__(self, blocchi, *, tag_size, l2spb=0, l2i=8, sezioni=4, flag=0x8, versione=4):
        self.blocchi, self.tag_size, self.l2spb, self.l2i = blocchi, tag_size, l2spb, l2i
        self.sezioni, self.flag, self.versione = sezioni, flag, versione
        self.spb = 1 << l2spb
        self.entry = arrotonda(8 + 8 * self.spb + tag_size, 8)
        self.voci_sezione = (504 // self.entry) * 8
        self.ss = (self.voci_sezione << l2spb) + 8
        self.iniz = 8 + self.ss * sezioni
        pad = 4096 if flag & 8 else 131072
        self.run = arrotonda(tag_size << (l2i - l2spb), pad) // 512
        self.settori = len(blocchi) * self.spb
        aree = -(-self.settori // (1 << l2i))
        self.img = bytearray((self.iniz + aree * ((1 << l2i) + self.run)) * 512)
        self.img[:30] = struct.pack("<8sBBHIQIBB", b"integrt\x00", versione, l2i, tag_size, sezioni, self.settori, flag, l2spb, 0)
        for i in range(sezioni):
            self.sezione_seq(i, 0)
            for n in range(self.voci_sezione):
                struct.pack_into("<I", self.img, self.pos_voce(i, n) + 4, 0xFFFFFFFF)
        for b, (dati, tag) in enumerate(blocchi):
            self.scrivi_blocco(b, dati, tag)

    def scrivi_blocco(self, b, dati, tag):
        sett = b << self.l2spb
        area, off = sett >> self.l2i, sett & ((1 << self.l2i) - 1)
        ini = self.iniz + area * ((1 << self.l2i) + self.run)
        p = (ini + self.run + off) * 512
        self.img[p:p + len(dati)] = dati
        p = ini * 512 + (off >> self.l2spb) * self.tag_size
        self.img[p:p + self.tag_size] = tag[:self.tag_size].ljust(self.tag_size, b"\x00")

    def pos_voce(self, i, n):
        return (8 + i * self.ss + n % 8) * 512 + (n // 8) * self.entry

    def sezione_seq(self, i, k):
        for j in range(self.ss):
            struct.pack_into("<Q", self.img, (8 + i * self.ss + j) * 512 + 504, ID[k] ^ (((i << 32) ^ j) & (2 ** 64 - 1)))

    def voce(self, i, n, settore, dati, tag):
        """Scrive la voce n della sezione i: dati (un blocco) e tag; l'identificativo di commit va rimesso dopo."""
        p = self.pos_voce(i, n)
        struct.pack_into("<Q", self.img, p, settore)
        ultimi = struct.unpack(f"<{self.spb}Q", b"".join(dati[k * 512 + 504:k * 512 + 512] for k in range(self.spb)))
        struct.pack_into(f"<{self.spb}Q", self.img, p + 8, *ultimi)
        self.img[p + 8 + 8 * self.spb:p + 8 + 8 * self.spb + self.tag_size] = tag
        for k in range(self.spb):
            base = (8 + i * self.ss + 8 + n * self.spb + k) * 512
            self.img[base:base + 504] = dati[k * 512:k * 512 + 504]

    def bytes(self):
        return bytes(self.img)


# --------------------------------------------------------------------------- volume LUKS2 (con e senza integrità)

def costruisci(payload, *, dati="aes-xts-plain64", slot="aes-xts-plain64", sector=512, iv_tweak=0, integrita=None,
               master=None, passphrase=PASSWORD, modifica=None, coda=0, **dmi_kw):
    """Un volume LUKS2. `integrita`: None | "hmac-sha256" | "hmac-sha1" | "hmac-sha512" | "aead". Restituisce (bytes, dmi, master).
    Il payload è cifrato qui; con l'integrità i blocchi/tag sono in un Dmi (indicato in `dmi`)."""
    nome = dati.split("-")[0]
    kdati = 64 if "xts" in dati else 32
    n_int = hashlib.new(integrita.split("-")[1]).digest_size if integrita and integrita != "aead" else 0
    if integrita == "aead":
        kdati = 32
    master = master or os.urandom(kdati + n_int)
    assert len(master) == kdati + n_int
    kj, chiave_area = PB.kdf_json("pbkdf2", passphrase, 32 if slot.split("-")[1] == "cbc" else 64)
    grezzo = PB.af_dividi(master, 8, "sha256")
    grezzo += bytes(-len(grezzo) % 512)
    area = cifra_settori(slot, chiave_area, grezzo, 0, 512)
    seg = {"type": "crypt", "offset": str(OFFSET), "iv_tweak": str(iv_tweak), "size": "dynamic", "encryption": dati,
           "sector_size": sector}
    dmi = None
    corpo = b""
    if integrita:
        tipo = "aead" if integrita == "aead" else f"hmac({integrita.split('-')[1]})"
        seg["integrity"] = {"type": tipo, "journal_encryption": "none", "journal_integrity": "none"}
        payload = payload + bytes(-len(payload) % sector)
        blocchi = []
        for b in range(len(payload) // sector):
            s = b * (sector // 512)
            chiaro = payload[b * sector:(b + 1) * sector]
            if integrita == "aead":
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                nonce = os.urandom(12)
                ct_tag = AESGCM(master).encrypt(nonce, chiaro, struct.pack("<Q", s) + nonce)
                blocchi.append((ct_tag[:-16], ct_tag[-16:] + nonce))
            else:
                ct = cifra_settori(dati, master[:kdati], chiaro, iv_tweak + s, sector)
                iv = iv_plain64(iv_tweak + s)
                if "essiv" in dati:
                    iv = CLASSI[nome](hashlib.sha256(master[:kdati]).digest()).cifra(iv)
                tag = hmac.new(master[kdati:], struct.pack("<Q", s) + iv + ct, integrita.split("-")[1]).digest()
                blocchi.append((ct, tag))
        tag_size = len(blocchi[0][1])
        dmi_kw.setdefault("tag_size", tag_size)
        dmi = Dmi(blocchi, l2spb=dmi_kw.pop("l2spb", {512: 0, 1024: 1, 2048: 2, 4096: 3}[sector]), **dmi_kw)
        corpo = dmi.bytes()
    else:
        corpo = cifra_settori(dati, master, payload + bytes(-len(payload) % sector), iv_tweak, sector)
    keyslots = {"0": {"type": "luks2", "key_size": len(master), "af": {"type": "luks1", "stripes": 8, "hash": "sha256"},
                      "area": {"type": "raw", "encryption": slot, "key_size": len(chiave_area), "offset": "32768",
                               "size": str(len(area))}, "kdf": kj}}
    sale = os.urandom(32)
    meta = {"keyslots": keyslots, "tokens": {}, "segments": {"0": seg},
            "digests": {"0": {"type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 7,
                              "salt": PB.b64(sale), "digest": PB.b64(hashlib.pbkdf2_hmac("sha256", master, sale, 7, 32))}},
            "config": {"json_size": "12288", "keyslots_size": "16744448"}}
    if modifica:
        modifica(meta)
    testo = json.dumps(meta).encode()
    vol = (PB.testa_luks2(testo, 1) + PB.testa_luks2(testo, 1, True) + area + bytes(OFFSET - 32768 - len(area)) + corpo + bytes(coda))
    return vol, dmi, master


def lancia(argv, **kw):
    return PB.lancia(argv, **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.img = self.base / "v.img"
        self.uscita = self.base / "u.raw"
        self.pw = self.base / "pw.txt"
        self.pw.write_text(PASSWORD)
        self.pw.chmod(0o600)

    def tearDown(self):
        self._d.cleanup()

    def prepara(self, volume, *extra):
        self.uscita.unlink(missing_ok=True)          # più prove in uno stesso test
        self.img.write_bytes(volume)
        return lancia(["--immagine", str(self.img), "--uscita", str(self.uscita), "--file-password", str(self.pw), *extra])

    def ok(self, volume, payload, *extra):
        codice, out, err = self.prepara(volume, *extra)
        self.assertEqual(codice, 0, err)
        self.assertNotIn(PASSWORD, out + err)
        r = json.loads(out)
        dati = self.uscita.read_bytes()
        self.assertEqual(dati[:len(payload)], payload)
        self.assertEqual(r["uscita_sha256"], hashlib.sha256(dati).hexdigest())
        return r

    def errore(self, volume, *extra):
        codice, out, err = self.prepara(volume, *extra)
        self.assertEqual(codice, 1, out)
        self.assertNotIn(PASSWORD, out + err)
        self.assertFalse(self.uscita.exists())
        self.assertFalse(Path(str(self.uscita) + ".part").exists())
        return err


PAY = (b"payload sintetico non AES\n" + bytes(range(256)) * 8)[:2048]
PAY_GRANDE = (b"integrita\n" + os.urandom(40000))


class ProvaLuksSenzaIntestazione(Base):
    def test_senza_secondaria_si_passa_alla_libreria_luks1(self):
        """Primaria illeggibile e nessuna secondaria LUKS2: non è LUKS2, si prova la libreria libyal (qui assente)."""
        with mock.patch.dict(sys.modules, {"pyluksde": None}):
            err = self.errore(bytes(20000), "--formato", "luks")
        self.assertIn("libluksde", err)


class ProvaQcow2ErroriDiLibreria(Base):
    """Rami d'errore di apri_qcow2 non raggiunti dalle prove di prova_prepara_immagine.py (moduli finti di quella prova)."""

    def setUp(self):
        super().setUp()
        PB.CFG = PB.Config()
        PB.installa_moduli_finti()

    def tearDown(self):
        for n in ("pyqcow", "pybde", "pyluksde", "pyvslvm"):
            sys.modules.pop(n, None)
        super().tearDown()

    def test_apertura_che_fallisce(self):
        PB.CFG.errore_apertura = OSError("file illeggibile")
        self.assertIn("QCOW2", self.errore(PB.FIRME["qcow2"]))

    def test_errore_imprevisto_dopo_l_apertura(self):
        with mock.patch.object(PB.FakeQcow, "get_media_size", side_effect=RuntimeError("guasto")):
            self.assertIn("QCOW2", self.errore(PB.FIRME["qcow2"]))


class ProvaCifrariNonAes(Base):
    def test_cifrari_e_modi(self):
        casi = [("serpent-xts-plain64", 512), ("twofish-xts-plain64", 512), ("camellia-xts-plain64", 512),
                ("serpent-cbc-essiv:sha256", 512), ("twofish-cbc-plain64", 4096), ("camellia-cbc-essiv:sha256", 4096)]
        for dati, sector in casi:
            with self.subTest(dati=dati, sector=sector):
                vol, _, _ = costruisci(PAY[:1024] if sector == 512 else PAY, dati=dati, sector=sector, iv_tweak=3)
                r = self.ok(vol, PAY[:1024] if sector == 512 else PAY)
                self.assertEqual(r["luks2"]["cifrario_dati"], dati)
                lento = dati.split("-")[0] in ("serpent", "twofish")
                self.assertEqual(any("Python puro" in a for a in r["avvisi"]), lento)

    def test_keyslot_con_cifrario_non_aes(self):
        vol, _, _ = costruisci(PAY[:512], slot="twofish-xts-plain64")
        r = self.ok(vol, PAY[:512])
        self.assertEqual(r["luks2"]["cifrario_keyslot"], "twofish-xts-plain64")

    def test_cifrari_ancora_non_supportati(self):
        for c in ("aes-lrw-plain64", "blowfish-xts-plain64", "serpent-xts-essiv:sha256", "xchacha12,aes-adiantum-plain64", "aes"):
            with self.subTest(c):
                def m(meta, c=c): meta["segments"]["0"]["encryption"] = c
                vol, _, _ = costruisci(PAY[:512], modifica=m)
                self.assertIn("non supportato", self.errore(vol))

    def test_chiave_di_lunghezza_non_valida(self):
        def m(meta): meta["keyslots"]["0"]["area"]["key_size"] = 48
        vol, _, _ = costruisci(PAY[:512], slot="serpent-xts-plain64", modifica=m)
        self.assertIn("chiave di 48 byte", self.errore(vol))


class ProvaIntegrita(Base):
    def test_hmac_varianti(self):
        for tipo in ("hmac-sha256", "hmac-sha1", "hmac-sha512"):
            for dati, sector in (("aes-xts-plain64", 512), ("aes-xts-plain64", 4096), ("aes-cbc-essiv:sha256", 512)):
                with self.subTest(tipo=tipo, dati=dati, sector=sector):
                    vol, _, _ = costruisci(PAY_GRANDE, dati=dati, sector=sector, integrita=tipo, iv_tweak=8)
                    r = self.ok(vol, PAY_GRANDE)
                    st = r["luks2"]["integrita"]
                    self.assertEqual(st["blocchi_errati"], 0)
                    self.assertEqual(st["blocchi_verificati"], st["blocchi_totali"])
                    self.assertEqual(st["tipo"], f"hmac({tipo.split('-')[1]})")
                    self.assertEqual(r["avvisi"], [])

    def test_hmac_con_cifrario_non_aes(self):
        for dati in ("serpent-xts-plain64", "twofish-cbc-essiv:sha256", "camellia-xts-plain64"):
            with self.subTest(dati=dati):
                vol, _, _ = costruisci(PAY, dati=dati, integrita="hmac-sha256")
                r = self.ok(vol, PAY)
                self.assertEqual(r["luks2"]["integrita"]["blocchi_errati"], 0)

    def test_gcm(self):
        vol, _, _ = costruisci(PAY_GRANDE, dati="aes-gcm-random", integrita="aead")
        r = self.ok(vol, PAY_GRANDE)
        self.assertEqual(r["luks2"]["integrita"]["tipo"], "aead")
        self.assertEqual(r["luks2"]["integrita"]["blocchi_errati"], 0)
        self.assertEqual(r["avvisi"], [])
        vol, _, _ = costruisci(PAY_GRANDE, dati="aes-gcm-random", integrita="aead", sector=4096)
        self.ok(vol, PAY_GRANDE)

    def test_geometria_varia(self):
        for kw in ({"l2i": 3}, {"l2i": 10, "sezioni": 1}, {"sezioni": 0}, {"flag": 0}, {"versione": 5, "sezioni": 7}):
            with self.subTest(kw):
                vol, _, _ = costruisci(PAY_GRANDE[:12000], integrita="hmac-sha256", **kw)
                r = self.ok(vol, PAY_GRANDE[:12000])
                self.assertEqual(r["luks2"]["integrita"]["blocchi_errati"], 0)

    def test_volume_in_partizione(self):
        vol, _, _ = costruisci(PAY_GRANDE[:5000], integrita="hmac-sha256")
        self.ok(bytes(4096) + vol, PAY_GRANDE[:5000], "--settore", "8")

    # ---- tag corrotti
    def test_blocco_alterato_segnalato_e_dati_comunque_scritti(self):
        vol, dmi, _ = costruisci(PAY_GRANDE, integrita="hmac-sha256")
        corpo = bytearray(vol)
        # altera un byte del dato del blocco 10 e un byte del tag del blocco 20
        sett = 10
        area, off = sett >> dmi.l2i, sett & ((1 << dmi.l2i) - 1)
        p = OFFSET + (dmi.iniz + area * ((1 << dmi.l2i) + dmi.run) + dmi.run + off) * 512
        corpo[p + 3] ^= 0xFF
        sett = 20
        area, off = sett >> dmi.l2i, sett & ((1 << dmi.l2i) - 1)
        p = OFFSET + (dmi.iniz + area * ((1 << dmi.l2i) + dmi.run)) * 512 + off * dmi.tag_size
        corpo[p] ^= 0x01
        r = self.ok(bytes(corpo), b"")
        st = r["luks2"]["integrita"]
        self.assertEqual(st["blocchi_errati"], 2)
        self.assertEqual(st["blocchi_mai_scritti"], 0)
        self.assertEqual(st["primi_errati_byte"], [10 * 512, 20 * 512])
        self.assertTrue(any("INTEGRITÀ: 2 blocchi" in a and "NON valido" in a for a in r["avvisi"]))
        dati = self.uscita.read_bytes()
        atteso = PAY_GRANDE + bytes(-len(PAY_GRANDE) % 512)
        self.assertEqual(dati[:512 * 10], atteso[:512 * 10])                   # i blocchi buoni sono giusti
        self.assertEqual(dati[512 * 11:512 * 20], atteso[512 * 11:512 * 20])
        self.assertNotEqual(dati[512 * 10:512 * 11], atteso[512 * 10:512 * 11])   # quello alterato è decifrato in modo diverso
        self.assertEqual(dati[512 * 20:512 * 21], atteso[512 * 20:512 * 21])     # solo il tag era sbagliato: il dato è giusto

    def test_gcm_alterato(self):
        vol, dmi, _ = costruisci(PAY_GRANDE, dati="aes-gcm-random", integrita="aead")
        corpo = bytearray(vol)
        p = OFFSET + (dmi.iniz + dmi.run + 5) * 512 + 7
        corpo[p] ^= 0x40
        r = self.ok(bytes(corpo), b"")
        self.assertEqual(r["luks2"]["integrita"]["blocchi_errati"], 1)
        self.assertEqual(r["luks2"]["integrita"]["primi_errati_byte"], [5 * 512])

    def test_blocchi_mai_scritti(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", l2i=4)
        corpo = bytearray(vol)
        for b in (2, 3):         # blocco, dati e tag a zero: come un dispositivo mai scritto
            area, off = b >> dmi.l2i, b & ((1 << dmi.l2i) - 1)
            ini = OFFSET + (dmi.iniz + area * ((1 << dmi.l2i) + dmi.run)) * 512
            corpo[ini + dmi.run * 512 + off * 512:ini + dmi.run * 512 + off * 512 + 512] = bytes(512)
            corpo[ini + off * dmi.tag_size:ini + (off + 1) * dmi.tag_size] = bytes(dmi.tag_size)
        r = self.ok(bytes(corpo), b"")
        st = r["luks2"]["integrita"]
        self.assertEqual((st["blocchi_errati"], st["blocchi_mai_scritti"]), (2, 2))
        self.assertTrue(any("mai scritti" in a for a in r["avvisi"]))

    def test_elenco_dei_primi_errati_limitato(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:512 * 40], integrita="hmac-sha256", l2i=8)
        corpo = bytearray(vol)
        for b in range(40):
            corpo[OFFSET + (dmi.iniz + dmi.run + b) * 512] ^= 1
        r = self.ok(bytes(corpo), b"")
        st = r["luks2"]["integrita"]
        self.assertEqual(st["blocchi_errati"], 40)
        self.assertEqual(len(st["primi_errati_byte"]), DM.MAX_ERRORI_ELENCATI)

    def test_modalita_rigorosa(self):
        vol, dmi, _ = costruisci(PAY_GRANDE, integrita="hmac-sha256")
        corpo = bytearray(vol)
        corpo[OFFSET + (dmi.iniz + dmi.run + 9) * 512] ^= 1
        err = self.errore(bytes(corpo), "--integrita-rigorosa")
        self.assertIn("tag di integrità non valido", err)
        self.assertIn(str(9 * 512), err)
        self.ok(vol, PAY_GRANDE, "--integrita-rigorosa")

    # ---- giornale
    def test_giornale_riprodotto_come_il_kernel(self):
        """20 blocchi; il giornale ha voci valide per i blocchi 3 e 5 con dati NUOVI mentre l'area dati ha i vecchi:
        le sezioni 0 e 1 sono la generazione 1, la 2 e la 3 la generazione 0 (più vecchia), come dopo un giro del giornale."""
        chiaro = bytes((i * 3) % 251 for i in range(512 * 20))
        vol, dmi, master = costruisci(chiaro, integrita="hmac-sha256")
        nuovo = {3: bytes([0xA5]) * 512, 5: bytes([0x5A]) * 512}
        for b, sez in ((3, 0), (5, 1)):
            ct = cifra_settori("aes-xts-plain64", master[:64], nuovo[b], b, 512)
            tag = hmac.new(master[64:], struct.pack("<Q", b) + iv_plain64(b) + ct, "sha256").digest()
            dmi.voce(sez, 0, b, ct, tag)
        for i in (0, 1):
            dmi.sezione_seq(i, 1)
        r = self.ok(vol[:OFFSET] + dmi.bytes(), b"")
        st = r["luks2"]["integrita"]
        self.assertEqual(st["voci_giornale_riprodotte"], 2)
        self.assertIn("2 voci riprodotte", st["giornale"])
        self.assertEqual(st["blocchi_errati"], 0)
        atteso = bytearray(chiaro)
        atteso[3 * 512:4 * 512] = nuovo[3]
        atteso[5 * 512:6 * 512] = nuovo[5]
        self.assertEqual(self.uscita.read_bytes()[:len(chiaro)], bytes(atteso))

    def test_giornale_vuoto_e_voci_inutilizzate(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        r = self.ok(vol, PAY_GRANDE[:4096])
        self.assertIn("vuoto", r["luks2"]["integrita"]["giornale"])

    def test_giornale_assente(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", sezioni=0)
        r = self.ok(vol, PAY_GRANDE[:4096])
        self.assertEqual(r["luks2"]["integrita"]["giornale"], "assente")

    def test_giornale_non_riconosciuto(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        corpo = bytearray(vol)
        corpo[OFFSET + 8 * 512 + 504:OFFSET + 8 * 512 + 512] = b"\x01" * 8       # identificativo di commit sconosciuto
        r = self.ok(bytes(corpo), PAY_GRANDE[:4096])
        self.assertIn("non riconosciuto", r["luks2"]["integrita"]["giornale"])
        self.assertEqual(r["luks2"]["integrita"]["voci_giornale_riprodotte"], 0)

    def test_giornale_con_quattro_generazioni_incoerente(self):
        vol, dmi, master = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", sezioni=4)
        for i in range(4):
            dmi.sezione_seq(i, i)
        vol = vol[:OFFSET] + dmi.bytes()
        r = self.ok(vol, PAY_GRANDE[:4096])
        self.assertIn("incoerenti", r["luks2"]["integrita"]["giornale"])

    def test_giornale_regola_del_vuoto(self):
        vol, dmi, master = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", sezioni=4)
        for i, k in enumerate((1, 3, 1, 3)):          # generazioni usate: solo la 1 e la 3
            dmi.sezione_seq(i, k)
        dmi.voce(0, 0, 1, bytes(512), bytes(32))                  # una voce inutilizzabile: ma la regola dichiara il giornale vuoto
        vol = vol[:OFFSET] + dmi.bytes()
        r = self.ok(vol, b"")
        self.assertEqual(r["luks2"]["integrita"]["voci_giornale_riprodotte"], 0)
        self.assertIn("vuoto", r["luks2"]["integrita"]["giornale"])

    def test_giornale_sezione_scritta_a_meta_e_voci_fuori_range(self):
        chiaro = bytes((i * 3) % 251 for i in range(512 * 20))
        vol, dmi, master = costruisci(chiaro, integrita="hmac-sha256", sezioni=3)
        for i in (0, 1):
            dmi.sezione_seq(i, 1)
        dmi.voce(0, 0, 3, bytes([7]) * 512, bytes(32))               # blocco 3: tag sbagliato apposta -> errato
        dmi.voce(0, 1, 10 ** 6, bytes(512), bytes(32))               # blocco inesistente: ignorato
        dmi.voce(1, 0, 2, bytes([9]) * 512, bytes(32))               # in una sezione scritta a metà: non riprodotta
        struct.pack_into("<Q", dmi.img, (8 + 1 * dmi.ss + 4) * 512 + 504, ID[0] ^ ((1 << 32) ^ 4))   # id della generazione 0
        vol = vol[:OFFSET] + dmi.bytes()
        r = self.ok(vol, b"")
        st = r["luks2"]["integrita"]
        self.assertEqual(st["voci_giornale_riprodotte"], 1)
        self.assertEqual(st["blocchi_errati"], 1)
        self.assertEqual(st["primi_errati_byte"], [3 * 512])

    def test_giornale_con_blocchi_da_4096(self):
        chiaro = bytes((i * 5) % 249 for i in range(4096 * 6))
        vol, dmi, master = costruisci(chiaro, integrita="hmac-sha256", sector=4096, sezioni=3, l2i=6)
        for i in (0, 1):
            dmi.sezione_seq(i, 1)
        nuovo = bytes([0xC3]) * 4096
        s = 2 * 8
        ct = cifra_settori("aes-xts-plain64", master[:64], nuovo, s, 4096)
        tag = hmac.new(master[64:], struct.pack("<Q", s) + iv_plain64(s) + ct, "sha256").digest()
        dmi.voce(0, 0, s, ct, tag)
        vol = vol[:OFFSET] + dmi.bytes()
        r = self.ok(vol, b"")
        self.assertEqual(r["luks2"]["integrita"]["voci_giornale_riprodotte"], 1)
        dati = self.uscita.read_bytes()
        self.assertEqual(dati[2 * 4096:3 * 4096], nuovo)
        self.assertEqual(dati[:2 * 4096], chiaro[:2 * 4096])

    # ---- superblocco e configurazione non valida
    def _modifica_sb(self, vol, **campi):
        corpo = bytearray(vol)
        base = OFFSET
        offs = {"versione": (8, "<B"), "l2i": (9, "<B"), "tag": (10, "<H"), "sezioni": (12, "<I"), "settori": (16, "<Q"),
                "flag": (24, "<I"), "l2spb": (28, "<B")}
        for k, v in campi.items():
            o, f = offs[k]
            struct.pack_into(f, corpo, base + o, v)
        return bytes(corpo)

    def test_superblocco_non_valido(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        casi = {
            "versione": ({"versione": 9}, "versione del superblocco"),
            "l2spb": ({"l2spb": 4}, "parametri del superblocco"),
            "l2i": ({"l2i": 2}, "parametri del superblocco"),
            "tag 0": ({"tag": 0}, "dimensione dei tag"),
            "tag enorme": ({"tag": 481}, "dimensione dei tag"),
            "tag giornale": ({"tag": 480, "l2spb": 3}, "troppo grandi"),
            "mac": ({"flag": 9}, "journal_mac"),
            "settori 0": ({"settori": 0}, "dimensione dei dati"),
            "settori non multipli": ({"settori": 21, "l2spb": 3}, "dimensione dei dati|diverso"),
            "troncato": ({"settori": 10 ** 7}, "troncata"),
        }
        for nome, (campi, atteso) in casi.items():
            with self.subTest(nome):
                self.assertRegex(self.errore(self._modifica_sb(vol, **campi)), atteso)

    def test_firma_assente_e_dispositivo_troppo_piccolo(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        corpo = bytearray(vol)
        corpo[OFFSET:OFFSET + 8] = b"integrtX"
        self.assertIn("firma 'integrt' assente", self.errore(bytes(corpo)))
        self.assertIn("più piccolo del suo superblocco", self.errore(vol[:OFFSET + 1000]))

    def test_ricalcolo_in_corso_avvisa(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", flag=0x8 | 0x2)
        r = self.ok(vol, PAY_GRANDE[:4096])
        self.assertTrue(any("ricalcolo" in a for a in r["avvisi"]))

    def test_giornale_troncato(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", sezioni=2)
        # il giornale esce dall'immagine: dichiara più sezioni di quante ne siano presenti
        corpo = self._modifica_sb(vol, sezioni=1000)
        self.assertRegex(self.errore(corpo), "troncat")

    def test_sector_size_diverso_dal_blocco(self):
        def m(meta): meta["segments"]["0"]["sector_size"] = 512
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", sector=4096, modifica=m)
        self.assertIn("diverso dal blocco dm-integrity", self.errore(vol))

    def test_configurazioni_di_integrita_non_supportate(self):
        def con(valore):
            def m(meta): meta["segments"]["0"]["integrity"] = valore
            return m
        base = {"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}
        casi = {
            "non oggetto": ("stringa", "non è un oggetto"),
            "giornale cifrato": (base | {"journal_encryption": "aes-xts-plain64"}, "journal_encryption"),
            "giornale mac": (base | {"journal_integrity": "hmac(sha256)"}, "journal_integrity"),
            "cmac": (base | {"type": "cmac(aes)"}, "non supportato"),
            "hash": (base | {"type": "hmac(md5)"}, "hash HMAC"),
            "aead con xts": (base | {"type": "aead"}, "aead con il cifrario"),
        }
        for nome, (valore, atteso) in casi.items():
            with self.subTest(nome):
                vol, _, _ = costruisci(PAY[:512], integrita="hmac-sha256", modifica=con(valore))
                self.assertIn(atteso, self.errore(vol))

    def test_cifrario_con_integrita_non_supportato(self):
        def m(meta): meta["segments"]["0"]["encryption"] = "aes-lrw-plain64"
        vol, _, _ = costruisci(PAY[:512], integrita="hmac-sha256", modifica=m)
        self.assertIn("non supportato", self.errore(vol))

    def test_chiave_troppo_corta_per_la_chiave_di_integrita(self):
        with self.assertRaisesRegex(DM.ErroreIntegrita, "troppo corta"):
            DM.crea_verifica("hmac(sha256)", "aes-xts-plain64", bytes(32), 0)
        with self.assertRaisesRegex(DM.ErroreIntegrita, "AES-GCM"):
            DM.crea_verifica("aead", "aes-gcm-random", bytes(20), 0)
        with self.assertRaisesRegex(DM.ErroreIntegrita, "chiave di"):
            DM.crea_verifica("hmac(sha256)", "aes-xts-plain64", bytes(60 + 32), 0)

    def test_tag_piu_corti_di_quelli_del_cifrario(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", tag_size=20)
        self.assertIn("più corti", self.errore(vol))

    def test_tag_piu_lunghi_accettati(self):
        vol, _, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256", tag_size=40)
        self.ok(vol, PAY_GRANDE[:4096])

    def test_immagine_troncata_in_lettura(self):
        vol, dmi, _ = costruisci(PAY_GRANDE, integrita="hmac-sha256")
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img)
        lettore, _ = pi.apri_luks2(f, pi.Segreto(PASSWORD), None)
        f._f.close()
        f._f = open(self.base / "vuoto", "wb+")                       # il file sparisce da sotto
        with self.assertRaisesRegex(pi.ErrorePreparazione, "finisce prima"):
            lettore.leggi(4096)
        f.close()

    def test_letture_piccole_e_oltre_la_fine(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:5000], integrita="hmac-sha256", sector=4096)
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img)
        lettore, extra = pi.apri_luks2(f, pi.Segreto(PASSWORD), None)
        atteso = PAY_GRANDE[:5000]
        pezzi = [lettore.leggi(100), lettore.leggi(5000), lettore.leggi(1 << 20), lettore.leggi(10)]
        self.assertEqual(b"".join(pezzi)[:5000], atteso)
        self.assertEqual(pezzi[3], b"")
        self.assertEqual(lettore.oggetto.get_size(), lettore.dimensione)
        self.assertEqual(lettore.avvisi_finali(), [])
        lettore.chiudi()
        f.close()

    def test_lettore_con_blocco_diverso_dal_settore(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img, OFFSET)
        d = DM.DispositivoIntegrity(f, 0, f.lunghezza)
        with self.assertRaisesRegex(DM.ErroreIntegrita, "diverso dal blocco"):
            DM.LettoreIntegrita(d, 4096, None)
        f.close()

    def test_lettura_oltre_il_dispositivo(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img, OFFSET)
        d = DM.DispositivoIntegrity(f, 0, f.lunghezza)
        with self.assertRaisesRegex(DM.ErroreIntegrita, "oltre la fine"):
            d.blocchi(0, d.blocchi_totali + 1)
        with self.assertRaisesRegex(DM.ErroreIntegrita, "oltre la fine"):
            d.blocchi(-1, 1)
        f.close()

    def test_blocchi_su_area_troncata(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img, OFFSET)
        d = DM.DispositivoIntegrity(f, 0, f.lunghezza)
        f._f.close()
        f._f = open(self.base / "vuoto2", "wb+")
        with self.assertRaisesRegex(DM.ErroreIntegrita, "finisce prima"):
            d.blocchi(0, 1)

    def test_giornale_letto_da_immagine_troncata(self):
        vol, dmi, _ = costruisci(PAY_GRANDE[:4096], integrita="hmac-sha256")
        self.img.write_bytes(vol)
        f = pi.Finestra(self.img, OFFSET)
        orig = f.read

        def corto(n=None):
            d = orig(n)
            return d[:len(d) // 2] if n and n > 100000 else d
        f.read = corto
        with self.assertRaisesRegex(DM.ErroreIntegrita, "giornale dm-integrity troncato"):
            DM.DispositivoIntegrity(f, 0, f.lunghezza)
        f.close()

    def test_strumento_e_riepilogo(self):
        vol, _, _ = costruisci(PAY[:512], integrita="hmac-sha256")
        r = self.ok(vol, PAY[:512])
        self.assertIn("LUKS2 in Python", r["strumento"])
        self.assertEqual(r["luks2"]["integrita"]["giornale"].split()[0], "vuoto")


if __name__ == "__main__":
    unittest.main(verbosity=1)
