# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["pycryptodome>=3.20"]
# ///
"""Prove di `lib/dpapi.py` in processo, con materiale sintetico (nessun dato reale).

    uv run plugins/forense/lib/prove/prova_dpapi.py
    uv run --with coverage --with pycryptodome coverage run --include='*/lib/dpapi.py' plugins/forense/lib/prove/prova_dpapi.py

Le prove dei parser (prova_credenziali_browser, prova_sqlite_browser) coprono la catena che
riesce; qui si coprono le varianti e i rami d'errore che quei parser non raggiungono:

- master key con SHA-1 e 3DES (Windows vecchi) oltre a SHA-512 e AES-256, intestazioni
  illeggibili, blob troppo corti, segreto sbagliato;
- blob DPAPI con chiave di sessione più corta della chiave AES (derivazione CryptDeriveKey),
  variante non-RFC "tipo 1" della chiave di sessione, ciphertext non allineato, firma alterata;
- AES-GCM v10/v20 con prefisso sconosciuto o tag alterato;
- SAM: hashed bootkey RC4 con checksum sbagliato, AES con lunghezza oltre i dati;
- SECURITY: valori di default mancanti, bootkey assente, segreti LSA indecifrabili;
- materiale v20 di sistema: tutti gli esiti di `prepara_v20_sistema`, master key e SystemKeys
  letti in flusso dall'immagine (finta), livello 3 con chiave KSP sbagliata;
- lettura di Local State e della cartella User Data dal caso.

Le master key e i blob sono costruiti qui da zero secondo il formato documentato (MS-DPAPI,
impacket, dpapick3), indipendentemente dal codice provato. Gli hive sono oggetti fittizi.
"""
import base64
import hashlib
import hmac
import os
import sqlite3
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from Crypto.Cipher import AES, DES3

LIB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LIB))
import dpapi as D  # noqa: E402

# gli aiuti sintetici dei browser importano le costanti da credenziali_browser, che le
# riesporta da dpapi: qui basta dpapi stesso
sys.modules.setdefault("credenziali_browser", D)
sys.path.insert(0, str(LIB.parent / "skills" / "artefatti-browser" / "prove"))
import sintetici as S  # noqa: E402

SID = S.SID_PROVA
HASH = {0x8004: ("sha1", 20, 64), 0x800E: ("sha512", 64, 128)}
CIPHER = {0x6603: (24, 8), 0x6610: (32, 16)}


# ------------------------------------------------------------ costruzione indipendente

def kdf(hashname, passphrase, salt, klen, rounds):
    out, i = b"", 1
    while len(out) < klen:
        d = hmac.new(passphrase, salt + struct.pack("!L", i), hashname).digest()
        i += 1
        acc = d
        for _ in range(rounds - 1):
            d = hmac.new(passphrase, acc, hashname).digest()
            acc = bytes(a ^ b for a, b in zip(acc, d))
        out += acc
    return out[:klen]


def cbc(calg, key, iv, dati):
    if calg == 0x6603:
        return DES3.new(key, DES3.MODE_CBC, iv).encrypt(dati)
    return AES.new(key, AES.MODE_CBC, iv).encrypt(dati)


def masterkey_file(chiave64, passphrase, halg=0x800E, calg=0x6610, rounds=7, guid="0" * 8 + "-0000-0000-0000-" + "0" * 12,
                   mk_blob=None):
    """File Protect/<SID>/<guid>: il chiaro è hmac_salt(16) + hmac + [riempimento] + chiave(64),
    allineato al blocco; la chiave sta sempre in coda (com'è nei file di Windows)."""
    if mk_blob is None:
        hashname, hlen, _ = HASH[halg]
        klen, ivlen = CIPHER[calg]
        salt, hsalt = os.urandom(16), os.urandom(16)
        k = hmac.new(passphrase, hsalt, hashname).digest()
        firma = hmac.new(k, chiave64, hashname).digest()
        corpo = hsalt + firma
        corpo += b"\x00" * (-(len(corpo) + 64) % ivlen)
        chiaro = corpo + chiave64
        der = kdf(hashname, passphrase, salt, klen + ivlen, rounds)
        mk_blob = struct.pack("<I16sIII", 2, salt, rounds, halg, calg) + cbc(calg, der[:klen], der[klen:], chiaro)
    testa = b"\x02\x00\x00\x00" + bytes(8) + guid.encode("utf-16-le").ljust(72, b"\x00") + bytes(12)
    return testa + struct.pack("<QQQQ", len(mk_blob), 0, 0, 0) + mk_blob


def sessione(chiave_mk, nonce, hashname, entropy, verif, tipo):
    k = hashlib.sha1(chiave_mk).digest()
    if tipo == 2:
        return hmac.new(k, nonce + entropy + verif, hashname).digest()
    blocco = HASH[0x8004 if hashname == "sha1" else 0x800E][2]
    base = k.ljust(blocco, b"\x00")
    interno = hashlib.new(hashname, bytes(b ^ 0x36 for b in base) + nonce).digest()
    return hashlib.new(hashname, bytes(b ^ 0x5C for b in base) + interno + entropy + verif).digest()


def deriva(h, klen, hashname):
    """CryptDeriveKey: se l'hash è più corto della chiave si concatenano H(ipad) e H(opad)."""
    if len(h) >= klen:
        return h[:klen]
    ip = bytes(b ^ 0x36 for b in h.ljust(64, b"\x00"))
    op = bytes(b ^ 0x5C for b in h.ljust(64, b"\x00"))
    return (hashlib.new(hashname, ip).digest() + hashlib.new(hashname, op).digest())[:klen]


def blob_dpapi(chiave_mk, guid_bytes, chiaro, halg=0x800E, calg=0x6610, tipo=2, entropy=b"", data=None, firma_rotta=False):
    hashname = HASH[halg][0]
    klen, ivlen = CIPHER[calg]
    salt, hfield = os.urandom(16), os.urandom(20)
    if data is None:
        key = deriva(sessione(chiave_mk, salt, hashname, entropy, b"", tipo), klen, hashname)
        pad = -len(chiaro) % ivlen or ivlen
        data = cbc(calg, key, b"\x00" * ivlen, chiaro + bytes([pad]) * pad)
    provider = b"\xd0\x8c\x9d\xdf\x01\x15\xd1\x11\x8c\x7a\x00\xc0\x4f\xc2\x97\xeb"
    b = b"\x01\x00\x00\x00" + provider + struct.pack("<I", 1) + guid_bytes + struct.pack("<II", 0, 0)
    b += struct.pack("<II", calg, klen * 8) + struct.pack("<I", 16) + salt + struct.pack("<I", 0)
    b += struct.pack("<II", halg, HASH[halg][1] * 8) + struct.pack("<I", len(hfield)) + hfield
    b += struct.pack("<I", len(data)) + data
    firma = sessione(chiave_mk, hfield, hashname, entropy, b[20:], tipo)
    if firma_rotta:
        firma = bytes([firma[0] ^ 1]) + firma[1:]
    return b + struct.pack("<I", len(firma)) + firma


def mk_sbloccata(chiave64, guid_bytes):
    mk = D.MasterKey(masterkey_file(chiave64, b"p" * 20, guid=S._guid_stringa(guid_bytes)))
    mk.chiave = chiave64
    return {mk.guid.lower(): mk}


# ------------------------------------------------------------ caso finto

class CasoFinto:
    """Il minimo di casodb.Caso che dpapi usa: tabelle sorgente ed estratto, lookup, immagine."""

    def __init__(self, cartella: Path, righe=(), estratti=()):
        self.cartella = cartella
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE sorgente(sorgente_id INTEGER PRIMARY KEY, percorso TEXT, nome TEXT, tipo TEXT,"
                        " copia_shadow INTEGER, cancellato INTEGER)")
        self.db.execute("CREATE TABLE estratto(sorgente_id INTEGER, percorso_locale TEXT)")
        for i, pv in enumerate(righe, 1):
            self.db.execute("INSERT INTO sorgente VALUES (?,?,?,'file',NULL,0)", (i, pv, pv.rsplit("/", 1)[-1]))
        for sid, locale in estratti:
            self.db.execute("INSERT INTO estratto VALUES (?,?)", (sid, locale))

    def info_sorgente(self, sid):
        return self.db.execute("SELECT * FROM sorgente WHERE sorgente_id=?", (sid,)).fetchone()

    def cerca_sorgente(self, pv):
        r = self.db.execute("SELECT sorgente_id FROM sorgente WHERE percorso=?", (pv,)).fetchone()
        return r[0] if r else None

    def partizione_di(self, sid):
        return {"settore_inizio": 2048}

    def percorso_immagine(self):
        return "/finta/immagine.raw"


class EsFinto:
    def __init__(self):
        self.avvisi = []

    def avviso(self, msg, dove=None):
        self.avvisi.append(msg)


# ------------------------------------------------------------ prove

class ProvaMasterKey(unittest.TestCase):
    def test_sha1_3des_e_sha512_aes(self):
        chiave = os.urandom(64)
        for halg, calg in ((0x8004, 0x6603), (0x800E, 0x6610), (0x8004, 0x6610)):
            with self.subTest(halg=hex(halg), calg=hex(calg)):
                pw = hashlib.sha1("segreta".encode("utf-16-le")).digest()
                pp = hmac.new(pw, (SID + "\0").encode("utf-16-le"), hashlib.sha1).digest()
                mk = D.MasterKey(masterkey_file(chiave, pp, halg, calg))
                self.assertEqual(mk.decifra(SID, pw, False), chiave)
                self.assertIsNone(D.MasterKey(masterkey_file(chiave, pp, halg, calg)).decifra(SID, b"x" * 20, False))

    def test_intestazioni_illeggibili(self):
        self.assertIsNone(D.MasterKey(masterkey_file(b"", b"", mk_blob=b"")).decifra_macchina(b"k" * 20))
        rounds_zero = struct.pack("<I16sIII", 2, bytes(16), 0, 0x800E, 0x6610) + bytes(160)
        self.assertIsNone(D.MasterKey(masterkey_file(b"", b"", mk_blob=rounds_zero)).decifra_macchina(b"k" * 20))
        corto = struct.pack("<I16sIII", 2, bytes(16), 1, 0x800E, 0x6610) + bytes(16)
        self.assertIsNone(D.MasterKey(masterkey_file(b"", b"", mk_blob=corto)).decifra_macchina(b"k" * 20))
        disallineato = struct.pack("<I16sIII", 2, bytes(16), 1, 0x800E, 0x6610) + bytes(150)
        self.assertIsNone(D.MasterKey(masterkey_file(b"", b"", mk_blob=disallineato)).decifra_macchina(b"k" * 20))


class ProvaBlob(unittest.TestCase):
    def setUp(self):
        self.chiave, self.guid = os.urandom(64), os.urandom(16)
        self.mks = mk_sbloccata(self.chiave, self.guid)

    def test_varianti(self):
        for halg, calg, tipo in ((0x800E, 0x6610, 2), (0x800E, 0x6610, 1), (0x8004, 0x6610, 2), (0x8004, 0x6603, 1)):
            with self.subTest(halg=hex(halg), calg=hex(calg), tipo=tipo):
                b = blob_dpapi(self.chiave, self.guid, b"chiaro di prova", halg, calg, tipo, entropy=b"e")
                self.assertEqual(D.decifra_blob_dpapi(b, self.mks, entropy=b"e"), b"chiaro di prova")
                self.assertIsNone(D.decifra_blob_dpapi(b, self.mks, entropy=b"altra"))

    def test_errori(self):
        self.assertIsNone(D.decifra_blob_dpapi(b"\x01\x00", self.mks))                       # troncato
        self.assertIsNone(D.decifra_blob_dpapi(blob_dpapi(self.chiave, os.urandom(16), b"x"), self.mks))   # mk ignota
        self.assertIsNone(D.decifra_blob_dpapi(blob_dpapi(self.chiave, self.guid, b"x", data=bytes(17)), self.mks))
        self.assertIsNone(D.decifra_blob_dpapi(blob_dpapi(self.chiave, self.guid, b"x", firma_rotta=True), self.mks))

    def test_aes_gcm(self):
        k = os.urandom(32)
        v = S.cifra_v10(k, "ciao")
        self.assertEqual(D.decifra_aes_gcm(k, v), b"ciao")
        self.assertIsNone(D.decifra_aes_gcm(k, b"v99" + v[3:]))
        self.assertIsNone(D.decifra_aes_gcm(k, b"v10" + bytes(10)))
        self.assertIsNone(D.decifra_aes_gcm(k, v[:-1] + bytes([v[-1] ^ 1])))


class ProvaSamSecurity(unittest.TestCase):
    def test_hashed_bootkey_rotto(self):
        bk = D.bootkey_da_system(S.stub_system())
        f = bytearray(S.f_rc4(bk))
        f[-1] ^= 0xFF                                       # checksum RC4 alterato
        self.assertIsNone(D.hashed_bootkey(S.stub_sam(f=bytes(f)), bk))
        f_aes = bytearray(S.f_aes(bk))
        struct.pack_into("<I", f_aes, 0x68 + 12, 4096)      # lunghezza oltre i dati
        self.assertIsNone(D.hashed_bootkey(S.stub_sam(f=bytes(f_aes)), bk))
        self.assertIsNone(D.hashed_bootkey(S.stub_sam(f=bytes(0x68) + bytes([9]) + bytes(60)), bk))

    def test_security(self):
        bk = D.bootkey_da_system(S.stub_system())
        mk, uk = os.urandom(20), os.urandom(20)
        sec = S.stub_security(bk, mk, uk)
        self.assertEqual(D.dpapi_system_da_security(S.stub_system(), sec), (mk, uk))
        # PolEKList senza valore di default, e niente PolAcDmN
        vuoto = S._StubHive({r"\Policy\PolEKList": S._Key([S._Val("altro", b"x")])})
        self.assertIsNone(D.dpapi_system_da_security(S.stub_system(), vuoto))
        # Windows vecchi: PolAcDmN al posto di PolEKList
        vecchio = S._StubHive({r"\Policy\PolAcDmN": sec._k[r"\Policy\PolEKList"],
                               r"\Policy\Secrets\DPAPI_SYSTEM\CurrVal": sec._k[r"\Policy\Secrets\DPAPI_SYSTEM\CurrVal"]})
        self.assertEqual(D.dpapi_system_da_security(S.stub_system(), vecchio), (mk, uk))
        # bootkey assente (manca una classe LSA)
        self.assertIsNone(D.dpapi_system_da_security(S.stub_system(manca="GBG"), sec))
        # bootkey sbagliato: PolEKList indecifrabile o troppo corto
        altro = S.stub_system(classi=("ffffffff", "eeeeeeee", "dddddddd", "cccccccc"))
        self.assertIsNone(D.dpapi_system_da_security(altro, sec))
        # chiave LSA giusta ma DPAPI_SYSTEM assente (segreto LSA None -> eccezione gestita)
        senza = S._StubHive({r"\Policy\PolEKList": sec._k[r"\Policy\PolEKList"]})
        self.assertIsNone(D.dpapi_system_da_security(S.stub_system(), senza))
        # DPAPI_SYSTEM troppo corto
        corto = S.stub_security(bk, b"m" * 4, b"")
        self.assertIsNone(D.dpapi_system_da_security(S.stub_system(), corto))


class ProvaV20Sistema(unittest.TestCase):
    """prepara_v20_sistema e chiave_browser_v20, con il materiale sintetico di sintetici.crea_v20."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.es = EsFinto()
        self.uk, self.mk = os.urandom(20), os.urandom(20)
        self.chiave_u, self.guid_u = os.urandom(64), os.urandom(16)
        self.login = self.base / "Users" / "mario" / "Login Data"

    def tearDown(self):
        self.tmp.cleanup()

    def _registro(self, sec=None):
        bk = D.bootkey_da_system(S.stub_system())
        return S._registro_fittizio(S.stub_system(), sec or S.stub_security(bk, self.mk, self.uk))

    def test_esiti(self):
        caso = CasoFinto(self.base)
        self.assertIn("non trovate", D.prepara_v20_sistema(caso, self.es, self.login)[2])
        chiave_b, appb = S.crea_v20(self.base, self.chiave_u, self.guid_u, self.uk, 3)
        with mock.patch.dict(sys.modules, {"registro": None}):
            self.assertEqual(D.prepara_v20_sistema(caso, self.es, self.login)[2], "registro non disponibile")
        with mock.patch.dict(sys.modules, {"registro": self._registro()}):
            with mock.patch.object(D, "_estratto", return_value=None):
                self.assertIn("non estratti", D.prepara_v20_sistema(caso, self.es, self.login)[2])
            with mock.patch.object(D, "_estratto", side_effect=S._estratto_finto):
                mks, ksp, nota = D.prepara_v20_sistema(caso, self.es, self.login)
                self.assertEqual(len(ksp), 1, nota)
                with mock.patch.object(D, "dpapi_system_da_security", return_value=None):
                    self.assertIn("DPAPI_SYSTEM", D.prepara_v20_sistema(caso, self.es, self.login)[2])
                with mock.patch.object(D, "dpapi_system_da_security", return_value=(b"a" * 20, b"b" * 20)):
                    self.assertIn("nessuna master key", D.prepara_v20_sistema(caso, self.es, self.login)[2])
                with mock.patch.object(D, "dpapi_system_da_security", side_effect=ValueError("rotto")):
                    self.assertIn("errore", D.prepara_v20_sistema(caso, self.es, self.login)[2])
                self.assertTrue(self.es.avvisi)
        mks_u = mk_sbloccata(self.chiave_u, self.guid_u)
        ls = {"os_crypt": {"app_bound_encrypted_key": appb}}
        self.assertEqual(D.chiave_browser_v20(ls, mks, mks_u, ksp), (chiave_b, "livello 3"))
        chiave, stato = D.chiave_browser_v20(ls, mks, mks_u, [os.urandom(32)])     # KSP sbagliata
        self.assertIsNone(chiave)
        self.assertIn("nessuna variante", stato)

    def test_in_flusso_dall_immagine(self):
        """Master key di sistema e SystemKeys letti dall'immagine (finta) invece che dal disco."""
        appoggio = Path(self.tmp.name) / "appoggio"
        S.crea_v20(appoggio, self.chiave_u, self.guid_u, self.uk, 4)
        file_img = {}
        righe = []
        for f in sorted(appoggio.rglob("*")):
            if f.is_file():
                pv = f.relative_to(appoggio).as_posix()
                righe.append(pv)
                file_img[len(righe)] = f.read_bytes()
        # una master key illeggibile, una troppo corta, un nome non GUID, un SystemKeys vuoto
        extra = {"Windows/System32/Microsoft/Protect/S-1-5-18/11111111-2222-3333-4444-555555555555":
                 bytes(12) + b"\x00\xd8" + bytes(200),
                 "Windows/System32/Microsoft/Protect/S-1-5-18/aaaaaaaa-2222-3333-4444-555555555555": b"corta",
                 "Windows/System32/Microsoft/Protect/S-1-5-18/Preferred": bytes(24),
                 "ProgramData/Microsoft/Crypto/SystemKeys/vuoto": b""}
        for pv, dati in extra.items():
            righe.append(pv)
            file_img[len(righe)] = dati
        caso = CasoFinto(self.base, righe)
        lontano = Path("/nonesiste/Users/mario/Login Data")
        with mock.patch.object(D, "_leggi_dall_immagine", side_effect=lambda c, sid: file_img.get(sid)):
            mks = D.carica_masterkeys_sistema(caso, lontano)
            self.assertEqual(len(mks), 1)
            self.assertEqual(D.sblocca_masterkeys_sistema(mks, self.mk, self.uk), 1)
            self.assertEqual(len(D.carica_chiavi_ksp(caso, lontano, mks)), 1)

    def test_master_key_illeggibile_sul_disco(self):
        prot = self.base / "Windows" / "System32" / "Microsoft" / "Protect" / "S-1-5-18"
        prot.mkdir(parents=True)
        (prot / "11111111-2222-3333-4444-555555555555").write_bytes(b"corta")
        self.assertEqual(D.carica_masterkeys_sistema(CasoFinto(self.base), self.login), {})


class ProvaLocalState(unittest.TestCase):
    def test_chiave_aes(self):
        es = EsFinto()
        self.assertEqual(D.chiave_aes_da_local_state({}, {}, es), (None, "nessuna chiave app-bound"))
        self.assertEqual(D.chiave_aes_da_local_state({"os_crypt": {"app_bound_encrypted_key": "x"}}, {}, es),
                         (None, "chiave App-Bound presente"))
        self.assertEqual(D.chiave_aes_da_local_state({"os_crypt": {"encrypted_key": "abc"}}, {}, es)[0], None)
        senza = base64.b64encode(b"XXXXX" + bytes(40)).decode()
        self.assertIsNone(D.chiave_aes_da_local_state({"os_crypt": {"encrypted_key": senza}}, {}, es)[0])
        chiave, guid = os.urandom(64), os.urandom(16)
        aes = os.urandom(32)
        enc = base64.b64encode(b"DPAPI" + blob_dpapi(chiave, guid, aes)).decode()
        self.assertEqual(D.chiave_aes_da_local_state({"os_crypt": {"encrypted_key": enc}},
                                                     mk_sbloccata(chiave, guid), es)[0], aes)

    def test_leggi_dall_immagine(self):
        caso = CasoFinto(Path("/"), ["Users/mario/f"])
        finto = types.ModuleType("immagine")

        class Immagine:
            def __init__(self, p):
                self.p = p

            def leggi(self, settore, voce):
                return b"dati" if settore == 2048 else None
        finto.Immagine = Immagine
        with mock.patch.dict(sys.modules, {"immagine": finto}):
            with mock.patch.object(CasoFinto, "info_sorgente", return_value={"voce_mft": 5}):
                self.assertEqual(D._leggi_dall_immagine(caso, 1), b"dati")
            with mock.patch.object(CasoFinto, "partizione_di", return_value=None):
                self.assertIsNone(D._leggi_dall_immagine(caso, 1))
            with mock.patch.object(CasoFinto, "percorso_immagine", side_effect=OSError):
                self.assertIsNone(D._leggi_dall_immagine(caso, 1))
        self.assertIsNone(D.contenuto_sul_volume(caso, "non/c/e"))

    def test_user_data(self):
        self.assertIsNone(D._cartella_user_data(Path("/nonesiste/Login Data")))
        righe = ["AppX/Edge/Profilo/Default/Network/Cookies", "AppX/Edge/Profilo/Local State",
                 "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Cookies", "Cookies"]
        caso = CasoFinto(Path("/"), righe)
        self.assertEqual(D.base_user_data_volume(caso, 1), "AppX/Edge/Profilo")
        self.assertEqual(D.base_user_data_volume(caso, 3), "Users/mario/AppData/Local/Google/Chrome/User Data")
        self.assertIsNone(D.base_user_data_volume(caso, 4))
        self.assertIsNone(D.base_user_data_volume(caso, 99))
        # Local State letto dal caso in flusso; JSON rotto
        with mock.patch.object(D, "_leggi_dall_immagine", return_value=b'{"os_crypt": {}}'):
            self.assertEqual(D.carica_local_state(Path("/nonesiste/x/Cookies"), caso, EsFinto(), 1), {"os_crypt": {}})
        with mock.patch.object(D, "_leggi_dall_immagine", return_value=b"{rotto"):
            self.assertIsNone(D.carica_local_state(Path("/nonesiste/x/Cookies"), caso, EsFinto(), 1))

    def test_sid_da_protect(self):
        caso = CasoFinto(Path("/"), ["Users/mario/AppData/Roaming/Microsoft/Protect/s-1-5-21-1-2-3-1000/abc"])
        self.assertIsNone(D._sid_da_protect(caso))        # SID in minuscolo: non accettato
        caso = CasoFinto(Path("/"), [f"Users/mario/AppData/Roaming/Microsoft/Protect/{SID}/abc"])
        self.assertEqual(D._sid_da_protect(caso), SID)
        self.assertIsNone(D._sid_da_protect(CasoFinto(Path("/"))))


if __name__ == "__main__":
    unittest.main(verbosity=1)
