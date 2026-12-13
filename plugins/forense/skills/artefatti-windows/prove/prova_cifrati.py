# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `cifrati` con un volume FAT16 sintetico (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_cifrati.py

Archivi e contenitori cifrati costruiti in codice (ZIP ZipCrypto e AES, 7z, RAR 4 e 5, KeePass, PGP, OpenSSL, Office e PDF
cifrati), uno ZIP non cifrato e un file casuale in cartella di cache (che NON devono essere segnalati), un contenitore
casuale senza firma (euristica, confidenza bassa), e file e cartelle di strumenti di cifratura della tabella.
"""
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici as S   # noqa: E402
import casodb           # noqa: E402

sys.path.insert(0, str(S.SCRIPT_ART))
import cifrati          # noqa: E402


def _args(**kw):
    base = dict(limite_contenitore=64, senza_entropia=False, senza_strumenti=False, tabella_strumenti=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def _fin(dati: bytes):
    return cifrati.fc.Finestra(cifrati.fc.LettoreMemoria(dati), 1 << 20)


def _inietta(caso_dir: Path, tipo_nome: str, gruppo: str, campi, parser: str, valori: dict):
    """Inserisce un hit sintetico di un altro parser (Prefetch, Installed Programs) nel caso, per i rami derivati di `dopo`."""
    c = casodb.apri(caso_dir)
    es = c.inizia_esecuzione(parser=parser, ambito="P1")
    tipo = c.definisci_tipo(tipo_nome, gruppo, campi, parser=parser)
    sid = c.partizione("P1")["sorgente_id"]
    es.hit(tipo, valori, sid, posizione="file")
    es.chiudi()
    c.chiudi()

CASUALE = S.casuale(512 * 600)            # 300 KiB, multiplo di 512, senza firma
FILE = {
    "Users/mario/Documents/zipcrypto.zip": S.zip_cifrato(),
    "Users/mario/Documents/aes.zip": S.zip_cifrato(aes=True),
    "Users/mario/Documents/normale.zip": S._zip({"a.txt": b"testo in chiaro"}),
    "Users/mario/Documents/archivio.7z": S.sette_zip(),
    "Users/mario/Documents/vecchio.rar": S.rar4(),
    "Users/mario/Documents/nuovo.rar": S.rar5(),
    "Users/mario/Documents/rar_in_chiaro.rar": S.rar5(cifrato_file=False),
    "Users/mario/Documents/pass.kdbx": S.keepass(),
    "Users/mario/Documents/lettera.asc": b"-----BEGIN PGP MESSAGE-----\n\nhQEMA" + b"A" * 100 + b"\n-----END PGP MESSAGE-----\n",
    "Users/mario/Documents/openssl.dat": b"Salted__" + S.casuale(2000),
    "Users/mario/Documents/ufficio.docx": S.ooxml_cifrato(),
    "Users/mario/Documents/ufficio.doc": S.doc_ole(cifrato=True),
    "Users/mario/Documents/chiaro.doc": S.doc_ole(),
    "Users/mario/Documents/protetto.pdf": S.pdf(cifrato=True),
    "Users/mario/Documents/aperto.pdf": S.pdf(),
    "Users/mario/Documents/volume.dat": CASUALE,
    "Users/mario/Documents/piccolo.dat": S.casuale(1024),
    "Users/mario/Pictures/foto.jpg": S.jpeg() + S.casuale(300000),
    "Users/mario/Downloads/veracrypt.exe": b"MZ" + b"\x00" * 100,
    "Users/mario/Downloads/cancellato.zip": S.zip_cifrato(),
    "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/f_000001": S.casuale(512 * 600, seme=3),
    "Users/mario/AppData/Roaming/Mozilla/cifrato.zip": S.zip_cifrato(),
    "Program Files/CCleaner/CCleaner64.exe": b"MZ" + b"\x00" * 100,
    "Program Files/Tor Browser/Browser/firefox.exe": b"MZ" + b"\x00" * 100,
}
CANCELLATI = frozenset({"Users/mario/Downloads/cancellato.zip"})
E, T = "Encrypted Files", "Encryption / Anti-forensics Tools"


class ProvaCifrati(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        (base / "disco.img").write_bytes(S.crea_fat(FILE, CANCELLATI))
        cls.caso = S.crea_caso(base, base / "disco.img")
        # un hit Prefetch già presente per VERACRYPT.EXE: il parser deve riportarne esecuzioni e ultima data
        _inietta(cls.caso, "Prefetch Files - Windows 8/10/11", "Operating System",
                 [casodb.Campo("Application Name", "testo", ruolo="programma"),
                  casodb.Campo("Application Run Count", "intero", ruolo="conteggio"),
                  casodb.Campo("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione")],
                 "prefetch",
                 {"Application Name": "VERACRYPT.EXE", "Application Run Count": 4,
                  "Last Run Date/Time - UTC (yyyy-mm-dd)": __import__("tempo").da_epoch(1588759845)})
        cls.codice, cls.riep, cls.err = S.lancia("cifrati.py", cls.caso)
        cls.enc, cls.tool = S.hit(cls.caso, E), S.hit(cls.caso, T)
        cls.nomi = {h["File Name"] for h in cls.enc}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_uscita(self):
        self.assertEqual(self.codice, 0, self.err)
        self.assertEqual((self.riep["stato"], self.riep["n_errori"], self.riep["completo"]), ("riuscita", 0, True))

    def test_struttura_dichiarata(self):
        atteso = {"zipcrypto.zip": "ZipCrypto", "aes.zip": "AES", "archivio.7z": "AES", "vecchio.rar": "RAR", "nuovo.rar": "RAR",
                  "pass.kdbx": "KeePass", "lettera.asc": "PGP", "openssl.dat": "OpenSSL", "ufficio.docx": "Office", "ufficio.doc": "Office",
                  "protetto.pdf": "AES-128"}
        for nome, parola in atteso.items():
            h = S.per_nome(self.enc, "File Name", nome)
            self.assertIn(parola.lower(), (h["Cifratura"] + " " + h["Detected File Type"]).lower(), (nome, h))
            self.assertEqual(h["Confidenza"], "alta", nome)
            self.assertEqual(len(h["SHA-256 Hash"]), 64)

    def test_falsi_positivi_evitati(self):
        for nome in ("normale.zip", "rar_in_chiaro.rar", "chiaro.doc", "aperto.pdf", "piccolo.dat", "foto.jpg", "f_000001"):
            self.assertNotIn(nome, self.nomi, nome)
        self.assertNotIn("cifrato.zip", self.nomi)               # sotto AppData: fuori dall'ambito

    def test_euristica_marcata(self):
        h = S.per_nome(self.enc, "File Name", "volume.dat")
        self.assertEqual((h["Metodo di rilevamento"], h["Confidenza"]), ("euristica", "bassa"))
        self.assertGreater(h["Entropia (bit/byte)"], 7.99)

    def test_cancellato(self):
        self.assertEqual(S.per_nome(self.enc, "File Name", "cancellato.zip")["_recuperato"], 1)

    def test_strumenti(self):
        per = {h["Software"]: h for h in self.tool}
        self.assertEqual(per["VeraCrypt"]["Rilevato da"], "nome di file")
        self.assertEqual(per["VeraCrypt"]["Esecuzioni (Prefetch)"], 4)             # dal Prefetch iniettato
        self.assertIn("2020", per["VeraCrypt"]["Ultima esecuzione (Prefetch)"])
        self.assertEqual(per["CCleaner"]["Categoria"], "pulizia tracce")
        self.assertIn("Tor Browser", per)
        self.assertEqual(len(self.tool), 3)
        # nessun hit "Installed Programs": un avviso lo dice
        import casodb
        c = casodb.apri(self.caso, sola_lettura=True)
        avvisi = [r["messaggio"] for r in c.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]
        c.chiudi()
        self.assertTrue(any("Installed Programs" in a for a in avvisi), avvisi)

    def test_opzioni_e_rilancio(self):
        prima = (len(self.enc), len(self.tool))
        S.lancia("cifrati.py", self.caso)
        self.assertEqual(prima, (len(S.hit(self.caso, E)), len(S.hit(self.caso, T))))         # nessun doppione
        S.lancia("cifrati.py", self.caso, "--senza-entropia")
        self.assertNotIn("volume.dat", {h["File Name"] for h in S.hit(self.caso, E)})
        S.lancia("cifrati.py", self.caso, "--appdata")
        self.assertIn("cifrato.zip", {h["File Name"] for h in S.hit(self.caso, E)})
        self.assertNotIn("f_000001", {h["File Name"] for h in S.hit(self.caso, E)})           # cache esclusa anche con --appdata
        S.lancia("cifrati.py", self.caso, "--appdata", "--con-cache")
        self.assertIn("f_000001", {h["File Name"] for h in S.hit(self.caso, E)})
        # --senza-strumenti: nessun hit "Encryption / Anti-forensics Tools"
        S.lancia("cifrati.py", self.caso, "--senza-strumenti")
        self.assertEqual(len(S.hit(self.caso, T)), 0)
        S.lancia("cifrati.py", self.caso)                                           # ripristina lo stato per gli altri test


class ProvaAnalizzaStrutture(unittest.TestCase):
    """Rami di riconoscimento della struttura chiamati direttamente (nessuna evidenza reale)."""

    def test_zip_descrittore_dati(self):
        nome = b"a.txt"
        hdr = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0x0009, 8, 0, 0, 0, 0, 100, len(nome), 0) + nome
        d = cifrati.esamina_zip(_fin(hdr + b"\x7f" * 50), len(hdr) + 50, 1 << 26)
        self.assertIn("prima voce", d)

    def test_7z_rami(self):
        def sz(corpo):
            h = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 2 + b"\x00" * 4 + struct.pack("<QQ", 0, len(corpo)) + b"\x00" * 4
            return h + corpo
        self.assertIsNone(cifrati.esamina_7z(_fin(b"7z\xbc\xaf"), 4))                      # troppo corto
        self.assertIsNone(cifrati.esamina_7z(_fin(sz(b"")), 32))                           # n = 0
        self.assertIn("nomi dei file leggibili", cifrati.esamina_7z(_fin(sz(b"\x01" + b"\x06\xf1\x07\x01" + b"\x00" * 8)), 32 + 13))
        self.assertIsNone(cifrati.esamina_7z(_fin(sz(b"\x17" + b"\x00" * 8)), 32 + 9))      # \x17 senza marcatore
        self.assertIsNone(cifrati.esamina_7z(_fin(sz(b"\x02" + b"\x00" * 8)), 32 + 9))      # altro: nessuna cifratura

    def test_rar4_rami(self):
        self.assertIn("intestazioni cifrate", cifrati.esamina_rar(_fin(S.rar4(cifrato_testata=True)), 200, 1 << 26))
        self.assertIsNone(cifrati.esamina_rar(_fin(b"Rar!\x1a\x07\x00" + b"\x00\x00\x00"), 100, 1 << 26))   # header troncato
        tronco = b"Rar!\x1a\x07\x00" + struct.pack("<HBHH", 0, 0x74, 0, 0) + b"\x00" * 4   # size = 0 < 7
        self.assertIsNone(cifrati.esamina_rar(_fin(tronco), 100, 1 << 26))

    def test_rar5_rami(self):
        base = b"Rar!\x1a\x07\x01\x00"
        self.assertIsNone(cifrati.esamina_rar(_fin(base + b"xx"), 100, 1 << 26))                            # h0 < 8
        self.assertIsNone(cifrati.esamina_rar(_fin(base + b"\x00\x00\x00\x00\x00" + b"\x00" * 10), 100, 1 << 26))  # hsize = 0
        enc = base + b"\x00\x00\x00\x00" + b"\x02" + b"\x04\x00" + b"\x00" * 10         # blocco tipo 4
        self.assertIn("intestazioni cifrate", cifrati.esamina_rar(_fin(enc), 100, 1 << 26))
        zero = base + b"\x00\x00\x00\x00" + b"\x04" + b"\x02\x01\x01\x00" + b"\x00" * 10  # file, record extra con n = 0
        self.assertIsNone(cifrati.esamina_rar(_fin(zero), 100, 1 << 26))
        self.assertIsNone(cifrati.esamina_rar(_fin(b"Rar!\x1a\x07\x02" + b"\x00" * 8), 16, 1 << 26))        # firma sconosciuta

    def test_pgp_binario(self):
        self.assertIsNone(cifrati.esamina_pgp(b"\x00", "gpg"))
        pkt = bytes([0xC0 | 0x01]) + b"\x00" * 10                                     # nuovo formato, tag 1 (PKESK)
        self.assertIn("tipo 1", cifrati.esamina_pgp(pkt, "gpg"))

    def test_vari(self):
        self.assertIn("age", cifrati.esamina_vari(b"age-encryption.org/v1\n" + b"\x00" * 10))
        self.assertIn("PKCS#8", cifrati.esamina_vari(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"))
        self.assertIn("PEM tradizionale", cifrati.esamina_vari(b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"))
        self.assertIn("PuTTY", cifrati.esamina_vari(b"PuTTY-User-Key-File-3: ssh-rsa\nEncryption: aes256-cbc\n"))

    def test_analizza_ole_troppo_grande_e_rotto(self):
        self.assertIsNone(cifrati.analizza({"estensione": "doc"}, _fin(S.doc_ole()), 100, _args(limite_contenitore=0)))
        rotto = cifrati.fc.FIRMA_OLE + b"\x00" * 10
        self.assertIsNone(cifrati.analizza({"estensione": "doc"}, _fin(rotto), len(rotto), _args()))

    def test_analizza_firme(self):
        kdb = bytes.fromhex("03d9a29a65fb4bb5") + b"\x00" * 200
        self.assertIn("KDB", cifrati.analizza({"estensione": "kdb"}, _fin(kdb), len(kdb), _args())["cifratura"])
        luks = b"LUKS\xba\xbe" + struct.pack(">H", 2) + b"\x00" * 200
        self.assertIn("LUKS", cifrati.analizza({"estensione": "img"}, _fin(luks), len(luks), _args())["cifratura"])
        bl = b"\xeb\x58\x90-FVE-FS-" + b"\x00" * 200
        self.assertIn("BitLocker", cifrati.analizza({"estensione": "img"}, _fin(bl), len(bl), _args())["cifratura"])

    def test_lavora_vuoto(self):
        self.assertIsNone(cifrati.lavora({"estensione": "dat", "dimensione": 100}, cifrati.fc.LettoreMemoria(b""), _args()))


class ProvaStrumentiInstallati(unittest.TestCase):
    """Rami di `dopo` per i programmi installati e per le cartelle di sistema saltate."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        file = {
            "Program Files/VeraCrypt/VeraCrypt.exe": b"MZ" + b"\x00" * 100,
            "Windows/System32/qualcosa.dat": S.casuale(1024),            # cartella di sistema: ramo "continue"
            "Users/mario/Documents/nota.txt": b"ciao",
        }
        (base / "disco.img").write_bytes(S.crea_fat(file))
        cls.caso = S.crea_caso(base, base / "disco.img")
        _inietta(cls.caso, "Installed Programs", "Operating System",
                 [casodb.Campo("Application Name", "testo", ruolo="programma")], "registro-programmi",
                 {"Application Name": "VeraCrypt 1.26"})
        cls.codice, cls.riep, cls.err = S.lancia("cifrati.py", cls.caso)
        cls.tool = S.hit(cls.caso, T)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_programma_installato(self):
        self.assertEqual(self.codice, 0, self.err)
        rilevati = {(h["Software"], h["Rilevato da"]) for h in self.tool}
        self.assertIn(("VeraCrypt", "programma installato"), rilevati)
        self.assertIn(("VeraCrypt", "nome di file"), rilevati)


if __name__ == "__main__":
    unittest.main(verbosity=2)
