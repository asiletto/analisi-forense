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
import gzip
import os
import shutil
import sqlite3
import stat
import io
import struct
import subprocess
import sys
import tarfile
import tempfile
import types
import zipfile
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


# ------------------------------------------------------------------ prescreening in una passata (fiwalk + img_cat)

NS = "http://www.forensicswiki.org/wiki/Category:Digital_Forensics_XML"


def _args_schermo(caso=None, **kw):
    base = dict(limite_contenitore=64, senza_entropia=False, senza_strumenti=False, tabella_strumenti=[], caso=str(caso) if caso else None,
                partizione="P1", ambito=None, riprendi=False, conta=False, senza_schermo=False, soglia_schermo=0, verifica_schermo=0,
                dimensione_max=2 << 30, tutto_il_volume=True, appdata=False, senza_cancellati=False, con_cache=False, modello=[], escludi=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def _oggetto(nome, inode, dim, runs, compresso=False):
    r = "".join(f"<byte_run {a}/>" for a in runs)
    return (f"<fileobject><parent_object><inode>2</inode></parent_object><filename>{nome}</filename><filesize>{dim}</filesize>"
            f"{'<compressed>1</compressed>' if compresso else ''}<inode>{inode}</inode><byte_runs>{r}</byte_runs></fileobject>")


def _dfxml(volumi: dict[int, list[str]], tronca=False) -> str:
    corpo = "".join(f"<volume offset='{o}'><partition_offset>{o}</partition_offset>{''.join(oo)}</volume>" for o, oo in volumi.items())
    t = f"<?xml version='1.0' encoding='UTF-8'?><dfxml xmlns='{NS}' version='1.0'>{corpo}</dfxml>"
    return t[:-60] if tronca else t


def _strumento(cartella: Path, nome: str, corpo: str) -> None:
    f = cartella / nome
    f.write_text(f"#!{sys.executable}\n{corpo}")
    f.chmod(f.stat().st_mode | stat.S_IEXEC)


class _ConStrumenti:
    """Mette in testa al PATH una cartella con `fiwalk` e `img_cat` finti (dati sintetici, niente evidenze)."""

    def __init__(self, xml: str | None, immagine: Path | None = None):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        if xml is not None:
            (base / "uscita.xml").write_text(xml)
            _strumento(base, "fiwalk", f"import sys\nsys.stdout.write(open({str(base / 'uscita.xml')!r}).read())\n")
        if immagine is not None:
            _strumento(base, "img_cat", "import sys\na = sys.argv\ns, e = int(a[a.index('-s') + 1]) if '-s' in a else 0, int(a[a.index('-e') + 1])\n"
                       f"f = open({str(immagine)!r}, 'rb')\nf.seek(s * 512)\nsys.stdout.buffer.write(f.read((e - s + 1) * 512))\n")
        self.base = base

    def __enter__(self):
        self.vecchio = os.environ["PATH"]
        os.environ["PATH"] = str(self.base) + os.pathsep + self.vecchio
        return self

    def __exit__(self, *_):
        os.environ["PATH"] = self.vecchio
        self.tmp.cleanup()


class ProvaSchermoFunzioni(unittest.TestCase):
    """Le funzioni del prescreening, con elenchi di porzioni e immagini sintetici."""

    def test_possibile(self):
        a = _args()
        for t in (b"PK\x03\x04", b"Rar!" + b"\0" * 8, b"%PDF-1.7", b"\0" * 100 + b"%PDF-", b"7z\xbc\xaf\x27\x1c", cifrati.fc.FIRMA_OLE,
                  bytes.fromhex("03d9a29a67fb4bb5"), b"LUKS\xba\xbe\0\0", b"\xeb\x58\x90-FVE-FS-", b"Salted__" + b"\0" * 8,
                  b"-----BEGIN PGP MESSAGE-----"):
            self.assertTrue(cifrati.possibile(t, "dat", len(t), a), t[:12])
        self.assertTrue(cifrati.possibile(bytes([0xC1]) + b"\0" * 8, "gpg", 9, a))                    # pacchetto PGP binario con estensione coerente
        self.assertFalse(cifrati.possibile(b"MZ" + b"\0" * 100, "exe", 102, a))
        self.assertFalse(cifrati.possibile(b"%PD", "txt", 3, a))
        casuale = S.casuale(512 * 600)
        self.assertTrue(cifrati.possibile(casuale, "dat", len(casuale), a))                          # euristica statistica
        self.assertFalse(cifrati.possibile(casuale, "dat", len(casuale), _args(senza_entropia=True)))
        self.assertFalse(cifrati.possibile(casuale, "jpg", len(casuale), a))                         # estensione di formato già codificato

    def test_testa_richiesta(self):
        a = _args()
        self.assertEqual(cifrati.testa_richiesta("dat", 512 * 600, a), 1 << 20 if 512 * 600 > 1 << 20 else 512 * 600)
        self.assertEqual(cifrati.testa_richiesta("dat", 5 << 20, a), 1 << 20)
        self.assertEqual(cifrati.testa_richiesta("dat", 100000, a), 1024)
        self.assertEqual(cifrati.testa_richiesta("dat", 500, a), 500)
        self.assertEqual(cifrati.testa_richiesta("jpg", 5 << 20, a), 1024)

    def test_dato_residente(self):
        def record(dato: bytes, nonres=False, nome=0, usn=b"\x05\x00", attr=True):
            r = bytearray(1024)
            r[0:4] = b"FILE"
            struct.pack_into("<HHH", r, 4, 0x30, 3, 0)
            struct.pack_into("<H", r, 0x14, 0x38)
            r[0x30:0x32] = usn
            off = 0x38
            if attr:
                lung = 0x18 + len(dato)
                struct.pack_into("<IIBBHHH", r, off, 0x10, 0x18 + 8, 0, 0, 0x18, 0, 0)               # un altro attributo, da saltare
                off += 0x20
                struct.pack_into("<II", r, off, 0x80, (lung + 7) // 8 * 8)
                r[off + 8], r[off + 9] = int(nonres), nome
                struct.pack_into("<IH", r, off + 0x10, len(dato), 0x18)
                r[off + 0x18:off + 0x18 + len(dato)] = dato
                off += (lung + 7) // 8 * 8
            struct.pack_into("<I", r, off, 0xFFFFFFFF)
            # correzioni di sequenza: gli ultimi due byte di ogni settore sono il numero di sequenza; gli originali stanno nell'array
            r[0x32:0x34], r[0x34:0x36] = bytes(r[510:512]), bytes(r[1022:1024])
            r[510:512], r[1022:1024] = usn, usn
            return bytes(r)
        dato = b"PK\x03\x04" + b"x" * 40
        self.assertEqual(cifrati.dato_residente(record(dato), len(dato)), dato)
        self.assertIsNone(cifrati.dato_residente(record(dato), len(dato) + 1))               # dimensione discorde
        self.assertIsNone(cifrati.dato_residente(record(dato, nonres=True), len(dato)))        # non residente
        self.assertIsNone(cifrati.dato_residente(record(dato, nome=4), len(dato)))             # solo flussi con nome
        self.assertIsNone(cifrati.dato_residente(record(dato, attr=False), len(dato)))         # nessun $DATA
        self.assertIsNone(cifrati.dato_residente(record(dato, usn=b"\x05\x00")[:511] + b"\x07" + record(dato)[512:], len(dato)))  # sequenza non coerente
        self.assertIsNone(cifrati.dato_residente(b"BAAD" + b"\x00" * 1020, 1))
        self.assertIsNone(cifrati.dato_residente(b"FILE", 1))
        troppo = bytearray(record(dato))
        struct.pack_into("<HH", troppo, 4, 0x30, 9)
        self.assertIsNone(cifrati.dato_residente(bytes(troppo), len(dato)))
        # la correzione è davvero applicata: il dato che attraversa il byte 510 e il byte 1022 ritorna quello originale
        lungo = S.casuale(600, seme=11)
        self.assertEqual(cifrati.dato_residente(record(lungo), 600), lungo)

    def test_comando_img_cat(self):
        self.assertEqual(cifrati.comando_img_cat("i", 0, 5)[-3:], ["-e", "5", "i"])
        self.assertNotIn("-s", cifrati.comando_img_cat("i", 0, 5))
        self.assertEqual(cifrati.comando_img_cat("i", 7, 9)[-5:], ["-s", "7", "-e", "9", "i"])

    def test_dimensione_record(self):
        def boot(v, ok=True):
            b = bytearray(512)
            b[3:11] = b"NTFS    " if ok else b"EXFAT   "
            struct.pack_into("<HB", b, 0x0B, 512, 8)
            struct.pack_into("<b", b, 0x40, v)
            return bytes(b)
        with tempfile.TemporaryDirectory() as d:
            for v, atteso, ok in ((-10, 1024, True), (1, 4096, True), (-12, 4096, True), (-9, None, True), (-10, None, False)):
                img = Path(d) / "img.bin"
                img.write_bytes(b"\x00" * 512 + boot(v, ok))
                with _ConStrumenti(None, img):
                    self.assertEqual(cifrati.dimensione_record("img", 512), atteso, (v, ok))
            with _ConStrumenti(None, Path(d) / "img.bin") as c:
                os.environ["PATH"] = str(c.base / "vuoto")
                self.assertIsNone(cifrati.dimensione_record("img", 512))                      # img_cat assente

    def test_mappa_fiwalk(self):
        r = "file_offset='0' fs_offset='4096' img_offset='1052672' len='3000'"
        xml = _dfxml({
            1048576: [_oggetto("a.bin", 10, 3000, [r]),
                      _oggetto("a.bin:ads", 10, 5, ["file_offset='0' fs_offset='1' img_offset='2' len='5'"]),     # flusso alternativo: ignorato (NTFS)
                      _oggetto("d.bin", 12, 100, ["file_offset='0' fs_offset='1' img_offset='2' len='100'"]),
                      _oggetto("e.bin", 12, 100, ["file_offset='0' fs_offset='9' img_offset='9' len='100'"]),      # stesso inode, altre porzioni
                      _oggetto("f.bin", 13, 100, [r], compresso=True),
                      _oggetto("g.bin", 14, 100, ["file_offset='0' fs_offset='1' img_offset='2' uncompressed_len='100'"]),
                      _oggetto("h.bin", 15, 8192, ["file_offset='0' fill='0' len='8192'"]),
                      _oggetto("i.bin", 16, 50, ["file_offset='0' fs_offset='1' img_offset='5' len='50' type='resident'"]),
                      _oggetto("l.bin", 17, 50, ["file_offset='0' fs_offset='1' img_offset='5' len='50' type='altro'"]),
                      _oggetto("m.bin", 18, "xx", [r]),
                      _oggetto("n.bin", 99, 10, [r]),                                                              # inode non richiesto
                      "<fileobject><filename>senza inode</filename></fileobject>"],
            5000000: [_oggetto("altro_volume.bin", 10, 3000, [r])]})
        with _ConStrumenti(xml):
            m = cifrati.mappa_fiwalk("immagine", 1048576, True, {10, 11, 12, 13, 14, 15, 16, 17, 18})
            nt = cifrati.mappa_fiwalk("immagine", 1048576, False, {10})
        self.assertEqual(m[10], (3000, False, ((0, 3000, 1052672, None, False, False),)))
        self.assertIsNone(m[12])
        self.assertTrue(m[13][1])
        self.assertTrue(m[14][2][0][5])
        self.assertEqual(m[15][2][0][3], 0)
        self.assertTrue(m[16][2][0][4])
        self.assertTrue(m[17][2][0][5])
        self.assertIsNone(m[18])
        self.assertNotIn(11, m)
        self.assertIn(10, nt)                                           # senza NTFS il nome con ':' non è un flusso alternativo
        with _ConStrumenti(_dfxml({1048576: [_oggetto("a.bin", 10, 3000, [r])]}, tronca=True)):
            self.assertIsInstance(cifrati.mappa_fiwalk("immagine", 1048576, True, {10}), dict)       # elenco troncato: nessuna eccezione
        with _ConStrumenti(None) as c:
            os.environ["PATH"] = str(c.base)                            # nessun fiwalk raggiungibile
            self.assertEqual(cifrati.mappa_fiwalk("immagine", 0, True, {1}), {})

    def test_pezzi_della_testa(self):
        riga = {"sorgente_id": 1, "estensione": "dat", "dimensione": 3000}
        a = _args()

        def pezzi(voce, ntfs=True, offset=0, riga=riga):
            return cifrati.pezzi_della_testa(riga, voce, offset, ntfs, a)
        ok = (3000, False, ((0, 3000, 100000, None, False, False),))
        t, p = pezzi(ok)
        self.assertEqual((t.lungh, p), (1024, [(100000, 101024, 0)]))
        self.assertIsNone(pezzi((3000, True, ok[2])))                                      # compresso
        self.assertIsNone(pezzi((2999, False, ok[2])))                                     # dimensione discorde
        self.assertIsNone(pezzi((3000, False, ((0, 3000, 1, None, False, True),))))        # porzione speciale
        res = ((0, 400, 777, None, True, False),)
        r400 = dict(riga, dimensione=400, voce=5)
        self.assertIsNone(pezzi((400, False, res), ntfs=False, riga=r400))                    # residente fuori da NTFS
        self.assertIsNone(pezzi((3000, False, ((500, 2500, 1, None, False, False),))))    # buco all'inizio
        self.assertIsNone(pezzi((3000, False, ((0, 3000, None, None, False, False),))))    # senza posizione nell'immagine
        self.assertIsNone(pezzi((3000, False, ((0, 600, 1, None, False, False),))))        # porzioni che non coprono la testa
        # dato residente (NTFS): si legge il record MFT del file, non la posizione dichiarata da fiwalk
        mft = (((0, 1 << 20, 50000, None, False, False),), 1024)
        t, p = cifrati.pezzi_della_testa(r400, (400, False, res), 0, True, a, mft)
        self.assertEqual((t.residente, t.tamp, t.lungh, t.mancano, p), (True, 1024, 400, 1, [(50000 + 5 * 1024, 50000 + 6 * 1024, 0)]))
        self.assertIsNone(cifrati.pezzi_della_testa(r400, (400, False, res), 0, True, a, None))                  # record MFT sconosciuto
        self.assertIsNone(cifrati.pezzi_della_testa(dict(r400, voce=5000), (400, False, res), 0, True, a, mft))  # oltre la $MFT
        self.assertIsNone(cifrati.pezzi_della_testa(dict(r400, voce=None), (400, False, res), 0, True, a, mft))
        self.assertIsNone(cifrati.pezzi_della_testa(r400, (400, False, res + res), 0, True, a, mft))             # più porzioni
        self.assertIsNone(cifrati.pezzi_della_testa(r400, (400, False, ((0, 400, 777, None, True, True),)), 0, True, a, mft))
        # due porzioni, la prima già coperta e una di riempimento
        t, p = pezzi((3000, False, ((0, 100, 1000, None, False, False), (100, 600, 9999, None, False, False), (700, 2300, None, 0, False, False))))
        self.assertEqual(p, [(1000, 1100, 0), (9999, 10599, 100)])
        self.assertEqual(t.mancano, 2)
        t, p = pezzi((3000, False, ((0, 1500, None, 0, False, False), (0, 100, 1, None, False, False), (1500, 1500, 5, None, False, False))))
        self.assertEqual((t.riempi, p), ([(0, 1024, 0)], []))
        # la testa può essere più corta della prima porzione e la seconda non serve
        t, p = pezzi((3000, False, ((0, 3000, 100000, None, False, False), (3000, 10, 5, None, False, False))))
        self.assertEqual(len(p), 1)

    def test_leggi_teste(self):
        base = bytearray(b"\x00" * (512 * 64))
        base[512 * 8:512 * 8 + 6] = b"PK\x03\x04aa"            # testa di un file cifrabile
        base[512 * 20:512 * 20 + 4] = b"MZ\x90\x00"            # testa di un file qualunque
        with tempfile.TemporaryDirectory() as d:
            img = Path(d) / "img.bin"
            img.write_bytes(bytes(base))
            decisioni = {}
            a = _args()
            t1, t2, t3 = (cifrati._Testa(i, "dat", 1500, 1024) for i in (1, 2, 3))
            for t in (t1, t2, t3):
                t.mancano = 2
            t2.mancano = 1
            t3.riempi = [(600, 424, 7)]
            pezzi = [(512 * 8, 512 * 8 + 600, 0, t1), (512 * 8 + 600, 512 * 8 + 1024, 600, t1),
                     (512 * 20, 512 * 20 + 1024, 0, t2),
                     (512 * 40, 512 * 40 + 100, 0, t3), (512 * 40 + 100, 512 * 40 + 600, 100, t3)]
            with _ConStrumenti(None, img):
                self.assertEqual(cifrati.leggi_teste("img", [], [], None), 0)
                vecchio = cifrati.BLOCCO_SCHERMO
                cifrati.BLOCCO_SCHERMO = 700                        # blocchi più piccoli delle porzioni: una porzione attraversa più blocchi
                try:
                    cifrati.leggi_teste("img", pezzi, [t1, t2, t3], lambda t, b: decisioni.__setitem__(t.sid, b))
                finally:
                    cifrati.BLOCCO_SCHERMO = vecchio
            self.assertTrue(decisioni[1].startswith(b"PK\x03\x04aa"))
            self.assertTrue(cifrati.possibile(decisioni[1], "dat", 1500, a))
            self.assertFalse(cifrati.possibile(decisioni[2], "dat", 1500, a))
            self.assertEqual((decisioni[3][:2], decisioni[3][600:603]), (b"\x00\x00", b"\x07\x07\x07"))
            # un'immagine più corta del previsto: la testa non si completa e il file resta da esaminare
            t4 = cifrati._Testa(4, "dat", 1500, 1024)
            t4.mancano = 1
            with _ConStrumenti(None, img):
                cifrati.leggi_teste("img", [(512 * 70, 512 * 70 + 1024, 0, t4)], [t4], lambda t, b: decisioni.__setitem__(t.sid, b))
            self.assertNotIn(4, decisioni)


class ProvaSchermoIntegrazione(unittest.TestCase):
    """Lo stesso volume con e senza prescreening: stessi riscontri, e rilancio con ripresa."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        (base / "disco.img").write_bytes(S.crea_fat(FILE, CANCELLATI))
        cls.caso = S.crea_caso(base, base / "disco.img")
        cls.strumenti = bool(shutil.which("fiwalk") and shutil.which("img_cat"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _nomi(self):
        return sorted((h["File Name"], h["Cifratura"], h["Metodo di rilevamento"], h["SHA-256 Hash"]) for h in S.hit(self.caso, E))

    def test_stessi_riscontri(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili: il prescreening non si applica")
        c, _, _ = S.lancia("cifrati.py", self.caso, "--senza-schermo")
        self.assertEqual(c, 0)
        senza = self._nomi()
        self.assertGreaterEqual(len(senza), 12)
        c, riep, err = S.lancia("cifrati.py", self.caso, "--soglia-schermo", "0", "--verifica-schermo", "100")
        self.assertEqual(c, 0, err)
        self.assertEqual(self._nomi(), senza)
        self.assertIn("scartati senza icat", err)
        self.assertIn("0 discordanti", err)
        self.assertLess(riep["candidati"], len(FILE))                       # i file scartati non sono candidati
        # rilancio con ripresa: lo schermo si rilegge dal lancio precedente, nessun doppione
        c, riep, err = S.lancia("cifrati.py", self.caso, "--soglia-schermo", "0", "--riprendi")
        self.assertEqual(c, 0, err)
        self.assertIn("ripreso dal lancio precedente", err)
        self.assertEqual(self._nomi(), senza)
        S.lancia("cifrati.py", self.caso)                                   # ripristina (soglia predefinita: niente schermo su pochi file)

    def test_soglia_conta_e_opzioni(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        c, riep, err = S.lancia("cifrati.py", self.caso)                    # pochi file: sotto la soglia, nessuno schermo
        self.assertNotIn("schermo:", err)
        c, riep, err = S.lancia("cifrati.py", self.caso, "--soglia-schermo", "0", "--conta")
        self.assertEqual(c, 0, err)
        self.assertNotIn("schermo:", err)                                   # --conta non legge nulla
        S.lancia("cifrati.py", self.caso)

    def test_prepara_schermo_in_processo(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(senza_schermo=True)), frozenset())
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso, conta=True)), frozenset())
        self.assertEqual(cifrati.prepara_schermo(_args_schermo()), frozenset())                       # senza caso
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso / "inesistente")), frozenset())
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso, soglia_schermo=10 ** 6)), frozenset())
        esclusi = cifrati.prepara_schermo(_args_schermo(self.caso))
        self.assertGreater(len(esclusi), 5)
        log = self.caso / "log" / "cifrati-P1.schermo.json"
        self.assertTrue(log.exists())
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso, riprendi=True)), esclusi)   # dalla memoria del lancio precedente
        log.write_text("non è json")
        self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso, riprendi=True)), esclusi)   # memoria illeggibile: si ricalcola
        solo_vivi = cifrati.prepara_schermo(_args_schermo(self.caso, senza_cancellati=True, tutto_il_volume=False))
        self.assertLessEqual(len(solo_vivi), len(esclusi))

    def test_fiwalk_inutilizzabile(self):
        # un fiwalk che non produce nulla: lo schermo si disattiva e si esamina file per file, senza errori
        with _ConStrumenti(""):
            self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso)), frozenset())
        # un controllo che trova una testa discordante: dopo() lo segnala
        cifrati._STATO_SCHERMO.update(controllati=3, discordi=1)

        class Es:
            avvisi = []

            def avviso(self, m, **_):
                self.avvisi.append(m)
        es = Es()
        cifrati.dopo(es, None, None, _args_schermo(senza_strumenti=True), None)
        cifrati._STATO_SCHERMO.clear()
        self.assertTrue(any("discordanti" in m for m in es.avvisi))


FILE_GZ = {
    "Users/mario/Documents/cifrato.zip.gz": gzip.compress(S.zip_cifrato()),
    "Users/mario/Documents/testo.txt.gz": gzip.compress(b"testo in chiaro, nessuna cifratura. " * 20),
    "Users/mario/Documents/casuale.bin.gz": gzip.compress(CASUALE),                       # contenitore senza firma dentro un gz
    "Users/mario/Documents/rotto.gz": gzip.compress(b"x" * 5000)[:-30],                # gz troncato
    "Users/mario/Documents/grande.txt.gz": gzip.compress(b"niente da vedere\n" * 2000),
    "Users/mario/Documents/uno.txt": b"un file qualunque di testo " * 4,
}


class ProvaSchermoMembriGz(unittest.TestCase):
    """I membri di file .gz (registrati da `archivi`): con e senza schermo gli stessi riscontri; nessun icat per i membri scartati."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        (base / "disco.img").write_bytes(S.crea_fat(FILE_GZ))
        cls.caso = S.crea_caso(base, base / "disco.img")
        cls.strumenti = bool(shutil.which("fiwalk") and shutil.which("img_cat"))
        r = subprocess.run(["uv", "run", str(S.PLUGIN / "skills" / "archivi" / "scripts" / "archivi.py"), "--caso", str(cls.caso),
                            "--partizione", "P1", "--tutto-il-volume"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-500:]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _nomi(self):
        return sorted((h["File Name"], h["Detected File Type"], h["Cifratura"], h["SHA-256 Hash"]) for h in S.hit(self.caso, E))

    def test_membri_gz_stessi_riscontri(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        c, riep0, _ = S.lancia("cifrati.py", self.caso, "--senza-schermo")
        self.assertEqual(c, 0)
        senza = self._nomi()
        self.assertTrue(any("cifrato.zip" in n[0] and n[1] == "Zip" for n in senza), senza)     # il membro cifrato dentro il gz è trovato
        c, riep, err = S.lancia("cifrati.py", self.caso, "--soglia-schermo", "0", "--verifica-schermo", "100")
        self.assertEqual(c, 0, err)
        self.assertEqual(self._nomi(), senza)
        self.assertRegex(err, r"\d+ membri di archivi")
        self.assertIn("0 discordanti", err)
        self.assertLess(riep["candidati"], riep0["candidati"])                                  # i membri scartati non sono candidati
        self.assertEqual((riep["n_errori"], riep0["n_errori"]), (0, 0))

    def test_funzioni_in_processo(self):
        a = _args()
        self.assertIsNone(cifrati.testa_membro_gz(b"non e' un gz", "txt", 2000, a))              # gz illeggibile: nessuna decisione
        self.assertEqual(cifrati.testa_membro_gz(gzip.compress(b"abc" * 1000), "txt", 3000, a), b"abc" * 341 + b"a")
        self.assertIsNone(cifrati.testa_membro_gz(gzip.compress(S.casuale(9000))[:-3000], "txt", 9000, a))   # gz troncato
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        caso = casodb.apri(self.caso, sola_lettura=True)
        try:
            part = caso.partizione("P1")
            args = _args_schermo(self.caso)
            per = cifrati.fc.perimetro_da_argomenti(args)
            membri = cifrati.membri_archivio(caso, part, per, args)
            self.assertGreaterEqual(len(membri), 3)
            vecchio = cifrati.LIMITE_GZ_SCHERMO
            cifrati.LIMITE_GZ_SCHERMO = 10                                                      # tutti i gz oltre il limite: nessun membro
            try:
                self.assertEqual(cifrati.membri_archivio(caso, part, per, args), [])
            finally:
                cifrati.LIMITE_GZ_SCHERMO = vecchio
        finally:
            caso.chiudi()
        esclusi = cifrati.prepara_schermo(_args_schermo(self.caso))
        self.assertTrue(esclusi)
        self._recuperati_fuori_dallo_schermo(esclusi)
        # un membro il cui gz è fatto di sola area compressa residente/sconosciuta resta da esaminare: senza fiwalk nessuno schermo
        with _ConStrumenti(""):
            self.assertEqual(cifrati.prepara_schermo(_args_schermo(self.caso)), frozenset())

    def _recuperati_fuori_dallo_schermo(self, esclusi):
        # un file con la mappa dei blocchi di un recupero ext si legge dalla mappa, non dalle porzioni di fiwalk dello stesso inode:
        # né lui né i membri del suo gz possono essere scartati dallo schermo
        db = sqlite3.connect(self.caso / "caso.db")
        try:
            gz = db.execute("SELECT DISTINCT r.sorgente_id FROM sorgente m JOIN sorgente r ON r.sorgente_id = m.padre_id "
                            "WHERE m.tipo = 'membro_archivio' AND m.sorgente_id IN (%s)" % ",".join(map(str, esclusi))).fetchall()
            self.assertTrue(gz)
            radici = [g for (g,) in gz]
            membri = {m for (m,) in db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id IN (%s)" % ",".join(map(str, radici)))}
            for s in radici:
                db.execute("INSERT INTO sorgente_attributo (sorgente_id, nome, valore) VALUES (?, 'blocchi_ext', '{}')", (s,))
            db.commit()
            ora = cifrati.prepara_schermo(_args_schermo(self.caso))
            self.assertFalse(ora & membri)
            self.assertFalse(ora & set(radici))
        finally:
            db.execute("DELETE FROM sorgente_attributo WHERE nome = 'blocchi_ext'")
            db.commit()
            db.close()


def _marca_cifrato(dati: bytes, nome: str, aes: bool = False) -> bytes:
    """Dichiara cifrata una voce di uno ZIP (bit 0 dei flag, e metodo 99 per AES) nell'intestazione locale e in quella centrale."""
    b, n = bytearray(dati), nome.encode()
    for firma, o_nome, o_flag in ((b"PK\x03\x04", 30, 6), (b"PK\x01\x02", 46, 8)):
        i = b.find(firma)
        while i >= 0:
            if bytes(b[i + o_nome:i + o_nome + len(n)]) == n and struct.unpack_from("<H", b, i + o_nome - 2 - (2 if firma[2] == 3 else 0) * 0)[0] >= 0:
                b[i + o_flag] |= 1
                if aes:
                    struct.pack_into("<H", b, i + o_flag + 2, 99)
            i = b.find(firma, i + 4)
    return bytes(b)


def _zip_misto() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("leggimi.txt", b"testo in chiaro, nessuna cifratura. " * 30)
        z.writestr(zipfile.ZipInfo("dati/casuale.bin"), CASUALE, compress_type=zipfile.ZIP_STORED)
        z.writestr("annidato/cifrato.zip", S.zip_cifrato())
        z.writestr("segreto1.txt", b"contenuto che sarebbe cifrato con ZipCrypto " * 5)
        z.writestr("segreto2.txt", b"contenuto che sarebbe cifrato con AES " * 5)
        z.writestr(zipfile.ZipInfo("rotto.txt"), b"questo membro avra' il CRC sbagliato " * 5, compress_type=zipfile.ZIP_STORED)
        z.writestr("grande.txt", b"niente da vedere\n" * 3000)
        z.writestr("chiave.pem", b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + b"QUJD" * 40 + b"\n-----END ENCRYPTED PRIVATE KEY-----\n")
        z.writestr("cartella/", b"")
    d = _marca_cifrato(_marca_cifrato(buf.getvalue(), "segreto1.txt"), "segreto2.txt", aes=True)
    i = d.find(b"questo membro avra'")
    return d[:i] + b"Q" + d[i + 1:]                                                 # un byte diverso: il CRC non torna


def _tar_misto(troncato=False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for nome, dati in (("leggimi.txt", b"testo in chiaro, nessuna cifratura. " * 30), ("dati/casuale.bin", CASUALE),
                           ("annidato/cifrato.zip", S.zip_cifrato()), ("grande.txt", b"niente da vedere\n" * 3000),
                           ("ultimo.bin", S.casuale(512 * 40, seme=3))):
            ti = tarfile.TarInfo(nome)
            ti.size = len(dati)
            t.addfile(ti, io.BytesIO(dati))
    d = buf.getvalue()
    return d[:-6000] if troncato else d


FILE_ZIP_TAR = {
    "Users/mario/Documents/misto.zip": _zip_misto(),
    "Users/mario/Documents/misto.tar": _tar_misto(),
    "Users/mario/Documents/troncato.tar": _tar_misto(troncato=True),
    "Users/mario/Documents/uno.txt": b"un file qualunque di testo " * 4,
}


class ProvaSchermoMembriZipTar(unittest.TestCase):
    """Membri di ZIP e TAR (registrati da `archivi`): con e senza schermo gli stessi riscontri e gli stessi errori; i cifrati restano da esaminare."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        (base / "disco.img").write_bytes(S.crea_fat(FILE_ZIP_TAR))
        cls.caso = S.crea_caso(base, base / "disco.img")
        cls.strumenti = bool(shutil.which("fiwalk") and shutil.which("img_cat"))
        r = subprocess.run(["uv", "run", str(S.PLUGIN / "skills" / "archivi" / "scripts" / "archivi.py"), "--caso", str(cls.caso),
                            "--partizione", "P1", "--tutto-il-volume"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-500:]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _hit(self):
        return sorted((h["Percorso"], h["File Name"], h["Detected File Type"], h["Cifratura"], h["Metodo di rilevamento"], h["Confidenza"],
                       h["File Size (Bytes)"], h["MD5 Hash"], h["SHA1 Hash"], h["SHA-256 Hash"], h["Entropia (bit/byte)"]) for h in S.hit(self.caso, E))

    def test_stessi_riscontri_con_e_senza_schermo(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        c, riep0, _ = S.lancia("cifrati.py", self.caso, "--senza-schermo")
        self.assertEqual(c, 0)
        senza = self._hit()
        percorsi = " ".join(h[0] for h in senza)
        self.assertIn("misto.zip/annidato/cifrato.zip", percorsi)                 # il ZIP cifrato annidato in uno ZIP
        self.assertIn("misto.tar/annidato/cifrato.zip", percorsi)                 # e in un TAR
        self.assertIn("misto.zip/dati/casuale.bin", percorsi)
        self.assertIn("misto.zip/chiave.pem", percorsi)
        c, riep, err = S.lancia("cifrati.py", self.caso, "--soglia-schermo", "0", "--verifica-schermo", "1000")
        self.assertEqual(c, 0, err)
        self.assertEqual(self._hit(), senza)
        self.assertEqual((riep["n_errori"], riep["n_avvisi"]), (riep0["n_errori"], riep0["n_avvisi"]))
        self.assertIn("0 discordanti", err)
        self.assertLess(riep["candidati"], riep0["candidati"])                    # i membri scartati non sono candidati

    def test_funzioni_in_processo(self):
        a = _args()
        zip_ = _zip_misto()
        nomi = ["leggimi.txt", "dati/casuale.bin", "annidato/cifrato.zip", "segreto1.txt", "segreto2.txt", "rotto.txt", "grande.txt",
                "chiave.pem", "cartella/", "assente.txt"]
        ms = [{"sorgente_id": i, "membro_nome": n, "estensione": n.rsplit(".", 1)[-1], "dimensione": 100000} for i, n in enumerate(nomi)]
        es = cifrati.teste_membri_archivio(zip_, "zip", ms, a)
        self.assertEqual(es[0][:8], b"testo in")
        self.assertEqual(es[1][:4], CASUALE[:4])
        self.assertEqual(es[2][:4], b"PK\x03\x04")
        self.assertIsNone(es[3])                                                    # ZipCrypto: resta da esaminare
        self.assertIsNone(es[4])                                                    # AES
        self.assertIsNone(es[5])                                                    # CRC sbagliato: l'errore resta registrato
        self.assertIsNone(es[8])                                                    # una cartella non è un membro
        self.assertIsNone(es[9])                                                    # nome assente
        self.assertEqual(cifrati.teste_membri_archivio(zip_[:-30], "zip", ms, a), {})          # indice illeggibile: nessuna decisione
        self.assertEqual(cifrati.teste_membri_archivio(b"no", "tar", ms, a), {})
        tar = _tar_misto()
        mt = [{"sorgente_id": i, "membro_nome": n, "estensione": n.rsplit(".", 1)[-1], "dimensione": 20480}
              for i, n in enumerate(["leggimi.txt", "annidato/cifrato.zip", "ultimo.bin", "assente"])]
        et = cifrati.teste_membri_archivio(tar, "tar", mt, a)
        self.assertEqual((et[0][:8], et[1][:4], len(et[2]), et[3]), (b"testo in", b"PK\x03\x04", 1024, None))
        tt = cifrati.teste_membri_archivio(_tar_misto(troncato=True), "tar", mt, a)
        self.assertEqual(tt, {})                                                    # tar troncato nei dati: non si apre, nessuna decisione
        # una cartella in un tar: extractfile dà None
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            ti = tarfile.TarInfo("cartella")
            ti.type = tarfile.DIRTYPE
            t.addfile(ti)
        self.assertIsNone(cifrati.teste_membri_archivio(buf.getvalue(), "tar", [{"sorgente_id": 1, "membro_nome": "cartella",
                                                                                "estensione": None, "dimensione": 100}], a)[1])
        # un solo gz: stessa interfaccia
        g = gzip.compress(b"abc" * 1000)
        self.assertEqual(cifrati.teste_membri_archivio(g, "gzip", [{"sorgente_id": 7, "estensione": "txt", "dimensione": 3000}], a)[7][:3], b"abc")

    def test_selezione_e_schermo(self):
        if not self.strumenti:
            self.skipTest("fiwalk o img_cat non disponibili")
        caso = casodb.apri(self.caso, sola_lettura=True)
        try:
            part = caso.partizione("P1")
            args = _args_schermo(self.caso)
            per = cifrati.fc.perimetro_da_argomenti(args)
            formati = {m["formato"] for m in cifrati.membri_archivio(caso, part, per, args)}
            self.assertEqual(formati, {"zip", "tar"})
            vecchio = cifrati.LIMITE_ARCH_SCHERMO
            cifrati.LIMITE_ARCH_SCHERMO = 10
            try:
                self.assertEqual(cifrati.membri_archivio(caso, part, per, args), [])         # archivi oltre il limite: nessuno schermo
            finally:
                cifrati.LIMITE_ARCH_SCHERMO = vecchio
        finally:
            caso.chiudi()
        esclusi = cifrati.prepara_schermo(_args_schermo(self.caso))
        self.assertTrue(esclusi)
        db = sqlite3.connect(self.caso / "caso.db")
        try:                                                                              # radici con la mappa dei blocchi ext: fuori dallo schermo
            radici = [g for (g,) in db.execute("SELECT DISTINCT r.sorgente_id FROM sorgente m JOIN sorgente r ON r.sorgente_id = m.padre_id "
                                               "WHERE m.tipo = 'membro_archivio' AND m.sorgente_id IN (%s)" % ",".join(map(str, esclusi)))]
            membri = {m for (m,) in db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id IN (%s)" % ",".join(map(str, radici)))}
            for s in radici:
                db.execute("INSERT INTO sorgente_attributo (sorgente_id, nome, valore) VALUES (?, 'blocchi_ext', '{}')", (s,))
            db.commit()
            ora = cifrati.prepara_schermo(_args_schermo(self.caso))
            self.assertFalse(ora & membri)
        finally:
            db.execute("DELETE FROM sorgente_attributo WHERE nome = 'blocchi_ext'")
            db.commit()
            db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
