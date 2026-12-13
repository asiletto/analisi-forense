# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova degli script di analisi-forense che leggono un flusso binario, con dati sintetici costruiti qui (nessun dato reale).

    uv run plugins/forense/skills/analisi-forense/prove/prova_flussi_binari.py

Copre disco-evtx-blocchi.py (blocchi "ElfChnk"), disco-usn-stringhe.py e usn-tsv.py (record USN v2), stringhe-flusso.py
(stringhe ASCII e UTF-16LE) ed evtx-tutti-i-blocchi.py (con un modulo `Evtx` finto). I flussi sono costruiti nella prova;
per gli script a blocchi si controlla che il risultato non cambi con la dimensione del blocco di lettura (sono i confini
dei blocchi il punto delicato) e che il flusso lungo esattamente un multiplo del blocco non perda la coda.
"""
import contextlib
import datetime
import importlib.util
import io
import runpy
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
EPOCA = datetime.datetime(1601, 1, 1)


def carica(nome):
    spec = importlib.util.spec_from_file_location(nome.replace("-", "_").removesuffix(".py"), SCRIPTS / nome)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def esegui(modulo_o_nome, argv, dati=b"", principale=False):
    """Lancia lo script con `dati` su standard input. Restituisce (codice, stdout, stderr)."""
    orig = (sys.argv, sys.stdin)
    sys.argv = ["script", *argv]
    sys.stdin = types.SimpleNamespace(buffer=io.BytesIO(dati))
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                if principale:
                    runpy.run_path(str(SCRIPTS / modulo_o_nome), run_name="__main__")
                else:
                    modulo_o_nome.main()
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                if isinstance(e.code, str):
                    err.write(e.code)
    finally:
        sys.argv, sys.stdin = orig
    return codice, out.getvalue(), err.getvalue()


def filetime(anno, mese=6, giorno=1):
    return int((datetime.datetime(anno, mese, giorno) - EPOCA).total_seconds()) * 10 ** 7


def record_usn(nome, usn, ts, voce=(1234, 5), padre=(5, 5), motivo=0x100, attr=0x20, rl=None, nl=None, versione=(2, 0), no=60):
    """Un record USN v2 (60 byte di intestazione, nome UTF-16LE, riempimento a 8 byte)."""
    n = nome.encode("utf-16le") if isinstance(nome, str) else nome
    totale = rl if rl is not None else (60 + len(n) + 7) // 8 * 8
    r = struct.pack("<IHH", totale, *versione)
    r += struct.pack("<QQqQIIIIHH", voce[0] | voce[1] << 48, padre[0] | padre[1] << 48, usn, ts, motivo, 0, 0, attr,
                     len(n) if nl is None else nl, no)
    r += n
    return r.ljust(max(totale, (len(r) + 7) // 8 * 8), b"\x00")


def evtx_blocco(contenuto=b""):
    return (b"ElfChnk\x00" + contenuto).ljust(65536, b"\x00")


class ProvaEvtxBlocchi(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.mod = carica("disco-evtx-blocchi.py")

    def tearDown(self):
        self._d.cleanup()

    def flusso(self):
        d = bytearray(b"\x11" * 1536)                       # rumore, poi il primo blocco a 1536 (allineato)
        d += evtx_blocco(b"primo")
        d += b"\x00" * 100 + b"ElfChnk\x00" + b"\x22" * 50  # firma non allineata a 512: ignorata
        d += b"\x00" * (512 - len(d) % 512)
        pos2 = len(d)
        d += evtx_blocco(b"secondo")
        d += b"\x00" * 1024
        pos3 = len(d)
        d += b"ElfChnk\x00" + b"troncato"                    # ultimo blocco troncato: completato con zeri
        return bytes(d), [1536, pos2, pos3]

    def test_blocchi_con_ogni_dimensione_di_lettura(self):
        dati, attese = self.flusso()
        for blocco in (4096, 70000, 131072, 1 << 20, 32 << 20):
            self.mod.BLOCCO = blocco
            uscita = self.dir / f"u{blocco}.evtx"
            codice, out, _e = esegui(self.mod, [str(uscita)], dati)
            self.assertEqual((codice, out.strip()), (0, "3 blocchi ElfChnk"), blocco)
            idx = [int(r.split("\t")[1]) for r in (self.dir / f"u{blocco}.evtx.idx").read_text().splitlines()]
            self.assertEqual(idx, attese, blocco)
            contenuto = uscita.read_bytes()
            self.assertEqual(contenuto[:8], b"ElfFile\x00")
            self.assertEqual(len(contenuto), 4096 + 3 * 65536)
            self.assertEqual(contenuto[4096 + 8:4096 + 13], b"primo")
            self.assertEqual(struct.unpack_from("<IHHH", contenuto, 0x20), (0x80, 1, 3, 0x1000))
            self.assertTrue(contenuto.endswith(b"troncato" + b"\x00" * (65536 - 16)))

    def test_flusso_vuoto_e_principale(self):
        codice, out, _e = esegui("disco-evtx-blocchi.py", [str(self.dir / "v.evtx")], b"", principale=True)
        self.assertEqual((codice, out.strip()), (0, "0 blocchi ElfChnk"))
        self.assertEqual((self.dir / "v.evtx").stat().st_size, 4096)


class ProvaUsnStringhe(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.mod = carica("disco-usn-stringhe.py")
        self.tsv, self.txt = self.dir / "usn.tsv", self.dir / "stringhe.txt"

    def tearDown(self):
        self._d.cleanup()

    def flusso(self, coda=0):
        ts = filetime(2020)
        d = bytearray(b"\x00" * 4096)
        d += bytearray(b"\x00" * 8)
        pos = {}
        pos["buono1"] = len(d); d += record_usn("fattura.zip", 1000, ts)
        pos["fuori_anni"] = len(d); d += record_usn("vecchio.txt", 1010, filetime(1999))
        pos["lunghezza"] = len(d); d += record_usn("lungo.txt", 1020, ts, rl=704)          # > 600
        pos["nome_dispari"] = len(d); d += record_usn("x.txt", 1030, ts, nl=9)
        pos["no_errato"] = len(d); d += record_usn("y.txt", 1040, ts, no=64)
        pos["surrogato"] = len(d); d += record_usn(b"\x00\xd8a\x00", 1050, ts)               # UTF-16 non valido
        pos["non_stampabile"] = len(d); d += record_usn("a\x01b.txt", 1060, ts)
        pos["buono2"] = len(d); d += record_usn("relazione.docx", 1070, ts, voce=(77, 3), padre=(5, 5), motivo=0x200, attr=0x20)
        # testo attorno alle parole: ASCII e UTF-16LE (il secondo con parole che cadono nello stesso testo)
        d += b"\x00" * 16
        pos["ascii"] = len(d); d += b"C:\\Documenti\\Fattura-2020.pdf\x00\x00"
        d += b"\x00" * 6
        pos["utf16"] = len(d); d += "Cartella\\FATTURA scansione".encode("utf-16le") + b"\x00\x00"
        d += b"\x00" * 40
        d += b"\x00" * coda
        return bytes(d), pos

    def lancia(self, dati, *extra, blocco=None, parole=("fattura", "tura")):
        if blocco:
            self.mod.BLOCCO = blocco
        return esegui(self.mod, [*extra, str(self.tsv), str(self.txt), *parole], dati)

    def righe_usn(self):
        return [r.split("\t") for r in self.tsv.read_text(encoding="utf-8").splitlines()]

    def test_record_e_stringhe(self):
        dati, pos = self.flusso()
        codice, out, _e = self.lancia(dati, "--anni", "2020-2020", blocco=32 << 20)
        self.assertEqual(codice, 0)
        usn = self.righe_usn()
        self.assertEqual([r[6] for r in usn], ["fattura.zip", "relazione.docx"])
        self.assertEqual(usn[0][:2], ["1000", "2020-06-01 00:00:00.000000"])
        self.assertEqual(usn[1][2:6], ["77-3", "5-5", "0x00000200", "0x20"])
        self.assertEqual([int(r[7]) for r in usn], [pos["buono1"], pos["buono2"]])
        testo = [r.split("\t") for r in self.txt.read_text(encoding="utf-8").splitlines()]
        trovate = {(int(p), t): s for p, t, s in testo}
        self.assertIn((pos["ascii"], "A"), trovate)
        self.assertTrue(trovate[(pos["ascii"], "A")].startswith("C:\\Documenti\\Fattura"))
        self.assertEqual(trovate[(pos["utf16"], "U")], "Cartella\\FATTURA scansione")
        self.assertTrue(out.startswith("2 record USN;"))

    def test_stesso_risultato_con_blocchi_piccoli(self):
        dati, _pos = self.flusso(coda=1500)
        self.lancia(dati, "--anni", "2020-2020", blocco=32 << 20)
        riferimento = (self.tsv.read_text(), sorted(self.txt.read_text().splitlines()))
        for blocco in (2048, 3000, 4096, 8192):
            self.lancia(dati, "--anni", "2020-2020", blocco=blocco)
            self.assertEqual((self.tsv.read_text(), sorted(self.txt.read_text().splitlines())), riferimento, blocco)

    def test_coda_con_flusso_multiplo_del_blocco(self):
        """Un record negli ultimi 1024 byte di un flusso lungo esattamente un multiplo del blocco non va perso."""
        blocco = 4096
        ts = filetime(2020)
        d = bytearray(blocco * 2)
        r = record_usn("finale.log", 5000, ts)
        d[len(d) - len(r) - 16:len(d) - 16] = r
        self.mod.BLOCCO = blocco
        _c, out, _e = self.lancia(bytes(d), "--anni", "2020-2020", parole=())
        self.assertEqual([x[6] for x in self.righe_usn()], ["finale.log"], out)

    def test_blocco_di_zeri_e_nessuna_parola(self):
        _c, out, _e = self.lancia(b"\x00" * 10000, parole=())
        self.assertTrue(out.startswith("0 record USN; 0 righe di testo; intervallo di anni 2005-2035"))
        self.assertEqual(self.txt.read_text(), "")

    def test_argomenti_sbagliati(self):
        for anni in ("2020", "2025-2020", "abcd-efgh"):
            codice, _o, err = self.lancia(b"", "--anni", anni)
            self.assertEqual(codice, 2, anni)
            self.assertIn("--anni vuole la forma", err)
        codice, _o, err = self.lancia(b"", parole=("perché",))
        self.assertEqual(codice, 2)
        self.assertIn("ASCII", err)

    def test_come_programma_principale(self):
        dati, _pos = self.flusso()
        codice, out, _e = esegui("disco-usn-stringhe.py", ["--anni", "2020-2020", str(self.tsv), str(self.txt), "fattura"],
                                 dati, principale=True)
        self.assertEqual(codice, 0)
        self.assertIn("2 record USN", out)


class ProvaUsnTsv(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.mod = carica("usn-tsv.py")
        self.tsv = self.dir / "usn.tsv"

    def tearDown(self):
        self._d.cleanup()

    def test_record_zone_a_zeri_e_scarti(self):
        ts = filetime(2020)
        dati = bytearray(b"\x00" * 4096)
        dati += record_usn("nota.txt", 100, ts, voce=(40, 2), padre=(5, 5), motivo=0x2, attr=0x20)
        dati += record_usn("a\tb\nc\rd.txt", 110, ts)                  # tab e a capo diventano spazi
        dati += record_usn("versione3.txt", 120, ts, versione=(3, 0))   # versione non 2.0: scartato
        dati += record_usn("breve.txt", 130, ts, rl=32)                 # lunghezza < 64: scartato
        dati += record_usn("no.txt", 140, ts, no=64)                    # offset nome sbagliato
        dati += record_usn("nome-troppo-lungo", 150, ts, nl=400)        # nome oltre il record
        dati += record_usn("futuro.txt", 160, 2 ** 63 - 1)              # data fuori intervallo (OverflowError)
        dati += record_usn("fine.txt", 170, ts)
        codice, out, _e = esegui(self.mod, [str(self.tsv)], bytes(dati))
        self.assertEqual((codice, out.strip()), (0, "3 record"))
        righe = [r.split("\t") for r in self.tsv.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r[6] for r in righe], ["nota.txt", "a b c d.txt", "fine.txt"])
        self.assertEqual(righe[0][:6], ["100", "2020-06-01 00:00:00.000000", "40-2", "5-5", "0x00000002", "0x20"])

    def test_flusso_in_pezzi_e_blocchi_di_zeri(self):
        """Il record spezzato fra due letture si ricompone; i blocchi interamente a zero si saltano."""
        ts = filetime(2020)
        r1, r2 = record_usn("uno.txt", 1, ts), record_usn("due.txt", 2, ts)
        pezzi = [b"\x00" * 8192, r1 + r2[:40], r2[40:] + b"\x00" * 4096, b"\x00" * 100, b""]

        class Lettore:
            def __init__(s):
                s.p = list(pezzi)

            def read(s, _n):
                return s.p.pop(0) if s.p else b""
        orig = sys.stdin
        sys.argv = ["usn-tsv.py", str(self.tsv)]
        sys.stdin = types.SimpleNamespace(buffer=Lettore())
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                self.mod.main()
        finally:
            sys.stdin = orig
        self.assertEqual(out.getvalue().strip(), "2 record")
        self.assertEqual([r.split("\t")[6] for r in self.tsv.read_text().splitlines()], ["uno.txt", "due.txt"])


class ProvaStringheFlusso(unittest.TestCase):
    def setUp(self):
        self.mod = carica("stringhe-flusso.py")

    def flusso(self):
        d = bytearray(b"\x00" * 7)
        d += b"Hello world 192.0.2.10\x00"
        d += b"ab\x01"                                              # troppo corta
        d += "Ciao mario".encode("utf-16le") + b"\x00\x00"
        d += b"\x01" * 3
        d += b"X" * 60 + b"\x00"                                    # stringa lunga: attraversa i confini dei blocchi
        d += "PC-PROVA".encode("utf-16le")                           # termina esattamente a fine flusso
        return bytes(d)

    def atteso(self, dati, n=6):
        import re
        rx = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}|[\x20-\x7e]{%d,}" % (n, n))
        r = []
        for m in rx.finditer(dati):
            g = m.group()
            u = len(g) > 1 and g[1] == 0
            r.append("%#x\t%s\t%s\n" % (m.start(), "utf16" if u else "ascii", g.decode("utf-16-le" if u else "ascii")))
        return "".join(r)

    def test_stringhe_con_blocchi_diversi(self):
        dati = self.flusso()
        riferimento = self.atteso(dati)
        self.assertIn("utf16\tCiao mario", riferimento)
        for blocco, coda in ((16 << 20, 1 << 16), (40, 16), (100, 80), (25, 70)):
            self.mod.BLOCCO, self.mod.CODA = blocco, coda
            codice, out, _e = esegui(self.mod, [], dati)
            self.assertEqual((codice, out), (0, riferimento), (blocco, coda))

    def test_lunghezza_minima_e_errori(self):
        dati = self.flusso()
        codice, out, _e = esegui(self.mod, ["2"], dati)
        self.assertIn("\tascii\tab\n", out)
        codice, _o, err = esegui(self.mod, ["0"], dati)
        self.assertEqual(codice, 2)
        self.assertIn("almeno 1", err)

    def test_come_programma_principale_e_tubo_chiuso(self):
        codice, out, _e = esegui("stringhe-flusso.py", ["5"], self.flusso(), principale=True)
        self.assertEqual(codice, 0)
        self.assertIn("Hello world", out)

        class Rotto:
            def write(self, _s):
                raise BrokenPipeError

        orig = sys.stdout
        sys.argv, sys.stdin = ["stringhe-flusso.py"], types.SimpleNamespace(buffer=io.BytesIO(self.flusso()))
        try:
            sys.stdout = Rotto()
            with self.assertRaises(SystemExit) as c:
                runpy.run_path(str(SCRIPTS / "stringhe-flusso.py"), run_name="__main__")
        finally:
            sys.stdout = orig
        self.assertEqual(c.exception.code, 0)


class ProvaEvtxTuttiIBlocchi(unittest.TestCase):
    """Con un modulo `Evtx.Evtx` finto (python-evtx non serve alla prova)."""

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.mod = carica("evtx-tutti-i-blocchi.py")
        self.salvati = {k: sys.modules.get(k) for k in ("Evtx", "Evtx.Evtx")}

        class Record:
            def __init__(s, xml, guasto=False):
                s._x, s._g = xml, guasto

            def xml(s):
                if s._g:
                    raise ValueError("record illeggibile")
                return s._x

        class Blocco:
            def __init__(s, magic, records, guasto=False):
                s._m, s._r, s._g = magic, records, guasto

            def magic(s):
                if s._g:
                    raise OSError("blocco illeggibile")
                return s._m

            def records(s):
                return iter(s._r)

        class Intestazione:
            def chunks(s, include_inactive=False):
                assert include_inactive
                return iter([
                    Blocco("ElfChnk\x00", [Record("<Event>\n  <System>\n   <EventID>4624</EventID>\n  </System>\n</Event>"),
                                           Record("", guasto=True), Record("<Event><EventID>4625</EventID></Event>")]),
                    Blocco("XXXXXXXX", [Record("<scartato/>")]),
                    Blocco("", [], guasto=True)])

        class Evtx:
            def __init__(s, percorso):
                if "rotto" in str(percorso):
                    raise OSError("file non valido")

            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def get_file_header(s):
                return Intestazione()

        pacchetto = types.ModuleType("Evtx")
        interno = types.ModuleType("Evtx.Evtx")
        interno.Evtx = Evtx
        pacchetto.Evtx = interno
        sys.modules["Evtx"], sys.modules["Evtx.Evtx"] = pacchetto, interno

    def tearDown(self):
        for k, v in self.salvati.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
        self._d.cleanup()

    def test_conversione_accanto_e_in_cartella(self):
        a = self.dir / "Security.evtx"
        a.write_bytes(b"x")
        codice, out, _e = esegui(self.mod, [str(a)])
        self.assertEqual((codice, out.strip()), (0, "2 2 Security.evtx"))
        righe = (self.dir / "Security.evtx.txt").read_text().splitlines()
        self.assertEqual(righe, ["<Event> <System> <EventID>4624</EventID> </System> </Event>",
                                 "<Event><EventID>4625</EventID></Event>"])
        codice, _o, _e = esegui(self.mod, ["-o", str(self.dir / "uscita" / "sotto"), str(a)])
        self.assertEqual(codice, 0)
        self.assertTrue((self.dir / "uscita" / "sotto" / "Security.evtx.txt").is_file())

    def test_file_non_valido_da_esito_1(self):
        rotto = self.dir / "rotto.evtx"
        codice, out, err = esegui(self.mod, [str(rotto), str(self.dir / "Security.evtx")])
        self.assertEqual(codice, 1)
        self.assertIn("ERRORE rotto.evtx OSError", err)
        self.assertIn("Security.evtx", out)

    def test_modulo_mancante(self):
        sys.modules["Evtx"] = None
        sys.modules["Evtx.Evtx"] = None
        codice, _o, err = esegui(self.mod, [str(self.dir / "x.evtx")])
        self.assertEqual(codice, 1)
        self.assertIn("python-evtx", err)

    def test_come_programma_principale(self):
        a = self.dir / "App.evtx"
        codice, out, _e = esegui("evtx-tutti-i-blocchi.py", [str(a)], principale=True)
        self.assertEqual(codice, 0)
        self.assertIn("App.evtx", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
