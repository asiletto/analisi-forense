# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `documenti` con un volume FAT16 sintetico (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_documenti.py

Costruisce in codice un volume con documenti inventati (OOXML, OLE 97-2003 anche cifrato, PDF anche cifrato o con
JavaScript, RTF, testo), un file con estensione ingannevole, un file cancellato, un file in AppData e uno di sistema,
un docx rotto e una voce di `sorgente` non leggibile. Crea il caso con l'orchestratore, lancia `documenti.py` dalla
riga di comando e controlla ambito, tipi, campi, date, avvisi, errori, estratto di testo (e la sua disattivazione),
rilancio senza doppioni e ripresa.
"""
import struct
import sys
import tempfile
import types
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici as S   # noqa: E402
import casodb           # noqa: E402

sys.path.insert(0, str(S.SCRIPT_ART))
import documenti        # noqa: E402

FILE = {
    "Users/mario/Documents/relazione.docx": S.docx(),
    "Users/mario/Documents/macro.docm": S.docx(macro=True, esterno=True),
    "Users/mario/Documents/protetto.docx": S.docx(protetto=True),
    "Users/mario/Documents/ostile.docx": S.docx(bomba_xml=True),
    "Users/mario/Documents/rotto.docx": b"PK\x03\x04" + b"garbage" * 20,
    "Users/mario/Documents/foglio.xlsx": S.xlsx(),
    "Users/mario/Documents/slide.pptx": S.pptx(),
    "Users/mario/Documents/vecchio.doc": S.doc_ole(),
    "Users/mario/Documents/segreto.doc": S.doc_ole(cifrato=True),
    "Users/mario/Documents/segreto.docx": S.ooxml_cifrato(),
    "Users/mario/Documents/camuffato.dat": S.docx(),
    "Users/mario/Desktop/nota.pdf": S.pdf(),
    "Users/mario/Desktop/cifrato.pdf": S.pdf(cifrato=True),
    "Users/mario/Desktop/attivo.pdf": S.pdf(js=True),
    "Users/mario/Desktop/compresso.pdf": S.pdf(oggetti_compressi=True),
    "Users/mario/Desktop/testo.rtf": S.rtf(),
    "Users/mario/Desktop/oggetto.rtf": S.rtf(oggetto=True),
    "Users/mario/Documents/appunti.txt": "Prima riga con accento è\nSeconda riga\n".encode("utf-8"),
    "Users/mario/Documents/utf16.txt": b"\xff\xfe" + "Testo UTF-16 di prova".encode("utf-16-le"),
    "Users/mario/Documents/binario.txt": bytes(range(256)) * 4,
    "Users/mario/Downloads/cancellato.docx": S.docx(),
    "Users/mario/AppData/Local/Temp/fuori.docx": S.docx(),
    "TEMP/radice.pdf": S.pdf(),
    "Windows/System32/sistema.pdf": S.pdf(),
    "$Recycle.Bin/S-1-5-21-1/$R12345.docx": S.docx(),
    "Users/mario/Pictures/foto.jpg": S.jpeg(),
}
CANCELLATI = frozenset({"Users/mario/Downloads/cancellato.docx"})
T_WORD, T_EXCEL, T_PPT = "Microsoft Word Documents", "Microsoft Excel Documents", "Microsoft PowerPoint Documents"
UTC = " Date/Time - UTC (yyyy-mm-dd)"


class ProvaDocumenti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        img = base / "disco.img"
        img.write_bytes(S.crea_fat(FILE, CANCELLATI))
        cls.caso = S.crea_caso(base, img)
        # una voce di sorgente che non si può leggere: deve finire tra gli errori senza fermare il resto
        c = casodb.apri(cls.caso)
        part = c.partizione("P1")
        c.aggiungi_sorgente("file", "Users/mario/Documents/illeggibile.docx", padre_id=part["sorgente_id"], nome="illeggibile.docx",
                            voce_mft="99999", voce=99999, dimensione=1000, cancellato=0)
        c.chiudi()
        cls.codice, cls.riep, cls.err = S.lancia("documenti.py", cls.caso)
        cls.word, cls.excel, cls.ppt = (S.hit(cls.caso, t) for t in (T_WORD, T_EXCEL, T_PPT))
        cls.pdf, cls.rtf, cls.txt = (S.hit(cls.caso, t) for t in ("PDF Documents", "RTF Documents", "Text Documents"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_uscita_e_riepilogo(self):
        self.assertEqual(self.codice, 0, self.err)
        self.assertEqual(self.riep["stato"], "riuscita")
        self.assertEqual(self.riep["parser"], "documenti")
        self.assertEqual(self.riep["n_errori"], 1)            # solo il file illeggibile
        self.assertTrue(self.riep["completo"])

    def test_ambito_predefinito(self):
        nomi = {h["Filename"] for t in (self.word, self.pdf, self.rtf, self.txt) for h in t}
        self.assertIn("relazione.docx", nomi)
        self.assertIn("radice.pdf", nomi)                     # cartella di primo livello non di sistema
        self.assertIn("$R12345.docx", nomi)                   # Cestino
        self.assertIn("cancellato.docx", nomi)                # cancellato recuperabile
        self.assertNotIn("fuori.docx", nomi)                  # AppData fuori dall'ambito
        self.assertNotIn("sistema.pdf", nomi)                 # cartella di sistema fuori dall'ambito
        self.assertNotIn("foto.jpg", nomi)

    def test_word_ooxml(self):
        h = S.per_nome(self.word, "Filename", "relazione.docx")
        self.assertEqual(h["Title"], "Titolo di prova")
        self.assertEqual(h["Authors"], "Autore Prova")
        self.assertEqual(h["Last Author"], "Ultimo Autore")
        self.assertEqual(h["Company"], "Esempio Srl")
        self.assertEqual(h["Created" + UTC], "2020-01-02T03:04:05.000000Z")
        self.assertEqual(h["Last Modified" + UTC], "2020-02-03T04:05:06.000000Z")
        self.assertEqual(h["Applicazione"], "Microsoft Office Word")
        self.assertEqual((h["Pagine"], h["Parole"], h["Minuti di modifica"], h["Numero di revisione"]), (3, 100, 12, 7))
        self.assertEqual(h["Formato"], "OOXML")
        self.assertEqual(h["Macro presenti"], 0)
        self.assertIn("Primo paragrafo di prova & altro", h["Estratto di testo"])
        self.assertEqual(len(h["MD5 Hash"]), 32)
        self.assertEqual(len(h["SHA1 Hash"]), 40)
        self.assertEqual(len(h["SHA-256 Hash"]), 64)
        self.assertEqual(h["File System Created" + UTC], "2020-03-04T10:20:30.000000Z")
        self.assertEqual(h["Size (Bytes)"], len(FILE["Users/mario/Documents/relazione.docx"]))
        self.assertEqual(h["_recuperato"], 0)

    def test_elementi_attivi_e_protezioni(self):
        m = S.per_nome(self.word, "Filename", "macro.docm")
        self.assertEqual((m["Macro presenti"], m["Collegamenti esterni"]), (1, 1))
        self.assertIn("Avvisi", m)
        self.assertIn("protezione di modifica", S.per_nome(self.word, "Filename", "protetto.docx")["Protezione"])
        ostile = S.per_nome(self.word, "Filename", "ostile.docx")        # DTD/entità: il core.xml non si interpreta, il resto sì
        self.assertNotIn("Title", ostile)
        self.assertEqual(ostile["Formato"], "OOXML")

    def test_excel_powerpoint(self):
        x = S.per_nome(self.excel, "Filename", "foglio.xlsx")
        self.assertEqual(x["Title"], "Foglio di prova")
        self.assertIn("Cella uno", x["Estratto di testo"])
        self.assertIn("sheetProtection", x["Protezione"])
        p = S.per_nome(self.ppt, "Filename", "slide.pptx")
        self.assertIn("Titolo diapositiva", p["Estratto di testo"])

    def test_ole_97_2003(self):
        h = S.per_nome(self.word, "Filename", "vecchio.doc")
        self.assertEqual((h["Title"], h["Authors"], h["Last Author"], h["Company"]), ("Titolo OLE", "Autore Ole", "Ultimo Ole", "Societa OLE"))
        self.assertEqual(h["Created" + UTC], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(h["Last Modified" + UTC], "2020-01-01T01:00:00.000000Z")
        self.assertEqual(h["Formato"], "OLE 97-2003")
        self.assertIn("Testo del documento Word 97", h["Estratto di testo"])

    def test_documenti_cifrati(self):
        for nome in ("segreto.doc", "segreto.docx"):
            h = S.per_nome(self.word, "Filename", nome)
            self.assertEqual(h["Cifrato"], 1, nome)
            self.assertNotIn("Title", h)
        self.assertIn("Agile", S.per_nome(self.word, "Filename", "segreto.docx")["Cifratura"])

    def test_tipo_dal_contenuto(self):
        h = S.per_nome(self.word, "Filename", "camuffato.dat")           # estensione ambigua: decide la firma
        self.assertEqual(h["Title"], "Titolo di prova")
        self.assertNotIn("rotto.docx", {x["Filename"] for x in self.word})   # zip rotto: nessun hit, ma un avviso

    def test_pdf(self):
        h = S.per_nome(self.pdf, "Filename", "nota.pdf")
        self.assertEqual((h["Title"], h["Authors"], h["Creatore"], h["Produttore"]), ("Titolo PDF", "Autore Pdf", "Writer", "LibreOffice 7"))
        self.assertEqual(h["Created" + UTC], "2020-01-02T02:04:05.000000Z")        # +01'00' dichiarato
        self.assertEqual(h["Last Modified" + UTC], "2020-02-03 04:05:06")          # senza fuso: solo il testo, non si inventa
        self.assertEqual(h["Last Modified" + UTC + "|locale"], 1)
        self.assertEqual(h["Numero di pagine"], 2)
        self.assertEqual(h["Versione PDF"], "1.5")
        self.assertIn("Testo del PDF di prova", h["Estratto di testo"])
        self.assertEqual(h["JavaScript"], 0)
        a = S.per_nome(self.pdf, "Filename", "attivo.pdf")
        self.assertGreaterEqual(a["JavaScript"], 1)
        self.assertIn("OpenAction", a["Azioni automatiche"])
        c = S.per_nome(self.pdf, "Filename", "cifrato.pdf")
        self.assertEqual(c["Cifrato"], 1)
        self.assertIn("AES-128", c["Cifratura"])
        self.assertNotIn("Title", c)
        z = S.per_nome(self.pdf, "Filename", "compresso.pdf")                       # Info dentro un ObjStm
        self.assertEqual(z["Title"], "Titolo PDF")

    def test_rtf_e_testo(self):
        r = S.per_nome(self.rtf, "Filename", "testo.rtf")
        self.assertEqual((r["Title"], r["Authors"], r["Last Author"], r["Company"]), ("Titolo RTF", "Autore Rtf", "Ultimo Rtf", "Esempio Srl"))
        self.assertEqual(r["Data di creazione (RTF)"], "2020-01-02 03:04:00")
        self.assertIn("Ciao mondo", r["Estratto di testo"])
        self.assertIn("seconda riga è qui", r["Estratto di testo"])
        self.assertEqual(S.per_nome(self.rtf, "Filename", "oggetto.rtf")["Oggetti incorporati"], 1)
        t = S.per_nome(self.txt, "Filename", "appunti.txt")
        self.assertEqual(t["Codifica"], "UTF-8")
        self.assertEqual(t["Righe"], 2)
        self.assertEqual(S.per_nome(self.txt, "Filename", "utf16.txt")["Codifica"], "UTF-16 LE")
        self.assertIn("Testo UTF-16", S.per_nome(self.txt, "Filename", "utf16.txt")["Estratto di testo"])
        b = S.per_nome(self.txt, "Filename", "binario.txt")
        self.assertEqual(b["Codifica"], "binario")
        self.assertNotIn("Estratto di testo", b)

    def test_cancellato_recuperato(self):
        self.assertEqual(S.per_nome(self.word, "Filename", "cancellato.docx")["_recuperato"], 1)

    def test_errore_e_avvisi_registrati(self):
        c = casodb.apri(self.caso, sola_lettura=True)
        voci = [(r["livello"], r["sorgente"], r["messaggio"]) for r in c.db.execute("SELECT livello, sorgente, messaggio FROM v_errori")]
        c.chiudi()
        errori = [v for v in voci if v[0] == "errore"]
        self.assertEqual(len(errori), 1, voci)
        self.assertIn("illeggibile.docx", errori[0][1])
        avvisi = [v[2] for v in voci if v[0] == "avviso"]
        self.assertTrue(any("non riconosciuto come documento" in a for a in avvisi), avvisi)     # rotto.docx
        self.assertTrue(any("core.xml non letto" in a for a in avvisi), avvisi)                  # ostile.docx
        self.assertTrue(any("estensione .txt ma contenuto binario" in a for a in avvisi), avvisi)

    def test_ambiti_estesi_opzioni_e_rilancio(self):
        prima = sum(len(x) for x in (self.word, self.excel, self.ppt, self.pdf, self.rtf, self.txt))
        # rilancio identico: stesso numero di hit, nessun doppione
        cod, riep, err = S.lancia("documenti.py", self.caso)
        self.assertEqual(cod, 0, err)
        dopo = sum(len(S.hit(self.caso, t)) for t in (T_WORD, T_EXCEL, T_PPT, "PDF Documents", "RTF Documents", "Text Documents"))
        self.assertEqual(prima, dopo)
        # --estratto 0: nessun estratto di testo nel database
        cod, riep, err = S.lancia("documenti.py", self.caso, "--estratto", "0")
        self.assertEqual(cod, 0, err)
        self.assertTrue(all("Estratto di testo" not in h for t in (T_WORD, "PDF Documents", "RTF Documents", "Text Documents") for h in S.hit(self.caso, t)))
        # --appdata e --tutto-il-volume allargano l'ambito
        cod, riep, err = S.lancia("documenti.py", self.caso, "--appdata")
        self.assertIn("fuori.docx", {h["Filename"] for h in S.hit(self.caso, T_WORD)})
        cod, riep, err = S.lancia("documenti.py", self.caso, "--tutto-il-volume")
        self.assertIn("sistema.pdf", {h["Filename"] for h in S.hit(self.caso, "PDF Documents")})
        # --conta non scrive
        cod, riep, err = S.lancia("documenti.py", self.caso, "--conta")
        self.assertEqual(cod, 0)
        self.assertGreater(riep["file"], 20)


def pdf_raw(corpo: bytes) -> bytes:
    return b"%PDF-1.5\n" + corpo


def objstm(corpo_interno: bytes, first: int, numeri_offset: bytes, nl: bytes = b"\n", filtro: bool = True, valido: bool = True) -> bytes:
    """Un oggetto /ObjStm sintetico. `numeri_offset` sono i byte prima di `first` (coppie 'num offset')."""
    d = numeri_offset + corpo_interno
    flusso = zlib.compress(d) if valido else b"non-zlib-data"
    hdr = b"<< /Type /ObjStm /N 1 /First %d /Length %d" % (first, len(flusso))
    if filtro:
        hdr += b" /Filter /FlateDecode"
    hdr += b" >>"
    return b"6 0 obj\n" + hdr + b"\nstream" + nl + flusso + b"\nendstream\nendobj\n"


def worddoc(flag: int = 0, fc_min: int = 0x200, n: int = 10, magic: int = 0xA5EC, coda: bytes = b"") -> bytes:
    fib = bytearray(0x200)
    struct.pack_into("<H", fib, 0, magic)
    struct.pack_into("<H", fib, 10, flag)
    struct.pack_into("<I", fib, 0x18, fc_min)
    struct.pack_into("<I", fib, 0x4C, n)
    return bytes(fib) + coda


def cfb_word(fib: bytes):
    return documenti.fc.Cfb(S._ole({"WordDocument": fib}))


class ProvaFunzioniDocumenti(unittest.TestCase):
    """Rami delle funzioni pure (estrazione testo, OOXML, OLE, PDF, RTF, testo), con dati sintetici."""

    # ---- utilità di testo
    def test_pulisci_testo(self):
        self.assertIsNone(documenti.pulisci_testo("x", 0))
        self.assertIsNone(documenti.pulisci_testo("", 10))
        self.assertEqual(documenti.pulisci_testo("a\r\nb", 10), "a\nb")

    def test_xml_a_testo_tab_e_limite(self):
        x = b'<w:p><w:r><w:t>ab</w:t></w:r><w:tab/><w:br/></w:p>'
        self.assertIn("\t", documenti._xml_a_testo(x, "w:t", "w:p", 5))
        lungo = b"".join(b"<w:t>xxxxx</w:t>" for _ in range(50))
        self.assertTrue(documenti._xml_a_testo(lungo, "w:t", "w:p", 2))        # tot > massimo*3: esce prima

    # ---- OOXML
    def test_leggi_parte_rami(self):
        zf = __import__("zipfile").ZipFile(S.BytesIO(S.docx()))
        self.assertIsNone(documenti._leggi_parte(zf, "non/c-e.xml", 100))      # KeyError
        zf.getinfo("docProps/core.xml").flag_bits |= 1                         # finto "cifrato"
        self.assertIsNone(documenti._leggi_parte(zf, "docProps/core.xml", 100))

    def test_ooxml_non_office_e_app_rotto(self):
        self.assertIsNone(documenti.analizza_ooxml(S._zip({"foo.xml": b"<x/>"}), 0, []))   # nessuna parte nota
        avv: list = []
        parti = {"word/document.xml": b"<w:document><w:body/></w:document>", "docProps/core.xml": S.core_xml(),
                 "docProps/app.xml": b"<Properties><nonChiuso"}
        v = documenti.analizza_ooxml(S._zip(parti), 0, avv)
        self.assertEqual(v["tipo"], T_WORD)
        self.assertTrue(any("app.xml non letto" in a for a in avv), avv)

    def test_ooxml_pptx_testo_limite_e_errore(self):
        slides = {f"ppt/slides/slide{i}.xml": b'<p:sld xmlns:a="x"><a:p><a:r><a:t>Diapositiva lunga di prova</a:t></a:r></a:p></p:sld>' for i in range(1, 4)}
        parti = {"ppt/presentation.xml": b"<p:presentation xmlns:p='x'/>", **slides}
        v = documenti.analizza_ooxml(S._zip(parti), 5, [])                     # estratto piccolo: esce dal ciclo diapositive
        self.assertEqual(v["tipo"], T_PPT)
        orig = documenti._xml_a_testo
        documenti._xml_a_testo = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        try:
            avv: list = []
            documenti.analizza_ooxml(S.docx(), 100, avv)
            self.assertTrue(any("testo non estratto" in a for a in avv), avv)
        finally:
            documenti._xml_a_testo = orig

    # ---- OLE
    def test_ole_non_cfb(self):
        self.assertIsNone(documenti.analizza_ole(b"non e' un CFB", 0, [], "doc"))

    def test_ole_excel_ppt_e_altri(self):
        self.assertEqual(documenti.analizza_ole(S._ole({"Workbook": b"\x09\x08"}), 0, [], "xls")["tipo"], T_EXCEL)
        self.assertEqual(documenti.analizza_ole(S._ole({"PowerPoint Document": b"\x00"}), 0, [], "ppt")["tipo"], T_PPT)
        avv: list = []
        m = documenti.analizza_ole(S._ole({"Workbook": b"\x09\x08", "_VBA_PROJECT_CUR": b"\x00"}), 0, avv, "xls")
        self.assertEqual(m["Macro presenti"], 1)
        self.assertTrue(any("VBA" in a for a in avv), avv)
        self.assertIsNone(documenti.analizza_ole(S._ole({"Qualcosa": b"\x00"}), 0, [], None))   # contenitore OLE non documento
        enc = S.ooxml_cifrato()
        self.assertEqual(documenti.analizza_ole(enc, 0, [], "docx")["Cifrato"], 1)              # EncryptedPackage + estensione
        self.assertIsNone(documenti.analizza_ole(enc, 0, [], None))                             # EncryptedPackage ma estensione ignota

    def test_ole_minuti_di_modifica(self):
        si = S._propset([(1, 2, struct.pack("<H", 1252) + b"\x00\x00"), (2, 0x1E, S._lpstr("T")),
                         (10, 0x40, struct.pack("<Q", 7 * 600_000_000))], bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9"))
        fib = bytearray(0x200)
        struct.pack_into("<H", fib, 0, 0xA5EC)
        v = documenti.analizza_ole(S._ole({"\x05SummaryInformation": si, "WordDocument": bytes(fib)}), 0, [], "doc")
        self.assertEqual(v["Minuti di modifica"], 7)

    def test_testo_word_ole(self):
        self.assertEqual(documenti._testo_word_ole(cfb_word(worddoc(magic=0))), "")            # firma sbagliata
        self.assertEqual(documenti._testo_word_ole(cfb_word(worddoc(flag=0x0004))), "")         # fComplex
        self.assertEqual(documenti._testo_word_ole(cfb_word(worddoc(fc_min=0))), "")            # fc_min non valido
        t = documenti._testo_word_ole(cfb_word(worddoc(flag=0x1000, fc_min=0x200, n=3, coda="abc".encode("utf-16-le"))))
        self.assertEqual(t, "abc")                                                              # testo Unicode contiguo

    # ---- PDF stringhe e date
    def test_pdf_stringa(self):
        self.assertEqual(documenti._pdf_stringa(b"<48656C6C6F>"), "Hello")                      # esadecimale
        self.assertTrue(documenti._pdf_stringa(b"<48656C6C6>").startswith("Hell"))              # dispari: si completa con uno 0
        self.assertEqual(documenti._pdf_stringa(br"(a\nb\102\(x)"), "a\nbB(x")                   # escape, ottale, parentesi
        self.assertEqual(documenti._pdf_stringa(b"(a\\\nb)"), "ab")                              # backslash a fine riga: continuazione
        self.assertEqual(documenti._pdf_stringa(b"(\xfe\xff\x00H\x00i)"), "Hi")                  # BOM UTF-16 BE
        self.assertEqual(documenti._pdf_stringa(b"(\xff\xfeH\x00i\x00)"), "Hi")                  # BOM UTF-16 LE
        self.assertEqual(documenti._pdf_stringa(b"(\xef\xbb\xbfok)"), "ok")                      # BOM UTF-8
        self.assertEqual(documenti._pdf_stringa(b"<zz>"), "")                                    # esadecimale non valido

    def test_data_pdf(self):
        self.assertEqual(documenti._data_pdf(None), (None, None))
        self.assertEqual(documenti._data_pdf("non e' una data"), (None, "non e' una data"))
        ist, orig = documenti._data_pdf("D:20200102030405Z")
        self.assertEqual(orig, None)
        self.assertEqual(ist.iso, "2020-01-02T03:04:05.000000Z")

    # ---- PDF oggetti compressi e testo
    def test_oggetti_compressi_rami(self):
        self.assertEqual(documenti._oggetti_compressi(b"xx /Type /ObjStm yy"), {})              # niente obj/stream
        senza_n = pdf_raw(b"6 0 obj\n<< /Type /ObjStm /First 5 /Filter /FlateDecode >>\nstream\nxx\nendstream")
        self.assertEqual(documenti._oggetti_compressi(senza_n), {})                             # manca /N
        senza_end = pdf_raw(b"6 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode >>\nstream\nxxxx")
        self.assertEqual(documenti._oggetti_compressi(senza_end), {})                           # manca endstream
        rotto = pdf_raw(objstm(b"<< /Pages >>", 4, b"7 0 ", valido=False))
        self.assertEqual(documenti._oggetti_compressi(rotto), {})                               # zlib non valido
        crlf = pdf_raw(objstm(b"<< /Type /Pages /Count 4 >>", 4, b"7 0 ", nl=b"\r\n"))
        self.assertIn(7, documenti._oggetti_compressi(crlf))                                     # stream seguito da \r\n
        self.assertIsInstance(documenti._oggetti_compressi(crlf, tetto=1), dict)                 # ramo 'usato >= tetto'

    def test_testo_pdf_rami(self):
        self.assertEqual(documenti._testo_pdf(pdf_raw(b"stream\nxxxxx"), 10), "")                # manca endstream
        self.assertEqual(documenti._testo_pdf(pdf_raw(b"stream\nNONZLIB\nendstream"), 10), "")   # zlib non valido
        testo = documenti._testo_pdf(S.pdf(), 1)                                                 # massimo piccolo: esce presto
        self.assertIn("Testo del PDF", testo)

    def test_analizza_pdf_rami(self):
        self.assertIsNone(documenti.analizza_pdf(b"non e' un pdf", 0, []))
        senza_info = pdf_raw(b"1 0 obj\n<< /Title (Senza Info) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF")
        v = documenti.analizza_pdf(senza_info, 0, [])
        self.assertEqual(v["Title"], "Senza Info")                                              # Info assente: ripiego sul corpo
        xmp = pdf_raw(b"trailer << /Root 1 0 R >>\n<?xpacket begin='x'?><xmp:CreatorTool>Strumento X</xmp:CreatorTool>"
                      b"<pdf:Producer>Produttore Y</pdf:Producer><?xpacket end?>")
        v = documenti.analizza_pdf(xmp, 0, [])
        self.assertEqual((v["Creatore"], v["Produttore"]), ("Strumento X", "Produttore Y"))
        pagine = pdf_raw(objstm(b"<< /Type /Pages /Count 4 >>", 4, b"7 0 ") + b"\n/Count 9 /Type /Pages\n")
        v = documenti.analizza_pdf(pagine, 0, [])
        self.assertEqual(v["Numero di pagine"], 9)
        avv: list = []
        documenti.analizza_pdf(pdf_raw(b"/EmbeddedFile /JS /OpenAction"), 0, avv)
        self.assertTrue(any("file incorporati" in a for a in avv), avv)

    # ---- RTF
    def test_rtf_testo_rami(self):
        s = "{\\rtf1 a\\tab b\\u8364 ?\\{x\\~y}".encode("latin-1")   # \tab, 荤 (euro), \{ letterale, \~ (spazio)
        t = documenti._rtf_testo(s, 1000)
        self.assertIn("\t", t)
        self.assertIn("€", t)        # 荤 = euro
        self.assertIn("{", t)             # \{ letterale

    def test_gruppo_e_rtf_non_valido(self):
        self.assertIsNone(documenti._gruppo("senza info", r"{\info"))
        aperto = documenti._gruppo(r"{\info senza chiusura " + "x" * 10, r"{\info")
        self.assertTrue(aperto.startswith(r"{\info"))
        self.assertIsNone(documenti.analizza_rtf(b"non e' rtf", 0, []))

    # ---- testo semplice
    def test_analizza_testo_codifiche(self):
        self.assertIn("UTF-8", documenti.analizza_testo(b"\xef\xbb\xbfciao", 0, [])["Codifica"])
        u16 = ("parola " * 20).encode("utf-16-le")
        self.assertIn("UTF-16 LE senza BOM", documenti.analizza_testo(u16, 0, [])["Codifica"])
        self.assertIn("cp1252", documenti.analizza_testo(b"caffe\xe8 \xe9 testo", 0, [])["Codifica"])


class ProvaLavoraDiretta(unittest.TestCase):
    """Rami di `lavora`: file oltre il limite (lettura troncata), tipi dedotti dall'estensione."""

    @staticmethod
    def _args(**kw):
        base = dict(limite_documento=0, estratto=0, _est_testo={"txt", "text"})
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_tronco_office(self):
        riga = {"estensione": "docx", "dimensione": 10 << 20}
        v = documenti.lavora(riga, documenti.fc.LettoreMemoria(S.docx()), self._args())
        self.assertEqual(v["tipo"], T_WORD)
        self.assertTrue(any("oltre il limite" in a for a in v["Avvisi"]), v)

    def test_tronco_sconosciuto(self):
        riga = {"estensione": "bin", "dimensione": 10 << 20}
        self.assertIsNone(documenti.lavora(riga, documenti.fc.LettoreMemoria(b"\x00" * 4096 + b"dati qualsiasi"), self._args()))

    def test_vuoto(self):
        riga = {"estensione": "docx", "dimensione": 1000}
        self.assertIsNone(documenti.lavora(riga, documenti.fc.LettoreMemoria(b""), self._args()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
