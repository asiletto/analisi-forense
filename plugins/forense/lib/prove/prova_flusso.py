# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove di flusso.py: l'ossatura dei parser in flusso (documenti, media, cifrati).

    uv run plugins/forense/lib/prove/prova_flusso.py

Si provano, con dati sintetici e senza alcuna evidenza reale:
  - LettoreMemoria e Finestra (accesso in avanti con buffer), su byte in memoria;
  - il Lettore con icat e la cache delle radici d'archivio, su un volume FAT16 minimo costruito in codice
    ed enumerato dall'orchestratore (The Sleuth Kit legge quel volume come un'immagine vera);
  - Cfb (contenitori OLE), office_cifrato e proprieta_ole, su contenitori OLE costruiti in codice;
  - xml_sicuro, nel_perimetro, estensione_ambigua, righe_candidate/righe_membri;
  - principale(): il ciclo completo con un lettore finto (nessun icat), con i rami di errore, ripresa,
    limite di tempo, scrittura a blocchi e codici di uscita.
Nulla viene scritto fuori dalle cartelle temporanee.
"""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
import threading
import types
import unittest
import zipfile
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[1]))                                   # lib/
sys.path.insert(0, str(QUI.parents[2] / "skills" / "artefatti-windows" / "prove"))   # sintetici.py

import archivio        # noqa: E402
import casodb          # noqa: E402
import flusso          # noqa: E402
import immagine        # noqa: E402
import sintetici as S  # noqa: E402
from casodb import Campo   # noqa: E402


def _zip(voci: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in voci.items():
            z.writestr(n, d)
    return buf.getvalue()


# --------------------------------------------------------------------------- lettori in memoria e Finestra

class ProvaLettoreMemoria(unittest.TestCase):
    def test_leggi_salta_termina(self):
        dati = b"\x89PNG\r\n\x1a\n" + b"corpo" * 100
        with flusso.LettoreMemoria(dati) as lm:
            self.assertEqual(lm.leggi(8), b"\x89PNG\r\n\x1a\n")
            self.assertEqual(lm.salta(5), 5)
            self.assertEqual(lm.testa(), dati[:1 << 20])
            self.assertIsNotNone(lm.entropia_testa())
            imp = lm.termina()
        self.assertEqual((imp.dimensione, imp.tipo_firma, imp.completo), (len(dati), "PNG", True))

    def test_completo_falso(self):
        imp = flusso.LettoreMemoria(b"abc", completo=False).termina()
        self.assertFalse(imp.completo)

    def test_finestra(self):
        lm = flusso.LettoreMemoria(b"0123456789" * 100)
        fin = flusso.Finestra(lm, iniziale=16)
        self.assertEqual(fin.get(0, 4), b"0123")                 # dentro il buffer
        self.assertEqual(len(fin.get(10, 10)), 10)               # estende il buffer in avanti
        self.assertEqual(len(fin.get(100, 8)), 8)                # salta in avanti oltre il buffer
        with self.assertRaises(ValueError):
            fin.get(50, 4)                                       # all'indietro oltre il buffer


# --------------------------------------------------------------------------- XML, nomi, estensioni, date

class ProvaFunzioniPure(unittest.TestCase):
    def test_xml_sicuro(self):
        self.assertEqual(flusso.nome_locale("{http://x}tag"), "tag")
        el = flusso.xml_sicuro(b"<a><b>x</b></a>")
        self.assertEqual(el.tag, "a")
        with self.assertRaises(ValueError):
            flusso.xml_sicuro(b"<a/>", massimo=1)                # troppo grande
        with self.assertRaises(ValueError):
            flusso.xml_sicuro(b'<!DOCTYPE x [<!ENTITY e "y">]><a/>')
        with self.assertRaises(ValueError):
            flusso.xml_sicuro('<?xml?><!DOCTYPE x><a/>'.encode("utf-16-le"))

    def test_estensione_ambigua(self):
        self.assertTrue(flusso.estensione_ambigua("dat"))
        self.assertTrue(flusso.estensione_ambigua(None))
        self.assertTrue(flusso.estensione_ambigua("001"))
        self.assertFalse(flusso.estensione_ambigua("exe"))

    def test_data_fs(self):
        self.assertEqual(flusso.data_fs({"creato_utc": "2020-01-01T00:00:00Z"}, "creato_utc").iso,
                         "2020-01-01T00:00:00.000000Z")
        self.assertIsNone(flusso.data_fs({}, "creato_utc"))

    def test_nel_perimetro(self):
        import re
        P = flusso.Perimetro
        base = P()
        self.assertTrue(flusso.nel_perimetro("radice.txt", 0, base))                       # radice del volume
        self.assertFalse(flusso.nel_perimetro("Windows/System32/x.dll", 0, base))          # cartella di sistema
        self.assertTrue(flusso.nel_perimetro("Users/mario/Documents/a.docx", 0, base))     # cartella utente
        self.assertFalse(flusso.nel_perimetro("Users/mario/AppData/Local/x", 0, base))     # AppData escluso
        self.assertTrue(flusso.nel_perimetro("Users/mario/AppData/Local/x", 0, P(appdata=True)))
        self.assertTrue(flusso.nel_perimetro("Users/mario/My Documents/a", 0, base))       # My Documents: ammesso
        self.assertFalse(flusso.nel_perimetro("Users/mario/Recent/a.lnk", 0, base))        # profilo escluso
        self.assertFalse(flusso.nel_perimetro("Users/default/Desktop/a", 0, base))         # account di sistema
        self.assertFalse(flusso.nel_perimetro("Users/mario", 0, base))                     # troppo corto
        self.assertTrue(flusso.nel_perimetro("$Recycle.Bin/S-1-5-21/a", 0, base))          # Cestino
        self.assertTrue(flusso.nel_perimetro("$OrphanFiles/x", 1, base))                   # orfani con cancellati
        self.assertFalse(flusso.nel_perimetro("$OrphanFiles/x", 1, P(cancellati=False)))
        self.assertTrue(flusso.nel_perimetro("TEMP/a.bin", 0, base))                       # cartella di primo livello non di sistema
        self.assertFalse(flusso.nel_perimetro("Users/mario/AppData/Local/Google/Chrome/User Data/Default/Cache/x", 0, P(appdata=True)))
        esc = P(escludi=(re.compile("Users/mario/Documents/.*"),))
        self.assertFalse(flusso.nel_perimetro("Users/mario/Documents/a", 0, esc))
        mod = P(modelli=(re.compile("Windows/Web/.*"),))
        self.assertTrue(flusso.nel_perimetro("Windows/Web/a", 0, mod))
        self.assertTrue(flusso.nel_perimetro("qualunque", 0, P(tutto_il_volume=True)))


# --------------------------------------------------------------------------- contenitori OLE (Cfb, office_cifrato, proprieta_ole)

FMT_SI = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")


class ProvaOle(unittest.TestCase):
    def test_cfb_di_base(self):
        dati = S.doc_ole()
        cfb = flusso.Cfb(dati)
        self.assertIn("WordDocument", cfb.nomi())
        self.assertTrue(cfb.ha("\x05SummaryInformation"))
        self.assertIsNotNone(cfb.flusso("WordDocument"))
        self.assertIsNone(cfb.flusso("InesistenteStream"))

    def test_cfb_non_valido(self):
        with self.assertRaises(ValueError):
            flusso.Cfb(b"non e' ole" + bytes(600))
        cattivo = bytearray(512)
        cattivo[0:8] = flusso.FIRMA_OLE
        struct.pack_into("<H", cattivo, 0x1E, 5)                 # settori da 32 byte: non valido
        with self.assertRaises(ValueError):
            flusso.Cfb(bytes(cattivo))

    def test_office_cifrato(self):
        self.assertIn("Word", flusso.office_cifrato(flusso.Cfb(S.doc_ole(cifrato=True))))
        self.assertIn("Agile", flusso.office_cifrato(flusso.Cfb(S.ooxml_cifrato())))
        self.assertIsNone(flusso.office_cifrato(flusso.Cfb(S.doc_ole())))        # non cifrato
        # OOXML standard (versione diversa da 4.4)
        std = S._ole({"EncryptionInfo": struct.pack("<HH", 3, 2) + b"\x00" * 8, "EncryptedPackage": b"x" * 100})
        self.assertIn("Standard", flusso.office_cifrato(flusso.Cfb(std)))
        # Word con offuscamento XOR
        fib = bytearray(0x200)
        struct.pack_into("<H", fib, 0, 0xA5EC)
        struct.pack_into("<H", fib, 10, 0x0100 | 0x8000)
        self.assertIn("XOR", flusso.office_cifrato(flusso.Cfb(S._ole({"WordDocument": bytes(fib)}))))
        # Excel 97-2003 (record FILEPASS)
        wb = struct.pack("<HH", 0x0809, 16) + b"\x00" * 16 + struct.pack("<HH", 0x002F, 2) + b"\x01\x00"
        self.assertIn("Excel", flusso.office_cifrato(flusso.Cfb(S._ole({"Workbook": wb}))))
        # PowerPoint 97-2003 (Current User)
        cu = b"\x00" * 8 + struct.pack("<I", 0xF3D1C4DF)
        self.assertIn("PowerPoint", flusso.office_cifrato(flusso.Cfb(S._ole({"Current User": cu}))))
        # Excel non cifrato: si scorre fino al record EOF e si esce (nessuna cifratura)
        wb_eof = struct.pack("<HH", 0x0809, 16) + b"\x00" * 16 + struct.pack("<HH", 0x000A, 0)
        self.assertIsNone(flusso.office_cifrato(flusso.Cfb(S._ole({"Workbook": wb_eof}))))

    def test_proprieta_ole(self):
        dati = flusso.Cfb(S.doc_ole()).flusso("\x05SummaryInformation")
        prop = flusso.proprieta_ole(dati)
        self.assertEqual(prop[2], "Titolo OLE")                 # LPSTR
        self.assertIsNotNone(prop[12])                          # FILETIME -> Istante
        # rami vuoti e limiti
        self.assertEqual(flusso.proprieta_ole(None), {})
        self.assertEqual(flusso.proprieta_ole(b"\x00" * 20), {})          # troppo corto
        self.assertEqual(flusso.proprieta_ole(bytes(48)), {})             # n_set < 1
        self.assertEqual(flusso.proprieta_ole(self._grezzo(600)), {})     # troppe proprietà
        self.assertEqual(flusso.proprieta_ole(self._grezzo(1)), {})       # elenco oltre la fine -> struct.error
        # LPWSTR
        lpwstr = S._propset([(2, 0x1F, struct.pack("<I", 4) + "abc\x00".encode("utf-16-le"))], FMT_SI)
        self.assertEqual(flusso.proprieta_ole(lpwstr).get(2), "abc")
        # stringhe dichiarate enormi: saltate (LPSTR e LPWSTR)
        enormi = S._propset([(2, 0x1E, struct.pack("<I", 1 << 21) + b"x"),
                             (3, 0x1F, struct.pack("<I", 1 << 21) + b"x")], FMT_SI)
        p2 = flusso.proprieta_ole(enormi)
        self.assertNotIn(2, p2)
        self.assertNotIn(3, p2)
        # codepage non valido -> LookupError -> ripiego su cp1252
        cp = S._propset([(1, 2, struct.pack("<H", 12345) + b"\x00\x00"),
                         (2, 0x1E, struct.pack("<I", 5) + b"ciao\x00")], FMT_SI)
        self.assertEqual(flusso.proprieta_ole(cp).get(2), "ciao")

    @staticmethod
    def _grezzo(n_prop: int, offset: int = 48) -> bytes:
        d = bytearray(offset + 8)
        struct.pack_into("<I", d, 24, 1)                        # n_set
        struct.pack_into("<I", d, 44, offset)                   # offset della sezione
        struct.pack_into("<I", d, offset + 4, n_prop)
        return bytes(d)


# --------------------------------------------------------------------------- contenitori OLE fedeli al formato

LIBERO, FINE, SETT_FAT, SETT_DIFAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC


def cfb_fedele(flussi: dict[str, bytes], ss: int = 512, vuoti_prima: int = 0) -> bytes:
    """Un contenitore OLE costruito come lo scrive Office (MS-CFB), a differenza di sintetici._ole:
    dimensioni esatte nella directory, flussi sotto i 4096 byte nel mini-flusso (settori da 64 byte,
    con la propria MiniFAT), settori da 512 (v3) o 4096 (v4), e la catena DIFAT quando le FAT sono
    più di 109. `vuoti_prima` inserisce settori liberi prima dei flussi grandi, così che le loro
    voci FAT cadano oltre le prime 109 FAT e vadano lette attraverso la DIFAT."""
    mss, taglio = 64, 4096
    settori: list[bytes] = []
    fat: list[int] = []

    def alloca(dati: bytes) -> int:
        if not dati:
            return FINE
        pezzi = [dati[i:i + ss].ljust(ss, b"\x00") for i in range(0, len(dati), ss)]
        inizio = len(settori)
        for k, p in enumerate(pezzi):
            settori.append(p)
            fat.append(inizio + k + 1 if k < len(pezzi) - 1 else FINE)
        return inizio

    # mini-flusso e MiniFAT
    mini, minifat, inizio_mini = bytearray(), [], {}
    for nome, d in flussi.items():
        if len(d) < taglio:
            n = max(1, -(-len(d) // mss))
            inizio_mini[nome] = len(minifat)
            for k in range(n):
                minifat.append(len(minifat) + 1 if k < n - 1 else FINE)
            mini += d.ljust(n * mss, b"\x00")
    pos_mini = alloca(bytes(mini))
    pos_minifat = alloca(b"".join(struct.pack("<I", x) for x in minifat))
    n_minifat = -(-len(minifat) * 4 // ss) if minifat else 0
    for _ in range(vuoti_prima):
        settori.append(bytes(ss))
        fat.append(LIBERO)
    inizio_grandi = {n: alloca(d) for n, d in flussi.items() if len(d) >= taglio}

    def voce(nome, tipo, inizio, dim, destra=LIBERO, figlio=LIBERO):
        e = bytearray(128)
        u = nome.encode("utf-16-le")
        e[:len(u)] = u
        struct.pack_into("<HBB", e, 64, len(u) + 2, tipo, 1)
        struct.pack_into("<III", e, 68, LIBERO, destra, figlio)
        struct.pack_into("<IQ", e, 116, inizio, dim)
        return bytes(e)
    nomi = list(flussi)
    voci = [voce("Root Entry", 5, pos_mini, len(mini), figlio=1 if nomi else LIBERO)]
    for i, n in enumerate(nomi, 1):
        inizio = inizio_mini[n] if len(flussi[n]) < taglio else inizio_grandi[n]
        voci.append(voce(n, 2, inizio, len(flussi[n]), destra=i + 1 if i < len(nomi) else LIBERO))
    pos_dir = alloca(b"".join(voci))

    # FAT e DIFAT in coda: quante ne servono per coprire anche se stesse
    per_fat, per_difat = ss // 4, ss // 4 - 1
    n_fat = n_difat = 0
    while True:
        totale = len(settori) + n_fat + n_difat
        nf = -(-totale // per_fat)
        nd = -(-(nf - 109) // per_difat) if nf > 109 else 0
        if (nf, nd) == (n_fat, n_difat):
            break
        n_fat, n_difat = nf, nd
    pos_fat = list(range(len(settori), len(settori) + n_fat))
    pos_difat = list(range(len(settori) + n_fat, len(settori) + n_fat + n_difat))
    fat += [SETT_FAT] * n_fat + [SETT_DIFAT] * n_difat
    fat += [LIBERO] * (n_fat * per_fat - len(fat))
    for k in range(n_fat):
        settori.append(b"".join(struct.pack("<I", x) for x in fat[k * per_fat:(k + 1) * per_fat]))
    resto = pos_fat[109:]
    for k in range(n_difat):
        voci_d = resto[k * per_difat:(k + 1) * per_difat]
        voci_d += [LIBERO] * (per_difat - len(voci_d))
        prossimo = pos_difat[k + 1] if k + 1 < n_difat else FINE
        settori.append(b"".join(struct.pack("<I", x) for x in voci_d + [prossimo]))

    h = bytearray(ss)
    h[0:8] = flusso.FIRMA_OLE
    struct.pack_into("<HHHHH", h, 24, 0x3E, 3 if ss == 512 else 4, 0xFFFE, 9 if ss == 512 else 12, 6)
    struct.pack_into("<I", h, 40, 0 if ss == 512 else -(-len(voci) * 128 // ss))
    struct.pack_into("<IIIIIIII", h, 44, n_fat, pos_dir, 0, taglio, pos_minifat if minifat else FINE,
                     n_minifat, pos_difat[0] if pos_difat else FINE, n_difat)
    testa = pos_fat[:109] + [LIBERO] * (109 - min(109, n_fat))
    struct.pack_into("<109I", h, 76, *testa)
    return bytes(h) + b"".join(settori)


def _encryption_info_agile() -> bytes:
    """EncryptionInfo Agile (versione 4.4) di dimensione realistica: sta nel mini-flusso."""
    xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
           '<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption">'
           '<keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" '
           'cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="AAAAAAAAAAAAAAAAAAAAAA=="/>'
           '</encryption>').encode()
    return struct.pack("<HHI", 4, 4, 0x40) + xml


class ProvaOleFedele(unittest.TestCase):
    """Mini-flussi, dimensioni esatte, settori da 4096 e DIFAT: i casi dei file Office veri."""

    def test_mini_flussi(self):
        info = _encryption_info_agile()
        piccolo = bytes(range(256)) * 2 + b"coda"          # 516 byte: 9 mini-settori concatenati
        for ss in (512, 4096):
            with self.subTest(settore=ss):
                cfb = flusso.Cfb(cfb_fedele({"EncryptionInfo": info, "Piccolo": piccolo,
                                             "EncryptedPackage": b"\x07" * 9000}, ss=ss))
                self.assertEqual(cfb.flusso("EncryptionInfo"), info)       # esatto, senza riempimento
                self.assertEqual(cfb.flusso("Piccolo"), piccolo)
                self.assertEqual(cfb.flusso("Piccolo", massimo=100), piccolo[:100])
                self.assertEqual(cfb.flusso("EncryptedPackage"), b"\x07" * 9000)
                self.assertEqual(flusso.office_cifrato(cfb), "Office OOXML cifrato (Agile, AES ChainingModeCBC)")

    def test_powerpoint_current_user_nel_mini_flusso(self):
        cu = struct.pack("<II", 20, 0) + struct.pack("<I", 0xF3D1C4DF) + bytes(48)    # 60 byte, come nei .ppt
        cfb = flusso.Cfb(cfb_fedele({"Current User": cu, "PowerPoint Document": bytes(5000)}))
        self.assertIn("PowerPoint", flusso.office_cifrato(cfb))
        chiaro = struct.pack("<II", 20, 0) + struct.pack("<I", 0xE391C05F) + bytes(48)
        self.assertIsNone(flusso.office_cifrato(flusso.Cfb(cfb_fedele({"Current User": chiaro}))))

    def test_ooxml_senza_dimensione_utile(self):
        cfb = flusso.Cfb(cfb_fedele({"EncryptionInfo": b"\x04", "EncryptedPackage": bytes(10)}))
        self.assertEqual(flusso.office_cifrato(cfb), "Office OOXML cifrato")

    def test_difat(self):
        """Più di 109 FAT (file oltre ~7 MB): le FAT oltre la 109ª si trovano dalla catena DIFAT."""
        grande = bytes(range(256)) * 40                       # 10240 byte
        dati = cfb_fedele({"WordDocument": grande, "Piccolo": b"ciao"}, vuoti_prima=14100)
        self.assertGreater(struct.unpack_from("<I", dati, 0x48)[0], 0)      # ci sono settori DIFAT
        cfb = flusso.Cfb(dati)
        self.assertGreater(len(cfb.fat), 109 * 128)
        self.assertEqual(cfb.flusso("WordDocument"), grande)
        self.assertEqual(cfb.flusso("Piccolo"), b"ciao")

    def test_file_troncato_e_fat_dichiarate_in_piu(self):
        dati = bytearray(cfb_fedele({"Piccolo": b"x" * 300, "Grande": b"g" * 8192}))
        # una FAT in più dichiarata nell'intestazione, con lo slot DIFAT libero: si salta
        struct.pack_into("<I", dati, 0x2C, struct.unpack_from("<I", dati, 0x2C)[0] + 1)
        cfb = flusso.Cfb(bytes(dati))
        self.assertEqual(cfb.flusso("Grande"), b"g" * 8192)
        # la catena del flusso grande punta oltre la fine del file: si legge ciò che c'è
        v = next(v for v in cfb.voci if v["nome"] == "Grande")
        cfb.d = cfb.d[:(v["inizio"] + 1 + 3) * 512]
        self.assertEqual(cfb.flusso("Grande"), b"g" * 1536)
        # mini-flusso più corto di quanto dice la MiniFAT
        cfb._mini_dati = cfb._mini_dati[:128]
        self.assertEqual(cfb.flusso("Piccolo"), b"x" * 128)


# --------------------------------------------------------------------------- principale(): il ciclo completo con lettore finto

def _definisci(caso, args):
    return caso.definisci_tipo("Flusso T", "Nostri",
                               [Campo("Nome", "testo", ruolo="nome_file"), Campo("SHA-256 Hash", "testo", ruolo="hash")])


def _accetta_fabbrica(args):
    return lambda r: True


def _lavora(r, f, args):
    p = r.get("percorso") or ""
    if "interrompi" in p:
        raise KeyboardInterrupt
    if "ignora" in p:
        return None                                             # non legge: f.pos resta 0
    f.leggi(1 << 20)
    return {"nome": r.get("nome") or "x"}


def _scrivi(es, caso, tipi, r, sid, ris, imp):
    p = r.get("percorso") or ""
    if "scriviko-caso" in p:
        raise casodb.ErroreCaso("errore di programmazione nel parser")
    if "scriviko" in p:
        raise RuntimeError("scrittura fallita")
    es.hit(tipi, {"Nome": ris["nome"], "SHA-256 Hash": imp.sha256}, sid)


def _dopo(es, caso, tipi, args, part):
    es.avviso("lavoro finale eseguito")


class _Orologio:
    """Orologio finto thread-safe: restituisce i valori di `sequenza`, poi sempre `poi`."""

    def __init__(self, sequenza, poi):
        self._seq = list(sequenza)
        self._poi = poi
        self._i = 0
        self._lock = threading.Lock()

    def monotonic(self):
        with self._lock:
            v = self._seq[self._i] if self._i < len(self._seq) else self._poi
            self._i += 1
            return v


def _finto_apri(caso, percorso_immagine, settore, riga, limiti=None):
    p = riga.get("percorso") or ""
    if "rotto" in p:
        raise OSError("sorgente non leggibile (sintetico)")
    dim = riga.get("dimensione") or 0
    dati = b"X" * max(1, min(dim, 40))
    return flusso.LettoreMemoria(dati)


class ProvaPrincipale(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        (d / "skills" / "ff" / "scripts").mkdir(parents=True)
        (d / "skills" / "ff" / "parser.toml").write_text(
            '[[parser]]\nnome = "finto-flusso"\nscript = "scripts/finto.py"\ningresso = []\nflusso = true\ntipi = ["Flusso T"]\n',
            encoding="utf-8")
        self.script = d / "skills" / "ff" / "scripts" / "finto.py"
        self.script.write_text("", encoding="utf-8")
        self.caso_dir = d / "caso"
        caso = casodb.apri(self.caso_dir, crea=True)
        caso.imposta("immagine", "/finta/immagine.E01")
        img = caso.aggiungi_sorgente("immagine", "/finta/immagine.E01")
        p1 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) "
                        "VALUES (?, 'P1', 0, 100000, 1)", (p1,))
        p2 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P2")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) "
                        "VALUES (?, 'P2', 100000, 100000, 0)", (p2,))
        self.p1 = p1

        def f(percorso, dim=40, cancellato=0):
            return caso.aggiungi_sorgente("file", percorso, padre_id=p1, voce_mft=f"{abs(hash(percorso)) % 9000 + 10}-128-1",
                                          dimensione=dim, cancellato=cancellato)
        f("Users/mario/Documents/match.txt", 40)
        f("Users/mario/Documents/mismatch.txt", 999)
        f("Users/mario/Documents/ignora.txt", 40)
        f("Users/mario/Documents/rotto.txt", 40)
        f("Users/mario/Documents/rotto-canc.txt", 40, cancellato=1)
        f("Users/mario/Documents/scriviko.txt", 40)
        f("Users/mario/Documents/cancellato-ok.txt", 40, cancellato=1)
        # file FAT/exFAT cancellati: Media entra con un avviso, Bassa (cancellato = 2) resta fuori (lib/fat_cancellati.py)
        caso.attributo_sorgente(f("Users/mario/Documents/fat-media.txt", 40, cancellato=1), "fat_affidabilita", "Media")
        caso.attributo_sorgente(f("Users/mario/Documents/fat-bassa.txt", 40, cancellato=2), "fat_affidabilita", "Bassa")
        f("Windows/System32/fuori.txt", 40)                      # fuori dall'ambito predefinito
        # un membro di archivio
        arch = f("Users/mario/Documents/arch.zip", 500)
        caso.registra_membro(arch, "Users/mario/Documents/arch.zip/membro.txt", "membro.txt", "zip",
                             dimensione=12, sha256="d" * 64)
        caso.chiudi()
        self.orig_apri = flusso.apri_lettore
        flusso.apri_lettore = _finto_apri
        self.orig_time = flusso.time

    def tearDown(self):
        flusso.apri_lettore = self.orig_apri
        flusso.time = self.orig_time
        flusso.svuota_cache_radici()
        self.tmp.cleanup()

    def _esegui(self, *extra, dopo=None):
        return flusso.principale(str(self.script), "1.0", _definisci, _accetta_fabbrica, _lavora, _scrivi,
                                 argv=["--caso", str(self.caso_dir), "--partizione", "P1", *extra], dopo=dopo)

    def _conta(self, tipo="Flusso T"):
        caso = casodb.apri(self.caso_dir, sola_lettura=True)
        n = caso.db.execute("SELECT count(*) FROM hit h JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ?", (tipo,)).fetchone()[0]
        caso.chiudi()
        return n

    def test_conta(self):
        self.assertEqual(self._esegui("--conta"), 0)
        self.assertEqual(self._conta(), 0)                       # --conta non scrive hit

    def test_passata_normale(self):
        self.assertEqual(self._esegui(dopo=_dopo), 0)
        self.assertGreater(self._conta(), 0)
        caso = casodb.apri(self.caso_dir, sola_lettura=True)
        liv = {r[0] for r in caso.db.execute("SELECT livello FROM errore")}
        messaggi = [r[0] for r in caso.db.execute("SELECT messaggio FROM errore")]
        caso.chiudi()
        self.assertIn("errore", liv)                             # file "rotto" non leggibile
        self.assertIn("avviso", liv)                             # cancellato non leggibile / byte attesi
        self.assertTrue(any("record non scritto" in m for m in messaggi))
        self.assertTrue(any("letti" in m for m in messaggi))

    def test_cancellati_fat_affidabilita(self):
        self.assertEqual(self._esegui("--ambito", "FAT"), 0)
        caso = casodb.apri(self.caso_dir, sola_lettura=True)
        avvisi = [r[0] for r in caso.db.execute("SELECT dove FROM errore WHERE messaggio LIKE '%affidabilità Media%'")]
        hit = [r[0] for r in caso.db.execute("SELECT s.percorso FROM posizione p JOIN sorgente s USING(sorgente_id)")]
        caso.chiudi()
        self.assertEqual(avvisi, ["Users/mario/Documents/fat-media.txt"])
        self.assertIn("Users/mario/Documents/fat-media.txt", hit)
        self.assertNotIn("Users/mario/Documents/fat-bassa.txt", hit)

    def test_opzioni_di_ambito(self):
        self.assertEqual(self._esegui("--tutto-il-volume", "--senza-cancellati", "--limite-file", "3"), 0)
        self.assertEqual(self._esegui("--modello", "Windows/System32/*", "--escludi", "Users/mario/Documents/ignora.txt"), 0)

    def test_ripresa(self):
        self.assertEqual(self._esegui("--ambito", "R"), 0)
        n1 = self._conta()
        self.assertEqual(self._esegui("--ambito", "R", "--riprendi"), 0)   # i file già fatti si saltano
        self.assertEqual(self._conta(), n1)

    def test_limite_di_tempo(self):
        flusso.time = _Orologio([0.0, 0.0], 10_000.0)            # scadenza=60, poi ogni file è oltre la scadenza
        codice = self._esegui("--ambito", "TMO", "--minuti", "1")
        self.assertEqual(codice, 0)
        caso = casodb.apri(self.caso_dir, sola_lettura=True)
        nota = caso.db.execute("SELECT nota FROM esecuzione WHERE ambito='TMO' ORDER BY esecuzione_id DESC LIMIT 1").fetchone()[0]
        caso.chiudi()
        self.assertIn("interrotto", nota)

    def test_blocco_e_avanzamento(self):
        # oltre 500 file: scrittura a blocchi e stampa di avanzamento (orologio finto che supera i 30 s)
        caso = casodb.apri(self.caso_dir)
        for i in range(600):
            caso.aggiungi_sorgente("file", f"Users/mario/Documents/m{i}.txt", padre_id=self.p1,
                                   voce_mft=f"{20000 + i}-128-1", dimensione=40)
        caso.chiudi()
        flusso.time = _Orologio([0.0], 1000.0)
        self.assertEqual(self._esegui("--ambito", "B"), 0)
        self.assertGreater(self._conta(), 500)

    def test_codici_di_errore(self):
        # partizione non enumerata -> 2
        self.assertEqual(flusso.principale(str(self.script), "1.0", _definisci, _accetta_fabbrica, _lavora, _scrivi,
                         argv=["--caso", str(self.caso_dir), "--partizione", "P2"]), 2)
        # caso inesistente -> 2
        self.assertEqual(flusso.principale(str(self.script), "1.0", _definisci, _accetta_fabbrica, _lavora, _scrivi,
                         argv=["--caso", str(Path(self.tmp.name) / "niente"), "--partizione", "P1"]), 2)
        # definisci che solleva -> errore fatale 1
        def esplode(caso, args):
            raise RuntimeError("definisci fallita")
        self.assertEqual(flusso.principale(str(self.script), "1.0", esplode, _accetta_fabbrica, _lavora, _scrivi,
                         argv=["--caso", str(self.caso_dir), "--partizione", "P1", "--ambito", "X"]), 1)

    def test_argomenti_in_piu(self):
        def aggiungi(ap):
            ap.add_argument("--mio-flag", action="store_true")
        codice = flusso.principale(str(self.script), "1.0", _definisci, _accetta_fabbrica, _lavora, _scrivi,
                                   aggiungi=aggiungi,
                                   argv=["--caso", str(self.caso_dir), "--partizione", "P1", "--ambito", "AG", "--mio-flag"])
        self.assertEqual(codice, 0)

    def test_interruzione(self):
        caso = casodb.apri(self.caso_dir)
        caso.aggiungi_sorgente("file", "Users/mario/Documents/interrompi.txt", padre_id=self.p1,
                               voce_mft="31000-128-1", dimensione=40)
        caso.chiudi()
        self.assertEqual(self._esegui("--ambito", "INT", "--processi", "1"), 130)

    def test_scrivi_errore_caso_e_fatale(self):
        # scrivi che solleva ErroreCaso (errore di programmazione) -> rilanciato -> codice 1
        caso = casodb.apri(self.caso_dir)
        caso.aggiungi_sorgente("file", "Users/mario/Documents/scriviko-caso.txt", padre_id=self.p1,
                               voce_mft="30000-128-1", dimensione=40)
        caso.chiudi()
        self.assertEqual(self._esegui("--ambito", "EC"), 1)


# --------------------------------------------------------------------------- Lettore (icat) e cache, su un volume FAT16 reale

ROOT_ZIP = _zip({"posta.zip": _zip({"lettera.txt": b"ciao mondo"}), "nota.txt": b"n"})
FILE_FAT = {
    "Users/mario/Documents/nota.txt": b"contenuto del file di prova " * 8,
    "Users/mario/Downloads/root.zip": ROOT_ZIP,
    "Users/mario/Documents/terzo.txt": b"il terzo file del volume",
    "Users/mario/Documents/grande.bin": bytes(300 * 1024),     # più grande del buffer del pipe: icat resta in scrittura
}


@unittest.skipUnless(__import__("shutil").which("icat"), "icat non disponibile")
class ProvaLettoreReale(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        img = base / "disco.img"
        img.write_bytes(S.crea_fat(FILE_FAT))
        cls.caso_dir = S.crea_caso(base, img)
        cls.caso = casodb.apri(cls.caso_dir)
        cls.part = cls.caso.partizione("P1")
        cls.settore = cls.part["settore_inizio"]
        cls.imgpath = cls.caso.percorso_immagine()

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def _voce(self, frammento):
        r = self.caso.db.execute("SELECT voce_mft, dimensione FROM sorgente WHERE percorso LIKE ? AND tipo='file'",
                                 (f"%{frammento}",)).fetchone()
        self.assertIsNotNone(r, frammento)
        return r

    def test_lettore_icat(self):
        r = self._voce("nota.txt")
        with flusso.Lettore(self.imgpath, self.settore, r["voce_mft"]) as f:
            testa = f.leggi(10)
            self.assertEqual(len(testa), 10)
            f.salta(5)
            f.salta(1 << 30)                                     # salta oltre la fine
            self.assertIsNotNone(f.testa())
            self.assertIsNotNone(f.entropia_testa())
            imp = f.termina()
        self.assertEqual(imp.dimensione, r["dimensione"])
        self.assertEqual(len(imp.sha256), 64)

    def test_lettore_icat_errore(self):
        with self.assertRaises(immagine.ErroreImmagine):
            with flusso.Lettore(self.imgpath, self.settore, "999999") as f:
                f.termina()

    def test_lettore_chiuso_mentre_scrive(self):
        r = self._voce("grande.bin")
        f = flusso.Lettore(self.imgpath, self.settore, r["voce_mft"])
        f.leggi(16)                                              # icat resta bloccato in scrittura sul pipe
        f.chiudi()                                              # lo termina (kill) senza drenare

    def test_apri_lettore_file(self):
        r = self._voce("terzo.txt")
        with flusso.apri_lettore(self.caso, self.imgpath, self.settore, {"tipo": "file", "voce_mft": r["voce_mft"]}) as f:
            self.assertEqual(f.termina().dimensione, r["dimensione"])

    def test_cache_radici(self):
        flusso.svuota_cache_radici()
        voci = [self._voce("nota.txt")["voce_mft"], self._voce("terzo.txt")["voce_mft"], self._voce("root.zip")["voce_mft"]]
        for v in voci:
            self.assertTrue(flusso._radice_in_cache(self.imgpath, self.settore, v, 1 << 20))
        self.assertLessEqual(len(flusso._CACHE_ORDINE), flusso._CACHE_MAX)   # sfratto LRU
        flusso.svuota_cache_radici()
        self.assertEqual(flusso._CACHE_ORDINE, [])

    def test_membro_via_icat(self):
        arch = self.caso.db.execute("SELECT sorgente_id, voce_mft FROM sorgente WHERE percorso LIKE '%root.zip' AND tipo='file'").fetchone()
        r = archivio.esplora(ROOT_ZIP, "zip", archivio.Limiti(), "Users/mario/Downloads/root.zip")

        def reg(padre, base, formato, membri):
            for m in membri:
                perc = f"{base}/{m.percorso_interno}"
                sid, _ = self.caso.registra_membro(padre, perc, m.nome_grezzo, formato, nome=m.nome_file,
                                                   dimensione=m.dimensione, sha256=m.sha256)
                if m.e_archivio and m.figli:
                    reg(sid, perc, m.formato_archivio, m.figli)
        reg(arch["sorgente_id"], "Users/mario/Downloads/root.zip", "zip", r.membri)
        righe = flusso.righe_membri(self.caso, self.part, flusso.Perimetro(tutto_il_volume=True), lambda rr: True, 1 << 30)
        lett = [x for x in righe if x["percorso"].endswith("lettera.txt")][0]
        # catena già risolta (righe_membri): apri_lettore legge la radice con icat e attraversa i contenitori
        with flusso.apri_lettore(self.caso, self.imgpath, self.settore, lett) as f:
            self.assertEqual(f.leggi(1 << 20), b"ciao mondo")
        # catena NON risolta: apri_lettore la risale dal database (byte_membro)
        grezza = {"tipo": "membro_archivio", "sorgente_id": lett["sorgente_id"], "dimensione": 10}
        with flusso.apri_lettore(self.caso, self.imgpath, self.settore, grezza) as f:
            self.assertEqual(f.termina().dimensione, 10)


# --------------------------------------------------------------------------- file ext cancellati: mappa dei blocchi e LettoreBlocchi

class _T:
    """Un tratto come quelli di `ext_cancellati.Tratto` (serve solo la forma)."""
    def __init__(self, logico, fisico, n, init=True):
        self.logico, self.fisico, self.n, self.init = logico, fisico, n, init


class ProvaMappaBlocchi(unittest.TestCase):
    def test_serializza_e_leggi(self):
        testo = flusso.serializza_mappa(1024, 512, 5000, [_T(0, 7, 2), _T(4, 20, 1, False)])
        m = flusso.leggi_mappa(testo)
        self.assertEqual(m, {"bs": 1024, "bsett": 512, "dim": 5000, "t": [(0, 7, 2, 1), (4, 20, 1, 0)]})
        for troppo in ([], None):
            self.assertIsNone(flusso.serializza_mappa(1024, 512, 5000, troppo or []))
        self.assertIsNone(flusso.serializza_mappa(1024, 512, 0, [_T(0, 7, 2)]))
        self.assertIsNone(flusso.serializza_mappa(1024, 512, None, [_T(0, 7, 2)]))
        self.assertIsNone(flusso.serializza_mappa(1024, 512, 100, [_T(k, k, 1) for k in range(flusso.MAX_TRATTI_MAPPA + 1)]))

    def test_mappe_non_valide(self):
        def mappa(**kw):
            m = {"v": 1, "bs": 1024, "bsett": 512, "dim": 100, "t": [[0, 1, 1, 1]]}
            m.update(kw)
            return json.dumps(m)
        for cattiva in (None, "", "non json", "{}", mappa(bs=1000), mappa(bs=0), mappa(dim=0), mappa(t=[]),
                        mappa(t=[[2, 1, 1, 1], [1, 5, 1, 1]]),          # tratti non ordinati: sovrapposti
                        mappa(t=[[0, -1, 1, 1]]), mappa(t=[[0, 1, 0, 1]]), mappa(t=[[0, 1, 1]]), mappa(t=[5]),
                        mappa(bs="x")):
            self.assertIsNone(flusso.leggi_mappa(cattiva), cattiva)
        self.assertIsNotNone(flusso.leggi_mappa(mappa()))

    def test_carica_mappa(self):
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "c", crea=True)
            sid = caso.aggiungi_sorgente("file", "a", voce_mft="1")
            self.assertIsNone(flusso.carica_mappa(caso, sid))
            caso.imposta_attributo(sid, flusso.ATTRIBUTO_BLOCCHI, flusso.serializza_mappa(1024, 512, 10, [_T(0, 3, 1)]))
            self.assertEqual(flusso.carica_mappa(caso, sid)["dim"], 10)
            caso.chiudi()


class ProvaCasodbAttributi(unittest.TestCase):
    def test_imposta_attributo_e_aggiorna_sorgente(self):
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "c", crea=True)
            sid = caso.aggiungi_sorgente("file", "a/b.txt", voce_mft="1", dimensione=0)
            caso.imposta_attributo(sid, "k", "uno")
            caso.imposta_attributo(sid, "k", "due")                     # sostituisce, non accumula
            self.assertEqual(caso.db.execute("SELECT count(*) FROM sorgente_attributo WHERE nome = 'k'").fetchone()[0], 1)
            self.assertEqual(caso.attributo(sid, "k"), "due")
            caso.imposta_attributo(sid, "k", None)                      # None toglie
            self.assertIsNone(caso.attributo(sid, "k"))
            caso.aggiorna_sorgente(sid, dimensione=77, nome="c.txt")
            caso.aggiorna_sorgente(sid)                                 # nulla da fare
            riga = caso.info_sorgente(sid)
            self.assertEqual((riga["dimensione"], riga["nome"], riga["percorso"]), (77, "c.txt", "a/b.txt"))
            with self.assertRaises(casodb.ErroreCaso):
                caso.aggiorna_sorgente(sid, tipo="cartella")            # il tipo non si cambia
            with self.assertRaises(casodb.ErroreCaso):
                caso.aggiorna_sorgente(sid, inesistente=1)
            caso.chiudi()


def _raw_distinto(n_blocchi=80, bs=1024) -> bytes:
    """Un'immagine in cui ogni blocco da `bs` ha contenuto proprio (il numero del blocco ripetuto)."""
    return b"".join((k.to_bytes(4, "little") * (bs // 4)) for k in range(n_blocchi))


@unittest.skipUnless(__import__("shutil").which("img_cat"), "img_cat non disponibile")
class ProvaLettoreBlocchi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.img = str(Path(cls.tmp.name) / "d.raw")
        cls.settore = 8                                    # la "partizione" parte al settore 8 (byte 4096)
        cls.raw = bytes(4096) + _raw_distinto(2200)        # 2200 blocchi da 1 KiB dopo l'offset: oltre 2 MiB
        Path(cls.img).write_bytes(cls.raw)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def blocco(self, k, n=1):
        return self.raw[4096 + k * 1024:4096 + (k + n) * 1024]

    def mappa(self, dim, tratti, bs=1024, bsett=512):
        return {"bs": bs, "bsett": bsett, "dim": dim, "t": tratti}

    def leggi_tutto(self, mappa, settore=None, passo=1 << 20):
        out = b""
        with flusso.LettoreBlocchi(self.img, self.settore if settore is None else settore, mappa, "x") as f:
            while True:
                b = f.leggi(passo)
                if not b:
                    break
                out += b
            imp = f.termina()
        self.assertEqual((imp.dimensione, imp.sha256), (len(out), hashlib.sha256(out).hexdigest()))
        return out

    def test_tratti_buchi_e_non_inizializzati(self):
        # blocchi logici: 0-1 dati, 2-3 buco, 4-5 non inizializzati, 6-8 dati ma il file finisce a metà del blocco 8
        m = self.mappa(8 * 1024 + 500, [(0, 3, 2, 1), (4, 10, 2, 0), (6, 20, 3, 1)])
        atteso = self.blocco(3, 2) + bytes(4096) + self.blocco(20, 3)[:2048 + 500]
        self.assertEqual(self.leggi_tutto(m), atteso)
        self.assertEqual(self.leggi_tutto(m, passo=100), atteso)            # letture piccole che attraversano i tratti

    def test_coda_sparsa_e_fine_nel_buco(self):
        self.assertEqual(self.leggi_tutto(self.mappa(3000, [(0, 3, 1, 1)])), self.blocco(3) + bytes(3000 - 1024))
        # il file finisce dentro il buco: il secondo tratto non si legge
        self.assertEqual(self.leggi_tutto(self.mappa(2500, [(0, 3, 1, 1), (5, 10, 1, 1)])), self.blocco(3) + bytes(2500 - 1024))
        # il file finisce proprio alla fine del primo tratto
        self.assertEqual(self.leggi_tutto(self.mappa(1024, [(0, 3, 1, 1), (1, 10, 1, 1)])), self.blocco(3))
        # un file fatto solo di buco
        self.assertEqual(self.leggi_tutto(self.mappa(5000, [(8, 3, 1, 1)])), bytes(5000))

    def test_settore_zero(self):
        # `img_cat -s 0` non esiste: con partizione e blocco a zero si omette -s
        m = self.mappa(2048, [(0, 0, 2, 1)])
        with flusso.LettoreBlocchi(self.img, 0, m) as f:
            self.assertEqual(f.leggi(1 << 20), self.raw[:2048])

    def test_interfaccia_lettore(self):
        m = self.mappa(2 * 1024 * 1024, [(0, 100, 2048, 1)])               # 2 MiB: più del pipe
        with flusso.LettoreBlocchi(self.img, self.settore, m) as f:
            self.assertEqual(f.leggi(16), self.blocco(100)[:16])
            self.assertEqual(f.salta(1000), 1000)
            self.assertEqual(f.pos, 1016)
            self.assertEqual(len(f.testa()), 1016)
            self.assertIsNotNone(f.entropia_testa())
            imp = f.termina()
            self.assertEqual(imp.dimensione, 2 * 1024 * 1024)
            self.assertEqual(imp.sha256, hashlib.sha256(self.blocco(100, 2048)).hexdigest())
            self.assertEqual(f.leggi(10), b"")                              # a fine file
            self.assertEqual(f.salta(10), 0)
        # chiuso mentre img_cat scrive ancora: lo termina senza errori
        f = flusso.LettoreBlocchi(self.img, self.settore, m)
        f.leggi(16)
        f.chiudi()
        f.chiudi()                                                          # idempotente
        # richieste vuote
        with flusso.LettoreBlocchi(self.img, self.settore, m) as f:
            self.assertEqual(f._src.read(0), b"")

    def test_errore_di_lettura(self):
        # tratto oltre la fine dell'immagine: img_cat non dà i byte attesi
        m = self.mappa(1024, [(0, 10_000_000, 1, 1)])
        with self.assertRaises(immagine.ErroreImmagine):
            self.leggi_tutto(m)

    def test_uscita_diversa_da_zero(self):
        class Fantoccio:
            returncode = 3

            def __init__(self, *a, **k):
                self.stdout, self.stderr = io.BytesIO(bytes(1024)), io.BytesIO(b"guasto")

            def poll(self):
                return 3

            def wait(self):
                return 3

            def kill(self):
                pass
        reale = flusso.subprocess.Popen
        flusso.subprocess.Popen = Fantoccio
        try:
            with self.assertRaises(immagine.ErroreImmagine):
                self.leggi_tutto(self.mappa(1024, [(0, 3, 1, 1)]))
        finally:
            flusso.subprocess.Popen = reale

    def test_apri_lettore_con_mappa(self):
        riga = {"tipo": "file", "voce_mft": "12", "_blocchi": self.mappa(1500, [(0, 3, 2, 1)])}
        with flusso.apri_lettore(None, self.img, self.settore, riga) as f:
            self.assertIsInstance(f, flusso.LettoreBlocchi)
            self.assertEqual(f.leggi(1 << 20), self.blocco(3, 2)[:1500])

    def test_cache_radici_con_mappa(self):
        flusso.svuota_cache_radici()
        a = self.mappa(1024, [(0, 3, 1, 1)])
        b = self.mappa(1024, [(0, 4, 1, 1)])
        self.assertEqual(flusso._radice_in_cache(self.img, self.settore, "5", 1 << 20, a), self.blocco(3))
        # stessa voce, altra mappa: un altro contenuto (non la cache della prima)
        self.assertEqual(flusso._radice_in_cache(self.img, self.settore, "5", 1 << 20, b), self.blocco(4))
        flusso.svuota_cache_radici()

    def test_righe_e_membri_di_un_archivio_recuperato(self):
        """Un file ext cancellato e recuperato: righe_candidate lo propone con la mappa; un suo membro si legge in memoria."""
        zipb = _zip({"dentro/lettera.txt": b"ciao dal file cancellato" * 20})
        nb = -(-len(zipb) // 1024)
        raw = bytearray(self.raw)
        raw[4096 + 30 * 1024:4096 + 30 * 1024 + len(zipb)] = zipb               # lo zip sta ai blocchi 30..
        img2 = Path(self.tmp.name) / "d2.raw"
        img2.write_bytes(bytes(raw))
        mappa = flusso.serializza_mappa(1024, 512, len(zipb), [_T(0, 30, nb)])
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "c", crea=True)
            img = caso.aggiungi_sorgente("immagine", str(img2))
            caso.imposta("immagine", str(img2))
            p = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) VALUES (?, 'P1', ?, 1000, 1)",
                            (p, self.settore))
            part = caso.partizione("P1")
            rec = caso.aggiungi_sorgente("file", "cancellati/pacco.zip", padre_id=p, voce=18, voce_mft="18", dimensione=len(zipb), cancellato=1)
            caso.imposta_attributo(rec, flusso.ATTRIBUTO_BLOCCHI, mappa)
            riass = caso.aggiungi_sorgente("file", "$OrphanFiles/inode-9-g1", padre_id=p, voce=9, voce_mft="9", dimensione=50, cancellato=2)
            caso.imposta_attributo(riass, flusso.ATTRIBUTO_BLOCCHI, flusso.serializza_mappa(1024, 512, 50, [_T(0, 40, 1)]))
            senza_mappa = caso.aggiungi_sorgente("file", "$OrphanFiles/inode-8-g1", padre_id=p, voce=8, voce_mft="8", dimensione=50, cancellato=2)
            guasta = caso.aggiungi_sorgente("file", "$OrphanFiles/inode-7-g1", padre_id=p, voce=7, voce_mft="7", dimensione=50, cancellato=2)
            caso.imposta_attributo(guasta, flusso.ATTRIBUTO_BLOCCHI, "non json")
            vivo = caso.aggiungi_sorgente("file", "vivo.txt", padre_id=p, voce=20, voce_mft="20-128-1", dimensione=10)
            per = flusso.Perimetro(tutto_il_volume=True)
            righe = {r["sorgente_id"]: r for r in flusso.righe_candidate(caso, part, per, lambda r: True, 1 << 30)}
            self.assertIn("_blocchi", righe[vivo])
            self.assertIsNone(righe[vivo]["_blocchi"])                           # file normale: icat
            self.assertEqual(righe[rec]["_blocchi"]["dim"], len(zipb))
            self.assertIn(riass, righe)                                          # cancellato = 2 ma con la mappa: entra
            self.assertNotIn(senza_mappa, righe)                                 # cancellato = 2 senza mappa: no (come prima)
            self.assertNotIn(guasta, righe)                                      # mappa illeggibile: no
            senza_canc = flusso.righe_candidate(caso, part, flusso.Perimetro(cancellati=False), lambda r: True, 1 << 30)
            self.assertNotIn(rec, {r["sorgente_id"] for r in senza_canc})
            # il contenuto della riga si legge dai blocchi
            with flusso.apri_lettore(caso, str(img2), self.settore, righe[rec]) as f:
                self.assertEqual(f.leggi(1 << 20), zipb)
            # il membro dello zip recuperato: registrato come farebbe `archivi`, poi letto in memoria dalla radice a blocchi
            caso.registra_membro(rec, "cancellati/pacco.zip/dentro/lettera.txt", "dentro/lettera.txt", "zip", dimensione=480, cancellato=1)
            membri = flusso.righe_membri(caso, part, per, lambda r: True, 1 << 30)
            self.assertEqual(len(membri), 1)
            self.assertEqual(membri[0]["_radice_blocchi"]["dim"], len(zipb))
            with flusso.apri_lettore(caso, str(img2), self.settore, membri[0]) as f:
                self.assertEqual(f.leggi(1 << 20), b"ciao dal file cancellato" * 20)
            # catena non risolta (uso diretto): la mappa della radice si carica dal database
            flusso.svuota_cache_radici()
            grezza = {"tipo": "membro_archivio", "sorgente_id": membri[0]["sorgente_id"], "dimensione": 480}
            with flusso.apri_lettore(caso, str(img2), self.settore, grezza) as f:
                self.assertEqual(f.termina().dimensione, 480)
            flusso.svuota_cache_radici()
            caso.chiudi()


class ProvaRigheCandidate(unittest.TestCase):
    """righe_candidate e righe_membri: selezione, ambito, catena (senza icat)."""

    def test_candidati_e_membri(self):
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "c", crea=True)
            img = caso.aggiungi_sorgente("immagine", "i.E01")
            p = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P1', 0, 1000)", (p,))
            part = caso.partizione("P1")
            caso.aggiungi_sorgente("file", "Users/mario/Documents/a.txt", padre_id=p, voce_mft="10-128-1", dimensione=10)
            caso.aggiungi_sorgente("file", "Windows/System32/sys.dll", padre_id=p, voce_mft="11-128-1", dimensione=10)  # fuori ambito
            caso.aggiungi_sorgente("file", "Users/mario/Documents/del.txt", padre_id=p, voce_mft="12-128-1", dimensione=10, cancellato=1)
            per = flusso.Perimetro()
            scelte = flusso.righe_candidate(caso, part, per, lambda r: True, 1 << 30)
            nomi = {r["percorso"] for r in scelte}
            self.assertIn("Users/mario/Documents/a.txt", nomi)
            self.assertNotIn("Windows/System32/sys.dll", nomi)                 # ambito
            self.assertNotIn("Users/mario/Documents/a.txt", flusso.righe_candidate(caso, part, per, lambda r: False, 1 << 30))  # accetta
            senza = flusso.righe_candidate(caso, part, flusso.Perimetro(cancellati=False), lambda r: True, 1 << 30)
            self.assertNotIn("Users/mario/Documents/del.txt", {r["percorso"] for r in senza})

            # membri: uno valido, uno la cui radice ha voce_mft nullo (scartato), uno fuori ambito
            arch = caso.aggiungi_sorgente("file", "Users/mario/Documents/arch.zip", padre_id=p, voce_mft="20-128-1", dimensione=100)
            caso.registra_membro(arch, "Users/mario/Documents/arch.zip/buono.txt", "buono.txt", "zip", dimensione=5)
            caso.registra_membro(arch, "Windows/arch.zip/fuori.txt", "fuori.txt", "zip", dimensione=5)
            senza_mft = caso.aggiungi_sorgente("file", "Users/mario/Documents/no.zip", padre_id=p, dimensione=50)  # voce_mft NULL
            caso.registra_membro(senza_mft, "Users/mario/Documents/no.zip/x.txt", "x.txt", "zip", dimensione=5)
            membri = flusso.righe_membri(caso, part, flusso.Perimetro(), lambda r: True, 1 << 30)
            perc = {r["percorso"] for r in membri}
            self.assertIn("Users/mario/Documents/arch.zip/buono.txt", perc)
            self.assertNotIn("Windows/arch.zip/fuori.txt", perc)               # fuori ambito
            self.assertNotIn("Users/mario/Documents/no.zip/x.txt", perc)       # radice senza voce_mft
            # accetta che rifiuta tutto: nessun membro
            self.assertEqual(flusso.righe_membri(caso, part, flusso.Perimetro(), lambda r: False, 1 << 30), [])
            # membro di un'ALTRA partizione: scartato (sigla diversa)
            p2 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P2")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P2', 2000, 1000)", (p2,))
            arch2 = caso.aggiungi_sorgente("file", "Users/mario/Documents/altra.zip", padre_id=p2, voce_mft="40-128-1", dimensione=50)
            caso.registra_membro(arch2, "Users/mario/Documents/altra.zip/y.txt", "y.txt", "zip", dimensione=5)
            perc2 = {r["percorso"] for r in flusso.righe_membri(caso, part, flusso.Perimetro(), lambda r: True, 1 << 30)}
            self.assertNotIn("Users/mario/Documents/altra.zip/y.txt", perc2)   # appartiene a P2
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=1)
