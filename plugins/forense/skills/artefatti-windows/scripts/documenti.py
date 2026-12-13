# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei documenti, letti IN FLUSSO dall'immagine (nessun file viene scritto su disco).

    uv run documenti.py --caso CASO [--partizione P3] [--tutto-il-volume] [--appdata] [--minuti N] [--riprendi]
                        [--estratto N] [--limite-documento MIB] [--conta]

Come lavora. Sceglie nella tabella `sorgente` i file dell'ambito (di base: cartelle utente fuori da
AppData, radici dei volumi, cartelle pubbliche, Cestino, file cancellati recuperabili; vedi
`lib/flusso.py` e le opzioni `--tutto-il-volume`, `--appdata`, `--modello`...) con estensione di
documento o, se l'estensione non dice nulla, con la firma giusta. Ogni file passa da `icat` a un
oggetto in memoria: i metadati si leggono lì, gli hash MD5, SHA-1 e SHA-256 si calcolano sullo stesso
flusso. Nel database finiscono solo metadati, hash, tipo e, se non disattivato, un estratto di testo
puro dei primi N caratteri (`--estratto N`, predefinito 4096; `--estratto 0` lo disattiva). Gli archivi
OOXML si aprono in memoria con `zipfile` (letture limitate, nessuna estrazione); l'XML si interpreta
senza DTD né entità; le macro non si eseguono (si segnala solo se ci sono); PDF e RTF si scorrono come testo.

Il tipo si decide dal CONTENUTO, non dal nome: un `.doc` che è un RTF diventa "RTF Documents".

Tipi prodotti (nomi dello strumento di riferimento):
  "Microsoft Word Documents", "Microsoft Excel Documents", "Microsoft PowerPoint Documents"
        OOXML (docProps/core.xml e app.xml) e OLE 97-2003 (SummaryInformation, DocumentSummaryInformation)
  "PDF Documents"   Info, XMP, pagine, cifratura, JavaScript, file incorporati, azioni automatiche
  "RTF Documents"   gruppo \\info, oggetti incorporati
  "Text Documents"  codifica ed estratto

Campi dello strumento di riferimento replicati con lo stesso nome (Filename, Title, Authors, Last Author, Company, date,
dimensione, MD5, SHA1). Non replicati: i campi allegato ("File", "File Content", "_ext") e "Saved Size
(Bytes)" (byte salvati dallo strumento di riferimento tra gli allegati). Campi nostri: SHA-256, formato, applicazione, modello,
revisione, pagine, parole, minuti di modifica, cifrato, macro, collegamenti esterni, oggetti incorporati,
protezione, avvisi, estratto di testo, percorso.

Date. OOXML e XMP hanno il fuso (Z o scostamento): UTC esatto. Le date di SummaryInformation sono
FILETIME e si trattano come UTC (Office 97-2003 in realtà le scrive spesso in ora locale: non lo si può
sapere dal file). Una data PDF senza scostamento è di fuso ignoto: si conserva il testo originale, senza
convertirla. Date in ora locale nella fonte: nessuna dichiarata come tale.

Documenti protetti. Cifrati: OOXML con EncryptionInfo/EncryptedPackage, Word/Excel/PowerPoint 97-2003
con il segnale di cifratura, PDF con /Encrypt: hit con Cifrato = 1 (i metadati, che sono cifrati o
inaccessibili, mancano). "Protezione" riporta anche la sola protezione di modifica (documentProtection,
sheetProtection, workbookProtection, modifyVerifier).

Limiti. File oltre `--limite-documento` MiB (predefinito 64): letti i primi byte per tipo e hash, metadati
parziali e un avviso. Testo estratto: OOXML (testo dei paragrafi, delle stringhe condivise, delle diapositive),
Word 97-2003 solo se il testo è contiguo (non salvato in modo incrementale), PDF solo con font semplici
(nessuna decodifica ToUnicode: i testi in Identity-H non si leggono), RTF e testo semplice. Niente OCR.
Differenze note rispetto allo strumento di riferimento: vedi references/documenti-media-cifrati.md.
"""
import argparse
import re
import struct
import sys
import zipfile
import zlib
from html import unescape
from io import BytesIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import flusso as fc               # noqa: E402
import tempo                      # noqa: E402
from casodb import Campo         # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

EST_WORD = {"doc", "docx", "docm", "dot", "dotx", "dotm"}
EST_EXCEL = {"xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "xltm", "xlam", "xla"}
EST_PPT = {"ppt", "pptx", "pptm", "pps", "ppsx", "ppsm", "pot", "potx", "potm", "ppam"}
EST_DOCUMENTI = EST_WORD | EST_EXCEL | EST_PPT | {"pdf", "rtf"}
EST_TESTO = {"txt", "text"}

T_WORD, T_EXCEL, T_PPT = "Microsoft Word Documents", "Microsoft Excel Documents", "Microsoft PowerPoint Documents"
T_PDF, T_RTF, T_TXT = "PDF Documents", "RTF Documents", "Text Documents"

# ------------------------------------------------------------------ campi

_FS = [Campo("File System Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
       Campo("File System Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
       Campo("File System Created" + UTC, "data", ruolo="data_creazione", in_impronta=False)]
_HASH = [Campo("MD5 Hash", "testo", ruolo="hash"), Campo("SHA1 Hash", "testo", ruolo="hash"),
         Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro")]
_NOSTRI = [
    Campo("Percorso", "testo", ruolo="percorso", in_impronta=False, descrizione="percorso sul volume (campo nostro)"),
    Campo("Tipo rilevato", "testo", descrizione="tipo dalla firma del contenuto (campo nostro)"),
    Campo("Cifrato", "intero", descrizione="1 = contenuto cifrato o protetto da password di apertura (campo nostro)"),
    Campo("Cifratura", "testo", descrizione="come è cifrato (campo nostro)"),
    Campo("Avvisi", "elenco", descrizione="elementi attivi o anomalie rilevate dalla struttura, senza interpretazione (campo nostro)"),
    Campo("Estratto di testo", "testo", ruolo="testo", descrizione="primi caratteri del testo puro; disattivabile con --estratto 0 (campo nostro)"),
]

CAMPI_OFFICE = (
    [Campo("Filename", "testo", ruolo="nome_file"), Campo("Title", "testo", ruolo="titolo")]
    + _FS + [Campo("Size (Bytes)", "intero", ruolo="dimensione"),
             Campo("Subject", "testo", ruolo="titolo"), Campo("Authors", "testo", ruolo="utente"),
             Campo("Keywords", "testo"), Campo("Comment", "testo"), Campo("Last Author", "testo", ruolo="utente"),
             Campo("Last Printed" + UTC, "data", ruolo="data_evento"),
             Campo("Last Modified" + UTC, "data", ruolo="data_modifica"),
             Campo("Created" + UTC, "data", ruolo="data_creazione"),
             Campo("Company", "testo")]
    + _HASH
    + [Campo("Formato", "testo", descrizione="OOXML oppure OLE 97-2003 (campo nostro)"),
       Campo("Applicazione", "testo", ruolo="programma", descrizione="Application di app.xml o NameOfCreatingApplication (campo nostro)"),
       Campo("Versione dell'applicazione", "testo"),
       Campo("Modello", "testo", descrizione="modello da cui deriva il documento (campo nostro)"),
       Campo("Numero di revisione", "intero", ruolo="conteggio"),
       Campo("Minuti di modifica", "intero", descrizione="tempo totale di modifica dichiarato (campo nostro)"),
       Campo("Pagine", "intero"), Campo("Parole", "intero"),
       Campo("Macro presenti", "intero", descrizione="1 = c'è un progetto VBA (non eseguito, campo nostro)"),
       Campo("Collegamenti esterni", "intero", descrizione="relazioni OOXML con destinazione esterna (campo nostro)"),
       Campo("Oggetti incorporati", "intero", descrizione="oggetti OLE, ActiveX o allegati dentro il documento (campo nostro)"),
       Campo("Protezione", "testo", descrizione="solo protezione di modifica (campo nostro)")]
    + _NOSTRI
)

CAMPI_PDF = (
    [Campo("Filename", "testo", ruolo="nome_file"), Campo("Title", "testo", ruolo="titolo"),
     Campo("Authors", "testo", ruolo="utente"),
     Campo("Last Modified" + UTC, "data", ruolo="data_modifica")]
    + [Campo("File System Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
       Campo("File System Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
       Campo("File System Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
       Campo("Size (Bytes)", "intero", ruolo="dimensione"),
       Campo("Subject", "testo", ruolo="titolo"), Campo("Keywords", "testo"),
       Campo("Created" + UTC, "data", ruolo="data_creazione")]
    + _HASH
    + [Campo("Creatore", "testo", ruolo="programma", descrizione="Creator del dizionario Info o CreatorTool di XMP (campo nostro)"),
       Campo("Produttore", "testo", ruolo="programma", descrizione="Producer (campo nostro)"),
       Campo("Versione PDF", "testo"), Campo("Numero di pagine", "intero"),
       Campo("JavaScript", "intero", descrizione="occorrenze di /JS e /JavaScript (campo nostro)"),
       Campo("File incorporati", "intero", descrizione="occorrenze di /EmbeddedFile (campo nostro)"),
       Campo("Azioni automatiche", "elenco", descrizione="OpenAction, AA, Launch, SubmitForm, GoToR, RichMedia, XFA presenti (campo nostro)"),
       Campo("Data di creazione (testo)", "testo", descrizione="data come scritta nel file, quando non ha fuso (campo nostro)"),
       Campo("Data di modifica (testo)", "testo")]
    + _NOSTRI
)

CAMPI_RTF = (
    [Campo("Filename", "testo", ruolo="nome_file"),
     Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
     Campo("Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
     Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
     Campo("File Size (Bytes)", "intero", ruolo="dimensione")]
    + _HASH
    + [Campo("Title", "testo", ruolo="titolo"), Campo("Authors", "testo", ruolo="utente"),
       Campo("Last Author", "testo", ruolo="utente"), Campo("Company", "testo"),
       Campo("Generatore", "testo", ruolo="programma", descrizione="\\*\\generator (campo nostro)"),
       Campo("Data di creazione (RTF)", "testo", descrizione="\\creatim come scritto, senza fuso (campo nostro)"),
       Campo("Data di modifica (RTF)", "testo"), Campo("Pagine", "intero"),
       Campo("Oggetti incorporati", "intero", descrizione="occorrenze di \\objdata (campo nostro)")]
    + _NOSTRI
)

CAMPI_TXT = (
    [Campo("Filename", "testo", ruolo="nome_file"), Campo("Size (Bytes)", "intero", ruolo="dimensione"),
     Campo("Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
     Campo("Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
     Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False)]
    + _HASH
    + [Campo("Codifica", "testo", descrizione="UTF-8, UTF-16 o altro, da BOM e contenuto (campo nostro)"),
       Campo("Righe", "intero", descrizione="numero di righe nei primi MiB (campo nostro)")]
    + _NOSTRI
)

# ------------------------------------------------------------------ utilità di testo

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def pulisci_testo(t: str, massimo: int) -> str | None:
    """Testo puro per l'estratto: senza caratteri di controllo, righe vuote ripetute ridotte, al più `massimo` caratteri."""
    if massimo <= 0 or not t:
        return None
    t = _CTRL.sub("", t.replace("\r\n", "\n").replace("\r", "\n"))
    t = re.sub(r"[ \t\u00a0]+", " ", t)
    t = re.sub(r"\n\s*\n+", "\n\n", t).strip()
    return t[:massimo] or None


def _xml_a_testo(xml: bytes, tag_testo: str, tag_para: str, massimo: int) -> str:
    """Testo da un XML Office senza interpretarlo: contenuto dei tag di testo, a capo alla fine dei paragrafi."""
    s = xml.decode("utf-8", "replace")
    pezzi = []
    tot = 0
    for m in re.finditer(rf"<{tag_testo}(?:\s[^>]*)?>([^<]*)</{tag_testo}>|</{tag_para}>|<w:tab/>|<w:br/>", s):
        if m.group(1) is not None:
            t = unescape(m.group(1))
        elif m.group(0) == "<w:tab/>":
            t = "\t"
        else:
            t = "\n"
        pezzi.append(t)
        tot += len(t)
        if tot > massimo * 3:
            break
    return "".join(pezzi)


# ------------------------------------------------------------------ OOXML

def _t_ooxml(zf: zipfile.ZipFile) -> str | None:
    nomi = set(zf.namelist())
    if "word/document.xml" in nomi:
        return T_WORD
    if "xl/workbook.xml" in nomi or "xl/workbook.bin" in nomi:
        return T_EXCEL
    if "ppt/presentation.xml" in nomi:
        return T_PPT
    return None


def _leggi_parte(zf: zipfile.ZipFile, nome: str, massimo: int) -> bytes | None:
    try:
        info = zf.getinfo(nome)
    except KeyError:
        return None
    if info.flag_bits & 1:
        return None
    with zf.open(info) as f:
        return f.read(massimo)


def _testo_c(root, nome_locale):
    for e in root.iter():
        if fc.nome_locale(e.tag) == nome_locale and e.text and e.text.strip():
            return e.text.strip()
    return None


def _num(x):
    try:
        return int(str(x).strip())
    except (TypeError, ValueError):
        return None


def analizza_ooxml(dati: bytes, estratto: int, avvisi: list[str]) -> dict | None:
    try:
        zf = zipfile.ZipFile(BytesIO(dati))
    except zipfile.BadZipFile:
        return None
    tipo = _t_ooxml(zf)
    if tipo is None:
        return None
    v: dict = {"tipo": tipo, "Formato": "OOXML"}
    nomi = zf.namelist()
    try:
        core = _leggi_parte(zf, "docProps/core.xml", 1 << 18)
        if core:
            r = fc.xml_sicuro(core)
            g = lambda n: _testo_c(r, n)       # noqa: E731
            v.update({"Title": g("title"), "Subject": g("subject"), "Authors": g("creator"), "Keywords": g("keywords"),
                      "Comment": g("description"), "Last Author": g("lastModifiedBy"),
                      "Numero di revisione": _num(g("revision")),
                      "Last Printed" + UTC: tempo.da_iso(g("lastPrinted")),
                      "Last Modified" + UTC: tempo.da_iso(g("modified")),
                      "Created" + UTC: tempo.da_iso(g("created"))})
    except Exception as e:                      # core.xml rotto: si prosegue con il resto
        avvisi.append(f"core.xml non letto ({type(e).__name__})")
    try:
        app = _leggi_parte(zf, "docProps/app.xml", 1 << 18)
        if app:
            r = fc.xml_sicuro(app)
            g = lambda n: _testo_c(r, n)       # noqa: E731
            v.update({"Applicazione": g("Application"), "Versione dell'applicazione": g("AppVersion"),
                      "Company": g("Company"), "Modello": g("Template"), "Minuti di modifica": _num(g("TotalTime")),
                      "Pagine": _num(g("Pages")) or _num(g("Slides")), "Parole": _num(g("Words"))})
    except Exception as e:
        avvisi.append(f"app.xml non letto ({type(e).__name__})")
    v["Macro presenti"] = int(any(n.lower().endswith("vbaproject.bin") for n in nomi))
    v["Oggetti incorporati"] = sum(1 for n in nomi if re.search(r"/(embeddings|activeX)/[^/]+$", n, re.I))
    esterni = 0
    for n in nomi:
        if n.lower().endswith(".rels"):
            parte = _leggi_parte(zf, n, 1 << 20) or b""
            esterni += len(re.findall(rb'TargetMode\s*=\s*"External"', parte))
    v["Collegamenti esterni"] = esterni
    if v["Macro presenti"]:
        avvisi.append("progetto VBA presente (non eseguito)")
    if esterni:
        avvisi.append(f"{esterni} relazioni con destinazione esterna")
    # protezione di sola modifica
    protezioni = []
    for n, tag in (("word/settings.xml", rb"documentProtection|writeProtection"), ("xl/workbook.xml", rb"workbookProtection|fileSharing"),
                   ("ppt/presentation.xml", rb"modifyVerifier")):
        parte = _leggi_parte(zf, n, 1 << 20)
        if parte and re.search(rb"<(?:\w+:)?(?:" + tag + rb")\b", parte):
            protezioni.append(n.split("/")[-1].replace(".xml", ""))
    if any(re.search(r"xl/worksheets/sheet\d+\.xml$", n) for n in nomi):
        for n in nomi:
            if re.search(r"xl/worksheets/sheet\d+\.xml$", n):
                parte = _leggi_parte(zf, n, 1 << 22) or b""
                if b"<sheetProtection" in parte:
                    protezioni.append("sheetProtection")
                    break
    if protezioni:
        v["Protezione"] = "protezione di modifica: " + ", ".join(sorted(set(protezioni)))
    # testo
    if estratto > 0:
        testo = ""
        try:
            if tipo == T_WORD:
                testo = _xml_a_testo(_leggi_parte(zf, "word/document.xml", 4 << 20) or b"", "w:t", "w:p", estratto)
            elif tipo == T_EXCEL:
                testo = _xml_a_testo(_leggi_parte(zf, "xl/sharedStrings.xml", 4 << 20) or b"", "t", "si", estratto)
            else:
                diap = sorted((n for n in nomi if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
                              key=lambda n: int(re.findall(r"\d+", n)[-1]))
                for n in diap[:30]:
                    testo += _xml_a_testo(_leggi_parte(zf, n, 1 << 20) or b"", "a:t", "a:p", estratto) + "\n\n"
                    if len(testo) > estratto * 2:
                        break
        except Exception as e:
            avvisi.append(f"testo non estratto ({type(e).__name__})")
        v["Estratto di testo"] = pulisci_testo(testo, estratto)
    return v


# ------------------------------------------------------------------ OLE 97-2003

def analizza_ole(dati: bytes, estratto: int, avvisi: list[str], ext: str | None) -> dict | None:
    try:
        cfb = fc.Cfb(dati)
    except Exception:
        return None
    cif = fc.office_cifrato(cfb)
    if cfb.ha("WordDocument") or ext in EST_WORD:
        tipo = T_WORD
    elif cfb.ha("Workbook") or cfb.ha("Book") or ext in EST_EXCEL:
        tipo = T_EXCEL
    elif cfb.ha("PowerPoint Document") or ext in EST_PPT:
        tipo = T_PPT
    elif cfb.ha("EncryptedPackage"):
        tipo = {**{e: T_WORD for e in EST_WORD}, **{e: T_EXCEL for e in EST_EXCEL}, **{e: T_PPT for e in EST_PPT}}.get(ext or "", None)
        if tipo is None:
            return None
    else:
        return None                       # altro contenitore OLE (msi, Thumbs.db, jump list...): non è un documento
    v: dict = {"tipo": tipo, "Formato": "OLE 97-2003"}
    if cif:
        v["Cifrato"], v["Cifratura"] = 1, cif
        avvisi.append("documento cifrato: metadati non leggibili")
        return v
    si = fc.proprieta_ole(cfb.flusso("\x05SummaryInformation", 1 << 20))
    ds = fc.proprieta_ole(cfb.flusso("\x05DocumentSummaryInformation", 1 << 20))
    v.update({"Title": si.get(2), "Subject": si.get(3), "Authors": si.get(4), "Keywords": si.get(5), "Comment": si.get(6),
              "Modello": si.get(7), "Last Author": si.get(8), "Numero di revisione": _num(si.get(9)),
              "Last Printed" + UTC: si.get(11), "Created" + UTC: si.get(12), "Last Modified" + UTC: si.get(13),
              "Pagine": si.get(14) if isinstance(si.get(14), int) and si.get(14) > 0 else None,
              "Parole": si.get(15) if isinstance(si.get(15), int) and si.get(15) > 0 else None,
              "Applicazione": si.get(18), "Company": ds.get(15)})
    edit = si.get(-10)
    if isinstance(edit, int) and edit:
        v["Minuti di modifica"] = edit // 600_000_000
    nomi = cfb.nomi()
    v["Macro presenti"] = int(any(n in ("VBA", "_VBA_PROJECT_CUR", "Macros") or n.upper().startswith("_VBA_PROJECT") for n in nomi))
    v["Oggetti incorporati"] = sum(1 for n in nomi if n in ("ObjectPool", "\x01Ole10Native", "Ole10Native") or n.startswith("MBD"))
    if v["Macro presenti"]:
        avvisi.append("progetto VBA presente (non eseguito)")
    if estratto > 0 and tipo == T_WORD:
        v["Estratto di testo"] = pulisci_testo(_testo_word_ole(cfb), estratto)
    return v


def _testo_word_ole(cfb: "fc.Cfb") -> str:
    """Testo di un Word 97-2003 con testo contiguo (fcMin..fcMin+ccpText); vuoto se salvato in modo incrementale."""
    w = cfb.flusso("WordDocument", 4 << 20)
    if not w or len(w) < 0x50 or struct.unpack_from("<H", w, 0)[0] != 0xA5EC:
        return ""
    flag = struct.unpack_from("<H", w, 10)[0]
    if flag & 0x0004:                                        # fComplex: serve la tabella dei pezzi
        return ""
    fc_min = struct.unpack_from("<I", w, 0x18)[0]
    n = struct.unpack_from("<I", w, 0x4C)[0]
    if not (0 < fc_min < len(w)) or n > 1 << 24:
        return ""
    unicode_ = bool(flag & 0x1000) or w[fc_min:fc_min + 2] in (b"\xff\xfe",)
    if unicode_:
        return w[fc_min:fc_min + 2 * n].decode("utf-16-le", "replace").replace("\r", "\n")
    return w[fc_min:fc_min + n].decode("cp1252", "replace").replace("\r", "\n")


# ------------------------------------------------------------------ PDF

_CTRL_PDF = [b"/OpenAction", b"/AA", b"/Launch", b"/SubmitForm", b"/GoToR", b"/RichMedia", b"/XFA", b"/ImportData"]


def _pdf_stringa(grezzo: bytes) -> str:
    """Una stringa PDF letterale (…) o esadecimale <…> come testo (UTF-16BE con BOM, UTF-8 con BOM o PDFDocEncoding)."""
    if grezzo[:1] == b"<":
        h = re.sub(rb"\s", b"", grezzo[1:-1])
        if len(h) % 2:
            h += b"0"
        try:
            b = bytes.fromhex(h.decode("ascii"))
        except ValueError:
            return ""
    else:
        raw = grezzo[1:-1]
        out = bytearray()
        i = 0
        mappa = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
        while i < len(raw):
            c = raw[i]
            if c == 0x5C and i + 1 < len(raw):
                d = raw[i + 1]
                if d in mappa:
                    out.append(mappa[d]); i += 2
                elif 0x30 <= d <= 0x37:
                    j = i + 1
                    while j < len(raw) and j < i + 4 and 0x30 <= raw[j] <= 0x37:
                        j += 1
                    out.append(int(raw[i + 1:j], 8) & 0xFF); i = j
                elif d in (10, 13):
                    i += 2 + (1 if d == 13 and raw[i + 2:i + 3] == b"\n" else 0)
                else:
                    out.append(d); i += 2
            else:
                out.append(c); i += 1
        b = bytes(out)
    if b[:2] == b"\xfe\xff":
        return b[2:].decode("utf-16-be", "replace")
    if b[:2] == b"\xff\xfe":
        return b[2:].decode("utf-16-le", "replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", "replace")
    return b.decode("cp1252", "replace")


_STR_PDF = rb"(\((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*\)|<[0-9A-Fa-f\s]*>)"


def _pdf_chiave(corpo: bytes, chiave: str) -> str | None:
    m = re.search(rb"/" + chiave.encode() + rb"\s*" + _STR_PDF, corpo, re.S)
    return (_pdf_stringa(m.group(1)).strip() or None) if m else None


def _data_pdf(t: str | None):
    """'D:20231114103444+01'00'' -> (Istante o None, testo originale se il fuso manca)."""
    if not t:
        return None, None
    m = re.match(r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?\s*(Z|[+-]\d{2}'?(?:\d{2})?'?)?", t.strip())
    if not m:
        return None, t
    a, me, g, o, mi, s, tz = m.groups()
    iso = f"{a}-{me or '01'}-{g or '01'}T{o or '00'}:{mi or '00'}:{s or '00'}"
    if tz in (None, ""):
        return tempo.locale_senza_fuso(iso.replace("T", " ")), iso
    if tz == "Z":
        return tempo.da_iso(iso + "Z"), None
    seg, hh, mm = tz[0], tz[1:3], (re.sub(r"\D", "", tz[3:]) or "00")
    return tempo.da_iso(f"{iso}{seg}{hh}:{mm[:2]}"), None


def _oggetti_compressi(dati: bytes, tetto: int = 32 << 20) -> dict[int, bytes]:
    """Oggetti dentro gli /ObjStm (PDF 1.5+), decompressi in memoria con un tetto alla memoria usata."""
    trovati: dict[int, bytes] = {}
    usato = 0
    for m in re.finditer(rb"/Type\s*/ObjStm", dati):
        ini = dati.rfind(b"obj", 0, m.start())
        fine_dict = dati.find(b"stream", m.start())
        if ini < 0 or fine_dict < 0:
            continue
        testa = dati[ini:fine_dict]
        n = re.search(rb"/N\s+(\d+)", testa)
        primo = re.search(rb"/First\s+(\d+)", testa)
        if not n or not primo or b"FlateDecode" not in testa:
            continue
        s = fine_dict + 6
        if dati[s:s + 2] == b"\r\n":
            s += 2
        elif dati[s:s + 1] in (b"\n", b"\r"):
            s += 1
        e = dati.find(b"endstream", s)
        if e < 0:
            continue
        try:
            d = zlib.decompressobj().decompress(dati[s:e], min(8 << 20, tetto - usato))
        except zlib.error:
            continue
        usato += len(d)
        coppie = [int(x) for x in re.findall(rb"\d+", d[:int(primo.group(1))])]
        base = int(primo.group(1))
        for k in range(0, min(len(coppie), 2 * int(n.group(1))) - 1, 2):
            inizio = base + coppie[k + 1]
            fine = base + coppie[k + 3] if k + 3 < len(coppie) else len(d)
            trovati[coppie[k]] = d[inizio:fine]
        if usato >= tetto:
            break
    return trovati


def _oggetto(dati: bytes, num: int, compressi: dict[int, bytes]) -> bytes | None:
    ultimo = None
    for m in re.finditer(rb"(?<![0-9])" + str(num).encode() + rb"\s+\d+\s+obj(.*?)endobj", dati, re.S):
        ultimo = m.group(1)
    return ultimo if ultimo is not None else compressi.get(num)


def _testo_pdf(dati: bytes, massimo: int) -> str:
    """Testo dai flussi di contenuto con font semplici (operatori Tj/TJ). Non decodifica ToUnicode."""
    out: list[str] = []
    tot = 0
    n_flussi = 0
    for m in re.finditer(rb"(?<!end)stream\r?\n", dati):
        e = dati.find(b"endstream", m.end())
        if e < 0:
            break
        try:
            d = zlib.decompressobj().decompress(dati[m.end():e], 4 << 20)
        except zlib.error:
            continue
        n_flussi += 1
        if b"BT" not in d or b"ET" not in d:
            continue
        for blocco in re.findall(rb"BT(.*?)ET", d, re.S):
            riga = []
            for s in re.finditer(rb"\[((?:[^\]\\]|\\.)*)\]\s*TJ|" + _STR_PDF + rb"\s*(?:Tj|'|\")", blocco, re.S):
                if s.group(1) is not None:
                    for p in re.finditer(_STR_PDF + rb"|(-?\d+(?:\.\d+)?)", s.group(1)):
                        if p.group(1):
                            riga.append(_pdf_stringa(p.group(1)))
                        elif p.group(2) and float(p.group(2)) < -250:
                            riga.append(" ")
                else:
                    riga.append(_pdf_stringa(s.group(2)))
            testo = "".join(riga)
            if testo.strip():
                out.append(testo)
                tot += len(testo)
        if tot > massimo * 2 or n_flussi > 200:
            break
    t = "\n".join(out)
    stampabili = sum(1 for c in t if c.isprintable() or c in "\n\t")
    return t if t and stampabili / len(t) > 0.9 else ""


def analizza_pdf(dati: bytes, estratto: int, avvisi: list[str]) -> dict | None:
    if dati[:1024].find(b"%PDF-") < 0:
        return None
    v: dict = {"tipo": T_PDF}
    m = re.search(rb"%PDF-(\d\.\d)", dati[:1024])
    v["Versione PDF"] = m.group(1).decode() if m else None
    compressi = _oggetti_compressi(dati)
    cifrato = re.search(rb"/Encrypt\b", dati) is not None
    if cifrato:
        v["Cifrato"] = 1
        desc = "PDF cifrato"
        mm = re.search(rb"/Encrypt\s+(\d+)\s+\d+\s+R", dati)
        corpo = _oggetto(dati, int(mm.group(1)), compressi) if mm else (re.search(rb"/Encrypt\s*<<(.*?)>>", dati, re.S) or [None, None])[1]
        if corpo:
            V = re.search(rb"/V\s+(\d)", corpo)
            R = re.search(rb"/R\s+(\d)", corpo)
            algo = ("AES-256" if b"AESV3" in corpo else "AES-128" if b"AESV2" in corpo else
                    "RC4" if V and V.group(1) in (b"1", b"2", b"4") else None)
            desc += f" ({algo or 'algoritmo non determinato'}" + (f", V{V.group(1).decode()}" if V else "") + (f" R{R.group(1).decode()}" if R else "") + ")"
        v["Cifratura"] = desc
        avvisi.append("PDF cifrato: metadati e testo non leggibili; può aprirsi senza password se limita solo i permessi")
    else:
        info = None
        mi = re.findall(rb"/Info\s+(\d+)\s+\d+\s+R", dati)
        if mi:
            info = _oggetto(dati, int(mi[-1]), compressi)
        if info is None:
            info = dati[-65536:] if b"/Author" in dati[-65536:] else dati[:65536]
        v.update({"Title": _pdf_chiave(info, "Title"), "Authors": _pdf_chiave(info, "Author"),
                  "Subject": _pdf_chiave(info, "Subject"), "Keywords": _pdf_chiave(info, "Keywords"),
                  "Creatore": _pdf_chiave(info, "Creator"), "Produttore": _pdf_chiave(info, "Producer")})
        for chiave, campo, testo in (("CreationDate", "Created" + UTC, "Data di creazione (testo)"),
                                     ("ModDate", "Last Modified" + UTC, "Data di modifica (testo)")):
            ist, orig = _data_pdf(_pdf_chiave(info, chiave))
            v[campo], v[testo] = ist, orig
        xmp = re.search(rb"<\?xpacket begin.*?<\?xpacket end", dati, re.S)
        if xmp:
            x = xmp.group(0).decode("utf-8", "replace")
            if not v.get("Creatore"):
                m2 = re.search(r"<xmp:CreatorTool>([^<]+)<", x)
                v["Creatore"] = unescape(m2.group(1)) if m2 else None
            if not v.get("Produttore"):
                m2 = re.search(r"<pdf:Producer>([^<]+)<", x)
                v["Produttore"] = unescape(m2.group(1)) if m2 else None
        if estratto > 0:
            v["Estratto di testo"] = pulisci_testo(_testo_pdf(dati, estratto), estratto)
    # pagine e funzioni attive (si contano anche dentro gli oggetti compressi)
    campo_pagine = [int(x) for blocco in re.findall(rb"/Type\s*/Pages\b(.*?)>>", dati, re.S) for x in re.findall(rb"/Count\s+(\d+)", blocco)]
    for corpo in compressi.values():
        if b"/Pages" in corpo:
            campo_pagine += [int(x) for x in re.findall(rb"/Count\s+(\d+)", corpo)]
    for m3 in re.finditer(rb"/Count\s+(\d+)[^>]*?/Type\s*/Pages\b", dati, re.S):
        campo_pagine.append(int(m3.group(1)))
    v["Numero di pagine"] = max(campo_pagine) if campo_pagine else (len(re.findall(rb"/Type\s*/Page\b", dati)) or None)
    tutto = dati + b"\n".join(compressi.values())
    v["JavaScript"] = len(re.findall(rb"/(?:JS|JavaScript)(?![A-Za-z])", tutto))
    v["File incorporati"] = len(re.findall(rb"/EmbeddedFile(?![A-Za-z])", tutto))
    azioni = [a[1:].decode() for a in _CTRL_PDF if re.search(re.escape(a) + rb"(?![A-Za-z])", tutto)]
    v["Azioni automatiche"] = azioni
    if v["JavaScript"]:
        avvisi.append(f"JavaScript presente ({v['JavaScript']} occorrenze)")
    if v["File incorporati"]:
        avvisi.append(f"{v['File incorporati']} file incorporati")
    if azioni:
        avvisi.append("azioni automatiche: " + ", ".join(azioni))
    return v


# ------------------------------------------------------------------ RTF

def _rtf_testo(dati: bytes, massimo: int) -> str:
    """Testo puro da un RTF: scarta i gruppi di destinazione (tabelle, immagini, oggetti, info), non esegue nulla."""
    s = dati[:1 << 20].decode("latin-1")
    out: list[str] = []
    tot = 0
    pila = [True]                       # True = si emette testo in questo gruppo
    i, n = 0, len(s)
    ignora_prossimo = False
    saltare = {"fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "objdata", "themedata", "datastore",
               "latentstyles", "listtable", "listoverridetable", "rsidtbl", "generator", "header", "footer", "fldinst",
               "xmlnstbl", "mmathPr", "bkmkstart", "bkmkend", "shpinst", "nonshppict", "blipuid", "pgptbl", "revtbl"}
    while i < n and tot < massimo * 2:
        c = s[i]
        if c == "{":
            pila.append(pila[-1]); i += 1; ignora_prossimo = True
        elif c == "}":
            if len(pila) > 1:
                pila.pop()
            i += 1
        elif c == "\\":
            m = re.match(r"\\([a-zA-Z]+)(-?\d+)? ?", s[i:i + 40])
            if m:
                parola, arg = m.group(1), m.group(2)
                if parola in saltare:
                    pila[-1] = False
                elif parola in ("par", "line", "sect", "page"):
                    if pila[-1]:
                        out.append("\n"); tot += 1
                elif parola == "tab" and pila[-1]:
                    out.append("\t")
                elif parola == "u" and arg and pila[-1]:
                    cp = int(arg) & 0xFFFF
                    out.append(chr(cp)); tot += 1
                    i += m.end()
                    if i < n and s[i] != "\\":
                        i += 1                     # carattere sostitutivo
                    ignora_prossimo = False
                    continue
                i += m.end()
            elif s[i + 1:i + 2] == "'" and re.match(r"[0-9a-fA-F]{2}", s[i + 2:i + 4]):
                if pila[-1]:
                    out.append(bytes([int(s[i + 2:i + 4], 16)]).decode("cp1252", "replace")); tot += 1
                i += 4
            elif s[i + 1:i + 2] == "*":
                pila[-1] = False; i += 2
            else:
                if pila[-1] and s[i + 1:i + 2] in "\\{}":
                    out.append(s[i + 1]); tot += 1
                elif s[i + 1:i + 2] == "~" and pila[-1]:
                    out.append(" ")
                i += 2
            ignora_prossimo = False
        else:
            if c not in "\r\n" and pila[-1]:
                out.append(c); tot += 1
            i += 1
            ignora_prossimo = False
    return "".join(out)


def _gruppo(t: str, apertura: str) -> str | None:
    """Il contenuto del gruppo RTF che comincia con `apertura` (parentesi bilanciate), o None."""
    i = t.find(apertura)
    if i < 0:
        return None
    prof = 0
    for j in range(i, min(len(t), i + 20000)):
        if t[j] == "{":
            prof += 1
        elif t[j] == "}":
            prof -= 1
            if prof == 0:
                return t[i:j + 1]
    return t[i:i + 20000]


def analizza_rtf(dati: bytes, estratto: int, avvisi: list[str]) -> dict | None:
    if dati[:64].lstrip(b"\x00 \r\n")[:5] != b"{\\rtf":
        return None
    v: dict = {"tipo": T_RTF}
    testa = dati[:1 << 18].decode("latin-1")
    corpo = _gruppo(testa, r"{\info") or testa[:8192]

    def g(nome):
        m = re.search(r"\{\\" + nome + r"\s([^{}]*)\}", corpo)
        return m.group(1).strip().replace("\\'", "'") or None if m else None

    def d(nome):
        m = re.search(r"\{\\" + nome + r"\\yr(\d+)\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?(?:\\sec(\d+))?\}", corpo)
        if not m:
            return None
        a, me, gg, h, mi, s = [int(x) if x else 0 for x in m.groups()]
        return f"{a:04d}-{me:02d}-{gg:02d} {h:02d}:{mi:02d}:{s:02d}" if a else None
    v.update({"Title": g("title"), "Authors": g("author"), "Last Author": g("operator"), "Company": g("company"),
              "Data di creazione (RTF)": d("creatim"), "Data di modifica (RTF)": d("revtim")})
    m = re.search(r"\\nofpages(\d+)", corpo)
    v["Pagine"] = int(m.group(1)) if m else None
    gen = re.search(r"\{\\\*\\generator ([^;}]+)", testa)
    v["Generatore"] = gen.group(1).strip() if gen else None
    n_obj = len(re.findall(rb"\\objdata", dati))
    v["Oggetti incorporati"] = n_obj
    if n_obj:
        avvisi.append(f"{n_obj} oggetti incorporati (\\objdata)")
    if estratto > 0:
        v["Estratto di testo"] = pulisci_testo(_rtf_testo(dati, estratto), estratto)
    return v


# ------------------------------------------------------------------ testo semplice

def analizza_testo(dati: bytes, estratto: int, avvisi: list[str]) -> dict:
    v: dict = {"tipo": T_TXT}
    if dati[:3] == b"\xef\xbb\xbf":
        cod, t = "UTF-8 con BOM", dati[3:].decode("utf-8", "replace")
    elif dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        cod, t = ("UTF-16 LE" if dati[:2] == b"\xff\xfe" else "UTF-16 BE"), dati[2:].decode("utf-16-le" if dati[:2] == b"\xff\xfe" else "utf-16-be", "replace")
    elif b"\x00" in dati[:8192]:
        zeri = dati[:8192].count(0)
        if 0.3 < zeri / max(1, len(dati[:8192])) < 0.6:
            cod, t = "UTF-16 LE senza BOM", dati.decode("utf-16-le", "replace")
        else:
            cod, t = "binario", ""
            avvisi.append("estensione .txt ma contenuto binario")
    else:
        try:
            t = dati.decode("utf-8")
            cod = "ASCII" if all(b < 128 for b in dati[:65536]) else "UTF-8"
        except UnicodeDecodeError:
            t, cod = dati.decode("cp1252", "replace"), "ANSI (cp1252, ipotesi)"
    v["Codifica"] = cod
    v["Righe"] = t.count("\n") + (1 if t and not t.endswith("\n") else 0) if t else None
    if estratto > 0 and t:
        v["Estratto di testo"] = pulisci_testo(t[:estratto * 4], estratto)
    return v


# ------------------------------------------------------------------ lettura del singolo file

def aggiungi_argomenti(ap):
    g = ap.add_argument_group("documenti")
    g.add_argument("--estratto", type=int, default=4096, metavar="N",
                   help="estratto di testo puro: primi N caratteri (predefinito 4096; 0 = nessun estratto nel database)")
    g.add_argument("--limite-documento", type=int, default=64, metavar="MIB",
                   help="oltre questa dimensione (MiB) il documento non si analizza: solo tipo, hash, avviso (predefinito 64)")
    g.add_argument("--estensioni-testo", default="txt,text", help="estensioni trattate come 'Text Documents' (predefinito txt,text)")
    g.add_argument("--per-firma", action=argparse.BooleanOptionalAction, default=None,
                   help="riconosce anche i documenti con estensione non indicativa (predefinito: sì, tranne con --tutto-il-volume)")


def accetta_fabbrica(args):
    est_testo = {e.strip().lower() for e in args.estensioni_testo.split(",") if e.strip()}
    per_firma = (not args.tutto_il_volume) if args.per_firma is None else args.per_firma
    args._est_testo = est_testo

    def accetta(r: dict) -> bool:
        e = r["estensione"]
        if e in EST_DOCUMENTI or e in est_testo:
            return True
        return per_firma and fc.estensione_ambigua(e) and (r["dimensione"] or 0) >= 16
    return accetta


def lavora(riga: dict, f: "fc.Lettore", args) -> dict | None:
    limite = args.limite_documento << 20
    est = riga["estensione"]
    testa = f.leggi(16)
    avvisi: list[str] = []
    if not testa:
        return None
    tronco = False
    if riga["dimensione"] > limite and not testa.startswith(b"{\\rtf") and est not in args._est_testo:
        dati = testa + f.leggi(4 << 20)
        tronco = True
    else:
        dati = testa + f.leggi(limite)
    if testa.startswith(fc.FIRMA_OLE):
        v = None if tronco else analizza_ole(dati, args.estratto, avvisi, est)
    elif testa.startswith(b"PK\x03\x04"):
        v = None if tronco else analizza_ooxml(dati, args.estratto, avvisi)
    elif dati[:1024].find(b"%PDF-") >= 0 and dati[:1024].find(b"%PDF-") < 1024:
        v = analizza_pdf(dati, args.estratto, avvisi)
    elif dati[:64].lstrip(b"\x00 \r\n")[:5] == b"{\\rtf":
        v = analizza_rtf(dati, args.estratto, avvisi)
    elif est in args._est_testo:
        v = analizza_testo(dati, args.estratto, avvisi)
    else:
        v = None
    if tronco:
        tipo_est = {**dict.fromkeys(EST_WORD, T_WORD), **dict.fromkeys(EST_EXCEL, T_EXCEL), **dict.fromkeys(EST_PPT, T_PPT)}.get(est)
        if tipo_est is None and v is None and not (testa.startswith(b"%PDF")):
            return None
        if v is None:
            v = {"tipo": tipo_est}
        avvisi.append(f"documento oltre il limite di {args.limite_documento} MiB: metadati non letti")
    if v is None:
        if est in EST_DOCUMENTI:
            return {"tipo": None, "_messaggio": f"estensione .{est} ma contenuto non riconosciuto come documento (tipo dalla firma: {fc.immagine.tipo_da_firma(testa)})"}
        return None
    v["Avvisi"] = avvisi
    return v


def scrivi(es, caso, tipi, riga, sid, v, imp):
    tipo = v.pop("tipo")
    if tipo is None:
        es.avviso(v["_messaggio"], sorgente_id=sid, dove=riga["percorso"])
        return
    avvisi = v.pop("Avvisi", [])
    nome = riga["nome"]
    valori = {"Filename": nome, "Percorso": riga["percorso"], "Tipo rilevato": imp.tipo_firma,
              "MD5 Hash": imp.md5, "SHA1 Hash": imp.sha1, "SHA-256 Hash": imp.sha256,
              "Avvisi": avvisi}
    d = lambda c: fc.data_fs(riga, c)       # noqa: E731
    if tipo in (T_WORD, T_EXCEL, T_PPT, T_PDF):
        valori.update({"File System Last Modified" + UTC: d("modificato_utc"), "File System Last Accessed" + UTC: d("accesso_utc"),
                       "File System Created" + UTC: d("creato_utc"), "Size (Bytes)": imp.dimensione})
    elif tipo == T_RTF:
        valori.update({"Last Modified" + UTC: d("modificato_utc"), "Last Accessed" + UTC: d("accesso_utc"),
                       "Created" + UTC: d("creato_utc"), "File Size (Bytes)": imp.dimensione})
    else:
        valori.update({"Modified" + UTC: d("modificato_utc"), "Accessed" + UTC: d("accesso_utc"),
                       "Created" + UTC: d("creato_utc"), "Size (Bytes)": imp.dimensione})
    valori.update({k: x for k, x in v.items() if x not in (None, "")})
    for a in avvisi:
        es.avviso(a, sorgente_id=sid, dove=riga["percorso"])
    es.hit(tipi[tipo], valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)


def definisci(caso, args):
    return {
        T_WORD: caso.definisci_tipo(T_WORD, "Documents", CAMPI_OFFICE, parser="documenti", descrizione="Documenti Word, OOXML e 97-2003"),
        T_EXCEL: caso.definisci_tipo(T_EXCEL, "Documents", CAMPI_OFFICE, parser="documenti", descrizione="Documenti Excel, OOXML e 97-2003"),
        T_PPT: caso.definisci_tipo(T_PPT, "Documents", CAMPI_OFFICE, parser="documenti", descrizione="Documenti PowerPoint, OOXML e 97-2003"),
        T_PDF: caso.definisci_tipo(T_PDF, "Documents", CAMPI_PDF, parser="documenti", descrizione="Documenti PDF"),
        T_RTF: caso.definisci_tipo(T_RTF, "Documents", CAMPI_RTF, parser="documenti", descrizione="Documenti RTF"),
        T_TXT: caso.definisci_tipo(T_TXT, "Documents", CAMPI_TXT, parser="documenti", descrizione="File di testo"),
    }


if __name__ == "__main__":
    sys.exit(fc.principale(__file__, VERSIONE, definisci, accetta_fabbrica, lavora, scrivi, aggiungi_argomenti))
