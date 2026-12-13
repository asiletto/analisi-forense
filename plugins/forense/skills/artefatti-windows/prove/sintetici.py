"""Dati sintetici per le prove di documenti, media e cifrati (nessun dato di casi reali).

Tutto è costruito in codice: un volume FAT16 minimo in memoria (con nomi lunghi, cartelle e file cancellati)
dentro cui le prove mettono documenti, immagini, audio, video e archivi inventati. I parser in flusso leggono
quel volume con The Sleuth Kit (`icat`) come leggerebbero un'immagine vera; per questo la prova passa dall'orchestratore
(`crea-caso.py`, `enumera.py`) e poi lancia il parser dalla riga di comando.

Convenzioni: utente `mario`, macchina `PC-PROVA`, autore `Autore Prova`, azienda `Esempio Srl`, coordinate GPS
inventate, date nel 2020.
"""
import json
import random
import struct
import subprocess
import sys
import zipfile
import zlib
from io import BytesIO
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT_ORCH = PLUGIN / "skills" / "elabora-disco-windows" / "scripts"
SCRIPT_ART = PLUGIN / "skills" / "artefatti-windows" / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402


# ------------------------------------------------------------------ volume FAT16 minimo

def _dos(ts: tuple) -> tuple[int, int]:
    a, m, g, h, mi, s = ts
    return ((a - 1980) << 9) | (m << 5) | g, (h << 11) | (mi << 5) | (s // 2)


def crea_fat(file: dict[str, bytes], cancellati: frozenset = frozenset(), data=(2020, 3, 4, 10, 20, 30)) -> bytes:
    """Un volume FAT16 (settori da 512 byte, un settore per cluster) con i file dati ({'Users/mario/a.txt': b'...'}).

    Le cartelle intermedie si creano da sole. I percorsi in `cancellati` risultano cancellati (nome non allocato,
    contenuto ancora presente e contiguo, quindi recuperabile da `icat`). Ogni nome ha una voce per nome lungo.
    """
    SS, N_FAT, ROOT_ENT, RIS = 512, 160, 512, 1
    totale = 40000
    radice_settori = ROOT_ENT * 32 // SS
    primo_dati = RIS + 2 * N_FAT + radice_settori
    n_cluster = totale - primo_dati
    vol = bytearray(totale * SS)
    fat = [0] * (n_cluster + 2)
    fat[0], fat[1] = 0xFFF8, 0xFFFF
    prossimo = [2]
    contatore = [0]

    def alloca(n: int, libera: bool = False) -> int:
        primo = prossimo[0]
        prossimo[0] += n
        if prossimo[0] > n_cluster + 2:
            raise ValueError("volume sintetico pieno")
        if not libera:
            for k in range(n):
                fat[primo + k] = primo + k + 1 if k < n - 1 else 0xFFFF
        return primo

    def scrivi_cluster(c: int, dati: bytes) -> None:
        o = (primo_dati + c - 2) * SS
        vol[o:o + len(dati)] = dati

    def alias(nome: str, dir_: bool) -> bytes:
        contatore[0] += 1
        base = f"{'D' if dir_ else 'F'}{contatore[0]:05d}"[:8].ljust(8)
        est = "" if dir_ else (nome.rsplit(".", 1)[-1][:3].upper() if "." in nome else "")
        return (base + est.ljust(3)).encode("ascii")

    def voci_nome(nome: str, corto: bytes, attr: int, cluster: int, dim: int, cancellato: bool, ts) -> bytes:
        d, t = _dos(ts)
        somma = 0
        for b in corto:
            somma = (((somma & 1) << 7) + (somma >> 1) + b) & 0xFF
        u = nome.encode("utf-16-le") + (b"\x00\x00" if len(nome) % 13 else b"")
        u += b"\xff\xff" * ((13 - (len(u) // 2) % 13) % 13)
        pezzi = [u[i:i + 26] for i in range(0, len(u), 26)]
        out = bytearray()
        for k in range(len(pezzi) - 1, -1, -1):
            p = pezzi[k]
            e = bytearray(32)
            e[0] = (k + 1) | (0x40 if k == len(pezzi) - 1 else 0)
            e[1:11], e[11], e[13], e[14:26], e[28:32] = p[0:10], 0x0F, somma, p[10:22], p[22:26]
            if cancellato:
                e[0] = 0xE5
            out += e
        e = bytearray(32)
        e[0:11] = corto
        e[11] = attr
        struct.pack_into("<HHHHHHHI", e, 14, t, d, d, 0, t, d, cluster, dim)
        if cancellato:
            e[0] = 0xE5
        out += e
        return bytes(out)

    albero: dict = {}
    for percorso, dati in file.items():
        nodo = albero
        parti = percorso.split("/")
        for p in parti[:-1]:
            nodo = nodo.setdefault(p, {})
        nodo[parti[-1]] = (dati, percorso in cancellati)

    # Le cartelle si costruiscono dopo i figli (che allocano cluster per primi), poi la cartella stessa.
    def costruisci(nodo: dict) -> bytes:
        voci = bytearray()
        for nome, v in nodo.items():
            corto = alias(nome, isinstance(v, dict))
            if isinstance(v, dict):
                cont = costruisci(v)
                n = max(1, -(-(len(cont) + 64) // SS))
                primo = alloca(n)
                punti = bytearray()
                for nm, cl in ((b".          ", primo), (b"..         ", 0)):
                    e = bytearray(32)
                    e[0:11], e[11] = nm, 0x10
                    struct.pack_into("<H", e, 26, cl)
                    punti += e
                scrivi_cluster(primo, (bytes(punti) + cont).ljust(n * SS, b"\x00"))
                voci += voci_nome(nome, corto, 0x10, primo, 0, False, data)
            else:
                dati, canc = v
                n = max(1, -(-len(dati) // SS)) if dati else 0
                primo = alloca(n, libera=canc) if n else 0
                for k in range(n):
                    scrivi_cluster(primo + k, dati[k * SS:(k + 1) * SS].ljust(SS, b"\x00"))
                voci += voci_nome(nome, corto, 0x20, primo, len(dati), canc, data)
        return bytes(voci)

    radice = costruisci(albero)
    if len(radice) > ROOT_ENT * 32:
        raise ValueError("troppi file alla radice del volume sintetico")
    # boot sector
    b = bytearray(SS)
    b[0:3] = b"\xeb\x3c\x90"
    b[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", b, 11, SS, 1, RIS, 2, ROOT_ENT, totale, 0xF8, N_FAT, 63, 255, 0, 0)
    b[36], b[38] = 0x80, 0x29
    struct.pack_into("<I", b, 39, 0x1234ABCD)
    b[43:54] = b"PROVA      "
    b[54:62] = b"FAT16   "
    b[510:512] = b"\x55\xaa"
    vol[0:SS] = b
    tabella = b"".join(struct.pack("<H", x) for x in fat).ljust(N_FAT * SS, b"\x00")
    for k in range(2):
        o = (RIS + k * N_FAT) * SS
        vol[o:o + N_FAT * SS] = tabella
    o = (RIS + 2 * N_FAT) * SS
    vol[o:o + len(radice)] = radice
    return bytes(vol)


def crea_caso(cartella: Path, immagine: Path) -> Path:
    """Crea e enumera un caso sull'immagine sintetica. Restituisce la cartella del caso.

    Il volume FAT sintetico ha l'orologio in UTC: si dichiara `--fuso UTC` (le date FAT sono ora locale del dispositivo e
    senza fuso le colonne UTC restano vuote: vedi lib/fat_cancellati.py)."""
    caso = cartella / "caso"
    for script, argv in (("crea-caso.py", ["--caso", str(caso), "--immagine", str(immagine), "--fuso", "UTC"]),
                         ("enumera.py", ["--caso", str(caso), "--partizione", "P1"])):
        r = subprocess.run(["uv", "run", str(SCRIPT_ORCH / script)] + argv, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{script} è fallito: {r.stderr[-800:]}")
    return caso


def lancia(script: str, caso: Path, *extra: str) -> tuple[int, dict, str]:
    """Lancia un parser in flusso come farebbe l'orchestratore; restituisce (codice, riepilogo JSON, stderr)."""
    r = subprocess.run(["uv", "run", str(SCRIPT_ART / script), "--caso", str(caso), "--partizione", "P1", *extra],
                       capture_output=True, text=True)
    righe = [x for x in r.stdout.splitlines() if x.startswith("{")]
    return r.returncode, (json.loads(righe[-1]) if righe else {}), r.stderr


def hit(caso_dir: Path, tipo: str) -> list[dict]:
    """Gli hit di un tipo come dizionari {campo: valore}; le date sono testo ISO UTC (o il testo originale se locale senza fuso)."""
    caso = casodb.apri(caso_dir, sola_lettura=True)
    campi = {r["campo_id"]: (r["nome"], r["tipo_dato"]) for r in caso.db.execute(
        "SELECT c.campo_id, c.nome, c.tipo_dato FROM campo c JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ?", (tipo,))}
    risultato = []
    for h in caso.db.execute("SELECT h.hit_id, h.recuperato, h.meccanismo FROM hit h JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ? "
                             "AND h.esecuzione_id IN (SELECT esecuzione_id FROM esecuzione WHERE stato <> 'sostituita') ORDER BY h.hit_id", (tipo,)):
        d = {"_recuperato": h["recuperato"], "_meccanismo": h["meccanismo"], "_hit": h["hit_id"]}
        for f in caso.db.execute("SELECT * FROM frammento WHERE hit_id = ?", (h["hit_id"],)):
            nome, td = campi[f["campo_id"]]
            if td == "data":
                d[nome] = f["data_utc"] if f["data_utc"] else f["testo"]
                d[nome + "|locale"] = f["data_locale"]
                d[nome + "|testo"] = f["testo"]
            elif td == "intero":
                d[nome] = f["intero"] if f["intero"] is not None else int(f["testo"])
            elif td == "reale":
                d[nome] = f["reale"]
            else:
                d[nome] = f["testo"]
        risultato.append(d)
    caso.chiudi()
    return risultato


def per_nome(hits: list[dict], campo: str, valore: str) -> dict:
    trovati = [h for h in hits if h.get(campo) == valore]
    if len(trovati) != 1:
        raise AssertionError(f"atteso un hit con {campo}={valore!r}, trovati {len(trovati)} (nomi: {[h.get(campo) for h in hits]})")
    return trovati[0]


# ------------------------------------------------------------------ documenti

def _zip(parti: dict[str, bytes]) -> bytes:
    b = BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in parti.items():
            z.writestr(n, d)
    return b.getvalue()


NS_CP = 'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" ' \
        'xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'


def core_xml(titolo="Titolo di prova", autore="Autore Prova", ultimo="Ultimo Autore") -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties {NS_CP}><dc:title>{titolo}</dc:title><dc:subject>Oggetto</dc:subject>'
            f'<dc:creator>{autore}</dc:creator><cp:keywords>uno, due</cp:keywords><dc:description>Nota</dc:description>'
            f'<cp:lastModifiedBy>{ultimo}</cp:lastModifiedBy><cp:revision>7</cp:revision>'
            '<dcterms:created xsi:type="dcterms:W3CDTF">2020-01-02T03:04:05Z</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">2020-02-03T04:05:06Z</dcterms:modified></cp:coreProperties>').encode()


def app_xml(app="Microsoft Office Word") -> bytes:
    return (f'<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
            f'<Application>{app}</Application><AppVersion>16.0000</AppVersion><Company>Esempio Srl</Company><Template>Normal.dotm</Template>'
            '<TotalTime>12</TotalTime><Pages>3</Pages><Words>100</Words></Properties>').encode()


def docx(macro=False, esterno=False, protetto=False, bomba_xml=False) -> bytes:
    parti = {"[Content_Types].xml": b"<Types/>", "docProps/core.xml": core_xml(), "docProps/app.xml": app_xml(),
             "word/document.xml": ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                                   '<w:p><w:r><w:t>Primo paragrafo di prova &amp; altro</w:t></w:r></w:p>'
                                   '<w:p><w:r><w:t>Secondo paragrafo</w:t></w:r></w:p></w:body></w:document>').encode()}
    if macro:
        parti["word/vbaProject.bin"] = b"\x00" * 10
    if esterno:
        parti["word/_rels/document.xml.rels"] = (b'<Relationships><Relationship Id="r1" Type="x" Target="http://192.0.2.10/modello.dotm" '
                                                 b'TargetMode="External"/></Relationships>')
    if protetto:
        parti["word/settings.xml"] = b'<w:settings xmlns:w="x"><w:documentProtection w:edit="readOnly" w:enforcement="1"/></w:settings>'
    if bomba_xml:
        parti["docProps/core.xml"] = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><cp:coreProperties xmlns:cp="x"/>'
    return _zip(parti)


def xlsx() -> bytes:
    return _zip({"[Content_Types].xml": b"<Types/>", "docProps/core.xml": core_xml("Foglio di prova"), "docProps/app.xml": app_xml("Microsoft Excel"),
                 "xl/workbook.xml": b"<workbook/>", "xl/sharedStrings.xml": b'<sst><si><t>Cella uno</t></si><si><t xml:space="preserve">Cella due</t></si></sst>',
                 "xl/worksheets/sheet1.xml": b'<worksheet><sheetData/><sheetProtection sheet="1"/></worksheet>'})


def pptx() -> bytes:
    return _zip({"[Content_Types].xml": b"<Types/>", "docProps/core.xml": core_xml("Presentazione di prova"), "docProps/app.xml": app_xml("Microsoft PowerPoint"),
                 "ppt/presentation.xml": b"<p:presentation xmlns:p='x'/>",
                 "ppt/slides/slide1.xml": b'<p:sld xmlns:a="x"><a:p><a:r><a:t>Titolo diapositiva</a:t></a:r></a:p></p:sld>'})


FILETIME_2020 = 132223104000000000


def _ole(flussi: dict[str, bytes]) -> bytes:
    """Un contenitore OLE (CFB v3) con i flussi dati, ciascuno riempito a 4096 byte (niente mini-flussi)."""
    nomi = list(flussi)
    dati = {n: flussi[n].ljust(max(4096, -(-len(flussi[n]) // 512) * 512), b"\x00") for n in nomi}
    settori_flusso = {n: len(dati[n]) // 512 for n in nomi}
    n_dir = -(-(len(nomi) + 1) // 4)
    fat: list[int] = [0xFFFFFFFD]                       # settore 0: la FAT
    dir_inizio = len(fat)
    for k in range(n_dir):
        fat.append(dir_inizio + k + 1 if k < n_dir - 1 else 0xFFFFFFFE)
    inizio = {}
    for n in nomi:
        inizio[n] = len(fat)
        for k in range(settori_flusso[n]):
            fat.append(len(fat) + 1 if k < settori_flusso[n] - 1 else 0xFFFFFFFE)

    def voce(nome: str, tipo: int, sinistra=0xFFFFFFFF, destra=0xFFFFFFFF, figlio=0xFFFFFFFF, start=0xFFFFFFFE, dim=0) -> bytes:
        e = bytearray(128)
        u = nome.encode("utf-16-le")
        e[0:len(u)] = u
        struct.pack_into("<HBB", e, 64, len(u) + 2 if nome else 0, tipo, 1)
        struct.pack_into("<III", e, 68, sinistra, destra, figlio)
        struct.pack_into("<IQ", e, 116, start, dim)
        return bytes(e)
    voci = [voce("Root Entry", 5, figlio=1 if nomi else 0xFFFFFFFF)]
    for i, n in enumerate(nomi, 1):
        voci.append(voce(n, 2, destra=i + 1 if i < len(nomi) else 0xFFFFFFFF, start=inizio[n], dim=len(flussi[n]) if len(flussi[n]) >= 4096 else 4096))
    while len(voci) % 4:
        voci.append(b"\x00" * 128)
    h = bytearray(512)
    h[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", h, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIII", h, 44, 1, dir_inizio, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
    struct.pack_into("<109I", h, 76, 0, *([0xFFFFFFFF] * 108))
    tabella = b"".join(struct.pack("<I", x) for x in fat).ljust(512, b"\xff")
    corpo = tabella + b"".join(voci) + b"".join(dati[n] for n in nomi)
    return bytes(h) + corpo


def _propset(proprieta: list[tuple[int, int, bytes]], fmtid: bytes) -> bytes:
    """Property set: [(id, tipo, valore_già_codificato)]."""
    corpo = bytearray()
    offsets = []
    base = 8 + 8 * len(proprieta)
    for pid, tipo, val in proprieta:
        offsets.append((pid, base + len(corpo)))
        corpo += struct.pack("<I", tipo) + val
        corpo += b"\x00" * (-len(corpo) % 4)
    sezione = struct.pack("<II", base + len(corpo), len(proprieta)) + b"".join(struct.pack("<II", p, o) for p, o in offsets) + bytes(corpo)
    return struct.pack("<HHI", 0xFFFE, 0, 0x20000) + b"\x00" * 16 + struct.pack("<I", 1) + fmtid + struct.pack("<I", 48) + sezione


def _lpstr(t: str) -> bytes:
    b = t.encode("cp1252") + b"\x00"
    return struct.pack("<I", len(b)) + b


def doc_ole(cifrato=False) -> bytes:
    si = _propset([(1, 2, struct.pack("<H", 1252) + b"\x00\x00"), (2, 0x1E, _lpstr("Titolo OLE")), (4, 0x1E, _lpstr("Autore Ole")),
                   (8, 0x1E, _lpstr("Ultimo Ole")), (12, 0x40, struct.pack("<Q", FILETIME_2020)),
                   (13, 0x40, struct.pack("<Q", FILETIME_2020 + 36_000_000_000)), (18, 0x1E, _lpstr("Microsoft Word 97"))],
                  bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9"))
    ds = _propset([(1, 2, struct.pack("<H", 1252) + b"\x00\x00"), (15, 0x1E, _lpstr("Societa OLE"))], bytes.fromhex("02d5cdd59c2e1b10939708002b2cf9ae"))
    testo = b"Testo del documento Word 97"
    fib = bytearray(0x200)
    struct.pack_into("<H", fib, 0, 0xA5EC)
    struct.pack_into("<H", fib, 10, 0x0100 if cifrato else 0)
    struct.pack_into("<I", fib, 0x18, 0x200)
    struct.pack_into("<I", fib, 0x4C, len(testo))
    return _ole({"\x05SummaryInformation": si, "\x05DocumentSummaryInformation": ds, "WordDocument": bytes(fib) + testo})


def ooxml_cifrato() -> bytes:
    info = struct.pack("<HHI", 4, 4, 0x40) + b'<?xml version="1.0"?><encryption><keyData cipherAlgorithm="AES" cipherChaining="ChainingModeCBC"/></encryption>'
    return _ole({"EncryptionInfo": info, "EncryptedPackage": bytes(range(256)) * 20})


def pdf(cifrato=False, js=False, oggetti_compressi=False) -> bytes:
    contenuto = zlib.compress(b"BT /F1 12 Tf 72 720 Td (Testo del PDF di prova) Tj [(Seconda) -300 (riga)] TJ ET")
    info = b"<< /Title (Titolo PDF) /Author (Autore Pdf) /Creator (Writer) /Producer (LibreOffice 7) /CreationDate (D:20200102030405+01'00') /ModDate (D:20200203040506) >>"
    oggetti = [b"<< /Type /Catalog /Pages 2 0 R" + (b" /OpenAction << /S /JavaScript /JS (app.alert(1)) >>" if js else b"") + b" >>",
               b"<< /Type /Pages /Kids [3 0 R] /Count 2 >>",
               b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"]
    out = bytearray(b"%PDF-1.5\n")
    for i, o in enumerate(oggetti, 1):
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    out += b"4 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(contenuto) + contenuto + b"\nendstream\nendobj\n"
    if oggetti_compressi:
        corpo = b"5 0 " + b"\n" + info
        flusso = zlib.compress(corpo)
        out += b"6 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Length %d /Filter /FlateDecode >>\nstream\n" % len(flusso) + flusso + b"\nendstream\nendobj\n"
    else:
        out += b"5 0 obj\n" + info + b"\nendobj\n"
    enc = b""
    if cifrato:
        out += b"7 0 obj\n<< /Filter /Standard /V 4 /R 4 /CF << /StdCF << /CFM /AESV2 >> >> /StmF /StdCF >>\nendobj\n"
        enc = b" /Encrypt 7 0 R"
    out += b"trailer\n<< /Root 1 0 R /Info 5 0 R" + enc + b" >>\n%%EOF\n"
    return bytes(out)


def rtf(oggetto=False) -> bytes:
    t = (r"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}{\*\generator Msftedit 5.41;}{\info{\title Titolo RTF}{\author Autore Rtf}{\operator Ultimo Rtf}"
         r"{\company Esempio Srl}{\creatim\yr2020\mo1\dy2\hr3\min4}{\nofpages2}}Ciao mondo\par seconda riga \'e8 qui\par ")
    if oggetto:
        t += r"{\object\objemb{\*\objdata 0105000002000000}}"
    return (t + "}").encode("latin-1")


# ------------------------------------------------------------------ immagini

def _ifd(voci: list[tuple[int, int, bytes, int]], base: int, little=True) -> tuple[bytes, bytes]:
    """IFD con i suoi dati: voci = [(tag, tipo, valore_codificato, conteggio)]. Restituisce (ifd, area_dati) con offset assoluti da `base`."""
    e = "<" if little else ">"
    n = len(voci)
    dati = bytearray()
    ifd = bytearray(struct.pack(e + "H", n))
    inizio_dati = base + 2 + 12 * n + 4
    for tag, tipo, val, cnt in sorted(voci):
        if len(val) <= 4:
            ifd += struct.pack(e + "HHI", tag, tipo, cnt) + val.ljust(4, b"\x00")
        else:
            ifd += struct.pack(e + "HHII", tag, tipo, cnt, inizio_dati + len(dati))
            dati += val + (b"\x00" if len(val) % 2 else b"")
    ifd += struct.pack(e + "I", 0)
    return bytes(ifd), bytes(dati)


def _asc(t: str) -> tuple[int, bytes, int]:
    b = t.encode("ascii") + b"\x00"
    return 2, b, len(b)


def _razionali(*valori: tuple[int, int]) -> tuple[int, bytes, int]:
    return 5, b"".join(struct.pack("<II", a, b) for a, b in valori), len(valori)


def tiff_exif(marca="Marca Prova", modello="Modello P1", offset_orig=None, gps=False, data_orig="2020:05:06 12:30:45", senza_data=False) -> bytes:
    """TIFF/EXIF little endian: Make, Model, Software, Orientation, DateTime, DateTimeOriginal, GPS opzionale."""
    ex = [(0x9003, *_asc(data_orig))] if not senza_data else []
    if offset_orig:
        ex.append((0x9011, *_asc(offset_orig)))
    ex.append((0xA434, *_asc("Obiettivo Prova")))
    ex.append((0xA431, *_asc("SN-PROVA-001")))
    voci_gps = []
    if gps:
        voci_gps = [(1, *_asc("N")), (2, *_razionali((41, 1), (53, 1), (24, 1))), (3, *_asc("E")), (4, *_razionali((12, 1), (29, 1), (0, 1))),
                    (5, 1, b"\x00", 1), (6, *_razionali((21, 1))), (7, *_razionali((10, 1), (30, 1), (45, 1))), (0x1D, *_asc("2020:05:06"))]

    # tre IFD: gli offset si calcolano in due passate
    def costruisci(off_ex: int, off_gps: int):
        ifd0 = [(0x010F, *_asc(marca)), (0x0110, *_asc(modello)), (0x0112, 3, struct.pack("<H", 6), 1), (0x0131, *_asc("Software Prova 1.0")),
                (0x0132, *_asc("2020:05:06 12:31:00")), (0x8769, 4, struct.pack("<I", off_ex), 1)]
        if gps:
            ifd0.append((0x8825, 4, struct.pack("<I", off_gps), 1))
        a, da = _ifd([(t, ti, v, c) for t, ti, v, c in ifd0], 8)
        return a, da
    a0, d0 = costruisci(0, 0)
    off_ex = 8 + len(a0) + len(d0)
    a_ex, d_ex = _ifd([(t, ti, v, c) for t, ti, v, c in ex], off_ex)
    off_gps = off_ex + len(a_ex) + len(d_ex)
    a0, d0 = costruisci(off_ex, off_gps)
    parte = a0 + d0 + a_ex + d_ex
    if gps:
        a_g, d_g = _ifd([(t, ti, v, c) for t, ti, v, c in voci_gps], off_gps)
        parte += a_g + d_g
    return b"II*\x00" + struct.pack("<I", 8) + parte


def jpeg(w=640, h=480, exif: bytes | None = None, c2pa=False) -> bytes:
    out = bytearray(b"\xff\xd8")
    out += b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    if exif:
        out += b"\xff\xe1" + struct.pack(">H", len(exif) + 8) + b"Exif\x00\x00" + exif
    if c2pa:
        out += b"\xff\xeb" + struct.pack(">H", 40) + b"JP\x00\x01\x00\x00\x00\x00jumb\x00\x00\x00\x1fjumd c2pa\x00\x11\x00\x10\x80\x00\x00\xaa\x00\x38\x9b\x71"[:38]
    out += b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, h, w, 3) + b"\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    out += b"\xff\xda" + struct.pack(">H", 12) + b"\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00" + b"\x12\x34" * 20 + b"\xff\xd9"
    return bytes(out)


def _chunk_png(t: bytes, d: bytes) -> bytes:
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))


def png(w=32, h=16) -> bytes:
    return (b"\x89PNG\r\n\x1a\n" + _chunk_png(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + _chunk_png(b"tEXt", b"Software\x00Editor Prova 2.0")
            + _chunk_png(b"tIME", struct.pack(">HBBBBB", 2020, 7, 8, 9, 10, 11)) + _chunk_png(b"IDAT", zlib.compress(b"\x00" * 200)) + _chunk_png(b"IEND", b""))


def gif(w=20, h=10) -> bytes:
    return b"GIF89a" + struct.pack("<HH", w, h) + b"\x00\x00\x00;"


def bmp(w=8, h=4) -> bytes:
    return b"BM" + struct.pack("<IHHI", 54 + w * h * 3, 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, w * h * 3, 0, 0, 0, 0) + b"\x00" * (w * h * 3)


def webp(w=100, h=50, exif: bytes | None = None) -> bytes:
    vp8x = b"VP8X" + struct.pack("<I", 10) + b"\x08\x00\x00\x00" + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    corpo = b"WEBP" + vp8x
    if exif:
        corpo += b"EXIF" + struct.pack("<I", len(exif)) + exif + (b"\x00" if len(exif) % 2 else b"")
    return b"RIFF" + struct.pack("<I", len(corpo)) + corpo


def ico() -> bytes:
    return struct.pack("<HHH", 0, 1, 2) + bytes([16, 16, 0, 0]) + struct.pack("<HHII", 1, 32, 40, 38) + bytes([0, 0, 0, 0]) + struct.pack("<HHII", 1, 32, 40, 78) + b"\x00" * 100


def ico_png() -> bytes:
    """ICO con la directory che mente: l'immagine piu' grande e' un PNG 256x256 ma il suo byte di lato dice 13x13.

    Replica un caso reale: la risoluzione vera va letta dall'intestazione dell'immagine incorporata, non dalla
    directory. La seconda voce (64x64) non ha un'intestazione riconoscibile e resta alla dimensione dichiarata.
    """
    grande = png(256, 256)
    off_a = 6 + 32
    off_b = off_a + len(grande)
    hdr = struct.pack("<HHH", 0, 1, 2)
    ea = bytes([13, 13, 0, 0]) + struct.pack("<HHII", 1, 32, len(grande), off_a)
    eb = bytes([64, 64, 0, 0]) + struct.pack("<HHII", 1, 32, 100, off_b)
    return hdr + ea + eb + grande + b"\x00" * 100


# ------------------------------------------------------------------ audio e video

def wav(secondi=1.0, freq=8000) -> bytes:
    n = int(secondi * freq) * 2
    fmt = struct.pack("<HHIIHH", 1, 1, freq, freq * 2, 2, 16)
    info = b"INFO" + b"ISFT" + struct.pack("<I", 14) + b"Editor Audio\x00\x00"
    corpo = b"WAVE" + b"fmt " + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", n) + b"\x00" * n + b"LIST" + struct.pack("<I", len(info)) + info
    return b"RIFF" + struct.pack("<I", len(corpo)) + corpo


def mp3(frames=100, xing=True) -> bytes:
    def syncsafe(n):
        return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])

    def fr(tid, testo):
        d = b"\x00" + testo.encode("latin-1")
        return tid + struct.pack(">I", len(d)) + b"\x00\x00" + d
    tag = fr(b"TIT2", "Brano di prova") + fr(b"TPE1", "Artista Prova") + fr(b"TALB", "Album Prova") + fr(b"TSSE", "Lame 3.100")
    out = b"ID3\x03\x00\x00" + syncsafe(len(tag)) + tag
    frame = bytearray(417)
    frame[0:4] = b"\xff\xfb\x90\x00"                       # MPEG-1 Layer III, 128 kbit/s, 44,1 kHz, stereo
    if xing:
        frame[36:40] = b"Xing"
        struct.pack_into(">II", frame, 40, 1, frames)
    return out + bytes(frame) + bytes(417 * 2)


def _atomo(t: bytes, c: bytes) -> bytes:
    return struct.pack(">I", 8 + len(c)) + t + c


def mp4(moov_in_coda=True, audio_solo=False) -> bytes:
    mvhd = _atomo(b"mvhd", struct.pack(">IIIII", 0, 3_000_000_000, 3_000_000_100, 1000, 5000) + b"\x00" * 80)
    tkhd = _atomo(b"tkhd", struct.pack(">IIIIII", 3, 0, 0, 1, 0, 5000) + b"\x00" * 52 + struct.pack(">II", 1920 << 16, 1080 << 16))
    mdhd = _atomo(b"mdhd", struct.pack(">IIIII", 0, 0, 0, 1000, 5000) + b"\x00\x00\x00\x00")
    hdlr = _atomo(b"hdlr", b"\x00" * 4 + b"\x00" * 4 + (b"soun" if audio_solo else b"vide") + b"\x00" * 12 + b"Handler\x00")
    avc1 = struct.pack(">I", 86) + b"avc1" + b"\x00" * 24 + struct.pack(">HH", 1920, 1080) + b"\x00" * 50
    stsd = _atomo(b"stsd", b"\x00\x00\x00\x00\x00\x00\x00\x01" + avc1)
    minf = _atomo(b"minf", _atomo(b"stbl", stsd))
    trak = _atomo(b"trak", tkhd + _atomo(b"mdia", mdhd + hdlr + minf))
    dato = _atomo(b"\xa9too", _atomo(b"data", b"\x00\x00\x00\x01\x00\x00\x00\x00" + b"Lavf58.76.100"))
    udta = _atomo(b"udta", _atomo(b"meta", b"\x00\x00\x00\x00" + _atomo(b"ilst", dato)))
    moov = _atomo(b"moov", mvhd + trak + udta)
    ftyp = _atomo(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41")
    mdat = _atomo(b"mdat", b"\x00" * 1_500_000)
    return ftyp + (mdat + moov if moov_in_coda else moov + mdat)


def avi(w=320, h=240, frames=100, usec=40000) -> bytes:
    avih = b"avih" + struct.pack("<I", 56) + struct.pack("<IIIIIIIIII", usec, 0, 0, 0x10, frames, 0, 1, 0, w, h) + b"\x00" * 16
    strh = b"strh" + struct.pack("<I", 56) + b"vids" + b"H264" + b"\x00" * 48
    strf = b"strf" + struct.pack("<I", 40) + struct.pack("<IiiHH", 40, w, h, 1, 24) + b"H264" + b"\x00" * 20
    strl = b"LIST" + struct.pack("<I", 4 + len(strh) + len(strf)) + b"strl" + strh + strf
    hdrl = b"LIST" + struct.pack("<I", 4 + len(avih) + len(strl)) + b"hdrl" + avih + strl
    info = b"LIST" + struct.pack("<I", 4 + 8 + 8) + b"INFO" + b"ISFT" + struct.pack("<I", 8) + b"Mux Test\x00"[:8]
    corpo = b"AVI " + hdrl + info + b"LIST" + struct.pack("<I", 4) + b"movi"
    return b"RIFF" + struct.pack("<I", len(corpo)) + corpo


def _ebml(id_: bytes, c: bytes) -> bytes:
    n = len(c)
    return id_ + (bytes([0x80 | n]) if n < 127 else bytes([0x40 | (n >> 8), n & 0xFF])) + c


def mkv() -> bytes:
    hdr = _ebml(b"\x1a\x45\xdf\xa3", _ebml(b"\x42\x82", b"webm"))
    info = _ebml(b"\x15\x49\xa9\x66", _ebml(b"\x2a\xd7\xb1", struct.pack(">I", 1_000_000)) + _ebml(b"\x44\x89", struct.pack(">f", 5000.0))
                 + _ebml(b"\x4d\x80", b"libwebm-0.2") + _ebml(b"\x57\x41", b"Writer Prova"))
    traccia = _ebml(b"\xae", _ebml(b"\x83", b"\x01") + _ebml(b"\x86", b"V_VP9") + _ebml(b"\xe0", _ebml(b"\xb0", struct.pack(">H", 640)) + _ebml(b"\xba", struct.pack(">H", 360))))
    seg = b"\x18\x53\x80\x67" + b"\x01\xff\xff\xff\xff\xff\xff\xff" + info + _ebml(b"\x16\x54\xae\x6b", traccia) + b"\x1f\x43\xb6\x75\x80"
    return hdr + seg


def asf() -> bytes:
    g_file = bytes.fromhex("a1dcab8c47a9cf118ee400c00c205365")
    g_str = bytes.fromhex("9107dcb7b7a9cf118ee600c00c205365")
    g_vid = bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b")
    fp = bytearray(80)
    struct.pack_into("<QQQQ", fp, 16, 3000, FILETIME_2020, 100, 0)
    struct.pack_into("<Q", fp, 40, 100_000_000)                                  # PlayDuration: 10 s in unità da 100 ns
    struct.pack_into("<Q", fp, 56, 3000)                                         # preroll 3000 ms
    ogg1 = g_file + struct.pack("<Q", 24 + len(fp)) + bytes(fp)
    tsd = struct.pack("<IIBH", 320, 240, 2, 40) + struct.pack("<IiiHH", 40, 320, 240, 1, 24) + b"WMV3" + b"\x00" * 20
    sp = g_vid + b"\x00" * 16 + struct.pack("<QIIHI", 0, len(tsd), 0, 1, 0) + tsd
    ogg2 = g_str + struct.pack("<Q", 24 + len(sp)) + sp
    corpo = ogg1 + ogg2
    return bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c") + struct.pack("<QIBB", 30 + len(corpo), 2, 1, 2) + corpo


def flac(secondi=3, freq=44100) -> bytes:
    totale = secondi * freq
    s = bytearray(34)
    struct.pack_into(">HH", s, 0, 4096, 4096)
    v = (freq << 44) | (1 << 41) | (15 << 36) | totale          # 20 bit freq, 3 bit canali-1 (=1: stereo), 5 bit bit-1, 36 bit campioni
    s[10:18] = v.to_bytes(8, "big")
    return b"fLaC" + b"\x80\x00\x00\x22" + bytes(s)


def ogg_vorbis(secondi=2, freq=44100) -> bytes:
    def pagina(payload: bytes, gran: int, flags: int, seq: int) -> bytes:
        return b"OggS\x00" + bytes([flags]) + struct.pack("<qIII", gran, 1, seq, 0) + bytes([1, len(payload)]) + payload
    ident = b"\x01vorbis" + struct.pack("<IBIiii", 0, 2, freq, 0, 128000, 0) + b"\xb8\x01"
    return pagina(ident, 0, 2, 0) + b"\x00" * 100 + pagina(b"fine", secondi * freq, 4, 1)


# ------------------------------------------------------------------ archivi e contenitori cifrati

def zip_cifrato(aes=False) -> bytes:
    nome = b"segreto.txt"
    extra = struct.pack("<HHHHBH", 0x9901, 7, 2, 0x4541, 3, 8) if aes else b""
    h = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 51 if aes else 20, 0x0001, 99 if aes else 8, 0, 0, 0, 40, 40, len(nome), len(extra)) + nome + extra
    return h + b"\x7f" * 40 + b"PK\x01\x02" + b"\x00" * 42 + b"PK\x05\x06" + b"\x00" * 18


def sette_zip(cifrato=True) -> bytes:
    nh = (b"\x17" if cifrato else b"\x17") + b"\x0b\x01\x00\x01\x09\x10\x01" + (b"\x24\x06\xf1\x07\x01" if cifrato else b"\x21\x03\x01\x01\x00") + b"\x00" * 8
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 4 + struct.pack("<QQI", 0, len(nh), 0) + nh


def rar4(cifrato_testata=False, file_cifrato=True) -> bytes:
    marker = b"Rar!\x1a\x07\x00"
    main = struct.pack("<HBHH", 0, 0x73, 0x0080 if cifrato_testata else 0, 13) + b"\x00" * 6
    nome = b"a.txt"
    fh = struct.pack("<HBHH", 0, 0x74, 0x8000 | (0x04 if file_cifrato else 0), 32 + len(nome)) + struct.pack("<I", 10) + b"\x00" * 20 + nome
    return marker + main + fh + b"\x00" * 10


def _wv(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def rar5(cifrato_file=True) -> bytes:
    extra_area = b"".join(_wv(len(r)) + r for r in ([_wv(1) + b"\x00" * 10] if cifrato_file else [_wv(0x02) + b"\x00" * 4]))
    contenuto = _wv(2) + _wv(0x03) + _wv(len(extra_area)) + _wv(10) + b"\x00" * 12 + extra_area
    blocco = b"\x00" * 4 + _wv(len(contenuto)) + contenuto
    return b"Rar!\x1a\x07\x01\x00" + b"\x00" * 4 + _wv(3) + _wv(1) + _wv(0) + _wv(0) + blocco + b"\x00" * 10


def keepass() -> bytes:
    return bytes.fromhex("03d9a29a67fb4bb5") + struct.pack("<HH", 1, 4) + b"\x00" * 200


def casuale(n: int, seme=7) -> bytes:
    return random.Random(seme).randbytes(n)
