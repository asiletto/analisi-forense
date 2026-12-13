# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova delle funzioni di carving di recupero_flusso.py su dati sintetici (nessuna immagine, nessun dato reale).

    uv run plugins/forense/skills/recupero-da-flusso/prove/prova_recupero_flusso.py

Il parser legge dall'immagine con blkls/icat: qui si provano le funzioni pure di riconoscimento delle
firme (analizza_*) e lo scorrimento in flusso `scorri`, costruendo file sintetici minimi in codice e
mettendoli dentro un flusso di byte con rumore in mezzo, come indicato in CONTRATTO-PARSER.md per i parser
in flusso. Si verifica: lunghezza e dimensioni di ogni formato, confini header/footer, hash calcolati in
flusso (uguali a quelli dei byte esatti), che un header spezzato (senza fine) NON produca un hit, e che
una seconda passata dia lo stesso risultato (determinismo). Nessun byte viene scritto su disco.
"""
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import types
import zipfile
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[3] / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
import recupero_flusso as R  # noqa: E402
import casodb  # noqa: E402
import apfs_spazio  # noqa: E402


# ------------------------------------------------------------ costruzione di file sintetici minimi

def jpeg(w=64, h=48) -> bytes:
    d = b"\xff\xd8"
    d += b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"      # APP0
    d += b"\xff\xc0\x00\x11\x08" + struct.pack(">HH", h, w) + b"\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01"  # SOF0
    d += b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"                          # SOS
    d += b"\x12\x34\x56\x78"                                                  # dati entropici (nessun 0xFF)
    d += b"\xff\xd9"                                                          # EOI
    return d


def png(w=16, h=32) -> bytes:
    def chunk(t, data):
        return struct.pack(">I", len(data)) + t + data + b"\x00\x00\x00\x00"
    d = b"\x89PNG\r\n\x1a\n"
    d += chunk(b"IHDR", struct.pack(">II", w, h) + b"\x08\x02\x00\x00\x00")
    d += chunk(b"IDAT", b"\x78\x9c\x03\x00\x00\x00\x00\x01")
    d += chunk(b"IEND", b"")
    return d


def gif(w=10, h=20) -> bytes:
    d = b"GIF89a" + struct.pack("<HH", w, h) + bytes([0x00, 0x00, 0x00])     # LSD, nessuna GCT
    d += b"\x2c" + struct.pack("<HHHH", 0, 0, w, h) + bytes([0x00])          # descrittore immagine
    d += bytes([0x02]) + bytes([0x10]) + b"\x4c" * 16 + bytes([0x00])        # LZW + un sub-block da 16 + terminatore
    d += b"\x3b"                                                             # trailer
    return d


def bmp(w=24, h=24) -> bytes:
    dib = struct.pack("<IiiHH", 40, w, h, 1, 24) + b"\x00" * (40 - 16)
    pixels = b"\x00" * 48
    return b"BM" + struct.pack("<I", 14 + 40 + len(pixels)) + b"\x00\x00\x00\x00" + struct.pack("<I", 54) + dib + pixels


def wav() -> bytes:
    chunks = b"fmt " + struct.pack("<I", 16) + b"\x00" * 16 + b"data" + struct.pack("<I", 4) + b"\x00\x00\x00\x00"
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks


def mp4() -> bytes:
    def box(typ, data):
        return struct.pack(">I", 8 + len(data)) + typ + data
    return box(b"ftyp", b"isom\x00\x00\x02\x00isom") + box(b"mdat", b"\x00" * 16)


def zip_file() -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.txt", b"ciao esempio")
    return b.getvalue()


def sevenz() -> bytes:
    nho, nhs = 0, 4
    return (b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", nho) + struct.pack("<Q", nhs) + b"\x00\x00\x00\x00" + b"HEAD")


def pdf() -> bytes:
    return b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


def rtf() -> bytes:
    return b"{\\rtf1\\ansi\\deff0 testo di {\\b esempio}}"


def psd(w=2, h=2) -> bytes:
    header = (b"8BPS" + struct.pack(">H", 1) + b"\x00" * 6 + struct.pack(">H", 3)
              + struct.pack(">I", h) + struct.pack(">I", w) + struct.pack(">H", 8) + struct.pack(">H", 3))
    sezioni = struct.pack(">I", 0) * 3                                        # color mode, resources, layer&mask
    riga = (w * 8 + 7) // 8
    img = struct.pack(">H", 0) + b"\x00" * (3 * h * riga)                     # compressione 0 (raw)
    return header + sezioni + img


# ------------------------------------------------------------ prove delle funzioni pure

def prova_analizza():
    casi = [
        (jpeg(), R.analizza_jpeg, "Pictures", (64, 48)),
        (png(), R.analizza_png, "Pictures", (16, 32)),
        (gif(), R.analizza_gif, "Pictures", (10, 20)),
        (bmp(), R.analizza_bmp, "Pictures", (24, 24)),
        (wav(), R.analizza_riff, "Carved Audio", (None, None)),
        (mp4(), R.analizza_mp4, "Videos", (None, None)),
        (zip_file(), R.analizza_zip, None, (None, None)),
        (sevenz(), R.analizza_7z, None, (None, None)),
        (pdf(), R.analizza_pdf, None, (None, None)),
        (rtf(), R.analizza_rtf, None, (None, None)),
        (psd(), R.analizza_psd, "Photoshop Files", (2, 2)),
    ]
    for dati, fn, tipo, (w, h) in casi:
        e = fn(dati, 0, len(dati) + 1024)
        assert e is not None, f"{fn.__name__}: nessun esito"
        assert e.lunghezza == len(dati), f"{fn.__name__}: lunghezza {e.lunghezza} != {len(dati)}"
        if tipo and fn in (R.analizza_riff, R.analizza_mp4):
            assert e.tipo == tipo, f"{fn.__name__}: tipo {e.tipo}"
        if w is not None:
            assert e.larghezza == w and e.altezza == h, f"{fn.__name__}: dim {e.larghezza}x{e.altezza} != {w}x{h}"
    print(f"  analizza_* ok ({len(casi)} formati, lunghezze e dimensioni esatte)")


def prova_falsi_positivi():
    # header spezzato: JPEG senza EOI -> None; RIFF con forma sconosciuta -> None; byte a caso -> None
    assert R.analizza_jpeg(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"A" * 50, 0, 10_000) is None
    assert R.analizza_riff(b"RIFF" + struct.pack("<I", 100) + b"XXXX", 0, 10_000) is None
    assert R.analizza_png(b"\x89PNG\r\n\x1a\n" + b"A" * 20, 0, 10_000) is None
    assert R.analizza_zip(b"PK\x03\x04" + b"A" * 50, 0, 10_000) is None
    print("  falsi positivi e header spezzati respinti (None)")


def prova_scorri():
    rumore = b"A" * 300                                                       # rumore privo di firme
    reali = [("Pictures", jpeg()), ("Pictures", png()), ("Pictures", gif()), ("Pictures", bmp()),
             ("Carved Audio", wav()), ("Videos", mp4()),
             ("Carved Archives (content not searched)", zip_file()),
             ("Carved Archives (content not searched)", sevenz()),
             ("PDF Documents", pdf()), ("RTF Documents", rtf()), ("Photoshop Files", psd())]
    flusso = bytearray()
    attesi = []                                                              # (tipo, offset, md5)
    for tipo, dati in reali:
        flusso += rumore
        attesi.append((tipo, len(flusso), hashlib.md5(dati).hexdigest()))
        flusso += dati
    flusso += rumore
    spezzato = len(flusso)
    flusso += b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"A" * 80                  # JPEG spezzato: NON deve dare hit
    flusso += b"RIFF" + struct.pack("<I", 9999) + b"XXXX"                      # RIFF falso

    with tempfile.TemporaryDirectory() as td:
        prima = os.listdir(td)
        trovati = list(R.scorri(io.BytesIO(bytes(flusso))))
        assert os.listdir(td) == prima, "il carving non deve scrivere nulla su disco"

    got = {(r.tipo, r.offset): r for r in trovati}
    for tipo, off, md5 in attesi:
        assert (tipo, off) in got, f"manca {tipo} @ {off} (trovati: {sorted((r.tipo, r.offset) for r in trovati)})"
        assert got[(tipo, off)].md5 == md5, f"hash diverso per {tipo} @ {off}"
    assert all(r.offset != spezzato for r in trovati), "il JPEG spezzato non doveva essere carvato"
    assert len(trovati) == len(attesi), f"attesi {len(attesi)} hit, trovati {len(trovati)}"

    # determinismo: una seconda passata dà lo stesso risultato
    di_nuovo = list(R.scorri(io.BytesIO(bytes(flusso))))
    assert [(r.tipo, r.offset, r.md5) for r in di_nuovo] == [(r.tipo, r.offset, r.md5) for r in trovati]
    print(f"  scorri ok ({len(trovati)} file carvati, offset e hash esatti, header spezzato saltato, deterministico)")


def prova_ripresa():
    # scorri con da=offset salta i file prima dell'offset (ripresa dopo un'interruzione)
    rumore = b"A" * 300
    flusso = rumore + jpeg() + rumore + png()
    off_png = len(rumore + jpeg() + rumore)
    tutti = list(R.scorri(io.BytesIO(flusso)))
    dopo = list(R.scorri(io.BytesIO(flusso), da=off_png))
    assert len(tutti) == 2 and len(dopo) == 1 and dopo[0].offset == off_png, (len(tutti), len(dopo))
    print("  ripresa (da=offset) ok")


# ------------------------------------------------------------ rami d'errore/limite delle firme (funzioni pure)

def prova_rami_firme():
    GRANDE = 1 << 20

    # --- JPEG: header errato, EOI diretto, marker RSTn, lunghezza di segmento < 2
    assert R.analizza_jpeg(b"\x00\x00\x00\x00\x00\x00", 0, GRANDE) is None            # header errato
    assert R.analizza_jpeg(b"\xff\xd8\xff\xd9\x00\x00", 0, GRANDE).lunghezza == 4     # EOI subito
    e = R.analizza_jpeg(b"\xff\xd8\xff\xd0\xff\xd9\x00\x00", 0, GRANDE)               # RSTn (senza lunghezza) poi EOI
    assert e is not None and e.lunghezza == 6
    assert R.analizza_jpeg(b"\xff\xd8\xff\xe0\x00\x01", 0, GRANDE) is None            # seglen < 2

    # --- PNG: header errato; fine del buffer prima di IEND
    assert R.analizza_png(b"\x00" * 8, 0, GRANDE) is None
    ihdr = struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 4, 4) + b"\x08\x02\x00\x00\x00" + b"\x00\x00\x00\x00"
    assert R.analizza_png(b"\x89PNG\r\n\x1a\n" + ihdr + b"\x00" * 6, 0, GRANDE) is None

    # --- GIF: header errato, troncato, tabella colori globale+estensione+descrittore con LCT+blocco ignoto, descrittore troncato
    assert R.analizza_gif(b"GIF99a" + b"\x00" * 10, 0, GRANDE) is None               # firma non 87a/89a
    assert R.analizza_gif(b"GIF89a" + b"\x00\x00", 0, GRANDE) is None                # troncato (< 13)
    g = b"GIF89a" + struct.pack("<HH", 4, 4) + bytes([0x80, 0x00, 0x00])             # GCT presente (2<<0 = 2 voci)
    g += b"\x01\x02\x03" * 2                                                         # 6 byte di GCT
    g += b"\x21\xf9" + bytes([4]) + b"ABCD" + bytes([0])                            # estensione: un sub-blocco + terminatore
    g += b"\x2c" + struct.pack("<HHHH", 0, 0, 4, 4) + bytes([0x81])                  # descrittore con LCT (2<<1 = 4 voci)
    g += b"\x00" * 12 + bytes([0x02]) + bytes([2]) + b"\x4c\x4c" + bytes([0])        # LCT + dati immagine
    g += bytes([0x99])                                                               # blocco ignoto -> None
    assert R.analizza_gif(g, 0, GRANDE) is None
    gt = b"GIF89a" + struct.pack("<HH", 4, 4) + bytes([0x00, 0, 0]) + b"\x2c" + b"\x00\x00\x00"   # descrittore troncato
    assert R.analizza_gif(gt, 0, GRANDE) is None
    gf = b"GIF89a" + struct.pack("<HH", 4, 4) + bytes([0x00, 0, 0])                   # finisce senza trailer 0x3B
    assert R.analizza_gif(gf, 0, GRANDE) is None

    # --- BMP: header errato; dimensione fuori intervallo
    assert R.analizza_bmp(b"XX" + b"\x00" * 30, 0, GRANDE) is None
    assert R.analizza_bmp(b"BM" + struct.pack("<I", 10) + b"\x00" * 24, 0, GRANDE) is None

    # --- RIFF: troppo corto; fine fuori intervallo; WEBP con VP8X (larghezza/altezza)
    assert R.analizza_riff(b"RIFF\x00", 0, GRANDE) is None
    assert R.analizza_riff(b"RIFF" + struct.pack("<I", 4) + b"WAVE", 0, GRANDE) is None          # fine = 12 < 32
    webp = (b"RIFF" + struct.pack("<I", 40) + b"WEBP" + b"VP8X" + struct.pack("<I", 10)
            + b"\x00\x00\x00\x00" + bytes([0x09, 0, 0]) + bytes([0x13, 0, 0]))
    e = R.analizza_riff(webp, 0, GRANDE)
    assert e is not None and e.larghezza == 10 and e.altezza == 20 and e.estensione == "webp"

    # --- MP4: 'ftyp' assente; size==1 (64 bit) troppo grande; size==1 troncato; size<8; una sola scatola
    assert R.analizza_mp4(b"\x00" * 16, 0, GRANDE) is None
    assert R.analizza_mp4(struct.pack(">I", 1) + b"ftyp" + struct.pack(">Q", 10 ** 9), 0, GRANDE) is None
    assert R.analizza_mp4(struct.pack(">I", 1) + b"ftyp" + b"\x00\x00", 0, GRANDE) is None
    assert R.analizza_mp4(struct.pack(">I", 4) + b"ftyp", 0, GRANDE) is None

    # --- PDF: header errato; secondo %PDF- che delimita; senza %%EOF; file troppo corto
    assert R.analizza_pdf(b"%PD", 0, GRANDE) is None
    due = pdf() + pdf()
    assert R.analizza_pdf(due, 0, GRANDE).lunghezza == len(pdf())                    # il secondo %PDF- taglia il primo
    assert R.analizza_pdf(b"%PDF-1.4 nessuna fine qui", 0, GRANDE) is None
    assert R.analizza_pdf(b"%PDF-%%EOF", 0, GRANDE) is None                          # < _MIN_FILE

    # --- RTF: header errato; parentesi mai bilanciate
    assert R.analizza_rtf(b"{xxx}", 0, GRANDE) is None
    assert R.analizza_rtf(b"{\\rtf1 non bilanciato", 0, GRANDE) is None

    # --- ZIP: header errato; EOCD con commento oltre il buffer (riprova dalla posizione successiva)
    assert R.analizza_zip(b"PK", 0, GRANDE) is None
    falso_eocd = b"PK\x03\x04" + b"\x00" * 10 + b"PK\x05\x06" + b"\x00" * 16 + struct.pack("<H", 9999)
    assert R.analizza_zip(falso_eocd, 0, GRANDE) is None

    # --- 7z: header errato/corto; fine fuori intervallo
    assert R.analizza_7z(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 10, 0, GRANDE) is None     # troppo corto
    sette = (b"7z\xbc\xaf\x27\x1c" + bytes([0, 4]) + bytes(4) + struct.pack("<Q", 0)
             + struct.pack("<Q", 10 ** 9) + bytes(4))
    assert R.analizza_7z(sette, 0, 1000) is None                                     # end enorme > limite

    # --- PSD: header corto; versione != 1; sezione fuori buffer; dati immagine fuori buffer; compressione != 0
    assert R.analizza_psd(b"8BPS" + b"\x00" * 2, 0, GRANDE) is None
    assert R.analizza_psd(b"8BPS" + struct.pack(">H", 2) + b"\x00" * 20, 0, GRANDE) is None      # PSB (versione 2)
    testa = b"8BPS" + struct.pack(">H", 1) + b"\x00" * 6 + struct.pack(">H", 3) + struct.pack(">II", 2, 2) + struct.pack(">HH", 8, 3)
    assert R.analizza_psd(testa + struct.pack(">I", 10 ** 9), 0, GRANDE) is None     # sezione con lunghezza enorme
    assert R.analizza_psd(testa + struct.pack(">I", 0) * 3, 0, GRANDE) is None       # finito prima della compressione
    assert R.analizza_psd(testa + struct.pack(">I", 0) * 3 + struct.pack(">H", 1), 0, GRANDE) is None   # RLE: fine non calcolabile

    # --- convalide rapide: il ramo "header non valido" (False) che lo scanner non raggiunge mai
    assert R.valida_jpeg(b"\x00" * 6, 0) is False
    assert R.valida_bmp(b"XX" + b"\x00" * 30, 0) is False
    assert R.valida_zip(b"PK", 0) is False

    print("  rami d'errore/limite di ogni firma respinti correttamente")


# ------------------------------------------------------------ rami dello scorrimento (scorri)

def prova_scorri_rami():
    # ripresa con offset oltre la fine del flusso: salta tutto senza ritrovamenti
    assert list(R.scorri(io.BytesIO(b"AB"), da=1000)) == []

    # ferma() subito True: si interrompe pulito, aggiornando prog
    prog = {}
    assert list(R.scorri(io.BytesIO(b"A" * 100), ferma=lambda: True, prog=prog)) == []
    assert prog["offset"] == 0

    # finestra di ricerca senza header: avanza alla finestra successiva (rumore > 1 MiB, poi un JPEG)
    rumore = b"A" * (R._FINESTRA_CERCA + 100)
    prog = {}
    trovati = list(R.scorri(io.BytesIO(rumore + jpeg()), prog=prog))
    assert len(trovati) == 1 and trovati[0].offset == len(rumore)

    # analizza che solleva un'eccezione: lo scanner la assorbe e passa oltre (nessun hit)
    orig = R.FIRME[0].analizza
    try:
        def esplode(d, p, limite):
            raise ValueError("firma difettosa (sintetico)")
        R.FIRME[0].analizza = esplode
        prog = {}
        assert list(R.scorri(io.BytesIO(jpeg()), prog=prog)) == []
    finally:
        R.FIRME[0].analizza = orig

    print("  rami di scorri (ripresa oltre fine, ferma, finestra senza header, analizza che solleva) ok")


# ------------------------------------------------------------ pipeline completa: main() con caso sintetico e immagine finta

class _FlussoRotto:
    """Un flusso la cui lettura fallisce: simula una sorgente di carving non leggibile (blkls che esce in errore)."""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        raise OSError("sorgente di carving non leggibile (sintetico)")

    def close(self):
        pass


def _fabbrica_immagine(dati_na: bytes, dati_pf: bytes, dati_slack: bytes, slack_rotto: bool = False, apfs=None):
    """Una classe `Immagine` finta: niente Sleuth Kit, niente immagine reale; restituisce flussi di byte in memoria.
    `apfs`: None, oppure ("ok", avvisi) / ("errore", None) per `spazio_libero_apfs` (volume APFS)."""

    class _ImmagineFinta:
        def __init__(self, percorso):
            self.percorso = percorso

        def flusso_non_allocato(self, settore, byte_settore=512):
            return io.BytesIO(dati_na)

        def spazio_libero_apfs(self, settore, byte_settore=512):
            if apfs[0] == "errore":
                raise R.immagine.ErroreImmagine("pstat guasto (simulato)")
            n = -(-len(dati_na) // 512)
            # il flusso è fatto di due intervalli: i primi blocchi dalla coda di liberazione (xid 7), il resto dal bitmap
            primo = n // 2
            return (apfs_spazio.SpazioLibero([apfs_spazio.Intervallo(100, primo, "coda", 7),
                                              apfs_spazio.Intervallo(500, n - primo, "bitmap")], 512), list(apfs[1]))

        def flusso(self, settore, voce_mft):
            return io.BytesIO(dati_pf)

        def flusso_slack(self, settore):
            return _FlussoRotto() if slack_rotto else io.BytesIO(dati_slack)

    return _ImmagineFinta


def _flusso_sintetico_completo() -> bytes:
    """Un flusso con un file di ogni tipo carvabile (per esercitare tutti i rami di _campi/_scrivi), con rumore in mezzo."""
    rumore = b"A" * 300
    reali = [jpeg(), png(), gif(), bmp(), wav(), mp4(), zip_file(), sevenz(), pdf(), rtf(), psd()]
    flusso = bytearray()
    for d in reali:
        flusso += rumore + d
    flusso += rumore
    return bytes(flusso)


def _crea_caso(cartella: str) -> None:
    """Crea un caso con una partizione enumerata (P1), una non enumerata (P2), l'immagine e un pagefile.sys sintetici."""
    caso = casodb.apri(cartella, crea=True)
    try:
        caso.imposta("immagine", "/percorso/finto/immagine.E01")
        img = caso.aggiungi_sorgente("immagine", "/percorso/finto/immagine.E01")
        p1 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
        p2 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P2")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) VALUES (?,?,?,?,?)",
                        (p1, "P1", 0, 100000, 1))
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) VALUES (?,?,?,?,?)",
                        (p2, "P2", 100000, 100000, 0))
        caso.aggiungi_sorgente("file", "pagefile.sys", padre_id=p1, voce_mft="7-128-1", dimensione=len(jpeg()))
    finally:
        caso.chiudi()


def _conta_hit(cartella: str) -> int:
    caso = casodb.apri(cartella, sola_lettura=True)
    try:
        return caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
    finally:
        caso.chiudi()


def prova_main_pipeline():
    dati_na = _flusso_sintetico_completo()
    dati_pf = jpeg()
    dati_slack = png()
    with tempfile.TemporaryDirectory() as td:
        _crea_caso(td)
        real_immagine = R.immagine
        try:
            # immagine finta "sana" per le prove che vanno a buon fine
            R.immagine = types.SimpleNamespace(Immagine=_fabbrica_immagine(dati_na, dati_pf, dati_slack))

            # --conta: elenca le sorgenti senza leggere (crea le righe 'non_allocato' la prima volta)
            assert R.main(["--caso", td, "--partizione", "P1", "--conta"]) == 0

            # passata normale: carving di tutti i tipi da non_allocato, pagefile e slack
            assert R.main(["--caso", td, "--partizione", "P1"]) == 0
            n1 = _conta_hit(td)
            assert n1 > 0, "nessun hit scritto nella passata normale"

            # rilancio normale: sostituisce gli hit (rimuove i file .fatti/.progress esistenti); stesso conteggio
            assert R.main(["--caso", td, "--partizione", "P1"]) == 0
            assert _conta_hit(td) == n1, "il rilancio non è deterministico"

            # --riprendi con .progress corrotto: le sorgenti risultano già fatte (.fatti), si saltano tutte
            prog_path = Path(td) / "log" / "recupero-da-flusso-P1.progress"
            prog_path.write_text("non-è-json")
            assert R.main(["--caso", td, "--partizione", "P1", "--riprendi"]) == 0

            # partizione non enumerata -> errore d'uso, codice 2
            assert R.main(["--caso", td, "--partizione", "P2"]) == 2

            # sorgente di carving non leggibile -> finisce tra gli errori, non ferma il parser (codice 0)
            R.immagine = types.SimpleNamespace(
                Immagine=_fabbrica_immagine(dati_na, dati_pf, dati_slack, slack_rotto=True))
            rc = R.main(["--caso", td, "--partizione", "P1", "--ambito", "ERR",
                         "--senza-non-allocato", "--senza-pagefile", "--senza-hiberfil"])
            assert rc == 0
            caso = casodb.apri(td, sola_lettura=True)
            try:
                n_err = caso.db.execute("SELECT count(*) FROM errore WHERE livello = 'errore'").fetchone()[0]
            finally:
                caso.chiudi()
            assert n_err >= 1, "la sorgente rotta doveva produrre un errore"

            # limite di tempo: orologio finto. Tutte le sorgenti saltate all'inizio (scadenza già passata).
            R.immagine = types.SimpleNamespace(Immagine=_fabbrica_immagine(dati_na, dati_pf, dati_slack))
            real_time = R.time
            try:
                v1 = iter([0.0, 0.0])
                R.time = types.SimpleNamespace(monotonic=lambda it=v1: next(it, 1000.0))
                assert R.main(["--caso", td, "--partizione", "P1", "--ambito", "TMO1", "--minuti", "1"]) == 0

                # interruzione DENTRO una sorgente: entra (scadenza non ancora passata), poi ferma() scatta
                v2 = iter([0.0, 0.0, 1.0])
                R.time = types.SimpleNamespace(monotonic=lambda it=v2: next(it, 1000.0))
                assert R.main(["--caso", td, "--partizione", "P1", "--ambito", "TMO2", "--minuti", "1",
                               "--senza-pagefile", "--senza-hiberfil", "--senza-slack"]) == 0
            finally:
                R.time = real_time
        finally:
            R.immagine = real_immagine
    print("  main() pipeline (conta, normale, rilancio, riprendi, non enumerata, sorgente rotta, limite di tempo) ok")


def prova_volume_apfs():
    """Su un volume APFS (attributo apfs_blocco): lo slack non c'è (avviso); lo spazio libero del contenitore si carva (bitmap e
    coda di liberazione) con i riscontri attribuiti al blocco del contenitore e all'xid di liberazione; pagefile.sys sì."""
    for esito, avvisi in (("ok", ["coda di liberazione dello spaceman non letta (x): solo i blocchi liberi del bitmap"]),
                          ("errore", None)):
        with tempfile.TemporaryDirectory() as td:
            _crea_caso(td)
            caso = casodb.apri(td)
            try:
                p1 = caso.db.execute("SELECT sorgente_id FROM partizione WHERE sigla = 'P1'").fetchone()[0]
                caso.imposta_attributo(p1, "apfs_blocco", 1234)
                caso.db.commit()
            finally:
                caso.chiudi()
            real_immagine = R.immagine
            try:
                R.immagine = types.SimpleNamespace(
                    Immagine=_fabbrica_immagine(_flusso_sintetico_completo(), jpeg(), png(), apfs=(esito, avvisi)),
                    ErroreImmagine=real_immagine.ErroreImmagine)
                assert R.main(["--caso", td, "--partizione", "P1"]) == 0
            finally:
                R.immagine = real_immagine
            caso = casodb.apri(td, sola_lettura=True)
            try:
                avv = [r[0] for r in caso.db.execute("SELECT messaggio FROM errore WHERE livello = 'avviso'")]
                err = [r[0] for r in caso.db.execute("SELECT messaggio FROM errore WHERE livello <> 'avviso'")]
                hit = [json.loads(r[0]) for r in caso.db.execute("SELECT campi FROM v_hit WHERE meccanismo = 'carving'")]
            finally:
                caso.chiudi()
            assert any("slack non disponibile su un volume APFS" in a for a in avv), avv
            if esito == "errore":
                assert len(err) == 1 and "spazio libero del contenitore APFS non leggibile" in err[0], err
                assert _conta_hit(td) == 1, _conta_hit(td)                  # solo il pagefile (un JPEG)
                continue
            assert not err, err
            assert any("solo i blocchi liberi del bitmap" in a for a in avv), avv
            attribuiti = [h for h in hit if "Xid Liberazione" in h or h.get("Metodo Attribuzione") == "bitmap dello spaceman"]
            assert len(attribuiti) >= 11, len(attribuiti)
            assert {h["Xid Liberazione"] for h in attribuiti if "Xid Liberazione" in h} == {7}
            metodi = {h["Metodo Attribuzione"] for h in attribuiti}
            assert metodi == {"coda di liberazione dello spaceman", "bitmap dello spaceman"}, (metodi, len(_flusso_sintetico_completo()))
            assert all(h["Blocco Volume"] >= 100 for h in attribuiti)
    print("  volume APFS: spazio libero del contenitore carvato e attribuito, slack saltato con avviso, errore dichiarato ok")


def main():
    for p in (prova_analizza, prova_falsi_positivi, prova_scorri, prova_ripresa,
              prova_rami_firme, prova_scorri_rami, prova_main_pipeline, prova_volume_apfs):
        p()
    print("OK prova_recupero_flusso")
    return 0


if __name__ == "__main__":
    sys.exit(main())
