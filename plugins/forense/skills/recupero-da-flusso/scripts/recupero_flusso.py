# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Recupero per firma (carving) dallo spazio non allocato, dal pagefile e dallo slack, IN FLUSSO.

    uv run recupero_flusso.py --caso CASO [--partizione P3] [--ambito T] [--minuti N] [--riprendi] [--conta]
                              [--senza-slack] [--senza-pagefile] [--senza-hiberfil] [--senza-non-allocato]

Replica i risultati `hit_type = 1` (carving) dello strumento di riferimento che nascono da sorgenti di byte grezzi:
lo spazio NON allocato del volume (letto con `blkls`), i file di memoria (`pagefile.sys`,
`swapfile.sys`, `hiberfil.sys`, letti con `icat`) e lo slack dei file (`blkls -s`). Cerca gli header
(e dove possibile i footer) dei formati che lo strumento di riferimento carva, calcola gli hash leggendo i byte IN MEMORIA e
salva nel database SOLO: tipo, offset nella sorgente, lunghezza, hash (MD5/SHA-1/SHA-256) e, per le
immagini, le dimensioni dall'header. **I byte recuperati non vengono MAI scritti su disco** (regola di
sicurezza di CONTRATTO-PARSER.md § 3 e § 11: eseguibili, archivi, documenti e media si leggono solo in
flusso); se servisse il contenuto lo si rilegge dall'evidenza all'offset indicato.

Tipi prodotti (nomi dello strumento di riferimento, gruppo di `tipi-riferimento.tsv`):
  - "Pictures" (Media): JPEG, PNG, GIF, BMP, WEBP (con larghezza/altezza dall'header)
  - "Videos" (Media): MP4/MOV (box ISO-BMFF), AVI (RIFF)
  - "Carved Audio" (Media): WAV (RIFF)
  - "Photoshop Files" (Media): PSD (8BPS)
  - "Carved Archives (content not searched)" (Custom Artifacts): ZIP, 7z
  - "PDF Documents" (Documents): PDF (%PDF ... %%EOF)
  - "RTF Documents" (Documents): RTF ({\\rtf ... parentesi bilanciate)

Confine (fine) del file: preciso per i formati con footer o lunghezza nell'header (JPEG, PNG, GIF, BMP,
WEBP/AVI/WAV via RIFF, MP4, ZIP, 7z, PDF, RTF, PSD). I formati senza fine affidabile (TIFF, RAR, gzip/xz,
MP3/OGG/AMR) NON sono carvati per non produrre lunghezze arbitrarie: è un limite dichiarato.

Confronto con lo strumento di riferimento: Lo strumento di riferimento carva per firma anche DENTRO i file allocati (risorse, pacchetti, pak): quel
caso lo copre il "parsing"/ispezione del contenuto dei file, non questo parser, che lavora sui soli flussi
di byte grezzi. Perciò i conteggi coincidono solo sulla parte di carving da non allocato/pagefile/slack.
Date: il carving non dà date del file system; i campi data restano vuoti (come nello strumento di riferimento per questi hit).
Non gira sulle copie shadow (come tutti i parser in flusso).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import attribuzione           # noqa: E402
import casodb                 # noqa: E402
import immagine               # noqa: E402
import parser_comune          # noqa: E402
import flusso as fc           # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.1"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

_BLOCCO = 1 << 20
_FINESTRA_CERCA = 1 << 20            # finestra di ricerca degli header a ogni passo (tiene lineare lo scorrimento)
_GRUPPO_ATTRIBUZIONE = 5000          # riscontri accumulati prima di attribuirli (un solo giro di strumenti per gruppo)
_MIN_FILE = 32                       # sotto questa soglia un "ritrovamento" è rumore
_MAX_DEFAULT = 2 << 30


# ============================================================ analisi delle firme (funzioni pure, provate senza immagine)
#
# Ogni `analizza(d, p, limite)` riceve i byte `d`, la posizione d'inizio del file `p` e il numero massimo
# di byte ammessi `limite`; restituisce un `Esito` (lunghezza del file e, per le immagini, dimensioni) o
# None se all'offset non c'è un file valido di quel formato o se non se ne trova la fine entro `limite`.


@dataclass
class Esito:
    lunghezza: int
    larghezza: int | None = None
    altezza: int | None = None
    tipo: str | None = None          # override del tipo dello strumento di riferimento (RIFF: WEBP/AVI/WAVE)
    estensione: str | None = None


def _u16(d, o, be=True):
    return int.from_bytes(d[o:o + 2], "big" if be else "little")


def _u32(d, o, be=True):
    return int.from_bytes(d[o:o + 4], "big" if be else "little")


def analizza_jpeg(d, p, limite):
    if d[p:p + 3] != b"\xff\xd8\xff":
        return None
    n = min(len(d), p + limite)
    w = h = None
    i = p + 2
    while i + 4 <= n:
        if d[i] != 0xFF:                              # byte di riempimento prima di un marker
            i += 1
            continue
        m = d[i + 1]
        if m == 0xD9:                                 # EOI senza dati (raro)
            return Esito(i + 2 - p, w, h)
        if m == 0x01 or 0xD0 <= m <= 0xD7:            # TEM / RSTn: senza lunghezza
            i += 2
            continue
        seglen = _u16(d, i + 2)
        if seglen < 2:
            return None
        if m in (0xC0, 0xC1, 0xC2, 0xC3) and i + 9 <= n:      # SOF: dimensioni
            h = _u16(d, i + 5)
            w = _u16(d, i + 7)
        if m == 0xDA:                                 # SOS: segue il flusso compresso, fino a EOI
            # nel flusso compresso 0xFFD9 compare solo come EOI (0xFF seguito da dati è sempre 0xFF00 o 0xFFD0-D7)
            eoi = d.find(b"\xff\xd9", i + 2 + seglen, n)
            return Esito(eoi + 2 - p, w, h) if eoi >= 0 else None
        i += 2 + seglen
    return None


def analizza_png(d, p, limite):
    if d[p:p + 8] != b"\x89PNG\r\n\x1a\n":
        return None
    n = min(len(d), p + limite)
    w = h = None
    i = p + 8
    while i + 12 <= n:
        ln = _u32(d, i)
        typ = d[i + 4:i + 8]
        if typ == b"IHDR" and i + 16 <= n:
            w = _u32(d, i + 8)
            h = _u32(d, i + 12)
        fine = i + 12 + ln                            # lunghezza(4) + tipo(4) + dati(ln) + CRC(4)
        if typ == b"IEND":
            return Esito(fine - p, w, h) if fine <= n else None
        if ln > limite:
            return None
        i = fine
    return None


def analizza_gif(d, p, limite):
    if d[p:p + 3] != b"GIF" or d[p + 3:p + 6] not in (b"87a", b"89a"):
        return None
    n = min(len(d), p + limite)
    if p + 13 > n:
        return None
    w = _u16(d, p + 6, be=False)
    h = _u16(d, p + 8, be=False)
    packed = d[p + 10]
    i = p + 13
    if packed & 0x80:                                 # tabella colori globale
        i += 3 * (2 << (packed & 7))
    while i < n:
        b = d[i]
        if b == 0x3B:                                 # trailer
            return Esito(i + 1 - p, w, h)
        if b == 0x21:                                 # blocco di estensione
            i += 2
            while i < n:
                sz = d[i]
                i += 1
                if sz == 0:
                    break
                i += sz
        elif b == 0x2C:                               # descrittore di immagine
            if i + 10 > n:
                return None
            lpacked = d[i + 9]
            i += 10
            if lpacked & 0x80:
                i += 3 * (2 << (lpacked & 7))
            i += 1                                     # LZW minimum code size
            while i < n:
                sz = d[i]
                i += 1
                if sz == 0:
                    break
                i += sz
        else:
            return None
    return None


def analizza_bmp(d, p, limite):
    if d[p:p + 2] != b"BM" or p + 26 > len(d):
        return None
    size = _u32(d, p + 2, be=False)
    if not (26 <= size <= limite):
        return None
    w = _u32(d, p + 18, be=False)
    h = int.from_bytes(d[p + 22:p + 26], "little", signed=True)
    return Esito(size, w, abs(h) if h else None)


_RIFF_FORME = {b"WEBP": ("Pictures", "webp"), b"AVI ": ("Videos", "avi"), b"WAVE": ("Carved Audio", "wav")}


def analizza_riff(d, p, limite):
    if d[p:p + 4] != b"RIFF" or p + 12 > len(d):
        return None
    forma = bytes(d[p + 8:p + 12])                    # bytes: `d` può essere un bytearray (non hashabile)
    if forma not in _RIFF_FORME:
        return None
    size = _u32(d, p + 4, be=False)
    fine = 8 + size                                   # il campo size è la dimensione meno gli 8 byte iniziali
    if not (_MIN_FILE <= fine <= limite):
        return None
    tipo, est = _RIFF_FORME[forma]
    w = hgt = None
    if forma == b"WEBP" and p + 30 <= len(d) and d[p + 12:p + 16] == b"VP8X":
        w = (int.from_bytes(d[p + 24:p + 27], "little") & 0xFFFFFF) + 1
        hgt = (int.from_bytes(d[p + 27:p + 30], "little") & 0xFFFFFF) + 1
    return Esito(fine, w, hgt, tipo=tipo, estensione=est)


# Scatole di primo livello ISO-BMFF riconosciute: oltre l'ultima finisce il file (i byte dopo non sono box).
_BOX_MP4 = {b"ftyp", b"styp", b"moov", b"moof", b"mdat", b"free", b"skip", b"wide", b"uuid", b"mfra",
            b"pdin", b"sidx", b"ssix", b"meta", b"pnot", b"junk"}


def analizza_mp4(d, p, limite):
    if bytes(d[p + 4:p + 8]) != b"ftyp":              # il file inizia 4 byte prima di 'ftyp'
        return None
    n = min(len(d), p + limite)
    i = p
    totale = 0
    scatole = 0
    while i + 8 <= n:
        size = _u32(d, i)
        typ = bytes(d[i + 4:i + 8])
        if size == 1:                                 # dimensione a 64 bit
            if i + 16 > n:
                break
            size = int.from_bytes(d[i + 8:i + 16], "big")
        if typ not in _BOX_MP4:                        # non è un box noto: qui finisce il file
            break
        if size < 8:
            break
        if i + size > n:                               # box noto ma non interamente nel buffer: file troppo grande o troncato
            return None
        i += size
        totale += size
        scatole += 1
    if scatole < 2 or totale < _MIN_FILE:
        return None
    return Esito(totale, tipo="Videos", estensione="mp4")


def analizza_pdf(d, p, limite):
    if d[p:p + 5] != b"%PDF-":
        return None
    fin = min(len(d), p + limite)
    fin_rel = fin - p
    seg = d[p:fin]
    succ = seg.find(b"%PDF-", 5)                       # un PDF successivo delimita questo
    if succ >= 0:
        seg = seg[:succ]
    idx = seg.rfind(b"%%EOF")
    if idx < 0:
        return None
    end = idx + 5
    while end < len(seg) and seg[end] in (0x0D, 0x0A):
        end += 1
    if end < _MIN_FILE:
        return None
    return Esito(end)


def analizza_rtf(d, p, limite):
    if d[p:p + 5] != b"{\\rtf":
        return None
    n = min(len(d), p + limite)
    depth = 0
    i = p
    while i < n:
        c = d[i]
        if c == 0x5C:                                  # backslash: salta il carattere di controllo seguente
            i += 2
            continue
        if c == 0x7B:
            depth += 1
        elif c == 0x7D:
            depth -= 1
            if depth == 0:
                return Esito(i + 1 - p) if (i + 1 - p) >= _MIN_FILE else None
        i += 1
    return None


def analizza_zip(d, p, limite):
    if d[p:p + 4] != b"PK\x03\x04":
        return None
    fin = min(len(d), p + limite)
    seg = d[p:fin]
    i = 0
    while True:
        idx = seg.find(b"PK\x05\x06", i)               # End Of Central Directory
        if idx < 0 or idx + 22 > len(seg):
            return None
        commento = _u16(seg, idx + 20, be=False)
        end = idx + 22 + commento
        if end <= len(seg):
            return Esito(end) if end >= _MIN_FILE else None
        i = idx + 1


def analizza_7z(d, p, limite):
    if d[p:p + 6] != b"7z\xbc\xaf\x27\x1c" or p + 32 > len(d):
        return None
    nho = int.from_bytes(d[p + 12:p + 20], "little")   # NextHeaderOffset
    nhs = int.from_bytes(d[p + 20:p + 28], "little")   # NextHeaderSize
    end = 32 + nho + nhs
    if not (_MIN_FILE <= end <= limite):
        return None
    return Esito(end)


def analizza_psd(d, p, limite):
    if d[p:p + 4] != b"8BPS" or p + 26 > len(d):
        return None
    if _u16(d, p + 4) != 1:                            # versione 1 (PSD; 2 = PSB, non trattato)
        return None
    h = _u32(d, p + 14)
    w = _u32(d, p + 18)
    canali = _u16(d, p + 12)
    prof = _u16(d, p + 22)
    i = p + 26
    for _ in range(3):                                 # color mode data, image resources, layer & mask
        if i + 4 > len(d):
            return None
        ln = _u32(d, i)
        i += 4 + ln
    if i + 2 > min(len(d), p + limite):
        return None
    compress = _u16(d, i)
    i += 2
    if compress == 0:                                  # dati raw: lunghezza calcolabile
        riga = (w * prof + 7) // 8
        i += canali * h * riga
        if _MIN_FILE <= (i - p) <= limite and i <= len(d):
            return Esito(i - p, w, h)
    return None                                        # RLE/zip: fine non calcolabile dal solo header


# ------------------------------------------------------------ convalida rapida dell'header (solo i primi byte)
#
# Serve alla velocità: su decine di GB di spazio non allocato un header corto (JPEG = 3 byte, BMP = 2 byte)
# capita spesso per caso. `valida` scarta i falsi positivi guardando solo l'intestazione, senza leggere e
# scorrere megabyte alla ricerca di un footer che non c'è. Solo gli header che passano `valida` vengono
# analizzati per intero.

_SOF_O_SEG = frozenset(list(range(0xC0, 0xD0)) + list(range(0xDB, 0xE0)) + list(range(0xE0, 0xF0)) + [0xDA, 0xFE])


def valida_jpeg(d, p):
    if d[p:p + 3] != b"\xff\xd8\xff" or p + 6 > len(d):
        return False
    return d[p + 3] in _SOF_O_SEG and _u16(d, p + 4) >= 2


def valida_png(d, p):
    return d[p:p + 8] == b"\x89PNG\r\n\x1a\n" and d[p + 12:p + 16] == b"IHDR"


def valida_gif(d, p):
    return d[p:p + 3] == b"GIF" and bytes(d[p + 3:p + 6]) in (b"87a", b"89a")


def valida_bmp(d, p):
    if d[p:p + 2] != b"BM" or p + 26 > len(d):
        return False
    size = _u32(d, p + 2, be=False)
    off = _u32(d, p + 10, be=False)
    dib = _u32(d, p + 14, be=False)
    return 54 <= size <= (128 << 20) and dib in (12, 40, 52, 56, 64, 108, 124) and 26 <= off <= size


def valida_riff(d, p):
    return d[p:p + 4] == b"RIFF" and p + 12 <= len(d) and bytes(d[p + 8:p + 12]) in _RIFF_FORME


def valida_mp4(d, p):
    return bytes(d[p + 4:p + 8]) == b"ftyp" and p + 8 <= len(d) and 8 <= _u32(d, p) <= 1024


def valida_zip(d, p):
    if d[p:p + 4] != b"PK\x03\x04" or p + 30 > len(d):
        return False
    return _u16(d, p + 8, be=False) in (0, 8, 9, 12, 14, 93, 95, 98)      # metodi di compressione noti


def valida_7z(d, p):
    return d[p:p + 6] == b"7z\xbc\xaf\x27\x1c" and p + 32 <= len(d) and d[p + 6] < 10


def valida_pdf(d, p):
    return d[p:p + 5] == b"%PDF-" and p + 7 <= len(d) and 0x30 <= d[p + 5] <= 0x39


def valida_rtf(d, p):
    return d[p:p + 5] == b"{\\rtf"


def valida_psd(d, p):
    return d[p:p + 4] == b"8BPS" and p + 6 <= len(d) and _u16(d, p + 4) == 1


# ============================================================ il registro delle firme


@dataclass
class Firma:
    nome: str
    header: bytes
    scost: int                                         # offset dell'header rispetto all'inizio del file
    valida: object                                     # (d, p) -> bool: convalida rapida dell'intestazione
    analizza: object                                   # (d, p, limite) -> Esito | None
    tipo: str                                          # nome del tipo dello strumento di riferimento (può essere sovrascritto dall'esito)
    estensione: str
    massimo: int


MiB = 1 << 20
FIRME = [
    Firma("jpeg", b"\xff\xd8\xff", 0, valida_jpeg, analizza_jpeg, "Pictures", "jpg", 64 * MiB),
    Firma("png", b"\x89PNG\r\n\x1a\n", 0, valida_png, analizza_png, "Pictures", "png", 64 * MiB),
    Firma("gif", b"GIF8", 0, valida_gif, analizza_gif, "Pictures", "gif", 64 * MiB),
    Firma("bmp", b"BM", 0, valida_bmp, analizza_bmp, "Pictures", "bmp", 128 * MiB),
    Firma("riff", b"RIFF", 0, valida_riff, analizza_riff, "Videos", "avi", 128 * MiB),
    Firma("mp4", b"ftyp", 4, valida_mp4, analizza_mp4, "Videos", "mp4", 128 * MiB),
    Firma("zip", b"PK\x03\x04", 0, valida_zip, analizza_zip, "Carved Archives (content not searched)", "zip", 128 * MiB),
    Firma("7z", b"7z\xbc\xaf\x27\x1c", 0, valida_7z, analizza_7z, "Carved Archives (content not searched)", "7z", 128 * MiB),
    Firma("pdf", b"%PDF-", 0, valida_pdf, analizza_pdf, "PDF Documents", "pdf", 128 * MiB),
    Firma("rtf", b"{\\rtf", 0, valida_rtf, analizza_rtf, "RTF Documents", "rtf", 64 * MiB),
    Firma("psd", b"8BPS", 0, valida_psd, analizza_psd, "Photoshop Files", "psd", 128 * MiB),
]
_MAX_HEADER = max(len(f.header) + f.scost for f in FIRME)


@dataclass
class Ritrovamento:
    tipo: str
    estensione: str
    offset: int
    lunghezza: int
    md5: str
    sha1: str
    sha256: str
    larghezza: int | None
    altezza: int | None


# ============================================================ lo scanner in flusso (sliding window, mai su disco)


class _Finestra:
    """Buffer scorrevole su un flusso di byte in sola lettura: tiene da `base` in poi, legge e scarta a richiesta."""

    def __init__(self, stream):
        self.s = stream
        self.buf = bytearray()
        self.base = 0
        self.eof = False
        self.letti = 0

    def _altro(self) -> int:
        if self.eof:
            return 0
        b = self.s.read(_BLOCCO)
        if not b:
            self.eof = True
            return 0
        self.buf += b
        self.letti += len(b)
        return len(b)

    def estendi_fino(self, fine_assoluta: int) -> None:
        while not self.eof and self.base + len(self.buf) < fine_assoluta:
            if self._altro() == 0:
                break

    def scarta_fino(self, inizio_assoluto: int) -> None:
        if inizio_assoluto > self.base:
            del self.buf[:inizio_assoluto - self.base]
            self.base = inizio_assoluto

    def fine(self) -> int:
        return self.base + len(self.buf)


def scorri(stream, da: int = 0, massimo_globale: int = _MAX_DEFAULT, ferma=None, prog=None):
    """Genera i `Ritrovamento` di un flusso di byte a partire dall'offset `da`.

    `ferma()` (facoltativa) viene interrogata a ogni passo: se restituisce True lo scorrimento si
    interrompe in modo pulito (per il limite di tempo). `prog` (dict) riceve l'offset raggiunto in
    `prog['offset']`, così il chiamante può salvarlo per riprendere. Legge tutto in memoria, niente su disco.
    """
    f = _Finestra(stream)
    saltati = 0                                        # ripresa: scarta `da` byte senza tenerli
    while saltati < da and not f.eof:
        if f._altro() == 0:
            break
        taglia = min(len(f.buf), da - saltati)
        saltati += taglia
        del f.buf[:taglia]
    f.base = da
    S = da
    if prog is not None:
        prog["offset"] = S
    while True:
        if ferma is not None and ferma():
            if prog is not None:
                prog["offset"] = S
            return
        # cerca gli header solo in una finestra limitata davanti a S: così la ricerca resta lineare anche quando il
        # buffer è grande (per un file appena letto fino al suo massimo), senza ri-scorrerlo tutto a ogni passo.
        f.estendi_fino(S + _FINESTRA_CERCA + _MAX_HEADER)
        if S >= f.fine() and f.eof:
            return
        rel = S - f.base
        fine_cerca = min(len(f.buf), rel + _FINESTRA_CERCA + _MAX_HEADER)
        # Cerca l'header più vicino: una find in C per firma, ma ogni find si ferma al migliore trovato finora
        # (così le firme che non corrispondono non riscorrono tutta la finestra: scansione ~lineare).
        inizio = fi = None
        miglior_rel = fine_cerca
        for cand in FIRME:
            pos = f.buf.find(cand.header, max(0, rel + cand.scost), miglior_rel + len(cand.header))
            if pos < 0:
                continue
            ini_rel = pos - cand.scost
            if f.base + ini_rel < S:
                continue
            if ini_rel < miglior_rel:
                miglior_rel, inizio, fi = ini_rel, f.base + ini_rel, cand
        if fi is None:
            if f.eof and S + _FINESTRA_CERCA >= f.fine():
                return
            S += _FINESTRA_CERCA                       # nessun header nella finestra: passa alla successiva
            f.scarta_fino(S)
            if prog is not None:
                prog["offset"] = S
            continue
        f.estendi_fino(inizio + _MAX_HEADER + 64)      # prima la convalida rapida: scarta i falsi positivi senza leggere oltre
        p = inizio - f.base
        if not fi.valida(f.buf, p):
            S = inizio + 1
            f.scarta_fino(S)
            continue
        limite = min(fi.massimo, massimo_globale)
        esito = None                                   # legge a finestre crescenti: i file piccoli non gonfiano il buffer
        for finestra in (8 * MiB, 32 * MiB, limite):
            finestra = min(finestra, limite)
            f.estendi_fino(inizio + finestra)
            d = f.buf
            p = inizio - f.base
            try:
                esito = fi.analizza(d, p, min(finestra, len(d) - p))
            except Exception:
                esito = None
            if esito and (p + esito.lunghezza) <= len(d):
                break
            if f.eof or finestra >= limite:
                break
        d = f.buf
        p = inizio - f.base
        if esito and esito.lunghezza and esito.lunghezza >= _MIN_FILE and (p + esito.lunghezza) <= len(d):
            blocco = bytes(d[p:p + esito.lunghezza])
            yield Ritrovamento(esito.tipo or fi.tipo, esito.estensione or fi.estensione, inizio, esito.lunghezza,
                               hashlib.md5(blocco).hexdigest(), hashlib.sha1(blocco).hexdigest(),
                               hashlib.sha256(blocco).hexdigest(), esito.larghezza, esito.altezza)
            S = inizio + esito.lunghezza
        else:
            S = inizio + 1                             # falso positivo o fine non trovata: cerca l'header dopo
        f.scarta_fino(S)
        if prog is not None:
            prog["offset"] = S


# ============================================================ tipi di artefatto e scrittura


def _campi_attribuzione() -> list:
    """Campi nostri, fuori dall'impronta: a chi appartiene il blocco dove è stato trovato il file (lib/attribuzione.py)."""
    d = "campo nostro: attribuzione del riscontro (blkcalc/blkstat/ifind/ffind o mappa di fiwalk)"
    return [Campo("Blocco Volume", "intero", in_impronta=False, descrizione=d),
            Campo("Stato Blocco", "testo", in_impronta=False, descrizione=d),
            Campo("Attribuzione", "testo", in_impronta=False, descrizione=d),
            Campo("Inode Proprietario", "intero", in_impronta=False, descrizione=d),
            Campo("File Proprietario", "testo", in_impronta=False, descrizione=d),
            Campo("Metodo Attribuzione", "testo", in_impronta=False, descrizione=d),
            Campo("Xid Liberazione", "intero", in_impronta=False,
                  descrizione="campo nostro: APFS, transazione (xid) che ha liberato il blocco, dalla coda di liberazione dello spaceman")]


def _campi(tipo: str) -> list:
    return _campi_base(tipo) + _campi_attribuzione()


def _campi_base(tipo: str) -> list:
    base = [Campo("MD5 Hash", "testo", ruolo="hash"),
            Campo("SHA1 Hash", "testo", ruolo="hash"),
            Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro")]
    if tipo == "Pictures":
        return [Campo("File Name", "testo", ruolo="nome_file", in_impronta=False),
                Campo("File Extension", "testo", in_impronta=False),
                Campo("Size (Bytes)", "intero", ruolo="dimensione"),
                Campo("Original Width", "intero"),
                Campo("Original Height", "intero")] + base
    if tipo == "Videos":
        return [Campo("File Name", "testo", ruolo="nome_file", in_impronta=False),
                Campo("File Extension", "testo", in_impronta=False),
                Campo("Container Format", "testo", in_impronta=False, descrizione="campo nostro"),
                Campo("File Size (Bytes)", "intero", ruolo="dimensione")] + base
    if tipo == "PDF Documents":
        return [Campo("Filename", "testo", ruolo="nome_file", in_impronta=False),
                Campo("Size (Bytes)", "intero", ruolo="dimensione")] + base
    if tipo == "RTF Documents":
        return [Campo("Filename", "testo", ruolo="nome_file", in_impronta=False),
                Campo("File Size (Bytes)", "intero", ruolo="dimensione")] + base
    # Carved Archives, Carved Audio, Photoshop Files
    return [Campo("File Name", "testo", ruolo="nome_file", in_impronta=False),
            Campo("File Extension", "testo", in_impronta=False),
            Campo("Size (Bytes)", "intero", ruolo="dimensione")] + base


_GRUPPO = {"Pictures": "Media", "Videos": "Media", "Carved Audio": "Media", "Photoshop Files": "Media",
           "Carved Archives (content not searched)": "Custom Artifacts", "PDF Documents": "Documents",
           "RTF Documents": "Documents"}


def _tipo(caso, tipi, nome):
    if nome not in tipi:
        tipi[nome] = caso.definisci_tipo(nome, _GRUPPO[nome], _campi(nome), parser="recupero-da-flusso",
                                         descrizione="file recuperato per firma (carving) da byte grezzi")
    return tipi[nome]


def _scrivi(es, caso, tipi, r: Ritrovamento, sorgente_id: int, etichetta_sorgente: str, esito=None):
    t = _tipo(caso, tipi, r.tipo)
    campi = t.campi
    nome_file = f"{etichetta_sorgente}_{r.offset}.{r.estensione}"
    valori = {"MD5 Hash": r.md5, "SHA1 Hash": r.sha1, "SHA-256 Hash": r.sha256}
    for nome_campo in ("File Name", "Filename"):
        if nome_campo in campi:
            valori[nome_campo] = nome_file
    if "File Extension" in campi:
        valori["File Extension"] = r.estensione
    if "Container Format" in campi:
        valori["Container Format"] = r.estensione
    for nome_campo in ("Size (Bytes)", "File Size (Bytes)"):
        if nome_campo in campi:
            valori[nome_campo] = r.lunghezza
    if "Original Width" in campi and r.larghezza:
        valori["Original Width"] = r.larghezza
    if "Original Height" in campi and r.altezza:
        valori["Original Height"] = r.altezza
    if esito is not None:
        valori.update(esito.valori())
    es.hit(t, valori, sorgente_id, posizione="offset_file", scostamento=r.offset, meccanismo="carving")


# ============================================================ le sorgenti di carving


def _sorgente_grezza(caso, part, tipo_sorgente: str, percorso: str) -> int:
    """Trova (o crea una volta sola) la riga `sorgente` di un flusso grezzo (non allocato, slack) della partizione."""
    r = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo = 'non_allocato' AND percorso = ? AND padre_id = ? "
                        "AND copia_shadow IS NULL", (percorso, part["sorgente_id"])).fetchone()
    if r:
        return r[0]
    return caso.aggiungi_sorgente("non_allocato", percorso, padre_id=part["sorgente_id"])


def sorgenti_di_carving(caso, part, args) -> list[dict]:
    """L'elenco delle sorgenti da carvare: chiave, etichetta, apertura del flusso, sorgente_id, dimensione nota."""
    img = immagine.Immagine(caso.percorso_immagine())
    settore = part["settore_inizio"]
    elenco: list[dict] = []
    if not args.senza_non_allocato:
        sid = _sorgente_grezza(caso, part, "non_allocato", "spazio non allocato")
        elenco.append({"chiave": "non-allocato", "etichetta": "non_allocato", "sorgente_id": sid,
                       "dimensione": None, "apri": (lambda img=img, s=settore, b=part["byte_settore"]: img.flusso_non_allocato(s, b))
                       if hasattr(settore, "blocco") else (lambda img=img, s=settore: img.flusso_non_allocato(s))})
    for nome in ("pagefile.sys", "swapfile.sys", "hiberfil.sys"):
        if nome == "pagefile.sys" and args.senza_pagefile:
            continue
        if nome == "swapfile.sys" and args.senza_pagefile:
            continue
        if nome == "hiberfil.sys" and args.senza_hiberfil:
            continue
        sid = caso.cerca_sorgente(nome)
        if sid is None:
            continue
        info = caso.info_sorgente(sid)
        voce = info["voce_mft"]
        elenco.append({"chiave": nome, "etichetta": nome, "sorgente_id": sid,
                       "dimensione": info["dimensione"],
                       "apri": (lambda img=img, s=settore, v=voce: img.flusso(s, v))})
    if not args.senza_slack:
        sid = _sorgente_grezza(caso, part, "non_allocato", "slack dei file")
        elenco.append({"chiave": "slack", "etichetta": "slack", "sorgente_id": sid,
                       "dimensione": None, "apri": (lambda img=img, s=settore: img.flusso_slack(s))})
    return elenco


# ============================================================ main (in flusso, con ripresa e limite di tempo)


def _aggiungi(ap):
    ap.add_argument("--senza-non-allocato", action="store_true", help="salta lo spazio non allocato")
    ap.add_argument("--senza-pagefile", action="store_true", help="salta pagefile.sys e swapfile.sys")
    ap.add_argument("--senza-hiberfil", action="store_true", help="salta hiberfil.sys")
    ap.add_argument("--senza-slack", action="store_true", help="salta lo slack dei file")
    ap.add_argument("--attribuzione", choices=("auto", "strumenti", "mappa", "no"), default="auto",
                    help="a chi appartiene il blocco di ogni riscontro (non allocato e slack): auto = ifind/ffind per pochi "
                         "blocchi, una mappa di fiwalk per molti; strumenti | mappa forzano il metodo; no = nessuna")
    ap.add_argument("--max-attribuzioni", type=int, default=attribuzione.MASSIMO_PREDEFINITO,
                    help="al più questi blocchi distinti attribuiti per sorgente e per lancio (predefinito %(default)s)")


def main(argv=None) -> int:
    voce = parser_comune.voce_dello_script(__file__)
    ap = argparse.ArgumentParser(description=voce.get("descrizione") or voce["nome"])
    fc.argomenti_comuni(ap)                            # stessi argomenti dei parser in flusso (l'orchestratore li passa)
    _aggiungi(ap)
    args = ap.parse_args(argv)
    try:
        caso = casodb.apri(args.caso)
        part = caso.partizione(args.partizione)
        if not part["enumerata"]:
            raise casodb.ErroreCaso(f"la partizione {part['sigla']} non è stata enumerata: lanciare prima enumera")
        caso.percorso_immagine()
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        return 2
    sigla = part["sigla"]
    sorgenti = sorgenti_di_carving(caso, part, args)
    if args.conta:
        print(json.dumps({"partizione": sigla, "sorgenti": [s["chiave"] for s in sorgenti],
                          "nota": "lo spazio non allocato e lo slack non hanno dimensione nota a priori"}))
        caso.chiudi()
        return 0

    ambito = args.ambito or sigla
    nome = voce["nome"]
    fatti_path = caso.cartella_log / f"{nome}-{ambito}.fatti"
    prog_path = caso.cartella_log / f"{nome}-{ambito}.progress"
    completati: set[str] = set()
    progresso: dict[str, int] = {}
    if args.riprendi:
        if fatti_path.exists():
            completati = {x for x in fatti_path.read_text().splitlines() if x}
        if prog_path.exists():
            try:
                progresso = {k: int(v) for k, v in json.loads(prog_path.read_text()).items()}
            except (ValueError, json.JSONDecodeError):
                progresso = {}
    else:
        for pth in (fatti_path, prog_path):
            if pth.exists():
                pth.unlink()

    es = caso.inizia_esecuzione(fase="parser", parser=nome, versione=VERSIONE, ambito=ambito,
                                comando=[Path(__file__).name] + list(sys.argv[1:] if argv is None else argv),
                                sostituisci=not args.riprendi)
    codice = 0
    tipi: dict = {}
    rimasti = 0
    immagine_path = caso.percorso_immagine()
    settore = part["settore_inizio"]
    totali_attr = {"richieste": 0, "attribuiti": 0, "con_proprietario": 0, "saltati": 0}
    avvisati: set[str] = set()
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    massimo_globale = min(args.dimensione_max, _MAX_DEFAULT) if args.dimensione_max else _MAX_DEFAULT

    def salva_progresso():
        prog_path.write_text(json.dumps(progresso))

    try:
        with es:
            ultimo = time.monotonic()
            for s in sorgenti:
                if s["chiave"] in completati:
                    continue
                if scadenza and time.monotonic() > scadenza:
                    rimasti += 1
                    continue
                es.conta_ingresso()
                apfs = hasattr(settore, "blocco")                       # volume APFS (immagine.SettoreApfs)
                spazio_apfs = None
                if apfs and s["chiave"] == "slack":
                    # APFS alloca a blocchi interi e Sleuth Kit non espone lo slack dei file: sorgente non disponibile
                    es.avviso("sorgente slack non disponibile su un volume APFS (nessuno slack esposto da Sleuth Kit)",
                              sorgente_id=s["sorgente_id"])
                    completati.add(s["chiave"])
                    continue
                if apfs and s["chiave"] == "non-allocato":
                    try:
                        spazio_apfs, avvisi_spazio = immagine.Immagine(immagine_path).spazio_libero_apfs(settore, part["byte_settore"])
                    except immagine.ErroreImmagine as e:
                        es.errore("spazio libero del contenitore APFS non leggibile", sorgente_id=s["sorgente_id"],
                                  dove=s["chiave"], eccezione=e)
                        completati.add(s["chiave"])
                        continue
                    for a in avvisi_spazio:
                        es.avviso(a, sorgente_id=s["sorgente_id"])
                da = progresso.get(s["chiave"], 0)
                prog = {"offset": da}
                interrotta = {"v": False}

                def ferma():
                    if scadenza and time.monotonic() > scadenza:
                        interrotta["v"] = True
                        return True
                    return False

                attribuire = args.attribuzione != "no" and s["chiave"] in attribuzione.FLUSSI
                in_attesa: list[Ritrovamento] = []

                def scarica(s=s, attribuire=attribuire, in_attesa=in_attesa, spazio_apfs=spazio_apfs):
                    """Scrive i riscontri accumulati, attribuiti al blocco e al file proprietario (un'interrogazione per gruppo)."""
                    esiti = [None] * len(in_attesa)
                    if attribuire and in_attesa and spazio_apfs is not None:
                        esiti, rep = attribuzione.attribuisci_apfs(spazio_apfs, [r.offset for r in in_attesa])
                        totali_attr["richieste"] += rep.richieste
                        totali_attr["attribuiti"] += rep.attribuiti
                    elif attribuire and in_attesa:
                        esiti, rep = attribuzione.attribuisci(immagine_path, settore, [(s["chiave"], r.offset) for r in in_attesa],
                                                              modo=args.attribuzione, massimo=max(0, args.max_attribuzioni))
                        totali_attr["richieste"] += rep.richieste
                        totali_attr["attribuiti"] += rep.attribuiti
                        totali_attr["con_proprietario"] += rep.con_proprietario
                        totali_attr["saltati"] += rep.saltati
                        for a in rep.avvisi:
                            if a not in avvisati:
                                avvisati.add(a)
                                es.avviso(f"attribuzione ({s['chiave']}): {a}", sorgente_id=s["sorgente_id"])
                    for r, e in zip(in_attesa, esiti):
                        _scrivi(es, caso, tipi, r, s["sorgente_id"], s["etichetta"], e)
                    in_attesa.clear()

                try:
                    with s["apri"]() as stream:
                        for r in scorri(stream, da=da, massimo_globale=massimo_globale, ferma=ferma, prog=prog):
                            if attribuire:
                                in_attesa.append(r)
                                if len(in_attesa) >= _GRUPPO_ATTRIBUZIONE:
                                    scarica()
                            else:
                                _scrivi(es, caso, tipi, r, s["sorgente_id"], s["etichetta"])
                            if es.n_hit % 500 == 0:
                                es.scrivi()
                            if time.monotonic() - ultimo > 30:
                                print(f"  {s['chiave']}: offset {prog['offset'] >> 20} MiB, {es.n_hit} hit", file=sys.stderr)
                                ultimo = time.monotonic()
                except casodb.ErroreCaso:
                    raise
                except Exception as e:
                    scarica()                            # i riscontri già trovati si scrivono comunque
                    es.errore(f"sorgente di carving non leggibile ({s['chiave']})", sorgente_id=s["sorgente_id"],
                              dove=s["chiave"], eccezione=e)
                    completati.add(s["chiave"])          # errore fatale sulla sorgente: non la si ritenta all'infinito
                    progresso.pop(s["chiave"], None)
                    salva_progresso()
                    fatti_path.write_text("\n".join(sorted(completati)) + "\n")
                    es.scrivi()
                    continue
                scarica()
                es.scrivi()
                if interrotta["v"]:
                    rimasti += 1
                    progresso[s["chiave"]] = prog["offset"]    # ripresa dallo stesso punto
                    salva_progresso()
                else:
                    completati.add(s["chiave"])
                    progresso.pop(s["chiave"], None)
                    salva_progresso()
                    fatti_path.write_text("\n".join(sorted(completati)) + "\n")
            es.scrivi()
            es.nota = ("carving da " + ", ".join(s["chiave"] for s in sorgenti) + f"; completo={rimasti == 0}"
                       + (f"; {rimasti} sorgenti da finire con --riprendi" if rimasti else ""))
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    riep = es.riepilogo() | {"partizione": sigla, "sorgenti": len(sorgenti), "rimasti": rimasti,
                             "completo": rimasti == 0, "attribuzione": totali_attr}
    print(json.dumps(riep, ensure_ascii=False))
    caso.chiudi()
    return codice


if __name__ == "__main__":
    sys.exit(main())
