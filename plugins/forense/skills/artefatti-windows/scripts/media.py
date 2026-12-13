# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei file multimediali (immagini, video, audio), letti IN FLUSSO dall'immagine.

    uv run media.py --caso CASO [--partizione P3] [--tutto-il-volume] [--appdata] [--minuti N] [--riprendi] [--conta]

Come lavora. Come `documenti.py` (vedi `lib/flusso.py`): sceglie in `sorgente` i file dell'ambito (di
base cartelle utente fuori da AppData, radici dei volumi, cartelle pubbliche, Cestino, cancellati
recuperabili) con estensione multimediale o, se l'estensione non dice nulla, con la firma giusta; li legge
con `icat` in memoria, ne calcola MD5, SHA-1 e SHA-256 sullo stesso flusso e ricava i metadati dalle
intestazioni. Niente file su disco, niente miniature, niente fotogrammi decodificati, niente "percentuale
di pelle". Nel database: tipo dalla firma, dimensioni in pixel, EXIF, durata, codec, hash.

Il tipo si decide dal CONTENUTO: un `.dat` che è un JPEG è "Pictures"; un `.mp4` con solo audio è "Audio".

Tipi prodotti (nomi dello strumento di riferimento): "Pictures", "Videos", "Audio".

Formati letti (solo intestazioni): JPEG (SOF, EXIF, GPS, XMP presente, JUMBF/C2PA presente), PNG (IHDR, eXIf,
tIME, testi, caBX), GIF, BMP, WebP (VP8/VP8L/VP8X, EXIF), ICO/CUR, TIFF (con EXIF), AVIF/HEIC (ispe);
MP4/MOV/M4V/M4A/3GP (moov: durata, date, dimensioni, codec, titolo, strumento, posizione), AVI (avih/strl),
Matroska/WebM (Info, Tracks), ASF/WMV/WMA (File Properties, Stream Properties), MP3 (ID3v2, intestazione
Xing/VBRI o stima da bitrate costante), WAV (fmt, data, LIST INFO), FLAC (STREAMINFO), Ogg (Vorbis/Opus,
durata dall'ultima pagina), AIFF, MIDI, AMR, FLV, MPEG-PS/TS (solo tipo).

Date. EXIF non ha fuso: "Date/Time Original - Local Time (yyyy-mm-dd)" conserva il testo originale. Se il file
dichiara lo scostamento (OffsetTimeOriginal) o se c'è il GPS (data e ora UTC del satellite, da cui lo
scostamento si deduce arrotondando a 15 minuti) il campo porta anche la conversione in UTC e "Timezone" dice
da dove viene lo scostamento; altrimenti resta solo il testo, fuori dalla timeline, e `es.hit` registra un
avviso. Non si assume mai il fuso della macchina. Le date dei contenitori video e audio (mvhd di MP4, DateUTC di
Matroska, File Properties di ASF) sono UTC per definizione.

Limiti. Nessuna decodifica dei contenuti: dimensioni e durata sono quelle dichiarate nelle intestazioni.
MP3 a bitrate variabile senza Xing/VBRI: durata stimata (marcata nell'Exif Data). HEIC/AVIF: senza EXIF.
Ogg: durata con l'ultima pagina. Differenze note rispetto allo strumento di riferimento: vedi references/documenti-media-cifrati.md.
"""
import argparse
import datetime as dt
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import flusso as fc               # noqa: E402
import tempo                      # noqa: E402
from casodb import Campo         # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
T_IMG, T_VID, T_AUD = "Pictures", "Videos", "Audio"

EST_IMMAGINI = {"jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp", "dib", "ico", "cur", "webp", "avif", "heic", "heif", "tif", "tiff"}
EST_VIDEO = {"mp4", "m4v", "mov", "avi", "mkv", "webm", "wmv", "asf", "flv", "mpg", "mpeg", "mpe", "3gp", "3g2", "ogv", "ts",
             "m2ts", "mts", "vob"}
EST_AUDIO = {"wav", "mp3", "wma", "m4a", "aac", "flac", "ogg", "oga", "opus", "aif", "aiff", "amr", "mid", "midi", "mka"}

_FS = [Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
       Campo("Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
       Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False)]
_HASH = [Campo("MD5 Hash", "testo", ruolo="hash"), Campo("SHA1 Hash", "testo", ruolo="hash"),
         Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro")]
_NOSTRI = [Campo("Percorso", "testo", ruolo="percorso", in_impronta=False, descrizione="percorso sul volume (campo nostro)"),
           Campo("Tipo rilevato", "testo", descrizione="formato dalla firma del contenuto (campo nostro)"),
           Campo("Manifest C2PA", "intero", descrizione="1 = presente un manifest di provenienza C2PA/JUMBF; non se ne verifica la firma (campo nostro)")]
_ESTRAZIONE = Campo("Exif Extraction Status", "testo",
                    descrizione="Complete = intestazioni lette; Partial = lette in parte; Skipped = solo tipo e hash")

CAMPI_IMG = (
    [Campo("File Name", "testo", ruolo="nome_file"), Campo("File Extension", "testo")]
    + [Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
       Campo("Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
       Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
       Campo("Size (Bytes)", "intero", ruolo="dimensione"), Campo("Original Width", "intero"), Campo("Original Height", "intero"),
       _ESTRAZIONE,
       Campo("Date/Time Original - Local Time (yyyy-mm-dd)", "data", ruolo="data_evento",
             descrizione="data di scatto: testo originale; con scostamento dichiarato o dedotto dal GPS anche UTC"),
       Campo("Modified Date/Time - Local Time", "data", ruolo="data_modifica", descrizione="EXIF DateTime, come sopra"),
       Campo("Timezone", "testo", descrizione="scostamento dichiarato o dedotto dal GPS (campo dello strumento di riferimento, mai valorizzato lì)"),
       Campo("Software", "testo", ruolo="programma"), Campo("Make", "testo"), Campo("Model", "testo"),
       Campo("Camera Serial Number", "testo", ruolo="seriale"), Campo("Lens Model", "testo"), Campo("Lens Serial Number", "testo", ruolo="seriale"),
       Campo("Latitude", "reale", ruolo="coordinata", descrizione="gradi decimali"), Campo("GPS Latitude", "testo"), Campo("GPS Latitude Reference", "testo"),
       Campo("Longitude", "reale", ruolo="coordinata", descrizione="gradi decimali"), Campo("GPS Longitude", "testo"), Campo("GPS Longitude Reference", "testo"),
       Campo("Altitude (meters)", "reale"), Campo("Exif Data", "testo", ruolo="testo")]
    + _HASH
    + [Campo("Orientamento", "intero", descrizione="EXIF Orientation 1-8 (campo nostro)"),
       Campo("Data di digitalizzazione - Local Time", "data", ruolo="data_evento", descrizione="EXIF DateTimeDigitized (campo nostro)"),
       Campo("Data GPS - UTC (yyyy-mm-dd)", "data", ruolo="data_evento", descrizione="data e ora dal GPS, già in UTC (campo nostro)")]
    + _NOSTRI
)

CAMPI_VID = (
    [Campo("File Name", "testo", ruolo="nome_file"), Campo("File Extension", "testo")]
    + _FS + [Campo("File Size (Bytes)", "intero", ruolo="dimensione"), _ESTRAZIONE,
             Campo("Media Duration (Seconds)", "reale"), Campo("Original Width", "intero"), Campo("Original Height", "intero"),
             Campo("Exif Create" + UTC, "data", ruolo="data_creazione"), Campo("Exif Creation" + UTC, "data", ruolo="data_creazione"),
             Campo("Exif Modified" + UTC, "data", ruolo="data_modifica"),
             Campo("Timezone", "testo"), Campo("Software", "testo", ruolo="programma"), Campo("Make", "testo"), Campo("Model", "testo"),
             Campo("Latitude", "reale", ruolo="coordinata"), Campo("Longitude", "reale", ruolo="coordinata"), Campo("Altitude (meters)", "reale")]
    + _HASH
    + [Campo("Content Format", "testo", descrizione="codec video"), Campo("Container Format", "testo"),
       Campo("Exif Data", "testo", ruolo="testo"), Campo("Codec audio", "testo", descrizione="campo nostro"),
       Campo("Titolo", "testo", ruolo="titolo", descrizione="campo nostro")]
    + _NOSTRI
)

CAMPI_AUD = (
    [Campo("File Name", "testo", ruolo="nome_file"), Campo("File Extension", "testo")]
    + [Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
       Campo("Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
       Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
       Campo("File Size (Bytes)", "intero", ruolo="dimensione")]
    + _HASH
    + [_ESTRAZIONE, Campo("Media Duration (Seconds)", "reale"),
       Campo("Exif Create" + UTC, "data", ruolo="data_creazione"), Campo("Exif Modified" + UTC, "data", ruolo="data_modifica"),
       Campo("Timezone", "testo"), Campo("Software", "testo", ruolo="programma"),
       Campo("Latitude", "reale", ruolo="coordinata"), Campo("Longitude", "reale", ruolo="coordinata"), Campo("Altitude (meters)", "reale"),
       Campo("Exif Data", "testo", ruolo="testo"),
       Campo("Formato", "testo", descrizione="contenitore e codec (campo nostro)"),
       Campo("Titolo", "testo", ruolo="titolo", descrizione="campo nostro"), Campo("Artista", "testo", descrizione="campo nostro"),
       Campo("Album", "testo", descrizione="campo nostro")]
    + _NOSTRI
)


# ------------------------------------------------------------------ utilità

def _fourcc(b: bytes) -> str:
    return b.decode("latin-1")


def _txt(b: bytes) -> str:
    return b.split(b"\x00")[0].decode("utf-8", "replace").strip()


def _linee(pairs) -> str:
    return "\n".join(f"{k}: {v}" for k, v in pairs if v not in (None, "", b""))[:4000]


# ------------------------------------------------------------------ EXIF / TIFF

_TIPI_TIFF = {1: (1, "B"), 2: (1, "c"), 3: (2, "H"), 4: (4, "I"), 5: (8, "II"), 6: (1, "b"), 7: (1, "B"),
              8: (2, "h"), 9: (4, "i"), 10: (8, "ii"), 11: (4, "f"), 12: (8, "d")}


def _ifd(t: bytes, bo: str, off: int, limite: int = 512) -> dict[int, object]:
    r: dict[int, object] = {}
    if off < 8 or off + 2 > len(t):
        return r
    n = struct.unpack_from(bo + "H", t, off)[0]
    for i in range(min(n, limite)):
        p = off + 2 + 12 * i
        if p + 12 > len(t):
            break
        tag, tipo, cnt = struct.unpack_from(bo + "HHI", t, p)
        if tipo not in _TIPI_TIFF:
            continue
        dim, fmt = _TIPI_TIFF[tipo]
        tot = dim * cnt
        if tot > (1 << 16):
            continue
        o = p + 8 if tot <= 4 else struct.unpack_from(bo + "I", t, p + 8)[0]
        if o + tot > len(t):
            continue
        raw = t[o:o + tot]
        if tipo == 2:
            r[tag] = raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
        elif tipo in (1, 7):
            r[tag] = raw if cnt > 1 else raw[0]
        elif tipo in (5, 10):
            v = []
            for k in range(cnt):
                a, b = struct.unpack_from(bo + fmt, raw, 8 * k)
                v.append(a / b if b else None)
            r[tag] = v if cnt > 1 else v[0]
        else:
            v = list(struct.unpack_from(bo + fmt[0] * cnt, raw))
            r[tag] = v if cnt > 1 else v[0]
    return r


def leggi_tiff(t: bytes) -> dict[str, dict]:
    """Le tre tabelle EXIF: 'ifd0', 'exif', 'gps' (tag -> valore). Vuoto se il TIFF non è valido."""
    if len(t) < 8 or t[:2] not in (b"II", b"MM"):
        return {}
    bo = "<" if t[:2] == b"II" else ">"
    if struct.unpack_from(bo + "H", t, 2)[0] != 42:
        return {}
    ifd0 = _ifd(t, bo, struct.unpack_from(bo + "I", t, 4)[0])
    ex = _ifd(t, bo, ifd0[0x8769]) if isinstance(ifd0.get(0x8769), int) else {}
    gps = _ifd(t, bo, ifd0[0x8825]) if isinstance(ifd0.get(0x8825), int) else {}
    return {"ifd0": ifd0, "exif": ex, "gps": gps}


def _dms(v, ref) -> tuple[float | None, str | None]:
    if not isinstance(v, list) or len(v) != 3 or any(x is None for x in v):
        return None, None
    gradi = v[0] + v[1] / 60 + v[2] / 3600
    if ref in ("S", "W"):
        gradi = -gradi
    seg = "-" if gradi < 0 else ""
    d = abs(gradi)
    testo = f"{seg}{int(d)} deg {int((d - int(d)) * 60)}' {(d * 3600) % 60:.2f}\""
    return gradi, testo


def _dt_exif(testo) -> dt.datetime | None:
    if not isinstance(testo, str):
        return None
    m = re.match(r"^\s*(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})", testo)
    if not m or m.group(1) == "0000":
        return None
    try:
        return dt.datetime(*(int(x) for x in m.groups()))
    except ValueError:
        return None


def _offset_valido(s) -> str | None:
    if isinstance(s, str) and re.fullmatch(r"[+-]\d{2}:\d{2}", s.strip()):
        return s.strip()
    return None


def _istante_locale(d: dt.datetime | None, offset: str | None):
    if d is None:
        return None
    if offset:
        return tempo.locale_a_utc(d, offset)
    return tempo.locale_senza_fuso(d.isoformat(sep=" "))


def valori_exif(tiff: dict[str, dict], v: dict, righe: list) -> None:
    """Riempie `v` (campi di Pictures) dalle tabelle EXIF e aggiunge le righe di 'Exif Data'."""
    i0, ex, gps = tiff.get("ifd0", {}), tiff.get("exif", {}), tiff.get("gps", {})
    v["Make"], v["Model"], v["Software"] = i0.get(0x010F), i0.get(0x0110), i0.get(0x0131)
    v["Camera Serial Number"] = ex.get(0xA431) if isinstance(ex.get(0xA431), str) else None
    v["Lens Model"] = ex.get(0xA434) if isinstance(ex.get(0xA434), str) else None
    v["Lens Serial Number"] = ex.get(0xA435) if isinstance(ex.get(0xA435), str) else None
    if isinstance(i0.get(0x0112), int) and 1 <= i0[0x0112] <= 8:
        v["Orientamento"] = i0[0x0112]
    # GPS
    lat, lat_t = _dms(gps.get(2), gps.get(1))
    lon, lon_t = _dms(gps.get(4), gps.get(3))
    if lat is not None and lon is not None:
        v.update({"Latitude": lat, "GPS Latitude": lat_t, "GPS Latitude Reference": gps.get(1),
                  "Longitude": lon, "GPS Longitude": lon_t, "GPS Longitude Reference": gps.get(3)})
    if isinstance(gps.get(6), (int, float)):
        v["Altitude (meters)"] = -gps[6] if gps.get(5) == 1 else gps[6]
    # data e ora GPS (UTC)
    gps_utc = None
    ds, ts = gps.get(0x1D), gps.get(7)
    if isinstance(ds, str) and isinstance(ts, list) and len(ts) == 3 and None not in ts:
        try:
            gps_utc = dt.datetime.strptime(ds.strip()[:10], "%Y:%m:%d") + dt.timedelta(hours=ts[0], minutes=ts[1], seconds=ts[2])
            v["Data GPS - UTC (yyyy-mm-dd)"] = tempo.da_datetime(gps_utc.replace(tzinfo=dt.timezone.utc))
        except ValueError:
            gps_utc = None
    originale, modificata, digit = _dt_exif(ex.get(0x9003)), _dt_exif(i0.get(0x0132)), _dt_exif(ex.get(0x9004))
    off_orig = _offset_valido(ex.get(0x9011)) or _offset_valido(ex.get(0x9010))
    off_mod = _offset_valido(ex.get(0x9010))
    fonte = None
    if off_orig:
        fonte = "scostamento dichiarato (OffsetTime)"
    elif gps_utc is not None and originale is not None:
        diff = (originale - gps_utc).total_seconds()
        quarti = round(diff / 900)
        if abs(quarti) <= 56:
            minuti = quarti * 15
            off_orig = f"{'+' if minuti >= 0 else '-'}{abs(minuti) // 60:02d}:{abs(minuti) % 60:02d}"
            fonte = "dedotto dal GPS (data originale meno data GPS, arrotondato a 15 minuti)"
    v["Date/Time Original - Local Time (yyyy-mm-dd)"] = _istante_locale(originale, off_orig)
    v["Modified Date/Time - Local Time"] = _istante_locale(modificata, off_mod or off_orig)
    v["Data di digitalizzazione - Local Time"] = _istante_locale(digit, _offset_valido(ex.get(0x9012)) or off_orig)
    if off_orig:
        v["Timezone"] = f"{off_orig} ({fonte})"
    for etichetta, val in (("Make", v["Make"]), ("Model", v["Model"]), ("Software", v["Software"]),
                           ("DateTimeOriginal", ex.get(0x9003)), ("DateTime", i0.get(0x0132)), ("DateTimeDigitized", ex.get(0x9004)),
                           ("OffsetTimeOriginal", ex.get(0x9011)), ("Orientation", i0.get(0x0112)),
                           ("Artist", i0.get(0x013B)), ("Copyright", i0.get(0x8298)), ("ImageDescription", i0.get(0x010E)),
                           ("ExposureTime", ex.get(0x829A)), ("FNumber", ex.get(0x829D)), ("ISO", ex.get(0x8827)),
                           ("FocalLength", ex.get(0x920A)), ("LensMake", ex.get(0xA433)), ("OwnerName", ex.get(0xA430)),
                           ("ImageUniqueID", ex.get(0xA420)), ("GPSLatitude", v.get("GPS Latitude")), ("GPSLongitude", v.get("GPS Longitude")),
                           ("GPSAltitude", v.get("Altitude (meters)")), ("GPSDateStamp", gps.get(0x1D))):
        if val not in (None, ""):
            righe.append((etichetta, val))
    for tag, nome in ((0x9C9B, "XPTitle"), (0x9C9C, "XPComment"), (0x9C9D, "XPAuthor"), (0x9C9E, "XPKeywords"), (0x9C9F, "XPSubject")):
        b = i0.get(tag)
        if isinstance(b, (bytes, bytearray)):
            righe.append((nome, bytes(b).decode("utf-16-le", "replace").rstrip("\x00")))
    if fonte:
        righe.append(("Fuso", f"{off_orig} {fonte}"))


# ------------------------------------------------------------------ immagini

def analizza_jpeg(d: bytes, v: dict, righe: list) -> str:
    stato = "Partial"
    i = 2
    tiff = {}
    while i + 4 <= len(d):
        if d[i] != 0xFF:
            i += 1
            continue
        m = d[i + 1]
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7 or m == 0xFF:
            i += 1 if m == 0xFF else 2
            continue
        if m == 0xD9 or m == 0xDA:
            break
        lung = struct.unpack_from(">H", d, i + 2)[0]
        seg = d[i + 4:i + 2 + lung]
        if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF) and len(seg) >= 5:
            v["Original Height"], v["Original Width"] = struct.unpack_from(">HH", seg, 1)
            righe.append(("Precisione bit", seg[0]))
            stato = "Complete"
        elif m == 0xE1 and seg[:6] == b"Exif\x00\x00":
            tiff = leggi_tiff(seg[6:])
        elif m == 0xE1 and seg[:29] == b"http://ns.adobe.com/xap/1.0/\x00":
            righe.append(("XMP", "presente"))
        elif m == 0xEB and b"c2pa" in seg[:64 + 12]:
            v["Manifest C2PA"] = 1
        elif m == 0xFE and seg:
            righe.append(("Commento JPEG", seg.decode("utf-8", "replace").strip("\x00 ")[:200]))
        i += 2 + lung
    if tiff:
        valori_exif(tiff, v, righe)
        if "Original Width" not in v and isinstance(tiff["exif"].get(0xA002), int):
            v["Original Width"], v["Original Height"] = tiff["exif"].get(0xA002), tiff["exif"].get(0xA003)
    return stato


def analizza_png(d: bytes, v: dict, righe: list) -> str:
    if len(d) < 33 or d[12:16] != b"IHDR":
        return "Skipped"
    v["Original Width"], v["Original Height"] = struct.unpack_from(">II", d, 16)
    righe.append(("Profondità/tipo colore", f"{d[24]} bit, tipo {d[25]}"))
    i = 8
    while i + 12 <= len(d):
        n, t = struct.unpack_from(">I4s", d, i)
        corpo = d[i + 8:i + 8 + n]
        if t == b"eXIf":
            valori_exif(leggi_tiff(corpo), v, righe)
        elif t == b"tIME" and len(corpo) == 7:
            a, me, g, h, mi, s = struct.unpack(">HBBBBB", corpo)
            righe.append(("tIME (UTC)", f"{a:04d}-{me:02d}-{g:02d} {h:02d}:{mi:02d}:{s:02d}"))
        elif t == b"tEXt" and b"\x00" in corpo:
            k, _, val = corpo.partition(b"\x00")
            k = k.decode("latin-1")
            if k in ("Software", "Author", "Title", "Creation Time", "Source", "Comment", "Description"):
                righe.append((k, val.decode("latin-1")[:200]))
                if k == "Software":
                    v["Software"] = val.decode("latin-1")[:200]
        elif t == b"caBX":
            v["Manifest C2PA"] = 1
        elif t == b"IDAT" and n > 1 << 18:
            pass
        elif t == b"IEND":
            break
        i += 12 + n
    return "Complete"


def analizza_gif(d: bytes, v: dict, righe: list) -> str:
    if len(d) < 10:
        return "Skipped"
    v["Original Width"], v["Original Height"] = struct.unpack_from("<HH", d, 6)
    righe.append(("Versione GIF", d[:6].decode("ascii", "replace")))
    return "Complete"


def analizza_bmp(d: bytes, v: dict, righe: list) -> str:
    if len(d) < 26:
        return "Skipped"
    dib = struct.unpack_from("<I", d, 14)[0]
    if dib == 12:
        v["Original Width"], v["Original Height"] = struct.unpack_from("<HH", d, 18)
    else:
        w, h = struct.unpack_from("<ii", d, 18)
        v["Original Width"], v["Original Height"] = w, abs(h)
    return "Complete"


def analizza_webp(d: bytes, v: dict, righe: list) -> str:
    i = 12
    while i + 8 <= len(d):
        t, n = struct.unpack_from("<4sI", d, i)
        c = d[i + 8:i + 8 + n]
        if t == b"VP8X" and len(c) >= 10:
            v["Original Width"] = int.from_bytes(c[4:7], "little") + 1
            v["Original Height"] = int.from_bytes(c[7:10], "little") + 1
        elif t == b"VP8 " and len(c) >= 10 and c[3:6] == b"\x9d\x01\x2a":
            v.setdefault("Original Width", struct.unpack_from("<H", c, 6)[0] & 0x3FFF)
            v.setdefault("Original Height", struct.unpack_from("<H", c, 8)[0] & 0x3FFF)
        elif t == b"VP8L" and len(c) >= 5 and c[0] == 0x2F:
            b = int.from_bytes(c[1:5], "little")
            v.setdefault("Original Width", (b & 0x3FFF) + 1)
            v.setdefault("Original Height", ((b >> 14) & 0x3FFF) + 1)
        elif t == b"EXIF":
            valori_exif(leggi_tiff(c[6:] if c[:6] == b"Exif\x00\x00" else c), v, righe)
        elif t == b"XMP ":
            righe.append(("XMP", "presente"))
        elif t == b"C2PA":
            v["Manifest C2PA"] = 1
        i += 8 + n + (n & 1)
    return "Complete" if "Original Width" in v else "Partial"


def analizza_ico(d: bytes, v: dict, righe: list) -> str:
    """Prende la risoluzione maggiore tra le immagini dell'icona.

    La dimensione dichiarata nella directory (un byte per lato, 0 = 256) a volte è sbagliata
    (per esempio 13x13 davanti a un PNG di 256x256): quando l'immagine incorporata è un PNG o un
    DIB se ne legge la dimensione vera dall'intestazione, come fa lo strumento di riferimento. L'altezza di un DIB in
    un'icona vale il doppio (maschera XOR + maschera AND), quindi va dimezzata.
    """
    n = struct.unpack_from("<H", d, 4)[0]
    mx = 0
    for k in range(min(n, 64)):
        o = 6 + 16 * k
        if o + 16 > len(d):
            break
        w, h = d[o] or 256, d[o + 1] or 256
        off = struct.unpack_from("<I", d, o + 12)[0]
        emb = d[off:off + 32]
        rw = rh = None
        if emb[:8] == b"\x89PNG\r\n\x1a\n" and len(emb) >= 24:
            rw, rh = struct.unpack_from(">II", emb, 16)
        elif len(emb) >= 12 and struct.unpack_from("<I", emb, 0)[0] in (40, 52, 56, 108, 124):
            bw, bh = struct.unpack_from("<ii", emb, 4)
            rw, rh = bw, abs(bh) // 2
        if rw and 0 < rw <= 1 << 16 and 0 < rh <= 1 << 16:
            w, h = rw, rh
        if w * h > mx:
            mx, v["Original Width"], v["Original Height"] = w * h, w, h
    righe.append(("Immagini nell'icona", n))
    return "Complete" if mx else "Partial"


def analizza_tiff(d: bytes, v: dict, righe: list) -> str:
    t = leggi_tiff(d)
    if not t:
        return "Skipped"
    i0 = t["ifd0"]
    if isinstance(i0.get(256), int):
        v["Original Width"], v["Original Height"] = i0.get(256), i0.get(257)
    valori_exif(t, v, righe)
    return "Complete"


def analizza_isobmff_immagine(d: bytes, v: dict, righe: list) -> str:
    """AVIF/HEIC: la dimensione maggiore tra i box 'ispe'. Nessun EXIF (sta in un item, non letto)."""
    mx = 0
    for m in re.finditer(b"ispe", d[:1 << 20]):
        if m.start() + 16 <= len(d):
            w, h = struct.unpack_from(">II", d, m.start() + 8)
            if 0 < w <= 1 << 20 and 0 < h <= 1 << 20 and w * h > mx:
                mx, v["Original Width"], v["Original Height"] = w * h, w, h
    righe.append(("Marca", d[8:12].decode("latin-1")))
    righe.append(("EXIF", "non letto (formato HEIF)"))
    return "Partial" if mx else "Skipped"


# ------------------------------------------------------------------ ISO BMFF (MP4, MOV, M4A, 3GP)

_CONTENITORI = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"edts", b"dinf", b"ilst"}
_EPOCA_1904 = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)


def _t1904(s: int):
    if not s:
        return None
    try:
        return tempo.da_datetime(_EPOCA_1904 + dt.timedelta(seconds=s))
    except OverflowError:
        return None


def analizza_moov(corpo: bytes) -> dict:
    """Metadati da un atomo moov: durata, date, tracce (tipo, codec, dimensioni), tag iTunes, posizione."""
    info: dict = {"tracce": [], "tag": {}}

    def visita(b: bytes, traccia: dict | None, profondita: int) -> None:
        i = 0
        while i + 8 <= len(b) and profondita < 8:
            size, tipo = struct.unpack_from(">I4s", b, i)
            h = 8
            if size == 1 and i + 16 <= len(b):
                size, h = struct.unpack_from(">Q", b, i + 8)[0], 16
            elif size == 0:
                size = len(b) - i
            if size < h or i + size > len(b):
                size = len(b) - i
                if size < h:
                    break
            c = b[i + h:i + size]
            if tipo == b"mvhd" and len(c) >= 20:
                if c[0] == 1 and len(c) >= 32:
                    cr, mo, ts, du = struct.unpack_from(">QQIQ", c, 4)
                else:
                    cr, mo, ts, du = struct.unpack_from(">IIII", c, 4)
                info.update({"creazione": _t1904(cr), "modifica": _t1904(mo), "scala": ts, "durata": du / ts if ts else None})
            elif tipo == b"trak":
                t = {"tipo": None, "codec": None, "w": None, "h": None, "scala": None, "durata": None}
                info["tracce"].append(t)
                visita(c, t, profondita + 1)
            elif tipo == b"tkhd" and traccia is not None and len(c) >= 84:
                off = 76 if c[0] == 0 else 88
                w, hh = struct.unpack_from(">II", c, off)
                traccia["w"], traccia["h"] = w / 65536, hh / 65536
            elif tipo == b"mdhd" and traccia is not None and len(c) >= 20:
                if c[0] == 1 and len(c) >= 32:
                    ts, du = struct.unpack_from(">IQ", c, 20)
                else:
                    ts, du = struct.unpack_from(">II", c, 12)
                traccia["scala"], traccia["durata"] = ts, (du / ts if ts else None)
            elif tipo == b"hdlr" and traccia is not None and len(c) >= 12:
                traccia["tipo"] = c[8:12].decode("latin-1")
            elif tipo == b"stsd" and traccia is not None and len(c) >= 16:
                traccia["codec"] = c[12:16].decode("latin-1")
                if traccia["codec"] in ("avc1", "hvc1", "hev1", "mp4v", "av01", "vp09", "vp08", "jpeg", "mjpa") and len(c) >= 44:
                    w, hh = struct.unpack_from(">HH", c, 40)
                    if w and hh and not traccia["w"]:
                        traccia["w"], traccia["h"] = w, hh
                if traccia["codec"] == "mp4a" and len(c) >= 44:
                    traccia["canali"] = struct.unpack_from(">H", c, 32)[0]
                    traccia["freq"] = struct.unpack_from(">I", c, 40)[0] >> 16
            elif tipo == b"meta":
                visita(c[4:] if len(c) >= 4 else b"", traccia, profondita + 1)
            elif tipo in _CONTENITORI:
                visita(c, traccia, profondita + 1)
            elif tipo == b"data" and len(c) >= 8 and traccia is None:
                pass
            elif tipo[:1] == b"\xa9" and traccia is None:
                if tipo == b"\xa9xyz":
                    info["xyz"] = c[4:].decode("ascii", "ignore").strip("\x00/ ")
                else:
                    sub = re.search(rb"data.{8}(.*)", c, re.S)
                    if sub:
                        info["tag"][tipo[1:].decode("latin-1")] = sub.group(1).decode("utf-8", "replace").strip()[:200]
            i += size

    visita(corpo, None, 0)
    return info


def analizza_mp4(fin, dim: int, v: dict, righe: list) -> tuple[str, dict]:
    """Restituisce (stato, informazioni) di un file ISO BMFF cercando il moov in avanti nel flusso."""
    marca = fin.get(0, 16)[8:12].decode("latin-1")
    off, moov = 0, None
    while off + 8 <= dim:
        h = fin.get(off, 16)
        if len(h) < 8:
            break
        size, tipo = struct.unpack_from(">I4s", h)
        hh = 8
        if size == 1 and len(h) >= 16:
            size, hh = struct.unpack_from(">Q", h, 8)[0], 16
        elif size == 0:
            size = dim - off
        if size < hh:
            break
        if tipo == b"moov" and size - hh <= 64 << 20:
            moov = fin.get(off + hh, size - hh)
            break
        if tipo == b"uuid" and h[8:24] == bytes.fromhex("d8fec3d61b0e483c92975828877ec481"):
            v["Manifest C2PA"] = 1
        off += size
    if moov is None:
        return "Partial", {"marca": marca, "tracce": [], "tag": {}}
    info = analizza_moov(moov)
    info["marca"] = marca
    return "Complete", info


# ------------------------------------------------------------------ video: AVI, Matroska, ASF

def analizza_avi(d: bytes) -> dict:
    info: dict = {"contenitore": "AVI", "tracce": []}

    def cammina(b: bytes, i: int, fine: int, prof: int) -> None:
        while i + 8 <= fine and prof < 6:
            t, n = struct.unpack_from("<4sI", b, i)
            c = b[i + 8:i + 8 + n]
            if t == b"LIST" and len(c) >= 4:
                if c[:4] in (b"hdrl", b"strl", b"INFO"):
                    cammina(b, i + 12, min(fine, i + 8 + n), prof + 1)
            elif t == b"avih" and len(c) >= 40:
                usec, _, _, _, frames = struct.unpack_from("<5I", c, 0)
                w, h = struct.unpack_from("<II", c, 32)
                info.update({"w": w, "h": h, "durata": frames * usec / 1e6 if usec and frames else None})
            elif t == b"strh" and len(c) >= 8:
                info["tracce"].append({"tipo": c[:4].decode("latin-1"), "codec": c[4:8].decode("latin-1").strip("\x00 ")})
            elif t == b"strf" and info["tracce"] and len(c) >= 20:
                tr = info["tracce"][-1]
                if tr["tipo"] == "vids":
                    comp = c[16:20].decode("latin-1").strip("\x00 ")
                    if comp:
                        tr["codec"] = comp
                elif tr["tipo"] == "auds":
                    tr["codec"] = f"0x{struct.unpack_from('<H', c, 0)[0]:04x}"
            elif t in (b"ISFT", b"ICRD", b"INAM", b"IART", b"ICMT"):
                info.setdefault("tag", {})[t.decode()] = _txt(c)
            i += 8 + n + (n & 1)
    cammina(d, 12, len(d), 0)
    return info


def _vint(b: bytes, i: int, mantieni_marcatore: bool = False):
    """Intero a lunghezza variabile EBML: (valore, nuovo indice) o (None, i)."""
    if i >= len(b):
        return None, i
    primo = b[i]
    lung = 1
    mask = 0x80
    while lung <= 8 and not primo & mask:
        mask >>= 1
        lung += 1
    if lung > 8 or i + lung > len(b):
        return None, i
    val = primo if mantieni_marcatore else primo & (mask - 1)
    for k in range(1, lung):
        val = (val << 8) | b[i + k]
    if not mantieni_marcatore and val == (1 << (7 * lung)) - 1:
        val = -1                                        # dimensione sconosciuta
    return val, i + lung


def analizza_mkv(d: bytes) -> dict:
    info: dict = {"contenitore": "Matroska", "tracce": [], "scala": 1_000_000}
    GENITORI = {0x1A45DFA3, 0x18538067, 0x1549A966, 0x1654AE6B, 0xAE, 0xE0, 0xE1}

    def cammina(i: int, fine: int, traccia: dict | None, prof: int) -> None:
        while i < fine and prof < 8:
            id_, j = _vint(d, i, True)
            n, k = _vint(d, j)
            if id_ is None or n is None:
                return
            fine_el = fine if n < 0 else min(fine, k + n)
            if id_ == 0x1F43B675:                        # Cluster: l'intestazione è finita
                return
            c = d[k:fine_el]
            if id_ in GENITORI:
                t = traccia
                if id_ == 0xAE:
                    t = {"tipo": None, "codec": None, "w": None, "h": None}
                    info["tracce"].append(t)
                cammina(k, fine_el, t, prof + 1)
                if n < 0:
                    return                                  # dimensione sconosciuta (Segment in streaming): niente doppia lettura
            elif id_ == 0x4282:
                info["contenitore"] = "WebM" if c.startswith(b"webm") else "Matroska"
            elif id_ == 0x2AD7B1 and c:
                info["scala"] = int.from_bytes(c, "big")
            elif id_ == 0x4489 and len(c) in (4, 8):
                info["durata_t"] = struct.unpack(">f" if len(c) == 4 else ">d", c)[0]
            elif id_ == 0x4D80:
                info["muxing"] = _txt(c)
            elif id_ == 0x5741:
                info["scrittura"] = _txt(c)
            elif id_ == 0x4461 and c:
                ns = int.from_bytes(c, "big", signed=True)
                info["data"] = tempo.da_datetime(dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=ns // 1000))
            elif id_ == 0x7BA9:
                info["titolo"] = _txt(c)
            elif traccia is not None:
                if id_ == 0x83 and c:
                    traccia["tipo"] = {1: "vide", 2: "soun", 17: "sub"}.get(c[0], str(c[0]))
                elif id_ == 0x86:
                    traccia["codec"] = _txt(c)
                elif id_ == 0xB0:
                    traccia["w"] = int.from_bytes(c, "big")
                elif id_ == 0xBA:
                    traccia["h"] = int.from_bytes(c, "big")
            i = fine_el if n >= 0 else k
    cammina(0, len(d), None, 0)
    if info.get("durata_t"):
        info["durata"] = info["durata_t"] * info["scala"] / 1e9
    return info


_G_ASF = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")
_G_FILEPROP = bytes.fromhex("a1dcab8c47a9cf118ee400c00c205365")
_G_STREAM = bytes.fromhex("9107dcb7b7a9cf118ee600c00c205365")
_G_VIDEO = bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b")
_G_AUDIO = bytes.fromhex("409e69f84d5bcf11a8fd00805f5c442b")
_G_CONTENT = bytes.fromhex("3326b2758e66cf11a6d900aa0062ce6c")


def analizza_asf(d: bytes) -> dict:
    info: dict = {"contenitore": "ASF", "tracce": []}
    i = 30
    fine = min(len(d), struct.unpack_from("<Q", d, 16)[0])
    while i + 24 <= fine:
        g, n = d[i:i + 16], struct.unpack_from("<Q", d, i + 16)[0]
        if n < 24:
            break
        c = d[i + 24:i + n]
        if g == _G_FILEPROP and len(c) >= 80:
            cr, play, _send, preroll = struct.unpack_from("<QQQQ", c, 24)[0], struct.unpack_from("<Q", c, 40)[0], 0, struct.unpack_from("<Q", c, 56)[0]
            info["creazione"] = tempo.da_filetime(struct.unpack_from("<Q", c, 24)[0])
            info["durata"] = max(0.0, play / 1e7 - preroll / 1000)
        elif g == _G_STREAM and len(c) >= 54:
            tipo = c[:16]
            t = {"tipo": "vide" if tipo == _G_VIDEO else "soun" if tipo == _G_AUDIO else "altro", "codec": None, "w": None, "h": None}
            if tipo == _G_VIDEO and len(c) >= 54 + 11 + 20:
                t["w"], t["h"] = struct.unpack_from("<II", c, 54)
                t["codec"] = c[54 + 11 + 16:54 + 11 + 20].decode("latin-1").strip("\x00 ")
            elif tipo == _G_AUDIO and len(c) >= 56:
                t["codec"] = f"0x{struct.unpack_from('<H', c, 54)[0]:04x}"
            info["tracce"].append(t)
        elif g == _G_CONTENT and len(c) >= 10:
            ln = struct.unpack_from("<5H", c, 0)
            o = 10
            for nome, l in zip(("titolo", "autore", "copyright", "descrizione", "valutazione"), ln):
                if l:
                    info.setdefault("tag", {})[nome] = c[o:o + l].decode("utf-16-le", "replace").strip("\x00")
                o += l
        i += n
    return info


# ------------------------------------------------------------------ audio: MP3, WAV, FLAC, Ogg

_BR_MPEG1_L3 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
_BR_MPEG2_L3 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]
_BR_MPEG1_L2 = [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384]
_BR_MPEG1_L1 = [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448]
_SR = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000]}


def _syncsafe(b: bytes) -> int:
    return (b[0] << 21) | (b[1] << 14) | (b[2] << 7) | b[3]


def _id3_testo(c: bytes) -> str:
    if not c:
        return ""
    cod = c[0]
    r = c[1:]
    if cod == 0:
        return r.split(b"\x00")[0].decode("latin-1")
    if cod == 1:
        return r.decode("utf-16", "replace").strip("\x00")
    if cod == 2:
        return r.decode("utf-16-be", "replace").strip("\x00")
    return r.split(b"\x00")[0].decode("utf-8", "replace")


def analizza_mp3(fin, dim: int) -> dict:
    info: dict = {"contenitore": "MP3", "tag": {}}
    inizio = 0
    h = fin.get(0, 10)
    if h[:3] == b"ID3" and len(h) == 10:
        tot = _syncsafe(h[6:10])
        ver = h[3]
        inizio = 10 + tot
        corpo = fin.get(10, min(tot, 1 << 20))
        i = 0
        while i + 10 <= len(corpo):
            fid = corpo[i:i + 4]
            if not fid.strip(b"\x00"):
                break
            n = _syncsafe(corpo[i + 4:i + 8]) if ver == 4 else struct.unpack_from(">I", corpo, i + 4)[0]
            if n <= 0 or i + 10 + n > len(corpo):
                break
            if fid in (b"TIT2", b"TPE1", b"TALB", b"TDRC", b"TYER", b"TENC", b"TSSE", b"TCON", b"COMM"):
                info["tag"][fid.decode()] = _id3_testo(corpo[i + 10:i + 10 + n])[:200]
            i += 10 + n
        info["tag_id3"] = f"ID3v2.{ver}"
    blocco = fin.get(inizio, 8192)
    fine_dati = dim
    coda = fin.get(max(0, dim - 128), 128) if dim > 128 else b""
    if coda[:3] == b"TAG":
        fine_dati -= 128
        info["tag"].setdefault("TIT2", coda[3:33].split(b"\x00")[0].decode("latin-1"))
    j = next((k for k in range(len(blocco) - 4) if blocco[k] == 0xFF and (blocco[k + 1] & 0xE0) == 0xE0 and (blocco[k + 1] >> 3) & 3 != 1
              and (blocco[k + 1] >> 1) & 3 != 0 and (blocco[k + 2] >> 4) != 15 and (blocco[k + 2] >> 2) & 3 != 3), None)
    if j is None:
        return info | {"stato": "Partial"}
    b1, b2, b3 = blocco[j + 1], blocco[j + 2], blocco[j + 3]
    ver = (b1 >> 3) & 3                      # 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5
    layer = 4 - ((b1 >> 1) & 3)
    br_idx, sr_idx = b2 >> 4, (b2 >> 2) & 3
    tabella = (_BR_MPEG1_L3 if layer == 3 else _BR_MPEG1_L2 if layer == 2 else _BR_MPEG1_L1) if ver == 3 else _BR_MPEG2_L3
    bitrate = tabella[br_idx] * 1000 if br_idx < len(tabella) else 0
    sr = _SR[ver][sr_idx]
    canali = 1 if (b3 >> 6) == 3 else 2
    campioni = 384 if layer == 1 else 1152 if (layer == 2 or ver == 3) else 576
    info.update({"codec": f"MPEG-{'1' if ver == 3 else '2' if ver == 2 else '2.5'} Layer {layer}", "freq": sr, "canali": canali})
    xing = blocco[j + 4:j + 4 + 40]
    pos_x = j + 4 + (32 if ver == 3 and canali == 2 else 17 if ver == 3 else 17 if canali == 2 else 9)
    tag_x = blocco[pos_x:pos_x + 12]
    frames = None
    if tag_x[:4] in (b"Xing", b"Info") and tag_x[7] & 1:
        frames = struct.unpack_from(">I", tag_x, 8)[0]
    else:
        vb = blocco[j + 4 + 32:j + 4 + 32 + 18]
        if vb[:4] == b"VBRI":
            frames = struct.unpack_from(">I", vb, 14)[0]
    if frames:
        info["durata"] = frames * campioni / sr
        info["bitrate"] = "variabile (Xing/VBRI)" if tag_x[:4] != b"Info" else "costante"
    elif bitrate:
        info["durata"] = (fine_dati - inizio) * 8 / bitrate
        info["stima"] = f"durata stimata da bitrate costante {bitrate // 1000} kbit/s"
    del xing
    return info


def analizza_wav(fin, dim: int) -> dict:
    info: dict = {"contenitore": "WAV", "tag": {}}
    off = 12
    n_chunk = 0
    dati_n = None
    while off + 8 <= dim and n_chunk < 400:
        h = fin.get(off, 8)
        if len(h) < 8:
            break
        cid, n = struct.unpack("<4sI", h)
        if cid == b"fmt ":
            c = fin.get(off + 8, min(n, 40))
            if len(c) >= 16:
                tag, canali, freq, byterate, _blk, bit = struct.unpack_from("<HHIIHH", c, 0)
                info.update({"codec": {1: "PCM", 3: "PCM float", 6: "A-law", 7: "mu-law", 0x11: "IMA ADPCM", 0x55: "MP3", 0xFFFE: "estensibile"}.get(tag, f"0x{tag:04x}"),
                             "canali": canali, "freq": freq, "bit": bit, "byterate": byterate})
        elif cid == b"data":
            dati_n = min(n, max(0, dim - off - 8))
        elif cid == b"LIST":
            c = fin.get(off + 8, min(n, 1 << 16))
            if c[:4] == b"INFO":
                j = 4
                while j + 8 <= len(c):
                    sid, sn = struct.unpack_from("<4sI", c, j)
                    info["tag"][sid.decode("latin-1")] = _txt(c[j + 8:j + 8 + sn])
                    j += 8 + sn + (sn & 1)
        off += 8 + n + (n & 1)
        n_chunk += 1
    if dati_n is not None and info.get("byterate"):
        info["durata"] = dati_n / info["byterate"]
    return info


def analizza_flac(d: bytes) -> dict:
    info: dict = {"contenitore": "FLAC", "tag": {}, "codec": "FLAC"}
    if len(d) >= 38 and d[0] & 0x7F == 0:                  # blocco STREAMINFO: 4 byte di intestazione + 34
        s = d[4:38]
        freq = (s[10] << 12) | (s[11] << 4) | (s[12] >> 4)
        totale = ((s[13] & 0x0F) << 32) | struct.unpack_from(">I", s, 14)[0]
        info.update({"freq": freq, "canali": ((s[12] >> 1) & 7) + 1, "durata": totale / freq if freq and totale else None})
    return info


def analizza_ogg(fin, dim: int) -> dict:
    d = fin.get(0, 4096)
    info: dict = {"contenitore": "Ogg", "tag": {}}
    rate = None
    if b"\x01vorbis" in d[:64]:
        k = d.index(b"\x01vorbis")
        info.update({"codec": "Vorbis", "canali": d[k + 11], "freq": struct.unpack_from("<I", d, k + 12)[0]})
        rate = info["freq"]
    elif b"OpusHead" in d[:64]:
        k = d.index(b"OpusHead")
        info.update({"codec": "Opus", "canali": d[k + 9], "freq": 48000})
        rate = 48000
    elif b"\x80theora" in d[:64]:
        info.update({"codec": "Theora", "tipo_video": True})
    if rate:
        coda = fin.get(max(0, dim - 65536), min(dim, 65536))
        k = coda.rfind(b"OggS")
        if k >= 0 and k + 14 <= len(coda):
            gran = struct.unpack_from("<q", coda, k + 6)[0]
            if gran > 0:
                info["durata"] = gran / rate
    return info


# ------------------------------------------------------------------ firma -> classe

def riconosci(testa: bytes, est: str | None, dim: int) -> tuple[str | None, str | None]:
    """(classe, formato): classe in {'img','vid','aud'}, formato come nome breve; (None, None) se non è multimediale."""
    t = testa
    if t[:3] == b"\xff\xd8\xff":
        return "img", "JPEG"
    if t[:8] == b"\x89PNG\r\n\x1a\n":
        return "img", "PNG"
    if t[:6] in (b"GIF87a", b"GIF89a"):
        return "img", "GIF"
    if t[:2] == b"BM" and len(t) >= 18 and t[6:10] == b"\x00\x00\x00\x00" and struct.unpack_from("<I", t, 14)[0] in (12, 40, 52, 56, 64, 108, 124):
        return "img", "BMP"
    if t[:4] == b"RIFF" and t[8:12] == b"WEBP":
        return "img", "WebP"
    if t[:4] == b"RIFF" and t[8:12] == b"WAVE":
        return "aud", "WAV"
    if t[:4] == b"RIFF" and t[8:12] == b"AVI ":
        return "vid", "AVI"
    if t[:4] in (b"II*\x00", b"MM\x00*"):
        return "img", "TIFF"
    if t[:4] == b"\x00\x00\x01\x00" and len(t) >= 6 and 1 <= struct.unpack_from("<H", t, 4)[0] <= 256 and (est in ("ico", "cur") or len(t) >= 22 and t[9] == 0):
        return "img", "ICO"
    if t[4:8] == b"ftyp":
        marca = t[8:12]
        if marca in (b"avif", b"avis", b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim", b"heis"):
            return "img", "AVIF" if marca[:3] == b"avi" else "HEIC"
        if marca in (b"M4A ", b"M4B ", b"M4P "):
            return "aud", "M4A"
        return "vid", "MOV" if marca == b"qt  " else "MP4"
    if t[:4] == b"\x1aE\xdf\xa3":
        return ("aud", "Matroska audio") if est == "mka" else ("vid", "Matroska")
    if t[:16] == _G_ASF:
        return ("aud", "ASF") if est in ("wma",) else ("vid", "ASF")
    if t[:4] == b"fLaC":
        return "aud", "FLAC"
    if t[:4] == b"OggS":
        return ("vid", "Ogg") if est == "ogv" else ("aud", "Ogg")
    if t[:4] == b"FORM" and t[8:12] in (b"AIFF", b"AIFC"):
        return "aud", "AIFF"
    if t[:4] == b"MThd":
        return "aud", "MIDI"
    if t[:6] == b"#!AMR\n" or t[:9] == b"#!AMR-WB\n":
        return "aud", "AMR"
    if t[:4] == b"FLV\x01":
        return "vid", "FLV"
    if t[:4] in (b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3"):
        return "vid", "MPEG"
    if t[:3] == b"ID3":
        return "aud", "MP3"
    if len(t) >= 4 and t[0] == 0xFF and (t[1] & 0xE0) == 0xE0 and (t[1] >> 1) & 3 != 0 and (t[2] >> 4) != 15 and est in ("mp3", "mp2", "mpa", None):
        return "aud", "MP3"
    if est in ("aac",) and len(t) >= 2 and t[0] == 0xFF and (t[1] & 0xF6) == 0xF0:
        return "aud", "AAC"
    if est in ("ts", "mts", "m2ts") and len(t) >= 5 and (t[0] == 0x47 or t[4] == 0x47):
        return "vid", "MPEG-TS"
    return None, None


# ------------------------------------------------------------------ lavoro sul singolo file

def aggiungi_argomenti(ap):
    g = ap.add_argument_group("media")
    g.add_argument("--per-firma", action=argparse.BooleanOptionalAction, default=None,
                   help="riconosce anche i media con estensione non indicativa (predefinito: sì, tranne con --tutto-il-volume)")


def accetta_fabbrica(args):
    per_firma = (not args.tutto_il_volume) if args.per_firma is None else args.per_firma
    tutte = EST_IMMAGINI | EST_VIDEO | EST_AUDIO

    def accetta(r: dict) -> bool:
        e = r["estensione"]
        return e in tutte or (per_firma and fc.estensione_ambigua(e) and (r["dimensione"] or 0) >= 12)
    return accetta


def _codec_leggibile(c: str | None) -> str | None:
    if not c:
        return None
    return {"avc1": "H.264 (avc1)", "hvc1": "H.265 (hvc1)", "hev1": "H.265 (hev1)", "mp4v": "MPEG-4 Visual (mp4v)", "av01": "AV1",
            "vp09": "VP9", "vp08": "VP8", "mp4a": "AAC (mp4a)", "V_MPEG4/ISO/AVC": "H.264", "V_VP9": "VP9", "V_VP8": "VP8",
            "V_AV1": "AV1", "A_AAC": "AAC", "A_OPUS": "Opus", "A_VORBIS": "Vorbis"}.get(c, c)


def lavora(riga: dict, f: "fc.Lettore", args) -> dict | None:
    dim = riga["dimensione"]
    fin = fc.Finestra(f, 1 << 20)
    testa = fin.buf
    est = riga["estensione"]
    classe, formato = riconosci(testa[:64], est, dim)
    if classe is None:
        if est in (EST_IMMAGINI | EST_VIDEO | EST_AUDIO) and est not in ("ts", "mts", "m2ts"):
            return {"_messaggio": f"estensione .{est} ma contenuto non riconosciuto come multimediale "
                                  f"(tipo dalla firma: {fc.immagine.tipo_da_firma(testa[:64])})"}
        return None
    v: dict = {}
    righe: list = []
    stato = "Skipped"
    info: dict = {}
    try:
        if formato == "JPEG":
            stato = analizza_jpeg(testa, v, righe)
        elif formato == "PNG":
            stato = analizza_png(testa, v, righe)
        elif formato == "GIF":
            stato = analizza_gif(testa, v, righe)
        elif formato == "BMP":
            stato = analizza_bmp(testa, v, righe)
        elif formato == "WebP":
            stato = analizza_webp(testa, v, righe)
        elif formato == "ICO":
            stato = analizza_ico(testa, v, righe)
        elif formato == "TIFF":
            stato = analizza_tiff(testa, v, righe)
        elif formato in ("AVIF", "HEIC"):
            stato = analizza_isobmff_immagine(testa, v, righe)
        elif formato in ("MP4", "MOV", "M4A"):
            stato, info = analizza_mp4(fin, dim, v, righe)
            info["contenitore"] = {"MP4": "MP4", "MOV": "QuickTime", "M4A": "MPEG-4 Audio"}[formato] + (f" ({info['marca'].strip()})" if info.get("marca") else "")
        elif formato == "AVI":
            info, stato = analizza_avi(testa), "Complete"
        elif formato.startswith("Matroska"):
            info, stato = analizza_mkv(testa), "Complete"
        elif formato == "ASF":
            info, stato = analizza_asf(testa), "Complete"
            if classe == "vid" and not any(t["tipo"] == "vide" for t in info["tracce"]):
                classe = "aud"
        elif formato == "MP3":
            info = analizza_mp3(fin, dim)
            stato = info.pop("stato", "Complete" if info.get("durata") or info.get("tag") else "Partial")
        elif formato == "WAV":
            info, stato = analizza_wav(fin, dim), "Complete"
        elif formato == "FLAC":
            info, stato = analizza_flac(testa[4:]), "Complete"
        elif formato == "Ogg":
            info, stato = analizza_ogg(fin, dim), "Complete"
            if info.get("tipo_video"):
                classe = "vid"
    except (struct.error, IndexError, ValueError, KeyError, OverflowError) as e:
        stato = "Partial"
        righe.append(("Avviso lettura", f"struttura non valida: {type(e).__name__}"))
    if classe == "vid" and info.get("tracce") and not any(t.get("tipo") in ("vide", "vids") for t in info["tracce"]) \
            and any(t.get("tipo") in ("soun", "auds") for t in info["tracce"]):
        classe = "aud"                                      # un contenitore video con sole tracce audio è audio
    if b"c2pa" in testa[:1 << 20] and b"jumb" in testa[:1 << 20]:
        v["Manifest C2PA"] = 1
    v["_classe"], v["_formato"], v["_stato"], v["_info"], v["_righe"] = classe, formato, stato, info, righe
    return v


def _tracce(info: dict):
    video = next((t for t in info.get("tracce", []) if t.get("tipo") in ("vide", "vids")), None)
    audio = next((t for t in info.get("tracce", []) if t.get("tipo") in ("soun", "auds")), None)
    return video, audio


def scrivi(es, caso, tipi, riga, sid, v, imp):
    if "_messaggio" in v:
        es.avviso(v["_messaggio"], sorgente_id=sid, dove=riga["percorso"])
        return
    classe, formato, stato, info, righe = (v.pop(k) for k in ("_classe", "_formato", "_stato", "_info", "_righe"))
    d = lambda c: fc.data_fs(riga, c)       # noqa: E731
    est = ("." + riga["estensione"]) if riga["estensione"] else None
    base = {"File Name": riga["nome"], "File Extension": est, "Percorso": riga["percorso"], "Tipo rilevato": formato,
            "MD5 Hash": imp.md5, "SHA1 Hash": imp.sha1, "SHA-256 Hash": imp.sha256, "Exif Extraction Status": stato}
    if classe == "img":
        valori = base | {"Created" + UTC: d("creato_utc"), "Last Accessed" + UTC: d("accesso_utc"), "Last Modified" + UTC: d("modificato_utc"),
                         "Size (Bytes)": imp.dimensione} | {k: x for k, x in v.items() if x not in (None, "")}
        valori["Exif Data"] = _linee(righe)
        tipo = tipi[T_IMG]
    else:
        tag = info.get("tag", {})
        video, audio = _tracce(info)
        righe = list(righe)
        durata = info.get("durata")
        if durata is None and info.get("tracce"):
            durata = max((t.get("durata") or 0) for t in info["tracce"]) or None
        if durata is not None:
            righe.insert(0, ("Duration", f"{durata:.2f}"))
        if info.get("stima"):
            righe.append(("Nota", info["stima"]))
        for k, x in tag.items():
            righe.append((k, x))
        for nome, x in (("Encoder (muxing)", info.get("muxing")), ("Encoder (scrittura)", info.get("scrittura"))):
            if x:
                righe.append((nome, x))
        if classe == "vid":
            w = (video or {}).get("w") or info.get("w")
            h = (video or {}).get("h") or info.get("h")
            cod = _codec_leggibile((video or {}).get("codec"))
            cod_a = _codec_leggibile((audio or {}).get("codec"))
            software = tag.get("too") or tag.get("ISFT") or info.get("scrittura") or info.get("muxing")
            valori = base | {"Created" + UTC: d("creato_utc"), "Last Accessed" + UTC: d("accesso_utc"), "Last Modified" + UTC: d("modificato_utc"),
                             "File Size (Bytes)": imp.dimensione, "Media Duration (Seconds)": round(durata, 3) if durata else None,
                             "Original Width": int(w) if w else None, "Original Height": int(h) if h else None,
                             "Software": software, "Content Format": cod, "Codec audio": cod_a,
                             "Container Format": info.get("contenitore", formato), "Titolo": tag.get("nam") or tag.get("titolo") or tag.get("INAM"),
                             "Make": tag.get("mak"), "Model": tag.get("mod")}
            # ASF scrive "CreationDate" (campo "Exif Creation" dello strumento di riferimento); MP4 e Matroska "CreateDate"
            campo_creazione = "Exif Creation" + UTC if info.get("contenitore") == "ASF" else "Exif Create" + UTC
            valori[campo_creazione] = info.get("creazione") or info.get("data")
            valori["Exif Modified" + UTC] = info.get("modifica")
            if w:
                righe.insert(0, ("ImageSize", f"{int(w)}x{int(h)}"))
            if info.get("xyz"):
                m = re.match(r"([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?", info["xyz"])
                if m:
                    valori["Latitude"], valori["Longitude"] = float(m.group(1)), float(m.group(2))
                    valori["Altitude (meters)"] = float(m.group(3)) if m.group(3) else None
            valori |= {k: x for k, x in v.items() if k == "Manifest C2PA"}
            tipo = tipi[T_VID]
        else:
            fmt = " ".join(str(x) for x in (info.get("contenitore", formato), info.get("codec") or (audio or {}).get("codec") and _codec_leggibile(audio["codec"]),
                                           f"{info['freq']} Hz" if info.get("freq") else None,
                                           f"{info['canali']} canali" if info.get("canali") else None,
                                           f"{info['bit']} bit" if info.get("bit") else None) if x)
            valori = base | {"Created" + UTC: d("creato_utc"), "Accessed" + UTC: d("accesso_utc"), "Last Modified" + UTC: d("modificato_utc"),
                             "File Size (Bytes)": imp.dimensione, "Media Duration (Seconds)": round(durata, 3) if durata else None,
                             "Formato": fmt, "Software": tag.get("TSSE") or tag.get("ISFT") or tag.get("too"),
                             "Titolo": tag.get("TIT2") or tag.get("INAM") or tag.get("nam") or tag.get("titolo"),
                             "Artista": tag.get("TPE1") or tag.get("IART") or tag.get("ART") or tag.get("autore"),
                             "Album": tag.get("TALB") or tag.get("alb")}
            valori["Exif Create" + UTC] = info.get("creazione")
            valori["Exif Modified" + UTC] = info.get("modifica")
            valori |= {k: x for k, x in v.items() if k == "Manifest C2PA"}
            tipo = tipi[T_AUD]
        valori["Exif Data"] = _linee(righe)
    es.hit(tipo, {k: x for k, x in valori.items() if x not in (None, "")}, sid, posizione="file",
           recuperato=True if riga["cancellato"] else None)


def definisci(caso, args):
    return {
        T_IMG: caso.definisci_tipo(T_IMG, "Media", CAMPI_IMG, parser="media", descrizione="Immagini (da file; niente carving)"),
        T_VID: caso.definisci_tipo(T_VID, "Media", CAMPI_VID, parser="media", descrizione="Video"),
        T_AUD: caso.definisci_tipo(T_AUD, "Media", CAMPI_AUD, parser="media", descrizione="Audio"),
    }


if __name__ == "__main__":
    sys.exit(fc.principale(__file__, VERSIONE, definisci, accetta_fabbrica, lavora, scrivi, aggiungi_argomenti))
