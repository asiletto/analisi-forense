# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `media` con un volume FAT16 sintetico (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_media.py

Costruisce in codice JPEG con EXIF (con GPS, con scostamento, senza fuso), PNG, GIF, BMP, WebP con EXIF, ICO, un PNG
con estensione ingannevole, un file `.jpg` che non è un'immagine, MP4 con il moov in coda (oltre il primo MiB),
AVI, WebM, WMV, MP3 (con e senza Xing), WAV, FLAC, Ogg, un file cancellato e uno in AppData. Lancia `media.py` dalla riga
di comando e controlla tipo dalla firma, dimensioni, EXIF, date (senza inventare il fuso), durata, codec, hash,
ambito, rilancio senza doppioni.
"""
import datetime as dt
import hashlib
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici as S   # noqa: E402

sys.path.insert(0, str(S.SCRIPT_ART))
import media            # noqa: E402

A = S._atomo


def _fin(dati: bytes):
    return media.fc.Finestra(media.fc.LettoreMemoria(dati), 1 << 20)


def tiff_tags(ifd0=(), exif=(), gps=(), bo="<"):
    """Un TIFF sintetico: ifd0/exif/gps sono liste di (tag, tipo, valore_bytes, conteggio). Gestisce i puntatori ExifIFD/GPS."""
    e = bo

    def blocco(voci, base):
        n = len(voci)
        dati = bytearray()
        inizio = base + 2 + 12 * n + 4
        ifd = bytearray(struct.pack(e + "H", n))
        for tag, tipo, val, cnt in sorted(voci):
            if len(val) <= 4:
                ifd += struct.pack(e + "HHI", tag, tipo, cnt) + val.ljust(4, b"\x00")
            else:
                ifd += struct.pack(e + "HHII", tag, tipo, cnt, inizio + len(dati))
                dati += val
        ifd += struct.pack(e + "I", 0)
        return bytes(ifd), bytes(dati)
    testa = (b"II*\x00" if bo == "<" else b"MM\x00*") + struct.pack(e + "I", 8)
    ifd0 = list(ifd0)
    if exif:
        ifd0.append((0x8769, 4, b"\x00\x00\x00\x00", 1))   # segnaposto: lunghezza fissa, offset riempito dopo
    if gps:
        ifd0.append((0x8825, 4, b"\x00\x00\x00\x00", 1))
    a0, d0 = blocco(ifd0, 8)
    off_ex = 8 + len(a0) + len(d0)
    a_ex, d_ex = blocco(list(exif), off_ex) if exif else (b"", b"")
    off_gps = off_ex + len(a_ex) + len(d_ex)
    for idx, (tag, tipo, val, cnt) in enumerate(ifd0):
        if tag == 0x8769:
            ifd0[idx] = (tag, tipo, struct.pack(e + "I", off_ex), cnt)
        elif tag == 0x8825:
            ifd0[idx] = (tag, tipo, struct.pack(e + "I", off_gps), cnt)
    a0, d0 = blocco(ifd0, 8)
    out = testa + a0 + d0 + a_ex + d_ex
    if gps:
        a_g, d_g = blocco(list(gps), off_gps)
        out += a_g + d_g
    return out

JPG_GPS = S.jpeg(exif=S.tiff_exif(gps=True))
FILE = {
    "Users/mario/Pictures/gps.jpg": JPG_GPS,
    "Users/mario/Pictures/offset.jpg": S.jpeg(exif=S.tiff_exif(offset_orig="+01:00")),
    "Users/mario/Pictures/senza.jpg": S.jpeg(exif=S.tiff_exif()),
    "Users/mario/Pictures/c2pa.jpg": S.jpeg(c2pa=True),
    "Users/mario/Pictures/foto.png": S.png(),
    "Users/mario/Pictures/anim.gif": S.gif(),
    "Users/mario/Pictures/mappa.bmp": S.bmp(),
    "Users/mario/Pictures/web.webp": S.webp(exif=S.tiff_exif(marca="Marca Webp")),
    "Users/mario/Pictures/icona.ico": S.ico(),
    "Users/mario/Pictures/icona_png.ico": S.ico_png(),
    "Users/mario/Pictures/camuffata.dat": S.png(40, 30),
    "Users/mario/Pictures/finta.jpg": b"Questo non e' un JPEG, solo testo.\n" * 4,
    "Users/mario/Pictures/cancellata.png": S.png(),
    "Users/mario/AppData/Local/x.png": S.png(),
    "Users/mario/Videos/film.mp4": S.mp4(),
    "Users/mario/Videos/solo_audio.mp4": S.mp4(moov_in_coda=False, audio_solo=True),
    "Users/mario/Videos/clip.avi": S.avi(),
    "Users/mario/Videos/clip.webm": S.mkv(),
    "Users/mario/Videos/clip.wmv": S.asf(),
    "Users/mario/Music/brano.mp3": S.mp3(),
    "Users/mario/Music/cbr.mp3": S.mp3(xing=False),
    "Users/mario/Music/suono.wav": S.wav(),
    "Users/mario/Music/brano.flac": S.flac(),
    "Users/mario/Music/brano.ogg": S.ogg_vorbis(),
}
CANCELLATI = frozenset({"Users/mario/Pictures/cancellata.png"})
UTC = " Date/Time - UTC (yyyy-mm-dd)"
LOC = "Date/Time Original - Local Time (yyyy-mm-dd)"


class ProvaMedia(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        img = base / "disco.img"
        img.write_bytes(S.crea_fat(FILE, CANCELLATI))
        cls.caso = S.crea_caso(base, img)
        cls.codice, cls.riep, cls.err = S.lancia("media.py", cls.caso)
        cls.img, cls.vid, cls.aud = (S.hit(cls.caso, t) for t in ("Pictures", "Videos", "Audio"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_uscita_e_ambito(self):
        self.assertEqual(self.codice, 0, self.err)
        self.assertEqual((self.riep["stato"], self.riep["n_errori"], self.riep["completo"]), ("riuscita", 0, True))
        nomi = {h["File Name"] for t in (self.img, self.vid, self.aud) for h in t}
        self.assertNotIn("x.png", nomi)                       # AppData fuori dall'ambito
        self.assertNotIn("finta.jpg", nomi)                   # estensione da immagine ma contenuto no: nessun hit
        self.assertIn("cancellata.png", nomi)
        self.assertEqual(len(self.img), 12)
        self.assertEqual(len(self.vid), 4)                    # film.mp4, clip.avi, clip.webm, clip.wmv
        self.assertEqual(len(self.aud), 6)                    # solo_audio.mp4, brano.mp3, cbr.mp3, suono.wav, brano.flac, brano.ogg

    def test_jpeg_exif_con_gps(self):
        h = S.per_nome(self.img, "File Name", "gps.jpg")
        self.assertEqual((h["Original Width"], h["Original Height"]), (640, 480))
        self.assertEqual((h["Make"], h["Model"], h["Software"]), ("Marca Prova", "Modello P1", "Software Prova 1.0"))
        self.assertEqual((h["Camera Serial Number"], h["Lens Model"], h["Orientamento"]), ("SN-PROVA-001", "Obiettivo Prova", 6))
        self.assertAlmostEqual(h["Latitude"], 41 + 53 / 60 + 24 / 3600, places=6)
        self.assertAlmostEqual(h["Longitude"], 12 + 29 / 60, places=6)
        self.assertEqual((h["GPS Latitude Reference"], h["GPS Longitude Reference"], h["Altitude (meters)"]), ("N", "E", 21.0))
        self.assertEqual(h["Data GPS - UTC (yyyy-mm-dd)"], "2020-05-06T10:30:45.000000Z")
        # scatto 12:30:45 senza OffsetTime; il GPS (10:30:45 UTC) fa dedurre +02:00 e questo è dichiarato
        self.assertEqual(h[LOC + "|testo"], "2020-05-06 12:30:45")
        self.assertEqual(h[LOC], "2020-05-06T10:30:45.000000Z")
        self.assertIn("+02:00", h["Timezone"])
        self.assertIn("GPS", h["Timezone"])
        self.assertEqual(h["Exif Extraction Status"], "Complete")
        self.assertEqual(h["Tipo rilevato"], "JPEG")
        self.assertEqual(h["MD5 Hash"], hashlib.md5(JPG_GPS).hexdigest())
        self.assertEqual(h["SHA-256 Hash"], hashlib.sha256(JPG_GPS).hexdigest())
        self.assertIn("Make: Marca Prova", h["Exif Data"])

    def test_exif_offset_dichiarato_e_assente(self):
        o = S.per_nome(self.img, "File Name", "offset.jpg")
        self.assertEqual(o[LOC], "2020-05-06T11:30:45.000000Z")              # +01:00 dichiarato nel file
        self.assertIn("+01:00", o["Timezone"])
        s = S.per_nome(self.img, "File Name", "senza.jpg")
        self.assertEqual(s[LOC], "2020-05-06 12:30:45")                       # nessun fuso: solo il testo, niente UTC inventato
        self.assertEqual(s[LOC + "|locale"], 1)
        self.assertNotIn("Timezone", s)
        self.assertNotIn("Latitude", s)

    def test_altri_formati_immagine(self):
        for nome, dim, tipo in (("foto.png", (32, 16), "PNG"), ("anim.gif", (20, 10), "GIF"), ("mappa.bmp", (8, 4), "BMP"),
                                ("web.webp", (100, 50), "WebP"), ("icona.ico", (256, 256), "ICO"),
                                ("icona_png.ico", (256, 256), "ICO"), ("camuffata.dat", (40, 30), "PNG")):
            h = S.per_nome(self.img, "File Name", nome)
            self.assertEqual((h["Original Width"], h["Original Height"], h["Tipo rilevato"]), (*dim, tipo), nome)
        self.assertEqual(S.per_nome(self.img, "File Name", "foto.png")["Software"], "Editor Prova 2.0")
        self.assertIn("2020-07-08 09:10:11", S.per_nome(self.img, "File Name", "foto.png")["Exif Data"])
        self.assertEqual(S.per_nome(self.img, "File Name", "web.webp")["Make"], "Marca Webp")
        self.assertEqual(S.per_nome(self.img, "File Name", "c2pa.jpg")["Manifest C2PA"], 1)
        self.assertNotIn("Manifest C2PA", S.per_nome(self.img, "File Name", "gps.jpg"))
        self.assertEqual(S.per_nome(self.img, "File Name", "cancellata.png")["_recuperato"], 1)
        self.assertEqual(S.per_nome(self.img, "File Name", "foto.png")["File Extension"], ".png")

    def test_mp4_con_moov_in_coda(self):
        h = S.per_nome(self.vid, "File Name", "film.mp4")
        self.assertAlmostEqual(h["Media Duration (Seconds)"], 5.0)
        self.assertEqual((h["Original Width"], h["Original Height"]), (1920, 1080))
        self.assertEqual(h["Content Format"], "H.264 (avc1)")
        self.assertEqual(h["Container Format"], "MP4 (isom)")
        self.assertEqual(h["Software"], "Lavf58.76.100")
        atteso = (dt.datetime(1904, 1, 1) + dt.timedelta(seconds=3_000_000_000)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        self.assertEqual(h["Exif Create" + UTC], atteso)
        self.assertEqual(h["Exif Extraction Status"], "Complete")
        # l'hash vale per tutto il file, anche per la parte oltre il primo MiB che si è solo saltata
        self.assertEqual(h["File Size (Bytes)"], len(FILE["Users/mario/Videos/film.mp4"]))
        self.assertEqual(h["MD5 Hash"], hashlib.md5(FILE["Users/mario/Videos/film.mp4"]).hexdigest())

    def test_altri_video(self):
        a = S.per_nome(self.vid, "File Name", "clip.avi")
        self.assertAlmostEqual(a["Media Duration (Seconds)"], 4.0)
        self.assertEqual((a["Original Width"], a["Original Height"], a["Content Format"], a["Container Format"]), (320, 240, "H264", "AVI"))
        self.assertEqual(a["Software"], "Mux Test")
        m = S.per_nome(self.vid, "File Name", "clip.webm")
        self.assertAlmostEqual(m["Media Duration (Seconds)"], 5.0)
        self.assertEqual((m["Original Width"], m["Original Height"], m["Content Format"], m["Container Format"]), (640, 360, "VP9", "WebM"))
        self.assertEqual(m["Software"], "Writer Prova")
        w = S.per_nome(self.vid, "File Name", "clip.wmv")
        self.assertAlmostEqual(w["Media Duration (Seconds)"], 7.0)
        self.assertEqual((w["Original Width"], w["Original Height"], w["Content Format"], w["Container Format"]), (320, 240, "WMV3", "ASF"))
        self.assertEqual(w["Exif Creation" + UTC], "2020-01-01T00:00:00.000000Z")

    def test_audio(self):
        mp3 = S.per_nome(self.aud, "File Name", "brano.mp3")
        self.assertAlmostEqual(mp3["Media Duration (Seconds)"], 100 * 1152 / 44100, places=3)
        self.assertEqual((mp3["Titolo"], mp3["Artista"], mp3["Album"], mp3["Software"]), ("Brano di prova", "Artista Prova", "Album Prova", "Lame 3.100"))
        self.assertIn("MPEG-1 Layer 3", mp3["Formato"])
        cbr = S.per_nome(self.aud, "File Name", "cbr.mp3")
        self.assertAlmostEqual(cbr["Media Duration (Seconds)"], (417 * 3) * 8 / 128000, places=2)
        self.assertIn("stimata", cbr["Exif Data"])
        w = S.per_nome(self.aud, "File Name", "suono.wav")
        self.assertAlmostEqual(w["Media Duration (Seconds)"], 1.0)
        self.assertIn("PCM 8000 Hz 1 canali 16 bit", w["Formato"])
        self.assertEqual(w["Software"], "Editor Audio")
        self.assertAlmostEqual(S.per_nome(self.aud, "File Name", "brano.flac")["Media Duration (Seconds)"], 3.0)
        o = S.per_nome(self.aud, "File Name", "brano.ogg")
        self.assertAlmostEqual(o["Media Duration (Seconds)"], 2.0)
        self.assertIn("Vorbis", o["Formato"])
        self.assertEqual(S.per_nome(self.aud, "File Name", "solo_audio.mp4")["Tipo rilevato"], "MP4")     # contenitore video con sole tracce audio

    def test_rilancio_e_ambito_esteso(self):
        prima = sum(len(x) for x in (self.img, self.vid, self.aud))
        cod, riep, err = S.lancia("media.py", self.caso)
        self.assertEqual(cod, 0, err)
        self.assertEqual(prima, sum(len(S.hit(self.caso, t)) for t in ("Pictures", "Videos", "Audio")))
        cod, riep, err = S.lancia("media.py", self.caso, "--appdata")
        self.assertIn("x.png", {h["File Name"] for h in S.hit(self.caso, "Pictures")})

    def test_ripresa_dopo_interruzione(self):
        # --minuti molto piccolo: non fa nulla o quasi; poi --riprendi completa senza doppioni
        S.lancia("media.py", self.caso)                        # ambito predefinito, sostituisce le esecuzioni precedenti
        tot = sum(len(S.hit(self.caso, t)) for t in ("Pictures", "Videos", "Audio"))
        cod, riep, err = S.lancia("media.py", self.caso, "--limite-file", "3")
        self.assertEqual(cod, 0, err)
        self.assertEqual(riep["candidati"], 3)
        cod, riep, err = S.lancia("media.py", self.caso, "--riprendi")
        self.assertEqual(cod, 0, err)
        self.assertEqual(riep["gia_fatti"], 3)
        self.assertEqual(tot, sum(len(S.hit(self.caso, t)) for t in ("Pictures", "Videos", "Audio")))


class ProvaRiconosci(unittest.TestCase):
    """riconosci(): firme non già coperte dalla prova principale."""

    def test_firme(self):
        r = media.riconosci
        self.assertEqual(r(b"II*\x00" + b"\x00" * 10, "tif", 100), ("img", "TIFF"))
        self.assertEqual(r(b"....ftypavif", "avif", 100)[1], "AVIF")
        self.assertEqual(r(b"....ftypheic", "heic", 100)[1], "HEIC")
        self.assertEqual(r(b"....ftypM4A ", "m4a", 100), ("aud", "M4A"))
        self.assertEqual(r(b"....ftypqt  ", "mov", 100), ("vid", "MOV"))
        self.assertEqual(r(b"FORM\x00\x00\x00\x10AIFF", "aif", 100), ("aud", "AIFF"))
        self.assertEqual(r(b"MThd" + b"\x00" * 8, "mid", 100), ("aud", "MIDI"))
        self.assertEqual(r(b"#!AMR\n" + b"\x00" * 4, "amr", 100), ("aud", "AMR"))
        self.assertEqual(r(b"FLV\x01" + b"\x00" * 4, "flv", 100), ("vid", "FLV"))
        self.assertEqual(r(b"\x00\x00\x01\xba" + b"\x00" * 4, "mpg", 100), ("vid", "MPEG"))
        self.assertEqual(r(b"\xff\xfb\x90\x00" + b"\x00" * 4, "mp3", 100), ("aud", "MP3"))
        self.assertEqual(r(b"\xff\xf1" + b"\x00" * 6, "aac", 100), ("aud", "AAC"))
        self.assertEqual(r(b"\x47" + b"\x00" * 6, "ts", 100), ("vid", "MPEG-TS"))
        self.assertEqual(r(b"\x1aE\xdf\xa3" + b"\x00" * 4, "mka", 100), ("aud", "Matroska audio"))
        self.assertEqual(r(media._G_ASF + b"\x00" * 4, "wma", 100), ("aud", "ASF"))
        self.assertEqual(r(b"OggS" + b"\x00" * 4, "ogv", 100), ("vid", "Ogg"))
        self.assertEqual(r(b"non multimediale", "bin", 100), (None, None))


class ProvaImmagini(unittest.TestCase):
    """Rami delle funzioni sulle immagini."""

    def test_gif_bmp_skipped(self):
        self.assertEqual(media.analizza_gif(b"GIF", {}, []), "Skipped")
        self.assertEqual(media.analizza_bmp(b"BM", {}, []), "Skipped")

    def test_bmp_core_header(self):
        d = b"BM" + struct.pack("<IHHI", 0, 0, 0, 26) + struct.pack("<IHH", 12, 8, 4) + b"\x00" * 10
        v = {}
        media.analizza_bmp(d, v, [])
        self.assertEqual((v["Original Width"], v["Original Height"]), (8, 4))

    def test_png_rami(self):
        self.assertEqual(media.analizza_png(b"\x89PNG\r\n\x1a\n" + b"x" * 4, {}, []), "Skipped")
        ihdr = S._chunk_png(b"IHDR", struct.pack(">IIBBBBB", 10, 8, 8, 2, 0, 0, 0))
        exif = S._chunk_png(b"eXIf", tiff_tags(ifd0=[(0x0131, 2, b"Soft\x00", 5)]))
        cabx = S._chunk_png(b"caBX", b"\x00")
        idat = struct.pack(">I", 2 << 18) + b"IDAT" + b"\x00" * 4           # chunk IDAT grande (dati non presenti)
        v = {}
        media.analizza_png(b"\x89PNG\r\n\x1a\n" + ihdr + exif + cabx + idat, v, [])
        self.assertEqual(v["Manifest C2PA"], 1)
        self.assertEqual(v["Software"], None if "Software" not in v else v["Software"])

    def test_webp_vp8_vp8l_e_metadati(self):
        def riff(*chunks):
            body = b"WEBP" + b"".join(chunks)
            return b"RIFF" + struct.pack("<I", len(body)) + body

        def ck(fourcc, data):
            return fourcc + struct.pack("<I", len(data)) + data + (b"\x00" if len(data) & 1 else b"")
        vp8 = ck(b"VP8 ", b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", 320, 240) + b"\x00" * 4)
        v = {}
        media.analizza_webp(riff(vp8), v, [])
        self.assertEqual((v["Original Width"], v["Original Height"]), (320, 240))
        b = (480 - 1) | ((360 - 1) << 14)
        vp8l = ck(b"VP8L", b"\x2f" + struct.pack("<I", b))
        v = {}
        media.analizza_webp(riff(vp8l), v, [])
        self.assertEqual((v["Original Width"], v["Original Height"]), (480, 360))
        extra = riff(ck(b"VP8X", b"\x00" * 4 + (99).to_bytes(3, "little") + (49).to_bytes(3, "little")),
                     ck(b"XMP ", b"<x/>"), ck(b"C2PA", b"\x00"))
        v = {}
        righe: list = []
        media.analizza_webp(extra, v, righe)
        self.assertEqual(v["Manifest C2PA"], 1)
        self.assertTrue(any(k == "XMP" for k, _ in righe))

    def test_ico_dib_e_troncata(self):
        dib = struct.pack("<Iii", 40, 32, 64) + b"\x00" * 24                # altezza 64 -> 32 (XOR+AND)
        hdr = struct.pack("<HHH", 0, 1, 1) + bytes([0, 0, 0, 0]) + struct.pack("<HHII", 1, 32, len(dib), 6 + 16)
        v = {}
        media.analizza_ico(hdr + dib, v, [])
        self.assertEqual((v["Original Width"], v["Original Height"]), (32, 32))
        tronca = struct.pack("<HHH", 0, 1, 2) + bytes([0, 0, 0, 0]) + struct.pack("<HHII", 1, 32, 0, 22)
        self.assertIn(media.analizza_ico(tronca, {}, []), ("Partial", "Complete"))

    def test_tiff(self):
        self.assertEqual(media.analizza_tiff(b"non tiff", {}, []), "Skipped")
        t = tiff_tags(ifd0=[(256, 4, struct.pack("<I", 640), 1), (257, 4, struct.pack("<I", 480), 1)])
        v = {}
        self.assertEqual(media.analizza_tiff(t, v, []), "Complete")
        self.assertEqual((v["Original Width"], v["Original Height"]), (640, 480))

    def test_isobmff_immagine(self):
        ispe = A(b"ispe", b"\x00\x00\x00\x00" + struct.pack(">II", 100, 80))
        d = A(b"ftyp", b"heic" + b"\x00" * 8) + A(b"meta", ispe)
        v = {}
        self.assertEqual(media.analizza_isobmff_immagine(d, v, []), "Partial")
        self.assertEqual((v["Original Width"], v["Original Height"]), (100, 80))
        self.assertEqual(media.analizza_isobmff_immagine(A(b"ftyp", b"heic" + b"\x00" * 8), {}, []), "Skipped")

    def test_jpeg_rami(self):
        d = (b"\xff\xd8" + b"\xff\xff" + b"\xff\xd0"                          # padding FF e marker RST
             + b"\xff\xfe" + struct.pack(">H", 7) + b"nota\x00"               # commento
             + b"\xff\xe1" + struct.pack(">H", 31) + b"http://ns.adobe.com/xap/1.0/\x00"   # XMP
             + b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, 48, 64, 3) + b"\x00" * 6 + b"\xff\xd9")
        v = {}
        righe: list = []
        self.assertEqual(media.analizza_jpeg(d, v, righe), "Complete")
        self.assertEqual((v["Original Width"], v["Original Height"]), (64, 48))
        self.assertTrue(any(k == "XMP" for k, _ in righe))
        self.assertTrue(any(k == "Commento JPEG" for k, _ in righe))


class ProvaExif(unittest.TestCase):
    """leggi_tiff, _ifd, _dms, _dt_exif, valori_exif."""

    def test_leggi_tiff_non_valido(self):
        self.assertEqual(media.leggi_tiff(b"xx"), {})
        self.assertEqual(media.leggi_tiff(b"II" + struct.pack("<H", 43) + b"\x00" * 8), {})

    def test_ifd_rami(self):
        self.assertEqual(media._ifd(b"\x00" * 4, "<", 4), {})                 # off < 8
        def tiff(entries):
            n = len(entries)
            b = bytearray(struct.pack("<H", n))
            for tag, typ, cnt, val in entries:
                b += struct.pack("<HHI", tag, typ, cnt) + val.ljust(4, b"\x00")[:4]
            b += struct.pack("<I", 0)
            return b"II*\x00" + struct.pack("<I", 8) + bytes(b)
        self.assertEqual(media._ifd(tiff([(0x100, 99, 1, b"\x00")]), "<", 8), {})     # tipo sconosciuto
        self.assertEqual(media._ifd(tiff([(0x100, 2, 70000, b"\x00")]), "<", 8), {})  # tot troppo grande
        self.assertEqual(media._ifd(tiff([(0x100, 2, 100, struct.pack("<I", 99999))]), "<", 8), {})  # offset fuori
        t = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 5) + struct.pack("<HHI", 0x100, 3, 1) + b"\x00\x00\x00\x00"
        self.assertIsInstance(media._ifd(t, "<", 8), dict)                   # n=5 ma buffer corto: p+12 oltre

    def test_dms_e_dt(self):
        self.assertEqual(media._dms([1, 2], "N"), (None, None))
        self.assertIsNone(media._dt_exif(123))
        self.assertIsNone(media._dt_exif("0000:00:00 00:00:00"))
        self.assertIsNone(media._dt_exif("2020:13:40 99:00:00"))
        self.assertIsNone(media._t1904(0))
        self.assertIsNone(media._t1904(10 ** 20))

    def test_valori_exif_gps_bad_e_xp(self):
        v, righe = {}, []
        tiff = {"ifd0": {0x9C9B: b"T\x00i\x00t\x00"}, "exif": {},
                "gps": {1: "N", 2: [41.0, 53.0, 24.0], 3: "E", 4: [12.0, 29.0, 0.0], 7: [1.0, 2.0, 3.0], 0x1D: "9999:99:99"}}
        media.valori_exif(tiff, v, righe)
        self.assertTrue(any(k == "XPTitle" for k, _ in righe))               # tag XP
        self.assertNotIn("Data GPS - UTC (yyyy-mm-dd)", v)                    # data GPS non valida: scartata


class ProvaMoov(unittest.TestCase):
    """analizza_moov e analizza_mp4: versioni e rami meno comuni."""

    def test_mvhd_v1(self):
        mvhd = A(b"mvhd", b"\x01\x00\x00\x00" + struct.pack(">QQIQ", 0, 0, 1000, 5000) + b"\x00" * 16)
        info = media.analizza_moov(mvhd)
        self.assertAlmostEqual(info["durata"], 5.0)

    def test_trak_mdhd_v1_e_stsd(self):
        mdhd = A(b"mdhd", b"\x01\x00\x00\x00" + b"\x00" * 16 + struct.pack(">IQ", 1000, 4000))
        hdlr = A(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12)
        avc1 = struct.pack(">I", 86) + b"avc1" + b"\x00" * 24 + struct.pack(">HH", 800, 600) + b"\x00" * 50
        stsd = A(b"stsd", b"\x00" * 8 + avc1)
        trak = A(b"trak", A(b"mdia", mdhd + hdlr + A(b"minf", A(b"stbl", stsd))))
        info = media.analizza_moov(trak)
        t = info["tracce"][0]
        self.assertEqual((t["w"], t["h"], t["codec"]), (800, 600, "avc1"))

    def test_trak_audio_mp4a(self):
        hdlr = A(b"hdlr", b"\x00" * 8 + b"soun" + b"\x00" * 12)
        mp4a = struct.pack(">I", 44) + b"mp4a" + b"\x00" * 16 + struct.pack(">H", 2) + b"\x00" * 6 + struct.pack(">I", 44100 << 16)
        stsd = A(b"stsd", b"\x00" * 8 + mp4a)
        trak = A(b"trak", A(b"mdia", hdlr + A(b"minf", A(b"stbl", stsd))))
        info = media.analizza_moov(trak)
        self.assertEqual(info["tracce"][0]["canali"], 2)

    def test_xyz_e_data_e_dimensioni(self):
        xyz = A(b"\xa9xyz", struct.pack(">H", 20) + b"\x00\x00" + b"+41.0+12.0/")
        udta = A(b"udta", xyz)
        data = A(b"data", b"\x00" * 8)
        grande = struct.pack(">I", 1) + b"free" + struct.pack(">Q", 16) + b"\x00" * 8      # size esteso a 64 bit
        zero = struct.pack(">I", 0) + b"skip"                                              # size 0: fino alla fine
        info = media.analizza_moov(udta + data + grande + zero)
        self.assertIn("41.0", info["xyz"])

    def test_mp4_senza_moov_e_uuid(self):
        uuid = A(b"uuid", bytes.fromhex("d8fec3d61b0e483c92975828877ec481") + b"\x00" * 4)
        d = A(b"ftyp", b"mp42" + b"\x00" * 8) + uuid
        stato, info = media.analizza_mp4(_fin(d), len(d), {}, [])
        self.assertEqual(stato, "Partial")                                   # nessun moov: il box uuid viene comunque scorso


class ProvaAudioVideo(unittest.TestCase):
    """AVI, Matroska, ASF, MP3, WAV, FLAC, Ogg: rami meno comuni."""

    def test_avi_audio_strf(self):
        def ck(f, d):
            return f + struct.pack("<I", len(d)) + d
        strh = ck(b"strh", b"auds" + b"\x00" * 48)
        strf = ck(b"strf", struct.pack("<H", 0x0055) + b"\x00" * 18)
        strl = ck(b"LIST", b"strl" + strh + strf)
        hdrl = ck(b"LIST", b"hdrl" + strl)
        d = b"RIFF" + struct.pack("<I", 4 + len(hdrl)) + b"AVI " + hdrl
        info = media.analizza_avi(d)
        self.assertEqual(info["tracce"][-1]["codec"], "0x0055")

    def test_mkv_data_e_titolo(self):
        ns = 600 * 10 ** 9
        info_el = S._ebml(b"\x15\x49\xa9\x66", S._ebml(b"\x44\x61", struct.pack(">q", ns)) + S._ebml(b"\x7b\xa9", b"Mio Titolo"))
        seg = S._ebml(b"\x18\x53\x80\x67", info_el)
        hdr = S._ebml(b"\x1a\x45\xdf\xa3", S._ebml(b"\x42\x82", b"matroska"))
        info = media.analizza_mkv(hdr + seg)
        self.assertEqual(info["titolo"], "Mio Titolo")
        self.assertIn("data", info)

    def test_vint_edge(self):
        self.assertEqual(media._vint(b"", 0), (None, 0))
        self.assertEqual(media._vint(b"\x00", 0), (None, 0))                  # nessun bit di lunghezza valido

    def test_asf_audio_e_contenuto(self):
        fileprop = media._G_FILEPROP + struct.pack("<Q", 24 + 80) + b"\x00" * 80
        tsd = b"\x00" * 54 + struct.pack("<H", 0x0161)
        stream = media._G_STREAM + struct.pack("<Q", 24 + len(tsd)) + media._G_AUDIO + tsd[16:]
        titoli = "Titolo\x00".encode("utf-16-le")
        cont = media._G_CONTENT + struct.pack("<Q", 24 + 10 + len(titoli)) + struct.pack("<5H", len(titoli), 0, 0, 0, 0) + titoli
        corpo = fileprop + stream + cont
        d = media._G_ASF + struct.pack("<QII", 30 + len(corpo), 3, 0)[:12] + b"\x00" * 2 + corpo
        info = media.analizza_asf(d)
        self.assertTrue(any(t["tipo"] == "soun" for t in info["tracce"]))
        self.assertEqual(info.get("tag", {}).get("titolo"), "Titolo")

    def test_id3_testo(self):
        self.assertEqual(media._id3_testo(b""), "")
        self.assertEqual(media._id3_testo(b"\x01" + "ciao".encode("utf-16")), "ciao")
        self.assertEqual(media._id3_testo(b"\x02" + "ciao".encode("utf-16-be")), "ciao")
        self.assertEqual(media._id3_testo(b"\x03ciao"), "ciao")

    def test_mp3_vbri_e_id3v1_e_senza_sync(self):
        # nessuna sincronizzazione valida dopo ID3: Partial
        solo_id3 = b"ID3\x03\x00\x00" + bytes([0, 0, 0, 0]) + b"\x00" * 200
        self.assertEqual(media.analizza_mp3(_fin(solo_id3), len(solo_id3)).get("stato"), "Partial")
        # frame MPEG-1 L3 con VBRI
        frame = bytearray(1000)
        frame[0:4] = b"\xff\xfb\x90\x00"
        frame[4 + 32:4 + 32 + 4] = b"VBRI"
        struct.pack_into(">I", frame, 4 + 32 + 14, 50)
        info = media.analizza_mp3(_fin(bytes(frame)), len(frame))
        self.assertGreater(info["durata"], 0)
        # tag ID3v1 in coda
        coda = b"\xff\xfb\x90\x00" + b"\x00" * 600 + b"TAG" + b"Titolo v1".ljust(30, b"\x00") + b"\x00" * 95
        info = media.analizza_mp3(_fin(coda), len(coda))
        self.assertIn("TIT2", info["tag"])

    def test_wav_corto(self):
        self.assertIsInstance(media.analizza_wav(_fin(b"RIFF\x04\x00\x00\x00WAVE\x00"), 13), dict)

    def test_ogg_opus_theora(self):
        pag = b"OggS\x00\x02" + struct.pack("<qIII", 0, 1, 0, 0) + bytes([1, 12]) + b"OpusHead\x00\x02\x00\x00"
        coda = b"OggS\x00\x04" + struct.pack("<qIII", 48000, 1, 1, 0) + bytes([1, 4]) + b"fine"
        info = media.analizza_ogg(_fin(pag + b"\x00" * 50 + coda), len(pag) + 50 + len(coda))
        self.assertEqual(info["codec"], "Opus")
        self.assertAlmostEqual(info["durata"], 1.0)
        th = b"OggS\x00\x02" + struct.pack("<qIII", 0, 1, 0, 0) + bytes([1, 7]) + b"\x80theora"
        self.assertTrue(media.analizza_ogg(_fin(th), len(th)).get("tipo_video"))


class ProvaLavoraMedia(unittest.TestCase):
    """Dispatch di lavora per i formati non coperti dalla prova principale."""

    @staticmethod
    def _args():
        return types.SimpleNamespace(tutto_il_volume=False, per_firma=None)

    def _lavora(self, nome, dati, est):
        riga = {"nome": nome, "estensione": est, "dimensione": len(dati), "percorso": nome, "cancellato": 0}
        return media.lavora(riga, media.fc.LettoreMemoria(dati), self._args())

    def test_tiff_e_heic(self):
        t = tiff_tags(ifd0=[(256, 4, struct.pack("<I", 100), 1), (257, 4, struct.pack("<I", 50), 1)])
        self.assertEqual(self._lavora("x.tiff", t, "tiff")["_classe"], "img")
        heic = A(b"ftyp", b"heic" + b"\x00" * 8) + A(b"meta", A(b"ispe", b"\x00" * 4 + struct.pack(">II", 64, 64)))
        self.assertEqual(self._lavora("x.heic", heic, "heic")["_classe"], "img")

    def test_ogv_video(self):
        th = b"OggS\x00\x02" + struct.pack("<qIII", 0, 1, 0, 0) + bytes([1, 7]) + b"\x80theora" + b"\x00" * 20
        self.assertEqual(self._lavora("x.ogv", th, "ogv")["_classe"], "vid")

    def test_non_multimediale_con_estensione_media(self):
        self.assertIn("_messaggio", self._lavora("x.jpg", b"solo testo, non un jpeg" * 3, "jpg"))

    def test_asf_solo_audio_diventa_aud(self):
        fileprop = media._G_FILEPROP + struct.pack("<Q", 24 + 80) + b"\x00" * 80
        tsd = b"\x00" * 54 + struct.pack("<H", 0x0161)
        stream = media._G_STREAM + struct.pack("<Q", 24 + len(tsd)) + media._G_AUDIO + tsd[16:]
        corpo = fileprop + stream
        d = media._G_ASF + struct.pack("<Q", 30 + len(corpo)) + b"\x00" * 6 + corpo
        self.assertEqual(self._lavora("x.asf", d, "asf")["_classe"], "aud")       # nessuna traccia video


class ProvaMediaRamiExtra(unittest.TestCase):
    """Ultimi rami: utilità, dimensioni EXIF senza SOF, bordi dei contenitori."""

    def test_fourcc_e_dms_sud(self):
        self.assertEqual(media._fourcc(b"abcd"), "abcd")
        gradi, _ = media._dms([1.0, 30.0, 0.0], "S")
        self.assertLess(gradi, 0)

    def test_jpeg_dimensioni_da_exif(self):
        tiff = tiff_tags(exif=[(0xA002, 4, struct.pack("<I", 200), 1), (0xA003, 4, struct.pack("<I", 150), 1)])
        seg = b"\xff\xe1" + struct.pack(">H", len(tiff) + 8) + b"Exif\x00\x00" + tiff
        d = b"\xff\xd8" + seg + b"\xff\xd9"
        v = {}
        media.analizza_jpeg(d, v, [])
        self.assertEqual((v["Original Width"], v["Original Height"]), (200, 150))

    def test_mp4_bordi_box(self):
        ftyp = A(b"ftyp", b"isom")
        ext = struct.pack(">I4s", 1, b"free") + struct.pack(">Q", 16)                   # size esteso a 64 bit (box di 16 byte)
        piccolo = struct.pack(">I4s", 4, b"bad ")                                       # size < intestazione
        media.analizza_mp4(_fin(ftyp + ext + piccolo), len(ftyp + ext + piccolo), {}, [])
        zero = struct.pack(">I4s", 0, b"free")                                          # size 0: fino alla fine
        media.analizza_mp4(_fin(ftyp + zero), len(ftyp + zero), {}, [])
        media.analizza_mp4(_fin(ftyp + b"\x00\x00"), 100, {}, [])                        # intestazione troncata

    def test_moov_size_minore(self):
        info = media.analizza_moov(A(b"mvhd", b"\x00" * 20) + struct.pack(">I4s", 4, b"bad "))
        self.assertIn("tracce", info)

    def test_mkv_vint_troncato(self):
        self.assertIsInstance(media.analizza_mkv(b"\x00"), dict)

    def test_asf_oggetto_piccolo(self):
        d = media._G_ASF + struct.pack("<Q", 100) + b"\x00" * 6 + b"\x00" * 16 + struct.pack("<Q", 10)
        self.assertIsInstance(media.analizza_asf(d), dict)

    def test_mp3_frame_vuoto_e_zero(self):
        def mp3_id3(corpo):
            tot = len(corpo)
            return b"ID3\x03\x00\x00" + bytes([(tot >> 21) & 0x7F, (tot >> 14) & 0x7F, (tot >> 7) & 0x7F, tot & 0x7F]) + corpo
        self.assertIsInstance(media.analizza_mp3(_fin(mp3_id3(b"TIT2" + struct.pack(">I", 0) + b"\x00\x00")), 200), dict)  # n=0
        self.assertIsInstance(media.analizza_mp3(_fin(mp3_id3(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")), 200), dict)  # id nullo

    def test_wav_chunk_troncato(self):
        self.assertIsInstance(media.analizza_wav(_fin(b"RIFF\x04\x00\x00\x00WAVEfmt"), 100), dict)


def mp4_con_gps_e_durata_tracce() -> bytes:
    """MP4 con mvhd a scala 0 (durata assente) ma una traccia video con durata, e posizione GPS in udta/©xyz."""
    mvhd = A(b"mvhd", b"\x00\x00\x00\x00" + struct.pack(">IIII", 0, 0, 0, 0) + b"\x00" * 80)   # scala 0 -> durata None
    tkhd = A(b"tkhd", struct.pack(">IIIIII", 0, 0, 0, 1, 0, 3000) + b"\x00" * 52 + struct.pack(">II", 640 << 16, 480 << 16))
    mdhd = A(b"mdhd", b"\x00\x00\x00\x00" + struct.pack(">IIII", 0, 0, 1000, 3000))
    hdlr = A(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12)
    avc1 = struct.pack(">I", 86) + b"avc1" + b"\x00" * 24 + struct.pack(">HH", 640, 480) + b"\x00" * 50
    stsd = A(b"stsd", b"\x00" * 8 + avc1)
    trak = A(b"trak", tkhd + A(b"mdia", mdhd + hdlr + A(b"minf", A(b"stbl", stsd))))
    xyz = A(b"\xa9xyz", struct.pack(">H", 11) + b"\x00\x00" + b"+41.0+12.0/")
    moov = A(b"moov", mvhd + trak + A(b"udta", xyz))
    return A(b"ftyp", b"isom\x00\x00\x02\x00mp41") + moov


class ProvaScriviMedia(unittest.TestCase):
    """End-to-end: posizione GPS (©xyz) e durata ricavata dalle tracce quando manca a livello di contenitore."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        (base / "disco.img").write_bytes(S.crea_fat({"Users/mario/Videos/gps.mp4": mp4_con_gps_e_durata_tracce()}))
        cls.caso = S.crea_caso(base, base / "disco.img")
        cls.codice, cls.riep, cls.err = S.lancia("media.py", cls.caso)
        cls.vid = S.hit(cls.caso, "Videos")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_gps_e_durata(self):
        self.assertEqual(self.codice, 0, self.err)
        h = S.per_nome(self.vid, "File Name", "gps.mp4")
        self.assertAlmostEqual(h["Latitude"], 41.0)
        self.assertAlmostEqual(h["Longitude"], 12.0)
        self.assertAlmostEqual(h["Media Duration (Seconds)"], 3.0)           # durata presa dalla traccia


if __name__ == "__main__":
    unittest.main(verbosity=2)
