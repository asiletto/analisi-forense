# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove di archivio.py: apertura in memoria di ZIP/TAR/GZIP, formati non espansi, protezioni
anti zip-bomb e rami d'errore (archivio corrotto, membro illeggibile, troncamento). Dati sintetici,
costruiti in codice con la libreria standard; nulla viene scritto su disco.

    uv run plugins/forense/lib/prove/prova_archivio.py
"""
import gzip
import io
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import archivio   # noqa: E402


def _zip(voci: dict, comprimi: bool = True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if comprimi else zipfile.ZIP_STORED) as z:
        for nome, dati in voci.items():
            z.writestr(nome, dati)
    return buf.getvalue()


def _tar(voci: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as t:
        for nome, dati in voci.items():
            ti = tarfile.TarInfo(nome)
            ti.size = len(dati)
            t.addfile(ti, io.BytesIO(dati))
    return buf.getvalue()


def _tar_con_fifo() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as t:
        fifo = tarfile.TarInfo("tubo")
        fifo.type = tarfile.FIFOTYPE
        t.addfile(fifo)
    return buf.getvalue()


def _gzip(dati: bytes, nome: str | None = None) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename=(nome or ""), mode="wb", fileobj=buf, mtime=0) as g:
        g.write(dati)
    return buf.getvalue()


class ProvaFirme(unittest.TestCase):
    def test_rileva_formato(self):
        self.assertEqual(archivio.rileva_formato(_zip({"a": b"x"})[:8], "a.zip"), "zip")
        self.assertEqual(archivio.rileva_formato(_gzip(b"x")[:8]), "gzip")
        self.assertEqual(archivio.rileva_formato(_tar({"a": b"x"})[:300]), "tar")   # marcatore ustar a 257
        self.assertEqual(archivio.rileva_formato(b"\x00" * 300, "x.tar"), "tar")    # solo dal nome
        self.assertEqual(archivio.rileva_formato(b"\x00" * 8, "x.tgz"), "gzip")
        self.assertEqual(archivio.rileva_formato(b"\x00" * 8, "x.zip"), "zip")
        self.assertIsNone(archivio.rileva_formato(b"\x00" * 8, "x.bin"))

    def test_pacchetto_non_archivio(self):
        self.assertIsNone(archivio.pacchetto_non_archivio(b"non e' uno zip"))                   # BadZipFile
        self.assertEqual(archivio.pacchetto_non_archivio(_zip({"[Content_Types].xml": b"<T/>"})), "OOXML/OPC")
        self.assertEqual(archivio.pacchetto_non_archivio(_zip({"mimetype": b"x", "META-INF/manifest.xml": b"<m/>"})), "ODF/EPUB")
        self.assertEqual(archivio.pacchetto_non_archivio(_zip({"META-INF/MANIFEST.MF": b"x"})), "JAR/APK")
        self.assertEqual(archivio.pacchetto_non_archivio(_zip({"solo.txt": b"x"}), "a.whl"), "pacchetto (estensione)")
        self.assertIsNone(archivio.pacchetto_non_archivio(_zip({"a.txt": b"x"}), "a.zip"))

    def test_tipo_da_firma(self):
        self.assertEqual(archivio.tipo_da_firma(b""), "vuoto")
        self.assertEqual(archivio.tipo_da_firma(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00"), "MP4/MOV")
        self.assertEqual(archivio.tipo_da_firma(b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00"), "AVIF/HEIF")
        self.assertEqual(archivio.tipo_da_firma(b"%PDF-1.7"), "PDF")
        self.assertIsNone(archivio.tipo_da_firma(b"zzzz non riconosciuto"))

    def test_entropia_vuota(self):
        self.assertIsNone(archivio._entropia(b""))
        self.assertGreater(archivio._entropia(bytes(range(256))), 7.9)

    def test_neutralizza(self):
        self.assertEqual(archivio.neutralizza("a\\b/c.txt"), ("a/b/c.txt", False))
        self.assertEqual(archivio.neutralizza("C:\\Windows\\x")[0], "Windows/x")
        self.assertEqual(archivio.neutralizza("../../etc/passwd"), ("etc/passwd", True))
        self.assertEqual(archivio.neutralizza(".."), ("", True))


class ProvaEsplora(unittest.TestCase):
    def test_zip_tar_gzip(self):
        for dati, fmt, nome in [(_zip({"a.txt": b"ciao"}), "zip", "a.zip"),
                                (_tar({"b.txt": b"mondo", "d/": b""}), "tar", "b.tar"),
                                (_gzip(b"contenuto gz", nome="orig.txt"), "gzip", "c.gz")]:
            r = archivio.esplora(dati, fmt, archivio.Limiti(), nome)
            self.assertTrue(r.espanso, fmt)
            self.assertGreaterEqual(r.n_membri, 1, fmt)

    def test_gzip_senza_nome_e_tgz(self):
        r = archivio.esplora(_gzip(b"x" * 100), "gzip", archivio.Limiti(), "dati.tgz")
        self.assertEqual(r.n_membri, 1)
        self.assertFalse(r.membri[0].percorso_interno.endswith(".tgz"))

    def test_membri_non_file_saltati(self):
        # ZIP con una voce-cartella (saltata da _voci_zip)
        rz = archivio.esplora(_zip({"sub/": b"", "sub/f.txt": b"dati"}), "zip", archivio.Limiti(), "z.zip")
        self.assertEqual({m.percorso_interno for m in rz.membri}, {"sub/f.txt"})
        # TAR con una voce-cartella (saltata da _voci_tar)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:") as t:
            d = tarfile.TarInfo("dir"); d.type = tarfile.DIRTYPE; t.addfile(d)
            ti = tarfile.TarInfo("dir/g.txt"); ti.size = 3; t.addfile(ti, io.BytesIO(b"abc"))
        rt = archivio.esplora(buf.getvalue(), "tar", archivio.Limiti(), "t.tar")
        self.assertEqual({m.percorso_interno for m in rt.membri}, {"dir/g.txt"})

    def test_formato_non_espandibile(self):
        r = archivio.esplora(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 100, "7z", archivio.Limiti(), "a.7z")
        self.assertFalse(r.espanso)
        self.assertEqual(r.n_membri, 0)

    def test_ooxml_non_espanso(self):
        docx = _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:d/>"})
        r = archivio.esplora(docx, "zip", archivio.Limiti(), "a.docx")
        self.assertFalse(r.espanso)
        self.assertEqual(r.pacchetto, "OOXML/OPC")

    def test_archivio_corrotto(self):
        r = archivio.esplora(b"PK\x03\x04 rotto", "zip", archivio.Limiti(), "x.zip")
        self.assertFalse(r.espanso)
        self.assertTrue(any("non apribile" in a for a in r.avvisi))

    def test_byte_totali_e_troncamento(self):
        dati = _zip({"a.bin": b"\x00" * 2000, "b.bin": b"\x00" * 10}, comprimi=False)
        r = archivio.esplora(dati, "zip", archivio.Limiti(byte_totali_max=1000), "x.zip")
        self.assertTrue(any("troncato" in a for a in r.avvisi))
        self.assertTrue(any("byte decompressi oltre il limite" in a for a in r.avvisi))

    def test_membro_illeggibile(self):
        # ZIP memorizzato valido, poi si corrompe un byte del contenuto: alla lettura il CRC non torna
        contenuto = b"CONTENUTODIPROVAXYZ" * 3
        dati = bytearray(_zip({"rotto.bin": contenuto}, comprimi=False))
        i = dati.find(contenuto)
        dati[i] ^= 0xFF
        r = archivio.esplora(bytes(dati), "zip", archivio.Limiti(), "x.zip")
        self.assertTrue(any("non leggibile" in a for a in r.avvisi), r.avvisi)

    def test_nome_neutralizzato_vuoto(self):
        r = archivio.esplora(_zip({"..": b"dati"}, comprimi=False), "zip", archivio.Limiti(), "x.zip")
        self.assertTrue(any("neutralizzato" in a for a in r.avvisi))
        self.assertTrue(r.membri[0].percorso_interno.startswith("membro_"))

    def test_profondita_massima(self):
        interno = _zip({"x.txt": b"y"})
        esterno = _zip({"dentro.zip": interno})
        r = archivio.esplora(esterno, "zip", archivio.Limiti(profondita_max=1), "x.zip")
        self.assertTrue(any("profondità massima" in a for a in r.avvisi))

    def test_troppi_membri(self):
        molti = _zip({f"f{i}.txt": b"x" for i in range(30)})
        r = archivio.esplora(molti, "zip", archivio.Limiti(membri_max=5), "m.zip")
        self.assertTrue(any("troppi membri" in a for a in r.avvisi))

    def test_rapporto_sospetto(self):
        dati = _zip({"bomba": b"\x00" * (4 << 20)})
        r = archivio.esplora(dati, "zip", archivio.Limiti(rapporto_max=5, rapporto_soglia=1 << 10), "b.zip")
        self.assertTrue(any("rapporto di compressione" in a for a in r.avvisi))


class ProvaEstrai(unittest.TestCase):
    def test_estrai_zip_tar_gzip(self):
        self.assertEqual(archivio.estrai_uno(_zip({"a.txt": b"ciao"}), "zip", "a.txt"), b"ciao")
        self.assertEqual(archivio.estrai_uno(_tar({"b.txt": b"mondo"}), "tar", "b.txt"), b"mondo")
        self.assertEqual(archivio.estrai_uno(_gzip(b"gzdata"), "gzip", "qualunque"), b"gzdata")

    def test_estrai_errori(self):
        with self.assertRaises(KeyError):
            archivio.estrai_uno(_zip({"a.txt": b"x"}), "zip", "manca.txt")
        with self.assertRaises(KeyError):
            archivio.estrai_uno(_tar_con_fifo(), "tar", "tubo")        # non è un file regolare
        with self.assertRaises(ValueError):
            archivio.estrai_uno(b"\x00" * 10, "7z", "x")

    def test_itera_formato_ignoto(self):
        with self.assertRaises(ValueError):
            list(archivio._itera(b"\x00", "7z"))

    def test_leggi_flusso_troncato(self):
        dati, troncato = archivio._leggi_flusso(lambda: io.BytesIO(b"x" * 100), 10)
        self.assertEqual((len(dati), troncato), (10, True))


if __name__ == "__main__":
    unittest.main(verbosity=1)
