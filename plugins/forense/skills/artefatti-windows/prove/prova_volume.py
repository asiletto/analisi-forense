# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser "File System Information".

    uv run plugins/forense/skills/artefatti-windows/prove/prova_volume.py

Il parser legge da un'immagine (fsstat, icat): qui si provano le funzioni pure su un settore d'avvio NTFS e una
mappa dei cluster sintetici; la prova sull'immagine reale sta fuori dal repository (collaudo contro lo strumento di riferimento).
"""
import importlib.util
import runpy
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402

spec = importlib.util.spec_from_file_location("volume", nc.SCRIPTS / "volume.py")
vol = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vol)


def boot(bps=512, spc=8, totali=1000, seriale=0x00AB_CDEF_0123_4567):
    b = bytearray(512)
    b[3:11] = b"NTFS    "
    struct.pack_into("<HB", b, 0x0B, bps, spc)
    struct.pack_into("<Q", b, 0x28, totali)
    struct.pack_into("<Q", b, 0x48, seriale)
    return bytes(b)


class ProvaVolume(unittest.TestCase):
    def test_boot_ntfs(self):
        d = vol.decodifica_boot_ntfs(boot())
        self.assertEqual((d["bps"], d["spc"], d["totali"], d["seriale"]), (512, 8, 1000, "00ABCDEF01234567"))

    def test_boot_senza_firma(self):
        with self.assertRaises(ValueError):
            vol.decodifica_boot_ntfs(bytes(512))

    def test_cluster_liberi(self):
        # 20 cluster: byte 0 tutto usato (8), byte 1 = 0x0F (4 usati, 4 liberi), byte 2: contano solo i 4 bit bassi (usati)
        bitmap = bytes([0xFF, 0x0F, 0xFF])
        self.assertEqual(vol.cluster_liberi(bitmap, 20), 4)

    def test_cluster_liberi_mappa_grande(self):
        # oltre 4096 byte interi si usa il ramo int.from_bytes(...).bit_count()
        totali = 8 * 5000                      # 5000 byte interi
        bitmap = b"\xFF" * 5000 + b"\x00"      # tutti usati, piu' un byte di guardia
        self.assertEqual(vol.cluster_liberi(bitmap, totali), 0)

    def test_boot_serial_potenza_due(self):
        # spc > 0x80: codifica a potenza di due (cluster molto grandi) -> riga 75
        b = bytearray(boot())
        struct.pack_into("<HB", b, 0x0B, 512, 0xF6)   # 1 << (256 - 246) = 1024
        d = vol.decodifica_boot_ntfs(bytes(b))
        self.assertEqual(d["spc"], 1 << 10)

    def test_boot_geometria_nulla(self):
        # bps nullo con firma valida -> riga 73
        b = bytearray(boot())
        struct.pack_into("<HB", b, 0x0B, 0, 8)
        with self.assertRaises(ValueError):
            vol.decodifica_boot_ntfs(bytes(b))


# --- Prova del corpo principale `elabora` con sorgenti e immagine sintetiche (nessuna evidenza) ---

class _FakeDb:
    def __init__(self, righe):
        self._righe = righe

    def execute(self, sql, *a):
        return self

    def fetchall(self):
        return self._righe


class _FakeCaso:
    def __init__(self, righe):
        self.db = _FakeDb(righe)

    def definisci_tipo(self, *a, **k):
        return "TIPO"

    def percorso_immagine(self):
        return "/non/esiste/evidenza.sintetica"


class _FakeEs:
    def __init__(self, hit_solleva=False):
        self.hit_solleva = hit_solleva
        self.hits = []
        self.errori = []
        self.ingressi = 0

    def conta_ingresso(self, n=1):
        self.ingressi += n

    def hit(self, tipo, valori, sorgente_id, posizione="file", valore_posizione=None,
            scostamento=None, **k):
        if self.hit_solleva:
            raise RuntimeError("hit non registrabile (prova)")
        self.hits.append(dict(valori))
        return len(self.hits)

    def errore(self, messaggio, sorgente_id=None, dove=None, eccezione=None):
        self.errori.append((messaggio, dove, eccezione))


def _fake_immagine(dati):
    class _Img:
        def __init__(self, percorso):
            pass

        def leggi(self, settore, voce, massimo):
            return dati[voce]
    return _Img


def _riga(**kw):
    base = {"partizione_id": 1, "sigla": "P1", "settore_inizio": 2048, "n_settori": 1000,
            "byte_settore": 512, "etichetta": None, "file_system": None, "sorgente_id": 7}
    base.update(kw)
    return base


class ProvaElabora(unittest.TestCase):
    def test_ntfs(self):
        dati = {"7": boot(bps=512, spc=8, totali=1000), "6": bytes(32)}
        es = _FakeEs()
        caso = _FakeCaso([_riga(sigla="P1", file_system="NTFS")])
        with mock.patch.object(vol.immagine, "Immagine", _fake_immagine(dati)):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(es.errori, [])
        self.assertEqual(len(es.hits), 1)
        h = es.hits[0]
        self.assertEqual(h["File System"], "Microsoft NTFS")
        self.assertEqual(h["Sectors per cluster"], 8)
        self.assertEqual(h["Total Sectors"], 1000)
        self.assertEqual(h["Total Clusters"], 125)       # 1000 // 8
        self.assertEqual(h["Free Clusters"], 125)        # bitmap tutta a zero
        self.assertEqual(h["Full Volume Serial Number"], "ABCDEF01234567")
        self.assertEqual(h["Volume Serial Number"], "01234567")

    def test_fat(self):
        testo = ("File System Type: FAT32\n"
                 "Volume ID: 0x12345678\n"
                 "Volume Label (Root Directory): DATI\n"
                 "Cluster Size: 2048\n"
                 "Total Cluster Range: 2 - 101\n"
                 "Free Sector Count (FS Info): 40\n")

        class _R:
            returncode = 0
            stdout = testo.encode()
            stderr = b""

        es = _FakeEs()
        caso = _FakeCaso([_riga(sigla="P2", file_system="FAT32", byte_settore=512)])
        with mock.patch.object(vol.immagine, "Immagine", _fake_immagine({})), \
                mock.patch.object(vol.subprocess, "run", lambda *a, **k: _R()):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(es.errori, [])
        self.assertEqual(len(es.hits), 1)
        h = es.hits[0]
        self.assertEqual(h["File System"], "Microsoft FAT32")
        self.assertEqual(h["Sectors per cluster"], 4)       # 2048 // 512
        self.assertEqual(h["Volume Serial Number"], "12345678")
        self.assertEqual(h["Volume Name"], "DATI")
        self.assertEqual(h["Total Clusters"], 100)          # 101 - 2 + 1
        self.assertEqual(h["Free Clusters"], 10)            # 40 // 4

    def test_fat_etichette_vuote(self):
        # uscita reale di fsstat (TSK 4.12) su un FAT16 senza etichette: la riga vuota non deve
        # "rubare" la riga dopo (prima risultava Volume Name = "File System Type Label: FAT16")
        testo = ("File System Type: FAT16\n"
                 "\n"
                 "OEM Name: MSDOS5.0\n"
                 "Volume ID: 0xa0b1c2d3\n"
                 "Volume Label (Boot Sector):\n"
                 "Volume Label (Root Directory):\n"
                 "File System Type Label: FAT16   \n"
                 "Cluster Size: 2048\n")

        class _R:
            returncode = 0
            stdout = testo.encode()
            stderr = b""

        es = _FakeEs()
        caso = _FakeCaso([_riga(sigla="P1", file_system="FAT16", byte_settore=512)])
        with mock.patch.object(vol.immagine, "Immagine", _fake_immagine({})), \
                mock.patch.object(vol.subprocess, "run", lambda *a, **k: _R()):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(es.errori, [])
        self.assertIsNone(es.hits[0]["Volume Name"])
        self.assertEqual(es.hits[0]["Volume Serial Number"], "A0B1C2D3")

    def test_senza_file_system(self):
        es = _FakeEs()
        caso = _FakeCaso([_riga(sigla="P3", file_system=None, settore_inizio=100, n_settori=50)])
        # nessuna lettura dell'immagine su questo ramo, ma Immagine viene costruita
        with mock.patch.object(vol.immagine, "Immagine", _fake_immagine({})):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(es.errori, [])
        self.assertEqual(len(es.hits), 1)
        h = es.hits[0]
        self.assertEqual(h["Partizione"], "P3")
        self.assertEqual(h["Total Sectors"], 50)
        self.assertEqual(h["Ending Sector"], 150)

    def test_errore_con_hit_di_ripiego(self):
        # lettura NTFS che fallisce: va negli errori, ma salva comunque i dati della tabella
        class _ImgRotta:
            def __init__(self, percorso):
                pass

            def leggi(self, settore, voce, massimo):
                raise OSError("icat non disponibile (prova)")

        es = _FakeEs()
        caso = _FakeCaso([_riga(sigla="P1", file_system="NTFS")])
        with mock.patch.object(vol.immagine, "Immagine", _ImgRotta):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(len(es.errori), 1)
        self.assertEqual(len(es.hits), 1)                   # hit di ripiego riuscito
        self.assertEqual(es.hits[0]["Partizione"], "P1")

    def test_errore_e_hit_non_registrabile(self):
        # ogni hit solleva: sia quello principale sia quello di ripiego -> due errori
        es = _FakeEs(hit_solleva=True)
        caso = _FakeCaso([_riga(sigla="P1", file_system=None)])
        with mock.patch.object(vol.immagine, "Immagine", _fake_immagine({})):
            vol.elabora(caso, es, ["$MFT"], None)
        self.assertEqual(len(es.hits), 0)
        self.assertEqual(len(es.errori), 2)                 # "non leggibile" + "non registrabile"


class ProvaFsstat(unittest.TestCase):
    def test_fsstat_errore(self):
        class _R:
            returncode = 1
            stdout = b""
            stderr = b"fsstat: offset fuori dal disco"

        with mock.patch.object(vol.subprocess, "run", lambda *a, **k: _R()):
            with self.assertRaises(RuntimeError):
                vol._fsstat("/non/esiste.img", 2048)


class ProvaMain(unittest.TestCase):
    def test_blocco_main(self):
        # esegue il modulo come __main__ (riga 163) con `avvia` neutralizzato
        with mock.patch.object(vol.parser_comune, "avvia", return_value=0):
            with mock.patch.object(sys, "argv", ["volume.py"]):
                with self.assertRaises(SystemExit) as cm:
                    runpy.run_path(str(nc.SCRIPTS / "volume.py"), run_name="__main__")
        self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
