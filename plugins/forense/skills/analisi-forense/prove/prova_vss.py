# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di vss.py con moduli finti pyvshadow, pytsk3 e pyewf (nessuna libreria nativa, nessuna immagine reale).

    uv run plugins/forense/skills/analisi-forense/prove/prova_vss.py

I moduli finti vanno in `sys.modules`: `pyvshadow.volume` legge dal file "partizione" che vss.py gli passa (così si prova
anche la sostituzione del settore di avvio), `pytsk3` espone un piccolo file system inventato (cartelle, file, un
flusso con nome, una voce senza metadati). Controlla info, fls, ls, cat per percorso e per voce (con e senza flusso), la
lettura da immagine grezza e da E01, il tubo chiuso e tutti i messaggi d'errore (moduli mancanti, immagine assente,
nessuna copia shadow, copia inesistente, flusso non trovato, lettura incompleta).
"""
import contextlib
import io
import runpy
import sys
import tempfile
import types
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "vss.py"
MODULI = ("pyvshadow", "pytsk3", "pyewf")

TIPO_DIR, TIPO_FILE = 2, 1
CONTENUTO = {"Users/mario/nota.txt": b"contenuto inventato\n" * 3, "pagefile": b"x" * 10}


def meta(tipo, addr, size, t=1590969600):
    return types.SimpleNamespace(type=tipo, addr=addr, size=size, crtime=t, mtime=t + 60, atime=0)


class Voce:
    def __init__(self, nome, m, contenuto=None, figli=None, attributi=(), troncato=False):
        self.info = types.SimpleNamespace(name=types.SimpleNamespace(name=nome), meta=m)
        self.contenuto, self.figli, self.attributi, self.troncato = contenuto, figli, attributi, troncato
        self.read_calls = []

    def as_directory(self):
        if self.figli is None:
            raise OSError("non è una cartella")
        return self.figli

    def read_random(self, off, size, *extra):
        self.read_calls.append(extra)
        if self.troncato:
            return b""
        return self.contenuto[off:off + size]

    def __iter__(self):
        return iter(self.attributi)


def albero():
    nota = Voce(b"nota.txt", meta(TIPO_FILE, 40, len(CONTENUTO["Users/mario/nota.txt"])), CONTENUTO["Users/mario/nota.txt"])
    mario = Voce(b"mario", meta(TIPO_DIR, 20, 0), figli=[Voce(b".", None), nota])
    users = Voce(b"Users", meta(TIPO_DIR, 10, 0), figli=[Voce(b"..", None), mario])
    rotta = Voce(b"rotta", meta(TIPO_DIR, 11, 0), figli=None)               # as_directory solleva: ignorata
    senza_meta = Voce("senza-meta-é".encode(), None)
    giro = Voce(b"giro", meta(TIPO_DIR, 10, 0), figli=[])                    # stessa voce di Users: già vista
    attr = [types.SimpleNamespace(info=types.SimpleNamespace(name=None, size=3, type=1, id=0)),
            types.SimpleNamespace(info=types.SimpleNamespace(name=b"$J", size=5, type=2, id=4))]
    usn = Voce(b"$UsnJrnl", meta(TIPO_FILE, 99, 5), b"ABCDE", attributi=attr)
    pagefile = Voce(b"pagefile", meta(TIPO_FILE, 50, 20), CONTENUTO["pagefile"], troncato=False)   # dichiara 20, ne ha 10
    return {"/": [users, rotta, senza_meta, giro, usn, pagefile],
            "Users": [mario], "Users/mario": mario.figli, "voci": {40: nota, 99: usn, 50: pagefile},
            "file": {"Users/mario/nota.txt": nota, "pagefile": pagefile}}


class FinteStore:
    identifier = "{00000000-0000-0000-0000-00000000prov}"
    creation_time = "2020-06-01 10:00:00"
    size = 1 << 20

    def __init__(s):
        s.pos = 0

    def seek(s, o):
        s.pos = o

    def read(s, n):
        return b"\x00" * n


def installa_finti(struttura, avvio_letture=None, apre_con_errore=None, copie=2):
    import contextlib as _c
    pyvshadow = types.ModuleType("pyvshadow")

    class Volume:
        number_of_stores = copie

        def open_file_object(s, f):
            if apre_con_errore:
                raise OSError(apre_con_errore)
            # la libreria legge il settore di avvio e, se la partizione è più grande, cerca la copia subito dopo la fine
            f.seek(0)
            assert f.tell() == 0 and f.get_offset() == 0
            b0 = f.read(512)
            fine = int.from_bytes(b0[0x28:0x30], "little") * 512
            assert f.get_size() > 0
            f.seek(fine + 512)
            avvio_letture.append(f.read(512))
            f.seek(fine)
            avvio_letture.append(f.read(512))
            f.seek(-512, 2)
            f.seek(0)
            f.seek(100, 1)
            f.seek(600)
            avvio_letture.append(f.read(100))      # lettura qualunque (non 512 byte): nessuna sostituzione

        def get_store(s, i):
            return FinteStore()
    pyvshadow.volume = Volume

    pytsk3 = types.ModuleType("pytsk3")
    pytsk3.TSK_IMG_TYPE_EXTERNAL = 0
    pytsk3.TSK_FS_META_TYPE_DIR = TIPO_DIR

    class Img_Info:
        def __init__(s, url="", type=0):
            s.url = url

    class FS_Info:
        def __init__(s, img):
            s.img = img
            img.read(0, 16)
            assert img.get_size() > 0
            img.close()

        def open_dir(s, percorso):
            chiave = percorso.strip("/") or "/"
            if chiave not in struttura:
                raise OSError("cartella inesistente: %s" % percorso)
            return iter(struttura[chiave])

        def open(s, percorso):
            return struttura["file"][percorso]

        def open_meta(s, n):
            return struttura["voci"][n]
    pytsk3.Img_Info, pytsk3.FS_Info = Img_Info, FS_Info

    pyewf = types.ModuleType("pyewf")
    pyewf.glob = lambda p: [p]

    class Handle:
        def open(s, nomi):
            s.f = open(nomi[0], "rb")

        def seek(s, o):
            s.f.seek(o)

        def read(s, n):
            return s.f.read(n)

        def get_media_size(s):
            return Path(s.f.name).stat().st_size
    pyewf.handle = Handle
    for nome, m in (("pyvshadow", pyvshadow), ("pytsk3", pytsk3), ("pyewf", pyewf)):
        sys.modules[nome] = m


class ProvaVss(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.salvati = {m: sys.modules.get(m) for m in MODULI}
        self.struttura = albero()
        self.avvio = []
        installa_finti(self.struttura, self.avvio)
        # immagine "grezza": settore di avvio NTFS che dichiara 4 settori; la partizione ne ha di più
        self.img = self.dir / "disco-prova.raw"
        avvio = bytearray(512)
        avvio[0x28:0x30] = (4).to_bytes(8, "little")
        avvio[3:11] = b"NTFS    "
        self.img.write_bytes(bytes(avvio) + b"\x00" * (512 * 40))

    def tearDown(self):
        for m, v in self.salvati.items():
            if v is None:
                sys.modules.pop(m, None)
            else:
                sys.modules[m] = v
        self._d.cleanup()

    def esegui(self, *argv, immagine=None):
        orig = (sys.argv, sys.stdout)
        sys.argv = ["vss.py", str(immagine or self.img), *argv]
        out, err, codice = io.BytesIO(), io.StringIO(), 0
        sys.stdout = io.TextIOWrapper(out, encoding="utf-8", write_through=True)
        try:
            with contextlib.redirect_stderr(err):
                try:
                    runpy.run_path(str(SCRIPT), run_name="__main__")
                except SystemExit as e:
                    codice = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                    if isinstance(e.code, str):
                        err.write(e.code)
            sys.stdout.flush()
        finally:
            sys.stdout.detach()
            sys.argv, sys.stdout = orig
        return codice, out.getvalue(), err.getvalue()

    def test_info(self):
        codice, out, err = self.esegui("0", "1", "info")
        righe = out.decode().splitlines()
        self.assertEqual(codice, 0)
        self.assertEqual(len(righe), 2)
        self.assertTrue(righe[0].startswith("1 {00000000-0000-0000-0000-00000000prov} 2020-06-01 10:00:00 1048576"))
        self.assertIn("2 copie shadow", err)
        # il settore di avvio primario sostituisce gli zeri dopo la fine del volume dichiarato (4 settori = 2048 byte)
        self.assertTrue(self.avvio[0].startswith(b"\x00" * 3 + b"NTFS"))
        self.assertTrue(self.avvio[1].startswith(b"\x00" * 3 + b"NTFS"))
        self.assertEqual(self.avvio[2], b"\x00" * 100)

    def test_fls_e_ls(self):
        _c, out, _e = self.esegui("0", "1", "fls")
        righe = out.decode().splitlines()
        self.assertIn("d\t10\t0\t2020-06-01T00:00:00Z\t2020-06-01T00:01:00Z\t-\tUsers", righe)
        self.assertIn("r\t40\t60\t2020-06-01T00:00:00Z\t2020-06-01T00:01:00Z\t-\tUsers/mario/nota.txt", righe)
        self.assertIn("?\t-\t-\t-\t-\t-\tsenza-meta-é", righe)
        self.assertTrue(any(r.endswith("\tgiro") for r in righe))
        _c, out, _e = self.esegui("0", "1", "ls", "Users/mario")
        self.assertEqual(len(out.decode().splitlines()), 2)       # "." escluso solo da fls: qui c'è anche la voce senza metadati
        self.assertTrue(out.decode().splitlines()[1].endswith("\tnota.txt"))

    def test_cat_per_percorso_e_per_voce(self):
        codice, out, _e = self.esegui("0", "1", "cat", "Users/mario/nota.txt")
        self.assertEqual((codice, out), (0, CONTENUTO["Users/mario/nota.txt"]))
        codice, out, _e = self.esegui("0", "1", "cat", "40")
        self.assertEqual(out, CONTENUTO["Users/mario/nota.txt"])
        # flusso con nome
        codice, out, _e = self.esegui("0", "1", "cat", "99", "$J")
        self.assertEqual((codice, out), (0, b"ABCDE"))
        self.assertEqual(self.struttura["voci"][99].read_calls, [(2, 4)])      # tipo e identificativo del flusso $J
        codice, _o, err = self.esegui("0", "1", "cat", "99", "$Z")
        self.assertEqual(codice, 1)
        self.assertIn("flusso $Z non trovato nella voce 99", err)
        # il file ha meno byte di quelli dichiarati: avviso
        codice, out, err = self.esegui("0", "1", "cat", "pagefile")
        self.assertEqual(out, CONTENUTO["pagefile"])
        self.assertIn("ATTENZIONE: letti 10 byte su 20", err)
        # lettura che non restituisce nulla
        self.struttura["file"]["pagefile"].troncato = True
        codice, out, err = self.esegui("0", "1", "cat", "pagefile")
        self.assertEqual(out, b"")
        self.assertIn("letti 0 byte su 20", err)

    def test_errori_di_uso(self):
        codice, _o, err = self.esegui("0", "1", "ls")
        self.assertEqual(codice, 2)
        self.assertIn("ls vuole un percorso", err)
        codice, _o, err = self.esegui("0", "1", "cat", "Users/mario/nota.txt", "$J")
        self.assertIn("richiede il numero di voce", err)
        codice, _o, err = self.esegui("0", "3", "fls")
        self.assertIn("copia 3 inesistente: le copie sono 2", err)
        codice, _o, err = self.esegui("0", "1", "info", immagine=self.dir / "assente.raw")
        self.assertIn("immagine non trovata", err)

    def test_volume_senza_copie_shadow(self):
        installa_finti(self.struttura, self.avvio, apre_con_errore="firma VSS assente")
        codice, _o, err = self.esegui("0", "1", "info")
        self.assertEqual(codice, 1)
        self.assertIn("nessun volume con copie shadow al settore 0: firma VSS assente", err)

    def test_immagine_e01(self):
        e01 = self.dir / "disco-prova.E01"
        e01.write_bytes(self.img.read_bytes())
        codice, out, _e = self.esegui("0", "1", "info", immagine=e01)
        self.assertEqual(codice, 0)
        self.assertEqual(len(out.decode().splitlines()), 2)

    def test_moduli_mancanti(self):
        sys.modules["pytsk3"] = None
        codice, _o, err = self.esegui("0", "1", "info")
        self.assertEqual(codice, 1)
        self.assertIn("manca un modulo (pytsk3)", err)
        installa_finti(self.struttura, self.avvio)
        sys.modules["pyewf"] = None
        e01 = self.dir / "x.ex01"
        e01.write_bytes(b"")
        codice, _o, err = self.esegui("0", "1", "info", immagine=e01)
        self.assertEqual(codice, 1)
        self.assertIn("manca il modulo pyewf", err)

    def test_tubo_chiuso(self):
        class Rotto(io.TextIOBase):
            def write(self, _s):
                raise BrokenPipeError

        orig = (sys.argv, sys.stdout)
        sys.argv = ["vss.py", str(self.img), "0", "1", "fls"]
        sys.stdout = Rotto()
        try:
            with self.assertRaises(SystemExit) as c:
                runpy.run_path(str(SCRIPT), run_name="__main__")
        finally:
            sys.argv, sys.stdout = orig
        self.assertEqual(c.exception.code, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
