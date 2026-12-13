# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di enumera.py con dati sintetici (nessun dato reale, nessun TSK: fls è finto).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_enumera.py

Non invoca Sleuth Kit. Il bodyfile è un elenco inventato nel formato `fls -r -m` (file, cartella, flusso
alternativo, cancellati, realloc, orfani, righe $FILE_NAME). Controlla: l'enumerazione da un bodyfile già
pronto (conteggi per tipo, cancellati e orfani, nessun doppione al rilancio); la generazione del bodyfile
quando manca (con `immagine.Immagine` sostituita da una finta che scrive l'elenco); il riuso di un bodyfile
già presente nella cartella log; la partizione predefinita; e i rami d'errore (bodyfile inesistente).
"""
import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import casodb      # noqa: E402
import immagine    # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "enumera.py"

# Bodyfile sintetico (MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime), date in secondi epoch.
T = 1700000000
BODYFILE = "\n".join([
    f"0|C:/Windows|100-144-1|d/drwxrwxrwx|0|0|4096|{T}|{T}|{T}|{T}",
    f"0|C:/Windows/notepad.exe|101-128-1|r/rrwxrwxrwx|0|0|1000|{T}|{T}|{T}|{T}",
    f"0|C:/Windows/notepad.exe ($FILE_NAME)|101-144-2|r/rrwxrwxrwx|0|0|1000|{T}|{T}|{T}|{T}",
    f"0|C:/Windows/notepad.exe:Zone.Identifier|101-128-3|r/rrwxrwxrwx|0|0|26|{T}|{T}|{T}|{T}",
    f"0|C:/Users/mario/secret.txt (deleted)|200-128-1|r/rrwxrwxrwx|0|0|512|{T}|{T}|{T}|{T}",
    f"0|C:/tmp/vecchio.dat (deleted-realloc)|201-128-1|r/rrwxrwxrwx|0|0|64|{T}|{T}|{T}|{T}",
    f"0|$OrphanFiles/orfano.dat|300-128-1|r/rrwxrwxrwx|0|0|128|{T}|{T}|{T}|{T}",
    "",
]) + "\n"


class FakeImmagine:
    """Finta immagine: bodyfile() scrive l'elenco sintetico senza chiamare fls."""
    def __init__(self, percorso):
        self.percorso = Path(percorso)

    def bodyfile(self, settore, destinazione):
        Path(destinazione).write_text(BODYFILE, encoding="utf-8")
        return BODYFILE.count("\n")


def esegui(argv, con_fake=False):
    orig_argv, orig_img = sys.argv, immagine.Immagine
    sys.argv = ["enumera.py", *argv]
    if con_fake:
        immagine.Immagine = FakeImmagine
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else 1
    finally:
        sys.argv, immagine.Immagine = orig_argv, orig_img
    return codice, out.getvalue(), err.getvalue()


class ProvaEnumera(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.cartella = self.base / "caso"
        caso = casodb.apri(self.cartella, crea=True)
        radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
        part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system) "
                        "VALUES (?, 'P1', 2048, 100000, 512, 'NTFS')", (part,))
        caso.imposta("partizione_principale", "P1")
        caso.imposta("immagine", "/evidenza/img.E01")
        caso.chiudi()

    def tearDown(self):
        self._d.cleanup()

    def conteggi(self):
        caso = casodb.apri(self.cartella, sola_lettura=True)
        per_tipo = {r[0]: r[1] for r in caso.db.execute("SELECT tipo, count(*) FROM sorgente GROUP BY tipo")}
        canc = caso.db.execute("SELECT count(*) FROM sorgente WHERE cancellato <> 0").fetchone()[0]
        enum = caso.db.execute("SELECT enumerata FROM partizione WHERE sigla = 'P1'").fetchone()[0]
        caso.chiudi()
        return per_tipo, canc, enum

    def test_da_bodyfile_esistente(self):
        bf = self.base / "bodyfile.txt"
        bf.write_text(BODYFILE, encoding="utf-8")
        codice, out, err = esegui(["--caso", str(self.cartella), "--partizione", "P1", "--bodyfile", str(bf)])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        # file: notepad.exe, secret.txt, vecchio.dat, orfano.dat (la riga $FILE_NAME non è una voce)
        self.assertEqual(r["file"], 4)
        self.assertEqual(r["cartella"], 1)             # C:/Windows
        self.assertEqual(r["ads"], 1)                  # notepad.exe:Zone.Identifier
        self.assertEqual(r["cancellati"], 2)           # secret.txt (deleted) + vecchio.dat (deleted-realloc)
        self.assertEqual(r["orfani"], 1)               # $OrphanFiles/orfano.dat
        self.assertEqual(r["voci_inserite"], r["file"] + r["cartella"] + r["ads"])
        per_tipo, canc, enum = self.conteggi()
        self.assertEqual(canc, 2)
        self.assertEqual(enum, 1)                       # partizione marcata enumerata

    def test_volume_apfs_due_punti_nel_nome(self):
        # su APFS ':' è un carattere normale del nome: il file non è un flusso alternativo
        caso = casodb.apri(self.cartella)
        caso.db.execute("UPDATE partizione SET file_system = 'APFS' WHERE sigla = 'P1'")
        caso.chiudi()
        bf = self.base / "apfs.txt"
        bf.write_text(f"0|/Users/mario/a:b.txt|40|r/rrw-r--r--|99|99|24|{T}|{T}|{T}|{T}\n"
                      f"0|/Users/mario|34|d/drwxr-xr-x|99|99|0|{T}|{T}|{T}|{T}\n", encoding="utf-8")
        codice, out, err = esegui(["--caso", str(self.cartella), "--partizione", "P1", "--bodyfile", str(bf)])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual((r["file"], r["cartella"], r["ads"]), (1, 1, 0))

    def test_volume_fat_date_e_cancellati(self):
        # FAT: date in ora locale (senza fuso: colonne UTC vuote), cancellato analizzato (qui: cluster iniziale riusato = Bassa)
        caso = casodb.apri(self.cartella)
        caso.db.execute("UPDATE partizione SET file_system = 'FAT16', byte_cluster = 512 WHERE sigla = 'P1'")
        caso.chiudi()
        bf = self.base / "fat.txt"
        bf.write_text(f"0|/nota.txt|5|r/rrwxrwxrwx|0|0|600|{T}|{T}|0|{T}\n"
                      f"0|/_ancellato.doc (deleted)|9|r/rrwxrwxrwx|0|0|1000|{T}|{T}|0|{T}\n", encoding="utf-8")

        class FatFinta(FakeImmagine):
            def testo_istat(self, settore, voce):
                return "Size: 1000\n\nSectors:\n100 101\n"

            def testo_blkstat(self, settore, indirizzo):
                return f"Sector: {indirizzo}\nAllocated\n"

        orig = immagine.Immagine
        immagine.Immagine = FatFinta
        try:
            codice, out, err = esegui(["--caso", str(self.cartella), "--partizione", "P1", "--bodyfile", str(bf)])
        finally:
            immagine.Immagine = orig
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["fat"]["date"]["locale_senza_fuso"], 2)
        self.assertEqual(r["fat"]["cancellati"]["Bassa"], 1)
        caso = casodb.apri(self.cartella, sola_lettura=True)
        riga = caso.db.execute("SELECT modificato_utc, cancellato FROM sorgente WHERE nome = '_ancellato.doc'").fetchone()
        caso.chiudi()
        self.assertEqual((riga[0], riga[1]), (None, 2))

    def test_rilancio_non_duplica(self):
        bf = self.base / "bodyfile.txt"
        bf.write_text(BODYFILE, encoding="utf-8")
        esegui(["--caso", str(self.cartella), "--bodyfile", str(bf)])     # senza --partizione: la principale
        prima, _, _ = self.conteggi()
        r2 = json.loads(esegui(["--caso", str(self.cartella), "--bodyfile", str(bf)])[1])
        self.assertEqual(r2["voci_inserite"], 0)                          # niente di nuovo
        dopo, _, _ = self.conteggi()
        self.assertEqual(prima, dopo)

    def test_genera_bodyfile_con_fls_finto(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--partizione", "P1"], con_fake=True)
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["file"] + r["cartella"] + r["ads"], r["voci_inserite"])
        self.assertTrue(r["bodyfile"].endswith("bodyfile-P1.txt"))        # salvato nella cartella log
        self.assertTrue(Path(r["bodyfile"]).is_file())

    def test_riusa_bodyfile_log_esistente(self):
        # un bodyfile già presente nella cartella log non viene rigenerato
        caso = casodb.apri(self.cartella)
        log = caso.cartella_log
        caso.chiudi()
        log.mkdir(parents=True, exist_ok=True)
        (log / "bodyfile-P1.txt").write_text(BODYFILE, encoding="utf-8")
        # Immagine NON sostituita: se provasse a generarlo chiamerebbe TSK e fallirebbe
        codice, out, err = esegui(["--caso", str(self.cartella), "--partizione", "P1"], con_fake=False)
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["file"], 4)

    def test_errore_bodyfile_inesistente(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--bodyfile", str(self.base / "manca.txt")])
        self.assertEqual(codice, 1)
        self.assertIn("bodyfile non trovato", err)


if __name__ == "__main__":
    unittest.main(verbosity=1)
