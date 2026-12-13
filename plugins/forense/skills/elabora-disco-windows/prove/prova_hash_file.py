# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di hash-file.py con un caso sintetico e un'immagine finta (nessun dato reale, nessun Sleuth Kit).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_hash_file.py

`immagine.Immagine` è sostituita da una finta il cui `hash_flusso` restituisce hash inventati. Controlla le selezioni
(--modello, --cartelle-utente, --estensione, --con-hit, --tutto), --anche-cancellati, --dimensione-max, --rifai,
--conta, il salto di ciò che ha già lo SHA-256, l'errore di un singolo file (registrato, non fatale), la dimensione
letta diversa da quella attesa (avviso), il limite di tempo (--minuti) e gli errori fatali (partizione non enumerata,
nessun insieme scelto).
"""
import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb      # noqa: E402
import immagine    # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "hash-file.py"


class FakeImmagine:
    guasti = set()           # voci MFT per cui hash_flusso solleva
    dimensione_letta = {}    # voce_mft -> dimensione diversa da quella attesa
    chiamate = []

    def __init__(self, percorso):
        self.percorso = percorso

    def hash_flusso(self, settore, voce_mft):
        FakeImmagine.chiamate.append(voce_mft)
        if voce_mft in FakeImmagine.guasti:
            raise immagine.ErroreImmagine("icat guasto (simulato)")
        n = FakeImmagine.dimensione_letta.get(voce_mft, 100)
        return SimpleNamespace(md5="m" * 32, sha1="s" * 40, sha256=voce_mft.replace("-", "") * 8, tipo_rilevato="testo",
                               entropia=1.5, dimensione=n)


# percorso, voce_mft, dimensione, cancellato, estensione implicita dal percorso
FILE = [
    ("Users/mario/Desktop/nota.txt", "100-128-1", 100, 0),
    ("Users/mario/Downloads/setup.exe", "101-128-1", 100, 0),
    ("Users/mario/Downloads/libreria.dll", "102-128-1", 100, 0),
    ("Windows/System32/cmd.exe", "103-128-1", 100, 0),
    ("Users/mario/Documents/vecchio.txt", "104-128-1", 100, 1),
    ("Users/mario/Documents/vuoto.txt", "105-128-1", 0, 0),
    ("Users/mario/Documents/grande.iso", "106-128-1", 5000, 0),
]


class ProvaHashFile(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.caso = Path(self._d.name) / "caso"
        FakeImmagine.guasti = set()
        FakeImmagine.dimensione_letta = {}
        FakeImmagine.chiamate = []
        self.crea(enumerata=1)

    def tearDown(self):
        self._d.cleanup()

    def crea(self, enumerata):
        c = casodb.apri(self.caso, crea=True)
        img = c.aggiungi_sorgente("immagine", "disco-prova.raw")
        pid = c.aggiungi_sorgente("partizione", None, padre_id=img)
        c.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, enumerata) "
                     "VALUES (?, 'P1', 2048, 1000, 'NTFS', ?)", (pid, enumerata))
        c.imposta("partizione_principale", "P1")
        c.imposta("immagine", "disco-prova.raw")
        self.ids = {}
        for percorso, voce, dim, canc in FILE:
            self.ids[percorso] = c.aggiungi_sorgente("file", percorso, padre_id=pid, voce_mft=voce, dimensione=dim, cancellato=canc)
        c.chiudi()

    def esegui(self, *argv):
        orig_argv, orig_img = sys.argv, immagine.Immagine
        sys.argv = ["hash-file.py", "--caso", str(self.caso), *argv]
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
        righe = [r for r in out.getvalue().splitlines() if r.startswith("{")]
        return codice, (json.loads(righe[-1]) if righe else None), err.getvalue()

    def sha(self):
        c = casodb.apri(self.caso)
        try:
            return {r["percorso"]: r["sha256"] for r in c.db.execute("SELECT percorso, sha256 FROM sorgente WHERE tipo = 'file'")}
        finally:
            c.chiudi()

    def calcolati(self):
        return sorted(p for p, s in self.sha().items() if s)

    def test_selezioni(self):
        codice, r, _e = self.esegui("--cartelle-utente")
        self.assertEqual(codice, 0)
        # Users/**: i file non cancellati con dimensione > 0 (il cancellato, il vuoto e quello troppo grande restano fuori solo per cancellato/vuoto)
        self.assertEqual(self.calcolati(), ["Users/mario/Desktop/nota.txt", "Users/mario/Documents/grande.iso",
                                            "Users/mario/Downloads/libreria.dll", "Users/mario/Downloads/setup.exe"])
        self.assertEqual((r["scelti"], r["calcolati"], r["byte_letti"], r["completo"]), (4, 4, 4 * 100, True))
        c = casodb.apri(self.caso)
        riga = c.db.execute("SELECT md5, tipo_rilevato, entropia FROM sorgente WHERE percorso = 'Users/mario/Desktop/nota.txt'").fetchone()
        c.chiudi()
        self.assertEqual((riga["md5"], riga["tipo_rilevato"], riga["entropia"]), ("m" * 32, "testo", 1.5))

    def test_modello_estensione_e_con_hit(self):
        self.esegui("--modello", "Users/*/Desktop/**", "--estensione", ".EXE", "--estensione", "dll")
        self.assertEqual(self.calcolati(), ["Users/mario/Desktop/nota.txt", "Users/mario/Downloads/libreria.dll",
                                            "Users/mario/Downloads/setup.exe", "Windows/System32/cmd.exe"])
        # --con-hit: i file citati da una posizione
        c = casodb.apri(self.caso)
        c.db.execute("UPDATE sorgente SET sha256 = NULL")
        ex = c.inizia_esecuzione(fase="parser", parser="prova", ambito="P1")
        ex.chiudi()
        c.db.execute("INSERT INTO tipo_artefatto(nome, gruppo) VALUES ('Tipo', 'Nostri')")
        c.db.execute("INSERT INTO hit(tipo_id, esecuzione_id) VALUES (1, ?)", (ex.id,))
        c.db.execute("INSERT INTO posizione(hit_id, sorgente_id, tipo) VALUES (1, ?, 'file')", (self.ids["Windows/System32/cmd.exe"],))
        c.chiudi()
        self.esegui("--con-hit")
        self.assertEqual(self.calcolati(), ["Windows/System32/cmd.exe"])

    def test_tutto_cancellati_dimensione_e_rifai(self):
        _c, r, _e = self.esegui("--tutto", "--dimensione-max", "1000")
        self.assertEqual(r["scelti"], 4)             # niente cancellato, niente vuoto, niente file da 5000 byte
        _c, r, _e = self.esegui("--tutto", "--dimensione-max", "1000")
        self.assertEqual(r["scelti"], 0)             # tutti hanno già lo SHA-256
        self.assertEqual(r["calcolati"], 0)
        _c, r, _e = self.esegui("--tutto", "--anche-cancellati")
        self.assertEqual((r["scelti"], r["calcolati"]), (2, 2))      # il cancellato e il grande
        FakeImmagine.chiamate.clear()
        _c, r, _e = self.esegui("--tutto", "--rifai", "--anche-cancellati")
        self.assertEqual(r["scelti"], 6)
        self.assertEqual(len(FakeImmagine.chiamate), 6)

    def test_conta_senza_calcolare(self):
        codice, r, _e = self.esegui("--tutto", "--conta")
        self.assertEqual((codice, r["file"], r["byte"]), (0, 5, 5000 + 400))
        self.assertEqual(FakeImmagine.chiamate, [])
        self.assertEqual(self.calcolati(), [])

    def test_errore_su_un_file_e_dimensione_diversa(self):
        FakeImmagine.guasti = {"101-128-1"}
        FakeImmagine.dimensione_letta = {"102-128-1": 60}
        codice, r, _e = self.esegui("--cartelle-utente", "--processi", "0")
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_errori"], 1)
        self.assertEqual(r["n_avvisi"], 2)      # libreria.dll (60 invece di 100) e grande.iso (100 invece di 5000)
        self.assertEqual(r["calcolati"], 3)
        self.assertNotIn("Users/mario/Downloads/setup.exe", self.calcolati())

    def test_scrive_a_pacchi_da_500(self):
        c = casodb.apri(self.caso)
        pid = c.partizione()["sorgente_id"]
        c.aggiungi_sorgenti([{"tipo": "file", "padre_id": pid, "percorso": f"Users/mario/Temp/f{i}.tmp", "voce_mft": f"{1000 + i}-128-1",
                              "dimensione": 100} for i in range(520)])
        c.chiudi()
        _c, r, _e = self.esegui("--modello", "Users/mario/Temp/*")
        self.assertEqual((r["scelti"], r["calcolati"]), (520, 520))

    def test_limite_di_tempo(self):
        # 0.0001 minuti = 6 ms: si fa scadere la scadenza prima di cominciare
        import time
        orig = time.monotonic
        base = orig()
        valori = iter([base, base + 1000] + [base + 2000] * 50)
        time.monotonic = lambda: next(valori, base + 5000)
        try:
            _c, r, _e = self.esegui("--cartelle-utente", "--minuti", "1", "--processi", "1")
        finally:
            time.monotonic = orig
        self.assertFalse(r["completo"])
        self.assertGreater(r["rimasti"], 0)
        self.assertIn("interrotto per limite di tempo", r["nota"])

    def test_errori_fatali(self):
        codice, _r, err = self.esegui()
        self.assertEqual(codice, 2)
        self.assertIn("scegliere un insieme", err)
        self.scrivi_non_enumerata()
        codice, _r, err = self.esegui("--tutto")
        self.assertEqual(codice, 1)
        self.assertIn("non è stata enumerata", err)

    def scrivi_non_enumerata(self):
        c = casodb.apri(self.caso)
        c.db.execute("UPDATE partizione SET enumerata = 0")
        c.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
