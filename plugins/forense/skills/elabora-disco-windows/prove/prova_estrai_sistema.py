# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di estrai-sistema.py con dati solo sintetici (nessun dato reale, nessun TSK: lib/immagine.Immagine è finta).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_estrai_sistema.py

estrai-sistema legge dal caso le sorgenti candidate (i modelli dei gruppi di estrazione.toml e degli ingressi dei
parser, oppure quelli chiesti con --gruppo/--modello), e per ognuna chiede a `immagine.Immagine.estrai` di copiarla
in CASO/estratti/<sigla>/. Qui `immagine.Immagine` è sostituita da una finta (come in prova_immagine.py /
prova_volume.py) che scrive contenuti inventati e, a comando, rifiuta un tipo non ammesso (NonAmmesso) o fallisce
(ErroreImmagine). Nessuna evidenza reale, nessuna rete, nessun eseguibile vero: il file "da rifiutare" è solo una
voce del caso per cui la finta solleva NonAmmesso. Le scritture avvengono solo in cartelle temporanee.

Copre: elenco (--elenca), estrazione riuscita, rifiuto, file troppo grande, file vuoto, errore di icat, collegamento
simbolico (collegamento_a), ripresa (già estratti / già rifiutati), limite di tempo (file rimasti), le opzioni
--gruppo/--modello e i rami d'errore (partizione non enumerata, gruppo sconosciuto, caso assente) con i codici d'uscita.
"""
import contextlib
import hashlib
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

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "estrai-sistema.py"

# Comportamento della finta, per percorso sul volume: 'ok' (scrive), 'rifiuta' (NonAmmesso), 'errore' (ErroreImmagine).
COMPORTAMENTO: dict[str, str] = {}
CONTENUTO: dict[str, bytes] = {}
CONTENUTO_PREDEFINITO = b"regf" + bytes(60)      # una finta hive, tipo ammesso


class FakeImmagine:
    """Finta immagine: `estrai` scrive su disco un contenuto inventato senza chiamare Sleuth Kit."""

    def __init__(self, percorso):
        self.percorso = Path(percorso)

    def estrai(self, settore, voce_mft, percorso_volume, destinazione, collegamento_a=None):
        destinazione = Path(destinazione)
        if collegamento_a is not None:                       # collegamento simbolico: si scrive il bersaglio
            dati = collegamento_a.encode("utf-8")
            destinazione.parent.mkdir(parents=True, exist_ok=True)
            destinazione.write_bytes(dati)
            return self._esito("collegamento", dati)
        comportamento = COMPORTAMENTO.get(percorso_volume, "ok")
        if comportamento == "rifiuta":
            raise immagine.NonAmmesso(f"{percorso_volume}: tipo non ammesso su disco: leggere solo in flusso")
        if comportamento == "errore":
            raise immagine.ErroreImmagine(f"icat {voce_mft}: uscita 1: finto errore")
        dati = CONTENUTO.get(percorso_volume, CONTENUTO_PREDEFINITO)
        destinazione.parent.mkdir(parents=True, exist_ok=True)
        destinazione.write_bytes(dati)
        return self._esito("hive", dati)

    @staticmethod
    def _esito(categoria, dati):
        return {"categoria": categoria, "dimensione": len(dati), "scostamento": 0,
                "md5": hashlib.md5(dati).hexdigest(), "sha1": hashlib.sha1(dati).hexdigest(),
                "sha256": hashlib.sha256(dati).hexdigest()}


def esegui(argv):
    """Lancia lo script nel processo corrente con `immagine.Immagine` finta; restituisce (codice, stdout, stderr)."""
    orig_argv, orig_img = sys.argv, immagine.Immagine
    sys.argv = ["estrai-sistema.py", *argv]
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


def crea_caso(cartella: Path, enumerata: bool = True):
    """Caso con immagine, partizione P1 e alcune sorgenti candidate (hive, un eseguibile da rifiutare, un collegamento...)."""
    caso = casodb.apri(cartella, crea=True)
    radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
    part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system, enumerata) "
                    "VALUES (?, 'P1', 2048, 100000, 512, 'NTFS', ?)", (part, int(enumerata)))
    caso.imposta("partizione_principale", "P1")
    caso.imposta("immagine", "/evidenza/img.E01")

    def file(percorso, voce_mft, dimensione, collegamento_a=None):
        caso.aggiungi_sorgente("file", percorso, padre_id=part, voce_mft=voce_mft, dimensione=dimensione,
                               collegamento_a=collegamento_a)

    # tutti i percorsi corrispondono a modelli del gruppo "registro" di estrazione.toml
    file("Windows/System32/config/SYSTEM", "101-128-1", len(CONTENUTO_PREDEFINITO))       # estrazione riuscita
    file("Windows/System32/config/SOFTWARE", "102-128-1", 4)                              # da rifiutare (NonAmmesso)
    file("Windows/System32/config/SAM", "103-128-1", 10_000_000)                          # troppo grande
    file("Windows/System32/config/SECURITY", "104-128-1", 0)                              # file vuoto
    file("Windows/System32/config/DEFAULT", "105-128-1", 64)                              # errore di icat
    file("Windows/System32/config/COMPONENTS", "106-128-1", 12, collegamento_a="/bersaglio")  # collegamento simbolico
    caso.chiudi()


def imposta_comportamenti():
    COMPORTAMENTO.clear(); CONTENUTO.clear()
    COMPORTAMENTO["Windows/System32/config/SOFTWARE"] = "rifiuta"
    COMPORTAMENTO["Windows/System32/config/DEFAULT"] = "errore"
    CONTENUTO["Windows/System32/config/SECURITY"] = b""             # file vuoto


class ProvaEstrai(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.cartella = self.base / "caso"
        imposta_comportamenti()
        crea_caso(self.cartella)

    def tearDown(self):
        self._d.cleanup()

    def test_elenca(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--gruppo", "registro", "--elenca"])
        self.assertEqual(codice, 0, err)
        self.assertIn("SYSTEM", out)                                 # l'elenco dei candidati va su stdout
        self.assertIn("6 file", err)                                 # il riepilogo (con i byte totali) su stderr

    def test_estrazione_e_ripresa(self):
        # primo lancio (senza filtri: usa estrazione.toml e i parser registrati)
        codice, out, err = esegui(["--caso", str(self.cartella), "--processi", "2", "--dimensione-max", "1000"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["candidati"], 6)
        self.assertEqual(r["estratti"], 3)                           # SYSTEM, SECURITY (vuoto), COMPONENTS (collegamento)
        self.assertEqual(r["rifiutati"], 1)                          # SOFTWARE
        self.assertEqual(r["troppo_grandi"], 1)                      # SAM
        self.assertEqual(r["falliti"], 1)                            # DEFAULT
        self.assertTrue(r["completo"])
        self.assertEqual(r["totale_estratti"], 3)
        self.assertIn("collegamento", r["per_categoria_questo_lancio"])
        # i file sono davvero stati scritti in estratti/P1/
        estratti = self.cartella / "estratti" / "P1" / "Windows" / "System32" / "config"
        self.assertEqual((estratti / "SYSTEM").read_bytes(), CONTENUTO_PREDEFINITO)
        self.assertEqual((estratti / "SECURITY").read_bytes(), b"")
        self.assertEqual((estratti / "COMPONENTS").read_bytes(), b"/bersaglio")

        # secondo lancio: ciò che è già estratto si salta, il già rifiutato resta rifiutato
        codice, out, err = esegui(["--caso", str(self.cartella), "--dimensione-max", "1000"])
        self.assertEqual(codice, 0, err)
        r2 = json.loads(out)
        self.assertEqual(r2["estratti"], 0)
        self.assertEqual(r2["gia_presenti"], 3)
        self.assertEqual(r2["gia_rifiutati"], 1)
        self.assertEqual(r2["troppo_grandi"], 1)
        self.assertEqual(r2["falliti"], 1)

    def test_limite_tempo_rimasti(self):
        # --minuti negativo: la scadenza è già passata, i file da estrarre restano per il prossimo lancio
        codice, out, err = esegui(["--caso", str(self.cartella), "--minuti", "-1", "--dimensione-max", "1000"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["estratti"], 0)
        self.assertEqual(r["rimasti"], 5)                            # tutti tranne SAM (troppo grande, filtrato prima)
        self.assertFalse(r["completo"])
        self.assertIn("interrotto per limite di tempo", r["nota"])

    def test_modello_esplicito(self):
        # --modello: solo i percorsi indicati (ignora estrazione.toml e i parser)
        codice, out, err = esegui(["--caso", str(self.cartella),
                                   "--modello", "Windows/System32/config/SYSTEM", "--elenca"])
        self.assertEqual(codice, 0, err)
        self.assertIn("SYSTEM", out)
        self.assertIn("1 file", err)
        self.assertNotIn("SOFTWARE", out)


class ProvaErrori(unittest.TestCase):
    def test_partizione_non_enumerata(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            imposta_comportamenti()
            crea_caso(cartella, enumerata=False)
            codice, out, err = esegui(["--caso", str(cartella), "--gruppo", "registro"])
            self.assertEqual(codice, 1)
            self.assertIn("non è stata enumerata", err)

    def test_gruppo_sconosciuto(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            imposta_comportamenti()
            crea_caso(cartella)
            codice, out, err = esegui(["--caso", str(cartella), "--gruppo", "non-esiste"])
            self.assertEqual(codice, 1)
            self.assertIn("gruppi sconosciuti", err)

    def test_caso_assente(self):
        with tempfile.TemporaryDirectory() as d:
            codice, out, err = esegui(["--caso", str(Path(d) / "manca"), "--gruppo", "registro"])
            self.assertEqual(codice, 1)
            self.assertIn("nessun caso", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
