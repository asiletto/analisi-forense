# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di timeline.py con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_timeline.py

Costruisce un caso con hit in tutti gli ambienti (vivo, cancellato, due copie shadow, carving), lo stesso
record replicato (per la deduplica) e alcune sorgenti con le date del file system, poi controlla ogni
filtro e formato di timeline.py: finestra di date (--da/--a), --tipo/--gruppo/--escludi, --sorgente,
--utente, tutti i valori di --ambiente (vivo, cancellato, vss, vssN, carving) e --solo-vivo, --solo-recuperati,
--senza-duplicati, --con-file-system, --formato tsv, --uscita su file, --limite, e i rami d'errore (data non
valida, --ambiente sconosciuto). Confronta i conteggi con interrogazioni dirette alle viste.
"""
import contextlib
import csv
import io
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import casodb      # noqa: E402
import tempo       # noqa: E402
from casodb import Campo   # noqa: E402
import deduplica   # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "timeline.py"
TB = tempo.da_iso("2022-06-15T12:00:00Z")      # dentro la finestra
TVECCHIO = tempo.da_iso("2020-01-01T00:00:00Z")  # fuori finestra


def esegui(argv):
    orig = sys.argv
    sys.argv = ["timeline.py", *argv]
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else 1
    finally:
        sys.argv = orig
    return codice, out.getvalue(), err.getvalue()


def righe(argv):
    codice, out, err = esegui(argv)
    assert codice == 0, err
    lette = list(csv.reader(io.StringIO(out)))
    return lette[1:]        # senza intestazione


class ProvaTimeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.TemporaryDirectory()
        cls.cartella = Path(cls._d.name) / "caso"
        caso = casodb.apri(cls.cartella, crea=True)
        radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
        part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system) "
                        "VALUES (?, 'P1', 2048, 100000, 'NTFS')", (part,))
        v1 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss1", copia_shadow=1)
        v2 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss2", copia_shadow=2)
        caso.imposta("partizione_principale", "P1")
        # sorgenti con le date del file system (per --con-file-system)
        s_vivo = caso.aggiungi_sorgente("file", "Users/mario/vivo.txt", padre_id=part, voce_mft="10-128-1",
                                        dimensione=100, creato_utc=TB.iso, modificato_utc=TB.iso,
                                        accesso_utc=TB.iso, mft_modificato_utc=TB.iso)
        s_canc = caso.aggiungi_sorgente("file", "Users/lucia/del.txt", padre_id=part, voce_mft="11-128-1",
                                        cancellato=1, creato_utc=TB.iso, modificato_utc=TB.iso)
        s_vss1 = caso.aggiungi_sorgente("file", "Users/mario/vivo.txt", padre_id=v1, voce_mft="10-128-1",
                                        copia_shadow=1, modificato_utc=TB.iso)
        s_vss2 = caso.aggiungi_sorgente("file", "Users/mario/vecchio.txt", padre_id=v2, voce_mft="12-128-1",
                                        copia_shadow=2, modificato_utc=TB.iso)
        s_pref = caso.aggiungi_sorgente("file", "Windows/Prefetch/D.EXE-1234.pf", padre_id=part, voce_mft="20-128-1")
        tipo = caso.definisci_tipo("Prefetch Files - Windows 8/10/11", "Operating System", [
            Campo("Programma", "testo", ruolo="programma"),
            Campo("Utente", "testo", ruolo="utente", in_impronta=False),
            Campo("Esecuzione", "data", ruolo="data_esecuzione")], parser="sintetico")
        with caso.inizia_esecuzione(parser="sintetico", ambito="P1") as es:
            es.recuperato_predefinito = False
            # stesso record "A.EXE" in vivo, vss1 (recuperato) e carving: tre hit con la stessa impronta
            es.hit(tipo, {"Programma": "A.EXE", "Utente": "mario", "Esecuzione": TB}, s_vivo)
            es.hit(tipo, {"Programma": "A.EXE", "Utente": "mario", "Esecuzione": TB}, s_vss1, recuperato=True)
            es.hit(tipo, {"Programma": "A.EXE", "Utente": "mario", "Esecuzione": TB}, s_pref, meccanismo="carving")
            # un record cancellato
            es.hit(tipo, {"Programma": "B.EXE", "Utente": "lucia", "Esecuzione": TB}, s_canc, recuperato=True)
            # un record solo in vss2
            es.hit(tipo, {"Programma": "E.EXE", "Utente": "mario", "Esecuzione": TB}, s_vss2, recuperato=True)
            # un record su un file di prefetch (per --sorgente) e uno fuori finestra
            es.hit(tipo, {"Programma": "D.EXE", "Utente": "mario", "Esecuzione": TB}, s_pref)
            es.hit(tipo, {"Programma": "F.EXE", "Utente": "lucia", "Esecuzione": TVECCHIO}, s_vivo)
        caso.chiudi()
        caso = casodb.apri(cls.cartella)
        deduplica.segna(caso, None, False)          # per --senza-duplicati
        caso.chiudi()
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls._d.cleanup()

    def conta_vista(self, vista, extra="", arg=()):
        return self.caso.db.execute(f"SELECT count(*) FROM {vista} t WHERE 1=1 {extra}", arg).fetchone()[0]

    def test_senza_finestra_tutto(self):
        r = righe(["--caso", str(self.cartella)])
        self.assertEqual(len(r), self.conta_vista("v_timeline"))
        self.assertGreater(len(r), 0)

    def test_finestra(self):
        r = righe(["--caso", str(self.cartella), "--da", "2022-06-01", "--a", "2022-07-01"])
        atteso = self.conta_vista("v_timeline", "AND t.data_us >= ? AND t.data_us < ?",
                                  (tempo.da_iso("2022-06-01").us, tempo.da_iso("2022-07-01").us))
        self.assertEqual(len(r), atteso)
        tutto = righe(["--caso", str(self.cartella)])
        self.assertLess(len(r), len(tutto))               # il record del 2020 resta fuori

    def test_tipo_gruppo_escludi(self):
        base = len(righe(["--caso", str(self.cartella)]))
        t = righe(["--caso", str(self.cartella), "--tipo", "Prefetch%"])
        self.assertEqual(len(t), base)
        g = righe(["--caso", str(self.cartella), "--gruppo", "Operating System"])
        self.assertEqual(len(g), base)
        esc = righe(["--caso", str(self.cartella), "--escludi", "Prefetch%"])
        self.assertEqual(len(esc), 0)
        vuoto = righe(["--caso", str(self.cartella), "--tipo", "Non esiste%"])
        self.assertEqual(len(vuoto), 0)

    def test_sorgente(self):
        r = righe(["--caso", str(self.cartella), "--sorgente", "Windows/Prefetch/%"])
        self.assertTrue(all(x[4].startswith("Windows/Prefetch/") for x in r))
        self.assertGreater(len(r), 0)

    def test_utente(self):
        lucia = righe(["--caso", str(self.cartella), "--utente", "lucia"])
        self.assertGreater(len(lucia), 0)
        # ogni riga di lucia: sorgente sotto Users/lucia/ oppure campo utente = lucia (nel riepilogo)
        for x in lucia:
            self.assertTrue((x[4] or "").startswith("Users/lucia/") or "lucia" in (x[3] or ""))

    def test_ambienti(self):
        da, a = "2022-06-01", "2022-07-01"
        pre = ["--caso", str(self.cartella), "--da", da, "--a", a]
        vivo = righe(pre + ["--ambiente", "vivo"])
        solovivo = righe(pre + ["--solo-vivo"])
        self.assertEqual(len(vivo), len(solovivo))         # --solo-vivo == --ambiente vivo
        canc = righe(pre + ["--ambiente", "cancellato"])
        carv = righe(pre + ["--ambiente", "carving"])
        vss = righe(pre + ["--ambiente", "vss"])
        vss1 = righe(pre + ["--ambiente", "vss1"])
        vss2 = righe(pre + ["--ambiente", "vss2"])
        tutte = righe(pre)
        self.assertEqual(len(vivo) + len(canc) + len(carv) + len(vss), len(tutte))
        self.assertEqual(len(vss1) + len(vss2), len(vss))
        self.assertGreater(len(carv), 0)
        self.assertGreater(len(canc), 0)

    def test_ambiente_sconosciuto(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--ambiente", "nuvola"])
        self.assertEqual(codice, 1)
        self.assertIn("--ambiente", err)

    def test_solo_recuperati(self):
        r = righe(["--caso", str(self.cartella), "--solo-recuperati"])
        atteso = self.conta_vista("v_timeline", "AND t.recuperato = 1")
        self.assertEqual(len(r), atteso)
        self.assertGreater(len(r), 0)

    def test_senza_duplicati(self):
        tutte = righe(["--caso", str(self.cartella)])
        unici = righe(["--caso", str(self.cartella), "--senza-duplicati"])
        self.assertEqual(len(unici), self.conta_vista("v_timeline_unica"))
        self.assertLess(len(unici), len(tutte))            # la deduplica toglie i secondari

    def test_con_file_system(self):
        da, a = "2022-06-01", "2022-07-01"
        pre = ["--caso", str(self.cartella), "--da", da, "--a", a]
        senza = righe(pre)
        con = righe(pre + ["--con-file-system"])
        self.assertGreater(len(con), len(senza))           # aggiunge le date del file system
        self.assertTrue(any(x[1] == "File system" for x in con))
        # filtri combinati col file system
        mario = righe(pre + ["--con-file-system", "--utente", "mario"])
        self.assertGreater(len(mario), 0)
        fs_vivo = righe(pre + ["--con-file-system", "--ambiente", "vivo"])
        fs_canc = righe(pre + ["--con-file-system", "--ambiente", "cancellato"])
        fs_vss = righe(pre + ["--con-file-system", "--ambiente", "vss"])
        fs_vss1 = righe(pre + ["--con-file-system", "--ambiente", "vss1"])
        fs_carv = righe(pre + ["--con-file-system", "--ambiente", "carving"])
        self.assertGreater(len(fs_vivo), 0)
        self.assertGreater(len(fs_canc), 0)
        self.assertGreater(len(fs_vss), 0)
        self.assertGreaterEqual(len(fs_vss1), 0)
        # il carving non ha date di file system: come senza --con-file-system per quell'ambiente
        self.assertTrue(all(x[1] != "File system" for x in fs_carv))
        src = righe(pre + ["--con-file-system", "--sorgente", "Users/%"])
        self.assertGreater(len(src), 0)

    def test_formati_e_uscita(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--formato", "tsv"])
        self.assertEqual(codice, 0, err)
        prima = out.splitlines()[0]
        self.assertIn("\t", prima)
        self.assertNotIn(",", prima)
        # --uscita scrive su file e stampa il conteggio su stderr
        dest = Path(self._d.name) / "timeline.csv"
        codice, out, err = esegui(["--caso", str(self.cartella), "--uscita", str(dest)])
        self.assertEqual(codice, 0, err)
        self.assertTrue(dest.is_file())
        self.assertIn(str(dest), err)
        self.assertGreater(len(dest.read_text().splitlines()), 1)

    def test_limite(self):
        r = righe(["--caso", str(self.cartella), "--limite", "2"])
        self.assertEqual(len(r), 2)

    def test_errore_data(self):
        codice, out, err = esegui(["--caso", str(self.cartella), "--da", "ieri"])
        self.assertEqual(codice, 1)
        self.assertIn("data non riconosciuta", err)


if __name__ == "__main__":
    unittest.main(verbosity=1)
