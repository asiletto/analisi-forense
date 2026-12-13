# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di deduplica.py con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_deduplica.py

Costruisce un caso con lo stesso record visto nel volume vivo (due file), in un file cancellato, in due copie shadow e per
carving, e controlla: chi è principale e chi secondario; che due hit identici nello stesso ambiente restino entrambi; che
il principale sia il vivo anche se ha l'identificativo più alto; che nulla venga cancellato; che le viste "senza duplicati"
escludano i secondari; che il rilancio dia lo stesso risultato; che --simula non scriva e --annulla riporti tutto com'era;
che un parser rilanciato (hit sostituiti) faccia cadere da sola la deduplica, che l'orchestratore rifà.
"""
import json
import sqlite3
import subprocess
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

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "deduplica.py"


class ConnProxy:
    """Delega a una connessione vera ma solleva su un'istruzione SQL che contiene il marcatore."""
    def __init__(self, reale, marcatore):
        object.__setattr__(self, "_reale", reale)
        object.__setattr__(self, "_marc", marcatore)

    def execute(self, sql, *a, **k):
        if self._marc in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._reale.execute(sql, *a, **k)

    def executemany(self, sql, *a, **k):
        if self._marc in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._reale.executemany(sql, *a, **k)

    def __getattr__(self, nome):
        return getattr(self._reale, nome)


def lancia(caso: Path, *argomenti: str) -> dict:
    r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(caso), *argomenti], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


class ProvaDeduplica(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.cartella = Path(self._d.name) / "caso"
        self.caso = caso = casodb.apri(self.cartella, crea=True)
        radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
        part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        v1 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss1", copia_shadow=1)
        v2 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss2", copia_shadow=2)
        self.s = {
            "A": caso.aggiungi_sorgente("file", "Windows/Prefetch/A.pf", padre_id=part, voce_mft="10-128-1"),
            "B": caso.aggiungi_sorgente("file", "Windows/Prefetch/B.pf", padre_id=part, voce_mft="11-128-1"),
            "A1": caso.aggiungi_sorgente("file", "Windows/Prefetch/A.pf", padre_id=v1, voce_mft="10-128-1", copia_shadow=1),
            "A2": caso.aggiungi_sorgente("file", "Windows/Prefetch/A.pf", padre_id=v2, voce_mft="10-128-1", copia_shadow=2),
            "C": caso.aggiungi_sorgente("file", "Windows/Prefetch/C.pf", padre_id=part, voce_mft="12-128-1", cancellato=1),
        }
        self.tipo = caso.definisci_tipo("Tipo di prova", "Nostri", [
            Campo("Nome", "testo", ruolo="programma"), Campo("Conteggio", "intero", ruolo="conteggio"),
            Campo("Ultima", "data", ruolo="data_esecuzione"), Campo("File di origine", "testo", in_impronta=False)])
        self.t = tempo.da_iso("2020-03-05T10:00:00Z")
        self.id = {}
        with caso.inizia_esecuzione(parser="p", ambito="P1") as es:
            def hit(chiave, nome, sorgente, **kw):
                self.id[chiave] = es.hit(self.tipo, {"Nome": nome, "Conteggio": 3, "Ultima": self.t, "File di origine": chiave},
                                         self.s[sorgente], **kw)
            hit("vss2_W", "W.EXE", "A2")                              # id basso ma copia più recente: secondario di vss1_W
            hit("vss1_W", "W.EXE", "A1")
            hit("vss1_X", "X.EXE", "A1")                              # X: vivo (due file), cancellato, due copie, carving
            hit("vss2_X", "X.EXE", "A2")
            hit("carving_X", "X.EXE", "A", meccanismo="carving")
            hit("canc_X", "X.EXE", "C", recuperato=True)
            hit("vivo_A_X", "X.EXE", "A")                             # il principale ha l'identificativo più alto di molti secondari
            hit("vivo_B_X", "X.EXE", "B")                             # stesso ambiente del principale: resta
            hit("vss1_Y", "Y.EXE", "A1")                              # solo in una copia: unico
            hit("vivo_Z", "Z.EXE", "A")
            hit("vss2_Z", "Z.EXE", "A2")
        self.caso.chiudi()

    def tearDown(self):
        self._d.cleanup()

    def segni(self) -> dict[str, str]:
        caso = casodb.apri(self.cartella, sola_lettura=True)
        inv = {v: k for k, v in self.id.items()}
        r = {inv[x["hit_id"]]: inv[x["principale_id"]] for x in caso.db.execute("SELECT hit_id, principale_id FROM hit_duplicato")}
        caso.chiudi()
        return r

    def test_deduplica(self):
        r = lancia(self.cartella)
        self.assertEqual(r["secondari_marcati"], 6)
        self.assertEqual(r["gruppi_di_identici"], 3)                # W, X, Z (Y è solo in una copia)
        self.assertEqual(self.segni(), {
            "vss2_W": "vss1_W",                                      # tra due copie vince la più vecchia
            "vss1_X": "vivo_A_X", "vss2_X": "vivo_A_X", "carving_X": "vivo_A_X", "canc_X": "vivo_A_X",
            "vss2_Z": "vivo_Z"})
        # vivo_B_X è identico a vivo_A_X nello stesso ambiente: resta, non è secondario
        self.assertNotIn("vivo_B_X", self.segni())
        self.assertNotIn("vss1_Y", self.segni())

    def test_ambienti_e_viste(self):
        lancia(self.cartella)
        caso = casodb.apri(self.cartella, sola_lettura=True)
        db = caso.db
        inv = {v: k for k, v in self.id.items()}
        self.assertEqual({inv[r[0]]: r[1] for r in db.execute("SELECT hit_id, ambiente FROM hit_duplicato")},
                         {"vss2_W": "vss2", "vss1_X": "vss1", "vss2_X": "vss2", "carving_X": "carving", "canc_X": "cancellato", "vss2_Z": "vss2"})
        self.assertEqual(db.execute("SELECT count(*) FROM hit").fetchone()[0], 11)          # nulla cancellato
        self.assertEqual(db.execute("SELECT count(*) FROM frammento").fetchone()[0], 11 * 4)
        self.assertEqual(db.execute("SELECT count(*) FROM v_hit_unici").fetchone()[0], 5)
        riga = db.execute("SELECT n_hit, n_unici, n_secondari, unici_da_carving FROM v_conteggi_unici WHERE nome = 'Tipo di prova'").fetchone()
        self.assertEqual(tuple(riga), (11, 5, 6, 0))
        self.assertEqual(db.execute("SELECT count(*) FROM v_timeline").fetchone()[0], 11)
        self.assertEqual(db.execute("SELECT count(*) FROM v_timeline_unica").fetchone()[0], 5)
        sec = db.execute("SELECT sorgente, sorgente_principale FROM v_hit_secondari WHERE hit_id = ?", (self.id["vss1_X"],)).fetchone()
        self.assertEqual(tuple(sec), ("Windows/Prefetch/A.pf", "Windows/Prefetch/A.pf"))
        caso.chiudi()

    def test_ripetibile_simula_annulla(self):
        prima = lancia(self.cartella)
        segni = self.segni()
        dopo = lancia(self.cartella)
        self.assertEqual(self.segni(), segni)                        # stesso risultato
        self.assertEqual(prima["secondari_marcati"], dopo["secondari_marcati"])
        lancia(self.cartella, "--annulla")
        self.assertEqual(self.segni(), {})
        sim = lancia(self.cartella, "--simula")
        self.assertTrue(sim["simulazione"])
        self.assertEqual(sim["secondari_marcati"], 6)
        self.assertEqual(self.segni(), {})                           # la simulazione non scrive
        lancia(self.cartella)
        self.assertEqual(self.segni(), segni)

    def test_rilancio_del_parser_fa_cadere_i_segni(self):
        lancia(self.cartella)
        caso = casodb.apri(self.cartella)
        self.assertTrue(caso.leggi("dedup_stato"))
        with caso.inizia_esecuzione(parser="p", ambito="P1") as es:   # sostituisce gli hit: nuovi identificativi
            es.hit(self.tipo, {"Nome": "N.EXE", "Conteggio": 1, "Ultima": self.t}, self.s["A"])
        self.assertEqual(caso.db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0], 0)      # cascata
        r = caso.db.execute("SELECT coalesce(max(hit_id), 0), count(*) FROM hit").fetchone()
        self.assertNotEqual(caso.leggi("dedup_stato"), f"{r[0]}:{r[1]}")                                # da rifare
        caso.chiudi()


    def test_nome_ambiente(self):
        self.assertEqual(deduplica.nome_ambiente(1000), "carving")
        self.assertEqual(deduplica.nome_ambiente(102), "vss2")
        self.assertEqual(deduplica.nome_ambiente(10), "cancellato")
        self.assertEqual(deduplica.nome_ambiente(0), "vivo")

    def test_deduplica_per_tipo(self):
        # deduplica limitata a un tipo: non si dà per "aggiornata" (nessuno stato salvato)
        r = lancia(self.cartella, "--tipo", "Tipo di prova")
        self.assertEqual(r["secondari_marcati"], 6)
        self.assertFalse(r["dopo"]["aggiornata"])            # deduplica parziale: nessuno stato salvato
        self.assertEqual(len(self.segni()), 6)
        # un filtro che non corrisponde a nulla non tocca i segni dell'altro tipo
        altro = lancia(self.cartella, "--tipo", "Nessun tipo con questo nome%")
        self.assertEqual(altro["gruppi_di_identici"], 0)
        self.assertEqual(len(self.segni()), 6)

    def test_stato(self):
        lancia(self.cartella)
        r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(self.cartella), "--stato"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        stato = json.loads(r.stdout)
        self.assertEqual(stato["secondari"], 6)
        self.assertTrue(stato["aggiornata"])
        self.assertGreater(len(stato["per_ambiente"]), 0)

    def test_errore_caso_inesistente(self):
        r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(self.cartella.parent / "manca")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("errore", r.stderr)

    def test_rollback_su_guasto(self):
        caso = casodb.apri(self.cartella)
        caso.db = ConnProxy(caso.db, "INSERT INTO hit_duplicato")
        with self.assertRaises(sqlite3.OperationalError):
            deduplica.segna(caso, None, False)
        caso.db = caso.db._reale
        caso.chiudi()
        self.assertEqual(self.segni(), {})                   # il guasto ha annullato tutto


if __name__ == "__main__":
    unittest.main(verbosity=1)
