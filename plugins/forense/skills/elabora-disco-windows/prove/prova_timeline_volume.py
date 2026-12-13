# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di volume della timeline: 10^6 frammenti data (dati sintetici inventati, generati qui).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_timeline_volume.py            # 1,3 milioni di date, circa 30 s
    FORENSE_PROVA_PICCOLA=1 uv run .../prova_timeline_volume.py                                    # 10 000 hit, per un controllo rapido

Genera con `genera_caso_sintetico.py` un caso con 250 000 hit di 4 date l'uno (più il 30% replicato in tre copie shadow),
poi controlla che le finestre orarie e giornaliere rispondano in millisecondi, che le viste "senza duplicati" tolgano
esattamente i secondari, che i filtri di timeline.py (sorgente, utente, ambiente, senza duplicati) diano lo stesso
numero di righe delle interrogazioni dirette, e misura l'esportazione completa. Le soglie sono larghe (la macchina
può essere lenta): servono a notare un piano di interrogazione sbagliato, non a misurare. I tempi si stampano.
"""
import csv
import io
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import casodb      # noqa: E402
import tempo       # noqa: E402
import genera_caso_sintetico as gen   # noqa: E402

SCRIPTS = PLUGIN / "skills" / "elabora-disco-windows" / "scripts"
PICCOLA = bool(os.environ.get("FORENSE_PROVA_PICCOLA"))
N_HIT = 10000 if PICCOLA else 250000
ORA = 3600 * 10 ** 6


def timeline(cartella: Path, *argomenti: str) -> list[list[str]]:
    r = subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / "timeline.py"), "--caso", str(cartella), *argomenti],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return list(csv.reader(io.StringIO(r.stdout)))[1:]


class ProvaTimelineVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.TemporaryDirectory()
        cls.cartella = Path(cls._d.name) / "caso"
        cls.info = gen.genera(cls.cartella, N_HIT, 4, 3)
        print(f"\n[generato] {cls.info}")
        subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / "deduplica.py"), "--caso", str(cls.cartella)], check=True, capture_output=True)
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls._d.cleanup()

    def test_taglia(self):
        if not PICCOLA:
            self.assertGreaterEqual(self.info["frammenti_data"], 10 ** 6)

    def misura(self, vista: str, ampiezza_us: int, n: int) -> tuple[float, float, float]:
        rnd = random.Random(3)
        inizio = tempo.da_iso("2022-01-01T00:00:00Z").us
        tempi = []
        for _ in range(n):
            a = inizio + rnd.randrange(2 * 365 * 86400 * 10 ** 6)
            t0 = time.perf_counter()
            self.caso.db.execute(f"SELECT data_utc, artefatto, evento, riepilogo, sorgente, hit_id FROM {vista} "
                                 "WHERE data_us >= ? AND data_us < ? ORDER BY data_us", (a, a + ampiezza_us)).fetchall()
            tempi.append((time.perf_counter() - t0) * 1000)
        tempi.sort()
        return statistics.median(tempi), tempi[int(n * 0.95)], tempi[-1]

    def test_finestre(self):
        for vista in ("v_timeline", "v_timeline_unica"):
            for nome, ampiezza, n, soglia in (("1 ora", ORA, 100, 250), ("1 giorno", 24 * ORA, 30, 1000)):
                med, p95, mx = self.misura(vista, ampiezza, n)
                print(f"[{vista} finestra di {nome}] mediana {med:.1f} ms, p95 {p95:.1f} ms, max {mx:.1f} ms")
                self.assertLess(p95, soglia, f"{vista}, {nome}: piano di interrogazione lento?")

    def test_piano_usa_l_indice_delle_date(self):
        piano = " ".join(str(tuple(r)) for r in self.caso.db.execute(
            "EXPLAIN QUERY PLAN SELECT data_utc FROM v_timeline WHERE data_us >= 1 AND data_us < 2"))
        self.assertIn("ix_frammento_data", piano)

    def test_senza_duplicati(self):
        db = self.caso.db
        tot = db.execute("SELECT count(*) FROM v_timeline").fetchone()[0]
        unica = db.execute("SELECT count(*) FROM v_timeline_unica").fetchone()[0]
        secondari = db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0]
        self.assertEqual(secondari, 3 * len(range(0, N_HIT, 10)))
        self.assertEqual(tot - unica, secondari * 4)                      # quattro date per hit
        t0 = time.perf_counter()
        righe = timeline(self.cartella, "--senza-duplicati", "--da", "2022-06-01", "--a", "2022-06-08")
        diretto = db.execute("SELECT count(*) FROM v_timeline_unica WHERE data_us >= ? AND data_us < ?",
                             (tempo.da_iso("2022-06-01").us, tempo.da_iso("2022-06-08").us)).fetchone()[0]
        self.assertEqual(len(righe), diretto)
        print(f"[timeline.py --senza-duplicati, una settimana] {len(righe)} righe in {time.perf_counter() - t0:.2f} s (avvio compreso)")

    def test_filtri(self):
        db = self.caso.db
        da, a = "2022-03-01", "2022-04-01"
        ud, ua = tempo.da_iso(da).us, tempo.da_iso(a).us
        lucia = timeline(self.cartella, "--da", da, "--a", a, "--utente", "lucia")
        diretto = db.execute(
            "SELECT count(*) FROM v_timeline t WHERE data_us >= ? AND data_us < ? AND (EXISTS (SELECT 1 FROM posizione p JOIN sorgente s "
            "ON s.sorgente_id = p.sorgente_id WHERE p.hit_id = t.hit_id AND p.ordine = 0 AND s.percorso LIKE 'Users/lucia/%') "
            "OR EXISTS (SELECT 1 FROM frammento f JOIN campo c ON c.campo_id = f.campo_id WHERE f.hit_id = t.hit_id AND c.ruolo = 'utente' "
            "AND f.testo = 'lucia' COLLATE NOCASE))", (ud, ua)).fetchone()[0]
        self.assertEqual(len(lucia), diretto)
        self.assertGreater(len(lucia), 0)
        vss = timeline(self.cartella, "--da", da, "--a", a, "--ambiente", "vss")
        vss2 = timeline(self.cartella, "--da", da, "--a", a, "--ambiente", "vss2")
        vivo = timeline(self.cartella, "--da", da, "--a", a, "--solo-vivo")
        tutte = timeline(self.cartella, "--da", da, "--a", a)
        self.assertEqual(len(vss) + len(vivo), len(tutte))
        self.assertGreater(len(vss2), 0)
        self.assertLess(len(vss2), len(vss))
        src = timeline(self.cartella, "--da", da, "--a", a, "--sorgente", "Windows/Prefetch/%")
        self.assertTrue(all(r[4].startswith("Windows/Prefetch/") for r in src))
        self.assertGreater(len(src), 0)

    def test_esportazione_completa(self):
        t0 = time.perf_counter()
        righe = timeline(self.cartella)
        durata = time.perf_counter() - t0
        print(f"[timeline.py, tutto] {len(righe)} righe in {durata:.1f} s")
        self.assertEqual(len(righe), self.caso.db.execute("SELECT count(*) FROM v_timeline").fetchone()[0])
        self.assertLess(durata, 120)


if __name__ == "__main__":
    unittest.main(verbosity=1)
