# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di robustezza dei parser Android: file in ingresso diretto e guasti imprevisti.

Un errore di programmazione (campo non definito) deve far fallire il parser; un'eccezione imprevista su un file
deve finire nella tabella degli errori senza fermare gli altri file.

    uv run plugins/forense/skills/artefatti-android/prove/prova_robustezza.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402
import prova_elabora_android as P   # noqa: E402
import casodb   # noqa: E402

PARSER = ["messaggi.py", "messaggistica.py", "rubrica.py", "app.py", "dispositivo.py", "connettivita.py"]


class Prova(unittest.TestCase):
    def _ingresso(self, base: Path) -> Path:
        P.prepara_cartella(base / "src")
        S.whatsapp_msgstore_nuovo(base / "src" / "data" / "data" / "com.whatsapp" / "databases" / "msgstore.db")
        return base / "src"

    def test_file_estraneo_in_ingresso_diretto(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            estraneo = S.scrivi(base / "qualcosa.txt", "x")
            for nome in PARSER:
                caso = base / ("caso_" + nome)
                casodb.apri(caso, crea=True).chiudi()
                riep = S.esegui(S.carica(nome), caso, estraneo)
                self.assertEqual((riep["codice"], riep["n_hit"], riep["n_errori"]), (0, 0, 0), nome)

    def test_errore_di_programmazione_ferma_il_parser(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            src = self._ingresso(base)
            vero = casodb.Esecuzione.hit

            def hit_rotto(self, *a, **k):
                raise casodb.ErroreCaso("campo non definito")
            casodb.Esecuzione.hit = hit_rotto
            try:
                for nome in PARSER:
                    caso = base / ("caso_" + nome)
                    casodb.apri(caso, crea=True).chiudi()
                    riep = S.esegui(S.carica(nome), caso, src)
                    self.assertEqual(riep["codice"], 1, nome)
                    self.assertEqual(riep["stato"], "fallita", nome)
            finally:
                casodb.Esecuzione.hit = vero

    def test_eccezione_imprevista_su_un_file_non_ferma_gli_altri(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            src = self._ingresso(base)
            import android
            veri = (android.Database.__init__, android.leggi_xml)

            def guasto(*a, **k):
                raise RuntimeError("guasto imprevisto")
            android.Database.__init__ = guasto
            android.leggi_xml = guasto
            try:
                for nome in PARSER:
                    caso = base / ("caso_" + nome)
                    casodb.apri(caso, crea=True).chiudi()
                    riep = S.esegui(S.carica(nome), caso, src)
                    self.assertEqual(riep["codice"], 0, nome)
                    self.assertGreaterEqual(riep["n_errori"], 1, nome)
                    self.assertEqual(riep["stato"], "riuscita", nome)
            finally:
                android.Database.__init__, android.leggi_xml = veri

    def test_ingresso_diretto_di_un_file_per_parser(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            src = self._ingresso(base)
            caso = S.nuovo_caso(base)
            riep = S.esegui(S.carica("app.py"), caso, src / "data" / "system" / "packages.xml")
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (0, 3))


if __name__ == "__main__":
    unittest.main()
