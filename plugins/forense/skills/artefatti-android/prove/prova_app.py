# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser app-android: packages.xml (testo e ABX), packages.list e usagestats XML, dati SINTETICI.

    uv run plugins/forense/skills/artefatti-android/prove/prova_app.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402

A = S.carica("app.py")
UTC = " - UTC (yyyy-mm-dd)"
DATA = "2020-01-02T03:04:05.000000Z"


class Prova(unittest.TestCase):
    def test_packages_abx_e_lista(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            sis = base / "ing" / "data" / "system"
            S.scrivi(sis / "packages.xml", S.packages_abx())
            S.scrivi(sis / "packages.list", S.packages_list())
            for _ in range(2):
                riep = S.esegui(A, caso, base / "ing")
                self.assertEqual((riep["n_errori"], riep["n_avvisi"]), (0, 0))
            p = S.hit(caso, "Installed Programs")
            xml = [x for x in p if x["Origine"] == "packages.xml"]
            self.assertEqual([x["Application Name"] for x in xml],
                             ["com.esempio.app", "com.android.chrome", "com.android.chrome"])
            app = xml[0]
            self.assertEqual((app["Created Date"], app["Ultimo aggiornamento" + UTC]), (DATA, "2020-01-03T03:04:05.000000Z"))
            self.assertEqual((app["Installatore"], app["UID"], app["Codice versione"], app["Di sistema"]),
                             ("com.android.vending", "10123", "42", "no"))
            self.assertTrue(app["Potential Location"].startswith("/data/app/"))
            self.assertIn("Data file APK" + UTC, app)
            self.assertEqual((xml[1]["Di sistema"], xml[1]["UID"]), ("sì", "10001"))
            self.assertEqual(xml[2]["Aggiornamento di app di sistema"], "sì")
            self.assertEqual(xml[2]["Di sistema"], "sì")
            lista = [x for x in p if x["Origine"] == "packages.list"]
            # com.esempio.app non è nella lista; chrome sì in xml: dalla lista solo quelli assenti
            self.assertEqual([x["Application Name"] for x in lista], ["com.esempio.testo", "com.solo.lista", "com.minimo"])
            self.assertEqual(lista[0]["Directory dati"], "/data/user/0/com.esempio.testo")
            self.assertNotIn("Directory dati", lista[2])

    def test_packages_testo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.scrivi(base / "ing" / "data" / "system" / "packages.xml", S.packages_xml_testo())
            S.scrivi(base / "ing" / "data" / "system" / "packages.list", S.packages_list())
            riep = S.esegui(A, caso, base / "ing")
            self.assertEqual(riep["n_errori"], 0)
            x = {(p["Application Name"], p["Aggiornamento di app di sistema"]): p for p in S.hit(caso, "Installed Programs")
                 if p["Origine"] == "packages.xml"}
            testo = x[("com.esempio.testo", "no")]
            self.assertEqual((testo["Created Date"], testo["Di sistema"]), (DATA, "no"))
            sett = x[("com.android.settings", "no")]
            self.assertEqual(sett["Di sistema"], "sì")
            self.assertNotIn("Created Date", sett)                       # "zz" non è esadecimale
            self.assertNotIn("Di sistema", x[("com.senza.date", "no")])  # flags non numerico
            self.assertNotIn("Di sistema", x[("com.senza.flag", "no")])
            self.assertNotIn("Created Date", x[("com.android.settings", "sì")])      # data zero
            # com.esempio.testo c'è già in packages.xml: la lista non lo ripete
            lista = [p["Application Name"] for p in S.hit(caso, "Installed Programs") if p["Origine"] == "packages.list"]
            self.assertEqual(lista, ["com.solo.lista", "com.minimo"])

    def test_usagestats(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            us = base / "ing" / "data" / "system" / "usagestats" / "0"
            S.scrivi(us / "daily" / "1577934245000", S.usagestats_xml())
            S.scrivi(us / "weekly" / "1577934245001", b"\x0a\x03abc\x00\x01protobuf")     # protobuf non valido: errore
            S.scrivi(us / "weekly" / "version", "1")                                         # non numerico: ignorato
            S.scrivi(us / "monthly" / "5", "<usagestats><rotto")                             # XML non valido
            ce = base / "ing" / "data" / "system_ce" / "0" / "usagestats" / "yearly"
            abx = S.Abx().start("usagestats").start("packages")
            abx.start("package").attr("package", "com.abx.app").attr("lastTimeActive", 2000, "long")
            abx.attr("timeActive", 7, "long").end("package").end("packages").end("usagestats")
            S.scrivi(ce / "1000", abx.fine())
            riep = S.esegui(A, caso, base / "ing")
            self.assertEqual((riep["n_errori"], riep["n_avvisi"], riep["n_hit"]), (2, 0, 3))
            uso = {u["Application Name"]: u for u in S.hit(caso, "Uso app Android")}
            self.assertEqual(uso["com.esempio.app"]["Ultimo uso" + UTC], "2020-01-02T03:04:10.000000Z")   # inizio + 5 s
            self.assertEqual((uso["com.esempio.app"]["Tempo attivo (ms)"], uso["com.esempio.app"]["Intervallo"]),
                             (12000, "daily"))
            self.assertNotIn("Ultimo uso" + UTC, uso["com.altra.app"])
            self.assertNotIn("Tempo attivo (ms)", uso["com.altra.app"])
            self.assertEqual(uso["com.abx.app"]["Ultimo uso" + UTC], "1970-01-01T00:00:03.000000Z")
            self.assertIn("protobuf usagestats non valido", " ".join(m for _t, m in S.problemi(caso)))

    def test_file_non_xml_e_ingresso_estraneo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.scrivi(base / "ing" / "packages.xml", "<packages><package")                   # XML rotto
            S.scrivi(base / "ing" / "qualcosa.txt", "x")                                     # estraneo: ignorato
            riep = S.esegui(A, caso, base / "ing", extra=())
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
