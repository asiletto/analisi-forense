# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser dispositivo-android: account (mai credenziali), build.prop, impostazioni. Dati SINTETICI.

    uv run plugins/forense/skills/artefatti-android/prove/prova_dispositivo.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402

D = S.carica("dispositivo.py")
UTC = " - UTC (yyyy-mm-dd)"


class Prova(unittest.TestCase):
    def test_tutto(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data"
            S.accounts(ing / "system_ce" / "0" / "accounts_ce.db", ce=True)
            S.accounts(ing / "system_de" / "10" / "accounts_de.db", ce=False)
            S.scrivi(ing / "system" / "build.prop", S.build_prop())
            S.scrivi(ing / "system" / "users" / "0" / "settings_global.xml", S.settings_xml())
            S.scrivi(ing / "system" / "users" / "0" / "settings_secure.xml", S.settings_abx())
            S.scrivi(ing / "system" / "users" / "0" / "settings_system.xml", "<settings><setting name='x' value='1'/></settings>")
            for _ in range(2):
                riep = S.esegui(D, caso, base / "ing")
                self.assertEqual((riep["n_errori"], riep["n_hit"]), (0, 2 + 1 + 5))
            acc = S.hit(caso, "User Accounts")
            self.assertEqual([(a["Service Name"], a["User Name"], a["Utente Android"], a["Artifact"]) for a in acc],
                             [("com.google", "mario@esempio.it", "0", "accounts_ce.db"),
                              ("com.google", "mario@esempio.it", "10", "accounts_de.db")])
            self.assertEqual(acc[0]["Ultimo inserimento credenziali" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertNotIn("Ultimo inserimento credenziali" + UTC, acc[1])
            os_ = S.hit(caso, "Operating System Information")[0]
            self.assertEqual((os_["Operating System"], os_["Version Number"], os_["Modello"], os_["Livello API"]),
                             ("Android", "13", "Telefono 1", "33"))
            self.assertEqual(os_["Data di compilazione" + UTC], "2020-01-02T03:04:05.000000Z")
            imp = {i["Nome"]: i for i in S.hit(caso, "Impostazioni Android")}
            self.assertEqual(set(imp), {"device_name", "adb_enabled", "enabled_accessibility_services", "auto_time",
                                        "android_id"})            # token_segreto e le altre non in lista bianca: no
            self.assertEqual(imp["device_name"]["Ambito"], "global")
            self.assertEqual(imp["auto_time"]["Ambito"], "secure")
            self.assertEqual(len(imp["enabled_accessibility_services"]["Valore"]), 500)
            # nessun segreto nel database del caso
            import casodb
            c = casodb.apri(caso, sola_lettura=True)
            tutto = " ".join(str(tuple(r)) for r in c.db.execute("SELECT * FROM frammento"))
            c.chiudi()
            for segreto in ("SEGRETO-DA-NON-LEGGERE", "TOKEN-SEGRETO", "DA-NON-LEGGERE"):
                self.assertNotIn(segreto, tutto)

    def test_errori_e_casi_limite(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data"
            S.scrivi(ing / "system_ce" / "0" / "accounts_ce.db", b"\x99" * 1024)       # FBE non decifrato
            S.scrivi(ing / "system" / "build.prop", "# solo commenti\n\n")
            S.scrivi(ing / "system" / "users" / "0" / "settings_global.xml", "<settings><rotto")
            S.scrivi(ing / "system" / "users" / "0" / "settings_system.xml", "<!DOCTYPE s><settings/>")
            S.scrivi(ing / "altro.txt", "x")
            riep = S.esegui(D, caso, base / "ing")
            self.assertEqual((riep["n_hit"], riep["n_errori"], riep["n_avvisi"]), (0, 3, 1))


if __name__ == "__main__":
    unittest.main()
