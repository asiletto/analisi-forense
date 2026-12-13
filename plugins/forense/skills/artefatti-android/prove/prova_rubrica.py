# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser chiamate-contatti-android con database SINTETICI (nessun dato reale).

    uv run plugins/forense/skills/artefatti-android/prove/prova_rubrica.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402

R = S.carica("rubrica.py")
UTC = " - UTC (yyyy-mm-dd)"
DB = "data/data/com.android.providers.contacts/databases"


class Prova(unittest.TestCase):
    def test_calllog_e_contatti_schema_nuovo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.calllog(base / "ing" / DB / "calllog.db")
            S.contacts2_nuovo(base / "ing" / DB / "contacts2.db")
            for _ in range(2):
                riep = S.esegui(R, caso, base / "ing")
                self.assertEqual((riep["n_errori"], riep["n_hit"]), (0, 5 + 2))
            ch = S.hit(caso, "Registro chiamate Android")
            self.assertEqual([c.get("Tipo chiamata") for c in ch],
                             ["Ricevuta", "Persa", "Effettuata", "altro (tipo 99)", None])
            self.assertEqual((ch[0]["Numero"], ch[0]["Durata (secondi)"], ch[0]["Nome in rubrica"], ch[0]["Paese"]),
                             ("+39 000 0000001", 65, "Mario", "IT"))
            self.assertEqual(ch[0]["Data/Ora" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertEqual((ch[0]["Videochiamata"], ch[1]["Videochiamata"]), ("no", "sì"))
            self.assertEqual(ch[0]["Numero della SIM"], "+39 000 0000000")
            self.assertNotIn("Data/Ora" + UTC, ch[2])                    # data zero non salvata
            co = S.hit(caso, "Contatti Android")
            self.assertEqual(co[0]["Nome"], "Mario Rossi")
            self.assertEqual(json.loads(co[0]["Numeri di telefono"]), ["+39 000 0000001", "+39 000 0000011"])
            self.assertEqual(json.loads(co[0]["Indirizzi e-mail"]), ["mario@esempio.it"])
            self.assertEqual((co[0]["Organizzazione"], co[0]["Preferito"], co[0]["Eliminato"]),
                             ("Esempio SPA", "sì", "no"))
            self.assertEqual(co[0]["Account di sincronizzazione"], "com.google: mario@esempio.it")
            self.assertEqual(co[0]["Ultimo aggiornamento" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertEqual(co[1]["Eliminato"], "sì")
            self.assertNotIn("Account di sincronizzazione", co[1])

    def test_schema_vecchio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.contacts2_vecchio(base / "ing" / DB / "contacts2.db")
            riep = S.esegui(R, caso, base / "ing")
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (0, 1 + 3))
            self.assertEqual(S.hit(caso, "Registro chiamate Android")[0]["Tipo chiamata"], "Effettuata")
            co = S.hit(caso, "Contatti Android")
            self.assertEqual(co[0]["Account di sincronizzazione"], "com.google: luigi@esempio.it")
            self.assertEqual(co[0]["Volte contattato"], 4)
            self.assertEqual(co[0]["Ultimo contatto" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertEqual(co[1]["Account di sincronizzazione"], "solo.tipo: ?")
            self.assertNotIn("Volte contattato", co[1])                  # valore non numerico
            self.assertNotIn("Account di sincronizzazione", co[2])

    def test_senza_raw_contacts_cifrato_e_corrotto(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing"
            S.contacts2_senza_raw(ing / DB / "contacts2.db")
            S.scrivi(ing / DB / "calllog.db", b"\xaa" * 2048)              # FBE non decifrato
            S.scrivi(ing / "altro" / "com.android.providers.contacts/databases/calllog.db",
                     b"SQLite format 3\x00" + b"\xff" * 4000)
            riep = S.esegui(R, caso, ing)
            self.assertEqual((riep["n_hit"], riep["n_errori"]), (0, 2))
            self.assertEqual(S.hit(caso, "Contatti Android"), [])


if __name__ == "__main__":
    unittest.main()
