# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser messaggi-android con database SINTETICI (nessun dato reale).

    uv run plugins/forense/skills/artefatti-android/prove/prova_messaggi.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402

M = S.carica("messaggi.py")
UTC = " - UTC (yyyy-mm-dd)"


class Prova(unittest.TestCase):
    def test_sms_mms_e_bugle(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "data"
            S.mmssms(ing / "com.android.providers.telephony" / "databases" / "mmssms.db")
            S.bugle(ing / "com.google.android.apps.messaging" / "databases" / "bugle_db", con_wal=True)
            for _ in range(2):                                              # il rilancio non crea doppioni
                riep = S.esegui(M, caso, base / "ing")
                self.assertEqual(riep["codice"], 0)
                self.assertEqual(riep["n_errori"], 0)
                self.assertEqual(riep["n_hit"], 4 + 4 + 8)                  # sms + pdu + messaggi di Google Messages
            msg = S.hit(caso, "Messaggi Android")
            prov = [m for m in msg if m["Origine"].startswith("Provider")]
            bug = [m for m in msg if m["Origine"] == "Google Messages"]
            self.assertEqual([m["Direzione"] for m in prov[:4]], ["Ricevuto", "Inviato", "Bozza", "altro (tipo 9)"])
            self.assertEqual(prov[0]["Testo"], "ciao dal test")
            self.assertEqual(prov[0]["Data/Ora" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertNotIn("Data/Ora" + UTC, prov[2])                      # data zero non salvata
            self.assertNotIn("Data invio" + UTC, prov[1])
            self.assertEqual(prov[0]["Letto"], "sì")
            # MMS ricevuto: testo, allegato (non smil), mittente
            mms_in, mms_out, mms_vuoto, mms_box7 = prov[4:]
            self.assertEqual((mms_in["Protocollo"], mms_in["Indirizzo"], mms_in["Testo"], json.loads(mms_in["Allegati"])),
                             ("MMS", "+39 000 0000003", "testo dell mms", ["image/jpeg"]))
            self.assertEqual(json.loads(mms_in["Partecipanti"]), ["+39 000 0000003", "insert-address-token"])
            self.assertEqual(mms_out["Indirizzo"], "+39 000 0000003, mario@esempio.it")
            self.assertEqual(mms_out["Direzione"], "Inviato")
            self.assertNotIn("Indirizzo", mms_vuoto)
            self.assertEqual(mms_box7["Direzione"], "altro (box 7)")
            # Google Messages: direzione da sender_id/self_id, poi dallo stato
            dirs = [m["Direzione"] for m in bug]
            self.assertEqual(dirs, ["Ricevuto", "Inviato", "Inviato", "Ricevuto", "non determinata", "Ricevuto",
                                    "Inviato", "Ricevuto"])
            self.assertEqual(bug[0]["Nome contatto"], "Mario Rossi")
            self.assertEqual(bug[0]["Testo"], "ciao bugle")
            self.assertEqual(bug[0]["Indirizzo"], "+39 000 0000001")
            self.assertEqual(bug[1]["Indirizzo"], "+39 000 0000001")              # inviato: gli altri partecipanti
            self.assertEqual(json.loads(bug[2]["Allegati"]), ["image/png"])
            self.assertEqual(bug[2]["Protocollo"], "MMS")
            self.assertEqual(bug[3]["Protocollo"], "MMS (notifica push)")
            self.assertEqual(bug[4]["Protocollo"], "altro (codice 7)")
            self.assertNotIn("Protocollo", bug[6])                              # protocollo NULL
            self.assertEqual(bug[4]["Indirizzo"], "+39 000 0000009")
            self.assertNotIn("Indirizzo", bug[5])                                # partecipante senza destinazione
            self.assertEqual(bug[7]["Testo"], "solo nel wal")                  # riga letta dal WAL
            avvisi = [m for t, m in S.problemi(caso) if "WAL" in m]
            self.assertTrue(avvisi)

    def test_file_cifrato_vuoto_e_senza_tabelle(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing"
            S.scrivi(ing / "data/data/com.google.android.apps.messaging/databases/bugle_db", b"\x01" * 4096)
            S.mmssms_senza_tabelle(ing / "data/data/com.android.providers.telephony/databases/mmssms.db")
            riep = S.esegui(M, caso, ing)
            self.assertEqual(riep["n_hit"], 0)
            self.assertEqual(riep["n_errori"], 1)                         # il file senza firma SQLite
            self.assertEqual(riep["n_avvisi"], 1)                         # lo schema senza sms/pdu
            self.assertEqual(riep["stato"], "riuscita")

    def test_database_corrotto_e_file_estraneo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing"
            # firma SQLite valida ma pagine rovinate: l'errore è del singolo file, il parser non si ferma
            S.scrivi(ing / "data/data/com.android.providers.telephony/databases/mmssms.db",
                     b"SQLite format 3\x00" + b"\xff" * 4000)
            S.bugle(ing / "data/data/com.google.android.apps.messaging/databases/bugle_db")
            S.scrivi(ing / "mmssms.db-wal", b"x")                         # trovato dal modello ma non è un database
            riep = S.esegui(M, caso, ing)
            self.assertEqual(riep["n_errori"], 1)
            self.assertEqual(riep["n_hit"], 7)


if __name__ == "__main__":
    unittest.main()
