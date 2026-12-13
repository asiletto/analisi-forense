# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser connettivita-android: Wi-Fi (senza PSK) e Bluetooth (senza chiavi). Dati SINTETICI.

    uv run plugins/forense/skills/artefatti-android/prove/prova_connettivita.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402

C = S.carica("connettivita.py")
UTC = " - UTC (yyyy-mm-dd)"


class Prova(unittest.TestCase):
    def test_wifi_e_bluetooth(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "misc"
            S.scrivi(ing / "apexdata" / "com.android.wifi" / "WifiConfigStore.xml", S.wifi_store_xml())
            S.scrivi(ing / "wifi" / "WifiConfigStore.xml", S.wifi_store_abx())
            S.scrivi(ing / "bluedroid" / "bt_config.conf", S.bt_config())
            for _ in range(2):
                riep = S.esegui(C, caso, base / "ing")
                self.assertEqual((riep["n_errori"], riep["n_avvisi"]), (0, 1))     # una rete senza SSID
            w = {x["Network Name (SSID)"]: x for x in S.hit(caso, "Network Profiles")}
            self.assertEqual(set(w), {"RetePsk", "ReteAperta", "ReteSae", "ReteNonQuotata", "ReteWep", "ReteAbx", "ReteStrana"})
            psk = w["RetePsk"]
            self.assertEqual((psk["Authentication"], psk["Rete nascosta"], psk["Connessa almeno una volta"],
                              psk["Connessione automatica"]), ("WPA/WPA2-PSK", "no", "sì", "no"))
            self.assertEqual((psk["Creata da"], psk["Default Gateway MAC"], psk["MAC randomizzato"]),
                             ("com.esempio.app", "00:00:00:00:00:01", "02:00:00:00:00:02"))
            self.assertEqual(psk["Creazione (testo originale)"], "time=01-02 03:04:05.000")
            self.assertEqual((w["ReteAperta"]["Authentication"], w["ReteAperta"]["Rete nascosta"],
                              w["ReteAperta"]["Connessa almeno una volta"]), ("Aperta", "sì", "no"))
            self.assertEqual(w["ReteSae"]["Authentication"], "WPA3-SAE")
            self.assertEqual(w["ReteNonQuotata"]["Authentication"], "codice 77")
            self.assertEqual(w["ReteWep"]["Authentication"], "WEP")
            self.assertNotIn("Authentication", w["ReteStrana"])
            self.assertEqual(w["ReteAbx"]["Authentication"], "WPA3-SAE")
            bt = S.hit(caso, "Dispositivi Bluetooth Android")
            self.assertEqual([b["Ruolo"] for b in bt], ["Adattatore locale", "Dispositivo associato", "Dispositivo associato"])
            self.assertEqual((bt[0]["Nome"], bt[0]["Indirizzo Bluetooth"]), ("Telefono di prova", "00:00:00:00:00:aa"))
            self.assertEqual(bt[0]["Creazione configurazione (testo originale)"], "2020-01-02 03:04:05")
            self.assertEqual((bt[1]["Nome"], bt[1]["Tipo"], bt[1]["Produttore (codice)"]), ("Cuffie di prova", "classico", "15"))
            self.assertEqual(bt[1]["Data ultima voce" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertEqual(bt[2]["Tipo"], "LE")
            import casodb
            c = casodb.apri(caso, sola_lettura=True)
            tutto = " ".join(str(tuple(r)) for r in c.db.execute("SELECT * FROM frammento"))
            c.chiudi()
            for segreto in ("PSK-SEGRETA", "CHIAVE-DA-NON-LEGGERE", "ALTRA-CHIAVE", "DA-NON-LEGGERE", "Salt"):
                self.assertNotIn(segreto, tutto)

    def test_errori_e_bt_tipo_sconosciuto(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "misc"
            S.scrivi(ing / "wifi" / "WifiConfigStore.xml", "<WifiConfigStoreData><rotto")
            S.scrivi(ing / "bluedroid" / "bt_config.conf", "[00:00:00:00:00:09]\nDevType = 9\n")
            S.scrivi(ing / "estraneo.txt", "x")
            riep = S.esegui(C, caso, base / "ing")
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (1, 1))
            self.assertEqual(S.hit(caso, "Dispositivi Bluetooth Android")[0]["Tipo"], "9")


if __name__ == "__main__":
    unittest.main()
