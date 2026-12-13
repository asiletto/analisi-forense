# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di usagestats protobuf (V1 e V2) e del decodificatore protobuf_minimo con dati SINTETICI.

    uv run plugins/forense/skills/artefatti-android/prove/prova_usagestats.py

I protobuf sono costruiti qui dalle definizioni AOSP (usagestatsservice.proto e usagestatsservice_v2.proto): nessun
dato reale. Il parser è `app.py`; il decodificatore è `lib/protobuf_minimo.py`.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402
import protobuf_minimo as pb    # noqa: E402

A = S.carica("app.py")
UTC = " - UTC (yyyy-mm-dd)"
INIZIO = "1577934245000"           # 2020-01-02T03:04:05Z


def sono(caso, tipo, **filtro):
    return [h for h in S.hit(caso, tipo) if all(h.get(k) == v for k, v in filtro.items())]


class ProvaProtobufMinimo(unittest.TestCase):
    def test_varint_e_campi(self):
        self.assertEqual(pb.varint(b"\xac\x02", 0), (300, 2))
        self.assertEqual(list(pb.campi(S.pb_v(1, 5) + S.pb_l(2, "ab") + S.pb_32(3, 7) + S.pb_64(4, 9))),
                         [(1, 0, 5), (2, 2, b"ab"), (3, 5, 7), (4, 1, 9)])
        self.assertEqual(pb.con_segno(2 ** 64 - 500), -500)
        self.assertEqual(pb.con_segno(2 ** 32 - 3, 32), -3)
        self.assertEqual(pb.con_segno(5), 5)
        self.assertEqual(pb.testo(b"a\xffb"), "a�b")

    def test_errori(self):
        with self.assertRaises(pb.Troncato):
            pb.varint(b"\x80", 0)
        with self.assertRaises(pb.ErroreProtobuf):
            pb.varint(b"\x80" * 11, 0)
        for dati in (b"\x00\x01",                # numero di campo 0
                     b"\x0b",                    # gruppo (tipo 3)
                     b"\x0e",                    # tipo 6
                     S.pb_varint((1 << 29) << 3)):   # numero troppo grande
            with self.assertRaises(pb.ErroreProtobuf):
                list(pb.campi(dati))
        for dati in (b"\x09abc", b"\x0d\x01", b"\x0a\x05ab", b"\x08"):    # 64 bit, 32 bit, lungo e varint troncati
            with self.assertRaises(pb.Troncato):
                list(pb.campi(dati))

    def test_prefisso_valido(self):
        buono = S.pb_v(1, 5) + S.pb_l(2, "abc")
        self.assertTrue(pb.prefisso_valido(buono))
        self.assertTrue(pb.prefisso_valido(buono + b"\x12\x09ab"))       # ultimo campo troncato
        self.assertFalse(pb.prefisso_valido(b"\x12\x09ab"))               # nessun campo completo
        self.assertFalse(pb.prefisso_valido(b""))
        self.assertFalse(pb.prefisso_valido(b"\x00\x00"))                 # campo 0
        self.assertFalse(pb.prefisso_valido(S.pb_v(99, 1)))               # numero oltre il massimo
        self.assertFalse(pb.prefisso_valido(buono + b"\x0b"))             # gruppo dopo campi buoni


class ProvaUsagestats(unittest.TestCase):
    def _caso(self, base):
        caso = S.nuovo_caso(base)
        us = base / "ing" / "data" / "system" / "usagestats" / "0"
        S.scrivi(us / "daily" / INIZIO, S.usagestats_v1())
        S.scrivi(us / "weekly" / (INIZIO + "-c"), S.usagestats_v2())
        S.scrivi(us / "mappings", S.MAPPINGS_V2)
        S.scrivi(us / "version", "5")
        S.scrivi(base / "ing" / "data" / "system_ce" / "10" / "usagestats" / "daily" / INIZIO, S.usagestats_v2(False))
        return caso

    def test_v1_v2_e_v2_senza_mappings(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = self._caso(base)
            for _ in range(2):                                              # il rilancio non crea doppioni
                riep = S.esegui(A, caso, base / "ing")
                self.assertEqual((riep["codice"], riep["n_errori"]), (0, 0))
                self.assertEqual(riep["n_hit"], (2 + 4 + 2) + (3 + 4 + 3) + (3 + 4 + 3))
            uso = S.hit(caso, "Uso app Android")
            ev = S.hit(caso, "Eventi uso app Android")
            # --- V1
            v1 = [u for u in uso if u["Formato"] == "protobuf V1"]
            self.assertEqual([u["Application Name"] for u in v1], ["com.esempio.app", "com.stringa.diretta"])
            a = v1[0]
            self.assertEqual((a["Ultimo uso" + UTC], a["Tempo attivo (ms)"], a["Numero di avvii"]),
                             ("2020-01-02T03:04:10.000000Z", 12000, 7))
            self.assertEqual((a["Ultimo evento"], a["Tempo visibile (ms)"], a["Tempo servizio in primo piano (ms)"]),
                             ("MOVE_TO_FOREGROUND", 9000, 3000))
            self.assertEqual((a["Ultima visibilità" + UTC], a["Ultimo servizio in primo piano" + UTC]),
                             ("2020-01-02T03:04:09.000000Z", "2020-01-02T03:04:05.100000Z"))
            self.assertEqual((a["Intervallo"], a["Utente Android"], a["Inizio intervallo" + UTC],
                              a["Fine intervallo" + UTC]),
                             ("daily", "0", "2020-01-02T03:04:05.000000Z", "2020-01-03T03:04:05.000000Z"))
            self.assertNotIn("Ultimo uso" + UTC, v1[1])
            self.assertNotIn("Numero di avvii", v1[1])
            e1 = [e for e in ev if e["Formato"] == "protobuf V1"]
            self.assertEqual([e["Evento"] for e in e1],
                             ["MOVE_TO_FOREGROUND", "MOVE_TO_BACKGROUND", "KEYGUARD_SHOWN", "SCONOSCIUTO (200)"])
            self.assertEqual((e1[0]["Application Name"], e1[0]["Classe"], e1[0]["Codice evento"]),
                             ("com.esempio.app", "com.esempio.app.MainActivity", 1))
            self.assertEqual((e1[0]["Data/Ora" + UTC], e1[0]["Istanza dell'attività"], e1[0]["Flag"],
                              e1[0]["Pacchetto radice del task"]), ("2020-01-02T03:04:06.000000Z", 99, 2, "com.root"))
            self.assertEqual((e1[0]["ID scorciatoia"], e1[0]["Canale di notifica"], e1[0]["Locus ID"]),
                             ("scorciatoia1", "com.esempio.app.MainActivity", "com.altra.app"))
            self.assertEqual(e1[2].get("Canale di notifica"), None)
            self.assertNotIn("Classe", e1[1])
            self.assertEqual((e1[2]["Application Name"], e1[2]["Classe"], e1[2]["Data/Ora" + UTC]),
                             ("com.diretto.nome", "com.diretto.Classe", "2020-01-02T03:04:04.500000Z"))
            self.assertNotIn("Application Name", e1[3])                       # indice fuori dal pool
            self.assertEqual(e1[3]["Stato standby"], "FREQUENT")
            # --- V2 con mappings (file con suffisso -c)
            v2 = [u for u in uso if u["Formato"] == "protobuf V2" and u["Utente Android"] == "0"]
            self.assertEqual([u["Application Name"] for u in v2], ["com.esempio.app", "com.altra.app", "token:6"])
            self.assertEqual((v2[0]["Ultimo evento"], v2[0]["Intervallo"], v2[0]["Numero di avvii"]),
                             ("ACTIVITY_STOPPED", "weekly", 7))
            ev2 = [e for e in ev if e["Formato"] == "protobuf V2" and e["Utente Android"] == "0"]
            self.assertEqual([e["Evento"] for e in ev2],
                             ["MOVE_TO_FOREGROUND", "MOVE_TO_BACKGROUND", "SCREEN_INTERACTIVE", "KEYGUARD_HIDDEN"])
            self.assertEqual((ev2[0]["Application Name"], ev2[0]["Classe"], ev2[0]["Stato standby"],
                              ev2[0]["Istanza dell'attività"]), ("com.esempio.app", "com.esempio.app.Main", "ACTIVE", 77))
            self.assertEqual((ev2[0]["Pacchetto radice del task"], ev2[0]["Classe radice del task"]),
                             ("com.esempio.app.Main", "com.esempio.app"))      # indici nella lista del pacchetto dell'evento
            self.assertEqual((ev2[0]["ID scorciatoia"], ev2[0]["Canale di notifica"], ev2[0]["Locus ID"]),
                             ("com.esempio.app.Altra", "com.esempio.app.Main", "com.esempio.app.Altra"))
            self.assertEqual((ev2[1]["Classe"], ev2[1]["Stato standby"]), ("com.esempio.app.Altra", "RESTRICTED"))
            self.assertEqual((ev2[2]["Application Name"], ev2[2]["Stato standby"]), ("com.altra.app", "codice 77"))
            self.assertNotIn("Classe", ev2[2])                                 # classe non nei mappings
            self.assertNotIn("Application Name", ev2[3])
            # --- V2 senza mappings (utente 10, system_ce)
            senza = [u for u in uso if u["Utente Android"] == "10"]
            self.assertEqual([u["Application Name"] for u in senza], ["token:0", "token:1", "token:6"])
            self.assertEqual(len([e for e in ev if e["Utente Android"] == "10"]), 4)
            msg = " | ".join(m for _t, m in S.problemi(caso))
            self.assertIn("senza file mappings", msg)
            # --- contatori dello schermo e configurazioni (V1: un contatore e una configurazione senza dati)
            cont = S.hit(caso, "Contatori schermo Android")
            self.assertEqual(len(cont), 1 + 2 * 2)
            v1c = [c for c in cont if c["Formato"] == "protobuf V1"]
            self.assertEqual((v1c[0]["Contatore"], v1c[0]["Numero di volte"], v1c[0]["Tempo totale (ms)"],
                              v1c[0]["Intervallo"]), ("Schermo interattivo", 2, 5, "daily"))
            v2c = [c for c in cont if c["Formato"] == "protobuf V2" and c["Utente Android"] == "0"]
            self.assertEqual([(c["Contatore"], c["Numero di volte"], c.get("Tempo totale (ms)")) for c in v2c],
                             [("Keyguard mostrato", 3, 7000), ("Schermo interattivo", 2, None)])
            conf = S.hit(caso, "Configurazioni uso Android")
            self.assertEqual(len(conf), 3)
            self.assertEqual((conf[0]["Tempo attivo (ms)"] if "Tempo attivo (ms)" in conf[0] else None), None)
            v2k = [c for c in conf if c["Formato"] == "protobuf V2" and c["Utente Android"] == "0"][0]
            self.assertEqual((v2k["Ultimo uso" + UTC], v2k["Tempo attivo (ms)"], v2k["Numero di volte"], v2k["Attiva"],
                              v2k["Configurazione (byte)"]), ("2020-01-02T03:04:07.000000Z", 9000, 4, "sì", 3))
            self.assertIn("riferimenti a stringhe non risolti", msg)          # V1 e V2 con mappings
            # nessun contenuto: i protobuf non sono stati copiati altrove
            self.assertEqual(sorted(p.name for p in (base / "caso").rglob("*") if p.name.endswith(INIZIO)), [])

    def test_file_non_validi(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            us = base / "ing" / "data" / "system" / "usagestats" / "0"
            S.scrivi(us / "daily" / "100", b"\x0a\x03abc\x00\x01protobuf")           # campo 0: non protobuf
            S.scrivi(us / "daily" / "200", S.usagestats_v1()[:-3])                    # troncato
            S.scrivi(us / "daily" / "300", b"")                                       # vuoto: nessun hit, nessun errore
            S.scrivi(us / "weekly" / "400", S.usagestats_v2())
            S.scrivi(us / "mappings", b"\x00\x01")                                    # mappings illeggibile
            riep = S.esegui(A, caso, base / "ing")
            self.assertEqual(riep["n_errori"], 2)
            self.assertEqual(riep["n_hit"], 3 + 4 + 3)
            msg = " | ".join(m for _t, m in S.problemi(caso))
            self.assertIn("protobuf usagestats non valido", msg)
            self.assertIn("mappings illeggibile", msg)
            self.assertIn("token:0", [u["Application Name"] for u in S.hit(caso, "Uso app Android")])

    def test_limiti_e_mappings_collegamento(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            us = base / "ing" / "data" / "system" / "usagestats" / "0"
            S.scrivi(us / "daily" / "100", S.usagestats_v1())
            vero = S.scrivi(base / "fuori" / "mappings", S.MAPPINGS_V2)
            (us / "mappings").symlink_to(vero)                                        # un collegamento non si segue
            S.scrivi(us / "weekly" / "200", S.usagestats_v2())
            piccolo = A.USAGESTATS_MAX
            A.USAGESTATS_MAX = 50
            try:
                riep = S.esegui(A, caso, base / "ing")
            finally:
                A.USAGESTATS_MAX = piccolo
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (2, 0))
            self.assertIn("troppo grande", " | ".join(m for _t, m in S.problemi(caso)))
            riep = S.esegui(A, caso, base / "ing")
            self.assertEqual(riep["n_errori"], 0)
            nomi = [u["Application Name"] for u in S.hit(caso, "Uso app Android") if u["Intervallo"] == "weekly"]
            self.assertEqual(nomi, ["token:0", "token:1", "token:6"])               # il collegamento non è stato seguito

    def test_formato_e_percorsi(self):
        v1_vuoto = S.pb_l(20, S.pb_l(1, "x"))
        v2_vuoto = S.pb_l(20, S.pb_v(1, 1))
        senza_nome = S.pb_l(20, S.pb_v(4, 1))
        self.assertEqual(A.decodifica_intervallo(v1_vuoto)[0], "v1")
        self.assertEqual(A.decodifica_intervallo(v2_vuoto)[0], "v2")
        self.assertEqual(A.decodifica_intervallo(senza_nome)[0], "v1")
        self.assertEqual(A.decodifica_intervallo(senza_nome, {})[0], "v2")
        self.assertEqual(A.decodifica_intervallo(b"")[0:4], ("v1", None, [], []))
        self.assertEqual(A.decodifica_intervallo(S.pb_v(1, 5) + S.pb_v(2, 1))[0], "v2")
        self.assertEqual(A._numero_file("123-c"), 123)
        self.assertIsNone(A._numero_file("123.bak"))
        self.assertIsNone(A._numero_file("-c"))
        self.assertEqual(A._utente(Path("/x/system/usagestats/7/daily/1")), "7")
        self.assertEqual(A._utente(Path("/x/system_ce/8/usagestats/daily/1")), "8")
        self.assertIsNone(A._utente(Path("/x/usagestats/daily/1")))
        self.assertIsNone(A._utente(Path("/x/altro/1")))
        self.assertEqual(A._nome_evento(31), "APP_COMPONENT_USED")
        self.assertEqual(A._nome_evento(99), "SCONOSCIUTO (99)")


if __name__ == "__main__":
    unittest.main()
