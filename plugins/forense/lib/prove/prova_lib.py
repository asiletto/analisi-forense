# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove della libreria comune con dati sintetici (nessuna evidenza reale).

    uv run plugins/forense/lib/prove/prova_lib.py            # tutte le prove
    uv run plugins/forense/lib/prove/prova_lib.py -v ProvaTempo

La prova di carico inserisce 100 000 hit con 8 campi ciascuno e stampa la velocità.
"""
import datetime as dt
import json
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import archivio        # noqa: E402
import casodb          # noqa: E402
import flusso          # noqa: E402
import immagine        # noqa: E402
import parser_comune   # noqa: E402
import ricerca         # noqa: E402
import sqlite3         # noqa: E402
import tempo           # noqa: E402
from casodb import Campo, Posizione   # noqa: E402


class ProvaTempo(unittest.TestCase):
    def test_filetime(self):
        self.assertEqual(tempo.da_filetime(132223104000000000).iso, "2020-01-01T00:00:00.000000Z")
        self.assertEqual(tempo.da_filetime(struct.pack("<Q", 132223104000000000 + 1234567)).iso,
                         "2020-01-01T00:00:00.123456Z")
        self.assertIsNone(tempo.da_filetime(0))
        self.assertIsNone(tempo.da_filetime(None))
        self.assertIsNone(tempo.da_filetime(0x7FFFFFFFFFFFFFFF))

    def test_epoch(self):
        self.assertEqual(tempo.da_epoch(1577836800).iso, "2020-01-01T00:00:00.000000Z")
        self.assertEqual(tempo.da_epoch(1577836800.5).us, 1577836800500000)
        self.assertEqual(tempo.da_epoch_ms(1577836800123).iso, "2020-01-01T00:00:00.123000Z")
        self.assertEqual(tempo.da_epoch_us(1577836800123456).iso, "2020-01-01T00:00:00.123456Z")
        self.assertIsNone(tempo.da_epoch(0))
        self.assertEqual(tempo.da_epoch(-86400).iso, "1969-12-31T00:00:00.000000Z")

    def test_webkit(self):
        self.assertEqual(tempo.da_webkit(13222310400000000).iso, "2020-01-01T00:00:00.000000Z")
        self.assertIsNone(tempo.da_webkit(0))

    def test_ole(self):
        self.assertEqual(tempo.da_ole(43831.0).iso, "2020-01-01T00:00:00.000000Z")
        self.assertEqual(tempo.da_ole(43831.5).iso, "2020-01-01T12:00:00.000000Z")
        i = tempo.da_ole(43831.5, "Europe/Rome")
        self.assertEqual(i.iso, "2020-01-01T11:00:00.000000Z")
        self.assertTrue(i.locale)
        self.assertIsNone(tempo.da_ole(0))

    def test_dos(self):
        data, ora = (40 << 9) | (1 << 5) | 1, (12 << 11) | (30 << 5) | 5
        i = tempo.da_dos(data, ora, "Europe/Rome")
        self.assertEqual(i.iso, "2020-01-01T11:30:10.000000Z")
        self.assertTrue(i.locale)
        self.assertEqual(i.originale, "2020-01-01 12:30:10")
        senza = tempo.da_dos(data, ora, None)
        self.assertIsNone(senza.us)
        self.assertEqual(senza.originale, "2020-01-01 12:30:10")
        self.assertIsNone(tempo.da_dos(0, 0, "UTC"))

    def test_systemtime(self):
        dati = struct.pack("<8H", 2020, 7, 3, 1, 10, 20, 30, 456)
        self.assertEqual(tempo.da_systemtime(dati).iso, "2020-07-01T10:20:30.456000Z")
        self.assertEqual(tempo.da_systemtime(dati, "Europe/Rome").iso, "2020-07-01T08:20:30.456000Z")
        self.assertIsNone(tempo.da_systemtime(bytes(16)))

    def test_iso_e_datetime(self):
        self.assertEqual(tempo.da_iso("2020-01-01T00:00:00Z").us, 1577836800000000)
        self.assertEqual(tempo.da_iso("2020-01-01 01:00:00+01:00").us, 1577836800000000)
        self.assertEqual(tempo.da_iso("2020-01-01T00:00:00.1234567Z").iso, "2020-01-01T00:00:00.123456Z")
        self.assertIsNone(tempo.da_iso("non è una data"))
        self.assertEqual(tempo.da_datetime(dt.datetime(2020, 1, 1)).us, 1577836800000000)

    def test_fusi(self):
        self.assertEqual(tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), "W. Europe Standard Time").iso,
                         "2020-07-01T10:00:00.000000Z")
        self.assertEqual(tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), "UTC+2").iso, "2020-07-01T10:00:00.000000Z")
        self.assertEqual(tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), "-05:30").iso, "2020-07-01T17:30:00.000000Z")
        self.assertIsNone(tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), "Fuso Inventato").us)
        self.assertIsNone(tempo.risolvi_fuso(None))


class ProvaTempoRami(unittest.TestCase):
    """Rami d'errore, valori vuoti e casi limite delle conversioni di tempo."""

    def test_istante_senza_us(self):
        i = tempo.Istante(None, locale=True, originale="2020-01-01 00:00:00")
        self.assertIsNone(i.iso)
        self.assertIsNone(i.datetime)
        self.assertIn("ora locale", str(i))

    def test_vuoti_e_impossibili(self):
        self.assertIsNone(tempo.da_filetime(b"\x00\x00"))                     # meno di 8 byte
        self.assertIsNone(tempo.da_epoch_ms(0)); self.assertIsNone(tempo.da_epoch_ms(None))
        self.assertIsNone(tempo.da_epoch_us(0)); self.assertIsNone(tempo.da_epoch_us(None))
        self.assertIsNone(tempo.da_datetime(None))
        self.assertIsNone(tempo.da_iso(""))
        self.assertIsNone(tempo.da_systemtime(None))
        self.assertIsNone(tempo.da_systemtime(struct.pack("<8H", 2020, 13, 3, 40, 0, 0, 0, 0)))  # mese/giorno impossibili
        self.assertIsNone(tempo.da_ole(1e12))                                 # OverflowError nel timedelta
        self.assertIsNone(tempo.da_dos((40 << 9) | (13 << 5) | 1, 0, "UTC"))  # mese 13
        self.assertIsNone(tempo.da_dos_utc(0, 0))                             # data vuota
        self.assertIsNone(tempo.da_dos_utc((40 << 9) | (13 << 5) | 1, 0))     # mese 13
        self.assertIsNone(tempo.locale_a_utc(None, "UTC"))
        self.assertIsNone(tempo.locale_a_utc(dt.datetime(1, 1, 1), "UTC"))     # fuori intervallo

    def test_locale_senza_fuso_e_fusi(self):
        ls = tempo.locale_senza_fuso("2020-01-01 12:00:00")
        self.assertTrue(ls.locale and ls.us is None)
        self.assertIsNone(tempo.risolvi_fuso("UTC+99"))                       # ore oltre 14
        self.assertIsNone(tempo.risolvi_fuso("UTC+ab"))                       # non è un numero
        self.assertIsNotNone(tempo.risolvi_fuso("GMT"))
        self.assertEqual(tempo.risolvi_fuso("+0130").utcoffset(None), dt.timedelta(hours=1, minutes=30))

    def test_helper_iso(self):
        self.assertIsNone(tempo.epoch_a_iso_secondi(0))
        self.assertEqual(tempo.epoch_a_iso_secondi(1577836800), "2020-01-01T00:00:00.000000Z")
        self.assertTrue(tempo.adesso().endswith("Z"))


class ProvaRicercaRami(unittest.TestCase):
    """Host punycode, URL malformati, troncamento e i modi di interrogazione meno comuni."""

    def test_host_punycode_ed_email(self):
        d = ricerca.documento(["vai su http://xn--caf-dma.example/pagina"], "Cronologia", "x")
        self.assertIn("xn--caf-dma.example", d["host"])
        self.assertIn("café.example", d["host"])                             # forma Unicode accanto
        ricerca.url_in("http://xn--/pagina")                                 # punycode non decodificabile: nessuna eccezione
        d2 = ricerca.documento(["scrivi a mario@esempio.org"], "Posta", "x")
        self.assertIn("esempio.org", d2["host"])

    def test_url_malformato_e_troncamento(self):
        self.assertEqual(ricerca.url_in("http://[:::/x"), [])                # urlsplit/hostname solleva: saltato
        lungo = "parola " * 40000
        d = ricerca.documento([lungo], "T", None)
        self.assertLessEqual(len(d["testo"]), ricerca.MAX_CARATTERI_HIT + 2000)

    def test_modi_interrogazione(self):
        self.assertEqual(ricerca.interroga("ciao mondo", "frase"), '"ciao mondo"')
        for modo in ("frase", "numero", "host", "parametro"):
            with self.assertRaises(ValueError):
                ricerca.interroga("   ...   ", modo)


def _caso_nuovo(cartella: Path) -> casodb.Caso:
    return casodb.apri(cartella / "caso", crea=True)


CAMPI = [Campo("Application Name", "testo", ruolo="programma"),
         Campo("Application Run Count", "intero", ruolo="conteggio"),
         Campo("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione"),
         Campo("Punteggio", "reale"),
         Campo("File caricati", "elenco"),
         Campo("Percorso di origine", "testo", ruolo="percorso", in_impronta=False)]


class ProvaCaso(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.caso = _caso_nuovo(Path(self.tmp.name))

    def tearDown(self):
        self.caso.chiudi()
        self.tmp.cleanup()

    def test_creazione(self):
        self.assertTrue((self.caso.cartella / "caso.db").exists())
        self.assertTrue((self.caso.cartella / "estratti").is_dir())
        self.assertTrue((self.caso.cartella / "log").is_dir())
        self.assertEqual(self.caso.leggi("versione_schema"), "1")
        self.caso.imposta("fuso", "Europe/Rome")
        self.assertEqual(self.caso.fuso, "Europe/Rome")
        with self.assertRaises(casodb.ErroreCaso):
            casodb.apri(Path(self.tmp.name) / "non-esiste")

    def test_viste_interrogabili(self):
        for (vista,) in self.caso.db.execute("SELECT name FROM sqlite_master WHERE type = 'view'").fetchall():
            self.caso.db.execute(f"SELECT * FROM {vista} LIMIT 1").fetchall()

    def test_hit_completo(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI, parser="prova")
        s1 = self.caso.aggiungi_sorgente("file", "Windows/Prefetch/CALC.EXE-11111111.pf", voce=100, voce_mft="100-128-1")
        s2 = self.caso.aggiungi_sorgente("file", "Windows/Prefetch/Altro.pf", copia_shadow=1)
        with self.caso.inizia_esecuzione(parser="prova", versione="1", ambito="P1") as es:
            h = es.hit(tipo, {"Application Name": "CALC.EXE", "Application Run Count": 3,
                              "Last Run Date/Time - UTC (yyyy-mm-dd)": tempo.da_filetime(132223104000000000),
                              "Punteggio": 0.5, "File caricati": ["a.dll", "b.dll"], "Percorso di origine": "x"},
                       s1, altre_posizioni=[Posizione(s2, "offset_file", "File Offset 16", 16)])
            es.hit(tipo, {"Application Name": "VUOTI.EXE", "Application Run Count": None, "Punteggio": None,
                          "File caricati": [], "Percorso di origine": ""}, s1)
            es.conta_ingresso(2)
            es.errore("record illeggibile", sorgente_id=s1, dove="record 7", eccezione=ValueError("rotto"))
            es.avviso("valore fuori scala")
        r = es.riepilogo()
        self.assertEqual((r["stato"], r["n_hit"], r["n_errori"], r["n_avvisi"], r["n_ingressi"]), ("riuscita", 2, 1, 1, 2))
        self.assertEqual(r["hit_per_tipo"], {"Prova": 2})
        json.loads(es.riepilogo_json())
        db = self.caso.db
        self.assertEqual(db.execute("SELECT count(*) FROM frammento WHERE hit_id = ?", (h,)).fetchone()[0], 6)
        self.assertEqual(db.execute("SELECT count(*) FROM frammento WHERE hit_id = ?", (h + 1,)).fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT count(*) FROM posizione WHERE hit_id = ?", (h,)).fetchone()[0], 2)
        riga = db.execute("SELECT * FROM v_timeline").fetchone()
        self.assertEqual(riga["data_utc"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(riga["sorgente"], "Windows/Prefetch/CALC.EXE-11111111.pf")
        self.assertIn("Application Name=CALC.EXE", riga["riepilogo"])
        campi = json.loads(db.execute("SELECT campi FROM v_hit WHERE hit_id = ?", (h,)).fetchone()[0])
        self.assertEqual(campi["Application Run Count"], 3)
        self.assertEqual(db.execute("SELECT programma, conteggio FROM v_esecuzioni WHERE hit_id = ?", (h,)).fetchone()[:],
                         ("CALC.EXE", 3))
        self.assertEqual(db.execute("SELECT messaggio FROM v_errori WHERE livello = 'errore'").fetchone()[0],
                         "record illeggibile: ValueError: rotto")
        self.assertEqual(db.execute("SELECT n_hit FROM v_conteggi WHERE nome = 'Prova'").fetchone()[0], 2)

    def test_errori_d_uso(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        es = self.caso.inizia_esecuzione(parser="prova")
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Campo inesistente": 1}, s)
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": "x"})                      # manca la sorgente
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Last Run Date/Time - UTC (yyyy-mm-dd)": "2020-01-01"}, s)   # testo al posto di Istante
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Last Run Date/Time - UTC (yyyy-mm-dd)": dt.datetime(2020, 1, 1)}, s)  # senza fuso
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": b"byte"}, s)
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.definisci_tipo("Altro", "Nostri", [Campo("x", "testo", ruolo="ruolo-inventato")])
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.definisci_tipo("Prova", "Nostri", [Campo("Application Name", "intero")])
        es.chiudi()

    def test_tipo_ridefinito_aggiunge_campi(self):
        self.caso.definisci_tipo("Prova", "Nostri", CAMPI[:2])
        t = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        self.assertEqual(t.ordine, [c.nome for c in CAMPI])

    def test_data_locale(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        with self.caso.inizia_esecuzione(parser="prova") as es:
            h1 = es.hit(tipo, {"Last Run Date/Time - UTC (yyyy-mm-dd)": tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), "Europe/Rome")}, s)
            h2 = es.hit(tipo, {"Last Run Date/Time - UTC (yyyy-mm-dd)": tempo.locale_a_utc(dt.datetime(2020, 7, 1, 12), None)}, s)
            es.hit(tipo, {"Last Run Date/Time - UTC (yyyy-mm-dd)": tempo.locale_a_utc(dt.datetime(2020, 7, 2, 12), None)}, s)
        f1 = self.caso.db.execute("SELECT * FROM frammento WHERE hit_id = ?", (h1,)).fetchone()
        self.assertEqual((f1["data_utc"], f1["data_locale"], f1["testo"]),
                         ("2020-07-01T10:00:00.000000Z", 1, "2020-07-01 12:00:00"))
        f2 = self.caso.db.execute("SELECT * FROM frammento WHERE hit_id = ?", (h2,)).fetchone()
        self.assertEqual((f2["data_utc"], f2["data_us"], f2["data_locale"], f2["testo"]), (None, None, 1, "2020-07-01 12:00:00"))
        self.assertEqual(es.n_avvisi, 1)                                # un avviso solo per campo

    def test_impronta(self):
        a = casodb.impronta("T", {"x": "uno", "y": 2})
        self.assertEqual(a, casodb.impronta("T", {"y": 2, "x": " uno "}))
        self.assertNotEqual(a, casodb.impronta("T", {"x": "uno", "y": 3}))
        self.assertNotEqual(a, casodb.impronta("U", {"x": "uno", "y": 2}))
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s1 = self.caso.aggiungi_sorgente("file", "vivo")
        s2 = self.caso.aggiungi_sorgente("file", "ombra", copia_shadow=1)
        with self.caso.inizia_esecuzione(parser="prova", ambito="vivo") as es:
            es.hit(tipo, {"Application Name": "A.EXE", "Application Run Count": 1, "Percorso di origine": "p1"}, s1)
        with self.caso.inizia_esecuzione(parser="prova", ambito="vss1", recuperato=True) as es:
            es.hit(tipo, {"Application Name": "A.EXE", "Application Run Count": 1, "Percorso di origine": "p2"}, s2)
        d = self.caso.db.execute("SELECT * FROM v_duplicati").fetchone()
        self.assertEqual((d["copie"], d["di_cui_recuperati"]), (2, 1))

    def test_rilancio_sostituisce(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        for giro in range(3):
            with self.caso.inizia_esecuzione(parser="prova", ambito="P1") as es:
                for i in range(10):
                    es.hit(tipo, {"Application Name": f"{giro}-{i}"}, s)
        with self.caso.inizia_esecuzione(parser="prova", ambito="P2") as es:
            es.hit(tipo, {"Application Name": "altro ambito"}, s)
        db = self.caso.db
        self.assertEqual(db.execute("SELECT count(*) FROM hit").fetchone()[0], 11)
        self.assertEqual(db.execute("SELECT count(*) FROM frammento").fetchone()[0], 11)
        self.assertEqual(db.execute("SELECT count(*) FROM esecuzione WHERE stato = 'sostituita'").fetchone()[0], 2)
        self.assertIsNotNone(self.caso.gia_fatta("parser", "prova", "P1"))
        self.assertIsNone(self.caso.gia_fatta("parser", "prova", "P9"))

    def test_eccezione_chiude_come_fallita(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        with self.assertRaises(RuntimeError):
            with self.caso.inizia_esecuzione(parser="prova") as es:
                es.hit(tipo, {"Application Name": "x"}, s)
                es.scrivi()
                raise RuntimeError("guasto")
        r = self.caso.db.execute("SELECT stato, n_errori, n_hit FROM esecuzione").fetchone()
        self.assertEqual(tuple(r), ("fallita", 1, 0))
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 0)

    def test_sorgenti_ed_estratti(self):
        n = self.caso.aggiungi_sorgenti([
            {"tipo": "file", "percorso": "Windows/System32/config/SYSTEM", "voce": 5, "voce_mft": "5-128-1", "dimensione": 10},
            {"tipo": "file", "percorso": "Users/mario/NTUSER.DAT", "voce": 6, "voce_mft": "6-128-1"},
            {"tipo": "file", "percorso": "Users/mario/NTUSER.DAT", "voce": 6, "voce_mft": "6-128-1"}])
        self.assertEqual(n, 3)                           # senza padre (NULL) SQLite non riconosce il doppione: vedi la prova dopo
        sid = self.caso.cerca_sorgente("windows\\system32\\CONFIG\\system")
        self.assertIsNotNone(sid)
        r = self.caso.info_sorgente(sid)
        self.assertEqual((r["nome"], r["estensione"]), ("SYSTEM", None))
        self.assertEqual(self.caso.info_sorgente(self.caso.cerca_sorgente("Users/mario/NTUSER.DAT"))["estensione"], "dat")
        locale = self.caso.cartella_estratti / "P1" / "Windows" / "System32" / "config" / "SYSTEM"
        locale.parent.mkdir(parents=True)
        locale.write_bytes(b"regf")
        self.caso.registra_estratto(sid, locale, "hive", 4, "m", "s1", "s256")
        self.assertEqual(self.caso.sorgente_da_file(locale), sid)
        fuori = Path(self.tmp.name) / "sciolto.pf"
        fuori.write_bytes(b"x")
        e1 = self.caso.sorgente_da_file(fuori)
        self.assertEqual(self.caso.sorgente_da_file(fuori), e1)
        self.assertEqual(self.caso.info_sorgente(e1)["tipo"], "esterno")

    def test_doppioni_con_padre(self):
        padre = self.caso.aggiungi_sorgente("partizione", None, nome="P1")
        righe = [{"tipo": "file", "percorso": "a/b.txt", "voce_mft": "9-128-1", "padre_id": padre}] * 2
        self.assertEqual(self.caso.aggiungi_sorgenti(list(map(dict, righe))), 1)
        self.assertEqual(self.caso.aggiungi_sorgenti(list(map(dict, righe))), 0)

    def test_etichette_e_recuperato(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        with self.caso.inizia_esecuzione(parser="prova") as es:
            h = es.hit(tipo, {"Application Name": "x"}, s)
        self.assertEqual(self.caso.segna_recuperato([h]), 1)
        self.assertEqual(self.caso.db.execute("SELECT recuperato FROM hit WHERE hit_id = ?", (h,)).fetchone()[0], 1)
        self.caso.etichetta("da verificare", hit_id=h, nota="prova", autore="analista")
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM etichetta").fetchone()[0], 1)

    def test_indice(self):
        tipo = self.caso.definisci_tipo("Prova", "Nostri", CAMPI)
        s = self.caso.aggiungi_sorgente("file", "a")
        with self.caso.inizia_esecuzione(parser="prova") as es:
            es.hit(tipo, {"Application Name": "Blocco note segreto"}, s)
        self.assertFalse(self.caso.indice_aggiornato())
        self.assertEqual(self.caso.ricostruisci_indice(), 1)
        self.assertTrue(self.caso.indice_aggiornato())
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM testo_fts WHERE testo_fts MATCH 'segreto'").fetchone()[0], 1)

    def test_sola_lettura(self):
        cartella = self.caso.cartella
        ro = casodb.apri(cartella, sola_lettura=True)
        with self.assertRaises(Exception):
            ro.db.execute("INSERT INTO caso(chiave, valore) VALUES ('x', 'y')")
        ro.chiudi()

    def test_carico(self):
        campi = [Campo(f"Testo {i}", "testo") for i in range(4)] + [Campo("Numero", "intero"), Campo("Reale", "reale"),
                                                                    Campo("Quando", "data", ruolo="data_evento"),
                                                                    Campo("Altra data", "data")]
        tipo = self.caso.definisci_tipo("Carico", "Nostri", campi)
        s = self.caso.aggiungi_sorgente("file", "Windows/System32/winevt/Logs/Security.evtx")
        n = 100_000
        t0 = time.monotonic()
        with self.caso.inizia_esecuzione(parser="carico") as es:
            for i in range(n):
                es.hit(tipo, {"Testo 0": f"valore {i}", "Testo 1": "Microsoft-Windows-Security-Auditing", "Testo 2": "S-1-5-18",
                              "Testo 3": "testo un po' più lungo che somiglia ai dati di un evento " * 3,
                              "Numero": i, "Reale": i / 7, "Quando": tempo.da_epoch_us(1577836800000000 + i * 1000),
                              "Altra data": tempo.da_epoch_us(1577836800000000 - i)},
                       s, posizione="record_evtx", scostamento=i)
        durata = time.monotonic() - t0
        db = self.caso.db
        self.assertEqual(db.execute("SELECT count(*) FROM hit").fetchone()[0], n)
        self.assertEqual(db.execute("SELECT count(*) FROM frammento").fetchone()[0], n * 8)
        t1 = time.monotonic()
        finestra = db.execute("SELECT count(*) FROM v_timeline WHERE data_us BETWEEN ? AND ?",
                              (1577836800000000, 1577836800000000 + 999_000)).fetchone()[0]
        t_finestra = time.monotonic() - t1
        self.assertEqual(finestra, 1000 + 1)
        dimensione = (self.caso.cartella / "caso.db").stat().st_size
        print(f"\n[carico] {n} hit, {n * 8} frammenti in {durata:.1f} s = {n / durata:,.0f} hit/s; "
              f"finestra di 1 000 eventi dalla timeline in {t_finestra * 1000:.0f} ms; caso.db {dimensione / 1e6:.0f} MB",
              file=sys.stderr)
        self.assertGreater(n / durata, 3000)


class ProvaMigrazione(unittest.TestCase):
    """Le aggiunte di schema (revisioni 2 e 3) si applicano anche a un caso.db creato prima, senza toccare i dati."""

    def test_caso_vecchio_viene_aggiornato(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            caso = casodb.apri(cartella, crea=True)
            tipo = caso.definisci_tipo("T", "Nostri", [Campo("Nome", "testo")])
            with caso.inizia_esecuzione(parser="t", ambito="A") as es:
                es.hit(tipo, {"Nome": "uno"}, caso.aggiungi_sorgente("esterno", "/x"))
            # simula un caso della revisione 1: via tabelle, viste e chiave aggiunte dopo
            for v in ("v_hit_unici", "v_hit_secondari", "v_conteggi_unici", "v_timeline_unica", "v_copie_shadow"):
                caso.db.execute(f"DROP VIEW {v}")
            for t in ("hit_duplicato", "ricerca_fts", "ricerca_hit", "ricerca_percorsi_fts", "ricerca_percorso"):
                caso.db.execute(f"DROP TABLE {t}")
            caso.db.execute("DROP INDEX ix_sorgente_copia")
            caso.db.execute("DELETE FROM caso WHERE chiave = 'schema_rev'")
            caso.chiudi()
            self.assertTrue(casodb.migra(cartella))                   # applica
            self.assertFalse(casodb.migra(cartella))                  # idempotente
            caso = casodb.apri(cartella, sola_lettura=True)
            self.assertEqual(caso.leggi("schema_rev"), str(casodb.REVISIONE_SCHEMA))
            self.assertEqual(caso.leggi("versione_schema"), "1")
            self.assertEqual(caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 1)          # i dati non sono toccati
            for v in ("v_hit_unici", "v_conteggi_unici", "v_timeline_unica", "v_copie_shadow", "v_hit_secondari"):
                caso.db.execute(f"SELECT * FROM {v}").fetchall()
            caso.db.execute("SELECT count(*) FROM ricerca_fts").fetchone()
            caso.chiudi()

    def test_sola_lettura_su_database_fermo(self):
        """Un database WAL senza i file -wal/-shm si apre in sola lettura (prima dava 'unable to open')."""
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            casodb.apri(cartella, crea=True).chiudi()
            for suffisso in ("-wal", "-shm"):
                (cartella / ("caso.db" + suffisso)).unlink(missing_ok=True)
            caso = casodb.apri(cartella, sola_lettura=True)
            self.assertEqual(caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 0)
            caso.chiudi()


class ProvaRicerca(unittest.TestCase):
    """Normalizzazione dell'indice di ricerca e costruzione delle interrogazioni (dati inventati)."""

    def test_numeri_compatti(self):
        c = ricerca.numeri_compatti("Tel +39 333 123 4567; carta 4111 1111 1111 1111; ip 192.0.2.10; data 2020-03-05")
        self.assertIn("3331234567", c)
        self.assertIn("393331234567", c)
        self.assertIn("4111111111111111", c)
        self.assertIn("20200305", c)
        self.assertNotIn("192002010", c)                                   # un IPv4 non si compatta
        self.assertIn("6b87083876c1484eb7ae04046e6cc752", ricerca.numeri_compatti("{6B870838-76C1-484E-B7AE-04046E6CC752}"))
        self.assertIn("aabbccddeeff", ricerca.numeri_compatti("mac AA:BB:CC:DD:EE:FF"))

    def test_url_host_e_parametri(self):
        d = ricerca.documento(["visita https://www.Esempio.org/a/b.html?q=caff%C3%A8+nero&id=12#x=1"], "Cronologia", "Users/mario/x")
        self.assertIn("www.esempio.org", d["host"])
        self.assertIn("q caffè nero id 12 x 1", d["parametri"])
        self.assertIn("caffè nero", d["testo"])                            # forma decodificata
        self.assertEqual(d["sorgente"], "Users/mario/x")

    def test_interrogazioni(self):
        self.assertEqual(ricerca.interroga("x.exe"), '"x exe"')
        self.assertEqual(ricerca.interroga('"Users\\mario\\Downloads" caffè*'), '"users mario downloads" AND "caffe"*')
        self.assertEqual(ricerca.interroga("333-123-4567"), '("333 123 4567" OR "3331234567")')
        self.assertEqual(ricerca.interroga("333 123 4567", "numero"), '("3331234567" OR "333 123 4567")')
        self.assertEqual(ricerca.interroga("esempio.org", "host"), 'host : "esempio org"')
        self.assertEqual(ricerca.interroga("q=Caffè", "parametro"), 'parametri : "q caffe"')
        with self.assertRaises(ValueError):
            ricerca.interroga("   ...  ")

    def test_fts_end_to_end(self):
        """Le forme del numero, maiuscole e accenti, percorsi e URL si trovano davvero con FTS5."""
        con = sqlite3.connect(":memory:")
        con.execute("CREATE VIRTUAL TABLE r USING fts5(testo, host, parametri, sorgente, tipo, tokenize='unicode61 remove_diacritics 2', prefix='2 3')")
        doc = [
            (1, ["Telefono +39 333-123-4567 di Mario"], "Contatti", "Users/mario/Contatti.dat"),
            (2, ["Carta 4111111111111111 scaduta"], "Note", "Users/mario/Note.txt"),
            (3, ["https://www.esempio.org/cerca?q=caff%C3%A8&lang=it"], "Chrome", "Users/lucia/AppData/Local/Google/Chrome/User Data/Default/History"),
            (4, ["C:\\Users\\mario\\Downloads\\Setup.EXE"], "Prefetch", "Windows/Prefetch/SETUP.EXE-AAAA.pf"),
            (5, ["CAFFÈ Corretto"], "Note", "Users/lucia/Note.txt"),
        ]
        for i, v, tipo, src in doc:
            d = ricerca.documento(v, tipo, src)
            con.execute("INSERT INTO r(rowid, testo, host, parametri, sorgente, tipo) VALUES (?,?,?,?,?,?)",
                        (i, d["testo"], d["host"], d["parametri"], d["sorgente"], d["tipo"]))

        def trova(testo, modo="parola"):
            return [r[0] for r in con.execute("SELECT rowid FROM r WHERE r MATCH ? ORDER BY rowid", (ricerca.interroga(testo, modo),))]

        self.assertEqual(trova("3331234567"), [1])                       # numero compatto, scritto a gruppi nell'indice
        self.assertEqual(trova("333 123 4567", "numero"), [1])
        self.assertEqual(trova("4111 1111 1111 1111", "numero"), [2])    # a gruppi, scritto compatto nell'indice
        self.assertEqual(trova("4111-1111-1111-1111"), [2])
        self.assertEqual(trova("caffe"), [3, 5])                           # accenti e maiuscole indifferenti
        self.assertEqual(trova("CAFFÈ*"), [3, 5])
        self.assertEqual(trova("esempio.org", "host"), [3])
        self.assertEqual(trova("www.esempio.org", "host"), [3])
        self.assertEqual(trova("lang=it", "parametro"), [3])
        self.assertEqual(trova("downloads setup"), [4])                    # percorso per parti
        self.assertEqual(trova("setup.exe"), [4])
        self.assertEqual(trova("Users\\mario\\Downloads"), [4])
        self.assertEqual(trova("mario", "parola"), [1, 2, 4])             # anche nel percorso della sorgente


class ProvaImmagine(unittest.TestCase):
    def test_modelli(self):
        r = immagine.modello_a_regex
        self.assertTrue(r("Windows/Prefetch/*.pf").match("windows/prefetch/CALC.EXE-11111111.pf"))
        self.assertFalse(r("Windows/Prefetch/*.pf").match("Windows/Prefetch/sotto/x.pf"))
        self.assertTrue(r("Users/*/NTUSER.DAT").match("Users/mario/ntuser.dat"))
        self.assertTrue(r("Users/*/Recent/**/*.lnk").match("Users/mario/Recent/a.lnk"))
        self.assertTrue(r("Users/*/Recent/**/*.lnk").match("Users/mario/Recent/x/y/a.lnk"))
        self.assertTrue(r("Windows/System32/Tasks/**").match("Windows/System32/Tasks/Microsoft/Windows/X/Y"))
        self.assertTrue(r("**/*.evtx").match("a.evtx"))
        self.assertEqual(immagine.modello_a_like("Users/*/Recent/**/*.lnk"), "Users/%/Recent/%.lnk")
        self.assertEqual(immagine.nome_locale("$Extend/$UsnJrnl:$J"), "$Extend/$UsnJrnl_$J")

    def test_classifica_ammessi(self):
        c = immagine.classifica
        self.assertEqual(c("Windows/System32/config/SYSTEM", b"regf" + bytes(100)), "hive")
        self.assertEqual(c("Windows/System32/config/SYSTEM.LOG1", b"regf" + bytes(100)), "hive_log")
        self.assertEqual(c("Windows/System32/config/SYSTEM.LOG2", b""), "hive_log")
        self.assertEqual(c("Users/mario/NTUSER.DAT", b"regf"), "hive")
        self.assertEqual(c("Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00"), "evtx")
        self.assertEqual(c("Users/mario/AppData/Local/Google/Chrome/User Data/Default/History", b"SQLite format 3\x00"), "sqlite")
        self.assertEqual(c("x/History-wal", b"\x37\x7f\x06\x82" + bytes(28)), "sqlite_ausiliario")
        self.assertEqual(c("x/History-journal", b""), "sqlite_ausiliario")
        self.assertEqual(c("Windows/System32/sru/SRUDB.dat", bytes(4) + b"\xef\xcd\xab\x89"), "ese")
        self.assertEqual(c("Windows/System32/sru/SRU00001.log", b"\x01\x02\x03\x04" * 8), "ese_log")
        self.assertEqual(c("Users/mario/Desktop/a.lnk", b"L\x00\x00\x00\x01\x14\x02\x00"), "lnk")
        self.assertEqual(c("Windows/Prefetch/A.EXE-11111111.pf", b"MAM\x04" + bytes(8)), "prefetch")
        self.assertEqual(c("Windows/Prefetch/A.EXE-11111111.pf", b"\x1e\x00\x00\x00SCCA"), "prefetch")
        self.assertEqual(c("x/abc.automaticDestinations-ms", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), "jumplist")
        self.assertEqual(c("x/abc.customDestinations-ms", b"\x02\x00\x00\x00", 100), "jumplist")
        self.assertEqual(c("$MFT", b"FILE0"), "mft")
        self.assertEqual(c("$LogFile", b"RSTR"), "logfile")
        self.assertEqual(c("$Extend/$UsnJrnl:$J", bytes(64)), "usn")
        self.assertEqual(c("Windows/INF/setupapi.dev.log", b"[Device Install Log]\r\n"), "testo")
        self.assertEqual(c("Windows/System32/Tasks/Microsoft/X", "\ufeff<?xml version=\"1.0\"?><Task>".encode("utf-16-le")), "xml_attivita")

    def test_classifica_rifiutati(self):
        c = immagine.classifica
        self.assertIsNone(c("Users/mario/Downloads/programma.exe", b"MZ\x90\x00"))
        self.assertIsNone(c("Windows/Prefetch/finto.pf", b"MZ\x90\x00"))                 # estensione ammessa, contenuto no
        self.assertIsNone(c("Users/mario/Desktop/finto.lnk", b"PK\x03\x04"))
        self.assertIsNone(c("Windows/INF/finto.log", b"MZ\x90\x00"))
        self.assertIsNone(c("Windows/INF/finto.log", b"<?php system($_GET['c']); ?>"))
        self.assertIsNone(c("Users/mario/Documents/nota.txt", b"testo qualunque"))        # testo fuori dalle cartelle di sistema
        self.assertIsNone(c("Users/mario/Documents/relazione.docx", b"PK\x03\x04"))
        self.assertIsNone(c("inetpub/wwwroot/shell.aspx", b"<%@ Page Language=\"C#\" %>"))
        self.assertIsNone(c("Windows/System32/Tasks/finto", b"MZ"))
        self.assertIsNone(c("Windows/System32/Tasks/finto", b"@echo off"))
        self.assertIsNone(c("x/dati.automaticDestinations-ms", b"MZ"))
        self.assertIsNone(c("Windows/System32/sru/SRU.log", b"MZ"))

    def test_classifica_profili_gecko(self):
        c = immagine.classifica
        win = "Users/mario/AppData/Roaming/Mozilla/Firefox/Profiles/ab12.default"
        lin = "home/mario/.mozilla/firefox/ab12.default"
        tor = "Users/mario/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default"
        self.assertEqual(c(f"{win}/logins.json", b'{"nextId":2,"logins":[]}'), "json")
        self.assertEqual(c(f"{lin}/sessionstore.js", b'\xef\xbb\xbf ({"windows":[]})'), "json")
        self.assertEqual(c(f"root/.mozilla/firefox/x.default/sessionstore-backups/previous.js", b'{"windows":[]}'), "json")
        self.assertEqual(c(f"{tor}/sessionstore-backups/recovery.jsonlz4", b"mozLz40\x00\x10\x00\x00\x00"), "json")
        self.assertEqual(c(f"{lin}/sessionstore.jsonlz4", b"mozLz40\x00abc"), "json")
        # rifiutati: firma o struttura sbagliata, fuori da un profilo, eseguibili travestiti
        self.assertIsNone(c(f"{lin}/sessionstore.jsonlz4", b"PK\x03\x04"))
        self.assertIsNone(c(f"{win}/logins.json", b"MZ\x90\x00"))
        self.assertIsNone(c(f"{win}/logins.json", b"<html><script>x</script>"))
        self.assertIsNone(c(f"{win}/logins.json", b"\x00\x01\x02{binario"))
        self.assertIsNone(c("Users/mario/Downloads/logins.json", b'{"logins":[]}'))
        self.assertIsNone(c(f"{lin}/altro.json", b'{"a":1}'))

    def test_classifica_linux(self):
        c = immagine.classifica
        # ammessi: testo di sistema e dell'utente
        self.assertEqual(c("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n"), "testo")
        self.assertEqual(c("etc/shadow", b"root:$6$abc:19000:0:99999:7:::\n"), "testo")
        self.assertEqual(c("etc/ssh/sshd_config", b"PermitRootLogin no\n"), "testo")
        self.assertEqual(c("etc/systemd/system/x.service", b"[Unit]\nDescription=x\n"), "testo")
        self.assertEqual(c("home/mario/.bash_history", b"ls -la\nsudo su\n"), "testo")
        self.assertEqual(c("home/mario/.ssh/authorized_keys", b"ssh-ed25519 AAAA mario@pc\n"), "testo")
        self.assertEqual(c("root/.bash_history", b"id\n"), "testo")
        self.assertEqual(c("etc/xdg/autostart/agente.desktop", b"[Desktop Entry]\nExec=/opt/agente\n"), "testo")
        self.assertEqual(c("root/.config/autostart/x.desktop", b"[Desktop Entry]\nExec=x\n"), "testo")
        self.assertEqual(c("home/mario/.config/systemd/user/x.service", b"[Service]\nExecStart=/tmp/x\n"), "testo")
        self.assertEqual(c("root/.config/systemd/user/default.target.wants/x.service", b"[Unit]\n"), "testo")
        self.assertEqual(c("etc/debian_version", b"12.5\n"), "testo")
        self.assertIsNone(c("etc/xdg/autostart/x.desktop", b"\x7fELF\x02\x01"))        # un ELF travestito resta fuori
        self.assertIsNone(c("home/mario/.config/systemd/user/x.sh", b"#!/bin/sh\nrm -rf /\n"))
        self.assertEqual(c("var/log/auth.log", b"Jan  1 00:00:00 pc sshd[1]: x\n"), "testo")
        self.assertEqual(c("var/spool/cron/crontabs/mario", b"* * * * * /bin/x\n"), "testo")
        # ammessi: log binari utmp e journal (per percorso / firma)
        self.assertEqual(c("var/log/wtmp", bytes(400)), "utmp")
        self.assertEqual(c("var/log/btmp", bytes(400)), "utmp")
        self.assertEqual(c("var/log/lastlog", bytes(400)), "utmp")
        self.assertEqual(c("var/log/journal/ABC/system.journal", b"LPKSHHRH" + bytes(100)), "journal")
        # rifiutati: chiavi private, ELF/script, testo fuori dalle cartelle di sistema
        self.assertIsNone(c("etc/ssh/ssh_host_rsa_key", b"-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        self.assertIsNone(c("home/mario/.ssh/id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        self.assertIsNone(c("etc/rc.local", b"#!/bin/sh\nrm -rf /\n"))                       # shebang: solo in flusso
        self.assertIsNone(c("usr/bin/ls", b"\x7fELF\x02\x01\x01"))
        self.assertIsNone(c("home/mario/Documenti/nota.txt", b"testo qualunque"))            # fuori dalle cartelle di sistema
        self.assertIsNone(c("var/www/html/shell.php", b"<?php system($_GET['c']); ?>"))
        self.assertIsNone(c("home/mario/note.journal", b"testo senza firma"))                # .journal senza la firma: non ammesso
        self.assertEqual(c("var/log/journal/ABC/user-1000.journal", b"LPKSHHRH" + bytes(8)), "journal")

    def test_firma_ed_entropia(self):
        self.assertEqual(immagine.tipo_da_firma(b"MZ\x90"), "eseguibile Windows (PE)")
        self.assertEqual(immagine.tipo_da_firma(b"ciao mondo\n"), "testo")
        self.assertEqual(immagine.entropia(bytes(1000)), 0.0)
        self.assertEqual(immagine.entropia(bytes(range(256)) * 4), 8.0)

    def test_bodyfile(self):
        righe = [
            "0|C:/Windows ($FILE_NAME)|100-48-2|d/drwxrwxrwx|0|0|80|1577836800|1577836801|1577836802|1577836803",
            "0|C:/Windows|100-144-1|d/drwxrwxrwx|0|0|56|1577836810|1577836811|1577836812|1577836813",
            "0|C:/Windows/nota.txt ($FILE_NAME)|101-48-2|r/rrwxrwxrwx|0|0|80|1577836800|1577836800|1577836800|1577836800",
            "0|C:/Windows/nota.txt|101-128-1|r/rrwxrwxrwx|0|0|1234|1577836820|1577836821|1577836822|1577836823",
            "0|C:/Windows/nota.txt:Zone.Identifier|101-128-5|r/rrwxrwxrwx|0|0|26|1577836820|1577836821|1577836822|1577836823",
            "0|C:/Users/mario/vecchio.doc ($FILE_NAME) (deleted)|102-48-2|-/rrwxrwxrwx|0|0|80|0|0|0|0",
            "0|C:/Users/mario/vecchio.doc (deleted)|102-128-1|-/rrwxrwxrwx|0|0|99|1577836830|0|1577836832|1577836833",
            "0|C:/Users/mario/riusato.tmp (deleted-realloc)|103-128-1|-/rrwxrwxrwx|0|0|7|0|0|0|0",
            "0|C:/$OrphanFiles|200|V/V---------|0|0|0|0|0|0|0",
            "0|C:/$OrphanFiles/perso.dat (deleted)|201-128-1|-/rrwxrwxrwx|0|0|5|0|0|0|0",
            "0|C:/strano|nome.txt|104-128-1|r/rrwxrwxrwx|0|0|1|0|0|0|0",
        ]
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "bodyfile.txt"
            f.write_text("\n".join(righe) + "\n", encoding="utf-8")
            voci = {v["percorso"]: v for v in immagine.voci_da_bodyfile(f)}
        self.assertEqual(len(voci), 8)
        w = voci["Windows"]
        self.assertEqual((w["tipo"], w["voce"], w["voce_mft"]), ("cartella", 100, "100-144-1"))
        self.assertEqual((w["accesso_utc"], w["modificato_utc"], w["mft_modificato_utc"], w["creato_utc"]),
                         ("2020-01-01T00:00:10.000000Z", "2020-01-01T00:00:11.000000Z",
                          "2020-01-01T00:00:12.000000Z", "2020-01-01T00:00:13.000000Z"))
        self.assertEqual(w["fn_creato_utc"], "2020-01-01T00:00:03.000000Z")
        n = voci["Windows/nota.txt"]
        self.assertEqual((n["tipo"], n["dimensione"], n["cancellato"], n["fn_modificato_utc"]),
                         ("file", 1234, 0, "2020-01-01T00:00:00.000000Z"))
        a = voci["Windows/nota.txt:Zone.Identifier"]
        self.assertEqual((a["tipo"], a["fn_creato_utc"]), ("ads", "2020-01-01T00:00:00.000000Z"))
        v = voci["Users/mario/vecchio.doc"]
        self.assertEqual((v["cancellato"], v["modificato_utc"], v["fn_creato_utc"]), (1, None, None))
        self.assertEqual(voci["Users/mario/riusato.tmp"]["cancellato"], 2)
        self.assertEqual(voci["$OrphanFiles"]["tipo"], "cartella")
        self.assertEqual(voci["$OrphanFiles/perso.dat"]["orfano"], 1)
        self.assertIn("strano|nome.txt", voci)


class ProvaParserComune(unittest.TestCase):
    def test_registro_e_ingressi(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "skills" / "una" / "scripts").mkdir(parents=True)
            (d / "skills" / "una" / "parser.toml").write_text(
                '[[parser]]\nnome = "prefetch"\nscript = "scripts/prefetch.py"\n'
                'ingresso = ["Windows/Prefetch/*.pf"]\ntipi = ["Prefetch Files - Windows 8/10/11"]\n', encoding="utf-8")
            (d / "skills" / "una" / "scripts" / "prefetch.py").write_text("", encoding="utf-8")
            voci = parser_comune.registri_del_plugin(d)
            self.assertEqual([v["nome"] for v in voci], ["prefetch"])
            self.assertEqual(parser_comune.voce_dello_script(d / "skills" / "una" / "scripts" / "prefetch.py")["nome"], "prefetch")
            radice = d / "estratti" / "P1"
            (radice / "Windows" / "Prefetch").mkdir(parents=True)
            (radice / "Windows" / "Prefetch" / "A.EXE-1.pf").write_bytes(b"x")
            (radice / "Windows" / "Prefetch" / "b.exe-2.PF").write_bytes(b"x")
            (radice / "Windows" / "altro.pf").write_bytes(b"x")
            trovati = parser_comune.trova_ingressi([radice], ["Windows/Prefetch/*.pf"])
            self.assertEqual([p.name for p in trovati], ["A.EXE-1.pf", "b.exe-2.PF"])
            sciolti = d / "sciolti"
            sciolti.mkdir()
            (sciolti / "C.EXE-3.pf").write_bytes(b"x")
            (sciolti / "leggimi.txt").write_bytes(b"x")
            self.assertEqual([p.name for p in parser_comune.trova_ingressi([sciolti], ["Windows/Prefetch/*.pf"])], ["C.EXE-3.pf"])
            # nell'orchestratore (per_nome=False) il solo nome non basta: niente file di un altro sistema
            self.assertEqual(parser_comune.trova_ingressi([sciolti], ["Windows/Prefetch/*.pf"], per_nome=False), [])
            uno = parser_comune.trova_ingressi([sciolti / "leggimi.txt"], ["Windows/Prefetch/*.pf"])
            self.assertEqual([p.name for p in uno], ["leggimi.txt"])

    def test_registro_sbagliato(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "parser.toml"
            f.write_text('[[parser]]\nnome = "x"\nscript = "scripts/x.py"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                parser_comune.leggi_registro(f)


class ProvaNovita(unittest.TestCase):
    """Funzioni aggiunte nell'integrazione: tipi estraibili in più, ':' nei modelli, ausiliari, flusso, hash, fusi."""

    def test_dos_utc_e_fusi(self):
        d = ((2020 - 1980) << 9) | (1 << 5) | 1          # 2020-01-01
        o = (12 << 11) | (30 << 5) | 15                   # 12:30:30
        self.assertEqual(tempo.da_dos_utc(d, o).iso, "2020-01-01T12:30:30.000000Z")
        self.assertFalse(tempo.da_dos_utc(d, o).locale)
        self.assertEqual(tempo.da_dos(d, o, "W. Europe Standard Time").iso, "2020-01-01T11:30:30.000000Z")
        self.assertGreater(len(tempo.FUSI_WINDOWS), 130)
        for nome, iana in tempo.FUSI_WINDOWS.items():
            self.assertIsNotNone(tempo.risolvi_fuso(nome), f"{nome} -> {iana} non risolto")

    def test_modello_con_due_punti(self):
        r = immagine.modello_a_regex("$Extend/$UsnJrnl:$J")
        self.assertTrue(r.match("$Extend/$UsnJrnl:$J") and r.match("$Extend/$UsnJrnl_$J") and r.match("$extend/$usnjrnl:$j"))
        self.assertFalse(r.match("$Extend/$UsnJrnl-$J"))

    def test_classifica_cestino(self):
        v2 = struct.pack("<QQQI", 2, 100, 132223104000000000, 5) + ("C:\\a" + "\0").encode("utf-16-le")
        v1 = struct.pack("<QQQ", 1, 100, 132223104000000000) + bytes(520)
        p = "$Recycle.Bin/S-1-5-21-1-2-3-1001/"
        self.assertEqual(immagine.classifica(p + "$IABCDEF.txt", v2, len(v2)), "cestino")
        self.assertEqual(immagine.classifica(p + "$IABCDEF.txt", v1, len(v1)), "cestino")
        self.assertIsNone(immagine.classifica(p + "$RABCDEF.txt", v2, len(v2)))          # mai i $R
        self.assertIsNone(immagine.classifica(p + "$IABCDEF.txt", v2[:-2], len(v2) - 2))  # lunghezza non coerente
        self.assertIsNone(immagine.classifica(p + "$IABCDEF.txt", b"MZ" + v2, len(v2) + 2))
        self.assertIsNone(immagine.classifica("Users/x/$IABCDEF.txt", v2, len(v2)))       # fuori dal Cestino

    def test_classifica_job_url_storia_office_wlan(self):
        c = immagine.classifica
        job = b"\x00\n\x01\x00" + bytes(16) + b"F\x00" + bytes(100)
        self.assertEqual(c("Windows/Tasks/a.job", job, len(job)), "job")
        self.assertIsNone(c("Windows/Tasks/a.job", b"\x06\x00\x00\x00\x02\x02", 6))
        url = b"[InternetShortcut]\r\nURL=http://esempio.org/\r\n"
        self.assertEqual(c("Users/mario/Favorites/Link/a.url", url, len(url)), "testo")
        self.assertIsNone(c("Users/mario/Favorites/a.url", b"MZ" + url, len(url) + 2))
        self.assertIsNone(c("Users/mario/Favorites/a.url", b"[x]\nnon e' un url\n", 20))
        sp = b"Get-Process\r\ncd C:\\\r\n"
        self.assertEqual(c("Users/mario/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", sp, len(sp)), "testo")
        self.assertIsNone(c("Users/mario/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", b"\x00\x01\x02" * 50, 150))
        of = b"[MS Office]\r\na.docx=[F00000000][T01D6A3E3C1B2F000]*C:\\x\r\n"
        self.assertEqual(c("Users/mario/AppData/Roaming/Microsoft/Office/Recent/index.dat", of, len(of)), "testo")
        self.assertIsNone(c("Users/mario/AppData/Roaming/Microsoft/Office/Recent/index.dat", b"testo libero\nqualunque\n", 24))
        w = b'<?xml version="1.0"?><WLANProfile xmlns="x"><name>R</name></WLANProfile>'
        self.assertEqual(c("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/{B}.xml", w, len(w)), "xml_wlan")
        self.assertIsNone(c("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/{B}.xml", b"<html></html>", 13))
        u16 = "12\r\n34\r\n".encode("utf-16")
        self.assertEqual(c("ProgramData/Microsoft/Windows Defender/Scans/History/Service/Unknown.Log", u16, len(u16)), "testo")

    def test_ausiliari_e_flusso_nel_registro(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "parser.toml"
            f.write_text('[[parser]]\nnome = "a"\nscript = "scripts/a.py"\ningresso = ["$Extend/$UsnJrnl:$J"]\n'
                         'ausiliari = ["$MFT"]\ntipi = ["T"]\n'
                         '[[parser]]\nnome = "b"\nscript = "scripts/b.py"\ningresso = []\nflusso = true\ntipi = ["U"]\n', encoding="utf-8")
            a, b = parser_comune.leggi_registro(f)
            self.assertEqual((a["ausiliari"], a["flusso"], a["richiede_fuso"], b["flusso"]), (["$MFT"], False, False, True))
            f.write_text('[[parser]]\nnome = "c"\nscript = "scripts/c.py"\ningresso = []\ntipi = ["T"]\n', encoding="utf-8")
            with self.assertRaises(ValueError):                    # ingresso vuoto senza flusso = true
                parser_comune.leggi_registro(f)
            ing = Path(d) / "estratti"
            (ing / "$Extend").mkdir(parents=True)
            (ing / "$Extend" / "$UsnJrnl_$J").write_bytes(b"x")
            (ing / "$MFT").write_bytes(b"x")
            self.assertEqual([p.name for p in parser_comune.trova_ingressi([ing], ["$Extend/$UsnJrnl:$J"])], ["$UsnJrnl_$J"])
            self.assertEqual([p.name for p in parser_comune.trova_ingressi([ing], ["$MFT"], solo_cartelle=True)], ["$MFT"])
            self.assertEqual(parser_comune.trova_ingressi([ing / "$MFT"], ["$MFT"], solo_cartelle=True), [])

    def test_hash_e_partizione_di(self):
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "c", crea=True)
            img = caso.aggiungi_sorgente("immagine", "img.E01")
            p = caso.aggiungi_sorgente("partizione", "P3", padre_id=img)
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P3', 2048, 100)", (p,))
            f = caso.aggiungi_sorgente("file", "Users/a/b.txt", padre_id=p, voce_mft="5-128-1")
            self.assertEqual(caso.partizione_di(f)["sigla"], "P3")
            self.assertIsNone(caso.partizione_di(img))
            caso.salva_hash(f, md5="a" * 32, sha256="b" * 64)
            caso.salva_hash(f, sha1="c" * 40)                       # i valori già presenti restano
            r = caso.info_sorgente(f)
            self.assertEqual((r["md5"], r["sha1"], r["sha256"]), ("a" * 32, "c" * 40, "b" * 64))
            with self.assertRaises(casodb.ErroreCaso):
                caso.salva_hash(f, md5="d" * 32)                   # un file ha un solo hash
            self.assertEqual(caso.leggi("schema_rev"), str(casodb.REVISIONE_SCHEMA))
            ruoli = {r[0] for r in caso.db.execute("SELECT nome FROM ruolo")}
            self.assertTrue({"coordinata", "traffico", "utente_remoto"} <= ruoli)
            caso.chiudi()


def _zip(voci: dict, comprimi: bool = True) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if comprimi else zipfile.ZIP_STORED) as z:
        for nome, dati in voci.items():
            z.writestr(nome, dati)
    return buf.getvalue()


class ProvaArchivio(unittest.TestCase):
    """Archivi aperti in memoria (mai su disco), con annidamento, protezioni anti-bomba e membri a valle."""

    def test_zip_semplice_hash_e_tipo(self):
        import hashlib
        dati = _zip({"lettera.txt": b"ciao mondo", "sub/foto.png": b"\x89PNG\r\n\x1a\n" + b"x" * 100})
        self.assertEqual(archivio.rileva_formato(dati[:8], "a.zip"), "zip")
        r = archivio.esplora(dati, "zip", archivio.Limiti(), "TEMP/a.zip")
        self.assertTrue(r.espanso)
        self.assertEqual(r.n_membri, 2)
        m = {x.percorso_interno: x for x in r.membri}
        self.assertEqual(m["lettera.txt"].sha256, hashlib.sha256(b"ciao mondo").hexdigest())
        self.assertEqual(m["sub/foto.png"].tipo_rilevato, "PNG")
        self.assertEqual(archivio.estrai_uno(dati, "zip", "lettera.txt"), b"ciao mondo")

    def test_zip_annidato(self):
        interno = _zip({"dentro/doc.txt": b"annidato"})
        esterno = _zip({"posta.zip": interno, "note.txt": b"x"})
        r = archivio.esplora(esterno, "zip", archivio.Limiti(), "root.zip")
        tot, archivi, prof = archivio.conta(r)
        self.assertEqual((tot, archivi, prof), (3, 1, 2))
        pz = [x for x in r.membri if x.nome_file == "posta.zip"][0]
        self.assertTrue(pz.e_archivio and pz.formato_archivio == "zip")
        self.assertEqual(pz.figli[0].percorso_interno, "dentro/doc.txt")
        # estrazione a catena (due livelli), tutto in memoria
        liv1 = archivio.estrai_uno(esterno, "zip", "posta.zip")
        self.assertEqual(archivio.estrai_uno(liv1, "zip", "dentro/doc.txt"), b"annidato")

    def test_path_traversal_neutralizzato(self):
        dati = _zip({"../../Windows/System32/evil": b"bad"})
        r = archivio.esplora(dati, "zip", archivio.Limiti(), "t.zip")
        self.assertEqual(r.membri[0].percorso_interno, "Windows/System32/evil")
        self.assertTrue(any("neutralizzato" in a for a in r.avvisi))

    def test_zip_bomb_respinta(self):
        dati = _zip({"big": b"\x00" * (40 << 20)})          # altamente comprimibile: rapporto enorme
        r = archivio.esplora(dati, "zip", archivio.Limiti(rapporto_max=10, rapporto_soglia=1 << 20), "b.zip")
        self.assertTrue(any("rapporto" in a for a in r.avvisi))
        # limite sul numero di membri
        molti = _zip({f"f{i}.txt": b"x" for i in range(50)})
        r2 = archivio.esplora(molti, "zip", archivio.Limiti(membri_max=10), "m.zip")
        self.assertLessEqual(r2.n_membri, 11)
        self.assertTrue(any("troppi membri" in a for a in r2.avvisi))

    def test_ooxml_non_espanso(self):
        # un vero .docx (ZIP con [Content_Types].xml) non si espande: resta al parser di tipo
        docx = _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
        r = archivio.esplora(docx, "zip", archivio.Limiti(), "a.docx")
        self.assertFalse(r.espanso)
        self.assertEqual(r.pacchetto, "OOXML/OPC")

    def test_niente_su_disco(self):
        """esplora ed estrai_uno non scrivono nulla su disco: la cartella di lavoro resta vuota."""
        with tempfile.TemporaryDirectory() as d:
            prima = set(Path(d).iterdir())
            dati = _zip({"a.txt": b"x" * 1000, "b.bin": b"\x00" * 1000})
            archivio.esplora(dati, "zip", archivio.Limiti(), "x.zip")
            archivio.estrai_uno(dati, "zip", "a.txt")
            self.assertEqual(set(Path(d).iterdir()), prima)

    def test_lettore_memoria(self):
        import hashlib
        dati = b"\x89PNG\r\n\x1a\n" + b"contenuto del membro" * 10
        with flusso.LettoreMemoria(dati) as lm:
            testa = lm.leggi(8)
            self.assertEqual(testa, b"\x89PNG\r\n\x1a\n")
            imp = lm.termina()
        self.assertEqual(imp.dimensione, len(dati))
        self.assertEqual(imp.sha256, hashlib.sha256(dati).hexdigest())
        self.assertEqual(imp.tipo_firma, "PNG")

    def test_membro_registrato_e_letto_a_valle(self):
        """Un membro entra in `sorgente` e un lettore a valle lo rilegge in memoria attraversando i contenitori."""
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            caso = _caso_nuovo(Path(tmp))
            img = caso.aggiungi_sorgente("immagine", "disco.E01")
            p = caso.aggiungi_sorgente("partizione", "P3", padre_id=img)
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P3', 2048, 100)", (p,))
            # archivio annidato: root.zip (file del volume) -> posta.zip -> lettera.txt
            interno = _zip({"lettera.txt": b"ciao mondo"})
            root = _zip({"posta.zip": interno, "nota.txt": b"n"})
            arch = caso.aggiungi_sorgente("file", "Users/mario/Downloads/root.zip", padre_id=p,
                                          voce_mft="40-128-1", dimensione=len(root))
            # registra i membri come fa il parser archivi
            r = archivio.esplora(root, "zip", archivio.Limiti(), "Users/mario/Downloads/root.zip")

            def reg(padre, base, formato, membri):
                for m in membri:
                    perc = f"{base}/{m.percorso_interno}"
                    sid, _ = caso.registra_membro(padre, perc, m.nome_grezzo, formato, nome=m.nome_file,
                                                  dimensione=m.dimensione, md5=m.md5, sha1=m.sha1, sha256=m.sha256,
                                                  tipo_rilevato=m.tipo_rilevato)
                    if m.e_archivio and m.figli:
                        reg(sid, perc, m.formato_archivio, m.figli)
            reg(arch, "Users/mario/Downloads/root.zip", "zip", r.membri)

            part = caso.partizione("P3")
            per = flusso.Perimetro(tutto_il_volume=True)
            righe = flusso.righe_membri(caso, part, per, lambda rr: True, 1 << 30)
            perc = {rr["percorso"]: rr for rr in righe}
            lett = perc["Users/mario/Downloads/root.zip/posta.zip/lettera.txt"]
            self.assertEqual(lett["tipo"], "membro_archivio")
            self.assertEqual(lett["estensione"], "txt")
            # la catena risolta dal thread principale: [root->posta.zip] poi [posta.zip->lettera.txt]
            self.assertEqual(lett["_catena"], [("zip", "posta.zip"), ("zip", "lettera.txt")])
            self.assertEqual(lett["_radice_voce_mft"], "40-128-1")
            self.assertEqual(caso.partizione_di(lett["sorgente_id"])["sigla"], "P3")
            # rilettura a valle, in memoria (radice fornita al posto di icat): attraversa i due archivi
            dati = flusso.byte_membro(caso, lambda rr: root, lett["sorgente_id"])
            self.assertEqual(dati, b"ciao mondo")
            self.assertEqual(hashlib.sha256(dati).hexdigest(),
                             caso.info_sorgente(lett["sorgente_id"])["sha256"])
            # rilanciare la registrazione non crea doppioni (find-or-create per (padre, percorso))
            prima = caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo='membro_archivio'").fetchone()[0]
            reg(arch, "Users/mario/Downloads/root.zip", "zip", r.membri)
            dopo = caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo='membro_archivio'").fetchone()[0]
            self.assertEqual(prima, dopo)
            caso.chiudi()


class _ConProxy:
    """Avvolge una connessione sqlite e solleva su una certa istruzione SQL: esercita i rami di rollback."""

    def __init__(self, con, su=None, rompi_close=False):
        self._con = con
        self._su = su
        self._rompi_close = rompi_close

    def execute(self, sql, *a, **k):
        if self._su and self._su in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._con.execute(sql, *a, **k)

    def executemany(self, sql, *a, **k):
        if self._su and self._su in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._con.executemany(sql, *a, **k)

    def close(self):
        if self._rompi_close:
            raise sqlite3.ProgrammingError("close simulato")
        return self._con.close()

    def __getattr__(self, n):
        return getattr(self._con, n)


class ProvaCasoRami(unittest.TestCase):
    """Rami d'errore, migrazioni, tipi di dato e rollback dell'accesso al database."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.caso = casodb.apri(Path(self.tmp.name) / "c", crea=True)

    def tearDown(self):
        try:
            if isinstance(self.caso.db, _ConProxy):
                self.caso.db = self.caso.db._con
            self.caso.chiudi()
        except Exception:
            pass
        self.tmp.cleanup()

    def _tipo(self):
        return self.caso.definisci_tipo("Prova", "Nostri", CAMPI)

    def test_apertura_rami(self):
        base = Path(self.tmp.name)
        with self.assertRaises(casodb.ErroreCaso):
            casodb.apri(base / "manca", crea=True, sola_lettura=True)          # creare in sola lettura
        self.caso.db.execute("UPDATE caso SET valore = '9' WHERE chiave = 'versione_schema'")
        with self.assertRaises(casodb.ErroreCaso):
            casodb.apri(self.caso.cartella, sola_lettura=True)                 # versione schema diversa
        self.caso.db.execute("UPDATE caso SET valore = '1' WHERE chiave = 'versione_schema'")
        self.assertFalse(casodb.migra(base / "non-esiste"))                    # caso inesistente
        con = casodb.apri_sqlite_sola_lettura(self.caso.cartella / "caso.db", immutabile=False)
        self.assertGreater(con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0], 0)
        con.close()
        with casodb.apri(self.caso.cartella, sola_lettura=True) as c:          # contesto (__enter__/__exit__)
            self.assertEqual(c.leggi("versione_schema"), "1")
        self.assertEqual(str(self.caso.cartella_log), str(self.caso.cartella / "log"))

    def test_impronta_tipi(self):
        self.assertTrue(casodb.impronta("T", {"d": dt.datetime(2020, 1, 1)}))
        self.assertNotEqual(casodb.impronta("T", {"b": True}), casodb.impronta("T", {"b": False}))

    def test_definisci_tipo_errori(self):
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.definisci_tipo("X", "Nostri", [])
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.definisci_tipo("Y", "Nostri", [Campo("a", "tipo-inventato")])
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.definisci_tipo("Z", "Nostri", [Campo("a"), Campo("a")])

    def test_sorgenti_rami(self):
        self.assertEqual(self.caso.aggiungi_sorgenti(
            [{"tipo": "file", "percorso": "a"}, {"tipo": "file", "percorso": "b"}], blocco=1), 2)
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.aggiungi_sorgenti([{"tipo": "file", "percorso": "c", "colonna_ignota": 1}])
        padre = self.caso.aggiungi_sorgente("partizione", None, nome="P1")
        self.caso.aggiungi_sorgente("file", "x/y.txt", padre_id=padre)
        self.assertIsNotNone(self.caso.cerca_sorgente("x/y.txt", padre_id=padre))

    def test_partizione_copia_shadow_e_hash(self):
        img = self.caso.aggiungi_sorgente("immagine", "i.E01")
        p = self.caso.aggiungi_sorgente("partizione", "P3", padre_id=img)
        self.caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P3', 2048, 100)", (p,))
        pid = self.caso.db.execute("SELECT partizione_id FROM partizione WHERE sigla = 'P3'").fetchone()[0]
        ombra = self.caso.aggiungi_sorgente("file", "Users/a/ombra.txt", copia_shadow=1)
        self.caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, sorgente_id) VALUES (?, 2, ?)", (pid, ombra))
        self.assertEqual(self.caso.partizione_di(ombra)["sigla"], "P3")        # risale via copia_shadow
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.salva_hash(9_999_999, md5="a" * 32)

    def test_partizione_immagine_estratto_etichetta(self):
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.partizione()                                            # nessuna principale
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.percorso_immagine()
        self.caso.imposta("immagine", "/finta/immagine.E01")
        self.assertEqual(self.caso.percorso_immagine(), "/finta/immagine.E01")
        img = self.caso.aggiungi_sorgente("immagine", "i")
        p = self.caso.aggiungi_sorgente("partizione", "P1", padre_id=img)
        self.caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P1', 0, 1)", (p,))
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.partizione("P9")                                        # sigla sconosciuta
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.registra_estratto(self.caso.aggiungi_sorgente("file", "z"),
                                        Path(self.tmp.name) / "fuori.bin", "x", 1, None, None, None)
        with self.assertRaises(casodb.ErroreCaso):
            self.caso.etichetta("x")                                          # senza hit né sorgente

    def test_hit_rami(self):
        tipo = self._tipo()
        s = self.caso.aggiungi_sorgente("file", "a")
        es = self.caso.inizia_esecuzione(parser="p")
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": "x"}, s, posizione="posizione-ignota")
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": None, "Application Run Count": None, "Punteggio": None,
                          "File caricati": [], "Percorso di origine": ""}, s)              # nessun valore
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": "x"}, s, altre_posizioni=[Posizione(s, "ignota")])
        with self.assertRaises(casodb.ErroreCaso):
            es.hit(tipo, {"Application Name": "z", "File caricati": "non è una lista"}, s)
        es.hit(tipo, {"Application Name": "grande", "Application Run Count": 2 ** 70}, s)  # oltre i 64 bit -> testo
        es.hit(tipo, {"Application Name": "y",
                      "Last Run Date/Time - UTC (yyyy-mm-dd)": dt.datetime(1, 1, 1, tzinfo=dt.timezone.utc)}, s)  # data fuori intervallo
        es.chiudi()
        self.assertEqual(self.caso.db.execute("SELECT testo FROM frammento f JOIN campo c ON c.campo_id=f.campo_id "
                                              "WHERE c.nome='Application Run Count'").fetchone()[0], str(2 ** 70))

    def test_chiudi_rami(self):
        es = self.caso.inizia_esecuzione(parser="p")
        r1 = es.chiudi(nota="una nota")
        self.assertEqual(r1["nota"], "una nota")
        self.assertIs(es.chiudi(), r1)                                        # già chiusa: riepilogo in cache

    def test_rollback_e_chiudi_errore(self):
        tipo = self._tipo()
        s = self.caso.aggiungi_sorgente("file", "a")
        prove = [("INSERT INTO esecuzione", lambda: self.caso.inizia_esecuzione(parser="p")),
                 ("DELETE FROM testo_fts", lambda: self.caso.ricostruisci_indice()),
                 ("SELECT prossimo FROM contatore", lambda: self.caso._riserva_hit(10))]
        for marcatore, azione in prove:
            self.caso.db = _ConProxy(self.caso.db, marcatore)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    azione()
            finally:
                self.caso.db = self.caso.db._con
        # rollback dentro scrivi()
        es = self.caso.inizia_esecuzione(parser="p")
        es.hit(tipo, {"Application Name": "x"}, s)
        self.caso.db = _ConProxy(self.caso.db, "INSERT INTO hit")
        try:
            with self.assertRaises(sqlite3.OperationalError):
                es.scrivi()
        finally:
            self.caso.db = self.caso.db._con
        # segna_recuperato: parametro non legabile -> rollback e rilancio
        with self.assertRaises(sqlite3.Error):
            self.caso.segna_recuperato([["non-legabile"]])
        # chiudi() assorbe un errore di close()
        altro = casodb.apri(Path(self.tmp.name) / "c2", crea=True)
        altro.db = _ConProxy(altro.db, rompi_close=True)
        altro.chiudi()
        altro.db = altro.db._con
        altro.chiudi()

    def test_migra_errore(self):
        caso = casodb.apri(Path(self.tmp.name) / "c3", crea=True)
        caso.db.execute("DELETE FROM caso WHERE chiave = 'schema_rev'")       # revisione torna a 1
        proxy = _ConProxy(caso.db, "CREATE")                                  # il primo CREATE della migrazione fallisce
        with self.assertRaises(sqlite3.OperationalError):
            casodb._migra(proxy)
        caso.chiudi()


def _scrivi_plugin(radice: Path, nome="mio", ingresso='["Windows/Prefetch/*.pf"]', extra="", corpo=""):
    (radice / "skills" / "una" / "scripts").mkdir(parents=True, exist_ok=True)
    (radice / "skills" / "una" / "parser.toml").write_text(
        f'[[parser]]\nnome = "{nome}"\nscript = "scripts/{nome}.py"\ningresso = {ingresso}\ntipi = ["T"]\n{extra}',
        encoding="utf-8")
    script = radice / "skills" / "una" / "scripts" / f"{nome}.py"
    script.write_text(corpo, encoding="utf-8")
    return script


class ProvaParserComuneRami(unittest.TestCase):
    """leggi_registro, voce_dello_script e trova_ingressi: rami d'errore e casi limite."""

    def test_registro_errori(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "parser.toml"
            f.write_text('[[parser]]\nnome = "x"\nscript = "s.py"\ningresso = ["a"]\ntipi = ["T"]\n'
                         '[[parser]]\nnome = "x"\nscript = "s2.py"\ningresso = ["b"]\ntipi = ["U"]\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                parser_comune.leggi_registro(f)                               # nome ripetuto
            f.write_text('[[parser]]\nnome = "x"\nscript = "s.py"\ningresso = "non-lista"\ntipi = ["T"]\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                parser_comune.leggi_registro(f)                               # ingresso non è una lista
            f.write_text('[[parser]]\nnome = "x"\nscript = "s.py"\ningresso = ["a"]\ntipi = ["T"]\nausiliari = "no"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                parser_comune.leggi_registro(f)                               # ausiliari non è una lista

    def test_voce_dello_script_errori(self):
        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "skills" / "una" / "scripts" / "mio.py"
            script.parent.mkdir(parents=True)
            script.write_text("", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                parser_comune.voce_dello_script(script)                       # manca parser.toml
            _scrivi_plugin(Path(d), nome="altro")
            with self.assertRaises(KeyError):
                parser_comune.voce_dello_script(script)                       # non elencato

    def test_trova_ingressi_casi_limite(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            self.assertEqual(parser_comune.trova_ingressi([d / "non-esiste"], ["*.pf"]), [])  # radice inesistente
            cart = d / "c"
            cart.mkdir()
            (cart / ".DS_Store").write_bytes(b"x")
            (cart / "A.pf.parziale").write_bytes(b"x")
            (cart / "VERO.pf").write_bytes(b"x")
            trovati = parser_comune.trova_ingressi([cart], ["*.pf"])
            self.assertEqual([p.name for p in trovati], ["VERO.pf"])


class ProvaParserComuneAvvia(unittest.TestCase):
    """avvia(): apertura, ricerca ingressi, ambito, codici di uscita, errori fatali."""

    def _caso(self, radice: Path) -> Path:
        casodb.apri(radice / "caso", crea=True).chiudi()
        return radice / "caso"

    def test_avvia_percorso_felice_e_ausiliari(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = _scrivi_plugin(d, ingresso='["Windows/Prefetch/*.pf"]', extra='ausiliari = ["$MFT"]\n')
            caso = self._caso(d)
            est = caso / "estratti" / "P1"
            (est / "Windows" / "Prefetch").mkdir(parents=True)
            (est / "Windows" / "Prefetch" / "A.EXE-1.pf").write_bytes(b"x")
            (est / "$MFT").write_bytes(b"m")
            visti = {}

            def elabora(caso, es, file, args):
                visti["n"] = len(file)
                visti["aux"] = [p.name for p in args.ausiliari]
                visti["rec"] = es.recuperato_predefinito

            codice = parser_comune.avvia(str(script), elabora, versione="1",
                                         argv=["--caso", str(caso), "--ingresso", str(est), "--copia-shadow", "2"])
            self.assertEqual(codice, 0)
            self.assertEqual((visti["n"], visti["aux"], visti["rec"]), (1, ["$MFT"], True))

    def test_avvia_ambito_esterno_e_argomento_in_piu(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = _scrivi_plugin(d, ingresso='["*.pf"]')
            caso = self._caso(d)
            sciolto = d / "C.EXE-9.pf"
            sciolto.write_bytes(b"x")
            raccolto = {}

            def aggiungi(ap):
                ap.add_argument("--extra", default="predef")

            def elabora(caso, es, file, args):
                raccolto["extra"] = args.extra

            codice = parser_comune.avvia(str(script), elabora, versione="1", aggiungi_argomenti=aggiungi,
                                         argv=["--caso", str(caso), "--ingresso", str(sciolto), "--extra", "valore"])
            self.assertEqual(codice, 0)
            self.assertEqual(raccolto["extra"], "valore")

    def test_avvia_nessun_file(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = _scrivi_plugin(d, ingresso='["Windows/Prefetch/*.pf"]')
            caso = self._caso(d)
            vuota = caso / "estratti" / "P2"
            vuota.mkdir(parents=True)
            chiamate = []
            codice = parser_comune.avvia(str(script), lambda *a: chiamate.append(1), versione="1",
                                         argv=["--caso", str(caso), "--ingresso", str(vuota)])
            self.assertEqual((codice, chiamate), (0, []))

    def test_avvia_codici_di_errore(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = _scrivi_plugin(d, ingresso='["*.pf"]')
            caso = self._caso(d)
            buono = d / "X.pf"
            buono.write_bytes(b"x")
            # caso inesistente -> 2
            self.assertEqual(parser_comune.avvia(str(script), lambda *a: None, versione="1",
                             argv=["--caso", str(d / "niente"), "--ingresso", str(buono)]), 2)
            # ingresso inesistente -> 2
            self.assertEqual(parser_comune.avvia(str(script), lambda *a: None, versione="1",
                             argv=["--caso", str(caso), "--ingresso", str(d / "manca.pf")]), 2)

            def esplode(caso, es, file, args):
                raise RuntimeError("guasto nel parser")

            self.assertEqual(parser_comune.avvia(str(script), esplode, versione="1",
                             argv=["--caso", str(caso), "--ingresso", str(buono)]), 1)

            def interrompi(caso, es, file, args):
                raise KeyboardInterrupt

            self.assertEqual(parser_comune.avvia(str(script), interrompi, versione="1",
                             argv=["--caso", str(caso), "--ingresso", str(buono)]), 130)


if __name__ == "__main__":
    unittest.main(verbosity=1)
