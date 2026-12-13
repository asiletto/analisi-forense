# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di cerca.py con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_cerca.py

Costruisce un caso sintetico (macchina di prova, utenti mario e lucia) con hit di vari tipi — testo, URL,
programmi eseguiti, date per la timeline — alcune sorgenti, una copia shadow e un errore registrato, poi lancia
cerca.py con tutti i sottocomandi e le opzioni: stato (tabella e tsv), ricerche a tutto testo (parola, frase,
prefisso, numero, host, parametro), ricerca nei percorsi, url, finestra temporale (con --tipo e --solo-unici),
sorgente, programma, scheda di un hit, SELECT libera. Controlla anche i rami d'errore (query vuota, tipo di
istruzione non ammesso, hit inesistente, date non valide, caso assente, indice vuoto) e che l'uscita si tronchi
senza eccezione quando chi legge chiude il tubo. Verifica returncode, stdout e stderr. Solo dati inventati.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb      # noqa: E402
import tempo       # noqa: E402
from casodb import Campo   # noqa: E402

SCRIPTS = PLUGIN / "skills" / "elabora-disco-windows" / "scripts"


def uv(script: str, *argomenti: str) -> subprocess.CompletedProcess:
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / script), *argomenti],
                          capture_output=True, text=True, timeout=300)


def costruisci_caso(cartella: Path) -> dict:
    """Crea un caso sintetico ricco e restituisce gli hit_id notevoli."""
    caso = casodb.apri(cartella, crea=True)
    caso.imposta("macchina", "PC-PROVA")
    caso.imposta("partizione_principale", "P1")
    radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
    part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
    pid = caso.db.execute(
        "INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, etichetta, enumerata) "
        "VALUES (?, 'P1', 2048, 500000, 'NTFS', 'Disco', 1)", (part,)).lastrowid
    v1 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss1", copia_shadow=1)
    caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) "
                    "VALUES (?, 1, '{GUID-FINTO}', '2024-02-01T00:00:00.000000Z', ?)", (pid, v1))

    # sorgenti sul volume vivo (e molte in più, per avere un'uscita grande da troncare col tubo)
    f_scarica = caso.aggiungi_sorgente("file", "Users/mario/Downloads/Setup.EXE", padre_id=part, voce_mft="20-128-1",
                                       dimensione=4096, modificato_utc="2024-03-05T09:00:00.000000Z")
    f_cron = caso.aggiungi_sorgente("file", "Users/lucia/AppData/Local/Browser/History", padre_id=part, voce_mft="21-128-1")
    f_pf = caso.aggiungi_sorgente("file", "Windows/Prefetch/SETUP.EXE-AAAA1111.pf", padre_id=part, voce_mft="22-128-1")
    caso.aggiungi_sorgente("file", "Windows/Prefetch/SETUP.EXE-AAAA1111.pf", padre_id=v1, voce_mft="22-128-1", copia_shadow=1)
    righe = [{"tipo": "file", "percorso": f"Users/mario/Documenti/relazione-{i:04d}.docx",
              "voce_mft": f"{3000 + i}-128-1", "padre_id": part, "dimensione": 10000 + i} for i in range(300)]
    caso.aggiungi_sorgenti(righe)

    tipo = caso.definisci_tipo("Prefetch Files - Windows 8/10/11", "Operating System", [
        Campo("Testo", "testo"),
        Campo("Programma", "testo", ruolo="programma"),
        Campo("Percorso", "testo", ruolo="percorso", in_impronta=False),
        Campo("URL", "testo", ruolo="url"),
        Campo("Macchina", "testo", ruolo="host"),
        Campo("Conteggio", "intero", ruolo="conteggio"),
        Campo("Esecuzione - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione")], parser="sintetico")

    t1 = tempo.da_iso("2024-03-05T09:30:00Z")
    t2 = tempo.da_iso("2024-03-05T10:15:00Z")
    t3 = tempo.da_iso("2024-06-01T12:00:00Z")
    ids = {}
    with caso.inizia_esecuzione(parser="sintetico", ambito="P1") as es:
        ids["blocco"] = es.hit(tipo, {
            "Testo": "Telefono +39 333-123-4567 di mario, scaricato da downloads",
            "Programma": "notepad.exe", "Percorso": "C:\\Users\\mario\\Downloads\\Setup.EXE",
            "URL": "https://www.Esempio.org/cerca?q=caff%C3%A8&lang=it", "Macchina": "PC-PROVA",
            "Conteggio": 5, "Esecuzione - UTC (yyyy-mm-dd)": t1}, f_scarica)
        ids["calc"] = es.hit(tipo, {
            "Testo": "esecuzione di calcolatrice", "Programma": "calc.exe",
            "Conteggio": 2, "Esecuzione - UTC (yyyy-mm-dd)": t2}, f_pf)
        ids["lontano"] = es.hit(tipo, {
            "Testo": "accesso remoto sospetto", "Programma": "mstsc.exe",
            "Conteggio": 1, "Esecuzione - UTC (yyyy-mm-dd)": t3}, f_cron)
        es.errore("file illeggibile di prova", sorgente_id=f_cron)
    caso.chiudi()
    return ids


class ProvaCerca(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.TemporaryDirectory()
        cls.cartella = Path(cls._d.name) / "caso"
        cls.id = costruisci_caso(cls.cartella)
        r = uv("indice.py", "--caso", str(cls.cartella))
        assert r.returncode == 0, r.stderr

    @classmethod
    def tearDownClass(cls):
        cls._d.cleanup()

    # ---- helper
    def esegui(self, *a, caso=None) -> subprocess.CompletedProcess:
        c = str(caso or self.cartella)
        return uv("cerca.py", "--caso", c, *a)

    def ok(self, *a, formato="json", caso=None) -> subprocess.CompletedProcess:
        r = self.esegui("--formato", formato, *a, caso=caso) if formato else self.esegui(*a, caso=caso)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def json_ids(self, *a) -> list[int]:
        r = self.ok(*a)
        dati = json.loads(r.stdout)
        return sorted(x["hit_id"] for x in dati)

    def ids(self, *chiavi) -> list[int]:
        return sorted(self.id[k] for k in chiavi)

    # ---- stato (tabella e tsv): copre l'intero blocco stato e i formati di stampa
    def test_stato_tabella(self):
        r = self.ok("stato", formato="tabella")
        self.assertIn("## Caso", r.stdout)
        self.assertIn("## Partizioni", r.stdout)
        self.assertIn("## Hit per tipo di artefatto", r.stdout)
        self.assertIn("## Errori e avvisi", r.stdout)
        self.assertIn("Prefetch Files", r.stdout)
        # almeno una sezione vuota -> ramo "(nessun risultato)"
        self.assertIn("(nessun risultato)", r.stdout)

    def test_stato_tsv(self):
        r = self.ok("stato", formato="tsv")
        self.assertIn("\t", r.stdout)
        self.assertIn("P1", r.stdout)

    # ---- ricerca a tutto testo (parola, frase, prefisso, numero, host, parametro)
    def test_ricerca_testo(self):
        self.assertEqual(self.json_ids("parola", "downloads"), self.ids("blocco"))
        self.assertEqual(self.json_ids("frase", "accesso remoto"), self.ids("lontano"))
        self.assertEqual(self.json_ids("prefisso", "calcol"), self.ids("calc"))
        self.assertEqual(self.json_ids("numero", "333 123 4567"), self.ids("blocco"))
        self.assertEqual(self.json_ids("host", "esempio.org"), self.ids("blocco"))
        self.assertEqual(self.json_ids("host", "pc-prova"), self.ids("blocco"))
        self.assertEqual(self.json_ids("parametro", "lang=it"), self.ids("blocco"))

    def test_ricerca_testo_filtri(self):
        # --tipo, --solo-unici, --ordina data, --limite e formato tsv
        self.assertEqual(self.json_ids("parola", "esecuzione", "--tipo", "Prefetch%"), self.ids("calc"))
        self.assertEqual(self.json_ids("parola", "esecuzione", "--tipo", "Nessun tipo"), [])
        self.assertEqual(self.json_ids("parola", "mario", "--solo-unici"), self.ids("blocco"))
        self.assertEqual(self.json_ids("parola", "mario", "--ordina", "data"), self.ids("blocco"))
        r = self.ok("parola", "mario", "--ordina", "data", "--limite", "1", formato="tsv")
        self.assertIn("\t", r.stdout)

    def test_ricerca_testo_vuota(self):
        r = self.esegui("parola", '""')
        self.assertEqual(r.returncode, 1)
        self.assertIn("errore:", r.stderr)

    # ---- ricerca nei percorsi
    def test_percorso(self):
        r = self.ok("percorso", "downloads setup")
        righe = json.loads(r.stdout)
        self.assertTrue(any("Downloads/Setup.EXE" in x["percorso"] for x in righe))

    def test_percorso_vuoto(self):
        r = self.esegui("percorso", "   ")
        self.assertEqual(r.returncode, 1)

    # ---- url
    def test_url(self):
        r = self.ok("url", "esempio")
        self.assertEqual([x["hit_id"] for x in json.loads(r.stdout)], self.ids("blocco"))

    def test_url_vuoto_tabella(self):
        # nessun risultato, formato tabella -> ramo "(nessun risultato)"
        r = self.ok("url", "nessun-sito-simile", formato="tabella")
        self.assertIn("(nessun risultato)", r.stdout)

    # ---- finestra temporale
    def test_finestra(self):
        ids = self.json_ids("finestra", "2024-03-05T09:00", "2024-03-05T11:00")
        self.assertEqual(ids, self.ids("blocco", "calc"))

    def test_finestra_tipo_e_unici(self):
        ids = self.json_ids("finestra", "2024-01-01", "2024-12-31",
                             "--tipo", "Prefetch%", "--solo-unici")
        self.assertEqual(ids, self.ids("blocco", "calc", "lontano"))

    def test_finestra_date_non_valide(self):
        r = self.esegui("finestra", "non-una-data", "2024-01-01")
        self.assertEqual(r.returncode, 1)
        self.assertIn("date non riconosciute", r.stderr)

    # ---- sorgente
    def test_sorgente(self):
        r = self.ok("sorgente", "Users/mario/Downloads/%")
        self.assertIn("Downloads/Setup.EXE", r.stdout)

    # ---- --senza-noti: esclude i file marcati "noto: ..." da hash-noti.py (i "noto cattivo" restano)
    def test_senza_noti(self):
        with tempfile.TemporaryDirectory() as td:
            cartella = Path(td) / "caso"
            ids = costruisci_caso(cartella)
            r = uv("indice.py", "--caso", str(cartella))
            self.assertEqual(r.returncode, 0, r.stderr)
            caso = casodb.apri(cartella)
            scarica = caso.cerca_sorgente("Users/mario/Downloads/Setup.EXE")
            prefetch = caso.cerca_sorgente("Windows/Prefetch/SETUP.EXE-AAAA1111.pf")
            caso.etichetta("noto: NSRL", sorgente_id=scarica, autore="hash-noti")
            caso.etichetta("noto cattivo: elenco X", sorgente_id=prefetch, autore="hash-noti")
            caso.chiudi()

            def trovati(*a):
                x = uv("cerca.py", "--caso", str(cartella), "--formato", "json", *a)
                self.assertEqual(x.returncode, 0, x.stderr)
                return sorted(h["hit_id"] for h in json.loads(x.stdout))

            self.assertEqual(trovati("parola", "mario"), [ids["blocco"]])
            self.assertEqual(trovati("parola", "mario", "--senza-noti"), [])
            self.assertEqual(trovati("parola", "esecuzione", "--senza-noti"), [ids["calc"]])      # "noto cattivo" non si esclude
            self.assertEqual(trovati("finestra", "2024-03-05T09:00", "2024-03-05T11:00", "--senza-noti"), [ids["calc"]])
            self.assertEqual(trovati("finestra", "2024-03-05T09:00", "2024-03-05T11:00", "--solo-unici", "--senza-noti"), [ids["calc"]])
            x = uv("cerca.py", "--caso", str(cartella), "sorgente", "Users/mario/Downloads/%", "--senza-noti")
            self.assertEqual(x.returncode, 0, x.stderr)
            self.assertNotIn("Setup.EXE", x.stdout)
            x = uv("cerca.py", "--caso", str(cartella), "sorgente", "Users/mario/Downloads/%")
            self.assertIn("Setup.EXE", x.stdout)

    # ---- programma
    def test_programma(self):
        r = self.ok("programma", "notepad")
        righe = json.loads(r.stdout)
        self.assertEqual([x["hit_id"] for x in righe], self.ids("blocco"))

    # ---- scheda di un hit
    def test_hit(self):
        r = self.ok("hit", str(self.id["blocco"]), formato="tabella")
        self.assertIn(f"## Hit {self.id['blocco']}", r.stdout)
        self.assertIn("notepad.exe", r.stdout)
        self.assertIn("## Posizioni", r.stdout)

    def test_hit_inesistente(self):
        r = self.esegui("hit", "999999")
        self.assertEqual(r.returncode, 1)
        self.assertIn("inesistente", r.stderr)

    # ---- SELECT libera
    def test_sql(self):
        r = self.ok("sql", "SELECT count(*) AS n FROM hit", "--limite", "5")
        self.assertEqual(json.loads(r.stdout)[0]["n"], 3)

    def test_sql_non_select(self):
        r = self.esegui("sql", "DELETE FROM hit")
        self.assertEqual(r.returncode, 1)
        self.assertIn("solo SELECT", r.stderr)

    # ---- caso assente
    def test_caso_assente(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.esegui("stato", caso=str(Path(d) / "nessun-caso"))
            self.assertEqual(r.returncode, 1)
            self.assertIn("errore:", r.stderr)

    # ---- indice vuoto / hit non ancora indicizzati
    def test_indice_vuoto(self):
        with tempfile.TemporaryDirectory() as d:
            cart = Path(d) / "caso"
            caso = casodb.apri(cart, crea=True)
            part = caso.aggiungi_sorgente("partizione", None, nome="P1")
            f = caso.aggiungi_sorgente("file", "a/b.txt", padre_id=part, voce_mft="9-128-1")
            tipo = caso.definisci_tipo("Voce", "Nostri", [Campo("Testo", "testo")], parser="p")
            with caso.inizia_esecuzione(parser="p", ambito="P1") as es:
                es.hit(tipo, {"Testo": "qualcosa da trovare"}, f)
            caso.chiudi()
            # nessun indice costruito: ricerca a tutto testo -> errore "indice vuoto"
            r = self.esegui("parola", "qualcosa", caso=str(cart))
            self.assertEqual(r.returncode, 1)
            self.assertIn("indice", r.stderr)
            # nessun indice dei percorsi
            r = self.esegui("percorso", "qualcosa", caso=str(cart))
            self.assertEqual(r.returncode, 1)
            self.assertIn("indice", r.stderr)

    def test_avviso_hit_non_indicizzati(self):
        with tempfile.TemporaryDirectory() as d:
            cart = Path(d) / "caso"
            ids = costruisci_caso(cart)
            r = uv("indice.py", "--caso", str(cart))
            self.assertEqual(r.returncode, 0, r.stderr)
            # aggiunge un hit DOPO aver costruito l'indice: la ricerca avvisa che non è nell'indice
            caso = casodb.apri(cart)
            tipo = caso.definisci_tipo("Prefetch Files - Windows 8/10/11", "Operating System",
                                       [Campo("Testo", "testo")], parser="sintetico")
            part = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo='partizione'").fetchone()[0]
            f = caso.aggiungi_sorgente("file", "nuovo/appunto.txt", padre_id=part, voce_mft="99-128-1")
            with caso.inizia_esecuzione(parser="altro", ambito="P1") as es:
                es.hit(tipo, {"Testo": "parola_unica_zyxw"}, f)
            caso.chiudi()
            r = self.esegui("--formato", "json", "parola", "downloads", caso=str(cart))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("non sono ancora nell'indice", r.stderr)
            self.assertEqual(sorted(x["hit_id"] for x in json.loads(r.stdout)), sorted([ids["blocco"]]))

    # ---- tubo chiuso da chi legge (BrokenPipeError): uscita troncata senza traccia d'errore
    def test_tubo_chiuso(self):
        cmd = ["uv", "run", "--quiet", str(SCRIPTS / "cerca.py"), "--caso", str(self.cartella),
               "--formato", "json", "--limite", "1000", "sql", "SELECT * FROM sorgente"]
        p1 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p2 = subprocess.Popen(["head", "-c", "1"], stdin=p1.stdout, stdout=subprocess.DEVNULL)
        p1.stdout.close()
        p2.wait(timeout=300)
        p1.wait(timeout=300)
        # cerca.py deve chiudersi senza traceback (0 = tubo gestito, oppure terminato da SIGPIPE)
        self.assertIn(p1.returncode, (0, -13, 120))


if __name__ == "__main__":
    unittest.main(verbosity=2)
