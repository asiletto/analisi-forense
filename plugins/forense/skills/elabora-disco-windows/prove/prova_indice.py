# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di indice.py e delle ricerche di cerca.py con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_indice.py

Controlla: numeri con o senza separatori (in tutte e due le direzioni), maiuscole e accenti, percorsi Windows per parti,
URL per host e per parametro, prefisso, frase, ricerca nei percorsi delle sorgenti (anche delle copie shadow), campi data
non indicizzati; che l'indice sia incrementale (un lancio senza novità non fa nulla, un hit nuovo si aggiunge, un parser
rilanciato toglie i vecchi), che --ricostruisci dia lo stesso risultato e che --solo-unici escluda i secondari.
"""
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
SCRIPTS = PLUGIN / "skills" / "elabora-disco-windows" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import casodb      # noqa: E402
import tempo       # noqa: E402
from casodb import Campo   # noqa: E402
import indice      # noqa: E402


class ConnProxy:
    """Delega a una connessione vera ma solleva su un'istruzione SQL che contiene il marcatore."""
    def __init__(self, reale, marcatore):
        object.__setattr__(self, "_reale", reale)
        object.__setattr__(self, "_marc", marcatore)

    def execute(self, sql, *a, **k):
        if self._marc in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._reale.execute(sql, *a, **k)

    def executemany(self, sql, *a, **k):
        if self._marc in sql:
            raise sqlite3.OperationalError("guasto simulato")
        return self._reale.executemany(sql, *a, **k)

    def __getattr__(self, nome):
        return getattr(self._reale, nome)


class FakeEs:
    id = 1

    def conta_ingresso(self, n=1):
        pass


def uv(script: str, *argomenti: str) -> subprocess.CompletedProcess:
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / script), *argomenti], capture_output=True, text=True)


class ProvaIndice(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.cartella = Path(self._d.name) / "caso"
        caso = casodb.apri(self.cartella, crea=True)
        radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
        part = self.part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        v1 = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome="P1-vss1", copia_shadow=1)
        self.f_rubrica = caso.aggiungi_sorgente("file", "Users/mario/Documents/Rubrica Contatti.sqlite", padre_id=part, voce_mft="20-128-1")
        self.f_cron = caso.aggiungi_sorgente("file", "Users/lucia/AppData/Local/Browser/History", padre_id=part, voce_mft="21-128-1")
        self.f_pf = caso.aggiungi_sorgente("file", "Windows/Prefetch/SETUP.EXE-AAAA1111.pf", padre_id=part, voce_mft="22-128-1")
        self.f_pf1 = caso.aggiungi_sorgente("file", "Windows/Prefetch/SETUP.EXE-AAAA1111.pf", padre_id=v1, voce_mft="22-128-1", copia_shadow=1)
        caso.aggiungi_sorgente("file", "Program Files/Programma Vecchio/vecchio.exe", padre_id=v1, voce_mft="30-128-1", copia_shadow=1)
        self.tipo = caso.definisci_tipo("Voce di prova", "Nostri", [
            Campo("Testo", "testo"), Campo("URL", "testo", ruolo="url"), Campo("Macchina", "testo", ruolo="host"),
            Campo("Elenco", "elenco"), Campo("Id evento", "intero", ruolo="id_evento"), Campo("Dimensione", "intero", ruolo="dimensione"),
            Campo("Quando", "data", ruolo="data_evento")])
        t = tempo.da_iso("2020-03-05T10:00:00Z")
        self.id = {}
        with caso.inizia_esecuzione(parser="p", ambito="P1") as es:
            def hit(chiave, valori, sorgente, **kw):
                self.id[chiave] = es.hit(self.tipo, {"Quando": t, **valori}, sorgente, **kw)
            hit("tel", {"Testo": "Telefono +39 333-123-4567 di Mario"}, self.f_rubrica)
            hit("carta", {"Testo": "Carta 4111111111111111 scaduta"}, self.f_rubrica)
            hit("url", {"URL": "https://www.Esempio.org/cerca?q=caff%C3%A8&lang=it", "Testo": "Pagina di ricerca"}, self.f_cron)
            hit("pf", {"Testo": "C:\\Users\\mario\\Downloads\\Setup.EXE", "Elenco": ["\\WINDOWS\\SYSTEM32\\KERNEL32.DLL", "\\USERS\\MARIO\\NTUSER.DAT"]}, self.f_pf)
            hit("pf_vss", {"Testo": "C:\\Users\\mario\\Downloads\\Setup.EXE", "Elenco": ["\\WINDOWS\\SYSTEM32\\KERNEL32.DLL", "\\USERS\\MARIO\\NTUSER.DAT"]},
                self.f_pf1, recuperato=True)
            hit("caffe", {"Testo": "CAFFÈ corretto"}, self.f_cron)
            hit("evento", {"Testo": "Accesso riuscito", "Macchina": "PC-PROVA", "Id evento": 4624, "Dimensione": 777777}, self.f_pf)
        caso.chiudi()

    def tearDown(self):
        self._d.cleanup()

    def indice(self, *a) -> dict:
        r = uv("indice.py", "--caso", str(self.cartella), *a)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def cerca(self, comando: str, testo: str, *a) -> list[int]:
        r = uv("cerca.py", "--caso", str(self.cartella), "--formato", "json", comando, testo, *a)
        self.assertEqual(r.returncode, 0, r.stderr)
        return sorted(x["hit_id"] for x in json.loads(r.stdout)) if r.stdout.strip().startswith("[") and r.stdout.strip() != "[]" else []

    def ids(self, *chiavi: str) -> list[int]:
        return sorted(self.id[k] for k in chiavi)

    def test_ricerche(self):
        r = self.indice()
        self.assertEqual(r["hit"]["hit_aggiunti"], 7)
        self.assertTrue(r["stato"]["aggiornato"])
        self.assertEqual(self.cerca("numero", "333 123 4567"), self.ids("tel"))        # a gruppi: scritto con trattini
        self.assertEqual(self.cerca("parola", "3331234567"), self.ids("tel"))          # compatto: scritto a gruppi
        self.assertEqual(self.cerca("numero", "4111 1111 1111 1111"), self.ids("carta"))   # a gruppi: scritto compatto
        self.assertEqual(self.cerca("parola", "4111-1111-1111-1111"), self.ids("carta"))
        self.assertEqual(self.cerca("parola", "caffe"), self.ids("url", "caffe"))      # accenti e maiuscole indifferenti
        self.assertEqual(self.cerca("parola", "CAFFÈ"), self.ids("url", "caffe"))
        self.assertEqual(self.cerca("prefisso", "caff"), self.ids("url", "caffe"))
        self.assertEqual(self.cerca("parola", "caf*"), self.ids("url", "caffe"))
        self.assertEqual(self.cerca("host", "esempio.org"), self.ids("url"))           # URL per host
        self.assertEqual(self.cerca("host", "pc-prova"), self.ids("evento"))           # campo con ruolo host
        self.assertEqual(self.cerca("parametro", "lang=it"), self.ids("url"))          # per parametro
        self.assertEqual(self.cerca("parametro", "caffè"), self.ids("url"))            # valore decodificato dal %C3%A8
        self.assertEqual(self.cerca("parola", "downloads setup"), self.ids("pf", "pf_vss"))          # percorso per parti
        self.assertEqual(self.cerca("parola", "Users\\mario\\Downloads"), self.ids("pf", "pf_vss"))
        self.assertEqual(self.cerca("parola", "kernel32.dll"), self.ids("pf", "pf_vss"))             # dentro un elenco
        self.assertEqual(self.cerca("frase", "setup exe"), self.ids("pf", "pf_vss", "evento"))   # l'evento viene da SETUP.EXE-….pf
        self.assertEqual(self.cerca("parola", "4624"), self.ids("evento"))             # id evento sì
        self.assertEqual(self.cerca("parola", "777777"), [])                            # dimensioni e date no
        self.assertEqual(self.cerca("parola", "2020"), [])
        self.assertEqual(self.cerca("parola", "rubrica contatti"), self.ids("tel", "carta"))         # percorso della sorgente dell'hit
        self.assertEqual(self.cerca("parola", "caffe", "--tipo", "Voce%"), self.ids("url", "caffe"))
        self.assertEqual(self.cerca("parola", "setup", "--tipo", "Altro tipo"), [])

    def test_percorsi_vivo_e_copie(self):
        self.indice()
        r = uv("cerca.py", "--caso", str(self.cartella), "--formato", "json", "percorso", "programma vecchio")
        righe = json.loads(r.stdout)
        self.assertEqual([x["percorso"] for x in righe], ["Program Files/Programma Vecchio/vecchio.exe"])
        self.assertEqual(righe[0]["presente_in"], "vss1")
        r = uv("cerca.py", "--caso", str(self.cartella), "--formato", "json", "percorso", "SETUP.EXE-aaaa1111")
        righe = json.loads(r.stdout)
        self.assertEqual(len(righe), 1)                                                   # un solo percorso, anche se in due volumi
        self.assertEqual(sorted(righe[0]["presente_in"].split(",")), ["vivo", "vss1"])

    def test_incrementale(self):
        self.indice()
        r = self.indice()
        self.assertEqual((r["hit"]["hit_aggiunti"], r["hit"]["hit_tolti"], r["percorsi"]["percorsi_aggiunti"]), (0, 0, 0))
        caso = casodb.apri(self.cartella)
        with caso.inizia_esecuzione(parser="q", ambito="P1") as es:
            es.hit(self.tipo, {"Testo": "documento nuovo xyzzy"}, self.f_rubrica)
        caso.aggiungi_sorgente("file", "Users/mario/Desktop/Nuovo Appunto.txt", padre_id=self.part, voce_mft="40-128-1")
        caso.chiudi()
        r = self.indice("--stato")
        self.assertFalse(r["aggiornato"])
        self.assertEqual(r["hit_da_aggiungere"], 1)
        r = self.indice()
        self.assertEqual((r["hit"]["hit_aggiunti"], r["percorsi"]["percorsi_aggiunti"]), (1, 1))
        self.assertEqual(len(self.cerca("parola", "xyzzy")), 1)
        # un parser rilanciato sostituisce i suoi hit: i vecchi escono dall'indice
        caso = casodb.apri(self.cartella)
        with caso.inizia_esecuzione(parser="q", ambito="P1") as es:
            es.hit(self.tipo, {"Testo": "documento rifatto plugh"}, self.f_rubrica)
        caso.chiudi()
        r = self.indice()
        self.assertEqual((r["hit"]["hit_aggiunti"], r["hit"]["hit_tolti"]), (1, 1))
        self.assertEqual(self.cerca("parola", "xyzzy"), [])
        self.assertEqual(len(self.cerca("parola", "plugh")), 1)
        # ricostruire dà lo stesso insieme
        prima = self.cerca("parola", "mario")
        self.indice("--ricostruisci")
        self.assertEqual(self.cerca("parola", "mario"), prima)

    def test_solo_unici(self):
        self.indice()
        base = self.cerca("parola", "downloads setup")
        self.assertEqual(len(base), 2)
        r = uv("deduplica.py", "--caso", str(self.cartella))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cerca("parola", "downloads setup", "--solo-unici"), self.ids("pf"))
        self.assertEqual(self.cerca("parola", "downloads setup"), base)             # senza l'opzione si vedono ancora


    # ---- rami interni: continue, JSON malformato, rollback, errore di avvio
    def test_continue_e_elenco_malformato(self):
        caso = casodb.apri(self.cartella)
        # frammento "elenco" con JSON non valido: il ramo except di parsing lo tratta come testo
        campo_elenco = caso.db.execute(
            "SELECT campo_id FROM campo c JOIN tipo_artefatto t ON t.tipo_id = c.tipo_id "
            "WHERE t.nome = 'Voce di prova' AND c.nome = 'Elenco'").fetchone()[0]
        caso.db.execute("UPDATE frammento SET testo = '[non-json' WHERE hit_id = ? AND campo_id = ?",
                        (self.id["pf"], campo_elenco))
        # un hit già indicizzato "in mezzo": i suoi frammenti vengono selezionati ma saltati (continue)
        caso.db.execute("INSERT INTO ricerca_hit(hit_id) VALUES (?)", (self.id["carta"],))
        r = indice.indicizza_hit(caso, FakeEs())
        indicizzati = {x[0] for x in caso.db.execute("SELECT hit_id FROM ricerca_hit")}
        caso.chiudi()
        self.assertIn(self.id["pf"], indicizzati)             # l'hit col JSON rotto è stato comunque indicizzato
        self.assertEqual(r["hit_aggiunti"], 6)                # tutti tranne "carta", già presente (saltato)
        self.assertIn(self.id["pf"], self.cerca("parola", "setup"))

    def rollback(self, funzione, marcatore, preparazione=None):
        caso = casodb.apri(self.cartella)
        if preparazione:
            preparazione(caso)
        caso.db = ConnProxy(caso.db, marcatore)
        with self.assertRaises(sqlite3.OperationalError):
            funzione(caso, FakeEs()) if funzione is not indice.azzera else funzione(caso)
        caso.db = caso.db._reale
        caso.chiudi()

    def test_rollback_hit_togli(self):
        def prep(caso):
            caso.db.execute("INSERT INTO ricerca_hit(hit_id) VALUES (9999999)")   # orfano: fa entrare nel blocco di rimozione
        self.rollback(indice.indicizza_hit, "DELETE FROM ricerca_fts", prep)

    def test_rollback_hit_inserisci(self):
        self.rollback(indice.indicizza_hit, "INSERT INTO ricerca_fts")

    def test_rollback_percorsi_togli(self):
        self.rollback(indice.indicizza_percorsi, "DELETE FROM ricerca_percorsi_fts")

    def test_rollback_percorsi_inserisci(self):
        self.rollback(indice.indicizza_percorsi, "INSERT INTO ricerca_percorsi_fts")

    def test_rollback_azzera(self):
        self.rollback(indice.azzera, "DELETE FROM ricerca_fts")

    def test_errore_caso_inesistente(self):
        r = uv("indice.py", "--caso", str(self.cartella.parent / "manca"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("errore", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
