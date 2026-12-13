# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di collauda.py con un caso di riferimento e un caso nostro sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_collauda.py

Il finto Case.mfdb ha solo le tabelle che collauda.py legge. Controlla la tabella complessiva (vivo, copie shadow,
recuperati, parsing e carving del riferimento, abbinati con chiave automatica, tipo nostro, tipo non replicato) e che il confronto
dei conteggi consideri anche i sotto-tipi derivati e lasci fuori le copie shadow.

La seconda parte (ProvaConfrontoCampi / ProvaOpzioni / ProvaErrori) usa un mfdb più ricco — più tipi, più campi
(testo, intero, reale, data, allegato) con date al millisecondo — e un caso nostro corrispondente per esercitare il
confronto campo per campo (--tipo: esiti uguale/secondo/maiuscole/diverso/allegato, valori solo di qua o solo di là,
chiavi ripetute, chiavi solo di qua o solo di là), le opzioni --tutti/--anche-carving/--senza-tabella/--senza-abbinamento/
--chiave/--uscita e i rami d'errore (mfdb non valido, tipo inesistente di qua o di là, caso assente). Nessun dato reale.
Qui "strumento di riferimento" è sempre quello generico: non si nomina alcun prodotto commerciale.
"""
import sqlite3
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

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "collauda.py"


def crea_riferimento(percorso: Path):
    con = sqlite3.connect(percorso)
    con.executescript("""
    CREATE TABLE artifact_version (artifact_version_id INTEGER PRIMARY KEY, artifact_name TEXT);
    CREATE TABLE artifact_group (artifact_group_id INTEGER PRIMARY KEY, group_name TEXT);
    CREATE TABLE artifact_version_group (artifact_version_id INTEGER, artifact_group_id INTEGER);
    CREATE TABLE scan_artifact_hit (hit_id INTEGER PRIMARY KEY, artifact_version_id INTEGER);
    CREATE TABLE hit_location (hit_location_id INTEGER PRIMARY KEY, hit_id INTEGER, hit_type INTEGER, source_id INTEGER);
    CREATE TABLE source_path (source_id INTEGER PRIMARY KEY, source_path TEXT);
    CREATE TABLE fragment_definition (fragment_definition_id INTEGER PRIMARY KEY, artifact_version_id INTEGER, name TEXT, data_type TEXT);
    CREATE TABLE hit_fragment_string (hit_id INTEGER, fragment_definition_id INTEGER, value TEXT);
    CREATE TABLE hit_fragment_int (hit_id INTEGER, fragment_definition_id INTEGER, value INTEGER);
    CREATE TABLE hit_fragment_float (hit_id INTEGER, fragment_definition_id INTEGER, value REAL);
    CREATE TABLE hit_fragment_date (hit_id INTEGER, fragment_definition_id INTEGER, unix_timestamp_ms INTEGER);
    INSERT INTO artifact_group VALUES (1, 'Operating System');
    INSERT INTO artifact_version VALUES (1, 'Tipo Uno'), (2, 'Tipo Perso');
    INSERT INTO artifact_version_group VALUES (1, 1), (2, 1);
    INSERT INTO source_path VALUES (1, 'IMG - Partition 3 (NTFS) Disco\\Windows\\a.dat');
    INSERT INTO fragment_definition VALUES (1, 1, 'Nome', 'String'), (2, 2, 'Nome', 'String');
    INSERT INTO scan_artifact_hit VALUES (1, 1), (2, 1), (3, 1), (4, 2), (5, 2);
    INSERT INTO hit_location VALUES (1, 1, 0, 1), (2, 2, 0, 1), (3, 3, 1, 1), (4, 4, 1, 1), (5, 5, 0, 1);
    INSERT INTO hit_fragment_string VALUES (1, 1, 'alfa'), (2, 1, 'beta'), (3, 1, 'gamma'), (4, 2, 'x'), (5, 2, 'y');
    """)
    con.commit()
    con.close()


class Prova(unittest.TestCase):
    def test_tabella_complessiva(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            crea_riferimento(base / "Case.mfdb")
            caso = casodb.apri(base / "caso", crea=True)
            campi = [Campo("Nome", "testo")]
            uno = caso.definisci_tipo("Tipo Uno", "Operating System", campi, parser="p")
            nostro = caso.definisci_tipo("Tipo Nostro", "Nostri", campi, parser="p")
            sid = caso.db.execute("INSERT INTO sorgente (tipo, percorso, nome) VALUES ('file', 'Windows/a.dat', 'a.dat')").lastrowid
            with caso.inizia_esecuzione(fase="parser", parser="p", ambito="P3") as es:
                for n in ("alfa", "beta", "delta"):                   # 2 uguali al riferimento, 1 in più
                    es.hit(uno, {"Nome": n}, sid)
                es.hit(nostro, {"Nome": "n1"}, sid)
            with caso.inizia_esecuzione(fase="parser", parser="p", ambito="P3-VSS1", recuperato=True) as es:
                es.hit(uno, {"Nome": "gamma"}, sid)                    # solo in una copia shadow: il riferimento l'ha per carving
            caso.chiudi()
            r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"), "--riferimento", str(base / "Case.mfdb")],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            prima = r.stdout.split("## Conteggi per tipo")[0]             # solo la tabella complessiva
            righe = {l.split("|")[1].strip(): [c.strip() for c in l.split("|")[2:-1]] for l in prima.splitlines()
                     if l.startswith("| ") and l.count("|") >= 10}
            # Tipo | Gruppo | vivo | copie | recuperati | Riferimento parsing | Riferimento carving | abbinati | nota
            uno_r = righe["Tipo Uno"]
            self.assertEqual(uno_r[1:7], ["3", "1", "0", "2", "1", "2"])
            self.assertIn("vivo +1", uno_r[7])
            self.assertIn("carving del riferimento 1", uno_r[7])
            self.assertIn("tipo nostro", righe["Tipo Nostro"][7])
            self.assertEqual(righe["Tipo Nostro"][1], "1")
            conteggi = r.stdout.split("## Conteggi per tipo")[1]
            self.assertIn("| Tipo Uno | Operating System | 3 | 2 | 1 | 0 | 4 | 3 | 0 | 1 | parsing diverso (+1) |", conteggi)
            self.assertIn("non replicato", righe["Tipo Perso"][7])
            self.assertIn("Totali: nostri 4 vivo, 1 copie shadow, 0 recuperati; riferimento 3 parsing, 2 carving; abbinati 2", r.stdout)


# --------------------------------------------------------------------------- scenario ricco (confronto campo per campo)

SCHEMA = """
CREATE TABLE artifact_version (artifact_version_id INTEGER PRIMARY KEY, artifact_name TEXT);
CREATE TABLE artifact_group (artifact_group_id INTEGER PRIMARY KEY, group_name TEXT);
CREATE TABLE artifact_version_group (artifact_version_id INTEGER, artifact_group_id INTEGER);
CREATE TABLE scan_artifact_hit (hit_id INTEGER PRIMARY KEY, artifact_version_id INTEGER);
CREATE TABLE hit_location (hit_location_id INTEGER PRIMARY KEY, hit_id INTEGER, hit_type INTEGER, source_id INTEGER);
CREATE TABLE source_path (source_id INTEGER PRIMARY KEY, source_path TEXT);
CREATE TABLE fragment_definition (fragment_definition_id INTEGER PRIMARY KEY, artifact_version_id INTEGER, name TEXT, data_type TEXT);
CREATE TABLE hit_fragment_string (hit_id INTEGER, fragment_definition_id INTEGER, value TEXT);
CREATE TABLE hit_fragment_int (hit_id INTEGER, fragment_definition_id INTEGER, value INTEGER);
CREATE TABLE hit_fragment_float (hit_id INTEGER, fragment_definition_id INTEGER, value REAL);
CREATE TABLE hit_fragment_date (hit_id INTEGER, fragment_definition_id INTEGER, unix_timestamp_ms INTEGER);
"""

BASE_MS = 1_600_000_000_000       # 2020-09-13, al millisecondo (la precisione del riferimento)
# percorso del riferimento nel formato "IMMAGINE - Partition 3 (...) Etichetta\\...\\file": il prefisso viene tolto
PREFISSO = "IMG - Partition 3 (NTFS) Disco\\Windows\\"


def crea_riferimento_ricco(percorso: Path):
    """Un mfdb con più tipi e campi di ogni genere, pensato per i rami del confronto campo per campo."""
    con = sqlite3.connect(percorso)
    con.executescript(SCHEMA)
    con.executescript("""
        INSERT INTO artifact_group VALUES (1, 'Operating System');
        INSERT INTO artifact_version VALUES
            (1, 'Campi Vari'), (2, 'Solo Carving'), (3, 'Difettoso'), (4, 'Pari'), (5, 'Assente Da Noi');
        INSERT INTO artifact_version_group VALUES (1, 1), (2, 1), (4, 1), (5, 1);
        INSERT INTO fragment_definition VALUES
            (101, 1, 'Chiave', 'String'), (102, 1, 'Testo', 'String'), (103, 1, 'Numero', 'Integer'),
            (104, 1, 'Reale', 'Float'), (105, 1, 'Quando', 'DateTime'), (106, 1, 'Allegato', 'Attachment'),
            (107, 1, 'SoloRif', 'String'), (108, 1, 'Comune', 'String'),
            (201, 2, 'Nome', 'String'), (401, 4, 'Nome', 'String'), (501, 5, 'Nome', 'String');
    """)
    # sette sorgenti reali (una per hit di parsing di 'Campi Vari'); la 999 non esiste in source_path (percorso nullo)
    con.executemany("INSERT INTO source_path VALUES (?, ?)",
                    [(i, f"{PREFISSO}c{i}.dat") for i in range(1, 8)])

    hit, loc = [], []
    fstr, fint, ffloat, fdate = [], [], [], []
    hloc = [0]

    def aggiungi(av, hit_id, hit_type, source_id, campi):
        hit.append((hit_id, av))
        hloc[0] += 1
        loc.append((hloc[0], hit_id, hit_type, source_id))
        for defn, genere, valore in campi:
            {"s": fstr, "i": fint, "f": ffloat, "d": fdate}[genere].append((hit_id, defn, valore))

    # ---- 'Campi Vari': sette hit di parsing (hit_type 0) + un hit di carving (hit_type 1)
    #      C = Chiave, T = Testo, N = Numero, R = Reale, Q = Quando(ms), A = Allegato, SR = SoloRif, CM = Comune
    aggiungi(1, 1, 0, 1, [(101, "s", "k1"), (102, "s", "alfa"), (103, "i", 10), (104, "f", 1.5),
                          (105, "d", BASE_MS), (106, "s", "allegato-rif"), (107, "s", "solo-di-qua"), (108, "s", "uguale")])
    aggiungi(1, 2, 0, 2, [(101, "s", "k2"), (102, "s", "Beta"), (103, "i", 20),
                          (105, "d", BASE_MS + 2000), (108, "s", "uguale")])
    aggiungi(1, 3, 0, 3, [(101, "s", "k3"), (102, "s", "gamma"), (103, "i", "abc"), (104, "f", "xx"),
                          (105, "d", BASE_MS + 5000), (108, "s", "uguale")])
    aggiungi(1, 4, 0, 4, [(101, "s", "k4"), (102, "s", "solo-rif"), (108, "s", "uguale")])       # chiave solo nel riferimento
    aggiungi(1, 5, 0, 5, [(101, "s", "kdup"), (102, "s", "dup-a-1"), (108, "s", "uguale")])
    aggiungi(1, 6, 0, 6, [(101, "s", "kdup"), (102, "s", "dup-a-2"), (108, "s", "uguale")])       # chiave ripetuta
    # hit 7: nessuna 'Chiave' (chiave vuota); ha una data, che di là è in ora locale senza fuso -> confronto "diverso"
    aggiungi(1, 7, 0, 7, [(102, "s", "senza-chiave-rif"), (105, "d", BASE_MS + 7000), (108, "s", "uguale")])
    aggiungi(1, 8, 1, 999, [(101, "s", "kcarv"), (102, "s", "da-carving")])                        # carving + percorso nullo

    # ---- 'Solo Carving': solo hit di carving, nessun parsing (abbinati_tipo trova rif vuoto)
    aggiungi(2, 20, 1, 1, [(201, "s", "solo-carv-1")])
    aggiungi(2, 21, 1, 2, [(201, "s", "solo-carv-2")])
    # ---- 'Difettoso': ha hit ma nessuna fragment_definition (abbinati_tipo solleva, la tabella continua)
    aggiungi(3, 30, 0, 1, [])
    # ---- 'Pari': due parsing + un carving; il nostro vivo eguaglia il parsing (esito "parsing uguale" + carving)
    aggiungi(4, 40, 0, 1, [(401, "s", "pari-1")])
    aggiungi(4, 41, 0, 2, [(401, "s", "pari-2")])
    aggiungi(4, 42, 1, 3, [(401, "s", "pari-carv")])
    # ---- 'Assente Da Noi': tipo del riferimento che il nostro caso non definisce
    aggiungi(5, 50, 0, 1, [(501, "s", "x")])

    con.executemany("INSERT INTO scan_artifact_hit VALUES (?, ?)", hit)
    con.executemany("INSERT INTO hit_location VALUES (?, ?, ?, ?)", loc)
    con.executemany("INSERT INTO hit_fragment_string VALUES (?, ?, ?)", fstr)
    con.executemany("INSERT INTO hit_fragment_int VALUES (?, ?, ?)", fint)
    con.executemany("INSERT INTO hit_fragment_float VALUES (?, ?, ?)", ffloat)
    con.executemany("INSERT INTO hit_fragment_date VALUES (?, ?, ?)", fdate)
    con.commit()
    con.close()


def crea_caso_ricco(cartella: Path):
    """Il caso nostro che corrisponde a crea_riferimento_ricco (stessi tipi, campi e chiavi scelti apposta)."""
    caso = casodb.apri(cartella, crea=True)
    campi_vari = caso.definisci_tipo("Campi Vari", "Operating System", [
        Campo("Chiave", "testo"), Campo("Testo", "testo"), Campo("Numero", "intero"),
        Campo("Reale", "reale"), Campo("Quando", "data"), Campo("Allegato", "testo"),
        Campo("SoloNostro", "testo"), Campo("Comune", "testo")], parser="p")
    pari = caso.definisci_tipo("Pari", "Operating System", [Campo("Nome", "testo")], parser="p")
    carv = caso.definisci_tipo("Solo Carving", "Operating System", [Campo("Nome", "testo")], parser="p")
    diff = caso.definisci_tipo("Difettoso", "Operating System", [Campo("Nome", "testo")], parser="p")

    def sorg(nome):
        return caso.db.execute("INSERT INTO sorgente (tipo, percorso, nome) VALUES ('file', ?, ?)",
                               (f"Windows/{nome}", nome)).lastrowid

    with caso.inizia_esecuzione(fase="parser", parser="p", ambito="P3") as es:
        q = tempo.da_epoch_ms
        # k1: tutto uguale al riferimento (testo, intero, reale, data al ms, allegato, comune)
        es.hit(campi_vari, {"Chiave": "k1", "Testo": "alfa", "Numero": 10, "Reale": 1.5, "Quando": q(BASE_MS),
                            "Allegato": "allegato-nostro", "SoloNostro": "solo-di-la", "Comune": "uguale"}, sorg("c1.dat"))
        # k2: testo solo maiuscole diverse, intero diverso, data uguale solo al secondo (ms diversi)
        es.hit(campi_vari, {"Chiave": "k2", "Testo": "beta", "Numero": 25, "Quando": q(BASE_MS + 2500),
                            "Comune": "uguale"}, sorg("c2.dat"))
        # k3: testo diverso; intero e reale del riferimento non numerici -> confronto "diverso"; data di un altro secondo
        es.hit(campi_vari, {"Chiave": "k3", "Testo": "delta", "Numero": 10, "Reale": 2.0, "Quando": q(BASE_MS + 9000),
                            "Comune": "uguale"}, sorg("c3.dat"))
        es.hit(campi_vari, {"Chiave": "k5", "Testo": "solo-nostro", "Comune": "uguale"}, sorg("c4.dat"))  # chiave solo di là
        es.hit(campi_vari, {"Chiave": "kdup", "Testo": "dup-n-1", "Comune": "uguale"}, sorg("c5.dat"))
        es.hit(campi_vari, {"Chiave": "kdup", "Testo": "dup-n-2", "Comune": "uguale"}, sorg("c5.dat"))  # chiave ripetuta
        # nessuna 'Chiave'; la data è in ora locale, fuso ignoto (us None): confronto "diverso" con la data del riferimento
        es.hit(campi_vari, {"Testo": "senza-chiave-nostro", "Quando": tempo.locale_senza_fuso("2020-09-13 10:00:00"),
                            "Comune": "uguale"}, sorg("c6.dat"))
        # 'Pari': due hit del volume vivo, pari al parsing del riferimento (2)
        es.hit(pari, {"Nome": "pari-1"}, sorg("p1.dat"))
        es.hit(pari, {"Nome": "pari-2"}, sorg("p2.dat"))
        # 'Solo Carving' e 'Difettoso': qualche hit nostro, così la riga è "presente" e scatta l'abbinamento
        es.hit(carv, {"Nome": "nostro-carv"}, sorg("sc.dat"))
        es.hit(diff, {"Nome": "nostro-diff"}, sorg("df.dat"))
    caso.chiudi()


def _scenario(d: str):
    """Prepara in `d` un caso nostro ricco e il relativo mfdb; restituisce (cartella_caso, percorso_mfdb)."""
    base = Path(d)
    mfdb = base / "Case.mfdb"
    crea_riferimento_ricco(mfdb)
    cartella = base / "caso"
    crea_caso_ricco(cartella)
    return cartella, mfdb


def _collauda(cartella, mfdb, *extra):
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(cartella), "--riferimento", str(mfdb), *extra],
                          capture_output=True, text=True, timeout=300)


class ProvaConfrontoCampi(unittest.TestCase):
    def test_tipo_campo_per_campo(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            # --chiave "Chiave": abbinamento per il campo Chiave (controllato apposta), confronto di ogni genere di campo
            r = _collauda(cartella, mfdb, "--tipo", "Campi Vari", "--chiave", "Chiave")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("## Confronto campo per campo: Campi Vari", r.stdout)
            sez = r.stdout.split("## Confronto campo per campo: Campi Vari", 1)[1]
            righe = {l.split("|")[1].strip(): [c.strip() for c in l.split("|")[2:-1]] for l in sez.splitlines()
                     if l.startswith("| ") and l.count("|") >= 10}
            # Campo | Definito in | Uguali | Secondo | Maiuscole | Diversi | Allegato | Solo rif | Solo nostro | Esempio
            self.assertEqual(righe["Testo"][1], "1")       # uguali: alfa=alfa (k1)
            self.assertEqual(righe["Testo"][3], "1")       # maiuscole: Beta/beta (k2)
            self.assertGreaterEqual(int(righe["Testo"][4]), 1)   # diversi: gamma/delta (k3), senza-chiave...
            self.assertEqual(righe["Quando"][0], "entrambi")
            self.assertEqual(righe["Quando"][2], "1")      # uguale al secondo (k2)
            self.assertEqual(righe["Numero"][1], "1")      # intero uguale (k1)
            self.assertGreaterEqual(int(righe["Numero"][4]), 1)  # intero diverso (k2 e k3, k3 non numerico nel rif)
            self.assertEqual(righe["Reale"][1], "1")       # reale uguale (k1)
            self.assertEqual(righe["Allegato"][5], "1")    # allegato: non confrontato (k1)
            self.assertEqual(righe["SoloRif"][0], "solo riferimento")
            self.assertGreaterEqual(int(righe["SoloRif"][6]), 1)      # valore solo nel riferimento
            self.assertEqual(righe["SoloNostro"][0], "solo nostro")
            self.assertGreaterEqual(int(righe["SoloNostro"][7]), 1)   # valore solo nostro
            # intestazione del confronto: chiavi ripetute e chiavi solo di qua / solo di là
            intest = sez.split("Abbinati", 1)[1].splitlines()
            dati = [l for l in intest if l.startswith("| ") and l.count("|") >= 5][1]  # prima riga di dati
            celle = [c.strip() for c in dati.split("|")[1:-1]]
            # Abbinati | Solo nel riferimento | Solo nostri | Chiavi ripetute nel riferimento | Chiavi ripetute da noi
            self.assertEqual(celle[1], "1")       # k4 solo nel riferimento
            self.assertEqual(celle[2], "1")       # k5 solo nostro
            self.assertEqual(celle[3], "1")       # kdup ripetuta nel riferimento
            self.assertEqual(celle[4], "1")       # kdup ripetuta da noi
            self.assertIn("Solo nel riferimento (", sez)
            self.assertIn("Solo nostri (", sez)

    def test_complessiva_rami(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            r = _collauda(cartella, mfdb)        # default: tabella complessiva con abbinamento + conteggi
            self.assertEqual(r.returncode, 0, r.stderr)
            compl = r.stdout.split("## Conteggi per tipo")[0]
            # colonne del valore: Gruppo(0) vivo(1) copie(2) recuperati(3) parsing(4) carving(5) Abbinati(6) Nota(7)
            righe = {l.split("|")[1].strip(): [c.strip() for c in l.split("|")[2:-1]] for l in compl.splitlines()
                     if l.startswith("| ") and l.count("|") >= 9}
            self.assertIn("parsing uguale", righe["Pari"][7])          # vivo 2 == parsing 2
            self.assertIn("carving del riferimento 1", righe["Pari"][7])
            self.assertIn("abbinati 0/2", righe["Pari"][7])            # abbinati < min(parsing, vivo)
            self.assertIn("abbinati", righe["Campi Vari"][7])          # abbinati < parsing, con chiave automatica
            self.assertIn("carving del riferimento 2", righe["Solo Carving"][7])   # nel riferimento solo carving
            self.assertEqual(righe["Difettoso"][6], "?")               # abbinamento fallito: non ferma la tabella
            conteggi = r.stdout.split("## Conteggi per tipo")[1]
            self.assertIn("parsing uguale", conteggi)                  # 'Pari' nei conteggi (+ carving non replicato)


class ProvaOpzioni(unittest.TestCase):
    def test_tutti_e_chiave_sorgente(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            # --tutti: elenca anche i tipi del riferimento che non abbiamo ('Assente Da Noi' -> "non replicato")
            # --tipo con la chiave predefinita (@sorgente): abbinamento per percorso del file di origine
            r = _collauda(cartella, mfdb, "--tutti", "--tipo", "Campi Vari")
            self.assertEqual(r.returncode, 0, r.stderr)
            conteggi = r.stdout.split("## Conteggi per tipo")[1]
            self.assertIn("Assente Da Noi", conteggi)
            self.assertIn("non replicato", conteggi)
            self.assertIn("Chiave di abbinamento: `@sorgente`", r.stdout)

    def test_anche_carving_senza_tabella(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            # --senza-tabella omette la complessiva; --anche-carving include gli hit di carving (percorso nullo compreso)
            r = _collauda(cartella, mfdb, "--senza-tabella", "--anche-carving", "--tipo", "Campi Vari")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("## Tabella complessiva", r.stdout)
            self.assertIn("parsing e carving", r.stdout)

    def test_senza_abbinamento(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            r = _collauda(cartella, mfdb, "--senza-abbinamento")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("## Tabella complessiva", r.stdout)

    def test_uscita_su_file(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            fuori = Path(d) / "relazione.md"
            r = _collauda(cartella, mfdb, "--uscita", str(fuori))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("scritto", r.stderr)
            self.assertTrue(fuori.is_file())
            self.assertIn("# Collaudo contro lo strumento di riferimento", fuori.read_text(encoding="utf-8"))


class ProvaErrori(unittest.TestCase):
    def test_riferimento_mancante(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            crea_caso_ricco(cartella)
            r = _collauda(cartella, Path(d) / "non-esiste.mfdb")
            self.assertEqual(r.returncode, 1)
            self.assertIn("non trovato", r.stderr)

    def test_mfdb_non_valido(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            crea_caso_ricco(cartella)
            finto = Path(d) / "finto.mfdb"
            con = sqlite3.connect(finto)          # un SQLite senza le tabelle del riferimento
            con.execute("CREATE TABLE altro (x)")
            con.commit()
            con.close()
            r = _collauda(cartella, finto)
            self.assertEqual(r.returncode, 1)
            self.assertIn("non sembra un Case.mfdb", r.stderr)

    def test_tipo_assente_nel_riferimento(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            r = _collauda(cartella, mfdb, "--tipo", "Mai Visto")
            self.assertEqual(r.returncode, 1)
            self.assertIn("non ha il tipo", r.stderr)

    def test_tipo_assente_da_noi(self):
        with tempfile.TemporaryDirectory() as d:
            cartella, mfdb = _scenario(d)
            r = _collauda(cartella, mfdb, "--tipo", "Assente Da Noi")   # c'è nel riferimento, non nel nostro caso
            self.assertEqual(r.returncode, 1)
            self.assertIn("non ha il tipo", r.stderr)

    def test_caso_assente(self):
        with tempfile.TemporaryDirectory() as d:
            mfdb = Path(d) / "Case.mfdb"
            crea_riferimento_ricco(mfdb)
            r = _collauda(Path(d) / "caso-che-non-esiste", mfdb)
            self.assertEqual(r.returncode, 1)
            self.assertIn("nessun caso", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
