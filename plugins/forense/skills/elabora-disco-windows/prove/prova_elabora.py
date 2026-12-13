# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di elabora.py (l'orchestratore) con un caso sintetico e processi figli finti (nessun dato reale, nessun TSK).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_elabora.py

`subprocess.run` è sostituito da un finto che simula crea-caso, enumera, estrai-sistema, copie-shadow, deduplica, indice
e i parser (questi ultimi scrivono davvero una riga in `esecuzione`, come farebbe parser_comune.avvia); il registro dei
parser è sostituito da voci con script finti. Controlla: creazione e rilancio del caso, --elenca, --solo, --salta,
--parser, --rifai, parser disattivato, senza ingresso, script assente, parser in flusso (passate, ripresa, fallimento),
ritardo di 124 (tempo massimo, stato 'interrotta'), fuso ricavato da registro-sistema, parser rilanciato perché lo script
è cambiato o perché un suo file d'ingresso è stato estratto dopo, copie shadow (ambiti P1-VSS1), deduplica e indice.
"""
import contextlib
import io
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb           # noqa: E402
import parser_comune    # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "elabora.py"
JSON_OK = {"stato": "riuscita", "n_hit": 3, "n_errori": 1}


class Finto:
    """Sostituto di subprocess.run: registra le chiamate e risponde per nome dello script."""

    def __init__(self):
        self.chiamate = []          # (nome dello script, argomenti)
        self.risposte = {}          # nome -> lista di risposte consumate in ordine (l'ultima resta)
        self.rimasti = {}

    def prepara(self, nome, *risposte):
        self.risposte[nome] = list(risposte)

    def __call__(self, comando, capture_output=True, text=True, timeout=None):
        con_uv = comando[0] == "uv"
        script = Path(comando[3] if con_uv else comando[1])
        argv = list(comando[4:] if con_uv else comando[2:])
        nome = script.stem
        self.chiamate.append((nome, argv))
        lista = self.risposte.get(nome)
        if lista:
            r = lista.pop(0) if len(lista) > 1 else lista[0]
        else:
            r = self.predefinita(nome, argv, comando)
        if callable(r):
            r = r(nome, argv, comando)
        if isinstance(r, BaseException):
            raise r
        codice, uscita, errore = r
        return subprocess.CompletedProcess(comando, codice, uscita, errore)

    def predefinita(self, nome, argv, comando):
        caso = argomento(argv, "--caso")
        if nome == "crea-caso":
            costruisci_caso(Path(caso), enumerata=0)
            return 0, json.dumps({"ok": True}), ""
        if nome == "enumera":
            c = casodb.apri(caso)
            c.db.execute("UPDATE partizione SET enumerata = 1")
            c.chiudi()
            return 0, "avvio\n" + json.dumps({"voci_inserite": 7, "n_errori": 0}), ""
        if nome == "estrai-sistema":
            return 0, json.dumps({"estratti": 4, "totale_estratti": 4, "completo": True, "n_errori": 0, "rifiutati": 1}), ""
        if nome in ("copie-shadow", "istantanee-apfs"):
            return 0, json.dumps({"completo": True, "totale_estratti_copie": 2, "copie": [
                {"enumerazione": "eseguita", "estrazione": {"estratti": 2, "uguali": 1, "falliti": 0, "rifiutati": 0}}]}), ""
        if nome == "deduplica":
            return 0, json.dumps({"gruppi_di_identici": 2, "secondari_marcati": 3}), ""
        if nome == "indice":
            return 0, json.dumps({"hit": {"hit_aggiunti": 5}, "percorsi": {"percorsi_aggiunti": 6}}), ""
        return self.parser_riuscito(nome, argv, comando)

    def parser_riuscito(self, nome, argv, comando, fuso=None):
        """Un parser vero registra la propria esecuzione nel caso: lo si imita."""
        caso = casodb.apri(argomento(argv, "--caso"))
        ambito = argomento(argv, "--ambito") or Path(argomento(argv, "--ingresso")).name
        es = caso.inizia_esecuzione(fase="parser", parser=nome, ambito=ambito, comando=" ".join(map(str, comando)))
        es.chiudi()
        if fuso:
            caso.imposta("fuso_windows", fuso)
        caso.chiudi()
        return 0, json.dumps(JSON_OK), ""


def argomento(argv, nome):
    return argv[argv.index(nome) + 1] if nome in argv else None


def costruisci_caso(cartella, enumerata=1, copie=()):
    """Un caso con una partizione NTFS P1 (principale) e le copie shadow indicate."""
    caso = casodb.apri(cartella, crea=True)
    img = caso.aggiungi_sorgente("immagine", "disco-prova.raw")
    pid = caso.aggiungi_sorgente("partizione", None, padre_id=img)
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, enumerata) "
                    "VALUES (?, 'P1', 2048, 1000, 'NTFS', ?)", (pid, enumerata))
    pp = caso.db.execute("SELECT partizione_id FROM partizione").fetchone()[0]
    for n in copie:
        caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero) VALUES (?, ?)", (pp, n))
    caso.imposta("partizione_principale", "P1")
    caso.imposta("immagine", "disco-prova.raw")
    caso.chiudi()


def voce(cartella_script, nome, ingresso=("Windows/Prefetch/*.pf",), crea=True, **extra):
    f = cartella_script / f"{nome}.py"
    if crea:
        f.write_text(f"# parser finto {nome}\n", encoding="utf-8")
    d = {"nome": nome, "script": f"scripts/{nome}.py", "ingresso": list(ingresso), "tipi": [], "attivo": True,
         "dopo": [], "ausiliari": [], "flusso": False, "richiede_fuso": False, "percorso_script": str(f)}
    d.update(extra)
    return d


class ProvaElabora(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.caso = self.base / "caso"
        self.scr = self.base / "scripts"
        self.scr.mkdir()
        self.finto = Finto()
        self.registro = []

    def tearDown(self):
        self._d.cleanup()

    def esegui(self, *argv):
        """Lancia elabora.py come __main__ con i finti; restituisce (codice, esiti, stdout, stderr)."""
        orig = (sys.argv, subprocess.run, parser_comune.registri_del_plugin)
        sys.argv = ["elabora.py", "--caso", str(self.caso), "--json", *argv]
        subprocess.run = self.finto
        parser_comune.registri_del_plugin = lambda _radice: [dict(v) for v in self.registro]
        out, err, codice = io.StringIO(), io.StringIO(), 0
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    runpy.run_path(str(SCRIPT), run_name="__main__")
                except SystemExit as e:
                    codice = e.code if isinstance(e.code, int) else 1
        finally:
            sys.argv, subprocess.run, parser_comune.registri_del_plugin = orig
        esiti = []
        for riga in reversed(out.getvalue().splitlines()):
            if riga.startswith('{"durata_s"'):
                esiti = json.loads(riga)["esiti"]
                break
        return codice, esiti, out.getvalue(), err.getvalue()

    def trova(self, esiti, fase, nome=None):
        r = [e for e in esiti if e["fase"] == fase and (nome is None or e["nome"] == nome)]
        self.assertTrue(r, f"nessun esito {fase}/{nome} in {esiti}")
        return r[0]

    def sql(self, istruzione, *p):
        c = casodb.apri(self.caso)
        try:
            return c.db.execute(istruzione, p).fetchall()
        finally:
            c.chiudi()

    def scrivi(self, istruzione, *p):
        c = casodb.apri(self.caso)
        try:
            c.db.execute(istruzione, p)
        finally:
            c.chiudi()

    def estratti(self, *relativi, ambito="P1"):
        for rel in relativi:
            p = self.caso / "estratti" / ambito / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"dato inventato")

    # ------------------------------------------------------------------ caso

    def test_argomenti_e_caso_assente(self):
        codice, _e, _o, err = self.esegui("--solo", "inesistente")
        self.assertEqual(codice, 2)
        self.assertIn("fase sconosciuta", err)
        # senza caso e senza immagine: fallita, il giro si ferma
        codice, esiti, _o, _e = self.esegui()
        self.assertEqual(codice, 1)
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "fallita")
        # saltando crea-caso, senza caso: messaggio dedicato
        codice, esiti, _o, _e = self.esegui("--solo", "enumera")
        self.assertIn("lanciare con --immagine", self.trova(esiti, "crea-caso")["dettaglio"])
        # --elenca senza caso: bloccata, o da fare se c'è l'immagine
        _c, esiti, _o, _e = self.esegui("--elenca")
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "BLOCCATA")
        _c, esiti, _o, _e = self.esegui("--elenca", "--immagine", "disco-prova.raw")
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "da fare")
        self.assertFalse((self.caso / "caso.db").exists())

    def test_crea_caso_eseguita_e_fallita(self):
        _c, esiti, _o, _e = self.esegui("--immagine", "disco-prova.raw", "--nome", "Caso PC-PROVA", "--fuso", "Europe/Rome",
                                        "--solo", "crea-caso")
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "eseguita")
        argv = self.finto.chiamate[0][1]
        self.assertEqual(argomento(argv, "--nome"), "Caso PC-PROVA")
        self.assertEqual(argomento(argv, "--fuso"), "Europe/Rome")
        # caso esistente senza --fuso: già fatta; con --elenca e --fuso: da fare
        _c, esiti, _o, _e = self.esegui("--solo", "crea-caso")
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "già fatta")
        _c, esiti, _o, _e = self.esegui("--solo", "crea-caso", "--elenca", "--fuso", "Europe/Rome")
        self.assertEqual(self.trova(esiti, "crea-caso")["esito"], "da fare")
        # crea-caso che fallisce: il caso non c'è, errore dall'ultima riga di stderr
        (self.caso / "caso.db").unlink()
        self.finto.prepara("crea-caso", (1, "", "riga uno\nimmagine illeggibile"))
        codice, esiti, _o, _e = self.esegui("--immagine", "disco-prova.raw", "--solo", "crea-caso")
        e = self.trova(esiti, "crea-caso")
        self.assertEqual((codice, e["esito"], e["dettaglio"]), (1, "fallita", "immagine illeggibile"))
        # comando assente (127)
        self.finto.prepara("crea-caso", FileNotFoundError("uv"))
        _c, esiti, _o, _e = self.esegui("--immagine", "disco-prova.raw", "--solo", "crea-caso")
        self.assertIn("comando assente", self.trova(esiti, "crea-caso")["dettaglio"])

    def test_lancia_timeout_e_log(self):
        costruisci_caso(self.caso, enumerata=0)
        # il tempo massimo con uscita in byte, in testo o assente; le uscite finiscono nel log
        for parziale in (b"parziale", "parziale", None):
            self.finto.prepara("enumera", subprocess.TimeoutExpired("enumera", 1, output=parziale))
            _c, esiti, _o, _e = self.esegui("--solo", "enumera")
            e = self.trova(esiti, "enumera")
            self.assertEqual(e["esito"], "fallita")
            self.assertIn("interrotto dopo", e["dettaglio"])
        self.assertIn("uscita 124", (self.caso / "log" / "enumera-P1.log").read_text(encoding="utf-8"))
        self.assertTrue((self.caso / "log" / "elabora.log").is_file())

    # ------------------------------------------------------------------ fasi di base

    def test_enumera(self):
        costruisci_caso(self.caso, enumerata=0)
        _c, esiti, _o, _e = self.esegui("--solo", "enumera", "--elenca")
        self.assertEqual(self.trova(esiti, "enumera")["esito"], "da fare")
        self.assertEqual(self.finto.chiamate, [])
        _c, esiti, _o, _e = self.esegui("--solo", "enumera", "--bodyfile", "corpo.txt")
        e = self.trova(esiti, "enumera")
        self.assertEqual((e["esito"], e["dettaglio"]), ("eseguita", "7 voci"))
        self.assertEqual(argomento(self.finto.chiamate[0][1], "--bodyfile"), "corpo.txt")
        _c, esiti, _o, _e = self.esegui("--solo", "enumera")
        self.assertEqual(self.trova(esiti, "enumera")["esito"], "già fatta")
        self.assertEqual(len(self.finto.chiamate), 1)
        # enumera fallita
        self.scrivi("UPDATE partizione SET enumerata = 0")
        self.finto.prepara("enumera", (1, "", "tsk guasto"))
        codice, esiti, _o, _e = self.esegui("--solo", "enumera")
        e = self.trova(esiti, "enumera")
        self.assertEqual((codice, e["esito"], e["dettaglio"]), (1, "fallita", "tsk guasto"))

    def test_estrai_sistema(self):
        costruisci_caso(self.caso, enumerata=0)
        # partizione non enumerata
        _c, esiti, _o, _e = self.esegui("--solo", "estrai-sistema")
        self.assertEqual(self.trova(esiti, "estrai-sistema")["esito"], "fallita")
        _c, esiti, _o, _e = self.esegui("--solo", "estrai-sistema", "--elenca")
        self.assertEqual(self.trova(esiti, "estrai-sistema")["esito"], "BLOCCATA")
        self.scrivi("UPDATE partizione SET enumerata = 1")
        _c, esiti, _o, _e = self.esegui("--solo", "estrai-sistema", "--elenca")
        self.assertIn("da fare", self.trova(esiti, "estrai-sistema")["esito"])
        _c, esiti, _o, _e = self.esegui("--solo", "estrai-sistema")
        e = self.trova(esiti, "estrai-sistema")
        self.assertEqual(e["esito"], "eseguita")
        self.assertIn("4 estratti ora", e["dettaglio"])
        for risposta, atteso in (
                ((0, json.dumps({"estratti": 0, "completo": True}), ""), "già fatta"),
                ((0, json.dumps({"estratti": 2, "completo": False}), ""), "incompleta"),
                ((1, "", "disco pieno"), "fallita")):
            self.finto.prepara("estrai-sistema", risposta)
            _c, esiti, _o, _e = self.esegui("--solo", "estrai-sistema")
            self.assertEqual(self.trova(esiti, "estrai-sistema")["esito"], atteso)

    def test_copie_shadow(self):
        costruisci_caso(self.caso, copie=())
        _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow")
        self.assertEqual(self.trova(esiti, "copie-shadow")["esito"], "senza ingresso")
        costruisci_caso(self.base / "caso2", copie=(1, 2, 3))
        self.caso = self.base / "caso2"
        # una copia già elaborata (estrai-vss) e --elenca
        c = casodb.apri(self.caso)
        c.inizia_esecuzione(fase="estrai-vss", ambito="P1-VSS1").chiudi()
        c.chiudi()
        _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow", "--elenca")
        e = self.trova(esiti, "copie-shadow")
        self.assertEqual(e["esito"], "da fare")
        self.assertIn("3 copie (1 già elaborate", e["dettaglio"])
        # lancio vero: solo le copie 1 e 3, tempo massimo e --rifai copie-shadow
        _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow", "--copia-shadow", "1", "--copia-shadow", "3",
                                        "--minuti-copie", "5", "--rifai", "copie-shadow")
        e = self.trova(esiti, "copie-shadow")
        self.assertEqual(e["esito"], "eseguita")
        argv = self.finto.chiamate[-1][1]
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "--copia"], ["1", "3"])
        self.assertIn("--ricomincia", argv)
        self.assertEqual(argomento(argv, "--minuti"), "5.0")
        # esiti: fallita, incompleta, già fatta
        gia = {"completo": True, "copie": [{"enumerazione": "già fatta", "estrazione": {"estratti": 0}}]}
        for risposta, atteso in (((1, "", "vshadow assente"), "fallita"),
                                 ((0, json.dumps({"completo": False, "copie": []}), ""), "incompleta"),
                                 ((0, json.dumps(gia), ""), "già fatta")):
            self.finto.prepara("copie-shadow", risposta)
            _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow")
            self.assertEqual(self.trova(esiti, "copie-shadow")["esito"], atteso)

    def test_istantanee_apfs(self):
        """Su un volume APFS le copie sono le istantanee: script, ambiti P1-SNAP<k> e messaggio dedicati."""
        costruisci_caso(self.caso, copie=())
        self.scrivi("UPDATE partizione SET file_system = 'APFS'")
        _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow")
        self.assertEqual(self.trova(esiti, "copie-shadow")["dettaglio"], "nessuna istantanea APFS rilevata")
        self.scrivi("INSERT INTO copia_shadow(partizione_id, numero, identificativo) SELECT partizione_id, 1, 'apfs-xid:5' FROM partizione")
        self.scrivi("INSERT INTO copia_shadow(partizione_id, numero, identificativo) SELECT partizione_id, 2, 'apfs-xid:9' FROM partizione")
        c = casodb.apri(self.caso)
        c.inizia_esecuzione(fase="estrai-vss", ambito="P1-SNAP1").chiudi()
        c.chiudi()
        _c, esiti, _o, _e = self.esegui("--solo", "copie-shadow", "--elenca")
        self.assertIn("2 copie (1 già elaborate", self.trova(esiti, "copie-shadow")["dettaglio"])
        self.esegui("--solo", "copie-shadow", "--copia-shadow", "2")
        nome, argv = self.finto.chiamate[-1]
        self.assertEqual(nome, "istantanee-apfs")
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "--copia"], ["2"])
        # i parser girano sulle cartelle P1-SNAP<k> (non P1-VSS<k>), con --copia-shadow k
        self.registro = [voce(self.scr, "zsh", ingresso=("Users/*/.zsh_history",))]
        self.estratti("Users/mario/.zsh_history", ambito="P1")
        self.estratti("Users/mario/.zsh_history", ambito="P1-SNAP1")
        self.estratti("Users/mario/.zsh_history", ambito="P1-VSS2")                 # non è una cartella di istantanea
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "zsh (P1-SNAP1)")["esito"], "eseguita")
        self.assertFalse([e for e in esiti if "VSS" in e["nome"] or "SNAP2" in e["nome"]])
        argv = [a for n, a in self.finto.chiamate if n == "zsh"][1]
        self.assertEqual((argomento(argv, "--copia-shadow"), argomento(argv, "--ambito")), ("1", "P1-SNAP1"))

    # ------------------------------------------------------------------ parser

    def prepara_parser(self):
        costruisci_caso(self.caso, copie=(1, 2))
        self.registro = [voce(self.scr, "prefetch")]
        self.estratti("Windows/Prefetch/A.pf")

    def test_parser_giro_completo_su_volume_e_copia_shadow(self):
        self.prepara_parser()
        self.estratti("Windows/Prefetch/B.pf", ambito="P1-VSS1")      # la copia 2 non ha la cartella: ambito ignorato
        self.registro.append(voce(self.scr, "altro", ingresso=("Windows/Altro/*.dat",)))     # senza file: in copia = senza ingresso
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["esito"], "eseguita")
        self.assertEqual(self.trova(esiti, "parser", "prefetch (P1-VSS1)")["esito"], "eseguita")
        self.assertEqual(self.trova(esiti, "parser", "altro")["esito"], "senza ingresso")
        self.assertIn("1 parser senza file diversi", self.trova(esiti, "parser", "(P1-VSS1)")["dettaglio"])
        argv = [a for n, a in self.finto.chiamate if n == "prefetch"][1]
        self.assertEqual(argomento(argv, "--copia-shadow"), "1")
        self.assertEqual(argomento(argv, "--ambito"), "P1-VSS1")
        # rilancio: già fatta; solo la copia 2 (non c'è la cartella): nessun ambito di copia
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["esito"], "già fatta")
        self.assertEqual(self.trova(esiti, "parser", "prefetch (P1-VSS1)")["esito"], "già fatta")
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--copia-shadow", "2")
        self.assertFalse([e for e in esiti if "VSS" in e["nome"]])

    def test_parser_riparte_se_script_cambiato_o_file_nuovi_o_rifai(self):
        self.prepara_parser()
        self.esegui("--solo", "parser")
        self.assertEqual(len(self.finto.chiamate), 1)
        # (b) script cambiato
        (self.scr / "prefetch.py").write_text("# parser finto prefetch, versione 2\n", encoding="utf-8")
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--elenca")
        e = self.trova(esiti, "parser", "prefetch")
        self.assertEqual(e["esito"], "da fare")
        self.assertIn("script cambiato", e["dettaglio"])
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        e = self.trova(esiti, "parser", "prefetch")
        self.assertEqual((e["esito"], e["dettaglio"]), ("eseguita", "script cambiato"))
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["esito"], "già fatta")
        # (a) un file d'ingresso estratto dopo l'ultima esecuzione riuscita (con maiuscole diverse nel percorso)
        c = casodb.apri(self.caso)
        sid = c.aggiungi_sorgente("file", "Windows/Prefetch/A.PF", padre_id=c.partizione()["sorgente_id"], voce_mft="5-128-1")
        eid = c.inizia_esecuzione(fase="estrai-sistema", ambito="P1")
        eid.chiudi()
        c.registra_estratto(sid, self.caso / "estratti" / "P1" / "Windows" / "Prefetch" / "A.pf", "prefetch", 14, None, None, None,
                            esecuzione_id=eid.id)
        c.chiudi()
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--elenca")
        self.assertIn("nuovi file d'ingresso", self.trova(esiti, "parser", "prefetch")["dettaglio"])
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        e = self.trova(esiti, "parser", "prefetch")
        self.assertEqual((e["esito"], e["dettaglio"]), ("eseguita", "nuovi file d'ingresso"))
        # dopo il rilancio riuscito non riparte più
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["esito"], "già fatta")
        # --rifai con il nome, poi con 'parser' e 'tutto'
        for opzione in ("prefetch", "parser", "tutto"):
            _c, esiti, _o, _e = self.esegui("--solo", "parser", "--rifai", opzione, "--elenca")
            self.assertIn("richiesto con --rifai", self.trova(esiti, "parser", "prefetch")["dettaglio"])
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--rifai", "prefetch")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["dettaglio"], "richiesto con --rifai")
        # --rifai su un parser mai eseguito non ha motivo da citare
        self.scrivi("UPDATE esecuzione SET stato = 'sostituita' WHERE fase = 'parser'")
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--rifai", "prefetch", "--elenca")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["dettaglio"], "1 file d'ingresso")

    def test_parser_selezione_disattivato_assente_e_ordine(self):
        self.prepara_parser()
        self.registro += [voce(self.scr, "spento", attivo=False),
                          voce(self.scr, "mancante", crea=False),
                          voce(self.scr, "dopo-prefetch", dopo=["prefetch", "sconosciuto"])]
        self.estratti("Windows/Prefetch/C.pf", ambito="P1-VSS1")
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "spento")["esito"], "disattivato")
        self.assertIn("script assente", self.trova(esiti, "parser", "mancante")["dettaglio"])
        self.assertIn("script assente", self.trova(esiti, "parser", "mancante (P1-VSS1)")["dettaglio"])
        ordine = [n for n, _a in self.finto.chiamate]
        self.assertLess(ordine.index("prefetch"), ordine.index("dopo-prefetch"))
        # --parser: solo quello; un parser disattivato richiesto per nome gira; nelle copie shadow non si ripete il "disattivato"
        self.finto.chiamate.clear()
        self.esegui("--solo", "parser", "--parser", "spento")
        self.assertEqual([n for n, _a in self.finto.chiamate], ["spento", "spento"])
        # parser sconosciuto: errore chiaro
        codice, _e, _o, err = self.esegui("--solo", "parser", "--parser", "nonesiste")
        self.assertEqual(codice, 1)
        self.assertIn("parser sconosciuti", err)

    def test_parser_dipendenza_circolare_e_senza_cartella(self):
        costruisci_caso(self.caso)
        self.registro = [voce(self.scr, "a", dopo=["b"]), voce(self.scr, "b", dopo=["a"])]
        codice, _e, _o, err = self.esegui("--solo", "parser")
        self.assertEqual(codice, 1)
        self.assertIn("dipendenza circolare", err)
        # nessuna cartella estratti/P1: senza ingresso
        self.registro = [voce(self.scr, "prefetch")]
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["esito"], "senza ingresso")

    def test_parser_fallito_e_tempo_massimo(self):
        self.prepara_parser()
        self.finto.prepara("prefetch", (1, "", "x\nfile corrotto"))
        codice, esiti, _o, _e = self.esegui("--solo", "parser")
        e = self.trova(esiti, "parser", "prefetch")
        self.assertEqual((codice, e["esito"], e["dettaglio"]), (1, "fallita", "file corrotto"))
        # codice 0 ma senza riepilogo JSON
        self.finto.prepara("prefetch", (0, "nessun json\n", ""))
        _c, esiti, _o, _e = self.esegui("--solo", "parser")
        self.assertEqual(self.trova(esiti, "parser", "prefetch")["dettaglio"], "uscita senza riepilogo JSON")

        # tempo massimo: l'esecuzione in_corso diventa 'interrotta'
        def lascia_in_corso(nome, argv, comando):
            c = casodb.apri(argomento(argv, "--caso"))
            c.inizia_esecuzione(fase="parser", parser=nome, ambito="P1", comando="prova")
            c.chiudi()
            return subprocess.TimeoutExpired(comando, 60, output=b"")
        self.finto.prepara("prefetch", lascia_in_corso)
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--minuti-parser", "1")
        self.assertIn("interrotto dopo", self.trova(esiti, "parser", "prefetch")["dettaglio"])
        stati = self.sql("SELECT stato, nota FROM esecuzione WHERE parser = 'prefetch' AND stato = 'interrotta'")
        self.assertEqual([tuple(r) for r in stati], [("interrotta", "tempo massimo superato")])

    def test_parser_fuso_da_registro_sistema(self):
        costruisci_caso(self.caso)
        self.estratti("Windows/System32/config/SYSTEM", "Windows/Prefetch/A.pf")
        self.registro = [voce(self.scr, "registro-sistema", ingresso=("Windows/System32/config/SYSTEM",)),
                         voce(self.scr, "datefuso", richiede_fuso=True, dopo=["registro-sistema"])]
        # registro-sistema ricava il fuso: viene aggiunto da solo e annotato
        self.finto.prepara("registro-sistema", lambda n, a, c: self.finto.parser_riuscito(n, a, c, fuso="W. Europe Standard Time"))
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "datefuso")
        self.assertEqual(self.trova(esiti, "fuso", "")["esito"], "dipendenza")
        fusi = [e for e in esiti if e["fase"] == "fuso"]
        self.assertEqual([e["esito"] for e in fusi], ["dipendenza", "ricavato"])
        self.assertEqual(self.trova(esiti, "parser", "datefuso")["esito"], "eseguita")
        # il fuso è noto adesso: nessuna dipendenza; cambiato il fuso il parser va rifatto
        self.scrivi("UPDATE caso SET valore = 'Europe/London' WHERE chiave = 'fuso_windows'")
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "datefuso", "--elenca")
        self.assertFalse([e for e in esiti if e["fase"] == "fuso"])
        # fuso non ricavato: 'ignoto'
        self.scrivi("DELETE FROM caso WHERE chiave = 'fuso_windows'")
        self.scrivi("UPDATE esecuzione SET stato = 'sostituita'")
        del self.finto.risposte["registro-sistema"]
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "datefuso")
        self.assertEqual([e["esito"] for e in esiti if e["fase"] == "fuso"], ["dipendenza", "ignoto"])

    # ------------------------------------------------------------------ parser in flusso

    def test_parser_in_flusso(self):
        costruisci_caso(self.caso, copie=(1,))
        self.estratti("Windows/Prefetch/A.pf", ambito="P1-VSS1")
        self.registro = [voce(self.scr, "documenti", ingresso=(), flusso=True),
                         voce(self.scr, "flusso-mancante", ingresso=(), flusso=True, crea=False)]

        def passata(completo, **extra):
            return (0, "log\n" + json.dumps({"stato": "riuscita", "completo": completo, "n_hit": 2, "n_errori": 1} | extra), "")
        # due passate: la seconda riprende; tutto va nel log
        self.finto.prepara("documenti", passata(False), passata(True))
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--ambito-flusso", "cache", "--flusso-opzione=--modello=Windows/Web/**")
        e = self.trova(esiti, "parser", "documenti")
        self.assertEqual((e["esito"], e["n_hit"], e["n_errori"]), ("eseguita", 4, 2))
        self.assertIn("2 passate", e["dettaglio"])
        chiamate = [a for n, a in self.finto.chiamate if n == "documenti"]
        self.assertEqual(len(chiamate), 2)
        self.assertNotIn("--riprendi", chiamate[0])
        self.assertIn("--riprendi", chiamate[1])
        self.assertIn("--con-cache", chiamate[0])
        self.assertIn("--modello=Windows/Web/**", chiamate[0])
        self.assertIn("script assente", self.trova(esiti, "parser", "flusso-mancante")["dettaglio"])
        # niente flusso sulle copie shadow: una sola chiamata per passata, nessun esito con VSS
        self.assertFalse([e for e in esiti if "VSS" in e["nome"] and e["nome"].startswith("documenti")])
        # già completo; --elenca; --rifai
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--ambito-flusso", "cache", "--flusso-opzione=--modello=Windows/Web/**")
        self.assertEqual(self.trova(esiti, "parser", "documenti")["esito"], "già fatta")
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--elenca")
        self.assertEqual(self.trova(esiti, "parser", "documenti")["esito"], "da fare")
        self.finto.chiamate.clear()
        self.finto.prepara("documenti", passata(True))
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--ambito-flusso", "cache", "--flusso-opzione=--modello=Windows/Web/**",
                                        "--rifai", "documenti")
        self.assertEqual(self.trova(esiti, "parser", "documenti")["esito"], "eseguita")
        # incompleta (limite di passate), poi ripresa da una passata interrotta con la stessa impronta
        self.scrivi("DELETE FROM caso WHERE chiave LIKE 'flusso-%'")
        self.finto.prepara("documenti", passata(False))
        codice, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "documenti", "--max-passate-flusso", "1")
        e = self.trova(esiti, "parser", "documenti")
        self.assertEqual((codice, e["esito"]), (1, "incompleta"))
        self.assertIn("rilanciare per continuare", e["dettaglio"])
        self.finto.chiamate.clear()
        self.finto.prepara("documenti", passata(True))
        self.esegui("--solo", "parser", "--parser", "documenti")
        self.assertIn("--riprendi", self.finto.chiamate[0][1])
        # passata fallita, e passata senza riepilogo
        self.scrivi("DELETE FROM caso WHERE chiave LIKE 'flusso-%'")
        self.finto.prepara("documenti", (1, "", "icat guasto"))
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "documenti")
        e = self.trova(esiti, "parser", "documenti")
        self.assertEqual((e["esito"], e["dettaglio"]), ("fallita", "icat guasto"))
        self.finto.prepara("documenti", (0, "niente", ""))
        _c, esiti, _o, _e = self.esegui("--solo", "parser", "--parser", "documenti")
        self.assertEqual(self.trova(esiti, "parser", "documenti")["dettaglio"], "uscita senza riepilogo JSON")

    # ------------------------------------------------------------------ deduplica e indice

    def aggiungi_hit(self, quanti=2):
        c = casodb.apri(self.caso)
        c.db.execute("INSERT INTO tipo_artefatto(nome, gruppo) VALUES ('Tipo di prova', 'Nostri')")
        ex = c.inizia_esecuzione(fase="parser", parser="prova", ambito="P1")
        ex.chiudi()
        for _ in range(quanti):
            c.db.execute("INSERT INTO hit(tipo_id, esecuzione_id) VALUES (1, ?)", (ex.id,))
        c.chiudi()

    def test_deduplica(self):
        costruisci_caso(self.caso)
        _c, esiti, _o, _e = self.esegui("--solo", "deduplica")
        self.assertEqual(self.trova(esiti, "deduplica")["esito"], "senza ingresso")
        self.aggiungi_hit()
        _c, esiti, _o, _e = self.esegui("--solo", "deduplica", "--elenca")
        self.assertEqual(self.trova(esiti, "deduplica")["esito"], "da fare")
        _c, esiti, _o, _e = self.esegui("--solo", "deduplica")
        e = self.trova(esiti, "deduplica")
        self.assertEqual(e["esito"], "eseguita")
        self.assertIn("2 gruppi di identici", e["dettaglio"])
        # aggiornata: già fatta, salvo --rifai deduplica (o tutto)
        self.scrivi("INSERT INTO caso(chiave, valore) VALUES ('dedup_stato', '2:2')")
        _c, esiti, _o, _e = self.esegui("--solo", "deduplica")
        self.assertEqual(self.trova(esiti, "deduplica")["esito"], "già fatta")
        self.finto.chiamate.clear()
        _c, esiti, _o, _e = self.esegui("--solo", "deduplica", "--rifai", "deduplica")
        self.assertEqual(self.trova(esiti, "deduplica")["esito"], "eseguita")
        self.finto.prepara("deduplica", (1, "", "db bloccato"))
        codice, esiti, _o, _e = self.esegui("--solo", "deduplica", "--rifai", "tutto")
        e = self.trova(esiti, "deduplica")
        self.assertEqual((codice, e["esito"], e["dettaglio"]), (1, "fallita", "db bloccato"))

    def test_indice(self):
        costruisci_caso(self.caso)
        _c, esiti, _o, _e = self.esegui("--solo", "indice")
        self.assertEqual(self.trova(esiti, "indice")["esito"], "senza ingresso")
        self.aggiungi_hit()
        _c, esiti, _o, _e = self.esegui("--solo", "indice", "--elenca")
        e = self.trova(esiti, "indice")
        self.assertEqual((e["esito"], e["dettaglio"]), ("da fare", "2 hit da aggiungere, 0 da togliere"))
        _c, esiti, _o, _e = self.esegui("--solo", "indice")
        e = self.trova(esiti, "indice")
        self.assertEqual((e["esito"], e["dettaglio"]), ("eseguita", "5 hit e 6 percorsi aggiunti"))
        self.assertNotIn("--ricostruisci", self.finto.chiamate[-1][1])
        # indice aggiornato: già fatta; con --rifai indice si ricostruisce
        self.scrivi("INSERT INTO ricerca_hit(hit_id) SELECT hit_id FROM hit")
        self.scrivi("INSERT INTO caso(chiave, valore) VALUES ('indice_n_sorgenti', '0')")
        _c, esiti, _o, _e = self.esegui("--solo", "indice")
        self.assertEqual(self.trova(esiti, "indice")["esito"], "già fatta")
        _c, esiti, _o, _e = self.esegui("--solo", "indice", "--rifai", "indice")
        self.assertEqual(self.trova(esiti, "indice")["esito"], "eseguita")
        self.assertIn("--ricostruisci", self.finto.chiamate[-1][1])
        # voci orfane nell'indice e indice fallito
        self.scrivi("INSERT INTO ricerca_hit(hit_id) VALUES (999)")
        self.finto.prepara("indice", (1, "", "fts guasto"))
        _c, esiti, _o, _e = self.esegui("--solo", "indice", "--elenca")
        self.assertIn("1 da togliere", self.trova(esiti, "indice")["dettaglio"])
        codice, esiti, _o, _e = self.esegui("--solo", "indice")
        self.assertEqual((codice, self.trova(esiti, "indice")["esito"]), (1, "fallita"))

    def test_giro_completo_con_json_e_tabella(self):
        costruisci_caso(self.caso, enumerata=0, copie=(1,))
        self.registro = [voce(self.scr, "prefetch")]
        self.estratti("Windows/Prefetch/A.pf")
        codice, esiti, out, _e = self.esegui()
        self.assertEqual([e["fase"] for e in esiti if e["esito"] != "dipendenza"][:3], ["crea-caso", "enumera", "estrai-sistema"])
        self.assertIn("| Fase | Nome | Esito |", out)
        self.assertIn("Tempo totale", out)
        self.assertEqual(codice, 0)
        self.assertIn("Nessuna fase fallita", out)
        # --salta
        self.finto.chiamate.clear()
        self.esegui("--salta", "copie-shadow", "--salta", "parser", "--salta", "deduplica", "--salta", "indice")
        self.assertNotIn("copie-shadow", [n for n, _a in self.finto.chiamate])


if __name__ == "__main__":
    unittest.main(verbosity=2)
