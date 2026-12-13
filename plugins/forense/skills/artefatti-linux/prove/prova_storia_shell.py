# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser storia-shell con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_storia_shell.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "storia_shell.py"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPT.parent))
import casodb         # noqa: E402
import storia_shell   # noqa: E402  (per le prove in-process delle funzioni interne)

# epoch 1583049600 = 2020-03-01T08:00:00Z
# bash con HISTTIMEFORMAT: riga 1 comando senza ts; riga 2 '#epoch' (non è un hit);
# riga 3 comando con ts; riga 4 vuota (saltata); riga 5 comando senza ts.
BASH = "ls -la\n#1583049600\ncat /etc/passwd\n\nwhoami\n"

# zsh extended + una riga non-extended (comando semplice senza ts)
ZSH = ": 1583049600:0;ls -la\necho ciao\n"

# python history: un comando per riga, nessun timestamp
PY = "import os\nprint('ciao')\n"


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        (ing / "home" / "mario").mkdir(parents=True)
        (ing / "root").mkdir(parents=True)
        (ing / "home" / "mario" / ".bash_history").write_text(BASH, encoding="utf-8")
        (ing / "home" / "mario" / ".zsh_history").write_text(ZSH, encoding="utf-8")
        (ing / "root" / ".python_history").write_text(PY, encoding="utf-8")

    def test_storia_shell_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            self._prepara(base)
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1, p.stdout)
                esiti.append(json.loads(righe[-1]))

            # bash: ls -la, cat /etc/passwd, whoami = 3; zsh: ls -la, echo ciao = 2; python: 2 -> 7 hit
            self.assertEqual([e["n_hit"] for e in esiti], [7, 7])
            self.assertEqual(esiti[-1]["n_errori"], 0, esiti[-1])
            self.assertEqual(esiti[-1]["hit_per_tipo"],
                             {"Bash History": 3, "Cronologia shell": 4})

            caso = casodb.apri(base / "caso", sola_lettura=True)
            hits = [(a, json.loads(c)) for a, c in caso.db.execute(
                "SELECT artefatto, campi FROM v_hit ORDER BY hit_id")]

            bash = [c for a, c in hits if a == "Bash History"]
            altro = [c for a, c in hits if a == "Cronologia shell"]
            self.assertEqual(len(bash), 3)
            self.assertEqual(len(altro), 4)

            # i due tipi e i rispettivi gruppi
            gruppi = dict(caso.db.execute("SELECT nome, gruppo FROM tipo_artefatto"))
            self.assertEqual(gruppi["Bash History"], "Operating System")
            self.assertEqual(gruppi["Cronologia shell"], "Nostri")

            # --- bash: comandi, shell, utente; '#epoch' e riga vuota NON sono hit
            comandi_bash = [c["Comando"] for c in bash]
            self.assertEqual(comandi_bash, ["ls -la", "cat /etc/passwd", "whoami"])
            self.assertTrue(all(c["Shell"] == "bash" for c in bash))
            self.assertTrue(all(c["User Name"] == "mario" for c in bash))
            # '#1583049600' non è diventato un comando
            self.assertFalse(any("1583049600" in c["Comando"] for c in bash))
            self.assertFalse(any(c["Comando"].startswith("#") for c in bash))

            # cat /etc/passwd ha il timestamp bash (riga successiva al '#epoch')
            cat = next(c for c in bash if c["Comando"] == "cat /etc/passwd")
            self.assertTrue(cat["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-01T08:00:00"), cat)
            # ls -la (prima riga, senza '#epoch' prima) non ha data
            ls = next(c for c in bash if c["Comando"] == "ls -la")
            self.assertNotIn("Data/ora - UTC (yyyy-mm-dd)", ls)

            # i numeri di riga reali: 1 (ls), 3 (cat), 5 (whoami) -> riga 2 (#epoch) e 4 (vuota) saltate
            scost_bash = sorted(r[0] for r in caso.db.execute(
                "SELECT p.scostamento FROM posizione p JOIN hit h ON h.hit_id = p.hit_id "
                "JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id WHERE t.nome = 'Bash History'"))
            self.assertEqual(scost_bash, [1, 3, 5])

            # --- zsh: extended con ts + riga semplice senza ts; utente mario, shell zsh
            zsh = [c for c in altro if c["Shell"] == "zsh"]
            self.assertEqual(len(zsh), 2)
            self.assertTrue(all(c["User Name"] == "mario" for c in zsh))
            zls = next(c for c in zsh if c["Comando"] == "ls -la")
            self.assertTrue(zls["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-01T08:00:00"), zls)
            zecho = next(c for c in zsh if c["Comando"] == "echo ciao")
            self.assertNotIn("Data/ora - UTC (yyyy-mm-dd)", zecho)

            # --- python: utente root, shell python, nessun timestamp
            py = [c for c in altro if c["Shell"] == "python"]
            self.assertEqual(sorted(c["Comando"] for c in py), ["import os", "print('ciao')"])
            self.assertTrue(all(c["User Name"] == "root" for c in py))
            self.assertTrue(all("Data/ora - UTC (yyyy-mm-dd)" not in c for c in py))

            caso.chiudi()


    def test_utente_da_sorgente_marginali(self):
        """_utente_da_sorgente: sorgente assente e percorso senza ancoraggio home/root -> None."""
        class CasoSenzaSorgente:
            def info_sorgente(self, sid):
                return None
        self.assertIsNone(storia_shell._utente_da_sorgente(CasoSenzaSorgente(), 1))

        class CasoPercorsoIgnoto:
            def info_sorgente(self, sid):
                return {"percorso": "/var/tmp/.bash_history"}
        self.assertIsNone(storia_shell._utente_da_sorgente(CasoPercorsoIgnoto(), 1))

    def test_elabora_errori(self):
        """Cronologia illeggibile (cartella) e riga che fa fallire es.hit: errori registrati, non fatali."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            caso = casodb.apri(base / "caso")
            home = base / "ing" / "home" / "mario"
            home.mkdir(parents=True)

            # A) .bash_history che è in realtà una cartella: _leggi solleva -> errore sul file
            cartella = home / ".bash_history"
            cartella.mkdir()
            es = caso.inizia_esecuzione(parser="storia-shell", versione="1.0", ambito="A", comando=["x"])
            with es:
                storia_shell.elabora(caso, es, [cartella], None)
            n_err = caso.db.execute(
                "SELECT COUNT(*) FROM errore WHERE messaggio LIKE '%cronologia illeggibile%'").fetchone()[0]
            self.assertGreaterEqual(n_err, 1)

            # B) un file valido ma es.hit che solleva: errore per-riga, non fatale
            pyfile = home / ".python_history"
            pyfile.write_text("import os\n", encoding="utf-8")
            es2 = caso.inizia_esecuzione(parser="storia-shell", versione="1.0", ambito="B", comando=["x"])
            with unittest.mock.patch.object(es2, "hit", side_effect=ValueError("rotto")):
                with es2:
                    storia_shell.elabora(caso, es2, [pyfile], None)
            n_err2 = caso.db.execute(
                "SELECT COUNT(*) FROM errore WHERE messaggio LIKE '%riga di cronologia%'").fetchone()[0]
            self.assertGreaterEqual(n_err2, 1)
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
