# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser cron-linux con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_cron.py
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "cron.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402
import parser_comune   # noqa: E402
sys.path.insert(0, str(SCRIPT.parent))
import cron as C   # noqa: E402

# crontab di sistema: un commento, una variabile (NON deve diventare hit), una riga standard
# con utente, una riga macro con utente.
CRONTAB = """# /etc/crontab di prova
PATH=/usr/bin
17 * * * * root cd / && run-parts --report /etc/cron.hourly
@reboot mario /home/mario/avvio.sh
"""

# /etc/cron.d/pippo: crontab di sistema (ha il campo utente)
CRON_D = "*/5 * * * * mario /usr/local/bin/task.sh\n"

# crontab utente di mario (var/spool/cron/crontabs/mario): niente campo utente
CRONTAB_MARIO = "0 2 * * * /home/mario/backup.sh\n"

# cron.allow: una riga = un utente
CRON_ALLOW = "mario\n"


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        (ing / "etc" / "cron.d").mkdir(parents=True)
        (ing / "var" / "spool" / "cron" / "crontabs").mkdir(parents=True)
        (ing / "etc" / "crontab").write_text(CRONTAB, encoding="utf-8")
        (ing / "etc" / "cron.d" / "pippo").write_text(CRON_D, encoding="utf-8")
        (ing / "var" / "spool" / "cron" / "crontabs" / "mario").write_text(CRONTAB_MARIO, encoding="utf-8")
        (ing / "etc" / "cron.allow").write_text(CRON_ALLOW, encoding="utf-8")

    def test_cron_tipi_e_rilancio(self):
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
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)     # una sola riga JSON
                esiti.append(json.loads(righe[-1]))

            # 4 Scheduled Tasks (standard + @reboot + cron.d + crontab utente) + 1 Politica cron = 5
            self.assertEqual([e["n_hit"] for e in esiti], [5, 5])           # nessun doppione sui due giri
            for e in esiti:
                self.assertEqual(e["hit_per_tipo"].get("Scheduled Tasks"), 4)
                self.assertEqual(e["hit_per_tipo"].get("Politica cron"), 1)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            task = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Scheduled Tasks",))]
            politiche = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Politica cron",))]

            # la variabile PATH= e il commento NON sono hit
            comandi = [t["Comando"] for t in task]
            self.assertNotIn("/usr/bin", comandi)
            self.assertFalse(any("PATH" in c and "=" in c for c in comandi), comandi)

            per_comando = {t["Comando"]: t for t in task}

            # voce @reboot: macro + utente dal campo, comando
            reboot = per_comando["/home/mario/avvio.sh"]
            self.assertEqual(reboot["Pianificazione"], "@reboot")
            self.assertEqual(reboot["User Name"], "mario")
            self.assertEqual(reboot["Comando"], "/home/mario/avvio.sh")

            # voce standard di sistema: utente root, pianificazione a 5 campi, comando con run-parts
            standard = next(t for t in task if t["User Name"] == "root")
            self.assertEqual(standard["Pianificazione"], "17 * * * *")
            self.assertIn("run-parts", standard["Comando"])

            # voce utente (crontabs/mario): utente dal nome file, niente campo utente nella riga
            utente = per_comando["/home/mario/backup.sh"]
            self.assertEqual(utente["User Name"], "mario")
            self.assertEqual(utente["Pianificazione"], "0 2 * * *")

            # voce cron.d/pippo: di sistema, utente mario
            cd = per_comando["/usr/local/bin/task.sh"]
            self.assertEqual(cd["User Name"], "mario")
            self.assertEqual(cd["Pianificazione"], "*/5 * * * *")

            # cron.allow: politica, utente mario, consentito
            self.assertEqual(len(politiche), 1)
            self.assertEqual(politiche[0]["User Name"], "mario")
            self.assertIn("consentito", politiche[0]["Politica"])

            caso.chiudi()


# --------------------------------------------------------------------------------------
# Rami aggiuntivi: classificazione dal percorso, righe malformate, file illeggibile.
# Dati sintetici (utente mario, host di fantasia); scritture solo in cartelle temporanee.
# --------------------------------------------------------------------------------------

class _FakeCaso:
    """Caso finto: serve solo info_sorgente per provare _classifica senza aprire un DB."""

    def __init__(self, percorso):
        self._percorso = percorso

    def info_sorgente(self, sid):
        if self._percorso is None:
            return None
        return {"percorso": self._percorso}


def _esegui_cron(prepara):
    """Prepara l'albero d'ingresso con `prepara(ing)` e lancia il parser in-process."""
    d = tempfile.mkdtemp()
    base = Path(d)
    casodb.apri(base / "caso", crea=True).chiudi()
    ing = base / "ing"
    ing.mkdir()
    prepara(ing)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        codice = parser_comune.avvia(str(SCRIPT), C.elabora, versione=C.VERSIONE,
                                     argv=["--caso", str(base / "caso"), "--ingresso", str(ing)])
    righe = [r for r in buf.getvalue().splitlines() if r.startswith("{")]
    return codice, json.loads(righe[-1])


class ProvaClassifica(unittest.TestCase):
    def test_percorso_mancante_e_cron_deny(self):
        # info_sorgente senza percorso -> ripiega sul nome del file; cron.deny -> politica 'deny'
        cat, utente, origine = C._classifica(_FakeCaso(None), 0, Path("qualunque/cron.deny"))
        self.assertEqual(cat, "deny")
        self.assertEqual(origine, "cron.deny")

    def test_spool_cron_utente(self):
        # /var/spool/cron/<utente> (senza 'crontabs'): crontab utente, utente dal nome file
        cat, utente, origine = C._classifica(_FakeCaso("/var/spool/cron/mario"), 0, Path("mario"))
        self.assertEqual(cat, "utente")
        self.assertEqual(utente, "mario")
        self.assertEqual(origine, "crontab di mario")

    def test_fallback_sistema(self):
        # percorso non riconosciuto: trattato come crontab di sistema
        cat, utente, origine = C._classifica(_FakeCaso("/etc/strano/file"), 0, Path("file"))
        self.assertEqual(cat, "sistema")
        self.assertIsNone(utente)


class ProvaAnalizzaRiga(unittest.TestCase):
    def test_macro_sistema_senza_utente(self):
        with self.assertRaises(ValueError):
            C._analizza_riga("@reboot", "sistema", None, "/etc/crontab")

    def test_macro_utente_ok_e_senza_comando(self):
        esito = C._analizza_riga("@daily /home/mario/s.sh", "utente", "mario", "crontab di mario")
        self.assertEqual(esito[0], "task")
        self.assertEqual(esito[1]["Pianificazione"], "@daily")
        self.assertEqual(esito[1]["User Name"], "mario")
        self.assertEqual(esito[1]["Comando"], "/home/mario/s.sh")
        with self.assertRaises(ValueError):
            C._analizza_riga("@daily", "utente", "mario", "crontab di mario")

    def test_sistema_campi_insufficienti(self):
        with self.assertRaises(ValueError):
            C._analizza_riga("1 2 3 4 5 root", "sistema", None, "/etc/crontab")

    def test_utente_campi_insufficienti(self):
        with self.assertRaises(ValueError):
            C._analizza_riga("1 2 3 4 5", "utente", "mario", "crontab di mario")


class ProvaElaboraCron(unittest.TestCase):
    def test_riga_malformata_non_ferma(self):
        def prepara(ing):
            (ing / "etc").mkdir()
            # riga di sistema con campi insufficienti (manca il comando) + una riga buona
            (ing / "etc" / "crontab").write_text(
                "1 2 3 4 5 root\n0 3 * * * root /usr/bin/ok.sh\n", encoding="utf-8")
        codice, r = _esegui_cron(prepara)
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 1)                 # la riga buona passa
        self.assertGreaterEqual(r["n_errori"], 1)       # la riga malformata è un errore

    def test_file_illeggibile(self):
        def prepara(ing):
            (ing / "etc").mkdir()
            p = ing / "etc" / "crontab"
            p.write_text("0 1 * * * root /usr/bin/ok.sh\n", encoding="utf-8")
            os.chmod(p, 0)                              # non leggibile -> errore in lettura
        codice, r = _esegui_cron(prepara)
        self.assertEqual(codice, 0)
        self.assertGreaterEqual(r["n_errori"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
