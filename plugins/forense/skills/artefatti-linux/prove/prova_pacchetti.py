# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser pacchetti-linux con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_pacchetti.py

Il fuso del caso è impostato a Europe/Rome: le date dei log (in ora locale) vanno quindi
convertite in UTC (08:00:00 locale d'inverno, +1 -> 07:00:00 UTC).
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
from unittest import mock

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "pacchetti.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402
import parser_comune   # noqa: E402
sys.path.insert(0, str(SCRIPT.parent))
import pacchetti as P   # noqa: E402

# /var/lib/dpkg/status: una stanza installata (bash) con Description multi-riga, una NON
# installata (deinstall/config-files) che non deve essere emessa.
STATUS = """Package: bash
Status: install ok installed
Version: 5.2.15-2
Architecture: arm64
Installed-Size: 1234
Maintainer: Esempio Manutentore
Description: GNU Bourne Again SHell
 The GNU Bourne Again SHell (bash) is a functionally extended
 sh-compatible command language interpreter.

Package: rimosso
Status: deinstall ok config-files
Version: 1.0-1
Architecture: arm64
Installed-Size: 10
Maintainer: Esempio Manutentore
Description: pacchetto rimosso che lascia i file di configurazione
"""

# /var/log/dpkg.log: install, upgrade, una riga "status" da saltare, remove.
DPKG_LOG = """2026-03-01 08:00:00 install netcat-traditional:arm64 <none> 1.10-47
2026-03-01 08:00:05 upgrade bash:arm64 5.2.15-2 5.2.15-2+deb12u1
2026-03-01 08:00:10 status half-installed bash:arm64 5.2.15-2
2026-03-01 08:00:12 remove nano:arm64 7.2-1 <none>
"""

# /var/log/apt/history.log: una transazione (attento ai DUE spazi dopo le date).
APT_HISTORY = """Start-Date: 2026-03-01  08:00:00
Commandline: apt install netcat-traditional
Install: netcat-traditional:arm64 (1.10-47)
End-Date: 2026-03-01  08:00:15
"""


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        (ing / "var" / "lib" / "dpkg").mkdir(parents=True)
        (ing / "var" / "log" / "apt").mkdir(parents=True)
        (ing / "var" / "lib" / "dpkg" / "status").write_text(STATUS, encoding="utf-8")
        (ing / "var" / "log" / "dpkg.log").write_text(DPKG_LOG, encoding="utf-8")
        (ing / "var" / "log" / "apt" / "history.log").write_text(APT_HISTORY, encoding="utf-8")

    def test_pacchetti_tipi_fuso_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = casodb.apri(base / "caso", crea=True)
            caso.imposta("fuso", "Europe/Rome")        # i log sono in ora locale -> UTC con questo fuso
            caso.chiudi()
            self._prepara(base)
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)     # una sola riga JSON
                esiti.append(json.loads(righe[-1]))

            # 1 Installed Programs (solo bash) + 4 Attività (3 dpkg.log + 1 history.log) = 5
            self.assertEqual([e["n_hit"] for e in esiti], [5, 5])           # nessun doppione sui due giri
            for e in esiti:
                self.assertEqual(e["hit_per_tipo"].get("Installed Programs"), 1)
                self.assertEqual(e["hit_per_tipo"].get("Attività pacchetti"), 4)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            programmi = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Installed Programs",))]
            attivita = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Attività pacchetti",))]

            # --- Installed Programs: solo bash (installato), non il pacchetto rimosso
            self.assertEqual(len(programmi), 1)
            bash = programmi[0]
            self.assertEqual(bash["Nome pacchetto"], "bash")
            self.assertEqual(bash["Versione"], "5.2.15-2")
            self.assertEqual(bash["Architettura"], "arm64")
            self.assertEqual(bash["Dimensione installata (KB)"], 1234)
            self.assertEqual(bash["Descrizione"], "GNU Bourne Again SHell")    # solo la prima riga
            self.assertNotIn("rimosso", [p.get("Nome pacchetto") for p in programmi])

            # --- Attività pacchetti: 4 eventi (la riga "status" è stata saltata)
            self.assertEqual(len(attivita), 4)

            # install di netcat-traditional da dpkg.log
            inst = next(a for a in attivita if a["Azione"] == "install")
            self.assertEqual(inst["Nome pacchetto"], "netcat-traditional")
            self.assertEqual(inst["Architettura"], "arm64")
            self.assertEqual(inst["Versione nuova"], "1.10-47")
            self.assertNotIn("Versione precedente", inst)                      # <none> omesso
            # 08:00:00 locale (Europe/Rome, +1 d'inverno) -> 07:00:00 UTC
            self.assertTrue(inst["Data/ora - UTC (yyyy-mm-dd)"].startswith("2026-03-01T07:00:00"),
                            inst["Data/ora - UTC (yyyy-mm-dd)"])

            # upgrade di bash: entrambe le versioni
            upg = next(a for a in attivita if a["Azione"] == "upgrade")
            self.assertEqual(upg["Nome pacchetto"], "bash")
            self.assertEqual(upg["Versione precedente"], "5.2.15-2")
            self.assertEqual(upg["Versione nuova"], "5.2.15-2+deb12u1")

            # remove di nano: senza versione nuova
            rem = next(a for a in attivita if a["Azione"] == "remove")
            self.assertEqual(rem["Nome pacchetto"], "nano")
            self.assertNotIn("Versione nuova", rem)

            # la riga "status half-installed" non ha prodotto hit
            self.assertFalse(any(a["Azione"] == "status" for a in attivita))

            # transazione apt da history.log
            apt = next(a for a in attivita if a["Azione"].startswith("apt:"))
            self.assertEqual(apt["Azione"], "apt: install")
            self.assertEqual(apt["Riga di comando"], "apt install netcat-traditional")
            self.assertTrue(apt["Data/ora - UTC (yyyy-mm-dd)"].startswith("2026-03-01T07:00:00"),
                            apt["Data/ora - UTC (yyyy-mm-dd)"])

            caso.chiudi()


# --------------------------------------------------------------------------------------
# Rami aggiuntivi: classificazione dal percorso, righe/stanze limite, rami d'errore.
# Dati sintetici; scritture solo in cartelle temporanee.
# --------------------------------------------------------------------------------------

class _FakeCaso:
    def __init__(self, percorso):
        self._percorso = percorso

    def info_sorgente(self, sid):
        if self._percorso is None:
            return None
        return {"percorso": self._percorso}


def _esegui_pacchetti(prepara, fuso="Europe/Rome"):
    """Prepara l'albero d'ingresso con `prepara(ing)` e lancia il parser in-process."""
    d = tempfile.mkdtemp()
    base = Path(d)
    caso = casodb.apri(base / "caso", crea=True)
    if fuso:
        caso.imposta("fuso", fuso)
    caso.chiudi()
    ing = base / "ing"
    ing.mkdir()
    prepara(ing)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        codice = parser_comune.avvia(str(SCRIPT), P.elabora, versione=P.VERSIONE,
                                     argv=["--caso", str(base / "caso"), "--ingresso", str(ing)])
    righe = [r for r in buf.getvalue().splitlines() if r.startswith("{")]
    return codice, json.loads(righe[-1])


class ProvaClassifica(unittest.TestCase):
    def test_percorso_mancante(self):
        # info_sorgente senza percorso -> ripiego sul nome del file
        self.assertEqual(P._classifica(_FakeCaso(None), 0, Path("status")), "status")

    def test_fallback_su_nome_file(self):
        # percorso non riconoscibile, ma il nome del file lo è
        self.assertEqual(P._classifica(_FakeCaso("/opt/strano"), 0, Path("dpkg.log")), "dpkg")
        self.assertEqual(P._classifica(_FakeCaso("/opt/strano"), 0, Path("history.log")), "apt")
        self.assertEqual(P._classifica(_FakeCaso("/opt/strano"), 0, Path("qualcosa.txt")), "status")


class ProvaValoriDpkg(unittest.TestCase):
    def test_riga_vuota(self):
        self.assertIsNone(P._valori_dpkg("   ", None))

    def test_campi_insufficienti(self):
        self.assertIsNone(P._valori_dpkg("2026-03-01 08:00:00", None))      # < 3 campi

    def test_azione_senza_pacchetto(self):
        with self.assertRaises(ValueError):
            P._valori_dpkg("2026-03-01 08:00:00 install", None)             # azione ma niente pacchetto


class ProvaValoriApt(unittest.TestCase):
    def test_stanza_non_transazione(self):
        # nessuna Start-Date né Install/Upgrade/Remove/Commandline
        self.assertIsNone(P._valori_apt({"End-Date": "2026-03-01 08:00:15"}, None))


class ProvaStanzeApt(unittest.TestCase):
    def test_due_stanze_separate_da_riga_vuota(self):
        testo = ("Start-Date: 2026-03-01  08:00:00\n"
                 "Commandline: apt install pippo\n"
                 "\n"
                 "Start-Date: 2026-03-01  09:00:00\n"
                 "Commandline: apt remove pippo\n")
        stanze = list(P._stanze_apt(testo))
        self.assertEqual(len(stanze), 2)
        self.assertEqual(stanze[0][1], 1)            # riga di Start-Date della prima stanza


class ProvaElaboraPacchetti(unittest.TestCase):
    def test_riga_dpkg_malformata(self):
        def prepara(ing):
            (ing / "var" / "log").mkdir(parents=True)
            (ing / "var" / "log" / "dpkg.log").write_text(
                "2026-03-01 08:00:00 install\n"                              # azione senza pacchetto -> errore
                "2026-03-01 08:00:05 remove nano:arm64 7.2-1 <none>\n", encoding="utf-8")
        codice, r = _esegui_pacchetti(prepara)
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 1)                                     # la riga buona passa
        self.assertGreaterEqual(r["n_errori"], 1)

    def test_file_illeggibile(self):
        def prepara(ing):
            (ing / "var" / "lib" / "dpkg").mkdir(parents=True)
            p = ing / "var" / "lib" / "dpkg" / "status"
            p.write_text("Package: bash\nStatus: install ok installed\n", encoding="utf-8")
            os.chmod(p, 0)
        codice, r = _esegui_pacchetti(prepara)
        self.assertEqual(codice, 0)
        self.assertGreaterEqual(r["n_errori"], 1)

    def test_stanza_status_rotta(self):
        # il ramo d'errore nel blocco 'status' non è raggiungibile con dati validi
        # (_valori_status non solleva): lo si forza sostituendolo con uno che solleva.
        def prepara(ing):
            (ing / "var" / "lib" / "dpkg").mkdir(parents=True)
            (ing / "var" / "lib" / "dpkg" / "status").write_text(
                "Package: bash\nStatus: install ok installed\n", encoding="utf-8")
        with mock.patch.object(P, "_valori_status", side_effect=RuntimeError("forzato")):
            codice, r = _esegui_pacchetti(prepara)
        self.assertEqual(codice, 0)
        self.assertGreaterEqual(r["n_errori"], 1)

    def test_apt_stanza_non_transazione(self):
        # una stanza senza Start-Date/Install/Upgrade/Remove/Commandline viene saltata
        def prepara(ing):
            (ing / "var" / "log" / "apt").mkdir(parents=True)
            (ing / "var" / "log" / "apt" / "history.log").write_text(
                "End-Date: 2026-03-01  08:00:15\n"
                "\n"
                "Start-Date: 2026-03-01  09:00:00\n"
                "Commandline: apt install pippo\n"
                "Install: pippo:arm64 (1.0)\n", encoding="utf-8")
        codice, r = _esegui_pacchetti(prepara)
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 1)                 # solo la transazione valida

    def test_stanza_apt_rotta(self):
        # idem per il blocco 'apt': _valori_apt non solleva coi dati validi, lo si forza.
        def prepara(ing):
            (ing / "var" / "log" / "apt").mkdir(parents=True)
            (ing / "var" / "log" / "apt" / "history.log").write_text(
                "Start-Date: 2026-03-01  08:00:00\nCommandline: apt install pippo\n", encoding="utf-8")
        with mock.patch.object(P, "_valori_apt", side_effect=RuntimeError("forzato")):
            codice, r = _esegui_pacchetti(prepara)
        self.assertEqual(codice, 0)
        self.assertGreaterEqual(r["n_errori"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
