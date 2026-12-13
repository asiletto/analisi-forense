# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser account-linux con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_account.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "account.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
mario:x:1000:1000:Mario Rossi,,,:/home/mario:/bin/bash
ospite:x:1001:1001:Ospite:/home/ospite:/usr/sbin/nologin
rottarottarotta
"""

GROUP = """root:x:0:
sudo:x:27:mario
mario:x:1000:
ospite:x:1001:
"""

# mario: ultimo cambio giorno 18500 (= 2020-08-26 UTC); root e daemon bloccati con '*'; ospite '!'
SHADOW = """root:*:18400:0:99999:7:::
daemon:*:18400:0:99999:7:::
mario:$6$salt$abcdefghijklmnop:18500:0:99999:7:::
ospite:!:0:0:99999:7:::
"""

SUDOERS = """Defaults env_reset
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
mario ALL=(ALL) NOPASSWD: ALL
"""

SUDOERS_D = "ospite ALL=(ALL) /usr/bin/systemctl restart nginx\n"

# --- fixture per i casi limite (test separato, nessun conflitto con quello principale) ---
# commento e riga vuota iniziali; 4 utenti validi (7 campi ciascuno)
PASSWD2 = (
    "# commento\n"
    "\n"
    "root:x:0:0:root:/root:/bin/bash\n"
    "pippo:x:1000:1002:Pippo:/home/pippo:/bin/bash\n"
    "senzaombra:x:1001:1003::/home/senzaombra:/bin/bash\n"
    "vuoto:x:1004:1004:Vuoto:/home/vuoto:/bin/bash\n"
)

# riga "gruppoRotto" senza ':' (meno di 3 campi -> errore); "nogid" con GID non numerico
GROUP2 = (
    "root:x:0:\n"
    "gruppoRotto\n"
    "nogid:x:abc:\n"
)

# pippo: hash di formato non riconosciuto (non '$', non bloccato); vuoto: password vuota
SHADOW2 = (
    "root:*:18400:0:99999:7:::\n"
    "pippo:xyznothash:18500:0:99999:7:::\n"
    "vuoto::18500:0:99999:7:::\n"
)

# Defaults con '=', alias (complesso) e netgroup '+' (complesso): nessun privilegio diretto
SUDOERS2 = (
    "Defaults env_reset, timestamp_timeout=15\n"
    "User_Alias ADMINS = pippo\n"
    "+netgroup ALL=(ALL) ALL\n"
)


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        etc = base / "ing" / "etc"
        (etc / "sudoers.d").mkdir(parents=True)
        (etc / "passwd").write_text(PASSWD, encoding="utf-8")
        (etc / "group").write_text(GROUP, encoding="utf-8")
        (etc / "shadow").write_text(SHADOW, encoding="utf-8")
        (etc / "sudoers").write_text(SUDOERS, encoding="utf-8")
        (etc / "sudoers.d" / "ospite").write_text(SUDOERS_D, encoding="utf-8")

    def test_account_gruppi_sudo_e_rilancio(self):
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
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)
                esiti.append(json.loads(righe[-1]))
            # 4 utenti + 4 gruppi = 8 hit; 1 riga passwd rotta -> 1 errore
            self.assertEqual([e["n_hit"] for e in esiti], [8, 8])
            self.assertEqual(esiti[-1]["n_errori"], 1)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            utenti = {json.loads(r[0])["User Name"]: json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("User Accounts",))}
            gruppi = {json.loads(r[0])["Nome gruppo"]: json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Gruppi locali Linux",))}
            self.assertEqual(set(utenti), {"root", "daemon", "mario", "ospite"})
            self.assertEqual(set(gruppi), {"root", "sudo", "mario", "ospite"})

            # root: di tipo root, password bloccata (*), sudo via sudoers
            self.assertEqual(utenti["root"]["Tipo account"], "root")
            self.assertEqual(utenti["root"]["UID"], 0)
            self.assertIn("bloccata", utenti["root"]["Stato password"])
            self.assertEqual(utenti["root"]["Privilegi sudo"], "sì (sudoers)")

            # daemon: di sistema, nessun sudo, nessun gruppo primario noto
            self.assertEqual(utenti["daemon"]["Tipo account"], "di sistema")
            self.assertEqual(utenti["daemon"]["Privilegi sudo"], "no")
            self.assertNotIn("Gruppo primario", utenti["daemon"])

            # mario: utente, password sha512 impostata, sudo via sudoers e gruppo, data di cambio UTC
            m = utenti["mario"]
            self.assertEqual(m["Tipo account"], "utente")
            self.assertEqual(m["Gruppo primario"], "mario")
            self.assertEqual(m["Stato password"], "impostata")
            self.assertEqual(m["Algoritmo hash password"], "sha512")
            self.assertEqual(json.loads(m["Gruppi supplementari"]), ["sudo"])
            self.assertIn("sudoers", m["Privilegi sudo"])
            self.assertIn("gruppo sudo", m["Privilegi sudo"])
            self.assertEqual(m["Ultimo cambio password - UTC (yyyy-mm-dd)"][:10], "2020-08-26")
            self.assertEqual(m["Nome completo (GECOS)"], "Mario Rossi")

            # ospite: password bloccata (!), sudo citato in sudoers.d
            self.assertIn("bloccata", utenti["ospite"]["Stato password"])
            self.assertIn("sudoers", utenti["ospite"]["Privilegi sudo"])

            # gruppo sudo con membro mario
            self.assertEqual(json.loads(gruppi["sudo"]["Membri"]), ["mario"])
            self.assertEqual(gruppi["sudo"]["GID"], 27)

            # l'errore cita la riga 5 (riga rotta)
            dove = [r[0] for r in caso.db.execute("SELECT dove FROM errore")]
            self.assertTrue(any("5" in (x or "") for x in dove), dove)
            caso.chiudi()

    def test_account_casi_limite(self):
        """Commenti/righe vuote, password vuota/hash ignoto, group rotto, sudoers complesso,
        file sudoers.d illeggibile: copre i rami marginali del parser."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            etc = base / "ing" / "etc"
            (etc / "sudoers.d").mkdir(parents=True)
            (etc / "passwd").write_text(PASSWD2, encoding="utf-8")
            (etc / "group").write_text(GROUP2, encoding="utf-8")
            (etc / "shadow").write_text(SHADOW2, encoding="utf-8")
            (etc / "sudoers").write_text(SUDOERS2, encoding="utf-8")
            # sudoers.d con un link simbolico pendente: read_text -> OSError (ramo di errore in _priv_sudo)
            (etc / "sudoers.d" / "rotto").symlink_to(base / "non_esiste" / "mai")

            p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
            esito = json.loads(righe[-1])
            # 4 utenti + 2 gruppi validi (root, nogid) = 6 hit; 1 riga group rotta -> 1 errore
            self.assertEqual(esito["n_hit"], 6)
            self.assertEqual(esito["n_errori"], 1)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            utenti = {json.loads(r[0])["User Name"]: json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("User Accounts",))}
            gruppi = {json.loads(r[0])["Nome gruppo"]: json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Gruppi locali Linux",))}
            self.assertEqual(set(utenti), {"root", "pippo", "senzaombra", "vuoto"})
            self.assertEqual(set(gruppi), {"root", "nogid"})

            # password: hash di formato non riconosciuto (pippo) e nessuna password (vuoto)
            self.assertEqual(utenti["pippo"]["Stato password"], "hash di formato non riconosciuto")
            self.assertEqual(utenti["vuoto"]["Stato password"], "nessuna password")
            # senzaombra non è in shadow: nessuno stato password
            self.assertNotIn("Stato password", utenti["senzaombra"])
            # sudoers solo con alias/netgroup: regole da verificare, non "sì" e non "no"
            self.assertEqual(utenti["pippo"]["Privilegi sudo"], "regole in sudoers da verificare")
            # gruppo con GID non numerico: GID assente, tipo utente (GID ignoto)
            self.assertNotIn("GID", gruppi["nogid"])
            self.assertEqual(gruppi["nogid"]["Tipo gruppo"], "utente")

            # l'errore cita la riga 2 (gruppoRotto)
            dove = [r[0] for r in caso.db.execute("SELECT dove FROM errore")]
            self.assertTrue(any("2" in (x or "") for x in dove), dove)
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
