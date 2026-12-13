# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di verifica-ambiente.py: uscita JSON e testo, voci indispensabili e facoltative, codice di uscita.

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_verifica_ambiente.py

Non dipende da che cosa è installato: controlla la forma del risultato e, con un PATH vuoto, che gli strumenti
assenti siano segnalati (indispensabili -> uscita 1; facoltativi -> solo segnalati).
"""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verifica-ambiente.py"


def esegui(*argomenti, path=None):
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return subprocess.run([sys.executable, str(SCRIPT), *argomenti], capture_output=True, text=True, env=env)


class ProvaVerificaAmbiente(unittest.TestCase):
    def test_json(self):
        r = esegui("--json")
        esito = json.loads(r.stdout)
        nomi = {v["nome"]: v for v in esito["voci"]}
        for n in ("mmls", "uv", "SQLite FTS5", "Volatility 3 (RAM)", "qemu-img (VDI in raw)", "librerie libyal (QCOW2, BitLocker, LUKS, LVM2)"):
            self.assertIn(n, nomi)
        for n in ("Volatility 3 (RAM)", "qemu-img (VDI in raw)", "librerie libyal (QCOW2, BitLocker, LUKS, LVM2)"):
            self.assertFalse(nomi[n]["indispensabile"])
        self.assertEqual(r.returncode, 1 if esito["manca"] else 0)

    def test_testo_senza_strumenti(self):
        r = esegui(path="/nessuna-cartella")                # nessuno strumento nel PATH
        self.assertEqual(r.returncode, 1)
        self.assertIn("MANCA", r.stdout)
        self.assertIn("manca (facoltativo) qemu-img", r.stdout)
        self.assertIn("Come installare", r.stdout)
        self.assertIn("serve uv", r.stdout)                 # senza uv anche Volatility e le librerie libyal non si installano
        self.assertIn("manca (facoltativo) librerie libyal", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=1)
