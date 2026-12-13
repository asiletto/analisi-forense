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
import contextlib
import importlib.util
import io
import sqlite3
import unittest
from unittest import mock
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


def carica():
    spec = importlib.util.spec_from_file_location("verifica_ambiente", SCRIPT)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


class FintaConnessione:
    def execute(self, *_):
        raise sqlite3.OperationalError("modulo assente")


class ProvaFunzioni(unittest.TestCase):
    def setUp(self):
        self.va = carica()

    def test_comando_che_non_parte(self):
        self.assertTrue(self.va._uscita(["/nessuna-cartella/programma"]).startswith("errore: "))

    def test_sqlite_senza_fts5_ne_json(self):
        with mock.patch.object(self.va.sqlite3, "connect", return_value=FintaConnessione()):
            esito = self.va.controlla()
        voci = {v["nome"]: v for v in esito["voci"]}
        self.assertFalse(voci["SQLite FTS5"]["presente"])
        self.assertFalse(voci["SQLite JSON"]["presente"])
        self.assertIn("SQLite FTS5", esito["manca"])

    def test_tutto_presente(self):
        finto = {"sistema": "PC-PROVA", "python": "3.12", "voci": [
            {"nome": "uv", "presente": True, "dettaglio": "uv 0.9", "indispensabile": True}], "manca": []}
        uscita = io.StringIO()
        with mock.patch.object(self.va, "controlla", return_value=finto), \
             mock.patch.object(sys, "argv", ["verifica-ambiente.py"]), contextlib.redirect_stdout(uscita):
            self.assertEqual(self.va.main(), 0)
        self.assertIn("Tutto il necessario è presente.", uscita.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=1)
