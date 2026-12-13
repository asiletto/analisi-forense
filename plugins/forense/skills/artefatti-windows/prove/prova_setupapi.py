# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser setupapi con un log sintetico (nessun dato reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_setupapi.py
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-windows" / "scripts" / "setupapi.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

LOG = """[Device Install Log]
     OS Version = 10.0.19045

[BeginLog]

[Boot Session: 2020/03/01 08:00:00.000]

>>>  [Device Install (Hardware initiated) - USBSTOR\\DISK&VEN_ESEMPIO&PROD_CHIAVETTA&REV_1.00\\0123456789&0]
>>>  Section start 2020/03/01 09:15:30.250
      cmd: C:\\Windows\\system32\\svchost.exe -k DcomLaunch
     ndv: Forcing installation of INF
<<<  Section end 2020/03/01 09:15:31.500
<<<  [Exit status: SUCCESS]

>>>  [Setup Import Driver Package - C:\\Temp\\esempio.inf]
>>>  Section start 2020/07/01 10:00:00.000
<<<  Section end 2020/07/01 10:00:01.000
<<<  [Exit status: FAILURE(0x00000005)]

>>>  [Delete Device - ROOT\\ESEMPIO\\0000]
>>>  Section start 2020/07/02 10:00:00.000
"""


class Prova(unittest.TestCase):
    def test_sezioni_fuso_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = casodb.apri(base / "caso", crea=True)
            caso.imposta("fuso", "W. Europe Standard Time")
            caso.chiudi()
            ing = base / "ing" / "Windows" / "INF"
            ing.mkdir(parents=True)
            (ing / "setupapi.dev.log").write_text(LOG, encoding="utf-8")
            (ing / "setupapi.vuoto.log").write_bytes(b"")
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"), "--ingresso", str(base / "ing")],
                                   capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)
                esiti.append(json.loads(righe[-1]))
            self.assertEqual([e["n_hit"] for e in esiti], [3, 3])
            caso = casodb.apri(base / "caso", sola_lettura=True)
            hit = [json.loads(r[0]) for r in caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id",
                                                              ("Installazione dispositivi (setupapi)",))]
            self.assertEqual(len(hit), 3)
            usb = hit[0]
            self.assertEqual(usb["Operazione"], "Device Install (Hardware initiated)")
            self.assertTrue(usb["Dispositivo"].startswith("USBSTOR\\DISK&VEN_ESEMPIO"))
            self.assertEqual(usb["Esito"], "SUCCESS")
            self.assertEqual(usb["Comando"], r"C:\Windows\system32\svchost.exe -k DcomLaunch")
            self.assertTrue(usb["Inizio sezione Date/Time - Local Time (yyyy-mm-dd)"].startswith("2020-03-01T08:15:30.25"))   # CET -> UTC
            self.assertTrue(hit[1]["Inizio sezione Date/Time - Local Time (yyyy-mm-dd)"].startswith("2020-07-01T08:00:00"))   # CEST -> UTC
            self.assertEqual(hit[1]["Esito"], "FAILURE(0x00000005)")
            self.assertNotIn("Esito", hit[2])                       # sezione senza chiusura: ci sono comunque
            caso.chiudi()

    def test_senza_fuso_resta_testo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            ing = base / "ing" / "Windows" / "INF"
            ing.mkdir(parents=True)
            (ing / "setupapi.dev.log").write_text(LOG, encoding="utf-8")
            p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"), "--ingresso", str(base / "ing")],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            caso = casodb.apri(base / "caso", sola_lettura=True)
            n = caso.db.execute("SELECT count(*) FROM errore WHERE livello = 'avviso' AND messaggio LIKE '%fuso%'").fetchone()[0]
            self.assertGreaterEqual(n, 1)
            caso.chiudi()

    def test_utf16_e_sezioni_consecutive(self):
        """Log in UTF-16 (con BOM) e due sezioni aperte una dentro l'altra: la prima deve essere emessa
        comunque quando ne comincia un'altra senza chiusura."""
        log = ("[Device Install Log]\n"
               "     OS Version = 10.0.19045\n"
               "[Boot Session: 2020/03/01 08:00:00.000]\n"
               ">>>  [Device Install (Hardware initiated) - USBSTOR\\A]\n"
               ">>>  Section start 2020/03/01 09:00:00.000\n"
               ">>>  [Setup Import Driver Package - C:\\Temp\\b.inf]\n"       # apre B mentre A è ancora aperta
               ">>>  Section start 2020/03/01 09:01:00.000\n"
               "<<<  Section end 2020/03/01 09:01:02.000\n"
               "<<<  [Exit status: SUCCESS]\n")
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = casodb.apri(base / "caso", crea=True)
            caso.imposta("fuso", "W. Europe Standard Time")
            caso.chiudi()
            ing = base / "ing" / "Windows" / "INF"
            ing.mkdir(parents=True)
            (ing / "setupapi.dev.log").write_bytes(log.encode("utf-16"))      # UTF-16 con BOM
            p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"), "--ingresso", str(base / "ing")],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            riep = json.loads([r for r in p.stdout.splitlines() if r.startswith("{")][-1])
            self.assertEqual(riep["n_hit"], 2)                                 # A (emessa al cambio) + B (chiusa)
            caso = casodb.apri(base / "caso", sola_lettura=True)
            hit = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id",
                ("Installazione dispositivi (setupapi)",))]
            caso.chiudi()
            self.assertEqual(hit[0]["Operazione"], "Device Install (Hardware initiated)")
            self.assertNotIn("Esito", hit[0])                                  # A è stata chiusa dall'apertura di B: niente esito
            self.assertEqual(hit[1]["Esito"], "SUCCESS")

    def test_file_illeggibile(self):
        """Un file senza permesso di lettura finisce negli errori senza fermare il parser."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            ing = base / "ing" / "Windows" / "INF"
            ing.mkdir(parents=True)
            cattivo = ing / "setupapi.err.log"
            cattivo.write_text(LOG, encoding="utf-8")
            os.chmod(cattivo, 0)                                               # nessun permesso: read_bytes solleva
            try:
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"), "--ingresso", str(base / "ing")],
                                   capture_output=True, text=True, timeout=300)
            finally:
                os.chmod(cattivo, stat.S_IRUSR | stat.S_IWUSR)                 # ripristina per la pulizia
            self.assertEqual(p.returncode, 0, p.stderr)
            caso = casodb.apri(base / "caso", sola_lettura=True)
            n = caso.db.execute("SELECT count(*) FROM errore WHERE livello = 'errore' AND messaggio LIKE '%illeggibile%'").fetchone()[0]
            caso.chiudi()
            self.assertGreaterEqual(n, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
