# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser delle attività pianificate con dati sintetici (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_attivita_pianificate.py

Costruisce in una cartella temporanea alcune attività XML del Task Scheduler 2.0 (in UTF-16 con BOM,
UTF-8, UTF-8 con BOM e UTF-16-LE senza BOM) e alcuni file .job del Task Scheduler 1.0, poi lancia il
parser dalla riga di comando (come l'orchestratore) e controlla conteggi, campi, date e che gli ingressi
rotti finiscano negli errori senza fermare il resto. Dati sintetici: macchina PC-PROVA, utente mario,
dominio esempio.org, date nel 2020. Il fuso è impostato a mano (il parser richiede_fuso).

È una prova indipendente da prova_collegamenti_attivita.py (di un altro autore): costruisce i propri dati.
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

SCRIPT = PLUGIN / "skills" / "artefatti-windows" / "scripts" / "attivita_pianificate.py"
FUSO = "W. Europe Standard Time"


# ---------------------------------------------------------------- XML sintetici

TASK_COMPLETA = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>PC-PROVA\\mario</Author>
    <Description>Attività completa di prova</Description>
    <URI>\\ProvaCompleta</URI>
    <Source>Installer esempio</Source>
    <Date>2020-01-01T10:00:00</Date>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger />
    <CalendarTrigger>
      <StartBoundary>2020-02-01T08:00:00</StartBoundary>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>PC-PROVA\\mario</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <Priority>7</Priority>
    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\\Programmi\\prova.exe"</Command>
      <Arguments>/a /b</Arguments>
      <WorkingDirectory>C:\\Programmi</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"""

TASK_DISABILITATA = """<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Senza autore, con scostamento orario</Description>
    <Date>2020-03-01T12:00:00+01:00</Date>
  </RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals>
    <Principal id="Grp"><GroupId>BUILTIN\\Administrators</GroupId></Principal>
  </Principals>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Grp">
    <ShowMessage><Title>Avviso</Title><Body>Messaggio di prova</Body></ShowMessage>
  </Actions>
</Task>"""

# minima: nessun RegistrationInfo, nessun Principals/Settings/Triggers (solo Actions)
TASK_MINIMA = ('<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
               '<Actions><Exec><Command>C:\\Windows\\system32\\cmd.exe</Command></Exec></Actions></Task>')

TASK_CON_BOM = ('<?xml version="1.0"?><Task>'
                '<Actions><Exec><Command>C:\\tools\\bom.exe</Command></Exec></Actions></Task>')

NON_TASK = '<?xml version="1.0"?><Altro><x>1</x></Altro>'
DOCTYPE = '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY e "x">]><Task>&e;</Task>'
ROTTA = b"<Task><non chiuso"


# ---------------------------------------------------------------- .job sintetici (MS-TSCH 2.3.4)

def crea_job(app="C:\\tools\\job.exe", par="-x", cart="C:\\tools", aut="Autore Job", com="Commento",
             stato=0x41300, flag=0x100, triggers=((2020, 3, 4, 9, 30, 1, 15),),
             ultimo=(2020, 3, 2, 4, 9, 30, 0, 0), off_nome=70, tronca_trigger=False) -> bytes:
    """Un file .job. triggers: lista di (anno, mese, giorno, ora, minuti, tipo, intervallo)."""
    var = b""
    for s in (app, par, cart, aut, com):
        var += struct.pack("<H", len(s) + 1) + (s + "\0").encode("utf-16-le")
    var += struct.pack("<H", 0)                     # dati utente (lunghezza 0)
    var += struct.pack("<H", 0)                     # riservato (lunghezza 0)
    var += struct.pack("<H", len(triggers))
    for (a0, m0, g0, ore, minuti, tipo, interv) in triggers:
        blocco = struct.pack("<HHHHHHHHHHIIII", 48, 0, a0, m0, g0, 0, 0, 0, ore, minuti, 0, interv, 0, tipo) + b"\0" * 12
        var += blocco[:10] if tronca_trigger else blocco
    fisso = bytearray(68)
    struct.pack_into("<HH", fisso, 20, off_nome, 70)
    struct.pack_into("<IIIII", fisso, 32, 0x20, 0, 0, stato, flag)
    if ultimo:
        struct.pack_into("<8H", fisso, 52, *ultimo)
    return bytes(fisso) + struct.pack("<H", 0) + var


def scrivi(base: Path, rel: str, dati: bytes) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(dati)


class ProvaAttivitaPianificate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.cartella = base / "caso"
        caso = casodb.apri(cls.cartella, crea=True)
        caso.imposta("fuso", FUSO)                  # il parser richiede_fuso
        caso.chiudi()
        cls.ing = base / "ingresso"
        i = cls.ing
        T = "Windows/System32/Tasks"
        scrivi(i, f"{T}/Completa", b"\xff\xfe" + TASK_COMPLETA.encode("utf-16-le"))        # UTF-16 con BOM
        scrivi(i, "Windows/SysWOW64/Tasks/Disabilitata", TASK_DISABILITATA.encode("utf-8"))  # UTF-8 semplice
        scrivi(i, f"{T}/Minima", TASK_MINIMA.encode("utf-16-le"))                          # UTF-16-LE senza BOM
        scrivi(i, f"{T}/ConBom", b"\xef\xbb\xbf" + TASK_CON_BOM.encode("utf-8"))           # UTF-8 con BOM
        scrivi(i, f"{T}/NonTask", NON_TASK.encode("utf-8"))                                # radice != Task -> errore
        scrivi(i, f"{T}/Doctype", DOCTYPE.encode("utf-8"))                                 # DOCTYPE -> errore
        scrivi(i, f"{T}/Rotta", ROTTA)                                                     # XML malformato -> errore
        scrivi(i, "Windows/Tasks/valida.job", crea_job())
        scrivi(i, "Windows/Tasks/corta.job", b"\x00" * 40)                                 # < 70 byte -> errore
        scrivi(i, "Windows/Tasks/offset.job", crea_job(off_nome=10))                       # offset non valido -> errore
        scrivi(i, "Windows/Tasks/troncata.job", crea_job(tronca_trigger=True))             # trigger troncato -> errore

        cls.proc = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(cls.cartella),
                                   "--ingresso", str(cls.ing), "--ambito", "prova"],
                                  capture_output=True, text=True, timeout=600)
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def hit(self):
        return {json.loads(r[0])["Name"]: json.loads(r[0]) for r in self.caso.db.execute(
            "SELECT campi FROM v_hit WHERE artefatto = 'Scheduled Tasks' ORDER BY hit_id")}

    def test_riepilogo(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        r = json.loads([x for x in self.proc.stdout.splitlines() if x.startswith("{")][-1])
        self.assertEqual((r["parser"], r["stato"]), ("attivita-pianificate", "riuscita"))
        self.assertEqual(r["n_hit"], 5)                                 # Completa, Disabilitata, Minima, ConBom, valida.job
        self.assertEqual(r["hit_per_tipo"], {"Scheduled Tasks": 5})

    def test_errori(self):
        rotti = {r[0] for r in self.caso.db.execute(
            "SELECT dove FROM v_errori WHERE livello = 'errore'")}
        for nome in ("NonTask", "Doctype", "Rotta", "corta.job", "offset.job", "troncata.job"):
            self.assertIn(nome, rotti, rotti)

    def test_xml_completa(self):
        c = self.hit()["Completa"]
        self.assertEqual(c["Formato"], "xml")
        self.assertEqual(c["Author"], "PC-PROVA\\mario")
        self.assertEqual(c["Run As"], "PC-PROVA\\mario")
        self.assertEqual(c["Privilege Level"], "HighestAvailable")
        self.assertEqual(c["Status"], "Ready")
        self.assertEqual(c["Hidden"], "true")
        self.assertEqual(c["Origine"], "Installer esempio")
        self.assertEqual(c["URI"], "\\ProvaCompleta")
        self.assertEqual(json.loads(c["Command"]), ["C:\\Programmi\\prova.exe"])     # senza le virgolette
        self.assertEqual(json.loads(c["Argomenti"]), ["/a /b"])
        self.assertEqual(json.loads(c["Cartella di lavoro"]), ["C:\\Programmi"])
        self.assertIn("BootTrigger:", c["Triggers"])                                 # trigger senza figli
        self.assertIn("CalendarTrigger/StartBoundary:", c["Triggers"])
        self.assertIn("Priority: 7", c["Run Options"])
        self.assertTrue(c["Created Date/Time - Local Time (yyyy-mm-dd)"].startswith("2020-01-01T09:00:00"))  # CET->UTC

    def test_xml_disabilitata(self):
        c = self.hit()["Disabilitata"]
        self.assertEqual(c["Status"], "Disabled")
        self.assertNotIn("Author", c)                                                # RegistrationInfo senza Author
        self.assertEqual(c["Run As"], "BUILTIN\\Administrators")                      # GroupId
        self.assertIn("Title: Avviso", c["Actions"])                                 # azione non-Exec
        self.assertEqual(c["Created Date/Time - Local Time (yyyy-mm-dd)"], "2020-03-01T11:00:00.000000Z")  # +01:00

    def test_xml_minima(self):
        c = self.hit()["Minima"]
        self.assertNotIn("Author", c)                                                # nessun RegistrationInfo
        self.assertEqual(json.loads(c["Command"]), ["C:\\Windows\\system32\\cmd.exe"])

    def test_job(self):
        c = self.hit()["valida.job"]
        self.assertEqual(c["Formato"], "job")
        self.assertEqual(c["Status"], "Ready")
        self.assertEqual(c["Author"], "Autore Job")
        self.assertEqual(json.loads(c["Command"]), ["C:\\tools\\job.exe"])
        self.assertIn("CalendarTrigger/ScheduleByDay/Repetition/Interval: PT15M", c["Triggers"])
        self.assertIn("Last Run Date/Time - Local Time (yyyy-mm-dd)", c)

    def test_rilancio_senza_doppioni(self):
        self.caso.chiudi()
        r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(self.cartella),
                            "--ingresso", str(self.ing), "--ambito", "prova"], capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stderr)
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        n = self.caso.db.execute("SELECT count(*) FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id "
                                 "WHERE t.nome='Scheduled Tasks'").fetchone()[0]
        self.assertEqual(n, 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
