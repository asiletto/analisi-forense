# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser memoria con output JSON di Volatility inventati (nessun dump, nessun dato reale).

    uv run plugins/forense/skills/artefatti-memoria/prove/prova_memoria.py

Il parser si lancia dalla riga di comando con --risultati: legge i JSON come se li avesse prodotti
Volatility, quindi la prova non ha bisogno di un dump né dei simboli. Le funzioni pure (appiattimento,
valori, riga di comando di Volatility, errori di Volatility) si provano importando lo script.
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-memoria" / "scripts" / "memoria.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

FIGLI = "__children"

WINDOWS = {
    "windows.info": [
        {"Variable": "Kernel Base", "Value": "0xf80000000000", FIGLI: []},
        {"Variable": "Symbols", "Value": "jar:file:/x/windows.zip!windows/ntkrnlmp.pdb/ABCDEF-1.json.xz", FIGLI: []},
        {"Variable": "Is64Bit", "Value": "True", FIGLI: []},
        {"Variable": "NTBuildLab", "Value": "7601.99999.amd64fre.win7sp1", FIGLI: []},
        {"Variable": "CSDVersion", "Value": "1", FIGLI: []},
        {"Variable": "Major/Minor", "Value": "15.7601", FIGLI: []},
        {"Variable": "KeNumberProcessors", "Value": "2", FIGLI: []},
        {"Variable": "SystemTime", "Value": "2020-03-05 10:00:00+00:00", FIGLI: []},
    ],
    "windows.pslist": [
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset(V)": 1000, "Threads": 80, "Handles": 500,
         "SessionId": None, "Wow64": False, "CreateTime": "2020-03-05T09:00:00+00:00", "ExitTime": None,
         "File output": "Disabled", FIGLI: [
             {"PID": 300, "PPID": 4, "ImageFileName": "wscript.exe", "Offset(V)": 2000, "Threads": 8, "Handles": 300,
              "SessionId": 1, "Wow64": True, "CreateTime": "2020-03-05T09:30:00.123456+00:00", "ExitTime": None,
              FIGLI: []}]},
        {"PID": 301, "PPID": 300, "ImageFileName": "prova.exe", "Offset(V)": 3000, "Threads": 5, "Handles": 100,
         "SessionId": 1, "Wow64": True, "CreateTime": "2020-03-05T09:30:01+00:00", "ExitTime": None, FIGLI: []},
    ],
    "windows.psscan": [
        {"PID": 300, "PPID": 4, "ImageFileName": "wscript.exe", "Offset(V)": 77000, "Threads": 8, "Handles": 300,
         "SessionId": 1, "Wow64": True, "CreateTime": "2020-03-05T09:30:00.123456+00:00", "ExitTime": None, FIGLI: []},
        # stesso PID di un processo vivo ma altra ora di avvio: è un altro processo (PID riusato), terminato
        {"PID": 301, "PPID": 4, "ImageFileName": "vecchio.exe", "Offset(V)": 88000, "Threads": 0, "Handles": None,
         "SessionId": 0, "Wow64": False, "CreateTime": "2020-03-05T08:00:00+00:00",
         "ExitTime": "2020-03-05T08:05:00+00:00", FIGLI: []},
    ],
    "windows.cmdline": [
        {"PID": 4, "Process": "System", "Args": None, FIGLI: []},
        {"PID": 300, "Process": "wscript.exe", "Args": "wscript.exe //B C:\\Temp\\a.vbs", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Args": "  C:\\Temp\\prova.exe -x  ", FIGLI: []},
    ],
    "windows.netscan": [
        {"Proto": "TCPv4", "LocalAddr": "192.0.2.10", "LocalPort": 49217, "ForeignAddr": "192.0.2.66",
         "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 301, "Owner": "prova.exe", "Created": None,
         "Offset": 5000, FIGLI: []},
        {"Proto": "UDPv4", "LocalAddr": "0.0.0.0", "LocalPort": 137, "ForeignAddr": "*", "ForeignPort": 0,
         "State": None, "PID": 4, "Owner": "System", "Created": "2020-03-05T09:00:05+00:00", "Offset": 5100, FIGLI: []},
    ],
    "windows.svcscan": [
        {"Name": "Servizio", "Display": "Servizio di prova", "State": "SERVICE_RUNNING", "Start": "SERVICE_AUTO_START",
         "Type": "SERVICE_WIN32_OWN_PROCESS", "PID": 600, "Binary": "C:\\Windows\\servizio.exe -k",
         "Binary (Registry)": "%SystemRoot%\\servizio.exe -k", "Dll": None, "Offset": 10, "Order": 1, FIGLI: []},
        {"Name": "Servizio", "Display": "Servizio di prova", "State": "SERVICE_RUNNING", "Start": "SERVICE_AUTO_START",
         "Type": "SERVICE_WIN32_OWN_PROCESS", "PID": 600, "Binary": "C:\\Windows\\servizio.exe -k",
         "Binary (Registry)": "%SystemRoot%\\servizio.exe -k", "Dll": None, "Offset": 20, "Order": 1, FIGLI: []},
        {"Name": "Altro", "Display": "Altro servizio", "State": "SERVICE_STOPPED", "Start": "SERVICE_DEMAND_START",
         "Type": "SERVICE_KERNEL_DRIVER", "PID": None, "Binary": "\\Driver\\altro", "Dll": None, "Offset": 30, FIGLI: []},
    ],
    "windows.malfind": [
        {"PID": 301, "Process": "prova.exe", "Start VPN": 0x400000, "End VPN": 0x401fff,
         "Protection": "PAGE_EXECUTE_READWRITE", "Tag": "VadS", "PrivateMemory": 1, "CommitCharge": 2,
         "Hexdump": "4d 5a 90 00 03 00 00 00\n04 00", "Disasm": "…", FIGLI: []},
        {"PID": 300, "Process": "wscript.exe", "Start VPN": 0x500000, "End VPN": 0x500fff,
         "Protection": "PAGE_EXECUTE_READWRITE", "Tag": "VadS", "PrivateMemory": 1, "CommitCharge": 1,
         "Hexdump": "41 ba 80 00", "Disasm": "…", FIGLI: []},
    ],
}

LINUX = {
    "linux.pslist": [
        {"OFFSET (V)": 111, "PID": 1, "TID": 1, "PPID": 0, "COMM": "systemd", "UID": 0,
         "CREATION TIME": "2020-03-05T08:00:00+00:00", FIGLI: []},
        {"OFFSET (V)": 222, "PID": 900, "TID": 900, "PPID": 1, "COMM": "bash", "UID": 1000,
         "CREATION TIME": "2020-03-05T09:00:00+00:00", FIGLI: []},
    ],
    "linux.psscan": [
        {"OFFSET (P)": 9999, "PID": 950, "TID": 950, "PPID": 900, "COMM": "nc", "EXIT_STATE": "EXIT_DEAD", FIGLI: []},
        # come nei dump veri: la scansione rivede bash senza ora di avvio (stesso processo) e un suo thread
        {"OFFSET (P)": 7777, "PID": 900, "TID": 900, "PPID": 1, "COMM": "bash", "EXIT_STATE": "TASK_RUNNING", FIGLI: []},
        {"OFFSET (P)": 7778, "PID": 900, "TID": 901, "PPID": 1, "COMM": "bash", "EXIT_STATE": "TASK_RUNNING", FIGLI: []},
    ],
    "linux.psaux": [
        {"PID": 900, "PPID": 1, "COMM": "bash", "ARGS": "-bash", FIGLI: []},
    ],
    "linux.sockstat": [
        {"NetNS": 1, "Process Name": "sshd", "PID": 700, "TID": 700, "FD": 3, "Sock Offset": 4096, "Family": "AF_INET",
         "Type": "STREAM", "Proto": "TCP", "Source Addr": "0.0.0.0", "Source Port": 22, "Destination Addr": "0.0.0.0",
         "Destination Port": 0, "State": "LISTEN", "Filter": None, FIGLI: []},
        {"NetNS": 1, "Process Name": "systemd", "PID": 1, "TID": 1, "FD": 4, "Sock Offset": 8192, "Family": "AF_UNIX",
         "Type": "STREAM", "Proto": None, "Source Addr": "/run/systemd/notify", "State": "CONNECTED", FIGLI: []},
    ],
    "linux.bash": [
        {"PID": 900, "Process": "bash", "CommandTime": "2020-03-05T09:10:00+00:00", "Command": "nc -lvp 4444", FIGLI: []},
        {"PID": 900, "Process": "bash", "CommandTime": "2020-03-05T09:11:00+00:00", "Command": "", FIGLI: []},
    ],
    "linux.malfind": [
        {"PID": 950, "Process": "nc", "Start": 0x7f0000000000, "End": 0x7f0000001000, "Path": "Anonymous Mapping",
         "Protection": "rwx", "Hexdump": "7f 45 4c 46", "Disasm": "…", FIGLI: []},
    ],
}


def scrivi(cartella: Path, risultati: dict, rotti=()):
    cartella.mkdir(parents=True, exist_ok=True)
    for nome, righe in risultati.items():
        (cartella / f"{nome}.json").write_text("{ non è json" if nome in rotti else json.dumps(righe), encoding="utf-8")


def esegui(caso: Path, dump: Path, risultati: Path, *extra):
    r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(caso), "--ingresso", str(dump),
                        "--risultati", str(risultati), *extra], capture_output=True, text=True)
    return r.returncode, (json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else None), r.stderr


def carica_script():
    spec = importlib.util.spec_from_file_location("memoria", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class ProvaMemoria(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.caso = self.base / "caso"
        self.dump = self.base / "PC-PROVA.mem"
        self.dump.write_bytes(b"\x00" * 4096)             # i plugin non lo leggono: --risultati

    def tearDown(self):
        self._d.cleanup()

    def hit(self, artefatto):
        caso = casodb.apri(self.caso, sola_lettura=True)
        righe = [(json.loads(r[0]), r[1]) for r in caso.db.execute(
            "SELECT v.campi, h.recuperato FROM v_hit v JOIN hit h USING(hit_id) WHERE v.artefatto = ?", (artefatto,))]
        caso.chiudi()
        return righe

    def errori(self):
        caso = casodb.apri(self.caso, sola_lettura=True)
        r = [(x[0], x[1], x[2]) for x in caso.db.execute("SELECT livello, messaggio, dove FROM errore")]
        caso.chiudi()
        return r

    def test_windows_completo_e_rilancio(self):
        scrivi(self.base / "ris", WINDOWS)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris")      # il caso non esiste: viene creato
        self.assertEqual(codice, 0, err)
        self.assertEqual(r["stato"], "riuscita")
        self.assertEqual(r["nota"], "dump windows")
        self.assertEqual(r["hit_per_tipo"], {"Memoria - Sistema": 1, "Memoria - Processi": 4,
                                             "Memoria - Connessioni di rete": 2, "Memoria - Servizi": 2,
                                             "Memoria - Regioni malfind": 2})
        (s, _), = self.hit("Memoria - Sistema")
        self.assertEqual(s["Ora di sistema"], "2020-03-05T10:00:00.000000Z")
        self.assertEqual((s["64 bit"], s["Processori"], s["Simboli del kernel"]), ("sì", 2, "ntkrnlmp.pdb"))
        proc = {(p["Nome del processo"], p["PID"]): (p, rec) for p, rec in self.hit("Memoria - Processi")}
        ws, rec = proc[("wscript.exe", 300)]                       # figlio di System in __children, visto due volte
        self.assertEqual(json.loads(ws["Visto da"]), ["pslist", "psscan"])
        self.assertEqual(ws["Ora di avvio"], "2020-03-05T09:30:00.123456Z")
        self.assertEqual((ws["Offset virtuale"], ws["Offset fisico"]), ("0x7d0", "0x12cc8"))
        self.assertEqual(ws["Riga di comando"], "wscript.exe //B C:\\Temp\\a.vbs")
        self.assertEqual(rec, 0)
        self.assertEqual(proc[("prova.exe", 301)][0]["Riga di comando"], "C:\\Temp\\prova.exe -x")
        vecchio, rec = proc[("vecchio.exe", 301)]                  # solo scansione: recuperato, senza riga di comando
        self.assertEqual((json.loads(vecchio["Visto da"]), rec), (["psscan"], 1))
        self.assertNotIn("Riga di comando", vecchio)
        self.assertEqual(vecchio["Ora di termine"], "2020-03-05T08:05:00.000000Z")
        self.assertNotIn("Riga di comando", proc[("System", 4)][0])
        rete = {c["Porta remota"]: c for c, _ in self.hit("Memoria - Connessioni di rete")}
        self.assertEqual((rete[4444]["Indirizzo remoto"], rete[4444]["Processo"]), ("192.0.2.66", "prova.exe"))
        self.assertEqual(rete[0]["Creata"], "2020-03-05T09:00:05.000000Z")
        regioni = {m["PID"]: m for m, _ in self.hit("Memoria - Regioni malfind")}
        self.assertEqual((regioni[301]["Intestazione MZ"], regioni[300]["Intestazione MZ"]), ("sì", "no"))
        self.assertEqual(regioni[301]["Inizio"], "0x400000")
        self.assertNotIn("Hexdump", regioni[301])
        # rilancio: stessi conteggi, nessun doppione
        codice, r2, err = esegui(self.caso, self.dump, self.base / "ris")
        self.assertEqual((codice, r2["n_hit"]), (0, r["n_hit"]), err)
        caso = casodb.apri(self.caso, sola_lettura=True)
        self.assertEqual(caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], r["n_hit"])
        self.assertTrue(caso.leggi("memoria").endswith("PC-PROVA.mem"))
        tl = caso.db.execute("SELECT count(*) FROM v_timeline WHERE artefatto = 'Memoria - Processi'").fetchone()[0]
        caso.chiudi()
        self.assertGreaterEqual(tl, 4)                              # avvii (e termine) dei processi in timeline

    def test_plugin_rotto_o_mancante_non_ferma_gli_altri(self):
        ris = dict(WINDOWS)
        del ris["windows.netscan"]                                  # netscan assente e netstat pure: due errori
        scrivi(self.base / "ris", ris, rotti=("windows.svcscan",))
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris")
        self.assertEqual(codice, 0, err)
        self.assertEqual(r["n_errori"], 3)
        self.assertEqual(r["hit_per_tipo"]["Memoria - Processi"], 4)
        dove = {d for _, _, d in self.errori()}
        self.assertEqual(dove, {"windows.netscan", "windows.netstat", "windows.svcscan"})

    def test_senza_malfind(self):
        scrivi(self.base / "ris", WINDOWS)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--senza-malfind")
        self.assertEqual(codice, 0, err)
        self.assertNotIn("Memoria - Regioni malfind", r["hit_per_tipo"])

    def test_linux_dopo_windows_non_riconosciuto(self):
        scrivi(self.base / "ris", LINUX)                            # niente windows.info: auto prova Linux
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris")
        self.assertEqual(codice, 0, err)
        self.assertEqual(r["nota"], "dump linux")
        self.assertEqual(r["hit_per_tipo"], {"Memoria - Processi": 3, "Memoria - Connessioni di rete": 1,
                                             "Memoria - Comandi bash": 1, "Memoria - Regioni malfind": 1})
        self.assertEqual(r["n_avvisi"], 1)                          # non è Windows (con --risultati niente avviso sui simboli)
        proc = {p["Nome del processo"]: (p, rec) for p, rec in self.hit("Memoria - Processi")}
        self.assertEqual((proc["bash"][0]["UID"], proc["bash"][0]["Riga di comando"]), (1000, "-bash"))
        self.assertEqual(proc["bash"][0]["Ora di avvio"], "2020-03-05T09:00:00.000000Z")
        self.assertEqual((proc["nc"][1], proc["nc"][0]["Offset fisico"]), (1, "0x270f"))
        self.assertEqual(json.loads(proc["bash"][0]["Visto da"]), ["pslist", "psscan"])   # niente doppione, thread saltato
        self.assertEqual((proc["bash"][1], proc["bash"][0]["Offset fisico"]), (0, "0x1e61"))
        (c, _), = self.hit("Memoria - Connessioni di rete")         # il socket UNIX è escluso
        self.assertEqual((c["Protocollo"], c["Porta locale"], c["Stato"], c["Processo"]), ("TCP", 22, "LISTEN", "sshd"))
        (b, _), = self.hit("Memoria - Comandi bash")
        self.assertEqual((b["Comando"], b["Ora del comando"]), ("nc -lvp 4444", "2020-03-05T09:10:00.000000Z"))
        (m, _), = self.hit("Memoria - Regioni malfind")
        self.assertEqual((m["Intestazione MZ"], m["File mappato"], m["Protezione"]), ("no", "Anonymous Mapping", "rwx"))

    def test_windows_esplicito_non_riconosciuto(self):
        scrivi(self.base / "ris", LINUX)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--sistema", "windows")
        self.assertEqual(codice, 0, err)
        self.assertEqual((r["n_hit"], r["n_errori"]), (0, 1))
        self.assertIn("dump non riconosciuto", self.errori()[-1][1])

    def test_linux_senza_lista_dei_processi(self):
        scrivi(self.base / "ris", {"linux.psscan": LINUX["linux.psscan"]})
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--sistema", "linux")
        self.assertEqual(codice, 0, err)
        self.assertEqual(r["n_hit"], 0)
        self.assertTrue(any("dump non riconosciuto" in m for _, m, _ in self.errori()))


class ProvaFunzioni(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = carica_script()

    def test_appiattisci_e_valori(self):
        m = self.m
        righe = list(m.appiattisci([{"a": 1, FIGLI: [{"a": 2, FIGLI: [{"a": 3}]}]}, "spazzatura"]))
        self.assertEqual([r["a"] for r in righe], [1, 2, 3])
        self.assertTrue(all(FIGLI not in r for r in righe))
        self.assertEqual(m.prendi({"x": "N/A", "y": "-", "z": 5}, "x", "y", "z"), 5)
        self.assertIsNone(m.prendi({}, "x"))
        self.assertEqual((m.intero("0x10"), m.intero("12"), m.intero(True), m.intero("boh"), m.intero(None)),
                         (16, 12, 1, None, None))
        self.assertEqual((m.esadecimale(255), m.esadecimale(None)), ("0xff", None))
        self.assertEqual((m.si_no(None), m.si_no("True"), m.si_no(False)), (None, "sì", "no"))
        self.assertIsNone(m.data(12345))
        self.assertEqual((m.inizia_con_mz(None), m.inizia_con_mz("  "), m.inizia_con_mz("4d\n5a 00")), (None, None, "sì"))
        self.assertIsNone(m.valori_sistema([])["Simboli del kernel"])
        self.assertEqual(m.valori_sistema([{"Variable": "Symbols", "Value": "nome.json"}])["Simboli del kernel"],
                         "nome.json")

    def test_comando_vol(self):
        m = self.m
        a = mock.Mock(rete=False, simboli=["~/simboli", "/altri"])
        cmd = m.comando_vol(a, Path("/d/x.mem"), "windows.pslist")
        self.assertEqual(cmd[:2], [sys.executable, "-c"])
        self.assertIn("--offline", cmd)
        self.assertEqual(cmd[cmd.index("-s") + 1], str(Path("~/simboli").expanduser()))
        self.assertEqual(cmd[-3:], ["-f", "/d/x.mem", "windows.pslist"])
        a.rete = True
        self.assertNotIn("--offline", m.comando_vol(a, Path("/d/x.mem"), "p"))

    def test_esegui_plugin_vero_con_subprocess_finto(self):
        m = self.m
        a = mock.Mock(rete=False, simboli=[], risultati=None)
        with tempfile.TemporaryDirectory() as t:
            log = Path(t) / "log" / "v.log"
            ok = mock.Mock(returncode=0, stdout=json.dumps([{"PID": 1, FIGLI: []}]), stderr="Volatility 3 Framework 2.28\n")
            with mock.patch.object(m.subprocess, "run", return_value=ok):
                self.assertEqual(m.esegui_plugin(a, Path("x.mem"), "windows.pslist", log), [{"PID": 1}])
            ko = mock.Mock(returncode=1, stdout="", stderr="Volatility 3 Framework 2.28\nUnsatisfied requirement x\n")
            with mock.patch.object(m.subprocess, "run", return_value=ko):
                with self.assertRaisesRegex(m.ErroreVol, "Unsatisfied requirement"):
                    m.esegui_plugin(a, Path("x.mem"), "windows.pslist", log)
            muto = mock.Mock(returncode=2, stdout="", stderr="")
            with mock.patch.object(m.subprocess, "run", return_value=muto):
                with self.assertRaisesRegex(m.ErroreVol, "uscita 2"):
                    m.esegui_plugin(a, Path("x.mem"), "p", None)
            strano = mock.Mock(returncode=0, stdout='{"non": "elenco"}', stderr="")
            with mock.patch.object(m.subprocess, "run", return_value=strano):
                with self.assertRaisesRegex(m.ErroreVol, "inattesa"):
                    m.esegui_plugin(a, Path("x.mem"), "p", None)
            self.assertIn("### windows.pslist (uscita 1)", log.read_text())


if __name__ == "__main__":
    unittest.main(verbosity=1)
