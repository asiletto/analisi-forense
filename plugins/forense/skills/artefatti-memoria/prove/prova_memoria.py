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
import contextlib
import importlib.util
import io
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
    "windows.dlllist": [
        {"PID": 301, "Process": "prova.exe", "Base": 0x400000, "Size": 65536, "Name": "prova.exe",
         "Path": "C:\\Programmi\\Esempio\\prova.exe", "LoadTime": None, "LoadCount": 65535, FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Base": 0x77000000, "Size": 1048576, "Name": "esempio.dll",
         "Path": "C:\\Programmi\\Esempio\\esempio.dll", "LoadTime": "2020-03-05T09:30:02+00:00", "LoadCount": 2,
         FIGLI: []},
        {"PID": 300, "Process": "wscript.exe", "Base": 0x76000000, "Size": 4096, "Name": "N/A", "Path": "N/A",
         "LoadTime": "2020-03-05T09:30:01+00:00", "LoadCount": 1, FIGLI: []},
    ],
    "windows.handles": [
        {"PID": 301, "Process": "prova.exe", "Offset": 9000, "HandleValue": 8, "Type": "File",
         "GrantedAccess": 0x120089, "Name": "\\Device\\HarddiskVolume1\\Esempio\\dati.txt", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Offset": 9001, "HandleValue": 12, "Type": "File",
         "GrantedAccess": 1, "Name": "", FIGLI: []},                                  # senza nome: scartato
        {"PID": 301, "Process": "prova.exe", "Offset": 9002, "HandleValue": 16, "Type": "Key",
         "GrantedAccess": 9, "Name": "MACHINE\\SOFTWARE\\ESEMPIO", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Offset": 9003, "HandleValue": 20, "Type": "Mutant",
         "GrantedAccess": 0x1f0001, "Name": "Esempio_Mutex", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Offset": 9004, "HandleValue": 24, "Type": "Event",
         "GrantedAccess": 3, "Name": "Evento", FIGLI: []},                            # tipo non utile
        {"PID": 300, "Process": "wscript.exe", "Offset": 9005, "HandleValue": 28, "Type": "Process",
         "GrantedAccess": 0x1fffff, "Name": "prova.exe Pid 301", FIGLI: []},
    ],
    "windows.registry.hivelist": [
        {"Offset": 0xfffff8a000010000, "FileFullPath": "", FIGLI: []},
        {"Offset": 0xfffff8a000020000, "FileFullPath": "\\SystemRoot\\System32\\Config\\SOFTWARE", FIGLI: []},
        {"Offset": 0xfffff8a000030000, "FileFullPath": "\\??\\C:\\Users\\utente\\ntuser.dat", FIGLI: []},
    ],
    "windows.registry.printkey": [
        {"Hive Offset": 0xfffff8a000010000, "Key": "[NONAME]\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
         "Last Write Time": None, "Name": None, "Type": "Key", "Data": "", "Volatile": None, FIGLI: []},
        {"Hive Offset": 0xfffff8a000020000,
         "Key": "\\SystemRoot\\System32\\Config\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
         "Last Write Time": "2020-03-04T08:00:00+00:00", "Name": "Esempio", "Type": "REG_SZ",
         "Data": "\"C:\\Programmi\\Esempio\\esempio.exe\" /avvio", "Volatile": False, FIGLI: []},
        {"Hive Offset": 0xfffff8a000020000,                                            # doppione: stessa chiave e valore
         "Key": "\\SystemRoot\\System32\\Config\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
         "Last Write Time": "2020-03-04T08:00:00+00:00", "Name": "Esempio", "Type": "REG_SZ",
         "Data": "\"C:\\Programmi\\Esempio\\esempio.exe\" /avvio", "Volatile": False, FIGLI: []},
        {"Hive Offset": 0xfffff8a000030000,
         "Key": "\\??\\C:\\Users\\utente\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
         "Last Write Time": "2020-03-05T07:00:00+00:00", "Name": "Aggiorna", "Type": "REG_SZ",
         "Data": "C:\\Temp\\a.bat", "Volatile": False, FIGLI: []},
        {"Hive Offset": 0xfffff8a0000f0000,                                            # hive sconosciuto alla hivelist
         "Key": "\\??\\C:\\Altro\\x.dat\\Software\\Run", "Last Write Time": None, "Name": "Altro",
         "Type": "REG_SZ", "Data": "altro.exe", "Volatile": False, FIGLI: []},
    ],
    "windows.registry.userassist": [
        {"Hive Name": "\\??\\C:\\Users\\utente\\ntuser.dat", "Hive Offset": 1, "Name": None, "Type": "Key",
         "Last Write Time": "2020-03-05T07:00:00+00:00", "Path": "Count", FIGLI: [
             {"Hive Name": "\\??\\C:\\Users\\utente\\ntuser.dat", "Hive Offset": 1, "Name": "esempio.exe",
              "Count": 3, "Focus Count": 5, "Time Focused": "0:01:30", "Last Updated": "2020-03-05T06:00:00+00:00",
              "Last Write Time": "2020-03-05T07:00:00+00:00", "Raw Data": "00 11", "Type": "Value", FIGLI: []}]},
    ],
    "windows.filescan": [
        {"Offset": 0x1000, "Name": "\\Device\\HarddiskVolume1\\Programmi\\Esempio\\esempio.exe", FIGLI: []},
        {"Offset": 0x2000, "Name": "\\Device\\HarddiskVolume1\\Temp\\a.vbs", FIGLI: []},
        {"Offset": 0x3000, "Name": None, FIGLI: []},
    ],
    "windows.envars": [
        {"PID": 300, "Process": "wscript.exe", "Block": "0x1", "Variable": "TEMP", "Value": "C:\\Temp", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Block": "0x2", "Variable": "TEMP", "Value": "C:\\Temp", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Block": "0x2", "Variable": "TEMP", "Value": "C:\\Temp", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Block": "0x2", "Variable": "ESEMPIO_PASSWORD", "Value": "NonUnSegreto1", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Block": "0x2", "Variable": "VUOTA", "Value": "", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "Block": "0x2", "Variable": None, "Value": "senza nome", FIGLI: []},
    ],
    "windows.getsids": [
        {"PID": 4, "Process": "System", "SID": "S-1-5-18", "Name": "Local System", FIGLI: []},
        {"PID": 301, "Process": "prova.exe", "SID": "S-1-5-21-1-2-3-1001", "Name": None, FIGLI: []},
    ],
    "windows.sessions": [
        {"Session ID": 1, "Session Type": "Console", "Process ID": 300, "Process": "wscript.exe",
         "User Name": "ESEMPIO\\utente", "Create Time": "2020-03-05T09:00:00+00:00", FIGLI: []},
        {"Session ID": None, "Session Type": None, "Process ID": 4, "Process": "System", "User Name": None,
         "Create Time": None, FIGLI: []},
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
    "linux.lsmod": [
        {"Offset": 0xffffffffc0000000, "Module Name": "esempio_mod", "Code Size": 16384, "Taints": "OE",
         "Load Arguments": "", "File Output": None, FIGLI: []},
        {"Offset": 0xffffffffc0010000, "Module Name": "altro_mod", "Code Size": 8192, "Taints": "",
         "Load Arguments": "debug=1", "File Output": None, FIGLI: []},
    ],
    "linux.hidden_modules": [
        {"Offset": 0xffffffffc0010000, "Module Name": "altro_mod", "Code Size": 8192, "Taints": "",
         "Load Arguments": "", "File Output": None, FIGLI: []},                      # già in lsmod: non è nascosto
        {"Offset": 0xffffffffc0020000, "Module Name": "nascosto_mod", "Code Size": 4096, "Taints": "OE",
         "Load Arguments": "", "File Output": None, FIGLI: []},
    ],
    "linux.check_modules": [],
    "linux.lsof": [
        {"PID": 900, "Process": "bash", "FD": 0, "Path": "/dev/pts/0", "Type": "CHR", "Inode": 3, "Mode": "crw--w----",
         "Size": 0, "Modified": "2020-03-05T09:00:00+00:00", "Accessed": "2020-03-05T09:00:01+00:00", FIGLI: []},
        {"PID": 900, "Process": "bash", "FD": 255, "Path": "/home/utente/esempio.sh", "Type": "REG", "Inode": 77,
         "Mode": "-rw-r--r--", "Size": 120, "Modified": "2020-03-04T09:00:00+00:00", "Accessed": None, FIGLI: []},
        {"PID": 900, "Process": "bash", "FD": 3, "Path": "socket:[1234]", "Type": "SOCK", "Inode": 1234, FIGLI: []},
        {"PID": 900, "Process": "bash", "FD": 4, "Path": "anon_inode:[eventpoll]", "Type": None, "Inode": 1, FIGLI: []},
        {"PID": 900, "Process": "bash", "FD": 5, "Path": None, "Type": "REG", "Inode": 2, FIGLI: []},
    ],
    "linux.envars": [
        {"PID": 900, "PPID": 1, "COMM": "bash", "KEY": "HOME", "VALUE": "/home/utente", FIGLI: []},
        {"PID": 950, "PPID": 900, "COMM": "nc", "KEY": "HOME", "VALUE": "/home/utente", FIGLI: []},
        {"PID": 950, "PPID": 900, "COMM": "nc", "KEY": "ESEMPIO_TOKEN", "VALUE": "abcdef", FIGLI: []},
    ],
    "linux.check_syscall": [
        {"Table Address": 1, "Table Name": "64bit", "Index": 0, "Handler Address": 10,
         "Handler Symbol": "__x64_sys_read", FIGLI: []},
        {"Table Address": 1, "Table Name": "64bit", "Index": 1, "Handler Address": 20,
         "Handler Symbol": "UNKNOWN", FIGLI: []},
        {"Table Address": 1, "Table Name": "64bit", "Index": 2, "Handler Address": 30,
         "Handler Symbol": "gestore_esempio", FIGLI: []},
    ],
    "linux.tty_check": [
        {"Name": "tty1", "Address": 100, "Module": "__kernel__", "Symbol": "n_tty_receive_buf", FIGLI: []},
        {"Name": "tty2", "Address": 200, "Module": "esempio_mod", "Symbol": "gestore", FIGLI: []},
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
        self.assertEqual(r["hit_per_tipo"], {
            "Memoria - Sistema": 1, "Memoria - Processi": 4, "Memoria - Connessioni di rete": 2,
            "Memoria - Servizi": 2, "Memoria - Regioni malfind": 2, "Memoria - DLL caricate": 3,
            "Memoria - Hive del registro": 3, "Memoria - Avvio automatico (registro)": 3,
            "Memoria - UserAssist (registro)": 1, "Memoria - File in cache": 2,
            "Memoria - Variabili d'ambiente": 3, "Memoria - SID dei processi": 2, "Memoria - Sessioni": 2})
        self.assertEqual(r["n_errori"], 0)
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
        self.assertEqual(r["hit_per_tipo"], {
            "Memoria - Processi": 3, "Memoria - Connessioni di rete": 1, "Memoria - Comandi bash": 1,
            "Memoria - Regioni malfind": 1, "Memoria - Moduli del kernel": 3, "Memoria - File aperti": 2,
            "Memoria - Variabili d'ambiente": 2, "Memoria - Indizi rootkit": 3})
        self.assertEqual(r["n_errori"], 0)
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

    def test_windows_metadati(self):
        scrivi(self.base / "ris", WINDOWS)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris")
        self.assertEqual(codice, 0, err)
        dll = {(d["Processo"], d.get("Nome della DLL")): d for d, _ in self.hit("Memoria - DLL caricate")}
        d = dll[("prova.exe", "esempio.dll")]
        self.assertEqual((d["Base"], d["Dimensione"], d["Percorso"], d["Ora di caricamento"]),
                         ("0x77000000", 1048576, "C:\\Programmi\\Esempio\\esempio.dll", "2020-03-05T09:30:02.000000Z"))
        self.assertNotIn("Ora di caricamento", dll[("prova.exe", "prova.exe")])      # senza ora: nessuna data
        self.assertNotIn("Percorso", dll[("wscript.exe", None)])
        self.assertEqual(sum(1 for (proc, _) in dll if proc == "prova.exe"), 2)
        hive = {h["Offset"]: h for h, _ in self.hit("Memoria - Hive del registro")}
        self.assertEqual(hive["0xfffff8a000020000"]["Percorso"], "\\SystemRoot\\System32\\Config\\SOFTWARE")
        self.assertNotIn("Percorso", hive["0xfffff8a000010000"])
        avvio = {a["Valore"]: a for a, _ in self.hit("Memoria - Avvio automatico (registro)")}
        self.assertEqual(set(avvio), {"Esempio", "Aggiorna", "Altro"})                # chiavi senza valore e doppioni scartati
        e = avvio["Esempio"]
        self.assertEqual((e["Chiave"], e["Hive"]), ("Microsoft\\Windows\\CurrentVersion\\Run",
                                                    "\\SystemRoot\\System32\\Config\\SOFTWARE"))
        self.assertEqual((e["Comando"], e["Ultima scrittura della chiave"]),
                         ('"C:\\Programmi\\Esempio\\esempio.exe" /avvio', "2020-03-04T08:00:00.000000Z"))
        self.assertEqual(avvio["Aggiorna"]["Chiave"], "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")
        self.assertNotIn("Hive", avvio["Altro"])
        (u, _), = self.hit("Memoria - UserAssist (registro)")
        self.assertEqual((u["Programma"], u["Conteggio"], u["Conteggio in primo piano"], u["Ultima esecuzione"]),
                         ("esempio.exe", 3, 5, "2020-03-05T06:00:00.000000Z"))
        self.assertNotIn("Raw Data", u)
        file = {f["Nome del file"]: f for f, _ in self.hit("Memoria - File in cache")}
        self.assertEqual(set(file), {"esempio.exe", "a.vbs"})
        self.assertEqual(file["a.vbs"]["Offset"], "0x2000")
        env = {a["Variabile"]: a for a, _ in self.hit("Memoria - Variabili d'ambiente")}
        self.assertEqual(env["TEMP"]["Numero di processi"], 2)
        self.assertEqual(json.loads(env["TEMP"]["Processi"]), ["wscript.exe (300)", "prova.exe (301)"])
        self.assertEqual((env["ESEMPIO_PASSWORD"]["Valore"], env["ESEMPIO_PASSWORD"]["Valore omesso"]), ("[omesso]", "sì"))
        self.assertNotIn("NonUnSegreto1", json.dumps(env))
        self.assertNotIn("Valore omesso", env["TEMP"])
        sid = {a["PID"]: a for a, _ in self.hit("Memoria - SID dei processi")}
        self.assertEqual((sid[4]["SID"], sid[4]["Account"]), ("S-1-5-18", "Local System"))
        self.assertNotIn("Account", sid[301])
        ses = {a["PID"]: a for a, _ in self.hit("Memoria - Sessioni")}
        self.assertEqual((ses[300]["Sessione"], ses[300]["Utente"], ses[300]["Creata"]),
                         (1, "ESEMPIO\\utente", "2020-03-05T09:00:00.000000Z"))

    def test_handle_solo_con_opzione(self):
        scrivi(self.base / "ris", WINDOWS)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--handle")
        self.assertEqual(codice, 0, err)
        self.assertEqual(r["hit_per_tipo"]["Memoria - Handle"], 4)                    # File con nome, Key, Mutant, Process
        tipi = {h["Tipo"]: h for h, _ in self.hit("Memoria - Handle")}
        self.assertEqual(set(tipi), {"File", "Key", "Mutant", "Process"})
        self.assertEqual((tipi["Mutant"]["Nome"], tipi["Mutant"]["Accesso"], tipi["Mutant"]["Handle"]),
                         ("Esempio_Mutex", "0x1f0001", "0x14"))

    def test_senza_parti(self):
        scrivi(self.base / "ris", WINDOWS)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--senza", "dll,filescan", "--senza", "registro",
                                "--senza", "envars,sid,sessioni,malfind")
        self.assertEqual(codice, 0, err)
        self.assertEqual(set(r["hit_per_tipo"]), {"Memoria - Sistema", "Memoria - Processi",
                                                  "Memoria - Connessioni di rete", "Memoria - Servizi"})
        codice, _, err = esegui(self.caso, self.dump, self.base / "ris", "--senza", "dll,inesistente")
        self.assertEqual(codice, 2)
        self.assertIn("parte sconosciuta", err)

    def test_metadati_mancanti_sono_errori_per_plugin(self):
        ris = {k: v for k, v in WINDOWS.items() if k in ("windows.info", "windows.pslist", "windows.psscan",
                                                         "windows.cmdline", "windows.netscan", "windows.svcscan")}
        scrivi(self.base / "ris", ris)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--senza", "malfind")
        self.assertEqual(codice, 0, err)
        dove = {d for _, _, d in self.errori()}
        self.assertEqual(dove, {"windows.dlllist", "windows.registry.hivelist", "windows.registry.printkey",
                                "windows.registry.userassist", "windows.filescan", "windows.envars",
                                "windows.getsids", "windows.sessions"})

    def test_linux_metadati(self):
        scrivi(self.base / "ris", LINUX)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris")
        self.assertEqual(codice, 0, err)
        mod = {m["Modulo"]: m for m, _ in self.hit("Memoria - Moduli del kernel")}
        self.assertEqual({k: v["Nascosto"] for k, v in mod.items()},
                         {"esempio_mod": "no", "altro_mod": "no", "nascosto_mod": "sì"})
        self.assertEqual(json.loads(mod["altro_mod"]["Visto da"]), ["lsmod", "hidden_modules"])
        self.assertEqual((mod["nascosto_mod"]["Indirizzo"], mod["nascosto_mod"]["Dimensione"]), ("0xffffffffc0020000", 4096))
        self.assertEqual(mod["altro_mod"]["Argomenti di caricamento"], "debug=1")
        lsof = {f["Percorso"]: f for f, _ in self.hit("Memoria - File aperti")}
        self.assertEqual(set(lsof), {"/dev/pts/0", "/home/utente/esempio.sh"})        # niente socket, anon_inode, senza percorso
        f = lsof["/home/utente/esempio.sh"]
        self.assertEqual((f["PID"], f["Descrittore"], f["Tipo"], f["Dimensione"], f["Modificato"]),
                         (900, 255, "REG", 120, "2020-03-04T09:00:00.000000Z"))
        env = {a["Variabile"]: a for a, _ in self.hit("Memoria - Variabili d'ambiente")}
        self.assertEqual(json.loads(env["HOME"]["Processi"]), ["bash (900)", "nc (950)"])
        self.assertEqual((env["ESEMPIO_TOKEN"]["Valore"], env["ESEMPIO_TOKEN"]["Valore omesso"]), ("[omesso]", "sì"))
        rk = {(a["Controllo"], a["Voce"]): a for a, _ in self.hit("Memoria - Indizi rootkit")}
        self.assertEqual(set(rk), {("tabella delle chiamate di sistema", "64bit #1"),
                                   ("tabella delle chiamate di sistema", "64bit #2"), ("gestori dei tty", "tty2")})
        self.assertEqual(rk[("tabella delle chiamate di sistema", "64bit #1")]["Simbolo"], "UNKNOWN")
        self.assertEqual(rk[("gestori dei tty", "tty2")]["Modulo"], "esempio_mod")

    def test_linux_plugin_con_nome_nuovo_e_errori(self):
        ris = {k: v for k, v in LINUX.items() if k not in ("linux.hidden_modules", "linux.check_syscall", "linux.lsmod")}
        ris["linux.malware.hidden_modules"] = LINUX["linux.hidden_modules"]          # il nome dei plugin cambia tra versioni
        scrivi(self.base / "ris", ris)
        codice, r, err = esegui(self.caso, self.dump, self.base / "ris", "--senza", "lsof,envars,malfind")
        self.assertEqual(codice, 0, err)
        mod = {m["Modulo"]: m["Nascosto"] for m, _ in self.hit("Memoria - Moduli del kernel")}
        self.assertEqual(mod, {"altro_mod": "sì", "nascosto_mod": "sì"})              # senza lsmod nessun modulo è visibile
        dove = {d for liv, _, d in self.errori() if liv == "errore"}
        self.assertEqual(dove, {"linux.lsmod", "linux.check_syscall"})                # un plugin fallito è un errore, non un'assenza
        self.assertEqual(r["hit_per_tipo"]["Memoria - Indizi rootkit"], 1)             # solo tty: syscall mancante

    def test_dump_lime_arm_errore_chiaro(self):
        lime = self.base / "arm.lime"
        banner = b"Linux version 6.1.0-18-arm64 (debian-kernel@lists.debian.org) (gcc-12) #1 SMP Debian 6.1.76-1\x00"
        lime.write_bytes(b"EMiL" + b"\x00" * 100 + banner + b"\x00" * 5000)
        p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(self.caso), "--ingresso", str(lime),
                            "--simboli", str(self.base)], capture_output=True, text=True)      # niente --risultati: il vero percorso
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout.strip().splitlines()[-1])["n_hit"], 0)
        (liv, msg, dove), = [e for e in self.errori() if e[0] == "errore"]
        self.assertIn("kernel Linux ARM non supportato", msg)
        self.assertEqual(dove, "arm.lime")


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


class ProvaInProcesso(unittest.TestCase):
    """Stesse esecuzioni di sopra ma nello stesso processo (misura della copertura) e i percorsi senza --risultati."""

    @classmethod
    def setUpClass(cls):
        cls.m = carica_script()

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.dump = self.base / "PC.mem"
        self.dump.write_bytes(b"\x00" * 4096)

    def tearDown(self):
        self._d.cleanup()

    def lancia(self, *extra, risultati=True, caso="caso"):
        m = self.m
        argv = ["--caso", str(self.base / caso), "--ingresso", str(self.dump), *extra]
        if risultati:
            argv += ["--risultati", str(self.base / "ris")]
        m.crea_caso_se_manca(argv)
        uscita = io.StringIO()
        with contextlib.redirect_stdout(uscita):
            codice = m.parser_comune.avvia(str(SCRIPT), m.elabora, m.VERSIONE,
                                           aggiungi_argomenti=m.aggiungi_argomenti, argv=argv)
        return codice, json.loads(uscita.getvalue().strip().splitlines()[-1])

    def test_windows_e_linux_complete(self):
        scrivi(self.base / "ris", {**WINDOWS, **LINUX})
        codice, r = self.lancia("--sistema", "windows", "--handle")
        self.assertEqual((codice, r["n_errori"]), (0, 0))
        self.assertEqual(r["hit_per_tipo"]["Memoria - Handle"], 4)
        self.assertEqual(r["hit_per_tipo"]["Memoria - Avvio automatico (registro)"], 3)
        codice, r = self.lancia("--sistema", "linux", caso="linux")
        self.assertEqual((codice, r["n_errori"], r["nota"]), (0, 0, "dump linux"))
        self.assertEqual(r["hit_per_tipo"]["Memoria - Indizi rootkit"], 3)
        codice, r = self.lancia("--senza", "moduli,lsof,envars,rootkit,malfind", "--sistema", "linux", caso="linux2")
        self.assertNotIn("Memoria - Moduli del kernel", r["hit_per_tipo"])

    def test_plugin_rotti_e_sistema_automatico(self):
        scrivi(self.base / "ris", {**LINUX, "linux.lsof": [], "linux.envars": []}, rotti=("linux.lsmod", "linux.tty_check"))
        codice, r = self.lancia()
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_errori"], 2)                     # lsmod e tty_check; hidden_modules e check_modules ci sono

    def test_banner_e_diagnosi(self):
        m = self.m
        f = self.base / "x.raw"
        (self.base / "vuoto").write_bytes(b"")
        self.assertIsNone(m.banner_linux(self.base / "vuoto"))
        f.write_bytes(b"Linux version senza numero\x00" + b"\x00" * 100)
        self.assertIsNone(m.banner_linux(f))
        arm = b"Linux version 6.1.0-18-arm64 (debian-kernel@lists.debian.org) (gcc-12) #1 SMP\x00"
        f.write_bytes(b"\x00" * 1000 + arm)
        self.assertEqual(m.banner_linux(f, blocco=300), arm[:-1].decode())      # a cavallo di due blocchi
        self.assertTrue(m.kernel_arm(m.banner_linux(f)))
        self.assertFalse(m.kernel_arm("Linux version 6.1.0-57-amd64 (x86_64-linux-gnu-gcc aarch64-cross)"))
        self.assertFalse(m.kernel_arm(None))
        self.assertIn("ARM non supportato", m.spiega_non_riconosciuto(f))
        f.write_bytes(b"Linux version 6.1.0-57-amd64 (debian-kernel) #1 SMP\x00")
        self.assertIn("senza profilo", m.spiega_non_riconosciuto(f))
        f.write_bytes(b"\x00" * 100)
        self.assertEqual(m.spiega_non_riconosciuto(f), "")
        self.assertEqual(m.spiega_non_riconosciuto(self.base / "inesistente"), "")

    def test_percorso_vero_senza_risultati_con_volatility_finto(self):
        """Senza --risultati: il motivo del rifiuto (banner del kernel) finisce nell'errore; con ELF x86 senza profilo."""
        m = self.m
        self.dump.write_bytes(b"\x7fELF" + b"\x00" * 64 + b"Linux version 6.1.0-57-amd64 (debian-kernel) #1\x00")
        ko = mock.Mock(returncode=1, stdout="", stderr="Volatility 3 Framework 2.28\nUnsatisfied requirement x\n")
        with mock.patch.object(m.subprocess, "run", return_value=ko):
            codice, r = self.lancia(risultati=False)
        self.assertEqual((codice, r["n_hit"], r["n_errori"]), (0, 0, 1))
        caso = casodb.apri(self.base / "caso", sola_lettura=True)
        msg = caso.db.execute("SELECT messaggio FROM errore WHERE livello = 'errore'").fetchone()[0]
        caso.chiudi()
        self.assertIn("senza profilo", msg)
        self.assertTrue((self.base / "caso" / "log" / "memoria-PC.mem.log").is_file())


class ProvaFunzioniMetadati(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = carica_script()

    def test_valori_vuoti_e_ruoli(self):
        m = self.m
        self.assertIsNone(m.handle({"Type": "File", "Name": ""}))
        self.assertIsNone(m.handle({"Type": "Event", "Name": "x"}))
        self.assertIsNone(m.userassist({"Name": None}))
        self.assertIsNone(m.file_in_cache({"Name": None}))
        self.assertIsNone(m.file_aperto({"Path": "socket:[1]", "Type": None}))
        self.assertIsNone(m.indizio_syscall({"Handler Symbol": "__x64_sys_read"}))
        self.assertEqual(m.indizio_syscall({"Handler Symbol": "xyz", "Table Name": "64bit", "Index": 5})["Motivo"],
                         "gestore che non è una funzione sys_*")
        self.assertIsNone(m.indizio_tty({"Module": "__kernel__", "Symbol": "n_tty_receive_buf"}))
        self.assertEqual(m.indizio_tty({"Module": "__kernel__", "Symbol": "UNKNOWN", "Name": "t"})["Voce"], "t")
        self.assertEqual(m.file_in_cache({"Name": "C:\\\\"})["Nome del file"], None)
        self.assertEqual(m.salti(mock.Mock(senza=["dll, lsof", ""], senza_malfind=True)), {"dll", "lsof", "malfind"})
        self.assertEqual(m.salti(mock.Mock(senza=None, senza_malfind=False)), set())
        self.assertEqual(m.nome_facoltativo("dll,lsof"), "dll,lsof")
        # i campi dei nuovi tipi hanno ruoli che il database conosce (la prova con il database vero li definisce tutti)
        self.assertEqual(m.variabili_ambiente([{"Variable": "X", "Value": None, "Process": None, "PID": None}])[0]["Processi"],
                         ["? (None)"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
