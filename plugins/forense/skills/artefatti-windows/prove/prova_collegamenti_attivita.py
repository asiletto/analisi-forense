# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova dei parser `collegamenti`, `attivita-pianificate` e `app-sistema` con dati sintetici.

    uv run plugins/forense/skills/artefatti-windows/prove/prova_collegamenti_attivita.py

Costruisce in codice: file .lnk (con LinkInfo e blocco tracker), una jump list automatica (contenitore OLE minimo
con DestList versione 6 e collegamento incorporato), una personalizzata, attività pianificate XML (UTF-16, con
scostamento e senza, rotte, con DOCTYPE) e un .job, un ActivitiesCache.db con WAL non vuoto, un wpndatabase.db con
un record cancellato ma ancora nel file, MPLog e MPDetection di Defender, un Preferito .url, la cronologia di
PowerShell e un index.dat di Office. Lancia ogni parser come lo lancerebbe l'orchestratore e controlla hit, campi,
avvisi ed errori, poi rilancia per verificare che non ci siano doppioni.
Non provati qui: shell item (Percorso dagli elementi shell) e cartelle Startup (leggono la tabella `sorgente`).
"""
import json
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"
FT_2020 = 132223104000000000            # 2020-01-01T00:00:00Z
SEC = 10_000_000
APP = "Users/mario/AppData"


# ---------------------------------------------------------------- costruttori

def crea_lnk(percorso: str, argomenti: str = "", etichetta: str = "SISTEMA", seriale: int = 0x1234ABCD,
             nodo: bytes = bytes.fromhex("aabbccddeeff"), macchina: str = "pc-prova") -> bytes:
    flag = 0x02 | 0x08 | 0x80 | (0x20 if argomenti else 0)
    intest = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046")
    intest += struct.pack("<IIQQQIiIH", flag, 0x20, FT_2020, FT_2020 + 2 * SEC, FT_2020 + SEC, 4096, 0, 1, 0) + b"\0" * 10
    vol = struct.pack("<IIII", 16 + len(etichetta) + 1, 3, seriale, 16) + etichetta.encode() + b"\0"
    loc = percorso.encode() + b"\0"
    o_vol = 28
    o_loc = o_vol + len(vol)
    o_suf = o_loc + len(loc)
    li = struct.pack("<IIIIIII", o_suf + 1, 0x1C, 1, o_vol, o_loc, 0, o_suf) + vol + loc + b"\0"
    dati = intest + li
    rel = ".\\x.exe"
    dati += struct.pack("<H", len(rel)) + rel.encode("utf-16-le")
    if argomenti:
        dati += struct.pack("<H", len(argomenti)) + argomenti.encode("utf-16-le")
    # tempo dell'UUID v1 = 2020-01-01T00:00:00Z
    t = FT_2020 + 0x01B21DD213814000 - 116444736000000000
    u = uuid.UUID(fields=(t & 0xFFFFFFFF, (t >> 32) & 0xFFFF, ((t >> 48) & 0x0FFF) | 0x1000, 0x80, 0x01, int.from_bytes(nodo, "big")))
    tracker = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + macchina.encode().ljust(16, b"\0")
    tracker += b"\x11" * 16 + u.bytes_le + b"\x22" * 16 + u.bytes_le
    return dati + tracker + struct.pack("<I", 0)


def crea_cfb(flussi: dict[str, bytes]) -> bytes:
    """Contenitore OLE (CFB v3) minimo: tutti i flussi nel mini stream (< 4096 byte ciascuno, in totale < 8 KiB)."""
    FINE, LIBERO = 0xFFFFFFFE, 0xFFFFFFFF
    mini, voci, minifat = bytearray(), [], []
    for nome, dati in flussi.items():
        n = max(1, -(-len(dati) // 64))
        primo = len(mini) // 64
        mini += dati.ljust(n * 64, b"\0")
        minifat += [primo + i + 1 for i in range(n - 1)] + [FINE]
        voci.append((nome, primo, len(dati)))
    assert len(minifat) <= 128 and len(voci) <= 3
    n_ms = max(1, -(-len(mini) // 512))
    mini = bytes(mini).ljust(n_ms * 512, b"\0")
    fat = [0xFFFFFFFD, FINE, FINE] + [3 + i + 1 for i in range(n_ms - 1)] + [FINE]
    fat += [LIBERO] * (128 - len(fat))
    minifat += [LIBERO] * (128 - len(minifat))

    def voce(nome, tipo, sx, dx, figlio, inizio, dim):
        n16 = nome.encode("utf-16-le") + b"\0\0" if nome else b""
        return (n16.ljust(64, b"\0") + struct.pack("<HBBIII", len(n16), tipo, 1, sx, dx, figlio)
                + b"\0" * 16 + struct.pack("<IQQIQ", 0, 0, 0, inizio, dim))
    dirs = [voce("Root Entry", 5, LIBERO, LIBERO, 1, 3, len(mini))]
    for i, (nome, primo, dim) in enumerate(voci):
        dirs.append(voce(nome, 2, LIBERO, i + 2 if i + 1 < len(voci) else LIBERO, LIBERO, primo, dim))
    while len(dirs) < 4:
        dirs.append(voce("", 0, LIBERO, LIBERO, LIBERO, 0, 0))
    intest = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    intest += struct.pack("<IIIIIIIII", 0, 1, 2, 0, 4096, 1, 1, FINE, 0)
    intest += struct.pack("<I", 0) + struct.pack("<I", LIBERO) * 108
    assert len(intest) == 512, len(intest)
    return intest + struct.pack("<128I", *fat) + struct.pack("<128I", *minifat) + b"".join(dirs) + mini


def destlist_v6(voci: list[tuple[int, str, int, int, int]]) -> bytes:
    """voci = (entry id, percorso, conteggio, pin, FILETIME)."""
    d = struct.pack("<II", 6, len(voci)) + b"\0" * 24
    for eid, percorso, conteggio, pin, ft in voci:
        e = bytearray(130)
        e[72:72 + 7] = b"pc-prova"[:7]
        struct.pack_into("<I", e, 88, eid)
        struct.pack_into("<f", e, 96, 1.5)
        struct.pack_into("<QI", e, 100, ft, pin)
        struct.pack_into("<I", e, 116, conteggio)
        p16 = percorso.encode("utf-16-le")
        struct.pack_into("<H", e, 128, len(percorso))
        d += bytes(e[:130]) + p16 + b"\0" * 4
    return d


def task_xml(autore="Autore Prova", data="2020-01-01T10:00:00", comando="C:\\Programmi\\prova.exe", argomenti="/a /b") -> bytes:
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>{autore}</Author><Date>{data}</Date><Description>Attivita di prova</Description><URI>\\ProvaTask</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger><StartBoundary>2020-02-01T08:00:00</StartBoundary></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>PC-PROVA\\mario</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>"{comando}"</Command><Arguments>{argomenti}</Arguments></Exec></Actions>
</Task>"""
    return b"\xff\xfe" + xml.encode("utf-16-le")


def crea_job() -> bytes:
    app, par, cart, aut, com = ("C:\\tools\\job.exe", "-x", "C:\\tools", "Autore Job", "Commento job")
    var = b""
    for s in (app, par, cart, aut, com):
        var += struct.pack("<H", len(s) + 1) + (s + "\0").encode("utf-16-le")
    var += struct.pack("<H", 0) + struct.pack("<H", 0) + struct.pack("<H", 1)
    var += struct.pack("<HHHHHHHHHHIIII", 48, 0, 2020, 3, 4, 0, 0, 0, 9, 30, 0, 0, 0, 1) + b"\0" * 12
    fisso = bytearray(68)
    struct.pack_into("<HH", fisso, 20, 70, 70 + len(var) - 48 - 2)
    struct.pack_into("<IIIII", fisso, 32, 0x20, 0, 0, 0x00041301, 0x100)
    return bytes(fisso) + struct.pack("<H", 0) + var          # 68 byte fissi, contatore delle istanze, poi la parte variabile


def scrivi(base: Path, rel: str, dati: bytes | str, enc: str = "utf-8") -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(dati if isinstance(dati, bytes) else dati.encode(enc))
    return p


TOAST_VIVO = '<toast launch="app://x"><visual><binding template="ToastGeneric"><text id="1">Titolo vivo</text><text id="2">Sotto vivo</text><text>Terzo</text></binding></visual></toast>'
TOAST_RESIDUO = '<toast><visual><binding template="ToastGeneric"><text id="1">Titolo residuo</text><text id="2">Sotto residuo</text></binding></visual></toast>'


def crea_wpn(percorso: Path):
    con = sqlite3.connect(percorso)
    con.execute("CREATE TABLE NotificationHandler(RecordId INTEGER PRIMARY KEY, PrimaryId TEXT)")
    con.execute('CREATE TABLE Notification("Order" INTEGER PRIMARY KEY, Id INTEGER, HandlerId INTEGER, ActivityId BLOB, Type TEXT, Payload BLOB, '
                'Tag TEXT, "Group" TEXT, ExpiryTime INTEGER, ArrivalTime INTEGER, DataVersion INTEGER, PayloadType TEXT, BootId INTEGER, ExpiresOnReboot INTEGER)')
    con.execute("INSERT INTO NotificationHandler VALUES (70000, 'Prova.App')")
    def ins(ordine, xml, arrivo):
        con.execute("INSERT INTO Notification VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (ordine, 300 + ordine, 70000, bytes([ordine] * 16), "toast", xml.encode(), "tag", "gruppo",
                     FT_2020 + 100 * SEC, arrivo, 1, "xml", 5, 0))
    ins(1, TOAST_VIVO, FT_2020 + 10 * SEC)
    ins(2, TOAST_RESIDUO, FT_2020 + 20 * SEC)
    ins(3, TOAST_VIVO.replace("vivo", "vivo2"), FT_2020 + 30 * SEC)
    con.commit()
    prima = percorso.read_bytes()
    con.execute("DELETE FROM Notification WHERE \"Order\" = 2")
    con.commit()
    con.close()
    dopo = bytearray(percorso.read_bytes())
    q = prima.find(b"Titolo residuo")
    inizio = prima.rfind(b"toast", 0, q - 40)          # il campo Type precede il payload
    for i in range(max(0, inizio - 80), inizio):       # ripristina i byte iniziali della cella, sovrascritti dal blocco libero
        dopo[i] = prima[i]
    percorso.write_bytes(bytes(dopo))


def crea_activities(percorso: Path):
    """Database con tutte le righe solo nel WAL (nessun checkpoint): si copiano db e -wal con la connessione aperta."""
    tmp = percorso.with_suffix(".tmp")
    con = sqlite3.connect(tmp)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE Activity(Id BLOB, AppId TEXT, ActivityType INTEGER, StartTime INTEGER, EndTime INTEGER, CreatedInCloud INTEGER, "
                "LastModifiedTime INTEGER, LastModifiedOnClient INTEGER, ExpirationTime INTEGER, IsLocalOnly INTEGER, Tag TEXT, \"Group\" TEXT, "
                "ActivityStatus INTEGER, PlatformDeviceId TEXT, Payload BLOB, ClipboardPayload BLOB)")
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    g1, g2 = uuid.UUID("01234567-89ab-cdef-0123-456789abcdef"), uuid.UUID("fedcba98-7654-3210-fedc-ba9876543210")
    app = json.dumps([{"application": "C:\\Programmi\\prova.exe", "platform": "windows_win32"}, {"application": "prova.app", "platform": "host"}])
    payload = json.dumps({"appDisplayName": "Prova", "displayText": "relazione.docx", "contentUri": "file:///C:/Users/mario/relazione.docx",
                          "activeDurationSeconds": 42, "userTimezone": "Europe/Rome"})
    con.execute("INSERT INTO Activity VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (g1.bytes_le, app, 5, 1577836800, 1577836860, 1577836801, 1577836802, 1577836803, 1580515200, 1, "t", "g", 1, "dev", payload.encode(), None))
    clip = json.dumps([{"content": "dGVzdG8gYXBwdW50aQ==", "formatName": "Text"}])
    con.execute("INSERT INTO Activity VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (g2.bytes_le, app, 10, 1577837000, 1577837060, None, 1577837001, 1577837002, None, 0, None, None, 1, "dev", b"{}", clip.encode()))
    con.commit()
    assert Path(str(tmp) + "-wal").stat().st_size > 0
    shutil.copy2(tmp, percorso)
    shutil.copy2(str(tmp) + "-wal", str(percorso) + "-wal")
    con.close()
    for e in ("", "-wal", "-shm"):
        Path(str(tmp) + e).unlink(missing_ok=True)


# ---------------------------------------------------------------- prova

class ProvaCollegamentiAttivita(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.cartella = base / "caso"
        casodb.apri(cls.cartella, crea=True).chiudi()
        cls.ing = base / "ingresso"
        i = cls.ing
        # collegamenti
        scrivi(i, "Users/mario/AppData/Roaming/Microsoft/Windows/Recent/prova.lnk", crea_lnk("C:\\Dati\\prova.txt", "-a -b"))
        scrivi(i, "Users/mario/AppData/Roaming/Microsoft/Windows/Recent/rotto.lnk", b"questo non e' un collegamento" * 5)
        lnk_inc = crea_lnk("C:\\Programmi\\app.exe", "/x")
        cfb = crea_cfb({"DestList": destlist_v6([(1, "C:\\Programmi\\app.exe", 7, 0xFFFFFFFF, FT_2020 + 5 * SEC), (2, "C:\\Dati\\b.txt", 3, 0, FT_2020)]),
                        "1": lnk_inc})
        scrivi(i, f"{APP}/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1b4dd67f29cb1962.automaticDestinations-ms", cfb)
        scrivi(i, f"{APP}/Roaming/Microsoft/Windows/Recent/CustomDestinations/aabbccddeeff0011.customDestinations-ms",
               b"\0" * 8 + crea_lnk("C:\\Programmi\\uno.exe", "/uno") + crea_lnk("C:\\Programmi\\due.exe") + b"\xab\xfb\xbf\xba")
        # attività
        scrivi(i, "Windows/System32/Tasks/Prova/Locale", task_xml())
        scrivi(i, "Windows/System32/Tasks/ConOffset", task_xml(data="2020-01-01T10:00:00+01:00", autore="Altro"))
        scrivi(i, "Windows/System32/Tasks/Rotta", b"<Task><non chiuso")
        scrivi(i, "Windows/System32/Tasks/Doctype", b'<?xml version="1.0"?><!DOCTYPE t [<!ENTITY e "x">]><Task>&e;</Task>')
        scrivi(i, "Windows/Tasks/prova.job", crea_job())
        # app di sistema
        (i / f"{APP}/Local/Microsoft/Windows/Notifications").mkdir(parents=True)
        crea_wpn(i / f"{APP}/Local/Microsoft/Windows/Notifications/wpndatabase.db")
        d = i / f"{APP}/Local/ConnectedDevicesPlatform/L.mario"
        d.mkdir(parents=True)
        crea_activities(d / "ActivitiesCache.db")
        sup = "ProgramData/Microsoft/Windows Defender/Support"
        scrivi(i, f"{sup}/MPLog-20200101-000000.log",
               "BEGIN BM telemetry\r\nImagePath: C:\\Dati\\sospetto.exe\r\nProcessID: 1234\r\n"
               f"ProcessCreationTime: {FT_2020}\r\nCreationTime: 01-01-2020 00:00:01\r\nThreatLevel: 2\r\nSigSha: abc123\r\nSessionID: 1\r\nEND BM telemetry\r\n"
               "2020-01-01T00:00:05.000 Detected threat: Prova-Test\r\n2020-01-01T00:00:06.000 riga ordinaria\r\n", "utf-16")
        scrivi(i, f"{sup}/MPDetection-20200101-000000.log",
               "2020-01-01T00:00:01.000 Service started\r\n2020-01-01T00:00:02.000 Version: Product 1.0\r\n", "utf-16")
        scrivi(i, "Users/mario/Favorites/Lavoro/Esempio.url",
               "[InternetShortcut]\r\nURL=https://esempio.org/pagina\r\nIconFile=https://esempio.org/favicon.ico\r\n"
               f"Modified={struct.pack('<Q', FT_2020).hex()}\r\n")
        scrivi(i, "Users/mario/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "whoami\r\n\r\nGet-Process\r\n")
        scrivi(i, "Users/mario/AppData/Roaming/Microsoft/Office/Recent/index.dat",
               f"[MRU]\r\nrelazione.docx=[F00000000][T{FT_2020:016X}][O00000000]*C:\\Users\\mario\\Documenti\\relazione.docx\r\nriga rotta\r\n", "utf-8")
        cls.esiti = {}
        for p in ("collegamenti", "attivita_pianificate", "app_sistema"):
            cls.esiti[p] = cls.lancia(p)
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def lancia(cls, p):
        r = subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / f"{p}.py"), "--caso", str(cls.cartella), "--ingresso", str(cls.ing), "--ambito", "prova"],
                           capture_output=True, text=True, timeout=600)
        return r

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def riepilogo(self, p):
        r = self.esiti[p]
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def hit(self, tipo):
        return [json.loads(r[0]) for r in self.caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (tipo,))]

    def errori(self, livello, parte):
        return [r[0] for r in self.caso.db.execute("SELECT dove FROM v_errori WHERE livello = ?", (livello,)) if parte in (r[0] or "")]

    def test_lnk(self):
        r = self.riepilogo("collegamenti")
        self.assertEqual(r["hit_per_tipo"], {"LNK Files": 1, "Jump Lists": 4})
        self.assertEqual(r["n_errori"], 1)
        self.assertEqual(self.errori("errore", "rotto.lnk"), ["rotto.lnk"])
        c = self.hit("LNK Files")[0]
        self.assertEqual(c["Linked Path"], "C:\\Dati\\prova.txt")
        self.assertEqual(c["Arguments"], "-a -b")
        self.assertEqual(c["Target File Created Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(c["Target File Last Modified Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:01.000000Z")
        self.assertEqual(c["Target File Last Accessed Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:02.000000Z")
        self.assertEqual((c["Volume Name"], c["Volume Serial Number"], c["Drive Type"]), ("SISTEMA", "1234ABCD", "DRIVE_FIXED"))
        self.assertEqual(c["Net Bios Name"], "pc-prova")
        self.assertEqual(c["MAC Address"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(c["Droid File ID - data UUID - UTC"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(c["Target Attributes"], " FILE_ATTRIBUTE_ARCHIVE ")
        self.assertEqual(c["Target File Size (Bytes)"], 4096)

    def test_jump_list(self):
        j = self.hit("Jump Lists")
        auto = [x for x in j if x["Jump List Type"] == "Automatic"]
        self.assertEqual(len(auto), 2)
        a = next(x for x in auto if x["Entry ID"] == 1)
        self.assertEqual((a["Access Count"], a["Pin Status"], a["Data"]), (7, "Not Pinned", "C:\\Programmi\\app.exe"))
        self.assertEqual(a["Last Access Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:05.000000Z")
        self.assertEqual((a["Linked Path"], a["Arguments"]), ("C:\\Programmi\\app.exe", "/x"))     # dal collegamento incorporato
        self.assertEqual(a["Versione del DestList"], 6)
        b = next(x for x in auto if x["Entry ID"] == 2)
        self.assertEqual((b["Access Count"], b["Pin Status"]), (3, "Pin order 1"))                 # senza flusso incorporato: solo DestList
        self.assertNotIn("Linked Path", b)
        cust = [x for x in j if x["Jump List Type"] == "Custom"]
        self.assertEqual(sorted(x["Linked Path"] for x in cust), ["C:\\Programmi\\due.exe", "C:\\Programmi\\uno.exe"])

    def test_attivita_pianificate(self):
        r = self.riepilogo("attivita_pianificate")
        self.assertEqual((r["n_ingressi"], r["n_hit"], r["n_errori"]), (5, 3, 2))
        self.assertEqual([e for e in sorted(self.errori("errore", "")) if e in ("Doctype", "Rotta")], ["Doctype", "Rotta"])
        t = {x["Name"]: x for x in self.hit("Scheduled Tasks")}
        loc = t["Locale"]
        self.assertEqual(loc["Author"], "Autore Prova")
        self.assertEqual(json.loads(loc["Command"]), ["C:\\Programmi\\prova.exe"])                              # senza virgolette
        self.assertEqual((loc["Run As"], loc["Privilege Level"], loc["Status"], loc["Hidden"]), ("PC-PROVA\\mario", "HighestAvailable", "Disabled", "true"))
        self.assertIn("LogonTrigger/Enabled: true", loc["Triggers"])
        self.assertIn("TimeTrigger/StartBoundary: 2020-02-01T08:00:00", loc["Triggers"])
        self.assertEqual(loc["Data di creazione (testo originale)"], "2020-01-01T10:00:00")
        self.assertEqual(loc["Created Date/Time - Local Time (yyyy-mm-dd)"], "2020-01-01T10:00:00")  # ora locale, fuso ignoto: resta com'è (niente Z)
        self.assertEqual(t["ConOffset"]["Created Date/Time - Local Time (yyyy-mm-dd)"], "2020-01-01T09:00:00.000000Z")
        self.assertTrue(any("fuso" in a for a in [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]))
        self.assertEqual(json.loads(t["prova.job"]["Command"]), ["C:\\tools\\job.exe"])
        self.assertEqual(t["prova.job"]["Formato"], "job")

    def test_cronologia_attivita_con_wal(self):
        r = self.riepilogo("app_sistema")
        self.assertEqual(r["hit_per_tipo"]["Windows Timeline Activity"], 2)                         # righe presenti solo nel WAL
        avvisi = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]
        self.assertTrue(any("-wal" in a for a in avvisi), avvisi)
        a = next(x for x in self.hit("Windows Timeline Activity") if x["Activity Type"] == "Open App/File/Page")
        self.assertEqual(a["Application Name"], "C:\\Programmi\\prova.exe")
        self.assertEqual(a["Platform"], "windows_win32")
        self.assertEqual(a["Activity ID"], "01234567-89ab-cdef-0123-456789abcdef")
        self.assertEqual(a["Start Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual((a["Focus (Seconds)"], a["Display Name"], a["Local Only"]), (42, "Prova", "True"))
        c = next(x for x in self.hit("Windows Timeline Activity") if x["Activity Type"] == "Clipboard")
        self.assertEqual(c["Contenuto degli appunti"], "testo appunti")
        self.assertEqual(c["Local Only"], "False")
        self.assertNotIn("Created In Cloud Date/Time - UTC (yyyy-mm-dd)", c)                       # NULL: nessun valore

    def test_centro_notifiche_e_residui(self):
        n = self.hit("Windows Notification Center")
        vivi = [x for x in n if x["Origine del record"].startswith("tabella")]
        res = [x for x in n if x["Origine del record"].startswith("record residuo")]
        self.assertEqual((len(vivi), len(res)), (2, 1))
        v = next(x for x in vivi if x["Title"] == "Titolo vivo")
        self.assertEqual((v["Subtext"], v["Message"], v["Applicazione"], v["Azione di apertura"]), ("Sotto vivo", "Terzo", "Prova.App", "app://x"))
        self.assertEqual(v["Received Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:10.000000Z")
        self.assertEqual(res[0]["Title"], "Titolo residuo")
        self.assertEqual(res[0]["Received Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:20.000000Z")
        rec = self.caso.db.execute("SELECT recuperato, meccanismo FROM v_hit WHERE artefatto = 'Windows Notification Center' AND campi LIKE '%Titolo residuo%'").fetchone()
        self.assertEqual(tuple(rec), (1, "carving"))

    def test_defender(self):
        r = self.riepilogo("app_sistema")
        self.assertEqual(r["hit_per_tipo"]["Windows Defender Logs"], 2)
        self.assertEqual(r["hit_per_tipo"]["Defender - Telemetria dei processi"], 1)
        self.assertEqual(r["hit_per_tipo"]["Defender - Eventi del log"], 3)                       # 1 di MPLog scelta + 2 di MPDetection
        b = self.hit("Defender - Telemetria dei processi")[0]
        self.assertEqual((b["Percorso dell'immagine"], b["ID del processo"], b["Livello di minaccia"]), ("C:\\Dati\\sospetto.exe", 1234, 2))
        self.assertEqual(b["Creazione del processo Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(b["Registrazione Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:01.000000Z")

    def test_preferiti_powershell_office(self):
        f = self.hit("Internet Explorer Favorites")[0]
        self.assertEqual((f["Favorite Name"], f["URL"], f["User"], f["Folder Structure"]), ("Esempio", "https://esempio.org/pagina", "mario", "Lavoro"))
        self.assertEqual(f["Modified Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(f["Icon URL"], "https://esempio.org/favicon.ico")
        self.assertEqual([x["Comando"] for x in self.hit("Cronologia comandi PowerShell")], ["whoami", "Get-Process"])
        self.assertEqual([x["Numero di riga"] for x in self.hit("Cronologia comandi PowerShell")], [1, 3])
        o = self.hit("Elementi recenti di Office")
        self.assertEqual(len(o), 1)
        self.assertEqual((o[0]["Nome"], o[0]["Percorso"], o[0]["Sezione"]), ("relazione.docx", "C:\\Users\\mario\\Documenti\\relazione.docx", "MRU"))
        self.assertEqual(o[0]["Ultimo accesso Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")
        self.assertEqual(self.riepilogo("app_sistema")["n_errori"], 1)                              # la riga rotta di index.dat

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        self.caso.chiudi()
        for p in ("collegamenti", "attivita_pianificate", "app_sistema"):
            self.assertEqual(self.lancia(p).returncode, 0)
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


if __name__ == "__main__":
    unittest.main(verbosity=1)
