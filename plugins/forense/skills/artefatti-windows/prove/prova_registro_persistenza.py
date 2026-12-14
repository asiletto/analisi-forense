# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova del parser `registro-persistenza` con dati sintetici (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_registro_persistenza.py

Costruisce (con il costruttore di hive di `prova_registro_utente.py`) un SYSTEM con servizi, KnownDLLs, Shim Cache
(AppCompatCache Windows 10), BootExecute, provider Winsock e monitor di stampa; un SOFTWARE con tutti i sottotipi
di avvio automatico basati su CLSID (Shell Service Objects, Credential provider e relativi filtri, Browser Helper
Object, gestori di menu contestuale e proprietà, overlay di icone, gestori di protocollo, Active Setup) risolti in
Classes\\CLSID, più Run/RunOnce, AppInit_DLLs, Winlogon e Drivers32; e un NTUSER.DAT con Run/RunOnce/AppInit per
utente. Più scenari d'errore (hive illeggibile, Shim Cache di formato ignoto, hive sporco). Lancia il parser dalla
riga di comando come l'orchestratore e controlla hit, campi ed errori. Date nel 2020, host pc-prova, nessun dato reale.
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import casodb   # noqa: E402
import registro_persistenza as rp   # noqa: E402
from prova_registro_utente import Chiave, crea_hive, crea_log_hvle, FT_2020   # noqa: E402

UTC = " Date/Time - UTC (yyyy-mm-dd)"
SEC = 10 ** 7

# CLSID usati dai vari gestori di avvio automatico
CL_SSO = "{AAAAAAAA-0000-0000-0000-000000000001}"
CL_CP = "{AAAAAAAA-0000-0000-0000-000000000002}"
CL_CPF = "{AAAAAAAA-0000-0000-0000-000000000003}"
CL_BHO = "{AAAAAAAA-0000-0000-0000-000000000004}"
CL_CTX = "{AAAAAAAA-0000-0000-0000-000000000005}"
CL_CTX2 = "{AAAAAAAA-0000-0000-0000-000000000006}"
CL_PROP = "{AAAAAAAA-0000-0000-0000-000000000007}"
CL_OVL = "{AAAAAAAA-0000-0000-0000-000000000008}"
CL_PROTO = "{AAAAAAAA-0000-0000-0000-000000000009}"
CL_AS = "{AAAAAAAA-0000-0000-0000-00000000000A}"


def appcompat_win10(voci):
    out = bytearray(struct.pack("<I", 0x30) + b"\0" * 0x2C)
    for percorso, ft in voci:
        p = percorso.encode("utf-16-le")
        corpo = struct.pack("<H", len(p)) + p + struct.pack("<Q", ft) + struct.pack("<I", 0)
        out += b"10ts" + b"\0\0\0\0" + struct.pack("<I", len(corpo)) + corpo
    return bytes(out)


def appcompat_win7(voci, a64=False):
    """AppCompatCache di Windows 7 / 2008 R2 (magia 0xBADC0FEE). Ogni voce occupa uno slot fisso (32/48 byte)."""
    n = len(voci)
    dim = 48 if a64 else 32
    testa = struct.pack("<II", 0xBADC0FEE, n) + b"\0" * (0x80 - 8)
    corpo = bytearray()
    stringhe = bytearray()
    base_str = 0x80 + n * dim
    for percorso, ft in voci:
        p = percorso.encode("utf-16-le")
        off = base_str + len(stringhe)
        stringhe += p
        if a64:
            ent = struct.pack("<HHIQQII", len(p), len(p), 0, off, ft, 0x2, 0)
        else:
            ent = struct.pack("<HHIQII", len(p), len(p), off, ft, 0x2, 0)
        corpo += ent + b"\0" * (dim - len(ent))            # riempimento fino allo slot
    return bytes(bytearray(testa) + corpo + stringhe)


def clsid_server(sw, clsid, percorso, ramo="Classes\\CLSID", sotto="InprocServer32", nome_clsid=None):
    k = sw.percorso(f"{ramo}\\{clsid}")
    if nome_clsid:
        k.sz("", nome_clsid)
    k.percorso(sotto).sz("", percorso)


def costruisci_system():
    r = Chiave("ROOT")
    r.percorso("Select").dword("Current", 1)
    cs = r.percorso("ControlSet001")
    # --- servizi
    dhcp = cs.percorso("Services\\Dhcp")
    dhcp.sz("ImagePath", r"%SystemRoot%\system32\svchost.exe -k LocalServiceNetworkRestricted -p").dword("Type", 32).dword("Start", 2)
    dhcp.sz("DisplayName", "Client DHCP").sz("ObjectName", "NT AUTHORITY\\LocalService").dword("ErrorControl", 1)
    dhcp.sz("Description", "Registra e aggiorna gli indirizzi IP").sz("Group", "TDI").dword("Tag", 3).dword("DelayedAutostart", 1)
    dhcp.val("DependOnService", 7, ("Tcpip\0Afd\0\0").encode("utf-16-le")).bin("FailureActions", b"\x01\x02\x03\x04")
    dhcp.percorso("Parameters").val("ServiceDll", 2, r"%SystemRoot%\system32\dhcpcore.dll".encode("utf-16-le") + b"\0\0").dword("ServiceDllUnloadOnStop", 1)
    cs.percorso("Services\\Rogue").sz("ImagePath", r'"C:\ProgramData\x y\rogue.exe" --silent').dword("Type", 16).dword("Start", 4).sz("FailureCommand", r"C:\r.exe")
    cs.percorso("Services\\Strano").sz("ImagePath", r"\SystemRoot\system32\drivers\strano.sys").dword("Type", 1).dword("Start", 0)
    cs.percorso("Services\\Utente").sz("ImagePath", r"C:\Windows\system32\userservice.exe").dword("Type", 96).dword("Start", 3)   # tipo "servizio utente"
    cs.percorso("Services\\SenzaImmagine").dword("Start", 3)                                   # senza ImagePath: saltato
    # --- KnownDLLs
    kd = cs.percorso("Control\\Session Manager\\KnownDLLs")
    kd.sz("kernel32", "kernel32.dll").sz("DllDirectory", r"%SystemRoot%\system32").sz("DllDirectory32", r"%SystemRoot%\syswow64")
    kd.bin("Vuoto", b"")                                                                        # valore vuoto: saltato
    # --- Shim Cache (Windows 10)
    cs.percorso("Control\\Session Manager\\AppCompatCache").bin(
        "AppCompatCache", appcompat_win10([(r"C:\Users\mario\Downloads\strumento.exe", FT_2020), (r"C:\Windows\system32\cmd.exe", FT_2020 + 60 * SEC)]))
    # --- BootExecute / SetupExecute / PlatformExecute
    sm = cs.percorso("Control\\Session Manager")
    sm.val("BootExecute", 7, ("autocheck autochk *\0\0").encode("utf-16-le"))
    sm.sz("SetupExecute", "setup.exe")
    sm.val("PlatformExecute", 7, ("a.exe\0b.exe\0\0").encode("utf-16-le"))
    # --- Winsock
    we = cs.percorso("Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries\\000000000001")
    we.sz("LibraryPath", r"%SystemRoot%\system32\mswsock.dll").sz("DisplayString", "Fornitore TCP/IP")
    we.bin("ProviderId", bytes(range(16))).dword("Enabled", 1).dword("Version", 1)
    cs.percorso("Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries\\000000000002").dword("Enabled", 0)   # senza LibraryPath: saltato
    # --- monitor di stampa
    cs.percorso("Control\\Print\\Monitors\\Monitor di prova").sz("Driver", "prova_mon.dll")
    cs.percorso("Control\\Print\\Monitors\\SenzaDriver")                                         # senza Driver: saltato
    return r


def costruisci_software():
    r = Chiave("ROOT")
    cv = r.percorso("Microsoft\\Windows\\CurrentVersion")
    cv.percorso("Run").sz("Agente", r'"C:\Program Files\Esempio\agente.exe" /silent').sz("", "").sz("Vuoto", "")  # default e valore vuoti: saltati
    cv.percorso("RunOnce").sz("Dopo", r"C:\Temp\dopo.exe")
    r.percorso("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run").sz("Agente32", r"C:\x\a32.exe")
    # AppInit_DLLs (64 e 32 bit)
    r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Windows").sz("AppInit_DLLs", r"C:\Temp\hook.dll").dword("LoadAppInit_DLLs", 1)
    r.percorso("WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows").sz("AppInit_DLLs", r"C:\Temp\hook32.dll").dword("LoadAppInit_DLLs", 0)
    # Winlogon
    r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Winlogon").sz("Userinit", r"C:\Windows\system32\userinit.exe,").sz("Shell", "explorer.exe")
    # Drivers32 (64 e 32 bit)
    r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Drivers32").sz("midimapper", "midimap.dll").sz("(default)", "")
    r.percorso("WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32").sz("wavemapper", "msacm32.drv")
    CV = "Microsoft\\Windows\\CurrentVersion"
    # Shell Service Objects (chiave = CLSID; percorso tra virgolette). Più due casi del ramo clsid_gestori:
    # chiave con CLSID nel valore predefinito e chiave senza alcun CLSID (saltata).
    sso = r.percorso(f"{CV}\\Explorer\\ShellServiceObjects")
    sso.sotto(CL_SSO)
    sso.sotto("DaValore").sz("", CL_SSO)
    sso.sotto("SenzaClsid").sz("", "niente")
    clsid_server(r, CL_SSO, r'"C:\Programmi\sso\sso.dll"', nome_clsid="Oggetto di servizio")
    # Credential provider: presente sia in Classes\CLSID sia in WOW6432Node (tutti=True → due hit)
    r.percorso(f"{CV}\\Authentication\\Credential Providers\\{CL_CP}")
    clsid_server(r, CL_CP, r"C:\Programmi\cp\cp.dll")
    clsid_server(r, CL_CP, r"C:\Programmi\cp\cp32.dll", ramo="Classes\\WOW6432Node\\CLSID")
    # Credential provider filter (solo LocalServer32)
    r.percorso(f"{CV}\\Authentication\\Credential Provider Filters\\{CL_CPF}")
    clsid_server(r, CL_CPF, r"C:\Programmi\cpf\cpf.exe", sotto="LocalServer32")
    # Browser Helper Object (extra_valori=True: i valori extra vanno nei metadati)
    bho = r.percorso(f"{CV}\\Explorer\\Browser Helper Objects\\{CL_BHO}")
    bho.sz("", "Oggetto di aiuto").dword("NoExplorer", 1)
    clsid_server(r, CL_BHO, r"C:\Programmi\bho\bho.dll")
    # Context menu handler: una chiave con nome CLSID, una con nome qualunque e CLSID nel valore predefinito,
    # una senza CLSID (saltata)
    cm = r.percorso(f"Classes\\*\\shellex\\ContextMenuHandlers")
    cm.sotto(CL_CTX)
    cm.sotto("Esempio").sz("", CL_CTX2)
    cm.sotto("SenzaClsid").sz("", "non-un-clsid")
    clsid_server(r, CL_CTX, r"C:\Programmi\ctx\ctx.dll")
    clsid_server(r, CL_CTX2, r"C:\Programmi\ctx\ctx2.dll")
    # Property sheet handler
    r.percorso(f"Classes\\txtfile\\shellex\\PropertySheetHandlers").sotto(CL_PROP)
    clsid_server(r, CL_PROP, r"C:\Programmi\prop\prop.dll")
    # un ProgID senza shellex (saltato) e la chiave CLSID da escludere
    r.percorso("Classes\\senzashellex").sz("", "x")
    r.percorso("Classes\\CLSID\\qualcosa")
    # Shell icon overlay
    r.percorso(f"{CV}\\Explorer\\ShellIconOverlayIdentifiers\\ OverlayProva").sz("", CL_OVL)
    clsid_server(r, CL_OVL, r"C:\Programmi\ovl\ovl.dll")
    # Protocol handler (tutti=True)
    r.percorso("Classes\\PROTOCOLS\\Handler\\about").sz("CLSID", CL_PROTO)
    r.percorso("Classes\\PROTOCOLS\\Handler\\senza").sz("x", "y")                                 # senza CLSID: saltato
    clsid_server(r, CL_PROTO, r"C:\Programmi\proto\proto.dll")
    # Active Setup: uno con StubPath, uno con CLSID da risolvere
    aset = r.percorso("Microsoft\\Active Setup\\Installed Components")
    aset.sotto("{11110000-0000-0000-0000-000000000001}").sz("", "Componente con stub").sz("StubPath", r"C:\Windows\stub.exe /q").dword("IsInstalled", 1)
    aset.sotto(CL_AS).sz("", "Componente con CLSID").dword("Enabled", 1)
    r.percorso("WOW6432Node\\Microsoft\\Active Setup\\Installed Components\\{11110000-0000-0000-0000-000000000002}").sz("StubPath", r"C:\Windows\stub32.exe")
    clsid_server(r, CL_AS, r"C:\Programmi\as\as.dll")
    return r


def costruisci_ntuser():
    r = Chiave("ROOT")
    r.percorso("Software\\Microsoft\\Windows\\CurrentVersion\\Run").sz("Utente", r"C:\Users\mario\AppData\x.exe -q")
    r.percorso("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce").sz("UnaVolta", r"C:\Users\mario\once.exe")
    r.percorso("Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run").sz("Utente32", r"C:\Users\mario\x32.exe")
    r.percorso("Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows").sz("AppInit_DLLs", r"C:\Users\mario\u.dll").dword("LoadAppInit_DLLs", 1)
    return r


def esegui(caso, ingresso, ambito="prova"):
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / "registro_persistenza.py"), "--caso", str(caso),
                           "--ingresso", str(ingresso), "--ambito", ambito], capture_output=True, text=True, timeout=600)


class ProvaFunzioniPure(unittest.TestCase):
    def test_shim_win10(self):
        formato, voci = rp.interpreta_appcompat(appcompat_win10([(r"C:\a\b.exe", FT_2020)]))
        self.assertIn("10", formato)
        self.assertEqual(voci[0]["percorso"], r"C:\a\b.exe")
        self.assertEqual(voci[0]["modificato"].iso, "2020-01-01T00:00:00.000000Z")

    def test_shim_win7(self):
        for a64 in (False, True):
            formato, voci = rp.interpreta_appcompat(appcompat_win7([(r"C:\a\b.exe", FT_2020)], a64=a64))
            self.assertIn("2008 R2", formato)
            self.assertEqual(voci[0]["percorso"], r"C:\a\b.exe")
            self.assertEqual(voci[0]["eseguito"], "True")

    def test_shim_errori(self):
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(b"\x00\x00")                                 # troppo corto
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(b"\x01\x00\x00\x00" + b"\0" * 40)            # formato ignoto
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(appcompat_win10([(r"C:\a.exe", FT_2020)])[:-6])   # voce win10 troncata
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(appcompat_win7([(r"C:\a.exe", FT_2020)])[:0x90])  # voce win7 oltre la fine

    def test_valore_testo_e_righe(self):
        self.assertIsNone(rp.valore_testo(None))
        self.assertEqual(rp.valore_testo(b"\x01\x02"), "0102")
        self.assertIsNone(rp.valore_testo(b""))
        self.assertEqual(rp.valore_testo(["a", "", "b"]), "a, b")
        self.assertEqual(rp.valore_testo(5), "5")
        self.assertTrue(rp.valore_testo(b"\xaa" * 100).endswith("…"))            # binario lungo troncato
        self.assertIn("Name: x", rp.righe({"Name": "x", "Bin": b"\x00", "Type": None}))

    def test_chiavi_mancanti_o_vuote(self):
        """Hive parziali (copie shadow, hive di un sistema appena installato, Windows vecchi): una chiave
        assente o un valore vuoto non producono voci e non sono un errore."""
        cs = "ControlSet001"
        vuoto = _HiveFinto({})
        self.assertEqual(list(rp.shim_cache(vuoto, cs)), [])
        # Windows XP/2003: la cache sta sotto AppCompatibility; qui senza il valore binario
        xp = _HiveFinto({rf"{cs}\Control\Session Manager\AppCompatibility": {"AppCompatCache": "non binario"}})
        self.assertEqual(list(rp.shim_cache(xp, cs)), [])
        dati = appcompat_win10([(r"C:\a\b.exe", FT_2020)])
        xp_ok = _HiveFinto({rf"{cs}\Control\Session Manager\AppCompatibility": {"AppCompatCache": dati}})
        self.assertEqual([v["File Path"] for v, _ in rp.shim_cache(xp_ok, cs)], [r"C:\a\b.exe"])

        a = rp.Avvio("SOFTWARE", vuoto, None)
        self.assertEqual(list(a.server("{AAAAAAAA-0000-0000-0000-000000000001}")), [])    # niente SOFTWARE
        self.assertEqual(list(a.appinit(r"Microsoft\Windows NT\CurrentVersion\Windows")), [])
        self.assertEqual(list(a.boot_execute(cs)), [])
        self.assertEqual(list(rp.Avvio("SOFTWARE", vuoto, vuoto).winlogon()), [])
        wl = _HiveFinto({r"Microsoft\Windows NT\CurrentVersion\Winlogon": {"Userinit": "", "Shell": "explorer.exe"}})
        voci = [v for v, _ in rp.Avvio("SOFTWARE", wl, wl).winlogon()]
        self.assertEqual([(v["Type"], v["File Path"]) for v in voci], [("Winlogon Shell", "explorer.exe")])
        ai = _HiveFinto({r"Microsoft\Windows NT\CurrentVersion\Windows": {"AppInit_DLLs": ""}})
        self.assertEqual(list(rp.Avvio("SOFTWARE", ai, ai).appinit(r"Microsoft\Windows NT\CurrentVersion\Windows")), [])


class _ChiaveFinta:
    def __init__(self, percorso):
        self.name = percorso.rsplit("\\", 1)[-1]


class _HiveFinto:
    """L'interfaccia di registro.Hive usata dai raccoglitori: chiave, valori, sottochiavi."""

    def __init__(self, chiavi: dict[str, dict]):
        self._c = chiavi

    def chiave(self, percorso):
        return _ChiaveFinta(percorso) if percorso in self._c else None

    def valori(self, k):
        return next(v for p, v in self._c.items() if p.rsplit("\\", 1)[-1] == k.name)

    def sottochiavi(self, base):
        return []


class ProvaParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.caso_dir, cls.ing = base / "caso", base / "ingresso"
        casodb.apri(cls.caso_dir, crea=True).chiudi()
        cfg = cls.ing / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        (cfg / "SYSTEM").write_bytes(crea_hive(costruisci_system(), "SYSTEM")[0])
        sw = bytearray(crea_hive(costruisci_software(), "SOFTWARE")[0])
        struct.pack_into("<I", sw, 4, struct.unpack_from("<I", sw, 8)[0] + 1)    # SOFTWARE sporco: avviso log
        (cfg / "SOFTWARE").write_bytes(bytes(sw))
        (cfg / "SOFTWARE.LOG1").write_bytes(crea_log_hvle(bytes(sw), 1, [(0, b"\x00" * 512)]))
        u = cls.ing / "Users" / "mario"
        u.mkdir(parents=True)
        nt = bytearray(crea_hive(costruisci_ntuser(), "NTUSER.DAT")[0])
        struct.pack_into("<I", nt, 4, struct.unpack_from("<I", nt, 8)[0] + 1)    # NTUSER sporco: avviso log
        (u / "NTUSER.DAT").write_bytes(bytes(nt))
        rotto = cls.ing / "Users" / "rotto"
        rotto.mkdir()
        (rotto / "NTUSER.DAT").write_bytes(b"regf" + b"non e' un hive" * 60)
        cls.esito = esegui(cls.caso_dir, cls.ing)
        cls.caso = casodb.apri(cls.caso_dir, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def hits(self, tipo):
        return [json.loads(r[0]) for r in self.caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ?", (tipo,))]

    def riepilogo(self):
        self.assertEqual(self.esito.returncode, 0, self.esito.stderr)
        return json.loads(self.esito.stdout.strip().splitlines()[-1])

    def test_riepilogo(self):
        r = self.riepilogo()
        self.assertEqual((r["parser"], r["stato"]), ("registro-persistenza", "riuscita"))
        self.assertGreaterEqual(r["n_errori"], 1)                                # l'hive rotto
        av = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
        self.assertTrue(any("transazione" in m for m in av), av)                 # SOFTWARE sporco

    def test_servizi(self):
        per = {c["Service Name"]: c for c in self.hits("System Services")}
        self.assertEqual(set(per), {"Dhcp", "Rogue", "Strano", "Utente"})         # SenzaImmagine escluso
        d = per["Dhcp"]
        self.assertEqual((d["Service Type"], d["Start Type"], d["Hosted"]), ("Win32ShareProcess", "Automatic", "Yes"))
        self.assertEqual(d["Hosted Service"], r"%SystemRoot%\system32\dhcpcore.dll")
        self.assertEqual(d["File Name"], "svchost.exe")
        self.assertEqual(d["Avvio ritardato"], "sì")
        self.assertIn("Tcpip", d["Dependencies"])
        self.assertNotIn("FailureActions", d["Service Details"])                  # i binari non finiscono nel testo
        self.assertEqual(per["Rogue"]["Comando di recupero"], r"C:\r.exe")
        self.assertEqual(per["Strano"]["Service Type"], "KernelDriver")
        self.assertEqual(per["Utente"]["Service Type"], "Win32ShareProcess (servizio utente)")

    def test_known_dll_e_shim(self):
        kd = self.hits("Known DLLs")
        self.assertEqual([c["File Name"] for c in kd], ["kernel32.dll"])
        self.assertEqual(kd[0]["DLL Directory"], r"%SystemRoot%\system32")
        sc = sorted(self.hits("Shim Cache"), key=lambda c: c["Posizione nella cache"])
        self.assertEqual([c["File Name"] for c in sc], ["strumento.exe", "cmd.exe"])
        self.assertIn("10", sc[0]["Formato della cache"])

    def test_autorun_tutti_i_tipi(self):
        per_tipo = {}
        for c in self.hits("AutoRun Items"):
            per_tipo.setdefault(c["Type"], []).append(c)
        attesi = ("Run", "RunOnce", "AppInit_DLLs", "BootExecute", "SetupExecute", "PlatformExecute", "Userinit",
                  "Winlogon Shell", "Driver", "Shell Service Objects", "Credential providers",
                  "Credential provider filters", "Browser Helper Object", "Context menu handler",
                  "Property menu handler", "Shell icon overlay", "Protocol handler", "Active Setup installed components")
        for t in attesi:
            self.assertIn(t, per_tipo, list(per_tipo))
        self.assertEqual(len(per_tipo["Run"]), 4)                                 # SOFTWARE 64/32 + utente 64/32
        self.assertEqual(len(per_tipo["Credential providers"]), 2)                # nativo + WOW6432Node (tutti=True)
        self.assertEqual(len(per_tipo["Context menu handler"]), 2)                # chiave-CLSID + CLSID nel valore
        bho = per_tipo["Browser Helper Object"][0]
        self.assertIn("NoExplorer", bho["Metadata"])                              # valori extra nei metadati
        cp = per_tipo["Credential provider filters"][0]
        self.assertEqual(cp["File Path"], r"C:\Programmi\cpf\cpf.exe")            # risolto da LocalServer32
        sso = per_tipo["Shell Service Objects"][0]
        self.assertEqual(sso["File Path"], r"C:\Programmi\sso\sso.dll")          # percorso tra virgolette ripulito
        aset_path = [c.get("File Path", "") for c in per_tipo["Active Setup installed components"]]
        self.assertTrue(any(p.endswith(r"\stub.exe") for p in aset_path), aset_path)     # componente con StubPath
        self.assertTrue(any(p.endswith(r"\as\as.dll") for p in aset_path), aset_path)    # componente con CLSID risolto

    def test_system_autorun(self):
        per_tipo = {}
        for c in self.hits("AutoRun Items"):
            per_tipo.setdefault(c["Type"], []).append(c)
        self.assertIn("Winsock provider", per_tipo)
        self.assertEqual(per_tipo["Winsock provider"][0]["File Path"], r"%SystemRoot%\system32\mswsock.dll")
        self.assertIn("ProviderId", per_tipo["Winsock provider"][0]["Metadata"])
        drv = {c["Nome del valore o del gestore"]: c for c in per_tipo["Driver"]}
        self.assertIn("midimapper", drv)                                          # Drivers32
        self.assertIn("Monitor di prova", drv)                                    # monitor di stampa
        boot = {c["Nome del valore o del gestore"]: c for c in per_tipo["BootExecute"]}
        self.assertIn("BootExecute", boot)

    def test_startup_items(self):
        st = {c["Program Name"]: c for c in self.hits("Startup Items")}
        self.assertEqual({"Agente", "Agente32", "Dopo"}, set(st))                  # solo Run/RunOnce di SOFTWARE
        self.assertEqual(st["Agente"]["Hive"], "SOFTWARE")

    def test_scenario_hive_illeggibili_e_shim_rotta(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = Path(t) / "ing" / "Windows" / "System32" / "config"
            cfg.mkdir(parents=True)
            # SYSTEM valido ma con Shim Cache di formato ignoto; SOFTWARE illeggibile
            r = Chiave("ROOT")
            r.percorso("Select").dword("Current", 1)
            r.percorso("ControlSet001\\Control\\Session Manager\\AppCompatCache").bin("AppCompatCache", b"\x99\x99\x99\x99" + b"\0" * 40)
            (cfg / "SYSTEM").write_bytes(crea_hive(r, "SYSTEM")[0])
            (cfg / "SOFTWARE").write_bytes(b"regf" + b"spazzatura" * 50)
            caso_dir = Path(t) / "caso"
            casodb.apri(caso_dir, crea=True).chiudi()
            res = esegui(caso_dir, Path(t) / "ing")
            self.assertEqual(res.returncode, 0, res.stderr)
            caso = casodb.apri(caso_dir, sola_lettura=True)
            try:
                err = [x[0] for x in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
                self.assertTrue(any("illeggibile" in m for m in err), err)        # SOFTWARE illeggibile
                self.assertTrue(any("Shim" in m for m in err), err)               # AppCompatCache di formato ignoto
            finally:
                caso.chiudi()

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        self.assertEqual(esegui(self.caso_dir, self.ing).returncode, 0)
        self.caso.chiudi()
        type(self).caso = casodb.apri(self.caso_dir, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


if __name__ == "__main__":
    unittest.main(verbosity=2)
