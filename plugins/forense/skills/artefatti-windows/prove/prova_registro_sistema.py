# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova dei parser `registro-sistema`, `registro-programmi` e `registro-persistenza` con dati sintetici.

    uv run plugins/forense/skills/artefatti-windows/prove/prova_registro_sistema.py

Costruisce in codice (con il costruttore di hive di `prova_registro_utente.py`) un SYSTEM, un SOFTWARE e un
NTUSER.DAT del profilo `mario` di un computer `PC-PROVA`, più un hive rotto e un log di transazione, poi lancia i
tre parser dalla riga di comando come farebbe l'orchestratore e controlla hit, campi, date, errori e rilancio senza
duplicati. Prove unitarie per il decoder della Shim Cache, la spezzatura dei comandi e il replay dei log.
Date inventate nel 2020, indirizzi 192.0.2.x, nessun dato reale.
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
import registro as reg   # noqa: E402
import registro_persistenza as rp   # noqa: E402
import registro_sistema as rs   # noqa: E402
from prova_registro_utente import Chiave, crea_hive, crea_log_hvle, FT_2020, MIN   # noqa: E402

FT_2020_03 = FT_2020 + 60 * 60 * 24 * 60 * 10 ** 7            # 2020-03-01
SEC = 10 ** 7
UTC = " Date/Time - UTC (yyyy-mm-dd)"


def appcompat_win10(voci: list[tuple[str, int]]) -> bytes:
    out = bytearray(struct.pack("<I", 0x30) + b"\0" * 0x2C)
    for percorso, ft in voci:
        p = percorso.encode("utf-16-le")
        corpo = struct.pack("<H", len(p)) + p + struct.pack("<Q", ft) + struct.pack("<I", 0)
        out += b"10ts" + b"\0\0\0\0" + struct.pack("<I", len(corpo)) + corpo
    return bytes(out)


# ---------------------------------------------------------------- strutture binarie sintetiche (SAM, rete, fuso, USB)

DOM_A, DOM_B, DOM_C = 1111111111, 2222222222, 3333333333
DOMINIO = f"S-1-5-21-{DOM_A}-{DOM_B}-{DOM_C}"


def sid_bytes(*subauth: int) -> bytes:
    """SID binario con autorità NT (5): revisione, numero di sotto-autorità, autorità (6 byte BE), sotto-autorità."""
    return bytes([1, len(subauth)]) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subauth)


def sam_dominio_V() -> bytes:
    """Valore V di SAM\\Domains\\Account: gli ultimi 12 byte sono i tre numeri del SID di dominio."""
    return b"\0" * 20 + struct.pack("<III", DOM_A, DOM_B, DOM_C)


def sam_V(nome, completo="", commento="", nt=b"", lm=b"") -> bytes:
    """Valore V di un account del SAM: 17 voci da 12 byte (offset, lunghezza, tipo) + area dati a 0xCC."""
    header = bytearray(0xCC)
    dati = bytearray()

    def metti(i, b):
        struct.pack_into("<III", header, 12 * i, len(dati), len(b), 0)
        dati.extend(b)
    metti(1, nome.encode("utf-16-le"))
    metti(2, completo.encode("utf-16-le"))
    metti(3, commento.encode("utf-16-le"))
    metti(13, lm)
    metti(14, nt)
    return bytes(header) + bytes(dati)


def sam_F(rid, acb=0x10, ultimo_accesso=0, ultimo_logoff=0, ultima_password=0, scadenza=0x7FFFFFFFFFFFFFFF,
          ultimo_errato=0, falliti=0, accessi=0) -> bytes:
    F = bytearray(0x50)
    struct.pack_into("<Q", F, 8, ultimo_accesso)
    struct.pack_into("<Q", F, 16, ultimo_logoff)
    struct.pack_into("<Q", F, 24, ultima_password)
    struct.pack_into("<Q", F, 32, scadenza)
    struct.pack_into("<Q", F, 40, ultimo_errato)
    struct.pack_into("<I", F, 48, rid)
    struct.pack_into("<H", F, 56, acb)
    struct.pack_into("<HH", F, 64, falliti, accessi)
    return bytes(F)


def alias_C(nome, membri: list[bytes]) -> bytes:
    """Valore C di un gruppo Builtin\\Aliases: nome a offset 16, elenco membri (SID binari) a offset 40, dati a 52."""
    header = bytearray(52)
    dati = bytearray()
    nb = nome.encode("utf-16-le")
    struct.pack_into("<II", header, 16, len(dati), len(nb))
    dati.extend(nb)
    corpo = b"".join(membri)
    struct.pack_into("<III", header, 40, len(dati), len(corpo), len(membri))
    dati.extend(corpo)
    return bytes(header) + bytes(dati)


def systemtime(anno, mese, giorno, ora=0, minuti=0, secondi=0, gs=0, ms=0) -> bytes:
    return struct.pack("<8H", anno, mese, gs, giorno, ora, minuti, secondi, ms)


def tzi(bias=-60, std_bias=0, dlt_bias=-60) -> bytes:
    """Struttura TZI (44 byte): bias, StandardDate e DaylightDate come regole ricorrenti (anno 0)."""
    out = bytearray(44)
    struct.pack_into("<iii", out, 0, bias, std_bias, dlt_bias)
    out[12:28] = systemtime(0, 10, 5, 3)      # passaggio all'ora solare: ultima domenica di ottobre
    out[28:44] = systemtime(0, 3, 5, 2)       # passaggio all'ora legale: ultima domenica di marzo
    return bytes(out)


def ft_bytes(ft: int) -> bytes:
    return struct.pack("<Q", ft)


def costruisci_sam():
    r = Chiave("ROOT")
    acc = r.percorso("SAM\\Domains\\Account")
    acc.bin("V", sam_dominio_V())
    users = acc.percorso("Users")
    users.sotto("Names")                       # saltata dal parser
    # Administrator (rid 500): hash NT presente, membro di Administrators, mai scaduto
    users.sotto("000001F4").bin("F", sam_F(500, acb=0x10, ultimo_accesso=FT_2020, ultima_password=FT_2020,
                                           accessi=5, falliti=1)).val("V", 3, sam_V("Administrator", "Amministratore",
                                           "Account di amministrazione", nt=b"\x11" * 20, lm=b"\x22" * 20))
    # mario (rid 1001): nessun hash, account normale
    users.sotto("000003E9").bin("F", sam_F(1001, acb=0x10, ultimo_accesso=FT_2020 + 60 * SEC, accessi=3)).val(
        "V", 3, sam_V("mario", "Mario Rossi", "utente di prova", nt=b"", lm=b""))
    # Guest (rid 501): disabilitato, password non richiesta
    users.sotto("000001F5").bin("F", sam_F(501, acb=0x1 | 0x4 | 0x200)).val("V", 3, sam_V("Guest"))
    al = r.percorso("SAM\\Domains\\Builtin\\Aliases")
    al.sotto("Names")                          # saltata
    al.sotto("00000220").bin("C", alias_C("Administrators", [sid_bytes(21, DOM_A, DOM_B, DOM_C, 500)]))
    al.sotto("nonhex")                         # nome non esadecimale: saltato (ValueError gestito)
    al.sotto("00000221").bin("C", b"\x00" * 10)   # C troppo corto: saltato
    return r


def costruisci_system_alt():
    """SYSTEM per lo scenario alternativo: fuso con regole StandardStart/DaylightStart (senza TZI in SOFTWARE),
    e BAM con un utente (per far scattare la risoluzione dei nomi che fallirà)."""
    r = Chiave("ROOT")
    r.percorso("Select").dword("Current", 1)
    cs = r.percorso("ControlSet001")
    tz = cs.percorso("Control\\TimeZoneInformation")
    tz.dword("Bias", (480) & 0xFFFFFFFF).dword("StandardBias", 0).dword("DaylightBias", (-60) & 0xFFFFFFFF)
    tz.dword("ActiveTimeBias", (480) & 0xFFFFFFFF).sz("TimeZoneKeyName", "Pacific Standard Time")
    tz.bin("StandardStart", systemtime(0, 11, 1, 2)).bin("DaylightStart", systemtime(0, 3, 2, 2))
    cs.percorso("Services\\bam\\State\\UserSettings\\S-1-5-21-1-2-3-1001").bin(r"\Device\X\a.exe", ft_bytes(FT_2020))
    return r


def costruisci_software_alt():
    """SOFTWARE per lo scenario alternativo: build non numerico (ripiego sul ProductName) e InstallTime senza InstallDate."""
    r = Chiave("ROOT")
    cv = r.percorso("Microsoft\\Windows NT\\CurrentVersion")
    cv.sz("ProductName", "Windows 7 Ultimate").sz("CurrentBuildNumber", "abc").sz("EditionID", "Ultimate")
    cv.bin("InstallTime", struct.pack("<Q", FT_2020))
    return r


def costruisci_sam_rotto():
    """SAM senza SID di dominio (V assente) e con un account dal valore F troppo corto: provoca un errore gestito."""
    r = Chiave("ROOT")
    users = r.percorso("SAM\\Domains\\Account\\Users")
    users.sotto("Names")
    users.sotto("000003E9").bin("F", b"\x00" * 10).val("V", 3, b"\x00" * 0xCC)
    return r


def costruisci_system():
    r = Chiave("ROOT")
    r.percorso("Select").dword("Current", 1).dword("Failed", 0).dword("LastKnownGood", 1)
    cs = r.percorso("ControlSet001")
    # ---- nome macchina, ultimo arresto, criterio sull'ora di ultimo accesso, dominio DHCP
    cs.percorso("Control\\ComputerName\\ComputerName").sz("ComputerName", "PC-PROVA")
    cs.percorso("Control\\Windows").bin("ShutdownTime", struct.pack("<Q", FT_2020 + 100 * SEC))
    cs.percorso("Control\\FileSystem").dword("NtfsDisableLastAccessUpdate", 0x80000001)   # gestito dal sistema, disattivato
    par = cs.percorso("Services\\Tcpip\\Parameters")
    par.sz("Hostname", "pc-prova").sz("Domain", "prova.local").sz("DhcpNameServer", "192.0.2.53 192.0.2.54")
    # ---- fuso orario
    tzk = cs.percorso("Control\\TimeZoneInformation")
    tzk.dword("Bias", (-60) & 0xFFFFFFFF).dword("StandardBias", 0).dword("DaylightBias", (-60) & 0xFFFFFFFF)
    tzk.dword("ActiveTimeBias", (-120) & 0xFFFFFFFF).sz("StandardName", "Ora solare Europa occ.")
    tzk.sz("DaylightName", "Ora legale Europa occ.").sz("TimeZoneKeyName", "W. Europe Standard Time")
    # ---- rete: interfaccia TCP/IP + nome connessione + SYSTEMTIME del lease
    ifg = "{11112222-3333-4444-5555-666677778888}"
    netif = cs.percorso(f"Services\\Tcpip\\Parameters\\Interfaces\\{ifg}")
    netif.dword("EnableDHCP", 1).val("IPAddress", 7, ("192.0.2.50\0\0").encode("utf-16-le"))
    netif.sz("SubnetMask", "255.255.255.0").sz("DefaultGateway", "192.0.2.1").sz("NameServer", "192.0.2.53")
    netif.sz("Domain", "prova.local").sz("DhcpIPAddress", "192.0.2.50").sz("DhcpSubnetMask", "255.255.255.0")
    netif.sz("DhcpDefaultGateway", "192.0.2.1").sz("DhcpNameServer", "192.0.2.53").sz("DhcpServer", "192.0.2.2")
    netif.sz("DhcpDomain", "prova.local").dword("LeaseObtainedTime", 1577880000).dword("LeaseTerminatesTime", 1577966400)
    netif.bin("DhcpGatewayHardware", bytes([0, 0, 0, 0, 6, 0, 0, 0, 0x02, 0x00, 0x5E, 0x00, 0x00, 0x01]))
    cs.percorso("Services\\Tcpip\\Parameters\\Interfaces\\{vuota}")             # interfaccia senza valori: saltata
    conn = cs.percorso(f"Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{ifg}\\Connection")
    conn.sz("Name", "Ethernet di prova")
    # ---- dispositivi USB: disco USBSTOR con dispositivo padre USB, disco SCSI, chiavetta USB autonoma
    guid_prop = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
    stor = cs.percorso("Enum\\USBSTOR\\Disk&Ven_PROVA&Prod_USB&Rev_1.00\\0123456789ABCD&0")
    stor.sz("FriendlyName", "PROVA USB Device").sz("Class", "DiskDrive").sz("DeviceDesc", "Disco USB di prova")
    stor.sz("Mfg", "PROVA").sz("ContainerID", "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}")
    stor.percorso(f"{guid_prop}\\000A").val("", 1, "USB\\VID_1234&PID_5678\\0123456789ABCD".encode("utf-16-le") + b"\0\0")
    for codice, ft in (("0064", FT_2020), ("0065", FT_2020), ("0066", FT_2020 + 10 * SEC), ("0067", FT_2020 + 20 * SEC)):
        stor.percorso(f"{guid_prop}\\{codice}").bin("", ft_bytes(ft))
    # il dispositivo USB padre dello storage (verrà saltato nel ramo USB ma serve per l'ora di 'Last Connected')
    cs.percorso("Enum\\USB\\VID_1234&PID_5678\\0123456789ABCD").sz("DeviceDesc", "Dispositivo di archiviazione di massa USB")
    # disco SCSI (senza padre: origine vuota)
    scsi = cs.percorso("Enum\\SCSI\\Disk&Ven_VBOX&Prod_HARDDISK\\4&abcd&0&000000")
    scsi.sz("FriendlyName", "VBOX HARDDISK").sz("DeviceDesc", "Disco rigido").sz("Class", "DiskDrive")
    cs.percorso("Enum\\SCSI\\Processor&Ven_X&Prod_Y\\0")      # non 'disk&': saltato
    # chiavetta USB autonoma (ramo USB diretto)
    usb = cs.percorso("Enum\\USB\\VID_AAAA&PID_BBBB\\STICK0001")
    usb.sz("DeviceDesc", "Dispositivo USB composito").sz("Mfg", "ACME").sz("Class", "USB").sz("FriendlyName", "Chiavetta ACME")
    # ---- BAM e DAM: esecuzioni per utente (SID di mario)
    bam = cs.percorso(f"Services\\bam\\State\\UserSettings\\{DOMINIO}-1001")
    bam.dword("Version", 1).dword("SequenceNumber", 2)
    bam.bin(r"\Device\HarddiskVolume3\Users\mario\Downloads\strumento.exe", ft_bytes(FT_2020 + 30 * SEC))
    bam.bin("corta", b"\x01\x02")                 # valore troppo corto: saltato
    cs.percorso("Services\\bam\\State\\UserSettings\\non-un-sid")                # chiave non-SID: saltata
    dam = cs.percorso(f"Services\\dam\\UserSettings\\{DOMINIO}-1001")
    dam.bin(r"\Device\HarddiskVolume3\Users\mario\app.exe", ft_bytes(FT_2020 + 40 * SEC))
    dhcp = cs.percorso("Services\\Dhcp")
    dhcp.sz("ImagePath", r"%SystemRoot%\system32\svchost.exe -k LocalServiceNetworkRestricted -p").dword("Type", 32).dword("Start", 2)
    dhcp.sz("DisplayName", "Client DHCP").sz("ObjectName", "NT AUTHORITY\\LocalService").dword("ErrorControl", 1)
    dhcp.bin("FailureActions", b"\x01\x02\x03")
    dhcp.percorso("Parameters").val("ServiceDll", 2, r"%SystemRoot%\system32\dhcpcore.dll".encode("utf-16-le") + b"\0\0").dword("ServiceDllUnloadOnStop", 1)
    cs.percorso("Services\\Rogue").sz("ImagePath", r'"C:\ProgramData\x y\rogue.exe" --silent').dword("Type", 16).dword("Start", 4)
    cs.percorso("Services\\SenzaImmagine").dword("Start", 3)
    cs.percorso("Services\\Strano").sz("ImagePath", r"\SystemRoot\system32\drivers\strano.sys").dword("Type", 1).dword("Start", 0)
    kd = cs.percorso("Control\\Session Manager\\KnownDLLs")
    kd.sz("kernel32", "kernel32.dll").sz("DllDirectory", r"%SystemRoot%\system32").sz("DllDirectory32", r"%SystemRoot%\syswow64")
    cs.percorso("Control\\Session Manager\\AppCompatCache").bin(
        "AppCompatCache", appcompat_win10([(r"C:\Users\mario\Downloads\strumento.exe", FT_2020), (r"C:\Windows\system32\cmd.exe", FT_2020_03)]))
    cs.percorso("Control\\Session Manager").val("BootExecute", 7, "autocheck autochk *".encode("utf-16-le") + b"\0\0\0\0")
    return r


def costruisci_software():
    r = Chiave("ROOT")
    cv = r.percorso("Microsoft\\Windows NT\\CurrentVersion")
    cv.sz("ProductName", "Windows 10 Pro").sz("CurrentBuildNumber", "19045").sz("EditionID", "Professional")
    cv.sz("DisplayVersion", "22H2").sz("CurrentVersion", "6.3").sz("RegisteredOwner", "mario").sz("SystemRoot", r"C:\Windows")
    cv.sz("ProductId", "00330-80000-00000-AA123").sz("RegisteredOrganization", "Esempio SpA").sz("PathName", r"C:\Windows")
    cv.sz("InstallationType", "Client").dword("UBR", 3803).dword("InstallDate", 1577880000).bin("DigitalProductId", b"\x01" * 16)
    un = r.percorso("Microsoft\\Windows\\CurrentVersion\\Uninstall")
    p1 = un.sotto("ProgrammaProva")
    p1.sz("DisplayName", "Programma Prova").sz("Publisher", "Esempio SpA").sz("DisplayVersion", "1.2.3").sz("InstallDate", "20200215")
    p1.dword("EstimatedSize", 100).sz("InstallLocation", "C:\\Programmi\\Prova\\").sz("UninstallString", r"C:\Programmi\Prova\rimuovi.exe /x")
    p2 = un.sotto("Componente")
    p2.sz("DisplayName", "Componente di sistema").sz("Publisher", "Microsoft Corporation").dword("SystemComponent", 1)
    un.sotto("SenzaNome").sz("Publisher", "Nessuno")
    r.percorso("Microsoft\\Windows\\CurrentVersion\\Run").sz("Agente", r'"C:\Program Files\Esempio\agente.exe" /silent')
    r.percorso("Microsoft\\Windows\\CurrentVersion\\RunOnce").sz("Dopo", r"C:\Temp\dopo.exe")
    wl = r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Winlogon")
    wl.sz("Userinit", r"C:\Windows\system32\userinit.exe,").sz("Shell", "explorer.exe")
    wl.sz("AutoAdminLogon", "1").sz("DefaultUserName", "mario").sz("DefaultPassword", "non-reale")
    r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Windows").sz("AppInit_DLLs", r"C:\Temp\hook.dll").dword("LoadAppInit_DLLs", 1)
    # un gestore di menu contestuale con il suo CLSID
    cl = "{11111111-2222-3333-4444-555555555555}"
    r.percorso(f"Classes\\*\\shellex\\ContextMenuHandlers\\Esempio").sz("", cl)
    r.percorso(f"Classes\\CLSID\\{cl}").sz("", "Estensione di esempio")
    r.percorso(f"Classes\\CLSID\\{cl}\\InprocServer32").sz("", r"C:\Programmi\Prova\ext.dll")
    # associazioni di file
    r.percorso("Classes\\.txt").sz("", "txtfile")
    ap = r.percorso("Classes\\txtfile")
    ap.sz("", "Documento di testo")
    ap.percorso("shell\\open\\command").sz("", r"%SystemRoot%\system32\NOTEPAD.EXE %1")
    r.percorso("Classes\\cplfile\\shell\\cplopen\\command").sz("", r'%systemroot%\system32\rundll32.exe shell32.dll,Control_RunDLL "%1"')
    pk = r.percorso("Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages")
    pk.sotto("Esempio.Strumento_1.2.0.0_x64__abc123").sz("Path", r"C:\Program Files\WindowsApps\Esempio.Strumento_1.2.0.0_x64__abc123")
    pk.sotto("Esempio.Strumento_1.2.0.0_neutral_split.language-it_abc123").sz("Path", r"C:\x")
    pk.sotto("Microsoft.Calcolatrice_11.0.0.0_x64__8wekyb3d8bbwe").sz("Path", r"C:\y")
    # ---- fuso orario (lato SOFTWARE): nome visualizzato e regole TZI
    tz = r.percorso("Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\W. Europe Standard Time")
    tz.sz("Std", "Ora solare dell'Europa occidentale").sz("Dlt", "Ora legale dell'Europa occidentale")
    tz.sz("Display", "(UTC+01:00) Amsterdam, Berlino, Berna, Roma, Stoccolma, Vienna").bin("TZI", tzi())
    # ---- schede di rete (per la descrizione dell'interfaccia)
    nc = r.percorso("Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\1")
    nc.sz("ServiceName", "{11112222-3333-4444-5555-666677778888}").sz("Description", "Scheda Ethernet di prova")
    # ---- ProfileList: profili collegati agli account del SAM + un profilo di sistema + un profilo senza account
    pl = r.percorso("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    adm = pl.sotto(f"{DOMINIO}-500")
    adm.sz("ProfileImagePath", r"C:\Users\Administrator").dword("State", 0).dword("Flags", 0)
    adm.dword("LocalProfileLoadTimeHigh", FT_2020 >> 32).dword("LocalProfileLoadTimeLow", FT_2020 & 0xFFFFFFFF)
    adm.dword("LocalProfileUnloadTimeHigh", (FT_2020 + 100 * SEC) >> 32).dword("LocalProfileUnloadTimeLow", (FT_2020 + 100 * SEC) & 0xFFFFFFFF)
    pl.sotto(f"{DOMINIO}-1001").sz("ProfileImagePath", r"C:\Users\mario").dword("State", 256).dword("Flags", 0)
    pl.sotto(f"{DOMINIO}-501").sz("ProfileImagePath", r"C:\Users\Guest")
    pl.sotto("S-1-5-18").sz("ProfileImagePath", r"C:\Windows\system32\config\systemprofile")   # integrato
    pl.sotto(f"{DOMINIO}-1002").sz("ProfileImagePath", r"C:\Users\extra")                       # profilo senza account nel SAM
    # ---- NetworkList: una rete wireless (firma + profilo) agganciata al profilo Wi-Fi XML RETE-PROVA
    base = r.percorso("Microsoft\\Windows NT\\CurrentVersion\\NetworkList")
    gguid = "{99998888-7777-6666-5555-444433332222}"
    sig = base.percorso("Signatures\\Unmanaged").sotto("010103000F0000F0...")
    sig.sz("ProfileGuid", gguid).sz("FirstNetwork", "RETE-PROVA").sz("DnsSuffix", "prova.local")
    sig.bin("DefaultGatewayMac", bytes([0x02, 0x00, 0x5E, 0x11, 0x22, 0x33]))
    prof = base.percorso("Profiles").sotto(gguid, FT_2020 + 50 * SEC)
    prof.sz("ProfileName", "RETE-PROVA").dword("Category", 1).dword("NameType", 71).dword("Managed", 0)
    prof.bin("DateCreated", systemtime(2020, 1, 1, 8, 30, 0, gs=3)).bin("DateLastConnected", systemtime(2020, 1, 2, 9, 0, 0, gs=4))
    # una seconda rete cablata, senza firma né SSID
    prof2 = base.percorso("Profiles").sotto("{00001111-2222-3333-4444-555566667777}", FT_2020 + 60 * SEC)
    prof2.sz("ProfileName", "Rete cablata").dword("Category", 0).dword("NameType", 6)
    return r


XML_WLAN = (b'<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>RETE-PROVA</name>'
            b'<SSIDConfig><SSID><name>RETE-PROVA</name></SSID><nonBroadcast>false</nonBroadcast></SSIDConfig>'
            b'<connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption>'
            b'<authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>'
            b'<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>SEGRETO-DI-PROVA</keyMaterial></sharedKey>'
            b'</security></MSM></WLANProfile>')


def costruisci_ntuser(https_pid="ChromeHTML", http_pid="ChromeHTML", con_run=True):
    """NTUSER.DAT di prova. https_pid/http_pid: ProgId della scelta browser (None = chiave assente; "" = chiave senza ProgId)."""
    r = Chiave("ROOT")
    if con_run:
        r.percorso("Software\\Microsoft\\Windows\\CurrentVersion\\Run").sz("Utente", r"C:\Users\mario\AppData\x.exe -q")
    base = "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations"
    for proto, pid in (("https", https_pid), ("http", http_pid)):
        if pid is None:
            continue
        k = r.percorso(f"{base}\\{proto}\\UserChoice")
        if pid:
            k.sz("ProgId", pid)
        else:
            k.sz("Hash", "AAAA")       # chiave presente ma senza ProgId
    return r


def esegui(script, caso, ingresso, ambito="prova"):
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / script), "--caso", str(caso), "--ingresso", str(ingresso),
                           "--ambito", ambito], capture_output=True, text=True, timeout=600)


class ProvaFunzioniPure(unittest.TestCase):
    def test_spezza_comando(self):
        self.assertEqual(reg.spezza_comando(r'"C:\Program Files\A\a.exe" /silent'), (r"C:\Program Files\A\a.exe", r'"C:\Program Files\A\a.exe" /silent'))
        self.assertEqual(reg.spezza_comando(r"C:\x\b.exe -q")[0], r"C:\x\b.exe")
        self.assertEqual(reg.spezza_comando(""), (None, None))

    def test_shim_cache_win10(self):
        formato, voci = rp.interpreta_appcompat(appcompat_win10([(r"C:\a\b.exe", FT_2020)]))
        self.assertIn("10", formato)
        self.assertEqual(voci[0]["percorso"], r"C:\a\b.exe")
        self.assertEqual(voci[0]["modificato"].iso, "2020-01-01T00:00:00.000000Z")

    def test_shim_cache_formato_ignoto_e_troncato(self):
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(b"\x01\x00\x00\x00" + b"\0" * 40)
        with self.assertRaises(ValueError):
            rp.interpreta_appcompat(appcompat_win10([(r"C:\a.exe", FT_2020)])[:-6])

    def test_funzioni_fuso_e_utilita(self):
        self.assertIsNone(rs.regola_systemtime(b""))                               # troppo corto
        self.assertIsNone(rs.regola_systemtime(systemtime(0, 0, 1)))               # mese 0
        self.assertEqual(rs.regola_systemtime(systemtime(2021, 5, 10, 8)), "2021-05-10 08:00:00")   # data fissa
        self.assertIn("1st Sunday of March", rs.regola_systemtime(systemtime(0, 3, 1, 4)))          # settimana 1
        self.assertEqual(rs.settimana(1), "1st")
        self.assertEqual(rs.settimana(9), "9th")
        self.assertIsNone(rs.dword_con_segno(None))
        self.assertEqual(rs.dword_con_segno(0xFFFFFFC4), -60)
        self.assertEqual(rs.dword_con_segno(5), 5)
        self.assertIsNone(rs.mac_da_bytes(b"\x01\x02"))
        self.assertEqual(rs.mac_da_bytes(bytes([1, 2, 3, 4, 5, 6])), "01:02:03:04:05:06")
        self.assertEqual(rs.elenco_testo(["a", "", "b"]), "a, b")
        self.assertEqual(rs.elenco_testo("x"), "x")
        self.assertIsNone(rs.nome_hive(Path("NTUSER.DAT.LOG1")))
        self.assertEqual(rs.nome_hive(Path("SYSTEM")), "SYSTEM")
        self.assertEqual(rs.nome_hive(Path("NTUSER.DAT")), "NTUSER")
        self.assertIsNone(rs.nome_hive(Path("qualcosa.txt")))
        # testo_sz: REG_SZ restituito da regipy come byte grezzi UTF-16LE con coda dopo il NUL
        # (caso reale di TimeZoneKeyName malformato): recupera la stringa tagliando al primo NUL.
        grezzo = "Eastern Standard Time".encode("utf-16-le") + b"\x00\x00" + b"ard Time\x00\x00\xad\xb5\x10\xde"
        self.assertEqual(reg.testo_sz(grezzo), "Eastern Standard Time")
        self.assertEqual(reg.testo_sz("Europe/Rome"), "Europe/Rome")   # stringa: come testo()
        self.assertIsNone(reg.testo_sz(b"\x00\x00"))                    # solo terminatore
        self.assertIsNone(reg.testo_sz(None))

    def test_wlan_nodo_mancante(self):
        w = rs.leggi_profilo_wlan(b'<?xml version="1.0"?><WLANProfile><name>X</name></WLANProfile>')
        self.assertEqual(w["nome"], "X")
        self.assertIsNone(w["autenticazione"])                                     # ramo MSM assente

    def test_log_vecchio_non_si_applica_e_nuovo_si(self):
        hive, pos = crea_hive(costruisci_ntuser(), "NTUSER.DAT")
        off = pos[("Run", "Utente")]
        pag_off = (off - 4096) & ~511
        pag = bytearray(hive[4096 + pag_off:4096 + pag_off + 512])
        i = off - 4096 - pag_off
        pag[i:i + 2] = "Z".encode("utf-16-le")
        nuovo, e = reg.rigioca_log(hive, [crea_log_hvle(hive, 7, [(pag_off, bytes(pag))])])
        self.assertTrue(e.applicati)
        self.assertNotEqual(nuovo, hive)
        vecchio, e2 = reg.rigioca_log(hive, [crea_log_hvle(hive, 6, [(pag_off, bytes(pag))])])
        self.assertFalse(e2.applicati)
        self.assertEqual(vecchio, hive)


class ProvaParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.caso_dir, cls.ing = base / "caso", base / "ingresso"
        casodb.apri(cls.caso_dir, crea=True).chiudi()
        cfg = cls.ing / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        sysb = bytearray(crea_hive(costruisci_system(), "SYSTEM")[0])
        struct.pack_into("<I", sysb, 4, struct.unpack_from("<I", sysb, 8)[0] + 1)   # seq primaria != secondaria: hive "sporco"
        (cfg / "SYSTEM").write_bytes(bytes(sysb))
        (cfg / "SOFTWARE").write_bytes(crea_hive(costruisci_software(), "SOFTWARE")[0])
        (cfg / "SAM").write_bytes(crea_hive(costruisci_sam(), "SAM")[0])
        u = cls.ing / "Users" / "mario"
        u.mkdir(parents=True)
        (u / "NTUSER.DAT").write_bytes(crea_hive(costruisci_ntuser("ChromeHTML", "ChromeHTML"), "NTUSER.DAT")[0])
        luigi = cls.ing / "Users" / "luigi"
        luigi.mkdir()
        nt_luigi = bytearray(crea_hive(costruisci_ntuser("FirefoxURL-308046B0AF4A39CB", None, con_run=False), "NTUSER.DAT")[0])
        struct.pack_into("<I", nt_luigi, 4, struct.unpack_from("<I", nt_luigi, 8)[0] + 1)   # hive utente "sporco": avviso log
        (luigi / "NTUSER.DAT").write_bytes(bytes(nt_luigi))
        # altri utenti per i rami del browser: Opera (ProgId ignoto), solo http, chiave https senza ProgId
        for nome, hp, tp in (("gennaro", "OperaFooStable", None), ("rosa", None, "ChromeHTML"), ("ada", "", "MSEdgeHTM")):
            d = cls.ing / "Users" / nome
            d.mkdir()
            (d / "NTUSER.DAT").write_bytes(crea_hive(costruisci_ntuser(hp, tp, con_run=False), "NTUSER.DAT")[0])
        wl = cls.ing / "ProgramData" / "Microsoft" / "Wlansvc" / "Profiles" / "Interfaces" / "{AAAA}"
        wl.mkdir(parents=True)
        (wl / "{BBBB}.xml").write_bytes(XML_WLAN)
        (wl / "{CCCC}.xml").write_bytes(b'<!DOCTYPE x [<!ENTITY a "b">]><WLANProfile/>')   # XML con DTD: rifiutato
        rotto = cls.ing / "Users" / "rotto"
        rotto.mkdir()
        (rotto / "NTUSER.DAT").write_bytes(b"regf" + b"non e' un hive" * 60)
        cls.esiti = {s: esegui(f"{s}.py", cls.caso_dir, cls.ing) for s in ("registro_sistema", "registro_programmi", "registro_persistenza")}
        cls.caso = casodb.apri(cls.caso_dir, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def riepilogo(self, k):
        self.assertEqual(self.esiti[k].returncode, 0, self.esiti[k].stderr)
        righe = self.esiti[k].stdout.strip().splitlines()
        self.assertEqual(len(righe), 1, f"lo stdout deve avere una sola riga JSON: {righe[:3]}")
        return json.loads(righe[-1])

    def hits(self, tipo):
        return [json.loads(r[0]) for r in self.caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ?", (tipo,))]

    def test_riepiloghi_senza_errori_di_programma(self):
        for k in self.esiti:
            r = self.riepilogo(k)
            self.assertEqual(r["stato"], "riuscita")

    def test_profilo_wlan_senza_chiave(self):
        w = rs.leggi_profilo_wlan(XML_WLAN)
        self.assertEqual((w["nome"], w["ssid"], w["tipo"], w["modo"], w["autenticazione"], w["cifratura"], w["broadcast"]),
                         ("RETE-PROVA", "RETE-PROVA", "ESS", "auto", "WPA2PSK", "AES", "True"))
        self.assertNotIn("SEGRETO-DI-PROVA", json.dumps(w))                    # la chiave non si legge
        with self.assertRaises(ValueError):
            rs.leggi_profilo_wlan(b'<!DOCTYPE x [<!ENTITY a "b">]><WLANProfile/>')
        n = self.caso.db.execute("SELECT count(*) FROM frammento WHERE testo LIKE '%SEGRETO-DI-PROVA%'").fetchone()[0]
        self.assertEqual(n, 0)                                                  # e non è finita nel database

    def test_sistema_operativo(self):
        h = self.hits("Operating System Information")
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["Build Number"], "19045")
        self.assertIn("Windows 10", h[0]["Operating System"])
        self.assertEqual(h[0]["Displayed Computer Name"], "PC-PROVA")
        self.assertEqual(h[0]["Computer Name"], "pc-prova")
        self.assertEqual(h[0]["Chiave di prodotto presente"], "sì")             # DigitalProductId presente
        self.assertEqual(h[0]["Revisione (UBR)"], 3803)
        self.assertEqual(h[0]["Last Shutdown Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")
        self.assertIn("Disabled", h[0]["Last Access Time Enabled"])             # NtfsDisableLastAccessUpdate = 0x80000001

    def test_fuso_orario(self):
        h = self.hits("Timezone Information")
        self.assertEqual(len(h), 1)
        c = h[0]
        self.assertEqual(c["Standard Timezone Name"], "Ora solare dell'Europa occidentale")
        self.assertEqual(c["Nome chiave del fuso (TimeZoneKeyName)"], "W. Europe Standard Time")
        self.assertEqual(c["Fuso usato per le conversioni"], "Europe/Berlin")
        self.assertEqual(c["Current Timezone Offset (Minutes)"], "120")
        self.assertEqual(c["Standard Timezone Offset (Minutes)"], "60")
        self.assertEqual(c["Daylight Timezone Offset (Minutes)"], "120")
        self.assertEqual(c["Ora legale in vigore all'ultimo arresto"], "sì")
        self.assertEqual(c["Current Control Set"], "001")
        self.assertIn("Recurring", c["Daylight Timezone Start Date/Time - Local Time (yyyy-mm-dd)"])
        self.assertIn("Last Sunday of October", c["Standard Timezone Start Date/Time - Local Time (yyyy-mm-dd)"])

    def test_account(self):
        per = {c.get("User Name"): c for c in self.hits("User Accounts - Windows")}
        self.assertIn("Administrator", per)
        self.assertIn("mario", per)
        self.assertIn("Guest", per)
        self.assertIn("extra", per)                                              # profilo senza account nel SAM
        self.assertEqual(per["Administrator"]["Full Name"], "Amministratore")
        self.assertEqual(per["Administrator"]["Hash NT presente"], "sì")
        self.assertEqual(per["Administrator"]["User Group(s)"], "Administrators")
        self.assertEqual(per["Administrator"]["Auto Logon"], "Not Enabled")
        self.assertEqual(per["mario"]["Hash NT presente"], "no")
        self.assertEqual(per["mario"]["Auto Logon"], "Enabled")                  # AutoAdminLogon per mario
        self.assertEqual(per["mario"]["Origine"], "SAM + ProfileList")
        self.assertEqual(per["mario"]["Security Identifier"], f"{DOMINIO}-1001")
        self.assertEqual(per["Guest"]["Account Disabled"], "True")
        self.assertEqual(per["Guest"]["Password Required"], "False")
        self.assertEqual(per["extra"]["Type of User"], "Profile only (no local account in SAM)")
        integrato = [c for c in self.hits("User Accounts - Windows") if c["Security Identifier"] == "S-1-5-18"]
        self.assertEqual(integrato[0]["Type of User"], "Built-in")
        self.assertIsNone(integrato[0].get("User Name"))
        for c in per.values():
            self.assertIsNone(c.get("NTLM Hash"))                                # l'hash non viene mai salvato
            self.assertIsNone(c.get("LM Hash"))

    def test_profili_profilelist(self):
        per = {c["Security Identifier"]: c for c in self.hits("Profili utente (ProfileList)")}
        self.assertEqual(len(per), 5)
        self.assertEqual(per[f"{DOMINIO}-500"]["Utente"], "Administrator")
        self.assertEqual(per[f"{DOMINIO}-500"]["Ultimo caricamento Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")
        self.assertIsNone(per["S-1-5-18"].get("Utente"))                         # profilo integrato: nessun nome
        self.assertNotIn("Ultimo caricamento Date/Time - UTC (yyyy-mm-dd)", per["S-1-5-18"])

    def test_interfacce_rete(self):
        h = self.hits("Network Interfaces (Registry)")
        self.assertEqual(len(h), 1)
        c = h[0]
        self.assertEqual(c["Adapter Name"], "Ethernet di prova")
        self.assertEqual(c["Description"], "Scheda Ethernet di prova")
        self.assertEqual(c["DHCP Enabled?"], "Yes")
        self.assertEqual(c["IPv4 Address"], "192.0.2.50")                        # da REG_MULTI_SZ
        self.assertEqual(c["DHCP Server"], "192.0.2.2")
        self.assertEqual(c["MAC del gateway DHCP"], "02:00:5E:00:00:01")
        self.assertEqual(c["Lease Obtained Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")

    def test_profili_rete(self):
        per = {c["Profile Name"]: c for c in self.hits("Network Profiles")}
        self.assertEqual(set(per), {"RETE-PROVA", "Rete cablata"})
        w = per["RETE-PROVA"]
        self.assertEqual(w["Tipo di rete"], "Wireless")
        self.assertEqual(w["Categoria di rete"], "Privata")
        self.assertEqual(w["Network Name (SSID)"], "RETE-PROVA")
        self.assertEqual(w["Connection Type"], "ESS")                            # dal profilo Wi-Fi XML
        self.assertEqual(w["Authentication"], "WPA2PSK")
        self.assertEqual(w["Default Gateway MAC"], "02:00:5E:11:22:33")
        self.assertNotIn("SEGRETO-DI-PROVA", json.dumps(w))                      # mai la chiave Wi-Fi
        self.assertEqual(w["Profile Created Date/Time - Local Time (yyyy-mm-dd)"][:4], "2020")
        self.assertEqual(per["Rete cablata"]["Tipo di rete"], "Cablata")

    def test_usb(self):
        per = {c["Friendly Name"]: c for c in self.hits("USB Devices")}
        self.assertEqual(set(per), {"PROVA USB Device", "VBOX HARDDISK", "Chiavetta ACME"})
        self.assertEqual(per["PROVA USB Device"]["Bus"], "USBSTOR")
        self.assertEqual(per["PROVA USB Device"]["Vendor ID"], "1234")
        self.assertEqual(per["PROVA USB Device"]["Product ID"], "5678")
        self.assertEqual(per["PROVA USB Device"]["Serial Number"], "0123456789ABCD&0")
        self.assertEqual(per["PROVA USB Device"]["Last Insertion Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")
        self.assertEqual(per["VBOX HARDDISK"]["Bus"], "SCSI")
        self.assertEqual(per["Chiavetta ACME"]["Bus"], "USB")
        self.assertEqual(per["Chiavetta ACME"]["Vendor ID"], "AAAA")

    def test_bam_dam(self):
        per = {(c["Meccanismo"], c["Nome del programma"]): c for c in self.hits("BAM/DAM - Esecuzioni")}
        self.assertIn(("BAM", "strumento.exe"), per)
        self.assertIn(("DAM", "app.exe"), per)
        self.assertEqual(per[("BAM", "strumento.exe")]["Utente"], "mario")
        self.assertEqual(per[("BAM", "strumento.exe")]["Ultima esecuzione Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")

    def test_browser_predefinito(self):
        per = {c["Utente (NTUSER.DAT)"]: c for c in self.hits("Default Browser")}
        self.assertEqual(per["mario"]["Browser Name"], "Google Chrome")
        self.assertEqual(per["luigi"]["Browser Name"], "Mozilla Firefox")        # ProgId FirefoxURL…
        self.assertEqual(per["gennaro"]["Browser Name"], "Opera")                # ProgId ignoto che inizia per Opera
        self.assertEqual(per["rosa"]["Browser Name"], "Google Chrome")           # solo http (https assente)
        self.assertEqual(per["ada"]["Browser Name"], "Microsoft Edge")           # https senza ProgId → ripiego http

    def test_avvisi_e_errori(self):
        av = [r[0] for r in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]
        self.assertTrue(any("sporc" in m or "transazione" in m for m in av), av)   # SYSTEM sporco
        err = [r[0] for r in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'errore'")]
        self.assertTrue(any("Wi-Fi" in m for m in err), err)                      # XML con DTD rifiutato
        self.assertTrue(any("NTUSER" in m for m in err), err)                     # l'hive utente rotto

    def test_scenario_alternativo(self):
        import tempfile as _tf
        with _tf.TemporaryDirectory() as t:
            cfg = Path(t) / "ing" / "Windows" / "System32" / "config"
            cfg.mkdir(parents=True)
            (cfg / "SYSTEM").write_bytes(crea_hive(costruisci_system_alt(), "SYSTEM")[0])
            (cfg / "SOFTWARE").write_bytes(crea_hive(costruisci_software_alt(), "SOFTWARE")[0])
            (cfg / "SAM").write_bytes(crea_hive(costruisci_sam_rotto(), "SAM")[0])
            caso_dir = Path(t) / "caso"
            casodb.apri(caso_dir, crea=True).chiudi()
            r = esegui("registro_sistema.py", caso_dir, Path(t) / "ing")
            self.assertEqual(r.returncode, 0, r.stderr)
            caso = casodb.apri(caso_dir, sola_lettura=True)
            try:
                os_ = [json.loads(x[0]) for x in caso.db.execute(
                    "SELECT campi FROM v_hit WHERE artefatto='Operating System Information'")]
                self.assertEqual(os_[0]["Operating System"], "Windows 7 Ultimate")       # build non numerico → ProductName
                self.assertEqual(os_[0]["Installed/Updated Date/Time - UTC (yyyy-mm-dd)"][:4], "2020")  # da InstallTime
                tz = [json.loads(x[0]) for x in caso.db.execute(
                    "SELECT campi FROM v_hit WHERE artefatto='Timezone Information'")]
                self.assertIn("Recurring", tz[0]["Standard Timezone Start Date/Time - Local Time (yyyy-mm-dd)"])  # da StandardStart
                err = [x[0] for x in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
                self.assertTrue(any("record" in m or "User Accounts" in m for m in err), err)   # SAM malformato
                av = [x[0] for x in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
                self.assertTrue(any("BAM" in m for m in av), av)                          # nomi per BAM non risolti
            finally:
                caso.chiudi()

    def test_tutti_hive_illeggibili(self):
        import tempfile as _tf
        with _tf.TemporaryDirectory() as t:
            ing = Path(t) / "ing" / "Windows" / "System32" / "config"
            ing.mkdir(parents=True)
            for nome in ("SYSTEM", "SOFTWARE", "SAM"):
                (ing / nome).write_bytes(b"regf" + b"spazzatura" * 40)
            caso_dir = Path(t) / "caso"
            casodb.apri(caso_dir, crea=True).chiudi()
            r = esegui("registro_sistema.py", caso_dir, Path(t) / "ing")
            self.assertEqual(r.returncode, 0, r.stderr)
            rep = json.loads(r.stdout.strip().splitlines()[-1])
            self.assertEqual(rep["stato"], "riuscita")
            self.assertGreaterEqual(rep["n_errori"], 1)                           # hive illeggibili registrati

    def test_servizi(self):
        per = {c["Service Name"]: c for c in self.hits("System Services")}
        self.assertEqual(set(per), {"Dhcp", "Rogue", "Strano"})             # SenzaImmagine escluso
        d = per["Dhcp"]
        self.assertEqual((d["Service Type"], d["Start Type"], d["Hosted"]), ("Win32ShareProcess", "Automatic", "Yes"))
        self.assertEqual(d["Hosted Service"], r"%SystemRoot%\system32\dhcpcore.dll")
        self.assertNotIn("FailureActions", d["Service Details"])             # i binari non finiscono nel testo
        self.assertEqual(d["File Name"], "svchost.exe")
        self.assertEqual(per["Rogue"]["Service Location"], r"C:\ProgramData\x y\rogue.exe")   # senza virgolette né argomenti
        self.assertEqual(per["Rogue"]["Start Type"], "Disabled")
        self.assertEqual(per["Strano"]["Service Type"], "KernelDriver")
        self.assertEqual(per["Strano"]["Start Type"], "Boot")
        self.assertEqual(d["Registry Key Modified" + UTC][:4], "2020")

    def test_known_dll(self):
        h = self.hits("Known DLLs")
        self.assertEqual([c["File Name"] for c in h], ["kernel32.dll"])
        self.assertEqual(h[0]["DLL Directory"], r"%SystemRoot%\system32")

    def test_shim_cache(self):
        h = sorted(self.hits("Shim Cache"), key=lambda c: c["Posizione nella cache"])
        self.assertEqual([c["File Name"] for c in h], ["strumento.exe", "cmd.exe"])
        self.assertEqual(h[0]["Key Last Updated" + UTC], "2020-01-01T00:00:00.000000Z")
        self.assertNotIn("Last Run" + UTC, h[0])

    def test_autorun_e_startup(self):
        per_tipo = {}
        for c in self.hits("AutoRun Items"):
            per_tipo.setdefault(c["Type"], []).append(c)
        for t in ("Run", "RunOnce", "Userinit", "Winlogon Shell", "AppInit_DLLs", "BootExecute", "Context menu handler"):
            self.assertIn(t, per_tipo, list(per_tipo))
        self.assertEqual(len(per_tipo["Run"]), 2)                             # SOFTWARE + utente mario
        self.assertEqual(per_tipo["Context menu handler"][0]["File Path"], r"C:\Programmi\Prova\ext.dll")
        self.assertEqual(per_tipo["AppInit_DLLs"][0]["File Path"], r"C:\Temp\hook.dll")
        startup = self.hits("Startup Items")
        self.assertEqual({c["Program Name"] for c in startup}, {"Agente", "Dopo"})   # gli hive utente sono di registro_utente

    def test_programmi(self):
        p = {c["Application Name"]: c for c in self.hits("Installed Programs")}
        m = {c["Application Name"]: c for c in self.hits("Installed Microsoft Programs")}
        self.assertIn("Programma Prova", p)
        self.assertEqual(p["Programma Prova"]["Install Size (Bytes)"], 100 * 1024)       # EstimatedSize è in KiB
        self.assertEqual(p["Programma Prova"]["Created Date"][:10], "2020-02-15")
        self.assertIn("Componente di sistema", m)
        self.assertNotIn("SenzaNome", {c["Nome della chiave"] for c in list(p.values()) + list(m.values())})
        self.assertIn("Strumento", p)                                                    # pacchetto Appx principale
        self.assertEqual(len([c for c in p.values() if c["Origine"] == "Appx/MSIX"]), 1)  # il pacchetto di sole risorse è escluso
        self.assertIn("Calcolatrice", m)

    def test_associazioni(self):
        per = {(c["File Type"], c["Verbo"]): c for c in self.hits("File Associations")}
        t = per[("txtfile", "open")]
        self.assertEqual(t["File Name"], "NOTEPAD.EXE")
        self.assertEqual(json.loads(t["Estensioni associate"]), [".txt"])
        self.assertEqual(per[("cplfile", "cplopen")]["File Name"], "rundll32.exe, shell32.dll")

    def test_hive_rotto_e_rilancio_senza_duplicati(self):
        n = {t: len(self.hits(t)) for t in ("System Services", "Installed Programs", "AutoRun Items", "File Associations", "Shim Cache")}
        errori = self.caso.db.execute("SELECT COUNT(*) FROM errore").fetchone()[0]
        self.assertGreaterEqual(errori, 1)                    # l'hive rotto è registrato, non ferma gli altri
        for s in self.esiti:
            self.assertEqual(esegui(f"{s}.py", self.caso_dir, self.ing).returncode, 0)
        caso = casodb.apri(self.caso_dir, sola_lettura=True)
        try:
            for t, k in n.items():
                dopo = len([1 for _ in caso.db.execute("SELECT 1 FROM v_hit WHERE artefatto = ?", (t,))])
                self.assertEqual(dopo, k, t)
        finally:
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
