# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Parser del registro di sistema: informazioni di sistema, account, rete, USB, profili, BAM/DAM.

    uv run registro_sistema.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge gli hive SYSTEM, SOFTWARE, SAM (Windows/System32/config) e gli NTUSER.DAT (solo per il browser
predefinito). I registri di transazione (.LOG1/.LOG2) vengono usati con le regole di `lib/registro.py`:
si applicano solo le voci più recenti dell'hive; l'esito (applicati o no, e perché) sta nella nota
dell'esecuzione e, se cambia il risultato, negli avvisi.

Tipi prodotti (nomi dello strumento di riferimento, gruppo "Operating System" salvo dove indicato):
  "Operating System Information"      un hit: nome e versione di Windows, nome macchina, ultimo arresto
  "Timezone Information"              un hit: fuso orario della macchina (imposta anche `fuso_windows` del caso)
  "User Accounts - Windows"           un hit per account del SAM e per profilo di sistema (S-1-5-18/19/20)
  "Network Interfaces (Registry)"     un hit per scheda con configurazione TCP/IP
  "Network Profiles"                  un hit per rete (NetworkList\\Profiles)
  "USB Devices" (gruppo "Connected Devices")  un hit per dispositivo (Enum\\USB, Enum\\USBSTOR, dischi SCSI)
  "Default Browser"                   un hit per NTUSER.DAT con scelta del browser per https
  e due tipi nostri (gruppo "Nostri"):
  "BAM/DAM - Esecuzioni"              un hit per programma e per utente (Background/Desktop Activity Moderator)
  "Profili utente (ProfileList)"      un hit per profilo registrato in SOFTWARE\\...\\ProfileList

Segreti: NON vengono salvati gli hash delle password del SAM (solo "Hash NT presente: sì/no"), la chiave di
prodotto di Windows (solo "Chiave di prodotto presente"), né chiavi Wi-Fi. Le password dell'accesso automatico
non vengono lette.

Date in ora locale nella fonte: "Profile Created/Last Connected Date/Time - Local Time" di Network Profiles
(SYSTEMTIME locale): sono convertite in UTC con il fuso della macchina (letto da questo stesso parser) e marcate
come locali. Le altre date sono FILETIME o secondi Unix in UTC.

Differenze note rispetto allo strumento di riferimento (dettagli in references/registro-sistema.md): "Install Size" non qui;
"Security Identifier" completo (lo strumento di riferimento scrive solo il RID quando non c'è un profilo); "Network Profiles" con i dati del
file XML di Wlansvc (estratto perché testo riconosciuto; la chiave Wi-Fi non è mai letta né salvata); "Daylight Timezone Start" dice "Last" dove lo strumento di riferimento dice "5th";
USB: il dispositivo di archiviazione porta anche VID/PID del dispositivo USB padre; lettera di unità e Volume GUID
non sono ricavati.
"""
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402
import registro as _registro   # noqa: E402
import flusso as fc           # noqa: E402
from registro import Hive, scritto, testo, testo_sz   # noqa: E402

import struct                 # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# --------------------------------------------------------------------------------------------- campi

CAMPI_OS = [
    Campo("Operating System", "testo", ruolo="programma"),
    Campo("Version Number", "testo"),
    Campo("Installed/Updated" + UTC, "data", ruolo="data_evento"),
    Campo("Product Key", "testo", descrizione="NON salvato: sempre vuoto (vedi 'Chiave di prodotto presente')"),
    Campo("Owner", "testo", ruolo="utente"),
    Campo("Displayed Computer Name", "testo", ruolo="host"),
    Campo("Computer Name", "testo", ruolo="host"),
    Campo("Domain", "testo", ruolo="host"),
    Campo("DHCP DNS Server(s)", "elenco", ruolo="ip"),
    Campo("Operating System Version", "testo"),
    Campo("Build Number", "testo"),
    Campo("Product ID", "testo"),
    Campo("Last Service Pack", "testo"),
    Campo("Organization", "testo"),
    Campo("Last Shutdown" + UTC, "data", ruolo="data_evento"),
    Campo("System Root", "testo", ruolo="percorso"),
    Campo("Path", "testo", ruolo="percorso"),
    Campo("Last Access Time Enabled", "testo"),
    Campo("Control Set Type", "testo"),
    # nostri
    Campo("Nome del prodotto (registro)", "testo", descrizione="ProductName com'è nel registro: per Windows 11 dice spesso 'Windows 10'"),
    Campo("Versione di visualizzazione", "testo", descrizione="DisplayVersion (23H2, 24H2…)"),
    Campo("Revisione (UBR)", "intero"),
    Campo("Tipo di installazione", "testo"),
    Campo("Chiave di prodotto presente", "testo", descrizione="sì se DigitalProductId esiste; la chiave non viene decodificata né salvata"),
]

CAMPI_TZ = [
    Campo("Standard Timezone Name", "testo"),
    Campo("Current Timezone Offset (Minutes)", "testo", descrizione="minuti da aggiungere a UTC per l'ora locale ATTUALE (cioè all'ultimo arresto), segno già corretto"),
    Campo("Daylight Timezone Name", "testo"),
    Campo("Daylight Timezone Offset (Minutes)", "testo"),
    Campo("Daylight Timezone Start Date/Time - Local Time (yyyy-mm-dd)", "testo", descrizione="regola ricorrente in ora locale, non una data"),
    Campo("Current Control Set", "testo"),
    Campo("Failure Control Set", "testo"),
    Campo("Last Known Good Control Set", "testo"),
    Campo("Standard Timezone Offset (Minutes)", "testo"),
    Campo("Standard Timezone Start Date/Time - Local Time (yyyy-mm-dd)", "testo", descrizione="regola ricorrente in ora locale, non una data"),
    Campo("Display", "testo"),
    Campo("Nome chiave del fuso (TimeZoneKeyName)", "testo"),
    Campo("Fuso usato per le conversioni", "testo", descrizione="nome IANA usato da questo plugin per convertire le ore locali in UTC"),
    Campo("Ora legale in vigore all'ultimo arresto", "testo", descrizione="sì/no, dedotto da ActiveTimeBias"),
]

CAMPI_UTENTI = [
    Campo("User Name", "testo", ruolo="utente"),
    Campo("Full Name", "testo", ruolo="utente"),
    Campo("Type of User", "testo"),
    Campo("Security Identifier", "testo", ruolo="sid"),
    Campo("Relative Identifier", "testo"),
    Campo("Internet User Name", "testo"),
    Campo("Internet UID", "testo"),
    Campo("Profile Path", "testo", ruolo="percorso"),
    Campo("Last Local Login" + UTC, "data", ruolo="data_evento"),
    Campo("Last Password Change" + UTC, "data", ruolo="data_modifica"),
    Campo("Password Required", "testo"),
    Campo("Password Secured", "testo", descrizione="True se l'account ha un hash NT non vuoto (l'hash non è salvato)"),
    Campo("Password Hint", "testo"),
    Campo("LM Hash", "testo", descrizione="NON salvato: sempre vuoto"),
    Campo("NTLM Hash", "testo", descrizione="NON salvato: sempre vuoto"),
    Campo("Account Description", "testo"),
    Campo("User Group(s)", "testo"),
    Campo("Login Script", "testo"),
    Campo("Last Incorrect Password Login" + UTC, "data", ruolo="data_evento"),
    Campo("Local Login Count", "intero", ruolo="conteggio"),
    Campo("Account Disabled", "testo"),
    Campo("Auto Logon", "testo"),
    # nostri
    Campo("Hash NT presente", "testo", descrizione="sì/no: il valore dell'hash non è salvato"),
    Campo("Hash LM presente", "testo", descrizione="sì/no"),
    Campo("Accessi falliti", "intero", ruolo="conteggio", descrizione="contatore degli accessi con password errata (F del SAM)"),
    Campo("Account scade" + UTC, "data", ruolo="data_scadenza"),
    Campo("Ultimo logoff" + UTC, "data", ruolo="data_evento"),
    Campo("Flag dell'account", "testo", descrizione="ACB flags del SAM in esadecimale e nomi"),
    Campo("Origine", "testo", descrizione="SAM, ProfileList o entrambi"),
]

CAMPI_NETIF = [
    Campo("Adapter Name", "testo", ruolo="titolo"),
    Campo("MAC Address", "testo", ruolo="mac"),
    Campo("Description", "testo"),
    Campo("DHCP Enabled?", "testo"),
    Campo("IPv4 Address", "testo", ruolo="ip"),
    Campo("IPv4 Subnet Mask", "testo"),
    Campo("Default Gateway(s)", "testo", ruolo="ip"),
    Campo("DNS Server(s)", "testo", ruolo="ip"),
    Campo("DNS Domain", "testo", ruolo="host"),
    Campo("DHCP IPv4 Address", "testo", ruolo="ip"),
    Campo("DHCP IPv4 Subnet Mask", "testo"),
    Campo("DHCP Default Gateway(s)", "testo", ruolo="ip"),
    Campo("DHCP DNS Server(s)", "testo", ruolo="ip"),
    Campo("DHCP Server", "testo", ruolo="ip"),
    Campo("DHCP DNS Domain", "testo", ruolo="host"),
    Campo("Lease Obtained" + UTC, "data", ruolo="data_evento"),
    Campo("Lease Expires" + UTC, "data", ruolo="data_scadenza"),
    Campo("GUID dell'interfaccia", "testo", ruolo="dispositivo"),
    Campo("MAC del gateway DHCP", "testo", ruolo="mac", descrizione="da DhcpGatewayHardware"),
    Campo("Ultima scrittura della chiave" + UTC, "data", ruolo="data_modifica"),
]

CAMPI_NETPROF = [
    Campo("Profile Name", "testo", ruolo="titolo"),
    Campo("Network Name (SSID)", "testo"),
    Campo("Profile Created Date/Time - Local Time (yyyy-mm-dd)", "data", ruolo="data_creazione",
          descrizione="SYSTEMTIME in ora locale nel registro: convertita in UTC con il fuso della macchina"),
    Campo("Last Connected Date/Time - Local Time (yyyy-mm-dd)", "data", ruolo="data_evento",
          descrizione="SYSTEMTIME in ora locale nel registro: convertita in UTC con il fuso della macchina"),
    Campo("DNS", "testo", descrizione="suffisso DNS della firma di rete"),
    Campo("Default Gateway MAC", "testo", ruolo="mac"),
    Campo("Broadcast SSID", "testo"),
    Campo("Connection Type", "testo"),
    Campo("Connection Mode", "testo"),
    Campo("Authentication", "testo"),
    Campo("Encryption", "testo"),
    Campo("Password", "testo", descrizione="NON salvato: sempre vuoto"),
    # nostri
    Campo("Categoria di rete", "testo", descrizione="Pubblica, Privata, Dominio"),
    Campo("Tipo di rete", "testo", descrizione="da NameType: Wireless, Cablata, Banda larga mobile, VPN"),
    Campo("Rete gestita", "testo"),
    Campo("GUID del profilo", "testo"),
    Campo("Ultima scrittura della chiave" + UTC, "data", ruolo="data_modifica"),
]

CAMPI_USB = [
    Campo("Device Class ID", "testo", ruolo="dispositivo"),
    Campo("Serial Number", "testo", ruolo="seriale"),
    Campo("Friendly Name", "testo", ruolo="titolo"),
    Campo("Associated User Accounts", "testo"),
    Campo("Last Assigned Drive Letter", "testo"),
    Campo("Last Connected" + UTC, "data", ruolo="data_evento",
          descrizione="ultima scrittura della chiave dell'istanza del dispositivo (non una data di connessione certa)"),
    Campo("First Connected Date/Time - Local Time (yyyy-mm-dd)", "testo"),
    Campo("First Connect Since Reboot" + UTC, "data", ruolo="data_evento"),
    Campo("Install" + UTC, "data", ruolo="data_evento", descrizione="Properties\\{83da6326-...}\\0064"),
    Campo("First Install" + UTC, "data", ruolo="data_evento", descrizione="Properties\\{83da6326-...}\\0065"),
    Campo("Last Insertion" + UTC, "data", ruolo="data_evento", descrizione="Properties\\{83da6326-...}\\0066 (ultimo arrivo)"),
    Campo("Last Removal" + UTC, "data", ruolo="data_evento", descrizione="Properties\\{83da6326-...}\\0067"),
    Campo("Class", "testo"),
    Campo("Device Description", "testo"),
    Campo("Manufacturer", "testo"),
    Campo("Vendor ID", "testo"),
    Campo("Product ID", "testo"),
    Campo("Volume GUID", "testo"),
    Campo("VSN Decimal", "testo"),
    Campo("VSN Hex", "testo"),
    # nostri
    Campo("Container ID", "testo", ruolo="dispositivo"),
    Campo("Bus", "testo", descrizione="USB, USBSTOR o SCSI (da quale ramo di Enum proviene)"),
    Campo("Istanza del dispositivo padre", "testo", descrizione="DEVPKEY_Device_Parent: di norma l'istanza USB del dispositivo di archiviazione"),
]

CAMPI_BROWSER = [
    Campo("Program ID", "testo", ruolo="programma"),
    Campo("Browser Name", "testo", ruolo="programma"),
    Campo("Ultima scrittura della chiave" + UTC, "data", ruolo="data_modifica"),
    Campo("Utente (NTUSER.DAT)", "testo", ruolo="utente"),
]

CAMPI_BAM = [
    Campo("Percorso", "testo", ruolo="percorso", descrizione="come scritto da BAM: \\Device\\HarddiskVolumeN\\... oppure con lettera di unità"),
    Campo("Nome del programma", "testo", ruolo="programma"),
    Campo("Ultima esecuzione" + UTC, "data", ruolo="data_esecuzione"),
    Campo("SID", "testo", ruolo="sid"),
    Campo("Utente", "testo", ruolo="utente", descrizione="risolto dal SAM e da ProfileList quando possibile"),
    Campo("Meccanismo", "testo", descrizione="BAM (Background Activity Moderator) o DAM (Desktop Activity Moderator)"),
    Campo("Sequenza", "intero", in_impronta=False),
]

CAMPI_PROFILI = [
    Campo("Security Identifier", "testo", ruolo="sid"),
    Campo("Profile Path", "testo", ruolo="percorso"),
    Campo("Utente", "testo", ruolo="utente"),
    Campo("Stato del profilo", "intero"),
    Campo("Flags del profilo", "intero"),
    Campo("Ultimo caricamento" + UTC, "data", ruolo="data_evento", descrizione="LocalProfileLoadTime"),
    Campo("Ultimo scaricamento" + UTC, "data", ruolo="data_evento", descrizione="LocalProfileUnloadTime"),
    Campo("Ultima scrittura della chiave" + UTC, "data", ruolo="data_modifica"),
    Campo("Cartella del profilo (percorso reale)", "testo", ruolo="percorso", descrizione="ProfileImagePath con le variabili non espanse"),
]

BROWSER = {
    "MSEdgeHTM": "Microsoft Edge", "ChromeHTML": "Google Chrome", "IE.HTTP": "Internet Explorer",
    "IE.HTTPS": "Internet Explorer", "BraveHTML": "Brave", "OperaStable": "Opera", "OperaGXStable": "Opera GX",
    "VivaldiHTM": "Vivaldi", "AppXq0fevzme2pys62n3e0fbqa7peapykr8v": "Microsoft Edge (legacy)",
    "ChromeBHTML": "Google Chrome Beta", "ChromiumHTM": "Chromium", "FirefoxHTML": "Mozilla Firefox",
}

ACB = {0x1: "disabilitato", 0x2: "cartella home richiesta", 0x4: "password non richiesta", 0x8: "account temporaneo duplicato",
       0x10: "account normale", 0x20: "MNS", 0x40: "fiducia tra domini", 0x80: "fiducia di workstation", 0x100: "fiducia di server",
       0x200: "password non scade", 0x400: "bloccato"}


# --------------------------------------------------------------------------------------------- utilità

def settimana(n: int) -> str:
    return {5: "Last", 1: "1st", 2: "2nd", 3: "3rd", 4: "4th"}.get(n, f"{n}th")


def regola_systemtime(b: bytes) -> str | None:
    """SYSTEMTIME di una regola di ora legale (anno 0 = ricorrente) in forma leggibile."""
    if not b or len(b) < 16:
        return None
    anno, mese, giorno_sett, giorno, ora, minuti, secondi, _ms = struct.unpack_from("<8H", b)
    if mese == 0:
        return None
    mesi = ["", "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
    giorni = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
    if anno == 0:
        return f"{settimana(giorno)} {giorni[giorno_sett % 7]} of {mesi[mese % 13]} at {ora:02d}:{minuti:02d}:{secondi:02d} (Recurring)"
    return f"{anno:04d}-{mese:02d}-{giorno:02d} {ora:02d}:{minuti:02d}:{secondi:02d}"


def dword_con_segno(v) -> int | None:
    if not isinstance(v, int):
        return None
    return v - (1 << 32) if v >= 1 << 31 else v


def elenco_testo(v) -> str | None:
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v if str(x))
    return testo(v)


def mac_da_bytes(b) -> str | None:
    if isinstance(b, (bytes, bytearray)) and len(b) == 6:
        return ":".join(f"{x:02X}" for x in b)
    return None


# --------------------------------------------------------------------------------------------- lettura

class Lettore:
    """Tiene aperti gli hive e produce i valori di ogni tipo (nessun accesso al database qui)."""

    def __init__(self, hive: dict[str, Hive], fuso: str | None):
        self.h = hive
        self.fuso = fuso
        self.avvisi: list[str] = []
        self.wlan: dict[str, dict] = {}        # nome del profilo Wi-Fi (minuscolo) -> campi del profilo XML (mai la chiave)

    # ---- Windows
    def sistema_operativo(self):
        sw, sy = self.h.get("SOFTWARE"), self.h.get("SYSTEM")
        if sw is None:
            return
        v = sw.valori(r"Microsoft\Windows NT\CurrentVersion")
        if not v:
            return
        v_ = {}
        build = testo(v.get("CurrentBuildNumber") or v.get("CurrentBuild"))
        edizione = testo(v.get("EditionID"))
        nome_reg = testo(v.get("ProductName"))
        try:
            nb = int(build) if build else 0
        except ValueError:
            nb = 0
        if nb >= 10240:
            maggiore = 11 if nb >= 22000 else 10
            vis = testo(v.get("DisplayVersion")) or testo(v.get("ReleaseId"))
            v_["Operating System"] = f"Windows {maggiore} {edizione or ''}".strip() + (f" ({vis})" if vis else "")
        else:
            v_["Operating System"] = nome_reg
        v_["Nome del prodotto (registro)"] = nome_reg
        v_["Versione di visualizzazione"] = testo(v.get("DisplayVersion"))
        v_["Version Number"] = testo(v.get("CurrentVersion"))
        v_["Build Number"] = build
        v_["Operating System Version"] = edizione
        v_["Product ID"] = testo(v.get("ProductId"))
        csd = v.get("CSDVersion")
        v_["Last Service Pack"] = testo(csd) if isinstance(csd, str) else None
        v_["Owner"] = testo(v.get("RegisteredOwner"))
        v_["Organization"] = testo(v.get("RegisteredOrganization"))
        v_["System Root"] = testo(v.get("SystemRoot"))
        v_["Path"] = testo(v.get("PathName"))
        v_["Revisione (UBR)"] = v.get("UBR") if isinstance(v.get("UBR"), int) else None
        v_["Tipo di installazione"] = testo(v.get("InstallationType"))
        if v.get("DigitalProductId") or v.get("DigitalProductId4"):
            v_["Chiave di prodotto presente"] = "sì"
        elif "DigitalProductId" in v:
            v_["Chiave di prodotto presente"] = "no"
        inst = v.get("InstallDate")
        v_["Installed/Updated" + UTC] = tempo.da_epoch(inst) if isinstance(inst, int) else None
        if v_["Installed/Updated" + UTC] is None:
            v_["Installed/Updated" + UTC] = _registro.filetime_da_valore(v.get("InstallTime"))
        posizioni = [("SOFTWARE", r"Microsoft\Windows NT\CurrentVersion")]
        if sy is not None:
            cs = sy.control_set()
            nome = sy.valori(rf"{cs}\Control\ComputerName\ComputerName").get("ComputerName")
            ip = sy.valori(rf"{cs}\Services\Tcpip\Parameters")
            v_["Displayed Computer Name"] = testo(nome)
            v_["Computer Name"] = testo(ip.get("Hostname")) or testo(nome)
            v_["Domain"] = testo(ip.get("Domain")) or testo(ip.get("DhcpDomain"))
            dns = testo(ip.get("DhcpNameServer"))
            v_["DHCP DNS Server(s)"] = dns.replace(",", " ").split() if dns else None
            arresto = sy.valori(rf"{cs}\Control\Windows").get("ShutdownTime")
            v_["Last Shutdown" + UTC] = _registro.filetime_da_valore(arresto)
            fs = sy.valori(rf"{cs}\Control\FileSystem").get("NtfsDisableLastAccessUpdate")
            if isinstance(fs, int):
                gestito = bool(fs & 0x80000000)
                disattivo = bool(fs & 1)
                v_["Last Access Time Enabled"] = ("System Managed - " if gestito else "User Managed - ") + (
                    "Last Access Updates Disabled" if disattivo else "Last Access Updates Enabled")
            v_["Control Set Type"] = "Current"
            posizioni += [("SYSTEM", "Select"), ("SYSTEM", rf"{cs}\Control\Windows"), ("SYSTEM", rf"{cs}\Control\ComputerName\ComputerName"),
                          ("SYSTEM", rf"{cs}\Services\Tcpip\Parameters"), ("SYSTEM", rf"{cs}\Control\FileSystem")]
        yield v_, posizioni

    def fuso_orario(self):
        sy, sw = self.h.get("SYSTEM"), self.h.get("SOFTWARE")
        if sy is None:
            return
        cs = sy.control_set()
        tz = sy.valori(rf"{cs}\Control\TimeZoneInformation")
        if not tz:
            return
        sel = sy.valori("Select")
        chiave_fuso = testo_sz(tz.get("TimeZoneKeyName"))
        info = sw.valori(rf"Microsoft\Windows NT\CurrentVersion\Time Zones\{chiave_fuso}") if (sw is not None and chiave_fuso) else {}
        v = {}
        v["Standard Timezone Name"] = testo(info.get("Std")) or testo(tz.get("StandardName"))
        v["Daylight Timezone Name"] = testo(info.get("Dlt")) or testo(tz.get("DaylightName"))
        v["Display"] = testo(info.get("Display"))
        bias = dword_con_segno(tz.get("Bias"))
        attivo = dword_con_segno(tz.get("ActiveTimeBias"))
        std_b, dlt_b = dword_con_segno(tz.get("StandardBias")), dword_con_segno(tz.get("DaylightBias"))
        if bias is not None:
            v["Standard Timezone Offset (Minutes)"] = str(-(bias + (std_b or 0)))
            v["Daylight Timezone Offset (Minutes)"] = str(-(bias + (dlt_b or 0)))
        if attivo is not None:
            v["Current Timezone Offset (Minutes)"] = str(-attivo)
            if bias is not None and dlt_b is not None and dlt_b != 0:
                v["Ora legale in vigore all'ultimo arresto"] = "sì" if attivo == bias + dlt_b else "no"
        # le regole di passaggio all'ora legale: la fonte affidabile è TZI (SYSTEMTIME canonici) in SOFTWARE; il valore
        # DaylightStart/StandardStart di SYSTEM in Windows recenti ha un layout compatto senza giorno della settimana
        tzi = info.get("TZI")
        if isinstance(tzi, (bytes, bytearray)) and len(tzi) >= 44:
            v["Standard Timezone Start Date/Time - Local Time (yyyy-mm-dd)"] = regola_systemtime(bytes(tzi[12:28]))
            v["Daylight Timezone Start Date/Time - Local Time (yyyy-mm-dd)"] = regola_systemtime(bytes(tzi[28:44]))
        else:
            v["Daylight Timezone Start Date/Time - Local Time (yyyy-mm-dd)"] = regola_systemtime(tz.get("DaylightStart"))
            v["Standard Timezone Start Date/Time - Local Time (yyyy-mm-dd)"] = regola_systemtime(tz.get("StandardStart"))
        for chiave, nome in (("Current", "Current Control Set"), ("Failed", "Failure Control Set"), ("LastKnownGood", "Last Known Good Control Set")):
            if isinstance(sel.get(chiave), int):
                v[nome] = f"{sel[chiave]:03d}"
        v["Nome chiave del fuso (TimeZoneKeyName)"] = chiave_fuso
        iana = tempo.FUSI_WINDOWS.get(chiave_fuso or "")
        v["Fuso usato per le conversioni"] = iana
        pos = [("SYSTEM", rf"{cs}\Control\TimeZoneInformation"), ("SYSTEM", "Select")]
        if info:
            pos.append(("SOFTWARE", rf"Microsoft\Windows NT\CurrentVersion\Time Zones\{chiave_fuso}"))
        yield v, pos, chiave_fuso

    # ---- account
    def _profili(self):
        """ProfileList: {sid: (percorso, chiave)}"""
        sw = self.h.get("SOFTWARE")
        out = {}
        if sw is None:
            return out
        for k in sw.sottochiavi(r"Microsoft\Windows NT\CurrentVersion\ProfileList"):
            if k.name.upper().startswith("S-1-"):
                out[k.name] = k
        return out

    def _sid_dominio(self, sam: Hive) -> str | None:
        v = sam.valori(r"SAM\Domains\Account").get("V")
        if isinstance(v, (bytes, bytearray)) and len(v) >= 12:
            a, b, c = struct.unpack_from("<III", v, len(v) - 12)
            return f"S-1-5-21-{a}-{b}-{c}"
        return None

    def utenti(self):
        sam, sw = self.h.get("SAM"), self.h.get("SOFTWARE")
        profili = self._profili()
        dominio = self._sid_dominio(sam) if sam is not None else None
        # accesso automatico
        auto_utente, auto_attivo, auto_password_chiaro = None, False, False
        if sw is not None:
            w = sw.valori(r"Microsoft\Windows NT\CurrentVersion\Winlogon")
            auto_attivo = str(w.get("AutoAdminLogon", "")).strip() == "1"
            auto_utente = testo(w.get("DefaultUserName"))
            auto_password_chiaro = bool(testo(w.get("DefaultPassword")))
        # appartenenza ai gruppi
        gruppi: dict[str, list[tuple[int, str]]] = {}
        if sam is not None:
            for k in sam.sottochiavi(r"SAM\Domains\Builtin\Aliases"):
                if k.name == "Names":
                    continue
                try:
                    rid = int(k.name, 16)
                except ValueError:
                    continue
                c = sam.valori(k).get("C")
                if not isinstance(c, (bytes, bytearray)) or len(c) < 52:
                    continue
                n_off, n_len = struct.unpack_from("<II", c, 16)
                m_off, m_len, m_n = struct.unpack_from("<III", c, 40)
                nome = c[52 + n_off:52 + n_off + n_len].decode("utf-16-le", "replace")
                p = 52 + m_off
                for _ in range(m_n):
                    if p + 8 > len(c):
                        break
                    n_sub = c[p + 1]
                    sid = _registro.sid_da_bytes(bytes(c[p:p + 8 + 4 * n_sub]))
                    if sid:
                        gruppi.setdefault(sid, []).append((rid, nome))
                    p += 8 + 4 * n_sub
        visti_sid = set()
        if sam is not None:
            for k in sam.sottochiavi(r"SAM\Domains\Account\Users"):
                if k.name == "Names":
                    continue
                d = sam.valori(k)
                F, V = d.get("F"), d.get("V")
                if not isinstance(F, (bytes, bytearray)) or not isinstance(V, (bytes, bytearray)) or len(F) < 68 or len(V) < 0xCC:
                    raise ValueError(f"valori F/V mancanti o troppo corti in SAM\\Domains\\Account\\Users\\{k.name}")

                def voce(i):
                    o, ln, _ = struct.unpack_from("<III", V, 12 * i)
                    return bytes(V[0xCC + o:0xCC + o + ln])
                nome = voce(1).decode("utf-16-le", "replace") or None
                completo = voce(2).decode("utf-16-le", "replace") or None
                commento = voce(3).decode("utf-16-le", "replace") or None
                rid = struct.unpack_from("<I", F, 48)[0]
                acb = struct.unpack_from("<H", F, 56)[0]
                falliti, accessi = struct.unpack_from("<HH", F, 64)
                sid = f"{dominio}-{rid}" if dominio else str(rid)
                visti_sid.add(sid)
                prof = profili.get(sid)
                percorso = testo(sw.valori(prof).get("ProfileImagePath")) if (prof is not None and sw is not None) else None
                nt, lm = voce(14), voce(13)
                nt_presente = len(nt) == 20 or len(nt) >= 56     # 24 = blocco AES vuoto (nessuna password), 4 = vuoto vecchio formato
                v = {
                    "User Name": nome, "Full Name": completo, "Type of User": "Local User", "Security Identifier": sid,
                    "Relative Identifier": str(rid), "Profile Path": percorso,
                    "Last Local Login" + UTC: tempo.da_filetime(struct.unpack_from("<Q", F, 8)[0]),
                    "Last Password Change" + UTC: tempo.da_filetime(struct.unpack_from("<Q", F, 24)[0]),
                    "Last Incorrect Password Login" + UTC: tempo.da_filetime(struct.unpack_from("<Q", F, 40)[0]),
                    "Ultimo logoff" + UTC: tempo.da_filetime(struct.unpack_from("<Q", F, 16)[0]),
                    "Account scade" + UTC: tempo.da_filetime(struct.unpack_from("<Q", F, 32)[0]) if struct.unpack_from("<Q", F, 32)[0] != 0x7FFFFFFFFFFFFFFF else None,
                    "Password Required": str(not acb & 0x4),
                    "Password Secured": str(nt_presente),
                    "Account Description": commento,
                    "User Group(s)": ", ".join(n for _r, n in sorted(gruppi.get(sid, []))) or None,
                    "Local Login Count": accessi, "Accessi falliti": falliti,
                    "Account Disabled": str(bool(acb & 0x1)),
                    "Hash NT presente": "sì" if nt_presente else "no", "Hash LM presente": "sì" if (len(lm) == 20 or len(lm) >= 56) else "no",
                    "Flag dell'account": f"0x{acb:04X} (" + ", ".join(n for b, n in ACB.items() if acb & b) + ")",
                    "Origine": "SAM + ProfileList" if prof is not None else "SAM",
                }
                if auto_attivo and auto_utente and nome and auto_utente.lower() == nome.lower():
                    v["Auto Logon"] = "Enabled" if auto_password_chiaro else "Enabled (LSA Protected)"
                else:
                    v["Auto Logon"] = "Not Enabled"
                pos = [("SAM", rf"SAM\Domains\Account\Users\{k.name}"), ("SAM", r"SAM\Domains\Account")]
                if prof is not None:
                    pos.append(("SOFTWARE", rf"Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"))
                yield v, pos
        # profili senza account locale (account di sistema, Microsoft, dominio)
        for sid, k in profili.items():
            if sid in visti_sid:
                continue
            val = sw.valori(k)
            percorso = testo(val.get("ProfileImagePath"))
            integrato = sid in ("S-1-5-18", "S-1-5-19", "S-1-5-20")
            v = {"Type of User": "Built-in" if integrato else "Profile only (no local account in SAM)",
                 "Security Identifier": sid, "Profile Path": percorso, "Auto Logon": "Not Enabled",
                 "Origine": "ProfileList",
                 "User Name": None if integrato else (percorso.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1] if percorso else None)}
            yield v, [("SOFTWARE", rf"Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")]

    def profili(self):
        sw = self.h.get("SOFTWARE")
        for sid, k in self._profili().items():
            val = sw.valori(k)
            percorso = testo(val.get("ProfileImagePath"))
            alto, basso = val.get("LocalProfileLoadTimeHigh"), val.get("LocalProfileLoadTimeLow")
            ualto, ubasso = val.get("LocalProfileUnloadTimeHigh"), val.get("LocalProfileUnloadTimeLow")

            def ft(a, b):
                if isinstance(a, int) and isinstance(b, int):
                    return tempo.da_filetime((a << 32) | b)
                return None
            integrato = sid in ("S-1-5-18", "S-1-5-19", "S-1-5-20")
            nome = None if integrato or not percorso else percorso.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
            yield {"Security Identifier": sid, "Profile Path": percorso, "Utente": nome,
                   "Stato del profilo": val.get("State") if isinstance(val.get("State"), int) else None,
                   "Flags del profilo": val.get("Flags") if isinstance(val.get("Flags"), int) else None,
                   "Ultimo caricamento" + UTC: ft(alto, basso), "Ultimo scaricamento" + UTC: ft(ualto, ubasso),
                   "Ultima scrittura della chiave" + UTC: scritto(k),
                   "Cartella del profilo (percorso reale)": percorso}, [("SOFTWARE", rf"Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")]

    # ---- rete
    def interfacce(self):
        sy, sw = self.h.get("SYSTEM"), self.h.get("SOFTWARE")
        if sy is None:
            return
        cs = sy.control_set()
        nomi = {}
        for k in sy.sottochiavi(rf"{cs}\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}"):
            conn = sy.valori(sy.chiave(rf"{cs}\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{k.name}\Connection")) if sy.chiave(rf"{cs}\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{k.name}\Connection") is not None else {}
            if conn.get("Name"):
                nomi[k.name.lower()] = testo(conn.get("Name"))
        schede = {}
        if sw is not None:
            for k in sw.sottochiavi(r"Microsoft\Windows NT\CurrentVersion\NetworkCards"):
                val = sw.valori(k)
                if val.get("ServiceName"):
                    schede[str(val["ServiceName"]).lower()] = testo(val.get("Description"))
        for k in sy.sottochiavi(rf"{cs}\Services\Tcpip\Parameters\Interfaces"):
            val = sy.valori(k)
            if not val:
                continue
            guid = k.name
            dhcp = val.get("EnableDHCP")
            v = {"Adapter Name": nomi.get(guid.lower()) or guid, "GUID dell'interfaccia": guid,
                 "Description": schede.get(guid.lower()),
                 "DHCP Enabled?": ("Yes" if dhcp else "No") if isinstance(dhcp, int) else None,
                 "IPv4 Address": elenco_testo(val.get("IPAddress")), "IPv4 Subnet Mask": elenco_testo(val.get("SubnetMask")),
                 "Default Gateway(s)": elenco_testo(val.get("DefaultGateway")), "DNS Server(s)": elenco_testo(val.get("NameServer")),
                 "DNS Domain": elenco_testo(val.get("Domain")),
                 "DHCP IPv4 Address": elenco_testo(val.get("DhcpIPAddress")), "DHCP IPv4 Subnet Mask": elenco_testo(val.get("DhcpSubnetMask")),
                 "DHCP Default Gateway(s)": elenco_testo(val.get("DhcpDefaultGateway")), "DHCP DNS Server(s)": elenco_testo(val.get("DhcpNameServer")),
                 "DHCP Server": elenco_testo(val.get("DhcpServer")), "DHCP DNS Domain": elenco_testo(val.get("DhcpDomain")),
                 "Lease Obtained" + UTC: tempo.da_epoch(val["LeaseObtainedTime"]) if isinstance(val.get("LeaseObtainedTime"), int) else None,
                 "Lease Expires" + UTC: tempo.da_epoch(val["LeaseTerminatesTime"]) if isinstance(val.get("LeaseTerminatesTime"), int) else None,
                 "Ultima scrittura della chiave" + UTC: scritto(k)}
            gw = val.get("DhcpGatewayHardware")
            if isinstance(gw, (bytes, bytearray)) and len(gw) >= 14 and gw[4] == 6:
                v["MAC del gateway DHCP"] = mac_da_bytes(bytes(gw[8:14]))
            yield v, [("SYSTEM", rf"{cs}\Services\Tcpip\Parameters\Interfaces\{guid}")]

    def profili_rete(self):
        sw = self.h.get("SOFTWARE")
        if sw is None:
            return
        base = r"Microsoft\Windows NT\CurrentVersion\NetworkList"
        firme = {}
        for gruppo in ("Unmanaged", "Managed"):
            for k in sw.sottochiavi(rf"{base}\Signatures\{gruppo}"):
                val = sw.valori(k)
                g = testo(val.get("ProfileGuid"))
                if g:
                    firme[g.lower()] = (k, val, gruppo)
        for k in sw.sottochiavi(rf"{base}\Profiles"):
            val = sw.valori(k)
            nome = testo(val.get("ProfileName"))
            f = firme.get(k.name.lower())
            fval = f[1] if f else {}
            cat = val.get("Category")
            tipo = val.get("NameType")
            v = {"Profile Name": nome, "Network Name (SSID)": testo(fval.get("FirstNetwork")) if f and tipo == 71 else (testo(fval.get("FirstNetwork")) or None),
                 "Profile Created Date/Time - Local Time (yyyy-mm-dd)": tempo.da_systemtime(val.get("DateCreated"), fuso=self.fuso) if isinstance(val.get("DateCreated"), (bytes, bytearray)) else None,
                 "Last Connected Date/Time - Local Time (yyyy-mm-dd)": tempo.da_systemtime(val.get("DateLastConnected"), fuso=self.fuso) if isinstance(val.get("DateLastConnected"), (bytes, bytearray)) else None,
                 "DNS": testo(fval.get("DnsSuffix")),
                 "Default Gateway MAC": mac_da_bytes(fval.get("DefaultGatewayMac")),
                 "Categoria di rete": {0: "Pubblica", 1: "Privata", 2: "Dominio"}.get(cat) if isinstance(cat, int) else None,
                 "Tipo di rete": {71: "Wireless", 6: "Cablata", 23: "VPN", 243: "Banda larga mobile"}.get(tipo, str(tipo) if tipo is not None else None),
                 "Rete gestita": ("sì" if val.get("Managed") else "no") if isinstance(val.get("Managed"), int) else None,
                 "GUID del profilo": k.name, "Ultima scrittura della chiave" + UTC: scritto(k)}
            w = self.wlan.get((nome or "").lower()) or self.wlan.get((testo(fval.get("FirstNetwork")) or "").lower())
            if w:                                   # dal profilo XML di Wlansvc: tipo di connessione, cifratura (mai la chiave)
                v.update({"Broadcast SSID": w.get("broadcast"), "Connection Type": w.get("tipo"), "Connection Mode": w.get("modo"),
                          "Authentication": w.get("autenticazione"), "Encryption": w.get("cifratura")})
            pos = [("SOFTWARE", rf"{base}\Profiles\{k.name}")]
            if f:
                pos.append(("SOFTWARE", rf"{base}\Signatures\{f[2]}\{f[0].name}"))
            yield v, pos

    # ---- USB
    def usb(self):
        sy = self.h.get("SYSTEM")
        if sy is None:
            return
        cs = sy.control_set()
        GUID_PROP = r"Properties\{83da6326-97a6-4088-9453-a1923f573b29}"

        def istanze(ramo):
            for classe in sy.sottochiavi(rf"{cs}\Enum\{ramo}"):
                for ist in sy.sottochiavi(classe):
                    yield classe, ist

        def prop(ist_path, codice):
            k = sy.chiave(rf"{ist_path}\{GUID_PROP}\{codice}")
            return sy.valori(k).get("(default)") if k is not None else None
        usb_visti = set()
        elenco = []
        # USBSTOR e dischi SCSI
        for ramo in ("USBSTOR", "SCSI"):
            for classe, ist in istanze(ramo):
                if ramo == "SCSI" and not classe.name.lower().startswith("disk&"):
                    continue
                elenco.append((ramo, classe.name, ist.name, ist))
        stor_padri = set()
        for ramo, classe, ist_nome, ist in elenco:
            path = rf"{cs}\Enum\{ramo}\{classe}\{ist_nome}"
            padre = prop(path, "000A")
            if isinstance(padre, str):
                stor_padri.add(padre.lower())
        for classe, ist in istanze("USB"):
            if f"usb\\{classe.name}\\{ist.name}".lower() in stor_padri:
                continue
            elenco.append(("USB", classe.name, ist.name, ist))
        for ramo, classe, ist_nome, ist in elenco:
            path = rf"{cs}\Enum\{ramo}\{classe}\{ist_nome}"
            val = sy.valori(ist)
            padre = prop(path, "000A")
            vid = pid = None
            origine = classe if ramo == "USB" else (padre.split("\\")[1] if isinstance(padre, str) and padre.upper().startswith("USB\\") and padre.count("\\") >= 2 else "")
            import re as _re
            m = _re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", origine or "")
            if m:
                vid, pid = m.group(1).upper(), m.group(2).upper()
            v = {"Device Class ID": classe, "Serial Number": ist_nome, "Friendly Name": testo(val.get("FriendlyName")),
                 "Last Connected" + UTC: scritto(sy.chiave(rf"{cs}\Enum\{padre}") if isinstance(padre, str) and ramo != "USB" and sy.chiave(rf"{cs}\Enum\{padre}") is not None else ist),
                 "Install" + UTC: _registro.filetime_da_valore(prop(path, "0064")),
                 "First Install" + UTC: _registro.filetime_da_valore(prop(path, "0065")),
                 "Last Insertion" + UTC: _registro.filetime_da_valore(prop(path, "0066")),
                 "Last Removal" + UTC: _registro.filetime_da_valore(prop(path, "0067")),
                 "Class": testo(val.get("Class")), "Device Description": testo(val.get("DeviceDesc")), "Manufacturer": testo(val.get("Mfg")),
                 "Vendor ID": vid, "Product ID": pid, "Container ID": testo(val.get("ContainerID")), "Bus": ramo,
                 "Istanza del dispositivo padre": padre if isinstance(padre, str) else None}
            yield v, [("SYSTEM", path)]

    def browser(self, ntuser: Hive, utente: str | None):
        for proto in ("https", "http"):
            k = ntuser.chiave(rf"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{proto}\UserChoice")
            if k is None:
                continue
            progid = testo(ntuser.valori(k).get("ProgId"))
            if not progid:
                continue
            nome = BROWSER.get(progid)
            if nome is None:
                if progid.startswith("FirefoxURL"):
                    nome = "Mozilla Firefox"
                elif progid.startswith("Opera"):
                    nome = "Opera"
            yield {"Program ID": progid, "Browser Name": nome or progid, "Ultima scrittura della chiave" + UTC: scritto(k),
                   "Utente (NTUSER.DAT)": utente}, rf"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{proto}\UserChoice"
            return

    # ---- BAM/DAM
    def bam(self):
        sy = self.h.get("SYSTEM")
        if sy is None:
            return
        cs = sy.control_set()
        nomi = self.utenti_per_nome()
        for meccanismo in ("bam", "dam"):
            for base in (rf"{cs}\Services\{meccanismo}\State\UserSettings", rf"{cs}\Services\{meccanismo}\UserSettings"):
                for k in sy.sottochiavi(base):
                    if not k.name.upper().startswith("S-1-"):
                        continue
                    for i, (nome, (dato, _tipo)) in enumerate(sy.valori_tipi(k).items()):
                        if nome in ("Version", "SequenceNumber") or not isinstance(dato, (bytes, bytearray)) or len(dato) < 8:
                            continue
                        yield {"Percorso": nome, "Nome del programma": _registro.basename_win(nome),
                               "Ultima esecuzione" + UTC: tempo.da_filetime(bytes(dato[:8])), "SID": k.name,
                               "Utente": nomi.get(k.name), "Meccanismo": meccanismo.upper(), "Sequenza": i}, [("SYSTEM", rf"{base}\{k.name} : {nome}")]

    def utenti_per_nome(self) -> dict:
        """{sid: nome utente} per risolvere i SID (SAM, poi ProfileList)."""
        out = {}
        try:
            for v, _ in self.utenti():
                if v.get("Security Identifier") and v.get("User Name"):
                    out[v["Security Identifier"]] = v["User Name"]
        except Exception as e:   # un SAM illeggibile non deve impedire BAM
            self.avvisi.append(f"nomi utente per BAM non risolti: {e}")
        return out


# --------------------------------------------------------------------------------------------- elaborazione

def leggi_profilo_wlan(dati: bytes) -> dict:
    """Metadati di un profilo Wi-Fi XML di Wlansvc: nome, SSID, tipo e modo di connessione, autenticazione, cifratura, broadcast.

    La chiave (`keyMaterial`, di norma cifrata con DPAPI ma in chiaro se `protected` è false) NON viene letta né salvata.
    Un XML con DTD o entità è rifiutato (ValueError).
    """
    radice = fc.xml_sicuro(dati)

    def primo(*percorso):
        nodo = radice
        for nome in percorso:
            nodo = next((c for c in nodo if fc.nome_locale(c.tag) == nome), None)
            if nodo is None:
                return None
        return (nodo.text or "").strip() or None
    non_broadcast = primo("SSIDConfig", "nonBroadcast")
    return {"nome": primo("name"), "ssid": primo("SSIDConfig", "SSID", "name"),
            "tipo": primo("connectionType"), "modo": primo("connectionMode"),
            "autenticazione": primo("MSM", "security", "authEncryption", "authentication"),
            "cifratura": primo("MSM", "security", "authEncryption", "encryption"),
            "broadcast": None if non_broadcast is None else ("False" if non_broadcast.lower() == "true" else "True")}


def nome_hive(p: Path) -> str | None:
    n = p.name
    for estensione in (".LOG1", ".LOG2"):
        if n.upper().endswith(estensione):
            return None
    return n.upper() if n.upper() in ("SYSTEM", "SOFTWARE", "SAM") else ("NTUSER" if n.upper() == "NTUSER.DAT" else None)


def elabora(caso, es, file, args):
    t_os = caso.definisci_tipo("Operating System Information", "Operating System", CAMPI_OS, parser="registro-sistema",
                               descrizione="Versione di Windows, nome macchina, ultimo arresto")
    t_tz = caso.definisci_tipo("Timezone Information", "Operating System", CAMPI_TZ, parser="registro-sistema",
                               descrizione="Fuso orario configurato")
    t_ut = caso.definisci_tipo("User Accounts - Windows", "Operating System", CAMPI_UTENTI, parser="registro-sistema",
                               descrizione="Account locali del SAM e profili di sistema; gli hash non sono salvati")
    t_if = caso.definisci_tipo("Network Interfaces (Registry)", "Operating System", CAMPI_NETIF, parser="registro-sistema",
                               descrizione="Configurazione TCP/IP delle schede")
    t_np = caso.definisci_tipo("Network Profiles", "Operating System", CAMPI_NETPROF, parser="registro-sistema",
                               descrizione="Reti a cui il PC si è collegato (NetworkList)")
    t_usb = caso.definisci_tipo("USB Devices", "Connected Devices", CAMPI_USB, parser="registro-sistema",
                                descrizione="Dispositivi USB e dischi ricavati da Enum")
    t_br = caso.definisci_tipo("Default Browser", "Operating System", CAMPI_BROWSER, parser="registro-sistema",
                               descrizione="Browser predefinito dell'utente")
    t_bam = caso.definisci_tipo("BAM/DAM - Esecuzioni", "Nostri", CAMPI_BAM, parser="registro-sistema",
                                descrizione="Programmi eseguiti per utente (Background/Desktop Activity Moderator)")
    t_pr = caso.definisci_tipo("Profili utente (ProfileList)", "Nostri", CAMPI_PROFILI, parser="registro-sistema",
                               descrizione="Profili utente registrati in SOFTWARE")

    gruppi: dict[str, Path] = {}
    ntuser: list[Path] = []
    for p in file:
        n = nome_hive(p)
        if n == "NTUSER":
            ntuser.append(p)
        elif n and n not in gruppi:
            gruppi[n] = p
    note = []
    with ExitStack() as pila:
        hive: dict[str, Hive] = {}
        sorgenti: dict[str, int] = {}
        for nome, p in gruppi.items():
            es.conta_ingresso()
            sorgenti[nome] = caso.sorgente_da_file(p)
            try:
                h = pila.enter_context(Hive(p))
            except Exception as e:
                es.errore("hive illeggibile", sorgente_id=sorgenti[nome], dove=p.name, eccezione=e)
                continue
            hive[nome] = h
            note.append(f"{nome}: {h.esito_log}")
            if h.esito_log.applicati or h.esito_log.sporco:
                es.avviso(f"registri di transazione di {nome}: {h.esito_log}", sorgente_id=sorgenti[nome], dove=p.name)
        es.nota = "; ".join(note)
        # il fuso va letto per primo: le date locali di Network Profiles dipendono da lui
        lettore = Lettore(hive, caso.fuso)
        for p in file:                      # profili Wi-Fi XML (ProgramData/Microsoft/Wlansvc/Profiles): solo metadati
            if p.suffix.lower() == ".xml":
                es.conta_ingresso()
                try:
                    w = leggi_profilo_wlan(p.read_bytes())
                    for chiave in (w["nome"], w["ssid"]):
                        if chiave:
                            lettore.wlan.setdefault(chiave.lower(), w)
                except Exception as e:
                    es.errore("profilo Wi-Fi XML illeggibile", sorgente_id=caso.sorgente_da_file(p), dove=p.name, eccezione=e)
        fuso_win = None
        try:
            for v, pos, fuso_win in lettore.fuso_orario():
                _scrivi(es, t_tz, v, pos, sorgenti)
        except Exception as e:
            es.errore("fuso orario illeggibile", sorgente_id=sorgenti.get("SYSTEM"), dove="TimeZoneInformation", eccezione=e)
        if fuso_win and not caso.leggi("fuso_windows"):
            caso.imposta("fuso_windows", fuso_win)
        lettore.fuso = caso.fuso
        if lettore.fuso is None:
            es.avviso("fuso orario della macchina non noto: le date locali di Network Profiles restano senza valore UTC")
        for tipo, generatore, nome_h, dove in (
                (t_os, lettore.sistema_operativo, "SOFTWARE", "Windows NT\\CurrentVersion"),
                (t_ut, lettore.utenti, "SAM", "SAM\\Domains\\Account\\Users"),
                (t_if, lettore.interfacce, "SYSTEM", "Tcpip\\Parameters\\Interfaces"),
                (t_np, lettore.profili_rete, "SOFTWARE", "NetworkList\\Profiles"),
                (t_usb, lettore.usb, "SYSTEM", "Enum"),
                (t_bam, lettore.bam, "SYSTEM", "bam/dam"),
                (t_pr, lettore.profili, "SOFTWARE", "ProfileList")):
            if nome_h not in hive:
                continue
            try:
                for elemento in generatore():
                    v, pos = elemento[0], elemento[1]
                    _scrivi(es, tipo, v, pos, sorgenti)
            except Exception as e:
                es.errore(f"record illeggibile ({tipo.nome})", sorgente_id=sorgenti.get(nome_h), dove=dove, eccezione=e)
        for av in lettore.avvisi:
            es.avviso(av, sorgente_id=sorgenti.get("SYSTEM"))
        # browser predefinito: un NTUSER.DAT per utente
        for p in ntuser:
            es.conta_ingresso()
            sid_src = caso.sorgente_da_file(p)
            utente = p.parent.name
            try:
                with Hive(p) as h:
                    if h.esito_log.applicati or h.esito_log.sporco:
                        es.avviso(f"registri di transazione di {p.name}: {h.esito_log}", sorgente_id=sid_src, dove=p.parent.name)
                    for v, chiave in lettore.browser(h, utente):
                        es.hit(t_br, v, sid_src, posizione="chiave_registro", valore_posizione=chiave)
            except Exception as e:
                es.errore("NTUSER.DAT illeggibile", sorgente_id=sid_src, dove=f"{p.parent.name}/{p.name}", eccezione=e)


def _scrivi(es, tipo, valori, posizioni, sorgenti):
    """Un hit con la prima posizione come principale e le altre come 'altre_posizioni'."""
    import casodb
    posizioni = [(n, c) for n, c in posizioni if n in sorgenti]
    if not posizioni:
        return
    primo = posizioni[0]
    altre = [casodb.Posizione(sorgenti[n], "chiave_registro", c) for n, c in posizioni[1:]]
    es.hit(tipo, valori, sorgenti[primo[0]], posizione="chiave_registro", valore_posizione=primo[1], altre_posizioni=altre)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
