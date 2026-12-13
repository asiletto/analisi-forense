# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libevtx-python>=20240504", "python-evtx>=0.8"]
# ///
"""Prova del parser degli eventi (.evtx) con file sintetici (costruiti qui, nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_eventi.py

Due livelli.
1. Interpretazione (funzioni pure del parser, senza file né database): da XML di evento a campi, tabella
   dei sotto-tipi (lo strumento di riferimento e nostri) con un evento inventato per ogni ID, controllo di coerenza della tabella.
2. Lettura e scrittura: si costruiscono veri file .evtx (blocchi ElfChnk, record con XML binario e modello
   inline, checksum), compreso un file la cui intestazione dichiara un blocco solo ma ne contiene due, e un
   file rotto. Il parser parte dalla riga di comando come lo lancerebbe l'orchestratore; si controllano
   hit, campi, hit derivati collegati all'origine, record recuperati, posizioni (offset), errori e rilancio.
Dati inventati: macchina PC-PROVA, utente mario, indirizzi 192.0.2.x, date nel 2020.
"""
import datetime as dt
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

PARSER = PLUGIN / "skills" / "artefatti-windows" / "scripts" / "eventi.py"
_spec = importlib.util.spec_from_file_location("eventi", PARSER)
eventi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(eventi)

SEC = "Microsoft-Windows-Security-Auditing"
T0 = dt.datetime(2020, 1, 1, 12, 0, 0, 123456, tzinfo=dt.timezone.utc)


# --------------------------------------------------------------------------- costruttore di file .evtx sintetici

EPOCA1601 = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)


def filetime(d: dt.datetime) -> int:
    return int((d - EPOCA1601).total_seconds()) * 10**7 + d.microsecond * 10


def _nome(testo: str) -> bytes:
    return struct.pack("<IHH", 0, 0, len(testo)) + testo.encode("utf-16-le") + b"\0\0"


def _valore(testo: str) -> bytes:
    return b"\x05\x01" + struct.pack("<H", len(testo)) + testo.encode("utf-16-le")


def elemento(pos, nome, attributi=(), figli=None, testo=None) -> bytes:
    """XML binario di un elemento (nomi in linea, nessuna sostituzione); pos = offset nel blocco."""
    attributi = list(attributi)
    n = _nome(nome)
    cur = pos + 11 + len(n)
    attr = b""
    if attributi:
        cur += 4
        for i, (an, av) in enumerate(attributi):
            a = bytes([0x46 if i < len(attributi) - 1 else 0x06]) + struct.pack("<I", cur + 5) + _nome(an) + _valore(av)
            attr += a
            cur += len(a)
    corpo = b""
    if figli is not None or testo is not None:
        chiudi, fine = b"\x02", b"\x04"
        cur += 1
        if testo is not None:
            corpo = _valore(testo)
        else:
            for f in figli:
                b = f(cur)
                corpo += b
                cur += len(b)
    else:
        chiudi, fine = b"\x03", b""
    dopo_size = 4 + len(n) + (4 + len(attr) if attributi else 0) + len(chiudi) + len(corpo) + len(fine)
    out = bytes([0x41 if attributi else 0x01]) + struct.pack("<HII", 0xFFFF, dopo_size, pos + 11) + n
    if attributi:
        out += struct.pack("<I", len(attr)) + attr
    return out + chiudi + corpo + fine


def E(nome, attributi=(), figli=None, testo=None):
    return lambda pos: elemento(pos, nome, attributi, figli, testo)


def evento_senza_id(computer="PC-PROVA"):
    """Albero di un evento privo di EventID: python-evtx ne ricava un XML che l'interpretazione rifiuta."""
    sistema = [E("Provider", [("Name", "P")]), E("Channel", testo="C"), E("Computer", testo=computer)]
    return E("Event", figli=[E("System", figli=sistema), E("EventData", figli=[E("Data", [("Name", "k")], testo="v")])])


def evento(id_, record, quando, provider, canale, dati=(), userid=None, livello=4, userdata=None, computer="PC-PROVA"):
    """Albero di un evento. `dati` = coppie (nome, valore) di EventData; `userdata` = (nome elemento, [(nome, valore)])."""
    sistema = [E("Provider", [("Name", provider)]), E("EventID", testo=str(id_)), E("Version", testo="0"),
               E("Level", testo=str(livello)), E("Task", testo="0"), E("Opcode", testo="0"),
               E("Keywords", testo="0x8020000000000000"),
               E("TimeCreated", [("SystemTime", quando.strftime("%Y-%m-%dT%H:%M:%S.") + f"{quando.microsecond:06d}00Z")]),
               E("EventRecordID", testo=str(record)), E("Correlation"),
               E("Execution", [("ProcessID", "4"), ("ThreadID", "8")]), E("Channel", testo=canale),
               E("Computer", testo=computer), E("Security", [("UserID", userid)] if userid else [])]
    if userdata:
        corpo = E("UserData", figli=[E(userdata[0], figli=[E(k, testo=v) for k, v in userdata[1]])])
    else:
        corpo = E("EventData", figli=[E("Data", [("Name", k)], testo=v) for k, v in dati])
    return E("Event", figli=[E("System", figli=sistema), corpo])


def _record(pos_blocco, numero, quando, albero) -> bytes:
    off_def = pos_blocco + 24 + 4 + 10
    dati = b"\x0f\x01\x01\x00" + albero(off_def + 24 + 4) + b"\x00"
    modello = struct.pack("<I", 0) + struct.pack("<I", numero) + bytes(12) + struct.pack("<I", len(dati)) + dati
    corpo = b"\x0f\x01\x01\x00\x0c\x01" + struct.pack("<II", numero, off_def) + modello + struct.pack("<I", 0) + b"\x00"
    size = 24 + len(corpo) + 4
    pad = (8 - size % 8) % 8
    size += pad
    return struct.pack("<IIQQ", 0x2A2A, size, numero, filetime(quando)) + corpo + bytes(pad) + struct.pack("<I", size)


def blocco(primo, record_def) -> bytes:
    """Un blocco ElfChnk da 64 KiB. record_def: (numero, quando, albero)."""
    pos, rs, ultimo = 0x200, [], 0x200
    for numero, quando, albero in record_def:
        r = _record(pos, numero, quando, albero)
        ultimo = pos
        rs.append(r)
        pos += len(r)
    dati = b"".join(rs)
    h = bytearray(0x200)
    h[0:8] = b"ElfChnk\0"
    struct.pack_into("<QQQQIIII", h, 8, primo, record_def[-1][0], primo, record_def[-1][0], 0x80, ultimo, pos, zlib.crc32(dati))
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:0x78]) + bytes(h[0x80:0x200])))
    return (bytes(h) + dati).ljust(0x10000, b"\0")


def file_evtx(blocchi, dichiarati=None) -> bytes:
    """Un file .evtx; `dichiarati` = blocchi dichiarati dall'intestazione (predefinito: tutti)."""
    n = len(blocchi) if dichiarati is None else dichiarati
    h = bytearray(4096)
    h[0:8] = b"ElfFile\0"
    struct.pack_into("<QQQIHHHH", h, 8, 0, max(n - 1, 0), 1, 0x80, 1, 3, 0x1000, n)
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:0x78])))
    return bytes(h) + b"".join(blocchi)


# --------------------------------------------------------------------------- prove di interpretazione

def xml_evento(id_, provider, canale, corpo, userid=None):
    sec = f'<Security UserID="{userid}"/>' if userid else "<Security/>"
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="{provider}" Guid="{{54849625-5478-4994-A5BA-3E3B0328C30D}}"/><EventID>{id_}</EventID>'
            f'<Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>'
            f'<TimeCreated SystemTime="2020-01-01T12:00:00.1234567Z"/><EventRecordID>7</EventRecordID><Correlation/>'
            f'<Execution ProcessID="4" ThreadID="8"/><Channel>{canale}</Channel><Computer>PC-PROVA</Computer>{sec}</System>'
            f'{corpo}</Event>')


def dati(**kw):
    return "<EventData>" + "".join(f'<Data Name="{k}">{v}</Data>' for k, v in kw.items()) + "</EventData>"


def userdata(nome, **kw):
    return f'<UserData><{nome} xmlns="urn:esempio">' + "".join(f"<{k}>{v}</{k}>" for k, v in kw.items()) + f"</{nome}></UserData>"


class ProvaInterpretazione(unittest.TestCase):
    def sottotipi(self, xml):
        ev = eventi.interpreta(xml)
        principale = {eventi.UTC: tempo_fittizio, "Event Record ID": ev["record"]}
        return {nome: eventi.valori_sottotipo(nome, r, ev, principale, xml) for nome, r in eventi.regole_per(ev)}

    def test_sistema_e_dati(self):
        ev = eventi.interpreta(xml_evento(4624, SEC, "Security", dati(LogonType="2", TargetUserName="mario"), "S-1-5-18"))
        self.assertEqual((ev["id"], ev["provider"], ev["canale"], ev["computer"], ev["record"]), (4624, SEC, "Security", "PC-PROVA", 7))
        self.assertEqual(ev["guid"], "54849625-5478-4994-a5ba-3e3b0328c30d")
        self.assertEqual(ev["dati"], {"LogonType": "2", "TargetUserName": "mario"})
        self.assertEqual((ev["userid"], ev["livello"], ev["task"], ev["pid"]), ("S-1-5-18", 0, 12544, "4"))
        self.assertTrue(ev["ora"].startswith("2020-01-01T12:00:00.1234567"))

    def test_userdata_dati_senza_nome_e_duplicati(self):
        ev = eventi.interpreta(xml_evento(21, "P", "C", userdata("EventXML", User="PC-PROVA\\mario", Address="192.0.2.5")))
        self.assertEqual(ev["dati"], {"User": "PC-PROVA\\mario", "Address": "192.0.2.5"})
        ev = eventi.interpreta(xml_evento(1033, "MsiInstaller", "Application",
                                          "<EventData><Data>Prodotto</Data><Data>1.0</Data><Binary>0A0B</Binary></EventData>"))
        self.assertEqual(ev["dati"], {"Data1": "Prodotto", "Data2": "1.0"})
        self.assertEqual(ev["binario"], "0A0B")
        ev = eventi.interpreta(xml_evento(1, "P", "C", '<EventData><Data Name="a">1</Data><Data Name="a">2</Data></EventData>'))
        self.assertEqual(ev["dati"], {"a": "1", "a#2": "2"})
        ev = eventi.interpreta(xml_evento(1, "P", "C", "<EventData><Data><string>uno</string><string></string><string>tre</string></Data></EventData>"))
        self.assertEqual(ev["dati"], {"Data1": "uno", "Data2": "", "Data3": "tre"})        # forma di python-evtx

    def test_incerto_per_negativi_e_markup(self):
        self.assertTrue(eventi.interpreta(xml_evento(1, "P", "C", dati(Codice="-1")))["incerto"])
        self.assertTrue(eventi.interpreta(xml_evento(1, "P", "C", '<EventData><Data Name="x"><i>1</i></Data></EventData>'))["incerto"])
        self.assertNotIn("incerto", eventi.interpreta(xml_evento(1, "P", "C", dati(Codice="1"))))

    def test_xml_ostile_e_rotto(self):
        with self.assertRaises(ValueError):
            eventi.interpreta('<!DOCTYPE x [<!ENTITY a "b">]><Event><System><EventID>1</EventID></System></Event>')
        with self.assertRaises(ValueError):
            eventi.interpreta("<Altro/>")
        # intestazione leggibile e corpo rotto: l'interpretazione parziale recupera l'essenziale
        ev = eventi.interpreta_parziale(xml_evento(4688, SEC, "Security", "<Ԁਁ䌀栀 Name='x'>1</Ԁਁ䌀栀>"))
        self.assertEqual((ev["id"], ev["record"], ev["canale"], ev["provider"]), (4688, 7, "Security", SEC))
        self.assertEqual(ev["dati"], {})

    def test_compatta_xml(self):
        self.assertEqual(eventi.compatta_xml("<a>\n  <b>x\n\ty</b>\n</a>\n"), "<a>\n<b>x\n\ty</b>\n</a>")

    def test_user_events(self):
        s = self.sottotipi(xml_evento(4624, SEC, "Security", dati(
            SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", TargetUserSid="S-1-5-21-1-2-3-1000",
            TargetUserName="mario", TargetDomainName="PC-PROVA", LogonType="10")))
        v = s["Windows Event Logs - User Events"]
        self.assertEqual((v["Logon Type"], v["Subject Username"], v["Target Username"], v["Target User SID"]),
                         ("10-Remote Interactive", "-", "mario", "S-1-5-21-1-2-3-1000"))
        self.assertEqual(v["Event Description Summary"], "An account was successfully logged on.")
        v = self.sottotipi(xml_evento(4720, SEC, "Security", dati(TargetUserName="nuovo", TargetDomainName="PC-PROVA",
                                                                   TargetSid="S-1-5-21-1-2-3-1001", SubjectUserName="mario")))[
            "Windows Event Logs - User Events"]
        self.assertEqual((v["Target Username"], v["Target User SID"], v["Subject Username"]), ("nuovo", "S-1-5-21-1-2-3-1001", "mario"))
        self.assertNotIn("Logon Type", v)

    def test_service_events(self):
        s = self.sottotipi(xml_evento(7045, "Service Control Manager", "System", dati(
            ServiceName="Servizio inventato", ImagePath="C:\\\\esempio\\\\svc.exe", ServiceType="servizio", StartType="Avvio automatico",
            AccountName="LocalSystem")))
        v = s["Windows Event Logs - Service Events"]
        self.assertEqual((v["Service Name"], v["Service File Name"], v["Service Account"]), ("Servizio inventato", "C:\\\\esempio\\\\svc.exe", "LocalSystem"))
        v = self.sottotipi(xml_evento(7040, "Service Control Manager", "System", dati(
            param1="Servizio X", param2="Avvio su richiesta", param3="Avvio automatico", param4="x")))["Windows Event Logs - Service Events"]
        self.assertEqual(v["Service Name"], "Servizio X")
        self.assertEqual(v["Event Description Summary"],
                         "The start type of the Servizio X service was changed from Avvio su richiesta to Avvio automatico.")
        self.assertNotIn("Service File Name", v)

    def test_networking_pnp_system_storage_script(self):
        v = self.sottotipi(xml_evento(11001, "Microsoft-Windows-WLAN-AutoConfig", "Microsoft-Windows-WLAN-AutoConfig/Operational", dati(
            Adapter="Scheda inventata", DeviceGuid="{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}", LocalMac="00:00:5E:00:53:01",
            SSID="RETE-PROVA")))["Windows Event Logs - Networking Events"]
        self.assertEqual((v["Network Name (SSID)"], v["Local MAC Address"], v["Unique Device Identifier"]),
                         ("RETE-PROVA", "00:00:5E:00:53:01", "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"))
        v = self.sottotipi(xml_evento(20003, "Microsoft-Windows-UserPnp", "System", userdata("AddServiceID", ServiceName="WUDFWpdFs")))[
            "Windows Event Logs - User PNP Events"]
        self.assertEqual(v["Service Name"], "WUDFWpdFs")
        s4616 = self.sottotipi(xml_evento(4616, SEC, "Security", dati(
            SubjectUserSid="S-1-5-19", SubjectUserName="SERVIZIO", SubjectDomainName="NT AUTHORITY", SubjectLogonId="0x00000000000003e5",
            ProcessId="0x00000000000007bc", ProcessName="C:\\\\Windows\\\\svchost.exe", PreviousTime="2020-01-01T10:00:00.5000000Z",
            NewTime="2020-01-01T11:00:00.0000000Z")))
        self.assertEqual((s4616["Windows Event Logs - System Events"]["Subject ID"], s4616["Windows Event Logs - System Events"]["Process ID"]),
                         ("0x00000000000003E5", "0x00000000000007BC"))
        c = s4616["Eventi - Cambio dell'ora di sistema"]
        self.assertEqual(c["Ora precedente"].iso, "2020-01-01T10:00:00.500000Z")
        self.assertEqual(c["Nuova ora"].iso, "2020-01-01T11:00:00.000000Z")
        d = dati(DiskNumber="1", Capacity="61865984000", Manufacturer="Marca", Model="Chiavetta", SerialNumber="SN1", ParentId="USB\\\\X")
        v = self.sottotipi(xml_evento(1006, "Microsoft-Windows-Partition", "Microsoft-Windows-Partition/Diagnostic", d))[
            "Windows Event Logs - Storage Device Events"]
        self.assertEqual((v["Action"], v["Total Capacity (Bytes)"], v["Model"], v["Event Description Summary"]),
                         ("Connected", "61865984000", "Chiavetta", "Storage Device Marca Chiavetta Connected."))
        v = self.sottotipi(xml_evento(1006, "Microsoft-Windows-Partition", "Microsoft-Windows-Partition/Diagnostic", d.replace("61865984000", "0")))[
            "Windows Event Logs - Storage Device Events"]
        self.assertEqual(v["Action"], "Disconnected")
        v = self.sottotipi(xml_evento(5860, "Microsoft-Windows-WMI-Activity", "Microsoft-Windows-WMI-Activity/Operational", userdata(
            "Operation_TemporaryEssStarted", User="PC-PROVA\\\\mario", ClientMachine="PC-PROVA", Processid="5376", Query="SELECT * FROM x")))
        self.assertEqual(v["Windows Event Logs - Script Events"]["Command"], "SELECT * FROM x")

    def test_sottotipi_nostri(self):
        s = self.sottotipi(xml_evento(21, "Microsoft-Windows-TerminalServices-LocalSessionManager",
                                      "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                                      userdata("EventXML", User="PC-PROVA\\mario", SessionID="2", Address="192.0.2.5")))
        v = s["Eventi - Desktop remoto (RDP)"]
        self.assertEqual((v["Azione"], v["Utente"], v["Indirizzo di origine"], v["ID sessione"]),
                         ("Accesso alla sessione riuscito", "PC-PROVA\\mario", "192.0.2.5", "2"))
        v = self.sottotipi(xml_evento(1149, "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
                                      "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                                      userdata("EventXML", Param1="mario", Param2="PC-PROVA", Param3="192.0.2.9")))["Eventi - Desktop remoto (RDP)"]
        self.assertEqual((v["Utente"], v["Dominio"], v["Indirizzo di origine"]), ("mario", "PC-PROVA", "192.0.2.9"))
        v = self.sottotipi(xml_evento(4672, SEC, "Security", dati(
            SubjectUserSid="S-1-5-18", SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY", SubjectLogonId="0x3e7",
            PrivilegeList="SeDebugPrivilege\n\t\t\tSeTcbPrivilege")))["Eventi - Privilegi speciali"]
        self.assertEqual(v["Privilegi"], "SeDebugPrivilege, SeTcbPrivilege")
        v = self.sottotipi(xml_evento(4688, SEC, "Security", dati(
            NewProcessName="C:\\\\Windows\\\\System32\\\\cmd.exe", CommandLine="cmd.exe /c whoami", ParentProcessName="C:\\\\esempio\\\\p.exe",
            SubjectUserName="mario", NewProcessId="0x1a4", TokenElevationType="%%1937")))["Eventi - Creazione di processi"]
        self.assertEqual((v["Riga di comando"], v["Processo padre"], v["Utente"]), ("cmd.exe /c whoami", "C:\\\\esempio\\\\p.exe", "mario"))
        v = self.sottotipi(xml_evento(4798, SEC, "Security", dati(TargetUserName="mario", TargetDomainName="PC-PROVA", TargetSid="S-1-5-21-1-2-3-1000",
                                                                 SubjectUserName="PC-PROVA$", CallerProcessName="C:\\\\x.exe")))["Eventi - Enumerazione di account e gruppi"]
        self.assertEqual((v["Azione"], v["Oggetto enumerato"], v["Processo"]), ("Appartenenza ai gruppi locali di un utente enumerata", "mario", "C:\\\\x.exe"))
        v = self.sottotipi(xml_evento(4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", dati(
            MessageNumber="1", MessageTotal="2", ScriptBlockText="Get-Process", ScriptBlockId="aaaa-bbbb", Path="C:\\\\s.ps1"), "S-1-5-21-1-2-3-1000"))[
            "Eventi - PowerShell"]
        self.assertEqual((v["Blocco di script"], v["Parte"], v["Parti totali"], v["Percorso dello script"], v["Utente (SID)"]),
                         ("Get-Process", "1", "2", "C:\\\\s.ps1", "S-1-5-21-1-2-3-1000"))
        v = self.sottotipi(xml_evento(1102, "Microsoft-Windows-Eventlog", "Security", userdata(
            "LogFileCleared", SubjectUserName="mario", SubjectDomainName="PC-PROVA")))["Eventi - Cancellazione dei registri eventi"]
        self.assertEqual((v["Registro cancellato"], v["Utente"]), ("Security", "mario"))
        v = self.sottotipi(xml_evento(104, "Microsoft-Windows-Eventlog", "System", userdata(
            "LogFileCleared", SubjectUserName="mario", Channel="Application")))["Eventi - Cancellazione dei registri eventi"]
        self.assertEqual(v["Registro cancellato"], "Application")
        self.assertEqual(self.sottotipi(xml_evento(104, "Altro", "System", userdata("LogFileCleared", Channel="x"))), {})   # provider diverso
        v = self.sottotipi(xml_evento(1074, "User32", "System", dati(
            param1="C:\\\\Windows\\\\winlogon.exe", param3="Altro", param5="Riavvia", param6="manutenzione", param7="PC-PROVA\\\\mario")))[
            "Eventi - Avvio e arresto del sistema"]
        self.assertEqual((v["Azione"], v["Tipo"], v["Utente"]), ("Arresto o riavvio avviato", "Riavvia", "PC-PROVA\\\\mario"))
        v = self.sottotipi(xml_evento(106, "Microsoft-Windows-TaskScheduler", "Microsoft-Windows-TaskScheduler/Operational", dati(
            TaskName="\\\\Aggiorna", UserContext="PC-PROVA\\\\mario")))["Eventi - Attività pianificate"]
        self.assertEqual((v["Azione"], v["Nome dell'attività"], v["Utente"]), ("Attività registrata", "\\\\Aggiorna", "PC-PROVA\\\\mario"))
        v = self.sottotipi(xml_evento(1116, "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational", dati(**{
            "Threat Name": "Test.Esempio", "Severity Name": "Alta", "Path": "file:_C:\\\\x.exe"})))["Eventi - Windows Defender"]
        self.assertEqual((v["Minaccia"], v["Gravità"]), ("Test.Esempio", "Alta"))
        v = self.sottotipi(xml_evento(8001, "Microsoft-Windows-WLAN-AutoConfig", "Microsoft-Windows-WLAN-AutoConfig/Operational", dati(
            SSID="RETE-PROVA", ProfileName="RETE-PROVA", InterfaceDescription="Scheda", AuthenticationAlgorithm="WPA2")))["Eventi - Wi-Fi e profili di rete"]
        self.assertEqual((v["Azione"], v["Nome della rete (SSID)"], v["Autenticazione"]), ("Connessione a una rete wireless riuscita", "RETE-PROVA", "WPA2"))
        v = self.sottotipi(xml_evento(1033, "MsiInstaller", "Application", "<EventData><Data>Programma</Data><Data>2.0</Data><Data>1033</Data>"
                                      "<Data>0</Data><Data>Ditta</Data></EventData>"))["Eventi - Installazione di programmi"]
        self.assertEqual((v["Prodotto"], v["Versione"], v["Produttore"], v["Esito"]), ("Programma", "2.0", "Ditta", "0"))

    def test_coerenza_della_tabella(self):
        for nome, d in eventi.SOTTOTIPI.items():
            campi = {c[0] for c in d["campi"]}
            self.assertEqual(len(campi), len(d["campi"]), nome)
            for r in d["regole"]:
                self.assertLessEqual(set(r["campi"]), campi, f"{nome}: campi non definiti")
                for spec in r["campi"].values():
                    for trasf in [p.split(">")[1] for p in spec.replace("=", "").split("{") if ">" in p] + \
                                 ([spec.rsplit(">", 1)[1]] if ">" in spec and not spec.startswith("=") else []):
                        self.assertIn(trasf.rstrip("}").split("}")[0], eventi.TRASFORMA, f"{nome}: trasformazione {trasf}")
                if d["gruppo"] != eventi.GRUPPO_RIFERIMENTO and r.get("azione"):
                    self.assertIn("Azione", campi, nome)
        # i 7 sotto-tipi dello strumento di riferimento ci sono tutti, con i loro campi
        rif = [n for n, d in eventi.SOTTOTIPI.items() if d["gruppo"] == eventi.GRUPPO_RIFERIMENTO]
        self.assertEqual(len(rif), 7)
        for n in rif:
            self.assertTrue(n.startswith("Windows Event Logs - "))
            self.assertEqual([c.nome for c in eventi.campi_sottotipo(n)][:4],
                             ["Event ID", eventi.UTC, "Event Record ID", "Event Description Summary"])
            self.assertEqual(eventi.campi_sottotipo(n)[-1].nome, "Event Data")


class _Tempo:
    iso = "2020-01-01T12:00:00.123456Z"


tempo_fittizio = _Tempo()


class ProvaInterpretazioneExtra(unittest.TestCase):
    """Rami dell'interpretazione non toccati dalle prove sopra, con XML costruiti a mano."""

    def test_provider_event_source_name(self):
        xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
               '<Provider EventSourceName="MioServizio"/><EventID>1</EventID></System></Event>')
        self.assertEqual(eventi.interpreta(xml)["provider"], "MioServizio")

    def test_control_char_recuperato(self):
        ev = eventi.interpreta(xml_evento(1, "P", "C", dati(x="prima\x07dopo")))
        self.assertEqual(ev["dati"]["x"], "prima?dopo")

    def test_eventdata_figlio_non_data(self):
        ev = eventi.interpreta(xml_evento(1, "P", "C", "<EventData><Altro>valore</Altro></EventData>"))
        self.assertEqual(ev["dati"]["Altro"], "valore")

    def test_userdata_annidato_e_duplicati(self):
        xml = xml_evento(7, "P", "C", '<UserData><E xmlns="u"><X>1</X><X>2</X><G><H>9</H></G></E></UserData>')
        ev = eventi.interpreta(xml)
        self.assertEqual(ev["dati"]["X"], "1")
        self.assertEqual(ev["dati"]["X#2"], "2")
        self.assertEqual(ev["dati"]["G.H"], "9")

    def test_userdata_foglia_diretta(self):
        ev = eventi.interpreta(xml_evento(7, "P", "C", "<UserData><Diretta>v</Diretta></UserData>"))
        self.assertEqual(ev["dati"]["Diretta"], "v")

    def test_corpo_diverso_con_figli(self):
        xml = (xml_evento(1, "P", "C", "").replace("</Event>", "")
               + '<ProcessingErrorData><DataItemName>Campo</DataItemName></ProcessingErrorData></Event>')
        ev = eventi.interpreta(xml)
        self.assertEqual(ev["dati"]["DataItemName"], "Campo")

    def test_evento_senza_event_id(self):
        with self.assertRaises(ValueError):
            eventi.interpreta('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                              '<System><Channel>C</Channel></System></Event>')
        with self.assertRaises(ValueError):
            eventi.interpreta_parziale("<Event><System><Channel>C</Channel></System></Event>")

    def test_canale_discorde(self):
        s = {nome: r for nome, r in eventi.regole_per(
            eventi.interpreta(xml_evento(104, "Microsoft-Windows-Eventlog", "Application",
                                         userdata("LogFileCleared", Channel="x"))))}
        self.assertEqual(s, {})                                            # canale diverso da quello della regola

    def test_valori_principale_binario(self):
        ev = eventi.interpreta(xml_evento(1, "P", "C", "<EventData><Data>x</Data><Binary>0A0B</Binary></EventData>"))
        v = eventi.valori_principale(ev, "<Event/>", "completo", tempo_fittizio, None)
        self.assertIn("Binary", json.loads(v["Dati"]))

    def test_scansiona_blocchi_dimensione_in_coda_errata(self):
        b = blocco(1, [(1, T0, evento(1, 1, T0, "P", "C"))])
        b = bytearray(b)
        pos = 0x200
        dim = struct.unpack_from("<I", b, pos + 4)[0]
        struct.pack_into("<I", b, pos + dim - 4, dim + 1)                  # dimensione ripetuta in coda diversa: catena interrotta
        _dich, voci = eventi.scansiona_blocchi(file_evtx([bytes(b)]))
        self.assertEqual(voci, {})

    def test_interpreta_record_parziale_e_ripiego_fallito(self):
        # XML non interpretabile (radice diversa) ma con EventID leggibile: si ripiega sull'intestazione
        r = eventi.RecordGrezzo("<Altro><EventID>5</EventID></Altro>", 5, 0, 10, False)
        ev, _xml, esito = eventi.interpreta_record(r)
        self.assertEqual((esito, ev["id"]), ("parziale", 5))
        # XML incerto (numero negativo) + ripiego che fallisce: si resta sull'interpretazione di libevtx
        def esplode():
            raise RuntimeError("python-evtx non disponibile")
        r2 = eventi.RecordGrezzo(xml_evento(1, "P", "C", dati(Codice="-1")), 1, 0, 20, False, ripiego=esplode)
        ev2, _x2, esito2 = eventi.interpreta_record(r2)
        self.assertEqual(esito2, "ok")
        self.assertTrue(ev2.get("incerto"))


# --------------------------------------------------------------------------- prova di lettura e scrittura

class ProvaLettura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.cartella_caso = base / "caso"
        cls.ingresso = base / "ingresso"
        logs = cls.ingresso / "Windows" / "System32" / "winevt" / "Logs"
        logs.mkdir(parents=True)
        casodb.apri(cls.cartella_caso, crea=True).chiudi()

        def q(n):
            return T0 + dt.timedelta(seconds=n)
        # Security: 3 eventi nel blocco dichiarato, 2 in un blocco che l'intestazione non conta
        b1 = blocco(1, [
            (1, q(1), evento(4624, 1, q(1), SEC, "Security", [("LogonType", "2"), ("SubjectUserName", "-"), ("TargetUserName", "mario"),
                                                                ("TargetDomainName", "PC-PROVA"), ("TargetUserSid", "S-1-5-21-1-2-3-1000")],
                             livello=0)),
            (2, q(2), evento(4672, 2, q(2), SEC, "Security", [("SubjectUserName", "SYSTEM"), ("PrivilegeList", "SeDebugPrivilege"),
                                                                ("Nota", '<i n="1">x</i>')], userid="S-1-5-18")),
            (3, q(3), evento(4688, 3, q(3), SEC, "Security", [("NewProcessName", "C:\\esempio\\cmd.exe"), ("CommandLine", "cmd.exe /c whoami"),
                                                                ("SubjectUserName", "mario"), ("Esito", "-5")]))])
        b2 = blocco(4, [
            (4, q(4), evento(4720, 4, q(4), SEC, "Security", [("TargetUserName", "nuovo"), ("SubjectUserName", "mario")])),
            (5, q(5), evento(1102, 5, q(5), "Microsoft-Windows-Eventlog", "Security", userdata=("LogFileCleared", [("SubjectUserName", "mario")])))])
        (logs / "Security.evtx").write_bytes(file_evtx([b1, b2], dichiarati=1))
        # System: servizio installato, cambio di avvio, RDP in un altro file
        b = blocco(1, [
            (1, q(10), evento(7045, 1, q(10), "Service Control Manager", "System", [
                ("ServiceName", "Servizio inventato"), ("ImagePath", "C:\\esempio\\svc.exe"), ("ServiceType", "servizio"),
                ("StartType", "Avvio automatico"), ("AccountName", "LocalSystem")], userid="S-1-5-18")),
            (2, q(11), evento(7040, 2, q(11), "Service Control Manager", "System", [
                ("param1", "Servizio X"), ("param2", "Avvio su richiesta"), ("param3", "Avvio automatico"), ("param4", "x")]))])
        (logs / "System.evtx").write_bytes(file_evtx([b]))
        b = blocco(1, [(1, q(20), evento(21, 1, q(20), "Microsoft-Windows-TerminalServices-LocalSessionManager",
                                         "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                                         userdata=("EventXML", [("User", "PC-PROVA\\mario"), ("SessionID", "2"), ("Address", "192.0.2.5")])))])
        (logs / "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx").write_bytes(file_evtx([b]))
        (logs / "Vuoto.evtx").write_bytes(b"")
        (logs / "Rotto.evtx").write_bytes(b"questo non e' un registro eventi" * 200)
        (logs / "leggimi.txt").write_text("non sono un registro", encoding="utf-8")
        cls.esito = cls.lancia()
        cls.caso = casodb.apri(cls.cartella_caso, sola_lettura=True)

    @classmethod
    def lancia(cls):
        return subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(cls.cartella_caso),
                               "--ingresso", str(cls.ingresso), "--ambito", "prova"], capture_output=True, text=True, timeout=600)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def hit(self, tipo, **filtro):
        righe = self.caso.db.execute("SELECT hit_id, campi, recuperato, meccanismo FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (tipo,)).fetchall()
        out = []
        for r in righe:
            c = json.loads(r["campi"])
            if all(c.get(k) == v for k, v in filtro.items()):
                out.append((r["hit_id"], c, r["recuperato"], r["meccanismo"]))
        return out

    def test_riepilogo(self):
        self.assertEqual(self.esito.returncode, 0, self.esito.stderr)
        r = json.loads(self.esito.stdout.strip().splitlines()[-1])
        self.assertEqual((r["parser"], r["stato"], r["n_ingressi"]), ("eventi", "riuscita", 5))     # 5 .evtx, di cui uno vuoto e uno rotto
        self.assertEqual(r["hit_per_tipo"]["Windows Event Logs"], 8)                                # 5 Security + 2 System + 1 RDP
        self.assertEqual(r["n_errori"], 1)                                                          # il file rotto
        self.assertIn("2 (blocco non contato dall'intestazione)", r["nota"])
        self.assertIn("1 record riletti con python-evtx", r["nota"])      # il numero negativo (libevtx lo rende in segno e modulo)

    def test_record_normali_e_blocco_non_contato(self):
        ev = self.hit("Windows Event Logs", **{"Channel": "Security"})
        self.assertEqual(sorted(c["Event Record ID"] for _, c, _, _ in ev), [1, 2, 3, 4, 5])
        recuperati = sorted(c["Event Record ID"] for _, c, rec, _ in ev if rec)
        self.assertEqual(recuperati, [4, 5])                       # i due del blocco che l'intestazione non conta
        self.assertEqual(sorted(c["Event Record ID"] for _, c, rec, _ in ev if not rec), [1, 2, 3])

    def test_campi_del_principale(self):
        _, c, _, _ = self.hit("Windows Event Logs", **{"Event ID": 4672})[0]
        self.assertEqual(c["Provider Name"], SEC)
        self.assertEqual(c["Computer"], "PC-PROVA")
        self.assertEqual(c["Security Identifier"], "LocalSystem")                      # S-1-5-18 come nello strumento di riferimento
        self.assertEqual(c["Level"], "Information")
        self.assertEqual(c["Keywords"], "0x8020000000000000")
        self.assertEqual(c["Created Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T12:00:02.123456Z")      # microsecondi
        self.assertEqual(c["Event Description Summary"], "Special privileges assigned to new logon.")
        self.assertIn("<EventID>4672</EventID>", c["Event Data"])
        self.assertEqual(json.loads(c["Dati"]), {"SubjectUserName": "SYSTEM", "PrivilegeList": "SeDebugPrivilege", "Nota": '<i n="1">x</i>'})   # il markup resta testo
        _, c, _, _ = self.hit("Windows Event Logs", **{"Event ID": 4688})[0]
        d = json.loads(c["Dati"])
        self.assertEqual(d["CommandLine"], "cmd.exe /c whoami")
        self.assertEqual(d["Esito"], "-5")

    def test_dati_interrogabili(self):
        r = self.caso.db.execute(
            "SELECT count(*) FROM frammento f WHERE f.campo_id IN (SELECT campo_id FROM campo WHERE nome = 'Dati') "
            "AND json_extract(f.testo, '$.CommandLine') LIKE '%whoami%'").fetchone()[0]
        self.assertEqual(r, 1)

    def test_posizioni(self):
        r = self.caso.db.execute(
            "SELECT p.tipo, p.valore, p.scostamento FROM posizione p JOIN hit h ON h.hit_id = p.hit_id JOIN v_hit v ON v.hit_id = h.hit_id "
            "WHERE v.artefatto = 'Windows Event Logs' AND json_extract(v.campi, '$.\"Event Record ID\"') = 1 "
            "AND json_extract(v.campi, '$.Channel') = 'Security' ORDER BY p.ordine").fetchall()
        self.assertEqual([tuple(x) for x in r][0], ("record_evtx", "Security", 1))
        self.assertEqual(r[1]["tipo"], "offset_file")
        self.assertEqual(r[1]["scostamento"], 0x1000 + 0x200)                         # primo record del primo blocco
        r2 = self.caso.db.execute(
            "SELECT p.scostamento FROM posizione p JOIN v_hit v ON v.hit_id = p.hit_id WHERE v.artefatto = 'Windows Event Logs' "
            "AND p.tipo = 'offset_file' AND json_extract(v.campi, '$.\"Event Record ID\"') = 4 AND json_extract(v.campi, '$.Channel') = 'Security'").fetchone()[0]
        self.assertEqual(r2, 0x1000 + 0x10000 + 0x200)                                # primo record del secondo blocco

    def test_derivati_collegati_all_origine(self):
        n = self.caso.db.execute("SELECT count(*) FROM hit WHERE meccanismo = 'derivato'").fetchone()[0]
        self.assertEqual(n, 8)
        for tipo, quanti in [("Windows Event Logs - User Events", 2), ("Windows Event Logs - Service Events", 2),
                             ("Eventi - Privilegi speciali", 1), ("Eventi - Creazione di processi", 1),
                             ("Eventi - Cancellazione dei registri eventi", 1), ("Eventi - Desktop remoto (RDP)", 1)]:
            self.assertEqual(len(self.hit(tipo)), quanti, tipo)
        # ogni derivato punta a un hit principale con lo stesso numero di record, stesso ID e stessa data
        rows = self.caso.db.execute(
            "SELECT d.hit_id, o.hit_id AS orig, vd.campi AS cd, vo.campi AS co, d.recuperato AS rd, o.recuperato AS ro FROM hit d JOIN hit o ON o.hit_id = d.origine_hit_id "
            "JOIN v_hit vd ON vd.hit_id = d.hit_id JOIN v_hit vo ON vo.hit_id = o.hit_id").fetchall()
        self.assertEqual(len(rows), 8)
        for r in rows:
            cd, co = json.loads(r["cd"]), json.loads(r["co"])
            for campo in ("Event ID", "Event Record ID", "Created Date/Time - UTC (yyyy-mm-dd)"):
                self.assertEqual(cd[campo], co[campo])
            self.assertEqual(r["rd"], r["ro"])
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit WHERE meccanismo = 'derivato' AND recuperato = 1").fetchone()[0], 2)
        v = self.hit("Windows Event Logs - User Events", **{"Event ID": 4624})[0][1]
        self.assertEqual((v["Logon Type"], v["Target Username"], v["Subject Username"]), ("2-Interactive", "mario", "-"))
        v = self.hit("Windows Event Logs - Service Events", **{"Event ID": 7045})[0][1]
        self.assertEqual((v["Service Name"], v["Service Account"]), ("Servizio inventato", "LocalSystem"))

    def test_file_rotto_negli_errori_e_file_vuoto_no(self):
        e = self.caso.db.execute("SELECT dove, messaggio, sorgente FROM v_errori WHERE livello = 'errore'").fetchall()
        self.assertEqual(len(e), 1)
        self.assertIn("Rotto.evtx", e[0]["sorgente"])

    def test_timeline(self):
        n = self.caso.db.execute("SELECT count(*) FROM v_timeline WHERE artefatto = 'Windows Event Logs'").fetchone()[0]
        self.assertEqual(n, 8)

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        self.caso.chiudi()
        r = self.lancia()
        self.assertEqual(r.returncode, 0, r.stderr)
        type(self).caso = casodb.apri(self.cartella_caso, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


class ProvaLetturaDifficile(unittest.TestCase):
    """Due file che esercitano i ripieghi e i resti: intestazione ElfFile rovinata (solo python-evtx) e chunk duplicati (doppioni)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.cartella_caso = base / "caso"
        casodb.apri(cls.cartella_caso, crea=True).chiudi()

        def q(n):
            return T0 + dt.timedelta(seconds=n)
        # file A: intestazione ElfFile rovinata -> libevtx non apre; i record si leggono solo con python-evtx (ripiego).
        #         un record e' senza EventID: nemmeno l'intestazione si interpreta -> errore.
        ing_a = base / "ingresso_a" / "Windows" / "System32" / "winevt" / "Logs"
        ing_a.mkdir(parents=True)
        ba = blocco(1, [
            (1, q(1), evento(4624, 1, q(1), SEC, "Security", [("TargetUserName", "mario")])),
            (2, q(2), evento_senza_id()),
            (3, q(3), evento(4688, 3, q(3), SEC, "Security", [("NewProcessName", "C:\\x.exe")]))])
        dati_a = bytearray(file_evtx([ba]))
        dati_a[0:8] = b"XXXXXXXX"                                 # firma ElfFile non valida
        # corpo del terzo record reso illeggibile: anche python-evtx fallisce -> record segnalato negli errori
        pos = eventi.INIZIO_BLOCCHI + eventi.INIZIO_RECORD
        for _ in range(2):
            pos += struct.unpack_from("<I", dati_a, pos + 4)[0]
        dim3 = struct.unpack_from("<I", dati_a, pos + 4)[0]
        dati_a[pos + 24:pos + dim3 - 4] = b"\xff" * (dim3 - 28)
        (ing_a / "Rovinato.evtx").write_bytes(bytes(dati_a))
        cls.p_a = subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(cls.cartella_caso),
                                  "--ingresso", str(base / "ingresso_a"), "--ambito", "A"],
                                 capture_output=True, text=True, timeout=600)
        cls.r_a = json.loads(cls.p_a.stdout.strip().splitlines()[-1]) if cls.p_a.stdout.strip() else None

        # file B: due chunk identici, l'intestazione ne dichiara uno solo -> il secondo torna come record recuperati
        #         con lo stesso numero e la stessa ora -> doppioni, contati ma non riscritti.
        ing_b = base / "ingresso_b" / "Windows" / "System32" / "winevt" / "Logs"
        ing_b.mkdir(parents=True)
        bb = blocco(1, [
            (1, q(1), evento(4624, 1, q(1), SEC, "Security", [("TargetUserName", "mario")])),
            (2, q(2), evento(4672, 2, q(2), SEC, "Security", [("SubjectUserName", "SYSTEM")], userid="S-1-5-18"))])
        (ing_b / "Doppi.evtx").write_bytes(file_evtx([bb, bb], dichiarati=1))
        cls.p_b = subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(cls.cartella_caso),
                                  "--ingresso", str(base / "ingresso_b"), "--ambito", "B"],
                                 capture_output=True, text=True, timeout=600)
        cls.r_b = json.loads(cls.p_b.stdout.strip().splitlines()[-1]) if cls.p_b.stdout.strip() else None
        cls.caso = casodb.apri(cls.cartella_caso, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_ripiego_python_evtx_e_record_senza_id(self):
        self.assertEqual(self.p_a.returncode, 0, self.p_a.stderr)
        # il record valido letto con python-evtx produce un hit; quello senza EventID finisce negli errori
        self.assertGreaterEqual(self.r_a["hit_per_tipo"].get(eventi.TIPO_PRINCIPALE, 0), 1)
        self.assertGreaterEqual(self.r_a["n_errori"], 1)

    def test_doppioni(self):
        self.assertEqual(self.p_b.returncode, 0, self.p_b.stderr)
        self.assertIn("non ripetuti", self.r_b["nota"])              # i resti gia' presenti come record normali


if __name__ == "__main__":
    unittest.main(verbosity=1)
