# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libevtx-python>=20240504", "python-evtx>=0.8"]
# ///
"""Parser dei registri eventi di Windows (.evtx): un hit per record, più i sotto-tipi.

    uv run eventi.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N] [--corpo completo|json|xml]

Che cosa produce
  "Windows Event Logs"  un hit per ogni record di ogni .evtx, con i campi dello strumento di riferimento (Event ID, data
                        UTC, Event Record ID, Provider Name, Level, Keywords, Task Category, Computer,
                        Security Identifier, Event Data = XML completo) e, in più, "Channel" e "Dati":
                        un oggetto JSON con le coppie nome/valore di EventData/UserData, interrogabile
                        con json_extract (vedi references/eventi.md).
  I 7 sotto-tipi dello strumento di riferimento ("Windows Event Logs - User Events", "... - Service Events", "... - Networking
  Events", "... - User PNP Events", "... - System Events", "... - Storage Device Events",
  "... - Script Events") e i sotto-tipi nostri (gruppo "Nostri": RDP, 4672, 4688 con riga di comando,
  PowerShell, cancellazione dei log...) sono hit *derivati*: stesso evento, colonne dedicate, collegati
  all'hit principale con `origine_hit_id`, quindi non si contano due volte. Sono descritti dalla tabella
  dichiarativa SOTTOTIPI qui sotto: per aggiungerne uno basta aggiungere una voce.

Lettura (la conoscenza del formato sta in leggi_evtx; l'interpretazione dell'XML in interpreta)
  libevtx (libyal, ruote precompilate) dà l'XML di ogni record: misurato su 183 file, 225 MB, è circa
  60 volte più veloce di python-evtx (0,2 s contro 14 s per Security.evtx) e restituisce gli stessi
  154 343 record. Non espone però l'offset del record nel file, né legge i blocchi non contati
  dall'intestazione come lettura normale. Perciò il file è percorso anche a mano, blocco per blocco
  (64 KiB, firma ElfChnk) e record per record (firma 0x2a2a, dimensione ripetuta in coda): questo dà
  l'offset di ogni record e l'elenco completo, anche dei blocchi oltre il numero dichiarato
  nell'intestazione. python-evtx si usa solo come ripiego: per i record che libevtx non sa decodificare,
  per quelli con markup dentro un dato (libevtx non lo protegge con le entità) e per quelli con un numero
  negativo in un dato (libevtx rende gli interi a 32 bit negativi in segno e modulo: -1 diventa
  -2147483647; misurato su un caso reale, python-evtx e lo strumento di riferimento danno il valore corretto).
  Un record è marcato `recuperato` quando una lettura normale non lo darebbe: lo restituisce libevtx
  solo come "record recuperato" (resti nello spazio libero dei blocchi), oppure sta in un blocco oltre
  quelli dichiarati dall'intestazione, oppure comincia oltre l'offset di spazio libero del blocco.
  I resti che ripetono un record già letto (stesso numero e stessa ora) non si ripetono: sono contati nella nota.

Date: SystemTime dell'evento, già in UTC (100 ns troncati al microsecondo). Nessun campo in ora locale.
Livello: 0 (LogAlways) è reso "Information" come fa Windows (e lo strumento di riferimento); 5 è "Verbose" (lo strumento di riferimento lo lascia vuoto).
I valori esadecimali di Keywords e dei campi dei sotto-tipi sono resi in maiuscolo come in Windows; "Dati" e
l'XML conservano ciò che dà libevtx (cifre minuscole nei campi HexInt).
Limiti: i dati binari (<Binary>) entrano in "Dati" troncati a 2048 caratteri esadecimali (l'XML è intero);
l'"Event Description Summary" è valorizzato solo per gli ID della tabella (lo strumento di riferimento ha un dizionario interno
più grande); "Event Type" e "_recordNumber" dello strumento di riferimento non sono replicati (vuoto / doppione).
L'XML è quello di libevtx con le indentazioni tolte: Lo strumento di riferimento scrive i GUID in minuscolo senza graffe.
"""
import json
import mmap
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo, Posizione   # noqa: E402

VERSIONE = "1.0"
TIPO_PRINCIPALE = "Windows Event Logs"
GRUPPO_RIFERIMENTO = "Operating System"
UTC = "Created Date/Time - UTC (yyyy-mm-dd)"
MAX_BINARIO = 2048          # caratteri esadecimali di <Binary> che entrano in "Dati"

# --------------------------------------------------------------------------- lettura del file

DIM_BLOCCO = 0x10000
INIZIO_BLOCCHI = 0x1000
INIZIO_RECORD = 0x200
FIRMA_RECORD = 0x2A2A
LIVELLI = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose"}
SID_NOTI = {"S-1-5-18": "LocalSystem", "S-1-5-19": "LocalService", "S-1-5-20": "NetworkService"}


class RecordGrezzo:
    """Un record come lo dà la lettura del file: XML (o l'errore) e dove stava."""
    __slots__ = ("xml", "numero", "filetime", "offset", "recuperato", "motivo", "errore", "ripiego")

    def __init__(self, xml, numero, filetime, offset, recuperato, motivo=None, errore=None, ripiego=None):
        self.xml, self.numero, self.filetime, self.offset = xml, numero, filetime, offset
        self.recuperato, self.motivo, self.errore = recuperato, motivo, errore
        self.ripiego = ripiego        # funzione senza argomenti: l'XML di python-evtx per lo stesso record (valida finché il generatore è in vita)


def scansiona_blocchi(buf) -> tuple[int | None, dict]:
    """Percorre tutti i blocchi ElfChnk del file e tutti i record con firma valida.

    Restituisce (blocchi dichiarati dall'intestazione o None, {(numero, filetime): (offset, indice del blocco,
    oltre lo spazio libero)}). Non usa l'intestazione per decidere dove fermarsi: legge fino a dove
    la catena dei record si interrompe, così vede anche i blocchi che l'intestazione non conta.
    """
    n = len(buf)
    dichiarati = struct.unpack_from("<H", buf, 42)[0] if n >= 44 and bytes(buf[:8]) == b"ElfFile\0" else None
    voci: dict = {}
    off, idx = INIZIO_BLOCCHI, 0
    while off + INIZIO_RECORD + 24 <= n:
        if bytes(buf[off:off + 8]) == b"ElfChnk\0":
            fine = min(off + DIM_BLOCCO, n)
            libero = struct.unpack_from("<I", buf, off + 48)[0]
            pos = off + INIZIO_RECORD
            while pos + 24 <= fine:
                firma, dim = struct.unpack_from("<II", buf, pos)
                if firma != FIRMA_RECORD or dim < 24 or dim % 8 or pos + dim > fine:
                    break
                if struct.unpack_from("<I", buf, pos + dim - 4)[0] != dim:
                    break
                numero, ft = struct.unpack_from("<QQ", buf, pos + 8)
                voci.setdefault((numero, ft), (pos, idx, libero >= INIZIO_RECORD and pos - off >= libero))
                pos += dim
        off += DIM_BLOCCO
        idx += 1
    return dichiarati, voci


def leggi_evtx(percorso: Path):
    """Genera i RecordGrezzo di un file .evtx: tutti i record di tutti i blocchi.

    Ordine: prima i record normali (libevtx), poi i recuperati, poi quelli che solo il ripiego sa decodificare.
    Un record che non si può decodificare produce un RecordGrezzo con `errore` e senza XML.
    """
    import pyevtx
    with open(percorso, "rb") as fh:
        if fh.seek(0, 2) == 0:
            return
        fh.seek(0)
        buf = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            dichiarati, voci = scansiona_blocchi(buf)
            visti: set = set()
            blocchi: dict = {}

            def xml_ripiego(off, idx):
                """L'XML dello stesso record letto con python-evtx (escape corretto dei dati con markup dentro)."""
                from Evtx.Evtx import ChunkHeader, Record
                inizio = INIZIO_BLOCCHI + idx * DIM_BLOCCO
                if inizio not in blocchi:
                    blocchi[inizio] = ChunkHeader(buf, inizio)
                return Record(buf, off, blocchi[inizio]).xml()

            def con_ripiego(v):
                return (lambda: xml_ripiego(v[0], v[1])) if v else None

            f = pyevtx.file()
            try:
                f.open(str(percorso))
                n_normali = f.get_number_of_records()
                n_recuperati = f.get_number_of_recovered_records()
            except OSError as e:                                # intestazione illeggibile: solo ripiego
                f = None
                n_normali = n_recuperati = 0
                yield RecordGrezzo(None, None, None, None, False, errore=f"libevtx non apre il file: {e}")
            if f is not None:
                for i in range(n_normali):
                    try:
                        r = f.get_record(i)
                        chiave = (r.get_identifier(), r.get_written_time_as_integer())
                        xml = r.get_xml_string()
                    except OSError:
                        continue                                # lo riprende il ripiego, se la scansione lo vede
                    v = voci.get(chiave)
                    visti.add(chiave)
                    yield RecordGrezzo(xml, chiave[0], chiave[1], v[0] if v else None, False, ripiego=con_ripiego(v))
                for i in range(n_recuperati):
                    try:
                        r = f.get_recovered_record(i)
                        chiave = (r.get_identifier(), r.get_written_time_as_integer())
                        xml = r.get_xml_string()
                    except OSError as e:
                        yield RecordGrezzo(None, None, None, None, True, "resto nello spazio libero",
                                           errore=f"record recuperato {i} illeggibile: {str(e)[:120]}")
                        continue
                    if chiave in visti:
                        yield RecordGrezzo(None, chiave[0], chiave[1], None, True, "doppione")   # contato, non scritto
                        continue
                    visti.add(chiave)
                    v = voci.get(chiave)
                    motivo = ("blocco non contato dall'intestazione" if v and dichiarati is not None and v[1] >= dichiarati
                              else "resto nello spazio libero")
                    yield RecordGrezzo(xml, chiave[0], chiave[1], v[0] if v else None, True, motivo, ripiego=con_ripiego(v))
                f.close()
            # ripiego: record presenti nel file e non decodificati da libevtx
            mancanti = sorted((k for k in voci if k not in visti), key=lambda k: voci[k][0])
            if mancanti:
                for chiave in mancanti:
                    off, idx, oltre = voci[chiave]
                    fuori = dichiarati is not None and idx >= dichiarati
                    rec_flag = fuori or oltre
                    motivo = ("blocco non contato dall'intestazione" if fuori
                              else "oltre lo spazio libero del blocco" if oltre else "ripiego python-evtx")
                    try:
                        xml = xml_ripiego(off, idx)
                        yield RecordGrezzo(xml, chiave[0], chiave[1], off, rec_flag, motivo)
                    except Exception as e:                      # record illeggibile: lo segnala il chiamante
                        yield RecordGrezzo(None, chiave[0], chiave[1], off, rec_flag, motivo,
                                           errore=f"{type(e).__name__}: {str(e)[:160]}")
        finally:
            buf.close()


# --------------------------------------------------------------------------- interpretazione dell'XML

_RE_CTRL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
_RE_NEGATIVO = re.compile(r"^-\d+$")
_RE_INDENT = re.compile(r"(?<=>)\r?\n[ ]+(?=<)")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _guid(g: str | None) -> str | None:
    return g.strip("{}").lower() if g else None


def compatta_xml(xml: str) -> str:
    """Toglie le indentazioni tra i tag (come lo strumento di riferimento) senza toccare il testo dei valori."""
    return _RE_INDENT.sub("\n", xml.strip())


def _appiattisci(el, prefisso, dati, contatore):
    """UserData e altri corpi: ogni foglia diventa una coppia, con nome a punti per gli annidamenti."""
    figli = list(el)
    if not figli:
        testo = el.text or ""
        nome = prefisso or _local(el.tag)
        if nome in dati:
            contatore[nome] = contatore.get(nome, 1) + 1
            nome = f"{nome}#{contatore[nome]}"
        dati[nome] = testo
        return
    for k in figli:
        _appiattisci(k, f"{prefisso}.{_local(k.tag)}" if prefisso else _local(k.tag), dati, contatore)


def interpreta(xml: str) -> dict:
    """Da XML di un evento a campi. Funzione pura: non tocca file né database.

    Restituisce un dizionario con: id, qualificatori, versione, livello, task, opcode, keywords, ora (testo ISO),
    record, canale, computer, provider, guid, userid, pid, tid, attivita, dati (nome -> testo, nell'ordine
    del documento), corpo ('EventData', 'UserData'...). Solleva ValueError se non è un evento.
    """
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("XML con DTD: rifiutato")
    try:
        radice = ET.fromstring(xml)
    except ET.ParseError:
        radice = ET.fromstring(_RE_CTRL.sub("?", xml))
    if _local(radice.tag) != "Event":
        raise ValueError(f"radice <{_local(radice.tag)}> invece di <Event>")
    ev: dict = {"dati": {}, "corpo": None, "binario": None}
    for el in radice:
        nome = _local(el.tag)
        if nome == "System":
            for s in el:
                n = _local(s.tag)
                a = s.attrib
                if n == "Provider":
                    ev["provider"], ev["guid"] = a.get("Name"), _guid(a.get("Guid"))
                    if not ev["provider"]:
                        ev["provider"] = a.get("EventSourceName")
                elif n == "EventID":
                    ev["id"] = int((s.text or "0").strip() or 0)
                    ev["qualificatori"] = a.get("Qualifiers")
                elif n == "Version":
                    ev["versione"] = s.text
                elif n == "Level":
                    ev["livello"] = int(s.text) if (s.text or "").strip().isdigit() else None
                elif n == "Task":
                    ev["task"] = int(s.text) if (s.text or "").strip().lstrip("-").isdigit() else None
                elif n == "Opcode":
                    ev["opcode"] = s.text
                elif n == "Keywords":
                    ev["keywords"] = (s.text or "").strip()
                elif n == "TimeCreated":
                    ev["ora"] = a.get("SystemTime")
                elif n == "EventRecordID":
                    ev["record"] = int(s.text) if (s.text or "").strip().isdigit() else None
                elif n == "Correlation":
                    ev["attivita"] = _guid(a.get("ActivityID"))
                elif n == "Execution":
                    ev["pid"], ev["tid"] = a.get("ProcessID"), a.get("ThreadID")
                elif n == "Channel":
                    ev["canale"] = (s.text or "").strip()
                elif n == "Computer":
                    ev["computer"] = (s.text or "").strip()
                elif n == "Security":
                    ev["userid"] = a.get("UserID")
        elif nome == "EventData":
            ev["corpo"] = "EventData"
            senza_nome = 0
            for d in el:
                if _local(d.tag) == "Data":
                    chiave = d.attrib.get("Name")
                    if chiave is None and len(d) and all(_local(k.tag) == "string" for k in d):
                        for k in d:                      # forma di python-evtx per i dati senza nome: <Data><string>..</string>..</Data>
                            senza_nome += 1
                            ev["dati"][f"Data{senza_nome}"] = k.text or ""
                        continue
                    if chiave is None:
                        senza_nome += 1
                        chiave = f"Data{senza_nome}"
                    elif chiave in ev["dati"]:
                        chiave = f"{chiave}#2"
                    if len(d):
                        ev["incerto"] = True        # markup dentro un dato: libevtx non l'ha protetto, meglio il ripiego
                    ev["dati"][chiave] = (d.text or "") if len(d) == 0 else "".join(d.itertext()).strip()
                elif _local(d.tag) == "Binary":
                    ev["binario"] = (d.text or "").strip()
                else:
                    _appiattisci(d, _local(d.tag), ev["dati"], {})
        elif nome != "System":
            ev["corpo"] = ev["corpo"] or nome
            if nome == "UserData":
                for figlio in el:                     # <UserData><NomeEvento xmlns=...> campi </NomeEvento>
                    if len(figlio):
                        for k in figlio:
                            _appiattisci(k, _local(k.tag), ev["dati"], {})
                    else:
                        _appiattisci(figlio, "", ev["dati"], {})
            elif len(el):
                _appiattisci(el, "", ev["dati"], {})
    if "id" not in ev:
        raise ValueError("evento senza EventID")
    if any(_RE_NEGATIVO.match(v) for v in ev["dati"].values()):
        ev["incerto"] = True            # libevtx rende i negativi a 32 bit in segno e modulo: meglio il ripiego
    return ev


_RE_SISTEMA = {
    "provider": re.compile(r'<Provider\b[^>]*?\bName="([^"]*)"'), "id": re.compile(r"<EventID[^>]*>\s*(\d+)\s*<"),
    "livello": re.compile(r"<Level>\s*(\d+)\s*<"), "task": re.compile(r"<Task>\s*(\d+)\s*<"),
    "keywords": re.compile(r"<Keywords>([^<]*)<"), "ora": re.compile(r'<TimeCreated\b[^>]*?SystemTime="([^"]*)"'),
    "record": re.compile(r"<EventRecordID>\s*(\d+)\s*<"), "canale": re.compile(r"<Channel>([^<]*)<"),
    "computer": re.compile(r"<Computer>([^<]*)<"), "userid": re.compile(r'<Security\b[^>]*?UserID="([^"]*)"'),
}


def interpreta_parziale(xml: str) -> dict:
    """Ripiego per un XML che non si lascia interpretare: legge con espressioni regolari solo l'intestazione <System>.

    Il corpo si perde (resta nell'XML intero). Solleva ValueError se non c'è nemmeno un EventID.
    """
    ev: dict = {"dati": {}, "corpo": None, "binario": None, "parziale": True}
    for nome, rx in _RE_SISTEMA.items():
        m = rx.search(xml)
        if m:
            v = m.group(1).strip()
            ev[nome] = int(v) if nome in ("id", "livello", "task", "record") else v
    if "id" not in ev:
        raise ValueError("evento senza EventID")
    return ev


# --------------------------------------------------------------------------- tabella dei sotto-tipi
#
# Ogni sotto-tipo ha: gruppo, elenco dei campi (nome, tipo, ruolo) e una o più regole. Una regola dice quali
# eventi lo alimentano (provider, canale facoltativo, ID -> descrizione) e come si riempie ogni campo.
#
# Specifica di un campo (valore del dizionario "campi"):
#   "Nome"             coppia Nome di EventData/UserData
#   "A|B"              la prima non vuota
#   "Nome>trasf"       con una trasformazione (vedi TRASFORMA)
#   "@computer"        un campo di <System>: computer, userid, canale, provider, pid, tid, record
#   "=testo {Nome}"    modello; dentro le graffe valgono "Nome", "A|B" e ">trasf"
# La descrizione di un ID è un modello dello stesso tipo.

TIPO_LOGON = {"0": "0", "2": "2-Interactive", "3": "3-Network", "4": "4-Batch", "5": "5-Service", "7": "7-Unlock",
              "8": "8-NetworkCleartext", "9": "9-NewCredentials", "10": "10-Remote Interactive",
              "11": "11-Cached Interactive", "12": "12-Cached Remote Interactive", "13": "13-Cached Unlock"}


_RE_ESA = re.compile(r"^0x[0-9a-fA-F]+$")


def _esa_maiuscolo(v):
    """0x00ab -> 0x00AB, come lo rende Windows (libevtx scrive minuscolo i valori esadecimali)."""
    return "0x" + v[2:].upper() if v and _RE_ESA.match(v) else v


def _t_righe(v):
    return ", ".join(x.strip() for x in re.split(r"[\r\n]+", v) if x.strip())


def _t_data(v):
    return tempo.da_iso(v)


TRASFORMA = {
    "tipo_logon": lambda v: TIPO_LOGON.get(v, v),
    "guid": _guid,
    "righe": _t_righe,
    "hex": _esa_maiuscolo,
    "data": _t_data,
    "disco": lambda v: "Disconnected" if v.strip() in ("0", "") else "Connected",
}

SEC = "Microsoft-Windows-Security-Auditing"
_UTENTE = {"Subject Username": "SubjectUserName", "Subject Domain Name": "SubjectDomainName", "Subject User SID": "SubjectUserSid"}
_BERSAGLIO = {"Target Username": "TargetUserName", "Target Domain Name": "TargetDomainName",
              "Target User SID": "TargetUserSid|TargetSid"}
_ACCOUNT = _UTENTE | _BERSAGLIO

SOTTOTIPI = {
    # ----------------------------------------------------------------- sotto-tipi dello strumento di riferimento
    "Windows Event Logs - User Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Logon Type", "testo", None), ("Subject Username", "testo", "utente"), ("Subject Domain Name", "testo", None),
                  ("Subject User SID", "testo", "sid"), ("Target Username", "testo", "utente"),
                  ("Target Domain Name", "testo", None), ("Target User SID", "testo", "sid")],
        "evento_data": True,
        "regole": [
            {"provider": SEC, "ids": {4624: "An account was successfully logged on.", 4625: "An account failed to log on."},
             "campi": {"Logon Type": "LogonType>tipo_logon"} | _ACCOUNT},
            {"provider": SEC, "ids": {4634: "An account was logged off."},
             "campi": {"Logon Type": "LogonType>tipo_logon"} | _BERSAGLIO},
            {"provider": SEC, "ids": {4648: "A logon was attempted using explicit credentials."}, "campi": _ACCOUNT},
            {"provider": SEC, "ids": {4717: "System security access was granted to an account.",
                                      4718: "System security access was removed from an account.",
                                      4720: "A user account was created.", 4722: "A user account was enabled.",
                                      4723: "An attempt was made to change an account's password.",
                                      4724: "An attempt was made to reset an account's password.",
                                      4725: "A user account was disabled.", 4726: "A user account was deleted."},
             "campi": _ACCOUNT},
        ],
    },
    "Windows Event Logs - Service Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Service Name", "testo", "programma"), ("Service File Name", "testo", "programma"),
                  ("Service Type", "testo", None), ("Service Start Type", "testo", None), ("Service Account", "testo", "utente")],
        "evento_data": True,
        "regole": [
            {"provider": "Service Control Manager", "ids": {7045: "A service was installed in the system."},
             "campi": {"Service Name": "ServiceName", "Service File Name": "ImagePath", "Service Type": "ServiceType",
                       "Service Start Type": "StartType", "Service Account": "AccountName"}},
            {"provider": "Service Control Manager",
             "ids": {7040: "=The start type of the {param1} service was changed from {param2} to {param3}."},
             "campi": {"Service Name": "param1"}},
        ],
    },
    "Windows Event Logs - Networking Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Subject User SID", "testo", "sid"), ("Subject Username", "testo", "utente"), ("Subject Domain Name", "testo", None),
                  ("Subject ID", "testo", None), ("Network Share", "testo", None), ("Local File Path", "testo", "percorso"),
                  ("Network Name (SSID)", "testo", "dispositivo"), ("Adapter Name", "testo", None),
                  ("Local MAC Address", "testo", "mac"), ("Unique Device Identifier", "testo", "dispositivo")],
        "evento_data": True,
        "regole": [
            {"provider": "Microsoft-Windows-WLAN-AutoConfig",
             "ids": {11001: "Wireless network association succeeded.", 11005: "Wireless security succeeded."},
             "campi": {"Network Name (SSID)": "SSID", "Adapter Name": "Adapter", "Local MAC Address": "LocalMac",
                       "Unique Device Identifier": "DeviceGuid>guid"}},
        ],
    },
    "Windows Event Logs - User PNP Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Service Name", "testo", "programma"), ("Driver Name", "testo", None), ("Driver Version", "testo", None),
                  ("Driver Company", "testo", None), ("Driver Type", "testo", None)],
        "evento_data": True,
        "regole": [
            {"provider": "Microsoft-Windows-UserPnp",
             "ids": {20003: "Driver Management has concluded the process to add service for a device."},
             "campi": {"Service Name": "ServiceName"}},
        ],
    },
    "Windows Event Logs - System Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Subject User SID", "testo", "sid"), ("Subject Username", "testo", "utente"), ("Subject Domain Name", "testo", None),
                  ("Subject ID", "testo", None), ("Process Name", "testo", "programma"), ("Process ID", "testo", None),
                  ("Object ID", "testo", None), ("Object", "testo", None)],
        "evento_data": True,
        "regole": [
            {"provider": SEC, "ids": {4608: "Windows is starting up."}, "campi": {}},
            {"provider": SEC, "ids": {4616: "The system time was changed."},
             "campi": _UTENTE | {"Subject ID": "SubjectLogonId>hex", "Process Name": "ProcessName", "Process ID": "ProcessId>hex"}},
        ],
    },
    "Windows Event Logs - Storage Device Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("Action", "testo", None), ("Total Capacity (Bytes)", "testo", "dimensione"), ("Manufacturer", "testo", None),
                  ("Model", "testo", "dispositivo"), ("Serial Number", "testo", "seriale"), ("Parent ID", "testo", "dispositivo"),
                  ("Volume Serial Number", "elenco", "seriale")],
        "evento_data": True,
        "regole": [
            {"provider": "Microsoft-Windows-Partition",
             "ids": {1006: "=Storage Device {Manufacturer} {Model} {Capacity>disco}."},
             "campi": {"Action": "Capacity>disco", "Total Capacity (Bytes)": "Capacity", "Manufacturer": "Manufacturer",
                       "Model": "Model", "Serial Number": "SerialNumber", "Parent ID": "ParentId"}},
        ],
    },
    "Windows Event Logs - Script Events": {
        "gruppo": GRUPPO_RIFERIMENTO,
        "campi": [("User Name", "testo", "utente"), ("Computer Name", "testo", "host"), ("Process ID", "testo", None),
                  ("Command", "testo", "comando")],
        "evento_data": True,
        "regole": [   # nomi dei dati non verificati su dati reali (nel caso di prova questi eventi c'erano solo nelle copie shadow)
            {"provider": "Microsoft-Windows-WMI-Activity",
             "ids": {5860: "WMI Registration of Temporary Event Consumer.", 5861: "WMI Registration of Permanent Event Consumer."},
             "campi": {"User Name": "User", "Computer Name": "ClientMachine", "Process ID": "Processid|ClientProcessId",
                       "Command": "Query|PossibleCause"}},
        ],
    },
    # ----------------------------------------------------------------- sotto-tipi nostri (gruppo "Nostri")
    "Eventi - Desktop remoto (RDP)": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Utente", "testo", "utente"), ("Dominio", "testo", None),
                  ("Indirizzo di origine", "testo", "ip"), ("ID sessione", "testo", None)],
        "regole": [
            {"provider": "Microsoft-Windows-TerminalServices-LocalSessionManager",
             "ids": {21: "Accesso alla sessione riuscito", 22: "Avvio della shell", 23: "Uscita dalla sessione riuscita",
                     24: "Sessione disconnessa", 25: "Riconnessione alla sessione riuscita"},
             "azione": True,
             "campi": {"Utente": "User", "Indirizzo di origine": "Address", "ID sessione": "SessionID"}},
            {"provider": "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
             "ids": {1149: "Autenticazione dell'utente riuscita"}, "azione": True,
             "campi": {"Utente": "Param1", "Dominio": "Param2", "Indirizzo di origine": "Param3"}},
        ],
    },
    "Eventi - Privilegi speciali": {
        "gruppo": "Nostri",
        "campi": [("Utente", "testo", "utente"), ("Dominio", "testo", None), ("SID", "testo", "sid"),
                  ("ID sessione di accesso", "testo", None), ("Privilegi", "testo", None)],
        "regole": [
            {"provider": SEC, "ids": {4672: "Privilegi speciali assegnati a un nuovo accesso"},
             "campi": {"Utente": "SubjectUserName", "Dominio": "SubjectDomainName", "SID": "SubjectUserSid",
                       "ID sessione di accesso": "SubjectLogonId", "Privilegi": "PrivilegeList>righe"}},
        ],
    },
    "Eventi - Enumerazione di account e gruppi": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Utente richiedente", "testo", "utente"), ("Dominio richiedente", "testo", None),
                  ("Oggetto enumerato", "testo", "utente"), ("Dominio dell'oggetto", "testo", None), ("SID dell'oggetto", "testo", "sid"),
                  ("Processo", "testo", "programma"), ("ID processo", "testo", None)],
        "regole": [
            {"provider": SEC, "ids": {4798: "Appartenenza ai gruppi locali di un utente enumerata",
                                      4799: "Appartenenza a un gruppo locale enumerata"}, "azione": True,
             "campi": {"Utente richiedente": "SubjectUserName", "Dominio richiedente": "SubjectDomainName",
                       "Oggetto enumerato": "TargetUserName", "Dominio dell'oggetto": "TargetDomainName",
                       "SID dell'oggetto": "TargetSid", "Processo": "CallerProcessName", "ID processo": "CallerProcessId"}},
        ],
    },
    "Eventi - Creazione di processi": {
        "gruppo": "Nostri",
        "campi": [("Nuovo processo", "testo", "programma"), ("Riga di comando", "testo", "comando"),
                  ("Processo padre", "testo", "programma"), ("Utente", "testo", "utente"), ("Dominio", "testo", None),
                  ("SID", "testo", "sid"), ("ID nuovo processo", "testo", None), ("ID processo padre", "testo", None),
                  ("Tipo di elevazione", "testo", None), ("Livello di integrità", "testo", None),
                  ("ID sessione di accesso", "testo", None)],
        "regole": [
            {"provider": SEC, "ids": {4688: "Creazione di un nuovo processo"},
             "campi": {"Nuovo processo": "NewProcessName", "Riga di comando": "CommandLine",
                       "Processo padre": "ParentProcessName", "Utente": "SubjectUserName", "Dominio": "SubjectDomainName",
                       "SID": "SubjectUserSid", "ID nuovo processo": "NewProcessId", "ID processo padre": "ProcessId",
                       "Tipo di elevazione": "TokenElevationType", "Livello di integrità": "MandatoryLabel",
                       "ID sessione di accesso": "SubjectLogonId"}},
        ],
    },
    "Eventi - PowerShell": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Blocco di script", "testo", "comando"), ("ID del blocco", "testo", None),
                  ("Parte", "intero", None), ("Parti totali", "intero", None), ("Percorso dello script", "testo", "percorso"),
                  ("Contesto", "testo", None), ("Utente (SID)", "testo", "sid")],
        "regole": [
            {"provider": "Microsoft-Windows-PowerShell", "ids": {4103: "Esecuzione di pipeline (registro dei moduli)",
                                                                 4104: "Blocco di script eseguito"}, "azione": True,
             "campi": {"Blocco di script": "ScriptBlockText|Payload", "ID del blocco": "ScriptBlockId",
                       "Parte": "MessageNumber", "Parti totali": "MessageTotal", "Percorso dello script": "Path",
                       "Contesto": "ContextInfo", "Utente (SID)": "@userid"}},
        ],
    },
    "Eventi - Cancellazione dei registri eventi": {
        "gruppo": "Nostri",
        "campi": [("Registro cancellato", "testo", None), ("Utente", "testo", "utente"), ("Dominio", "testo", None),
                  ("SID", "testo", "sid"), ("ID sessione di accesso", "testo", None), ("Copia di sicurezza", "testo", "percorso")],
        "regole": [
            {"provider": "Microsoft-Windows-Eventlog", "canale": "Security", "ids": {1102: "Il registro di controllo è stato cancellato"},
             "campi": {"Registro cancellato": "=Security", "Utente": "SubjectUserName", "Dominio": "SubjectDomainName",
                       "SID": "SubjectUserSid", "ID sessione di accesso": "SubjectLogonId"}},
            {"provider": "Microsoft-Windows-Eventlog", "canale": "System", "ids": {104: "Un registro eventi è stato cancellato"},
             "campi": {"Registro cancellato": "Channel", "Utente": "SubjectUserName", "Dominio": "SubjectDomainName",
                       "Copia di sicurezza": "BackupPath"}},
        ],
    },
    "Eventi - Avvio e arresto del sistema": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Processo", "testo", "programma"), ("Motivo", "testo", None),
                  ("Tipo", "testo", None), ("Commento", "testo", None), ("Utente", "testo", "utente"),
                  ("Codice di arresto anomalo", "testo", None)],
        "regole": [
            {"provider": "EventLog", "ids": {6005: "Servizio registro eventi avviato", 6006: "Servizio registro eventi arrestato",
                                              6008: "Arresto precedente imprevisto"}, "azione": True, "campi": {}},
            {"provider": "User32", "ids": {1074: "Arresto o riavvio avviato"}, "azione": True,
             "campi": {"Processo": "param1", "Motivo": "param3", "Tipo": "param5", "Commento": "param6", "Utente": "param7"}},
            {"provider": "Microsoft-Windows-Kernel-Power", "ids": {41: "Il sistema si è riavviato senza un arresto pulito"},
             "azione": True, "campi": {"Codice di arresto anomalo": "BugcheckCode"}},
            {"provider": "Microsoft-Windows-Kernel-General", "ids": {12: "Sistema operativo avviato", 13: "Sistema operativo in arresto"},
             "azione": True, "campi": {}},
        ],
    },
    "Eventi - Attività pianificate": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Nome dell'attività", "testo", "percorso"), ("Utente", "testo", "utente"),
                  ("Programma avviato", "testo", "programma"), ("Codice di risultato", "testo", None),
                  ("ID istanza", "testo", None)],
        "regole": [
            {"provider": "Microsoft-Windows-TaskScheduler",
             "ids": {106: "Attività registrata", 140: "Attività aggiornata", 141: "Attività eliminata",
                     200: "Azione dell'attività avviata", 201: "Azione dell'attività completata"}, "azione": True,
             "campi": {"Nome dell'attività": "TaskName", "Utente": "UserContext|UserName", "Programma avviato": "ActionName",
                       "Codice di risultato": "ResultCode", "ID istanza": "TaskInstanceId"}},
        ],
    },
    "Eventi - Windows Defender": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Minaccia", "testo", None), ("Gravità", "testo", None), ("Categoria", "testo", None),
                  ("Percorso", "testo", "percorso"), ("Processo", "testo", "programma"), ("Utente", "testo", "utente"),
                  ("Azione di Defender", "testo", None), ("Codice di errore", "testo", None)],
        "regole": [
            {"provider": "Microsoft-Windows-Windows Defender",
             "ids": {1116: "Minaccia rilevata", 1117: "Azione eseguita contro una minaccia",
                     5001: "Protezione in tempo reale disattivata"}, "azione": True,
             "campi": {"Minaccia": "Threat Name", "Gravità": "Severity Name", "Categoria": "Category Name", "Percorso": "Path",
                       "Processo": "Process Name", "Utente": "Detection User", "Azione di Defender": "Action Name",
                       "Codice di errore": "Error Code"}},
        ],
    },
    "Eventi - Cambio dell'ora di sistema": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Ora precedente", "data", "data_evento"), ("Nuova ora", "data", "data_evento"),
                  ("Utente", "testo", "utente"), ("Processo", "testo", "programma")],
        "regole": [
            {"provider": SEC, "ids": {4616: "Ora di sistema modificata"}, "azione": True,
             "campi": {"Ora precedente": "PreviousTime>data", "Nuova ora": "NewTime>data", "Utente": "SubjectUserName",
                       "Processo": "ProcessName"}},
            {"provider": "Microsoft-Windows-Kernel-General", "ids": {1: "Ora di sistema modificata"}, "azione": True,
             "campi": {"Ora precedente": "OldTime>data", "Nuova ora": "NewTime>data"}},
        ],
    },
    "Eventi - Wi-Fi e profili di rete": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Nome della rete (SSID)", "testo", "dispositivo"), ("Profilo", "testo", None),
                  ("Scheda", "testo", None), ("Modalità di connessione", "testo", None), ("Autenticazione", "testo", None),
                  ("Cifratura", "testo", None), ("Motivo", "testo", None), ("Categoria della rete", "testo", None)],
        "regole": [
            {"provider": "Microsoft-Windows-WLAN-AutoConfig",
             "ids": {8001: "Connessione a una rete wireless riuscita", 8003: "Disconnessione da una rete wireless"},
             "azione": True,
             "campi": {"Nome della rete (SSID)": "SSID", "Profilo": "ProfileName", "Scheda": "InterfaceDescription",
                       "Modalità di connessione": "ConnectionMode", "Autenticazione": "AuthenticationAlgorithm",
                       "Cifratura": "CipherAlgorithm", "Motivo": "Reason"}},
            {"provider": "Microsoft-Windows-NetworkProfile",
             "ids": {10000: "Rete connessa", 10001: "Rete disconnessa"}, "azione": True,
             "campi": {"Nome della rete (SSID)": "Name", "Categoria della rete": "Category"}},
        ],
    },
    "Eventi - Installazione di programmi": {
        "gruppo": "Nostri",
        "campi": [("Azione", "testo", None), ("Prodotto", "testo", "programma"), ("Versione", "testo", None),
                  ("Produttore", "testo", None), ("Esito", "testo", None), ("Messaggio", "testo", None)],
        "regole": [
            {"provider": "MsiInstaller", "ids": {1033: "Prodotto installato", 1034: "Prodotto rimosso"}, "azione": True,
             "campi": {"Prodotto": "Data1", "Versione": "Data2", "Esito": "Data4", "Produttore": "Data5"}},
            {"provider": "MsiInstaller", "ids": {11707: "Installazione completata", 11724: "Rimozione completata"},
             "azione": True, "campi": {"Messaggio": "Data1"}},
        ],
    },
}

# Eventi che compaiono nel principale con una descrizione, anche se non hanno un sotto-tipo.
DESCRIZIONI_EXTRA = {
    ("EventLog", 6005): "The Event log service was started.", ("EventLog", 6006): "The Event log service was stopped.",
    ("Microsoft-Windows-Kernel-General", 12): "The operating system started.",
    ("Microsoft-Windows-Kernel-General", 13): "The operating system is shutting down.",
    ("Microsoft-Windows-Kernel-General", 1): "The system time has changed.",
    (SEC, 4672): "Special privileges assigned to new logon.", (SEC, 4688): "A new process has been created.",
    ("MsiInstaller", 1033): "Windows Installer installed the product.", ("MsiInstaller", 1034): "Windows Installer removed a product.",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 21): "Remote Desktop Services: Session logon succeeded.",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 22): "Remote Desktop Services: Shell start notification received.",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 23): "Remote Desktop Services: Session logoff succeeded.",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 24): "Remote Desktop Services: Session has been disconnected.",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 25): "Remote Desktop Services: Session reconnection succeeded.",
}

_RE_MODELLO = re.compile(r"\{([^{}]+)\}")


def _valore_dato(spec: str, ev: dict):
    """Valore di una specifica semplice 'A|B>trasf' (o '@campo')."""
    trasf = None
    if ">" in spec:
        spec, trasf = spec.rsplit(">", 1)
    if spec.startswith("@"):
        v = ev.get({"computer": "computer", "userid": "userid", "canale": "canale", "provider": "provider",
                    "pid": "pid", "tid": "tid", "record": "record"}.get(spec[1:], spec[1:]))
    else:
        v = None
        for nome in spec.split("|"):
            v = ev["dati"].get(nome)
            if v not in (None, ""):
                break
    if v in (None, ""):
        return None
    return TRASFORMA[trasf](str(v)) if trasf else v


def risolvi(spec: str, ev: dict):
    """Applica una specifica di campo (vedi sopra) a un evento interpretato."""
    if spec.startswith("="):
        corpo = spec[1:]
        sost = lambda m: str(_valore_dato(m.group(1), ev) or "")           # noqa: E731
        testo = _RE_MODELLO.sub(sost, corpo) if "{" in corpo else corpo
        return re.sub(r" {2,}", " ", testo).strip() or None
    return _valore_dato(spec, ev)


# indice per Event ID: id -> [(nome sotto-tipo, regola)]
INDICE: dict[int, list] = {}
for _nome, _def in SOTTOTIPI.items():
    for _r in _def["regole"]:
        for _id in _r["ids"]:
            INDICE.setdefault(_id, []).append((_nome, _r))
DESCRIZIONI = dict(DESCRIZIONI_EXTRA)
for _nome, _def in SOTTOTIPI.items():
    if _def["gruppo"] == GRUPPO_RIFERIMENTO:
        for _r in _def["regole"]:
            for _id, _d in _r["ids"].items():
                if not _d.startswith("="):
                    DESCRIZIONI[(_r["provider"], _id)] = _d


def regole_per(ev: dict):
    """I sotto-tipi (nome, regola) che accolgono questo evento."""
    trovate = []
    for nome, r in INDICE.get(ev["id"], ()):
        if (ev.get("provider") or "").lower() != r["provider"].lower():
            continue
        if "canale" in r and (ev.get("canale") or "").lower() != r["canale"].lower():
            continue
        trovate.append((nome, r))
    return trovate


def descrizione(ev: dict) -> str | None:
    for nome, r in regole_per(ev):
        d = r["ids"][ev["id"]]
        if _def_gruppo(nome) == GRUPPO_RIFERIMENTO:
            return risolvi(d, ev) if d.startswith("=") else d
    return DESCRIZIONI.get((ev.get("provider"), ev["id"]))


def _def_gruppo(nome):
    return SOTTOTIPI[nome]["gruppo"]


# --------------------------------------------------------------------------- campi dei tipi

CAMPI_PRINCIPALE = [
    Campo("Event ID", "intero", ruolo="id_evento"),
    Campo(UTC, "data", ruolo="data_evento"),
    Campo("Provider Name", "testo"),
    Campo("Channel", "testo", descrizione="canale dell'evento (nostro: Lo strumento di riferimento non lo ha come campo)"),
    Campo("Event Description Summary", "testo"),
    Campo("Security Identifier", "testo", ruolo="sid", descrizione="Security UserID dell'intestazione; S-1-5-18/19/20 resi come nello strumento di riferimento"),
    Campo("Event Record ID", "intero"),
    Campo("Level", "testo"),
    Campo("Keywords", "testo"),
    Campo("Task Category", "intero"),
    Campo("Computer", "testo", ruolo="host"),
    Campo("Dati", "testo", descrizione="JSON: coppie nome/valore di EventData o UserData (nostro)"),
    Campo("Event Data", "testo", descrizione="XML completo dell'evento"),
]


def campi_sottotipo(nome: str) -> list[Campo]:
    d = SOTTOTIPI[nome]
    campi = [Campo("Event ID", "intero", ruolo="id_evento"), Campo(UTC, "data", ruolo="data_evento"),
             Campo("Event Record ID", "intero"), Campo("Event Description Summary", "testo")]
    if d["gruppo"] != GRUPPO_RIFERIMENTO:
        campi = [campi[0], campi[3]] + [Campo(n, t, ruolo=r) for n, t, r in d["campi"]] + [campi[1], campi[2]]
        return campi
    campi += [Campo(n, t, ruolo=r) for n, t, r in d["campi"]]
    if d.get("evento_data"):
        campi.append(Campo("Event Data", "testo", descrizione="XML completo dell'evento"))
    return campi


# --------------------------------------------------------------------------- dall'evento ai valori

def valori_principale(ev: dict, xml: str, corpo: str, ora, numero_header) -> dict:
    dati = ev["dati"]
    if ev.get("binario"):
        dati = dict(dati)
        dati["Binary"] = ev["binario"][:MAX_BINARIO] + ("…" if len(ev["binario"]) > MAX_BINARIO else "")
    sid = ev.get("userid")
    liv = ev.get("livello")
    v = {"Event ID": ev.get("id"), UTC: ora, "Provider Name": ev.get("provider"), "Channel": ev.get("canale"),
         "Event Description Summary": descrizione(ev) if ev.get("id") is not None else None, "Security Identifier": SID_NOTI.get(sid, sid) if sid else None,
         "Event Record ID": ev.get("record") if ev.get("record") is not None else numero_header,
         "Level": LIVELLI.get(liv), "Keywords": _esa_maiuscolo(ev.get("keywords")), "Task Category": ev.get("task"),
         "Computer": ev.get("computer")}
    if corpo in ("completo", "json") and dati:
        v["Dati"] = json.dumps(dati, ensure_ascii=False, separators=(",", ":"))
    if corpo in ("completo", "xml"):
        v["Event Data"] = compatta_xml(xml)
    return v


def valori_sottotipo(nome: str, regola: dict, ev: dict, principale: dict, xml: str) -> dict:
    d = SOTTOTIPI[nome]
    v = {"Event ID": ev["id"], UTC: principale[UTC], "Event Record ID": principale["Event Record ID"]}
    desc = regola["ids"][ev["id"]]
    if d["gruppo"] != GRUPPO_RIFERIMENTO:
        if regola.get("azione"):
            v["Azione"] = desc
        v["Event Description Summary"] = DESCRIZIONI.get((regola["provider"], ev["id"]))
    else:
        v["Event Description Summary"] = risolvi(desc, ev) if desc.startswith("=") else desc
    for campo, spec in regola["campi"].items():
        v[campo] = risolvi(spec, ev)
    if d.get("evento_data"):
        v["Event Data"] = compatta_xml(xml)
    return v


# --------------------------------------------------------------------------- orchestrazione

def aggiungi_argomenti(ap):
    ap.add_argument("--corpo", choices=("completo", "json", "xml"), default="completo",
                    help="che cosa salvare del corpo dell'evento: 'completo' = XML e JSON (predefinito), "
                         "'json' = solo i dati interrogabili, 'xml' = solo l'XML (come lo strumento di riferimento)")


def interpreta_record(r: RecordGrezzo):
    """(evento, xml usato, esito): prova l'XML di libevtx, poi quello di python-evtx, poi l'intestazione sola.

    esito: 'ok', 'ripiego' (XML di python-evtx), 'parziale' (solo intestazione: il corpo non si interpreta).
    """
    xml = r.xml
    try:
        ev = interpreta(xml)
        if not ev.get("incerto"):
            return ev, xml, "ok"
    except (ET.ParseError, ValueError):
        ev = None
    if r.ripiego is not None:
        try:
            xml2 = r.ripiego()
            ev2 = interpreta(xml2)
            ev2["ora"] = ev["ora"] if ev is not None else None      # l'ora di python-evtx ha errori di arrotondamento: si usa quella di libevtx o l'intestazione del record
            return ev2, xml2, "ripiego"
        except Exception:                                   # il ripiego non aiuta: si resta con ciò che c'è
            pass
    if ev is not None:
        return ev, xml, "ok"
    return interpreta_parziale(xml), xml, "parziale"


def elabora(caso, es, file, args):
    tipo_p = caso.definisci_tipo(TIPO_PRINCIPALE, GRUPPO_RIFERIMENTO, CAMPI_PRINCIPALE, parser="eventi",
                                 descrizione="Un record di un registro eventi di Windows (.evtx)")
    tipi_s = {nome: caso.definisci_tipo(nome, d["gruppo"], campi_sottotipo(nome), parser="eventi",
                                        descrizione=("Sotto-tipo dello strumento di riferimento: stessi eventi, colonne dedicate" if d["gruppo"] == GRUPPO_RIFERIMENTO
                                                     else "Sotto-tipo nostro: eventi d'indagine con i dati in colonne"))
              for nome, d in SOTTOTIPI.items()}
    c = {"normali": 0, "doppioni": 0, "resti_illeggibili": 0, "ripiego": 0, "parziali": 0}
    per_motivo: dict[str, int] = {}
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            for r in leggi_evtx(percorso):
                dove = f"{percorso.name} record {r.numero} offset {r.offset}"
                if r.motivo == "doppione":
                    c["doppioni"] += 1
                    continue
                if r.errore or r.xml is None:
                    if r.recuperato:                         # un resto nello spazio libero che non si decodifica: non è un record perso
                        c["resti_illeggibili"] += 1
                    else:
                        es.errore(f"record non leggibile: {r.errore}", sorgente_id=sid, dove=dove)
                    continue
                try:
                    ev, xml, esito = interpreta_record(r)
                except Exception as e:                       # nemmeno l'intestazione: il record non ha un EventID
                    es.errore("XML dell'evento senza intestazione interpretabile", sorgente_id=sid, dove=dove, eccezione=e)
                    continue
                if esito == "ripiego":
                    c["ripiego"] += 1
                elif esito == "parziale":
                    c["parziali"] += 1
                    es.avviso(f"corpo dell'evento non interpretabile (resta l'XML intero): {dove}", sorgente_id=sid)
                ora = tempo.da_iso(ev.get("ora")) if ev.get("ora") else tempo.da_filetime(r.filetime)
                try:
                    v = valori_principale(ev, xml, args.corpo, ora, r.numero)
                    pos = [Posizione(sid, "offset_file", None, r.offset)] if r.offset is not None else []
                    hid = es.hit(tipo_p, v, sid, posizione="record_evtx", valore_posizione=ev.get("canale"),
                                 scostamento=v["Event Record ID"], altre_posizioni=pos,
                                 recuperato=True if r.recuperato else None)
                    if r.recuperato:
                        per_motivo[r.motivo] = per_motivo.get(r.motivo, 0) + 1
                    else:
                        c["normali"] += 1
                    if esito == "parziale":
                        continue
                    for nome, regola in regole_per(ev):
                        vs = valori_sottotipo(nome, regola, ev, v, xml)
                        es.hit(tipi_s[nome], vs, sid, posizione="record_evtx", valore_posizione=ev.get("canale"),
                               scostamento=v["Event Record ID"], altre_posizioni=pos, meccanismo="derivato",
                               origine_hit_id=hid, recuperato=True if r.recuperato else None)
                except Exception as e:                       # un solo record: gli altri proseguono (ma non gli errori di programmazione)
                    if type(e).__name__ == "ErroreCaso":
                        raise
                    es.errore("record non scrivibile", sorgente_id=sid, dove=dove, eccezione=e)
        except Exception as e:
            if type(e).__name__ == "ErroreCaso":
                raise
            es.errore("file illeggibile da qui in poi", sorgente_id=sid, dove=percorso.name, eccezione=e)
    nota = f"{c['normali']} record normali"
    if per_motivo:
        nota += "; recuperati: " + ", ".join(f"{n} ({m})" for m, n in sorted(per_motivo.items()))
    if c["doppioni"]:
        nota += f"; {c['doppioni']} resti già presenti come record normali, non ripetuti"
    if c["resti_illeggibili"]:
        nota += f"; {c['resti_illeggibili']} resti nello spazio libero non decodificabili, non scritti"
    if c["ripiego"]:
        nota += f"; {c['ripiego']} record riletti con python-evtx (dati con markup o numeri negativi)"
    if c["parziali"]:
        nota += f"; {c['parziali']} record con il solo corpo non interpretabile"
    es.nota = nota


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi_argomenti))
