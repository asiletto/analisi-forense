# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libesedb-python", "regipy>=6"]
# ///
"""Parser di SRUM, il monitor delle risorse di sistema (Windows/System32/sru/SRUDB.dat, database ESE).

    uv run srum.py --caso CASO --ingresso CASO/estratti/P3

Un hit per riga delle tabelle dei provider. Lo strumento di riferimento 10.5 non ha questo artefatto (nel caso
esaminato SRUDB.dat era presente e non e' stato letto): tipi nostri, gruppo "Nostri".

Tipi prodotti e tabella di origine (GUID del provider):
  "SRUM - Uso della rete"                {973F5D5C-1D90-4944-BE8E-24B94231A174}  byte inviati e ricevuti per applicazione e ora
  "SRUM - Uso delle applicazioni"        {D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}  cicli di CPU, byte letti e scritti, per applicazione e ora
  "SRUM - Connessioni di rete"           {DD6636C4-8929-4683-974E-22C046A43763}  inizio e durata delle connessioni a un profilo di rete
  "SRUM - Energia"                       {FEE4E14F-02A9-4550-B5CE-5FA2DA202E37} e la sua versione "LT" (lungo termine)
  "SRUM - Cronologia delle applicazioni" {5C8CF1C7-7257-4F13-B223-970EF5939312}  tempo in primo piano, input utente, durata
  "SRUM - Utilizzo (vfuprov)"            {7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}  intervalli di utilizzo
Non lette: {DA73FB89-...} (dati binari), {D10CA2FE-...FA86} (notifiche push, vuota nel caso di prova),
SruDbCheckpointTable. Le tabelle di cui il database non ha righe non producono hit.

Risoluzioni. L'applicazione e l'utente di ogni riga sono numeri (AppId, UserId) da risolvere con
SruDbIdMapTable: IdType 3 = SID binario, gli altri tipi sono testo UTF-16 (percorso di un
eseguibile, nome di un servizio, identificativo di un'app dello Store). Il SID e' tradotto in
nome utente con la chiave ProfileList del registro SOFTWARE (ProfileImagePath), se il file e'
nell'ingresso; altrimenti resta solo il SID. Il profilo di rete (L2ProfileId) NON ha una tabella
di corrispondenza esplicita nel registro: si indica il nome solo quando esiste un solo profilo in
SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles del tipo corrispondente al
LUID dell'interfaccia (tipo 71 = Wi-Fi, 6 = Ethernet); il campo "Profilo di rete (dedotto)" lo
dichiara. Il tipo di interfaccia e' letto dal LUID (bit 48-63).

Segnaposto. Nella cronologia delle applicazioni le colonne non impostate contengono byte 0x2A
ripetuti (707406378 se letti come intero): sono trattate come valore assente.

Database non chiuso. SRUDB.dat e' di norma "sporco" (il servizio SRUM lo tiene aperto e scrive i
dati a intervalli): il parser lo apre cosi' com'e', senza applicare SRU*.log, e lo dichiara con
un avviso con lo stato dell'intestazione. Gli ultimi minuti prima dello spegnimento possono
mancare. Le ore di ogni riga chiudono un intervallo (di norma un'ora): "Data/Ora" e' la FINE
dell'intervallo, come in SRUM.

Date: TimeStamp e' una data OLE in UTC, arrotondata al secondo; ConnectStartTime ed EndTime sono FILETIME.
Nessun campo in ora locale.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

import pyesedb                # noqa: E402
from regipy.registry import RegistryHive    # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"
TIPI_INTERFACCIA = {6: "Ethernet", 71: "Wi-Fi", 24: "Loopback", 131: "Tunnel", 23: "PPP", 243: "WWAN", 244: "WWAN"}

COMUNI = [
    Campo("Applicazione", "testo", ruolo="programma", descrizione="AppId risolto con SruDbIdMapTable"),
    Campo("Utente", "testo", ruolo="utente", descrizione="nome ricavato da ProfileList del registro, se disponibile"),
    Campo("SID", "testo", ruolo="sid"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="fine dell'intervallo di rilevazione"),
]
CODA = [Campo("Id del record", "intero", in_impronta=False, descrizione="AutoIncId nella tabella"),
        Campo("AppId", "intero", in_impronta=False), Campo("UserId", "intero", in_impronta=False)]

CAMPI_RETE = COMUNI + [
    Campo("Byte inviati", "intero", ruolo="traffico"), Campo("Byte ricevuti", "intero", ruolo="traffico"),
    Campo("Tipo di interfaccia", "testo"), Campo("LUID dell'interfaccia", "intero"),
    Campo("Profilo di rete (dedotto)", "testo", ruolo="dispositivo"), Campo("Identificativo del profilo", "intero"),
    Campo("Flag del profilo", "intero"), Campo("Risvegli", "intero", ruolo="conteggio")] + CODA
CAMPI_CONNESSIONI = COMUNI + [
    Campo("Inizio della connessione" + UTC, "data", ruolo="data_evento"),
    Campo("Durata della connessione (s)", "intero"), Campo("Tipo di interfaccia", "testo"),
    Campo("LUID dell'interfaccia", "intero"), Campo("Profilo di rete (dedotto)", "testo", ruolo="dispositivo"),
    Campo("Identificativo del profilo", "intero"), Campo("Flag del profilo", "intero")] + CODA
CAMPI_APP = COMUNI + [
    Campo("Tempo CPU in primo piano (cicli)", "intero"), Campo("Tempo CPU in background (cicli)", "intero"),
    Campo("Tempo di interazione", "intero"),
    Campo("Cambi di contesto in primo piano", "intero"), Campo("Cambi di contesto in background", "intero"),
    Campo("Byte letti in primo piano", "intero", ruolo="dimensione"), Campo("Byte scritti in primo piano", "intero", ruolo="dimensione"),
    Campo("Letture in primo piano", "intero"), Campo("Scritture in primo piano", "intero"),
    Campo("Flush in primo piano", "intero"),
    Campo("Byte letti in background", "intero", ruolo="dimensione"), Campo("Byte scritti in background", "intero", ruolo="dimensione"),
    Campo("Letture in background", "intero"), Campo("Scritture in background", "intero"),
    Campo("Flush in background", "intero")] + CODA
CAMPI_ENERGIA = COMUNI + [
    Campo("Tabella", "testo", descrizione="breve (FEE4E14F...) o lungo termine (...LT)"),
    Campo("Istante dell'evento" + UTC, "data", ruolo="data_evento"),
    Campo("Transizione di stato", "intero"), Campo("Capacita' di progetto", "intero"),
    Campo("Capacita' a piena carica", "intero"), Campo("Livello di carica", "intero"), Campo("Cicli", "intero"),
    Campo("Numero di batterie", "intero"), Campo("Carica limitata", "intero"),
    Campo("Tempo attivo in corrente alternata (s)", "intero"), Campo("Tempo attivo a batteria (s)", "intero"),
    Campo("Energia attiva", "intero"), Campo("Energia in standby connesso", "intero")] + CODA
CAMPI_TIMELINE = COMUNI + [
    Campo("Fine" + UTC, "data", ruolo="data_evento"), Campo("Durata (ms)", "intero"), Campo("Intervallo (ms)", "intero"),
    Campo("Secondi in primo piano", "intero"), Campo("Secondi PSM in primo piano", "intero"),
    Campo("Secondi di input utente", "intero"), Campo("Secondi di audio in ingresso", "intero"),
    Campo("Secondi di audio in uscita", "intero"), Campo("Secondi di rendering", "intero"),
    Campo("Secondi con schermo richiesto", "intero"), Campo("Secondi di input da tastiera", "intero"),
    Campo("Secondi di input da mouse", "intero"), Campo("Flag", "intero")] + CODA
CAMPI_VFU = COMUNI + [
    Campo("Inizio" + UTC, "data", ruolo="data_evento"), Campo("Fine" + UTC, "data", ruolo="data_evento"),
    Campo("Flag", "intero"), Campo("Dimensione dei dati d'uso", "intero", ruolo="dimensione")] + CODA

# colonna ESE -> campo
COL_RETE = {"BytesSent": "Byte inviati", "BytesRecvd": "Byte ricevuti", "InterfaceLuid": "LUID dell'interfaccia",
            "L2ProfileId": "Identificativo del profilo", "L2ProfileFlags": "Flag del profilo", "WakeCount": "Risvegli"}
COL_CONN = {"ConnectedTime": "Durata della connessione (s)", "InterfaceLuid": "LUID dell'interfaccia",
            "L2ProfileId": "Identificativo del profilo", "L2ProfileFlags": "Flag del profilo"}
COL_APP = {"ForegroundCycleTime": "Tempo CPU in primo piano (cicli)", "BackgroundCycleTime": "Tempo CPU in background (cicli)",
           "FaceTime": "Tempo di interazione", "ForegroundContextSwitches": "Cambi di contesto in primo piano",
           "BackgroundContextSwitches": "Cambi di contesto in background", "ForegroundBytesRead": "Byte letti in primo piano",
           "ForegroundBytesWritten": "Byte scritti in primo piano", "ForegroundNumReadOperations": "Letture in primo piano",
           "ForegroundNumWriteOperations": "Scritture in primo piano", "ForegroundNumberOfFlushes": "Flush in primo piano",
           "BackgroundBytesRead": "Byte letti in background", "BackgroundBytesWritten": "Byte scritti in background",
           "BackgroundNumReadOperations": "Letture in background", "BackgroundNumWriteOperations": "Scritture in background",
           "BackgroundNumberOfFlushes": "Flush in background"}
COL_ENERGIA = {"StateTransition": "Transizione di stato", "DesignedCapacity": "Capacita' di progetto",
               "FullChargedCapacity": "Capacita' a piena carica", "ChargeLevel": "Livello di carica", "CycleCount": "Cicli",
               "BatteryCount": "Numero di batterie", "BatteryChargeLimited": "Carica limitata",
               "ActiveAcTime": "Tempo attivo in corrente alternata (s)", "ActiveDcTime": "Tempo attivo a batteria (s)",
               "ActiveEnergy": "Energia attiva", "CsEnergy": "Energia in standby connesso"}
COL_TIMELINE = {"DurationMS": "Durata (ms)", "SpanMS": "Intervallo (ms)", "InFocusS": "Secondi in primo piano",
                "PSMForegroundS": "Secondi PSM in primo piano", "UserInputS": "Secondi di input utente",
                "AudioInS": "Secondi di audio in ingresso", "AudioOutS": "Secondi di audio in uscita",
                "CompRenderedS": "Secondi di rendering", "DisplayRequiredS": "Secondi con schermo richiesto",
                "KeyboardInputS": "Secondi di input da tastiera", "MouseInputS": "Secondi di input da mouse", "Flags": "Flag"}

TABELLE = [
    ("{973F5D5C-1D90-4944-BE8E-24B94231A174}", "SRUM - Uso della rete", CAMPI_RETE, COL_RETE, "rete"),
    ("{DD6636C4-8929-4683-974E-22C046A43763}", "SRUM - Connessioni di rete", CAMPI_CONNESSIONI, COL_CONN, "conn"),
    ("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", "SRUM - Uso delle applicazioni", CAMPI_APP, COL_APP, "app"),
    ("{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}", "SRUM - Energia", CAMPI_ENERGIA, COL_ENERGIA, "energia"),
    ("{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT", "SRUM - Energia", CAMPI_ENERGIA, COL_ENERGIA, "energia"),
    ("{5C8CF1C7-7257-4F13-B223-970EF5939312}", "SRUM - Cronologia delle applicazioni", CAMPI_TIMELINE, COL_TIMELINE, "timeline"),
    ("{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}", "SRUM - Utilizzo (vfuprov)", CAMPI_VFU, {"Flags": "Flag"}, "vfu"),
]
DESCRIZIONI = {
    "SRUM - Uso della rete": "SRUM: byte inviati e ricevuti per applicazione, utente e intervallo orario",
    "SRUM - Connessioni di rete": "SRUM: connessioni a profili di rete (inizio e durata)",
    "SRUM - Uso delle applicazioni": "SRUM: CPU e I/O per applicazione e intervallo orario",
    "SRUM - Energia": "SRUM: batteria e consumo",
    "SRUM - Cronologia delle applicazioni": "SRUM: tempo in primo piano e input utente per applicazione",
    "SRUM - Utilizzo (vfuprov)": "SRUM: intervalli di utilizzo del provider vfuprov",
}


def sid_da_blob(b: bytes) -> str | None:
    """SID binario -> 'S-1-5-21-...'. None se il blob non e' un SID ben formato."""
    if len(b) < 8 or b[0] != 1 or len(b) < 8 + 4 * b[1]:
        return None
    sid = f"S-{b[0]}-{int.from_bytes(b[2:8], 'big')}"
    return sid + "".join(f"-{struct.unpack_from('<I', b, 8 + 4 * k)[0]}" for k in range(b[1]))


def tabella_id(f) -> dict[int, tuple[int, str]]:
    """SruDbIdMapTable: IdIndex -> (IdType, testo)."""
    t = f.get_table_by_name("SruDbIdMapTable")
    out = {}
    if t is None:
        return out
    for i in range(t.number_of_records):
        r = t.get_record(i)
        tipo = r.get_value_data_as_integer(0)
        idx = r.get_value_data_as_integer(1)
        blob = r.get_value_data(2)
        if blob is None:
            s = ""
        elif tipo == 3:
            s = sid_da_blob(blob) or blob.hex()
        else:
            s = blob.decode("utf-16-le", "replace").rstrip("\x00")
        out[idx] = (tipo, s)
    return out


def data_ole_bytes(b: bytes):
    """TimeStamp di SRUM: double OLE (giorni dal 1899-12-30, UTC), arrotondato al secondo."""
    if not b or len(b) != 8:
        return None
    giorni = struct.unpack("<d", b)[0]
    if giorni <= 0 or giorni != giorni:
        return None
    return tempo.da_epoch(round((giorni - 25569) * 86400))


def profili_registro(percorso_software: Path | None):
    """(utenti: SID -> nome, profili: tipo di interfaccia -> [nomi]) dall'hive SOFTWARE; vuoti se non disponibile."""
    utenti, profili = {}, {}
    if percorso_software is None:
        return utenti, profili
    h = RegistryHive(str(percorso_software))
    try:
        for s in h.get_key("\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList").iter_subkeys():
            v = {x.name: x.value for x in s.iter_values()}
            p = v.get("ProfileImagePath")
            if isinstance(p, str):
                utenti[s.name] = p.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
    except Exception:
        pass
    try:
        for s in h.get_key("\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles").iter_subkeys():
            v = {x.name: x.value for x in s.iter_values()}
            if v.get("ProfileName") is not None:
                profili.setdefault(v.get("NameType"), []).append(str(v["ProfileName"]))
    except Exception:
        pass
    return utenti, profili


def valore(r, j, tipo_col):
    """Il valore di una colonna come int/bytes/None."""
    dati = r.get_value_data(j)
    if dati is None or (len(dati) >= 4 and dati.count(0x2A) == len(dati)):      # 0x2A ripetuto = valore non impostato (segnaposto di SRUM)
        return None
    if tipo_col in (2, 3, 4, 14, 15, 17, 5):
        try:
            return r.get_value_data_as_integer(j)
        except Exception:
            return int.from_bytes(dati, "little", signed=tipo_col in (3, 4, 15))
    return dati


def stato_database(percorso: Path) -> str:
    """Stato dell'intestazione ESE: 1 nuovo, 2 chiuso correttamente, 3 chiuso in modo anomalo."""
    with open(percorso, "rb") as f:
        testa = f.read(0x40)
    stato = struct.unpack_from("<I", testa, 0x34)[0]
    return {1: "appena creato", 2: "chiuso correttamente", 3: "NON chiuso (stato sporco)", 4: "in conversione", 5: "in riparazione"}.get(stato, f"stato {stato}")


def elabora(caso, es, file, args):
    tipi = {}
    for _g, nome, campi, _m, _c in TABELLE:
        if nome not in tipi:
            tipi[nome] = caso.definisci_tipo(nome, "Nostri", campi, parser="srum", descrizione=DESCRIZIONI[nome])
    banche = list(file)                                # SOFTWARE è dichiarato `ausiliari` in parser.toml
    software = next((f for f in getattr(args, "ausiliari", []) if f.name.upper() == "SOFTWARE"), None)
    if software is None and banche:
        c = banche[0].parent.parent / "config" / "SOFTWARE"
        software = c if c.is_file() else None
    try:
        utenti, profili = profili_registro(software)
    except Exception as e:
        utenti, profili = {}, {}
        es.errore("hive SOFTWARE illeggibile: utenti e profili di rete non risolti", dove="SOFTWARE", eccezione=e)
    if software is None:
        es.avviso("SOFTWARE non nell'ingresso: nomi utente e profili di rete non risolti")
    for percorso in banche:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            stato = stato_database(percorso)
            if "NON" in stato:
                es.avviso(f"database {stato}: letto senza applicare i registri di transazione SRU*.log; "
                          "gli ultimi dati prima dello spegnimento possono mancare", sorgente_id=sid, dove=percorso.name)
            f = pyesedb.file()
            f.open(str(percorso))
        except Exception as e:
            es.errore("database ESE illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        try:
            ids = tabella_id(f)
        except Exception as e:
            ids = {}
            es.errore("SruDbIdMapTable illeggibile: applicazioni e utenti restano numeri", sorgente_id=sid, dove="SruDbIdMapTable", eccezione=e)
        for guid, nome_tipo, _campi, colonne, genere in TABELLE:
            t = f.get_table_by_name(guid)
            if t is None or t.number_of_records == 0:
                continue
            cols = [t.get_column(j) for j in range(t.number_of_columns)]
            nomi = [c.name for c in cols]
            for i in range(t.number_of_records):
                try:
                    r = t.get_record(i)
                    grezzi = {n: valore(r, j, cols[j].type) for j, n in enumerate(nomi)}
                    v = {}
                    for col, campo in colonne.items():
                        x = grezzi.get(col)
                        if isinstance(x, int):
                            v[campo] = x
                    v["Data/Ora" + UTC] = data_ole_bytes(grezzi.get("TimeStamp"))
                    app_id, utente_id = grezzi.get("AppId"), grezzi.get("UserId")
                    v["AppId"], v["UserId"], v["Id del record"] = app_id, utente_id, grezzi.get("AutoIncId")
                    if app_id in ids:
                        v["Applicazione"] = ids[app_id][1]
                    if utente_id in ids:
                        s = ids[utente_id][1]
                        v["SID"] = s
                        v["Utente"] = utenti.get(s)
                    luid = grezzi.get("InterfaceLuid")
                    if isinstance(luid, int) and "LUID dell'interfaccia" in v:
                        tipo_if = (luid >> 48) & 0xFFFF
                        v["Tipo di interfaccia"] = TIPI_INTERFACCIA.get(tipo_if, f"tipo {tipo_if}")
                        cand = profili.get(tipo_if, [])
                        if len(cand) == 1 and (grezzi.get("L2ProfileId") or 0) != 0:
                            v["Profilo di rete (dedotto)"] = cand[0]
                    if genere == "conn":
                        x = grezzi.get("ConnectStartTime")
                        if isinstance(x, int):
                            v["Inizio della connessione" + UTC] = tempo.da_filetime(x)
                    elif genere == "energia":
                        v["Tabella"] = "lungo termine" if guid.endswith("LT") else "breve"
                        x = grezzi.get("EventTimestamp")
                        if isinstance(x, int):
                            v["Istante dell'evento" + UTC] = tempo.da_filetime(x)
                    elif genere == "timeline":
                        x = grezzi.get("EndTime")
                        if isinstance(x, int):
                            v["Fine" + UTC] = tempo.da_filetime(x)
                    elif genere == "vfu":
                        for col, campo in (("StartTime", "Inizio" + UTC), ("EndTime", "Fine" + UTC)):
                            x = grezzi.get(col)
                            if isinstance(x, int):
                                v[campo] = tempo.da_filetime(x)
                        u = grezzi.get("Usage")
                        if isinstance(u, (bytes, bytearray)):
                            v["Dimensione dei dati d'uso"] = len(u)
                    es.hit(tipi[nome_tipo], v, sid, posizione="tabella_riga",
                           valore_posizione=f"{guid}(AutoIncId: {grezzi.get('AutoIncId')})", scostamento=grezzi.get("AutoIncId"))
                except Exception as e:
                    es.errore("riga SRUM illeggibile", sorgente_id=sid, dove=f"{guid} riga {i}", eccezione=e)
        f.close()


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
