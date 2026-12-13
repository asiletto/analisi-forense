# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle tracce di attività di sistema e delle app di Windows letti da file.

    uv run app_sistema.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Fonti (modelli in parser.toml) e tipi prodotti:

  ActivitiesCache.db (Cronologia attività)      "Windows Timeline Activity"
  wpndatabase.db (Centro notifiche)             "Windows Notification Center"
  ProgramData/Microsoft/Windows Defender/Support/MP*.log e Scans/History/Service/*.log (Unknown.Log, testo UTF-16)
                                                "Windows Defender Logs" (un hit per file, come lo strumento di riferimento) e, dal
                                                solo MPLog, "Defender - Telemetria dei processi" e
                                                "Defender - Eventi del log" (tipi nostri)
  Users/*/Favorites/**/*.url                    "Internet Explorer Favorites"
  PSReadLine/ConsoleHost_history.txt            "Cronologia comandi PowerShell" (tipo nostro)
  Office/Recent/index.dat                       "Elementi recenti di Office" (tipo nostro)

I file PCA (Windows/appcompat/pca/Pca*.txt) li legge il parser `pca` (altro autore): qui sono ignorati per non
duplicare gli hit.

Date in ora locale nella fonte: nessuna nei file letti qui. ActivitiesCache usa secondi Unix UTC; wpndatabase
FILETIME; MPLog ISO senza suffisso ma in UTC (la riga «Started On» coincide con la data di creazione del file,
in UTC); PcaAppLaunchDic.txt e PcaGeneralDb*.txt in UTC (confronto con le date di Prefetch degli stessi programmi).
La cronologia PowerShell non ha date: l'ordine delle righe è l'ordine dei comandi. Le date del file di cronologia
sono quelle del file system.

Database SQLite: aperti in sola lettura. Se il file `-wal` ha contenuto, database e WAL sono copiati in una cartella
temporanea, letti lì e la copia è cancellata (avviso registrato). I record cancellati ma ancora presenti nel file
del database non sono visibili a SQLite: per le notifiche si cercano a mano nel file (vedi sotto).

Centro notifiche: oltre alla tabella `Notification`, si scandisce il file `wpndatabase.db` (e `-wal`) alla ricerca
di record di tipo `toast` rimasti nello spazio libero delle pagine (record cancellati, ma ancora leggibili). Ogni
candidato è decodificato dall'intestazione del record SQLite (tipi seriali) e accettato solo se l'XML è ben
formato e le date sono plausibili; i doppioni (stessa notifica nella tabella o in più punti) diventano posizioni
aggiuntive dello stesso hit. Questi hit hanno meccanismo «carving» e recuperato = 1: nello strumento di riferimento sono i record «da
carving» di Windows Notification Center (nel caso di prova contenevano notifiche non più nella tabella).

Differenze note rispetto allo strumento di riferimento:
  - Activity Type: Lo strumento di riferimento chiama «Copy/Paste» il tipo 11; il tipo 11 (con tag windows.data.*) è invece la
    sincronizzazione di impostazioni. Qui: 5 «Open App/File/Page», 6 «App In Use/Focus», 10 «Clipboard», 16
    «Copy/Paste»; gli altri «N (non decodificato)». Il numero resta in «Tipo di attività (numero)».
  - Notification Center: Title/Subtext/Message sono il primo, il secondo e gli altri elementi <text> della
    notifica (lo strumento di riferimento usa solo gli elementi con id 1 e 2: le notifiche con altri id non producono hit).
  - Defender: Lo strumento di riferimento non interpreta le righe; i due tipi nostri sì: la telemetria BM di MPLog, e gli eventi (tutte
    le righe con data di MPDetection e MPScanSkip; di MPLog e MPDeviceControl solo una scelta di righe d'interesse,
    non esaustiva: il log completo resta nel file di origine).
  - Non letti: tabella ActivityOperation, chiave TaskCache, cronologia dei rilevamenti binaria di Defender
    (DetectionHistory). I file .url, ConsoleHost_history.txt e index.dat di Office sono ora estratti da
    `estrai-sistema` (solo se la struttura del contenuto è quella attesa); nel caso di prova reale non ce n'erano
    tranne un preferito .url: le altre due letture sono provate solo con dati sintetici.
"""
import base64
import json
import re
import shutil
import sqlite3
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                 # noqa: E402
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

CAMPI_TIMELINE = [
    Campo("Application Name", "testo", ruolo="programma"),
    Campo("Display Name", "testo", ruolo="titolo", descrizione="appDisplayName del payload"),
    Campo("Content", "testo", ruolo="url", descrizione="contentUri (o activationUri) del payload"),
    Campo("Activity Type", "testo"),
    Campo("Focus (Seconds)", "intero", descrizione="activeDurationSeconds del payload"),
    Campo("Start" + UTC, "data", ruolo="data_evento"),
    Campo("End" + UTC, "data", ruolo="data_evento"),
    Campo("Activity ID", "testo", ruolo="dispositivo"),
    Campo("Platform", "testo"),
    Campo("Created In Cloud" + UTC, "data", ruolo="data_creazione"),
    Campo("Last Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Last Modified On Client" + UTC, "data", ruolo="data_modifica"),
    Campo("Local Only", "testo"),
    # campi nostri
    Campo("Tipo di attività (numero)", "intero"),
    Campo("Testo visualizzato", "testo", ruolo="testo", descrizione="displayText del payload"),
    Campo("Descrizione", "testo", ruolo="testo", descrizione="description del payload"),
    Campo("Contenuto degli appunti", "testo", ruolo="testo", descrizione="ClipboardPayload decodificato (base64 -> testo)"),
    Campo("Fuso orario dell'utente", "testo", descrizione="userTimezone del payload"),
    Campo("Tag", "testo"),
    Campo("Group", "testo"),
    Campo("Applicazioni", "elenco", descrizione="tutte le coppie piattaforma: applicazione di AppId"),
    Campo("Stato dell'attività", "intero"),
    Campo("Scadenza" + UTC, "data", ruolo="data_scadenza"),
    Campo("ID del dispositivo", "testo", ruolo="dispositivo"),
]

CAMPI_NOTIFICHE = [
    Campo("Title", "testo", ruolo="titolo"),
    Campo("Subtext", "testo", ruolo="testo"),
    Campo("Message", "testo", ruolo="testo"),
    Campo("Received" + UTC, "data", ruolo="data_evento", descrizione="ArrivalTime"),
    Campo("Expiration" + UTC, "data", ruolo="data_scadenza", descrizione="ExpiryTime"),
    # campi nostri
    Campo("Applicazione", "testo", ruolo="programma", descrizione="NotificationHandler.PrimaryId del gestore"),
    Campo("Azione di apertura", "testo", ruolo="url", descrizione="attributo launch del <toast>"),
    Campo("Tipo di notifica", "testo"),
    Campo("Tag", "testo"),
    Campo("Group", "testo"),
    Campo("Testi", "elenco", descrizione="tutti gli elementi <text> della notifica, in ordine"),
    Campo("Payload XML", "testo", ruolo="testo"),
    Campo("Origine del record", "testo", in_impronta=False, descrizione="riga della tabella oppure record residuo nel file"),
]

CAMPI_DEFENDER = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("File Path", "testo", ruolo="percorso", in_impronta=False),
    Campo("File System Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
    Campo("File System Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
    Campo("File System Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("File Content", "testo", descrizione="tipo del contenuto (nello strumento di riferimento allegato)"),
    Campo("Dimensione del file", "intero", ruolo="dimensione", in_impronta=False),
]

CAMPI_BM = [
    Campo("Percorso dell'immagine", "testo", ruolo="programma"),
    Campo("ID del processo", "intero"),
    Campo("Creazione del processo" + UTC, "data", ruolo="data_esecuzione"),
    Campo("Registrazione" + UTC, "data", ruolo="data_evento", descrizione="CreationTime del blocco (MM-GG-AAAA, UTC)"),
    Campo("Livello di minaccia", "intero"),
    Campo("SHA-1 della firma", "testo", ruolo="hash"),
    Campo("ID della firma", "testo"),
    Campo("GUID", "testo"),
    Campo("ID di sessione", "intero"),
    Campo("Informazioni di taint", "testo"),
    Campo("Operazioni", "testo"),
    Campo("File di log", "testo", ruolo="nome_file", in_impronta=False),
]

CAMPI_EVENTI_DEFENDER = [
    Campo("Messaggio", "testo", ruolo="testo"),
    Campo("Data" + UTC, "data", ruolo="data_evento"),
    Campo("Categoria", "testo"),
    Campo("File di log", "testo", ruolo="nome_file", in_impronta=False),
]

CAMPI_PREFERITI = [
    Campo("Favorite Name", "testo", ruolo="titolo"),
    Campo("URL", "testo", ruolo="url"),
    Campo("Modified" + UTC, "data", ruolo="data_modifica", descrizione="chiave Modified del file .url, se presente"),
    Campo("User", "testo", ruolo="utente"),
    Campo("Favorites Root Location", "testo", ruolo="percorso", in_impronta=False),
    Campo("Folder Structure", "testo", descrizione="sottocartelle dei Preferiti che contengono il file"),
    Campo("Icon URL", "testo", ruolo="url", descrizione="IconFile del file .url"),
    Campo("Data di modifica del file", "data", ruolo="data_modifica", in_impronta=False),
]

CAMPI_POWERSHELL = [
    Campo("Comando", "testo", ruolo="comando"),
    Campo("Numero di riga", "intero", in_impronta=False),
    Campo("Utente", "testo", ruolo="utente", in_impronta=False),
    Campo("Ultima modifica del file di cronologia", "data", ruolo="data_modifica", in_impronta=False,
          descrizione="data del file system: la cronologia non ha date per singolo comando"),
]

CAMPI_OFFICE = [
    Campo("Nome", "testo", ruolo="nome_file"),
    Campo("Percorso", "testo", ruolo="percorso"),
    Campo("Ultimo accesso" + UTC, "data", ruolo="data_accesso"),
    Campo("Sezione", "testo"),
    Campo("Utente", "testo", ruolo="utente", in_impronta=False),
]


# ---------------------------------------------------------------- utilità

@contextmanager
def apri_db(percorso: Path, es, sid):
    """SQLite dell'evidenza in sola lettura; con WAL non vuoto lavora su una copia temporanea (e la cancella)."""
    wal = Path(str(percorso) + "-wal")
    if wal.exists() and wal.stat().st_size > 0:
        with tempfile.TemporaryDirectory(prefix="forense-") as t:
            copia = Path(t) / percorso.name
            shutil.copy2(percorso, copia)
            shutil.copy2(wal, Path(str(copia) + "-wal"))
            es.avviso("il file -wal ha contenuto: database e WAL letti su una copia temporanea, poi cancellata", sorgente_id=sid, dove=percorso.name)
            con = sqlite3.connect(copia)
            con.row_factory = sqlite3.Row
            try:
                yield con
            finally:
                con.close()
    else:
        con = casodb.apri_sqlite_sola_lettura(percorso)
        try:
            yield con
        finally:
            con.close()


def testo_file(percorso: Path) -> str:
    dati = percorso.read_bytes()
    if dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return dati.decode("utf-16", "replace")
    if dati[:3] == b"\xef\xbb\xbf":
        return dati[3:].decode("utf-8", "replace")
    if len(dati) > 3 and dati[1:2] == b"\x00" and dati[3:4] == b"\x00":
        return dati.decode("utf-16-le", "replace")
    try:
        return dati.decode("utf-8")
    except UnicodeDecodeError:
        return dati.decode("cp1252", "replace")


def date_fs(caso, sid) -> dict:
    info = caso.info_sorgente(sid)
    if info is None:
        return {}
    return {"creato": tempo.da_iso(info["creato_utc"]), "modificato": tempo.da_iso(info["modificato_utc"]),
            "accesso": tempo.da_iso(info["accesso_utc"]), "percorso": info["percorso"], "dimensione": info["dimensione"]}


def utente_da_percorso(p: str | None) -> str | None:
    m = re.search(r"(?:^|/)Users/([^/]+)/", (p or "").replace("\\", "/"), re.I)
    return m.group(1) if m else None


# ---------------------------------------------------------------- Cronologia attività (ActivitiesCache.db)

TIPI_ATTIVITA = {5: "Open App/File/Page", 6: "App In Use/Focus", 10: "Clipboard", 16: "Copy/Paste"}


def valori_attivita(r: sqlite3.Row) -> dict:
    """Una riga della tabella Activity -> valori dei campi."""
    chiavi = r.keys()
    def g(c):
        return r[c] if c in chiavi else None
    v: dict = {}
    try:
        app = json.loads(g("AppId") or "[]")
    except ValueError:
        app = []
    if isinstance(app, list) and app:
        v["Application Name"] = (app[0].get("application") or None) if isinstance(app[0], dict) else None
        v["Platform"] = (app[0].get("platform") or None) if isinstance(app[0], dict) else None
        v["Applicazioni"] = [f"{a.get('platform')}: {a.get('application')}" for a in app if isinstance(a, dict) and a.get("application")]
    else:
        v["Application Name"] = g("AppId")
    tipo = g("ActivityType")
    v["Tipo di attività (numero)"] = tipo
    v["Activity Type"] = TIPI_ATTIVITA.get(tipo, f"{tipo} (non decodificato)")
    ident = g("Id")
    if isinstance(ident, (bytes, bytearray)) and len(ident) == 16:
        v["Activity ID"] = str(uuid.UUID(bytes_le=bytes(ident)))
    elif ident is not None:
        v["Activity ID"] = str(ident)
    v["Start" + UTC] = tempo.da_epoch(g("StartTime"))
    v["End" + UTC] = tempo.da_epoch(g("EndTime"))
    v["Created In Cloud" + UTC] = tempo.da_epoch(g("CreatedInCloud"))
    v["Last Modified" + UTC] = tempo.da_epoch(g("LastModifiedTime"))
    v["Last Modified On Client" + UTC] = tempo.da_epoch(g("LastModifiedOnClient"))
    v["Scadenza" + UTC] = tempo.da_epoch(g("ExpirationTime"))
    loc = g("IsLocalOnly")
    v["Local Only"] = None if loc is None else ("True" if loc else "False")
    v["Tag"], v["Group"] = g("Tag"), g("Group")
    v["Stato dell'attività"] = g("ActivityStatus")
    v["ID del dispositivo"] = g("PlatformDeviceId")
    payload = g("Payload")
    if isinstance(payload, (bytes, bytearray)):
        payload = bytes(payload).decode("utf-8", "replace")
    if isinstance(payload, str) and payload.lstrip().startswith("{"):
        try:
            p = json.loads(payload)
        except ValueError:
            p = None
        if isinstance(p, dict):
            v["Display Name"] = p.get("appDisplayName")
            v["Content"] = p.get("contentUri") or p.get("activationUri")
            dur = p.get("activeDurationSeconds")
            v["Focus (Seconds)"] = dur if isinstance(dur, int) else None
            v["Testo visualizzato"] = p.get("displayText")
            v["Descrizione"] = p.get("description")
            v["Fuso orario dell'utente"] = p.get("userTimezone")
    clip = g("ClipboardPayload")
    if clip:
        try:
            voci = json.loads(bytes(clip).decode("utf-8", "replace") if isinstance(clip, (bytes, bytearray)) else clip)
            testi = []
            for voce in voci if isinstance(voci, list) else []:
                if isinstance(voce, dict) and voce.get("content"):
                    testi.append(base64.b64decode(voce["content"]).decode("utf-8", "replace"))
            v["Contenuto degli appunti"] = "\n".join(testi) or None
        except Exception:
            v["Contenuto degli appunti"] = None
    return v


def elabora_timeline(caso, es, tipo, percorso: Path, sid):
    with apri_db(percorso, es, sid) as con:
        for r in con.execute("SELECT rowid AS rid, * FROM Activity ORDER BY rowid"):
            try:
                es.hit(tipo, valori_attivita(r), sid, posizione="tabella_riga",
                       valore_posizione=f"Activity(rowid: {r['rid']})", scostamento=r["rid"])
            except casodb.ErroreCaso:
                raise
            except Exception as e:
                es.errore("riga Activity illeggibile", sorgente_id=sid, dove=f"{percorso.name}, rowid {r['rid']}", eccezione=e)


# ---------------------------------------------------------------- Centro notifiche (wpndatabase.db)

_SERIALI = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}


def _varint(d: bytes, p: int):
    v = 0
    for i in range(9):
        b = d[p + i]
        if i == 8:
            return (v << 8) | b, p + 9
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, p + i + 1
    raise ValueError("varint")


def _dim_seriale(s: int) -> int:
    if s in (10, 11):
        raise ValueError("tipo seriale riservato")
    return _SERIALI[s] if s < 12 else (s - 12) // 2 if s % 2 == 0 else (s - 13) // 2


def decodifica_record(d: bytes, p: int):
    """Record SQLite con l'intestazione (lunghezza + tipi seriali) a d[p]: lista dei valori. Solleva ValueError."""
    hlen, q = _varint(d, p)
    if hlen < 2 or hlen > 64 or p + hlen > len(d):
        raise ValueError("intestazione del record non valida")
    tipi = []
    while q < p + hlen:
        s, q = _varint(d, q)
        tipi.append(s)
    pos, valori = p + hlen, []
    for s in tipi:
        n = _dim_seriale(s)
        if pos + n > len(d):
            raise ValueError("record oltre la fine del file")
        b = d[pos:pos + n]
        if s == 0:
            valori.append(None)
        elif s in (8, 9):
            valori.append(s - 8)
        elif s <= 6:
            valori.append(int.from_bytes(b, "big", signed=True))
        elif s == 7:
            valori.append(None)
        elif s >= 12 and s % 2 == 0:
            valori.append(bytes(b))
        else:
            valori.append(bytes(b).decode("utf-8", "replace"))
        pos += n
    return valori


def trova_toast_residui(dati: bytes) -> list[dict]:
    """Record `Notification` (tipo toast) nel file del database, anche non più in tabella.

    Si parte dalla stringa «toast» del campo Type: subito prima ci sono l'ActivityId (16 byte) e, prima ancora,
    i valori di Id e HandlerId; l'intestazione del record sta ancora prima. Si prova ogni combinazione di
    dimensioni di Id/HandlerId finché l'intestazione coincide (14 colonne, Type = «toast»).
    """
    trovati, visti_pos = [], set()
    for m in re.finditer(rb"toast", dati):
        att = m.start() - 16
        for dim_id in (1, 2, 3, 4, 6, 8):
            for dim_h in (1, 2, 3, 4, 6, 8):
                for hlen in range(10, 40):
                    p = att - dim_h - dim_id - hlen
                    if p < 1 or dati[p] != hlen or dati[p + 1] != 0:
                        continue
                    try:
                        valori = decodifica_record(dati, p)
                    except (ValueError, IndexError):
                        continue
                    if len(valori) != 14 or valori[4] != "toast" or not isinstance(valori[5], (bytes, bytearray)):
                        continue
                    if p in visti_pos:
                        continue
                    visti_pos.add(p)
                    trovati.append({"offset": p, "valori": valori})
    return trovati


def interpreta_toast(payload: bytes) -> dict:
    """Testi, azione di apertura dall'XML di un toast. Solleva se l'XML non è ben formato."""
    testo = payload.decode("utf-8", "replace")
    if "<!DOCTYPE" in testo or "<!ENTITY" in testo:
        raise ValueError("DOCTYPE/ENTITY nel payload")
    radice = ET.fromstring(testo)
    if radice.tag != "toast":
        raise ValueError("radice diversa da <toast>")
    testi = [(t.text or "").strip() for t in radice.iter("text") if (t.text or "").strip()]
    return {"testi": testi, "launch": radice.get("launch"), "xml": testo}


def valori_notifica(valori: list, gestori: dict, origine: str) -> dict:
    """valori = colonne di Notification nell'ordine dello schema: Order, Id, HandlerId, ActivityId, Type, Payload,
    Tag, Group, ExpiryTime, ArrivalTime, DataVersion, PayloadType, BootId, ExpiresOnReboot."""
    ordine, ident, handler, _act, tipo, payload, tag, gruppo, scadenza, arrivo = valori[:10]
    t = interpreta_toast(bytes(payload))
    v = {"Title": t["testi"][0] if t["testi"] else None,
         "Subtext": t["testi"][1] if len(t["testi"]) > 1 else None,
         "Message": "\n".join(t["testi"][2:]) or None,
         "Received" + UTC: tempo.da_filetime(arrivo), "Expiration" + UTC: tempo.da_filetime(scadenza),
         "Applicazione": gestori.get(handler), "Azione di apertura": t["launch"], "Tipo di notifica": tipo,
         "Tag": tag, "Group": gruppo, "Testi": t["testi"], "Payload XML": t["xml"], "Origine del record": origine}
    return v


def elabora_notifiche(caso, es, tipo, percorso: Path, sid):
    gestori, chiavi_viste, n_vivi = {}, {}, 0
    with apri_db(percorso, es, sid) as con:
        try:
            gestori = {r["RecordId"]: r["PrimaryId"] for r in con.execute("SELECT RecordId, PrimaryId FROM NotificationHandler")}
        except sqlite3.Error as e:
            es.avviso(f"tabella NotificationHandler non letta: {e}", sorgente_id=sid, dove=percorso.name)
        presenti = {row[1] for row in con.execute("PRAGMA table_info(Notification)")}
        # colonne nell'ordine atteso da valori_notifica; quelle assenti in questa versione di schema diventano NULL
        attese = [("Order", '"Order"'), ("Id", "Id"), ("HandlerId", "HandlerId"), ("ActivityId", "ActivityId"),
                  ("Type", "Type"), ("Payload", "Payload"), ("Tag", "Tag"), ("Group", '"Group"'),
                  ("ExpiryTime", "ExpiryTime"), ("ArrivalTime", "ArrivalTime"), ("DataVersion", "DataVersion"),
                  ("PayloadType", "PayloadType"), ("BootId", "BootId"), ("ExpiresOnReboot", "ExpiresOnReboot")]
        sel = ", ".join(espr if nome in presenti else f"NULL AS {nome}" for nome, espr in attese)
        for r in con.execute(f'SELECT {sel} FROM Notification ORDER BY "Order"'):
            try:
                valori = list(r)
                if valori[4] != "toast" or not valori[5]:
                    es.avviso(f"notifica Order {valori[0]} di tipo {valori[4]!r}: non interpretata", sorgente_id=sid, dove=percorso.name)
                    continue
                v = valori_notifica(valori, gestori, "tabella Notification")
                chiavi_viste[(valori[9], bytes(valori[5]))] = True
                es.hit(tipo, v, sid, posizione="tabella_riga", valore_posizione=f"Notification(Order: {valori[0]})", scostamento=valori[0])
                n_vivi += 1
            except casodb.ErroreCaso:
                raise
            except Exception as e:
                es.errore("notifica illeggibile", sorgente_id=sid, dove=f"{percorso.name}, Order {r['Order']}", eccezione=e)
    # record residui nel file (e nel WAL)
    residui: dict = {}
    for nome in (percorso.name, percorso.name + "-wal"):
        f = percorso.with_name(nome)
        if not f.exists() or f.stat().st_size == 0:
            continue
        dati = f.read_bytes()
        for c in trova_toast_residui(dati):
            valori = c["valori"]
            try:
                interpreta_toast(bytes(valori[5]))
            except Exception:
                es.avviso(f"record residuo a offset {c['offset']} di {nome}: XML incompleto, scartato", sorgente_id=sid, dove=nome)
                continue
            chiave = (valori[9], bytes(valori[5]))
            if chiave in chiavi_viste:
                continue                                  # è una riga della tabella (o un doppione già conteggiato)
            residui.setdefault(chiave, []).append((nome, c))
    for chiave, lista in residui.items():
        nome, c = lista[0]
        try:
            v = valori_notifica(c["valori"], gestori, "record residuo nel file del database")
            extra = [casodb.Posizione(sid, "offset_file", None, x["offset"]) for _n, x in lista[1:]]
            es.hit(tipo, v, sid, posizione="offset_file", scostamento=c["offset"], altre_posizioni=extra,
                   recuperato=1, meccanismo="carving")
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("record residuo illeggibile", sorgente_id=sid, dove=f"{nome}, offset {c['offset']}", eccezione=e)


# ---------------------------------------------------------------- Defender (MP*.log)

RE_RIGA_LOG = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z? ?(.*)$")
RE_INTERESSE = re.compile(
    r"threat ?name|detected threat|detection (added|found)|quarantin|remediat|suspicious|exclusion changed|"
    r"scan (started|finished)|signature update|tamper|real-?time protection (was )?(disabled|enabled)", re.I)
RE_ESCLUDI = re.compile(r"no change detected|change detected|ThreatLevel:|Quarantine ID:\{0{8}-0{4}-0{4}-0{4}-0{12}\}", re.I)


def interpreta_bm(righe: list[str]) -> dict:
    d = {}
    for riga in righe:
        k, _, val = riga.partition(":")
        d[k.strip()] = val.strip()
    return d


def elabora_defender(caso, es, tipi, percorso: Path, sid):
    fs = date_fs(caso, sid)
    v = {"File Name": percorso.name, "File Path": (fs.get("percorso") or percorso.name).replace("/", "\\"),
         "File System Created" + UTC: fs.get("creato"), "File System Last Accessed" + UTC: fs.get("accesso"),
         "File System Last Modified" + UTC: fs.get("modificato"), "File Content": "text/plain",
         "Dimensione del file": fs.get("dimensione")}
    es.hit(tipi["file"], v, sid)
    nome_up = percorso.name.upper()
    if not nome_up.startswith(("MPLOG", "MPDETECTION", "MPSCANSKIP", "MPDEVICECONTROL")):
        return
    tutte = nome_up.startswith(("MPDETECTION", "MPSCANSKIP"))       # log di soli eventi: ogni riga con data è un evento
    righe = testo_file(percorso).splitlines()
    i = 0
    while i < len(righe):
        riga = righe[i].strip()
        if riga == "BEGIN BM telemetry":
            blocco, j = [], i + 1
            while j < len(righe) and righe[j].strip() != "END BM telemetry":
                blocco.append(righe[j])
                j += 1
            try:
                b = interpreta_bm(blocco)
                reg = None
                if b.get("CreationTime"):
                    mm = re.match(r"(\d\d)-(\d\d)-(\d{4}) (\d\d:\d\d:\d\d)", b["CreationTime"])
                    reg = tempo.da_iso(f"{mm.group(3)}-{mm.group(1)}-{mm.group(2)}T{mm.group(4)}Z") if mm else None
                creaz = int(b["ProcessCreationTime"]) if b.get("ProcessCreationTime", "").isdigit() else None
                es.hit(tipi["bm"], {
                    "Percorso dell'immagine": b.get("ImagePath"), "ID del processo": int(b["ProcessID"]) if b.get("ProcessID", "").isdigit() else None,
                    "Creazione del processo" + UTC: tempo.da_filetime(creaz), "Registrazione" + UTC: reg,
                    "Livello di minaccia": int(b["ThreatLevel"]) if b.get("ThreatLevel", "").lstrip("-").isdigit() else None,
                    "SHA-1 della firma": b.get("SigSha"), "ID della firma": b.get("SignatureID"), "GUID": b.get("GUID"),
                    "ID di sessione": int(b["SessionID"]) if b.get("SessionID", "").isdigit() else None,
                    "Informazioni di taint": b.get("Taint Info"), "Operazioni": b.get("Operations"), "File di log": percorso.name},
                    sid, posizione="riga_testo", scostamento=i + 1)
            except casodb.ErroreCaso:
                raise
            except Exception as e:
                es.errore("blocco di telemetria illeggibile", sorgente_id=sid, dove=f"{percorso.name}, riga {i + 1}", eccezione=e)
            i = j
        else:
            m = RE_RIGA_LOG.match(righe[i])
            if m and (tutte or (RE_INTERESSE.search(m.group(2)) and not RE_ESCLUDI.search(m.group(2)))):
                try:
                    t = re.match(r"\[([^\]]+)\]", m.group(2))
                    es.hit(tipi["eventi"], {"Messaggio": m.group(2)[:2000], "Data" + UTC: tempo.da_iso(m.group(1) + "Z"),
                                            "Categoria": t.group(1) if t else percorso.name.split("-")[0], "File di log": percorso.name},
                           sid, posizione="riga_testo", scostamento=i + 1)
                except casodb.ErroreCaso:
                    raise
                except Exception as e:
                    es.errore("riga di log illeggibile", sorgente_id=sid, dove=f"{percorso.name}, riga {i + 1}", eccezione=e)
        i += 1


# ---------------------------------------------------------------- Preferiti (.url)

def elabora_preferito(caso, es, tipo, percorso: Path, sid):
    fs = date_fs(caso, sid)
    vol = (fs.get("percorso") or "").replace("\\", "/")
    m = re.match(r"^(.*?/Favorites)(?:/(.*))?/[^/]+$", vol, re.I) or re.match(r"^(.*?/Favorites)/[^/]+$", vol, re.I)
    radice = m.group(1) if m else None
    sotto = m.group(2) if m and m.lastindex and m.lastindex >= 2 else None
    ini = {}
    sezione = None
    for riga in testo_file(percorso).splitlines():
        riga = riga.strip()
        if riga.startswith("[") and riga.endswith("]"):
            sezione = riga[1:-1].lower()
        elif "=" in riga and sezione == "internetshortcut":
            k, _, val = riga.partition("=")
            ini[k.strip().lower()] = val.strip()
    if not ini.get("url"):
        raise ValueError("nessuna chiave URL in [InternetShortcut]")
    modificato = None
    if re.fullmatch(r"[0-9A-Fa-f]{16}", ini.get("modified", "")):
        modificato = tempo.da_filetime(bytes.fromhex(ini["modified"]))
    es.hit(tipo, {"Favorite Name": percorso.stem, "URL": ini["url"], "Modified" + UTC: modificato,
                  "User": utente_da_percorso(vol), "Favorites Root Location": (radice or "").replace("/", "\\") or None,
                  "Folder Structure": (sotto or "").replace("/", "\\") or None, "Icon URL": ini.get("iconfile"),
                  "Data di modifica del file": fs.get("modificato")}, sid)


# ---------------------------------------------------------------- PowerShell, Office

def elabora_powershell(caso, es, tipo, percorso: Path, sid):
    fs = date_fs(caso, sid)
    utente = utente_da_percorso(fs.get("percorso"))
    for n, riga in enumerate(testo_file(percorso).splitlines(), 1):
        if not riga.strip():
            continue
        es.hit(tipo, {"Comando": riga, "Numero di riga": n, "Utente": utente,
                      "Ultima modifica del file di cronologia": fs.get("modificato")}, sid, posizione="riga_testo", scostamento=n)


RE_OFFICE = re.compile(r"^(?P<nome>[^=\[]+)=\[F[0-9A-Fa-f]*\]\[T(?P<t>[0-9A-Fa-f]{16})\](?:\[O[0-9A-Fa-f]*\])?\*(?P<p>.*)$")


def elabora_office(caso, es, tipo, percorso: Path, sid):
    fs = date_fs(caso, sid)
    utente = utente_da_percorso(fs.get("percorso"))
    sezione = None
    for n, riga in enumerate(testo_file(percorso).splitlines(), 1):
        riga = riga.strip()
        if not riga:
            continue
        if riga.startswith("[") and riga.endswith("]"):
            sezione = riga[1:-1]
            continue
        try:
            m = RE_OFFICE.match(riga)
            if not m:
                raise ValueError("riga non nel formato nome=[F..][T..]*percorso")
            es.hit(tipo, {"Nome": m.group("nome").strip(), "Percorso": m.group("p").strip(),
                          "Ultimo accesso" + UTC: tempo.da_filetime(int(m.group("t"), 16)), "Sezione": sezione, "Utente": utente},
                   sid, posizione="riga_testo", scostamento=n)
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("riga di index.dat illeggibile", sorgente_id=sid, dove=f"{percorso.name}, riga {n}", eccezione=e)


# ---------------------------------------------------------------- orchestrazione

def elabora(caso, es, file, args):
    t = {}

    def tipo(nome, gruppo, campi, descrizione):
        if nome not in t:
            t[nome] = caso.definisci_tipo(nome, gruppo, campi, parser="app-sistema", descrizione=descrizione)
        return t[nome]

    for percorso in file:
        nome = percorso.name.lower()
        if nome.endswith(("-wal", "-shm")) or (nome.startswith("pca") and nome.endswith(".txt")):
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            if nome == "activitiescache.db":
                elabora_timeline(caso, es, tipo("Windows Timeline Activity", "Operating System", CAMPI_TIMELINE,
                                                "Cronologia attività di Windows (ActivitiesCache.db)"), percorso, sid)
            elif nome == "wpndatabase.db":
                elabora_notifiche(caso, es, tipo("Windows Notification Center", "Operating System", CAMPI_NOTIFICHE,
                                                 "Notifiche mostrate all'utente (wpndatabase.db), anche record residui nel file"), percorso, sid)
            elif nome.endswith(".log") and (nome.startswith("mp") or percorso.parent.name.lower() == "service"):   # MP*.log e Scans/History/Service/*.log
                elabora_defender(caso, es, {
                    "file": tipo("Windows Defender Logs", "Application Usage", CAMPI_DEFENDER, "File di log di Microsoft Defender"),
                    "bm": tipo("Defender - Telemetria dei processi", "Nostri", CAMPI_BM, "Blocchi «BM telemetry» di MPLog: processi osservati"),
                    "eventi": tipo("Defender - Eventi del log", "Nostri", CAMPI_EVENTI_DEFENDER, "Righe d'interesse di MPLog (selezione)")},
                    percorso, sid)
            elif nome.endswith(".url"):
                elabora_preferito(caso, es, tipo("Internet Explorer Favorites", "Web Related", CAMPI_PREFERITI, "Preferiti (.url)"), percorso, sid)
            elif nome == "consolehost_history.txt":
                elabora_powershell(caso, es, tipo("Cronologia comandi PowerShell", "Nostri", CAMPI_POWERSHELL,
                                                  "Comandi digitati in PowerShell (PSReadLine), senza date"), percorso, sid)
            elif nome == "index.dat":
                elabora_office(caso, es, tipo("Elementi recenti di Office", "Nostri", CAMPI_OFFICE,
                                              "Documenti recenti di Office (Office/Recent/index.dat)"), percorso, sid)
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
