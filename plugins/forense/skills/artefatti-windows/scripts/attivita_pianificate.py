# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle attività pianificate di Windows: XML di Windows/System32/Tasks e vecchi file .job.

    uv run attivita_pianificate.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Un hit per attività. Tipo prodotto: "Scheduled Tasks" (gruppo Operating System).

Fonti:
  - Windows/System32/Tasks/** e Windows/SysWOW64/Tasks/**: XML (UTF-16 o UTF-8) del Task Scheduler 2.0.
  - Windows/Tasks/*.job: formato binario del Task Scheduler 1.0 (Windows XP/2000, ancora creato da alcuni
    installatori per compatibilità).
Non si legge la chiave di registro TaskCache (ultima esecuzione, esito, GUID): è lasciata al parser del registro.

Come si leggono i campi (verificato contro lo strumento di riferimento sul XML):
  Name           nome del file (con l'estensione per i .job)
  Command        elenco JSON dei <Exec><Command>
  Author         RegistrationInfo/Author
  Run As         Principal/UserId o GroupId (il primo Principal)
  Privilege Level  Principal/RunLevel
  Description    RegistrationInfo/Description
  Status         "Disabled" se Settings/Enabled è false, "Ready" se è true; vuoto se la chiave manca
  Triggers       ogni foglia sotto <Triggers> come «Tipo/Percorso: valore», un elemento per riga, in ordine di documento
  Actions        ogni foglia sotto <Actions> «Command: …», «Arguments: …», «WorkingDirectory: …»
  Run Options    ogni foglia sotto <Settings> come «Percorso: valore»
  Hidden         Settings/Hidden
  File           l'XML completo
Date in ora locale nella fonte: "Created Date/Time - Local Time (yyyy-mm-dd)" (RegistrationInfo/Date) quando
il testo non dichiara lo scostamento, e l'ultima esecuzione dei .job (SYSTEMTIME locale). Si convertono in UTC con
il fuso della macchina (caso.fuso) e si conserva il testo originale; con scostamento dichiarato (+01:00) si usa quello.
Il campo "Last Run Date/Time - Local Time" esiste solo per i .job (nell'XML non c'è: sta in TaskCache).

Differenze note rispetto allo strumento di riferimento:
  - Lo strumento di riferimento scarta la data di creazione quando il testo ha lo scostamento ("2026-11-09T10:07:22.811+01:00"):
    noi la teniamo (2 attività nel caso di prova).
  - Le date sono di tipo "data" e vanno in UTC; nello strumento di riferimento sono testo libero in formato americano.
  - I .job: Lo strumento di riferimento ne mostra uno con campi che non sappiamo ricostruire dal formato binario («Created» e un
    «Triggers» a una riga); noi leggiamo il formato documentato (MS-TSCH, § 2.3) e produciamo i campi sopra.
    Non provato su file reali (i .job non rientrano tra i file estraibili: vedi richieste-lib).
"""
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Name", "testo", ruolo="nome_file"),
    Campo("Command", "elenco", ruolo="comando", descrizione="programmi lanciati dalle azioni <Exec>"),
    Campo("Author", "testo", ruolo="utente"),
    Campo("Created Date/Time - Local Time (yyyy-mm-dd)", "data", ruolo="data_creazione",
          descrizione="RegistrationInfo/Date: nello strumento di riferimento è testo; qui UTC (ora locale convertita se il testo non ha scostamento)"),
    Campo("Run As", "testo", ruolo="utente", descrizione="account (UserId) o gruppo (GroupId) con cui gira l'attività"),
    Campo("Last Run Date/Time - Local Time (yyyy-mm-dd)", "data", ruolo="data_esecuzione",
          descrizione="solo .job: ultima esecuzione (SYSTEMTIME locale)"),
    Campo("Privilege Level", "testo"),
    Campo("Description", "testo", ruolo="testo"),
    Campo("Status", "testo"),
    Campo("Triggers", "testo"),
    Campo("Actions", "testo", ruolo="comando"),
    Campo("Run Options", "testo"),
    Campo("Hidden", "testo"),
    Campo("File", "testo", ruolo="testo", descrizione="contenuto XML dell'attività (nello strumento di riferimento: il file)"),
    # campi nostri
    Campo("Formato", "testo", descrizione="xml o job"),
    Campo("URI", "testo", ruolo="percorso", descrizione="RegistrationInfo/URI: percorso dell'attività nell'albero del Task Scheduler"),
    Campo("Argomenti", "elenco", ruolo="comando", descrizione="argomenti delle azioni <Exec>, nello stesso ordine di Command"),
    Campo("Cartella di lavoro", "elenco", ruolo="percorso", descrizione="WorkingDirectory delle azioni <Exec>"),
    Campo("Data di creazione (testo originale)", "testo", in_impronta=False),
    Campo("Origine", "testo", descrizione="RegistrationInfo/Source"),
]


def _tag(e: ET.Element) -> str:
    return e.tag.rsplit("}", 1)[-1]


def _foglie(e: ET.Element, prefisso: str = "") -> list[tuple[str, str]]:
    """Le foglie dell'albero in ordine di documento, con il percorso dei nomi (senza il nome di `e` stesso)."""
    out = []
    for f in e:
        p = prefisso + _tag(f)
        if len(f):
            out.extend(_foglie(f, p + "/"))
        else:
            out.append((p, (f.text or "").strip()))
    return out


def _testo(e: ET.Element | None, percorso: str) -> str | None:
    if e is None:
        return None
    f = e.find(percorso)
    if f is None:
        return None
    t = (f.text or "").strip()
    return t or None


def _senza_ns(radice: ET.Element) -> ET.Element:
    for e in radice.iter():
        e.tag = _tag(e)
    return radice


def decodifica_testo(dati: bytes) -> str:
    if dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return dati.decode("utf-16")
    if dati[:3] == b"\xef\xbb\xbf":
        return dati[3:].decode("utf-8", "replace")
    if len(dati) > 1 and dati[1:2] == b"\x00":
        return dati.decode("utf-16-le", "replace")
    return dati.decode("utf-8", "replace")


def leggi_xml(dati: bytes) -> dict:
    """Interpreta l'XML di un'attività e restituisce i valori testuali (le date sono ancora testo)."""
    testo = decodifica_testo(dati)
    if "<!DOCTYPE" in testo or "<!ENTITY" in testo:
        raise ValueError("DOCTYPE/ENTITY nel file: non si interpreta (rischio di espansione di entità)")
    corpo = testo.lstrip("﻿")
    if corpo.startswith("<?xml"):
        corpo = corpo[corpo.index("?>") + 2:]
    radice = _senza_ns(ET.fromstring(corpo))
    if radice.tag != "Task":
        raise ValueError(f"radice <{radice.tag}> invece di <Task>")
    reg, principi, imp = radice.find("RegistrationInfo"), radice.find("Principals"), radice.find("Settings")
    trig, azioni = radice.find("Triggers"), radice.find("Actions")
    v: dict = {"File": corpo.lstrip()}              # senza la dichiarazione <?xml ... encoding="UTF-16"?>: il testo è già decodificato
    v["Author"] = _testo(reg, "Author")
    v["Description"] = _testo(reg, "Description")
    v["URI"] = _testo(reg, "URI")
    v["Origine"] = _testo(reg, "Source")
    v["data_creazione"] = _testo(reg, "Date")
    p = principi.find("Principal") if principi is not None else None
    if p is not None:
        v["Run As"] = _testo(p, "UserId") or _testo(p, "GroupId")
        v["Privilege Level"] = _testo(p, "RunLevel")
    if imp is not None:
        abilitata = _testo(imp, "Enabled")
        if abilitata is not None:
            v["Status"] = "Disabled" if abilitata.lower() == "false" else "Ready"
        v["Hidden"] = _testo(imp, "Hidden")
        v["Run Options"] = "\n".join(f"{k}: {x}" for k, x in _foglie(imp)) or None
    if trig is not None:
        righe = []
        for t in trig:
            if len(t) == 0:                          # trigger senza figli (LogonTrigger, RegistrationTrigger...): «Tipo: »
                righe.append(f"{_tag(t)}: {(t.text or '').strip()}")
            else:
                righe.extend(f"{_tag(t)}/{k}: {x}" for k, x in _foglie(t))
        v["Triggers"] = "\n".join(righe) or None
    if azioni is not None:
        blocchi, comandi, argomenti, cartelle = [], [], [], []
        for a in azioni:
            righe = []
            if _tag(a) == "Exec":
                c = _testo(a, "Command")
                if c:
                    comandi.append(c.strip('"'))            # come lo strumento di riferimento: senza le virgolette che racchiudono il percorso
                    argomenti.append(_testo(a, "Arguments") or "")
                    cartelle.append(_testo(a, "WorkingDirectory") or "")
                righe.extend(f"{k}: {x}" for k, x in _foglie(a))
            else:                                        # ComHandler, SendEmail, ShowMessage: come lo strumento di riferimento, senza il nome dell'azione
                righe.extend(f"{k}: {x}" for k, x in _foglie(a))
            if righe:
                blocchi.append("\n".join(righe))
        v["Actions"] = "\n\n".join(blocchi) or None            # più azioni: separate da una riga vuota (come lo strumento di riferimento)
        v["Command"] = comandi
        if any(argomenti):
            v["Argomenti"] = argomenti
        if any(cartelle):
            v["Cartella di lavoro"] = cartelle
    return v


# ---------------------------------------------------------------- .job (Task Scheduler 1.0)

STATI_JOB = {0x41300: "Ready", 0x41301: "Running", 0x41302: "Disabled", 0x41303: "Has not run",
             0x41304: "No more runs", 0x41305: "Not scheduled", 0x41306: "Terminated",
             0x41307: "No valid triggers", 0x41308: "Event trigger"}
TIPI_TRIGGER_JOB = {0: "TimeTrigger", 1: "CalendarTrigger/ScheduleByDay", 2: "CalendarTrigger/ScheduleByWeek",
                    3: "CalendarTrigger/ScheduleByMonth", 4: "CalendarTrigger/ScheduleByMonthDayOfWeek",
                    5: "IdleTrigger", 6: "BootTrigger", 7: "LogonTrigger"}


def leggi_job(dati: bytes) -> dict:
    """Interpreta un file .job (MS-TSCH 2.3.4). Date: SYSTEMTIME in ora locale."""
    if len(dati) < 70:
        raise ValueError("file .job troppo corto")
    off_nome, off_trigger = struct.unpack_from("<HH", dati, 20)
    priorita, max_run, exit_code, stato, flag = struct.unpack_from("<IIIII", dati, 32)
    ultimo = dati[52:68]
    pos = off_nome                                                  # dopo i 68 byte fissi e il contatore delle istanze (2 byte)
    if pos < 70 or pos >= len(dati):
        raise ValueError("offset della sezione variabile non valido")

    def stringa():
        nonlocal pos
        n = struct.unpack_from("<H", dati, pos)[0]
        pos += 2
        s = dati[pos:pos + 2 * n].decode("utf-16-le", "replace").rstrip("\0")
        pos += 2 * n
        return s or None

    app, parametri, cartella, autore, commento = stringa(), stringa(), stringa(), stringa(), stringa()
    n_utente = struct.unpack_from("<H", dati, pos)[0]
    pos += 2 + n_utente
    n_riserv = struct.unpack_from("<H", dati, pos)[0]
    pos += 2 + n_riserv
    n_trig = struct.unpack_from("<H", dati, pos)[0]
    pos += 2
    trigger = []
    for i in range(n_trig):
        if pos + 48 > len(dati):
            raise ValueError(f"trigger {i} oltre la fine del file")
        (dim, _r, a0, m0, g0, a1, m1, g1, ore, minuti, durata, intervallo, flag_t, tipo) = struct.unpack_from("<HHHHHHHHHHIIII", dati, pos)
        trigger.append({"tipo": tipo, "inizio": (a0, m0, g0, ore, minuti), "fine": (a1, m1, g1), "durata": durata,
                        "intervallo": intervallo, "disabilitato": bool(flag_t & 0x2)})
        pos += 48
    return {"app": app, "parametri": parametri, "cartella": cartella, "autore": autore, "commento": commento,
            "stato": stato, "flag": flag, "ultimo": ultimo, "trigger": trigger, "priorita": priorita, "exit_code": exit_code}


def valori_job(j: dict, caso) -> dict:
    v: dict = {"Formato": "job", "Author": j["autore"], "Description": j["commento"],
               "Status": STATI_JOB.get(j["stato"], f"0x{j['stato']:X}")}
    v["Command"] = [j["app"]] if j["app"] else []
    righe = []
    if j["app"]:
        righe.append(f"Command: {j['app']}")
    if j["parametri"]:
        righe.append(f"Arguments: {j['parametri']}")
        v["Argomenti"] = [j["parametri"]]
    if j["cartella"]:
        righe.append(f"WorkingDirectory: {j['cartella']}")
        v["Cartella di lavoro"] = [j["cartella"]]
    v["Actions"] = "\n".join(righe) or None
    v["Hidden"] = "true" if j["flag"] & 0x100 else "false"
    righe = []
    for t in j["trigger"]:
        nome = TIPI_TRIGGER_JOB.get(t["tipo"], f"Trigger{t['tipo']}")
        a, m, g, ore, minuti = t["inizio"]
        righe.append(f"{nome}/Enabled: {'false' if t['disabilitato'] else 'true'}")
        if a:
            righe.append(f"{nome}/StartBoundary: {a:04d}-{m:02d}-{g:02d}T{ore:02d}:{minuti:02d}:00")
        if t["intervallo"]:
            righe.append(f"{nome}/Repetition/Interval: PT{t['intervallo']}M")
    v["Triggers"] = "\n".join(righe) or None
    v["Run Options"] = f"Priority: {j['priorita']}\nFlags: 0x{j['flag']:X}"
    v["Last Run Date/Time - Local Time (yyyy-mm-dd)"] = tempo.da_systemtime(j["ultimo"], caso.fuso)
    return v


_CON_SCOSTAMENTO = re.compile(r"(Z|[+-]\d\d:?\d\d)$")


def data_xml(testo: str, fuso: str | None):
    """Data di RegistrationInfo: con scostamento è assoluta; senza è ora locale (UTC solo se il fuso è noto)."""
    if _CON_SCOSTAMENTO.search(testo.strip()):
        return tempo.da_iso(testo)
    return tempo.da_iso(testo, fuso) if fuso else tempo.locale_senza_fuso(testo)


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Scheduled Tasks", "Operating System", CAMPI, parser="attivita-pianificate",
                               descrizione="Attività pianificate: XML del Task Scheduler 2.0 e file .job")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            dati = percorso.read_bytes()
            if percorso.suffix.lower() == ".job":
                v = valori_job(leggi_job(dati), caso)
            else:
                v = leggi_xml(dati)
                v["Formato"] = "xml"
                testo = v.pop("data_creazione", None)
                if testo:
                    v["Data di creazione (testo originale)"] = testo
                    # lo strumento di riferimento mostra solo le date senza scostamento; con scostamento dichiarato si usa quello
                    v["Created Date/Time - Local Time (yyyy-mm-dd)"] = data_xml(testo, caso.fuso)
            v["Name"] = percorso.name
        except Exception as e:
            es.errore("attività illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        es.hit(tipo, v, sid)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
