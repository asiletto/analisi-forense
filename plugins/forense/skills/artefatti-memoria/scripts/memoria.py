# /// script
# requires-python = ">=3.11"
# dependencies = ["volatility3>=2.26"]
# ///
"""Parser dei dump di memoria RAM (Windows e Linux) con Volatility 3.

    uv run memoria.py --caso CASO --ingresso DUMP.mem --simboli CARTELLA_SIMBOLI [--sistema auto|windows|linux]
                      [--rete] [--senza-malfind] [--senza NOME[,NOME]] [--handle] [--risultati CARTELLA_JSON]

Strumento esterno dichiarato: **Volatility 3** (libreria `volatility3` da PyPI, installata da uv: nessun
programma da preparare). Il dump non si modifica e nulla di ciò che contiene viene scritto su disco: i plugin
usati elencano strutture del kernel, non estraggono file né regioni di memoria (niente `--dump`).

Simboli. Windows: i pacchetti di simboli di Volatility (`windows.zip`) o una cartella con i JSON dei kernel; si
passano con `--simboli` (ripetibile). Linux: serve il profilo ISF del kernel esatto del dump (`dwarf2json` dai
simboli di debug del kernel), messo in una cartella passata con `--simboli`. Senza i simboli giusti Volatility
non riconosce il kernel e il parser registra l'errore. Per default si lavora **offline**: `--rete` permette a
Volatility di scaricare dal server dei simboli Microsoft il PDB del kernel Windows che manca.

`--risultati CARTELLA` importa invece gli output JSON già prodotti da Volatility (`vol -r json … > PLUGIN.json`,
un file per plugin, per esempio fatti su un'altra macchina) senza rilanciarlo.

La prima esecuzione su un dump cerca il kernel nell'intera memoria (alcuni minuti per qualche GB); Volatility
mette in cache il risultato e i plugin successivi partono in pochi secondi.

Tipi prodotti (gruppo "Nostri": lo strumento di riferimento non ne ha un elenco verificato):
  "Memoria - Sistema"               windows.info: build, versione, processori, ora di sistema al momento del dump
  "Memoria - Processi"              pslist + psscan + cmdline (Windows) / pslist + psscan + psaux (Linux): un hit per
                                    processo; "Visto da" dice quali plugin lo vedono. Un processo visto solo dalla
                                    scansione (terminato o scollegato dalla lista) nasce `recuperato`
  "Memoria - Connessioni di rete"   windows.netscan (o netstat se netscan non dà nulla) / linux.sockstat (solo socket
                                    di rete: INET, INET6)
  "Memoria - Servizi"               windows.svcscan (righe identiche fuse)
  "Memoria - Regioni malfind"       windows.malfind / linux.malfind: regioni di memoria private ed eseguibili. Si
                                    salvano solo indirizzi, protezione e se iniziano con un'intestazione MZ: mai i byte
  "Memoria - Comandi bash"          linux.bash: cronologia dei comandi ancora in memoria nei processi bash
  Solo metadati e nomi, mai contenuti (niente dump di file, DLL, regioni, processi):
  "Memoria - DLL caricate"          windows.dlllist: per processo percorso, base, dimensione, ora di caricamento
  "Memoria - Handle"                windows.handles, solo con --handle: File, Key, Mutant, Process con nome
  "Memoria - Hive del registro"     windows.registry.hivelist: percorso e offset di ogni hive in memoria
  "Memoria - Avvio automatico (registro)"  windows.registry.printkey su Run/RunOnce (utenti e macchina, Wow6432Node)
  "Memoria - UserAssist (registro)" windows.registry.userassist: programmi lanciati da Explorer, conteggi, ultima ora
  "Memoria - File in cache"         windows.filescan: nome/percorso e offset degli oggetti file nel kernel
  "Memoria - Variabili d'ambiente"  windows.envars / linux.envars: una riga per coppia nome/valore, con i processi
  "Memoria - SID dei processi"      windows.getsids: SID e account di ogni processo
  "Memoria - Sessioni"              windows.sessions: sessioni di accesso e processi
  "Memoria - Moduli del kernel"     linux.lsmod + hidden_modules + check_modules: "Nascosto" se non è nella lista
  "Memoria - File aperti"           linux.lsof: processo, descrittore, percorso (senza socket e anon_inode)
  "Memoria - Indizi rootkit"        linux.check_syscall (gestori fuori dal kernel) e linux.tty_check

Date: quelle di Volatility sono già UTC (ISO con +00:00). Posizioni: il dump intero, con il plugin e l'offset
nel testo della posizione (gli offset dei plugin di scansione sono fisici e coincidono con l'offset nel file
solo per i dump raw; per LiME, ELF e i dump di crash no).
Limiti: niente dump di processi, DLL o file; niente Mac; i plugin non riusciti (per esempio netscan su build
recenti senza simboli) finiscono tra gli errori e non fermano gli altri. Un dump Linux ARM (LiME o altro) è
riconosciuto dal banner del kernel e rifiutato con un errore chiaro (Volatility non lo supporta).
Variabili d'ambiente: i valori delle variabili con nomi da segreto (PASSWORD, TOKEN, KEY…) sono sostituiti da
"[omesso]".
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                 # noqa: E402
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.1"
GRUPPO = "Nostri"
CODICE_VOL = "import sys; from volatility3.cli import main; sys.argv[0] = 'vol'; main()"

CAMPI_SISTEMA = [
    Campo("Sistema operativo", "testo"),
    Campo("Versione", "testo"),
    Campo("Service pack", "testo"),
    Campo("64 bit", "testo"),
    Campo("Processori", "intero", ruolo="conteggio"),
    Campo("Ora di sistema", "data", ruolo="data_evento", descrizione="ora della macchina al momento del dump"),
    Campo("Base del kernel", "testo"),
    Campo("Simboli del kernel", "testo"),
]
CAMPI_PROCESSI = [
    Campo("Nome del processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("PPID", "intero"),
    Campo("Riga di comando", "testo", ruolo="comando"),
    Campo("Ora di avvio", "data", ruolo="data_esecuzione"),
    Campo("Ora di termine", "data", ruolo="data_evento"),
    Campo("UID", "intero"),
    Campo("Thread", "intero", in_impronta=False),
    Campo("Handle", "intero", in_impronta=False),
    Campo("Sessione", "intero"),
    Campo("Wow64", "testo"),
    Campo("Visto da", "elenco", in_impronta=False),
    Campo("Offset virtuale", "testo", in_impronta=False),
    Campo("Offset fisico", "testo", in_impronta=False),
]
CAMPI_RETE = [
    Campo("Protocollo", "testo"),
    Campo("Indirizzo locale", "testo", ruolo="ip"),
    Campo("Porta locale", "intero"),
    Campo("Indirizzo remoto", "testo", ruolo="ip"),
    Campo("Porta remota", "intero"),
    Campo("Stato", "testo"),
    Campo("PID", "intero"),
    Campo("Processo", "testo", ruolo="programma"),
    Campo("Creata", "data", ruolo="data_evento"),
    Campo("Offset", "testo", in_impronta=False),
]
CAMPI_SERVIZI = [
    Campo("Nome del servizio", "testo"),
    Campo("Nome visualizzato", "testo", ruolo="titolo"),
    Campo("Stato", "testo"),
    Campo("Avvio", "testo"),
    Campo("Tipo", "testo"),
    Campo("PID", "intero"),
    Campo("Binario", "testo", ruolo="comando"),
    Campo("Binario (registro)", "testo"),
    Campo("DLL", "testo", ruolo="percorso"),
    Campo("Offset", "testo", in_impronta=False),
]
CAMPI_MALFIND = [
    Campo("Processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("Inizio", "testo"),
    Campo("Fine", "testo"),
    Campo("Protezione", "testo"),
    Campo("Tag", "testo"),
    Campo("Memoria privata", "intero"),
    Campo("Pagine impegnate", "intero"),
    Campo("Intestazione MZ", "testo", descrizione="la regione inizia con 'MZ' (intestazione di un eseguibile Windows)"),
    Campo("File mappato", "testo", ruolo="percorso"),
]
CAMPI_BASH = [
    Campo("Comando", "testo", ruolo="comando"),
    Campo("Ora del comando", "data", ruolo="data_esecuzione"),
    Campo("PID", "intero"),
    Campo("Processo", "testo", ruolo="programma"),
]

CAMPI_DLL = [
    Campo("Processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("Nome della DLL", "testo", ruolo="nome_file"),
    Campo("Percorso", "testo", ruolo="percorso"),
    Campo("Base", "testo"),
    Campo("Dimensione", "intero", ruolo="dimensione"),
    Campo("Ora di caricamento", "data", ruolo="data_evento"),
    Campo("Contatore di caricamento", "intero", in_impronta=False),
]
CAMPI_HANDLE = [
    Campo("Processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("Tipo", "testo"),
    Campo("Nome", "testo", ruolo="percorso"),
    Campo("Handle", "testo"),
    Campo("Accesso", "testo"),
    Campo("Offset", "testo", in_impronta=False),
]
CAMPI_HIVE = [
    Campo("Percorso", "testo", ruolo="percorso"),
    Campo("Offset", "testo"),
]
CAMPI_AVVIO = [
    Campo("Chiave", "testo", ruolo="chiave_registro"),
    Campo("Valore", "testo"),
    Campo("Comando", "testo", ruolo="comando"),
    Campo("Tipo", "testo"),
    Campo("Ultima scrittura della chiave", "data", ruolo="data_evento"),
    Campo("Hive", "testo", ruolo="percorso"),
    Campo("Offset dell'hive", "testo", in_impronta=False),
]
CAMPI_USERASSIST = [
    Campo("Programma", "testo", ruolo="programma"),
    Campo("Conteggio", "intero", ruolo="conteggio"),
    Campo("Conteggio in primo piano", "intero"),
    Campo("Tempo in primo piano", "testo"),
    Campo("Ultima esecuzione", "data", ruolo="data_esecuzione"),
    Campo("Ultima scrittura della chiave", "data", in_impronta=False),
    Campo("Hive", "testo", ruolo="percorso"),
]
CAMPI_FILE_CACHE = [
    Campo("Percorso", "testo", ruolo="percorso"),
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Offset", "testo"),
]
CAMPI_ENVARS = [
    Campo("Variabile", "testo"),
    Campo("Valore", "testo"),
    Campo("Valore omesso", "testo", descrizione="'sì' se il nome fa pensare a un segreto e il valore non è stato salvato"),
    Campo("Numero di processi", "intero", ruolo="conteggio", in_impronta=False),
    Campo("Processi", "elenco", in_impronta=False),
]
CAMPI_SID = [
    Campo("Processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("SID", "testo", ruolo="sid"),
    Campo("Account", "testo", ruolo="utente"),
]
CAMPI_SESSIONI = [
    Campo("Sessione", "intero"),
    Campo("Tipo di sessione", "testo"),
    Campo("Utente", "testo", ruolo="utente"),
    Campo("PID", "intero"),
    Campo("Processo", "testo", ruolo="programma"),
    Campo("Creata", "data", ruolo="data_evento"),
]
CAMPI_MODULI = [
    Campo("Modulo", "testo", ruolo="titolo"),
    Campo("Indirizzo", "testo"),
    Campo("Dimensione", "intero", ruolo="dimensione"),
    Campo("Nascosto", "testo", descrizione="'sì' se il modulo non è nella lista del kernel (lsmod) ma lo trovano altri controlli"),
    Campo("Contaminazioni", "testo"),
    Campo("Argomenti di caricamento", "testo"),
    Campo("Visto da", "elenco", in_impronta=False),
]
CAMPI_LSOF = [
    Campo("Processo", "testo", ruolo="programma"),
    Campo("PID", "intero"),
    Campo("Descrittore", "intero"),
    Campo("Percorso", "testo", ruolo="percorso"),
    Campo("Tipo", "testo"),
    Campo("Inode", "intero"),
    Campo("Modo", "testo"),
    Campo("Dimensione", "intero", ruolo="dimensione"),
    Campo("Modificato", "data", ruolo="data_modifica", in_impronta=False),
    Campo("Ultimo accesso", "data", ruolo="data_accesso", in_impronta=False),
]
CAMPI_ROOTKIT = [
    Campo("Controllo", "testo"),
    Campo("Voce", "testo"),
    Campo("Indirizzo del gestore", "testo"),
    Campo("Simbolo", "testo"),
    Campo("Modulo", "testo"),
    Campo("Motivo", "testo"),
]

# Chiavi di avvio lette dal registro in memoria: l'hive utente ha la radice "Software", quello della macchina no.
CHIAVI_AVVIO = [
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
]
# Parti facoltative (--senza): quelle che nei dump grandi costano di più o di cui si può fare a meno.
FACOLTATIVE = ("malfind", "dll", "filescan", "envars", "registro", "sid", "sessioni", "moduli", "lsof", "rootkit")
TIPI_HANDLE = ("File", "Key", "Mutant", "Process")
SEGRETO = re.compile(r"pass|pwd|secret|token|key|cred|auth|private|cookie", re.I)
MAX_ELENCO = 50


class ErroreVol(Exception):
    """Un plugin di Volatility non è riuscito (simboli assenti, struttura non trovata, dump troncato…)."""


# --------------------------------------------------------------------------- Volatility

def appiattisci(righe):
    """Le righe di un output JSON di Volatility, figli compresi (pstree, malfind annidano in `__children`)."""
    for r in righe or []:
        if not isinstance(r, dict):
            continue
        figli = r.get("__children") or []
        yield {k: v for k, v in r.items() if k != "__children"}
        yield from appiattisci(figli)


def comando_vol(args, dump: Path, plugin: str, extra=()) -> list[str]:
    """La riga di comando di Volatility per un plugin, con l'interprete di questo ambiente (dove uv ha messo volatility3)."""
    cmd = [sys.executable, "-c", CODICE_VOL, "-q", "-r", "json"]
    if not args.rete:
        cmd.append("--offline")
    for s in args.simboli:
        cmd += ["-s", str(Path(s).expanduser())]
    return cmd + ["-f", str(dump), plugin, *extra]


def esegui_plugin(args, dump: Path, plugin: str, log: Path | None = None, extra=()) -> list[dict]:
    """Esegue un plugin (o legge il suo JSON da --risultati) e restituisce le righe appiattite.

    `extra` sono gli argomenti del plugin (per esempio --key); con --risultati il file è sempre PLUGIN.json."""
    if args.risultati:
        f = Path(args.risultati).expanduser() / f"{plugin}.json"
        if not f.is_file():
            raise ErroreVol(f"{f.name} assente nella cartella dei risultati")
        testo = f.read_text(encoding="utf-8", errors="replace")
    else:
        r = subprocess.run(comando_vol(args, dump, plugin, extra), capture_output=True, text=True, errors="replace")
        if log is not None:
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("a", encoding="utf-8") as fh:
                fh.write(f"### {' '.join((plugin, *extra))} (uscita {r.returncode})\n{r.stderr}\n")
        if r.returncode != 0:
            righe = [x for x in r.stderr.splitlines() if x.strip() and not x.startswith("Volatility 3 Framework")]
            raise ErroreVol(" | ".join(righe[-4:]) or f"uscita {r.returncode}")
        testo = r.stdout
    try:
        dati = json.loads(testo)
    except json.JSONDecodeError as e:
        raise ErroreVol(f"uscita JSON non valida: {e}") from None
    if not isinstance(dati, list):
        raise ErroreVol("uscita JSON inattesa (non è un elenco di righe)")
    return list(appiattisci(dati))


# --------------------------------------------------------------------------- valori

def prendi(riga: dict, *chiavi):
    """Il primo valore non vuoto tra più nomi di colonna (cambiano tra le versioni di Volatility)."""
    for k in chiavi:
        v = riga.get(k)
        if v not in (None, "", "N/A", "-"):
            return v
    return None


def intero(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except (TypeError, ValueError):
        return None


def esadecimale(v):
    n = intero(v)
    return None if n is None else f"0x{n:x}"


def data(v):
    return tempo.da_iso(v) if isinstance(v, str) and v else None


def si_no(v):
    return None if v is None else ("sì" if v in (True, 1, "True", "true") else "no")


def inizia_con_mz(hexdump) -> str | None:
    if not isinstance(hexdump, str) or not hexdump.strip():
        return None
    return "sì" if hexdump.replace("\n", " ").split()[:2] == ["4d", "5a"] else "no"


# --------------------------------------------------------------------------- tradurre le righe in hit

def valori_sistema(info: list[dict]) -> dict:
    v = {r.get("Variable"): r.get("Value") for r in info}
    simboli = v.get("Symbols") or ""
    return {"Sistema operativo": v.get("NTBuildLab"), "Versione": v.get("Major/Minor"),
            "Service pack": v.get("CSDVersion"), "64 bit": si_no(v.get("Is64Bit")),
            "Processori": intero(v.get("KeNumberProcessors")), "Ora di sistema": data(v.get("SystemTime")),
            "Base del kernel": v.get("Kernel Base"),
            "Simboli del kernel": simboli.rsplit("!", 1)[-1].rsplit("/", 2)[-2] if "/" in simboli else simboli or None}


def processi(lista: list[dict], scansione: list[dict], argomenti: list[dict]) -> list[dict]:
    """Unisce lista dei processi, scansione e righe di comando: un elemento per processo.

    Lo stesso processo si riconosce da PID, nome e ora di avvio; la riga di comando si aggancia per PID ai soli
    processi della lista (un PID visto solo dalla scansione può essere stato riusato)."""
    per_chiave: dict[tuple, dict] = {}

    def aggiungi(r, fonte, offset):
        pid = intero(prendi(r, "PID", "Pid"))
        tid = intero(prendi(r, "TID"))
        if tid is not None and pid is not None and tid != pid:
            return                       # thread (linux.psscan li elenca tutti): il processo è la riga con TID = PID
        nome = prendi(r, "ImageFileName", "COMM", "Name")
        avvio = prendi(r, "CreateTime", "CREATION TIME", "Start Time")
        chiave = (pid, (nome or "").lower(), avvio)
        if avvio is None:                # linux.psscan non dà l'ora di avvio: stesso PID e nome = stesso processo
            chiave = next((k for k in per_chiave if k[:2] == chiave[:2]), chiave)
        p = per_chiave.setdefault(chiave, {"Nome del processo": nome, "PID": pid, "Visto da": []})
        if fonte not in p["Visto da"]:
            p["Visto da"].append(fonte)
        for campo, val in (("PPID", intero(prendi(r, "PPID"))), ("Ora di avvio", data(avvio)),
                           ("Ora di termine", data(prendi(r, "ExitTime", "EXIT TIME"))),
                           ("UID", intero(prendi(r, "UID"))), ("Thread", intero(prendi(r, "Threads"))),
                           ("Handle", intero(prendi(r, "Handles"))), ("Sessione", intero(prendi(r, "SessionId"))),
                           ("Wow64", si_no(r.get("Wow64")) if "Wow64" in r else None)):
            if val is not None and p.get(campo) is None:
                p[campo] = val
        if offset is not None:
            p["Offset virtuale" if fonte.endswith("pslist") else "Offset fisico"] = esadecimale(offset)

    for r in lista:
        aggiungi(r, "pslist", prendi(r, "Offset(V)", "OFFSET (V)"))
    for r in scansione:
        aggiungi(r, "psscan", prendi(r, "Offset(V)", "OFFSET (P)", "Offset(P)"))
    righe_comando = {}
    for r in argomenti:
        pid, cmd = intero(prendi(r, "PID")), prendi(r, "Args", "ARGS")
        if pid is not None and isinstance(cmd, str) and cmd.strip():
            righe_comando[pid] = cmd.strip()
    for p in per_chiave.values():
        if "pslist" in p["Visto da"] and p["PID"] in righe_comando:
            p["Riga di comando"] = righe_comando[p["PID"]]
    return list(per_chiave.values())


def connessione(r: dict) -> dict:
    return {"Protocollo": prendi(r, "Proto", "Family"), "Indirizzo locale": prendi(r, "LocalAddr", "Source Addr"),
            "Porta locale": intero(prendi(r, "LocalPort", "Source Port")),
            "Indirizzo remoto": prendi(r, "ForeignAddr", "Destination Addr"),
            "Porta remota": intero(prendi(r, "ForeignPort", "Destination Port")), "Stato": prendi(r, "State"),
            "PID": intero(prendi(r, "PID", "Pid")), "Processo": prendi(r, "Owner", "Process Name", "Process"),
            "Creata": data(prendi(r, "Created")), "Offset": esadecimale(prendi(r, "Offset", "Sock Offset"))}


def servizio(r: dict) -> dict:
    return {"Nome del servizio": prendi(r, "Name"), "Nome visualizzato": prendi(r, "Display"),
            "Stato": prendi(r, "State"), "Avvio": prendi(r, "Start"), "Tipo": prendi(r, "Type"),
            "PID": intero(prendi(r, "PID")), "Binario": prendi(r, "Binary"),
            "Binario (registro)": prendi(r, "Binary (Registry)"), "DLL": prendi(r, "Dll"),
            "Offset": esadecimale(prendi(r, "Offset"))}


def regione(r: dict) -> dict:
    return {"Processo": prendi(r, "Process"), "PID": intero(prendi(r, "PID")),
            "Inizio": esadecimale(prendi(r, "Start VPN", "Start")), "Fine": esadecimale(prendi(r, "End VPN", "End")),
            "Protezione": prendi(r, "Protection"), "Tag": prendi(r, "Tag"),
            "Memoria privata": intero(prendi(r, "PrivateMemory")), "Pagine impegnate": intero(prendi(r, "CommitCharge")),
            "Intestazione MZ": inizia_con_mz(r.get("Hexdump")), "File mappato": prendi(r, "Path")}


def comando_bash(r: dict) -> dict:
    return {"Comando": prendi(r, "Command"), "Ora del comando": data(prendi(r, "CommandTime")),
            "PID": intero(prendi(r, "PID")), "Processo": prendi(r, "Process")}


def dll(r: dict) -> dict:
    return {"Processo": prendi(r, "Process"), "PID": intero(prendi(r, "PID")), "Nome della DLL": prendi(r, "Name"),
            "Percorso": prendi(r, "Path"), "Base": esadecimale(prendi(r, "Base")),
            "Dimensione": intero(prendi(r, "Size")), "Ora di caricamento": data(prendi(r, "LoadTime")),
            "Contatore di caricamento": intero(prendi(r, "LoadCount"))}


def handle(r: dict) -> dict | None:
    """Un handle utile (File, Key, Mutant, Process con un nome); gli altri tipi sono rumore."""
    tipo, nome = prendi(r, "Type"), prendi(r, "Name")
    if tipo not in TIPI_HANDLE or not nome:
        return None
    return {"Processo": prendi(r, "Process"), "PID": intero(prendi(r, "PID")), "Tipo": tipo, "Nome": nome,
            "Handle": esadecimale(prendi(r, "HandleValue")), "Accesso": esadecimale(prendi(r, "GrantedAccess")),
            "Offset": esadecimale(prendi(r, "Offset"))}


def hive(r: dict) -> dict:
    return {"Percorso": prendi(r, "FileFullPath"), "Offset": esadecimale(prendi(r, "Offset"))}


def voci_avvio(righe: list[dict], nomi_hive: dict) -> list[dict]:
    """I valori delle chiavi Run/RunOnce (le righe di tipo chiave, senza valore, sono scartate; niente doppioni)."""
    viste, esito = set(), []
    for r in righe:
        nome, tipo = prendi(r, "Name"), prendi(r, "Type")
        if nome is None or tipo == "Key":
            continue
        offset = intero(prendi(r, "Hive Offset"))
        chiave = str(prendi(r, "Key") or "")
        percorso = nomi_hive.get(offset)
        if percorso and chiave.lower().startswith(percorso.lower()):
            chiave = chiave[len(percorso):].lstrip("\\")
        elif not percorso:
            percorso = None
        sig = (offset, chiave.lower(), nome)
        if sig in viste:
            continue
        viste.add(sig)
        esito.append({"Chiave": chiave, "Valore": nome, "Comando": prendi(r, "Data"), "Tipo": tipo,
                      "Ultima scrittura della chiave": data(prendi(r, "Last Write Time")), "Hive": percorso,
                      "Offset dell'hive": esadecimale(offset)})
    return esito


def userassist(r: dict) -> dict | None:
    nome = prendi(r, "Name")
    if nome is None:
        return None
    return {"Programma": nome, "Conteggio": intero(prendi(r, "Count")),
            "Conteggio in primo piano": intero(prendi(r, "Focus Count")),
            "Tempo in primo piano": prendi(r, "Time Focused"), "Ultima esecuzione": data(prendi(r, "Last Updated")),
            "Ultima scrittura della chiave": data(prendi(r, "Last Write Time")),
            "Hive": prendi(r, "Hive Name")}


def file_in_cache(r: dict) -> dict | None:
    nome = prendi(r, "Name")
    if nome is None:
        return None
    return {"Percorso": nome, "Nome del file": re.split(r"[\\/]", nome)[-1] or None,
            "Offset": esadecimale(prendi(r, "Offset"))}


def variabili_ambiente(righe: list[dict]) -> list[dict]:
    """Una riga per coppia nome/valore, con l'elenco dei processi che la hanno (l'ambiente è quasi uguale in tutti).

    Il valore di una variabile con nome da segreto (PASSWORD, TOKEN, KEY…) non si salva: resta solo il nome."""
    gruppi: dict[tuple, list] = {}
    for r in righe:
        nome = prendi(r, "Variable", "KEY")
        if not nome:
            continue
        valore = r.get("Value", r.get("VALUE"))
        valore = "" if valore is None else str(valore)
        omesso = bool(SEGRETO.search(nome)) and valore != ""
        chiave = (nome, "[omesso]" if omesso else valore[:2000], "sì" if omesso else None)
        proc = f"{prendi(r, 'Process', 'COMM') or '?'} ({intero(prendi(r, 'PID', 'Pid'))})"
        if proc not in gruppi.setdefault(chiave, []):
            gruppi[chiave].append(proc)
    return [{"Variabile": n, "Valore": v, "Valore omesso": o, "Numero di processi": len(p), "Processi": p[:MAX_ELENCO]}
            for (n, v, o), p in gruppi.items()]


def sid(r: dict) -> dict:
    return {"Processo": prendi(r, "Process"), "PID": intero(prendi(r, "PID")), "SID": prendi(r, "SID"),
            "Account": prendi(r, "Name")}


def sessione(r: dict) -> dict:
    return {"Sessione": intero(prendi(r, "Session ID")), "Tipo di sessione": prendi(r, "Session Type"),
            "Utente": prendi(r, "User Name"), "PID": intero(prendi(r, "Process ID")),
            "Processo": prendi(r, "Process"), "Creata": data(prendi(r, "Create Time"))}


def moduli_kernel(visibili: list[dict], altri: dict[str, list[dict]]) -> list[dict]:
    """Moduli della lista del kernel più quelli trovati solo da altri controlli (nascosti).

    `altri` associa il nome del controllo (hidden_modules, check_modules) alle sue righe."""
    per_indirizzo: dict = {}

    def aggiungi(r, fonte, nascosto):
        ind = intero(prendi(r, "Offset"))
        m = per_indirizzo.setdefault(ind, {
            "Modulo": prendi(r, "Module Name"), "Indirizzo": esadecimale(ind), "Dimensione": intero(prendi(r, "Code Size")),
            "Nascosto": "sì" if nascosto else "no", "Contaminazioni": prendi(r, "Taints"),
            "Argomenti di caricamento": prendi(r, "Load Arguments"), "Visto da": []})
        m["Visto da"].append(fonte)

    for r in visibili:
        aggiungi(r, "lsmod", False)
    for fonte, righe in altri.items():
        for r in righe:
            aggiungi(r, fonte, intero(prendi(r, "Offset")) not in per_indirizzo)
    return list(per_indirizzo.values())


def file_aperto(r: dict) -> dict | None:
    """Un file aperto da un processo Linux; socket e anon_inode no (i socket li dà sockstat)."""
    percorso, tipo = prendi(r, "Path"), prendi(r, "Type")
    if not percorso or tipo == "SOCK" or str(percorso).startswith(("socket:", "anon_inode:")):
        return None
    return {"Processo": prendi(r, "Process"), "PID": intero(prendi(r, "PID")), "Descrittore": intero(r.get("FD")),
            "Percorso": percorso, "Tipo": tipo, "Inode": intero(prendi(r, "Inode")), "Modo": prendi(r, "Mode"),
            "Dimensione": intero(prendi(r, "Size")), "Modificato": data(prendi(r, "Modified")),
            "Ultimo accesso": data(prendi(r, "Accessed"))}


def indizio_syscall(r: dict) -> dict | None:
    """Una voce della tabella delle chiamate di sistema il cui gestore non è una funzione sys_* del kernel."""
    simbolo = str(prendi(r, "Handler Symbol") or "UNKNOWN")
    if simbolo != "UNKNOWN" and re.search(r"sys_|syscall", simbolo):
        return None
    motivo = "gestore senza simbolo nel kernel (possibile hook)" if simbolo == "UNKNOWN" else "gestore che non è una funzione sys_*"
    return {"Controllo": "tabella delle chiamate di sistema", "Voce": f"{prendi(r, 'Table Name')} #{intero(r.get('Index'))}",
            "Indirizzo del gestore": esadecimale(prendi(r, "Handler Address")), "Simbolo": simbolo, "Modulo": None,
            "Motivo": motivo}


def indizio_tty(r: dict) -> dict | None:
    """Un gestore di tty fuori dal kernel o senza simbolo (keylogger o rootkit)."""
    modulo, simbolo = prendi(r, "Module"), prendi(r, "Symbol")
    if modulo == "__kernel__" and simbolo not in (None, "UNKNOWN"):
        return None
    return {"Controllo": "gestori dei tty", "Voce": prendi(r, "Name"),
            "Indirizzo del gestore": esadecimale(prendi(r, "Address")), "Simbolo": simbolo, "Modulo": modulo,
            "Motivo": "gestore del tty fuori dal kernel o senza simbolo"}


def banner_linux(percorso: Path, blocco: int = 64 << 20) -> str | None:
    """Il primo banner del kernel Linux ("Linux version …") trovato nel dump, letto in flusso (sola lettura)."""
    with percorso.open("rb") as f:
        prima = b""
        while True:
            dati = f.read(blocco)
            if not dati:
                return None
            buf = prima + dati
            i = buf.find(b"Linux version ")
            while i >= 0:
                m = re.match(rb"Linux version \d+\.\d+[^\x00\r\n]{0,300}", buf[i:])
                if m:
                    return m.group(0).decode("ascii", "replace")
                i = buf.find(b"Linux version ", i + 1)
            prima = buf[-512:]


def kernel_arm(banner: str | None) -> bool:
    return bool(banner) and bool(re.search(r"aarch64|arm64|armv[5-8]|arm-linux", banner, re.I)) \
        and not re.search(r"x86_64|amd64|i[3-6]86", banner, re.I)


# --------------------------------------------------------------------------- elaborazione

def salti(args) -> set[str]:
    """Le parti facoltative da saltare (--senza, ripetibile o con virgole; --senza-malfind è la forma storica)."""
    esito = {x.strip() for v in (args.senza or []) for x in v.split(",") if x.strip()}
    if args.senza_malfind:
        esito.add("malfind")
    return esito


def nome_facoltativo(testo: str) -> str:
    for x in testo.split(","):
        if x.strip() and x.strip() not in FACOLTATIVE:
            raise argparse.ArgumentTypeError(f"parte sconosciuta {x.strip()!r} (valide: {', '.join(FACOLTATIVE)})")
    return testo


class Dump:
    """Un dump in corso di elaborazione: esegue i plugin e registra gli hit, un errore per plugin fallito."""

    def __init__(self, caso, es, args, percorso: Path):
        self.caso, self.es, self.args, self.percorso = caso, es, args, percorso
        self.sid = caso.sorgente_da_file(percorso)
        self.log = Path(caso.cartella) / "log" / f"memoria-{percorso.name}.log"
        self.tipi = {}
        self.senza = salti(args)

    def plugin(self, nome: str, obbligatorio: bool = False, extra=()) -> list[dict] | None:
        try:
            return esegui_plugin(self.args, self.percorso, nome, self.log, extra)
        except ErroreVol as e:
            if obbligatorio:
                raise
            self.es.errore(f"plugin {nome} non riuscito", sorgente_id=self.sid, dove=" ".join((nome, *extra)),
                           eccezione=e)
            return None

    def plugin_alt(self, nomi: tuple[str, ...]) -> tuple[str, list[dict] | None]:
        """Il primo plugin che riesce tra più nomi (Volatility sposta i plugin tra versioni: linux.malware.*).

        L'errore si registra solo se falliscono tutti; restituisce anche il nome che ha funzionato."""
        ultimo = None
        for nome in nomi:
            try:
                return nome, esegui_plugin(self.args, self.percorso, nome, self.log)
            except ErroreVol as e:
                ultimo = e
        self.es.errore(f"plugin {' / '.join(nomi)} non riuscito", sorgente_id=self.sid, dove=nomi[0], eccezione=ultimo)
        return nomi[0], None

    def tipo(self, nome: str, campi, descrizione: str):
        if nome not in self.tipi:
            self.tipi[nome] = self.caso.definisci_tipo(nome, GRUPPO, campi, descrizione=descrizione, parser="memoria")
        return self.tipi[nome]

    def hit(self, nome_tipo, campi, descrizione, valori, plugin, offset=None, recuperato=None):
        dove = plugin + (f" offset {offset}" if offset else "")
        self.es.hit(self.tipo(nome_tipo, campi, descrizione), valori, self.sid, posizione="file",
                    valore_posizione=dove, recuperato=recuperato)

    # ---- sistemi
    def riconosci(self) -> tuple[str, list[dict] | None]:
        scelto = self.args.sistema
        if scelto in ("auto", "windows"):
            try:
                return "windows", esegui_plugin(self.args, self.percorso, "windows.info", self.log)
            except ErroreVol as e:
                if scelto == "windows":
                    raise
                self.es.avviso(f"non è un dump Windows leggibile ({e}): provo come Linux", sorgente_id=self.sid)
        return "linux", None

    def windows(self, info):
        self.hit("Memoria - Sistema", CAMPI_SISTEMA, "Sistema e ora al momento del dump (windows.info)",
                 valori_sistema(info), "windows.info")
        self._processi("windows.pslist", "windows.psscan", "windows.cmdline")
        rete = self.plugin("windows.netscan")
        if not rete:
            rete = self.plugin("windows.netstat") or []
        for r in rete:
            v = connessione(r)
            self.hit("Memoria - Connessioni di rete", CAMPI_RETE, "Connessioni e porte in ascolto in memoria",
                     v, "windows.netscan", v["Offset"])
        visti = set()
        for r in self.plugin("windows.svcscan") or []:
            v = servizio(r)
            chiave = tuple(v[k] for k in ("Nome del servizio", "Stato", "Avvio", "Tipo", "PID", "Binario", "DLL"))
            if chiave in visti:
                continue
            visti.add(chiave)
            self.hit("Memoria - Servizi", CAMPI_SERVIZI, "Servizi registrati in memoria (windows.svcscan)",
                     v, "windows.svcscan", v["Offset"])
        if "malfind" not in self.senza:
            self._malfind("windows.malfind")
        self._windows_metadati()

    def linux(self):
        self._processi("linux.pslist", "linux.psscan", "linux.psaux", obbligatorio=True)
        for r in self.plugin("linux.sockstat") or []:
            if str(prendi(r, "Family") or "").upper() not in ("AF_INET", "AF_INET6"):
                continue                     # socket UNIX, netlink…: non sono connessioni di rete
            v = connessione(r)
            v["Protocollo"] = prendi(r, "Proto") or v["Protocollo"]
            self.hit("Memoria - Connessioni di rete", CAMPI_RETE, "Connessioni e porte in ascolto in memoria",
                     v, "linux.sockstat", v["Offset"])
        for r in self.plugin("linux.bash") or []:
            v = comando_bash(r)
            if v["Comando"]:
                self.hit("Memoria - Comandi bash", CAMPI_BASH, "Cronologia di bash ancora in memoria (linux.bash)",
                         v, "linux.bash")
        if "malfind" not in self.senza:
            self._malfind("linux.malfind")
        self._linux_metadati()

    # ---- metadati: nomi e percorsi, mai contenuti
    def _per_riga(self, plugin, funzione, nome_tipo, campi, descrizione, offset=None, extra=()):
        n = 0
        for r in self.plugin(plugin, extra=extra) or []:
            v = funzione(r)
            if v is None:
                continue
            self.hit(nome_tipo, campi, descrizione, v, plugin, v.get(offset) if offset else None)
            n += 1
        return n

    def _windows_metadati(self):
        s = self.senza
        if "dll" not in s:
            self._per_riga("windows.dlllist", dll, "Memoria - DLL caricate", CAMPI_DLL,
                           "DLL caricate da ogni processo (windows.dlllist): percorso, base, ora di caricamento",
                           "Base")
        if self.args.handle:
            self._per_riga("windows.handles", handle, "Memoria - Handle", CAMPI_HANDLE,
                           "Handle di File, chiavi di registro, mutex e processi (windows.handles)", "Offset")
        if "registro" not in s:
            self._registro()
        if "filescan" not in s:
            self._per_riga("windows.filescan", file_in_cache, "Memoria - File in cache", CAMPI_FILE_CACHE,
                           "Oggetti file nella memoria del kernel (windows.filescan): solo nome e offset", "Offset")
        if "envars" not in s:
            self._ambiente("windows.envars")
        if "sid" not in s:
            self._per_riga("windows.getsids", sid, "Memoria - SID dei processi", CAMPI_SID,
                           "SID e account di ogni processo (windows.getsids)")
        if "sessioni" not in s:
            self._per_riga("windows.sessions", sessione, "Memoria - Sessioni", CAMPI_SESSIONI,
                           "Sessioni di accesso e processi (windows.sessions)")

    def _registro(self):
        nomi = {}
        for r in self.plugin("windows.registry.hivelist") or []:
            v = hive(r)
            nomi[intero(prendi(r, "Offset"))] = v["Percorso"]
            self.hit("Memoria - Hive del registro", CAMPI_HIVE, "Hive del registro caricati in memoria", v,
                     "windows.registry.hivelist", v["Offset"])
        if self.args.risultati:                       # un solo file con le righe di tutte le chiavi
            righe = self.plugin("windows.registry.printkey") or []
        else:
            righe = []
            for chiave in CHIAVI_AVVIO:
                righe += self.plugin("windows.registry.printkey", extra=("--key", chiave)) or []
        for v in voci_avvio(righe, nomi):
            self.hit("Memoria - Avvio automatico (registro)", CAMPI_AVVIO,
                     "Valori Run/RunOnce letti dal registro in memoria (windows.registry.printkey)", v,
                     "windows.registry.printkey", v["Offset dell'hive"])
        self._per_riga("windows.registry.userassist", userassist, "Memoria - UserAssist (registro)", CAMPI_USERASSIST,
                       "Programmi lanciati da Explorer secondo UserAssist in memoria (windows.registry.userassist)")

    def _ambiente(self, plugin):
        for v in variabili_ambiente(self.plugin(plugin) or []):
            self.hit("Memoria - Variabili d'ambiente", CAMPI_ENVARS,
                     "Variabili d'ambiente dei processi (valori dei segreti omessi)", v, plugin)

    def _linux_metadati(self):
        s = self.senza
        if "moduli" not in s:
            self._moduli()
        if "lsof" not in s:
            self._per_riga("linux.lsof", file_aperto, "Memoria - File aperti", CAMPI_LSOF,
                           "File aperti dai processi (linux.lsof), senza socket e anon_inode")
        if "envars" not in s:
            self._ambiente("linux.envars")
        if "rootkit" not in s:
            for nomi, funzione in ((("linux.check_syscall", "linux.malware.check_syscall"), indizio_syscall),
                                   (("linux.tty_check", "linux.malware.tty_check"), indizio_tty)):
                nome, righe = self.plugin_alt(nomi)
                for r in righe or []:
                    v = funzione(r)
                    if v:
                        self.hit("Memoria - Indizi rootkit", CAMPI_ROOTKIT,
                                 "Indizi di rootkit: gestori anomali di chiamate di sistema e tty", v, nome,
                                 v["Indirizzo del gestore"])

    def _moduli(self):
        visibili = self.plugin("linux.lsmod") or []
        altri = {}
        for etichetta, nomi in (("hidden_modules", ("linux.hidden_modules", "linux.malware.hidden_modules")),
                                ("check_modules", ("linux.check_modules", "linux.malware.check_modules"))):
            altri[etichetta] = self.plugin_alt(nomi)[1] or []
        for v in moduli_kernel(visibili, altri):
            self.hit("Memoria - Moduli del kernel", CAMPI_MODULI,
                     "Moduli del kernel caricati; Nascosto = assente dalla lista ma trovato da altri controlli",
                     v, "linux.lsmod", v["Indirizzo"])

    def _processi(self, p_lista, p_scansione, p_argomenti, obbligatorio=False):
        lista = self.plugin(p_lista, obbligatorio=obbligatorio)
        scansione = self.plugin(p_scansione) or []
        argomenti = self.plugin(p_argomenti) or []
        for p in processi(lista or [], scansione, argomenti):
            solo_scansione = p["Visto da"] == ["psscan"]
            self.hit("Memoria - Processi", CAMPI_PROCESSI, "Processi in memoria: lista del kernel e scansione",
                     p, p_lista if not solo_scansione else p_scansione,
                     p.get("Offset virtuale") or p.get("Offset fisico"), recuperato=True if solo_scansione else None)

    def _malfind(self, plugin):
        for r in self.plugin(plugin) or []:
            v = regione(r)
            self.hit("Memoria - Regioni malfind", CAMPI_MALFIND,
                     "Regioni private ed eseguibili segnalate da malfind (solo indirizzi, mai il contenuto)",
                     v, plugin, v["Inizio"])


def spiega_non_riconosciuto(percorso: Path) -> str:
    """Perché Volatility non riconosce un dump: legge il banner del kernel Linux, se c'è (sola lettura)."""
    try:
        banner = banner_linux(percorso)
    except OSError:
        return ""
    if kernel_arm(banner):
        return f"kernel Linux ARM non supportato da Volatility ({banner[:80]})"
    if banner:
        return f"kernel Linux senza profilo dei simboli (ISF) in --simboli ({banner[:80]})"
    return ""


def elabora(caso, es, file, args):
    if not args.simboli and not args.risultati:
        es.avviso("nessuna cartella di simboli (--simboli): Volatility userà solo quelli che ha già")
    for percorso in file:
        es.conta_ingresso()
        d = Dump(caso, es, args, percorso)
        if not caso.leggi("memoria"):
            caso.imposta("memoria", str(percorso.resolve()))
        if not args.risultati and args.sistema != "windows":
            with percorso.open("rb") as f:
                lime = f.read(4) == b"EMiL"               # LiME esiste solo per Linux: se il kernel è ARM è inutile provare
            if lime and kernel_arm(banner_linux(percorso)):
                es.errore("dump non riconosciuto: kernel Linux ARM non supportato da Volatility (formato LiME)",
                          sorgente_id=d.sid, dove=percorso.name)
                continue
        try:
            sistema, info = d.riconosci()
            if sistema == "windows":
                d.windows(info)
            else:
                d.linux()
            es.nota = f"dump {sistema}"
        except ErroreVol as e:                       # nemmeno l'identificazione: il dump resta senza hit
            motivo = "" if args.risultati else spiega_non_riconosciuto(percorso)
            es.errore("dump non riconosciuto da Volatility (simboli assenti o dump non valido)"
                      + (f": {motivo}" if motivo else ""), sorgente_id=d.sid, dove=percorso.name, eccezione=e)


def aggiungi_argomenti(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--simboli", action="append", default=[],
                    help="cartella dei simboli di Volatility (windows.zip, linux/*.json.xz); ripetibile")
    ap.add_argument("--sistema", choices=("auto", "windows", "linux"), default="auto")
    ap.add_argument("--rete", action="store_true",
                    help="permette a Volatility di scaricare i simboli Windows mancanti (default: offline)")
    ap.add_argument("--senza-malfind", action="store_true", help="salta malfind (come --senza malfind)")
    ap.add_argument("--senza", action="append", default=[], type=nome_facoltativo, metavar="PARTE[,PARTE]",
                    help="salta parti facoltative: " + ", ".join(FACOLTATIVE) + " (ripetibile)")
    ap.add_argument("--handle", action="store_true",
                    help="legge anche gli handle (File, Key, Mutant, Process): migliaia di righe per dump")
    ap.add_argument("--risultati", default=None,
                    help="cartella con gli output JSON di Volatility già prodotti (PLUGIN.json): non lo rilancia")


def crea_caso_se_manca(argv: list[str]) -> None:
    """Un dump di RAM può essere l'unica evidenza: in quel caso il caso si crea qui (senza immagine di disco)."""
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--caso")
    noti, _ = ap.parse_known_args(argv)
    if noti.caso and not (Path(noti.caso).expanduser() / casodb.NOME_DB).exists():
        casodb.apri(noti.caso, crea=True).chiudi()


if __name__ == "__main__":
    crea_caso_se_manca(sys.argv[1:])
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi_argomenti))
