# /// script
# requires-python = ">=3.11"
# dependencies = ["volatility3>=2.26"]
# ///
"""Parser dei dump di memoria RAM (Windows e Linux) con Volatility 3.

    uv run memoria.py --caso CASO --ingresso DUMP.mem --simboli CARTELLA_SIMBOLI [--sistema auto|windows|linux]
                      [--rete] [--senza-malfind] [--risultati CARTELLA_JSON]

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

Date: quelle di Volatility sono già UTC (ISO con +00:00). Posizioni: il dump intero, con il plugin e l'offset
nel testo della posizione (gli offset dei plugin di scansione sono fisici e coincidono con l'offset nel file
solo per i dump raw; per LiME, ELF e i dump di crash no).
Limiti: niente DLL, handle, registro, file in cache, dump di processi; niente Mac; i plugin non riusciti (per
esempio netscan su build recenti senza simboli) finiscono tra gli errori e non fermano gli altri.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                 # noqa: E402
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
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


def comando_vol(args, dump: Path, plugin: str) -> list[str]:
    """La riga di comando di Volatility per un plugin, con l'interprete di questo ambiente (dove uv ha messo volatility3)."""
    cmd = [sys.executable, "-c", CODICE_VOL, "-q", "-r", "json"]
    if not args.rete:
        cmd.append("--offline")
    for s in args.simboli:
        cmd += ["-s", str(Path(s).expanduser())]
    return cmd + ["-f", str(dump), plugin]


def esegui_plugin(args, dump: Path, plugin: str, log: Path | None = None) -> list[dict]:
    """Esegue un plugin (o legge il suo JSON da --risultati) e restituisce le righe appiattite."""
    if args.risultati:
        f = Path(args.risultati).expanduser() / f"{plugin}.json"
        if not f.is_file():
            raise ErroreVol(f"{f.name} assente nella cartella dei risultati")
        testo = f.read_text(encoding="utf-8", errors="replace")
    else:
        r = subprocess.run(comando_vol(args, dump, plugin), capture_output=True, text=True, errors="replace")
        if log is not None:
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("a", encoding="utf-8") as fh:
                fh.write(f"### {plugin} (uscita {r.returncode})\n{r.stderr}\n")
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


# --------------------------------------------------------------------------- elaborazione

class Dump:
    """Un dump in corso di elaborazione: esegue i plugin e registra gli hit, un errore per plugin fallito."""

    def __init__(self, caso, es, args, percorso: Path):
        self.caso, self.es, self.args, self.percorso = caso, es, args, percorso
        self.sid = caso.sorgente_da_file(percorso)
        self.log = Path(caso.cartella) / "log" / f"memoria-{percorso.name}.log"
        self.tipi = {}

    def plugin(self, nome: str, obbligatorio: bool = False) -> list[dict] | None:
        try:
            return esegui_plugin(self.args, self.percorso, nome, self.log)
        except ErroreVol as e:
            if obbligatorio:
                raise
            self.es.errore(f"plugin {nome} non riuscito", sorgente_id=self.sid, dove=nome, eccezione=e)
            return None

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
        if not self.args.senza_malfind:
            self._malfind("windows.malfind")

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
        if not self.args.senza_malfind:
            self._malfind("linux.malfind")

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


def elabora(caso, es, file, args):
    if not args.simboli and not args.risultati:
        es.avviso("nessuna cartella di simboli (--simboli): Volatility userà solo quelli che ha già")
    for percorso in file:
        es.conta_ingresso()
        d = Dump(caso, es, args, percorso)
        if not caso.leggi("memoria"):
            caso.imposta("memoria", str(percorso.resolve()))
        try:
            sistema, info = d.riconosci()
            if sistema == "windows":
                d.windows(info)
            else:
                d.linux()
            es.nota = f"dump {sistema}"
        except ErroreVol as e:                       # nemmeno l'identificazione: il dump resta senza hit
            es.errore("dump non riconosciuto da Volatility (simboli assenti o dump non valido)",
                      sorgente_id=d.sid, dove=percorso.name, eccezione=e)


def aggiungi_argomenti(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--simboli", action="append", default=[],
                    help="cartella dei simboli di Volatility (windows.zip, linux/*.json.xz); ripetibile")
    ap.add_argument("--sistema", choices=("auto", "windows", "linux"), default="auto")
    ap.add_argument("--rete", action="store_true",
                    help="permette a Volatility di scaricare i simboli Windows mancanti (default: offline)")
    ap.add_argument("--senza-malfind", action="store_true", help="salta malfind")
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
