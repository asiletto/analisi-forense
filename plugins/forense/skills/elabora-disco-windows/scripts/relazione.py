# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Genera una BOZZA di relazione in Markdown dal database del caso (modello di analisi-forense/references/report.md).

    uv run relazione.py --caso CASO --uscita relazione/relazione.md
    uv run relazione.py --caso CASO --uscita rel.md --domande domande.md --da 2024-03-05 --a 2024-03-06 --parola mimikatz
    uv run relazione.py --caso CASO --uscita rel.md --partizione P4 --sovrascrivi

La relazione è una bozza che l'analista completa e verifica: il database del caso è un indice, non la prova, e ogni
fatto che contiene va riverificato sull'evidenza (lo dice in testa). Il testo è prodotto da regole fisse a partire
dal database, senza modelli linguistici. Il database si apre SOLO in lettura (mai migrazioni né scritture: sui
casi senza file WAL usa `immutable=1`, quindi non crea nemmeno file accanto). Date in UTC.

Contenuto: avvisi sull'orologio in testa (fuso, cambi d'ora, fonti in ora locale); 1. reperti con hash, elaborazione
(versione del plugin, parser, esecuzioni fallite o con errori, parser senza ingresso); 2. orari; 3. schede fisse per
sistema (Windows, Linux, macOS, Android, dedotto dai tipi presenti) con la FONTE di ogni valore (tipo, partizione:percorso,
hit_id), file notevoli (cifrati, anti-forensi, carving, recuperati, noti cattivi di `hash-noti.py`) e le domande se date;
4. timeline essenziale (`--da`, `--a`, `--parola`, `--max-timeline`); 5. elenchi completi; 6. limiti generati; 7. uso
dell'IA da compilare.

Elenchi: fino a `--soglia` voci (30) la tabella è nel testo; oltre, conteggio, prima e ultima voce con l'ora e il
file completo in `elenchi/` accanto al Markdown (TSV, SHA-256 nella sezione 5). Le righe di ogni file sono ricontate
dopo la scrittura. Gli URL si riportano senza la parte dopo `?`, hash di password e chiavi di prodotto non si riportano.
Cronologie web, messaggi e comandi non si elencano (perimetro): si contano e si rimanda a `cerca.py`.

Opzioni: --caso, --uscita FILE.md (predefinito CASO/relazione/relazione.md; non sovrascrive senza --sovrascrivi),
--partizione SIGLA, --domande FILE (una domanda per riga, anche elenco puntato o numerato), --da/--a (UTC, --a esclusa),
--parola (tutte le parole, anche parziali), --max-timeline N (40), --soglia N (30), --max-allegato N (200000 righe).
Scrive anche FILE.md.sha256 e stampa lo SHA-256 del Markdown.
"""
import argparse
import hashlib
import json
import math
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import tempo       # noqa: E402

PLUGIN = Path(__file__).resolve().parents[3]
VERSIONE_SCRIPT = "1.0"
SEGNAPOSTO = "[DA COMPILARE]"
ESCLUSI = {"password", "password hint", "lm hash", "ntlm hash", "product key", "product id", "passphrase", "psk",
           "nome completo (gecos)", "full name", "manutentore"}      # segreti e dati personali non pertinenti: mai riportati
RUOLI_DATA = ("data_evento", "data_esecuzione", "data_creazione", "data_modifica", "data_accesso")

# ---------------------------------------------------------------------------- tipi e schede

TIPI_SISTEMA = {                       # tipi che identificano il sistema
    "Windows": ["Timezone Information", "User Accounts - Windows", "Prefetch Files - Windows 8/10/11", "Shim Cache", "UserAssist",
                "Profili utente (ProfileList)", "Amcache - Applicazioni", "BAM/DAM - Esecuzioni", "Windows Event Logs", "USB Devices"],
    "Linux": ["OS Information", "Gruppi locali Linux", "Journal di systemd", "Attività pacchetti", "Politica cron"],
    "macOS": ["Cronologia shell macOS"],
    "Android": ["Messaggi Android", "Registro chiamate Android", "Uso app Android", "Eventi uso app Android", "Contatti Android",
                "Dispositivi Bluetooth Android", "Impostazioni Android", "Allegati MMS Android", "Allegati Google Messages",
                "Messaggi WhatsApp", "Messaggi Telegram", "App di messaggistica Android"],
}
FS_SISTEMA = (("ntfs", "Windows"), ("ext", "Linux"), ("apfs", "macOS"), ("hfs", "macOS"))
TUTTI = {"Windows", "Linux", "macOS", "Android"}
TIMELINE_TIPI = [                      # tipi a basso volume e alto segnale per la timeline essenziale
    "Operating System Information", "OS Information", "User Accounts - Windows", "User Accounts", "USB Devices",
    "Encryption / Anti-forensics Tools", "Cestino",
    "Chrome Downloads", "Firefox Downloads", "Network Profiles", "Eventi - Cambio dell'ora di sistema",
    "Eventi - Avvio e arresto del sistema", "Eventi - Cancellazione dei registri eventi", "Eventi - Installazione di programmi",
    "Eventi - Desktop remoto (RDP)", "Eventi - PowerShell", "Eventi - Windows Defender", "Defender - Eventi del log",
    "Attività pacchetti", "Dispositivi Bluetooth Android"]
TIMELINE_MAX_HIT_TIPO = 200

# colonne: (etichetta, [nomi di campo alternativi, in ordine di preferenza])
C_ACCOUNT = [("Account", ["User Name", "Utente"]), ("SID", ["Security Identifier"]), ("RID / UID", ["Relative Identifier", "UID"]),
             ("Tipo", ["Type of User", "Tipo account"]), ("Servizio", ["Service Name"]),
             ("Home / profilo", ["Profile Path", "Home Directory", "Cartella del profilo (percorso reale)"]),
             ("Shell", ["Shell di login"]), ("Gruppi", ["User Group(s)", "Gruppi supplementari"]), ("Sudo", ["Privilegi sudo"]),
             ("Password", ["Stato password"]), ("Disabilitato", ["Account Disabled"]),
             ("N. accessi", ["Local Login Count"]), ("Ultimo accesso", ["Last Local Login Date/Time - UTC (yyyy-mm-dd)",
                                                                       "Ultimo caricamento Date/Time - UTC (yyyy-mm-dd)"]),
             ("Ultimo cambio password", ["Last Password Change Date/Time - UTC (yyyy-mm-dd)", "Ultimo cambio password - UTC (yyyy-mm-dd)"])]
C_RETE = [("Interfaccia / rete", ["Interfaccia", "Adapter Name", "Network Name (SSID)", "Profile Name"]),
          ("IP", ["Indirizzo IP", "IPv4 Address", "DHCP IPv4 Address"]), ("MAC", ["MAC Address", "Default Gateway MAC"]),
          ("Gateway", ["Gateway", "Default Gateway(s)", "DHCP Default Gateway(s)"]),
          ("DNS", ["Server DNS", "DNS Server(s)", "DHCP DNS Server(s)", "DNS"]), ("Categoria", ["Categoria", "Tipo di rete", "Authentication"]),
          ("Origine", ["Origine", "File di origine"]),
          ("Ultima connessione", ["Last Connected Date/Time - Local Time (yyyy-mm-dd)", "Ultima connessione - UTC (yyyy-mm-dd)",
                                  "Lease Obtained Date/Time - UTC (yyyy-mm-dd)", "Ultima scrittura della chiave Date/Time - UTC (yyyy-mm-dd)"])]
C_USB = [("Dispositivo", ["Friendly Name", "Dispositivo", "Nome", "Device Class ID"]), ("Seriale", ["Serial Number", "Indirizzo Bluetooth"]),
         ("Ruolo", ["Ruolo"]),
         ("Operazione", ["Operazione"]), ("Lettera", ["Last Assigned Drive Letter"]), ("Account", ["Associated User Accounts"]),
         ("Prima installazione", ["First Install Date/Time - UTC (yyyy-mm-dd)", "Install Date/Time - UTC (yyyy-mm-dd)",
                                  "Inizio sezione Date/Time - Local Time (yyyy-mm-dd)"]),
         ("Ultima connessione", ["Last Connected Date/Time - UTC (yyyy-mm-dd)", "Data ultima voce - UTC (yyyy-mm-dd)"]),
         ("Ultimo inserimento", ["Last Insertion Date/Time - UTC (yyyy-mm-dd)"]),
         ("Ultima rimozione", ["Last Removal Date/Time - UTC (yyyy-mm-dd)"])]
C_PROGRAMMI = [("Programma", ["Application Name", "Nome pacchetto"]), ("Versione", ["Version", "Versione"]),
               ("Editore", ["Company"]), ("Percorso", ["Potential Location"]), ("Origine", ["Origine", "Stato"]),
               ("Data", ["Key Last Updated Date/Time - UTC (yyyy-mm-dd)", "Ultimo aggiornamento - UTC (yyyy-mm-dd)", "Created Date"])]
C_PERSISTENZA = [("Nome", ["File Name", "Program Name", "Name", "Nome", "Service Name"]),
                 ("Comando", ["Command", "Comando", "Path", "Service Location", "Actions"]),
                 ("Tipo", ["Type", "Categoria", "Start Type"]), ("Utente", ["Run As", "User Name", "Utente (NTUSER.DAT)", "Utente"]),
                 ("Pianificazione", ["Pianificazione"]), ("Origine", ["Origine", "Chiave di origine", "Hive"]),
                 ("Data", ["Registry Key Modified Date/Time - UTC (yyyy-mm-dd)", "Last Modified Date/Time - UTC (yyyy-mm-dd)",
                           "Created Date/Time - Local Time (yyyy-mm-dd)"])]
C_CIFRATI = [("File", ["File Name", "Filename"]), ("Percorso", ["Percorso"]), ("Software", ["Software"]), ("Categoria", ["Categoria"]),
             ("Cifratura", ["Cifratura"]), ("Rilevato da", ["Rilevato da", "Metodo di rilevamento"]), ("Confidenza", ["Confidenza"]),
             ("Dimensione", ["File Size (Bytes)"]), ("SHA-256", ["SHA-256 Hash"]),
             ("Modificato", ["File Modified Date/Time - UTC (yyyy-mm-dd)", "Modified Date/Time - UTC (yyyy-mm-dd)"])]
C_CARVING = [("File", ["File Name"]), ("Dimensione", ["Size (Bytes)"]), ("SHA-256", ["SHA-256 Hash"])]
C_ACCESSI = [("Data", ["Data/ora - UTC (yyyy-mm-dd)"]), ("Tipo evento", ["Tipo evento"]), ("Account", ["User Name"]),
             ("Host remoto", ["Host remoto"]), ("IP", ["Indirizzo IP"]), ("Terminale", ["Terminale"]), ("Esito", ["Esito"])]
C_EVENTI = [("Data", ["Created Date/Time - UTC (yyyy-mm-dd)"]), ("ID evento", ["Event ID"]), ("Azione", ["Azione"]),
            ("Account", ["Utente"]), ("Origine", ["Indirizzo di origine", "Processo", "Registro cancellato"]),
            ("Dettaglio", ["Motivo", "Tipo", "Event Description Summary"])]
C_CESTINO = [("Percorso originale", ["Percorso originale"]), ("Dimensione", ["Dimensione (byte)"]), ("SID", ["SID"]),
             ("Cancellato il", ["Data di cancellazione - UTC (yyyy-mm-dd)"])]
C_DOWNLOAD = [("File", ["File Name"]), ("Origine (senza parametri)", ["Download Source"]), ("Salvato in", ["Saved To"]),
              ("Inizio", ["Start Time Date/Time - UTC (yyyy-mm-dd)"]), ("Stato", ["State"])]
C_GRUPPI = [("Gruppo", ["Nome gruppo"]), ("GID", ["GID"]), ("Tipo", ["Tipo gruppo"]), ("Membri", ["Membri"])]
C_PACCHETTI = None                       # tutti i campi

SCHEDE = [   # id, titolo, modo, tipi, colonne, colonna di ordinamento, sistemi
    dict(id="os", titolo="Sistema operativo e macchina", modo="kv", sistemi=TUTTI,
         tipi=["Operating System Information", "OS Information"]),
    dict(id="fuso", titolo="Fuso orario", modo="kv", sistemi={"Windows"}, tipi=["Timezone Information"]),
    dict(id="account", titolo="Account", modo="tab", sistemi=TUTTI, colonne=C_ACCOUNT, ordine="Ultimo cambio password",
         tipi=["User Accounts - Windows", "User Accounts", "Profili utente (ProfileList)"]),
    dict(id="gruppi", titolo="Gruppi locali", modo="tab", sistemi={"Linux"}, colonne=C_GRUPPI, ordine=None, tipi=["Gruppi locali Linux"]),
    dict(id="rete", titolo="Rete", modo="tab", sistemi=TUTTI, colonne=C_RETE, ordine="Ultima connessione",
         tipi=["Network Interfaces", "Network Interfaces (Registry)", "Network Profiles"]),
    dict(id="usb", titolo="Dispositivi collegati (USB, installazione, Bluetooth)", modo="tab", sistemi={"Windows", "Android"}, colonne=C_USB,
         ordine="Prima installazione", tipi=["USB Devices", "Installazione dispositivi (setupapi)", "Dispositivi Bluetooth Android"]),
    dict(id="programmi", titolo="Programmi installati", modo="tab", sistemi=TUTTI, colonne=C_PROGRAMMI, ordine="Data",
         tipi=["Installed Programs", "Installed Microsoft Programs"]),
    dict(id="persistenza", titolo="Persistenza e avvio", modo="tab", sistemi={"Windows", "Linux", "macOS"}, colonne=C_PERSISTENZA, ordine="Data",
         tipi=["AutoRun Items", "Startup Items", "Scheduled Tasks", "System Services"]),
    dict(id="pacchetti", titolo="Attività dei pacchetti", modo="tab", sistemi={"Linux"}, colonne=C_PACCHETTI, ordine=None,
         tipi=["Attività pacchetti"]),
    dict(id="accessi", titolo="Accessi", modo="accessi", sistemi={"Linux", "macOS"}, colonne=C_ACCESSI, ordine="Data",
         tipi=["Accessi al sistema"]),
    dict(id="eventi", titolo="Eventi di sistema significativi", modo="tab", sistemi={"Windows"}, colonne=C_EVENTI, ordine="Data",
         tipi=["Eventi - Cancellazione dei registri eventi", "Eventi - Desktop remoto (RDP)", "Eventi - Avvio e arresto del sistema",
               "Eventi - Installazione di programmi"]),
    dict(id="cestino", titolo="Cestino", modo="tab", sistemi={"Windows"}, colonne=C_CESTINO, ordine="Cancellato il", tipi=["Cestino"]),
    dict(id="browser", titolo="Browser", modo="browser", sistemi=TUTTI, colonne=C_DOWNLOAD, ordine="Inizio",
         tipi=["Chrome Downloads", "Firefox Downloads", "Edge Downloads"]),
    dict(id="attivita", titolo="Attività registrate (solo conteggi)", modo="conteggi", sistemi=TUTTI,
         tipi=["Prefetch Files - Windows 8/10/11", "Shim Cache", "UserAssist", "BAM/DAM - Esecuzioni", "Amcache - Applicazioni",
               "Windows Event Logs", "SRUM - Uso delle applicazioni", "Journal USN", "Bash History", "Cronologia shell",
               "Cronologia shell macOS", "Journal di systemd", "Messaggi Android", "Registro chiamate Android", "Contatti Android",
               "Uso app Android", "Eventi uso app Android", "Allegati MMS Android", "Allegati Google Messages",
               "Messaggi WhatsApp", "Chat WhatsApp", "Chiamate WhatsApp", "Allegati WhatsApp", "Messaggi Telegram",
               "Dialoghi Telegram", "App di messaggistica Android", "Contatori schermo Android"]),
]


def slug(testo: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", testo.lower().replace("à", "a").replace("è", "e")).strip("-") or "elenco"


def cella(v, largo: int = 140) -> str:
    t = "" if v is None else str(v).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    t = t.replace("|", "\\|")
    return t if len(t) <= largo else t[:largo - 1] + "…"


def piano(v) -> str:
    return "" if v is None else str(v).replace("\r", " ").replace("\n", " ").replace("\t", " ")


def data_breve(iso: str | None) -> str | None:
    """2019-03-14T02:02:31.112878Z -> 2019-03-14T02:02:31Z (le frazioni di secondo restano nel database)."""
    if iso and re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$", iso):
        return iso.split(".")[0].rstrip("Z") + "Z"
    return iso


def senza_parametri(url: str) -> str:
    return re.split(r"[?#]", url, maxsplit=1)[0]


def p_ora(testo: str | None):
    return tempo.da_iso(testo) if testo else None


# ---------------------------------------------------------------------------- accesso al database

def apri_db(cartella: str) -> sqlite3.Connection:
    """Apre caso.db solo in lettura, senza migrazioni e senza creare file: immutable=1 se non c'è un file WAL con dati."""
    db = Path(cartella).expanduser() / casodb.NOME_DB
    if not db.exists():
        raise casodb.ErroreCaso(f"nessun caso in {cartella}: manca {casodb.NOME_DB}")
    wal = db.with_name(db.name + "-wal")
    immutabile = not (wal.exists() and wal.stat().st_size > 0)
    try:
        con = sqlite3.connect(casodb.uri_sola_lettura(db, immutabile=immutabile), uri=True, timeout=60)
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError as e:
        raise casodb.ErroreCaso(f"caso.db non si apre in sola lettura ({e}): se c'è un file -wal, lavora su una copia del caso")
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only = ON")
    con.execute("PRAGMA cache_size = -200000")
    con.execute("PRAGMA temp_store = MEMORY")
    return con


class Relazione:
    def __init__(self, db: sqlite3.Connection, args, cartella_uscita: Path):
        self.db = db
        self.args = args
        self.soglia = args.soglia
        self.cartella_elenchi = cartella_uscita / "elenchi"
        self.allegati: list[dict] = []          # file degli elenchi completi (registro per la sezione 5)
        self.da_scrivere: dict[str, tuple[list[str], list[list]]] = {}
        self.contenuti: dict[str, bytes] = {}
        self.avvisi: list[str] = []
        self.limiti: list[str] = []
        self.partizione = args.partizione
        self.tabelle = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
        self.con_dup = "hit_duplicato" in self.tabelle
        self.tipi = {r["nome"]: r["tipo_id"] for r in db.execute("SELECT tipo_id, nome FROM tipo_artefatto")}
        self.nomi_tipo = {v: k for k, v in self.tipi.items()}
        self.n_hit_tipo = {r[0]: r[1] for r in db.execute("SELECT tipo_id, count(*) FROM hit GROUP BY tipo_id")}
        self.campi_cache: dict[int, list] = {}
        self.sigle = {r["sigla"]: r for r in db.execute("SELECT * FROM partizione")}
        if self.partizione and self.partizione not in self.sigle:
            raise casodb.ErroreCaso(f"--partizione {self.partizione}: non esiste (sigle: {', '.join(self.sigle) or 'nessuna'})")
        self.sistemi = self.rileva_sistemi()

    # ------------------------------------------------------------------ elenchi
    def n_hit(self, nome: str) -> int:
        return self.n_hit_tipo.get(self.tipi.get(nome, -1), 0)

    def elenco(self, nome: str, colonne: list[str], righe: list[list], col_ora: int | None = None,
               cosa: str = "", escluse: str = "") -> str:
        """Tabella nel testo fino alla soglia; oltre, conteggio + prima e ultima voce + file completo in elenchi/."""
        n = len(righe)
        if n == 0:
            return f"_Nessuna voce nel caso{(' (' + escluse + ')') if escluse else ''}._\n"
        escl = f"\n\nVoci escluse: {escluse}.\n" if escluse else "\n"
        if n <= self.soglia:
            testo = "| " + " | ".join(colonne) + " |\n|" + "|".join("---" for _ in colonne) + "|\n"
            for r in righe:
                testo += "| " + " | ".join(cella(c) for c in r) + " |\n"
            return testo + (escl if escluse else "")
        file = f"{slug(nome)}.tsv"
        k = 2
        while file in self.da_scrivere:
            file = f"{slug(nome)}-{k}.tsv"; k += 1
        self.da_scrivere[file] = (colonne, righe)
        self.allegati.append(dict(file=file, n=n, cosa=cosa or nome, escluse=escluse or "nessuna"))

        def sintesi(r):
            ora = r[col_ora] if col_ora is not None and r[col_ora] else None
            resto = " — ".join(f"{c}: {piano(v)[:80]}" for i, (c, v) in enumerate(zip(colonne, r))
                               if v not in (None, "") and c != "Fonte" and i != col_ora)
            return (f"ora {ora}; " if ora else "") + resto[:260]
        return (f"{n} voci; elenco completo in [`elenchi/{file}`](elenchi/{file}).\n\n"
                f"- Prima voce: {sintesi(righe[0])}\n- Ultima voce: {sintesi(righe[-1])}\n" + escl)

    def prepara_allegati(self) -> None:
        """Costruisce il contenuto di ogni file allegato e ne calcola SHA-256 e numero di righe (prima di scrivere la sezione 5)."""
        by_file = {a["file"]: a for a in self.allegati}
        self.contenuti = {}
        for file, (colonne, righe) in self.da_scrivere.items():
            dati = ("\t".join(colonne) + "\n" + "".join("\t".join(piano(c) for c in r) + "\n" for r in righe)).encode("utf-8")
            self.contenuti[file] = dati
            by_file[file]["sha256"] = hashlib.sha256(dati).hexdigest()
            by_file[file]["righe_file"] = dati.count(b"\n") - 1

    def scrivi_allegati(self, sovrascrivi: bool) -> None:
        if not self.contenuti:
            return
        esistenti = [f for f in self.contenuti if (self.cartella_elenchi / f).exists()]
        if esistenti and not sovrascrivi:
            raise casodb.ErroreCaso(f"esistono già in {self.cartella_elenchi}: {', '.join(esistenti[:5])} (usare --sovrascrivi)")
        self.cartella_elenchi.mkdir(parents=True, exist_ok=True)
        for file, dati in self.contenuti.items():
            percorso = self.cartella_elenchi / file
            percorso.write_bytes(dati)
            righe_file = percorso.read_bytes().count(b"\n") - 1
            voci = len(self.da_scrivere[file][1])
            if righe_file != voci or sha256_file(percorso) != hashlib.sha256(dati).hexdigest():
                raise casodb.ErroreCaso(f"{file}: {righe_file} righe scritte, {voci} attese")

    # ------------------------------------------------------------------ lettura degli hit
    def campi_tipo(self, tipo_id: int):
        if tipo_id not in self.campi_cache:
            self.campi_cache[tipo_id] = [tuple(r) for r in self.db.execute(
                "SELECT campo_id, nome, tipo_dato, coalesce(ruolo,''), ordine FROM campo WHERE tipo_id = ? ORDER BY ordine", (tipo_id,))]
        return self.campi_cache[tipo_id]

    def hit_tipo(self, tipo_id: int, colonne=None, sigla: str | None = None, limite: int | None = None, conta_esclusi: bool = True,
                 solo_carving: bool = False):
        """Hit del tipo con sorgente e ambiente. Restituisce (righe, n_secondari_esclusi); righe = dict con v (etichetta -> valore).
        colonne None = tutti i campi (esclusi quelli sensibili), con il nome del campo come etichetta."""
        campi = self.campi_tipo(tipo_id)
        mappa = {}          # campo_id -> (etichetta, priorità, ruolo)
        if colonne is None:
            for cid, nome, td, ruolo, ordine in campi:
                if nome.lower() not in ESCLUSI:
                    mappa[cid] = (nome, 0, ruolo)
        else:
            per_nome = {nome: (cid, ruolo) for cid, nome, td, ruolo, ordine in campi}
            for etichetta, alias in colonne:
                for prio, a in enumerate(alias):
                    if a in per_nome and a.lower() not in ESCLUSI:
                        mappa[per_nome[a][0]] = (etichetta, prio, per_nome[a][1])
        filtro, arg = "", [tipo_id]
        if self.con_dup:
            filtro += " AND NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id)"
        sigla = sigla or self.partizione
        if sigla:
            filtro += " AND coalesce(pa.sigla, pc.sigla) = ?"; arg.append(sigla)
        sql = ("SELECT h.hit_id, h.recuperato, h.meccanismo, s.percorso, s.copia_shadow, coalesce(pa.sigla, pc.sigla) AS sigla FROM hit h "
               "LEFT JOIN posizione po ON po.hit_id = h.hit_id AND po.ordine = 0 "
               "LEFT JOIN sorgente s ON s.sorgente_id = po.sorgente_id "
               "LEFT JOIN partizione pa ON pa.sorgente_id = s.padre_id "
               "LEFT JOIN copia_shadow cs ON cs.sorgente_id = s.padre_id "
               "LEFT JOIN partizione pc ON pc.partizione_id = cs.partizione_id "
               f"WHERE h.tipo_id = ?{filtro} ORDER BY h.hit_id" + (f" LIMIT {int(limite)}" if limite else ""))
        righe = {}
        for r in self.db.execute(sql, arg):
            amb = "carving" if r["meccanismo"] == "carving" else (f"vss{r['copia_shadow']}" if r["copia_shadow"] else
                                                                    ("cancellato" if r["recuperato"] else "vivo"))
            righe[r["hit_id"]] = dict(hit_id=r["hit_id"], tipo=self.nomi_tipo[tipo_id], percorso=r["percorso"], sigla=r["sigla"],
                                      ambiente=amb, v={}, prio={})
        if mappa and righe:
            ids = ",".join(str(i) for i in mappa)
            for f in self.db.execute(f"SELECT hit_id, campo_id, testo, intero, reale, data_utc FROM frammento WHERE campo_id IN ({ids})"):
                riga = righe.get(f["hit_id"])
                if riga is None:
                    continue
                etichetta, prio, ruolo = mappa[f["campo_id"]]
                if etichetta in riga["prio"] and riga["prio"][etichetta] <= prio:
                    continue
                v = f["data_utc"] if f["data_utc"] is not None else (f["testo"] if f["testo"] is not None else
                                                                     (f["intero"] if f["intero"] is not None else f["reale"]))
                if isinstance(v, str):
                    v = data_breve(v)
                    if ruolo == "url":
                        v = senza_parametri(v)
                riga["v"][etichetta] = v
                riga["prio"][etichetta] = prio
        esclusi = []             # partizione di ciascun hit secondario della deduplica escluso (None = ignota)
        if self.con_dup and conta_esclusi:
            esclusi = [x[0] for x in self.db.execute(
                "SELECT coalesce(pa.sigla, pc.sigla) FROM hit_duplicato d JOIN hit h ON h.hit_id = d.hit_id "
                "LEFT JOIN posizione po ON po.hit_id = h.hit_id AND po.ordine = 0 LEFT JOIN sorgente s ON s.sorgente_id = po.sorgente_id "
                "LEFT JOIN partizione pa ON pa.sorgente_id = s.padre_id LEFT JOIN copia_shadow cs ON cs.sorgente_id = s.padre_id "
                "LEFT JOIN partizione pc ON pc.partizione_id = cs.partizione_id "
                "WHERE d.tipo_id = ?" + (" AND h.meccanismo = 'carving'" if solo_carving else "")
                + (" AND coalesce(pa.sigla, pc.sigla) = ?" if sigla else ""), [tipo_id] + ([sigla] if sigla else []))]
        return list(righe.values()), esclusi

    @staticmethod
    def fonte(r: dict) -> str:
        loc = (f"{r['sigla']}:" if r["sigla"] else "") + (r["percorso"] or "—")
        amb = "" if r["ambiente"] == "vivo" else f" [{r['ambiente']}]"
        return f"{r['tipo']}; {loc}{amb}; hit {r['hit_id']}"

    # ------------------------------------------------------------------ sistemi
    def rileva_sistemi(self) -> list[str]:
        trovati: dict[str, set] = {}
        self.sigla_sistema: dict[str, str] = {}
        for sistema, tipi in TIPI_SISTEMA.items():
            nomi = [t for t in self.tipi if t in tipi or (sistema == "Windows" and t.startswith("Windows Event Logs"))]
            con_hit = [t for t in nomi if self.n_hit(t)]
            if not con_hit:
                continue
            trovati[sistema] = set()
            for t in con_hit:
                righe, _ = self.hit_tipo(self.tipi[t], colonne=[], limite=200, conta_esclusi=False)
                trovati[sistema].update(r["sigla"] for r in righe if r["sigla"])
        # macOS: anche chi ha il campo del nome host Bonjour (Operating System Information)
        if "macOS" not in trovati and any(self.n_hit(t) for t in ("Operating System Information",)):
            r = self.db.execute("SELECT 1 FROM campo c WHERE c.nome LIKE 'Nome host locale (Bonjour)%' LIMIT 1").fetchone()
            if r:
                trovati["macOS"] = set()
        for sistema, sigle in trovati.items():
            for s in sigle:
                self.sigla_sistema.setdefault(s, sistema)
        for sigla, p in self.sigle.items():          # partizioni senza firma: dal file system
            if sigla in self.sigla_sistema:
                continue
            fs = (p["file_system"] or "").lower()
            for chiave, sistema in FS_SISTEMA:
                if chiave in fs and sistema in trovati:
                    self.sigla_sistema[sigla] = sistema
        if self.partizione:                          # una sola partizione: solo il suo sistema
            s = self.sigla_sistema.get(self.partizione)
            return [s] if s else list(trovati)
        return list(trovati)

    def appartiene(self, riga: dict, sistema: str, tipo: str) -> bool:
        s = self.sigla_sistema.get(riga["sigla"]) if riga["sigla"] else None
        if s:
            return s == sistema
        if len(self.sistemi) == 1:
            return True
        return tipo in TIPI_SISTEMA.get(sistema, [])

    # ------------------------------------------------------------------ sezioni
    def intestazione(self) -> str:
        cartella = Path(self.args.caso).expanduser().resolve()
        nome = cartella.parent.name if cartella.name == "caso" else cartella.name
        ora = tempo.adesso()
        return (f"# Relazione forense — {nome}\n\n"
                f"**Stato: BOZZA generata automaticamente da `relazione.py` (versione {VERSIONE_SCRIPT}) il {data_breve(ora)}.** Orari in UTC.\n\n"
                "> **Bozza da completare e verificare da parte dell'analista.** Il testo è prodotto da regole fisse a partire dal "
                "database del caso, che è un indice e non la prova: **ogni fatto va verificato sull'evidenza** (comando e riga) prima di "
                "entrare nella relazione definitiva. I segnaposto " + SEGNAPOSTO + " vanno compilati o tolti; i valori sono riferiti a "
                "dispositivi e account, mai a persone.\n\n"
                "@@AVVISI@@\n")

    def sez_sintesi(self) -> str:
        n = self.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        n_tipi = sum(1 for v in self.n_hit_tipo.values() if v)
        sec = (self.db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0] if self.con_dup else None)
        ns = self.db.execute("SELECT count(*) FROM sorgente").fetchone()[0]
        t = ("## In sintesi\n\n"
             f"{SEGNAPOSTO} Tre-cinque frasi: che cosa è successo, a quale dispositivo, da quale account e indirizzo, quando.\n\n"
             f"Dati del database: {n} hit di {n_tipi} tipi di artefatto, {ns} sorgenti (file e contenitori); "
             f"sistemi dedotti dai tipi presenti: {', '.join(self.sistemi) if self.sistemi else 'nessuno (non determinato)'}"
             + (f"; {sec} hit sono secondari della deduplica e restano fuori dagli elenchi" if sec else "")
             + (f"; la relazione è ristretta alla partizione {self.partizione}" if self.partizione else "") + ".\n")
        return t

    def sez_reperti(self) -> str:
        db = self.db
        t = "## 1. Reperti e elaborazione\n\n### Reperti\n\n"
        caso = {r[0]: r[1] for r in db.execute("SELECT chiave, valore FROM caso")}
        radici = [dict(r) for r in db.execute(
            "SELECT sorgente_id, tipo, nome, dimensione, sha256, md5, sha1 FROM sorgente WHERE tipo IN ('immagine','archivio','esterno') "
            "AND padre_id IS NULL ORDER BY sorgente_id LIMIT 200")]
        righe = []
        for r in radici:
            h = r["sha256"] or (caso.get("immagine_sha256") if r["tipo"] == "immagine" else None)
            atteso = caso.get("immagine_md5_dichiarato") if r["tipo"] == "immagine" else None
            sha1 = caso.get("immagine_sha1_dichiarato") if r["tipo"] == "immagine" else None
            ded = " / ".join(x for x in (f"MD5 {atteso}" if atteso else "", f"SHA-1 {sha1}" if sha1 else "") if x) or "nessuno"
            righe.append([r["nome"], r["tipo"], r["dimensione"] if r["dimensione"] is not None else caso.get("immagine_dimensione"),
                          f"`{h}`" if h else "non registrato nel caso", ded, "non confrontato dal caso" if h or atteso else "non confrontabile"])
        if righe:
            t += self.elenco("reperti", ["Reperto", "Tipo", "Dimensione (byte)", "SHA-256", "Hash dichiarato nel formato (E01)", "Confronto"], righe,
                             cosa="Reperti") + "\n"
            if any("non registrato" in r[3] for r in righe):
                t += ("Lo SHA-256 del reperto non è nel caso: va calcolato sul file originale e registrato (regola 2 di analisi-forense) "
                      "prima di qualunque conclusione.\n\n")
                self.avvisi.append("Reperto: SHA-256 non registrato nel caso; l'integrità del reperto non è documentata dal database.")
            if any(r[4] != "nessuno" for r in righe):
                self.avvisi.append("Reperto: l'hash dichiarato nel formato dell'immagine (E01) non è stato confrontato con un ricalcolo: "
                                   "eseguire `ewfverify` o ricalcolare lo SHA-256 e registrare il confronto.")
        else:
            t += "Il caso non ha una sorgente radice (immagine, archivio) registrata: " + SEGNAPOSTO + " indicare e descrivere il reperto.\n\n"
        # partizioni
        parti = [dict(r) for r in db.execute(
            "SELECT p.sigla, p.settore_inizio, p.n_settori, p.byte_settore, p.descrizione, p.file_system, p.etichetta, p.seriale, p.enumerata, "
            "s.dimensione, s.sha256 FROM partizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id ORDER BY p.partizione_id")]
        if self.partizione:
            parti = [p for p in parti if p["sigla"] == self.partizione]
        if parti:
            t += "### Partizioni e volumi\n\n"
            righe = [[p["sigla"], p["settore_inizio"], p["n_settori"], p["n_settori"] * p["byte_settore"], p["file_system"] or "non riconosciuto",
                      p["etichetta"] or "", p["seriale"] or "", "sì" if p["enumerata"] else "no", p["sha256"] or "non calcolato"] for p in parti]
            t += self.elenco("partizioni", ["Sigla", "Settore iniziale", "Settori", "Byte", "File system", "Etichetta", "Seriale", "Enumerata",
                                            "SHA-256"], righe, cosa="Partizioni e volumi") + "\n"
        ns = db.execute("SELECT count(*) FROM copia_shadow").fetchone()[0]
        if ns:
            t += f"Copie shadow rilevate: {ns} (`v_copie_shadow`).\n\n"
        # elaborazione
        t += "### Elaborazione\n\n"
        e = db.execute("SELECT count(*) AS n, min(inizio_utc) AS a, max(coalesce(fine_utc, inizio_utc)) AS b FROM esecuzione").fetchone()
        try:
            versione = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")).get("version", "non determinata")
        except (OSError, ValueError):
            versione = "non determinata"
        n_sost = db.execute("SELECT count(*) FROM esecuzione WHERE stato = 'sostituita'").fetchone()[0]
        t += (f"- Database creato il {data_breve(caso.get('creato_utc')) or 'data non registrata'}; schema versione {caso.get('versione_schema', '?')}, "
              f"revisione {caso.get('schema_rev', '1')}.\n"
              f"- Elaborazione: {e['n']} esecuzioni registrate (di cui {n_sost} poi sostituite da un rilancio), dal {data_breve(e['a']) or '—'} al {data_breve(e['b']) or '—'}.\n"
              f"- Versione del plugin `forense` che ha generato questa relazione: {versione} (versione registrata di ogni parser: tabella seguente).\n")
        if caso.get("dedup_stato"):
            t += "- Deduplica eseguita (`deduplica.py`): gli hit secondari restano nel database ma non negli elenchi.\n"
        else:
            t += "- Deduplica non eseguita: gli stessi contenuti trovati in ambienti diversi (vivo, copie shadow, carving) possono comparire più volte.\n"
        t += "\n"
        righe = []
        for r in db.execute(
                "SELECT fase, parser, coalesce(versione,'') AS versione, group_concat(DISTINCT CASE WHEN ambito = '' THEN NULL ELSE ambito END) AS ambiti, "
                "count(*) AS n, group_concat(DISTINCT stato) AS stati, sum(n_ingressi) AS ing, sum(n_hit) AS h, sum(n_errori) AS err, "
                "sum(n_avvisi) AS av, round(sum(coalesce(durata_s,0)),1) AS dur FROM esecuzione WHERE stato <> 'sostituita' "
                "GROUP BY fase, parser, coalesce(versione,'') ORDER BY min(esecuzione_id)"):
            righe.append([r["fase"], r["parser"] or "", r["versione"], r["ambiti"] or "", r["n"], r["stati"], r["ing"], r["h"], r["err"], r["av"], r["dur"]])
        t += ("Esecuzioni per fase e parser (le esecuzioni poi rifatte, stato `sostituita`, sono escluse; tabella di provenienza, sempre completa):\n\n")
        t += ("| Fase | Parser | Versione | Ambiti | Esecuzioni | Stato | Ingressi | Hit | Errori | Avvisi | Durata (s) |\n|" + "|".join("---" for _ in range(11)) + "|\n")
        for r in righe:
            t += "| " + " | ".join(cella(c) for c in r) + " |\n"
        t += "\n"
        # esecuzioni fallite o con errori
        bad = [list(r) for r in db.execute(
            "SELECT esecuzione_id, fase, coalesce(parser,''), ambito, stato, n_errori, n_avvisi, coalesce(nota,''), inizio_utc FROM esecuzione "
            "WHERE stato <> 'sostituita' AND (stato <> 'riuscita' OR n_errori > 0) ORDER BY esecuzione_id")]
        n_err_tot = db.execute("SELECT count(*) FROM errore r JOIN esecuzione e ON e.esecuzione_id = r.esecuzione_id "
                               "WHERE e.stato <> 'sostituita' AND r.livello = 'errore'").fetchone()[0]
        n_av_tot = db.execute("SELECT count(*) FROM errore r JOIN esecuzione e ON e.esecuzione_id = r.esecuzione_id "
                              "WHERE e.stato <> 'sostituita' AND r.livello = 'avviso'").fetchone()[0]
        n_fall = sum(1 for b in bad if b[4] != "riuscita")
        t += (f"**Esecuzioni fallite, interrotte o con errori:** {len(bad)} (di cui {n_fall} non riuscite); "
              f"errori registrati: {n_err_tot}; avvisi registrati: {n_av_tot}.\n\n")
        t += self.elenco("esecuzioni-con-errori", ["N.", "Fase", "Parser", "Ambito", "Stato", "Errori", "Avvisi", "Nota", "Inizio (UTC)"],
                         [[b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], data_breve(b[8])] for b in bad], col_ora=8,
                         cosa="Esecuzioni fallite o con errori") + "\n"
        if bad:
            self.avvisi.append(f"Elaborazione: {len(bad)} esecuzioni fallite o con errori ({n_err_tot} errori registrati): le fonti coinvolte "
                               "possono essere incomplete (sezione 1, sezione 6).")
        gr = [list(r) for r in db.execute(
            "SELECT coalesce(e.parser, e.fase), r.livello, r.messaggio, count(*), min(coalesce(r.dove,'')) FROM errore r "
            "JOIN esecuzione e ON e.esecuzione_id = r.esecuzione_id WHERE e.stato <> 'sostituita' "
            "GROUP BY coalesce(e.parser, e.fase), r.livello, r.messaggio ORDER BY r.livello = 'avviso', 1, 3")]
        if gr:
            t += "Errori e avvisi raggruppati per parser e messaggio:\n\n"
            t += self.elenco("errori-per-messaggio", ["Parser", "Livello", "Messaggio", "Conteggio", "Primo punto"], gr,
                             cosa="Errori e avvisi per parser e messaggio") + "\n"
        # parser senza ingresso
        zero = [list(r) for r in db.execute(
            "SELECT parser, versione, ambito FROM esecuzione WHERE fase = 'parser' AND stato = 'riuscita' AND n_ingressi = 0 "
            "ORDER BY parser, ambito")]
        t += f"**Parser terminati senza alcun ingresso** (file o record letti = 0): {len(zero)}.\n\n"
        t += self.elenco("parser-senza-ingresso", ["Parser", "Versione", "Ambito"], zero, cosa="Parser senza ingresso") + "\n"
        if zero:
            self.limiti.append(f"{len(zero)} esecuzioni di parser sono terminate senza trovare alcun file da leggere (elenco nella sezione 1): "
                               "il risultato vuoto non prova l'assenza dell'artefatto (può mancare l'estrazione del file o la partizione giusta).")
        return t

    def sez_orari(self) -> str:
        db = self.db
        t = "## 2. Orari\n\n"
        caso = {r[0]: r[1] for r in db.execute("SELECT chiave, valore FROM caso WHERE chiave IN ('fuso','fuso_windows')")}
        info = []
        for nome in ("Timezone Information",):
            if self.n_hit(nome):
                righe, _ = self.hit_tipo(self.tipi[nome], colonne=None)
                for r in righe:
                    info.append(r)
        fuso_noto = bool(caso) or bool(info)
        t += "### Fuso orario della macchina\n\n"
        if caso:
            t += f"- Fuso impostato nel caso: `{caso.get('fuso') or caso.get('fuso_windows')}` (chiave `{'fuso' if caso.get('fuso') else 'fuso_windows'}`), usato per convertire le fonti in ora locale.\n"
        for r in info:
            v = r["v"]
            dst = v.get("Ora legale in vigore all'ultimo arresto", 'non indicato')
            std = v.get("Display") or v.get("Standard Timezone Name") or "?"
            t += (f"- Registro: {std}; scostamento {v.get('Current Timezone Offset (Minutes)', '?')} minuti; "
                  f"chiave `{v.get('Nome chiave del fuso (TimeZoneKeyName)', '?')}`; fuso usato per le conversioni: "
                  f"{v.get('Fuso usato per le conversioni', 'non indicato')}; ora legale in vigore all'ultimo arresto: "
                  f"{dst}. Fonte: {self.fonte(r)}.\n")
        if not fuso_noto:
            t += ("- **Fuso non determinato**: il caso non registra un fuso e non ci sono hit di tipo Timezone Information. Le date di fonti in "
                  "ora locale non hanno valore UTC o sono state lette come UTC.\n")
            self.avvisi.append("Fuso della macchina non determinato dal caso: le fonti in ora locale vanno convertite a mano dopo aver verificato "
                               "il fuso (`etc/timezone`, `etc/localtime`, `TimeZoneInformation`).")
        elif info:
            self.avvisi.append("Fuso configurato (registro): " + "; ".join(
                f"{(r['v'].get('Display') or r['v'].get('Standard Timezone Name') or '?')}, scostamento "
                f"{r['v'].get('Current Timezone Offset (Minutes)', '?')} min" for r in info)
                + ". Verificare con una fonte esterna (evento 4616, ora di un fatto presente in due fonti).")
        elif caso:
            self.avvisi.append(f"Fuso impostato per il caso: {caso.get('fuso') or caso.get('fuso_windows')}; non è stato verificato sull'evidenza.")
        t += "\n### Fonti in ora locale\n\n"
        righe = []
        for r in db.execute("SELECT c.campo_id, c.nome, c.tipo_id FROM campo c WHERE c.tipo_dato = 'data' AND (c.nome LIKE '%Local Time%' "
                            "OR c.nome LIKE '%ora locale%')"):
            n = db.execute("SELECT count(*) FROM frammento WHERE campo_id = ?", (r["campo_id"],)).fetchone()[0]
            if n:
                conv = db.execute("SELECT count(*) FROM frammento WHERE campo_id = ? AND data_us IS NOT NULL", (r["campo_id"],)).fetchone()[0]
                righe.append([self.nomi_tipo[r["tipo_id"]], r["nome"], n, conv, n - conv])
        if self.sistemi and "Linux" in self.sistemi:
            self.avvisi.append("Linux: i log di testo classici (`auth.log`, `syslog`, `dpkg.log`) e il Cestino sono in ora locale; "
                               "il journal e `wtmp` sono in UTC (references/linux.md, sezione 4).")
        if righe:
            t += ("Campi data che la fonte registra in ora locale (valori nel database; `convertiti` = con valore UTC calcolato dal fuso del caso):\n\n")
            t += self.elenco("fonti-ora-locale", ["Tipo", "Campo", "Valori", "Convertiti in UTC", "Senza valore UTC"], righe,
                             cosa="Campi in ora locale") + "\n"
            if sum(r[4] for r in righe):
                tipi_nc = sorted({r[0] for r in righe if r[4]})
                self.avvisi.append(f"{sum(r[4] for r in righe)} date in ora locale non hanno valore UTC (tipi: {', '.join(tipi_nc)}): "
                                   "il parser non le ha convertite (fonte senza fuso, p.es. EXIF); non compaiono nella timeline.")
            else:
                self.avvisi.append(f"{len(righe)} campi data provengono da fonti in ora locale e sono stati convertiti con il fuso del caso "
                                   "(elenco nella sezione 2): la conversione vale quanto il fuso.")
        else:
            t += "Nessun campo del caso è dichiarato in ora locale.\n\n"
        # cambi d'ora
        t += "### Cambi dell'ora di sistema\n\n"
        nome = "Eventi - Cambio dell'ora di sistema"
        if self.n_hit(nome):
            righe, esclusi = self.hit_tipo(self.tipi[nome], colonne=[("Quando", ["Created Date/Time - UTC (yyyy-mm-dd)"]),
                                                                    ("Prima", ["Ora precedente"]), ("Dopo", ["Nuova ora"]),
                                                                    ("Account", ["Utente"]), ("Processo", ["Processo"])])
            righe.sort(key=lambda r: r["v"].get("Quando") or "")
            out, grandi, massimo = [], 0, 0.0
            for r in righe:
                v = r["v"]
                a, b = p_ora(v.get("Prima")), p_ora(v.get("Dopo"))
                delta = (b.us - a.us) / 1e6 if a and b and a.us is not None and b.us is not None else None
                if delta is not None and abs(delta) > 60:
                    grandi += 1
                    massimo = max(massimo, abs(delta))
                out.append([v.get("Quando"), v.get("Prima"), v.get("Dopo"), "" if delta is None else f"{delta:+.1f}", v.get("Account"),
                            v.get("Processo"), self.fonte(r)])
            t += (f"Eventi di cambio dell'ora registrati: {len(out)}; con scarto superiore a 60 secondi: {grandi}"
                  + (f" (massimo {massimo:.0f} s)" if grandi else "") + ".\n\n")
            t += self.elenco("cambi-ora-di-sistema", ["Registrato il", "Ora precedente", "Nuova ora", "Scarto (s)", "Account", "Processo", "Fonte"],
                             out, col_ora=0, cosa="Cambi dell'ora di sistema",
                             escluse=f"{len(esclusi)} hit secondari della deduplica" if esclusi else "") + "\n"
            if grandi:
                self.avvisi.append(f"Cambi dell'ora di sistema: {len(out)} eventi, {grandi} con scarto > 60 s (massimo {massimo:.0f} s). "
                                   "Un orologio spostato sposta tutti i confronti tra fonti: sezione 2.")
            elif out:
                self.avvisi.append(f"Cambi dell'ora di sistema: {len(out)} eventi, tutti entro 60 s di scarto (sezione 2).")
        else:
            if "Windows" in self.sistemi:
                t += ("Nessun hit di cambio dell'ora (evento 4616) nel caso: il parser degli eventi non risulta eseguito o il registro è vuoto. "
                      "Non si può escludere uno spostamento dell'orologio.\n\n")
            else:
                t += ("Gli eventi di cambio dell'ora sono quelli del registro di Windows (4616): non si applicano ai sistemi dedotti "
                      f"({', '.join(self.sistemi) or 'nessuno'}). Lo spostamento dell'orologio, qui, si cerca nei log (journal, `syslog`) e va dichiarato "
                      "come non verificato se non lo si è cercato.\n\n")
        t += ("Verifica dell'orologio: " + SEGNAPOSTO + " confronto con una fonte esterna o con un fatto presente in due fonti, e conversioni applicate.\n")
        return t

    # ---------------------------------------------------------------- schede
    def sez_schede(self) -> str:
        t = "## 3. Risposte e schede fisse\n\n"
        t += self.sez_domande()
        if not self.sistemi:
            t += ("### Schede\n\nNessun sistema operativo dedotto dai tipi presenti: le schede fisse non si possono generare. "
                  "Il conteggio dei tipi è nella sezione 5.\n\n")
        for sistema in self.sistemi:
            sig = [s for s, x in self.sigla_sistema.items() if x == sistema]
            t += f"### Scheda fissa — {sistema}" + (f" (partizioni {', '.join(sorted(sig))})" if sig else "") + "\n\n"
            for sc in SCHEDE:
                if sistema not in sc["sistemi"]:
                    continue
                t += f"#### {sc['titolo']}\n\n" + self.scheda(sc, sistema)
        t += self.sez_notevoli()
        return t

    def sez_domande(self) -> str:
        if not self.args.domande:
            return ""
        d = Path(self.args.domande).expanduser()
        righe = [piano(r).strip() for r in d.read_text(encoding="utf-8", errors="replace").splitlines()]
        dom = []
        for r in righe:
            if not r or r.startswith("#"):
                continue
            r = re.sub(r"^\s*(?:\d+[.)]|[-*+])\s+", "", r)
            if r.startswith("|"):                       # riga di tabella: prende la prima cella non numerica
                celle = [c.strip() for c in r.strip("|").split("|")]
                if all(re.fullmatch(r":?-+:?", c) for c in celle if c):
                    continue
                celle = [c for c in celle if c and not c.isdigit()]
                r = celle[0] if celle else ""
            if r:
                dom.append(r)
        t = f"### Risposte alle domande ({len(dom)} domande da `{d.name}`)\n\n"
        t += "| N. | Domanda | Risposta | Fonte |\n|---|---|---|---|\n"
        for i, q in enumerate(dom, 1):
            t += f"| {i} | {cella(q, 400)} | {SEGNAPOSTO} | {SEGNAPOSTO} |\n"
        t += ("\nLa risposta contiene il dato nella forma chiesta e nella versione più specifica; la fonte è un comando o un file con la riga, "
              "riverificata sull'evidenza.\n\n")
        return t

    def scheda(self, sc: dict, sistema: str) -> str:
        modo = sc["modo"]
        presenti = [n for n in sc["tipi"] if n in self.tipi]
        if modo == "conteggi":
            return self.scheda_conteggi(sc, sistema, presenti)
        con_hit = [n for n in presenti if self.n_hit(n)]
        if modo == "browser":
            return self.scheda_browser(sc, sistema, con_hit)
        if not con_hit:
            return (f"Nessun hit dei tipi: {', '.join(sc['tipi'])}. Se il parser non è stato eseguito o è fallito (sezione 1), "
                    "il dato non è stato cercato: non va scritto «assente».\n\n")
        t = ""
        altri = []                       # tipi con hit solo di altri sistemi o altre partizioni
        if modo == "kv":
            for n in con_hit:
                righe, esclusi = self.hit_tipo(self.tipi[n], colonne=None)
                mie = [r for r in righe if self.appartiene(r, sistema, n)]
                if len(righe) - len(mie):
                    altri.append(f"{n}: {len(righe) - len(mie)}")
                for r in mie:
                    t += f"{n} — hit {r['hit_id']}:\n\n| Campo | Valore | Fonte |\n|---|---|---|\n"
                    for _, nome, _, _, _ in self.campi_tipo(self.tipi[n]):
                        if nome in r["v"]:
                            t += f"| {cella(nome)} | {cella(r['v'][nome], 200)} | {cella(self.fonte(r), 200)} |\n"
                    t += "\n"
            return t + self.nota_altri(sistema, altri, bool(t))
        for n in con_hit:
            righe, esclusi = self.hit_tipo(self.tipi[n], colonne=sc.get("colonne"))
            tot = len(righe)
            righe = [r for r in righe if self.appartiene(r, sistema, n)]
            if tot - len(righe):
                altri.append(f"{n}: {tot - len(righe)}")
            if not righe:
                continue
            escl = []
            n_sec = sum(1 for x in esclusi if self.appartiene({"sigla": x}, sistema, n))
            if n_sec:
                escl.append(f"{n_sec} hit secondari della deduplica (stesso contenuto già presente come hit principale)")
            if tot - len(righe):
                escl.append(f"{tot - len(righe)} hit di altra partizione o altro sistema")
            escl_txt = "; ".join(escl)
            t += f"**{n}** — {len(righe)} voci.\n\n"
            if modo == "accessi":
                t += self.scheda_accessi(n, righe, sc, escl_txt)
            else:
                t += self.tabella_hit(sistema + "-" + sc["id"] + "-" + n, righe, sc, escl_txt, titolo=f"{sistema}, {sc['titolo']}: {n}")
        return t + self.nota_altri(sistema, altri, bool(t))

    @staticmethod
    def nota_altri(sistema: str, altri: list[str], c_e_testo: bool) -> str:
        t = ""
        if not c_e_testo:
            t += f"Nessun hit attribuibile al sistema {sistema} (i tipi cercati hanno hit solo di altri sistemi o altre partizioni).\n\n"
        if altri:
            t += f"Hit non inclusi perché di altro sistema o altra partizione ({'; '.join(altri)}).\n\n"
        return t

    def tabella_hit(self, nome: str, righe: list[dict], sc: dict, escluse: str, titolo: str | None = None) -> str:
        colonne = sc.get("colonne")
        if colonne is None:                              # tutti i campi, nell'ordine del tipo
            etichette = []
            for r in righe:
                for k in r["v"]:
                    if k not in etichette:
                        etichette.append(k)
        else:
            etichette = [c[0] for c in colonne]
        ordine = sc.get("ordine")
        etichette = [e for e in etichette if any(r["v"].get(e) not in (None, "") for r in righe)]
        if ordine in etichette:
            righe = sorted(righe, key=lambda r: (r["v"].get(ordine) is None, str(r["v"].get(ordine) or ""), r["hit_id"]))
        col_ora = etichette.index(ordine) if ordine in etichette else None
        body = [[r["v"].get(e) for e in etichette] + [self.fonte(r)] for r in righe]
        return self.elenco(nome, etichette + ["Fonte"], body, col_ora=col_ora, cosa=titolo or nome, escluse=escluse) + "\n"

    def scheda_browser(self, sc: dict, sistema: str, scaricamenti: list[str]) -> str:
        """Browser: conteggi per tipo (cronologie, cookie, ricerche non si elencano: perimetro) ed elenco dei download."""
        righe = []
        for r in self.db.execute("SELECT tipo_id, nome FROM tipo_artefatto WHERE gruppo = 'Web Related' ORDER BY nome"):
            n = self.n_hit_tipo.get(r["tipo_id"], 0)
            if not n:
                continue
            if len(self.sistemi) > 1 or self.partizione:
                sel, _ = self.hit_tipo(r["tipo_id"], colonne=[], conta_esclusi=False)
                n = sum(1 for x in sel if self.appartiene(x, sistema, r["nome"]))
                if not n:
                    continue
            a, b = self.intervallo_tipo(r["tipo_id"])
            righe.append([r["nome"], n, a or "", b or ""])
        if not righe:
            return ("Nessun hit di browser (tipi del gruppo Web Related) per questo sistema: se i parser non sono stati eseguiti o sono falliti "
                    "(sezione 1) non va scritto «nessuna navigazione».\n\n")
        t = ("Conteggi per tipo (cronologie, cookie, ricerche e moduli compilati non sono elencati: dati personali non pertinenti per default; "
             "si consultano con `cerca.py` quando servono ai quesiti):\n\n")
        t += self.elenco(f"{sistema}-browser-conteggi", ["Tipo", "Hit", "Prima data (UTC)", "Ultima data (UTC)"], righe, col_ora=2,
                         cosa=f"Browser: conteggi per tipo ({sistema})") + "\n"
        for n in scaricamenti:
            sel, esclusi = self.hit_tipo(self.tipi[n], colonne=sc.get("colonne"))
            tot = len(sel)
            sel = [r for r in sel if self.appartiene(r, sistema, n)]
            escl = []
            n_sec = sum(1 for x in esclusi if self.appartiene({"sigla": x}, sistema, n))
            if n_sec:
                escl.append(f"{n_sec} hit secondari della deduplica")
            if tot - len(sel):
                escl.append(f"{tot - len(sel)} hit di altra partizione o altro sistema")
            t += f"**{n}** — {len(sel)} voci (URL senza parametri).\n\n"
            t += self.tabella_hit(f"{sistema}-browser-{n}", sel, sc, "; ".join(escl), titolo=f"{sistema}, browser: {n}")
        return t

    def scheda_accessi(self, n: str, righe: list[dict], sc: dict, escl: str) -> str:
        """Accessi: riepilogo per esito e tipo, tutti gli accessi riusciti, tentativi falliti per indirizzo."""
        from collections import Counter, defaultdict
        t = ""
        conta = Counter((r["v"].get("Esito") or "(non indicato)", r["v"].get("Tipo evento") or "(non indicato)") for r in righe)
        t += "Riepilogo per esito e tipo di evento:\n\n"
        t += self.elenco("accessi-riepilogo", ["Esito", "Tipo evento", "Voci"], [[a, b, c] for (a, b), c in sorted(conta.items())],
                         cosa="Accessi: riepilogo per esito e tipo", escluse=escl) + "\n"
        riusciti = sorted((r for r in righe if (r["v"].get("Esito") or "") == "riuscito"),
                          key=lambda r: (r["v"].get("Data") is None, str(r["v"].get("Data") or ""), r["hit_id"]))
        t += f"Accessi con esito riuscito: {len(riusciti)}. Nell'elenco, nessuna voce omessa.\n\n"
        etich = ["Data", "Tipo evento", "Account", "Host remoto", "IP", "Terminale"]
        t += self.elenco("accessi-riusciti", etich + ["Fonte"],
                         [[r["v"].get(e) for e in etich] + [self.fonte(r)] for r in riusciti], col_ora=0,
                         cosa="Accessi con esito riuscito", escluse=escl) + "\n"
        altri = [r for r in righe if (r["v"].get("Esito") or "") not in ("riuscito", "fallito")]
        falliti = [r for r in righe if (r["v"].get("Esito") or "") == "fallito"]
        if altri:
            t += (f"Voci con esito non indicato (p.es. ultimo accesso da `lastlog`): {len(altri)}; nel riepilogo, non negli elenchi degli accessi "
                  "riusciti o falliti.\n\n")
        if not falliti:
            return t + "Nessun accesso non riuscito registrato (verificare che `btmp` o i log di autenticazione siano stati letti: sezione 1).\n\n"
        per = defaultdict(lambda: [0, None, None, set()])
        for r in falliti:
            k = r["v"].get("IP") or r["v"].get("Host remoto") or "(origine non indicata)"
            e = per[k]
            e[0] += 1
            d = r["v"].get("Data")
            if d:
                e[1] = d if e[1] is None or d < e[1] else e[1]
                e[2] = d if e[2] is None or d > e[2] else e[2]
            if r["v"].get("Account"):
                e[3].add(r["v"]["Account"])
        t += f"Accessi non riusciti: {len(falliti)}, da {len(per)} origini distinte. Per origine (ordinate per numero):\n\n"
        out = [[k, v[0], v[1], v[2], len(v[3])] for k, v in sorted(per.items(), key=lambda kv: (-kv[1][0], kv[0]))]
        t += self.elenco("accessi-falliti-per-origine", ["Origine", "Tentativi", "Primo (UTC)", "Ultimo (UTC)", "Account distinti"], out,
                         col_ora=2, cosa="Accessi non riusciti per origine", escluse=escl) + "\n"
        account = defaultdict(int)
        for r in falliti:
            account[r["v"].get("Account") or "(non indicato)"] += 1
        out = [[k, v] for k, v in sorted(account.items(), key=lambda kv: (-kv[1], kv[0]))]
        t += "Accessi non riusciti per account provato:\n\n"
        t += self.elenco("accessi-falliti-per-account", ["Account provato", "Tentativi"], out, cosa="Accessi non riusciti per account",
                         escluse=escl) + "\n"
        return t

    def intervallo_tipo(self, tipo_id: int):
        ids = [c[0] for c in self.campi_tipo(tipo_id) if c[2] == "data" and c[3] != "data_scadenza"]
        pref = [c[0] for c in self.campi_tipo(tipo_id) if c[2] == "data" and c[3] in RUOLI_DATA[:2]]
        ids = pref or ids
        if not ids or self.n_hit_tipo.get(tipo_id, 0) > 400000:
            return None, None
        r = self.db.execute(f"SELECT min(data_utc), max(data_utc) FROM frammento WHERE campo_id IN ({','.join(map(str, ids))}) "
                            "AND data_us IS NOT NULL").fetchone()
        a, b = data_breve(r[0]), data_breve(r[1])
        if a and a < "1995":
            a += " (anomala: verificare)"
        if b and b > "2100":
            b += " (anomala: verificare)"
        return a, b

    def scheda_conteggi(self, sc: dict, sistema: str, presenti: list[str]) -> str:
        righe = []
        for n in presenti:
            if not self.n_hit(n):
                continue
            n_sist = self.n_hit(n)
            if len(self.sistemi) > 1 or self.partizione:
                sel, _ = self.hit_tipo(self.tipi[n], colonne=[])
                n_sist = sum(1 for r in sel if self.appartiene(r, sistema, n))
                if not n_sist:
                    continue
            a, b = self.intervallo_tipo(self.tipi[n])
            righe.append([n, n_sist, a or "", b or ""])
        if not righe:
            return "Nessun hit di questi tipi (sezione 1: verificare che i parser siano stati eseguiti).\n\n"
        return (self.elenco(f"{sistema}-attivita", ["Tipo", "Hit", "Prima data (UTC)", "Ultima data (UTC)"], righe, col_ora=2,
                            cosa=f"Conteggi delle attività ({sistema})") + "\nIl contenuto non è elencato (perimetro e volume): "
                "`cerca.py --caso CASO sql ...` o `timeline.py` per le singole righe.\n\n")

    # ------------------------------------------------------------ file notevoli
    def sez_notevoli(self) -> str:
        db = self.db
        t = "### File noti e notevoli\n\n"
        # cifrati e anti-forensi
        for nome, titolo in (("Encrypted Files", "File cifrati o contenitori cifrati"), ("Encryption / Anti-forensics Tools", "Strumenti di cifratura e anti-forensi")):
            t += f"**{titolo}** (tipo «{nome}»): "
            if nome in self.tipi and self.n_hit(nome):
                righe, esclusi = self.hit_tipo(self.tipi[nome], colonne=C_CIFRATI)
                righe.sort(key=lambda r: (r["v"].get("Modificato") is None, str(r["v"].get("Modificato") or ""), r["hit_id"]))
                t += f"{len(righe)} voci.\n\n"
                etich = [c[0] for c in C_CIFRATI if any(r["v"].get(c[0]) not in (None, "") for r in righe)]
                t += self.elenco(slug(nome), etich + ["Fonte"], [[r["v"].get(e) for e in etich] + [self.fonte(r)] for r in righe],
                                 col_ora=etich.index("Modificato") if "Modificato" in etich else None, cosa=titolo,
                                 escluse=f"{len(esclusi)} hit secondari della deduplica" if esclusi else "") + "\n"
            else:
                t += "nessun hit (parser `cifrati` non eseguito o nessun riscontro: sezione 1).\n\n"
        # carving
        t += "**Contenuti da carving** (meccanismo `carving`: ricostruiti dallo spazio non allocato, non da una voce di file system):\n\n"
        carv = [list(r) for r in db.execute("SELECT t.nome, count(*) FROM hit h JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id "
                                            "WHERE h.meccanismo = 'carving' GROUP BY h.tipo_id ORDER BY t.nome")]
        t += self.elenco("carving-per-tipo", ["Tipo", "Hit da carving"], carv, cosa="Hit da carving per tipo") + "\n"
        for nome, n in carv:
            righe, esclusi = self.hit_tipo(self.tipi[nome], colonne=C_CARVING, solo_carving=True)
            righe = [r for r in righe if r["ambiente"] == "carving"]
            if not righe:
                continue
            t += f"Elenco «{nome}» ({len(righe)} voci):\n\n"
            etich = [c[0] for c in C_CARVING if any(r["v"].get(c[0]) not in (None, "") for r in righe)]
            t += self.elenco("carving-" + slug(nome), etich + ["Fonte"], [[r["v"].get(e) for e in etich] + [self.fonte(r)] for r in righe],
                             cosa=f"Elenco carving: {nome}", escluse=f"{len(esclusi)} hit da carving secondari della deduplica" if esclusi else "") + "\n"
        # recuperati
        t += ("**Hit recuperati** (`recuperato = 1`: da file cancellati, copie shadow, spazio non allocato). Conteggio per tipo; "
              "il contenuto recuperato va riverificato prima di attribuirgli un valore probatorio:\n\n")
        rec = [list(r) for r in db.execute(
            "SELECT t.nome, count(*), sum(h.meccanismo = 'carving'), sum(h.meccanismo <> 'carving') FROM hit h "
            "JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id WHERE h.recuperato = 1 GROUP BY h.tipo_id ORDER BY t.nome")]
        t += self.elenco("recuperati-per-tipo", ["Tipo", "Hit recuperati", "di cui da carving", "di cui altri"], rec,
                         cosa="Hit recuperati per tipo") + "\n"
        # noti
        t += "**Hash noti** (`hash-noti.py`):\n\n"
        cattivi = [list(r) for r in db.execute(
            "SELECT e.etichetta, s.percorso, s.sha256, s.md5, e.nota, s.sorgente_id FROM etichetta e JOIN sorgente s ON s.sorgente_id = e.sorgente_id "
            "WHERE e.etichetta LIKE 'noto cattivo:%' ORDER BY e.etichetta, s.percorso")]
        buoni = db.execute("SELECT count(*) FROM etichetta WHERE etichetta LIKE 'noto: %'").fetchone()[0]
        t += (f"- File marcati «noto cattivo»: {len(cattivi)}.\n- File marcati «noto» (software conosciuto, da scartare): {buoni}.\n\n")
        if not cattivi and not buoni:
            t += ("Nessuna etichetta di hash noti: il confronto non è stato eseguito (richiede gli hash dei file e una base fornita dall'utente), "
                  "oppure non ci sono riscontri. Non è una dichiarazione di assenza.\n\n")
            self.limiti.append("Confronto con basi di hash noti non eseguito o senza riscontri: nessuna etichetta `noto` / `noto cattivo` nel caso.")
        t += self.elenco("noti-cattivi", ["Etichetta", "Percorso", "SHA-256", "MD5", "Nota", "Sorgente"],
                         [[a, b, c, d, e, f"sorgente {g}"] for a, b, c, d, e, g in cattivi], cosa="File noti cattivi") + "\n"
        return t

    # ---------------------------------------------------------------- timeline
    def sez_timeline(self) -> str:
        a = self.args
        db = self.db
        da, fine = (tempo.da_iso(a.da) if a.da else None), (tempo.da_iso(a.a) if a.a else None)
        for nome, v, x in (("--da", a.da, da), ("--a", a.a, fine)):
            if v and x is None:
                raise casodb.ErroreCaso(f"{nome}: data non riconosciuta {v!r} (AAAA-MM-GG o AAAA-MM-GGTHH:MM[:SS], UTC)")
        parole = [p for p in re.split(r"\s+", a.parola or "") if p]
        t = "## 4. Sequenza (UTC)\n\n"
        dove, arg = ["f.data_us IS NOT NULL", "coalesce(c.ruolo, '') <> 'data_scadenza'"], []
        da_finestra = bool(da or fine or parole)
        if da:
            dove.append("f.data_us >= ?"); arg.append(da.us)
        if fine:
            dove.append("f.data_us < ?"); arg.append(fine.us)
        for p in parole:
            esc = p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            dove.append("(t.nome LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM frammento fp WHERE fp.hit_id = h.hit_id AND fp.testo LIKE ? ESCAPE '\\') "
                        "OR EXISTS (SELECT 1 FROM posizione pp JOIN sorgente sp ON sp.sorgente_id = pp.sorgente_id "
                        "WHERE pp.hit_id = h.hit_id AND sp.percorso LIKE ? ESCAPE '\\'))")
            arg += [f"%{esc}%"] * 3
        if self.con_dup:
            dove.append("NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id)")
        if self.partizione:
            dove.append("h.hit_id IN (SELECT po.hit_id FROM posizione po JOIN sorgente s ON s.sorgente_id = po.sorgente_id "
                        "LEFT JOIN partizione pa ON pa.sorgente_id = s.padre_id LEFT JOIN copia_shadow cs ON cs.sorgente_id = s.padre_id "
                        "LEFT JOIN partizione pc ON pc.partizione_id = cs.partizione_id "
                        "WHERE po.ordine = 0 AND coalesce(pa.sigla, pc.sigla) = ?)")
            arg.append(self.partizione)
        if da_finestra:
            descr = ("finestra " + (f"dal {da.iso}" if da else "dall'inizio") + (f" al {fine.iso} (esclusa)" if fine else " senza limite finale")
                     + (f", parole: {' '.join(parole)}" if parole else "") + ", tutti i tipi di artefatto")
        else:
            curati = [n for n in TIMELINE_TIPI if n in self.tipi and 0 < self.n_hit(n) <= TIMELINE_MAX_HIT_TIPO]
            if not curati:
                return t + ("Nessun evento essenziale selezionabile (nessun tipo a basso volume e alto segnale con hit). Indicare una finestra con "
                            "`--da`/`--a` e/o `--parola`.\n")
            dove.append(f"h.tipo_id IN ({','.join(str(self.tipi[n]) for n in curati)})")
            descr = (f"selezione essenziale: eventi datati dei tipi a basso volume (al più {TIMELINE_MAX_HIT_TIPO} hit per tipo): "
                     + "; ".join(curati))
        base = ("FROM frammento f JOIN campo c ON c.campo_id = f.campo_id JOIN hit h ON h.hit_id = f.hit_id "
                "JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id WHERE " + " AND ".join(dove))
        n_tot = db.execute(f"SELECT count(*) FROM (SELECT 1 {base} LIMIT 1000001)", arg).fetchone()[0]
        t += f"Criterio: {descr}. Eventi corrispondenti: " + (f"più di 1000000" if n_tot > 1000000 else str(n_tot)) + ".\n\n"
        if n_tot == 0:
            return t + "Nessun evento nel criterio indicato.\n"
        sel = ("SELECT f.data_utc, f.data_us, t.nome AS artefatto, c.nome AS evento, h.hit_id, h.recuperato, h.meccanismo, f.data_locale "
               f"{base} ORDER BY f.data_us, h.hit_id")

        def riga(r):
            rie = db.execute("SELECT group_concat(c2.nome || '=' || coalesce(f2.testo, f2.intero, f2.reale), ' | ') FROM frammento f2 "
                             "JOIN campo c2 ON c2.campo_id = f2.campo_id WHERE f2.hit_id = ? AND c2.tipo_dato <> 'data' AND c2.ordine <= 5 "
                             f"AND lower(c2.nome) NOT IN ({','.join('?' * len(ESCLUSI))})",
                             (r["hit_id"], *sorted(ESCLUSI))).fetchone()[0]
            src = db.execute("SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id WHERE p.hit_id = ? "
                             "ORDER BY p.ordine LIMIT 1", (r["hit_id"],)).fetchone()
            amb = "carving" if r["meccanismo"] == "carving" else ("recuperato" if r["recuperato"] else "")
            return [data_breve(r["data_utc"]) + (" (ora locale convertita)" if r["data_locale"] else ""), r["evento"],
                    senza_param_riepilogo(rie or ""), f"{r['artefatto']}; {src[0] if src else '—'}" + (f" [{amb}]" if amb else "") + f"; hit {r['hit_id']}"]
        col = ["Ora (UTC)", "Evento", "Riepilogo", "Fonte"]
        massimo = a.max_timeline
        if n_tot <= massimo:
            vis = [riga(r) for r in db.execute(sel + f" LIMIT {int(massimo)}", arg)]
            t += self.elenco("timeline", col, vis, col_ora=0, cosa="Timeline essenziale") + "\n"
        else:
            primi = (massimo + 1) // 2
            ultimi = massimo - primi
            testa = [riga(r) for r in db.execute(sel + f" LIMIT {primi}", arg)]
            coda = []
            if ultimi:
                coda = [riga(r) for r in db.execute(sel.replace("ORDER BY f.data_us, h.hit_id", "ORDER BY f.data_us DESC, h.hit_id DESC")
                                                    + f" LIMIT {ultimi}", arg)][::-1]
            t += (f"Mostrati i primi {len(testa)} e gli ultimi {len(coda)} eventi in ordine di data, su {n_tot} "
                  f"({n_tot - len(testa) - len(coda)} omessi dal testo: sono nell'elenco completo).\n\n")
            t += "| " + " | ".join(col) + " |\n|" + "|".join("---" for _ in col) + "|\n"
            for r in testa:
                t += "| " + " | ".join(cella(c, 160) for c in r) + " |\n"
            if coda:
                t += "| … | … | … | … |\n"
            for r in coda:
                t += "| " + " | ".join(cella(c, 160) for c in r) + " |\n"
            t += "\n"
            tetto = a.max_allegato
            tutti = [riga(r) for r in db.execute(sel + f" LIMIT {tetto}", arg)]
            file = "timeline.tsv"
            self.da_scrivere[file] = (col, tutti)
            sfx = "" if len(tutti) == n_tot else f" TRONCATO ai primi {tetto} eventi (su {n_tot}: restringere con --da/--a/--parola)"
            self.allegati.append(dict(file=file, n=len(tutti), cosa="Timeline essenziale: tutti gli eventi del criterio" + sfx, escluse="nessuna"))
            t += f"Elenco completo del criterio ({len(tutti)} eventi): [`elenchi/{file}`](elenchi/{file}).{sfx}\n\n"
            if sfx:
                self.limiti.append(f"La timeline allegata è troncata a {tetto} eventi su {n_tot}.")
        t += ("Gli eventi con «(ora locale convertita)» derivano da fonti senza fuso convertite con il fuso del caso (sezione 2). "
              "La finestra va scelta dall'analista in base ai fatti: " + SEGNAPOSTO + "\n")
        return t

    # ---------------------------------------------------------------- elenchi, limiti, IA
    def tabella_tipi(self) -> str:
        t = ("Conteggio per tipo di artefatto (hit con valore; `secondari` = hit duplicati della deduplica, esclusi dagli elenchi delle schede):\n\n")
        sec = {}
        if self.con_dup:
            sec = {r[0]: r[1] for r in self.db.execute("SELECT tipo_id, count(*) FROM hit_duplicato GROUP BY tipo_id")}
        righe = []
        for r in self.db.execute("SELECT tipo_id, gruppo, nome FROM tipo_artefatto ORDER BY gruppo, nome"):
            n = self.n_hit_tipo.get(r["tipo_id"], 0)
            if n:
                righe.append([r["gruppo"], r["nome"], n, sec.get(r["tipo_id"], 0)])
        if self.partizione:
            t += f"(Conteggi su tutto il database, non solo sulla partizione {self.partizione}.)\n\n"
        return t + self.elenco("tipi-di-artefatto", ["Gruppo", "Tipo", "Hit", "di cui secondari"], righe, cosa="Conteggio degli hit per tipo") + "\n"

    def sez_elenchi(self, tabella: str) -> str:
        t = "## 5. Elenchi completi\n\n" + tabella
        t += "Elenchi allegati a questa relazione (cartella `elenchi/` accanto al Markdown):\n\n"
        if not self.allegati:
            t += "Nessun elenco ha superato la soglia: tutti gli elenchi sono per intero nel testo.\n\n"
        else:
            t += "| File | Voci | Contenuto | Voci escluse (motivo) | SHA-256 |\n|---|---|---|---|---|\n"
            for a in self.allegati:
                t += (f"| [`{a['file']}`](elenchi/{a['file']}) | {a['n']} | {cella(a['cosa'])} | {cella(a['escluse'], 200)} | "
                      f"`{a.get('sha256', '')}` |\n")
            t += (f"\nSoglia: elenchi interi nel testo fino a {self.soglia} voci. Le righe di ogni file sono ricontate dopo la scrittura "
                  "(uguali al numero di voci); un file allegato porta l'intestazione e una voce per riga, tabulazioni come separatore.\n\n")
        t += ("Ogni voce esclusa dagli elenchi è nominata con il motivo accanto all'elenco. Le voci non elencate (cronologie web, messaggi, comandi) "
              "sono solo contate: motivo, perimetro e volume. " + SEGNAPOSTO + " Nel testo definitivo non devono restare «tra cui», «ecc.», «alcuni».\n")
        return t

    def sez_limiti(self) -> str:
        db = self.db
        t = "## 6. Limiti\n\n"
        voci = list(self.limiti)
        voci.append("Il database del caso è un indice: i valori di questa bozza non sono stati riverificati sull'evidenza (condizione per "
                    "ogni fatto della relazione definitiva).")
        non_enum = [r[0] for r in db.execute("SELECT sigla FROM partizione WHERE enumerata = 0 ORDER BY partizione_id")]
        if self.partizione:
            non_enum = [s for s in non_enum if s == self.partizione]
        if non_enum:
            voci.append(f"Partizioni non enumerate (file system non elencato, nessun artefatto estratto): {', '.join(non_enum)}.")
        n_vss = db.execute("SELECT count(*) FROM copia_shadow").fetchone()[0]
        if n_vss and not db.execute("SELECT 1 FROM sorgente WHERE copia_shadow IS NOT NULL LIMIT 1").fetchone():
            voci.append(f"{n_vss} copie shadow rilevate ma non elaborate (nessuna voce nel database).")
        if self.sistemi and not any(self.n_hit(n) for n in ("Windows Event Logs", "Journal di systemd", "Accessi al sistema")) and \
                ("Windows" in self.sistemi or "Linux" in self.sistemi):
            voci.append("Nessun hit di registri eventi, journal o accessi: i registri non risultano letti.")
        vuoti = [r["nome"] for r in db.execute("SELECT t.nome FROM tipo_artefatto t WHERE NOT EXISTS (SELECT 1 FROM hit h WHERE h.tipo_id = t.tipo_id) ORDER BY t.nome")]
        voci.append("Cose non supportate o non esaminate dal database, da dichiarare con il nome nella relazione: contenuto dei file (si legge solo in "
                    "flusso), memoria RAM e catture di rete (altre skill), crittografia non rotta (BitLocker, LUKS: serve la chiave), artefatti di "
                    "applicazioni senza parser nel plugin.")
        if "Windows" in self.sistemi:
            voci.append("Windows: i dati di hive con modifiche solo nei `.LOG1/.LOG2` e il `$LogFile` vanno controllati sull'evidenza (references/windows.md).")
        t += "\n".join(f"- {v}" for v in voci) + "\n\n"
        t += (f"Tipi di artefatto definiti dai parser ma senza alcun hit: {len(vuoti)}. Un tipo vuoto non prova l'assenza: il parser può non aver trovato la "
              "fonte o essere fallito (sezione 1).\n\n")
        t += self.elenco("tipi-senza-hit", ["Tipo senza hit"], [[v] for v in vuoti], cosa="Tipi definiti senza alcun hit") + "\n"
        t += "Altri limiti, cose rifiutate dalla postazione, tempi: " + SEGNAPOSTO + "\n"
        return t

    def sez_ia(self) -> str:
        return ("## 7. Uso dell'IA\n\n"
                "- Questa bozza è stata prodotta da `relazione.py` con regole fisse, senza un modello linguistico, dai dati del database del caso.\n"
                "- Modello e attività svolte (analisi, stesura, controlli): " + SEGNAPOSTO + "\n"
                "- Verifica umana (avvenuta o no, da chi, quando): " + SEGNAPOSTO + "\n")

    def genera(self) -> str:
        sintesi = self.sez_sintesi()
        reperti = self.sez_reperti()
        orari = self.sez_orari()
        schede = self.sez_schede()
        timeline = self.sez_timeline()
        tabella = self.tabella_tipi()
        limiti = self.sez_limiti()
        ia = self.sez_ia()
        self.prepara_allegati()
        elenchi = self.sez_elenchi(tabella)
        avvisi = ("> **AVVISI** (orologio e integrità dei reperti; da verificare prima di ogni orario):\n"
                  + ("\n".join(f"> - {a}" for a in self.avvisi) if self.avvisi else "> - Nessun avviso rilevato dal database: " + SEGNAPOSTO)
                  + "\n")
        return self.intestazione().replace("@@AVVISI@@", avvisi) + "\n" + "\n".join([sintesi, reperti, orari, schede, timeline, elenchi, limiti, ia])


def senza_param_riepilogo(testo: str) -> str:
    """Toglie la parte dopo '?' dagli URL nel riepilogo di un evento."""
    return re.sub(r"(https?://[^\s|?#]+)[?#][^\s|]*", r"\1", testo)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for blocco in iter(lambda: f.read(1 << 20), b""):
            h.update(blocco)
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--uscita", help="file Markdown di destinazione (predefinito CASO/relazione/relazione.md)")
    ap.add_argument("--sovrascrivi", action="store_true", help="sovrascrive il Markdown e gli elenchi esistenti")
    ap.add_argument("--partizione", help="sigla: restringe a questa partizione (e alle sue copie shadow)")
    ap.add_argument("--domande", help="file con le domande (una per riga)")
    ap.add_argument("--da", help="inizio della finestra della timeline, UTC, compreso")
    ap.add_argument("--a", help="fine della finestra, UTC, esclusa")
    ap.add_argument("--parola", help="filtra la timeline: tutte le parole (in tipo, valori, percorso)")
    ap.add_argument("--max-timeline", type=int, default=40, help="eventi mostrati nel testo (predefinito 40)")
    ap.add_argument("--soglia", type=int, default=30, help="voci oltre le quali l'elenco va in un file (predefinito 30)")
    ap.add_argument("--max-allegato", type=int, default=200000, help="righe massime dell'allegato della timeline (predefinito 200000)")
    args = ap.parse_args(argv)
    if args.soglia < 1 or args.max_timeline < 1 or args.max_allegato < 1:
        raise casodb.ErroreCaso("--soglia, --max-timeline e --max-allegato devono essere almeno 1")
    if args.domande and not Path(args.domande).expanduser().is_file():
        raise casodb.ErroreCaso(f"--domande: file non trovato: {args.domande}")
    uscita = Path(args.uscita).expanduser() if args.uscita else Path(args.caso).expanduser() / "relazione" / "relazione.md"
    sha_file = uscita.with_name(uscita.name + ".sha256")
    if (uscita.exists() or sha_file.exists()) and not args.sovrascrivi:
        raise casodb.ErroreCaso(f"{uscita} esiste già: usare --sovrascrivi per sostituirlo")
    db = apri_db(args.caso)
    try:
        rel = Relazione(db, args, uscita.parent)
        testo = rel.genera()
    finally:
        db.close()
    uscita.parent.mkdir(parents=True, exist_ok=True)
    rel.scrivi_allegati(args.sovrascrivi)
    uscita.write_text(testo, encoding="utf-8")
    h = sha256_file(uscita)
    sha_file.write_text(f"{h}  {uscita.name}\n", encoding="utf-8")
    print(f"relazione: {uscita}")
    print(f"elenchi allegati: {len(rel.allegati)}" + (f" in {rel.cartella_elenchi}" if rel.allegati else ""))
    print(f"SHA-256 {uscita.name}: {h}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
    except BrokenPipeError:      # pragma: no cover
        sys.exit(0)
