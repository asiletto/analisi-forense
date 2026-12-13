"""casodb — accesso al database del caso (CASO/caso.db).

È l'unica porta d'ingresso al database: gli script non scrivono SQL sulle tabelle
del caso, usano questa libreria. Solo libreria standard.

Uso tipico in un parser (vedi CONTRATTO-PARSER.md per le regole complete):

    import casodb
    from casodb import Campo

    caso = casodb.apri(cartella_caso)
    tipo = caso.definisci_tipo(
        "Prefetch Files - Windows 8/10/11", gruppo="Operating System", parser="prefetch",
        campi=[Campo("Application Name", "testo", ruolo="programma"),
               Campo("Application Run Count", "intero", ruolo="conteggio"),
               Campo("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione")])
    with caso.inizia_esecuzione(parser="prefetch", versione="1.0", ambito="P3") as es:
        for percorso in file_da_leggere:
            sorgente_id = caso.sorgente_da_file(percorso)
            es.conta_ingresso()
            try:
                valori = leggi(percorso)                    # dict nome del campo -> valore
                es.hit(tipo, valori, sorgente_id)
            except Exception as e:
                es.errore("file illeggibile", sorgente_id=sorgente_id, eccezione=e)
    print(es.riepilogo_json())

Cartella del caso:
    CASO/caso.db      il database
    CASO/estratti/    i file copiati dall'immagine (solo i tipi ammessi)
    CASO/log/         registri delle fasi e uscite dei parser
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import sqlite3
import sys
import time
import traceback
import datetime as _dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

import immagine
import tempo
from tempo import Istante

VERSIONE_SCHEMA = 1
REVISIONE_SCHEMA = 5      # aggiunte retrocompatibili di schema-rev2.sql … schema-rev5.sql (chiave `schema_rev` in `caso`)
NOME_DB = "caso.db"
_CARTELLA_LIB = Path(__file__).resolve().parent
_TIPI_DATO = ("testo", "intero", "reale", "data", "elenco")
_TIPI_POSIZIONE = ("file", "offset_file", "settore_fisico", "tabella_riga", "chiave_registro",
                   "record_evtx", "riga_testo", "membro")
_MAX_INTERO = 2 ** 63 - 1
_BLOCCO_ID = 2000          # identificativi di hit riservati per volta
_HIT_PER_BLOCCO = 5000     # hit accumulati prima di scrivere
_FRAMMENTI_PER_BLOCCO = 60000


class ErroreCaso(Exception):
    """Errore d'uso della libreria o caso non valido."""


@dataclass(frozen=True)
class Campo:
    """Definizione di un campo di un tipo di artefatto.

    nome         nome del campo: quello dello strumento di riferimento quando esiste
    tipo_dato    'testo', 'intero', 'reale', 'data', 'elenco'
    ruolo        uno dei ruoli della tabella `ruolo` (url, utente, programma, data_esecuzione...) o None
    in_impronta  False per i campi che non identificano il contenuto (percorso del file di origine,
                 date del file system): due hit uguali in tutto il resto hanno la stessa impronta
    """
    nome: str
    tipo_dato: str = "testo"
    ruolo: str | None = None
    in_impronta: bool = True
    descrizione: str | None = None


@dataclass(frozen=True)
class Posizione:
    """Dove si trova un hit dentro una sorgente.

    tipo: 'file' (tutto il file), 'offset_file', 'settore_fisico', 'tabella_riga',
          'chiave_registro', 'record_evtx', 'riga_testo', 'membro'
    valore: testo leggibile (es. 'visits(id: 12)', percorso della chiave)
    scostamento: offset in byte, numero di settore, di record o di riga, quando è un numero
    """
    sorgente_id: int
    tipo: str = "file"
    valore: str | None = None
    scostamento: int | None = None


@dataclass
class Tipo:
    """Un tipo di artefatto già registrato nel caso (lo restituisce `definisci_tipo`)."""
    tipo_id: int
    nome: str
    campi: dict[str, tuple[int, str, bool]] = field(default_factory=dict)   # nome -> (campo_id, tipo_dato, in_impronta)
    ordine: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- apertura

def apri(cartella: str | os.PathLike, crea: bool = False, sola_lettura: bool = False) -> "Caso":
    """Apre il caso che sta nella cartella indicata (contiene caso.db).

    crea=True crea cartella, sottocartelle e database se mancano.
    sola_lettura=True apre in mode=ro (per chi interroga soltanto: cerca, timeline, collauda).
    """
    cartella = Path(cartella).expanduser()
    db = cartella / NOME_DB
    if not db.exists():
        if not crea:
            raise ErroreCaso(f"nessun caso in {cartella}: manca {NOME_DB} (crearlo con lo script crea-caso)")
        if sola_lettura:
            raise ErroreCaso("non si può creare un caso in sola lettura")
        for sotto in ("", "estratti", "log"):
            (cartella / sotto).mkdir(parents=True, exist_ok=True)
        con = _connetti(db, False)
        con.executescript((_CARTELLA_LIB / "schema.sql").read_text(encoding="utf-8"))
        con.execute("INSERT INTO caso(chiave, valore) VALUES ('creato_utc', ?)", (tempo.adesso(),))
        con.commit()
    else:
        con = _connetti(db, sola_lettura)
    if not sola_lettura:
        _migra(con)
    caso = Caso(cartella, con, sola_lettura)
    v = caso.leggi("versione_schema")
    if v != str(VERSIONE_SCHEMA):
        raise ErroreCaso(f"versione dello schema {v!r}: questa libreria gestisce la {VERSIONE_SCHEMA}")
    return caso


def _istruzioni_sql(testo: str) -> list[str]:
    """Spezza uno script SQL in istruzioni complete (le righe di commento si ignorano)."""
    istruzioni, corrente = [], ""
    for riga in testo.splitlines():
        if not corrente and (not riga.strip() or riga.lstrip().startswith("--")):
            continue
        corrente += riga + "\n"
        if sqlite3.complete_statement(corrente):
            istruzioni.append(corrente.strip())
            corrente = ""
    return istruzioni


def _migra(con: sqlite3.Connection) -> bool:
    """Applica le aggiunte di `schema-rev<N>.sql` (N da 2 a REVISIONE_SCHEMA) che il caso non ha ancora. Idempotente e retrocompatibile:
    solo CREATE ... IF NOT EXISTS, nessuna tabella o colonna esistente viene toccata. True se ha applicato qualcosa."""
    def revisione() -> int:
        r = con.execute("SELECT valore FROM caso WHERE chiave = 'schema_rev'").fetchone()
        return int(r[0]) if r and r[0] and str(r[0]).isdigit() else 1
    if revisione() >= REVISIONE_SCHEMA:
        return False
    con.execute("BEGIN IMMEDIATE")
    try:
        if revisione() >= REVISIONE_SCHEMA:          # l'ha già fatto un altro processo mentre aspettavamo
            con.execute("ROLLBACK")
            return False
        for rev in range(max(revisione(), 1) + 1, REVISIONE_SCHEMA + 1):
            for istruzione in _istruzioni_sql((_CARTELLA_LIB / f"schema-rev{rev}.sql").read_text(encoding="utf-8")):
                try:
                    con.execute(istruzione)
                except sqlite3.OperationalError as e:
                    if "duplicate column name" in str(e).lower():
                        continue            # ALTER ADD COLUMN già applicata: la migrazione resta idempotente
                    raise
        con.execute("INSERT INTO caso(chiave, valore) VALUES ('schema_rev', ?) "
                    "ON CONFLICT(chiave) DO UPDATE SET valore = excluded.valore", (str(REVISIONE_SCHEMA),))
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return True


def migra(cartella: str | os.PathLike) -> bool:
    """Porta alla revisione corrente lo schema del caso in `cartella`, se serve (apre in scrittura e chiude).

    Serve a chi interroga in sola lettura (cerca, timeline): `apri(sola_lettura=True)` non scrive mai, quindi
    su un caso creato prima della revisione 2 le nuove tabelle e viste mancano finché qualcuno non lo apre
    in scrittura o non chiama questa funzione. Restituisce False (senza errore) se il caso è già aggiornato
    o non si può scrivere.
    """
    db = Path(cartella).expanduser() / NOME_DB
    if not db.exists():
        return False
    try:
        con = _connetti(db, False)
    except sqlite3.Error:
        return False
    try:
        return _migra(con)
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()


def _connetti(db: Path, sola_lettura: bool) -> sqlite3.Connection:
    if sola_lettura:
        try:
            con = sqlite3.connect(uri_sola_lettura(db, immutabile=False), uri=True, timeout=60)
            con.execute("SELECT count(*) FROM sqlite_master").fetchone()           # apre davvero il file
        except sqlite3.OperationalError:
            # un database WAL fermo, senza i file -wal e -shm, non si apre in sola lettura: li fa creare da una
            # connessione normale (che resta aperta finché la sola lettura non è aperta)
            scrittore = sqlite3.connect(str(db), timeout=60)
            try:
                scrittore.execute("PRAGMA journal_mode = WAL")
                con = sqlite3.connect(uri_sola_lettura(db, immutabile=False), uri=True, timeout=60)
                con.execute("SELECT count(*) FROM sqlite_master").fetchone()
            finally:
                scrittore.close()
    else:
        con = sqlite3.connect(str(db), timeout=60, isolation_level=None)   # transazioni esplicite
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA synchronous = NORMAL")
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 60000")
    con.execute("PRAGMA cache_size = -200000")
    con.execute("PRAGMA temp_store = MEMORY")
    con.row_factory = sqlite3.Row
    return con


def uri_sola_lettura(percorso: str | os.PathLike, immutabile: bool = True) -> str:
    """URI SQLite per aprire in sola lettura un database che non è nostro.

    immutabile=True (immutable=1): nessun file accanto viene creato o toccato, ma un
    eventuale WAL NON viene letto. Usarlo per i database estratti dall'evidenza.
    immutabile=False (mode=ro): legge anche il WAL, ma SQLite può creare il file -shm.
    """
    from urllib.parse import quote
    p = quote(str(Path(percorso).resolve()), safe="/")
    return f"file:{p}?mode=ro" + ("&immutable=1" if immutabile else "")


def apri_sqlite_sola_lettura(percorso: str | os.PathLike, immutabile: bool = True) -> sqlite3.Connection:
    """Apre in sola lettura un database SQLite altrui (evidenza estratta, caso dello strumento di riferimento)."""
    con = sqlite3.connect(uri_sola_lettura(percorso, immutabile), uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    return con


# --------------------------------------------------------------------------- impronta

def _normalizza(valore: Any) -> str:
    if valore is None:
        return ""
    if isinstance(valore, Istante):
        return str(valore.us) if valore.us is not None else f"L{valore.originale}"
    if isinstance(valore, _dt.datetime):
        i = tempo.da_datetime(valore)
        return str(i.us) if i else ""
    if isinstance(valore, bool):
        return str(int(valore))
    if isinstance(valore, float):
        return repr(valore)
    if isinstance(valore, (list, tuple)):
        return json.dumps(list(valore), ensure_ascii=False, sort_keys=True, default=str)
    return str(valore).strip()


def impronta(nome_tipo: str, valori: dict[str, Any], campi: Sequence[str] | None = None) -> str:
    """SHA-1 dei valori normalizzati di un hit: stesso contenuto, stessa impronta.

    Entrano il nome del tipo e, nell'ordine dato da `campi` (predefinito: ordine alfabetico
    dei nomi presenti), nome e valore di ogni campo valorizzato. Non entra la sorgente:
    lo stesso record letto dal volume vivo e da una copia shadow ha la stessa impronta.
    """
    h = hashlib.sha1()
    h.update(nome_tipo.encode("utf-8"))
    for nome in (campi if campi is not None else sorted(valori)):
        testo = _normalizza(valori.get(nome))
        if testo == "":
            continue
        h.update(b"\x1e" + nome.encode("utf-8") + b"\x1f" + testo.encode("utf-8", "surrogatepass"))
    return h.hexdigest()


# --------------------------------------------------------------------------- caso

class Caso:
    """Un caso aperto. Si ottiene con `casodb.apri`."""

    def __init__(self, cartella: Path, con: sqlite3.Connection, sola_lettura: bool):
        self.cartella = cartella.resolve()
        self.db = con
        self.sola_lettura = sola_lettura
        self._tipi: dict[str, Tipo] = {}

    # ---- contesto
    def __enter__(self) -> "Caso":
        return self

    def __exit__(self, *exc) -> None:
        self.chiudi()

    def chiudi(self) -> None:
        try:
            self.db.close()
        except sqlite3.Error:
            pass

    # ---- chiave/valore
    def leggi(self, chiave: str, predefinito: str | None = None) -> str | None:
        r = self.db.execute("SELECT valore FROM caso WHERE chiave = ?", (chiave,)).fetchone()
        return r[0] if r and r[0] is not None else predefinito

    def imposta(self, chiave: str, valore: Any) -> None:
        self.db.execute("INSERT INTO caso(chiave, valore) VALUES (?, ?) "
                        "ON CONFLICT(chiave) DO UPDATE SET valore = excluded.valore",
                        (chiave, None if valore is None else str(valore)))

    @property
    def fuso(self) -> str | None:
        """Il fuso della macchina esaminata (nome IANA, nome Windows o scostamento), se noto."""
        return self.leggi("fuso") or self.leggi("fuso_windows")

    # ---- cartelle
    @property
    def cartella_estratti(self) -> Path:
        return self.cartella / "estratti"

    @property
    def cartella_log(self) -> Path:
        return self.cartella / "log"

    def relativo(self, percorso: str | os.PathLike) -> str | None:
        """Percorso relativo alla cartella del caso (con '/'), o None se sta fuori."""
        try:
            return Path(os.path.realpath(percorso)).relative_to(os.path.realpath(self.cartella)).as_posix()
        except ValueError:
            return None

    # ---- esecuzioni
    def inizia_esecuzione(self, fase: str = "parser", parser: str | None = None, versione: str | None = None,
                          ambito: str = "", comando: Sequence[str] | str | None = None,
                          sostituisci: bool = True, recuperato: bool = False) -> "Esecuzione":
        """Registra l'inizio di un'esecuzione e la restituisce.

        ambito       su che cosa lavora ('P3', 'P3-vss2', un percorso): con `sostituisci`
                     gli hit delle esecuzioni precedenti dello stesso parser sullo stesso
                     ambito vengono eliminati, così rilanciare non crea doppioni
        recuperato   valore predefinito del segno `recuperato` degli hit (True per le copie shadow)
        """
        if comando is None:
            comando = sys.argv
        if not isinstance(comando, str):
            comando = " ".join(shlex.quote(str(a)) for a in comando)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if sostituisci:
                self._sostituisci(fase, parser, ambito)
            cur = self.db.execute(
                "INSERT INTO esecuzione(fase, parser, versione, ambito, comando, inizio_utc) VALUES (?,?,?,?,?,?)",
                (fase, parser, versione, ambito, comando, tempo.adesso()))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return Esecuzione(self, cur.lastrowid, fase, parser, ambito, recuperato)

    def _sostituisci(self, fase: str, parser: str | None, ambito: str) -> None:
        vecchie = [r[0] for r in self.db.execute(
            "SELECT esecuzione_id FROM esecuzione WHERE fase = ? AND coalesce(parser,'') = ? AND ambito = ? "
            "AND stato <> 'sostituita'", (fase, parser or "", ambito))]
        for eid in vecchie:
            self.db.execute("DELETE FROM hit WHERE esecuzione_id = ?", (eid,))
            self.db.execute("UPDATE esecuzione SET stato = 'sostituita' WHERE esecuzione_id = ?", (eid,))

    def gia_fatta(self, fase: str, parser: str | None = None, ambito: str = "") -> sqlite3.Row | None:
        """L'ultima esecuzione riuscita di quella fase/parser/ambito, o None. La usa l'orchestratore per non rifare."""
        return self.db.execute(
            "SELECT * FROM esecuzione WHERE fase = ? AND coalesce(parser,'') = ? AND ambito = ? AND stato = 'riuscita' "
            "ORDER BY esecuzione_id DESC LIMIT 1", (fase, parser or "", ambito)).fetchone()

    # ---- tipi di artefatto
    def definisci_tipo(self, nome: str, gruppo: str, campi: Sequence[Campo], descrizione: str | None = None,
                       parser: str | None = None) -> Tipo:
        """Registra (o ritrova) un tipo di artefatto con i suoi campi. Si può chiamare a ogni lancio.

        Se il tipo esiste già, i campi nuovi vengono aggiunti in coda; un campo che esiste
        con un altro tipo di dato è un errore (si cambia nome al campo, non il tipo).
        """
        if not campi:
            raise ErroreCaso(f"il tipo {nome!r} non ha campi")
        visti = set()
        for c in campi:
            if c.tipo_dato not in _TIPI_DATO:
                raise ErroreCaso(f"{nome}/{c.nome}: tipo di dato {c.tipo_dato!r} non ammesso {_TIPI_DATO}")
            if c.nome in visti:
                raise ErroreCaso(f"{nome}: campo {c.nome!r} definito due volte")
            visti.add(c.nome)
        ruoli = {r[0] for r in self.db.execute("SELECT nome FROM ruolo")}
        for c in campi:
            if c.ruolo is not None and c.ruolo not in ruoli:
                raise ErroreCaso(f"{nome}/{c.nome}: ruolo {c.ruolo!r} sconosciuto (ruoli: {', '.join(sorted(ruoli))})")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            r = self.db.execute("SELECT tipo_id FROM tipo_artefatto WHERE nome = ?", (nome,)).fetchone()
            if r:
                tipo_id = r[0]
            else:
                tipo_id = self.db.execute(
                    "INSERT INTO tipo_artefatto(nome, gruppo, descrizione, parser) VALUES (?,?,?,?)",
                    (nome, gruppo, descrizione, parser)).lastrowid
            esistenti = {x["nome"]: x for x in self.db.execute("SELECT * FROM campo WHERE tipo_id = ?", (tipo_id,))}
            prossimo = max((x["ordine"] for x in esistenti.values()), default=-1) + 1
            for c in campi:
                e = esistenti.get(c.nome)
                if e is None:
                    self.db.execute(
                        "INSERT INTO campo(tipo_id, nome, tipo_dato, ruolo, ordine, in_impronta, descrizione) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (tipo_id, c.nome, c.tipo_dato, c.ruolo, prossimo, int(c.in_impronta), c.descrizione))
                    prossimo += 1
                elif e["tipo_dato"] != c.tipo_dato:
                    raise ErroreCaso(f"{nome}/{c.nome}: già definito come {e['tipo_dato']!r}, ora {c.tipo_dato!r}")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        t = Tipo(tipo_id, nome)
        for x in self.db.execute("SELECT * FROM campo WHERE tipo_id = ? ORDER BY ordine", (tipo_id,)):
            t.campi[x["nome"]] = (x["campo_id"], x["tipo_dato"], bool(x["in_impronta"]))
            t.ordine.append(x["nome"])
        self._tipi[nome] = t
        return t

    # ---- sorgenti
    _COLONNE_SORGENTE = ("padre_id", "tipo", "percorso", "nome", "estensione", "voce", "voce_mft", "dimensione",
                         "cancellato", "orfano", "creato_utc", "modificato_utc", "accesso_utc", "mft_modificato_utc",
                         "fn_creato_utc", "fn_modificato_utc", "fn_accesso_utc", "fn_mft_modificato_utc",
                         "md5", "sha1", "sha256", "tipo_rilevato", "entropia", "copia_shadow", "collegamento_a")

    def aggiungi_sorgente(self, tipo: str, percorso: str | None, padre_id: int | None = None, **colonne) -> int:
        """Aggiunge una sorgente e ne restituisce l'identificativo. `nome` ed `estensione` si ricavano dal percorso."""
        riga = self._riga_sorgente(dict(colonne, tipo=tipo, percorso=percorso, padre_id=padre_id))
        cur = self.db.execute(
            f"INSERT INTO sorgente({', '.join(self._COLONNE_SORGENTE)}) "
            f"VALUES ({', '.join('?' * len(self._COLONNE_SORGENTE))})", riga)
        return cur.lastrowid

    def aggiungi_sorgenti(self, righe: Iterable[dict], blocco: int = 20000) -> int:
        """Inserimento in blocco di sorgenti (dizionari con le colonne di `sorgente`).

        Una riga con la stessa terna (padre, percorso, voce_mft) di una già presente viene
        ignorata: rilanciare l'enumerazione non crea doppioni. Restituisce le righe inserite.
        """
        sql = (f"INSERT OR IGNORE INTO sorgente({', '.join(self._COLONNE_SORGENTE)}) "
               f"VALUES ({', '.join('?' * len(self._COLONNE_SORGENTE))})")
        prima = self.db.execute("SELECT count(*) FROM sorgente").fetchone()[0]
        pacco: list[tuple] = []
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for r in righe:
                pacco.append(self._riga_sorgente(r))
                if len(pacco) >= blocco:
                    self.db.executemany(sql, pacco)
                    pacco.clear()
            if pacco:
                self.db.executemany(sql, pacco)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return self.db.execute("SELECT count(*) FROM sorgente").fetchone()[0] - prima

    def _riga_sorgente(self, r: dict) -> tuple:
        sconosciute = set(r) - set(self._COLONNE_SORGENTE)
        if sconosciute:
            raise ErroreCaso(f"colonne di sorgente sconosciute: {sorted(sconosciute)}")
        percorso = r.get("percorso")
        if percorso and r.get("nome") is None:
            r["nome"] = percorso.rsplit("/", 1)[-1]
        nome = r.get("nome")
        if nome and r.get("estensione") is None and r.get("tipo") in ("file", "esterno", "membro_archivio"):
            base = nome.split(":", 1)[0]
            if "." in base.lstrip("."):
                r["estensione"] = base.rsplit(".", 1)[-1].lower()
        r.setdefault("cancellato", 0)
        r.setdefault("orfano", 0)
        return tuple(r.get(c) for c in self._COLONNE_SORGENTE)

    def cerca_sorgente(self, percorso: str, copia_shadow: int | None = None, padre_id: int | None = None,
                       anche_cancellati: bool = False) -> int | None:
        """Identificativo della sorgente con quel percorso sul volume (senza distinguere maiuscole), o None."""
        p = percorso.replace("\\", "/").lstrip("/")
        sql = "SELECT sorgente_id FROM sorgente WHERE percorso = ? COLLATE NOCASE AND copia_shadow IS ?"
        arg: list[Any] = [p, copia_shadow]
        if padre_id is not None:
            sql += " AND padre_id = ?"
            arg.append(padre_id)
        if not anche_cancellati:
            sql += " AND cancellato = 0"
        r = self.db.execute(sql + " ORDER BY sorgente_id LIMIT 1", arg).fetchone()
        return r[0] if r else None

    def sorgente_da_file(self, percorso_locale: str | os.PathLike) -> int:
        """La sorgente che corrisponde a un file locale passato in ingresso a un parser.

        Se il file sta in CASO/estratti/ ed è stato registrato da estrai-sistema, restituisce
        la sorgente dell'immagine da cui è stato copiato (con voce MFT e date). Altrimenti
        crea (una volta sola) una sorgente di tipo 'esterno' con il percorso locale: così un
        parser funziona anche su una cartella qualunque e nelle prove.
        """
        rel = self.relativo(percorso_locale)
        if rel is not None:
            r = self.db.execute("SELECT sorgente_id FROM estratto WHERE percorso_locale = ? COLLATE NOCASE",
                                (rel,)).fetchone()
            if r:
                return r[0]
        assoluto = str(Path(os.path.realpath(percorso_locale)))
        r = self.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo = 'esterno' AND percorso = ?",
                            (assoluto,)).fetchone()
        if r:
            return r[0]
        dimensione = os.path.getsize(assoluto) if os.path.isfile(assoluto) else None
        return self.aggiungi_sorgente("esterno", assoluto, dimensione=dimensione)

    def info_sorgente(self, sorgente_id: int) -> sqlite3.Row | None:
        """La riga di `sorgente` (percorso sul volume, date del file system, hash...)."""
        return self.db.execute("SELECT * FROM sorgente WHERE sorgente_id = ?", (sorgente_id,)).fetchone()

    def _riga_partizione(self, riga: sqlite3.Row | None, istantanea: int | None = None):
        """La riga di `partizione`. Per un volume APFS (attributo `apfs_blocco` della sua sorgente) `settore_inizio` è un
        `immagine.SettoreApfs`: un intero (inizio del contenitore) che porta con sé il blocco del volume, così ogni chiamata
        a Sleuth Kit che riceve il settore aggiunge da sola `-P apfs -B BLOCCO`. Per gli altri file system la riga è invariata.
        `istantanea`: xid dell'istantanea APFS di cui si leggono i file (aggiunge `-S XID`); ha la precedenza sull'attributo
        `apfs_istantanea` del volume."""
        if riga is None:
            return None
        blocco = self.attributo(riga["sorgente_id"], "apfs_blocco")
        if blocco is None:
            return riga
        r = dict(riga)
        snap = istantanea if istantanea is not None else self.attributo(riga["sorgente_id"], "apfs_istantanea")
        r["settore_inizio"] = immagine.SettoreApfs(riga["settore_inizio"], int(blocco), int(snap) if snap else None)
        return r

    def partizione_di(self, sorgente_id: int) -> sqlite3.Row | None:
        """La riga di `partizione` a cui appartiene una sorgente (un file del volume vivo o di una copia shadow)."""
        for _ in range(64):
            p = self.db.execute("SELECT * FROM partizione WHERE sorgente_id = ?", (sorgente_id,)).fetchone()
            if p is not None:
                return self._riga_partizione(p)
            c = self.db.execute("SELECT partizione_id FROM copia_shadow WHERE sorgente_id = ?", (sorgente_id,)).fetchone()
            if c is not None:
                xid = self.attributo(sorgente_id, "apfs_xid")        # istantanea APFS: i suoi file si leggono con -S XID
                return self._riga_partizione(self.db.execute(
                    "SELECT * FROM partizione WHERE partizione_id = ?", (c["partizione_id"],)).fetchone(),
                    int(xid) if xid else None)
            r = self.db.execute("SELECT padre_id FROM sorgente WHERE sorgente_id = ?", (sorgente_id,)).fetchone()
            if r is None or r["padre_id"] is None:
                return None
            sorgente_id = r["padre_id"]
        return None

    def salva_hash(self, sorgente_id: int, md5: str | None = None, sha1: str | None = None, sha256: str | None = None) -> None:
        """Salva gli hash di un file dell'immagine nelle colonne `md5`, `sha1`, `sha256` della sua sorgente.

        Per i parser in flusso (documenti, media, cifrati), che calcolano gli hash mentre leggono. Un valore None
        lascia com'è quello già presente; hash diversi da uno già salvato sono un errore (lo stesso file ha un solo hash).
        """
        r = self.db.execute("SELECT md5, sha1, sha256 FROM sorgente WHERE sorgente_id = ?", (sorgente_id,)).fetchone()
        if r is None:
            raise ErroreCaso(f"sorgente {sorgente_id} inesistente")
        nuovi = {"md5": md5, "sha1": sha1, "sha256": sha256}
        for nome, valore in nuovi.items():
            if valore and r[nome] and r[nome].lower() != valore.lower():
                raise ErroreCaso(f"sorgente {sorgente_id}: {nome} diverso da quello già salvato")
        self.db.execute("UPDATE sorgente SET md5 = coalesce(?, md5), sha1 = coalesce(?, sha1), sha256 = coalesce(?, sha256) "
                        "WHERE sorgente_id = ?", (md5, sha1, sha256, sorgente_id))

    def attributo_sorgente(self, sorgente_id: int, nome: str, valore: Any) -> None:
        self.db.execute("INSERT INTO sorgente_attributo(sorgente_id, nome, valore) VALUES (?,?,?)",
                        (sorgente_id, nome, None if valore is None else str(valore)))

    def imposta_attributo(self, sorgente_id: int, nome: str, valore: Any) -> None:
        """Come `attributo_sorgente`, ma SOSTITUISCE il valore: un solo valore per nome (None lo toglie).
        Serve agli attributi che un rilancio deve riscrivere senza accumulare righe (es. la mappa dei blocchi ext)."""
        self.db.execute("DELETE FROM sorgente_attributo WHERE sorgente_id = ? AND nome = ?", (sorgente_id, nome))
        if valore is not None:
            self.attributo_sorgente(sorgente_id, nome, valore)

    def aggiorna_sorgente(self, sorgente_id: int, **colonne) -> None:
        """Aggiorna colonne di una sorgente già registrata (solo quelle di `_COLONNE_SORGENTE`, tranne padre e tipo)."""
        ammesse = [c for c in self._COLONNE_SORGENTE if c not in ("padre_id", "tipo")]
        sconosciute = [c for c in colonne if c not in ammesse]
        if sconosciute:
            raise ErroreCaso(f"aggiorna_sorgente: colonne non modificabili {sconosciute}")
        if not colonne:
            return
        self.db.execute(f"UPDATE sorgente SET {', '.join(c + ' = ?' for c in colonne)} WHERE sorgente_id = ?",
                        (*colonne.values(), sorgente_id))

    def attributo(self, sorgente_id: int, nome: str) -> str | None:
        """Il valore (ultimo scritto) di un attributo di una sorgente, o None."""
        r = self.db.execute("SELECT valore FROM sorgente_attributo WHERE sorgente_id = ? AND nome = ? "
                            "ORDER BY rowid DESC LIMIT 1", (sorgente_id, nome)).fetchone()
        return r[0] if r else None

    def registra_membro(self, padre_id: int, percorso: str, nome_membro: str, formato: str, **colonne) -> tuple[int, bool]:
        """Registra (o ritrova) un membro di archivio come sorgente. Restituisce (sorgente_id, nuovo).

        Il membro ha `tipo='membro_archivio'`, `padre_id` = il contenitore (l'archivio o un membro-archivio
        annidato) e un percorso logico che attraversa il contenitore (barre '/'). Per rileggerlo in flusso si
        salvano due attributi: `membro_nome` (il nome esatto della voce nel contenitore immediato, che
        `archivio.estrai_uno` usa) e `formato` (il formato del contenitore immediato: zip, tar, gzip).
        `voce_mft` porta il nome del membro solo per rendere non nullo l'indice unico (NON si passa mai a icat:
        i membri si leggono con `flusso.apri_lettore`, non dall'inode). Rilanciare non crea doppioni: se un
        membro con lo stesso (padre, percorso) esiste già, lo si ritrova.
        """
        r = self.db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id = ? AND percorso = ? "
                            "AND tipo = 'membro_archivio'", (padre_id, percorso)).fetchone()
        if r:
            return r[0], False
        colonne.setdefault("voce_mft", nome_membro[-240:] if nome_membro else None)
        sid = self.aggiungi_sorgente("membro_archivio", percorso, padre_id=padre_id, **colonne)
        self.attributo_sorgente(sid, "membro_nome", nome_membro)
        self.attributo_sorgente(sid, "formato", formato)
        return sid, True

    def registra_estratto(self, sorgente_id: int, percorso_locale: str | os.PathLike, categoria: str,
                          dimensione: int, md5: str | None, sha1: str | None, sha256: str | None,
                          scostamento: int = 0, esecuzione_id: int | None = None) -> None:
        """Registra un file copiato in CASO/estratti/ (lo chiama estrai-sistema)."""
        rel = self.relativo(percorso_locale)
        if rel is None:
            raise ErroreCaso(f"{percorso_locale} non sta nella cartella del caso")
        self.db.execute(
            "INSERT INTO estratto(sorgente_id, percorso_locale, categoria, dimensione, scostamento, md5, sha1, sha256, "
            "esecuzione_id, quando_utc) VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(percorso_locale) DO UPDATE SET sorgente_id = excluded.sorgente_id, categoria = excluded.categoria, "
            "dimensione = excluded.dimensione, scostamento = excluded.scostamento, md5 = excluded.md5, sha1 = excluded.sha1, "
            "sha256 = excluded.sha256, esecuzione_id = excluded.esecuzione_id, quando_utc = excluded.quando_utc",
            (sorgente_id, rel, categoria, dimensione, scostamento, md5, sha1, sha256, esecuzione_id, tempo.adesso()))

    # ---- immagine e partizioni
    def partizione(self, sigla: str | None = None) -> sqlite3.Row:
        """La riga di `partizione` con quella sigla ('P3'); senza sigla, la partizione principale del caso."""
        sigla = sigla or self.leggi("partizione_principale")
        if not sigla:
            raise ErroreCaso("nessuna partizione principale registrata: indicare --partizione")
        r = self.db.execute("SELECT * FROM partizione WHERE sigla = ? COLLATE NOCASE", (sigla,)).fetchone()
        if r is None:
            elenco = ", ".join(x[0] for x in self.db.execute("SELECT sigla FROM partizione ORDER BY partizione_id"))
            raise ErroreCaso(f"partizione {sigla!r} sconosciuta (nel caso: {elenco or 'nessuna'})")
        return self._riga_partizione(r)

    def percorso_immagine(self) -> str:
        """Il percorso dell'immagine registrato alla creazione del caso."""
        p = self.leggi("immagine")
        if not p:
            raise ErroreCaso("il caso non ha un'immagine registrata (crea-caso --immagine)")
        return p

    # ---- etichette
    def etichetta(self, etichetta: str, hit_id: int | None = None, sorgente_id: int | None = None,
                  nota: str | None = None, autore: str | None = None) -> None:
        """Aggiunge un'etichetta (con nota facoltativa) a un hit o a una sorgente."""
        if hit_id is None and sorgente_id is None:
            raise ErroreCaso("etichetta: serve hit_id o sorgente_id")
        self.db.execute("INSERT INTO etichetta(hit_id, sorgente_id, etichetta, nota, autore, quando_utc) VALUES (?,?,?,?,?,?)",
                        (hit_id, sorgente_id, etichetta, nota, autore, tempo.adesso()))

    def segna_recuperato(self, hit_id: Iterable[int], recuperato: bool = True) -> int:
        """Marca come "recuperato" (o toglie il segno a) un insieme di hit. Restituisce quanti ne ha cambiati."""
        n = 0
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for h in hit_id:
                n += self.db.execute("UPDATE hit SET recuperato = ? WHERE hit_id = ?", (int(recuperato), h)).rowcount
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return n

    # ---- indice di ricerca
    def ricostruisci_indice(self) -> int:
        """Rifà l'indice FTS5 sul testo di tutti gli hit. Restituisce il numero di frammenti indicizzati."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM testo_fts")
            n = self.db.execute(
                "INSERT INTO testo_fts(contenuto, hit_id, campo_id) "
                "SELECT testo, hit_id, campo_id FROM frammento WHERE testo IS NOT NULL").rowcount
            ultimo = self.db.execute("SELECT coalesce(max(hit_id), 0) FROM hit").fetchone()[0]
            totale = self.db.execute("SELECT count(*) FROM hit").fetchone()[0]
            self.imposta("indice_ultimo_hit", ultimo)
            self.imposta("indice_n_hit", totale)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return n

    def indice_aggiornato(self) -> bool:
        """True se l'indice FTS copre tutti gli hit presenti adesso."""
        r = self.db.execute("SELECT coalesce(max(hit_id), 0), count(*) FROM hit").fetchone()
        return (self.leggi("indice_ultimo_hit") == str(r[0]) and self.leggi("indice_n_hit") == str(r[1]) and r[1] > 0)

    # ---- interno: identificativi di hit a blocchi
    def _riserva_hit(self, quanti: int) -> int:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            primo = self.db.execute("SELECT prossimo FROM contatore WHERE nome = 'hit'").fetchone()[0]
            self.db.execute("UPDATE contatore SET prossimo = ? WHERE nome = 'hit'", (primo + quanti,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return primo


# --------------------------------------------------------------------------- esecuzione

class Esecuzione:
    """Un lancio di un parser o di una fase. Si ottiene con `Caso.inizia_esecuzione`.

    Usata con `with`, si chiude da sola: 'riuscita' se il blocco finisce, 'fallita'
    (con l'eccezione registrata tra gli errori) se il blocco solleva un'eccezione.
    """

    def __init__(self, caso: Caso, esecuzione_id: int, fase: str, parser: str | None, ambito: str,
                 recuperato: bool):
        self.caso = caso
        self.id = esecuzione_id
        self.fase = fase
        self.parser = parser
        self.ambito = ambito
        self.recuperato_predefinito = recuperato
        self.n_ingressi = 0
        self.n_hit = 0
        self.n_errori = 0
        self.n_avvisi = 0
        self.per_tipo: dict[str, int] = {}
        self.stato = "in_corso"
        self.nota: str | None = None
        self._t0 = time.monotonic()
        self._hit: list[tuple] = []
        self._frammenti: list[tuple] = []
        self._posizioni: list[tuple] = []
        self._id_liberi = range(0)
        self._avvisato_fuso: set[str] = set()
        self._chiusa = False
        self._riepilogo: dict | None = None

    # ---- contesto
    def __enter__(self) -> "Esecuzione":
        return self

    def __exit__(self, tipo_ecc, ecc, tb) -> bool:
        if tipo_ecc is None:
            self.chiudi()
        elif issubclass(tipo_ecc, KeyboardInterrupt):
            self.chiudi(stato="interrotta", codice_uscita=130)
        else:
            try:
                self.errore("esecuzione interrotta da un'eccezione non gestita", eccezione=ecc)
            finally:
                self.chiudi(stato="fallita", codice_uscita=1)
        return False

    # ---- conteggi
    def conta_ingresso(self, n: int = 1) -> None:
        """Conta un file (o record) d'ingresso letto, riuscito o no."""
        self.n_ingressi += n

    # ---- hit
    def hit(self, tipo: Tipo, valori: dict[str, Any], sorgente_id: int | None = None,
            posizione: str = "file", valore_posizione: str | None = None, scostamento: int | None = None,
            altre_posizioni: Sequence[Posizione] = (), recuperato: bool | None = None,
            meccanismo: str = "parsing", origine_hit_id: int | None = None) -> int:
        """Aggiunge un hit e restituisce il suo identificativo. La scrittura avviene a blocchi.

        valori            dizionario nome del campo -> valore. None e stringhe vuote non si salvano.
                          Tipi accettati: 'testo' str; 'intero' int; 'reale' float;
                          'data' tempo.Istante (dalle funzioni di `tempo`) o datetime con fuso;
                          'elenco' lista o tupla (salvata in JSON).
        sorgente_id       il file da cui viene l'hit (da `caso.sorgente_da_file`); obbligatorio
                          tranne che per gli hit derivati
        posizione         tipo della posizione dentro la sorgente (predefinito 'file' = tutto il file)
        valore_posizione  testo della posizione ('visits(id: 12)', percorso della chiave...)
        scostamento       offset, settore, numero di record o di riga
        altre_posizioni   ulteriori `Posizione` quando l'hit unisce dati di più punti o file
        recuperato        None = predefinito dell'esecuzione (True con --copia-shadow)
        meccanismo        'parsing', 'carving' o 'derivato'
        """
        campi = tipo.campi
        sconosciuti = [n for n in valori if n not in campi]
        if sconosciuti:
            raise ErroreCaso(f"{tipo.nome}: campi non definiti {sconosciuti}")
        if sorgente_id is None and meccanismo != "derivato":
            raise ErroreCaso(f"{tipo.nome}: un hit non derivato vuole sorgente_id")
        if posizione not in _TIPI_POSIZIONE:
            raise ErroreCaso(f"tipo di posizione {posizione!r} non ammesso {_TIPI_POSIZIONE}")
        if not self._id_liberi:
            primo = self.caso._riserva_hit(_BLOCCO_ID)
            self._id_liberi = range(primo, primo + _BLOCCO_ID)
        hit_id = self._id_liberi[0]
        self._id_liberi = self._id_liberi[1:]

        righe = []
        for nome, valore in valori.items():
            riga = self._frammento(hit_id, tipo, nome, valore)
            if riga is not None:
                righe.append(riga)
        if not righe:
            raise ErroreCaso(f"{tipo.nome}: hit senza alcun valore")
        imp = impronta(tipo.nome, valori, [n for n in tipo.ordine if campi[n][2]])
        rec = self.recuperato_predefinito if recuperato is None else recuperato
        self._hit.append((hit_id, tipo.tipo_id, self.id, meccanismo, int(bool(rec)), origine_hit_id, imp))
        self._frammenti.extend(righe)
        ordine = 0
        if sorgente_id is not None:
            self._posizioni.append((hit_id, 0, sorgente_id, posizione, valore_posizione, scostamento))
            ordine = 1
        for p in altre_posizioni:
            if p.tipo not in _TIPI_POSIZIONE:
                raise ErroreCaso(f"tipo di posizione {p.tipo!r} non ammesso")
            self._posizioni.append((hit_id, ordine, p.sorgente_id, p.tipo, p.valore, p.scostamento))
            ordine += 1
        self.n_hit += 1
        self.per_tipo[tipo.nome] = self.per_tipo.get(tipo.nome, 0) + 1
        if len(self._hit) >= _HIT_PER_BLOCCO or len(self._frammenti) >= _FRAMMENTI_PER_BLOCCO:
            self.scrivi()
        return hit_id

    def _frammento(self, hit_id: int, tipo: Tipo, nome: str, valore: Any) -> tuple | None:
        campo_id, tipo_dato, _ = tipo.campi[nome]
        if valore is None:
            return None
        # colonne: hit_id, campo_id, testo, intero, reale, data_utc, data_us, data_locale
        if tipo_dato == "testo":
            if isinstance(valore, (bytes, bytearray, memoryview)):
                raise ErroreCaso(f"{tipo.nome}/{nome}: byte in un campo di testo (convertire prima: .hex() o .decode())")
            testo = str(valore).replace("\x00", "")
            return (hit_id, campo_id, testo, None, None, None, None, 0) if testo != "" else None
        if tipo_dato == "intero":
            n = int(valore)
            if -_MAX_INTERO - 1 <= n <= _MAX_INTERO:
                return (hit_id, campo_id, None, n, None, None, None, 0)
            return (hit_id, campo_id, str(n), None, None, None, None, 0)     # oltre i 64 bit con segno: come testo
        if tipo_dato == "reale":
            return (hit_id, campo_id, None, None, float(valore), None, None, 0)
        if tipo_dato == "elenco":
            if isinstance(valore, (str, bytes)) or not isinstance(valore, (list, tuple, set, frozenset)):
                raise ErroreCaso(f"{tipo.nome}/{nome}: un campo 'elenco' vuole una lista")
            elenco = list(valore)
            return (hit_id, campo_id, json.dumps(elenco, ensure_ascii=False, default=str), None, None, None, None, 0) if elenco else None
        # data
        if isinstance(valore, _dt.datetime):
            if valore.tzinfo is None:
                raise ErroreCaso(f"{tipo.nome}/{nome}: datetime senza fuso (usare tempo.da_datetime o tempo.locale_a_utc)")
            valore = tempo.da_datetime(valore)
            if valore is None:
                return None
        if not isinstance(valore, Istante):
            raise ErroreCaso(f"{tipo.nome}/{nome}: un campo 'data' vuole un tempo.Istante o un datetime con fuso, "
                             f"non {type(valore).__name__}")
        if valore.us is None:
            if nome not in self._avvisato_fuso:
                self._avvisato_fuso.add(nome)
                self.avviso(f"campo {nome!r}: data in ora locale e fuso della macchina ignoto; "
                            "resta il valore originale, fuori dalla timeline")
            return (hit_id, campo_id, valore.originale, None, None, None, None, 1)
        return (hit_id, campo_id, valore.originale if valore.locale else None, None, None,
                valore.iso, valore.us, int(valore.locale))

    def scrivi(self) -> None:
        """Scrive nel database gli hit accumulati (una transazione). Lo fa da sola a blocchi e alla chiusura."""
        if not self._hit:
            return
        db = self.caso.db
        db.execute("BEGIN IMMEDIATE")
        try:
            db.executemany("INSERT INTO hit(hit_id, tipo_id, esecuzione_id, meccanismo, recuperato, origine_hit_id, impronta) "
                           "VALUES (?,?,?,?,?,?,?)", self._hit)
            db.executemany("INSERT INTO frammento(hit_id, campo_id, testo, intero, reale, data_utc, data_us, data_locale) "
                           "VALUES (?,?,?,?,?,?,?,?)", self._frammenti)
            db.executemany("INSERT INTO posizione(hit_id, ordine, sorgente_id, tipo, valore, scostamento) "
                           "VALUES (?,?,?,?,?,?)", self._posizioni)
            db.execute("UPDATE esecuzione SET n_hit = ?, n_ingressi = ?, n_errori = ?, n_avvisi = ? WHERE esecuzione_id = ?",
                       (self.n_hit, self.n_ingressi, self.n_errori, self.n_avvisi, self.id))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        self._hit.clear()
        self._frammenti.clear()
        self._posizioni.clear()

    # ---- errori
    def errore(self, messaggio: str, sorgente_id: int | None = None, dove: str | None = None,
               eccezione: BaseException | None = None, livello: str = "errore") -> None:
        """Registra un errore senza fermare il parser: file o record illeggibile, valore impossibile."""
        dettaglio = None
        if eccezione is not None:
            righe = traceback.format_exception(type(eccezione), eccezione, eccezione.__traceback__)
            dettaglio = "".join(righe)[-2000:]
            messaggio = f"{messaggio}: {type(eccezione).__name__}: {eccezione}"
        self.caso.db.execute(
            "INSERT INTO errore(esecuzione_id, sorgente_id, quando_utc, livello, dove, messaggio, dettaglio) VALUES (?,?,?,?,?,?,?)",
            (self.id, sorgente_id, tempo.adesso(), livello, dove, messaggio[:4000], dettaglio))
        if livello == "errore":
            self.n_errori += 1
        else:
            self.n_avvisi += 1

    def avviso(self, messaggio: str, sorgente_id: int | None = None, dove: str | None = None) -> None:
        """Registra un avviso: il dato è stato salvato ma con un limite da conoscere."""
        self.errore(messaggio, sorgente_id=sorgente_id, dove=dove, livello="avviso")

    # ---- chiusura
    def chiudi(self, stato: str = "riuscita", codice_uscita: int = 0, nota: str | None = None) -> dict:
        """Scrive gli hit rimasti, registra fine, durata e conteggi. Restituisce il riepilogo."""
        if self._chiusa:
            return self._riepilogo or {}
        if stato == "riuscita":
            self.scrivi()
        else:
            # esecuzione non riuscita: gli hit già scritti si tolgono, restano gli errori registrati
            self._hit.clear(); self._frammenti.clear(); self._posizioni.clear()
            self.caso.db.execute("DELETE FROM hit WHERE esecuzione_id = ?", (self.id,))
            self.n_hit = 0
            self.per_tipo.clear()
        if nota is not None:
            self.nota = nota
        durata = round(time.monotonic() - self._t0, 3)
        self.stato = stato
        self.caso.db.execute(
            "UPDATE esecuzione SET fine_utc = ?, durata_s = ?, stato = ?, codice_uscita = ?, n_ingressi = ?, n_hit = ?, "
            "n_errori = ?, n_avvisi = ?, nota = ? WHERE esecuzione_id = ?",
            (tempo.adesso(), durata, stato, codice_uscita, self.n_ingressi, self.n_hit, self.n_errori, self.n_avvisi,
             self.nota, self.id))
        self._chiusa = True
        self._riepilogo = {
            "esecuzione_id": self.id, "fase": self.fase, "parser": self.parser, "ambito": self.ambito,
            "stato": stato, "durata_s": durata, "n_ingressi": self.n_ingressi, "n_hit": self.n_hit,
            "n_errori": self.n_errori, "n_avvisi": self.n_avvisi, "hit_per_tipo": dict(self.per_tipo),
            "nota": self.nota,
        }
        return self._riepilogo

    def riepilogo(self) -> dict:
        """Il riepilogo dell'esecuzione (dopo la chiusura)."""
        return self._riepilogo if self._riepilogo is not None else self.chiudi()

    def riepilogo_json(self) -> str:
        """Il riepilogo come una riga JSON: è ciò che un parser stampa su stdout."""
        return json.dumps(self.riepilogo(), ensure_ascii=False)
