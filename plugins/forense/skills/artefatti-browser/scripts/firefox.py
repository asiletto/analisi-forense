# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser degli artefatti dei profili Firefox e derivati Gecko (Tor Browser).

    uv run firefox.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

File letti (nel profilo: Windows `Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/`, Linux
`home/*/.mozilla/firefox/*/` e `root/.mozilla/firefox/*/`, Tor Browser `.../TorBrowser/Data/Browser/profile.default/`,
Android `data/data/{org.mozilla.firefox,org.mozilla.firefox_beta,org.mozilla.fenix}/files/mozilla/*/` più, per la
cronologia delle versioni Fenix, `databases/places.sqlite` e `files/places.sqlite`; il campo "Browser" vale
"Firefox Android"; lo schema di Application Services è lo stesso di places, le colonne mancanti valgono NULL):

  places.sqlite      cronologia (moz_places), visite (moz_historyvisits), segnalibri (moz_bookmarks),
                     download (annotazioni `downloads/*` di moz_annos), icone dello schema vecchio (moz_favicons)
  cookies.sqlite     cookie (moz_cookies): MAI il valore (la colonna `value` non viene nemmeno letta)
  formhistory.sqlite cronologia dei moduli (moz_formhistory)
  favicons.sqlite    icone dello schema recente (moz_icons, moz_pages_w_icons)
  logins.json        accessi salvati: solo sito, nomi dei campi HTML, date e conteggio; nome utente e password
                     sono cifrati (NSS) e NON vengono letti né salvati
  sessionstore.js, sessionstore.jsonlz4, sessionstore-backups/{recovery,previous,upgrade}.*
                     sessione: schede e voci di cronologia di ogni scheda (aperte e chiuse)

Tipi prodotti (gruppo "Web Related"): "Firefox Web History", "Firefox Web Visits", "Firefox Bookmarks",
"Firefox Downloads", "Firefox Cookies", "Firefox Form History", "Firefox FavIcons", "Firefox Logins",
"Firefox Sessioni". Per i profili di Tor Browser il tipo è lo stesso e il campo "Browser" vale "Tor Browser".
NOTA: lo strumento di riferimento non ha questi tipi in lib/tipi-riferimento.tsv (derivato da un solo caso): i nomi
sono costruiti sul modello di quelli di Chrome e NON sono verificati; i campi senza equivalente sono "campo nostro".

Date. Firefox usa PRTime (microsecondi dall'epoca Unix, UTC) in places, cookie e moduli; millisecondi in
logins.json, nelle sessioni e nei metadati dei download; secondi (o millisecondi nelle versioni recenti) per
`expiry` dei cookie. Nessuna è in ora locale. Si convertono con lib/tempo.py.

Schemi. Le colonne cambiano da una versione all'altra (es. `source`, `description`, `sameSite`, `favicon_id`):
ogni SELECT è costruito dopo PRAGMA table_info e una colonna assente vale NULL.

WAL. `casodb.apri_sqlite_sola_lettura` non legge il WAL. Se accanto al database c'è un `-wal` non vuoto, database,
WAL e SHM vengono copiati in una cartella temporanea del caso, letti lì (mai scrivendo in estratti/) e cancellati;
viene registrato un avviso.

mozlz4. I file `.jsonlz4`/`.baklz4` hanno l'intestazione `mozLz40\\0`, la dimensione (4 byte LE) e un blocco LZ4:
si decomprimono con il decodificatore qui sotto (puro Python, nessuna dipendenza, limite di dimensione). Le
sessioni in JSON semplice (Firefox vecchi: `sessionstore.js`) sono lette come testo.

Limiti. I dati dei moduli e i cookie dentro le sessioni, le miniature e le icone (contenuti) non si leggono.
`downloads.json` (Firefox molto vecchi) e `signons.sqlite` non sono letti. Un download è una riga per URL (Firefox
tiene una sola annotazione per URL: un secondo download dello stesso URL sovrascrive il primo).
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
MAGIC_MOZLZ4 = b"mozLz40\x00"
MAX_JSON = 256 * 1024 * 1024          # oltre questo una sessione/logins non si legge (anti zip-bomb)

_VISITA = {1: "Link", 2: "Typed", 3: "Bookmark", 4: "Embed", 5: "Redirect Permanent", 6: "Redirect Temporary",
           7: "Download", 8: "Framed Link", 9: "Reload"}
_STATO_DOWNLOAD = {0: "Downloading", 1: "Finished", 2: "Failed", 3: "Canceled", 4: "Paused"}
_TIPO_SEGNALIBRO = {1: "Bookmark", 2: "Folder", 3: "Separator"}
_RADICI = {"root________": "Root", "menu________": "Bookmarks Menu", "toolbar_____": "Bookmarks Toolbar",
           "tags________": "Tags", "unfiled_____": "Other Bookmarks", "mobile______": "Mobile Bookmarks"}
_SAMESITE = {0: "None", 1: "Lax", 2: "Strict"}


# ------------------------------------------------------------------ mozlz4

class ErroreLz4(ValueError):
    pass


def lz4_blocco(dati: bytes, dimensione: int) -> bytes:
    """Decomprime un blocco LZ4 (senza intestazione di frame) di `dimensione` byte attesi.

    Controlla ogni limite: letture oltre la fine, offset a zero o prima dell'inizio, uscita oltre la dimensione dichiarata.
    """
    if dimensione < 0 or dimensione > MAX_JSON:
        raise ErroreLz4(f"dimensione dichiarata non ammessa: {dimensione}")
    out = bytearray()
    i, n = 0, len(dati)
    while i < n:
        token = dati[i]
        i += 1
        lett = token >> 4
        if lett == 15:
            while True:
                if i >= n:
                    raise ErroreLz4("lunghezza dei letterali troncata")
                b = dati[i]
                i += 1
                lett += b
                if b != 255:
                    break
        if i + lett > n:
            raise ErroreLz4("letterali oltre la fine dei dati")
        out += dati[i:i + lett]
        i += lett
        if len(out) > dimensione:
            raise ErroreLz4("uscita oltre la dimensione dichiarata")
        if i >= n:
            break                                    # l'ultima sequenza ha solo letterali
        if i + 2 > n:
            raise ErroreLz4("offset troncato")
        off = dati[i] | (dati[i + 1] << 8)
        i += 2
        if off == 0 or off > len(out):
            raise ErroreLz4("offset di copia non valido")
        lung = token & 15
        if lung == 15:
            while True:
                if i >= n:
                    raise ErroreLz4("lunghezza della copia troncata")
                b = dati[i]
                i += 1
                lung += b
                if b != 255:
                    break
        lung += 4
        if len(out) + lung > dimensione:
            raise ErroreLz4("uscita oltre la dimensione dichiarata")
        inizio = len(out) - off
        if off >= lung:
            out += out[inizio:inizio + lung]
        else:                                        # copia che si sovrappone: si ripete il tratto
            for k in range(lung):
                out.append(out[inizio + k])
    if len(out) != dimensione:
        raise ErroreLz4(f"dimensione ottenuta {len(out)} diversa da quella dichiarata {dimensione}")
    return bytes(out)


def leggi_mozlz4(dati: bytes) -> bytes:
    """Il contenuto di un file mozlz4 (`mozLz40\\0` + dimensione LE + blocco LZ4)."""
    if dati[:8] != MAGIC_MOZLZ4:
        raise ErroreLz4("intestazione mozLz40 assente")
    if len(dati) < 12:
        raise ErroreLz4("file troncato")
    dim = int.from_bytes(dati[8:12], "little")
    return lz4_blocco(dati[12:], dim)


def carica_json(percorso: Path):
    """JSON di un file (semplice o mozlz4)."""
    if percorso.stat().st_size > MAX_JSON:
        raise ValueError("file troppo grande")
    dati = percorso.read_bytes()
    if dati[:8] == MAGIC_MOZLZ4:
        dati = leggi_mozlz4(dati)
    return json.loads(dati.decode("utf-8"))


# ------------------------------------------------------------------ conversioni

def _us(v):
    """PRTime (microsecondi) -> Istante."""
    return tempo.da_epoch_us(v) if isinstance(v, int) and not isinstance(v, bool) else None


def _ms(v):
    return tempo.da_epoch_ms(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _scadenza(v):
    """`expiry` dei cookie: secondi, o millisecondi nelle versioni recenti (valore enorme)."""
    if not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
        return None
    return tempo.da_epoch_ms(int(v)) if v > 100_000_000_000 else tempo.da_epoch(v)


def percorso_da_uri(uri: str | None) -> str | None:
    """`file:///C:/x/y.zip` -> `C:/x/y.zip`; `file:///home/u/y` -> `/home/u/y`. Altro: restituito com'è."""
    if not uri:
        return None
    if not uri.lower().startswith("file:"):
        return uri
    p = unquote(urlsplit(uri).path)
    if len(p) > 2 and p[0] == "/" and p[2] == ":":
        p = p[1:]
    return p or None


def _vuoto(v):
    return None if v in ("", None) else v


# ------------------------------------------------------------------ lettura dei database (con WAL)

class Database:
    """Un database SQLite del profilo aperto in sola lettura; legge il WAL su copia temporanea se serve."""

    def __init__(self, percorso: Path, caso, es, sorgente_id):
        self.percorso = percorso
        self._tmp = None
        wal = percorso.with_name(percorso.name + "-wal")
        if wal.exists() and wal.stat().st_size > 0:
            self._tmp = tempfile.mkdtemp(prefix="firefox_wal_", dir=caso.cartella_log)
            base = Path(self._tmp) / percorso.name
            shutil.copy2(percorso, base)
            for suff in ("-wal", "-shm"):
                acc = percorso.with_name(percorso.name + suff)
                if acc.exists():
                    shutil.copy2(acc, base.with_name(base.name + suff))
            self.con = casodb.apri_sqlite_sola_lettura(base, immutabile=False)
            es.avviso(f"{percorso.name}: WAL non vuoto, letto su copia temporanea (database+WAL)",
                      sorgente_id=sorgente_id, dove=percorso.name)
        else:
            self.con = casodb.apri_sqlite_sola_lettura(percorso, immutabile=True)

    def tabelle(self) -> set[str]:
        return {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def colonne(self, tabella: str) -> set[str]:
        return {r[1] for r in self.con.execute(f"PRAGMA table_info('{tabella}')")}

    def sel(self, tabella: str, alias: str, colonne: list[str]) -> str:
        """Elenco SELECT `alias.colonna AS colonna`, con NULL per le colonne assenti dalla tabella."""
        presenti = self.colonne(tabella)
        return ", ".join(f"{alias}.{c} AS {c}" if c in presenti else f"NULL AS {c}" for c in colonne)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        try:
            self.con.close()
        finally:
            if self._tmp:
                shutil.rmtree(self._tmp, ignore_errors=True)


# ------------------------------------------------------------------ campi

def _coda():
    return [Campo("Browser", "testo", descrizione="Firefox, Firefox Android o Tor Browser, dal percorso (campo nostro)"),
            Campo("Profilo", "testo", descrizione="nome della cartella del profilo (campo nostro)")]


def _campi_history():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Last Visited" + UTC, "data", ruolo="data_evento"),
            Campo("Title", "testo", ruolo="titolo"),
            Campo("Visit Count", "intero", ruolo="conteggio"),
            Campo("Typed Count", "intero", ruolo="conteggio", descrizione="moz_places.typed: 1 se digitato almeno una volta"),
            Campo("Hidden", "intero", descrizione="1 = non mostrata nella cronologia (campo nostro)"),
            Campo("Frecency", "intero", descrizione="punteggio di frequenza/recenza (campo nostro)"),
            Campo("Description", "testo", descrizione="descrizione della pagina, schemi recenti (campo nostro)")] + _coda()


def _campi_visits():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Date Visited" + UTC, "data", ruolo="data_evento"),
            Campo("Transition Type", "testo", descrizione="visit_type: Link, Typed, Bookmark, Embed, Redirect, Download, Reload"),
            Campo("Title", "testo", ruolo="titolo", descrizione="campo nostro"),
            Campo("Referrer URL", "testo", ruolo="url", descrizione="URL della visita di provenienza (from_visit; campo nostro)"),
            Campo("Visit Source Code", "intero", descrizione="colonna `source` degli schemi recenti, codice grezzo (campo nostro)"),
            Campo("Visit ID", "intero", in_impronta=False, descrizione="id della riga moz_historyvisits (campo nostro)"),
            Campo("From Visit ID", "intero", in_impronta=False, descrizione="id della visita di provenienza (campo nostro)")] + _coda()


def _campi_bookmarks():
    return [Campo("Title", "testo", ruolo="titolo"),
            Campo("URL", "testo", ruolo="url"),
            Campo("Type", "testo", descrizione="Bookmark, Folder o Separator"),
            Campo("Date Added" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Modified" + UTC, "data", ruolo="data_modifica"),
            Campo("Folder", "testo", descrizione="titolo della cartella che lo contiene (le radici hanno il nome standard)"),
            Campo("Position", "intero"),
            Campo("GUID", "testo", in_impronta=False)] + _coda()


def _campi_downloads():
    return [Campo("File Name", "testo", ruolo="nome_file"),
            Campo("Download Source", "testo", ruolo="url"),
            Campo("Start Time" + UTC, "data", ruolo="data_evento", descrizione="data dell'annotazione di destinazione"),
            Campo("End Time" + UTC, "data", ruolo="data_evento"),
            Campo("Saved To", "testo", ruolo="percorso"),
            Campo("State", "testo"),
            Campo("File Size (Bytes)", "intero", ruolo="dimensione"),
            Campo("File Deleted", "testo", descrizione="Yes se i metadati dicono che il file è stato eliminato (campo nostro)"),
            Campo("Title", "testo", ruolo="titolo", descrizione="titolo della pagina dell'URL (campo nostro)")] + _coda()


def _campi_cookies():
    # nessun campo "Value": il valore non si legge mai
    return [Campo("Host", "testo", ruolo="host"),
            Campo("Name", "testo"),
            Campo("Accessed" + UTC, "data", ruolo="data_accesso"),
            Campo("Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Expiration" + UTC, "data", ruolo="data_scadenza"),
            Campo("Path", "testo", ruolo="percorso"),
            Campo("Is Secure", "intero", descrizione="campo nostro"),
            Campo("Is HttpOnly", "intero", descrizione="campo nostro"),
            Campo("SameSite", "testo", descrizione="None/Lax/Strict (campo nostro)"),
            Campo("Origin Attributes", "testo",
                  descrizione="contenitore, navigazione privata, dominio di primo livello isolato (campo nostro)")] + _coda()


def _campi_form():
    return [Campo("Name", "testo", descrizione="nome del campo del modulo"),
            Campo("Date Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Used" + UTC, "data", ruolo="data_accesso"),
            Campo("Value", "testo", descrizione="testo digitato nel campo"),
            Campo("Count", "intero", ruolo="conteggio")] + _coda()


def _campi_favicons():
    return [Campo("Page URL", "testo", ruolo="url"),
            Campo("Icon URL", "testo", ruolo="url"),
            Campo("Expiration" + UTC, "data", ruolo="data_scadenza"),
            Campo("Width", "intero")] + _coda()


def _campi_logins():
    # nessun campo per nome utente e password: sono cifrati e non si leggono
    return [Campo("URL", "testo", ruolo="url", descrizione="hostname del sito"),
            Campo("Form Action URL", "testo", ruolo="url"),
            Campo("HTTP Realm", "testo"),
            Campo("Username Field", "testo", descrizione="nome del campo HTML del nome utente (non il nome utente)"),
            Campo("Password Field", "testo", descrizione="nome del campo HTML della password (non la password)"),
            Campo("Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Login" + UTC, "data", ruolo="data_accesso"),
            Campo("Modified" + UTC, "data", ruolo="data_modifica", descrizione="ultimo cambio della password"),
            Campo("Times Used", "intero", ruolo="conteggio"),
            Campo("GUID", "testo", in_impronta=False),
            Campo("Credenziali", "testo", descrizione="sempre 'cifrate, non lette' (campo nostro)")] + _coda()


def _campi_sessioni():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Title", "testo", ruolo="titolo"),
            Campo("Last Accessed" + UTC, "data", ruolo="data_accesso", descrizione="ultimo accesso alla scheda"),
            Campo("Stato", "testo", descrizione="Aperta, Chiusa (scheda chiusa) o Finestra chiusa"),
            Campo("Finestra", "intero", descrizione="numero d'ordine nel file, da 1"),
            Campo("Scheda", "intero", descrizione="numero d'ordine nella finestra, da 1"),
            Campo("Voce", "intero", descrizione="posizione nella cronologia della scheda, da 1"),
            Campo("Voce corrente", "intero", descrizione="1 se è la voce mostrata dalla scheda"),
            Campo("Chiusa il" + UTC, "data", ruolo="data_evento", descrizione="closedAt delle schede chiuse"),
            Campo("Testo digitato nella barra", "testo", ruolo="url", descrizione="userTypedValue, non ancora caricato"),
            Campo("Sessione avviata" + UTC, "data", in_impronta=False),
            Campo("Sessione aggiornata" + UTC, "data", in_impronta=False),
            Campo("File di sessione", "testo", in_impronta=False)] + _coda()


# ------------------------------------------------------------------ lettori (chiave, valori, posizione, valore_posizione, scostamento)

def leggi_places(db: Database, es, sid):
    tab = db.tabelle()
    if "moz_places" not in tab:
        es.avviso("places.sqlite senza moz_places", sorgente_id=sid, dove=db.percorso.name)
        return
    sp = db.sel("moz_places", "p", ["id", "url", "title", "visit_count", "typed", "hidden", "frecency",
                                    "last_visit_date", "description"])
    for r in db.con.execute(f"SELECT {sp} FROM moz_places p"):
        yield ("history", {"URL": r["url"], "Last Visited" + UTC: _us(r["last_visit_date"]), "Title": r["title"],
                           "Visit Count": r["visit_count"], "Typed Count": r["typed"], "Hidden": r["hidden"] or None,
                           "Frecency": r["frecency"], "Description": r["description"]},
               "tabella_riga", f"moz_places(id: {r['id']})", r["id"])
    if "moz_historyvisits" in tab:
        sv = db.sel("moz_historyvisits", "v", ["id", "from_visit", "place_id", "visit_date", "visit_type", "source"])
        for r in db.con.execute(
                f"SELECT {sv}, p.url AS url, p.title AS title, pf.url AS referrer "
                "FROM moz_historyvisits v LEFT JOIN moz_places p ON p.id = v.place_id "
                "LEFT JOIN moz_historyvisits f ON f.id = v.from_visit AND v.from_visit > 0 "
                "LEFT JOIN moz_places pf ON pf.id = f.place_id"):
            t = r["visit_type"]
            yield ("visits", {"URL": r["url"], "Date Visited" + UTC: _us(r["visit_date"]),
                              "Transition Type": None if t is None else _VISITA.get(t, f"Codice {t}"),
                              "Title": r["title"], "Referrer URL": r["referrer"],
                              "Visit Source Code": r["source"], "Visit ID": r["id"],
                              "From Visit ID": r["from_visit"] or None},
                   "tabella_riga", f"moz_historyvisits(id: {r['id']})", r["id"])
    if "moz_bookmarks" in tab:
        sb = db.sel("moz_bookmarks", "b", ["id", "type", "fk", "parent", "position", "title", "dateAdded",
                                           "lastModified", "guid"])
        url = "p.url AS url" if "moz_places" in tab else "NULL AS url"
        gp = db.sel("moz_bookmarks", "pb", ["title", "guid"]).replace(" AS title", " AS ptitle").replace(" AS guid", " AS pguid")
        for r in db.con.execute(
                f"SELECT {sb}, {url}, {gp} FROM moz_bookmarks b "
                "LEFT JOIN moz_places p ON p.id = b.fk LEFT JOIN moz_bookmarks pb ON pb.id = b.parent"):
            titolo = r["title"] or _RADICI.get(r["guid"])
            cartella = r["ptitle"] or _RADICI.get(r["pguid"])
            t = r["type"]
            yield ("bookmarks", {"Title": titolo, "URL": r["url"],
                                 "Type": None if t is None else _TIPO_SEGNALIBRO.get(t, f"Codice {t}"),
                                 "Date Added" + UTC: _us(r["dateAdded"]),
                                 "Last Modified" + UTC: _us(r["lastModified"]),
                                 "Folder": cartella, "Position": r["position"], "GUID": r["guid"]},
                   "tabella_riga", f"moz_bookmarks(id: {r['id']})", r["id"])
    if "moz_annos" in tab and "moz_anno_attributes" in tab:
        yield from _download(db)
    if "moz_favicons" in tab and "favicon_id" in db.colonne("moz_places"):         # schema vecchio
        sf = db.sel("moz_favicons", "f", ["id", "url", "expiration"])
        for r in db.con.execute(f"SELECT {sf}, p.url AS pagina FROM moz_places p JOIN moz_favicons f ON f.id = p.favicon_id"):
            yield ("favicons", {"Page URL": r["pagina"], "Icon URL": r["url"],
                                "Expiration" + UTC: _us(r["expiration"])},
                   "tabella_riga", f"moz_favicons(id: {r['id']})", r["id"])


def _download(db: Database):
    """Un download per URL, dalle annotazioni `downloads/destinationFileURI`, `destinationFileName`, `metaData`."""
    sa = db.sel("moz_annos", "a", ["id", "place_id", "content", "dateAdded"])
    voci: dict[int, dict] = {}
    for r in db.con.execute(
            f"SELECT {sa}, n.name AS nome, p.url AS url, {db.sel('moz_places', 'p', ['title']).replace(' AS title', ' AS ptitle')} "
            "FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
            "JOIN moz_places p ON p.id = a.place_id WHERE n.name LIKE 'downloads/%' ORDER BY a.id"):
        v = voci.setdefault(r["place_id"], {"url": r["url"], "titolo": r["ptitle"], "ann": r["id"]})
        v[r["nome"]] = r["content"]
        if r["nome"] == "downloads/destinationFileURI":
            v["inizio"] = r["dateAdded"]
        if r["dateAdded"]:
            v["inizio_min"] = min(v.get("inizio_min") or r["dateAdded"], r["dateAdded"])
    for place_id, v in voci.items():
        meta = {}
        if v.get("downloads/metaData"):
            try:
                m = json.loads(v["downloads/metaData"])
                meta = m if isinstance(m, dict) else {}
            except ValueError:
                meta = {}
        percorso = percorso_da_uri(v.get("downloads/destinationFileURI"))
        nome = v.get("downloads/destinationFileName") or (percorso.replace("\\", "/").rsplit("/", 1)[-1] if percorso else None)
        stato = meta.get("state")
        fine = meta.get("endTime")
        dim = meta.get("fileSize")
        yield ("downloads", {"File Name": nome, "Download Source": v["url"],
                             "Start Time" + UTC: _us(v.get("inizio") or v.get("inizio_min")),
                             "End Time" + UTC: _ms(fine), "Saved To": percorso,
                             "State": None if not isinstance(stato, int) else _STATO_DOWNLOAD.get(stato, f"Codice {stato}"),
                             "File Size (Bytes)": dim if isinstance(dim, int) and not isinstance(dim, bool) else None,
                             "File Deleted": "Yes" if meta.get("deleted") is True else None,
                             "Title": v["titolo"]},
               "tabella_riga", f"moz_annos(place_id: {place_id})", v["ann"])


def leggi_cookies(db: Database, es, sid):
    if "moz_cookies" not in db.tabelle():
        return
    # SELECT esplicita: la colonna `value` non viene mai letta
    sc = db.sel("moz_cookies", "c", ["id", "host", "name", "path", "expiry", "lastAccessed", "creationTime",
                                     "isSecure", "isHttpOnly", "sameSite", "originAttributes"])
    for r in db.con.execute(f"SELECT {sc} FROM moz_cookies c"):
        ss = r["sameSite"]
        yield ("cookies", {"Host": r["host"], "Name": r["name"], "Accessed" + UTC: _us(r["lastAccessed"]),
                           "Created" + UTC: _us(r["creationTime"]), "Expiration" + UTC: _scadenza(r["expiry"]),
                           "Path": r["path"], "Is Secure": r["isSecure"], "Is HttpOnly": r["isHttpOnly"],
                           "SameSite": None if ss is None else _SAMESITE.get(ss, f"Codice {ss}"),
                           "Origin Attributes": _vuoto(r["originAttributes"])},
               "tabella_riga", f"moz_cookies(id: {r['id']})", r["id"])


def leggi_formhistory(db: Database, es, sid):
    if "moz_formhistory" not in db.tabelle():
        return
    sf = db.sel("moz_formhistory", "f", ["id", "fieldname", "value", "timesUsed", "firstUsed", "lastUsed"])
    for r in db.con.execute(f"SELECT {sf} FROM moz_formhistory f"):
        yield ("form", {"Name": r["fieldname"], "Date Created" + UTC: _us(r["firstUsed"]),
                        "Last Used" + UTC: _us(r["lastUsed"]), "Value": r["value"], "Count": r["timesUsed"]},
               "tabella_riga", f"moz_formhistory(id: {r['id']})", r["id"])


def leggi_favicons(db: Database, es, sid):
    tab = db.tabelle()
    if not {"moz_icons", "moz_pages_w_icons", "moz_icons_to_pages"} <= tab:
        return
    si = db.sel("moz_icons", "i", ["id", "icon_url", "width", "expire_ms"])       # `data` non si legge
    for r in db.con.execute(
            f"SELECT {si}, w.page_url AS pagina FROM moz_icons i JOIN moz_icons_to_pages m ON m.icon_id = i.id "
            "JOIN moz_pages_w_icons w ON w.id = m.page_id"):
        yield ("favicons", {"Page URL": r["pagina"], "Icon URL": r["icon_url"],
                            "Expiration" + UTC: _ms(r["expire_ms"]), "Width": r["width"] or None},
               "tabella_riga", f"moz_icons(id: {r['id']})", r["id"])


# ------------------------------------------------------------------ JSON: accessi e sessioni

def leggi_logins(percorso: Path, es, sid):
    j = carica_json(percorso)
    elenco = j.get("logins") if isinstance(j, dict) else None
    if not isinstance(elenco, list):
        raise ValueError("logins.json senza elenco `logins`")
    for i, e in enumerate(elenco):
        if not isinstance(e, dict):
            es.errore("voce di logins.json non valida", sorgente_id=sid, dove=f"logins[{i}]")
            continue
        # encryptedUsername / encryptedPassword non vengono letti
        yield ("logins", {"URL": e.get("hostname"), "Form Action URL": _vuoto(e.get("formSubmitURL")),
                          "HTTP Realm": _vuoto(e.get("httpRealm")),
                          "Username Field": _vuoto(e.get("usernameField")),
                          "Password Field": _vuoto(e.get("passwordField")),
                          "Created" + UTC: _ms(e.get("timeCreated")),
                          "Last Login" + UTC: _ms(e.get("timeLastUsed")),
                          "Modified" + UTC: _ms(e.get("timePasswordChanged")),
                          "Times Used": e.get("timesUsed") if isinstance(e.get("timesUsed"), int) else None,
                          "GUID": e.get("guid"), "Credenziali": "cifrate, non lette"},
               "membro", f"logins[{i}]", i)


def _voci_scheda(scheda: dict, comuni: dict, stato: str, chiusa_il, base: str, w: int, t: int):
    voci = scheda.get("entries")
    if not isinstance(voci, list):
        return
    indice = scheda.get("index")
    for k, e in enumerate(voci, start=1):
        if not isinstance(e, dict):
            continue
        corrente = k == (indice if isinstance(indice, int) else len(voci))
        yield dict(comuni, **{
            "URL": e.get("url"), "Title": e.get("title"),
            "Last Accessed" + UTC: _ms(scheda.get("lastAccessed")), "Stato": stato,
            "Finestra": w, "Scheda": t, "Voce": k, "Voce corrente": 1 if corrente else 0,
            "Chiusa il" + UTC: _ms(chiusa_il),
            "Testo digitato nella barra": _vuoto(scheda.get("userTypedValue")) if corrente else None,
        }), f"{base}.entries[{k}]", k


def leggi_sessione(percorso: Path, es, sid):
    j = carica_json(percorso)
    if not isinstance(j, dict):
        raise ValueError("sessione non è un oggetto JSON")
    sess = j.get("session") if isinstance(j.get("session"), dict) else {}
    comuni = {"Sessione avviata" + UTC: _ms(sess.get("startTime")),
              "Sessione aggiornata" + UTC: _ms(sess.get("lastUpdate")), "File di sessione": percorso.name}

    def finestra(win: dict, w: int, prefisso: str, stato_finestra: str | None):
        for t, s in enumerate(win.get("tabs") or [], start=1):
            if isinstance(s, dict):
                yield from _voci_scheda(s, comuni, stato_finestra or "Aperta", None, f"{prefisso}.tabs[{t}]", w, t)
        for t, c in enumerate(win.get("_closedTabs") or [], start=1):
            stato = c.get("state") if isinstance(c, dict) else None
            if isinstance(stato, dict):
                yield from _voci_scheda(stato, comuni, stato_finestra or "Chiusa", c.get("closedAt"),
                                        f"{prefisso}._closedTabs[{t}]", w, t)

    n = 0
    for w, win in enumerate(j.get("windows") or [], start=1):
        if isinstance(win, dict):
            for v, pos, k in finestra(win, w, f"windows[{w}]", None):
                n += 1
                yield "sessioni", v, "membro", pos, n
    for w, win in enumerate(j.get("_closedWindows") or [], start=1):
        if isinstance(win, dict):
            for v, pos, k in finestra(win, w, f"_closedWindows[{w}]", "Finestra chiusa"):
                n += 1
                yield "sessioni", v, "membro", pos, n


# ------------------------------------------------------------------ quale lettore per quale file

# nome del file -> chiave interna -> (suffisso del tipo, fabbrica dei campi)
TIPI = {
    "history": ("Web History", _campi_history), "visits": ("Web Visits", _campi_visits),
    "bookmarks": ("Bookmarks", _campi_bookmarks), "downloads": ("Downloads", _campi_downloads),
    "cookies": ("Cookies", _campi_cookies), "form": ("Form History", _campi_form),
    "favicons": ("FavIcons", _campi_favicons), "logins": ("Logins", _campi_logins),
    "sessioni": ("Sessioni", _campi_sessioni),
}
SQLITE = {"places.sqlite": leggi_places, "cookies.sqlite": leggi_cookies,
          "formhistory.sqlite": leggi_formhistory, "favicons.sqlite": leggi_favicons}


def tipo_file(percorso: Path) -> str | None:
    """'sqlite', 'logins', 'sessione' oppure None se non è un file di questo parser."""
    nome = percorso.name.lower()
    if nome in SQLITE:
        return "sqlite"
    if nome in ("logins.json", "logins-backup.json"):
        return "logins"
    if nome in ("sessionstore.js", "sessionstore.jsonlz4", "sessionstore.json", "sessionstore.baklz4"):
        return "sessione"
    if percorso.parent.name.lower() == "sessionstore-backups" and (
            nome.endswith((".jsonlz4", ".baklz4", ".js", ".json", ".bak")) or nome.startswith("upgrade.jsonlz4")):
        return "sessione"
    return None


PACCHETTI_ANDROID = ("org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix")


def browser_del_percorso(percorso: Path) -> str:
    p = str(percorso).replace("\\", "/").lower()
    if "torbrowser" in p:
        return "Tor Browser"
    if any(f"/{c}/files/" in p or f"/{c}/databases/" in p for c in PACCHETTI_ANDROID):
        return "Firefox Android"
    return "Firefox"


def profilo_del_percorso(percorso: Path) -> str:
    cartella = percorso.parent
    if cartella.name.lower() == "sessionstore-backups":
        cartella = cartella.parent
    return cartella.name


# ------------------------------------------------------------------ elabora

def elabora(caso, es, file, args):
    cache: dict[str, object] = {}

    def tipo_per(chiave):
        if chiave not in cache:
            suffisso, fabbrica = TIPI[chiave]
            cache[chiave] = caso.definisci_tipo(f"Firefox {suffisso}", "Web Related", fabbrica(), parser="firefox",
                                                descrizione=f"Firefox/Gecko: {suffisso} dal profilo")
        return cache[chiave]

    for percorso in file:
        genere = tipo_file(percorso)
        if genere is None:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        coda = {"Browser": browser_del_percorso(percorso), "Profilo": profilo_del_percorso(percorso)}
        try:
            if genere == "sqlite":
                with Database(percorso, caso, es, sid) as db:
                    _scrivi(es, tipo_per, SQLITE[percorso.name.lower()](db, es, sid), sid, coda, percorso.name)
            else:
                lettore = leggi_logins if genere == "logins" else leggi_sessione
                _scrivi(es, tipo_per, lettore(percorso, es, sid), sid, coda, percorso.name)
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


def _scrivi(es, tipo_per, gen, sid, coda, nome_file):
    for chiave, valori, pos, valpos, scost in gen:
        try:
            es.hit(tipo_per(chiave), dict(valori, **coda), sid, posizione=pos, valore_posizione=valpos, scostamento=scost)
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("record non scritto", sorgente_id=sid, dove=f"{nome_file}:{valpos}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
