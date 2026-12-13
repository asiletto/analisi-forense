# /// script
# requires-python = ">=3.11"
# dependencies = ["pycryptodome>=3.20", "regipy>=6"]
# ///
"""Parser dei database SQLite dei profili dei browser Chromium (Chrome ed Edge).

    uv run sqlite_browser.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N] [--password SEGRETO]

Legge i database del profilo (sono SQLite, ammessi all'estrazione: non sono eseguibili) e
produce un hit per record. Un file solo = un parser: lo stesso script gestisce History,
Web Data, Cookies, Favicons, Top Sites, Shortcuts, Network Action Predictor, e distingue
Chrome da Edge (e da Samsung Internet) dal percorso. I file sono in Users/<utente>/AppData/Local/{Google/Chrome,
Microsoft/Edge}/User Data/<profilo>/. Su Android (partizione /data) stanno in
data/data/{com.android.chrome,com.chrome.beta,com.microsoft.emmx}/app_chrome/Default/ e, per Samsung Internet
(Chromium, etichetta "Samsung Internet"), in data/data/com.sec.android.app.sbrowser[.beta]/app_sbrowser/Default/.

Tipi prodotti (nomi dello strumento di riferimento), con prefisso "Chrome " o "Edge ":
  Web History          (urls)                  Web Visits         (visits + urls)
  Downloads            (downloads)             Keyword Search Terms (keyword_search_terms + urls)
  Cookies              (cookies)               Autofill           (autofill)
  Autofill Profiles    (autofill_profiles/addresses)              FavIcons (favicons)
  Top Sites            (top_sites)             Shortcuts          (omni_box_shortcuts)
Più il tipo nostro "<Browser> Network Action Predictor" (gruppo Nostri).

Le PASSWORD (logins) sono in credenziali_browser.py; qui si decifrano i COOKIE.

Decifratura dei cookie. Il valore cifrato (colonna encrypted_value) si decifra con la catena
DPAPI del modulo di supporto lib/dpapi.py (la stessa di credenziali_browser.py): v10/v11 con
la chiave AES dell'utente (Local State + master key DPAPI), v20/App-Bound con la chiave del
browser (bootkey, chiave LSA, DPAPI_SYSTEM, master key di sistema, chiavi KSP), i blob DPAPI
con le master key dell'utente. Il chiaro delle v20 porta 32 byte di hash del dominio davanti
al valore: si tolgono. Serve il segreto dell'utente (--password o --hash-nt, oppure la chiave
password_utente del caso) per le master key utente, e il materiale di sistema (ausiliari
SAM/SYSTEM/SECURITY) per le v20. Il valore decifrato è SENSIBILE: va nel campo "Value"
solo se decifrato, con etichetta "sensibile"; quando non si decifra, "Value" resta vuoto e
il campo nostro "Stato decifratura" dice perché. La preparazione avviene solo se un file
Cookies ha valori cifrati, una volta per profilo (cartella User Data) e una volta sola per
il materiale di sistema. Le carte di pagamento di Web Data NON si decifrano qui.

Date. Tutte le date Chromium sono WebKit (microsecondi dal 1601, UTC): nessuna in ora locale.

WAL. `casodb.apri_sqlite_sola_lettura` non legge il WAL. Se accanto al database c'è un
`-wal` non vuoto, database e WAL vengono copiati in una cartella temporanea del caso, letti
lì (mai scrivendo in estratti/) e cancellati; viene registrato un avviso.

Limiti rispetto allo strumento di riferimento: le miniature/icone (Attachment) non si salvano (non si salvano
contenuti). Le voci ricavate per carving dallo spazio non allocato non sono replicate.
Autofill Profiles: lo schema recente (tabella `addresses` + `address_type_tokens`) è letto
in modo ridotto (etichetta e data); lo schema vecchio (`autofill_profiles`) per intero.
Estensioni, segnalibri e preferenze sono in file JSON non estraibili: vedi flusso_browser.py.
I file "Extension Cookies" e "Safe Browsing Cookies" (stesso formato) non sono in ingresso
in parser.toml e non vengono letti.
"""
import argparse
import sys
import tempfile
import shutil
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo, Posizione      # noqa: E402

import dpapi                  # noqa: E402  catena di decifratura DPAPI e v20 (modulo di supporto in lib/)

VERSIONE = "2.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# ------------------------------------------------------------------ tipi di transizione e sorgente (Chromium)
_TRANSIZIONE = {
    0: "Link", 1: "Typed", 2: "Auto Bookmark", 3: "Auto Subframe", 4: "Manual Subframe",
    5: "Generated", 6: "Start Page", 7: "Form Submit", 8: "Reload", 9: "Keyword", 10: "Keyword Generated",
}
_VISIT_SOURCE = {0: "Synced", 1: "Browsed", 2: "Extension", 3: "Firefox Imported", 4: "IE Imported", 5: "Safari Imported"}


def transizione_testo(t: int | None) -> str | None:
    if t is None:
        return None
    nome = _TRANSIZIONE.get(t & 0xFF)
    qualif = []
    if t & 0x01000000:
        qualif.append("Forward Back")
    if t & 0x02000000:
        qualif.append("From Address Bar")
    if t & 0x10000000:
        qualif.append("Chain Start")
    if t & 0x20000000:
        qualif.append("Chain End")
    if nome is None:
        return f"0x{t:08X}"
    return nome + (" (" + ", ".join(qualif) + ")" if qualif else "")


def prefisso_cifratura(blob) -> str | None:
    """Il prefisso di un valore cifrato Chromium: 'v10'/'v11' (AES-GCM), 'v20' (App-Bound), 'DPAPI' (blob DPAPI)."""
    if not blob:
        return None
    b = bytes(blob)
    if b[:3] in (b"v10", b"v11", b"v20"):
        return b[:3].decode("ascii")
    if b[:5] == b"DPAPI":
        return "DPAPI"
    if b[:4] == b"\x01\x00\x00\x00":           # blob DPAPI grezzo
        return "DPAPI"
    return "altro"


# ------------------------------------------------------------------ decifratura dei cookie (catena in lib/dpapi.py)

class DecifratoreCookie:
    """La catena di decifratura dei cookie (modulo lib/dpapi.py). Il materiale (Local State,
    master key, chiavi) si prepara solo se serve, una volta per profilo (cartella User Data,
    condivisa dai file Cookies dello stesso profilo); quello di sistema per le v20 una volta
    sola per elaborazione."""

    def __init__(self, caso, es, args):
        self.caso, self.es = caso, es
        self.segreti, self.sid_utente, hash_nt = dpapi.ricava_segreti(caso, args, es)
        if not self.sid_utente:
            self.sid_utente = dpapi._sid_da_protect(caso)
        if hash_nt:
            es.avviso(f"hash NT dell'utente (RID {args.rid}) ricavato dal SAM: {len(hash_nt)//2} byte "
                      "(usabile per le master key utente; il valore non viene salvato)", dove="SAM")
        self.v20_sistema = None            # (master key di sistema, chiavi KSP, nota): una volta per elaborazione
        self.profili: dict[tuple, dict] = {}

    def per_profilo(self, percorso: Path, sid) -> dict:
        """Il materiale di decifratura del profilo che contiene il file Cookies (con cache)."""
        ud = dpapi._cartella_user_data(percorso)
        if ud is not None:
            chiave = ("disco", str(ud))
        else:
            chiave = ("volume", dpapi.base_user_data_volume(self.caso, sid) or str(percorso))
        if chiave not in self.profili:
            self.profili[chiave] = self._prepara(percorso, sid)
        return self.profili[chiave]

    def _prepara(self, percorso: Path, sid) -> dict:
        try:
            ls = dpapi.carica_local_state(percorso, self.caso, self.es, sid)
            mkeys = dpapi.carica_masterkeys(percorso, self.caso, self.es, sid, self.sid_utente)
            esito_sblocco = dpapi.sblocca_masterkeys(mkeys, self.sid_utente, self.segreti, self.es) if mkeys else None
            chiave_aes, stato_v20 = (dpapi.chiave_aes_da_local_state(ls, mkeys, self.es) if ls
                                     else (None, "Local State assente"))
            chiave_v20 = None
            if ls and (ls.get("os_crypt") or {}).get("app_bound_encrypted_key"):
                if self.v20_sistema is None:                     # materiale di sistema: una volta per elaborazione
                    self.v20_sistema = dpapi.prepara_v20_sistema(self.caso, self.es, percorso)
                mks_sistema, chiavi_ksp, nota_sistema = self.v20_sistema
                if mks_sistema:
                    chiave_v20, stato_v20 = dpapi.chiave_browser_v20(ls, mks_sistema, mkeys, chiavi_ksp)
                else:
                    stato_v20 = nota_sistema
            return {"mkeys": mkeys, "chiave_aes": chiave_aes, "chiave_v20": chiave_v20,
                    "stato_v20": stato_v20, "esito_sblocco": esito_sblocco}
        except Exception as e:
            self.es.errore("preparazione della decifratura dei cookie non riuscita",
                           sorgente_id=sid, dove=percorso.name, eccezione=e)
            return {"mkeys": {}, "chiave_aes": None, "chiave_v20": None,
                    "stato_v20": "errore nella preparazione", "esito_sblocco": None}


def decifra_valore_cookie(m: dict, ev: bytes, cif: str) -> tuple[str | None, str]:
    """Decifra un encrypted_value con il materiale del profilo (vedi DecifratoreCookie).
    Restituisce (valore in chiaro o None, stato)."""
    if cif in ("v10", "v11"):
        if m["chiave_aes"]:
            chiaro = dpapi.decifra_aes_gcm(m["chiave_aes"], ev)
            if chiaro is not None:
                return chiaro.decode("utf-8", "replace"), f"decifrata ({cif})"
            return None, f"chiave {cif} presente ma decifratura fallita"
        return None, "chiave AES non disponibile: " + (m["esito_sblocco"] or "master key utente non sbloccata (segreto ignoto)")
    if cif == "v20":
        if m["chiave_v20"]:
            chiaro = dpapi.decifra_aes_gcm(m["chiave_v20"], ev)
            if chiaro is not None:
                chiaro = chiaro[32:] if len(chiaro) > 32 else chiaro     # 32 byte di hash del dominio davanti
                return (chiaro.decode("utf-8", "replace") or None), "decifrata (v20/App-Bound)"
            return None, "chiave v20 presente ma decifratura del valore fallita"
        return None, "v20/App-Bound non decifrabile: " + m["stato_v20"]
    # blob DPAPI (prefisso "DPAPI" o blob grezzo)
    pv = ev[5:] if ev[:5] == b"DPAPI" else ev
    dec = dpapi.decifra_blob_dpapi(pv, m["mkeys"]) if m["mkeys"] else None
    if dec is not None:
        return dec.decode("utf-8", "replace"), "decifrata (blob DPAPI)"
    return None, "blob DPAPI: master key utente non sbloccata"


# ------------------------------------------------------------------ lettura dei database (con WAL)

class Database:
    """Un database SQLite del profilo aperto in sola lettura; legge il WAL su copia temporanea se serve."""

    def __init__(self, percorso: Path, caso, es, sorgente_id):
        self.percorso = percorso
        self._tmp = None
        wal = percorso.with_name(percorso.name + "-wal")
        if wal.exists() and wal.stat().st_size > 0:
            # copia database (+ -wal, -shm) in una cartella temporanea del caso e legge lì
            self._tmp = tempfile.mkdtemp(prefix="browser_wal_", dir=caso.cartella_log)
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
        try:
            return {r[1] for r in self.con.execute(f"PRAGMA table_info('{tabella}')")}
        except Exception:
            return set()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        try:
            self.con.close()
        finally:
            if self._tmp:
                shutil.rmtree(self._tmp, ignore_errors=True)


# ------------------------------------------------------------------ definizioni dei campi (per famiglia)

def _campi_web_history():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Last Visited" + UTC, "data", ruolo="data_evento"),
            Campo("Title", "testo", ruolo="titolo"),
            Campo("Visit Count", "intero", ruolo="conteggio"),
            Campo("Typed Count", "intero", ruolo="conteggio"),
            Campo("Hidden", "intero", descrizione="1 = non mostrata nella cronologia (campo nostro)")]


def _campi_web_visits():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Date Visited" + UTC, "data", ruolo="data_evento"),
            Campo("Typed Count", "intero", ruolo="conteggio"),
            Campo("Transition Type", "testo"),
            Campo("Visit Source", "testo"),
            Campo("Visit Duration (Seconds)", "reale", descrizione="durata della visita (campo nostro)"),
            Campo("Referrer URL", "testo", ruolo="url", descrizione="URL della visita di provenienza (campo nostro)"),
            Campo("Visit ID", "intero", in_impronta=False, descrizione="id della riga visits (campo nostro)"),
            Campo("From Visit ID", "intero", in_impronta=False, descrizione="id della visita di provenienza (campo nostro)")]


def _campi_downloads():
    return [Campo("File Name", "testo", ruolo="nome_file"),
            Campo("Download Source", "testo", ruolo="url", descrizione="URL di origine (ultimo della catena)"),
            Campo("Redirect URL", "testo", ruolo="url", descrizione="primo URL della catena, se diverso"),
            Campo("Start Time" + UTC, "data", ruolo="data_evento"),
            Campo("End Time" + UTC, "data", ruolo="data_evento"),
            Campo("Saved To", "testo", ruolo="percorso"),
            Campo("State", "testo"),
            Campo("Opened", "testo"),
            Campo("Bytes Downloaded", "intero", ruolo="dimensione"),
            Campo("File Size (Bytes)", "intero", ruolo="dimensione"),
            Campo("Tab URL", "testo", ruolo="url", descrizione="scheda da cui è partito (campo nostro)"),
            Campo("MIME Type", "testo", descrizione="campo nostro"),
            Campo("Danger Type", "intero", descrizione="classificazione di rischio di Chromium (campo nostro)"),
            Campo("Last Access" + UTC, "data", ruolo="data_accesso", descrizione="campo nostro")]


def _campi_keyword():
    return [Campo("Keyword Search Term", "testo", ruolo="termine_ricerca"),
            Campo("URL", "testo", ruolo="url"),
            Campo("Last Visited" + UTC, "data", ruolo="data_evento")]


def _campi_cookies():
    return [Campo("Host", "testo", ruolo="host"),
            Campo("Name", "testo"),
            Campo("Value", "testo", descrizione="SENSIBILE: valore in chiaro se presente, o decifrato se possibile"),
            Campo("Accessed" + UTC, "data", ruolo="data_accesso"),
            Campo("Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Expiration" + UTC, "data", ruolo="data_scadenza"),
            Campo("Path", "testo", ruolo="percorso"),
            Campo("Is Secure", "intero", descrizione="campo nostro"),
            Campo("Is HttpOnly", "intero", descrizione="campo nostro"),
            Campo("Is Persistent", "intero", descrizione="campo nostro"),
            Campo("Source Port", "intero", descrizione="campo nostro"),
            Campo("Cifratura", "testo", in_impronta=False,
                  descrizione="prefisso del valore cifrato quando il valore non è in chiaro (v10/v11/v20/DPAPI; campo nostro)"),
            Campo("Stato decifratura", "testo", in_impronta=False,
                  descrizione="esito della decifratura del valore cifrato, con il motivo se non decifrabile (campo nostro)")]


def _campi_autofill():
    return [Campo("Name", "testo"),
            Campo("Value", "testo"),
            Campo("Date Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Used" + UTC, "data", ruolo="data_accesso"),
            Campo("Count", "intero", ruolo="conteggio")]


def _campi_autofill_profiles():
    return [Campo("Name", "testo"),
            Campo("Email", "testo", ruolo="email"),
            Campo("Modified" + UTC, "data", ruolo="data_modifica"),
            Campo("Etichetta", "testo", in_impronta=False, descrizione="campo `label` dello schema recente (campo nostro)"),
            Campo("Use Count", "intero", ruolo="conteggio", descrizione="campo nostro")]


def _campi_favicons():
    return [Campo("Page URL", "testo", ruolo="url"),
            Campo("Icon URL", "testo", ruolo="url"),
            Campo("Last Updated" + UTC, "data", ruolo="data_modifica"),
            Campo("Width", "intero", in_impronta=False, descrizione="larghezza del bitmap (campo nostro)"),
            Campo("Height", "intero", in_impronta=False, descrizione="altezza del bitmap (campo nostro)")]


def _campi_top_sites():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Title", "testo", ruolo="titolo"),
            Campo("Rank", "intero")]


def _campi_shortcuts():
    return [Campo("Search Term", "testo", ruolo="termine_ricerca"),
            Campo("URL", "testo", ruolo="url"),
            Campo("Original Search Query", "testo", ruolo="termine_ricerca"),
            Campo("Last Access" + UTC, "data", ruolo="data_accesso"),
            Campo("Web Page Title", "testo", ruolo="titolo"),
            Campo("Times Used", "intero", ruolo="conteggio"),
            Campo("Transition Type", "testo"),
            Campo("Type", "intero")]


def _campi_nap():
    return [Campo("Termine digitato", "testo", ruolo="termine_ricerca", descrizione="user_text (campo nostro)"),
            Campo("URL", "testo", ruolo="url"),
            Campo("Numero di hit", "intero", ruolo="conteggio", descrizione="campo nostro"),
            Campo("Numero di miss", "intero", ruolo="conteggio", descrizione="campo nostro")]


# ------------------------------------------------------------------ lettori per famiglia (generano (valori, posizione))

def _w(us):
    return tempo.da_webkit(us)


def leggi_history(db: Database, es, sid):
    cols_u = db.colonne("urls")
    # Web History: una riga per url
    tipo = "history"
    for r in db.con.execute("SELECT id, url, title, visit_count, typed_count, last_visit_time, "
                            + ("hidden" if "hidden" in cols_u else "0 AS hidden") + " FROM urls"):
        yield ("history", {"URL": r["url"], "Title": r["title"], "Visit Count": r["visit_count"],
                           "Typed Count": r["typed_count"], "Last Visited" + UTC: _w(r["last_visit_time"]),
                           "Hidden": r["hidden"] or None},
               "tabella_riga", f"urls(id: {r['id']})", r["id"])
    # Web Visits: una riga per visita, unita a urls (e visit_source se c'è)
    sorgenti = {}
    if "visit_source" in db.tabelle():
        for r in db.con.execute("SELECT id, source FROM visit_source"):
            sorgenti[r["id"]] = r["source"]
    cols_v = db.colonne("visits")
    ext = "v.external_referrer_url" if "external_referrer_url" in cols_v else "NULL"
    dur = "v.visit_duration" if "visit_duration" in cols_v else "0"
    for r in db.con.execute(
            f"SELECT v.id AS vid, v.url AS uid, v.visit_time, v.from_visit, v.transition, {dur} AS dur, "
            f"{ext} AS extref, u.url AS url, u.typed_count FROM visits v JOIN urls u ON u.id = v.url"):
        src = sorgenti.get(r["vid"])
        yield ("visits", {"URL": r["url"], "Date Visited" + UTC: _w(r["visit_time"]),
                          "Typed Count": r["typed_count"], "Transition Type": transizione_testo(r["transition"]),
                          "Visit Source": _VISIT_SOURCE.get(src, "Browsed") if src is not None else "Browsed",
                          "Visit Duration (Seconds)": (r["dur"] / 1e6) if r["dur"] else None,
                          "Referrer URL": r["extref"] or None,
                          "Visit ID": r["vid"], "From Visit ID": r["from_visit"] or None},
               "tabella_riga", f"visits(id: {r['vid']})", r["vid"])
    # Downloads
    if "downloads" in db.tabelle():
        catene = {}
        if "downloads_url_chains" in db.tabelle():
            for r in db.con.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index"):
                catene.setdefault(r["id"], []).append(r["url"])
        cd = db.colonne("downloads")
        for r in db.con.execute("SELECT * FROM downloads"):
            catena = catene.get(r["id"], [])
            origine = catena[-1] if catena else (r["tab_url"] if "tab_url" in cd else None)
            redirect = catena[0] if len(catena) > 1 and catena[0] != origine else None
            tgt = r["target_path"] if "target_path" in cd else None
            nome = Path(tgt.replace("\\", "/")).name if tgt else None
            yield ("downloads", {
                "File Name": nome, "Download Source": origine, "Redirect URL": redirect,
                "Start Time" + UTC: _w(r["start_time"]) if "start_time" in cd else None,
                "End Time" + UTC: _w(r["end_time"]) if "end_time" in cd else None,
                "Saved To": tgt, "State": _stato_download(r["state"]) if "state" in cd else None,
                "Opened": ("Yes" if r["opened"] else "No") if "opened" in cd and r["opened"] is not None else None,
                "Bytes Downloaded": r["received_bytes"] if "received_bytes" in cd else None,
                "File Size (Bytes)": r["total_bytes"] if "total_bytes" in cd else None,
                "Tab URL": r["tab_url"] if "tab_url" in cd else None,
                "MIME Type": r["mime_type"] if "mime_type" in cd else None,
                "Danger Type": r["danger_type"] if "danger_type" in cd else None,
                "Last Access" + UTC: _w(r["last_access_time"]) if "last_access_time" in cd and r["last_access_time"] else None},
                "tabella_riga", f"downloads(id: {r['id']})", r["id"])
    # Keyword search terms
    if "keyword_search_terms" in db.tabelle():
        for r in db.con.execute("SELECT k.term, k.url_id, u.url, u.last_visit_time FROM keyword_search_terms k "
                                "JOIN urls u ON u.id = k.url_id"):
            yield ("keyword", {"Keyword Search Term": r["term"], "URL": r["url"],
                               "Last Visited" + UTC: _w(r["last_visit_time"])},
                   "tabella_riga", f"keyword_search_terms(url_id: {r['url_id']})", r["url_id"])


_STATI = {0: "In Progress", 1: "Download Complete", 2: "Download Cancelled", 3: "Download Interrupted", 4: "Download Interrupted"}


def _stato_download(s):
    return _STATI.get(s, str(s)) if s is not None else None


def leggi_cookies(db: Database, es, sid):
    # materiale di decifratura predisposto da elabora() quando il file ha valori cifrati
    materiale = getattr(db, "chiavi_cookie", None)
    for r in db.con.execute("SELECT rowid AS rid, * FROM cookies"):
        d = dict(r)
        val = d.get("value") or ""
        valore, cif, stato = val or None, None, None
        if not val:
            ev = d.get("encrypted_value")
            cif = prefisso_cifratura(ev)
            if cif in ("v10", "v11", "v20", "DPAPI") and materiale is not None:
                valore, stato = decifra_valore_cookie(materiale, bytes(ev), cif)
            elif cif:
                stato = "valore cifrato non decifrabile: materiale non disponibile"
        yield ("cookies", {
            "Host": d.get("host_key"), "Name": d.get("name"), "Value": valore,
            "Accessed" + UTC: _w(d.get("last_access_utc")), "Created" + UTC: _w(d.get("creation_utc")),
            "Expiration" + UTC: _w(d.get("expires_utc")), "Path": d.get("path"),
            "Is Secure": d.get("is_secure"), "Is HttpOnly": d.get("is_httponly"),
            "Is Persistent": d.get("is_persistent"), "Source Port": d.get("source_port"),
            "Cifratura": cif, "Stato decifratura": stato},
            "tabella_riga", f"cookies(rowid: {d['rid']})", d["rid"])


def leggi_web_data(db: Database, es, sid):
    tab = db.tabelle()
    if "autofill" in tab:
        for r in db.con.execute("SELECT rowid AS rid, name, value, date_created, date_last_used, count FROM autofill"):
            yield ("autofill", {"Name": r["name"], "Value": r["value"],
                                "Date Created" + UTC: tempo.da_epoch(r["date_created"]),
                                "Last Used" + UTC: tempo.da_epoch(r["date_last_used"]),
                                "Count": r["count"]},
                   "tabella_riga", f"autofill(rowid: {r['rid']})", r["rid"])
    # Autofill Profiles: schema vecchio
    if "autofill_profiles" in tab:
        nomi, email = {}, {}
        if "autofill_profile_names" in tab:
            for r in db.con.execute("SELECT guid, first_name, middle_name, last_name, full_name FROM autofill_profile_names"):
                nomi[r["guid"]] = r["full_name"] or " ".join(x for x in (r["first_name"], r["middle_name"], r["last_name"]) if x)
        if "autofill_profile_emails" in tab:
            for r in db.con.execute("SELECT guid, email FROM autofill_profile_emails"):
                email[r["guid"]] = r["email"]
        for r in db.con.execute("SELECT guid, date_modified, use_count FROM autofill_profiles"):
            yield ("autofill_profiles", {"Name": nomi.get(r["guid"]), "Email": email.get(r["guid"]),
                                         "Modified" + UTC: tempo.da_epoch(r["date_modified"]),
                                         "Use Count": r["use_count"]},
                   "tabella_riga", f"autofill_profiles(guid: {r['guid']})", None)
    elif "addresses" in tab:
        # schema recente: dati strutturati in address_type_tokens; qui si riporta label e data
        cols = db.colonne("addresses")
        sel = "guid, date_modified" + (", label" if "label" in cols else "") + (", use_count" if "use_count" in cols else "")
        for r in db.con.execute(f"SELECT {sel} FROM addresses"):
            d = dict(r)
            yield ("autofill_profiles", {"Etichetta": d.get("label"),
                                         "Modified" + UTC: tempo.da_epoch(d.get("date_modified")),
                                         "Use Count": d.get("use_count")},
                   "tabella_riga", f"addresses(guid: {d['guid']})", None)


def leggi_favicons(db: Database, es, sid):
    for r in db.con.execute(
            "SELECT m.page_url, f.url AS icon_url, b.last_updated, b.width, b.height "
            "FROM icon_mapping m JOIN favicons f ON f.id = m.icon_id "
            "LEFT JOIN favicon_bitmaps b ON b.icon_id = f.id"):
        yield ("favicons", {"Page URL": r["page_url"], "Icon URL": r["icon_url"],
                            "Last Updated" + UTC: _w(r["last_updated"]),
                            "Width": r["width"] or None, "Height": r["height"] or None},
               "tabella_riga", f"icon_mapping(page_url: {r['page_url'][:80]})", None)


def leggi_top_sites(db: Database, es, sid):
    if "top_sites" not in db.tabelle():
        return                                            # schema vecchio (tabella thumbnails) o file senza Top Sites
    for r in db.con.execute("SELECT url, url_rank, title FROM top_sites"):
        yield ("top_sites", {"URL": r["url"], "Title": r["title"], "Rank": r["url_rank"]},
               "tabella_riga", f"top_sites(url_rank: {r['url_rank']})", r["url_rank"])


def leggi_shortcuts(db: Database, es, sid):
    for r in db.con.execute("SELECT id, text, url, fill_into_edit, contents, transition, type, "
                            "last_access_time, number_of_hits FROM omni_box_shortcuts"):
        yield ("shortcuts", {"Search Term": r["text"], "URL": r["url"], "Original Search Query": r["fill_into_edit"],
                             "Web Page Title": r["contents"], "Transition Type": transizione_testo(r["transition"]),
                             "Type": r["type"], "Times Used": r["number_of_hits"],
                             "Last Access" + UTC: _w(r["last_access_time"])},
               "tabella_riga", f"omni_box_shortcuts(id: {r['id']})", None)


def leggi_nap(db: Database, es, sid):
    if "network_action_predictor" not in db.tabelle():
        return
    cols = db.colonne("network_action_predictor")
    if not {"user_text", "url"} <= cols:
        return
    nh = "number_of_hits" if "number_of_hits" in cols else "0"
    nm = "number_of_misses" if "number_of_misses" in cols else "0"
    for r in db.con.execute(f"SELECT id, user_text, url, {nh} AS nh, {nm} AS nm FROM network_action_predictor"):
        yield ("nap", {"Termine digitato": r["user_text"], "URL": r["url"],
                       "Numero di hit": r["nh"], "Numero di miss": r["nm"]},
               "tabella_riga", f"network_action_predictor(id: {r['id']})", None)


# ------------------------------------------------------------------ quale lettore per quale file

# nome del file -> (lettore, {chiave interna -> (suffisso del tipo, gruppo, fabbrica dei campi)})
FAMIGLIE = {
    "History": (leggi_history, {
        "history": ("Web History", "Web Related", _campi_web_history),
        "visits": ("Web Visits", "Web Related", _campi_web_visits),
        "downloads": ("Downloads", "Web Related", _campi_downloads),
        "keyword": ("Keyword Search Terms", "Web Related", _campi_keyword)}),
    "Cookies": (leggi_cookies, {"cookies": ("Cookies", "Web Related", _campi_cookies)}),
    "Web Data": (leggi_web_data, {
        "autofill": ("Autofill", "Web Related", _campi_autofill),
        "autofill_profiles": ("Autofill Profiles", "Web Related", _campi_autofill_profiles)}),
    "Favicons": (leggi_favicons, {"favicons": ("FavIcons", "Web Related", _campi_favicons)}),
    "Top Sites": (leggi_top_sites, {"top_sites": ("Top Sites", "Web Related", _campi_top_sites)}),
    "Shortcuts": (leggi_shortcuts, {"shortcuts": ("Shortcuts", "Web Related", _campi_shortcuts)}),
    "Network Action Predictor": (leggi_nap, {"nap": ("Network Action Predictor", "Nostri", _campi_nap)}),
}


def famiglia_del_file(nome: str) -> str | None:
    for chiave in FAMIGLIE:
        if nome.lower() == chiave.lower():
            return chiave
    return None


def browser_del_percorso(percorso: Path) -> str:
    p = str(percorso).replace("\\", "/").lower()
    if "/com.sec.android.app.sbrowser" in p:
        return "Samsung Internet"
    if "/microsoft/edge/" in p or "/edge/user data/" in p or "/com.microsoft.emmx/" in p:
        return "Edge"
    return "Chrome"


# ------------------------------------------------------------------ elabora

def elabora(caso, es, file, args):
    cache_tipi: dict[str, object] = {}
    decifratore = None                     # catena dei cookie (lib/dpapi.py), creata al primo file utile
    etichette: list[tuple[int, str]] = []  # (hit_id, nota): applicate dopo es.scrivi (vincolo FK)
    cookie_cifrati = cookie_decifrati = 0
    motivi: dict[str, int] = {}            # stato -> quante volte, per il motivo dominante nella nota

    def tipo_per(browser, chiave, mappa):
        suffisso, gruppo, fabbrica = mappa[chiave]
        nome = f"{browser} {suffisso}"
        if nome not in cache_tipi:
            cache_tipi[nome] = caso.definisci_tipo(nome, gruppo, fabbrica(), parser="sqlite-browser",
                                                   descrizione=f"{browser}: {suffisso} dal database del profilo")
        return cache_tipi[nome]

    for percorso in file:
        nome_file = percorso.name
        fam = famiglia_del_file(nome_file)
        if fam is None:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        browser = browser_del_percorso(percorso)
        lettore, mappa = FAMIGLIE[fam]
        try:
            with Database(percorso, caso, es, sid) as db:
                # cookie: prepara la catena di decifratura solo se ci sono valori cifrati
                if fam == "Cookies" and "cookies" in db.tabelle() and "encrypted_value" in db.colonne("cookies"):
                    n_cif = db.con.execute("SELECT count(*) FROM cookies WHERE encrypted_value IS NOT NULL "
                                           "AND length(encrypted_value) > 0").fetchone()[0]
                    if n_cif:
                        if decifratore is None:
                            decifratore = DecifratoreCookie(caso, es, args)
                        db.chiavi_cookie = decifratore.per_profilo(percorso, sid)
                for chiave, valori, pos, valpos, scost in lettore(db, es, sid):
                    try:
                        hid = es.hit(tipo_per(browser, chiave, mappa), valori, sid,
                                     posizione=pos, valore_posizione=valpos, scostamento=scost)
                    except casodb.ErroreCaso:
                        raise
                    except Exception as e:
                        es.errore("record non scritto", sorgente_id=sid, dove=f"{nome_file}:{valpos}", eccezione=e)
                        continue
                    if chiave == "cookies" and valori.get("Cifratura"):
                        cookie_cifrati += 1
                        stato = valori.get("Stato decifratura") or ""
                        if stato.startswith("decifrata"):
                            if valori.get("Value") is not None:
                                cookie_decifrati += 1
                                etichette.append((hid, "cookie decifrato"))
                        elif stato:
                            motivi[stato] = motivi.get(stato, 0) + 1
        except casodb.ErroreCaso:
            raise
        except Exception as e:
            es.errore("database illeggibile", sorgente_id=sid, dove=nome_file, eccezione=e)

    if cookie_cifrati:
        pezzi = [f"cookie cifrati: {cookie_cifrati}", f"decifrati: {cookie_decifrati}"]
        restanti = cookie_cifrati - cookie_decifrati
        if restanti:
            motivo = max(motivi, key=motivi.get) if motivi else "motivo ignoto"
            pezzi.append(f"non decifrati: {restanti} ({motivo})")
        es.nota = "; ".join(pezzi)
    # le etichette si applicano dopo aver scritto gli hit (vincolo FK su hit_id)
    es.scrivi()
    for hid, nota in etichette:
        caso.etichetta("sensibile", hit_id=hid, nota=nota)


def aggiungi(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--password", default=None, help="password di logon dell'utente (per decifrare i cookie; mai scritta nei file)")
    ap.add_argument("--hash-nt", default=None, help="hash NT dell'utente in esadecimale (alternativo a --password)")
    ap.add_argument("--sid", default=None, help="SID dell'utente (per la derivazione DPAPI); di norma dal caso")
    ap.add_argument("--rid", type=int, default=1000, help="RID dell'utente nel SAM (predefinito 1000)")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi))
