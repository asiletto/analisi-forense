# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di sqlite_browser.py con un profilo Chromium sintetico (nessun dato reale).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_sqlite_browser.py

Costruisce in una cartella temporanea un profilo Chrome e uno Edge minimi, crea un caso,
lancia il parser dalla riga di comando (come l'orchestratore) e controlla conteggi, valori,
date al microsecondo, un database rotto fra gli errori e un rilancio senza doppioni.
"""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

QUI = Path(__file__).resolve()
RADICE_PLUGIN = QUI.parents[3]
sys.path.insert(0, str(RADICE_PLUGIN / "lib"))
sys.path.insert(0, str(QUI.parent))
import casodb          # noqa: E402
import sintetici as S  # noqa: E402

SCRIPT = QUI.parents[1] / "scripts" / "sqlite_browser.py"
import datetime as dt  # noqa: E402


def lancia(caso_dir: Path, ingresso: Path) -> dict:
    r = subprocess.run(["uv", "run", str(SCRIPT), "--caso", str(caso_dir), "--ingresso", str(ingresso)],
                       capture_output=True, text=True)
    print(r.stderr, file=sys.stderr)
    righe = [l for l in r.stdout.splitlines() if l.startswith("{")]
    assert righe, f"nessun riepilogo JSON; stdout={r.stdout!r}"
    return r.returncode, json.loads(righe[-1])


def valori_tipo(con, nome_tipo: str) -> list[dict]:
    """Tutti gli hit di un tipo come lista di dizionari campo->valore (testo o data_us)."""
    out = []
    for (hit_id,) in con.execute(
            "SELECT h.hit_id FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id WHERE t.nome=?", (nome_tipo,)):
        d = {}
        for r in con.execute(
                "SELECT c.nome AS nome, f.testo, f.intero, f.reale, f.data_us FROM frammento f "
                "JOIN campo c ON c.campo_id=f.campo_id WHERE f.hit_id=?", (hit_id,)):
            d[r["nome"]] = r["data_us"] if r["data_us"] is not None else (
                r["testo"] if r["testo"] is not None else (r["intero"] if r["intero"] is not None else r["reale"]))
        out.append(d)
    return out


def _profilo(base: Path) -> Path:
    """La cartella Default di un profilo Chrome minimo sotto `base`; restituisce la cartella Default."""
    d = base / "Users" / "mario" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    d.mkdir(parents=True, exist_ok=True)
    return d


def prova_wal_e_non_famiglia(td: Path) -> None:
    """History con un -wal non vuoto (letto su copia temporanea) e il file -wal passato come ingresso
    (non è una famiglia, va saltato). Copre il ramo WAL, la pulizia della copia, famiglia_del_file/elabora."""
    base = td / "wal"
    d = _profilo(base)
    tmp = d / "History.tmp"
    con = sqlite3.connect(tmp)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, "
                "visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)")
    con.execute("INSERT INTO urls VALUES (1,'http://esempio.org/wal','WAL',1,0,?,0)", (S.webkit(S.D(5)),))
    con.commit()
    assert tmp.with_name("History.tmp-wal").stat().st_size > 0, "il -wal deve essere non vuoto"
    shutil.copy2(tmp, d / "History")
    shutil.copy2(str(tmp) + "-wal", str(d / "History") + "-wal")
    con.close()
    for e in ("", "-wal", "-shm"):
        Path(str(tmp) + e).unlink(missing_ok=True)

    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, f"WAL: codice {rc}"
    assert riep["hit_per_tipo"].get("Chrome Web History") == 1, riep
    con = casodb.apri(caso_dir).db
    n = con.execute("SELECT count(*) FROM errore WHERE livello='avviso' AND messaggio LIKE '%WAL%'").fetchone()[0]
    con.close()
    assert n >= 1, "doveva esserci un avviso sul WAL non vuoto"


def prova_samsung_internet(td: Path) -> None:
    """Samsung Internet (Chromium) su Android: app_sbrowser/Default, tipi "Samsung Internet ..."; anche la beta."""
    base = td / "samsung"
    for pacchetto in ("com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta"):
        d = base / "data" / "data" / pacchetto / "app_sbrowser" / "Default"
        d.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(d / "History")
        c.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, "
                  "typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)")
        c.execute("INSERT INTO urls VALUES (1,'http://esempio.org/samsung','S',1,0,?,0)", (S.webkit(S.D(5)),))
        c.commit()
        c.close()
    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, riep
    con = casodb.apri(caso_dir).db
    errori = [r[0] for r in con.execute("SELECT messaggio FROM errore WHERE livello='errore'")]
    con.close()
    assert all("visits" in e or "Visits" in e or "tabella" in e.lower() for e in errori), errori     # solo la tabella visits manca
    assert riep["hit_per_tipo"].get("Samsung Internet Web History") == 2, riep
    assert not any(k.startswith(("Chrome", "Edge")) for k in riep["hit_per_tipo"]), riep


def prova_transizioni(td: Path) -> None:
    """Visite con tutti i qualificatori di transizione, una transizione sconosciuta, e uno Shortcut con
    transition NULL: copre transizione_testo in tutti i rami."""
    base = td / "trans"
    d = _profilo(base)
    c = sqlite3.connect(d / "History")
    c.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, "
              "typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)")
    c.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, "
              "external_referrer_url TEXT, transition INTEGER, visit_duration INTEGER DEFAULT 0)")
    c.execute("INSERT INTO urls VALUES (1,'http://esempio.org/t','T',1,1,?,0)", (S.webkit(S.D(5)),))
    # Typed con tutti i qualificatori (Forward Back, From Address Bar, Chain Start, Chain End)
    tutti = 1 | 0x01000000 | 0x02000000 | 0x10000000 | 0x20000000
    c.execute("INSERT INTO visits VALUES (10,1,?,0,NULL,?,0)", (S.webkit(S.D(5)), tutti))
    # transizione con byte basso sconosciuto (0xAB): nessun nome -> stringa esadecimale
    c.execute("INSERT INTO visits VALUES (11,1,?,0,NULL,?,0)", (S.webkit(S.D(6)), 0x000000AB))
    c.commit()
    c.close()
    # Shortcut con transition NULL
    s = sqlite3.connect(d / "Shortcuts")
    s.execute("CREATE TABLE omni_box_shortcuts(id VARCHAR PRIMARY KEY, text VARCHAR, fill_into_edit VARCHAR, url VARCHAR, "
              "contents VARCHAR, transition INTEGER, type INTEGER, last_access_time INTEGER, number_of_hits INTEGER)")
    s.execute("INSERT INTO omni_box_shortcuts VALUES ('S1','x','x','http://esempio.org/t','T',NULL,0,?,1)", (S.webkit(S.D(6)),))
    s.commit()
    s.close()

    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, f"transizioni: codice {rc}"
    con = casodb.apri(caso_dir).db
    visite = valori_tipo(con, "Chrome Web Visits")
    tt = {v.get("Transition Type") for v in visite}
    con.close()
    assert any(x and x.startswith("Typed (") and "Forward Back" in x and "Chain End" in x for x in tt), tt
    assert "0x000000AB" in tt, tt


def prova_cifratura_cookie(td: Path) -> None:
    """Cookie con valore cifrato in tutte le forme (DPAPI col prefisso, blob DPAPI grezzo, altro) e un
    cookie senza alcun valore: copre prefisso_cifratura in tutti i rami."""
    base = td / "cif"
    d = _profilo(base)
    net = d / "Network"
    net.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(net / "Cookies")
    c.execute("CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, "
              "path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, "
              "is_persistent INTEGER, source_port INTEGER)")
    righe = [
        ("vuoto", "", b""),                                   # nessun valore -> prefisso_cifratura(b"") = None
        ("dpapi_pref", "", b"DPAPI" + b"\x00" * 10),          # prefisso "DPAPI"
        ("dpapi_grezzo", "", b"\x01\x00\x00\x00" + b"\x00" * 10),   # blob DPAPI grezzo
        ("altro", "", b"\x99\x88\x77\x66garbage"),            # prefisso sconosciuto -> "altro"
    ]
    for nome, val, enc in righe:
        c.execute("INSERT INTO cookies VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  (S.webkit(S.D(5)), "esempio.org", nome, val, enc, "/", 0, 0, 0, S.webkit(S.D(6)), 0, 443))
    c.commit()
    c.close()

    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, f"cifratura: codice {rc}"
    con = casodb.apri(caso_dir).db
    cookie = valori_tipo(con, "Chrome Cookies")
    con.close()
    cif = {k.get("Name"): k.get("Cifratura") for k in cookie}
    assert cif.get("dpapi_pref") == "DPAPI", cif
    assert cif.get("dpapi_grezzo") == "DPAPI", cif
    assert cif.get("altro") == "altro", cif


def prova_addresses_e_nap(td: Path) -> None:
    """Web Data con lo schema recente (tabella `addresses`), e Network Action Predictor in due forme da saltare
    (tabella assente; tabella presente senza le colonne richieste): copre i rispettivi rami di uscita anticipata."""
    base = td / "addr"
    d = _profilo(base)
    # Web Data schema recente: solo `addresses`
    w = sqlite3.connect(d / "Web Data")
    w.execute("CREATE TABLE addresses(guid VARCHAR PRIMARY KEY, date_modified INTEGER, label VARCHAR, use_count INTEGER)")
    w.execute("INSERT INTO addresses VALUES ('A1',?,'Casa',3)", (S.epoch(S.D(5)),))
    w.commit()
    w.close()
    # Network Action Predictor: tabella con nome diverso -> leggi_nap esce subito
    n = sqlite3.connect(d / "Network Action Predictor")
    n.execute("CREATE TABLE altra(id INTEGER PRIMARY KEY, x TEXT)")
    n.execute("INSERT INTO altra VALUES (1,'y')")
    n.commit()
    n.close()

    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, f"addresses: codice {rc}"
    con = casodb.apri(caso_dir).db
    ap = valori_tipo(con, "Chrome Autofill Profiles")
    con.close()
    assert len(ap) == 1 and ap[0].get("Etichetta") == "Casa", ap
    assert "Chrome Network Action Predictor" not in riep["hit_per_tipo"], riep

    # secondo caso: tabella giusta ma senza le colonne user_text/url
    base2 = td / "nap2"
    d2 = _profilo(base2)
    n2 = sqlite3.connect(d2 / "Network Action Predictor")
    n2.execute("CREATE TABLE network_action_predictor(id VARCHAR PRIMARY KEY, foo TEXT)")
    n2.execute("INSERT INTO network_action_predictor VALUES ('N1','bar')")
    n2.commit()
    n2.close()
    caso2 = base2 / "caso"
    casodb.apri(caso2, crea=True).chiudi()
    rc2, riep2 = lancia(caso2, base2)
    assert rc2 == 0, f"nap senza colonne: codice {rc2}"
    assert "Chrome Network Action Predictor" not in riep2["hit_per_tipo"], riep2


def prova_history_schema_minimo(td: Path) -> None:
    """History con 'visits' senza external_referrer_url ne' visit_duration (schema Chrome vecchio): i rami
    che sostituiscono quelle colonne con NULL/0 non devono rompere la SQL (il prefisso v. andava solo sulle
    colonne vere). Piu' un file 'Top Sites' senza la tabella top_sites: il parser lo salta senza errore."""
    base = td / "minimo"
    d = _profilo(base)
    c = sqlite3.connect(d / "History")
    c.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, "
              "typed_count INTEGER, last_visit_time INTEGER)")                     # niente 'hidden'
    c.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, "
              "transition INTEGER)")                                               # niente external_referrer_url/visit_duration
    c.execute("INSERT INTO urls VALUES (1,'http://esempio.org/m','M',1,1,?)", (S.webkit(S.D(5)),))
    c.execute("INSERT INTO visits VALUES (10,1,?,0,1)", (S.webkit(S.D(5)),))
    c.commit()
    c.close()
    # Top Sites di uno schema vecchio: tabella 'thumbnails', nessuna 'top_sites'
    t = sqlite3.connect(d / "Top Sites")
    t.execute("CREATE TABLE thumbnails(url LONGVARCHAR PRIMARY KEY, title LONGVARCHAR)")
    t.execute("INSERT INTO thumbnails VALUES ('http://esempio.org/','Esempio')")
    t.commit()
    t.close()

    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    rc, riep = lancia(caso_dir, base)
    assert rc == 0, f"schema minimo: codice {rc}"
    assert riep["n_errori"] == 0, f"schema minimo non doveva dare errori: {riep}"
    assert riep["hit_per_tipo"].get("Chrome Web Visits") == 1, riep["hit_per_tipo"]
    assert "Chrome Top Sites" not in riep["hit_per_tipo"], riep["hit_per_tipo"]


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        base = td / "evidenza"
        ud_chrome = S.crea_profilo(base, "Chrome")
        ud_edge = S.crea_profilo(base, "Edge")
        S.crea_file_rotto(ud_chrome)                       # Favicons di Chrome rotto

        caso_dir = td / "caso"
        casodb.apri(caso_dir, crea=True).chiudi()

        rc, riep = lancia(caso_dir, base)
        assert rc == 0, f"codice di uscita {rc}"
        assert riep["stato"] == "riuscita", riep
        print("riepilogo:", json.dumps(riep["hit_per_tipo"], ensure_ascii=False))
        assert riep["n_errori"] >= 1, f"il database rotto doveva dare un errore: {riep}"

        ht = riep["hit_per_tipo"]
        attesi = {
            "Chrome Web History": 2, "Chrome Web Visits": 2, "Chrome Downloads": 1,
            "Chrome Keyword Search Terms": 1, "Chrome Cookies": 2, "Chrome Autofill": 1,
            "Chrome Autofill Profiles": 1, "Chrome Top Sites": 1,
            "Chrome Shortcuts": 1, "Chrome Network Action Predictor": 1,
            "Edge Web History": 2, "Edge FavIcons": 1,
        }
        for t, n in attesi.items():
            assert ht.get(t) == n, f"{t}: attesi {n}, trovati {ht.get(t)}  ({ht})"
        # Chrome FavIcons deve mancare (database rotto)
        assert "Chrome FavIcons" not in ht, f"Favicons rotto non doveva produrre hit: {ht}"

        con = casodb.apri(caso_dir).db
        # controllo valori: una visita "Typed" con durata e referrer, date al microsecondo
        visite = valori_tipo(con, "Chrome Web Visits")
        v_typed = [v for v in visite if v.get("Transition Type", "").startswith("Typed")]
        assert v_typed, f"manca la visita Typed: {visite}"
        assert v_typed[0]["Visit Duration (Seconds)"] == 5.0, v_typed[0]
        us_atteso = int((S.D(5, 10, 14, 20) - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)).total_seconds() * 1_000_000)
        assert v_typed[0]["Date Visited Date/Time - UTC (yyyy-mm-dd)"] == us_atteso, (v_typed[0], us_atteso)
        v_synced = [v for v in visite if v.get("Visit Source") == "Synced"]
        assert v_synced, f"manca la visita synced: {visite}"
        assert v_synced[0].get("Referrer URL") == "http://esempio.org/pagina1", v_synced[0]

        # download: nome file, catena di redirect, dimensioni
        dl = valori_tipo(con, "Chrome Downloads")[0]
        assert dl["File Name"] == "file.zip", dl
        assert dl["Download Source"] == "http://cdn.esempio.org/file.zip", dl
        assert dl["Redirect URL"] == "http://esempio.org/redirect", dl
        assert dl["Bytes Downloaded"] == 1024 and dl["File Size (Bytes)"] == 2048, dl
        assert dl["State"] == "Download Complete" and dl["Opened"] == "Yes", dl

        # cookie: uno in chiaro, uno cifrato (Value vuoto, Cifratura=v10)
        cookie = valori_tipo(con, "Chrome Cookies")
        chiaro = [k for k in cookie if k.get("Value") == "abc123"]
        cifr = [k for k in cookie if k.get("Cifratura") == "v10"]
        assert chiaro and cifr, f"cookie attesi: {cookie}"
        assert "Value" not in cifr[0], f"il cookie cifrato non deve avere Value: {cifr[0]}"

        # autofill profile schema vecchio: nome ed email
        ap = valori_tipo(con, "Chrome Autofill Profiles")[0]
        assert ap["Name"] == "Mario Rossi" and ap["Email"] == "mario@esempio.org", ap

        con.close()

        # rilancio: nessun doppione
        rc2, riep2 = lancia(caso_dir, base)
        assert rc2 == 0
        con = casodb.apri(caso_dir).db
        tot1 = sum(attesi.values())
        n_chrome_vis = con.execute("SELECT count(*) FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id "
                                   "WHERE t.nome='Chrome Web Visits'").fetchone()[0]
        con.close()
        assert n_chrome_vis == 2, f"rilancio ha creato doppioni: {n_chrome_vis}"
        del tot1

        # prove mirate su rami particolari (WAL, transizioni, cifratura, schema recente, NAP da saltare)
        prova_wal_e_non_famiglia(td)
        prova_samsung_internet(td)
        prova_transizioni(td)
        prova_cifratura_cookie(td)
        prova_addresses_e_nap(td)
        prova_history_schema_minimo(td)
    print("OK prova_sqlite_browser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
