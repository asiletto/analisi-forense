# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di firefox.py con profili Firefox/Tor Browser sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_firefox.py

Dati inventati: utente mario, host esempio.it / 192.0.2.x, date 2020. Costruisce i profili in una cartella
temporanea (schema recente, schema vecchio, WAL, file rotti, mozlz4 sintetico), crea un caso e controlla
conteggi, valori, date al microsecondo, che i valori dei cookie e le credenziali non arrivino mai nel database,
gli errori e il rilancio senza doppioni. Una prova lancia lo script da riga di comando; le altre lo chiamano
in-process (così si misura la copertura: `uv run --with coverage coverage run --include='*/firefox.py' prova_firefox.py`).
"""
import contextlib
import datetime as dt
import importlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

QUI = Path(__file__).resolve()
RADICE_PLUGIN = QUI.parents[3]
sys.path.insert(0, str(RADICE_PLUGIN / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
import casodb      # noqa: E402
import firefox     # noqa: E402

SCRIPT = QUI.parents[1] / "scripts" / "firefox.py"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
SEGRETO_COOKIE = "valore-cookie-segreto"
SEGRETO_UTENTE = "TOKEN-UTENTE-CIFRATO"
SEGRETO_PASSWORD = "TOKEN-PASSWORD-CIFRATA"


def us(giorno, ora=12, minuto=0, secondo=0, micro=0) -> int:
    """PRTime (microsecondi dall'epoca Unix) di una data 2020-03-<giorno> UTC."""
    d = dt.datetime(2020, 3, giorno, ora, minuto, secondo, tzinfo=dt.timezone.utc)
    return int(d.timestamp()) * 1_000_000 + micro


# ------------------------------------------------------------------ costruzione dei profili

def profilo_win(base: Path, nome="abcd1234.default-release") -> Path:
    d = base / "Users" / "mario" / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / nome
    d.mkdir(parents=True, exist_ok=True)
    return d


def profilo_linux(base: Path, nome="x1y2.default") -> Path:
    d = base / "home" / "mario" / ".mozilla" / "firefox" / nome
    d.mkdir(parents=True, exist_ok=True)
    return d


def profilo_tor(base: Path) -> Path:
    d = base / "Users" / "mario" / "Desktop" / "Tor Browser" / "Browser" / "TorBrowser" / "Data" / "Browser" / "profile.default"
    d.mkdir(parents=True, exist_ok=True)
    return d


def crea_places_recente(path: Path) -> None:
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,
            visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL,
            frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0,
            url_hash INTEGER DEFAULT 0, description TEXT, preview_image_url TEXT);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER,
            visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0, triggeringPlaceId INTEGER);
        CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, parent INTEGER,
            position INTEGER, title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER,
            lastModified INTEGER, guid TEXT, syncStatus INTEGER DEFAULT 0, syncChangeCounter INTEGER DEFAULT 1);
        CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
        CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER,
            content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0,
            dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
    """)
    c.executemany("INSERT INTO moz_places(id,url,title,visit_count,hidden,typed,frecency,last_visit_date,description) "
                  "VALUES (?,?,?,?,?,?,?,?,?)", [
        (1, "https://esempio.it/home", "Home", 3, 0, 1, 200, us(5, 10, 14, 20, 123456), "Pagina iniziale"),
        (2, "https://esempio.it/file.zip", "File", 1, 1, 0, 50, us(6), None),
        (3, "http://192.0.2.7/admin", None, 0, 0, 0, 0, None, None),
        (4, "https://esempio.it/segnalibro", "Seg", 1, 0, 0, 10, us(7), None),
    ])
    c.executemany("INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type,session,source) "
                  "VALUES (?,?,?,?,?,?,?)", [
        (1, 0, 1, us(5, 10, 14, 20, 123456), 2, 1, 0),
        (2, 1, 2, us(6), 1, 1, 1),                 # parte dalla visita 1: referrer = home
        (3, 2, 2, us(6, 12, 5), 7, 1, 0),          # download
        (4, 0, 4, us(7), 99, 1, 0),                # tipo di transizione sconosciuto
        (5, 0, 3, us(8), None, 1, 0),              # senza tipo
    ])
    c.executemany("INSERT INTO moz_bookmarks(id,type,fk,parent,position,title,dateAdded,lastModified,guid) "
                  "VALUES (?,?,?,?,?,?,?,?,?)", [
        (1, 2, None, 0, 0, None, us(1), us(1), "root________"),
        (2, 2, None, 1, 0, None, us(1), us(1), "menu________"),
        (3, 2, None, 2, 1, "Lavoro", us(2), us(3), "cartella0001"),
        (4, 1, 4, 3, 0, "Seg", us(2, 8), us(3, 9), "segnalibro01"),
        (5, 3, None, 3, 1, None, us(2), us(2), "separatore01"),
        (6, 9, None, 3, 2, "Tipo strano", us(2), us(2), "strano000001"),
    ])
    c.executemany("INSERT INTO moz_anno_attributes VALUES (?,?)", [
        (1, "downloads/destinationFileURI"), (2, "downloads/destinationFileName"),
        (3, "downloads/metaData"), (4, "bookmarkProperties/description")])
    c.executemany("INSERT INTO moz_annos(id,place_id,anno_attribute_id,content,dateAdded) VALUES (?,?,?,?,?)", [
        (1, 2, 1, "file:///C:/Users/mario/Downloads/file%20uno.zip", us(6, 12, 1)),
        (2, 2, 2, "file uno.zip", us(6, 12, 1)),
        (3, 2, 3, json.dumps({"state": 1, "endTime": int(us(6, 12, 2) / 1000), "fileSize": 4096, "deleted": True}),
         us(6, 12, 2)),
        (4, 1, 4, "non un download", us(6)),
    ])
    c.commit()
    c.close()


def crea_cookies_recente(path: Path, expiry_ms=False) -> None:
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, "
              "value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, "
              "isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0)")
    scad = us(20) // 1000 if expiry_ms else us(20) // 1_000_000
    c.executemany("INSERT INTO moz_cookies(id,originAttributes,name,value,host,path,expiry,lastAccessed,creationTime,"
                  "isSecure,isHttpOnly,sameSite) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", [
        (1, "", "sess", SEGRETO_COOKIE, ".esempio.it", "/", scad, us(9), us(8), 1, 1, 1),
        (2, "^firstPartyDomain=esempio.it", "tema", SEGRETO_COOKIE, "192.0.2.9", "/app", 0, us(9), us(8), 0, 0, 7),
        (3, "", "senza_sameSite", "x", "esempio.it", "/", None, None, None, 0, 0, None),
    ])
    c.commit()
    c.close()


def crea_form(path: Path) -> None:
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL, "
              "timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT)")
    c.execute("INSERT INTO moz_formhistory VALUES (1,'cerca','prova esempio',4,?,?,'g1')", (us(3), us(9, 9, 30)))
    c.commit()
    c.close()


def crea_favicons(path: Path) -> None:
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE moz_icons(id INTEGER PRIMARY KEY, icon_url TEXT NOT NULL, fixed_icon_url_hash INTEGER,
            width INTEGER, root INTEGER, color INTEGER, expire_ms INTEGER, data BLOB);
        CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY, page_url TEXT NOT NULL, page_url_hash INTEGER);
        CREATE TABLE moz_icons_to_pages(page_id INTEGER, icon_id INTEGER);
    """)
    c.execute("INSERT INTO moz_icons VALUES (1,'https://esempio.it/favicon.ico',0,16,0,0,?,?)", (us(25) // 1000, b"PNG"))
    c.execute("INSERT INTO moz_pages_w_icons VALUES (1,'https://esempio.it/home',0)")
    c.execute("INSERT INTO moz_icons_to_pages VALUES (1,1)")
    c.commit()
    c.close()


def logins_json(path: Path) -> None:
    path.write_text(json.dumps({"nextId": 3, "logins": [
        {"id": 1, "hostname": "https://esempio.it", "httpRealm": None, "formSubmitURL": "https://esempio.it/login",
         "usernameField": "utente", "passwordField": "pw", "encryptedUsername": SEGRETO_UTENTE,
         "encryptedPassword": SEGRETO_PASSWORD, "guid": "{abc}", "encType": 1, "timeCreated": us(4) // 1000,
         "timeLastUsed": us(9) // 1000, "timePasswordChanged": us(5) // 1000, "timesUsed": 7},
        {"id": 2, "hostname": "http://192.0.2.5", "httpRealm": "Area riservata", "formSubmitURL": "",
         "usernameField": "", "passwordField": "", "encryptedUsername": SEGRETO_UTENTE,
         "encryptedPassword": SEGRETO_PASSWORD, "guid": "{def}", "timesUsed": "molti"},
        "voce non valida",
    ], "disabledHosts": []}))


# ------------------------------------------------------------------ mozlz4 sintetico

def lz4_sequenza(letterali: bytes, offset: int = 0, lung_copia: int = 0) -> bytes:
    """Una sequenza LZ4: letterali e (se offset>0) una copia di lung_copia byte (>=4)."""
    def ext(n):
        out = b""
        n -= 15
        while n >= 255:
            out += b"\xff"
            n -= 255
        return out + bytes([n])
    lett = len(letterali)
    cop = lung_copia - 4 if offset else 0
    token = (min(lett, 15) << 4) | min(cop, 15)
    out = bytes([token])
    if lett >= 15:
        out += ext(lett)
    out += letterali
    if offset:
        out += offset.to_bytes(2, "little")
        if cop >= 15:
            out += ext(cop)
    return out


def mozlz4(contenuto: bytes) -> bytes:
    """Un file mozlz4 valido: il contenuto è compresso con una copia sovrapposta (se ripetitivo) e letterali."""
    n = len(contenuto)
    if n > 40:
        # primi 20 byte come letterali, poi una copia con offset 1 (ripete l'ultimo byte) di 20 byte, poi il resto
        assert contenuto[20:40] == bytes([contenuto[19]]) * 20, "il contenuto di prova deve avere 20 byte uguali"
        blocco = lz4_sequenza(contenuto[:20], 1, 20) + lz4_sequenza(contenuto[40:])
    else:
        blocco = lz4_sequenza(contenuto)
    return firefox.MAGIC_MOZLZ4 + n.to_bytes(4, "little") + blocco


def sessione_dict() -> dict:
    return {"version": ["sessionrestore", 1], "windows": [
        {"tabs": [
            {"entries": [{"url": "https://esempio.it/uno", "title": "Uno"},
                         {"url": "https://esempio.it/due", "title": "Due"}, "non valida"],
             "index": 2, "lastAccessed": us(10) // 1000, "userTypedValue": "esempio.it/tre"},
            {"entries": [{"url": "about:blank"}], "lastAccessed": us(10, 13) // 1000},
            {"entries": "non una lista"},
            "non una scheda",
        ], "_closedTabs": [
            {"closedAt": us(11) // 1000, "state": {"entries": [{"url": "http://192.0.2.8/chiusa", "title": "Chiusa"}], "index": 1}},
            {"closedAt": 0, "state": "non valido"},
        ]},
        "non una finestra",
    ], "_closedWindows": [
        {"tabs": [{"entries": [{"url": "https://esempio.it/finestra-chiusa"}]}],
         "_closedTabs": [{"state": {"entries": [{"url": "https://esempio.it/x"}]}}]},
        "non una finestra",
    ], "session": {"startTime": us(10, 8) // 1000, "lastUpdate": us(10, 17) // 1000}}


# ------------------------------------------------------------------ esecuzione e lettura del caso

def lancia(caso_dir: Path, ingresso: Path, ambito=None) -> dict:
    """Lancia firefox.py in-process (come la riga di comando) e restituisce il riepilogo JSON."""
    argv = ["firefox.py", "--caso", str(caso_dir), "--ingresso", str(ingresso)]
    if ambito:
        argv += ["--ambito", ambito]
    out, vecchio = io.StringIO(), sys.argv
    sys.argv = argv
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = firefox.parser_comune.avvia(str(SCRIPT), firefox.elabora, versione=firefox.VERSIONE)
    finally:
        sys.argv = vecchio
    righe = [r for r in out.getvalue().splitlines() if r.startswith("{")]
    assert righe, out.getvalue()
    riep = json.loads(righe[-1])
    riep["rc"] = rc
    return riep


def nuovo_caso(base: Path) -> Path:
    caso_dir = base / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()
    return caso_dir


def hit_di(caso_dir: Path, nome_tipo: str) -> list[dict]:
    con = casodb.apri(caso_dir).db
    out = []
    for (hit_id,) in con.execute("SELECT h.hit_id FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id "
                                 "WHERE t.nome=? ORDER BY h.hit_id", (nome_tipo,)):
        d = {}
        for r in con.execute("SELECT c.nome AS nome, f.testo, f.intero, f.reale, f.data_us FROM frammento f "
                             "JOIN campo c ON c.campo_id=f.campo_id WHERE f.hit_id=?", (hit_id,)):
            d[r["nome"]] = r["data_us"] if r["data_us"] is not None else (
                r["testo"] if r["testo"] is not None else (r["intero"] if r["intero"] is not None else r["reale"]))
        out.append(d)
    con.close()
    return out


def tutto_il_testo(caso_dir: Path) -> str:
    con = casodb.apri(caso_dir).db
    t = " ".join(str(r[0]) for r in con.execute("SELECT testo FROM frammento WHERE testo IS NOT NULL"))
    con.close()
    return t


def errori(caso_dir: Path, livello: str) -> list[str]:
    con = casodb.apri(caso_dir).db
    out = [r[0] for r in con.execute("SELECT messaggio FROM errore WHERE livello=?", (livello,))]
    con.close()
    return out


# ------------------------------------------------------------------ prove

class ProvaMozlz4(unittest.TestCase):
    def test_letterali_e_copia_sovrapposta(self):
        # 20 byte uguali alla posizione 20..40: il costruttore li comprime con una copia di offset 1
        contenuto = b"0123456789abcdefghi" + b"z" + b"z" * 20 + b"-resto del contenuto-"
        self.assertEqual(firefox.leggi_mozlz4(mozlz4(contenuto)), contenuto)
        corto = b"corto"
        self.assertEqual(firefox.leggi_mozlz4(mozlz4(corto)), corto)

    def test_lunghezze_estese_e_copia_senza_sovrapposizione(self):
        lett = bytes(range(256)) * 2                      # 512 letterali: lunghezza estesa (>=15, byte 255)
        copia = lz4_sequenza(lett, 300, 300)              # 300 byte copiati da 300 indietro (estesa, senza sovrapposizione)
        blocco = copia + lz4_sequenza(b"fine")
        atteso = lett + lett[-300:] + b"fine"
        self.assertEqual(firefox.lz4_blocco(blocco, len(atteso)), atteso)

    def test_errori(self):
        casi = {
            "lunghezza dei letterali troncata": (b"\xf0", 10),
            "letterali oltre la fine": (b"\x50ab", 10),
            "offset troncato": (b"\x10a\x01", 10),
            "offset di copia non valido (zero)": (b"\x10a\x00\x00", 10),
            "offset di copia non valido (oltre l'inizio)": (b"\x10a\x05\x00", 10),
            "lunghezza della copia troncata": (b"\x1fa\x01\x00", 10),
            "uscita oltre il dichiarato (letterali)": (b"\x30abc", 2),
            "uscita oltre il dichiarato (copia)": (b"\x10a\x01\x00\x00", 3),
            "dimensione diversa": (b"\x30abc", 5),
            "dimensione non ammessa": (b"\x00", -1),
            "dimensione enorme": (b"\x00", firefox.MAX_JSON + 1),
        }
        for nome, (dati, dim) in casi.items():
            with self.subTest(nome), self.assertRaises(firefox.ErroreLz4):
                firefox.lz4_blocco(dati, dim)
        with self.assertRaises(firefox.ErroreLz4):
            firefox.leggi_mozlz4(b"altro-formato" + b"\x00" * 8)
        with self.assertRaises(firefox.ErroreLz4):
            firefox.leggi_mozlz4(firefox.MAGIC_MOZLZ4 + b"\x01")

    def test_carica_json_grande(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "grande.json"
            p.write_text("{}")
            vecchio, firefox.MAX_JSON = firefox.MAX_JSON, 1
            try:
                with self.assertRaises(ValueError):
                    firefox.carica_json(p)
            finally:
                firefox.MAX_JSON = vecchio


class ProvaConversioni(unittest.TestCase):
    def test_percorso_da_uri(self):
        self.assertEqual(firefox.percorso_da_uri("file:///C:/Users/mario/x%20y.zip"), "C:/Users/mario/x y.zip")
        self.assertEqual(firefox.percorso_da_uri("file:///home/mario/f.txt"), "/home/mario/f.txt")
        self.assertEqual(firefox.percorso_da_uri("https://esempio.it/a"), "https://esempio.it/a")
        self.assertIsNone(firefox.percorso_da_uri(None))
        self.assertIsNone(firefox.percorso_da_uri("file:"))

    def test_date(self):
        self.assertEqual(firefox._us(us(5, 10, 14, 20, 123456)).iso, "2020-03-05T10:14:20.123456Z")
        self.assertIsNone(firefox._us("x"))
        self.assertIsNone(firefox._us(True))
        self.assertIsNone(firefox._ms("x"))
        self.assertEqual(firefox._ms(us(5) // 1000).iso, "2020-03-05T12:00:00.000000Z")
        self.assertEqual(firefox._scadenza(us(20) // 1_000_000).iso, "2020-03-20T12:00:00.000000Z")
        self.assertEqual(firefox._scadenza(us(20) // 1000).iso, "2020-03-20T12:00:00.000000Z")
        for v in (None, 0, -5, "x", True):
            self.assertIsNone(firefox._scadenza(v))

    def test_riconoscimento_file(self):
        base = Path("/x/profilo")
        for nome, atteso in [("places.sqlite", "sqlite"), ("Cookies.SQLite", "sqlite"), ("logins.json", "logins"),
                             ("sessionstore.js", "sessione"), ("sessionstore.jsonlz4", "sessione"), ("prefs.js", None),
                             ("places.sqlite-shm", None)]:
            self.assertEqual(firefox.tipo_file(base / nome), atteso, nome)
        for nome in ("recovery.jsonlz4", "previous.jsonlz4", "recovery.baklz4", "upgrade.jsonlz4-20200101", "recovery.bak"):
            self.assertEqual(firefox.tipo_file(base / "sessionstore-backups" / nome), "sessione", nome)
        self.assertIsNone(firefox.tipo_file(base / "sessionstore-backups" / "altro.txt"))
        self.assertEqual(firefox.browser_del_percorso(Path("/a/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/p")), "Tor Browser")
        self.assertEqual(firefox.browser_del_percorso(Path("/a/Profiles/x.default/p")), "Firefox")
        for pacchetto in ("org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix"):
            self.assertEqual(firefox.browser_del_percorso(Path(f"/data/data/{pacchetto}/files/mozilla/x.default/p")),
                             "Firefox Android")
        self.assertEqual(firefox.browser_del_percorso(Path("/home/m/.var/app/org.mozilla.firefox/.mozilla/firefox/x/p")),
                         "Firefox")
        self.assertEqual(firefox.profilo_del_percorso(base / "sessionstore-backups" / "recovery.jsonlz4"), "profilo")
        self.assertEqual(firefox.profilo_del_percorso(base / "places.sqlite"), "profilo")


class ProvaProfili(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.base = Path(self._td.name)
        self.addCleanup(self._td.cleanup)

    def test_profilo_windows_completo(self):
        d = profilo_win(self.base)
        crea_places_recente(d / "places.sqlite")
        crea_cookies_recente(d / "cookies.sqlite")
        crea_form(d / "formhistory.sqlite")
        crea_favicons(d / "favicons.sqlite")
        logins_json(d / "logins.json")
        (d / "prefs.js").write_text("user_pref('x', 1);")                       # non è di questo parser
        s = json.dumps(sessione_dict()).encode()
        # il JSON compresso richiede 20 byte uguali: si usa il file mozlz4 con letterali soltanto
        (d / "sessionstore.jsonlz4").write_bytes(firefox.MAGIC_MOZLZ4 + len(s).to_bytes(4, "little") + lz4_sequenza(s))
        (d / "sessionstore-backups").mkdir()
        (d / "sessionstore-backups" / "recovery.js").write_text(json.dumps({"windows": [
            {"tabs": [{"entries": [{"url": "https://esempio.it/recupero"}], "index": 9}]}]}))
        caso = nuovo_caso(self.base)

        riep = lancia(caso, self.base)
        self.assertEqual(riep["rc"], 0)
        self.assertEqual(riep["n_errori"], 1, errori(caso, "errore"))          # la voce non valida di logins.json
        self.assertEqual(riep["hit_per_tipo"], {
            "Firefox Web History": 4, "Firefox Web Visits": 5, "Firefox Bookmarks": 6, "Firefox Downloads": 1,
            "Firefox Cookies": 3, "Firefox Form History": 1, "Firefox FavIcons": 1, "Firefox Logins": 2,
            "Firefox Sessioni": 7})

        storia = {h["URL"]: h for h in hit_di(caso, "Firefox Web History")}
        home = storia["https://esempio.it/home"]
        self.assertEqual(home["Last Visited" + UTC], us(5, 10, 14, 20, 123456))
        self.assertEqual((home["Visit Count"], home["Typed Count"], home["Frecency"]), (3, 1, 200))
        self.assertEqual(home["Description"], "Pagina iniziale")
        self.assertEqual((home["Browser"], home["Profilo"]), ("Firefox", "abcd1234.default-release"))
        self.assertEqual(storia["https://esempio.it/file.zip"]["Hidden"], 1)
        self.assertNotIn("Last Visited" + UTC, storia["http://192.0.2.7/admin"])

        visite = hit_di(caso, "Firefox Web Visits")
        per_id = {v["Visit ID"]: v for v in visite}
        self.assertEqual(per_id[1]["Transition Type"], "Typed")
        self.assertEqual(per_id[1]["Date Visited" + UTC], us(5, 10, 14, 20, 123456))
        self.assertEqual(per_id[2]["Referrer URL"], "https://esempio.it/home")
        self.assertEqual(per_id[2]["Visit Source Code"], 1)
        self.assertEqual(per_id[3]["Transition Type"], "Download")
        self.assertEqual(per_id[4]["Transition Type"], "Codice 99")
        self.assertNotIn("Transition Type", per_id[5])

        segnalibri = {h["GUID"]: h for h in hit_di(caso, "Firefox Bookmarks")}
        self.assertEqual(segnalibri["root________"]["Title"], "Root")
        self.assertEqual(segnalibri["menu________"]["Folder"], "Root")
        self.assertEqual(segnalibri["cartella0001"]["Folder"], "Bookmarks Menu")
        s = segnalibri["segnalibro01"]
        self.assertEqual((s["Title"], s["Type"], s["Folder"], s["URL"]), ("Seg", "Bookmark", "Lavoro", "https://esempio.it/segnalibro"))
        self.assertEqual((s["Date Added" + UTC], s["Last Modified" + UTC]), (us(2, 8), us(3, 9)))
        self.assertEqual(segnalibri["separatore01"]["Type"], "Separator")
        self.assertEqual(segnalibri["strano000001"]["Type"], "Codice 9")

        (dl,) = hit_di(caso, "Firefox Downloads")
        self.assertEqual(dl["Download Source"], "https://esempio.it/file.zip")
        self.assertEqual(dl["Saved To"], "C:/Users/mario/Downloads/file uno.zip")
        self.assertEqual(dl["File Name"], "file uno.zip")
        self.assertEqual((dl["State"], dl["File Size (Bytes)"], dl["File Deleted"]), ("Finished", 4096, "Yes"))
        self.assertEqual((dl["Start Time" + UTC], dl["End Time" + UTC]), (us(6, 12, 1), us(6, 12, 2)))

        cookie = {h["Name"]: h for h in hit_di(caso, "Firefox Cookies")}
        c1 = cookie["sess"]
        self.assertEqual((c1["Host"], c1["Path"], c1["Is Secure"], c1["Is HttpOnly"], c1["SameSite"]),
                         (".esempio.it", "/", 1, 1, "Lax"))
        self.assertEqual((c1["Created" + UTC], c1["Accessed" + UTC], c1["Expiration" + UTC]), (us(8), us(9), us(20)))
        self.assertEqual(cookie["tema"]["SameSite"], "Codice 7")
        self.assertEqual(cookie["tema"]["Origin Attributes"], "^firstPartyDomain=esempio.it")
        self.assertNotIn("Expiration" + UTC, cookie["tema"])
        self.assertNotIn("SameSite", cookie["senza_sameSite"])

        (fm,) = hit_di(caso, "Firefox Form History")
        self.assertEqual((fm["Name"], fm["Value"], fm["Count"]), ("cerca", "prova esempio", 4))
        self.assertEqual((fm["Date Created" + UTC], fm["Last Used" + UTC]), (us(3), us(9, 9, 30)))

        (fi,) = hit_di(caso, "Firefox FavIcons")
        self.assertEqual((fi["Page URL"], fi["Icon URL"], fi["Width"]), ("https://esempio.it/home", "https://esempio.it/favicon.ico", 16))
        self.assertEqual(fi["Expiration" + UTC], us(25))

        logins = {h["GUID"]: h for h in hit_di(caso, "Firefox Logins")}
        a = logins["{abc}"]
        self.assertEqual((a["URL"], a["Form Action URL"], a["Username Field"], a["Times Used"]),
                         ("https://esempio.it", "https://esempio.it/login", "utente", 7))
        self.assertEqual((a["Created" + UTC], a["Last Login" + UTC], a["Modified" + UTC]), (us(4), us(9), us(5)))
        self.assertEqual(a["Credenziali"], "cifrate, non lette")
        self.assertEqual(logins["{def}"]["HTTP Realm"], "Area riservata")
        self.assertNotIn("Times Used", logins["{def}"])
        self.assertTrue(any("voce di logins.json non valida" in m for m in errori(caso, "errore")))

        sess = hit_di(caso, "Firefox Sessioni")
        per_url = {s["URL"]: s for s in sess}
        due = per_url["https://esempio.it/due"]
        self.assertEqual((due["Stato"], due["Finestra"], due["Scheda"], due["Voce"], due["Voce corrente"]),
                         ("Aperta", 1, 1, 2, 1))
        self.assertEqual(due["Testo digitato nella barra"], "esempio.it/tre")
        self.assertEqual(per_url["https://esempio.it/uno"]["Voce corrente"], 0)
        self.assertEqual(due["Last Accessed" + UTC], us(10))
        self.assertEqual((due["Sessione avviata" + UTC], due["Sessione aggiornata" + UTC]), (us(10, 8), us(10, 17)))
        self.assertEqual(per_url["about:blank"]["Voce corrente"], 1)          # senza index: l'ultima
        chiusa = per_url["http://192.0.2.8/chiusa"]
        self.assertEqual((chiusa["Stato"], chiusa["Chiusa il" + UTC]), ("Chiusa", us(11)))
        self.assertEqual(per_url["https://esempio.it/finestra-chiusa"]["Stato"], "Finestra chiusa")
        self.assertEqual(per_url["https://esempio.it/x"]["Stato"], "Finestra chiusa")
        rec = per_url["https://esempio.it/recupero"]
        self.assertEqual((rec["File di sessione"], rec["Voce corrente"]), ("recovery.js", 0))   # index 9 fuori dalla lista: nessuna voce corrente

        # i segreti non sono mai nel database
        testo = tutto_il_testo(caso)
        for segreto in (SEGRETO_COOKIE, SEGRETO_UTENTE, SEGRETO_PASSWORD):
            self.assertNotIn(segreto, testo)
        cookie_campi = {r["nome"] for r in casodb.apri(caso).db.execute(
            "SELECT c.nome FROM campo c JOIN tipo_artefatto t ON t.tipo_id=c.tipo_id WHERE t.nome='Firefox Cookies'")}
        self.assertNotIn("Value", cookie_campi)

        # rilancio: stessi conteggi, nessun doppione
        riep2 = lancia(caso, self.base)
        self.assertEqual(riep2["hit_per_tipo"], riep["hit_per_tipo"])
        con = casodb.apri(caso).db
        n = con.execute("SELECT count(*) FROM hit").fetchone()[0]
        con.close()
        self.assertEqual(n, sum(riep["hit_per_tipo"].values()))

    def test_tor_browser_e_linux_da_riga_di_comando(self):
        t = profilo_tor(self.base)
        crea_places_recente(t / "places.sqlite")
        crea_cookies_recente(t / "cookies.sqlite", expiry_ms=True)
        l = profilo_linux(self.base)
        crea_places_recente(l / "places.sqlite")
        crea_form(l / "formhistory.sqlite")
        caso = nuovo_caso(self.base)
        r = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(caso), "--ingresso", str(self.base)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        riep = json.loads([x for x in r.stdout.splitlines() if x.startswith("{")][-1])
        self.assertEqual(riep["n_errori"], 0)
        self.assertEqual(riep["hit_per_tipo"]["Firefox Web History"], 8)
        self.assertEqual(riep["hit_per_tipo"]["Firefox Form History"], 1)
        storia = hit_di(caso, "Firefox Web History")
        self.assertEqual(sorted(h["Browser"] for h in storia), ["Firefox"] * 4 + ["Tor Browser"] * 4)
        self.assertEqual({h["Profilo"] for h in storia}, {"x1y2.default", "profile.default"})
        for c in hit_di(caso, "Firefox Cookies"):
            if c["Name"] == "sess":
                self.assertEqual(c["Expiration" + UTC], us(20))               # expiry in millisecondi

    def test_firefox_per_android(self):
        radice = self.base / "data" / "data"
        a = radice / "org.mozilla.firefox" / "files" / "mozilla" / "ab12cd.default"
        a.mkdir(parents=True)
        crea_places_recente(a / "places.sqlite")
        crea_cookies_recente(a / "cookies.sqlite")
        crea_form(a / "formhistory.sqlite")
        f = radice / "org.mozilla.fenix" / "databases"           # Fenix: la cronologia sta in databases/places.sqlite
        f.mkdir(parents=True)
        crea_places_recente(f / "places.sqlite")
        b = radice / "org.mozilla.firefox_beta" / "files"        # ... o in files/places.sqlite
        b.mkdir(parents=True)
        crea_places_recente(b / "places.sqlite")
        caso = nuovo_caso(self.base)
        riep = lancia(caso, self.base)
        self.assertEqual((riep["rc"], riep["n_errori"]), (0, 0))
        storia = hit_di(caso, "Firefox Web History")
        self.assertEqual(len(storia), 12)
        self.assertEqual({h["Browser"] for h in storia}, {"Firefox Android"})
        self.assertEqual({h["Profilo"] for h in storia}, {"ab12cd.default", "databases", "files"})
        self.assertEqual(len(hit_di(caso, "Firefox Form History")), 1)
        self.assertEqual({h["Browser"] for h in hit_di(caso, "Firefox Cookies")}, {"Firefox Android"})

    def test_schema_vecchio_senza_colonne(self):
        d = profilo_linux(self.base)
        c = sqlite3.connect(d / "places.sqlite")
        c.executescript("""
            CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER,
                favicon_id INTEGER, last_visit_date INTEGER);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER,
                visit_date INTEGER, visit_type INTEGER);
            CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, title TEXT);
            CREATE TABLE moz_favicons(id INTEGER PRIMARY KEY, url LONGVARCHAR, data BLOB, mime_type VARCHAR, expiration LONG);
            CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32));
            CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content LONGVARCHAR);
        """)
        c.execute("INSERT INTO moz_favicons VALUES (1,'https://esempio.it/i.ico',x'00','image/x-icon',?)", (us(26),))
        c.execute("INSERT INTO moz_places VALUES (1,'https://esempio.it/vecchio','Vecchio',2,1,?)", (us(4),))
        c.execute("INSERT INTO moz_historyvisits VALUES (1,0,1,?,1)", (us(4),))
        c.execute("INSERT INTO moz_bookmarks VALUES (1,1,1,0,'Vecchio')")
        c.execute("INSERT INTO moz_anno_attributes VALUES (1,'downloads/metaData')")
        c.execute("INSERT INTO moz_annos VALUES (1,1,1,'{non json')")           # metadati illeggibili: download senza dettagli
        c.commit()
        c.close()
        k = sqlite3.connect(d / "cookies.sqlite")
        k.execute("CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, "
                  "expiry INTEGER, creationTime INTEGER)")
        k.execute("INSERT INTO moz_cookies VALUES (1,'a',?,'esempio.it','/',?,?)", (SEGRETO_COOKIE, us(20) // 1_000_000, us(2)))
        k.commit()
        k.close()
        f = sqlite3.connect(d / "formhistory.sqlite")
        f.execute("CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT)")
        f.execute("INSERT INTO moz_formhistory VALUES (1,'q','x')")
        f.commit()
        f.close()
        caso = nuovo_caso(self.base)
        riep = lancia(caso, self.base)
        self.assertEqual(riep["n_errori"], 0, errori(caso, "errore"))
        self.assertEqual(riep["hit_per_tipo"], {
            "Firefox Web History": 1, "Firefox Web Visits": 1, "Firefox Bookmarks": 1, "Firefox Downloads": 1,
            "Firefox FavIcons": 1, "Firefox Cookies": 1, "Firefox Form History": 1})
        (h,) = hit_di(caso, "Firefox Web History")
        self.assertNotIn("Frecency", h)
        self.assertNotIn("Description", h)
        (v,) = hit_di(caso, "Firefox Web Visits")
        self.assertNotIn("Visit Source Code", v)
        (dl,) = hit_di(caso, "Firefox Downloads")
        self.assertEqual(dl["Download Source"], "https://esempio.it/vecchio")
        self.assertNotIn("State", dl)
        (b,) = hit_di(caso, "Firefox Bookmarks")
        self.assertNotIn("Date Added" + UTC, b)
        (i,) = hit_di(caso, "Firefox FavIcons")
        self.assertEqual((i["Page URL"], i["Icon URL"], i["Expiration" + UTC]),
                         ("https://esempio.it/vecchio", "https://esempio.it/i.ico", us(26)))
        (k1,) = hit_di(caso, "Firefox Cookies")
        self.assertEqual(k1["Expiration" + UTC], us(20))
        self.assertNotIn(SEGRETO_COOKIE, tutto_il_testo(caso))

    def test_wal_non_vuoto(self):
        d = profilo_linux(self.base)
        tmp = d / "places.sqlite"
        con = sqlite3.connect(tmp)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, "
                    "last_visit_date INTEGER)")
        con.commit()
        con.execute("INSERT INTO moz_places VALUES (1,'https://esempio.it/solo-nel-wal','WAL',1,?)", (us(5),))
        con.commit()
        wal = d / "places.sqlite-wal"
        self.assertGreater(wal.stat().st_size, 0)
        # copia coerente (database + wal + shm) mentre la connessione è ancora aperta: il WAL non è stato unito
        for suff in ("", "-wal", "-shm"):
            src = d / f"places.sqlite{suff}"
            if src.exists():
                (self.base / f"copia-places.sqlite{suff}").write_bytes(src.read_bytes())
        con.close()
        for suff in ("", "-wal", "-shm"):
            (d / f"places.sqlite{suff}").unlink(missing_ok=True)
        for suff in ("", "-wal", "-shm"):
            sorg = self.base / f"copia-places.sqlite{suff}"
            if sorg.exists():
                sorg.rename(d / f"places.sqlite{suff}")
        caso = nuovo_caso(self.base)
        riep = lancia(caso, d)
        self.assertEqual(riep["hit_per_tipo"], {"Firefox Web History": 1})
        self.assertTrue(any("WAL non vuoto" in m for m in errori(caso, "avviso")))
        self.assertEqual(list((caso / "log").glob("firefox_wal_*")), [], "la copia temporanea deve sparire")

    def test_file_rotti_e_tabelle_mancanti(self):
        d = profilo_win(self.base)
        (d / "places.sqlite").write_bytes(b"questo non e' un database SQLite" * 10)
        (d / "cookies.sqlite").write_bytes(b"")
        sqlite3.connect(d / "formhistory.sqlite").close()                       # database vuoto: nessuna tabella
        (d / "favicons.sqlite").write_bytes(b"")
        sqlite3.connect(d / "favicons.sqlite").execute("CREATE TABLE altro(x)").connection.commit()
        (d / "logins.json").write_text("{non json")
        (d / "sessionstore.jsonlz4").write_bytes(firefox.MAGIC_MOZLZ4 + b"\x05\x00\x00\x00\xf0")
        (d / "sessionstore.js").write_text("[1, 2]")
        t = profilo_tor(self.base)
        c = sqlite3.connect(t / "places.sqlite")                                 # places senza moz_places
        c.execute("CREATE TABLE altro(x)")
        c.commit()
        c.close()
        (t / "logins.json").write_text(json.dumps({"logins": "no"}))
        caso = nuovo_caso(self.base)
        riep = lancia(caso, self.base)
        self.assertEqual(riep["rc"], 0)
        self.assertEqual(riep["hit_per_tipo"], {})
        msg = errori(caso, "errore")
        for atteso in ("file illeggibile",):
            self.assertTrue(any(atteso in m for m in msg), msg)
        self.assertGreaterEqual(riep["n_errori"], 5)
        self.assertTrue(any("senza moz_places" in m for m in errori(caso, "avviso")))

    def test_record_non_scrivibile(self):
        """Un record che es.hit rifiuta con un'eccezione qualunque va negli errori e non ferma i successivi."""
        d = profilo_linux(self.base)
        crea_form(d / "formhistory.sqlite")
        c = sqlite3.connect(d / "formhistory.sqlite")
        c.execute("INSERT INTO moz_formhistory VALUES (2,'rifiutato','x',1,1,1,'g2')")
        c.commit()
        c.close()
        caso = nuovo_caso(self.base)
        originale = casodb.Esecuzione.hit

        def hit_che_rifiuta(self, tipo, valori, *a, **k):
            if valori.get("Name") == "rifiutato":
                raise ValueError("rifiutato dalla prova")
            return originale(self, tipo, valori, *a, **k)

        casodb.Esecuzione.hit = hit_che_rifiuta
        try:
            riep = lancia(caso, self.base)
        finally:
            casodb.Esecuzione.hit = originale
        self.assertEqual(riep["hit_per_tipo"], {"Firefox Form History": 1})
        self.assertTrue(any("record non scritto" in m for m in errori(caso, "errore")))

    def test_errore_di_programmazione_non_si_ingoia(self):
        """Un ErroreCaso (campo non definito) non è un errore del file: fa fallire l'esecuzione."""
        d = profilo_linux(self.base)
        crea_form(d / "formhistory.sqlite")
        caso = nuovo_caso(self.base)
        vecchio = firefox.TIPI["form"]
        firefox.TIPI["form"] = ("Form History", lambda: [firefox.Campo("Solo questo", "testo")])
        try:
            riep = lancia(caso, self.base)
        finally:
            firefox.TIPI["form"] = vecchio
        self.assertEqual(riep["stato"], "fallita")
        self.assertEqual(riep["rc"], 1)

    def test_sessione_json_semplice_con_mozlz4_valido(self):
        d = profilo_linux(self.base)
        contenuto = json.dumps({"windows": [{"tabs": [{"entries": [{"url": "https://esempio.it/a" + "0" * 20 + "b"}]}]}]}).encode()
        (d / "sessionstore.jsonlz4").write_bytes(firefox.MAGIC_MOZLZ4 + len(contenuto).to_bytes(4, "little") + lz4_sequenza(contenuto))
        caso = nuovo_caso(self.base)
        riep = lancia(caso, d)
        self.assertEqual(riep["hit_per_tipo"], {"Firefox Sessioni": 1})
        (h,) = hit_di(caso, "Firefox Sessioni")
        self.assertEqual(h["Stato"], "Aperta")
        self.assertNotIn("Last Accessed" + UTC, h)


if __name__ == "__main__":
    unittest.main(verbosity=2)
