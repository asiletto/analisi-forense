"""Costruzione di un profilo Chromium minimo per le prove dei parser dei browser.

Nessun dato reale: macchina PC-PROVA, utente mario, dominio esempio.org, indirizzi 192.0.2.x,
date nel 2020. Credenziali e chiavi sono generate in codice (DPAPI finta, password nota).
Questo modulo NON è codice del plugin: sta in prove/.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import sqlite3
import struct
from pathlib import Path

EPOCA_1601 = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
EPOCA_1970 = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def webkit(d: dt.datetime) -> int:
    """datetime UTC -> microsecondi dal 1601 (tempo Chromium)."""
    return int((d - EPOCA_1601).total_seconds() * 1_000_000)


def epoch(d: dt.datetime) -> int:
    return int((d - EPOCA_1970).total_seconds())


def D(giorno: int, ora: int = 12, minuto: int = 0, secondo: int = 0) -> dt.datetime:
    return dt.datetime(2020, 3, giorno, ora, minuto, secondo, tzinfo=dt.timezone.utc)


def _con(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(path)


def crea_history(path: Path) -> None:
    c = _con(path)
    c.executescript("""
        CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
            last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,
            from_visit INTEGER, external_referrer_url TEXT, transition INTEGER DEFAULT 0 NOT NULL,
            segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE visit_source(id INTEGER PRIMARY KEY, source INTEGER NOT NULL);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR, target_path LONGVARCHAR,
            start_time INTEGER, received_bytes INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER,
            interrupt_reason INTEGER, end_time INTEGER, opened INTEGER, last_access_time INTEGER,
            referrer VARCHAR, tab_url VARCHAR, mime_type VARCHAR);
        CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL,
            PRIMARY KEY(id, chain_index));
        CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
            term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
    """)
    c.execute("INSERT INTO urls VALUES (1,?,?,?,?,?,0)",
              ("http://esempio.org/pagina1", "Pagina uno", 3, 2, webkit(D(5, 10, 14, 20))))
    c.execute("INSERT INTO urls VALUES (2,?,?,?,?,?,1)",
              ("http://esempio.org/cerca?q=gatti", "Ricerca gatti", 1, 0, webkit(D(6, 9, 0, 0))))
    # visita 1: typed (link bar), con durata; visita 2: link, con from_visit
    c.execute("INSERT INTO visits VALUES (10,1,?,0,NULL,0x00000001,NULL,5000000)", (webkit(D(5, 10, 14, 20)),))
    c.execute("INSERT INTO visits VALUES (11,2,?,10,'http://esempio.org/pagina1',0,NULL,0)", (webkit(D(6, 9, 0, 0)),))
    c.execute("INSERT INTO visit_source VALUES (11, 0)")   # visita 11 = synced
    c.execute("INSERT INTO downloads VALUES (1,'g1','C:\\\\Users\\\\mario\\\\Downloads\\\\file.zip.crdownload',"
              "'C:\\\\Users\\\\mario\\\\Downloads\\\\file.zip',?,1024,2048,1,0,0,?,1,?,'',"
              "'http://esempio.org/pagina1','application/zip')",
              (webkit(D(7, 8, 0, 0)), webkit(D(7, 8, 1, 0)), webkit(D(7, 9, 0, 0))))
    c.execute("INSERT INTO downloads_url_chains VALUES (1,0,'http://esempio.org/redirect')")
    c.execute("INSERT INTO downloads_url_chains VALUES (1,1,'http://cdn.esempio.org/file.zip')")
    c.execute("INSERT INTO keyword_search_terms VALUES (2,2,'gatti','gatti')")
    c.commit()
    c.close()


def crea_cookies(path: Path) -> None:
    c = _con(path)
    c.executescript("""
        CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT DEFAULT '',
            name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL,
            expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL,
            last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL,
            priority INTEGER DEFAULT 1, samesite INTEGER DEFAULT 0, source_scheme INTEGER DEFAULT 2,
            source_port INTEGER DEFAULT 443, last_update_utc INTEGER DEFAULT 0, source_type INTEGER DEFAULT 0,
            has_cross_site_ancestor INTEGER DEFAULT 0);
    """)
    # cookie 1: valore in chiaro
    c.execute("INSERT INTO cookies(creation_utc,host_key,name,value,encrypted_value,path,expires_utc,"
              "is_secure,is_httponly,last_access_utc,has_expires,is_persistent,source_port) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (webkit(D(5)), "esempio.org", "sessione", "abc123", b"", "/", webkit(D(30)), 1, 1, webkit(D(6)), 1, 1, 443))
    # cookie 2: valore cifrato v10 (il parser lascia Value vuoto e segna Cifratura=v10)
    c.execute("INSERT INTO cookies(creation_utc,host_key,name,value,encrypted_value,path,expires_utc,"
              "is_secure,is_httponly,last_access_utc,has_expires,is_persistent,source_port) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (webkit(D(5)), "esempio.org", "token", "", b"v10" + b"\x00" * 20, "/", 0, 0, 0, webkit(D(6)), 0, 0, 80))
    c.commit()
    c.close()


def crea_web_data(path: Path) -> None:
    c = _con(path)
    c.executescript("""
        CREATE TABLE autofill(name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0,
            date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY(name, value));
        CREATE TABLE autofill_profiles(guid VARCHAR PRIMARY KEY, date_modified INTEGER, use_count INTEGER);
        CREATE TABLE autofill_profile_names(guid VARCHAR, first_name VARCHAR, middle_name VARCHAR,
            last_name VARCHAR, full_name VARCHAR);
        CREATE TABLE autofill_profile_emails(guid VARCHAR, email VARCHAR);
    """)
    c.execute("INSERT INTO autofill VALUES ('email','mario@esempio.org','mario@esempio.org',?,?,4)",
              (epoch(D(5)), epoch(D(8))))
    c.execute("INSERT INTO autofill_profiles VALUES ('P1',?,2)", (epoch(D(5)),))
    c.execute("INSERT INTO autofill_profile_names VALUES ('P1','Mario','','Rossi','Mario Rossi')")
    c.execute("INSERT INTO autofill_profile_emails VALUES ('P1','mario@esempio.org')")
    c.commit()
    c.close()


def crea_favicons(path: Path) -> None:
    c = _con(path)
    c.executescript("""
        CREATE TABLE icon_mapping(id INTEGER PRIMARY KEY, page_url LONGVARCHAR NOT NULL, icon_id INTEGER, page_url_type INTEGER DEFAULT 0);
        CREATE TABLE favicons(id INTEGER PRIMARY KEY, url LONGVARCHAR NOT NULL, icon_type INTEGER DEFAULT 1);
        CREATE TABLE favicon_bitmaps(id INTEGER PRIMARY KEY, icon_id INTEGER NOT NULL, last_updated INTEGER DEFAULT 0,
            image_data BLOB, width INTEGER DEFAULT 0, height INTEGER DEFAULT 0, last_requested INTEGER DEFAULT 0);
    """)
    c.execute("INSERT INTO favicons VALUES (1,'http://esempio.org/favicon.ico',1)")
    c.execute("INSERT INTO icon_mapping VALUES (1,'http://esempio.org/pagina1',1,0)")
    c.execute("INSERT INTO favicon_bitmaps VALUES (1,1,?,?,16,16,0)", (webkit(D(5)), b"\x00\x01\x02"))
    c.commit()
    c.close()


def crea_top_sites(path: Path) -> None:
    c = _con(path)
    c.execute("CREATE TABLE top_sites(url TEXT NOT NULL PRIMARY KEY, url_rank INTEGER NOT NULL, title TEXT NOT NULL)")
    c.execute("INSERT INTO top_sites VALUES ('http://esempio.org/pagina1',0,'Pagina uno')")
    c.commit()
    c.close()


def crea_shortcuts(path: Path) -> None:
    c = _con(path)
    c.execute("CREATE TABLE omni_box_shortcuts(id VARCHAR PRIMARY KEY, text VARCHAR, fill_into_edit VARCHAR, url VARCHAR,"
              "document_type INTEGER, contents VARCHAR, contents_class VARCHAR, description VARCHAR, description_class VARCHAR,"
              "transition INTEGER, type INTEGER, keyword VARCHAR, last_access_time INTEGER, number_of_hits INTEGER)")
    c.execute("INSERT INTO omni_box_shortcuts VALUES ('S1','gat','gatti','http://esempio.org/cerca?q=gatti',0,"
              "'Ricerca gatti','','','',1,0,'',?,2)", (webkit(D(6)),))
    c.commit()
    c.close()


def crea_nap(path: Path) -> None:
    c = _con(path)
    c.execute("CREATE TABLE network_action_predictor(id VARCHAR PRIMARY KEY, user_text VARCHAR, url VARCHAR,"
              "number_of_hits INTEGER, number_of_misses INTEGER)")
    c.execute("INSERT INTO network_action_predictor VALUES ('N1','ese','http://esempio.org/pagina1',3,1)")
    c.commit()
    c.close()


def crea_profilo(base: Path, browser: str = "Chrome") -> Path:
    """Crea un profilo Chromium minimo sotto `base` e restituisce la cartella User Data."""
    sotto = "Google/Chrome" if browser == "Chrome" else "Microsoft/Edge"
    ud = base / "Users" / "mario" / "AppData" / "Local" / sotto / "User Data"
    d = ud / "Default"
    crea_history(d / "History")
    crea_cookies(d / "Network" / "Cookies")
    crea_web_data(d / "Web Data")
    crea_favicons(d / "Favicons")
    crea_top_sites(d / "Top Sites")
    crea_shortcuts(d / "Shortcuts")
    crea_nap(d / "Network Action Predictor")
    # un file rotto: deve finire tra gli errori senza fermare il resto
    (d / "Top Sites").with_name("Top Sites")  # già creato
    return ud


def crea_file_rotto(ud: Path) -> None:
    """Rende illeggibile un database (per provare la gestione degli errori): sovrascrive Favicons con spazzatura."""
    (ud / "Default" / "Favicons").write_bytes(b"non e' sqlite" * 10)


# ============================================================ catena DPAPI sintetica (per credenziali_browser)

SID_PROVA = "S-1-5-21-1111111111-2222222222-3333333333-1000"


def _guid_stringa(b: bytes) -> str:
    import struct
    d1, d2, d3 = struct.unpack_from("<IHH", b, 0)
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{b[8:10].hex()}-{b[10:16].hex()}"


def crea_dpapi(base: Path, browser: str, password: str, sid: str = SID_PROVA):
    """Crea, in reverse, una master key DPAPI, un blob DPAPI che protegge una chiave AES, e la chiave AES.

    Scrive la master key in Users/mario/AppData/Roaming/Microsoft/Protect/<SID>/<guid> e restituisce
    (chiave_aes, local_state_dict). Usa AES-256-CBC + SHA-512 come la DPAPI moderna.
    """
    import os
    import struct
    from Crypto.Cipher import AES

    guid_bytes = os.urandom(16)
    guid = _guid_stringa(guid_bytes)
    masterkey_64 = os.urandom(64)

    secret = hashlib.sha1(password.encode("utf-16-le")).digest()
    base_key = hmac.new(secret, (sid + "\x00").encode("utf-16-le"), hashlib.sha1).digest()

    # --- file della master key ---
    salt = os.urandom(16)
    rounds = 8000
    hmac_salt = os.urandom(16)
    k = hmac.new(base_key, hmac_salt, hashlib.sha512).digest()
    hmac_val = hmac.new(k, masterkey_64, hashlib.sha512).digest()        # 64 byte
    chiaro = hmac_salt + hmac_val + masterkey_64                          # 16+64+64 = 144
    derivata = hashlib.pbkdf2_hmac("sha512", base_key, salt, rounds, 32 + 16)
    key, iv = derivata[:32], derivata[32:48]
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(chiaro)
    mk_blob = struct.pack("<I16sIII", 2, salt, rounds, 0x800E, 0x6610) + enc
    header = b"\x02\x00\x00\x00" + b"\x00" * 8 + guid.encode("utf-16-le") + b"\x00" * 8
    header += struct.pack("<QQQQ", len(mk_blob), 0, 0, 0)
    mk_file = header + mk_blob

    sotto = "Google/Chrome" if browser == "Chrome" else "Microsoft/Edge"
    prot = base / "Users" / "mario" / "AppData" / "Roaming" / "Microsoft" / "Protect" / sid
    prot.mkdir(parents=True, exist_ok=True)
    (prot / guid).write_bytes(mk_file)

    # --- chiave AES protetta da un blob DPAPI ---
    import hmac as _hmac  # noqa
    aes_key = os.urandom(32)
    salt_b = os.urandom(16)
    sessione = hmac.new(masterkey_64, salt_b, hashlib.sha512).digest()    # >=32: usata come chiave
    key_b = sessione[:32]
    pad = 16 - (len(aes_key) % 16) or 16
    pt = aes_key + bytes([pad]) * pad
    enc_data = AES.new(key_b, AES.MODE_CBC, b"\x00" * 16).encrypt(pt)
    blob = struct.pack("<I", 2) + b"\x00" * 16 + struct.pack("<I", 1) + guid_bytes + struct.pack("<I", 0)
    blob += struct.pack("<I", 0)                                          # desc_len
    blob += struct.pack("<II", 0x6610, 256)                              # calg + algolen
    blob += struct.pack("<I", len(salt_b)) + salt_b
    blob += struct.pack("<I", 0)                                          # hmac1 len
    blob += struct.pack("<II", 0x800E, 512)                             # halg + hashlen
    blob += struct.pack("<I", 0)                                          # hmac2 len
    blob += struct.pack("<I", len(enc_data)) + enc_data
    blob += struct.pack("<I", 0)                                          # sign len

    local_state = {"os_crypt": {"encrypted_key": base64_b64encode(b"DPAPI" + blob)}}
    _ = del_browser = sotto  # silenzia linter
    return aes_key, local_state


def base64_b64encode(b: bytes) -> str:
    import base64
    return base64.b64encode(b).decode("ascii")


def cifra_v10(aes_key: bytes, testo: str) -> bytes:
    import os
    from Crypto.Cipher import AES
    nonce = os.urandom(12)
    ct, tag = AES.new(aes_key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(testo.encode("utf-8"))
    return b"v10" + nonce + ct + tag


def crea_login_data(path: Path, voci, per_account: bool = False) -> None:
    """voci: lista di (origin_url, username, password_value_bytes)."""
    c = _con(path)
    c.execute("""CREATE TABLE logins(origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
        username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR,
        signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
        scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0,
        date_password_modified INTEGER NOT NULL DEFAULT 0, id INTEGER PRIMARY KEY AUTOINCREMENT)""")
    for i, (url, user, pv) in enumerate(voci, 1):
        c.execute("INSERT INTO logins(origin_url,username_value,password_value,signon_realm,date_created,"
                  "blacklisted_by_user,scheme,times_used,date_last_used,date_password_modified) "
                  "VALUES (?,?,?,?,?,0,0,3,?,?)",
                  (url, user, pv, url, webkit(D(5)), webkit(D(8)), webkit(D(7))))
    c.commit()
    c.close()


def crea_local_state(path: Path, local_state: dict, con_v20: bool = False) -> None:
    import os
    if con_v20:
        local_state.setdefault("os_crypt", {})["app_bound_encrypted_key"] = base64_b64encode(b"APPB" + os.urandom(600))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(local_state), encoding="utf-8")
