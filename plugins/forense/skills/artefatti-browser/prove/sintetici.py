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


def _kdf_masterkey(hashname: str, passphrase: bytes, salt: bytes, klen: int, rounds: int) -> bytes:
    """La derivazione della chiave di cifratura di una master key, com'è in Windows (e nel
    plugin): NON è PBKDF2 RFC 2898, a ogni iterazione l'HMAC prende il XOR parziale."""
    import struct as _struct
    out, i = b"", 1
    while len(out) < klen:
        derivato = hmac.new(passphrase, salt + _struct.pack("!L", i), hashname).digest()
        i += 1
        for _ in range(rounds - 1):
            derivato = bytes(a ^ b for a, b in zip(derivato, hmac.new(passphrase, derivato, hashname).digest()))
        out += derivato
    return out[:klen]


def crea_masterkey_file(guid_bytes: bytes, chiave_64: bytes, passphrase: bytes, rounds: int = 1000) -> bytes:
    """Crea in reverse il file di una master key DPAPI (SHA-512 + AES-256, come Windows 10+).
    Il chiaro è hmac_salt(16) + hmac(64) + chiave(64) = 144 byte, multiplo esatto del blocco:
    niente riempimento, come nei file veri."""
    import os
    import struct
    from Crypto.Cipher import AES
    guid = _guid_stringa(guid_bytes)
    salt = os.urandom(16)
    hmac_salt = os.urandom(16)
    k = hmac.new(passphrase, hmac_salt, hashlib.sha512).digest()
    hmac_val = hmac.new(k, chiave_64, hashlib.sha512).digest()
    chiaro = hmac_salt + hmac_val + chiave_64
    assert len(chiaro) % 16 == 0
    derivata = _kdf_masterkey("sha512", passphrase, salt, 32 + 16, rounds)
    enc = AES.new(derivata[:32], AES.MODE_CBC, derivata[32:48]).encrypt(chiaro)
    mk_blob = struct.pack("<I16sIII", 2, salt, rounds, 0x800E, 0x6610) + enc
    header = b"\x02\x00\x00\x00" + b"\x00" * 8 + guid.encode("utf-16-le") + b"\x00" * 12
    header += struct.pack("<QQQQ", len(mk_blob), 0, 0, 0)
    return header + mk_blob


def cifra_blob_dpapi(chiave_mk: bytes, guid_bytes: bytes, chiaro: bytes, entropy: bytes = b"") -> bytes:
    """Crea in reverse un blob DPAPI come li accetta decifra_blob_dpapi: chiave di sessione
    = HMAC-SHA-1(SHA-1(master key)) sul salt (variante tipo 2) e firma di integrità finale."""
    import os
    import struct
    from Crypto.Cipher import AES
    k = hashlib.sha1(chiave_mk).digest()
    salt = os.urandom(16)
    hmac_field = os.urandom(32)
    sessione = hmac.new(k, salt + entropy, hashlib.sha512).digest()
    key = sessione[:32]                                     # aes-256: la derivazione tronca
    pad = -len(chiaro) % 16 or 16
    data = AES.new(key, AES.MODE_CBC, b"\x00" * 16).encrypt(chiaro + bytes([pad]) * pad)
    # intestazione: versione 1 e il GUID del provider DPAPI (d0 8c 9d df...: quello che il
    # plugin cerca nei file SystemKeys con rfind)
    provider = b"\xd0\x8c\x9d\xdf\x01\x15\xd1\x11\x8c\x7a\x00\xc0\x4f\xc2\x97\xeb"
    blob = b"\x01\x00\x00\x00" + provider + struct.pack("<I", 1) + guid_bytes + struct.pack("<I", 0)
    blob += struct.pack("<I", 0)                            # desc_len
    blob += struct.pack("<II", 0x6610, 256)                 # calg + algolen
    blob += struct.pack("<I", len(salt)) + salt
    blob += struct.pack("<I", 0)                            # hmac1 len
    blob += struct.pack("<II", 0x800E, 512)                 # halg + hashlen
    blob += struct.pack("<I", len(hmac_field)) + hmac_field
    blob += struct.pack("<I", len(data)) + data
    sign = hmac.new(k, hmac_field + entropy + blob[20:], hashlib.sha512).digest()
    return blob + struct.pack("<I", len(sign)) + sign


def crea_dpapi(base: Path, browser: str, password: str, sid: str = SID_PROVA):
    """Crea in reverse una master key DPAPI dell'utente, un blob DPAPI che protegge una chiave
    AES, e la chiave AES (v10/v11). Scrive la master key in
    Users/mario/AppData/Roaming/Microsoft/Protect/<SID>/<guid> e restituisce
    (chiave_aes, local_state_dict, chiave della master key, guid bytes della master key).
    """
    import os
    guid_bytes = os.urandom(16)
    guid = _guid_stringa(guid_bytes)
    masterkey_64 = os.urandom(64)

    secret = hashlib.sha1(password.encode("utf-16-le")).digest()
    passphrase = hmac.new(secret, (sid + "\x00").encode("utf-16-le"), hashlib.sha1).digest()

    sotto = "Google/Chrome" if browser == "Chrome" else "Microsoft/Edge"
    prot = base / "Users" / "mario" / "AppData" / "Roaming" / "Microsoft" / "Protect" / sid
    prot.mkdir(parents=True, exist_ok=True)
    (prot / guid).write_bytes(crea_masterkey_file(guid_bytes, masterkey_64, passphrase))

    import os as _os                                     # già importato sopra: per chiarezza
    aes_key = _os.urandom(32)
    blob = cifra_blob_dpapi(masterkey_64, guid_bytes, aes_key)
    local_state = {"os_crypt": {"encrypted_key": base64_b64encode(b"DPAPI" + blob)}}
    _ = del_browser = sotto  # silenzia linter
    return aes_key, local_state, masterkey_64, guid_bytes


def crea_v20(base: Path, chiave_mk_utente: bytes, guid_utente: bytes, userkey: bytes, flag: int):
    """Crea in reverse il materiale v20/App-Bound di un profilo: master key di sistema
    (Protect/S-1-5-18) sbloccata dalla userkey di DPAPI_SYSTEM, chiave KSP in un file SystemKeys
    (per i livelli 3/4) e il valore APPB di Local State (blob di sistema -> blob utente ->
    framing -> content). Restituisce (chiave del browser, app_bound_encrypted_key b64)."""
    import os
    import struct
    from Crypto.Cipher import AES, ChaCha20
    import credenziali_browser as cb                      # costanti dei livelli (chiavi fisse/XOR/entropy)

    # --- master key di sistema ---
    guid_sys = os.urandom(16)
    mk_sistema = os.urandom(64)
    prot = base / "Windows" / "System32" / "Microsoft" / "Protect" / "S-1-5-18"
    prot.mkdir(parents=True, exist_ok=True)
    (prot / _guid_stringa(guid_sys)).write_bytes(crea_masterkey_file(guid_sys, mk_sistema, userkey))

    # --- content: chiave del browser incapsulata secondo il livello ---
    key2 = os.urandom(32)                                  # chiave del GCM finale
    browser_key = os.urandom(32)
    iv = os.urandom(12)
    ct, tag = AES.new(key2, AES.MODE_GCM, nonce=iv).encrypt_and_digest(browser_key)
    if flag == 1:
        incapsulata = AES.new(cb._CHIAVE_V20_1, AES.MODE_CBC, b"\x00" * 16).encrypt(key2)
    elif flag == 2:
        incapsulata = ChaCha20.new(key=cb._CHIAVE_V20_2, nonce=b"\x00" * 12).encrypt(key2)
    else:
        ksp_key = os.urandom(32)
        xor = cb._XOR_V20_3 if flag == 3 else cb._XOR_V20_4
        key1 = bytes(a ^ b for a, b in zip(key2, xor))
        incapsulata = AES.new(ksp_key, AES.MODE_CBC, b"\x00" * 16).encrypt(key1)
        kdbm = b"KDBM" + struct.pack("<II", 1, len(ksp_key)) + ksp_key
        sk = base / "ProgramData" / "Microsoft" / "Crypto" / "SystemKeys"
        sk.mkdir(parents=True, exist_ok=True)
        nome = f"{os.urandom(16).hex()}_{_guid_stringa(os.urandom(16))}"
        (sk / nome).write_bytes(b"intestazione-di-prova" + cifra_blob_dpapi(mk_sistema, guid_sys, kdbm,
                                                                            entropy=cb._ENTROPY_KSP))
    content = bytes([flag]) + incapsulata + iv + ct + tag                    # 1+32+12+32+16 = 93

    # --- blob utente (framing di validazione) e blob di sistema (APPB) ---
    header = b"\x03\x00" + b"C:\\Program Files\\Google\\Chrome".ljust(30, b"\x00")[:30]
    framing = struct.pack("<I", len(header)) + header + struct.pack("<I", len(content)) + content
    blob2 = cifra_blob_dpapi(chiave_mk_utente, guid_utente, framing)
    blob1 = cifra_blob_dpapi(mk_sistema, guid_sys, blob2)
    return browser_key, base64_b64encode(b"APPB" + blob1)


def cifra_v20(chiave: bytes, testo: str) -> bytes:
    import os
    from Crypto.Cipher import AES
    nonce = os.urandom(12)
    ct, tag = AES.new(chiave, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(testo.encode("utf-8"))
    return b"v20" + nonce + ct + tag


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


def cifra_cookie_v20(chiave: bytes, testo: str, dominio: bytes = b"d" * 32) -> bytes:
    """Un encrypted_value di cookie in stile v20: il chiaro porta 32 byte di hash del dominio
    davanti al valore (come i cookie veri di Chrome 130+)."""
    import os
    from Crypto.Cipher import AES
    nonce = os.urandom(12)
    ct, tag = AES.new(chiave, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(dominio + testo.encode("utf-8"))
    return b"v20" + nonce + ct + tag


# ============================================================ hive fittizi (SAM/SYSTEM/SECURITY) e segreti LSA

class _Val:
    __slots__ = ("name", "value")

    def __init__(self, name, value):
        self.name, self.value = name, value


class _Key:
    def __init__(self, valori=(), cls=""):
        self._v = list(valori)
        self._cls = cls

    def get_values(self):
        return self._v

    def get_class_name(self):
        return self._cls


class _StubHive:
    def __init__(self, keys):
        self._k = keys

    def get_key(self, path):
        if path not in self._k:
            raise KeyError(path)
        return self._k[path]


class _Ctx:
    def __init__(self, h):
        self.hive = h

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


LSA = r"\ControlSet001\Control\Lsa"
CLASSI_OK = ("00112233", "44556677", "8899aabb", "ccddeeff")   # 32 hex = 16 byte (bootkey)


def stub_system(classi=CLASSI_OK, con_select=True, manca=None):
    keys = {}
    if con_select:
        keys[r"\Select"] = _Key([_Val("Current", 1)])
    for n, c in zip(("JD", "Skew1", "GBG", "Data"), classi):
        if n != manca:
            keys[fr"{LSA}\{n}"] = _Key(cls=c)
    return _StubHive(keys)


def f_aes(bootkey):
    """F con hashed bootkey in stile AES (Windows 10+): Key0[0]=2, DataLen@12, Salt@16:32, dati@32:64."""
    _ = bootkey                                            # i dati sono casuali: il bootkey non serve
    import os
    import struct
    key0 = bytes([2]) + bytes(11) + struct.pack("<I", 32) + os.urandom(16) + os.urandom(32)
    return bytes(0x68) + key0


def f_rc4(bootkey):
    """F con hashed bootkey in stile RC4 (fino a Windows 2012R2): Key0[0]=1, salt@8:24, chiave@24:40, chk@40:56."""
    import os
    import hashlib
    import struct
    from Crypto.Cipher import ARC4
    import credenziali_browser as cb
    salt, hbk = os.urandom(16), os.urandom(16)
    chk = hashlib.md5(hbk + cb._ANUM + hbk + cb._AQWERTY).digest()
    rc4key = hashlib.md5(salt + cb._AQWERTY + bootkey + cb._ANUM).digest()
    enc = ARC4.new(rc4key).encrypt(hbk + chk)
    return bytes(0x68) + bytes([1]) + bytes(7) + salt + enc


def v_blob(revision, nt_len=40):
    import struct
    v = bytearray(0x200)
    struct.pack_into("<I", v, 0xA8, 0)              # offset relativo -> nt_off = 0xCC
    struct.pack_into("<I", v, 0xAC, nt_len)
    struct.pack_into("<H", v, 0xCC + 2, revision)   # SAM_HASH: PekID(2), Revision(2)
    return bytes(v)


def stub_sam(f=None, v=None, rid=1000, con_users=True):
    keys = {}
    if f is not None:
        keys[r"\SAM\Domains\Account"] = _Key([_Val("F", f)])
    if con_users and v is not None:
        keys[fr"\SAM\Domains\Account\Users\{rid:08X}"] = _Key([_Val("V", v)])
    return _StubHive(keys)


def stub_completo(manca_lsa=None, f_non_bytes=False):
    import credenziali_browser as cb
    bk = cb.bootkey_da_system(stub_system(manca=manca_lsa))
    keys = dict(stub_system(manca=manca_lsa)._k)
    keys[r"\SAM\Domains\Account"] = _Key([_Val("F", 123 if f_non_bytes else f_aes(bk))])
    keys[r"\SAM\Domains\Account\Users\000003E8"] = _Key([_Val("V", v_blob(2))])
    return _StubHive(keys)


def _segreto_lsa(chiave: bytes, secret: bytes) -> bytes:
    """Crea in reverse un valore cifrato dei segreti LSA, come lo decifra _decifra_segreto_lsa."""
    import os
    import struct
    from Crypto.Cipher import AES
    import credenziali_browser as cb
    blob = struct.pack("<I", len(secret)) + bytes(12) + secret
    salt = os.urandom(32)
    tmp = cb._sha256_iterato(chiave, salt)
    enc = b""
    for i in range(0, len(blob), 16):
        enc += AES.new(tmp, AES.MODE_CBC, b"\x00" * 16).encrypt(blob[i:i + 16].ljust(16, b"\x00"))
    return bytes(28) + salt + enc


def stub_security(bootkey: bytes, machinekey: bytes, userkey: bytes) -> "_StubHive":
    """SECURITY fittizio: PolEKList (chiave LSA) e DPAPI_SYSTEM, cifrati come i segreti veri."""
    import os
    lsa_key = os.urandom(32)
    pol = bytearray(84)
    pol[52:84] = lsa_key                                  # la chiave LSA corrente sta a 52
    keys = {
        r"\Policy\PolEKList": _Key([_Val("", _segreto_lsa(bootkey, bytes(pol)))]),
        r"\Policy\Secrets\DPAPI_SYSTEM\CurrVal": _Key([_Val("", _segreto_lsa(lsa_key, bytes(4) + machinekey + userkey))]),
    }
    return _StubHive(keys)


def _estratto_finto(caso, pv):
    if pv.endswith("SYSTEM"):
        return Path("/finto/SYSTEM")
    if pv.endswith("SECURITY"):
        return Path("/finto/SECURITY")
    return None                                          # il SAM non c'è: si usa --password


def _registro_fittizio(system_hive, security_hive):
    import types

    m = types.ModuleType("registro")

    def Hive(p):
        return _Ctx(security_hive if str(p).endswith("SECURITY") else system_hive)
    m.Hive = Hive
    return m
