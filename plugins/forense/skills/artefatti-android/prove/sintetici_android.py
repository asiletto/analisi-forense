"""Dati SINTETICI per le prove della skill artefatti-android (tutti inventati: mario, +39 000 0000000, esempio.it, 2020).

Contiene i costruttori dei database SQLite con gli schemi Android minimi, un codificatore ABX (il formato binario di
Android 12+) e le funzioni per eseguire un parser in-process.
"""
import contextlib
import importlib.util
import io
import json
import shutil
import sqlite3
import struct
import sys
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPTS = PLUGIN / "skills" / "artefatti-android" / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPTS))
import casodb   # noqa: E402

MS_2020 = 1_577_934_245_000          # 2020-01-02T03:04:05Z
S_2020 = 1_577_934_245


def carica(nome_file: str):
    """Importa uno script (anche con il trattino nel nome) come modulo."""
    p = SCRIPTS / nome_file
    spec = importlib.util.spec_from_file_location(p.stem.replace("-", "_"), p)
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def esegui(modulo, caso: Path, ingresso: Path, extra=()) -> dict:
    """Lancia un parser in-process e restituisce il suo riepilogo JSON."""
    out = io.StringIO()
    argv = ["--caso", str(caso), "--ingresso", str(ingresso), *extra]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        codice = modulo.parser_comune.avvia(modulo.__file__, modulo.elabora, modulo.VERSIONE, argv=argv)
    righe = [r for r in out.getvalue().splitlines() if r.startswith("{")]
    riep = json.loads(righe[-1])
    riep["codice"] = codice
    return riep


def nuovo_caso(base: Path) -> Path:
    caso = base / "caso"
    casodb.apri(caso, crea=True).chiudi()
    return caso


def hit(caso: Path, tipo: str) -> list[dict]:
    c = casodb.apri(caso, sola_lettura=True)
    try:
        return [json.loads(r[0]) for r in c.db.execute(
            "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (tipo,))]
    finally:
        c.chiudi()


def problemi(caso: Path) -> list[tuple]:
    """(livello, messaggio) di errori e avvisi del caso."""
    c = casodb.apri(caso, sola_lettura=True)
    try:
        return [(r["livello"], r["messaggio"]) for r in c.db.execute("SELECT * FROM v_errori")]
    finally:
        c.chiudi()


def scrivi(percorso: Path, dati) -> Path:
    percorso.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(dati, str):
        percorso.write_text(dati, encoding="utf-8")
    else:
        percorso.write_bytes(dati)
    return percorso


def sqlite(percorso: Path, script: str) -> Path:
    percorso.parent.mkdir(parents=True, exist_ok=True)
    percorso.unlink(missing_ok=True)
    con = sqlite3.connect(percorso)
    con.executescript(script)
    con.commit()
    con.close()
    return percorso


# ------------------------------------------------------------------ database

def mmssms(percorso: Path) -> Path:
    return sqlite(percorso, f"""
    CREATE TABLE sms(_id INTEGER PRIMARY KEY, thread_id INT, address TEXT, date INT, date_sent INT, read INT,
                     status INT, type INT, subject TEXT, body TEXT);
    INSERT INTO sms VALUES (1, 10, '+39 000 0000001', {MS_2020}, {MS_2020 - 1000}, 1, -1, 1, NULL, 'ciao dal test');
    INSERT INTO sms VALUES (2, 10, '+39 000 0000001', {MS_2020 + 60000}, 0, 1, 0, 2, NULL, 'risposta');
    INSERT INTO sms VALUES (3, 11, '+39 000 0000002', 0, 0, 0, 0, 3, 'oggetto', 'bozza');
    INSERT INTO sms VALUES (4, 11, '+39 000 0000002', {MS_2020}, 0, 0, 0, 9, NULL, NULL);
    CREATE TABLE pdu(_id INTEGER PRIMARY KEY, thread_id INT, date INT, msg_box INT, read INT, sub TEXT, m_type INT);
    INSERT INTO pdu VALUES (1, 12, {S_2020}, 1, 1, 'foto', 132);
    INSERT INTO pdu VALUES (2, 12, {S_2020 + 5}, 2, 1, NULL, 128);
    INSERT INTO pdu VALUES (3, 12, 0, NULL, NULL, NULL, NULL);
    INSERT INTO pdu VALUES (4, 12, {S_2020}, 7, 0, NULL, 128);
    CREATE TABLE addr(_id INTEGER PRIMARY KEY, msg_id INT, address TEXT, type INT);
    INSERT INTO addr VALUES (1, 1, '+39 000 0000003', 137);
    INSERT INTO addr VALUES (2, 1, 'insert-address-token', 151);
    INSERT INTO addr VALUES (3, 2, '+39 000 0000003', 151);
    INSERT INTO addr VALUES (4, 2, 'mario@esempio.it', 151);
    INSERT INTO addr VALUES (5, NULL, 'orfano', 151);
    CREATE TABLE part(_id INTEGER PRIMARY KEY, mid INT, seq INT, ct TEXT, text TEXT);
    INSERT INTO part VALUES (1, 1, 0, 'application/smil', '<smil/>');
    INSERT INTO part VALUES (2, 1, 1, 'text/plain', 'testo dell mms');
    INSERT INTO part VALUES (3, 1, 2, 'image/jpeg', NULL);
    INSERT INTO part VALUES (4, 2, 0, 'text/plain', 'altro testo');
    INSERT INTO part VALUES (5, NULL, 0, 'text/plain', 'orfano');
    """)


def mmssms_senza_tabelle(percorso: Path) -> Path:
    return sqlite(percorso, "CREATE TABLE altro(x INT);")


def bugle(percorso: Path, con_wal: bool = False) -> Path:
    """Database di Google Messages minimale. Con `con_wal` una riga sta solo nel WAL."""
    percorso.parent.mkdir(parents=True, exist_ok=True)
    for suff in ("", "-wal", "-shm"):
        percorso.with_name(percorso.name + suff).unlink(missing_ok=True)
    con = sqlite3.connect(percorso)
    if con_wal:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
    con.executescript(f"""
    CREATE TABLE participants(_id INTEGER PRIMARY KEY, normalized_destination TEXT, send_destination TEXT,
                              display_destination TEXT, full_name TEXT);
    INSERT INTO participants VALUES (1, '+390000000000', '+39 000 0000000', 'io', NULL);
    INSERT INTO participants VALUES (2, '+390000000001', '+39 000 0000001', '000 0000001', 'Mario Rossi');
    INSERT INTO participants VALUES (3, NULL, NULL, NULL, NULL);
    CREATE TABLE conversation_participants(_id INTEGER PRIMARY KEY, conversation_id INT, participant_id INT);
    INSERT INTO conversation_participants VALUES (1, 100, 1);
    INSERT INTO conversation_participants VALUES (2, 100, 2);
    INSERT INTO conversation_participants VALUES (3, 101, 3);
    CREATE TABLE messages(_id INTEGER PRIMARY KEY, conversation_id INT, sender_id INT, self_id INT,
                          sent_timestamp INT, received_timestamp INT, message_protocol INT, message_status INT,
                          read INT, mms_subject TEXT, sender_send_destination TEXT);
    INSERT INTO messages VALUES (1, 100, 2, 1, {MS_2020}, {MS_2020 + 100}, 0, 100, 1, NULL, NULL);
    INSERT INTO messages VALUES (2, 100, 1, 1, {MS_2020 + 5000}, 0, 0, 1, 1, NULL, NULL);
    INSERT INTO messages VALUES (3, 100, NULL, NULL, {MS_2020}, 0, 1, 3, 1, 'mms', NULL);
    INSERT INTO messages VALUES (4, 100, NULL, NULL, {MS_2020}, {MS_2020}, 2, 105, 0, NULL, NULL);
    INSERT INTO messages VALUES (5, 999, NULL, NULL, 0, 0, 7, 250, 0, NULL, '+39 000 0000009');
    INSERT INTO messages VALUES (6, 101, 3, 1, {MS_2020}, {MS_2020}, 0, 100, 0, NULL, NULL);
    INSERT INTO messages VALUES (7, 101, 1, 1, {MS_2020}, {MS_2020}, NULL, 1, 0, NULL, NULL);
    CREATE TABLE parts(_id INTEGER PRIMARY KEY, message_id INT, text TEXT, content_type TEXT);
    INSERT INTO parts VALUES (1, 1, 'ciao bugle', 'text/plain');
    INSERT INTO parts VALUES (2, 2, 'ok bugle', 'text/plain');
    INSERT INTO parts VALUES (3, 3, NULL, 'image/png');
    INSERT INTO parts VALUES (4, 3, '<smil/>', 'application/smil');
    INSERT INTO parts VALUES (5, NULL, 'x', 'text/plain');
    """)
    con.commit()
    if con_wal:
        con.execute("INSERT INTO messages VALUES (8, 100, 2, 1, %d, %d, 0, 100, 0, NULL, NULL)" % (MS_2020, MS_2020))
        con.execute("INSERT INTO parts VALUES (6, 8, 'solo nel wal', 'text/plain')")
        con.commit()
        copie = {}
        for suff in ("", "-wal", "-shm"):                      # istantanea con il WAL ancora pieno
            src = percorso.with_name(percorso.name + suff)
            copie[suff] = src.read_bytes()
        con.close()                                           # la chiusura fa il checkpoint e toglie il WAL
        for suff, dati in copie.items():
            percorso.with_name(percorso.name + suff).write_bytes(dati)
    else:
        con.close()
    return percorso


def calllog(percorso: Path) -> Path:
    return sqlite(percorso, f"""
    CREATE TABLE calls(_id INTEGER PRIMARY KEY, number TEXT, date INT, duration INT, type INT, name TEXT,
                       countryiso TEXT, geocoded_location TEXT, features INT, phone_account_address TEXT,
                       subscription_id TEXT, is_read INT);
    INSERT INTO calls VALUES (1, '+39 000 0000001', {MS_2020}, 65, 1, 'Mario', 'IT', 'Italia', 0, '+39 000 0000000', '1', 1);
    INSERT INTO calls VALUES (2, '+39 000 0000002', {MS_2020}, 0, 3, NULL, NULL, NULL, 1, NULL, NULL, 0);
    INSERT INTO calls VALUES (3, '+39 000 0000003', 0, 5, 2, NULL, 'IT', NULL, NULL, NULL, NULL, NULL);
    INSERT INTO calls VALUES (4, '+39 000 0000004', {MS_2020}, NULL, 99, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO calls VALUES (5, NULL, {MS_2020}, 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    """)


def contacts2_nuovo(percorso: Path) -> Path:
    """contacts2.db con schema recente: accounts + account_id, senza tabella calls."""
    return sqlite(percorso, f"""
    CREATE TABLE accounts(_id INTEGER PRIMARY KEY, account_name TEXT, account_type TEXT);
    INSERT INTO accounts VALUES (1, 'mario@esempio.it', 'com.google');
    CREATE TABLE raw_contacts(_id INTEGER PRIMARY KEY, account_id INT, display_name TEXT, deleted INT, starred INT,
                              contact_last_updated_timestamp INT);
    INSERT INTO raw_contacts VALUES (1, 1, 'Mario Rossi', 0, 1, {MS_2020});
    INSERT INTO raw_contacts VALUES (2, NULL, 'Senza account', 1, 0, NULL);
    CREATE TABLE mimetypes(_id INTEGER PRIMARY KEY, mimetype TEXT);
    INSERT INTO mimetypes VALUES (1, 'vnd.android.cursor.item/phone_v2');
    INSERT INTO mimetypes VALUES (2, 'vnd.android.cursor.item/email_v2');
    INSERT INTO mimetypes VALUES (3, 'vnd.android.cursor.item/organization');
    INSERT INTO mimetypes VALUES (4, 'vnd.android.cursor.item/note');
    CREATE TABLE data(_id INTEGER PRIMARY KEY, raw_contact_id INT, mimetype_id INT, data1 TEXT);
    INSERT INTO data VALUES (1, 1, 1, '+39 000 0000001');
    INSERT INTO data VALUES (2, 1, 1, '+39 000 0000011');
    INSERT INTO data VALUES (3, 1, 2, 'mario@esempio.it');
    INSERT INTO data VALUES (4, 1, 3, 'Esempio SPA');
    INSERT INTO data VALUES (5, 1, 4, 'nota da ignorare');
    INSERT INTO data VALUES (6, 1, 1, NULL);
    """)


def contacts2_vecchio(percorso: Path) -> Path:
    """contacts2.db con schema vecchio: account_name/account_type nel raw contact, tabella calls, times_contacted."""
    return sqlite(percorso, f"""
    CREATE TABLE raw_contacts(_id INTEGER PRIMARY KEY, account_name TEXT, account_type TEXT, display_name TEXT,
                              deleted INT, starred INT, last_time_contacted INT, times_contacted INT);
    INSERT INTO raw_contacts VALUES (1, 'luigi@esempio.it', 'com.google', 'Luigi', 0, 0, {MS_2020}, 4);
    INSERT INTO raw_contacts VALUES (2, NULL, 'solo.tipo', 'Solo tipo', 0, 0, 0, 'x');
    INSERT INTO raw_contacts VALUES (3, NULL, NULL, 'Locale', 0, 0, NULL, NULL);
    CREATE TABLE mimetypes(_id INTEGER PRIMARY KEY, mimetype TEXT);
    CREATE TABLE data(_id INTEGER PRIMARY KEY, raw_contact_id INT, mimetype_id INT, data1 TEXT);
    CREATE TABLE calls(_id INTEGER PRIMARY KEY, number TEXT, date INT, duration INT, type INT);
    INSERT INTO calls VALUES (1, '+39 000 0000005', {MS_2020}, 10, 2);
    """)


def contacts2_senza_raw(percorso: Path) -> Path:
    return sqlite(percorso, "CREATE TABLE calls(_id INTEGER PRIMARY KEY, number TEXT);")


def accounts(percorso: Path, ce: bool = True) -> Path:
    extra = ", last_password_entry_time_millis_epoch INT, password TEXT" if ce else ""
    valori = "(1, 'mario@esempio.it', 'com.google')"
    if ce:
        valori = "(1, 'mario@esempio.it', 'com.google', %d, 'SEGRETO-DA-NON-LEGGERE')" % MS_2020
    return sqlite(percorso, f"""
    CREATE TABLE accounts(_id INTEGER PRIMARY KEY, name TEXT, type TEXT{extra});
    INSERT INTO accounts VALUES {valori};
    CREATE TABLE authtokens(_id INTEGER PRIMARY KEY, accounts_id INT, type TEXT, authtoken TEXT);
    INSERT INTO authtokens VALUES (1, 1, 'oauth', 'TOKEN-SEGRETO');
    """)


# ------------------------------------------------------------------ ABX (Android 12+)

class Abx:
    """Scrittore ABX di prova (specchio di android.util.BinaryXmlSerializer)."""

    def __init__(self):
        self.b = bytearray(b"ABX\x00")
        self.tab: list[str] = []
        self.b.append(0x10)                          # START_DOCUMENT | NULL

    def _utf(self, s):
        d = s.encode("utf-8")
        self.b += struct.pack(">H", len(d)) + d

    def _interned(self, s):
        if s in self.tab:
            self.b += struct.pack(">H", self.tab.index(s))
        else:
            self.b += struct.pack(">H", 0xFFFF)
            self._utf(s)
            self.tab.append(s)

    def start(self, nome):
        self.b.append(2 | (3 << 4))
        self._interned(nome)
        return self

    def end(self, nome):
        self.b.append(3 | (3 << 4))
        self._interned(nome)
        return self

    def attr(self, nome, valore, tipo="str"):
        codici = {"null": 1, "str": 2, "interned": 3, "hex": 4, "b64": 5, "int": 6, "inthex": 7, "long": 8,
                  "longhex": 9, "float": 10, "double": 11, "true": 12, "false": 13}
        self.b.append(15 | (codici[tipo] << 4))
        self._interned(nome)
        if tipo == "str":
            self._utf(valore)
        elif tipo == "interned":
            self._interned(valore)
        elif tipo in ("hex", "b64"):
            self.b += struct.pack(">H", len(valore)) + valore
        elif tipo == "int":
            self.b += struct.pack(">i", valore)
        elif tipo == "inthex":
            self.b += struct.pack(">I", valore)
        elif tipo == "long":
            self.b += struct.pack(">q", valore)
        elif tipo == "longhex":
            self.b += struct.pack(">Q", valore)
        elif tipo == "float":
            self.b += struct.pack(">f", valore)
        elif tipo == "double":
            self.b += struct.pack(">d", valore)
        return self

    def testo(self, s, token=4):
        self.b.append(token | (2 << 4))
        self._utf(s)
        return self

    def grezzo(self, byte, dati=b""):
        self.b.append(byte)
        self.b += dati
        return self

    def fine(self):
        self.b.append(0x11)
        return bytes(self.b)


def packages_abx() -> bytes:
    a = Abx().start("packages")
    a.start("package").attr("name", "com.esempio.app", "interned").attr("codePath", "/data/app/~~x/com.esempio.app-y==")
    a.attr("publicFlags", 0, "int").attr("ft", 0x1_6F5E_1234_00 + 5, "longhex").attr("it", MS_2020, "longhex")
    a.attr("ut", MS_2020 + 86_400_000, "longhex").attr("version", 42, "int").attr("userId", 10123, "int")
    a.attr("installer", "com.android.vending").attr("installInitiator", "com.android.vending")
    a.start("sigs").attr("count", 1, "int").end("sigs").end("package")
    a.start("package").attr("name", "com.android.chrome").attr("publicFlags", 1, "int").attr("it", MS_2020, "longhex")
    a.attr("sharedUserId", 10001, "int").end("package")
    a.start("updated-package").attr("name", "com.android.chrome").attr("flags", "1").end("updated-package")
    a.start("package").attr("it", "ZZ").end("package")                         # senza nome: saltato
    a.testo("testo libero").grezzo(9 | (2 << 4), b"\x00\x02ab").grezzo(7 | (2 << 4), b"\x00\x01 ")
    a.end("packages")
    return a.fine()


def packages_xml_testo() -> str:
    return f"""<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<packages>
  <package name="com.esempio.testo" codePath="/data/app/com.esempio.testo-1" flags="0" ft="{MS_2020:x}" it="{MS_2020:x}" ut="{MS_2020:x}" version="7" userId="10200" installer="com.android.vending" />
  <package name="com.android.settings" codePath="/system/priv-app/Settings" flags="0x1" it="zz" ut="" version="1" sharedUserId="1000" />
  <package name="com.senza.date" flags="boh" />
  <package name="com.senza.flag" />
  <updated-package name="com.android.settings" codePath="/system/priv-app/Settings" ft="0" it="0" ut="0" version="1" />
</packages>
"""


def packages_list() -> str:
    return ("com.esempio.testo 10200 0 /data/user/0/com.esempio.testo default:targetSdkVersion=33 3002,3003\n"
            "com.solo.lista 10300 1 /data/user/0/com.solo.lista default:targetSdkVersion=30\n"
            "riga_troppo_corta\n"
            "com.minimo 10400\n")


def wifi_store_xml() -> str:
    return """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<WifiConfigStoreData>
<int name="Version" value="3" />
<NetworkList>
<Network>
<WifiConfiguration>
<string name="ConfigKey">&quot;RetePsk&quot;WPA_PSK</string>
<string name="SSID">&quot;RetePsk&quot;</string>
<null name="BSSID" />
<string name="PreSharedKey">&quot;PSK-SEGRETA-DA-NON-LEGGERE&quot;</string>
<null name="WEPKeys" />
<boolean name="HiddenSSID" value="false" />
<string name="CreatorName">com.esempio.app</string>
<string name="DefaultGwMacAddress">00:00:00:00:00:01</string>
<string name="RandomizedMacAddress">02:00:00:00:00:02</string>
<string name="CreationTime">time=01-02 03:04:05.000</string>
<SecurityParamsList><SecurityParams><int name="SecurityType" value="2" /></SecurityParams></SecurityParamsList>
</WifiConfiguration>
<NetworkStatus>
<boolean name="HasEverConnected" value="true" />
<boolean name="AutoJoinEnabled" value="false" />
</NetworkStatus>
</Network>
<Network>
<WifiConfiguration>
<string name="SSID">&quot;ReteAperta&quot;</string>
<boolean name="HiddenSSID" value="true" />
<boolean name="HasEverConnected" value="false" />
<SecurityParamsList><SecurityParams><int name="SecurityType" value="0" /></SecurityParams></SecurityParamsList>
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<string name="SSID">&quot;ReteSae&quot;</string>
<int name="SecurityType" value="4" />
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<string name="SSID">ReteNonQuotata</string>
<int name="SecurityType" value="77" />
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<string name="SSID">&quot;ReteStrana&quot;</string>
<string name="SecurityType">abc</string>
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<string name="ConfigKey">&quot;x&quot;WEP</string>
<string name="SSID">&quot;ReteWep&quot;</string>
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<int name="SecurityType" value="2" />
</WifiConfiguration>
</Network>
<Network>
<NetworkStatus><boolean name="HasEverConnected" value="true" /></NetworkStatus>
</Network>
</NetworkList>
</WifiConfigStoreData>
"""


def wifi_store_abx() -> bytes:
    a = Abx().start("WifiConfigStoreData").start("NetworkList").start("Network").start("WifiConfiguration")
    a.start("string").attr("name", "SSID").testo('"ReteAbx"').end("string")
    a.start("string").attr("name", "ConfigKey").testo('"ReteAbx"SAE').end("string")
    a.end("WifiConfiguration").end("Network").end("NetworkList").end("WifiConfigStoreData")
    return a.fine()


def bt_config() -> str:
    return """[Info]
FileSource = Empty
TimeCreated = 2020-01-02 03:04:05

[Adapter]
Address = 00:00:00:00:00:aa
Name = Telefono di prova
ScanMode = 1
LinkKey = DA-NON-LEGGERE

[00:00:00:00:00:01]
Name = Cuffie di prova
DevClass = 7936
DevType = 1
AddrType = 0
Manufacturer = 15
Timestamp = %d
LinkKey = CHIAVE-DA-NON-LEGGERE
LE_KEY_PENC = ALTRA-CHIAVE
PinLength = 4

[00:00:00:00:00:02]
DevType = 2
DevClass = 1

[Metrics]
Salt256Bit = ZZZ
orfana = senza sezione valida
""" % S_2020


def settings_xml() -> str:
    return """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<settings version="1">
  <setting id="1" name="device_name" value="Telefono di Mario" package="android" />
  <setting id="2" name="adb_enabled" value="1" package="android" />
  <setting id="3" name="token_segreto" value="DA-NON-LEGGERE" package="android" />
  <setting id="4" name="enabled_accessibility_services" value="%s" package="android" />
  <setting id="5" name="android_id" value="" package="android" />
</settings>
""" % ("x" * 700)


def settings_abx() -> bytes:
    a = Abx().start("settings").attr("version", 1, "int")
    a.start("setting").attr("name", "auto_time").attr("value", "1").attr("package", "android").end("setting")
    a.end("settings")
    a.start("namespaceHashes").end("namespaceHashes")        # Android 13: secondo elemento di primo livello
    return a.fine()


def build_prop() -> str:
    return f"""# build.prop di prova
ro.build.version.release=13
ro.build.version.sdk=33
ro.build.version.security_patch=2020-01-05
ro.build.display.id=TQ1A.000000.001
ro.product.manufacturer=EsempioCorp
ro.product.brand=esempio
ro.product.model=Telefono 1
ro.product.device=tel1
ro.build.fingerprint=esempio/tel1/tel1:13/TQ1A/1:user/release-keys
ro.build.type=user
ro.build.date.utc={S_2020}
linea senza uguale
"""


def usagestats_xml(nome: str = "1577934245000") -> str:
    return """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<usagestats version="1" endTime="86400000">
<packages>
<package lastTimeActive="5000" package="com.esempio.app" timeActive="12000" lastEvent="1" />
<package lastTimeActive="x" package="com.altra.app" timeActive="y" />
<package package="" />
</packages>
</usagestats>
"""


# ------------------------------------------------------------------ protobuf (usagestats di Android 10+)

def pb_varint(n: int) -> bytes:
    n &= (1 << 64) - 1                     # i negativi su 10 byte, come fa protobuf
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_v(numero: int, valore: int) -> bytes:
    """Campo varint."""
    return pb_varint(numero << 3) + pb_varint(valore)


def pb_l(numero: int, dati) -> bytes:
    """Campo a lunghezza prefissata (stringa o messaggio annidato)."""
    if isinstance(dati, str):
        dati = dati.encode()
    return pb_varint((numero << 3) | 2) + pb_varint(len(dati)) + dati


def pb_32(numero: int, valore: int) -> bytes:
    return pb_varint((numero << 3) | 5) + valore.to_bytes(4, "little")


def pb_64(numero: int, valore: int) -> bytes:
    return pb_varint((numero << 3) | 1) + valore.to_bytes(8, "little")


def usagestats_v1() -> bytes:
    """IntervalStatsProto (Android 10): pool di stringhe, 2 pacchetti, 4 eventi. Inizio intervallo = nome del file."""
    pool = pb_v(1, 5) + b"".join(pb_l(2, s) for s in
                                  ("com.esempio.app", "com.esempio.app.MainActivity", "com.altra.app", "com.root"))
    p1 = pb_v(2, 1) + pb_v(3, 5000) + pb_v(4, 12000) + pb_v(5, 1) + pb_v(6, 7) + pb_v(8, 100) + pb_v(9, 3000) \
        + pb_v(10, 4000) + pb_v(11, 9000)
    p2 = pb_l(1, "com.stringa.diretta") + pb_v(4, 5)                        # nome in chiaro, senza altri campi
    e1 = pb_v(2, 1) + pb_v(4, 2) + pb_v(5, 1000) + pb_v(6, 2) + pb_v(7, 1) + pb_v(14, 99) + pb_v(15, 4) \
        + pb_l(9, "scorciatoia1") + pb_v(13, 2) + pb_v(17, 3)
    e2 = pb_v(2, 1) + pb_v(5, 2000) + pb_v(7, 2)                            # MOVE_TO_BACKGROUND, senza classe
    e3 = pb_l(1, "com.diretto.nome") + pb_l(3, "com.diretto.Classe") + pb_v(5, (-500) & ((1 << 64) - 1)) \
        + pb_v(7, 17)                                                         # nomi in chiaro, tempo negativo
    e4 = pb_v(2, 9) + pb_v(5, 3000) + pb_v(7, 11) + pb_v(11, 30) + pb_v(7, 200)   # indice fuori dal pool; tipo ignoto
    return (pb_v(1, 86_400_000) + pb_l(2, pool) + pb_v(3, 1) + pb_v(4, 1) + pb_l(10, pb_v(1, 2) + pb_v(2, 5))
            + pb_l(20, p1) + pb_l(20, p2) + pb_l(21, pb_v(2, 1)) + pb_l(22, e1) + pb_l(22, e2) + pb_l(22, e3)
            + pb_l(22, e4))


MAPPINGS_V2 = (pb_v(1, 3) + pb_l(2, pb_v(1, 1) + pb_l(2, "com.esempio.app") + pb_l(2, "com.esempio.app.Main")
                                 + pb_l(2, "com.esempio.app.Altra"))
               + pb_l(2, pb_v(1, 2) + pb_l(2, "com.altra.app")) + pb_l(2, pb_l(2, "senza.token"))   # senza token: ignorata
               + pb_v(3, 1))                                                                         # campo ignorato


def usagestats_v2(con_extra: bool = True) -> bytes:
    """IntervalStatsObfuscatedProto (Android 11+): token al posto dei nomi (valore = token + 1)."""
    p1 = pb_v(1, 1) + pb_v(3, 5000) + pb_v(4, 12000) + pb_v(5, 23) + pb_v(6, 7) + pb_v(10, 4000) + pb_v(11, 9000)
    p2 = pb_v(1, 2) + pb_v(4, 5)
    p3 = pb_v(1, 7) + pb_v(4, 1)                                             # token non nei mappings
    e1 = pb_v(1, 1) + pb_v(2, 2) + pb_v(3, 1000) + pb_v(4, 2) + pb_v(5, 1) + pb_v(8, 10) + pb_v(10, 77) \
        + pb_v(11, 2) + pb_v(12, 1) + pb_v(7, 3) + pb_v(9, 2) + pb_v(13, 3)
    e2 = pb_v(1, 1) + pb_v(2, 3) + pb_v(3, 2000) + pb_v(5, 2) + pb_v(8, 45)
    e3 = pb_v(1, 2) + pb_v(2, 9) + pb_v(3, 3000) + pb_v(5, 15) + pb_v(8, 77)    # classe non nei mappings; bucket ignoto
    e4 = pb_v(5, 18) + pb_v(3, 4000)                                         # senza pacchetto
    contatori = pb_l(12, pb_v(1, 3) + pb_v(2, 7000)) + pb_l(10, pb_v(1, 2))          # keyguard mostrato; interattivo senza tempo
    config = pb_l(21, pb_l(1, b"cfg") + pb_v(2, 2000) + pb_v(3, 9000) + pb_v(4, 4) + pb_v(5, 1))
    tot = (pb_v(1, 86_400_000) + pb_v(2, 1) + pb_v(3, 1) + contatori + config + pb_l(20, p1) + pb_l(20, p2) + pb_l(20, p3)
           + pb_l(22, e1) + pb_l(22, e2) + pb_l(22, e3) + pb_l(22, e4))
    if con_extra:
        tot += pb_l(23, pb_l(1, "com.pendente") + pb_v(3, 5)) + pb_l(24, pb_l(1, "com.uso") + pb_v(2, 5))
    return tot


# ------------------------------------------------------------------ allegati MMS (tabella part con _data)

JPEG = b"\xff\xd8\xff\xe0" + b"CONTENUTO-ALLEGATO-NON-DEVE-ARRIVARE-NEL-CASO" * 50
PNG = b"\x89PNG\r\n\x1a\n" + b"png" * 40
DATA_PARTS = "/data/user/0/com.android.providers.telephony/app_parts/"


def mmssms_allegati(percorso: Path) -> Path:
    """mmssms.db con la tabella part completa (name, cl, fn, _data) e allegati di ogni tipo di caso particolare."""
    d = DATA_PARTS
    return sqlite(percorso, f"""
    CREATE TABLE pdu(_id INTEGER PRIMARY KEY, thread_id INT, date INT, msg_box INT, read INT, sub TEXT, m_type INT);
    INSERT INTO pdu VALUES (1, 12, {S_2020}, 1, 1, 'foto', 132);
    INSERT INTO pdu VALUES (2, 12, {S_2020 + 5}, 2, 1, NULL, 128);
    CREATE TABLE addr(_id INTEGER PRIMARY KEY, msg_id INT, address TEXT, type INT);
    INSERT INTO addr VALUES (1, 1, '+39 000 0000003', 137);
    INSERT INTO addr VALUES (2, 2, '+39 000 0000003', 151);
    CREATE TABLE part(_id INTEGER PRIMARY KEY, mid INT, seq INT, ct TEXT, name TEXT, chset INT, cl TEXT, fn TEXT,
                      _data TEXT, text TEXT);
    INSERT INTO part VALUES (1, 1, 0, 'application/smil', NULL, NULL, NULL, NULL, NULL, '<smil/>');
    INSERT INTO part VALUES (2, 1, 1, 'text/plain', NULL, 106, NULL, NULL, NULL, 'testo');
    INSERT INTO part VALUES (3, 1, 2, 'image/jpeg', 'foto.jpg', NULL, NULL, NULL, '{d}PART_1.jpg', NULL);
    INSERT INTO part VALUES (4, 1, 3, 'video/3gpp', NULL, NULL, 'clip.3gp', NULL, '{d}PART_2.3gp', NULL);
    INSERT INTO part VALUES (5, 2, 0, 'audio/amr', 'voce.amr', NULL, NULL, NULL, '{d}PART_3.amr', NULL);
    INSERT INTO part VALUES (6, 2, 1, 'application/pdf', NULL, NULL, NULL, 'doc.pdf', '../../etc/passwd', NULL);
    INSERT INTO part VALUES (7, 99, 0, 'image/png', 'orfana.png', NULL, NULL, NULL, '{d}PART_4.png', NULL);
    INSERT INTO part VALUES (8, 2, 2, 'image/gif', 'nodata.gif', NULL, NULL, NULL, NULL, NULL);
    INSERT INTO part VALUES (9, 2, 3, 'application/octet-stream', 'vuoto', NULL, NULL, NULL, '{d}', NULL);
    INSERT INTO part VALUES (10, 1, 4, 'image/jpeg', NULL, NULL, NULL, 'f.jpg', '{d}PART_5.jpg', NULL);
    INSERT INTO part VALUES (11, 1, 5, 'application/zip', 'cartella.zip', NULL, NULL, NULL, '{d}PART_6.zip', NULL);
    INSERT INTO part VALUES (12, 1, 6, 'text/x-vcard', 'c.vcf', NULL, NULL, NULL, '{d}PART_7.vcf', NULL);
    INSERT INTO part VALUES (13, NULL, 0, 'image/png', 'senza_mid.png', NULL, NULL, NULL, '{d}PART_4.png', NULL);
    """)


# ------------------------------------------------------------------ WhatsApp e Telegram (schemi minimi, dati inventati)

def b64_sha256(dati: bytes) -> str:
    import base64
    import hashlib
    return base64.b64encode(hashlib.sha256(dati).digest()).decode()


FOTO_WA = b"\xff\xd8\xff\xe0" + b"foto-whatsapp-inventata" * 20
VIDEO_WA = b"\x00\x00\x00\x18ftypmp42" + b"video-inventato" * 20
DOC_WA = b"%PDF-1.4 documento inventato"


def whatsapp_wa_db(percorso: Path) -> Path:
    return sqlite(percorso, """
    CREATE TABLE wa_contacts(_id INTEGER PRIMARY KEY, jid TEXT, is_whatsapp_user BOOLEAN, status TEXT,
        status_timestamp INTEGER, number TEXT, display_name TEXT, given_name TEXT, family_name TEXT, wa_name TEXT,
        company TEXT);
    INSERT INTO wa_contacts VALUES (1, '390000000001@s.whatsapp.net', 1, 'ciao a tutti', 1577934245000, '+39 000 0000001',
        'Mario Rossi', 'Mario', 'Rossi', 'Mario R.', NULL);
    INSERT INTO wa_contacts VALUES (2, '390000000004@s.whatsapp.net', 0, NULL, 0, '+39 000 0000004', NULL, NULL, NULL,
        'Anna', 'Ditta Esempio');
    INSERT INTO wa_contacts VALUES (3, NULL, 1, NULL, NULL, NULL, 'senza jid', NULL, NULL, NULL, NULL);
    """)


def whatsapp_msgstore_nuovo(percorso: Path) -> Path:
    t = 1_577_934_245_000
    return sqlite(percorso, f"""
    CREATE TABLE jid(_id INTEGER PRIMARY KEY, user TEXT, server TEXT, agent INT, device INT, type INT, raw_string TEXT);
    INSERT INTO jid VALUES (1, '390000000001', 's.whatsapp.net', 0, 0, 0, '390000000001@s.whatsapp.net');
    INSERT INTO jid VALUES (2, '120363000000000001', 'g.us', 0, 0, 1, '120363000000000001@g.us');
    INSERT INTO jid VALUES (3, 'status', 'broadcast', 0, 0, 11, 'status@broadcast');
    INSERT INTO jid VALUES (4, '390000000004', 's.whatsapp.net', 0, 0, 0, '390000000004@s.whatsapp.net');
    INSERT INTO jid VALUES (5, '390000000009', 'lid', 0, 0, 0, NULL);
    INSERT INTO jid VALUES (6, NULL, NULL, 0, 0, 0, NULL);
    INSERT INTO jid VALUES (7, 'lista', 'broadcast', 0, 0, 5, 'lista@broadcast');
    INSERT INTO jid VALUES (8, '1', 'newsletter', 0, 0, 5, '1@newsletter');
    CREATE TABLE chat(_id INTEGER PRIMARY KEY, jid_row_id INT, hidden INT, subject TEXT, created_timestamp INT,
        sort_timestamp INT, archived INT, unseen_message_count INT);
    INSERT INTO chat VALUES (1, 1, 0, NULL, {t}, {t + 9000}, 0, 2);
    INSERT INTO chat VALUES (2, 2, 0, 'Gruppo prova', {t}, {t + 5000}, 1, 0);
    INSERT INTO chat VALUES (3, 3, 1, NULL, 0, 0, NULL, NULL);
    INSERT INTO chat VALUES (4, 99, 0, NULL, NULL, NULL, 0, 0);
    INSERT INTO chat VALUES (5, 7, 0, NULL, NULL, NULL, 0, 0);
    INSERT INTO chat VALUES (6, 8, 0, NULL, NULL, NULL, 0, 0);
    CREATE TABLE message(_id INTEGER PRIMARY KEY, chat_row_id INT, from_me INT, key_id TEXT, sender_jid_row_id INT,
        status INT, timestamp INT, received_timestamp INT, message_type INT, text_data TEXT, starred INT);
    INSERT INTO message VALUES (1, 1, 0, 'K1', 0, 0, {t}, {t + 100}, 0, 'ciao', 0);
    INSERT INTO message VALUES (2, 1, 1, 'K2', 0, 13, {t + 1000}, 0, 0, 'ok', 1);
    INSERT INTO message VALUES (3, 2, 0, 'K3', 4, 0, {t + 2000}, {t + 2050}, 1, NULL, 0);
    INSERT INTO message VALUES (4, 2, 1, 'K4', 0, 5, {t + 3000}, 0, 3, NULL, 0);
    INSERT INTO message VALUES (5, 2, 0, 'K5', 4, 0, {t + 4000}, 0, 9, NULL, 0);
    INSERT INTO message VALUES (6, 3, 0, 'K6', 0, 0, {t + 5000}, 0, 7, NULL, 0);
    INSERT INTO message VALUES (7, 99, NULL, 'K7', 0, 0, 0, 0, 25, 'tipo ignoto', 0);
    INSERT INTO message VALUES (8, 1, 0, 'K8', 0, 0, {t + 6000}, 0, 2, NULL, 0);
    INSERT INTO message VALUES (9, 1, 0, 'K9', 0, 0, {t + 7000}, 0, 20, NULL, 0);
    INSERT INTO message VALUES (10, 1, 0, 'K10', 0, 0, {t + 8000}, 0, 3, NULL, 0);
    INSERT INTO message VALUES (11, 1, 0, 'K11', 0, 0, {t + 9000}, 0, NULL, NULL, 0);
    CREATE TABLE message_media(message_row_id INT, file_path TEXT, file_size INT, mime_type TEXT, media_name TEXT,
        file_hash TEXT, media_duration INT, width INT, height INT, media_caption TEXT, media_key BLOB);
    INSERT INTO message_media VALUES (3, 'Media/WhatsApp Images/IMG-1.jpg', {len(FOTO_WA)}, 'image/jpeg', NULL, '{b64_sha256(FOTO_WA)}',
        0, 640, 480, 'didascalia', X'DEADBEEF');
    INSERT INTO message_media VALUES (4, 'Media/WhatsApp Video/VID-1.mp4', {len(VIDEO_WA)}, 'video/mp4', NULL, '{b64_sha256(b"altro")}',
        12, 320, 240, NULL, X'DEADBEEF');
    INSERT INTO message_media VALUES (5, NULL, {len(DOC_WA)}, 'application/pdf', 'doc.pdf', '{b64_sha256(DOC_WA)}', 0, 0, 0, NULL, NULL);
    INSERT INTO message_media VALUES (8, 'Media/WhatsApp Audio/manca.opus', 10, 'audio/ogg', NULL, 'non-base64!', 3, NULL, NULL, NULL, NULL);
    INSERT INTO message_media VALUES (9, 'Media/WhatsApp Stickers/doppio.webp', 5, 'image/webp', NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO message_media VALUES (10, '../../etc/nome' || char(0), 5, 'video/mp4', 'rifiutato/con/barre', NULL, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO message_media VALUES (11, '', 5, 'application/zip', 'x.zip', NULL, NULL, NULL, NULL, NULL, NULL);
    CREATE TABLE call_log(_id INTEGER PRIMARY KEY, jid_row_id INT, from_me INT, call_id TEXT, transaction_id INT,
        timestamp INT, video_call INT, duration INT, call_result INT, bytes_transferred INT, group_jid_row_id INT);
    INSERT INTO call_log VALUES (1, 1, 1, 'C1', 0, {t + 10000}, 0, 65, 5, 1234, NULL);
    INSERT INTO call_log VALUES (2, 4, 0, 'C2', 0, {t + 11000}, 1, 0, 2, 0, 2);
    INSERT INTO call_log VALUES (3, 99, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    CREATE TABLE group_participant_user(_id INTEGER PRIMARY KEY, group_jid_row_id INT, user_jid_row_id INT, rank INT, pending INT);
    INSERT INTO group_participant_user VALUES (1, 2, 1, 1, 0);
    INSERT INTO group_participant_user VALUES (2, 2, 4, 0, 0);
    INSERT INTO group_participant_user VALUES (3, 2, 99, 0, 0);
    """)


def whatsapp_msgstore_vecchio(percorso: Path) -> Path:
    t = 1_577_934_245_000
    return sqlite(percorso, f"""
    CREATE TABLE messages(_id INTEGER PRIMARY KEY, key_remote_jid TEXT, key_from_me INT, key_id TEXT, status INT,
        data TEXT, timestamp INT, received_timestamp INT, media_wa_type INT, remote_resource TEXT, starred INT,
        media_mime_type TEXT, media_size INT, media_name TEXT, media_hash TEXT, media_duration INT, media_caption TEXT);
    INSERT INTO messages VALUES (1, '390000000001@s.whatsapp.net', 0, 'V1', 0, 'vecchio', {t}, {t}, 0, NULL, 0, NULL, 0, NULL, NULL, 0, NULL);
    INSERT INTO messages VALUES (2, '120363000000000001@g.us', 0, 'V2', 0, NULL, {t}, 0, 1, '390000000004@s.whatsapp.net', 0,
        'image/jpeg', {len(FOTO_WA)}, 'IMG-1.jpg', '{b64_sha256(FOTO_WA)}', 0, 'cap');
    INSERT INTO messages VALUES (3, '120363000000000001@g.us', 1, 'V3', 5, NULL, {t}, 0, 7, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO messages VALUES (4, '390000000001@s.whatsapp.net', NULL, 'V4', 0, NULL, 0, 0, 2, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    INSERT INTO messages VALUES (5, '390000000001@s.whatsapp.net', 1, 'V5', 0, NULL, {t}, 0, 3, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    CREATE TABLE chat_list(_id INTEGER PRIMARY KEY, key_remote_jid TEXT, subject TEXT, creation INT, sort_timestamp INT,
        archived INT, unseen_msg_count INT);
    INSERT INTO chat_list VALUES (1, '390000000001@s.whatsapp.net', NULL, 0, {t}, 0, 1);
    INSERT INTO chat_list VALUES (2, '120363000000000001@g.us', 'Gruppo vecchio', {t}, {t}, 0, 0);
    CREATE TABLE group_participants(_id INTEGER PRIMARY KEY, gjid TEXT, jid TEXT, admin INT, pending INT, sent_sender_key INT);
    INSERT INTO group_participants VALUES (1, '120363000000000001@g.us', '390000000004@s.whatsapp.net', 1, 0, 0);
    INSERT INTO group_participants VALUES (2, '120363000000000001@g.us', '', 0, 0, 0);
    """)


# TL di Telegram (little endian; stringhe con prefisso di lunghezza e riempimento a 4 byte)

def tl_i32(n: int) -> bytes:
    return struct.pack("<I", n & 0xFFFFFFFF)


def tl_stringa(dati) -> bytes:
    if isinstance(dati, str):
        dati = dati.encode()
    if len(dati) < 254:
        grezzo = bytes([len(dati)]) + dati
    else:
        grezzo = b"\xfe" + len(dati).to_bytes(3, "little") + dati
    return grezzo + b"\x00" * (-len(grezzo) % 4)


def tl_peer(tipo: str, ident: int, vecchio: bool = False) -> bytes:
    cons = {"utente": 0x59511722, "gruppo": 0x36C6019A, "canale": 0xA2A5371E}
    cons_v = {"utente": 0x9DB1BC6D, "gruppo": 0xBAD0E5BB, "canale": 0xBDDDE532}
    if vecchio:
        return tl_i32(cons_v[tipo]) + tl_i32(ident)
    return tl_i32(cons[tipo]) + struct.pack("<q", ident)


def tl_messaggio(mid, data, testo="ciao", flags=0, mittente=None, peer=None, dopo_peer=b"", cons=0x38116EE0,
                 vecchio=False):
    """Un messaggio TL: costruttore, flags, id, from_id?, peer_id, <dopo_peer>, data, stringa."""
    corpo = tl_i32(cons) + tl_i32(flags) + tl_i32(mid)
    if mittente:
        corpo += tl_peer(*mittente, vecchio=vecchio)
    corpo += tl_peer(*(peer or ("utente", 1)), vecchio=vecchio) + dopo_peer + tl_i32(data)
    if testo is not None:
        corpo += tl_stringa(testo) + tl_i32(0)           # dopo il testo: campi non decodificati (qui un intero)
    return corpo


def telegram_cache4(percorso: Path) -> Path:
    d = S_2020
    percorso.parent.mkdir(parents=True, exist_ok=True)
    percorso.unlink(missing_ok=True)
    con = sqlite3.connect(percorso)
    con.executescript("""
    CREATE TABLE users(uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
    CREATE TABLE chats(uid INTEGER PRIMARY KEY, name TEXT, data BLOB);
    CREATE TABLE dialogs(did INTEGER PRIMARY KEY, date INTEGER, unread_count INTEGER, last_mid INTEGER, pinned INTEGER,
        folder_id INTEGER, data BLOB);
    CREATE TABLE messages_v2(mid INTEGER, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER, data BLOB,
        out INTEGER, media INTEGER, reply_to_message_id INTEGER, forwards INTEGER);
    """)
    con.executemany("INSERT INTO users VALUES (?, ?, ?, NULL)", [
        (1, "mario rossi;;;mrossi", 1), (2, "anna;;;", 0), (3, None, None), (4, "senza utente", 5)])
    con.executemany("INSERT INTO chats VALUES (?, ?, NULL)", [
        (10, "Gruppo TG"), (20, "Canale TG"), (30, "Gruppo senza dialogo"), (40, "Canale senza dialogo")])
    con.executemany("INSERT INTO dialogs VALUES (?, ?, ?, ?, ?, ?, NULL)", [
        (1, d, 2, 3, 1, 0), (-10, d + 5, 0, 5, 0, 1), (-1_000_000_000_020, d + 6, 1, 6, None, None)])
    lunga = "x" * 300
    righe = [
        # 1 in uscita, con from_id (sé stessi) verso l'utente 1
        (1, 1, 1, 1, d, tl_messaggio(1, d, "ciao mario", flags=0x2 | 0x100, mittente=("utente", 7), peer=("utente", 1)), 1, 0, None, 0),
        # 2 in arrivo da un utente, privato, senza from_id
        (2, 1, 0, 0, d + 1, tl_messaggio(2, d + 1, "ciao a te", flags=0, peer=("utente", 1)), 0, 0, None, 0),
        # 3 gruppo, from_id utente 2, via bot (8 byte), stringa lunga (formato a 254)
        (3, -10, 0, 0, d + 2, tl_messaggio(3, d + 2, lunga, flags=0x100 | 0x800, mittente=("utente", 2), peer=("gruppo", 10),
                                         dopo_peer=b"\x00" * 8), 0, 1, None, 4),
        # 4 risposta: la data va cercata
        (4, 1, 0, 0, d + 3, tl_messaggio(4, d + 3, "risposta", flags=0x8 | 0x100, mittente=("utente", 1), peer=("utente", 1),
                                       dopo_peer=tl_i32(0xAAAA) + tl_i32(77) + tl_i32(1)), 0, 0, 77, 0),
        # 5 servizio
        (5, -10, 0, 0, d + 4, tl_messaggio(5, d + 4, None, flags=0x100, mittente=("utente", 2), peer=("gruppo", 10),
                                         cons=0x2B085862), 0, 0, None, 0),
        # 6 id diverso da mid
        (6, 1, 0, 0, d + 5, tl_messaggio(99, d + 5, "x", peer=("utente", 1)), 0, 0, None, 0),
        # 7 costruttore sconosciuto
        (7, 1, 0, 0, d + 6, tl_messaggio(7, d + 6, "x", peer=("utente", 1), cons=0x12345678), 0, 0, None, 0),
        # 8 blob corto
        (8, 1, 0, 0, d + 7, b"\x01\x02", None, None, None, None),
        # 9 blob NULL
        (9, 1, 0, 0, d + 8, None, 1, 0, None, 0),
        # 10 UTF-8 non valido
        (10, 1, 0, 0, d + 9, tl_messaggio(10, d + 9, b"\xff\xfe\xfd", peer=("utente", 1)), 0, 0, None, 0),
        # 11 testo vuoto, peer a 32 bit (layer vecchi), canale
        (11, -1_000_000_000_020, 0, 0, d + 10, tl_messaggio(11, d + 10, "", flags=0x100, mittente=("canale", 20),
                                                           peer=("canale", 20), vecchio=True), 0, 0, None, 0),
        # 12 data diversa da quella della colonna e nessuna corrispondenza
        (12, 1, 0, 0, d + 11, tl_messaggio(12, d + 999, "x", flags=0x8, peer=("utente", 1)), 0, 0, None, 0),
        # 13 from_id con costruttore peer sconosciuto
        (13, 1, 0, 0, d + 12, tl_i32(0x38116EE0) + tl_i32(0x100) + tl_i32(13) + tl_i32(0x11111111) + b"\x00" * 16, 0, 0, None, 0),
        # 14 troncato nel peer_id
        (14, 1, 0, 0, d + 13, tl_i32(0x38116EE0) + tl_i32(0) + tl_i32(14) + tl_i32(0x59511722) + b"\x00\x00", 0, 0, None, 0),
        # 15 peer_id sconosciuto
        (15, 1, 0, 0, d + 14, tl_i32(0x38116EE0) + tl_i32(0) + tl_i32(15) + tl_i32(0x22222222) + b"\x00" * 16, 0, 0, None, 0),
        # 16 data corretta ma la stringa è troncata (lunghezza oltre il blob)
        (16, 1, 0, 0, d + 15, tl_i32(0x38116EE0) + tl_i32(0) + tl_i32(16) + tl_peer("utente", 1) + tl_i32(d + 15) + b"\xfd" + b"ab", 0, 0, None, 0),
        # 18 con from_id valido ma senza peer_id (blob finito)
        (18, 1, 0, 0, d + 17, tl_i32(0x38116EE0) + tl_i32(0x100) + tl_i32(18) + tl_peer("utente", 1), 0, 0, None, 0),
        # 19 senza inoltro né risposta ma la data nel TL non è quella della colonna
        (19, 1, 0, 0, d + 18, tl_messaggio(19, d + 777, "x", peer=("utente", 1)), 0, 0, None, 0),
        # 17 con from_id di un utente sconosciuto a users, in uscita senza colonna out (flag del TL)
        (17, 1, 0, 0, d + 16, tl_messaggio(17, d + 16, "da flag", flags=0x2 | 0x100, mittente=("utente", 555), peer=("utente", 1)), None, None, None, None),
    ]
    con.executemany("INSERT INTO messages_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", righe)
    con.commit()
    con.close()
    return percorso


def bugle_allegati(percorso: Path) -> Path:
    """Google Messages con la tabella parts completa (uri, file_name, width, height): un caso per ogni ramo."""
    return sqlite(percorso, f"""
    CREATE TABLE participants(_id INTEGER PRIMARY KEY, normalized_destination TEXT, send_destination TEXT,
                              display_destination TEXT, full_name TEXT);
    INSERT INTO participants VALUES (1, '+390000000000', '+39 000 0000000', 'io', NULL);
    INSERT INTO participants VALUES (2, '+390000000001', '+39 000 0000001', '000 0000001', 'Mario Rossi');
    CREATE TABLE conversation_participants(_id INTEGER PRIMARY KEY, conversation_id INT, participant_id INT);
    INSERT INTO conversation_participants VALUES (1, 100, 1);
    INSERT INTO conversation_participants VALUES (2, 100, 2);
    CREATE TABLE messages(_id INTEGER PRIMARY KEY, conversation_id INT, sender_id INT, self_id INT,
                          sent_timestamp INT, received_timestamp INT, message_protocol INT, message_status INT,
                          read INT, mms_subject TEXT, sender_send_destination TEXT);
    INSERT INTO messages VALUES (1, 100, 2, 1, {MS_2020}, {MS_2020 + 100}, 1, 100, 1, NULL, NULL);
    INSERT INTO messages VALUES (2, 100, 1, 1, {MS_2020 + 5000}, 0, 1, 1, 1, NULL, NULL);
    CREATE TABLE parts(_id INTEGER PRIMARY KEY, message_id INT, text TEXT, content_type TEXT, uri TEXT,
                       file_name TEXT, width INT, height INT);
    INSERT INTO parts VALUES (1, 1, 'testo', 'text/plain', NULL, NULL, NULL, NULL);
    INSERT INTO parts VALUES (2, 1, NULL, 'image/jpeg', 'file:///data/user/0/com.google.android.apps.messaging/app_parts/foto%201.jpg', NULL, 640, 480);
    INSERT INTO parts VALUES (3, 1, NULL, 'image/png', 'content://com.google.android.apps.messaging.datamodel.MediaScratchFileProvider/scratch.png', NULL, 0, 'x');
    INSERT INTO parts VALUES (4, 1, NULL, 'image/jpeg', 'content://mms/part/12', NULL, 10, 10);
    INSERT INTO parts VALUES (5, 2, NULL, 'video/mp4', NULL, NULL, NULL, NULL);
    INSERT INTO parts VALUES (6, 2, NULL, 'video/mp4', 'content://x/y', 'nome.mp4', NULL, NULL);
    INSERT INTO parts VALUES (7, 999, NULL, 'audio/amr', 'file:///x/orfano.amr', NULL, NULL, NULL);
    INSERT INTO parts VALUES (8, 2, NULL, 'image/jpeg', 'file:///a/disco.jpg', NULL, NULL, NULL);
    INSERT INTO parts VALUES (9, 2, NULL, 'image/jpeg', 'file:///a/illeggibile.jpg', NULL, NULL, NULL);
    INSERT INTO parts VALUES (10, 2, NULL, 'image/jpeg', 'file:///a/doppio.jpg', NULL, NULL, NULL);
    INSERT INTO parts VALUES (11, 2, NULL, 'image/jpeg', 'file:///a/vicino.jpg', NULL, NULL, NULL);
    INSERT INTO parts VALUES (12, 2, NULL, 'image/jpeg', X'0102', NULL, NULL, NULL);
    INSERT INTO parts VALUES (13, 2, NULL, 'application/smil', '<smil/>', NULL, NULL, NULL);
    INSERT INTO parts VALUES (14, 2, NULL, 'image/jpeg', 'file:///a/..', NULL, NULL, NULL);
    INSERT INTO parts VALUES (15, 2, NULL, 'image/jpeg', 'content://mms/part/3', NULL, NULL, NULL);
    INSERT INTO parts VALUES (16, 2, NULL, 'image/jpeg', 'content://mms/part/abc', NULL, NULL, NULL);
    """)
