# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["pycryptodome>=3.20"]
# ///
"""Prova di credenziali_browser.py con una catena DPAPI sintetica (nessun dato reale).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_credenziali_browser.py

Tutti con dati inventati (utente mario, dominio esempio.org, password e chiavi generate in
codice; mai valori reali; le costanti dei livelli v20 sono quelle pubbliche dell'elevation
service di Chrome, già nel plugin):

1. Prove dalla riga di comando (come l'orchestratore): master key DPAPI dell'utente protetta
   da una password nota, blob DPAPI con chiave AES, Local State e Login Data con password v10
   e una v20. Verifica che con la password giusta le v10 si decifrino, che la v20 senza il
   materiale di sistema resti dichiarata non decifrabile con il motivo, gli hit decifrati
   etichettati "sensibile" con i derivati "Passwords and Tokens", che con la password
   sbagliata non si decifri nulla e che il rilancio non crei doppioni.

2. Catena v20/App-Bound completa, in processo: SECURITY fittizio (PolEKList e DPAPI_SYSTEM
   cifrati come i segreti LSA veri), master key di sistema in Windows/System32/Microsoft/
   Protect, chiave KSP in un file SystemKeys (livelli 3/4), APPB = blob di sistema -> blob
   utente -> framing -> content, per tutti e quattro i livelli di protezione: la password v20
   si decifra.

3. Prove in processo delle funzioni interne (bootkey/hashed bootkey/hash NT con hive fittizi,
   segreti LSA, blob DPAPI, rami d'errore di chiave_browser_v20, lettura da disco e in flusso,
   rami di elabora): i casi che la sola riga di comando non raggiunge. Gli hive SAM/SYSTEM/
   SECURITY sono oggetti fittizi: nessun hive reale, nessun segreto reale.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import types
from pathlib import Path

from Crypto.Cipher import AES, ARC4

QUI = Path(__file__).resolve()
RADICE_PLUGIN = QUI.parents[3]
sys.path.insert(0, str(RADICE_PLUGIN / "lib"))
sys.path.insert(0, str(QUI.parent))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
import casodb          # noqa: E402
import sintetici as S  # noqa: E402
import credenziali_browser as cb  # noqa: E402

SCRIPT = QUI.parents[1] / "scripts" / "credenziali_browser.py"

PASSWORD = "Logon-DiProva-2020"       # sintetica
VOCI = [("https://a.esempio.org/", "mario", "segreto-A-123"),
        ("https://b.esempio.org/", "mario2", "segreto-B-456")]


def lancia(caso_dir: Path, ingresso: Path, *extra) -> tuple[int, dict]:
    r = subprocess.run(["uv", "run", str(SCRIPT), "--caso", str(caso_dir), "--ingresso", str(ingresso),
                        "--sid", S.SID_PROVA, *extra], capture_output=True, text=True)
    print(r.stderr, file=sys.stderr)
    righe = [l for l in r.stdout.splitlines() if l.startswith("{")]
    assert righe, f"nessun riepilogo; stdout={r.stdout!r} stderr={r.stderr!r}"
    return r.returncode, json.loads(righe[-1])


def valori_tipo(con, nome_tipo):
    out = []
    for (hit_id,) in con.execute(
            "SELECT h.hit_id FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id WHERE t.nome=?", (nome_tipo,)):
        d = {"_hit": hit_id}
        for r in con.execute("SELECT c.nome AS nome, f.testo, f.intero FROM frammento f JOIN campo c ON c.campo_id=f.campo_id "
                             "WHERE f.hit_id=?", (hit_id,)):
            d[r["nome"]] = r["testo"] if r["testo"] is not None else r["intero"]
        out.append(d)
    return out


# ============================================================ 1. prove dalla riga di comando

def prove_riga_di_comando(td: Path) -> None:
    base = td / "evidenza"
    ud = S.crea_profilo(base, "Chrome")                      # crea anche History ecc. (ignorati qui)
    aes_key, local_state, _mk64, _guid = S.crea_dpapi(base, "Chrome", PASSWORD)
    S.crea_local_state(ud / "Local State", local_state, con_v20=True)
    # un file con nome di GUID ma contenuto non valido nella cartella Protect: deve finire fra gli errori
    # della lettura delle master key senza fermare il resto
    for prot in (base / "Users" / "mario" / "AppData" / "Roaming" / "Microsoft" / "Protect").rglob("*"):
        if prot.is_dir():
            (prot / "00000000-0000-0000-0000-000000000000").write_bytes(b"non una master key")
            break

    voci = [(u, us, S.cifra_v10(aes_key, pw)) for (u, us, pw) in VOCI]
    voci.append(("https://c.esempio.org/", "mario3", b"v20" + b"\x00" * 40))   # App-Bound
    S.crea_login_data(ud / "Default" / "Login Data For Account", voci, per_account=True)
    S.crea_login_data(ud / "Default" / "Login Data", [])     # archivio locale vuoto

    caso_dir = td / "caso"
    casodb.apri(caso_dir, crea=True).chiudi()

    # 1) password giusta
    rc, riep = lancia(caso_dir, base, "--password", PASSWORD)
    assert rc == 0 and riep["stato"] == "riuscita", riep
    print("nota:", riep["nota"])

    con = casodb.apri(caso_dir).db
    logins = valori_tipo(con, "Chrome Logins")
    assert len(logins) == 3, f"attese 3 credenziali: {len(logins)}"
    dec = {l["User Name"]: l.get("Password") for l in logins if l.get("Password")}
    assert dec.get("mario") == "segreto-A-123", dec
    assert dec.get("mario2") == "segreto-B-456", dec
    v20 = [l for l in logins if l["User Name"] == "mario3"][0]
    assert "Password" not in v20, f"la v20 senza materiale di sistema non doveva decifrarsi: {v20}"
    assert v20["Cifratura"] == "v20" and "non decifrabile" in v20["Stato decifratura"], v20
    assert "master key di sistema" in v20["Stato decifratura"], v20       # il motivo è dichiarato
    pt = valori_tipo(con, "Passwords and Tokens")
    assert len(pt) == 2, f"attesi 2 Passwords and Tokens: {len(pt)}"
    n_etich = con.execute("SELECT count(*) FROM etichetta WHERE etichetta='sensibile'").fetchone()[0]
    assert n_etich == 4, f"attese 4 etichette sensibili (2 logins + 2 token): {n_etich}"
    con.close()

    # 2) rilancio: nessun doppione
    lancia(caso_dir, base, "--password", PASSWORD)
    con = casodb.apri(caso_dir).db
    n = con.execute("SELECT count(*) FROM hit h JOIN tipo_artefatto t ON t.tipo_id=h.tipo_id WHERE t.nome='Chrome Logins'").fetchone()[0]
    con.close()
    assert n == 3, f"rilancio ha creato doppioni: {n}"

    # 3) password sbagliata -> 0 decifrate
    caso2 = td / "caso2"
    casodb.apri(caso2, crea=True).chiudi()
    rc3, riep3 = lancia(caso2, base, "--password", "sbagliata")
    assert rc3 == 0, riep3
    con = casodb.apri(caso2).db
    logins3 = valori_tipo(con, "Chrome Logins")
    con.close()
    dec3 = [l for l in logins3 if l.get("Password")]
    assert not dec3, f"con password sbagliata non si doveva decifrare nulla: {dec3}"


# ============================================================ hive fittizi (SAM/SYSTEM/SECURITY)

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
    key0 = bytes([2]) + bytes(11) + struct.pack("<I", 32) + os.urandom(16) + os.urandom(32)
    return bytes(0x68) + key0


def f_rc4(bootkey):
    """F con hashed bootkey in stile RC4 (fino a Windows 2012R2): Key0[0]=1, salt@8:24, chiave@24:40, chk@40:56."""
    salt, hbk = os.urandom(16), os.urandom(16)
    chk = hashlib.md5(hbk + cb._ANUM + hbk + cb._AQWERTY).digest()
    rc4key = hashlib.md5(salt + cb._AQWERTY + bootkey + cb._ANUM).digest()
    enc = ARC4.new(rc4key).encrypt(hbk + chk)
    return bytes(0x68) + bytes([1]) + bytes(7) + salt + enc


def v_blob(revision, nt_len=40):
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
    bk = cb.bootkey_da_system(stub_system(manca=manca_lsa))
    keys = dict(stub_system(manca=manca_lsa)._k)
    keys[r"\SAM\Domains\Account"] = _Key([_Val("F", 123 if f_non_bytes else f_aes(bk))])
    keys[r"\SAM\Domains\Account\Users\000003E8"] = _Key([_Val("V", v_blob(2))])
    return _StubHive(keys)


def _segreto_lsa(chiave: bytes, secret: bytes) -> bytes:
    """Crea in reverse un valore cifrato dei segreti LSA, come lo decifra _decifra_segreto_lsa."""
    blob = struct.pack("<I", len(secret)) + bytes(12) + secret
    salt = os.urandom(32)
    tmp = cb._sha256_iterato(chiave, salt)
    enc = b""
    for i in range(0, len(blob), 16):
        enc += AES.new(tmp, AES.MODE_CBC, b"\x00" * 16).encrypt(blob[i:i + 16].ljust(16, b"\x00"))
    return bytes(28) + salt + enc


def stub_security(bootkey: bytes, machinekey: bytes, userkey: bytes) -> _StubHive:
    """SECURITY fittizio: PolEKList (chiave LSA) e DPAPI_SYSTEM, cifrati come i segreti veri."""
    lsa_key = os.urandom(32)
    pol = bytearray(84)
    pol[52:84] = lsa_key                                  # la chiave LSA corrente sta a 52
    keys = {
        r"\Policy\PolEKList": _Key([_Val("", _segreto_lsa(bootkey, bytes(pol)))]),
        r"\Policy\Secrets\DPAPI_SYSTEM\CurrVal": _Key([_Val("", _segreto_lsa(lsa_key, bytes(4) + machinekey + userkey))]),
    }
    return _StubHive(keys)


def prove_sam():
    # bootkey: percorso normale, Select assente (cur=1), una chiave Lsa assente, class name non esadecimale
    assert len(cb.bootkey_da_system(stub_system())) == 16
    assert len(cb.bootkey_da_system(stub_system(con_select=False))) == 16
    assert cb.bootkey_da_system(stub_system(manca="GBG")) is None
    assert cb.bootkey_da_system(stub_system(classi=("zz", "00", "00", "00"))) is None
    bk = cb.bootkey_da_system(stub_system())

    # hashed bootkey: stile AES (Key0[0]=2), stile RC4 (Key0[0]=1), F non binario, stile ignoto, F corto
    assert len(cb.hashed_bootkey(stub_sam(f=f_aes(bk)), bk)) == 16
    assert len(cb.hashed_bootkey(stub_sam(f=f_rc4(bk)), bk)) == 16
    assert cb.hashed_bootkey(stub_sam(f=12345), bk) is None
    assert cb.hashed_bootkey(stub_sam(f=bytes(0x68) + bytes(48)), bk) is None      # Key0[0]=0
    assert cb.hashed_bootkey(stub_sam(f=bytes(0x60)), bk) is None                  # troppo corto
    hbk = cb.hashed_bootkey(stub_sam(f=f_aes(bk)), bk)

    # hash NT dell'utente: AES, RC4, lunghezza insufficiente, chiave dell'utente assente
    assert len(cb.hash_nt_utente(stub_sam(v=v_blob(2)), hbk, 1000)) == 16
    assert len(cb.hash_nt_utente(stub_sam(v=v_blob(1, nt_len=24)), hbk, 1000)) == 16
    assert cb.hash_nt_utente(stub_sam(v=v_blob(2, nt_len=16)), hbk, 1000) is None
    assert cb.hash_nt_utente(stub_sam(con_users=False), hbk, 1000) is None

    # _valore: ramo del valore predefinito (nome "") e ramo "non trovato"
    assert cb._valore(_Key([_Val("", b"x")]), "") == b"x"
    assert cb._valore(_Key([]), "Z") is None


def prove_hash_nt_da_sam(td: Path):
    caso = apri_caso(td, "caso_sam")
    es = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="2.0", ambito="x")
    args = argparse.Namespace(rid=1000)
    orig_estratto = cb._estratto
    cb._estratto = lambda caso, pv: Path("/dev/null")       # SAM e SYSTEM "presenti"

    fittizio = types.ModuleType("registro")
    sys.modules["registro"] = fittizio
    try:
        fittizio.Hive = lambda p: _Ctx(stub_completo())
        nt = cb._hash_nt_da_sam(caso, args, es)
        assert nt is not None and len(nt) == 16, nt

        # bootkey non ricavabile (una chiave Lsa manca) -> None
        fittizio.Hive = lambda p: _Ctx(stub_completo(manca_lsa="GBG"))
        assert cb._hash_nt_da_sam(caso, args, es) is None
        # hashed bootkey non ricavabile (F non binario) -> None
        fittizio.Hive = lambda p: _Ctx(stub_completo(f_non_bytes=True))
        assert cb._hash_nt_da_sam(caso, args, es) is None

        # l'apertura dell'hive solleva -> avviso, None
        def boom(p):
            raise RuntimeError("hive illeggibile")
        fittizio.Hive = boom
        assert cb._hash_nt_da_sam(caso, args, es) is None
    finally:
        cb._estratto = orig_estratto
        sys.modules.pop("registro", None)
    es.chiudi()

    # ricava_segreti: hash NT ricavato dal SAM (ramo "nt truthy")
    es2 = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="2.0", ambito="y")
    orig_hn = cb._hash_nt_da_sam
    cb._hash_nt_da_sam = lambda c, a, e: b"\x11" * 16
    try:
        _seg, _sidu, hnt = cb.ricava_segreti(caso, fai_args(sid=S.SID_PROVA), es2)
        assert hnt == "11" * 16, hnt
    finally:
        cb._hash_nt_da_sam = orig_hn
    es2.chiudi()
    caso.chiudi()


# ============================================================ segreti LSA, DPAPI_SYSTEM, v20 helper

def prove_lsa_e_dpapi_system():
    bootkey = cb.bootkey_da_system(stub_system())
    machinekey, userkey = os.urandom(20), os.urandom(20)
    sec = stub_security(bootkey, machinekey, userkey)
    assert cb.dpapi_system_da_security(stub_system(), sec) == (machinekey, userkey)
    # PolEKList assente (solo PolAcDmN) e nessun valore LSA: None
    assert cb.dpapi_system_da_security(stub_system(), _StubHive({})) is None
    assert cb._decifra_segreto_lsa(b"k", bytes(40)) is None                  # troppo corto
    chiara = _segreto_lsa(bootkey, bytes(20))
    assert cb._decifra_segreto_lsa(b"chiave-sbagliata", chiara) is None     # chiave LSA sbagliata

    # sblocco delle master key di sistema con DPAPI_SYSTEM: userkey o machinekey, mai un'altra
    gb, chiave64 = os.urandom(16), os.urandom(64)
    mk = cb.MasterKey(S.crea_masterkey_file(gb, chiave64, b"pass-sys", rounds=1))
    assert cb.sblocca_masterkeys_sistema({mk.guid.lower(): mk}, os.urandom(20), os.urandom(20)) == 0
    assert cb.sblocca_masterkeys_sistema({mk.guid.lower(): mk}, b"userkey-sbagliata", b"machinekey-sbagliata") == 0
    assert cb.sblocca_masterkeys_sistema({mk.guid.lower(): mk}, b"userkey-sbagliata", b"pass-sys") == 1

    # MasterKey.decifra (utente): builder sintetico, segreto giusto e sbagliato
    sid = "S-1-5-21-1-2-3-1000"
    secret = hashlib.sha1(PASSWORD.encode("utf-16-le")).digest()
    passphrase = hmac.new(secret, (sid + "\x00").encode("utf-16-le"), hashlib.sha1).digest()
    m2 = cb.MasterKey(S.crea_masterkey_file(os.urandom(16), chiave64, passphrase, rounds=1))
    assert m2.decifra(sid, secret, False) == chiave64
    m2.chiave = None
    assert m2.decifra(sid, hashlib.sha1("altra".encode("utf-16-le")).digest(), False) is None

    # decifra_blob_dpapi: andata e ritorno con il builder (anche con entropy), master key sbagliata
    guid16 = os.urandom(16)
    guid_str = cb._guid_bytes_a_stringa(guid16).lower()
    mk_ok = types.SimpleNamespace(chiave=chiave64)
    blob = S.cifra_blob_dpapi(chiave64, guid16, b"payload-del-blob")
    assert cb.decifra_blob_dpapi(blob, {guid_str: mk_ok}) == b"payload-del-blob"
    blob_e = S.cifra_blob_dpapi(chiave64, guid16, b"con-entropy", entropy=cb._ENTROPY_KSP)
    assert cb.decifra_blob_dpapi(blob_e, {guid_str: mk_ok}, entropy=cb._ENTROPY_KSP) == b"con-entropy"
    assert cb.decifra_blob_dpapi(blob_e, {guid_str: mk_ok}) is None          # senza la entropy giusta
    assert cb.decifra_blob_dpapi(blob, {guid_str: types.SimpleNamespace(chiave=os.urandom(64))}) is None


def prove_chiave_v20(td: Path):
    mk64u, guid_u = os.urandom(64), os.urandom(16)
    mk64s, guid_s = os.urandom(64), os.urandom(16)
    mks_u = {cb._guid_bytes_a_stringa(guid_u).lower(): types.SimpleNamespace(chiave=mk64u)}
    mks_s = {cb._guid_bytes_a_stringa(guid_s).lower(): types.SimpleNamespace(chiave=mk64s)}
    osc = lambda v: {"os_crypt": {"app_bound_encrypted_key": v}}        # noqa: E731

    # rami d'errore di chiave_browser_v20
    assert cb.chiave_browser_v20({"os_crypt": {}}, mks_s, mks_u, [])[1] == "nessuna chiave app-bound"
    assert cb.chiave_browser_v20(osc("AAAAA"), mks_s, mks_u, [])[1] == "chiave app-bound illeggibile"
    assert cb.chiave_browser_v20(osc(base64.b64encode(b"XXXX").decode()), mks_s, mks_u, [])[1] == \
        "chiave app-bound senza prefisso APPB"
    assert cb.chiave_browser_v20(osc(base64.b64encode(b"APPBblob-rotto").decode()), {}, mks_u, [])[1] == \
        "livello di sistema non decifrabile (SYSTEM+SECURITY ausiliari, master key S-1-5-18)"
    # il primo blob si decifra ma il secondo no (garbage)
    blob1 = S.cifra_blob_dpapi(mk64s, guid_s, b"non un blob dpapi")
    assert cb.chiave_browser_v20(osc(base64.b64encode(b"APPB" + blob1).decode()), mks_s, mks_u, [])[1] == \
        "livello utente non decifrabile (master key utente non sbloccata)"

    def appb_da(content: bytes, header: bytes = b"\x03\x00" + b"h" * 30) -> str:
        framing = struct.pack("<I", len(header)) + header + struct.pack("<I", len(content)) + content
        b2 = S.cifra_blob_dpapi(mk64u, guid_u, framing)
        b1 = S.cifra_blob_dpapi(mk64s, guid_s, b2)
        return base64.b64encode(b"APPB" + b1).decode()

    # framing corrotto, livello non gestito, lunghezza inattesa, nessuna chiave KSP
    b2rotto = S.cifra_blob_dpapi(mk64u, guid_u, b"\xff" * 64)
    b1rotto = S.cifra_blob_dpapi(mk64s, guid_s, b2rotto)
    assert cb.chiave_browser_v20(osc(base64.b64encode(b"APPB" + b1rotto).decode()), mks_s, mks_u, [])[1] == \
        "framing inatteso dopo il livello utente"
    assert cb.chiave_browser_v20(osc(appb_da(bytes([9]) + bytes(92))), mks_s, mks_u, [])[1] == \
        "livello di protezione 9 non gestito"
    assert cb.chiave_browser_v20(osc(appb_da(bytes([4]) + bytes(40))), mks_s, mks_u, [])[1] == \
        "livello 4 con formato non gestito (41 byte)"
    assert cb.chiave_browser_v20(osc(appb_da(bytes([3]) + os.urandom(92))), mks_s, mks_u, [])[1] == \
        "livello 3: nessuna variante verifica il tag (chiave KSP mancante?)"

    # livello 1 (chiave fissa dell'elevation service): andata e ritorno
    key2, browser_key, iv = os.urandom(32), os.urandom(32), os.urandom(12)
    ct, tag = AES.new(key2, AES.MODE_GCM, nonce=iv).encrypt_and_digest(browser_key)
    incapsulata = AES.new(cb._CHIAVE_V20_1, AES.MODE_CBC, b"\x00" * 16).encrypt(key2)
    chiave, stato = cb.chiave_browser_v20(osc(appb_da(bytes([1]) + incapsulata + iv + ct + tag)), mks_s, mks_u, [])
    assert chiave == browser_key and stato == "livello 1", (chiave, stato)


# ============================================================ 2. catena v20 completa in processo

def profilo_v20(td: Path, flag: int, userkey: bytes):
    """Profilo sintetico con materiale v20 completo sul disco (letto dalle funzioni del plugin)."""
    base = td / f"v20_{flag}"
    ud = base / "Users" / "mario" / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    (ud / "Default").mkdir(parents=True)
    aes_key, local_state, mk64, guid = S.crea_dpapi(base, "Chrome", PASSWORD)
    browser_key, appb = S.crea_v20(base, mk64, guid, userkey, flag)
    local_state["os_crypt"]["app_bound_encrypted_key"] = appb
    S.crea_local_state(ud / "Local State", local_state)
    login = ud / "Default" / "Login Data"
    S.crea_login_data(login, [
        ("https://a.esempio.org/", "u1", S.cifra_v10(aes_key, "pw-v10")),
        ("https://v20.esempio.org/", "u2", S.cifra_v20(browser_key, "pw-v20")),
    ])
    return base, login


def _estratto_finto(caso, pv):
    if pv.endswith("SYSTEM"):
        return Path("/finto/SYSTEM")
    if pv.endswith("SECURITY"):
        return Path("/finto/SECURITY")
    return None                                          # il SAM non c'è: si usa --password


def _registro_fittizio(system_hive, security_hive):
    m = types.ModuleType("registro")

    def Hive(p):
        return _Ctx(security_hive if str(p).endswith("SECURITY") else system_hive)
    m.Hive = Hive
    return m


def prove_v20(td: Path):
    bootkey = cb.bootkey_da_system(stub_system())
    orig_estratto = cb._estratto
    for flag in (1, 2, 3, 4):                            # i quattro livelli di protezione
            userkey, machinekey = os.urandom(20), os.urandom(20)
            base, login = profilo_v20(td, flag, userkey)
            security = stub_security(bootkey, machinekey, userkey)
            caso = apri_caso(td, f"caso_v20_{flag}")
            cb._estratto = _estratto_finto
            sys.modules["registro"] = _registro_fittizio(stub_system(), security)
            try:
                elabora_su(caso, [login], password=PASSWORD, sid=S.SID_PROVA)
            finally:
                sys.modules.pop("registro", None)
                cb._estratto = orig_estratto
            logins = valori_tipo(caso.db, "Chrome Logins")
            assert len(logins) == 2, (flag, logins)
            per_utente = {l["User Name"]: l for l in logins}
            assert per_utente["u1"]["Password"] == "pw-v10", (flag, per_utente["u1"])
            assert per_utente["u2"]["Password"] == "pw-v20", (flag, per_utente["u2"])
            assert per_utente["u2"]["Stato decifratura"] == "decifrata (v20/App-Bound)", (flag, per_utente["u2"])
            pt = valori_tipo(caso.db, "Passwords and Tokens")
            assert {p["Password/Token"] for p in pt} == {"pw-v10", "pw-v20"}, (flag, pt)
            caso.chiudi()
            print(f"livello {flag}: v20 decifrata")
    cb._estratto = orig_estratto


# ============================================================ 3. lettura di Local State / master key

def apri_caso(td: Path, nome: str) -> casodb.Caso:
    cdir = td / nome
    casodb.apri(cdir, crea=True).chiudi()
    return casodb.apri(cdir)


def prove_lettura(td: Path):
    caso = apri_caso(td, "caso_lettura")

    # contenuto_sul_volume: sorgente assente, e sorgente presente senza partizione (lettura in flusso -> None)
    assert cb.contenuto_sul_volume(caso, "Non/Esiste") is None
    sid = caso.aggiungi_sorgente("file", "Windows/System32/config/SAM")
    assert cb.contenuto_sul_volume(caso, "Windows/System32/config/SAM") is None   # nessuna immagine/partizione

    # _estratto: sorgente senza riga 'estratto' (None), e sorgente con estratto presente (restituisce il percorso)
    assert cb._estratto(caso, "Windows/System32/config/SAM") is None
    locale = caso.cartella_estratti / "P1" / "Windows" / "System32" / "config" / "SAM"
    locale.parent.mkdir(parents=True, exist_ok=True)
    locale.write_bytes(b"synthetic")
    caso.registra_estratto(sid, locale, "registro", 9, None, None, None)
    assert cb._estratto(caso, "Windows/System32/config/SAM") == locale

    # _sid_da_protect: nessuna sorgente, poi la cartella Protect/<SID> dell'immagine
    assert cb._sid_da_protect(caso) is None
    caso.aggiungi_sorgente("file", f"Users/mario/AppData/Roaming/Microsoft/Protect/{S.SID_PROVA}/00000000-0000-0000-0000-000000000001")
    assert cb._sid_da_protect(caso) == S.SID_PROVA

    # carica_local_state: Local State non su disco -> ramo in flusso (restituisce None senza immagine)
    login = td / "profilo_flusso" / "Users" / "mario" / "UD" / "Default" / "Login Data"
    login.parent.mkdir(parents=True)
    login.write_bytes(b"")
    sid_login = caso.sorgente_da_file(login)
    assert cb.carica_local_state(login, caso, None, sid_login) is None

    # carica_local_state: Local State su disco ma JSON non valido -> None
    login2 = td / "profilo_json" / "UD" / "Default" / "Login Data"
    login2.parent.mkdir(parents=True)
    login2.write_bytes(b"")
    (login2.parent.parent / "Local State").write_bytes(b"{ json rotto")
    sid2 = caso.sorgente_da_file(login2)
    assert cb.carica_local_state(login2, caso, None, sid2) is None

    # carica_masterkeys: la sorgente indica Users/mario ma il percorso su disco non contiene quella cartella,
    # così la risalita arriva alla radice del disco (ramo "break") e poi al ramo "in flusso" senza sorgenti
    plain = td / "plain" / "Login Data"
    plain.parent.mkdir(parents=True)
    plain.write_bytes(b"")
    sid3 = caso.aggiungi_sorgente("file", "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Login Data")
    assert cb.carica_masterkeys(plain, caso, None, sid3, S.SID_PROVA) == {}

    # carica_masterkeys: ramo "in flusso" con sorgenti nella cartella Protect (nome non-GUID scartato; un GUID
    # con byte troppo pochi; un GUID i cui byte fanno fallire MasterKey; un GUID valido). _leggi_dall_immagine
    # è sostituita per restituire byte sintetici.
    guid_valido = cb._guid_bytes_a_stringa(bytes(range(16)))
    guid_corto = cb._guid_bytes_a_stringa(bytes(range(1, 17)))
    guid_rotto = cb._guid_bytes_a_stringa(bytes(range(2, 18)))
    pref = f"Users/mario/AppData/Roaming/Microsoft/Protect/{S.SID_PROVA}/"
    caso.aggiungi_sorgente("file", pref + "non-un-guid")
    sidg = caso.aggiungi_sorgente("file", pref + guid_valido)
    sidc = caso.aggiungi_sorgente("file", pref + guid_corto)
    sidr = caso.aggiungi_sorgente("file", pref + guid_rotto)
    mk_file = _master_key_file(guid_valido)
    mk_rotto = bytes(12) + b"\x00\xd8" * 36 + bytes(128)    # surrogati spaiati nel GUID: MasterKey solleva
    orig = cb._leggi_dall_immagine

    def _finto_leggi(caso, s):
        if s == sidg:
            return mk_file
        if s == sidr:
            return mk_rotto
        return b"corto"                                      # sidc e altri: troppo corto (< 128)
    cb._leggi_dall_immagine = _finto_leggi
    try:
        login4 = td / "flusso_mk" / "Users" / "mario" / "Login Data"
        login4.parent.mkdir(parents=True)
        login4.write_bytes(b"")
        sid4 = caso.sorgente_da_file(login4)
        mkeys = cb.carica_masterkeys(login4, caso, None, sid4, S.SID_PROVA)
        assert guid_valido.lower() in mkeys, mkeys
    finally:
        cb._leggi_dall_immagine = orig

    # carica_masterkeys_sistema: ramo "in flusso" (nessun Windows/ sul disco): nome non-GUID scartato,
    # file troppo corto scartato, file valido caricato
    gb_sys = os.urandom(16)
    guid_sys = cb._guid_bytes_a_stringa(gb_sys)
    mk_sys_file = S.crea_masterkey_file(gb_sys, os.urandom(64), b"pass")
    pref_s = "Windows/System32/Microsoft/Protect/S-1-5-18/"
    caso.aggiungi_sorgente("file", pref_s + "Preferred")
    sidgs = caso.aggiungi_sorgente("file", pref_s + guid_sys)
    sidsc = caso.aggiungi_sorgente("file", pref_s + "S-1-5-18/User/" + cb._guid_bytes_a_stringa(os.urandom(16)))
    cb._leggi_dall_immagine = lambda c, s: mk_sys_file if s == sidgs else b"corto"
    try:
        mks = cb.carica_masterkeys_sistema(caso, plain)
        assert guid_sys.lower() in mks, mks
    finally:
        cb._leggi_dall_immagine = orig

    # carica_chiavi_ksp: dal disco (file senza blob, con una chiave RSA2, con la chiave KDBM utile)
    base = td / "ksp_base"
    sk = base / "ProgramData" / "Microsoft" / "Crypto" / "SystemKeys"
    sk.mkdir(parents=True)
    chiave_mk = os.urandom(64)
    guid16 = os.urandom(16)
    mks_sistema = {cb._guid_bytes_a_stringa(guid16).lower(): types.SimpleNamespace(chiave=chiave_mk)}
    (sk / "aaa_hex_bbbb-guid").write_bytes(b"senza nessun blob dpapi")
    rsa2 = b"RSA2" + b"x" * 60
    (sk / "bbb_hex_cccc-guid").write_bytes(b"pre" + S.cifra_blob_dpapi(chiave_mk, guid16, rsa2, entropy=cb._ENTROPY_KSP))
    ksp_key = os.urandom(32)
    kdbm = b"KDBM" + struct.pack("<II", 1, len(ksp_key)) + ksp_key
    (sk / "ccc_hex_dddd-guid").write_bytes(b"pre" + S.cifra_blob_dpapi(chiave_mk, guid16, kdbm, entropy=cb._ENTROPY_KSP))
    login5 = base / "Users" / "mario" / "AppData" / "Roaming" / "Microsoft" / "Protect" / "x" / "Login Data"
    login5.parent.mkdir(parents=True)
    login5.write_bytes(b"")
    assert cb.carica_chiavi_ksp(caso, login5, mks_sistema) == [ksp_key]
    caso.chiudi()


def _master_key_file(guid_str: str) -> bytes:
    mk_blob = bytes(64)
    header = b"\x02\x00\x00\x00" + b"\x00" * 8 + guid_str.encode("utf-16-le") + b"\x00" * 12
    header += struct.pack("<QQQQ", len(mk_blob), 0, 0, 0)
    return header + mk_blob


# ============================================================ 4. rami di elabora

def fai_args(**kw):
    d = dict(password=None, hash_nt=None, sid=None, rid=1000, copia_shadow=None)
    d.update(kw)
    return argparse.Namespace(**d)


def elabora_su(caso: casodb.Caso, file, **kw):
    es = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="2.0", ambito="x")
    cb.elabora(caso, es, [Path(f) for f in file], fai_args(**kw))
    es.chiudi()
    return es


def profilo_ricco(td: Path, nome: str):
    """Un profilo con master key DPAPI sul disco e un Login Data con tutti i formati cifrati."""
    base = td / nome
    ud = base / "Users" / "mario" / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    (ud / "Default").mkdir(parents=True)
    aes_key, local_state, _mk64, _guid = S.crea_dpapi(base, "Chrome", PASSWORD)
    S.crea_local_state(ud / "Local State", local_state, con_v20=True)
    login = ud / "Default" / "Login Data"
    voci = [
        ("https://a/", "u1", S.cifra_v10(aes_key, "pw-uno")),       # v10: si decifra
        ("https://b/", "u2", b"v20" + b"\x00" * 40),                # v20: senza materiale di sistema
        ("https://c/", "u3", b"DPAPI" + b"\x00" * 60),              # blob DPAPI (non decifrabile: garbage)
        ("https://d/", "u4", b"formato-ignoto-xyz"),                # prefisso non riconosciuto
        ("https://e/", "u5", b"\x01\x00\x00\x00" + b"\x00" * 40),   # prefisso DPAPI legacy
    ]
    S.crea_login_data(login, voci)
    return base, login


def prove_elabora(td: Path):
    # elabora senza alcun "Login Data" fra i file: nota e uscita immediata
    altro = td / "nonlogin.txt"
    altro.write_bytes(b"x")
    caso = apri_caso(td, "caso_nolog")
    es = elabora_su(caso, [altro])
    assert "nessun Login Data" in (es.nota or ""), es.nota
    caso.chiudi()

    # profilo ricco, password giusta: copre v10/v20/DPAPI/formato ignoto, token ed etichette
    base, login = profilo_ricco(td, "ricco")
    caso = apri_caso(td, "caso_ricco")
    elabora_su(caso, [login], password=PASSWORD, sid=S.SID_PROVA)
    logins = valori_tipo(caso.db, "Chrome Logins")
    assert len(logins) == 5, logins
    assert any(l.get("Password") == "pw-uno" for l in logins), logins
    stati = {l["User Name"]: l["Stato decifratura"] for l in logins}
    assert "non riconosciuto" in stati["u4"], stati
    assert "DPAPI" in stati["u3"], stati
    assert "master key di sistema" in stati["u2"], stati           # v20 senza materiale: motivo dichiarato
    caso.chiudi()

    # stesso profilo, nessun SID noto: ramo _sid_da_master e "chiave AES non disponibile" sulle v10
    caso = apri_caso(td, "caso_nosid")
    elabora_su(caso, [login], password=PASSWORD, sid=None)
    logins = valori_tipo(caso.db, "Chrome Logins")
    assert all(not l.get("Password") for l in logins), logins
    u1 = [l for l in logins if l["User Name"] == "u1"][0]
    assert "non disponibile" in u1["Stato decifratura"], u1
    caso.chiudi()

    # con hash NT fornito: avviso in elabora (hash usabile per le master key utente)
    caso = apri_caso(td, "caso_hashnt")
    es = elabora_su(caso, [login], sid=S.SID_PROVA, hash_nt="00" * 16)
    avvisi = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
    assert any("hash NT" in m for m in avvisi), avvisi
    caso.chiudi()

    # preparazione della decifratura che solleva: carica_masterkeys sostituita con una che lancia
    caso = apri_caso(td, "caso_prep")
    orig = cb.carica_masterkeys
    cb.carica_masterkeys = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ko"))
    try:
        elabora_su(caso, [login], password=PASSWORD, sid=S.SID_PROVA)
    finally:
        cb.carica_masterkeys = orig
    errori = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
    assert any("preparazione" in m for m in errori), errori
    caso.chiudi()

    # Login Data illeggibile (non è SQLite): finisce fra gli errori senza fermare il parser
    rotto = td / "profilo_rotto" / "Default" / "Login Data"
    rotto.parent.mkdir(parents=True)
    rotto.write_bytes(b"questo non e' un database sqlite")
    caso = apri_caso(td, "caso_rotto")
    elabora_su(caso, [rotto], password=PASSWORD, sid=S.SID_PROVA)
    errori = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
    assert any("Login Data illeggibile" in m for m in errori), errori
    caso.chiudi()


# ============================================================ main

def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        prove_riga_di_comando(td)
        prove_sam()
        prove_hash_nt_da_sam(td)
        prove_lsa_e_dpapi_system()
        prove_chiave_v20(td)
        prove_v20(td)
        prove_lettura(td)
        prove_elabora(td)
    print("OK prova_credenziali_browser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
