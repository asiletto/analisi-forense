# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["pycryptodome>=3.20"]
# ///
"""Prova di credenziali_browser.py con una catena DPAPI sintetica (nessun dato reale).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_credenziali_browser.py

Due livelli di prova, tutti con dati inventati (utente mario, dominio esempio.org, password e chiavi
generate in codice; mai valori reali):

1. Prove dalla riga di comando (come l'orchestratore): costruisce una master key DPAPI protetta da una
   password nota, un blob DPAPI che protegge una chiave AES, un Local State con quella chiave e un
   "Login Data For Account" con password v10 e una v20 (App-Bound). Verifica che con la password giusta
   le v10 si decifrino, che la v20 resti dichiarata non decifrabile, che gli hit decifrati siano
   etichettati "sensibile" e generino "Passwords and Tokens", che con la password sbagliata non si
   decifri nulla e che il rilancio non crei doppioni.

2. Prove in processo delle funzioni interne (decifratura DPAPI, estrazione dell'hash NT dal SAM con hive
   fittizi, lettura di Local State/master key dal disco e in flusso, rami d'errore di `elabora`): coprono
   i casi che la sola riga di comando non raggiunge (DB corrotto, blob malformati, SAM+SYSTEM sintetici,
   formati cifrati non riconosciuti). Gli hive SAM/SYSTEM sono oggetti fittizi: nessun hive reale, nessun
   segreto reale, l'hash NT ricavato è privo di significato.
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import types
from pathlib import Path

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
    aes_key, local_state = S.crea_dpapi(base, "Chrome", PASSWORD)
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
    assert "Password" not in v20, f"la v20 non doveva decifrarsi: {v20}"
    assert v20["Cifratura"] == "v20" and "App-Bound" in v20["Stato decifratura"], v20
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


# ============================================================ 2a. hive SAM/SYSTEM fittizi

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


def f_rev3():
    return bytes(0x68) + struct.pack("<I", 3) + struct.pack("<I", 0) + bytes(16) + bytes(16)


def f_rev2():
    return bytes(0x68) + struct.pack("<I", 2) + struct.pack("<I", 0) + bytes(16) + bytes(32)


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


def prove_sam():
    # bootkey: percorso normale, Select assente (cur=1), una chiave Lsa assente, class name non esadecimale
    assert len(cb.bootkey_da_system(stub_system())) == 16
    assert len(cb.bootkey_da_system(stub_system(con_select=False))) == 16
    assert cb.bootkey_da_system(stub_system(manca="GBG")) is None
    assert cb.bootkey_da_system(stub_system(classi=("zz", "00", "00", "00"))) is None
    bk = cb.bootkey_da_system(stub_system())

    # hashed bootkey: revisione 3 (AES), revisione 2 (RC4), F non binario
    assert len(cb.hashed_bootkey(stub_sam(f=f_rev3()), bk)) == 16
    assert len(cb.hashed_bootkey(stub_sam(f=f_rev2()), bk)) == 16
    assert cb.hashed_bootkey(stub_sam(f=12345), bk) is None
    f_rev5 = bytes(0x68) + struct.pack("<I", 5) + struct.pack("<I", 0) + bytes(16) + bytes(16)
    assert cb.hashed_bootkey(stub_sam(f=f_rev5), bk) is None     # revisione sconosciuta
    hbk = cb.hashed_bootkey(stub_sam(f=f_rev3()), bk)

    # hash NT dell'utente: AES, RC4, lunghezza insufficiente, chiave dell'utente assente
    assert len(cb.hash_nt_utente(stub_sam(v=v_blob(2)), hbk, 1000)) == 16
    assert len(cb.hash_nt_utente(stub_sam(v=v_blob(1, nt_len=24)), hbk, 1000)) == 16
    assert cb.hash_nt_utente(stub_sam(v=v_blob(2, nt_len=16)), hbk, 1000) is None
    assert cb.hash_nt_utente(stub_sam(con_users=False), hbk, 1000) is None

    # _valore: ramo del valore predefinito (nome "") e ramo "non trovato"
    assert cb._valore(_Key([_Val("", b"x")]), "") == b"x"
    assert cb._valore(_Key([]), "Z") is None


def stub_completo(manca_lsa=None, f_non_bytes=False):
    keys = dict(stub_system(manca=manca_lsa)._k)
    keys[r"\SAM\Domains\Account"] = _Key([_Val("F", 123 if f_non_bytes else f_rev3())])
    keys[r"\SAM\Domains\Account\Users\000003E8"] = _Key([_Val("V", v_blob(2))])
    return _StubHive(keys)


def prove_hash_nt_da_sam(td: Path):
    caso = apri_caso(td, "caso_sam")
    es = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="1.0", ambito="x")
    args = argparse.Namespace(rid=1000)
    orig_estratto = cb._estratto
    cb._estratto = lambda caso, pv: Path("/dev/null")       # SAM e SYSTEM "presenti"

    class Ctx:
        def __init__(self, h):
            self.hive = h

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    fittizio = types.ModuleType("registro")
    sys.modules["registro"] = fittizio
    try:
        fittizio.Hive = lambda p: Ctx(stub_completo())
        nt = cb._hash_nt_da_sam(caso, args, es)
        assert nt is not None and len(nt) == 16, nt

        # bootkey non ricavabile (una chiave Lsa manca) -> None
        fittizio.Hive = lambda p: Ctx(stub_completo(manca_lsa="GBG"))
        assert cb._hash_nt_da_sam(caso, args, es) is None
        # hashed bootkey non ricavabile (F non binario) -> None
        fittizio.Hive = lambda p: Ctx(stub_completo(f_non_bytes=True))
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
    es2 = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="1.0", ambito="y")
    orig_hn = cb._hash_nt_da_sam
    cb._hash_nt_da_sam = lambda c, a, e: b"\x11" * 16
    try:
        _seg, _sidu, hnt = cb.ricava_segreti(caso, fai_args(sid=S.SID_PROVA), es2)
        assert hnt == "11" * 16, hnt
    finally:
        cb._hash_nt_da_sam = orig_hn
    es2.chiudi()
    caso.chiudi()


# ============================================================ 2b. decifratura DPAPI e helper

def _blob_dpapi(guid16, data, salt=b"\x00" * 16, calg=0x6610, halg=0x800E):
    b = b"\x00" * 4 + b"\x00" * 16 + b"\x00" * 4 + guid16 + b"\x00" * 4
    b += struct.pack("<I", 0)                       # desc_len
    b += struct.pack("<II", calg, 0)                # crypt algo + algo len
    b += struct.pack("<I", len(salt)) + salt
    b += struct.pack("<I", 0)                       # hmac1 len
    b += struct.pack("<II", halg, 0)                # hash algo + hash len
    b += struct.pack("<I", 0)                       # hmac2 len
    b += struct.pack("<I", len(data)) + data
    return b


def prove_dpapi_helper():
    # _decifra_cbc: ramo DES3 e ramo d'errore (chiave troppo corta)
    assert len(cb._decifra_cbc("des3", bytes(range(24)), bytes(8), bytes(8))) == 8
    assert cb._decifra_cbc("aes256", b"corta", bytes(16), bytes(16)) is None

    # decifra_aes_gcm: valore troppo corto / prefisso sbagliato
    assert cb.decifra_aes_gcm(bytes(32), b"corto") is None

    # _derive_key: hash più corto della chiave richiesta (ripiego su HMAC ipad/opad)
    assert len(cb._derive_key(b"\x01\x02\x03", 32, "sha512")) == 32

    # decifra_blob_dpapi: blob malformato, master key assente, testo decifrato vuoto
    assert cb.decifra_blob_dpapi(b"\x00\x00", {}) is None
    guid16 = bytes(range(16))
    guid_str = cb._guid_bytes_a_stringa(guid16)
    assert cb.decifra_blob_dpapi(_blob_dpapi(guid16, bytes(16)), {}) is None   # mk assente
    mk = types.SimpleNamespace(chiave=bytes(64))
    assert cb.decifra_blob_dpapi(_blob_dpapi(guid16, b""), {guid_str.lower(): mk}) is None  # chiaro vuoto

    # MasterKey.decifra: ripiego quando il testo decifrato è < 16+hlen+64 ma >= 64 (hash SHA-1)
    enc = bytes(80)
    mk_blob = struct.pack("<I16sIII", 2, bytes(16), 1, 0x8004, 0x6610) + enc
    m = cb.MasterKey.__new__(cb.MasterKey)
    m.mk_blob = mk_blob
    m.chiave = None
    chiave = m.decifra("S-1-5-21-1-2-3-1000", hashlib.sha1(b"x").digest(), False)
    assert chiave is not None and len(chiave) == 64

    # _prefisso e _sid_da_master
    assert cb._prefisso(b"") is None
    assert cb._prefisso(b"v10abc") == "v10"
    assert cb._prefisso(b"DPAPIxxxxx") == "DPAPI"
    assert cb._prefisso(b"\x01\x00\x00\x00zzzz") == "DPAPI"
    assert cb._prefisso(b"roba-sconosciuta") == "altro"
    assert cb._sid_da_master({}) is None

    # chiave_aes_da_local_state: niente encrypted_key, base64 non valido, prefisso non DPAPI
    assert cb.chiave_aes_da_local_state({"os_crypt": {"app_bound_encrypted_key": "x"}}, {}, None)[0] is None
    assert cb.chiave_aes_da_local_state({"os_crypt": {"encrypted_key": "A"}}, {}, None)[0] is None   # base64 non valido
    nondpapi = base64.b64encode(b"NONDPAPIxxxx").decode()
    assert cb.chiave_aes_da_local_state({"os_crypt": {"encrypted_key": nondpapi}}, {}, None)[0] is None


# ============================================================ 2c. lettura di Local State / master key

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
    caso.chiudi()


def _master_key_file(guid_str: str) -> bytes:
    mk_blob = bytes(64)
    header = b"\x02\x00\x00\x00" + b"\x00" * 8 + guid_str.encode("utf-16-le") + b"\x00" * 8
    header += struct.pack("<QQQQ", len(mk_blob), 0, 0, 0)
    return header + mk_blob


# ============================================================ 2d. rami di elabora

def fai_args(**kw):
    d = dict(password=None, hash_nt=None, sid=None, rid=1000, copia_shadow=None)
    d.update(kw)
    return argparse.Namespace(**d)


def elabora_su(caso: casodb.Caso, file, **kw):
    es = caso.inizia_esecuzione(fase="parser", parser="credenziali-browser", versione="1.0", ambito="x")
    cb.elabora(caso, es, [Path(f) for f in file], fai_args(**kw))
    es.chiudi()
    return es


def profilo_ricco(td: Path, nome: str):
    """Un profilo con master key DPAPI sul disco e un Login Data con tutti i formati cifrati."""
    base = td / nome
    ud = base / "Users" / "mario" / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    (ud / "Default").mkdir(parents=True)
    aes_key, local_state = S.crea_dpapi(base, "Chrome", PASSWORD)
    S.crea_local_state(ud / "Local State", local_state, con_v20=True)
    login = ud / "Default" / "Login Data"
    voci = [
        ("https://a/", "u1", S.cifra_v10(aes_key, "pw-uno")),       # v10: si decifra
        ("https://b/", "u2", b"v20" + b"\x00" * 40),                # v20: App-Bound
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
    caso.chiudi()

    # stesso profilo, nessun SID noto: ramo _sid_da_master e "chiave AES non disponibile" sulle v10
    caso = apri_caso(td, "caso_nosid")
    elabora_su(caso, [login], password=PASSWORD, sid=None)
    logins = valori_tipo(caso.db, "Chrome Logins")
    assert all(not l.get("Password") for l in logins), logins
    u1 = [l for l in logins if l["User Name"] == "u1"][0]
    assert "non disponibile" in u1["Stato decifratura"], u1
    caso.chiudi()

    # con hash NT fornito: avviso in elabora (hash usabile per v10/v11)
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
        prove_dpapi_helper()
        prove_lettura(td)
        prove_elabora(td)
    print("OK prova_credenziali_browser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
