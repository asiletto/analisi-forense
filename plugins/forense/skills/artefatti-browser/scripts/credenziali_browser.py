# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["pycryptodome>=3.20", "regipy>=6"]
# ///
"""Credenziali salvate nei browser Chromium (Chrome/Edge): password e, quando possibile, decifratura.

    uv run credenziali_browser.py --caso CASO --ingresso CASO/estratti/P3 [--password SEGRETO] [--hash-nt NTLM]

Legge "Login Data" e "Login Data For Account" (SQLite, ammessi all'estrazione: sono database)
e produce un hit per credenziale salvata. La PASSWORD è un campo SENSIBILE: viene salvata solo
se decifrata, e MAI compare in questo repository (le prove usano credenziali sintetiche).

CATENA DI DECIFRATURA (DPAPI di Windows, pura Python con pycryptodome):
  1. "Local State" (JSON) -> os_crypt.encrypted_key: base64, prefisso "DPAPI". È la chiave AES
     (v10/v11) protetta dalla DPAPI dell'UTENTE. os_crypt.app_bound_encrypted_key (prefisso "APPB")
     è la chiave v20 (App-Bound).
  2. Le master key DPAPI dell'utente stanno in Users/<u>/AppData/Roaming/Microsoft/Protect/<SID>/<guid>.
  3. Per sbloccare la master key serve il segreto dell'utente: la password di logon (--password) o
     il suo hash NT (--hash-nt, oppure ricavato dal SAM+SYSTEM con il bootkey). Con questo si decifra la
     master key, poi il blob DPAPI di encrypted_key -> chiave AES, poi ogni password_value con AES-256-GCM
     (v10/v11: prefisso + nonce 12 byte + testo cifrato + tag 16 byte).
  4. v20 (App-Bound): la chiave è protetta dalla DPAPI di SISTEMA con un ulteriore livello legato
     all'applicazione (elevazione/COM): NON è decifrabile offline. Si dichiara e si conta.

Local State e le master key DPAPI NON sono di un tipo ammesso da immagine.classifica, quindi non
sono in estratti/: si leggono IN FLUSSO dall'immagine (icat in memoria), oppure, se presenti accanto
ai file d'ingresso (cartella non da estrai-sistema, o prova sintetica), dal disco.

Il segreto dell'utente di questo caso NON è noto (la password di logon è stata cambiata, non è vuota);
le password salvate reali sono tutte v20/App-Bound: 0 decifrate, con il motivo dichiarato.

Tipi prodotti (nomi dello strumento di riferimento): "Chrome Logins", "Edge Logins" (gruppo Web Related) e, per le
credenziali decifrate, "Passwords and Tokens" (gruppo Refined Results).

Date in ora locale nella fonte: nessuna (tutte WebKit UTC).
Limiti: niente carving; v20 non decifrabile offline; per un account LOCALE la master key DPAPI è
protetta dall'hash della password di logon, quindi l'hash NT da SAM sblocca v10/v11 ma non il livello
App-Bound di v20. Credential Manager e Vault non sono trattati qui.
"""
import argparse
import base64
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo      # noqa: E402

from Crypto.Cipher import AES, DES3, DES, ARC4       # noqa: E402
from Crypto.Hash import MD4                          # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# ============================================================ DPAPI (pura Python)

# ALG_ID -> (nome hashlib, lunghezza digest)
_HASH = {0x8004: ("sha1", 20), 0x800C: ("sha256", 32), 0x800D: ("sha384", 48), 0x800E: ("sha512", 64),
         0x8003: ("md5", 16)}
# ALG_ID -> (keyLen, ivLen/blocco, costruttore)
_CIPHER = {0x6603: ("des3", 24, 8), 0x6610: ("aes256", 32, 16), 0x660E: ("aes128", 16, 16), 0x6611: ("aes256", 32, 16)}


def _guid_bytes_a_stringa(b: bytes) -> str:
    d1, d2, d3 = struct.unpack_from("<IHH", b, 0)
    d4 = b[8:10]
    d5 = b[10:16]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4.hex()}-{d5.hex()}"


class MasterKey:
    """Una master key DPAPI dell'utente, letta dal file Protect/<SID>/<guid>."""

    def __init__(self, dati: bytes):
        # intestazione MasterKeyFile: version(4) unk(8) guid(72 UTF-16) unk(4) flags(4) + 4 QWORD lunghezze
        self.guid = dati[12:12 + 72].decode("utf-16-le").rstrip("\x00")
        mk_len, bk_len, ch_len, dk_len = struct.unpack_from("<QQQQ", dati, 12 + 72 + 8)
        off = 12 + 72 + 8 + 32
        self.mk_blob = dati[off:off + mk_len]
        self.chiave = None

    def decifra(self, sid: str, secret: bytes, is_ntlm: bool) -> bytes | None:
        """Decifra la master key con il segreto dell'utente. `secret`: SHA1(UTF16LE(password)) (is_ntlm=False)
        oppure l'hash NT (MD4, 16 byte; is_ntlm=True). Restituisce la chiave (64 byte) o None se l'HMAC non torna."""
        blob = self.mk_blob
        version, salt, rounds, halg, calg = struct.unpack_from("<I16sIII", blob, 0)
        enc = blob[32:]
        hashname, hlen = _HASH.get(halg, ("sha1", 20))
        ckind, klen, ivlen = _CIPHER.get(calg, ("aes256", 32, 16))
        # chiave dell'utente: HMAC-SHA1(secret, UTF16LE(SID + "\0"))
        base = hmac.new(secret, (sid + "\0").encode("utf-16-le"), hashlib.sha1).digest()
        derivata = hashlib.pbkdf2_hmac(hashname, base, salt, rounds, klen + ivlen)
        key, iv = derivata[:klen], derivata[klen:klen + ivlen]
        chiaro = _decifra_cbc(ckind, key, iv, enc)
        if not chiaro or len(chiaro) < 16 + hlen + 64:
            # la chiave sta negli ultimi 64 byte anche quando l'HMAC non è verificabile
            if chiaro and len(chiaro) >= 64:
                self.chiave = chiaro[-64:]
            return self.chiave
        hmac_salt = chiaro[:16]
        hmac_atteso = chiaro[16:16 + hlen]
        self.chiave = chiaro[-64:]
        k = hmac.new(base, hmac_salt, lambda: hashlib.new(hashname)).digest()
        calcolato = hmac.new(k, self.chiave, lambda: hashlib.new(hashname)).digest()
        if calcolato != hmac_atteso:
            return None                       # segreto sbagliato
        return self.chiave


def _decifra_cbc(kind: str, key: bytes, iv: bytes, dati: bytes) -> bytes | None:
    try:
        if kind == "des3":
            return DES3.new(key, DES3.MODE_CBC, iv).decrypt(dati)
        return AES.new(key, AES.MODE_CBC, iv).decrypt(dati)
    except Exception:
        return None


def decifra_blob_dpapi(blob: bytes, masterkeys: dict[str, MasterKey], entropy: bytes = b"") -> bytes | None:
    """Decifra un blob DPAPI (es. os_crypt.encrypted_key senza il prefisso 'DPAPI'). Serve la master key giusta."""
    try:
        p = 4 + 16 + 4                                   # version, provider guid, blob version
        mk_guid = _guid_bytes_a_stringa(blob[p:p + 16]); p += 16
        p += 4                                            # flags
        desc_len = struct.unpack_from("<I", blob, p)[0]; p += 4 + desc_len
        calg = struct.unpack_from("<I", blob, p)[0]; p += 4 + 4   # crypt algo + algo len
        salt_len = struct.unpack_from("<I", blob, p)[0]; p += 4
        salt = blob[p:p + salt_len]; p += salt_len
        hmac1_len = struct.unpack_from("<I", blob, p)[0]; p += 4 + hmac1_len
        halg = struct.unpack_from("<I", blob, p)[0]; p += 4 + 4
        hmac2_len = struct.unpack_from("<I", blob, p)[0]; p += 4 + hmac2_len
        data_len = struct.unpack_from("<I", blob, p)[0]; p += 4
        data = blob[p:p + data_len]
    except Exception:
        return None
    mk = masterkeys.get(mk_guid.lower())
    if mk is None or mk.chiave is None:
        return None
    hashname, hlen = _HASH.get(halg, ("sha512", 64))
    ckind, klen, ivlen = _CIPHER.get(calg, ("aes256", 32, 16))
    # session key = HMAC-hash(masterkey, salt [+ entropy])  (Win7+)
    sessione = hmac.new(mk.chiave, salt + entropy, lambda: hashlib.new(hashname)).digest()
    key = _derive_key(sessione, klen, hashname)
    chiaro = _decifra_cbc(ckind, key, b"\x00" * ivlen, data)
    if not chiaro:
        return None
    pad = chiaro[-1]
    if 0 < pad <= ivlen:
        chiaro = chiaro[:-pad]
    return chiaro


def _derive_key(h: bytes, klen: int, hashname: str) -> bytes:
    if len(h) >= klen:
        return h[:klen]
    blocco = 64
    ipad = bytes((b ^ 0x36) for b in h.ljust(blocco, b"\x00"))
    opad = bytes((b ^ 0x5c) for b in h.ljust(blocco, b"\x00"))
    return (hashlib.new(hashname, ipad).digest() + hashlib.new(hashname, opad).digest())[:klen]


def decifra_aes_gcm(chiave_aes: bytes, valore: bytes) -> bytes | None:
    """Decifra un password_value/cookie v10/v11: prefisso(3) + nonce(12) + testo cifrato + tag(16)."""
    if len(valore) < 3 + 12 + 16 or valore[:3] not in (b"v10", b"v11"):
        return None
    nonce = valore[3:15]
    tag = valore[-16:]
    ct = valore[15:-16]
    try:
        return AES.new(chiave_aes, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
    except Exception:
        return None


# ============================================================ SAM: bootkey e hash NT

_PERM_BOOTKEY = [0x8, 0x5, 0x4, 0x2, 0xb, 0x9, 0xd, 0x3, 0x0, 0x6, 0x1, 0xc, 0xe, 0xa, 0xf, 0x7]
_AQWERTY = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0"
_ANUM = b"0123456789012345678901234567890123456789\0"
_NTPASSWORD = b"NTPASSWORD\0"


def bootkey_da_system(hive) -> bytes | None:
    """Il bootkey dai class name di ControlSet\\Control\\Lsa\\{JD,Skew1,GBG,Data}."""
    try:
        sel = hive.get_key(r"\Select")
        cur = [v.value for v in sel.get_values() if v.name == "Current"][0]
    except Exception:
        cur = 1
    cs = f"ControlSet{cur:03d}"
    scrambled = ""
    for n in ("JD", "Skew1", "GBG", "Data"):
        try:
            k = hive.get_key(fr"\{cs}\Control\Lsa\{n}")
            scrambled += k.get_class_name()
        except Exception:
            return None
    try:
        b = bytes.fromhex(scrambled)
    except ValueError:
        return None
    return bytes(b[_PERM_BOOTKEY[i]] for i in range(16))


def _valore(key, nome):
    for v in key.get_values():
        if v.name == nome or (nome == "" and v.name in (None, "", "(default)")):
            return v.value
    return None


def hashed_bootkey(sam_hive, bootkey: bytes) -> bytes | None:
    k = sam_hive.get_key(r"\SAM\Domains\Account")
    f = _valore(k, "F")
    if not isinstance(f, (bytes, bytearray)):
        return None
    f = bytes(f)
    data = f[0x68:]
    revision = struct.unpack_from("<I", data, 0)[0]
    if revision == 2:                                     # RC4
        salt = data[8:24]
        rc4key = hashlib.md5(salt + _AQWERTY + bootkey + _ANUM).digest()
        hbk = ARC4.new(rc4key).decrypt(data[24:24 + 32])
        return hbk[:16]
    if revision == 3:                                     # AES
        salt = data[8:24]
        enc = data[24:24 + struct.unpack_from("<I", data, 4)[0] if False else 16]
        enc = data[24:24 + 16]
        return AES.new(bootkey, AES.MODE_CBC, salt).decrypt(enc)[:16]
    return None


def _des_keys_da_rid(rid: int) -> tuple[bytes, bytes]:
    def _str_to_key(s):
        key = [s[0] >> 1, ((s[0] & 0x01) << 6) | (s[1] >> 2), ((s[1] & 0x03) << 5) | (s[2] >> 3),
               ((s[2] & 0x07) << 4) | (s[3] >> 4), ((s[3] & 0x0f) << 3) | (s[4] >> 5),
               ((s[4] & 0x1f) << 2) | (s[5] >> 6), ((s[5] & 0x3f) << 1) | (s[6] >> 7), s[6] & 0x7f]
        return bytes(((b << 1) & 0xfe) for b in key)
    r = struct.pack("<I", rid)
    s1 = bytes([r[0], r[1], r[2], r[3], r[0], r[1], r[2]])
    s2 = bytes([r[3], r[0], r[1], r[2], r[3], r[0], r[1]])
    return _str_to_key(s1), _str_to_key(s2)


def hash_nt_utente(sam_hive, hbk: bytes, rid: int):
    """Restituisce l'hash NT (16 byte) dell'utente con quel RID, o None."""
    try:
        k = sam_hive.get_key(fr"\SAM\Domains\Account\Users\{rid:08X}")
        v = bytes(_valore(k, "V"))
    except Exception:
        return None
    # tabella offset/lunghezza nel valore V: hash NT a 0xa8 (offset, +0xCC) e 0xac (lunghezza)
    nt_off = struct.unpack_from("<I", v, 0xA8)[0] + 0xCC
    nt_len = struct.unpack_from("<I", v, 0xAC)[0]
    if nt_len < 20:                                       # 4 (header RC4) o 24 (header AES) + 16
        return None
    enc = v[nt_off:nt_off + nt_len]
    revision = struct.unpack_from("<H", enc, 2)[0]        # SAM_HASH: PekID(2), Revision(2)
    if revision == 1:                                     # RC4: PekID(2)+Revision(2)+Hash(16)
        rc4key = hashlib.md5(hbk + struct.pack("<I", rid) + _NTPASSWORD).digest()
        blocco = ARC4.new(rc4key).decrypt(enc[4:4 + 16])
    else:                                                 # AES: PekID(2)+Revision(2)+Length(4)+Salt(16)+Data
        salt = enc[8:24]
        blocco = AES.new(hbk, AES.MODE_CBC, salt).decrypt(enc[24:24 + 16])[:16]
    k1, k2 = _des_keys_da_rid(rid)
    return DES.new(k1, DES.MODE_ECB).decrypt(blocco[:8]) + DES.new(k2, DES.MODE_ECB).decrypt(blocco[8:16])


# ============================================================ lettura di Local State e master key

def _leggi_dall_immagine(caso, sorgente_id) -> bytes | None:
    try:
        import immagine
        part = caso.partizione_di(sorgente_id)
        if part is None:
            return None
        img = immagine.Immagine(caso.percorso_immagine())
        info = caso.info_sorgente(sorgente_id)
        return img.leggi(part["settore_inizio"], info["voce_mft"])
    except Exception:
        return None


def contenuto_sul_volume(caso, percorso_volume: str) -> bytes | None:
    """Legge un file dell'evidenza (non estratto) dal suo percorso sul volume, in flusso dall'immagine."""
    sid = caso.cerca_sorgente(percorso_volume)
    if sid is None:
        return None
    return _leggi_dall_immagine(caso, sid)


def carica_local_state(percorso_login: Path, caso, es, sid_login) -> dict | None:
    """Local State dal disco (se accanto a User Data) o in flusso dall'immagine. Restituisce il JSON os_crypt."""
    user_data = percorso_login.parent.parent          # <profilo>/.. = User Data
    locale = user_data / "Local State"
    dati = None
    if locale.exists():
        dati = locale.read_bytes()
    else:
        info = caso.info_sorgente(sid_login)
        if info and info["percorso"]:
            base = info["percorso"].replace("\\", "/").rsplit("/", 2)[0]   # .../User Data
            dati = contenuto_sul_volume(caso, base + "/Local State")
    if not dati:
        return None
    try:
        return json.loads(dati.decode("utf-8", "replace"))
    except Exception:
        return None


def carica_masterkeys(percorso_login: Path, caso, es, sid_login, sid_utente: str | None) -> dict[str, MasterKey]:
    """Master key DPAPI dell'utente: dal disco (prova) o in flusso dall'immagine (reale)."""
    mkeys: dict[str, MasterKey] = {}
    # nome dell'utente: dai componenti del percorso (sul volume o locale) subito dopo "Users"
    utente = None
    for fonte in (caso.info_sorgente(sid_login), None):
        testo = fonte["percorso"] if fonte and fonte["percorso"] else str(percorso_login)
        parti = [x for x in testo.replace("\\", "/").split("/") if x]
        for i, x in enumerate(parti[:-1]):
            if x.lower() == "users":
                utente = parti[i + 1]
                break
        if utente:
            break
    # 1) dal disco: cerca Protect sotto la radice sintetica
    if utente:
        # risali fino alla cartella che contiene "Users/<utente>"
        cur = percorso_login
        radice = None
        for _ in range(12):
            if (cur / "Users" / utente).exists():
                radice = cur
                break
            if cur.parent == cur:
                break
            cur = cur.parent
        if radice:
            protect = radice / "Users" / utente / "AppData" / "Roaming" / "Microsoft" / "Protect"
            if protect.exists():
                for f in protect.rglob("*"):
                    if f.is_file() and _sembra_guid(f.name):
                        try:
                            mk = MasterKey(f.read_bytes())
                            mkeys[mk.guid.lower()] = mk
                        except Exception:
                            pass
    # 2) in flusso dall'immagine
    if not mkeys and utente:
        pref = f"Users/{utente}/AppData/Roaming/Microsoft/Protect/"
        righe = caso.db.execute(
            "SELECT sorgente_id, percorso, nome FROM sorgente WHERE percorso LIKE ? ESCAPE '\\' "
            "AND tipo='file' AND copia_shadow IS NULL AND cancellato=0",
            (pref.replace("_", "\\_") + "%",)).fetchall()
        for r in righe:
            if not _sembra_guid(r["nome"]):
                continue
            dati = _leggi_dall_immagine(caso, r["sorgente_id"])
            if not dati or len(dati) < 128:
                continue
            try:
                mk = MasterKey(dati)
                mkeys[mk.guid.lower()] = mk
            except Exception:
                pass
    return mkeys


def _sembra_guid(nome: str) -> bool:
    import re
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", nome))


# ============================================================ segreto dell'utente e sblocco delle master key

def sblocca_masterkeys(mkeys: dict[str, MasterKey], sid_utente: str | None, segreti: list[tuple[bytes, bool, str]], es):
    """Prova a sbloccare le master key con una lista di (segreto, is_ntlm, descrizione). Restituisce la descrizione che riesce."""
    if not sid_utente:
        return None
    for secret, is_ntlm, descr in segreti:
        ok = 0
        for mk in mkeys.values():
            mk.chiave = None
            if mk.decifra(sid_utente, secret, is_ntlm):
                ok += 1
        if ok:
            return f"{descr} ({ok}/{len(mkeys)} master key sbloccate)"
    return None


def ricava_segreti(caso, args, es) -> tuple[list[tuple[bytes, bool, str]], str | None, str | None]:
    """Costruisce i segreti candidati (password, hash NT) e restituisce (segreti, sid_utente, hash_nt_hex)."""
    segreti: list[tuple[bytes, bool, str]] = []
    sid_utente = args.sid or caso.leggi("sid_utente_browser")
    pwd = args.password if args.password is not None else caso.leggi("password_utente")
    if pwd is not None:
        segreti.append((hashlib.sha1(pwd.encode("utf-16-le")).digest(), False, "password di logon"))
    # password vuota (solo se banale)
    segreti.append((hashlib.sha1("".encode("utf-16-le")).digest(), False, "password vuota"))
    hash_nt_hex = None
    if args.hash_nt:
        nt = bytes.fromhex(args.hash_nt)
        segreti.append((nt, True, "hash NT fornito"))
        hash_nt_hex = args.hash_nt
    else:
        nt = _hash_nt_da_sam(caso, args, es)
        if nt:
            segreti.append((nt, True, "hash NT da SAM/SYSTEM"))
            hash_nt_hex = nt.hex()
    return segreti, sid_utente, hash_nt_hex


def _hash_nt_da_sam(caso, args, es):
    """Ricava l'hash NT dell'utente (RID 1000 di base) da SAM+SYSTEM estratti. None se non riesce."""
    try:
        import registro
    except Exception:
        return None
    sam = _estratto(caso, "Windows/System32/config/SAM")
    system = _estratto(caso, "Windows/System32/config/SYSTEM")
    if not sam or not system:
        return None
    rid = args.rid
    try:
        with registro.Hive(system) as hs, registro.Hive(sam) as ha:
            bk = bootkey_da_system(hs.hive)
            if not bk:
                return None
            hbk = hashed_bootkey(ha.hive, bk)
            if not hbk:
                return None
            return hash_nt_utente(ha.hive, hbk, rid)
    except Exception as e:
        es.avviso(f"estrazione hash NT dal SAM non riuscita: {type(e).__name__}", dove="SAM")
        return None


def _estratto(caso, percorso_volume: str) -> Path | None:
    sid = caso.cerca_sorgente(percorso_volume)
    if sid is None:
        return None
    r = caso.db.execute("SELECT percorso_locale FROM estratto WHERE sorgente_id = ?", (sid,)).fetchone()
    if not r:
        return None
    p = caso.cartella / r[0]
    return p if p.exists() else None


# ============================================================ campi

def campi_logins():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("User Name", "testo", ruolo="utente"),
            Campo("Password", "testo", ruolo="testo", descrizione="SENSIBILE: salvata solo se decifrata"),
            Campo("Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Login" + UTC, "data", ruolo="data_accesso"),
            Campo("Modified" + UTC, "data", ruolo="data_modifica"),
            Campo("Signon Realm", "testo", ruolo="host", descrizione="campo nostro"),
            Campo("Times Used", "intero", ruolo="conteggio", descrizione="campo nostro"),
            Campo("Archivio", "testo", in_impronta=False, descrizione="locale (Login Data) o account (Login Data For Account) (campo nostro)"),
            Campo("Cifratura", "testo", descrizione="prefisso del valore cifrato: v10/v11, v20 (App-Bound), DPAPI (campo nostro)"),
            Campo("Stato decifratura", "testo", in_impronta=False, descrizione="esito: decifrata / non decifrabile e perché (campo nostro)")]


def campi_passwords_tokens():
    return [Campo("User Name", "testo", ruolo="utente"),
            Campo("Password/Token", "testo", ruolo="testo", descrizione="SENSIBILE"),
            Campo("Service", "testo", ruolo="url"),
            Campo("Artifact", "testo"),
            Campo("Artifact ID", "testo", in_impronta=False)]


# ============================================================ elabora

def browser_del_percorso(percorso: Path) -> str:
    p = str(percorso).replace("\\", "/").lower()
    return "Edge" if ("/microsoft/edge/" in p or "/edge/user data/" in p) else "Chrome"


def chiave_aes_da_local_state(ls: dict, mkeys: dict[str, MasterKey], es) -> tuple[bytes | None, str]:
    """Dalla sezione os_crypt di Local State ricava la chiave AES v10/v11 (se decifrabile) e lo stato di v20."""
    osc = (ls or {}).get("os_crypt", {})
    stato_v20 = "nessuna chiave app-bound"
    if osc.get("app_bound_encrypted_key"):
        stato_v20 = "presente (v20/App-Bound: non decifrabile offline)"
    enc = osc.get("encrypted_key")
    if not enc:
        return None, stato_v20
    try:
        blob = base64.b64decode(enc)
    except Exception:
        return None, stato_v20
    if blob[:5] != b"DPAPI":
        return None, stato_v20
    aes = decifra_blob_dpapi(blob[5:], mkeys)
    return aes, stato_v20


def leggi_logins(percorso: Path):
    con = casodb.apri_sqlite_sola_lettura(percorso, immutabile=True)
    try:
        cols = {r[1] for r in con.execute("PRAGMA table_info('logins')")}
        extra = {c: c for c in ("date_created", "date_last_used", "date_password_modified", "times_used") if c in cols}
        sel = ("origin_url, username_value, password_value, signon_realm, blacklisted_by_user, "
               + ", ".join(extra.values() or ["0"]))
        for r in con.execute(f"SELECT rowid AS rid, {sel} FROM logins"):
            yield dict(r), extra
    finally:
        con.close()


def elabora(caso, es, file, args):
    login_files = [p for p in file if p.name in ("Login Data", "Login Data For Account")]
    if not login_files:
        es.nota = "nessun Login Data trovato"
        return
    segreti, sid_utente, hash_nt_hex = ricava_segreti(caso, args, es)
    if hash_nt_hex:
        es.avviso(f"hash NT dell'utente (RID {args.rid}) ricavato dal SAM: {len(hash_nt_hex)//2} byte "
                  "(usabile per v10/v11; il valore non viene salvato)", dove="SAM")

    riepilogo = {"salvate": 0, "decifrate": 0, "v20": 0, "v10_v11": 0, "dpapi": 0, "non_decifrabili": 0}
    tipi: dict[str, object] = {}
    tipo_pt = None
    etichette: list[tuple[int, str]] = []        # (hit_id, nota): applicate dopo es.scrivi (vincolo FK)
    da_token: list[tuple[int, int, str, str, str, str]] = []   # (login_hit_id, sid, user, password, url, nome_tipo)

    # raggruppa i file per profilo (browser + User Data) per caricare Local State/master key una volta
    for percorso in login_files:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        browser = browser_del_percorso(percorso)
        archivio = "account" if percorso.name.endswith("For Account") else "locale"
        try:
            ls = carica_local_state(percorso, caso, es, sid)
            mkeys = carica_masterkeys(percorso, caso, es, sid, sid_utente)
            if not sid_utente and ls:
                sid_utente = _sid_da_master(mkeys)
            esito_sblocco = sblocca_masterkeys(mkeys, sid_utente, segreti, es) if mkeys else None
            chiave_aes, stato_v20 = chiave_aes_da_local_state(ls, mkeys, es) if ls else (None, "Local State assente")
        except Exception as e:
            es.errore("preparazione della decifratura non riuscita", sorgente_id=sid, dove=percorso.name, eccezione=e)
            ls, mkeys, chiave_aes, stato_v20, esito_sblocco = None, {}, None, "errore", None

        nome_tipo = f"{browser} Logins"
        if nome_tipo not in tipi:
            tipi[nome_tipo] = caso.definisci_tipo(nome_tipo, "Web Related", campi_logins(), parser="credenziali-browser",
                                                  descrizione=f"{browser}: credenziali salvate (password decifrata solo se possibile)")
        try:
            righe = list(leggi_logins(percorso))
        except Exception as e:
            es.errore("Login Data illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue

        for r, extra in righe:
            riepilogo["salvate"] += 1
            pv = bytes(r["password_value"]) if r["password_value"] else b""
            prefisso = _prefisso(pv)
            password = None
            stato = "nessun valore cifrato"
            if prefisso in ("v10", "v11"):
                riepilogo["v10_v11"] += 1
                if chiave_aes:
                    grezzo = decifra_aes_gcm(chiave_aes, pv)
                    password = grezzo.decode("utf-8", "replace") if grezzo is not None else None
                    stato = "decifrata" if password is not None else "chiave AES presente ma decifratura fallita"
                else:
                    stato = ("chiave AES non disponibile: " + (esito_sblocco or "master key utente non sbloccata (segreto ignoto)"))
            elif prefisso == "v20":
                riepilogo["v20"] += 1
                stato = "v20/App-Bound: non decifrabile offline (" + stato_v20 + ")"
            elif prefisso == "DPAPI":
                riepilogo["dpapi"] += 1
                dec = decifra_blob_dpapi(pv[5:] if pv[:5] == b"DPAPI" else pv, mkeys) if mkeys else None
                password = dec.decode("utf-8", "replace") if dec else None
                stato = "decifrata (blob DPAPI)" if password is not None else "blob DPAPI: master key utente non sbloccata"
            elif pv:
                stato = "formato cifrato non riconosciuto"

            if password is not None:
                riepilogo["decifrate"] += 1
            elif pv:
                riepilogo["non_decifrabili"] += 1

            valori = {
                "URL": r["origin_url"], "User Name": r["username_value"],
                "Password": password if password is not None else None,
                "Signon Realm": r["signon_realm"], "Cifratura": prefisso, "Archivio": archivio,
                "Stato decifratura": stato,
                "Created" + UTC: tempo.da_webkit(r.get("date_created")),
                "Last Login" + UTC: tempo.da_webkit(r.get("date_last_used")),
                "Modified" + UTC: tempo.da_webkit(r.get("date_password_modified")),
                "Times Used": r.get("times_used"),
            }
            hit_id = es.hit(tipi[nome_tipo], valori, sid, posizione="tabella_riga",
                            valore_posizione=f"logins(rowid: {r['rid']})", scostamento=r["rid"])
            if password is not None:
                etichette.append((hit_id, "password decifrata"))
                da_token.append((hit_id, sid, r["username_value"] or "", password, r["origin_url"] or "", nome_tipo))

    # gli hit derivati e le etichette si creano dopo aver scritto gli hit principali (vincolo FK su hit_id)
    es.scrivi()
    for login_hit_id, sid_t, user, password, url, nome_tipo in da_token:
        if tipo_pt is None:
            tipo_pt = caso.definisci_tipo("Passwords and Tokens", "Refined Results", campi_passwords_tokens(),
                                          parser="credenziali-browser", descrizione="credenziali decifrate")
        pt_id = es.hit(tipo_pt, {"User Name": user, "Password/Token": password, "Service": url,
                                 "Artifact": nome_tipo, "Artifact ID": str(login_hit_id)},
                       sid_t, meccanismo="derivato", origine_hit_id=login_hit_id)
        etichette.append((pt_id, "credenziale decifrata"))
    es.scrivi()
    for hid, nota in etichette:
        caso.etichetta("sensibile", hit_id=hid, nota=nota)

    es.nota = (f"password salvate: {riepilogo['salvate']}; decifrate: {riepilogo['decifrate']}; "
               f"v10/v11: {riepilogo['v10_v11']}; v20/App-Bound (non decifrabili offline): {riepilogo['v20']}; "
               f"blob DPAPI: {riepilogo['dpapi']}; non decifrate: {riepilogo['non_decifrabili']}")


def _prefisso(pv: bytes) -> str | None:
    if not pv:
        return None
    if pv[:3] in (b"v10", b"v11", b"v20"):
        return pv[:3].decode("ascii")
    if pv[:5] == b"DPAPI" or pv[:4] == b"\x01\x00\x00\x00":
        return "DPAPI"
    return "altro"


def _sid_da_master(mkeys):
    return None          # il SID non è nel file della master key; si passa con --sid o si legge dal caso


def aggiungi(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--password", default=None, help="password di logon dell'utente (per sbloccare la DPAPI); mai scritta nei file")
    ap.add_argument("--hash-nt", default=None, help="hash NT dell'utente in esadecimale (alternativo a --password)")
    ap.add_argument("--sid", default=None, help="SID dell'utente (per la derivazione DPAPI); di norma dal caso")
    ap.add_argument("--rid", type=int, default=1000, help="RID dell'utente nel SAM (predefinito 1000)")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi))
