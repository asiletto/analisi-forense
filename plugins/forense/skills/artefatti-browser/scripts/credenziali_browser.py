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
  v10/v11: "Local State" -> os_crypt.encrypted_key (base64, prefisso "DPAPI"): è un blob DPAPI
    dell'UTENTE che protegge la chiave AES del browser; decifrate le master key, ogni password_value
    è prefisso + nonce(12) + testo + tag(16) in AES-256-GCM.
  v20/App-Bound: os_crypt.app_bound_encrypted_key (base64, prefisso "APPB") è protetta a più livelli:
    1. bootkey dal SYSTEM ausiliare; con esso il SAM dà l'hash NT dell'utente e il SECURITY dà la
       chiave LSA (PolEKList) e da questa il segreto DPAPI_SYSTEM (MachineKey/UserKey);
    2. la UserKey/MachineKey sblocca le master key di sistema (Windows/System32/Microsoft/Protect,
       SID S-1-5-18 e S-1-5-18/User); il segreto dell'utente (password o hash NT) sblocca le sue
       (Users/<u>/AppData/Roaming/Microsoft/Protect/<SID>);
    3. il valore APPB è un blob DPAPI di sistema il cui chiaro è un secondo blob DPAPI, dell'utente;
    4. il chiaro dell'utente è [len][testo di validazione][len][content], dove content =
       [flag(1)][chiave incapsulata(32)][IV(12)][testo(32)][tag(16)]: il flag dice l'incapsulamento
       della chiave (1: AES con chiave fissa dell'elevation service; 2: ChaCha20 con chiave fissa;
       3/4: AES con la chiave KSP dei file ProgramData/Microsoft/Crypto/SystemKeys + XOR) e il
       GCM finale dà la chiave del browser;
    5. ogni password_value v20 = prefisso + nonce(12) + testo + tag(16) in AES-256-GCM con tale chiave.
  Per le master key dell'utente serve il suo segreto: la password di logon (--password, derivazione
  SHA1) o il suo hash NT (--hash-nt, oppure ricavato dal SAM+SYSTEM, che per una password cambiata
  normalmente è equivalente).

Local State, le master key DPAPI (utente e di sistema) e i file SystemKeys NON sono di un tipo
ammesso da immagine.classifica, quindi non sono in estratti/: si leggono IN FLUSSO dall'immagine
(icat in memoria), oppure, se presenti accanto ai file d'ingresso (prova sintetica), dal disco.
Se il materiale non c'è (o il segreto dell'utente è ignoto) le v20 restano non decifrabili: si
dichiara e si conta, con il motivo.

Tipi prodotti (nomi dello strumento di riferimento): "Chrome Logins", "Edge Logins" (gruppo Web Related) e, per le
credenziali decifrate, "Passwords and Tokens" (gruppo Refined Results).

Date in ora locale nella fonte: nessuna (tutte WebKit UTC).
Limiti: niente carving; la v20 richiede SECURITY+SYSTEM ausiliari, il segreto dell'utente e i file
SystemKeys: senza questi (o con una password di logon ignota) resta non decifrabile e viene dichiarata.
Credential Manager e Vault non sono trattati qui.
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

from Crypto.Cipher import AES, ChaCha20, DES3, DES, ARC4       # noqa: E402
from Crypto.Hash import MD4                          # noqa: E402

VERSIONE = "2.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# ============================================================ DPAPI (pura Python)

# ALG_ID -> (nome hashlib, lunghezza digest)
_HASH = {0x8004: ("sha1", 20), 0x800C: ("sha256", 32), 0x800D: ("sha384", 48), 0x800E: ("sha512", 64),
         0x8003: ("md5", 16)}
# dimensione del blocco interno di ogni hash (per la variante tipo 1 della chiave di sessione)
_HASH_BLOCK = {"sha1": 64, "sha256": 64, "sha384": 128, "sha512": 128, "md5": 64}
# ALG_ID -> (keyLen, ivLen/blocco, costruttore)
_CIPHER = {0x6603: ("des3", 24, 8), 0x6610: ("aes256", 32, 16), 0x660E: ("aes128", 16, 16), 0x6611: ("aes256", 32, 16)}


def _guid_bytes_a_stringa(b: bytes) -> str:
    d1, d2, d3 = struct.unpack_from("<IHH", b, 0)
    d4 = b[8:10]
    d5 = b[10:16]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4.hex()}-{d5.hex()}"


def _kdf_masterkey(hashname: str, passphrase: bytes, salt: bytes, klen: int, rounds: int) -> bytes:
    """Derivazione della chiave di cifratura della master key. Non è PBKDF2 RFC 2898:
    a ogni iterazione l'HMAC prende il XOR parziale, non il blocco precedente
    (com'è in impacket `MasterKey.deriveKey` e in dpapick3: è il comportamento di Windows)."""
    out = b""
    i = 1
    while len(out) < klen:
        u = hmac.new(passphrase, salt + struct.pack("!L", i), hashname).digest()
        i += 1
        derivato = u
        for _ in range(rounds - 1):
            attuale = hmac.new(passphrase, derivato, hashname).digest()
            derivato = bytes(a ^ b for a, b in zip(derivato, attuale))
        out += derivato
    return out[:klen]


class MasterKey:
    """Una master key DPAPI dell'utente, letta dal file Protect/<SID>/<guid>."""

    def __init__(self, dati: bytes):
        # intestazione MasterKeyFile: version(4) unk1(4) unk2(4) guid(72 UTF-16) unk(4) policy(4) flags(4)
        # + 4 QWORD lunghezze (master, backup, credhist, domainkey)
        self.guid = dati[12:12 + 72].decode("utf-16-le").rstrip("\x00")
        mk_len, bk_len, ch_len, dk_len = struct.unpack_from("<QQQQ", dati, 12 + 72 + 12)
        off = 12 + 72 + 12 + 32
        self.mk_blob = dati[off:off + mk_len]
        self.chiave = None

    def _decifra_con(self, passphrase: bytes) -> bytes | None:
        """Decifra il blob con `passphrase` come input del PBKDF2 e verifica l'HMAC:
        la chiave (64 byte) è accettata solo se l'HMAC torna."""
        blob = self.mk_blob
        if not blob or len(blob) < 32:
            return None
        version, salt, rounds, halg, calg = struct.unpack_from("<I16sIII", blob, 0)
        enc = blob[32:]
        hashname, hlen = _HASH.get(halg, ("sha1", 20))
        ckind, klen, ivlen = _CIPHER.get(calg, ("aes256", 32, 16))
        if not 0 < rounds <= 10_000_000:
            return None                       # intestazione illeggibile: niente derivazioni infinite
        derivata = _kdf_masterkey(hashname, passphrase, salt, klen + ivlen, rounds)
        key, iv = derivata[:klen], derivata[klen:klen + ivlen]
        chiaro = _decifra_cbc(ckind, key, iv, enc)
        if not chiaro or len(chiaro) < 16 + hlen + 64:
            return None
        chiave = chiaro[-64:]
        hmac_salt, hmac_atteso = chiaro[:16], chiaro[16:16 + hlen]
        k = hmac.new(passphrase, hmac_salt, lambda: hashlib.new(hashname)).digest()
        if hmac.new(k, chiave, lambda: hashlib.new(hashname)).digest() != hmac_atteso:
            return None                       # segreto sbagliato
        self.chiave = chiave
        return chiave

    def decifra(self, sid: str, secret: bytes, is_ntlm: bool) -> bytes | None:
        """Decifra la master key con il segreto dell'utente. `secret`: SHA1(UTF16LE(password)) (is_ntlm=False)
        oppure l'hash NT (MD4, 16 byte; is_ntlm=True). Restituisce la chiave (64 byte) o None se l'HMAC non torna.
        La passphrase del PBKDF2 è HMAC-SHA1(secret, UTF16LE(SID + "\\0"))."""
        base = hmac.new(secret, (sid + "\0").encode("utf-16-le"), hashlib.sha1).digest()
        return self._decifra_con(base)

    def decifra_macchina(self, segreto: bytes) -> bytes | None:
        """Decifra una master key di sistema (Protect/S-1-5-18) con il segreto DPAPI_SYSTEM
        (UserKey o MachineKey, 20 byte): usato direttamente come passphrase, senza SID."""
        return self._decifra_con(segreto)


def _decifra_cbc(kind: str, key: bytes, iv: bytes, dati: bytes) -> bytes | None:
    try:
        if kind == "des3":
            return DES3.new(key, DES3.MODE_CBC, iv).decrypt(dati)
        return AES.new(key, AES.MODE_CBC, iv).decrypt(dati)
    except Exception:
        return None


def _chiave_blob_dpapi(chiave_mk: bytes) -> bytes:
    """La chiave di sessione di un blob DPAPI non usa la master key (64 byte) ma il suo SHA-1."""
    return hashlib.sha1(chiave_mk).digest() if len(chiave_mk) > 20 else chiave_mk


def _sessione_dpapi(chiave_mk: bytes, nonce: bytes, hashname: str, entropy: bytes = b"", verif: bytes = b"", tipo: int = 2) -> bytes:
    """Chiave di sessione (e firma di integrità) di un blob DPAPI, com'è in dpapick3
    (crypto.CryptSessionKeyType1/2). Con tipo 2 è un HMAC RFC; con tipo 1 è la variante
    non-RFC di Windows, che ricalcola il pad esterno invece di aggiornare quello interno.
    La firma di integrità usa la stessa derivazione con nonce = campo hmac del blob e
    verif = i byte del blob dal blob version alla fine del ciphertext."""
    k = _chiave_blob_dpapi(chiave_mk)
    if tipo == 2:
        return hmac.new(k, nonce + entropy + verif, hashname).digest()
    blocco = _HASH_BLOCK[hashname]
    base = (k + b"\x00" * blocco)[:blocco]
    interno = hashlib.new(hashname, bytes(b ^ 0x36 for b in base))
    interno.update(nonce)
    esterno = hashlib.new(hashname, bytes(b ^ 0x5c for b in base))
    esterno.update(interno.digest())
    esterno.update(entropy)
    esterno.update(verif)
    return esterno.digest()


def decifra_blob_dpapi(blob: bytes, masterkeys: dict[str, MasterKey], entropy: bytes = b"") -> bytes | None:
    """Decifra un blob DPAPI (es. os_crypt.encrypted_key senza il prefisso 'DPAPI') e ne
    verifica la firma di integrità: serve la master key giusta già sbloccata."""
    try:
        p = 4 + 16 + 4                                   # version, provider guid, blob version
        mk_guid = _guid_bytes_a_stringa(blob[p:p + 16]); p += 16
        p += 4                                            # flags
        desc_len = struct.unpack_from("<I", blob, p)[0]; p += 4 + desc_len
        calg = struct.unpack_from("<I", blob, p)[0]; p += 4 + 4   # crypt algo + algo len
        salt_len = struct.unpack_from("<I", blob, p)[0]; p += 4
        salt = blob[p:p + salt_len]; p += salt_len
        hmac1_len = struct.unpack_from("<I", blob, p)[0]; p += 4 + hmac1_len   # strong, non usato
        halg = struct.unpack_from("<I", blob, p)[0]; p += 4 + 4
        hmac2_len = struct.unpack_from("<I", blob, p)[0]; p += 4
        hmac_field = blob[p:p + hmac2_len]; p += hmac2_len
        data_len = struct.unpack_from("<I", blob, p)[0]; p += 4
        data = blob[p:p + data_len]; fine = p + data_len
        sign_len = struct.unpack_from("<I", blob, fine)[0]
        sign = blob[fine + 4:fine + 4 + sign_len]
        verif = blob[20:fine]                            # dal blob version alla fine del ciphertext
    except Exception:
        return None
    mk = masterkeys.get(mk_guid.lower())
    if mk is None or mk.chiave is None:
        return None
    hashname, hlen = _HASH.get(halg, ("sha512", 64))
    ckind, klen, ivlen = _CIPHER.get(calg, ("aes256", 32, 16))
    # Windows prova entrambe le varianti della chiave di sessione; la firma decide
    for tipo in (2, 1):
        sessione = _sessione_dpapi(mk.chiave, salt, hashname, entropy, b"", tipo)
        key = _derive_key(sessione, klen, hashname)
        chiaro = _decifra_cbc(ckind, key, b"\x00" * ivlen, data)
        if not chiaro:
            continue
        if _sessione_dpapi(mk.chiave, hmac_field, hashname, entropy, verif, tipo) != sign:
            continue
        pad = chiaro[-1]
        if 0 < pad <= ivlen:
            chiaro = chiaro[:-pad]
        return chiaro
    return None


def _derive_key(h: bytes, klen: int, hashname: str) -> bytes:
    if len(h) >= klen:
        return h[:klen]
    blocco = 64
    ipad = bytes((b ^ 0x36) for b in h.ljust(blocco, b"\x00"))
    opad = bytes((b ^ 0x5c) for b in h.ljust(blocco, b"\x00"))
    return (hashlib.new(hashname, ipad).digest() + hashlib.new(hashname, opad).digest())[:klen]


def decifra_aes_gcm(chiave_aes: bytes, valore: bytes) -> bytes | None:
    """Decifra un password_value/cookie v10/v11/v20: prefisso(3) + nonce(12) + testo cifrato + tag(16)."""
    if len(valore) < 3 + 12 + 16 or valore[:3] not in (b"v10", b"v11", b"v20"):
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
    """hashed boot key dal SAM (DOMAIN_ACCOUNT_F.Key0 di \\SAM\\Domains\\Account\\F), com'è in
    impacket: il primo byte della Key0 decide lo stile (1 = RC4, 2 = AES)."""
    k = sam_hive.get_key(r"\SAM\Domains\Account")
    f = _valore(k, "F")
    if not isinstance(f, (bytes, bytearray)):
        return None
    key0 = bytes(f)[0x68:]
    if len(key0) < 48:
        return None
    if key0[0] == 1:                                      # stile RC4 (fino a Windows 2012R2)
        salt, chiave, chksum = struct.unpack_from("<16s16s16s", key0, 8)
        rc4key = hashlib.md5(salt + _AQWERTY + bootkey + _ANUM).digest()
        hbk = ARC4.new(rc4key).decrypt(chiave + chksum)
        if hashlib.md5(hbk[:16] + _ANUM + hbk[:16] + _AQWERTY).digest() != hbk[16:]:
            return None
        return hbk[:16]
    if key0[0] == 2:                                      # stile AES (Windows 10/2016+)
        d_len = struct.unpack_from("<I", key0, 12)[0]
        if len(key0) < 32 + d_len:
            return None
        return AES.new(bootkey, AES.MODE_CBC, key0[16:32]).decrypt(key0[32:32 + d_len])[:16]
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


# ============================================================ SECURITY: chiave LSA e segreto DPAPI_SYSTEM

def _sha256_iterato(chiave: bytes, valore: bytes) -> bytes:
    """Derivazione dei segreti LSA: SHA-256 della chiave, poi 1000 aggiornamenti con il
    valore (i primi 32 byte del dato cifrato), com'è in impacket `decryptSecret`."""
    sha = hashlib.sha256(chiave)
    for _ in range(1000):
        sha.update(valore)
    return sha.digest()


def _valore_default(hive, percorso):
    """Il valore (default) di una chiave del registro: i segreti LSA (PolEKList, CurrVal) stanno lì."""
    try:
        for v in hive.get_key(percorso).get_values():
            if v.name in (None, "", "(default)"):
                return bytes(v.value)
    except Exception:
        return None
    return None


def _decifra_segreto_lsa(chiave: bytes, raw: bytes) -> bytes | None:
    """Decifra un valore dei segreti LSA: AES-128 con IV zero REIMPOSTATO a ogni blocco di 16 byte
    (l'ultimo blocco parziale è riempito di zeri), com'è in impacket. Il chiaro è un
    LSA_SECRET_BLOB: Length(4) + Unknown(12) + Secret; restituisce la Secret."""
    try:
        enc = raw[28:]                                     # version(4) keyID(16) algo(4) flags(4)
        if len(enc) < 48:
            return None
        tmp = _sha256_iterato(chiave, enc[:32])
        chiaro = b""
        for i in range(32, len(enc), 16):
            chiaro += AES.new(tmp, AES.MODE_CBC, b"\x00" * 16).decrypt(enc[i:i + 16].ljust(16, b"\x00"))
        lung = struct.unpack_from("<I", chiaro, 0)[0]
        return chiaro[16:16 + lung] if 0 < lung <= len(chiaro) - 16 else None
    except Exception:
        return None


def dpapi_system_da_security(system_hive, security_hive) -> tuple[bytes, bytes] | None:
    """La coppia (MachineKey, UserKey) del segreto DPAPI_SYSTEM, dal SECURITY ausiliare: il bootkey
    decifra la chiave LSA (PolEKList), la chiave LSA decifra il segreto in Secrets/DPAPI_SYSTEM.
    Le due chiavi (20 byte) sbloccano le master key di sistema, senza SID."""
    raw = _valore_default(security_hive, r"\Policy\PolEKList")
    if raw is None:
        raw = _valore_default(security_hive, r"\Policy\PolAcDmN")      # Windows più vecchi
    if raw is None:
        return None
    bootkey = bootkey_da_system(system_hive)
    if not bootkey:
        return None
    pol = _decifra_segreto_lsa(bootkey, raw)
    if pol is None or len(pol) < 84:
        return None
    lsa_key = pol[52:84]                                 # la chiave LSA corrente è dentro il segreto
    dpapi = _decifra_segreto_lsa(lsa_key, _valore_default(security_hive, r"\Policy\Secrets\DPAPI_SYSTEM\CurrVal"))
    if dpapi is None or len(dpapi) < 44:
        return None
    return dpapi[4:24], dpapi[24:44]                    # version(4) + MachineKey(20) + UserKey(20)


# ============================================================ v20/App-Bound: materiale di sistema e chiave

_MAGICA_BLOB_DPAPI = b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf"     # inizio di un blob DPAPI
_ENTROPY_KSP = b"xT5rZW5qVVbrvpuA\x00"                        # entropy fissa dell'elevation service

# costanti pubbliche dell'elevation service di Chrome (livelli di protezione di App-Bound):
# chiave fissa dei livelli 1/2 e costante XOR dei livelli 3/4
_CHIAVE_V20_1 = bytes.fromhex("B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787")
_CHIAVE_V20_2 = bytes.fromhex("E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660")
_XOR_V20_3 = bytes.fromhex("CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390")
_XOR_V20_4 = bytes.fromhex("208A6DA7114A44E6B463114BD9DA397E939ADEFEDBF4588117926B0F2C503158")


def carica_masterkeys_sistema(caso, percorso_login: Path) -> dict[str, MasterKey]:
    """Master key DPAPI di sistema (Windows/System32/Microsoft/Protect: SID S-1-5-18 e S-1-5-18/User),
    dal disco (prova sintetica) o in flusso dall'immagine."""
    mkeys: dict[str, MasterKey] = {}
    cur = percorso_login                                     # risali finché c'è una radice Windows
    for _ in range(12):
        protect = cur / "Windows" / "System32" / "Microsoft" / "Protect"
        if protect.exists():
            for f in protect.rglob("*"):
                if f.is_file() and _sembra_guid(f.name):
                    try:
                        mk = MasterKey(f.read_bytes())
                        mkeys[mk.guid.lower()] = mk
                    except Exception:
                        pass
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    if not mkeys:                                            # in flusso dall'immagine
        righe = caso.db.execute(
            "SELECT sorgente_id, nome FROM sorgente WHERE percorso LIKE 'Windows/System32/Microsoft/Protect/%' ESCAPE '\\' "
            "AND tipo='file' AND copia_shadow IS NULL AND cancellato=0").fetchall()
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


def sblocca_masterkeys_sistema(mkeys: dict[str, MasterKey], machinekey: bytes, userkey: bytes) -> int:
    """Sblocca le master key di sistema con DPAPI_SYSTEM: ognuna si apre con la UserKey o con la
    MachineKey, usate direttamente come passphrase (senza SID)."""
    n = 0
    for mk in mkeys.values():
        mk.chiave = None
        for segreto in (userkey, machinekey):
            if mk.decifra_macchina(segreto):
                n += 1
                break
    return n


def carica_chiavi_ksp(caso, percorso_login: Path, mks_sistema: dict[str, MasterKey]) -> list[bytes]:
    """Le chiavi KDBM nei file ProgramData/Microsoft/Crypto/SystemKeys/<hex>_<guid>: ciascuno
    contiene un blob DPAPI (dopo eventuali intestazioni proprie, trovato con rfind) decifrabile
    con le master key di sistema e una entropy fissa dell'elevation service; il chiaro è
    'KDBM' + version(4) + cbKeyData(4) + chiave. Tutti i file vanno provati: solo uno ha la
    chiave utile, gli altri contengono chiavi RSA o altro. Restituisce le chiavi trovate."""
    chiavi: list[bytes] = []
    grezzi: list[bytes] = []
    cur = percorso_login
    for _ in range(12):
        sistemakeys = cur / "ProgramData" / "Microsoft" / "Crypto" / "SystemKeys"
        if sistemakeys.exists():
            grezzi = [f.read_bytes() for f in sorted(sistemakeys.iterdir()) if f.is_file()]
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    if not grezzi:                                           # in flusso dall'immagine
        righe = caso.db.execute(
            "SELECT sorgente_id, nome FROM sorgente WHERE percorso LIKE 'ProgramData/Microsoft/Crypto/SystemKeys/%' ESCAPE '\\' "
            "AND tipo='file' AND copia_shadow IS NULL AND cancellato=0").fetchall()
        for r in righe:
            dati = _leggi_dall_immagine(caso, r["sorgente_id"])
            if dati:
                grezzi.append(dati)
    for raw in grezzi:
        i = raw.rfind(_MAGICA_BLOB_DPAPI)
        if i < 0:
            continue
        chiaro = decifra_blob_dpapi(raw[i:], mks_sistema, entropy=_ENTROPY_KSP)
        if chiaro and chiaro[:4] == b"KDBM" and len(chiaro) >= 12:
            cbk = struct.unpack_from("<I", chiaro, 8)[0]
            if 0 < cbk <= len(chiaro) - 12:
                chiavi.append(chiaro[12:12 + cbk])
    return chiavi


def prepara_v20_sistema(caso, es, percorso_login: Path) -> tuple[dict[str, MasterKey], list[bytes], str]:
    """Materiale di sistema per la v20, caricato una volta per elaborazione: SYSTEM+SECURITY
    ausiliari -> bootkey + chiave LSA -> DPAPI_SYSTEM -> sblocco delle master key S-1-5-18 ->
    lettura dei file SystemKeys. Restituisce (master key di sistema, chiavi KSP, nota)."""
    mks = carica_masterkeys_sistema(caso, percorso_login)
    if not mks:
        return {}, [], "master key di sistema non trovate (Windows/System32/Microsoft/Protect)"
    try:
        import registro
    except Exception:
        return mks, [], "registro non disponibile"
    system = _estratto(caso, "Windows/System32/config/SYSTEM")
    security = _estratto(caso, "Windows/System32/config/SECURITY")
    if not system or not security:
        return mks, [], "ausiliari SYSTEM/SECURITY non estratti: master key di sistema non sbloccabili"
    try:
        with registro.Hive(system) as hs, registro.Hive(security) as hsec:
            chiavi = dpapi_system_da_security(hs.hive, hsec.hive)
        if chiavi is None:
            return mks, [], "DPAPI_SYSTEM non ricavabile dal SECURITY (chiave LSA)"
        n = sblocca_masterkeys_sistema(mks, *chiavi)
        if not n:
            return mks, [], "nessuna master key di sistema sbloccata con DPAPI_SYSTEM"
        ksp = carica_chiavi_ksp(caso, percorso_login, mks)
        nota = f"{n}/{len(mks)} master key di sistema sbloccate, {len(ksp)} chiavi KSP"
        if not ksp:
            nota += " (nessuna: i livelli 3/4 di App-Bound non saranno decifrabili)"
        return mks, ksp, nota
    except Exception as e:
        es.avviso(f"preparazione del materiale di sistema per v20 non riuscita: {type(e).__name__}", dove="SECURITY")
        return mks, [], "errore nella preparazione del materiale di sistema"


def chiave_browser_v20(ls: dict, mks_sistema: dict[str, MasterKey], mks_utente: dict[str, MasterKey],
                      chiavi_ksp: list[bytes]) -> tuple[bytes | None, str]:
    """La chiave del browser per le v20/App-Bound, da os_crypt.app_bound_encrypted_key:
    blob DPAPI di sistema -> blob DPAPI dell'utente -> [len][validazione][len][content] dove
    content = [flag(1)][chiave incapsulata(32)][IV(12)][testo(32)][tag(16)]. Il flag dice
    l'incapsulamento della chiave (1: AES con chiave fissa; 2: ChaCha20 con chiave fissa;
    3/4: AES con la chiave KSP di sistema + XOR) e il GCM finale dà la chiave del browser.
    Restituisce (chiave, stato)."""
    osc = (ls or {}).get("os_crypt", {})
    grezzo = osc.get("app_bound_encrypted_key")
    if not grezzo:
        return None, "nessuna chiave app-bound"
    try:
        blob = base64.b64decode(grezzo)
    except Exception:
        return None, "chiave app-bound illeggibile"
    if blob[:4] != b"APPB":
        return None, "chiave app-bound senza prefisso APPB"
    blob1 = decifra_blob_dpapi(blob[4:], mks_sistema)
    if blob1 is None:
        return None, "livello di sistema non decifrabile (SYSTEM+SECURITY ausiliari, master key S-1-5-18)"
    blob2 = decifra_blob_dpapi(blob1, mks_utente)
    if blob2 is None:
        return None, "livello utente non decifrabile (master key utente non sbloccata)"
    try:
        h_len = struct.unpack_from("<I", blob2, 0)[0]
        c_len = struct.unpack_from("<I", blob2, 4 + h_len)[0]
        content = blob2[8 + h_len:8 + h_len + c_len]
    except Exception:
        return None, "framing inatteso dopo il livello utente"
    if len(content) != 93:
        return None, f"livello {content[0] if content else '?'} con formato non gestito ({len(content)} byte)"
    flag, incapsulata, iv, ct, tag = content[0], content[1:33], content[33:45], content[45:77], content[77:]
    if flag == 1:
        candidati = [AES.new(_CHIAVE_V20_1, AES.MODE_CBC, b"\x00" * 16).decrypt(incapsulata)]
    elif flag == 2:
        candidati = [ChaCha20.new(key=_CHIAVE_V20_2, nonce=b"\x00" * 12).decrypt(incapsulata)]
    elif flag in (3, 4):
        xor = _XOR_V20_3 if flag == 3 else _XOR_V20_4
        candidati = [bytes(a ^ b for a, b in zip(AES.new(k, AES.MODE_CBC, b"\x00" * 16).decrypt(incapsulata), xor))
                    for k in chiavi_ksp]
    else:
        return None, f"livello di protezione {flag} non gestito"
    for chiave in candidati:                                # la verifica del tag decide la variante giusta
        try:
            return AES.new(chiave, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag), f"livello {flag}"
        except Exception:
            continue
    return None, f"livello {flag}: nessuna variante verifica il tag (chiave KSP mancante?)"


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


def _sid_da_protect(caso) -> str | None:
    """Il SID dell'utente dalla cartella Protect/<SID>/... dell'immagine, se non è stato fornito."""
    r = caso.db.execute(
        "SELECT percorso FROM sorgente WHERE percorso LIKE 'Users/%/AppData/Roaming/Microsoft/Protect/S-1-5-21-%' "
        "AND tipo='file' AND copia_shadow IS NULL AND cancellato=0 LIMIT 1").fetchone()
    if not r:
        return None
    parti = r["percorso"].split("/")
    for i, x in enumerate(parti[:-1]):
        if x.lower() == "protect" and parti[i + 1].startswith("S-1-5-21-"):
            return parti[i + 1]
    return None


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
        stato_v20 = "chiave App-Bound presente"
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
    if not sid_utente:
        sid_utente = _sid_da_protect(caso)
    if hash_nt_hex:
        es.avviso(f"hash NT dell'utente (RID {args.rid}) ricavato dal SAM: {len(hash_nt_hex)//2} byte "
                  "(usabile per le master key utente; il valore non viene salvato)", dove="SAM")

    riepilogo = {"salvate": 0, "decifrate": 0, "v20": 0, "v20_decifrate": 0, "v10_v11": 0, "dpapi": 0, "non_decifrabili": 0}
    tipi: dict[str, object] = {}
    tipo_pt = None
    v20_sistema = None            # (master key di sistema, chiavi KSP, nota): caricato una volta sola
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
            chiave_v20 = None
            if ls and (ls.get("os_crypt") or {}).get("app_bound_encrypted_key"):
                if v20_sistema is None:                     # materiale di sistema: una volta per elaborazione
                    v20_sistema = prepara_v20_sistema(caso, es, percorso)
                mks_sistema, chiavi_ksp, nota_sistema = v20_sistema
                if mks_sistema:
                    chiave_v20, stato_v20 = chiave_browser_v20(ls, mks_sistema, mkeys, chiavi_ksp)
                else:
                    stato_v20 = nota_sistema
        except Exception as e:
            es.errore("preparazione della decifratura non riuscita", sorgente_id=sid, dove=percorso.name, eccezione=e)
            ls, mkeys, chiave_aes, chiave_v20, stato_v20, esito_sblocco = None, {}, None, None, "errore", None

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
                if chiave_v20:
                    grezzo = decifra_aes_gcm(chiave_v20, pv)
                    password = grezzo.decode("utf-8", "replace") if grezzo is not None else None
                    if password is not None:
                        riepilogo["v20_decifrate"] += 1
                        stato = "decifrata (v20/App-Bound)"
                    else:
                        stato = "chiave v20 presente ma decifratura del valore fallita"
                else:
                    stato = "v20/App-Bound non decifrabile: " + stato_v20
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
               f"v10/v11: {riepilogo['v10_v11']}; v20/App-Bound: {riepilogo['v20']} "
               f"(di cui decifrate: {riepilogo['v20_decifrate']}); "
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
    return None          # il SID non è nel file della master key: --sid,Protect/<SID> del caso o _sid_da_protect


def aggiungi(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--password", default=None, help="password di logon dell'utente (per sbloccare la DPAPI); mai scritta nei file")
    ap.add_argument("--hash-nt", default=None, help="hash NT dell'utente in esadecimale (alternativo a --password)")
    ap.add_argument("--sid", default=None, help="SID dell'utente (per la derivazione DPAPI); di norma dal caso")
    ap.add_argument("--rid", type=int, default=1000, help="RID dell'utente nel SAM (predefinito 1000)")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi))
