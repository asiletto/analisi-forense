"""dpapi — catena di decifratura DPAPI e v20/App-Bound dei browser Chromium, in sola lettura.

Modulo unico per i parser che decifrano segreti dei browser (credenziali_browser: password di
Login Data; sqlite_browser: cookie). Non è un parser. Contiene:

  - i blob DPAPI e le master key (dell'utente e di sistema): `MasterKey`, `decifra_blob_dpapi`,
    sblocco con il segreto dell'utente o con DPAPI_SYSTEM;
  - le chiavi del browser: lettura di Local State (`os_crypt`), chiave AES v10/v11
    (`chiave_aes_da_local_state`) e chiave v20/App-Bound (`chiave_browser_v20`, con i quattro
    livelli di protezione dell'elevation service di Chrome e le chiavi KSP dei file SystemKeys);
  - il materiale di sistema: bootkey dal SYSTEM (`bootkey_da_system`), hashed bootkey e hash NT
    dal SAM (`hashed_bootkey`, `hash_nt_utente`), chiave LSA e segreto DPAPI_SYSTEM dal SECURITY
    (`dpapi_system_da_security`, con gli hive aperti da `registro`), master key di sistema
    (Protect/S-1-5-18), chiavi KSP;
  - la lettura del materiale: Local State, master key e chiavi KSP dal disco (prova sintetica) o
    in flusso dall'immagine (`_leggi_dall_immagine`, `contenuto_sul_volume`); gli ausiliari
    SAM/SYSTEM/SECURITY estratti con `_estratto`.

I segreti dell'utente arrivano da `ricava_segreti` (password di logon o hash NT, da argomento o
dalle chiavi del caso). I valori decifrati sono SENSIBILI: qui non si salvano da nessuna parte;
è il parser che li mette negli hit e li etichetta. Le prove usano materiale sintetico.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path

from Crypto.Cipher import AES, ChaCha20, DES3, DES, ARC4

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


def _cartella_user_data(percorso_file: Path) -> Path | None:
    """La cartella User Data di un file del profilo (Login Data, Network/Cookies, Cookies...):
    si sale finché c'è un file 'Local State' accanto (va bene qualunque nome di cartella,
    anche 'UD' nelle prove sintetiche)."""
    cur = percorso_file.parent
    for _ in range(6):
        if (cur / "Local State").exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent
    return None


def base_user_data_volume(caso, sid_file) -> str | None:
    """La cartella User Data sul volume di un file del profilo letto in flusso, dal suo percorso
    nella tabella sorgente: il componente 'User Data' (qualsiasi maiuscola), oppure un 'Local
    State' del caso che stia in una cartella madre del file; ultimo ricorso due livelli sopra
    (profilo Android, dove tutto sta in app_chrome/)."""
    info = caso.info_sorgente(sid_file)
    if not info or not info["percorso"]:
        return None
    parti = [x for x in info["percorso"].replace("\\", "/").split("/") if x]
    for i, x in enumerate(parti):
        if x.lower() == "user data":
            return "/".join(parti[:i + 1])
    for (pv,) in caso.db.execute(
            "SELECT percorso FROM sorgente WHERE nome = 'Local State' AND tipo='file' "
            "AND copia_shadow IS NULL AND cancellato=0"):
        ls = [x for x in pv.replace("\\", "/").split("/") if x][:-1]
        if ls and parti[:len(ls)] == ls:
            return "/".join(ls)
    return "/".join(parti[:-2]) if len(parti) > 2 else None


def carica_local_state(percorso_file: Path, caso, es, sid_file) -> dict | None:
    """Local State del profilo: dal disco (cartella User Data accanto al file) o in flusso
    dall'immagine. Restituisce il JSON (os_crypt) o None."""
    dati = None
    ud = _cartella_user_data(percorso_file)
    if ud is not None:
        dati = (ud / "Local State").read_bytes()
    else:
        base = base_user_data_volume(caso, sid_file)
        if base:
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
