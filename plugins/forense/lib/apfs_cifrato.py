"""apfs_cifrato — apre i volumi APFS cifrati (FileVault) con la password o la chiave di recupero e ne decifra i blocchi.

The Sleuth Kit 4.15 sa decifrare un volume APFS (`-k`), ma solo se è compilato con OpenSSL: la build usata dal plugin
(e quasi ogni build distribuita) non lo è, e allora il keybag del contenitore resta cifrato e `fls -k` risponde
"Cannot determine file system type". Questo modulo fa la decifratura in Python (libreria `cryptography`, già dipendenza di
`prepara-immagine.py`) e produce un raw del CONTENITORE in cui i blocchi cifrati dei volumi sbloccati sono in chiaro:
Sleuth Kit lo legge come un contenitore non cifrato. Implementazione secondo la "Apple File System Reference"
(Encryption, Keybag) e controllata sul codice di Sleuth Kit 4.15 (tsk/fs/apfs.cpp) e su libfsapfs.

    keybag del contenitore (AES-128-XTS, chiave = UUID del contenitore ripetuto, tweak = blocco x blocco/512)
      -> VEK avvolta del volume (tag 2) e puntatore al keybag del volume (tag 3)
    keybag del volume (stessa cifratura, chiave = UUID del volume)
      -> record di sblocco: KEK avvolta, sale, iterazioni (una per utente; una per la chiave di recupero personale)
    password -> PBKDF2-HMAC-SHA256(sale, iterazioni) -> chiave per AES key wrap (RFC 3394) -> KEK -> VEK
    VEK (32 byte = due chiavi AES-128 di XTS) -> blocchi cifrati: tweak = (indirizzo fisico x blocco)/512 + settore

Quali blocchi sono cifrati: i nodi che la mappa degli oggetti del volume marca OMAP_VAL_ENCRYPTED (albero dei file) e le
estensioni dei file con `crypto_id` diverso da zero (dati), anche delle istantanee. Il resto del contenitore (keybag, mappa
dei checkpoint, spaceman, superblocchi) non è cifrato con la VEK e resta com'è. Nel raw il superblocco del volume è
marcato APFS_FS_UNENCRYPTED (checksum ricalcolato) perché Sleuth Kit non cerchi più di decifrarlo: è l'unica modifica
oltre alla decifratura, ed è dichiarata nel riepilogo.

Limiti dichiarati: i blocchi liberi e quelli di file cancellati restano come sono sul disco (non si sa a quale volume
appartenessero, quindi non si decifrano); nessuna cifratura hardware (T2 / Apple Silicon: il volume è legato al chip) né chiavi
istituzionali o iCloud; nessuna cifratura "in corso" (rolling); un file con una chiave propria (crypto_id specifico per
file, volumi iOS) non è gestito: il volume FileVault di macOS usa una sola chiave.
"""
from __future__ import annotations

import hashlib
import struct
import uuid as _uuid
from dataclasses import dataclass, field
from itertools import accumulate
from typing import Callable

import apfs_spazio

Leggi = Callable[[int, int], bytes]          # leggi(offset_byte, lunghezza) dall'inizio del contenitore

SETTORE = 512
TAG_CHIAVE_VOLUME, TAG_RECORD_SBLOCCO, TAG_SUGGERIMENTO = 2, 3, 4
UUID_RECUPERO_PERSONALE = _uuid.UUID("ebc6c064-0000-11aa-aa11-00306543ecac").bytes
# chiavi che non si possono derivare da una password: chiave istituzionale e iCloud
UUID_NON_SUPPORTATI = {_uuid.UUID(u).bytes for u in (
    "c064ebc6-0000-11aa-aa11-00306543ecac", "2fa31400-baff-4de7-ae2a-c3aa6e1fd340",
    "64c0c6eb-0000-11aa-aa11-00306543ecac", "ec1c2ad9-b618-4ed6-bd8d-50f361c27507")}
OMAP_VAL_CIFRATO = 0x4
OMAP_VAL_CANCELLATO = 0x1
FS_NON_CIFRATO = 0x1
TIPO_ESTENSIONE_FILE = 8
TIPO_METADATI_ISTANTANEA = 1
_MAX_NODI = 5_000_000
_OFFSET_INVALIDO = 0xFFFF


class ErroreApfsCifrato(Exception):
    """Contenitore o volume non leggibile, password o chiave errata, cifratura non supportata."""


class PasswordErrata(ErroreApfsCifrato):
    """Nessuna chiave dell'utente apre il volume con la password data."""


# --------------------------------------------------------------------------- primitive

def fletcher64(dati: bytes) -> int:
    """Checksum Fletcher-64 modificato degli oggetti APFS (i primi 8 byte, il checksum stesso, esclusi)."""
    parole = struct.unpack(f"<{(len(dati) - 8) // 4}I", dati[8:len(dati) - (len(dati) - 8) % 4])
    m = 0xFFFFFFFF
    s1 = sum(parole) % m
    s2 = sum(accumulate(parole)) % m
    c1 = m - (s1 + s2) % m
    c2 = m - (s1 + c1) % m
    return (c2 << 32) | c1


def checksum_valido(dati: bytes) -> bool:
    return len(dati) >= 16 and struct.unpack_from("<Q", dati, 0)[0] == fletcher64(dati)


def _importa_cripto():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import keywrap
    except ImportError as e:      # pragma: no cover - dipendenza dichiarata in PEP 723
        raise ErroreApfsCifrato("manca la libreria Python `cryptography`: lanciare lo script con `uv run`") from e
    return Cipher, algorithms, modes, keywrap


class Xts:
    """AES-XTS a settori da 512 byte (APFS: tweak = numero del settore di 512 byte dall'inizio del contenitore).
    `chiave` sono 32 byte: due chiavi AES-128 (dati e tweak)."""

    def __init__(self, chiave: bytes):
        if len(chiave) != 32:
            raise ErroreApfsCifrato("la chiave XTS deve essere di 32 byte")
        self._cipher, self._alg, self._mod, _ = _importa_cripto()
        self._chiave = chiave
        self._algoritmo = self._alg.AES(chiave)

    def decifra(self, dati: bytes, settore0: int) -> bytes:
        """Decifra `dati` (multiplo di 512 byte) il cui primo settore è il numero `settore0`."""
        if len(dati) % SETTORE:
            raise ErroreApfsCifrato("i dati da decifrare non sono multipli di 512 byte")
        uscita = bytearray()
        for i in range(0, len(dati), SETTORE):
            d = self._cipher(self._algoritmo, self._mod.XTS((settore0 + i // SETTORE).to_bytes(16, "little"))).decryptor()
            uscita += d.update(dati[i:i + SETTORE]) + d.finalize()
        return bytes(uscita)


def _tlv(dati: bytes) -> list[tuple[int, bytes]]:
    """Gli elementi TLV (tag di un byte, lunghezza BER) di un buffer; si ferma al primo elemento che esce dal buffer."""
    r, i = [], 0
    while i + 2 <= len(dati):
        tag, n = dati[i], dati[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or i + k > len(dati):
                break
            n = int.from_bytes(dati[i:i + k], "big")
            i += k
        if i + n > len(dati):
            break
        r.append((tag, dati[i:i + n]))
        i += n
    return r


def _cerca(dati: bytes, *tag: int) -> bytes | None:
    """Il valore annidato a cui porta la sequenza di tag (come `wrapped_key_parser` di Sleuth Kit)."""
    for t in tag:
        trovato = next((v for k, v in _tlv(dati) if k == t), None)
        if trovato is None:
            return None
        dati = trovato
    return dati


@dataclass
class ChiaveAvvolta:
    uuid: bytes
    flags: int
    avvolta: bytes
    iterazioni: int = 0
    sale: bytes = b""

    @property
    def cs(self) -> bool:             # chiave da 128 bit invece di 256 (volume convertito da CoreStorage)
        return bool(self.flags & (1 << 57))

    @property
    def hardware(self) -> bool:       # legata all'hardware (T2, Secure Enclave): non derivabile da una password
        return bool(self.flags & (1 << 56))


def _numero(b: bytes | None) -> int:
    return int.from_bytes(b, "big") if b else 0


def leggi_blob_kek(dati: bytes) -> ChiaveAvvolta | None:
    avvolta, flags = _cerca(dati, 0x30, 0xA3, 0x83), _cerca(dati, 0x30, 0xA3, 0x82)
    iterazioni, sale = _cerca(dati, 0x30, 0xA3, 0x84), _cerca(dati, 0x30, 0xA3, 0x85)
    if avvolta is None or len(avvolta) != 0x28 or sale is None or len(sale) != 0x10 or not iterazioni:
        return None
    return ChiaveAvvolta(b"", _numero(flags), avvolta, _numero(iterazioni), sale)


def leggi_blob_vek(dati: bytes) -> ChiaveAvvolta | None:
    avvolta, flags, identificativo = (_cerca(dati, 0x30, 0xA3, t) for t in (0x83, 0x82, 0x81))
    if avvolta is None or len(avvolta) != 0x28 or identificativo is None or len(identificativo) != 16:
        return None
    return ChiaveAvvolta(identificativo, _numero(flags), avvolta)


# --------------------------------------------------------------------------- contenitore

@dataclass
class Volume:
    indice: int
    oid: int
    blocco: int                  # blocco del superblocco del volume (APSB), quello di `pstat`
    uuid: bytes
    nome: str
    ruolo: int
    flags: int
    xid: int
    cifrato: bool
    omap_oid: int
    radice_oid: int
    snap_meta_oid: int
    er_state_oid: int

    @property
    def uuid_testo(self) -> str:
        return str(_uuid.UUID(bytes=self.uuid))


@dataclass
class Contenitore:
    dim: int
    uuid: bytes
    xid: int
    n_blocchi: int
    keylocker: tuple[int, int]
    omap_oid: int
    fs_oid: list[int]
    flags: int
    volumi: list[Volume] = field(default_factory=list)
    avvisi: list[str] = field(default_factory=list)


def _blocco(leggi: Leggi, n: int, dim: int, n_blocchi: int = 1) -> bytes:
    b = leggi(n * dim, dim * n_blocchi)
    if len(b) != dim * n_blocchi:
        raise ErroreApfsCifrato(f"blocco {n} non leggibile (immagine troncata?)")
    return b


def _superblocco(leggi: Leggi) -> tuple[bytes, list[str]]:
    avvisi: list[str] = []
    b0 = leggi(0, 4096)
    if len(b0) < 4096 or b0[32:36] != b"NXSB":
        raise ErroreApfsCifrato("non è un contenitore APFS (superblocco NXSB assente all'inizio)")
    try:
        _, sb, _ = apfs_spazio.superblocco_e_mappa(leggi)
        if checksum_valido(sb):
            return sb, avvisi
        avvisi.append("il superblocco più recente dei checkpoint ha il checksum errato: si usa il blocco 0")
    except apfs_spazio.ErroreSpazio as e:
        avvisi.append(f"checkpoint non letti ({e}): si usa il superblocco del blocco 0")
    if not checksum_valido(b0):
        raise ErroreApfsCifrato("il superblocco del contenitore ha il checksum errato (immagine danneggiata)")
    return b0, avvisi


def apri_contenitore(leggi: Leggi) -> Contenitore:
    """Legge il superblocco più recente e l'elenco dei volumi (nome, UUID, cifrato o no)."""
    sb, avvisi = _superblocco(leggi)
    dim, n_blocchi = struct.unpack_from("<IQ", sb, 36)
    if dim < 4096 or dim > 65536 or dim & (dim - 1):
        raise ErroreApfsCifrato(f"dimensione del blocco incoerente: {dim}")
    c = Contenitore(
        dim=dim, uuid=sb[72:88], xid=struct.unpack_from("<Q", sb, 16)[0], n_blocchi=n_blocchi,
        keylocker=struct.unpack_from("<qQ", sb, 1296), omap_oid=struct.unpack_from("<Q", sb, 160)[0],
        fs_oid=[o for o in struct.unpack_from("<100Q", sb, 184) if o], flags=struct.unpack_from("<Q", sb, 1264)[0],
        avvisi=avvisi)
    omap = leggi_omap(leggi, dim, c.omap_oid)
    for i, oid in enumerate(c.fs_oid):
        voce = omap.cerca(oid, c.xid)
        if voce is None:
            c.avvisi.append(f"volume {i + 1}: oid {oid} assente nella mappa degli oggetti del contenitore")
            continue
        b = _blocco(leggi, voce.paddr, dim)
        if b[32:36] != b"APSB":
            c.avvisi.append(f"volume {i + 1}: il blocco {voce.paddr} non è un superblocco di volume")
            continue
        flags = struct.unpack_from("<Q", b, 264)[0]
        nome = b[704:960].split(b"\0", 1)[0].decode("utf-8", "replace")
        c.volumi.append(Volume(
            indice=i, oid=oid, blocco=voce.paddr, uuid=b[240:256], nome=nome, ruolo=struct.unpack_from("<H", b, 964)[0],
            flags=flags, xid=struct.unpack_from("<Q", b, 16)[0], cifrato=not flags & FS_NON_CIFRATO,
            omap_oid=struct.unpack_from("<Q", b, 128)[0], radice_oid=struct.unpack_from("<Q", b, 136)[0],
            snap_meta_oid=struct.unpack_from("<Q", b, 152)[0], er_state_oid=struct.unpack_from("<Q", b, 976)[0]))
    return c


# --------------------------------------------------------------------------- B-alberi e mappa degli oggetti

@dataclass(frozen=True)
class VoceOmap:
    xid: int
    flags: int
    dimensione: int
    paddr: int

    @property
    def cifrata(self) -> bool:
        return bool(self.flags & OMAP_VAL_CIFRATO)


class Omap:
    """Mappa degli oggetti: oid -> versioni (xid, flags, dimensione, indirizzo fisico)."""

    def __init__(self):
        self.voci: dict[int, list[VoceOmap]] = {}

    def aggiungi(self, oid: int, v: VoceOmap) -> None:
        self.voci.setdefault(oid, []).append(v)

    def cerca(self, oid: int, xid_max: int) -> VoceOmap | None:
        """La versione più recente con xid <= xid_max, non cancellata."""
        migliore = None
        for v in self.voci.get(oid, ()):
            if v.xid <= xid_max and not v.flags & OMAP_VAL_CANCELLATO and (migliore is None or v.xid > migliore.xid):
                migliore = v
        return migliore

    def tutte(self):
        for versioni in self.voci.values():
            yield from versioni


def voci_nodo(nodo: bytes, dim: int, chiave_fissa: int = 16, valore_fisso: int = 16) -> tuple[int, int, list[tuple[bytes, bytes | None]]]:
    """(flags, livello, [(chiave, valore)]) di un nodo di B-albero (a chiavi fisse o variabili). Valore None = voce 'ghost'."""
    if len(nodo) < 56:
        raise ErroreApfsCifrato("nodo del B-albero troppo corto")
    flags, livello, n = struct.unpack_from("<HHI", nodo, 32)
    tab_off, tab_len = struct.unpack_from("<HH", nodo, 40)
    fisso = bool(flags & 4)
    passo = 4 if fisso else 8
    inizio_chiavi = 56 + tab_off + tab_len
    fine = dim - (40 if flags & 1 else 0)
    voci = []
    if n > dim // passo:
        raise ErroreApfsCifrato("nodo del B-albero con troppe voci")
    for i in range(n):
        p = 56 + tab_off + i * passo
        if p + passo > dim:
            raise ErroreApfsCifrato("tabella del nodo fuori dal blocco")
        if fisso:
            ko, vo = struct.unpack_from("<HH", nodo, p)
            kl, vl = chiave_fissa, (8 if livello else valore_fisso)
        else:
            ko, kl, vo, vl = struct.unpack_from("<HHHH", nodo, p)
        k = nodo[inizio_chiavi + ko:inizio_chiavi + ko + kl]
        v = None if vo == _OFFSET_INVALIDO else nodo[fine - vo:fine - vo + vl]
        if len(k) != kl or (v is not None and (len(v) != vl or fine - vo < 0)) or inizio_chiavi + ko + kl > dim:
            raise ErroreApfsCifrato("voce del nodo fuori dal blocco")
        voci.append((k, v))
    return flags, livello, voci


def percorri_albero(leggi_nodo: Callable[[int], bytes], radice: int, dim: int, figlio: Callable[[bytes], int]):
    """Genera (chiave, valore) di tutte le foglie. `leggi_nodo(ref)` dà il blocco decifrato del nodo; `figlio(valore)`
    traduce il valore di un nodo indice nel riferimento al figlio."""
    nodo = leggi_nodo(radice)
    if len(nodo) >= dim and struct.unpack_from("<H", nodo, 32)[0] & 1:
        chiave_fissa, valore_fisso = struct.unpack_from("<II", nodo, dim - 40 + 8)
    else:
        raise ErroreApfsCifrato("la radice del B-albero non è un nodo radice")
    pila = [(nodo, 0)]
    visti = 0
    while pila:
        nodo, _ = pila.pop()
        visti += 1
        if visti > _MAX_NODI:
            raise ErroreApfsCifrato("B-albero troppo grande o ciclico")
        flags, livello, voci = voci_nodo(nodo, dim, chiave_fissa, valore_fisso)
        for k, v in voci:
            if v is None:
                continue
            if livello:
                pila.append((leggi_nodo(figlio(v)), 0))
            else:
                yield k, v


def leggi_omap(leggi: Leggi, dim: int, omap_paddr: int, decifra: Callable[[int, bytes], bytes] | None = None) -> Omap:
    """Legge tutta la mappa degli oggetti (blocco fisico `omap_paddr`: omap_phys_t, poi il suo B-albero fisico)."""
    testa = _blocco(leggi, omap_paddr, dim)
    if struct.unpack_from("<I", testa, 24)[0] & 0xFFFF != 11:
        raise ErroreApfsCifrato(f"il blocco {omap_paddr} non è una mappa degli oggetti")
    radice = struct.unpack_from("<Q", testa, 48)[0]
    omap = Omap()
    for k, v in percorri_albero(lambda p: _blocco(leggi, p, dim), radice, dim, lambda v: struct.unpack_from("<Q", v)[0]):
        oid, xid = struct.unpack("<QQ", k)
        flags, dimensione, paddr = struct.unpack("<IIQ", v)
        omap.aggiungi(oid, VoceOmap(xid, flags, dimensione, paddr))
    return omap


# --------------------------------------------------------------------------- keybag e chiavi

def leggi_keybag(leggi: Leggi, dim: int, paddr: int, n_blocchi: int, chiave_uuid: bytes) -> list[tuple[bytes, int, bytes]]:
    """Le voci [(uuid, tag, dati)] di un keybag: cifrato con AES-XTS, chiave = UUID ripetuto due volte, tweak = blocco x dim/512."""
    if n_blocchi < 1 or n_blocchi > 64:
        raise ErroreApfsCifrato(f"keybag di {n_blocchi} blocchi non plausibile")
    grezzo = _blocco(leggi, paddr, dim, n_blocchi)
    kb = Xts(chiave_uuid * 2).decifra(grezzo, paddr * (dim // SETTORE))
    if not checksum_valido(kb):
        raise ErroreApfsCifrato("il keybag non si decifra (UUID o struttura inattesi)")
    versione, n_voci, n_byte = struct.unpack_from("<HHI", kb, 32)
    if versione != 2:
        raise ErroreApfsCifrato(f"versione del keybag non supportata: {versione}")
    voci, p = [], 48
    for _ in range(n_voci):
        if p + 24 > len(kb):
            raise ErroreApfsCifrato("keybag troncato")
        u, tag, lung = struct.unpack_from("<16sHH", kb, p)
        if p + 24 + lung > len(kb):
            raise ErroreApfsCifrato("keybag troncato")
        voci.append((u, tag, kb[p + 24:p + 24 + lung]))
        p += (24 + lung + 15) & ~15
    return voci


@dataclass
class ChiaviVolume:
    vek: bytes                    # 32 byte: chiave dati e chiave tweak di AES-XTS
    kek_uuid: bytes               # il record di sblocco che ha aperto il volume (nessun segreto)
    recupero: bool


def _chiave_xts(vek_grezza: bytes, vek: ChiaveAvvolta, cs: bool) -> bytes:
    if not cs:
        return vek_grezza
    # volumi convertiti da CoreStorage: VEK da 128 bit, la chiave del tweak è SHA-256(VEK || UUID della VEK)[:16]
    return vek_grezza + hashlib.sha256(vek_grezza + vek.uuid).digest()[:16]


def sblocca_volume(leggi: Leggi, c: Contenitore, v: Volume, password: str, recupero: bool = False) -> ChiaviVolume:
    """Deriva la VEK del volume dalla password (o dalla chiave di recupero personale `XXXX-XXXX-...`).
    PasswordErrata se nessun record di sblocco si apre; ErroreApfsCifrato se la struttura non è leggibile o non supportata."""
    _, _, _, keywrap = _importa_cripto()
    kb = leggi_keybag(leggi, c.dim, c.keylocker[0], c.keylocker[1], c.uuid)
    blob_vek = next((d for u, t, d in kb if u == v.uuid and t == TAG_CHIAVE_VOLUME), None)
    puntatore = next((d for u, t, d in kb if u == v.uuid and t == TAG_RECORD_SBLOCCO), None)
    if blob_vek is None or puntatore is None or len(puntatore) < 16:
        raise ErroreApfsCifrato("il keybag del contenitore non contiene le chiavi del volume")
    vek = leggi_blob_vek(blob_vek)
    if vek is None:
        raise ErroreApfsCifrato("chiave del volume (VEK) in un formato non riconosciuto")
    if vek.hardware:
        raise ErroreApfsCifrato("volume cifrato con chiave legata all'hardware (T2 / Apple Silicon): non decifrabile con una password")
    inizio, n = struct.unpack_from("<QQ", puntatore, 0)
    if n != 1:
        raise ErroreApfsCifrato("keybag del volume su più blocchi: non supportato")
    voci = leggi_keybag(leggi, c.dim, inizio, n, v.uuid)
    lunghezza_vek = 0x10 if vek.cs else 0x20
    record = []
    for u, t, d in voci:
        if t != TAG_RECORD_SBLOCCO or u in UUID_NON_SUPPORTATI:
            continue
        k = leggi_blob_kek(d)
        if k is None:
            continue
        k.uuid = u
        if (u == UUID_RECUPERO_PERSONALE) == recupero:
            record.append(k)
    if not record:
        raise ErroreApfsCifrato("il volume non ha " + ("una chiave di recupero personale" if recupero else "record di sblocco con password")
                                + " che si possano usare")
    kek_len_errata = False
    for k in record:
        if k.hardware:
            kek_len_errata = True
            continue
        lunghezza_kek = 0x10 if k.cs else 0x20
        derivata = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), k.sale, k.iterazioni, lunghezza_kek)
        try:
            kek = keywrap.aes_key_unwrap(derivata, k.avvolta[:lunghezza_kek + 8])
        except keywrap.InvalidUnwrap:
            continue
        try:
            grezza = keywrap.aes_key_unwrap(kek[:min(lunghezza_kek, lunghezza_vek)], vek.avvolta[:lunghezza_vek + 8])
        except keywrap.InvalidUnwrap:
            continue
        return ChiaviVolume(_chiave_xts(grezza, vek, vek.cs), k.uuid, recupero)
    if kek_len_errata and len(record) == 1:
        raise ErroreApfsCifrato("il record di sblocco usa la cifratura hardware: non decifrabile con una password")
    raise PasswordErrata("la chiave di recupero non apre il volume" if recupero else "la password non apre il volume")


# --------------------------------------------------------------------------- blocchi cifrati

@dataclass
class PianoVolume:
    volume: Volume
    chiavi: ChiaviVolume
    intervalli: list[tuple[int, int]]       # (primo blocco, n. blocchi) da decifrare, già uniti e ordinati
    blocchi_sblocco: list[int]              # superblocchi del volume (corrente e istantanee) da marcare non cifrati
    n_nodi: int
    n_estensioni: int
    n_istantanee: int
    avvisi: list[str]


def _unisci(intervalli: list[tuple[int, int]]) -> list[tuple[int, int]]:
    uniti: list[list[int]] = []
    for inizio, n in sorted(intervalli):
        if n <= 0:
            continue
        if uniti and inizio <= uniti[-1][0] + uniti[-1][1]:
            uniti[-1][1] = max(uniti[-1][1], inizio + n - uniti[-1][0])
        else:
            uniti.append([inizio, n])
    return [(a, b) for a, b in uniti]


def _estensioni_albero(leggi: Leggi, c: Contenitore, omap: Omap, xk: Xts, radice_oid: int, xid: int):
    """Genera (blocco fisico, byte, crypto_id) delle estensioni dei file dell'albero con radice virtuale `radice_oid` all'xid dato."""
    dim = c.dim

    def nodo(oid: int) -> bytes:
        voce = omap.cerca(oid, xid)
        if voce is None:
            raise ErroreApfsCifrato(f"nodo {oid} del volume assente nella mappa degli oggetti")
        b = _blocco(leggi, voce.paddr, dim)
        if voce.cifrata:
            b = xk.decifra(b, voce.paddr * (dim // SETTORE))
            if not checksum_valido(b):
                raise ErroreApfsCifrato(f"nodo {oid} (blocco {voce.paddr}) non valido dopo la decifratura: chiave o struttura errate")
        return b

    for k, v in percorri_albero(nodo, radice_oid, dim, lambda v: struct.unpack_from("<Q", v)[0]):
        if len(k) >= 16 and len(v) >= 24 and struct.unpack_from("<Q", k)[0] >> 60 == TIPO_ESTENSIONE_FILE:
            lung_flags, fisico, crypto_id = struct.unpack_from("<QQQ", v)
            yield fisico, lung_flags & 0x00FFFFFFFFFFFFFF, crypto_id


def pianifica_volume(leggi: Leggi, c: Contenitore, v: Volume, chiavi: ChiaviVolume,
                     omap_contenitore: Omap | None = None) -> PianoVolume:
    """Quali blocchi del contenitore sono cifrati con la VEK del volume (nodi e dati, anche delle istantanee).
    Controlla la VEK decifrando il nodo radice dell'albero dei file: se il checksum non torna, errore."""
    dim = c.dim
    avvisi: list[str] = []
    if v.er_state_oid:
        avvisi.append(f"{v.nome}: cifratura o decifratura in corso (rolling): i blocchi non ancora trasformati possono essere in chiaro e risultare corrotti")
    xk = Xts(chiavi.vek)
    omap_vol = leggi_omap(leggi, dim, v.omap_oid)
    intervalli: list[tuple[int, int]] = []
    n_nodi = 0
    for voce in omap_vol.tutte():
        if voce.cifrata and not voce.flags & OMAP_VAL_CANCELLATO and voce.paddr:
            intervalli.append((voce.paddr, max(1, voce.dimensione // dim)))
            n_nodi += 1
    if not n_nodi:
        raise ErroreApfsCifrato(f"{v.nome}: la mappa degli oggetti del volume non ha nodi cifrati (volume non FileVault?)")
    radici = [(v.radice_oid, v.xid)]
    sblocco = [v.blocco]
    if omap_contenitore is not None:
        sblocco = sorted({o.paddr for o in omap_contenitore.voci.get(v.oid, ()) if o.paddr})
    n_istantanee = 0
    if v.snap_meta_oid:
        try:
            for k, val in percorri_albero(lambda p: _blocco(leggi, p, dim), v.snap_meta_oid, dim, lambda x: struct.unpack_from("<Q", x)[0]):
                if len(k) >= 8 and struct.unpack_from("<Q", k)[0] >> 60 == TIPO_METADATI_ISTANTANEA and len(val) >= 16:
                    xid_snap = struct.unpack_from("<Q", k)[0] & 0x0FFFFFFFFFFFFFFF
                    blocco_sb = struct.unpack_from("<Q", val, 8)[0]
                    sb = _blocco(leggi, blocco_sb, dim)
                    if sb[32:36] == b"APSB":
                        radici.append((struct.unpack_from("<Q", sb, 136)[0], xid_snap))
                        sblocco.append(blocco_sb)
                        n_istantanee += 1
        except ErroreApfsCifrato as e:
            avvisi.append(f"{v.nome}: istantanee non lette ({e}): i loro file cancellati potrebbero restare cifrati")
    n_estensioni = 0
    visti: set[tuple[int, int]] = set()
    for radice, xid in radici:
        try:
            for fisico, byte, crypto_id in _estensioni_albero(leggi, c, omap_vol, xk, radice, xid):
                if fisico and byte and crypto_id and (fisico, byte) not in visti:
                    visti.add((fisico, byte))
                    intervalli.append((fisico, -(-byte // dim)))
                    n_estensioni += 1
        except ErroreApfsCifrato:
            if radice == v.radice_oid:
                raise
            avvisi.append(f"{v.nome}: un'istantanea (xid {xid}) non si legge: i suoi file potrebbero restare cifrati")
    return PianoVolume(v, chiavi, _unisci(intervalli), sorted(set(sblocco)), n_nodi, n_estensioni, n_istantanee, avvisi)


# --------------------------------------------------------------------------- scrittura del raw

def marca_non_cifrato(blocco: bytes) -> bytes:
    """Superblocco di volume con APFS_FS_UNENCRYPTED acceso e checksum ricalcolato."""
    b = bytearray(blocco)
    flags = struct.unpack_from("<Q", b, 264)[0] | FS_NON_CIFRATO
    struct.pack_into("<Q", b, 264, flags)
    struct.pack_into("<Q", b, 0, fletcher64(bytes(b)))
    return bytes(b)


class FlussoDecifrato:
    """Legge in sequenza il contenitore (`leggi(offset, n)` sulla sorgente) con i blocchi dei piani decifrati e i
    superblocchi dei volumi marcati non cifrati. `read_buffer(n)` dà i byte successivi (interfaccia di Lettore)."""

    PASSO_BLOCCHI = 1024

    def __init__(self, leggi: Leggi, dim: int, lunghezza: int, piani: list[PianoVolume]):
        self.leggi, self.dim, self.lunghezza = leggi, dim, lunghezza
        self.pos = 0
        self.tratti: list[tuple[int, int, Xts]] = []
        self.sblocchi: set[int] = set()
        for p in piani:
            xk = Xts(p.chiavi.vek)
            self.tratti.extend((a, n, xk) for a, n in p.intervalli)
            self.sblocchi.update(p.blocchi_sblocco)
        self.tratti.sort(key=lambda t: t[0])
        self._coda = b""
        self._i = 0                       # prossimo tratto da considerare
        self._xk_cache = None

    def _prossimo_pezzo(self) -> bytes:
        """Il pezzo successivo (al più PASSO_BLOCCHI blocchi) in chiaro; b'' alla fine."""
        dim = self.dim
        if self.pos >= self.lunghezza:
            return b""
        blocco = self.pos // dim
        while self._i < len(self.tratti) and self.tratti[self._i][0] + self.tratti[self._i][1] <= blocco:
            self._i += 1
        fine_blocchi = blocco + self.PASSO_BLOCCHI
        decifra = None
        if self._i < len(self.tratti):
            a, n, xk = self.tratti[self._i]
            if a <= blocco:                       # dentro un tratto cifrato
                fine_blocchi = min(fine_blocchi, a + n)
                decifra = xk
            else:
                fine_blocchi = min(fine_blocchi, a)
        n_byte = min((fine_blocchi - blocco) * dim, self.lunghezza - self.pos)
        dati = self.leggi(self.pos, n_byte)
        if len(dati) != n_byte:
            raise ErroreApfsCifrato(f"lettura incompleta al blocco {blocco} (immagine troncata)")
        if decifra is not None:
            usati = len(dati) - len(dati) % dim
            dati = decifra.decifra(dati[:usati], blocco * (dim // SETTORE)) + dati[usati:]
        for s in range(blocco, blocco + -(-len(dati) // dim)):
            da = (s - blocco) * dim
            if s in self.sblocchi and da + dim <= len(dati) and dati[da + 32:da + 36] == b"APSB":
                dati = dati[:da] + marca_non_cifrato(dati[da:da + dim]) + dati[da + dim:]
        self.pos += len(dati)
        return dati

    def read_buffer(self, n: int) -> bytes:
        while len(self._coda) < n:
            pezzo = self._prossimo_pezzo()
            if not pezzo:
                break
            self._coda += pezzo
        dati, self._coda = self._coda[:n], self._coda[n:]
        return dati
