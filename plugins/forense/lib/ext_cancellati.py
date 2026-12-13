"""ext_cancellati — recupero dei file cancellati su ext2/3/4 da inode non allocati e da copie nel journal.

Perché serve. Su ext4 (e ext3) cancellare un file azzera il collegamento nome -> inode nella cartella
e svuota l'albero degli extent (o i puntatori ai blocchi) nell'inode: `fls` non mostra più il nome e `icat`
sull'inode restituisce zero byte. Ma il journal (jbd2) conserva copie *vecchie* dei blocchi di metadati:

  - blocchi della **tabella degli inode**: la versione dell'inode PRIMA della cancellazione, con extent e
    puntatori ancora pieni (quindi l'elenco dei blocchi del contenuto);
  - blocchi di **cartella**: le voci nome -> inode prima della rimozione.

È la tecnica di ext3grep/extundelete, qui in Python puro (`struct`), con The Sleuth Kit solo per leggere:

  - `fsstat`  la geometria (dimensione blocco, inode per gruppo, tabella degli inode e bitmap di ogni gruppo);
  - `ils`     gli inode non allocati e usati (modo, uid/gid, dimensione, date);
  - `icat`    il file del journal (inode 8), letto in flusso e analizzato qui: `jls` NON è affidabile con i
              journal a 64 bit o con checksum v3 (legge i tag da 16 byte come due da 8: numeri di blocco
              sbagliati), quindi si decodificano da soli descrittori, commit e revoche; `jls` serve solo a
              confrontare il numero di transazioni;
  - `jcat`    un blocco del journal per posizione (blocchi di puntatori indiretti di ext3, che non si
              riconoscono dal contenuto e quindi non si tengono in memoria durante la scansione);
  - `img_cat` i blocchi grezzi (tabella degli inode, bitmap, contenuto dei file).

NIENTE viene scritto su disco: il contenuto dei file recuperati passa solo in memoria, il tempo di calcolare
SHA-256/MD5/SHA-1 e riconoscere il tipo dalla firma.

Funzioni pure (si provano senza immagine): `analizza_fsstat`, `analizza_ils`, `analizza_inode`,
`voci_cartella`, `percorsi_estensioni`, `percorsi_indiretti`, `scansiona_giornale`. La classe `Recupero`
le mette insieme su un oggetto `immagine.Immagine` (o un suo sostituto nelle prove).

Limiti dichiarati: journal circolare sovrascritto (restano solo le transazioni più recenti); transazioni a
cavallo del punto di avvolgimento ignorate; `metadata_csum` e `fast_commit` non verificati; dati inline
oltre i 60 byte (xattr) e fscrypt non recuperati; bigalloc non gestito; alberi di extent a più livelli letti
solo se i nodi sono nel journal o ancora integri sul disco.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Iterable

import immagine

MAGIA_JBD2 = 0xC03B3998
_MAGIA_BYTES = struct.pack(">I", MAGIA_JBD2)
MAGIA_EXTENT = 0xF30A

S_IFMT, S_IFREG, S_IFDIR, S_IFLNK = 0o170000, 0o100000, 0o040000, 0o120000
FL_CIFRATO, FL_EXTENTS, FL_INLINE = 0x800, 0x80000, 0x10000000

# tipi di blocco del journal
_DESCRITTORE, _COMMIT, _SB_V1, _SB_V2, _REVOCA = 1, 2, 3, 4, 5
# flag dei tag del descrittore
_T_ESCAPE, _T_STESSO_UUID, _T_ULTIMO = 1, 2, 8
# feature incompatibili del journal
_J_64BIT, _J_CSUM_V2, _J_CSUM_V3 = 0x2, 0x8, 0x10

TIPI_FILE = {S_IFREG: "file", S_IFDIR: "cartella", S_IFLNK: "collegamento"}
_FT_COERENTE = {S_IFREG: (0, 1), S_IFDIR: (0, 2), S_IFLNK: (0, 7)}

# estensione -> tipo atteso dalla firma (immagine.tipo_da_firma): serve solo a dire "il contenuto non somiglia al nome"
_ESTENSIONE_FIRMA = {"pdf": "PDF", "jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "gif": "GIF", "zip": "zip / Office Open XML / jar",
                     "docx": "zip / Office Open XML / jar", "xlsx": "zip / Office Open XML / jar", "gz": "gzip",
                     "txt": "testo", "log": "testo", "conf": "testo", "csv": "testo", "py": "testo", "sh": "testo",
                     "xml": "XML"}


class ErroreExt(Exception):
    """Il file system o il journal non si possono interpretare."""


# =========================================================================== geometria (fsstat)

@dataclass
class Gruppo:
    numero: int
    blocco_da: int
    blocco_a: int
    tabella_da: int | None = None
    tabella_a: int | None = None
    bitmap_blocchi: int | None = None
    blocchi_non_inizializzati: bool = False


@dataclass
class Geometria:
    tipo_fs: str
    dimensione_blocco: int
    dimensione_inode: int
    inode_per_gruppo: int
    blocchi_per_gruppo: int
    ultimo_blocco: int
    inode_max: int
    inode_giornale: int | None
    funzioni: str = ""
    gruppi: list[Gruppo] = field(default_factory=list)

    def __post_init__(self):
        self._tabelle = sorted(((g.tabella_da, g.tabella_a, g) for g in self.gruppi if g.tabella_da is not None),
                               key=lambda t: t[0])
        self._inizi = [t[0] for t in self._tabelle]

    def gruppo_della_tabella(self, blocco: int) -> Gruppo | None:
        """Il gruppo la cui tabella degli inode contiene `blocco`, o None."""
        i = bisect.bisect_right(self._inizi, blocco) - 1
        if i >= 0 and self._tabelle[i][0] <= blocco <= self._tabelle[i][1]:
            return self._tabelle[i][2]
        return None

    def primo_inode_del_blocco(self, blocco: int, g: Gruppo) -> int:
        """Numero del primo inode contenuto nel blocco `blocco` della tabella del gruppo `g`."""
        return g.numero * self.inode_per_gruppo + 1 + ((blocco - g.tabella_da) * self.dimensione_blocco) // self.dimensione_inode

    def posizione_inode(self, numero: int) -> tuple[int, int] | None:
        """(blocco, scostamento nel blocco) dove sta l'inode `numero`, o None se fuori dal file system."""
        if numero < 1 or numero > self.inode_max:
            return None
        gr, idx = divmod(numero - 1, self.inode_per_gruppo)
        if gr >= len(self.gruppi) or self.gruppi[gr].tabella_da is None:
            return None
        byte = idx * self.dimensione_inode
        return self.gruppi[gr].tabella_da + byte // self.dimensione_blocco, byte % self.dimensione_blocco

    def gruppo_del_blocco(self, blocco: int) -> Gruppo | None:
        if blocco < 0 or blocco > self.ultimo_blocco or not self.gruppi:
            return None
        primo = self.gruppi[0].blocco_da
        i = (blocco - primo) // self.blocchi_per_gruppo
        return self.gruppi[i] if 0 <= i < len(self.gruppi) else None


def analizza_fsstat(testo: str) -> Geometria:
    """Dalla uscita di `fsstat` su un volume ext2/3/4: dimensioni e posizione delle tabelle e bitmap di ogni gruppo."""
    def uno(modello: str, predefinito=None):
        m = re.search(modello, testo, re.MULTILINE)
        return m.group(1).strip() if m else predefinito

    tipo = uno(r"^File System Type:\s*(.+)$", "")
    if not tipo.lower().startswith("ext"):
        raise ErroreExt(f"il file system non è ext2/3/4 (fsstat: {tipo or 'sconosciuto'})")
    bs = int(uno(r"^Block Size:\s*(\d+)", 0))
    ipg = int(uno(r"^Inodes per group:\s*(\d+)", 0))
    bpg = int(uno(r"^Blocks per group:\s*(\d+)", 0))
    if not (bs and ipg and bpg):
        raise ErroreExt("fsstat non riporta la geometria dei gruppi (dimensione del blocco, inode e blocchi per gruppo)")
    m = re.search(r"^Inode Range:\s*(\d+)\s*-\s*(\d+)", testo, re.MULTILINE)
    inode_max = int(m.group(2)) if m else 0
    m = re.search(r"^Block Range:\s*(\d+)\s*-\s*(\d+)", testo, re.MULTILINE)
    ultimo = int(m.group(2)) if m else 0
    giornale = uno(r"^Journal Inode:\s*(\d+)")
    parti = re.split(r"^Group:\s*(\d+):\s*$", testo, flags=re.MULTILINE)
    gruppi: list[Gruppo] = []
    for k in range(1, len(parti) - 1, 2):
        corpo = parti[k + 1]
        mb = re.search(r"^\s+Block Range:\s*(\d+)\s*-\s*(\d+)", corpo, re.MULTILINE)
        if not mb:
            continue
        g = Gruppo(int(parti[k]), int(mb.group(1)), int(mb.group(2)))
        mt = re.search(r"^\s+Inode Table:\s*(\d+)\s*-\s*(\d+)", corpo, re.MULTILINE)
        if mt:
            g.tabella_da, g.tabella_a = int(mt.group(1)), int(mt.group(2))
        mm = re.search(r"^\s+Data bitmap:\s*(\d+)", corpo, re.MULTILINE)
        if mm:
            g.bitmap_blocchi = int(mm.group(1))
        g.blocchi_non_inizializzati = "BLOCK_UNINIT" in (re.search(r"Block Group Flags:\s*(.*)", corpo) or [None, ""])[1]
        gruppi.append(g)
    if not gruppi:
        raise ErroreExt("fsstat non elenca i gruppi di blocchi")
    isz = int(uno(r"^Inode Size:\s*(\d+)", 0))
    if not isz:      # ext3 non lo riporta: lo si ricava dalla tabella del primo gruppo
        g0 = gruppi[0]
        isz = ((g0.tabella_a - g0.tabella_da + 1) * bs) // ipg if g0.tabella_da is not None else 128
    funzioni = " ".join(re.findall(r"^(?:Compat|InCompat|Read Only Compat) Features:\s*(.*)$", testo, re.MULTILINE))
    return Geometria(tipo, bs, isz, ipg, bpg, ultimo, inode_max or ipg * len(gruppi),
                     int(giornale) if giornale else None, funzioni, gruppi)


# =========================================================================== ils

def analizza_ils(testo: str) -> dict[int, dict]:
    """Dall'uscita di `ils` (campi separati da '|', prima riga di intestazione `st_ino|st_alloc|...`): inode -> campi."""
    righe: dict[int, dict] = {}
    colonne: list[str] | None = None
    for riga in testo.splitlines():
        c = riga.rstrip("\n").split("|")
        if c and c[0] == "st_ino":
            colonne = c
            continue
        if colonne is None or len(c) != len(colonne) or not c[0].isdigit():
            continue
        d = dict(zip(colonne, c))
        try:
            righe[int(d["st_ino"])] = {
                "alloc": d.get("st_alloc") == "a", "uid": int(d["st_uid"]), "gid": int(d["st_gid"]),
                "mtime": int(d["st_mtime"]), "atime": int(d["st_atime"]), "ctime": int(d["st_ctime"]),
                "crtime": int(d.get("st_crtime") or 0), "nlink": int(d["st_nlink"]), "dimensione": int(d["st_size"]),
            }
        except (KeyError, ValueError):
            continue
    return righe


def conta_commit_jls(testo: str) -> int:
    """Quante transazioni elenca `jls` (blocchi di commit): serve solo a un confronto di sanità."""
    return len(re.findall(r"Commit Block \(seq:", testo))


# =========================================================================== inode

@dataclass
class InodeExt:
    numero: int
    modo: int
    uid: int
    gid: int
    dimensione: int
    atime: int
    ctime: int
    mtime: int
    dtime: int
    crtime: int | None
    links: int
    blocchi_512: int
    flags: int
    i_block: bytes
    generazione: int
    acl_file: int

    @property
    def tipo(self) -> int:
        return self.modo & S_IFMT

    @property
    def nome_tipo(self) -> str:
        return TIPI_FILE.get(self.tipo, "altro")

    @property
    def usa_extent(self) -> bool:
        return bool(self.flags & FL_EXTENTS)

    @property
    def inline(self) -> bool:
        return bool(self.flags & FL_INLINE)

    def intestazione_extent(self) -> tuple[int, int, int] | None:
        """(entries, max, depth) se i_block comincia con un'intestazione di extent valida."""
        magia, entries, massimo, profondita = struct.unpack_from("<HHHH", self.i_block, 0)
        if magia != MAGIA_EXTENT or entries > massimo or profondita > 5 or massimo > 4:
            return None
        return entries, massimo, profondita

    def ha_blocchi(self) -> bool:
        """I puntatori ai blocchi sono ancora pieni (versione utile al recupero)?"""
        if self.inline:
            return False
        if self.usa_extent:
            h = self.intestazione_extent()
            return bool(h and h[0] > 0)
        return any(struct.unpack_from("<15I", self.i_block))


def _epoca(sec: int, extra: int | None) -> int:
    if sec >= 1 << 31:
        sec -= 1 << 32
    return sec + (((extra or 0) & 3) << 32)


def analizza_inode(raw: bytes, numero: int) -> InodeExt | None:
    """Decodifica un inode ext (almeno 128 byte); None se troppo corto. Non giudica se è valido."""
    if len(raw) < 128:
        return None
    (modo, uid, size_lo, atime, ctime, mtime, dtime, gid, links, blocchi, flags) = struct.unpack_from("<HHIIIIIHHII", raw, 0)
    i_block = raw[40:100]
    (generazione, acl_lo, size_hi) = struct.unpack_from("<III", raw, 100)
    uid |= struct.unpack_from("<H", raw, 120)[0] << 16
    gid |= struct.unpack_from("<H", raw, 122)[0] << 16
    blocchi |= struct.unpack_from("<H", raw, 116)[0] << 32
    extra_isize = struct.unpack_from("<H", raw, 128)[0] if len(raw) >= 132 else 0

    def extra(off: int, necessario: int) -> int | None:
        return struct.unpack_from("<I", raw, off)[0] if extra_isize >= necessario and len(raw) >= off + 4 else None

    crtime = None
    if extra_isize >= 20 and len(raw) >= 148 and struct.unpack_from("<I", raw, 144)[0]:
        crtime = _epoca(struct.unpack_from("<I", raw, 144)[0], extra(148, 24))
    dimensione = size_lo | ((size_hi << 32) if modo & S_IFMT == S_IFREG else 0)
    return InodeExt(numero, modo, uid, gid, dimensione,
                    _epoca(atime, extra(140, 16)), _epoca(ctime, extra(132, 8)), _epoca(mtime, extra(136, 12)),
                    dtime, crtime, links, blocchi, flags, i_block, generazione, acl_lo)


# =========================================================================== cartelle

def voci_cartella(blocco: bytes) -> list[tuple[int, str, int]] | None:
    """Le voci (inode, nome, tipo) di un blocco di cartella ext, o None se non ha la struttura di una cartella.

    La catena `rec_len` deve coprire il blocco esattamente, con nomi plausibili (nessun '/' o NUL): è ciò che
    distingue una copia di blocco di cartella da qualunque altro blocco del journal. Le voci con inode 0
    (rimosse, o la coda del checksum) non si riportano.
    """
    n = len(blocco)
    voci: list[tuple[int, str, int]] = []
    off = 0
    while off < n:
        if off + 8 > n:
            return None
        ino, rec, nl, ft = struct.unpack_from("<IHBB", blocco, off)
        if rec < 8 or rec % 4 or off + rec > n or nl > rec - 8:
            return None
        if ino:
            nome = blocco[off + 8:off + 8 + nl]
            if ft > 7 or not nl or b"/" in nome or b"\x00" in nome:
                return None
            voci.append((ino, nome.decode("utf-8", "replace"), ft))
        off += rec
    return voci or None


def _nodo_extent(b: bytes) -> tuple[int, int, int] | None:
    """(entries, max, depth) se `b` è un nodo dell'albero degli extent plausibile."""
    if len(b) < 24:
        return None
    magia, entries, massimo, profondita = struct.unpack_from("<HHHH", b, 0)
    if magia != MAGIA_EXTENT or entries > massimo or massimo > (len(b) - 12) // 12 or profondita > 5 or massimo == 0:
        return None
    return entries, massimo, profondita


# =========================================================================== blocchi di un file

@dataclass(frozen=True)
class Tratto:
    """Un tratto contiguo del file: `n` blocchi logici da `logico`, sul disco da `fisico`. `init` False = extent non
    inizializzato (il contenuto vale zero)."""
    logico: int
    fisico: int
    n: int
    init: bool = True


def percorsi_estensioni(i_block: bytes, leggi_nodo: Callable[[int], bytes | None],
                        massimo_tratti: int = 200000) -> tuple[list[Tratto], list[int], list[str]]:
    """I tratti di un file dall'albero degli extent. Restituisce (tratti, blocchi dei nodi interni, avvisi).

    `leggi_nodo(blocco)` dà i byte di un nodo interno (da una copia nel journal o dal disco) o None.
    """
    tratti: list[Tratto] = []
    nodi: list[int] = []
    avvisi: list[str] = []
    visti: set[int] = set()

    def visita(dati: bytes, limite: int) -> None:
        magia, entries, massimo, profondita = struct.unpack_from("<HHHH", dati, 0)
        if magia != MAGIA_EXTENT or entries > massimo:
            avvisi.append("nodo dell'albero degli extent non valido")
            return
        for k in range(entries):
            if len(tratti) >= massimo_tratti:
                avvisi.append("troppi extent: elenco troncato")
                return
            o = 12 + 12 * k
            if o + 12 > limite:
                return
            if profondita == 0:
                logico, lunghezza, hi, lo = struct.unpack_from("<IHHI", dati, o)
                init = lunghezza <= 32768
                n = lunghezza if init else lunghezza - 32768
                if n:
                    tratti.append(Tratto(logico, (hi << 32) | lo, n, init))
            else:
                lo, hi = struct.unpack_from("<IH", dati, o + 4)
                figlio = (hi << 32) | lo
                if figlio in visti:
                    avvisi.append("ciclo nell'albero degli extent")
                    continue
                visti.add(figlio)
                nodo = leggi_nodo(figlio)
                if nodo is None:
                    avvisi.append(f"nodo interno {figlio} dell'albero degli extent non leggibile: elenco incompleto")
                    continue
                nodi.append(figlio)
                visita(nodo, len(nodo))

    visita(i_block, 60)
    tratti.sort(key=lambda t: t.logico)
    return tratti, nodi, avvisi


def percorsi_indiretti(i_block: bytes, dimensione_blocco: int, blocchi_attesi: int, ultimo_blocco: int,
                       leggi_puntatori: Callable[[int], bytes | None]) -> tuple[list[Tratto], list[int], list[str]]:
    """I tratti di un file ext2/3 con puntatori diretti/indiretti (12 diretti + semplice, doppio, triplo).

    `blocchi_attesi` = quanti blocchi logici servono (dalla dimensione): non si va oltre. `leggi_puntatori(blocco)` dà
    il contenuto di un blocco di puntatori (dal journal o dal disco) o None. Restituisce (tratti, blocchi indiretti, avvisi).
    """
    puntatori: list[int] = []        # un numero di blocco fisico per ogni blocco logico (0 = buco)
    indiretti: list[int] = []
    avvisi: list[str] = []
    per_blocco = dimensione_blocco // 4

    def valido(b: int) -> bool:
        return 0 < b <= ultimo_blocco

    def vuoto(profondita: int) -> None:
        puntatori.extend([0] * min(per_blocco ** profondita, blocchi_attesi - len(puntatori)))

    def livello(blocco: int, profondita: int) -> None:
        if len(puntatori) >= blocchi_attesi:
            return
        if not valido(blocco):
            if blocco:
                avvisi.append(f"puntatore indiretto {blocco} fuori dal file system")
            vuoto(profondita)
            return
        dati = leggi_puntatori(blocco)
        if dati is None or len(dati) < dimensione_blocco:
            avvisi.append(f"blocco di puntatori {blocco} non leggibile: elenco incompleto")
            vuoto(profondita)
            return
        indiretti.append(blocco)
        valori = struct.unpack_from(f"<{per_blocco}I", dati, 0)
        for v in valori:
            if len(puntatori) >= blocchi_attesi:
                return
            if profondita == 1:
                puntatori.append(v if valido(v) else 0)
            elif v:
                livello(v, profondita - 1)
            else:
                vuoto(profondita - 1)

    dir_ = struct.unpack_from("<15I", i_block)
    for v in dir_[:12]:
        if len(puntatori) >= blocchi_attesi:
            break
        puntatori.append(v if valido(v) else 0)
    for profondita, v in zip((1, 2, 3), dir_[12:15]):
        if len(puntatori) >= blocchi_attesi:
            break
        if v:
            livello(v, profondita)
        else:
            vuoto(profondita)
    tratti: list[Tratto] = []
    for logico, fisico in enumerate(puntatori[:blocchi_attesi]):
        if not fisico:
            continue
        if tratti and tratti[-1].fisico + tratti[-1].n == fisico and tratti[-1].logico + tratti[-1].n == logico:
            u = tratti[-1]
            tratti[-1] = Tratto(u.logico, u.fisico, u.n + 1)
        else:
            tratti.append(Tratto(logico, fisico, 1))
    return tratti, indiretti, avvisi


# =========================================================================== journal (jbd2)

@dataclass
class Copia:
    """Una copia di un blocco di metadati dentro il journal."""
    seq: int
    posizione: int          # numero del blocco dentro il journal (0 = superblocco del journal)
    tipo: str | None        # 'inode', 'extent', 'cartella' (None = non riconosciuto: byte non tenuti)
    dati: bytes | None


@dataclass
class Transazione:
    seq: int
    commit_epoca: int | None
    n_blocchi: int


@dataclass
class Giornale:
    dimensione_blocco: int
    lunghezza: int                       # blocchi del journal
    sequenza_iniziale: int
    pulito: bool                         # s_start == 0: il journal è stato chiuso (le transazioni vecchie restano nei blocchi)
    transazioni: dict[int, Transazione] = field(default_factory=dict)
    copie: dict[int, list[Copia]] = field(default_factory=lambda: defaultdict(list))
    incomplete: int = 0                  # descrittori senza commit (sovrascritti, o a cavallo dell'avvolgimento)
    revocati: int = 0
    troncato_memoria: bool = False


def _intestazione(b: bytes) -> tuple[int, int] | None:
    if len(b) >= 12 and b[:4] == _MAGIA_BYTES:
        tipo, seq = struct.unpack_from(">II", b, 4)
        if tipo in (_DESCRITTORE, _COMMIT, _SB_V1, _SB_V2, _REVOCA):
            return tipo, seq
    return None


def tag_descrittore(b: bytes, incompatibili: int) -> list[tuple[int, int]]:
    """I tag (blocco del file system, flag) di un blocco descrittore del journal, per qualunque formato di tag."""
    csum3 = bool(incompatibili & _J_CSUM_V3)
    if csum3:
        dim = 16
    else:
        dim = 12 + (2 if incompatibili & _J_CSUM_V2 else 0)
        if not incompatibili & _J_64BIT:
            dim -= 4
    fine = len(b) - (4 if incompatibili & (_J_CSUM_V2 | _J_CSUM_V3) else 0)
    tag: list[tuple[int, int]] = []
    o = 12
    while o + dim <= fine:
        basso = struct.unpack_from(">I", b, o)[0]
        flag = struct.unpack_from(">I", b, o + 4)[0] & 0xFFFF if csum3 else struct.unpack_from(">H", b, o + 6)[0]
        alto = struct.unpack_from(">I", b, o + 8)[0] if (csum3 or incompatibili & _J_64BIT) else 0
        tag.append(((alto << 32) | basso, flag))
        o += dim
        if not flag & _T_STESSO_UUID:
            o += 16
        if flag & _T_ULTIMO:
            break
    return tag


def classifica_blocco_giornale(blocco: int, dati: bytes, geom: Geometria) -> str | None:
    """Che tipo di metadato è la copia di `blocco`: 'inode' (tabella), 'extent' (nodo), 'cartella', o None."""
    if geom.gruppo_della_tabella(blocco) is not None:
        return "inode"
    if _nodo_extent(dati) is not None:
        return "extent"
    if voci_cartella(dati) is not None:
        return "cartella"
    return None


def scansiona_giornale(flusso, geom: Geometria, massimo_conservato: int = 1 << 30) -> Giornale:
    """Legge un journal jbd2 (il contenuto del file dell'inode del journal, in flusso) e indicizza le copie dei blocchi.

    Scandisce TUTTO il journal, non solo il tratto attivo (`s_start`): su un file system smontato in modo pulito il
    journal risulta vuoto ma i blocchi delle transazioni vecchie sono ancora lì, ed è ciò che serve. Una transazione
    vale solo se dopo i suoi blocchi c'è il commit con la stessa sequenza (o un altro descrittore della stessa).
    Dei blocchi si tengono i byte solo se sono metadati utili (tabella degli inode, nodi di extent, cartelle).
    """
    bs = geom.dimensione_blocco
    sb = _leggi_esatto(flusso, bs)
    if len(sb) < bs or _intestazione(sb) is None or struct.unpack_from(">I", sb, 4)[0] not in (_SB_V1, _SB_V2):
        raise ErroreExt("il journal non comincia con un superblocco jbd2 valido")
    dim_giornale, lunghezza, _primo, sequenza, inizio = struct.unpack_from(">5I", sb, 12)
    incompatibili = struct.unpack_from(">I", sb, 40)[0] if struct.unpack_from(">I", sb, 4)[0] == _SB_V2 else 0
    if dim_giornale != bs:
        raise ErroreExt(f"il journal ha blocchi da {dim_giornale} byte, il file system da {bs}")
    g = Giornale(bs, lunghezza, sequenza, inizio == 0)
    in_attesa: dict[int, list[tuple[int, int, int, bytes]]] = {}
    ritorno: list[tuple[int, bytes]] = []
    stato = {"pos": 1, "conservati": 0}

    def prossimo() -> tuple[int, bytes] | None:
        if ritorno:
            return ritorno.pop()
        if stato["pos"] >= lunghezza:
            return None
        b = _leggi_esatto(flusso, bs)
        if len(b) < bs:
            return None
        p = stato["pos"]
        stato["pos"] += 1
        return p, b

    def chiudi(seq: int, commit: bytes) -> None:
        voci = in_attesa.pop(seq, [])
        sec = struct.unpack_from(">Q", commit, 48)[0] if len(commit) >= 56 else 0
        g.transazioni[seq] = Transazione(seq, sec or None, len(voci))
        for fs, flag, pos, b in voci:
            if flag & _T_ESCAPE:
                b = _MAGIA_BYTES + b[4:]
            tipo = classifica_blocco_giornale(fs, b, geom)
            tenere = tipo is not None and stato["conservati"] + len(b) <= massimo_conservato
            if tipo is not None and not tenere:
                g.troncato_memoria = True
            if tenere:
                stato["conservati"] += len(b)
            g.copie[fs].append(Copia(seq, pos, tipo if tenere else None, b if tenere else None))

    while True:
        r = prossimo()
        if r is None:
            break
        _pos, b = r
        h = _intestazione(b)
        if h is None:
            continue
        tipo, seq = h
        if tipo == _REVOCA:
            g.revocati += 1
            continue
        if tipo != _DESCRITTORE:
            continue
        tag = tag_descrittore(b, incompatibili)
        voci = in_attesa.setdefault(seq, [])
        interrotto = not tag
        raccolti: list[tuple[int, int, int, bytes]] = []
        for fs, flag in tag:
            r2 = prossimo()
            if r2 is None:
                interrotto = True
                break
            if _ha_magia(r2[1]):
                ritorno.append(r2)           # il blocco è una testata: l'area dei dati è stata sovrascritta
                interrotto = True
                break
            raccolti.append((fs, flag, r2[0], r2[1]))
        if interrotto:
            in_attesa.pop(seq, None)
            g.incomplete += 1
            continue
        voci.extend(raccolti)
        r3 = prossimo()
        if r3 is None:
            in_attesa.pop(seq, None)
            g.incomplete += 1
            break
        h3 = _intestazione(r3[1])
        if h3 and h3[0] == _COMMIT and h3[1] == seq:
            chiudi(seq, r3[1])
        elif h3 and h3[0] == _DESCRITTORE and h3[1] == seq:
            ritorno.append(r3)               # altro descrittore della stessa transazione: si continua
        else:
            ritorno.append(r3)
            in_attesa.pop(seq, None)
            g.incomplete += 1
    for seq in list(in_attesa):
        in_attesa.pop(seq)
        g.incomplete += 1
    for lista in g.copie.values():
        lista.sort(key=lambda c: (c.seq, c.posizione))
    return g


def _ha_magia(b: bytes) -> bool:
    return b[:4] == _MAGIA_BYTES


def _leggi_esatto(flusso, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        pezzo = flusso.read(n - len(buf))
        if not pezzo:
            break
        buf += pezzo
    return buf


# =========================================================================== lettura del disco

class Disco:
    """Lettura dei blocchi del file system tramite `img_cat` (settori), sempre in sola lettura."""

    def __init__(self, img, settore: int, byte_settore: int, dimensione_blocco: int):
        if dimensione_blocco % byte_settore:
            raise ErroreExt(f"blocco da {dimensione_blocco} byte non multiplo del settore da {byte_settore}")
        self.img, self.settore, self.bs = img, settore, dimensione_blocco
        self._spb = dimensione_blocco // byte_settore

    def _settori(self, primo_blocco: int, n: int) -> tuple[int, int]:
        a = self.settore + primo_blocco * self._spb
        return a, a + n * self._spb - 1

    def blocchi(self, primo: int, n: int = 1) -> bytes:
        return self.img.settori(*self._settori(primo, n))

    def flusso(self, primo: int, n: int):
        return self.img.flusso_settori(*self._settori(primo, n))

    def sparsi(self, blocchi: Iterable[int], tolleranza: int = 32) -> dict[int, bytes]:
        """Legge molti blocchi sparsi con poche chiamate: fonde quelli vicini (fino a `tolleranza` blocchi di buco)."""
        ordinati = sorted(set(blocchi))
        risultato: dict[int, bytes] = {}
        i = 0
        while i < len(ordinati):
            j = i
            while j + 1 < len(ordinati) and ordinati[j + 1] - ordinati[j] <= tolleranza and ordinati[j + 1] - ordinati[i] < 4096:
                j += 1
            primo, ultimo = ordinati[i], ordinati[j]
            try:
                dati = self.blocchi(primo, ultimo - primo + 1)
            except immagine.ErroreImmagine:
                dati = b""
            for b in ordinati[i:j + 1]:
                pezzo = dati[(b - primo) * self.bs:(b - primo + 1) * self.bs]
                if len(pezzo) == self.bs:
                    risultato[b] = pezzo
            i = j + 1
        return risultato


class MappaBlocchi:
    """Quali blocchi sono allocati ADESSO (bitmap dei blocchi di ogni gruppo)."""

    def __init__(self, geom: Geometria, disco: Disco):
        self.geom, self.disco = geom, disco
        self._cache: dict[int, int | None] = {}

    def _bitmap(self, g: Gruppo) -> int | None:
        """La bitmap del gruppo come intero (il bit k = blocco `blocco_da + k`), o None se non si legge."""
        if g.numero not in self._cache:
            try:
                dati = self.disco.blocchi(g.bitmap_blocchi) if g.bitmap_blocchi is not None else b""
            except immagine.ErroreImmagine:
                dati = b""
            self._cache[g.numero] = int.from_bytes(dati, "little") if len(dati) == self.geom.dimensione_blocco else None
        return self._cache[g.numero]

    def quanti_allocati(self, primo: int, n: int) -> int | None:
        """Quanti dei `n` blocchi da `primo` risultano allocati; None se una bitmap non si legge."""
        totale = 0
        fine = primo + n
        b = primo
        while b < fine:
            g = self.geom.gruppo_del_blocco(b)
            if g is None:
                b += 1                       # fuori dal file system: non conta
                continue
            fino = min(fine, g.blocco_a + 1)
            if not g.blocchi_non_inizializzati:
                bm = self._bitmap(g)
                if bm is None:
                    return None
                da, a = b - g.blocco_da, fino - g.blocco_da
                totale += ((bm >> da) & ((1 << (a - da)) - 1)).bit_count()
            b = fino
        return totale


# =========================================================================== il recupero

@dataclass
class Candidato:
    numero: int
    origine: str                         # 'ils' (inode non allocato) o 'riassegnato' (inode ora di un altro file)
    attuale: InodeExt | None             # l'inode com'è ADESSO sul disco
    ils: dict | None = None


@dataclass
class Recuperato:
    numero: int
    origine: str
    tipo_file: str = "altro"
    modo: int | None = None
    uid: int | None = None
    gid: int | None = None
    dimensione: int | None = None
    mtime: int | None = None
    atime: int | None = None
    ctime: int | None = None
    crtime: int | None = None
    dtime: int | None = None
    nome: str | None = None
    cartella: str | None = None
    percorso: str | None = None
    fonte_nome: str | None = None
    tx_inode: int | None = None
    tx_inode_epoca: int | None = None
    tx_nome: int | None = None
    tratti: list[Tratto] = field(default_factory=list)
    n_blocchi: int = 0
    n_riusati: int | None = None
    letti: int | None = None
    sha256: str | None = None
    md5: str | None = None
    sha1: str | None = None
    tipo_contenuto: str | None = None
    tutto_zero: bool = False
    affidabilita: str = "Non recuperabile"
    note: list[str] = field(default_factory=list)


def _stringa_tratti(tratti: list[Tratto], massimo: int = 40) -> list[str]:
    voci = [f"{t.fisico}+{t.n}" + ("" if t.init else " (non inizializzato)") for t in tratti[:massimo]]
    if len(tratti) > massimo:
        voci.append(f"... altri {len(tratti) - massimo} tratti")
    return voci


class Recupero:
    """Analisi di un volume ext: inode non allocati + journal -> file recuperabili.

        r = Recupero(img, settore_inizio, byte_settore)
        r.prepara()                          # geometria, ils, scansione del journal (la parte lunga, una volta sola)
        for c in r.candidati: ...            # inode cancellati (ils) e riassegnati
        rec = r.risolvi(c, percorso_inode)   # versione dell'inode, nome, blocchi, riuso, contenuto in flusso

    `img` è un `immagine.Immagine` (o un sostituto con gli stessi metodi: testo_fsstat, testo_ils, testo_jls,
    blocco_giornale, flusso, settori, flusso_settori).
    """

    def __init__(self, img, settore: int, byte_settore: int = 512, con_riassegnati: bool = True,
                 massimo_lettura: int = 256 << 20, massimo_conservato: int = 1 << 30):
        self.img, self.settore, self.byte_settore = img, settore, byte_settore
        self.con_riassegnati = con_riassegnati
        self.massimo_lettura = massimo_lettura
        self.massimo_conservato = massimo_conservato
        self.geom: Geometria | None = None
        self.giornale: Giornale | None = None
        self.disco: Disco | None = None
        self.mappa: MappaBlocchi | None = None
        self.candidati: list[Candidato] = []
        self.avvisi: list[str] = []
        self.riepilogo: dict = {}
        self._attuali: dict[int, bytes] = {}
        self._nomi: dict[int, list[tuple[int, int, str, int]]] = defaultdict(list)
        self._proprietario: dict[int, tuple[int, int]] = {}     # blocco di cartella -> (seq, inode della cartella)
        self._genitore: dict[int, int] = {}                     # cartella -> cartella padre ('..')
        self._copie_inode: dict[int, list[tuple[Copia, InodeExt]]] = {}

    # ---- preparazione
    def prepara(self) -> None:
        geom = self.geom = analizza_fsstat(self.img.testo_fsstat(self.settore))
        self.disco = Disco(self.img, self.settore, self.byte_settore, geom.dimensione_blocco)
        self.mappa = MappaBlocchi(geom, self.disco)
        ils = analizza_ils(self.img.testo_ils(self.settore))
        self.giornale = Giornale(geom.dimensione_blocco, 0, 0, True)
        if geom.inode_giornale:
            try:
                with self.img.flusso(self.settore, geom.inode_giornale) as f:
                    self.giornale = scansiona_giornale(f, geom, self.massimo_conservato)
            except (ErroreExt, immagine.ErroreImmagine) as e:
                self.avvisi.append(f"journal non leggibile ({e}): restano solo gli inode non allocati")
            try:
                self.riepilogo["transazioni_jls"] = conta_commit_jls(self.img.testo_jls(self.settore, geom.inode_giornale))
            except immagine.ErroreImmagine:
                self.riepilogo["transazioni_jls"] = None
        else:
            self.avvisi.append("il file system non ha un journal (ext2): senza le copie dei metadati i file cancellati "
                               "non si recuperano, restano solo gli inode non allocati")
        g = self.giornale
        if g.incomplete:
            self.avvisi.append(f"{g.incomplete} transazioni del journal incomplete (sovrascritte o a cavallo dell'avvolgimento) ignorate")
        if g.troncato_memoria:
            self.avvisi.append("copie dei metadati oltre il limite di memoria non tenute: il recupero può essere incompleto")
        self._indici_giornale()
        self._leggi_attuali(set(ils))
        for n in sorted(ils):
            self.candidati.append(Candidato(n, "ils", self._inode_attuale(n), ils[n]))
        if self.con_riassegnati:
            self._candidati_riassegnati(set(ils))
        self.riepilogo.update({"inode_non_allocati": len(ils), "transazioni": len(g.transazioni),
                               "journal_pulito": g.pulito, "journal_blocchi": g.lunghezza,
                               "riassegnati": sum(1 for c in self.candidati if c.origine == "riassegnato")})

    def _blocchi_inode_di(self, numeri: Iterable[int]) -> set[int]:
        blocchi = set()
        for n in numeri:
            p = self.geom.posizione_inode(n)
            if p:
                blocchi.add(p[0])
        return blocchi

    def _leggi_attuali(self, numeri_ils: set[int]) -> None:
        """Legge dal disco, una volta sola, i blocchi della tabella che servono (inode non allocati e inode con copie nel journal)."""
        blocchi = self._blocchi_inode_di(numeri_ils)
        if self.con_riassegnati:
            blocchi |= {fs for fs, lista in self.giornale.copie.items() if any(c.tipo == "inode" for c in lista)}
        self._attuali = self.disco.sparsi(blocchi)

    def _inode_attuale(self, numero: int) -> InodeExt | None:
        p = self.geom.posizione_inode(numero)
        if not p or p[0] not in self._attuali:
            return None
        return analizza_inode(self._attuali[p[0]][p[1]:p[1] + self.geom.dimensione_inode], numero)

    def _inode_della_copia(self, fs: int, dati: bytes):
        """Gli inode (numero, grezzo) contenuti in una copia di blocco della tabella degli inode."""
        g = self.geom.gruppo_della_tabella(fs)
        primo = self.geom.primo_inode_del_blocco(fs, g)
        isz = self.geom.dimensione_inode
        for k in range(len(dati) // isz):
            yield primo + k, dati[k * isz:(k + 1) * isz]

    def copie_inode(self, numero: int) -> list[tuple[Copia, InodeExt]]:
        """Le versioni dell'inode `numero` presenti nel journal, dalla più vecchia alla più recente."""
        if numero not in self._copie_inode:
            risultato = []
            p = self.geom.posizione_inode(numero)
            if p:
                isz = self.geom.dimensione_inode
                for c in self.giornale.copie.get(p[0], ()):
                    if c.tipo == "inode" and c.dati is not None:
                        i = analizza_inode(c.dati[p[1]:p[1] + isz], numero)
                        if i is not None:
                            risultato.append((c, i))
            self._copie_inode[numero] = risultato
        return self._copie_inode[numero]

    # ---- indici dalle copie del journal (nomi, cartelle)
    def _tratti_di_cartella(self, i: InodeExt) -> list[int]:
        if i.usa_extent:
            h = i.intestazione_extent()
            if not h or h[2] != 0:
                return []
            tratti, _, _ = percorsi_estensioni(i.i_block, lambda b: None)
            return [t.fisico + k for t in tratti for k in range(t.n)]
        return [b for b in struct.unpack_from("<12I", i.i_block) if b]

    def _indici_giornale(self) -> None:
        for fs, lista in self.giornale.copie.items():
            for c in lista:
                if c.dati is None:
                    continue
                if c.tipo == "inode":
                    for n, raw in self._inode_della_copia(fs, c.dati):
                        i = analizza_inode(raw, n)
                        if i and i.tipo == S_IFDIR and i.links > 0 and not i.dtime:
                            for b in self._tratti_di_cartella(i):
                                if b not in self._proprietario or self._proprietario[b][0] <= c.seq:
                                    self._proprietario[b] = (c.seq, n)
                elif c.tipo == "cartella":
                    voci = voci_cartella(c.dati) or []
                    if len(voci) >= 2 and voci[0][1] == "." and voci[1][1] == "..":
                        self._proprietario[fs] = (1 << 62, voci[0][0])      # il '.' dice con certezza di chi è il blocco
                        self._genitore[voci[0][0]] = voci[1][0]
                    for ino, nome, ft in voci:
                        if nome not in (".", ".."):
                            self._nomi[ino].append((c.seq, fs, nome, ft))
        for lista in self._nomi.values():
            lista.sort()

    # ---- candidati riassegnati
    def _candidati_riassegnati(self, numeri_ils: set[int]) -> None:
        visti: set[int] = set()
        for fs, lista in self.giornale.copie.items():
            if not any(c.tipo == "inode" for c in lista):
                continue
            g = self.geom.gruppo_della_tabella(fs)
            primo = self.geom.primo_inode_del_blocco(fs, g)
            for k in range(self.geom.dimensione_blocco // self.geom.dimensione_inode):
                n = primo + k
                if n in numeri_ils or n in visti or n > self.geom.inode_max:
                    continue
                attuale = self._inode_attuale(n)
                if attuale is None:
                    continue
                for c, i in reversed(self.copie_inode(n)):
                    if (i.tipo == S_IFREG and i.links > 0 and not i.dtime and i.dimensione > 0 and i.ha_blocchi()
                            and (attuale.modo == 0 or attuale.generazione != i.generazione)):
                        visti.add(n)
                        self.candidati.append(Candidato(n, "riassegnato", attuale))
                        break
        self.candidati.sort(key=lambda c: (c.numero, c.origine))

    # ---- nomi e percorsi
    def percorso_inode(self, numero: int, callback: Callable[[int], str | None] | None = None, _profondita: int = 0) -> str | None:
        """Il percorso (senza barra iniziale) di un inode, dal journal o dal catalogo del caso (`callback`)."""
        if numero == 2:
            return ""
        if callback is not None:
            p = callback(numero)
            if p is not None:
                return p
        if _profondita > 32:
            return None
        voce = self._nomi.get(numero)
        if not voce:
            return None
        _seq, blocco, nome, _ft = voce[-1]
        padre = self._proprietario.get(blocco)
        if padre is None:
            return None
        sopra = self.percorso_inode(padre[1], callback, _profondita + 1)
        if sopra is None:
            return None
        return f"{sopra}/{nome}" if sopra else nome

    def _nome(self, numero: int, tipo: int, prima_seq: int | None, fine_seq: int | None = None) -> tuple[str, str | None, int] | None:
        """(nome, inode della cartella, transazione) più plausibile per l'inode, o None.

        Valgono le voci di cartella dell'"epoca" della versione scelta: non prima della sua creazione (`prima_seq`)
        e non dopo che l'inode è stato riassegnato a un altro file (`fine_seq`)."""
        voci = self._nomi.get(numero)
        if not voci:
            return None
        buone = [v for v in voci if v[3] in _FT_COERENTE.get(tipo, (0,)) and (fine_seq is None or v[0] < fine_seq)]
        recenti = [v for v in buone if prima_seq is None or v[0] >= prima_seq]
        scelta = (recenti or buone)[-1:] if buone else []
        if not scelta:
            return None
        seq, blocco, nome, _ft = scelta[0]
        padre = self._proprietario.get(blocco)
        return nome, (padre[1] if padre else None), seq

    # ---- risoluzione di un candidato
    def _scegli_versione(self, c: Candidato) -> tuple[Copia, InodeExt] | None:
        att = c.attuale
        for copia, i in reversed(self.copie_inode(c.numero)):
            if not (i.links > 0 and not i.dtime and i.tipo and i.ha_blocchi() and i.dimensione > 0):
                continue
            if c.origine == "ils":
                if att is not None and att.tipo and i.tipo != att.tipo:
                    continue
                if att is None or i.generazione == att.generazione:
                    return copia, i
            elif att is None or att.modo == 0 or i.generazione != att.generazione:
                return copia, i
        return None

    def _blocco_puntatori(self, blocco: int) -> bytes | None:
        """Un blocco di puntatori (ext2/3): copia più recente nel journal (con `jcat`), altrimenti il disco."""
        for c in reversed(self.giornale.copie.get(blocco, ())):
            try:
                dati = self.img.blocco_giornale(self.settore, c.posizione, self.geom.inode_giornale)
            except immagine.ErroreImmagine:
                continue
            if len(dati) == self.geom.dimensione_blocco:
                return dati
        try:
            dati = self.disco.blocchi(blocco)
        except immagine.ErroreImmagine:
            return None
        return dati if len(dati) == self.geom.dimensione_blocco else None

    def _nodo_extent(self, blocco: int) -> bytes | None:
        for c in reversed(self.giornale.copie.get(blocco, ())):
            if c.tipo == "extent" and c.dati is not None:
                return c.dati
        try:
            dati = self.disco.blocchi(blocco)
        except immagine.ErroreImmagine:
            return None
        return dati if _nodo_extent(dati) else None

    def risolvi(self, c: Candidato, callback_percorso: Callable[[int], str | None] | None = None,
                nome_noto: str | None = None, leggere_contenuto: bool = True) -> Recuperato:
        """Tutto ciò che si ricava per un candidato. `nome_noto` = nome già noto dal catalogo (fls), se c'è."""
        att, ils = c.attuale, c.ils
        r = Recuperato(c.numero, c.origine)
        if ils:
            r.uid, r.gid, r.dimensione = ils["uid"], ils["gid"], ils["dimensione"]
            r.mtime, r.atime, r.ctime, r.crtime = ils["mtime"], ils["atime"], ils["ctime"], ils["crtime"] or None
        if att is not None:
            r.modo, r.tipo_file = att.modo, att.nome_tipo
            r.dtime = att.dtime or None
            if not ils:
                r.uid, r.gid = att.uid, att.gid
        ver = self._scegli_versione(c)
        if ver is None:
            r.note.append("nessuna versione dell'inode con i puntatori ai blocchi nel journal: contenuto non recuperabile")
            self._assegna_nome(r, c, None, nome_noto, callback_percorso)
            return r
        copia, i = ver
        r.tx_inode = copia.seq
        tx = self.giornale.transazioni.get(copia.seq)
        r.tx_inode_epoca = tx.commit_epoca if tx else None
        r.modo, r.tipo_file = i.modo, i.nome_tipo
        r.uid, r.gid, r.dimensione = i.uid, i.gid, i.dimensione
        r.mtime, r.atime, r.ctime, r.crtime = i.mtime, i.atime, i.ctime, i.crtime
        if c.origine == "riassegnato":
            r.dtime = None
        copie = self.copie_inode(c.numero)
        prima = min((cc.seq for cc, ii in copie if ii.generazione == i.generazione), default=None)
        fine = min((cc.seq for cc, ii in copie if ii.generazione != i.generazione and cc.seq > copia.seq), default=None)
        self._assegna_nome(r, c, (i.tipo, prima, fine), nome_noto, callback_percorso)
        if i.flags & FL_CIFRATO:
            r.note.append("file cifrato (fscrypt): contenuto e nome non leggibili")
            r.affidabilita = "Non recuperabile"
            return r
        if i.tipo != S_IFREG:
            r.note.append(f"{i.nome_tipo}: il contenuto non si legge")
            r.affidabilita = "Media"
            return r
        self._tratti_e_contenuto(r, i, leggere_contenuto)
        return r

    def _assegna_nome(self, r: Recuperato, c: Candidato, versione, nome_noto: str | None,
                      callback: Callable[[int], str | None] | None) -> None:
        tipo, prima, fine = versione if versione else (None, None, None)
        if nome_noto:
            r.nome, r.fonte_nome = nome_noto.rsplit("/", 1)[-1], "elenco del file system (fls)"
            r.percorso = nome_noto
            r.cartella = nome_noto.rsplit("/", 1)[0] if "/" in nome_noto else ""
            return
        trovato = self._nome(c.numero, tipo if tipo is not None else (c.attuale.tipo if c.attuale else 0), prima, fine)
        if trovato is None:
            return
        nome, dir_ino, seq = trovato
        r.nome, r.tx_nome = nome, seq
        r.fonte_nome = f"copia di cartella nel journal (transazione {seq})"
        cartella = self.percorso_inode(dir_ino, callback) if dir_ino is not None else None
        if cartella is None:
            r.note.append("cartella di appartenenza non ricostruibile dal journal")
            r.cartella = None
            r.percorso = nome
        else:
            r.cartella = cartella
            r.percorso = f"{cartella}/{nome}" if cartella else nome
        if prima is not None and seq < prima:
            r.note.append("il nome viene da una copia di cartella anteriore alla creazione di questa versione dell'inode: incerto")

    def _tratti_e_contenuto(self, r: Recuperato, i: InodeExt, leggere: bool) -> None:
        bs = self.geom.dimensione_blocco
        meta: list[int] = []
        if i.usa_extent:
            tratti, meta, avvisi = percorsi_estensioni(i.i_block, self._nodo_extent)
        else:
            attesi = -(-i.dimensione // bs)
            tratti, meta, avvisi = percorsi_indiretti(i.i_block, bs, attesi, self.geom.ultimo_blocco, self._blocco_puntatori)
        r.note.extend(avvisi)
        r.tratti = tratti
        dati_blocchi = sum(t.n for t in tratti if t.init)
        r.n_blocchi = dati_blocchi
        incoerenze = bool(avvisi)
        atteso = i.blocchi_512 * 512 // bs
        if not i.flags & 0x40000 and atteso != sum(t.n for t in tratti) + len(meta) + (1 if i.acl_file else 0):
            r.note.append(f"i_blocks ({atteso} blocchi) non coincide con i blocchi trovati: dimensione o albero non coerenti")
            incoerenze = True
        if not tratti:
            r.note.append("nessun blocco di dati nell'inode")
            r.affidabilita = "Non recuperabile"
            return
        riusati = 0
        sconosciuto = False
        for t in tratti:
            if not t.init:
                continue
            q = self.mappa.quanti_allocati(t.fisico, t.n)
            if q is None:
                sconosciuto = True
            else:
                riusati += q
        r.n_riusati = None if sconosciuto else riusati
        if sconosciuto:
            r.note.append("bitmap dei blocchi non leggibile: riuso dei blocchi non verificabile")
            incoerenze = True
        if riusati:
            r.affidabilita = "Bassa"
            r.note.append(f"{riusati} dei {dati_blocchi} blocchi sono oggi allocati ad altri file: il contenuto originale è andato perso "
                          "(hash non calcolato: sarebbe quello di un altro contenuto)")
            return
        if not leggere:
            r.affidabilita = "Media" if incoerenze else "Alta"
            return
        if i.dimensione > self.massimo_lettura:
            r.note.append(f"file di {i.dimensione} byte oltre il limite di lettura ({self.massimo_lettura}): hash non calcolato")
            incoerenze = True
            testa = self._leggi_testa(tratti)
            r.tipo_contenuto = immagine.tipo_da_firma(testa) if testa else None
        else:
            self._leggi_contenuto(r, tratti, i.dimensione)
        if (r.tipo_contenuto and r.nome and "." in r.nome and
                (atteso_firma := _ESTENSIONE_FIRMA.get(r.nome.rsplit(".", 1)[-1].lower())) and r.tipo_contenuto != atteso_firma):
            r.note.append(f"il tipo letto dalla firma ({r.tipo_contenuto}) non coincide con l'estensione del nome")
            incoerenze = True
        r.affidabilita = "Media" if incoerenze else "Alta"
        if r.tutto_zero:
            r.affidabilita = "Bassa"
            r.note.append("il contenuto letto è fatto solo di zeri: blocchi azzerati o scartati (TRIM) dopo la cancellazione, "
                          "o file davvero vuoto: il contenuto originale non c'è più")

    def _flusso_tratto(self, t: Tratto):
        return self.disco.flusso(t.fisico, t.n)

    def _leggi_testa(self, tratti: list[Tratto], n: int = 65536) -> bytes:
        for t in tratti:
            if t.init:
                with self._flusso_tratto(Tratto(t.logico, t.fisico, min(t.n, -(-n // self.geom.dimensione_blocco)))) as f:
                    return _leggi_esatto(f, n)
        return b""

    def _leggi_contenuto(self, r: Recuperato, tratti: list[Tratto], dimensione: int) -> None:
        """SHA-256/MD5/SHA-1 e firma del contenuto, letto in flusso e mai scritto."""
        bs = self.geom.dimensione_blocco
        h = (hashlib.sha256(), hashlib.md5(), hashlib.sha1())
        testa = bytearray()
        letti = 0
        non_zero = False

        def passa(b: bytes) -> None:
            nonlocal letti, non_zero
            if len(b) > dimensione - letti:
                b = b[:dimensione - letti]
            non_zero = non_zero or b.count(0) < len(b)
            for x in h:
                x.update(b)
            if len(testa) < 65536:
                testa.extend(b[:65536 - len(testa)])
            letti += len(b)

        def zeri(n: int) -> None:
            while n > 0 and letti < dimensione:
                k = min(n, 1 << 20)
                passa(bytes(k))
                n -= k

        coperto = 0
        for t in tratti:
            if letti >= dimensione:
                break
            salto = t.logico * bs - coperto
            if salto > 0:
                zeri(salto)
                coperto += salto
            if not t.init:
                zeri(t.n * bs)
            else:
                with self._flusso_tratto(t) as f:
                    rimasti = t.n * bs
                    while rimasti > 0 and letti < dimensione:
                        b = f.read(min(rimasti, 1 << 20))
                        if not b:
                            raise ErroreExt(f"lettura interrotta nel tratto {t.fisico}+{t.n}")
                        passa(b)
                        rimasti -= len(b)
            coperto = t.logico * bs + t.n * bs
        zeri(dimensione - letti)             # coda sparsa
        r.letti = letti
        r.sha256, r.md5, r.sha1 = (x.hexdigest() for x in h)
        r.tipo_contenuto = immagine.tipo_da_firma(bytes(testa)) if non_zero or not letti else "zeri"
        r.tutto_zero = bool(letti) and not non_zero
