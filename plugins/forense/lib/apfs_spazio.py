"""apfs_spazio — lo spazio libero di un contenitore APFS: bitmap dello spaceman e coda di liberazione.

`blkls` non legge i pool APFS. The Sleuth Kit però elenca i blocchi liberi del contenitore (`pstat`: "Unallocated Container
Blocks", dal bitmap dello spaceman), e il resto si legge dai blocchi del contenitore (`img_cat`). Un file appena cancellato,
però, di solito NON è ancora nel bitmap: i suoi blocchi stanno nella **coda di liberazione** dello spaceman (`sm_fq[SFQ_MAIN]`,
APFS Reference, "Space Manager"), ancora marcati allocati finché la transazione che li ha liberati non è consolidata e riusati.
Questo modulo legge quella coda direttamente dai blocchi del contenitore (sola lettura, nessuna scrittura):

    superblocco più recente (area dei descrittori dei checkpoint)  ->  mappa dei checkpoint (oggetti effimeri)
    -> spaceman -> sm_fq[1] -> B-albero (chiave: xid, blocco; valore: numero di blocchi)

e riunisce bitmap e coda in un `SpazioLibero`: intervalli ordinati di blocchi, con origine ('bitmap' | 'coda') e, per la coda,
l'xid della transazione che li ha liberati. Il `SpazioLibero` sa dire a che blocco del contenitore corrisponde un offset
del flusso dello spazio libero (serve all'attribuzione dei riscontri del carving) e quali settori leggere.

Tutte funzioni pure rispetto a un lettore `leggi(offset_byte, lunghezza) -> bytes` (offset dall'inizio del contenitore).
Limiti dichiarati: area dei descrittori non contigua (bit alto di `nx_xp_desc_blocks`), nodi del B-albero a chiavi e valori
di lunghezza variabile e checkpoint illeggibili danno un avviso e si usa il solo bitmap. I checksum Fletcher non sono verificati.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable

Lettore = Callable[[int, int], bytes]

_TIPO_SUPERBLOCCO = 1
_TIPO_MAPPA_CHECKPOINT = 12
_NODO_RADICE, _NODO_FOGLIA, _NODO_CHIAVI_FISSE = 0x1, 0x2, 0x4
_OFFSET_INVALIDO = 0xFFFF
_MAX_NODI = 100000               # tetto di sicurezza contro alberi corrotti o ciclici


class ErroreSpazio(Exception):
    """Strutture APFS non leggibili (il chiamante si limita al bitmap e lo dichiara)."""


@dataclass(frozen=True)
class Intervallo:
    inizio: int                  # primo blocco del contenitore
    n_blocchi: int
    origine: str                 # 'bitmap' | 'coda'
    xid: int | None = None       # per la coda: transazione che ha liberato i blocchi

    @property
    def fine(self) -> int:       # primo blocco dopo l'intervallo
        return self.inizio + self.n_blocchi


def _blocco(leggi: Lettore, n: int, dim: int) -> bytes:
    b = leggi(n * dim, dim)
    if len(b) != dim:
        raise ErroreSpazio(f"blocco {n} non leggibile ({len(b)} byte su {dim})")
    return b


def superblocco_e_mappa(leggi: Lettore) -> tuple[int, bytes, dict[int, int]]:
    """(dimensione del blocco, superblocco più recente, mappa oid effimero -> blocco) dall'area dei checkpoint."""
    b0 = leggi(0, 4096)
    if len(b0) < 160 or b0[32:36] != b"NXSB":
        raise ErroreSpazio("nessun superblocco NXSB all'inizio del contenitore")
    dim = struct.unpack_from("<I", b0, 36)[0]
    if dim < 4096 or dim > 65536 or dim & (dim - 1):
        raise ErroreSpazio(f"dimensione del blocco incoerente: {dim}")
    n_desc, base = struct.unpack_from("<I", b0, 104)[0], struct.unpack_from("<q", b0, 112)[0]
    if n_desc & 0x80000000:
        raise ErroreSpazio("area dei descrittori dei checkpoint non contigua (non gestita)")
    if n_desc == 0 or base <= 0:
        raise ErroreSpazio("area dei descrittori dei checkpoint assente")
    migliore = None
    for i in range(n_desc):
        b = _blocco(leggi, base + i, dim)
        _, xid, tipo = struct.unpack_from("<QQI", b, 8)
        if tipo & 0xFFFF == _TIPO_SUPERBLOCCO and b[32:36] == b"NXSB" and (migliore is None or xid > migliore[0]):
            migliore = (xid, b)
    if migliore is None:
        raise ErroreSpazio("nessun superblocco valido nell'area dei checkpoint")
    sb = migliore[1]
    indice, lunghezza = struct.unpack_from("<II", sb, 136)
    mappa: dict[int, int] = {}
    for i in range(indice, indice + lunghezza):
        b = _blocco(leggi, base + i % n_desc, dim)
        if struct.unpack_from("<I", b, 24)[0] & 0xFFFF != _TIPO_MAPPA_CHECKPOINT:
            continue
        for k in range(min(struct.unpack_from("<I", b, 36)[0], (dim - 40) // 40)):
            _, _, _, _, _, oid, paddr = struct.unpack_from("<IIIIQQQ", b, 40 + k * 40)
            mappa[oid] = paddr
    return dim, sb, mappa


def _voci_nodo(nodo: bytes, dim: int) -> tuple[int, list[tuple[bytes, bytes | None]]]:
    """(livello, [(chiave, valore)]) di un nodo del B-albero a chiavi di 16 byte e valori di 8. Valore None = voce 'ghost'."""
    flags, livello, n = struct.unpack_from("<HHI", nodo, 32)
    if not flags & _NODO_CHIAVI_FISSE:
        raise ErroreSpazio("nodo con chiavi di lunghezza variabile (non gestito)")
    tab_off, tab_len = struct.unpack_from("<HH", nodo, 40)
    chiavi = 56 + tab_off + tab_len
    fine = dim - (40 if flags & _NODO_RADICE else 0)          # i nodi radice finiscono con btree_info_t (40 byte)
    voci = []
    for i in range(min(n, dim // 4)):
        ko, vo = struct.unpack_from("<HH", nodo, 56 + tab_off + i * 4)
        k = nodo[chiavi + ko: chiavi + ko + 16]
        v = None if vo == _OFFSET_INVALIDO else nodo[fine - vo: fine - vo + 8]
        if len(k) != 16 or (v is not None and len(v) != 8):
            raise ErroreSpazio("voce del nodo fuori dal blocco")
        voci.append((k, v))
    return livello, voci


def coda_di_liberazione(leggi: Lettore) -> list[tuple[int, int, int]]:
    """Le estensioni nella coda di liberazione principale dello spaceman: [(blocco, n_blocchi, xid)], ordinate per blocco.

    Solleva ErroreSpazio se le strutture non sono leggibili."""
    dim, sb, mappa = superblocco_e_mappa(leggi)
    oid_spaceman = struct.unpack_from("<Q", sb, 152)[0]
    if oid_spaceman not in mappa:
        raise ErroreSpazio("spaceman non presente nella mappa dei checkpoint")
    sp = _blocco(leggi, mappa[oid_spaceman], dim)
    n_voci, oid_albero = struct.unpack_from("<QQ", sp, 240)       # sm_fq[SFQ_MAIN]
    if n_voci == 0 or oid_albero == 0:
        return []
    if oid_albero not in mappa:
        raise ErroreSpazio("albero della coda di liberazione non presente nella mappa dei checkpoint")
    risultato: list[tuple[int, int, int]] = []
    pila = [oid_albero]
    visti = 0
    while pila:
        oid = pila.pop()
        visti += 1
        if visti > _MAX_NODI:
            raise ErroreSpazio("albero della coda di liberazione troppo grande o ciclico")
        if oid not in mappa:
            raise ErroreSpazio(f"nodo {oid} della coda di liberazione non presente nella mappa dei checkpoint")
        livello, voci = _voci_nodo(_blocco(leggi, mappa[oid], dim), dim)
        for k, v in voci:
            if livello > 0:
                pila.append(struct.unpack("<Q", v)[0])
            else:
                xid, paddr = struct.unpack("<QQ", k)
                risultato.append((paddr, 1 if v is None else struct.unpack("<Q", v)[0], xid))
    return sorted(risultato)


def unisci(bitmap: list[tuple[int, int]], coda: list[tuple[int, int, int]] | None = None,
           n_blocchi: int | None = None) -> list[Intervallo]:
    """Riunisce i blocchi liberi del bitmap (`[(inizio, fine_inclusa)]`, come da `pstat`) e della coda di liberazione.

    Dove i due si sovrappongono vale il bitmap (già libero). Gli intervalli adiacenti della stessa origine (e xid) si fondono;
    i blocchi oltre `n_blocchi` del contenitore, se noto, sono scartati."""
    segmenti = [Intervallo(a, b - a + 1, "bitmap") for a, b in bitmap if b >= a]
    nel_bitmap = sorted((s.inizio, s.fine) for s in segmenti)
    for inizio, n, xid in coda or []:
        if n <= 0:
            continue
        corrente = inizio
        fine = inizio + n
        for a, b in nel_bitmap:                                    # toglie dalla coda ciò che il bitmap già dichiara libero
            if b <= corrente or a >= fine:
                continue
            if a > corrente:
                segmenti.append(Intervallo(corrente, a - corrente, "coda", xid))
            corrente = max(corrente, b)
        if corrente < fine:
            segmenti.append(Intervallo(corrente, fine - corrente, "coda", xid))
    segmenti.sort(key=lambda s: (s.inizio, s.origine))
    unito: list[Intervallo] = []
    for s in segmenti:
        if n_blocchi is not None:
            if s.inizio >= n_blocchi:
                continue
            if s.fine > n_blocchi:
                s = Intervallo(s.inizio, n_blocchi - s.inizio, s.origine, s.xid)
        u = unito[-1] if unito else None
        if u and u.fine == s.inizio and (u.origine, u.xid) == (s.origine, s.xid):
            unito[-1] = Intervallo(u.inizio, u.n_blocchi + s.n_blocchi, u.origine, u.xid)
        else:
            unito.append(s)
    return unito


class SpazioLibero:
    """Gli intervalli di blocchi liberi di un contenitore, concatenati nell'ordine in cui il carving li legge."""

    def __init__(self, intervalli: list[Intervallo], dimensione_blocco: int):
        self.intervalli = list(intervalli)
        self.dimensione_blocco = dimensione_blocco
        self._inizi = []                      # offset nel flusso dove comincia ogni intervallo
        t = 0
        for i in self.intervalli:
            self._inizi.append(t)
            t += i.n_blocchi * dimensione_blocco
        self.byte_totali = t

    def posizione(self, offset: int) -> tuple[int, Intervallo] | None:
        """(blocco del contenitore, intervallo) del byte `offset` del flusso; None se fuori dal flusso."""
        if offset < 0 or offset >= self.byte_totali:
            return None
        from bisect import bisect_right
        k = bisect_right(self._inizi, offset) - 1
        i = self.intervalli[k]
        return i.inizio + (offset - self._inizi[k]) // self.dimensione_blocco, i

    def tratti_byte(self, byte_settore: int = 512) -> list[tuple[int, int]]:
        """Per ogni intervallo (primo settore, ultimo settore) relativi all'inizio del contenitore, da dare a `img_cat`."""
        per_blocco = self.dimensione_blocco // byte_settore
        return [(i.inizio * per_blocco, i.fine * per_blocco - 1) for i in self.intervalli]
