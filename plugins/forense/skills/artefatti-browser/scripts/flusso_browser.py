# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Artefatti dei browser Chromium letti IN FLUSSO dall'immagine (mai scritti su disco).

    uv run flusso_browser.py --caso CASO [--partizione P3] [--ambito T] [--minuti N] [--riprendi] [--conta]

Legge, direttamente dall'immagine con icat in memoria (come media.py), i formati dei browser che
NON si possono copiare su disco perché contengono contenuti di pagine (regola sui file sospetti,
CONTRATTO-PARSER.md § 3 e § 11). Nel database finiscono metadati, URL, intestazioni HTTP, dimensioni
e hash: MAI il corpo delle risposte, che viene letto solo per calcolarne l'hash e poi scartato.

Formati e tipi prodotti (nomi dello strumento di riferimento dove esistono, con prefisso Chrome/Edge):
  - Cache (Simple Cache: file <hash>, un file per voce; dir Cache, Code Cache, GPUCache, Service
    Worker/CacheStorage): "Chrome/Edge Cache Records" — URL, intestazioni HTTP, tipo, dimensione, hash del corpo.
  - Local Storage e Session Storage (LevelDB): "Chrome/Edge Local Storage" e il tipo nostro
    "Chrome/Edge Session Storage" — origine, chiave, valore, numero di sequenza.
  - IndexedDB (LevelDB + valori V8): tipo nostro "Chrome/Edge IndexedDB" — origine, database, chiavi e stringhe.
  - Sync Data (LevelDB + protobuf): "Chrome Sync Data" — dispositivi sincronizzati (device_info) e
    schede/navigazioni da altri dispositivi (sessions).
  - Sessioni (SNSS: Session_*, Tabs_*): tipo nostro "Chrome/Edge Sessioni" — schede e URL ripristinabili.

Snappy, LevelDB (.log e .ldb/.sst) e protobuf sono implementati in puro Python (nessuna dipendenza).
Date WebKit/UTC. Limiti: i valori V8 di IndexedDB sono riportati come stringhe (nessuna deserializzazione
completa); SNSS è decodificato per le navigazioni delle schede (UpdateTabNavigation); il corpo delle
risposte non viene decodificato né salvato (solo hash). Brotli/zstd non decompressi (hash del corpo grezzo).
Non gira sulle copie shadow (come tutti i parser in flusso).
"""
import argparse
import hashlib
import json
import re
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                 # noqa: E402
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import flusso as fc           # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# ============================================================ snappy / LevelDB / protobuf (puro Python, da lib web)


def snappy_decompress(data: bytes) -> bytes:
    pos = 0
    n = 0
    shift = 0
    while True:
        b = data[pos]; pos += 1
        n |= (b & 0x7f) << shift; shift += 7
        if not b & 0x80:
            break
    out = bytearray()
    L = len(data)
    while pos < L:
        tag = data[pos]; pos += 1
        t = tag & 3
        if t == 0:
            ln = tag >> 2
            if ln >= 60:
                nb = ln - 59
                ln = int.from_bytes(data[pos:pos + nb], "little"); pos += nb
            ln += 1
            out += data[pos:pos + ln]; pos += ln
        else:
            if t == 1:
                ln = ((tag >> 2) & 7) + 4
                off = ((tag >> 5) << 8) | data[pos]; pos += 1
            elif t == 2:
                ln = (tag >> 2) + 1
                off = data[pos] | (data[pos + 1] << 8); pos += 2
            else:
                ln = (tag >> 2) + 1
                off = int.from_bytes(data[pos:pos + 4], "little"); pos += 4
            if off == 0:
                raise ValueError("snappy offset 0")
            st = len(out) - off
            for i in range(ln):
                out.append(out[st + i])
    return bytes(out)


def varint(b: bytes, p: int):
    r = 0
    s = 0
    while True:
        c = b[p]; p += 1
        r |= (c & 0x7f) << s; s += 7
        if not c & 0x80:
            return r, p


def leveldb_log(data: bytes):
    """(seq, stato 1=vivo/0=cancellato, chiave, valore) da un file .log di LevelDB."""
    recs = []
    buf = b""
    pos = 0
    out = []
    while pos + 7 <= len(data):
        boff = pos % 32768
        if 32768 - boff < 7:
            pos += 32768 - boff
            continue
        crc, ln, typ = struct.unpack_from("<IHB", data, pos)
        if typ == 0 and ln == 0:
            pos += 32768 - boff
            continue
        chunk = data[pos + 7:pos + 7 + ln]
        pos += 7 + ln
        if typ == 1:
            recs.append(chunk)
        elif typ == 2:
            buf = chunk
        elif typ == 3:
            buf += chunk
        elif typ == 4:
            buf += chunk
            recs.append(buf)
            buf = b""
    for r in recs:
        try:
            seq, cnt = struct.unpack_from("<QI", r, 0)
            p = 12
            for i in range(cnt):
                st = r[p]; p += 1
                kl, p = varint(r, p); k = r[p:p + kl]; p += kl
                v = b""
                if st == 1:
                    vl, p = varint(r, p); v = r[p:p + vl]; p += vl
                out.append((seq + i, st, k, v))
        except Exception:
            continue
    return out


def _block(data: bytes, off: int, size: int) -> bytes:
    raw = data[off:off + size]
    if data[off + size] == 1:
        raw = snappy_decompress(raw)
    return raw


def _block_entries(raw: bytes):
    if len(raw) < 4:
        return
    nrest = struct.unpack_from("<I", raw, len(raw) - 4)[0]
    end = len(raw) - 4 - 4 * nrest
    p = 0
    key = b""
    while p < end:
        sh, p = varint(raw, p); ns, p = varint(raw, p); vl, p = varint(raw, p)
        key = key[:sh] + raw[p:p + ns]; p += ns
        val = raw[p:p + vl]; p += vl
        yield key, val


def leveldb_ldb(data: bytes):
    """(seq, stato, chiave_utente, valore) da un file .ldb/.sst di LevelDB."""
    out = []
    if len(data) < 48 or data[-8:] != bytes.fromhex("57fb808b247547db"):
        return out
    foot = data[-48:]
    p = 0
    _mo, p = varint(foot, p); _ms, p = varint(foot, p); io_, p = varint(foot, p); is_, p = varint(foot, p)
    try:
        idx = _block(data, io_, is_)
    except Exception:
        return out
    for k, v in _block_entries(idx):
        bo, q = varint(v, 0); bs, q = varint(v, q)
        try:
            blk = _block(data, bo, bs)
        except Exception:
            continue
        for ik, val in _block_entries(blk):
            if len(ik) < 8:
                continue
            tr = struct.unpack("<Q", ik[-8:])[0]
            out.append((tr >> 8, tr & 0xff, ik[:-8], val))
    return out


# ============================================================ intestazioni HTTP (dalla pickle HttpResponseInfo)

def http_headers(s0: bytes):
    m = re.search(rb"HTTP/\d\.\d \d{3}[^\x00]*", s0 or b"")
    if not m:
        return "", {}
    st = m.group().decode("latin1")
    rest = s0[m.end():].lstrip(b"\x00")
    hd = {}
    for part in rest.split(b"\x00"):
        if not part:
            break
        if b":" in part:
            k, v = part.split(b":", 1)
            hd.setdefault(k.decode("latin1").strip().lower(), v.decode("latin1").strip())
        else:
            break
    return st, hd


# ============================================================ SNSS (Session_* / Tabs_*)

_SNSS_MAGIC = b"SNSS"
_CMD_UPDATE_TAB_NAV = 6          # kCommandUpdateTabNavigation (storico)


def _pickle_str(b: bytes, p: int):
    """Stringa in una Pickle di Chromium: int32 len + byte, allineata a 4."""
    if p + 4 > len(b):
        return None, p
    ln = struct.unpack_from("<i", b, p)[0]; p += 4
    if ln < 0 or p + ln > len(b):
        return None, p
    s = b[p:p + ln]
    p += (ln + 3) & ~3
    return s, p


def analizza_snss(d: bytes):
    """Genera (tab_id, index, url, title) dalle navigazioni di schede di un file SNSS."""
    if d[:4] != _SNSS_MAGIC:
        return
    p = 8                                       # magic(4) + version(4)
    while p + 2 <= len(d):
        size = struct.unpack_from("<H", d, p)[0]; p += 2
        if size == 0 or p + size > len(d):
            break
        cmd = d[p]
        payload = d[p + 1:p + size]
        p += size
        if cmd == _CMD_UPDATE_TAB_NAV:
            try:
                q = 0
                _plen = struct.unpack_from("<i", payload, q)[0]; q += 4
                tab_id = struct.unpack_from("<i", payload, q)[0]; q += 4
                index = struct.unpack_from("<i", payload, q)[0]; q += 4
                url, q = _pickle_str(payload, q)
                title, q = _pickle_str(payload, q)
                if url:
                    yield (tab_id, index, url.decode("utf-8", "replace"),
                           title.decode("utf-16-le", "replace").rstrip("\x00") if title else None)
            except Exception:
                continue


# ============================================================ cache blockfile di Chromium (data_*, f_*, index)

BLOCCO_CACHE = {1: 36, 2: 256, 3: 1024, 4: 4096}


class BlockCache:
    """Cache blockfile di Chromium (formato con index, data_0..3 e f_*), letta in flusso.

    `files` è {nome: riga_sorgente} di una cartella di cache; `leggi(riga)` restituisce i byte del file
    (letti dall'immagine con icat). data_1 contiene le voci (EntryStore da 256 byte); i flussi (intestazioni
    HTTP e corpo) stanno in data_2/data_3 o in file f_*. Il corpo serve solo a calcolare l'hash: non si tiene.
    """

    def __init__(self, files: dict, leggi):
        self.files = files
        self.leggi = leggi
        self.data = {}
        for i in (1, 2, 3):
            r = files.get(f"data_{i}")
            self.data[i] = self.leggi(r) if r else b""

    def read_addr(self, addr: int, size: int):
        if not addr & 0x80000000:
            return None
        ftype = (addr >> 28) & 7
        if ftype == 0:                                       # file esterno f_xxxxxx
            r = self.files.get("f_%06x" % (addr & 0x0FFFFFFF))
            if not r:
                return None
            d = self.leggi(r)
            return d[:size] if size else d
        fsel, start, bs = (addr >> 16) & 0xff, addr & 0xffff, BLOCCO_CACHE.get(ftype)
        d = self.data.get(fsel)
        if d is None or bs is None:
            return None
        off = 8192 + start * bs
        return d[off:off + size]

    def entries(self):
        d = self.data.get(1, b"")
        nb = (len(d) - 8192) // 256 if len(d) > 8192 else 0
        i = 0
        while i < nb:
            off = 8192 + i * 256
            blk = d[off:off + 256]
            if len(blk) < 76:
                break
            h, nxt, rank, reuse, refetch, state, ctime, klen, longkey = struct.unpack_from("<IIIiiiQiI", blk, 0)
            sizes = struct.unpack_from("<4i", blk, 40)
            addrs = struct.unpack_from("<4I", blk, 56)
            if not (0 < klen < 20000) or not (0 <= state <= 3) or any(s < 0 or s > 2**31 - 2 for s in sizes):
                i += 1
                continue
            if longkey:
                key = self.read_addr(longkey, klen) or b""
                nblk = 1
            else:
                nblk = (klen + 1 + 96 + 255) // 256
                key = d[off + 96:off + 96 + klen]
            if not key or not re.match(rb"^[\x20-\x7e]+$", key[:40]):
                i += 1
                continue
            yield {"block": i, "key": key.decode("utf-8", "replace"), "state": state, "ctime": ctime,
                   "sizes": sizes, "addrs": addrs}
            i += max(1, min(nblk, 4))

    def stream(self, ent: dict, n: int) -> bytes:
        if not ent["sizes"][n]:
            return b""
        return self.read_addr(ent["addrs"][n], ent["sizes"][n]) or b""


# ============================================================ selezione dei file e lettura in flusso

BASE_C = "Users/%/AppData/Local/Google/Chrome/User Data/%"
BASE_E = "Users/%/AppData/Local/Microsoft/Edge/User Data/%"


def _righe(caso, part, like_patterns, nome_glob=None):
    cond = " OR ".join("percorso LIKE ? ESCAPE '\\'" for _ in like_patterns)
    sql = ("SELECT sorgente_id, percorso, nome, voce_mft, dimensione FROM sorgente "
           f"WHERE padre_id = ? AND tipo='file' AND dimensione > 0 AND copia_shadow IS NULL AND cancellato <= 1 AND ({cond})")
    args = [part["sorgente_id"]] + [p.replace("_", "\\_") for p in like_patterns]
    import fnmatch
    righe = []
    for r in caso.db.execute(sql, args):
        if nome_glob and not any(fnmatch.fnmatch(r["nome"] or "", m) for m in nome_glob):
            continue
        righe.append(dict(r))
    return righe


def candidati(caso, part):
    """Restituisce (cache_dirs, leveldb, snss).

    cache_dirs: {cartella: {nome_file: riga}} per ogni cartella di cache blockfile (quelle con data_1).
    leveldb, snss: liste di righe sorgente.
    """
    file_cache = _righe(caso, part, [BASE_C, BASE_E], nome_glob=["data_[0-9]", "index", "f_*"])
    cache_dirs: dict[str, dict] = {}
    for r in file_cache:
        cache_dirs.setdefault(r["percorso"].rsplit("/", 1)[0], {})[r["nome"]] = r
    cache_dirs = {d: f for d, f in cache_dirs.items() if "data_1" in f}

    leveldb = _righe(caso, part, [BASE_C + "Local Storage/leveldb/%", BASE_E + "Local Storage/leveldb/%",
                                  BASE_C + "Session Storage/%", BASE_E + "Session Storage/%",
                                  BASE_C + "Sync Data/%", BASE_E + "Sync Data/%",
                                  BASE_C + "IndexedDB/%", BASE_E + "IndexedDB/%"],
                     nome_glob=["*.log", "*.ldb"])
    snss = [r for r in _righe(caso, part, [BASE_C, BASE_E], nome_glob=["Session_*", "Tabs_*"])
            if "/Sessions/" in r["percorso"]]
    return cache_dirs, leveldb, snss


def browser(perc: str) -> str:
    return "Edge" if "/microsoft/edge/" in perc.lower() else "Chrome"


# ============================================================ campi

def campi_cache():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("File Type", "testo", descrizione="content-type"),
            Campo("Content Size (Bytes)", "intero", ruolo="dimensione"),
            Campo("Created" + UTC, "data", ruolo="data_creazione", descrizione="data di inserimento in cache (EntryStore)"),
            Campo("Last Modified" + UTC, "data", ruolo="data_modifica", descrizione="intestazione Last-Modified"),
            Campo("State", "testo"),
            Campo("Server", "testo", descrizione="campo nostro"),
            Campo("Content Encoding", "testo", descrizione="campo nostro"),
            Campo("HTTP Status", "testo", descrizione="campo nostro"),
            Campo("MD5 Hash", "testo", ruolo="hash"),
            Campo("SHA1 Hash", "testo", ruolo="hash"),
            Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro"),
            Campo("File Name", "testo", ruolo="nome_file", in_impronta=False)]


def campi_storage(sessione=False):
    return [Campo("Key", "testo"),
            Campo("Domain", "testo", ruolo="host"),
            Campo("Value", "testo", ruolo="testo"),
            Campo("Sequence Number", "intero", in_impronta=False),
            Campo("State", "testo", descrizione="vivo/cancellato (campo nostro)")]


def campi_sync():
    return [Campo("Name", "testo"),
            Campo("Type", "testo"),
            Campo("Parsed Content", "testo", ruolo="testo"),
            Campo("URL", "testo", ruolo="url", descrizione="campo nostro"),
            Campo("Last Updated" + UTC, "data", ruolo="data_evento", descrizione="campo nostro")]


def campi_sessioni():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Title", "testo", ruolo="titolo"),
            Campo("Tab ID", "intero", in_impronta=False),
            Campo("Navigation Index", "intero", in_impronta=False),
            Campo("Tipo", "testo", descrizione="Current/Last Tabs o Session (campo nostro)"),
            Campo("File Name", "testo", ruolo="nome_file", in_impronta=False)]


# ============================================================ analisi di un file (nel thread) e scrittura (nel principale)

def lavora(r, lettore) -> tuple[str, object, object]:
    """Legge un file LevelDB o SNSS in flusso e restituisce (categoria, dati, impronte). Non scrive nel database."""
    cat = r["_cat"]
    dati = lettore.leggi(min(r["dimensione"], 256 << 20))
    imp = lettore.termina()
    if cat == "leveldb":
        recs = leveldb_log(dati) if r["nome"].endswith(".log") else leveldb_ldb(dati)
        return cat, recs, imp
    return cat, list(analizza_snss(dati)), imp


def _dominio_local_storage(k: bytes) -> tuple[str | None, str | None]:
    """Chiave LevelDB di Local Storage: 'META:<origin>' o '_<origin>\\x00[<0x01>]<key>'. (None, None) se altro."""
    try:
        if k.startswith(b"META:"):
            return k[5:].decode("utf-8", "replace"), None
        if k[:1] == b"_" and b"\x00" in k[1:]:
            origin, key = k[1:].split(b"\x00", 1)
            if key[:1] == b"\x01":                       # alcuni schemi antepongono 0x01 alla chiave
                key = key[1:]
            return origin.decode("utf-8", "replace"), key.decode("utf-8", "replace")
    except Exception:
        pass
    return None, None


def _valore_storage(v: bytes) -> str:
    """Valore di Local Storage: prefisso 0x00 = UTF-16LE, 0x01 = Latin-1, altrimenti UTF-8."""
    if not v:
        return ""
    if v[0] == 0:
        return v[1:].decode("utf-16-le", "replace")
    if v[0] == 1:
        return v[1:].decode("latin-1", "replace")
    return v.decode("utf-8", "replace")


def scrivi(es, caso, tipi, r, risultato):
    """Scrive gli hit di un file LevelDB (tranne Sync Data, accumulato a parte) o SNSS."""
    perc = r["percorso"]
    b = browser(perc)
    if r["_cat"] == "leveldb":
        if "/Session Storage/" in perc:
            _scrivi_storage(es, caso, tipi, r, risultato, b, "Session Storage", "Nostri")
        elif "/IndexedDB/" in perc:
            _scrivi_indexeddb(es, caso, tipi, r, risultato, b)
        else:
            _scrivi_storage(es, caso, tipi, r, risultato, b, "Local Storage", "Web Related")
    else:
        tipo_sess = "Tabs" if r["nome"].startswith("Tabs_") else "Session"
        t = _tipo(caso, tipi, f"{b} Sessioni", "Nostri", campi_sessioni())
        for tab_id, index, url, title in (risultato or []):
            es.hit(t, {"URL": url, "Title": title, "Tab ID": tab_id, "Navigation Index": index,
                       "Tipo": tipo_sess, "File Name": r["nome"]}, r["sorgente_id"], posizione="file")


_STATO_CACHE = {0: "Normal", 1: "Evicted", 2: "Doomed", 3: "Doomed"}


def scrivi_cache_record(es, caso, tipi, b, ent, st, hd, corpo, sid, dirpath):
    t = _tipo(caso, tipi, f"{b} Cache Records", "Web Related", campi_cache())
    es.hit(t, {"URL": ent["key"], "File Type": hd.get("content-type"),
               "Content Size (Bytes)": len(corpo) or None,
               "Created" + UTC: tempo.da_webkit(ent["ctime"]),
               "Last Modified" + UTC: tempo.da_iso(_data_http(hd.get("last-modified"))),
               "State": _STATO_CACHE.get(ent["state"], "Normal"), "Server": hd.get("server"),
               "Content Encoding": hd.get("content-encoding"), "HTTP Status": st or None,
               "MD5 Hash": hashlib.md5(corpo).hexdigest() if corpo else None,
               "SHA1 Hash": hashlib.sha1(corpo).hexdigest() if corpo else None,
               "SHA-256 Hash": hashlib.sha256(corpo).hexdigest() if corpo else None,
               "File Name": f"{dirpath.rsplit('/', 1)[-1]} (blocco {ent['block']})"},
           sid, posizione="tabella_riga", valore_posizione=f"data_1 blocco {ent['block']}")


def _scrivi_storage(es, caso, tipi, r, recs, b, nome, gruppo):
    t = _tipo(caso, tipi, f"{b} {nome}", gruppo, campi_storage())
    for seq, st, k, v in (recs or []):
        dom, key = _dominio_local_storage(k)
        if dom is None or key is None:                   # salta VERSION e le righe META: (solo l'origine)
            continue
        es.hit(t, {"Key": key, "Domain": dom, "Value": _valore_storage(v) or None, "Sequence Number": seq,
                   "State": "vivo" if st == 1 else "cancellato"}, r["sorgente_id"], posizione="file")


def _scrivi_indexeddb(es, caso, tipi, r, recs, b):
    t = _tipo(caso, tipi, f"{b} IndexedDB", "Nostri",
              [Campo("Stringhe", "testo", ruolo="testo"), Campo("State", "testo", in_impronta=False),
               Campo("Sequence Number", "intero", in_impronta=False)])
    rx = re.compile(rb"(?:[\x20-\x7e]{6,})")
    for seq, st, k, v in (recs or []):
        ss = [m.group().decode("latin1") for m in rx.finditer(k + b"\x01" + v)]
        linea = " | ".join(ss)[:2000]
        if linea:
            es.hit(t, {"Stringhe": linea, "State": "vivo" if st == 1 else "cancellato", "Sequence Number": seq},
                   r["sorgente_id"], posizione="file")


_RX_URL = re.compile(rb"https?://[\x21-\x7e]{3,2000}")
_RX_TOKEN = re.compile(rb"[\x20-\x7e]{4,}")


def emetti_sync(es, caso, tipi, accumulato: dict):
    """Sync Data (LevelDB + protobuf), aggregato su TUTTI i file .log/.ldb del profilo (accumulato[(browser, sid)]).

    I numeri di campo dei protobuf di sync variano tra versioni: non li interpretiamo. Si tengono i record dei
    DATI (chiave con '-dt-', non '-md-'/'-GlobalMetadata'), deduplicati per chiave sulla versione più recente; i
    record la cui ultima versione è cancellata non vengono emessi. Da ogni record si estraggono gli URL (schede
    sincronizzate) e le stringhe leggibili: un hit per URL, o un hit per il record se non ha URL (device_info,
    preferences, web_apps). Differenza dallo strumento di riferimento in references/browser.md (lo strumento di riferimento usa una granularità più fine)."""
    for b, (sid, recs) in accumulato.items():
        t = _tipo(caso, tipi, f"{b} Sync Data", "Web Related", campi_sync())
        ultimo: dict[bytes, tuple] = {}
        for seq, st, k, v in recs:
            if b"-dt-" not in k:
                continue
            if k not in ultimo or seq >= ultimo[k][0]:
                ultimo[k] = (seq, st, v)
        for k, (seq, st, v) in ultimo.items():
            if st != 1:
                continue
            ks = k.decode("latin1", "replace")
            tipo = ks.split("-dt-", 1)[0]
            urls = sorted({m.group().decode("latin-1") for m in _RX_URL.finditer(v)})
            stringhe = [m.group().decode("latin-1") for m in _RX_TOKEN.finditer(v) if not m.group().startswith(b"http")]
            contenuto = " | ".join(stringhe)[:2000] or None
            if urls:
                for u in urls:
                    es.hit(t, {"Name": ks[:300], "Type": tipo, "URL": u, "Parsed Content": contenuto}, sid, posizione="file")
            else:
                es.hit(t, {"Name": ks[:300], "Type": tipo, "Parsed Content": contenuto}, sid, posizione="file")


def _data_http(s):
    if not s:
        return None
    import email.utils
    try:
        dt = email.utils.parsedate_to_datetime(s)
        return dt.isoformat()
    except Exception:
        return None


def _tipo(caso, tipi, nome, gruppo, campi):
    if nome not in tipi:
        tipi[nome] = caso.definisci_tipo(nome, gruppo, campi, parser="flusso-browser")
    return tipi[nome]


# ============================================================ main (in flusso, con ripresa)

def main(argv=None) -> int:
    voce = parser_comune.voce_dello_script(__file__)
    ap = argparse.ArgumentParser(description=voce.get("descrizione") or voce["nome"])
    # stessi argomenti dei parser in flusso (così l'orchestratore può passare --tutto-il-volume ecc. senza errori);
    # le opzioni d'ambito generiche NON si applicano qui: la selezione dei file è specifica dei browser (e la cache
    # è sempre inclusa, salvo --senza-cache). --conta, --partizione, --minuti, --riprendi, --processi sono onorate.
    fc.argomenti_comuni(ap)
    ap.add_argument("--senza-cache", action="store_true", help="salta la cache (solo LevelDB e SNSS)")
    args = ap.parse_args(argv)
    try:
        caso = casodb.apri(args.caso)
        part = caso.partizione(args.partizione)
        if not part["enumerata"]:
            raise casodb.ErroreCaso(f"la partizione {part['sigla']} non e' stata enumerata")
        percorso_immagine = caso.percorso_immagine()
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        return 2
    sigla, settore = part["sigla"], part["settore_inizio"]
    cache_dirs, leveldb, snss = candidati(caso, part)
    per_file = [dict(r, _cat="leveldb") for r in leveldb] + [dict(r, _cat="snss") for r in snss]
    n_f = sum(len(f) for f in cache_dirs.values())
    if args.conta:
        print(json.dumps({"partizione": sigla, "cartelle_cache": len(cache_dirs), "file_cache": n_f,
                          "leveldb": len(leveldb), "snss": len(snss)}))
        caso.chiudi()
        return 0

    ambito = args.ambito or sigla
    fatti_path = caso.cartella_log / f"{voce['nome']}-{ambito}.fatti"
    gia: set[int] = set()
    if args.riprendi and fatti_path.exists():
        gia = {int(x) for x in fatti_path.read_text().split() if x.isdigit()}
    elif fatti_path.exists():
        fatti_path.unlink()
    file_da_fare = [r for r in per_file if r["sorgente_id"] not in gia]
    cache_da_fare = [(d, f) for d, f in cache_dirs.items() if f["data_1"]["sorgente_id"] not in gia]

    def leggi_file(row) -> bytes:
        with fc.Lettore(percorso_immagine, settore, row["voce_mft"]) as f:
            dati = f.leggi(min(row["dimensione"] or (256 << 20), 256 << 20))
            f.termina()
            return dati

    es = caso.inizia_esecuzione(fase="parser", parser=voce["nome"], versione=VERSIONE, ambito=ambito,
                                comando=[Path(__file__).name] + list(sys.argv[1:] if argv is None else argv),
                                sostituisci=not args.riprendi)
    codice = 0
    tipi: dict = {}
    rimasti = 0
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None

    def wrap(r):
        if scadenza and time.monotonic() > scadenza:
            return r, "saltato", None, None
        try:
            with fc.Lettore(percorso_immagine, settore, r["voce_mft"]) as f:
                _cat, dati, imp = lavora(r, f)
            return r, "ok", dati, imp
        except Exception as e:
            return r, "errore", None, e

    sync_accum: dict = {}
    try:
        with es:
            registrati: list[int] = []
            ultimo = time.monotonic()
            with ThreadPoolExecutor(max_workers=max(1, args.processi)) as pool, open(fatti_path, "a") as fatti:
                # 1) LevelDB (Local/Session Storage, IndexedDB) e SNSS: un file per unità.
                #    Sync Data va accumulato e deduplicato su tutti i file del profilo (emetti_sync, dopo).
                for i, (r, stato, dati, imp) in enumerate(pool.map(wrap, file_da_fare), 1):
                    es.conta_ingresso()
                    if stato == "saltato":
                        rimasti += 1
                        continue
                    if stato == "errore":
                        es.errore("file non leggibile", sorgente_id=r["sorgente_id"], dove=r["percorso"], eccezione=imp)
                    else:
                        try:
                            if r["_cat"] == "leveldb" and "/Sync Data/" in r["percorso"]:
                                acc = sync_accum.setdefault(browser(r["percorso"]), [r["sorgente_id"], []])
                                acc[1].extend(dati or [])
                            else:
                                scrivi(es, caso, tipi, r, dati)
                            if imp and imp.completo:
                                caso.salva_hash(r["sorgente_id"], imp.md5, imp.sha1, imp.sha256)
                        except casodb.ErroreCaso:
                            raise
                        except Exception as e:
                            es.errore("record non scritto", sorgente_id=r["sorgente_id"], dove=r["percorso"], eccezione=e)
                    registrati.append(r["sorgente_id"])
                    if len(registrati) >= 500:
                        es.scrivi(); fatti.write("\n".join(map(str, registrati)) + "\n"); fatti.flush(); registrati.clear()
                if sync_accum:
                    emetti_sync(es, caso, tipi, sync_accum)

                # 2) cache blockfile: una cartella per unita' (legge data_1/2/3 e i suoi f_*)
                if not args.senza_cache:
                    for d, f in cache_da_fare:
                        if scadenza and time.monotonic() > scadenza:
                            rimasti += 1
                            continue
                        es.conta_ingresso()
                        b = browser(d)
                        sid = f["data_1"]["sorgente_id"]
                        try:
                            bc = BlockCache(f, leggi_file)
                            for ent in bc.entries():
                                st, hd = http_headers(bc.stream(ent, 0))
                                corpo = bc.stream(ent, 1)
                                scrivi_cache_record(es, caso, tipi, b, ent, st, hd, corpo, sid, d)
                        except casodb.ErroreCaso:
                            raise
                        except Exception as e:
                            es.errore("cartella di cache non leggibile", sorgente_id=sid, dove=d, eccezione=e)
                        registrati.append(sid)
                        es.scrivi(); fatti.write("\n".join(map(str, registrati)) + "\n"); fatti.flush(); registrati.clear()
                        if time.monotonic() - ultimo > 30:
                            print(f"  cache: {d.rsplit('/', 1)[-1]}, {es.n_hit} hit", file=sys.stderr)
                            ultimo = time.monotonic()
                es.scrivi()
                if registrati:
                    fatti.write("\n".join(map(str, registrati)) + "\n")
            es.nota = (f"cache blockfile, LevelDB (Local/Session Storage, IndexedDB, Sync Data) e SNSS, in flusso; "
                       f"completo={rimasti == 0}" + (f"; {rimasti} unita' da fare con --riprendi" if rimasti else ""))
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    riep = es.riepilogo() | {"partizione": sigla, "cartelle_cache": len(cache_dirs), "leveldb": len(leveldb),
                             "snss": len(snss), "rimasti": rimasti, "completo": rimasti == 0}
    print(json.dumps(riep, ensure_ascii=False))
    caso.chiudi()
    return codice


if __name__ == "__main__":
    sys.exit(main())
