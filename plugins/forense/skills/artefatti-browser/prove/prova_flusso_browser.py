# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova delle funzioni di analisi di flusso_browser.py su dati sintetici (nessuna immagine, nessun dato reale).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_flusso_browser.py

Il parser legge dall'immagine con icat: qui si provano le funzioni pure di decodifica dei formati
(snappy, LevelDB .log, blocco .ldb, Simple Cache, SNSS, chiavi/valori di Local Storage) costruendo i
byte in codice, come indicato in CONTRATTO-PARSER.md per i parser in flusso. Tutti gli host/URL sono di
esempio (esempio.org).
"""
import contextlib
import hashlib
import io
import json
import shutil
import struct
import sys
import tempfile
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[3] / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
import flusso_browser as F  # noqa: E402
import casodb  # noqa: E402


def snappy_lit(data: bytes) -> bytes:
    return bytes([len(data)]) + bytes([(len(data) - 1) << 2]) + data


def log_record(entries, seq=100) -> bytes:
    data = struct.pack("<QI", seq, len(entries))
    for kind, k, v in entries:
        data += bytes([kind]) + bytes([len(k)]) + k
        if kind == 1:
            data += bytes([len(v)]) + v
    return struct.pack("<IHB", 0, len(data), 1) + data


def pstr(b: bytes) -> bytes:
    return struct.pack("<i", len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)


def snss_tab(tab, idx, url, title) -> bytes:
    payload = struct.pack("<i", 0) + struct.pack("<ii", tab, idx) + pstr(url.encode()) + pstr(title.encode("utf-16-le"))
    cmd = bytes([F._CMD_UPDATE_TAB_NAV]) + payload
    return struct.pack("<H", len(cmd)) + cmd


def blockfile_cache(key: str, body: bytes, s0: bytes):
    """Costruisce un data_1 (una voce EntryStore) e un data_2 (stream 0 = intestazioni, stream 1 = corpo).
    Restituisce il dizionario files che BlockCache si aspetta."""
    kb = key.encode()
    ctime = int((2020 - 1601) * 365.25 * 86400) * 1_000_000          # WebKit approssimativo
    addr0 = 0x80000000 | (2 << 28) | (2 << 16) | 0                   # data_2, blocco 0
    addr1 = 0x80000000 | (2 << 28) | (2 << 16) | 1                   # data_2, blocco 1
    entry = bytearray(256)
    struct.pack_into("<IIIiiiQiI", entry, 0, 123, 0, 0, 0, 0, 0, ctime, len(kb), 0)
    struct.pack_into("<4i", entry, 40, len(s0), len(body), 0, 0)      # sizes[0..3]
    struct.pack_into("<4I", entry, 56, addr0, addr1, 0, 0)            # addrs[0..3]
    entry[96:96 + len(kb)] = kb
    data1 = b"\x00" * 8192 + bytes(entry)
    data2 = bytearray(8192 + 256 * 2)
    data2[8192:8192 + len(s0)] = s0
    data2[8192 + 256:8192 + 256 + len(body)] = body
    return {"data_1": {"_bytes": data1}, "data_2": {"_bytes": bytes(data2)}}


def prova_snappy():
    raw = b"contenuto breve"               # <= 60 byte: literal snappy semplice
    assert F.snappy_decompress(snappy_lit(raw)) == raw
    print("  snappy ok")


def prova_leveldb_log():
    k = b"_https://esempio.org\x00chiave1"
    v = b"\x00" + "valore-àè".encode("utf-16-le")        # prefisso 0x00 = UTF-16LE
    recs = F.leveldb_log(log_record([(1, k, v),
                                     (1, b"META:https://esempio.org", b"\x00\x05"),
                                     (0, b"_https://esempio.org\x00vecchia", b"")]))
    got = {kk: (ss, vv) for (sq, ss, kk, vv) in recs}
    assert k in got and got[k][0] == 1, got
    dom, key = F._dominio_local_storage(k)
    assert dom == "https://esempio.org" and key == "chiave1", (dom, key)
    assert F._valore_storage(v) == "valore-àè", F._valore_storage(v)
    assert F._valore_storage(b"\x01abc") == "abc"                 # prefisso 0x01 = Latin-1
    assert F._dominio_local_storage(b"VERSION") == (None, None)
    print(f"  leveldb .log + Local Storage ok ({len(recs)} record)")


def prova_block_entries():
    # un blocco LevelDB: voci con prefisso condiviso, poi i restart point e il conteggio
    def voce(sh, k_suffix, val):
        return (bytes([sh]) + bytes([len(k_suffix)]) + bytes([len(val)]) + k_suffix + val)
    corpo = voce(0, b"alfa", b"1") + voce(1, b"lfa2", b"2")        # 'alfa' poi 'alfa2' (prefisso 'a')... semplice
    corpo += struct.pack("<I", 0) + struct.pack("<I", 1)          # un restart point a offset 0, nrestart=1
    out = list(F._block_entries(corpo))
    assert out[0][0] == b"alfa" and out[0][1] == b"1", out
    print(f"  _block_entries ok ({len(out)} voci)")


def prova_blockcache():
    body = b"\x89PNG\r\n\x1a\n" + b"dati immagine finti" * 3
    s0 = b"\x00\x00HTTP/1.1 200 OK\x00content-type:image/png\x00server:nginx\x00\x00"
    files = blockfile_cache("https://esempio.org/logo.png", body, s0)
    bc = F.BlockCache(files, lambda row: row["_bytes"])
    voci = list(bc.entries())
    assert len(voci) == 1, voci
    ent = voci[0]
    assert ent["key"] == "https://esempio.org/logo.png", ent
    st, hd = F.http_headers(bc.stream(ent, 0))
    assert st.startswith("HTTP/1.1 200") and hd.get("content-type") == "image/png" and hd.get("server") == "nginx", (st, hd)
    corpo = bc.stream(ent, 1)
    assert corpo == body and hashlib.sha256(corpo).hexdigest() == hashlib.sha256(body).hexdigest(), "corpo/hash"
    print(f"  BlockCache ok (URL, intestazioni, corpo da {len(corpo)} byte)")


def prova_snss():
    snss = b"SNSS" + struct.pack("<i", 1) + snss_tab(3, 0, "https://esempio.org/pagina", "Titolo Pagina") \
        + snss_tab(3, 1, "https://esempio.org/due", "Due")
    tabs = list(F.analizza_snss(snss))
    assert len(tabs) == 2, tabs
    assert tabs[0] == (3, 0, "https://esempio.org/pagina", "Titolo Pagina"), tabs[0]
    assert F.analizza_snss(b"NOPE") == [] or list(F.analizza_snss(b"NOPE")) == []
    print(f"  SNSS ok ({len(tabs)} navigazioni)")


def prova_sync_url():
    v = b"\x08\x01\x12\x10qualche-dispositivo" + b"https://esempio.org/sincro"
    urls = {m.group().decode("latin-1") for m in F._RX_URL.finditer(v)}
    assert "https://esempio.org/sincro" in urls, urls
    print("  estrazione URL da Sync ok")


# ============================================================ costruzione di un file .ldb LevelDB sintetico


def _vint(n: int) -> bytes:
    o = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            o.append(b | 0x80)
        else:
            o.append(b)
            break
    return bytes(o)


def _ldb_block(entries) -> bytes:
    """Un blocco LevelDB non compresso, senza prefisso condiviso (shared=0), con i restart point."""
    buf = bytearray()
    restarts = []
    for k, v in entries:
        restarts.append(len(buf))
        buf += _vint(0) + _vint(len(k)) + _vint(len(v)) + k + v
    for r in restarts:
        buf += struct.pack("<I", r)
    buf += struct.pack("<I", len(restarts))
    return bytes(buf)


def build_ldb(user_key: bytes, value: bytes, seq: int = 7, typ: int = 1) -> bytes:
    """Un file .ldb/.sst minimo: un blocco dati con una voce, un blocco indice, il footer con la firma."""
    trailer = struct.pack("<Q", (seq << 8) | typ)
    data_block = _ldb_block([(user_key + trailer, value)])
    parts = bytearray()
    parts += data_block
    parts += b"\x00\x00\x00\x00\x00"                        # tipo-compressione(0) + CRC(4): non compresso
    index_off = len(parts)
    index_val = _vint(0) + _vint(len(data_block))           # offset e dimensione del blocco dati
    index_block = _ldb_block([(user_key + trailer, index_val)])
    parts += index_block
    parts += b"\x00\x00\x00\x00\x00"
    foot = _vint(0) + _vint(0) + _vint(index_off) + _vint(len(index_block))   # metaindex (vuoto) + indice
    foot = foot.ljust(40, b"\x00") + bytes.fromhex("57fb808b247547db")
    parts += foot
    return bytes(parts)


# ============================================================ caso sintetico e lettore in memoria (al posto di icat)


class FakeLettore:
    """Sostituisce flusso.Lettore (icat) nelle prove: restituisce byte tenuti in memoria, con gli hash veri."""

    dati: dict[str, bytes] = {}
    errori: set[str] = set()

    def __init__(self, percorso_immagine, settore, voce_mft):
        self.voce = str(voce_mft)
        self.b = FakeLettore.dati.get(self.voce, b"")
        self.pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def _controlla(self):
        if self.voce in FakeLettore.errori:
            raise RuntimeError("icat simulato: lettura non riuscita")

    def leggi(self, n: int) -> bytes:
        self._controlla()
        out = self.b[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def salta(self, n: int) -> int:
        out = self.b[self.pos:self.pos + n]
        self.pos += len(out)
        return len(out)

    def termina(self):
        self._controlla()
        return F.fc.Impronte(len(self.b), hashlib.md5(self.b).hexdigest(), hashlib.sha1(self.b).hexdigest(),
                             hashlib.sha256(self.b).hexdigest(), None, None, completo=True)

    def testa(self) -> bytes:
        return self.b[:1 << 20]

    def chiudi(self):
        pass


_VOCE = [1000]


def _crea_caso(tmp):
    caso = casodb.apri(tmp, crea=True)
    caso.imposta("immagine", "/dev/null")
    caso.imposta("partizione_principale", "P3")
    img = caso.aggiungi_sorgente("immagine", None)
    part_src = caso.aggiungi_sorgente("partizione", None, padre_id=img)
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) "
                    "VALUES (?,?,?,?,1)", (part_src, "P3", 2048, 100000))
    return caso, part_src


def _aggiungi_file(caso, part_src, percorso, dati, errore=False):
    _VOCE[0] += 1
    v = str(_VOCE[0])
    caso.aggiungi_sorgente("file", percorso, padre_id=part_src, voce_mft=v, dimensione=len(dati))
    FakeLettore.dati[v] = dati
    if errore:
        FakeLettore.errori.add(v)


def _popola(caso, part_src):
    C = "Users/mario/AppData/Local/Google/Chrome/User Data/Default/"
    E = "Users/mario/AppData/Local/Microsoft/Edge/User Data/Default/"
    ls_log = log_record([(1, b"_https://esempio.org\x00chiave", b"\x00" + "valore".encode("utf-16-le")),
                         (1, b"META:https://esempio.org", b"\x00\x01"),
                         (0, b"_https://esempio.org\x00vecchia", b"")])
    ls_ldb = build_ldb(b"_https://esempio.org\x00dentroldb", b"\x00" + "ldb".encode("utf-16-le"))
    ss_log = log_record([(1, b"_https://esempio.org\x00sessione", b"\x01valore-sessione")])
    idb_log = log_record([(1, b"idb-origine-esempio-org", b"stringa leggibile indexeddb")])
    sync_log = log_record([(1, b"sessions-dt-AAA", b"prima https://esempio.org/sincronizzata dopo"),
                           (1, b"device_info-dt-BBB", b"dispositivo-di-mario portatile"),
                           (0, b"preferences-dt-CCC", b""),
                           (1, b"globalmeta-md-DDD", b"metadati vari da ignorare")])
    snss_session = b"SNSS" + struct.pack("<i", 1) + snss_tab(3, 0, "https://esempio.org/pagina", "Pagina")
    snss_tabs = b"SNSS" + struct.pack("<i", 1) + snss_tab(4, 0, "https://esempio.org/scheda", "Scheda")
    s0 = (b"\x00\x00HTTP/1.1 200 OK\x00content-type:text/html\x00server:nginx\x00content-encoding:gzip"
          b"\x00last-modified:Wed, 21 Oct 2020 07:28:00 GMT\x00\x00")
    cache = blockfile_cache("https://esempio.org/pagina.html", b"<html>corpo</html>", s0)

    _aggiungi_file(caso, part_src, C + "Local Storage/leveldb/000003.log", ls_log)
    _aggiungi_file(caso, part_src, C + "Local Storage/leveldb/000005.ldb", ls_ldb)
    _aggiungi_file(caso, part_src, C + "Session Storage/000007.log", ss_log)
    _aggiungi_file(caso, part_src, C + "IndexedDB/https_esempio.org_0.indexeddb.leveldb/000003.log", idb_log)
    _aggiungi_file(caso, part_src, C + "Sync Data/LevelDB/000004.log", sync_log)
    _aggiungi_file(caso, part_src, C + "Sessions/Session_13300000000000000", snss_session)
    _aggiungi_file(caso, part_src, C + "Sessions/Tabs_13300000000000001", snss_tabs)
    _aggiungi_file(caso, part_src, C + "Local Storage/leveldb/000099.log", b"irrilevante", errore=True)
    _aggiungi_file(caso, part_src, C + "Cache/Cache_Data/data_1", cache["data_1"]["_bytes"])
    _aggiungi_file(caso, part_src, C + "Cache/Cache_Data/data_2", cache["data_2"]["_bytes"])
    _aggiungi_file(caso, part_src, E + "Local Storage/leveldb/000003.log",
                   log_record([(1, b"_https://esempio.org\x00edge", b"\x00" + "edge".encode("utf-16-le"))]))
    _aggiungi_file(caso, part_src, E + "Cache/Cache_Data/data_1", b"illeggibile", errore=True)


def _run_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = F.main(argv)
    righe = [l for l in buf.getvalue().splitlines() if l.strip().startswith("{")]
    return code, (json.loads(righe[-1]) if righe else {})


def _conteggi(tmp):
    c = casodb.apri(tmp, sola_lettura=True)
    try:
        tipi = {r["nome"]: r["n"] for r in c.db.execute(
            "SELECT t.nome, count(h.hit_id) n FROM tipo_artefatto t "
            "LEFT JOIN hit h ON h.tipo_id = t.tipo_id GROUP BY t.tipo_id")}
        tot = c.db.execute("SELECT count(*) FROM hit").fetchone()[0]
    finally:
        c.chiudi()
    return tot, tipi


def _errori(tmp):
    c = casodb.apri(tmp, sola_lettura=True)
    try:
        return c.db.execute("SELECT count(*) FROM errore").fetchone()[0]
    finally:
        c.chiudi()


# ============================================================ prove delle funzioni pure (rami ulteriori)


def prova_leveldb_ldb():
    uk = b"_https://esempio.org\x00ldbkey"
    val = b"\x00" + "valore-ldb".encode("utf-16-le")
    recs = F.leveldb_ldb(build_ldb(uk, val, seq=42, typ=1))
    got = [(st, k, v) for (sq, st, k, v) in recs]
    assert (1, uk, val) in got, got
    assert F.leveldb_ldb(b"troppo corto per avere la firma") == []
    print(f"  leveldb .ldb ok ({len(recs)} record)")


def prova_blockcache_rami():
    files = {"f_000123": {"_bytes": b"ESTERNO!!"}}
    bc = F.BlockCache(files, lambda r: r["_bytes"])
    assert bc.read_addr(0, 10) is None                                    # senza il bit 0x80000000
    assert bc.read_addr(0x80000000 | (5 << 28) | (2 << 16), 10) is None   # ftype senza dimensione di blocco
    assert bc.read_addr(0x80000000 | (0 << 28) | 0x999, 4) is None        # file esterno f_ assente
    assert bc.read_addr(0x80000000 | 0x123, 4) == b"ESTE"                 # f_ presente, troncato a size
    assert bc.read_addr(0x80000000 | 0x123, 0) == b"ESTERNO!!"            # size 0: tutto il file
    assert bc.stream({"sizes": [0, 0, 0, 0], "addrs": [0, 0, 0, 0]}, 0) == b""   # stream vuoto
    print("  BlockCache.read_addr rami ok")


def prova_entries_rami():
    data2 = bytearray(8192 + 256)
    key_lk = b"https://esempio.org/chiave-lunga"
    data2[8192:8192 + len(key_lk)] = key_lk
    addr_lk = 0x80000000 | (2 << 28) | (2 << 16) | 0        # data_2, ftype 2 (blocchi 256), blocco 0

    def voce(klen, state=0, longkey=0, key=b""):
        e = bytearray(256)
        struct.pack_into("<IIIiiiQiI", e, 0, 1, 0, 0, 0, 0, state, 0, klen, longkey)
        struct.pack_into("<4i", e, 40, 0, 0, 0, 0)
        struct.pack_into("<4I", e, 56, 0, 0, 0, 0)
        if key:
            e[96:96 + len(key)] = key
        return bytes(e)

    k_ok = b"https://esempio.org/ok"
    blocchi = (voce(5, state=5, key=b"xxxxx")                  # stato fuori [0,3]: scartata
               + voce(len(k_ok), state=0, key=k_ok)            # inline valida
               + voce(len(key_lk), state=0, longkey=addr_lk)   # chiave lunga in data_2
               + voce(3, state=0, key=b"\x01\x02\x03"))        # chiave non stampabile: scartata
    data1 = b"\x00" * 8192 + blocchi
    files = {"data_1": {"_bytes": data1}, "data_2": {"_bytes": bytes(data2)}}
    bc = F.BlockCache(files, lambda r: r["_bytes"])
    chiavi = [v["key"] for v in bc.entries()]
    assert chiavi == [k_ok.decode(), key_lk.decode()], chiavi
    print(f"  BlockCache.entries rami ok ({len(chiavi)} voci valide)")


def prova_snss_rami():
    base = b"SNSS" + struct.pack("<i", 1)
    altro = bytes([2]) + b"\x00\x00\x00\x00"                  # comando diverso da UpdateTabNavigation
    d1 = base + struct.pack("<H", len(altro)) + altro + snss_tab(1, 0, "https://esempio.org/x", "X")
    assert list(F.analizza_snss(d1)) == [(1, 0, "https://esempio.org/x", "X")], list(F.analizza_snss(d1))
    assert list(F.analizza_snss(base + struct.pack("<H", 0))) == []          # dimensione 0: interrompe
    rotto = bytes([F._CMD_UPDATE_TAB_NAV]) + b"\x00\x00"                      # payload troncato
    assert list(F.analizza_snss(base + struct.pack("<H", len(rotto)) + rotto)) == []
    # payload con intestazione valida ma nessuna stringa URL (pickle troncata): nessuna navigazione
    testa = struct.pack("<i", 0) + struct.pack("<ii", 5, 0)                   # plen, tab, index (12 byte)
    corto = bytes([F._CMD_UPDATE_TAB_NAV]) + testa
    assert list(F.analizza_snss(base + struct.pack("<H", len(corto)) + corto)) == []
    # lunghezza di stringa negativa nella pickle: scartata
    neg = bytes([F._CMD_UPDATE_TAB_NAV]) + testa + struct.pack("<i", -1)
    assert list(F.analizza_snss(base + struct.pack("<H", len(neg)) + neg)) == []
    print("  SNSS rami ok")


def prova_http_e_date():
    assert F.http_headers(b"non una risposta http") == ("", {})
    assert F.http_headers(b"") == ("", {})
    st, hd = F.http_headers(b"HTTP/1.1 302 Found\x00location:/altrove\x00senza-due-punti\x00x:y\x00")
    assert st == "HTTP/1.1 302 Found" and hd == {"location": "/altrove"}, (st, hd)
    assert F._data_http(None) is None
    assert F._data_http("non una data") is None
    iso = F._data_http("Wed, 21 Oct 2020 07:28:00 GMT")
    assert iso and iso.startswith("2020-10-21T07:28:00"), iso
    print("  http_headers + _data_http ok")


def prova_storage_helpers():
    assert F._valore_storage(b"") == ""
    assert F._valore_storage(b"\x00" + "testo".encode("utf-16-le")) == "testo"
    assert F._valore_storage(b"\x01latin") == "latin"
    assert F._valore_storage(b"utf8-nudo") == "utf8-nudo"
    dom, key = F._dominio_local_storage(b"_https://esempio.org\x00\x01chiave")
    assert dom == "https://esempio.org" and key == "chiave", (dom, key)
    assert F._dominio_local_storage(b"META:https://esempio.org") == ("https://esempio.org", None)
    assert F._dominio_local_storage(b"qualcosa") == (None, None)
    print("  storage helpers ok")


def prova_snappy_rami():
    # letterale lungo (>60 byte): lunghezza su byte aggiuntivi
    lit = bytes(range(61))
    assert F.snappy_decompress(bytes([61, 240, 60]) + lit) == lit
    # copia all'indietro, tag tipo 1
    assert F.snappy_decompress(bytes([8, 12]) + b"abcd" + bytes([1, 4])) == b"abcdabcd"
    # copia tipo 2 (offset su 2 byte)
    assert F.snappy_decompress(bytes([9, 12]) + b"abcd" + bytes([18, 4, 0])) == b"abcdabcda"
    # copia tipo 3 (offset su 4 byte)
    assert F.snappy_decompress(bytes([8, 12]) + b"abcd" + bytes([15, 4, 0, 0, 0])) == b"abcdabcd"
    # offset 0 non valido
    try:
        F.snappy_decompress(bytes([8, 12]) + b"abcd" + bytes([1, 0]))
        raise AssertionError("atteso ValueError")
    except ValueError:
        pass
    print("  snappy rami ok")


def prova_block_decompress():
    comp = snappy_lit(b"contenuto del blocco")
    assert F._block(comp + b"\x01", 0, len(comp)) == b"contenuto del blocco"   # byte 1 = compresso
    assert list(F._block_entries(b"abc")) == []                                # blocco troppo corto
    print("  _block compresso + _block_entries vuoto ok")


def _batch(entries, seq=200):
    data = struct.pack("<QI", seq, len(entries))
    for kind, k, v in entries:
        data += bytes([kind]) + bytes([len(k)]) + k
        if kind == 1:
            data += bytes([len(v)]) + v
    return data


def _log_frag(typ, chunk):
    return struct.pack("<IHB", 0, len(chunk), typ) + chunk


def prova_leveldb_log_frammenti():
    B = 32768
    p = _batch([(1, b"_https://esempio.org\x00a", b"\x00" + "x".encode("utf-16-le"))], seq=200)
    pm = _batch([(1, b"_https://esempio.org\x00b", b"\x00"),
                 (1, b"_https://esempio.org\x00c", b"\x01y")], seq=300)
    pf = _batch([(1, b"_https://esempio.org\x00d", b"\x01z")], seq=400)

    blk0 = bytearray()
    h = len(p) // 2
    blk0 += _log_frag(2, p[:h]) + _log_frag(4, p[h:])                 # FIRST + LAST
    t = len(pm) // 3
    blk0 += _log_frag(2, pm[:t]) + _log_frag(3, pm[t:2 * t]) + _log_frag(4, pm[2 * t:])  # FIRST+MIDDLE+LAST
    blk0 += _log_frag(1, b"xyz")                                      # FULL invalido (parse fallisce)
    pad = (B - 3) - len(blk0) - 7                                     # FULL "di riempimento" (cnt=0) che lascia 3 byte
    blk0 += _log_frag(1, struct.pack("<QI", 0, 0) + b"\x00" * (pad - 12)) + b"\x00\x00\x00"

    blk1 = struct.pack("<IHB", 0, 0, 0) + b"\x00" * (B - 7)           # intestazione a zero: salta al blocco dopo
    blk2 = _log_frag(1, pf)                                           # record nel terzo blocco

    out = F.leveldb_log(bytes(blk0) + blk1 + blk2)
    chiavi = {k for (sq, st, k, v) in out}
    for atteso in (b"_https://esempio.org\x00a", b"_https://esempio.org\x00b",
                   b"_https://esempio.org\x00c", b"_https://esempio.org\x00d"):
        assert atteso in chiavi, chiavi
    print(f"  leveldb .log frammenti/padding ok ({len(out)} record)")


def _ldb_file(data_block, index_entries):
    parts = bytearray()
    parts += data_block + b"\x00\x00\x00\x00\x00"
    index_off = len(parts)
    index_block = _ldb_block(index_entries)
    parts += index_block + b"\x00\x00\x00\x00\x00"
    foot = _vint(0) + _vint(0) + _vint(index_off) + _vint(len(index_block))
    return bytes(parts) + foot.ljust(40, b"\x00") + bytes.fromhex("57fb808b247547db")


def prova_leveldb_ldb_rotto():
    magic = bytes.fromhex("57fb808b247547db")
    # footer che punta l'indice fuori dai dati: _block solleva, si restituisce vuoto
    foot = (_vint(0) + _vint(0) + _vint(10_000_000) + _vint(10)).ljust(40, b"\x00") + magic
    assert F.leveldb_ldb(b"\x00" * 100 + foot) == []
    # voce d'indice che punta un blocco dati fuori range: si salta
    db1 = _ldb_block([(b"k" + b"\x00" * 8, b"v")])
    assert F.leveldb_ldb(_ldb_file(db1, [(b"k", _vint(9_000_000) + _vint(10))])) == []
    # voce dati con chiave piu' corta del trailer di 8 byte: si salta
    db2 = _ldb_block([(b"ab", b"v")])
    assert F.leveldb_ldb(_ldb_file(db2, [(b"ab", _vint(0) + _vint(len(db2)))])) == []
    print("  leveldb .ldb rotto ok")


def prova_main_argomenti():
    with tempfile.TemporaryDirectory() as tmp:
        caso = casodb.apri(tmp, crea=True)
        caso.imposta("immagine", "/dev/null")
        caso.imposta("partizione_principale", "P3")
        img = caso.aggiungi_sorgente("immagine", None)
        ps = caso.aggiungi_sorgente("partizione", None, padre_id=img)
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, enumerata) "
                        "VALUES (?,?,?,?,0)", (ps, "P3", 2048, 10))
        caso.chiudi()
        code, _ = _run_main(["--caso", tmp])            # partizione non enumerata -> codice 2
        assert code == 2, code
    print("  argomenti (partizione non enumerata) ok")


# ============================================================ prova dell'intero parser (main, in flusso simulato)


def _prova_errori_scrittura():
    """scrivi() che fallisce in tre modi: eccezione d'uso (fatale), eccezione generica (record saltato), interruzione."""
    def caso_minimo():
        tmp = tempfile.mkdtemp()
        caso, part_src = _crea_caso(tmp)
        _aggiungi_file(caso, part_src,
                       "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Local Storage/leveldb/000003.log",
                       log_record([(1, b"_https://esempio.org\x00k", b"\x00" + "v".encode("utf-16-le"))]))
        caso.chiudi()
        return tmp

    orig = F.scrivi
    casi = [
        (lambda *a, **k: (_ for _ in ()).throw(casodb.ErroreCaso("sintetico")), 1, None),
        (lambda *a, **k: (_ for _ in ()).throw(RuntimeError("sintetico")), 0, "errore"),
        (lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()), 130, None),
    ]
    for fallisci, atteso, controllo in casi:
        F.scrivi = fallisci
        tmp = caso_minimo()
        try:
            code, riep = _run_main(["--caso", tmp, "--senza-cache"])
            assert code == atteso, (code, atteso)
            if controllo == "errore":
                assert riep.get("n_errori", 0) >= 1, riep
        finally:
            F.scrivi = orig
            shutil.rmtree(tmp, ignore_errors=True)

    # scrivi_cache_record che fallisce con ErroreCaso: errore fatale nella fase di cache
    orig_cr = F.scrivi_cache_record
    F.scrivi_cache_record = lambda *a, **k: (_ for _ in ()).throw(casodb.ErroreCaso("sintetico"))
    tmp = tempfile.mkdtemp()
    try:
        caso, ps = _crea_caso(tmp)
        s0 = b"\x00\x00HTTP/1.1 200 OK\x00content-type:text/html\x00\x00"
        cache = blockfile_cache("https://esempio.org/x", b"corpo", s0)
        cd = "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/"
        _aggiungi_file(caso, ps, cd + "data_1", cache["data_1"]["_bytes"])
        _aggiungi_file(caso, ps, cd + "data_2", cache["data_2"]["_bytes"])
        caso.chiudi()
        code, _ = _run_main(["--caso", tmp])
        assert code == 1, code
    finally:
        F.scrivi_cache_record = orig_cr
        shutil.rmtree(tmp, ignore_errors=True)
    print("  rami di errore in scrittura ok")


def _prova_molti_file():
    """Oltre 500 file in una sola esecuzione: esercita la scrittura a blocchi del registro dei fatti."""
    with tempfile.TemporaryDirectory() as tmp:
        caso, ps = _crea_caso(tmp)
        corpo = log_record([(1, b"_https://esempio.org\x00k", b"\x00" + "v".encode("utf-16-le"))])
        base = "Users/mario/AppData/Local/Google/Chrome/User Data/Default/Local Storage/leveldb/"
        for i in range(520):
            _aggiungi_file(caso, ps, f"{base}{i:06d}.log", corpo)
        caso.chiudi()
        code, riep = _run_main(["--caso", tmp, "--senza-cache"])
        assert code == 0 and riep["n_hit"] >= 520, riep
    print("  scrittura a blocchi (oltre 500 file) ok")


def prova_parser_end_to_end():
    orig_lettore = F.fc.Lettore
    F.fc.Lettore = FakeLettore
    try:
        with tempfile.TemporaryDirectory() as tmp:
            caso, part_src = _crea_caso(tmp)
            _popola(caso, part_src)
            caso.chiudi()

            # --conta: solo il censimento dei candidati
            code, riep = _run_main(["--caso", tmp, "--conta"])
            assert code == 0 and riep["leveldb"] == 7 and riep["snss"] == 2 and riep["cartelle_cache"] == 2, riep

            # esecuzione normale: hit per ogni tipo e almeno due errori (file e cartella di cache illeggibili)
            code, riep = _run_main(["--caso", tmp])
            assert code == 0, riep
            n1, tipi = _conteggi(tmp)
            for atteso in ("Chrome Local Storage", "Chrome Session Storage", "Chrome IndexedDB",
                           "Chrome Sync Data", "Chrome Sessioni", "Chrome Cache Records", "Edge Local Storage"):
                assert tipi.get(atteso, 0) > 0, (atteso, tipi)
            assert _errori(tmp) >= 2, _errori(tmp)

            # rilancio senza --riprendi: sostituisce, nessun doppione
            code, _ = _run_main(["--caso", tmp])
            n2, _ = _conteggi(tmp)
            assert n1 == n2 and n1 > 0, (n1, n2)

            # --riprendi: i file gia' fatti si saltano, gli hit restano
            code, riep = _run_main(["--caso", tmp, "--riprendi"])
            assert code == 0 and riep["completo"], riep
            n3, _ = _conteggi(tmp)
            assert n3 == n2, (n2, n3)
        print("  parser end-to-end ok")

        # limite di tempo: tutto saltato, completo = False, nessun hit
        with tempfile.TemporaryDirectory() as tmp:
            caso, part_src = _crea_caso(tmp)
            _popola(caso, part_src)
            caso.chiudi()
            code, riep = _run_main(["--caso", tmp, "--minuti=-1"])
            assert code == 0 and riep["rimasti"] > 0 and not riep["completo"] and riep["n_hit"] == 0, riep
        print("  limite di tempo ok")

        _prova_molti_file()
        _prova_errori_scrittura()
    finally:
        F.fc.Lettore = orig_lettore


def main():
    prove = (prova_snappy, prova_leveldb_log, prova_block_entries, prova_blockcache, prova_snss, prova_sync_url,
             prova_leveldb_ldb, prova_blockcache_rami, prova_entries_rami, prova_snss_rami, prova_http_e_date,
             prova_storage_helpers, prova_snappy_rami, prova_block_decompress, prova_leveldb_log_frammenti,
             prova_leveldb_ldb_rotto, prova_main_argomenti, prova_parser_end_to_end)
    for p in prove:
        p()
    print("OK prova_flusso_browser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
