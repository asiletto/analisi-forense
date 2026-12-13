"""android — codice condiviso dai parser della skill artefatti-android.

- `Database`: un SQLite di Android aperto in sola lettura; se accanto c'è un `-wal` non vuoto lo legge su una
  copia temporanea (database + WAL + SHM) e cancella la copia alla fine. Controlla la firma del file: un file che
  non comincia con "SQLite format 3" (tipico di una partizione /data con cifratura FBE non decifrata, o di un file
  danneggiato) solleva `ErroreFormato` con un messaggio chiaro.
- `leggi(con, tabella, colonne, ...)`: SELECT che usa solo le colonne che esistono davvero (PRAGMA table_info):
  le assenti valgono NULL. Nessuna colonna fissa nel SQL: gli schemi cambiano da una versione di Android all'altra.
- `ms(n)`, `secondi(n)`: tempo Unix (millisecondi / secondi) verso `tempo.Istante` UTC.
- `tipo_da_firma(testa)`: tipo MIME dai primi byte di un file (immagini, audio, video, PDF, vCard, eseguibili...),
  per gli allegati letti in flusso: il contenuto non si conserva, solo il tipo e gli hash.
- `decodifica_abx(dati)` (prima radice), `decodifica_abx_radici(dati)`, `leggi_xml(percorso)`: XML di Android in formato testo o ABX binario ("ABX\\0", dal
  12 in poi: packages.xml, settings_*.xml, ...), restituiti come `xml.etree.ElementTree.Element`.

Niente in questo modulo scrive nell'evidenza né esegue ciò che legge. Il XML ostile è rifiutato se dichiara
entità o DOCTYPE (espansione di entità).
"""
from __future__ import annotations

import base64
import shutil
import struct
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator, Sequence

import casodb
import tempo

FIRMA_SQLITE = b"SQLite format 3\x00"
FIRMA_WAL = (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
FIRMA_ABX = b"ABX\x00"
XML_MAX = 256 << 20          # byte: oltre, il file XML non si legge (non è un XML di configurazione di Android)


class ErroreFormato(Exception):
    """Il file non ha il formato atteso (non è SQLite, ABX troncato, XML con entità...)."""


# ------------------------------------------------------------------ SQLite

def e_sqlite(percorso: Path) -> bool:
    try:
        with open(percorso, "rb") as f:
            return f.read(16) == FIRMA_SQLITE
    except OSError:
        return False


class Database:
    """Un database SQLite dell'evidenza in sola lettura (con il WAL letto su una copia temporanea)."""

    def __init__(self, percorso: Path, caso, es, sorgente_id):
        self.percorso = Path(percorso)
        self._tmp = None
        if not e_sqlite(self.percorso):
            raise ErroreFormato(
                f"{self.percorso.name}: non comincia con la firma SQLite (file cifrato con FBE e non decifrato, "
                "vuoto o danneggiato)")
        wal = self.percorso.with_name(self.percorso.name + "-wal")
        if wal.exists() and wal.stat().st_size > 0:
            self._tmp = tempfile.mkdtemp(prefix="android_wal_", dir=caso.cartella_log)
            base = Path(self._tmp) / self.percorso.name
            shutil.copy2(self.percorso, base)
            for suff in ("-wal", "-shm"):
                acc = self.percorso.with_name(self.percorso.name + suff)
                if acc.exists():
                    shutil.copy2(acc, base.with_name(base.name + suff))
            self.con = casodb.apri_sqlite_sola_lettura(base, immutabile=False)
            es.avviso(f"{self.percorso.name}: WAL non vuoto, letto su copia temporanea (database+WAL)",
                      sorgente_id=sorgente_id, dove=self.percorso.name)
        else:
            self.con = casodb.apri_sqlite_sola_lettura(self.percorso, immutabile=True)

    def tabelle(self) -> set[str]:
        return {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")}

    def colonne(self, tabella: str) -> list[str]:
        return [r[1] for r in self.con.execute(f"PRAGMA table_info({_ident(tabella)})")]

    def leggi(self, tabella: str, colonne: Sequence[str], ordine: str | None = None) -> Iterator[dict[str, Any]]:
        """Le righe di `tabella` con le `colonne` richieste: quelle che non esistono nello schema valgono None.

        Se la tabella non esiste non produce nulla. Solo i nomi in `colonne` presenti nello schema entrano nel SQL.
        """
        presenti = self.colonne(tabella)
        if not presenti:
            return
        usate = [c for c in colonne if c in presenti]
        if not usate:
            return
        sql = f"SELECT {', '.join(_ident(c) for c in usate)} FROM {_ident(tabella)}"
        if ordine and ordine in presenti:
            sql += f" ORDER BY {_ident(ordine)}"
        for riga in self.con.execute(sql):
            d = {c: None for c in colonne}
            for c, v in zip(usate, tuple(riga)):
                d[c] = v
            yield d

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *_exc) -> None:
        try:
            self.con.close()
        finally:
            if self._tmp:
                shutil.rmtree(self._tmp, ignore_errors=True)


def _ident(nome: str) -> str:
    """Un identificatore SQL tra virgolette (i nomi vengono dallo schema del file, che è un dato ostile)."""
    return '"' + str(nome).replace('"', '""') + '"'


# ------------------------------------------------------------------ tempo

def ms(valore: Any):
    """Millisecondi dall'epoca Unix -> Istante UTC (None se vuoto, zero, negativo o non numerico)."""
    n = _intero(valore)
    if n is None or n <= 0:
        return None
    return tempo.da_epoch_ms(n)


def secondi(valore: Any):
    """Secondi dall'epoca Unix -> Istante UTC (None se vuoto, zero, negativo o non numerico)."""
    n = _intero(valore)
    if n is None or n <= 0:
        return None
    return tempo.da_epoch(n)


def _intero(valore: Any) -> int | None:
    if valore is None or isinstance(valore, bool):
        return None
    try:
        return int(valore)
    except (TypeError, ValueError):
        return None


def si_no(valore: Any) -> str | None:
    n = _intero(valore)
    if n is None:
        return None
    return "sì" if n else "no"


# ------------------------------------------------------------------ tipo dalla firma

_FIRME = (
    (b"\xff\xd8\xff", "image/jpeg"), (b"\x89PNG\r\n\x1a\n", "image/png"), (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"), (b"%PDF-", "application/pdf"), (b"#!AMR", "audio/amr"), (b"OggS", "audio/ogg"),
    (b"ID3", "audio/mpeg"), (b"\xff\xfb", "audio/mpeg"), (b"\xff\xf3", "audio/mpeg"),
    (b"\x1aE\xdf\xa3", "video/webm"), (b"PK\x03\x04", "application/zip"), (b"\x7fELF", "application/x-elf"),
    (b"dex\n", "application/x-dex"), (b"MZ", "application/x-dosexec"), (b"BEGIN:VCARD", "text/x-vcard"),
    (b"BEGIN:VCALENDAR", "text/x-vcalendar"),
)


def tipo_da_firma(testa: bytes) -> str | None:
    """Il tipo MIME dedotto dai primi byte del file (None se non riconosciuto). Il testo semplice vale text/plain."""
    t = bytes(testa[:64])
    for firma, mime in _FIRME:
        if t.startswith(firma):
            return mime
    if t[:4] == b"RIFF" and t[8:12] == b"WEBP":
        return "image/webp"
    if t[:4] == b"RIFF" and t[8:12] == b"WAVE":
        return "audio/wav"
    if t[4:8] == b"ftyp":
        marca = t[8:12]
        if marca[:2] == b"3g":
            return "video/3gpp"
        if marca in (b"heic", b"heix", b"mif1", b"msf1", b"hevc"):
            return "image/heic"
        if marca == b"M4A ":
            return "audio/mp4"
        return "video/mp4"
    if t.lstrip()[:5].lower() == b"<smil":
        return "application/smil"
    if t and not any(c < 32 and c not in (9, 10, 13) or c == 127 for c in t) \
            and len(t.decode("utf-8", errors="ignore").encode("utf-8")) >= len(t) - 3:      # UTF-8 (anche troncato)
        return "text/plain"
    return None


# ------------------------------------------------------------------ percorsi alias di /data

# Su Android `/data/data` è un collegamento a `/data/user/0` (utente proprietario): un'acquisizione può contenere gli
# stessi file sotto entrambi i nomi (copie, hard link o collegamento simbolico). Il percorso reale è `data/user/0`.
ALIAS_PERCORSI = (("data/data/", "data/user/0/"),)


def chiave_alias(percorso: str) -> tuple[str, bool]:
    """(percorso canonico, è un alias?) di un percorso dell'acquisizione: `data/data/x` -> (`data/user/0/x`, True).

    Gli altri percorsi tornano invariati con False. Serve a registrare e a far leggere ai parser una volta sola il
    file che sta sotto due nomi.
    """
    for alias, reale in ALIAS_PERCORSI:
        if percorso.startswith(alias):
            return reale + percorso[len(alias):], True
    return percorso, False


def sotto_alias(percorso: str) -> bool:
    """Il percorso sta sotto un nome reale o un alias di /data (il solo caso in cui il confronto dei doppioni serve)."""
    return any(percorso.startswith(a) or percorso.startswith(r) for a, r in ALIAS_PERCORSI)


# ------------------------------------------------------------------ XML testo o ABX

_TOK_START_DOC, _TOK_END_DOC, _TOK_START_TAG, _TOK_END_TAG, _TOK_TEXT = 0, 1, 2, 3, 4
_TOK_CDSECT, _TOK_ENTITY, _TOK_WS, _TOK_PI, _TOK_COMMENT, _TOK_DOCDECL, _TOK_ATTR = 5, 6, 7, 8, 9, 10, 15
(_T_NULL, _T_STRING, _T_INTERNED, _T_BYTES_HEX, _T_BYTES_B64, _T_INT, _T_INT_HEX, _T_LONG, _T_LONG_HEX,
 _T_FLOAT, _T_DOUBLE, _T_TRUE, _T_FALSE) = range(1, 14)


class _Lettore:
    def __init__(self, dati: bytes, pos: int):
        self.d = dati
        self.p = pos
        self.internate: list[str] = []

    def prendi(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise ErroreFormato("ABX troncato")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u16(self) -> int:
        return struct.unpack(">H", self.prendi(2))[0]

    def stringa(self) -> str:
        return self.prendi(self.u16()).decode("utf-8", errors="replace")

    def interned(self) -> str:
        idx = self.u16()
        if idx == 0xFFFF:
            s = self.stringa()
            self.internate.append(s)
            return s
        if idx >= len(self.internate):
            raise ErroreFormato("ABX: indice di stringa inesistente")
        return self.internate[idx]

    def valore(self, tipo: int) -> str:
        if tipo == _T_STRING:
            return self.stringa()
        if tipo == _T_INTERNED:
            return self.interned()
        if tipo == _T_NULL:
            return ""
        if tipo == _T_TRUE:
            return "true"
        if tipo == _T_FALSE:
            return "false"
        if tipo == _T_INT:
            return str(struct.unpack(">i", self.prendi(4))[0])
        if tipo == _T_INT_HEX:
            return format(struct.unpack(">I", self.prendi(4))[0], "x")
        if tipo == _T_LONG:
            return str(struct.unpack(">q", self.prendi(8))[0])
        if tipo == _T_LONG_HEX:
            return format(struct.unpack(">Q", self.prendi(8))[0], "x")
        if tipo == _T_FLOAT:
            return repr(struct.unpack(">f", self.prendi(4))[0])
        if tipo == _T_DOUBLE:
            return repr(struct.unpack(">d", self.prendi(8))[0])
        if tipo == _T_BYTES_HEX:
            return self.prendi(self.u16()).hex()
        if tipo == _T_BYTES_B64:
            return base64.b64encode(self.prendi(self.u16())).decode("ascii")
        raise ErroreFormato(f"ABX: tipo di valore {tipo} sconosciuto")


def decodifica_abx(dati: bytes) -> ET.Element:
    """Decodifica un XML binario di Android (ABX) in un albero ElementTree: restituisce la PRIMA radice.

    Un ABX può avere più elementi al livello più alto (un XML testuale no): `settings_*.xml` di Android 13 chiude
    `<settings>` e subito dopo scrive `<namespaceHashes/>`, perché il serializzatore binario non controlla che la
    radice sia una sola. Le radici successive alla prima non sono un errore; `decodifica_abx_radici` le restituisce.
    """
    return decodifica_abx_radici(dati)[0]


def decodifica_abx_radici(dati: bytes) -> list[ET.Element]:
    """Come `decodifica_abx`, ma con tutti gli elementi di primo livello, nell'ordine del file.

    Formato (android.util.BinaryXmlSerializer): firma "ABX\\0", poi una sequenza di token da un byte (nibble basso =
    token, alto = tipo del valore). I nomi dei tag e degli attributi sono "interned" (indice a 16 bit nella tabella
    delle stringhe già viste, 0xFFFF = nuova stringa); le stringhe sono lunghezza a 16 bit + UTF-8. Gli interi
    esadecimali (it/ft/ut di packages.xml) tornano come testo esadecimale, come nell'XML testuale.
    """
    if dati[:4] != FIRMA_ABX:
        raise ErroreFormato("non è ABX (manca la firma ABX)")
    r = _Lettore(dati, 4)
    radici: list[ET.Element] = []
    pila: list[ET.Element] = []
    while r.p < len(dati):
        byte = r.prendi(1)[0]
        token, tipo = byte & 0x0F, byte >> 4
        if token == _TOK_START_DOC:
            continue
        if token == _TOK_END_DOC:
            break
        if token == _TOK_START_TAG:
            el = ET.Element(r.interned())
            if pila:
                pila[-1].append(el)
            else:
                radici.append(el)
            pila.append(el)
        elif token == _TOK_END_TAG:
            nome = r.interned()
            if not pila or pila[-1].tag != nome:
                raise ErroreFormato("ABX: tag di chiusura inatteso")
            pila.pop()
        elif token == _TOK_ATTR:
            nome = r.interned()
            v = r.valore(tipo)
            if not pila:
                raise ErroreFormato("ABX: attributo fuori da un tag")
            pila[-1].set(nome, v)
        elif token in (_TOK_TEXT, _TOK_CDSECT, _TOK_ENTITY, _TOK_WS, _TOK_PI, _TOK_COMMENT, _TOK_DOCDECL):
            testo = r.valore(tipo)
            if token in (_TOK_TEXT, _TOK_CDSECT) and pila:
                pila[-1].text = (pila[-1].text or "") + testo
        else:
            raise ErroreFormato(f"ABX: token {token} sconosciuto")
    if not radici:
        raise ErroreFormato("ABX senza elementi")
    if pila:
        raise ErroreFormato("ABX troncato (tag non chiusi)")
    return radici


def leggi_xml(percorso: Path) -> ET.Element:
    """XML di Android in formato testo o ABX. Solleva ErroreFormato se illeggibile, troppo grande o con entità."""
    percorso = Path(percorso)
    if percorso.stat().st_size > XML_MAX:
        raise ErroreFormato(f"{percorso.name}: file XML troppo grande")
    dati = percorso.read_bytes()
    if dati[:4] == FIRMA_ABX:
        return decodifica_abx(dati)
    cima = dati[:65536].lower()
    if b"<!entity" in cima or b"<!doctype" in cima:
        raise ErroreFormato(f"{percorso.name}: XML con DOCTYPE o entità (rifiutato)")
    try:
        return ET.fromstring(dati)
    except ET.ParseError as e:
        raise ErroreFormato(f"{percorso.name}: XML non valido ({e})") from e


# ------------------------------------------------------------------ file dell'acquisizione (registro `sorgente`)

class IndiceFile:
    """I file di un'acquisizione già registrati in `sorgente` (con dimensione, hash e firma calcolati mentre l'archivio
    scorreva), cercabili per nome o per suffisso del percorso. Serve a collegare un allegato citato da un database al
    suo file senza leggere né scrivere il file: se `elabora-android.py` lo ha visto passare, hash e firma ci sono già.

    `frammenti`: pezzi di percorso (con le barre, es. "/com.whatsapp/") che un file deve contenere per entrare
    nell'indice; si limita così la ricerca ai file dell'app. Una ricerca che dà più file diversi è ambigua: None.
    """

    def __init__(self, caso, frammenti: Sequence[str]):
        self._per_nome: dict[str, list[Any]] = {}
        self.righe: list[Any] = []                  # tutti i file dell'indice, nell'ordine di registrazione
        frammenti = ["/" + f.lower().strip("/") + "/" for f in frammenti]
        condizione = " OR ".join("percorso LIKE ? ESCAPE '\\' COLLATE NOCASE" for _ in frammenti)
        parametri = ["%" + _like(f.strip("/")) + "%" for f in frammenti]
        righe = caso.db.execute(
            "SELECT sorgente_id, percorso, dimensione, md5, sha1, sha256, tipo_rilevato, modificato_utc FROM sorgente "
            f"WHERE tipo = 'file' AND cancellato = 0 AND percorso IS NOT NULL AND ({condizione}) ORDER BY sorgente_id",
            parametri).fetchall() if frammenti else []
        for r in righe:
            p = "/" + r["percorso"].replace("\\", "/").lower()
            if any(f in p for f in frammenti):
                self.righe.append(r)
                self._per_nome.setdefault(p.rsplit("/", 1)[-1], []).append(r)

    def cerca(self, suffisso: str, radice: str | None = None):
        """La riga del file il cui percorso finisce con `suffisso` (barre in qualunque verso, maiuscole indifferenti).

        Con `radice` si preferisce un file sotto quella cartella (es. la stessa copia utente dell'app); se non ce ne
        sono si accetta un file altrove purché sia uno solo. None se manca o se è ambiguo."""
        s = "/" + suffisso.replace("\\", "/").lower().strip("/")
        trovate = [r for r in self._per_nome.get(s.rsplit("/", 1)[-1], [])
                   if ("/" + r["percorso"].replace("\\", "/").lower()).endswith(s)]
        if radice:
            r0 = radice.replace("\\", "/").lower().strip("/") + "/"
            vicine = [r for r in trovate if r["percorso"].replace("\\", "/").lower().lstrip("/").startswith(r0)]
            trovate = vicine or trovate
        return trovate[0] if len(trovate) == 1 else None

    @staticmethod
    def dati(riga, fonte: str = "registro dell'acquisizione (hash calcolati in flusso)") -> dict[str, Any]:
        """Dimensione, hash e firma di una riga dell'indice, nella forma usata dai parser dei messaggi."""
        return {"dimensione": riga["dimensione"], "md5": riga["md5"], "sha1": riga["sha1"], "sha256": riga["sha256"],
                "firma": riga["tipo_rilevato"], "fonte": fonte}


def _like(testo: str) -> str:
    return testo.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
