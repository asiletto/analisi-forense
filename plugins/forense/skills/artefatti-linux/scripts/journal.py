# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del journal di systemd (var/log/journal/**/*.journal e run/log/journal/**/*.journal).

    uv run journal.py --caso CASO --ingresso CASO/estratti/P2 [--copia-shadow N]

Un hit per voce del journal (ENTRY). Legge il formato binario nativo camminando la catena delle
ENTRY_ARRAY a partire dall'intestazione (senza usare le tabelle hash): per ogni ENTRY ricava
l'istante (realtime, microsecondi UTC) e, dai suoi oggetti DATA, i campi `CHIAVE=valore`.

Gestisce i due layout del file: "classico" e "compact" (offset a 32 bit, systemd recente). I
payload DATA compressi si decodificano se XZ (lzma, stdlib) o LZ4 (blocco, in puro Python). I
payload ZSTD non si decodificano (niente dipendenze): la voce resta, con i suoi campi brevi non
compressi, e il conteggio dei payload saltati finisce in un avviso. I campi utili all'indagine
(unità, comando, priorità, host, PID) sono quasi sempre brevi e non compressi.

Tipo prodotto: "Journal di systemd" (gruppo "Nostri": non c'è un tipo consolidato per il journal).

Date: il realtime del journal è UTC (microsecondi dall'epoca Unix), nessun fuso.
Limiti: payload ZSTD non decodificati (di norma solo MESSAGE lunghi); non si verificano i sigilli
FSS (TAG); non si leggono i campi hash; un file troncato viene letto fin dove la struttura regge.
"""
import lzma
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
FIRMA = b"LPKSHHRH"

# flag "incompatible" nell'intestazione
INC_COMPRESSED_XZ, INC_COMPRESSED_LZ4, INC_KEYED_HASH, INC_COMPRESSED_ZSTD, INC_COMPACT = 1, 2, 4, 8, 16
# flag di compressione nel singolo oggetto (ObjectHeader.flags, maschera bassa)
OBJ_XZ, OBJ_LZ4, OBJ_ZSTD = 1, 2, 4
TIPO_ENTRY, TIPO_ENTRY_ARRAY, TIPO_DATA = 3, 6, 1

CAMPI = [
    Campo("Data/ora - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
    Campo("Priorità", "intero", descrizione="PRIORITY syslog 0=emerg ... 7=debug"),
    Campo("Unità", "testo", descrizione="_SYSTEMD_UNIT o UNIT"),
    Campo("Identificativo syslog", "testo", descrizione="SYSLOG_IDENTIFIER"),
    Campo("Processo", "testo", ruolo="programma", descrizione="_COMM"),
    Campo("Eseguibile", "testo", ruolo="programma", descrizione="_EXE"),
    Campo("Riga di comando", "testo", ruolo="comando", descrizione="_CMDLINE"),
    Campo("PID", "intero", descrizione="_PID"),
    Campo("UID", "intero", descrizione="_UID"),
    Campo("Host", "testo", ruolo="host", descrizione="_HOSTNAME"),
    Campo("Boot ID", "testo", descrizione="_BOOT_ID", in_impronta=False),
    Campo("Trasporto", "testo", descrizione="_TRANSPORT"),
    Campo("Messaggio", "testo", ruolo="testo", descrizione="MESSAGE"),
]

# dal nome del campo del journal al nome del campo dell'hit (tipo del dato)
_MAPPA = {
    "PRIORITY": ("Priorità", int), "_SYSTEMD_UNIT": ("Unità", str), "UNIT": ("Unità", str),
    "SYSLOG_IDENTIFIER": ("Identificativo syslog", str), "_COMM": ("Processo", str),
    "_EXE": ("Eseguibile", str), "_CMDLINE": ("Riga di comando", str), "_PID": ("PID", int),
    "_UID": ("UID", int), "_HOSTNAME": ("Host", str), "_BOOT_ID": ("Boot ID", str),
    "_TRANSPORT": ("Trasporto", str), "MESSAGE": ("Messaggio", str),
}


def decomprimi_lz4(src: bytes) -> bytes:
    """Decodifica un blocco LZ4 come lo scrive systemd: 8 byte di dimensione (LE) + blocco LZ4."""
    if len(src) < 8:
        return b""
    atteso = struct.unpack_from("<Q", src, 0)[0]
    s = src[8:]
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        tok = s[i]; i += 1
        lett = tok >> 4
        if lett == 15:
            while i < n:
                b = s[i]; i += 1
                lett += b
                if b != 255:
                    break
        out += s[i:i + lett]; i += lett
        if i >= n:
            break
        off = s[i] | (s[i + 1] << 8); i += 2
        ml = (tok & 0x0F) + 4
        if (tok & 0x0F) == 15:
            while i < n:
                b = s[i]; i += 1
                ml += b
                if b != 255:
                    break
        if off == 0 or off > len(out):
            break
        inizio = len(out) - off
        for k in range(ml):                       # il match può sovrapporsi all'uscita
            out.append(out[inizio + k])
    return bytes(out[:atteso]) if atteso else bytes(out)


class Journal:
    """Un file .journal aperto in memoria (sola lettura)."""

    def __init__(self, dati: bytes):
        if dati[:8] != FIRMA:
            raise ValueError("firma del journal assente (atteso LPKSHHRH)")
        self.d = dati
        self.n = len(dati)
        self.inc = struct.unpack_from("<I", dati, 12)[0]
        self.compact = bool(self.inc & INC_COMPACT)
        self.header_size = struct.unpack_from("<Q", dati, 88)[0]
        self.n_entries = struct.unpack_from("<Q", dati, 152)[0]
        self.entry_array_offset = struct.unpack_from("<Q", dati, 176)[0]
        self.zstd_saltati = 0

    def _oggetto(self, off: int) -> tuple[int, int, int]:
        """(tipo, flag, dimensione) dell'oggetto a `off`; controlla i limiti."""
        if off <= 0 or off + 16 > self.n:
            raise ValueError(f"offset oggetto fuori dal file: {off}")
        tipo = self.d[off]
        flag = self.d[off + 1]
        size = struct.unpack_from("<Q", self.d, off + 8)[0]
        if size < 16 or off + size > self.n:
            raise ValueError(f"dimensione oggetto non valida a {off}: {size}")
        return tipo, flag, size

    def offset_entry(self):
        """Gli offset degli oggetti ENTRY, camminando la catena delle ENTRY_ARRAY (con guardia sui cicli)."""
        passo = 4 if self.compact else 8
        fmt = "<I" if self.compact else "<Q"
        visti = set()
        arr = self.entry_array_offset
        emessi = 0
        limite = self.n_entries * 4 + 1024          # sicurezza
        while arr and arr not in visti and emessi < limite:
            visti.add(arr)
            try:
                tipo, _flag, size = self._oggetto(arr)
            except ValueError:
                return
            if tipo != TIPO_ENTRY_ARRAY:
                return
            prossimo = struct.unpack_from("<Q", self.d, arr + 16)[0]
            base = arr + 24
            quanti = (size - 24) // passo
            for i in range(quanti):
                off = struct.unpack_from(fmt, self.d, base + i * passo)[0]
                if off == 0:
                    continue
                emessi += 1
                yield off
            arr = prossimo

    def leggi_entry(self, off: int):
        """(realtime_us, [offset DATA]) di un oggetto ENTRY."""
        tipo, _flag, size = self._oggetto(off)
        if tipo != TIPO_ENTRY:
            raise ValueError(f"atteso ENTRY a {off}, trovato tipo {tipo}")
        realtime = struct.unpack_from("<Q", self.d, off + 24)[0]
        passo = 4 if self.compact else 16
        fmt = "<I" if self.compact else "<Q"
        base = off + 64
        quanti = max(0, (size - 64) // passo)
        dati = []
        for i in range(quanti):
            o = struct.unpack_from(fmt, self.d, base + i * passo)[0]
            if o:
                dati.append(o)
        return realtime, dati

    def payload_data(self, off: int) -> bytes | None:
        """Il payload `CHIAVE=valore` di un oggetto DATA, decompresso se serve. None se ZSTD (saltato)."""
        tipo, flag, size = self._oggetto(off)
        if tipo != TIPO_DATA:
            raise ValueError(f"atteso DATA a {off}, trovato tipo {tipo}")
        intestazione = 56 if self.compact else 48
        inizio = off + 16 + intestazione
        if inizio > off + size:
            return b""
        grezzo = self.d[inizio:off + size]
        comp = flag & 0x07
        if comp & OBJ_ZSTD:
            self.zstd_saltati += 1
            return None
        if comp & OBJ_XZ:
            try:
                return lzma.decompress(grezzo)
            except lzma.LZMAError:
                return lzma.decompress(grezzo, format=lzma.FORMAT_ALONE)
        if comp & OBJ_LZ4:
            return decomprimi_lz4(grezzo)
        return grezzo


def _campi_da_entry(j: Journal, off: int) -> tuple[dict, int]:
    """(valori dell'hit, realtime) per l'ENTRY a `off`. Solleva per un ENTRY illeggibile."""
    realtime, data_off = j.leggi_entry(off)
    valori: dict = {}
    ist = tempo.da_epoch_us(realtime)
    if ist is not None:
        valori["Data/ora - UTC (yyyy-mm-dd)"] = ist
    for do in data_off:
        payload = j.payload_data(do)
        if not payload:
            continue
        eq = payload.find(b"=")
        if eq <= 0:
            continue
        chiave = payload[:eq].decode("latin-1")
        mappa = _MAPPA.get(chiave)
        if not mappa:
            continue
        nome, conv = mappa
        valore = payload[eq + 1:]
        if conv is int:
            s = valore.decode("latin-1", "replace").strip()
            if s.lstrip("-").isdigit():
                valori[nome] = int(s)
        else:
            testo = valore.decode("utf-8", "replace").replace("\x00", "").strip()
            if testo:
                valori[nome] = testo
    return valori, realtime


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Journal di systemd", "Nostri", CAMPI, parser="journal-systemd",
                               descrizione="Voci del journal binario di systemd (var/log/journal/**/*.journal)")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        try:
            dati = percorso.read_bytes()
            j = Journal(dati)
        except Exception as e:
            es.errore("journal illeggibile o non valido", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)
            continue
        rotti = 0
        for off in j.offset_entry():
            try:
                valori, _rt = _campi_da_entry(j, off)
                if valori:
                    es.hit(tipo, valori, sorgente_id, posizione="offset_file", scostamento=off)
            except Exception as e:
                rotti += 1
                if rotti <= 20:                    # non inondare la tabella errori
                    es.errore("voce del journal illeggibile", sorgente_id=sorgente_id,
                              dove=f"offset {off}", eccezione=e)
        if rotti > 20:
            es.avviso(f"{rotti} voci del journal illeggibili (registrate le prime 20)", sorgente_id=sorgente_id)
        if j.zstd_saltati:
            es.avviso(f"{j.zstd_saltati} payload DATA compressi con ZSTD non decodificati "
                      f"(di norma solo MESSAGE lunghi): i campi brevi della voce restano", sorgente_id=sorgente_id)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
