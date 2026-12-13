# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del journal USN di NTFS ($Extend/$UsnJrnl:$J), record versione 2 e 3.

    uv run usn.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Un hit per record del journal, senza raggruppare né scartare nulla: nome, riferimento MFT
(numero di voce e numero di sequenza) del file e della cartella madre, motivi decodificati,
attributi, origine, ora. Lo strumento di riferimento non produce questo artefatto: tipo nostro, gruppo "Nostri".

Tipo prodotto: "Journal USN".

Ingressi: il flusso $J estratto e, se c'e', il file $MFT nella stessa radice (serve solo per
leggere il numero di sequenza attuale delle voci, vedi sotto).

Parte iniziale sparsa. `estrai-sistema` non scrive gli zeri iniziali del flusso: il numero di
byte saltati e' in `estratto.scostamento` e viene sommato alla posizione nel file, cosi'
`scostamento` della posizione di ogni hit e' l'offset VERO nel flusso $J (coincide di norma
con l'USN). Per un file passato a mano (non estratto) lo scostamento e' 0.

Percorso completo. Si risolve la cartella madre in due modi, in quest'ordine:
  1. tabella `sorgente` del caso (cartelle dell'enumerazione, per numero di voce): vale solo se
     il numero di sequenza della madre nel record coincide con quello attuale della voce nel
     $MFT (le cartelle nell'enumerazione sono quelle attuali o cancellate di recente);
  2. altrimenti le cartelle ricostruite dal journal stesso (ogni record di una cartella dice il
     suo nome e la sua madre, con il numero di sequenza): vale la voce con quella sequenza.
Quando la sequenza della madre non coincide con quella attuale la voce MFT e' stata riusata
dopo l'operazione: il campo "Voce madre riusata" vale 1 e "Percorso risolto da" dice da dove
viene il percorso ("file system", "journal", "parziale", "non risolto"). Un percorso
"parziale" comincia con "?" o "<voce N>": non si e' riusciti a risalire alla radice. Il nome
di una cartella e' quello finale (dopo rinomine successive all'evento possono differire).
Senza $MFT la sequenza attuale non e' nota: la riusabilita' non si controlla (avviso).

Record. Si leggono i record V2 e V3 (riferimenti a 128 bit: si prendono i 64 bit bassi, cioe'
voce + sequenza, che bastano per NTFS). I record V4 (intervalli) sono contati e dichiarati in
un avviso, non decodificati. Il journal e' un file sparso con zone a zero: si saltano. Un
record con intestazione incoerente non ferma la lettura: si riparte all'8 byte successivo e
la zona e' registrata tra gli avvisi.

Date: la fonte e' FILETIME UTC. Nessun campo in ora locale.
Limiti: non e' una cronologia completa (il journal e' circolare: ha solo gli ultimi
eventi); il percorso e' quello attuale delle cartelle; niente raggruppamento delle operazioni.
"""
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
TIPO = "Journal USN"
MASCHERA_VOCE = 0xFFFFFFFFFFFF

MOTIVI = [
    (0x1, "DATA_OVERWRITE"), (0x2, "DATA_EXTEND"), (0x4, "DATA_TRUNCATION"),
    (0x10, "NAMED_DATA_OVERWRITE"), (0x20, "NAMED_DATA_EXTEND"), (0x40, "NAMED_DATA_TRUNCATION"),
    (0x100, "FILE_CREATE"), (0x200, "FILE_DELETE"), (0x400, "EA_CHANGE"), (0x800, "SECURITY_CHANGE"),
    (0x1000, "RENAME_OLD_NAME"), (0x2000, "RENAME_NEW_NAME"), (0x4000, "INDEXABLE_CHANGE"),
    (0x8000, "BASIC_INFO_CHANGE"), (0x10000, "HARD_LINK_CHANGE"), (0x20000, "COMPRESSION_CHANGE"),
    (0x40000, "ENCRYPTION_CHANGE"), (0x80000, "OBJECT_ID_CHANGE"), (0x100000, "REPARSE_POINT_CHANGE"),
    (0x200000, "STREAM_CHANGE"), (0x400000, "TRANSACTED_CHANGE"), (0x800000, "INTEGRITY_CHANGE"),
    (0x80000000, "CLOSE"),
]
ATTRIBUTI = [
    (0x1, "READONLY"), (0x2, "HIDDEN"), (0x4, "SYSTEM"), (0x10, "DIRECTORY"), (0x20, "ARCHIVE"),
    (0x40, "DEVICE"), (0x80, "NORMAL"), (0x100, "TEMPORARY"), (0x200, "SPARSE_FILE"),
    (0x400, "REPARSE_POINT"), (0x800, "COMPRESSED"), (0x1000, "OFFLINE"),
    (0x2000, "NOT_CONTENT_INDEXED"), (0x4000, "ENCRYPTED"), (0x8000, "INTEGRITY_STREAM"),
    (0x10000, "VIRTUAL"), (0x20000, "NO_SCRUB_DATA"),
]
ORIGINI = [(0x1, "DATA_MANAGEMENT"), (0x2, "AUXILIARY_DATA"), (0x4, "REPLICATION_MANAGEMENT"), (0x8, "CLIENT_ORIGIN")]

CAMPI = [
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Percorso completo", "testo", ruolo="percorso", in_impronta=False,
          descrizione="percorso della cartella madre (risolto dal file system o dal journal) + nome"),
    Campo("Motivi", "testo", descrizione="motivi dell'operazione decodificati, separati da ' | '"),
    Campo("Data/Ora - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
    Campo("USN", "intero", descrizione="Update Sequence Number: di norma l'offset del record nel flusso $J"),
    Campo("MFT Record Number", "intero", descrizione="numero di voce MFT del file"),
    Campo("MFT Sequence Number", "intero", descrizione="numero di sequenza del file"),
    Campo("Parent MFT Record Number", "intero", descrizione="numero di voce MFT della cartella madre"),
    Campo("Parent MFT Sequence Number", "intero", descrizione="numero di sequenza della cartella madre"),
    Campo("Attributi del file", "testo"),
    Campo("Motivi (esadecimale)", "testo"),
    Campo("Origine", "testo", descrizione="Source Info decodificato; vuoto = operazione dell'utente o di un'applicazione"),
    Campo("Versione del record", "intero"),
    Campo("Voce madre riusata", "intero", in_impronta=False,
          descrizione="1 = la sequenza della madre nel record non coincide con quella attuale della voce MFT; 0 = coincide"),
    Campo("Percorso risolto da", "testo", in_impronta=False, descrizione="file system | journal | parziale | non risolto"),
]


def decodifica(valore: int, tabella) -> str:
    nomi = [n for bit, n in tabella if valore & bit]
    resto = valore & ~sum(b for b, _ in tabella)
    if resto:
        nomi.append(f"0x{resto:X}")
    return " | ".join(nomi)


_NON_ZERO = re.compile(rb"[^\x00]")


def leggi_record(dati: bytes, inizio: int = 0, avvisi: list | None = None):
    """Itera sui record di un blocco di byte del journal: (offset, dict di valori grezzi).

    Salta gli zeri; un'intestazione incoerente fa avanzare di 8 byte (e conta una zona).
    I record V4 sono saltati e contati in avvisi (chiave 'v4'). Funzione pura, senza database.
    Restituisce anche, per ogni record, l'offset dopo la fine nel dizionario ('fine').
    """
    i, fine = inizio, len(dati)
    while i + 56 <= fine:
        m = _NON_ZERO.search(dati, i)
        if not m:
            return
        i = m.start() & ~7
        if i + 56 > fine:
            return
        rl, maggiore, minore = struct.unpack_from("<IHH", dati, i)
        if rl < 56 or rl > 4096 or rl % 8 or maggiore not in (2, 3, 4):
            if avvisi is not None:
                avvisi.append(("incoerente", i))
            i += 8
            continue
        if i + rl > fine:
            yield i, {"troncato": True}
            return
        try:
            if maggiore == 2:
                rif, madre, usn, ts, motivo, origine, sec, attr, nl, no = struct.unpack_from("<QQqQIIIIHH", dati, i + 8)
                voce, seq = rif & MASCHERA_VOCE, rif >> 48
                voce_m, seq_m = madre & MASCHERA_VOCE, madre >> 48
                base = 60
            elif maggiore == 3:
                rif = int.from_bytes(dati[i + 8:i + 24], "little")
                madre = int.from_bytes(dati[i + 24:i + 40], "little")
                usn, ts, motivo, origine, sec, attr, nl, no = struct.unpack_from("<qQIIIIHH", dati, i + 40)
                voce, seq = rif & MASCHERA_VOCE, (rif >> 48) & 0xFFFF
                voce_m, seq_m = madre & MASCHERA_VOCE, (madre >> 48) & 0xFFFF
                base = 76
            else:
                if avvisi is not None:
                    avvisi.append(("v4", i))
                i += rl
                continue
            if no < base or no + nl > rl:
                raise ValueError("offset o lunghezza del nome fuori dal record")
            nome = dati[i + no:i + no + nl].decode("utf-16-le", "replace")
        except Exception:
            if avvisi is not None:
                avvisi.append(("incoerente", i))
            i += 8
            continue
        yield i, {"versione": maggiore, "voce": voce, "seq": seq, "voce_madre": voce_m, "seq_madre": seq_m,
                  "usn": usn, "ts": ts, "motivo": motivo, "origine": origine, "attributi": attr,
                  "nome": nome, "fine": i + rl}
        i += rl


def sequenze_mft(percorso_mft: Path) -> dict[int, tuple[int, int]]:
    """Dal $MFT: numero di voce -> (sequenza attuale, flag 1=in uso 2=cartella). Solo intestazioni."""
    out: dict[int, tuple[int, int]] = {}
    with open(percorso_mft, "rb") as f:
        prima = f.read(1024)
        dim = struct.unpack_from("<I", prima, 0x1C)[0] if prima[:4] == b"FILE" else 1024
        if dim not in (1024, 4096):
            dim = 1024
        f.seek(0)
        n = 0
        while True:
            blocco = f.read(dim * 4096)
            if not blocco:
                break
            for k in range(0, len(blocco) - 0x18, dim):
                if blocco[k:k + 4] == b"FILE":
                    seq = struct.unpack_from("<H", blocco, k + 0x10)[0]
                    flag = struct.unpack_from("<H", blocco, k + 0x16)[0]
                    out[n + k // dim] = (seq, flag)
            n += len(blocco) // dim
    return out


class Risolutore:
    """Percorsi completi delle cartelle madri, da sorgente (file system) e dal journal."""

    def __init__(self, cartelle_fs: dict[int, str], seq_mft: dict[int, tuple[int, int]],
                 dal_journal: dict[tuple[int, int], tuple[str, int, int]]):
        self.fs, self.seq_mft, self.jr = cartelle_fs, seq_mft, dal_journal
        self.cache: dict[tuple[int, int], tuple[str, str, int]] = {}

    def cartella(self, voce: int, seq: int, profondita: int = 0) -> tuple[str, str, int]:
        """(percorso, origine, riusata) della cartella con quel riferimento."""
        chiave = (voce, seq)
        if chiave in self.cache:
            return self.cache[chiave]
        if voce == 5:
            r = ("", "file system", 0)
        else:
            attuale = self.seq_mft.get(voce)
            riusata = int(attuale is not None and attuale[0] != seq)
            if not self.seq_mft:
                riusata = None
            r = None
            if (attuale is not None and attuale[0] == seq) or not self.seq_mft:
                if voce in self.fs:
                    r = (self.fs[voce], "file system", riusata)
            if r is None and chiave in self.jr and profondita < 64:
                nome, vm, sm = self.jr[chiave]
                sopra, orig, _ = self.cartella(vm, sm, profondita + 1)
                if orig in ("non risolto", "parziale"):
                    r = (f"{sopra}/{nome}" if sopra else f"?/{nome}", "parziale", riusata)
                else:
                    r = (f"{sopra}/{nome}" if sopra else nome, "journal", riusata)
            if r is None:
                r = (f"<voce {voce}>", "non risolto", riusata)
        self.cache[chiave] = r
        return r


def costruisci_dal_journal(dati: bytes) -> dict[tuple[int, int], tuple[str, int, int]]:
    """Cartelle viste nel journal: (voce, sequenza) -> (nome, voce madre, sequenza madre). Vince l'ultimo record."""
    out: dict[tuple[int, int], tuple[str, int, int]] = {}
    for _, r in leggi_record(dati):
        if r.get("troncato"):
            continue
        if r["attributi"] & 0x10 and not (r["motivo"] & 0x1000):      # il nome nuovo, non quello vecchio
            out[(r["voce"], r["seq"])] = (r["nome"], r["voce_madre"], r["seq_madre"])
    return out


def trova_mft(percorso_usn: Path, file: list[Path]) -> Path | None:
    for f in file:
        if f.name.lower() == "$mft":
            return f
    for radice in (percorso_usn.parent.parent, percorso_usn.parent):
        c = radice / "$MFT"
        if c.is_file():
            return c
    return None


def cartelle_da_sorgente(caso, padre_id, copia_shadow) -> dict[int, str]:
    """Voce -> percorso per le cartelle della partizione (tabella sorgente)."""
    out: dict[int, str] = {}
    if padre_id is None:
        return out
    cur = caso.db.execute(
        "SELECT voce, percorso FROM sorgente WHERE tipo='cartella' AND padre_id=? AND copia_shadow IS ? AND voce IS NOT NULL",
        (padre_id, copia_shadow))
    for voce, percorso in cur:
        if percorso is not None and voce not in out:
            out[voce] = percorso.strip("/")
    return out


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo(TIPO, "Nostri", CAMPI, parser="usn",
                               descrizione="Journal USN di NTFS: un hit per record (creazioni, cancellazioni, rinomine, modifiche)")
    # `file` ha solo il journal; $MFT è dichiarato `ausiliari` in parser.toml (args.ausiliari)
    ausiliari = list(getattr(args, "ausiliari", []))
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            dati = percorso.read_bytes()
        except Exception as e:
            es.errore("journal illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        riga = caso.db.execute("SELECT scostamento FROM estratto WHERE sorgente_id=?", (sid,)).fetchone()
        scost = riga[0] if riga else 0
        info = caso.info_sorgente(sid)
        padre = info["padre_id"] if info is not None else None
        fs = cartelle_da_sorgente(caso, padre, args.copia_shadow)
        mft = trova_mft(percorso, ausiliari)
        seq_mft: dict = {}
        if mft is not None:
            try:
                seq_mft = sequenze_mft(mft)
            except Exception as e:
                es.errore("$MFT illeggibile: sequenza attuale delle voci non nota", sorgente_id=sid, dove=mft.name, eccezione=e)
        else:
            es.avviso("$MFT non trovato accanto al journal: la riusabilita' delle voci madri non si controlla", sorgente_id=sid)
        if not fs:
            es.avviso("nessuna cartella nella tabella sorgente: percorsi ricostruiti solo dal journal", sorgente_id=sid)
        ris = Risolutore(fs, seq_mft, costruisci_dal_journal(dati))
        zone: list = []
        n = 0
        for off, r in leggi_record(dati, 0, zone):
            if r.get("troncato"):
                es.avviso(f"ultimo record troncato a offset {off + scost}", sorgente_id=sid)
                break
            try:
                sopra, orig, riusata = ris.cartella(r["voce_madre"], r["seq_madre"])
                nome = r["nome"]
                v = {
                    "Nome del file": nome,
                    "Percorso completo": f"{sopra}/{nome}" if sopra else nome,
                    "Motivi": decodifica(r["motivo"], MOTIVI),
                    "Data/Ora - UTC (yyyy-mm-dd)": tempo.da_filetime(r["ts"]),
                    "USN": r["usn"],
                    "MFT Record Number": r["voce"], "MFT Sequence Number": r["seq"],
                    "Parent MFT Record Number": r["voce_madre"], "Parent MFT Sequence Number": r["seq_madre"],
                    "Attributi del file": decodifica(r["attributi"], ATTRIBUTI),
                    "Motivi (esadecimale)": f"0x{r['motivo']:08X}",
                    "Origine": decodifica(r["origine"], ORIGINI),
                    "Versione del record": r["versione"],
                    "Voce madre riusata": riusata,
                    "Percorso risolto da": orig,
                }
                es.hit(tipo, v, sid, posizione="offset_file", scostamento=off + scost)
                n += 1
            except Exception as e:
                es.errore("record USN non registrabile", sorgente_id=sid, dove=f"offset {off + scost}", eccezione=e)
        incoerenti = [o for k, o in zone if k == "incoerente"]
        v4 = [o for k, o in zone if k == "v4"]
        if incoerenti:
            es.avviso(f"{len(incoerenti)} zone con intestazione incoerente saltate (prima a offset {incoerenti[0] + scost})",
                      sorgente_id=sid)
        if v4:
            es.avviso(f"{len(v4)} record versione 4 (intervalli) non decodificati", sorgente_id=sid)
        es.nota = f"{n} record; scostamento iniziale sparso {scost} byte"


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
