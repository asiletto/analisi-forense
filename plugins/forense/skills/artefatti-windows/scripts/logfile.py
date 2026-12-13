# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del $LogFile di NTFS: creazioni, cancellazioni, rinomine, spostamenti e modifiche.

    uv run logfile.py --caso CASO --ingresso CASO/estratti/P3

Tipo prodotto (nome e campi dello strumento di riferimento): "$LogFile Analysis". Un hit per operazione ricostruita su un
file, con nome, riferimento MFT, cartella madre, le quattro date del $FILE_NAME prima e dopo,
gli USN e l'LSN iniziale.

Come funziona (implementazione propria, scritta dal formato; non e' una copia di altri strumenti):
 1. Le pagine di log (RCRD, 4096 byte, a partire dalla quinta; le prime quattro sono le pagine di
    riavvio e il loro doppione) hanno le correzioni di fine settore applicate. Il $LogFile e' circolare:
    l'LSN di un record codifica il suo offset (offset = LSN x 8 modulo la dimensione del file), e
    questo permette di riconoscere con certezza l'inizio di ogni record. Un record che passa nella
    pagina successiva e' ricomposto togliendo le intestazioni di pagina; se la pagina successiva
    appartiene a un altro giro del log (LSN piu' basso) il record e' scartato.
 2. I record sono raggruppati per transazione: dal primo record con un dato identificativo di
    transazione fino al ForgetTransaction (operazione 27). L'LSN del primo record e' lo "Starting LSN".
 3. In ogni transazione, per ogni file (numero di record MFT) si raccolgono: voci di indice del
    $FILE_NAME aggiunte (operazioni 12/14, nei dati di redo) o tolte (13/15, nei dati di undo); creazione
    del record MFT (operazione 2) e sua deallocazione (3); i record del journal USN scritti nel
    flusso $J (operazione 8, record USN v2 nei dati di redo).
       - record creato + nome aggiunto            -> Create
       - record deallocato + nome tolto           -> Delete
       - nome tolto + nome aggiunto, stessa cartella    -> Rename
       - nome tolto + nome aggiunto, altra cartella     -> Move
       - solo record USN con motivo DATA_EXTEND o DATA_TRUNCATION da soli (nessuna delle precedenti)  -> Modify
    I valori "Original ..." vengono dalla voce tolta, "Current ..." dalla voce aggiunta. Il nome breve
    (8.3) e' la voce con namespace DOS. "Update Sequence Numbers" sono gli USN dei record del journal
    della transazione per quel file e "Event Date/Time" e' l'ora del primo di essi (lo strumento di riferimento fa lo stesso:
    la data dell'evento e' quella del record USN, non quella delle date del file).
 4. "MFT Reference Number" = (numero di sequenza << 48) | numero di record, come nello strumento di riferimento.

Limiti dichiarati:
 - Copre solo il periodo contenuto nel log (nel caso di prova poche ore prima dell'acquisizione).
 - Una transazione che comincia prima del primo record conservato, o non ha ancora il ForgetTransaction
   quando il log finisce, e' elaborata cosi' com'e' (puo' mancare una parte: es. un Create senza Init).
 - Non si interpretano gli aggiornamenti dei dati dei file (operazioni 7, 8 sul contenuto, 21/22 sui bitmap),
   ne' le modifiche di attributi risolvibili solo con l'$MFT: una modifica si riconosce solo se la
   transazione contiene un record USN del file.
 - Le transazioni che toccano piu' file producono un hit per file.
 - Date: FILETIME UTC. Nessun campo in ora locale.
Le differenze rispetto al conteggio dello strumento di riferimento (che e' un programma chiuso) sono descritte in
references/ntfs-sistema.md.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
PAGINA = 4096
MASCHERA = 0xFFFFFFFFFFFF
UTC = " - UTC (yyyy-mm-dd)"

OP_INIT, OP_DEALLOC = 2, 3
OP_AGGIUNGI = (12, 14)
OP_TOGLI = (13, 15)
OP_USN = 8
OP_FORGET = 27
OP_COMMIT = 26
OP_CHECKPOINT = (29, 30, 31, 32)   # AttributeTable, AttributeNames, DirtyPageTable, TransactionTable
MOTIVI_MODIFICA = (0x2, 0x4)          # DATA_EXTEND o DATA_TRUNCATION, da soli: la sola scelta dello strumento di riferimento verificata sui dati

CAMPI = [
    Campo("File Operation", "testo"),
    Campo("Event Date/Time" + UTC, "data", ruolo="data_evento"),
    Campo("MFT Record Number", "intero"),
    Campo("MFT Reference Number", "intero"),
    Campo("Update Sequence Numbers", "testo"),
    Campo("Starting LSN", "intero"),
    Campo("Original Short File Name", "testo", ruolo="nome_file"),
    Campo("Original File Name", "testo", ruolo="nome_file"),
    Campo("Original MFT Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("Original Created Date/Time" + UTC, "data", ruolo="data_creazione"),
    Campo("Original Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("Original Accessed Date/Time" + UTC, "data", ruolo="data_accesso"),
    Campo("Original Parent MFT Record Number", "intero"),
    Campo("Original Parent MFT Reference Number", "intero"),
    Campo("Current Short File Name", "testo", ruolo="nome_file"),
    Campo("Current File Name", "testo", ruolo="nome_file"),
    Campo("Current MFT Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("Current Created Date/Time" + UTC, "data", ruolo="data_creazione"),
    Campo("Current Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("Current Accessed Date/Time" + UTC, "data", ruolo="data_accesso"),
    Campo("Current Parent MFT Record Number", "intero"),
    Campo("Current Parent MFT Reference Number", "intero"),
    Campo("Transazione incompleta", "intero", in_impronta=False,
          descrizione="1 = la transazione non ha il ForgetTransaction (il log finisce prima) o comincia prima del primo record"),
]


# ----------------------------------------------------------------------------- pagine e record

def pagine_valide(dati: bytes):
    """Itera (numero di pagina, pagina con correzioni applicate, LSN di intestazione) per le pagine RCRD valide."""
    for p in range(4, len(dati) // PAGINA):
        pg = bytearray(dati[p * PAGINA:(p + 1) * PAGINA])
        if pg[:4] != b"RCRD":
            continue
        uo, uc = struct.unpack_from("<HH", pg, 4)
        if uc < 2 or uo + 2 * uc > PAGINA:
            continue
        if any(pg[i * 512 - 2:i * 512] != pg[uo:uo + 2] for i in range(1, uc)):
            continue                                         # correzioni incoerenti: pagina non finita di scrivere
        for i in range(1, uc):
            pg[i * 512 - 2:i * 512] = pg[uo + 2 * i:uo + 2 * i + 2]
        yield p, pg, struct.unpack_from("<Q", pg, 8)[0]


def leggi_record_log(dati: bytes):
    """Tutti i record LFS del log, ordinati per LSN: (lsn, byte del record, offset nel file). Funzione pura."""
    size = len(dati)
    pagine = {p: (pg, lsn) for p, pg, lsn in pagine_valide(dati)}
    n_pagine = size // PAGINA
    out = []
    pending = None                       # (lsn, offset, bytearray, mancanti)
    for p in range(4, n_pagine):
        if p not in pagine:
            pending = None
            continue
        pg, plsn = pagine[p]
        pos = 0x40
        if pending is not None:
            lsn, off, buf, need = pending
            if plsn < lsn:
                pending = None                               # pagina di un altro giro: il record e' troncato
            else:
                take = min(need, PAGINA - 0x40)
                buf += pg[0x40:0x40 + take]
                need -= take
                if need > 0:
                    pending = (lsn, off, buf, need)
                    continue
                out.append((lsn, bytes(buf), off))
                pending = None
                pos = (0x40 + take + 7) & ~7
        while pos + 0x30 <= PAGINA:
            this, _prev, _und, dl, _cs, _ci, rt, _tid, _fl = struct.unpack_from("<QQQIHHIIH", pg, pos)
            if (this * 8) % size != p * PAGINA + pos or rt not in (1, 2) or dl > 0x40000:
                pos += 8
                continue
            totale = 0x30 + dl
            if pos + totale <= PAGINA:
                out.append((this, bytes(pg[pos:pos + totale]), p * PAGINA + pos))
                pos = (pos + totale + 7) & ~7
            else:
                prima = bytearray(pg[pos:PAGINA])
                pending = (this, p * PAGINA + pos, prima, totale - len(prima))
                break
    out.sort(key=lambda r: r[0])
    return out


def decodifica_record(b: bytes) -> dict | None:
    """Un record LFS di tipo cliente -> campi del record NTFS; None per i record di riavvio o troppo corti."""
    if len(b) < 0x30:
        return None
    this, prev, _und, dl, _cs, _ci, rt, tid, _fl = struct.unpack_from("<QQQIHHIIH", b, 0)
    if rt != 1 or dl < 0x20 or 0x30 + dl > len(b):
        return None
    cd = b[0x30:0x30 + dl]
    ro, uo, roff, rlen, uoff, ulen, ta, lcns, rec_off, att_off, cbo, _res, vcn = struct.unpack_from("<HHHHHHHHHHHHQ", cd, 0)
    return {"lsn": this, "tid": tid, "ro": ro, "uo": uo, "ta": ta, "vcn": vcn, "cbo": cbo,
            "redo": bytes(cd[roff:roff + rlen]), "undo": bytes(cd[uoff:uoff + ulen])}


# ----------------------------------------------------------------------------- strutture NTFS

def voce_indice(dati: bytes) -> dict | None:
    """Una voce di indice di $FILE_NAME (file reference, lunghezza, chiave) -> dizionario; None se non lo e'."""
    if len(dati) < 16 + 66:
        return None
    rif, lung, lung_chiave, _fl = struct.unpack_from("<QHHH", dati, 0)
    if lung_chiave < 66 or lung > len(dati) + 8 or lung < 16 + lung_chiave:
        return None
    madre, c, m, mm, a, _alloc, _reale, _flag, _rip, nl, ns = struct.unpack_from("<Q4QQQIIBB", dati, 16)
    if 16 + 66 + 2 * nl > len(dati) or nl == 0 or ns > 3:
        return None
    nome = dati[16 + 66:16 + 66 + 2 * nl].decode("utf-16-le", "replace")
    return {"rec": rif & MASCHERA, "seq": rif >> 48, "madre": madre & MASCHERA, "madre_seq": madre >> 48,
            "madre_rif": madre, "rif": rif, "date": (c, m, mm, a), "ns": ns, "nome": nome}


def record_usn(dati: bytes):
    """Record USN v2 concatenati in un blocco di redo (operazione 8): itera dizionari."""
    pos = 0
    while pos + 60 <= len(dati):
        rl, mag, mino = struct.unpack_from("<IHH", dati, pos)
        if mag != 2 or mino != 0 or rl < 60 or rl % 8 or pos + rl > len(dati):
            return
        rif, madre, usn, ts, motivo, _o, _s, attr, nl, no = struct.unpack_from("<QQqQIIIIHH", dati, pos + 8)
        if no != 60 or 60 + nl > rl:
            return
        yield {"rec": rif & MASCHERA, "seq": rif >> 48, "madre": madre & MASCHERA, "madre_seq": madre >> 48,
               "usn": usn, "ts": ts, "motivo": motivo, "nome": dati[pos + 60:pos + 60 + nl].decode("utf-16-le", "replace")}
        pos += rl


def numero_record_da_posizione(r: dict, cluster: int = 4096, record: int = 1024) -> int:
    """Numero di record MFT scritto da un'operazione sul $MFT: VCN x (cluster/record) + blocco da 512 byte."""
    return r["vcn"] * (cluster // record) + (r["cbo"] * 512) // record


# ----------------------------------------------------------------------------- transazioni

def raggruppa(record):
    """Itera (record della transazione, completa) con i record LFS decodificati in ordine di LSN."""
    aperte: dict[int, list] = {}
    for _lsn, b, _off in record:
        r = decodifica_record(b)
        if r is None:
            continue
        if r["ro"] in OP_CHECKPOINT:                       # tabelle scritte dai punti di controllo: non appartengono alla transazione
            continue
        aperte.setdefault(r["tid"], []).append(r)
        if r["ro"] in (OP_FORGET, OP_COMMIT):
            yield aperte.pop(r["tid"]), True
    for gruppo in aperte.values():
        yield gruppo, False


def operazioni(gruppo, cluster=4096, record=1024):
    """Le operazioni su file di una transazione -> elenco di dizionari {op, rec, ...}."""
    per_file: dict[int, dict] = {}

    def f(rec):
        return per_file.setdefault(rec, {"init": False, "dealloc": False, "agg": [], "tol": [], "usn": []})
    for r in gruppo:
        if r["ro"] == OP_INIT and len(r["redo"]) >= 0x30 and r["redo"][:4] == b"FILE":
            f(struct.unpack_from("<I", r["redo"], 0x2C)[0])["init"] = True
        elif r["ro"] == OP_DEALLOC:
            f(numero_record_da_posizione(r, cluster, record))["dealloc"] = True
        elif r["ro"] in OP_AGGIUNGI:
            e = voce_indice(r["redo"])
            if e:
                f(e["rec"])["agg"].append(e)
        elif r["ro"] in OP_TOGLI:
            e = voce_indice(r["undo"])
            if e:
                f(e["rec"])["tol"].append(e)
        elif r["ro"] == OP_USN:
            for u in record_usn(r["redo"]):
                f(u["rec"])["usn"].append(u)
    out = []
    for rec, d in per_file.items():
        agg, tol = d["agg"], d["tol"]
        if d["init"] and agg:
            out.append(("Create", rec, None, agg, d["usn"]))
        if d["dealloc"] and tol:
            out.append(("Delete", rec, tol, None, d["usn"]))
        if not d["init"] and not d["dealloc"] and agg and tol:
            vecchia = {e["madre"] for e in tol}
            nuova = {e["madre"] for e in agg}
            out.append(("Move" if vecchia != nuova else "Rename", rec, tol, agg, d["usn"]))
        if not (d["init"] or d["dealloc"] or agg or tol) and any(u["motivo"] in MOTIVI_MODIFICA for u in d["usn"]):
            out.append(("Modify", rec, None, None, d["usn"]))
    return out


def nomi(voci):
    """(nome lungo, nome breve, voce principale) di un gruppo di voci di indice dello stesso file."""
    lungo = next((e for e in voci if e["ns"] in (1, 3, 0)), None)
    breve = next((e for e in voci if e["ns"] == 2), None)
    principale = lungo or breve
    return (lungo["nome"] if lungo else None), (breve["nome"] if breve else None), principale


def valori_hit(op, rec, tol, agg, usn, lsn_iniziale, completa):
    """Dizionario dei campi dell'hit per un'operazione ricostruita."""
    v = {"File Operation": op, "MFT Record Number": rec, "Starting LSN": lsn_iniziale,
         "Transazione incompleta": 0 if completa else 1}
    ordinati = sorted(usn, key=lambda u: u["usn"])
    if ordinati:
        v["Update Sequence Numbers"] = ",".join(str(u["usn"]) for u in ordinati)
        v["Event Date/Time" + UTC] = tempo.da_filetime(ordinati[0]["ts"])
    seq = None
    for prefisso, voci in (("Original", tol), ("Current", agg)):
        if not voci:
            continue
        lungo, breve, pr = nomi(voci)
        if pr is None:
            continue
        seq = pr["seq"]
        v[prefisso + " File Name"] = lungo
        v[prefisso + " Short File Name"] = breve
        c, m, mm, a = pr["date"]
        v[prefisso + " Created Date/Time" + UTC] = tempo.da_filetime(c)
        v[prefisso + " Modified Date/Time" + UTC] = tempo.da_filetime(m)
        v[prefisso + " MFT Modified Date/Time" + UTC] = tempo.da_filetime(mm)
        v[prefisso + " Accessed Date/Time" + UTC] = tempo.da_filetime(a)
        v[prefisso + " Parent MFT Record Number"] = pr["madre"]
        v[prefisso + " Parent MFT Reference Number"] = pr["madre_rif"]
    if op == "Modify" and ordinati:                     # nome e madre vengono dal record USN
        u = ordinati[-1]
        v["Current File Name"] = u["nome"]
        v["Current Parent MFT Record Number"] = u["madre"]
        v["Current Parent MFT Reference Number"] = u["madre"] | (u["madre_seq"] << 48)
        seq = u["seq"]
    if seq is None and ordinati:
        seq = ordinati[0]["seq"]
    if seq is not None:
        v["MFT Reference Number"] = rec | (seq << 48)
    return v


def analizza(dati: bytes, cluster=4096, record=1024):
    """Dal contenuto del $LogFile agli hit: itera (dizionario dei valori, offset del primo record). Funzione pura."""
    records = leggi_record_log(dati)
    offset_di = {lsn: off for lsn, _b, off in records}
    for gruppo, completa in raggruppa(records):
        for op, rec, tol, agg, usn in operazioni(gruppo, cluster, record):
            v = valori_hit(op, rec, tol, agg, usn, gruppo[0]["lsn"], completa)
            yield v, offset_di.get(gruppo[0]["lsn"])


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("$LogFile Analysis", "Operating System", CAMPI, parser="logfile",
                               descrizione="Operazioni sui file ricostruite dal giornale NTFS: creazioni, cancellazioni, rinomine, spostamenti")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            dati = percorso.read_bytes()
        except Exception as e:
            es.errore("$LogFile illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        if dati[:4] not in (b"RSTR", b"RCRD") or len(dati) < 8 * PAGINA:
            es.errore("non e' un $LogFile (firma o dimensione)", sorgente_id=sid, dove=percorso.name)
            continue
        cluster, record = 4096, 1024
        info = caso.info_sorgente(sid)
        if info is not None and info["padre_id"] is not None:
            r = caso.db.execute("SELECT byte_cluster FROM partizione WHERE sorgente_id=?", (info["padre_id"],)).fetchone()
            if r and r[0]:
                cluster = int(r[0])
        n = 0
        try:
            for v, off in analizza(dati, cluster, record):
                try:
                    es.hit(tipo, v, sid, posizione="offset_file", scostamento=off)
                    n += 1
                except Exception as e:
                    es.errore("operazione non registrabile", sorgente_id=sid, dove=f"LSN {v.get('Starting LSN')}", eccezione=e)
        except Exception as e:
            es.errore("analisi del $LogFile interrotta", sorgente_id=sid, dove=percorso.name, eccezione=e)
        if n == 0:
            es.avviso("nessuna operazione ricostruita (log vuoto o formato non riconosciuto)", sorgente_id=sid)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
