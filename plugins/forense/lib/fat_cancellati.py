"""Volumi FAT12/16/32 ed exFAT (chiavette USB, schede SD, partizioni EFI): date e file cancellati.

Due cose che `fls`/`icat` da soli non dicono e che qui si correggono:

1. LE DATE. `fls -m` gira con TZ=UTC, ma un file system FAT scrive ORA LOCALE del dispositivo (senza fuso,
   risoluzione 2 s; la data di accesso ha solo il giorno). `fls` le stampa comunque "come se fossero UTC".
   exFAT ha invece, per ogni data, un byte di scostamento dall'UTC (bit 7 = valido, 7 bit con segno in passi di
   15 minuti): The Sleuth Kit lo IGNORA, quindi si rilegge dalla voce di cartella.
   Regole di `normalizza_date`:
     - exFAT con scostamento valido: UTC = valore scritto - scostamento (nessun fuso necessario);
     - FAT, o exFAT senza scostamento: ora locale. Con il fuso del caso (`--fuso`, o ricavato dal registro) si
       converte in UTC; SENZA fuso le colonne `*_utc` restano vuote (mai ora locale spacciata per UTC) e il valore
       originale sta negli attributi `creato_locale`, `modificato_locale`, `accesso_locale`, con un avviso.
       Rilanciando `enumera` dopo aver impostato il fuso, le colonne si completano.
   L'attributo `data_fs` di ogni voce dice com'è stata trattata: `utc-exfat`, `locale-convertita`, `locale`.

2. I FILE CANCELLATI. Su FAT la voce di cartella cancellata conserva il cluster iniziale e la dimensione, ma la
   catena nella FAT è azzerata. `icat` (con o senza `-r`: l'esito è identico, verificato) legge il file assumendo
   cluster contigui e SALTANDO quelli oggi allocati ad altri file. Il contenuto è quindi una congettura:
   `analizza_cancellati` la valuta con `istat` (settori che `icat` leggerebbe) e `blkstat` (il primo è allocato?)
   e scrive nell'attributo `fat_affidabilita` (Alta / Media / Bassa) e `fat_motivo`:
     - Bassa: il cluster iniziale è allocato a un altro file; oppure `icat` trova meno settori della dimensione
       (i cluster seguenti sono occupati); oppure l'intervallo contiguo si sovrappone a quello di un altro file
       cancellato (frammento perso o cluster riusato). La voce passa a `cancellato = 2`: i parser di formato in
       flusso NON la leggono (il contenuto potrebbe essere di un altro file) e un avviso lo dice;
     - Media: file di più cluster il cui contiguo è libero ("continuità assunta": se era frammentato e il buco è
       libero non è distinguibile) oppure con salti su cluster allocati (frammentazione presunta);
     - Alta: un solo cluster (nulla da congetturare).
   Limite: un cluster liberato e poi riscritto da un file a sua volta cancellato non si riconosce dal solo file
   system; resta la verifica sul contenuto (firma, struttura, hash).
"""
from __future__ import annotations

import datetime as _dt
import re
import struct
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable

import immagine
import tempo

ATTR_DATA = "data_fs"
ATTR_AFFIDABILITA = "fat_affidabilita"
ATTR_MOTIVO = "fat_motivo"
_COLONNE_DATA = (("creato_utc", "creato_locale"), ("modificato_utc", "modificato_locale"),
                 ("accesso_utc", "accesso_locale"))


def tipo_fat(file_system: str | None) -> str | None:
    """'fat' (FAT12/16/32), 'exfat' o None dal nome del file system (come lo scrive fsstat)."""
    fs = (file_system or "").strip().upper()
    if fs == "EXFAT":
        return "exfat"
    if fs in ("FAT12", "FAT16", "FAT32", "FAT"):
        return "fat"
    return None


# --------------------------------------------------------------------------- date

def scostamento_exfat(byte: int) -> int | None:
    """Minuti di scostamento dall'UTC di un byte `UtcOffset` exFAT (bit 7 = valido, 7 bit con segno, passi di 15 min)."""
    if not byte & 0x80:
        return None
    v = byte & 0x7F
    if v & 0x40:
        v -= 0x80
    return v * 15


def primo_settore_dati_exfat(testo_fsstat: str) -> int | None:
    """Primo settore del Cluster Heap di un volume exFAT (da `fsstat`), relativo al volume."""
    m = re.search(r"Cluster Heap:\s*(\d+)\s*-\s*\d+", testo_fsstat)
    return int(m.group(1)) if m else None


def posizione_voce_exfat(voce: int, primo_dati: int, byte_settore: int = 512) -> tuple[int, int]:
    """(settore relativo al volume, scostamento in byte) della voce di cartella `voce` (numero di inode di TSK, che su exFAT
    indica la voce 0x85/0x05 "file" del gruppo di voci; la voce 0x83 dell'etichetta, prima della radice, è la 691 se la radice
    comincia a 4139 con area dati a 4096)."""
    n = (voce - 3) * 32          # verificato: l'inode TSK di una voce exFAT è l'indice della sua voce 0x85/0x05 + 3 rispetto all'area dati
    return primo_dati + n // byte_settore, n % byte_settore


def _scosta(testo: str, minuti: int) -> str:
    d = _dt.datetime.strptime(testo[:19], "%Y-%m-%dT%H:%M:%S") - _dt.timedelta(minutes=minuti)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".000000Z"


def converti_data(valore: str | None, minuti: int | None, fuso: str | None) -> tuple[str | None, str | None]:
    """Una data di `fls -m` (ora locale presa per UTC) -> (valore UTC o None, originale locale o None).

    `minuti` = scostamento exFAT dichiarato (None = non dichiarato). Con scostamento: UTC esatto, nessun originale.
    Senza: ora locale, convertita con `fuso` se noto; altrimenti (None, originale)."""
    if not valore:
        return None, None
    if minuti is not None:
        return _scosta(valore, minuti), None
    originale = valore[:19].replace("T", " ")
    ist = tempo.locale_a_utc(_dt.datetime.strptime(valore[:19], "%Y-%m-%dT%H:%M:%S"), fuso)
    return (ist.iso if ist is not None and ist.us is not None else None), originale


def _offset_exfat(img, settore: int, byte_settore: int, primo_dati: int, voci: Iterable[int]) -> dict[int, tuple]:
    """Gli scostamenti (creazione, modifica, accesso) in minuti di ogni voce exFAT; mancano quelle non rilette
    (il tipo di voce letto non è un file/cartella: la mappa numero-posizione non regge)."""
    per_settore: dict[int, list[tuple[int, int]]] = {}
    for v in voci:
        s, o = posizione_voce_exfat(v, primo_dati, byte_settore)
        per_settore.setdefault(s, []).append((v, o))
    risultato: dict[int, tuple] = {}
    ordinati = sorted(per_settore)
    i = 0
    while i < len(ordinati):                       # legge a gruppi di settori vicini: un img_cat per gruppo
        j = i
        while j + 1 < len(ordinati) and ordinati[j + 1] - ordinati[i] < 256:
            j += 1
        primo, ultimo = ordinati[i], ordinati[j]
        dati = img.settori(settore + primo, settore + ultimo)
        for s in ordinati[i:j + 1]:
            for v, o in per_settore[s]:
                base = (s - primo) * byte_settore + o
                e = dati[base:base + 32]
                if len(e) == 32 and e[0] in (0x85, 0x05):
                    risultato[v] = tuple(scostamento_exfat(b) for b in e[22:25])
        i = j + 1
    return risultato


def normalizza_date(caso, part, img, es=None) -> dict:
    """Corregge le date delle voci FAT/exFAT della partizione (vedi la descrizione del modulo). Idempotente.

    Prima volta: le colonne `*_utc` contengono l'ora scritta nel volume (da `fls`); le voci non ancora marcate
    con `data_fs` vengono convertite e marcate. Rilanci: le voci `locale` si completano se ora il fuso è noto."""
    tipo = tipo_fat(part["file_system"])
    if tipo is None:
        return {}
    db = caso.db
    fuso = caso.fuso
    ris = {"utc_exfat": 0, "locale_convertite": 0, "locale_senza_fuso": 0, "completate": 0}
    settore = part["settore_inizio"]
    righe = db.execute(
        "SELECT sorgente_id, voce, creato_utc, modificato_utc, accesso_utc FROM sorgente s WHERE padre_id = ? "
        "AND tipo IN ('file','cartella','ads') AND copia_shadow IS NULL AND NOT EXISTS "
        "(SELECT 1 FROM sorgente_attributo a WHERE a.sorgente_id = s.sorgente_id AND a.nome = ?)",
        (part["sorgente_id"], ATTR_DATA)).fetchall()
    scost: dict[int, tuple] = {}
    if tipo == "exfat" and righe:
        primo_dati = primo_settore_dati_exfat(img.testo_fsstat(settore))
        voci = [r["voce"] for r in righe if r["voce"] is not None and any(r[c] for c in ("creato_utc", "modificato_utc", "accesso_utc"))]
        if primo_dati is not None and voci:
            try:
                scost = _offset_exfat(img, settore, part["byte_settore"] or 512, primo_dati, voci)
            except immagine.ErroreImmagine as e:
                if es:
                    es.avviso(f"scostamenti UTC exFAT non letti ({e}): date trattate come ora locale")
        elif es:
            es.avviso("exFAT: inizio dell'area dati non trovato in fsstat: date trattate come ora locale")
    db.execute("BEGIN IMMEDIATE")
    try:
        for r in righe:
            if not any(r[c] for c, _ in _COLONNE_DATA):
                continue
            off = scost.get(r["voce"], (None, None, None))
            nuove, orig = {}, {}
            for (col, attr), m in zip(_COLONNE_DATA, off):
                nuove[col], orig[attr] = converti_data(r[col], m, fuso)
            presenti = [(c, a, m) for (c, a), m in zip(_COLONNE_DATA, off) if r[c]]
            if presenti and all(m is not None for _, _, m in presenti):
                stato = "utc-exfat"
            elif any(orig[a] and not nuove[c] for c, a, _ in presenti):
                stato = "locale"
            else:
                stato = "locale-convertita"
            db.execute("UPDATE sorgente SET creato_utc = ?, modificato_utc = ?, accesso_utc = ? WHERE sorgente_id = ?",
                       (nuove["creato_utc"], nuove["modificato_utc"], nuove["accesso_utc"], r["sorgente_id"]))
            sid = r["sorgente_id"]
            caso.attributo_sorgente(sid, ATTR_DATA, stato)
            if stato != "utc-exfat":
                for attr, v in orig.items():
                    if v:
                        caso.attributo_sorgente(sid, attr, v)
            if tipo == "fat":
                caso.attributo_sorgente(sid, "accesso_solo_data", 1)
            ris[{"utc-exfat": "utc_exfat", "locale-convertita": "locale_convertite", "locale": "locale_senza_fuso"}[stato]] += 1
        # completamento: fuso ora noto per voci rimaste in ora locale senza conversione
        if fuso and tempo.risolvi_fuso(fuso) is not None:
            for r in db.execute(
                    "SELECT s.sorgente_id FROM sorgente s JOIN sorgente_attributo a ON a.sorgente_id = s.sorgente_id "
                    "WHERE s.padre_id = ? AND a.nome = ? AND a.valore = 'locale'", (part["sorgente_id"], ATTR_DATA)).fetchall():
                sid = r[0]
                nuove = {}
                for col, attr in _COLONNE_DATA:
                    loc = caso.attributo(sid, attr)
                    nuove[col] = converti_data(loc.replace(" ", "T") + "Z", None, fuso)[0] if loc else None
                db.execute("UPDATE sorgente SET creato_utc = ?, modificato_utc = ?, accesso_utc = ? WHERE sorgente_id = ?",
                           (nuove["creato_utc"], nuove["modificato_utc"], nuove["accesso_utc"], sid))
                db.execute("DELETE FROM sorgente_attributo WHERE sorgente_id = ? AND nome = ?", (sid, ATTR_DATA))
                caso.attributo_sorgente(sid, ATTR_DATA, "locale-convertita")
                ris["completate"] += 1
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    if es:
        if ris["locale_senza_fuso"]:
            es.avviso(f"{ris['locale_senza_fuso']} voci con date in ORA LOCALE del dispositivo (FAT non dichiara il fuso) e "
                      f"fuso del caso ignoto: le colonne UTC sono vuote, l'originale sta negli attributi *_locale; "
                      f"impostare il fuso con crea-caso.py --fuso e rilanciare enumera")
        if tipo == "fat" and (ris["locale_convertite"] or ris["locale_senza_fuso"]):
            es.avviso("FAT: risoluzione 2 s per la modifica e la creazione, la data di accesso ha solo il giorno "
                      "(attributo accesso_solo_data): l'ora 00:00 locale è un segnaposto")
    return ris


# --------------------------------------------------------------------------- file cancellati

def leggi_istat(testo: str) -> dict:
    """Dall'uscita di `istat` su una voce FAT/exFAT: settori che `icat` leggerebbe e dimensione."""
    settori: list[int] = []
    dentro = False
    dim = None
    for riga in testo.splitlines():
        m = re.match(r"^Size:\s*(\d+)", riga)
        if m:
            dim = int(m.group(1))
        if riga.startswith("Sectors:"):
            dentro = True
            continue
        if dentro:
            settori += [int(x) for x in riga.split() if x.isdigit() and int(x) > 0]   # "0" = cluster non letto (vuoto), non un settore
    return {"settori": settori, "dimensione": dim}


def leggi_blkstat(testo: str) -> bool | None:
    """True se il settore è allocato (anche metadati), False se non lo è, None se l'uscita non è chiara."""
    for riga in testo.splitlines():
        r = riga.strip()
        if r.startswith("Not Allocated"):
            return False
        if r.startswith("Allocated"):
            return True
    return None


def valuta(settori: list[int], dimensione: int, byte_settore: int, byte_cluster: int, primo_allocato: bool | None,
           altri: dict | None = None) -> tuple[str, str]:
    """(affidabilità, motivo) di un file cancellato dai settori che `icat` leggerebbe.

    `altri`: {nome: (primo settore, insieme di settori)} degli ALTRI file cancellati (per riconoscere le sovrapposizioni). Se l'intervallo
    di un file contiene il cluster INIZIALE di un altro (frammento in mezzo) è il primo a essere inattendibile; l'altro,
    il cui inizio è dichiarato dalla sua voce, no (a meno che valgano le altre regole)."""
    if not settori:
        return "Bassa", "nessun settore recuperabile (cluster iniziale non valido)"
    attesi = -(-dimensione // byte_settore)                  # istat elenca solo i settori della dimensione, non l'ultimo cluster intero
    if primo_allocato:
        return "Bassa", "il cluster iniziale è oggi allocato a un altro file: il contenuto originale è stato sostituito"
    if len(settori) < attesi:
        return "Bassa", (f"letti solo {len(settori)} settori su {attesi} attesi: i cluster successivi sono allocati ad altri file "
                         f"(file riscritto o frammentato)")
    mio = set(settori)
    for nome, (primo_altro, altro) in (altri or {}).items():
        if mio & altro and not (settori[0] in altro and primo_altro not in mio):
            return "Bassa", f"l'intervallo di cluster si sovrappone a quello del file cancellato {nome!r}: contenuto non attribuibile"
    salti = sum(1 for a, b in zip(settori, settori[1:]) if b != a + 1)
    if salti:
        return "Media", f"{salti} salto/i su cluster allocati: frammentazione presunta, il contenuto potrebbe non essere completo"
    if dimensione > byte_cluster:
        return "Media", "continuità dei cluster assunta (catena FAT azzerata alla cancellazione)"
    return "Alta", "un solo cluster"


def _analizza_uno(img, settore: int, riga) -> dict:
    t = leggi_istat(img.testo_istat(settore, riga["voce_mft"]))
    primo = None
    if t["settori"]:
        primo = leggi_blkstat(img.testo_blkstat(settore, t["settori"][0]))
    return {"sid": riga["sorgente_id"], "percorso": riga["percorso"], "dimensione": riga["dimensione"], **t, "primo_allocato": primo}


def analizza_cancellati(caso, part, img, es=None, processi: int = 8) -> dict:
    """Valuta l'affidabilità dei file cancellati della partizione FAT/exFAT e la registra (vedi il modulo). Idempotente."""
    if tipo_fat(part["file_system"]) is None:
        return {}
    settore = part["settore_inizio"]
    bs = part["byte_settore"] or 512
    bc = part["byte_cluster"] or bs
    db = caso.db
    righe = db.execute(
        "SELECT sorgente_id, percorso, voce_mft, dimensione, cancellato FROM sorgente WHERE padre_id = ? AND tipo = 'file' "
        "AND cancellato IN (1, 2) AND dimensione > 0 AND copia_shadow IS NULL AND voce_mft IS NOT NULL "
        "AND (cancellato = 1 OR EXISTS (SELECT 1 FROM sorgente_attributo a WHERE a.sorgente_id = sorgente.sorgente_id AND a.nome = ?))",
        (part["sorgente_id"], ATTR_AFFIDABILITA)).fetchall()
    ris = {"analizzati": 0, "Alta": 0, "Media": 0, "Bassa": 0, "non_letti": 0}
    if not righe:
        return ris
    with ThreadPoolExecutor(max_workers=max(1, processi)) as g:
        esiti = []
        for r, f in [(r, g.submit(_analizza_uno, img, settore, r)) for r in righe]:
            try:
                esiti.append(f.result())
            except immagine.ErroreImmagine as e:
                ris["non_letti"] += 1
                if es:
                    es.avviso(f"file cancellato non analizzabile ({e})", sorgente_id=r["sorgente_id"], dove=r["percorso"])
    insiemi = {e["sid"]: set(e["settori"]) for e in esiti}
    db.execute("BEGIN IMMEDIATE")
    try:
        for e in esiti:
            altri = {x["percorso"]: (x["settori"][0], insiemi[x["sid"]]) for x in esiti if x["sid"] != e["sid"] and x["settori"]}
            aff, motivo = valuta(e["settori"], e["dimensione"], bs, bc, e["primo_allocato"], altri)
            caso.imposta_attributo(e["sid"], ATTR_AFFIDABILITA, aff)
            caso.imposta_attributo(e["sid"], ATTR_MOTIVO, motivo)
            db.execute("UPDATE sorgente SET cancellato = ? WHERE sorgente_id = ?", (2 if aff == "Bassa" else 1, e["sid"]))
            ris["analizzati"] += 1
            ris[aff] += 1
            if aff == "Bassa" and es:
                es.avviso(f"file cancellato FAT/exFAT con contenuto NON affidabile, escluso dai parser di formato: {motivo}",
                          sorgente_id=e["sid"], dove=e["percorso"])
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    return ris
