# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Indice di ricerca a tutto testo (SQLite FTS5) sugli hit e sui percorsi delle sorgenti. Incrementale.

    uv run indice.py --caso CASO                    # aggiunge ciò che manca, toglie ciò che non c'è più
    uv run indice.py --caso CASO --ricostruisci     # rifà tutto da zero
    uv run indice.py --caso CASO --stato            # che cosa è indicizzato e che cosa manca
    uv run indice.py --caso CASO --senza-percorsi   # solo gli hit  (--solo-percorsi: solo i percorsi)

Che cosa si indicizza.
  Hit      una riga per hit in `ricerca_fts` (rowid = hit_id) con cinque colonne: `testo` (tutti i campi di testo, gli
           elenchi e gli identificativi di evento, più le forme compatte dei numeri), `host` (server degli URL, campi
           con ruolo host, dominio della posta), `parametri` (nome/valore dei parametri degli URL), `sorgente`
           (percorso del file di origine) e `tipo` (nome dell'artefatto). Le date e gli altri numeri non entrano.
  Percorsi una riga per percorso distinto, senza distinguere maiuscole, di file, cartelle e flussi alternativi di
           `sorgente` (volume vivo e copie shadow), in `ricerca_percorsi_fts` (rowid = la prima sorgente con quel percorso).
Normalizzazione: lib/ricerca.py (numeri con o senza separatori, accenti e maiuscole, percorsi per parti, URL per host
e parametro). La stessa funzione normalizza le interrogazioni di `cerca.py`.

Incrementale. `ricerca_hit` elenca gli hit già indicizzati: un lancio indicizza gli hit nuovi (anche se hanno un
identificativo più basso di altri già indicizzati: gli identificativi sono riservati a blocchi) e toglie dall'indice
quelli che non esistono più (parser rilanciato). I percorsi: si aggiungono quelli nuovi e si tolgono quelli senza più
sorgenti. Nessun hit si reindicizza: un hit non cambia mai dopo la scrittura (cambiano solo le etichette, che non
si indicizzano).

L'indice vecchio `testo_fts` (schema 1) non si usa più: resta vuoto o com'è. Si può ignorare.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import ricerca     # noqa: E402

BLOCCO_HIT = 20000


def da_indicizzare(caso) -> list[int]:
    return [r[0] for r in caso.db.execute(
        "SELECT hit_id FROM hit WHERE hit_id NOT IN (SELECT hit_id FROM ricerca_hit) ORDER BY hit_id")]


def stato(caso) -> dict:
    db = caso.db
    n_hit = db.execute("SELECT count(*) FROM hit").fetchone()[0]
    idx = db.execute("SELECT count(*) FROM ricerca_hit").fetchone()[0]
    nuovi = db.execute("SELECT count(*) FROM hit WHERE hit_id NOT IN (SELECT hit_id FROM ricerca_hit)").fetchone()[0]
    orfani = db.execute("SELECT count(*) FROM ricerca_hit WHERE hit_id NOT IN (SELECT hit_id FROM hit)").fetchone()[0]
    n_sorg = db.execute("SELECT count(*) FROM sorgente WHERE tipo IN ('file','cartella','ads') AND percorso IS NOT NULL").fetchone()[0]
    return {"hit": n_hit, "hit_indicizzati": idx, "hit_da_aggiungere": nuovi, "hit_da_togliere": orfani,
            "percorsi_indicizzati": db.execute("SELECT count(*) FROM ricerca_percorso").fetchone()[0],
            "sorgenti_con_percorso": n_sorg,
            "sorgenti_alla_data_dell_indice": int(caso.leggi("indice_n_sorgenti") or 0),
            "aggiornato": nuovi == 0 and orfani == 0 and n_sorg == int(caso.leggi("indice_n_sorgenti") or -1)}


def indicizza_hit(caso, es) -> dict:
    db = caso.db
    t0 = time.monotonic()
    tolti = db.execute("SELECT count(*) FROM ricerca_hit WHERE hit_id NOT IN (SELECT hit_id FROM hit)").fetchone()[0]
    if tolti:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM ricerca_fts WHERE rowid IN (SELECT hit_id FROM ricerca_hit WHERE hit_id NOT IN (SELECT hit_id FROM hit))")
            db.execute("DELETE FROM ricerca_hit WHERE hit_id NOT IN (SELECT hit_id FROM hit)")
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
    nuovi = da_indicizzare(caso)
    n_indicizzati = 0
    for i in range(0, len(nuovi), BLOCCO_HIT):
        gruppo = nuovi[i:i + BLOCCO_HIT]
        primo, ultimo = gruppo[0], gruppo[-1]
        insieme = set(gruppo)
        meta = {r["hit_id"]: (r["tipo"], r["sorgente"]) for r in db.execute(
            "SELECT h.hit_id, t.nome AS tipo, (SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id "
            "WHERE p.hit_id = h.hit_id ORDER BY p.ordine LIMIT 1) AS sorgente "
            "FROM hit h JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id WHERE h.hit_id BETWEEN ? AND ?", (primo, ultimo)) if r["hit_id"] in insieme}
        valori: dict[int, list[str]] = {}
        host_noti: dict[int, list[str]] = {}
        for r in db.execute(
                "SELECT f.hit_id, c.tipo_dato, c.ruolo, f.testo, f.intero FROM frammento f JOIN campo c ON c.campo_id = f.campo_id "
                "WHERE f.hit_id BETWEEN ? AND ? AND ((c.tipo_dato IN ('testo','elenco') AND f.testo IS NOT NULL) "
                "OR (c.ruolo = 'id_evento' AND f.intero IS NOT NULL)) ORDER BY f.hit_id, c.ordine", (primo, ultimo)):
            if r["hit_id"] not in insieme:
                continue
            if r["tipo_dato"] == "elenco":
                try:
                    pezzi = [str(x) for x in json.loads(r["testo"])]
                except (ValueError, TypeError):
                    pezzi = [r["testo"]]
            elif r["testo"] is None:
                pezzi = [str(r["intero"])]
            else:
                pezzi = [r["testo"]]
            valori.setdefault(r["hit_id"], []).extend(pezzi)
            if r["ruolo"] == "host":
                host_noti.setdefault(r["hit_id"], []).extend(pezzi)
        righe = []
        for h in gruppo:
            tipo, sorgente = meta[h]
            d = ricerca.documento(valori.get(h, []), tipo, sorgente, host_noti.get(h))
            righe.append((h, d["testo"], d["host"], d["parametri"], d["sorgente"], d["tipo"]))
        db.execute("BEGIN IMMEDIATE")
        try:
            db.executemany("INSERT INTO ricerca_fts(rowid, testo, host, parametri, sorgente, tipo) VALUES (?,?,?,?,?,?)", righe)
            db.executemany("INSERT INTO ricerca_hit(hit_id) VALUES (?)", [(r[0],) for r in righe])
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        n_indicizzati += len(righe)
        es.conta_ingresso(len(righe))
    return {"hit_aggiunti": n_indicizzati, "hit_tolti": tolti, "durata_s": round(time.monotonic() - t0, 2)}


def indicizza_percorsi(caso, es) -> dict:
    db = caso.db
    t0 = time.monotonic()
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM ricerca_percorsi_fts WHERE rowid IN (SELECT sorgente_id FROM ricerca_percorso "
                   "WHERE sorgente_id NOT IN (SELECT sorgente_id FROM sorgente))")
        tolti = db.execute("DELETE FROM ricerca_percorso WHERE sorgente_id NOT IN (SELECT sorgente_id FROM sorgente)").rowcount
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    nuovi = db.execute(
        "SELECT lower(percorso) AS k, min(sorgente_id) AS sid FROM sorgente WHERE tipo IN ('file','cartella','ads') "
        "AND percorso IS NOT NULL AND lower(percorso) NOT IN (SELECT chiave FROM ricerca_percorso) GROUP BY lower(percorso)").fetchall()
    aggiunti = 0
    for i in range(0, len(nuovi), 50000):
        pezzo = nuovi[i:i + 50000]
        percorsi = {r["sorgente_id"]: r["percorso"] for r in db.execute(
            "SELECT sorgente_id, percorso FROM sorgente WHERE sorgente_id IN (" + ",".join(str(r["sid"]) for r in pezzo) + ")")}
        db.execute("BEGIN IMMEDIATE")
        try:
            db.executemany("INSERT INTO ricerca_percorsi_fts(rowid, percorso) VALUES (?,?)",
                           [(r["sid"], ricerca.nfkc(percorsi[r["sid"]])) for r in pezzo])
            db.executemany("INSERT INTO ricerca_percorso(chiave, sorgente_id) VALUES (?,?)", [(r["k"], r["sid"]) for r in pezzo])
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        aggiunti += len(pezzo)
        es.conta_ingresso(len(pezzo))
    caso.imposta("indice_n_sorgenti", db.execute(
        "SELECT count(*) FROM sorgente WHERE tipo IN ('file','cartella','ads') AND percorso IS NOT NULL").fetchone()[0])
    return {"percorsi_aggiunti": aggiunti, "percorsi_tolti": tolti, "durata_s": round(time.monotonic() - t0, 2)}


def azzera(caso) -> None:
    db = caso.db
    db.execute("BEGIN IMMEDIATE")
    try:
        for t in ("ricerca_fts", "ricerca_hit", "ricerca_percorsi_fts", "ricerca_percorso"):
            db.execute(f"DELETE FROM {t}")
        db.execute("DELETE FROM caso WHERE chiave = 'indice_n_sorgenti'")
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--ricostruisci", action="store_true", help="svuota l'indice e lo rifà da zero")
    ap.add_argument("--stato", action="store_true", help="mostra che cosa è indicizzato, senza modificare nulla")
    ap.add_argument("--senza-percorsi", action="store_true", help="indicizza solo gli hit")
    ap.add_argument("--solo-percorsi", action="store_true", help="indicizza solo i percorsi delle sorgenti")
    ap.add_argument("--ottimizza", action="store_true", help="alla fine unisce i segmenti dell'indice (più lento ora, interrogazioni più rapide)")
    args = ap.parse_args()
    caso = casodb.apri(args.caso)
    if args.stato:
        print(json.dumps(stato(caso), ensure_ascii=False, indent=1))
        return 0
    if args.ricostruisci:
        azzera(caso)
    t0 = time.monotonic()
    riepilogo: dict = {}
    with caso.inizia_esecuzione(fase="indice", ambito="", sostituisci=False) as es:
        if not args.solo_percorsi:
            riepilogo["hit"] = indicizza_hit(caso, es)
        if not args.senza_percorsi:
            riepilogo["percorsi"] = indicizza_percorsi(caso, es)
        if args.ottimizza or args.ricostruisci:
            t1 = time.monotonic()
            for t in ("ricerca_fts", "ricerca_percorsi_fts"):
                caso.db.execute(f"INSERT INTO {t}({t}) VALUES ('optimize')")
            riepilogo["ottimizzazione_s"] = round(time.monotonic() - t1, 2)
        es.nota = json.dumps(riepilogo, ensure_ascii=False)
    riepilogo["durata_s"] = round(time.monotonic() - t0, 2)
    riepilogo["stato"] = stato(caso)
    print(json.dumps(riepilogo, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
