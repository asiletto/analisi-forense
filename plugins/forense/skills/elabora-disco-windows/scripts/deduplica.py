# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Marca gli hit identici trovati in più ambienti (vivo, copie shadow, carving), senza cancellare nulla.

    uv run deduplica.py --caso CASO [--tipo "Prefetch%"] [--simula]      # marca (ripetibile: rifà da zero)
    uv run deduplica.py --caso CASO --annulla                             # toglie tutti i segni: torna come prima
    uv run deduplica.py --caso CASO --stato                               # quanti secondari ci sono, per tipo e ambiente

Regola. Due hit sono "lo stesso" se hanno lo stesso tipo di artefatto e la stessa impronta (SHA-1 dei valori dei
campi `in_impronta`, calcolata da `es.hit`: non entra il file di origine). Ogni hit ha un AMBIENTE, dalla prima
posizione e dai suoi segni:

    0    vivo                 file allocato del volume
    10   vivo recuperato      file cancellato del volume (recuperato = 1, senza copia shadow)
    100+k  copia shadow k     la sorgente della prima posizione ha copia_shadow = k
    1000 carving              meccanismo 'carving'

In ogni gruppo di hit identici il PRINCIPALE è quello dell'ambiente col numero più basso (il vivo, poi le copie
dalla più vecchia, poi il carving; a parità, l'hit_id più basso). Gli hit di un ambiente *peggiore* sono
SECONDARI: finiscono nella tabella `hit_duplicato` con il collegamento al principale. Due hit identici nello
STESSO ambiente (per esempio lo stesso record in due file diversi del volume vivo) restano entrambi, come nello strumento di riferimento
("lo stesso artefatto in due percorsi diversi resta in entrambi").

Non si cancella e non si modifica nulla in `hit`, `frammento`, `posizione`: i secondari restano interrogabili.
Le viste `v_hit_unici`, `v_timeline_unica`, `v_conteggi_unici` li escludono; `v_hit_secondari` li elenca col principale.
Ripetibile: ogni lancio rifà il calcolo da zero e dà lo stesso risultato sugli stessi hit. Reversibile: --annulla.
Se un parser viene rilanciato i suoi hit cambiano identificativo: i segni che li riguardavano spariscono da soli
(chiavi esterne con ON DELETE CASCADE) e la deduplica va rifatta (l'orchestratore lo fa).

Differenza rispetto allo strumento di riferimento. Lo strumento di riferimento, con "Remove duplicates", SCARTA: tiene il primo artefatto con lo
stesso valore calcolato da frammenti essenziali + sorgente e butta gli altri (solo i duplicati ricavati per
carving; gli hit da parsing si tengono sempre). Non lascia traccia di ciò che ha scartato e non si può
tornare indietro. Qui nulla si scarta: l'hit trovato in una copia shadow o per carving resta nel database con la
sua sorgente e la sua posizione, collegato al principale; la deduplica è un segno reversibile e si applica anche agli hit da
parsing delle copie shadow (che lo strumento di riferimento non apre). Anche il criterio di identità è diverso: Lo strumento di riferimento include la
sorgente nella chiave (stesso record in due ambienti = due hit), qui la sorgente è esclusa e l'ambiente decide chi
è principale.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402

RANGO_SQL = """CASE WHEN h.meccanismo = 'carving' THEN 1000
                     WHEN s.copia_shadow IS NOT NULL THEN 100 + s.copia_shadow
                     WHEN h.recuperato = 1 THEN 10
                     ELSE 0 END"""


def nome_ambiente(rango: int) -> str:
    if rango >= 1000:
        return "carving"
    if rango >= 100:
        return f"vss{rango - 100}"
    return "cancellato" if rango >= 10 else "vivo"


def stato_hit(caso) -> str:
    """Una firma degli hit presenti: se cambia, la deduplica va rifatta."""
    r = caso.db.execute("SELECT coalesce(max(hit_id), 0), count(*) FROM hit").fetchone()
    return f"{r[0]}:{r[1]}"


def aggiornata(caso) -> bool:
    return caso.leggi("dedup_stato") == stato_hit(caso)


def segna(caso, tipo_like: list[str] | None, simula: bool) -> dict:
    db = caso.db
    t0 = time.monotonic()
    filtro = ""
    arg: list = []
    if tipo_like:
        filtro = " AND h.tipo_id IN (SELECT tipo_id FROM tipo_artefatto WHERE " + " OR ".join("nome LIKE ?" for _ in tipo_like) + ")"
        arg = list(tipo_like)
    with caso.inizia_esecuzione(fase="deduplica", ambito="", sostituisci=False) as es:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DROP TABLE IF EXISTS temp._amb")
            db.execute("DROP TABLE IF EXISTS temp._princ")
            db.execute(
                "CREATE TEMP TABLE _amb AS SELECT h.hit_id, h.tipo_id, h.impronta, " + RANGO_SQL + " AS rango "
                "FROM hit h LEFT JOIN posizione p ON p.hit_id = h.hit_id AND p.ordine = 0 "
                "LEFT JOIN sorgente s ON s.sorgente_id = p.sorgente_id "
                "WHERE h.impronta IN (SELECT impronta FROM hit WHERE impronta IS NOT NULL GROUP BY tipo_id, impronta HAVING count(*) > 1)"
                + filtro, arg)
            db.execute("CREATE INDEX _amb_ix ON _amb(tipo_id, impronta)")
            db.execute("CREATE TEMP TABLE _princ AS SELECT a.tipo_id, a.impronta, b.rmin, min(a.hit_id) AS principale_id "
                       "FROM _amb a JOIN (SELECT tipo_id, impronta, min(rango) AS rmin FROM _amb GROUP BY tipo_id, impronta) b "
                       "ON b.tipo_id = a.tipo_id AND b.impronta = a.impronta AND a.rango = b.rmin "
                       "GROUP BY a.tipo_id, a.impronta")
            if tipo_like:
                db.execute("DELETE FROM hit_duplicato WHERE tipo_id IN (SELECT tipo_id FROM tipo_artefatto WHERE "
                           + " OR ".join("nome LIKE ?" for _ in tipo_like) + ")", tipo_like)
            else:
                db.execute("DELETE FROM hit_duplicato")
            db.execute(
                "INSERT INTO hit_duplicato(hit_id, principale_id, tipo_id, impronta, ambiente, esecuzione_id) "
                "SELECT a.hit_id, p.principale_id, a.tipo_id, a.impronta, "
                "CASE WHEN a.rango >= 1000 THEN 'carving' WHEN a.rango >= 100 THEN 'vss' || (a.rango - 100) "
                "     WHEN a.rango >= 10 THEN 'cancellato' ELSE 'vivo' END, ? "
                "FROM _amb a JOIN _princ p ON p.tipo_id = a.tipo_id AND p.impronta = a.impronta WHERE a.rango > p.rmin", (es.id,))
            n_gruppi = db.execute("SELECT count(*) FROM _princ").fetchone()[0]
            n_sec = db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0]
            if simula:
                db.execute("ROLLBACK")
            else:
                if not tipo_like:
                    caso.imposta("dedup_stato", stato_hit(caso))
                else:
                    db.execute("DELETE FROM caso WHERE chiave = 'dedup_stato'")      # deduplica parziale: non si dà per aggiornata
                db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        finally:
            db.execute("DROP TABLE IF EXISTS temp._amb")
            db.execute("DROP TABLE IF EXISTS temp._princ")
        es.conta_ingresso(db.execute("SELECT count(*) FROM hit").fetchone()[0])
        es.nota = ("SIMULAZIONE, nulla scritto. " if simula else "") + f"{n_gruppi} gruppi, {n_sec} secondari"
    return {"gruppi_di_identici": n_gruppi, "secondari_marcati": n_sec, "simulazione": simula,
            "durata_s": round(time.monotonic() - t0, 2)}


def riepilogo(caso) -> dict:
    db = caso.db
    return {
        "hit_totali": db.execute("SELECT count(*) FROM hit").fetchone()[0],
        "secondari": db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0],
        "per_ambiente": {r[0]: r[1] for r in db.execute("SELECT ambiente, count(*) FROM hit_duplicato GROUP BY 1 ORDER BY 1")},
        "per_tipo": [dict(r) for r in db.execute(
            "SELECT nome, n_hit, n_unici, n_secondari FROM v_conteggi_unici WHERE n_secondari > 0 ORDER BY n_secondari DESC")],
        "aggiornata": aggiornata(caso),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--tipo", action="append", help="solo questo tipo di artefatto (LIKE, ripetibile)")
    ap.add_argument("--simula", action="store_true", help="calcola e riporta, senza scrivere i segni")
    ap.add_argument("--annulla", action="store_true", help="toglie tutti i segni di deduplica")
    ap.add_argument("--stato", action="store_true", help="mostra lo stato attuale senza modificare nulla")
    args = ap.parse_args()
    caso = casodb.apri(args.caso)
    if args.stato:
        print(json.dumps(riepilogo(caso), ensure_ascii=False, indent=1))
    elif args.annulla:
        n = caso.db.execute("DELETE FROM hit_duplicato").rowcount
        caso.db.execute("DELETE FROM caso WHERE chiave = 'dedup_stato'")
        print(json.dumps({"annullati": n}))
    else:
        r = segna(caso, args.tipo, args.simula)
        print(json.dumps(r | {"dopo": riepilogo(caso)}, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
