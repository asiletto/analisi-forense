# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Calcola in flusso MD5, SHA-1 e SHA-256 (più tipo dalla firma ed entropia) per un insieme scelto di file.

    uv run hash-file.py --caso CASO --cartelle-utente                 # tutto ciò che sta sotto Users/
    uv run hash-file.py --caso CASO --modello "Users/*/Downloads/**"   # un modello di percorso (ripetibile)
    uv run hash-file.py --caso CASO --estensione exe --estensione dll
    uv run hash-file.py --caso CASO --con-hit                          # i file da cui è stato ricavato almeno un hit
    uv run hash-file.py --caso CASO --tutto                            # ogni file allocato: ore su un disco intero

I file NON vengono scritti su disco: il contenuto passa da `icat` alle funzioni di hash.
Si può quindi usare anche su eseguibili, archivi e documenti. I risultati vanno nelle
colonne md5, sha1, sha256, tipo_rilevato, entropia della tabella `sorgente`.

Non c'è un insieme predefinito: calcolare tutto costa (un processo `icat` per file).
Si può interrompere e rilanciare: i file che hanno già lo SHA-256 vengono saltati
(--rifai li ricalcola). --minuti ferma in modo pulito dopo N minuti.
"""
import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import immagine    # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--partizione", help="sigla (predefinita: la principale del caso)")
    ap.add_argument("--modello", action="append", default=[], help="modello di percorso, es. 'Users/*/Desktop/**' (ripetibile)")
    ap.add_argument("--cartelle-utente", action="store_true", help="equivale a --modello 'Users/**'")
    ap.add_argument("--estensione", action="append", default=[], help="estensione senza punto (ripetibile)")
    ap.add_argument("--con-hit", action="store_true", help="i file citati da almeno una posizione di hit")
    ap.add_argument("--tutto", action="store_true", help="tutti i file allocati della partizione")
    ap.add_argument("--anche-cancellati", action="store_true", help="include i file cancellati (contenuto non garantito)")
    ap.add_argument("--dimensione-max", type=int, default=2 << 30, help="salta i file più grandi (predefinito 2 GiB)")
    ap.add_argument("--rifai", action="store_true", help="ricalcola anche dove lo SHA-256 c'è già")
    ap.add_argument("--processi", type=int, default=4)
    ap.add_argument("--minuti", type=float, default=0, help="si ferma in modo pulito dopo N minuti (0 = mai)")
    ap.add_argument("--conta", action="store_true", help="dice solo quanti file e quanti byte, senza calcolare")
    args = ap.parse_args()

    modelli = list(args.modello) + (["Users/**"] if args.cartelle_utente else [])
    if not (modelli or args.estensione or args.con_hit or args.tutto):
        ap.error("scegliere un insieme: --modello, --cartelle-utente, --estensione, --con-hit oppure --tutto")

    caso = casodb.apri(args.caso)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    if not part["enumerata"]:
        raise casodb.ErroreCaso(f"la partizione {sigla} non è stata enumerata: lanciare prima enumera")

    base = ("SELECT sorgente_id, percorso, voce_mft, dimensione FROM sorgente s WHERE padre_id = ? AND tipo = 'file' "
            "AND dimensione > 0 AND dimensione <= ?")
    arg: list = [part["sorgente_id"], args.dimensione_max]
    if not args.anche_cancellati:
        base += " AND cancellato = 0"
    if not args.rifai:
        base += " AND sha256 IS NULL"
    scelti: dict[int, dict] = {}
    if args.tutto:
        scelti = {r["sorgente_id"]: dict(r) for r in caso.db.execute(base, arg)}
    else:
        for m in modelli:
            regex = immagine.modello_a_regex(m)
            for r in caso.db.execute(base + " AND percorso LIKE ? ESCAPE '\\'", arg + [immagine.modello_a_like(m)]):
                if regex.match(r["percorso"]):
                    scelti[r["sorgente_id"]] = dict(r)
        for e in args.estensione:
            for r in caso.db.execute(base + " AND estensione = ?", arg + [e.lower().lstrip(".")]):
                scelti[r["sorgente_id"]] = dict(r)
        if args.con_hit:
            for r in caso.db.execute(base + " AND EXISTS (SELECT 1 FROM posizione p WHERE p.sorgente_id = s.sorgente_id)", arg):
                scelti[r["sorgente_id"]] = dict(r)
    totale_byte = sum(c["dimensione"] or 0 for c in scelti.values())
    if args.conta:
        print(json.dumps({"partizione": sigla, "file": len(scelti), "byte": totale_byte}))
        return 0

    img = immagine.Immagine(caso.percorso_immagine())
    settore = part["settore_inizio"]
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None

    def lavora(c: dict):
        if scadenza and time.monotonic() > scadenza:
            return c, None, None
        try:
            return c, img.hash_flusso(settore, c["voce_mft"]), None
        except Exception as e:
            return c, None, e

    fatti = rimasti = byte_letti = 0
    ambito = sigla
    with caso.inizia_esecuzione(fase="hash-file", ambito=ambito, sostituisci=False) as es:
        elenco = sorted(scelti.values(), key=lambda c: c["sorgente_id"])
        pacco: list[tuple] = []

        def scarica():
            if pacco:
                caso.db.execute("BEGIN IMMEDIATE")
                caso.db.executemany("UPDATE sorgente SET md5 = ?, sha1 = ?, sha256 = ?, tipo_rilevato = ?, entropia = ? "
                                    "WHERE sorgente_id = ?", pacco)
                caso.db.execute("COMMIT")
                pacco.clear()

        with ThreadPoolExecutor(max_workers=max(1, args.processi)) as gruppo:
            for c, r, errore in gruppo.map(lavora, elenco):
                es.conta_ingresso()
                if errore is not None:
                    es.errore("hash non calcolato", sorgente_id=c["sorgente_id"], dove=c["voce_mft"], eccezione=errore)
                elif r is None:
                    rimasti += 1
                else:
                    if r.dimensione != c["dimensione"]:
                        es.avviso(f"letti {r.dimensione} byte, attesi {c['dimensione']}", sorgente_id=c["sorgente_id"], dove=c["voce_mft"])
                    pacco.append((r.md5, r.sha1, r.sha256, r.tipo_rilevato, r.entropia, c["sorgente_id"]))
                    fatti += 1
                    byte_letti += r.dimensione
                    if len(pacco) >= 500:
                        scarica()
        scarica()
        if rimasti:
            es.nota = f"interrotto per limite di tempo: {rimasti} file da fare al prossimo lancio"
    riepilogo = es.riepilogo() | {"partizione": sigla, "scelti": len(scelti), "byte_scelti": totale_byte, "calcolati": fatti,
                                  "byte_letti": byte_letti, "rimasti": rimasti, "completo": rimasti == 0}
    print(json.dumps(riepilogo, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (casodb.ErroreCaso, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
