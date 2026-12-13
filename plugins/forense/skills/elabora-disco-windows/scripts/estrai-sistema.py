# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Copia dall'immagine in CASO/estratti/P<n>/ i soli file di sistema ammessi che servono ai parser.

    uv run estrai-sistema.py --caso CASO [--partizione P3] [--gruppo NOME ...] [--modello MODELLO ...]
                             [--elenca] [--minuti N] [--processi 4] [--dimensione-max BYTE]

Che cosa estrae: i modelli dei gruppi di `estrazione.toml` più i modelli `ingresso` di
tutti i parser registrati (skills/*/parser.toml). Con --gruppo o --modello solo quelli.

Dove: CASO/estratti/<sigla>/<percorso sul volume>, con ':' sostituito da '_'
(es. estratti/P3/Windows/System32/config/SYSTEM, estratti/P3/$Extend/$UsnJrnl_$J).
Ogni file è registrato nella tabella `estratto` con sorgente, categoria e i tre hash.

Regola sui file sospetti: il tipo si controlla sul contenuto prima di scrivere. Ciò che
non è di un tipo ammesso viene rifiutato (avviso nel database) e resta leggibile solo
in flusso. Non esiste un'opzione per forzare.

Si può interrompere e rilanciare: ciò che è già estratto viene saltato.
Richiede che `enumera` sia già stato eseguito sulla partizione.
"""
import argparse
import json
import sys
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb          # noqa: E402
import immagine        # noqa: E402
import parser_comune   # noqa: E402

SKILL = Path(__file__).resolve().parents[1]
PLUGIN = Path(__file__).resolve().parents[3]


def modelli_richiesti(gruppi: list[str] | None, modelli: list[str] | None) -> list[tuple[str, str]]:
    """Coppie (origine, modello). Senza filtri: tutti i gruppi di estrazione.toml e gli ingressi di tutti i parser."""
    if modelli:
        return [("riga di comando", m) for m in modelli]
    with open(SKILL / "estrazione.toml", "rb") as f:
        base = tomllib.load(f).get("gruppo", [])
    noti = {g["nome"] for g in base}
    if gruppi:
        ignoti = set(gruppi) - noti
        if ignoti:
            raise casodb.ErroreCaso(f"gruppi sconosciuti: {sorted(ignoti)} (noti: {sorted(noti)})")
    coppie = [(f"gruppo {g['nome']}", m) for g in base if not gruppi or g["nome"] in gruppi for m in g["modelli"]]
    if not gruppi:
        for v in parser_comune.registri_del_plugin(PLUGIN):
            coppie.extend((f"parser {v['nome']}", m) for m in v["ingresso"] + v.get("ausiliari", []))
    return coppie


def candidati(caso: casodb.Caso, padre_id: int, coppie: list[tuple[str, str]]) -> dict[int, dict]:
    """Le sorgenti allocate (file e flussi alternativi) che corrispondono ad almeno un modello."""
    trovati: dict[int, dict] = {}
    for origine, modello in dict.fromkeys(coppie):
        regex = immagine.modello_a_regex(modello)
        for r in caso.db.execute(
                "SELECT sorgente_id, percorso, voce_mft, dimensione, collegamento_a FROM sorgente "
                "WHERE padre_id = ? AND tipo IN ('file','ads') AND cancellato = 0 AND percorso LIKE ? ESCAPE '\\'",
                (padre_id, immagine.modello_a_like(modello))):
            if r["sorgente_id"] not in trovati and regex.match(r["percorso"]):
                trovati[r["sorgente_id"]] = dict(r) | {"origine": origine}
    return trovati


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--partizione", help="sigla (predefinita: la principale del caso)")
    ap.add_argument("--gruppo", action="append", help="solo questo gruppo di estrazione.toml (ripetibile)")
    ap.add_argument("--modello", action="append", help="solo questo modello di percorso (ripetibile)")
    ap.add_argument("--elenca", action="store_true", help="mostra che cosa verrebbe estratto, senza estrarre")
    ap.add_argument("--minuti", type=float, default=0, help="si ferma in modo pulito dopo N minuti (0 = mai)")
    ap.add_argument("--processi", type=int, default=4, help="letture in parallelo (predefinito 4)")
    ap.add_argument("--dimensione-max", type=int, default=8 << 30, help="salta i file più grandi (predefinito 8 GiB)")
    args = ap.parse_args()

    caso = casodb.apri(args.caso)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    if not part["enumerata"]:
        raise casodb.ErroreCaso(f"la partizione {sigla} non è stata enumerata: lanciare prima enumera")
    coppie = modelli_richiesti(args.gruppo, args.modello)
    scelti = candidati(caso, part["sorgente_id"], coppie)
    radice = caso.cartella_estratti / sigla

    if args.elenca:
        for c in sorted(scelti.values(), key=lambda c: c["percorso"].lower()):
            print(f"{c['dimensione'] or 0:>12}  {c['voce_mft']:<14} {c['percorso']}   [{c['origine']}]")
        print(f"{len(scelti)} file, {sum(c['dimensione'] or 0 for c in scelti.values())} byte", file=sys.stderr)
        return 0

    gia = {r["sorgente_id"]: r for r in caso.db.execute(
        "SELECT e.sorgente_id, e.percorso_locale, e.dimensione FROM estratto e JOIN sorgente s USING(sorgente_id) "
        "WHERE s.padre_id = ?", (part["sorgente_id"],))}
    rifiutati_prima = {r[0] for r in caso.db.execute(
        "SELECT r.sorgente_id FROM errore r JOIN esecuzione e USING(esecuzione_id) "
        "WHERE e.fase = 'estrai-sistema' AND r.livello = 'avviso' AND r.messaggio LIKE 'rifiutato%'")}
    img = immagine.Immagine(caso.percorso_immagine())
    settore = part["settore_inizio"]
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    per_categoria: dict[str, list[int]] = {}
    conteggi = {"estratti": 0, "gia_presenti": 0, "rifiutati": 0, "gia_rifiutati": 0, "troppo_grandi": 0, "falliti": 0, "rimasti": 0}
    registro = open(caso.cartella_log / f"estrai-sistema-{sigla}.log", "a", encoding="utf-8")

    def lavora(c: dict):
        if scadenza and time.monotonic() > scadenza:
            return c, "rimasto", None
        destinazione = radice / immagine.nome_locale(c["percorso"])
        try:
            return c, "ok", (destinazione, img.estrai(settore, c["voce_mft"], c["percorso"], destinazione,
                                                       collegamento_a=c.get("collegamento_a")))
        except immagine.NonAmmesso as e:
            return c, "rifiutato", str(e)
        except Exception as e:
            return c, "fallito", e

    with caso.inizia_esecuzione(fase="estrai-sistema", ambito=sigla, sostituisci=False) as es:
        da_fare = []
        for c in sorted(scelti.values(), key=lambda c: c["percorso"].lower()):
            es.conta_ingresso()
            vecchio = gia.get(c["sorgente_id"])
            if vecchio and (caso.cartella / vecchio["percorso_locale"]).is_file() and \
                    (caso.cartella / vecchio["percorso_locale"]).stat().st_size == vecchio["dimensione"]:
                conteggi["gia_presenti"] += 1
            elif (c["dimensione"] or 0) > args.dimensione_max:
                conteggi["troppo_grandi"] += 1
                es.avviso(f"non estratto: {c['dimensione']} byte oltre il limite --dimensione-max", sorgente_id=c["sorgente_id"])
            else:
                da_fare.append(c)
        with ThreadPoolExecutor(max_workers=max(1, args.processi)) as gruppo:
            for c, esito, dato in gruppo.map(lavora, da_fare):
                if esito == "ok":
                    destinazione, r = dato
                    caso.registra_estratto(c["sorgente_id"], destinazione, r["categoria"], r["dimensione"], r["md5"],
                                           r["sha1"], r["sha256"], scostamento=r["scostamento"], esecuzione_id=es.id)
                    caso.db.execute("UPDATE sorgente SET md5 = ?, sha1 = ?, sha256 = ? WHERE sorgente_id = ?",
                                    (r["md5"], r["sha1"], r["sha256"], c["sorgente_id"]))
                    conteggi["estratti"] += 1
                    n, b = per_categoria.setdefault(r["categoria"], [0, 0])
                    per_categoria[r["categoria"]] = [n + 1, b + r["dimensione"]]
                    registro.write(f"ok\t{r['categoria']}\t{r['dimensione']}\t{r['sha256']}\t{c['voce_mft']}\t{c['percorso']}\n")
                elif esito == "rifiutato" and c["sorgente_id"] in rifiutati_prima:
                    # riprovato (una versione nuova del plugin può ammetterlo) e rifiutato di nuovo: l'avviso c'è già
                    conteggi["gia_rifiutati"] += 1
                elif esito == "rifiutato":
                    conteggi["rifiutati"] += 1
                    es.avviso(f"rifiutato, leggere in flusso: {dato}", sorgente_id=c["sorgente_id"])
                    registro.write(f"rifiutato\t-\t-\t-\t{c['voce_mft']}\t{c['percorso']}\n")
                elif esito == "fallito":
                    conteggi["falliti"] += 1
                    es.errore("estrazione fallita", sorgente_id=c["sorgente_id"], dove=c["voce_mft"], eccezione=dato)
                    registro.write(f"fallito\t-\t-\t-\t{c['voce_mft']}\t{c['percorso']}\t{dato}\n")
                else:
                    conteggi["rimasti"] += 1
        if conteggi["rimasti"]:
            es.nota = f"interrotto per limite di tempo: {conteggi['rimasti']} file da estrarre al prossimo lancio"
    registro.close()
    totale = caso.db.execute(
        "SELECT count(*), coalesce(sum(e.dimensione), 0) FROM estratto e JOIN sorgente s USING(sorgente_id) WHERE s.padre_id = ?",
        (part["sorgente_id"],)).fetchone()
    riepilogo = es.riepilogo() | {
        "partizione": sigla, "cartella": str(radice), "candidati": len(scelti), **conteggi,
        "per_categoria_questo_lancio": {k: {"file": v[0], "byte": v[1]} for k, v in sorted(per_categoria.items())},
        "totale_estratti": totale[0], "totale_byte": totale[1], "completo": conteggi["rimasti"] == 0,
    }
    print(json.dumps(riepilogo, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (casodb.ErroreCaso, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
