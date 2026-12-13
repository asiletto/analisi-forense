# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Elenca le istantanee (snapshot) di un volume APFS, le enumera e ne estrae i file ammessi diversi dal volume vivo.

    uv run istantanee-apfs.py --caso CASO [--partizione P2V2] [--istantanea N ...] [--solo-enumera | --solo-estrai]
                              [--gruppo NOME ...] [--modello MODELLO ...] [--minuti N] [--ricomincia] [--elenca]

È l'equivalente APFS di `copie-shadow.py` (stesso modello, stesse tabelle: vedi `lib/istantanee_apfs.py`):
  1. REGISTRA le istantanee del volume (`fsstat -P apfs -B BLOCCO`, sezione "Snapshots"): una riga `copia_shadow` per ognuna
     (`numero` 1 = la più vecchia, `identificativo` = apfs-xid:XID, `creata_utc`) e una sorgente 'copia_shadow' con gli attributi
     `apfs_xid`, `apfs_nome`, `apfs_dataless`. Già fatto da `crea-caso` per i volumi non cifrati; qui è rilanciabile.
  2. ENUMERA ogni istantanea con `fls -r -m / -P apfs -B BLOCCO -S XID` in `sorgente` (padre = la sorgente dell'istantanea,
     colonna `copia_shadow` = numero).
  3. ESTRAE in CASO/estratti/<sigla>-SNAP<k>/ solo i file che corrispondono ai modelli di `estrai-sistema` e sono di un tipo
     ammesso, e solo se il loro SHA-256 è diverso da quello di ogni versione già vista (volume vivo e istantanee più vecchie):
     un file cancellato o modificato dopo l'istantanea risulta "diverso dal vivo". Se è uguale non resta nulla su disco.
  I parser si rilanciano poi su quelle cartelle con `--copia-shadow k` (lo fa `elabora.py`): i loro hit sono `recuperato`.
Si può interrompere (--minuti) e rilanciare. L'istantanea 'dataless' (senza dati propri) si registra ma non si legge.
Una sola lettura per il volume: sola lettura dell'immagine, nessun file sospetto su disco.
"""
import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb            # noqa: E402
import immagine          # noqa: E402
import istantanee_apfs   # noqa: E402

QUI = Path(__file__).resolve().parent


def carica_estrai_sistema():
    spec = importlib.util.spec_from_file_location("estrai_sistema", QUI / "estrai-sistema.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--partizione", help="sigla del volume APFS (predefinita: la principale del caso)")
    ap.add_argument("--istantanea", "--copia", dest="copia", type=int, action="append",
                    help="solo questa istantanea (numero, ripetibile; predefinito: tutte)")
    ap.add_argument("--solo-enumera", action="store_true", help="solo l'elenco dei file, nessuna estrazione")
    ap.add_argument("--solo-estrai", action="store_true", help="salta l'enumerazione (deve essere già stata fatta)")
    ap.add_argument("--gruppo", action="append", help="solo questo gruppo di estrazione.toml (ripetibile)")
    ap.add_argument("--modello", action="append", help="solo questo modello di percorso (ripetibile)")
    ap.add_argument("--minuti", type=float, default=0, help="si ferma in modo pulito dopo N minuti (0 = mai)")
    ap.add_argument("--dimensione-max", type=int, default=8 << 30, help="salta i file più grandi (predefinito 8 GiB)")
    ap.add_argument("--ricomincia", action="store_true",
                    help="dimentica l'estrazione già fatta delle istantanee scelte (cancella CASO/estratti/<sigla>-SNAP<k>/ e gli hash) e la rifà")
    ap.add_argument("--elenca", action="store_true", help="mostra le istantanee e che cosa verrebbe fatto, senza leggere i file")
    args = ap.parse_args(argv)

    caso = casodb.apri(args.caso)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    if not istantanee_apfs.volume_apfs(part):
        raise casodb.ErroreCaso(f"{sigla} non è un volume APFS: per le copie shadow di Windows usare copie-shadow.py")
    img = immagine.Immagine(caso.percorso_immagine())
    registrate = istantanee_apfs.registra(caso, part, img)
    righe = [r for r in registrate if not args.copia or r["numero"] in args.copia]
    if not righe:
        print(json.dumps({"partizione": sigla, "copie": [], "nota": "nessuna istantanea APFS nel volume"}))
        caso.chiudi()
        return 0
    if args.elenca:
        for r in righe:
            n = caso.db.execute("SELECT count(*) FROM sorgente WHERE padre_id = ?", (r["sorgente_id"],)).fetchone()[0]
            print(f"istantanea {r['numero']}  xid {caso.attributo(r['sorgente_id'], 'apfs_xid')}  {r['creata_utc']}  "
                  f"{caso.attributo(r['sorgente_id'], 'apfs_nome')}  voci già enumerate: {n}")
        caso.chiudi()
        return 0
    if args.ricomincia:
        for r in righe:
            istantanee_apfs.azzera_estrazione(caso, part, r)
    estrai_sistema = carica_estrai_sistema()
    coppie = estrai_sistema.modelli_richiesti(args.gruppo, args.modello)
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    t_inizio = time.monotonic()
    esiti = []
    for r in righe:
        k = r["numero"]
        ambito = istantanee_apfs.sigla_istantanea(sigla, k)
        esito = {"copia": k, "creata_utc": r["creata_utc"], "ambito": ambito, "xid": int(caso.attributo(r["sorgente_id"], "apfs_xid"))}
        if caso.attributo(r["sorgente_id"], "apfs_dataless") == "1":
            esito["nota"] = "istantanea dataless: nessun dato proprio da leggere"
            esiti.append(esito)
            continue
        t0 = time.monotonic()
        if not args.solo_estrai and not caso.gia_fatta("enumera-vss", None, ambito):
            with caso.inizia_esecuzione(fase="enumera-vss", ambito=ambito, sostituisci=False) as es:
                esito["enumerazione"] = istantanee_apfs.enumera(caso, img, part, r, es, caso.cartella_log)
            esito["enumerazione"]["durata_s"] = round(time.monotonic() - t0, 1)
        elif not args.solo_estrai:
            esito["enumerazione"] = "già fatta"
        if not args.solo_enumera:
            t1 = time.monotonic()
            if caso.db.execute("SELECT count(*) FROM sorgente WHERE padre_id = ?", (r["sorgente_id"],)).fetchone()[0] == 0:
                raise casodb.ErroreCaso(f"l'istantanea {k} non è stata enumerata")
            with caso.inizia_esecuzione(fase="estrai-vss", ambito=ambito, sostituisci=False) as es:
                scelti = estrai_sistema.candidati(caso, r["sorgente_id"], coppie)
                esito["estrazione"] = istantanee_apfs.estrai(caso, img, part, r, es, scelti, args.dimensione_max, scadenza)
                if esito["estrazione"]["rimasti"]:
                    es.nota = f"interrotto per limite di tempo: {esito['estrazione']['rimasti']} file da elaborare al prossimo lancio"
            esito["estrazione"]["durata_s"] = round(time.monotonic() - t1, 1)
        esiti.append(esito)
    rimasti = sum((e.get("estrazione") or {}).get("rimasti", 0) for e in esiti)
    totale = caso.db.execute("SELECT count(*), coalesce(sum(e.dimensione), 0) FROM estratto e JOIN sorgente s USING(sorgente_id) "
                             "WHERE s.copia_shadow IS NOT NULL").fetchone()
    print(json.dumps({"partizione": sigla, "copie": esiti, "completo": rimasti == 0, "totale_estratti_copie": totale[0],
                      "totale_byte_copie": totale[1], "durata_s": round(time.monotonic() - t_inizio, 1)}, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (casodb.ErroreCaso, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
