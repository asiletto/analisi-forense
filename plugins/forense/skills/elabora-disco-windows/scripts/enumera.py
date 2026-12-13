# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Enumera il file system di una partizione nella tabella `sorgente`.

    uv run enumera.py --caso CASO [--partizione P3] [--bodyfile FILE]

Per ogni file, cartella e flusso alternativo: percorso, voce MFT, dimensione, stato
(allocato, cancellato, orfano), le quattro date $STANDARD_INFORMATION e le quattro
$FILE_NAME. Le date vengono da `fls -r -m` e hanno la precisione del secondo.

- Senza --bodyfile lancia `fls` sull'immagine e salva l'elenco in CASO/log/bodyfile-P<n>.txt
  (minuti su un volume grande: lanciare in background).
- Con --bodyfile usa un elenco già fatto con `TZ=UTC fls -r -m / -o SETTORE IMMAGINE`
  (il prefisso '/' o 'C:/' viene tolto da solo). Il file deve riguardare la stessa partizione.
- Su un volume APFS (sigla P<n>V<k>) `fls` gira con `-P apfs -B BLOCCO`; le date hanno la precisione del secondo
  (i nanosecondi si leggono con `istat`). Con --bodyfile: `fls -r -m / -o SETTORE -P apfs -B BLOCCO IMMAGINE`.
- Su un volume FAT12/16/32 o exFAT le date sono ORA LOCALE del dispositivo (exFAT: UTC con lo scostamento dichiarato):
  convertite in UTC solo se il fuso del caso è noto (`crea-caso.py --fuso`), altrimenti le colonne UTC restano vuote e
  l'originale sta negli attributi `*_locale` (con un avviso); i file cancellati hanno `fat_affidabilita` (Alta, Media,
  Bassa: la Bassa passa a `cancellato = 2` e i parser di formato non la leggono). Vedi lib/fat_cancellati.py.
- Rilanciare non crea doppioni: le voci già presenti vengono saltate.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import fat_cancellati   # noqa: E402
import immagine    # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--partizione", help="sigla della partizione (predefinita: la principale del caso)")
    ap.add_argument("--bodyfile", help="elenco già prodotto da fls -r -m (altrimenti viene generato)")
    args = ap.parse_args()

    caso = casodb.apri(args.caso)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    with caso.inizia_esecuzione(fase="enumera", ambito=sigla, sostituisci=False) as es:
        if args.bodyfile:
            bodyfile = Path(args.bodyfile).expanduser()
            if not bodyfile.is_file():
                raise casodb.ErroreCaso(f"bodyfile non trovato: {bodyfile}")
            es.nota = f"da bodyfile esistente: {bodyfile}"
        else:
            bodyfile = caso.cartella_log / f"bodyfile-{sigla}.txt"
            if not bodyfile.exists():
                img = immagine.Immagine(caso.percorso_immagine())
                img.bodyfile(part["settore_inizio"], bodyfile)
            es.nota = f"da fls: {bodyfile}"

        conteggi = {"file": 0, "cartella": 0, "ads": 0, "cancellati": 0, "orfani": 0}

        def righe():
            for v in immagine.voci_da_bodyfile(bodyfile, apfs=(part['file_system'] or '').upper() == 'APFS'):
                es.conta_ingresso()
                conteggi[v["tipo"]] += 1
                if v["cancellato"]:
                    conteggi["cancellati"] += 1
                if v["orfano"]:
                    conteggi["orfani"] += 1
                v["padre_id"] = part["sorgente_id"]
                yield v

        inserite = caso.aggiungi_sorgenti(righe())
        fat = {}
        if fat_cancellati.tipo_fat(part["file_system"]):
            # FAT/exFAT: date in ora locale (o con scostamento exFAT) e affidabilità dei file cancellati
            img = immagine.Immagine(caso.percorso_immagine())
            fat = {"date": fat_cancellati.normalizza_date(caso, part, img, es),
                   "cancellati": fat_cancellati.analizza_cancellati(caso, part, img, es)}
        caso.db.execute("UPDATE partizione SET enumerata = 1 WHERE partizione_id = ?", (part["partizione_id"],))
        caso.db.execute("ANALYZE sorgente")
    riepilogo = es.riepilogo() | {"partizione": sigla, "bodyfile": str(bodyfile), "voci_lette": es.n_ingressi,
                                  "voci_inserite": inserite, **conteggi} | ({"fat": fat} if fat else {})
    print(json.dumps(riepilogo, ensure_ascii=False))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (casodb.ErroreCaso, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
