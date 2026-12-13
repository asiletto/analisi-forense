# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Esporta la timeline unificata del caso in CSV o TSV, per finestra di date e per tipo di artefatto.

    uv run timeline.py --caso CASO --da 2024-03-05 --a 2024-03-06 > timeline.csv
    uv run timeline.py --caso CASO --da 2024-03-05T09:30 --a 2024-03-05T10:00 --tipo "Prefetch%" --formato tsv
    uv run timeline.py --caso CASO --da 2024-03-05 --a 2024-03-06 --con-file-system --uscita timeline.csv

Le date sono UTC. --da è compresa, --a è esclusa. Senza --da/--a esporta tutto (può essere enorme).
--tipo e --gruppo accettano i caratteri jolly di SQL LIKE (%) e sono ripetibili.
--con-file-system aggiunge le date di creazione, modifica, accesso e modifica della voce MFT
dei file (tabella sorgente), con artefatto "File system".
--senza-duplicati toglie gli hit secondari della deduplica (vista v_timeline_unica; vedi deduplica.py):
resta, per ogni contenuto identico, l'hit del volume vivo o della copia più vecchia in cui compare.
--sorgente MODELLO (LIKE, ripetibile) tiene gli hit il cui file di origine corrisponde: 'Users/mario/%'.
--utente NOME tiene gli hit di quell'utente: file di origine sotto Users/NOME/ oppure un campo con ruolo
"utente" uguale a NOME (maiuscole indifferenti). Con --con-file-system vale anche per i file.
--ambiente vivo|cancellato|vss|vssN|snap|snapN|carving tiene gli hit di quell'ambiente (vss = qualunque copia shadow di
Windows; snap = qualunque istantanea APFS, snapN = la numero N: i suoi file hanno il numero in `sorgente.copia_shadow`);
--solo-vivo è un'abbreviazione di --ambiente vivo. Le righe che vengono da un'istantanea APFS hanno in `sorgente`
il suffisso " [istantanea APFS N]" e, quelle del file system, " | istantanea APFS N (xid X)" nel riepilogo.

Colonne: data_utc, artefatto, evento (nome del campo data), riepilogo (primi campi dell'hit),
sorgente (file di origine), hit_id, recuperato (1 = da copia shadow o carving),
ora_locale (1 = la fonte era in ora locale ed è stata convertita).
Le date di scadenza (cookie, certificati) sono escluse. Le date in ora locale di cui non
si conosce il fuso non hanno un valore UTC e quindi non compaiono.
"""
import argparse
import csv
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import tempo       # noqa: E402


# Le istantanee APFS stanno nella tabella `copia_shadow` come le copie VSS, con identificativo `apfs-xid:XID` (lib/istantanee_apfs.py).
# Il file di un'istantanea ha come padre la sorgente 'copia_shadow' della riga.
_E_APFS_HIT = "EXISTS (SELECT 1 FROM copia_shadow cs WHERE cs.sorgente_id = s.padre_id AND cs.identificativo LIKE 'apfs-xid:%')"
_N_APFS_HIT = ("SELECT cs.numero FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id JOIN copia_shadow cs "
               "ON cs.sorgente_id = s.padre_id WHERE p.hit_id = t.hit_id AND p.ordine = 0 AND cs.identificativo LIKE 'apfs-xid:%'")
_DA_FS = "FROM sorgente sf JOIN copia_shadow cs ON cs.sorgente_id = sf.padre_id WHERE sf.sorgente_id = v_timeline_file.sorgente_id"
_E_APFS_FS = f"EXISTS (SELECT 1 {_DA_FS} AND cs.identificativo LIKE 'apfs-xid:%')"
_XID_FS = f"(SELECT substr(cs.identificativo, 10) {_DA_FS})"


def istante(testo: str | None, nome: str):
    if not testo:
        return None
    i = tempo.da_iso(testo)
    if i is None:
        raise casodb.ErroreCaso(f"{nome}: data non riconosciuta {testo!r} (usare AAAA-MM-GG o AAAA-MM-GGTHH:MM[:SS], UTC)")
    return i


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--da", help="inizio della finestra, UTC, compreso")
    ap.add_argument("--a", help="fine della finestra, UTC, esclusa")
    ap.add_argument("--tipo", action="append", default=[], help="nome del tipo di artefatto (LIKE, ripetibile)")
    ap.add_argument("--gruppo", action="append", default=[], help="gruppo di artefatti (LIKE, ripetibile)")
    ap.add_argument("--escludi", action="append", default=[], help="tipo di artefatto da escludere (LIKE, ripetibile)")
    ap.add_argument("--con-file-system", action="store_true", help="aggiunge le date dei file dalla tabella sorgente")
    ap.add_argument("--solo-recuperati", action="store_true")
    ap.add_argument("--senza-duplicati", action="store_true", help="toglie gli hit secondari della deduplica")
    ap.add_argument("--sorgente", action="append", default=[], help="file di origine dell'hit (LIKE, ripetibile)")
    ap.add_argument("--utente", help="hit di questo utente (percorso sotto Users/NOME/ o campo con ruolo utente)")
    ap.add_argument("--ambiente", help="vivo, cancellato, vss, vssN o carving")
    ap.add_argument("--solo-vivo", action="store_true", help="come --ambiente vivo")
    ap.add_argument("--formato", choices=("csv", "tsv"), default="csv")
    ap.add_argument("--uscita", help="file di destinazione (predefinito: stdout)")
    ap.add_argument("--limite", type=int, default=0, help="numero massimo di righe (0 = nessun limite)")
    args = ap.parse_args()

    casodb.migra(args.caso)                      # un caso creato prima della revisione 2 non ha le viste nuove
    caso = casodb.apri(args.caso, sola_lettura=True)
    da, a = istante(args.da, "--da"), istante(args.a, "--a")
    if args.solo_vivo:
        args.ambiente = "vivo"
    dove, arg = ["1=1"], []
    if da:
        dove.append("t.data_us >= ?"); arg.append(da.us)
    if a:
        dove.append("t.data_us < ?"); arg.append(a.us)
    for colonna, valori, segno in (("artefatto", args.tipo, ""), ("gruppo", args.gruppo, ""), ("artefatto", args.escludi, "NOT ")):
        if valori and not segno:
            dove.append("(" + " OR ".join(f"t.{colonna} LIKE ?" for _ in valori) + ")"); arg.extend(valori)
        for v in (valori if segno else []):
            dove.append(f"t.{colonna} NOT LIKE ?"); arg.append(v)
    if args.solo_recuperati:
        dove.append("t.recuperato = 1")
    # filtri sulla prima posizione dell'hit (il file di origine)
    posizione = "EXISTS (SELECT 1 FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id WHERE p.hit_id = t.hit_id AND p.ordine = 0 AND {})"
    if args.sorgente:
        dove.append("(" + " OR ".join(posizione.format("s.percorso LIKE ?") for _ in args.sorgente) + ")"); arg.extend(args.sorgente)
    if args.utente:
        nome = args.utente.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        dove.append("(" + posizione.format("(s.percorso LIKE ? ESCAPE '\\' OR s.percorso LIKE ? ESCAPE '\\')")
                    + " OR EXISTS (SELECT 1 FROM frammento fu JOIN campo cu ON cu.campo_id = fu.campo_id WHERE fu.hit_id = t.hit_id "
                    "AND cu.ruolo = 'utente' AND fu.testo = ? COLLATE NOCASE))")
        arg.extend([f"Users/{nome}/%", f"Documents and Settings/{nome}/%", args.utente])
    if args.ambiente:
        amb = args.ambiente.lower()
        if amb == "vivo":
            dove.append("t.meccanismo <> 'carving' AND t.recuperato = 0")
        elif amb == "cancellato":
            dove.append("t.meccanismo <> 'carving' AND t.recuperato = 1 AND NOT " + posizione.format("s.copia_shadow IS NOT NULL"))
        elif amb == "carving":
            dove.append("t.meccanismo = 'carving'")
        elif amb == "vss":
            dove.append(posizione.format("s.copia_shadow IS NOT NULL AND NOT " + _E_APFS_HIT))
        elif amb.startswith("vss") and amb[3:].isdigit():
            dove.append(posizione.format("s.copia_shadow = ? AND NOT " + _E_APFS_HIT)); arg.append(int(amb[3:]))
        elif amb == "snap":
            dove.append(posizione.format(_E_APFS_HIT))
        elif amb.startswith("snap") and amb[4:].isdigit():
            dove.append(posizione.format("s.copia_shadow = ? AND " + _E_APFS_HIT)); arg.append(int(amb[4:]))
        else:
            raise casodb.ErroreCaso("--ambiente: vivo, cancellato, vss, vssN, snap, snapN o carving")
    vista = "v_timeline_unica" if args.senza_duplicati else "v_timeline"
    sql = ("SELECT t.data_utc, t.artefatto, t.evento, t.riepilogo, t.sorgente || coalesce(' [istantanea APFS ' || (" + _N_APFS_HIT
           + ") || ']', ''), t.hit_id, t.recuperato, t.data_locale "
           f"FROM {vista} t WHERE {' AND '.join(dove)}")
    argomenti = list(arg)
    if args.con_file_system and not args.solo_recuperati:
        dove_fs, arg_fs = ["1=1"], []
        if da:
            dove_fs.append("data_utc >= ?"); arg_fs.append(da.iso)
        if a:
            dove_fs.append("data_utc < ?"); arg_fs.append(a.iso)
        if args.sorgente:
            dove_fs.append("(" + " OR ".join("percorso LIKE ?" for _ in args.sorgente) + ")"); arg_fs.extend(args.sorgente)
        if args.utente:
            nome = args.utente.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            dove_fs.append("(percorso LIKE ? ESCAPE '\\' OR percorso LIKE ? ESCAPE '\\')")
            arg_fs.extend([f"Users/{nome}/%", f"Documents and Settings/{nome}/%"])
        if args.ambiente:
            amb = args.ambiente.lower()
            if amb == "vivo":
                dove_fs.append("copia_shadow IS NULL AND cancellato = 0")
            elif amb == "cancellato":
                dove_fs.append("copia_shadow IS NULL AND cancellato <> 0")
            elif amb == "vss":
                dove_fs.append("copia_shadow IS NOT NULL AND NOT " + _E_APFS_FS)
            elif amb.startswith("vss"):
                dove_fs.append("copia_shadow = ? AND NOT " + _E_APFS_FS); arg_fs.append(int(amb[3:]))
            elif amb == "snap":
                dove_fs.append(_E_APFS_FS)
            elif amb.startswith("snap"):
                dove_fs.append("copia_shadow = ? AND " + _E_APFS_FS); arg_fs.append(int(amb[4:]))
            else:
                dove_fs.append("0")                   # il carving non ha date di file system
        sql += (" UNION ALL SELECT data_utc, 'File system', evento, 'dimensione=' || coalesce(dimensione, '') || "
                "CASE cancellato WHEN 0 THEN '' ELSE ' | cancellato' END || CASE WHEN copia_shadow IS NULL THEN '' WHEN " + _E_APFS_FS
                + " THEN ' | istantanea APFS ' || copia_shadow || ' (xid ' || " + _XID_FS + " || ')' ELSE ' | copia shadow ' || copia_shadow END, "
                f"percorso, NULL, 0, 0 FROM v_timeline_file WHERE {' AND '.join(dove_fs)}")
        argomenti += arg_fs
    sql += " ORDER BY 1"
    if args.limite:
        sql += f" LIMIT {int(args.limite)}"

    uscita = open(args.uscita, "w", encoding="utf-8", newline="") if args.uscita else sys.stdout
    scrittore = csv.writer(uscita, delimiter="\t" if args.formato == "tsv" else ",", lineterminator="\n")
    scrittore.writerow(["data_utc", "artefatto", "evento", "riepilogo", "sorgente", "hit_id", "recuperato", "ora_locale"])
    n = 0
    for r in caso.db.execute(sql, argomenti):
        riga = list(r)
        if riga[3]:
            riga[3] = riga[3].replace("\r", " ").replace("\n", " ").replace("\t", " ")[:1000]
        scrittore.writerow(riga)
        n += 1
    if args.uscita:
        uscita.close()
    else:
        sys.stdout.flush()
    print(f"{n} righe" + (f" in {args.uscita}" if args.uscita else ""), file=sys.stderr)
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
    except BrokenPipeError:                                   # uscita troncata da head o simili
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
