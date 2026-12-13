# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Interrogazioni pronte sul database del caso.

    uv run cerca.py --caso CASO stato                               # che cosa c'è: fasi, conteggi per tipo, errori
    uv run cerca.py --caso CASO parola "mario downloads"            # tutte le parole (AND), sull'indice a tutto testo
    uv run cerca.py --caso CASO parola 'rust*'                      # prefisso; "tra virgolette" = frase
    uv run cerca.py --caso CASO frase "esecuzione di prova"         # frase esatta
    uv run cerca.py --caso CASO prefisso rustd                      # ogni parola come prefisso
    uv run cerca.py --caso CASO numero "333 123 4567"               # il numero a gruppi o compatto, in qualunque forma sia scritto
    uv run cerca.py --caso CASO host esempio.org                    # URL, macchine e posta per host
    uv run cerca.py --caso CASO parametro "q=caffè"                 # parametri degli URL (nome=valore o solo valore)
    uv run cerca.py --caso CASO percorso "Users mario Downloads"    # nei percorsi dei file (vivo e copie shadow)
    uv run cerca.py --caso CASO url "esempio.org"                   # negli hit che hanno un campo URL (sottostringa)
    uv run cerca.py --caso CASO finestra 2024-03-05T09:30 2024-03-05T10:00 [--tipo "Prefetch%"]
    uv run cerca.py --caso CASO sorgente "Users/mario/Downloads/%"  # file e hit ricavati da quei file
    uv run cerca.py --caso CASO programma "calc"                    # esecuzioni di un programma da tutte le fonti
    uv run cerca.py --caso CASO hit 1234                            # scheda completa di un hit
    uv run cerca.py --caso CASO sql "SELECT ... FROM v_conteggi"    # una SELECT libera (sola lettura)

Opzioni comuni: --limite N (predefinito 50), --formato tabella|tsv|json.
Le ricerche a tutto testo (parola, frase, prefisso, numero, host, parametro) vogliono l'indice (`indice.py`):
senza maiuscole né accenti, numeri con o senza separatori, percorsi per parti, URL per host e parametro.
Per ogni risultato: tipo, data principale (evento o esecuzione se c'è, altrimenti creazione, modifica...),
sorgente, ambiente (vivo, cancellato, vssN, carving) e il punto trovato. --solo-unici toglie gli hit secondari
della deduplica; --tipo restringe a un tipo (LIKE); --ordina data per avere i risultati in ordine di data.
--senza-noti (parola e simili, finestra, sorgente) esclude ciò che viene da file marcati "noto: ..." da hash-noti.py (software noto,
p.es. NSRL); i "noto cattivo: ..." restano. Le date sono UTC. Il database è un indice: ogni fatto che finisce in una relazione va
riverificato sull'evidenza, partendo dalla sorgente e dalla posizione indicate dall'hit.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import ricerca     # noqa: E402
import tempo       # noqa: E402


def stampa(righe, formato: str, intestazione: list[str] | None = None) -> None:
    righe = [dict(r) for r in righe]
    if formato == "json":
        print(json.dumps(righe, ensure_ascii=False, indent=1))
        return
    if not righe:
        print("(nessun risultato)")
        return
    colonne = intestazione or list(righe[0])

    def cella(v, largo=None):
        t = "" if v is None else str(v).replace("\n", " ").replace("\t", " ").replace("\r", " ")
        return t if largo is None or len(t) <= largo else t[:largo - 1] + "…"

    if formato == "tsv":
        print("\t".join(colonne))
        for r in righe:
            print("\t".join(cella(r.get(c)) for c in colonne))
        return
    print("| " + " | ".join(colonne) + " |")
    print("|" + "|".join("---" for _ in colonne) + "|")
    for r in righe:
        print("| " + " | ".join(cella(r.get(c), 160).replace("|", "\\|") for c in colonne) + " |")


DATA_PRINCIPALE = ("(SELECT fd.data_utc FROM frammento fd JOIN campo cd ON cd.campo_id = fd.campo_id "
                   "WHERE fd.hit_id = h.hit_id AND fd.data_us IS NOT NULL AND coalesce(cd.ruolo, '') <> 'data_scadenza' "
                   "ORDER BY CASE cd.ruolo WHEN 'data_evento' THEN 0 WHEN 'data_esecuzione' THEN 1 WHEN 'data_creazione' THEN 2 "
                   "WHEN 'data_modifica' THEN 3 WHEN 'data_accesso' THEN 4 ELSE 5 END, cd.ordine LIMIT 1)")
AMBIENTE = ("CASE WHEN h.meccanismo = 'carving' THEN 'carving' WHEN so.copia_shadow IS NOT NULL THEN 'vss' || so.copia_shadow "
            "WHEN h.recuperato = 1 THEN 'cancellato' ELSE 'vivo' END")


def senza_noti(col_hit: str) -> str:
    """Condizione SQL: l'hit `col_hit` non viene dal file primario di un file marcato "noto: ..." (hash-noti.py, noti-buoni)."""
    return ("NOT EXISTS (SELECT 1 FROM posizione pn JOIN etichetta en ON en.sorgente_id = pn.sorgente_id "
            f"WHERE pn.hit_id = {col_hit} AND pn.ordine = 0 AND en.etichetta LIKE 'noto: %')")


def ricerca_testo(caso, modo: str, testo: str, args, lim: int, f: str) -> None:
    """Ricerca a tutto testo sugli hit con l'indice FTS5."""
    db = caso.db
    try:
        match = ricerca.interroga(testo, modo)
    except ValueError as e:
        raise casodb.ErroreCaso(str(e)) from e
    nuovi = db.execute("SELECT count(*) FROM hit WHERE hit_id NOT IN (SELECT hit_id FROM ricerca_hit)").fetchone()[0]
    indicizzati = db.execute("SELECT count(*) FROM ricerca_hit").fetchone()[0]
    if indicizzati == 0 and nuovi:
        raise casodb.ErroreCaso("l'indice di ricerca è vuoto: lanciare indice.py --caso CASO (o elabora.py, fase indice)")
    if nuovi:
        print(f"attenzione: {nuovi} hit non sono ancora nell'indice (lanciare indice.py): non compaiono nei risultati", file=sys.stderr)
    dove, arg = ["ricerca_fts MATCH ?"], [match]
    if args.tipo:
        dove.append("t.nome LIKE ?")
        arg.append(args.tipo)
    if args.solo_unici:
        dove.append("NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id)")
    if args.senza_noti:
        dove.append(senza_noti("h.hit_id"))
    ordine = "data_principale, x.rank" if args.ordina == "data" else "x.rank"
    righe = db.execute(
        "SELECT h.hit_id, t.nome AS artefatto, " + DATA_PRINCIPALE + " AS data_principale, so.percorso AS sorgente, "
        + AMBIENTE + " AS ambiente, snippet(ricerca_fts, -1, '[', ']', '…', 14) AS trovato "
        "FROM ricerca_fts x JOIN hit h ON h.hit_id = x.rowid JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id "
        "LEFT JOIN posizione po ON po.hit_id = h.hit_id AND po.ordine = 0 LEFT JOIN sorgente so ON so.sorgente_id = po.sorgente_id "
        f"WHERE {' AND '.join(dove)} ORDER BY {ordine} LIMIT ?", arg + [lim]).fetchall()
    print(f"(indice a tutto testo, modo {modo}: {match}; {len(righe)} risultati, limite {lim})", file=sys.stderr)
    stampa(righe, f, ["hit_id", "artefatto", "data_principale", "sorgente", "ambiente", "trovato"])


def ricerca_percorso(caso, testo: str, lim: int, f: str) -> None:
    try:
        match = ricerca.interroga(testo, "parola")
    except ValueError as e:
        raise casodb.ErroreCaso(str(e)) from e
    if caso.db.execute("SELECT count(*) FROM ricerca_percorso").fetchone()[0] == 0:
        raise casodb.ErroreCaso("l'indice dei percorsi è vuoto: lanciare indice.py --caso CASO")
    righe = caso.db.execute(
        "SELECT s.percorso, (SELECT group_concat(CASE WHEN s2.copia_shadow IS NOT NULL THEN 'vss' || s2.copia_shadow "
        "WHEN s2.cancellato = 0 THEN 'vivo' ELSE 'cancellato' END, ',') FROM sorgente s2 WHERE s2.percorso = s.percorso COLLATE NOCASE "
        "AND s2.tipo IN ('file','cartella','ads')) AS presente_in, s.dimensione, s.modificato_utc, s.sorgente_id "
        "FROM ricerca_percorsi_fts x JOIN sorgente s ON s.sorgente_id = x.rowid WHERE ricerca_percorsi_fts MATCH ? "
        "ORDER BY x.rank LIMIT ?", (match.replace("host :", ""), lim)).fetchall()
    print(f"(indice dei percorsi: {match}; {len(righe)} risultati, limite {lim})", file=sys.stderr)
    stampa(righe, f, ["percorso", "presente_in", "dimensione", "modificato_utc", "sorgente_id"])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--limite", type=int, default=50)
    ap.add_argument("--formato", choices=("tabella", "tsv", "json"), default="tabella")
    comuni = argparse.ArgumentParser(add_help=False)          # le stesse opzioni valgono anche dopo il sottocomando
    comuni.add_argument("--limite", type=int, default=argparse.SUPPRESS)
    comuni.add_argument("--formato", choices=("tabella", "tsv", "json"), default=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="comando", required=True)
    sub.add_parser("stato", parents=[comuni], help="fasi eseguite, conteggi per tipo, errori")
    for nome_modo, aiuto in (("parola", "tutte le parole (AND); abc* prefisso; \"frase\"; con separatori diventa frase; numeri a gruppi anche compatti"),
                             ("frase", "la frase esatta"), ("prefisso", "ogni parola come prefisso"),
                             ("numero", "un numero in tutte le forme (con o senza spazi, punti, trattini)"),
                             ("host", "per host: server degli URL, macchine, dominio della posta"),
                             ("parametro", "per parametro degli URL: nome=valore o solo valore")):
        p = sub.add_parser(nome_modo, parents=[comuni], help=aiuto)
        p.add_argument("testo")
        p.add_argument("--tipo", help="solo questo tipo di artefatto (LIKE)")
        p.add_argument("--solo-unici", action="store_true", help="senza gli hit secondari della deduplica")
        p.add_argument("--senza-noti", action="store_true", help='senza gli hit dei file marcati "noto: ..." (hash-noti.py)')
        p.add_argument("--ordina", choices=("rilevanza", "data"), default="rilevanza")
    p = sub.add_parser("percorso", parents=[comuni], help="cerca per parti nei percorsi dei file (vivo e copie shadow)")
    p.add_argument("testo")
    p = sub.add_parser("url", parents=[comuni], help="cerca negli hit con un campo di ruolo URL")
    p.add_argument("testo")
    p = sub.add_parser("finestra", parents=[comuni], help="tutto ciò che ha una data nella finestra (UTC)")
    p.add_argument("da")
    p.add_argument("a")
    p.add_argument("--tipo", help="solo questo tipo di artefatto (LIKE)")
    p.add_argument("--solo-unici", action="store_true", help="senza gli hit secondari della deduplica")
    p.add_argument("--senza-noti", action="store_true", help='senza gli hit dei file marcati "noto: ..." (hash-noti.py)')
    p = sub.add_parser("sorgente", parents=[comuni], help="file che corrispondono al percorso (LIKE) e hit ricavati da essi")
    p.add_argument("percorso")
    p.add_argument("--senza-noti", action="store_true", help='senza i file marcati "noto: ..." (hash-noti.py)')
    p = sub.add_parser("programma", parents=[comuni], help="esecuzioni di un programma da tutte le fonti")
    p.add_argument("testo")
    p = sub.add_parser("hit", parents=[comuni], help="scheda completa di un hit")
    p.add_argument("hit_id", type=int)
    p = sub.add_parser("sql", parents=[comuni], help="una SELECT libera")
    p.add_argument("istruzione")
    args = ap.parse_args()

    casodb.migra(args.caso)                      # un caso creato prima della revisione 2 non ha ancora indice e viste nuove
    caso = casodb.apri(args.caso, sola_lettura=True)
    db = caso.db
    lim = max(1, args.limite)
    f = args.formato

    if args.comando == "stato":
        print("## Caso")
        stampa(db.execute("SELECT chiave, valore FROM caso ORDER BY chiave"), f)
        print("\n## Partizioni")
        stampa(db.execute("SELECT sigla, settore_inizio, n_settori, file_system, etichetta, enumerata, "
                          "(SELECT count(*) FROM copia_shadow c WHERE c.partizione_id = p.partizione_id) AS copie_shadow, "
                          "(SELECT count(*) FROM sorgente s WHERE s.padre_id = p.sorgente_id) AS voci, "
                          "(SELECT count(*) FROM sorgente s WHERE s.padre_id = p.sorgente_id AND s.sha256 IS NOT NULL) AS con_hash "
                          "FROM partizione p ORDER BY partizione_id"), f)
        print("\n## Fasi e parser (ultima esecuzione di ciascuno)")
        stampa(db.execute("SELECT fase, parser, ambito, stato, inizio_utc, durata_s, n_ingressi, n_hit, n_errori, n_avvisi "
                          "FROM v_stato ORDER BY esecuzione_id"), f)
        print("\n## File estratti per categoria")
        stampa(db.execute("SELECT categoria, count(*) AS file, sum(dimensione) AS byte FROM estratto GROUP BY 1 ORDER BY 1"), f)
        print("\n## Copie shadow")
        stampa(db.execute("SELECT sigla, numero, creata_utc, voci, file_estratti, byte_estratti FROM v_copie_shadow ORDER BY sigla, numero"), f)
        print("\n## Hit per tipo di artefatto (unici = senza i secondari della deduplica)")
        stampa(db.execute("SELECT c.gruppo, c.nome, c.parser, c.n_hit, c.da_parsing, c.da_carving, c.derivati, c.recuperati, "
                          "u.n_unici, u.n_secondari FROM v_conteggi c JOIN v_conteggi_unici u ON u.nome = c.nome "
                          "ORDER BY c.gruppo, c.nome"), f)
        print("\n## Errori e avvisi")
        stampa(db.execute("SELECT fase, parser, ambito, livello, count(*) AS n, min(messaggio) AS esempio FROM v_errori "
                          "GROUP BY 1, 2, 3, 4 ORDER BY 1, 2"), f)
    elif args.comando in ("parola", "frase", "prefisso", "numero", "host", "parametro"):
        ricerca_testo(caso, args.comando, args.testo, args, lim, f)
    elif args.comando == "percorso":
        ricerca_percorso(caso, args.testo, lim, f)
    elif args.comando == "url":
        stampa(db.execute("SELECT data_utc, artefatto, campo, url, hit_id, recuperato FROM v_url WHERE url LIKE ? "
                          "ORDER BY data_utc LIMIT ?", (f"%{args.testo}%", lim)), f,
               ["data_utc", "artefatto", "campo", "url", "hit_id", "recuperato"])
    elif args.comando == "finestra":
        da, a = tempo.da_iso(args.da), tempo.da_iso(args.a)
        if da is None or a is None:
            raise casodb.ErroreCaso("date non riconosciute: usare AAAA-MM-GG o AAAA-MM-GGTHH:MM[:SS] (UTC)")
        sql = ("SELECT data_utc, artefatto, evento, riepilogo, sorgente, hit_id, recuperato FROM "
               + ("v_timeline_unica" if args.solo_unici else "v_timeline") + " t WHERE data_us >= ? AND data_us < ?")
        arg: list = [da.us, a.us]
        if args.senza_noti:
            sql += " AND " + senza_noti("t.hit_id")
        if args.tipo:
            sql += " AND artefatto LIKE ?"
            arg.append(args.tipo)
        stampa(db.execute(sql + " ORDER BY data_us LIMIT ?", arg + [lim]), f,
               ["data_utc", "artefatto", "evento", "riepilogo", "sorgente", "hit_id", "recuperato"])
    elif args.comando == "sorgente":
        modello = args.percorso.replace("\\", "/").lstrip("/")
        noti = ("AND NOT EXISTS (SELECT 1 FROM etichetta en WHERE en.sorgente_id = {} AND en.etichetta LIKE 'noto: %') "
                if args.senza_noti else "")
        print("## File")
        stampa(db.execute("SELECT sorgente_id, percorso, voce_mft, dimensione, cancellato, copia_shadow, creato_utc, modificato_utc, "
                          "accesso_utc, mft_modificato_utc, sha256, tipo_rilevato FROM sorgente WHERE percorso LIKE ? "
                          + noti.format("sorgente.sorgente_id") + "ORDER BY percorso LIMIT ?", (modello, lim)), f)
        print("\n## Hit ricavati da quei file")
        stampa(db.execute("SELECT percorso, artefatto, n_hit, cancellato, copia_shadow FROM v_per_sorgente v WHERE percorso LIKE ? "
                          + noti.format("v.sorgente_id") + "ORDER BY percorso, artefatto LIMIT ?", (modello, lim)), f)
    elif args.comando == "programma":
        stampa(db.execute("SELECT ultima_esecuzione_utc, programma, conteggio, fonte, hit_id, recuperato FROM v_esecuzioni "
                          "WHERE programma LIKE ? ORDER BY ultima_esecuzione_utc LIMIT ?", (f"%{args.testo}%", lim)), f,
               ["ultima_esecuzione_utc", "programma", "conteggio", "fonte", "hit_id", "recuperato"])
    elif args.comando == "hit":
        h = db.execute("SELECT h.*, t.nome AS artefatto, t.gruppo, e.parser, e.versione, e.comando FROM hit h "
                       "JOIN tipo_artefatto t USING(tipo_id) JOIN esecuzione e USING(esecuzione_id) WHERE hit_id = ?",
                       (args.hit_id,)).fetchone()
        if h is None:
            raise casodb.ErroreCaso(f"hit {args.hit_id} inesistente")
        print(f"## Hit {args.hit_id}: {h['artefatto']} ({h['gruppo']})")
        print(f"meccanismo {h['meccanismo']}, recuperato {h['recuperato']}, impronta {h['impronta']}")
        print(f"prodotto da: {h['parser']} {h['versione'] or ''} — `{h['comando']}`\n")
        stampa(db.execute("SELECT c.nome AS campo, c.tipo_dato AS tipo, c.ruolo, "
                          "coalesce(f.data_utc, f.testo, f.intero, f.reale) AS valore, "
                          "CASE WHEN f.data_locale = 1 THEN 'ora locale, originale: ' || coalesce(f.testo, '') END AS nota "
                          "FROM frammento f JOIN campo c USING(campo_id) WHERE f.hit_id = ? ORDER BY c.ordine", (args.hit_id,)), f)
        print("\n## Posizioni (da qui si riverifica sull'evidenza)")
        stampa(db.execute("SELECT p.ordine, s.percorso, s.voce_mft, s.copia_shadow, s.cancellato, p.tipo, p.valore, p.scostamento, "
                          "(SELECT e.percorso_locale FROM estratto e WHERE e.sorgente_id = s.sorgente_id LIMIT 1) AS estratto_in, s.sha256 "
                          "FROM posizione p JOIN sorgente s USING(sorgente_id) WHERE p.hit_id = ? ORDER BY p.ordine", (args.hit_id,)), f)
    elif args.comando == "sql":
        if not args.istruzione.lstrip().lower().startswith(("select", "with")):
            raise casodb.ErroreCaso("solo SELECT (il caso è aperto in sola lettura)")
        stampa(db.execute(args.istruzione).fetchmany(lim), f)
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
