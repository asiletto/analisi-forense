# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Confronta caso.db con un caso dello strumento forense di riferimento (Case.mfdb) elaborato sulla stessa evidenza.

    uv run collauda.py --caso CASO --riferimento Case.mfdb                       # tabella complessiva: tutti i tipi, con abbinamento
    uv run collauda.py --caso CASO --riferimento Case.mfdb --senza-abbinamento   # solo conteggi (veloce)
    uv run collauda.py --caso CASO --riferimento Case.mfdb --tutti               # anche i tipi del riferimento che non abbiamo
    uv run collauda.py --caso CASO --riferimento Case.mfdb --tipo "NOME DEL TIPO" [--chiave "@sorgente,Campo"]

Uscita: tabelle Markdown (su stdout, o nel file dato con --uscita).

Tabella complessiva (sempre): una riga per tipo, con le colonne
  tipo | hit nostri: vivo / copie shadow / recuperati (altri) | hit del riferimento: parsing / carving | abbinati | nota
"vivo" = hit del volume vivo; "copie shadow" = hit delle esecuzioni sulle copie (ambito P<n>-VSS<k>); "recuperati" = gli
altri hit marcati recuperati (carving, file cancellati). Gli abbinati si contano sul volume vivo e sulle copie insieme contro
il solo parsing del riferimento, con una chiave scelta in automatico (percorso del file di origine più i primi campi in comune,
con valori confrontabili, che rendono unici gli hit del riferimento). I sotto-tipi derivati (meccanismo "derivato", p.es. gli
eventi per categoria) si confrontano con il parsing del riferimento, non con il carving. La nota dice che cosa non torna.

Confronto campo per campo (--tipo). Gli hit dei due casi si abbinano per chiave:
  @sorgente   il percorso del file di origine sul volume (predefinita: va bene quando c'è un hit per file)
  NOME        il valore di un campo; più elementi separati da virgola formano la chiave
Del riferimento si prendono solo gli hit di parsing (hit_type 0), salvo --anche-carving.
Date: "uguale" al millisecondo (la precisione del riferimento); "uguale al secondo" se coincide
solo il secondo. I campi che nel riferimento sono allegati si confrontano solo per presenza.

Il file del riferimento è aperto in sola lettura (mode=ro, oppure immutable=1 se non ha un WAL)
e non viene mai modificato. È un collaudo dello strumento: una differenza non dice da
sola chi ha ragione, va guardata sull'evidenza.
"""
import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402


def apri_riferimento(percorso: str):
    p = Path(percorso).expanduser()
    if not p.is_file():
        raise casodb.ErroreCaso(f"caso di riferimento non trovato: {p}")
    ha_wal = Path(str(p) + "-wal").exists()
    con = casodb.apri_sqlite_sola_lettura(p, immutabile=not ha_wal)
    try:
        con.execute("SELECT count(*) FROM artifact_version").fetchone()
    except Exception as e:
        raise casodb.ErroreCaso(f"{p} non sembra un Case.mfdb dello strumento di riferimento: {e}") from e
    return con


def md(riga) -> str:
    return "| " + " | ".join("" if c is None else str(c).replace("|", "\\|").replace("\n", " ") for c in riga) + " |"


def tabella(intestazione, righe) -> list[str]:
    return [md(intestazione), md(["---"] * len(intestazione))] + [md(r) for r in righe]


def conteggi_riferimento(ax) -> dict[str, dict]:
    tipi: dict[str, dict] = {}
    for r in ax.execute(
            "SELECT v.artifact_name AS nome, g.group_name AS gruppo, t.mt AS mt, count(*) AS n FROM ("
            "  SELECT h.hit_id, h.artifact_version_id, max(l.hit_type) AS mt FROM scan_artifact_hit h "
            "  LEFT JOIN hit_location l USING(hit_id) GROUP BY h.hit_id) t "
            "JOIN artifact_version v USING(artifact_version_id) "
            "LEFT JOIN artifact_version_group vg USING(artifact_version_id) LEFT JOIN artifact_group g USING(artifact_group_id) "
            "GROUP BY 1, 2, 3"):
        d = tipi.setdefault(r["nome"], {"gruppo": r["gruppo"], "totale": 0, "parsing": 0, "carving": 0, "derivati": 0})
        d["totale"] += r["n"]
        d[{0: "parsing", 1: "carving"}.get(r["mt"], "derivati")] += r["n"]
    return tipi


def sezione_conteggi(caso, ax, tutti: bool) -> list[str]:
    """Lo strumento di riferimento non apre le copie shadow come volumi: il suo parsing si confronta con i nostri hit del volume vivo
    (parsing e derivati, esclusi quelli delle copie shadow, che sono a parte)."""
    rif = conteggi_riferimento(ax)
    nostri = {r["nome"]: r for r in caso.db.execute("SELECT * FROM v_conteggi")}
    vivo = {r["nome"]: r["n"] for r in caso.db.execute(
        "SELECT t.nome AS nome, count(*) AS n FROM hit h JOIN tipo_artefatto t USING(tipo_id) JOIN esecuzione e USING(esecuzione_id) "
        "WHERE h.meccanismo IN ('parsing', 'derivato') AND e.ambito NOT LIKE '%-VSS%' GROUP BY t.tipo_id")}
    copie = {r["nome"]: r["n"] for r in caso.db.execute(
        "SELECT t.nome AS nome, count(*) AS n FROM hit h JOIN tipo_artefatto t USING(tipo_id) JOIN esecuzione e USING(esecuzione_id) "
        "WHERE e.ambito LIKE '%-VSS%' GROUP BY t.tipo_id")}
    righe = []
    for nome in sorted(set(rif) | set(nostri), key=str.lower):
        a, n = rif.get(nome), nostri.get(nome)
        if n is None and not tutti:
            continue
        nv = vivo.get(nome, 0)
        if a is None:
            esito = "tipo nostro, assente nel riferimento"
        elif n is None or n["n_hit"] == 0:
            esito = "non replicato"
        elif nv == a["parsing"]:
            esito = "parsing uguale" + (f"; carving del riferimento non replicato ({a['carving']})" if a["carving"] and not n["da_carving"] else "")
        else:
            esito = f"parsing diverso ({nv - a['parsing']:+d})"
        righe.append([nome, (a or {}).get("gruppo") or (n["gruppo"] if n else ""),
                      a["totale"] if a else "-", a["parsing"] if a else "-", a["carving"] if a else "-", a["derivati"] if a else "-",
                      n["n_hit"] if n else "-", nv if n else "-", n["da_carving"] if n else "-",
                      copie.get(nome, 0) if n else "-", esito])
    fuori = len([x for x in rif if x not in nostri])
    testo = ["## Conteggi per tipo di artefatto", "",
             "Il confronto di parsing è fra il riferimento e i nostri hit del volume vivo (parsing e derivati, copie shadow escluse).", ""]
    testo += tabella(["Tipo", "Gruppo", "Riferimento totale", "Riferimento parsing", "Riferimento carving", "Riferimento derivati",
                      "Nostri totale", "Nostri vivo (parsing+derivati)", "Nostri carving", "Nostri copie shadow", "Esito"], righe)
    testo += ["", f"Tipi nel riferimento: {len(rif)} ({sum(a['totale'] for a in rif.values())} hit). "
                  f"Tipi nel nostro caso: {len(nostri)} ({sum(n['n_hit'] for n in nostri.values())} hit). "
                  f"Tipi del riferimento senza un tipo nostro con lo stesso nome: {fuori}"
                  + ("" if tutti else " (elencati con --tutti)") + ".", ""]
    return testo


# --------------------------------------------------------------------------- tabella complessiva

def conteggi_nostri(caso) -> dict[str, dict]:
    """Per tipo: hit del vivo, delle copie shadow, recuperati altri (carving, cancellati), di parsing/derivati, gruppo."""
    out: dict[str, dict] = {}
    for r in caso.db.execute(
            "SELECT t.nome AS nome, t.gruppo AS gruppo, "
            " coalesce(sum(h.recuperato = 0), 0) AS vivo, "
            " coalesce(sum(h.recuperato = 1 AND e.ambito LIKE '%-VSS%'), 0) AS vss, "
            " coalesce(sum(h.recuperato = 1 AND e.ambito NOT LIKE '%-VSS%'), 0) AS altri, "
            " coalesce(sum(h.meccanismo = 'carving'), 0) AS carving, count(h.hit_id) AS totale "
            "FROM tipo_artefatto t LEFT JOIN hit h ON h.tipo_id = t.tipo_id LEFT JOIN esecuzione e ON e.esecuzione_id = h.esecuzione_id "
            "GROUP BY t.tipo_id"):
        out[r["nome"]] = dict(r)
    return out


def _candidati_chiave(definizioni, campi_nostri: dict, rif: dict, nostri: dict) -> list[str]:
    """Campi in comune, nell'ordine del riferimento, con valori che coincidono abbastanza tra i due lati da poter fare da chiave."""
    nomi_n = {n for n, _t in campi_nostri.values()}
    out = []
    for _id, (nome, tipo_dato) in sorted(definizioni.items()):
        if nome in nomi_n and tipo_dato in ("String", "Integer") and "Local Time" not in nome and not nome.startswith("_"):
            va = {str(h[nome][1]).strip().lower() for h in rif.values() if nome in h}
            vn = {str(h[nome][1]).strip().lower() for h in nostri.values() if nome in h}
            if va and len(va & vn) >= 0.9 * len(va):
                out.append(nome)
    return out


def abbinati_tipo(caso, ax, nome_tipo: str) -> tuple[int, str]:
    """(hit abbinati, chiave usata) tra il parsing del riferimento e i nostri hit, con chiave automatica."""
    definizioni, rif = hit_riferimento(ax, nome_tipo, False)
    campi, nostri = hit_nostri(caso, nome_tipo)
    if not rif or not nostri:
        return 0, ""
    chiave = ["@sorgente"]
    candidati = _candidati_chiave(definizioni, campi, rif, nostri)

    def chiavi(hit: dict) -> dict[tuple, int]:
        out: dict[tuple, int] = defaultdict(int)
        for h in hit.values():
            out[tuple((h.get(k) or "") if k == "@sorgente" else str(h[k][1]).strip().lower() if k in h else "" for k in chiave)] += 1
        return out
    ka = chiavi(rif)
    for nome in candidati:
        if len(ka) >= 0.98 * len(rif) or len(chiave) >= 4:
            break
        chiave.append(nome)
        ka = chiavi(rif)
    kn = chiavi(nostri)
    # abbinamento a molteplicità: la coppia vale min(n_rif, n_nostri) per chiave
    return sum(min(n, kn[k]) for k, n in ka.items() if k in kn), ", ".join(chiave)


def tabella_complessiva(caso, ax, abbina: bool) -> list[str]:
    rif = conteggi_riferimento(ax)
    nostri = conteggi_nostri(caso)
    righe = []
    tot = Counter()
    for nome in sorted(set(rif) | set(nostri), key=lambda x: (x not in rif, x.lower())):
        a, n = rif.get(nome), nostri.get(nome)
        presenti = n is not None and n["totale"] > 0
        abb, chiave = ("", "")
        if abbina and a is not None and presenti:
            try:
                abb, chiave = abbinati_tipo(caso, ax, nome)
            except Exception as e:                      # un tipo che non si confronta non ferma la tabella
                abb, chiave = "?", f"errore: {type(e).__name__}"
        note = []
        if a is None:
            note.append("tipo nostro (il riferimento non lo ha)")
        elif not presenti:
            note.append("non replicato" + (f" ({a['parsing']} parsing)" if a["parsing"] else " (solo carving)" if a["carving"] else ""))
        else:
            vivo_e_vss = n["vivo"] + n["vss"]
            delta = n["vivo"] - a["parsing"]
            if a["parsing"] and n["vivo"] == a["parsing"]:
                note.append("parsing uguale")
            elif a["parsing"] or n["vivo"]:
                note.append(f"vivo {delta:+d} rispetto al parsing del riferimento")
            if a["carving"]:
                note.append(f"carving del riferimento {a['carving']}: recuperati/copie nostri {n['vss'] + n['altri']}")
            if isinstance(abb, int) and a["parsing"] and abb < min(a["parsing"], vivo_e_vss):
                note.append(f"abbinati {abb}/{a['parsing']}")
            if chiave:
                note.append(f"chiave: {chiave}")
        righe.append([nome, (a or {}).get("gruppo") or (n or {}).get("gruppo") or "",
                      n["vivo"] if n else "-", n["vss"] if n else "-", n["altri"] if n else "-",
                      a["parsing"] if a else "-", a["carving"] if a else "-", abb, "; ".join(note)])
        if n:
            tot["vivo"] += n["vivo"]; tot["vss"] += n["vss"]; tot["altri"] += n["altri"]
        if a:
            tot["parsing"] += a["parsing"]; tot["carving"] += a["carving"]
        if isinstance(abb, int):
            tot["abb"] += abb
    testo = ["## Tabella complessiva", "",
             "Hit nostri: vivo / copie shadow / recuperati (altri: carving e cancellati). Hit del riferimento: parsing / carving. "
             "Abbinati: parsing del riferimento con i nostri hit (vivo e copie), chiave automatica.", ""]
    testo += tabella(["Tipo", "Gruppo", "Nostri vivo", "Nostri copie shadow", "Nostri recuperati", "Riferimento parsing", "Riferimento carving",
                      "Abbinati", "Nota"], righe)
    testo += ["", f"Totali: nostri {tot['vivo']} vivo, {tot['vss']} copie shadow, {tot['altri']} recuperati; riferimento {tot['parsing']} parsing, "
                  f"{tot['carving']} carving; abbinati {tot['abb']}.", ""]
    return testo


def percorso_riferimento(p: str | None) -> str:
    """'IMMAGINE - Partition 3 (...) Etichetta\\Windows\\x' -> 'windows/x'."""
    if not p:
        return ""
    return p.split("\\", 1)[1].replace("\\", "/").lower() if "\\" in p else p.lower()


def hit_riferimento(ax, nome_tipo: str, anche_carving: bool):
    """(definizioni dei campi, hit) dove hit = {hit_id: {'@sorgente': ..., campo: (genere, valore)}}."""
    definizioni = {r["fragment_definition_id"]: (r["name"], r["data_type"]) for r in ax.execute(
        "SELECT d.fragment_definition_id, d.name, d.data_type FROM fragment_definition d "
        "JOIN artifact_version v USING(artifact_version_id) WHERE v.artifact_name = ?", (nome_tipo,))}
    if not definizioni:
        raise casodb.ErroreCaso(f"il riferimento non ha il tipo {nome_tipo!r}")
    filtro = "" if anche_carving else "AND EXISTS (SELECT 1 FROM hit_location l WHERE l.hit_id = h.hit_id AND l.hit_type = 0)"
    base = (f"FROM scan_artifact_hit h JOIN artifact_version v USING(artifact_version_id) "
            f"WHERE v.artifact_name = ? {filtro}")
    hit: dict[int, dict] = {r[0]: {} for r in ax.execute(f"SELECT h.hit_id {base}", (nome_tipo,))}
    for r in ax.execute(
            f"SELECT l.hit_id, p.source_path FROM hit_location l LEFT JOIN source_path p USING(source_id) "
            f"WHERE l.hit_id IN (SELECT h.hit_id {base}) ORDER BY l.hit_location_id", (nome_tipo,)):
        hit[r[0]].setdefault("@sorgente", percorso_riferimento(r[1]))
    for tabella_f, colonna, genere in (("hit_fragment_string", "value", "testo"), ("hit_fragment_int", "value", "intero"),
                                       ("hit_fragment_float", "value", "reale"), ("hit_fragment_date", "unix_timestamp_ms", "data")):
        for r in ax.execute(f"SELECT f.hit_id, f.fragment_definition_id, f.{colonna} FROM {tabella_f} f "
                            f"WHERE f.hit_id IN (SELECT h.hit_id {base})", (nome_tipo,)):
            nome, tipo_dato = definizioni.get(r[1], (None, None))
            if nome is not None:
                hit[r[0]][nome] = ("allegato" if tipo_dato == "Attachment" else genere, r[2])
    return definizioni, hit


def hit_nostri(caso, nome_tipo: str):
    campi = {r["campo_id"]: (r["nome"], r["tipo_dato"]) for r in caso.db.execute(
        "SELECT c.campo_id, c.nome, c.tipo_dato FROM campo c JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ?", (nome_tipo,))}
    if not campi:
        raise casodb.ErroreCaso(f"il nostro caso non ha il tipo {nome_tipo!r}")
    hit: dict[int, dict] = {}
    for r in caso.db.execute(
            "SELECT h.hit_id, (SELECT s.percorso FROM posizione p JOIN sorgente s USING(sorgente_id) "
            "                   WHERE p.hit_id = h.hit_id ORDER BY p.ordine LIMIT 1) "
            "FROM hit h JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ?", (nome_tipo,)):
        hit[r[0]] = {"@sorgente": (r[1] or "").replace("\\", "/").lower()}
    for r in caso.db.execute(
            "SELECT f.* FROM frammento f JOIN hit h USING(hit_id) JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ?", (nome_tipo,)):
        nome, tipo_dato = campi[r["campo_id"]]
        if tipo_dato == "data":
            valore = ("data", r["data_us"] // 1000 if r["data_us"] is not None else None)
        elif tipo_dato == "intero":
            valore = ("intero", r["intero"] if r["intero"] is not None else r["testo"])
        elif tipo_dato == "reale":
            valore = ("reale", r["reale"])
        else:
            valore = (tipo_dato, r["testo"])
        hit[r["hit_id"]][nome] = valore
    return campi, hit


def confronta(a, n) -> str:
    """Esito del confronto tra un valore del riferimento e uno nostro: uguale, secondo, maiuscole, diverso, allegato."""
    ga, va = a
    gn, vn = n
    if ga == "allegato":
        return "allegato"
    if "data" in (ga, gn):
        if va is None or vn is None or isinstance(va, str) or isinstance(vn, str):
            return "diverso"
        if va == vn:
            return "uguale"
        return "secondo" if va // 1000 == vn // 1000 else "diverso"
    if ga == "intero" or gn == "intero":
        try:
            return "uguale" if int(va) == int(vn) else "diverso"
        except (TypeError, ValueError):
            return "diverso"
    if ga == "reale" or gn == "reale":
        try:
            return "uguale" if abs(float(va) - float(vn)) < 1e-6 else "diverso"
        except (TypeError, ValueError):
            return "diverso"
    sa, sn = str(va), str(vn)
    if sa == sn:
        return "uguale"
    return "maiuscole" if sa.strip().lower() == sn.strip().lower() else "diverso"


def sezione_tipo(caso, ax, nome_tipo: str, chiave: list[str], anche_carving: bool, esempi: int) -> list[str]:
    definizioni, rif = hit_riferimento(ax, nome_tipo, anche_carving)
    campi, nostri = hit_nostri(caso, nome_tipo)

    def chiave_di(h: dict):
        parti = []
        for k in chiave:
            v = h.get(k)
            if k == "@sorgente":
                parti.append(v or "")
            elif v is None:
                parti.append("")
            else:
                parti.append(str(v[1]).strip().lower())
        return tuple(parti)

    per_chiave_a, per_chiave_n = defaultdict(list), defaultdict(list)
    for hid, h in rif.items():
        per_chiave_a[chiave_di(h)].append(hid)
    for hid, h in nostri.items():
        per_chiave_n[chiave_di(h)].append(hid)
    doppie_a = sum(1 for v in per_chiave_a.values() if len(v) > 1)
    doppie_n = sum(1 for v in per_chiave_n.values() if len(v) > 1)
    comuni = [k for k in per_chiave_a if k in per_chiave_n]
    solo_a = [k for k in per_chiave_a if k not in per_chiave_n]
    solo_n = [k for k in per_chiave_n if k not in per_chiave_a]

    nomi_a = [n for n, _t in sorted(definizioni.values(), key=lambda x: x[0].lower())]
    nomi_n = [n for n, _t in campi.values()]
    ordine = list(dict.fromkeys([n for n, _t in definizioni.values() if n in nomi_n] + nomi_a + nomi_n))
    stat = {n: Counter() for n in ordine}
    esempio: dict[str, str] = {}
    for k in comuni:
        ha, hn = rif[per_chiave_a[k][0]], nostri[per_chiave_n[k][0]]
        for nome in ordine:
            a, n = ha.get(nome), hn.get(nome)
            if a is None and n is None:
                continue
            if a is None:
                stat[nome]["solo_nostri"] += 1
            elif n is None:
                stat[nome]["solo_rif"] += 1
            else:
                esito = confronta(a, n)
                stat[nome][esito] += 1
                if esito == "diverso" and nome not in esempio:
                    esempio[nome] = f"riferimento `{str(a[1])[:60]}` / nostro `{str(n[1])[:60]}` ({' '.join(map(str, k))[:80]})"
    righe = []
    for nome in ordine:
        s = stat[nome]
        dove = "entrambi" if nome in nomi_a and nome in nomi_n else ("solo riferimento" if nome in nomi_a else "solo nostro")
        righe.append([nome, dove, s["uguale"], s["secondo"], s["maiuscole"], s["diverso"], s["allegato"],
                      s["solo_rif"], s["solo_nostri"], esempio.get(nome, "")])
    testo = [f"## Confronto campo per campo: {nome_tipo}", "",
             f"Chiave di abbinamento: `{', '.join(chiave)}`. Hit del riferimento considerati: {len(rif)} "
             f"({'parsing e carving' if anche_carving else 'solo parsing'}). Hit nostri: {len(nostri)}.", ""]
    testo += tabella(["Abbinati", "Solo nel riferimento", "Solo nostri", "Chiavi ripetute nel riferimento", "Chiavi ripetute da noi"],
                     [[len(comuni), len(solo_a), len(solo_n), doppie_a, doppie_n]])
    testo += ["", "Sugli hit abbinati (con chiavi ripetute si confronta il primo hit di ciascun lato):", ""]
    testo += tabella(["Campo", "Definito in", "Uguali", "Uguali al secondo", "Uguali salvo maiuscole", "Diversi",
                      "Allegato (non confrontato)", "Valore solo nel riferimento", "Valore solo nostro", "Esempio di differenza"], righe)
    for titolo, elenco in (("Solo nel riferimento", solo_a), ("Solo nostri", solo_n)):
        if elenco:
            testo += ["", f"{titolo} (primi {min(esempi, len(elenco))} di {len(elenco)}):", ""]
            testo += [f"- `{' | '.join(map(str, k))}`" for k in sorted(elenco)[:esempi]]
    testo.append("")
    return testo


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--riferimento", required=True, help="percorso di Case.mfdb (aperto in sola lettura)")
    ap.add_argument("--tutti", action="store_true", help="nei conteggi elenca anche i tipi del riferimento che non abbiamo")
    ap.add_argument("--senza-abbinamento", action="store_true", help="la tabella complessiva non calcola gli abbinati (più veloce)")
    ap.add_argument("--senza-tabella", action="store_true", help="omette la tabella complessiva (resta la sezione dei conteggi)")
    ap.add_argument("--tipo", action="append", help="tipo di artefatto da confrontare campo per campo (ripetibile)")
    ap.add_argument("--chiave", default="@sorgente", help="chiave di abbinamento: '@sorgente' e/o nomi di campo, separati da virgola")
    ap.add_argument("--anche-carving", action="store_true", help="nel confronto dei campi include gli hit di carving del riferimento")
    ap.add_argument("--esempi", type=int, default=10, help="quante chiavi non abbinate elencare")
    ap.add_argument("--uscita", help="file Markdown in cui scrivere (predefinito: stdout)")
    args = ap.parse_args()

    caso = casodb.apri(args.caso, sola_lettura=True)
    ax = apri_riferimento(args.riferimento)
    testo = ["# Collaudo contro lo strumento di riferimento", "",
             f"Caso nostro: `{caso.cartella.name}/caso.db` (schema {caso.leggi('versione_schema')}). "
             f"Caso di riferimento: `{Path(args.riferimento).name}`.", ""]
    if not args.senza_tabella:
        testo += tabella_complessiva(caso, ax, not args.senza_abbinamento)
    testo += sezione_conteggi(caso, ax, args.tutti)
    for nome in args.tipo or []:
        testo += sezione_tipo(caso, ax, nome, [c.strip() for c in args.chiave.split(",") if c.strip()],
                              args.anche_carving, args.esempi)
    uscita = "\n".join(testo) + "\n"
    if args.uscita:
        Path(args.uscita).write_text(uscita, encoding="utf-8")
        print(f"scritto {args.uscita}", file=sys.stderr)
    else:
        sys.stdout.write(uscita)
    ax.close()
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
