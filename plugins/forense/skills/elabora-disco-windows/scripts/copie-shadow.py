# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libewf-python", "libvmdk-python", "libvshadow-python", "pytsk3"]
# ///
"""Apre le copie shadow (VSS) di una partizione NTFS come volumi, le enumera e ne estrae i file ammessi diversi dal vivo.

    uv run copie-shadow.py --caso CASO [--partizione P3] [--copia N ...] [--solo-enumera | --solo-estrai]
                           [--gruppo NOME ...] [--modello MODELLO ...] [--minuti N] [--senza-ads] [--elenca]

Che cosa fa, per ogni copia (dalla più vecchia):
  1. ENUMERA il file system della copia nella tabella `sorgente`: padre = la sorgente 'copia_shadow',
     colonna `copia_shadow` = numero della copia. L'ora di creazione della copia è in `copia_shadow.creata_utc`
     (vista `v_copie_shadow`) e come attributo della sorgente della copia. Stesse colonne del volume vivo,
     tranne le date $FILE_NAME (fn_*), che da qui non si leggono.
  2. ESTRAE in CASO/estratti/P<n>-VSS<k>/<percorso sul volume> solo i file che corrispondono agli stessi
     modelli di `estrai-sistema` (estrazione.toml e ingressi dei parser) e che sono di un tipo ammesso
     (stesso controllo sul contenuto, stessa regola: nient'altro si scrive su disco). Un file si estrae
     SOLO SE il suo SHA-256 è diverso da quello di ogni versione già vista dello stesso percorso: la versione
     viva e le copie più vecchie di quella in corso. Se è uguale non resta nulla su disco e la sorgente della
     copia porta comunque l'hash e l'attributo `identico_a` (la sorgente della versione già nota).
  3. I parser si rilanciano poi sulle cartelle P<n>-VSS<k> con `--copia-shadow k` (lo fa `elabora.py`).

Perché il confronto è per hash e non per metadati. Il contenuto si legge comunque una volta sola (il primo
mebibyte serve già a decidere se il tipo è ammesso) e l'hash è l'unica prova che il contenuto è uguale. Le
date e la dimensione del file system possono essere uguali con contenuto diverso (date alterate, scritture
in place) o diverse con contenuto uguale (file toccato e riscritto uguale). Lo script misura entrambe le
cose e le riporta nel riepilogo (`metadati_*`): serve a dire quante letture un confronto per soli metadati
avrebbe risparmiato e quanti file diversi avrebbe perso.

Si può interrompere (--minuti) e rilanciare: l'enumerazione già fatta e i file già elaborati si saltano.
Richiede che crea-caso abbia rilevato le copie; `enumera` sulla partizione è consigliato (senza, tutto
risulta "diverso dal vivo").
"""
import argparse
import hashlib
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb          # noqa: E402
import copie_shadow    # noqa: E402
import immagine        # noqa: E402

QUI = Path(__file__).resolve().parent
_COLONNE_SORGENTE = set(casodb.Caso._COLONNE_SORGENTE)


def carica_estrai_sistema():
    spec = importlib.util.spec_from_file_location("estrai_sistema", QUI / "estrai-sistema.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def sigla_copia(sigla: str, k: int) -> str:
    return f"{sigla}-VSS{k}"


def enumera_copia(caso, vs, part, riga_copia, es, ads: bool) -> dict:
    """Scrive in `sorgente` tutti i nomi del file system della copia. Rilanciabile (INSERT OR IGNORE)."""
    k = riga_copia["numero"]
    padre = riga_copia["sorgente_id"]
    copia = vs.apri(k)
    conteggi = {"file": 0, "cartella": 0, "ads": 0, "cancellati": 0, "orfani": 0}
    inserite = 0
    pacco: list[dict] = []
    for v in copia.voci(ads=ads):
        es.conta_ingresso()
        conteggi[v["tipo"]] += 1
        conteggi["cancellati"] += int(bool(v["cancellato"]))
        conteggi["orfani"] += v["orfano"]
        r = {c: v[c] for c in v if c in _COLONNE_SORGENTE}
        r["padre_id"] = padre
        r["copia_shadow"] = k
        pacco.append(r)
        if len(pacco) >= 20000:
            inserite += caso.aggiungi_sorgenti(pacco)
            pacco = []
    if pacco:
        inserite += caso.aggiungi_sorgenti(pacco)
    return conteggi | {"voci_inserite": inserite}


def hash_noti(caso, percorsi: set[str], fino_alla_copia: int) -> dict[str, dict[str, int]]:
    """Per ogni percorso (minuscolo): {sha256: sorgente_id della prima versione con quell'hash}, dal vivo e dalle
    copie più vecchie di `fino_alla_copia`."""
    noti: dict[str, dict[str, int]] = {}
    for r in caso.db.execute(
            "SELECT lower(percorso) AS p, sha256, sorgente_id FROM sorgente WHERE sha256 IS NOT NULL AND tipo IN ('file','ads') "
            "AND cancellato = 0 AND (copia_shadow IS NULL OR copia_shadow < ?) ORDER BY coalesce(copia_shadow, 0), sorgente_id",
            (fino_alla_copia,)):
        if r["p"] in percorsi:
            noti.setdefault(r["p"], {}).setdefault(r["sha256"], r["sorgente_id"])
    return noti


def azzera_estrazione(caso, part, riga_copia) -> None:
    """Toglie ciò che l'estrazione di una copia ha prodotto, così si rifà da zero. Tocca solo i file sotto
    CASO/estratti/P<n>-VSS<k>/ (copie nostre di dati dell'immagine), mai l'evidenza."""
    import shutil
    k = riga_copia["numero"]
    padre = riga_copia["sorgente_id"]
    cartella = caso.cartella_estratti / sigla_copia(part["sigla"], k)
    if cartella.is_dir() and caso.cartella_estratti in cartella.parents:
        shutil.rmtree(cartella)
    db = caso.db
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM estratto WHERE sorgente_id IN (SELECT sorgente_id FROM sorgente WHERE padre_id = ?)", (padre,))
        db.execute("DELETE FROM sorgente_attributo WHERE nome = 'identico_a' AND sorgente_id IN (SELECT sorgente_id FROM sorgente WHERE padre_id = ?)", (padre,))
        db.execute("UPDATE sorgente SET md5 = NULL, sha1 = NULL, sha256 = NULL WHERE padre_id = ?", (padre,))
        db.execute("UPDATE esecuzione SET stato = 'sostituita' WHERE fase = 'estrai-vss' AND ambito = ?", (sigla_copia(part["sigla"], k),))
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def estrai_copia(caso, vs, part, riga_copia, es, coppie, estrai_sistema, args, scadenza) -> dict:
    k = riga_copia["numero"]
    sigla = sigla_copia(part["sigla"], k)
    radice = caso.cartella_estratti / sigla
    copia = vs.apri(k)
    scelti = estrai_sistema.candidati(caso, riga_copia["sorgente_id"], coppie)
    percorsi = {c["percorso"].lower() for c in scelti.values()}
    noti = hash_noti(caso, percorsi, k)
    gia = {r[0] for r in caso.db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id = ? AND sha256 IS NOT NULL", (riga_copia["sorgente_id"],))}
    rifiutati_prima = {r[0] for r in caso.db.execute(
        "SELECT r.sorgente_id FROM errore r JOIN esecuzione e USING(esecuzione_id) JOIN sorgente s ON s.sorgente_id = r.sorgente_id "
        "WHERE e.fase = 'estrai-vss' AND e.stato <> 'sostituita' AND r.livello = 'avviso' AND r.messaggio LIKE 'rifiutato%' AND s.padre_id = ?",
        (riga_copia["sorgente_id"],))}
    vivo = {}
    for r in caso.db.execute("SELECT lower(percorso) AS p, dimensione, modificato_utc, mft_modificato_utc FROM sorgente "
                             "WHERE padre_id = ? AND tipo IN ('file','ads') AND cancellato = 0", (part["sorgente_id"],)):
        if r["p"] in percorsi:
            vivo[r["p"]] = (r["dimensione"], r["modificato_utc"], r["mft_modificato_utc"])
    meta_copia = {r["sorgente_id"]: (r["dimensione"], r["modificato_utc"], r["mft_modificato_utc"]) for r in caso.db.execute(
        "SELECT sorgente_id, dimensione, modificato_utc, mft_modificato_utc FROM sorgente WHERE padre_id = ?", (riga_copia["sorgente_id"],))}
    c = {"candidati": len(scelti), "estratti": 0, "uguali": 0, "gia_fatti": 0, "rifiutati": 0, "gia_rifiutati": 0,
         "troppo_grandi": 0, "falliti": 0, "rimasti": 0, "byte_estratti": 0, "byte_letti": 0,
         "metadati_uguali_hash_uguale": 0, "metadati_diversi_hash_uguale": 0,
         "metadati_uguali_hash_diverso": 0, "metadati_diversi_hash_diverso": 0, "senza_versione_viva": 0}
    per_categoria: dict[str, list[int]] = {}
    registro = open(caso.cartella_log / f"copie-shadow-{sigla}.log", "a", encoding="utf-8")
    for voce in sorted(scelti.values(), key=lambda v: v["percorso"].lower()):
        es.conta_ingresso()
        sid, percorso = voce["sorgente_id"], voce["percorso"]
        if sid in gia:
            c["gia_fatti"] += 1
            continue
        if sid in rifiutati_prima and not args.modello:
            c["gia_rifiutati"] += 1
            continue
        if (voce["dimensione"] or 0) > args.dimensione_max:
            c["troppo_grandi"] += 1
            es.avviso(f"non letto: {voce['dimensione']} byte oltre il limite --dimensione-max", sorgente_id=sid)
            continue
        if scadenza and time.monotonic() > scadenza:
            c["rimasti"] += 1
            continue
        parti = (voce["voce_mft"] or "").split("-")
        try:
            indirizzo = int(parti[0])
            tipo_attr, id_attr = (int(parti[1]), int(parti[2])) if len(parti) >= 3 else (None, None)
        except ValueError:
            c["falliti"] += 1
            es.errore("voce senza indirizzo MFT leggibile", sorgente_id=sid, dove=voce["voce_mft"])
            continue
        destinazione = radice / immagine.nome_locale(percorso)
        parziale = destinazione.with_name(destinazione.name + ".parziale")
        m, s1, s2 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        scritti = saltati = 0
        categoria = None
        uscita = None
        usn = percorso.lower() == "$extend/$usnjrnl:$j"
        in_testa = usn
        primo = True
        try:
            for blocco in copia.flusso(indirizzo, tipo_attr, id_attr):
                if primo:
                    categoria = immagine.classifica(percorso, blocco)
                    if categoria is None:
                        raise immagine.NonAmmesso(f"{percorso}: tipo non ammesso su disco "
                                                  f"({immagine.tipo_da_firma(blocco) or 'non riconosciuto'}): leggere solo in flusso")
                    destinazione.parent.mkdir(parents=True, exist_ok=True)
                    uscita = open(parziale, "wb")
                    primo = False
                c["byte_letti"] += len(blocco)
                m.update(blocco); s1.update(blocco); s2.update(blocco)
                if in_testa:
                    if not any(blocco):
                        saltati += len(blocco)
                        continue
                    in_testa = False
                uscita.write(blocco)
                scritti += len(blocco)
            if primo:                                    # file vuoto: lo stesso controllo del vivo, su contenuto vuoto
                categoria = immagine.classifica(percorso, b"")
                if categoria is None:
                    raise immagine.NonAmmesso(f"{percorso}: tipo non ammesso su disco (vuoto): leggere solo in flusso")
                destinazione.parent.mkdir(parents=True, exist_ok=True)
                uscita = open(parziale, "wb")
            uscita.close()
            uscita = None
            h = s2.hexdigest()
            chiave = percorso.lower()
            noto = noti.get(chiave, {}).get(h)
            meta_uguali = vivo.get(chiave) == meta_copia.get(sid) \
                if chiave in vivo else None
            if meta_uguali is None:
                c["senza_versione_viva"] += 1
            else:
                c[f"metadati_{'uguali' if meta_uguali else 'diversi'}_hash_{'uguale' if noto else 'diverso'}"] += 1
            caso.db.execute("UPDATE sorgente SET md5 = ?, sha1 = ?, sha256 = ? WHERE sorgente_id = ?", (m.hexdigest(), s1.hexdigest(), h, sid))
            if noto:
                parziale.unlink(missing_ok=True)
                caso.attributo_sorgente(sid, "identico_a", noto)
                c["uguali"] += 1
                registro.write(f"uguale\t{categoria}\t{voce['dimensione']}\t{h}\t{voce['voce_mft']}\t{percorso}\n")
            else:
                os.replace(parziale, destinazione)
                caso.registra_estratto(sid, destinazione, categoria, scritti, m.hexdigest(), s1.hexdigest(), h,
                                       scostamento=saltati, esecuzione_id=es.id)
                noti.setdefault(chiave, {})[h] = sid
                c["estratti"] += 1
                c["byte_estratti"] += scritti
                n, b = per_categoria.setdefault(categoria, [0, 0])
                per_categoria[categoria] = [n + 1, b + scritti]
                registro.write(f"estratto\t{categoria}\t{scritti}\t{h}\t{voce['voce_mft']}\t{percorso}\n")
        except immagine.NonAmmesso as e:
            c["rifiutati"] += 1
            es.avviso(f"rifiutato, leggere in flusso: {e}", sorgente_id=sid)
            registro.write(f"rifiutato\t-\t-\t-\t{voce['voce_mft']}\t{percorso}\n")
        except Exception as e:
            c["falliti"] += 1
            es.errore("lettura dalla copia shadow fallita", sorgente_id=sid, dove=voce["voce_mft"], eccezione=e)
            registro.write(f"fallito\t-\t-\t-\t{voce['voce_mft']}\t{percorso}\t{e}\n")
        finally:
            if uscita is not None:
                uscita.close()
            parziale.unlink(missing_ok=True)
    registro.close()
    c["per_categoria"] = {k2: {"file": v[0], "byte": v[1]} for k2, v in sorted(per_categoria.items())}
    return c


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--partizione", help="sigla (predefinita: la principale del caso)")
    ap.add_argument("--copia", type=int, action="append", help="solo questa copia shadow (numero, ripetibile; predefinito: tutte)")
    ap.add_argument("--solo-enumera", action="store_true", help="solo l'elenco del file system, nessuna estrazione")
    ap.add_argument("--solo-estrai", action="store_true", help="salta l'enumerazione (deve essere già stata fatta)")
    ap.add_argument("--gruppo", action="append", help="solo questo gruppo di estrazione.toml (ripetibile)")
    ap.add_argument("--modello", action="append", help="solo questo modello di percorso (ripetibile)")
    ap.add_argument("--senza-ads", action="store_true", help="non enumerare i flussi alternativi con nome (più veloce; $UsnJrnl:$J non si estrae)")
    ap.add_argument("--minuti", type=float, default=0, help="si ferma in modo pulito dopo N minuti (0 = mai)")
    ap.add_argument("--dimensione-max", type=int, default=8 << 30, help="salta i file più grandi (predefinito 8 GiB)")
    ap.add_argument("--ricomincia", action="store_true",
                    help="dimentica l'estrazione già fatta delle copie scelte (cancella CASO/estratti/P<n>-VSS<k>/ e gli hash delle sorgenti) e la rifà; "
                         "l'enumerazione resta")
    ap.add_argument("--elenca", action="store_true", help="mostra le copie e che cosa verrebbe fatto, senza leggere i file")
    args = ap.parse_args()

    caso = casodb.apri(args.caso)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    righe = [r for r in caso.db.execute(
        "SELECT * FROM copia_shadow WHERE partizione_id = ? ORDER BY numero", (part["partizione_id"],))
        if not args.copia or r["numero"] in args.copia]
    if not righe:
        print(json.dumps({"partizione": sigla, "copie": [], "nota": "nessuna copia shadow rilevata nella partizione"}))
        return 0
    if args.elenca:
        for r in righe:
            n = caso.db.execute("SELECT count(*) FROM sorgente WHERE padre_id = ?", (r["sorgente_id"],)).fetchone()[0]
            print(f"copia {r['numero']}  {r['creata_utc']}  {r['identificativo']}  voci già enumerate: {n}")
        return 0
    if args.ricomincia:
        for r in righe:
            azzera_estrazione(caso, part, r)
    estrai_sistema = carica_estrai_sistema()
    coppie = estrai_sistema.modelli_richiesti(args.gruppo, args.modello)
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    t_inizio = time.monotonic()
    esiti = []
    with copie_shadow.VolumeShadow(caso.percorso_immagine(), part["settore_inizio"], part["byte_settore"]) as vs:
        dal_volume = {c["identificativo"]: c for c in vs.copie()}
        for r in righe:
            if r["identificativo"] not in dal_volume:
                raise casodb.ErroreCaso(f"la copia {r['numero']} ({r['identificativo']}) non è nel volume: caso e immagine non coincidono")
        for r in righe:
            k = r["numero"]
            ambito = sigla_copia(sigla, k)
            esito = {"copia": k, "creata_utc": r["creata_utc"], "ambito": ambito}
            t0 = time.monotonic()
            if not args.solo_estrai and not caso.gia_fatta("enumera-vss", None, ambito):
                with caso.inizia_esecuzione(fase="enumera-vss", ambito=ambito, sostituisci=False) as es:
                    esito["enumerazione"] = enumera_copia(caso, vs, part, r, es, ads=not args.senza_ads)
                    caso.db.execute("DELETE FROM sorgente_attributo WHERE sorgente_id = ? AND nome IN ('creata_utc','identificativo','dimensione_volume')",
                                    (r["sorgente_id"],))
                    caso.attributo_sorgente(r["sorgente_id"], "creata_utc", r["creata_utc"])
                    caso.attributo_sorgente(r["sorgente_id"], "identificativo", r["identificativo"])
                    caso.attributo_sorgente(r["sorgente_id"], "dimensione_volume", dal_volume[r["identificativo"]]["dimensione"])
                    caso.db.execute("UPDATE copia_shadow SET dimensione = ? WHERE partizione_id = ? AND numero = ?",
                                    (dal_volume[r["identificativo"]]["dimensione"], part["partizione_id"], k))
                esito["enumerazione"]["durata_s"] = round(time.monotonic() - t0, 1)
            elif not args.solo_estrai:
                esito["enumerazione"] = "già fatta"
            if not args.solo_enumera:
                t1 = time.monotonic()
                if caso.db.execute("SELECT count(*) FROM sorgente WHERE padre_id = ?", (r["sorgente_id"],)).fetchone()[0] == 0:
                    raise casodb.ErroreCaso(f"la copia {k} non è stata enumerata")
                with caso.inizia_esecuzione(fase="estrai-vss", ambito=ambito, sostituisci=False) as es:
                    esito["estrazione"] = estrai_copia(caso, vs, part, r, es, coppie, estrai_sistema, args, scadenza)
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
    except (casodb.ErroreCaso, immagine.ErroreImmagine, copie_shadow.ErroreShadow) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
