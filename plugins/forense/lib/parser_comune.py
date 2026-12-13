"""parser_comune — l'ossatura uguale per tutti i parser.

Un parser è uno script indipendente con questa riga di comando:

    uv run SCRIPT.py --caso CASO --ingresso PERCORSO [--ingresso ...] [--copia-shadow N] [--ambito TESTO]

Lo script definisce una funzione `elabora(caso, es, file, args)` e chiama
`parser_comune.avvia(__file__, elabora, versione="1.0")`. Tutto il resto lo fa
`avvia`: argomenti, apertura del caso, lettura della propria voce in parser.toml,
ricerca dei file d'ingresso, registrazione dell'esecuzione, cattura degli errori,
riepilogo JSON su stdout e codice di uscita.

Codici di uscita: 0 = finito (anche con errori sui singoli record, che stanno nella
tabella `errore`); 1 = errore fatale; 2 = argomenti sbagliati.
"""
from __future__ import annotations

import argparse
import json
import hashlib
import os
import sys
import tomllib
from pathlib import Path
from typing import Callable, Sequence

import casodb
from immagine import modello_a_regex


def leggi_registro(file_toml: str | os.PathLike) -> list[dict]:
    """Le voci [[parser]] di un parser.toml, controllate.

    Campi obbligatori: nome, script, ingresso, tipi. Facoltativi: descrizione, attivo (true), dopo ([]),
    ausiliari ([]: file letti insieme a quelli principali ma che non fanno scattare il parser, es. `$MFT`),
    flusso (false: il parser legge dall'immagine, non da `estratti/`; `ingresso` allora può essere vuoto),
    richiede_fuso (false: il parser converte date locali, l'orchestratore ricava prima il fuso dal registro).
    """
    file_toml = Path(file_toml)
    with open(file_toml, "rb") as f:
        dati = tomllib.load(f)
    voci = []
    nomi = set()
    for v in dati.get("parser", []):
        for chiave in ("nome", "script", "ingresso", "tipi"):
            if chiave not in v:
                raise ValueError(f"{file_toml}: voce senza '{chiave}': {v}")
        if v["nome"] in nomi:
            raise ValueError(f"{file_toml}: parser {v['nome']!r} elencato due volte")
        nomi.add(v["nome"])
        if not isinstance(v["ingresso"], list) or not isinstance(v["tipi"], list):
            raise ValueError(f"{file_toml}: 'ingresso' e 'tipi' di {v['nome']!r} devono essere elenchi")
        if not isinstance(v.get("ausiliari", []), list) or not isinstance(v.get("dopo", []), list):
            raise ValueError(f"{file_toml}: 'ausiliari' e 'dopo' di {v['nome']!r} devono essere elenchi")
        if not v["ingresso"] and not v.get("flusso", False):
            raise ValueError(f"{file_toml}: {v['nome']!r} ha 'ingresso' vuoto: serve flusso = true")
        v = dict(v)
        v["file_registro"] = str(file_toml)
        v["percorso_script"] = str((file_toml.parent / v["script"]).resolve())
        v.setdefault("attivo", True)
        v.setdefault("descrizione", "")
        v.setdefault("dopo", [])
        v.setdefault("ausiliari", [])
        v.setdefault("flusso", False)
        v.setdefault("richiede_fuso", False)
        voci.append(v)
    return voci


def registri_del_plugin(radice_plugin: str | os.PathLike) -> list[dict]:
    """Tutte le voci di tutti i parser.toml del plugin (skills/*/parser.toml), in ordine di nome della skill."""
    voci = []
    for file_toml in sorted(Path(radice_plugin).glob("skills/*/parser.toml")):
        voci.extend(leggi_registro(file_toml))
    return voci


def voce_dello_script(file_script: str | os.PathLike) -> dict:
    """La voce di parser.toml che descrive lo script dato (parser.toml sta nella cartella sopra `scripts/`)."""
    script = Path(file_script).resolve()
    file_toml = script.parent.parent / "parser.toml"
    if not file_toml.exists():
        raise FileNotFoundError(f"manca {file_toml}: ogni parser va elencato nel registro della sua skill")
    for v in leggi_registro(file_toml):
        if Path(v["percorso_script"]) == script:
            return v
    raise KeyError(f"{script.name} non è elencato in {file_toml}")


def trova_ingressi(radici: Sequence[str | os.PathLike], modelli: Sequence[str], solo_cartelle: bool = False,
                   per_nome: bool = True) -> list[Path]:
    """I file d'ingresso di un parser sotto le radici date.

    - una radice che è un file viene presa così com'è;
    - in una cartella si cercano i file il cui percorso relativo corrisponde a uno dei
      modelli (stessa sintassi di parser.toml, maiuscole indifferenti);
    - se nessun file corrisponde, si riprova confrontando solo il nome del file con
      l'ultima parte di ogni modello: così funziona anche una cartella qualunque di file
      sciolti (per esempio una cartella con dentro solo dei .pf). Con `per_nome=False` il ripiego non si fa:
      l'orchestratore lo usa sulle cartelle `estratti/AMBITO`, che rispecchiano il volume, dove confrontare il solo
      nome darebbe al parser file di un altro sistema (un `History.Log` di Windows ai pacchetti Linux).

    Con `solo_cartelle` le radici che sono file si ignorano (serve per i file ausiliari: se l'utente passa un file
    singolo, quello è il file principale, non un ausiliario).
    Nei modelli ':' vale sia ':' sia '_' (flussi alternativi: `$Extend/$UsnJrnl:$J` e `$Extend/$UsnJrnl_$J`).
    """
    completi = [modello_a_regex(m) for m in modelli]
    solo_nome = [modello_a_regex(m.replace("\\", "/").rsplit("/", 1)[-1]) for m in modelli
                 if m.replace("\\", "/").rsplit("/", 1)[-1] not in ("**", "*")]
    trovati: list[Path] = []
    for radice in radici:
        radice = Path(radice)
        if radice.is_file():
            if not solo_cartelle:
                trovati.append(radice)
            continue
        if not radice.is_dir():
            continue
        tutti = []
        for cartella, _sotto, nomi in os.walk(radice):
            for nome in nomi:
                if nome.endswith(".parziale") or nome == ".DS_Store":
                    continue
                p = Path(cartella) / nome
                tutti.append((p.relative_to(radice).as_posix(), p))
        scelti = [p for rel, p in tutti if any(r.match(rel) for r in completi)]
        if not scelti and per_nome:
            scelti = [p for _rel, p in tutti if any(r.match(p.name) for r in solo_nome)]
        trovati.extend(_senza_doppioni(radice, scelti))
    return sorted(set(trovati), key=lambda p: str(p).lower())


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def _senza_doppioni(radice: Path, scelti: list[Path]) -> list[Path]:
    """Toglie i file che sono lo stesso file letto due volte: un collegamento simbolico a un altro file scelto e, per i
    percorsi Android `data/data/...` (alias di `data/user/0/...`), le copie e gli hard link con lo stesso contenuto.
    Si tiene il percorso reale (`data/user/0`); una copia con contenuto diverso resta."""
    import android
    reali = {os.path.realpath(p) for p in scelti if not p.is_symlink()}
    risultato = [p for p in scelti if not (p.is_symlink() and os.path.realpath(p) in reali)]
    gruppi: dict[str, list[tuple[bool, Path]]] = {}
    for p in risultato:
        rel = p.relative_to(radice).as_posix()
        chiave, e_alias = android.chiave_alias(rel)
        if android.sotto_alias(rel):
            gruppi.setdefault(chiave, []).append((e_alias, p))
    scartati: set[Path] = set()
    for membri in gruppi.values():
        reale = [p for a, p in membri if not a]
        if len(reale) != 1:
            continue
        r = reale[0]
        st_r = os.stat(r)
        sha_r = None
        for a, p in membri:
            if not a:
                continue
            st = os.stat(p)
            if (st.st_dev, st.st_ino) == (st_r.st_dev, st_r.st_ino):
                scartati.add(p)
            elif st.st_size == st_r.st_size:
                sha_r = sha_r or _sha256_file(r)
                if _sha256_file(p) == sha_r:
                    scartati.add(p)
    return [p for p in risultato if p not in scartati]


def ambito_da_ingressi(caso: casodb.Caso, ingressi: Sequence[str | os.PathLike]) -> str:
    """L'ambito predefinito: 'P3' o 'P3-vss2' se l'ingresso sta in CASO/estratti/, altrimenti i percorsi dati."""
    nomi = []
    for i in ingressi:
        rel = caso.relativo(i)
        if rel and rel.startswith("estratti/") and len(rel.split("/")) >= 2:
            nomi.append(rel.split("/")[1])
        else:
            nomi.append(str(Path(i).resolve()))
    return "+".join(sorted(set(nomi)))


def argomenti(descrizione: str, aggiungi: Callable[[argparse.ArgumentParser], None] | None = None,
              argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Gli argomenti comuni a tutti i parser. `aggiungi` può dichiararne altri (sempre facoltativi)."""
    ap = argparse.ArgumentParser(description=descrizione)
    ap.add_argument("--caso", required=True, help="cartella del caso (contiene caso.db)")
    ap.add_argument("--ingresso", required=True, action="append",
                    help="file o cartella da leggere; di norma CASO/estratti/P<n>. Ripetibile")
    ap.add_argument("--copia-shadow", type=int, default=None, metavar="N",
                    help="i file vengono dalla copia shadow N: gli hit sono marcati 'recuperato'")
    ap.add_argument("--ambito", default=None,
                    help="nome di ciò su cui si lavora (predefinito: ricavato dall'ingresso). "
                         "Rilanciare con lo stesso ambito sostituisce gli hit precedenti")
    if aggiungi:
        aggiungi(ap)
    return ap.parse_args(argv)


def avvia(file_script: str, elabora: Callable, versione: str, descrizione: str | None = None,
          aggiungi_argomenti: Callable[[argparse.ArgumentParser], None] | None = None,
          argv: Sequence[str] | None = None) -> int:
    """Esegue un parser dall'inizio alla fine e restituisce il codice di uscita (usare con sys.exit).

    elabora(caso, es, file, args):
        caso   casodb.Caso aperto
        es     casodb.Esecuzione già iniziata (es.hit, es.errore, es.avviso, es.conta_ingresso)
        file   elenco ordinato dei file d'ingresso trovati (pathlib.Path)
        args   argomenti della riga di comando (args.copia_shadow, più quelli aggiunti)
    """
    voce = voce_dello_script(file_script)
    args = argomenti(descrizione or voce.get("descrizione") or voce["nome"], aggiungi_argomenti, argv)
    try:
        caso = casodb.apri(args.caso)
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        return 2
    mancanti = [i for i in args.ingresso if not Path(i).exists()]
    if mancanti:
        print(f"errore: ingresso inesistente: {', '.join(mancanti)}", file=sys.stderr)
        return 2
    file = trova_ingressi(args.ingresso, voce["ingresso"])
    # file ausiliari dichiarati in parser.toml (`ausiliari`): passati in `args.ausiliari`, non in `file`
    args.ausiliari = (trova_ingressi(args.ingresso, voce["ausiliari"], solo_cartelle=True) if voce["ausiliari"] else [])
    ambito = args.ambito or ambito_da_ingressi(caso, args.ingresso)
    es = caso.inizia_esecuzione(fase="parser", parser=voce["nome"], versione=versione, ambito=ambito,
                                comando=[Path(file_script).name] + list(sys.argv[1:] if argv is None else argv),
                                recuperato=args.copia_shadow is not None)
    codice = 0
    try:
        with es:
            if not file:
                es.nota = "nessun file d'ingresso trovato"
            else:
                elabora(caso, es, file, args)
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:                                   # l'errore è già nella tabella `errore`
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    print(json.dumps(es.riepilogo(), ensure_ascii=False))
    caso.chiudi()
    return codice
