# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Marca i file del caso i cui hash sono in una base di hash noti (NSRL o un elenco proprio).

    uv run hash-noti.py --caso CASO --base NSRLFile.txt                             # NSRL testuale: noti-buoni
    uv run hash-noti.py --caso CASO --base RDS_modern.db --tipo nsrl-rds3           # NSRL RDS v3 (SQLite, tabella FILE)
    uv run hash-noti.py --caso CASO --base elenco.md5 --tipo md5sum --elenco noti-cattivi --nome "elenco IOC"
    uv run hash-noti.py --caso CASO --base noti.sha256 --tipo sha256sum --motore python
    uv run hash-noti.py --caso CASO --base ... --conta                              # quanti file hanno hash da cercare, senza cercare

Che cosa fa. Prende dalla tabella `sorgente` i file che hanno un hash (calcolato da `hash-file.py` o dall'enumerazione:
colonne md5, sha1, sha256), li cerca nella base e per ogni riscontro aggiunge alla sorgente un'**etichetta**:

    noto: NOME              (--elenco noti-buoni, predefinito: software conosciuto, da scartare dall'analisi)
    noto cattivo: NOME      (--elenco noti-cattivi: file illeciti, malware, IOC)

con nota "nome nella base: ...; MD5/SHA-1/SHA-256 ...". NOME è `--nome` (predefinito: `NSRL` per le basi NSRL, altrimenti il
nome del file della base). Rilanciato con lo stesso NOME **sostituisce** le proprie etichette: nessun doppione. Le etichette
hanno autore `hash-noti`. Il contenuto dei file non viene mai letto: si confrontano solo gli hash già nel database.

Due motori, dichiarati nel riepilogo (`motore`):
  - `hfind` (The Sleuth Kit): per `nsrl-md5`, `nsrl-sha1`, `md5sum`. Se manca l'indice (`BASE-md5.idx`, `BASE-sha1.idx`) lo crea
    con `hfind -i TIPO BASE` accanto alla base (se la cartella non è scrivibile, su un collegamento in CASO/log/noti/).
  - `python` (libreria standard, nessuno strumento esterno): legge la base **una volta** e tiene in memoria solo gli hash
    del caso. Capisce: elenchi `md5sum`/`sha1sum`/`sha256sum` (anche stile BSD `MD5 (nome) = hash`, o un hash per riga),
    l'NSRL testuale (`NSRLFile.txt`, CSV con intestazione "SHA-1","MD5",...,"FileName") e l'NSRL **RDS v3 in SQLite** (tabella
    `FILE` con colonne sha256/sha1/md5/file_name), che `hfind` non legge. Serve per `sha1sum`, `sha256sum`, `nsrl-rds3`
    e quando `hfind` non c'è o non riesce.

`--motore auto` (predefinito) sceglie `hfind` dove può e ricade su `python` se fallisce. Non scarica nulla: la base la
fornisce l'utente (la NSRL completa è di molti GB). Date in UTC (dell'etichetta).
"""
import argparse
import csv
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402

AUTORE = "hash-noti"
TIPI = ("auto", "nsrl-md5", "nsrl-sha1", "nsrl-rds3", "md5sum", "sha1sum", "sha256sum")
HFIND = {"nsrl-md5": "md5", "nsrl-sha1": "sha1", "md5sum": "md5"}      # tipi dell'indice di hfind -> algoritmo cercato
LUNGHEZZE = {32: "md5", 40: "sha1", 64: "sha256"}
_ESAD = re.compile(r"^[0-9A-Fa-f]+$")
_AMBIENTE = dict(os.environ, TZ="UTC", LC_ALL="C")


class ErroreBase(Exception):
    """La base di hash non si legge o non è di un formato noto."""


# --------------------------------------------------------------------------- riconoscimento del formato

def riconosci(base: Path) -> str:
    """Il tipo della base dal contenuto: nsrl-rds3 (SQLite), nsrl-md5 (CSV NSRL) o md5sum/sha1sum/sha256sum."""
    try:
        with open(base, "rb") as f:
            testa = f.read(65536)
    except OSError as e:
        raise ErroreBase(f"base non leggibile: {e}") from e
    if testa.startswith(b"SQLite format 3\x00"):
        return "nsrl-rds3"
    righe = [r.strip() for r in testa.decode("utf-8", "replace").splitlines() if r.strip() and not r.strip().startswith("#")]
    if not righe:
        raise ErroreBase("la base è vuota")
    if righe[0].startswith('"SHA-1"') or righe[0].upper().startswith('"SHA-1","MD5"'):
        return "nsrl-md5"
    prima = _hash_da_riga(righe[0])
    if prima is None:
        raise ErroreBase("formato non riconosciuto: indicare --tipo (nsrl-md5, nsrl-sha1, nsrl-rds3, md5sum, sha1sum, sha256sum)")
    return {"md5": "md5sum", "sha1": "sha1sum", "sha256": "sha256sum"}[LUNGHEZZE[len(prima[0])]]


def _hash_da_riga(riga: str) -> tuple[str, str] | None:
    """(hash, nome) da una riga di elenco: `hash  nome`, `hash *nome`, `ALGO (nome) = hash` o un hash solo."""
    r = riga.strip()
    if not r or r.startswith("#"):
        return None
    m = re.match(r"^[A-Za-z0-9-]+ \((.*)\) = ([0-9A-Fa-f]+)$", r)
    if m and len(m.group(2)) in LUNGHEZZE:
        return m.group(2), m.group(1)
    h, _, resto = r.partition(" ")
    if len(h) in LUNGHEZZE and _ESAD.match(h):
        return h, resto.lstrip(" *").strip()
    return None


# --------------------------------------------------------------------------- motore python

def cerca_python(base: Path, tipo: str, voluti: dict[str, dict[str, set[int]]]) -> dict[tuple[str, str], list[str]]:
    """{(algoritmo, HASH maiuscolo): [nomi nella base]} per gli hash di `voluti` ({algoritmo: {HASH: {sorgente_id}}})."""
    trovati: dict[tuple[str, str], list[str]] = {}

    def annota(alg: str, h: str, nome: str) -> None:
        h = h.upper()
        if h in voluti.get(alg, ()):
            elenco = trovati.setdefault((alg, h), [])
            if nome and nome not in elenco:
                elenco.append(nome)

    if tipo == "nsrl-rds3":
        _cerca_sqlite(base, voluti, annota)
        return trovati
    with open(base, encoding="utf-8", errors="replace", newline="") as f:
        if tipo in ("nsrl-md5", "nsrl-sha1"):
            lettore = csv.reader(f)
            intest = [c.strip().lower() for c in next(lettore, [])]
            try:
                i_md5, i_sha1 = intest.index("md5"), intest.index("sha-1")
                i_nome = intest.index("filename")
            except ValueError as e:
                raise ErroreBase("NSRL testuale senza le colonne SHA-1, MD5, FileName nell'intestazione") from e
            for r in lettore:
                if len(r) > max(i_md5, i_sha1, i_nome):
                    annota("md5", r[i_md5], r[i_nome])
                    annota("sha1", r[i_sha1], r[i_nome])
        else:
            alg = {"md5sum": "md5", "sha1sum": "sha1", "sha256sum": "sha256"}[tipo]
            for riga in f:
                x = _hash_da_riga(riga)
                if x and LUNGHEZZE[len(x[0])] == alg:
                    annota(alg, x[0], x[1])
    return trovati


def _cerca_sqlite(base: Path, voluti: dict, annota) -> None:
    try:
        con = casodb.apri_sqlite_sola_lettura(base)
    except sqlite3.Error as e:
        raise ErroreBase(f"SQLite non apribile: {e}") from e
    try:
        tabelle = {r[0].lower(): r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        tabella = tabelle.get("file") or tabelle.get("nsrlfile")
        if not tabella:
            raise ErroreBase("tabella FILE assente: non è un NSRL RDS v3")
        colonne = {r[1].lower(): r[1] for r in con.execute(f'PRAGMA table_info("{tabella}")')}
        nome = next((colonne[c] for c in ("file_name", "filename", "name") if c in colonne), None)
        usabili = [(a, colonne[a]) for a in ("sha256", "sha1", "md5") if a in colonne and voluti.get(a)]
        if not usabili:
            raise ErroreBase("la tabella FILE non ha colonne sha256/sha1/md5 utilizzabili")
        for alg, col in usabili:
            hashes = sorted(voluti[alg])
            for i in range(0, len(hashes), 400):
                lotto = hashes[i:i + 400]
                parametri = lotto + [h.lower() for h in lotto]
                marche = ",".join("?" * len(parametri))
                sel = f'"{col}"' + (f', "{nome}"' if nome else ", NULL")
                for r in con.execute(f'SELECT {sel} FROM "{tabella}" WHERE "{col}" IN ({marche})', parametri):
                    annota(alg, str(r[0]), r[1] or "")
    except sqlite3.Error as e:
        raise ErroreBase(f"lettura dell'SQLite fallita: {e}") from e
    finally:
        con.close()


# --------------------------------------------------------------------------- motore hfind

def cerca_hfind(base: Path, tipo: str, voluti: dict, cartella_log: Path) -> dict[tuple[str, str], list[str]]:
    alg = HFIND[tipo]
    exe = shutil.which("hfind")
    if not exe:
        raise ErroreBase("hfind non trovato nel PATH")
    base = _base_indicizzabile(base, alg, cartella_log)
    indice = Path(f"{base}-{alg}.idx")
    if not indice.exists():
        r = subprocess.run([exe, "-i", tipo, str(base)], capture_output=True, env=_AMBIENTE, timeout=7200)
        if r.returncode != 0 or not indice.exists():
            raise ErroreBase(f"hfind -i {tipo} non ha creato l'indice: {r.stderr.decode('utf-8', 'replace').strip()[:200]}")
    trovati: dict[tuple[str, str], list[str]] = {}
    if not voluti.get(alg):
        return trovati
    with tempfile.TemporaryDirectory() as td:                       # solo gli hash da cercare, nessun contenuto di evidenze
        elenco = Path(td) / "hash.txt"
        elenco.write_text("\n".join(sorted(voluti[alg])) + "\n")
        r = subprocess.run([exe, "-f", str(elenco), str(base)], capture_output=True, env=_AMBIENTE, timeout=7200)
    if r.returncode != 0:
        raise ErroreBase(f"hfind uscito con {r.returncode}: {r.stderr.decode('utf-8', 'replace').strip()[:200]}")
    for riga in r.stdout.decode("utf-8", "replace").splitlines():
        h, _, nome = riga.partition("\t")
        h = h.strip().upper()
        if nome and nome.strip() != "Hash Not Found" and h in voluti[alg]:
            elenco_nomi = trovati.setdefault((alg, h), [])
            if nome.strip() not in elenco_nomi:
                elenco_nomi.append(nome.strip())
    return trovati


def _base_indicizzabile(base: Path, alg: str, cartella_log: Path) -> Path:
    """La base stessa se si può scrivere l'indice accanto, altrimenti un collegamento in CASO/log/noti/."""
    if Path(f"{base}-{alg}.idx").exists() or os.access(base.parent, os.W_OK):
        return base
    cartella = cartella_log / "noti"
    cartella.mkdir(parents=True, exist_ok=True)
    collegamento = cartella / base.name
    if not collegamento.exists():
        collegamento.symlink_to(base)
    return collegamento


# --------------------------------------------------------------------------- caso

def hash_del_caso(caso) -> tuple[dict[str, dict[str, set[int]]], int]:
    """({algoritmo: {HASH maiuscolo: {sorgente_id}}}, numero di sorgenti con almeno un hash)."""
    voluti: dict[str, dict[str, set[int]]] = {"md5": {}, "sha1": {}, "sha256": {}}
    n = 0
    for r in caso.db.execute("SELECT sorgente_id, md5, sha1, sha256 FROM sorgente "
                             "WHERE tipo IN ('file','ads','membro_archivio') AND (md5 IS NOT NULL OR sha1 IS NOT NULL OR sha256 IS NOT NULL)"):
        n += 1
        for alg in ("md5", "sha1", "sha256"):
            if r[alg]:
                voluti[alg].setdefault(r[alg].upper(), set()).add(r["sorgente_id"])
    return voluti, n


def scrivi_etichette(caso, nome_etichetta: str, voluti: dict, trovati: dict) -> int:
    """Sostituisce le etichette di questo strumento con quel nome e le riscrive. Restituisce le sorgenti marcate."""
    caso.db.execute("BEGIN IMMEDIATE")
    try:
        caso.db.execute("DELETE FROM etichetta WHERE autore = ? AND etichetta = ?", (AUTORE, nome_etichetta))
        marcate: dict[int, str] = {}
        for (alg, h), nomi in sorted(trovati.items()):
            for sid in voluti[alg][h]:
                if sid not in marcate:
                    marcate[sid] = f"nome nella base: {'; '.join(nomi[:3]) or '(senza nome)'}; {alg.upper()} {h}"
        for sid, nota in sorted(marcate.items()):
            caso.etichetta(nome_etichetta, sorgente_id=sid, nota=nota, autore=AUTORE)
        caso.db.execute("COMMIT")
    except BaseException:
        caso.db.execute("ROLLBACK")
        raise
    return len(marcate)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True)
    ap.add_argument("--base", required=True, help="file della base: NSRLFile.txt, RDS SQLite, elenco md5sum/sha1sum/sha256sum")
    ap.add_argument("--tipo", choices=TIPI, default="auto", help="formato della base (predefinito: riconosciuto dal contenuto)")
    ap.add_argument("--elenco", choices=("noti-buoni", "noti-cattivi"), default="noti-buoni",
                    help="che cosa significa un riscontro: software noto da scartare, o file noto illecito/cattivo")
    ap.add_argument("--nome", help="nome nell'etichetta (predefinito: NSRL per le basi NSRL, altrimenti il nome del file)")
    ap.add_argument("--motore", choices=("auto", "hfind", "python"), default="auto")
    ap.add_argument("--conta", action="store_true", help="dice solo quanti file hanno un hash da cercare")
    args = ap.parse_args(argv)

    caso = casodb.apri(args.caso)
    try:
        voluti, n_file = hash_del_caso(caso)
        if args.conta:
            print(json.dumps({"file_con_hash": n_file, **{f"hash_{a}": len(v) for a, v in voluti.items()}}))
            return 0
        if n_file == 0:
            raise casodb.ErroreCaso("nessun file del caso ha un hash: lanciare prima hash-file.py (o crea-caso --calcola-hash)")
        base = Path(args.base).expanduser()
        if not base.is_file():
            raise casodb.ErroreCaso(f"base non trovata: {base}")
        try:
            tipo = riconosci(base) if args.tipo == "auto" else args.tipo
        except ErroreBase as e:
            raise casodb.ErroreCaso(str(e)) from e
        nome = args.nome or ("NSRL" if tipo.startswith("nsrl") else base.name)
        etichetta = f"noto: {nome}" if args.elenco == "noti-buoni" else f"noto cattivo: {nome}"
        with caso.inizia_esecuzione(fase="hash-noti", ambito=nome, sostituisci=False) as es:
            motore, trovati = None, None
            if args.motore in ("auto", "hfind") and tipo in HFIND and shutil.which("hfind"):
                try:
                    trovati, motore = cerca_hfind(base, tipo, voluti, caso.cartella_log), "hfind"
                except (ErroreBase, subprocess.SubprocessError, OSError) as e:
                    if args.motore == "hfind":
                        raise casodb.ErroreCaso(str(e)) from e
                    es.avviso(f"hfind non ha funzionato ({e}): si legge la base in Python")
            elif args.motore == "hfind":
                raise casodb.ErroreCaso(f"hfind non disponibile per il tipo {tipo} (o non installato): usare --motore python")
            if trovati is None:
                try:
                    trovati, motore = cerca_python(base, tipo, voluti), "python"
                except (ErroreBase, OSError) as e:
                    raise casodb.ErroreCaso(str(e)) from e
            es.conta_ingresso(n_file)
            marcate = scrivi_etichette(caso, etichetta, voluti, trovati)
            es.nota = f"{etichetta}: {marcate} file su {n_file} (motore {motore}, base {base.name}, tipo {tipo})"
        print(json.dumps(es.riepilogo() | {"etichetta": etichetta, "tipo": tipo, "motore": motore, "file_con_hash": n_file,
                                           "file_marcati": marcate, "hash_trovati": len(trovati)}, ensure_ascii=False))
        return 0
    finally:
        caso.chiudi()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
