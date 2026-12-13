# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Crea la cartella del caso e caso.db, registra l'immagine, le partizioni e le copie shadow.

    uv run crea-caso.py --caso CASO --immagine IMMAGINE [--nome TESTO] [--fuso Europe/Rome]
                        [--sha256 HASH | --calcola-hash] [--principale P3]

- La cartella del caso NON deve stare dentro il plugin né dentro la cartella dell'evidenza.
- L'immagine è aperta in sola lettura; nel caso si registra il suo percorso assoluto.
- --sha256 registra un hash già calcolato; --calcola-hash calcola lo SHA-256 di ogni file
  dell'immagine (tutti i segmenti di un E01): minuti su immagini grandi, lanciarlo in background.
- --fuso è il fuso della macchina esaminata (nome IANA, nome Windows o scostamento): serve a
  convertire in UTC le fonti in ora locale. Si può aggiungere dopo, rilanciando con --fuso.
- Rilanciato su un caso esistente aggiorna ciò che manca senza duplicare nulla.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import immagine    # noqa: E402
import tempo       # noqa: E402


def segmenti(percorso: Path) -> list[Path]:
    """I file che compongono l'immagine: per un E01 tutti i segmenti (.E01, .E02 ...)."""
    if re.fullmatch(r"\.[EeSsLl]01", percorso.suffix):
        lettera = percorso.suffix[1]
        trovati = sorted(p for p in percorso.parent.iterdir()
                         if p.stem == percorso.stem and re.fullmatch(rf"\.{lettera}[0-9A-Za-z]{{2}}", p.suffix))
        return trovati or [percorso]
    return [percorso]


def sha256_file(percorso: Path) -> str:
    h = hashlib.sha256()
    with open(percorso, "rb") as f:
        while blocco := f.read(8 << 20):
            h.update(blocco)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True, help="cartella del caso da creare (o già esistente)")
    ap.add_argument("--immagine", help="immagine di disco (E01, raw, VMDK...). Obbligatoria alla creazione")
    ap.add_argument("--nome", help="nome descrittivo del caso")
    ap.add_argument("--fuso", help="fuso della macchina esaminata: 'Europe/Rome', 'W. Europe Standard Time', '+01:00'")
    ap.add_argument("--sha256", help="SHA-256 dell'immagine già noto (file unico)")
    ap.add_argument("--calcola-hash", action="store_true", help="calcola lo SHA-256 di ogni file dell'immagine")
    ap.add_argument("--principale", help="sigla della partizione principale (predefinita: la NTFS più grande)")
    args = ap.parse_args()

    cartella = Path(args.caso).expanduser().resolve()
    plugin = Path(__file__).resolve().parents[3]
    if plugin in cartella.parents or cartella == plugin:
        print("errore: la cartella del caso non può stare dentro il plugin", file=sys.stderr)
        return 2
    if args.fuso and tempo.risolvi_fuso(args.fuso) is None:
        print(f"errore: fuso {args.fuso!r} non riconosciuto (nome IANA, nome Windows noto o scostamento)", file=sys.stderr)
        return 2

    nuovo = not (cartella / casodb.NOME_DB).exists()
    if nuovo and not args.immagine:
        print("errore: per creare un caso serve --immagine", file=sys.stderr)
        return 2
    caso = casodb.apri(cartella, crea=True)
    with caso.inizia_esecuzione(fase="crea-caso", sostituisci=False) as es:
        if args.nome:
            caso.imposta("nome", args.nome)
        if args.fuso:
            caso.imposta("fuso", args.fuso)

        registrata = caso.leggi("immagine")
        if args.immagine:
            percorso = Path(args.immagine).expanduser().resolve()
            if cartella == percorso.parent or cartella in percorso.parents:
                raise casodb.ErroreCaso("l'immagine non deve stare nella cartella del caso")
            if registrata and Path(registrata) != percorso:
                raise casodb.ErroreCaso(f"il caso è già legato a un'altra immagine: {registrata}")
            img = immagine.Immagine(percorso)
            if not registrata:
                # tutto o niente: se qualcosa fallisce il caso non resta registrato a metà
                info = img.informazioni()
                partizioni = img.partizioni()
                caso.db.execute("BEGIN IMMEDIATE")
                try:
                    caso.imposta("immagine", str(percorso))
                    caso.imposta("immagine_tipo", info.get("tipo"))
                    caso.imposta("immagine_dimensione", info.get("dimensione"))
                    for k in ("md5_dichiarato", "sha1_dichiarato"):
                        if info.get(k):
                            caso.imposta("immagine_" + k, info[k])
                    radice = caso.aggiungi_sorgente("immagine", None, nome=percorso.name,
                                                    dimensione=int(info.get("dimensione") or 0) or None)
                    migliore = (0, None)
                    for p in partizioni:
                        fs = img.file_system(p.settore_inizio) or {}
                        sid = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome=p.sigla,
                                                     dimensione=p.n_settori * p.byte_settore)
                        pid = caso.db.execute(
                            "INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, descrizione, "
                            "file_system, etichetta, seriale, byte_cluster) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (sid, p.sigla, p.settore_inizio, p.n_settori, p.byte_settore, p.descrizione,
                             fs.get("file_system"), fs.get("etichetta"), fs.get("seriale"),
                             int(fs["byte_cluster"]) if fs.get("byte_cluster") else None)).lastrowid
                        if (fs.get("file_system") or "").upper().startswith("NTFS"):
                            if p.n_settori > migliore[0]:
                                migliore = (p.n_settori, p.sigla)
                            try:
                                for c in img.copie_shadow(p.settore_inizio, p.byte_settore):
                                    csid = caso.aggiungi_sorgente("copia_shadow", None, padre_id=sid,
                                                                  nome=f"{p.sigla}-vss{c['numero']}", copia_shadow=c["numero"])
                                    caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) "
                                                    "VALUES (?,?,?,?,?)", (pid, c["numero"], c["identificativo"], c["creata_utc"], csid))
                            except Exception as e:
                                es.errore(f"copie shadow di {p.sigla} non lette", eccezione=e)
                    if migliore[1]:
                        caso.imposta("partizione_principale", migliore[1])
                    caso.db.execute("COMMIT")
                except BaseException:
                    caso.db.execute("ROLLBACK")
                    raise
            if args.calcola_hash:
                parti = segmenti(percorso)
                radice = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo = 'immagine' LIMIT 1").fetchone()[0]
                caso.db.execute("DELETE FROM sorgente_attributo WHERE sorgente_id = ? AND nome LIKE 'sha256:%'", (radice,))
                for f in parti:
                    h = sha256_file(f)
                    caso.attributo_sorgente(radice, f"sha256:{f.name}", h)
                    if len(parti) == 1:
                        caso.imposta("immagine_sha256", h)
                        caso.db.execute("UPDATE sorgente SET sha256 = ? WHERE sorgente_id = ?", (h, radice))
                caso.imposta("immagine_n_file", len(parti))
        if args.sha256:
            h = args.sha256.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", h):
                raise casodb.ErroreCaso("--sha256 non è un SHA-256 (64 cifre esadecimali)")
            caso.imposta("immagine_sha256", h)
            caso.db.execute("UPDATE sorgente SET sha256 = ? WHERE tipo = 'immagine'", (h,))
        if args.principale:
            caso.imposta("partizione_principale", caso.partizione(args.principale)["sigla"])

    db = caso.db
    riepilogo = es.riepilogo() | {
        "caso": str(cartella), "nuovo": nuovo,
        "chiavi": {r[0]: r[1] for r in db.execute("SELECT chiave, valore FROM caso ORDER BY chiave")},
        "partizioni": [dict(r) for r in db.execute(
            "SELECT sigla, settore_inizio, n_settori, descrizione, file_system, etichetta, seriale, "
            "(SELECT count(*) FROM copia_shadow c WHERE c.partizione_id = p.partizione_id) AS copie_shadow "
            "FROM partizione p ORDER BY partizione_id")],
        "copie_shadow": [dict(r) for r in db.execute(
            "SELECT p.sigla, c.numero, c.identificativo, c.creata_utc FROM copia_shadow c JOIN partizione p USING(partizione_id) "
            "ORDER BY p.partizione_id, c.numero")],
        "hash_file_immagine": {r[0][7:]: r[1] for r in db.execute(
            "SELECT nome, valore FROM sorgente_attributo WHERE nome LIKE 'sha256:%' ORDER BY nome")},
    }
    print(json.dumps(riepilogo, ensure_ascii=False, indent=1))
    caso.chiudi()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (casodb.ErroreCaso, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
