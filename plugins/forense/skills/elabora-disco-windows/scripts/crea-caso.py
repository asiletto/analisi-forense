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
- Un contenitore o volume che Sleuth Kit non legge (QCOW2, VDI, LUKS, BitLocker, LVM2) è riconosciuto dalla
  firma: il caso non si crea e il messaggio riporta il comando esatto di `prepara-immagine.py` che produce il raw.
- Un volume APFS cifrato (FileVault) è elencato ma non elaborabile: l'avviso riporta il comando esatto di `prepara-immagine.py
  --formato apfs` (decifra in Python con la password o la chiave di recupero, raw del contenitore) da lanciare prima.
- Un contenitore APFS (macOS: partizione GPT Apple APFS o volume nudo con magic NXSB) è elencato con `pstat`: ogni volume
  diventa una partizione P<n>V<k> (es. P2V1 Macintosh HD, P2V2 Data) e il volume Data è il principale.
  Le istantanee di ogni volume (fsstat, sezione Snapshots) sono registrate come le copie shadow (tabella copia_shadow).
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
import istantanee_apfs  # noqa: E402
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


def come_preparare(formato: str, percorso: Path, cartella: Path, partizione=None) -> str:
    """Che cosa fare per un volume da preparare: il comando `prepara-immagine.py` o, se lo script non lo sa fare, la via manuale."""
    return f"prepararlo con: {comando_prepara(formato, percorso, cartella, partizione)}"


def comando_prepara(formato: str, percorso: Path, cartella: Path, partizione=None) -> str:
    """Il comando `prepara-immagine.py` da lanciare per il volume `formato` (chiave di immagine.DA_PREPARARE).
    `partizione` (immagine.Partizione) dà --settore, --n-settori e --byte-settore di un volume dentro una partizione.
    La password non è mai nel comando: --file-password punta a un file che l'utente crea (permessi 600)."""
    if formato == "VDI":    # nessuna libreria libyal: lo script ripiega su qemu-img (nel PATH)
        extra = ""
    elif formato in ("BitLocker", "LUKS", "LUKS2"):
        extra = " --file-password FILE_PASSWORD" + (" [--chiave-ripristino]" if formato == "BitLocker" else "")
    elif formato == "LVM2":
        extra = " --volume-logico NOME"
    elif formato == "APFS":     # volume FileVault dentro un contenitore: decifrato in Python, raw del contenitore intero
        extra = " --formato apfs --file-password FILE_PASSWORD [--chiave-ripristino]"
    else:                   # QCOW2
        extra = ""
    posizione = ""
    nome = f"{percorso.stem}-{formato.lower()}"
    if partizione is not None:
        posizione = f" --settore {partizione.settore_inizio} --n-settori {partizione.n_settori}"
        if partizione.byte_settore != 512:
            posizione += f" --byte-settore {partizione.byte_settore}"
        nome += f"-{partizione.sigla}"
    uscita = cartella.parent / f"{nome}.raw"
    script = Path(__file__).resolve().with_name("prepara-immagine.py")
    return f"uv run {script} --immagine {percorso} --uscita {uscita}{posizione}{extra}"


def aggiungi_volumi_apfs(caso, es, img, p, sorgente_contenitore: int, migliore: dict,
                         percorso: Path | None = None, cartella: Path | None = None) -> list[str]:
    """Registra come `partizione` ogni volume del contenitore APFS `p` (sigla P<n>V<k>, es. P2V1 Macintosh HD, P2V2 Data).

    Il blocco del volume (da dare a `-B`) sta nell'attributo `apfs_blocco` della sorgente del volume: `caso.partizione()`
    lo trasforma in `immagine.SettoreApfs`. Il volume `Data` (utenti) è il candidato a partizione principale;
    un volume cifrato non lo è mai: dà un avviso con il comando esatto di `prepara-immagine.py` che lo decifra (se `percorso`
    e `cartella` sono noti). Restituisce le sigle dei volumi."""
    pool = img.volumi_apfs(p.settore_inizio)
    volumi = pool["volumi"]
    scelto = immagine.volume_dati_apfs(volumi)
    sigle = []
    for k, v in enumerate(volumi, 1):
        sigla = f"{p.sigla}V{k}"
        sigle.append(sigla)
        ruolo = v["ruolo"] or ""
        vsid = caso.aggiungi_sorgente("partizione", None, padre_id=sorgente_contenitore, nome=sigla,
                                      dimensione=p.n_settori * p.byte_settore)
        for nome, valore in (("apfs_blocco", v["blocco"]), ("apfs_ruolo", ruolo), ("apfs_uuid", v["uuid"]),
                             ("apfs_cifrato", int(v["cifrato"]))):
            caso.attributo_sorgente(vsid, nome, valore)
        caso.db.execute(
            "INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, descrizione, "
            "file_system, etichetta, seriale, byte_cluster) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (vsid, sigla, p.settore_inizio, p.n_settori, p.byte_settore,
             f"APFS volume {v['nome']} ({ruolo})" + (" [cifrato FileVault: da preparare]" if v["cifrato"] else ""),
             "APFS", v["nome"], v["uuid"], pool.get("dimensione_blocco")))
        if v["cifrato"]:
            come = (f": {come_preparare('APFS', percorso, cartella, p)}; poi elaborare quel raw "
                    f"(con la chiave di recupero FileVault aggiungere --chiave-ripristino)") if percorso and cartella else ""
            es.avviso(f"{sigla}: volume APFS cifrato (FileVault) {v['nome']}{' (ruolo ' + ruolo + ')' if ruolo and not ruolo.startswith('No specific') else ''}, non elaborabile così: "
                      f"The Sleuth Kit non lo decifra (serve OpenSSL nella sua build){come}")
        elif k - 1 == scelto and p.n_settori > migliore.get(1, (0, ""))[0]:
            migliore[1] = (p.n_settori, sigla)
        if not v["cifrato"]:
            try:       # istantanee del volume: registrate come le copie shadow (tabella copia_shadow), elaborate da istantanee-apfs.py
                istantanee_apfs.registra(caso, caso.partizione(sigla), img)
            except Exception as e:
                es.errore(f"istantanee APFS di {sigla} non lette (fsstat)", eccezione=e)
    return sigle


def motivo_stop(img, percorso: Path, cartella: Path) -> str | None:
    """Messaggio di stop se l'immagine è un contenitore o volume che TSK non decodifica, altrimenti None."""
    formato = img.formato_volume(0)
    if not formato:
        return None
    return (f"l'immagine è un volume {formato}, che Sleuth Kit non legge così. "
            f"Prepararla con: {comando_prepara(formato, percorso, cartella)}  "
            f"e poi creare il caso su quel raw (il comando non sovrascrive nulla; "
            f"alternativa manuale: {immagine.DA_PREPARARE[formato]})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True, help="cartella del caso da creare (o già esistente)")
    ap.add_argument("--immagine", help="immagine di disco (E01, raw, VMDK...). Obbligatoria alla creazione")
    ap.add_argument("--nome", help="nome descrittivo del caso")
    ap.add_argument("--fuso", help="fuso della macchina esaminata: 'Europe/Rome', 'W. Europe Standard Time', '+01:00'")
    ap.add_argument("--sha256", help="SHA-256 dell'immagine già noto (file unico)")
    ap.add_argument("--calcola-hash", action="store_true", help="calcola lo SHA-256 di ogni file dell'immagine")
    ap.add_argument("--principale", help="sigla della partizione principale (predefinita: la NTFS più grande; per macOS il volume Data del contenitore APFS)")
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
    if nuovo:
        # controllo prima di creare la cartella: un volume da preparare non deve lasciare un caso vuoto
        percorso = Path(args.immagine).expanduser().resolve()
        motivo = motivo_stop(immagine.Immagine(percorso), percorso, cartella)
        if motivo:
            print(f"errore: {motivo}", file=sys.stderr)
            return 1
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
                # un contenitore o volume che TSK non decodifica (un QCOW2 passa per raw senza errori)
                # darebbe un caso vuoto o fuorviante: meglio fermarsi e dire che cosa fare
                motivo = motivo_stop(img, percorso, cartella)
                if motivo:
                    raise casodb.ErroreCaso(motivo)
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
                    # partizione principale: la NTFS più grande; se non ce ne sono, la ext più grande
                    # (disco Linux); se l'immagine ha una partizione sola (volume nudo, es. decifrato),
                    # quella, qualunque file system TSK riconosca. Un FAT di avvio accanto a un file
                    # system che TSK non legge (XFS, Btrfs) non diventa mai principale.
                    migliore: dict[int, tuple[int, str]] = {}   # priorità -> (n_settori, sigla)
                    da_preparare = (0, "", "")                  # il volume cifrato/LVM più grande: (n_settori, sigla, formato)
                    for p in partizioni:
                        fs = img.file_system(p.settore_inizio) or {}
                        formato = img.formato_volume(p.settore_inizio, p.byte_settore)
                        apfs = not formato and not fs and img.e_contenitore_apfs(p.settore_inizio, p.byte_settore)
                        if apfs:        # contenitore APFS (macOS): i file stanno nei suoi volumi, P<n>V<k>
                            fs = {"file_system": "APFS (contenitore)"}
                        descrizione = p.descrizione
                        if formato:     # cifrata o LVM: si elenca, ma non è elaborabile così
                            descrizione = f"{p.descrizione} [{formato}: da preparare]".strip()
                            es.avviso(f"{p.sigla}: volume {formato}, non elaborabile così: "
                                      f"{come_preparare(formato, percorso, cartella, p)}; poi elaborare quel raw")
                            if p.n_settori > da_preparare[0]:
                                da_preparare = (p.n_settori, p.sigla, formato)
                        sid = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome=p.sigla,
                                                     dimensione=p.n_settori * p.byte_settore)
                        pid = caso.db.execute(
                            "INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, descrizione, "
                            "file_system, etichetta, seriale, byte_cluster) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (sid, p.sigla, p.settore_inizio, p.n_settori, p.byte_settore, descrizione,
                             fs.get("file_system"), fs.get("etichetta"), fs.get("seriale"),
                             int(fs["byte_cluster"]) if fs.get("byte_cluster") else None)).lastrowid
                        tipo_fs = "" if formato or apfs else (fs.get("file_system") or "").upper()
                        priorita = (0 if tipo_fs.startswith("NTFS") else 1 if tipo_fs.startswith("EXT")
                                    else 2 if tipo_fs and len(partizioni) == 1 else None)
                        if priorita is not None and p.n_settori > migliore.get(priorita, (0, ""))[0]:
                            migliore[priorita] = (p.n_settori, p.sigla)
                        if apfs:
                            try:
                                aggiungi_volumi_apfs(caso, es, img, p, sid, migliore, percorso, cartella)
                            except Exception as e:
                                es.errore(f"volumi APFS di {p.sigla} non letti (pstat)", eccezione=e)
                        if tipo_fs.startswith("NTFS"):
                            try:
                                for c in img.copie_shadow(p.settore_inizio, p.byte_settore):
                                    csid = caso.aggiungi_sorgente("copia_shadow", None, padre_id=sid,
                                                                  nome=f"{p.sigla}-vss{c['numero']}", copia_shadow=c["numero"])
                                    caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) "
                                                    "VALUES (?,?,?,?,?)", (pid, c["numero"], c["identificativo"], c["creata_utc"], csid))
                            except Exception as e:
                                es.errore(f"copie shadow di {p.sigla} non lette", eccezione=e)
                    scelta = migliore[min(migliore)] if migliore else None
                    if scelta and da_preparare[0] > scelta[0]:
                        # es. C: cifrato BitLocker accanto a un piccolo ripristino NTFS in chiaro: non
                        # far elaborare in silenzio la partizione sbagliata
                        es.avviso(f"nessuna partizione principale: il volume più grande ({da_preparare[1]}, "
                                  f"{da_preparare[2]}) va preparato prima; per elaborare comunque {scelta[1]} "
                                  f"indicare --partizione {scelta[1]}")
                        scelta = None
                    if scelta:
                        caso.imposta("partizione_principale", scelta[1])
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
