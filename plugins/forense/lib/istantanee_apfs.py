"""istantanee_apfs — le istantanee (snapshot) dei volumi APFS, trattate come le copie shadow di Windows.

Un'istantanea APFS è lo stato del volume a un dato istante (xid): conserva i file com'erano, anche quelli poi cancellati o
modificati. È la via principale per recuperare i file cancellati su APFS (`fls -d` sul volume vivo non mostra nulla).
Stesso modello delle copie shadow (VSS), senza toccare lo schema:

  - tabella `copia_shadow`: una riga per istantanea (`numero` 1 = la più vecchia, `identificativo` = `apfs-xid:XID`,
    `creata_utc`, `sorgente_id` della sorgente 'copia_shadow'); attributi della sorgente: `apfs_xid`, `apfs_nome`,
    `apfs_dataless`, `creata_utc`;
  - `sorgente.copia_shadow` = numero dell'istantanea per ogni file enumerato (NULL = volume vivo);
  - elenco con `fls -r -m / -P apfs -B BLOCCO -S XID`, lettura con `icat ... -S XID` (opzioni in `immagine.opzioni_fs`);
  - estrazione in `CASO/estratti/<sigla>-SNAP<k>/` dei soli file ammessi che differiscono (SHA-256) dalla versione viva e dalle
    istantanee più vecchie; i parser girano poi su quelle cartelle con `--copia-shadow k` (hit `recuperato`).

Si distinguono dalle copie shadow di Windows dal prefisso dell'identificativo (`e_istantanea`) e dal nome `-SNAP`.
"""
from __future__ import annotations

import time
from pathlib import Path

import immagine

PREFISSO_ID = "apfs-xid:"


def e_istantanea(identificativo: str | None) -> bool:
    """True se l'identificativo di una riga `copia_shadow` è di un'istantanea APFS (e non di una copia VSS)."""
    return bool(identificativo) and identificativo.startswith(PREFISSO_ID)


def sigla_istantanea(sigla: str, numero: int) -> str:
    """Nome dell'ambito e della cartella degli estratti di un'istantanea: P2V2-SNAP1."""
    return f"{sigla}-SNAP{numero}"


def sigla_copia(sigla: str, numero: int, identificativo: str | None) -> str:
    """Nome dell'ambito di una copia (VSS: P3-VSS1; istantanea APFS: P2V2-SNAP1)."""
    return sigla_istantanea(sigla, numero) if e_istantanea(identificativo) else f"{sigla}-VSS{numero}"


def volume_apfs(part) -> bool:
    """True se la riga di partizione è un volume APFS (non il contenitore, non un altro file system)."""
    return (part["file_system"] or "").upper() == "APFS"


def registra(caso, part, img) -> list[dict]:
    """Registra nel caso le istantanee del volume APFS `part` che non ci sono ancora. Restituisce le righe `copia_shadow` del volume
    (tutte, dalla più vecchia), come dizionari. Rilanciabile: le istantanee già registrate (per xid) non si duplicano.

    `fsstat` elenca le istantanee solo se ce ne sono; un'istantanea 'dataless' si registra ma non si enumera (nessun dato)."""
    esistenti = {r["identificativo"]: r for r in caso.db.execute(
        "SELECT * FROM copia_shadow WHERE partizione_id = ?", (part["partizione_id"],))}
    ultimo = max([r["numero"] for r in esistenti.values()], default=0)
    for i in sorted(img.istantanee_apfs(part["settore_inizio"]), key=lambda i: i["xid"]):
        ident = f"{PREFISSO_ID}{i['xid']}"
        if ident in esistenti:
            continue
        ultimo += 1
        sid = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part["sorgente_id"],
                                     nome=f"{part['sigla']}-snap{ultimo}", copia_shadow=ultimo)
        caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) VALUES (?,?,?,?,?)",
                        (part["partizione_id"], ultimo, ident, i["creata_utc"], sid))
        for nome, valore in (("apfs_xid", i["xid"]), ("apfs_nome", i["nome"]), ("apfs_dataless", int(i["dataless"])),
                             ("creata_utc", i["creata_utc"])):
            caso.attributo_sorgente(sid, nome, valore)
    return [dict(r) for r in caso.db.execute(
        "SELECT * FROM copia_shadow WHERE partizione_id = ? AND identificativo LIKE ? ORDER BY numero",
        (part["partizione_id"], PREFISSO_ID + "%"))]


def settore_istantanea(part, riga_copia, caso):
    """Il `SettoreApfs` del volume `part` con l'istantanea di `riga_copia` (aggiunge `-S XID` a ogni comando)."""
    xid = int(caso.attributo(riga_copia["sorgente_id"], "apfs_xid"))
    base = part["settore_inizio"]
    return immagine.SettoreApfs(int(base), base.blocco, xid)


def enumera(caso, img, part, riga_copia, es, cartella_log: Path) -> dict:
    """Enumera i file dell'istantanea (`fls -r -m / -S XID`) in `sorgente` (padre = la sorgente dell'istantanea,
    `copia_shadow` = numero). Rilanciabile: le voci già presenti si saltano. Restituisce i conteggi."""
    k = riga_copia["numero"]
    padre = riga_copia["sorgente_id"]
    corpo = cartella_log / f"bodyfile-{sigla_istantanea(part['sigla'], k)}.txt"
    if not corpo.exists():
        img.bodyfile(settore_istantanea(part, riga_copia, caso), corpo)
    conteggi = {"file": 0, "cartella": 0, "ads": 0, "cancellati": 0, "orfani": 0}

    def righe():
        for v in immagine.voci_da_bodyfile(corpo, apfs=True):
            es.conta_ingresso()
            conteggi[v["tipo"]] += 1
            v["padre_id"] = padre
            v["copia_shadow"] = k
            yield v

    return conteggi | {"voci_inserite": caso.aggiungi_sorgenti(righe()), "bodyfile": str(corpo)}


def hash_noti(caso, percorsi: set[str], fino_alla_copia: int) -> dict[str, dict[str, int]]:
    """Per ogni percorso (minuscolo): {sha256: sorgente_id della prima versione con quell'hash}, dal volume vivo e dalle
    copie/istantanee più vecchie di `fino_alla_copia`."""
    noti: dict[str, dict[str, int]] = {}
    for r in caso.db.execute(
            "SELECT lower(percorso) AS p, sha256, sorgente_id FROM sorgente WHERE sha256 IS NOT NULL AND tipo IN ('file','ads') "
            "AND cancellato = 0 AND (copia_shadow IS NULL OR copia_shadow < ?) ORDER BY coalesce(copia_shadow, 0), sorgente_id",
            (fino_alla_copia,)):
        if r["p"] in percorsi:
            noti.setdefault(r["p"], {}).setdefault(r["sha256"], r["sorgente_id"])
    return noti


def azzera_estrazione(caso, part, riga_copia) -> None:
    """Toglie ciò che l'estrazione di un'istantanea ha prodotto (sotto CASO/estratti/<sigla>-SNAP<k>/, copie nostre), così si rifà."""
    import shutil
    padre = riga_copia["sorgente_id"]
    ambito = sigla_istantanea(part["sigla"], riga_copia["numero"])
    cartella = caso.cartella_estratti / ambito
    if cartella.is_dir() and caso.cartella_estratti in cartella.parents:
        shutil.rmtree(cartella)
    db = caso.db
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM estratto WHERE sorgente_id IN (SELECT sorgente_id FROM sorgente WHERE padre_id = ?)", (padre,))
        db.execute("DELETE FROM sorgente_attributo WHERE nome = 'identico_a' AND sorgente_id IN (SELECT sorgente_id FROM sorgente WHERE padre_id = ?)", (padre,))
        db.execute("UPDATE sorgente SET md5 = NULL, sha1 = NULL, sha256 = NULL WHERE padre_id = ?", (padre,))
        db.execute("UPDATE esecuzione SET stato = 'sostituita' WHERE fase = 'estrai-vss' AND ambito = ?", (ambito,))
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def estrai(caso, img, part, riga_copia, es, scelti: dict, dimensione_max: int, scadenza: float | None) -> dict:
    """Estrae dall'istantanea i file candidati `scelti` (come da `estrai-sistema.candidati`) il cui SHA-256 è diverso da quello
    di ogni versione già vista dello stesso percorso (volume vivo e istantanee più vecchie). Un file uguale non lascia nulla su
    disco: la sorgente porta l'hash e l'attributo `identico_a`. Stessa regola del volume vivo: solo tipi ammessi, controllati sul
    contenuto (`immagine.estrai`). Rilanciabile: ciò che ha già l'hash si salta."""
    k = riga_copia["numero"]
    ambito = sigla_istantanea(part["sigla"], k)
    radice = caso.cartella_estratti / ambito
    settore = settore_istantanea(part, riga_copia, caso)
    percorsi = {c["percorso"].lower() for c in scelti.values()}
    noti = hash_noti(caso, percorsi, k)
    gia = {r[0] for r in caso.db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id = ? AND sha256 IS NOT NULL", (riga_copia["sorgente_id"],))}
    vivo = {r["p"] for r in caso.db.execute(
        "SELECT lower(percorso) AS p FROM sorgente WHERE padre_id = ? AND tipo IN ('file','ads') AND cancellato = 0", (part["sorgente_id"],))}
    c = {"candidati": len(scelti), "estratti": 0, "uguali": 0, "gia_fatti": 0, "rifiutati": 0, "troppo_grandi": 0,
         "falliti": 0, "rimasti": 0, "byte_estratti": 0, "assenti_dal_vivo": 0}
    for voce in sorted(scelti.values(), key=lambda v: v["percorso"].lower()):
        es.conta_ingresso()
        sid, percorso = voce["sorgente_id"], voce["percorso"]
        if sid in gia:
            c["gia_fatti"] += 1
            continue
        if (voce["dimensione"] or 0) > dimensione_max:
            c["troppo_grandi"] += 1
            es.avviso(f"non letto: {voce['dimensione']} byte oltre il limite --dimensione-max", sorgente_id=sid)
            continue
        if scadenza and time.monotonic() > scadenza:
            c["rimasti"] += 1
            continue
        destinazione = radice / immagine.nome_locale(percorso)
        try:
            r = img.estrai(settore, voce["voce_mft"], percorso, destinazione, collegamento_a=voce.get("collegamento_a"))
        except immagine.NonAmmesso as e:
            c["rifiutati"] += 1
            es.avviso(f"rifiutato, leggere in flusso: {e}", sorgente_id=sid)
            continue
        except Exception as e:
            c["falliti"] += 1
            es.errore("lettura dall'istantanea fallita", sorgente_id=sid, dove=voce["voce_mft"], eccezione=e)
            continue
        chiave = percorso.lower()
        if chiave not in vivo:
            c["assenti_dal_vivo"] += 1
        caso.db.execute("UPDATE sorgente SET md5 = ?, sha1 = ?, sha256 = ? WHERE sorgente_id = ?", (r["md5"], r["sha1"], r["sha256"], sid))
        noto = noti.get(chiave, {}).get(r["sha256"])
        if noto:
            Path(destinazione).unlink(missing_ok=True)
            for cartella in Path(destinazione).parents:                 # non lasciare cartelle vuote dove non è rimasto nulla
                if cartella == radice or not cartella.is_dir() or any(cartella.iterdir()):
                    break
                cartella.rmdir()
            caso.attributo_sorgente(sid, "identico_a", noto)
            c["uguali"] += 1
        else:
            caso.registra_estratto(sid, destinazione, r["categoria"], r["dimensione"], r["md5"], r["sha1"], r["sha256"],
                                   scostamento=r["scostamento"], esecuzione_id=es.id)
            noti.setdefault(chiave, {})[r["sha256"]] = sid
            c["estratti"] += 1
            c["byte_estratti"] += r["dimensione"]
    return c
