# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""File cancellati su ext2/3/4: inode non allocati (`ils`) e copie dei metadati nel journal (jbd2), IN FLUSSO.

    uv run file_cancellati_ext.py --caso CASO [--partizione P2] [--ambito T] [--minuti N] [--riprendi] [--conta]
                                  [--max-lettura-mib 256] [--limite-file N] [--senza-contenuto] [--senza-riassegnati]

Su ext4 (e ext3) la cancellazione azzera il legame nome -> inode e l'albero degli extent: `fls` non vede più il file
e `icat` dà zero byte. Il journal però conserva copie vecchie dei blocchi della tabella degli inode (l'inode prima
della cancellazione, coi puntatori ai blocchi ancora pieni) e delle cartelle (le voci nome -> inode). Questo parser
le ritrova (tecnica di ext3grep/extundelete, in Python puro: `lib/ext_cancellati.py`) e produce un hit per ogni file:

  - l'elenco dei blocchi del contenuto e, se i blocchi non risultano riusati (bitmap attuale), SHA-256/MD5/SHA-1 e
    tipo del contenuto, calcolati leggendo i blocchi in flusso con `img_cat`: **il contenuto non si scrive mai su
    disco** (nemmeno in una cartella temporanea) e non entra nel database;
  - il nome e la cartella, dalle copie dei blocchi di cartella del journal (o dall'elenco del file system, se `fls`
    li conosce già);
  - le date (dall'inode PRIMA della cancellazione, quando c'è: mtime/atime/ctime/crtime) e il dtime (ora della
    cancellazione, dall'inode attuale) come data dell'evento;
  - l'affidabilità: Alta (blocchi liberi, inode e dimensione coerenti), Media (qualche incoerenza), Bassa (uno o
    più blocchi sono oggi allocati ad altri file: il contenuto originale è perso e l'hash NON si calcola),
    Non recuperabile (nessuna versione dell'inode con i blocchi nel journal, ext2, journal sovrascritto).

Due categorie di candidati: inode oggi **non allocati** (`ils`) e inode **riassegnati**, cioè il cui numero oggi
appartiene a un altro file (generazione diversa) ma il journal conserva la versione precedente.

Sorgenti: ogni inode cancellato ha una riga in `sorgente` (quella di `enumera`, se `fls` ne ha già una; altrimenti
una nuova `$OrphanFiles/inode-N`, cancellato=1, orfano=1; per i riassegnati `$OrphanFiles/inode-N-gGEN`,
cancellato=2) e, se il contenuto è stato letto, ne ricevono gli hash.

Passaggio ai parser di formato. Per ogni file con affidabilità Alta o Media e contenuto non a zeri il parser registra
nel caso la MAPPA DEI BLOCCHI (attributo `blocchi_ext` della sorgente: estensioni `inizio+lunghezza` in blocchi del file
system, dimensione, dimensione del blocco e del settore; solo la geometria, mai il contenuto) e allinea la riga di
`sorgente` (dimensione, nome ed estensione recuperati, percorso recuperato per gli inode non allocati; date dell'inode
prima della cancellazione). `icat` per inode su
un inode ext cancellato dà zero byte, ma `lib/flusso.py` (`apri_lettore`) riconosce la mappa e legge i blocchi con
`img_cat`, in memoria: così `archivi`, `documenti`, `media` e `cifrati` analizzano i file recuperati come quelli vivi
(i loro hit hanno `recuperato` = vero). Per questo `file-cancellati-ext` deve girare PRIMA di quei parser (`dopo` nei
loro registri). Nessuna migrazione dello schema: gli attributi di `sorgente` sono già una tabella libera.

Tipo prodotto: "File cancellati recuperati (ext)" (gruppo "Nostri": lo strumento di riferimento non ha un tipo
equivalente nell'elenco `tipi-riferimento.tsv`). Date UTC (il journal e gli inode ext sono in UTC).

Parser in flusso (`flusso = true`): sull'ambito della partizione, solo se il file system è ext2/3/4 (altrimenti
termina senza hit). Con `--minuti` si ferma in modo pulito e con `--riprendi` continua dal punto raggiunto
(`CASO/log/file-cancellati-ext-<ambito>.fatti`); la scansione del journal si rifà a ogni passata.
Non gira sulle copie shadow.

Limiti (vedi anche `lib/ext_cancellati.py`): journal circolare già sovrascritto (restano solo le transazioni più
recenti: su un disco molto usato o con journal piccolo possono mancare i file cancellati da tempo); transazioni a
cavallo dell'avvolgimento ignorate; i blocchi possono essere stati sovrascritti e poi liberati (non rilevabile:
"Alta" vuol dire "nulla lo contraddice", non "certo"); `metadata_csum` non verificato; dati inline oltre i 60
byte, fscrypt e bigalloc non gestiti; solo file regolari hanno contenuto (le cartelle e i collegamenti cancellati
sono elencati con nome e date); alberi di extent a più livelli letti solo se i nodi sono nel journal o ancora
integri; il nome è quello dell'ultima copia di cartella dell'"epoca" dell'inode (un file con più nomi ne mostra uno).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                 # noqa: E402
import ext_cancellati as E    # noqa: E402
import flusso as fc           # noqa: E402
import immagine               # noqa: E402
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
NOME_TIPO = "File cancellati recuperati (ext)"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI = [
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Percorso ricostruito", "testo", ruolo="percorso"),
    Campo("Inode", "intero"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione"),
    Campo("Affidabilità del recupero", "testo", descrizione="Alta, Media, Bassa (blocchi riusati) o Non recuperabile"),
    Campo("Cancellazione (dtime)" + UTC, "data", ruolo="data_evento", descrizione="ora della cancellazione, dall'inode attuale"),
    Campo("Ultima modifica (mtime)" + UTC, "data", ruolo="data_modifica", descrizione="dall'inode prima della cancellazione, se nel journal"),
    Campo("Ultimo accesso (atime)" + UTC, "data", ruolo="data_accesso"),
    Campo("Cambio dell'inode (ctime)" + UTC, "data"),
    Campo("Creazione (crtime)" + UTC, "data", ruolo="data_creazione", descrizione="solo ext4"),
    Campo("Stato dell'inode", "testo", descrizione="non allocato (ils) o riassegnato a un altro file"),
    Campo("Fonte del recupero", "testo", in_impronta=False),
    Campo("Transazione del journal (inode)", "intero", in_impronta=False),
    Campo("Commit della transazione (inode)" + UTC, "data", in_impronta=False),
    Campo("Transazione del journal (nome)", "intero", in_impronta=False),
    Campo("Tipo di file", "testo"),
    Campo("Modo (ottale)", "testo"),
    Campo("UID", "intero"),
    Campo("GID", "intero"),
    Campo("Blocchi del contenuto", "elenco", in_impronta=False, descrizione="inizio+lunghezza, in blocchi del file system"),
    Campo("Blocchi (totale)", "intero", ruolo="conteggio"),
    Campo("Blocchi riassegnati ad altri file", "intero", ruolo="conteggio"),
    Campo("Byte letti", "intero"),
    Campo("Tipo del contenuto (firma)", "testo"),
    Campo("MD5 Hash", "testo", ruolo="hash"),
    Campo("SHA1 Hash", "testo", ruolo="hash"),
    Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro"),
    Campo("Note sul recupero", "testo", ruolo="testo"),
]


_data = tempo.da_epoch


def valori_hit(r: E.Recuperato) -> dict:
    """I valori del tipo per un file recuperato (funzione pura)."""
    fonti = []
    if r.origine == "ils":
        fonti.append("inode non allocato (ils)")
    else:
        fonti.append("inode riassegnato")
    if r.tx_inode is not None:
        fonti.append(f"journal, transazione {r.tx_inode} per l'inode")
    if r.tx_nome is not None:
        fonti.append(f"transazione {r.tx_nome} per il nome")
    elif r.fonte_nome:
        fonti.append(f"nome da {r.fonte_nome}")
    v = {
        "Nome del file": r.nome, "Percorso ricostruito": r.percorso, "Inode": r.numero, "Dimensione (byte)": r.dimensione,
        "Affidabilità del recupero": r.affidabilita,
        "Cancellazione (dtime)" + UTC: _data(r.dtime) if r.dtime else None,
        "Ultima modifica (mtime)" + UTC: _data(r.mtime) if r.mtime is not None else None,
        "Ultimo accesso (atime)" + UTC: _data(r.atime) if r.atime is not None else None,
        "Cambio dell'inode (ctime)" + UTC: _data(r.ctime) if r.ctime is not None else None,
        "Creazione (crtime)" + UTC: _data(r.crtime) if r.crtime else None,
        "Stato dell'inode": "non allocato (ils)" if r.origine == "ils" else "riassegnato a un altro file",
        "Fonte del recupero": "; ".join(fonti),
        "Transazione del journal (inode)": r.tx_inode,
        "Commit della transazione (inode)" + UTC: _data(r.tx_inode_epoca) if r.tx_inode_epoca else None,
        "Transazione del journal (nome)": r.tx_nome,
        "Tipo di file": r.tipo_file, "Modo (ottale)": f"{r.modo & 0o7777:04o}" if r.modo is not None else None,
        "UID": r.uid, "GID": r.gid,
        "Blocchi del contenuto": E._stringa_tratti(r.tratti) if r.tratti else None,
        "Blocchi (totale)": r.n_blocchi or None, "Blocchi riassegnati ad altri file": r.n_riusati,
        "Byte letti": r.letti, "Tipo del contenuto (firma)": r.tipo_contenuto,
        "MD5 Hash": r.md5, "SHA1 Hash": r.sha1, "SHA-256 Hash": r.sha256,
        "Note sul recupero": "; ".join(r.note) if r.note else None,
    }
    return v


def _percorso_orfano(c: E.Candidato, r: E.Recuperato, generazione: int | None) -> str:
    if c.origine == "ils":
        return f"$OrphanFiles/inode-{c.numero}"
    return f"$OrphanFiles/inode-{c.numero}-g{generazione:x}" if generazione is not None else f"$OrphanFiles/inode-{c.numero}-riassegnato"


class Catalogo:
    """Le righe di `sorgente` che servono: cartelle del volume (per i percorsi) e righe degli inode cancellati."""

    def __init__(self, caso, part):
        self.caso, self.padre = caso, part["sorgente_id"]
        self._cartelle: dict[int, str | None] = {}

    def percorso_cartella(self, inode: int) -> str | None:
        if inode not in self._cartelle:
            r = self.caso.db.execute(
                "SELECT percorso FROM sorgente WHERE padre_id = ? AND voce = ? AND tipo = 'cartella' AND copia_shadow IS NULL "
                "AND percorso NOT LIKE '$OrphanFiles%' ORDER BY cancellato LIMIT 1", (self.padre, inode)).fetchone()
            self._cartelle[inode] = r[0] if r else None
        return self._cartelle[inode]

    def riga_cancellata(self, inode: int):
        """La riga di un inode cancellato già enumerata (fls), se c'è."""
        return self.caso.db.execute(
            "SELECT sorgente_id, percorso FROM sorgente WHERE padre_id = ? AND voce = ? AND tipo IN ('file','cartella') "
            "AND copia_shadow IS NULL AND cancellato > 0 ORDER BY orfano, sorgente_id LIMIT 1", (self.padre, inode)).fetchone()

    def riga_per_percorso(self, percorso: str, voce_mft: str):
        r = self.caso.db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id = ? AND percorso = ? AND voce_mft = ?",
                                 (self.padre, percorso, voce_mft)).fetchone()
        return r[0] if r else None


def sorgente_del_candidato(catalogo: Catalogo, caso, c: E.Candidato, r: E.Recuperato, generazione: int | None) -> int:
    """La sorgente di un candidato: quella già enumerata da `fls` (solo per gli inode non allocati) o una nuova, senza nome."""
    if c.origine == "ils":
        riga = catalogo.riga_cancellata(c.numero)
        if riga:
            return riga["sorgente_id"]
    percorso = _percorso_orfano(c, r, generazione)
    voce_mft = str(c.numero)
    esistente = catalogo.riga_per_percorso(percorso, voce_mft)
    if esistente:
        return esistente
    iso = tempo.epoch_a_iso_secondi
    ils = c.ils or {}
    colonne = dict(voce=c.numero, voce_mft=voce_mft, dimensione=ils.get("dimensione", 0) if c.origine == "ils" else 0,
                   cancellato=1 if c.origine == "ils" else 2, orfano=1,
                   modificato_utc=iso(ils["mtime"]) if ils else None, accesso_utc=iso(ils["atime"]) if ils else None,
                   mft_modificato_utc=iso(ils["ctime"]) if ils else None,
                   creato_utc=iso(ils["crtime"]) if ils and ils.get("crtime") else None)
    return caso.aggiungi_sorgente("cartella" if r.tipo_file == "cartella" else "file", percorso, padre_id=catalogo.padre,
                                  **colonne)


def _estensione(nome: str | None) -> str | None:
    if not nome or "." not in nome.strip("."):
        return None
    return nome.rsplit(".", 1)[-1].lower() or None


def registra_mappa(caso, sid: int, r: E.Recuperato, dimensione_blocco: int, byte_settore: int) -> bool:
    """Registra nel caso la MAPPA DEI BLOCCHI di un file recuperato, perché i parser di formato in flusso lo leggano.

    Solo per affidabilità Alta/Media e contenuto non a zeri (la mappa è la sola geometria: estensioni `inizio+lunghezza`,
    dimensione, dimensione del blocco e del settore; il contenuto non si salva). Nell'attributo `blocchi_ext` della
    sorgente (`lib/flusso.py` lo legge con `LettoreBlocchi`). Se il candidato non ha più i requisiti l'attributo si
    toglie (rilancio). Allinea la riga di `sorgente` a ciò che si è recuperato, perché i filtri dei parser la vedano
    come un file normale: dimensione, nome ed estensione (per le righe senza nome, `$OrphanFiles/inode-N`) e, se
    vengono dalla copia dell'inode nel journal (prima della cancellazione), le date. Restituisce True se la mappa c'è.
    """
    mappa = None
    if r.affidabilita in ("Alta", "Media") and not r.tutto_zero:
        mappa = fc.serializza_mappa(dimensione_blocco, byte_settore, r.dimensione, r.tratti)
    caso.imposta_attributo(sid, fc.ATTRIBUTO_BLOCCHI, mappa)
    if mappa is None:
        return False
    colonne: dict = {"dimensione": r.dimensione}
    riga = caso.info_sorgente(sid)
    if r.nome and (not riga["nome"] or riga["percorso"].startswith("$OrphanFiles/")):
        colonne["nome"] = r.nome
        colonne["estensione"] = _estensione(r.nome)
        # un inode non allocato (ils) ritrovato per nome: la riga prende il percorso recuperato (i riassegnati no: il loro
        # percorso `$OrphanFiles/inode-N-gGEN` è la chiave con cui il rilancio li ritrova). Il vecchio percorso resta in un attributo.
        if (r.origine == "ils" and r.percorso and riga["percorso"].startswith("$OrphanFiles/") and r.percorso != riga["percorso"]
                and not caso.db.execute("SELECT 1 FROM sorgente WHERE padre_id = ? AND percorso = ? AND voce_mft = ?",
                                        (riga["padre_id"], r.percorso, riga["voce_mft"])).fetchone()):
            caso.imposta_attributo(sid, "percorso_orfano", riga["percorso"])
            colonne["percorso"] = r.percorso
    if r.tx_inode is not None:                 # date dell'inode PRIMA della cancellazione: quelle che il file aveva da vivo
        iso = tempo.epoch_a_iso_secondi
        for colonna, valore in (("modificato_utc", r.mtime), ("accesso_utc", r.atime), ("mft_modificato_utc", r.ctime),
                                ("creato_utc", r.crtime)):
            if valore:
                colonne[colonna] = iso(valore)
    caso.aggiorna_sorgente(sid, **colonne)
    return True


def _argomenti(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--max-lettura-mib", type=int, default=256,
                    help="dimensione massima (MiB) del contenuto di un file letto per calcolare gli hash (predefinito 256)")
    ap.add_argument("--senza-contenuto", action="store_true", help="non legge il contenuto: niente hash né firma")
    ap.add_argument("--senza-riassegnati", action="store_true", help="solo gli inode non allocati (ils), non quelli riassegnati")
    ap.add_argument("--giornale-max-mib", type=int, default=1024, help="memoria massima (MiB) per le copie dei metadati del journal")


def main(argv=None) -> int:
    voce = parser_comune.voce_dello_script(__file__)
    ap = argparse.ArgumentParser(description=voce.get("descrizione") or voce["nome"])
    fc.argomenti_comuni(ap)                        # stessi argomenti dei parser in flusso (l'orchestratore li passa)
    _argomenti(ap)
    args = ap.parse_args(argv)
    try:
        caso = casodb.apri(args.caso)
        part = caso.partizione(args.partizione)
        if not part["enumerata"]:
            raise casodb.ErroreCaso(f"la partizione {part['sigla']} non è stata enumerata: lanciare prima enumera")
        caso.percorso_immagine()
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        return 2
    sigla = part["sigla"]
    ambito = args.ambito or sigla
    nome = voce["nome"]
    fatti_path = caso.cartella_log / f"{nome}-{ambito}.fatti"
    fatti: set[str] = set()
    if args.riprendi:
        if fatti_path.exists():
            fatti = {x for x in fatti_path.read_text().splitlines() if x}
    elif fatti_path.exists():
        fatti_path.unlink()
    es = caso.inizia_esecuzione(fase="parser", parser=nome, versione=VERSIONE, ambito=ambito,
                                comando=[Path(__file__).name] + list(sys.argv[1:] if argv is None else argv),
                                sostituisci=not args.riprendi)
    codice = 0
    rimasti = 0
    conteggi = {"inode_non_allocati": 0, "riassegnati": 0, "con_versione_journal": 0, "nomi_recuperati": 0,
                "contenuti_recuperati": 0, "con_mappa_blocchi": 0, "byte_letti": 0, "affidabilita": {}}
    extra: dict = {}
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    try:
        with es:
            fs = (part["file_system"] or "").lower()
            if not fs.startswith("ext"):
                es.nota = f"file system {part['file_system'] or 'non riconosciuto'}: il parser vale solo per ext2/3/4"
            else:
                tipo = caso.definisci_tipo(NOME_TIPO, "Nostri", CAMPI, parser=nome,
                                           descrizione="file cancellati su ext2/3/4 recuperati da inode non allocati e dal journal")
                img = immagine.Immagine(caso.percorso_immagine())
                rec = E.Recupero(img, part["settore_inizio"], part["byte_settore"], con_riassegnati=not args.senza_riassegnati,
                                 massimo_lettura=args.max_lettura_mib << 20, massimo_conservato=args.giornale_max_mib << 20)
                rec.prepara()
                for a in rec.avvisi:
                    es.avviso(a)
                extra = dict(rec.riepilogo)
                candidati = rec.candidati[:args.limite_file] if args.limite_file else rec.candidati
                if args.conta:
                    es.nota = f"{len(candidati)} candidati (non analizzati: --conta)"
                else:
                    rimasti = _elabora(caso, es, part, rec, tipo, candidati, args, fatti, fatti_path, scadenza, conteggi)
                    es.nota = (f"{len(candidati)} candidati; completo={rimasti == 0}"
                               + (f"; {rimasti} da finire con --riprendi" if rimasti else ""))
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:                      # esecuzione già chiusa come fallita da `with es`
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    riep = es.riepilogo() | {"partizione": sigla, "rimasti": rimasti, "completo": rimasti == 0, **extra, **conteggi}
    print(json.dumps(riep, ensure_ascii=False))
    caso.chiudi()
    return codice


def _elabora(caso, es, part, rec: E.Recupero, tipo, candidati, args, fatti: set[str], fatti_path: Path, scadenza, conteggi: dict) -> int:
    """Un hit per candidato. Restituisce quanti ne restano da fare (limite di tempo)."""
    catalogo = Catalogo(caso, part)
    rimasti = 0
    ultimo = time.monotonic()
    for c in candidati:
        chiave = f"{c.origine}:{c.numero}"
        if chiave in fatti:
            continue
        if scadenza and time.monotonic() > scadenza:
            rimasti += 1
            continue
        es.conta_ingresso()
        sid = None
        try:
            r = rec.risolvi(c, catalogo.percorso_cartella, nome_noto=_nome_noto(catalogo, c), leggere_contenuto=not args.senza_contenuto)
            sid = sorgente_del_candidato(catalogo, caso, c, r, _generazione(rec, c, r))
            es.hit(tipo, valori_hit(r), sid, posizione="file", recuperato=True)
            if registra_mappa(caso, sid, r, rec.geom.dimensione_blocco, part["byte_settore"]):
                conteggi["con_mappa_blocchi"] += 1
            if r.sha256:
                try:
                    caso.salva_hash(sid, md5=r.md5, sha1=r.sha1, sha256=r.sha256)
                except casodb.ErroreCaso as e:
                    es.avviso(f"hash già salvato diverso per l'inode {c.numero}: {e}", sorgente_id=sid)
        except (E.ErroreExt, immagine.ErroreImmagine, OSError) as e:
            es.errore(f"inode {c.numero} non analizzabile", sorgente_id=sid, dove=chiave, eccezione=e)
            continue
        chiave_conta = "inode_non_allocati" if c.origine == "ils" else "riassegnati"
        conteggi[chiave_conta] += 1
        conteggi["con_versione_journal"] += r.tx_inode is not None
        conteggi["nomi_recuperati"] += r.nome is not None
        conteggi["contenuti_recuperati"] += r.sha256 is not None and r.affidabilita in ("Alta", "Media")
        conteggi["byte_letti"] += r.letti or 0
        conteggi["affidabilita"][r.affidabilita] = conteggi["affidabilita"].get(r.affidabilita, 0) + 1
        fatti.add(chiave)
        if time.monotonic() - ultimo > 30:
            fatti_path.write_text("\n".join(sorted(fatti)) + "\n")
            print(f"  {len(fatti)} candidati fatti, {es.n_hit} hit", file=sys.stderr)
            ultimo = time.monotonic()
    es.scrivi()
    fatti_path.write_text("\n".join(sorted(fatti)) + "\n")
    return rimasti


def _nome_noto(catalogo: Catalogo, c: E.Candidato) -> str | None:
    if c.origine != "ils":
        return None
    riga = catalogo.riga_cancellata(c.numero)
    if riga and riga["percorso"] and not riga["percorso"].startswith("$OrphanFiles/") \
            and catalogo.caso.attributo(riga["sorgente_id"], "percorso_orfano") is None:     # non il nome già recuperato da noi
        return riga["percorso"]
    return None


def _generazione(rec: E.Recupero, c: E.Candidato, r: E.Recuperato) -> int | None:
    """La generazione dell'inode della versione scelta (serve solo a dare un nome unico ai riassegnati)."""
    if r.tx_inode is None:
        return c.attuale.generazione if c.attuale else None
    for copia, i in reversed(rec.copie_inode(c.numero)):
        if copia.seq == r.tx_inode:
            return i.generazione
    return None


if __name__ == "__main__":
    sys.exit(main())
