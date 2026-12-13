# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Apertura degli archivi del volume e registrazione dei loro membri (in flusso, mai su disco).

    uv run archivi.py --caso CASO [--partizione P3] [--tutto-il-volume] [--minuti N] [--riprendi] [--conta]

Come lavora. Sceglie nella tabella `sorgente` i file che sono archivi (ZIP, TAR, GZIP; per estensione,
o con --per-firma anche quelli con estensione ambigua riconosciuti dai primi byte) nell'ambito scelto
(vedi `lib/flusso.py`: di base cartelle utente, radici, pubbliche, Cestino; l'orchestratore passa
--tutto-il-volume). Ogni archivio è letto dall'immagine con `icat` in un `BytesIO` e aperto IN MEMORIA
con `lib/archivio.py` (`zipfile`/`tarfile`/`gzip`, solo libreria standard): si itera sui membri, si
calcolano gli hash al volo, e ogni membro viene registrato nella tabella `sorgente` come
`tipo='membro_archivio'`, con `padre_id` = il contenitore e un percorso logico che attraversa
l'archivio (`TEMP/setup.zip/programma.exe`, come lo strumento di riferimento scrive `TEMP\\setup.zip\\programma.exe`).
Gli archivi dentro archivi si aprono ricorsivamente, sempre in memoria.

Perché registra i membri. Così i parser a valle in flusso (documenti, media, cifrati) — che ora
leggono anche i membri con `flusso.apri_lettore` attraversando i contenitori — trovano e analizzano
i file DENTRO gli archivi, come fa lo strumento di riferimento (uno strumento di anti-forensics in un .zip diventa un hit di
"Encryption / Anti-forensics Tools"; un .png in un .zip diventa un hit di "Pictures"). Questo parser va eseguito
PRIMA di quelli a valle: `dopo = ["archivi"]` nei loro registri.

NON si scrive mai nulla su disco: il contenitore e i membri stanno solo in memoria; nel database
finiscono soltanto metadati (percorso logico, dimensione, hash, tipo). Protezioni anti «zip-bomb»
(profondità, numero di membri, byte totali, rapporto di compressione, dimensione per membro) e
neutralizzazione dei nomi con `..`/percorso assoluto: vedi `lib/archivio.py` e references/archivi.md.

Tipi prodotti: "Archivi" (gruppo Nostri) — un hit per archivio aperto, con formato, numero di membri,
annidamento, byte decompressi, hash e avvisi. I membri NON sono hit di questo parser: diventano hit dei
parser a valle. Formati espansi: ZIP, TAR, GZIP (quindi .tar.gz). docx/xlsx/pptx, jar/apk, odf/epub
sono ZIP ma restano ai parser di tipo (non espansi). 7z/RAR/CAB/bzip2/xz: riconosciuti, non espansi
(nessuna libreria in puro Python). Date dei membri: gli orari interni agli archivi non sono affidabili
(spesso ora locale di chi ha creato l'archivio), quindi le date del file system dei membri restano vuote.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import archivio                 # noqa: E402
import flusso as fc             # noqa: E402
from casodb import Campo        # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
T_ARCH = "Archivi"

CAMPI_ARCH = [
    Campo("Filename", "testo", ruolo="nome_file"),
    Campo("Percorso", "testo", ruolo="percorso", descrizione="percorso sul volume (campo nostro)"),
    Campo("Formato", "testo", descrizione="zip, tar, gzip… (campo nostro)"),
    Campo("Numero di membri", "intero", ruolo="conteggio", descrizione="membri registrati, compresi gli annidati (campo nostro)"),
    Campo("Archivi annidati", "intero", ruolo="conteggio", descrizione="membri che sono a loro volta archivi espansi (campo nostro)"),
    Campo("Profondità massima", "intero", descrizione="livelli di annidamento (campo nostro)"),
    Campo("Byte decompressi", "intero", ruolo="dimensione", descrizione="somma dei membri decompressi (campo nostro)"),
    Campo("Size (Bytes)", "intero", ruolo="dimensione", in_impronta=False),
    Campo("File System Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
    Campo("File System Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("File System Last Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
    Campo("MD5 Hash", "testo", ruolo="hash"),
    Campo("SHA1 Hash", "testo", ruolo="hash"),
    Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro"),
    Campo("Espanso", "intero", descrizione="1 = aperto e membri registrati; 0 = non espanso (campo nostro)"),
    Campo("Non espanso perché", "testo", descrizione="motivo del mancato sviluppo (campo nostro)"),
    Campo("Avvisi", "elenco", descrizione="limiti raggiunti o nomi neutralizzati, senza interpretazione (campo nostro)"),
]


def aggiungi_argomenti(ap):
    g = ap.add_argument_group("archivi")
    g.add_argument("--archivio-max", type=int, default=1024, metavar="MIB",
                   help="oltre questa dimensione (MiB) l'archivio non si apre: solo hash e avviso (predefinito 1024)")
    g.add_argument("--profondita-max", type=int, default=8, help="livelli di annidamento massimi (predefinito 8)")
    g.add_argument("--membri-max", type=int, default=20000, help="membri massimi per archivio (predefinito 20000)")
    g.add_argument("--byte-totali-max", type=int, default=2048, metavar="MIB",
                   help="byte decompressi totali massimi per archivio (predefinito 2048)")
    g.add_argument("--rapporto-max", type=int, default=500,
                   help="rapporto massimo decompresso/compresso di un membro prima di saltarlo (predefinito 500)")
    g.add_argument("--membro-max", type=int, default=256, metavar="MIB",
                   help="byte massimi tenuti in memoria per un singolo membro (predefinito 256)")
    g.add_argument("--per-firma", action="store_true",
                   help="apre anche i file con estensione ambigua (dat, bin…) riconosciuti archivio dai primi byte")


def _limiti(args) -> archivio.Limiti:
    return archivio.Limiti(profondita_max=args.profondita_max, membri_max=args.membri_max,
                           byte_totali_max=args.byte_totali_max << 20, rapporto_max=args.rapporto_max,
                           membro_max=args.membro_max << 20)


def definisci(caso, args):
    tipo = caso.definisci_tipo(T_ARCH, "Nostri", CAMPI_ARCH, parser="archivi",
                               descrizione="Archivi aperti e membri registrati come sorgenti")
    return {"tipo": tipo, "limiti": _limiti(args), "archivio_max": args.archivio_max}


def accetta_fabbrica(args):
    per_firma = args.per_firma

    def accetta(r: dict) -> bool:
        e = r["estensione"]
        if e in archivio.ESTENSIONI_ARCHIVIO:
            return True
        return per_firma and fc.estensione_ambigua(e) and (r["dimensione"] or 0) >= 22   # 22 = EOCD vuoto di uno zip
    return accetta


def lavora(riga: dict, f: "fc.Lettore", args) -> dict | None:
    """Legge l'archivio in memoria e lo esplora. Restituisce il Risultato (o un segnale di non-sviluppo), o None."""
    limiti = _limiti(args)
    tetto = args.archivio_max << 20
    dati = f.leggi(min(riga["dimensione"] or tetto, tetto) + 1)
    if not dati:
        return None
    if len(dati) > tetto:
        return {"_troppo_grande": True, "formato": archivio.rileva_formato(dati[:512], riga["nome"]) or "?"}
    formato = archivio.rileva_formato(dati[:512], riga["nome"])
    if formato is None:
        return None                                       # non è un archivio (estensione ambigua che non lo era)
    if formato not in archivio.ESPANDIBILI:
        return {"_non_espanso": formato}                  # 7z/rar/cab/bzip2/xz: riconosciuto, non espanso
    ris = archivio.esplora(dati, formato, limiti, nome_contenitore=riga["percorso"])
    return {"risultato": ris}


def _registra(caso, padre_id: int, base_percorso: str, formato_contenitore: str, membri: list,
              cancellato: int = 0) -> tuple[int, int, int]:
    """Registra ricorsivamente i membri in `sorgente`. Restituisce (n_membri, n_archivi, profondità_massima)."""
    n = archivi = 0
    prof = 1
    for m in membri:
        percorso = f"{base_percorso}/{m.percorso_interno}"
        sid, _nuovo = caso.registra_membro(
            padre_id, percorso, m.nome_grezzo, formato_contenitore,
            nome=m.nome_file, dimensione=m.dimensione, md5=m.md5, sha1=m.sha1, sha256=m.sha256,
            tipo_rilevato=m.tipo_rilevato, entropia=m.entropia, cancellato=cancellato)
        if m.compresso:
            caso.attributo_sorgente(sid, "compresso", m.compresso)
        n += 1
        if m.e_archivio and m.figli:
            archivi += 1
            formato_figlio = m.formato_archivio or "zip"
            sn, sa, sp = _registra(caso, sid, percorso, formato_figlio, m.figli, cancellato)
            n += sn
            archivi += sa
            prof = max(prof, 1 + sp)
    return n, archivi, prof


def scrivi(es, caso, tipi, riga, sid, v, imp):
    tipo = tipi["tipo"]
    d = lambda c: fc.data_fs(riga, c)       # noqa: E731
    valori = {
        "Filename": riga["nome"], "Percorso": riga["percorso"],
        "Size (Bytes)": imp.dimensione,
        "File System Created" + UTC: d("creato_utc"),
        "File System Last Modified" + UTC: d("modificato_utc"),
        "File System Last Accessed" + UTC: d("accesso_utc"),
        "MD5 Hash": imp.md5, "SHA1 Hash": imp.sha1, "SHA-256 Hash": imp.sha256,
    }
    if v.get("_troppo_grande"):
        amax = tipi["archivio_max"]
        valori.update({"Formato": v.get("formato"), "Espanso": 0, "Non espanso perché": f"oltre {amax} MiB"})
        es.avviso(f"archivio oltre il limite di {amax} MiB: non aperto", sorgente_id=sid, dove=riga["percorso"])
        es.hit(tipo, valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)
        return
    if v.get("_non_espanso"):
        valori.update({"Formato": v["_non_espanso"], "Espanso": 0,
                       "Non espanso perché": "formato non espandibile (nessuna libreria in puro Python)"})
        es.hit(tipo, valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)
        return
    ris: archivio.Risultato = v["risultato"]
    if ris.pacchetto:
        valori.update({"Formato": ris.formato, "Espanso": 0,
                       "Non espanso perché": f"documento o pacchetto ({ris.pacchetto}): lasciato ai parser di tipo"})
        es.hit(tipo, valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)
        return
    n, archivi, prof = _registra(caso, sid, riga["percorso"], ris.formato, ris.membri, 1 if riga["cancellato"] else 0)
    for a in ris.avvisi:
        es.avviso(a, sorgente_id=sid, dove=riga["percorso"])
    valori.update({
        "Formato": ris.formato, "Numero di membri": n or None, "Archivi annidati": archivi or None,
        "Profondità massima": prof, "Byte decompressi": ris.byte_decompressi or None,
        "Espanso": 1, "Avvisi": ris.avvisi,
    })
    es.hit(tipo, valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)


if __name__ == "__main__":
    sys.exit(fc.principale(__file__, VERSIONE, definisci, accetta_fabbrica, lavora, scrivi,
                           aggiungi=aggiungi_argomenti, membri=False))
