---
name: archivi
description: Dice come il plugin apre gli archivi di un disco Windows (ZIP, TAR, GZIP, anche annidati) e registra i file contenuti come sorgenti a sé, con un percorso logico che attraversa il contenitore (TEMP/setup.zip/programma.exe), così che gli altri parser in flusso (documenti, media, cifrati) trovino e analizzino anche i file DENTRO gli archivi, replicando il comportamento dello strumento di riferimento. Spiega quali formati si espandono e quali no (docx/xlsx/pptx, jar/apk, odf/epub restano ai parser di tipo; 7z/RAR/CAB/bzip2/xz si riconoscono ma non si espandono), le protezioni anti zip-bomb (profondità, numero di membri, byte totali, rapporto di compressione) e la neutralizzazione dei nomi con "..", come i membri entrano nella tabella sorgente e come un parser a valle li rilegge in flusso senza mai scriverli su disco. Usala quando devi rispondere a una domanda d'indagine su file dentro archivi di un caso già elaborato, capire un hit "Archivi" o un membro di archivio, lanciare l'apertura degli archivi su un caso, o estenderne i formati. Per elaborare un disco intero usa /forense:elabora-disco-windows.
compatibility: Richiede uv e The Sleuth Kit (icat). Nessuna dipendenza Python (solo libreria standard: zipfile, tarfile, gzip). macOS o Linux. Legge sempre dall'immagine in flusso: non scrive mai su disco né l'archivio né i suoi membri. Non gira sulle copie shadow.
---

# Apertura degli archivi e registrazione dei membri

Un parser, `archivi`, apre gli archivi trovati nel volume (ZIP, TAR, GZIP, anche annidati) **in memoria** e
registra ogni file contenuto nella tabella `sorgente` del caso come una sorgente a sé (`tipo='membro_archivio'`),
con un **percorso logico** che attraversa il contenitore. È la replica del comportamento di **Lo strumento di riferimento**, che
apre gli archivi (opzione "Search archives", annidamento fino a 100 livelli) e tratta i file contenuti come
sorgenti, con percorsi come `...\TEMP\setup.zip\programma.exe`. Qui il separatore è `/` come nel resto di
`sorgente`: `TEMP/setup.zip/programma.exe`.

Lo scopo è che gli **altri parser in flusso** (documenti, media, cifrati) trovino e analizzino anche i file
**dentro** gli archivi: un `.png` in un `.zip` diventa un hit "Pictures", lo strumento di anti-forensics in un
`.zip` un hit "Encryption / Anti-forensics Tools", esattamente come nello strumento di riferimento. Per questo `archivi` va eseguito **prima** di
quei parser (nei loro registri `dopo = ["archivi"]`).

## Regola di sicurezza (non negoziabile)

- **Né l'archivio né i suoi membri vengono mai scritti su disco**, nemmeno temporanei. Archivi, eseguibili,
  documenti, media, pagine web sono potenzialmente ostili (un antivirus li bloccherebbe e falserebbe il lavoro).
  Il contenitore è letto dall'immagine con `icat` in un `BytesIO`, aperto con la libreria standard
  (`zipfile`/`tarfile`/`gzip`), i membri sono iterati in memoria e gli hash (MD5, SHA-1, SHA-256) calcolati al
  volo. Nel database finiscono **solo metadati**: percorso logico, dimensione, hash, tipo dalla firma, entropia.
  È la stessa regola degli altri parser in flusso (CONTRATTO-PARSER.md § 3 e § 11).
- Immagine sempre in sola lettura (The Sleuth Kit). Nessuna rete, nessuna installazione.

## Che cosa si espande e che cosa no

| Caso | Comportamento |
|---|---|
| **ZIP, TAR, GZIP** (`.zip`, `.tar`, `.gz`, `.tgz`; `.tar.gz` è un TAR dentro un GZIP) | si aprono e si registrano i membri |
| **Archivio dentro archivio** | si apre ricorsivamente, in memoria, fino al limite di profondità |
| **docx/xlsx/pptx, jar/apk/aar, odf/ods/odp, epub, appx/msix, whl…** (sono ZIP) | **non** si espandono: sono documenti o pacchetti, lasciati ai parser di tipo (come lo strumento di riferimento). Il riconoscimento guarda il contenuto (`[Content_Types].xml`, `mimetype`, `META-INF/MANIFEST.MF`), non solo l'estensione |
| **7z, RAR, CAB, bzip2, xz** | si **riconoscono** (hit "Archivi" con Espanso=0) ma non si espandono: nessuna libreria in puro Python affidabile. Limite dichiarato |
| Archivio oltre `--archivio-max` MiB (predefinito 1024) | non aperto: solo hash della firma e avviso (la directory centrale di uno ZIP sta in fondo e serve tutto il file in memoria) |

## Protezioni contro gli archivi ostili («zip-bomb»)

Tutte in `lib/archivio.py` (classe `Limiti`), con un avviso — non un errore fatale — quando scattano:

| Protezione | Predefinito | Opzione |
|---|---|---|
| Profondità di annidamento | 8 | `--profondita-max` |
| Numero di membri per archivio (annidati compresi) | 20000 | `--membri-max` |
| Byte decompressi totali per archivio | 2048 MiB | `--byte-totali-max` |
| Rapporto decompresso/compresso di un membro (sopra 1 MiB) | 500 | `--rapporto-max` |
| Byte tenuti in memoria per un singolo membro | 256 MiB | `--membro-max` |
| **Path traversal**: i nomi con `..` o percorso assoluto (`C:\`, `/`) sono neutralizzati | sempre | — |

Non si scrive mai su disco, quindi un `..` non può uscire da nessuna parte; la neutralizzazione serve a tenere
pulito il percorso logico e a impedire che un nome ostile si mascheri da file di sistema.

## Come i membri entrano in `sorgente` e come un parser a valle li legge

- Ogni membro è una riga di `sorgente`: `tipo='membro_archivio'`, `padre_id` = il contenitore (l'archivio o un
  membro-archivio annidato), `percorso` = il percorso logico (`TEMP/setup.zip/programma.exe`), `nome`,
  `estensione`, `dimensione` (byte decompressi), `md5`/`sha1`/`sha256`, `tipo_rilevato`, `entropia`. Due attributi
  in `sorgente_attributo` dicono come rileggere il membro: `membro_nome` (il nome esatto della voce nel
  contenitore immediato) e `formato` (zip/tar/gzip del contenitore immediato).
- I parser a valle in flusso (`documenti`, `media`, `cifrati`) ricevono i membri come gli altri file: `lib/flusso.py`
  (`righe_membri`) li seleziona per la partizione giusta e `apri_lettore` restituisce un `LettoreMemoria` invece
  del solito `Lettore(icat)`. Il `LettoreMemoria` rilegge il membro **in memoria** risalendo la catena dei
  contenitori (`byte_membro` → `archivio.estrai_uno`), senza mai toccare il disco. Per il parser a valle non
  cambia nulla: stessa interfaccia, stessi hash, stesso `scrivi`.
- Un hit prodotto su un membro ha quindi la sorgente con il percorso logico dell'archivio: nelle viste e nella
  timeline si vede subito che il file sta dentro un contenitore.

## L'hit "Archivi"

Un hit per archivio aperto (gruppo nostro "Nostri"): Filename, Percorso, Formato, Numero di membri, Archivi
annidati, Profondità massima, Byte decompressi, Size (Bytes), date del file system del contenitore, MD5/SHA1/
SHA-256, Espanso (1/0), Non espanso perché, Avvisi. I **membri** non sono hit di questo parser: diventano hit
dei parser a valle. Lo strumento di riferimento non ha un artefatto "archivio aperto" (ha solo "Carved Archives (content not searched)"
per il carving, coperto da `recupero-da-flusso`): "Archivi" è un tipo nostro, in italiano, nel gruppo "Nostri".

## Lanciare e interrogare

Di norma lo lancia l'orchestratore (`/forense:elabora-disco-windows`) prima di documenti/media/cifrati. A mano:

```
uv run skills/archivi/scripts/archivi.py --caso CASO [--partizione P3] [--tutto-il-volume] [--minuti 9 --riprendi]
uv run skills/archivi/scripts/archivi.py --caso CASO --conta        # quanti archivi candidati, senza leggere
```

Per vedere i membri registrati e gli archivi aperti si usano le normali interrogazioni del caso
(`cerca.py`, `timeline.py`, le viste `v_*`). I file dentro gli archivi si riconoscono dal percorso che contiene
`.zip/`, `.tar/`, `.gz/`.

Dettagli di formato, limiti e differenze note rispetto allo strumento di riferimento: `references/archivi.md`.
