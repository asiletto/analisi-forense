# Archivi: formati, annidamento, protezioni, membri a valle

Riferimento tecnico del parser `archivi` e del modulo `lib/archivio.py`. Per l'uso quotidiano vedi `SKILL.md`.

## Perché un parser a sé, in flusso

Lo strumento di riferimento, in fase di Process, con "Search archives" attivo apre gli archivi del volume (ZIP, TAR, GZIP, backup
mobili…), anche annidati (fino a 100 livelli, configurabile), e tratta i file contenuti come sorgenti: gli
artefatti (documenti, media, strumenti…) vengono trovati anche dentro gli archivi, con un percorso logico che
attraversa il contenitore. In lo strumento di riferimento le sorgenti con un contenitore d'archivio hanno percorsi della forma
`DISCO.E01 - Partition 3 (…) Windows\TEMP\setup.zip\programma.exe` o
`…\pacchetto.zip\assets\immagine.webp` (separatore `\`).

Replichiamo questo comportamento con un parser **in flusso** (`flusso = true`): non riceve file da `estratti/`,
sceglie gli archivi nella tabella `sorgente` e li legge dall'immagine con `icat` in memoria. Un archivio e il
suo contenuto non si possono copiare su disco (regola di sicurezza, CONTRATTO-PARSER.md § 3): sono proprio il
tipo di file che un antivirus bloccherebbe. Tutto resta in memoria; nel database vanno solo i metadati.

## Formati

| Formato | Libreria (standard) | Note |
|---|---|---|
| ZIP | `zipfile` | deflate/store; nomi con sottocartelle interne conservati nel percorso logico |
| TAR | `tarfile` (`r:`) | solo i membri `isfile()`; link e dispositivi ignorati |
| GZIP | `gzip` | un solo membro (il flusso decompresso); il nome interno viene dall'intestazione FNAME o dal nome del contenitore meno `.gz`. Se il contenuto è un TAR, la ricorsione lo apre (`.tar.gz`, `.tgz`) |

Riconosciuti dalla firma ma **non** espansi: 7z (`37 7A BC AF 27 1C`), RAR (`Rar!`), CAB (`MSCF`), bzip2 (`BZh`),
xz (`FD 37 7A 58 5A 00`). Non esistono librerie in puro Python affidabili e verificate per questi formati in sola
lettura; aprirli richiederebbe ruote compilate la cui disponibilità precompilata non è garantita su tutte le
piattaforme (vincolo di CONTRATTO-PARSER.md § 6). Si registra comunque l'hit "Archivi" con `Espanso = 0`, così il
contenitore è visibile e documentato.

## docx/xlsx/pptx, jar/apk, odf/epub: perché non si espandono

Sono tutti ZIP, ma sono **documenti** o **pacchetti**, non archivi da sfogliare: Lo strumento di riferimento li tratta come documenti
(un `.docx` è "Microsoft Word Documents", non un contenitore di `word/document.xml`). Il parser `documenti` del
plugin li analizza già aprendo lo ZIP in memoria. Se `archivi` li espandesse, i loro componenti interni
(`word/document.xml`, `[Content_Types].xml`, risorse) comparirebbero come sorgenti inutili e si avrebbero doppioni.
`archivio.pacchetto_non_archivio` li riconosce dal **contenuto**, non dall'estensione:

- `[Content_Types].xml` presente → OOXML/OPC (Office)
- `mimetype` + `META-INF/` → ODF/EPUB
- `META-INF/MANIFEST.MF` o `AndroidManifest.xml` o `classes.dex` → JAR/APK
- estensione in un elenco chiuso (`appx`, `msix`, `whl`, `nupkg`, `vsix`, `egg`, `crx`, `xpi`…) → pacchetto

Un `.zip` rinominato `.docx` resta uno ZIP (nessun `[Content_Types].xml`) e viene espanso: il controllo è sul
contenuto.

## Annidamento

Un membro che è a sua volta un archivio espandibile (e non un pacchetto) viene aperto ricorsivamente, sempre in
memoria, fino a `profondita_max` (predefinito 8). Il percorso logico accumula i contenitori:
`root.zip/posta.zip/lettera.txt`. I membri annidati sono righe di `sorgente` con `padre_id` = il membro-archivio
che li contiene (non il file del file system). Lo strumento di riferimento qui arriva a 100 livelli: il nostro limite è prudenziale
contro gli archivi ostili e si può alzare con `--profondita-max`.

## Protezioni anti «zip-bomb» (classe `Limiti`)

- **profondita_max** (8): livelli di annidamento.
- **membri_max** (20000): membri totali per archivio, annidati compresi.
- **byte_totali_max** (2 GiB): somma dei byte decompressi di tutti i membri; superata, l'archivio è troncato.
- **rapporto_max** (500): per ogni membro, se la dimensione dichiarata è ≥ 1 MiB e il rapporto
  decompresso/compresso supera la soglia, il membro è **saltato** (non estratto) con un avviso. Blocca i membri
  minuscoli che si gonfiano (bomba classica).
- **membro_max** (256 MiB): byte tenuti in memoria per un singolo membro; oltre, il membro è troncato (hash e tipo
  calcolati sui primi `membro_max` byte, `completo = false`).
- **Path traversal**: `archivio.neutralizza` toglie `..`, `.`, la radice e la lettera di unità dai nomi delle voci.
  Non scrivendo mai su disco, un `..` non può uscire da nessuna cartella; la neutralizzazione tiene pulito il
  percorso logico e impedisce che un nome come `..\..\Windows\System32\x` si mascheri. Ogni neutralizzazione è un
  avviso.

Tutte queste condizioni producono un **avviso** (`es.avviso`, visibile in `v_errori`), non un errore fatale: un
archivio ostile non ferma il parser né fa perdere gli altri archivi.

## Come i membri diventano hit dei parser a valle

1. `archivi` registra i membri in `sorgente` (`registra_membro` in `lib/casodb.py`): find-or-create per
   `(padre_id, percorso)`, quindi rilanciare non crea doppioni e non richiede cancellazioni (nessun vincolo di
   chiave esterna violato). Due attributi: `membro_nome` (voce esatta nel contenitore immediato) e `formato`.
2. I parser in flusso a valni (documenti, media, cifrati) girano **dopo** (`dopo = ["archivi"]`). `lib/flusso.py`:
   - `righe_membri(caso, part, …)` aggiunge i membri della partizione ai candidati (risale alla partizione con
     `partizione_di`, rispetta il perimetro). La **catena dei contenitori** è risolta qui, nel thread principale
     (`_catena_membro`), e messa nella riga (`_catena`, `_radice_voce_mft`), così i thread di lavoro non toccano
     il database SQLite (che non è condivisibile tra thread).
   - `apri_lettore(…)` restituisce un `LettoreMemoria` per i membri: legge il file radice dall'immagine con
     `icat` (una volta), poi applica la catena con `archivio.estrai_uno` fino al membro. Stessa interfaccia di
     `Lettore` (`leggi`, `salta`, `termina`→`Impronte`), così `lavora`/`scrivi` dei parser non cambiano.
   - gli hash del membro li ha già salvati `archivi` in `sorgente`: a valle non si risalvano (potrebbero essere
     troncati), e l'avviso "byte letti ≠ attesi" non si emette per i membri.
3. Risultato: un `.png` dentro `foto.zip` è un hit "Pictures" la cui sorgente ha percorso `…/foto.zip/img.png`;
   uno strumento di anti-forensics dentro `setup.zip` è un hit "Encryption / Anti-forensics Tools" (parser `cifrati`).

## Limiti e differenze note rispetto allo strumento di riferimento

- **Inventario vs hit.** lo strumento di riferimento espone come sorgenti d'archivio solo i membri che hanno prodotto un hit (un
  artefatto riconosciuto). Noi registriamo in `sorgente` **tutti** i membri (inventario completo), e gli hit li
  producono poi i parser a valle: quindi il numero di `membro_archivio` è molto maggiore del numero di
  sorgenti-con-hit dello strumento di riferimento. Il confronto corretto è al livello degli **hit** (media, documenti, strumenti), non
  del numero di membri registrati.
- **7z/RAR/CAB/bzip2/xz** non espansi (vedi sopra).
- **Archivi oltre `--archivio-max`** (1024 MiB) non aperti: la directory centrale di uno ZIP sta in fondo e serve
  l'intero file in memoria; un contenitore enorme si può aprire a mano alzando il limite.
- **Date dei membri**: gli orari interni agli archivi (ZIP `date_time`, senza fuso; TAR `mtime`) non sono
  affidabili (spesso ora locale di chi ha creato l'archivio, o azzerati). Non si scrivono nelle date del file
  system del membro: restano vuote. Le date del contenitore (file del volume) sono nell'hit "Archivi".
- **Nomi duplicati** dentro un archivio: se due voci hanno lo stesso nome, `estrai_uno` rilegge la prima. Caso raro.
- **Non gira sulle copie shadow** (come tutti i parser in flusso).
- **Backup mobili** (`.ab` Android, cartelle di backup iOS) che lo strumento di riferimento apre: non previsti.
