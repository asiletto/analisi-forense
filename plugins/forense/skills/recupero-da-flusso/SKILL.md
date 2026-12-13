---
name: recupero-da-flusso
description: Dice come il plugin recupera per firma (carving) i file da spazio non allocato, pagefile/swapfile/hiberfil e slack di un disco Windows, e dallo spazio libero del contenitore di un disco macOS (APFS: bitmap e coda di liberazione dello spaceman), replicando i risultati hit_type=1 dello strumento di riferimento. Spiega quali formati riconosce (immagini JPEG/PNG/GIF/BMP/WEBP, video MP4/AVI, audio WAV, archivi ZIP/7z, documenti PDF/RTF, Photoshop PSD), da quali sorgenti grezze legge, come si interroga il risultato e perché i byte recuperati non vengono mai scritti su disco. Usala quando devi rispondere a una domanda d'indagine su file cancellati o residui di memoria di un caso già elaborato, capire un hit di carving o un campo, lanciare il recupero su un caso, o estendere le firme riconosciute. Per elaborare un disco intero usa /forense:elabora-disco-windows.
compatibility: Richiede uv e The Sleuth Kit (blkls, icat; per APFS pstat e img_cat al posto di blkls; per l'attribuzione dei riscontri anche fsstat, blkcalc, blkstat, ifind, ffind e fiwalk, facoltativi). Nessuna dipendenza Python (solo libreria standard). macOS o Linux. Legge sempre dall'immagine in flusso: non copia su disco alcun byte recuperato.
---

# Recupero per firma (carving) da flussi grezzi

Un parser, `recupero-da-flusso`, cerca gli header (e dove possibile i footer) dei formati di file dentro i
**flussi di byte grezzi** di un disco Windows e, per ogni file trovato, scrive un *hit* nel database
`CASO/caso.db` con tipo, offset, lunghezza, hash e — per le immagini — le dimensioni. È la replica del
**carving dello strumento di riferimento** (gli hit con `hit_type = 1`) limitata alle sorgenti di byte grezzi. I nomi dei
tipi e dei gruppi sono quelli dello strumento di riferimento (`tipi-riferimento.tsv`).

## Regola di sicurezza (non negoziabile)

- **I byte recuperati non vengono mai scritti su disco**, nemmeno temporanei. Eseguibili, archivi, documenti,
  media e pagine web sono potenzialmente ostili (un antivirus li bloccherebbe) e il carving ne trova a migliaia.
  Il parser legge i flussi **in memoria**, calcola MD5/SHA-1/SHA-256 mentre i byte passano e salva solo
  metadati (tipo, offset, lunghezza, hash, dimensioni). Se serve il contenuto, lo si rilegge dall'evidenza
  all'offset indicato. È la stessa regola degli altri parser in flusso (CONTRATTO-PARSER.md § 3 e § 11).
- Immagine sempre in sola lettura (The Sleuth Kit). Nessuna rete, nessuna installazione.

## Sorgenti di carving

| Sorgente | Come si legge | Nota |
|---|---|---|
| Spazio **non allocato** del volume | `blkls` (cluster liberi concatenati) | un file cancellato i cui cluster sono ancora liberi e contigui si ricompone; se è frammentato, no |
| **pagefile.sys**, **swapfile.sys** | `icat` sul file di memoria | residui di pagine di memoria |
| **hiberfil.sys** | `icat` | immagine della memoria in ibernazione (spesso compressa: si recupera solo ciò che non lo è) |
| **slack** dei file | `blkls -s` | la coda non usata dell'ultimo cluster di ogni file |
| Spazio libero di un contenitore **APFS** | `img_cat` sugli intervalli liberi (`pstat` + coda di liberazione, `lib/apfs_spazio.py`) | `blkls` non legge i pool; vedi la sezione APFS; nessuno slack |

L'offset salvato è **dentro la sorgente** (es. offset nel pagefile, o nel flusso del non allocato): come nello strumento di riferimento (`File Offset N`). Per il non allocato NON è l'offset fisico sul disco (i cluster allocati sono saltati).

## Dischi macOS (APFS)

Su un volume APFS `blkls` non funziona (né `blkcalc`, `ifind`, `fiwalk`): il flusso del **non allocato** è lo spazio libero del
**contenitore** (condiviso da tutti i volumi), ricavato così, sempre in sola lettura e in flusso:

1. gli intervalli di blocchi liberi nel bitmap dello spaceman: sezione "Unallocated Container Blocks" di `pstat`;
2. i blocchi nella **coda di liberazione** dello spaceman (`sm_fq[SFQ_MAIN]`, letta dai blocchi del contenitore: superblocco più recente
   dall'area dei checkpoint, mappa dei checkpoint, spaceman, B-albero `(xid, blocco) -> n. blocchi`). Un file appena cancellato ha i blocchi
   qui, ancora marcati allocati nel bitmap: senza la coda il carving non lo troverebbe;
3. i due elenchi si uniscono (il bitmap vince dove si sovrappongono) e `img_cat` legge un intervallo dopo l'altro.

L'attribuzione non usa strumenti: l'offset nel flusso si riporta al blocco del contenitore. Campi: `Blocco Volume` (blocco del
**contenitore**), `Stato Blocco` (`non allocato` | `in coda di liberazione`), `Attribuzione` (`spazio libero` | `liberato di recente
(coda di liberazione APFS)`), `Xid Liberazione` (la transazione che ha liberato il blocco, solo per la coda), `Metodo Attribuzione`
(`bitmap dello spaceman` | `coda di liberazione dello spaceman`). Nessun inode né nome: APFS non conserva il proprietario nel blocco libero;
per ritrovare il file d'origine si confronta l'hash con le istantanee e il vivo (`v_duplicati`), vedi `/forense:elabora-disco-macos`.
Lo **slack non è disponibile** (avviso). Se la coda non si legge (checkpoint danneggiato, area dei descrittori non contigua) c'è un avviso e
si carva il solo bitmap. Non si carva l'intero contenitore escludendo i file noti: `fiwalk` non legge APFS. Gli altri limiti (frammentazione,
blocchi riusati) sono quelli di ogni carving.

## Formati riconosciuti

| Tipo lo strumento di riferimento (gruppo) | Formati | Come se ne trova la fine |
|---|---|---|
| **Pictures** (Media) | JPEG, PNG, GIF, BMP, WEBP | footer (EOI, IEND, trailer) o dimensione nell'header; larghezza/altezza dall'header |
| **Videos** (Media) | MP4/MOV, AVI | somma dei box ISO-BMFF; dimensione RIFF |
| **Carved Audio** (Media) | WAV | dimensione RIFF |
| **Photoshop Files** (Media) | PSD (8BPS) | sezioni dell'header (solo dati non compressi) |
| **Carved Archives (content not searched)** (Custom Artifacts) | ZIP, 7z | End Of Central Directory (ZIP); NextHeader (7z) |
| **PDF Documents** (Documents) | PDF | ultimo `%%EOF` prima del PDF successivo |
| **RTF Documents** (Documents) | RTF | parentesi graffe bilanciate |

Solo i formati con una fine **affidabile** sono carvati. Non sono carvati (fine non determinabile senza
euristiche arbitrarie, dichiarato come limite): TIFF, RAR, gzip/bzip2/xz, MP3/OGG/AMR. Il carving dello strumento di riferimento
che avviene **dentro file allocati** (immagini incorporate in risorse, pacchetti, `.pak`) non è coperto da
questo parser (lavora solo sui flussi grezzi): è una differenza spiegata, non un errore.

## Campi di un hit di carving

`File Name`/`Filename` (sintetico: `<sorgente>_<offset>.<est>`), `File Extension`, `Size (Bytes)`/`File Size (Bytes)`,
`MD5 Hash`, `SHA1 Hash`, `SHA-256 Hash` (campo nostro), e per le immagini `Original Width`/`Original Height`.
Il carving non ricava date del file system: i campi data restano vuoti (come nello strumento di riferimento per questi hit). Il
`meccanismo` dell'hit è `carving` (gli altri parser usano `parsing`), così il confronto con lo strumento di riferimento separa i due.

## A chi appartiene un riscontro (attribuzione)

Un riscontro nel flusso del non allocato o dello slack ha solo un offset *dentro il flusso* (`blkls` salta i blocchi
allocati). Per ogni riscontro di queste due sorgenti il parser aggiunge i campi nostri (fuori dall'impronta, il resto
dell'hit non cambia; `lib/attribuzione.py`):

| Campo | Contenuto |
|---|---|
| `Blocco Volume` | il blocco (cluster) del volume dove comincia il file: `blkcalc -u` (non allocato) o `-s` (slack) sull'indice `offset / dimensione del blocco` (da `fsstat`) |
| `Stato Blocco` | `allocato` / `non allocato` (`blkstat`, o dedotto dal flusso con il metodo `mappa`) |
| `Inode Proprietario`, `File Proprietario` | l'inode che possiede il blocco (`ifind -d`) e il suo percorso (`ffind -a`, che dà tutti i nomi: vince un nome allocato) |
| `Attribuzione` | `slack di file` (**dentro lo slack di quale file**), `slack senza proprietario noto`, `residuo di file cancellato` (blocco libero ma già di un file, p.es. un NTFS con la voce MFT ancora presente), `spazio libero` (di nessuno), `blocco allocato a file` |
| `Metodo Attribuzione` | `strumenti` o `mappa` |

Due metodi (`--attribuzione auto|strumenti|mappa|no`, predefinito `auto`): **strumenti** = un `blkstat`, un `ifind -d` e un
`ffind` per blocco distinto, bene per pochi riscontri; **mappa** = *un solo* `fiwalk -x` sul volume, che dà inode, nome e
porzioni di ogni file e si confronta con tutti i blocchi cercati (memoria costante), bene per migliaia di riscontri perché su
un NTFS grande ogni `ifind -d` percorre la MFT. `auto` usa gli strumenti fino a 30 blocchi distinti, poi la mappa. I riscontri
nello stesso blocco condividono una sola interrogazione. `--max-attribuzioni N` (predefinito 20000) limita i blocchi
distinti attribuiti per sorgente e per lancio: oltre, gli hit restano senza i campi e c'è un avviso. Il pagefile/swapfile/hiberfil
non si attribuisce (sono già file). Se uno strumento manca o fallisce il carving prosegue e c'è un avviso (uno per lancio).
Il riepilogo JSON ha `attribuzione: {richieste, attribuiti, con_proprietario, saltati}`.

Limiti. Priorità allo slack e alle aree allocate: nel **non allocato puro** quasi sempre non c'è proprietario (`spazio libero`).
Con la mappa lo stato è dedotto dal flusso (non letto da `blkstat`) e su ext un inode con più nomi può dare un nome vecchio
(`ffind -a` nel metodo strumenti sceglie quello allocato). Un file frammentato ha una sola attribuzione, quella del blocco
dove comincia. Ogni lancio con `--riprendi` attribuisce i riscontri che trova (la mappa si rifà a ogni passata che ne ha
bisogno).

## Interrogazione

`S` = `${CLAUDE_PLUGIN_ROOT}/skills/elabora-disco-windows/scripts`.

| Domanda | Interrogazione |
|---|---|
| Quali file recuperati per carving? | `uv run S/cerca.py --caso CASO sql "SELECT artefatto, count(*) FROM v_hit WHERE meccanismo='carving' GROUP BY artefatto"` |
| Le immagini recuperate (hash, dimensioni, offset) | `uv run S/cerca.py --caso CASO sql "SELECT campi, sorgente FROM v_hit WHERE artefatto='Pictures' AND meccanismo='carving' LIMIT 100"` |
| Riscontri nello slack, con il file che lo contiene | `uv run S/cerca.py --caso CASO sql "SELECT json_extract(campi,'$.\"File Proprietario\"') AS file, json_extract(campi,'$.\"Blocco Volume\"') AS blocco, artefatto FROM v_hit WHERE meccanismo='carving' AND json_extract(campi,'$.Attribuzione') = 'slack di file'"` |
| Riscontri in spazio davvero libero / di un file cancellato | stessa query con `Attribuzione` = `spazio libero` / `residuo di file cancellato` |
| Un file recuperato coincide con uno vivo? | confronta l'`impronta` (SHA-1 dei campi contenuto) nella vista `v_duplicati` |

## Lanciare il parser

```
uv run ${CLAUDE_SKILL_DIR}/scripts/recupero_flusso.py --caso CASO [--partizione P3] [--minuti 9 --riprendi] [--conta]
       [--senza-non-allocato] [--senza-pagefile] [--senza-hiberfil] [--senza-slack]
       [--attribuzione auto|strumenti|mappa|no] [--max-attribuzioni N]
```

Lavora a passate: lanciarlo con `--minuti` e `--riprendi` finché il riepilogo dice `completo = true`
(la ripresa riparte dal punto raggiunto in ogni sorgente). Di norma lo lancia `/forense:elabora-disco-windows`,
con l'ambito scelto da `--ambito-flusso`. Non gira sulle copie shadow.

## Trappole e limiti

- **Frammentazione.** Il carving ricompone un file solo se i suoi byte sono **contigui** nel flusso. Un file
  cancellato con cluster sparsi o riusati si recupera parziale o non si recupera: è un limite del metodo.
- **Confini diversi dallo strumento di riferimento.** Strumenti di carving diversi scelgono la fine del file in modo leggermente
  diverso (EXIF, padding, validazione): lo stesso file può dare un hash diverso. Si confronta per conteggio e,
  dove gli hash coincidono, per hash. Vedi `references/carving.md` e l'esito del collaudo.
- **hiberfil.sys** è in gran parte compresso (Xpress): da lì si recupera poco (solo header non compressi).
- **Dentro i file allocati** lo strumento di riferimento carva molto (miniature, risorse): questo parser non lo fa (solo flussi grezzi).

## Estendere le firme

Ogni formato è una `Firma` in `scripts/recupero_flusso.py` con una `valida` rapida (scarta i falsi positivi
sui soli primi byte) e una `analizza` che calcola la lunghezza. Aggiungere un formato = aggiungere la `Firma`,
una `valida`, una `analizza` e un caso nella prova `prove/prova_recupero_flusso.py` (file sintetico in codice,
nessun dato reale). Regole e API: `lib/CONTRATTO-PARSER.md`. Nomi dei tipi da `tipi-riferimento.tsv`.
