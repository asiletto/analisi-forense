# Carving per firma: firme, sorgenti, confini, limiti

Scheda tecnica del parser `recupero-da-flusso`. Spiega che cosa riconosce, da dove, come decide i confini di
un file e che cosa NON fa. Replica gli hit `hit_type = 1` (carving) dello strumento di riferimento per le sorgenti di byte grezzi.

## La regola che viene prima di tutto: i byte non si materializzano

Il carving trova a migliaia file potenzialmente ostili (eseguibili incompleti, archivi, documenti, media).
Scriverli sul disco di lavoro è vietato (un antivirus li bloccherebbe e falserebbe il lavoro, e un file ostile
sul disco è comunque un rischio: `lib/CONTRATTO-PARSER.md` § 3 e § 11). Perciò il parser:

1. legge i flussi grezzi **in memoria**, a finestra scorrevole (classe `_Finestra`);
2. individua header e footer e calcola **MD5, SHA-1, SHA-256** sui byte del file mentre sono in memoria;
3. salva nel database **solo** tipo, offset, lunghezza, hash e (immagini) dimensioni;
4. **non scrive mai** il contenuto, nemmeno in una cartella temporanea.

Se serve il contenuto di un file recuperato, lo si rilegge dall'evidenza all'offset indicato, con gli
strumenti forensi, fuori dalla cartella di lavoro protetta dall'antivirus.

## Sorgenti

| Sorgente | Comando | `sorgente` nel DB | Offset salvato |
|---|---|---|---|
| Spazio non allocato | `blkls -o SETTORE IMG` | riga `non_allocato`, percorso `spazio non allocato` | offset nel flusso dei cluster liberi concatenati |
| pagefile.sys / swapfile.sys | `icat` | la riga `file` del pagefile | offset dentro il pagefile (come lo strumento di riferimento) |
| hiberfil.sys | `icat` | la riga `file` di hiberfil | offset dentro hiberfil |
| Slack | `blkls -s -o SETTORE IMG` | riga `non_allocato`, percorso `slack dei file` | offset nel flusso di slack |

L'offset nel flusso del **non allocato** e dello **slack** non è l'offset fisico sul disco: `blkls` salta i
cluster allocati e concatena i liberi. Per risalire al settore fisico serve `blkcalc`: lo fa da solo il parser
(`lib/attribuzione.py`, campi `Blocco Volume`, `Stato Blocco`, `Inode Proprietario`, `File Proprietario`, `Attribuzione`, `Xid Liberazione` (solo APFS); vedi SKILL.md). L'offset nel **pagefile**
e in **hiberfil** è invece l'offset dentro quel file, identico a quello che lo strumento di riferimento scrive come `File Offset N`.

La capacità di leggere questi flussi è in `lib/immagine.py`: `flusso_non_allocato(settore)`,
`flusso_slack(settore)` (entrambi via `blkls`), e `flusso(settore, voce_mft)` (via `icat`, già esistente).

**APFS.** `blkls` non legge i pool: il flusso del non allocato di un volume APFS è lo **spazio libero del contenitore**
(condiviso da tutti i volumi), letto con `img_cat` dagli intervalli di blocchi liberi del bitmap dello spaceman (`pstat`) più
quelli della **coda di liberazione** dello spaceman, letta direttamente dai blocchi (`lib/apfs_spazio.py`): un file appena
cancellato sta quasi sempre lì, ancora marcato allocato nel bitmap. L'offset nel flusso si riporta al blocco del contenitore
(nessuno strumento da lanciare); lo slack non è disponibile.

## Firme e confini

Per ogni formato una funzione `valida(d, p)` (convalida rapida sui soli primi byte, per scartare i falsi
positivi senza scorrere megabyte) e una `analizza(d, p, limite)` (calcola la lunghezza del file):

| Formato | Header | Fine del file | Dimensioni |
|---|---|---|---|
| JPEG | `FF D8 FF` | footer `FF D9` (EOI) dopo lo Start Of Scan | da SOF0-3 |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | fine del chunk `IEND` | da IHDR |
| GIF | `GIF87a` / `GIF89a` | trailer `3B` dopo i blocchi | dal Logical Screen Descriptor |
| BMP | `BM` + struttura | dimensione dichiarata nell'header (offset 2) | dal DIB header |
| WEBP | `RIFF`…`WEBP` | dimensione RIFF (offset 4) + 8 | da VP8X se presente |
| MP4/MOV | `....ftyp` | somma dei box ISO-BMFF di primo livello | — |
| AVI | `RIFF`…`AVI ` | dimensione RIFF + 8 | — |
| WAV | `RIFF`…`WAVE` | dimensione RIFF + 8 | — |
| ZIP | `PK 03 04` | End Of Central Directory (`PK 05 06`) + commento | — |
| 7z | `37 7A BC AF 27 1C` | 32 + NextHeaderOffset + NextHeaderSize | — |
| PDF | `%PDF-` | ultimo `%%EOF` prima del `%PDF-` successivo | — |
| RTF | `{\rtf` | parentesi graffe bilanciate (gestendo l'escape `\`) | — |
| PSD | `8BPS` (versione 1) | header + sezioni + dati raw (solo compressione 0) | da header |

### Perché solo questi

Sono i formati con una **fine affidabile**. Dove la fine dipende da euristiche arbitrarie si produrrebbero file
con lunghezza inventata (hash privi di significato), quindi NON sono carvati e lo si dichiara:

- **TIFF**: nessun footer; la fine richiede di seguire tutte le IFD e i byte-count delle strisce (fragile).
- **RAR**: blocco di fine archivio opzionale; dimensione non nell'header.
- **gzip / bzip2 / xz**: nessun marcatore di fine affidabile a monte dei dati.
- **MP3 / OGG / AMR**: flusso di frame senza footer; la fine è ambigua.
- **PSD compresso (RLE/zip)**: la lunghezza dell'immagine non è nell'header; si carva solo il PSD non compresso.

### Falsi positivi e prestazioni

Un header corto (`BM` = 2 byte, JPEG = 3 byte) capita spesso per caso su decine di GB di spazio non allocato.
La `valida` lo scarta guardando solo l'header (per BMP: dimensione plausibile, header DIB noto, offset dati
coerente), così non si legge né si scorre megabyte per un falso positivo. La ricerca degli header avviene in
una finestra limitata e ogni `find` si ferma al migliore trovato: lo scorrimento resta lineare (~decine di
MiB/s su E01) anche quando il buffer è grande.

## Confronto con lo strumento di riferimento (hit_type = 1)

Lo strumento di riferimento fa carving sia dai flussi grezzi (non allocato, pagefile, slack) sia **dentro i file allocati** (immagini
incorporate in risorse di sistema, pacchetti `.msix`, `.pak`, flussi `.DATA`): su questo caso la grande
maggioranza dei "Pictures" carvati dallo strumento di riferimento viene da dentro file allocati. Questo parser copre **solo i flussi
grezzi**: il carving dentro i file allocati è un meccanismo diverso (ispezione del contenuto dei file), non
previsto qui. Perciò:

- il confronto dei conteggi ha senso solo sul sottoinsieme **non allocato / pagefile / slack** dello strumento di riferimento;
- anche lì i numeri non coincidono esattamente: strumenti diversi scelgono confini diversi (EXIF, padding,
  validazione, de-duplicazione), e un file frammentato si recupera in un caso e non nell'altro;
- dove i byte carvati coincidono, l'**MD5 coincide**: è la verifica più solida (vedi `esiti/carving.md` nello
  sviluppo, con la tabella completa contro il `Case.mfdb` reale).

La differenza non dice chi ha ragione: ogni hit va riverificato sull'evidenza all'offset indicato.

## Ripresa e limite di tempo

Il parser lavora a passate: `--minuti N` lo ferma in modo pulito dopo N minuti salvando, per ogni sorgente, il
punto raggiunto (file `CASO/log/recupero-da-flusso-<ambito>.progress`) e l'elenco delle sorgenti finite
(`.fatti`); `--riprendi` riparte da lì senza cancellare gli hit già scritti né produrne doppioni. Il primo
lancio senza `--riprendi` sostituisce gli hit dell'ambito. L'orchestratore lo rilancia da solo finché
`completo = true`.
