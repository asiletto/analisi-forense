# Documenti, media, file cifrati e strumenti di cifratura: schede dei tipi

Parser: `documenti` (`scripts/documenti.py`), `media` (`scripts/media.py`), `cifrati` (`scripts/cifrati.py`). Modulo condiviso (non è un parser): `lib/flusso.py`.
Tabella estendibile: `dati/strumenti-cifratura.toml`. Prove: `prove/prova_documenti.py`, `prove/prova_media.py`, `prove/prova_cifrati.py` (dati sintetici, volume FAT16 costruito in codice da `prove/sintetici.py`).

## Regole comuni

- **Lettura in flusso, niente su disco.** Il contenuto dei file si legge dall'immagine con `icat` e resta in memoria (un buffer di 1 MiB con salti in avanti; gli archivi ZIP/OOXML si aprono con `zipfile` su byte in memoria). Nessun file dell'evidenza viene scritto, nemmeno temporaneo: un antivirus potrebbe bloccare un documento o un media ostile e falsare il lavoro. Nulla viene eseguito: nessuna macro, nessun JavaScript, nessuna decodifica di oggetti incorporati. L'XML si interpreta rifiutando DOCTYPE ed ENTITY (un file con entità esterne dà un avviso e il campo manca). Limite di dimensione per file (`--dimensione-max`, `--limite-documento`, `--limite-contenitore`).
- **Nel database solo metadati**: hash (MD5, SHA-1 e in più SHA-256, calcolati sul flusso intero anche quando si salta il contenuto), tipo dalla firma, dimensioni, campi dei documenti e un estratto di testo limitato (`--estratto N` byte, predefinito 4096; `--estratto 0` lo disattiva) solo per i documenti. Niente miniature, niente copie, niente "percentuale di pelle".
- **Il tipo lo decide il contenuto, non l'estensione.** `.dat` o `.tmp` con la firma di un docx diventano Word; un `.jpg` che non è un'immagine non produce hit ma un avviso. Le estensioni ambigue sono guardate per firma (`--no-per-firma` le salta).
- **Ambito**. Lanciati a mano, questi parser partono da un ambito ristretto: cartelle utente (Desktop, Documenti, Download, Immagini, Video, Musica, OneDrive e simili) fuori da AppData, radici dei volumi, cartelle di primo livello non di sistema, cartelle pubbliche, Cestino (`$R...`), file cancellati recuperabili. Opzioni per allargarlo o restringerlo: `--appdata`, `--con-cache`, `--tutto-il-volume`, `--senza-cancellati`, `--modello`/`--escludi` (glob), `--dimensione-max`, `--limite-file`, `--processi`, `--minuti`, `--riprendi`, `--conta` (solo conteggio, nessuna lettura).
- **Attenzione: su un disco Windows la grande maggioranza dei media e dei documenti che uno strumento come lo strumento di riferimento cataloga come "parsing" sta fuori dalle cartelle dell'utente** — in `Windows`, `Program Files`, `ProgramData` (icone di sistema, risorse dei programmi, immagini di installazione) e, in misura minore, in `AppData`. L'ambito ristretto predefinito li esclude di proposito (un'indagine di solito parte dai file dell'utente), quindi da solo trova pochissime immagini. Per un confronto a tappeto, o per riprodurre i conteggi dello strumento di riferimento, serve `--tutto-il-volume` (eventualmente con `--con-cache` per le cache dei browser). Perciò **l'orchestratore `elabora-disco-windows` lancia questi parser con `--ambito-flusso volume` (tutto il volume) come impostazione predefinita del giro completo**; si cambia con `--ambito-flusso {utente,appdata,cache,volume,volume-cache}`.
- **Ripresa**: ogni passata registra i file fatti in `CASO/log/<parser>-<partizione>.fatti`; con `--minuti` il parser si ferma e `--riprendi` continua senza doppioni. Un rilancio senza `--riprendi` sostituisce l'esecuzione precedente.
- **Date**: quelle del file system sono UTC, ai secondi (da `fls`). Le date dentro i file seguono la fonte: i FILETIME e le date con offset sono UTC; **le date EXIF, RTF e PDF senza fuso si conservano come testo originale** e non si inventa un fuso. Solo se l'EXIF ha `OffsetTime*` o se ci sono data e ora GPS (UTC) si aggiunge la conversione, e il campo `Timezone` dice da dove viene (per esempio "+02:00, dedotto dal GPS"). Il database segna quei campi come "ora locale" e `es.hit` emette l'avviso "fuso della macchina ignoto" per ciascun campo: è atteso.
- **File illeggibile**: non ferma il parser. Su un file cancellato diventa un avviso, su un file allocato un errore, in entrambi i casi con il percorso.
- Nei campi con un nome dello strumento di riferimento i nomi coincidono; i campi nostri stanno in fondo, con la dicitura "campo nostro" nella descrizione.

## Documenti (lo strumento di riferimento: "Microsoft Word / Excel / PowerPoint Documents", "PDF Documents", "RTF Documents", "Text Documents")

Parser `documenti`. Campi lo strumento di riferimento: `Filename`, `Size (Bytes)`, titolo, autori, ultimo autore, società, date di creazione/modifica/stampa, date del file system, MD5, SHA-1. Campi nostri: SHA-256, `Percorso`, `Tipo rilevato`, `Formato` (OOXML, OLE 97-2003, PDF, RTF, testo), `Applicazione`, `Pagine`, `Parole`, `Modello`, `Minuti di modifica`, `Numero di revisione`, `Cifrato`/`Cifratura`, `Macro presenti`, `Collegamenti esterni`, `Oggetti incorporati`, `Protezione`, `Avvisi`, `Estratto di testo`; per i PDF anche `Versione PDF`, `Numero di pagine`, `Creatore`, `Produttore`, `JavaScript`, `File incorporati`, `Azioni automatiche`; per gli RTF `Generatore` e date testuali; per i testi `Codifica` e `Righe`.

- **OOXML** (docx/xlsx/pptx e varianti con macro, modelli): `docProps/core.xml`, `app.xml`, presenza di `vbaProject.bin`, relazioni con `TargetMode="External"` (modelli remoti, indizio di template injection), protezione di documento/foglio, testo da `document.xml`, `sharedStrings.xml`, `slides/*.xml`. Cifrato = contenitore OLE con `EncryptionInfo`/`EncryptedPackage` (Standard o Agile: i metadati non sono leggibili e il campo manca).
- **OLE 97-2003** (doc/xls/ppt): lettore CFB minimo; `SummaryInformation` e `DocumentSummaryInformation` per titolo, autori, date (FILETIME, UTC), società, pagine, parole. Segnale di cifratura: bit `fEncrypted` del FIB di Word, record `FILEPASS` di Excel, `Current User` di PowerPoint con firma di cifratura. Testo di Word 97 solo se contiguo.
- **PDF**: dizionario `Info` e XMP anche dentro `ObjStm` compressi, data con offset `D:...+01'00'` (senza offset resta testo), `/Encrypt` con algoritmo (RC4-40/128, AES-128, AES-256), JavaScript, `EmbeddedFile`, `OpenAction`/`AA`/`Launch`, conteggio pagine, testo semplice da `Tj`/`TJ`. Un PDF cifrato non si decifra.
- **RTF**: gruppo `\info` (titolo, autore, operatore, società, `\creatim`), `\generator`, conteggio di `\object`, testo pulito dai gruppi di controllo.
- **Testo**: codifica da BOM o per prova (UTF-8, UTF-16, Latin-1; "binario" se contiene byte di controllo: nessun estratto), righe, estratto.

Differenze note rispetto allo strumento di riferimento:
- Lo strumento di riferimento ha il campo `File Content` (contenuto completo) e `Saved Size`: non replicati (il testo completo non va nel database; l'estratto è limitato e disattivabile).
- Lo strumento di riferimento conta come "carving" i documenti ricavati dallo spazio non allocato: non replicato; i nostri cancellati sono solo quelli ancora presenti nella tabella dei file.
- Le date di ultimo accesso del file system possono differire da quelle dello strumento di riferimento (la lettura dell'immagine da parte dello strumento di riferimento e la nostra enumerazione leggono `$STANDARD_INFORMATION` in momenti diversi o con arrotondamenti diversi: noi usiamo i secondi di `fls`, lo strumento di riferimento i millisecondi). Creazione e modifica coincidono ai secondi.
- Lo strumento di riferimento apre i file dentro gli archivi ZIP (`archivio.zip/cartella/file.txt`): il nostro parser lavora sui file della tabella `sorgente`; i membri di archivio ci sono solo se un'altra fase li ha elencati.

## Media (lo strumento di riferimento: "Pictures", "Videos", "Audio")

Parser `media`. Il tipo si decide dalla firma: JPEG, PNG, GIF, BMP, WebP, ICO, TIFF, AVIF/HEIC (dimensioni da `ispe`), MP4/MOV/M4A/M4V (atomo `moov` anche in coda: salti in avanti nel flusso, hash sul file intero), AVI, Matroska/WebM (EBML), ASF/WMV/WMA, MP3 (ID3v2, intestazione Xing/VBRI, altrimenti durata stimata a bitrate costante e dichiarata come tale), WAV (`fmt`, `data`, `LIST INFO`), FLAC, Ogg Vorbis/Opus. Un contenitore video con sole tracce audio è registrato come Audio.

Campi lo strumento di riferimento: nome, estensione, date, dimensioni, `Original Width/Height`, `Media Duration (Seconds)`, `Exif Data` (testo), `Make`, `Model`, `Software`, `Camera Serial Number`, `Lens Model`, `Latitude`, `Longitude`, `Altitude (meters)`, `Exif Extraction Status`, MD5, SHA-1. Campi nostri: SHA-256, `Percorso`, `Tipo rilevato`, `Orientamento`, `Manifest C2PA`, `Content Format`/`Container Format`/`Codec audio` (video), `Titolo`/`Artista`/`Album`/`Formato` (audio), `Data GPS - UTC`, `Timezone`.

- **EXIF**: IFD0, Exif IFD e GPS IFD, anche dentro WebP e TIFF. Latitudine e longitudine con segno (S e W negativi) e riferimenti separati. `DateTimeOriginal` senza fuso resta testo originale; vedi le regole comuni per la conversione.
- **C2PA/JUMBF**: il parser **non** verifica i manifest di provenienza; segnala solo la loro presenza (`Manifest C2PA = 1`), perché la presenza di metadati di provenienza cambia il peso probatorio di un'immagine e va verificata con uno strumento apposito.
- **Che cosa non fa**: nessuna miniatura, nessuna analisi del contenuto, nessun riconoscimento di volti o pelle, nessun carving.

Differenze note rispetto allo strumento di riferimento:
- Durata: Lo strumento di riferimento arrotonda a due decimali, noi a tre; il resto coincide.
- `Exif Data`: stesso contenuto informativo ma altro formato (noi `Chiave: valore` per riga, in italiano per i campi nostri; lo strumento di riferimento `Extraction Result: Complete ImageWidth: ...`).
- Date EXIF locali: Lo strumento di riferimento le scrive come `2021-04-09 09:39:32.000`, noi come `2021-04-09 09:39:32` (testo originale, nessun fuso inventato). Un confronto automatico sulle date UTC le vede "diverse" perché le nostre non hanno valore UTC.
- Campi dello strumento di riferimento non replicati: `_thumbnail`, `Skin Tone Percentage`, `Image`, `_externalFiles`, `PhotoDNA Hash`, `Saved Video Size`.
- Lo strumento di riferimento non cataloga i file orfani (`$OrphanFiles`) come immagini; noi sì, se l'ambito li comprende, e li marchiamo come recuperati quando risultano cancellati. Il carving dello strumento di riferimento (le immagini ricavate da spazio non allocato e da archivi) non è replicato.
- Nei file ICO con più risoluzioni si riporta la più grande, come lo strumento di riferimento. La dimensione dichiarata nella directory dell'icona a volte è sbagliata (per esempio un'immagine di 256×256 con il byte di lato a 13): quando l'immagine incorporata è un PNG o un DIB se ne legge la dimensione vera dall'intestazione (l'altezza di un DIB in un'icona va dimezzata, perché comprende la maschera).
- `.mid`/MIDI è classificato da noi come Audio; lo strumento di riferimento lo ignora.

## File cifrati (lo strumento di riferimento: "Encrypted Files")

Parser `cifrati`. Un file è segnalato quando **la sua struttura dichiara la cifratura**, con `Metodo di rilevamento` (firma, struttura, euristica), `Confidenza` (alta, media, bassa), `Cifratura` (che cosa è stato visto) e `Entropia (bit/byte)` sul primo MiB.

Riconosciuti con confidenza alta: ZIP con voci cifrate (bit di cifratura nelle intestazioni locali, campo extra 0x9901 per AES, ZipCrypto), 7-Zip (coder AES, intestazioni codificate), RAR 4 e 5 (intestazioni o file cifrati; RAR5 con `_vint`), documenti Office cifrati, PDF con `/Encrypt`, KeePass (KDB/KDBX), LUKS, volumi BitLocker, PGP/GPG (armatura ASCII e pacchetti), OpenSSL `Salted__`, age, chiavi private cifrate (PEM, PuTTY .ppk).

**Euristica (confidenza bassa, marcata, disattivabile con `--senza-entropia`)** per i contenitori senza firma (VeraCrypt, TrueCrypt, SQLCipher): file di almeno 256 KiB, dimensione multipla di 512, nessuna firma di formato noto né estensione di un formato noto, entropia del primo MiB >= 7,995 e chi-quadro dei byte tra 180 e 340. VeraCrypt non ha una firma: questo è l'unico modo e può sbagliare.

Come fa meglio dello strumento di riferimento sui falsi positivi: Lo strumento di riferimento segnala "Encrypted Container" qualsiasi file ad alta entropia senza formato riconosciuto. Nel caso di prova quasi tutti i suoi hit erano file di cache dei browser (dati compressi, non cifrati). Qui la cifratura si riconosce dalla struttura, non dall'entropia; l'euristica è un'ultima risorsa con soglie strette e dichiarata; le cartelle di cache dei browser sono escluse (`--con-cache` le include); ogni segnalazione dice che cosa è stato visto. Il prezzo è che un contenitore cifrato senza firma e senza i requisiti dell'euristica non viene visto: Lo strumento di riferimento ne ha più, noi ne abbiamo meno e di spiegabili.

Limiti: archivi oltre `--limite-contenitore` MiB si guardano solo nei primi MiB; ZIP con descrittore di dati (bit 3) senza dimensione nelle intestazioni locali si esamina solo nella prima voce; nessuna prova di decifratura, nessun tentativo di password.

## Strumenti di cifratura e anti-forensics (lo strumento di riferimento: "Encryption / Anti-forensics Tools")

Parser `cifrati` (fase finale `dopo`, eseguita solo quando tutti i file sono stati letti). Tabella dichiarativa `dati/strumenti-cifratura.toml` (nome, categoria, nomi di file, frammenti del nome del programma, cartelle distintive); si estende aggiungendo voci o con `--tabella-strumenti FILE` (le voci si sommano). Si cercano:
1. nomi di file di tutto il volume, cancellati e membri di archivio già registrati inclusi (nessuna lettura di contenuto);
2. cartelle con nome distintivo, se sotto non c'è già un file riconosciuto dello stesso prodotto;
3. programmi installati: hit derivati (`origine_hit_id`) dai tipi "Installed Programs" già prodotti da un parser del registro; se non ce ne sono, **un avviso** dice che il confronto non è stato fatto e di rilanciare `cifrati` dopo il parser del registro;
4. dati del Prefetch (numero di esecuzioni e ultima data) aggiunti ai campi nostri quando esiste un hit "Prefetch Files" dello stesso eseguibile.

La presenza di un file o di un programma installato **non prova l'uso**: l'esecuzione si riscontra con Prefetch, UserAssist, BAM, Amcache. L'elenco è volutamente ristretto a nomi poco ambigui; programmi di sistema (`cipher.exe`, ecc.) non sono inclusi.
