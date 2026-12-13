# Area ntfs-sistema: journal USN, $LogFile, volumi, SRUM, Amcache, Cestino, residui dell'$MFT

Parser: `usn`, `logfile`, `volume`, `srum`, `amcache`, `cestino`, `mft-residui` (script in `scripts/`, prove in `prove/`).
Tutte le date sono UTC. I tipi `Nostri` non esistono nello strumento di riferimento 10.5; `$LogFile Analysis` e `File System Information` hanno il nome e i campi dello strumento di riferimento.

## Journal USN — tipo "Journal USN" (gruppo Nostri)
- **Sorgente**: `$Extend/$UsnJrnl:$J` (estratto come `$Extend/$UsnJrnl_$J`; la parte iniziale sparsa non e' scritta e il suo numero di byte e' in `estratto.scostamento`). In piu' `$MFT`, solo per leggere il numero di sequenza attuale delle voci.
- **Un hit per record**, senza raggruppare: nome, percorso completo, motivi decodificati, data, USN, voce e sequenza del file e della cartella madre, attributi, origine, versione del record (v2 e v3), "Voce madre riusata", "Percorso risolto da". `scostamento` della posizione e' l'offset vero nel flusso (di norma uguale all'USN).
- **Percorso**: la madre si risolve con la tabella `sorgente` (cartelle dell'enumerazione) solo se la sequenza nel record coincide con quella attuale della voce nell'`$MFT`; se non coincide la voce e' stata riusata e il percorso si ricostruisce dalle cartelle viste nel journal stesso (campo "Percorso risolto da": file system / journal / parziale / non risolto). Il nome di una cartella e' quello finale: una cartella rinominata dopo l'evento compare col nome nuovo.
- **Significato investigativo**: dice quando un file e' stato creato, cancellato, rinominato, sovrascritto, anche se non c'e' piu'. Un file passato dal Cestino mostra la creazione del `$I`, la rinomina in `$R` e, allo svuotamento, due cancellazioni. La cancellazione e' `FILE_DELETE | CLOSE`; una rinomina sono due record (vecchio e nuovo nome) con la stessa ora.
- **Trappole**: il journal e' circolare (poche ore o molti giorni, secondo l'attivita'); la sparsita' iniziale puo' far scartare l'offset reale; i record di una stessa operazione hanno ore di microsecondi di differenza; un nome di cartella non dice dove stava il file se la cartella e' stata spostata; i record V4 (intervalli) non sono decodificati.
- **Scelta**: si salvano tutti i record (nessun raggruppamento): 342 000 record = 4,8 milioni di frammenti, circa 15 secondi e circa 300 MB di database (il 70-80 per cento del caso intero). Raggruppare le operazioni consecutive farebbe perdere i motivi e le ore di ogni record; la timeline raggruppa gia' per ora.
- **Lo strumento di riferimento**: non produce questo artefatto (e non legge il journal).

## $LogFile — tipo "$LogFile Analysis" (gruppo Operating System, come lo strumento di riferimento)
- **Sorgente**: `$LogFile`. Le pagine di log (RCRD) sono lette con le correzioni di fine settore; l'LSN di ogni record coincide con il suo offset nel file (LSN x 8 modulo la dimensione), il che permette di riconoscerne l'inizio. I record sono raggruppati in transazioni (dal primo record con un dato identificativo al ForgetTransaction; i record dei punti di controllo, operazioni 29-32, non contano).
- **Operazioni** (campo "File Operation"): Create = record MFT creato + nome aggiunto all'indice; Delete = record deallocato + nome tolto; Rename / Move = nome tolto e aggiunto (stessa cartella / altra cartella); Modify = record del journal USN con motivo DATA_EXTEND o DATA_TRUNCATION da soli.
- **Campi**: nomi lungo e breve (8.3), date del `$FILE_NAME` prima ("Original") e dopo ("Current"), cartella madre (numero di record e riferimento), "Update Sequence Numbers" (gli USN dei record del journal scritti nella transazione) e "Event Date/Time" (l'ora del primo di essi). "Starting LSN" e' il primo record della transazione. "Transazione incompleta" (nostro) = senza ForgetTransaction.
- **Significato**: ricostruisce, nell'intervallo coperto dal log, le operazioni sui file con nome e ora, anche per file che non ci sono piu'. Il percorso completo non c'e': c'e' la cartella madre (record MFT), da risolvere con `Journal USN` o con la tabella `sorgente`.
- **Trappole**: il log e' circolare e copre in genere poche ore; "Event Date/Time" viene dal journal USN, non dalle date del file; una Modify e' solo l'estensione o il troncamento dei dati (le altre variazioni, per esempio solo CLOSE o cambi di attributi, sono nel `Journal USN`); transazioni che toccano piu' file danno un hit per file.
- **Differenze rispetto allo strumento di riferimento** (caso di prova, 5336 hit lo strumento di riferimento): vedi sotto.

| Operazione | Lo strumento di riferimento | Nostri | Con la stessa chiave (LSN iniziale, voce MFT, operazione) |
|---|---:|---:|---:|
| Create | 1470 | 1640 | 1469 |
| Delete | 1848 | 1994 | 1819 |
| Modify | 1126 | 1127 | 1126 |
| Rename | 823 | 882 | 820 |
| Move | 69 | 86 | 59 |
| Totale | 5336 | 5729 | 5293 |

  Sui 5293 hit abbinati i campi sono tutti uguali (ora, USN, nomi, quattro date prima e dopo, cartella madre), con due scarti: Lo strumento di riferimento salva un solo USN dove ne abbiamo due in una rinomina (1 caso) e sei date "Original Modified" in piu' da parte nostra. I 436 hit solo nostri sono operazioni reali che lo strumento di riferimento non riporta: dei 436, 376 hanno USN e tutti sono stati ritrovati nel journal con nome e motivo coincidenti (come i 5293 abbinati); 60 non hanno USN e non sono verificabili cosi'. I 43 hit solo dello strumento di riferimento sono operazioni parziali senza voce MFT ne' ora (lo strumento di riferimento ne ha 42), che noi non ricostruiamo: restano fuori Delete 29, Move 10, Rename 3, Create 1.

## File System Information — tipo "File System Information" (come lo strumento di riferimento)
Un hit per partizione. NTFS: settore d'avvio (`$Boot`, voce 7) e `$Bitmap` (voce 6) letti in flusso con `icat` (cluster liberi contati sui bit a zero); FAT: `fsstat` (cluster liberi dal blocco FS Info); partizione senza file system: solo la geometria della tabella delle partizioni. Non prodotti: "ID" (SID di dominio della macchina, sta nel registro). "Drive Type" vale sempre `Fixed` come nello strumento di riferimento. "Ending Sector" = settore iniziale + settori totali (come lo strumento di riferimento). Il seriale completo e' senza zeri iniziali (come lo strumento di riferimento).

## SRUM — tipi "SRUM - ..." (Nostri)
- **Sorgente**: `Windows/System32/sru/SRUDB.dat` (ESE) e, per i nomi utente, `SOFTWARE` (ProfileList).
- **Tipi**: Uso della rete (byte inviati/ricevuti per applicazione e ora), Uso delle applicazioni (CPU e I/O), Connessioni di rete, Energia (anche la tabella a lungo termine), Cronologia delle applicazioni, Utilizzo (vfuprov). Non lette: tabella `{DA73FB89-...}` (dati binari) e quella delle notifiche push se vuota.
- **Risoluzioni**: `AppId` e `UserId` con `SruDbIdMapTable` (tipo 3 = SID binario, gli altri testo UTF-16); SID -> utente con ProfileList; tipo di interfaccia dal LUID (bit 48-63: 71 Wi-Fi, 6 Ethernet). Il nome del profilo di rete si da solo se in `NetworkList\Profiles` c'e' un solo profilo del tipo dell'interfaccia (campo "Profilo di rete (dedotto)"): il registro non ha una tabella esplicita per `L2ProfileId`.
- **Database non chiuso**: `SRUDB.dat` e' quasi sempre in stato "sporco"; il parser lo legge senza applicare i `SRU*.log` e lo dichiara con un avviso: gli ultimi minuti prima dello spegnimento possono mancare. Le colonne non impostate della cronologia delle applicazioni valgono byte 0x2A ripetuti: sono trattate come assenti.
- **Significato**: ogni riga e' un intervallo (di norma un'ora) e "Data/Ora" ne e' la fine. Dice quanti byte ha trasferito un programma e per quale utente, ma non verso quali indirizzi. Copre in genere 30-60 giorni.
- **Lo strumento di riferimento**: non produce questo artefatto.

## Amcache — tipi "Amcache - File / Applicazioni / Driver" (Nostri)
- **Sorgente**: `Windows/appcompat/Programs/Amcache.hve`. `InventoryApplicationFile` (file, con SHA-1 dal FileId), `InventoryApplication`, `InventoryDriverBinary`; il vecchio formato `File\<volume>\<id>` solo per i valori noti (provato solo con dati sintetici).
- **Significato**: un file inventariato dal sistema (di norma alla prima esecuzione o all'installazione); l'SHA-1 permette di cercarlo in banche di hash. "Data ultima scrittura della chiave" e' il momento dell'inventario, non di ogni esecuzione.
- **Trappole**: in alcune build di Windows 11 la chiave `InventoryApplicationFile` contiene solo `ProgramId` e `FileId` (niente percorso, editore, versione, data di compilazione) e mancano `InventoryApplication` e `InventoryDriverBinary`: non e' un difetto del parser. Il nome del file e' quello della chiave, minuscolo e troncato a 16 caratteri. L'hive non e' aggiornato con i `.LOG1/.LOG2` (gli avvisi dicono se le sequenze di intestazione sono diverse).
- **Lo strumento di riferimento**: non lo produce.

## Cestino — tipo "Cestino" (Nostri)
- **Sorgente**: i file `$I` in `$Recycle.Bin/<SID>/`, formato 1 (Vista-8.1: percorso fisso da 520 byte) e 2 (Windows 10/11: lunghezza variabile). Il `$R` corrispondente e' collegato come seconda posizione dell'hit (voce, dimensione, stato nella tabella `sorgente`); il contenuto del `$R` non si legge mai.
- **Come legge**: i `$I` passati in ingresso; altrimenti quelli elencati dalla tabella `sorgente` sotto `$Recycle.Bin/`, letti in flusso dall'immagine. Un `$I` con voce MFT riassegnata (cancellato = 2) non e' affidabile e non si legge. Le copie shadow non sono aperte.
- **Significato**: percorso originale, dimensione e ora di cancellazione di un oggetto messo nel Cestino; il SID e' quello del proprietario della cartella (dice l'account, non chi era alla tastiera). Un Cestino vuoto non prova che non sia mai stato usato: guardare `Journal USN` (creazione di `$I...`, rinomina in `$R...`, cancellazioni allo svuotamento) e le copie shadow.
- **Lo strumento di riferimento**: non lo produce.

## Residui dell'$MFT — tipi "MFT - Voci non allocate" e "MFT - Date discordanti" (Nostri)
- **Voci non allocate**: record MFT non in uso con un `$FILE_NAME` ancora leggibile: nome, madre, otto date ($SI e $FN), dimensione. Sono i file cancellati il cui record non e' ancora stato riusato (meno dei cancellati dell'enumerazione, che include anche i nomi rimasti negli indici).
- **Date discordanti**: record in uso dove (1) la creazione $SI precede di oltre 2 secondi quella $FN e (2) le date di creazione e modifica $SI non hanno frazione di secondo. Sono indizi: una copia da archivio zip o da un altro volume produce lo stesso quadro; il parser non conclude nulla e il campo "Criteri" dice che cosa e' vero.
- **Lo strumento di riferimento**: non li produce.
