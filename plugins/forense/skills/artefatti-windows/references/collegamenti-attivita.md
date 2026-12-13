# Collegamenti, jump list, attività pianificate e tracce delle app di sistema

Parser: `collegamenti.py`, `attivita_pianificate.py`, `app_sistema.py`. Prova: `prove/prova_collegamenti_attivita.py` (dati sintetici).
Nomi dei tipi e dei campi dello strumento di riferimento dove esistono; i campi aggiunti da noi sono dichiarati «nostri».

## LNK Files (collegamenti .lnk)
- Sorgente: ogni `*.lnk` (Recent, Desktop, Start Menu, ProgramData...). Formato Shell Link (MS-SHLLINK).
- Campi: bersaglio (`Linked Path` = percorso locale di LinkInfo, altrimenti di rete, altrimenti variabile d'ambiente), date del bersaglio
  (creazione/modifica/accesso AL MOMENTO della creazione del collegamento), attributi, dimensione, argomenti, volume (tipo, seriale, etichetta),
  Net Bios Name e MAC dal blocco tracker (il MAC è il nodo dell'UUID v1 del Droid File ID: la macchina su cui stava il bersaglio), data contenuta
  nell'UUID v1 (nostro), cartella di lavoro, descrizione, icona, tasto rapido (nostri). Date del file `.lnk` stesso dal file system.
- Significato: prova che un file/cartella/dispositivo è stato aperto dall'utente (Windows crea il .lnk all'apertura) anche se il bersaglio non c'è
  più; seriale e etichetta del volume identificano supporti rimovibili e condivisioni.
- Trappole: le date del bersaglio sono quelle del file al momento dell'apertura, non dell'ultima modifica; il .lnk può essere creato a mano o da
  un installer (non è sempre un'azione dell'utente). Il percorso di rete e quello locale possono coesistere. Le date del file system del `.lnk`
  hanno precisione al secondo (la libreria legge l'elenco con `fls`), lo strumento di riferimento al millisecondo.
- Differenze dallo strumento di riferimento: stessi 312 hit del parsing su 312; non replicato il carving (196 hit su byte non allocati). In 133 file la data «Accessed»
  dello strumento di riferimento differisce dal valore grezzo di `$STANDARD_INFORMATION` (verificato con `istat`): la nostra coincide col grezzo; causa nello strumento di riferimento non spiegata.
- Non letto: shell item di destinazione in modo completo (solo come «Percorso dagli elementi shell»), PropertyStore.

## Jump Lists
- Sorgente: `AutomaticDestinations/*.automaticDestinations-ms` (OLE con flusso `DestList` e un flusso per voce che contiene un .lnk) e
  `CustomDestinations/*.customDestinations-ms` (sequenze di .lnk concatenate, trovate per firma; hit con posizione `offset_file`).
- Campi: App ID (nome file), Potential App Name (tabella parziale nostra), Entry ID, Last Access (DestList), Access Count (u32 a offset 116 per
  versione >= 3), Pin Status («Not Pinned» o «Pin order N»), NetBIOS Name, Data (percorso del DestList), più i campi del .lnk incorporato; nostri: peso
  (float a offset 96), posizione e versione del DestList, Droid File ID.
- Significato: file e programmi aperti di recente o usati spesso per applicazione; l'App ID lega la lista al programma.
- Trappole: il float a offset 96 NON è il contatore (errore già fatto); nel DestList v1 (Windows 7) il contatore è il float a offset 92; voci del
  DestList senza flusso o flussi senza voce sono tutti letti (avviso); le custom contengono anche i collegamenti «tasks» del programma, non solo file aperti.
- Differenze dallo strumento di riferimento: 46 nostri contro 39. Sei hit in più sono voci reali del DestList/dei .lnk incorporati che lo strumento di riferimento non riporta (due voci
  `ms-settings:` di una lista; quattro collegamenti di una custom di un programma di pulizia) e uno è un .lnk a offset noto in una custom che lo strumento di riferimento omette.
  «Potential App Name» dello strumento di riferimento usa una tabella più ricca (nomi con versione del browser). Last Access: Lo strumento di riferimento al secondo, noi ai 100 ns.

## Startup Items (solo cartelle Startup)
- Sorgente: elenco del file system (tabella `sorgente`) delle cartelle `Start Menu/Programs/Startup` di ProgramData e degli utenti; `Path` dalla riga di
  comando del .lnk se è stato letto. Run/RunOnce del registro sono di un altro parser (stesso nome di tipo, unito).
- Significato: persistenza per cartella. Trappola: `desktop.ini` compare (anche lo strumento di riferimento lo riporta).

## Scheduled Tasks
- Sorgente: `Windows/System32/Tasks/**` e `SysWOW64/Tasks/**` (XML, UTF-16 o UTF-8, senza estensione) e `Windows/Tasks/*.job` (formato binario
  pre-Vista, letto secondo MS-TSCH ma NON provato su file reali).
- Campi lo strumento di riferimento: Name (nome file), Command (elenco delle azioni Exec, senza virgolette), Author, Run As, Privilege Level, Description, Status,
  Triggers, Actions, Run Options, Hidden, File (XML senza dichiarazione), Created (RegistrationInfo/Date), Last Run (solo .job). Nostri: Formato, URI,
  Argomenti, Cartella di lavoro, data di creazione in testo originale, Origine.
- Significato: persistenza e esecuzione programmata; Author e data di creazione aiutano a distinguere attività di Windows da quelle di terzi.
- Trappole: il XML non contiene date di ultima esecuzione (stanno nel registro TaskCache e negli eventi 4698/106/200); la data di creazione senza
  scostamento è ora locale: se il fuso del caso non è impostato resta il testo originale, non entra nella timeline (avviso). Il XML è rifiutato se
  contiene DOCTYPE/ENTITY (sicurezza). `Status` riflette solo `Settings/Enabled`, non lo stato in esecuzione.
- Differenze dallo strumento di riferimento: 251 su 252: manca il `.job` (la libreria non lo estrae). Lo strumento di riferimento tiene Created come testo `MM/DD/YYYY hh:mm:ss PM` e lo scarta se ha scostamento
  (2 casi); noi lo teniamo come data. Elenchi JSON con separatore «, » (lo strumento di riferimento compatto).

## Windows Timeline Activity
- Sorgente: `Users/*/AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db`, tabella `Activity` (secondi Unix UTC).
- Campi: Application Name e Platform (primo elemento di AppId), Activity Type, Start/End, Focus, Display Name/Content dal Payload JSON, Activity ID (GUID da
  `bytes_le`), date di cloud/modifica, Local Only. Nostri: numero del tipo, testo visualizzato, contenuto degli appunti (base64 decodificato), fuso, tutti gli AppId.
- Significato: cronologia di app e file usati sul PC (e sincronizzati dall'account Microsoft), con durata d'uso.
- Trappole: Win11 recente spesso non popola la cronologia; il WAL può contenere le righe più recenti: se non è vuoto database e WAL sono copiati in una
  cartella temporanea e letti lì (avviso). Le righe di tipo 11 sono impostazioni di sincronizzazione, non attività dell'utente.
- Differenze dallo strumento di riferimento: 7 su 7; tutti i campi uguali tranne Activity Type: Lo strumento di riferimento chiama «Copy/Paste» il tipo 11 (che non è copia/incolla); noi lo lasciamo «11 (non decodificato)».

## Windows Notification Center
- Sorgente: `Users/*/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db`, tabella `Notification` (FILETIME) + `NotificationHandler`.
- Campi: Title/Subtext/Message (elementi `<text>` del toast), Received (ArrivalTime), Expiration. Nostri: applicazione, azione di apertura, tag, gruppo, testi, XML.
- Record residui: si cercano nel file (e nel WAL) record `toast` cancellati ma ancora leggibili; hit con meccanismo carving e recuperato = 1. Il record è accettato solo se
  l'intestazione SQLite è coerente (14 colonne, Type = toast), l'XML è ben formato e non è già in tabella. Un frammento troncato è scartato (avviso).
- Significato: contenuto di avvisi mostrati all'utente, anche cancellati: es. avvisi di accesso remoto, Defender, installazioni.
- Trappole: la carving richiede l'intestazione del record intatta: un blocco libero ne sovrascrive i primi byte e il record non si trova (limite noto).
- Differenze dallo strumento di riferimento: Lo strumento di riferimento 1 parsing + 3 carving; noi 2 parsing + 3 carving: la riga in più è di tipo con `<text>` di id diverso da 1/2 che lo strumento di riferimento scarta. I 4 in comune coincidono su Title, Subtext, Received, Expiration.

## Windows Defender Logs e tipi nostri
- Sorgente: `ProgramData/Microsoft/Windows Defender/Support/MP*.log` (UTF-16). «Windows Defender Logs»: un hit per file con date del file system (come lo strumento di riferimento).
- Nostri: «Defender - Telemetria dei processi» (blocchi `BEGIN BM telemetry`: percorso immagine, PID, creazione del processo, livello di minaccia, SHA-1 firma);
  «Defender - Eventi del log» (tutte le righe con data di MPDetection e MPScanSkip; di MPLog solo una scelta di parole chiave: NON esaustivo).
- Le date del log sono UTC senza suffisso (la riga «Started On» coincide con la creazione UTC del file).
- Trappole: MPLog contiene anche percorsi di file esaminati che l'utente non ha mai aperto; l'assenza di una rilevazione nel log non prova che il file non sia stato eseguito.
- Differenze dallo strumento di riferimento: Lo strumento di riferimento ha 5 file (compreso `Scans/History/Service/Unknown.Log`, non estraibile); noi 4 (i file del Support); nessun contenuto interpretato nello strumento di riferimento.

## Internet Explorer Favorites, cronologia PowerShell, elementi recenti di Office
- `Users/*/Favorites/**/*.url` (INI): nome, URL, `Modified=` (FILETIME little-endian esadecimale), icona, utente e sottocartelle dal percorso.
- `ConsoleHost_history.txt` (PSReadLine): un comando per riga, NESSUNA data per comando (solo la modifica del file); può mancare o essere cancellato dall'utente.
- Office `Recent/index.dat` (testo): `nome=[F..][T<FILETIME hex>][O..]*percorso`, per sezione.
- Questi tre file non sono estraibili dalla libreria: provati solo su dati sintetici; su un disco reale vanno letti in flusso. Lo strumento di riferimento ha 1 Preferito (non riprodotto nel caso di prova).
