# Registro per utente: schede dei tipi

Parser: `registro-utente` (`scripts/registro_utente.py`), `shellbags` (`scripts/shellbags.py`), `pca` (`scripts/pca.py`).
Moduli di supporto (non sono parser): `lib/registro.py` (profilo, SID, log di transazione), `lib/shellitem.py` (elementi shell).
Prova: `prove/prova_registro_utente.py` (19 prove, dati sintetici, hive costruiti in codice).

## Regole comuni

- **Hive letti**: `Users/<profilo>/NTUSER.DAT`, `Users/<profilo>/AppData/Local/Microsoft/Windows/UsrClass.dat`, le forme di XP (`Documents and Settings/…`), i profili Default e di servizio (`Windows/ServiceProfiles/*`, `systemprofile`). Ogni profilo ha il suo hit: gli hive di Default e dei servizi contano come utenti a sé.
- **Utente e SID**: l'utente è il nome della cartella del profilo. Il SID viene dalla radice di `UsrClass.dat` (`S-1-5-21-…_Classes`) o, in `NTUSER.DAT`, da `Windows Search\ProcessedSearchRoots`/`Group Policy`; se un utente ha entrambi gli hive il SID si propaga all'altro. Per i profili di servizio vale il SID noto (LocalService S-1-5-19, NetworkService S-1-5-20, systemprofile S-1-5-18). Per il profilo Default non c'è SID.
- **Log di transazione**: `NTUSER.DAT.LOG1/.LOG2` e `UsrClass.dat.LOG1/.LOG2` sono riprodotti in memoria solo se contengono voci con la sequenza attesa dall'hive (`secondary sequence number`, poi +1). Voci con sequenza vecchia o con salti non si applicano. Esito sempre in `v_errori` (avviso: "applicati" oppure "presenti ma senza voci più nuove"). Non si verifica l'hash Marvin32 delle voci. Sul disco di prova nessun log aveva voci più nuove degli hive.
- **Date**: i FILETIME dei valori e delle chiavi sono UTC. La data di ultima scrittura di una chiave vale per la chiave, non per il singolo valore: un elenco MRU ha un'unica data, e dice solo quando l'elenco è cambiato l'ultima volta (cioè quando è entrata la voce in testa).
- **Campo `Utente`/`SID`** su ogni hit (nei tipi dello strumento di riferimento sono campi aggiuntivi nostri, in fondo; in UserAssist `User Name` c'è anche nello strumento di riferimento).

## UserAssist (lo strumento di riferimento: "UserAssist")

Sorgente: `NTUSER.DAT`, `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`. Valori con nome ROT13; dato di 72 byte (versione 5: sessione, contatore avvii, contatore focus, tempo in primo piano in ms, … , ultima esecuzione FILETIME all'offset 60) o di 16 byte (versione 3, XP: il contatore parte da 5).
Campi: `User Name`, `File Name`, `Application Run Count`, `Last Run Date/Time - UTC (yyyy-mm-dd)`, `Focus Count`, `Focus (Seconds)`, più `SID`, `GUID del gruppo UserAssist`, `Nome codificato (ROT13)`.
Significato: programmi e collegamenti avviati dall'interfaccia grafica (Esplora file, menu Start, barra). Non registra avvii da riga di comando.
Trappole:
- I nomi iniziano spesso con un GUID di cartella nota: si espandono come fa lo strumento di riferimento (`%windir%\system32\…`, `%ProgramFiles% (%SystemDrive%\Program Files)\…`, cartelle del profilo con il nome dell'utente). Un GUID non in tabella resta com'è.
- `UEME_CTLSESSION` e `UEME_CTLCUACount:*` sono contatori della sessione di Esplora, non programmi: i numeri non sono avvii. Lo strumento di riferimento lascia vuoti i contatori di `UEME_CTLSESSION`; noi riportiamo ciò che il valore contiene.
- Data a zero = programma mai avviato dall'interfaccia (solo focus): il campo non c'è. Un contatore a 0 con data presente è possibile (avvio contato da un altro percorso).
- `Focus (Seconds)` è il tempo in primo piano diviso 1000 (troncato); nello strumento di riferimento identico.
Differenze con lo strumento di riferimento (collaudo su un disco reale): i nomi con la cartella "User Pinned": Lo strumento di riferimento ha un carattere di tabulazione al posto dello spazio (errore suo), noi lo spazio; `UEME_CTLSESSION` con contatori da noi, senza nello strumento di riferimento.

## MUICache (lo strumento di riferimento: "MUICache")

Sorgente: `UsrClass.dat`, `Local Settings\MuiCache\*\*` e `Local Settings\Software\Microsoft\Windows\Shell\MuiCache`; in `NTUSER.DAT` `ShellNoRoam\MUICache` (XP/7). Campi: `File Name`, `File Path` (il nome del valore), `Data` (il testo visualizzato), più `Tipo di valore` (FriendlyAppName/ApplicationCompany) nostro.
Significato: l'eseguibile è stato presentato all'utente dalla shell (indizio di avvio, non prova). Nessuna data.
Trappole: la maggior parte dei valori sono stringhe di risorse di sistema (`@…dll,-n`), non programmi lanciati. I valori `.FriendlyAppName` e `.ApplicationCompany` della stessa applicazione sono due hit. `LangID` non è un hit.
Differenze con lo strumento di riferimento: stesso numero di hit e stessi `File Path`/`Data`. `File Name`: Lo strumento di riferimento lascia il suffisso `.FriendlyAppName`/`.ApplicationCompany`, noi lo togliamo e lo mettiamo in `Tipo di valore`; per i valori `C:\dir,@dll,-n` lo strumento di riferimento dà `dir`, noi `dll`.

## MRU Recent Files And Folders (RecentDocs)

Sorgente: `NTUSER.DAT`, `…\Explorer\RecentDocs` e le sottochiavi per estensione e `Folder`. Valore = nome UTF-16 + elemento shell del collegamento in `Recent`. Campi: `File/Folder Name`, `File/Folder Link` (nome del `.lnk`), `Registry Key Modified Date/Time - UTC (yyyy-mm-dd)`, `Registry Order` (1 = più recente, da `MRUListEx`), `Value Name`, `_bagmrupath` (chiave senza hive).
Trappole: la data è presente solo per la voce di ordine 1 di ogni chiave (come lo strumento di riferimento): le altre non hanno data propria. Lo stesso file compare nella chiave generale e in quella della sua estensione. Il nome è quello del collegamento, non è provato che il file esista ancora.
Confronto: stesso numero di hit, tutti i campi uguali.

## MRU Opened/Saved Files e MRU Folder Access (ComDlg32)

`OpenSavePidlMRU\<estensione>` (valore = percorso come elenco di elementi shell) e `LastVisitedPidlMRU` (nome del programma + cartella). Campi lo strumento di riferimento come sopra; `File Path`/`Folder Accessed` cominciano con il GUID della cartella radice senza graffe, in minuscolo (`088e3905-…` = Download), come nello strumento di riferimento; il campo nostro `Percorso risolto` sostituisce il GUID con il nome della cartella. `Registry Order` e data come in RecentDocs.
Trappole: `LastVisitedPidlMRU` dice quale cartella ha usato un programma, non quale file. `OpenSavePidlMRU\*` raccoglie le estensioni non catalogate.
Confronto: stesso numero di hit, campi uguali.

## Feature Usage

`NTUSER.DAT`, `…\Explorer\FeatureUsage\{AppLaunch, AppSwitched, AppBadgeUpdated, ShowJumpView, TrayButtonClicked}`. Un hit per applicazione, con i contatori di tutte le sotto-chiavi fusi (come lo strumento di riferimento). Nomi con GUID di cartella nota espansi in forma breve (`Program Files\…`, come lo strumento di riferimento). Contatori: avvii dalla barra, passaggi in primo piano, aggiornamenti badge. `*PID…` sono processi senza nome registrato.
Confronto: stesso numero di hit, campi uguali. Nostro in più: data di ultima scrittura della sottochiave (la più recente tra quelle dell'applicazione).

## Internet Explorer Typed URLs

`Software\Microsoft\Internet Explorer\TypedURLs` (url1 = più recente) e, se c'è, `TypedURLsTime` (FILETIME per URL, Windows 10+). Anche gli hive di Default e di servizio possono avere un valore di installazione (non digitato dall'utente): Lo strumento di riferimento e noi lo riportiamo allo stesso modo.
Trappola: un URL di un hive di servizio o di Default non è attività di una persona.

## Startup Items (solo Run/RunOnce degli hive utente)

`Run`, `RunOnce`, `Policies\Explorer\Run`, `RunServices`, `Windows NT\CurrentVersion\Windows\{Load,Run}` dell'hive utente. Campi: `Program Name` (nome del valore), `Path` (comando), `Last Modified Date/Time - UTC (yyyy-mm-dd)` (scrittura della chiave), `Type`, `Chiave` nostro. Il parser `registro-sistema` copre gli hive di sistema e la cartella Startup.
Differenze con lo strumento di riferimento: nessun hash né firma dell'eseguibile; lo strumento di riferimento tronca la data al secondo (noi microsecondi); lo strumento di riferimento non legge i `Run` dei profili di servizio (LocalService, NetworkService), noi sì. Sugli hive utente gli hit abbinati hanno stessi nome, comando e tipo; i soli dello strumento di riferimento vengono da SOFTWARE e dalla cartella Startup, fuori da questo parser.

## Shellbags (lo strumento di riferimento: "Shellbags", parser `shellbags`)

`BagMRU` (albero delle cartelle, un valore per nodo con l'elemento shell, `MRUListEx`, `NodeSlot`) e `Bags\<slot>\Shell|ComDlg\{GUID}` (modo di visualizzazione) di `UsrClass.dat` (`Local Settings\Software\Microsoft\Windows\Shell` e `ShellNoRoam`, `Wow6432Node`) e di `NTUSER.DAT`. Un hit per nodo.
Campi lo strumento di riferimento: `Path`, `First/Last Interaction Date/Time - UTC (yyyy-mm-dd)`, `Mode`, `Modified/Last Access Date/Time - Local Time`, `Created Date/Time - Local Time (yyyy-mm-dd)`, `MFT Record Number`, `_bagmrupath`. Nostri: `Utente`, `SID`, `Hive`, `Tipo di elemento`, `Sequenza MFT`, `Scrittura chiave BagMRU/genitore/Bags - UTC`, `NodeSlot`.
**Trappola principale: le tre date "Local Time" non sono ora locale.** Sono le date FAT dell'elemento shell e su NTFS contengono UTC (verificato: coincidono con `$STANDARD_INFORMATION` della stessa cartella con 0-2 s di arrotondamento FAT; il nome "Local Time" è dello strumento di riferimento). Qui sono date UTC senza alcuna conversione di fuso, risoluzione 2 secondi. Applicare il fuso della macchina le sposterebbe di un'ora.
Altre trappole:
- `First/Last Interaction` non sono campi della fonte: la regola (stessa dello strumento di riferimento, verificata su tutti i nodi del disco di prova) è: Last = ultima scrittura della chiave genitore se il nodo è in testa all'`MRUListEx` del genitore; First = ultima scrittura della chiave del nodo se non ha figli e non è una cartella radice. Per le date vere delle chiavi usare i tre campi `Scrittura chiave …`.
- `MFT Record Number` (dalla versione 7 del blocco 0xBEEF0004) è il numero al momento della visita: la voce può essere stata riusata (una cartella cancellata può oggi corrispondere a un altro file; usare anche `Sequenza MFT`).
- La cartella può non esistere più o stare su un'unità rimovibile: lo shellbag prova che l'utente l'ha aperta, non che esista.
- Gli elementi non decodificati (tipi sconosciuti) danno un nome ricavato dalle stringhe leggibili e `Tipo di elemento = sconosciuto`.
Differenze con lo strumento di riferimento (sul disco di prova, UsrClass): stessi nodi (chiave `_bagmrupath` identica); `Mode`, `Last Interaction` e `MFT Record Number` uguali in tutti i nodi dove lo strumento di riferimento li dà; date FAT identiche come istante. `Path`: Lo strumento di riferimento omette la cartella radice per le cartelle note (Download, Documenti, Desktop → percorso relativo o nullo) e scrive "Unrecognized System Folder:" per GUID che non conosce (Home); noi scriviamo sempre `<radice>:<catena>` (es. `Downloads:cartella\`). `First Interaction`: Lo strumento di riferimento non lo dà per le radici, nemmeno noi. Da NTUSER.DAT: nessun nodo né nello strumento di riferimento né da noi.

## Program Compatibility Assistant Records (parser `pca`)

Windows 11: `Windows/appcompat/pca/PcaAppLaunchDic.txt` (`percorso|data`, ANSI/UTF-8) e `PcaGeneralDb0/1.txt` (UTF-16 senza BOM, colonne `data|esito|percorso|prodotto|produttore|versione|ID programma|messaggio`). Date in UTC (confrontate con Prefetch dello stesso programma: PCA precede di pochi secondi). Campi lo strumento di riferimento: `File Name`, `File Path`, `Last Execution Date/Time - UTC (yyyy-mm-dd)`, `AmCache Program ID`, `File Version`, `Software Vendor Name`, `Exit Code Value`; nostri: `Origine`, `Esito (codice)`, `Nome prodotto`.
Trappole: il percorso può contenere variabili non risolte (`%USERPROFILE%`); PcaAppLaunchDic ha una riga sola per eseguibile (ultima esecuzione), PcaGeneralDb una riga per evento (stesso eseguibile più volte); PCA si attiva per avvii che coinvolgono il rilevatore di compatibilità (installer, programmi che falliscono): non è un registro completo degli avvii.
Differenze con lo strumento di riferimento: Lo strumento di riferimento produce hit solo da PcaAppLaunchDic (stessi hit, campi uguali). PcaGeneralDb non produce hit nello strumento di riferimento: noi sì, con le colonne che lo strumento di riferimento definisce ma lascia sempre vuote.

## Tipi nostri (gruppo `Nostri`)

| Tipo | Chiave | Note |
|---|---|---|
| Percorsi digitati in Esplora file (TypedPaths) | `Explorer\TypedPaths` | `url1` è il più recente; data di scrittura della chiave |
| Ricerche in Esplora file (WordWheelQuery) | `Explorer\WordWheelQuery` | valori UTF-16, ordine da `MRUListEx`; data solo per l'ordine 1 |
| Finestra Esegui (RunMRU) | `Explorer\RunMRU` | ordine da `MRUList` (lettere); il suffisso `\1` è tolto |
| Unità di rete mappate | `Network\<lettera>`, `Explorer\Map Network Drive MRU` | percorso remoto, utente, provider |
| MountPoints2 | `Explorer\MountPoints2` | `##server#condivisione`, `{GUID volume}`, lettere; la sottochiave `CPC` è esclusa |
| Office - Documenti recenti | `Software\Microsoft\Office\<versione>\<App>\File MRU` e `Place MRU` (anche `User MRU\<identità>`) | voce `[F…][T<FILETIME hex>][O…]*percorso`: data dell'ultimo accesso dal campo `T` |
| Accesso remoto - Impostazioni utente | `Terminal Server Client` (Default, Servers), PuTTY (Sessions, SshHostKeys), WinSCP 2\Sessions | host, utente remoto, porta, protocollo; data di scrittura della chiave |

Sul disco di prova solo MountPoints2 ha prodotto hit; gli altri tipi sono provati solo con dati sintetici. Non letti: RDP in `Default\AddIns`, strumenti di accesso remoto di terze parti (non hanno chiavi uniformi nel registro utente), cartelle `UsrClass` oltre a MuiCache e BagMRU (es. `Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel`), Jump list e collegamenti (altri parser).
