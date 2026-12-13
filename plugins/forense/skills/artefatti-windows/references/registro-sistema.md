# Registro di sistema: schede dei tipi

Parser: `registro-sistema` (`scripts/registro_sistema.py`), `registro-programmi` (`scripts/registro_programmi.py`), `registro-persistenza` (`scripts/registro_persistenza.py`).
Modulo di supporto (non è un parser): `lib/registro.py` (lettura degli hive, replay dei log, utilità).
Prova: `prove/prova_registro_sistema.py` (13 prove, dati sintetici: computer `PC-PROVA`, utente `mario`, date del 2020; usa il costruttore di hive di `prova_registro_utente.py`).

## Regole comuni

- **Hive letti**: `Windows/System32/config/{SYSTEM,SOFTWARE,SAM}`, `Users/*/NTUSER.DAT`, `Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat`, `Windows/ServiceProfiles/*/NTUSER.DAT`. Un hive illeggibile è un errore registrato (`es.errore`); gli altri proseguono.
- **ControlSet**: si usa quello indicato da `Select\Current` (di norma `ControlSet001`). `CurrentControlSet` non esiste in un hive spento.
- **Log di transazione (`.LOG1/.LOG2`)**: li riproduce `registro.rigioca_log`, formato nuovo (HvLE). Si applicano solo le voci con sequenza >= quella dell'hive, consecutive; poi si allinea la sequenza e si ricalcola la somma dell'intestazione. Le voci più vecchie dell'hive (il caso normale: sono già incorporate) NON si applicano. Il formato vecchio (DIRT) non si applica e si dichiara. L'hive su disco non è mai toccato: il replay avviene su una copia temporanea, solo se qualcosa cambia. `regipy.recovery.apply_transaction_logs` applica tutte le voci alla cieca, anche le vecchie, e fa tornare indietro l'hive nel tempo: non si usa. L'esito (applicati o no, con le sequenze) è nella nota dell'esecuzione; un avviso solo se si è applicato qualcosa o l'hive è sporco.
- **Date**: i FILETIME delle chiavi e dei valori sono UTC. Le uniche date in ora locale sono quelle di `NetworkList` (SYSTEMTIME locale): si convertono con il fuso della macchina (da `TimeZoneInformation`, mappato a un fuso IANA) e si conserva l'originale.
- **Dati riservati, mai salvati**: hash delle password del SAM (si scrive solo "Hash NT presente: sì/no"), chiavi Wi-Fi (solo "Chiave Wi-Fi presente"), chiave di prodotto di Windows (solo "Chiave di prodotto presente: sì"). Lo strumento di riferimento invece li riporta in chiaro: è una differenza voluta.
- **Hash e firme degli eseguibili** (MD5, Authenticode, emittente): Lo strumento di riferimento li calcola leggendo il file di destinazione. I parser di registro non hanno il file: i campi esistono (stesso nome) ma restano vuoti. Si può derivarli da un parser che legge i file, non da qui.
- **Percorsi di avvio**: sono riportati come nel registro, con variabili non espanse (`%SystemRoot%`). L'esistenza del file non è verificata.

## Operating System Information (registro-sistema)

Sorgente: SOFTWARE `Microsoft\Windows NT\CurrentVersion` (ProductName, EditionID, CurrentBuildNumber, DisplayVersion, UBR, InstallDate, RegisteredOwner…), SYSTEM `Control\ComputerName`, `Control\Windows\ShutdownTime`.
Significato: che Windows è, quando è stato installato, ultimo arresto pulito.
Trappole: `ProductName` dice "Windows 10" anche su Windows 11 (build >= 22000): il campo `Operating System` è ricostruito dalla build, quello grezzo sta in `Nome del prodotto (registro)`. `ShutdownTime` è assente dopo un arresto brusco. Lo strumento di riferimento tronca i 100 ns (uguale al secondo). La chiave di prodotto è omessa.

## Timezone Information (registro-sistema)

Sorgente: SYSTEM `Control\TimeZoneInformation`; le regole di passaggio all'ora legale da SOFTWARE `Microsoft\Windows NT\CurrentVersion\Time Zones\<nome>\TZI`.
Trappola: `DaylightStart`/`StandardStart` in SYSTEM hanno un layout compatto senza il giorno della settimana: decodificati come SYSTEMTIME danno regole sbagliate ("2° venerdì di marzo"). Si usa `TZI`. Differenza con lo strumento di riferimento: solo la formulazione ("Last Sunday of March" contro "5th Sunday of March").

## User Accounts - Windows (registro-sistema)

Sorgente: SAM `SAM\Domains\Account\Users\<RID>` (`F`: ultimo accesso, cambio password, scadenza, errori, contatori, flag ACB; `V`: nome, nome completo, commento, hash), gruppi da `Builtin\Aliases`, SID del dominio dagli ultimi 12 byte di `Account\V`.
Significato: account locali, quando hanno fatto l'ultimo accesso e se hanno una password.
Trappole: un `V` con hash NT lungo 24 byte è un blocco AES vuoto = nessuna password; hash presente se lunghezza 20 o >= 56. Il SID completo si ricava dal dominio (lo strumento di riferimento per alcuni account scrive solo il RID). L'ultimo accesso del SAM non include gli accessi di rete o con account Microsoft.

## Network Interfaces (Registry), Network Profiles (registro-sistema)

Sorgenti: SYSTEM `Services\Tcpip\Parameters\Interfaces\<GUID>` (IP, maschera, gateway, DHCP, lease in secondi dall'epoca Unix, MAC del gateway da `DhcpGatewayHardware`), nome della scheda da `Control\Network\{4D36E972-…}\<GUID>\Connection\Name`, descrizione da SOFTWARE `NetworkCards`; SOFTWARE `Microsoft\Windows NT\CurrentVersion\NetworkList\{Profiles,Signatures}`.
Trappole: le date di `NetworkList` sono in ora locale (convertite, originale conservato). I profili non sono legati a una scheda ma a una firma di rete (gateway MAC / SSID). I dati del profilo Wi-Fi (tipo di autenticazione e cifratura, SSID trasmesso, chiave) stanno in XML sotto `ProgramData\Microsoft\Wlansvc\Profiles`, non nel registro: questo parser non li legge (v. non fatto).

## USB Devices (registro-sistema)

Sorgente: SYSTEM `Enum\USBSTOR`, `Enum\USB`, `Enum\SCSI` (dischi), proprietà `{83da6326-97a6-4088-9453-a1923f573b29}`: 0064 installazione, 0065 prima installazione, 0066 ultimo arrivo, 0067 ultima rimozione, 000A istanza genitore.
Trappole: la "data di ultima connessione" dello strumento di riferimento per un disco USBSTOR è l'ultima scrittura della chiave dell'istanza genitore in `Enum\USB`; il nostro valore segue la stessa regola. Le date 0066/0067 esistono solo da Windows 8. Il numero di serie con `&0` finale indica che il dispositivo non ne ha uno proprio.

## Default Browser, BAM/DAM, Profili utente (registro-sistema)

- Default Browser: NTUSER `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice\ProgId` mappato a un nome. Se manca UserChoice (mai scelto) non c'è hit.
- BAM/DAM (nostro): SYSTEM `Services\bam\State\UserSettings\<SID>` e `dam`. Ogni valore è un percorso di eseguibile con un FILETIME di 8 byte: l'ultima esecuzione, per utente. Windows 10 1709 e successivi. I dati scompaiono al riavvio o dopo pochi giorni. Non copre tutti gli avvii.
- Profili utente (nostro): SOFTWARE `Microsoft\Windows NT\CurrentVersion\ProfileList`: SID, cartella del profilo, ultimo caricamento/scaricamento. Prova che un account ha fatto accesso interattivo anche se il SAM è stato manipolato.

## Installed Programs / Installed Microsoft Programs (registro-programmi)

Sorgenti: SOFTWARE `Microsoft\Windows\CurrentVersion\Uninstall` e `WOW6432Node\…\Uninstall` (solo chiavi con `DisplayName`); NTUSER `Software\Microsoft\Windows\CurrentVersion\Uninstall` (installazioni per utente); pacchetti Appx/MSIX in SOFTWARE `Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages`.
Instradamento: come lo strumento di riferimento, se l'editore (o il prefisso del pacchetto) comincia per "Microsoft" il hit va in "Installed Microsoft Programs", altrimenti in "Installed Programs".
Trappole:
- `EstimatedSize` è in **KiB**. Lo strumento di riferimento lo scrive tale e quale nel campo "Install Size (Bytes)": noi moltiplichiamo per 1024 e teniamo il grezzo in `Dimensione stimata (KiB, grezza)`.
- `InstallDate` è solo una data (AAAAMMGG): si tratta come mezzanotte UTC. La data della chiave `Key Last Updated` è più affidabile per "ultima modifica", non per "installato il".
- `InstallSource` dice da dove è stato lanciato l'installatore (cartella Download, una chiavetta…): spesso la traccia migliore dell'origine.
- Appx: un pacchetto compare per ogni architettura/risorsa. Escludiamo i pacchetti di sole risorse (`_neutral_split.…`). Lo strumento di riferimento ne riporta un sottoinsieme che non si ricostruisce dal registro (73 su 230 nel disco di prova) e per alcuni scrive il nome visualizzato del manifest o un riferimento `@{…?ms-resource://…}`: la differenza è attesa, non è un errore nostro.
- Programmi installati senza voce Uninstall o portabili non compaiono: per quelli servono Prefetch, Amcache, BAM.

## File Associations (registro-programmi)

Sorgente: SOFTWARE `Classes\<ProgID>\shell\<verbo>\command` e `UsrClass.dat` (`<ProgID>\shell\<verbo>\command`) di ogni utente. Un hit per verbo. `File Type` = ProgID; `Registry Key Modified` = ultima scrittura della chiave `command`; in più `Verbo`, `Descrizione del tipo`, estensioni che puntano al ProgID, ambito (macchina/utente).
Significato: che cosa si avvia quando si apre un tipo di file. Persistenza classica: un verbo `open` di `exefile`/`txtfile` ridirezionato, o un ProgID per utente in `UsrClass.dat` che sovrascrive quello di macchina.
Trappole: per i comandi con `rundll32` lo strumento di riferimento scrive in `File Name` "rundll32.exe, dfshim.dll" (anche l'ordine inverso in alcuni casi: differenza di ordine, non di contenuto). I verbi con `DelegateExecute` non hanno il valore predefinito e non sono riportati.

## System Services (registro-persistenza)

Sorgente: SYSTEM `ControlSet\Services\<nome>` con `ImagePath`. Campi: tipo, avvio, gruppo, nome visualizzato, dipendenze, account, descrizione, `Service Details` (altri valori, i binari omessi), `Hosted`/`Hosted Service`/`Hosted Service Parameters` (da `Parameters\ServiceDll`), `Error Control`, `Tag`, ultima scrittura della chiave.
Trappole:
- In lo strumento di riferimento "Service Name" è il **nome del file** dell'ImagePath (`svchost.exe`), non il nome del servizio. Da noi `Service Name` è il nome della chiave e il file sta in `File Name`.
- `Service Location` = percorso dell'eseguibile senza virgolette né argomenti (come lo strumento di riferimento). Per un percorso non quotato con spazi lo strumento di riferimento si ferma al primo spazio (`\??\c:\program`), noi teniamo il percorso fino all'estensione.
- Tipi 80/96 (servizi per utente) e 272/288 (interattivi): Lo strumento di riferimento li lascia "(not parsed)", noi li decodifichiamo.
- Il servizio a ritardo (`DelayedAutostart`) risulta "Automatic": noi aggiungiamo `Avvio ritardato`.
- Un servizio malevolo ha spesso un `ImagePath` in `%ProgramData%`, `Temp`, o un `svchost` con `ServiceDll` anomala. Si confrontano la data della chiave e l'avvio.
- `Hosted`: Lo strumento di riferimento dice "No" per `lsass.exe` anche con un `ServiceDll`; noi "Yes".

## AutoRun Items (registro-persistenza)

Sedici sottotipi nel campo `Type` (nomi dello strumento di riferimento): Run, RunOnce, AppInit_DLLs, BootExecute, Userinit, Driver, Winsock provider, Shell Service Objects, Credential providers, Credential provider filters, Browser Helper Object, Context menu handler, Property menu handler, Shell icon overlay, Protocol handler, Active Setup installed components. Nostro: `Winlogon Shell`.
Sorgenti: SOFTWARE (anche `WOW6432Node`) e NTUSER per Run/RunOnce/AppInit; SYSTEM `Session Manager` (BootExecute), `Services\WinSock2\…\NameSpace_Catalog5` e `Control\Print\Monitors`. I gestori basati su CLSID si risolvono in `Classes\CLSID\<clsid>\InprocServer32`: per i menu contestuali, le Shell Service Objects, le proprietà e gli overlay un solo risultato (si preferisce `WOW6432Node`, come lo strumento di riferimento); per credential provider e protocol handler uno per ramo.
Campi nostri: `Chiave di origine`, `Nome del valore o del gestore`, `Hive`, `Utente (NTUSER.DAT)`, `Architettura`. `Registry Key Modified` è la scrittura della chiave del server COM per i gestori CLSID, della chiave di avvio per gli altri.
Trappole: AppInit_DLLs ha effetto solo se `LoadAppInit_DLLs` = 1 (e con Secure Boot non carica); lo strumento di riferimento emette un hit anche quando è vuoto, noi no. `Userinit` normale è `userinit.exe,`: ogni altra cosa dopo la virgola è sospetta. I Browser Helper Object e i gestori di menu sono estensioni caricate in Esplora/IE: lì si nascondono i malware di vecchia generazione. L'`Enabled` degli Active Setup è il valore `Enabled` della chiave quando c'è.

## Startup Items (registro-persistenza, solo la parte SOFTWARE)

Run/RunOnce di SOFTWARE. Le voci degli hive utente le scrive `registro_utente.py` (stesso tipo e campi). Campi lo strumento di riferimento: `Program Name` = nome del valore, `Path` = riga di comando intera, `Last Modified` = ultima scrittura della chiave (non del valore), `Type`. Le voci delle cartelle Startup sono di `collegamenti.py`.

## Known DLLs (registro-persistenza)

Sorgente: SYSTEM `Control\Session Manager\KnownDLLs`: i valori (esclusi `DllDirectory`, `DllDirectory32`) sono DLL che Windows carica sempre da System32, ignorando la cartella dell'applicazione. `DLL Directory`/`DLL Directory32` sono compilati da noi (lo strumento di riferimento li lascia vuoti). Una DLL assente dall'elenco è invece soggetta a dirottamento dell'ordine di ricerca.

## Shim Cache (registro-persistenza)

Sorgente: SYSTEM `Control\Session Manager\AppCompatCache\AppCompatCache` (Windows 10/11: voci `10ts`; Windows 7/2008 R2: firma 0xBADC0FEE). Win8/8.1/XP/Vista: formato non supportato, avviso nell'errore, nessun hit.
Trappole importanti:
- "Key Last Updated" dello strumento di riferimento (e quindi anche il nostro campo, per poter confrontare) è la data di **modifica dell'eseguibile**, non la data della chiave. La data vera della chiave (di norma l'ultimo spegnimento) è in `Ultima scrittura della chiave AppCompatCache`.
- La presenza di un file nella cache dice che Windows l'ha esaminato (anche solo visto in Esplora), NON che è stato eseguito. Sui Windows 7 il bit di esecuzione è un indizio. Su 10/11 non c'è l'ora di esecuzione né la dimensione.
- La cache vive in memoria e si scrive nel registro allo spegnimento: l'hive di un computer spento male non contiene le ultime voci. Posizione 0 = la più recente.
- Le voci sono al massimo 1024 (Win10): le più vecchie escono.

## Differenze di conteggio sul disco di prova

Registrate in `sviluppo-skill/esiti/registro-sistema.md` (dati reali, fuori dal repository).

## Installazione dispositivi (parser `setupapi`)

`Windows/INF/setupapi*.log` (e `setupapi.dev.log`): un hit per sezione `>>>  [Titolo]` con operazione, dispositivo o INF, inizio e fine, esito e riga `cmd:`. La prima comparsa di una chiavetta o di un disco nel log è la prima volta che Windows l'ha installato su quella macchina (da incrociare con "USB Devices"). **Trappola**: le date del log sono in ora locale (non UTC): si convertono con il fuso della macchina ricavato dal registro (`richiede_fuso`); senza fuso restano testo e fuori dalla timeline. Le righe interne alla sezione (INF scelto, file copiati) non sono interpretate; una sezione senza chiusura (log troncato o ruotato) esiste comunque, senza fine né esito. Il modello d'ingresso legge tutti i `setupapi*.log` della cartella (anche `setupapi.offline*.log`, `setupapi.setup.log`).
