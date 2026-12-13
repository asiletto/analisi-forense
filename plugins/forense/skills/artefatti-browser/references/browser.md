# Scheda: artefatti dei browser Chromium (Chrome ed Edge)

Campi, differenze dallo strumento di riferimento e trappole dei quattro parser. Chrome ed Edge condividono il formato
Chromium: i parser riconoscono il browser dal percorso (`/Google/Chrome/` vs `/Microsoft/Edge/`) e usano lo
stesso codice con prefisso `Chrome`/`Edge` nei nomi dei tipi. Date in UTC dai timestamp WebKit (microsecondi
dal 1601, `tempo.da_webkit`) o Unix dove indicato.

## Dove stanno i file

```
Users/<utente>/AppData/Local/Google/Chrome/User Data/<profilo>/     profilo: Default, Profile 1, ...
Users/<utente>/AppData/Local/Microsoft/Edge/User Data/<profilo>/
  History, Web Data, Favicons, Top Sites, Shortcuts, Network Action Predictor   SQLite  -> sqlite-browser
  Network/Cookies (o Cookies)                                                   SQLite  -> sqlite-browser
  Login Data, Login Data For Account                                            SQLite  -> credenziali-browser
  Cache/Cache_Data/{index,data_0..3,f_*}  Code Cache/  GPUCache/  ...  blockfile -> flusso-browser
  Local Storage/leveldb/, Session Storage/, IndexedDB/, Sync Data/   LevelDB    -> flusso-browser
  Sessions/{Session_*,Tabs_*}                                        SNSS       -> flusso-browser
User Data/Local State                                               JSON (in flusso): chiave AES cifrata DPAPI
                                                                    e chiave app-bound (v20) dei cookie e delle password
```

## sqlite-browser

Legge i database SQLite dei profili (estratti in `estratti/`; i `-wal` vengono uniti in una copia temporanea
del caso, con avviso). Tipi (prefisso Chrome/Edge): **Web History** (da `History.urls`), **Web Visits**
(`History.visits`: tipo di transizione, durata, `from_visit` per la catena di reindirizzamenti), **Downloads**
(`downloads`: URL, percorso, stato, dimensione, ricevuti/attesi, opened), **Keyword Search Terms**
(`keyword_search_terms`), **Cookies** (`cookies`: host, nome, scadenza, flag secure/httponly; `Value` se in chiaro o
decifrato), **Autofill** e **Autofill Profiles** (`Web Data`), **FavIcons** (`Favicons`), **Top Sites**, **Shortcuts**,
**Network Action Predictor** (tipo `Nostri`).

**Decifratura dei cookie** (parser 2.0). I valori cifrati (colonna `encrypted_value`) si decifrano con la catena
DPAPI di `lib/dpapi.py`, la stessa di `credenziali-browser`: **v10/v11** con la chiave AES dell'utente (Local State +
master key DPAPI, sbloccata con la password di logon o l'hash NT), **v20/App-Bound** con la chiave del browser
(SYSTEM+SECURITY ausiliari -> bootkey/chiave LSA/DPAPI_SYSTEM -> master key di sistema S-1-5-18 -> APPB di Local
State -> chiavi KSP dai SystemKeys per i livelli 3/4), **blob DPAPI** (prefisso `DPAPI` o blob grezzo) con le master
key dell'utente. Il chiaro delle v20 porta 32 byte di hash del dominio davanti al valore: tolti dal parser. Il
valore decifrato è SENSIBILE: campo `Value` con etichetta `sensibile`; se non si decifra, `Value` resta vuoto e il
campo `Stato decifratura` dichiara il motivo (non è un errore). La preparazione parte solo se un file `Cookies` ha
valori cifrati, una volta per profilo (cartella User Data) e una volta sola per il materiale di sistema. Opzioni
`--password`/`--hash-nt`/`--sid`/`--rid` come `credenziali-browser`; la password può stare nel caso (chiave
`password_utente`). La nota dell'esecuzione riassume: `cookie cifrati: N; decifrati: M; non decifrati: R (motivo)`.

Trappole e differenze dallo strumento di riferimento:
- **Web Visits +1/+2.** Riportiamo ogni riga di `visits`. Lo strumento di riferimento collassa i reindirizzamenti che atterrano sullo
  stesso URL e istante del genitore (self-redirect): su questo caso Chrome +1 (visita 147, SERVER_REDIRECT da 146
  con lo stesso `visit_time`), Edge +2. Differenza voluta: la riga grezza è forense, non la correggiamo.
- **Cookie cifrati.** I cookie v10/v11 e v20 di Chrome si decifrano (vedi sopra); il formato app-bound di Edge è
  diverso da quello di Chrome e non è gestito: i cookie v20 di Edge restano dichiarati non decifrabili, con il
  motivo in `Stato decifratura`. Il conteggio dei cookie non cambia per la decifratura.
- **State/Opened dei download** mappati ai testi dello strumento di riferimento ("Download Complete", "Yes"/"No", ...).
- Tipo di transizione mappato con i nomi Chromium (LINK, TYPED, RELOAD, ...) in `transizione_testo`.

## credenziali-browser

Legge `Login Data` e `Login Data For Account` (SQLite estratti). Per decifrare serve la **catena DPAPI**:
`Local State` (JSON, letto in flusso) contiene `os_crypt.encrypted_key` = chiave AES protetta dalla DPAPI
dell'utente; la master key utente sta in `Users/<u>/AppData/Roaming/Microsoft/Protect/<SID>/<guid>` (letta in
flusso); per sbloccarla serve il segreto dell'utente (password di logon, oppure hash NT ricavato da SAM+SYSTEM).

Decifratura implementata in puro Python (dipendenze `pycryptodome`, `regipy`):
- **Master key DPAPI**: SHA1(password UTF-16) -> HMAC-SHA1 con SID -> derivazione di Windows (NON PBKDF2 RFC:
  XOR iterato degli HMAC) -> AES-256-CBC, con verifica HMAC (la chiave si sblocca solo se la firma torna).
- **Blob DPAPI**: chiave di sessione SHA-1 della master key + HMAC, due varianti della firma (tipo 1/2), AES-CBC.
- **Password v10/v11**: `v10`/`v11` + nonce(12) + ciphertext + tag(16), AES-256-GCM con la chiave AES.
- **Password v20/App-Bound**: catena di sistema completa (vedi sotto).
- **Hash NT da SAM**: bootkey dai nomi di classe di `SYSTEM\...\Lsa\{JD,Skew1,GBG,Data}`; hashed bootkey (RC4 o
  AES, a volte del primo byte della Key0); dal valore `V` dell'utente (offset dell'hash NT a 0xA8/0xAC) AES-CBC + DES con le chiavi derivate dal RID.

Tipi: **Chrome/Edge Logins** (URL, utente, `Cifratura`=prefisso, `Stato decifratura`, date; `Password` solo se
decifrata), **Passwords and Tokens** (hit derivato per ogni credenziale decifrata). Gli hit con password in chiaro
hanno l'etichetta `sensibile`.

Trappole e differenze:
- **v20/App-Bound: decifrabile offline (parser 2.0).** Chrome/Edge recenti proteggono la chiave del browser con
  il servizio App-Bound. La catena è implementata interamente offline: SYSTEM+SECURITY ausiliari (estratti)
  -> bootkey e chiave LSA -> segreto `DPAPI_SYSTEM` (MachineKey/UserKey) -> master key di sistema
  `Windows/System32/Microsoft/Protect/S-1-5-18[/User]` -> `os_crypt.app_bound_encrypted_key` (APPB) nei due
  livelli (blob di sistema -> blob utente -> framing) -> chiave KSP dai file
  `ProgramData/Microsoft/Crypto/SystemKeys/*` (livelli 3/4) -> chiave del browser; la verifica del tag GCM
  sceglie la variante giusta. Per sbloccare le master key utente serve la **password di logon**: la derivazione
  usa HMAC-SHA1 della password, non l'hash NT (dopo un cambio password remoto l'hash NT può non bastare).
  Se manca un anello (materiale di sistema, segreto dell'utente, file SystemKeys) il motivo esatto è dichiarato
  in `Stato decifratura` e la password non viene salvata. L'hash NT ricavato dal SAM resta utile per le v10/v11.
- **Segreti nel repository: mai.** Le password reali stanno solo in `caso.db` sotto `sviluppo-skill/`. Le prove
  usano credenziali sintetiche generate in codice (le costanti dei livelli v20 sono pubbliche, prese dal binario
  di Chrome).
- Opzioni: `--password`, `--hash-nt HEX`, `--sid`, `--rid` (default 1000); password e SID possono anche stare nel
  caso (chiavi `password_utente`, `sid_utente_browser`) e il SID si ricava da solo dalle cartella Protect.

## flusso-browser (in flusso dall'immagine)

Formati che contengono contenuti di pagine: letti con icat in memoria, **mai** su disco. Nel database solo
metadati, URL, intestazioni, dimensioni e **hash del corpo**. Gira solo sul volume vivo (non sulle copie shadow).

**Cache (blockfile)** -> Chrome/Edge **Cache Records**. Formato Chromium con `index`, `data_0..3`, `f_*`. Si legge
`data_1` (voci `EntryStore` da 256 byte: URL come chiave, data di inserimento, indirizzi dei flussi), lo stream 0
(intestazioni HTTP, pickle di `HttpResponseInfo`) e lo stream 1 (corpo, solo per l'hash). Campi: URL, File Type
(content-type), Content Size, Created, Last Modified (header), State, Server, Content Encoding, HTTP Status,
MD5/SHA1/SHA-256 del corpo, File Name.

**Local Storage / Session Storage (LevelDB)** -> Chrome/Edge **Local Storage** (lo strumento di riferimento) e **Session Storage**
(`Nostri`). Chiave `_<origin>\x00[<0x01>]<key>`, valore con prefisso 0x00=UTF-16LE / 0x01=Latin-1. Campi: Key,
Domain, Value, Sequence Number, State (vivo/cancellato). Si saltano `VERSION` e le righe `META:`.

**IndexedDB (LevelDB)** -> Chrome/Edge **IndexedDB** (`Nostri`). I valori sono oggetti serializzati V8: non si
deserializzano, si riportano le stringhe leggibili (campo `Stringhe`) per record. Granularità diversa dallo strumento di riferimento
(che conta le voci degli object store), quindi è un tipo nostro, non confrontabile uno-a-uno con "IndexedDB Storage".

**Sync Data (LevelDB + protobuf)** -> Chrome/Edge **Sync Data** (lo strumento di riferimento). I numeri di campo dei protobuf di sync
variano tra versioni: non li interpretiamo; da ogni record estraiamo l'URL principale e le stringhe leggibili.
Un hit per record VIVO, tenendo per ogni chiave solo l'ultima versione (seq più alto).

**Sessioni (SNSS)** -> Chrome/Edge **Sessioni** (`Nostri`). File `Session_*`/`Tabs_*`: si decodificano i comandi
`UpdateTabNavigation` (tab id, indice, URL, titolo). Lo strumento di riferimento li divide in Current/Last Tabs/Session; noi un solo tipo.

Differenze dallo strumento di riferimento (caso di prova):
- **Cache Records**: Chrome 12314 vs 12222 (+92), Edge 2591 vs 2588 (+3). Includiamo in "Cache Records" tutte le
  cartelle di cache blockfile (Cache_Data, Code Cache, GPUCache, Dawn*, Service Worker/CacheStorage); lo strumento di riferimento tiene
  "GPU Cache Records" (2) come tipo separato e non conta i Code Cache allo stesso modo. Differenza piccola e spiegata.
- **Local Storage**: 611 (Chrome) e 655 (Edge): identici allo strumento di riferimento.
- **Sync Data**: Lo strumento di riferimento deduplica per entità sincronizzata (Chrome 463). Noi deduplichiamo per chiave LevelDB viva;
  su più file `.log`/`.ldb` non sempre si uniscono le versioni superate, quindi il conteggio può superare quello dello strumento di riferimento (documentato). I record cancellati o superati non vengono emessi.
- **IndexedDB, Sessioni**: tipi/granularità nostri (vedi sopra); lo strumento di riferimento ha tipi analoghi ma con conteggi non
  direttamente confrontabili. SNSS è decodificato solo per `UpdateTabNavigation`: copre meno comandi dello strumento di riferimento.
- Il corpo in cache non viene decompresso (brotli/zstd) né salvato: se ne riporta solo l'hash del corpo grezzo.

## webcache (IE / Edge legacy)

`WebCacheV01.dat` (database ESE di Internet Explorer / Edge Legacy): cronologia, contenuti, aperture `file:///`.
Su questo caso dello strumento di riferimento non ha alcun record di *parsing* di WebCache (solo frammenti di carving: 21 Content, 39
Daily/Weekly, 27 Main History), segno che il file non c'è o non è interpretabile sul volume; vedi `esiti/browser.md`.

## Interrogazioni utili

```
# tutte le fonti web di un host
uv run S/cerca.py --caso CASO sql "SELECT artefatto, campi FROM v_hit WHERE campi LIKE '%esempio.org%' LIMIT 100"
# verifica di un hit sull'evidenza
uv run S/cerca.py --caso CASO hit 12345
```
