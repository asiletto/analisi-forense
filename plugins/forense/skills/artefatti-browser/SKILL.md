---
name: artefatti-browser
description: Dice quali artefatti dei browser Chromium (Google Chrome e Microsoft Edge) e di Firefox/Tor Browser il plugin sa leggere da un disco Windows o Linux, da quale file nascono, come si interrogano e quali trappole hanno (password e cookie cifrati decifrati con la catena DPAPI quando c'è la password di logon e il materiale di sistema, cache in copie shadow, date WebKit). Usala quando devi rispondere a una domanda d'indagine sul web di un caso già elaborato (quali siti visitati, che cosa scaricato, quali ricerche, quali password salvate, cookie, cache, schede aperte, dati sincronizzati), capire un campo di un hit o un errore di un parser, lanciare un parser browser su file già estratti, o aggiungere/estendere un parser. Per elaborare un disco intero usa /forense:elabora-disco-windows.
compatibility: Richiede uv; le dipendenze Python si installano al primo lancio (serve la rete). credenziali-browser e sqlite-browser (decifratura dei cookie) usano pycryptodome e regipy; gli altri sono senza dipendenze. flusso-browser legge direttamente dall'immagine con The Sleuth Kit (icat). macOS o Linux.
---

# Artefatti dei browser (Chrome, Edge, Firefox e Tor Browser)

Quattro parser leggono gli artefatti dei browser Chromium (Chrome ed Edge: stesso formato, cartelle `AppData/Local/Google/Chrome/User Data` e `AppData/Local/Microsoft/Edge/User Data`) e scrivono *hit* nel database `CASO/caso.db`. I nomi dei tipi e dei campi sono quelli dello strumento di riferimento, con prefisso `Chrome`/`Edge`; i campi e i tipi senza equivalente nello strumento di riferimento sono "campo nostro" e gruppo `Nostri`. Date in UTC dai timestamp WebKit (microsecondi dal 1601). Di norma li lancia `/forense:elabora-disco-windows`; questa pagina serve a scegliere il tipo per una domanda e a non cadere nelle trappole. Scheda completa dei campi: `references/browser.md`.

## Regole

- **Password: solo se decifrabili, e segrete.** `credenziali-browser` salva la password in chiaro **solo** quando riesce a decifrare la catena DPAPI (serve il segreto dell'utente: password di logon o hash NT dal SAM). Anche le password **v20/App-Bound** (Chrome/Edge recenti) sono decifrabili offline (parser 2.0): la catena usa SYSTEM+SECURITY, le master key di sistema S-1-5-18, i file SystemKeys e la chiave app-bound; per l'utente serve la password di logon. Se un anello manca il motivo è dichiarato in `Stato decifratura` e la password non viene salvata. Gli hit con password decifrata hanno l'etichetta `sensibile`. In un repository pubblico non deve finire alcun valore reale.
- **Cookie: stesso principio.** `sqlite-browser` decifra i valori cifrati (v10/v11, v20/App-Bound, blob DPAPI) con la stessa catena di `credenziali-browser` (modulo condiviso `lib/dpapi.py`). Il valore decifrato va nel campo `Value` solo se la decifratura riesce (etichetta `sensibile`); altrimenti `Value` resta vuoto e `Stato decifratura` dice il motivo. La preparazione del materiale parte solo se un file `Cookies` ha valori cifrati, una volta per profilo.
- **File ostili letti in flusso.** Cache, Local/Session Storage, IndexedDB, Sync Data e sessioni SNSS contengono contenuti di pagine: `flusso-browser` li legge dall'immagine con icat, in memoria, e scrive solo metadati, URL, intestazioni HTTP, dimensioni e **hash del corpo**. Il corpo delle risposte non viene mai scritto su disco né nel database. Local State, Bookmarks, Preferences e le master key DPAPI non sono di un tipo estraibile: si leggono anch'essi in flusso.
- **Copie shadow.** I parser SQLite e credenziali girano sul volume vivo e su ogni copia shadow (hit con `recuperato = 1`). `flusso-browser` gira **solo sul volume vivo** (`copia_shadow IS NULL`): la cache nelle VSS non viene riletta (differenza voluta; spiega conteggi di cache più bassi dello strumento di riferimento se lo strumento di riferimento include le VSS).
- **WAL.** I database SQLite con un `-wal` non ancora unito vengono copiati con il loro `-wal`/`-shm` in una cartella temporanea del caso e aperti con le modifiche applicate (avviso registrato), così gli hit includono le righe non ancora scritte nel file principale.
- **Il database è un indice, non la prova.** Ogni fatto va riverificato sull'evidenza (`cerca.py --caso CASO hit N`). Gli hit descrivono account e dispositivi, non persone.

## Parser disponibili

| Parser | Tipi prodotti (prefisso Chrome/Edge) | Fonte | In flusso |
|---|---|---|---|
| `sqlite-browser` | Web History, Web Visits, Downloads, Keyword Search Terms, Cookies (valori cifrati decifrati), Autofill, Autofill Profiles, FavIcons, Top Sites, Shortcuts, Network Action Predictor | `History`, `Web Data`, `Cookies`, `Favicons`, `Top Sites`, `Shortcuts`, `Network Action Predictor` (SQLite, estratti); su Android (partizione `/data`) anche `com.android.chrome`, `com.chrome.beta`, `com.microsoft.emmx` (`app_chrome/Default`) e **Samsung Internet** `com.sec.android.app.sbrowser[.beta]` (`app_sbrowser/Default`, Chromium: tipi `Samsung Internet Web History`, ...) | parziale (Local State, master key DPAPI e SystemKeys, solo per decifrare i cookie) |
| `credenziali-browser` | Logins; Passwords and Tokens (decifrate, anche v20/App-Bound) | `Login Data`, `Login Data For Account` (+ `Local State`, master key DPAPI e file SystemKeys in flusso; SAM/SYSTEM/SECURITY estratti) | parziale |
| `flusso-browser` | Cache Records, Local Storage, Session Storage, IndexedDB, Sync Data, Sessioni | cache blockfile (`data_*`, `f_*`), LevelDB (Local/Session Storage, IndexedDB, Sync Data), SNSS (`Sessions/Session_*`, `Tabs_*`) | sì |
| `firefox` | Firefox Web History, Web Visits, Bookmarks, Downloads, Cookies, Form History, FavIcons, Logins, Sessioni | `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`, `favicons.sqlite` (SQLite), `logins.json`, `sessionstore.js`/`.jsonlz4`, `sessionstore-backups/*` (JSON/mozlz4) di profili Windows (`AppData/Roaming/Mozilla/Firefox/Profiles`), Linux (`~/.mozilla/firefox`, snap, flatpak) e Tor Browser (`TorBrowser/Data/Browser/profile.default`) e, su Android, **Firefox** (`org.mozilla.firefox`, `org.mozilla.firefox_beta`, `org.mozilla.fenix`: `files/mozilla/<profilo>/` più `databases/places.sqlite` e `files/places.sqlite` delle versioni Fenix; campo `Browser` = `Firefox Android`) | no |
| `webcache` (IE/Edge legacy) | vedi `references/browser.md` | `WebCacheV01.dat` (ESE) | — |

Elenco e stato: `uv run ${CLAUDE_PLUGIN_ROOT}/skills/elabora-disco-windows/scripts/elabora.py --caso CASO --elenca`.

## Domanda d'indagine, tipo, interrogazione

`S` = `${CLAUDE_PLUGIN_ROOT}/skills/elabora-disco-windows/scripts`. Sostituire i nomi d'esempio.

| Domanda | Tipi da guardare | Interrogazione |
|---|---|---|
| Quali siti ha visitato e quando? | Chrome/Edge Web History, Web Visits (catena di reindirizzamenti, tipo di transizione) | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Web History' ORDER BY 1 LIMIT 100"` |
| Che cosa ha scaricato? | Chrome/Edge Downloads (URL, percorso, stato, dimensione) | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Downloads'"` |
| Quali ricerche ha fatto? | Chrome/Edge Keyword Search Terms | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Keyword Search Terms'"` |
| Firefox/Tor Browser: siti visitati, segnalibri, download, moduli, schede aperte? | Firefox Web History/Web Visits (campo `Transition Type`), Bookmarks, Downloads, Form History, Sessioni (campo `Stato`: Aperta/Chiusa) | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE 'Firefox %'"` (campo `Browser`: Firefox o Tor Browser) |
| Quali password sono salvate? Decifrabili? | Chrome/Edge Logins (campo `Cifratura` e `Stato decifratura`), Passwords and Tokens | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Logins'"` |
| Quali cookie? Valori decifrabili? | Chrome/Edge Cookies (host, scadenza, flag; `Value` se in chiaro o decifrato, `Cifratura` e `Stato decifratura`) | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Cookies' LIMIT 100"` |
| Che cosa c'è in cache (URL, tipo, hash)? | Chrome/Edge Cache Records | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Cache Records' LIMIT 100"` |
| Schede aperte / sessione ripristinabile? | Chrome/Edge Sessioni (Tabs/Session) | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Sessioni'"` |
| Dispositivi e schede sincronizzati? | Chrome/Edge Sync Data | `uv run S/cerca.py --caso CASO sql "SELECT campi FROM v_hit WHERE artefatto LIKE '%Sync Data'"` |

## Trappole principali

- **Web Visits vs lo strumento di riferimento.** Riportiamo ogni riga della tabella `visits` (forense). Lo strumento di riferimento collassa alcuni reindirizzamenti che puntano allo stesso URL/istante del genitore: perciò possiamo avere qualche visita in più (differenza spiegata, non corretta).
- **Cookie cifrati.** Il valore dei cookie moderni è cifrato (prefisso v10/v11/v20 o blob DPAPI): `sqlite-browser` lo decifra con la catena DPAPI (v10/v11 con la chiave AES utente, v20/App-Bound con il materiale di sistema) e lo salva nel campo `Value` con etichetta `sensibile`. Il chiaro delle v20 porta 32 byte di hash del dominio davanti al valore: tolti dal parser. Se la catena non si sblocca (manca la password di logon o il materiale di sistema), `Value` resta vuoto, `Cifratura` dà il prefisso e `Stato decifratura` il motivo: non è un errore.
- **Password v20/App-Bound.** Decifrabili offline (parser 2.0) ma serve la **password di logon** dell'utente, non solo l'hash NT: dopo un cambio password remoto le master key utente si sbloccano solo con HMAC-SHA1 della password nuova. Se manca materiale (SYSTEM+SECURITY, master key di sistema S-1-5-18, file SystemKeys), lo stato dichiara l'anello mancante: non è un errore.
- **Cache solo del volume vivo.** `flusso-browser` salta le copie shadow: se un confronto con lo strumento di riferimento mostra molti meno Cache Records, controllare se lo strumento di riferimento ha incluso le VSS.
- **Date WebKit.** I timestamp sono in microsecondi dal 1601 (UTC): convertiti con `tempo.da_webkit`. Un valore 0 o fuori scala diventa vuoto.

## Lanciare un parser da solo

```
uv run ${CLAUDE_SKILL_DIR}/scripts/firefox.py --caso CASO --ingresso CASO/estratti/P3     # anche una cartella di profilo o un file solo
uv run ${CLAUDE_SKILL_DIR}/scripts/sqlite_browser.py --caso CASO --ingresso CASO/estratti/P3 [--password PW | --hash-nt HEX] [--sid SID]
uv run ${CLAUDE_SKILL_DIR}/scripts/credenziali_browser.py --caso CASO --ingresso CASO/estratti/P3 [--password PW | --hash-nt HEX] [--sid SID]
uv run ${CLAUDE_SKILL_DIR}/scripts/flusso_browser.py --caso CASO [--partizione P3] [--minuti 15 --riprendi] [--conta] [--senza-cache]
```

`flusso-browser` lavora a passate: lanciarlo con `--minuti` e `--riprendi` finché il riepilogo dice `completo = true`.

## Limiti dichiarati

- Firefox (`firefox`): nome utente e password di `logins.json` sono cifrati (NSS) e non vengono letti: si riportano sito, nomi dei campi HTML, date e numero di usi (campo `Credenziali`). Dei cookie non si legge mai il valore (la colonna `value` non è nella SELECT). I nomi dei tipi `Firefox …` sono costruiti sul modello di quelli di Chrome e non sono verificati contro lo strumento di riferimento (non sono in `tipi-riferimento.tsv`). Un download è una riga per URL (Firefox tiene una sola annotazione per URL). `downloads.json`, `signons.sqlite`, i dati dei moduli e i cookie dentro le sessioni, cache e storage di Firefox non sono letti. I file JSON/mozlz4 (accessi, sessioni) vengono letti solo se l'estrazione li porta in `estratti/`; `places.sqlite` con `-wal` si legge con il WAL come per Chromium. mozlz4 si decomprime con un decodificatore LZ4 interno (nessuna dipendenza). Il parser non riconosce Brave, Opera e altri: Brave, Opera e altri Chromium funzionano se le cartelle hanno la stessa struttura ma non sono riconosciuti per nome.
- Password v20/App-Bound: decifrate solo con la catena completa (password di logon + SYSTEM/SECURITY + master key di sistema + SystemKeys); altrimenti dichiarate con il motivo (vedi sopra).
- Cookie v20/App-Bound di Edge: Edge proteggere la chiave del browser con un formato app-bound diverso da quello di Chrome (non gestito); il cookie resta dichiarato non decifrabile con il motivo in `Stato decifratura`. I cookie v10/v11 e i blob DPAPI di Edge si decifrano come quelli di Chrome.
- IndexedDB e Sync Data: valori V8/protobuf non deserializzati per intero; si riportano URL e stringhe leggibili (tipi `Nostri` o campo marcato).
- SNSS: decodifica delle navigazioni delle schede (UpdateTabNavigation); non ogni comando di sessione.
- Il corpo delle risposte in cache non viene decompresso (brotli/zstd) né salvato: se ne riporta solo l'hash del corpo grezzo.

## Aggiungere/estendere un parser

Regole e API: `lib/CONTRATTO-PARSER.md`. Una voce in `parser.toml`; scrivere nel database solo con `lib/casodb.py`; nomi dello strumento di riferimento da `tipi-riferimento.tsv`; date UTC con `lib/tempo.py`; una prova sintetica che passa (`prove/`), senza dati reali.
- Android: Samsung Internet e Firefox per Android sono aggiunti solo con i percorsi in `parser.toml`, senza codice nuovo (stessi database e stesse colonne, lette con `PRAGMA table_info`). Non verificati su un telefono reale: lo schema Samsung può avere tabelle in più (non lette) e i profili Fenix non hanno `logins.json` né sessioni leggibili. Focus, Klar, Brave e Opera su Android non sono nei modelli. L'orchestratore `elabora-android.py` (skill `artefatti-android`) lancia `sqlite-browser` e `firefox` sull'acquisizione.
