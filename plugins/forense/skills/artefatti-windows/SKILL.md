---
name: artefatti-windows
description: Dice quali artefatti di un disco Windows il plugin sa leggere, da quale file nascono, come si interrogano e quali trappole hanno (date locali che sono UTC e viceversa, Shim Cache, rumore degli eventi, stime). Usala quando devi rispondere a una domanda d'indagine su un caso già elaborato (che programma è stato eseguito, chi si è collegato, che cosa persiste, quali USB, quali file aperti o cancellati, rete, accesso remoto), capire un campo di un hit o un errore di un parser, lanciare un singolo parser su file già estratti (hive, .evtx, .pf, .lnk, SRUDB.dat) o aggiungere un parser. Per elaborare un disco intero dall'immagine usa /forense:elabora-disco-windows, che li lancia da solo.
compatibility: Richiede uv; le dipendenze Python dei parser si installano al primo lancio (serve la rete). Lavorano su file già estratti o, i parser in flusso, direttamente dall'immagine con The Sleuth Kit (mmls, fls, icat); l'estrazione è di /forense:elabora-disco-windows. macOS o Linux.
---

# Artefatti di Windows

Ogni parser è uno script che legge file di un disco Windows e scrive *hit* (un record con campi tipizzati, date UTC, file di origine e posizione) nel database del caso `CASO/caso.db`. I nomi dei tipi e dei campi sono quelli dello strumento di riferimento quando esistono; i tipi nostri hanno gruppo `Nostri`. Di norma non si lanciano a mano: li lancia `/forense:elabora-disco-windows` (`elabora.py`) leggendo `${CLAUDE_SKILL_DIR}/parser.toml`, sul volume vivo (ambito `P3`) e su ogni copia shadow (`P3-VSS<k>`, hit con `recuperato = 1`). Questa pagina serve a scegliere il tipo giusto per una domanda e a non cadere nelle trappole.

## Regole

- **Date UTC.** Le fonti in ora locale sono convertite con il fuso della macchina (letto dal registro) e marcate `data_locale = 1`; se il fuso non si ricava restano testo, fuori dalla timeline, con un avviso. Le date FAT degli elementi shell su NTFS sono UTC anche se lo strumento di riferimento le chiama "Local Time".
- **Segreti non salvati.** Hash delle password del SAM, chiavi Wi-Fi, chiave di prodotto di Windows: i parser scrivono solo "presente: sì/no". Lo strumento di riferimento le riporta in chiaro, noi no (differenza voluta).
- **File ostili.** Dall'immagine si estraggono solo file di sistema e testo/metadati riconosciuti per struttura (anche `$I` del Cestino, `.job`, `.url`, profili Wi-Fi XML, cronologia PowerShell): mai `$R`, eseguibili, script, archivi, documenti, media, pagine web. Documenti, media e cifrati si leggono **in flusso** (parser `documenti`, `media`, `cifrati`): il contenuto passa in memoria, non finisce su disco. Non estrarre a mano per darli a un parser.
- **Il database è un indice, non la prova.** Ogni fatto da mettere in una relazione va riverificato sull'evidenza: `cerca.py --caso CASO hit N` dà file, voce MFT e posizione. Un conteggio a zero non è un'assenza: guardare prima `cerca.py … stato` (errori, avvisi, file rifiutati, parser senza ingresso).
- Gli hit descrivono account, dispositivi e programmi, non persone.

## Parser disponibili

Ogni riga è una voce di `parser.toml`; "scheda" è il file in `references/` con campi, differenze dallo strumento di riferimento e trappole.

| Parser | Tipi prodotti | Fonte in Windows | Scheda |
|---|---|---|---|
| `prefetch` | Prefetch Files - Windows 8/10/11; Prefetch Files - Windows XP/Vista/7 | `Windows/Prefetch/*.pf` | in questa pagina (sotto) |
| `collegamenti` | LNK Files; Jump Lists; Startup Items (cartelle Startup) | `*.lnk`, Recent `Automatic/CustomDestinations` | `references/collegamenti-attivita.md` |
| `attivita-pianificate` | Scheduled Tasks | `Windows/System32/Tasks`, SysWOW64, `Windows/Tasks/*.job` | `references/collegamenti-attivita.md` |
| `app-sistema` | Windows Timeline Activity; Windows Notification Center; Windows Defender Logs (+ telemetria ed eventi del log); PCA; Internet Explorer Favorites; cronologia PowerShell; elementi recenti di Office | `ActivitiesCache.db`, `wpndatabase.db`, `MP*.log`, `Scans/History/Service/*.log`, `.url`, `*_history.txt`, Office `Recent/index.dat` | `references/collegamenti-attivita.md` |
| `pca` | Program Compatibility Assistant Records | `Windows/appcompat/pca/*.txt` | `references/registro-utente.md` |
| `registro-utente` | UserAssist; MUICache; MRU (RecentDocs, ComDlg32, Folder Access); Feature Usage; Typed URLs; Startup Items (Run/RunOnce); TypedPaths; WordWheelQuery; RunMRU; unità di rete; MountPoints2; Office; altri tipi nostri | `NTUSER.DAT`, `UsrClass.dat` (+ `.LOG1/.LOG2`) | `references/registro-utente.md` |
| `shellbags` | Shellbags | `NTUSER.DAT`, `UsrClass.dat` | `references/registro-utente.md` |
| `registro-sistema` | Operating System Information; Timezone Information; User Accounts - Windows; Network Interfaces; Network Profiles (con profili Wi-Fi XML); USB Devices; Default Browser; BAM/DAM; Profili utente | `SYSTEM`, `SOFTWARE`, `SAM`, Wlansvc | `references/registro-sistema.md` |
| `registro-programmi` | Installed Programs; Installed Microsoft Programs; File Associations | `SOFTWARE`, `NTUSER.DAT`, `UsrClass.dat` | `references/registro-sistema.md` |
| `registro-persistenza` | System Services; AutoRun Items; Startup Items; Known DLLs; Shim Cache | `SYSTEM`, `SOFTWARE`, `NTUSER.DAT` | `references/registro-sistema.md` |
| `setupapi` | Installazione dispositivi (setupapi) | `Windows/INF/setupapi*.log` | `references/registro-sistema.md` |
| `eventi` | Windows Event Logs e sotto-tipi (User, Service, Networking, PNP, System, Storage Device, Script); sotto-tipi nostri (RDP, privilegi, ...) | `winevt/Logs/*.evtx`, `Windows/SystemTemp/*.evtx` | `references/eventi.md` |
| `usn` | Journal USN | `$Extend/$UsnJrnl:$J` (+ `$MFT`) | `references/ntfs-sistema.md` |
| `logfile` | $LogFile Analysis | `$LogFile` | `references/ntfs-sistema.md` |
| `volume` | File System Information | `$MFT` | `references/ntfs-sistema.md` |
| `mft-residui` | MFT - Voci non allocate; MFT - Date discordanti | `$MFT` | `references/ntfs-sistema.md` |
| `srum` | SRUM - Uso della rete, Connessioni, Uso delle applicazioni, Energia, Cronologia, Utilizzo | `Windows/System32/sru/SRUDB.dat` (+ `SOFTWARE`) | `references/ntfs-sistema.md` |
| `amcache` | Amcache - File / Applicazioni / Driver | `Amcache.hve` | `references/ntfs-sistema.md` |
| `cestino` | Cestino | `$Recycle.Bin/<SID>/$I*` (+ `$MFT`) | `references/ntfs-sistema.md` |
| `documenti` (flusso) | Word, Excel, PowerPoint, PDF, RTF, Text Documents | file dell'immagine, ambito predefinito | `references/documenti-media-cifrati.md` |
| `media` (flusso) | Pictures; Videos; Audio | idem | `references/documenti-media-cifrati.md` |
| `cifrati` (flusso) | Encrypted Files; Encryption / Anti-forensics Tools | idem (+ esiti di registro e Prefetch); con molti file (>= 10000) prescreening in una passata sul volume con `fiwalk` + `img_cat`, anche per i membri di primo livello di `.gz`, `.zip` e `.tar` registrati da `archivi` (v1.2-1.3: su un server Linux erano centinaia di migliaia di `icat`; i membri cifrati di uno ZIP si esaminano sempre come prima) (opzionali: senza, si apre un `icat` per file; `--senza-schermo`, `--soglia-schermo`, `--verifica-schermo`) | `references/documenti-media-cifrati.md` |

Elenco aggiornato: `uv run ${CLAUDE_PLUGIN_ROOT}/skills/elabora-disco-windows/scripts/elabora.py --caso CASO --elenca`.

## Domanda d'indagine, tipo, interrogazione pronta

`S` = `${CLAUDE_PLUGIN_ROOT}/skills/elabora-disco-windows/scripts`. Sostituire i nomi d'esempio. Ogni risposta va letta con le trappole sotto e riverificata sull'evidenza.

| Domanda | Tipi da guardare | Interrogazione |
|---|---|---|
| Un programma è stato eseguito? Quando? | Prefetch, UserAssist, BAM/DAM, SRUM Uso delle applicazioni, Amcache, Windows Timeline, Shim Cache (solo presenza), eventi 4688 | `uv run S/cerca.py --caso CASO programma "esempio.exe"` (da tutte le fonti: vista `v_esecuzioni`) |
| Chi si è collegato e come? Quando si è spento? | Windows Event Logs - User Events (4624, 4625, 4634, 4648), System Events (6005/6006/1074 e 41), Timezone Information (Last Shutdown) | `uv run S/cerca.py --caso CASO sql "SELECT data_utc, evento, riepilogo FROM v_timeline_unica WHERE artefatto LIKE 'Windows Event Logs%' AND riepilogo LIKE '%4624%' ORDER BY data_us DESC LIMIT 50"` |
| Che cosa persiste all'avvio? | Startup Items, AutoRun Items, System Services, Scheduled Tasks, Known DLLs, `Windows/Tasks/*.job` | `uv run S/cerca.py --caso CASO sql "SELECT artefatto, campi FROM v_hit WHERE artefatto IN ('Startup Items','AutoRun Items','Scheduled Tasks') LIMIT 100"` |
| Quali USB sono state collegate? | USB Devices, Installazione dispositivi (setupapi), Storage Device Events, eventi PNP, MountPoints2, Shellbags (cartelle su unità rimovibili), LNK con volume rimovibile | `uv run S/cerca.py --caso CASO sql "SELECT artefatto, campi FROM v_hit WHERE artefatto IN ('USB Devices','Installazione dispositivi (setupapi)') LIMIT 100"` |
| Quali file ha aperto l'utente? | LNK Files, Jump Lists, MRU (RecentDocs, ComDlg32), Shellbags, Office - Documenti recenti, elementi recenti di Office | `uv run S/cerca.py --caso CASO percorso "Users mario Documents"` e `… sorgente "Users/mario/Recent/%"` |
| Che cosa è stato cancellato e quando? | Journal USN (FILE_DELETE), Cestino (`$I`: percorso originale, dimensione, data di cancellazione), `$MFT` non allocati, file cancellati in `sorgente` | `uv run S/cerca.py --caso CASO sql "SELECT data_utc, riepilogo FROM v_timeline_unica WHERE artefatto = 'Journal USN' AND riepilogo LIKE '%esempio%' ORDER BY data_us"` |
| Attività di rete e Wi-Fi? | Network Profiles, Network Interfaces, SRUM Uso e Connessioni di rete, eventi Networking, Typed URLs, unità di rete mappate | `uv run S/cerca.py --caso CASO sql "SELECT artefatto, campi FROM v_hit WHERE artefatto LIKE 'Network%' OR artefatto LIKE 'SRUM - %rete%' LIMIT 100"` |
| Accesso remoto (RDP, condivisioni)? | Eventi - Desktop remoto (RDP), 4624 tipo 10 o 3, MRU del client RDP, unità di rete, SRUM | `uv run S/cerca.py --caso CASO sql "SELECT data_utc, riepilogo FROM v_timeline_unica WHERE artefatto LIKE 'Eventi - Desktop remoto%' ORDER BY data_us LIMIT 100"` |
| Che cosa è successo in una finestra oraria? | tutti | `uv run S/cerca.py --caso CASO finestra 2024-03-05T09:30 2024-03-05T10:00` |
| File criptati, strumenti di cifratura, foto con GPS? | Encrypted Files, Encryption / Anti-forensics Tools, Pictures (EXIF, Latitude/Longitude) | `uv run S/cerca.py --caso CASO sql "SELECT artefatto, campi FROM v_hit WHERE artefatto IN ('Encrypted Files','Encryption / Anti-forensics Tools') LIMIT 100"` |

## Trappole principali (dalle schede)

- **"Local Time" che è UTC.** Nelle Shellbags le tre date "Local Time" (modifica, accesso, creazione) sono date FAT dell'elemento shell e su NTFS contengono UTC (coincidono con `$STANDARD_INFORMATION`, 0-2 s di arrotondamento FAT): non applicare il fuso. Lo stesso vale per gli elementi shell dentro LNK e jump list (le date proprie del LNK sono FILETIME UTC).
- **UTC che è locale.** Le date di `NetworkList` (SYSTEMTIME) e di `setupapi*.log` sono ora locale: convertite con il fuso della macchina; se il fuso è sbagliato, quelle date sono sbagliate. Un FILETIME di registro è sempre UTC.
- **Shim Cache.** "Key Last Updated" dello strumento di riferimento (e il nostro campo omonimo) è la data di modifica dell'eseguibile, non della chiave (quella è in "Ultima scrittura della chiave AppCompatCache"). La presenza nella cache dice che Windows ha visto il file, non che sia stato eseguito; la cache si scrive allo spegnimento (un hive di un PC spento male non ha le ultime voci).
- **Stime, non campi.** "First/Last Interaction" delle Shellbags e le date di una chiave MRU sono ricavate dalla ultima scrittura della chiave genitore/del nodo: un elenco MRU ha una sola data (quando è entrata la voce in testa). Per le date vere usare i campi "Scrittura chiave …".
- **MFT Record Number delle Shellbags** è quello del momento della visita: la voce può essere stata riusata; confrontare anche la sequenza.
- **Prefetch.** Prova l'esecuzione, non l'utente; un `.pf` assente non prova il contrario. "Application Run Count" può superare il numero di date (al più otto). Il nome è troncato a 29 caratteri. File `.pf` di copie shadow scritti a metà sono rifiutati.
- **Rumore degli eventi.** Un solo provider ripetitivo può essere quasi metà degli hit (vedi la query in `references/eventi.md`): escluderlo nelle interrogazioni. Un 4672 o un 4798 sono ordinari. I messaggi localizzati non sono salvati.
- **Falsi positivi.** Un hit di MUICache, Shim Cache o Amcache dice che il file esisteva o è stato visto, non che sia stato eseguito. Un `.url` o un `.lnk` in Recent prova l'apertura, non il contenuto. I `$I` del Cestino sono metadati: il file `$R` non si estrae.
- **Hash e firme di eseguibili.** I parser di registro non hanno il file: i campi (MD5, firma, emittente) restano vuoti.
- **Copie shadow.** Gli hit hanno `recuperato = 1`; un record uguale al vivo è marcato duplicato, non cancellato (`--solo-unici`). Le copie danno una versione per snapshot, non la storia dei blocchi: ciò che lo strumento di riferimento ricava per carving da quei blocchi qui non c'è.
- **Registro sporco.** I log di transazione sono riprodotti in memoria solo se più nuovi dell'hive (nota nell'esecuzione); l'hive su disco non è toccato.
- **Un utente è una cartella di profilo**: l'hive di Default e quelli di servizio contano come utenti a sé; il SID dipende dagli hive trovati.

## Lanciare un parser da solo

```sh
uv run ${CLAUDE_SKILL_DIR}/scripts/prefetch.py --caso CASO --ingresso CASO/estratti/P3
uv run ${CLAUDE_SKILL_DIR}/scripts/prefetch.py --caso CASO --ingresso /una/cartella/di/file.pf --ambito "raccolta-1"
uv run ${CLAUDE_SKILL_DIR}/scripts/documenti.py --caso CASO --partizione P3 --minuti 8     # in flusso: nessun --ingresso
```

- `--caso`: cartella del caso (la crea `crea-caso.py`). `--ingresso`: cartella (di norma `CASO/estratti/P<n>`) o file, ripetibile; in una cartella il parser cerca i file con il nome giusto. `--copia-shadow N`: i file vengono dalla copia N (hit `recuperato`). `--ambito`: etichetta dell'esecuzione.
- Rilanciato con lo stesso ambito, un parser sostituisce i propri hit: nessun doppione. Su stdout esce **una** riga JSON (hit, errori, avvisi, durata). `--help` funziona anche a cache vuota.
- Parser in flusso: scelgono i file nella tabella `sorgente` (ambito predefinito: cartelle utente fuori da AppData, radici dei volumi, Cestino, cancellati recuperabili; si allarga con `--tutto-il-volume`, `--appdata`, `--modello`), si fermano dopo `--minuti` e si riprendono con `--riprendi` finché `completo` è true. L'orchestratore lo fa da solo.
- I parser con `richiede_fuso` (attività pianificate, setupapi) vogliono il fuso nel caso: lo scrive `registro-sistema` o `crea-caso.py --fuso`.

## Leggere gli hit del Prefetch

- **Application Name** è il nome nell'intestazione (29 caratteri); **Application Path** è il percorso completo tra i file caricati; **Percorso verificato con l'hash** = 1 dice che il calcolo coincide (0 è normale per svchost, dllhost: nell'hash entra la riga di comando).
- **Last Run … 8th Last Run**: ultime esecuzioni (una sola per XP, Vista e 7). **File Created** è la creazione del `.pf` (precisione del secondo): di norma pochi secondi dopo la prima esecuzione.
- **Volume Name / Serial Number / Created**: il volume da cui il programma è partito; un secondo volume indica un'altra unità (per esempio un disco esterno).

## Limiti dichiarati

- Solo Windows su NTFS; una partizione per volta.
- Nessun carving: ciò che lo strumento di riferimento ricava per carving (LNK, eventi `.evtx` da copie shadow e spazio non allocato, versioni intermedie di file) qui manca; le copie shadow sono aperte come volumi, non scandagliate a blocchi.
- Parser in flusso: nessun membro di archivio; formati Office/PDF e media letti solo per metadati e testo breve.
- Sistemi precedenti a Windows 7/10: Shim Cache di Win8/8.1/XP/Vista non supportata; Prefetch XP–7 supportato, il resto verificato solo con dati sintetici.
- I tipi derivati (ricerche dagli URL, identificatori) non sono ancora prodotti; `Defender`, Office `index.dat`, cronologia PowerShell e `.job` sono provati con file sintetici perché il disco di prova non li aveva (o non in forma completa).
- Le differenze con lo strumento di riferimento sono nelle schede; `collauda.py` le misura. Uno strumento di studio non sostituisce un prodotto certificato né la verifica dell'analista.

## Aggiungere un parser

Segui `${CLAUDE_PLUGIN_ROOT}/lib/CONTRATTO-PARSER.md` alla lettera: lo script in `scripts/`, una voce in `parser.toml`, una prova con dati sintetici in `prove/`, una riga nelle tabelle qui sopra e, se serve, una scheda in `references/`. Parser di riferimento: `scripts/prefetch.py` con `prove/prova_prefetch.py`; in flusso: `scripts/documenti.py`.

```sh
uv run ${CLAUDE_SKILL_DIR}/prove/prova_prefetch.py        # prova del parser di riferimento
uv run ${CLAUDE_PLUGIN_ROOT}/lib/prove/prova_lib.py       # prove della libreria comune
```
