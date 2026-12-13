---
name: artefatti-memoria
description: Elabora un dump di memoria RAM Windows o Linux (.mem, .raw, .vmem, LiME, ELF) con Volatility 3 e ne scrive processi (con righe di comando e processi terminati), connessioni di rete, servizi, regioni malfind, comandi bash, DLL caricate, handle, registro in memoria (hive, Run/RunOnce, UserAssist), file in cache, variabili d'ambiente, SID, moduli del kernel, file aperti e indizi di rootkit nel database del caso, nella stessa timeline del disco. Usala quando l'utente consegna un dump di RAM o chiede quali processi giravano, chi si collegava a quale indirizzo, che cosa è stato lanciato da riga di comando o se c'è codice iniettato, anche insieme al disco della stessa macchina. Per l'immagine di un disco usa /forense:elabora-disco-windows o /forense:elabora-disco-linux.
compatibility: Richiede uv (installa da sé Volatility 3 da PyPI al primo lancio, serve la rete) e i simboli di Volatility - per Windows i pacchetti windows.zip, per Linux il profilo ISF del kernel esatto. Strumento esterno dichiarato - Volatility 3. Lavora offline salvo --rete. macOS o Linux.
---

# Artefatti della memoria (RAM)

Il parser `memoria` (`${CLAUDE_SKILL_DIR}/scripts/memoria.py`) lancia **Volatility 3** sul dump, legge i risultati in JSON e li scrive come *hit* nel database del caso (`CASO/caso.db`), con lo stesso contratto degli altri parser (`lib/CONTRATTO-PARSER.md`): date UTC, posizione, errori per plugin, rilancio senza doppioni. L'orchestratore dei dischi non lo lancia (`attivo = false` in `parser.toml`): si lancia a mano.

```sh
P=${CLAUDE_SKILL_DIR}/scripts/memoria.py
uv run $P --caso CASO --ingresso DUMP.mem --simboli CARTELLA_SIMBOLI            # Windows o Linux, riconosciuto da solo
uv run $P --caso CASO --ingresso ram.lime --simboli SIMBOLI_LINUX --sistema linux
uv run $P --caso CASO --ingresso DUMP.mem --simboli SIMBOLI --handle --senza filescan,dll   # handle in più, parti facoltative in meno
uv run ${CLAUDE_SKILL_DIR}/../elabora-disco-windows/scripts/indice.py --caso CASO    # poi: la ricerca a tutto testo li vede
```

Dopo il parser va aggiornato l'indice a tutto testo (`indice.py`, incrementale): finché non lo si fa `cerca.py parola/numero/frase` avvisa che gli hit della memoria non sono indicizzati; `cerca.py programma`, la timeline e le viste funzionano subito.

- **Caso.** Se `CASO` non esiste viene creato (la RAM può essere l'unica evidenza). Se esiste già il caso del **disco della stessa macchina**, conviene usare quello: processi, connessioni e comandi finiscono nella stessa timeline del disco (`timeline.py`, `cerca.py` funzionano uguali).
- **Tempo.** La prima esecuzione cerca il kernel in tutta la memoria: alcuni minuti per qualche GB (circa 3 minuti per 5 GB). Volatility tiene in cache il risultato: i plugin successivi e i rilanci partono in pochi secondi. Su un dump grande lancialo in background.
- **Simboli** (`--simboli`, ripetibile):
  - *Windows*: la cartella con i pacchetti di simboli di Volatility (`windows.zip`). Con `--rete` Volatility può scaricare dal server Microsoft il PDB di un kernel che manca (default: **offline**, nessuna rete).
  - *Linux*: serve il profilo ISF (`.json.xz`) del **kernel esatto** del dump, generato con `dwarf2json` dai simboli di debug di quel kernel, in una cartella passata con `--simboli`. Il banner del kernel si legge con `vol -f DUMP banners.Banners`. Senza profilo il dump non si elabora (errore "dump non riconosciuto"). Volatility non supporta i kernel Linux ARM.
- **Opzioni.** `--handle` legge anche gli handle di Windows (File, Key, Mutant, Process con nome: migliaia di righe, per questo spento di default). `--senza PARTE[,PARTE]` (ripetibile) salta parti facoltative: `malfind` (= `--senza-malfind`), `dll`, `filescan`, `envars`, `registro`, `sid`, `sessioni` (Windows); `moduli`, `lsof`, `envars`, `rootkit`, `malfind` (Linux). Nessuna parte dura più di 1-2 minuti sui dump provati: le opzioni servono soprattutto a ridurre il volume.
- **Risultati già pronti.** `--risultati CARTELLA` importa gli output di Volatility prodotti altrove (`vol -r json -f DUMP PLUGIN > CARTELLA/PLUGIN.json`), senza rilanciarlo.

## Che cosa produce

| Tipo (gruppo `Nostri`) | Plugin Windows | Plugin Linux | Note |
|---|---|---|---|
| Memoria - Sistema | `windows.info` | — | build, versione, processori, **ora di sistema al momento del dump** |
| Memoria - Processi | `pslist` + `psscan` + `cmdline` | `pslist` + `psscan` + `psaux` | un hit per processo; "Visto da" dice da quali plugin; visto solo dalla scansione (terminato o scollegato) → `recuperato`. Avvio e termine in timeline |
| Memoria - Connessioni di rete | `netscan` (o `netstat`) | `sockstat` (solo socket INET/INET6) | indirizzi e porte, stato, PID e processo |
| Memoria - Servizi | `svcscan` | — | righe identiche fuse |
| Memoria - Regioni malfind | `malfind` | `malfind` | solo indirizzi, protezione, tag e se la regione inizia con `MZ`: **mai i byte** (`--senza-malfind` per saltarlo) |
| Memoria - Comandi bash | — | `bash` | cronologia di bash ancora in memoria, con l'ora |
| Memoria - DLL caricate | `dlllist` | — | per processo: percorso, base, dimensione, ora di caricamento (in timeline se c'è). Nome e percorso, mai il contenuto |
| Memoria - Handle | `handles` (solo con `--handle`) | — | solo tipi File, Key, Mutant, Process con un nome; handle e accesso |
| Memoria - Hive del registro | `registry.hivelist` | — | percorso e offset di ogni hive caricato (un hive senza nome è il volatile/radice) |
| Memoria - Avvio automatico (registro) | `registry.printkey` | — | valori di `Run`/`RunOnce` di tutti gli hive utente e della macchina (anche `Wow6432Node`), con ora di ultima scrittura della chiave; solo ciò che il registro ha ancora in memoria |
| Memoria - UserAssist (registro) | `registry.userassist` | — | programmi lanciati da Explorer: conteggio, conteggio in primo piano, ultima esecuzione (mai i byte grezzi) |
| Memoria - File in cache | `filescan` | — | nome/percorso e offset degli oggetti file nel kernel (anche file chiusi o cancellati; i nomi possono avere byte spuri) |
| Memoria - Variabili d'ambiente | `envars` | `envars` | una riga per coppia nome/valore con l'elenco dei processi che l'hanno (l'ambiente è quasi uguale in tutti). **Il valore delle variabili con nome da segreto (PASSWORD, TOKEN, KEY, SECRET, CRED, AUTH, PRIVATE, COOKIE, PWD) non si salva**: resta il nome, il valore è `[omesso]` |
| Memoria - SID dei processi | `getsids` | — | SID e account di ogni processo (utile a vedere chi esegue un processo) |
| Memoria - Sessioni | `sessions` | — | sessioni di accesso, utente, processi e ora di creazione |
| Memoria - Moduli del kernel | — | `lsmod` + `hidden_modules` + `check_modules` | indirizzo, dimensione, contaminazioni; **Nascosto = sì** se un altro controllo lo trova e `lsmod` no (indizio forte di rootkit) |
| Memoria - File aperti | — | `lsof` | processo, descrittore, percorso, inode, modo, date; senza socket (già in "Connessioni di rete") e anon_inode |
| Memoria - Indizi rootkit | — | `check_syscall` + `tty_check` | solo le voci anomale: gestore di una chiamata di sistema senza simbolo o non `sys_*`, gestore di tty fuori dal kernel. Zero voci = nessun indizio, non una prova di assenza |

Interrogazioni tipiche:

```sh
S=../elabora-disco-windows/scripts
uv run $S/cerca.py --caso CASO stato                        # esito del parser, errori per plugin
uv run $S/cerca.py --caso CASO numero 4444                   # una porta (anche dentro indirizzi e righe di comando)
uv run $S/cerca.py --caso CASO parola wscript --tipo "Memoria%"
uv run $S/cerca.py --caso CASO programma powershell.exe      # esecuzioni da tutte le fonti: disco e memoria
uv run $S/timeline.py --caso CASO --da 2024-03-05T09:00 --a 2024-03-05T10:00 --tipo "Memoria%"
```

## Regole

- **Nessun contenuto della memoria su disco.** I plugin usati elencano strutture del kernel: niente `--dump`, `dumpfiles`, `procdump`, `memmap --dump`. Un eseguibile o una regione iniettata scritti sul Mac sarebbero un file ostile. Se serve un hash di un processo, si calcola in un contenitore con disco in RAM (skill `analisi-forense`).
- **Due misure per una conclusione.** Un processo assente da `pslist` ma presente in `psscan` può essere terminato o nascosto: guarda "Ora di termine" prima di concludere. Malfind segnala anche codice legittimo (JIT di .NET e browser): l'intestazione `MZ` in una regione privata eseguibile è un indizio forte, non una prova.
- **Un plugin fallito non è un'assenza.** `cerca.py … stato` e la vista `v_errori` mostrano i plugin non riusciti (simboli mancanti, strutture non trovate): un tipo a zero può essere un guasto.
- **Ora del dump.** "Memoria - Sistema" dà l'ora della macchina al momento dell'acquisizione: confrontala con l'ora dichiarata da chi ha acquisito e con il disco (orologio sbagliato = tutti gli orari spostati).
- **Account e dispositivi, non persone.**

## Limiti

- Non letti: i contenuti (nessun dump di DLL, eseguibili, file, regioni), hash dei processi, la RAM di macOS. Il registro in memoria ha solo le pagine che erano residenti: le chiavi Run mancanti non dimostrano che non ci siano.
- **Concorrenza.** Volatility tiene la cache dei kernel in `~/.cache/volatility3` (SQLite): due Volatility insieme sullo stesso utente possono far fallire un plugin con "disk I/O error" dopo diversi minuti. Il parser lo registra come errore per plugin; basta rilanciare da solo (o dare a ogni processo un `HOME` diverso con copia della cache).
- **Tempi.** Con la cache calda, su Windows 7 x64 (circa 1 GB, 66 processi): `dlllist` 2 s, `handles` 10 s, `filescan` 11 s, ogni altro plugin nuovo 1-2 s; esecuzione completa 73 s (12.600 hit, quasi tutto scrittura nel database). Su Linux x86 (110 processi): ogni plugin nuovo 2-8 s, esecuzione completa 52 s. La prima esecuzione su un dump cerca il kernel: alcuni minuti.
- **Dump Linux ARM.** Volatility non li supporta. Un file LiME con banner ARM è rifiutato subito (nessun plugin lanciato) con l'errore "kernel Linux ARM non supportato da Volatility"; per gli altri formati l'errore "dump non riconosciuto" dice se il banner è ARM o se manca solo il profilo dei simboli.
- Un dump in cui l'orologio del kernel non è affidabile sposta le "Ore di caricamento" delle DLL: confrontale con l'ora del dump (Memoria - Sistema).
- Su Windows 10/11 recenti `netscan` può non trovare le strutture: il parser prova `netstat` e, se fallisce anche quello, registra l'errore.
- Gli offset dei plugin di scansione sono fisici: coincidono con l'offset nel file solo per i dump raw (non per LiME, ELF, crash dump).
- Il riconoscimento automatico prova prima Windows: su un dump Linux la prima ricerca fallita costa qualche minuto in più (usa `--sistema linux` se lo sai già).
