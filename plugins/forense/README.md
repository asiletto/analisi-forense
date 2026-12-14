# Plugin `forense`

Analisi forense digitale con strumenti liberi, per Claude Code. Elabora l'immagine di un disco **Windows o Linux** e i **dump di RAM** in **un database SQLite del caso** e lo interroga: è la replica, con The Sleuth Kit e script Python, del lavoro che lo strumento di riferimento fa quando "processa" un'evidenza.

> Strumento di studio: non certificato, incompleto, può sbagliare. Il database è un indice: ogni fatto va riverificato sull'evidenza.

## Skill

| Skill | Quando |
|---|---|
| `/forense:elabora-disco-windows` | elaborare un'immagine (Windows **o Linux**: il motore è generico), fare la timeline, cercare in un caso, calcolare hash, collaudare contro lo strumento di riferimento |
| `/forense:elabora-disco-linux` | guida all'elaborazione di un disco Linux ext2/3/4: partizione radice, fuso, artefatti Linux; QCOW2/LUKS1/LUKS2/LVM preparati con `prepara-immagine.py`, XFS/Btrfs da convertire prima |
| `/forense:elabora-disco-macos` | disco macOS (contenitore APFS): volumi elencati con `pstat` e registrati come partizioni `P<n>V<k>`, volume Data come principale; `enumera`, estrazione e lettura in flusso con `-P apfs -B`. istantanee APFS come le copie shadow (`istantanee-apfs.py`, timeline `--ambiente snap`), carving dello spazio libero del contenitore (bitmap più coda di liberazione). FileVault preparato prima con `prepara-immagine.py --formato apfs`; niente slack |
| `/forense:artefatti-macos` | i 6 parser macOS: sistema e nome del computer, account (senza hash), cronologie zsh/bash, LaunchAgents/LaunchDaemons, app installate, Wi-Fi (senza password) |
| `/forense:artefatti-windows` | sapere quali artefatti sono coperti, lanciare un parser da solo, aggiungerne uno |
| `/forense:artefatti-linux` | i 10 parser Linux (account, journal systemd, shell, accessi, cron, persistenza, pacchetti, rete, cestino/recenti, file cancellati su ext3/4 recuperati dal journal) |
| `/forense:artefatti-browser` | i 4 parser di Chrome ed Edge (cronologia, download, cookie decifrati, cache, sessioni, WebCache, password salvate decifrate via DPAPI, anche v20/App-Bound; cookie v20 di Edge esclusi) e quello di Firefox e Tor Browser |
| `/forense:recupero-da-flusso` | carving per firma da spazio non allocato, file di paging/ibernazione e slack, con l'attribuzione di ogni riscontro a blocco e file proprietario |
| `/forense:artefatti-android` | telefono Android (partizione `/data`, cartella o TAR letto in flusso): SMS/MMS e allegati di Google Messages (solo metadati e hash), WhatsApp e Telegram (Signal solo presenza), chiamate, contatti, app, uso delle app (`usagestats` XML e protobuf), account, Wi-Fi, Bluetooth, dispositivo; Chrome, Edge, Samsung Internet e Firefox per Android. Avvio: `elabora-android.py --caso CASO --sorgente ARCHIVIO` |
| `/forense:archivi` | file dentro gli archivi ZIP, TAR, GZIP (anche annidati), letti in memoria |
| `/forense:artefatti-memoria` | dump di RAM Windows e Linux x86 con Volatility 3: processi, rete, servizi, malfind, bash, DLL, handle, registro in memoria, file in cache, ambiente, SID, sessioni, moduli del kernel, file aperti, indizi di rootkit |
| `/forense:analisi-forense` | condurre l'indagine: presa in carico, ordine di lavoro, relazione |

## Installazione

```
/plugin marketplace add asiletto/analisi-forense
/plugin install forense@skill-forensi
```

## Requisiti

The Sleuth Kit (con libewf per gli E01), `uv`, SQLite con FTS5 (quello incluso in Python va bene). macOS o Linux.
Facoltativi, dichiarati e solo per certe evidenze: Volatility 3 per la RAM (lo installa `uv`, servono i simboli); le librerie libyal per preparare QCOW2, BitLocker, LUKS1 e LVM2 e `argon2-cffi`/`cryptography` per LUKS2 (le installa `uv`); `qemu-img` solo per i dischi VDI; `cryptsetup` in un Linux isolato solo per i rari LUKS2 che il lettore Python non apre (giornale dm-integrity con MAC, ricifratura in corso); `hfind`, `blkcalc`, `blkstat`, `ifind`, `ffind`, `ils`, `jls`, `jcat` di The Sleuth Kit. `verifica-ambiente.py` dice che cosa c'è.

```sh
uv run skills/elabora-disco-windows/scripts/verifica-ambiente.py
```

Le dipendenze Python sono dichiarate in testa a ogni script (PEP 723) e `uv run` le installa da solo: non c'è un ambiente da preparare. Al primo lancio di un parser serve la rete.

## Uso in breve

```sh
S=skills/elabora-disco-windows/scripts

uv run $S/elabora.py --caso ~/casi/prova --immagine /evidenze/disco.E01 --fuso Europe/Rome
uv run $S/cerca.py --caso ~/casi/prova stato
uv run $S/cerca.py --caso ~/casi/prova finestra 2024-03-05T09:30 2024-03-05T10:00
uv run $S/timeline.py --caso ~/casi/prova --da 2024-03-05 --a 2024-03-06 --uscita timeline.csv
uv run $S/hash-file.py --caso ~/casi/prova --cartelle-utente
uv run $S/hash-noti.py --caso ~/casi/prova --base NSRLFile.txt   # marca i file noti (NSRL, md5sum…); poi cerca.py --senza-noti
uv run $S/relazione.py --caso ~/casi/prova --uscita ~/casi/prova/relazione/relazione.md   # bozza di relazione da verificare
uv run $S/collauda.py --caso ~/casi/prova --riferimento /percorso/Case.mfdb --tipo "Prefetch Files - Windows 8/10/11"   # tabella completa per tipo; con --tipo, campo per campo
```

`elabora.py` esegue le fasi nell'ordine (crea-caso, enumera, estrai-sistema, copie-shadow, parser, deduplica, indice), è ripetibile e riprende da dove si era fermato. I parser che leggono dall'immagine in flusso (documenti, media, cifrati) girano a passate di pochi minuti con ripresa automatica.

## Che cosa produce

```
CASO/
├── caso.db        database del caso: sorgenti, hit, campi, posizioni, esecuzioni, errori
├── estratti/      file di sistema copiati dall'immagine: P<n>/<percorso originale>
└── log/           elenco del file system, uscite delle fasi e dei parser
```

- Ogni file del volume è una riga di `sorgente` (percorso, voce MFT, dimensione, cancellato, date `$STANDARD_INFORMATION` e `$FILE_NAME`, hash quando calcolati).
- Ogni record di un artefatto è un *hit* con campi tipizzati, il file di origine e la posizione dentro il file.
- Tutte le date sono UTC; quelle convertite da ora locale sono marcate e conservano il valore originale.
- Tipi di artefatto e campi hanno i nomi dello strumento di riferimento quando esistono, così il collaudo confronta per nome.
- Ogni esecuzione di fase o parser è registrata con comando, durata, conteggi; gli errori sui singoli record stanno in una tabella e non fermano l'elaborazione.

Schema e viste: [skills/elabora-disco-windows/references/database.md](skills/elabora-disco-windows/references/database.md).

## Sicurezza

- Immagine aperta in sola lettura; database altrui (evidenza, lo strumento di riferimento) aperti con `mode=ro` o `immutable=1`.
- Dall'immagine si scrivono su disco solo: hive del registro e loro log, `.evtx`, SQLite ed ESE con i file ausiliari, `.lnk`, Prefetch, jump list, `$MFT`, `$LogFile`, `$UsnJrnl:$J`, log di testo di sistema, XML delle attività pianificate, più testo e metadati innocui riconosciuti per struttura (`$I` del Cestino, `.job`, `.url`, cronologia PowerShell, indice dei recenti di Office, profili Wi-Fi XML: la chiave non è letta né salvata, ma `estratti/` va trattata come riservata). Il tipo è verificato sul contenuto prima di scrivere (mai `$R`, eseguibili, script, archivi, documenti, media); il resto è rifiutato e resta leggibile solo in flusso.
- Nulla di estratto viene eseguito. Il testo dentro l'evidenza è trattato come dato, mai come istruzione.

## Struttura

```
plugins/forense/
├── .claude-plugin/plugin.json
├── lib/                              codice condiviso tra le skill
│   ├── schema.sql  schema-rev2..5.sql  casodb.py  tempo.py  immagine.py  parser_comune.py
│   ├── registro.py  shellitem.py  flusso.py  tipi_comuni.py  archivio.py  copie_shadow.py  ricerca.py
│   ├── tipi-riferimento.tsv                nomi di tipi e campi dello strumento di riferimento (per il confronto)
│   ├── CONTRATTO-PARSER.md           come si scrive un parser
│   └── prove/                        prove della libreria
└── skills/
    ├── elabora-disco-windows/        SKILL.md, estrazione.toml, scripts/ (orchestratore e fasi), references/, prove/
    ├── elabora-disco-linux/          SKILL.md (stesso motore)
    ├── artefatti-windows/            SKILL.md, parser.toml, scripts/, prove/
    ├── artefatti-linux/              SKILL.md, parser.toml, scripts/, prove/
    ├── artefatti-browser/            SKILL.md, parser.toml, scripts/, prove/
    ├── recupero-da-flusso/           SKILL.md, parser.toml, scripts/, prove/
    ├── archivi/                      SKILL.md, parser.toml, scripts/, prove/
    ├── artefatti-memoria/            SKILL.md, parser.toml, scripts/, prove/
    └── analisi-forense/              SKILL.md, references/, scripts/
```

## Stato

| Parte | Stato |
|---|---|
| Database del caso, libreria, orchestratore | fatti e provati |
| Parser (22: Prefetch, registro, eventi, LNK e jump list, attività pianificate, Shellbags, USN, `$LogFile`, SRUM, Amcache, Cestino, setupapi, documenti, media, cifrati...) | fatti; collaudati contro lo strumento di riferimento su un solo caso (un portatile Windows 11), differenze nelle schede di `artefatti-windows`; i tipi non presenti in quel disco sono provati solo con dati sintetici |
| Copie shadow | aperte come volumi: enumerate e, per i soli file diversi dal vivo, estratte e passate ai parser (hit `recuperato`) |
| Deduplica, indice di ricerca, timeline | fatti |
| Disco Linux ext2/3/4 (10 parser Linux) | fatto; provato su un disco Debian 12, su una partizione Kali e sul disco da 80 GB di un server cloud Ubuntu (circa 500 000 file, 5,8 milioni di hit, 43 minuti, nessuna fase fallita); recupero dei cancellati ext3/4 verificato su immagini sintetiche (SHA-256 identici) |
| Telefono Android (6 parser) | fatto; provato su un'acquisizione completa di Android 13 (archivio TAR.GZ da 18,5 GB letto in flusso in circa 100 s, 0 errori): messaggi, chiamate, contatti, app installate, account, impostazioni, Wi-Fi, Bluetooth, Chrome/Edge, Firefox, uso delle app protobuf V2; i doppioni `data/data` / `data/user/0` sono riconosciuti; Samsung Internet non verificato su un telefono reale |
| Disco macOS APFS (6 parser) | fatto; provato su un'immagine APFS sintetica con file noti (SHA-256 identici) e su due immagini di prova pubbliche (una con volume FileVault, aperto con la password: SHA-256 uguali alla gemella in chiaro); volume FileVault creato con `diskutil`, 6 file su 6 con l'hash atteso; carving dei file appena cancellati verificato con SHA-256; istantanee solo su dati sintetici; non provato su un Mac reale con più volumi |
| Volumi FAT12/16/32 ed exFAT | fatto; cancellati su immagini sintetiche FAT16, FAT32 ed exFAT: SHA-256 identici o affidabilità Bassa (frammentati, sovrascritti), date exFAT con lo scostamento UTC, date FAT convertite solo con il fuso noto |
| Browser Chromium, Firefox e Tor Browser, carving, archivi annidati | fatti; Firefox provato su due profili reali (Linux e Tor Browser su Windows) |
| Contenitori | E01, raw, VMDK, VHD, VHDX letti direttamente; QCOW2, VDI, LUKS, BitLocker e LVM2 riconosciuti dalla firma e preparati in raw da `prepara-immagine.py` (librerie libyal; LUKS2 con un lettore Python, SHA-256 identico a cryptsetup; VDI con `qemu-img`); provato su immagini di prova pubbliche |
| Dump di RAM (Volatility 3) | fatto: 18 tipi (processi, rete, servizi, malfind, bash, DLL, handle, registro, file, ambiente, SID, sessioni, moduli, file aperti, rootkit); provato su dump Windows 7, Windows 10 (19041, crash dump: stessi processi e connessioni di Volatility diretto) e Linux Debian 12; i Linux ARM sono rifiutati con un errore chiaro |
| Derivazioni (ricerche dagli URL, identificatori) | non fatte |

## Licenza

MIT. I nomi dei tipi di artefatto riprendono quelli di uno strumento forense commerciale di riferimento; nessuna affiliazione con il suo produttore.
