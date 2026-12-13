---
name: elabora-disco-macos
description: Elabora in blocco l'immagine di un disco macOS (contenitore APFS, raw/dd o E01) con gli stessi strumenti liberi del disco Windows e Linux - contenitore e volumi con pstat (Macintosh HD, Data, Preboot, Recovery, VM), elenco completo di ogni volume con date, estrazione controllata dei soli plist e testi di sistema, parser degli artefatti macOS (versione, account, cronologie shell, launchd, app, Wi-Fi), timeline, ricerca. Usala quando l'utente chiede di elaborare, indicizzare o "processare" un disco o un'immagine di Mac, o un contenitore APFS. Non è il metodo d'indagine - per quello c'è /forense:analisi-forense.
compatibility: Richiede The Sleuth Kit 4.12 o più recente (mmls, pstat, fsstat, fls, icat, istat, img_stat, img_cat; con libewf per gli E01), uv e SQLite con FTS5. macOS o Linux. I volumi APFS cifrati (FileVault) non si aprono; blkls non legge APFS (niente carving dello spazio libero né dello slack).
---

# Elabora un disco macOS (APFS)

Stesso motore di `elabora-disco-windows` e `elabora-disco-linux`: gli script delle fasi (`crea-caso.py`, `enumera.py`, `estrai-sistema.py`, `elabora.py`, `cerca.py`, `timeline.py`...) stanno in `skills/elabora-disco-windows/scripts/` (negli esempi `S`) e l'orchestratore trova da solo i parser (`artefatti-macos` più i parser di formato: documenti, media, archivi, cifrati).

```sh
uv run S/elabora.py --caso CASO --immagine DISCO.raw [--partizione P2V2] --salta copie-shadow
```

Prima di tutto le tre regole di sempre: evidenza in sola lettura; nessun file sospetto sul disco (le `.app` e gli eseguibili Mach-O non si copiano mai, di un'app si estrae solo `Info.plist`; si estraggono solo plist e testi di sistema, controllati sul contenuto); il database è un indice, non la prova.

## Come il plugin vede un Mac

- **Contenitore APFS.** `crea-caso` lo riconosce dal magic `NXSB` (offset 32 del primo blocco), che sia in una partizione GPT "Apple APFS" o un volume nudo, e lancia `pstat -o SETTORE`. La partizione del contenitore si chiama `P2`; **ogni volume è una partizione `P2V1`, `P2V2`...** (nello stesso ordine di `pstat`) con file system `APFS`, etichetta e UUID. Il **blocco del superblocco del volume** (`APSB Block Number`) è in un attributo della sorgente (`apfs_blocco`).
- **Volume principale.** Di un Mac recente (Catalina o dopo) il volume di sistema (ruolo `System`, sola lettura) e il volume `Data` (ruolo `Data`, utenti e dati) sono distinti, più `Preboot`, `Recovery` e `VM`. Principale = `Data`; altrimenti il primo volume non di servizio. Un volume cifrato (FileVault) non è mai principale e dà un avviso: The Sleuth Kit (`-k` incluso) non lo ha aperto nelle prove.
- **Ogni chiamata a TSK** per un volume APFS aggiunge `-o SETTORE -P apfs -B BLOCCO` (`immagine.opzioni_fs`): `fls -r -m` per il bodyfile, `icat` per lo streaming e l'estrazione, `fsstat`, `istat`. Per le istantanee (`-S ID`) l'attributo `apfs_istantanea` della sorgente del volume; l'elenco automatico delle istantanee non c'è: usare `fls -P apfs -B BLOCCO -S ID` a mano.
- **Percorsi.** Tutti relativi alla radice del volume (`Users/mario/...`); su APFS `:` è un carattere normale del nome (non un flusso alternativo). Gli inode sono numeri semplici (`35`).
- **Date.** `fls -m` dà secondi UTC; APFS ha i nanosecondi (`istat`).

## Che cosa si estrae

Solo se il contenuto lo conferma: plist (binari e XML) di sistema e di preferenze, LaunchAgents/LaunchDaemons, `Info.plist` delle app, dslocal degli utenti, `.zsh_history`, `.bash_history`, sessioni di shell, `.zshrc` e simili, `.ssh/known_hosts`, `etc/hosts`, `system.log`; i database SQLite si estraggono solo se un parser dichiara il loro percorso (oggi nessun parser macOS: Safari, Quarantine, KnowledgeC non sono coperti), ma `classifica()` li ammetterebbe per firma. Il resto resta in flusso.

## Limiti

- Niente carving dello spazio non allocato né dello slack (blkls non legge i pool APFS: il parser `recupero-da-flusso` lo segnala con un avviso). Il recupero di file cancellati su APFS non è garantito: `fls -d` non ne mostra.
- FileVault/volumi cifrati: da sbloccare fuori dal plugin.
- Non è provato su un Mac reale con più volumi, volumi sigillati (Big Sur e successivi), Fusion Drive o istantanee: provato su un contenitore sintetico e sui contenitori di prova di dfvfs.
- `app-macos` legge `Applications/` (e `Users/*/Applications`); le app di Apple in `System/Applications` non sono tra i modelli.
