---
name: elabora-disco-macos
description: Elabora in blocco l'immagine di un disco macOS (contenitore APFS, raw/dd o E01) con gli stessi strumenti liberi del disco Windows e Linux - contenitore e volumi con pstat (Macintosh HD, Data, Preboot, Recovery, VM), elenco completo di ogni volume con date, istantanee (snapshot) trattate come le copie shadow di Windows, carving dello spazio libero del contenitore, estrazione controllata dei soli plist e testi di sistema, parser degli artefatti macOS (versione, account, cronologie shell, launchd, app, Wi-Fi), timeline, ricerca. Usala quando l'utente chiede di elaborare, indicizzare o "processare" un disco o un'immagine di Mac, o un contenitore APFS. Non è il metodo d'indagine - per quello c'è /forense:analisi-forense.
compatibility: Richiede The Sleuth Kit 4.12 o più recente (mmls, pstat, fsstat, fls, icat, istat, img_stat, img_cat; con libewf per gli E01), uv e SQLite con FTS5. macOS o Linux. I volumi APFS cifrati (FileVault) non si aprono; blkls non legge APFS (lo spazio libero del contenitore si legge con img_cat dai blocchi liberi di pstat e dalla coda di liberazione dello spaceman; nessuno slack).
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
- **Ogni chiamata a TSK** per un volume APFS aggiunge `-o SETTORE -P apfs -B BLOCCO` (`immagine.opzioni_fs`): `fls -r -m` per il bodyfile, `icat` per lo streaming e l'estrazione, `fsstat`, `istat`. Per un'istantanea si aggiunge `-S XID` (l'**xid** dell'istantanea, non un numero d'ordine): `caso.partizione_di()` lo fa da solo per i file di un'istantanea.
- **Percorsi.** Tutti relativi alla radice del volume (`Users/mario/...`); su APFS `:` è un carattere normale del nome (non un flusso alternativo). Gli inode sono numeri semplici (`35`).
- **Date.** `fls -m` dà secondi UTC; APFS ha i nanosecondi (`istat`).

## Che cosa si estrae

Solo se il contenuto lo conferma: plist (binari e XML) di sistema e di preferenze, LaunchAgents/LaunchDaemons, `Info.plist` delle app, dslocal degli utenti, `.zsh_history`, `.bash_history`, sessioni di shell, `.zshrc` e simili, `.ssh/known_hosts`, `etc/hosts`, `system.log`; i database SQLite si estraggono solo se un parser dichiara il loro percorso (oggi nessun parser macOS: Safari, Quarantine, KnowledgeC non sono coperti), ma `classifica()` li ammetterebbe per firma. Il resto resta in flusso.

## Istantanee (snapshot): i file cancellati e modificati

Un'istantanea APFS è lo stato del volume a un istante: conserva i file com'erano, anche quelli poi cancellati o modificati. È la via
principale per ritrovare i cancellati su APFS, perché `fls -d` sul volume vivo non mostra nulla e `ils` elenca solo gli inode allocati.
Il plugin le tratta **come le copie shadow di Windows**, con le stesse tabelle:

- `crea-caso` le elenca (`fsstat -P apfs -B BLOCCO`, sezione "Snapshots", `[XID] data nome`) per ogni volume non cifrato e le registra in
  `copia_shadow`: `numero` 1 = la più vecchia, `identificativo` = `apfs-xid:XID`, `creata_utc`; la sorgente `copia_shadow` ha gli attributi
  `apfs_xid`, `apfs_nome`, `apfs_dataless`. Un'istantanea *dataless* si registra ma non si legge.
- `elabora` (fase `copie-shadow`, oppure `istantanee-apfs.py` a mano: `--elenca`, `--istantanea N`, `--solo-enumera`, `--solo-estrai`,
  `--ricomincia`) enumera ognuna con `fls -r -m / -P apfs -B BLOCCO -S XID` (`sorgente.copia_shadow` = numero) ed estrae in
  `CASO/estratti/P<n>V<k>-SNAP<j>/` **solo** i file ammessi (stessa regola del vivo) il cui SHA-256 è diverso da quello del volume vivo e
  delle istantanee più vecchie; se è uguale non resta nulla su disco e la sorgente porta `identico_a`.
- I parser girano poi su quelle cartelle con `--copia-shadow N` (ambito `P2V2-SNAP1`): i loro hit sono `recuperato`.
- Nella timeline (`timeline.py`) le righe di un'istantanea hanno il suffisso ` [istantanea APFS N]` (hit) o ` | istantanea APFS N (xid X)` (file system);
  `--ambiente snap|snapN` le isola, `--ambiente vss` non le include. Attenzione: il numero N è l'ordine nel caso, non l'xid.

**Stato della prova**: nessuna istantanea reale è stata verificata. Un'istantanea APFS non si crea senza root (`tmutil localsnapshot` e
`fs_snapshot_create` danno `EPERM`; `diskutil apfs` non ha un comando per crearla) e non c'è un'immagine pubblica piccola che ne contenga
(le immagini di dfvfs/libyal non ne hanno). Il codice è provato con uscite sintetiche nel formato descritto dal sorgente di Sleuth Kit 4.15
(`[XID] AAAA-MM-GG hh:mm:ss.nnnnnnnnn (UTC) NOME`) e, su immagine vera, solo il percorso dei comandi (`fls -S` e `icat -S` con l'xid corrente del
volume: stesso risultato del vivo, hash uguali a quelli noti). Con le istantanee vere restano da confermare il formato esatto della sezione
"Snapshots" di `fsstat` e il tempo di `fls -S` su un volume grande (una enumerazione completa per istantanea).

## Recupero dei file cancellati (senza istantanee)

Sul volume vivo APFS non c'è un elenco dei cancellati: `fls -d` è vuoto, `ils -e` dà solo gli inode allocati, `fiwalk` non legge APFS.
Resta il **carving dello spazio libero del contenitore** (`recupero-da-flusso`): i file cancellati, se i loro blocchi non sono stati riusati e
sono contigui, si ricompongono per firma.

- Lo spazio libero è letto dai blocchi del contenitore (`img_cat`), non da `blkls`: gli intervalli liberi del **bitmap** dello spaceman
  (`pstat`, "Unallocated Container Blocks") **più la coda di liberazione** (`sm_fq[SFQ_MAIN]` dello spaceman, letta da `lib/apfs_spazio.py`).
  La coda serve: un file appena cancellato ha i blocchi ancora marcati allocati nel bitmap finché la transazione non è consolidata e non sono riusati;
  nella prova sintetica un PDF e un PNG cancellati stavano **solo** nella coda (xid 7), non nel bitmap, e dopo un nuovo montaggio con altre scritture il bitmap continuava a non darli per liberi.
- Ogni riscontro ha `Blocco Volume` (= blocco del **contenitore**, lo spazio è condiviso da tutti i volumi), `Stato Blocco` (`non allocato` o
  `in coda di liberazione`), `Attribuzione` (`spazio libero` o `liberato di recente (coda di liberazione APFS)`), `Xid Liberazione` (la transazione
  che ha liberato il blocco) e `Metodo Attribuzione`. APFS non conserva nel blocco libero il proprietario precedente: nessun inode e nessun nome;
  l'eventuale file d'origine si cerca per hash tra le istantanee e il vivo (`v_duplicati`).
- Non si carva l'intero contenitore escludendo i blocchi dei file noti: `fiwalk` non legge APFS e un `istat` per file costa ore su un Mac vero.
- Se la coda non è leggibile (checkpoint danneggiato, area dei descrittori non contigua, albero a chiavi variabili) il parser lo dichiara con un avviso e usa il solo bitmap.

## Limiti

- **Slack**: nessuno (APFS alloca a blocchi interi e Sleuth Kit non ne espone lo slack): il parser `recupero-da-flusso` lo segnala con un avviso.
- **Cancellati con i blocchi riusati o frammentati**: il carving li perde (limite del metodo). Un file nelle istantanee si recupera per intero.
- FileVault/volumi cifrati: da sbloccare fuori dal plugin.
- Non è provato su un Mac reale con più volumi, volumi sigillati (Big Sur e successivi), Fusion Drive o istantanee vere: provato su un contenitore sintetico (hdiutil, file noti, cancellazione e modifica) e sui contenitori di prova di dfvfs. Il carving dello spazio libero è verificato con SHA-256 su un'immagine vera; le istantanee no (vedi sopra).
- I blocchi liberi del contenitore dipendono dal momento in cui è stato fatto l'acquisto: su un volume montato fino all'ultimo la coda può già essere stata riassorbita dal bitmap (in quel caso i blocchi sono nel bitmap, e si carvano lo stesso).
- `app-macos` legge `Applications/` (e `Users/*/Applications`); le app di Apple in `System/Applications` non sono tra i modelli.
