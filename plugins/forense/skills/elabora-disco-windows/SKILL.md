---
name: elabora-disco-windows
description: Elabora in blocco l'immagine di un disco Windows (E01, raw, VMDK) e costruisce il database del caso, come fa lo strumento di riferimento ma con strumenti liberi - partizioni e copie shadow, elenco completo del file system con date e file cancellati, estrazione controllata dei soli file di sistema, parser degli artefatti, timeline unificata, ricerca, collaudo contro un caso dello strumento di riferimento. Usala quando l'utente chiede di elaborare, indicizzare o "processare" un disco Windows, di preparare la base di un caso, di fare la timeline di un'immagine, di cercare una parola, un URL, un programma o una finestra oraria in un caso già elaborato, di calcolare gli hash dei file di un'immagine, o di confrontare i risultati con lo strumento di riferimento. Non è il metodo d'indagine (catena di custodia, quesiti, relazione) - per quello c'è /forense:analisi-forense, che la richiama.
compatibility: Richiede The Sleuth Kit (mmls, fsstat, fls, icat, img_stat, img_cat; con libewf per le immagini E01), uv e SQLite con FTS5. macOS o Linux. Facoltativi: `hfind` (hash noti), `blkcalc`/`blkstat`/`ifind`/`ffind` (attribuzione del carving). Nessun altro programma; le dipendenze Python si installano da sole con uv (serve la rete al primo lancio di ogni parser).
---

# Elabora un disco Windows

Trasforma un'immagine di disco in **un database SQLite del caso** (`CASO/caso.db`) che si interroga in un secondo: ogni artefatto è un *hit* con campi tipizzati, date in UTC, file di origine e posizione. È l'elaborazione "larga" che precede l'indagine, da lanciare una volta e riusare.

## Tre regole prima di tutto

1. **L'evidenza è in sola lettura.** Niente si scrive nella cartella dell'immagine. Tutto ciò che viene prodotto va nella cartella del caso, che l'utente sceglie e che non sta né nel plugin né accanto all'evidenza.
2. **Nessun file sospetto sul disco.** Dall'immagine si copiano solo file di sistema che servono ai parser: hive del registro, `.evtx`, database SQLite ed ESE, `.lnk`, Prefetch, jump list, `$MFT`, `$LogFile`, `$UsnJrnl:$J`, log di testo di sistema, XML delle attività pianificate, più metadati e testo innocui riconosciuti per struttura (`$I` del Cestino, `.job`, preferiti `.url`, cronologia PowerShell, indice dei recenti di Office, profili Wi-Fi XML: di questi il parser non legge né salva la chiave). Eseguibili, script, archivi, documenti, allegati, pagine web e media **si leggono solo in flusso** (`hash-file.py`, `icat … | …`): un antivirus li bloccherebbe, e un file ostile sul disco di lavoro è un incidente. Lo script di estrazione controlla il contenuto e rifiuta il resto: non aggirarlo con `icat > file`. Nulla di estratto si esegue.
3. **Il database è un indice, non la prova.** Ogni fatto che entra in una relazione va riverificato sull'evidenza, partendo dalla sorgente e dalla posizione che l'hit indica (`cerca.py … hit N`). I parser possono sbagliare o essere incompleti: guardare sempre errori e avvisi (`cerca.py … stato`).

## Avvio

Gli script stanno in `${CLAUDE_SKILL_DIR}/scripts/` e si lanciano con `uv run`. Negli esempi `S` sta per quella cartella.

```sh
uv run S/verifica-ambiente.py                                   # manca qualcosa? dice che cosa e come installarlo
uv run S/elabora.py --caso CASO --immagine IMMAGINE.E01 --fuso Europe/Rome
```

`elabora.py` esegue tutte le fasi nell'ordine e stampa una tabella con esito, durata, hit ed errori di ciascuna. È **ripetibile**: rilanciato, salta ciò che è già fatto e riprende da dove si era fermato. Su un disco grande lancialo in background (l'enumerazione e l'estrazione leggono l'immagine) e rilancialo se viene interrotto.

`--fuso` è il fuso della macchina esaminata, se lo si conosce (nome IANA, nome Windows o `+01:00`): serve a convertire in UTC le fonti in ora locale. Si può dare dopo, rilanciando `crea-caso.py --caso CASO --fuso …`. Se è ignoto, le date in ora locale restano come testo, fuori dalla timeline, con un avviso.

## Dischi cifrati (BitLocker)

Il motore di elaborazione non decifra da solo, ma `prepara-immagine.py` sì: decifra un volume BitLocker in un raw, in sola lettura, con le librerie libyal in Python (`libbde`), senza programmi esterni, senza FUSE, senza root, anche su macOS. `crea-caso` riconosce un volume BitLocker dalla firma (anche BitLocker To Go, il cui volume FAT "di scoperta" TSK elencherebbe senza errori pur non contenendo i dati):

- se è **l'intera immagine** (una chiavetta o un volume acquisito da solo) si ferma e stampa il comando esatto di `prepara-immagine.py`;
- se è **una partizione** la elenca con la nota `[BitLocker: da preparare]` e un avviso che contiene il comando, già con `--settore` e `--n-settori` presi da `mmls`. Se è il volume più grande (il tipico C: cifrato accanto a una piccola partizione di ripristino in chiaro) **non sceglie nessuna partizione principale**, per non far elaborare in silenzio quella sbagliata: decidi tu, oppure prepara il volume.

```
uv run S/prepara-immagine.py --immagine DISCO --uscita DECIFRATO.raw [--settore N --n-settori M] \
       --file-password FILE_PASSWORD [--chiave-ripristino]
uv run S/crea-caso.py --caso CASO --immagine DECIFRATO.raw      # poi elabora.py come al solito
```

- **La password non va mai sulla riga di comando** (si vedrebbe in `ps`): `--file-password FILE` (prima riga del file, permessi 600), oppure `--password-stdin`, oppure `--var-password NOME` (variabile d'ambiente). Con `--chiave-ripristino` la stringa è la chiave di ripristino a 48 cifre. Lo script non la stampa e non la salva né nel riepilogo né nel caso; va comunque dichiarato nel report *che* si è decifrato e con quale tipo di chiave, mai la chiave.
- L'immagine è letta in sola lettura; l'uscita non deve esistere (non si sovrascrive nulla), è scritta in `USCITA.part` e rinominata alla fine. Su stdout esce un JSON con lo SHA-256 della sorgente e del raw, le dimensioni, l'offset usato e gli avvisi: copiarlo nel registro delle attività. L'uscita va **fuori** dalla cartella delle evidenze.
- Un volume decifrato è un file system nudo, senza tabella delle partizioni: `crea-caso` lo sceglie da solo come principale. Il raw intermedio non si può evitare: i comandi di Sleuth Kit vogliono un file, non un oggetto Python.
- Senza la chiave, il volume resta cifrato e non analizzabile. Se la libreria non si installa su quel sistema (ruote precompilate per macOS arm64/x86-64, Linux e Windows; altrimenti serve un compilatore), si ripiega sulla procedura manuale (`dislocker`, `bdeinfo`...), dichiarandola.
- **APFS cifrato (FileVault, macOS)**: `prepara-immagine.py --formato apfs` (riconosciuto anche dalla firma `NXSB`; vedi la skill `elabora-disco-macos`). Non c'è una libreria libyal in mezzo: la decifratura è in Python (`cryptography`), perché The Sleuth Kit 4.15 la farebbe solo se compilato con OpenSSL. Con la password o la chiave di recupero personale (`--chiave-ripristino`, `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) scrive il raw dell'**intero contenitore** con i blocchi cifrati dei volumi sbloccati in chiaro; `--settore`/`--n-settori` della partizione "Apple APFS" (da `mmls`). `crea-caso` elenca il volume cifrato con un avviso che contiene il comando esatto.
- Lo stesso riconoscimento e lo stesso script valgono per QCOW2, LUKS1, LUKS2 e LVM2 (vedi la skill `elabora-disco-linux`; LUKS2 è decifrato da un lettore Python con `argon2-cffi` e `cryptography`); VDI ripiega su `qemu-img`.

## Le fasi

| Fase | Script | Che cosa fa | Note |
|---|---|---|---|
| crea-caso | `crea-caso.py` | crea `CASO/caso.db`, registra immagine, hash dichiarato nel contenitore, partizioni, file system, copie shadow | `--calcola-hash` calcola lo SHA-256 di ogni file dell'immagine (minuti: in background); `--sha256` registra un hash già noto |
| enumera | `enumera.py` | tutto il file system nella tabella `sorgente`: percorso, voce MFT, dimensione, cancellati e orfani, quattro date `$STANDARD_INFORMATION` e quattro `$FILE_NAME` | usa `fls -r -m`; con `--bodyfile` riusa un elenco già fatto. Date al secondo |
| estrai-sistema | `estrai-sistema.py` | copia in `CASO/estratti/P<n>/<percorso originale>` i file ammessi, con MD5, SHA-1 e SHA-256 | che cosa: `estrazione.toml` più gli ingressi dei parser; `--elenca` mostra senza estrarre |
| copie-shadow | `copie-shadow.py` | apre ogni copia shadow (VSS) come volume, ne enumera il file system in `sorgente` (colonna `copia_shadow`, ora di creazione in `v_copie_shadow`) ed estrae in `CASO/estratti/P<n>-VSS<k>/` i file ammessi **solo se il loro SHA-256 è diverso** dalla versione viva e dalle copie più vecchie | stesso controllo sul contenuto del volume vivo: nessun tipo non ammesso su disco. Moduli compilati (`libvshadow`, `pytsk3`, `libewf`) da `uv`; E01 e raw |
| parser | (registri `parser.toml`) | ogni parser registrato che trova i suoi file produce hit: sul volume vivo (ambito `P3`) e su ogni cartella `P3-VSS<k>` (con `--copia-shadow k`, hit con `recuperato = 1`). Rispetta `dopo`; ricava prima dal registro il fuso della macchina per i parser che lo richiedono (`richiede_fuso`) | un parser che fallisce non ferma gli altri; nelle copie ci sono solo i file diversi. I parser **in flusso** (`documenti`, `media`, `cifrati`: leggono dall'immagine, nessun file su disco) girano solo sul vivo, a passate da `--minuti-flusso` (8) con ripresa automatica finché finiscono |
| deduplica | `deduplica.py` | marca gli hit con lo stesso tipo e la stessa impronta trovati in ambienti diversi (vivo, cancellato, copia shadow, carving) senza cancellare nulla: principale = il vivo, gli altri sono collegati | reversibile (`--annulla`); viste `v_hit_unici`, `v_timeline_unica`, `v_conteggi_unici` |
| indice | `indice.py` | indice di ricerca a tutto testo (FTS5) su hit e percorsi, normalizzato | incrementale; `cerca.py parola/frase/prefisso/numero/host/parametro/percorso` |

Fuori dalla sequenza, a richiesta:

| Script | A che serve |
|---|---|
| `hash-file.py` | MD5, SHA-1, SHA-256, tipo dalla firma ed entropia **in flusso** per un insieme scelto: `--cartelle-utente`, `--modello "Users/*/Downloads/**"`, `--estensione exe`, `--con-hit`, `--tutto`. Non c'è un predefinito perché costa: `--conta` dice prima quanti file e byte sono |
| `hash-noti.py` | marca i file del caso con **hash noti**: `--base FILE` (NSRL testuale `NSRLFile.txt`, NSRL RDS v3 in SQLite, elenco `md5sum`/`sha1sum`/`sha256sum`), `--tipo nsrl-md5\|nsrl-sha1\|nsrl-rds3\|md5sum\|sha1sum\|sha256sum` (predefinito: dal contenuto), `--elenco noti-buoni\|noti-cattivi`, `--nome`, `--motore auto\|hfind\|python`, `--conta`. Aggiunge alla sorgente l'etichetta `noto: NSRL` o `noto cattivo: NOME`. Vedi "Hash noti" sotto |
| `timeline.py` | esporta la timeline in CSV o TSV per finestra (`--da`, `--a`, UTC) e per tipo (`--tipo "Prefetch%"`); `--con-file-system` aggiunge le date dei file; `--senza-duplicati`, `--sorgente "Users/mario/%"`, `--utente mario`, `--ambiente vivo\|cancellato\|vss\|vss2\|carving` |
| `cerca.py` | interrogazioni pronte: `stato`, `parola`, `frase`, `prefisso`, `numero`, `host`, `parametro`, `percorso`, `url`, `finestra`, `sorgente`, `programma`, `hit`, `sql` |
| `relazione.py` | **bozza di relazione** in Markdown dal database (modello di `analisi-forense/references/report.md`): reperti con hash, esecuzioni e parser, avvisi sull'orologio in testa, schede fisse per sistema (Windows, Linux, macOS, Android) con la fonte di ogni valore, file notevoli, timeline essenziale (`--da`, `--a`, `--parola`, `--max-timeline`), elenchi oltre la soglia in `elenchi/` (`--soglia`), limiti; `--domande FILE`, `--partizione`, `--uscita FILE.md` (`--sovrascrivi`); SHA-256 del Markdown stampato e in `.sha256`. Apre il caso solo in lettura. **Va completata e verificata sull'evidenza dall'analista** |
| `collauda.py` | confronto con un caso dello strumento di riferimento (`Case.mfdb`) della stessa evidenza: **tabella completa per tipo** (nostri vivo / copie shadow / recuperati, lo strumento di riferimento parsing / carving, abbinati con chiave automatica, nota) e, con `--tipo`, valori campo per campo; `--senza-abbinamento` e `--senza-tabella` la accorciano |

Opzioni utili di `elabora.py`: `--elenca` (che cosa farebbe), `--solo FASE`, `--salta FASE` (per esempio `--salta copie-shadow`), `--parser NOME`, `--copia-shadow N`, `--rifai NOME|parser|copie-shadow|deduplica|indice|tutto`, `--partizione P2`, `--bodyfile FILE`, `--minuti-copie N`, `--minuti-flusso N`, `--flusso-opzione OPZIONE` (per allargare o restringere l'ambito dei parser in flusso, ripetibile), `--max-passate-flusso N`, `--json`.

## Hash noti (NSRL e elenchi propri)

Dopo aver calcolato gli hash (`hash-file.py`, o `crea-caso --calcola-hash`), `hash-noti.py` li confronta con una base e scrive
un'**etichetta** sulle sorgenti: `noto: NOME` per i **noti-buoni** (software conosciuto, da scartare: l'NSRL) e
`noto cattivo: NOME` per i **noti-cattivi** (malware, file illeciti, IOC). Il contenuto dei file non si rilegge: si usano gli
hash già nel database. Rilanciato con lo stesso nome sostituisce le proprie etichette (autore `hash-noti`).

```sh
S=${CLAUDE_SKILL_DIR}/scripts
uv run $S/hash-noti.py --caso CASO --base NSRLFile.txt                                   # NSRL testuale, noti-buoni
uv run $S/hash-noti.py --caso CASO --base RDS_modern.db --tipo nsrl-rds3                 # NSRL RDS v3 (SQLite, tabella FILE)
uv run $S/hash-noti.py --caso CASO --base ioc.md5 --tipo md5sum --elenco noti-cattivi --nome "elenco IOC"
```

- **Motore `hfind`** (The Sleuth Kit): per `nsrl-md5`, `nsrl-sha1`, `md5sum`; crea l'indice accanto alla base (`hfind -i TIPO BASE`;
  se la cartella non è scrivibile, su un collegamento in `CASO/log/noti/`) e cerca gli hash del caso in un colpo.
- **Motore `python`** (dichiarato nel riepilogo, `motore`): libreria standard, legge la base una volta e tiene in memoria solo gli
  hash del caso. Serve dove `hfind` non arriva: **NSRL RDS v3 (SQLite, non più testo: `hfind` non lo legge)**, `sha1sum`,
  `sha256sum`, e come ripiego (con un avviso) se `hfind` fallisce. `--motore auto` sceglie da solo.
- La base **non si scarica** (la NSRL completa è di molti GB): la fornisce l'utente. Un elenco vuoto o di formato ignoto è un errore chiaro.
- Per un RDS v3 si cercano SHA-256, SHA-1 e MD5 (le colonne che ci sono); l'NSRL testuale ha SHA-1 e MD5.

Filtrare i noti: `cerca.py ... --senza-noti` (sui sottocomandi `parola`, `frase`, `prefisso`, `numero`, `host`, `parametro`,
`finestra` e `sorgente`) toglie ciò che viene da file marcati `noto: ...`; i `noto cattivo: ...` restano. Per le altre interrogazioni (timeline, `sql`):

```sql
-- i file del caso che NON sono noti-buoni
SELECT s.* FROM sorgente s WHERE s.tipo = 'file' AND s.sha256 IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM etichetta e WHERE e.sorgente_id = s.sorgente_id AND e.etichetta LIKE 'noto: %');
-- i noti cattivi, con il nome nella base
SELECT s.percorso, e.etichetta, e.nota FROM etichetta e JOIN sorgente s USING (sorgente_id) WHERE e.etichetta LIKE 'noto cattivo: %';
-- hit della timeline che non vengono da file noti-buoni
SELECT * FROM v_timeline t WHERE NOT EXISTS (SELECT 1 FROM posizione p JOIN etichetta e ON e.sorgente_id = p.sorgente_id
  WHERE p.hit_id = t.hit_id AND p.ordine = 0 AND e.etichetta LIKE 'noto: %');
```

## Leggere i risultati

```sh
uv run S/cerca.py --caso CASO stato                                   # fasi, file estratti, hit per tipo, errori
uv run S/cerca.py --caso CASO finestra 2024-03-05T09:30 2024-03-05T10:00
uv run S/cerca.py --caso CASO programma calc                          # esecuzioni da tutte le fonti
uv run S/cerca.py --caso CASO parola "mario downloads" --limite 100  # tutte le parole, maiuscole e accenti indifferenti
uv run S/cerca.py --caso CASO numero "333 123 4567"                   # il numero in ogni forma (a gruppi o compatto)
uv run S/cerca.py --caso CASO host esempio.org                        # URL, macchine e posta per host
uv run S/cerca.py --caso CASO percorso "System32 config SAM"          # nei percorsi dei file: vivo e copie shadow ("presente_in")
uv run S/cerca.py --caso CASO sorgente "Users/mario/Downloads/%"      # file e hit ricavati da essi
uv run S/cerca.py --caso CASO hit 2273                                # scheda completa: campi, sorgente, posizione, comando che l'ha prodotto
uv run S/timeline.py --caso CASO --da 2024-03-05 --a 2024-03-06 --uscita timeline.csv
```

Per domande che gli script non coprono, interroga direttamente il database **in sola lettura**: `sqlite3 -readonly CASO/caso.db` oppure `cerca.py … sql "SELECT …"`. Tabelle, viste ed esempi sono in `references/database.md`.

Come leggere:

- **Tutte le date sono UTC.** `ora_locale = 1` vuol dire che la fonte era in ora locale ed è stata convertita con il fuso dichiarato: se il fuso era sbagliato, quella data è sbagliata.
- **`recuperato = 1`**: l'hit viene da una copia shadow, da un file cancellato o da carving, non dal volume vivo.
- **Un conteggio a zero non è un'assenza.** Può mancare il parser, il file può essere stato rifiutato o illeggibile: controlla `stato` (errori, avvisi, "senza ingresso") prima di scrivere "non risulta".
- **Le date dei file hanno la precisione del secondo** (vengono da `fls`); le date dentro gli artefatti hanno la precisione della fonte. Su FAT/exFAT sono UTC solo se il fuso è noto o dichiarato dal volume (vedi la sezione sulle chiavette); su FAT la data di accesso ha solo il giorno.
- Gli hit descrivono **account e dispositivi**, non persone.
- **Copie shadow.** Ogni copia è un volume a sé: i suoi file stanno in `sorgente` con `copia_shadow = k` (in `v_copie_shadow` l'ora di creazione) e gli hit dei suoi file hanno `recuperato = 1` e come sorgente la versione estratta da `P3-VSS<k>`. Dalla copia si estrae soltanto ciò che **differisce** dal vivo e dalle copie precedenti: una versione uguale non produce hit duplicati. Un file che in una copia ha contenuto non valido per il suo tipo (per esempio un Prefetch scritto a metà al momento dello snapshot, con dentro i dati di un file precedente) viene rifiutato dal controllo sul contenuto e compare tra gli avvisi di `stato`.
- **Duplicati.** Gli hit uguali in ambienti diversi non si cancellano: `deduplica.py` li collega al principale (`hit_duplicato`). Per i conteggi e la timeline senza ripetizioni: `v_conteggi_unici`, `v_timeline_unica`, `timeline.py --senza-duplicati`, `cerca.py … --solo-unici`. Lo strumento di riferimento invece scarta i duplicati ricavati per carving e non apre le copie shadow come volumi (ne fa carving nei file `System Volume Information\{…}`).

## Collaudo contro lo strumento di riferimento

Se esiste un caso dello strumento di riferimento della stessa evidenza:

```sh
uv run S/collauda.py --caso CASO --riferimento /percorso/Case.mfdb --uscita collaudo.md
uv run S/collauda.py --caso CASO --riferimento /percorso/Case.mfdb --tipo "Prefetch Files - Windows 8/10/11"
```

Il file dello strumento di riferimento è aperto in sola lettura. Si confrontano gli hit di *parsing* (con i sotto-tipi derivati): quelli che lo strumento di riferimento ricava per carving non sono replicati e la tabella li mostra a parte. Una differenza non dice chi ha ragione: va guardata sull'evidenza.

## Altri comandi di The Sleuth Kit

Il plugin usa da solo `img_stat`, `img_cat`, `mmls`, `fsstat`, `fls`, `icat`, `istat`, `blkls` e `fiwalk`; facoltativi, per l'attribuzione dei riscontri del carving, `blkcalc`, `blkstat`, `ifind`, `ffind` (`/forense:recupero-da-flusso`) e, per gli hash noti, `hfind` (`hash-noti.py`, che senza `hfind` legge la base in Python). Per una domanda che richiede altro (file cancellati senza nome, journal, dischi macOS APFS) c'è l'elenco completo dei 33 comandi, con opzioni, ricette e i comandi da non usare perché scrivono su disco: `${CLAUDE_SKILL_DIR}/../analisi-forense/references/sleuthkit.md`.

## Chiavette, schede SD, partizioni EFI (FAT12/16/32, exFAT)

`crea-caso` riconosce FAT ed exFAT anche come volume nudo senza tabella delle partizioni (tipico delle chiavette: una partizione `P1` al settore 0, scelta come principale) o con MBR/GPT. `enumera` e i parser in flusso li trattano come gli altri volumi, con tre differenze da conoscere:

- **Date.** FAT scrive l'**ora locale del dispositivo, senza fuso**, con risoluzione di 2 s (la data di accesso ha solo il giorno). Sono convertite in UTC **solo se il fuso è noto** (`crea-caso.py --fuso Europe/Rome`, poi rilanciare `enumera`); senza fuso le colonne UTC restano vuote, il valore originale sta negli attributi `modificato_locale`, `creato_locale`, `accesso_locale` e un avviso lo dice: mai ora locale spacciata per UTC. exFAT dichiara lo scostamento dall'UTC (che The Sleuth Kit ignora): `enumera` lo rilegge e dà UTC esatto. L'attributo `data_fs` dice come è stata trattata ogni voce.
- **File cancellati.** `fls` li elenca con nome (8.3: primo carattere `_`; nomi lunghi interi; cartelle cancellate coi figli), date e cluster iniziale; la catena FAT è azzerata, quindi il contenuto è una **congettura** (cluster contigui). `icat` lo legge con o senza `-r` (identico) saltando i cluster oggi allocati. `enumera` valuta ogni file in `fat_affidabilita`: **Alta** (un cluster), **Media** (contiguità assunta o frammentazione presunta: i parser lo leggono con un avviso, verificare), **Bassa** (cluster iniziale riusato da un altro file, contenuto troncato, intervallo che ingloba un altro file cancellato: `cancellato = 2`, **escluso dai parser di formato** perché il contenuto può essere di un altro file). La motivazione sta in `fat_motivo`.
- **Hit.** I file cancellati letti hanno `recuperato = 1`. Un file frammentato e cancellato può risultare Media con contenuto giusto (TSK salta i cluster allocati) o Bassa se il frammento mancante è finito in un altro file cancellato: nessun contenuto falso è spacciato per buono, ma la Media non è una prova.

## Limiti dichiarati

- Dischi Windows (NTFS) e volumi FAT/exFAT (sezione sopra) qui; per Linux (ext2/3/4) vedi `elabora-disco-linux`. Una partizione per volta: predefinita la NTFS più grande; senza NTFS la ext più grande; con una sola partizione, quella; nessuna se il volume più grande è cifrato o LVM. `--partizione` per le altre.
- Niente carving, niente membri di archivio nei parser in flusso, niente derivazioni (ricerche dagli URL, identificatori): previsti, non ancora scritti. Quello che lo strumento di riferimento ricava per carving da copie shadow e spazio non allocato (versioni intermedie di file riscritti più volte) qui non c'è: le copie shadow danno una versione per copia, non la storia dei blocchi.
- Copie shadow: solo volumi NTFS in E01 o raw; i flussi alternativi con nome si enumerano (non le date `$FILE_NAME`, che restano vuote); i file cancellati dentro la copia si enumerano ma non si estraggono.
- Le ricerche a tutto testo indicizzano testi, elenchi e identificativi di evento: non date, né numeri senza ruolo, né il contenuto dei file.
- I parser disponibili sono quelli elencati da `elabora.py --elenca`; tipi, trappole e interrogazioni per domanda d'indagine sono in /forense:artefatti-windows.
- Il disco intero non è stato provato su più di un'immagine (un portatile Windows 11 con cinque copie shadow): su altri sistemi (XP, Windows 7, volumi molto grandi) i tempi e i formati non sono verificati.
- È uno strumento di studio: non sostituisce un prodotto certificato né la verifica dell'analista.

## Per chi aggiunge un parser

Il contratto è in `${CLAUDE_PLUGIN_ROOT}/lib/CONTRATTO-PARSER.md`. Aggiungere un parser non richiede di toccare questa skill: basta lo script, la voce nel `parser.toml` della sua skill e la prova.
