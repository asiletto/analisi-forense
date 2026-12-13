---
name: artefatti-linux
description: Dice quali artefatti di un disco Linux (ext2/3/4) il plugin sa leggere, da quale file nascono, come si interrogano e quali trappole hanno (orari dei log di testo in ora locale, journal systemd binario, account solo locali). Usala quando devi rispondere a una domanda d'indagine su un caso Linux già elaborato (quali account e con quali privilegi, chi si è collegato, che cosa persiste all'avvio, quali comandi di shell, quali pacchetti, quali file sono stati cancellati e se si possono recuperare dal journal), capire un campo di un hit o un errore di un parser, lanciare un singolo parser su file già estratti (/etc/passwd, auth.log, journal), o aggiungere un parser. Per elaborare un disco intero dall'immagine usa /forense:elabora-disco-linux, che li lancia da solo.
compatibility: Richiede uv; le dipendenze Python dei parser si installano al primo lancio (serve la rete). Lavorano su file già estratti o, i parser in flusso, direttamente dall'immagine con The Sleuth Kit (mmls, fls, icat; il parser dei file cancellati anche ils, jls, jcat, img_cat). Solo filesystem ext2/3/4 (TSK): XFS/Btrfs/LVM/LUKS vanno convertiti prima. macOS o Linux.
---

# Artefatti di Linux

Ogni parser è uno script che legge file di un disco Linux e scrive *hit* (un record con campi tipizzati, date UTC, file di origine e posizione) nel database del caso `CASO/caso.db`, con lo **stesso contratto** dei parser Windows (`lib/CONTRATTO-PARSER.md`). Di norma non si lanciano a mano: li lancia l'orchestratore (`elabora.py`, lo stesso di `/forense:elabora-disco-windows`) leggendo `${CLAUDE_SKILL_DIR}/parser.toml` sul volume vivo (ambito `P<n>`). I parser scattano solo se i loro file esistono: su un disco Windows restano "senza ingresso" e viceversa.

I **nomi dei tipi seguono la nomenclatura consolidata del settore forense** dove un nome esiste. I tipi Linux usano: **Bash History, Network Interfaces, OS Information, Recent Files, Scheduled Tasks, SSH Activity, Startup Items, System Logs, Trash, User Accounts** (gruppo `Operating System`). Dove non esiste un nome consolidato (p.es. i gruppi locali, il journal di systemd, i log dei pacchetti, i file cancellati recuperati) si usa un nome italiano con gruppo `Nostri`.

## Regole

- **Date UTC.** Le date binarie (utmp, shadow in giorni dall'epoca, journal) sono già UTC. I log di **testo** di Linux (`auth.log`, `syslog`, `journalctl` esportato) sono spesso in **ora locale** senza fuso esplicito: vanno convertiti con il fuso della macchina (da `etc/timezone` / `etc/localtime`) e marcati; se il fuso non si ricava restano testo, fuori dalla timeline, con un avviso.
- **Segreti non salvati.** Gli hash delle password di `shadow` non si riportano in chiaro: il parser scrive solo lo stato ("impostata/bloccata/nessuna") e l'algoritmo. Le **chiavi private** SSH (`id_*`, `etc/ssh/ssh_host_*_key`) non si estraggono mai su disco: la copia su disco è ammessa solo per i file di sistema/testo riconosciuti (vedi `immagine._classifica_linux`), e `estratti/` non va condiviso (contiene `shadow`, `authorized_keys`).
- **File ostili.** ELF, script (`#!`) e archivi non si copiano mai su disco: si leggono in flusso. `rc.local` e gli script di `cron.daily` sono script → restano in flusso; i parser leggono i file di testo (crontab, unit, config) e il nome degli script, non il loro contenuto eseguibile su disco.
- **Account e dispositivi, non persone.** Gli hit dicono che cosa ha fatto un account, non chi era alla tastiera.
- **Un conteggio a zero non è un'assenza:** guardare `cerca.py … stato` (errori, avvisi, parser senza ingresso).

## Parser disponibili

Tutti pronti, con prova sintetica e collaudo su dischi reali (Debian 12, una partizione Kali, un server cloud Ubuntu da 80 GB).

| Parser | Tipi prodotti (nome consolidato dove esiste) | Fonte in Linux |
|---|---|---|
| `account-linux` | User Accounts; Gruppi locali Linux (nostro) | `etc/{passwd,group,shadow,gshadow,sudoers}`, `etc/sudoers.d/*` |
| `journal-systemd` | Journal di systemd (nostro) | `var/log/journal/**/*.journal`, `run/log/journal/**` (formato binario nativo; unica fonte di log sulle cloud image senza rsyslog) |
| `storia-shell` | Bash History; Cronologia shell (nostro: zsh, sh, ash, python, node, mysql…) | `home/*/.bash_history`, `root/.bash_history` e simili: un hit per comando |
| `accessi-linux` | Accessi al sistema (nostro) | `var/log/wtmp`, `btmp`, `utmp`, `lastlog` (binari utmp, già UTC) |
| `cron-linux` | Scheduled Tasks; Politica cron (nostro) | `etc/crontab`, `etc/cron.d/*`, `var/spool/cron/**`, `cron.allow/deny` |
| `persistenza-linux` | Startup Items | unit e timer systemd (sistema e utente), `*.wants`, autostart `.desktop`, `rc.local`, `ld.so.preload`, `authorized_keys` |
| `pacchetti-linux` | Installed Programs; Attività pacchetti (nostro) | `var/lib/dpkg/status`, `var/log/dpkg.log`, `var/log/apt/history.log` (ora locale: serve il fuso) |
| `rete-sistema` | OS Information; Network Interfaces | `etc/os-release` (o la sua copia in `usr/lib`), `hostname`, `machine-id`, `hosts`, `resolv.conf`, interfaces/netplan |
| `recenti-cestino` | Trash; Recent Files | `.local/share/Trash/info/*.trashinfo`, `recently-used.xbel` |
| `file-cancellati-ext` (in flusso) | File cancellati recuperati (ext) (nostro) | inode non allocati (`ils`) + copie nel journal jbd2 dei blocchi della tabella degli inode e delle cartelle: nome, percorso, date con dtime, blocchi, affidabilità, SHA-256 e tipo letti in flusso |

## Riuso dei parser di formato

I parser **in flusso** di `artefatti-windows`/`archivi`/`recupero-da-flusso` (`documenti`, `media`, `cifrati`, `archivi`, carving) e in gran parte `artefatti-browser` (Chrome/Firefox su Linux usano gli stessi SQLite) **funzionano già** su un disco Linux: sono basati sul contenuto, non sull'OS. L'orchestratore li lancia sul volume e catalogano documenti, immagini, archivi e cronologie dei browser trovati sotto `/home`, `/root`, `/tmp`, ecc.

## account-linux — scheda

Un hit per utente (da `passwd`) correlato con `shadow` (stato/algoritmo password, ultimo cambio, scadenza), `group`/`gshadow` (gruppo primario e supplementari) e `sudoers`/`sudoers.d` (privilegi sudo, anche via appartenenza a `sudo`/`wheel`/`admin`); e un hit per gruppo (da `group`: GID, membri). `Tipo account` = root / di sistema (UID<1000) / utente (UID≥1000). Legge solo gli account **locali** (non LDAP/NIS/SSSD); le regole sudo con alias/include sono segnalate come "da verificare". Date in ora locale nella fonte: nessuna.

## file-cancellati-ext — scheda

**Perché.** Su ext4 (e ext3) cancellare un file azzera il legame nome → inode e svuota l'albero degli extent: `fls` non mostra il nome (compare solo `$OrphanFiles/OrphanFile-N`) e `icat` sull'inode dà zero byte. Il **journal** (jbd2) però tiene copie vecchie dei blocchi di metadati: la **tabella degli inode** (l'inode *prima* della cancellazione, coi puntatori ai blocchi ancora pieni) e le **cartelle** (le voci nome → inode). È la tecnica di ext3grep/extundelete, in Python puro (`lib/ext_cancellati.py`).

**Come funziona** (parser in flusso, ambito = partizione, solo se il file system è ext2/3/4; si ferma con `--minuti` e riprende con `--riprendi`):

1. `fsstat` → geometria (blocco, inode per gruppo, dimensione inode, tabella degli inode e bitmap di ogni gruppo);
2. `ils` → inode **non allocati** (modo, uid/gid, dimensione, date); il **dtime** (ora della cancellazione) si legge dall'inode attuale sul disco;
3. il file del journal (inode 8) letto in flusso con `icat` e decodificato qui (descrittori, commit con data, revoche, tag a 8/12/14/16 byte). Si scandisce **tutto** il journal, non solo il tratto attivo: dopo uno smontaggio pulito il journal risulta vuoto ma le transazioni vecchie sono ancora nei blocchi. `jls` serve solo al confronto del numero di transazioni (non è affidabile con journal a 64 bit o checksum v3), `jcat` a leggere i blocchi di puntatori indiretti di ext3;
4. per ogni inode cancellato: la **versione più recente** nel journal con la **stessa generazione**, con extent/puntatori validi, `links > 0` e `dtime = 0` → elenco dei blocchi; il **nome** e la cartella dalle copie dei blocchi di cartella (cartella ricostruita dal catalogo del caso o dal journal);
5. oltre agli inode non allocati, i **riassegnati**: il cui numero oggi appartiene a un altro file (generazione diversa) ma il journal ha la versione precedente;
6. i blocchi si leggono con `img_cat` **in flusso** (SHA-256/MD5/SHA-1 e tipo dalla firma; byte letti e scartati): **nessun contenuto su disco** e nessuno nel database.

**Campi principali** (tipo `File cancellati recuperati (ext)`, gruppo `Nostri`): Nome del file, Percorso ricostruito, Inode, Dimensione, **Affidabilità del recupero**, Cancellazione (dtime) come data dell'evento, mtime/atime/ctime/crtime (dall'inode prima della cancellazione se c'è nel journal), Stato dell'inode (non allocato / riassegnato), **Fonte del recupero** (ils; journal transazione N per l'inode e per il nome), Commit della transazione, Tipo di file, Modo, UID/GID, Blocchi del contenuto (`inizio+lunghezza`), Blocchi riassegnati ad altri file, Byte letti, Tipo del contenuto (firma), MD5/SHA1/SHA-256, Note sul recupero. Gli hit sono `recuperato = 1`.

**Affidabilità.** *Alta*: i blocchi risultano liberi nella bitmap attuale, inode e dimensione coerenti (`i_blocks` = blocchi trovati), la firma non contraddice l'estensione. *Media*: qualche incoerenza (firma diversa dall'estensione, `i_blocks` diverso, file oltre il limite di lettura, albero degli extent incompleto, bitmap illeggibile; le cartelle e i collegamenti cancellati si elencano ma non hanno contenuto). *Bassa*: uno o più blocchi sono **oggi allocati ad altri file** (l'hash NON si calcola: sarebbe quello di un altro contenuto), oppure il contenuto letto è **tutto a zeri** (blocchi azzerati o scartati con TRIM, tipico dei dischi virtuali con discard: lì la maggior parte dei file recuperati dal journal è così). *Non recuperabile*: nessuna versione dell'inode con i blocchi nel journal (ext2 senza journal, journal già sovrascritto, file cifrato fscrypt, dati inline). "Alta" vuol dire *nulla lo contraddice*, non *certo*: un blocco sovrascritto e poi liberato di nuovo non si può riconoscere.

**Sorgenti.** Ogni inode cancellato ha una riga in `sorgente`: quella già enumerata da `enumera` (`$OrphanFiles/OrphanFile-N`, o con nome se `fls` lo conosce), altrimenti una nuova `$OrphanFiles/inode-N` (`cancellato = 1`, `orfano = 1`); per i riassegnati `$OrphanFiles/inode-N-g<gen>` (`cancellato = 2`). Se il contenuto è stato letto e non è riusato, gli hash vanno anche in `sorgente` (`caso.salva_hash`), quindi la ricerca per hash li trova. Per ogni file con affidabilità Alta o Media e contenuto non a zeri il parser registra anche la **mappa dei blocchi** (attributo `blocchi_ext` della sorgente: estensioni `inizio+lunghezza`, dimensione, dimensione del blocco e del settore; solo geometria, mai il contenuto) e allinea la riga di `sorgente` (dimensione, nome, estensione, percorso recuperato per gli inode non allocati, date dell'inode prima della cancellazione). `icat` per inode darebbe zero byte, ma `flusso.apri_lettore` riconosce la mappa e legge i blocchi con `img_cat`, in memoria: **archivi, documenti, media e cifrati analizzano i file recuperati come quelli vivi**, e i loro hit hanno `recuperato = 1` (anche i membri di un archivio recuperato, registrati come cancellati). `file-cancellati-ext` gira prima di loro (`dopo` nei loro registri). Contratto: `lib/CONTRATTO-PARSER.md` § 11d.

**Opzioni.** `--max-lettura-mib` (predefinito 256: oltre, niente hash), `--limite-file N`, `--senza-contenuto`, `--senza-riassegnati`, `--giornale-max-mib` (memoria per le copie dei metadati), `--conta`, più le opzioni comuni dei parser in flusso (`--minuti`, `--riprendi`, `--ambito`).

**Limiti.**
- **Journal circolare:** conserva solo le transazioni più recenti (di solito 4–128 MiB di metadati): su un disco molto usato i file cancellati da tempo non ci sono più. Transazioni a cavallo del punto di avvolgimento o con l'area dei dati già sovrascritta sono ignorate (l'avviso lo dice).
- **Blocchi riusati:** la bitmap dice solo se un blocco è allocato *adesso*; il riuso viene segnalato, la sovrascrittura seguita da una nuova liberazione no.
- **ext2 / senza journal:** si elencano gli inode non allocati con date e dtime, senza contenuto né nome.
- **`metadata_csum`, `fast_commit`:** i checksum non si verificano (le copie si accettano se la struttura è coerente).
- **Alberi di extent a più livelli:** i nodi interni si cercano nel journal o sul disco (se integri); altrimenti l'elenco è incompleto e il file passa a Media o Non recuperabile.
- **Dati inline** oltre i 60 byte, **fscrypt**, **bigalloc**: non gestiti.
- **Nomi:** quello dell'ultima copia di cartella dell'epoca dell'inode (un file con più nomi ne mostra uno); le voci di cartella tolte dal kernel restano nel blocco ma non si leggono seguendo `rec_len` (si leggono solo dalle copie nel journal); la cartella non ricostruibile è segnalata.
- **Date:** mtime/atime/crtime dalla versione dell'inode PRIMA della cancellazione (se nel journal; l'inode attuale ha mtime = ctime = ora della cancellazione), dtime dall'inode attuale (il journal ha sempre il valore a zero).
- **Analisi a valle:** solo i file Alta/Media non a zeri hanno la mappa dei blocchi (con Bassa il contenuto è perso o riusato); oltre 20000 estensioni la mappa non si registra; se un blocco è stato sovrascritto e poi liberato (non rilevabile) i parser di formato leggono il contenuto che c'è oggi in quei blocchi, quindi l'hash del file recuperato è il riferimento: se non coincide con quello di una copia viva, il contenuto è cambiato.
- **Rumore:** su un sistema attivo i file temporanei creati e cancellati nella finestra del journal producono molti hit (decine o centinaia); filtrare per affidabilità, percorso o `--senza-riassegnati`.
