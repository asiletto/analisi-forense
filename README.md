# skill-forensi

Skill per [Claude Code](https://claude.com/claude-code) per l'analisi forense digitale con strumenti liberi, in italiano.

Il repository è un *marketplace* di plugin con un plugin solo, **`forense`**. Il plugin insegna a Claude a elaborare l'immagine di un disco **Windows, Linux o macOS**, un telefono Android o un dump di RAM come farebbe uno strumento commerciale usando **The Sleuth Kit** e script **Python**: costruisce un database SQLite del caso con il file system, gli artefatti e la timeline, e offre i comandi per interrogarlo e per collaudarlo contro un caso dello strumento di riferimento reale.

> **Strumento di studio.** Nasce per imparare e per le esercitazioni (CTF, gare DFIR). Non è certificato, non è completo e può sbagliare. Ogni fatto che finisce in una relazione va riverificato sull'evidenza, con un secondo strumento quando conta. Chi lo usa su un caso reale ne risponde.

---

## Che cosa contiene

Dodici skill. Elaborano e costruiscono il caso (dischi Windows, Linux e macOS, dump di RAM, telefoni Android) e ne spiegano gli artefatti e il metodo.

| Skill | A che serve |
|---|---|
| `/forense:elabora-disco-windows` | **L'orchestratore.** Dall'immagine al database del caso: partizioni, copie shadow, elenco completo del file system con date e file cancellati, estrazione controllata dei soli file di sistema, lancio di tutti i parser, timeline unificata, ricerca a testo pieno, deduplica, collaudo contro lo strumento di riferimento. Il motore è **generico**: elabora anche i dischi Linux |
| `/forense:elabora-disco-linux` | **Disco Linux (ext2/3/4).** Guida all'elaborazione di un'immagine Linux con lo stesso motore: scelta della partizione radice, fuso dalla configurazione, parser degli artefatti Linux; XFS/Btrfs/LVM/LUKS vanno convertiti prima |
| `/forense:elabora-disco-macos` | **Disco macOS (APFS).** Riconosce il contenitore APFS (partizione GPT o volume nudo), elenca i volumi con `pstat` e li elabora con lo stesso motore (`-P apfs -B`); il volume Data è il principale. **Istantanee APFS** trattate come le copie shadow (solo i file diversi dal vivo, distinguibili nella timeline); **carving dello spazio libero** del contenitore dal bitmap più la coda di liberazione, dove stanno i file appena cancellati. I volumi cifrati con FileVault si preparano prima con `prepara-immagine.py --formato apfs`; niente slack |
| `/forense:artefatti-macos` | **6 parser** macOS: versione del sistema e nome del computer, account locali (mai hash), cronologie zsh/bash, LaunchAgents/LaunchDaemons, app installate, reti Wi-Fi conosciute (mai password) |
| `/forense:artefatti-linux` | **10 parser** Linux: account e gruppi, journal di systemd, cronologie della shell, accessi utmp/wtmp/btmp, cron, persistenza/avvio (unità systemd, `*.wants`, autostart, `rc.local`, `ld.so.preload`), pacchetti dpkg/apt, rete e identità del sistema, cestino e file recenti, **file cancellati su ext3/4** recuperati con nome e contenuto dalle copie vecchie di inode e cartelle nel journal |
| `/forense:artefatti-windows` | **22 parser** degli artefatti di Windows: registro (sistema, programmi, persistenza, utente, shellbag, PCA), eventi, Prefetch, LNK e jump list, attività pianificate, USN/$LogFile/$MFT, SRUM, Amcache, Cestino, SetupAPI (USB), documenti, media, file cifrati/strumenti anti-forensi |
| `/forense:artefatti-browser` | **5 parser** per Chrome ed Edge (Chromium) e per **Firefox e Tor Browser**: cronologia, visite, download, ricerche, cookie, autofill, favicon, top sites; cache, Local Storage, Sync Data, IndexedDB, sessioni; WebCache ESE di Edge/IE; **decifratura delle password salvate e dei cookie** (catena DPAPI offline, anche v20/App-Bound); di Firefox anche segnalibri, moduli, accessi salvati (senza credenziali) e sessioni con le schede aperte e chiuse |
| `/forense:recupero-da-flusso` | **Carving** per firma da spazio non allocato, pagefile/swapfile/hiberfil e slack: immagini, video, audio, archivi, PDF, RTF, PSD — replica gli hit `hit_type=1` dello strumento di riferimento; ogni riscontro dice in quale blocco sta e a quale file appartiene (slack di quale file, oppure spazio libero) |
| `/forense:archivi` | Apre gli archivi (ZIP, TAR, GZIP, anche **annidati**) in memoria e registra i file contenuti come sorgenti a sé, così che gli altri parser analizzino anche i file *dentro* gli archivi |
| `/forense:artefatti-memoria` | **Dump di RAM** Windows e Linux x86 con **Volatility 3**: sistema e ora del dump, processi (anche terminati, con righe di comando), connessioni di rete, servizi, regioni malfind, comandi bash, DLL caricate, handle, hive e chiavi di avvio/UserAssist del registro in memoria, file in cache, variabili d'ambiente (segreti omessi), SID e sessioni, moduli del kernel (anche nascosti), file aperti, indizi di rootkit; solo nomi e metadati, mai contenuti; nello stesso caso e nella stessa timeline del disco della macchina |
| `/forense:artefatti-android` | **6 parser** per la partizione `/data` di un telefono Android (cartella o TAR/TAR.GZ letto in flusso, acquisizione già decifrata): SMS/MMS e Google Messages, allegati MMS (tipo, nome, hash, firma; mai il contenuto), registro chiamate, contatti, app installate (`packages.xml` anche in formato binario ABX), **uso delle app** (`usagestats` XML e protobuf V1/V2, con gli eventi primo piano/sfondo/schermo), account (solo nome e tipo), reti Wi-Fi e dispositivi Bluetooth (mai chiavi), informazioni del dispositivo; **WhatsApp** (messaggi, chat e partecipanti, contatti, chiamate, allegati con l'hash dichiarato confrontato con il file) e **Telegram** (messaggi, dialoghi, utenti, con il formato TL decodificato solo dove è verificabile); di Signal e dei backup cifrati di WhatsApp solo la presenza, senza decifrare nulla; allegati di Google Messages con hash e firma letti in flusso; Chrome, Edge, Samsung Internet e Firefox per Android con i parser dei browser |
| (script `relazione.py`) | **Bozza di relazione** dal database del caso: reperti con hash, avvisi sull'orologio in testa, schede fisse per sistema con la fonte di ogni valore, file notevoli, timeline essenziale, elenchi completi in allegato, limiti; da verificare e completare |
| `/forense:analisi-forense` | **Il metodo d'indagine:** catena di custodia, ordine di lavoro, comandi per ogni tipo di evidenza (disco, RAM, rete, Android), errori tipici, modello di relazione |

In tutto **52 parser** (29 per Windows e di formato, 10 per Linux, 6 per macOS, 6 per Android, 1 per la RAM). I nomi dei tipi di artefatto e dei campi seguono quelli dello strumento di riferimento dove esistono, per rendere i risultati confrontabili; gli artefatti solo-Linux senza un nome consolidato stanno nel gruppo "Nostri", in italiano.

Dettagli, comandi e limiti per ogni parser: [plugins/forense/README.md](plugins/forense/README.md) e i file `references/` di ogni skill.

---

## Gli strumenti usati dalle skill

Il plugin **non installa nulla** e non contiene binari. Si appoggia a strumenti liberi che devono essere già nel sistema, e a librerie Python che `uv` scarica da solo al primo lancio di ogni script.

### 1. The Sleuth Kit — lettura dell'immagine

Tutta la lettura del disco passa da [The Sleuth Kit](https://www.sleuthkit.org/) (TSK), richiamato a riga di comando. L'immagine è aperta **sempre in sola lettura**.

| Comando TSK | Uso nel plugin |
|---|---|
| `img_stat` | riconosce il formato immagine (E01, raw, VMDK…) e la dimensione |
| `mmls` | elenca le partizioni e trova l'offset del volume NTFS |
| `fsstat` | parametri del file system (dimensione cluster, posizione della MFT) |
| `fls` | elenca ricorsivamente il file system, compresi i file cancellati, con le date (produce il *bodyfile*) |
| `icat` | legge il contenuto di un file **in flusso**, dato il suo inode — il cuore dell'analisi senza estrazione |
| `istat` | metadati di un singolo inode |
| `blkls` | estrae lo spazio **non allocato** e lo **slack**, per il carving |
| `fiwalk` | elenca in una volta le porzioni di ogni file: la ricerca dei file cifrati legge così il volume una volta sola invece di aprire l'immagine per ogni file (facoltativo: senza, la ricerca è più lenta ma uguale) |
| `img_cat` | legge intervalli grezzi del volume |
| `blkcalc`, `blkstat`, `ifind`, `ffind` | attribuiscono i riscontri del carving: blocco del volume, se è allocato, a quale inode e a quale file appartiene (facoltativi: senza, il carving funziona ma senza attribuzione) |
| `hfind` | cerca gli hash dei file del caso in una base di file noti (NSRL, elenchi md5sum) per `hash-noti.py` (facoltativo: senza, la base si legge in Python) |
| `ils` | elenca gli **inode non allocati** (ext2/3/4: modo, uid/gid, dimensione, date): base del recupero dei file cancellati su ext (facoltativo: senza, il parser `file-cancellati-ext` non produce nulla) |
| `jls` | elenca le voci del **journal** ext3/4: serve solo a confrontare il numero di transazioni (i blocchi del journal si decodificano nel plugin, perché `jls` sbaglia i tag dei journal a 64 bit o con checksum v3) (facoltativo) |
| `jcat` | legge un blocco del journal: blocchi di puntatori indiretti di ext3 per il recupero dei file cancellati (facoltativo) |

Per le **immagini E01** (EnCase) TSK dev'essere compilato con **libewf**. Le **copie shadow** (VSS) sono lette con **libvshadow**. TSK legge nativamente anche i dischi **VMDK** di VMware.

### 2. uv + Python — i parser

Ogni parser è uno script Python autosufficiente secondo [PEP 723](https://peps.python.org/pep-0723/): le dipendenze sono dichiarate nell'intestazione dello script e [`uv`](https://docs.astral.sh/uv/) le installa in un ambiente isolato al primo lancio (ruote precompilate, pochi secondi). Non serve installare Python a parte. Gli script girano con `-I` (ambiente isolato) per non caricare codice dalla cartella dell'evidenza.

Le librerie Python usate, e che cosa leggono:

| Libreria PyPI | Che cosa interpreta |
|---|---|
| `regipy` | hive del registro di Windows (SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat) |
| `libevtx-python`, `python-evtx` | registri eventi `.evtx` |
| `libscca-python` | file Prefetch `.pf` (compressi inclusi) |
| `libesedb-python` | database ESE/EDB: SRUM (`SRUDB.dat`), WebCache di Edge/IE |
| `olefile` | contenitori OLE: jump list, vecchi documenti Office, metadati |
| `pycryptodome` | DPAPI e AES-GCM, per decifrare le password dei browser |
| `libqcow-python`, `libbde-python`, `libluksde-python`, `libvslvm-python` | preparazione in raw dei dischi QCOW2, BitLocker, LUKS1 e LVM2 (`prepara-immagine.py`) |
| `argon2-cffi`, `cryptography` | decifratura dei volumi **LUKS2** in puro Python (Argon2id/Argon2i, AES-XTS/CBC) in `prepara-immagine.py` |
| `volatility3` | **dump di RAM** Windows e Linux (Volatility 3 come libreria: nessun programma da installare): processi, rete, servizi, DLL, registro in memoria, moduli del kernel, file aperti… |
| `libewf-python`, `libvshadow-python`, `pytsk3` | accesso a E01 e copie shadow a livello di libreria dove serve |
| *libreria standard* (`zipfile`, `tarfile`, `gzip`, `sqlite3`, `struct`…) | archivi, carving, parser dei database SQLite dei browser, DPAPI in puro Python |

I formati proprietari più ostici (LevelDB/snappy, blockfile della cache, SNSS delle sessioni, protobuf di Sync, shell item del registro, replay del log delle transazioni degli hive) sono interpretati con codice **in puro Python** dentro la libreria del plugin, senza dipendenze esterne.

### 3. Il database del caso — SQLite con FTS5

Il risultato è un unico file `caso.db` (SQLite) con uno schema in italiano che ricalca il modello dati dello strumento di riferimento: `sorgente`, `hit`, `frammento`, `posizione`, `campo`, `etichetta`, più viste pronte (`v_timeline`, `v_url`, `v_identificatori`, `v_esecuzioni`, `v_duplicati`…) e una ricerca a **testo pieno (FTS5)**. Serve un SQLite compilato con FTS5 (quello di sistema di macOS e Linux di solito lo è).

### 4. La libreria comune

Gli script non duplicano codice: tutto ciò che è condiviso sta in [`plugins/forense/lib/`](plugins/forense/lib/).

| Modulo | Responsabilità |
|---|---|
| `immagine.py` | The Sleuth Kit: partizioni, lettura in flusso per inode, bodyfile, hash in flusso, carving, classificatore dei tipi estraibili |
| `casodb.py` | API del database del caso: sorgenti, hit, frammenti, etichette, hash, membri di archivio |
| `flusso.py` | lettura in memoria dei file sospetti (`icat` → `BytesIO`), senza mai scrivere su disco |
| `copie_shadow.py` | gestione delle copie shadow del volume (VSS) |
| `registro.py` | apertura degli hive e replay unificato del log delle transazioni |
| `shellitem.py` | decodifica degli shell item (shellbag, LNK, jump list) |
| `archivio.py` | apertura e ispezione degli archivi in memoria, con protezioni anti zip-bomb |
| `ricerca.py` | indicizzazione e ricerca a testo pieno |
| `tempo.py` | conversioni di data (FILETIME, epoch, WebKit, DOS, fusi di Windows) sempre in **UTC** |
| `parser_comune.py` | CLI comune, ripresa, riepilogo JSON, registrazione degli errori |
| `ext_cancellati.py` | recupero dei file cancellati su ext3/4: inode non allocati, decodifica del journal jbd2, ricostruzione di nomi, date e blocchi |
| `attribuzione.py` | attribuzione dei riscontri del carving a blocco, inode e file proprietario |
| `android.py` | SQLite Android in sola lettura (WAL su copia temporanea), lettura tollerante allo schema, tempi Android, decodificatore ABX |
| `macos.py` | plist di macOS, utente dal percorso, date Cocoa |
| `protobuf_minimo.py` | decodificatore protobuf minimo in puro Python (statistiche d'uso di Android) |
| `tipi_comuni.py` | definizioni di tipo condivise, allineate a `tipi-riferimento.tsv` |

Il contratto che ogni parser deve rispettare è in [`plugins/forense/lib/CONTRATTO-PARSER.md`](plugins/forense/lib/CONTRATTO-PARSER.md).

---

## Requisiti

- **Claude Code**.
- **The Sleuth Kit** nel `PATH` (`mmls`, `fsstat`, `fls`, `icat`, `istat`, `img_stat`, `img_cat`, `blkls`; facoltativi `fiwalk`, `ils`, `jls`, `jcat`, `blkcalc`, `blkstat`, `ifind`, `ffind`, `hfind`), compilato con **libewf** per le immagini E01.
- **uv** ([installazione](https://docs.astral.sh/uv/getting-started/installation/)): lancia gli script e installa da solo le dipendenze Python. Serve la rete al primo lancio di ogni parser.
- **SQLite con FTS5**.
- macOS o Linux. Python non va installato a parte: lo gestisce `uv`.
- **Facoltativi, solo per certe evidenze** (dichiarati; il plugin li usa se ci sono e, se mancano, lo dice):
  - **simboli di Volatility** per la RAM: i pacchetti `windows.zip` per Windows, il profilo ISF del kernel esatto per Linux (skill `artefatti-memoria`);
  - le librerie **libyal** (`libqcow-python`, `libbde-python`, `libluksde-python`, `libvslvm-python`), che `uv` installa da solo, per preparare i dischi QCOW2, BitLocker, LUKS1 e LVM2 con `prepara-immagine.py`: nessun programma esterno, nessun FUSE, nessun privilegio di amministratore, anche su macOS;
  - `argon2-cffi` e `cryptography`, che `uv` installa da solo, per decifrare i volumi **LUKS2** in Python, anche su macOS;
  - **`qemu-img`** solo per i dischi VDI;
  - **`cryptsetup`** (solo Linux, in un ambiente isolato) solo per i LUKS2 che il lettore Python non apre: giornale dm-integrity con MAC o cifrato, ricifratura in corso, cifrari diversi da AES, Serpent, Twofish e Camellia.

Lo script `verifica-ambiente.py` della skill `elabora-disco-windows` controlla che ci sia tutto e dice che cosa manca. Non installa nulla.

---

## Installazione

In Claude Code (quando il repository sarà pubblicato):

```
/plugin marketplace add asiletto/analisi-forense
/plugin install forense@skill-forensi
```

Poi, in una conversazione: «elabora questo disco Windows: `/percorso/immagine.E01`, caso in `~/casi/prova`».

---

## Avvertenze

- **L'evidenza non viene mai modificata**: l'immagine è aperta in sola lettura e tutto il prodotto va nella cartella del caso, che scegli tu e che deve stare **fuori** dalla cartella dell'evidenza.
- **Nessun file sospetto finisce sul disco.** Dall'immagine vengono copiati solo file di sistema (hive, `.evtx`, database SQLite/ESE di sistema, `.lnk`, Prefetch, metadati NTFS, log di testo, attività pianificate, master key DPAPI), ciascuno dopo un controllo sulla struttura. Eseguibili, script, archivi, documenti, media, pagine web e contenuti di cache sono letti **solo in flusso**: nel database finiscono hash, dimensione e tipo, mai il contenuto. I byte recuperati dal carving e i membri degli archivi non toccano mai il disco. Su una macchina con antivirus un file ostile estratto verrebbe bloccato — e resterebbe comunque un rischio.
- **Le password e i cookie dei browser decifrati sono un dato sensibile**: vengono salvati nel caso con un'etichetta apposita. La cartella del caso contiene dati dell'evidenza (hive, cronologie, registri, credenziali): trattala con la stessa riservatezza dell'immagine e **non metterla in un repository**.
- **Limiti attuali**:
  - **File system letti direttamente**: NTFS, ext2/3/4, APFS (macOS), FAT12/16/32 ed exFAT (chiavette, schede SD, partizioni EFI, anche nudi), in container E01, raw, VMDK, VHD e VHDX. La partizione principale, anche di un volume nudo, viene scelta da sola. Altri file system (XFS, Btrfs…) vanno convertiti a mano.
  - **Da preparare prima** in un raw con `prepara-immagine.py`, in sola lettura e con la password data da file, mai sulla riga di comando: dischi **QCOW2** e **VDI**, volumi **LVM2** (non su più dischi) e volumi **cifrati** (BitLocker, LUKS1, LUKS2, FileVault). Il plugin li riconosce dalla firma, anche un QCOW2 senza estensione, e invece di produrre un caso vuoto si ferma e stampa il comando esatto.
  - **LUKS2** con un lettore Python (anche dalla copia di riserva dell'intestazione): AES, Serpent, Twofish e Camellia (xts-plain64, cbc-plain64, cbc-essiv; Serpent e Twofish in Python puro, circa 16 e 1,6 MB/s) e volumi con integrità dm-integrity (hmac-sha1/256/512, aes-gcm-random), con il tag di ogni blocco verificato e i blocchi alterati segnalati, mai nascosti. I rari casi restanti vanno aperti con `cryptsetup open --readonly` in un Linux isolato.
  - **FileVault** con la password o la chiave di recupero personale (`prepara-immagine.py --formato apfs`), salvo i Mac con T2 o Apple Silicon (chiave legata all'hardware). Lo spazio libero dei volumi cifrati resta cifrato.
  - **FAT/exFAT**: date FAT in ora locale convertite solo con il fuso noto, exFAT con lo scostamento UTC del volume; cancellati con un'affidabilità (i frammentati o sovrascritti non vengono analizzati).
  - **Browser**: password v20/App-Bound di Chrome ed Edge e cookie v20 di Chrome si decifrano offline solo con la catena completa (password di logon dell'utente, non basta l'hash NT, più SYSTEM/SECURITY, master key di sistema e SystemKeys); altrimenti restano dichiarati non decifrabili con il motivo. I cookie v20 di Edge, che usa un formato app-bound diverso, non si decifrano.
  - **Carving e archivi**: il carving non ricompone i file frammentati e salta i formati senza fine affidabile; gli archivi 7z/RAR/CAB non vengono espansi.
  - **Collaudo**: il confronto con lo strumento di riferimento riguarda gli hit ricavati per parsing; il carving è mostrato a parte.
- I nomi dei tipi di artefatto e dei campi riprendono quelli di uno strumento forense commerciale di riferimento. Questo progetto non è affiliato né approvato dal suo produttore: ne riusa la nomenclatura solo per rendere confrontabili i risultati.

---

## Sviluppo

```sh
uv run plugins/forense/lib/prove/prova_lib.py                                  # prove della libreria (dati sintetici)
uv run plugins/forense/skills/artefatti-windows/prove/prova_prefetch.py        # prova di un singolo parser
strumenti/copertura.sh                                                         # tutte le prove, con la copertura (-m: righe scoperte)
claude plugin validate ./plugins/forense
claude plugin validate --strict .
```

Ogni script Python ha la sua prova in `prove/prova_<nome>.py`, con soli dati sintetici: si lancia con `uv run <prova>` (che risolve da sé le dipendenze PEP 723, comprese `regipy` e `libesedb-python`) e stampa l'esito. Le prove (86) coprono il **98,8%** delle righe di `skills/` e `lib/` (misura del 14/12/2026 con `strumenti/copertura.sh`, che misura anche i sottoprocessi `uv run` lanciati dalle prove); le poche righe scoperte sono rami difensivi non raggiungibili con dati validi. Per scrivere un parser: [plugins/forense/lib/CONTRATTO-PARSER.md](plugins/forense/lib/CONTRATTO-PARSER.md).

Nel repository non devono entrare dati di casi reali: né evidenze, né file estratti, né nomi, indirizzi o hash presi da un caso. Le prove usano dati inventati.

---

## Licenza

[MIT](LICENSE) — Copyright (c) 2026 Alessandro Siletto.
