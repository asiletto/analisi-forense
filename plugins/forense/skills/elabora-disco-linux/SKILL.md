---
name: elabora-disco-linux
description: Elabora in blocco l'immagine di un disco Linux (raw/dd, E01, VMDK già in raw) con file system ext2/3/4 e costruisce il database del caso con gli stessi strumenti liberi del disco Windows - partizioni, elenco completo del file system con date, estrazione controllata dei soli file di sistema e di configurazione, parser degli artefatti Linux (account e gruppi, journal di systemd, cronologie della shell, accessi utmp/wtmp/btmp, cron, persistenza/avvio, pacchetti, rete e identità del sistema, cestino e file recenti), timeline unificata, ricerca. Usala quando l'utente chiede di elaborare, indicizzare o "processare" un disco Linux (Debian/Ubuntu e derivate), di preparare la base di un caso Linux, di fare la timeline o cercare in un'immagine Linux già elaborata. Non è il metodo d'indagine (catena di custodia, quesiti, relazione) - per quello c'è /forense:analisi-forense.
compatibility: Richiede The Sleuth Kit (mmls, fsstat, fls, icat, img_stat, img_cat; con libewf per le immagini E01), uv e SQLite con FTS5. macOS o Linux. The Sleuth Kit legge ext2/3/4 senza modifiche; per XFS, Btrfs, LVM, LUKS o dischi cifrati va prima convertito/montato in sola lettura e riacquisito un raw del file system (vedi sotto). Le dipendenze Python si installano da sole con uv (serve la rete al primo lancio di ogni parser).
---

# Elabora un disco Linux

Trasforma l'immagine di un disco Linux in **un database SQLite del caso** (`CASO/caso.db`), come per il disco Windows e con lo **stesso motore**: ogni artefatto è un *hit* con campi tipizzati, date in UTC, file di origine e posizione. È l'elaborazione "larga" che precede l'indagine, da lanciare una volta e riusare.

Il motore è condiviso: gli script delle fasi (`elabora.py`, `enumera.py`, `estrai-sistema.py`, `cerca.py`, `timeline.py`, …) sono quelli della skill gemella per i dischi, nella cartella `scripts/` del plugin (`skills/elabora-disco-windows/scripts/`). L'orchestratore scopre da solo i parser dai registri `parser.toml` di tutte le skill del plugin e li fa scattare in base ai file che trovano: su un volume Linux scattano i parser Linux (cartella `artefatti-linux`) e i parser di **formato** indipendenti dal sistema (documenti, media, archivi, file cifrati), mentre i parser specifici di Windows restano inerti ("senza ingresso"). Non serve un orchestratore separato.

## Tre regole prima di tutto

1. **L'evidenza è in sola lettura.** Niente si scrive nella cartella dell'immagine. Tutto ciò che viene prodotto va nella cartella del caso, che l'utente sceglie e che non sta né nel plugin né accanto all'evidenza.
2. **Nessun file sospetto sul disco.** Dall'immagine si copiano solo file di sistema, di configurazione e di log che servono ai parser: `passwd/group/shadow`, `sudoers`, journal di systemd, `wtmp/btmp/lastlog`, cronologie della shell, crontab, unità systemd, `os-release`, `hosts`, `resolv.conf`, log di testo, `.trashinfo`, `recently-used.xbel` e simili, riconosciuti per percorso e struttura. Eseguibili ELF, script (`#!`), archivi, documenti, media, pagine web e **chiavi private SSH** non si copiano mai: si esaminano solo in flusso (`hash-file.py`, `icat … | …`). Lo script di estrazione controlla il contenuto e rifiuta il resto: non aggirarlo con `icat > file`. Nulla di estratto si esegue.
3. **Il database è un indice, non la prova.** Ogni fatto che entra in una relazione va riverificato sull'evidenza, partendo dalla sorgente e dalla posizione che l'hit indica. I parser possono sbagliare o essere incompleti: guardare sempre errori e avvisi (`cerca.py … stato`).

## Avvio

Gli script stanno nella cartella `scripts/` del plugin (negli esempi `S`). Si lanciano con `uv run`.

```sh
uv run S/verifica-ambiente.py                                   # manca qualcosa? dice che cosa e come installarlo
uv run S/elabora.py --caso CASO --immagine DISCO.raw --fuso Europe/Rome [--partizione P2]
```

`elabora.py` esegue tutte le fasi nell'ordine (crea-caso, enumera, estrai-sistema, copie-shadow, parser, deduplica, indice) e stampa una tabella con esito, durata, hit ed errori. È **ripetibile**: rilanciato, salta ciò che è già fatto. Su un disco grande lancialo in background e rilancialo se viene interrotto.

- **Partizione.** Un disco Linux ha spesso una piccola partizione EFI FAT, a volte una `/boot` ext4 piccola, e la radice ext4. Senza partizioni NTFS `crea-caso` sceglie da solo come principale la **ext più grande** (la radice, per esempio `cloudimg-rootfs` dei server cloud); se ce n'è una sola (volume nudo) sceglie quella. Per elaborarne un'altra (per esempio la `/boot`) passala con `--partizione` (le sigle le elenca il riepilogo di `crea-caso.py`, es. `P1`). `copie-shadow` non serve su Linux: si può saltare con `--salta copie-shadow`.
- **Fuso.** Molte fonti Linux sono in **ora locale senza fuso scritto**: i log `dpkg.log`/`apt`, la `DeletionDate` del cestino, i log di testo. Passa `--fuso` (nome IANA, es. `Europe/Rome`) perché vengano convertiti in UTC e marcati; il fuso della macchina si legge da `etc/timezone` o dalla destinazione del collegamento `etc/localtime`. Il journal di systemd e gli `wtmp/btmp` sono già in UTC. Se il fuso è ignoto, le date locali restano come testo, fuori dalla timeline, con un avviso.

## File system non ext (XFS, Btrfs, LVM, LUKS, cifrati)

The Sleuth Kit legge solo ext2/3/4 (e i file system Windows). QCOW2, LUKS1, LUKS2, LVM2 e BitLocker li prepara da solo `prepara-immagine.py` con le librerie libyal in Python e, per LUKS2, con un lettore Python proprio (dipendenze PEP 723 installate da `uv`: `libqcow-python`, `libluksde-python`, `libvslvm-python`, `libbde-python`, `argon2-cffi`, `cryptography`; ruote precompilate, nessun compilatore, nessun programma esterno, nessun FUSE, nessun root, anche su macOS): legge l'immagine in sola lettura e scrive il raw del volume convertito o decifrato, poi si elabora quel raw. Per XFS e Btrfs, e per VDI, serve ancora uno strumento esterno.

`crea-caso` riconosce dalla firma i formati da preparare (QCOW2, VDI, LUKS1, LUKS2, BitLocker, LVM2), anche senza estensione: per esempio lo snapshot di un server cloud è spesso un QCOW2 chiamato `…-snapshot`, che TSK leggerebbe come "raw" **senza dare errori** (nessuna partizione, nessun file system). Se lo è l'intera immagine si ferma e stampa il comando esatto di `prepara-immagine.py`; se lo è una partizione la elenca con la nota `[FORMATO: da preparare]` e un avviso col comando (già con `--settore`/`--n-settori` da `mmls`), e non la sceglie mai come principale (se è il volume più grande, per esempio un C: cifrato accanto a un ripristino in chiaro, non sceglie nessuna principale: decidi tu).

```
uv run S/prepara-immagine.py --immagine IMG --uscita RAW [--settore N --n-settori M] [opzioni del formato]
uv run S/crea-caso.py --caso CASO --immagine RAW        # poi elabora.py
```

- **QCOW2**: nessuna opzione (`--formato` si ricava dalla firma). Si converte il file intero in un raw con la sua tabella delle partizioni. Un QCOW2 con file di base (snapshot incrementale) si rifiuta con un messaggio: consolidare prima la catena. Il raw intermedio non si può evitare: i comandi TSK (`mmls`, `fls`, `icat`) vogliono un file, e un QCOW2 ha cluster allocati a richiesta e non byte contigui.
- **LUKS1** (con la libreria; provato con cryptsetup reale): `--file-password FILE` con la passphrase (la prima riga, senza a-capo finale: se il volume è stato creato con `cryptsetup --key-file` su un file con a-capo, l'a-capo fa parte della passphrase); scrive il raw del volume decifrato. Passphrase errata e intestazione troncata danno lo stesso errore della libreria: lo script lo dice nel messaggio, senza mai uscire con un raw parziale.
- **LUKS2** (il predefinito di cryptsetup moderno; libluksde non lo legge, nemmeno con PBKDF2): lo decifra codice Python dello script, senza cryptsetup, senza root e anche su macOS; stesse opzioni della password di LUKS1 e stesso `--settore`/`--n-settori` per un volume in una partizione. Per ogni keyslot deriva la chiave (Argon2id, Argon2i o PBKDF2), decifra l'area, ricompone il master key con lo splitter anti-forense, lo verifica col digest e decifra il segmento in flusso. Cifrari: `aes-xts-plain64` (predefinito), `aes-cbc-essiv:sha256`, `aes-cbc-plain64` e gli stessi modi con **Serpent**, **Twofish** e **Camellia** (`serpent-xts-plain64`, `twofish-cbc-essiv:sha256`, `camellia-xts-plain64`...; Serpent e Twofish sono in Python puro, scritti secondo le specifiche e provati con i vettori ufficiali e con volumi di cryptsetup reale); settori da 512 a 4096 byte, `iv_tweak`, qualunque keyslot. Provato con volumi creati da cryptsetup reale (raw con SHA-256 identico al volume aperto da cryptsetup e `fls -r` che mostra i file). **Integrità (dm-integrity)**: i volumi `cryptsetup luksFormat --integrity hmac-sha256` (anche sha1/sha512, con qualunque cifrario sopra) e `--cipher aes-gcm-random --integrity aead` (quest'ultimo provato con un dispositivo dm-crypt/dm-integrity reale creato con `dmsetup`, perché in quel Linux cryptsetup non poteva crearlo: manca il modulo `algif_aead`) si leggono: lo script salta le aree dei tag interleaved, riproduce il giornale come il kernel e **verifica il tag di ogni blocco**; i blocchi con tag errato (alterati o mai scritti, per esempio se il volume non è stato azzerato alla creazione) NON sono nascosti: vengono scritti nel raw ma segnalati negli avvisi (conteggio, primi offset) e in `luks2.integrita` (`blocchi_errati`, `blocchi_mai_scritti`, `primi_errati_byte`); con `--integrita-rigorosa` si ferma al primo (nessun raw), come il kernel che darebbe errore di I/O. Il giornale è riprodotto come fa il kernel all'attivazione, ma solo con volumi sintetici: un giornale sporco reale non è stato collaudato. Altri cifrari (blowfish, lrw, adiantum...), integrità con giornale cifrato o con MAC, cmac/poly1305, modalità bitmap (il giornale non riconosciuto è segnalato), ricifratura in corso e più segmenti si rifiutano con un messaggio che rimanda a cryptsetup in un Linux isolato (`apri-luks-modello.sh` della skill analisi-forense) e a `dd` dal mapping. **Costo**: Argon2 usa la memoria del keyslot (di solito 1 GiB, a volte oltre 4 GiB: sul Mac di prova 1 GiB di keyslot = circa 1,1 GB di RAM e 2-3 secondi) e il riepilogo JSON riporta `luks2.argon2_memoria_mib`; AES e Camellia usano `cryptography` (circa 280 e 65 MB/s sul Mac di prova), ma **Serpent è in Python puro (circa 16 MB/s) e Twofish ancora più lento (circa 1,6 MB/s)**: 100 GB richiedono circa 2 ore con Serpent e circa 17 ore con Twofish; lo script lo scrive negli avvisi con una stima. Lanciarla in background. Se la password è sbagliata lo dice senza lasciare file (`passphrase errata (provati i keyslot ...)`). **Intestazione**: verifica il checksum (csum, csum_alg) della copia primaria e della secondaria (a offset = hdr_size, firma `SKUL`); se la primaria è illeggibile (firma, checksum, JSON) usa la secondaria, se entrambe sono valide quella con `seqid` più alto; il riepilogo (`luks2.intestazione`, `avvisi`) dice quale è stata usata e se una era corrotta. Con la firma della primaria rovinata l'autorilevamento non basta: indicare `--formato luks`. Se nessuna delle due è valida, errore con i due motivi. **Keyslot**: rispetta `priority` (2 prima, 1 normale, 0 = ignore, non provato salvo che non ce ne siano altri); un keyslot con KDF, cifrario o parametri sconosciuti è saltato con un avviso e si provano gli altri (errore solo se nessuno è utilizzabile o corretto). `--memoria-max-mib N` rifiuta, prima di allocarla, la memoria Argon2 oltre N MiB. Limiti: un keyslot a token/chiave esterna (non `luks2`) non è letto; la correzione dell'intestazione non riscrive nulla (sola lettura); un checksum errato su una copia con JSON apparentemente integro è comunque scartato (come cryptsetup).
- **LVM2**: un volume logico per volta con `--volume-logico NOME`; senza il nome, se i volumi sono più d'uno, li elenca e si ferma. Supporta un solo volume fisico (un gruppo che si estende su più dischi non è gestito: limite noto, non provato).
- **BitLocker**: vedi la skill `elabora-disco-windows` (`--file-password`, `--chiave-ripristino`).
- **La password non va mai sulla riga di comando**: `--file-password FILE` (permessi 600), `--password-stdin` o `--var-password NOME`; non è mai stampata né salvata.
- **VDI**: nessuna libreria libyal adatta; ripiega su `qemu-img convert -f vdi -O raw` cercato nel PATH (`brew install qemu` / `apt install qemu-utils`), con errore chiaro se manca.
- **XFS, Btrfs**: montare in sola lettura (`mount -o ro,norecovery`) e acquisire, oppure usare strumenti dedicati al file system; TSK non li enumera. VMDK, VHD e VHDX si leggono direttamente.
- Lo script scrive in `USCITA.part` e rinomina alla fine, non sovrascrive nulla, calcola SHA-256 di sorgente e raw e li stampa in un JSON da riportare nel registro delle attività; l'uscita va fuori dalla cartella delle evidenze.

Dichiarare sempre nel report la conversione fatta (con gli SHA-256 del JSON) e verificare l'hash dell'immagine originale prima e dopo.

Un raw ricavato così è un disco con la sua tabella delle partizioni (conversione di un QCOW2) oppure un **file system nudo** (volume decifrato o logico): in entrambi i casi `crea-caso` sceglie da solo la partizione principale secondo la regola sopra.

## Gli artefatti Linux prodotti

| Parser (registro `artefatti-linux/parser.toml`) | Tipi di hit | Fonti |
|---|---|---|
| `account-linux` | User Accounts, Gruppi locali Linux | `passwd`, `group`, `shadow`, `gshadow`, `sudoers`(+`.d`) |
| `journal-systemd` | Journal di systemd | `var/log/journal/**/*.journal` (binario nativo; decodifica XZ e LZ4, segnala ZSTD) |
| `storia-shell` | Bash History, Cronologia shell | `.bash_history`, `.zsh_history`, `.python_history`, … degli utenti e di root |
| `accessi-linux` | Accessi al sistema | `wtmp`, `btmp`, `lastlog`, `utmp` (rileva il layout a 384/400 byte) |
| `cron-linux` | Scheduled Tasks, Politica cron | `/etc/crontab`, `/etc/cron.d/*`, crontab utente, `cron.allow`/`cron.deny` |
| `persistenza-linux` | Startup Items | unità systemd in `/etc` (service/timer/socket), abilitazioni `*.wants`, autostart `.desktop`, `rc.local`, `ld.so.preload` |
| `pacchetti-linux` | Installed Programs, Attività pacchetti | `/var/lib/dpkg/status`, `/var/log/dpkg.log`, `/var/log/apt/history.log` (Debian/Ubuntu) |
| `rete-sistema` | OS Information, Network Interfaces | `os-release`, `hostname`, `machine-id`, `hosts`, `resolv.conf`, interfacce ifupdown/systemd-networkd/netplan |
| `recenti-cestino` | Trash, Recent Files | cestino XDG (`.trashinfo`), `recently-used.xbel` |
| `file-cancellati-ext` (in flusso) | File cancellati recuperati (ext) | inode non allocati (`ils`) e copie nel journal jbd2 di inode e cartelle: nome, percorso, date con ora di cancellazione, blocchi, affidabilità, SHA-256 e tipo letti in flusso |

Dopo l'elaborazione, le interrogazioni pronte (`cerca.py`, `timeline.py`) sono le stesse del disco Windows: vedi la skill gemella. I parser di formato (documenti, media, archivi, file cifrati) girano anche qui, in flusso, senza copiare nulla su disco.

## Collegamenti simbolici

Su Linux i collegamenti simbolici sono ovunque (`etc/localtime`, `resolv.conf`, le abilitazioni `*.wants`, `/bin`→`/usr/bin`). L'estrazione ne registra il **bersaglio** come contenuto (categoria `collegamento`, colonna `sorgente.collegamento_a`): è il dato forense del link. Perciò, per esempio, i servizi systemd abilitati si leggono dai link in `*.wants`, e `os-release` viene letto dalla sua copia reale in `usr/lib/os-release` quando `etc/os-release` è un collegamento.

## Altri comandi di The Sleuth Kit

Il plugin usa da solo `img_stat`, `img_cat`, `mmls`, `fsstat`, `fls`, `icat`, `istat`, `blkls`, `fiwalk`, e se ci sono `ils`, `jls`, `jcat` (file cancellati su ext), `blkcalc`, `blkstat`, `ifind`, `ffind` (attribuzione del carving) e `hfind` (file noti). Per una domanda che richiede altro (a quale file appartiene un blocco, file cancellati senza nome, journal, hash noti, dischi macOS APFS) c'è l'elenco completo dei 33 comandi, con opzioni, ricette e i comandi da non usare perché scrivono su disco: `${CLAUDE_SKILL_DIR}/../analisi-forense/references/sleuthkit.md`.

## Limiti noti (da dichiarare nel report)

- Solo ext2/3/4 (TSK); XFS/Btrfs vanno convertiti prima (non vengono riconosciuti: risultano partizioni senza file system); QCOW2, LUKS1, LUKS2, BitLocker e LVM2 si preparano con `prepara-immagine.py` (LUKS2 con cifrari AES, Serpent, Twofish o Camellia, anche con integrità hmac o aes-gcm-random; gli altri casi con `cryptsetup open --readonly` in un Linux isolato) (VDI con `qemu-img`).
- `file-cancellati-ext`: dipende dal journal, che è circolare; sui dischi virtuali con TRIM i contenuti recuperati sono spesso a zeri (affidabilità Bassa, nessun hash); "Alta" vuol dire che nulla contraddice il recupero, non che è certo.
- `pacchetti-linux`: solo Debian/Ubuntu (dpkg/apt); RPM/dnf non ancora gestiti; rotazioni `.gz` dei log non lette.
- `journal-systemd`: i payload compressi con ZSTD non vengono decodificati (di norma solo i messaggi lunghi); i sigilli FSS non sono verificati.
- `accessi-linux`: `faillog`/`tallylog` e i contatori di pam non gestiti.
- Le cronologie della shell senza timestamp (bash senza `HISTTIMEFORMAT`) non hanno data.
