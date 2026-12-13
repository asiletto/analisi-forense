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

The Sleuth Kit legge solo ext2/3/4 (e i file system Windows). Per gli altri, in questa versione, **convertire prima** in un raw del file system leggibile, in sola lettura, e poi elaborare quel raw.

`crea-caso` riconosce dalla firma i formati da preparare (QCOW2, VDI, LUKS, BitLocker, LVM2), anche senza estensione: per esempio lo snapshot di un server cloud è spesso un QCOW2 chiamato `…-snapshot`, che TSK leggerebbe come "raw" **senza dare errori** (nessuna partizione, nessun file system). Se lo è l'intera immagine si ferma e dice come prepararla; se lo è una partizione la elenca con la nota `[FORMATO: da preparare]` e un avviso, e non la sceglie mai come principale (se è il volume più grande, per esempio un C: cifrato accanto a un ripristino in chiaro, non sceglie nessuna principale: decidi tu).

- **LVM**: attivare i volumi in sola lettura e acquisire il volume logico (`losetup -r`, `vgchange -an`/monte in ro, `dd`/`qemu-img`); poi elaborare il raw del volume.
- **LUKS**: aprire in sola lettura con la passphrase/chiave fornita (`cryptsetup open --readonly`) e acquisire in un raw il dispositivo mappato.
- **XFS, Btrfs**: montare in sola lettura (`mount -o ro,norecovery`) e acquisire, oppure usare strumenti dedicati al file system; TSK non li enumera.
- **QCOW2/VDI**: convertire in raw con `qemu-img convert -O raw` (non fidarsi di convertitori che falliscono in silenzio sui QCOW2 compressi) e controllare con `qemu-img compare` che il raw sia identico. VMDK, VHD e VHDX invece si leggono direttamente.

Dichiarare sempre nel report la conversione fatta e verificare l'hash prima e dopo. Il supporto nativo a questi formati è un'estensione futura.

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

Dopo l'elaborazione, le interrogazioni pronte (`cerca.py`, `timeline.py`) sono le stesse del disco Windows: vedi la skill gemella. I parser di formato (documenti, media, archivi, file cifrati) girano anche qui, in flusso, senza copiare nulla su disco.

## Collegamenti simbolici

Su Linux i collegamenti simbolici sono ovunque (`etc/localtime`, `resolv.conf`, le abilitazioni `*.wants`, `/bin`→`/usr/bin`). L'estrazione ne registra il **bersaglio** come contenuto (categoria `collegamento`, colonna `sorgente.collegamento_a`): è il dato forense del link. Perciò, per esempio, i servizi systemd abilitati si leggono dai link in `*.wants`, e `os-release` viene letto dalla sua copia reale in `usr/lib/os-release` quando `etc/os-release` è un collegamento.

## Limiti noti (da dichiarare nel report)

- Solo ext2/3/4 (TSK); XFS/Btrfs/LVM/LUKS/cifrati vanno convertiti prima (QCOW2, VDI, LUKS, BitLocker e LVM2 vengono riconosciuti e segnalati; XFS e Btrfs no: risultano partizioni senza file system).
- `pacchetti-linux`: solo Debian/Ubuntu (dpkg/apt); RPM/dnf non ancora gestiti; rotazioni `.gz` dei log non lette.
- `journal-systemd`: i payload compressi con ZSTD non vengono decodificati (di norma solo i messaggi lunghi); i sigilli FSS non sono verificati.
- `accessi-linux`: `faillog`/`tallylog` e i contatori di pam non gestiti.
- Le cronologie della shell senza timestamp (bash senza `HISTTIMEFORMAT`) non hanno data.
