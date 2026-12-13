# The Sleuth Kit: tutti i comandi

Riferimento di tutti i comandi di The Sleuth Kit (TSK, versione 4.15), con che cosa fanno, le opzioni che servono e quando usarli. Il plugin ne usa alcuni da solo (colonna **Plugin**); gli altri sono a disposizione per l'analisi a mano quando una domanda lo richiede.

## Regole valide per tutti

- **`TZ=UTC` davanti a ogni comando.** Senza, `fls -l`, `istat`, `ils`, `mactime` stampano l'ora locale del computer di analisi.
- **Sola lettura.** I comandi TSK non modificano l'immagine. Ma alcuni **scrivono file su disco** (`tsk_recover`, `sorter -s`, `jpeg_extract`, `tsk_loaddb`, `tsk_comparedir`): non usarli sul contenuto delle evidenze, perché porterebbero sul disco file potenzialmente ostili. Si legge in flusso: `icat … | shasum -a 256`, `icat … | file -`, `icat … | python3 -I scripts/stringhe-flusso.py`.
- **Opzioni comuni.** `-o SETTORE` è l'inizio della partizione in settori (da `mmls`); `-i TIPO` il formato dell'immagine (`-i list`: raw, ewf, vmdk, vhd…); `-f TIPO` il file system (`-f list`); `-b BYTE` la dimensione del settore se non è 512. Un E01 a segmenti si passa indicando il primo file (`.E01`).
- **Indirizzi.** Un *inode* (o voce MFT) si scrive `N`, oppure `N-TIPO-ID` per un attributo NTFS preciso (es. `1234-128-4` = dati, `1234-128-5` = un flusso alternativo). Un *blocco* (data unit) è l'unità di allocazione del file system (cluster in NTFS/FAT).
- **Nuovo in 4.13-4.15.** Molti comandi accettano `-k PASSWORD` ("password per volumi cifrati") e `-P apfs -B BLOCCO` / `-S SNAPSHOT` per i **pool e gli snapshot APFS** (dischi macOS; `pstat` mostra i pool e i blocchi liberi del contenitore, `fsstat -P apfs -B BLOCCO` elenca le istantanee del volume come `[XID] data nome`; `-S` vuole l'**xid** dell'istantanea; `blkls` e `fiwalk` non leggono i pool, `fls -d` non mostra nulla su APFS). **`-k` non è affidabile come decifratore:** provato su un BitLocker To Go con la password giusta, mostra solo il volume FAT di copertura e non i file cifrati. Per BitLocker e LUKS1 usare `prepara-immagine.py`, per LUKS2 `cryptsetup`.

## Immagine e partizioni (livello volume)

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `img_stat` | sì | Formato dell'immagine, dimensione, per gli E01 gli hash dichiarati e i segmenti. `-t` solo il tipo. | primo comando su ogni immagine |
| `img_cat` | sì | Copia grezza dell'immagine (o di un intervallo di settori con `-s`/`-e`) su stdout. Rifiuta `-s 0`: per partire dall'inizio si omette. | leggere una partizione o un'area in flusso |
| `mmls` | sì | Tabella delle partizioni (DOS/MBR, GPT, BSD, Mac): inizio, fine, lunghezza in settori, descrizione. `-B` lunghezze in byte, `-r` cerca tabelle annidate (DOS), `-a`/`-A` solo allocate/non allocate. | trovare l'offset `-o` di ogni volume e lo spazio non partizionato |
| `mmstat` | no | Tipo del sistema di partizioni (dos, gpt…). | conferma rapida |
| `mmcat` | no | Copia su stdout una partizione per numero. | leggere una partizione in flusso senza calcolare gli offset |
| `tsk_imageinfo` | no | Dice se riconosce una cifratura (`Encryption: Full Disk`, `Encryption Type: LUKS`) e se TSK la sa leggere. Riconosce LUKS; un BitLocker To Go risulta "None". | seconda conferma, mai prova di assenza |
| `pstat` | sì (`crea-caso`) | Informazioni su un pool di volumi (APFS): contenitore, volumi con ruolo (System, Data, Preboot, Recovery, VM), blocco del volume (`APSB Block Number`, da dare a `-B`), cifratura. `-t` solo il tipo. Su un'immagine con tabella delle partizioni serve `-o SETTORE`. | dischi macOS: ogni volume diventa una partizione `P<n>V<k>` del caso; `fls`, `icat`, `istat`, `fsstat` girano con `-P apfs -B BLOCCO` (e `-S` per un'istantanea) |

## File system

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `fsstat` | sì | Dettagli del file system: tipo, etichetta, seriale, dimensione del blocco, posizione della MFT o delle tabelle di inode, gruppi di blocchi (ext), journal. `-t` solo il tipo. | geometria per ogni calcolo successivo; seriale del volume |
| `sigfind` | no | Cerca una firma esadecimale a un certo offset in ogni blocco (`-t ntfs/ext4/fat/dospart…` per i modelli pronti). | ritrovare un file system o una tabella delle partizioni cancellata |

## Nomi dei file (livello nome)

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `fls` | sì | Elenca le voci di una cartella (o di tutto il volume con `-r`), compresi i nomi **cancellati** (`-d` solo cancellati, `-u` solo presenti). `-p` percorso completo, `-l` date, `-m /` formato **bodyfile** per la timeline, `-S` snapshot APFS. | elenco completo con date; su NTFS mostra i cancellati, su ext4 quasi mai (vedi `ils`) |
| `ffind` | sì (attribuzione del carving) | Dato un inode, trova il nome (o i nomi) che lo puntano. `-a` tutti, `-d` solo cancellati. | "a quale file appartiene questo inode?" |
| `fcat` | no | Come `icat` ma per percorso (`fcat Windows/System32/config/SAM IMG`). | leggere un file noto per nome |

## Metadati (livello inode / voce MFT)

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `icat` | sì | Contenuto di un file dato l'inode, su stdout. `-r`/`-R` tenta il recupero di un file cancellato (su **FAT/exFAT non serve**: senza `-r` il risultato è identico, verificato; legge cluster contigui dal cluster iniziale saltando quelli oggi allocati, quindi un file frammentato o riscritto dà byte sbagliati senza errori: confrontare `istat` e `blkstat` del primo settore, vedi `lib/fat_cancellati.py`), `-s` include lo slack, `-h` salta i buchi dei file sparsi. | **il cuore della lettura in flusso** |
| `istat` | sì | Tutti i metadati di un inode: date (in NTFS sia `$STANDARD_INFORMATION` sia `$FILE_NAME`; su ext anche `Deleted`, l'ora di cancellazione), dimensione, attributi e flussi, elenco dei blocchi (`-r` come run). | date complete di un file, timestomping, flussi alternativi, dove stanno i dati |
| `ils` | no* | Elenca gli **inode** con date e modo: `-A` non allocati, `-p` orfani (senza nome), `-O` cancellati ma ancora aperti (ext/UFS), `-e` tutti, `-m` formato bodyfile. Date in secondi dall'epoca; **non stampa l'ora di cancellazione**: su ext la dà `istat` (riga `Deleted`). | **file cancellati su ext4**, dove `fls` non vede il nome: inode, date e dimensione restano |
| `ifind` | sì (attribuzione del carving) | Trova l'inode dato un blocco (`-d BLOCCO`) o un nome (`-n PERCORSO`); `-p PADRE` (NTFS) le voci MFT non allocate di una cartella. | "a quale file appartiene questo blocco?" (per esempio un riscontro del carving) |
| `fiwalk` | sì | Percorre tutto il file system in una volta e per ogni file dà metadati e porzioni (byte run) in XML (`-x`); `-z` senza hash, `-O` solo allocati, `-m` bodyfile. | elenco completo con la posizione fisica dei dati; letture in una sola passata |

\* integrato dal parser dei file cancellati di ext, se presente nella versione del plugin.

## Blocchi (livello dati)

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `blkls` | sì | Estrae i blocchi **non allocati** (default `-A`), allocati (`-a`), tutti (`-e`) o lo **slack** (`-s`). | spazio libero e slack per il carving e le ricerche di stringhe |
| `blkcat` | no | Contenuto di uno o più blocchi (`-h` esadecimale, `-a` ASCII). | guardare un blocco preciso |
| `blkstat` | sì (attribuzione del carving) | Stato di un blocco: allocato o no, gruppo. | verificare se un blocco recuperato è stato riusato |
| `blkcalc` | sì (attribuzione del carving) | Converte un indirizzo dell'output di `blkls` (`-u` non allocato, `-s` slack) nel blocco del volume, e viceversa (`-d`). | riportare un riscontro trovato nello spazio libero alla sua posizione vera |

## Journal

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `jls` | no* | Elenca le voci del **journal ext3/4** (jbd2): per ogni blocco del journal, quale blocco del file system ricopia e in quale transazione. | trovare copie vecchie di tabelle di inode e di cartelle |
| `jcat` | no* | Contenuto di un blocco del journal. | leggere la versione precedente di un inode (con l'elenco dei blocchi ancora pieno) o di una cartella (con i nomi dei file cancellati) |
| `usnjls` | no | Elenca i record del journal **USN** di NTFS (`$Extend/$UsnJrnl:$J`); `-l` dettagliato, `-m` bodyfile. | controllo incrociato del parser `usn` del plugin |

\* integrati dal parser dei file cancellati di ext, se presente nella versione del plugin.

## Timeline e hash

| Comando | Plugin | Che cosa fa | Uso tipico |
|---|---|---|---|
| `mactime` | no | Trasforma un bodyfile (`fls -m`, `ils -m`, `fiwalk -m`) in timeline; `-d` CSV, `-y` date ISO, intervallo `AAAA-MM-GG..AAAA-MM-GG`. Con `TZ=UTC`. | timeline veloce a mano; il plugin ne ha una sua (`timeline.py`) |
| `tsk_gettimes` | no | Bodyfile di tutti i file system dell'immagine in un colpo. | alternativa a `fls -r -m` per immagini con molte partizioni |
| `hfind` | sì (`hash-noti.py`) | Cerca hash in una base indicizzata: **NSRL** (file noti del software), elenchi `md5sum`, EnCase, HashKeeper. `-i` crea l'indice, `-f` un file di hash da cercare. | scartare i file noti del sistema; trovare file noti come illeciti |

## Da non usare sulle evidenze (scrivono su disco)

| Comando | Che cosa fa | Alternativa |
|---|---|---|
| `tsk_recover` | Copia in una cartella tutti i file (`-e` anche i cancellati). | lettura in flusso con `icat` |
| `sorter` | Classifica i file per tipo; con `-s` li copia. Con `-l` stampa solo l'indice senza scrivere file: quello si può usare. | `fls` + firma con `icat … \| file -` |
| `jpeg_extract` | Estrae i JPEG incorporati in un file. | carving del plugin, in flusso |
| `tsk_loaddb` | Crea il database SQLite usato da Autopsy. | il database del caso del plugin |
| `tsk_comparedir` | Confronta l'immagine con una cartella locale. | — |
| `srch_strings` | Stringhe (come `strings`). | `scripts/stringhe-flusso.py` (ASCII e UTF-16) |

## Ricette

```sh
# offset della partizione e tipo di file system
TZ=UTC mmls IMG ; TZ=UTC fsstat -o 2048 IMG | head -20
# elenco completo con date (bodyfile) e solo i cancellati
TZ=UTC fls -r -p -m / -o 2048 IMG > bodyfile.txt ; TZ=UTC fls -r -d -p -o 2048 IMG
# file cancellati su ext4: inode non allocati con le date; l'ora di cancellazione con istat
TZ=UTC ils -A -o 2048 IMG ; TZ=UTC ils -m -A -o 2048 IMG >> bodyfile.txt
TZ=UTC istat -o 2048 IMG 6233 | grep Deleted
# hash e tipo di un file senza scriverlo
icat -o 2048 IMG 1234 | shasum -a 256 ; icat -o 2048 IMG 1234 | file -
# a quale file appartiene il blocco 51234 (e il suo nome)
ifind -o 2048 -d 51234 IMG ; ffind -o 2048 IMG 1234
# riscontro a byte X nello spazio libero estratto con blkls: blocco vero
blkcalc -o 2048 -u $((X / 4096)) IMG
# journal ext4: transazioni e copia di un blocco
jls -o 2048 IMG | head ; jcat -o 2048 IMG 8 120 | od -An -tx1 | head   # 8 = inode del journal
# cifratura riconosciuta da TSK (conferma, non prova di assenza)
tsk_imageinfo IMG
```
