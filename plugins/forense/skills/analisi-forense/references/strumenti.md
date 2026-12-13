# Strumenti: che cosa serve, come si usa, che cosa non sa fare

Gli strumenti non fanno parte della skill: li installa l'utente, con il gestore di pacchetti del suo sistema o con `uv tool install`. Prima di cominciare controlla quali ci sono (`command -v fls ewfinfo vol tshark sqlite3 qemu-img`); se ne manca uno che serve, dillo all'utente con il nome del progetto e aspetta. **(provato)** in queste schede vuol dire: usato su un'evidenza vera con il risultato controllato; il resto è il posto giusto dove guardare, ma il primo risultato va verificato con una seconda fonte.

## Indice

1. Che cosa installare
2. Prima di cominciare
3. Formati di disco e come aprirli
4. The Sleuth Kit e libewf
5. Windows: registro, eventi, Cestino, copie shadow, journal
6. Linux: prima raccolta e ambiente isolato
7. Stringhe e ricerca
8. Memoria
9. Ambienti isolati per rete e file ostili
10. Timeline con plaso, suite grafiche
11. SQLite e archivi
12. Che cosa non è stato provato

## 1. Che cosa installare

| Progetto | Comandi | Serve per |
|---|---|---|
| The Sleuth Kit | `mmls`, `fsstat`, `fls`, `icat`, `istat`, `ifind`, `img_stat`, `img_cat`, `mactime` | ogni disco |
| libewf (ewf-tools) | `ewfinfo`, `ewfverify` | immagini E01 |
| Volatility 3 | `vol` | memoria RAM |
| Volatility 2 | `vol.py` | console dei Windows vecchi (di solito in contenitore: vuole Python 2) |
| dwarf2json | `dwarf2json` | simboli Linux per Volatility 3 |
| Wireshark | `tshark`, `capinfos` | catture di rete |
| QEMU | `qemu-img` | QCOW2, VDI, catene di snapshot |
| libbde oppure dislocker | `bdeinfo`, `bdemount` / `dislocker` | BitLocker |
| cryptsetup, lvm2, kpartx | | LUKS e LVM (solo su Linux) |
| regipy | modulo Python | lettura del registro di Windows |
| python-evtx | modulo Python | registri eventi (lo usa `evtx-tutti-i-blocchi.py`, via `uv`) |
| libvshadow, libewf, pytsk3 | moduli Python | copie shadow (li usa `vss.py`, via `uv`) |
| plaso | `log2timeline`, `psort` | timeline, Prefetch, journal di systemd |
| sqlite3, 7-Zip | `sqlite3`, `7zz` o `7z` | database, elenco degli archivi |
| bulk_extractor | `bulk_extractor` | estrazione a tappeto di testo (attenzione alla regola sui file ostili) |

Per le skill `/forense:elabora-disco-windows` e `/forense:artefatti-windows` i requisiti sono indicati nelle skill stesse.

## 2. Prima di cominciare

```sh
cd CASO                  # la cartella del caso scelta dall'utente
export TZ=UTC
S=…/scripts              # la cartella degli script di questa skill: il percorso completo è in SKILL.md, sezione "Script"
sh "$S/registra.sh" --inizia        # crea output/registro-attivita.md se non c'è
```

Registro automatico di un comando (riga prima, esito dopo):

```sh
sh "$S/registra.sh" "elenco file con date" output/fls.txt -- fls -r -m C: -o SETTORE evidenze/disco.E01
sh "$S/registra.sh" "stringhe di un file sospetto" output/x.txt -- bash -o pipefail -c "icat -o SETTORE IMG VOCE | python3 -I '$S/stringhe-flusso.py' 8"
```

`registra.sh` va lanciato dalla cartella del caso (o con la variabile `REGISTRO`): se non trova il registro non esegue il comando. Con le pipe usa `bash -o pipefail -c`, altrimenti il codice registrato è solo quello dell'ultimo comando. Lo standard output va nel file indicato, lo standard error nello stesso nome con `.err`.

Dopo ogni comando guarda il codice di uscita, le righe di errore e la dimensione dell'output: un output vuoto è un guasto finché non dimostri il contrario.

Limiti dell'ambiente da sapere prima:

- **Un comando in primo piano ha un tempo massimo.** Le cose lente vanno in background, una per comando.
- **zsh non spezza le variabili sugli spazi:** `CMD="fls -o 2048"; $CMD img` fallisce. Usa una funzione (`V(){ fls -o 2048 "$@"; }`) o `bash`.
- **macOS:** `strings` non ha `-e l` (usa `stringhe-flusso.py`); l'hash è `shasum -a 256`; la dimensione di un file è `stat -f %z` (su Linux `sha256sum` e `stat -c %s`); senza FUSE `ewfmount`, `vhdimount`, `bdemount` non funzionano: si legge con The Sleuth Kit direttamente dall'immagine, o si monta in un ambiente Linux (sezione 6).
- **La postazione può rifiutare una scrittura** (un controllo di sicurezza che riconosce contenuto ostile). Non si aggira: si tiene il conteggio e si dichiara.

## 3. Formati di disco e come aprirli

| Formato | Come |
|---|---|
| raw, E01, VMDK, VHD, VHDX | `img_stat FILE`, poi `mmls FILE`; The Sleuth Kit li legge direttamente (secondo come è stato compilato) |
| E01 | prima `ewfinfo FILE.E01` ed `ewfverify FILE.E01` |
| QCOW2, VDI, catene di snapshot | `qemu-img convert -O raw evidenze/FILE output/disco.raw`, con le verifiche qui sotto **(provato)** |
| BitLocker | `bdeinfo FILE` (volume e protettori); poi serve la password o la chiave di ripristino, e uno strumento che esponga il volume in chiaro (`bdemount` con FUSE, `dislocker`). Provato solo su un supporto rimovibile |
| LUKS, XFS, Btrfs | in un ambiente Linux: `cryptsetup open --readonly`, `mount -o ro,norecovery` (ext4: `ro,noload`). Modello: `apri-luks-modello.sh` **(provato)** |
| LVM | `pstat -P lvm FILE`, `fls -P lvm -B 1 FILE` se The Sleuth Kit lo supporta; oppure `vgchange -ay` in un ambiente Linux |

Ogni conversione di formato si verifica, perché una conversione sbagliata non dà errori: è successo con un QCOW2 compresso convertito da uno strumento diverso da `qemu-img`, e il raw sembrava buono. Per QCOW2: `qemu-img check evidenze/FILE` prima, `qemu-img compare evidenze/FILE output/disco.raw` dopo ("Images are identical"), poi `mmls` e `fsstat` sul raw devono dare un file system coerente. Il raw occupa la dimensione intera del disco: controlla lo spazio libero prima. E non dichiarare "provato" un formato dopo una prova su un file giocattolo: va provato su un'immagine reale.

## 4. The Sleuth Kit e libewf

```sh
mmls IMG                                   # partizioni: prendi il settore di inizio
TZ=UTC fsstat -o SETTORE IMG               # tipo di file system, date
TZ=UTC fls -r -m C: -o SETTORE IMG > output/fls.txt     # elenco completo con date (Linux: -m /)
mactime -b output/fls.txt -d -y -z UTC > output/timeline.csv
fls -o SETTORE IMG VOCE                    # contenuto di una cartella
TZ=UTC istat -o SETTORE IMG VOCE           # metadati di un file (su NTFS: $SI e $FN)
icat -o SETTORE IMG VOCE | sha256sum       # contenuto in flusso
icat -o SETTORE IMG VOCE-128-3             # flusso alternativo NTFS (es. $UsnJrnl:$J)
img_cat IMG | …                            # disco intero in flusso
```

**Dal percorso al numero di voce.** `icat` vuole la voce, non il percorso:

```sh
ifind -o SETTORE -n 'Windows/System32/config/SAM' IMG          # stampa la voce
grep -n 'UsnJrnl:\$J' output/fls.txt                           # per i flussi con nome: dà VOCE-128-N
```

**Estrarre una cartella intera di dati** (registri eventi, journal di systemd), in `bash`:

```sh
bash -c 'D=$(ifind -o SETTORE -n "Windows/System32/winevt/Logs" IMG); mkdir -p output/evtx
fls -o SETTORE IMG "$D" | grep "^r/r" | while IFS= read -r l; do
  v=$(printf "%s" "$l" | sed -E "s/^r\/r ([0-9-]+):.*/\1/"); n=$(printf "%s" "$l" | cut -f2)
  icat -o SETTORE IMG "$v" > "output/evtx/$n"; done; ls output/evtx | wc -l'
```

Vale solo per dati di sistema (regola 7 di SKILL.md). Dopo, conta i file e guarda quelli a zero byte.

- Nel bodyfile il separatore `|` può comparire nei nomi dei file: per i nomi usa `fls` diretto o leggi i campi da destra.
- `fls -d` elenca i cancellati su NTFS; su ext4 quasi mai (vedi `linux.md`).
- Su NTFS confronta le date `$STANDARD_INFORMATION` e `$FILE_NAME` con `istat` quando sospetti date alterate.

## 5. Windows: registro, eventi, Cestino, copie shadow, journal

Su un disco Windows la via ordinaria è `/forense:elabora-disco-windows`, che fa in blocco estrazione e lettura degli artefatti e li mette nel database del caso. Ciò che segue serve a riverificare un fatto sull'evidenza, e a fare a mano ciò che quella skill non copre.

**Registro.** Estrai con `icat` gli hive (`SAM`, `SYSTEM`, `SOFTWARE`, `SECURITY`, ogni `NTUSER.DAT` e `UsrClass.dat`) **con i loro `.LOG1` e `.LOG2`**, e leggili con regipy da Python (lanciato con `-I`). Prima lettura, sempre: sistema e versione, fuso, account con RID e date, ultimo spegnimento, USB, chiavi `Run`, servizi, **e a parte** attività pianificate e cartelle di avvio, che non stanno nelle stesse chiavi. Due avvertenze dall'esperienza: i campi letti a offset fisso da uno script proprio (per esempio dentro i valori binari del SAM) non si riportano senza controprova; e i "servizi modificati di recente", dopo un riavvio, sono tutti driver.

**Hive e registri di transazione.** Su un sistema acquisito acceso le modifiche più recenti al registro (account appena creato, chiave `Run`) possono stare solo nei file `.LOG1`/`.LOG2` accanto all'hive. regipy li sa applicare (`regipy.recovery.apply_transaction_logs`) su una copia in `output/`: **mai provato qui**. Se una risposta dipende da una chiave recente, cerca il valore anche tra le stringhe UTF-16 dei file `.LOG`, e dichiara se i registri di transazione non sono stati applicati.

**Registri eventi.**

| Comando | Uso | Note |
|---|---|---|
| `uv run -q --script "$S/evtx-tutti-i-blocchi.py" output/evtx/*.evtx` | tutto il registro in testo, una riga XML per evento, **compresi i blocchi non contati nell'intestazione** **(provato)** | Scrive da solo `FILE.evtx.txt` accanto all'input (o nella cartella di `-o`) e stampa "eventi, errori, nome": non redirigere l'uscita, e l'input deve stare in `output/`, mai in `evidenze/`. È il modo predefinito: poi si cerca con `grep` (per identificativo: `grep 'EventID[^>]*>4624<'`, perché l'elemento può avere attributi). L'uscita non è ordinata e i blocchi non contati possono contenere residui o doppioni: ordina per ora ed `EventRecordID`, togli i doppioni, e nel conteggio dichiara che comprende quei blocchi |
| `img_cat IMG \| python3 -I "$S/disco-evtx-blocchi.py" output/evtx-recuperati.evtx` | recupera da tutto il disco i blocchi di registro eventi (`ElfChnk`) quando un registro è stato cancellato | Poi `evtx-tutti-i-blocchi.py` sul file prodotto. Provato su un registro noto (stessi eventi dell'originale) e su dati sintetici, non su un disco intero reale. In background. Gli eventi recuperati vengono da registri diversi mescolati: distinguili dal campo `Channel` |

I parser che leggono solo `EventData` non mostrano utente e indirizzo degli eventi di desktop remoto, che li tengono in `UserData`: sul testo XML completo il problema non c'è.

**Cestino.** Per ogni file cancellato c'è una coppia `$I…` (metadati) e `$R…` (contenuto) in `$Recycle.Bin/SID/`. Il file `$I` si legge a mano in flusso (`icat … | xxd | head`): 8 byte di versione, 8 di dimensione originale, 8 di data di cancellazione (FILETIME), poi il percorso originale in UTF-16. **Il formato cambia con la versione:** con versione 1 (fino a Windows 8.1) il percorso comincia all'offset 24 ed è lungo 520 byte fissi; con versione 2 (da Windows 10) all'offset 24 ci sono 4 byte di lunghezza e il percorso comincia all'offset 28. Un parser scritto per una versione stampa percorsi sbagliati sull'altra, senza errori.

**Copie shadow.**

| Comando | Note |
|---|---|
| `uv run -q --script "$S/vss.py" IMG SETTORE N info\|fls\|ls PERCORSO\|cat PERCORSO_O_VOCE [FLUSSO]` | **(provato)** su immagini E01. Su immagini grezze usa lo stesso codice ma non è stato provato su un'evidenza: controlla il primo risultato. Per VMDK o VHD: converti in raw con `qemu-img` (verificando), oppure usa `vshadowmount` di libvshadow dove c'è FUSE. Il flusso con nome (`$J`) richiede il numero di voce, non il percorso. `fls` impiega minuti su un volume con molti file: in background. Contiene un adattamento per le partizioni più lunghe del volume: dichiaralo nel registro |

**Journal USN.**

| Comando | Note |
|---|---|
| `icat -o SETTORE IMG VOCE-128-N \| python3 -I "$S/usn-tsv.py" output/usn.tsv` | **(provato)** colonne: usn, ora UTC, voce, padre, motivo, attributi, nome |
| `img_cat IMG \| python3 -I "$S/disco-usn-stringhe.py" --anni AAAA-AAAA output/usn-disco.tsv output/stringhe-disco.txt parola1 parola2…` | **(provato)** record USN v2 ovunque sul disco + righe di testo attorno alle parole. Decine di GB richiedono decine di minuti: in background. **`--anni` è l'intervallo di date accettato** (predefinito 2005-2035): mettici gli anni del caso; un intervallo sbagliato dà zero record senza errori |

## 6. Linux: prima raccolta e ambiente isolato

**Prima raccolta**, da fare su ogni disco Linux leggendo i file con `icat` (in flusso o estraendo i soli file di dati): sistema e versione (`etc/os-release`, `etc/hostname`), `etc/fstab` (con gli UUID), account (`passwd`, `shadow`, `group`), cronologie dei comandi di ogni utente, chiavi SSH e `known_hosts`, `crontab`, `wtmp`/`btmp`, comandi `sudo` elencati e contati, sospensioni, USB, voci cancellate, Cestino, documenti recenti. Conviene farne uno script proprio, provato prima su un'immagine nota.

**Ambiente Linux isolato.** LUKS, LVM, XFS, Btrfs, `journalctl`, `openssl passwd -6` vogliono un Linux. Dove la postazione non lo è, serve una macchina virtuale o un contenitore usa-e-getta con `qemu-utils`, `cryptsetup`, `lvm2`, `kpartx`, `xfsprogs`, `btrfs-progs`, The Sleuth Kit, ewf-tools: `evidenze/` montata in sola lettura, `output/` in scrittura, **senza rete**, privilegiato solo se servono dispositivi loop. Un contenitore privilegiato condivide il kernel di chi lo ospita: loop, LUKS e LVM restano attivi dopo l'uscita se non vengono chiusi.

`apri-luks-modello.sh` **(provato su casi reali nella forma originale; in questa forma su immagini sintetiche, con e senza LVM)**: copialo in `output/apri.sh`, adatta le variabili in testa (immagine, partizione, gruppo di volumi, volume logico, file della password) e, nell'ambiente Linux, `bash -c '. /output/apri.sh; COMANDI; chiudi'`. Apre tutto in sola lettura, chiama `chiudi` all'inizio e stampa "ERRORE …" se un passo fallisce.

## 7. Stringhe e ricerca

```sh
python3 -I "$S/stringhe-flusso.py" 8 < FILE > output/stringhe.txt          # file di dati (es. una memoria)
icat -o SETTORE IMG VOCE | python3 -I "$S/stringhe-flusso.py" 8            # in flusso, per i file che non si estraggono
```

Uscita: offset esadecimale, codifica (`ascii`/`utf16`), stringa, **in ordine di posizione**. Con `strings` di GNU servono due passate (`strings -a -t x` e `strings -a -t x -e l`) e per ricostruire una sequenza i due risultati vanno riordinati per offset.

Poi `grep -c` per contare e `grep` per leggere, su frammenti corti. Regole in SKILL.md, sezione "Come si cerca".

## 8. Memoria

| Comando | Uso |
|---|---|
| `vol -f FILE PLUGIN` | Volatility 3. Aggiungi `--offline` quando i simboli sono già in cache |
| `vol -s CARTELLA_SIMBOLI -f FILE linux.…` | con simboli Linux generati in proprio |
| `dwarf2json linux --elf vmlinux` | genera i simboli dal pacchetto di debug del kernel |
| Volatility 2, `--profile=PROFILO PLUGIN` | per ciò che Volatility 3 non fa sui sistemi vecchi (`consoles`); elenco dei profili con `--info` |

Dettagli in `memoria.md`.

## 9. Ambienti isolati per rete e file ostili

Le catture di rete e tutto ciò che obbliga a scrivere file ostili si trattano in un contenitore (o macchina virtuale) **senza rete, con le evidenze in sola lettura e una cartella temporanea su disco in RAM**: i file estratti vivono solo lì, e fuori escono hash, elenchi e stringhe.

```sh
docker run --rm --network none --tmpfs /tmp:size=1g -v "$PWD/evidenze":/dati/evidenze:ro IMMAGINE_CON_TSHARK \
  sh -c 'tshark -r /dati/evidenze/cattura.pcap -q -z io,phs'
```

`IMMAGINE_CON_TSHARK` è un'immagine che l'utente costruisce o sceglie (una distribuzione minima con `tshark`). Le immagini minime spesso non hanno `file`, `xxd`, `strings`: i primi byte si leggono con `od -An -tx1`, le stringhe con poche righe di Python.

Cattura dentro un archivio con password, senza che tocchi il disco della postazione **(provato)**:

```sh
docker run -d --name analisi1 --network none --tmpfs /tmp:size=2g --entrypoint sleep IMMAGINE_CON_TSHARK infinity
7zz x -so -pPASSWORD evidenze/file.zip | docker exec -i analisi1 sh -c 'cat > /tmp/c.pcap'
docker exec analisi1 tshark -r /tmp/c.pcap -q -z io,phs
docker rm -f analisi1          # a fine lavoro; rimuovi solo i contenitori che hai avviato tu
```

- `bulk_extractor`: solo con i moduli di testo (URL, email, account, log web) e uscita su disco in RAM o in `output/` dopo aver escluso i moduli che ricostruiscono file. **Mai provato qui su un'evidenza.**
- aircrack-ng (Wi-Fi): **mai provato qui.**

## 10. Timeline con plaso, suite grafiche

- `log2timeline` + `psort` (plaso): utile per Prefetch, journal di systemd (`--parsers systemd_journal,utmp`), e come secondo strumento di controllo. Lento: in background. plaso riporta `setupapi.dev.log` come UTC ma è ora locale.
- Suite grafiche (Autopsy e simili): comode, ma un modulo può fallire in silenzio (è successo con il modulo del Cestino, che ha mostrato una sola voce su molte): controlla sempre il log del caso e conferma con un secondo strumento. Estraggono file da sole: attenzione alla regola sui file ostili.

## 11. SQLite e archivi

- Database copiati da un'immagine: `sqlite3 'file:NOME?immutable=1'`. Con `-readonly` un database in modalità WAL senza `-wal` e `-shm` non si apre.
- Se c'è il WAL, leggi il database **con e senza**: i dati cancellati possono esistere solo in una delle due versioni. *Senza:* `sqlite3 'file:DB?immutable=1'` (ignora il WAL). *Con:* copia `DB`, `DB-wal` e `DB-shm` in una cartella nuova di `output/` e apri la copia con `sqlite3 DB` normale (l'apertura assorbe il WAL nella copia: per questo si lavora su una copia a parte).
- Archivi sospetti: mai estrarli su disco. `7zz l` per l'elenco; per leggere, `python3 -I -c` con `zipfile`/`tarfile` su un buffer in memoria. Da un tar di raccolta (UAC) si scrivono solo i file di dati: non quelli che iniziano con una firma binaria (ELF, PE, archivi) e non script o pagine trovati nelle cartelle dell'attaccante, anche se sono testo; di questi si registrano nome e hash.
- Di ogni file Office o zip citato in una domanda elenca **tutti** i membri, non solo il documento principale; nei PDF conta i byte dopo l'ultimo `%%EOF`.
- Cache del browser: i blocchi gzip si decomprimono in memoria; per quelli brotli serve il modulo Python `brotli`.

## 12. Che cosa non è stato provato

| Cosa | Stato |
|---|---|
| aircrack-ng, bulk_extractor | mai provati su un'evidenza |
| Simboli Volatility per Linux | vanno generati per ogni kernel (rete, circa 1 GB) |
| Registri di transazione del registro (`.LOG1`/`.LOG2`) | mai applicati |
| Copie shadow in immagini non E01 | `vss.py` su raw non provato su un'evidenza |
| Profili Linux per Volatility 2 | non provati |
| BitLocker su disco fisso | non provato |
| Acquisizione della RAM su Windows, scena viva | non provate (vedi `scena-viva.md`) |
| Database binari proprietari di alcune app di messaggistica | nessun lettore: dichiararlo |

Ciò che è marcato così non è vietato: va annunciato all'utente e il primo risultato va controllato con una seconda fonte.
