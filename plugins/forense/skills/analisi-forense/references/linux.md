# Disco Linux

`$S` è la cartella degli script della skill (percorso in SKILL.md, sezione "Script"); i percorsi sono relativi alla cartella del caso. **(provato)** = usato su evidenze vere con il risultato controllato.

## Indice

1. Sequenza
2. Scheda fissa del sistema
3. Dove sta la risposta, per tipo di domanda
4. Orari
5. File cancellati e registri cancellati
6. Disco cifrato (LUKS, LVM)
7. Errori che tornano su Linux

## 1. Sequenza

1. `mmls IMG`; `TZ=UTC fsstat -o SETTORE IMG`. Se è XFS, Btrfs, LUKS o LVM serve un ambiente Linux isolato (sezione 6 e `strumenti.md` sezione 6).
2. Prima raccolta (`strumenti.md` sezione 6): sistema, account, cronologie, chiavi SSH, `wtmp`/`btmp`, `sudo`, sospensioni, USB, cancellati.
3. `TZ=UTC fls -r -m / -o SETTORE IMG > output/fls.txt` e timeline.
4. Fuso: `etc/timezone` (può mancare) ed `etc/localtime` (spesso un collegamento: `istat` mostra la destinazione). Poi sezione 4.
5. Log (voce di ciascuno con `ifind -n` o da `fls.txt`): `var/log/auth.log*`, `syslog*`, `kern.log*`, `dpkg.log*`, log del servizio esposto (web, posta, FTP), anche quelli ruotati e compressi (in flusso: `icat … | gzip -dc`).
6. Journal di systemd: estrai in `output/journal/` i file `var/log/journal/*/*.journal` (sono dati, non eseguibili; ciclo in `strumenti.md` sezione 4), poi in un ambiente Linux `journalctl -D CARTELLA --utc -o short-iso-precise > output/journal.txt`. `journalctl` vuole una cartella scrivibile: dagli una copia temporanea, non `output/journal/`.
7. Posti dell'attaccante: `/tmp`, `/var/tmp`, `/dev/shm`, cartelle di spool, cartelle del server web; file setuid recenti nella timeline; file nascosti nelle home.
8. Persistenza: tutti i meccanismi (sezione 3).

## 2. Scheda fissa del sistema

Da compilare sempre: nome host, distribuzione e versione, kernel, fuso, **UUID dei volumi da `etc/fstab`** (il "Volume ID" di `fsstat` ha i byte in ordine inverso e senza trattini), indirizzi (`etc/network`, `netplan`, lease DHCP), account con UID e shell, membri di `sudo`/`adm`/`wheel`, **comandi `sudo` elencati e contati uno per uno**, avvii e spegnimenti, **sospensioni** ("Lid closed", "Suspending", "sleep"), pacchetti installati nella finestra (`dpkg.log`, `apt/history.log`), USB con etichette di volume, servizi in ascolto.

## 3. Dove sta la risposta, per tipo di domanda

| Domanda | Fonti |
|---|---|
| Accessi | `auth.log` ("Accepted", "Failed password", "session opened"), `wtmp`, `btmp`, `lastlog`, journal. Nei conteggi dichiara il criterio: "Failed password" non è l'unico tipo di tentativo fallito, e chi fa la domanda può contare in un altro modo |
| Comandi | `.bash_history` (con `#epoca` se presente: abbinare ogni epoca al comando che la segue, in ordine), `.zsh_history`, cronologie di `mysql`, `python`, `less`, `viminfo`; `auth.log` per `COMMAND=` |
| Account creati | `passwd`, `shadow` (terzo campo = giorno del cambio password), `group`, `auth.log` (`useradd`), date di creazione delle home |
| Persistenza | `crontab` di ogni utente e `etc/cron.*`, unità systemd nuove, `rc.local`, `authorized_keys`, `.bashrc`/`.profile`, **`etc/ld.so.preload`**, moduli del kernel, moduli PAM, file setuid, programmi con nome quasi uguale a uno di sistema (una lettera in più o in meno) |
| Programma ostile | percorso, dimensione, date, hash **in flusso** (`icat … \| sha256sum`), stringhe in flusso. Non si estrae |
| Vettore d'ingresso | log del servizio esposto all'ora del primo evento; versione del pacchetto. Un CVE si scrive come ipotesi finché non verifichi versione e avviso |
| Password in chiaro | nelle cronologie, una riga senza senso subito dopo `passwd`, `su`, `sudo`, `ssh`, `mysql -p` (una password digitata per errore come comando). Verifica contro `shadow` con `openssl passwd -6 -salt SALE -stdin` in un ambiente Linux (l'opzione `-6` manca in alcune versioni di OpenSSL), con la password da stdin e non sulla riga di comando |
| Computer di un utente | firma dei file contro estensione, voci nascoste, Cestino (`.local/share/Trash/info`, ora locale), documenti recenti, cronologie dei browser, metadati EXIF/ID3 se il caso è "uso improprio" |
| Furto di credenziali | file creato nello stesso secondo di un accesso; contenuto nel formato `…:password:utente`; pacchetti di sviluppo PAM installati |

Tutto ciò che compare in uno script dell'attaccante si riporta: ogni porta, indirizzo, percorso. È già successo di leggere una porta nello script di un rootkit e non scriverla: era una domanda.

## 4. Orari

- In ora locale: `auth.log`, `syslog`, `kern.log`, `dpkg.log`, output di `ps`, `top`, `last`, Cestino. Senza anno nei log classici: ricavalo dalle date del file.
- In UTC: bodyfile, journal con `--utc`, `wtmp` (epoca).
- Verifica la conversione con un fatto che compare in due fonti (un comando nel log e la nascita del processo; un file creato e la riga che lo crea).

## 5. File cancellati e registri cancellati

- Su ext4 `fls -d` mostra poco: il file system azzera le voci. Cerca i nomi nel journal del file system (`icat -o SETTORE IMG 8 | python3 -I "$S/stringhe-flusso.py"`) e i comandi `rm` nelle cronologie.
- **Segni di registri cancellati:** un log che ne nomina un altro assente (per esempio il log di un servizio di blocco degli accessi che cita `auth.log`); `wtmp` che comincia dopo la data di installazione; buchi nelle rotazioni.
- Recupero: ricerca delle righe sul volume intero, spazio libero compreso, con un'espressione che comprende **l'inizio della riga** (`[A-Z][a-z]{2} +[0-9]+ [0-9:]{8} host sshd…`), altrimenti si recupera il testo senza la data. Gli strumenti di carving (PhotoRec e simili) scrivono su disco ciò che recuperano: non usarli sulla postazione per volumi che possono contenere file ostili.
- `wtmp`, `btmp`, `lastlog` si leggono con poche righe di Python: record da 384 byte su x86-64 (400 su ARM a 64 bit), 292 per `lastlog`. Controlla la lunghezza sul file che hai davanti: la dimensione del file deve essere un multiplo esatto.

## 6. Disco cifrato (LUKS, LVM) **(provato)**

Copia `apri-luks-modello.sh` (tra gli script della skill) in `output/apri.sh`, adatta le variabili in testa (immagine, partizione, gruppo di volumi, volume logico, file della password), poi nell'ambiente Linux isolato: `bash -c '. /output/apri.sh; COMANDI; chiudi'`. Alla prima apertura controlla che non ci siano righe "ERRORE". Sequenza che lo script esegue, preceduta dalle letture che servono a compilare le variabili:

`mmls` e `fdisk -l` → `cryptsetup luksDump` → `losetup -r -P` + `kpartx -ar` → `cryptsetup open --readonly` → `vgchange -ay` + `dmsetup mknodes` → `mount -o ro,noload`.

Un contenitore privilegiato condivide il kernel di chi lo ospita: loop, LUKS e LVM restano attivi dopo l'uscita. Lo script chiama `chiudi` all'inizio; tu chiamala alla fine di ogni comando, sempre.

La password di un disco cifrato si cerca nelle altre evidenze (cronologie, note, memoria). Sta in un file a parte, non sulla riga di comando e non nel registro delle attività.

## 7. Errori che tornano su Linux

Elenco completo in `errori.md`. I tre che tornano più facilmente: risposta alla causa invece che alla domanda, elenchi riassunti (comandi `sudo`, porte negli script ostili), righe recuperate senza data (sezione 5).
