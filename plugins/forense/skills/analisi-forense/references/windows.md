# Disco Windows

Le parti segnate **(provato)** sono state usate su evidenze vere con il risultato controllato; le altre sono il posto giusto dove guardare, ma il primo risultato va controllato con una seconda fonte. `$S` è la cartella degli script della skill (percorso in SKILL.md, sezione "Script"); i percorsi sono relativi alla cartella del caso.

## Indice

1. Sequenza
2. Scheda fissa del sistema
3. Dove sta la risposta, per tipo di domanda
4. Registri eventi
5. Copie shadow
6. Tracce cancellate
7. Server web
8. Errori che tornano su Windows

## 1. Sequenza

1. `mmls IMG` → settore della partizione NTFS. `TZ=UTC fsstat -o SETTORE IMG`.
2. **Lancia in background `/forense:elabora-disco-windows`** (crea il database del caso con file, artefatti e timeline). Non aspettarla: i passi seguenti sono rapidi, orientano, e servono comunque a riverificare sull'evidenza ciò che il database indicherà. Se quella skill ha già prodotto un elenco dei file o una copia degli hive, usa quelli invece di rifarli, dopo aver controllato che siano completi.
3. `TZ=UTC fls -r -m C: -o SETTORE IMG > output/fls.txt`, poi `mactime`.
4. **Subito: `grep -c 'System Volume Information/{' output/fls.txt`.** Se ci sono file `{GUID}{GUID}` grandi, sono copie shadow: vai alla sezione 5 prima di tutto il resto. È già successo di cercare a lungo nei file attivi ciò che stava intatto nella copia shadow.
5. Hive del registro: `SAM`, `SYSTEM`, `SOFTWARE`, `SECURITY`, ogni `NTUSER.DAT` e `UsrClass.dat`, **con i loro `.LOG1` e `.LOG2`** (numero di voce con `ifind -n`, vedi `strumenti.md` sezione 4), in `output/reg/`. Su un sistema acquisito acceso le modifiche recenti possono stare solo nei `.LOG` (`strumenti.md` sezione 5).
6. **Fuso e orologio** (SKILL.md, passo 3): `TimeZoneInformation`, evento 4616, confronto con una fonte esterna.
7. Registri eventi: tutta `Windows/System32/winevt/Logs/` in `output/evtx/` (ciclo in `strumenti.md` sezione 4), convertiti con `evtx-tutti-i-blocchi.py`. Per ogni registro annota prima e ultima data e numero di eventi.
8. Journal: trova la voce con `grep 'UsnJrnl:\$J' output/fls.txt` (forma `VOCE-128-N`), poi `icat -o SETTORE IMG VOCE-128-N | python3 -I "$S/usn-tsv.py" output/usn.tsv`. Annota l'intervallo coperto: se comincia dopo l'incidente è stato svuotato (sezione 6).
9. Cronologie dei browser, cartelle `Recent`, Prefetch, Cestino (formato dei file `$I` in `strumenti.md` sezione 5).
10. Persistenza: tutti i meccanismi, non il primo (sezione 3).

## 2. Scheda fissa del sistema

Da compilare sempre, anche senza domande: nome del computer, versione e build, architettura (`PROCESSOR_ARCHITECTURE`), data di installazione, fuso, ultimo spegnimento, indirizzi IP e interfacce, account con RID e date, ultimo accesso per account, programmi installati (`Uninstall`), dispositivi USB con le loro date etichettate, condivisioni di rete.

## 3. Dove sta la risposta, per tipo di domanda

| Domanda | Fonti |
|---|---|
| Nome, versione, fuso, IP | `SYSTEM\…\ComputerName`, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `TimeZoneInformation`, `Tcpip\Parameters\Interfaces` **(provato)** |
| Account creati, gruppi | SAM; eventi 4720, 4722, 4724, 4728, 4732, 4726 **(provato)** |
| Accessi | Security 4624 (tipo 2 locale, 3 rete, 10 desktop remoto), 4625 falliti, 4634/4647 uscite, 4648 credenziali esplicite, 4672 privilegi **(provato)**. Con l'autenticazione a livello di rete un accesso di desktop remoto compare anche come tipo 3, e una riconnessione come tipo 7 con 4778/4779: contare solo il tipo 10 sottostima; incrocia con i registri `TerminalServices` |
| Desktop remoto | `TerminalServices-LocalSessionManager` 21, 24, 25; `RemoteConnectionManager` 1149. Dati in `UserData` **(provato)** |
| Condivisioni SMB | Security 5140/5145; registri `SMBServer`. `ClientAddress` è una struttura di indirizzo in base64: byte 4–7 = IPv4 **(provato)** |
| Esecuzione di programmi | Prefetch **(provato, via plaso)**; `UserAssist`, `ShimCache` (`AppCompatCache`), Amcache, BAM, evento 4688 se attivo |
| Persistenza | chiavi `Run`/`RunOnce` (macchina e utente), servizi (7045 in System, 4697), attività pianificate (`Windows\System32\Tasks`, 4698), cartelle `Startup`, `Winlogon`, `Image File Execution Options`. **Controllarle tutte:** è già successo di trovare il servizio e mancare la chiave `Run` |
| USB | `USBSTOR`, `MountedDevices`, `setupapi.dev.log` (ora locale), `SOFTWARE\Microsoft\Windows Search\VolumeInfoCache` e `Windows Portable Devices` per l'**etichetta di volume**. Ogni data va etichettata: prima installazione, ultima scrittura della chiave **(provato)** |
| File aperti di recente | `Recent\*.lnk`, jump list, `RecentDocs`, `OpenSavePidlMRU`, ShellBags (`UsrClass.dat`) |
| Navigazione e download | `History` di Chrome/Edge (SQLite, `immutable=1`), `places.sqlite` di Firefox; **`Current Session`/`Last Session` di Chrome conservano i valori dei moduli compilati**; cache (blocchi gzip in memoria) **(provato)** |
| File cancellati | Cestino (`$I`/`$R`), `fls -d`, journal USN, `$LogFile`, spazio residuo degli indici; **ma anche** Prefetch dei programmi di pulizia, cloud, posta |
| Pulizia del registro eventi | Security 1102, System 104. Se mancano anche questi: sezione 6 |
| Copia delle credenziali | creazione di copie shadow (`vssadmin`, evento 8224, catalogo VSS), `ntdsutil`, nomi `SAM`/`SYSTEM`/`ntds.dit` fuori posto |
| Esfiltrazione | archivi creati nella finestra (journal: `.zip`, `.7z`, `.rar`), cronologia verso servizi di condivisione, SRUM per i volumi di rete |

Molte di queste fonti finiscono già nel database del caso tramite `/forense:artefatti-windows`: usalo per trovare la riga, poi rileggi il dato dall'evidenza prima di scriverlo.

## 4. Registri eventi

- **Leggi sempre tutti i blocchi.** Su un sistema acquisito acceso l'intestazione del file non è aggiornata: è capitato che la lettura normale restituisse solo una piccola frazione degli eventi presenti, senza alcun errore.
- Prima di cercare un evento, conta gli eventi per ora nella finestra: un vuoto può essere il filtro, il registro che ha girato, o una cancellazione.
- Per ogni indirizzo o account sospetto: elenco completo degli accessi con ora, tipo e origine, salvato in `output/elenchi/`.

## 5. Copie shadow **(provato su E01)**

```sh
V() { uv run -q --script "$S/vss.py" "$@"; }
V IMG SETTORE 1 info                         # quante copie, data di creazione
V IMG SETTORE 1 fls > output/vss/fls.tsv     # minuti: in background
V IMG SETTORE 1 cat 'Users/NOME/AppData/Local/Google/Chrome/User Data/Default/History' > output/vss/History
V IMG SETTORE 1 ls '$Extend'                 # numero di voce di $UsnJrnl
V IMG SETTORE 1 cat VOCE '$J' | python3 -I "$S/usn-tsv.py" output/vss/usn.tsv    # il flusso con nome vuole il numero di voce, non il percorso
```

Limiti di `vss.py` in `strumenti.md` sezione 5. Da leggere dentro la copia: cronologia e file di sessione del browser, `Recent\*.lnk`, registro di sicurezza, journal, hive del registro, cartelle che oggi risultano vuote. La data di creazione della copia è essa stessa un fatto: se cade nella finestra dell'incidente, chiediti chi l'ha creata e perché (copia di `SAM` e `SYSTEM`). Se due fonti danno la data con un secondo di differenza, scrivi entrambe.

Non estrarre dalla copia eseguibili o file sospetti: solo in flusso (`V … cat PERCORSO | sha256sum`).

## 6. Tracce cancellate **(provato)**

| Sintomo | Che cosa fare |
|---|---|
| Journal USN che comincia dopo l'incidente, o pieno di nomi fatti di zeri (strumento di pulizia) | I record vecchi restano nello spazio libero: `img_cat IMG \| python3 -I "$S/disco-usn-stringhe.py" --anni AAAA-AAAA …` con gli anni del caso, poi filtra per finestra oraria e per cartella padre |
| Registro eventi svuotato | `img_cat IMG \| python3 -I "$S/disco-evtx-blocchi.py" output/evtx-recuperati.evtx`, poi `evtx-tutti-i-blocchi.py` sul risultato; filtra per `Channel` e per data |
| Cartella svuotata | I nomi restano nello spazio residuo di `$INDEX_ALLOCATION` della cartella (`icat … VOCE-160-N \| python3 -I "$S/stringhe-flusso.py"`) |
| Cronologia azzerata | Copia shadow; file di sessione; cache; stringhe sul disco attorno al dominio |
| File sovrascritto | Journal per sapere che esisteva e quando; copia shadow per il contenuto |

Nomina lo strumento di pulizia nella risposta (Prefetch, cartella di installazione, nomi nel journal): "file a zeri" senza il nome dello strumento è una risposta a metà.

## 7. Server web su Windows **(provato)**

- Il log di accesso è il filo conduttore. Per **ogni** indirizzo sospetto: user agent, prima e ultima richiesta, elenco completo delle richieste in `output/elenchi/`.
- I corpi dei `POST` non sono nel log: si cercano in memoria o nello spazio libero con frammenti corti (`%26%26`, `cmd=`, `/add`).
- Riporta ogni file letto o scritto dall'attaccante, anche se sembra secondario.
- Fonti trascurate e poi rimpiante: log FTP, database dell'applicazione, chiave `Uninstall`.

## 8. Errori che tornano su Windows

Elenco completo in `errori.md`. I tre che tornano più facilmente: fuso della macchina sbagliato (sezione 1, passo 6), ricerca della persistenza interrotta al primo meccanismo (sezione 3), copia shadow aperta tardi (sezione 5).
