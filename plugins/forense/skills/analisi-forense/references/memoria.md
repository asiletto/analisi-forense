# Memoria RAM

`$S` è la cartella degli script della skill (percorso in SKILL.md, sezione "Script"); i percorsi sono relativi alla cartella del caso. **(provato)** = usato su evidenze vere con il risultato controllato.

## Indice

1. Primo passo comune
2. Windows
3. Linux
4. File ostili senza toccare la postazione
5. Che cosa si recupera con le stringhe
6. Errori che tornano sulla memoria

## 1. Primo passo comune

- Hash, registro. Leggi anche i file accessori (stato e configurazione della macchina virtuale).
- **Dimensione del file contro la RAM dichiarata:** una memoria salvata a metà si analizza senza errori e dà risultati monchi. È già successo.
- Lancia subito in background `python3 -I "$S/stringhe-flusso.py" 8 < FILE > output/stringhe.txt`: serve quasi sempre ed è la seconda fonte di ogni risposta. (Un'acquisizione di memoria è un file di dati consegnato come evidenza, e le sue stringhe sono testo: ma se la postazione rifiuta la scrittura, non si aggira.)
- Identifica il sistema: `vol -f FILE windows.info` oppure `vol -f FILE banners.Banners`.
- Architettura: Volatility 3 analizza le memorie Intel. Su ARM restano `banners` e stringhe: dillo subito.

## 2. Windows

```sh
vol -f FILE windows.info          # la prima volta SENZA --offline su una build nuova: scarica il simbolo del kernel (serve la rete: concordalo)
vol --offline -f FILE windows.pslist   > output/ram-pslist.txt
vol --offline -f FILE windows.pstree   > output/ram-pstree.txt
vol --offline -f FILE windows.psscan   > output/ram-psscan.txt     # processi terminati o nascosti
vol --offline -f FILE windows.cmdline  > output/ram-cmdline.txt
vol --offline -f FILE windows.netscan  > output/ram-netscan.txt
vol --offline -f FILE windows.envars --pid PID
vol --offline -f FILE windows.filescan > output/ram-filescan.txt
vol --offline -f FILE windows.svcscan  > output/ram-svcscan.txt
vol --offline -f FILE windows.malfind  > output/ram-malfind.txt    # lento: in background
vol --offline -f FILE windows.registry.printkey --key 'Software\Microsoft\Windows\CurrentVersion\Run'
```

- **Windows 7 e 2008:** `windows.cmdscan` e `windows.consoles` non funzionano. Usa Volatility 2 con il profilo giusto (plugin `consoles`, **provato**) e le stringhe (`C:\Users\`, `cmd.exe /c`).
- **`hashdump`** può fallire ("Hbootkey is not valid"): leggi SAM e SYSTEM dal disco, se c'è.
- **Persistenza:** un servizio trovato non chiude la ricerca. Chiavi `Run`, attività pianificate, cartelle di avvio.
- Ogni processo avviato nella finestra dell'attacco va spiegato o elencato come non spiegato, anche un `cmd.exe` della sessione locale.
- `malfind` segnala anche codice compilato al volo di programmi normali (browser, .NET): le segnalazioni sui processi sospetti si guardano una per una; le altre si dichiarano non esaminate.
- **Schermo dalla memoria di un processo grafico (provato su un programma di disegno):** nella memoria del processo si cercano zone di pixel a 32 bit con il quarto byte costante; la larghezza dell'immagine si stima confrontando righe adiacenti (la larghezza giusta è quella che rende simili due righe consecutive). Ciò che si legge a occhio da un'immagine ricostruita va dichiarato come tale.

## 3. Linux

1. `vol -f FILE banners.Banners` → versione esatta del kernel.
2. Simboli: servono quelli del kernel esatto. Se l'utente non li ha già, vanno generati, e servono rete e conferma dell'utente (circa 1 GB): pacchetto di debug del kernel dalla distribuzione (Ubuntu: `linux-image-unsigned-VERSIONE-dbgsym`; Debian: `linux-image-VERSIONE-dbg`) → `dwarf2json linux --elf vmlinux > X.json` → comprimi in `.json.xz` → copia in una cartella `simboli/linux/` da passare a `vol -s simboli`. **Controlla la dimensione del risultato prima di cancellare gli intermedi:** è già successo che i simboli uscissero vuoti, e tutti i plugin sono falliti dopo.
3. Plugin, con `vol -s simboli -f FILE`:
   `linux.pslist`, `linux.psaux`, `linux.pstree`, `linux.bash`, **`linux.psscan`** (processi terminati: il processo figlio chiesto da una domanda può essere solo qui), `linux.ip.Addr`, `linux.sockstat`, **`linux.pagecache.Files`** (date e dimensioni dei file senza estrarli), `linux.envars`. Lenti, in background uno per comando: `linux.lsof`, `linux.malfind`.
4. Kernel molto vecchi (2.6): Volatility 3 non ha simboli e spesso non si possono generare; Volatility 2 vuole un profilo su misura (non provato). Restano le stringhe: dichiaralo.

Distinguere processi e thread: gli identificativi vicini a quello del processo ostile sono spesso thread. `sudo` genera processi propri prima del programma vero.

## 4. File ostili senza toccare la postazione **(provato)**

L'estrazione avviene dentro un contenitore con Volatility 3, **senza rete e con l'uscita su disco in RAM**; sulla postazione arrivano solo hash e stringhe.

```sh
docker run --rm --network none --tmpfs /out \
  -v "$PWD/evidenze":/dati/evidenze:ro -v CARTELLA_SIMBOLI_WINDOWS:/sym/windows:ro \
  IMMAGINE_CON_VOLATILITY sh -c 'vol -s /sym -f /dati/evidenze/FILE -o /out windows.dumpfiles --virtaddr INDIRIZZO; ls -l /out; sha256sum /out/*'
```

`IMMAGINE_CON_VOLATILITY` è un'immagine che l'utente costruisce (Python e Volatility 3). `CARTELLA_SIMBOLI_WINDOWS` è la cartella `symbols/windows` dell'installazione di Volatility sulla postazione, dove stanno i simboli già scaricati: si monta perché nel contenitore la rete è spenta. L'indirizzo virtuale viene da `windows.filescan`. Alla prima esecuzione controlla che `vol` trovi i simboli.

- La `DataSectionObject` è arrotondata a 4 096 byte. **L'hash va calcolato sulla dimensione vera del file:** fine dell'ultima sezione PE, o dimensione nota da un'altra fonte. Dichiara su quanti byte è calcolato.
- Su Linux, per leggere le stringhe di una libreria sospetta (per esempio per dare un nome a un rootkit): `linux.elfs --pid PID --dump` nello stesso contenitore, montando anche i simboli Linux e leggendo le stringhe lì dentro. **Mai provato in questa forma:** controlla il primo risultato.
- Nessun `--dump`, `dumpfiles`, `memmap --dump` fuori dal contenitore: un frammento di memoria con codice ostile salvato sulla postazione viene riconosciuto e bloccato dai controlli di sicurezza, ed è comunque una violazione della regola 7.

## 5. Che cosa si recupera con le stringhe

| Cerco | Frammento |
|---|---|
| Nome host, utente | `_HOSTNAME=`, `USERNAME=`, `COMPUTERNAME=`, prompt `utente@host:percorso#` |
| `/etc/passwd`, `/etc/shadow` | `:x:1001:`, `:$6$` |
| Comandi | `sudo `, `COMMAND=`, `net user`, `/add`, coppie `#epoca` + comando della cronologia di bash (estrarre in ordine di posizione e abbinarle tutte) |
| Richieste web | `POST /`, `cmd=`, `%26%26`, `User-Agent:` |
| Posta | `Return-Path:`, `From:`, `Subject:` |
| Download | URL con il nome del file, registro dei download del browser |
| Server di comando | richieste ripetute allo stesso URL: contarle |

Una parola per volta, senza `sort | uniq -c | head`, leggendo tutte le righe. `stringhe-flusso.py` stampa in ordine di posizione, e questo serve per ricostruire sequenze (coppie `#epoca`/comando); se le stringhe vengono da `strings` in due passate (ASCII e UTF-16), riordina per offset. SQLite estratto dalla memoria: leggerlo con e senza WAL.

## 6. Errori che tornano sulla memoria

Elenco completo in `errori.md`. I tre che tornano più facilmente: ricerca nelle stringhe tagliata o troppo rigida (sezione 5), plugin lenti lanciati insieme, simboli o acquisizione incompleti presi per buoni (sezioni 1 e 3).
