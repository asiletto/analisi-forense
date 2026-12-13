---
name: artefatti-memoria
description: Elabora un dump di memoria RAM Windows o Linux (.mem, .raw, .vmem, LiME, ELF) con Volatility 3 e ne scrive processi (con righe di comando e processi terminati), connessioni di rete, servizi, regioni malfind e comandi bash nel database del caso, nella stessa timeline del disco. Usala quando l'utente consegna un dump di RAM o chiede quali processi giravano, chi si collegava a quale indirizzo, che cosa è stato lanciato da riga di comando o se c'è codice iniettato, anche insieme al disco della stessa macchina. Per l'immagine di un disco usa /forense:elabora-disco-windows o /forense:elabora-disco-linux.
compatibility: Richiede uv (installa da sé Volatility 3 da PyPI al primo lancio, serve la rete) e i simboli di Volatility - per Windows i pacchetti windows.zip, per Linux il profilo ISF del kernel esatto. Strumento esterno dichiarato - Volatility 3. Lavora offline salvo --rete. macOS o Linux.
---

# Artefatti della memoria (RAM)

Il parser `memoria` (`${CLAUDE_SKILL_DIR}/scripts/memoria.py`) lancia **Volatility 3** sul dump, legge i risultati in JSON e li scrive come *hit* nel database del caso (`CASO/caso.db`), con lo stesso contratto degli altri parser (`lib/CONTRATTO-PARSER.md`): date UTC, posizione, errori per plugin, rilancio senza doppioni. L'orchestratore dei dischi non lo lancia (`attivo = false` in `parser.toml`): si lancia a mano.

```sh
P=${CLAUDE_SKILL_DIR}/scripts/memoria.py
uv run $P --caso CASO --ingresso DUMP.mem --simboli CARTELLA_SIMBOLI            # Windows o Linux, riconosciuto da solo
uv run $P --caso CASO --ingresso ram.lime --simboli SIMBOLI_LINUX --sistema linux
uv run ${CLAUDE_SKILL_DIR}/../elabora-disco-windows/scripts/indice.py --caso CASO    # poi: la ricerca a tutto testo li vede
```

Dopo il parser va aggiornato l'indice a tutto testo (`indice.py`, incrementale): finché non lo si fa `cerca.py parola/numero/frase` avvisa che gli hit della memoria non sono indicizzati; `cerca.py programma`, la timeline e le viste funzionano subito.

- **Caso.** Se `CASO` non esiste viene creato (la RAM può essere l'unica evidenza). Se esiste già il caso del **disco della stessa macchina**, conviene usare quello: processi, connessioni e comandi finiscono nella stessa timeline del disco (`timeline.py`, `cerca.py` funzionano uguali).
- **Tempo.** La prima esecuzione cerca il kernel in tutta la memoria: alcuni minuti per qualche GB (circa 3 minuti per 5 GB). Volatility tiene in cache il risultato: i plugin successivi e i rilanci partono in pochi secondi. Su un dump grande lancialo in background.
- **Simboli** (`--simboli`, ripetibile):
  - *Windows*: la cartella con i pacchetti di simboli di Volatility (`windows.zip`). Con `--rete` Volatility può scaricare dal server Microsoft il PDB di un kernel che manca (default: **offline**, nessuna rete).
  - *Linux*: serve il profilo ISF (`.json.xz`) del **kernel esatto** del dump, generato con `dwarf2json` dai simboli di debug di quel kernel, in una cartella passata con `--simboli`. Il banner del kernel si legge con `vol -f DUMP banners.Banners`. Senza profilo il dump non si elabora (errore "dump non riconosciuto"). Volatility non supporta i kernel Linux ARM.
- **Risultati già pronti.** `--risultati CARTELLA` importa gli output di Volatility prodotti altrove (`vol -r json -f DUMP PLUGIN > CARTELLA/PLUGIN.json`), senza rilanciarlo.

## Che cosa produce

| Tipo (gruppo `Nostri`) | Plugin Windows | Plugin Linux | Note |
|---|---|---|---|
| Memoria - Sistema | `windows.info` | — | build, versione, processori, **ora di sistema al momento del dump** |
| Memoria - Processi | `pslist` + `psscan` + `cmdline` | `pslist` + `psscan` + `psaux` | un hit per processo; "Visto da" dice da quali plugin; visto solo dalla scansione (terminato o scollegato) → `recuperato`. Avvio e termine in timeline |
| Memoria - Connessioni di rete | `netscan` (o `netstat`) | `sockstat` (solo socket INET/INET6) | indirizzi e porte, stato, PID e processo |
| Memoria - Servizi | `svcscan` | — | righe identiche fuse |
| Memoria - Regioni malfind | `malfind` | `malfind` | solo indirizzi, protezione, tag e se la regione inizia con `MZ`: **mai i byte** (`--senza-malfind` per saltarlo) |
| Memoria - Comandi bash | — | `bash` | cronologia di bash ancora in memoria, con l'ora |

Interrogazioni tipiche:

```sh
S=../elabora-disco-windows/scripts
uv run $S/cerca.py --caso CASO stato                        # esito del parser, errori per plugin
uv run $S/cerca.py --caso CASO numero 4444                   # una porta (anche dentro indirizzi e righe di comando)
uv run $S/cerca.py --caso CASO parola wscript --tipo "Memoria%"
uv run $S/cerca.py --caso CASO programma powershell.exe      # esecuzioni da tutte le fonti: disco e memoria
uv run $S/timeline.py --caso CASO --da 2024-03-05T09:00 --a 2024-03-05T10:00 --tipo "Memoria%"
```

## Regole

- **Nessun contenuto della memoria su disco.** I plugin usati elencano strutture del kernel: niente `--dump`, `dumpfiles`, `procdump`, `memmap --dump`. Un eseguibile o una regione iniettata scritti sul Mac sarebbero un file ostile. Se serve un hash di un processo, si calcola in un contenitore con disco in RAM (skill `analisi-forense`).
- **Due misure per una conclusione.** Un processo assente da `pslist` ma presente in `psscan` può essere terminato o nascosto: guarda "Ora di termine" prima di concludere. Malfind segnala anche codice legittimo (JIT di .NET e browser): l'intestazione `MZ` in una regione privata eseguibile è un indizio forte, non una prova.
- **Un plugin fallito non è un'assenza.** `cerca.py … stato` e la vista `v_errori` mostrano i plugin non riusciti (simboli mancanti, strutture non trovate): un tipo a zero può essere un guasto.
- **Ora del dump.** "Memoria - Sistema" dà l'ora della macchina al momento dell'acquisizione: confrontala con l'ora dichiarata da chi ha acquisito e con il disco (orologio sbagliato = tutti gli orari spostati).
- **Account e dispositivi, non persone.**

## Limiti

- Non ancora letti: DLL caricate, handle, registro in memoria, file in cache, variabili d'ambiente, hash dei processi; la RAM di macOS.
- Su Windows 10/11 recenti `netscan` può non trovare le strutture: il parser prova `netstat` e, se fallisce anche quello, registra l'errore.
- Gli offset dei plugin di scansione sono fisici: coincidono con l'offset nel file solo per i dump raw (non per LiME, ELF, crash dump).
- Il riconoscimento automatico prova prima Windows: su un dump Linux la prima ricerca fallita costa qualche minuto in più (usa `--sistema linux` se lo sai già).
