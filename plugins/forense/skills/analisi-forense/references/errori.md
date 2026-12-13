# Errori tipici, e come evitarli

Sono errori realmente commessi in esercitazioni e casi, non un elenco teorico. Sono raggruppati per tipo perché lo stesso errore torna in casi diversi con un aspetto diverso. Rileggi questa scheda prima di chiudere un report, e tieni un file di lezioni tuo: una riga per errore, con causa e rimedio.

## A. Rispondere alla domanda sbagliata, o in modo meno preciso del dato

È il gruppo che costa di più, e non dipende dagli strumenti.

| Che cosa succede | Perché | Rimedio |
|---|---|---|
| Chiesto l'account che ha fatto scattare l'allarme, si risponde con il servizio vulnerabile | La ricostruzione è più interessante della domanda | Rileggere la domanda; risposta letterale, poi contesto |
| Si analizza un perimetro diverso da quello delle domande | Domande non lette prima | Tutte le domande prima; senza domande, scheda fissa del sistema |
| "Non determinato" con l'ipotesi giusta in mano | Si pretende l'evento perfetto come unica prova | Candidato unico coerente = risposta, marcata "ipotesi" |
| Un solo orario riportato quando due fonti ne danno due | Scelta arbitraria | Entrambi i valori con la fonte |
| Cartella madre invece della sottocartella esatta; "file a zeri" senza il nome dello strumento di pulizia | Dettaglio lasciato nelle precisazioni | Il dato più specifico nella cella della risposta |
| Il dato giusto è nel proprio elenco, ma se ne sceglie un altro | Scelta fatta dal significato invece che dall'ora | Prima il "quando", poi "dove" e "chi" |
| Due account attribuiti allo stesso attacco | Una prova estesa a due fatti | Una prova per ogni fatto |
| Trovato il servizio, mancata la chiave `Run` | Ricerca interrotta al primo risultato | Tutti i meccanismi di persistenza |
| Rootkit descritto e non nominato | Libreria non letta | Stringhe della libreria, in flusso o in ambiente isolato |
| File in una cartella temporanea lasciato come "non spiegato" | Due indizi non collegati (stesso secondo di un accesso) | Collegare per ora ciò che non si spiega |

## B. Riassumere invece di elencare; contare a occhio

| Che cosa succede | Rimedio |
|---|---|
| Porta letta in uno script ostile e non riportata | Tutto ciò che si legge in uno script ostile si riporta |
| Comandi `sudo` raggruppati, uno dimenticato | Elencare e contare |
| File letto dall'attaccante e prime richieste visti nel log, non riportati | Procedura degli elenchi |
| Numero di tentativi falliti diverso da quello atteso da chi ha fatto la domanda | Dichiarare il criterio del conteggio; due numeri se è ambiguo |
| Numeri scritti a memoria e sbagliati di poco (righe, tentativi, voci) | Ogni numero da un comando; per "quante volte ho provato" fa fede il registro |
| User agent dell'attaccante non analizzati | Per ogni indirizzo sospetto: user agent, primo e ultimo orario |

## C. Orari

| Che cosa succede | Rimedio |
|---|---|
| Tutti gli orari spostati di un'ora: fuso della macchina sbagliato, e il limite scritto in fondo al report | Verifica con una fonte esterna; avviso in testa |
| Date dei dispositivi USB lasciate senza dire che cosa sono | Etichettare ogni data (prima installazione, ultima scrittura della chiave) |
| `setupapi.dev.log` riportato come UTC da uno strumento di timeline | È ora locale: convertire e dichiarare |
| The Sleuth Kit che stampa l'ora della postazione | `TZ=UTC` |
| Orari e durate scritti a memoria nei registri e nel report | `date -u`; durate copiate da `tempi.txt` |
| Orari della cronologia di bash abbinati solo in parte | Coppie `#epoca`/comando, tutte, in ordine |

## D. Ricerche che nascondono la risposta

| Che cosa succede | Rimedio |
|---|---|
| Comandi presenti nel proprio file di stringhe e non trovati: ricerca ordinata per frequenza e tagliata | Mai `sort \| uniq -c \| head` per cercare un fatto |
| Modello che vuole la riga intera, su stringhe spezzate | Frammento corto e caratteristico |
| `grep -i` troppo largo: decine o migliaia di righe di rumore | Contare prima; ancorare |
| Filtro con formato di data sbagliato: risultato vuoto preso per "nessun file" | Guardare le prime righe prima di filtrare |
| Righe di log recuperate senza data | Inizio della riga nell'espressione |
| Documento Office letto solo nel testo principale: dentro l'archivio c'era un altro file con le risposte | Di ogni file Office o zip citato in una domanda elencare tutti i membri; nei PDF contare i byte dopo l'ultimo `%%EOF` |
| Tra più indirizzi di un messaggio si sceglie quello del nome visualizzato | Elencare tutti gli indirizzi con il ruolo (mittente, inoltro, reply-to) |
| Espressione regolare con prefisso opzionale lungo: ore per leggere un disco | Prima ricerca esatta della parola nei byte, poi contesto |
| Nome di file con `\|` che spezza la lettura del bodyfile | `fls` diretto o campi da destra |

## E. Prendere un guasto per un'assenza

| Che cosa succede | Rimedio |
|---|---|
| Registro eventi letto solo in piccola parte (intestazione non aggiornata) | Tutti i blocchi; controllare le date coperte |
| Modulo di una suite grafica fallito in silenzio (una voce su molte) | Log del caso; secondo strumento |
| Immagine QCOW2 compressa convertita male, senza errori | `qemu-img` e `qemu-img compare`; controllo con un secondo strumento |
| Simboli del kernel generati vuoti, intermedi già cancellati | Dimensione del risultato prima di cancellare |
| Memoria salvata a metà | Dimensione attesa contro dimensione del file |
| Log senza accessi dopo una certa ora: non verificato se è il filtro o il log | Contare gli eventi per ora |
| Formato dichiarato "provato" dopo una prova su un file giocattolo | Provare su un'immagine reale |
| Campo binario letto a offset fisso da uno script proprio, e riportato | Nessun campo da uno script proprio senza controprova |
| Parser del Cestino scritto per una versione di Windows e usato su un'altra | Controllare la versione nel file `$I` |

## F. Ordine di lavoro

| Che cosa succede | Rimedio |
|---|---|
| Copia shadow aperta dopo aver cercato a lungo nei file attivi | Subito dopo `fls` |
| Sul telefono guardate solo le app ovvie | Tutte le app con dati, ordinate per ora |
| File accessorio non aperto | Aprire ogni file consegnato |
| Processo nella finestra dell'attacco considerato rumore | Spiegato, o elencato come non spiegato |
| Due plugin lenti lanciati insieme e interrotti dal tempo massimo | Background, uno per comando |
| Minuti persi su un hash di controllo che non tornava (era sbagliato quello pubblicato) | Due tentativi, poi dichiarare |
| Hash dei file scaricati non calcolati, per aver letto troppo stretta la regola sui file ostili | In ambiente isolato su disco in RAM, sempre, prima del report |
| Script scritti e corretti direttamente sull'evidenza | Usare quelli già provati; uno nuovo si prova prima su dati sintetici |
| Script con un intervallo di date fisso nascosto nel codice | Parametri del caso espliciti (`--anni`); zero risultati = controllare i parametri |
| Comandi scritti in una guida senza averli eseguiti, che poi falliscono | Un comando entra in una guida solo dopo essere stato eseguito; ciò che non è provato si marca "mai provato" |

## G. Regole violate o sfiorate

| Che cosa succede | Rimedio |
|---|---|
| Frammento di memoria con codice ostile scritto sul disco della postazione | Solo ambiente isolato con disco in RAM |
| Archivio di file ostili scritto per pochi secondi in una cartella temporanea | Archivi letti in memoria con Python; nessun file temporaneo |
| In un'esercitazione, domande raccolte da pagine che contenevano anche le risposte | Farle raccogliere a qualcun altro (o a un agente separato) che restituisca solo le domande |
| Soluzione aperta per il confronto: era di un'altra immagine | Verificare nome host o nome del file |
| "DIVERSO" scritto nel registro degli hash per un archivio integro (hash letto da un output vecchio) | Ricalcolo e confronto nello stesso comando; rettifica in coda |
| Attribuzioni troppo forti ("l'utente ha svuotato il Cestino") | Forma passiva; non oltre il dato |
| Comandi annotati nel registro a posteriori | `registra.sh` |
| Dispositivi cifrati rimasti aperti nel kernel che ospita il contenitore | `chiudi` all'inizio e alla fine |
| Diagnosi data con una sola misura ("la rete è lenta", "lo strumento non funziona") | Due misure prima di concludere |

## Che cosa funziona e va ripetuto

- Avviso sull'orologio in testa al report quando c'è un evento 4616.
- Conversione dei log verificata con una seconda fonte.
- `psscan` per i processi terminati; `pagecache.Files` per le date senza estrarre.
- Copia shadow, journal recuperato dallo spazio libero, blocchi `ElfChnk`, spazio residuo degli indici, file di sessione del browser.
- Database con WAL letto nelle due versioni.
- Cattura di rete: identità del client da DHCP, NetBIOS e Kerberos; tre elenchi con l'ora.
- UAC: ordine di lettura fisso, PID nascosti, socket senza processo.
- Disco cifrato: script di apertura con chiusura all'inizio e alla fine; password trovata nella cronologia, digitata per errore come comando.
- Elenchi completi in `elenchi/` con il conteggio: da quando è una procedura, l'errore non torna.
