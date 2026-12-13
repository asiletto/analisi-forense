# Report: modello, registri, elenchi, chiusura

Il report è letto da chi non ha visto il lavoro: deve dire subito l'esito, poi permettere di verificare ogni affermazione. File: `report/report-CASO.md` nella cartella del caso (o dove indica l'utente).

## Modello

```markdown
# Report forense — NOME DEL CASO

**Stato** (bozza / definitivo). Data dell'analisi. Orari in UTC.

> AVVISI: qui, in testa, ogni dubbio su orologio e fuso della macchina, e ogni reperto non integro.

## In sintesi
Tre-cinque frasi: che cosa è successo, a quale dispositivo, da quale account e indirizzo, quando.
Quante domande hanno risposta, quante in parte, quante no.

## 1. Reperti
| File (dimensione) | SHA-256 | Confronto con l'hash pubblicato |

## 2. Orari
Fuso della macchina, come è stato verificato, quali fonti sono state convertite.

## 3. Risposte
| N. | Domanda | Risposta | Fonte |
Poi le precisazioni, una per domanda che ne ha bisogno.
(Senza domande: vedi "Quando non ci sono domande".)

## 4. Sequenza (UTC)
| Ora | Evento | Fonte |

## 5. Elenchi completi
Nome del file, numero di voci, che cosa contiene; voci escluse con il motivo.

## 6. Limiti
Che cosa non è stato esaminato (per nome), che cosa non ha funzionato, che cosa è stato rifiutato dalla postazione.

## 7. Uso dell'IA
Modello, attività svolte, verifica umana (avvenuta o no).
```

## Quando non ci sono domande ("ricostruisci l'incidente")

La sezione 3 diventa la scheda fissa del sistema (da `windows.md` o `linux.md`) seguita da queste voci, ognuna con risposta, fonte e grado di certezza; se una non si può stabilire, lo si scrive con ciò che è stato controllato:

1. Vettore d'ingresso e primo evento certo.
2. Account usati, creati o modificati.
3. Indirizzi e dispositivi di origine.
4. Programmi eseguiti e file introdotti (percorso, date, hash in flusso).
5. Persistenza: ogni meccanismo controllato, trovato o no.
6. Dati letti, raccolti, esfiltrati.
7. Tracce cancellate o alterate.
8. Ultimo evento attribuibile e stato al momento dell'acquisizione.

## Formato dei registri

```
output/registro-hash.md      | Ora UTC | File | Dimensione (byte) | SHA-256 calcolato | Hash atteso | Esito confronto |
output/registro-attivita.md  | Ora UTC | Comando | Scopo | Esito |          (lo scrive registra.sh)
output/tempi.txt             inizio analisi: AAAA-MM-GGThh:mm:ssZ      (una riga per momento: inizio, report chiuso, confronto)
```

Hash e confronto nello stesso comando, mai da un output precedente (funziona su Linux e su macOS):

```sh
f=evidenze/FILE; atteso=HASH_PUBBLICATO
h=$( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1 )
printf '| %s | %s | %s | `%s` | %s | %s |\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$f" "$(wc -c < "$f" | tr -d ' ')" "$h" "$atteso" "$([ "$h" = "$atteso" ] && echo COINCIDE || echo DIVERSO)" >> output/registro-hash.md
printf 'inizio analisi: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> output/tempi.txt
```

Se non c'è un hash pubblicato, nella colonna "Hash atteso" si scrive "nessuno" e nell'esito "non confrontabile".

**Scheda reperto.** Ogni oggetto digitale ricevuto o prodotto come prova (immagini, catture, ma anche un singolo messaggio di posta o documento rilevante) ha la sua scheda: identificativo, descrizione, origine, formato, dimensione, SHA-256, ora di presa in carico, chi lo ha consegnato.

## La cella della risposta

- Contiene **il dato nella forma chiesta e nella versione più specifica**: percorso completo fino all'ultima cartella, nome dello strumento, ora al secondo, valore esatto.
- Se è un'ipotesi: il candidato, la parola "ipotesi", i fatti che lo sostengono. "Non determinato" solo senza candidati.
- Se due fonti divergono: entrambi i valori, ciascuno con la fonte.
- Se la domanda ha due letture possibili: la risposta alla lettura più letterale, e nelle precisazioni l'alternativa con la sua risposta.
- La fonte è un file di output o un comando, con la riga; non "analisi dei log". Se il dato è stato trovato tramite il database del caso, la fonte da citare è la lettura sull'evidenza con cui è stato riverificato.

## Come si scrive

- **Dispositivi e account, mai persone.** Forma passiva o "dal profilo dell'account": "il Cestino del profilo `x` è stato svuotato alle…", non "l'utente ha svuotato".
- Non oltre ciò che il dato dimostra. "È stato eseguito" richiede una traccia di esecuzione; la presenza del file dimostra la presenza.
- Ogni data con la sua etichetta: creazione, modifica, ultimo accesso, prima installazione, ultima scrittura della chiave.
- Non scrivere una frase su un dato non ancora controllato (niente domande o segnaposto lasciati nel testo).
- Fatti precedenti all'incidente in una sezione separata, senza legarli all'incidente se il legame non è dimostrato.
- Niente dati personali non pertinenti.

## Procedura degli elenchi (obbligatoria)

1. Per ogni fonte usata — log web, comandi, file toccati dall'attaccante, indirizzi, account, user agent, accessi — un comando scrive l'elenco completo in `output/elenchi/NOME.txt`, una voce per riga.
2. `wc -l` su ogni file: quel numero va nel report.
3. Nel report: fino alla soglia concordata (in mancanza, 30 voci) l'elenco intero; oltre, conteggio + prima e ultima voce con l'ora + nome del file.
4. Ogni voce esclusa è nominata con il motivo.
5. Parole che richiedono un elenco accanto, altrimenti si tolgono: "tra cui", "ad esempio", "vari", "alcuni", "diversi", "ecc.".

Se la postazione rifiuta la scrittura di un elenco (contenuto riconosciuto come ostile): tenere il conteggio dal comando, dichiararlo nei limiti, non aggirare.

## Controlli di chiusura

Da fare nell'ordine, ognuno con un comando:

- [ ] Ogni domanda di `domande.md` ha una riga nella tabella delle risposte (contare le righe).
- [ ] Per ogni risposta: ho riletto la domanda? È la risposta letterale? È il dato più specifico che ho?
- [ ] Ogni numero del report: da quale comando esce? Rieseguilo se non lo ricordi. Niente conteggi a occhio.
- [ ] Ogni elenco: voci nel report = righe del file.
- [ ] Orari, durate e "ho provato N volte": riletti dal registro delle attività e da `tempi.txt`, non dalla memoria.
- [ ] Ogni orario è UTC; le conversioni sono dichiarate; l'avviso sull'orologio, se serve, è in testa.
- [ ] Ogni "non determinato": davvero non c'è un candidato?
- [ ] Ogni "non trovato" o "assente": ho verificato che lo strumento abbia funzionato e che la fonte copra quel periodo?
- [ ] Ogni fatto preso dal database del caso è stato riverificato sull'evidenza.
- [ ] Ogni meccanismo di persistenza controllato, non solo il primo.
- [ ] Limiti: tutto ciò che non ho esaminato è nominato.
- [ ] Nessuna persona fisica indicata come autrice di un'azione.
- [ ] Hash delle evidenze ricalcolato: uguale a quello della presa in carico.
- [ ] Rilettura di `errori.md`: qualcuno di quegli errori è in questo report?
- [ ] Hash del report nel registro. In un'esercitazione, da questo momento e non prima si possono aprire le soluzioni.

## Dopo il confronto con una soluzione (esercitazioni)

- `output/confronto.md`: per ogni domanda, coincide / in parte / diversa / non data, con la fonte della soluzione (ufficiale o di terzi) e la verifica che riguardi la stessa immagine (nome host o nome del file).
- Una risposta della soluzione che i dati contraddicono si segnala come tale, con la prova; non si corregge il report per adeguarsi.
- Gli errori emersi si annotano nel file di lezioni dell'utente: tipo, errore, causa, rimedio; e anche che cosa ha funzionato.
