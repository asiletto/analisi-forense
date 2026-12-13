# Macchina accesa

**Questa parte non è stata provata su un caso reale** (solo l'acquisizione della RAM con AVML su una macchina di prova Linux). Dillo all'utente prima di cominciare e procedi un passo alla volta, confermando con lui ogni azione sulla macchina: qui un errore non si annulla.

## Principi

- Non spegnere, non riavviare, non scollegare la rete senza una decisione motivata e scritta.
- Ordine di volatilità: prima la RAM, poi lo stato vivo (processi, connessioni, utenti), poi il disco.
- Ogni comando eseguito sulla macchina la modifica: si annota prima, con l'ora, e si usa solo ciò che serve.
- Strumenti da supporto esterno, uscita su supporto esterno o in rete; nulla si scrive sul disco in esame.

## Sequenza

1. Fotografare lo schermo. Annotare che cosa è consegnato, da chi, a che ora.
2. **Ora di sistema, scarto dall'ora reale e fuso impostato.** Se il fuso è sbagliato tutti gli orari dei log sono spostati: va in testa al report.
3. Arresti pianificati; cifratura dei dischi (`manage-bde -status`, `lsblk -f`): se il disco è cifrato e la macchina si spegne, l'immagine può essere inutilizzabile.
4. RAM (gli strumenti di acquisizione li prepara l'utente in anticipo, su un supporto esterno, con i loro hash):
   - **Windows:** WinPmem o equivalente, lanciato dal supporto esterno, con uscita sul supporto esterno.
   - **Linux, senza scrivere sul disco del server:** sulla postazione `nc -l 127.0.0.1 47001 > ram.lime`; poi `ssh -R 47001:127.0.0.1:47001 SERVER`, AVML copiato in `/dev/shm`, `sudo /dev/shm/avml stream tcp 127.0.0.1:47001` (la porta è un esempio). AVML non scrive su pipe né su `/dev/stdout`; `/dev/shm` è memoria, e di solito vale metà della RAM. Attendere che la dimensione del file sia stabile e confrontarla con la RAM attesa.
   - Annotare `uname -r` e l'architettura: servono per i simboli, e su ARM Volatility 3 non analizza.
5. Stato vivo su supporto esterno: processi con percorso completo, connessioni e socket in ascolto, utenti collegati, attività pianificate, moduli del kernel. Su Linux lo fa in blocco UAC.
6. Disco: snapshot o immagine. Con un fornitore cloud, scaricare prima l'eventuale snapshot già esistente.
7. Hash di tutto ciò che è stato acquisito, subito.
8. Decisione scritta sull'isolamento (lasciare in rete, isolare, spegnere) con il motivo.

Da qui in poi si lavora sulle copie, con il flusso normale.
