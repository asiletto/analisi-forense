# Registri eventi di Windows (.evtx): scheda del parser `eventi`

Parser: `eventi` (`scripts/eventi.py`). Prova: `prove/prova_eventi.py` (19 prove; costruisce veri file `.evtx` sintetici: macchina `PC-PROVA`, utente `mario`, date del 2020).
Legge: `Windows/System32/winevt/Logs/*.evtx` e `Windows/SystemTemp/*.evtx` (lo strumento di riferimento importa anche quest'ultima cartella: l'estrazione di base non la copia, il modello d'ingresso del parser sì).

## Che cosa produce

| Tipo | Gruppo | Hit |
|---|---|---|
| `Windows Event Logs` | Operating System | uno per ogni record di ogni `.evtx`, anche dei blocchi che l'intestazione non conta |
| 7 sotto-tipi dello strumento di riferimento: `Windows Event Logs - User Events`, `- Service Events`, `- Networking Events`, `- User PNP Events`, `- System Events`, `- Storage Device Events`, `- Script Events` | Operating System | **derivati**: stesso evento con colonne dedicate |
| 12 sotto-tipi nostri `Eventi - …` (elenco sotto) | Nostri | **derivati** |

I derivati hanno `meccanismo = 'derivato'` e `origine_hit_id` = l'hit principale dello stesso record: non si contano due volte (`cerca.py stato` li mostra nella colonna "derivati"; la timeline li mostra come eventi a sé). Ereditano `recuperato` e la posizione dell'origine.

## Campi del tipo principale

`Event ID`, `Created Date/Time - UTC (yyyy-mm-dd)` (microsecondi), `Provider Name`, `Channel`\*, `Event Description Summary`, `Security Identifier`, `Event Record ID`, `Level`, `Keywords`, `Task Category`, `Computer`, `Dati`\*, `Event Data` (XML completo). \* = nostri.

- **`Dati`** è un oggetto JSON con le coppie nome/valore di `EventData` o `UserData` (in ordine; nome ripetuto → `nome#2`; dati senza nome → `Data1`, `Data2`…; `Binary` troncato a 2048 caratteri). È il valore aggiunto: ciò che lo strumento di riferimento lascia nell'XML qui si interroga.
- **`Security Identifier`**: S-1-5-18/19/20 sono resi `LocalSystem`/`LocalService`/`NetworkService` come nello strumento di riferimento; il SID vero resta nell'XML.
- **`Level`**: 0 → `Information` (come Event Viewer e lo strumento di riferimento); 5 → `Verbose` (lo strumento di riferimento lo lascia vuoto).
- **`Event Description Summary`**: valorizzato solo per gli ID della tabella `SOTTOTIPI` (circa 60 combinazioni provider/ID). Lo strumento di riferimento ha un dizionario interno più grande (circa 180 combinazioni).
- Non replicati: `Event Type` (mai valorizzato nello strumento di riferimento) e `_recordNumber` (doppione numerico del numero di record).
- Posizioni: `record_evtx` (canale, numero di record) e, quando noto, `offset_file` = offset del record nel file (come "File Offset" dello strumento di riferimento).

### Interrogare `Dati`

```sql
-- processi creati con "powershell" nella riga di comando (4688 richiede il controllo di "Creazione processo" nei criteri di audit)
SELECT h.hit_id, json_extract(f.testo,'$.NewProcessName'), json_extract(f.testo,'$.CommandLine')
FROM frammento f JOIN hit h ON h.hit_id = f.hit_id
WHERE f.campo_id = (SELECT c.campo_id FROM campo c JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome='Windows Event Logs' AND c.nome='Dati')
  AND json_extract(f.testo,'$.CommandLine') LIKE '%powershell%';
```

Filtrare prima per `campo_id` (come sopra): `json_extract` su tutti i frammenti di testo darebbe "malformed JSON" sui campi che non sono JSON.

## Rumore: un evento che occupa quasi metà del database

In un caso di prova su un portatile un solo evento ripetuto (il servizio di un driver del touchpad: un provider di servizio di un driver di touchpad, Event ID 0, in `Application.evtx`) faceva il 43,5% degli hit dello strumento di riferimento. Il parser non filtra nulla, come lo strumento di riferimento. Per escluderlo nelle interrogazioni:

```sql
SELECT count(*) FROM hit h JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id AND t.nome = 'Windows Event Logs'
WHERE NOT EXISTS (SELECT 1 FROM frammento f JOIN campo c ON c.campo_id = f.campo_id AND c.nome = 'Provider Name'
                  WHERE f.hit_id = h.hit_id AND f.testo = 'NomeDelProvider');
```

Per trovare il prossimo candidato (provider e ID più ripetuti): raggruppa per `Provider Name` e `Event ID` e ordina per conteggio.

## Come si legge il file (e che cosa è "recuperato")

- **libevtx** (libyal, ruote precompilate) dà l'XML di ogni record: 60 volte più veloce di python-evtx (misurato: 0,2 s contro 14 s per un file da 9,5 MB; sull'insieme dei 183 file di un caso, 225 MB, 154 343 record uguali con entrambe le librerie).
- libevtx **non** dà l'offset del record, e legge come "record normali" solo i blocchi dichiarati dall'intestazione. Il parser perciò percorre anche il file a mano (blocchi `ElfChnk` da 64 KiB, record con firma `0x2a2a` e dimensione ripetuta in coda): ottiene l'offset di ogni record e vede i blocchi che l'intestazione non conta (su un sistema acquisito acceso l'intestazione non è aggiornata).
- **Recuperato = 1** quando una lettura normale non darebbe il record: lo restituisce libevtx solo come "record recuperato" (resti nello spazio libero dei blocchi: record vecchi di un registro circolare, parzialmente sovrascritti), o sta in un blocco oltre quelli dichiarati, o comincia oltre l'offset di spazio libero del blocco. I resti che ripetono un record già letto non si scrivono; quelli che non si decodificano (spesso frammenti con nomi di elemento corrotti) sono contati nella nota dell'esecuzione.
- **python-evtx** (puro Python, lento) è il ripiego per tre casi: record che libevtx non decodifica; record con markup dentro un dato (libevtx non lo protegge con le entità XML); record con un **numero negativo** in un dato. Su quest'ultimo libevtx ha un difetto verificato su un caso reale: gli interi a 32 bit negativi sono resi in segno e modulo (`-1` → `-2147483647`, un HRESULT `-2147024894` → `-458754`); python-evtx e lo strumento di riferimento danno il valore giusto. Costo: i record riletti sono circa l'8% in un caso reale, e portano il tempo da 13 a 36 s.
- L'XML salvato per quei record è quello di python-evtx (stesso contenuto, forma più prolissa).

## Dimensione e tempo (caso reale: 183 file, 225 MB, 164 440 hit in tutto)

Opzione `--corpo`: `completo` (predefinito: XML e JSON), `json` (solo `Dati`), `xml` (solo l'XML, come lo strumento di riferimento).

| `--corpo` | Tempo | Aumento del database | Per hit |
|---|---:|---:|---:|
| `completo` | 36–42 s | +485 MB | 2,9 KB |
| `json` | 40 s | +191 MB | 1,2 KB |
| `xml` | 42 s | +450 MB | 2,7 KB |

(Con `--corpo json` l'XML resta solo nei sotto-tipi dello strumento di riferimento, come nello strumento di riferimento.) L'XML pesa più del doppio del JSON: per milioni di eventi conviene `--corpo json` e riaprire il `.evtx` dall'offset (`posizione`) quando serve l'XML intero. Senza le riletture con python-evtx il tempo scende a circa 13 s.

## Sotto-tipi dello strumento di riferimento (tabella `SOTTOTIPI` in `eventi.py`)

| Sotto-tipo | Provider / ID | Colonne |
|---|---|---|
| User Events | Security-Auditing 4624, 4625, 4634, 4648, 4717, 4718, 4720, 4722–4726 | tipo di accesso (`2-Interactive`, `5-Service`…), utente/dominio/SID del soggetto e del bersaglio |
| Service Events | Service Control Manager 7045, 7040 | nome, file, tipo, avvio, account (solo 7045) |
| Networking Events | WLAN-AutoConfig 11001, 11005 | SSID, scheda, MAC, GUID (minuscolo, senza graffe come lo strumento di riferimento) |
| User PNP Events | UserPnp 20003 | nome del servizio |
| System Events | Security-Auditing 4608, 4616 | soggetto, ID di sessione, processo |
| Storage Device Events | Partition 1006 | azione (capacità 0 = Disconnected), capacità, produttore, modello, seriale, ParentId |
| Script Events | WMI-Activity 5860, 5861 | utente, computer, PID, query (**nomi dei dati non verificati su dati reali**: nel caso di prova questi eventi stavano solo nelle copie shadow) |

L'elenco degli ID è quello osservato in un caso dello strumento di riferimento: Lo strumento di riferimento potrebbe usarne altri (per esempio le colonne di condivisioni di rete di Networking Events non hanno mai avuto un valore).

## Sotto-tipi nostri (gruppo `Nostri`)

| Tipo | Provider / ID | Colonne principali |
|---|---|---|
| Eventi - Desktop remoto (RDP) | TerminalServices-LocalSessionManager 21, 22, 23, 24, 25; RemoteConnectionManager 1149 | azione, utente, indirizzo di origine, ID sessione |
| Eventi - Privilegi speciali | Security 4672 | utente, SID, ID sessione, privilegi (elenco separato da virgole) |
| Eventi - Enumerazione di account e gruppi | Security 4798, 4799 | richiedente, oggetto enumerato, SID, processo |
| Eventi - Creazione di processi | Security 4688 | processo, **riga di comando**, padre, utente, elevazione, integrità |
| Eventi - PowerShell | PowerShell 4103, 4104 | blocco di script (testo intero), ID e numero di parte, percorso |
| Eventi - Cancellazione dei registri eventi | Eventlog 1102 (Security), 104 (System) | registro cancellato, utente |
| Eventi - Avvio e arresto del sistema | EventLog 6005, 6006, 6008; User32 1074; Kernel-Power 41; Kernel-General 12, 13 | azione, processo, motivo, tipo, commento, utente, codice di arresto anomalo |
| Eventi - Attività pianificate | TaskScheduler 106, 140, 141, 200, 201 | azione, nome dell'attività, utente, programma avviato, codice di risultato |
| Eventi - Windows Defender | Windows Defender 1116, 1117, 5001 | minaccia, gravità, categoria, percorso, processo, utente, azione |
| Eventi - Cambio dell'ora di sistema | Security 4616 (anche in System Events dello strumento di riferimento); Kernel-General 1 | ora precedente e nuova (date UTC), utente, processo |
| Eventi - Wi-Fi e profili di rete | WLAN-AutoConfig 8001, 8003; NetworkProfile 10000, 10001 | SSID, profilo, scheda, modalità, autenticazione, cifratura, motivo |
| Eventi - Installazione di programmi | MsiInstaller 1033, 1034, 11707, 11724 | prodotto, versione, produttore, esito, messaggio |

Verificati su dati reali (i nomi dei dati e i valori): 4624…4726, 4672, 4688, 4798/4799, 4616, 7040/7045, 11001/11005, 8001, 10000/10001, 20003, 1006, 1074, 6005/6006, Kernel-General 1/12/13, MsiInstaller, RDP 21–24. **Scritti dalla documentazione e provati solo con XML sintetici** (nel caso reale non c'erano eventi): RDP 25 e 1149, PowerShell 4103/4104, 1102/104, 6008, Kernel-Power 41, TaskScheduler, Defender, WLAN 8003, Script Events 5860/5861.

### Come aggiungerne uno

Una voce in `SOTTOTIPI`: nome, gruppo `Nostri`, elenco dei campi (nome, tipo, ruolo) e una regola per ogni provider: `provider`, `canale` (facoltativo), `ids` (ID → descrizione), `campi` (campo → specifica: `"Nome"`, `"A|B"` prima non vuota, `"Nome>trasformazione"`, `"@computer"`, `"=modello {Nome}"`). La prova controlla che ogni campo citato esista e che ogni trasformazione sia definita.

### Da fare

Security: 4697 (servizio installato), 4698–4702 (attività pianificate di sicurezza), 4768/4769/4771/4776 (Kerberos/NTLM), 4740 (blocco account), 4732–4735 (gruppi locali), 5140/5145 (condivisioni; colonne già previste in Networking Events), 4657 (modifica registro), 4663 (accesso a oggetti). Altri registri: Sysmon (1, 3, 11, 13), WinRM 91/169, PowerShell classico 400/403/800, Firewall 2004–2006, BITS 59/60, Windows Update 19/20, Application Experience, Sistema 7036 (stato dei servizi), 7034 (arresto anomalo di un servizio), driver di archiviazione (Kernel-PnP 410/400), `UserProfileService` 1 e 2 (accessi interattivi). Decodifica dei codici `%%nnnn` dei messaggi di Security (richiede le DLL dei messaggi).

## Differenze rispetto allo strumento di riferimento (caso di prova con lo strumento di riferimento 10.5)

- **Conteggio**: i record dei file letti coincidono con quelli dello strumento di riferimento (parsing) in tutti i file tranne uno, che lo strumento di riferimento prende da `Windows\SystemTemp`: l'estrazione di base copia solo `winevt\Logs`; il modello d'ingresso di questo parser include la cartella, quindi la prossima estrazione la copia.
- **Carving nelle copie shadow**: non replicato (5 550 hit dello strumento di riferimento, di cui 2 576 record che nei file vivi non ci sono più). Con `--copia-shadow` il parser leggerà le copie quando esisterà chi le monta.
- **Recuperati**: i record che lo strumento di riferimento non ha perché non sono nelle strutture contate (resti nei blocchi) sono hit in più con `recuperato = 1`.
- **`Event Data`**: Lo strumento di riferimento scrive l'XML con GUID in minuscolo senza graffe, orari a 7 cifre e valori esadecimali maiuscoli; libevtx scrive GUID con graffe maiuscole, orari a 9 cifre ed esadecimali minuscoli. Il contenuto è lo stesso (confrontato su tutti i record: stessi campi di sistema e stessi dati, salvo la forma dei valori). In 1 307 record l'XML dello strumento di riferimento non è ben formato (markup dentro un dato non protetto); in 61 record lo strumento di riferimento ha valori vuoti dove l'XML ha un numero (i dati di un evento dell'NTFS).
- **`Event Description Summary`**: Lo strumento di riferimento ha un dizionario interno più grande; per il 7040 il principale dello strumento di riferimento ripete lo stesso testo per tutti i servizi (descrive un servizio che non è quello dell'evento), mentre il suo sotto-tipo e noi usiamo il nome vero. Per il 4625 lo strumento di riferimento non ha una descrizione, noi sì.
- **Level**: nei record con livello 5 (Verbose) lo strumento di riferimento lascia il campo vuoto, noi scriviamo `Verbose`.
- **Storage Device Events**: Lo strumento di riferimento include solo i dispositivi esterni (5 su 11 nel caso di prova); noi tutti gli eventi 1006, compreso il disco interno NVMe (produttore `NULL`). Il criterio dello strumento di riferimento (tipo di bus? criterio di rimozione?) non è stato stabilito con un solo dispositivo esterno.
- **Script Events**: nello strumento di riferimento esistono solo per carving; nei file vivi del caso non c'erano 5860/5861, quindi 0 hit.
- **User Events**: i 24 hit dello strumento di riferimento da carving non sono replicati (2 546 su 2 570 coincidono).
- **Tipo di accesso**: i nomi (`10-Remote Interactive`, `12-Cached Remote Interactive`…) sono quelli osservati per 0, 2, 5, 11; gli altri sono supposti.

## Limiti

- Il corpo di un record con markup o con testi che libevtx non sa rendere è riletto con python-evtx; se nemmeno quello lo decodifica, l'hit ha solo l'intestazione (`avviso` e nota dell'esecuzione) e nessun sotto-tipo.
- I messaggi localizzati di Windows (testo mostrato da Event Viewer) non sono salvati: servono le DLL dei messaggi della macchina. Restano `%%1833`-simili nei dati di Security.
- Il parser non giudica: un 4672 o un 4798 sono ordinari su ogni macchina; un 1102 o un 4688 con una riga di comando strana vanno letti nel contesto.
