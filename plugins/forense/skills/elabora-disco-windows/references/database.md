# Il database del caso (`CASO/caso.db`)

SQLite, schema in `lib/schema.sql` (versione 1). Aprirlo sempre in sola lettura quando si interroga:
`sqlite3 -readonly CASO/caso.db`, oppure `cerca.py --caso CASO sql "SELECT …"`.

## Tabelle

| Tabella | Contenuto | Colonne principali |
|---|---|---|
| `caso` | coppie chiave/valore | `versione_schema`, `nome`, `immagine`, `immagine_tipo`, `immagine_dimensione`, `immagine_md5_dichiarato`, `immagine_sha256`, `fuso`, `fuso_windows`, `partizione_principale`, `creato_utc` |
| `partizione` | partizioni dell'immagine | `sigla` (P1…), `settore_inizio`, `n_settori`, `file_system`, `etichetta`, `seriale`, `enumerata`, `sorgente_id` |
| `copia_shadow` | copie shadow rilevate | `partizione_id`, `numero`, `identificativo`, `creata_utc` |
| `esecuzione` | ogni lancio di una fase o di un parser | `fase`, `parser`, `versione`, `ambito`, `comando`, `inizio_utc`, `durata_s`, `stato`, `n_ingressi`, `n_hit`, `n_errori`, `n_avvisi`, `nota` |
| `errore` | errori e avvisi | `esecuzione_id`, `sorgente_id`, `livello`, `dove`, `messaggio`, `dettaglio` |
| `sorgente` | ciò che è stato esaminato | `tipo` (immagine, partizione, file, cartella, ads, copia_shadow, membro_archivio, esterno…), `padre_id`, `percorso`, `nome`, `estensione`, `voce`, `voce_mft`, `dimensione`, `cancellato` (0, 1, 2 = voce riassegnata), `orfano`, quattro date `$SI` (`creato_utc`, `modificato_utc`, `accesso_utc`, `mft_modificato_utc`), quattro `$FN` (`fn_*`), `md5`, `sha1`, `sha256`, `tipo_rilevato`, `entropia`, `copia_shadow` |
| `sorgente_attributo` | attributi liberi di una sorgente | `sorgente_id`, `nome`, `valore` |
| `estratto` | file copiati in `estratti/` | `sorgente_id`, `percorso_locale`, `categoria`, `dimensione`, `scostamento`, `md5`, `sha1`, `sha256` |
| `tipo_artefatto` | tipi di artefatto | `nome` (quello dello strumento di riferimento quando esiste), `gruppo`, `parser` |
| `campo` | colonne di ogni tipo | `tipo_id`, `nome`, `tipo_dato` (testo, intero, reale, data, elenco), `ruolo`, `ordine`, `in_impronta` |
| `ruolo` | vocabolario dei ruoli | `nome`, `descrizione` |
| `hit` | un record di un artefatto | `tipo_id`, `esecuzione_id`, `meccanismo` (parsing, carving, derivato), `recuperato`, `origine_hit_id`, `impronta` |
| `frammento` | il valore di un campo di un hit | `hit_id`, `campo_id`, `testo`, `intero`, `reale`, `data_utc`, `data_us`, `data_locale` |
| `posizione` | dove sta l'hit | `hit_id`, `ordine`, `sorgente_id`, `tipo`, `valore`, `scostamento` |
| `etichetta` | etichette e note | `hit_id`, `sorgente_id`, `etichetta`, `nota`, `autore` |
| `testo_fts` | indice di ricerca (FTS5) | `contenuto`, `hit_id`, `campo_id` |
| `dominio_categoria`, `motore_ricerca` | regole per le derivazioni | vuote per ora |

Note:

- Il `padre_id` di un file è il suo **contenitore** (partizione, copia shadow, archivio), non la cartella. Il percorso completo sta in `percorso`, dalla radice del volume, con `/` e senza lettera di unità.
- Un campo senza valore non ha riga in `frammento`.
- Le date: `data_utc` è testo ISO-8601 con microsecondi e `Z`; `data_us` sono i microsecondi dall'epoca Unix (da usare per ordinare e filtrare). `data_locale = 1`: la fonte era in ora locale; il valore originale è in `testo`. Se `data_us` è nullo e `data_locale = 1` il fuso non era noto.
- Gli elenchi sono testo JSON: `json_each(f.testo)` li apre.

## Viste

| Vista | A che serve |
|---|---|
| `v_timeline` | una riga per ogni data di ogni hit: `data_utc`, `data_us`, `gruppo`, `artefatto`, `evento` (nome del campo data), `hit_id`, `recuperato`, `data_locale`, `riepilogo`, `sorgente`. Filtrare sempre su `data_us` |
| `v_timeline_file` | le quattro date `$SI` dei file: `data_utc`, `evento`, `percorso`, `dimensione`, `cancellato` |
| `v_hit` | un hit per riga con tutti i campi in JSON (`campi`) e la sorgente |
| `v_per_sorgente` | che cosa è stato ricavato da ogni file |
| `v_url`, `v_url_categoria`, `v_file_locali` | hit con un campo URL, con host e prima data |
| `v_identificatori` | utenti, SID, host, IP, MAC, seriali, volumi, con prima e ultima data |
| `v_esecuzioni` | programmi eseguiti da tutte le fonti, con ultima esecuzione e conteggio |
| `v_duplicati` | stesso contenuto trovato più volte (vivo, copia shadow, carving) |
| `v_conteggi` | hit per tipo, divisi per meccanismo |
| `v_stato` | ultima esecuzione di ogni fase, parser e ambito |
| `v_errori` | errori e avvisi con il file a cui si riferiscono |

## Esempi

```sql
-- Che cosa è successo in dieci minuti, senza i tipi più rumorosi
SELECT data_utc, artefatto, evento, riepilogo, sorgente
FROM v_timeline
WHERE data_us BETWEEN unixepoch('2024-03-05 09:30:00') * 1000000 AND unixepoch('2024-03-05 09:40:00') * 1000000
  AND artefatto NOT IN ('Windows Event Logs')
ORDER BY data_us;

-- Tutti i campi di un hit
SELECT c.nome, coalesce(f.data_utc, f.testo, f.intero, f.reale) AS valore
FROM frammento f JOIN campo c USING(campo_id) WHERE f.hit_id = 2273 ORDER BY c.ordine;

-- Un valore di un campo per tutti gli hit di un tipo
SELECT h.hit_id, f.testo
FROM hit h JOIN tipo_artefatto t USING(tipo_id) JOIN frammento f USING(hit_id) JOIN campo c USING(campo_id)
WHERE t.nome = 'Prefetch Files - Windows 8/10/11' AND c.nome = 'Application Path' AND f.testo LIKE '%\DOWNLOADS\%';

-- File creati in una cartella in un certo giorno, con i cancellati
SELECT percorso, dimensione, creato_utc, modificato_utc, cancellato, voce_mft
FROM sorgente WHERE percorso LIKE 'Users/mario/Downloads/%' AND creato_utc LIKE '2024-03-05%' ORDER BY creato_utc;

-- Date $STANDARD_INFORMATION anteriori a $FILE_NAME (possibile alterazione delle date)
SELECT percorso, creato_utc, fn_creato_utc FROM sorgente
WHERE tipo = 'file' AND cancellato = 0 AND fn_creato_utc IS NOT NULL AND creato_utc < fn_creato_utc LIMIT 100;

-- Lo stesso contenuto con due nomi (dopo hash-file.py)
SELECT sha256, count(*) AS copie, group_concat(percorso, ' | ') FROM sorgente
WHERE sha256 IS NOT NULL AND dimensione > 0 GROUP BY sha256 HAVING copie > 1 ORDER BY copie DESC LIMIT 50;

-- Errori di un parser
SELECT sorgente, dove, messaggio FROM v_errori WHERE parser = 'prefetch' AND livello = 'errore';
```

Per tornare sull'evidenza da un hit: `cerca.py --caso CASO hit N` dà percorso sul volume, voce MFT (per `icat -o SETTORE IMMAGINE VOCE`), posizione dentro il file, copia locale in `estratti/` se esiste e hash.

## Aggiunte delle revisioni 2 e 3 (copie shadow, duplicati, ricerca)

`versione_schema` resta `1`: le aggiunte sono solo nuove tabelle, viste e indici, creati con `CREATE ... IF NOT EXISTS`.
La chiave `schema_rev` della tabella `caso` dice fin dove un database è aggiornato (4: la revisione 4 aggiunge i ruoli `coordinata`, `traffico`, `utente_remoto`). `casodb.apri()` in scrittura
applica da solo le revisioni mancanti (`lib/schema-rev2.sql`, `-rev3.sql`, `-rev4.sql`); chi apre in sola lettura chiama
prima `casodb.migra(cartella)`. I dati esistenti non si toccano.

| Tabella o vista | Contenuto |
|---|---|
| `hit_duplicato` | un hit secondario (`hit_id`) con il suo principale (`principale_id`), tipo, impronta, ambiente (`cancellato`, `vssN`, `carving`) ed esecuzione di deduplica. Si cancella a cascata se sparisce uno dei due hit. `deduplica.py --annulla` la svuota |
| `v_hit_unici`, `v_hit_secondari` | hit non secondari; secondari con sorgente propria e del principale |
| `v_conteggi_unici` | per tipo: hit, unici, secondari, unici da carving |
| `v_timeline_unica` | come `v_timeline`, senza gli hit secondari |
| `v_copie_shadow` | per copia: partizione, numero, ora di creazione UTC, identificativo, voci enumerate |
| `ricerca_fts` | FTS5 (`unicode61 remove_diacritics 2`, prefissi 2 e 3) con colonne testo, host, parametri, sorgente, tipo; `rowid` = `hit_id`. Il testo ha in più le forme compatte dei numeri |
| `ricerca_hit` | gli hit già indicizzati (serve all'aggiornamento incrementale) |
| `ricerca_percorsi_fts`, `ricerca_percorso` | un percorso per riga (minuscolo, uno per tutti i volumi), con la sorgente rappresentativa; `presente_in` si ricava da `sorgente` |

Indici aggiunti (rev3): `ix_sorgente_copia` (parziale), `ix_sorgente_accesso`, `ix_sorgente_mft_modificato`.
Per la timeline basta `ix_frammento_data`, già presente: 1,3 milioni di date, finestra di un'ora in meno di 1 ms.

Regole di `deduplica.py`: stesso tipo e stessa impronta (SHA-1 dei campi `in_impronta`, senza il file di origine). Ordine di
preferenza del principale: vivo, cancellato, copia shadow 1..N, carving. Due hit identici nello stesso ambiente restano
entrambi (come per lo strumento di riferimento: lo stesso artefatto in due percorsi vale due volte). A differenza dello strumento di riferimento, che scarta i
duplicati, qui si marcano soltanto: si ripete senza effetti collaterali e si annulla.

Copie shadow in `sorgente`: `tipo = 'copia_shadow'` (una riga per copia, con gli attributi `creata_utc`, `identificativo`,
`dimensione_volume`) e figli con `copia_shadow = k`; `voce_mft` è `indirizzo-tipo-id` dell'attributo. Un file estratto
dalla copia che ha lo stesso SHA-256 di una versione già nota non viene copiato: la sorgente ha gli hash e l'attributo
`identico_a`.
