-- Schema del database del caso (caso.db), SQLite. Versione dello schema: 1.
--
-- Un solo database per caso. Tutti i parser scrivono qui attraverso lib/casodb.py:
-- nessuno script scrive SQL a mano su queste tabelle.
--
-- Il modello ricalca quello dello strumento di riferimento (Case.mfdb), con nomi in italiano:
--   source / source_path / source_attribute      -> sorgente, sorgente_attributo
--   artifact_version / fragment_definition       -> tipo_artefatto, campo
--   scan_artifact_hit                            -> hit
--   hit_fragment_string/int/float/date           -> frammento (una tabella sola, colonne tipizzate)
--   hit_location                                 -> posizione
--   scan                                         -> esecuzione (con comando, esito, conteggi)
-- In più rispetto allo strumento di riferimento: errori dei parser, file estratti con i loro hash,
-- impronta per riconoscere i doppioni, ruolo dei campi, date sempre in UTC.
--
-- Regole sulle date: testo ISO-8601 UTC "AAAA-MM-GGTHH:MM:SS.ffffffZ" più un intero
-- con i microsecondi dall'epoca Unix (ordinamento e finestre). Una data mai
-- valorizzata nella fonte NON si salva (lo strumento di riferimento salva 1601-01-01: noi no).
--
-- Il database contiene solo testo e metadati: mai il contenuto binario dei file.

CREATE TABLE caso (                                  -- coppie chiave/valore sul caso
  chiave TEXT PRIMARY KEY,                           -- versione_schema, nome, immagine, immagine_sha256, fuso, fuso_windows, creato_utc...
  valore TEXT
) WITHOUT ROWID;

CREATE TABLE contatore (                             -- prossimo identificativo libero; i parser li riservano a blocchi
  nome TEXT PRIMARY KEY,                             -- 'hit'
  prossimo INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE esecuzione (                            -- una riga per ogni lancio di una fase o di un parser
  esecuzione_id INTEGER PRIMARY KEY,
  fase TEXT NOT NULL,                                -- 'crea-caso', 'enumera', 'estrai-sistema', 'hash-file', 'parser', 'indice'...
  parser TEXT,                                       -- nome del parser (uguale a parser.toml) quando fase = 'parser'
  versione TEXT,
  ambito TEXT NOT NULL DEFAULT '',                   -- su che cosa ha lavorato (es. 'P3', 'P3-vss2'): serve a rifare senza doppioni
  comando TEXT NOT NULL,                             -- riga di comando completa
  inizio_utc TEXT NOT NULL,
  fine_utc TEXT,
  durata_s REAL,
  stato TEXT NOT NULL DEFAULT 'in_corso' CHECK (stato IN ('in_corso','riuscita','fallita','interrotta','sostituita')),
  codice_uscita INTEGER,
  n_ingressi INTEGER NOT NULL DEFAULT 0,             -- file o record d'ingresso letti
  n_hit INTEGER NOT NULL DEFAULT 0,
  n_errori INTEGER NOT NULL DEFAULT 0,
  n_avvisi INTEGER NOT NULL DEFAULT 0,
  nota TEXT
);
CREATE INDEX ix_esecuzione_fase ON esecuzione(fase, parser, ambito, stato);

CREATE TABLE errore (                                -- un record illeggibile non ferma il parser: finisce qui
  errore_id INTEGER PRIMARY KEY,
  esecuzione_id INTEGER NOT NULL REFERENCES esecuzione(esecuzione_id) ON DELETE CASCADE,
  sorgente_id INTEGER REFERENCES sorgente(sorgente_id),
  quando_utc TEXT NOT NULL,
  livello TEXT NOT NULL DEFAULT 'errore' CHECK (livello IN ('errore','avviso')),
  dove TEXT,                                         -- file, record, offset, chiave: ciò che serve a ritrovarlo
  messaggio TEXT NOT NULL,
  dettaglio TEXT                                     -- tipo dell'eccezione e ultime righe della traccia
);
CREATE INDEX ix_errore_esecuzione ON errore(esecuzione_id);

CREATE TABLE partizione (                            -- partizioni dell'immagine (da mmls e fsstat)
  partizione_id INTEGER PRIMARY KEY,
  sorgente_id INTEGER NOT NULL REFERENCES sorgente(sorgente_id),
  sigla TEXT NOT NULL UNIQUE,                        -- 'P1', 'P2'...: ordine in tabella delle partizioni; è il nome della cartella in estratti/
  settore_inizio INTEGER NOT NULL,
  n_settori INTEGER NOT NULL,
  byte_settore INTEGER NOT NULL DEFAULT 512,
  descrizione TEXT,                                  -- descrizione della tabella delle partizioni
  file_system TEXT,                                  -- NTFS, FAT32... NULL se non riconosciuto
  etichetta TEXT,
  seriale TEXT,
  byte_cluster INTEGER,
  enumerata INTEGER NOT NULL DEFAULT 0               -- 1 dopo 'enumera'
);

CREATE TABLE copia_shadow (                          -- copie shadow rilevate (per ora solo elencate)
  partizione_id INTEGER NOT NULL REFERENCES partizione(partizione_id),
  numero INTEGER NOT NULL,                           -- 1 = la più vecchia
  identificativo TEXT,                               -- GUID della copia
  creata_utc TEXT,
  dimensione INTEGER,                                -- byte del file di archivio in System Volume Information, se noto
  sorgente_id INTEGER REFERENCES sorgente(sorgente_id),
  PRIMARY KEY (partizione_id, numero)
) WITHOUT ROWID;

CREATE TABLE sorgente (                              -- ciò che è stato esaminato: immagine > partizione > file (> membro di archivio)
  sorgente_id INTEGER PRIMARY KEY,
  padre_id INTEGER REFERENCES sorgente(sorgente_id), -- il contenitore (partizione, copia shadow, archivio), NON la cartella
  tipo TEXT NOT NULL CHECK (tipo IN ('immagine','partizione','file','cartella','ads','non_allocato','copia_shadow',
                                     'archivio','membro_archivio','esterno')),
  percorso TEXT,                                     -- dalla radice del volume, barre '/', senza lettera di unità: Windows/System32/config/SYSTEM
  nome TEXT,
  estensione TEXT,                                   -- minuscola, senza punto
  voce INTEGER,                                      -- numero della voce MFT (o inode)
  voce_mft TEXT,                                     -- forma Sleuth Kit VOCE-TIPO-ID, da passare a icat
  dimensione INTEGER,
  cancellato INTEGER NOT NULL DEFAULT 0,             -- 1 = nome non allocato; 2 = non allocato e voce riassegnata (contenuto non affidabile)
  orfano INTEGER NOT NULL DEFAULT 0,                 -- 1 = cartella di origine perduta
  creato_utc TEXT, modificato_utc TEXT, accesso_utc TEXT, mft_modificato_utc TEXT,          -- $STANDARD_INFORMATION
  fn_creato_utc TEXT, fn_modificato_utc TEXT, fn_accesso_utc TEXT, fn_mft_modificato_utc TEXT, -- $FILE_NAME
  md5 TEXT, sha1 TEXT, sha256 TEXT,
  tipo_rilevato TEXT,                                -- dalla firma del contenuto, non dall'estensione
  entropia REAL,                                     -- bit per byte sul primo MiB
  copia_shadow INTEGER                               -- numero della copia shadow; NULL = volume vivo
);
CREATE UNIQUE INDEX ux_sorgente ON sorgente(padre_id, percorso, voce_mft);
CREATE INDEX ix_sorgente_percorso ON sorgente(percorso COLLATE NOCASE);
CREATE INDEX ix_sorgente_nome ON sorgente(nome COLLATE NOCASE);
CREATE INDEX ix_sorgente_estensione ON sorgente(estensione);
CREATE INDEX ix_sorgente_voce ON sorgente(voce);
CREATE INDEX ix_sorgente_md5 ON sorgente(md5) WHERE md5 IS NOT NULL;
CREATE INDEX ix_sorgente_sha256 ON sorgente(sha256) WHERE sha256 IS NOT NULL;
CREATE INDEX ix_sorgente_modificato ON sorgente(modificato_utc);
CREATE INDEX ix_sorgente_creato ON sorgente(creato_utc);

CREATE TABLE sorgente_attributo (                    -- attributi liberi: proprietario, attributi DOS, Zone.Identifier...
  sorgente_id INTEGER NOT NULL REFERENCES sorgente(sorgente_id) ON DELETE CASCADE,
  nome TEXT NOT NULL,
  valore TEXT
);
CREATE INDEX ix_sorgente_attributo ON sorgente_attributo(sorgente_id, nome);

CREATE TABLE estratto (                              -- file copiati in CASO/estratti/ (solo i tipi ammessi)
  estratto_id INTEGER PRIMARY KEY,
  sorgente_id INTEGER NOT NULL REFERENCES sorgente(sorgente_id),
  percorso_locale TEXT NOT NULL UNIQUE,              -- relativo alla cartella del caso: estratti/P3/Windows/Prefetch/X.pf
  categoria TEXT NOT NULL,                           -- hive, hive_log, evtx, sqlite, sqlite_ausiliario, ese, ese_log, lnk, prefetch, jumplist, mft, logfile, usn, testo, xml_attivita, cestino, job, xml_wlan
  dimensione INTEGER NOT NULL,                       -- byte scritti
  scostamento INTEGER NOT NULL DEFAULT 0,            -- byte iniziali a zero non scritti (solo $UsnJrnl:$J)
  md5 TEXT, sha1 TEXT, sha256 TEXT,                  -- del flusso completo letto dall'immagine
  esecuzione_id INTEGER REFERENCES esecuzione(esecuzione_id),
  quando_utc TEXT NOT NULL
);
CREATE INDEX ix_estratto_sorgente ON estratto(sorgente_id);

CREATE TABLE ruolo (                                 -- vocabolario chiuso dei ruoli dei campi
  nome TEXT PRIMARY KEY,
  descrizione TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE tipo_artefatto (
  tipo_id INTEGER PRIMARY KEY,
  nome TEXT NOT NULL UNIQUE,                         -- nome dello strumento di riferimento quando esiste ("Prefetch Files - Windows 8/10/11"), nome nostro altrimenti
  gruppo TEXT NOT NULL,                              -- come lo strumento di riferimento: Operating System, Web Related...; 'Nostri' per i tipi che lo strumento di riferimento non ha
  descrizione TEXT,
  parser TEXT                                        -- nome del parser che lo ha definito
);

CREATE TABLE campo (                                 -- le colonne di ogni tipo di artefatto
  campo_id INTEGER PRIMARY KEY,
  tipo_id INTEGER NOT NULL REFERENCES tipo_artefatto(tipo_id) ON DELETE CASCADE,
  nome TEXT NOT NULL,                                -- nome dello strumento di riferimento del campo quando esiste
  tipo_dato TEXT NOT NULL CHECK (tipo_dato IN ('testo','intero','reale','data','elenco')),
  ruolo TEXT REFERENCES ruolo(nome),
  ordine INTEGER NOT NULL,
  in_impronta INTEGER NOT NULL DEFAULT 1,            -- 0 = escluso dall'impronta (es. percorso del file di origine)
  descrizione TEXT,
  UNIQUE (tipo_id, nome)
);

CREATE TABLE hit (
  hit_id INTEGER PRIMARY KEY,
  tipo_id INTEGER NOT NULL REFERENCES tipo_artefatto(tipo_id),
  esecuzione_id INTEGER NOT NULL REFERENCES esecuzione(esecuzione_id),
  meccanismo TEXT NOT NULL DEFAULT 'parsing' CHECK (meccanismo IN ('parsing','carving','derivato')),
  recuperato INTEGER NOT NULL DEFAULT 0,             -- 1 = da copia shadow, spazio non allocato, file cancellato, carving
  origine_hit_id INTEGER REFERENCES hit(hit_id),     -- per i derivati: l'hit da cui proviene
  impronta TEXT                                      -- SHA-1 dei valori normalizzati: stesso contenuto = stessa impronta
);
CREATE INDEX ix_hit_tipo ON hit(tipo_id);
CREATE INDEX ix_hit_esecuzione ON hit(esecuzione_id);
CREATE INDEX ix_hit_impronta ON hit(impronta) WHERE impronta IS NOT NULL;
CREATE INDEX ix_hit_origine ON hit(origine_hit_id) WHERE origine_hit_id IS NOT NULL;

CREATE TABLE frammento (                             -- il valore di un campo di un hit; un campo senza valore non ha riga
  hit_id INTEGER NOT NULL REFERENCES hit(hit_id) ON DELETE CASCADE,
  campo_id INTEGER NOT NULL REFERENCES campo(campo_id),
  testo TEXT,                                        -- testo; elenco in JSON; per le date in ora locale: il valore originale
  intero INTEGER,
  reale REAL,
  data_utc TEXT,                                     -- ISO-8601 UTC con microsecondi e Z
  data_us INTEGER,                                   -- microsecondi dall'epoca Unix
  data_locale INTEGER NOT NULL DEFAULT 0,            -- 1 = la fonte era in ora locale; data_utc è convertita (o assente se il fuso non è noto)
  PRIMARY KEY (hit_id, campo_id)
) WITHOUT ROWID;
CREATE INDEX ix_frammento_data ON frammento(data_us) WHERE data_us IS NOT NULL;
CREATE INDEX ix_frammento_campo ON frammento(campo_id, hit_id);

CREATE TABLE posizione (                             -- dove si trova l'hit dentro la sorgente
  hit_id INTEGER NOT NULL REFERENCES hit(hit_id) ON DELETE CASCADE,
  ordine INTEGER NOT NULL DEFAULT 0,
  sorgente_id INTEGER NOT NULL REFERENCES sorgente(sorgente_id),
  tipo TEXT NOT NULL CHECK (tipo IN ('file','offset_file','settore_fisico','tabella_riga','chiave_registro',
                                     'record_evtx','riga_testo','membro')),
  valore TEXT,                                       -- 'visits(id: 12)', 'ControlSet001\Services\X', numero di record...
  scostamento INTEGER,                               -- offset in byte o numero di settore, quando è un numero
  PRIMARY KEY (hit_id, ordine)
) WITHOUT ROWID;
CREATE INDEX ix_posizione_sorgente ON posizione(sorgente_id);

CREATE TABLE etichetta (                             -- etichette e note dell'analista o degli script
  etichetta_id INTEGER PRIMARY KEY,
  hit_id INTEGER REFERENCES hit(hit_id) ON DELETE CASCADE,
  sorgente_id INTEGER REFERENCES sorgente(sorgente_id),
  etichetta TEXT NOT NULL,
  nota TEXT,
  autore TEXT,
  quando_utc TEXT NOT NULL
);
CREATE INDEX ix_etichetta_hit ON etichetta(hit_id);
CREATE INDEX ix_etichetta_nome ON etichetta(etichetta);

CREATE TABLE dominio_categoria (                     -- regole di derivazione: dominio -> sito e categoria (da compilare)
  dominio TEXT PRIMARY KEY, sito TEXT NOT NULL, categoria TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE motore_ricerca (                        -- regole di derivazione: dove sta il termine cercato nell'URL
  dominio TEXT NOT NULL, percorso TEXT, parametro TEXT NOT NULL, motore TEXT NOT NULL
);

-- Indice di ricerca sul testo degli hit. Si riempie a richiesta (fase 'indice'), non durante il parsing.
CREATE VIRTUAL TABLE testo_fts USING fts5(
  contenuto, hit_id UNINDEXED, campo_id UNINDEXED, tokenize = 'unicode61 remove_diacritics 2'
);

-- ===================== Ruoli dei campi =====================
INSERT INTO ruolo(nome, descrizione) VALUES
  ('url',              'indirizzo web completo'),
  ('host',             'nome di macchina o di dominio'),
  ('ip',               'indirizzo IP'),
  ('mac',              'indirizzo MAC'),
  ('email',            'indirizzo di posta'),
  ('utente',           'nome di account'),
  ('sid',              'identificativo di sicurezza di Windows'),
  ('programma',        'nome o percorso di un programma eseguito o installato'),
  ('comando',          'riga di comando'),
  ('percorso',         'percorso di file o cartella sul sistema esaminato'),
  ('nome_file',        'nome di file senza cartella'),
  ('hash',             'impronta di un contenuto (MD5, SHA-1, SHA-256, hash del Prefetch...)'),
  ('dimensione',       'dimensione in byte'),
  ('conteggio',        'numero di volte (esecuzioni, visite, accessi)'),
  ('seriale',          'numero di serie di un dispositivo o di un volume'),
  ('volume',           'nome, etichetta o percorso di un volume'),
  ('dispositivo',      'altro identificativo di dispositivo (modello, GUID, nome amichevole)'),
  ('chiave_registro',  'percorso di una chiave del registro'),
  ('titolo',           'titolo di pagina, finestra o documento'),
  ('termine_ricerca',  'testo cercato dall''utente'),
  ('testo',            'contenuto testuale lungo (messaggio, dati dell''evento)'),
  ('id_evento',        'identificativo numerico di un evento'),
  ('data_creazione',   'data di creazione'),
  ('data_modifica',    'data di ultima modifica'),
  ('data_accesso',     'data di ultimo accesso'),
  ('data_esecuzione',  'data di un''esecuzione'),
  ('data_evento',      'data in cui è accaduto il fatto descritto dall''hit'),
  ('data_scadenza',    'data futura di scadenza (cookie, certificati): da escludere dalle timeline');

INSERT INTO caso(chiave, valore) VALUES ('versione_schema', '1');
INSERT INTO contatore(nome, prossimo) VALUES ('hit', 1);

-- ===================== Viste =====================

-- Timeline unificata: una riga per ogni data di ogni hit (escluse le scadenze).
CREATE VIEW v_timeline AS
SELECT f.data_utc, f.data_us, t.gruppo, t.nome AS artefatto, c.nome AS evento, h.hit_id,
       h.meccanismo, h.recuperato, f.data_locale,
       (SELECT group_concat(c2.nome || '=' || coalesce(f2.testo, f2.intero, f2.reale), ' | ')
          FROM frammento f2 JOIN campo c2 ON c2.campo_id = f2.campo_id
         WHERE f2.hit_id = h.hit_id AND c2.tipo_dato <> 'data' AND c2.ordine <= 5) AS riepilogo,
       (SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id
         WHERE p.hit_id = h.hit_id ORDER BY p.ordine LIMIT 1) AS sorgente
FROM frammento f
JOIN campo c ON c.campo_id = f.campo_id
JOIN hit h ON h.hit_id = f.hit_id
JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id
WHERE f.data_us IS NOT NULL AND coalesce(c.ruolo, '') <> 'data_scadenza';

-- Timeline del file system: le quattro date $STANDARD_INFORMATION di ogni voce di 'sorgente'.
CREATE VIEW v_timeline_file AS
SELECT creato_utc AS data_utc, 'creato' AS evento, sorgente_id, percorso, dimensione, cancellato, copia_shadow FROM sorgente WHERE creato_utc IS NOT NULL AND tipo IN ('file','cartella','ads')
UNION ALL
SELECT modificato_utc, 'modificato', sorgente_id, percorso, dimensione, cancellato, copia_shadow FROM sorgente WHERE modificato_utc IS NOT NULL AND tipo IN ('file','cartella','ads')
UNION ALL
SELECT accesso_utc, 'accesso', sorgente_id, percorso, dimensione, cancellato, copia_shadow FROM sorgente WHERE accesso_utc IS NOT NULL AND tipo IN ('file','cartella','ads')
UNION ALL
SELECT mft_modificato_utc, 'voce MFT modificata', sorgente_id, percorso, dimensione, cancellato, copia_shadow FROM sorgente WHERE mft_modificato_utc IS NOT NULL AND tipo IN ('file','cartella','ads');

-- Un hit per riga, con tutti i campi in un oggetto JSON.
CREATE VIEW v_hit AS
SELECT h.hit_id, t.nome AS artefatto, t.gruppo, h.meccanismo, h.recuperato, h.impronta, h.esecuzione_id,
       (SELECT json_group_object(c.nome, coalesce(f.data_utc, f.testo, f.intero, f.reale))
          FROM frammento f JOIN campo c ON c.campo_id = f.campo_id WHERE f.hit_id = h.hit_id) AS campi,
       (SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id
         WHERE p.hit_id = h.hit_id ORDER BY p.ordine LIMIT 1) AS sorgente
FROM hit h JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id;

-- Per sorgente: che cosa è stato ricavato da ogni file.
CREATE VIEW v_per_sorgente AS
SELECT s.sorgente_id, s.percorso, s.voce_mft, s.cancellato, s.copia_shadow, s.sha256, t.nome AS artefatto,
       count(DISTINCT p.hit_id) AS n_hit
FROM sorgente s
JOIN posizione p ON p.sorgente_id = s.sorgente_id
JOIN hit h ON h.hit_id = p.hit_id
JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id
GROUP BY s.sorgente_id, t.tipo_id;

-- Per URL: tutti gli hit con un campo di ruolo 'url', con l'host e la prima data dell'hit.
CREATE VIEW v_url AS
SELECT f.testo AS url,
       lower(substr(substr(f.testo, instr(f.testo, '://') + 3), 1,
             CASE WHEN instr(substr(f.testo, instr(f.testo, '://') + 3), '/') = 0 THEN length(f.testo)
                  ELSE instr(substr(f.testo, instr(f.testo, '://') + 3), '/') - 1 END)) AS host,
       t.nome AS artefatto, c.nome AS campo, h.hit_id, h.recuperato,
       (SELECT min(fd.data_utc) FROM frammento fd WHERE fd.hit_id = h.hit_id AND fd.data_us IS NOT NULL) AS data_utc
FROM frammento f
JOIN campo c ON c.campo_id = f.campo_id AND c.ruolo = 'url'
JOIN hit h ON h.hit_id = f.hit_id
JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id;

CREATE VIEW v_url_categoria AS
SELECT d.categoria, d.sito, u.* FROM v_url u
JOIN dominio_categoria d ON u.host = d.dominio OR u.host LIKE '%.' || d.dominio;

CREATE VIEW v_file_locali AS
SELECT * FROM v_url WHERE url LIKE 'file:///%';

-- Identificatori di persone e dispositivi, con prima e ultima data degli hit che li citano.
CREATE VIEW v_identificatori AS
SELECT c.ruolo, coalesce(f.testo, f.intero) AS identificatore, c.nome AS campo, t.nome AS artefatto, count(*) AS n_hit,
       min((SELECT min(fd.data_utc) FROM frammento fd WHERE fd.hit_id = f.hit_id AND fd.data_us IS NOT NULL)) AS prima_utc,
       max((SELECT max(fd.data_utc) FROM frammento fd WHERE fd.hit_id = f.hit_id AND fd.data_us IS NOT NULL)) AS ultima_utc
FROM frammento f
JOIN campo c ON c.campo_id = f.campo_id
JOIN hit h ON h.hit_id = f.hit_id
JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id
WHERE c.ruolo IN ('utente','sid','email','host','ip','mac','seriale','volume','dispositivo')
GROUP BY c.ruolo, identificatore, c.nome, t.nome;

-- Esecuzione di programmi da tutte le fonti (Prefetch, UserAssist, ShimCache, BAM, Amcache, eventi...).
CREATE VIEW v_esecuzioni AS
SELECT f.testo AS programma, t.nome AS fonte, h.hit_id, h.recuperato,
       (SELECT max(fd.data_utc) FROM frammento fd JOIN campo cd ON cd.campo_id = fd.campo_id
         WHERE fd.hit_id = h.hit_id AND fd.data_us IS NOT NULL AND cd.ruolo = 'data_esecuzione') AS ultima_esecuzione_utc,
       (SELECT fc.intero FROM frammento fc JOIN campo cc ON cc.campo_id = fc.campo_id
         WHERE fc.hit_id = h.hit_id AND cc.ruolo = 'conteggio' LIMIT 1) AS conteggio
FROM frammento f
JOIN campo c ON c.campo_id = f.campo_id AND c.ruolo = 'programma'
JOIN hit h ON h.hit_id = f.hit_id
JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id;

-- Doppioni: stesso contenuto trovato più volte (vivo, copie shadow, carving).
CREATE VIEW v_duplicati AS
SELECT t.nome AS artefatto, h.impronta, count(*) AS copie, min(h.hit_id) AS primo_hit,
       sum(h.recuperato) AS di_cui_recuperati
FROM hit h JOIN tipo_artefatto t ON t.tipo_id = h.tipo_id
WHERE h.impronta IS NOT NULL
GROUP BY h.tipo_id, h.impronta HAVING count(*) > 1;

-- Conteggi per tipo di artefatto (collaudo contro lo strumento di riferimento).
CREATE VIEW v_conteggi AS
SELECT t.gruppo, t.nome, t.parser,
       count(h.hit_id) AS n_hit,
       coalesce(sum(h.meccanismo = 'parsing'), 0) AS da_parsing,
       coalesce(sum(h.meccanismo = 'carving'), 0) AS da_carving,
       coalesce(sum(h.meccanismo = 'derivato'), 0) AS derivati,
       coalesce(sum(h.recuperato), 0) AS recuperati
FROM tipo_artefatto t LEFT JOIN hit h ON h.tipo_id = t.tipo_id
GROUP BY t.tipo_id;

-- Stato dell'elaborazione: l'ultima esecuzione di ogni fase/parser/ambito.
CREATE VIEW v_stato AS
SELECT e.fase, e.parser, e.ambito, e.stato, e.inizio_utc, e.durata_s, e.n_ingressi, e.n_hit, e.n_errori, e.n_avvisi, e.esecuzione_id
FROM esecuzione e
WHERE e.esecuzione_id = (SELECT max(e2.esecuzione_id) FROM esecuzione e2
                          WHERE e2.fase = e.fase AND coalesce(e2.parser,'') = coalesce(e.parser,'') AND e2.ambito = e.ambito);

-- Errori e avvisi con il file a cui si riferiscono (escluse le esecuzioni poi rifatte).
CREATE VIEW v_errori AS
SELECT r.errore_id, e.fase, e.parser, e.ambito, r.livello, r.quando_utc, s.percorso AS sorgente, r.dove, r.messaggio, r.dettaglio
FROM errore r JOIN esecuzione e ON e.esecuzione_id = r.esecuzione_id
LEFT JOIN sorgente s ON s.sorgente_id = r.sorgente_id
WHERE e.stato <> 'sostituita';
