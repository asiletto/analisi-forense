-- Revisione 2 dello schema: aggiunte, tutte con IF NOT EXISTS (si applica da sola, anche a un caso.db già creato).
-- La versione dello schema (chiave 'versione_schema') resta 1: nulla di ciò che esisteva è cambiato.
-- Contenuto: deduplica non distruttiva, indice di ricerca normalizzato, viste "senza duplicati" e copie shadow.
-- Ogni istruzione finisce con un punto e virgola a fine riga.

-- ===================== Deduplica =====================
-- Un hit secondario è lo stesso contenuto (stesso tipo e stessa impronta) di un hit principale trovato in un
-- ambiente migliore: vivo > vivo recuperato (cancellato) > copie shadow (dalla più vecchia) > carving.
-- Non si cancella nulla: togliere le righe di questa tabella annulla la deduplica (script deduplica --annulla).
CREATE TABLE IF NOT EXISTS hit_duplicato (
  hit_id INTEGER PRIMARY KEY REFERENCES hit(hit_id) ON DELETE CASCADE,        -- l'hit secondario
  principale_id INTEGER NOT NULL REFERENCES hit(hit_id) ON DELETE CASCADE,    -- quello tenuto come principale
  tipo_id INTEGER NOT NULL,
  impronta TEXT NOT NULL,
  ambiente TEXT NOT NULL,                                                      -- dove sta il secondario: vivo, cancellato, vss3, carving
  esecuzione_id INTEGER
);
CREATE INDEX IF NOT EXISTS ix_hit_duplicato_principale ON hit_duplicato(principale_id);
CREATE INDEX IF NOT EXISTS ix_hit_duplicato_tipo ON hit_duplicato(tipo_id);

-- ===================== Indice di ricerca =====================
-- Una riga per hit (rowid = hit_id). Le colonne contengono testo già normalizzato da lib/ricerca.py.
CREATE VIRTUAL TABLE IF NOT EXISTS ricerca_fts USING fts5(
  testo, host, parametri, sorgente, tipo,
  tokenize = 'unicode61 remove_diacritics 2', prefix = '2 3'
);
CREATE TABLE IF NOT EXISTS ricerca_hit (hit_id INTEGER PRIMARY KEY);          -- gli hit già indicizzati (per l'aggiornamento incrementale)
-- Una riga per percorso distinto (senza distinguere maiuscole), rowid = sorgente_id del rappresentante.
CREATE VIRTUAL TABLE IF NOT EXISTS ricerca_percorsi_fts USING fts5(
  percorso,
  tokenize = 'unicode61 remove_diacritics 2', prefix = '2 3'
);
CREATE TABLE IF NOT EXISTS ricerca_percorso (
  chiave TEXT PRIMARY KEY,                                                    -- percorso in minuscolo
  sorgente_id INTEGER NOT NULL
) WITHOUT ROWID;

-- ===================== Viste =====================
-- Gli hit che non sono secondari di un altro.
CREATE VIEW IF NOT EXISTS v_hit_unici AS
SELECT h.* FROM hit h WHERE NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id);

-- Gli hit secondari con il loro principale.
CREATE VIEW IF NOT EXISTS v_hit_secondari AS
SELECT d.hit_id, d.principale_id, t.nome AS artefatto, d.impronta, d.ambiente,
       (SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id
         WHERE p.hit_id = d.hit_id ORDER BY p.ordine LIMIT 1) AS sorgente,
       (SELECT s.percorso FROM posizione p JOIN sorgente s ON s.sorgente_id = p.sorgente_id
         WHERE p.hit_id = d.principale_id ORDER BY p.ordine LIMIT 1) AS sorgente_principale
FROM hit_duplicato d JOIN tipo_artefatto t ON t.tipo_id = d.tipo_id;

-- Conteggi per tipo: tutti gli hit, gli unici e i secondari.
CREATE VIEW IF NOT EXISTS v_conteggi_unici AS
SELECT t.gruppo, t.nome, t.parser,
       count(h.hit_id) AS n_hit,
       coalesce(sum(d.hit_id IS NULL), 0) AS n_unici,
       coalesce(sum(d.hit_id IS NOT NULL), 0) AS n_secondari,
       coalesce(sum(h.meccanismo = 'parsing' AND d.hit_id IS NULL), 0) AS unici_da_parsing,
       coalesce(sum(h.meccanismo = 'carving' AND d.hit_id IS NULL), 0) AS unici_da_carving,
       coalesce(sum(h.recuperato AND d.hit_id IS NULL), 0) AS unici_recuperati
FROM tipo_artefatto t LEFT JOIN hit h ON h.tipo_id = t.tipo_id LEFT JOIN hit_duplicato d ON d.hit_id = h.hit_id
GROUP BY t.tipo_id;

-- Come v_timeline, senza gli hit secondari.
CREATE VIEW IF NOT EXISTS v_timeline_unica AS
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
WHERE f.data_us IS NOT NULL AND coalesce(c.ruolo, '') <> 'data_scadenza'
  AND NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id);

-- ===================== Copie shadow =====================
-- Le copie shadow con ora di creazione, voci enumerate e file estratti.
CREATE VIEW IF NOT EXISTS v_copie_shadow AS
SELECT p.sigla, c.numero, c.identificativo, c.creata_utc, c.dimensione, c.sorgente_id,
       (SELECT count(*) FROM sorgente s WHERE s.padre_id = c.sorgente_id) AS voci,
       (SELECT count(*) FROM estratto e JOIN sorgente s ON s.sorgente_id = e.sorgente_id WHERE s.padre_id = c.sorgente_id) AS file_estratti,
       (SELECT coalesce(sum(e.dimensione), 0) FROM estratto e JOIN sorgente s ON s.sorgente_id = e.sorgente_id WHERE s.padre_id = c.sorgente_id) AS byte_estratti
FROM copia_shadow c JOIN partizione p ON p.partizione_id = c.partizione_id;
