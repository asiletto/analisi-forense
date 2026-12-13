-- Revisione 5 dello schema: bersaglio dei collegamenti simbolici (symlink, frequenti su Linux).
-- Unica ALTER additiva: aggiunge una colonna nullable a `sorgente`; non tocca dati né colonne esistenti,
-- e gira una sola volta (la chiave `schema_rev` impedisce il rilancio). Sui casi nuovi la colonna non
-- sta in schema.sql: la aggiunge questa revisione. La versione dello schema ('versione_schema') resta 1.
-- Ogni istruzione finisce con un punto e virgola a fine riga.
ALTER TABLE sorgente ADD COLUMN collegamento_a TEXT;
