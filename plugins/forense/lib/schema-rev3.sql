-- Revisione 3 dello schema: indici per le interrogazioni sulle copie shadow e sulla timeline dei file.
-- Solo CREATE INDEX IF NOT EXISTS (nessun cambiamento ai dati). Ogni istruzione finisce con un punto e virgola a fine riga.
CREATE INDEX IF NOT EXISTS ix_sorgente_copia ON sorgente(copia_shadow) WHERE copia_shadow IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_sorgente_accesso ON sorgente(accesso_utc);
CREATE INDEX IF NOT EXISTS ix_sorgente_mft_modificato ON sorgente(mft_modificato_utc);
