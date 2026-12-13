-- Revisione 4 dello schema: nuovi ruoli dei campi (coordinate geografiche, traffico di rete, utente remoto).
-- Solo INSERT OR IGNORE nel vocabolario chiuso dei ruoli. Ogni istruzione finisce con un punto e virgola a fine riga.
INSERT OR IGNORE INTO ruolo(nome, descrizione) VALUES ('coordinata', 'latitudine o longitudine (EXIF, geolocalizzazione)');
INSERT OR IGNORE INTO ruolo(nome, descrizione) VALUES ('traffico', 'byte inviati o ricevuti in rete');
INSERT OR IGNORE INTO ruolo(nome, descrizione) VALUES ('utente_remoto', 'nome di account usato per un accesso remoto o su un''altra macchina');
