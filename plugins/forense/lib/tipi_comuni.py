"""tipi_comuni — definizioni di campi per i tipi di artefatto scritti da più parser.

Un tipo scritto da più parser (oggi solo "Startup Items": voci Run/RunOnce di macchina e utente, cartelle di avvio) ha
UNA definizione di campi, qui, usata da tutti: stesso nome, stesso ruolo, stesso `in_impronta`. Così lo stesso record
trovato da due parser ha la stessa impronta e la timeline mostra gli stessi campi. Se serve un campo in più, si aggiunge
qui (non nel singolo parser). `casodb.definisci_tipo` unisce comunque i campi: un parser che ne usa solo alcuni va bene.
"""
from casodb import Campo

UTC = " Date/Time - UTC (yyyy-mm-dd)"


def campi_startup_items() -> list[Campo]:
    """Campi di "Startup Items": prima quelli dello strumento di riferimento (nome e ordine), poi i nostri."""
    return [
        Campo("Program Name", "testo", ruolo="programma", descrizione="nome del valore Run/RunOnce o del file nella cartella Startup"),
        Campo("Path", "testo", ruolo="comando", descrizione="riga di comando completa (nello strumento di riferimento si chiama Path)"),
        Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False,
              descrizione="ultima scrittura della chiave Run/RunOnce, oppure modifica del file nella cartella Startup"),
        Campo("Type", "testo", descrizione="Run, RunOnce, Startup..."),
        Campo("Has Embedded Signature", "testo", descrizione="non calcolato"),
        Campo("MD5 Hash", "testo", ruolo="hash", descrizione="non calcolato"),
        Campo("Authenticode PE Image Hash", "testo", ruolo="hash", descrizione="non calcolato"),
        Campo("Issuer", "testo", descrizione="non calcolato"),
        Campo("Signature", "testo", descrizione="non calcolato"),
        Campo("Eseguibile", "testo", ruolo="percorso", descrizione="primo elemento della riga di comando"),
        Campo("Chiave di origine", "testo", ruolo="chiave_registro", in_impronta=False),
        Campo("Hive", "testo", in_impronta=False),
        Campo("Utente", "testo", ruolo="utente", in_impronta=False),
        Campo("SID", "testo", ruolo="sid", in_impronta=False),
        Campo("Percorso del file di avvio", "testo", ruolo="percorso", in_impronta=False,
              descrizione="percorso sul volume del file nella cartella di avvio"),
        Campo("Dimensione del file di avvio", "intero", ruolo="dimensione", in_impronta=False),
        Campo("RunAtLoad", "testo", descrizione="macOS launchd: l'elemento parte al caricamento (true/false)"),
    ]
