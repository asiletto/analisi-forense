# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser degli elementi di avvio di macOS (launchd): LaunchAgents e LaunchDaemons.

    uv run avvio.py --caso CASO --ingresso CASO/estratti/P2V2

Legge i plist di `Library/LaunchAgents`, `Library/LaunchDaemons`, `Users/*/Library/LaunchAgents` (non quelli di
`System/Library`, che sono di Apple). Un hit "Startup Items" per plist: Label (nome), comando (Program o ProgramArguments),
RunAtLoad, tipo (LaunchAgent/LaunchDaemon, di sistema o dell'utente). Il programma indicato NON viene letto né copiato.
Date: nessuna nel plist (la data è quella del file nel file system). Persistenza tipica: agenti utente e demoni fuori
da `System/Library` con RunAtLoad true.
"""
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
import tipi_comuni     # noqa: E402

VERSIONE = "1.0"
CAMPI = tipi_comuni.campi_startup_items()


def _valori(percorso: Path, perc_volume: str) -> dict:
    d = macos.leggi_plist(percorso)
    if not isinstance(d, dict):
        raise ValueError("il plist non è un dizionario")
    argomenti = d.get("ProgramArguments")
    if isinstance(argomenti, list) and argomenti:
        comando = shlex.join(str(a) for a in argomenti)
        eseguibile = str(argomenti[0])
    else:
        eseguibile = macos.testo(d.get("Program"))
        comando = eseguibile
    p = perc_volume.replace("\\", "/")
    daemon = "/LaunchDaemons/" in "/" + p
    ambito = "dell'utente" if "Users/" in p else "di sistema" if p.startswith("System/") else "di macchina"
    run = d.get("RunAtLoad")
    return {"Program Name": macos.testo(d.get("Label")) or percorso.stem, "Path": comando, "Eseguibile": eseguibile,
            "Type": f"{'LaunchDaemon' if daemon else 'LaunchAgent'} ({ambito})",
            "Utente": macos.utente_da_percorso(p), "Percorso del file di avvio": p or None,
            "RunAtLoad": None if run is None else str(bool(run)).lower()}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Startup Items", "Operating System", CAMPI, parser="avvio-macos",
                               descrizione="Elementi di avvio macOS: LaunchAgents e LaunchDaemons")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            es.hit(tipo, _valori(percorso, caso.info_sorgente(sid)["percorso"] or percorso.as_posix()), sid)
        except Exception as e:
            es.errore("plist di avvio illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
