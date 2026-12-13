# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle informazioni di sistema di macOS (versione e nome del computer).

    uv run sistema.py --caso CASO --ingresso CASO/estratti/P2V1 [--ingresso CASO/estratti/P2V2]

Legge `System/Library/CoreServices/SystemVersion.plist` (nome del sistema, versione, build: nel volume di sistema,
sola lettura) e `Library/Preferences/SystemConfiguration/preferences.plist` (ComputerName, HostName, LocalHostName: nel
volume Data). Un hit "Operating System Information" per file: dal primo i dati del sistema, dal secondo i nomi.

Date: nessuna. Limiti: i volumi di un contenitore APFS sono partizioni distinte (P2V1 sistema, P2V2 Data): il parser gira
su ciascuna e trova solo i file che ha.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
from casodb import Campo   # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Operating System", "testo", ruolo="programma"),
    Campo("Version Number", "testo"),
    Campo("Build Number", "testo"),
    Campo("Displayed Computer Name", "testo", ruolo="host", descrizione="ComputerName (nome mostrato)"),
    Campo("Computer Name", "testo", ruolo="host", descrizione="HostName, o LocalHostName se manca"),
    Campo("Nome host locale (Bonjour)", "testo", ruolo="host", descrizione="LocalHostName"),
    Campo("File di origine", "testo", in_impronta=False),
]


def _valori(percorso: Path) -> dict:
    d = macos.leggi_plist(percorso)
    if not isinstance(d, dict):
        raise ValueError("il plist non è un dizionario")
    if percorso.name == "SystemVersion.plist":
        return {"Operating System": macos.testo(d.get("ProductName")),
                "Version Number": macos.testo(d.get("ProductUserVisibleVersion") or d.get("ProductVersion")),
                "Build Number": macos.testo(d.get("ProductBuildVersion"))}
    sistema = (d.get("System") or {}).get("System") or {}
    rete = ((d.get("System") or {}).get("Network") or {}).get("HostNames") or {}
    return {"Displayed Computer Name": macos.testo(sistema.get("ComputerName")),
            "Computer Name": macos.testo(sistema.get("HostName") or rete.get("LocalHostName")),
            "Nome host locale (Bonjour)": macos.testo(rete.get("LocalHostName"))}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Operating System Information", "Operating System", CAMPI, parser="sistema-macos",
                               descrizione="Versione di macOS e nomi del computer (SystemVersion.plist, preferences.plist)")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            v = _valori(percorso)
            v["File di origine"] = percorso.name
            es.hit(tipo, v, sid)
        except Exception as e:
            es.errore("plist di sistema illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
