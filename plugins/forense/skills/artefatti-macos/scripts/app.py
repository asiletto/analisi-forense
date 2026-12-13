# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle app installate su macOS: `Info.plist` dei bundle `.app`.

    uv run app.py --caso CASO --ingresso CASO/estratti/P2V2

Legge `Applications/*.app/Contents/Info.plist` (anche in sottocartelle di Applications, in `Applications/Utilities` e
`Users/*/Applications`). Un hit "Installed Programs" per app: nome, versione, identificatore del bundle, build, posizione.
Il bundle (eseguibili, risorse) non si copia né si legge: dell'app esiste su disco il solo Info.plist.
Date: nessuna nel plist.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
from casodb import Campo   # noqa: E402

VERSIONE = "1.0"
CAMPI = [
    Campo("Application Name", "testo", ruolo="programma"),
    Campo("Version", "testo"),
    Campo("Identificatore del bundle", "testo", descrizione="CFBundleIdentifier"),
    Campo("Build", "testo", descrizione="CFBundleVersion"),
    Campo("Potential Location", "testo", ruolo="percorso", descrizione="il pacchetto .app sul volume"),
    Campo("Versione minima di macOS", "testo", descrizione="LSMinimumSystemVersion"),
    Campo("Eseguibile del bundle", "testo", descrizione="CFBundleExecutable"),
]


def _valori(percorso: Path, perc_volume: str) -> dict:
    d = macos.leggi_plist(percorso)
    if not isinstance(d, dict):
        raise ValueError("il plist non è un dizionario")
    p = perc_volume.replace("\\", "/")
    app = p.rsplit("/Contents/", 1)[0] if "/Contents/" in p else p
    nome_app = app.rsplit("/", 1)[-1].removesuffix(".app")
    return {"Application Name": macos.testo(d.get("CFBundleDisplayName") or d.get("CFBundleName")) or nome_app,
            "Version": macos.testo(d.get("CFBundleShortVersionString") or d.get("CFBundleVersion")),
            "Identificatore del bundle": macos.testo(d.get("CFBundleIdentifier")),
            "Build": macos.testo(d.get("CFBundleVersion")), "Potential Location": app,
            "Versione minima di macOS": macos.testo(d.get("LSMinimumSystemVersion")),
            "Eseguibile del bundle": macos.testo(d.get("CFBundleExecutable"))}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Installed Programs", "Application Usage", CAMPI, parser="app-macos",
                               descrizione="App macOS installate (Info.plist dei bundle .app)")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            es.hit(tipo, _valori(percorso, caso.info_sorgente(sid)["percorso"] or percorso.as_posix()), sid)
        except Exception as e:
            es.errore("Info.plist illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
