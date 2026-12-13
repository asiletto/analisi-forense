# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle cronologie della shell sotto /Users (zsh, bash) di macOS.

    uv run storia_shell.py --caso CASO --ingresso CASO/estratti/P2V2

Legge `Users/*/.zsh_history`, `.bash_history`, `.bash_sessions/*.history` e `.zsh_sessions/*.history`. Un hit
"Cronologia shell macOS" per comando, con utente, shell e, se la fonte la contiene, la data/ora UTC:
zsh "extended history" (`: EPOCH:DURATA;comando`) e bash con HISTTIMEFORMAT (`#EPOCH` sulla riga prima).
zsh scrive i caratteri non ASCII in forma "metafied": il parser li lascia com'è (limite).
Date: epoch Unix, già UTC. Un comando zsh su più righe (`\\` finale) è trattato riga per riga (limite).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
import tempo           # noqa: E402
from casodb import Campo   # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Comando", "testo", ruolo="comando"),
    Campo("User Name", "testo", ruolo="utente"),
    Campo("Shell", "testo", descrizione="zsh o bash, dal nome del file o della cartella"),
    Campo("Data/ora - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
]
_RE_EPOCH = re.compile(r"^#(\d+)$")
_RE_ZSH = re.compile(r"^: (\d+):(\d+);")


def _shell(percorso: Path) -> str:
    return "zsh" if "zsh" in percorso.name.lower() or "zsh" in percorso.parent.name.lower() else "bash"


def _leggi(percorso: Path, shell: str):
    """Per ogni comando: (comando, istante|None, numero di riga)."""
    pendente = None
    for n, riga in enumerate(percorso.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not riga.strip():
            continue
        m = _RE_EPOCH.match(riga)
        if m and shell == "bash":
            pendente = tempo.da_epoch(int(m.group(1)))
            continue
        m = _RE_ZSH.match(riga)
        if m and shell == "zsh":
            comando = riga.split(";", 1)[1]
            if comando:
                yield comando, tempo.da_epoch(int(m.group(1))), n
            continue
        ist, pendente = pendente, None
        yield riga, ist, n


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Cronologia shell macOS", "Nostri", CAMPI, parser="storia-shell-macos",
                               descrizione="Comandi delle cronologie zsh/bash degli utenti macOS: un hit per comando")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        shell = _shell(percorso)
        utente = macos.utente_da_percorso(caso.info_sorgente(sid)["percorso"] or "")
        try:
            for comando, ist, n in _leggi(percorso, shell):
                v = {"Comando": comando, "User Name": utente, "Shell": shell}
                if ist is not None:
                    v["Data/ora - UTC (yyyy-mm-dd)"] = ist
                es.hit(tipo, v, sid, posizione="riga_testo", scostamento=n)
        except Exception as e:
            es.errore("cronologia illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
