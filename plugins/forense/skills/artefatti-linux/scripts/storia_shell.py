# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle cronologie della shell degli utenti Linux.

    uv run storia_shell.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Legge i file di cronologia dei comandi: ~/.bash_history, .zsh_history, .sh_history,
.ash_history, .python_history, .node_repl_history, .mysql_history, .psql_history (e gli
omologhi sotto /root). Un hit per riga di comando non vuota, con il comando, l'utente, la
shell e, quando la fonte la contiene, la data/ora dell'esecuzione.

Tipi prodotti:
- "Bash History" (gruppo "Operating System", nome di tipo consolidato nel settore) per le
  cronologie della famiglia bash (.bash_history, .sh_history, .ash_history);
- "Cronologia shell" (gruppo "Nostri") per le altre (.zsh_history, .python_history,
  .node_repl_history, .mysql_history, .psql_history): non c'è un tipo consolidato separato.
Il tipo è scelto dal nome del file.

Timestamp (sono tutti UTC, nessun fuso):
- bash con HISTTIMEFORMAT: una riga che inizia con '#' seguita SOLO da cifre (es.
  "#1583049600") è un epoch Unix che vale per il comando della riga SUCCESSIVA; quelle righe
  non sono comandi e non generano hit;
- zsh "extended history": righe nel formato ": <epoch>:<durata>;<comando>" → epoch e comando
  dopo il primo ';'.

Date in ora locale nella fonte: nessuna (gli epoch sono UTC).

Limiti:
- un bash_history scritto SENZA HISTTIMEFORMAT non contiene timestamp: il campo data resta
  vuoto (come in assenza del dato);
- zsh "extended history" multiriga: un comando zsh che termina con '\\' prosegue sulla riga
  successiva; in questa prima versione ogni riga è trattata come un comando a sé (le
  continuazioni diventano hit separati);
- per i file diversi da bash e zsh (python, node, mysql, psql) si assume un comando per riga,
  senza timestamp (è il loro formato nativo).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Comando", "testo", ruolo="comando"),                 # per primi i campi che identificano l'hit
    Campo("User Name", "testo", ruolo="utente"),
    Campo("Shell", "testo", descrizione="bash/zsh/python/node/mysql/psql, dal nome del file"),
    Campo("Data/ora - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
]

# dal nome del file alla sigla della shell
_SHELL = {
    ".bash_history": "bash",
    ".zsh_history": "zsh",
    ".sh_history": "sh",
    ".ash_history": "ash",
    ".python_history": "python",
    ".node_repl_history": "node",
    ".mysql_history": "mysql",
    ".psql_history": "psql",
}
_FAMIGLIA_BASH = {"bash", "sh", "ash"}

_RE_EPOCH = re.compile(r"^#(\d+)$")            # riga HISTTIMEFORMAT di bash: "#<epoch>"
_RE_ZSH = re.compile(r"^: (\d+):(\d+);")       # zsh extended: ": <epoch>:<durata>;<comando>"


def _shell_da_nome(nome: str) -> str | None:
    return _SHELL.get(nome)


def _utente_da_sorgente(caso, sorgente_id: int) -> str | None:
    """Ricava l'utente dal percorso della sorgente.

    Cerca un segmento 'home/<utente>/' o 'root/' nel percorso. Funziona sia con il percorso
    sul volume (es. 'home/mario/.bash_history', 'root/.bash_history') sia con un percorso
    locale assoluto (sorgente 'esterno' creata al volo, come nelle prove o su una cartella
    qualunque).
    """
    info = caso.info_sorgente(sorgente_id)
    if info is None:
        return None
    perc = info["percorso"] or ""
    parti = [p for p in perc.replace("\\", "/").split("/") if p]
    if len(parti) >= 2 and parti[-2] == "root":
        return "root"
    if len(parti) >= 3 and parti[-3] == "home":
        return parti[-2]
    return None


def _leggi(percorso: Path, shell: str | None):
    """Per ogni riga di comando non vuota: (comando, istante|None, numero_riga da 1).

    Il numero di riga è quello reale nel file: conta anche le righe '#epoch' (bash) e le righe
    vuote che vengono saltate. Tenere qui tutta la conoscenza del formato.
    """
    testo = percorso.read_text(encoding="utf-8", errors="replace")
    bash = shell in _FAMIGLIA_BASH
    pendente = None                               # epoch bash in attesa del comando successivo
    for n, riga in enumerate(testo.splitlines(), 1):
        if not riga.strip():                      # riga vuota: saltata (ma n avanza)
            continue
        if bash:
            m = _RE_EPOCH.match(riga)
            if m:                                 # '#<epoch>': non è un comando, vale per il successivo
                pendente = tempo.da_epoch(int(m.group(1)))
                continue
        if shell == "zsh":
            m = _RE_ZSH.match(riga)
            if m:
                comando = riga.split(";", 1)[1] if ";" in riga else ""
                if comando:
                    yield comando, tempo.da_epoch(int(m.group(1))), n
                continue
        ist = pendente
        pendente = None
        yield riga, ist, n


def elabora(caso, es, file, args):
    t_bash = caso.definisci_tipo("Bash History", "Operating System", CAMPI, parser="storia-shell",
                                 descrizione="Cronologia dei comandi della shell bash (famiglia bash/sh/ash): un hit per comando")
    t_altro = caso.definisci_tipo("Cronologia shell", "Nostri", CAMPI, parser="storia-shell",
                                  descrizione="Cronologia dei comandi di una shell o REPL (zsh, python, node, mysql, psql): un hit per comando")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        shell = _shell_da_nome(percorso.name)
        tipo = t_bash if shell in _FAMIGLIA_BASH else t_altro
        utente = _utente_da_sorgente(caso, sorgente_id)
        try:
            for comando, ist, n in _leggi(percorso, shell):
                try:
                    valori = {"Comando": comando, "User Name": utente, "Shell": shell}
                    if ist is not None:
                        valori["Data/ora - UTC (yyyy-mm-dd)"] = ist
                    es.hit(tipo, valori, sorgente_id, posizione="riga_testo", scostamento=n)
                except Exception as e:            # una riga rotta non fa perdere le altre
                    es.errore("riga di cronologia illeggibile", sorgente_id=sorgente_id,
                              dove=f"riga {n}", eccezione=e)
        except Exception as e:                    # il file è illeggibile da qui in poi: gli altri proseguono
            es.errore("cronologia illeggibile", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
