# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei pacchetti software su Debian/Ubuntu (dpkg + apt).

    uv run pacchetti.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Legge due cose diverse e produce due tipi:

1. "Installed Programs" (gruppo "Operating System"): l'inventario dei pacchetti INSTALLATI,
   da /var/lib/dpkg/status. Il file è in formato "stanze" (paragrafi separati da riga vuota),
   ogni stanza è un pacchetto con righe `Chiave: valore` (la descrizione prosegue su righe che
   iniziano con uno spazio: si tiene solo la prima riga). Un hit per pacchetto con Status che
   contiene "installed" (i "deinstall"/"config-files" non si emettono, per ridurre il rumore).
   Questo file NON contiene date.

2. "Attività pacchetti" (gruppo "Nostri"): le installazioni, rimozioni e aggiornamenti dai log:
   - /var/log/dpkg.log e le rotazioni non compresse (dpkg.log.1, ...): righe
     `DATA ORA azione pacchetto[:arch] versione_vecchia versione_nuova`. Si considerano solo le
     azioni di stato install, upgrade, remove, purge; le righe "status ...", "configure" e
     "trigproc" sono rumore e si saltano. Un hit per riga.
   - /var/log/apt/history.log: stanze separate da riga vuota (Start-Date, Commandline,
     Install/Upgrade/Remove, End-Date). Un hit riassuntivo per stanza (transazione apt).
   Il tipo di file si riconosce dal percorso/nome della sorgente (status vs dpkg.log* vs
   apt/history.log).

Date in ora locale nella fonte: i log dpkg.log e apt/history.log scrivono la data/ora in ORA
LOCALE della macchina, senza indicazione di fuso. Si convertono in UTC con il fuso del caso
(`caso.fuso`, da cui `richiede_fuso = true`) tramite `tempo.da_iso("YYYY-MM-DD HH:MM:SS",
fuso=caso.fuso)`, così l'istante risulta marcato come ora locale convertita. Se il fuso non è
noto (`caso.fuso` è None) il valore resta come testo originale, fuori dalla timeline, con un
avviso. Il campo "Data/ora - UTC (yyyy-mm-dd)" è l'unico campo data (solo per "Attività
pacchetti"); "Installed Programs" non ha date.

Limiti: solo Debian/Ubuntu (dpkg/apt). I pacchetti RPM e i log di dnf/yum/zypper NON sono
gestiti. Le rotazioni compresse (dpkg.log.*.gz, history.log.*.gz) non si leggono perché
compresse. Le righe "status" di dpkg.log sono ignorate (sono transizioni di stato, non azioni
dell'operatore). L'elenco pacchetti di una transazione apt è troncato a 500 caratteri.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

# Tipo 1: inventario installato (da /var/lib/dpkg/status). Identificativi per primi.
CAMPI_PROGRAMMI = [
    Campo("Nome pacchetto", "testo", ruolo="programma"),
    Campo("Versione", "testo"),
    Campo("Architettura", "testo"),
    Campo("Stato", "testo", descrizione="campo Status di dpkg, es. 'install ok installed'"),
    Campo("Dimensione installata (KB)", "intero", ruolo="dimensione",
          descrizione="Installed-Size di dpkg, in KB"),
    Campo("Manutentore", "testo"),
    Campo("Descrizione", "testo", descrizione="prima riga del campo Description"),
]

# Tipo 2: attività dai log (dpkg.log, apt/history.log). Data e azione per primi.
CAMPI_ATTIVITA = [
    Campo("Data/ora" + UTC, "data", ruolo="data_evento",
          descrizione="ora locale della macchina convertita in UTC con il fuso del caso"),
    Campo("Azione", "testo",
          descrizione="install/upgrade/remove/purge (dpkg.log) o apt: install/upgrade/remove (history.log)"),
    Campo("Nome pacchetto", "testo", ruolo="programma", descrizione="senza il suffisso :architettura"),
    Campo("Architettura", "testo"),
    Campo("Versione precedente", "testo"),
    Campo("Versione nuova", "testo"),
    Campo("Riga di comando", "testo", ruolo="comando", descrizione="Commandline della transazione apt"),
    Campo("Pacchetti", "testo", descrizione="elenco Install/Upgrade/Remove della transazione apt (troncato)"),
]

_AZIONI_DPKG = {"install", "upgrade", "remove", "purge"}
_MAX_PACCHETTI = 500


def _classifica(caso, sorgente_id: int, percorso: Path) -> str:
    """'status', 'dpkg' o 'apt', dal percorso della sorgente (fallback al nome del file)."""
    info = caso.info_sorgente(sorgente_id)
    perc = (info["percorso"] if info is not None and info["percorso"] else "") or ""
    if not perc:
        perc = percorso.name
    p = perc.replace("\\", "/").lower()
    nome = [x for x in p.split("/") if x][-1] if p.strip("/") else percorso.name.lower()
    if "apt/history.log" in p:
        return "apt"
    if nome == "status":
        return "status"
    if nome.startswith("dpkg.log"):
        return "dpkg"
    # fallback prudente sul nome del file
    nf = percorso.name.lower()
    if nf.startswith("dpkg.log"):
        return "dpkg"
    if nf == "history.log":
        return "apt"
    return "status"


def _stanze(testo: str):
    """(stanza: dict chiave->prima riga di valore, riga del campo Package) per /var/lib/dpkg/status.

    Le righe di continuazione (che iniziano con spazio/tab) sono ignorate: della Description
    si tiene solo la prima riga.
    """
    stanza: dict[str, str] = {}
    riga_pkg = None
    riga_inizio = None
    for n, riga in enumerate(testo.splitlines(), 1):
        if not riga.strip():
            if stanza:
                yield stanza, (riga_pkg or riga_inizio)
            stanza, riga_pkg, riga_inizio = {}, None, None
            continue
        if riga[:1] in (" ", "\t"):          # continuazione: ignorata
            continue
        if ":" in riga:
            chiave, _, valore = riga.partition(":")
            chiave = chiave.strip()
            if riga_inizio is None:
                riga_inizio = n
            if chiave == "Package":
                riga_pkg = n
            if chiave not in stanza:          # prima riga della chiave
                stanza[chiave] = valore.strip()
    if stanza:
        yield stanza, (riga_pkg or riga_inizio)


def _valori_status(stanza: dict) -> dict | None:
    """Valori di un pacchetto, o None se non è 'installed'."""
    stato = stanza.get("Status", "")
    if "installed" not in stato:
        return None
    dim = None
    dim_s = (stanza.get("Installed-Size") or "").strip()
    if dim_s.lstrip("-").isdigit():
        dim = int(dim_s)
    return {
        "Nome pacchetto": stanza.get("Package"),
        "Versione": stanza.get("Version"),
        "Architettura": stanza.get("Architecture"),
        "Stato": stato,
        "Dimensione installata (KB)": dim,
        "Manutentore": stanza.get("Maintainer"),
        "Descrizione": stanza.get("Description"),
    }


def _valori_dpkg(riga: str, fuso: str | None) -> dict | None:
    """Valori da una riga di dpkg.log, o None per le righe da saltare (vuote, 'status', ecc.)."""
    r = riga.strip()
    if not r:
        return None
    parti = r.split()
    if len(parti) < 3:
        return None
    azione = parti[2]
    if azione not in _AZIONI_DPKG:            # 'status', 'configure', 'trigproc', ...: rumore
        return None
    if len(parti) < 4:
        raise ValueError(f"riga dpkg.log con azione {azione!r} ma senza pacchetto")
    pkg_arch = parti[3]
    nome, _, arch = pkg_arch.partition(":")
    vecchia = parti[4] if len(parti) > 4 else None
    nuova = parti[5] if len(parti) > 5 else None
    valori = {
        "Data/ora" + UTC: tempo.da_iso(f"{parti[0]} {parti[1]}", fuso=fuso),
        "Azione": azione,
        "Nome pacchetto": nome,
        "Architettura": arch or None,
    }
    if vecchia and vecchia != "<none>":
        valori["Versione precedente"] = vecchia
    if nuova and nuova != "<none>":
        valori["Versione nuova"] = nuova
    return valori


def _valori_apt(stanza: dict, fuso: str | None) -> dict | None:
    """Valori riassuntivi di una stanza di apt/history.log, o None se non è una transazione."""
    inizio = stanza.get("Start-Date")
    if not inizio and not any(k in stanza for k in ("Install", "Upgrade", "Remove", "Commandline")):
        return None
    azione = "transazione"
    pacchetti = None
    for chiave in ("Install", "Upgrade", "Remove"):
        if stanza.get(chiave):
            azione = "apt: " + chiave.lower()
            pacchetti = stanza[chiave]
            break
    valori = {
        "Azione": azione,
        "Riga di comando": stanza.get("Commandline"),
    }
    if inizio:
        # Start-Date usa due spazi fra data e ora: si normalizzano a uno.
        valori["Data/ora" + UTC] = tempo.da_iso(" ".join(inizio.split()), fuso=fuso)
    if pacchetti:
        valori["Pacchetti"] = pacchetti[:_MAX_PACCHETTI]
    return valori


def _stanze_apt(testo: str):
    """(stanza: dict chiave->valore, riga di Start-Date) per apt/history.log."""
    stanza: dict[str, str] = {}
    riga_start = None
    riga_inizio = None
    for n, riga in enumerate(testo.splitlines(), 1):
        if not riga.strip():
            if stanza:
                yield stanza, (riga_start or riga_inizio)
            stanza, riga_start, riga_inizio = {}, None, None
            continue
        if ":" in riga:
            chiave, _, valore = riga.partition(":")
            chiave = chiave.strip()
            if riga_inizio is None:
                riga_inizio = n
            if chiave == "Start-Date":
                riga_start = n
            if chiave not in stanza:
                stanza[chiave] = valore.strip()
    if stanza:
        yield stanza, (riga_start or riga_inizio)


def elabora(caso, es, file, args):
    t_prog = caso.definisci_tipo("Installed Programs", "Operating System", CAMPI_PROGRAMMI,
                                 parser="pacchetti-linux",
                                 descrizione="Pacchetto installato (Debian/Ubuntu) da /var/lib/dpkg/status")
    t_att = caso.definisci_tipo("Attività pacchetti", "Nostri", CAMPI_ATTIVITA,
                                parser="pacchetti-linux",
                                descrizione="Installazione/rimozione/aggiornamento di pacchetti da "
                                            "/var/log/dpkg.log e /var/log/apt/history.log, con data/ora")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        categoria = _classifica(caso, sid, percorso)
        try:
            testo = percorso.read_text(encoding="utf-8", errors="replace")
        except Exception as e:                        # file illeggibile: gli altri proseguono
            es.errore("file pacchetti illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue

        if categoria == "status":
            for stanza, riga in _stanze(testo):
                try:
                    valori = _valori_status(stanza)
                    if valori is None:               # non installato: non si emette
                        continue
                    es.hit(t_prog, valori, sid, posizione="riga_testo", scostamento=riga)
                except Exception as e:                # una stanza rotta non ferma le altre
                    es.errore("stanza di dpkg status illeggibile", sorgente_id=sid,
                              dove=f"riga {riga}", eccezione=e)
        elif categoria == "dpkg":
            for n, riga in enumerate(testo.splitlines(), 1):
                try:
                    valori = _valori_dpkg(riga, caso.fuso)
                    if valori is None:
                        continue
                    es.hit(t_att, valori, sid, posizione="riga_testo", scostamento=n)
                except Exception as e:                # una riga rotta non ferma le altre
                    es.errore("riga di dpkg.log illeggibile", sorgente_id=sid,
                              dove=f"riga {n}", eccezione=e)
        else:  # apt
            for stanza, riga in _stanze_apt(testo):
                try:
                    valori = _valori_apt(stanza, caso.fuso)
                    if valori is None:
                        continue
                    es.hit(t_att, valori, sid, posizione="riga_testo", scostamento=riga)
                except Exception as e:                # una stanza rotta non ferma le altre
                    es.errore("stanza di apt history.log illeggibile", sorgente_id=sid,
                              dove=f"riga {riga}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
