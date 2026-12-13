# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle attività pianificate di cron su Linux.

    uv run cron.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Legge le pianificazioni di cron e le politiche di accesso a cron:
- /etc/crontab e /etc/cron.d/* : crontab "di sistema", dove ogni riga di pianificazione
  ha il campo UTENTE (`minuto ora giorno mese giorno_sett UTENTE comando`);
- /var/spool/cron/crontabs/<utente> e /var/spool/cron/<utente> : crontab "utente", SENZA
  campo utente (`minuto ora giorno mese giorno_sett comando`); l'utente è il nome del file;
- /etc/cron.allow e /etc/cron.deny : politiche; una riga = un nome utente.

Il tipo di file (sistema / utente / politica) è ricavato dal percorso della sorgente
(`caso.info_sorgente(sid)["percorso"]`, con fallback al nome del file).

Un hit per voce pianificata o per utente elencato. Tipi prodotti:
- "Scheduled Tasks" (gruppo "Operating System"): una voce di pianificazione cron;
- "Politica cron" (gruppo "Nostri"): una riga di cron.allow / cron.deny.

Parsing delle righe di pianificazione: si saltano righe vuote, commenti (`#`) e assegnazioni
di variabile d'ambiente (`NOME=valore`, es. PATH, SHELL, MAILTO). La pianificazione è o i 5
campi tempo (min ora giorno mese giorno-settimana, normalizzati a spazio singolo) o una macro
(@reboot, @yearly, @annually, @monthly, @weekly, @daily, @midnight, @hourly). Il comando è il
resto della riga (spazi interni preservati, solo i bordi tolti).

Date in ora locale nella fonte: nessuna. Cron non registra timestamp di esecuzione: questo
parser non produce alcun campo data e non usa tempo.py.

Limiti: non si valutano gli override in /etc/cron.hourly|daily|weekly|monthly (sono script,
non pianificazioni) né i timer di systemd; non si espandono le macro in orari; non si risolve
se un utente possa effettivamente usare cron combinando cron.allow/cron.deny (si riportano le
righe così come sono).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI_TASK = [
    Campo("Comando", "testo", ruolo="comando"),                 # per primi i campi che identificano l'hit
    Campo("Pianificazione", "testo",
          descrizione="espressione cron: min ora giorno mese giorno-settimana, oppure @macro"),
    Campo("User Name", "testo", ruolo="utente"),
    Campo("Origine", "testo",
          descrizione="file di origine della voce, es. /etc/crontab, cron.d/<n>, crontab di <utente>"),
]

CAMPI_POLITICA = [
    Campo("User Name", "testo", ruolo="utente"),
    Campo("Politica", "testo", descrizione="consentito (cron.allow) oppure negato (cron.deny)"),
]

_MACRO = {"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}
_RE_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")       # assegnazione di variabile d'ambiente


def _classifica(caso, sorgente_id: int, percorso: Path):
    """(categoria, utente_file, origine) dal percorso della sorgente.

    categoria è 'sistema', 'utente', 'allow' o 'deny'. utente_file è il nome utente ricavato
    dal nome del file per i crontab utente (altrimenti None). origine è un'etichetta leggibile.
    """
    info = caso.info_sorgente(sorgente_id)
    perc = (info["percorso"] if info is not None and info["percorso"] else "") or ""
    if not perc:
        perc = percorso.name
    parti = [p for p in perc.replace("\\", "/").split("/") if p]
    name = parti[-1] if parti else percorso.name
    parent = parti[-2].lower() if len(parti) >= 2 else ""
    nl = name.lower()
    if nl == "cron.allow":
        return "allow", None, "cron.allow"
    if nl == "cron.deny":
        return "deny", None, "cron.deny"
    if parent == "cron.d":
        return "sistema", None, f"cron.d/{name}"
    if nl == "crontab":
        return "sistema", None, "/etc/crontab"
    if parent == "crontabs":
        return "utente", name, f"crontab di {name}"
    low = [p.lower() for p in parti]
    if "spool" in low and "cron" in low:
        return "utente", name, f"crontab di {name}"
    # fallback: trattala come crontab di sistema
    return "sistema", None, perc or name


def _analizza_riga(riga: str, categoria: str, utente_file, origine: str):
    """Analizza una riga grezza.

    Restituisce None per righe da saltare (vuote, commenti, assegnazioni di variabile),
    ("task", valori) per una voce di pianificazione, ("politica", valori) per una riga di
    cron.allow/cron.deny. Solleva ValueError se la riga è malformata (campi insufficienti
    per isolare utente + comando in un crontab di sistema, o comando mancante).
    """
    strip = riga.strip()
    if not strip or strip.startswith("#"):
        return None

    if categoria in ("allow", "deny"):
        utente = strip.split()[0]
        politica = "consentito (cron.allow)" if categoria == "allow" else "negato (cron.deny)"
        return "politica", {"User Name": utente, "Politica": politica}

    tokens = strip.split()
    primo = tokens[0]
    # assegnazione di variabile d'ambiente: non è una pianificazione
    if (primo[0:1] and not primo[0].isdigit() and not primo.startswith("@") and "=" in primo) \
            or _RE_VAR.match(strip):
        return None

    sistema = categoria == "sistema"
    if primo in _MACRO:
        pianificazione = primo
        if sistema:
            parti = strip.split(None, 2)
            if len(parti) < 3:
                raise ValueError("riga di sistema con macro ma senza utente e/o comando")
            utente, comando = parti[1], parti[2].strip()
        else:
            parti = strip.split(None, 1)
            if len(parti) < 2:
                raise ValueError("riga utente con macro ma senza comando")
            utente, comando = utente_file, parti[1].strip()
    else:
        if sistema:
            parti = strip.split(None, 6)      # 5 campi tempo + utente + comando
            if len(parti) < 7:
                raise ValueError("riga di sistema con campi insufficienti per utente + comando")
            pianificazione = " ".join(parti[:5])
            utente, comando = parti[5], parti[6].strip()
        else:
            parti = strip.split(None, 5)      # 5 campi tempo + comando
            if len(parti) < 6:
                raise ValueError("riga utente con campi insufficienti per il comando")
            pianificazione = " ".join(parti[:5])
            utente, comando = utente_file, parti[5].strip()

    return "task", {"Comando": comando, "Pianificazione": pianificazione,
                    "User Name": utente, "Origine": origine}


def elabora(caso, es, file, args):
    t_task = caso.definisci_tipo("Scheduled Tasks", "Operating System", CAMPI_TASK, parser="cron-linux",
                                 descrizione="Attività pianificata di cron (/etc/crontab, /etc/cron.d/*, "
                                             "crontab utente): un hit per voce")
    t_pol = caso.definisci_tipo("Politica cron", "Nostri", CAMPI_POLITICA, parser="cron-linux",
                                descrizione="Riga di /etc/cron.allow o /etc/cron.deny: un utente "
                                            "autorizzato o vietato all'uso di cron")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        categoria, utente_file, origine = _classifica(caso, sorgente_id, percorso)
        try:
            testo = percorso.read_text(encoding="utf-8", errors="replace")
        except Exception as e:                        # file illeggibile: gli altri proseguono
            es.errore("file cron illeggibile", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)
            continue
        for n, riga in enumerate(testo.splitlines(), 1):
            try:
                esito = _analizza_riga(riga, categoria, utente_file, origine)
                if esito is None:
                    continue
                tipo = t_task if esito[0] == "task" else t_pol
                es.hit(tipo, esito[1], sorgente_id, posizione="riga_testo", scostamento=n)
            except Exception as e:                    # una riga malformata non ferma le altre
                es.errore("riga di cron illeggibile", sorgente_id=sorgente_id,
                          dove=f"riga {n}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
