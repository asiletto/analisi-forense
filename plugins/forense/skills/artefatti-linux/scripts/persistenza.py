# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser degli elementi di avvio e persistenza di Linux.

    uv run persistenza.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Un hit per elemento di persistenza. Tutti gli hit sono del tipo "Startup Items"
(gruppo "Operating System"). Il tipo di elemento si ricava dal nome/percorso del file
(`caso.info_sorgente(sid)["percorso"]`, con fallback al nome del file; si lavora sul
percorso sul volume con barre `/`). Cinque casi:

1) FILE UNITÀ systemd: il nome termina in .service/.timer/.socket/.path/.mount/.target
   e il contenuto contiene almeno una sezione INI (una riga che inizia con `[`). Parse INI
   leggero (sezioni [Unit] [Service] [Install] [Timer] [Socket]; chiavi `Chiave=valore`; le
   chiavi possono ripetersi, si tiene la prima). Si estraggono Description, ExecStart (se
   manca, ExecStartPre), Type, WantedBy/RequiredBy (sezione Install) e, per i .timer,
   OnCalendar/OnBootSec/OnUnitActiveSec. (Type viene letto ma non ha un campo dedicato: il
   "tipo" in "Categoria" è l'estensione del file, non la chiave Type=.)
2) ABILITAZIONE: il file sta sotto una cartella che finisce in `.wants` o `.requires`
   (collegamento di attivazione; spesso un symlink il cui contenuto è un percorso, non INI).
   NON si fa il parse INI. Un file sotto .wants/.requires è SEMPRE caso 2, anche se finisse
   in .service.
3) AUTOSTART .desktop: il nome termina in `.desktop` (cartelle autostart). Parse desktop
   entry (sezione [Desktop Entry]; chiavi Name, Exec, Hidden, X-GNOME-Autostart-enabled).
4) rc.local (/etc/rc.local): un hit per riga di comando non vuota e non commento (si saltano
   `#!`, `#` e `exit 0`).
5) ld.so.preload (/etc/ld.so.preload): un hit per riga non vuota (ogni libreria pre-caricata).

Date in ora locale nella fonte: nessuna. Qui non ci sono timestamp di esecuzione: il parser
non produce alcun campo data e non usa tempo.py.

Limiti: non si leggono le unità di sistema sotto /usr/lib e /lib (solo /etc e le unità utente,
dove la persistenza viene normalmente aggiunta); gli script init SysV in /etc/init.d non sono
gestiti (sono script eseguibili, non elementi dichiarativi); non si risolve la catena di
mascheramento (un'unità senza alcuna sezione INI e non sotto .wants viene saltata: è un
probabile collegamento/mascheramento verso /dev/null); le macro OnCalendar non si espandono in
orari; la firma/hash dell'eseguibile di avvio non vengono calcolati.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

# Insieme unione dei campi, nell'ordine; per primi quelli che identificano l'hit.
# in_impronta resta True di default per tutti.
CAMPI = [
    Campo("Nome", "testo", descrizione="nome dell'unità/elemento (nome del file o Name del .desktop)"),
    Campo("Comando", "testo", ruolo="comando", descrizione="ExecStart/ExecStartPre, Exec del .desktop o riga di rc.local"),
    Campo("Libreria precaricata", "testo", descrizione="riga di /etc/ld.so.preload"),
    Campo("Descrizione", "testo", descrizione="Description dell'unità systemd"),
    Campo("Categoria", "testo", descrizione="unità systemd (service/timer/...), unità abilitata (*.wants), autostart (.desktop), rc.local, ld.so.preload"),
    Campo("Pianificazione", "testo", descrizione="per i .timer: OnCalendar oppure OnBootSec/OnUnitActiveSec"),
    Campo("Abilitata per", "testo", descrizione="WantedBy/RequiredBy, oppure il target della cartella .wants/.requires"),
    Campo("Collegamento a", "testo", descrizione="percorso puntato dal collegamento di attivazione (contenuto del file .wants)"),
    Campo("Stato", "testo", descrizione="disabilitato (Hidden=true o X-GNOME-Autostart-enabled=false)"),
    Campo("Origine", "testo", descrizione="percorso del file sul volume"),
]

_EXT_UNITA = (".service", ".timer", ".socket", ".path", ".mount", ".target")
_ANCORE = {"etc", "home", "root"}


def _percorso_volume(caso, sorgente_id: int, percorso: Path):
    """(vol, parti, name, parent) dal percorso della sorgente sul volume.

    vol è il percorso sul volume con barre `/` e la slash iniziale; parti i suoi segmenti;
    name l'ultimo segmento; parent la cartella immediata. Per i file esterni (prove) si
    ancora al primo segmento fra etc/home/root per isolare il percorso sul volume.
    """
    info = caso.info_sorgente(sorgente_id)
    raw = (info["percorso"] if info is not None and info["percorso"] else "") or ""
    if not raw:
        raw = percorso.name
    tutte = [p for p in raw.replace("\\", "/").split("/") if p]
    idx = next((i for i, p in enumerate(tutte) if p.lower() in _ANCORE), None)
    if idx is not None:
        parti = tutte[idx:]
    else:
        parti = tutte[-1:] if tutte else [percorso.name]
    vol = "/" + "/".join(parti)
    name = parti[-1] if parti else percorso.name
    parent = parti[-2] if len(parti) >= 2 else ""
    return vol, parti, name, parent


def _leggi(percorso: Path):
    """Contenuto come testo UTF-8 (errors='replace'); None se non leggibile (es. cartella)."""
    try:
        return percorso.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _ha_sezione_ini(contenuto: str) -> bool:
    if not contenuto:
        return False
    return any(r.lstrip().startswith("[") for r in contenuto.splitlines())


def _parse_ini(contenuto: str) -> dict:
    """INI leggero: {sezione: {chiave: primo_valore}}. Commenti # e ; ignorati."""
    sezioni: dict[str, dict[str, str]] = {}
    cur = None
    for riga in contenuto.splitlines():
        s = riga.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            sezioni.setdefault(cur, {})
            continue
        if cur is None or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip()
        d = sezioni.setdefault(cur, {})
        if k not in d:                       # le chiavi possono ripetersi: si tiene la prima
            d[k] = v
    return sezioni


def _togli_suffisso_wants(nome: str) -> str:
    for suf in (".wants", ".requires"):
        if nome.lower().endswith(suf):
            return nome[: -len(suf)]
    return nome


def _valori_unita(contenuto: str, name: str, vol: str) -> dict:
    sez = _parse_ini(contenuto)
    unit = sez.get("Unit", {})
    service = sez.get("Service", {})
    install = sez.get("Install", {})
    timer = sez.get("Timer", {})

    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    valori = {"Nome": name, "Categoria": f"unità systemd ({ext})", "Origine": vol}

    comando = service.get("ExecStart") or service.get("ExecStartPre")
    if comando:
        valori["Comando"] = comando
    descr = unit.get("Description")
    if descr:
        valori["Descrizione"] = descr
    abilitata = install.get("WantedBy") or install.get("RequiredBy")
    if abilitata:
        valori["Abilitata per"] = abilitata
    if name.lower().endswith(".timer"):
        pian = timer.get("OnCalendar") or timer.get("OnBootSec") or timer.get("OnUnitActiveSec")
        if pian:
            valori["Pianificazione"] = pian
    return valori


def _valori_desktop(contenuto: str, name: str, vol: str) -> dict:
    sez = _parse_ini(contenuto) if contenuto else {}
    de = sez.get("Desktop Entry", {})
    valori = {"Nome": de.get("Name") or name, "Categoria": "autostart (.desktop)", "Origine": vol}
    exec_ = de.get("Exec")
    if exec_:
        valori["Comando"] = exec_
    hidden = (de.get("Hidden") or "").strip().lower()
    abil = (de.get("X-GNOME-Autostart-enabled") or "").strip().lower()
    if hidden == "true" or abil == "false":
        valori["Stato"] = "disabilitato"
    return valori


def _elabora_file(caso, es, tipo, percorso: Path):
    sorgente_id = caso.sorgente_da_file(percorso)
    vol, parti, name, parent = _percorso_volume(caso, sorgente_id, percorso)
    nl = name.lower()
    parent_l = parent.lower()

    # Caso 2: abilitazione (*.wants / *.requires) — SEMPRE prima del caso 1
    if parent_l.endswith(".wants") or parent_l.endswith(".requires"):
        valori = {"Nome": name, "Categoria": "unità abilitata (*.wants)",
                  "Abilitata per": _togli_suffisso_wants(parent), "Origine": vol}
        contenuto = _leggi(percorso)
        if contenuto:
            righe = [r.strip() for r in contenuto.splitlines() if r.strip()]
            if righe and righe[0].startswith("/"):
                valori["Collegamento a"] = righe[0]
        es.hit(tipo, valori, sorgente_id, posizione="file")
        return

    # Caso 3: autostart .desktop
    if nl.endswith(".desktop"):
        contenuto = _leggi(percorso)
        es.hit(tipo, _valori_desktop(contenuto, name, vol), sorgente_id, posizione="file")
        return

    # Caso 5: ld.so.preload — un hit per riga non vuota
    if nl == "ld.so.preload":
        contenuto = _leggi(percorso)
        if not contenuto:
            return
        for n, riga in enumerate(contenuto.splitlines(), 1):
            lib = riga.strip()
            if not lib:
                continue
            es.hit(tipo, {"Libreria precaricata": lib, "Categoria": "ld.so.preload", "Origine": vol},
                   sorgente_id, posizione="riga_testo", scostamento=n)
        return

    # Caso 4: rc.local — un hit per riga di comando non vuota e non commento
    if nl == "rc.local":
        contenuto = _leggi(percorso)
        if not contenuto:
            return
        for n, riga in enumerate(contenuto.splitlines(), 1):
            cmd = riga.strip()
            if not cmd or cmd.startswith("#") or cmd == "exit 0":
                continue
            es.hit(tipo, {"Comando": cmd, "Categoria": "rc.local", "Origine": vol},
                   sorgente_id, posizione="riga_testo", scostamento=n)
        return

    # Caso 1: file unità systemd (solo se c'è almeno una sezione INI)
    if nl.endswith(_EXT_UNITA):
        contenuto = _leggi(percorso)
        if not _ha_sezione_ini(contenuto):
            return                           # probabile collegamento/mascheramento: si salta
        es.hit(tipo, _valori_unita(contenuto, name, vol), sorgente_id, posizione="file")
        return

    # Qualunque altro contenuto non ricade nei casi 1-5: si salta senza rumore.


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo(
        "Startup Items", "Operating System", CAMPI, parser="persistenza-linux",
        descrizione="Elementi di avvio e persistenza Linux: unità systemd, abilitazioni "
                    "(*.wants), autostart .desktop, rc.local, ld.so.preload. Un hit per elemento")
    for percorso in file:
        es.conta_ingresso()
        try:
            _elabora_file(caso, es, tipo, percorso)
        except Exception as e:               # un file illeggibile non ferma gli altri
            sorgente_id = caso.sorgente_da_file(percorso)
            es.errore("elemento di persistenza illeggibile", sorgente_id=sorgente_id,
                      dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
