# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei log di installazione dei dispositivi (Windows/INF/setupapi.dev.log e fratelli).

    uv run setupapi.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Un hit per sezione `>>>  [Titolo]` ... `<<<  [Exit status: ...]`: installazioni di dispositivi (la prima volta che una
chiavetta USB o un disco viene collegato Windows scrive qui il suo identificativo), importazione di driver, cancellazioni.
Tipo prodotto: "Installazione dispositivi (setupapi)" (gruppo `Nostri`: Lo strumento di riferimento 10.5 non lo ha).

Date in ora locale nella fonte: TUTTE (`Section start`, `Section end`, `Boot Session`). Sono convertite in UTC con il fuso della
macchina, ricavato dal registro (`richiede_fuso`); se il fuso non è noto restano testo, fuori dalla timeline. Dati
sintetici nelle prove. Limiti: le righe interne alla sezione (INF scelto, driver, file copiati) non sono interpretate, salvo
la riga `cmd:` e l'esito; sezioni senza chiusura (log troncato) producono comunque l'hit, senza fine ed esito.
"""
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
TIPO = "Installazione dispositivi (setupapi)"
LOCALE = " Date/Time - Local Time (yyyy-mm-dd)"
CAMPI = [
    Campo("Operazione", "testo", descrizione="titolo della sezione prima del trattino: Device Install (Hardware initiated)..."),
    Campo("Dispositivo", "testo", ruolo="dispositivo", descrizione="identificativo del dispositivo o percorso dell'INF"),
    Campo("Inizio sezione" + LOCALE, "data", ruolo="data_evento", descrizione="ora locale convertita in UTC con il fuso della macchina"),
    Campo("Fine sezione" + LOCALE, "data", descrizione="ora locale convertita in UTC con il fuso della macchina"),
    Campo("Esito", "testo", descrizione="Exit status della sezione (SUCCESS, FAILURE...)"),
    Campo("Comando", "testo", ruolo="comando", descrizione="riga cmd: del processo che ha avviato l'operazione"),
    Campo("Avvio del sistema" + LOCALE, "data", in_impronta=False, descrizione="Boot Session in vigore"),
    Campo("Titolo completo", "testo", ruolo="testo"),
    Campo("File di log", "testo", ruolo="nome_file", in_impronta=False),
]
RE_INIZIO = re.compile(r"^>>>\s+\[(.+)\]\s*$")
RE_SEZ = re.compile(r"^(>>>|<<<)\s+Section (start|end)\s+(\d{4})/(\d\d)/(\d\d)\s+(\d\d):(\d\d):(\d\d)(?:\.(\d+))?")
RE_ESITO = re.compile(r"^<<<\s+\[Exit status:\s*(.*?)\]\s*$")
RE_BOOT = re.compile(r"^\[Boot Session:\s*(\d{4})/(\d\d)/(\d\d)\s+(\d\d):(\d\d):(\d\d)(?:\.(\d+))?\]")


def decodifica(dati: bytes) -> str:
    if dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return dati.decode("utf-16", "replace")
    return dati.decode("utf-8-sig", "replace")


def _dt(m, da: int) -> datetime:
    g = m.groups()
    ms = int((g[da + 6] or "0").ljust(6, "0")[:6])
    return datetime(int(g[da]), int(g[da + 1]), int(g[da + 2]), int(g[da + 3]), int(g[da + 4]), int(g[da + 5]), ms)


def sezioni(testo: str):
    """Genera le sezioni: dict con titolo, righe (inizio, fine), inizio, fine, esito, comando, avvio."""
    avvio = None
    corrente = None
    for n, riga in enumerate(testo.splitlines(), 1):
        m = RE_BOOT.match(riga)
        if m:
            avvio = _dt(m, 0)
            continue
        m = RE_INIZIO.match(riga)
        if m:
            if corrente is not None:
                yield corrente
            corrente = {"titolo": m.group(1), "riga": n, "avvio": avvio, "inizio": None, "fine": None, "esito": None, "comando": None}
            continue
        if corrente is None:
            continue
        m = RE_SEZ.match(riga)
        if m:
            corrente["inizio" if m.group(2) == "start" else "fine"] = _dt(m, 2)
            continue
        m = RE_ESITO.match(riga)
        if m:
            corrente["esito"] = m.group(1)
            yield corrente
            corrente = None
            continue
        if corrente["comando"] is None and riga.strip().startswith("cmd:"):
            corrente["comando"] = riga.strip()[4:].strip()
    if corrente is not None:
        yield corrente


def valori_sezione(s: dict, fuso: str | None, nome_file: str) -> dict:
    titolo = s["titolo"]
    operazione, _, dispositivo = titolo.partition(" - ")
    conv = (lambda d: tempo.locale_a_utc(d, fuso) if d else None)
    return {"Operazione": operazione.strip(), "Dispositivo": dispositivo.strip() or None,
            "Inizio sezione" + LOCALE: conv(s["inizio"]), "Fine sezione" + LOCALE: conv(s["fine"]),
            "Esito": s["esito"], "Comando": s["comando"], "Avvio del sistema" + LOCALE: conv(s["avvio"]),
            "Titolo completo": titolo, "File di log": nome_file}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo(TIPO, "Nostri", CAMPI, parser="setupapi",
                               descrizione="Sezioni dei log setupapi: installazione di dispositivi e driver, con ora e esito")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            testo = decodifica(percorso.read_bytes())
        except Exception as e:
            es.errore("log illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        for s in sezioni(testo):
            try:
                es.hit(tipo, valori_sezione(s, caso.fuso, percorso.name), sid, posizione="riga_testo", scostamento=s["riga"])
            except Exception as e:                      # una sezione con data impossibile non ferma le altre
                es.errore("sezione illeggibile", sorgente_id=sid, dove=f"{percorso.name}, riga {s['riga']}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
