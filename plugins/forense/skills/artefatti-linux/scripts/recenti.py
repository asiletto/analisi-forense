# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del Cestino XDG e dei documenti recenti su Linux.

    uv run recenti.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Due tipi (entrambi gruppo "Operating System"):

- "Trash": un hit per file `.trashinfo` (metadati di un file cestinato secondo la specifica
  FreeDesktop Trash). Il valore `Path` nel file è PERCENT-ENCODED (si decodifica con
  urllib.parse.unquote); `DeletionDate` è ORA LOCALE senza fuso (si converte in UTC con il fuso
  della macchina, `richiede_fuso`). Il nome con cui il file sta in `Trash/files/` è il nome del
  `.trashinfo` senza l'estensione.

- "Recent Files": un hit per segnalibro di `recently-used.xbel` (formato XBEL = XML). I
  timestamp XBEL sono di norma ASSOLUTI (con 'Z' o offset): si usano senza fuso; se un valore è
  tutto cifre (epoch Unix, alcune versioni GTK) si interpreta come epoch.

L'utente di ogni hit è ricavato dal percorso della sorgente (home/<u>/… → <u>; root/… → "root").

Date in ora locale nella fonte: `DeletionDate` dei `.trashinfo` (convertita in UTC con il fuso
della macchina). I timestamp dei segnalibri XBEL sono assoluti (o epoch), non locali.

Limiti: il Cestino sui supporti rimovibili (`/.Trash-1000`, `$topdir/.Trash/<uid>`) non è
gestito (solo `~/.local/share/Trash`); le versioni di XBEL con timestamp non standard sono
gestite best-effort; un XBEL malformato finisce negli errori senza fermare il resto; il file
cestinato vero (`Trash/files/<nome>`) non viene letto, solo i suoi metadati.
"""
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_TRASH = [
    Campo("Percorso originale", "testo", ruolo="percorso"),        # identifica l'hit: per primo
    Campo("Data di eliminazione" + UTC, "data", ruolo="data_evento",
          descrizione="DeletionDate del .trashinfo (ora locale della macchina, convertita in UTC)"),
    Campo("Nome nel cestino", "testo",
          descrizione="nome con cui il file si trova in Trash/files/ (nome del .trashinfo senza estensione)"),
    Campo("User Name", "testo", ruolo="utente"),
]

CAMPI_RECENT = [
    Campo("Percorso", "testo", ruolo="percorso"),                  # identifica l'hit: per primo
    Campo("Data/ora" + UTC, "data", ruolo="data_evento",
          descrizione="il più utile fra visited/modified/added del segnalibro"),
    Campo("Ultima modifica" + UTC, "data", descrizione="attributo modified del segnalibro"),
    Campo("Aggiunto il" + UTC, "data", descrizione="attributo added del segnalibro"),
    Campo("Applicazione", "testo", ruolo="programma"),
    Campo("Tipo MIME", "testo"),
    Campo("User Name", "testo", ruolo="utente"),
]


def _utente_da_percorso(caso, sorgente_id: int, percorso: Path) -> str | None:
    """Utente ricavato dal percorso della sorgente: home/<u>/… -> <u>, root/… -> "root"."""
    info = caso.info_sorgente(sorgente_id)
    perc = (info["percorso"] if info is not None and info["percorso"] else "") or str(percorso)
    parti = [p for p in perc.replace("\\", "/").split("/") if p]
    low = [p.lower() for p in parti]
    # Il segmento prima di ".local" è la home dell'utente (home/<u>/.local, oppure root/.local).
    if ".local" in low:
        i = low.index(".local")
        if i >= 1:
            return parti[i - 1]
    if "home" in low:
        i = low.index("home")
        if i + 1 < len(parti):
            return parti[i + 1]
    if "root" in low:
        return "root"
    return None


def _data_xbel(valore: str | None):
    """Timestamp di un attributo XBEL: ISO assoluto (con fuso) o, se tutto cifre, epoch Unix."""
    if not valore:
        return None
    v = valore.strip()
    if not v:
        return None
    if v.isdigit():
        return tempo.da_epoch(int(v))
    return tempo.da_iso(v)                      # senza fuso: il testo porta già 'Z' o un offset


def _locale(tag: str) -> str:
    """Nome locale di un tag, senza il prefisso di namespace ({uri}tag -> tag)."""
    return tag.rsplit("}", 1)[-1]


def _valori_trash(percorso: Path, fuso: str | None, utente: str | None) -> dict:
    """Legge un .trashinfo (INI) e restituisce i valori dell'hit."""
    testo = percorso.read_text(encoding="utf-8", errors="replace")
    path_orig = None
    data_elim = None
    for riga in testo.splitlines():
        r = riga.strip()
        if r.startswith("Path="):
            path_orig = urllib.parse.unquote(r[len("Path="):])
        elif r.startswith("DeletionDate="):
            data_elim = tempo.da_iso(r[len("DeletionDate="):].strip(), fuso=fuso)
    nome_cestino = percorso.name
    if nome_cestino.endswith(".trashinfo"):
        nome_cestino = nome_cestino[: -len(".trashinfo")]
    return {
        "Percorso originale": path_orig,
        "Data di eliminazione" + UTC: data_elim,
        "Nome nel cestino": nome_cestino,
        "User Name": utente,
    }


def _valori_bookmark(b: ET.Element, utente: str | None) -> dict:
    """Valori dell'hit per un singolo <bookmark> di recently-used.xbel."""
    href = b.get("href") or ""
    if href.startswith("file://"):
        percorso = urllib.parse.unquote(href[len("file://"):])
    else:
        percorso = urllib.parse.unquote(href) if href else href
    added = _data_xbel(b.get("added"))
    modified = _data_xbel(b.get("modified"))
    visited = _data_xbel(b.get("visited"))
    principale = visited or modified or added         # preferenza: visited, poi modified, poi added

    applicazione = None
    tipo_mime = None
    for elem in b.iter():
        locale = _locale(elem.tag)
        if applicazione is None and locale == "application":
            applicazione = elem.get("name")
        elif tipo_mime is None and locale == "mime-type":
            tipo_mime = elem.get("type")

    return {
        "Percorso": percorso or None,
        "Data/ora" + UTC: principale,
        "Ultima modifica" + UTC: modified,
        "Aggiunto il" + UTC: added,
        "Applicazione": applicazione,
        "Tipo MIME": tipo_mime,
        "User Name": utente,
    }


def elabora(caso, es, file, args):
    t_trash = caso.definisci_tipo("Trash", "Operating System", CAMPI_TRASH, parser="recenti-cestino",
                                  descrizione="File eliminato nel Cestino XDG: percorso originale e data di "
                                              "eliminazione dai metadati .trashinfo")
    t_recent = caso.definisci_tipo("Recent Files", "Operating System", CAMPI_RECENT, parser="recenti-cestino",
                                   descrizione="Documento recente da recently-used.xbel: percorso, date, "
                                               "applicazione e tipo MIME")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        utente = _utente_da_percorso(caso, sorgente_id, percorso)
        nome = percorso.name.lower()
        if nome.endswith(".trashinfo"):
            try:
                es.hit(t_trash, _valori_trash(percorso, caso.fuso, utente), sorgente_id, posizione="file")
            except Exception as e:                    # un .trashinfo illeggibile non ferma gli altri
                es.errore("trashinfo illeggibile", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)
        else:
            try:
                radice = ET.fromstring(percorso.read_bytes())
            except Exception as e:                    # XBEL malformato: nessun hit per questo file
                es.errore("recently-used.xbel illeggibile", sorgente_id=sorgente_id,
                          dove=percorso.name, eccezione=e)
                continue
            indice = 0
            for b in radice.iter():
                if _locale(b.tag) != "bookmark":
                    continue
                try:
                    es.hit(t_recent, _valori_bookmark(b, utente), sorgente_id,
                           posizione="file", scostamento=indice)
                except Exception as e:                # un segnalibro rotto non ferma i successivi
                    es.errore("segnalibro xbel illeggibile", sorgente_id=sorgente_id,
                              dove=f"{percorso.name}, bookmark {indice}", eccezione=e)
                indice += 1


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
