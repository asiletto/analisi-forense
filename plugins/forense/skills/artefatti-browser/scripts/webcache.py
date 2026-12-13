# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libesedb-python"]
# ///
"""Parser di WebCacheV01.dat (database ESE di Internet Explorer / Edge Legacy).

    uv run webcache.py --caso CASO --ingresso CASO/estratti/P3

Legge i contenitori di WebCacheV01.dat (Users/<u>/AppData/Local/Microsoft/Windows/WebCache/): cronologia
(History, MSHist...), contenuti della cache (Content) e, se presenti, aperture di file locali (file:///).
Un hit per riga delle tabelle Container_<N>, con il nome del contenitore che decide il tipo. Date FILETIME/UTC.

Il database ESE viene aperto in SOLA LETTURA e NON si applicano i log di recupero (V01.log/V01res*): se
l'intestazione risulta "non chiuso", lo stato viene dichiarato in un avviso (le ultime transazioni potrebbero
mancare). Il file WebCacheV01.dat e' un database (non un eseguibile), quindi e' ammesso all'estrazione come
SRUDB.dat; se non e' presente sul volume il parser non produce nulla.

Tipi prodotti (nomi dello strumento di riferimento): "Edge/Internet Explorer 10-11 Main History", "Edge/Internet Explorer 10-11
Daily/Weekly History", "Edge/Internet Explorer 10-11 Content".
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

import pyesedb                # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

T_MAIN = "Edge/Internet Explorer 10-11 Main History"
T_DW = "Edge/Internet Explorer 10-11 Daily/Weekly History"
T_CONTENT = "Edge/Internet Explorer 10-11 Content"


def campi_history():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("Accessed Date" + UTC, "data", ruolo="data_accesso"),
            Campo("Modified Date" + UTC, "data", ruolo="data_modifica"),
            Campo("Expiry Date" + UTC, "data", descrizione="scadenza della voce"),
            Campo("Access Count", "intero", ruolo="conteggio"),
            Campo("Container", "testo", in_impronta=False, descrizione="nome del contenitore (campo nostro)")]


def campi_content():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("File Name", "testo", ruolo="nome_file"),
            Campo("File Size (Bytes)", "intero", ruolo="dimensione"),
            Campo("Accessed Date" + UTC, "data", ruolo="data_accesso"),
            Campo("Modified Date" + UTC, "data", ruolo="data_modifica"),
            Campo("Expiry Date" + UTC, "data"),
            Campo("Access Count", "intero", ruolo="conteggio"),
            Campo("Container", "testo", in_impronta=False, descrizione="nome del contenitore (campo nostro)")]


def tipo_da_contenitore(nome: str) -> str | None:
    """Dal nome del contenitore WebCache al tipo di artefatto; None se da ignorare (Cookies, DNS, iedownload...)."""
    n = (nome or "").lower()
    if n.startswith("mshist") or "daily" in n or "weekly" in n:
        return T_DW
    if "history" in n:
        return T_MAIN
    if "content" in n:
        return T_CONTENT
    return None


def filetime(b):
    """FILETIME da un valore ESE (int o 8 byte) -> tempo.Istante."""
    if b is None:
        return None
    if isinstance(b, int):
        return tempo.da_filetime(b)
    if isinstance(b, (bytes, bytearray)) and len(b) == 8:
        return tempo.da_filetime(struct.unpack("<Q", b)[0])
    return None


def pulisci_url(b) -> str | None:
    if b is None:
        return None
    s = b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)
    s = s.split("\x00")[0].strip()
    for pref in ("Visited: ", "iecompat:", "iedownload:", "DOMStore:", "PrivacIE:"):
        if s.startswith(pref):
            s = s[len(pref):]
    if "@" in s[:64] and "://" in s:                      # "utente@http://..." -> "http://..."
        s = s.split("@", 1)[1]
    return s or None


def _mappa_colonne(t) -> dict[str, int]:
    return {t.get_column(j).name: j for j in range(t.number_of_columns)}


def _val(r, cols, nome):
    j = cols.get(nome)
    if j is None:
        return None
    try:
        return r.get_value_data(j)
    except Exception:
        return None


def _int(r, cols, nome):
    j = cols.get(nome)
    if j is None:
        return None
    try:
        return r.get_value_data_as_integer(j)
    except Exception:
        d = _val(r, cols, nome)
        return int.from_bytes(d, "little") if d else None


def stato_database(percorso: Path) -> str:
    with open(percorso, "rb") as f:
        testa = f.read(0x40)
    stato = struct.unpack_from("<I", testa, 0x34)[0] if len(testa) >= 0x38 else 0
    return {1: "appena creato", 2: "chiuso correttamente", 3: "NON chiuso (stato sporco): log di recupero non applicati",
            4: "in conversione", 5: "in riparazione"}.get(stato, f"stato {stato}")


def elabora(caso, es, file, args):
    tipi = {}
    for nome, campi in ((T_MAIN, campi_history()), (T_DW, campi_history()), (T_CONTENT, campi_content())):
        tipi[nome] = caso.definisci_tipo(nome, "Web Related", campi, parser="webcache",
                                         descrizione="Internet Explorer / Edge Legacy (WebCacheV01.dat, ESE)")
    banche = [f for f in file if f.name.lower() == "webcachev01.dat"]
    if not banche:
        es.nota = "nessun WebCacheV01.dat (database non presente sul volume)"
        return
    for percorso in banche:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            es.avviso(f"stato ESE: {stato_database(percorso)}; log di recupero non applicati", sorgente_id=sid, dove=percorso.name)
        except Exception:
            pass
        try:
            f = pyesedb.file()
            f.open(str(percorso))
        except Exception as e:
            es.errore("apertura del database ESE non riuscita", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        try:
            contenitori = _leggi_contenitori(f)
            for i in range(f.number_of_tables):
                t = f.get_table(i)
                nome_t = t.name
                if not nome_t.startswith("Container_"):
                    continue
                try:
                    cid = int(nome_t.split("_", 1)[1])
                except ValueError:
                    continue
                nome_cont = contenitori.get(cid, nome_t)
                tipo_nome = tipo_da_contenitore(nome_cont)
                if tipo_nome is None:
                    continue
                cols = _mappa_colonne(t)
                for k in range(t.number_of_records):
                    try:
                        _riga(es, tipi[tipo_nome], tipo_nome, t.get_record(k), cols, nome_cont, sid, nome_t, k)
                    except Exception as e:
                        es.errore("riga non letta", sorgente_id=sid, dove=f"{nome_t}[{k}]", eccezione=e)
        finally:
            f.close()


def _leggi_contenitori(f) -> dict[int, str]:
    out = {}
    t = f.get_table_by_name("Containers")
    if t is None:
        return out
    cols = _mappa_colonne(t)
    for k in range(t.number_of_records):
        r = t.get_record(k)
        cid = _int(r, cols, "ContainerId")
        nome = _val(r, cols, "Name")
        if cid is not None:
            out[cid] = (nome.decode("utf-16-le", "replace").rstrip("\x00") if isinstance(nome, (bytes, bytearray)) else (nome or ""))
    return out


def _riga(es, tipo, tipo_nome, r, cols, nome_cont, sid, nome_t, k):
    url = pulisci_url(_val(r, cols, "Url"))
    if not url:
        return
    base = {"URL": url, "Container": nome_cont,
            "Accessed Date" + UTC: filetime(_int(r, cols, "AccessedTime")),
            "Modified Date" + UTC: filetime(_int(r, cols, "ModifiedTime")),
            "Expiry Date" + UTC: filetime(_int(r, cols, "ExpiryTime")),
            "Access Count": _int(r, cols, "AccessCount")}
    if tipo_nome == T_CONTENT:
        fn = _val(r, cols, "Filename")
        base["File Name"] = fn.decode("utf-8", "replace").split("\x00")[0] if isinstance(fn, (bytes, bytearray)) else fn
        base["File Size (Bytes)"] = _int(r, cols, "FileSize")
    es.hit(tipo, base, sid, posizione="tabella_riga", valore_posizione=f"{nome_t}[{k}]", scostamento=k)


if __name__ == "__main__":
    parser_comune.avvia(__file__, elabora, VERSIONE)
