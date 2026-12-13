# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Parser degli Shellbags (BagMRU e Bags) negli hive per utente.

    uv run shellbags.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge `BagMRU` e `Bags` di `UsrClass.dat` (`Local Settings\\Software\\Microsoft\\Windows\\Shell` e
`ShellNoRoam`, anche `Wow6432Node`) e di `NTUSER.DAT` (`Software\\Microsoft\\Windows\\Shell` e `ShellNoRoam`).
Un hit per nodo di BagMRU (chiave numerica), cioè per cartella ricordata da Esplora file. Ogni hit porta
`Utente` e `SID`. Tipo prodotto: "Shellbags". I log di transazione si trattano come in `registro_utente.py`.

Decodifica degli elementi shell in `lib/shellitem.py` (nome lungo dal blocco 0xBEEF0004, date FAT, riferimento MFT).

Date in ora locale nella fonte: NESSUNA, nonostante i nomi dei campi. I campi "Modified/Last Access/Created
Date/Time - Local Time" (nomi dello strumento di riferimento) contengono le date FAT dell'elemento shell, che su NTFS sono UTC
(verificato confrontandole con $STANDARD_INFORMATION delle stesse cartelle: stesso istante, 0-2 s di
arrotondamento FAT). Qui sono salvate come date UTC senza alcuna conversione di fuso; risoluzione 2 s.

Prima/ultima interazione (stessa regola osservata nello strumento di riferimento): "Last Interaction" = data di ultima scrittura
della chiave GENITORE se il nodo è il primo nell'MRUListEx del genitore (la chiave genitore cambia quando
l'elenco dei figli si riordina, cioè quando il figlio in testa viene visitato); "First Interaction" = data
di ultima scrittura della chiave del nodo se non ha figli e non è una cartella radice (una foglia non cambia
dopo la creazione, se non per le visite). Sono stime, non campi della fonte: le tre date di scrittura chiave sono anche salvate a parte
("Scrittura chiave BagMRU/genitore/Bags - UTC").

Percorso ("Path"): nome della cartella radice (GUID noto, "My Computer", ...) seguito da ":" e dai nomi
della catena, ciascuno chiuso da "\\". Lo strumento di riferimento scrive "My Computer:" e "Unrecognized System Folder:" ma omette
la radice per le cartelle note (Downloads, Documents, Desktop…): da noi c'è sempre.
"Mode": da `Bags\\<NodeSlot>\\Shell\\<GUID>\\Mode` (poi ComDlg): 1 Icons, 2 Small Icons, 3 List, 4 Details,
5 Thumbnails, 6 Tiles, 7 Thumbstrip, 8 Content.
Non letti: le Bags senza BagMRU corrispondente (impostazioni di vista di cartelle non più nell'albero).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                        # noqa: E402
import parser_comune                 # noqa: E402
import tempo                         # noqa: E402
from casodb import Campo             # noqa: E402
import registro as rc              # noqa: E402
import shellitem as si            # noqa: E402

VERSIONE = "1.0"
MODI = {1: "Icons", 2: "Small Icons", 3: "List", 4: "Details", 5: "Thumbnails", 6: "Tiles", 7: "Thumbstrip", 8: "Content"}

CAMPI = [
    Campo("Path", "testo", ruolo="percorso"),
    Campo("First Interaction Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
    Campo("Last Interaction Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_evento"),
    Campo("Mode", "testo"),
    Campo("Modified Date/Time - Local Time", "data", ruolo="data_modifica",
          descrizione="Data FAT dell'elemento: in realtà UTC (non ora locale), risoluzione 2 s"),
    Campo("Last Access Date/Time - Local Time", "data", ruolo="data_accesso",
          descrizione="Data FAT dell'elemento: in realtà UTC (non ora locale), risoluzione 2 s"),
    Campo("Created Date/Time - Local Time (yyyy-mm-dd)", "data", ruolo="data_creazione",
          descrizione="Data FAT dell'elemento: in realtà UTC (non ora locale), risoluzione 2 s"),
    Campo("MFT Record Number", "intero"),
    Campo("_bagmrupath", "testo", ruolo="chiave_registro"),
    Campo("Utente", "testo", ruolo="utente"),
    Campo("SID", "testo", ruolo="sid"),
    Campo("Hive", "testo"),
    Campo("Tipo di elemento", "testo"),
    Campo("Sequenza MFT", "intero"),
    Campo("Scrittura chiave BagMRU - UTC", "data"),
    Campo("Scrittura chiave genitore - UTC", "data"),
    Campo("Scrittura chiave Bags - UTC", "data"),
    Campo("NodeSlot", "intero"),
]

RADICI_BAGMRU = {
    "UsrClass": [r"\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
                 r"\Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
                 r"\Wow6432Node\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
                 r"\Wow6432Node\Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU"],
    "NTUSER": [r"\Software\Microsoft\Windows\Shell\BagMRU", r"\Software\Microsoft\Windows\ShellNoRoam\BagMRU"],
}


def segmento(el: dict) -> str:
    """Il pezzo di percorso di un elemento non radice: nome seguito da `\\` se è una cartella/volume."""
    nome = si.nome_per_percorso(el)
    if el["tipo"] == "file" or nome.endswith("\\"):
        return nome
    return nome + "\\"


def percorso_bag(elementi: list[dict]) -> str | None:
    """`<radice>:<catena>` per una catena di elementi decodificati (il primo è la cartella radice)."""
    if not elementi:
        return None
    radice = elementi[0]
    if radice["tipo"] in ("radice", "guid"):
        etichetta = radice["nome"] or "Unrecognized System Folder"
        return etichetta + ":" + "".join(segmento(e) for e in elementi[1:])
    return "".join(segmento(e) for e in elementi)


def _utc(d):
    """datetime FAT (da leggere come UTC) -> Istante."""
    return tempo.da_datetime(d) if d is not None else None


def _ft(k):
    return tempo.da_filetime(k.header.last_modified)


class Visita:
    def __init__(self, hive, prof, emetti, errore, base):
        self.h, self.p, self.emetti, self.errore, self.base = hive, prof, emetti, errore, base
        self.bags = rc.prendi_chiave(hive, base.rsplit("\\", 1)[0] + "\\Bags")
        self.rel = base.lstrip("\\")

    def modo_e_data(self, slot):
        if self.bags is None or slot is None:
            return None, None
        bk = rc.sottochiave(self.bags, str(slot))
        if bk is None:
            return None, None
        modo = None
        for sezione in ("Shell", "ComDlg"):
            s = rc.sottochiave(bk, sezione)
            if s is None:
                continue
            for g in s.iter_subkeys():
                m = rc.valori(g).get("Mode", (None,))[0]
                if isinstance(m, int):
                    modo = MODI.get(m, f"Sconosciuto ({m})")
                    break
            if modo:
                break
        return modo, _ft(bk)

    def cammina(self, chiave, percorso_chiave, elementi, genitore_testa):
        vals = rc.valori(chiave)
        ordine = rc.ordine_mru(vals)
        testa = str(ordine[0]) if ordine else None
        for s in chiave.iter_subkeys():
            try:
                raw = rc.come_bytes(vals.get(s.name, (b"",))[0])
                el = si.decodifica(raw)
                catena = elementi + [el]
                sv = rc.valori(s)
                slot = sv.get("NodeSlot", (None,))[0]
                slot = slot if isinstance(slot, int) else None
                modo, data_bag = self.modo_e_data(slot)
                foglia = next(iter(s.iter_subkeys()), None) is None
                chiave_nome = f"{percorso_chiave}\\{s.name}"
                v = {
                    "Path": percorso_bag(catena) if el["tipo"] != "sconosciuto" or el["nome"] else None,
                    "First Interaction Date/Time - UTC (yyyy-mm-dd)": _ft(s) if foglia and el["tipo"] not in ("radice", "guid") else None,
                    "Last Interaction Date/Time - UTC (yyyy-mm-dd)": _ft(chiave) if s.name == testa else None,
                    "Mode": modo,
                    "Modified Date/Time - Local Time": _utc(el.get("modifica")),
                    "Last Access Date/Time - Local Time": _utc(el.get("accesso")),
                    "Created Date/Time - Local Time (yyyy-mm-dd)": _utc(el.get("creazione")),
                    "MFT Record Number": el.get("mft"),
                    "_bagmrupath": chiave_nome,
                    "Utente": self.p.utente, "SID": self.p.sid, "Hive": self.p.hive,
                    "Tipo di elemento": el["tipo"], "Sequenza MFT": el.get("sequenza"),
                    "Scrittura chiave BagMRU - UTC": _ft(s), "Scrittura chiave genitore - UTC": _ft(chiave),
                    "Scrittura chiave Bags - UTC": data_bag, "NodeSlot": slot,
                }
                self.emetti(v, chiave_nome)
                self.cammina(s, chiave_nome, catena, s.name == testa)
            except casodb.ErroreCaso:
                raise
            except Exception as e:                       # un nodo illeggibile non ferma gli altri
                self.errore("nodo BagMRU illeggibile", f"{percorso_chiave}\\{s.name}", e)


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Shellbags", "Operating System", CAMPI, parser="shellbags",
                               descrizione="Cartelle visualizzate in Esplora file (BagMRU/Bags di UsrClass.dat e NTUSER.DAT)")
    aperti, per_utente = [], {}
    for percorso in file:
        sid = caso.sorgente_da_file(percorso)
        prof = rc.riconosci(rc.percorso_volume(caso, percorso))
        if prof is None:
            continue
        es.conta_ingresso()
        try:
            hive, info = rc.apri_hive(percorso)
        except Exception as e:                           # hive illeggibile: gli altri proseguono
            es.errore("hive illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        prof.sid = prof.sid or rc.sid_dall_hive(hive)
        if prof.sid:
            per_utente.setdefault(prof.utente.lower(), prof.sid)
        aperti.append((percorso, sid, prof, hive, info))
    for percorso, sid, prof, hive, info in aperti:
        prof.sid = prof.sid or per_utente.get(prof.utente.lower())
        if info["voci_applicate"]:
            es.avviso(f"log di transazione applicati in memoria: {info['voci_applicate']} voci, {info['pagine']} pagine",
                      sorgente_id=sid, dove=percorso.name)
        elif info["log_trovati"]:
            es.avviso("log di transazione presenti ma senza voci più nuove dell'hive: non applicati",
                      sorgente_id=sid, dove=percorso.name)

        def emetti(valori, chiave, _sid=sid):
            es.hit(tipo, valori, _sid, posizione="chiave_registro", valore_posizione=chiave)

        def errore(msg, dove, e, _sid=sid, _n=percorso.name):
            es.errore(msg, sorgente_id=_sid, dove=f"{_n} {dove}", eccezione=e)

        for base in RADICI_BAGMRU[prof.hive]:
            radice = rc.prendi_chiave(hive, base)
            if radice is None:
                continue
            try:
                Visita(hive, prof, emetti, errore, base).cammina(radice, base.lstrip("\\"), [], True)
            except casodb.ErroreCaso:
                raise
            except Exception as e:                       # albero illeggibile: gli altri hive proseguono
                es.errore("BagMRU illeggibile", sorgente_id=sid, dove=f"{percorso.name} {base}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
