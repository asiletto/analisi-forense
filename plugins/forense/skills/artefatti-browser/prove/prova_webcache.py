# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libesedb-python"]
# ///
"""Prova del parser webcache.py (WebCacheV01.dat, formato ESE di Internet Explorer / Edge Legacy).

    uv run plugins/forense/skills/artefatti-browser/prove/prova_webcache.py

Un database ESE valido non si puo' costruire con struct in modo ragionevole. Qui due livelli di prova, tutti con
dati SINTETICI inventati (URL example.org, nessuna evidenza reale):

1. Le funzioni pure di decodifica (mappatura contenitore->tipo, pulizia URL, FILETIME, stato dell'intestazione).
2. Il corpo di `elabora` con un FINTO `pyesedb` iniettato (classi FintoColonna/FintoRecord/FintoTabella/
   FintoFile/FintoPyesedb), sulla falsariga di prova_srum.py: si costruiscono record sintetici che fanno girare
   la selezione dei contenitori (Container_*), la decodifica dei campi (URL, FILETIME, dimensioni, nomi file),
   l'emissione degli hit e i rami di errore (apertura non riuscita, record illeggibile). Si chiama direttamente
   `webcache.elabora` su un caso temporaneo reale creato con casodb.

Il percorso con la libreria nativa (libesedb) su un WebCacheV01.dat reale si verifica su un caso tenuto fuori dal
repository (vedi esiti dello sviluppo); sull'evidenza di prova il file non e' presente, quindi 0 hit, coerente con
lo strumento di riferimento (0 record di parsing).
"""
import json
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[3] / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))

# Si inietta un FINTO modulo pyesedb in sys.modules PRIMA di importare webcache: cosi' il suo `import pyesedb`
# (riga di modulo) non ha bisogno della libreria nativa. Le singole prove sostituiscono `W.pyesedb` con una
# FintoPyesedb configurata.
_fake_pyesedb = types.ModuleType("pyesedb")
_fake_pyesedb.file = lambda: None          # segnaposto: le prove con mock lo rimpiazzano
sys.modules.setdefault("pyesedb", _fake_pyesedb)

import casodb        # noqa: E402
import webcache as W  # noqa: E402


# --------------------------------------------------------------------------- 1. funzioni pure

def main():
    import pyesedb  # noqa: F401
    print("  pyesedb importa ok")

    assert W.tipo_da_contenitore("MSHist012020") == W.T_DW, "MSHist -> Daily/Weekly"
    assert W.tipo_da_contenitore("History") == W.T_MAIN
    assert W.tipo_da_contenitore("iecompat Content") == W.T_CONTENT
    assert W.tipo_da_contenitore("Cookies") is None
    assert W.tipo_da_contenitore("DNS") is None
    print("  tipo_da_contenitore ok")

    assert W.pulisci_url(b"Visited: utente@http://esempio.org/pagina\x00") == "http://esempio.org/pagina"
    assert W.pulisci_url(b"http://esempio.org/x") == "http://esempio.org/x"
    assert W.pulisci_url(b"iecompat:http://esempio.org/y") == "http://esempio.org/y"
    assert W.pulisci_url(None) is None
    print("  pulisci_url ok")

    # FILETIME: 2020-01-01 00:00:00 UTC = 132223104000000000
    ist = W.filetime(132223104000000000)
    assert ist is not None and "2020-01-01" in str(ist), ist
    assert W.filetime(0) is None and W.filetime(None) is None
    print("  filetime ok")

    # casi limite di filetime e pulisci_url (solo dati sintetici)
    assert W.filetime(struct.pack("<Q", 132223104000000000)) is not None     # 8 byte -> unpack FILETIME
    assert W.filetime(b"\x01\x02") is None                                    # lunghezza diversa da 8
    assert W.filetime(1.5) is None                                            # ne' int ne' bytes
    assert W.pulisci_url("http://example.org/z") == "http://example.org/z"    # gia' stringa (non bytes)
    assert W.pulisci_url(b"") is None                                         # vuoto -> None
    assert W.pulisci_url(b"DOMStore:http://example.org/a") == "http://example.org/a"
    assert W.pulisci_url(b"PrivacIE:\x00resto") is None                       # vuoto dopo prefisso e taglio al NUL
    print("  casi limite ok")

    # stato_database su intestazioni ESE sintetiche (stato a offset 0x34)
    with tempfile.TemporaryDirectory() as d:
        for st, atteso in [(1, "appena creato"), (2, "chiuso"), (3, "NON chiuso"),
                           (4, "conversione"), (5, "riparazione"), (9, "stato 9")]:
            p = Path(d) / f"h{st}.dat"
            buf = bytearray(0x40)
            struct.pack_into("<I", buf, 0x34, st)
            p.write_bytes(bytes(buf))
            assert atteso in W.stato_database(p), (st, W.stato_database(p))
        corto = Path(d) / "corto.dat"
        corto.write_bytes(b"\x00" * 16)                                       # intestazione troppo corta -> stato 0
        assert "stato 0" in W.stato_database(corto)
    print("  stato_database ok")

    print("OK prova_webcache")
    return 0


# --------------------------------------------------------------------------- 2. finti oggetti pyesedb
# Esercitano il corpo di `elabora` senza un vero database ESE. Tutti i dati sono SINTETICI e inventati.

FT = 132223104000000000                       # FILETIME 2020-01-01 00:00:00 UTC
INT_COLS = {"AccessedTime", "ModifiedTime", "ExpiryTime", "AccessCount", "FileSize", "ContainerId"}

# COL_H volutamente senza "ExpiryTime": esercita il ramo "colonna assente" di _int.
COL_H = ["Url", "AccessedTime", "ModifiedTime", "AccessCount"]
COL_C = ["Url", "Filename", "FileSize", "AccessedTime", "ModifiedTime", "ExpiryTime", "AccessCount"]
COL_CONT = ["ContainerId", "Name"]


class FintoColonna:
    def __init__(self, nome):
        self.name = nome


class FintoRecord:
    """Record ESE finto: get_value_data restituisce il grezzo, get_value_data_as_integer l'intero."""
    def __init__(self, nomi, dati, interi, val_rotti=(), int_rotti=()):
        self._nomi = nomi
        self._dati = dati            # nome -> grezzo (bytes/str/None) per get_value_data
        self._interi = interi        # nome -> int per get_value_data_as_integer
        self._val_rotti = set(val_rotti)
        self._int_rotti = set(int_rotti)

    def get_value_data(self, j):
        nome = self._nomi[j]
        if nome in self._val_rotti:
            raise ValueError("valore non leggibile")
        return self._dati.get(nome)

    def get_value_data_as_integer(self, j):
        nome = self._nomi[j]
        if nome in self._int_rotti:
            raise ValueError("intero non leggibile")
        if nome not in self._interi:
            raise ValueError("non e' un intero")
        return self._interi[nome]


class FintoTabella:
    def __init__(self, nome, nomi_colonne, record, rotti=()):
        self.name = nome
        self._nomi = nomi_colonne
        self._colonne = [FintoColonna(n) for n in nomi_colonne]
        self._record = record
        self._rotti = set(rotti)
        self.number_of_columns = len(self._colonne)
        self.number_of_records = len(record)

    def get_column(self, j):
        return self._colonne[j]

    def get_record(self, k):
        if k in self._rotti:                 # record illeggibile: deve finire negli errori senza fermare il resto
            raise ValueError("record illeggibile")
        return self._record[k]


class FintoFile:
    def __init__(self, tabelle, open_rotto=False):
        self._tabelle = tabelle              # dict ordinato nome -> FintoTabella
        self._ordine = list(tabelle.values())
        self._open_rotto = open_rotto
        self.number_of_tables = len(self._ordine)

    def open(self, percorso):
        if self._open_rotto:
            raise OSError("database ESE illeggibile")

    def get_table(self, i):
        return self._ordine[i]

    def get_table_by_name(self, nome):
        return self._tabelle.get(nome)

    def close(self):
        pass


class FintoPyesedb:
    def __init__(self, finto_file):
        self._file = finto_file

    def file(self):
        return self._file


def _rec(nomi, spec):
    """Costruisce un FintoRecord da una spec (dict colonna->valore + chiavi speciali __val_rotti/__int_rotti/__extra)."""
    dati, interi = {}, {}
    for n, v in spec.items():
        if n.startswith("__"):
            continue
        if n in INT_COLS:
            interi[n] = v
        else:
            dati[n] = v
    if spec.get("__extra"):
        dati.update(spec["__extra"])
    return FintoRecord(nomi, dati, interi, spec.get("__val_rotti", ()), spec.get("__int_rotti", ()))


def _tab(nome, nomi, specs, rotti=()):
    return FintoTabella(nome, nomi, [_rec(nomi, s) for s in specs], rotti)


def _caso_nuovo():
    tmp = tempfile.TemporaryDirectory()
    cartella = Path(tmp.name) / "caso"
    casodb.apri(cartella, crea=True).chiudi()
    return tmp, Path(tmp.name), cartella


def _scrivi_webcache(percorso: Path, stato: int = 2) -> None:
    percorso.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray(0x40)
    struct.pack_into("<I", buf, 0x34, stato)
    percorso.write_bytes(bytes(buf))


def _hit_di(caso, artefatto: str) -> list[dict]:
    righe = caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (artefatto,)).fetchall()
    return [json.loads(r[0]) for r in righe]


class ProvaWebcacheConMock(unittest.TestCase):
    """Esercita elabora() con pyesedb mockato (dati sintetici)."""

    def setUp(self):
        self._pyesedb = W.pyesedb

    def tearDown(self):
        W.pyesedb = self._pyesedb

    def _esegui(self, cartella, file, finto_file):
        caso = casodb.apri(cartella)
        W.pyesedb = FintoPyesedb(finto_file)
        args = types.SimpleNamespace(copia_shadow=None)
        with caso.inizia_esecuzione(parser="webcache", versione=W.VERSIONE, ambito="prova") as es:
            W.elabora(caso, es, file, args)
        return caso, es.riepilogo()

    def test_ricco_tutti_i_contenitori(self):
        tmp, base, cartella = _caso_nuovo()
        try:
            dat = base / "WebCacheV01.dat"
            _scrivi_webcache(dat, stato=3)            # "sporco": avviso NON chiuso

            cont_specs = [
                {"ContainerId": 1, "Name": "History".encode("utf-16-le")},
                {"ContainerId": 2, "Name": "MSHist012020".encode("utf-16-le")},
                {"ContainerId": 3, "Name": "Content".encode("utf-16-le")},
                {"ContainerId": 4, "Name": "Cookies".encode("utf-16-le")},     # tipo None -> saltato nel ciclo
                {"ContainerId": 5, "Name": "PlainName"},                       # Name non bytes -> ramo else
                {"Name": "Senza id".encode("utf-16-le")},                      # ContainerId assente -> cid None
                {"ContainerId": 7, "Name": "Weekly History".encode("utf-16-le")},
            ]
            specs_1 = [
                {"Url": b"Visited: mario@http://example.org/pagina\x00",
                 "AccessedTime": FT, "ModifiedTime": FT, "AccessCount": 5},
                {"Url": b"\x00"},                         # URL vuoto dopo la pulizia -> _riga esce
                {"Url": b"http://example.org/rotto"},     # record illeggibile (indice 2)
            ]
            specs_2 = [
                # AccessedTime: get_value_data_as_integer fallisce -> ripiego int.from_bytes sui grezzi
                {"Url": b"http://example.org/dw", "ModifiedTime": FT, "AccessCount": 2,
                 "__int_rotti": ("AccessedTime",), "__extra": {"AccessedTime": struct.pack("<Q", FT)}},
            ]
            specs_3 = [
                {"Url": b"http://example.org/img.png", "Filename": b"img.png\x00coda", "FileSize": 2048,
                 "AccessedTime": FT, "ModifiedTime": FT, "ExpiryTime": FT, "AccessCount": 3},
                {"Url": b"http://example.org/x", "FileSize": 10,
                 "__val_rotti": ("Filename",)},           # Filename illeggibile -> File Name assente, hit comunque
            ]
            specs_7 = [{"AccessCount": 1}]                # tabella senza colonna Url -> _val(Url) colonna assente

            tabelle = {
                "Containers": _tab("Containers", COL_CONT, cont_specs),
                "Container_1": _tab("Container_1", COL_H, specs_1, rotti=(2,)),
                "Container_2": _tab("Container_2", COL_H, specs_2),
                "Container_3": _tab("Container_3", COL_C, specs_3),
                "Container_4": _tab("Container_4", COL_H, []),                 # Cookies -> saltato
                "Container_7": _tab("Container_7", ["AccessCount"], specs_7),  # Weekly -> DW, ma senza Url
                "Container_abc": _tab("Container_abc", COL_H, []),             # id non intero -> continue
                "Container_9": _tab("Container_9", COL_H, []),                 # id senza contenitore noto -> None
            }
            caso, rip = self._esegui(cartella, [dat], FintoFile(tabelle))

            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 4)                 # Main 1 + DW 1 + Content 2
            self.assertGreaterEqual(rip["n_errori"], 1)       # il record illeggibile di Container_1
            self.assertGreaterEqual(rip["n_avvisi"], 1)       # database NON chiuso

            main = _hit_di(caso, W.T_MAIN)
            self.assertEqual(len(main), 1)
            self.assertEqual(main[0]["URL"], "http://example.org/pagina")   # prefisso "Visited: " e "utente@" tolti
            self.assertEqual(main[0]["Access Count"], 5)
            self.assertEqual(main[0]["Container"], "History")

            dw = _hit_di(caso, W.T_DW)
            self.assertEqual(len(dw), 1)
            self.assertEqual(dw[0]["URL"], "http://example.org/dw")
            self.assertEqual(dw[0]["Container"], "MSHist012020")

            content = _hit_di(caso, W.T_CONTENT)
            self.assertEqual(len(content), 2)
            self.assertTrue(any(h.get("File Name") == "img.png" and h.get("File Size (Bytes)") == 2048
                                for h in content))
            self.assertTrue(any(h.get("File Size (Bytes)") == 10 and "File Name" not in h for h in content))
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_apertura_non_riuscita(self):
        tmp, base, cartella = _caso_nuovo()
        try:
            dat = base / "WebCacheV01.dat"
            _scrivi_webcache(dat, stato=2)
            caso, rip = self._esegui(cartella, [dat], FintoFile({}, open_rotto=True))
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 0)
            self.assertGreaterEqual(rip["n_errori"], 1)       # apertura del database ESE non riuscita
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_nessun_webcache(self):
        tmp, base, cartella = _caso_nuovo()
        try:
            altro = base / "altro.dat"
            altro.write_bytes(b"non pertinente")
            caso, rip = self._esegui(cartella, [altro], FintoFile({}))
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 0)
            self.assertIn("nessun WebCacheV01.dat", rip["nota"] or "")
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_senza_tabella_contenitori_e_stato_illeggibile(self):
        tmp, base, cartella = _caso_nuovo()
        try:
            # file NON scritto su disco: stato_database solleva -> ramo except (avviso di stato saltato)
            dat = base / "estratti" / "WebCacheV01.dat"
            # nessuna tabella "Containers": _leggi_contenitori torna vuoto; Container_1 resta senza tipo -> 0 hit
            tabelle = {"Container_1": _tab("Container_1", COL_H,
                                           [{"Url": b"http://example.org/a", "AccessCount": 1}])}
            caso, rip = self._esegui(cartella, [dat], FintoFile(tabelle))
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 0)
            caso.chiudi()
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    if main() != 0:
        sys.exit(1)
    unittest.main(verbosity=1)
