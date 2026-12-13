# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libesedb-python", "regipy>=6"]
# ///
"""Prova del parser SRUM.

    uv run plugins/forense/skills/artefatti-windows/prove/prova_srum.py

Un database ESE valido non si puo' costruire con struct in modo ragionevole: le decodifiche (SID, data OLE,
segnaposto 0x2A, tipo di interfaccia) si provano sulle funzioni pure con dati inventati; la riga di comando
si prova su un file .dat rotto, che deve finire negli errori senza far fallire il parser. La prova sul database
reale sta fuori dal repository (vedi esiti dello sviluppo).
"""
import importlib.util
import struct
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

spec = importlib.util.spec_from_file_location("srum", nc.SCRIPTS / "srum.py")
srum = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srum)


class FintoRecord:
    def __init__(self, dati):
        self.dati = dati

    def get_value_data(self, j):
        return self.dati[j]

    def get_value_data_as_integer(self, j):
        return int.from_bytes(self.dati[j], "little", signed=True)


class ProvaSrum(unittest.TestCase):
    def test_sid(self):
        blob = bytes([1, 5]) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in (21, 1000, 2000, 3000, 1001))
        self.assertEqual(srum.sid_da_blob(blob), "S-1-5-21-1000-2000-3000-1001")
        self.assertIsNone(srum.sid_da_blob(b"\x02\x01"))

    def test_data_ole(self):
        # 2020-01-01T12:00:00Z = 43831.5 giorni dal 1899-12-30
        self.assertEqual(srum.data_ole_bytes(struct.pack("<d", 43831.5)).iso, "2020-01-01T12:00:00.000000Z")
        self.assertIsNone(srum.data_ole_bytes(struct.pack("<d", 0.0)))
        self.assertIsNone(srum.data_ole_bytes(b""))

    def test_segnaposto_e_interi(self):
        self.assertIsNone(srum.valore(FintoRecord([b"\x2a" * 4]), 0, 4))
        self.assertEqual(srum.valore(FintoRecord([struct.pack("<q", 123456789012)]), 0, 15), 123456789012)
        self.assertIsNone(srum.valore(FintoRecord([None]), 0, 4))

    def test_tipi_interfaccia(self):
        luid = 71 << 48
        self.assertEqual(srum.TIPI_INTERFACCIA[(luid >> 48) & 0xFFFF], "Wi-Fi")

    def test_database_rotto_negli_errori(self):
        tmp, base, cartella = nc.caso_nuovo()
        with tmp:
            nc.scrivi(base / "ingresso", "Windows/System32/sru/SRUDB.dat", b"questo non e' un database ESE" * 100)
            p, r = nc.lancia("srum.py", cartella, base / "ingresso")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual((r["stato"], r["n_hit"], r["n_errori"]), ("riuscita", 0, 1))


# ---------------------------------------------------------------------------
# Finti oggetti per esercitare il corpo del parser (apertura ESE, tabelle, record)
# senza un vero database ESE: si mockano `srum.pyesedb` e `srum.RegistryHive`
# (che srum importa alle righe 53-54) e si chiama direttamente `srum.elabora`.
# Tutti i dati sono SINTETICI e inventati.
# ---------------------------------------------------------------------------

INTERI = (2, 3, 4, 5, 14, 15, 17)         # tipi di colonna ESE che srum.valore legge come interi
SEGNAPOSTO = object()                       # byte 0x2A ripetuti: valore non impostato di SRUM
FT_2020 = 132223104000000000                # FILETIME circa 2020 (100 ns dal 1601)
OLE_2020 = 43831.5                          # data OLE: 2020-01-01T12:00:00Z
SID_BLOB = bytes([1, 5]) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in (21, 1000, 2000, 3000, 1001))
SID_STR = "S-1-5-21-1000-2000-3000-1001"


def _raw(valore, tipo):
    """Impacchetta un valore Python come lo restituirebbe get_value_data() di libesedb."""
    if valore is None:
        return None
    if valore is SEGNAPOSTO:
        return b"\x2a" * 8
    if tipo in INTERI:
        return struct.pack("<q", int(valore))
    if tipo == 7:                            # double (data OLE)
        return struct.pack("<d", float(valore))
    if isinstance(valore, str):
        return valore.encode("utf-16-le")
    return bytes(valore)


class FintoColonna:
    def __init__(self, nome, tipo):
        self.name = nome
        self.type = tipo


class FintoRecordTabella:
    def __init__(self, raws, interi_rotti=()):
        self.raws = raws
        self.interi_rotti = set(interi_rotti)

    def get_value_data(self, j):
        return self.raws[j]

    def get_value_data_as_integer(self, j):
        if j in self.interi_rotti:           # forza il ramo di ripiego int.from_bytes in srum.valore
            raise ValueError("intero non leggibile")
        d = self.raws[j]
        if d is None:
            raise ValueError("nessun dato")
        return int.from_bytes(d, "little", signed=True)


class FintoTabella:
    def __init__(self, colonne, righe, rotte=()):
        self._colonne = [FintoColonna(n, t) for n, t in colonne]
        self._righe = righe
        self._rotte = set(rotte)
        self.number_of_columns = len(self._colonne)
        self.number_of_records = len(righe)

    def get_column(self, j):
        return self._colonne[j]

    def get_record(self, i):
        if i in self._rotte:                 # record illeggibile: deve finire negli errori senza fermare il resto
            raise ValueError("record illeggibile")
        return self._righe[i]


def _tab(colonne, righe, rotte=(), interi=None):
    nomi = [n for n, _ in colonne]
    tipi = {n: t for n, t in colonne}
    interi = interi or {}
    costruite = []
    for idx, d in enumerate(righe):
        raws = [_raw(d.get(n), tipi[n]) for n in nomi]
        rotti_idx = [nomi.index(c) for c in interi.get(idx, ())]
        costruite.append(FintoRecordTabella(raws, rotti_idx))
    return FintoTabella(colonne, costruite, rotte)


class FintoFile:
    def __init__(self, tabelle, open_rotto=False):
        self._tabelle = tabelle
        self._open_rotto = open_rotto

    def open(self, percorso):
        if self._open_rotto:
            raise OSError("database ESE illeggibile")

    def get_table_by_name(self, nome):
        return self._tabelle.get(nome)

    def close(self):
        pass


class FintoPyesedb:
    def __init__(self, finto_file):
        self._file = finto_file

    def file(self):
        return self._file


class FintoValore:
    def __init__(self, nome, valore):
        self.name = nome
        self.value = valore


class FintoSottochiave:
    def __init__(self, nome, valori):
        self.name = nome
        self._valori = valori

    def iter_values(self):
        return iter(self._valori)


class FintoChiave:
    def __init__(self, sottochiavi):
        self._s = sottochiavi

    def iter_subkeys(self):
        return iter(self._s)


class HiveOk:
    """RegistryHive finto: ProfileList e NetworkList popolati (con righe da scartare)."""
    def __init__(self, percorso):
        pass

    def get_key(self, percorso):
        if "ProfileList" in percorso:
            return FintoChiave([
                FintoSottochiave(SID_STR, [FintoValore("ProfileImagePath", "C:\\Users\\mario")]),
                FintoSottochiave("S-1-5-18", [FintoValore("ProfileImagePath", 123)]),   # non str: scartata
            ])
        if "NetworkList" in percorso:
            return FintoChiave([
                FintoSottochiave("{p1}", [FintoValore("ProfileName", "Rete-Prova"), FintoValore("NameType", 71)]),
                FintoSottochiave("{p2}", [FintoValore("NameType", 6)]),                 # senza ProfileName: scartata
            ])
        raise KeyError(percorso)


class HiveRotta:
    """RegistryHive finto che non si apre: esercita l'errore 'hive SOFTWARE illeggibile'."""
    def __init__(self, percorso):
        raise OSError("hive SOFTWARE illeggibile")


class HiveChiaviRotte:
    """RegistryHive finto che si apre ma non ha le chiavi: esercita i due except interni."""
    def __init__(self, percorso):
        pass

    def get_key(self, percorso):
        raise KeyError("chiave assente")


COLS = {
    "rete": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
             ("BytesSent", 15), ("BytesRecvd", 15), ("InterfaceLuid", 15),
             ("L2ProfileId", 4), ("L2ProfileFlags", 4), ("WakeCount", 4)],
    "conn": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
             ("ConnectedTime", 15), ("InterfaceLuid", 15), ("L2ProfileId", 4),
             ("L2ProfileFlags", 4), ("ConnectStartTime", 15)],
    "app": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
            ("ForegroundCycleTime", 15), ("BackgroundCycleTime", 15), ("FaceTime", 15),
            ("ForegroundBytesRead", 15)],
    "energia": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
                ("EventTimestamp", 15), ("ChargeLevel", 4), ("CycleCount", 4), ("DesignedCapacity", 4)],
    "timeline": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
                 ("EndTime", 15), ("DurationMS", 4), ("InFocusS", 4), ("Flags", 4)],
    "vfu": [("AutoIncId", 4), ("TimeStamp", 7), ("AppId", 4), ("UserId", 4),
            ("StartTime", 15), ("EndTime", 15), ("Usage", 9), ("Flags", 4)],
}

IDMAP = [
    {"tipo": 3, "idx": 1001, "blob": SID_BLOB},                              # SID binario valido
    {"tipo": 0, "idx": 1002, "blob": "\\Device\\HarddiskVolume2\\App.exe"},  # testo UTF-16
    {"tipo": 3, "idx": 1003, "blob": b"\x02\x01\x00"},                       # SID malformato -> hex
    {"tipo": 0, "idx": 1004, "blob": None},                                  # vuoto -> ""
]


def _righe():
    return {
        "rete": [
            {"AutoIncId": 1, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "BytesSent": 1000, "BytesRecvd": 2000, "InterfaceLuid": (71 << 48) | 1,
             "L2ProfileId": 5, "L2ProfileFlags": 0, "WakeCount": 3},
            {"AutoIncId": 2, "TimeStamp": OLE_2020, "AppId": 1003, "UserId": 1004,
             "BytesSent": 10, "BytesRecvd": 20, "InterfaceLuid": (200 << 48) | 1,
             "L2ProfileId": 0, "L2ProfileFlags": 0, "WakeCount": 0},
        ],
        "conn": [
            {"AutoIncId": 10, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "ConnectedTime": 600, "InterfaceLuid": (6 << 48) | 2, "L2ProfileId": 7,
             "L2ProfileFlags": 1, "ConnectStartTime": FT_2020},
        ],
        "app": [
            {"AutoIncId": 20, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "ForegroundCycleTime": 111, "BackgroundCycleTime": 222, "FaceTime": SEGNAPOSTO,
             "ForegroundBytesRead": 333},
        ],
        "energia": [
            {"AutoIncId": 30, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "EventTimestamp": FT_2020, "ChargeLevel": 90, "CycleCount": 5, "DesignedCapacity": 50000},
        ],
        "timeline": [
            {"AutoIncId": 40, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "EndTime": FT_2020, "DurationMS": 1000, "InFocusS": 60, "Flags": 1},
        ],
        "vfu": [
            {"AutoIncId": 50, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001,
             "StartTime": FT_2020, "EndTime": FT_2020, "Usage": b"\x00" * 16, "Flags": 2},
        ],
    }


def _finto_file(righe_per_genere, vuote=(), assenti=(), rotte_rete=(), interi_rete=None,
                idmap=IDMAP, idmap_rotta=False, open_rotto=False):
    """Costruisce un FintoFile a partire dall'elenco reale srum.TABELLE."""
    tabelle = {}
    for guid, _nome, _campi, _colonne, genere in srum.TABELLE:
        if genere in assenti:
            tabelle[guid] = None
        elif genere in vuote:
            tabelle[guid] = FintoTabella(COLS[genere], [])
        elif genere in righe_per_genere:
            rotte = rotte_rete if genere == "rete" else ()
            interi = interi_rete if genere == "rete" else None
            tabelle[guid] = _tab(COLS[genere], righe_per_genere[genere], rotte, interi)
        else:
            tabelle[guid] = None
    if idmap is not None:
        tabelle["SruDbIdMapTable"] = _tab([("tipo", 4), ("idx", 4), ("blob", 9)], idmap,
                                          (0,) if idmap_rotta else ())
    return FintoFile(tabelle, open_rotto)


def _scrivi_srudb(percorso: Path, stato: int = 3) -> None:
    """Scrive un finto SRUDB.dat con solo l'intestazione ESE (stato a offset 0x34)."""
    percorso.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray(0x40)
    struct.pack_into("<I", buf, 0x34, stato)
    percorso.write_bytes(bytes(buf))


class ProvaSrumConMock(unittest.TestCase):
    """Esercita elabora() con pyesedb e RegistryHive mockati (dati sintetici)."""

    def setUp(self):
        self._pyesedb = srum.pyesedb
        self._hive = srum.RegistryHive

    def tearDown(self):
        srum.pyesedb = self._pyesedb
        srum.RegistryHive = self._hive

    def _elabora(self, cartella, srudb, finto_file, hive, ausiliari):
        srum.pyesedb = FintoPyesedb(finto_file)
        srum.RegistryHive = hive
        caso = casodb.apri(cartella)
        args = types.SimpleNamespace(ausiliari=list(ausiliari), copia_shadow=None)
        with caso.inizia_esecuzione(parser="srum", versione=srum.VERSIONE, ambito="prova") as es:
            srum.elabora(caso, es, [srudb], args)
        return caso, es.riepilogo()

    def test_ricco_tutte_le_tabelle(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "estratti" / "Windows" / "System32" / "sru" / "SRUDB.dat"
            _scrivi_srudb(srudb, stato=3)                      # database "sporco": avviso NON chiuso
            software = base / "estratti" / "Windows" / "System32" / "config" / "SOFTWARE"
            software.parent.mkdir(parents=True, exist_ok=True)
            software.write_bytes(b"regf-finto")
            righe = _righe()
            righe["rete"] = righe["rete"] + [{"AutoIncId": 3, "TimeStamp": OLE_2020, "AppId": 1002, "UserId": 1001}]
            ff = _finto_file(righe, rotte_rete=(2,), interi_rete={0: ["BytesSent"]})
            caso, rip = self._elabora(cartella, srudb, ff, HiveOk, [software])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 8)                 # rete 2 + conn/app/energia/energiaLT/timeline/vfu
            self.assertGreaterEqual(rip["n_errori"], 1)       # il record rotto
            self.assertGreaterEqual(rip["n_avvisi"], 1)       # database NON chiuso
            rete = nc.hit_di(caso, "SRUM - Uso della rete")
            self.assertEqual(len(rete), 2)
            self.assertTrue(any(h.get("Utente") == "mario" for h in rete))
            self.assertTrue(any(h.get("Applicazione", "").endswith("App.exe") for h in rete))
            self.assertTrue(any(h.get("Tipo di interfaccia") == "Wi-Fi" for h in rete))
            self.assertTrue(any(h.get("Profilo di rete (dedotto)") == "Rete-Prova" for h in rete))
            self.assertTrue(any(h.get("Tipo di interfaccia") == "tipo 200" for h in rete))
            self.assertTrue(any(h.get("Byte inviati") == 1000 for h in rete))
            energia = nc.hit_di(caso, "SRUM - Energia")
            self.assertEqual({h.get("Tabella") for h in energia}, {"breve", "lungo termine"})
            vfu = nc.hit_di(caso, "SRUM - Utilizzo (vfuprov)")
            self.assertTrue(any(h.get("Dimensione dei dati d'uso") == 16 for h in vfu))
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_autodetect_software_e_chiavi_mancanti(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "in" / "Windows" / "System32" / "sru" / "SRUDB.dat"
            _scrivi_srudb(srudb, stato=2)                     # chiuso correttamente: nessun avviso NON
            software = base / "in" / "Windows" / "System32" / "config" / "SOFTWARE"
            software.parent.mkdir(parents=True, exist_ok=True)
            software.write_bytes(b"regf-finto")               # trovato dall'auto-rilevamento (config/SOFTWARE)
            ff = _finto_file(_righe(), vuote=("energia",), assenti=("vfu",), idmap=None)
            caso, rip = self._elabora(cartella, srudb, ff, HiveChiaviRotte, [])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 5)                 # rete 2 + conn + app + timeline (energia vuota, vfu assente)
            self.assertEqual(rip["n_errori"], 0)
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_senza_software_da_avviso(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "solo" / "SRUDB.dat"               # nessun config/SOFTWARE accanto
            _scrivi_srudb(srudb, stato=3)
            ff = _finto_file({"rete": _righe()["rete"]})
            caso, rip = self._elabora(cartella, srudb, ff, HiveOk, [])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 2)
            self.assertGreaterEqual(rip["n_avvisi"], 1)       # SOFTWARE non nell'ingresso (+ NON chiuso)
            rete = nc.hit_di(caso, "SRUM - Uso della rete")
            self.assertFalse(any(h.get("Utente") for h in rete))   # senza SOFTWARE niente nome utente
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_database_ese_non_apribile(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "in" / "SRUDB.dat"
            _scrivi_srudb(srudb, stato=9)                     # stato sconosciuto: ramo di ripiego di stato_database
            ff = _finto_file({"rete": _righe()["rete"]}, open_rotto=True)
            caso, rip = self._elabora(cartella, srudb, ff, HiveOk, [])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 0)
            self.assertGreaterEqual(rip["n_errori"], 1)       # database ESE illeggibile
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_idmap_illeggibile(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "in" / "SRUDB.dat"
            _scrivi_srudb(srudb, stato=2)
            ff = _finto_file({"rete": _righe()["rete"]}, idmap_rotta=True)
            caso, rip = self._elabora(cartella, srudb, ff, HiveOk, [])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 2)                 # gli hit escono comunque, senza risoluzione
            self.assertGreaterEqual(rip["n_errori"], 1)       # SruDbIdMapTable illeggibile
            rete = nc.hit_di(caso, "SRUM - Uso della rete")
            self.assertFalse(any(h.get("Applicazione") for h in rete))
            caso.chiudi()
        finally:
            tmp.cleanup()

    def test_hive_software_illeggibile(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            srudb = base / "in" / "SRUDB.dat"
            _scrivi_srudb(srudb, stato=2)
            software = base / "in" / "SOFTWARE"
            software.write_bytes(b"regf-finto")
            ff = _finto_file({"rete": _righe()["rete"]})
            caso, rip = self._elabora(cartella, srudb, ff, HiveRotta, [software])
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 2)
            self.assertGreaterEqual(rip["n_errori"], 1)       # hive SOFTWARE illeggibile
            caso.chiudi()
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=1)
