# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = []
# ///
"""Prova della logica di copie-shadow.py che non richiede un'immagine (dati sintetici).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_copie_shadow.py

Una copia shadow vera non si può costruire in codice: la lettura con libvshadow e pytsk3 (lib/copie_shadow.py) e
l'estrazione si provano su un caso reale tenuto fuori dal repository (esiti in sviluppo-skill/). Qui si provano le parti
pure: quali hash sono "già noti" per un percorso (il vivo e le copie più vecchie, mai le più recenti), la
distinzione tra maiuscole e minuscole nei percorsi, e il reset dell'estrazione (`--ricomincia`), che deve toccare soltanto
la cartella estratti/P<n>-VSS<k> della copia scelta e gli hash delle sue voci.
"""
import datetime as dt
import hashlib
import importlib.util
import runpy
import sys
import tempfile
import types
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb      # noqa: E402
import copie_shadow    # noqa: E402,F401  (l'import non richiede i moduli compilati)
import tempo        # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "copie-shadow.py"
spec = importlib.util.spec_from_file_location("copie_shadow_script", SCRIPT)
modulo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modulo)

_FINTI = ("pyvshadow", "pyewf", "pyvmdk", "pytsk3")


# --------------------------------------------------------------------------- moduli nativi finti
# Una copia shadow vera non si costruisce in codice: qui si iniettano in sys.modules dei finti
# pyvshadow/pytsk3 che espongono solo l'API usata, così l'orchestratore (enumerazione, estrazione,
# deduplica per hash, rami d'errore) gira per intero su un caso sintetico, senza librerie native né
# immagini reali. La lettura vera su un'immagine è provata a mano fuori dal repository.

class NS:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeStore:
    def __init__(self, ident, creation_time, size):
        self.identifier = ident
        self.creation_time = creation_time
        self.size = size
        self._pos = 0

    def seek(self, o):
        self._pos = o

    def read(self, n):
        return b"\x00" * n

    def close(self):
        pass


class FakeVolume:
    def __init__(self, stores):
        self.stores = list(stores)
        self.number_of_stores = len(self.stores)

    def open_file_object(self, fo):
        pass

    def get_store(self, i):
        return self.stores[i]

    def close(self):
        pass


class FakeDir:
    def __init__(self, voci):
        self._voci = list(voci)

    def __iter__(self):
        return iter(self._voci)


class FakeEntry:
    def __init__(self, name, name_flags=0, meta=None, attrs=None, subdir=None):
        self.info = NS(name=NS(name=name, flags=name_flags), meta=meta)
        self._attrs = attrs or []
        self._subdir = subdir

    def __iter__(self):
        return iter([NS(info=NS(type=t, id=i, name=n, size=s)) for (t, i, n, s) in self._attrs])

    def as_directory(self):
        return self._subdir if self._subdir is not None else FakeDir([])


class FakeFile:
    def __init__(self, attrs, contenuto):
        self._attrs = attrs
        self._contenuto = contenuto

    def __iter__(self):
        return iter([NS(info=NS(type=t, id=i, name=n, size=s)) for (t, i, n, s) in self._attrs])

    def read_random(self, off, size, tipo, ident):
        dati = self._contenuto.get((tipo, ident), b"")
        return dati[off:off + size]


_FS = {"root": FakeDir([]), "meta": {}}


class _ImgInfoBase:
    def __init__(self, url=None, type=None):
        pass


class FakeFsInfo:
    def __init__(self, img):
        self._img = img

    def open_dir(self, percorso):
        return _FS["root"]

    def open_meta(self, inode):
        return _FS["meta"][inode]


def fake_pytsk3():
    return types.SimpleNamespace(
        Img_Info=_ImgInfoBase, FS_Info=FakeFsInfo, TSK_IMG_TYPE_EXTERNAL=1,
        TSK_FS_META_TYPE_DIR=2, TSK_FS_NAME_FLAG_UNALLOC=1, TSK_FS_META_FLAG_UNALLOC=1)


def monta_finti(stores):
    sys.modules["pyvshadow"] = types.SimpleNamespace(volume=lambda: FakeVolume(stores))
    sys.modules["pytsk3"] = fake_pytsk3()


def smonta_finti():
    for n in _FINTI:
        sys.modules.pop(n, None)


# contenuti dei file della copia (tutti sintetici)
_SYSTEM = b"regf" + b"\x00" * 200                       # hive → ammesso su disco
_SOFTWARE = b"regf" + b"software-sintetico" + b"\x00" * 50   # hive, usato per la deduplica per hash
_BAD = b"MZ" + b"\x00" * 200                            # eseguibile → rifiutato (solo in flusso)
_USN = bytes(1 << 20) + b"REALE"                        # $J: blocco iniziale a zero (parte sparsa) + dati
_H_SOFTWARE = hashlib.sha256(_SOFTWARE).hexdigest()


def _meta(addr, tipo=0, size=0, flags=0, t=1577836800):
    return NS(addr=addr, type=tipo, size=size, flags=flags, crtime=t, mtime=t, atime=t, ctime=t)


def costruisci_fs():
    """Il file system finto di ogni copia: un file per ciascun ramo dell'estrazione."""
    DIR = 2
    usn_dir = FakeDir([
        FakeEntry(b"$UsnJrnl", meta=_meta(51, size=len(_USN)),
                  attrs=[(0x80, 1, None, 0), (0x80, 3, b"$J", len(_USN))]),
    ])
    root = FakeDir([
        FakeEntry(b".", meta=_meta(5)),
        FakeEntry(b"SYSTEM", meta=_meta(5, size=len(_SYSTEM)), attrs=[(0x80, 1, None, len(_SYSTEM))]),
        FakeEntry(b"SOFTWARE", meta=_meta(6, size=len(_SOFTWARE)), attrs=[(0x80, 1, None, len(_SOFTWARE))]),
        FakeEntry(b"BAD", meta=_meta(7, size=len(_BAD)), attrs=[(0x80, 1, None, len(_BAD))]),
        FakeEntry(b"BIG", meta=_meta(8, size=10 ** 12), attrs=[(0x80, 1, None, 10 ** 12)]),  # oltre --dimensione-max
        FakeEntry(b"NULLMETA", meta=None),                              # voce senza metadati → indirizzo MFT illeggibile
        FakeEntry(b"$LogFile", meta=_meta(9, size=0), attrs=[(0x80, 1, None, 0)]),  # file vuoto ammesso
        FakeEntry(b"EMPTYBAD", meta=_meta(60, size=0), attrs=[(0x80, 1, None, 0)]),  # vuoto ma tipo non ammesso
        FakeEntry(b"BROKEN", meta=_meta(61, size=10), attrs=[(0x80, 1, None, 10)]),  # dichiara 10 byte, ne dà 4 → lettura fallita
        FakeEntry(b"$Extend", meta=_meta(50, tipo=DIR), attrs=[(0x90, 0, None, 0)], subdir=usn_dir),
    ])
    meta = {
        5: FakeFile([(0x80, 1, None, len(_SYSTEM))], {(0x80, 1): _SYSTEM}),
        6: FakeFile([(0x80, 1, None, len(_SOFTWARE))], {(0x80, 1): _SOFTWARE}),
        7: FakeFile([(0x80, 1, None, len(_BAD))], {(0x80, 1): _BAD}),
        8: FakeFile([(0x80, 1, None, 10 ** 12)], {(0x80, 1): b""}),
        9: FakeFile([(0x80, 1, None, 0)], {(0x80, 1): b""}),
        60: FakeFile([(0x80, 1, None, 0)], {(0x80, 1): b""}),
        61: FakeFile([(0x80, 1, None, 10)], {(0x80, 1): b"regf"}),      # meno byte di quelli dichiarati
        51: FakeFile([(0x80, 1, None, 0), (0x80, 3, b"$J", len(_USN))], {(0x80, 3): _USN}),
    }
    return {"root": root, "meta": meta}


class ProvaCopieShadow(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.cartella = Path(self._d.name) / "caso"
        self.caso = caso = casodb.apri(self.cartella, crea=True)
        radice = caso.aggiungi_sorgente("immagine", None, nome="img.E01")
        self.part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, enumerata) "
                        "VALUES (?, 'P1', 2048, 1000, 'NTFS', 1)", (self.part,))
        self.v = {k: caso.aggiungi_sorgente("copia_shadow", None, padre_id=self.part, nome=f"P1-vss{k}", copia_shadow=k) for k in (1, 2, 3)}
        pid = caso.partizione("P1")["partizione_id"]
        for k, sid in self.v.items():
            caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) VALUES (?,?,?,?,?)",
                            (pid, k, f"guid-{k}", f"2020-03-0{k}T10:00:00.000000Z", sid))
        self.sid = {}
        for nome, padre, k, h in (("vivo", self.part, None, "h_vivo"), ("c1", self.v[1], 1, "h_1"), ("c2", self.v[2], 2, "h_2"),
                                  ("c3", self.v[3], 3, "h_3")):
            self.sid[nome] = caso.aggiungi_sorgente("file", "Windows/System32/config/SYSTEM", padre_id=padre, voce_mft="5-128-1",
                                                    copia_shadow=k, sha256=h)
        caso.aggiungi_sorgente("file", "Windows/System32/config/ALTRO", padre_id=self.part, voce_mft="6-128-1", sha256="h_altro")
        caso.aggiungi_sorgente("file", "Windows/System32/config/SENZA_HASH", padre_id=self.part, voce_mft="7-128-1")

    def tearDown(self):
        self.caso.chiudi()
        self._d.cleanup()

    def test_hash_noti(self):
        percorsi = {"windows/system32/config/system", "windows/system32/config/altro", "windows/system32/config/senza_hash"}
        n2 = modulo.hash_noti(self.caso, percorsi, 2)                 # per la copia 2: il vivo e la copia 1
        self.assertEqual(n2["windows/system32/config/system"], {"h_vivo": self.sid["vivo"], "h_1": self.sid["c1"]})
        n1 = modulo.hash_noti(self.caso, percorsi, 1)                 # per la copia 1: solo il vivo
        self.assertEqual(set(n1["windows/system32/config/system"]), {"h_vivo"})
        self.assertNotIn("windows/system32/config/senza_hash", n1)    # senza hash non c'è nulla da confrontare
        n4 = modulo.hash_noti(self.caso, percorsi, 4)
        self.assertEqual(set(n4["windows/system32/config/system"]), {"h_vivo", "h_1", "h_2", "h_3"})
        self.assertEqual(modulo.hash_noti(self.caso, {"altro/percorso"}, 3), {})

    def test_azzera_estrazione(self):
        caso = self.caso
        riga = caso.db.execute("SELECT * FROM copia_shadow WHERE numero = 2").fetchone()
        part = caso.partizione("P1")
        cartelle = {k: caso.cartella_estratti / f"P1-VSS{k}" for k in (1, 2)}
        for k, c in cartelle.items():
            (c / "Windows").mkdir(parents=True)
            (c / "Windows" / "x").write_bytes(b"dato")
        caso.registra_estratto(self.sid["c2"], cartelle[2] / "Windows" / "x", "hive", 4, "m", "s1", "h_2")
        caso.registra_estratto(self.sid["c1"], cartelle[1] / "Windows" / "x", "hive", 4, "m", "s1", "h_1")
        caso.attributo_sorgente(self.sid["c2"], "identico_a", self.sid["vivo"])
        modulo.azzera_estrazione(caso, part, riga)
        self.assertFalse(cartelle[2].exists())
        self.assertTrue(cartelle[1].exists())                         # l'altra copia non si tocca
        self.assertEqual(caso.db.execute("SELECT count(*) FROM estratto").fetchone()[0], 1)
        self.assertIsNone(caso.info_sorgente(self.sid["c2"])["sha256"])
        self.assertEqual(caso.info_sorgente(self.sid["c1"])["sha256"], "h_1")
        self.assertEqual(caso.info_sorgente(self.sid["vivo"])["sha256"], "h_vivo")
        self.assertEqual(caso.db.execute("SELECT count(*) FROM sorgente_attributo WHERE nome = 'identico_a'").fetchone()[0], 0)

    def test_vista_copie(self):
        r = self.caso.db.execute("SELECT sigla, numero, voci FROM v_copie_shadow WHERE numero = 1").fetchone()
        self.assertEqual((r["sigla"], r["numero"], r["voci"]), ("P1", 1, 1))

    def test_nome_ambito(self):
        self.assertEqual(modulo.sigla_copia("P3", 2), "P3-VSS2")


# --------------------------------------------------------------------------- orchestratore end-to-end

MODELLI = ("SYSTEM", "SOFTWARE", "BAD", "BIG", "NULLMETA", "$LogFile", "EMPTYBAD", "BROKEN", "$Extend/$UsnJrnl:$J")


class ProvaOrchestratore(unittest.TestCase):
    """Esercita main()/enumera/estrai dell'orchestratore con i moduli nativi finti e un caso sintetico."""

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.tmp = Path(self._d.name)
        _FS.update(costruisci_fs())

    def tearDown(self):
        smonta_finti()
        _FS["root"] = FakeDir([])
        _FS["meta"] = {}
        self._d.cleanup()

    def _crea_caso(self, copie=(1, 2), identificativi=None, con_vivo=True):
        """Caso sintetico con immagine raw, partizione P1 e le copie shadow indicate. Chiude l'handle."""
        cartella = self.tmp / "caso"
        raw = self.tmp / "disco.raw"
        raw.write_bytes(b"\x00" * 4096)
        identificativi = identificativi or {k: f"guid-{k}" for k in copie}
        caso = casodb.apri(cartella, crea=True)
        caso.imposta("immagine", str(raw))
        caso.imposta("partizione_principale", "P1")
        radice = caso.aggiungi_sorgente("immagine", None, nome="disco.raw")
        part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system, enumerata) "
                        "VALUES (?, 'P1', 2048, 100000, 512, 'NTFS', 1)", (part,))
        pid = caso.partizione("P1")["partizione_id"]
        for k in copie:
            sid = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome=f"P1-vss{k}", copia_shadow=k)
            caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, creata_utc, sorgente_id) VALUES (?,?,?,?,?)",
                            (pid, k, identificativi[k], f"2020-03-0{k}T10:00:00.000000Z", sid))
        if con_vivo:
            iso = tempo.epoch_a_iso_secondi(1577836800)
            caso.aggiungi_sorgente("file", "SOFTWARE", padre_id=part, voce_mft="6-128-1", sha256=_H_SOFTWARE,
                                   dimensione=len(_SOFTWARE), modificato_utc=iso, mft_modificato_utc=iso)
        caso.chiudi()
        return cartella

    def _stores(self, identificativi=None):
        identificativi = identificativi or {1: "guid-1", 2: "guid-2"}
        return [FakeStore(identificativi[k], dt.datetime(2020, 3, k, 10, 0, 0), 4096 * k)
                for k in sorted(identificativi)]

    def _main(self, cartella, *extra):
        argv = ["copie-shadow.py", "--caso", str(cartella)]
        for m in MODELLI:
            argv += ["--modello", m]
        argv += list(extra)
        vecchio = sys.argv
        sys.argv = argv
        try:
            return modulo.main()
        finally:
            sys.argv = vecchio

    def test_enumera_estrai_e_rilancio(self):
        monta_finti(self._stores())
        cartella = self._crea_caso()
        # prima passata: enumerazione + estrazione di tutte le copie
        self.assertEqual(self._main(cartella), 0)
        caso = casodb.apri(cartella)
        try:
            # SYSTEM estratto (copia 1 nuovo); SOFTWARE identico al vivo (dedup per hash)
            self.assertGreater(caso.db.execute("SELECT count(*) FROM estratto e JOIN sorgente s USING(sorgente_id) "
                                               "WHERE s.copia_shadow IS NOT NULL").fetchone()[0], 0)
            self.assertGreater(caso.db.execute("SELECT count(*) FROM sorgente_attributo WHERE nome = 'identico_a'").fetchone()[0], 0)
            # BAD rifiutato (avviso), NULLMETA fallito (errore)
            self.assertGreater(caso.db.execute("SELECT count(*) FROM errore WHERE messaggio LIKE 'rifiutato%'").fetchone()[0], 0)
            self.assertGreater(caso.db.execute("SELECT count(*) FROM sorgente WHERE copia_shadow IS NOT NULL AND tipo = 'file'").fetchone()[0], 0)
        finally:
            caso.chiudi()
        # seconda passata: tutto già fatto (gia_fatti, enumerazione "già fatta")
        self.assertEqual(self._main(cartella), 0)

    def test_solo_enumera(self):
        monta_finti(self._stores())
        cartella = self._crea_caso(copie=(1,))
        self.assertEqual(self._main(cartella, "--solo-enumera"), 0)
        caso = casodb.apri(cartella)
        try:
            self.assertEqual(caso.db.execute("SELECT count(*) FROM estratto").fetchone()[0], 0)
            self.assertGreater(caso.db.execute("SELECT count(*) FROM sorgente WHERE copia_shadow = 1").fetchone()[0], 0)
        finally:
            caso.chiudi()

    def test_ricomincia_e_limite_tempo(self):
        monta_finti(self._stores(identificativi={1: "guid-1"}))
        cartella = self._crea_caso(copie=(1,), identificativi={1: "guid-1"})
        self.assertEqual(self._main(cartella), 0)
        # --ricomincia azzera l'estrazione, --minuti negativo fa scadere subito il tempo: resta tutto da fare
        self.assertEqual(self._main(cartella, "--ricomincia", "--minuti", "-1"), 0)

    def test_elenca(self):
        monta_finti(self._stores())
        cartella = self._crea_caso()
        self.assertEqual(self._main(cartella, "--elenca"), 0)

    def test_copia_inesistente(self):
        monta_finti(self._stores())
        cartella = self._crea_caso()
        self.assertEqual(self._main(cartella, "--copia", "99"), 0)   # nessuna copia con quel numero

    def test_caso_e_immagine_non_coincidono(self):
        # gli identificativi del volume non corrispondono a quelli registrati nel caso
        monta_finti(self._stores(identificativi={1: "ALTRO-1", 2: "ALTRO-2"}))
        cartella = self._crea_caso()
        with self.assertRaises(casodb.ErroreCaso):
            self._main(cartella)

    def test_solo_estrai_senza_enumerazione(self):
        monta_finti(self._stores(identificativi={1: "guid-1"}))
        cartella = self._crea_caso(copie=(1,), identificativi={1: "guid-1"})
        with self.assertRaises(casodb.ErroreCaso):
            self._main(cartella, "--solo-estrai")

    def test_avvio_come_modulo(self):
        """Esegue lo script come __main__ (guardia + gestore d'errori), via runpy."""
        monta_finti(self._stores(identificativi={1: "guid-1"}))
        cartella = self._crea_caso(copie=(1,), identificativi={1: "guid-1"})
        vecchio = sys.argv
        sys.argv = ["copie-shadow.py", "--caso", str(cartella), "--modello", "SYSTEM"]
        try:
            with self.assertRaises(SystemExit) as c:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            self.assertEqual(c.exception.code, 0)
            # caso inesistente: il gestore stampa l'errore ed esce con 1
            sys.argv = ["copie-shadow.py", "--caso", str(self.tmp / "non-esiste")]
            with self.assertRaises(SystemExit) as c2:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            self.assertEqual(c2.exception.code, 1)
        finally:
            sys.argv = vecchio


if __name__ == "__main__":
    unittest.main(verbosity=1)
