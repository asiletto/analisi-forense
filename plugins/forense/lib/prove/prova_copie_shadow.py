# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = []
# ///
"""Prova della libreria lib/copie_shadow.py con moduli nativi finti (dati sintetici).

    uv run plugins/forense/lib/prove/prova_copie_shadow.py

copie_shadow.py importa in modo pigro `pyvshadow` (libvshadow), `pyewf` (E01), `pyvmdk` (VMDK) e
`pytsk3`: nessuno di questi è installato nell'ambiente delle prove (header PEP 723 senza dipendenze).
Qui si iniettano in `sys.modules` finti moduli che espongono solo l'API usata dal modulo (numero di
store VSS, orario di creazione, apertura del volume come oggetto-file, file system della copia via
pytsk3), così si esercitano, senza né librerie native né immagini reali:

  - i tre contenitori d'immagine: raw (`_Grezza`), E01 (`pyewf`) e VMDK (`_Vmdk`), e i loro rami d'errore;
  - l'oggetto-file `_Partizione` dato a libvshadow, compreso l'adattamento del settore di avvio di riserva
    (lettura di 512 byte a zero esattamente dopo la fine del volume → si restituisce il settore primario);
  - l'enumerazione delle copie (`copie`, `n_copie`, `apri`) e i rami d'errore (copia inesistente);
  - l'enumerazione del file system di una copia (`CopiaShadow.voci`: file, cartelle, ADS, cancellati,
    riassegnati, orfani, voci senza metadati, ricorsione nelle sottocartelle, attributi illeggibili);
  - la lettura di un flusso (`CopiaShadow.flusso`: $DATA principale, flusso scelto per tipo/id, flusso
    assente, conteggio dei byte che non torna);
  - i rami d'errore di apertura: libreria assente, immagine non trovata, formato non gestito, volume senza
    copie shadow.

Nessun dato reale, nessuna immagine reale: solo file temporanei di pochi kibibyte.
"""
import datetime as dt
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import copie_shadow    # noqa: E402  (l'import non richiede i moduli compilati)

_FINTI = ("pyvshadow", "pyewf", "pyvmdk", "pytsk3")


# --------------------------------------------------------------------------- namespace e finti pytsk3

class NS:
    """Namespace minimo con attributi arbitrari (come gli oggetti .info di pytsk3)."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeStore:
    """Uno store VSS finto: metadati + byte leggibili (per l'oggetto-immagine di CopiaShadow)."""

    def __init__(self, ident, creation_time, size, data=b"dati-store"):
        self.identifier = ident
        self.creation_time = creation_time
        self.size = size
        self._data = data
        self._pos = 0

    def seek(self, o):
        self._pos = o

    def read(self, n):
        d = self._data[self._pos:self._pos + n]
        self._pos += len(d)
        return d

    def close(self):
        pass


class FakeVolume:
    """Un volume libvshadow finto."""

    def __init__(self, stores, on_open=None, open_raises=False):
        self.stores = list(stores)
        self.number_of_stores = len(self.stores)
        self._on_open = on_open
        self._open_raises = open_raises
        self.close_raises = False
        self.chiuso = False

    def open_file_object(self, fo):
        if self._open_raises:
            raise ValueError("nessun catalogo VSS")
        if self._on_open is not None:
            self._on_open(fo)

    def get_store(self, i):
        return self.stores[i]

    def close(self):
        if self.close_raises:
            raise ValueError("chiusura fallita")
        self.chiuso = True


class FakeEwfHandle:
    def __init__(self):
        self.aperto = None

    def open(self, segmenti):
        self.aperto = segmenti

    def seek(self, o):
        pass

    def read(self, n):
        return b""

    def get_media_size(self):
        return 1 << 20

    def close(self):
        pass


class FakeVmdkHandle:
    def __init__(self):
        self.aperto = None

    def open(self, p):
        self.aperto = p

    def open_extent_data_files(self):
        pass

    def seek_offset(self, o, w):
        pass

    def read_buffer(self, n):
        return b""

    def get_media_size(self):
        return 2 << 20

    def close(self):
        pass


class FakeDir:
    """Una cartella pytsk3 finta: iterabile di voci."""

    def __init__(self, voci):
        self._voci = list(voci)

    def __iter__(self):
        return iter(self._voci)


class FakeEntry:
    """Una voce di cartella pytsk3 finta."""

    def __init__(self, name, name_flags=0, meta=None, attrs=None, subdir=None,
                 iter_raises=False, asdir_raises=False):
        self.info = NS(name=NS(name=name, flags=name_flags), meta=meta)
        self._attrs = attrs or []
        self._subdir = subdir
        self._iter_raises = iter_raises
        self._asdir_raises = asdir_raises

    def __iter__(self):
        if self._iter_raises:
            raise RuntimeError("attributi illeggibili")
        return iter([NS(info=NS(type=t, id=i, name=n, size=s)) for (t, i, n, s) in self._attrs])

    def as_directory(self):
        if self._asdir_raises:
            raise RuntimeError("non è una cartella")
        return self._subdir


class FakeFile:
    """Il risultato di open_meta: attributi + contenuto per (tipo, id)."""

    def __init__(self, attrs, contenuto):
        self._attrs = attrs
        self._contenuto = contenuto

    def __iter__(self):
        return iter([NS(info=NS(type=t, id=i, name=n, size=s)) for (t, i, n, s) in self._attrs])

    def read_random(self, off, size, tipo, ident):
        dati = self._contenuto.get((tipo, ident), b"")
        return dati[off:off + size]


# registro del file system finto, impostato da ogni prova prima di usare CopiaShadow
_FS = {"root": FakeDir([]), "meta": {}}


class _ImgInfoBase:
    def __init__(self, url=None, type=None):
        self.url = url
        self.type = type


class FakeFsInfo:
    def __init__(self, img):
        self._img = img
        try:                      # esercita read/get_size dell'oggetto-immagine interno di CopiaShadow
            img.get_size()
            img.read(0, 16)
        except Exception:
            pass

    def open_dir(self, percorso):
        return _FS["root"]

    def open_meta(self, inode):
        return _FS["meta"][inode]


def fake_pytsk3():
    return types.SimpleNamespace(
        Img_Info=_ImgInfoBase,
        FS_Info=FakeFsInfo,
        TSK_IMG_TYPE_EXTERNAL=1,
        TSK_FS_META_TYPE_DIR=2,
        TSK_FS_NAME_FLAG_UNALLOC=1,
        TSK_FS_META_FLAG_UNALLOC=1,
    )


def fake_pyvshadow(vol):
    return types.SimpleNamespace(volume=lambda: vol)


def fake_pyewf(handle):
    return types.SimpleNamespace(handle=lambda: handle, glob=lambda p: [p])


def fake_pyvmdk(handle):
    return types.SimpleNamespace(handle=lambda: handle)


# --------------------------------------------------------------------------- immagine raw sintetica

def scrivi_raw(percorso: Path) -> None:
    """Un'immagine raw che esercita l'adattamento del settore di avvio di riserva di `_Partizione`.

    - b0 (primi 512 byte): settore di avvio con il numero di settori del volume a offset 0x28 (8 byte) = 10,
      quindi la copia di riserva è attesa a 10*512 = 5120 byte;
    - a 5120 byte: 512 byte a zero (posizione attesa → l'adattamento deve restituire b0);
    - a 20000 byte: 512 byte a zero ma in una posizione qualunque (l'adattamento NON deve scattare).
    """
    buf = bytearray(b"\xee" * 20512)
    for i in range(512):
        buf[i] = 0xAB
    buf[0x28:0x30] = (10).to_bytes(8, "little")        # fine del volume = 10 settori * 512 = 5120
    buf[512:1024] = b"\xcd" * 512                       # settore 1 non a zero
    buf[5120:5632] = b"\x00" * 512                      # copia di riserva attesa: a zero
    buf[20000:20512] = b"\x00" * 512                    # altra zona a zero, in posizione diversa
    percorso.write_bytes(bytes(buf))


def esercita_partizione(fo):
    """Chiamata da FakeVolume.open_file_object: percorre l'API di `_Partizione`, adattamento compreso."""
    assert fo.get_size() == 20512
    fo.seek(0)
    assert fo.read(512)[:1] == b"\xab"                  # b0, nessun adattamento (pos 0)
    fo.seek(512)
    assert fo.read(512)[:1] == b"\xcd"                  # settore 1, non a zero
    fo.seek(5120)
    assert fo.read(512)[:1] == b"\xab"                  # zona a zero alla fine del volume → restituisce b0
    fo.seek(20000)
    assert fo.read(512) == bytes(512)                   # zona a zero fuori posizione → resta a zero
    fo.seek(100, 1)                                     # whence relativo
    assert fo.tell() >= 0
    assert fo.get_offset() >= 0
    fo.seek(-5, 2)                                      # whence dalla fine


# --------------------------------------------------------------------------- file system finto ricco

def costruisci_fs_ricco():
    """Un file system che tocca ogni ramo di `CopiaShadow.voci`."""
    DIR = 2
    UNALLOC = 1
    t = dt = None  # evitare ombre
    # contenuti per open_meta
    meta = {
        5: FakeFile([(0x80, 1, None, 100), (0x80, 2, b"flusso", 50)], {(0x80, 1): b"x" * 100, (0x80, 2): b"y" * 50}),
        7: FakeFile([(0x80, 1, None, 10)], {(0x80, 1): b"z" * 10}),
        8: FakeFile([(0x80, 1, None, 10)], {(0x80, 1): b"w" * 10}),
        11: FakeFile([(0x80, 1, None, 4)], {(0x80, 1): b"dati"}),
        14: FakeFile([], {}),
        20: FakeFile([(0x80, 1, None, 100)], {(0x80, 1): b""}),      # dichiara 100 byte ma non ne dà
    }

    def m(addr, tipo=0, size=0, flags=0):
        return NS(addr=addr, type=tipo, size=size, flags=flags,
                  crtime=1577836800, mtime=1577836800, atime=1577836800, ctime=1577836800)

    inside = FakeDir([
        FakeEntry(b".", meta=m(11)),
        FakeEntry(b"inside.txt", meta=m(11, size=4), attrs=[(0x80, 1, None, 4)]),
    ])
    root = FakeDir([
        FakeEntry(b".", meta=m(5)),                                   # saltata
        FakeEntry(b"..", meta=m(5)),                                  # saltata
        FakeEntry(b"SYSTEM", meta=m(5, size=100), attrs=[(0x80, 1, None, 100), (0x80, 2, b"flusso", 50)]),
        FakeEntry(b"deleted.txt", name_flags=UNALLOC, meta=m(7, size=10, flags=UNALLOC), attrs=[(0x80, 1, None, 10)]),
        FakeEntry(b"realloc.txt", name_flags=UNALLOC, meta=m(8, size=10), attrs=[(0x80, 1, None, 10)]),
        FakeEntry(b"nometa", meta=None),                              # voce senza metadati, nome allocato
        FakeEntry(b"nometa_del", name_flags=UNALLOC, meta=None),      # voce senza metadati, nome cancellato
        FakeEntry(b"dir1", meta=m(10, tipo=DIR), attrs=[(0x90, 0, None, 0)], subdir=inside),
        FakeEntry(b"dir2", meta=m(12, tipo=DIR), attrs=[(0x90, 0, None, 0)],
                  iter_raises=True, asdir_raises=True),              # attributi illeggibili + as_directory che fallisce
        FakeEntry(b"dirfallback", meta=m(13, tipo=DIR), attrs=[(0x90, 0, b"$I30", 0)], subdir=FakeDir([])),  # indice con nome → ramo di ripiego
        FakeEntry(b"noattr", meta=m(14, size=0), attrs=[]),          # file senza attributo principale
    ])
    return {"root": root, "meta": meta}


class BaseFinti(unittest.TestCase):
    """Pulisce i finti moduli prima e dopo ogni prova, così l'isolamento è garantito."""

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.tmp = Path(self._d.name)
        for n in _FINTI:
            sys.modules.pop(n, None)

    def tearDown(self):
        for n in _FINTI:
            sys.modules.pop(n, None)
        _FS["root"] = FakeDir([])
        _FS["meta"] = {}
        self._d.cleanup()

    def _raw(self):
        p = self.tmp / "disco.raw"
        scrivi_raw(p)
        return p

    def _monta_volume(self, stores=None, on_open=esercita_partizione, open_raises=False):
        if stores is None:
            stores = [FakeStore("guid-a", dt.datetime(2020, 3, 1, 10, 0, 0), 4096),
                      FakeStore("guid-b", dt.datetime(2020, 3, 2, 10, 0, 0), 8192)]
        sys.modules["pyvshadow"] = fake_pyvshadow(FakeVolume(stores, on_open=on_open, open_raises=open_raises))


# --------------------------------------------------------------------------- prove

class ProvaAperturaContenitori(BaseFinti):
    def test_pyvshadow_assente(self):
        # nessun finto pyvshadow: l'import pigro fallisce davvero
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(self._raw(), 0)
        self.assertIn("pyvshadow", str(c.exception))

    def test_immagine_non_trovata(self):
        self._monta_volume()
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(self.tmp / "non-esiste.raw", 0)
        self.assertIn("non trovata", str(c.exception))

    def test_formato_non_gestito(self):
        self._monta_volume()
        p = self.tmp / "disco.xyz"
        p.write_bytes(b"\x00" * 1024)
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(p, 0)
        self.assertIn("non gestito", str(c.exception))

    def test_raw_e_partizione(self):
        self._monta_volume()
        with copie_shadow.VolumeShadow(self._raw(), 0) as vs:     # __enter__/__exit__
            self.assertEqual(vs.n_copie, 2)

    def test_e01_con_pyewf(self):
        self._monta_volume(on_open=None)
        sys.modules["pyewf"] = fake_pyewf(FakeEwfHandle())
        p = self.tmp / "prova.E01"
        p.write_bytes(b"\x00" * 1024)
        with copie_shadow.VolumeShadow(p, 2048) as vs:
            self.assertEqual(vs.n_copie, 2)

    def test_e01_senza_pyewf(self):
        self._monta_volume()
        p = self.tmp / "prova.E01"
        p.write_bytes(b"\x00" * 1024)
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(p, 0)
        self.assertIn("pyewf", str(c.exception))

    def test_vmdk_con_pyvmdk(self):
        self._monta_volume(on_open=None)
        sys.modules["pyvmdk"] = fake_pyvmdk(FakeVmdkHandle())
        p = self.tmp / "prova.vmdk"
        p.write_bytes(b"\x00" * 1024)
        with copie_shadow.VolumeShadow(p, 0) as vs:
            self.assertEqual(vs.n_copie, 2)

    def test_vmdk_senza_pyvmdk(self):
        self._monta_volume(on_open=None)
        p = self.tmp / "prova.vmdk"
        p.write_bytes(b"\x00" * 1024)
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(p, 0)
        self.assertIn("pyvmdk", str(c.exception))

    def test_vmdk_diretto(self):
        sys.modules["pyvmdk"] = fake_pyvmdk(FakeVmdkHandle())
        p = self.tmp / "prova.vmdk"
        p.write_bytes(b"\x00" * 1024)
        v = copie_shadow._Vmdk(str(p))
        v.seek(0)
        self.assertEqual(v.read(0), b"")
        self.assertEqual(v.get_media_size(), 2 << 20)
        v.close()

    def test_volume_senza_copie(self):
        # open_file_object che solleva: volume non apribile al settore dato
        self._monta_volume(on_open=None, open_raises=True)
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            copie_shadow.VolumeShadow(self._raw(), 0)
        self.assertIn("nessun volume", str(c.exception))


class ProvaEnumerazioneCopie(BaseFinti):
    def test_copie_e_apri(self):
        self._monta_volume()
        with copie_shadow.VolumeShadow(self._raw(), 0) as vs:
            copie = vs.copie()
            self.assertEqual([c["numero"] for c in copie], [1, 2])
            self.assertEqual(copie[0]["identificativo"], "guid-a")
            self.assertTrue(copie[0]["creata_utc"].startswith("2020-03-01"))
            self.assertEqual(copie[1]["dimensione"], 8192)
            # apri fuori intervallo
            with self.assertRaises(copie_shadow.ErroreShadow):
                vs.apri(0)
            with self.assertRaises(copie_shadow.ErroreShadow):
                vs.apri(3)

    def test_chiudi_ingoia_eccezioni(self):
        self._monta_volume()
        vs = copie_shadow.VolumeShadow(self._raw(), 0)
        vs._vol.close_raises = True
        vs._h.close()                         # chiude il file raw vero prima di sostituirlo

        class HChiusuraRotta:
            def close(self):
                raise ValueError("boom")
        vs._h = HChiusuraRotta()
        vs.chiudi()      # non deve sollevare


class ProvaCopiaShadow(BaseFinti):
    def _copia(self):
        self._monta_volume()
        sys.modules["pytsk3"] = fake_pytsk3()
        _FS.update(costruisci_fs_ricco())
        vs = copie_shadow.VolumeShadow(self._raw(), 0)
        self.addCleanup(vs.chiudi)
        return vs.apri(1)

    def test_pytsk3_assente(self):
        self._monta_volume()
        vs = copie_shadow.VolumeShadow(self._raw(), 0)
        self.addCleanup(vs.chiudi)
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            vs.apri(1)
        self.assertIn("pytsk3", str(c.exception))

    def test_voci(self):
        copia = self._copia()
        voci = list(copia.voci(ads=True))
        per_percorso = {v["percorso"]: v for v in voci}
        # file normale con il suo flusso principale
        self.assertEqual(per_percorso["SYSTEM"]["tipo"], "file")
        self.assertEqual(per_percorso["SYSTEM"]["voce_mft"], "5-128-1")
        # flusso alternativo con nome (ADS)
        self.assertIn("SYSTEM:flusso", per_percorso)
        self.assertEqual(per_percorso["SYSTEM:flusso"]["tipo"], "ads")
        # cancellato e riassegnato
        self.assertEqual(per_percorso["deleted.txt"]["cancellato"], 1)
        self.assertEqual(per_percorso["realloc.txt"]["cancellato"], 2)
        # voce senza metadati
        self.assertIsNone(per_percorso["nometa"]["voce"])
        self.assertTrue(per_percorso["nometa"]["voce_mft"].startswith("?-"))
        # cartella e ricorsione
        self.assertEqual(per_percorso["dir1"]["tipo"], "cartella")
        self.assertIn("dir1/inside.txt", per_percorso)
        # cartella con attributi illeggibili e as_directory che fallisce: comunque presente come cartella
        self.assertEqual(per_percorso["dir2"]["tipo"], "cartella")
        # cartella con indice di ripiego
        self.assertEqual(per_percorso["dirfallback"]["tipo"], "cartella")
        # file senza attributo principale: voce_mft è il solo indirizzo
        self.assertEqual(per_percorso["noattr"]["voce_mft"], "14")

    def test_voci_senza_ads(self):
        copia = self._copia()
        percorsi = {v["percorso"] for v in copia.voci(ads=False)}
        self.assertIn("SYSTEM", percorsi)
        self.assertNotIn("SYSTEM:flusso", percorsi)

    def test_img_interno(self):
        copia = self._copia()
        # l'oggetto-immagine interno risponde all'API minima di pytsk3.Img_Info
        self.assertEqual(copia._img.get_size(), copia._store.size)
        self.assertIsInstance(copia._img.read(0, 4), bytes)
        copia._img.close()

    def test_flusso_principale(self):
        copia = self._copia()
        dati = b"".join(copia.flusso(5))                 # $DATA principale, senza tipo/id
        self.assertEqual(dati, b"x" * 100)

    def test_flusso_per_tipo_id(self):
        copia = self._copia()
        dati = b"".join(copia.flusso(5, 0x80, 2))         # flusso alternativo scelto per tipo/id
        self.assertEqual(dati, b"y" * 50)

    def test_flusso_assente(self):
        copia = self._copia()
        with self.assertRaises(copie_shadow.ErroreShadow):
            list(copia.flusso(5, 0x80, 999))

    def test_flusso_byte_mancanti(self):
        copia = self._copia()
        with self.assertRaises(copie_shadow.ErroreShadow) as c:
            list(copia.flusso(20))                        # dichiara 100 byte, non ne dà
        self.assertIn("letti", str(c.exception))


if __name__ == "__main__":
    unittest.main(verbosity=1)
