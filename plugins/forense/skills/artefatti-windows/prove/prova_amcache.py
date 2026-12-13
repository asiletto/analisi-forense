# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["regipy>=6"]
# ///
"""Prova del parser Amcache.

    uv run plugins/forense/skills/artefatti-windows/prove/prova_amcache.py

Un hive di registro valido non si costruisce con struct in modo ragionevole: le mappe dei valori (SHA-1 con quattro
zeri davanti, nome ricavato dalla chiave, date in testo, formato vecchio a nomi numerici) si provano sulle funzioni
pure con dati inventati; la riga di comando si prova su un hive rotto (errore registrato, nessun arresto).
La prova sull'Amcache reale sta fuori dal repository.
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

# amcache fa `from regipy.registry import RegistryHive` a tempo di import. Per esercitare il corpo del parser
# senza costruire un hive di registro vero (e senza dipendere da regipy nativo nella misura isolata della
# copertura) si inietta un finto modulo `regipy` prima di caricare amcache; i singoli test sostituiscono poi
# `am.RegistryHive` con finti hive che restituiscono chiavi/valori sintetici. Tutti i dati sono inventati.
_finto_regipy = types.ModuleType("regipy")
_finto_registry = types.ModuleType("regipy.registry")


class _RegistryHiveSegnaposto:
    def __init__(self, *a, **k):
        raise RuntimeError("segnaposto: nei test si sostituisce am.RegistryHive con un finto hive")


_finto_registry.RegistryHive = _RegistryHiveSegnaposto
_finto_regipy.registry = _finto_registry
sys.modules.setdefault("regipy", _finto_regipy)
sys.modules.setdefault("regipy.registry", _finto_registry)

spec = importlib.util.spec_from_file_location("amcache", nc.SCRIPTS / "amcache.py")
am = importlib.util.module_from_spec(spec)
spec.loader.exec_module(am)
UTC = am.UTC


class ProvaAmcache(unittest.TestCase):
    def test_sha1_e_nome(self):
        self.assertEqual(am.sha1_da_id("0000" + "AB" * 20), "ab" * 20)
        self.assertEqual(am.sha1_da_id("ab" * 20), "ab" * 20)
        self.assertIsNone(am.sha1_da_id("0000zz"))
        self.assertEqual(am.nome_da_chiave("programma.exe|0123456789abcdef"), "programma.exe")

    def test_file_recente_con_pochi_valori(self):
        v = am.valori_da_mappa(am.MAPPA_FILE, {"ProgramId": "0000abc", "FileId": "0000" + "12" * 20})
        self.assertEqual(v, {"ProgramId": "0000abc", "SHA-1": "12" * 20})

    def test_file_con_tutti_i_valori(self):
        v = am.valori_da_mappa(am.MAPPA_FILE, {"LowerCaseLongPath": "c:\\users\\mario\\programma.exe", "Publisher": "Esempio Srl",
                                              "Size": "4096", "LinkDate": "01/02/2020 03:04:05", "IsOsComponent": "0",
                                              "Version": "1.2.3.4", "BinaryType": "pe64_amd64"})
        self.assertEqual(v["Percorso completo"], "c:\\users\\mario\\programma.exe")
        self.assertEqual(v["Dimensione (byte)"], 4096)
        self.assertEqual(v["Data di compilazione" + UTC].iso, "2020-01-02T03:04:05.000000Z")        # MM/GG/AAAA
        self.assertEqual(v["Componente del sistema operativo"], 0)

    def test_formato_vecchio_e_driver(self):
        v = am.valori_da_mappa(am.MAPPA_VECCHIO, {"15": "c:\\temp\\x.exe", "101": "0000" + "cd" * 20, "6": 77, "1": "Ditta"})
        self.assertEqual((v["Percorso completo"], v["SHA-1"], v["Dimensione (byte)"], v["Editore"]), ("c:\\temp\\x.exe", "cd" * 20, 77, "Ditta"))
        d = am.valori_da_mappa(am.MAPPA_DRIVER, {"DriverName": "esempio.sys", "DriverTimeStamp": 1577836800, "DriverSigned": 1})
        self.assertEqual(d["Data del driver" + UTC].iso, "2020-01-01T00:00:00.000000Z")

    def test_hive_rotto_negli_errori(self):
        tmp, base, cartella = nc.caso_nuovo()
        with tmp:
            nc.scrivi(base / "ingresso", "Windows/appcompat/Programs/Amcache.hve", b"regf" + b"\0" * 100)
            p, r = nc.lancia("amcache.py", cartella, base / "ingresso")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual((r["stato"], r["n_hit"], r["n_errori"]), ("riuscita", 0, 1))


# ---------------------------------------------------------------------------
# Finti oggetti per esercitare il corpo del parser (navigazione dell'hive, estrazione, errori)
# senza un vero hive di registro: si sostituisce `am.RegistryHive` con un finto hive che restituisce
# chiavi/sottochiavi/valori sintetici. Si chiama poi direttamente `am.elabora`. Tutti i dati sono INVENTATI.
# ---------------------------------------------------------------------------
FT_2020 = 132223104000000000                 # FILETIME ~2020 (100 ns dal 1601): last_modified della chiave


class FintoHeader:
    def __init__(self, last_modified=FT_2020):
        self.last_modified = last_modified


class FintoValore:
    def __init__(self, nome, valore):
        self.name = nome
        self.value = valore


class FintoSottochiave:
    def __init__(self, nome, valori=(), sottochiavi=(), last_modified=FT_2020, valori_rotti=False):
        self.name = nome
        self._valori = list(valori)
        self._sottochiavi = list(sottochiavi)
        self.header = FintoHeader(last_modified)
        self._valori_rotti = valori_rotti

    def iter_values(self):
        if self._valori_rotti:                # voce illeggibile: deve finire negli errori senza fermare il resto
            raise ValueError("valori illeggibili")
        return iter(self._valori)

    def iter_subkeys(self):
        return iter(self._sottochiavi)


class FintoChiave:
    def __init__(self, sottochiavi):
        self._s = list(sottochiavi)

    def iter_subkeys(self):
        return iter(self._s)


class FintoHive:
    """RegistryHive finto: restituisce le chiavi sintetiche presenti, altrimenti solleva come regipy."""
    def __init__(self, chiavi):
        self._chiavi = chiavi

    def get_key(self, percorso):
        if percorso in self._chiavi:
            return self._chiavi[percorso]
        raise KeyError(percorso)


class ProvaAmcacheConMock(unittest.TestCase):
    """Esercita elabora() con RegistryHive mockato (dati sintetici)."""

    def setUp(self):
        self._hive = am.RegistryHive

    def tearDown(self):
        am.RegistryHive = self._hive

    def _elabora(self, cartella, file, costruttore_hive):
        am.RegistryHive = costruttore_hive
        caso = casodb.apri(cartella)
        args = types.SimpleNamespace(copia_shadow=None)
        with caso.inizia_esecuzione(parser="amcache", versione=am.VERSIONE, ambito="prova") as es:
            am.elabora(caso, es, file, args)
        return caso, es.riepilogo()

    def test_hive_ricco_tutte_le_chiavi(self):
        tmp, base, cartella = nc.caso_nuovo()
        with tmp:
            hve = nc.scrivi(base / "ingresso", "Windows/appcompat/Programs/Amcache.hve",
                            b"regf" + struct.pack("<II", 1, 2) + b"\x00" * 500)   # sequenze diverse -> avviso
            chiavi = {
                "\\Root\\InventoryApplicationFile": FintoChiave([
                    FintoSottochiave("chrome.exe|abcdef0123456789", [
                        FintoValore("LowerCaseLongPath", "c:\\program files\\chrome\\chrome.exe"),
                        FintoValore("Name", "chrome.exe"),
                        FintoValore("Publisher", "Esempio Srl"),
                        FintoValore("ProductName", "Navigatore"),
                        FintoValore("Version", "1.2.3.4"),
                        FintoValore("Size", "4096"),
                        FintoValore("BinaryType", "pe64_amd64"),
                        FintoValore("LinkDate", "01/02/2020 03:04:05"),
                        FintoValore("IsOsComponent", "0"),
                        FintoValore("Language", "1040"),
                        FintoValore("ProgramId", "0000chromeid"),
                        FintoValore("FileId", "0000" + "ab" * 20),
                        FintoValore("LongPathHash", "chrome.exe|hash"),     # voce con campo None nella mappa: scartata
                        FintoValore("CampoIgnoto", "x"),                    # nome non in mappa: scartato
                    ]),
                    FintoSottochiave("prog.exe|deadbeef", [                 # pochi valori; data della chiave non valida
                        FintoValore("ProgramId", "0000progid"),
                        FintoValore("FileId", "0000" + "12" * 20),
                    ], last_modified="non-un-filetime"),                    # _ts cattura l'eccezione -> None
                    FintoSottochiave("rotto.exe|x", valori_rotti=True),     # iter_values solleva -> errore
                ]),
                "\\Root\\InventoryApplication": FintoChiave([
                    FintoSottochiave("{app-1}", [
                        FintoValore("Name", "Applicazione di Prova"),
                        FintoValore("Publisher", "Esempio Srl"),
                        FintoValore("Version", "9.0"),
                        FintoValore("RootDirPath", "c:\\program files\\prova"),
                        FintoValore("InstallDate", "03/04/2020 05:06:07"),
                        FintoValore("Source", "Msi"),
                        FintoValore("Type", "Application"),
                        FintoValore("UninstallString", "c:\\program files\\prova\\unins000.exe"),
                        FintoValore("ProgramId", "0000appid"),
                    ]),
                ]),
                "\\Root\\InventoryDriverBinary": FintoChiave([
                    FintoSottochiave("c:/windows/system32/drivers/esempio.sys", [
                        FintoValore("DriverName", "esempio.sys"),
                        FintoValore("DriverCompany", "Ditta Driver"),
                        FintoValore("Product", "Pacchetto Driver"),
                        FintoValore("DriverVersion", "2.0"),
                        FintoValore("DriverTimeStamp", 1577836800),         # epoch -> 2020-01-01
                        FintoValore("DriverId", "0000" + "cd" * 20),
                        FintoValore("Inf", "oem42.inf"),
                        FintoValore("DriverSigned", "1"),
                        FintoValore("Class", "System"),
                        FintoValore("ImageSize", "20480"),
                        FintoValore("DriverInBox", "0"),                    # campo None nella mappa: scartato
                    ]),
                ]),
                "\\Root\\File": FintoChiave([
                    FintoSottochiave("{volume-1}", sottochiavi=[
                        FintoSottochiave("0001", [
                            FintoValore("15", "c:\\temp\\vecchio.exe"),
                            FintoValore("101", "0000" + "ef" * 20),
                            FintoValore("6", 77),
                            FintoValore("1", "Ditta Vecchia"),
                        ]),
                        FintoSottochiave("0002", valori_rotti=True),        # errore nel formato vecchio
                    ]),
                ]),
            }
            caso, rip = self._elabora(cartella, [hve], lambda _p: FintoHive(chiavi))
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 5)             # 2 file + 1 app + 1 driver + 1 vecchio
            self.assertEqual(rip["n_errori"], 2)          # rotto.exe + 0002
            self.assertGreaterEqual(rip["n_avvisi"], 1)   # hive non chiuso (sequenze 1/2)
            file_hit = nc.hit_di(caso, "Amcache - File")
            self.assertEqual(len(file_hit), 3)
            self.assertTrue(any(h.get("SHA-1") == "ab" * 20 for h in file_hit))
            self.assertTrue(any(h.get("Percorso completo") == "c:\\program files\\chrome\\chrome.exe"
                                for h in file_hit))
            self.assertTrue(any(h.get("Nome del file") == "prog.exe" and h.get("ProgramId") == "0000progid"
                                for h in file_hit))
            self.assertTrue(any(h.get("Percorso completo") == "c:\\temp\\vecchio.exe"
                                and h.get("Nome del file") == "vecchio.exe"
                                and h.get("Origine") == "File (formato vecchio)" for h in file_hit))
            app_hit = nc.hit_di(caso, "Amcache - Applicazioni")
            self.assertEqual(len(app_hit), 1)
            self.assertEqual(app_hit[0].get("Nome"), "Applicazione di Prova")
            self.assertEqual(app_hit[0].get("Stringa di disinstallazione"),
                             "c:\\program files\\prova\\unins000.exe")
            driver_hit = nc.hit_di(caso, "Amcache - Driver")
            self.assertEqual(len(driver_hit), 1)
            self.assertEqual(driver_hit[0].get("SHA-1"), "cd" * 20)
            self.assertEqual(driver_hit[0].get("Dimensione dell'immagine"), 20480)
            caso.chiudi()

    def test_hive_senza_alcune_chiavi(self):
        tmp, base, cartella = nc.caso_nuovo()
        with tmp:
            # file non chiamato Amcache.hve e senza '.log' nel nome: esercita il ramo di ripiego di `principali`
            f = nc.scrivi(base / "ingresso", "Windows/appcompat/Programs/inventario", b"nonregf" + b"\x00" * 20)
            chiavi = {
                "\\Root\\InventoryApplication": FintoChiave([
                    FintoSottochiave("{app-solo}", [FintoValore("Name", "Solo App")]),
                ]),
                # InventoryApplicationFile, InventoryDriverBinary e Root\File assenti: get_key solleva -> k None
            }
            caso, rip = self._elabora(cartella, [f], lambda _p: FintoHive(chiavi))
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 1)
            self.assertEqual(rip["n_errori"], 0)
            self.assertEqual(rip["n_avvisi"], 0)          # intestazione non 'regf': nessun avviso di hive non chiuso
            caso.chiudi()

    def test_hive_illeggibile(self):
        tmp, base, cartella = nc.caso_nuovo()
        with tmp:
            hve = nc.scrivi(base / "ingresso", "Windows/appcompat/Programs/Amcache.hve",
                            b"regf" + struct.pack("<II", 5, 5) + b"\x00" * 500)   # sequenze uguali: nessun avviso

            def _rompe(_percorso):
                raise OSError("hive illeggibile")

            caso, rip = self._elabora(cartella, [hve], _rompe)
            self.assertEqual(rip["stato"], "riuscita")
            self.assertEqual(rip["n_hit"], 0)
            self.assertEqual(rip["n_errori"], 1)          # hive illeggibile
            self.assertEqual(rip["n_avvisi"], 0)
            caso.chiudi()


class ProvaAmcacheFunzioni(unittest.TestCase):
    """Rami di confine delle funzioni pure (decodifica dei campi)."""

    def test_sha1_non_stringa(self):
        self.assertIsNone(am.sha1_da_id(123))
        self.assertIsNone(am.sha1_da_id(None))

    def test_nome_da_chiave_vuoto(self):
        self.assertIsNone(am.nome_da_chiave("|solo-coda"))

    def test_data_testo_varie(self):
        self.assertIsNone(am._data_testo(""))
        self.assertIsNone(am._data_testo(None))
        self.assertIsNone(am._data_testo(123))
        self.assertEqual(am._data_testo("2020-03-04T05:06:07").iso, "2020-03-04T05:06:07.000000Z")
        self.assertEqual(am._data_testo("2020-03-04").iso, "2020-03-04T00:00:00.000000Z")
        self.assertIsNone(am._data_testo("aa/bb/cccc"))   # int() fallisce -> None
        self.assertIsNone(am._data_testo("corto"))        # senza T e piu' corto di 10

    def test_converti_varie(self):
        self.assertIsNone(am.converti(None, "int"))
        self.assertIsNone(am.converti("", None))
        self.assertEqual(am.converti("42", "int"), 42)
        self.assertEqual(am.converti(b"\x04\x00\x00\x00\x00\x00\x00\x00", "int"), 4)   # ramo bytes little-endian
        self.assertIsNone(am.converti("nonintero", "int"))                             # int() fallisce
        self.assertEqual(am.converti("0000" + "ab" * 20, "sha1"), "ab" * 20)
        self.assertIsNone(am.converti("xx", "epoch"))                                   # int() fallisce
        self.assertEqual(am.converti(1577836800, "epoch").iso, "2020-01-01T00:00:00.000000Z")
        self.assertEqual(am.converti(123, None), "123")                                 # ramo finale: non stringa
        self.assertEqual(am.converti("ciao", None), "ciao")


if __name__ == "__main__":
    unittest.main(verbosity=1)
