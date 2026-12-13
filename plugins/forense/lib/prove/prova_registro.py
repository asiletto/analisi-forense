# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova della libreria `registro` (lettore di hive del registro di Windows) con dati sintetici.

    uv run plugins/forense/lib/prove/prova_registro.py

`registro` non è un parser: è il modulo condiviso che apre gli hive in sola lettura, riproduce i registri di
transazione HvLE (.LOG1/.LOG2) senza riportare l'hive indietro nel tempo, ricava il profilo/SID di un hive
per utente e offre piccole utilità di lettura. La vera analisi del formato REGF la fa `regipy`; qui si esercita
tutto il codice di `registro` costruendo in memoria hive REGF sintetici minimi e i relativi log.

Per non riscrivere il costruttore di hive si riusa quello già collaudato di
`skills/artefatti-windows/prove/prova_registro_utente.py` (`Chiave`, `crea_hive`, `crea_log_hvle`): un REGF con
una sola hbin e celle nk/vk/lf. Gli hive sintetici esercitano i tipi di valore (REG_SZ, REG_EXPAND_SZ,
REG_DWORD, REG_QWORD, REG_BINARY, REG_MULTI_SZ), i timestamp LastWrite, il ControlSet di un SYSTEM, il SID dalla
radice di un UsrClass e dalle ProcessedSearchRoots di un NTUSER; i test puri coprono il replay dei log (voci
stantie, buchi di sequenza, formato DIRT, intestazione non valida), il riconoscimento del profilo dal percorso
e tutte le funzioni di appoggio. Nessun accesso di rete, nessun dato reale: date nel 2020, utente `mario`,
SID e indirizzi 192.0.2.x inventati, scritture solo in cartelle temporanee.
"""
import datetime
import struct
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

LIB = Path(__file__).resolve().parents[1]                       # .../forense/lib
PLUGIN = LIB.parent                                             # .../forense
SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"
PROVE = PLUGIN / "skills" / "artefatti-windows" / "prove"
sys.path.insert(0, str(LIB))
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(PROVE))

import registro as reg                                           # noqa: E402
import tempo                                                     # noqa: E402
from regipy.registry import RegistryHive                         # noqa: E402
from prova_registro_utente import Chiave, crea_hive, crea_log_hvle, FT_2020, MIN   # noqa: E402

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


# ---------------------------------------------------------------- hive sintetici

def hive_dati() -> tuple[bytes, dict]:
    """Un hive con una chiave `Dati` che usa tutti i tipi di valore e una sottochiave con timestamp proprio."""
    r = Chiave("ROOT")
    k = r.percorso("Dati")
    k.sz("testo", "ciao")                                                   # REG_SZ
    k.val("espandi", 2, "%TEMP%\\x".encode("utf-16-le") + b"\0\0")          # REG_EXPAND_SZ
    k.dword("numero", 7)                                                    # REG_DWORD
    k.val("grande", 11, struct.pack("<Q", 0x1122334455667788))              # REG_QWORD
    k.bin("binario", b"\x01\x02\x03\x04\x05\x06")                           # REG_BINARY
    k.val("multi", 7, "alfa\x00beta\x00\x00".encode("utf-16-le"))          # REG_MULTI_SZ
    k.bin("MRUListEx", struct.pack("<III", 1, 0, 0xFFFFFFFF))
    k.sotto("Figlia", FT_2020 + 3 * MIN).sz("x", "y")
    return crea_hive(r, "NTUSER.DAT")


def hive_system() -> bytes:
    r = Chiave("ROOT")
    r.percorso("Select").dword("Current", 1)
    r.percorso("ControlSet001").percorso("Services\\Uno").dword("Start", 2)
    return crea_hive(r, "SYSTEM")[0]


def hive_system_senza_select() -> bytes:
    r = Chiave("ROOT")
    r.percorso("Altro").dword("x", 1)
    return crea_hive(r, "SYSTEM")[0]


def hive_usrclass_con_sid() -> bytes:
    r = Chiave(f"{SID}_Classes")
    r.percorso("Local Settings").dword("x", 1)
    return crea_hive(r, "UsrClass.dat")[0]


def hive_ntuser_con_search_roots() -> bytes:
    r = Chiave("ROOT")
    r.percorso(r"Software\Microsoft\Windows Search\ProcessedSearchRoots\0000").sz("", f"defaultroot://{{{SID}}}/")
    return crea_hive(r, "NTUSER.DAT")[0]


def hive_min(seq1=7, seq2=7, dimensione=4096 + 4096) -> bytes:
    """Hive solo intestazione+hbin azzerata, per i test puri di rigioca_log (non si apre con regipy)."""
    return bytes(bytearray(b"regf" + struct.pack("<II", seq1, seq2)).ljust(dimensione, b"\0"))


# ---------------------------------------------------------------- oggetti finti

class CasoOk:
    def __init__(self, percorso):
        self._p = percorso

    def sorgente_da_file(self, p):
        return 5

    def info_sorgente(self, sid):
        return {"percorso": self._p}


class CasoRotto:
    def sorgente_da_file(self, p):
        raise RuntimeError("niente sorgente")


class RootCattiva:
    @property
    def name(self):
        raise RuntimeError("radice illeggibile")


class HiveRootCattiva:
    root = RootCattiva()

    def get_key(self, percorso):
        raise KeyError(percorso)


# ================================================================ test puri

class ProvaVociHvleEReplay(unittest.TestCase):
    def test_intestazione_non_valida(self):
        nuovo, e = reg.rigioca_log(b"xxxx", [b"qualcosa"])
        self.assertFalse(e.applicati)
        self.assertEqual(nuovo, b"xxxx")
        self.assertIn("intestazione", e.testo)

    def test_nessun_log_e_hive_sporco(self):
        h = hive_min(seq1=8, seq2=7)                 # seq1 != seq2 -> sporco
        nuovo, e = reg.rigioca_log(h, [])
        self.assertFalse(e.applicati)
        self.assertTrue(e.sporco)
        self.assertEqual(nuovo, h)
        self.assertIn("nessun registro", e.testo)
        # anche una lista di log tutti vuoti conta come "nessun registro"
        self.assertFalse(reg.rigioca_log(hive_min(), [b"", b""])[1].applicati)

    def test_formato_dirt_non_applicato(self):
        h = hive_min()
        log = bytearray(b"regf" + struct.pack("<II", 7, 7)).ljust(516, b"\0")
        log[512:516] = b"DIRT"                        # vecchio formato, nessuna voce HvLE
        nuovo, e = reg.rigioca_log(h, [bytes(log)])
        self.assertFalse(e.applicati)
        self.assertIn("DIRT", e.testo)
        self.assertEqual(nuovo, h)

    def test_voce_hvle_malformata_si_ferma(self):
        # una voce HvLE con dimensione impossibile: _voci_hvle si ferma, niente da applicare
        log = bytearray(b"regf" + struct.pack("<II", 7, 7)).ljust(512, b"\0")
        log += b"HvLE" + struct.pack("<IIIII", 10, 0, 7, 0, 0)     # dim 10 < 40 -> break
        log = bytes(log).ljust(1024, b"\0")
        nuovo, e = reg.rigioca_log(hive_min(), [log])
        self.assertFalse(e.applicati)
        self.assertEqual(nuovo, hive_min())

    def test_log_applicato_estende_e_aggiorna_dim_bin(self):
        h = hive_min(dimensione=4096 + 4096)
        coda = len(h) - 4096                           # offset all'estremità: la pagina estende il buffer
        pagina = b"P" * 512
        log = crea_log_hvle(h, 7, [(coda, pagina)])
        nuovo, e = reg.rigioca_log(h, [log])
        self.assertTrue(e.applicati)
        self.assertEqual(e.voci_applicate, 1)
        self.assertEqual(e.pagine, 1)
        self.assertGreater(len(nuovo), len(h))         # il buffer è stato esteso
        self.assertEqual(nuovo[4096 + coda:4096 + coda + 512], pagina)
        self.assertEqual(struct.unpack_from("<II", nuovo, 4), (8, 8))   # sequenza avanzata
        self.assertEqual(str(e), e.testo)              # EsitoLog.__str__

    def test_sequenza_stantia_e_buco(self):
        h = hive_min()
        pg = [(0, b"Z" * 512)]
        stantio = crea_log_hvle(h, 5, pg)              # 5 < 7: già incorporata
        n1, e1 = reg.rigioca_log(h, [stantio])
        self.assertEqual(e1.voci_applicate, 0)
        self.assertEqual(n1, h)
        self.assertIn("incorporate", e1.testo)
        salto = crea_log_hvle(h, 9, pg)                # 9 con buco (manca la 7/8): non si applica
        self.assertEqual(reg.rigioca_log(h, [salto])[1].voci_applicate, 0)

    def test_catena_di_voci_in_ordine(self):
        h = hive_min()
        pg = lambda c: [(0, c * 512)]
        log = crea_log_hvle(h, 8, pg(b"C"), extra_vecchie=[(6, pg(b"X")), (7, pg(b"B"))])
        nuovo, e = reg.rigioca_log(h, [log])
        self.assertEqual((e.voci_applicate, e.pagine), (2, 2))   # applica 7 e 8, non la vecchia 6
        self.assertEqual(nuovo[4096:4097], b"C")                 # l'ultima voce vince
        self.assertEqual(e.sequenza_log_max, 8)


class ProvaFileLog(unittest.TestCase):
    def test_elenco_log_accanto_all_hive(self):
        with TemporaryDirectory() as d:
            base = Path(d)
            (base / "SYSTEM").write_bytes(b"regf")
            (base / "SYSTEM.LOG1").write_bytes(b"x")
            (base / "SYSTEM.LOG2").write_bytes(b"y")
            (base / "SYSTEM.altro").write_bytes(b"z")
            nomi = [p.name.lower() for p in reg.file_log(base / "SYSTEM")]
            self.assertEqual(nomi, ["system.log1", "system.log2"])

    def test_cartella_inesistente(self):
        self.assertEqual(reg.file_log(Path("/non/esiste/affatto/SYSTEM")), [])


class ProvaUtilita(unittest.TestCase):
    def test_testo(self):
        self.assertIsNone(reg.testo(None))
        self.assertIsNone(reg.testo(b"\x00\x01"))                 # i binari non si convertono
        self.assertEqual(reg.testo(["a", "b", ""]), "a, b")
        self.assertEqual(reg.testo("  x\x00 "), "x")
        self.assertIsNone(reg.testo("\x00"))                      # resta vuoto -> None
        self.assertEqual(reg.testo(42), "42")

    def test_basename_win(self):
        self.assertIsNone(reg.basename_win(None))
        self.assertIsNone(reg.basename_win(""))
        self.assertEqual(reg.basename_win(r"C:\a\b.exe"), "b.exe")
        self.assertEqual(reg.basename_win("C:/a/cart/"), "cart")
        self.assertIsNone(reg.basename_win("\\"))

    def test_spezza_comando(self):
        self.assertEqual(reg.spezza_comando(""), (None, None))
        self.assertEqual(reg.spezza_comando("   "), (None, None))
        self.assertEqual(reg.spezza_comando(r'"C:\a b\x.exe" /q'), (r"C:\a b\x.exe", r'"C:\a b\x.exe" /q'))
        self.assertEqual(reg.spezza_comando('"senzachiusura'), ("senzachiusura", '"senzachiusura'))
        self.assertEqual(reg.spezza_comando(r"C:\x\b.exe -opt")[0], r"C:\x\b.exe")
        self.assertEqual(reg.spezza_comando("soloparola"), ("soloparola", "soloparola"))
        self.assertEqual(reg.spezza_comando("cmd pippo"), ("cmd", "cmd pippo"))

    def test_sid_da_bytes(self):
        self.assertIsNone(reg.sid_da_bytes(b""))
        self.assertIsNone(reg.sid_da_bytes(b"\x02\x05" + b"\0" * 6))       # revisione != 1
        buono = bytes([1, 5]) + (5).to_bytes(6, "big") + struct.pack("<5I", 21, 111, 222, 333, 1001)
        self.assertEqual(reg.sid_da_bytes(buono), "S-1-5-21-111-222-333-1001")
        corto = bytes([1, 5]) + (5).to_bytes(6, "big") + struct.pack("<2I", 21, 111)
        self.assertIsNone(reg.sid_da_bytes(corto))                         # troppo corto per n sottoautorità

    def test_filetime_da_valore(self):
        self.assertIsNone(reg.filetime_da_valore(None))
        aware = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
        self.assertIsNotNone(reg.filetime_da_valore(aware))
        naive = datetime.datetime(2020, 1, 1)
        self.assertIsNotNone(reg.filetime_da_valore(naive))                # senza fuso -> UTC
        self.assertIsNotNone(reg.filetime_da_valore(struct.pack("<Q", FT_2020)))
        self.assertIsNone(reg.filetime_da_valore(b"\x00\x01"))             # meno di 8 byte
        self.assertIsNotNone(reg.filetime_da_valore(FT_2020))
        self.assertIsNone(reg.filetime_da_valore("testo"))                 # tipo non gestito

    def test_come_bytes(self):
        self.assertEqual(reg.come_bytes(b"\x01\x02"), b"\x01\x02")
        self.assertEqual(reg.come_bytes("deadbeef"), bytes.fromhex("deadbeef"))
        self.assertEqual(reg.come_bytes("non-hex!"), "non-hex!".encode("utf-16-le"))
        self.assertEqual(reg.come_bytes(123), b"")

    def test_rot13(self):
        self.assertEqual(reg.rot13(reg.rot13("Programma.exe")), "Programma.exe")

    def test_ordine_mru(self):
        self.assertEqual(reg.ordine_mru({}), [])
        vals = {"MRUListEx": (struct.pack("<III", 2, 0, 0xFFFFFFFF), 3)}
        self.assertEqual(reg.ordine_mru(vals), [2, 0])

    def test_pulisci(self):
        self.assertEqual(reg.pulisci(None), "")
        self.assertEqual(reg.pulisci("a\x00b\x01c"), "abc")


class ProvaRiconosci(unittest.TestCase):
    def test_ntuser(self):
        self.assertEqual(reg.riconosci("Users/mario/NTUSER.DAT").origine, "utente")
        self.assertEqual(reg.riconosci("Users/Default/NTUSER.DAT").origine, "default")
        self.assertEqual(reg.riconosci("Documents and Settings/mario/NTUSER.DAT").hive, "NTUSER")
        srv = reg.riconosci("Windows/ServiceProfiles/LocalService/NTUSER.DAT")
        self.assertEqual((srv.origine, srv.sid), ("servizio", "S-1-5-19"))
        sysp = reg.riconosci("Windows/System32/config/systemprofile/NTUSER.DAT")
        self.assertEqual((sysp.origine, sysp.sid), ("sistema", "S-1-5-18"))
        self.assertEqual(reg.riconosci("qualunque/NTUSER.DAT").origine, "utente")   # ripiego

    def test_usrclass(self):
        u = reg.riconosci("Users/mario/AppData/Local/Microsoft/Windows/UsrClass.dat")
        self.assertEqual((u.utente, u.hive, u.origine), ("mario", "UsrClass", "utente"))
        d = reg.riconosci("Users/Default User/AppData/Local/Microsoft/Windows/UsrClass.dat")
        self.assertEqual(d.origine, "default")
        xp = reg.riconosci("Documents and Settings/mario/Local Settings/Application Data/Microsoft/Windows/UsrClass.dat")
        self.assertEqual(xp.hive, "UsrClass")
        srv = reg.riconosci("Windows/ServiceProfiles/LocalService/AppData/Local/Microsoft/Windows/UsrClass.dat")
        self.assertEqual(srv.origine, "servizio")
        self.assertEqual(reg.riconosci("UsrClass.dat").utente, "?")                  # ripiego

    def test_non_hive_utente(self):
        self.assertIsNone(reg.riconosci("Windows/System32/config/SYSTEM"))


class ProvaPercorsoVolume(unittest.TestCase):
    def test_dalla_sorgente(self):
        caso = CasoOk(r"Windows\System32\config\SYSTEM")
        self.assertEqual(reg.percorso_volume(caso, Path("x")), "Windows/System32/config/SYSTEM")

    def test_sorgente_vuota_ripiega_sul_nome(self):
        caso = CasoOk("")                                                   # percorso vuoto -> ripiego
        p = Path("/tmp/caso/estratti/P3/Users/mario/NTUSER.DAT")
        self.assertEqual(reg.percorso_volume(caso, p), "Users/mario/NTUSER.DAT")

    def test_eccezione_e_senza_partizione(self):
        caso = CasoRotto()
        p = Path("/qualunque/cosa/NTUSER.DAT")
        self.assertEqual(reg.percorso_volume(caso, p), str(p))             # nessun /P<n>/ -> percorso intero


# ================================================================ test con regipy (hive aperti)

class ProvaHive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.dati_dir = base / "dati"
        cls.dati_dir.mkdir()
        hive, pos = hive_dati()
        (cls.dati_dir / "NTUSER.DAT").write_bytes(hive)
        cls.pos = pos
        cls.hive_bytes = hive
        # hive con log di transazione da applicare (sequenza = quella dell'hive)
        cls.log_dir = base / "conlog"
        cls.log_dir.mkdir()
        off = pos[("Dati", "testo")]                                       # valore allocato -> offset noto
        pagina_off = (off - 4096) & ~511
        pagina = bytearray(hive[4096 + pagina_off:4096 + pagina_off + 512])
        i = off - 4096 - pagina_off
        pagina[i:i + 8] = "miao".encode("utf-16-le")                       # stessa lunghezza di "ciao"
        (cls.log_dir / "NTUSER.DAT").write_bytes(hive)
        (cls.log_dir / "NTUSER.DAT.LOG1").write_bytes(crea_log_hvle(hive, 7, [(pagina_off, bytes(pagina))]))
        # hive con log stantio (non si applica)
        cls.stantio_dir = base / "stantio"
        cls.stantio_dir.mkdir()
        (cls.stantio_dir / "NTUSER.DAT").write_bytes(hive)
        (cls.stantio_dir / "NTUSER.DAT.LOG1").write_bytes(crea_log_hvle(hive, 3, [(pagina_off, bytes(pagina))]))
        # SYSTEM con e senza Select
        cls.sys_dir = base / "sys"
        cls.sys_dir.mkdir()
        (cls.sys_dir / "SYSTEM").write_bytes(hive_system())
        cls.sys2_dir = base / "sys2"
        cls.sys2_dir.mkdir()
        (cls.sys2_dir / "SYSTEM").write_bytes(hive_system_senza_select())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_apertura_e_accesso_senza_log(self):
        with reg.Hive(self.dati_dir / "NTUSER.DAT") as h:
            self.assertIsNotNone(h.chiave("Dati"))
            self.assertIsNotNone(h.chiave(""))                             # radice
            self.assertIsNone(h.chiave("NonEsiste"))
            self.assertEqual([k.name for k in h.sottochiavi("Dati")], ["Figlia"])
            self.assertEqual(h.sottochiavi("NonEsiste"), [])
            self.assertEqual(h.sottochiavi(object()), [])                  # oggetto senza iter_subkeys
            vals = h.valori("Dati")
            self.assertEqual(vals["testo"], "ciao")
            self.assertEqual(vals["numero"], 7)
            self.assertEqual(vals["grande"], 0x1122334455667788)
            self.assertIsInstance(vals["binario"], (bytes, bytearray))
            self.assertIn("alfa", vals["multi"])
            self.assertEqual(h.valori("NonEsiste"), {})
            self.assertEqual(h.valori(object()), {})
            tipi = h.valori_tipi("Dati")
            self.assertEqual(tipi["testo"][1], "REG_SZ")
            self.assertEqual(tipi["grande"][1], "REG_QWORD")
            self.assertEqual(h.valori_tipi("NonEsiste"), {})               # chiave assente
            self.assertEqual(h.valori_tipi(object()), {})
            self.assertIn("nessun registro", h.esito_log.testo)

    def test_scritto(self):
        with reg.Hive(self.dati_dir / "NTUSER.DAT") as h:
            figlia = h.sottochiavi("Dati")[0]
            self.assertEqual(reg.scritto(figlia).iso, tempo.da_filetime(FT_2020 + 3 * MIN).iso)
        self.assertIsNone(reg.scritto(None))
        self.assertIsNone(reg.scritto(object()))                           # header illeggibile

    def test_log_applicato(self):
        with reg.Hive(self.log_dir / "NTUSER.DAT") as h:
            self.assertTrue(h.esito_log.applicati)
            self.assertEqual(h.valori("Dati")["testo"], "miao")            # il log ha cambiato il valore

    def test_log_stantio_non_applicato(self):
        with reg.Hive(self.stantio_dir / "NTUSER.DAT") as h:
            self.assertFalse(h.esito_log.applicati)
            self.assertEqual(h.valori("Dati")["testo"], "ciao")

    def test_senza_applica_log(self):
        with reg.Hive(self.log_dir / "NTUSER.DAT", applica_log=False) as h:
            self.assertEqual(h.valori("Dati")["testo"], "ciao")           # log ignorati

    def test_control_set(self):
        with reg.Hive(self.sys_dir / "SYSTEM") as h:
            self.assertEqual(h.control_set(), "ControlSet001")
        with reg.Hive(self.sys2_dir / "SYSTEM") as h:
            self.assertEqual(h.control_set(), "ControlSet001")             # ripiego senza Select

    def test_apri_hive_con_e_senza_log(self):
        hive, info = reg.apri_hive(self.log_dir / "NTUSER.DAT")
        self.assertGreater(info["voci_applicate"], 0)
        self.assertEqual(hive.get_key("\\Dati").get_value("testo"), "miao")
        hive2, info2 = reg.apri_hive(self.dati_dir / "NTUSER.DAT")
        self.assertEqual(info2["voci_applicate"], 0)
        self.assertEqual(info2["sequenze"], (7, 7))

    def test_valori_modulo(self):
        h = RegistryHive(str(self.dati_dir / "NTUSER.DAT"))
        v = reg.valori(h.get_key("\\Dati"))
        self.assertEqual(v["numero"][0], 7)
        self.assertEqual(v["testo"][1], "REG_SZ")

    def test_sottochiave_e_prendi_chiave(self):
        h = RegistryHive(str(self.dati_dir / "NTUSER.DAT"))
        radice = h.get_key("\\")
        self.assertIsNotNone(reg.sottochiave(radice, "Dati"))
        self.assertIsNone(reg.sottochiave(object(), "Dati"))               # eccezione -> None
        self.assertIsNotNone(reg.prendi_chiave(h, "\\Dati"))
        self.assertIsNone(reg.prendi_chiave(h, "\\NonEsiste"))


class ProvaSidDallHive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.uc = base / "UsrClass.dat"
        cls.uc.write_bytes(hive_usrclass_con_sid())
        cls.nt = base / "NTUSER.DAT"
        cls.nt.write_bytes(hive_ntuser_con_search_roots())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_sid_dalla_radice(self):
        h = RegistryHive(str(self.uc))
        self.assertEqual(reg.sid_dall_hive(h), SID)

    def test_sid_dalle_search_roots(self):
        h = RegistryHive(str(self.nt))
        self.assertEqual(reg.sid_dall_hive(h), SID)

    def test_radice_illeggibile_e_niente_sid(self):
        self.assertIsNone(reg.sid_dall_hive(HiveRootCattiva()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
