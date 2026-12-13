# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser dei residui dell'$MFT con un $MFT sintetico (record da 1024 byte con correzioni di fine settore).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_mft_residui.py

Record: 0 = $MFT; 5 = radice; 40 = cartella "Documenti"; 50 = file in uso con date normali; 51 = file in uso con
creazione $SI anteriore a $FN e date senza frazione di secondo (date discordanti); 52 = file NON in uso (cancellato);
53 = record rotto (correzioni non valide: errore/avviso, il resto prosegue).
"""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

_spec = importlib.util.spec_from_file_location("mft_residui", nc.SCRIPTS / "mft_residui.py")
mft_residui = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mft_residui)

FT_2020 = 132223104000000000
SEC = 10_000_000


def attributo(tipo: int, contenuto: bytes) -> bytes:
    lung = (24 + len(contenuto) + 7) & ~7
    return (struct.pack("<IIBBHHH", tipo, lung, 0, 0, 0, 0, 0) + struct.pack("<IHH", len(contenuto), 24, 0)).ljust(24, b"\0") \
        + contenuto.ljust(lung - 24, b"\0")


def record(num, seq, flags, madre, madre_seq, nome, si, fn, dimensione=0, rotto=False):
    si_c = struct.pack("<4QIIIIIIQQ", *si, 0x20, 0, 0, 0, 0, 0, 0, 0)
    n = nome.encode("utf-16-le")
    fn_c = struct.pack("<Q4QQQIIBB", madre | (madre_seq << 48), *fn, dimensione, dimensione, 0x20, 0, len(nome), 1) + n
    corpo = attributo(0x10, si_c) + attributo(0x30, fn_c) + struct.pack("<I", 0xFFFFFFFF)
    r = bytearray(1024)
    r[0:4] = b"FILE"
    struct.pack_into("<HHQHHHHIIQHHI", r, 4, 0x30, 3, 0, seq, 1, 0x38, flags, 0x38 + len(corpo), 1024, 0, 0, 0, num)
    r[0x38:0x38 + len(corpo)] = corpo
    usn = 0x0005
    r[0x30:0x32] = struct.pack("<H", usn)
    for i in (1, 2):
        r[0x30 + 2 * i:0x32 + 2 * i] = r[i * 512 - 2:i * 512]
        r[i * 512 - 2:i * 512] = struct.pack("<H", usn if not (rotto and i == 2) else 0xBEEF)
    return bytes(r)


def mft_sintetico() -> bytes:
    t = FT_2020
    normali = (t, t, t, t)
    recs = {
        5: record(5, 5, 3, 5, 5, ".", normali, normali),
        40: record(40, 2, 3, 5, 5, "Documenti", normali, normali),
        50: record(50, 1, 1, 40, 2, "normale.txt", (t + 5 * SEC, t + 6 * SEC, t + 7 * SEC, t + 8 * SEC), (t + 5 * SEC, t + 6 * SEC, t + 7 * SEC, t + 8 * SEC), 10),
        # SI creato un giorno prima di FN e senza frazioni di secondo
        51: record(51, 1, 1, 40, 2, "sospetto.exe", (t - 864000 * SEC, t - 864000 * SEC, t, t), (t, t, t, t), 99),
        52: record(52, 3, 0, 40, 2, "cancellato.doc", (t + 5 * SEC, t + 6 * SEC, t + 7 * SEC, t + 8 * SEC), (t + 5 * SEC, t + 6 * SEC, t + 7 * SEC, t + 8 * SEC), 4242),
        53: record(53, 1, 1, 40, 2, "rotto.txt", normali, normali, rotto=True),
    }
    # 54 = record con firma BAAD (saltato, contato nell'avviso); 55 = record di estensione (base != 0: leggi_record lo scarta)
    recs[54] = b"BAAD" + bytes(1020)
    est = bytearray(record(55, 1, 1, 40, 2, "estensione.txt", normali, normali))
    struct.pack_into("<Q", est, 0x20, 1)                                    # riferimento al record base non nullo
    recs[55] = bytes(est)
    out = bytearray(64 * 1024)
    for n, r in recs.items():
        out[n * 1024:(n + 1) * 1024] = r
    out[0:4] = b"FILE"
    struct.pack_into("<I", out, 0x1C, 1024)
    return bytes(out)


class ProvaMftResidui(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        caso = casodb.apri(cls.cartella)
        part = caso.aggiungi_sorgente("partizione", "P3")
        caso.aggiungi_sorgente("cartella", "Documenti", padre_id=part, voce=40, voce_mft="40-144-1")   # tabella sorgente: percorso della madre
        mft = nc.scrivi(cls.cartella, "estratti/P3/$MFT", mft_sintetico())
        sid = caso.aggiungi_sorgente("file", "$MFT", padre_id=part, voce=0, voce_mft="0-128-1", dimensione=mft.stat().st_size)
        caso.registra_estratto(sid, mft, "mft", mft.stat().st_size, None, None, None)
        caso.chiudi()
        cls.ingresso = cls.cartella / "estratti" / "P3"
        cls.p, cls.r = nc.lancia("mft_residui.py", cls.cartella, cls.ingresso, "P3")
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_riepilogo(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        self.assertEqual(self.r["hit_per_tipo"], {"MFT - Voci non allocate": 1, "MFT - Date discordanti": 1})
        self.assertEqual(self.r["n_avvisi"], 1)                                           # il record con correzioni non valide

    def test_voce_non_allocata(self):
        c = nc.hit_di(self.caso, "MFT - Voci non allocate")[0]
        self.assertEqual((c["Nome del file"], c["MFT Record Number"], c["MFT Sequence Number"]), ("cancellato.doc", 52, 3))
        self.assertEqual(c["Dimensione (byte)"], 4242)
        self.assertEqual(c["SI Created Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:05.000000Z")
        self.assertEqual(c["Percorso completo"], "Documenti/cancellato.doc")
        self.assertEqual((c["Parent MFT Record Number"], c["Madre riusata"]), (40, 0))

    def test_date_discordanti(self):
        c = nc.hit_di(self.caso, "MFT - Date discordanti")[0]
        self.assertEqual(c["Nome del file"], "sospetto.exe")
        self.assertEqual(c["Differenza creazione FN - SI (s)"], 864000.0)
        self.assertIn("creazione $SI precedente a creazione $FN", c["Criteri"])
        self.assertIn("senza frazione di secondo", c["Criteri"])
        self.assertEqual(c["SI Created Date/Time - UTC (yyyy-mm-dd)"], "2019-12-22T00:00:00.000000Z")

    def test_file_normale_non_segnalato(self):
        nomi = [h["Nome del file"] for t in ("MFT - Date discordanti", "MFT - Voci non allocate") for h in nc.hit_di(self.caso, t)]
        self.assertNotIn("normale.txt", nomi)
        self.assertNotIn("rotto.txt", nomi)

    def test_rilancio(self):
        self.caso.chiudi()
        p, r = nc.lancia("mft_residui.py", self.cartella, self.ingresso, "P3")
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 2)


def _attr_res(tipo, contenuto):
    """Attributo residente: intestazione di 24 byte, offset del contenuto 24."""
    lung = (24 + len(contenuto) + 7) & ~7
    h = bytearray(24)
    struct.pack_into("<II", h, 0, tipo, lung)
    struct.pack_into("<IHH", h, 16, len(contenuto), 24, 0)
    return bytes(h) + contenuto.ljust(lung - 24, b"\0")


def _si(c, m, mm, a):
    return struct.pack("<4QIIIIIIQQ", c, m, mm, a, 0x20, 0, 0, 0, 0, 0, 0, 0)


def _fn(madre, madre_seq, nome, date, reale=0):
    n = nome.encode("utf-16-le")
    return struct.pack("<Q4QQQIIBB", madre | (madre_seq << 48), *date, reale, reale, 0x20, 0, len(nome), 1) + n


def _rec(attrs=b"", base=0, flags=1, seq=1, attr_off=0x38):
    r = bytearray(1024)
    r[0:4] = b"FILE"
    struct.pack_into("<H", r, 0x10, seq)
    struct.pack_into("<H", r, 0x14, attr_off)
    struct.pack_into("<H", r, 0x16, flags)
    struct.pack_into("<Q", r, 0x20, base)
    corpo = attrs + struct.pack("<I", 0xFFFFFFFF)
    r[attr_off:attr_off + len(corpo)] = corpo
    return r


class ProvaFunzioni(unittest.TestCase):
    """Funzioni pure del parser con record costruiti a mano (rami di guardia non toccati dall'$MFT sintetico)."""

    def test_applica_fixup_settore_oltre_la_fine(self):
        r = bytearray(600)                                  # fc dichiara 3 settori ma il record e' piu' corto
        struct.pack_into("<HH", r, 4, 0x30, 3)
        r[0x30:0x32] = b"\x05\x00"
        r[510:512] = b"\x05\x00"                            # il primo controllo coincide; il secondo settore cade oltre la fine
        self.assertTrue(mft_residui.applica_fixup(r))

    def test_record_di_estensione(self):
        r = _rec(_attr_res(0x30, _fn(40, 2, "x.txt", (FT_2020,) * 4)), base=(5 << 48) | 1)
        self.assertIsNone(mft_residui.leggi_record(r))

    def test_record_senza_file_name(self):
        r = _rec(_attr_res(0x10, _si(FT_2020, FT_2020, FT_2020, FT_2020)))   # solo $SI, nessun $FN
        self.assertIsNone(mft_residui.leggi_record(r))

    def test_data_residente_e_non_residente(self):
        fn = _attr_res(0x30, _fn(40, 2, "dato.bin", (FT_2020,) * 4))
        res = _rec(fn + _attr_res(0x80, b"ABCDEFGH"))                        # $DATA residente
        r = mft_residui.leggi_record(res)
        self.assertEqual(r["dati"], 8)                                       # lunghezza del contenuto residente
        nonres = bytearray(0x48)
        struct.pack_into("<II", nonres, 0, 0x80, 0x48)
        nonres[8] = 1                                                        # non residente
        struct.pack_into("<Q", nonres, 0x30, 99999)                          # dimensione reale
        r = mft_residui.leggi_record(_rec(fn + bytes(nonres)))
        self.assertEqual(r["dati"], 99999)

    def test_criteri_senza_standard_information(self):
        self.assertEqual(mft_residui.criteri({"si": None, "fn": {"date": (FT_2020,) * 4}}), ([], None))

    def test_sequenze_senza_partizione(self):
        tmp, base, cartella = nc.caso_nuovo()
        caso = casodb.apri(cartella)
        sid = caso.aggiungi_sorgente("file", "$MFT", voce=0, voce_mft="0-128-1")   # senza padre_id
        self.assertEqual(mft_residui.sequenze_e_cartelle(caso, sid), {})
        caso.chiudi()
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=1)
