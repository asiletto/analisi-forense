# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser del $LogFile con un log sintetico (16 pagine da 4096 byte, nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_logfile.py

Costruisce pagine RCRD con correzioni di fine settore e record LFS (con LSN coerenti con l'offset nel file) che
descrivono transazioni di creazione, cancellazione, rinomina, spostamento e modifica di file, un record che
passa da una pagina alla successiva, un record di punto di controllo con lo stesso identificativo di transazione
(che non deve spostare lo "Starting LSN"), un USN con motivo diverso da estensione/troncamento (nessun hit)
e una pagina corrotta (saltata). Poi lancia il parser dalla riga di comando.
"""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

_spec = importlib.util.spec_from_file_location("logfile", nc.SCRIPTS / "logfile.py")
logfile = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(logfile)

FT_2020 = 132223104000000000
SEC = 10_000_000
DIM = 16 * 4096
GIRO = 3 * (DIM // 8)                       # LSN = giro * (DIM/8) + offset/8


def voce_indice(rec, seq, madre, madre_seq, nome, ns, date):
    n = nome.encode("utf-16-le")
    chiave = struct.pack("<Q4QQQIIBB", madre | (madre_seq << 48), *date, 0, 0, 0x20, 0, len(nome), ns) + n
    lung = (16 + len(chiave) + 7) & ~7
    return (struct.pack("<QHHHH", rec | (seq << 48), lung, len(chiave), 0, 0) + chiave).ljust(lung, b"\0")


def usn2(usn, rec, seq, madre, madre_seq, motivo, nome, ts):
    n = nome.encode("utf-16-le")
    rl = (60 + len(n) + 7) & ~7
    return (struct.pack("<IHHQQqQIIIIHH", rl, 2, 0, rec | (seq << 48), madre | (madre_seq << 48), usn, ts, motivo, 0, 0, 0x20, len(n), 60)
            + n).ljust(rl, b"\0")


def record(lsn, tid, ro, uo, redo=b"", undo=b"", vcn=0, cbo=0):
    pad = lambda b: b.ljust((len(b) + 7) & ~7, b"\0")
    redo, undo = pad(redo), pad(undo)
    cd = struct.pack("<HHHHHHHHHHHHQ", ro, uo, 40, len(redo), 40 + len(redo), len(undo), 24, 1, 0, 0, cbo, 0, vcn) + bytes(8) + redo + undo
    return struct.pack("<QQQIHHIIH6x", lsn, 0, 0, len(cd), 0, 0, 1, tid, 0) + cd


class Scrittore:
    """Dispone i record nelle pagine 4.. come farebbe NTFS: intestazione di 0x40 byte per pagina, record che continuano nella pagina dopo."""

    def __init__(self):
        self.off = 4 * 4096 + 0x40
        self.pagine = {}                  # numero -> bytearray
        self.lsn_pagina = {}

    def aggiungi(self, costruisci):
        self.off = (self.off + 7) & ~7
        lsn = GIRO + self.off // 8
        dati = costruisci(lsn)
        pos, resto = self.off, dati
        while resto:
            p = pos // 4096
            pg = self.pagine.setdefault(p, bytearray(4096))
            spazio = 4096 - pos % 4096
            pg[pos % 4096:pos % 4096 + min(spazio, len(resto))] = resto[:spazio]
            self.lsn_pagina[p] = max(self.lsn_pagina.get(p, 0), lsn)
            resto = resto[spazio:]
            pos = (p + 1) * 4096 + 0x40 if resto else pos + min(spazio, len(dati))
        self.off = pos
        return lsn

    def file(self, pagina_corrotta=None):
        out = bytearray(DIM)
        out[0:4] = b"RSTR"
        out[4096:4100] = b"RSTR"
        for p, pg in self.pagine.items():
            pg[0:4] = b"RCRD"
            struct.pack_into("<HHQ", pg, 4, 0x28, 9, self.lsn_pagina[p])
            usa = 0x0007
            pg[0x28:0x2A] = struct.pack("<H", usa)
            for i in range(1, 9):
                pg[0x28 + 2 * i:0x2A + 2 * i] = pg[i * 512 - 2:i * 512]
                pg[i * 512 - 2:i * 512] = struct.pack("<H", usa if p != pagina_corrotta else 0xDEAD)
            out[p * 4096:(p + 1) * 4096] = pg
        return bytes(out)


def log_sintetico():
    w = Scrittore()
    T = 24
    madre, madre_seq, madre2 = 40, 2, 41
    d = lambda k: (FT_2020 + k * SEC,) * 4
    # riempitivo di quasi una pagina: i record successivi attraversano il confine di pagina
    w.aggiungi(lambda l: record(l, 99, 0, 0, redo=bytes(3400)))
    # Create: file 500 "nuovo.txt"
    w.aggiungi(lambda l: record(l, T, 21, 22, redo=bytes(8), undo=bytes(8)))
    w.aggiungi(lambda l: record(l, T, 14, 15, redo=voce_indice(500, 3, madre, madre_seq, "nuovo.txt", 1, d(10))))
    w.aggiungi(lambda l: record(l, T, 14, 15, redo=voce_indice(500, 3, madre, madre_seq, "NUOVO~1.TXT", 2, d(10))))
    w.aggiungi(lambda l: record(l, T, 2, 0, redo=b"FILE" + bytes(0x28) + struct.pack("<I", 500) + bytes(32)))
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7000, 500, 3, madre, madre_seq, 0x100, "nuovo.txt", FT_2020 + 10 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    # punto di controllo con lo stesso tid: non deve essere l'inizio di nessuna transazione
    w.aggiungi(lambda l: record(l, T, 29, 0, redo=bytes(16)))
    # Delete: file 501 "vecchio.doc" (record MFT 501 = VCN 125 + 2 blocchi da 512 byte)
    l_del = w.aggiungi(lambda l: record(l, T, 15, 14, undo=voce_indice(501, 1, madre, madre_seq, "vecchio.doc", 1, d(2))))
    w.aggiungi(lambda l: record(l, T, 15, 14, undo=voce_indice(501, 1, madre, madre_seq, "VECCHI~1.DOC", 2, d(2))))
    w.aggiungi(lambda l: record(l, T, 3, 2, undo=b"FILE" + bytes(20), vcn=125, cbo=2))
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7100, 501, 1, madre, madre_seq, 0x80000200, "vecchio.doc", FT_2020 + 20 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    # Rename: file 502 a.txt -> b.txt, stessa cartella
    l_ren = w.aggiungi(lambda l: record(l, T, 15, 14, undo=voce_indice(502, 1, madre, madre_seq, "a.txt", 1, d(3))))
    w.aggiungi(lambda l: record(l, T, 14, 15, redo=voce_indice(502, 1, madre, madre_seq, "b.txt", 1, d(3))))
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7200, 502, 1, madre, madre_seq, 0x1000, "a.txt", FT_2020 + 30 * SEC)
                                + usn2(7280, 502, 1, madre, madre_seq, 0x2000, "b.txt", FT_2020 + 30 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    # Move: file 503 da cartella 40 a cartella 41
    w.aggiungi(lambda l: record(l, T, 15, 14, undo=voce_indice(503, 1, madre, madre_seq, "x.bin", 1, d(4))))
    w.aggiungi(lambda l: record(l, T, 14, 15, redo=voce_indice(503, 1, madre2, 1, "x.bin", 1, d(4))))
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7300, 503, 1, madre2, 1, 0x2000, "x.bin", FT_2020 + 40 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    # Modify (estensione dati) e un USN di altro tipo (solo CLOSE) che non deve produrre hit
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7400, 504, 1, madre, madre_seq, 0x2, "dati.log", FT_2020 + 50 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    w.aggiungi(lambda l: record(l, T, 8, 0, redo=usn2(7500, 505, 1, madre, madre_seq, 0x80000000, "altro.log", FT_2020 + 60 * SEC)))
    w.aggiungi(lambda l: record(l, T, 27, 1))
    return w, l_del, l_ren


class ProvaLogfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        w, cls.l_del, cls.l_ren = log_sintetico()
        nc.scrivi(base / "ingresso", "$LogFile", w.file())
        cls.ingresso = base / "ingresso"
        cls.p, cls.r = nc.lancia("logfile.py", cls.cartella, cls.ingresso)
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)
        cls.hit = {h["File Operation"] + str(h["MFT Record Number"]): h for h in nc.hit_di(cls.caso, "$LogFile Analysis")}

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_riepilogo(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        self.assertEqual((self.r["n_hit"], self.r["n_errori"]), (5, 0))
        self.assertEqual(sorted(self.hit), ["Create500", "Delete501", "Modify504", "Move503", "Rename502"])

    def test_create(self):
        c = self.hit["Create500"]
        self.assertEqual((c["Current File Name"], c["Current Short File Name"]), ("nuovo.txt", "NUOVO~1.TXT"))
        self.assertEqual((c["Current Parent MFT Record Number"], c["Current Parent MFT Reference Number"]), (40, 40 | (2 << 48)))
        self.assertEqual(c["MFT Reference Number"], 500 | (3 << 48))
        self.assertEqual(c["Update Sequence Numbers"], "7000")
        self.assertEqual(c["Event Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:10.000000Z")
        self.assertEqual(c["Current Created Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:10.000000Z")
        self.assertNotIn("Original File Name", c)

    def test_delete_e_lsn_iniziale(self):
        c = self.hit["Delete501"]
        self.assertEqual(c["Original File Name"], "vecchio.doc")
        self.assertEqual(c["Original Short File Name"], "VECCHI~1.DOC")
        self.assertEqual(c["Starting LSN"], self.l_del)                  # il punto di controllo precedente non conta
        self.assertEqual(c["Event Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:20.000000Z")
        self.assertNotIn("Current File Name", c)

    def test_rename_move_modify(self):
        r = self.hit["Rename502"]
        self.assertEqual((r["Original File Name"], r["Current File Name"]), ("a.txt", "b.txt"))
        self.assertEqual(r["Update Sequence Numbers"], "7200,7280")
        self.assertEqual(r["Starting LSN"], self.l_ren)
        m = self.hit["Move503"]
        self.assertEqual((m["Original Parent MFT Record Number"], m["Current Parent MFT Record Number"]), (40, 41))
        mod = self.hit["Modify504"]
        self.assertEqual((mod["Current File Name"], mod["Update Sequence Numbers"]), ("dati.log", "7400"))

    def test_pagina_corrotta_saltata_e_rilancio(self):
        w, _, _ = log_sintetico()
        base = Path(self.tmp.name)
        nc.scrivi(base / "rotto", "$LogFile", w.file(pagina_corrotta=5))
        p, r = nc.lancia("logfile.py", self.cartella, base / "rotto", "rotto")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLess(r["n_hit"], 5)                                    # la pagina 5 non e' valida: le sue operazioni mancano, il resto no
        self.caso.chiudi()
        p, r = nc.lancia("logfile.py", self.cartella, self.ingresso)
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit h JOIN esecuzione e ON e.esecuzione_id=h.esecuzione_id WHERE e.ambito='prova'").fetchone()[0], 5)


class ProvaFunzioniLog(unittest.TestCase):
    """Funzioni pure del parser con byte costruiti a mano: rami di guardia e record su piu' pagine."""

    def test_pagina_con_update_sequence_corto(self):
        dati = bytearray(5 * 4096)
        dati[4 * 4096:4 * 4096 + 4] = b"RCRD"
        struct.pack_into("<HH", dati, 4 * 4096 + 4, 0x28, 1)       # uc = 1: meno di due valori di controllo -> pagina saltata
        self.assertEqual(list(logfile.pagine_valide(bytes(dati))), [])

    def test_decodifica_record_scartati(self):
        self.assertIsNone(logfile.decodifica_record(b"\x00" * 40))          # piu' corto di 0x30
        b = bytearray(48)
        struct.pack_into("<QQQIHHIIH", b, 0, 0, 0, 0, 0x20, 0, 0, 2, 0, 0)  # record_type = 2 (non cliente)
        self.assertIsNone(logfile.decodifica_record(bytes(b)))

    def test_voce_indice_scartata(self):
        self.assertIsNone(logfile.voce_indice(b"\x00" * 50))                # troppo corta
        corta_chiave = struct.pack("<QHHH", 0, 82, 0, 0).ljust(82, b"\0")   # lung_chiave < 66
        self.assertIsNone(logfile.voce_indice(corta_chiave))
        nl0 = struct.pack("<QHHH", 0, 82, 66, 0) + b"\0\0" + struct.pack("<Q4QQQIIBB", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        self.assertIsNone(logfile.voce_indice(nl0))                         # nome di lunghezza 0

    def test_record_usn_scartati(self):
        self.assertEqual(list(logfile.record_usn(bytes(60))), [])           # magic != 2 / rl < 60
        blob = struct.pack("<IHH", 64, 2, 0) + struct.pack("<QQqQIIIIHH", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) + b"\0\0\0\0"
        self.assertEqual(list(logfile.record_usn(blob)), [])                # offset del nome != 60

    def test_raggruppa_salta_record_non_decodificabili(self):
        self.assertEqual(list(logfile.raggruppa([(0, b"\x00" * 10, 0)])), [])

    def test_record_su_tre_pagine(self):
        w = Scrittore()
        w.aggiungi(lambda l: record(l, 1, 0, 0, redo=bytes(9000)))          # attraversa tre pagine
        recs = logfile.leggi_record_log(w.file())
        self.assertTrue(any(len(b) >= 9000 for _, b, _ in recs))

    def test_record_troncato_da_giro_precedente(self):
        w = Scrittore()
        w.aggiungi(lambda l: record(l, 1, 0, 0, redo=bytes(3900)))          # riempie quasi la pagina 4
        w.aggiungi(lambda l: record(l, 2, 0, 0, redo=bytes(400)))           # comincia in pagina 4, continua in pagina 5
        dati = bytearray(w.file())
        cont = sorted(w.pagine)[1]                                          # la pagina di continuazione
        struct.pack_into("<Q", dati, cont * 4096 + 8, 1)                    # LSN di intestazione piu' basso: altro giro del log
        recs = logfile.leggi_record_log(bytes(dati))
        self.assertFalse(any(len(b) > 4000 for _, b, _ in recs))            # il record a cavallo e' scartato


class ProvaLogfileErrori(unittest.TestCase):
    """File che non e' un $LogFile (firma/dimensione) e dimensione del cluster letta dalla partizione."""

    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        # file troppo corto e con firma sbagliata
        nc.scrivi(base / "nonlog", "$LogFile", b"NONLOG" * 50)
        cls.p_bad, cls.r_bad = nc.lancia("logfile.py", cls.cartella, base / "nonlog", "nonlog")
        # $LogFile valido registrato come estratto, con partizione madre che dichiara il cluster
        caso = casodb.apri(cls.cartella)
        part = caso.aggiungi_sorgente("partizione", "P5")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, byte_cluster) "
                        "VALUES (?,?,?,?,?,?)", (part, "P5", 2048, 1000, 512, 4096))
        w, _, _ = log_sintetico()
        lf = nc.scrivi(cls.cartella, "estratti/P5/$LogFile", w.file())
        sid = caso.aggiungi_sorgente("file", "$LogFile", padre_id=part, voce=2, voce_mft="2-128-1", dimensione=lf.stat().st_size)
        caso.registra_estratto(sid, lf, "logfile", lf.stat().st_size, None, None, None)
        caso.chiudi()
        cls.p_ok, cls.r_ok = nc.lancia("logfile.py", cls.cartella, cls.cartella / "estratti" / "P5", "P5")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_file_non_valido(self):
        self.assertEqual(self.p_bad.returncode, 0, self.p_bad.stderr)
        self.assertEqual(self.r_bad["n_errori"], 1)                         # firma/dimensione non valide

    def test_cluster_dalla_partizione(self):
        self.assertEqual(self.p_ok.returncode, 0, self.p_ok.stderr)
        self.assertEqual(self.r_ok["n_hit"], 5)


if __name__ == "__main__":
    unittest.main(verbosity=1)
