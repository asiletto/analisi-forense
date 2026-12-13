# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser del journal USN con un $J sintetico (record v2 e v3, parte iniziale sparsa).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_usn.py

Costruisce un $J con record V2 e V3, una zona di spazzatura e un $MFT minimo in cui la
voce 100 ha sequenza 2 (diversa da quella della cartella nel journal: voce riusata).
"""
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

sys.path.insert(0, str(nc.SCRIPTS))
import usn   # noqa: E402

FT_2020 = 132223104000000000          # 2020-01-01T00:00:00Z
SEC = 10_000_000


def usn2(usn, voce, seq, madre, seq_madre, motivo, nome, ts=FT_2020, attr=0x20):
    n = nome.encode("utf-16-le")
    rl = (60 + len(n) + 7) & ~7
    r = struct.pack("<IHHQQqQIIIIHH", rl, 2, 0, voce | (seq << 48), madre | (seq_madre << 48), usn, ts, motivo, 0, 0, attr, len(n), 60)
    return (r + n).ljust(rl, b"\0")


def usn3(usn, voce, seq, madre, seq_madre, motivo, nome, ts=FT_2020):
    n = nome.encode("utf-16-le")
    rl = (76 + len(n) + 7) & ~7
    r = struct.pack("<IHH16s16sqQIIIIHH", rl, 3, 0, (voce | (seq << 48)).to_bytes(16, "little"),
                    (madre | (seq_madre << 48)).to_bytes(16, "little"), usn, ts, motivo, 0, 0, 0x20, len(n), 76)
    return (r + n).ljust(rl, b"\0")


def mft_minimo(sequenze: dict[int, int], n=128):
    out = bytearray(n * 1024)
    for k in range(n):
        out[k * 1024:k * 1024 + 4] = b"FILE"
        struct.pack_into("<H", out, k * 1024 + 0x10, sequenze.get(k, 1))
        struct.pack_into("<H", out, k * 1024 + 0x16, 3)
    return bytes(out)


class ProvaUsn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        ingresso = base / "ingresso"
        corpo = b"".join([
            usn2(1000, 100, 1, 5, 5, 0x100, "Documenti", attr=0x10),                       # cartella creata (voce 100, seq 1)
            usn2(1100, 200, 7, 100, 1, 0x100, "relazione.txt", ts=FT_2020 + 60 * SEC),     # file nella cartella
            usn2(1200, 200, 7, 100, 1, 0x1000, "relazione.txt", ts=FT_2020 + 61 * SEC),    # vecchio nome
            usn2(1300, 200, 7, 100, 1, 0x2000, "rapporto.txt", ts=FT_2020 + 61 * SEC),     # nuovo nome
            usn2(1400, 200, 7, 100, 1, 0x80000200, "rapporto.txt", ts=FT_2020 + 120 * SEC),
            usn3(1500, 300, 2, 100, 1, 0x80000100, "nuovo-v3.docx", ts=FT_2020 + 180 * SEC),
            b"\x13\x37" * 40,                                                              # spazzatura (non allineata a un record)
            usn2(1600, 201, 1, 100, 1, 0x2, "dopo-la-spazzatura.txt", ts=FT_2020 + 200 * SEC),
        ])
        # parte iniziale sparsa: non scritta (scostamento in `estratto`), il $J comincia con i record
        nc.scrivi(ingresso, "$Extend/$UsnJrnl_$J", corpo)
        nc.scrivi(ingresso, "$MFT", mft_minimo({100: 2, 5: 5}))
        cls.p, cls.r = nc.lancia("usn.py", cls.cartella, ingresso)
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)
        cls.hit = nc.hit_di(cls.caso, "Journal USN")

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_riepilogo(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        self.assertEqual((self.r["parser"], self.r["stato"], self.r["n_hit"], self.r["n_errori"]), ("usn", "riuscita", 7, 0))

    def test_campi_v2(self):
        c = next(h for h in self.hit if h["USN"] == 1100)
        self.assertEqual(c["Nome del file"], "relazione.txt")
        self.assertEqual(c["Motivi"], "FILE_CREATE")
        self.assertEqual((c["MFT Record Number"], c["MFT Sequence Number"]), (200, 7))
        self.assertEqual((c["Parent MFT Record Number"], c["Parent MFT Sequence Number"]), (100, 1))
        self.assertEqual(c["Data/Ora - UTC (yyyy-mm-dd)"], "2020-01-01T00:01:00.000000Z")
        self.assertEqual(c["Motivi (esadecimale)"], "0x00000100")

    def test_motivi_composti_e_rinomina(self):
        self.assertEqual(next(h for h in self.hit if h["USN"] == 1200)["Motivi"], "RENAME_OLD_NAME")
        self.assertEqual(next(h for h in self.hit if h["USN"] == 1400)["Motivi"], "FILE_DELETE | CLOSE")

    def test_v3(self):
        c = next(h for h in self.hit if h["USN"] == 1500)
        self.assertEqual((c["Versione del record"], c["Nome del file"], c["MFT Sequence Number"]), (3, "nuovo-v3.docx", 2))

    def test_percorso_dal_journal_e_voce_riusata(self):
        c = next(h for h in self.hit if h["USN"] == 1100)
        # la cartella 100 aveva sequenza 1 nel journal ma l'$MFT dice 2: voce riusata, percorso ricostruito dal journal
        self.assertEqual(c["Voce madre riusata"], 1)
        self.assertEqual(c["Percorso risolto da"], "journal")
        self.assertEqual(c["Percorso completo"], "Documenti/relazione.txt")

    def test_dopo_la_spazzatura(self):
        self.assertTrue(any(h["USN"] == 1600 for h in self.hit))

    def test_offset_nel_flusso(self):
        offs = [r[0] for r in self.caso.db.execute("SELECT scostamento FROM posizione ORDER BY scostamento")]
        self.assertEqual(offs[0], 0)
        self.assertEqual(offs[1], len(usn2(1000, 100, 1, 5, 5, 0x100, "Documenti")))

    def test_rilancio_senza_doppioni(self):
        self.caso.chiudi()
        base = Path(self.tmp.name)
        p, r = nc.lancia("usn.py", self.cartella, base / "ingresso")
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 7)


def v4rec(rl=56):
    """Un record USN versione 4 (intervalli): intestazione coerente, non decodificato dal parser."""
    return struct.pack("<IHH", rl, 4, 0) + b"\x00" * (rl - 8)


def coda_troncata():
    """Un'intestazione coerente (56 byte presenti) che dichiara rl=240: il record risulta troncato."""
    return struct.pack("<IHH", 240, 2, 0) + b"\x00" * 48


def rec_nome_fuori():
    """Un record V2 coerente nell'intestazione ma con offset del nome = 0 (< base): deve risultare incoerente."""
    nl, no = 2, 0
    r = struct.pack("<IHHQQqQIIIIHH", 64, 2, 0, 100 | (1 << 48), 5 | (5 << 48), 1, FT_2020, 0x100, 0, 0, 0x20, nl, no)
    return r.ljust(64, b"\0")


class ProvaFunzioniPure(unittest.TestCase):
    """Rami delle funzioni pure (decodifica, leggi_record, Risolutore, costruisci_dal_journal, trova_mft, cartelle_da_sorgente)."""

    def test_decodifica_bit_sconosciuto(self):
        self.assertEqual(usn.decodifica(0x8, usn.MOTIVI), "0x8")                       # bit non in tabella: resto in esadecimale
        self.assertEqual(usn.decodifica(0x100 | 0x80000000, usn.MOTIVI), "FILE_CREATE | CLOSE")
        self.assertEqual(usn.decodifica(0, usn.MOTIVI), "")

    def test_leggi_zeri_in_coda(self):
        rec = usn2(1000, 100, 1, 5, 5, 0x100, "Doc")
        recs = list(usn.leggi_record(rec + b"\x00" * 64))                             # dopo il record solo zeri: ricerca vuota, stop
        self.assertEqual(len(recs), 1)

    def test_leggi_nonzero_vicino_alla_fine(self):
        rec = usn2(1000, 100, 1, 5, 5, 0x100, "Doc")
        recs = list(usn.leggi_record(rec + b"\x00" * 52 + b"\x01" + b"\x00" * 3))      # byte non nullo negli ultimi < 56 byte
        self.assertEqual(len(recs), 1)

    def test_leggi_troncato(self):
        rec = usn2(1000, 100, 1, 5, 5, 0x100, "Doc")
        recs = list(usn.leggi_record(rec + coda_troncata()))
        self.assertTrue(recs[-1][1].get("troncato"))

    def test_leggi_v4_saltato(self):
        avvisi = []
        recs = list(usn.leggi_record(usn2(1000, 100, 1, 5, 5, 0x100, "Doc") + v4rec(), 0, avvisi))
        self.assertEqual(len(recs), 1)                                                # il V4 non viene prodotto
        self.assertIn("v4", [k for k, _ in avvisi])

    def test_leggi_nome_fuori_dal_record(self):
        avvisi = []
        recs = list(usn.leggi_record(rec_nome_fuori() + b"\x00" * 32, 0, avvisi))
        self.assertEqual(recs, [])
        self.assertIn(("incoerente", 0), avvisi)

    def test_risolutore_senza_mft(self):
        r = usn.Risolutore({}, {}, {}).cartella(10, 3)                                # senza $MFT: riusabilità sconosciuta
        self.assertEqual(r, ("<voce 10>", "non risolto", None))

    def test_risolutore_dal_file_system(self):
        r = usn.Risolutore({100: "Documenti"}, {100: (1, 2)}, {}).cartella(100, 1)
        self.assertEqual(r, ("Documenti", "file system", 0))

    def test_risolutore_parziale(self):
        jr = {(100, 1): ("Documenti", 200, 9)}                                        # la madre 200/9 non si risolve
        percorso, orig, _ = usn.Risolutore({}, {50: (5, 2)}, jr).cartella(100, 1)
        self.assertEqual(orig, "parziale")
        self.assertEqual(percorso, "<voce 200>/Documenti")

    def test_risolutore_cache(self):
        ris = usn.Risolutore({100: "Documenti"}, {100: (1, 2)}, {})
        self.assertEqual(ris.cartella(100, 1), ris.cartella(100, 1))                  # seconda volta dalla cache

    def test_costruisci_dal_journal_salta_troncato(self):
        dati = usn2(1000, 100, 1, 5, 5, 0x100, "Documenti", attr=0x10) + coda_troncata()
        out = usn.costruisci_dal_journal(dati)
        self.assertEqual(out[(100, 1)], ("Documenti", 5, 5))

    def test_trova_mft(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            j = base / "P1" / "$Extend" / "$UsnJrnl_$J"
            j.parent.mkdir(parents=True)
            j.write_bytes(b"x")
            mft = base / "P1" / "$MFT"
            mft.write_bytes(b"FILE")
            self.assertEqual(usn.trova_mft(j, []), mft)                               # trovato risalendo accanto al journal
            orfano = base / "Q" / "a" / "$J"
            orfano.parent.mkdir(parents=True)
            orfano.write_bytes(b"x")
            self.assertIsNone(usn.trova_mft(orfano, []))                              # nessun $MFT: None

    def test_cartelle_da_sorgente(self):
        class FakeDB:
            def execute(self, sql, params):
                return [(100, "/Documenti/"), (100, "/doppione/"), (200, "/Foto"), (300, None)]

        class FakeCaso:
            db = FakeDB()
        out = usn.cartelle_da_sorgente(FakeCaso(), 7, None)
        self.assertEqual(out, {100: "Documenti", 200: "Foto"})                        # prima vince, None saltato
        self.assertEqual(usn.cartelle_da_sorgente(FakeCaso(), None, None), {})


class ProvaElaboraDiretta(unittest.TestCase):
    """Rami di elabora raggiunti chiamandola direttamente con un caso temporaneo."""

    def _caso(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cartella = Path(tmp.name) / "caso"
        caso = casodb.apri(cartella, crea=True)
        self.addCleanup(caso.chiudi)
        es = caso.inizia_esecuzione(parser="usn", ambito="diretta")
        return caso, es, Path(tmp.name)

    def test_journal_illeggibile(self):
        caso, es, base = self._caso()
        cartella_finta = base / "una_cartella"              # una cartella al posto di un file: read_bytes fallisce
        cartella_finta.mkdir()
        usn.elabora(caso, es, [cartella_finta], types.SimpleNamespace(copia_shadow=None, ausiliari=[]))
        self.assertGreaterEqual(es.n_errori, 1)

    def test_record_non_registrabile(self):
        caso, es, base = self._caso()
        j = base / "$UsnJrnl_$J"
        j.write_bytes(usn2(1000, 100, 1, 5, 5, 0x100, "Doc"))
        es.hit = lambda *a, **k: (_ for _ in ()).throw(ValueError("hit non riuscito"))   # ogni record fallisce
        usn.elabora(caso, es, [j], types.SimpleNamespace(copia_shadow=None, ausiliari=[]))
        self.assertGreaterEqual(es.n_errori, 1)

    def test_senza_mft_avvisa(self):
        caso, es, base = self._caso()
        j = base / "$UsnJrnl_$J"
        j.write_bytes(usn2(1000, 100, 1, 5, 5, 0x100, "Doc"))
        usn.elabora(caso, es, [j], types.SimpleNamespace(copia_shadow=None, ausiliari=[]))
        self.assertGreaterEqual(es.n_avvisi, 1)             # $MFT non trovato + nessuna cartella

    def test_mft_illeggibile(self):
        caso, es, base = self._caso()
        j = base / "$UsnJrnl_$J"
        j.write_bytes(usn2(1000, 100, 1, 5, 5, 0x100, "Doc"))
        mft = base / "$MFT"
        mft.write_bytes(b"FILE")                            # troppo corto: sequenze_mft solleva un'eccezione
        usn.elabora(caso, es, [j], types.SimpleNamespace(copia_shadow=None, ausiliari=[mft]))
        self.assertGreaterEqual(es.n_errori, 1)

    def test_v4_e_troncato_avvisano(self):
        caso, es, base = self._caso()
        j = base / "$UsnJrnl_$J"
        j.write_bytes(usn2(1000, 100, 1, 5, 5, 0x100, "Doc") + v4rec() + coda_troncata())
        usn.elabora(caso, es, [j], types.SimpleNamespace(copia_shadow=None, ausiliari=[]))
        msgs = [r["messaggio"] for r in caso.db.execute("SELECT messaggio FROM errore WHERE livello = 'avviso'")]
        self.assertTrue(any("versione 4" in m for m in msgs), msgs)
        self.assertTrue(any("troncato" in m for m in msgs), msgs)


if __name__ == "__main__":
    unittest.main(verbosity=1)
