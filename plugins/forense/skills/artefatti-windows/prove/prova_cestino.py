# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser del Cestino con file $I sintetici (formato 1 e formato 2) e il collegamento al $R.

    uv run plugins/forense/skills/artefatti-windows/prove/prova_cestino.py

Il $I del formato 2 sta in CASO/estratti/ ed e' registrato come estratto, con il $R nella tabella
`sorgente` (voce MFT e dimensione): l'hit deve avere il $R come seconda posizione. Gli altri $I
(formato 1, rotto) stanno in una cartella qualunque. Il percorso dall'immagine (lettura in flusso dei $I)
non si prova qui: richiede un'immagine.
"""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

_spec = importlib.util.spec_from_file_location("cestino", nc.SCRIPTS / "cestino.py")
cestino = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cestino)

FT_2020 = 132223104000000000
SID = "S-1-5-21-1000-2000-3000-1001"


def i_v1(percorso: str, dimensione: int, ts: int) -> bytes:
    p = (percorso + "\0").encode("utf-16-le")
    return struct.pack("<QQQ", 1, dimensione, ts) + p.ljust(520, b"\0")


def i_v2(percorso: str, dimensione: int, ts: int) -> bytes:
    p = (percorso + "\0").encode("utf-16-le")
    return struct.pack("<QQQI", 2, dimensione, ts, len(percorso) + 1) + p


class ProvaCestino(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        caso = casodb.apri(cls.cartella)
        # formato 2 dentro estratti/, con il $R nella tabella sorgente
        rel = f"$Recycle.Bin/{SID}/$IAB12CD.zip"
        nc.scrivi(cls.cartella, f"estratti/P3/{rel}", i_v2("C:\\Users\\mario\\Downloads\\progetto.zip", 4096, FT_2020 + 5 * 10**7))
        sid_i = caso.aggiungi_sorgente("file", rel, voce=501, voce_mft="501-128-1", dimensione=100)
        caso.registra_estratto(sid_i, cls.cartella / "estratti" / "P3" / rel, "testo", 100, None, None, None)
        caso.aggiungi_sorgente("file", f"$Recycle.Bin/{SID}/$RAB12CD.zip", voce=777, voce_mft="777-128-1", dimensione=4096, cancellato=0)
        caso.chiudi()
        # formato 1 e un file rotto in una cartella qualunque
        ingresso = base / "altro"
        nc.scrivi(ingresso, f"$Recycle.Bin/{SID}/$IEF34GH.docx", i_v1("C:\\Users\\mario\\Desktop\\lettera.docx", 12345, FT_2020))
        nc.scrivi(ingresso, f"$Recycle.Bin/{SID}/$IROTTO.bin", b"\x02\0\0\0\0\0\0\0" + b"\xff" * 10)
        nc.scrivi(ingresso, f"$Recycle.Bin/{SID}/desktop.ini", b"[.ShellClassInfo]")
        cls.p1, cls.r1 = nc.lancia("cestino.py", cls.cartella, cls.cartella / "estratti" / "P3", "P3")
        cls.p2, cls.r2 = nc.lancia("cestino.py", cls.cartella, ingresso, "altro")
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)
        cls.hit = nc.hit_di(cls.caso, "Cestino")

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_riepiloghi(self):
        self.assertEqual(self.p1.returncode, 0, self.p1.stderr)
        self.assertEqual((self.r1["n_hit"], self.r1["n_errori"]), (1, 0))
        self.assertEqual((self.r2["n_hit"], self.r2["n_errori"]), (1, 1))        # v1 ok, il rotto negli errori

    def test_formato_2_e_collegamento_al_r(self):
        c = next(h for h in self.hit if h["Versione del formato"] == 2)
        self.assertEqual(c["Percorso originale"], "C:\\Users\\mario\\Downloads\\progetto.zip")
        self.assertEqual(c["Nome del file"], "progetto.zip")
        self.assertEqual(c["Dimensione (byte)"], 4096)
        self.assertEqual(c["Data di cancellazione - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:05.000000Z")
        self.assertEqual(c["SID"], SID)
        self.assertEqual((c["File $I"], c["File $R"]), ("$IAB12CD.zip", "$RAB12CD.zip"))
        self.assertEqual((c["$R presente nel file system"], c["Voce MFT del $R"], c["Dimensione del $R (byte)"]), (1, 777, 4096))
        n = self.caso.db.execute("SELECT count(*) FROM posizione p JOIN hit h ON h.hit_id=p.hit_id JOIN frammento f ON f.hit_id=h.hit_id "
                                 "JOIN campo c ON c.campo_id=f.campo_id AND c.nome='Versione del formato' WHERE f.intero=2").fetchone()[0]
        self.assertEqual(n, 2)                                                   # posizione del $I + posizione del $R

    def test_formato_1(self):
        c = next(h for h in self.hit if h["Versione del formato"] == 1)
        self.assertEqual(c["Percorso originale"], "C:\\Users\\mario\\Desktop\\lettera.docx")
        self.assertEqual(c["Dimensione (byte)"], 12345)
        self.assertEqual(c["Data di cancellazione - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:00.000000Z")

    def test_rotto_negli_errori(self):
        e = self.caso.db.execute("SELECT dove FROM v_errori WHERE livello='errore'").fetchall()
        self.assertEqual([x[0] for x in e], ["$IROTTO.bin"])

    def test_rilancio(self):
        self.caso.chiudi()
        p, r = nc.lancia("cestino.py", self.cartella, self.cartella / "estratti" / "P3", "P3")
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 2)


class ProvaDecodifica(unittest.TestCase):
    """Funzioni pure del parser: versioni e percorsi non validi di decodifica_i, e nome_r."""

    def test_versioni_e_percorsi_non_validi(self):
        with self.assertRaises(ValueError):
            cestino.decodifica_i(struct.pack("<QQQI", 2, 0, 0, 0))                      # v2, n = 0: incoerente
        with self.assertRaises(ValueError):
            cestino.decodifica_i(struct.pack("<QQQI", 2, 0, 0, 40000))                  # v2, n troppo grande
        with self.assertRaises(ValueError):
            cestino.decodifica_i(struct.pack("<QQQI", 2, 0, 0, 100) + b"A\0")           # v2, n oltre i byte presenti
        with self.assertRaises(ValueError):
            cestino.decodifica_i(struct.pack("<QQQ", 3, 0, 0).ljust(28, b"\0"))         # versione sconosciuta
        with self.assertRaises(ValueError):
            cestino.decodifica_i(i_v1("", 0, 0))                                        # percorso vuoto (v1)
        with self.assertRaises(ValueError):
            cestino.decodifica_i(i_v2("", 0, 0))                                        # percorso vuoto (v2)

    def test_nome_r(self):
        self.assertEqual(cestino.nome_r("$IAB12CD.zip"), "$RAB12CD.zip")
        self.assertIsNone(cestino.nome_r("altro.txt"))
        self.assertIsNone(cestino.nome_r("$I"))


class ProvaCestinoEstratti(unittest.TestCase):
    """Un $I estratto senza il $R corrispondente nella tabella sorgente e con data impossibile (FILETIME 0)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        caso = casodb.apri(cls.cartella)
        rel = f"$Recycle.Bin/{SID}/$IZZ99.zip"
        nc.scrivi(cls.cartella, f"estratti/P7/{rel}", i_v2("C:\\x\\senza_r.zip", 10, 0))   # ts = 0 -> data assente
        sid_i = caso.aggiungi_sorgente("file", rel, voce=600, voce_mft="600-128-1", dimensione=50)
        caso.registra_estratto(sid_i, cls.cartella / "estratti" / "P7" / rel, "testo", 50, None, None, None)
        caso.chiudi()                                                                  # nessun $R: $R assente nel file system
        cls.p, cls.r = nc.lancia("cestino.py", cls.cartella, cls.cartella / "estratti" / "P7", "P7")
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)
        cls.hit = nc.hit_di(cls.caso, "Cestino")

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_r_assente_e_data_assente(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        self.assertEqual(len(self.hit), 1)
        c = self.hit[0]
        self.assertEqual(c["$R presente nel file system"], 0)
        self.assertIsNone(c.get("Data di cancellazione - UTC (yyyy-mm-dd)"))
        avvisi = self.caso.db.execute("SELECT count(*) FROM v_errori WHERE livello='avviso'").fetchone()[0]
        self.assertGreaterEqual(avvisi, 1)                                             # avviso: data di cancellazione assente


class ProvaCestinoFlusso(unittest.TestCase):
    """Lettura dei $I dall'immagine (punto 2 di candidati): $MFT come innesco, voci $I nella tabella sorgente.

    L'immagine e' un file finto (icat non la legge): si esercitano la costruzione dell'oggetto Immagine,
    il salto dei $I gia' presenti localmente, l'avviso per il $I con voce riusata e l'errore di lettura.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        caso = casodb.apri(cls.cartella)
        img = nc.scrivi(cls.cartella, "finta.dd", b"\x00" * 4096)                       # basta che esista
        caso.imposta("immagine", str(img))
        part = caso.aggiungi_sorgente("partizione", "P3")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore) VALUES (?,?,?,?,?)",
                        (part, "P3", 2048, 1000, 512))
        mft = nc.scrivi(cls.cartella, "estratti/P3/$MFT", b"FILE" + b"\x00" * 1020)
        sid_mft = caso.aggiungi_sorgente("file", "$MFT", padre_id=part, voce=0, voce_mft="0-128-1", dimensione=1024)
        caso.registra_estratto(sid_mft, mft, "mft", 1024, None, None, None)
        # $I locale (estratto): sta sia in ingresso sia nella tabella sorgente -> la voce dell'immagine va saltata
        rel_loc = f"$Recycle.Bin/{SID}/$ILOCAL.zip"
        loc = nc.scrivi(cls.cartella, f"estratti/P3/{rel_loc}", i_v2("C:\\u\\locale.zip", 7, FT_2020))
        sid_loc = caso.aggiungi_sorgente("file", rel_loc, padre_id=part, voce=800, voce_mft="800-128-1", dimensione=40)
        caso.registra_estratto(sid_loc, loc, "testo", 40, None, None, None)
        # voci dell'immagine non estratte: una con voce MFT riusata (avviso), una leggibile (icat fallira')
        caso.aggiungi_sorgente("file", f"$Recycle.Bin/{SID}/$IRIUSA.zip", padre_id=part, voce=801, voce_mft="801-128-1", cancellato=2)
        caso.aggiungi_sorgente("file", f"$Recycle.Bin/{SID}/$IFLUSSO.zip", padre_id=part, voce=802, voce_mft="802-128-1", cancellato=0)
        caso.chiudi()
        cls.p, cls.r = nc.lancia("cestino.py", cls.cartella, cls.cartella / "estratti" / "P3", "P3")
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def test_percorso_immagine_esercitato(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        # il solo $I valido e' quello locale; quello dell'immagine duplicato e' saltato
        hit = nc.hit_di(self.caso, "Cestino")
        self.assertIn("C:\\u\\locale.zip", [h["Percorso originale"] for h in hit])
        liv = self.caso.db.execute("SELECT livello, count(*) FROM v_errori GROUP BY livello").fetchall()
        tipi = {r[0]: r[1] for r in liv}
        self.assertGreaterEqual(tipi.get("avviso", 0), 1)                              # $I con voce MFT riusata
        self.assertGreaterEqual(tipi.get("errore", 0), 1)                              # $I non leggibile / non decodificabile dall'immagine finta


class ProvaCestinoSenzaPartizione(unittest.TestCase):
    """$MFT come innesco ma senza una partizione madre: il punto 2 si ferma subito (nessuna lettura dall'immagine)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp, base, cls.cartella = nc.caso_nuovo()
        caso = casodb.apri(cls.cartella)
        mft = nc.scrivi(cls.cartella, "estratti/P4/$MFT", b"FILE" + b"\x00" * 1020)
        sid = caso.aggiungi_sorgente("file", "$MFT", voce=0, voce_mft="0-128-1", dimensione=1024)   # senza padre_id
        caso.registra_estratto(sid, mft, "mft", 1024, None, None, None)
        caso.chiudi()
        cls.p, cls.r = nc.lancia("cestino.py", cls.cartella, cls.cartella / "estratti" / "P4", "P4")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_nessuna_partizione(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        self.assertEqual(self.r["n_hit"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
