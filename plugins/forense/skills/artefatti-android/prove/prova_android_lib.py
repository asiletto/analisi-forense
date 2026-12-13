# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di lib/android.py: Database (WAL, firma), lettura tollerante allo schema, tempo, ABX e XML ostile.

    uv run plugins/forense/skills/artefatti-android/prove/prova_android_lib.py
"""
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402
import android                   # noqa: E402
import casodb                    # noqa: E402


class FintoEs:
    def __init__(self):
        self.avvisi = []

    def avviso(self, messaggio, **_k):
        self.avvisi.append(messaggio)


class FintoCaso:
    def __init__(self, cartella):
        self.cartella_log = Path(cartella)


class ProvaDatabase(unittest.TestCase):
    def test_non_sqlite_e_tollerante_allo_schema(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso, es = FintoCaso(base), FintoEs()
            cifrato = S.scrivi(base / "cifrato.db", b"\x8f\x01" * 100)
            self.assertFalse(android.e_sqlite(cifrato))
            self.assertFalse(android.e_sqlite(base / "inesistente.db"))
            with self.assertRaises(android.ErroreFormato):
                android.Database(cifrato, caso, es, 1)
            db = S.sqlite(base / "a.db", "CREATE TABLE t(a INT, b TEXT); INSERT INTO t VALUES (2,'y'),(1,'x');")
            with android.Database(db, caso, es, 1) as d1:
                self.assertEqual(d1.tabelle(), {"t"})
                self.assertEqual(d1.colonne("t"), ["a", "b"])
                righe = list(d1.leggi("t", ["a", "b", "c_assente"], ordine="a"))
                self.assertEqual([r["a"] for r in righe], [1, 2])
                self.assertTrue(all(r["c_assente"] is None for r in righe))
                self.assertEqual(len(list(d1.leggi("t", ["a"], ordine="non_c_e"))), 2)
                self.assertEqual(list(d1.leggi("t", ["tutte", "assenti"])), [])
                self.assertEqual(list(d1.leggi("non_esiste", ["a"])), [])
                self.assertEqual(android._ident('a"b'), '"a""b"')
            self.assertEqual(es.avvisi, [])

    def test_wal_letto_su_copia_temporanea(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            es = FintoEs()
            db = S.bugle(base / "bugle_db", con_wal=True)
            self.assertGreater(db.with_name("bugle_db-wal").stat().st_size, 0)
            antes = db.read_bytes()
            with android.Database(db, FintoCaso(base), es, 7) as d1:
                n = d1.con.execute("SELECT count(*) FROM messages").fetchone()[0]
                tmp = d1._tmp
            self.assertEqual(n, 8)                             # 7 nel database + 1 solo nel WAL
            self.assertEqual(len(es.avvisi), 1)
            self.assertFalse(Path(tmp).exists())               # copia temporanea cancellata
            self.assertEqual(db.read_bytes(), antes)           # evidenza intatta


class ProvaTempo(unittest.TestCase):
    def test_conversioni(self):
        self.assertEqual(android.ms(S.MS_2020).iso, "2020-01-02T03:04:05.000000Z")
        self.assertEqual(android.secondi(S.S_2020).iso, "2020-01-02T03:04:05.000000Z")
        self.assertEqual(android.ms("1577934245000").iso, "2020-01-02T03:04:05.000000Z")
        for vuoto in (None, 0, -5, "", "abc", True):
            self.assertIsNone(android.ms(vuoto))
            self.assertIsNone(android.secondi(vuoto))
        self.assertEqual((android.si_no(1), android.si_no(0), android.si_no(None), android.si_no("x")),
                         ("sì", "no", None, None))


class ProvaFirma(unittest.TestCase):
    def test_tipo_da_firma(self):
        casi = {
            b"\xff\xd8\xff\xe0abc": "image/jpeg", b"\x89PNG\r\n\x1a\nxx": "image/png", b"GIF89a....": "image/gif",
            b"RIFF\x00\x00\x00\x00WEBPVP8 ": "image/webp", b"RIFF\x00\x00\x00\x00WAVEfmt ": "audio/wav",
            b"\x00\x00\x00\x18ftyp3gp4": "video/3gpp", b"\x00\x00\x00\x18ftypheic": "image/heic",
            b"\x00\x00\x00\x18ftypM4A ": "audio/mp4", b"\x00\x00\x00\x18ftypisom": "video/mp4",
            b"#!AMR\n": "audio/amr", b"%PDF-1.4": "application/pdf", b"ID3\x03": "audio/mpeg", b"OggS\x00": "audio/ogg",
            b"PK\x03\x04": "application/zip", b"\x7fELF\x02": "application/x-elf", b"MZ\x90\x00": "application/x-dosexec",
            b"dex\n035\x00": "application/x-dex", b"BEGIN:VCARD\r\n": "text/x-vcard",
            b"  <smil><head/>": "application/smil", b"solo testo\n": "text/plain", "perché".encode(): "text/plain",
            b"\x00\x01\x02\x03\x04": None, b"": None,
        }
        for dati, atteso in casi.items():
            self.assertEqual(android.tipo_da_firma(dati), atteso, dati)


class ProvaAbx(unittest.TestCase):
    def test_tutti_i_tipi(self):
        a = S.Abx().start("radice")
        a.attr("s", "testo").attr("i", "interno", "interned").attr("i2", "interno", "interned")
        a.attr("n", None, "null").attr("vero", None, "true").attr("falso", None, "false")
        a.attr("int", -5, "int").attr("ih", 255, "inthex").attr("l", -9, "long").attr("lh", 4095, "longhex")
        a.attr("f", 1.5, "float").attr("d", 2.25, "double").attr("h", b"\x01\xab", "hex").attr("b", b"ciao", "b64")
        a.start("figlio").testo("a").testo("b", token=5).end("figlio")
        a.grezzo(6 | (2 << 4), b"\x00\x01x").grezzo(8 | (2 << 4), b"\x00\x01x").grezzo(10 | (2 << 4), b"\x00\x01x")
        a.end("radice")
        r = android.decodifica_abx(a.fine())
        self.assertEqual(r.attrib, {"s": "testo", "i": "interno", "i2": "interno", "n": "", "vero": "true",
                                    "falso": "false", "int": "-5", "ih": "ff", "l": "-9", "lh": "fff", "f": "1.5",
                                    "d": "2.25", "h": "01ab", "b": "Y2lhbw=="})
        self.assertEqual(r.find("figlio").text, "ab")

    def test_errori(self):
        casi = {
            "firma": b"XXXX",
            "troncato": b"ABX\x00\x10\x23\x00",
            "indice": b"ABX\x00\x10\x32\x00\x05",
            "token": b"ABX\x00\x10\x0e",
            "chiusura": S.Abx().start("a").end("b").fine(),
            "chiusura_vuota": b"ABX\x00\x10\x33\xff\xff\x00\x01x",
            "attributo_fuori": S.Abx().attr("x", "y").fine(),
            "vuoto": S.Abx().fine(),
            "non_chiuso": S.Abx().start("a").fine(),
            "tipo_sconosciuto": b"ABX\x00\x10\x32\xff\xff\x00\x01a\xef\x00\x00\x0e",
        }
        for nome, dati in casi.items():
            with self.subTest(nome), self.assertRaises(android.ErroreFormato):
                android.decodifica_abx(dati)

    def test_piu_radici(self):
        """Android 13: settings_*.xml chiude <settings> e scrive subito <namespaceHashes/> (due elementi di primo livello)."""
        a = S.Abx().start("settings").attr("version", 1, "int")
        a.start("setting").attr("name", "auto_time").attr("value", "1").end("setting").end("settings")
        a.start("namespaceHashes").end("namespaceHashes")
        dati = a.fine()
        self.assertEqual(android.decodifica_abx(dati).tag, "settings")
        self.assertEqual([r.tag for r in android.decodifica_abx_radici(dati)], ["settings", "namespaceHashes"])
        with tempfile.TemporaryDirectory() as d:
            r = android.leggi_xml(S.scrivi(Path(d) / "settings_global.xml", dati))
            self.assertEqual([s.get("name") for s in r.iter("setting")], ["auto_time"])

    def test_alias_percorsi(self):
        self.assertEqual(android.chiave_alias("data/data/com.x/db"), ("data/user/0/com.x/db", True))
        self.assertEqual(android.chiave_alias("data/user/0/com.x/db"), ("data/user/0/com.x/db", False))
        self.assertEqual(android.chiave_alias("data/system/x"), ("data/system/x", False))
        self.assertTrue(android.sotto_alias("data/data/a") and android.sotto_alias("data/user/0/a"))
        self.assertFalse(android.sotto_alias("data/system/a"))

    def test_leggi_xml(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.assertEqual(android.leggi_xml(S.scrivi(base / "t.xml", "<a><b/></a>")).tag, "a")
            self.assertEqual(android.leggi_xml(S.scrivi(base / "b.xml", S.settings_abx())).tag, "settings")
            for nome, dati in (("e.xml", '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'), ("r.xml", "<a>"),
                               ("q.xml", "<!DOCTYPE a><a/>")):
                with self.subTest(nome), self.assertRaises(android.ErroreFormato):
                    android.leggi_xml(S.scrivi(base / nome, dati))
            grande = S.scrivi(base / "g.xml", "<a/>")
            android.XML_MAX, vecchio = 2, android.XML_MAX
            try:
                with self.assertRaises(android.ErroreFormato):
                    android.leggi_xml(grande)
            finally:
                android.XML_MAX = vecchio


class ProvaIndiceFile(unittest.TestCase):
    def test_ricerca_per_nome_e_suffisso(self):
        with tempfile.TemporaryDirectory() as d:
            caso = S.nuovo_caso(Path(d))
            c = casodb.apri(caso)
            try:
                for percorso, h in (("data/user/0/com.esempio/files/a_b%.jpg", "1"), ("data/user/10/com.esempio/files/A_B%.jpg", "2"),
                                    ("/data/user/0/com.esempio/files/solo.png", "3"), ("data/user/0/com.altra/files/solo.png", "4"),
                                    ("data\\user\\0\\com.esempio\\files\\win.txt", "5"), ("com.esempio/files/senza_data.txt", "6"),
                                    ("data/user/0/com.esempio/files/due.txt", "7"), ("data/user/10/com.esempio/files/due.txt", "8")):
                    c.aggiungi_sorgente("file", percorso, dimensione=int(h), sha256=h * 64, md5=h * 32, sha1=h * 40,
                                        tipo_rilevato="image/png" if h == "3" else None)
                r = c.aggiungi_sorgente("file", "data/user/0/com.esempio/files/cancellato.txt", cancellato=1)
                self.assertTrue(r)
                c.aggiungi_sorgente("cartella", "data/user/0/com.esempio/files/cartella")
            finally:
                c.chiudi()
            c = casodb.apri(caso, sola_lettura=True)
            try:
                ind = android.IndiceFile(c, ["/com.esempio/"])
                self.assertEqual(len(ind.righe), 7)                              # senza altra app, cancellato, cartella
                self.assertEqual(ind.cerca("a_b%.jpg", "data/user/0/com.esempio")["sha256"], "1" * 64)
                self.assertEqual(ind.cerca("A_B%.jpg", "data/user/10/com.esempio")["sha256"], "2" * 64)  # preferisce la vicina
                self.assertIsNone(ind.cerca("A_B%.jpg"))                           # senza radice: due file, ambiguo
                self.assertEqual(ind.cerca("files\\solo.png")["sha256"], "3" * 64)     # barre rovesciate, inizio con /
                self.assertEqual(ind.cerca("/Files/SOLO.png")["dimensione"], 3)    # maiuscole indifferenti
                self.assertEqual(ind.cerca("win.txt")["dimensione"], 5)
                self.assertEqual(ind.cerca("senza_data.txt")["dimensione"], 6)     # percorso che inizia dal pacchetto
                self.assertIsNone(ind.cerca("nonc'e.txt"))
                self.assertIsNone(ind.cerca("cancellato.txt"))
                self.assertEqual(ind.cerca("due.txt", "data/user/10/com.esempio")["dimensione"], 8)
                self.assertEqual(ind.cerca("due.txt", "data/user/10/com.esempio/")["dimensione"], 8)
                self.assertIsNone(ind.cerca("due.txt", "data/user/7/com.esempio"))   # nessuna vicina: due file, ambiguo
                dati = android.IndiceFile.dati(ind.cerca("solo.png", "data/user/0/com.esempio"))
                self.assertEqual((dati["dimensione"], dati["firma"], dati["sha256"]), (3, "image/png", "3" * 64))
                self.assertTrue(dati["fonte"].startswith("registro"))
                altra = android.IndiceFile(c, ["com.altra", "/com.esempio/"])        # più frammenti
                self.assertEqual(len(altra.righe), 8)
                self.assertEqual(android.IndiceFile(c, []).righe, [])
                self.assertEqual(android.IndiceFile(c, ["/x_y/"]).righe, [])         # '_' non è un carattere jolly
            finally:
                c.chiudi()


if __name__ == "__main__":
    unittest.main()
