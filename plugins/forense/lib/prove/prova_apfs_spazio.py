# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove dello spazio libero APFS (`apfs_spazio`) e delle istantanee (`immagine`, `attribuzione`), con dati solo sintetici.

    uv run plugins/forense/lib/prove/prova_apfs_spazio.py
    uv run --with coverage coverage run --include='*/lib/apfs_spazio.py,*/lib/immagine.py,*/lib/attribuzione.py' \
        plugins/forense/lib/prove/prova_apfs_spazio.py

Un contenitore APFS minimo è costruito in codice (superblocco, area dei checkpoint con due generazioni, mappa dei checkpoint,
spaceman, B-albero della coda di liberazione a una o due livelli): niente immagini reali, niente Sleuth Kit. Si controlla
la lettura della coda (anche foglie "ghost" da un blocco e ogni rifiuto di strutture illeggibili), l'unione con il bitmap di
`pstat`, la mappa offset del flusso -> blocco del contenitore, l'interpretazione della sezione "Snapshots" di `fsstat`,
il flusso dello spazio libero letto a tratti con `img_cat` e l'attribuzione dei riscontri.
"""
import io
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import apfs_spazio as A    # noqa: E402
import attribuzione        # noqa: E402
import immagine            # noqa: E402

DIM = 4096


def nodo(voci, foglia=True, radice=True, livello=0, fisso=True):
    """Un nodo di B-albero a chiavi di 16 byte e valori di 8 (voci: (xid, paddr, lunghezza|None) o (xid, paddr, oid_figlio))."""
    b = bytearray(DIM)
    flags = (1 if radice else 0) | (2 if foglia else 0) | (4 if fisso else 0)
    struct.pack_into("<HHI", b, 32, flags, livello, len(voci))
    struct.pack_into("<HH", b, 40, 0, 4 * len(voci))
    chiavi = 56 + 4 * len(voci)
    fine = DIM - (40 if radice else 0)
    for i, (xid, paddr, v) in enumerate(voci):
        struct.pack_into("<QQ", b, chiavi + 16 * i, xid, paddr)
        if v is None:
            struct.pack_into("<HH", b, 56 + 4 * i, 16 * i, 0xFFFF)
        else:
            struct.pack_into("<HH", b, 56 + 4 * i, 16 * i, 8 * (i + 1))
            struct.pack_into("<Q", b, fine - 8 * (i + 1), v)
    return bytes(b)


def costruisci(albero, n_voci=3, desc_blocchi=5, spaceman_ok=True, mappa_albero=True, magic=b"NXSB", dim=DIM):
    """Contenitore sintetico: dizionario blocco -> contenuto. `albero` = {oid: blocco_nodo}, la radice è oid 1029."""
    blocchi = {}
    b0 = bytearray(DIM)
    b0[32:36] = magic
    struct.pack_into("<I", b0, 36, dim)
    struct.pack_into("<I", b0, 104, desc_blocchi)
    struct.pack_into("<q", b0, 112, 1)
    blocchi[0] = bytes(b0)

    def sb(xid, indice, lunghezza):
        b = bytearray(DIM)
        struct.pack_into("<QQI", b, 8, 1, xid, 1)
        b[32:36] = b"NXSB"
        struct.pack_into("<II", b, 136, indice, lunghezza)
        struct.pack_into("<Q", b, 152, 1024)
        return bytes(b)

    def mappa(xid, voci):
        b = bytearray(DIM)
        struct.pack_into("<QQI", b, 8, 2, xid, 12)
        struct.pack_into("<I", b, 36, len(voci))
        for k, (oid, paddr) in enumerate(voci):
            struct.pack_into("<IIIIQQQ", b, 40 + 40 * k, 0, 0, DIM, 0, 0, oid, paddr)
        return bytes(b)

    sp = bytearray(DIM)
    struct.pack_into("<QQQ", sp, 240, n_voci, 1029, 0)
    voci_mappa = ([(1024, 10)] if spaceman_ok else []) + ([(oid, blk) for oid, (blk, _) in albero.items()] if mappa_albero else [])
    blocchi[1] = mappa(5, [(1024, 99)])                  # generazione vecchia (xid 5): spaceman altrove
    blocchi[2] = sb(5, 0, 2)
    blocchi[3] = mappa(6, voci_mappa)                    # generazione corrente (xid 6)
    blocchi[4] = sb(6, 2, 2)
    blocchi[5] = bytes(DIM)                              # blocco di altro tipo nell'area
    blocchi[10] = bytes(sp)
    for oid, (blk, dati) in albero.items():
        blocchi[blk] = dati
    return blocchi


def lettore(blocchi, dim=DIM):
    def leggi(offset, lunghezza):
        b = blocchi.get(offset // dim)
        return b"" if b is None else b[:lunghezza]
    return leggi


FOGLIA = nodo([(2, 191, 2), (3, 193, 3), (7, 214, 24), (8, 300, None)])


class ProvaCoda(unittest.TestCase):
    def test_foglia_con_voce_ghost(self):
        c = costruisci({1029: (11, FOGLIA)}, n_voci=4)
        self.assertEqual(A.coda_di_liberazione(lettore(c)), [(191, 2, 2), (193, 3, 3), (214, 24, 7), (300, 1, 8)])

    def test_albero_a_due_livelli(self):
        radice = nodo([(2, 0, 1030), (7, 0, 1031)], foglia=False, livello=1)
        a = {1029: (11, radice), 1030: (12, nodo([(2, 191, 2)], radice=False)), 1031: (13, nodo([(7, 214, 24)], radice=False))}
        self.assertEqual(A.coda_di_liberazione(lettore(costruisci(a))), [(191, 2, 2), (214, 24, 7)])

    def test_coda_vuota(self):
        self.assertEqual(A.coda_di_liberazione(lettore(costruisci({}, n_voci=0))), [])

    def test_rifiuti(self):
        ok = {1029: (11, FOGLIA)}
        casi = {
            "magic": costruisci(ok, magic=b"XXXX"),
            "area non contigua": costruisci(ok, desc_blocchi=0x80000005),
            "area assente": costruisci(ok, desc_blocchi=0),
            "spaceman": costruisci(ok, spaceman_ok=False),
            "albero fuori mappa": costruisci(ok, mappa_albero=False),
        }
        for nome, c in casi.items():
            with self.assertRaises(A.ErroreSpazio, msg=nome):
                A.coda_di_liberazione(lettore(c))
        # dimensione del blocco incoerente
        c = costruisci(ok)
        b0 = bytearray(c[0])
        for dim in (1024, 5000, 1 << 20):
            struct.pack_into("<I", b0, 36, dim)
            c[0] = bytes(b0)
            with self.assertRaises(A.ErroreSpazio):
                A.coda_di_liberazione(lettore(c))
        # nessun superblocco valido nell'area
        c = costruisci(ok)
        for i in (2, 4):
            c[i] = bytes(DIM)
        with self.assertRaises(A.ErroreSpazio):
            A.coda_di_liberazione(lettore(c))
        # blocco dell'area non leggibile
        c = costruisci(ok)
        del c[3]
        with self.assertRaises(A.ErroreSpazio):
            A.coda_di_liberazione(lettore(c))
        # inizio troppo corto
        with self.assertRaises(A.ErroreSpazio):
            A.superblocco_e_mappa(lambda o, n: b"NXSB")
        # nodo con chiavi di lunghezza variabile
        with self.assertRaises(A.ErroreSpazio):
            A.coda_di_liberazione(lettore(costruisci({1029: (11, nodo([(2, 191, 2)], fisso=False))})))
        # voce fuori dal blocco
        brutto = bytearray(nodo([(2, 191, 2)]))
        struct.pack_into("<HH", brutto, 56, 9000, 8)
        with self.assertRaises(A.ErroreSpazio):
            A.coda_di_liberazione(lettore(costruisci({1029: (11, bytes(brutto))}, n_voci=1)))
        # blocco dello spaceman letto a metà
        c = costruisci(ok)
        c[10] = bytes(100)
        corto = lettore(c)
        def leggi_corto(o, n):
            return b"x" * 100 if o // DIM == 10 and n == DIM else corto(o, n)
        with self.assertRaises(A.ErroreSpazio):
            A.coda_di_liberazione(leggi_corto)

    def test_albero_ciclico(self):
        radice = nodo([(2, 0, 1029)], foglia=False, livello=1)
        with mock.patch.object(A, "_MAX_NODI", 5), self.assertRaises(A.ErroreSpazio) as c:
            A.coda_di_liberazione(lettore(costruisci({1029: (11, radice)})))
        self.assertIn("ciclico", str(c.exception))

    def test_figlio_fuori_mappa(self):
        radice = nodo([(2, 0, 1999)], foglia=False, livello=1)
        with self.assertRaises(A.ErroreSpazio) as c:
            A.coda_di_liberazione(lettore(costruisci({1029: (11, radice)})))
        self.assertIn("1999", str(c.exception))


class ProvaUnione(unittest.TestCase):
    def test_unione_e_sovrapposizioni(self):
        u = A.unisci([(0x10, 0x1F), (0x20, 0x2F), (0x100, 0x1FF)], [(8, 4, 3), (0x18, 0x10, 5), (0x30, 0, 9), (0x30, 2, 6), (0x32, 2, 6)])
        self.assertEqual([(i.inizio, i.n_blocchi, i.origine, i.xid) for i in u],
                         [(8, 4, "coda", 3), (0x10, 0x20, "bitmap", None), (0x30, 4, "coda", 6),
                          (0x100, 0x100, "bitmap", None)])
        # la coda sovrapposta al bitmap viene tagliata: solo ciò che il bitmap non copre
        self.assertEqual([(i.inizio, i.fine, i.origine) for i in A.unisci([(10, 19)], [(5, 10, 1)])],
                         [(5, 10, "coda"), (10, 20, "bitmap")])
        self.assertEqual([(i.inizio, i.fine) for i in A.unisci([(10, 19)], [(15, 10, 1)])], [(10, 20), (20, 25)])
        self.assertEqual([(i.inizio, i.fine) for i in A.unisci([(10, 19)], [(12, 3, 1)])], [(10, 20)])   # tutta dentro
        self.assertEqual(A.unisci([]), [])
        self.assertEqual(A.unisci([(5, 4)]), [])                      # intervallo vuoto scartato

    def test_oltre_il_contenitore(self):
        u = A.unisci([(10, 19)], [(95, 10, 2), (200, 5, 3)], n_blocchi=100)
        self.assertEqual([(i.inizio, i.fine) for i in u], [(10, 20), (95, 100)])


class ProvaSpazio(unittest.TestCase):
    def setUp(self):
        self.s = A.SpazioLibero(A.unisci([(100, 109)], [(10, 2, 7)]), DIM)

    def test_posizione(self):
        self.assertEqual(self.s.byte_totali, 12 * DIM)
        blocco, i = self.s.posizione(0)
        self.assertEqual((blocco, i.origine, i.xid), (10, "coda", 7))
        self.assertEqual(self.s.posizione(2 * DIM - 1)[0], 11)
        blocco, i = self.s.posizione(2 * DIM + 5 * DIM + 3)
        self.assertEqual((blocco, i.origine), (105, "bitmap"))
        self.assertIsNone(self.s.posizione(-1))
        self.assertIsNone(self.s.posizione(12 * DIM))

    def test_tratti(self):
        self.assertEqual(self.s.tratti_byte(), [(80, 95), (800, 879)])
        self.assertEqual(self.s.tratti_byte(4096), [(10, 11), (100, 109)])


PSTAT = """POOL CONTAINER INFORMATION
Container 11111111-2222-3333-4444-555555555555
Block Size:            4096 B
Number of Blocks:      16374
|
+-> Volume AAAAAAAA-0000-0000-0000-000000000001
|   APSB Block Number: 280
|   Name (Role): Dati (No specific role)
|
+-> Unallocated Container Blocks
|   ============================
|   0x0000011b-0x0000011f
|   0x00000200-0x000003f5
"""

FSSTAT = """FILE SYSTEM INFORMATION
File System Type: APFS
Unmount Logs
------------
Timestamp                            Log String
2026-12-13 21:36:10.922360225 (UTC)  apfs_kext (2811.160.7.701.3)

Snapshots
---------
[12] 2026-12-13 21:40:00.500000000 (UTC) com.apple.TimeMachine.2026-12-13-214000.local
[7] 2026-12-13 21:36:10.907698011 (UTC) prova uno (dataless)
[15] 2026-12-14 08:00:00.000000000 (CET) fuso locale
[20] 2026-12-14 09:00:00 (UTC)

Altro
"""


class ProvaPstatIstantanee(unittest.TestCase):
    def test_pstat_liberi(self):
        r = immagine.analizza_pstat(PSTAT)
        self.assertEqual(r["liberi"], [(0x11b, 0x11f), (0x200, 0x3f5)])
        self.assertEqual(len(r["volumi"]), 1)
        self.assertEqual(immagine.analizza_pstat("")["liberi"], [])

    def test_istantanee(self):
        s = immagine.analizza_istantanee(FSSTAT)
        self.assertEqual([i["xid"] for i in s], [7, 12, 15, 20])                          # ordinate per xid
        self.assertEqual(s[0], {"xid": 7, "creata_utc": "2026-12-13T21:36:10Z", "nome": "prova uno", "dataless": True})
        self.assertEqual((s[1]["nome"], s[1]["dataless"], s[1]["creata_utc"]),
                         ("com.apple.TimeMachine.2026-12-13-214000.local", False, "2026-12-13T21:40:00Z"))
        self.assertIsNone(s[2]["creata_utc"])                                              # fuso non UTC: data non attendibile
        self.assertEqual((s[3]["nome"], s[3]["creata_utc"]), ("", "2026-12-14T09:00:00Z"))
        self.assertEqual(immagine.analizza_istantanee("File System Type: APFS\n"), [])
        self.assertEqual(immagine.analizza_istantanee("Snapshots\n---------\n"), [])

    def test_istantanee_apfs_chiama_fsstat_senza_istantanea(self):
        img = immagine.Immagine(__file__)
        with mock.patch.object(immagine, "_esegui", return_value=FSSTAT) as e:
            r = img.istantanee_apfs(immagine.SettoreApfs(40, 280, 12))
        self.assertEqual(len(r), 4)
        self.assertEqual(e.call_args[0][0][:8], ["fsstat", "-o", "40", "-P", "apfs", "-B", "280", str(img.percorso)])


class FakeProc:
    """Un processo finto: stdout con dei byte, codice di uscita; poll() è None finché non si è letto tutto."""
    chiamate: list = []
    dati: list = []
    codici: list = []

    def __init__(self, argomenti, **kw):
        FakeProc.chiamate.append(list(argomenti))
        k = len(FakeProc.chiamate) - 1
        self.stdout = io.BytesIO(FakeProc.dati[k])
        self.stderr = io.BytesIO(b"errore finto")
        self._codice = FakeProc.codici[k] if k < len(FakeProc.codici) else 0
        self.ucciso = False

    def poll(self):
        return self._codice if (self.stdout.tell() >= len(self.stdout.getvalue()) or self.ucciso) else None

    def wait(self):
        return self._codice

    def kill(self):
        self.ucciso = True


class ProvaFlusso(unittest.TestCase):
    def setUp(self):
        FakeProc.chiamate, FakeProc.dati, FakeProc.codici = [], [b"AAAA", b"BBBBBB"], []
        self.img = immagine.Immagine(__file__)

    def test_lettore_a_tratti(self):
        with mock.patch.object(immagine.subprocess, "Popen", FakeProc):
            with self.img._flusso_tratti(40, [(0, 7), (16, 23)]) as f:
                self.assertEqual(f.read(3), b"AAA")
                self.assertEqual(f.read(4), b"ABBB")                       # a cavallo dei due tratti
                self.assertEqual(f.read(), b"BBB")
                self.assertEqual(f.read(10), b"")
        self.assertEqual(FakeProc.chiamate[0][:5], ["img_cat", "-s", "40", "-e", "47"])
        self.assertEqual(FakeProc.chiamate[1][:5], ["img_cat", "-s", "56", "-e", "63"])

    def test_primo_settore_zero_senza_s(self):
        FakeProc.dati = [b"X"]
        with mock.patch.object(immagine.subprocess, "Popen", FakeProc):
            with self.img._flusso_tratti(0, [(0, 7)]) as f:
                self.assertEqual(f.read(5), b"X")
        self.assertEqual(FakeProc.chiamate[0][:3], ["img_cat", "-e", "7"])

    def test_errore_di_img_cat(self):
        FakeProc.codici = [1]
        with mock.patch.object(immagine.subprocess, "Popen", FakeProc):
            with self.assertRaises(immagine.ErroreImmagine) as c, self.img._flusso_tratti(40, [(0, 7)]) as f:
                f.read(100)
        self.assertIn("img_cat è uscito con 1", str(c.exception))

    def test_chiusura_anticipata_senza_errore(self):
        FakeProc.dati = [b"A" * 100]
        FakeProc.codici = [1]
        with mock.patch.object(immagine.subprocess, "Popen", FakeProc):
            with self.img._flusso_tratti(40, [(0, 7)]) as f:
                self.assertEqual(f.read(10), b"A" * 10)               # resta altro da leggere: chiudere non è un errore
        self.assertEqual(FakeProc.chiamate[0][0], "img_cat")


class ProvaSpazioLiberoApfs(unittest.TestCase):
    def setUp(self):
        self.img = immagine.Immagine(__file__)
        self.s = immagine.SettoreApfs(40, 280)
        self.c = costruisci({1029: (11, FOGLIA)}, n_voci=4)

    def settori_finti(self, blocchi, base=40):
        def settori(primo, ultimo):
            rel = (primo - base) * 512
            n = (ultimo - primo + 1) * 512
            return lettore(blocchi)(rel, n)
        return settori

    def test_bitmap_piu_coda(self):
        pool = immagine.analizza_pstat(PSTAT)
        with mock.patch.object(self.img, "volumi_apfs", return_value=pool) as v, \
                mock.patch.object(self.img, "settori", side_effect=self.settori_finti(self.c)):
            spazio, avvisi = self.img.spazio_libero_apfs(self.s)
            self.assertEqual(avvisi, [])
            self.assertEqual(self.img.spazio_libero_apfs(self.s)[0], spazio)               # memorizzato
            self.assertEqual(v.call_count, 1)
        self.assertEqual([(i.inizio, i.n_blocchi, i.origine) for i in spazio.intervalli[:3]],
                         [(191, 2, "coda"), (193, 3, "coda"), (214, 24, "coda")])
        self.assertEqual(spazio.intervalli[-1].origine, "bitmap")
        self.assertEqual(spazio.dimensione_blocco, 4096)

    def test_coda_illeggibile_solo_bitmap(self):
        pool = immagine.analizza_pstat(PSTAT)
        guasto = costruisci({}, magic=b"XXXX")
        with mock.patch.object(self.img, "volumi_apfs", return_value=pool), \
                mock.patch.object(self.img, "settori", side_effect=self.settori_finti(guasto)):
            spazio, avvisi = self.img.spazio_libero_apfs(self.s)
        self.assertEqual(len(avvisi), 1)
        self.assertIn("solo i blocchi liberi del bitmap", avvisi[0])
        self.assertEqual({i.origine for i in spazio.intervalli}, {"bitmap"})

    def test_lettura_fallita(self):
        pool = immagine.analizza_pstat(PSTAT)
        with mock.patch.object(self.img, "volumi_apfs", return_value=pool), \
                mock.patch.object(self.img, "settori", side_effect=immagine.ErroreImmagine("img_cat fallito")):
            spazio, avvisi = self.img.spazio_libero_apfs(self.s)
        self.assertIn("img_cat fallito", avvisi[0])

    def test_senza_dimensione_del_blocco(self):
        with mock.patch.object(self.img, "volumi_apfs", return_value={"liberi": [], "dimensione_blocco": None}):
            with self.assertRaises(immagine.ErroreImmagine):
                self.img.spazio_libero_apfs(self.s)

    def test_flusso_non_allocato_apfs_e_normale(self):
        pool = immagine.analizza_pstat(PSTAT)
        FakeProc.chiamate, FakeProc.dati, FakeProc.codici = [], [b"x" * 100] * 20, []
        with mock.patch.object(self.img, "volumi_apfs", return_value=pool), \
                mock.patch.object(self.img, "settori", side_effect=self.settori_finti(self.c)), \
                mock.patch.object(immagine.subprocess, "Popen", FakeProc):
            with self.img.flusso_non_allocato(self.s) as f:
                self.assertEqual(f.read(5), b"xxxxx")
            self.assertEqual(FakeProc.chiamate[0][:3], ["img_cat", "-s", str(40 + 191 * 8)])
            FakeProc.chiamate.clear()
            with self.img.flusso_non_allocato(40) as f:                                   # non APFS: blkls come prima
                f.read(1)
            self.assertEqual(FakeProc.chiamate[0][:3], ["blkls", "-o", "40"])
        for chiamata in (self.img.flusso_slack,):
            with self.assertRaises(immagine.ErroreImmagine):
                chiamata(self.s)


class ProvaAttribuzioneApfs(unittest.TestCase):
    def test_attribuisci(self):
        spazio = A.SpazioLibero(A.unisci([(100, 109)], [(10, 2, 7)]), DIM)
        esiti, rep = attribuzione.attribuisci_apfs(spazio, [0, DIM + 10, 2 * DIM + DIM * 3, 99 * DIM, -5])
        coda, coda2, bitmap, fuori, neg = esiti
        self.assertEqual((coda.blocco, coda.stato, coda.classe, coda.xid), (10, "in coda di liberazione",
                         attribuzione.CLASSE_LIBERATO_DI_RECENTE, 7))
        self.assertEqual(coda2.blocco, 11)
        self.assertEqual((bitmap.blocco, bitmap.stato, bitmap.classe, bitmap.metodo, bitmap.xid),
                         (103, "non allocato", attribuzione.CLASSE_LIBERO, "bitmap dello spaceman", None))
        self.assertIsNone(fuori)
        self.assertIsNone(neg)
        self.assertEqual((rep.richieste, rep.attribuiti, rep.distinti, rep.metodo), (5, 3, 3, "spaceman"))
        self.assertEqual(coda.valori()["Xid Liberazione"], 7)
        self.assertNotIn("Xid Liberazione", bitmap.valori())
        self.assertEqual(set(coda.valori()), set(attribuzione.CAMPI) - {"Inode Proprietario", "File Proprietario"})


if __name__ == "__main__":
    unittest.main()
