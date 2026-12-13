# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova dell'attribuzione dei riscontri del carving (lib/attribuzione.py e la sua integrazione in recupero_flusso.py).

    uv run plugins/forense/skills/recupero-da-flusso/prove/prova_attribuzione.py

Dati sintetici, nessuna immagine e nessun dato reale. Gli strumenti di The Sleuth Kit sono sostituiti da programmi
finti messi in testa al PATH (fsstat, blkcalc, blkstat, ifind, ffind, fiwalk) che rispondono secondo una tabella fissa:

    flusso non-allocato (blkcalc -u N)  ->  blocco 1000 + N        flusso slack (blkcalc -s N)  ->  blocco 5000 + N
    blkstat: allocato dal blocco 5000 in su    ifind -d: 5001 -> inode 7 (ext), 5002 -> 12-128-1 (NTFS), 1003 -> 9 (cancellato)
    ffind: 7 -> "* /dir/vecchio.txt" e "/dir/nuovo.txt" (-a), 12-128-1 -> nome non trovato, 9 -> "* /tmp/gone.bin"

Si provano: le funzioni che leggono le uscite degli strumenti; la lettura di un DFXML di fiwalk (volumi diversi, porzioni
senza offset, nomi cancellati e allocati, `.` e `..`, XML troncato); `attribuisci` nei modi strumenti, mappa e auto, con
tetto, strumenti mancanti e blocchi non convertibili; e `recupero_flusso.main` con un flusso sintetico: i campi aggiunti agli
hit (blocco, stato, inode, file proprietario), `--attribuzione no`, `--max-attribuzioni`, la scrittura a gruppi.
"""
import io
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[3] / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
sys.path.insert(0, str(QUI.parent))
import attribuzione as A          # noqa: E402
import casodb                     # noqa: E402
import prova_recupero_flusso as P  # noqa: E402
import recupero_flusso as R       # noqa: E402

NS = "http://www.forensicswiki.org/wiki/Category:Digital_Forensics_XML"


def _dfxml(volumi: list[tuple[int, list[str]]]) -> bytes:
    """Un DFXML minimo: ogni volume è (offset in byte, elenco di <fileobject> già scritti)."""
    v = "".join(f"<volume offset='{off}'>{''.join(oggetti)}</volume>" for off, oggetti in volumi)
    return f"<?xml version='1.0'?><dfxml xmlns='{NS}'>{v}</dfxml>".encode()


def _oggetto(inode, nome, runs, alloc=1, extra="") -> str:
    r = "".join(f"<byte_run {a}/>" for a in runs)
    return (f"<fileobject><filename>{nome}</filename><inode>{inode}</inode><alloc>{alloc}</alloc>{extra}"
            f"<byte_runs>{r}</byte_runs></fileobject>")


FIWALK_XML = _dfxml([
    (1048576, [  # volume di un'altra partizione: da ignorare
        _oggetto(99, "altro/volume.txt", ["fs_offset='4096000' len='4096'"]),
    ]),
    (524288, [   # il volume cercato (settore 1024): blocchi da 4096
        _oggetto(7, "dir/vecchio.txt", ["file_offset='0' fs_offset='20484096' len='8192'"], alloc=0),   # blocchi 5001-5002 (cancellato)
        _oggetto(7, "dir/nuovo.txt", ["file_offset='0' fs_offset='20484096' len='8192'"], alloc=1),     # stesso inode, nome allocato
        _oggetto(7, "dir/.", ["fs_offset='20484096' len='4096'"]),                                      # voce '.' ignorata
        _oggetto(7, "dir/..", ["fs_offset='20484096' len='4096'"]),
        _oggetto(8, "senza/offset.txt", ["file_offset='0' len='100' type='resident'"]),                 # residente: nessun blocco
        _oggetto(10, "da/img.txt", [f"img_offset='{524288 + 4096 * 6000}' len='4097'"]),                # solo img_offset: blocchi 6000-6001
        _oggetto(11, "guasto/uno.txt", ["fs_offset='xx' len='4096'", "fs_offset='-5' len='4096'", "fs_offset='0' len='0'"]),
        "<fileobject><filename>no/inode.txt</filename><byte_runs><byte_run fs_offset='20480000' len='4096'/></byte_runs></fileobject>",
        _oggetto(9, "tmp/gone.bin", ["fs_offset='4108288' len='4096'"], alloc=0, extra="<unalloc>1</unalloc>"),  # blocco 1003 (cancellato)
        _oggetto("abc", "inode/nonnumerico", ["fs_offset='20480000' len='4096'"]),
    ]),
])


def _programma(cartella: Path, nome: str, corpo: str) -> None:
    p = cartella / nome
    p.write_text("#!/usr/bin/env python3\nimport sys\na = sys.argv[1:]\n" + corpo)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def _strumenti_finti(cartella: Path, con_fiwalk: bool = True, con_fsstat: bool = True) -> None:
    if con_fsstat:
        _programma(cartella, "fsstat", "print('File System Type: Ext4\\nBlock Size: 4096\\n')\n")
    _programma(cartella, "blkcalc", (
        "n = int(a[a.index('-u') + 1]) if '-u' in a else int(a[a.index('-s') + 1])\n"
        "if n >= 90000: sys.exit(1)\n"
        "print((1000 if '-u' in a else 5000) + n)\n"))
    _programma(cartella, "blkstat", (
        "b = int(a[-1])\n"
        "if b == 5004: print('Fragment: 5004'); sys.exit(0)\n"                       # uscita senza stato
        "print(f'Fragment: {b}\\n' + ('Allocated' if b >= 5000 else 'Not Allocated') + '\\nGroup: 0')\n"))
    _programma(cartella, "ifind", (
        "b = int(a[a.index('-d') + 1])\n"
        "print({5001: '7', 5002: '12-128-1', 1003: '9'}.get(b, 'Inode not found'))\n"))
    _programma(cartella, "ffind", (
        "i = a[-1]\n"
        "assert '-a' in a\n"
        "print({'7': '* /dir/vecchio.txt\\n/dir/nuovo.txt', '12-128-1': 'File name not found for inode 12',\n"
        "       '9': '* /tmp/gone.bin'}.get(i, ''))\n"))
    if con_fiwalk:
        (cartella / "uscita.xml").write_bytes(FIWALK_XML)
        _programma(cartella, "fiwalk", f"sys.stdout.write(open({str(cartella / 'uscita.xml')!r}).read())\n")


class Ambiente:
    """Mette in testa al PATH una cartella con gli strumenti finti; ripristina tutto alla fine."""

    def __init__(self, **kw):
        self.kw = kw

    def __enter__(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)
        _strumenti_finti(self.base, **self.kw)
        self.vecchio = os.environ["PATH"], A._AMBIENTE["PATH"]
        os.environ["PATH"] = A._AMBIENTE["PATH"] = f"{self.base}{os.pathsep}/usr/bin{os.pathsep}/bin"
        return self.base

    def __exit__(self, *e):
        os.environ["PATH"], A._AMBIENTE["PATH"] = self.vecchio
        self.td.cleanup()


class ProvaLettura(unittest.TestCase):
    def test_dimensione_blocco(self):
        self.assertEqual(A.leggi_dimensione_blocco("Block Size: 4096\n"), 4096)
        self.assertEqual(A.leggi_dimensione_blocco("x\nCluster Size: 2048\n"), 2048)
        self.assertIsNone(A.leggi_dimensione_blocco("Cluster Size: 0\n"))
        self.assertIsNone(A.leggi_dimensione_blocco("niente"))

    def test_blkcalc_blkstat(self):
        self.assertEqual(A.leggi_blkcalc("1234\n"), 1234)
        self.assertEqual(A.leggi_blkcalc("avviso\n  77  \n"), 77)
        self.assertIsNone(A.leggi_blkcalc("errore")), self.assertIsNone(A.leggi_blkcalc(None))
        self.assertEqual(A.leggi_blkstat("Fragment: 3\nNot Allocated\nGroup: 0"), "non allocato")
        self.assertEqual(A.leggi_blkstat("Cluster: 3\nAllocated\n"), "allocato")
        self.assertIsNone(A.leggi_blkstat("Fragment: 3")), self.assertIsNone(A.leggi_blkstat(""))

    def test_ifind_ffind(self):
        self.assertEqual(A.leggi_ifind("29\n"), (29, "29"))
        self.assertEqual(A.leggi_ifind("1234-128-4\n"), (1234, "1234-128-4"))
        self.assertIsNone(A.leggi_ifind("Inode not found")), self.assertIsNone(A.leggi_ifind(None))
        self.assertEqual(A.leggi_ffind("/a/b.txt\n"), ("a/b.txt", False))
        self.assertEqual(A.leggi_ffind("* /a/old\n/a/new\n"), ("a/new", False))                 # un nome allocato batte un cancellato
        self.assertEqual(A.leggi_ffind("* /a/old\n* /a/older\n"), ("a/old", True))
        self.assertEqual(A.leggi_ffind("/a/x (deleted)\n"), ("a/x", True))
        self.assertEqual(A.leggi_ffind("/a/y (realloc)\n"), ("a/y", True))
        self.assertIsNone(A.leggi_ffind("File name not found for inode 5\n\n"))
        self.assertIsNone(A.leggi_ffind("*\n/\n")), self.assertIsNone(A.leggi_ffind(None))

    def test_esito(self):
        e = A.Esito(5, "allocato", 7, "a/b", False, A.CLASSE_SLACK, "mappa")
        self.assertEqual(e.valori(), {"Blocco Volume": 5, "Stato Blocco": "allocato", "Attribuzione": A.CLASSE_SLACK,
                                      "Inode Proprietario": 7, "File Proprietario": "a/b", "Metodo Attribuzione": "mappa"})
        self.assertEqual(set(e.valori()), set(A.CAMPI) - {"Xid Liberazione"})              # l'xid c'è solo per APFS
        self.assertEqual(A.Esito(5, "in coda", classe="x", metodo="y", xid=7).valori()["Xid Liberazione"], 7)
        self.assertNotIn("Inode Proprietario", A.Esito(5, None, None, None, False, "x", "y").valori())

    def test_classifica(self):
        self.assertEqual(A.classifica("slack", "allocato", (1, "a", False)), A.CLASSE_SLACK)
        self.assertEqual(A.classifica("slack", "allocato", None), A.CLASSE_SLACK_ORFANO)
        self.assertEqual(A.classifica("non-allocato", "allocato", None), A.CLASSE_ALLOCATO)
        self.assertEqual(A.classifica("non-allocato", "non allocato", (1, "a", True)), A.CLASSE_RESIDUO)
        self.assertEqual(A.classifica("non-allocato", None, None), A.CLASSE_LIBERO)


class ProvaMappa(unittest.TestCase):
    def mappa(self, blocchi, dati=FIWALK_XML, volume=524288):
        return A.mappa_da_dfxml(io.BytesIO(dati), volume, blocchi, 4096)

    def test_mappa(self):
        m = self.mappa([1003, 5001, 5002, 5003, 6000, 6001, 6002, 5000])
        self.assertEqual(m[5001], (7, "dir/nuovo.txt", False))          # il nome allocato sostituisce il cancellato
        self.assertEqual(m[5002], (7, "dir/nuovo.txt", False))
        self.assertEqual(m[1003], (9, "tmp/gone.bin", True))
        self.assertEqual(m[6000], (10, "da/img.txt", False))            # run con solo img_offset
        self.assertEqual(m[6001], (10, "da/img.txt", False))
        for b in (5000, 5003, 6002):
            self.assertNotIn(b, m)
        self.assertNotIn(20480000 // 4096, self.mappa([5000]))          # senza inode numerico: ignorato
        self.assertNotIn(99, [v[0] for v in m.values()])                # l'altro volume non conta

    def test_altro_volume_e_vuoto(self):
        self.assertEqual(self.mappa([1000], volume=1048576), {1000: (99, "altro/volume.txt", False)})
        self.assertEqual(self.mappa([]), {})
        self.assertEqual(self.mappa([5001], volume=123), {})

    def test_xml_troncato(self):
        self.assertEqual(self.mappa([5001], dati=FIWALK_XML[:len(FIWALK_XML) // 2])[5001][0], 7)     # quel che si è letto resta
        self.assertEqual(self.mappa([5001], dati=b"<non xml"), {})

    def test_mappa_proprietari(self):
        with Ambiente() as base:
            m = A.mappa_proprietari("img", 1024, [5001, 5001, 1003], 4096)
            self.assertEqual(m[5001][1], "dir/nuovo.txt")
        with Ambiente(con_fiwalk=False):
            self.assertIsNone(A.mappa_proprietari("img", 1024, [5001], 4096))


class ProvaAttribuisci(unittest.TestCase):
    RICH = [("slack", 1 * 4096 + 10), ("slack", 1 * 4096 + 900), ("slack", 2 * 4096), ("non-allocato", 3 * 4096 + 1),
            ("non-allocato", 4 * 4096), ("slack", 4 * 4096)]

    def test_strumenti(self):
        with Ambiente():
            e, rep = A.attribuisci("img", 1024, self.RICH, modo="strumenti")
        self.assertEqual((rep.richieste, rep.distinti, rep.attribuiti, rep.con_proprietario, rep.metodo),
                         (6, 5, 6, 4, "strumenti"))
        self.assertEqual(e[0], e[1])                                      # stesso blocco: una sola interrogazione
        self.assertEqual(e[0], A.Esito(5001, "allocato", 7, "dir/nuovo.txt", False, A.CLASSE_SLACK, "strumenti"))
        self.assertEqual((e[2].inode, e[2].percorso, e[2].classe), (12, None, A.CLASSE_SLACK))        # NTFS: nome non trovato
        self.assertEqual((e[3].blocco, e[3].stato, e[3].inode, e[3].classe), (1003, "non allocato", 9, A.CLASSE_RESIDUO))
        self.assertTrue(e[3].cancellato)
        self.assertEqual((e[4].stato, e[4].classe, e[4].inode), ("non allocato", A.CLASSE_LIBERO, None))
        self.assertEqual((e[5].stato, e[5].classe), (None, A.CLASSE_SLACK_ORFANO))                   # blkstat senza stato

    def test_mappa_e_auto(self):
        with Ambiente():
            e, rep = A.attribuisci("img", 1024, self.RICH[:3], modo="mappa")
            self.assertEqual(rep.metodo, "mappa")
            self.assertEqual((e[0].inode, e[0].percorso, e[0].stato), (7, "dir/nuovo.txt", "allocato"))
            self.assertEqual(e[2].inode, 7)                                # blocco 5002: ancora il file 7 (la mappa lo conosce)
            e, rep = A.attribuisci("img", 1024, self.RICH[3:5], modo="mappa")
            self.assertEqual((e[0].stato, e[0].classe, e[0].inode), ("non allocato", A.CLASSE_RESIDUO, 9))
            e, rep = A.attribuisci("img", 1024, self.RICH, modo="auto", soglia=100)
            self.assertEqual(rep.metodo, "strumenti")
            e, rep = A.attribuisci("img", 1024, self.RICH, modo="auto", soglia=2)
            self.assertEqual(rep.metodo, "mappa")

    def test_senza_fiwalk_si_ripiega(self):
        with Ambiente(con_fiwalk=False):
            e, rep = A.attribuisci("img", 1024, self.RICH[:2], modo="mappa")
        self.assertEqual(rep.metodo, "strumenti")
        self.assertTrue(any("fiwalk non disponibile" in a for a in rep.avvisi))
        self.assertEqual(e[0].inode, 7)

    def test_tetto(self):
        with Ambiente():
            e, rep = A.attribuisci("img", 1024, self.RICH, modo="strumenti", massimo=2)
        self.assertEqual((rep.distinti, rep.saltati), (2, 3))
        self.assertEqual([x is not None for x in e], [True, True, True, False, False, False])
        self.assertTrue(any("oltre il tetto" in a for a in rep.avvisi))
        with Ambiente():
            e, rep = A.attribuisci("img", 1024, self.RICH, massimo=0)
        self.assertEqual(rep.distinti, 0)
        self.assertTrue(all(x is None for x in e))

    def test_strumenti_mancanti_o_rotti(self):
        with Ambiente(con_fsstat=False):
            e, rep = A.attribuisci("img", 1024, self.RICH, modo="strumenti")
        self.assertTrue(all(x is None for x in e))
        self.assertTrue(any("fsstat" in a for a in rep.avvisi))
        with Ambiente():
            e, rep = A.attribuisci("img", 1024, [("slack", 90000 * 4096), ("slack", 4096)], modo="strumenti")
        self.assertIsNone(e[0])                                            # blkcalc fallisce per quel blocco
        self.assertIsNotNone(e[1])
        self.assertTrue(any("non convertiti" in a for a in rep.avvisi))
        e, rep = A.attribuisci("img", 1024, [], modo="strumenti")
        self.assertEqual((e, rep.richieste), ([], 0))
        self.assertIsNone(A._esegui(["comando-che-non-esiste-xyz"]))
        self.assertIsNone(A.dimensione_blocco("img", 0))                   # nel PATH di sistema nessun fsstat finto


# ------------------------------------------------------------ integrazione: recupero_flusso.main con strumenti finti

def _flusso_a_blocchi() -> bytes:
    """Un JPEG a metà del blocco 1, un PNG nel blocco 3 (flusso non allocato) e un PDF nel blocco 1 dello slack."""
    d = bytearray(b"A" * (4 * 4096))
    d[4096 + 100:4096 + 100 + len(P.jpeg())] = P.jpeg()
    d[3 * 4096 + 5:3 * 4096 + 5 + len(P.png())] = P.png()
    return bytes(d)


def _flusso_slack() -> bytes:
    d = bytearray(b"B" * (2 * 4096))
    d[4096 + 50:4096 + 50 + len(P.pdf())] = P.pdf()
    return bytes(d)


class ProvaIntegrazione(unittest.TestCase):
    def esegui(self, td: str, *argomenti: str, gruppo: int | None = None):
        reale = R.immagine, R._GRUPPO_ATTRIBUZIONE
        R.immagine = types.SimpleNamespace(Immagine=P._fabbrica_immagine(_flusso_a_blocchi(), P.jpeg(), _flusso_slack()))
        if gruppo:
            R._GRUPPO_ATTRIBUZIONE = gruppo
        try:
            return R.main(["--caso", td, "--partizione", "P1", "--senza-pagefile", "--senza-hiberfil", *argomenti])
        finally:
            R.immagine, R._GRUPPO_ATTRIBUZIONE = reale

    def crea(self, td: str) -> None:
        P._crea_caso(td)
        caso = casodb.apri(td)
        try:
            caso.db.execute("UPDATE partizione SET settore_inizio = 1024 WHERE sigla = 'P1'")      # il volume del DFXML finto
        finally:
            caso.chiudi()

    def hit(self, td: str) -> dict:
        caso = casodb.apri(td, sola_lettura=True)
        try:
            righe = caso.db.execute("SELECT v.artefatto, v.campi, p.scostamento, s.percorso FROM v_hit v "
                                    "JOIN posizione p ON p.hit_id = v.hit_id JOIN sorgente s ON s.sorgente_id = p.sorgente_id").fetchall()
            return {(r["percorso"], r["scostamento"]): json.loads(r["campi"]) for r in righe}
        finally:
            caso.chiudi()

    def test_campi_aggiunti(self):
        with tempfile.TemporaryDirectory() as td, Ambiente():
            self.crea(td)
            self.assertEqual(self.esegui(td), 0)
            h = self.hit(td)
            self.assertEqual(len(h), 3)
            jpeg = h[("spazio non allocato", 4096 + 100)]
            self.assertEqual((jpeg["Blocco Volume"], jpeg["Stato Blocco"], jpeg["Attribuzione"]),
                             (1001, "non allocato", A.CLASSE_LIBERO))
            self.assertNotIn("Inode Proprietario", jpeg)
            png = h[("spazio non allocato", 3 * 4096 + 5)]
            self.assertEqual((png["Blocco Volume"], png["Inode Proprietario"], png["File Proprietario"], png["Attribuzione"]),
                             (1003, 9, "tmp/gone.bin", A.CLASSE_RESIDUO))
            pdf = h[("slack dei file", 4096 + 50)]
            self.assertEqual((pdf["Blocco Volume"], pdf["Stato Blocco"], pdf["Inode Proprietario"], pdf["File Proprietario"],
                              pdf["Attribuzione"], pdf["Metodo Attribuzione"]),
                             (5001, "allocato", 7, "dir/nuovo.txt", A.CLASSE_SLACK, "strumenti"))
            self.assertEqual(jpeg["MD5 Hash"], __import__("hashlib").md5(P.jpeg()).hexdigest())     # il resto dell'hit non cambia

    def test_senza_attribuzione_e_tetto_e_gruppi(self):
        with tempfile.TemporaryDirectory() as td, Ambiente():
            self.crea(td)
            self.assertEqual(self.esegui(td, "--attribuzione", "no"), 0)
            self.assertTrue(all("Blocco Volume" not in c for c in self.hit(td).values()))
            self.assertEqual(self.esegui(td, "--max-attribuzioni", "1", "--attribuzione", "strumenti"), 0)
            h = self.hit(td)
            self.assertEqual(sum("Blocco Volume" in c for c in h.values()), 2)                   # un blocco per sorgente
            self.assertEqual(self.esegui(td, "--attribuzione", "mappa", gruppo=1), 0)             # scrittura a gruppi di uno
            h = self.hit(td)
            self.assertTrue(all(c["Metodo Attribuzione"] == "mappa" for c in h.values()))
            self.assertEqual(h[("slack dei file", 4096 + 50)]["Inode Proprietario"], 7)

    def test_strumenti_assenti_non_fermano_il_carving(self):
        with tempfile.TemporaryDirectory() as td, Ambiente(con_fsstat=False):
            self.crea(td)
            self.assertEqual(self.esegui(td), 0)
            self.assertEqual(len(self.hit(td)), 3)
            caso = casodb.apri(td, sola_lettura=True)
            try:
                avvisi = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]
            finally:
                caso.chiudi()
            self.assertEqual(sum("fsstat" in a for a in avvisi), 1)         # un avviso per lancio, non uno per gruppo


if __name__ == "__main__":
    unittest.main(verbosity=1)
