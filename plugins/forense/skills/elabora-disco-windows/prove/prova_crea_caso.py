# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di crea-caso.py con dati sintetici (nessun dato reale, nessun TSK: l'immagine è finta).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_crea_caso.py

Non invoca Sleuth Kit: `immagine.Immagine` viene sostituita da una finta che restituisce partizioni, file
system e copie shadow inventati. Controlla la creazione del caso (metadati dell'immagine, partizioni, NTFS
principale, copie shadow, errore di lettura delle copie shadow), il calcolo dello SHA-256 (file unico e E01 a
più segmenti), la registrazione di un hash già noto, la scelta della partizione principale, il rilancio su un
caso esistente e tutti i rami d'errore (cartella dentro il plugin, fuso ignoto, immagine mancante, immagine
dentro il caso, caso legato a un'altra immagine, --sha256 non valido).
"""
import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb      # noqa: E402
import immagine    # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "crea-caso.py"


class FakeImmagine:
    """Finta immagine: nessun comando esterno. Configurabile da ProvaCreaCaso."""
    partizioni_finte = None        # lista di immagine.Partizione
    fs_per_settore = {}            # settore_inizio -> dict file system o None
    copie_per_settore = {}         # settore_inizio -> lista di dict copie shadow
    copie_sollevano = set()        # settori per cui copie_shadow solleva
    fs_solleva = False             # se True, file_system solleva (guasto a metà transazione)
    formato_per_settore = {}       # settore_inizio -> "QCOW2"/"LUKS"/"BitLocker"/... (0 = immagine intera)
    info_finte = {}
    apfs_per_settore = {}          # settore_inizio -> uscita di immagine.analizza_pstat (contenitore APFS)
    pstat_solleva = False
    istantanee_per_blocco = {}     # blocco del volume APFS -> lista di istantanee (come immagine.analizza_istantanee)
    istantanee_sollevano = False

    def __init__(self, percorso):
        self.percorso = Path(percorso)

    def informazioni(self):
        return dict(FakeImmagine.info_finte)

    def partizioni(self):
        return list(FakeImmagine.partizioni_finte)

    def formato_volume(self, settore=0, byte_settore=512):
        return FakeImmagine.formato_per_settore.get(settore)

    def e_contenitore_apfs(self, settore=0, byte_settore=512):
        return settore in FakeImmagine.apfs_per_settore

    def volumi_apfs(self, settore):
        if FakeImmagine.pstat_solleva:
            raise immagine.ErroreImmagine("pstat guasto (simulato)")
        return FakeImmagine.apfs_per_settore[settore]

    def istantanee_apfs(self, settore):
        if FakeImmagine.istantanee_sollevano:
            raise immagine.ErroreImmagine("fsstat guasto (simulato)")
        return list(FakeImmagine.istantanee_per_blocco.get(settore.blocco, []))

    def file_system(self, settore):
        if FakeImmagine.fs_solleva:
            raise immagine.ErroreImmagine("fsstat guasto (simulato)")
        return FakeImmagine.fs_per_settore.get(settore)

    def copie_shadow(self, settore, byte_settore=512):
        if settore in FakeImmagine.copie_sollevano:
            raise immagine.ErroreImmagine("copie shadow illeggibili (simulato)")
        return list(FakeImmagine.copie_per_settore.get(settore, []))


def partizioni_standard():
    """P1 NTFS grande con due copie shadow, P2 NTFS piccola, P3 senza file system."""
    FakeImmagine.info_finte = {"tipo": "raw", "dimensione": "1048576", "byte_settore": "512",
                               "md5_dichiarato": "0" * 32, "sha1_dichiarato": "0" * 40}
    FakeImmagine.partizioni_finte = [
        immagine.Partizione("P1", 2048, 1000, 512, "NTFS / exFAT (0x07)"),
        immagine.Partizione("P2", 4096, 200, 512, "NTFS / exFAT (0x07)"),
        immagine.Partizione("P3", 8192, 50, 512, "Linux (0x83)"),
    ]
    FakeImmagine.fs_per_settore = {
        2048: {"file_system": "NTFS", "etichetta": "Sistema", "seriale": "AAAA-BBBB", "byte_cluster": "4096"},
        4096: {"file_system": "NTFS", "etichetta": "Dati", "seriale": "CCCC-DDDD"},
        8192: None,
    }
    FakeImmagine.copie_per_settore = {
        2048: [{"numero": 1, "identificativo": "{guid-1}", "creata_utc": "2024-01-01T00:00:00Z"},
               {"numero": 2, "identificativo": "{guid-2}", "creata_utc": "2024-02-01T00:00:00Z"}],
    }
    FakeImmagine.copie_sollevano = set()
    FakeImmagine.fs_solleva = False
    FakeImmagine.formato_per_settore = {}
    FakeImmagine.apfs_per_settore = {}
    FakeImmagine.pstat_solleva = False
    FakeImmagine.istantanee_per_blocco = {}
    FakeImmagine.istantanee_sollevano = False


def esegui(argv, con_fake=True):
    """Lancia crea-caso.py come __main__; restituisce (codice, stdout, stderr)."""
    orig_argv, orig_img = sys.argv, immagine.Immagine
    sys.argv = ["crea-caso.py", *argv]
    if con_fake:
        immagine.Immagine = FakeImmagine
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else 1
    finally:
        sys.argv, immagine.Immagine = orig_argv, orig_img
    return codice, out.getvalue(), err.getvalue()


class ProvaCreaCaso(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.caso = self.base / "caso"
        self.evidenza = self.base / "evidenza"
        self.evidenza.mkdir()
        partizioni_standard()

    def tearDown(self):
        self._d.cleanup()

    def img(self, nome="disco.raw", dati=b"CONTENUTO SINTETICO " * 10):
        p = self.evidenza / nome
        p.write_bytes(dati)
        return p

    def leggi_db(self):
        caso = casodb.apri(self.caso, sola_lettura=True)
        chiavi = {r[0]: r[1] for r in caso.db.execute("SELECT chiave, valore FROM caso")}
        part = [dict(r) for r in caso.db.execute("SELECT * FROM partizione ORDER BY partizione_id")]
        copie = caso.db.execute("SELECT count(*) FROM copia_shadow").fetchone()[0]
        caso.chiudi()
        return chiavi, part, copie

    def test_creazione_completa(self):
        p = self.img()
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p),
                                   "--nome", "Caso di prova", "--fuso", "Europe/Rome"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertTrue(r["nuovo"])
        self.assertEqual(r["chiavi"]["nome"], "Caso di prova")
        self.assertEqual(r["chiavi"]["fuso"], "Europe/Rome")
        self.assertEqual(r["chiavi"]["partizione_principale"], "P1")       # la NTFS più grande
        self.assertEqual(len(r["partizioni"]), 3)
        self.assertEqual(len(r["copie_shadow"]), 2)
        chiavi, part, copie = self.leggi_db()
        self.assertEqual(copie, 2)
        self.assertEqual(chiavi["immagine_md5_dichiarato"], "0" * 32)
        ntfs = [x for x in part if (x["file_system"] or "").startswith("NTFS")]
        self.assertEqual(len(ntfs), 2)

    def test_copie_shadow_illeggibili(self):
        FakeImmagine.copie_sollevano = {2048}
        p = self.img()
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p)])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(len(r["copie_shadow"]), 0)                        # non lette, ma il caso resta valido
        self.assertEqual(r["chiavi"]["partizione_principale"], "P1")
        self.assertGreater(r["n_errori"], 0)                               # es.errore ha registrato il guasto

    def test_calcola_hash_file_unico(self):
        import hashlib
        dati = b"IMMAGINE RAW DI PROVA " * 50
        p = self.img("disco.raw", dati)
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p), "--calcola-hash"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        atteso = hashlib.sha256(dati).hexdigest()
        self.assertEqual(r["chiavi"]["immagine_sha256"], atteso)
        self.assertEqual(r["chiavi"]["immagine_n_file"], "1")
        self.assertEqual(r["hash_file_immagine"]["disco.raw"], atteso)

    def test_calcola_hash_e01_a_segmenti(self):
        (self.evidenza / "disco.E01").write_bytes(b"segmento uno " * 20)
        (self.evidenza / "disco.E02").write_bytes(b"segmento due " * 20)
        p = self.evidenza / "disco.E01"
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p), "--calcola-hash"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["chiavi"]["immagine_n_file"], "2")              # due segmenti
        self.assertEqual(sorted(r["hash_file_immagine"]), ["disco.E01", "disco.E02"])
        self.assertNotIn("immagine_sha256", r["chiavi"])                   # più di un file: nessun hash unico

    def test_rilancio_sha256_noto_e_principale(self):
        p = self.img()
        self.assertEqual(esegui(["--caso", str(self.caso), "--immagine", str(p)])[0], 0)
        h = "a" * 64
        codice, out, err = esegui(["--caso", str(self.caso), "--sha256", h.upper(), "--principale", "P2"])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertFalse(r["nuovo"])                                       # caso già esistente
        self.assertEqual(r["chiavi"]["immagine_sha256"], h)               # normalizzato in minuscolo
        self.assertEqual(r["chiavi"]["partizione_principale"], "P2")

    # ---- scelta della partizione principale senza NTFS
    def _principale(self, parti, fs):
        FakeImmagine.partizioni_finte = [immagine.Partizione(s, st, n, 512, "") for s, st, n in parti]
        FakeImmagine.fs_per_settore = fs
        FakeImmagine.copie_per_settore = {}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        return json.loads(out)["chiavi"].get("partizione_principale")

    def test_principale_disco_linux(self):
        # come un cloud server: BOOT ext4 piccola, EFI FAT32, root ext4 grande -> la ext più grande
        self.assertEqual(self._principale(
            [("P1", 2048, 2000, ), ("P2", 4096, 400), ("P3", 8192, 90000)],
            {2048: {"file_system": "Ext4"}, 4096: {"file_system": "FAT32"}, 8192: {"file_system": "Ext4"}}), "P3")

    def test_principale_dual_boot_preferisce_ntfs(self):
        # Windows + Linux: resta la NTFS anche se la ext è più grande
        self.assertEqual(self._principale(
            [("P1", 2048, 5000), ("P2", 9000, 80000)],
            {2048: {"file_system": "NTFS"}, 9000: {"file_system": "Ext4"}}), "P1")

    def test_principale_volume_nudo(self):
        # una sola partizione (volume decifrato senza tabella): quella, anche se FAT
        self.assertEqual(self._principale([("P1", 0, 131072)], {0: {"file_system": "FAT16"}}), "P1")

    def test_principale_assente_con_fs_non_letto(self):
        # EFI FAT32 + XFS (che TSK non riconosce): nessuna principale, non la FAT di avvio
        self.assertIsNone(self._principale(
            [("P1", 2048, 400), ("P2", 4096, 90000)], {2048: {"file_system": "FAT32"}, 4096: None}))

    # ---- contenitori APFS (macOS): i volumi diventano partizioni P<n>V<k>
    def _pool(self, *volumi):
        return {"uuid": "U", "dimensione_blocco": 4096, "n_blocchi": 100,
                "volumi": [{"blocco": b, "uuid": f"V{b}", "nome": n, "ruolo": r, "cifrato": c, "maiuscole": False}
                           for b, n, r, c in volumi]}

    def test_apfs_volumi_e_principale_data(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 40, 1000, 512, "EFI"),
                                         immagine.Partizione("P2", 2048, 90000, 512, "disk image")]
        FakeImmagine.fs_per_settore = {40: {"file_system": "FAT32"}, 2048: None}
        FakeImmagine.apfs_per_settore = {2048: self._pool((10, "Macintosh HD", "System", False), (20, "Macintosh HD - Data", "Data", False),
                                                          (30, "Preboot", "Preboot", False))}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual([p["sigla"] for p in r["partizioni"]], ["P1", "P2", "P2V1", "P2V2", "P2V3"])
        self.assertEqual(r["chiavi"]["partizione_principale"], "P2V2")        # il volume Data
        self.assertEqual(r["partizioni"][2]["file_system"], "APFS")
        self.assertEqual(r["partizioni"][1]["file_system"], "APFS (contenitore)")
        self.assertEqual(r["partizioni"][3]["etichetta"], "Macintosh HD - Data")
        caso = casodb.apri(self.caso, sola_lettura=True)
        s = caso.partizione("P2V2")["settore_inizio"]
        self.assertEqual((int(s), s.blocco), (2048, 20))
        self.assertEqual(caso.partizione("P2")["settore_inizio"], 2048)
        self.assertEqual(caso.attributo(caso.partizione("P2V1")["sorgente_id"], "apfs_ruolo"), "System")
        caso.chiudi()

    def test_apfs_nudo_un_volume(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 0, 8000, 512, "volume senza tabella delle partizioni")]
        FakeImmagine.fs_per_settore = {0: None}
        FakeImmagine.apfs_per_settore = {0: self._pool((107, "apfs_test", "No specific role", False))}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        self.assertEqual(json.loads(out)["chiavi"]["partizione_principale"], "P1V1")

    def test_apfs_cifrato_niente_principale(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 40, 8000, 512, "disk image")]
        FakeImmagine.fs_per_settore = {40: None}
        FakeImmagine.apfs_per_settore = {40: self._pool((130, "Cifrato", "No specific role", True))}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertNotIn("partizione_principale", r["chiavi"])
        self.assertIn("cifrato", r["partizioni"][1]["descrizione"])
        self.assertEqual(r["n_avvisi"], 1)
        # l'avviso riporta il comando esatto che decifra il contenitore (password mai sulla riga di comando)
        avvisi = self._avvisi()
        self.assertTrue(any("P1V1: volume APFS cifrato (FileVault) Cifrato" in a and "prepara-immagine.py" in a
                            and "--formato apfs" in a and "--settore 40 --n-settori 8000" in a
                            and "--file-password FILE_PASSWORD" in a and "--chiave-ripristino" in a for a in avvisi), avvisi)

    def test_apfs_pstat_guasto(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 40, 8000, 512, "disk image")]
        FakeImmagine.fs_per_settore = {40: None}
        FakeImmagine.apfs_per_settore = {40: self._pool()}
        FakeImmagine.pstat_solleva = True
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual(r["n_errori"], 1)                                   # registrato, il caso resta creato
        self.assertEqual([p["sigla"] for p in r["partizioni"]], ["P1"])

    def test_apfs_istantanee_registrate_come_copie_shadow(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 40, 8000, 512, "disk image")]
        FakeImmagine.fs_per_settore = {40: None}
        FakeImmagine.apfs_per_settore = {40: self._pool((10, "Sistema", "System", False), (20, "Dati", "Data", False),
                                                        (30, "Cifrato", "No specific role", True))}
        FakeImmagine.istantanee_per_blocco = {20: [
            {"xid": 12, "creata_utc": "2026-12-13T21:40:00Z", "nome": "com.apple.TimeMachine.local", "dataless": False},
            {"xid": 7, "creata_utc": None, "nome": "prima", "dataless": True}]}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        caso = casodb.apri(self.caso, sola_lettura=True)
        righe = caso.db.execute("SELECT c.numero, c.identificativo, c.creata_utc, p.sigla FROM copia_shadow c "
                                "JOIN partizione p USING(partizione_id) ORDER BY c.numero").fetchall()
        # numero 1 = la più vecchia (xid 7); nessuna istantanea per il volume di sistema né per quello cifrato
        self.assertEqual([tuple(r) for r in righe], [(1, "apfs-xid:7", None, "P1V2"), (2, "apfs-xid:12", "2026-12-13T21:40:00Z", "P1V2")])
        sid = caso.db.execute("SELECT sorgente_id FROM copia_shadow WHERE numero = 2").fetchone()[0]
        self.assertEqual((caso.attributo(sid, "apfs_xid"), caso.attributo(sid, "apfs_nome")), ("12", "com.apple.TimeMachine.local"))
        self.assertEqual(caso.db.execute("SELECT tipo, copia_shadow FROM sorgente WHERE sorgente_id = ?", (sid,)).fetchone()[:], ("copia_shadow", 2))
        caso.chiudi()

    def test_apfs_istantanee_illeggibili_non_fermano(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 40, 8000, 512, "disk image")]
        FakeImmagine.fs_per_settore = {40: None}
        FakeImmagine.apfs_per_settore = {40: self._pool((20, "Dati", "Data", False))}
        FakeImmagine.istantanee_sollevano = True
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertEqual((r["n_errori"], r["chiavi"]["partizione_principale"]), (1, "P1V1"))
        self.assertEqual(r["copie_shadow"], [])

    # ---- contenitori e volumi da preparare prima
    def test_immagine_qcow2_si_ferma(self):
        # QCOW2 senza estensione (snapshot di un provider cloud): TSK lo leggerebbe come raw
        FakeImmagine.formato_per_settore = {0: "QCOW2"}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img("snapshot"))])
        self.assertNotEqual(codice, 0)
        self.assertIn("QCOW2", err)
        self.assertIn("prepara-immagine.py --immagine", err)
        self.assertIn(f"--uscita {self.base.resolve()}/snapshot-qcow2.raw", err)    # accanto al caso, mai dentro
        self.assertNotIn("--file-password", err)                          # QCOW2 non è cifrato
        self.assertFalse(self.caso.exists())                              # nessun caso vuoto lasciato

    def test_caso_esistente_senza_immagine_si_ferma(self):
        casodb.apri(self.caso, crea=True).chiudi()                        # caso creato prima, senza immagine
        FakeImmagine.formato_per_settore = {0: "QCOW2"}
        codice, _, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img("snapshot"))])
        self.assertNotEqual(codice, 0)
        self.assertIn("prepara-immagine.py --immagine", err)
        caso = casodb.apri(self.caso, sola_lettura=True)
        self.assertIsNone(caso.leggi("immagine"))                         # nulla registrato a metà
        caso.chiudi()

    def test_volume_nudo_luks2_indica_prepara_immagine(self):
        FakeImmagine.formato_per_settore = {0: "LUKS2"}
        codice, _, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertNotEqual(codice, 0)
        self.assertIn("prepara-immagine.py --immagine", err)             # ora lo script legge anche LUKS2
        self.assertIn("--file-password FILE_PASSWORD", err)              # mai una password sulla riga di comando
        self.assertNotIn("--settore", err)
        self.assertIn("cryptsetup open --readonly", err)                  # resta l'alternativa manuale
        self.assertFalse(self.caso.exists())

    def test_partizione_luks2_avviso_con_comando(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 2048, 90000, 512, "Linux (0x83)"),
                                         immagine.Partizione("P2", 100000, 1000, 512, "Linux (0x83)")]
        FakeImmagine.fs_per_settore = {2048: {"tipo": "ext4"}, 100000: None}
        FakeImmagine.formato_per_settore = {100000: "LUKS2"}
        codice, _, _ = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0)
        caso = casodb.apri(self.caso, sola_lettura=True)
        avvisi = [r[0] for r in caso.db.execute("SELECT messaggio FROM errore WHERE livello = 'avviso'")]
        caso.chiudi()
        self.assertTrue(any("P2: volume LUKS2" in a and "--settore 100000 --n-settori 1000" in a
                            and "--file-password FILE_PASSWORD" in a for a in avvisi), avvisi)

    def test_volume_nudo_luks_si_ferma(self):
        FakeImmagine.formato_per_settore = {0: "LUKS"}
        codice, _, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertNotEqual(codice, 0)
        self.assertIn("prepara-immagine.py --immagine", err)
        self.assertIn("--file-password FILE_PASSWORD", err)               # mai una password sulla riga di comando
        self.assertNotIn("--settore", err)                                # volume nudo: nessuna posizione
        self.assertIn("cryptsetup open --readonly", err)                  # resta l'alternativa manuale

    def test_immagine_vdi_ripiega_su_qemu_img(self):
        FakeImmagine.formato_per_settore = {0: "VDI"}
        codice, _, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img("disco.vdi"))])
        self.assertNotEqual(codice, 0)
        self.assertIn("prepara-immagine.py --immagine", err)
        self.assertIn("disco-vdi.raw", err)

    def _avvisi(self):
        caso = casodb.apri(self.caso, sola_lettura=True)
        righe = [r[0] for r in caso.db.execute("SELECT messaggio FROM errore WHERE livello = 'avviso'")]
        caso.chiudi()
        return righe

    def test_partizione_bitlocker_grande_niente_principale(self):
        # portatile: ripristino NTFS piccolo in chiaro + C: BitLocker grande -> nessuna principale
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 2048, 1000, 512, "NTFS / exFAT (0x07)"),
                                         immagine.Partizione("P2", 4096, 90000, 512, "NTFS / exFAT (0x07)")]
        FakeImmagine.fs_per_settore = {2048: {"file_system": "NTFS"}, 4096: None}
        FakeImmagine.copie_per_settore = {}
        FakeImmagine.formato_per_settore = {4096: "BitLocker"}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        r = json.loads(out)
        self.assertNotIn("partizione_principale", r["chiavi"])
        self.assertIn("[BitLocker: da preparare]", r["partizioni"][1]["descrizione"])
        avvisi = self._avvisi()
        self.assertTrue(any("P2: volume BitLocker" in a for a in avvisi), avvisi)
        # il comando da lanciare porta la posizione presa dalla tabella delle partizioni
        self.assertTrue(any("--settore 4096 --n-settori 90000 --file-password FILE_PASSWORD [--chiave-ripristino]" in a
                            for a in avvisi), avvisi)
        self.assertTrue(any("--partizione P1" in a for a in avvisi), avvisi)

    def test_partizione_lvm_piccola_non_blocca_la_principale(self):
        # NTFS grande + piccolo volume LVM: principale la NTFS, avviso sull'LVM
        FakeImmagine.formato_per_settore = {8192: "LVM2"}
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        self.assertEqual(json.loads(out)["chiavi"]["partizione_principale"], "P1")
        self.assertTrue(any("P3: volume LVM2" in a for a in self._avvisi()))
        self.assertTrue(any("--settore 8192 --n-settori 50 --volume-logico NOME" in a for a in self._avvisi()))

    def test_partizione_con_settore_da_4096(self):
        FakeImmagine.partizioni_finte = [immagine.Partizione("P1", 256, 9000, 4096, "Linux (0x83)")]
        FakeImmagine.fs_per_settore = {256: None}
        FakeImmagine.copie_per_settore = {}
        FakeImmagine.formato_per_settore = {256: "LUKS"}
        codice, _, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img())])
        self.assertEqual(codice, 0, err)
        self.assertTrue(any("--settore 256 --n-settori 9000 --byte-settore 4096" in a for a in self._avvisi()))

    def test_rilancio_stessa_immagine_non_duplica(self):
        p = self.img()
        esegui(["--caso", str(self.caso), "--immagine", str(p)])
        esegui(["--caso", str(self.caso), "--immagine", str(p)])           # ri-registra la stessa: nessun doppione
        _, part, copie = self.leggi_db()
        self.assertEqual(len(part), 3)
        self.assertEqual(copie, 2)

    # ---- rami d'errore
    def test_errore_dentro_il_plugin(self):
        dentro = PLUGIN / "sottocaso"
        codice, out, err = esegui(["--caso", str(dentro), "--immagine", str(self.img())])
        self.assertEqual(codice, 2)
        self.assertIn("dentro il plugin", err)

    def test_errore_fuso_ignoto(self):
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(self.img()), "--fuso", "Pianeta/Marte"])
        self.assertEqual(codice, 2)
        self.assertIn("fuso", err)

    def test_errore_immagine_mancante_alla_creazione(self):
        codice, out, err = esegui(["--caso", str(self.caso)])
        self.assertEqual(codice, 2)
        self.assertIn("--immagine", err)

    def test_errore_immagine_dentro_il_caso(self):
        self.caso.mkdir(parents=True)
        interna = self.caso / "disco.raw"
        interna.write_bytes(b"x")
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(interna)])
        self.assertEqual(codice, 1)
        self.assertIn("cartella del caso", err)

    def test_errore_altra_immagine(self):
        p = self.img("disco.raw")
        esegui(["--caso", str(self.caso), "--immagine", str(p)])
        p2 = self.img("altro.raw")
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p2)])
        self.assertEqual(codice, 1)
        self.assertIn("altra immagine", err)

    def test_errore_durante_creazione_annulla_tutto(self):
        FakeImmagine.fs_solleva = True
        p = self.img()
        codice, out, err = esegui(["--caso", str(self.caso), "--immagine", str(p)])
        self.assertEqual(codice, 1)                                        # guasto a metà: rollback e uscita 1
        caso = casodb.apri(self.caso, sola_lettura=True)
        self.assertIsNone(caso.leggi("immagine"))                          # nulla registrato a metà
        self.assertEqual(caso.db.execute("SELECT count(*) FROM partizione").fetchone()[0], 0)
        caso.chiudi()

    def test_errore_sha256_non_valido(self):
        p = self.img()
        esegui(["--caso", str(self.caso), "--immagine", str(p)])
        codice, out, err = esegui(["--caso", str(self.caso), "--sha256", "non-un-hash"])
        self.assertEqual(codice, 1)
        self.assertIn("SHA-256", err)


if __name__ == "__main__":
    unittest.main(verbosity=1)
