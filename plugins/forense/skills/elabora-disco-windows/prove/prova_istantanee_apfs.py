# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di istantanee-apfs.py, lib/istantanee_apfs.py e della timeline delle istantanee, con dati solo sintetici.

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_istantanee_apfs.py
    uv run --with coverage coverage run --include='*/lib/istantanee_apfs.py,*/scripts/istantanee-apfs.py' \
        plugins/forense/skills/elabora-disco-windows/prove/prova_istantanee_apfs.py

Nessuna immagine, nessun Sleuth Kit: `Immagine` è una finta che risponde con le istantanee, i bodyfile e i contenuti dei file
inventati (formato reale di `fls -m`). Controlla il modello "come le copie shadow": registrazione nella tabella `copia_shadow`
(numero 1 = la più vecchia, identificativo apfs-xid:XID, nessun doppione al rilancio), enumerazione con `-S XID`, estrazione dei
soli file ammessi che differiscono (SHA-256) dal volume vivo e dalle istantanee più vecchie, rifiuti, errori, limite di tempo,
`--ricomincia`, e la timeline: righe del file system e hit delle istantanee distinguibili, `--ambiente snap/snapN`, `vss` che
non le include.
"""
import contextlib
import csv
import hashlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import casodb              # noqa: E402
import immagine            # noqa: E402
import istantanee_apfs     # noqa: E402
import tempo               # noqa: E402
from casodb import Campo   # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "istantanee-apfs.py"
TIMELINE = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "timeline.py"
T = 1700000000
MODELLI = ["--modello", "Users/*/.zsh_history", "--modello", "Users/*/.bash_history"]


def sha(dati: bytes) -> str:
    return hashlib.sha256(dati).hexdigest()


def riga(percorso, inode, dimensione, mtime=T):
    return f"0|/{percorso}|{inode}|r/rrw-r--r--|99|99|{dimensione}|{T}|{mtime}|{T}|{T}\n"


ZSH_V1, ZSH_V2, BASH = b": 1:0;ls\n", b": 1:0;ls\n: 2:0;rm prova\n", b"cd /tmp\n"
GRANDE = b"G" * 5000
# xid -> bodyfile dell'istantanea; (xid, inode) -> contenuto
CORPI = {
    5: (riga("Users/mario/.zsh_history", 20, len(ZSH_V1)) + riga("Users/mario/.bash_history", 21, len(BASH))
        + riga("Users/luisa/.zsh_history", 22, 10) + riga("Users/anna/.zsh_history", 23, 10)
        + riga("Users/gino/.zsh_history", 24, len(GRANDE)) + "0|/Users/mario|18|d/drwxr-xr-x|99|99|0|0|0|0|0\n"),
    9: riga("Users/mario/.zsh_history", 20, len(ZSH_V2)) + riga("Users/mario/.bash_history", 21, len(BASH)),
}
CONTENUTI = {(5, "20"): ZSH_V1, (5, "21"): BASH, (9, "20"): ZSH_V2, (9, "21"): BASH, (5, "24"): GRANDE}


BASE = [{"xid": 9, "creata_utc": "2026-12-13T21:36:10Z", "nome": "seconda", "dataless": False},
        {"xid": 5, "creata_utc": "2026-12-13T20:00:00Z", "nome": "prima", "dataless": False},
        {"xid": 12, "creata_utc": None, "nome": "vuota", "dataless": True}]


class FakeImmagine:
    istantanee = list(BASE)
    chiamate: list = []

    def __init__(self, percorso):
        self.percorso = Path(percorso)

    def istantanee_apfs(self, settore):
        return list(FakeImmagine.istantanee)

    def bodyfile(self, settore, destinazione):
        FakeImmagine.chiamate.append(("bodyfile", int(settore), settore.blocco, settore.istantanea))
        Path(destinazione).write_text(CORPI[settore.istantanea], encoding="utf-8")

    def estrai(self, settore, voce, percorso, destinazione, collegamento_a=None):
        FakeImmagine.chiamate.append(("estrai", settore.istantanea, voce))
        if voce == "22":
            raise immagine.NonAmmesso(f"{percorso}: tipo non ammesso su disco")
        if voce == "23":
            raise RuntimeError("icat guasto (simulato)")
        dati = CONTENUTI[(settore.istantanea, voce)]
        destinazione = Path(destinazione)
        destinazione.parent.mkdir(parents=True, exist_ok=True)
        destinazione.write_bytes(dati)
        return {"categoria": "testo", "dimensione": len(dati), "scostamento": 0, "md5": hashlib.md5(dati).hexdigest(),
                "sha1": hashlib.sha1(dati).hexdigest(), "sha256": sha(dati)}


def esegui(script, argv, con_fake=True):
    orig_argv, orig_img = sys.argv, immagine.Immagine
    sys.argv = [Path(script).name, *argv]
    if con_fake:
        immagine.Immagine = FakeImmagine
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(script), run_name="__main__")
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else 1
    finally:
        sys.argv, immagine.Immagine = orig_argv, orig_img
    return codice, out.getvalue(), err.getvalue()


def costruisci(cartella, apfs=True):
    """Un caso con il contenitore P1 e il volume P1V1 (APFS, blocco 280) già enumerato: il file .zsh_history vivo ha hash noto."""
    caso = casodb.apri(cartella, crea=True)
    radice = caso.aggiungi_sorgente("immagine", None, nome="img.raw")
    cont = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system) "
                    "VALUES (?, 'P1', 40, 9000, 512, 'APFS (contenitore)')", (cont,))
    vol = caso.aggiungi_sorgente("partizione", None, padre_id=cont, nome="P1V1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system, enumerata) "
                    "VALUES (?, 'P1V1', 40, 9000, 512, ?, 1)", (vol, "APFS" if apfs else "NTFS"))
    caso.attributo_sorgente(vol, "apfs_blocco", 280)
    caso.imposta("partizione_principale", "P1V1")
    caso.imposta("immagine", "/evidenza/img.raw")
    vivo = caso.aggiungi_sorgente("file", "Users/mario/.zsh_history", padre_id=vol, voce_mft="20", dimensione=len(ZSH_V2))
    caso.db.execute("UPDATE sorgente SET sha256 = ? WHERE sorgente_id = ?", (sha(ZSH_V2), vivo))
    caso.chiudi()
    return vivo


class ProvaLibreria(unittest.TestCase):
    def test_nomi(self):
        self.assertTrue(istantanee_apfs.e_istantanea("apfs-xid:5"))
        self.assertFalse(istantanee_apfs.e_istantanea("{guid}"))
        self.assertFalse(istantanee_apfs.e_istantanea(None))
        self.assertEqual(istantanee_apfs.sigla_istantanea("P2V2", 3), "P2V2-SNAP3")
        self.assertEqual(istantanee_apfs.sigla_copia("P2V2", 3, "apfs-xid:5"), "P2V2-SNAP3")
        self.assertEqual(istantanee_apfs.sigla_copia("P3", 1, "{guid}"), "P3-VSS1")
        self.assertEqual(istantanee_apfs.sigla_copia("P3", 1, None), "P3-VSS1")
        self.assertTrue(istantanee_apfs.volume_apfs({"file_system": "APFS"}))
        self.assertFalse(istantanee_apfs.volume_apfs({"file_system": "APFS (contenitore)"}))
        self.assertFalse(istantanee_apfs.volume_apfs({"file_system": None}))


class ProvaAzzera(unittest.TestCase):
    def test_errore_durante_il_reset_annulla(self):
        with tempfile.TemporaryDirectory() as d:
            cartella = Path(d) / "caso"
            costruisci(cartella)
            caso = casodb.apri(cartella)
            part = caso.partizione("P1V1")
            istantanee_apfs.registra(caso, part, FakeImmagine("x"))
            riga = caso.db.execute("SELECT * FROM copia_shadow WHERE numero = 1").fetchone()

            class Guasto:
                def __init__(self, db):
                    self.db = db

                def execute(self, q, *a):
                    if q.startswith("UPDATE sorgente"):
                        raise RuntimeError("disco pieno (simulato)")
                    return self.db.execute(q, *a)

            caso.cartella_estratti.mkdir(parents=True, exist_ok=True)
            (caso.cartella_estratti / "P1V1-SNAP1").mkdir()
            finto = type("C", (), {"db": Guasto(caso.db), "cartella_estratti": caso.cartella_estratti})()
            with self.assertRaises(RuntimeError):
                istantanee_apfs.azzera_estrazione(finto, part, riga)
            self.assertFalse(caso.db.in_transaction)                 # ROLLBACK eseguito
            caso.chiudi()


class ProvaScript(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.cartella = self.base / "caso"
        self.vivo = costruisci(self.cartella)
        FakeImmagine.chiamate = []
        FakeImmagine.istantanee = list(BASE)

    def tearDown(self):
        self._d.cleanup()

    def sql(self, q, *p):
        c = casodb.apri(self.cartella, sola_lettura=True)
        try:
            return [tuple(r) for r in c.db.execute(q, p)]
        finally:
            c.chiudi()

    def lancia(self, *argv):
        codice, out, err = esegui(SCRIPT, ["--caso", str(self.cartella), *MODELLI, *argv])
        self.assertEqual(codice, 0, err)
        return json.loads(out.strip().splitlines()[-1])

    def test_registrazione_enumerazione_estrazione(self):
        r = self.lancia("--dimensione-max", "1000")
        copie = {c["copia"]: c for c in r["copie"]}
        # numerate per xid crescente: 1 = xid 5 (la più vecchia), 2 = xid 9, 3 = xid 12 (dataless)
        self.assertEqual([(c["copia"], c["xid"], c["ambito"]) for c in r["copie"]],
                         [(1, 5, "P1V1-SNAP1"), (2, 9, "P1V1-SNAP2"), (3, 12, "P1V1-SNAP3")])
        self.assertIn("dataless", copie[3]["nota"])
        self.assertEqual(self.sql("SELECT numero, identificativo, creata_utc FROM copia_shadow ORDER BY numero"),
                         [(1, "apfs-xid:5", "2026-12-13T20:00:00Z"), (2, "apfs-xid:9", "2026-12-13T21:36:10Z"),
                          (3, "apfs-xid:12", None)])
        # enumerazione con -S XID (il settore del volume porta blocco e istantanea)
        self.assertEqual([c for c in FakeImmagine.chiamate if c[0] == "bodyfile"], [("bodyfile", 40, 280, 5), ("bodyfile", 40, 280, 9)])
        self.assertEqual(copie[1]["enumerazione"]["file"], 5)
        self.assertEqual(copie[1]["enumerazione"]["cartella"], 1)
        self.assertEqual(self.sql("SELECT count(*) FROM sorgente WHERE copia_shadow = 1"), [(7,)])      # 5 file, 1 cartella, la sorgente dell'istantanea
        self.assertEqual(self.sql("SELECT count(*) FROM sorgente WHERE copia_shadow = 2"), [(3,)])
        # estrazione: snap1: zsh v1 (diverso dal vivo) e bash (assente dal vivo) estratti; luisa rifiutato, anna fallito, gino troppo grande
        e1 = copie[1]["estrazione"]
        self.assertEqual((e1["candidati"], e1["estratti"], e1["rifiutati"], e1["falliti"], e1["troppo_grandi"], e1["assenti_dal_vivo"]),
                         (5, 2, 1, 1, 1, 1))
        # snap2: zsh v2 uguale al vivo, bash uguale alla versione dell'istantanea più vecchia: nulla su disco
        e2 = copie[2]["estrazione"]
        self.assertEqual((e2["estratti"], e2["uguali"]), (0, 2))
        radice = self.cartella / "estratti"
        self.assertEqual(sorted(p.relative_to(radice).as_posix() for p in radice.rglob("*") if p.is_file()),
                         ["P1V1-SNAP1/Users/mario/.bash_history", "P1V1-SNAP1/Users/mario/.zsh_history"])
        self.assertEqual((radice / "P1V1-SNAP1/Users/mario/.zsh_history").read_bytes(), ZSH_V1)
        # hash giusti in sorgente e rimando alla versione già nota
        self.assertEqual(self.sql("SELECT sha256 FROM sorgente WHERE copia_shadow = 1 AND percorso = 'Users/mario/.zsh_history'"),
                         [(sha(ZSH_V1),)])
        s2 = self.sql("SELECT s.sorgente_id, s.sha256, a.valore FROM sorgente s JOIN sorgente_attributo a USING(sorgente_id) "
                      "WHERE s.copia_shadow = 2 AND a.nome = 'identico_a' ORDER BY s.percorso")
        self.assertEqual([x[1] for x in s2], [sha(BASH), sha(ZSH_V2)])
        self.assertEqual(s2[1][2], str(self.vivo))                       # lo zsh della snap2 è identico al vivo
        self.assertEqual(self.sql("SELECT count(*) FROM estratto"), [(2,)])
        self.assertEqual(r["totale_estratti_copie"], 2)
        self.assertTrue(r["completo"])

    def test_rilancio_e_ricomincia(self):
        self.lancia()
        FakeImmagine.chiamate.clear()
        r = self.lancia("--istantanea", "1")
        self.assertEqual(r["copie"][0]["enumerazione"], "già fatta")
        self.assertEqual(r["copie"][0]["estrazione"]["gia_fatti"], 3)          # zsh, bash e gino (limite 8 GiB)
        self.assertEqual(r["copie"][0]["estrazione"]["estratti"], 0)
        self.assertFalse([c for c in FakeImmagine.chiamate if c[0] == "estrai" and c[1] == 5 and c[2] in ("20", "21")])
        self.assertEqual(self.sql("SELECT count(*) FROM copia_shadow"), [(3,)])            # nessun doppione
        r = self.lancia("--ricomincia", "--copia", "1")
        self.assertEqual(r["copie"][0]["estrazione"]["estratti"], 3)
        self.assertEqual(len(self.sql("SELECT 1 FROM estratto")), 3)

    def test_solo_enumera_e_solo_estrai(self):
        r = self.lancia("--solo-enumera")
        self.assertNotIn("estrazione", r["copie"][0])
        self.assertEqual(self.sql("SELECT count(*) FROM estratto"), [(0,)])
        r = self.lancia("--solo-estrai", "--istantanea", "2")
        self.assertNotIn("enumerazione", r["copie"][0])
        # snap1 non è stata estratta: il bash di snap2 non ha versioni più vecchie e risulta nuovo, lo zsh è uguale al vivo
        self.assertEqual((r["copie"][0]["estrazione"]["uguali"], r["copie"][0]["estrazione"]["estratti"]), (1, 1))

    def test_estrai_senza_enumerare(self):
        codice, out, err = esegui(SCRIPT, ["--caso", str(self.cartella), "--solo-estrai", *MODELLI])
        self.assertEqual(codice, 1)
        self.assertIn("non è stata enumerata", err)

    def test_elenca(self):
        self.lancia("--solo-enumera", "--istantanea", "2")
        codice, out, err = esegui(SCRIPT, ["--caso", str(self.cartella), "--elenca"])
        self.assertEqual(codice, 0, err)
        self.assertIn("istantanea 2  xid 9  2026-12-13T21:36:10Z  seconda  voci già enumerate: 2", out)
        self.assertIn("istantanea 1  xid 5", out)
        self.assertIn("voci già enumerate: 0", out)

    def test_limite_di_tempo(self):
        r = self.lancia("--minuti", "0.000000001", "--istantanea", "1")
        self.assertGreater(r["copie"][0]["estrazione"]["rimasti"], 0)
        self.assertFalse(r["completo"])
        nota = self.sql("SELECT nota FROM esecuzione WHERE fase = 'estrai-vss'")
        self.assertIn("interrotto per limite di tempo", nota[0][0])

    def test_nessuna_istantanea(self):
        FakeImmagine.istantanee = []
        r = self.lancia()
        self.assertEqual(r["copie"], [])
        self.assertIn("nessuna istantanea", r["nota"])

    def test_non_apfs(self):
        cartella = self.base / "ntfs"
        costruisci(cartella, apfs=False)
        codice, out, err = esegui(SCRIPT, ["--caso", str(cartella)])
        self.assertEqual(codice, 1)
        self.assertIn("non è un volume APFS", err)

    def test_istantanea_nuova_dopo_il_rilancio(self):
        self.lancia("--solo-enumera")
        FakeImmagine.istantanee = FakeImmagine.istantanee + [
            {"xid": 7, "creata_utc": "2026-12-13T21:00:00Z", "nome": "tardiva", "dataless": False}]
        istantanee_apfs.registra(casodb.apri(self.cartella), casodb.apri(self.cartella).partizione("P1V1"), FakeImmagine("x"))
        numeri = self.sql("SELECT numero, identificativo FROM copia_shadow ORDER BY numero")
        self.assertEqual(numeri[-1], (4, "apfs-xid:7"))                  # i numeri esistenti non cambiano

    def test_partizione_di_un_file_dell_istantanea(self):
        self.lancia("--solo-enumera", "--istantanea", "2")
        caso = casodb.apri(self.cartella, sola_lettura=True)
        sid = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE copia_shadow = 2 AND tipo = 'file' LIMIT 1").fetchone()[0]
        s = caso.partizione_di(sid)["settore_inizio"]
        self.assertEqual((int(s), s.blocco, s.istantanea), (40, 280, 9))
        vivo = caso.partizione_di(self.vivo)["settore_inizio"]
        self.assertEqual((vivo.blocco, vivo.istantanea), (280, None))
        self.assertEqual(caso.partizione("P1V1")["settore_inizio"].istantanea, None)
        caso.chiudi()


class ProvaTimeline(unittest.TestCase):
    """Le righe delle istantanee APFS si distinguono da quelle del vivo e delle copie VSS, nel file system e negli hit."""

    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.TemporaryDirectory()
        cls.cartella = Path(cls._d.name) / "caso"
        costruisci(cls.cartella)
        FakeImmagine.chiamate = []
        FakeImmagine.istantanee = list(BASE)
        codice, out, err = esegui(SCRIPT, ["--caso", str(cls.cartella), "--solo-enumera"])
        assert codice == 0, err
        caso = casodb.apri(cls.cartella)
        part = caso.partizione("P1V1")
        vss = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part["sorgente_id"], nome="vss7", copia_shadow=7)
        caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, identificativo, sorgente_id) VALUES (?, 7, '{guid}', ?)",
                        (part["partizione_id"], vss))
        f_vss = caso.aggiungi_sorgente("file", "Users/mario/vss.txt", padre_id=vss, voce_mft="40", copia_shadow=7,
                                       modificato_utc=tempo.da_iso("2022-06-15T12:00:00Z").iso)
        f_snap = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE copia_shadow = 2 AND percorso LIKE '%zsh%'").fetchone()[0]
        f_vivo = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE copia_shadow IS NULL AND tipo = 'file'").fetchone()[0]
        caso.db.execute("UPDATE sorgente SET modificato_utc = '2022-06-15T12:00:00Z' WHERE sorgente_id IN (?, ?)", (f_snap, f_vivo))
        tipo = caso.definisci_tipo("Cronologia prova", "Operating System", [
            Campo("Comando", "testo"), Campo("Quando", "data", ruolo="data_esecuzione")], parser="sintetico")
        with caso.inizia_esecuzione(parser="sintetico", ambito="P1V1") as es:
            es.recuperato_predefinito = False
            t = tempo.da_iso("2022-06-15T12:00:00Z")
            es.hit(tipo, {"Comando": "ls", "Quando": t}, f_vivo)
            es.hit(tipo, {"Comando": "rm prova", "Quando": t}, f_snap, recuperato=True)
            es.hit(tipo, {"Comando": "cd", "Quando": t}, f_vss, recuperato=True)
        caso.chiudi()

    @classmethod
    def tearDownClass(cls):
        cls._d.cleanup()

    def righe(self, *argv):
        codice, out, err = esegui(TIMELINE, ["--caso", str(self.cartella), *argv], con_fake=False)
        self.assertEqual(codice, 0, err)
        return list(csv.reader(io.StringIO(out)))[1:]

    def test_hit_distinguibili(self):
        tutte = {r[3]: r for r in self.righe()}
        self.assertEqual(tutte["Comando=rm prova"][4].endswith(" [istantanea APFS 2]"), True)
        self.assertFalse("istantanea" in tutte["Comando=ls"][4])
        self.assertFalse("istantanea" in tutte["Comando=cd"][4])
        self.assertEqual(len(tutte), 3)

    def test_ambienti(self):
        self.assertEqual([r[3] for r in self.righe("--ambiente", "snap")], ["Comando=rm prova"])
        self.assertEqual([r[3] for r in self.righe("--ambiente", "snap2")], ["Comando=rm prova"])
        self.assertEqual(self.righe("--ambiente", "snap1"), [])                                  # nessun hit nella snap1
        self.assertEqual([r[3] for r in self.righe("--ambiente", "vss")], ["Comando=cd"])        # le istantanee APFS non sono copie VSS
        self.assertEqual([r[3] for r in self.righe("--ambiente", "vss7")], ["Comando=cd"])
        self.assertEqual(self.righe("--ambiente", "vss2"), [])
        codice, out, err = esegui(TIMELINE, ["--caso", str(self.cartella), "--ambiente", "xx"], con_fake=False)
        self.assertEqual(codice, 1)
        self.assertIn("snapN", err)

    def test_file_system(self):
        fs = [r for r in self.righe("--con-file-system") if r[1] == "File system"]
        snap = [r for r in fs if "istantanea APFS 2 (xid 9)" in r[3]]
        self.assertEqual(len(snap), 8)                                  # 2 file x 4 date
        self.assertEqual({r[4] for r in snap}, {"Users/mario/.zsh_history", "Users/mario/.bash_history"})
        self.assertTrue([r for r in fs if "copia shadow 7" in r[3]])
        self.assertTrue([r for r in fs if "istantanea" not in r[3] and "copia shadow" not in r[3]])
        solo = [r for r in self.righe("--con-file-system", "--ambiente", "snap") if r[1] == "File system"]
        self.assertTrue(solo and all("istantanea APFS" in r[3] for r in solo))
        solo2 = [r for r in self.righe("--con-file-system", "--ambiente", "snap2") if r[1] == "File system"]
        self.assertEqual(len(solo2), 8)
        solo1 = [r for r in self.righe("--con-file-system", "--ambiente", "snap1") if r[1] == "File system"]
        self.assertTrue(solo1 and all("istantanea APFS 1 (xid 5)" in r[3] for r in solo1))
        self.assertEqual(len(solo1) + len(solo2), len(solo))
        vss = [r for r in self.righe("--con-file-system", "--ambiente", "vss") if r[1] == "File system"]
        self.assertTrue(vss and all("copia shadow 7" in r[3] for r in vss))
        vss1 = [r for r in self.righe("--con-file-system", "--ambiente", "vss7") if r[1] == "File system"]
        self.assertEqual(len(vss1), len(vss))


if __name__ == "__main__":
    unittest.main()
