# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di hash-noti.py con basi di hash SINTETICHE (nessuna base NSRL reale, nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_hash_noti.py

Un caso sintetico ha cinque file con hash calcolati da contenuti inventati. Le basi sono create nella prova: elenchi
md5sum / sha1sum / sha256sum (anche stile BSD, commenti, maiuscole), un NSRL testuale (CSV con intestazione) e un NSRL
RDS v3 minimo in SQLite (tabella FILE). Si controllano il riconoscimento del formato, il motore Python su tutti i formati, il
motore `hfind` (se The Sleuth Kit c'è: crea l'indice e cerca; con un `hfind` finto che fallisce si prova il ripiego su Python
e l'errore con `--motore hfind`), il collegamento simbolico quando la cartella della base non è scrivibile, le etichette
("noto: NOME", "noto cattivo: NOME") senza doppioni al rilancio, `--conta`, `--nome`, e tutti gli errori d'uso (caso senza
hash, base mancante/vuota/di formato ignoto, SQLite senza tabella FILE o senza colonne di hash, NSRL senza intestazione).
"""
import contextlib
import hashlib
import io
import json
import os
import runpy
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb      # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "hash-noti.py"
CONTENUTI = {"Windows/System32/calc.exe": b"calcolatrice", "Users/mario/Downloads/setup.exe": b"installatore",
             "Users/mario/Desktop/nota.txt": b"una nota", "Users/mario/Documents/malware.bin": b"cattivo",
             "Users/mario/Documents/vuoto.txt": b""}


def hh(dati: bytes) -> dict:
    return {"md5": hashlib.md5(dati).hexdigest(), "sha1": hashlib.sha1(dati).hexdigest(), "sha256": hashlib.sha256(dati).hexdigest()}


H = {p: hh(d) for p, d in CONTENUTI.items()}
CALC, SETUP, NOTA, MALWARE, VUOTO = (H[p] for p in CONTENUTI)


def lancia(*argomenti: str) -> tuple[int, str, str]:
    """Esegue lo script in-process (runpy) e restituisce (codice, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    vecchio = sys.argv
    sys.argv = [str(SCRIPT), *argomenti]
    codice = 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            except SystemExit as e:
                codice = e.code or 0
    finally:
        sys.argv = vecchio
    return codice, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.caso = self.dir / "caso"
        c = casodb.apri(self.caso, crea=True)
        img = c.aggiungi_sorgente("immagine", "disco-prova.raw")
        pid = c.aggiungi_sorgente("partizione", None, padre_id=img)
        self.sid = {}
        for p, h in H.items():
            self.sid[p] = c.aggiungi_sorgente("file", p, padre_id=pid, md5=h["md5"], sha1=h["sha1"], sha256=h["sha256"], dimensione=1)
        c.aggiungi_sorgente("file", "senza/hash.txt", padre_id=pid)
        c.chiudi()

    def tearDown(self):
        self._d.cleanup()

    def scrivi(self, nome: str, testo: str) -> Path:
        p = self.dir / nome
        p.write_text(testo)
        return p

    def etichette(self) -> dict:
        c = casodb.apri(self.caso, sola_lettura=True)
        try:
            return {r["percorso"]: (r["etichetta"], r["nota"], r["autore"]) for r in c.db.execute(
                "SELECT s.percorso, e.etichetta, e.nota, e.autore FROM etichetta e JOIN sorgente s USING(sorgente_id)")}
        finally:
            c.chiudi()

    def ok(self, *argomenti: str) -> dict:
        codice, out, err = lancia("--caso", str(self.caso), *argomenti)
        self.assertEqual(codice, 0, err)
        return json.loads(out.strip().splitlines()[-1])

    def errore(self, *argomenti: str, parte: str) -> None:
        codice, _, err = lancia("--caso", str(self.caso), *argomenti)
        self.assertEqual(codice, 1)
        self.assertIn(parte, err)


def _sqlite(percorso: Path, righe: list[tuple], tabella="FILE", colonne="sha256 TEXT, sha1 TEXT, md5 TEXT, crc32 TEXT, file_name TEXT, file_size INT, package_id INT") -> Path:
    con = sqlite3.connect(percorso)
    con.execute(f"CREATE TABLE {tabella} ({colonne})")
    con.executemany(f"INSERT INTO {tabella} VALUES ({','.join('?' * len(righe[0]))})", righe) if righe else None
    con.commit()
    con.close()
    return percorso


class ProvaMotorePython(Base):
    def test_md5sum_stili_diversi(self):
        base = self.scrivi("noti.md5", f"# elenco\n{CALC['md5'].upper()}  calc.exe\n{SETUP['md5']} *setup.exe\n"
                                       f"MD5 (nota.txt) = {NOTA['md5']}\n{MALWARE['sha1']}  sha1-nel-file-md5\nrumore senza hash\n\n"
                                       f"{VUOTO['md5']}\n")
        r = self.ok("--base", str(base), "--motore", "python")
        self.assertEqual((r["tipo"], r["motore"], r["file_marcati"], r["file_con_hash"]), ("md5sum", "python", 4, 5))
        e = self.etichette()
        self.assertEqual(set(e), {"Windows/System32/calc.exe", "Users/mario/Downloads/setup.exe", "Users/mario/Desktop/nota.txt",
                                  "Users/mario/Documents/vuoto.txt"})
        self.assertEqual(e["Windows/System32/calc.exe"][0], "noto: noti.md5")
        self.assertEqual(e["Windows/System32/calc.exe"][2], "hash-noti")
        self.assertIn("nome nella base: calc.exe", e["Windows/System32/calc.exe"][1])
        self.assertIn("(senza nome)", e["Users/mario/Documents/vuoto.txt"][1])

    def test_sha1_sha256_e_nome_cattivi(self):
        b1 = self.scrivi("cattivi.sha1", f"{MALWARE['sha1']}  malware.bin\n")
        r = self.ok("--base", str(b1), "--tipo", "sha1sum", "--elenco", "noti-cattivi", "--nome", "IOC interno")
        self.assertEqual((r["etichetta"], r["file_marcati"], r["motore"]), ("noto cattivo: IOC interno", 1, "python"))
        b2 = self.scrivi("noti.sha256", f"{CALC['sha256']}  calc.exe\n{CALC['md5']}  md5-in-un-elenco-sha256\n")
        r = self.ok("--base", str(b2))                                       # il tipo si riconosce dalla lunghezza: sha256sum
        self.assertEqual((r["tipo"], r["file_marcati"]), ("sha256sum", 1))
        self.assertEqual(len(self.etichette()), 2)

    def test_rilancio_senza_doppioni_e_sostituzione(self):
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n{SETUP['md5']}  setup.exe\n")
        self.ok("--base", str(base), "--nome", "X")
        self.ok("--base", str(base), "--nome", "X")
        c = casodb.apri(self.caso, sola_lettura=True)
        self.assertEqual(c.db.execute("SELECT count(*) FROM etichetta").fetchone()[0], 2)
        c.chiudi()
        base.write_text(f"{CALC['md5']}  calc.exe\n")                         # la base cambia: l'etichetta di setup.exe sparisce
        r = self.ok("--base", str(base), "--nome", "X")
        self.assertEqual((r["file_marcati"], list(self.etichette())), (1, ["Windows/System32/calc.exe"]))

    def test_nsrl_testuale(self):
        base = self.scrivi("NSRLFile.txt", '"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'
                           f'"{CALC["sha1"].upper()}","{CALC["md5"].upper()}","00000000","calc.exe",12,1,"WIN",""\n'
                           f'"{SETUP["sha1"].upper()}","{SETUP["md5"].upper()}","00000000","setup.exe",12,1,"WIN",""\n'
                           f'"{SETUP["sha1"].upper()}","{SETUP["md5"].upper()}","00000000","setup-bis.exe",12,1,"WIN",""\n'
                           '"corta"\n')
        r = self.ok("--base", str(base), "--motore", "python")
        self.assertEqual((r["tipo"], r["etichetta"], r["file_marcati"], r["motore"]), ("nsrl-md5", "noto: NSRL", 2, "python"))
        self.assertIn("setup.exe; setup-bis.exe", self.etichette()["Users/mario/Downloads/setup.exe"][1])
        r = self.ok("--base", str(base), "--tipo", "nsrl-sha1", "--motore", "python", "--nome", "NSRL")
        self.assertEqual(r["file_marcati"], 2)

    def test_nsrl_rds3_sqlite(self):
        base = _sqlite(self.dir / "RDS_modern.db", [
            (CALC["sha256"].upper(), CALC["sha1"].upper(), CALC["md5"].upper(), "0", "calc.exe", 12, 1),
            (NOTA["sha256"], NOTA["sha1"], NOTA["md5"], "0", "nota.txt", 8, 1),                 # minuscolo
            ("0" * 64, "0" * 40, "0" * 32, "0", None, 1, 1)])
        r = self.ok("--base", str(base))
        self.assertEqual((r["tipo"], r["motore"], r["file_marcati"]), ("nsrl-rds3", "python", 2))
        self.assertEqual(r["etichetta"], "noto: NSRL")
        # senza colonna del nome e solo md5: si usa quello che c'è
        base2 = _sqlite(self.dir / "minimo.db", [(SETUP["md5"],)], colonne="md5 TEXT")
        r = self.ok("--base", str(base2), "--nome", "minimo")
        self.assertEqual(r["file_marcati"], 1)
        self.assertIn("(senza nome)", self.etichette()["Users/mario/Downloads/setup.exe"][1])

    def test_sqlite_non_valido(self):
        senza_file = _sqlite(self.dir / "altro.db", [(1,)], tabella="ALTRA", colonne="x INT")
        self.errore("--base", str(senza_file), parte="tabella FILE assente")
        senza_hash = _sqlite(self.dir / "senzahash.db", [("a",)], colonne="file_name TEXT")
        self.errore("--base", str(senza_hash), parte="colonne sha256/sha1/md5")
        guasto = self.dir / "guasto.db"
        guasto.write_bytes(b"SQLite format 3\x00" + b"\xff" * 200)
        codice, _, err = lancia("--caso", str(self.caso), "--base", str(guasto))
        self.assertEqual(codice, 1)
        self.assertTrue("SQLite" in err or "lettura" in err, err)

    def test_formati_non_validi(self):
        self.errore("--base", str(self.scrivi("vuota.txt", "\n\n")), parte="vuota")
        self.errore("--base", str(self.scrivi("strana.txt", "questo non è un elenco di hash\n")), parte="formato non riconosciuto")
        self.errore("--base", str(self.dir / "non-esiste.md5"), parte="base non trovata")
        nsrl_rotto = self.scrivi("rotto.txt", '"SHA-1","MD5","CRC32"\n"a","b","c"\n')
        self.errore("--base", str(nsrl_rotto), "--tipo", "nsrl-md5", "--motore", "python", parte="senza le colonne")
        self.errore("--base", str(self.dir), parte="base non trovata")
        illeggibile = self.scrivi("illeggibile.md5", f"{CALC['md5']}  x\n")
        illeggibile.chmod(0)
        try:
            if not os.access(illeggibile, os.R_OK):                              # (un utente root la leggerebbe comunque)
                self.errore("--base", str(illeggibile), parte="base non leggibile")
        finally:
            illeggibile.chmod(stat.S_IRUSR | stat.S_IWUSR)

    def test_conta_e_caso_senza_hash(self):
        c = self.ok_conta()
        self.assertEqual((c["file_con_hash"], c["hash_md5"], c["hash_sha256"]), (5, 5, 5))
        vuoto = self.dir / "vuoto"
        casodb.apri(vuoto, crea=True).chiudi()
        codice, _, err = lancia("--caso", str(vuoto), "--base", str(self.scrivi("b.md5", f"{CALC['md5']}  x\n")))
        self.assertEqual(codice, 1)
        self.assertIn("nessun file del caso ha un hash", err)

    def ok_conta(self) -> dict:
        codice, out, err = lancia("--caso", str(self.caso), "--base", "x", "--conta")
        self.assertEqual(codice, 0, err)
        return json.loads(out)


FALSO_HFIND = "#!/bin/sh\nexit 1\n"


@unittest.skipUnless(shutil.which("hfind"), "hfind (The Sleuth Kit) non installato")
class ProvaHfind(Base):
    def test_md5sum_con_hfind_e_indice(self):
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n{NOTA['md5']}  nota.txt\n")
        r = self.ok("--base", str(base), "--tipo", "md5sum")
        self.assertEqual((r["motore"], r["file_marcati"], r["hash_trovati"]), ("hfind", 2, 2))
        self.assertTrue((self.dir / "noti.md5-md5.idx").exists())
        self.assertIn("nome nella base: calc.exe", self.etichette()["Windows/System32/calc.exe"][1])
        r = self.ok("--base", str(base), "--tipo", "md5sum", "--motore", "hfind")        # indice già presente
        self.assertEqual(r["file_marcati"], 2)

    def test_nsrl_testuale_md5_e_sha1(self):
        base = self.scrivi("NSRLFile.txt", '"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'
                           f'"{CALC["sha1"].upper()}","{CALC["md5"].upper()}","00000000","calc.exe",12,1,"WIN",""\n')
        self.assertEqual(self.ok("--base", str(base))["motore"], "hfind")                  # riconosciuto nsrl-md5
        self.assertEqual(self.ok("--base", str(base), "--tipo", "nsrl-sha1")["file_marcati"], 1)
        self.assertTrue((self.dir / "NSRLFile.txt-sha1.idx").exists())

    def test_nessun_riscontro_e_hash_non_trovati(self):
        base = self.scrivi("altro.md5", f"{'ab' * 16}  mai-visto\n")
        r = self.ok("--base", str(base), "--tipo", "md5sum")
        self.assertEqual((r["motore"], r["file_marcati"], r["hash_trovati"]), ("hfind", 0, 0))

    def test_cartella_non_scrivibile_collegamento_simbolico(self):
        sola = self.dir / "sola-lettura"
        sola.mkdir()
        base = sola / "noti.md5"
        base.write_text(f"{CALC['md5']}  calc.exe\n")
        sola.chmod(stat.S_IRUSR | stat.S_IXUSR)
        try:
            if os.access(sola, os.W_OK):
                self.skipTest("cartella scrivibile anche in sola lettura (utente privilegiato)")
            r = self.ok("--base", str(base), "--tipo", "md5sum")
            self.assertEqual((r["motore"], r["file_marcati"]), ("hfind", 1))
            self.assertTrue((self.caso / "log" / "noti" / "noti.md5").is_symlink())
            self.assertEqual(self.ok("--base", str(base), "--tipo", "md5sum")["file_marcati"], 1)      # secondo giro: collegamento già c'è
        finally:
            sola.chmod(stat.S_IRWXU)


class ProvaHfindFinto(Base):
    """Un `hfind` che fallisce sempre, in testa al PATH: ripiego su Python con avviso, errore se forzato."""

    def setUp(self):
        super().setUp()
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        (self.bin / "hfind").write_text(FALSO_HFIND)
        (self.bin / "hfind").chmod(stat.S_IRWXU)
        self.path = os.environ["PATH"]
        os.environ["PATH"] = f"{self.bin}{os.pathsep}{self.path}"

    def tearDown(self):
        os.environ["PATH"] = self.path
        super().tearDown()

    def test_ripiego_su_python(self):
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n")
        r = self.ok("--base", str(base), "--tipo", "md5sum")
        self.assertEqual((r["motore"], r["file_marcati"], r["n_avvisi"]), ("python", 1, 1))

    def test_forzato_fallisce(self):
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n")
        self.errore("--base", str(base), "--tipo", "md5sum", "--motore", "hfind", parte="non ha creato l'indice")

    def test_tipo_non_supportato_da_hfind(self):
        base = self.scrivi("noti.sha1", f"{CALC['sha1']}  calc.exe\n")
        self.errore("--base", str(base), "--tipo", "sha1sum", "--motore", "hfind", parte="usare --motore python")
        self.assertEqual(self.ok("--base", str(base), "--tipo", "sha1sum")["motore"], "python")

    def test_indice_creato_ma_lookup_fallisce(self):
        (self.bin / "hfind").write_text("#!/bin/sh\n[ \"$1\" = \"-i\" ] && { touch \"$3-md5.idx\"; exit 0; }\nexit 3\n")
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n")
        self.errore("--base", str(base), "--tipo", "md5sum", "--motore", "hfind", parte="hfind uscito con 3")

    def test_hfind_assente(self):
        os.environ["PATH"] = "/usr/bin:/bin"
        if shutil.which("hfind"):
            self.skipTest("hfind in /usr/bin")
        base = self.scrivi("noti.md5", f"{CALC['md5']}  calc.exe\n")
        self.errore("--base", str(base), "--tipo", "md5sum", "--motore", "hfind", parte="non disponibile")
        self.assertEqual(self.ok("--base", str(base), "--tipo", "md5sum")["motore"], "python")


class ProvaFunzioniHfind(unittest.TestCase):
    def test_cerca_hfind_senza_eseguibile(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("hash_noti", SCRIPT)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        vecchio = os.environ["PATH"]
        os.environ["PATH"] = "/nonesiste"
        try:
            with self.assertRaises(m.ErroreBase):
                m.cerca_hfind(Path("/x/noti.md5"), "md5sum", {"md5": {}}, Path("/tmp"))
        finally:
            os.environ["PATH"] = vecchio

    def test_riga_hash(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("hash_noti", SCRIPT)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        self.assertEqual(m._hash_da_riga("MD5 (a b.txt) = " + "a" * 32), ("a" * 32, "a b.txt"))
        self.assertIsNone(m._hash_da_riga("MD5 (x) = abc"))
        self.assertIsNone(m._hash_da_riga("# commento"))
        self.assertIsNone(m._hash_da_riga("g" * 32 + " x"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
