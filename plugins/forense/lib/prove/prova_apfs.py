# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove del supporto APFS (macOS) in `immagine`, `casodb` e `flusso`, con dati solo sintetici.

    uv run plugins/forense/lib/prove/prova_apfs.py
    uv run --with coverage coverage run --include='*/lib/immagine.py' plugins/forense/lib/prove/prova_apfs.py

Nessuna immagine, nessun comando di Sleuth Kit vero: `pstat`, `fls`, `icat` sono finti con uscite inventate nel formato reale.
Controlla l'interpretazione di `pstat` (più volumi, ruoli, cifratura), le opzioni `-o N -P apfs -B BLOCCO [-S ID]` passate a
ogni comando, la scelta del volume Data, il bodyfile APFS (':' è un carattere del nome), la classificazione dei file macOS
ammessi su disco (plist e testo sì, eseguibili Mach-O e app no) e il rientro del volume APFS dal database del caso.
"""
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import casodb      # noqa: E402
import flusso      # noqa: E402
import immagine    # noqa: E402

PSTAT = """POOL CONTAINER INFORMATION
--------------------------------------------

Container 11111111-2222-3333-4444-555555555555
==============================================
Type: APFS

NX Block Number: 0
Block Size:            4096 B
Number of Blocks:      51190
Number of Free Blocks: 50774
|
+-> Volume AAAAAAAA-0000-0000-0000-000000000001
|   ===========================================
|   APSB Block Number: 413
|   Name (Role): Macintosh HD (System)
|   Case Sensitive: No
|   Encrypted: No
|
+-> Volume AAAAAAAA-0000-0000-0000-000000000002
|   ===========================================
|   APSB Block Number: 520
|   Name (Role): Macintosh HD - Data (Data)
|   Case Sensitive: Yes
|   Encrypted: Yes
|
+-> Volume AAAAAAAA-0000-0000-0000-000000000003
|   ===========================================
|   Name (Role): senza blocco (Preboot)
|
+-> Unallocated Container Blocks
|   ============================
|   0x000001c0-0x0000c7f5
"""


class FakePopen:
    chiamate = []
    dati = b""
    codice = 0

    def __init__(self, argomenti, **kw):
        FakePopen.chiamate.append(list(argomenti))
        self.stdout, self.stderr = io.BytesIO(FakePopen.dati), io.BytesIO(b"")
        self._fine = False

    def poll(self):
        return 0 if self.stdout.closed or self.stdout.tell() >= len(FakePopen.dati) else None

    def wait(self):
        return FakePopen.codice

    def kill(self):
        pass


class FakeRun:
    chiamate = []

    def __init__(self, argomenti, **kw):
        FakeRun.chiamate.append(list(argomenti))
        self.returncode = 0
        self.stderr = b""


class ProvaPstat(unittest.TestCase):
    def test_analizza_pstat(self):
        r = immagine.analizza_pstat(PSTAT)
        self.assertEqual(r["uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual((r["dimensione_blocco"], r["n_blocchi"]), (4096, 51190))
        self.assertEqual([v["blocco"] for v in r["volumi"]], [413, 520])     # il volume senza blocco è scartato
        sistema, dati = r["volumi"]
        self.assertEqual((sistema["nome"], sistema["ruolo"], sistema["cifrato"], sistema["maiuscole"]),
                         ("Macintosh HD", "System", False, False))
        self.assertEqual((dati["nome"], dati["ruolo"], dati["cifrato"], dati["maiuscole"]),
                         ("Macintosh HD - Data", "Data", True, True))
        self.assertEqual(immagine.analizza_pstat("")["volumi"], [])

    def test_nome_con_parentesi(self):
        r = immagine.analizza_pstat("+-> Volume U\n|   APSB Block Number: 9\n|   Name (Role): Dati (copia) (Data)\n")
        self.assertEqual((r["volumi"][0]["nome"], r["volumi"][0]["ruolo"]), ("Dati (copia)", "Data"))

    def test_volume_dati(self):
        v = lambda *ruoli: [{"ruolo": r} for r in ruoli]       # noqa: E731
        self.assertEqual(immagine.volume_dati_apfs(v("System", "Data", "Preboot")), 1)
        self.assertEqual(immagine.volume_dati_apfs(v("Preboot", "No specific role")), 1)
        self.assertEqual(immagine.volume_dati_apfs(v("Preboot", "Recovery")), 0)
        self.assertEqual(immagine.volume_dati_apfs([{"ruolo": None}]), 0)
        self.assertIsNone(immagine.volume_dati_apfs([]))

    def test_contenitore(self):
        self.assertTrue(immagine.contenitore_apfs(bytes(32) + b"NXSB" + bytes(10)))
        self.assertFalse(immagine.contenitore_apfs(bytes(64)))


class ProvaSettore(unittest.TestCase):
    def test_settore_apfs(self):
        a, b, c = immagine.SettoreApfs(40, 413), immagine.SettoreApfs(40, 520), immagine.SettoreApfs(40, 413, 7)
        self.assertEqual(int(a), 40)
        self.assertEqual(a + 1, 41)
        self.assertEqual(a, immagine.SettoreApfs(40, 413))
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(a, 40)                       # confrontabile con l'intero del contenitore
        self.assertFalse(a != 40)
        self.assertTrue(a != 41)
        self.assertEqual(len({a, b, c, immagine.SettoreApfs(40, 413)}), 3)
        self.assertIn("blocco=413", repr(a))

    def test_opzioni_fs(self):
        self.assertEqual(immagine.opzioni_fs(2048), ["-o", "2048"])
        self.assertEqual(immagine.opzioni_fs(immagine.SettoreApfs(40, 413)), ["-o", "40", "-P", "apfs", "-B", "413"])
        self.assertEqual(immagine.opzioni_fs(immagine.SettoreApfs(0, 107, 12)),
                         ["-o", "0", "-P", "apfs", "-B", "107", "-S", "12"])

    def test_blkls_non_supportato(self):
        """Lo slack non c'è su APFS (errore chiaro). Lo spazio libero invece si legge dal contenitore (prova_apfs_spazio.py)."""
        img = immagine.Immagine(__file__)
        s = immagine.SettoreApfs(40, 413)
        with self.assertRaises(immagine.ErroreImmagine) as c:
            img.flusso_slack(s)
        self.assertIn("APFS", str(c.exception))


class ProvaComandi(unittest.TestCase):
    """Ogni comando di TSK che legge il file system riceve `-P apfs -B` per un volume APFS."""

    def setUp(self):
        FakePopen.chiamate, FakeRun.chiamate = [], []
        FakePopen.dati, FakePopen.codice = b"contenuto di prova", 0
        self.img = immagine.Immagine(__file__)
        self.s = immagine.SettoreApfs(40, 413)
        self.atteso = ["-o", "40", "-P", "apfs", "-B", "413"]

    def assertOpzioni(self, argomenti):
        i = argomenti.index("-o")
        self.assertEqual(argomenti[i:i + 6], self.atteso, argomenti)

    def test_flusso_e_hash(self):
        with mock.patch.object(immagine.subprocess, "Popen", FakePopen):
            with self.img.flusso(self.s, "35") as f:
                self.assertEqual(f.read(100), b"contenuto di prova")
            self.assertEqual(self.img.leggi(self.s, "35"), b"contenuto di prova")
            r = self.img.hash_flusso(self.s, "35")
        self.assertEqual(r.dimensione, 18)
        self.assertEqual(len(FakePopen.chiamate), 3)
        for c in FakePopen.chiamate:
            self.assertEqual(c[0], "icat")
            self.assertOpzioni(c)

    def test_estrai(self):
        FakePopen.dati = b"bplist00" + bytes(20)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(immagine.subprocess, "Popen", FakePopen):
            r = self.img.estrai(self.s, "35", "Applications/Prova.app/Contents/Info.plist", Path(d) / "Info.plist")
            self.assertEqual(r["categoria"], "plist")
            self.assertTrue((Path(d) / "Info.plist").is_file())
            FakePopen.dati = b"\xcf\xfa\xed\xfe" + bytes(20)         # Mach-O: rifiutato, nulla scritto
            with self.assertRaises(immagine.NonAmmesso):
                self.img.estrai(self.s, "55", "Applications/Prova.app/Contents/MacOS/Prova", Path(d) / "Prova")
            self.assertFalse((Path(d) / "Prova").exists())
        self.assertOpzioni(FakePopen.chiamate[0])

    def test_bodyfile_elenca_fsstat(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(immagine.subprocess, "run", FakeRun):
            with mock.patch("builtins.open", mock.mock_open(read_data=b"x\n")), mock.patch.object(immagine.os, "replace"):
                self.img.bodyfile(self.s, Path(d) / "b.txt")
        self.assertOpzioni(FakeRun.chiamate[0])
        with mock.patch.object(immagine, "_esegui", return_value="d/d 33:\tUsers\nr/r 18:\tpasswords.txt\n") as e:
            voci = self.img.elenca_cartella(self.s)
        self.assertEqual(voci, [("d", "33", "Users"), ("r", "18", "passwords.txt")])
        self.assertOpzioni(e.call_args[0][0])
        with mock.patch.object(immagine, "_esegui", return_value="File System Type: APFS\nVolume UUID x\n") as e:
            self.assertEqual(self.img.file_system(self.s)["file_system"], "APFS")
            self.img.testo_fsstat(self.s)
        self.assertOpzioni(e.call_args[0][0])

    def test_contenitore_e_volumi(self):
        with mock.patch.object(immagine, "_esegui", return_value=bytes(32) + b"NXSB" + bytes(100)) as e:
            self.assertTrue(self.img.e_contenitore_apfs(40))
            self.assertEqual(e.call_args[0][0][:3], ["img_cat", "-s", "40"])
            self.assertTrue(self.img.e_contenitore_apfs(0))
            self.assertNotIn("-s", e.call_args[0][0])
            self.assertEqual(e.call_args[0][0][-3:-1], ["-e", "1"])      # img_cat rifiuta -e 0
        with mock.patch.object(immagine, "_esegui", return_value=bytes(200)):
            self.assertFalse(self.img.e_contenitore_apfs(40))
        with mock.patch.object(immagine, "_esegui", side_effect=immagine.ErroreImmagine("x")):
            self.assertFalse(self.img.e_contenitore_apfs(40))
        with mock.patch.object(immagine, "_esegui", return_value=PSTAT) as e:
            self.assertEqual(len(self.img.volumi_apfs(40)["volumi"]), 2)
        self.assertEqual(e.call_args[0][0][:3], ["pstat", "-o", "40"])

    def test_lettore_flusso(self):
        with mock.patch.object(flusso.subprocess, "Popen", FakePopen):
            with flusso.Lettore(str(Path(__file__)), self.s, "35") as f:
                self.assertIsNotNone(f)
        self.assertEqual(FakePopen.chiamate[0][0], "icat")
        self.assertOpzioni(FakePopen.chiamate[0])


class ProvaBodyfile(unittest.TestCase):
    RIGHE = ("0|/Users/mario/a:b.txt|40|r/rrw-r--r--|99|99|24|1797191981|1797191981|1797191981|1797191981\n"
             "0|/Users/mario|34|d/drwxr-xr-x|99|99|0|1797191981|1797191981|1797191981|1797191981\n"
             "0|/a_link -> a_directory/another_file|20|l/lrwxr-xr-x|99|99|0|1797191981|1797191981|1797191981|1797191981\n")

    def test_due_punti_non_sono_flussi(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.txt"
            p.write_text(self.RIGHE)
            ntfs = list(immagine.voci_da_bodyfile(p))
            apfs = list(immagine.voci_da_bodyfile(p, apfs=True))
        self.assertEqual(ntfs[0]["tipo"], "ads")
        self.assertEqual(apfs[0]["tipo"], "file")
        self.assertEqual(apfs[0]["percorso"], "Users/mario/a:b.txt")
        self.assertEqual(apfs[0]["voce_mft"], "40")
        self.assertEqual(apfs[0]["modificato_utc"][:10], "2026-12-13")
        self.assertEqual(apfs[1]["tipo"], "cartella")
        self.assertEqual(apfs[2]["collegamento_a"], "a_directory/another_file")


class ProvaClassifica(unittest.TestCase):
    XML = b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "x">\n<plist version="1.0"><dict/></plist>'

    def test_plist_ammessi(self):
        for p in ("System/Library/CoreServices/SystemVersion.plist", "Library/LaunchDaemons/a.plist",
                  "Users/mario/Library/LaunchAgents/a.plist", "Applications/Prova.app/Contents/Info.plist",
                  "private/var/db/dslocal/nodes/Default/users/mario.plist", "Users/mario/Library/Preferences/com.apple.finder.plist",
                  "Library/Preferences/SystemConfiguration/preferences.plist"):
            self.assertEqual(immagine.classifica(p, b"bplist00\x00\x01"), "plist", p)
            self.assertEqual(immagine.classifica(p, self.XML), "plist", p)

    def test_plist_rifiutati(self):
        p = "Applications/Prova.app/Contents/Info.plist"
        self.assertIsNone(immagine.classifica(p, b"questo non e' un plist"))
        self.assertIsNone(immagine.classifica(p, b'<?xml version="1.0"?><html><script>x</script>'))
        self.assertIsNone(immagine.classifica(p, b'<?xml version="1.0"?>\n<plist><script>x</script></plist>'))
        self.assertIsNone(immagine.classifica("Applications/Prova.app/Contents/Resources/x.plist", b"bplist00"))
        self.assertIsNone(immagine.classifica("Users/mario/Documents/a.plist", b"bplist00"))

    def test_eseguibili_e_app_mai(self):
        macho = b"\xcf\xfa\xed\xfe" + bytes(60)
        for p in ("Applications/Prova.app/Contents/MacOS/Prova", "Users/mario/Library/LaunchAgents/a.plist",
                  "usr/local/bin/agente", "Users/mario/.zsh_history"):
            self.assertIsNone(immagine.classifica(p, macho), p)
        self.assertIsNone(immagine.classifica("Users/mario/.zshrc", b"#!/bin/zsh\necho\n"))        # script
        self.assertIsNone(immagine.classifica("Applications/Prova.app/Contents/Info.plist", b"MZ\x90\x00"))
        self.assertIsNone(immagine.classifica("Users/mario/Documents/relazione.pdf", b"%PDF-1.4"))

    def test_testo_macos(self):
        for p in ("Users/mario/.zsh_history", "Users/mario/.bash_sessions/AAAA.history", "Users/mario/.zshrc",
                  "private/etc/hosts", "private/var/log/system.log", "private/var/log/system.log.0",
                  "Users/mario/.ssh/known_hosts", "private/var/root/.zsh_history"):
            self.assertEqual(immagine.classifica(p, b": 1:0;ls\n"), "testo", p)
        self.assertEqual(immagine.classifica("Users/mario/.zsh_history", b""), "testo")           # file vuoto
        self.assertIsNone(immagine.classifica("Users/mario/.zsh_history", bytes(range(1, 9)) * 40))   # binario
        self.assertIsNone(immagine.classifica("Users/mario/.zsh_history", b"<?php echo 1; ?>"))
        self.assertIsNone(immagine.classifica("Users/mario/.ssh/id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertIn("plist", immagine.CATEGORIE)


class ProvaCasoDb(unittest.TestCase):
    def test_partizione_apfs(self):
        with tempfile.TemporaryDirectory() as d:
            caso = casodb.apri(Path(d) / "caso", crea=True)
            radice = caso.aggiungi_sorgente("immagine", None, nome="x.raw")
            sc = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P2")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore) VALUES (?,?,?,?,?)",
                            (sc, "P2", 40, 1000, 512))
            sv = caso.aggiungi_sorgente("partizione", None, padre_id=sc, nome="P2V2")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore) VALUES (?,?,?,?,?)",
                            (sv, "P2V2", 40, 1000, 512))
            caso.attributo_sorgente(sv, "apfs_blocco", 520)
            f = caso.aggiungi_sorgente("file", "Users/mario/a.txt", padre_id=sv, voce_mft="35")
            normale = caso.partizione("P2")
            apfs = caso.partizione("P2V2")
            self.assertEqual(type(normale["settore_inizio"]), int)                    # non APFS: invariata
            self.assertIsInstance(apfs["settore_inizio"], immagine.SettoreApfs)
            self.assertEqual((int(apfs["settore_inizio"]), apfs["settore_inizio"].blocco, apfs["settore_inizio"].istantanea),
                             (40, 520, None))
            self.assertEqual(apfs["sigla"], "P2V2")
            self.assertEqual(apfs["n_settori"], 1000)
            self.assertEqual(caso.partizione_di(f)["settore_inizio"].blocco, 520)     # il volume del file
            self.assertEqual(type(caso.partizione_di(sc)["settore_inizio"]), int)
            self.assertIsNone(caso.partizione_di(radice))
            caso.attributo_sorgente(sv, "apfs_istantanea", 9)
            self.assertEqual(caso.partizione("P2V2")["settore_inizio"].istantanea, 9)
            self.assertIsNone(caso._riga_partizione(None))
            caso.chiudi()


if __name__ == "__main__":
    unittest.main()
