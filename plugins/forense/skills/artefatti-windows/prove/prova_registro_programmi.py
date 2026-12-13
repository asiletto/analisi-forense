# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova del parser `registro-programmi` con dati sintetici (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_registro_programmi.py

Costruisce (con il costruttore di hive di `prova_registro_utente.py`) un SOFTWARE con voci Uninstall a 64 e 32 bit
(ricavando il percorso da InstallLocation, dall'icona o dalla stringa di disinstallazione), pacchetti Appx/MSIX e
associazioni di file (Classes\\<ProgID>\\shell\\<verbo>\\command, rundll32 compreso), un NTUSER.DAT con programmi
per utente e un UsrClass.dat con associazioni per utente; più un hive rotto e un log di transazione. Lancia il
parser dalla riga di comando come farebbe l'orchestratore e controlla hit, campi, separazione Microsoft/non, errori.
Date inventate nel 2020, host pc-prova, utente mario, nessun dato reale.
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import casodb   # noqa: E402
import registro_programmi as rp   # noqa: E402
from prova_registro_utente import Chiave, crea_hive, crea_log_hvle, FT_2020   # noqa: E402

UTC = " Date/Time - UTC (yyyy-mm-dd)"
CL = "{11111111-2222-3333-4444-555555555555}"


def costruisci_software():
    r = Chiave("ROOT")
    cv = r.percorso("Microsoft\\Windows NT\\CurrentVersion")
    cv.sz("ProductName", "Windows 10 Pro").sz("CurrentBuildNumber", "19045")
    un = r.percorso("Microsoft\\Windows\\CurrentVersion\\Uninstall")
    # percorso da InstallLocation; icona con indice da togliere
    p1 = un.sotto("ProgrammaProva")
    p1.sz("DisplayName", "Programma Prova").sz("Publisher", "Esempio SpA").sz("DisplayVersion", "1.2.3")
    p1.sz("InstallDate", "20200215").dword("EstimatedSize", 100).sz("InstallLocation", "C:\\Programmi\\Prova\\")
    p1.sz("UninstallString", r"C:\Programmi\Prova\rimuovi.exe /x").sz("DisplayIcon", r"C:\Programmi\Prova\prova.exe,0")
    p1.sz("InstallSource", r"C:\Temp\setup\\")
    # nessuna InstallLocation: percorso ricavato dall'icona
    un.sotto("DaIcona").sz("DisplayName", "App da icona").sz("Publisher", "Tizio").sz("DisplayIcon", r"C:\App\Icona\app.exe")
    # nessuna icona: percorso dalla stringa di disinstallazione
    un.sotto("DaUninstall").sz("DisplayName", "App da uninstall").sz("UninstallString", r'"C:\App\Unins\unins000.exe" /SILENT')
    # msiexec: non si ricava il percorso
    un.sotto("ViaMsi").sz("DisplayName", "App MSI").sz("UninstallString", r"MsiExec.exe /X{ABC}")
    # senza DisplayName: scartata
    un.sotto("SenzaNome").sz("Publisher", "Nessuno")
    # icona degenere (solo backslash): da_uninstall solleva, il parser registra l'errore e prosegue
    un.sotto("IconaStrana").sz("DisplayName", "App con icona strana").sz("DisplayIcon", "\\")
    # editore Microsoft: va tra i programmi Microsoft
    un.sotto("Componente").sz("DisplayName", "Componente di sistema").sz("Publisher", "Microsoft Corporation").dword("SystemComponent", 1)
    # 32 bit (WOW6432Node)
    r.percorso("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall").sotto("App32").sz("DisplayName", "App a 32 bit").sz("Publisher", "Tizio")
    # pacchetti Appx/MSIX
    pk = r.percorso("Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages")
    pk.sotto("Esempio.Strumento_1.2.0.0_x64__abc123").sz("Path", r"C:\Program Files\WindowsApps\Esempio.Strumento_1.2.0.0_x64__abc123")
    pk.sotto("Esempio.Strumento_1.2.0.0_neutral_split.language-it_abc123").sz("Path", r"C:\x")   # solo risorse: scartato
    pk.sotto("NomeCorto_1.0").sz("Path", r"C:\y")                                                 # meno di 5 parti: scartato
    pk.sotto("Microsoft.Calcolatrice_11.0.0.0_x64__8wekyb3d8bbwe").sz("Path", r"C:\z")            # Microsoft
    # associazioni di file
    r.percorso("Classes\\.txt").sz("", "txtfile")
    ap = r.percorso("Classes\\txtfile")
    ap.sz("", "Documento di testo")
    ap.percorso("shell\\open\\command").sz("", r"%SystemRoot%\system32\NOTEPAD.EXE %1")
    ap.percorso("shell\\print")                                                                   # verbo senza 'command': saltato
    ap.percorso("shell\\edit\\command")                                                           # 'command' col valore vuoto: saltato
    r.percorso("Classes\\cplfile\\shell\\cplopen\\command").sz("", r'%systemroot%\system32\rundll32.exe shell32.dll,Control_RunDLL "%1"')
    r.percorso("Classes\\SenzaShell").sz("", "ProgID senza shell")                                # nessuna shell: saltato
    r.percorso("Classes\\CLSID").sotto("qualcosa")                                                 # nella lista da saltare
    return r


def costruisci_ntuser():
    r = Chiave("ROOT")
    un = r.percorso("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
    un.sotto("AppUtente").sz("DisplayName", "App dell'utente").sz("Publisher", "Esempio SpA").sz("DisplayVersion", "2.0")
    un.sotto("IconaStrana").sz("DisplayName", "Utente icona strana").sz("DisplayIcon", "\\")   # solleva: ramo d'errore
    r.percorso("Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall").sotto("AppUtente32").sz("DisplayName", "App utente 32 bit")
    return r


def costruisci_usrclass():
    r = Chiave("SID_Classes")
    r.percorso(".md").sz("", "mdfile")
    md = r.percorso("mdfile")
    md.sz("", "Documento Markdown")
    md.percorso("shell\\open\\command").sz("", r'"C:\Programmi\Editor\editor.exe" "%1"')
    return r


def esegui(caso, ingresso, ambito="prova"):
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / "registro_programmi.py"), "--caso", str(caso),
                           "--ingresso", str(ingresso), "--ambito", ambito], capture_output=True, text=True, timeout=600)


class ProvaFunzioniPure(unittest.TestCase):
    def test_data_install(self):
        self.assertEqual(rp.data_install("20200215").iso, "2020-02-15T00:00:00.000000Z")
        self.assertIsNone(rp.data_install("2020"))
        self.assertIsNone(rp.data_install(None))

    def test_percorso_senza_indice(self):
        self.assertEqual(rp.percorso_senza_indice(r'"C:\x\a.exe",0'), r"C:\x\a.exe")
        self.assertEqual(rp.percorso_senza_indice(r"C:\x\a.exe, -12"), r"C:\x\a.exe")
        self.assertIsNone(rp.percorso_senza_indice(None))
        self.assertIsNone(rp.percorso_senza_indice(""))

    def test_da_pacchetto(self):
        self.assertIsNone(rp.da_pacchetto("TroppoCorto_1.0", None, None))               # meno di 5 parti
        self.assertIsNone(rp.da_pacchetto("A.B_1.0_x64_split.it_h", None, None))         # solo risorse
        v = rp.da_pacchetto("Azienda.App_1.2.0.0_x64__hash", r"C:\p", None)
        self.assertEqual((v["Application Name"], v["Company"], v["Architettura"]), ("App", "Azienda", "x64"))

    def test_comando_a_file(self):
        self.assertEqual(rp.comando_a_file(r'"C:\x\a.exe" /q'), ("a.exe", r"C:\x\a.exe"))
        nome, perc = rp.comando_a_file(r'%systemroot%\system32\rundll32.exe shell32.dll,Control_RunDLL "%1"')
        self.assertEqual(nome, "rundll32.exe, shell32.dll")
        self.assertIn("shell32.dll", perc)
        self.assertEqual(rp.comando_a_file(""), (None, None))


class ProvaParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.caso_dir, cls.ing = base / "caso", base / "ingresso"
        casodb.apri(cls.caso_dir, crea=True).chiudi()
        cfg = cls.ing / "Windows" / "System32" / "config"
        cfg.mkdir(parents=True)
        sw = bytearray(crea_hive(costruisci_software(), "SOFTWARE")[0])
        struct.pack_into("<I", sw, 4, struct.unpack_from("<I", sw, 8)[0] + 1)      # hive "sporco": avviso log
        (cfg / "SOFTWARE").write_bytes(bytes(sw))
        (cfg / "SOFTWARE.LOG1").write_bytes(crea_log_hvle(bytes(sw), 1, [(0, b"\x00" * 512)]))  # un .LOG nella lista: saltato
        u = cls.ing / "Users" / "mario"
        (u / "AppData" / "Local" / "Microsoft" / "Windows").mkdir(parents=True)
        (u / "NTUSER.DAT").write_bytes(crea_hive(costruisci_ntuser(), "NTUSER.DAT")[0])
        (u / "AppData" / "Local" / "Microsoft" / "Windows" / "UsrClass.dat").write_bytes(crea_hive(costruisci_usrclass(), "UsrClass.dat")[0])
        rotto = cls.ing / "Users" / "rotto"
        rotto.mkdir()
        (rotto / "NTUSER.DAT").write_bytes(b"regf" + b"non e' un hive" * 60)
        cls.esito = esegui(cls.caso_dir, cls.ing)
        cls.caso = casodb.apri(cls.caso_dir, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def hits(self, tipo):
        return [json.loads(r[0]) for r in self.caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ?", (tipo,))]

    def riepilogo(self):
        self.assertEqual(self.esito.returncode, 0, self.esito.stderr)
        return json.loads(self.esito.stdout.strip().splitlines()[-1])

    def test_riepilogo(self):
        r = self.riepilogo()
        self.assertEqual((r["parser"], r["stato"]), ("registro-programmi", "riuscita"))
        self.assertGreaterEqual(r["n_errori"], 1)                                  # l'hive rotto
        av = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
        self.assertTrue(any("transazione" in m for m in av), av)                   # SOFTWARE sporco
        err = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
        self.assertTrue(any("Uninstall" in m for m in err), err)                   # chiave Uninstall con icona degenere

    def test_programmi_installati(self):
        p = {c["Application Name"]: c for c in self.hits("Installed Programs")}
        m = {c["Application Name"]: c for c in self.hits("Installed Microsoft Programs")}
        self.assertIn("Programma Prova", p)
        self.assertEqual(p["Programma Prova"]["Install Size (Bytes)"], 100 * 1024)
        self.assertEqual(p["Programma Prova"]["Created Date"][:10], "2020-02-15")
        self.assertEqual(p["Programma Prova"]["Potential Location"], r"C:\Programmi\Prova")       # da InstallLocation
        self.assertEqual(p["Programma Prova"]["Icona del programma"], r"C:\Programmi\Prova\prova.exe")
        self.assertEqual(p["App da icona"]["Potential Location"], r"C:\App\Icona")                 # dall'icona
        self.assertEqual(p["App da uninstall"]["Potential Location"], r"C:\App\Unins")             # dalla stringa di disinstallazione
        self.assertIsNone(p["App MSI"].get("Potential Location"))                                  # msiexec: non ricavato
        self.assertIn("Componente di sistema", m)                                                  # editore Microsoft
        self.assertEqual(m["Componente di sistema"]["Componente di sistema"], "sì")
        self.assertNotIn("SenzaNome", {c["Nome della chiave"] for c in list(p.values()) + list(m.values())})
        self.assertIn("App a 32 bit", p)
        self.assertEqual(p["App a 32 bit"]["Architettura"], "32 bit (WOW6432Node)")
        # programmi per utente (NTUSER.DAT)
        self.assertEqual(p["App dell'utente"]["Origine"], "Uninstall (utente)")
        self.assertEqual(p["App dell'utente"]["Utente (NTUSER.DAT)"], "mario")
        self.assertIn("App utente 32 bit", p)

    def test_pacchetti_appx(self):
        p = {c["Application Name"]: c for c in self.hits("Installed Programs")}
        m = {c["Application Name"]: c for c in self.hits("Installed Microsoft Programs")}
        self.assertIn("Strumento", p)                                                              # Esempio.Strumento
        self.assertEqual(len([c for c in p.values() if c["Origine"] == "Appx/MSIX"]), 1)           # risorse e nome corto esclusi
        self.assertIn("Calcolatrice", m)

    def test_associazioni(self):
        per = {(c["File Type"], c["Verbo"]): c for c in self.hits("File Associations")}
        t = per[("txtfile", "open")]
        self.assertEqual((t["File Name"], t["Ambito"]), ("NOTEPAD.EXE", "Macchina"))
        self.assertEqual(json.loads(t["Estensioni associate"]), [".txt"])
        self.assertEqual(t["Descrizione del tipo"], "Documento di testo")
        self.assertEqual(per[("cplfile", "cplopen")]["File Name"], "rundll32.exe, shell32.dll")
        # associazione per utente (UsrClass.dat)
        md = per[("mdfile", "open")]
        self.assertEqual((md["File Name"], md["Ambito"]), ("editor.exe", "Utente"))
        self.assertEqual(md["Utente (UsrClass.dat)"], "mario")

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        self.assertEqual(esegui(self.caso_dir, self.ing).returncode, 0)
        self.caso.chiudi()
        type(self).caso = casodb.apri(self.caso_dir, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


if __name__ == "__main__":
    unittest.main(verbosity=2)
