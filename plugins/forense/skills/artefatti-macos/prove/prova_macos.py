# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova dei parser macOS con plist e file sintetici (utente mario, nessun dato reale).

    uv run plugins/forense/skills/artefatti-macos/prove/prova_macos.py
    uv run --with coverage coverage run --include='*/artefatti-macos/scripts/*,*/lib/macos.py' prova_macos.py

I parser girano in-process (`parser_comune.avvia`), così si misura la copertura; una prova li lancia anche da riga di
comando. Controlla valori, date UTC, che password, hash e ShadowHashData non arrivino mai nel database, gli errori sui
file rotti e il rilancio senza doppioni.
"""
import contextlib
import datetime as dt
import io
import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

QUI = Path(__file__).resolve()
PLUGIN = QUI.parents[3]
SCRIPTS = QUI.parents[1] / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPTS))
import casodb          # noqa: E402
import macos           # noqa: E402
import parser_comune   # noqa: E402
import sistema, account, storia_shell, avvio, app, wifi   # noqa: E402,E401

SEGRETO = "SEGRETO-SINTETICO"


def scrivi(base: Path, rel: str, dati, binario=False) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(dati, (dict, list)):
        p.write_bytes(plistlib.dumps(dati, fmt=plistlib.FMT_BINARY if binario else plistlib.FMT_XML))
    else:
        p.write_bytes(dati if isinstance(dati, bytes) else dati.encode())
    return p


def costruisci(base: Path) -> Path:
    r = base / "P2V2"
    scrivi(r, "System/Library/CoreServices/SystemVersion.plist",
           {"ProductName": "macOS", "ProductVersion": "14.5", "ProductUserVisibleVersion": "14.5", "ProductBuildVersion": "23F79"})
    scrivi(r, "Library/Preferences/SystemConfiguration/preferences.plist",
           {"System": {"Network": {"HostNames": {"LocalHostName": "mac-prova"}},
                       "System": {"ComputerName": "Mac di prova", "HostName": "mac-prova.local"}}}, True)
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/mario.plist",
           {"name": ["mario"], "uid": ["501"], "realname": ["Mario Prova"], "home": ["/Users/mario"], "shell": ["/bin/zsh"],
            "generateduid": ["AAAA"], "ShadowHashData": [SEGRETO.encode()], "passwd": SEGRETO}, True)
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/_spotlight.plist",
           {"name": ["_spotlight"], "uid": ["89"], "home": ["/var/empty"], "shell": ["/usr/bin/false"]}, True)
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/root.plist", {"name": ["root"], "uid": ["0"]}, True)
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/strano.plist", {"name": ["strano"], "uid": ["abc"]}, True)
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/rotto.plist", b"non e' un plist")
    scrivi(r, "private/var/db/dslocal/nodes/Default/users/lista.plist", ["non", "un", "dizionario"])
    scrivi(r, "Users/mario/.zsh_history", ": 1767225600:0;ls -la\n: 1767225660:0;\n\nsenza-data\n")
    scrivi(r, "Users/mario/.bash_history", "#1767225600\nwhoami\nsudo -l\n#1767225601\n")
    scrivi(r, "Users/mario/.bash_sessions/AAAA.history", "echo sessione\n")
    scrivi(r, "Library/LaunchDaemons/it.prova.demone.plist", {"Label": "it.prova.demone", "Program": "/usr/local/sbin/demone", "RunAtLoad": False}, True)
    scrivi(r, "Users/mario/Library/LaunchAgents/it.prova.agente.plist",
           {"Label": "it.prova.agente", "ProgramArguments": ["/usr/local/bin/agente", "--arg con spazio"], "RunAtLoad": True})
    scrivi(r, "Library/LaunchAgents/senza-nome.plist", {"Program": "/bin/true"})
    scrivi(r, "Library/LaunchAgents/rotto.plist", b"xx")
    scrivi(r, "Library/LaunchAgents/lista.plist", [1, 2])
    scrivi(r, "Applications/Prova.app/Contents/Info.plist",
           {"CFBundleName": "Prova", "CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "45", "CFBundleIdentifier": "it.prova.app",
            "LSMinimumSystemVersion": "12.0", "CFBundleExecutable": "Prova"}, True)
    scrivi(r, "Applications/Utilities/Solo.app/Contents/Info.plist", {"CFBundleVersion": "7"})
    scrivi(r, "Applications/Rotta.app/Contents/Info.plist", b"xx")
    scrivi(r, "Applications/Lista.app/Contents/Info.plist", [1])
    scrivi(r, "Library/Preferences/com.apple.airport.preferences.plist", {
        "KnownNetworks": {"uuid1": {"SSIDString": "CasaMario", "SecurityType": "WPA2 Personal",
                                    "LastConnected": dt.datetime(2026, 3, 1, 10, 0, 0), "Password": SEGRETO},
                          "uuid2": {"SSIDString": "Aperta", "SecurityType": "Open", "LastConnected": 700_000_000.0}},
        "RememberedNetworks": [{"SSID": b"Remota", "SupportedSecurityTypes": ["WPA3", "WPA2"], "Hidden": True}, "non-dizionario"]}, True)
    scrivi(r, "Library/Preferences/com.apple.wifi.known-networks.plist", {
        "wifi.network.ssid.Nuova": {"SSID": b"Nuova", "AddedAt": dt.datetime(2026, 1, 2, 3, 4, 5), "JoinedByUserAt": dt.datetime(2026, 2, 3),
                                    "Hidden": False}})
    scrivi(r, "Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist", b"xx")
    scrivi(r, "Library/Preferences/com.apple.wifi.known-networks.plist.lista", b"")
    return r


def lancia(modulo, script: str, caso: Path, radice: Path) -> dict:
    uscita = io.StringIO()
    with contextlib.redirect_stdout(uscita), contextlib.redirect_stderr(io.StringIO()):
        codice = parser_comune.avvia(str(SCRIPTS / script), modulo.elabora, versione=modulo.VERSIONE,
                                     argv=["--caso", str(caso), "--ingresso", str(radice), "--ambito", "P2V2"])
    assert codice == 0, uscita.getvalue()
    return json.loads(uscita.getvalue().strip().splitlines()[-1])


class Prova(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        base = Path(self._d.name)
        self.radice = costruisci(base)
        self.caso_dir = base / "caso"
        casodb.apri(self.caso_dir, crea=True).chiudi()

    def tearDown(self):
        self._d.cleanup()

    def hit(self, tipo):
        c = casodb.apri(self.caso_dir, sola_lettura=True)
        r = [json.loads(x[0]) for x in c.db.execute("SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (tipo,))]
        c.chiudi()
        return r

    def errori(self):
        c = casodb.apri(self.caso_dir, sola_lettura=True)
        r = [x["messaggio"] for x in c.db.execute("SELECT messaggio FROM v_errori")]
        c.chiudi()
        return r

    def test_sistema(self):
        e = lancia(sistema, "sistema.py", self.caso_dir, self.radice)
        self.assertEqual(e["n_hit"], 2)
        h = {x["File di origine"]: x for x in self.hit("Operating System Information")}
        self.assertEqual(h["SystemVersion.plist"]["Version Number"], "14.5")
        self.assertEqual(h["SystemVersion.plist"]["Build Number"], "23F79")
        self.assertEqual(h["preferences.plist"]["Displayed Computer Name"], "Mac di prova")
        self.assertEqual(h["preferences.plist"]["Computer Name"], "mac-prova.local")

    def test_sistema_errori(self):
        (self.radice / "System/Library/CoreServices/SystemVersion.plist").write_bytes(b"rotto")
        scrivi(self.radice, "Library/Preferences/SystemConfiguration/preferences.plist", ["lista"])
        e = lancia(sistema, "sistema.py", self.caso_dir, self.radice)
        self.assertEqual((e["n_hit"], e["n_errori"]), (0, 2))

    def test_account_senza_segreti(self):
        e = lancia(account, "account.py", self.caso_dir, self.radice)
        self.assertEqual(e["n_hit"], 4)
        self.assertEqual(e["n_errori"], 2)           # plist rotto e plist non dizionario
        h = {x["User Name"]: x for x in self.hit("User Accounts")}
        self.assertEqual(h["mario"]["UID"], 501)
        self.assertEqual(h["mario"]["Tipo account"], "utente")
        self.assertEqual(h["mario"]["Shell di login"], "/bin/zsh")
        self.assertEqual(h["_spotlight"]["Tipo account"], "di sistema")
        self.assertEqual(h["root"]["Tipo account"], "root")
        self.assertNotIn("UID", h["strano"])         # UID non numerico: assente
        db = (self.caso_dir / "caso.db").read_bytes() + b"".join(p.read_bytes() for p in self.caso_dir.glob("caso.db-*"))
        self.assertNotIn(SEGRETO.encode(), db)

    def test_storia_shell(self):
        e = lancia(storia_shell, "storia_shell.py", self.caso_dir, self.radice)
        self.assertEqual(e["n_hit"], 5)               # zsh 2 (il comando vuoto di ': t:0;' non conta), bash 2, sessione 1
        h = self.hit("Cronologia shell macOS")
        per = {(x["Shell"], x["Comando"]): x for x in h}
        self.assertEqual(per[("zsh", "ls -la")]["Data/ora - UTC (yyyy-mm-dd)"], "2026-01-01T00:00:00.000000Z")
        self.assertNotIn("Data/ora - UTC (yyyy-mm-dd)", per[("zsh", "senza-data")])
        self.assertEqual(per[("bash", "whoami")]["Data/ora - UTC (yyyy-mm-dd)"], "2026-01-01T00:00:00.000000Z")
        self.assertNotIn("Data/ora - UTC (yyyy-mm-dd)", per[("bash", "sudo -l")])
        self.assertIn(("bash", "echo sessione"), per)
        self.assertTrue(h and all(x["User Name"] in ("mario", None) for x in h))

    def test_storia_shell_errore(self):
        with unittest.mock.patch.object(storia_shell, "_leggi", side_effect=OSError("illeggibile")):
            e = lancia(storia_shell, "storia_shell.py", self.caso_dir, self.radice)
        self.assertEqual((e["n_hit"], e["n_errori"]), (0, 3))

    def test_wifi_non_dizionario(self):
        for f in (self.radice / "Library/Preferences").glob("*.plist"):
            f.unlink()
        scrivi(self.radice, "Library/Preferences/com.apple.airport.preferences.plist", ["lista"])
        e = lancia(wifi, "wifi.py", self.caso_dir, self.radice)
        self.assertEqual((e["n_hit"], e["n_errori"]), (0, 2))     # la lista e il plist rotto in SystemConfiguration

    def test_avvio(self):
        e = lancia(avvio, "avvio.py", self.caso_dir, self.radice)
        self.assertEqual(e["n_hit"], 3)
        self.assertEqual(e["n_errori"], 2)
        h = {x["Program Name"]: x for x in self.hit("Startup Items")}
        self.assertEqual(h["it.prova.agente"]["Path"], "/usr/local/bin/agente '--arg con spazio'")
        self.assertEqual(h["it.prova.agente"]["RunAtLoad"], "true")
        self.assertEqual(h["it.prova.agente"]["Type"], "LaunchAgent (dell'utente)")
        self.assertEqual(h["it.prova.demone"]["RunAtLoad"], "false")
        self.assertEqual(h["it.prova.demone"]["Type"], "LaunchDaemon (di macchina)")
        self.assertEqual(h["senza-nome"]["Eseguibile"], "/bin/true")

    def test_app(self):
        e = lancia(app, "app.py", self.caso_dir, self.radice)
        self.assertEqual(e["n_hit"], 2)
        self.assertEqual(e["n_errori"], 2)
        h = {x["Application Name"]: x for x in self.hit("Installed Programs")}
        self.assertEqual(h["Prova"]["Version"], "1.2.3")
        self.assertEqual(h["Prova"]["Identificatore del bundle"], "it.prova.app")
        self.assertTrue(h["Prova"]["Potential Location"].endswith("Applications/Prova.app"))
        self.assertEqual(h["Solo"]["Version"], "7")

    def test_wifi_senza_password_e_rilancio(self):
        n = []
        for _ in range(2):
            n.append(lancia(wifi, "wifi.py", self.caso_dir, self.radice)["n_hit"])
        self.assertEqual(n, [4, 4])                  # nessun doppione al rilancio
        h = {x["Network Name (SSID)"]: x for x in self.hit("Network Profiles")}
        self.assertEqual(set(h), {"CasaMario", "Aperta", "Remota", "Nuova"})
        self.assertEqual(h["CasaMario"]["Ultima connessione - UTC (yyyy-mm-dd)"], "2026-03-01T10:00:00.000000Z")
        self.assertEqual(h["Aperta"]["Ultima connessione - UTC (yyyy-mm-dd)"][:10], "2023-03-08")   # Cocoa 700000000
        self.assertEqual(h["Remota"]["Authentication"], "WPA3, WPA2")
        self.assertEqual(h["Remota"]["Rete nascosta"], "true")
        self.assertEqual(h["Nuova"]["Rete aggiunta - UTC (yyyy-mm-dd)"], "2026-01-02T03:04:05.000000Z")
        self.assertEqual(h["Nuova"]["Ultima connessione - UTC (yyyy-mm-dd)"], "2026-02-03T00:00:00.000000Z")
        self.assertEqual(h["Nuova"]["Rete nascosta"], "false")
        db = (self.caso_dir / "caso.db").read_bytes() + b"".join(p.read_bytes() for p in self.caso_dir.glob("caso.db-*"))
        self.assertNotIn(SEGRETO.encode(), db)
        self.assertEqual(len(self.errori()), 1)      # il plist rotto

    def test_riga_di_comando(self):
        p = subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / "sistema.py"), "--caso", str(self.caso_dir),
                            "--ingresso", str(self.radice)], capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["n_hit"], 2)


class ProvaLibreria(unittest.TestCase):
    def test_utente_da_percorso(self):
        self.assertEqual(macos.utente_da_percorso("Users/mario/.zsh_history"), "mario")
        self.assertEqual(macos.utente_da_percorso("/x/Users/anna/Library/a.plist"), "anna")
        self.assertEqual(macos.utente_da_percorso("private/var/root/.zshrc"), "root")
        self.assertEqual(macos.utente_da_percorso("var\\root\\.zshrc"), "root")
        self.assertIsNone(macos.utente_da_percorso("Applications/x"))
        self.assertIsNone(macos.utente_da_percorso(None))
        self.assertIsNone(macos.utente_da_percorso("Users"))

    def test_primo_testo_data(self):
        self.assertEqual(macos.primo(["a", "b"]), "a")
        self.assertIsNone(macos.primo([]))
        self.assertEqual(macos.primo("x"), "x")
        self.assertIsNone(macos.testo(None))
        self.assertEqual(macos.testo(b"ab\xff"), "ab�")
        self.assertEqual(macos.testo(5), "5")
        self.assertIsNone(macos.data_plist("testo"))
        self.assertIsNone(macos.data_plist(True))
        self.assertEqual(macos.data_plist(0.0).iso[:10], "2001-01-01")
        self.assertEqual(macos.data_plist(dt.datetime(2026, 1, 1)).iso[:10], "2026-01-01")


if __name__ == "__main__":
    unittest.main()
