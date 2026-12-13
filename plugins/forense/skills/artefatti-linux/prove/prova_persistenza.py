# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser persistenza-linux con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_persistenza.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "persistenza.py"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPT.parent))
import casodb        # noqa: E402
import persistenza   # noqa: E402  (per le prove in-process delle funzioni interne)

# 1) unità systemd .service con Unit/Service/Install
BACKDOOR_SERVICE = "[Unit]\nDescription=Backdoor\n[Service]\nType=simple\nExecStart=/usr/local/bin/evil -p 4444\n[Install]\nWantedBy=multi-user.target\n"
# 2) abilitazione sotto multi-user.target.wants: contenuto = percorso (simula il symlink)
WANTS_LINK = "/etc/systemd/system/backdoor.service"
# 1bis) unità .timer
RACCOLTA_TIMER = "[Timer]\nOnCalendar=*-*-* 02:00:00\n[Install]\nWantedBy=timers.target\n"
# 3) autostart .desktop
UPDATER_DESKTOP = "[Desktop Entry]\nName=Updater\nExec=/home/mario/.cache/updater\nHidden=false\n"
# 4) rc.local: shebang (skip), un comando, exit 0 (skip)
RC_LOCAL = "#!/bin/sh\n/opt/mal/run.sh &\nexit 0\n"
# 5) ld.so.preload: una libreria pre-caricata
LD_PRELOAD = "/lib/evil.so\n"


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        (ing / "etc" / "systemd" / "system" / "multi-user.target.wants").mkdir(parents=True)
        (ing / "home" / "mario" / ".config" / "autostart").mkdir(parents=True)
        (ing / "etc" / "systemd" / "system" / "backdoor.service").write_text(BACKDOOR_SERVICE, encoding="utf-8")
        (ing / "etc" / "systemd" / "system" / "multi-user.target.wants" / "backdoor.service").write_text(WANTS_LINK, encoding="utf-8")
        (ing / "etc" / "systemd" / "system" / "raccolta.timer").write_text(RACCOLTA_TIMER, encoding="utf-8")
        (ing / "home" / "mario" / ".config" / "autostart" / "updater.desktop").write_text(UPDATER_DESKTOP, encoding="utf-8")
        (ing / "etc" / "rc.local").write_text(RC_LOCAL, encoding="utf-8")
        (ing / "etc" / "ld.so.preload").write_text(LD_PRELOAD, encoding="utf-8")

    def test_persistenza_casi_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            self._prepara(base)
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)     # una sola riga JSON
                esiti.append(json.loads(righe[-1]))

            # 6 hit attesi: service + abilitazione + timer + .desktop + rc.local + ld.so.preload
            self.assertEqual([e["n_hit"] for e in esiti], [6, 6])           # nessun doppione sui due giri
            for e in esiti:
                self.assertEqual(e["hit_per_tipo"].get("Startup Items"), 6)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            hit = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Startup Items",))]
            caso.chiudi()

            self.assertEqual(len(hit), 6)
            per_categoria = {}
            for h in hit:
                per_categoria.setdefault(h.get("Categoria"), []).append(h)

            # 1) unità systemd (service): Comando con l'eseguibile, abilitata per multi-user.target
            service = per_categoria["unità systemd (service)"][0]
            self.assertIn("/usr/local/bin/evil", service["Comando"])
            self.assertEqual(service["Abilitata per"], "multi-user.target")
            self.assertEqual(service["Descrizione"], "Backdoor")
            self.assertEqual(service["Origine"], "/etc/systemd/system/backdoor.service")

            # 2) unità abilitata (*.wants): abilitata per multi-user.target, collegamento al percorso
            abil = per_categoria["unità abilitata (*.wants)"][0]
            self.assertEqual(abil["Abilitata per"], "multi-user.target")
            self.assertEqual(abil["Collegamento a"], "/etc/systemd/system/backdoor.service")
            self.assertNotIn("Comando", abil)            # il percorso NON va in Comando

            # 1bis) timer: pianificazione con l'orario
            timer = per_categoria["unità systemd (timer)"][0]
            self.assertIn("02:00:00", timer["Pianificazione"])
            self.assertEqual(timer["Abilitata per"], "timers.target")

            # 3) autostart (.desktop): Comando = Exec, Nome = Name
            desktop = per_categoria["autostart (.desktop)"][0]
            self.assertEqual(desktop["Comando"], "/home/mario/.cache/updater")
            self.assertEqual(desktop["Nome"], "Updater")
            self.assertNotIn("Stato", desktop)           # Hidden=false -> non disabilitato

            # 4) rc.local: solo il comando, NON lo shebang né exit 0
            rclocal = per_categoria["rc.local"]
            self.assertEqual(len(rclocal), 1)
            self.assertEqual(rclocal[0]["Comando"], "/opt/mal/run.sh &")
            self.assertEqual(rclocal[0]["Origine"], "/etc/rc.local")
            comandi_rc = [h["Comando"] for h in rclocal]
            self.assertNotIn("#!/bin/sh", comandi_rc)
            self.assertNotIn("exit 0", comandi_rc)

            # 5) ld.so.preload: la libreria pre-caricata
            preload = per_categoria["ld.so.preload"]
            self.assertEqual(len(preload), 1)
            self.assertEqual(preload[0]["Libreria precaricata"], "/lib/evil.so")
            self.assertEqual(preload[0]["Origine"], "/etc/ld.so.preload")


    def test_funzioni_interne(self):
        """Rami marginali delle funzioni pure (prova diretta, dati sintetici)."""
        # _percorso_volume senza sorgente nel DB e senza ancora etc/home/root
        class FakeCaso:
            def info_sorgente(self, sid):
                return None
        vol, parti, name, parent = persistenza._percorso_volume(FakeCaso(), 1, Path("orphan.service"))
        self.assertEqual(vol, "/orphan.service")
        self.assertEqual(name, "orphan.service")
        self.assertEqual(parent, "")
        # _leggi su una cartella -> None (OSError)
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(persistenza._leggi(Path(d)))
        # _ha_sezione_ini su contenuto vuoto
        self.assertFalse(persistenza._ha_sezione_ini(""))
        # _parse_ini: commenti (# e ;), riga senza '=' e coppia prima di qualsiasi sezione
        sez = persistenza._parse_ini(
            "; commento\n# altro\nvagante=1\n[S]\nsenza_uguale\nK=V\nK=secondo\n")
        self.assertEqual(sez["S"]["K"], "V")       # si tiene la prima occorrenza
        self.assertNotIn("vagante", sez.get("S", {}))
        # _togli_suffisso_wants: nome senza suffisso .wants/.requires
        self.assertEqual(persistenza._togli_suffisso_wants("multi-user.target"), "multi-user.target")
        # _valori_desktop: Hidden=true -> disabilitato
        v = persistenza._valori_desktop("[Desktop Entry]\nName=X\nHidden=true\n", "x.desktop", "/vol")
        self.assertEqual(v["Stato"], "disabilitato")

    def test_elabora_rami_file(self):
        """File vuoti/senza sezione INI e riga vuota nel preload (prova in-process di _elabora_file)."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            caso = casodb.apri(base / "caso")
            tipo = caso.definisci_tipo("Startup Items", "Operating System", persistenza.CAMPI,
                                       parser="persistenza-linux")
            etc = base / "ing" / "etc"
            etc.mkdir(parents=True)
            etc2 = base / "ing2" / "etc"
            etc2.mkdir(parents=True)
            (etc / "ld.so.preload").write_text("", encoding="utf-8")              # vuoto -> esce
            (etc2 / "ld.so.preload").write_text("\n/lib/x.so\n", encoding="utf-8")  # riga vuota saltata + 1 hit
            (etc / "rc.local").write_text("", encoding="utf-8")                   # vuoto -> esce
            (etc / "bad.service").write_text("solo testo\nniente sezione ini\n", encoding="utf-8")  # no INI -> esce
            es = caso.inizia_esecuzione(parser="persistenza-linux", versione="1.0", ambito="X", comando=["x"])
            with es:
                for p in [etc / "ld.so.preload", etc2 / "ld.so.preload", etc / "rc.local", etc / "bad.service"]:
                    es.conta_ingresso()
                    persistenza._elabora_file(caso, es, tipo, p)
            n = caso.db.execute("SELECT COUNT(*) FROM v_hit WHERE artefatto = 'Startup Items'").fetchone()[0]
            self.assertEqual(n, 1)
            lib = json.loads(caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = 'Startup Items'").fetchone()[0])
            self.assertEqual(lib["Libreria precaricata"], "/lib/x.so")
            caso.chiudi()

    def test_elabora_eccezione(self):
        """Un file che fa sollevare _elabora_file produce un errore, non è fatale."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            caso = casodb.apri(base / "caso")
            etc = base / "ing" / "etc"
            etc.mkdir(parents=True)
            f = etc / "x.service"
            f.write_text("[Unit]\nDescription=X\n", encoding="utf-8")
            es = caso.inizia_esecuzione(parser="persistenza-linux", versione="1.0", ambito="Y", comando=["x"])
            with unittest.mock.patch.object(persistenza, "_elabora_file", side_effect=RuntimeError("boom")):
                with es:
                    persistenza.elabora(caso, es, [f], None)
            n_err = caso.db.execute("SELECT COUNT(*) FROM errore").fetchone()[0]
            self.assertGreaterEqual(n_err, 1)
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
