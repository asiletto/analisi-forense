# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser recenti-cestino con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_recenti.py

Il fuso del caso è impostato a Europe/Rome: la DeletionDate del .trashinfo (ora locale) va
convertita in UTC (08:00:30 locale d'inverno, +1 -> 07:00:30 UTC). I timestamp dell'XBEL sono
già assoluti ('Z') e non vengono riconvertiti.
"""
import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import xml.etree.ElementTree as ET
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "recenti.py"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPT.parent))
import casodb    # noqa: E402
import recenti   # noqa: E402  (per le prove in-process delle funzioni interne)

# .trashinfo: Path percent-encoded (spazio = %20), DeletionDate in ORA LOCALE (senza fuso).
TRASHINFO = (
    "[Trash Info]\n"
    "Path=/home/mario/documenti/segreto%20importante.txt\n"
    "DeletionDate=2026-03-01T08:00:30\n"
)

# recently-used.xbel: un bookmark con href percent-encoded, timestamp assoluti ('Z'),
# un'applicazione (evince) e il tipo MIME.
XBEL = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<xbel version="1.0" xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks"'
    ' xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info">\n'
    '<bookmark href="file:///home/mario/relazione%20finale.pdf" added="2026-03-01T09:00:00Z"'
    ' modified="2026-03-01T09:05:00Z" visited="2026-03-01T09:10:00Z">\n'
    '<info><metadata owner="http://freedesktop.org"><mime:mime-type type="application/pdf"/>'
    '<bookmark:applications><bookmark:application name="evince" exec="&apos;evince %u&apos;"'
    ' modified="2026-03-01T09:05:00Z" count="1"/></bookmark:applications></metadata></info>\n'
    '</bookmark>\n'
    '</xbel>\n'
)


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        trash = ing / "home" / "mario" / ".local" / "share" / "Trash" / "info"
        recent = ing / "home" / "mario" / ".local" / "share"
        trash.mkdir(parents=True)
        (trash / "segreto.txt.trashinfo").write_text(TRASHINFO, encoding="utf-8")
        (recent / "recently-used.xbel").write_text(XBEL, encoding="utf-8")

    def test_recenti_tipi_fuso_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = casodb.apri(base / "caso", crea=True)
            caso.imposta("fuso", "Europe/Rome")        # la DeletionDate è ora locale -> UTC con questo fuso
            caso.chiudi()
            self._prepara(base)
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)     # una sola riga JSON
                esiti.append(json.loads(righe[-1]))

            # 1 Trash + 1 Recent Files = 2
            self.assertEqual([e["n_hit"] for e in esiti], [2, 2])           # nessun doppione sui due giri
            for e in esiti:
                self.assertEqual(e["hit_per_tipo"].get("Trash"), 1)
                self.assertEqual(e["hit_per_tipo"].get("Recent Files"), 1)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            trash = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Trash",))]
            recent = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Recent Files",))]

            # --- Trash: percorso decodificato, utente dal percorso, data locale -> UTC
            self.assertEqual(len(trash), 1)
            t = trash[0]
            self.assertEqual(t["Percorso originale"], "/home/mario/documenti/segreto importante.txt")
            self.assertEqual(t["Nome nel cestino"], "segreto.txt")
            self.assertEqual(t["User Name"], "mario")
            # 08:00:30 locale (Europe/Rome, +1 d'inverno) -> 07:00:30 UTC
            self.assertTrue(t["Data di eliminazione - UTC (yyyy-mm-dd)"].startswith("2026-03-01T07:00:30"),
                            t["Data di eliminazione - UTC (yyyy-mm-dd)"])

            # --- Recent Files: href decodificato senza schema, visited come data principale
            self.assertEqual(len(recent), 1)
            r = recent[0]
            self.assertEqual(r["Percorso"], "/home/mario/relazione finale.pdf")
            self.assertTrue(r["Data/ora - UTC (yyyy-mm-dd)"].startswith("2026-03-01T09:10:00"),
                            r["Data/ora - UTC (yyyy-mm-dd)"])                # visited, già UTC
            self.assertEqual(r["Applicazione"], "evince")
            self.assertEqual(r["Tipo MIME"], "application/pdf")
            self.assertEqual(r["User Name"], "mario")

            caso.chiudi()


    def test_funzioni_interne(self):
        """Rami marginali: utente da home/root/ignoto, date XBEL (vuote/epoch), href senza schema."""
        class FakeCaso:
            def info_sorgente(self, sid):
                return None
        # home/<u> senza .local -> l'utente è il segmento dopo "home"
        self.assertEqual(recenti._utente_da_percorso(FakeCaso(), 1, Path("/home/bob/file")), "bob")
        # root senza .local -> "root"
        self.assertEqual(recenti._utente_da_percorso(FakeCaso(), 1, Path("/root/file")), "root")
        # nessun ancoraggio noto -> None
        self.assertIsNone(recenti._utente_da_percorso(FakeCaso(), 1, Path("/var/tmp/x")))
        # _data_xbel: None, stringa di soli spazi, epoch Unix in cifre
        self.assertIsNone(recenti._data_xbel(None))
        self.assertIsNone(recenti._data_xbel("   "))
        self.assertIsNotNone(recenti._data_xbel("1700000000"))     # epoch -> data valida
        # _valori_bookmark: href senza schema file:// (percorso relativo)
        b = ET.fromstring('<bookmark href="documenti/relativo.pdf"/>')
        v = recenti._valori_bookmark(b, "mario")
        self.assertEqual(v["Percorso"], "documenti/relativo.pdf")

    def test_elabora_errori(self):
        """.trashinfo illeggibile, XBEL malformato e segnalibro rotto: errori registrati, non fatali."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            caso = casodb.apri(base / "caso")
            share = base / "ing" / "home" / "mario" / ".local" / "share"
            (share / "Trash" / "info").mkdir(parents=True)
            # .trashinfo che è in realtà una cartella: read_text solleva -> errore
            (share / "Trash" / "info" / "rotto.trashinfo").mkdir()
            # XBEL non valido: ET.fromstring solleva -> errore, nessun hit per questo file
            (share / "recently-used.xbel").write_text("<xbel><nonchiuso>", encoding="utf-8")
            es = caso.inizia_esecuzione(parser="recenti-cestino", versione="1.0", ambito="X", comando=["x"])
            with es:
                recenti.elabora(caso, es, [share / "Trash" / "info" / "rotto.trashinfo",
                                           share / "recently-used.xbel"], None)
            n_err = caso.db.execute("SELECT COUNT(*) FROM errore").fetchone()[0]
            self.assertGreaterEqual(n_err, 2)

            # segnalibro che fa sollevare _valori_bookmark -> errore per segnalibro, i successivi proseguono
            buono = base / "ing" / "home" / "mario" / ".local" / "share2"
            buono.mkdir(parents=True)
            (buono / "recently-used.xbel").write_text(XBEL, encoding="utf-8")
            es2 = caso.inizia_esecuzione(parser="recenti-cestino", versione="1.0", ambito="Y", comando=["x"])
            with unittest.mock.patch.object(recenti, "_valori_bookmark", side_effect=ValueError("rotto")):
                with es2:
                    recenti.elabora(caso, es2, [buono / "recently-used.xbel"], None)
            n_err2 = caso.db.execute(
                "SELECT COUNT(*) FROM errore WHERE messaggio LIKE '%segnalibro%'").fetchone()[0]
            self.assertGreaterEqual(n_err2, 1)
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
