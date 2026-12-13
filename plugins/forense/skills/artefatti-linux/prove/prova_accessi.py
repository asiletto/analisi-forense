# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser accessi-linux con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_accessi.py

Costruisce in byte (struct) i tre formati: wtmp e btmp (struct utmp, 384 byte = layout
compat32/x86-64) e lastlog (struct lastlog, 292 byte), con utente "mario"/"root", indirizzi
192.0.2.x e date nel 2020. Verifica su due giri che non nascano doppioni, i campi dei record
e l'avviso sulla coda non allineata. Un secondo test costruisce un wtmp nel layout da 400
byte (LP64/aarch64, tv_sec a offset 344) e verifica che il rilevamento del layout lo legga
correttamente (regressione: le immagini ARM usano 400 byte a record, non 384).
"""
import datetime
import json
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "accessi.py"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPT.parent))
import casodb   # noqa: E402
import accessi  # noqa: E402  (per le prove in-process delle funzioni interne)

DIM_UTMP = 384
DIM_LASTLOG = 292

# 2020-03-01T08:00:00Z come epoch Unix
TS_LOGIN = int(datetime.datetime(2020, 3, 1, 8, 0, 0, tzinfo=datetime.timezone.utc).timestamp())
# 2020-03-02T09:30:00Z per lastlog
TS_LASTLOG = int(datetime.datetime(2020, 3, 2, 9, 30, 0, tzinfo=datetime.timezone.utc).timestamp())


def rec_utmp(ut_type, pid=0, line="", user="", host="", tv_sec=0, tv_usec=0, ip=b""):
    b = bytearray(DIM_UTMP)
    struct.pack_into("<i", b, 0, ut_type)
    struct.pack_into("<i", b, 4, pid)
    lb = line.encode()[:31]
    b[8:8 + len(lb)] = lb
    ub = user.encode()[:31]
    b[44:44 + len(ub)] = ub
    hb = host.encode()[:255]
    b[76:76 + len(hb)] = hb
    struct.pack_into("<I", b, 340, tv_sec & 0xFFFFFFFF)
    struct.pack_into("<I", b, 344, tv_usec)
    b[348:348 + len(ip)] = ip
    return bytes(b)


def rec_utmp400(ut_type, pid=0, line="", user="", host="", tv_sec=0, tv_usec=0, ip=b""):
    """Record utmp nel layout LP64/aarch64 (400 byte): tv_sec a offset 344, addr a 360."""
    b = bytearray(400)
    struct.pack_into("<i", b, 0, ut_type)
    struct.pack_into("<i", b, 4, pid)
    lb = line.encode()[:31]
    b[8:8 + len(lb)] = lb
    ub = user.encode()[:31]
    b[44:44 + len(ub)] = ub
    hb = host.encode()[:255]
    b[76:76 + len(hb)] = hb
    struct.pack_into("<I", b, 344, tv_sec & 0xFFFFFFFF)
    struct.pack_into("<I", b, 352, tv_usec)
    b[360:360 + len(ip)] = ip
    return bytes(b)


def rec_lastlog(ll_time=0, line="", host=""):
    b = bytearray(DIM_LASTLOG)
    struct.pack_into("<I", b, 0, ll_time & 0xFFFFFFFF)
    lb = line.encode()[:31]
    b[4:4 + len(lb)] = lb
    hb = host.encode()[:255]
    b[36:36 + len(hb)] = hb
    return bytes(b)


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        log = base / "ing" / "var" / "log"
        log.mkdir(parents=True)
        # wtmp: EMPTY (saltato) + BOOT_TIME + USER_PROCESS(mario) + DEAD_PROCESS = 3 hit
        # + coda di 10 byte non allineata -> avviso
        wtmp = (
            rec_utmp(0)                                                      # EMPTY: saltato
            + rec_utmp(2, pid=0, line="~", user="reboot", tv_sec=TS_LOGIN - 60)  # BOOT_TIME
            + rec_utmp(7, pid=1234, line="pts/0", user="mario", host="192.0.2.50",
                       tv_sec=TS_LOGIN, ip=socket.inet_aton("192.0.2.50"))   # USER_PROCESS
            + rec_utmp(8, pid=1234, line="pts/0", user="mario", tv_sec=TS_LOGIN + 3600)  # DEAD_PROCESS
            + b"\x00" * 10                                                   # coda non allineata
        )
        (log / "wtmp").write_bytes(wtmp)
        # btmp: un USER_PROCESS "root" da 192.0.2.66 -> esito fallito
        btmp = rec_utmp(7, pid=4321, line="ssh:notty", user="root", host="192.0.2.66",
                        tv_sec=TS_LOGIN, ip=socket.inet_aton("192.0.2.66"))
        (log / "btmp").write_bytes(btmp)
        # lastlog: slot 0 e 1 a zero, slot 2 valido -> un solo hit, UID 2
        lastlog = (rec_lastlog() + rec_lastlog()
                   + rec_lastlog(ll_time=TS_LASTLOG, line="pts/1", host="192.0.2.77"))
        (log / "lastlog").write_bytes(lastlog)

    def test_accessi_e_rilancio(self):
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
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)
                esiti.append(json.loads(righe[-1]))
            # 3 (wtmp) + 1 (btmp) + 1 (lastlog) = 5 hit, uguali sui due giri
            self.assertEqual([e["n_hit"] for e in esiti], [5, 5])
            self.assertEqual(esiti[-1]["stato"], "riuscita")
            self.assertEqual(esiti[-1]["hit_per_tipo"], {"Accessi al sistema": 5})
            self.assertGreaterEqual(esiti[-1]["n_avvisi"], 1)       # coda non allineata

            caso = casodb.apri(base / "caso", sola_lettura=True)
            hit = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Accessi al sistema",))]
            self.assertEqual(len(hit), 5)

            # --- login di mario da wtmp
            login = [h for h in hit if h.get("User Name") == "mario" and "USER_PROCESS" in h["Tipo evento"]]
            self.assertEqual(len(login), 1)
            m = login[0]
            self.assertEqual(m["Esito"], "riuscito")
            self.assertEqual(m["Terminale"], "pts/0")
            self.assertEqual(m["Host remoto"], "192.0.2.50")
            self.assertEqual(m["Indirizzo IP"], "192.0.2.50")
            self.assertEqual(m["PID"], 1234)
            self.assertTrue(m["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-01T08:00:00"),
                            m["Data/ora - UTC (yyyy-mm-dd)"])

            # --- BOOT_TIME presente, DEAD_PROCESS presente, EMPTY saltato
            tipi = [h["Tipo evento"] for h in hit]
            self.assertTrue(any("BOOT_TIME" in t for t in tipi), tipi)
            self.assertTrue(any("DEAD_PROCESS" in t for t in tipi), tipi)
            self.assertFalse(any("EMPTY" in t for t in tipi), tipi)

            # --- tentativo fallito da btmp
            falliti = [h for h in hit if h.get("Esito") == "fallito"]
            self.assertEqual(len(falliti), 1)
            f = falliti[0]
            self.assertEqual(f["Tipo evento"], "tentativo di accesso fallito")
            self.assertEqual(f["User Name"], "root")
            self.assertEqual(f["Host remoto"], "192.0.2.66")
            self.assertEqual(f["Indirizzo IP"], "192.0.2.66")

            # --- lastlog: un solo hit, UID 2, nessun esito
            last = [h for h in hit if h["Tipo evento"] == "ultimo accesso (lastlog)"]
            self.assertEqual(len(last), 1)
            l = last[0]
            self.assertEqual(l["UID"], 2)
            self.assertEqual(l["Terminale"], "pts/1")
            self.assertEqual(l["Host remoto"], "192.0.2.77")
            self.assertNotIn("Esito", l)
            self.assertNotIn("User Name", l)
            self.assertTrue(l["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-02T09:30:00"),
                            l["Data/ora - UTC (yyyy-mm-dd)"])
            caso.chiudi()

    def test_layout_aarch64_400(self):
        """wtmp nel layout da 400 byte: il rilevamento deve sceglierlo e leggere la data giusta."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            log = base / "ing" / "var" / "log"
            log.mkdir(parents=True)
            # 800 byte = multiplo di 400 ma non di 384: solo il layout a 400 allinea i record
            wtmp = (rec_utmp400(2, line="~", user="reboot", tv_sec=TS_LOGIN - 60)
                    + rec_utmp400(7, pid=777, line="pts/0", user="mario", host="192.0.2.50",
                                  tv_sec=TS_LOGIN, ip=socket.inet_aton("192.0.2.50")))
            (log / "wtmp").write_bytes(wtmp)
            p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            esito = json.loads([r for r in p.stdout.splitlines() if r.startswith("{")][-1])
            self.assertEqual(esito["n_hit"], 2, esito)
            self.assertEqual(esito["n_avvisi"], 0, "800 byte è multiplo esatto di 400")
            caso = casodb.apri(base / "caso", sola_lettura=True)
            hit = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Accessi al sistema",))]
            caso.chiudi()
            login = [h for h in hit if h.get("User Name") == "mario"]
            self.assertEqual(len(login), 1, hit)
            self.assertEqual(login[0]["Terminale"], "pts/0")
            self.assertEqual(login[0]["Indirizzo IP"], "192.0.2.50")
            self.assertTrue(login[0]["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-01T08:00:00"),
                            login[0]["Data/ora - UTC (yyyy-mm-dd)"])


    def test_funzioni_interne(self):
        """Rami marginali delle funzioni di decodifica (prova diretta, dati sintetici)."""
        # IPv6 pieno: byte 4..16 non tutti zero -> inet_ntop AF_INET6
        v6 = bytes(range(1, 17))
        self.assertEqual(accessi._indirizzo_ip(v6), socket.inet_ntop(socket.AF_INET6, v6))
        # meno di 16 byte: riempito a destra; solo i primi 4 non-zero -> IPv4
        self.assertEqual(accessi._indirizzo_ip(b"\x0a\x00\x00\x01"), "10.0.0.1")
        # tutti zero -> None
        self.assertIsNone(accessi._indirizzo_ip(b"\x00" * 16))
        # inet_ntop che fallisce -> ripiego sull'esadecimale grezzo
        with unittest.mock.patch.object(accessi.socket, "inet_ntop", side_effect=OSError):
            self.assertEqual(accessi._indirizzo_ip(v6), v6.hex())
        # _rileva_utmp: un record con ut_type fuori 0..9 penalizza il layout
        bad = bytearray(DIM_UTMP)
        struct.pack_into("<i", bad, 0, 99)
        dim, otv = accessi._rileva_utmp(bytes(bad))
        self.assertIn((dim, otv), ((384, 340), (400, 344)))
        # _record_utmp su un record EMPTY -> None (da saltare)
        self.assertIsNone(accessi._record_utmp(rec_utmp(0), False, DIM_UTMP, 340))

    def test_elabora_rami_difensivi(self):
        """Rami difensivi di elabora() tramite patch in-process: info_sorgente che solleva
        (il nome ripiega sul file) e un record che solleva (errore per-record, non fatale)."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            log = base / "ing" / "var" / "log"
            log.mkdir(parents=True)
            wtmp = log / "wtmp"
            wtmp.write_bytes(rec_utmp(7, pid=5, line="pts/0", user="mario",
                                      tv_sec=TS_LOGIN, ip=socket.inet_aton("192.0.2.9")))

            class Args:
                copia_shadow = None

            # 1) info_sorgente che solleva -> except difensivo, il parser prosegue e produce l'hit
            caso = casodb.apri(base / "caso")
            es = caso.inizia_esecuzione(parser="accessi-linux", versione="1.1", ambito="A1", comando=["x"])
            with unittest.mock.patch.object(caso, "info_sorgente", side_effect=RuntimeError("boom")):
                with es:
                    accessi.elabora(caso, es, [wtmp], Args())
            n = caso.db.execute(
                "SELECT COUNT(*) FROM v_hit WHERE artefatto = 'Accessi al sistema'").fetchone()[0]
            self.assertEqual(n, 1)
            caso.chiudi()

            # 2) _record_utmp che solleva -> errore per-record registrato, esecuzione non fatale
            caso = casodb.apri(base / "caso")
            es = caso.inizia_esecuzione(parser="accessi-linux", versione="1.1", ambito="A2", comando=["x"])
            with unittest.mock.patch.object(accessi, "_record_utmp", side_effect=ValueError("rotto")):
                with es:
                    accessi.elabora(caso, es, [wtmp], Args())
            n_err = caso.db.execute("SELECT COUNT(*) FROM errore").fetchone()[0]
            self.assertGreaterEqual(n_err, 1)
            caso.chiudi()

    def test_file_illeggibile(self):
        """File degli accessi illeggibile (link simbolico pendente) -> errore registrato, non fatale."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            log = base / "ing" / "var" / "log"
            log.mkdir(parents=True)
            (log / "wtmp").symlink_to(base / "non_esiste" / "mai")   # dangling: read_bytes -> OSError
            p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            esito = json.loads([r for r in p.stdout.splitlines() if r.startswith("{")][-1])
            self.assertEqual(esito["n_hit"], 0)
            self.assertGreaterEqual(esito["n_errori"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
