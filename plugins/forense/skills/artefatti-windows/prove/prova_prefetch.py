# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser Prefetch con file .pf sintetici (costruiti qui, nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_prefetch.py

Costruisce file Prefetch non compressi nei formati 30 (Windows 10) e 23 (Windows 7),
più un file rotto, crea un caso temporaneo, lancia il parser dalla riga di comando
(`uv run prefetch.py --caso ... --ingresso ...`) e controlla hit, campi ed errori.
È anche il modello per le prove degli altri parser: dati inventati, caso temporaneo,
parser lanciato come lo lancerebbe l'orchestratore, controlli sul database.
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

PARSER = PLUGIN / "skills" / "artefatti-windows" / "scripts" / "prefetch.py"
VOLUME = "\\VOLUME{01d5c0a8b4a3c2e0-12345678}"
FT_2020 = 132223104000000000            # 2020-01-01T00:00:00Z in FILETIME
MINUTO = 600_000_000


def u16(s: str) -> bytes:
    return s.encode("utf-16-le")


def hash_percorso(percorso: str) -> int:
    """Stesso calcolo del parser, riscritto qui per non dipendere dal codice in prova."""
    b = percorso.upper().encode("utf-16-le")
    v, i = 314159, 0
    while i + 8 < len(b):
        c = b[i + 1] * 37
        for k in (2, 3, 4, 5, 6):
            c = (c + b[i + k]) * 37
        c += b[i] * 442596621 + b[i + 7]
        v = (c - 803794207 * v) & 0xFFFFFFFF
        i += 8
    while i < len(b):
        v = (37 * v + b[i]) & 0xFFFFFFFF
        i += 1
    return v


def crea_pf(versione: int, eseguibile: str, hash_pf: int, conteggio: int, esecuzioni: list[int], file: list[str],
            seriale: int = 0x12345678, volume_creato: int = FT_2020 - 1000 * MINUTO) -> bytes:
    """Un file Prefetch non compresso (firma SCCA) nel formato 17, 23, 26 o 30, con un volume."""
    dim_info = {17: 68, 23: 156, 26: 224, 30: 220}[versione]
    inizio_metriche = 84 + dim_info
    nomi, posizioni = b"", []
    for f in file:
        posizioni.append((len(nomi), len(f)))
        nomi += u16(f) + b"\0\0"
    metriche = b""
    for i, (o, n) in enumerate(posizioni):
        if versione == 17:
            metriche += struct.pack("<IIIII", 0, 0, o, n, 0)
        else:
            metriche += struct.pack("<IIIIIIQ", 0, 0, 0, o, n, 0x200, (1 << 48) | (1000 + i))
    inizio_tracce = inizio_metriche + len(metriche)
    tracce = struct.pack("<IBBH", 0, 1, 1, 1) if versione == 30 else struct.pack("<IIBBH", 0xFFFFFFFF, 0, 1, 1, 1)
    inizio_nomi = inizio_tracce + len(tracce)
    inizio_volumi = inizio_nomi + len(nomi)
    inizio_volumi += (-inizio_volumi) % 8
    dim_volume = {17: 40, 23: 104, 26: 104, 30: 96}[versione]
    percorso = u16(VOLUME) + b"\0\0"
    o_rif = dim_volume + len(percorso)
    o_rif += (-o_rif) % 8
    rif = struct.pack("<II", 3, len(file)) + b"".join(struct.pack("<Q", (1 << 48) | (1000 + i)) for i in range(len(file)))
    cartelle = [VOLUME + "\\WINDOWS", VOLUME + "\\WINDOWS\\SYSTEM32"]
    blocco_cartelle = b"".join(struct.pack("<H", len(c)) + u16(c) + b"\0\0" for c in cartelle)
    testa_volume = struct.pack("<IIQIIIII", dim_volume, len(VOLUME), volume_creato, seriale, o_rif, len(rif),
                               o_rif + len(rif), len(cartelle))
    testa_volume += bytes(dim_volume - len(testa_volume))
    volumi = testa_volume + percorso + bytes(o_rif - dim_volume - len(percorso)) + rif + blocco_cartelle
    info = struct.pack("<9I", inizio_metriche, len(file), inizio_tracce, 1, inizio_nomi, len(nomi), inizio_volumi, 1, len(volumi))
    tempi = list(esecuzioni) + [0] * 8
    if versione == 17:
        info += struct.pack("<Q", tempi[0]) + bytes(16) + struct.pack("<I", conteggio) + bytes(4)
    elif versione == 23:
        info += bytes(8) + struct.pack("<Q", tempi[0]) + bytes(16) + struct.pack("<I", conteggio) + bytes(84)
    elif versione == 26:
        info += bytes(8) + struct.pack("<8Q", *tempi[:8]) + bytes(16) + struct.pack("<I", conteggio) + bytes(96)
    else:
        info += bytes(8) + struct.pack("<8Q", *tempi[:8]) + bytes(16) + struct.pack("<I", conteggio) + bytes(92)
    assert len(info) == dim_info
    corpo = info + metriche + tracce + nomi
    corpo += bytes(inizio_volumi - 84 - len(corpo)) + volumi
    nome = u16(eseguibile)[:58]
    nome += bytes(60 - len(nome))
    return struct.pack("<I4sII", versione, b"SCCA", 0x11, 84 + len(corpo)) + nome + struct.pack("<II", hash_pf, 0) + corpo


class ProvaPrefetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.cartella_caso = base / "caso"
        cls.ingresso = base / "ingresso" / "Windows" / "Prefetch"
        cls.ingresso.mkdir(parents=True)
        casodb.apri(cls.cartella_caso, crea=True).chiudi()
        # 1) formato 30, otto esecuzioni, due file con il nome del programma: quello giusto si riconosce dall'hash
        vero = VOLUME + "\\WINDOWS\\SYSTEM32\\CALC.EXE"
        cls.hash_calc = hash_percorso("\\DEVICE\\HARDDISKVOLUME2\\WINDOWS\\SYSTEM32\\CALC.EXE")
        (cls.ingresso / f"CALC.EXE-{cls.hash_calc:08X}.pf").write_bytes(crea_pf(
            30, "CALC.EXE", cls.hash_calc, 12, [FT_2020 + i * MINUTO for i in range(8, 0, -1)],
            [VOLUME + "\\USERS\\MARIO\\DOWNLOADS\\CALC.EXE", VOLUME + "\\WINDOWS\\SYSTEM32\\NTDLL.DLL", vero]))
        # 2) formato 23 (Windows 7): una sola data, nessun file con il nome del programma
        (cls.ingresso / "VECCHIO.EXE-0000ABCD.pf").write_bytes(crea_pf(
            23, "VECCHIO.EXE", 0xABCD, 3, [FT_2020 + 5 * MINUTO], [VOLUME + "\\WINDOWS\\SYSTEM32\\KERNEL32.DLL"]))
        # 3) formato 30 mai eseguito con data: data a zero -> niente data, un avviso
        (cls.ingresso / "SENZADATA.EXE-00000001.pf").write_bytes(crea_pf(
            30, "SENZADATA.EXE", 1, 0, [], [VOLUME + "\\PROGRAMMI\\SENZADATA.EXE"]))
        # 4) file rotto: deve finire nella tabella errori senza fermare il parser
        (cls.ingresso / "ROTTO.EXE-FFFFFFFF.pf").write_bytes(b"SCCA questo non e' un prefetch" * 10)
        # 5) un file che non c'entra: non deve essere letto
        (cls.ingresso / "leggimi.txt").write_text("non sono un prefetch", encoding="utf-8")
        cls.esito = subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(cls.cartella_caso),
                                    "--ingresso", str(base / "ingresso"), "--ambito", "prova"],
                                   capture_output=True, text=True, timeout=600)
        cls.caso = casodb.apri(cls.cartella_caso, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def campi(self, nome_programma: str) -> dict:
        r = self.caso.db.execute("SELECT campi FROM v_hit WHERE json_extract(campi, '$.\"Application Name\"') = ?",
                                 (nome_programma,)).fetchone()
        self.assertIsNotNone(r, f"nessun hit per {nome_programma}")
        return json.loads(r[0])

    def test_riepilogo_json(self):
        self.assertEqual(self.esito.returncode, 0, self.esito.stderr)
        r = json.loads(self.esito.stdout.strip().splitlines()[-1])
        self.assertEqual((r["parser"], r["ambito"], r["stato"]), ("prefetch", "prova", "riuscita"))
        self.assertEqual((r["n_ingressi"], r["n_hit"], r["n_errori"], r["n_avvisi"]), (4, 3, 1, 1))
        self.assertEqual(r["hit_per_tipo"], {"Prefetch Files - Windows 8/10/11": 2, "Prefetch Files - Windows XP/Vista/7": 1})

    def test_formato_30(self):
        c = self.campi("CALC.EXE")
        self.assertEqual(c["Application Run Count"], 12)
        self.assertEqual(c["File Hash"], f"{self.hash_calc:08X}")
        self.assertEqual(c["Application Path"], VOLUME + "\\WINDOWS\\SYSTEM32\\CALC.EXE")     # non il primo: quello che dà l'hash
        self.assertEqual(c["Percorso verificato con l'hash"], 1)
        self.assertEqual(c["Last Run Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:08:00.000000Z")
        self.assertEqual(c["8th Last Run Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:01:00.000000Z")
        self.assertEqual(c["Volume Name"], VOLUME)
        self.assertEqual(c["Volume Serial Number"], "12345678")
        self.assertEqual(c["Volume Created Date/Time - UTC (yyyy-mm-dd)"], "2019-12-31T07:20:00.000000Z")
        self.assertEqual(len(json.loads(c["File"])), 3)
        self.assertEqual(c["Versione del formato"], 30)
        self.assertNotIn("File Created Date/Time - UTC (yyyy-mm-dd)", c)       # file fuori da estratti/: nessuna data di file system

    def test_formato_23(self):
        c = self.campi("VECCHIO.EXE")
        self.assertEqual(c["Last Run Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:05:00.000000Z")
        self.assertNotIn("2nd Last Run Date/Time - UTC (yyyy-mm-dd)", c)
        self.assertNotIn("Application Path", c)
        tipo = self.caso.db.execute("SELECT artefatto FROM v_hit WHERE json_extract(campi, '$.\"Application Name\"') = 'VECCHIO.EXE'").fetchone()[0]
        self.assertEqual(tipo, "Prefetch Files - Windows XP/Vista/7")

    def test_data_assente_non_salvata(self):
        c = self.campi("SENZADATA.EXE")
        self.assertNotIn("Last Run Date/Time - UTC (yyyy-mm-dd)", c)
        avvisi = self.caso.db.execute("SELECT dove FROM v_errori WHERE livello = 'avviso'").fetchall()
        self.assertEqual([a[0] for a in avvisi], ["SENZADATA.EXE-00000001.pf"])

    def test_file_rotto_negli_errori(self):
        e = self.caso.db.execute("SELECT dove, messaggio, sorgente FROM v_errori WHERE livello = 'errore'").fetchall()
        self.assertEqual(len(e), 1)
        self.assertEqual(e[0]["dove"], "ROTTO.EXE-FFFFFFFF.pf")
        self.assertTrue(e[0]["sorgente"].endswith("ROTTO.EXE-FFFFFFFF.pf"))

    def test_timeline_ed_esecuzioni(self):
        n = self.caso.db.execute("SELECT count(*) FROM v_timeline WHERE artefatto LIKE 'Prefetch%' AND evento LIKE '%Run%'").fetchone()[0]
        self.assertEqual(n, 9)                                                   # 8 del formato 30 + 1 del formato 23
        r = self.caso.db.execute("SELECT ultima_esecuzione_utc, conteggio FROM v_esecuzioni WHERE programma = 'CALC.EXE'").fetchone()
        self.assertEqual(tuple(r), ("2020-01-01T00:08:00.000000Z", 12))

    def test_percorso_non_volume_e_ambiguo(self):
        """Percorso di programma non in forma \\VOLUME{...} (verifica diretta dell'hash) e nome ambiguo
        (più file caricati con lo stesso nome, nessuno che dà l'hash): avviso di incertezza."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso_dir = base / "caso"
            ing = base / "ingresso" / "Windows" / "Prefetch"
            ing.mkdir(parents=True)
            casodb.apri(caso_dir, crea=True).chiudi()
            # 1) un solo file caricato, percorso \DEVICE\... (non \VOLUME{): l'hash si verifica direttamente
            dev = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\DEV.EXE"
            h_dev = hash_percorso(dev)
            (ing / f"DEV.EXE-{h_dev:08X}.pf").write_bytes(crea_pf(30, "DEV.EXE", h_dev, 1, [FT_2020], [dev]))
            # 2) due file caricati con lo stesso nome, hash che non corrisponde a nessuno: ambiguo -> avviso
            (ing / "AMBIG.EXE-0000DEAD.pf").write_bytes(crea_pf(
                30, "AMBIG.EXE", 0xDEADBEEF, 2, [FT_2020],
                [VOLUME + "\\X\\AMBIG.EXE", VOLUME + "\\Y\\AMBIG.EXE"]))
            r = subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(caso_dir),
                                "--ingresso", str(base / "ingresso"), "--ambito", "nv"], capture_output=True, text=True, timeout=600)
            self.assertEqual(r.returncode, 0, r.stderr)
            caso = casodb.apri(caso_dir, sola_lettura=True)
            try:
                dev_hit = json.loads(caso.db.execute(
                    "SELECT campi FROM v_hit WHERE json_extract(campi, '$.\"Application Name\"') = 'DEV.EXE'").fetchone()[0])
                self.assertEqual(dev_hit["Application Path"], dev)
                self.assertEqual(dev_hit["Percorso verificato con l'hash"], 1)
                amb_hit = json.loads(caso.db.execute(
                    "SELECT campi FROM v_hit WHERE json_extract(campi, '$.\"Application Name\"') = 'AMBIG.EXE'").fetchone()[0])
                self.assertEqual(amb_hit["Percorso verificato con l'hash"], 0)
                n = caso.db.execute("SELECT count(*) FROM errore WHERE livello='avviso' AND dove='AMBIG.EXE-0000DEAD.pf'").fetchone()[0]
                self.assertEqual(n, 1)
            finally:
                caso.chiudi()

    def test_rilancio_senza_doppioni(self):
        self.caso.chiudi()
        r = subprocess.run(["uv", "run", "--quiet", str(PARSER), "--caso", str(self.cartella_caso),
                            "--ingresso", str(self.ingresso.parents[1]), "--ambito", "prova"], capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stderr)
        type(self).caso = casodb.apri(self.cartella_caso, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], 3)


if __name__ == "__main__":
    unittest.main(verbosity=1)
