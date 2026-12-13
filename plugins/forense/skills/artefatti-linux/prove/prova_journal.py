# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser journal-systemd.

    uv run plugins/forense/skills/artefatti-linux/prove/prova_journal.py

Il formato del journal è troppo intricato per riprodurre un file reale (compressione, tabelle
hash, sigilli): qui si costruisce in byte un journal MINIMO ma valido (layout classico, non
compresso) con una voce buona e un offset di voce rotto, e si prova il decoder LZ4 su un blocco
costruito a mano. La correttezza sul formato reale (compact, LZ4, ZSTD) è verificata a parte su
un file `.journal` reale tenuto fuori dal repository.
"""
import contextlib
import datetime as dt
import io
import json
import lzma
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "journal.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402
import parser_comune   # noqa: E402
sys.path.insert(0, str(SCRIPT.parent))
import journal as J   # noqa: E402

REALTIME_US = int(dt.datetime(2020, 3, 1, 8, 0, 0, tzinfo=dt.timezone.utc).timestamp() * 1_000_000)


def _obj(tipo: int, corpo: bytes, flag: int = 0) -> bytes:
    """Un oggetto del journal: ObjectHeader (16) + corpo, con dimensione e allineamento a 8."""
    size = 16 + len(corpo)
    testa = struct.pack("<BB6xQ", tipo, flag, size)
    blob = testa + corpo
    if len(blob) % 8:
        blob += bytes(8 - len(blob) % 8)
    return blob


def _data(payload: bytes) -> bytes:
    # corpo DATA non-compact: 6 campi le64 (48) + payload
    return _obj(J.TIPO_DATA, bytes(48) + payload)


def costruisci_journal() -> bytes:
    H = 256
    buf = bytearray(H)
    pezzi = []
    off = {}
    pos = H

    def aggiungi(nome, blob):
        nonlocal pos
        off[nome] = pos
        pezzi.append(blob)
        pos += len(blob)

    aggiungi("d_msg", _data(b"MESSAGE=ciao mondo"))
    aggiungi("d_pri", _data(b"PRIORITY=6"))
    aggiungi("d_unit", _data(b"_SYSTEMD_UNIT=ssh.service"))
    aggiungi("d_pid", _data(b"_PID=4242"))
    # ENTRY: seqnum, realtime, monotonic, boot_id(16), xor_hash, poi 4 item da 16 byte (offset+hash)
    testa_entry = struct.pack("<QQQ16sQ", 1, REALTIME_US, 0, bytes(16), 0)
    item = b"".join(struct.pack("<QQ", off[n], 0) for n in ("d_msg", "d_pri", "d_unit", "d_pid"))
    aggiungi("entry", _obj(J.TIPO_ENTRY, testa_entry + item))
    # ENTRY_ARRAY: next(le64)=0, poi due item le64: la voce buona e un offset rotto
    ea_corpo = struct.pack("<Q", 0) + struct.pack("<QQ", off["entry"], 0x7FFFFFFF)
    aggiungi("ea", _obj(J.TIPO_ENTRY_ARRAY, ea_corpo))

    buf[0:8] = J.FIRMA
    struct.pack_into("<I", buf, 12, 0)             # incompatible_flags = 0 (classico, non compresso)
    struct.pack_into("<Q", buf, 88, H)             # header_size
    struct.pack_into("<Q", buf, 152, 1)            # n_entries
    struct.pack_into("<Q", buf, 176, off["ea"])    # entry_array_offset
    return bytes(buf) + b"".join(pezzi)


class ProvaLz4(unittest.TestCase):
    def test_blocco_solo_letterali(self):
        dati = b"journald test payload"
        blocco = struct.pack("<Q", len(dati))
        resto = dati
        tok = bytearray()
        # token: lunghezza letterali (con estensione se >=15), nessun match
        n = len(resto)
        if n < 15:
            tok.append(n << 4)
        else:
            tok.append(0xF0)
            r = n - 15
            while r >= 255:
                tok.append(255); r -= 255
            tok.append(r)
        blocco += bytes(tok) + resto
        self.assertEqual(J.decomprimi_lz4(blocco), dati)


class ProvaJournal(unittest.TestCase):
    def test_voce_buona_e_offset_rotto(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            jd = base / "ing" / "var" / "log" / "journal" / "ABC123"
            jd.mkdir(parents=True)
            (jd / "system.journal").write_bytes(costruisci_journal())
            esiti = []
            for _ in range(2):
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)
                esiti.append(json.loads(righe[-1]))
            self.assertEqual([e["n_hit"] for e in esiti], [1, 1])      # 1 voce buona, nessun doppione
            self.assertEqual(esiti[-1]["n_errori"], 1)                 # 1 offset rotto
            caso = casodb.apri(base / "caso", sola_lettura=True)
            r = [json.loads(x[0]) for x in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto='Journal di systemd' ORDER BY hit_id")]
            self.assertEqual(len(r), 1)
            v = r[0]
            self.assertEqual(v["Messaggio"], "ciao mondo")
            self.assertEqual(v["Priorità"], 6)
            self.assertEqual(v["Unità"], "ssh.service")
            self.assertEqual(v["PID"], 4242)
            self.assertTrue(v["Data/ora - UTC (yyyy-mm-dd)"].startswith("2020-03-01T08:00:00"))
            caso.chiudi()


# --------------------------------------------------------------------------------------
# Input sintetici aggiuntivi per esercitare i rami meno battuti del parser.
# Niente dati reali: host/campi di fantasia, byte costruiti a mano.
# --------------------------------------------------------------------------------------

def _data_flag(payload: bytes, flag: int = 0) -> bytes:
    """Un oggetto DATA non-compact (6 campi le64 = 48 byte) con un flag di compressione."""
    return _obj(J.TIPO_DATA, bytes(48) + payload, flag)


def _entry(realtime: int, data_off) -> bytes:
    testa = struct.pack("<QQQ16sQ", 1, realtime, 0, bytes(16), 0)
    item = b"".join(struct.pack("<QQ", o, 0) for o in data_off)
    return _obj(J.TIPO_ENTRY, testa + item)


def _ea(entry_off, nxt: int = 0) -> bytes:
    corpo = struct.pack("<Q", nxt) + b"".join(struct.pack("<Q", o) for o in entry_off)
    return _obj(J.TIPO_ENTRY_ARRAY, corpo)


def _monta(objs, inc: int = 0, n_entries: int = 1, ea_nome=None, ea_raw: int = 0):
    """Un file journal minimo: header (256) + gli oggetti dati. Ritorna (byte, mappa_offset)."""
    H = 256
    off = {}
    pos = H
    pezzi = []
    for nome, blob in objs:
        off[nome] = pos
        pezzi.append(blob)
        pos += len(blob)
    buf = bytearray(H)
    buf[0:8] = J.FIRMA
    struct.pack_into("<I", buf, 12, inc)
    struct.pack_into("<Q", buf, 88, H)
    struct.pack_into("<Q", buf, 152, n_entries)
    struct.pack_into("<Q", buf, 176, off[ea_nome] if ea_nome else ea_raw)
    return bytes(buf) + b"".join(pezzi), off


def _assembla(spec_datas, inc: int = 0) -> bytes:
    """Un journal con una ENTRY buona che punta a tutte le DATA date (payload, flag) + la sua ENTRY_ARRAY."""
    H = 256
    pos = H
    pezzi = []
    data_off = []
    for payload, flag in spec_datas:
        blob = _data_flag(payload, flag)
        data_off.append(pos)
        pezzi.append(blob)
        pos += len(blob)
    entry = _entry(REALTIME_US, data_off)
    entry_off = pos
    pezzi.append(entry)
    pos += len(entry)
    ea = _ea([entry_off])
    ea_off = pos
    pezzi.append(ea)
    buf = bytearray(H)
    buf[0:8] = J.FIRMA
    struct.pack_into("<I", buf, 12, inc)
    struct.pack_into("<Q", buf, 88, H)
    struct.pack_into("<Q", buf, 152, 1)
    struct.pack_into("<Q", buf, 176, ea_off)
    return bytes(buf) + b"".join(pezzi)


def _lz4_letterali(dati: bytes) -> bytes:
    """Blocco LZ4 (stile systemd: 8 byte di dimensione + blocco) di soli letterali."""
    out = struct.pack("<Q", len(dati))
    n = len(dati)
    tok = bytearray()
    if n < 15:
        tok.append(n << 4)
    else:
        tok.append(0xF0)
        r = n - 15
        while r >= 255:
            tok.append(255)
            r -= 255
        tok.append(r)
    return out + bytes(tok) + dati


def _esegui(journal_bytes: bytes):
    """Lancia il parser in-process su un journal sintetico; ritorna (codice, riepilogo)."""
    d = tempfile.mkdtemp()
    base = Path(d)
    casodb.apri(base / "caso", crea=True).chiudi()
    jd = base / "ing" / "var" / "log" / "journal" / "ABC123"
    jd.mkdir(parents=True)
    (jd / "system.journal").write_bytes(journal_bytes)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        codice = parser_comune.avvia(str(SCRIPT), J.elabora, versione=J.VERSIONE,
                                     argv=["--caso", str(base / "caso"), "--ingresso", str(base / "ing")])
    righe = [r for r in buf.getvalue().splitlines() if r.startswith("{")]
    return codice, json.loads(righe[-1])


class ProvaLz4Rami(unittest.TestCase):
    def test_blocco_troppo_corto(self):
        self.assertEqual(J.decomprimi_lz4(b"abc"), b"")          # < 8 byte: niente intestazione

    def test_match_sovrapposto(self):
        # "ABC" + match (offset 3, lunghezza 6) che si sovrappone all'uscita -> "ABCABCABC"
        blocco = struct.pack("<Q", 9) + b"\x32ABC\x03\x00"
        self.assertEqual(J.decomprimi_lz4(blocco), b"ABCABCABC")

    def test_match_lunghezza_estesa(self):
        # "A" + match (offset 1, lunghezza 19 via estensione) -> "A"*20
        blocco = struct.pack("<Q", 20) + b"\x1FA\x01\x00\x00"
        self.assertEqual(J.decomprimi_lz4(blocco), b"A" * 20)

    def test_match_offset_zero_interrompe(self):
        # offset 0 non è valido: il decoder si ferma e rende i soli letterali già scritti
        blocco = struct.pack("<Q", 1) + b"\x10A\x00\x00"
        self.assertEqual(J.decomprimi_lz4(blocco), b"A")


class ProvaJournalBasso(unittest.TestCase):
    def test_firma_assente(self):
        with self.assertRaises(ValueError):
            J.Journal(b"X" * 256)

    def test_oggetto_dimensione_non_valida(self):
        bad = struct.pack("<BB6xQ", J.TIPO_DATA, 0, 4)           # size = 4 (< 16)
        dati, off = _monta([("bad", bad)])
        j = J.Journal(dati)
        with self.assertRaises(ValueError):
            j._oggetto(off["bad"])

    def test_ea_offset_fuori_dal_file(self):
        dati, _ = _monta([], ea_raw=0x7FFFFFFF)
        j = J.Journal(dati)
        self.assertEqual(list(j.offset_entry()), [])            # _oggetto solleva -> return

    def test_ea_tipo_errato(self):
        dati, off = _monta([("d", _data(b"X=1"))], ea_nome="d")  # l'EA punta a una DATA
        j = J.Journal(dati)
        self.assertEqual(list(j.offset_entry()), [])

    def test_ea_item_zero_saltato(self):
        dati, off = _monta([("ea", _ea([0, 999]))], ea_nome="ea", n_entries=2)
        j = J.Journal(dati)
        self.assertEqual(list(j.offset_entry()), [999])         # l'item 0 viene saltato

    def test_leggi_entry_tipo_errato(self):
        dati, off = _monta([("d", _data(b"X=1"))])
        j = J.Journal(dati)
        with self.assertRaises(ValueError):
            j.leggi_entry(off["d"])                             # è una DATA, non una ENTRY

    def test_payload_data_tipo_errato(self):
        dati, off = _monta([("e", _entry(REALTIME_US, []))])
        j = J.Journal(dati)
        with self.assertRaises(ValueError):
            j.payload_data(off["e"])                            # è una ENTRY, non una DATA

    def test_payload_data_oggetto_corto(self):
        dati, off = _monta([("d", _obj(J.TIPO_DATA, bytes(8)))])  # corpo < intestazione DATA
        j = J.Journal(dati)
        self.assertEqual(j.payload_data(off["d"]), b"")

    def test_payload_data_zstd_saltato(self):
        dati, off = _monta([("d", _data_flag(b"blobcompresso", J.OBJ_ZSTD))])
        j = J.Journal(dati)
        self.assertIsNone(j.payload_data(off["d"]))
        self.assertEqual(j.zstd_saltati, 1)

    def test_payload_data_xz(self):
        grezzo = lzma.compress(b"MESSAGE=registro xz")
        dati, off = _monta([("d", _data_flag(grezzo, J.OBJ_XZ))])
        j = J.Journal(dati)
        self.assertEqual(j.payload_data(off["d"]), b"MESSAGE=registro xz")

    def test_payload_data_xz_ripiego_alone(self):
        # AUTO decodifica anche .lzma, quindi il ripiego FORMAT_ALONE è di fatto morto sui
        # flussi validi: lo si forza qui sostituendo lzma.decompress per battere quel ramo.
        dati, off = _monta([("d", _data_flag(b"qualcosa", J.OBJ_XZ))])
        j = J.Journal(dati)

        def finto(grezzo, *a, **k):
            if k.get("format") == lzma.FORMAT_ALONE:
                return b"MESSAGE=ripiego"
            raise lzma.LZMAError("forzato")

        with mock.patch.object(J.lzma, "decompress", side_effect=finto):
            self.assertEqual(j.payload_data(off["d"]), b"MESSAGE=ripiego")

    def test_payload_data_lz4(self):
        grezzo = _lz4_letterali(b"MESSAGE=registro lz4")
        dati, off = _monta([("d", _data_flag(grezzo, J.OBJ_LZ4))])
        j = J.Journal(dati)
        self.assertEqual(j.payload_data(off["d"]), b"MESSAGE=registro lz4")


class ProvaCampiDaEntry(unittest.TestCase):
    def test_payload_saltati_e_chiave_ignota(self):
        # tre DATA: una ZSTD (payload None), una senza '=', una con chiave non mappata
        dati = _assembla([(b"zstd", J.OBJ_ZSTD), (b"NOEQUALS", 0), (b"FOO=bar", 0)])
        j = J.Journal(dati)
        off = list(j.offset_entry())[0]
        valori, rt = J._campi_da_entry(j, off)
        self.assertEqual(rt, REALTIME_US)
        self.assertEqual(set(valori), {"Data/ora - UTC (yyyy-mm-dd)"})   # nessun altro campo


class ProvaElabora(unittest.TestCase):
    def test_file_illeggibile(self):
        codice, r = _esegui(b"non-un-journal" * 20)             # firma assente
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 0)
        self.assertGreaterEqual(r["n_errori"], 1)

    def test_troppe_voci_rotte(self):
        d = _data(b"FOO=bar")                                   # oggetto valido ma non ENTRY
        ea = _ea([256] * 21)                                    # 21 voci che punteranno alla DATA
        dati, _ = _monta([("d", d), ("ea", ea)], ea_nome="ea", n_entries=21)
        codice, r = _esegui(dati)
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 0)
        self.assertEqual(r["n_errori"], 20)                     # registrate solo le prime 20
        self.assertGreaterEqual(r["n_avvisi"], 1)               # avviso: >20 voci rotte

    def test_avviso_zstd(self):
        dati = _assembla([(b"MESSAGE=ciao", 0), (b"PRIORITY=6", 0), (b"messaggiolungo", J.OBJ_ZSTD)])
        codice, r = _esegui(dati)
        self.assertEqual(codice, 0)
        self.assertEqual(r["n_hit"], 1)                         # la voce resta, coi campi brevi
        self.assertGreaterEqual(r["n_avvisi"], 1)               # avviso: payload ZSTD saltato


if __name__ == "__main__":
    unittest.main(verbosity=2)
