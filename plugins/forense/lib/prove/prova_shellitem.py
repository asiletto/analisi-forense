# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove del decodificatore di shell item / IDList con byte sintetici (nessuna evidenza reale).

    uv run plugins/forense/lib/prove/prova_shellitem.py
    uv run plugins/forense/lib/prove/prova_shellitem.py -v ProvaDecodifica

I byte sono costruiti a mano seguendo il layout documentato dal codice di `shellitem.py`
(ogni elemento: lunghezza u16 + byte di tipo all'offset 2 + payload). Nessuna libreria esterna,
nessuna rete, nessun file su disco al di fuori delle temporanee di sistema. I formati e i GUID
sono inventati o pubblici; non si imita alcuno strumento di riferimento.
"""
import datetime as dt
import struct
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import shellitem  # noqa: E402


# ---------------------------------------------------------------------------
# Aiutanti per costruire byte sintetici
# ---------------------------------------------------------------------------
def fat(y, mo, d, h, mi, s):
    """(data, ora) FAT a 16 bit per la data/ora data (secondi pari)."""
    data = ((y - 1980) << 9) | (mo << 5) | d
    ora = (h << 11) | (mi << 5) | (s // 2)
    return data, ora


def guid_le(testo):
    return uuid.UUID(testo).bytes_le


def item(t, body):
    """Elemento shell: lunghezza u16 (lunghezza totale) + byte di tipo + body (da offset 3)."""
    raw = struct.pack("<H", 3 + len(body)) + bytes([t]) + bytes(body)
    return raw


def make_beef(ver, cre, acc, mft=None, seq=None, nome=None):
    """Blocco di estensione 0xBEEF0004 sintetico.

    Layout (dal codice di `blocco_beef0004`): [dim u16][ver u16][firma 04 00 ef be]
    [cre data/ora][acc data/ora]...[rif MFT a 20 se ver>=7]...[nome UTF-16 all'offset per versione].
    """
    off = {3: 20, 7: 38, 8: 42}.get(ver, 46)
    ext = bytearray(off if mft is None else max(off, 28))
    struct.pack_into("<H", ext, 2, ver)
    ext[4:8] = b"\x04\x00\xef\xbe"
    struct.pack_into("<H", ext, 8, cre[0])
    struct.pack_into("<H", ext, 10, cre[1])
    struct.pack_into("<H", ext, 12, acc[0])
    struct.pack_into("<H", ext, 14, acc[1])
    if mft is not None:
        ext[20:26] = int(mft).to_bytes(6, "little")
        struct.pack_into("<H", ext, 26, seq)
    if len(ext) < off:
        ext += bytes(off - len(ext))
    if nome:
        ext += nome.encode("utf-16-le") + b"\x00\x00"
    else:
        ext += b"\x00\x00"
    struct.pack_into("<H", ext, 0, len(ext))   # dim = dimensione del blocco
    return bytes(ext)


def file_entry(t, dimensione, mod, short, unicode_short=False, beef=b""):
    """Voce di file/cartella (classe 0x3x)."""
    raw = bytearray(14)
    raw[2] = t
    struct.pack_into("<I", raw, 4, dimensione)
    struct.pack_into("<H", raw, 8, mod[0])
    struct.pack_into("<H", raw, 10, mod[1])
    if short:
        raw += short.encode("utf-16-le") + b"\x00\x00" if unicode_short else short.encode("cp1252") + b"\x00"
    raw += beef
    struct.pack_into("<H", raw, 0, len(raw))
    return bytes(raw)


# ---------------------------------------------------------------------------
class ProvaPrimitive(unittest.TestCase):
    def test_u16_u32(self):
        self.assertEqual(shellitem.u16(b"\x34\x12"), 0x1234)
        self.assertEqual(shellitem.u32(b"\x00\x01\x00\x00", 0), 0x100)
        self.assertEqual(shellitem.u16(b"\xff\xff\x01\x00", 2), 1)

    def test_guid_testo(self):
        g = "20d04fe0-3aea-1069-a2d8-08002b30309d"
        self.assertEqual(shellitem.guid_testo(guid_le(g)), g)

    def test_fat_a_datetime(self):
        data, ora = fat(2021, 6, 15, 10, 30, 20)
        self.assertEqual(shellitem.fat_a_datetime(data, ora), dt.datetime(2021, 6, 15, 10, 30, 20))
        self.assertIsNone(shellitem.fat_a_datetime(0, 0))          # data nulla
        # mese 0 e giorno 0 -> ValueError intercettato -> None
        self.assertIsNone(shellitem.fat_a_datetime((41 << 9) | (0 << 5) | 0, 0))

    def test_stringhe(self):
        self.assertEqual(shellitem._stringa_unicode("ciao\x00resto".encode("utf-16-le"), 0), "ciao")
        self.assertEqual(shellitem._stringa_ansi(b"pippo\x00resto", 0), "pippo")
        self.assertEqual(shellitem._stringa_ansi(b"senza terminatore", 0), "senza terminatore")  # find < 0


class ProvaBeef(unittest.TestCase):
    def test_versione_8_con_mft_e_nome(self):
        cre = fat(2020, 1, 2, 3, 4, 8)
        acc = fat(2022, 12, 31, 23, 58, 0)
        blk = make_beef(8, cre, acc, mft=12345, seq=7, nome="Relazione finale.docx")
        r = shellitem.blocco_beef0004(b"\x00\x00\x00\x00" + blk)
        self.assertEqual(r["versione"], 8)
        self.assertEqual(r["creazione"], dt.datetime(2020, 1, 2, 3, 4, 8))
        self.assertEqual(r["accesso"], dt.datetime(2022, 12, 31, 23, 58, 0))
        self.assertEqual(r["mft"], 12345)
        self.assertEqual(r["sequenza"], 7)
        self.assertEqual(r["nome_lungo"], "Relazione finale.docx")

    def test_versione_3_senza_mft(self):
        cre = fat(2019, 5, 5, 1, 2, 4)
        r = shellitem.blocco_beef0004(b"\x00\x00\x00\x00" + make_beef(3, cre, (0, 0), nome="breve"))
        self.assertEqual(r["versione"], 3)
        self.assertNotIn("mft", r)
        self.assertEqual(r["nome_lungo"], "breve")
        self.assertIsNone(r["accesso"])

    def test_blocco_senza_nome(self):
        r = shellitem.blocco_beef0004(b"\x00\x00\x00\x00" + make_beef(8, (0, 0), (0, 0)))
        self.assertNotIn("nome_lungo", r)

    def test_blocco_corto_senza_nome(self):
        # ver 9 (off 46) ma blocco di soli 16 byte: niente MFT, niente nome
        ext = bytearray(16)
        struct.pack_into("<H", ext, 2, 9)
        ext[4:8] = b"\x04\x00\xef\xbe"
        struct.pack_into("<H", ext, 0, 16)
        r = shellitem.blocco_beef0004(b"\x00\x00\x00\x00" + bytes(ext))
        self.assertEqual(r["versione"], 9)
        self.assertNotIn("mft", r)
        self.assertNotIn("nome_lungo", r)

    def test_nessuna_firma(self):
        self.assertIsNone(shellitem.blocco_beef0004(b"niente di niente qui dentro"))

    def test_firma_troppo_presto(self):
        # firma all'offset 0: i < 4, si cerca oltre, non trova altro -> None
        self.assertIsNone(shellitem.blocco_beef0004(b"\x04\x00\xef\xbe" + bytes(40)))

    def test_firma_invalida_poi_valida(self):
        cre = fat(2020, 7, 1, 8, 0, 0)
        buona = make_beef(8, cre, (0, 0), mft=9, seq=1, nome="dopo")
        # blocco con versione impossibile prima di uno valido: il primo si scarta, si riprende
        cattivo = bytearray(buona)
        struct.pack_into("<H", cattivo, 2, 99)            # versione 99 non valida
        raw = b"\x00\x00\x00\x00" + bytes(cattivo) + b"\x00\x00" + b"\x00\x00\x00\x00" + buona
        r = shellitem.blocco_beef0004(raw)
        self.assertEqual(r["nome_lungo"], "dopo")


class ProvaDecodifica(unittest.TestCase):
    def test_vuoto(self):
        r = shellitem.decodifica(b"\x02\x00")
        self.assertEqual(r["tipo"], "vuoto")

    def test_radice_guid_noto(self):
        g = "20d04fe0-3aea-1069-a2d8-08002b30309d"
        r = shellitem.decodifica(item(0x1F, bytes([0]) + guid_le(g)))
        self.assertEqual((r["tipo"], r["guid"], r["nome"], r["classe"]), ("radice", g, "My Computer", "0x1f"))

    def test_guid_con_proprieta(self):
        g = "21ec2020-3aea-1069-a2dd-08002b30309d"
        for t in (0x2E, 0x1E, 0x1D, 0x1C):
            r = shellitem.decodifica(item(t, bytes([0]) + guid_le(g)))
            self.assertEqual(r["tipo"], "guid")
            self.assertEqual(r["guid"], g)
            self.assertEqual(r["nome"], "Control Panel")

    def test_radice_guid_sconosciuto(self):
        g = "11111111-2222-3333-4444-555555555555"
        r = shellitem.decodifica(item(0x1F, bytes([0]) + guid_le(g)))
        self.assertEqual(r["tipo"], "radice")
        self.assertEqual(r["guid"], g)

    def test_volume(self):
        r = shellitem.decodifica(item(0x20, b"C:\\\x00"))
        self.assertEqual((r["tipo"], r["nome"]), ("volume", "C:\\"))

    def test_volume_senza_terminatore(self):
        r = shellitem.decodifica(item(0x2F, b"D:"))
        self.assertEqual((r["tipo"], r["nome"]), ("volume", "D:"))

    def test_file_con_beef(self):
        mod = fat(2021, 3, 4, 12, 0, 0)
        cre = fat(2020, 1, 1, 0, 0, 0)
        acc = fat(2021, 3, 4, 12, 5, 0)
        beef = make_beef(8, cre, acc, mft=777, seq=3, nome="documento lungo.txt")
        raw = file_entry(0x30, 4096, mod, "DOCUME~1.TXT", beef=beef)
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "file")
        self.assertEqual(r["dimensione_file"], 4096)
        self.assertEqual(r["modifica"], dt.datetime(2021, 3, 4, 12, 0, 0))
        self.assertEqual(r["creazione"], dt.datetime(2020, 1, 1, 0, 0, 0))
        self.assertEqual(r["accesso"], dt.datetime(2021, 3, 4, 12, 5, 0))
        self.assertEqual(r["mft"], 777)
        self.assertEqual(r["sequenza"], 3)
        self.assertEqual(r["nome"], "documento lungo.txt")       # nome lungo dal blocco
        self.assertEqual(r["nome_corto"], "DOCUME~1.TXT")

    def test_cartella_nome_corto_unicode(self):
        mod = fat(2021, 3, 4, 12, 0, 0)
        raw = file_entry(0x35, 0, mod, "Cartella", unicode_short=True)   # 0x35: cartella, nome unicode
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "cartella")
        self.assertEqual(r["nome"], "Cartella")                 # senza beef, usa il nome corto
        self.assertEqual(r["nome_corto"], "Cartella")

    def test_file_lunghezza_14(self):
        mod = fat(2021, 3, 4, 12, 0, 0)
        raw = file_entry(0x30, 10, mod, "")                     # nessun nome corto, nessun beef
        self.assertEqual(len(raw), 14)
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "file")
        self.assertEqual(r["dimensione_file"], 10)
        self.assertEqual(r["nome_corto"], "")

    def test_file_troncato(self):
        raw = item(0x30, bytes(5))                              # len 8 < 14
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "file")
        self.assertNotIn("dimensione_file", r)

    def test_rete(self):
        raw = item(0xC3, bytes([0, 0]) + b"\\\\SERVER\\condivisa\x00")   # 0xC3 & 0x70 == 0x40
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "rete")
        self.assertEqual(r["nome"], "\\\\SERVER\\condivisa")

    def test_uri_unicode(self):
        raw = item(0x61, bytes([0]) + "http://esempio.org/pagina".encode("utf-16-le"))
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "uri")
        self.assertEqual(r["nome"], "http://esempio.org/pagina")

    def test_uri_fallback_ansi(self):
        raw = item(0x62, bytes([0]) + b"ftp\x00")               # nessuna stringa UTF-16: ripiego ANSI
        r = shellitem.decodifica(raw)
        self.assertEqual((r["tipo"], r["nome"]), ("uri", "ftp"))

    def test_delegate_cfsf_con_beef(self):
        mod = fat(2021, 9, 9, 9, 9, 8)
        cre = fat(2020, 2, 2, 2, 2, 2)
        beef = make_beef(8, cre, (0, 0), mft=55, seq=2, nome="foglio.xlsx")
        raw = bytearray(24)
        raw[2] = 0x74
        raw[6:10] = b"CFSF"
        struct.pack_into("<H", raw, 18, mod[0])
        struct.pack_into("<H", raw, 20, mod[1])
        raw += b"CORTO.XLS\x00"
        raw += beef
        struct.pack_into("<H", raw, 0, len(raw))
        r = shellitem.decodifica(bytes(raw))
        self.assertEqual(r["tipo"], "delegate")
        self.assertEqual(r["nome"], "foglio.xlsx")              # nome dal blocco beef
        self.assertEqual(r["modifica"], dt.datetime(2021, 9, 9, 9, 9, 8))
        self.assertEqual(r["creazione"], dt.datetime(2020, 2, 2, 2, 2, 2))
        self.assertEqual(r["mft"], 55)
        self.assertEqual(r["sequenza"], 2)

    def test_delegate_cfsf_senza_beef(self):
        mod = fat(2021, 9, 9, 9, 9, 8)
        raw = bytearray(24)
        raw[2] = 0x74
        raw[6:10] = b"CFSF"
        struct.pack_into("<H", raw, 18, mod[0])
        struct.pack_into("<H", raw, 20, mod[1])
        raw += b"NOMEANSI.TXT\x00"
        struct.pack_into("<H", raw, 0, len(raw))
        r = shellitem.decodifica(bytes(raw))
        self.assertEqual(r["tipo"], "delegate")
        self.assertEqual(r["nome"], "NOMEANSI.TXT")             # nome ANSI all'offset 24
        self.assertEqual(r["modifica"], dt.datetime(2021, 9, 9, 9, 9, 8))

    def test_delegate_0x74_senza_cfsf(self):
        cre = fat(2020, 6, 6, 6, 6, 6)
        beef = make_beef(7, cre, (0, 0), mft=3, seq=1, nome="solo beef")
        raw = bytearray(6)
        raw[2] = 0x74
        raw += beef
        struct.pack_into("<H", raw, 0, len(raw))
        r = shellitem.decodifica(bytes(raw))
        self.assertEqual(r["tipo"], "delegate")
        self.assertEqual(r["nome"], "solo beef")
        self.assertNotIn("modifica", r)                         # senza CFSF non legge la modifica

    def test_sconosciuto_con_guid_in_corpo(self):
        g = "645ff040-5081-101b-9f08-00aa002f954e"             # Recycle Bin
        raw = item(0x00, bytes([0]) + guid_le(g) + bytes(2))
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "sconosciuto")
        self.assertEqual(r["nome"], "Recycle Bin")             # nome di ripiego dal GUID noto

    def test_sconosciuto_con_stringhe(self):
        raw = item(0x90, bytes([0]) + b"testo ANSI leggibile\x00")
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "sconosciuto")
        self.assertIn("testo ANSI leggibile", r["nome"])

    def test_sconosciuto_senza_nome(self):
        raw = item(0x91, bytes(20))
        r = shellitem.decodifica(raw)
        self.assertEqual(r["tipo"], "sconosciuto")
        self.assertEqual(r["nome"], "")


class ProvaIDList(unittest.TestCase):
    def test_spezza_pidl_normale(self):
        a = item(0x1F, bytes([0]) + guid_le("20d04fe0-3aea-1069-a2d8-08002b30309d"))
        b = item(0x20, b"C:\\\x00")
        dati = a + b + b"\x00\x00"                              # chiuso da 0x0000
        voci = shellitem.spezza_pidl(dati)
        self.assertEqual(voci, [a, b])

    def test_spezza_pidl_inizio(self):
        a = item(0x20, b"C:\\\x00")
        dati = b"\xaa\xbb" + a + b"\x00\x00"
        self.assertEqual(shellitem.spezza_pidl(dati, 2), [a])

    def test_spezza_pidl_lunghezza_zero(self):
        self.assertEqual(shellitem.spezza_pidl(b"\x00\x00resto"), [])

    def test_spezza_pidl_lunghezza_impossibile(self):
        self.assertEqual(shellitem.spezza_pidl(b"\x02\x00\xff"), [])        # n < 4
        self.assertEqual(shellitem.spezza_pidl(b"\x20\x00ab"), [])          # o + n > len

    def test_percorso_completo(self):
        a = item(0x1F, bytes([0]) + guid_le("20d04fe0-3aea-1069-a2d8-08002b30309d"))
        b = item(0x20, b"C:\\\x00")
        c = file_entry(0x31, 0, fat(2021, 1, 1, 0, 0, 0), "Windows")
        elementi = [shellitem.decodifica(x) for x in (a, b, c)]
        self.assertEqual(shellitem.percorso_pidl(elementi), "My Computer\\C:\\Windows")

    def test_percorso_senza_risoluzione_guid(self):
        a = shellitem.decodifica(item(0x1F, bytes([0]) + guid_le("20d04fe0-3aea-1069-a2d8-08002b30309d")))
        b = shellitem.decodifica(item(0x20, b"C:\\\x00"))
        p = shellitem.percorso_pidl([a, b], risolvi_guid=False)
        self.assertEqual(p, "20d04fe0-3aea-1069-a2d8-08002b30309d\\C:")


class ProvaNomePerPercorso(unittest.TestCase):
    def test_guid_senza_nome(self):
        self.assertEqual(shellitem.nome_per_percorso({"tipo": "guid", "nome": "", "guid": "g"}), "{g}")

    def test_guid_senza_nome_ne_guid(self):
        self.assertEqual(shellitem.nome_per_percorso({"tipo": "guid", "nome": ""}), "{?}")

    def test_con_nome(self):
        self.assertEqual(shellitem.nome_per_percorso({"tipo": "file", "nome": "a.txt", "classe": "0x31"}), "a.txt")

    def test_senza_nome_non_guid(self):
        self.assertEqual(shellitem.nome_per_percorso({"tipo": "file", "nome": "", "classe": "0x31"}),
                         "(elemento 0x31)")


class ProvaCartellaNota(unittest.TestCase):
    def test_non_e_guid(self):
        self.assertEqual(shellitem.risolvi_cartella_nota("nome qualunque"), "nome qualunque")

    def test_breve(self):
        n = "{905e63b6-c1bf-494e-b29c-65b732d3d21a}\\Comune\\app.exe"
        self.assertEqual(shellitem.risolvi_cartella_nota(n, breve=True), "Program Files\\Comune\\app.exe")

    def test_profilo_utente(self):
        n = "{5e6c858f-0e22-4760-9afe-ea3317b67173}\\Desktop\\x.lnk"
        self.assertEqual(shellitem.risolvi_cartella_nota(n, utente="mario"),
                         "C:\\Users\\mario\\Desktop\\x.lnk")

    def test_profilo_utente_mancante(self):
        n = "{5e6c858f-0e22-4760-9afe-ea3317b67173}"
        self.assertEqual(shellitem.risolvi_cartella_nota(n), "C:\\Users\\?")

    def test_guid_sconosciuto(self):
        n = "{00000000-0000-0000-0000-000000000000}\\resto"
        self.assertEqual(shellitem.risolvi_cartella_nota(n), n)

    def test_breve_ripiega_su_cartelle_note(self):
        # GUID non in CARTELLE_BREVI ma in CARTELLE_NOTE: con breve=True ripiega
        n = "{3eb685db-65f9-4cf6-a03a-e3ef65729f3d}\\Microsoft"
        self.assertEqual(shellitem.risolvi_cartella_nota(n, breve=True), "%APPDATA%\\Microsoft")


if __name__ == "__main__":
    unittest.main(verbosity=1)
