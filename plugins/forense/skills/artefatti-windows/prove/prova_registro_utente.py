# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova dei parser `registro-utente`, `shellbags` e `pca` con dati sintetici (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_registro_utente.py

La prova costruisce in codice due hive di registro minimi (un NTUSER.DAT e un UsrClass.dat del profilo `mario`,
formato regf con celle nk/vk/lf), un log di transazione HvLE per l'NTUSER, un hive rotto, elementi shell
(radice GUID, volume, cartelle con blocco 0xBEEF0004) e i file PCA; crea un caso temporaneo, lancia i tre
parser dalla riga di comando come farebbe l'orchestratore e controlla hit, campi, date, errori e rilancio.
Date inventate nel 2020, utente `mario`, SID inventato.
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(SCRIPTS))
import casodb   # noqa: E402
import registro as rc   # noqa: E402
import shellitem as si   # noqa: E402
import registro_utente as ru   # noqa: E402
import pca   # noqa: E402

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
FT_2020 = 132223104000000000            # 2020-01-01T00:00:00Z
MIN = 600_000_000
SEC = 10_000_000


# ---------------------------------------------------------------- costruttore di hive minimi

class Chiave:
    def __init__(self, nome, ft=FT_2020):
        self.nome, self.ft, self.figli, self.valori = nome, ft, [], []

    def sotto(self, nome, ft=FT_2020):
        c = Chiave(nome, ft)
        self.figli.append(c)
        return c

    def val(self, nome, tipo, dati: bytes):
        self.valori.append((nome, tipo, dati))
        return self

    def sz(self, nome, testo):
        return self.val(nome, 1, testo.encode("utf-16-le") + b"\0\0")

    def dword(self, nome, n):
        return self.val(nome, 4, struct.pack("<I", n))

    def bin(self, nome, dati):
        return self.val(nome, 3, dati)

    def percorso(self, p):
        k = self
        for parte in p.split("\\"):
            k = next((f for f in k.figli if f.nome.lower() == parte.lower()), None) or k.sotto(parte)
        return k


def crea_hive(radice: Chiave, nome="NTUSER.DAT"):
    """Hive regf minimo: una sola hbin con tutte le celle. Restituisce (byte, {(nome_valore, dati): offset_file})."""
    celle = bytearray()
    posizioni = {}

    def alloca(dati: bytes) -> int:
        dati = bytes(dati)
        dim = (len(dati) + 4 + 7) & ~7
        off = 0x20 + len(celle)                # offset relativo all'inizio dell'area hbin (dopo i 4096 byte dell'intestazione)
        celle.extend(struct.pack("<i", -dim) + dati + b"\0" * (dim - 4 - len(dati)))
        return off

    def scrivi(k: Chiave, genitore: int) -> int:
        off_valori = []
        for nome_v, tipo, dati in k.valori:
            nome_b = nome_v.encode("ascii")
            if len(dati) <= 4:
                dim, off_d = len(dati) | 0x80000000, int.from_bytes(dati.ljust(4, b"\0"), "little")
            else:
                dim, off_d = len(dati), alloca(dati)
                posizioni[(k.nome, nome_v)] = 4096 + off_d + 4
            vk = struct.pack("<2sHIIIHH", b"vk", len(nome_b), dim, off_d, tipo, 1 if nome_b else 0, 0) + nome_b
            off_valori.append(alloca(vk))
        lista_v = alloca(b"".join(struct.pack("<I", o) for o in off_valori)) if off_valori else 0xFFFFFFFF
        # l'nk si scrive dopo i figli, ma i figli devono conoscere l'offset del genitore: due passate
        nk_off = 0x20 + len(celle)
        nome_k = k.nome.encode("ascii")
        # nk provvisorio per riservare l'offset (si riscrive subito dopo aver scritto i figli)
        riserva = 4 + 76 + len(nome_k)
        riserva = (riserva + 7) & ~7
        celle.extend(b"\0" * riserva)
        off_figli = [scrivi(f, nk_off) for f in sorted(k.figli, key=lambda f: f.nome.lower())]
        lista_k = 0xFFFFFFFF
        if off_figli:
            lf = struct.pack("<2sH", b"lf", len(off_figli)) + b"".join(
                struct.pack("<I4s", o, f.nome.encode("ascii")[:4].ljust(4, b"\0"))
                for o, f in zip(off_figli, sorted(k.figli, key=lambda f: f.nome.lower())))
            lista_k = alloca(lf)
        nk = struct.pack("<2sHQ15IHH", b"nk", 0x2C if genitore == 0xFFFFFFFF else 0x20, k.ft, 0, genitore,
                         len(off_figli), 0, lista_k, 0xFFFFFFFF, len(off_valori), lista_v, 0xFFFFFFFF, 0xFFFFFFFF,
                         0, 0, 0, 0, 0, len(nome_k), 0) + nome_k
        assert len(nk) + 4 <= riserva, (len(nk), riserva)
        celle[nk_off - 0x20:nk_off - 0x20 + riserva] = struct.pack("<i", -riserva) + nk + b"\0" * (riserva - 4 - len(nk))
        return nk_off

    radice_off = scrivi(radice, 0xFFFFFFFF)
    dim_hbin = (0x20 + len(celle) + 4095) & ~4095
    hbin = b"hbin" + struct.pack("<II", 0, dim_hbin) + b"\0" * 20 + bytes(celle)
    hbin = hbin.ljust(dim_hbin, b"\0")
    # celle libere: un'unica cella libera che riempie il resto (dimensione positiva)
    resto = dim_hbin - (0x20 + len(celle))
    if resto >= 8:
        hbin = hbin[:0x20 + len(celle)] + struct.pack("<i", resto) + hbin[0x20 + len(celle) + 4:]
    testa = bytearray(4096)
    testa[0:4] = b"regf"
    struct.pack_into("<IIQ", testa, 4, 7, 7, FT_2020)
    struct.pack_into("<IIII", testa, 20, 1, 3, 0, 1)
    struct.pack_into("<III", testa, 36, radice_off, dim_hbin, 1)
    testa[48:48 + 64] = nome.encode("utf-16-le")[:64].ljust(64, b"\0")
    cs = 0
    for i in range(0, 508, 4):
        cs ^= struct.unpack_from("<I", testa, i)[0]
    struct.pack_into("<I", testa, 508, cs)
    return bytes(testa) + hbin, posizioni


def crea_log_hvle(hive: bytes, sequenza: int, pagine: list[tuple[int, bytes]], extra_vecchie=()) -> bytes:
    """File di log (nuovo formato) con le voci (sequenza, pagine). `pagine` = [(offset relativo alle hbin, byte)]."""
    out = bytearray(b"regf" + struct.pack("<II", sequenza, sequenza)).ljust(512, b"\0")
    for seq, pgs in list(extra_vecchie) + [(sequenza, pagine)]:
        riferimenti = b"".join(struct.pack("<II", o, len(b)) for o, b in pgs)
        corpo = b"".join(b for _o, b in pgs)
        dim = (40 + len(riferimenti) + len(corpo) + 511) & ~511
        hbs = len(hive) - 4096
        voce = (b"HvLE" + struct.pack("<IIIII", dim, 0, seq, hbs, len(pgs)) + b"\0" * 16 + riferimenti + corpo).ljust(dim, b"\0")
        out += voce
    return bytes(out)


def corrompi_lista_sottochiavi(hive: bytes, nome_chiave: str) -> bytes:
    """Rende illeggibile la lista delle sottochiavi della chiave `nome_chiave`: la firma 'lf' diventa 'ZZ'.

    La navigazione fino alla chiave resta valida (passa dalla lista della chiave genitore); è `iter_subkeys()`
    sulla chiave stessa a sollevare, perché l'offset della sua lista di sottochiavi punta oltre la fine dell'hive."""
    b = bytearray(hive)
    nome_b = nome_chiave.encode("ascii")
    o = 0
    while True:
        o = b.find(b"nk", o + 1)
        if o < 0:
            raise ValueError(f"chiave {nome_chiave!r} non trovata")
        if o + 76 + len(nome_b) > len(b):
            continue
        lung = struct.unpack_from("<H", b, o + 72)[0]
        if lung == len(nome_b) and b[o + 76:o + 76 + lung] == nome_b:
            n_sub = struct.unpack_from("<I", b, o + 20)[0]
            lista = struct.unpack_from("<I", b, o + 28)[0]
            if n_sub > 0 and lista != 0xFFFFFFFF:
                struct.pack_into("<I", b, o + 28, len(b) + 0x1000)       # offset della lista oltre la fine dell'hive
                return bytes(b)
    # (irraggiungibile)


# ---------------------------------------------------------------- elementi shell e valori

def fat(anno, mese, giorno, ore, minuti, secondi):
    return struct.pack("<HH", ((anno - 1980) << 9) | (mese << 5) | giorno, (ore << 11) | (minuti << 5) | (secondi // 2))


def el_radice(guid: str) -> bytes:
    corpo = bytes([0x1F, 0x50]) + uuid.UUID(guid).bytes_le
    return struct.pack("<H", len(corpo) + 2) + corpo


def el_volume(lettera="C:\\") -> bytes:
    corpo = bytes([0x2F]) + lettera.encode().ljust(22, b"\0")
    return struct.pack("<H", len(corpo) + 2) + corpo


def el_file(nome: str, cartella=True, mft=1234, mod=(2020, 1, 2, 3, 4, 6), cre=(2020, 1, 1, 0, 0, 2), acc=(2020, 1, 3, 5, 6, 8),
            versione=9) -> bytes:
    nome_corto = nome.encode("ascii", "replace")[:12] + b"\0"
    parte1 = bytes([0x31 if cartella else 0x32, 0]) + struct.pack("<I", 0) + fat(*mod) + struct.pack("<H", 0x10) + nome_corto
    if len(parte1) % 2:
        parte1 += b"\0"
    off_nome = {7: 38, 8: 42, 9: 46}[versione]
    ext = bytearray(off_nome)
    struct.pack_into("<HHI", ext, 0, 0, versione, 0xBEEF0004)
    ext[8:12], ext[12:16] = fat(*cre), fat(*acc)
    struct.pack_into("<Q", ext, 20, mft | (3 << 48))
    ext += nome.encode("utf-16-le") + b"\0\0" + struct.pack("<H", off_nome)
    struct.pack_into("<H", ext, 0, len(ext))
    corpo = parte1 + bytes(ext)
    return struct.pack("<H", len(corpo) + 2) + corpo


def pidl(*elementi: bytes) -> bytes:
    return b"".join(elementi) + b"\0\0"


def utf16z(t: str) -> bytes:
    return t.encode("utf-16-le") + b"\0\0"


def rot13(t: str) -> str:
    import codecs
    return codecs.encode(t, "rot_13")


def valore_userassist(run, focus_n, focus_ms, ft):
    d = bytearray(72)
    struct.pack_into("<IIII", d, 0, 0, run, focus_n, focus_ms)
    struct.pack_into("<Q", d, 60, ft)
    return bytes(d)


GUID_DOWNLOADS = "088e3905-0323-4b02-9826-5d99428e115f"
GUID_MYCOMPUTER = "20d04fe0-3aea-1069-a2d8-08002b30309d"
GUID_ESEGUIBILI = "CEBFF5CD-ACE2-4F4F-9178-9926F41749EA"


def costruisci_ntuser():
    r = Chiave("ROOT")
    ex = r.percorso(r"Software\Microsoft\Windows\CurrentVersion\Explorer")
    # UserAssist (versione 5): un programma con data, uno mai eseguito, un nome con GUID di cartella nota, un valore corto
    ua = ex.percorso(rf"UserAssist\{{{GUID_ESEGUIBILI}}}")
    ua.dword("Version", 5)
    cnt = ua.sotto("Count")
    cnt.bin(rot13(r"C:\Users\mario\Downloads\strumento.exe"), valore_userassist(3, 7, 125_000, FT_2020 + 5 * MIN))
    cnt.bin(rot13("Microsoft.Windows.Explorer"), valore_userassist(0, 0, 0, 0))
    cnt.bin(rot13(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe"), valore_userassist(1, 2, 3000, FT_2020 + 7 * MIN))
    cnt.bin(rot13("UEME_CTLSESSION"), b"\x01\x02\x03")
    ex.percorso(r"UserAssist\{00000000-0000-0000-0000-000000000000}")        # gruppo senza 'Count': saltato
    # RecentDocs: radice con due valori e sottochiave .txt
    rd = ex.sotto("RecentDocs", FT_2020 + 9 * MIN)
    rd.bin("0", utf16z("note.txt") + pidl(el_file("note.txt.lnk", False)))
    rd.bin("1", utf16z("progetti") + pidl(el_file("progetti.lnk", True)))
    rd.bin("MRUListEx", struct.pack("<III", 1, 0, 0xFFFFFFFF))
    sub = rd.sotto(".txt", FT_2020 + 8 * MIN)
    sub.bin("0", utf16z("note.txt") + pidl(el_file("note.txt.lnk", False)))
    sub.bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    # ComDlg32
    cd = ex.sotto("ComDlg32")
    os_ = cd.sotto("OpenSavePidlMRU").sotto("txt", FT_2020 + 10 * MIN)
    os_.bin("0", pidl(el_radice(GUID_DOWNLOADS), el_file("lettera.txt", False)))
    os_.bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    lv = cd.sotto("LastVisitedPidlMRU", FT_2020 + 11 * MIN)
    lv.bin("0", utf16z("notepad.exe") + pidl(el_radice(GUID_DOWNLOADS), el_file("archivio", True)))
    lv.bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    # FeatureUsage: un'app presente in due sotto-chiavi (i contatori si fondono in un hit)
    fu = ex.sotto("FeatureUsage")
    fu.sotto("AppLaunch", FT_2020 + 12 * MIN).dword("Chrome", 2)
    fu.sotto("AppSwitched", FT_2020 + 13 * MIN).dword("Chrome", 9).dword("{6D809377-6AF0-444B-8957-A3773F02200E}\\App\\app.exe", 4)
    # TypedPaths, WordWheelQuery, RunMRU, MountPoints2
    ex.sotto("TypedPaths", FT_2020 + 14 * MIN).sz("url1", r"\\192.0.2.10\condivisa").sz("url2", r"C:\Dati")
    ww = ex.sotto("WordWheelQuery", FT_2020 + 15 * MIN)
    ww.bin("0", utf16z("fattura")).bin("1", utf16z("contratto")).bin("MRUListEx", struct.pack("<III", 1, 0, 0xFFFFFFFF))
    rm = ex.sotto("RunMRU", FT_2020 + 16 * MIN)
    rm.sz("a", "cmd\\1").sz("b", "mstsc /v:192.0.2.20\\1").sz("MRUList", "ba")
    mp = ex.sotto("MountPoints2")
    mp.sotto("##192.0.2.10#condivisa", FT_2020 + 17 * MIN)
    mp.sotto("{12345678-1234-1234-1234-123456789abc}", FT_2020 + 18 * MIN)
    mp.sotto("CPC")
    # unità di rete e Run
    r.percorso("Network").sotto("Z", FT_2020 + 19 * MIN).sz("RemotePath", r"\\192.0.2.10\dati").sz("UserName", "ESEMPIO\\mario").sz("ProviderName", "Microsoft Windows Network")
    r.percorso(r"Software\Microsoft\Windows\CurrentVersion\Run").ft = FT_2020 + 20 * MIN
    r.percorso(r"Software\Microsoft\Windows\CurrentVersion\Run").sz("Aggiornatore", r'"C:\Users\mario\AppData\agg.exe" /silent').sz("Vuoto", "")
    r.percorso(r"Software\Microsoft\Windows\CurrentVersion\RunOnce").sz("Pulizia", r"C:\Windows\pulizia.exe")
    # TypedURLs con TypedURLsTime
    r.percorso(r"Software\Microsoft\Internet Explorer\TypedURLs").sz("url1", "http://esempio.org/").sz("url2", "http://192.0.2.30/")
    r.percorso(r"Software\Microsoft\Internet Explorer\TypedURLsTime").val("url1", 3, struct.pack("<Q", FT_2020 + 21 * MIN))
    # MUICache anche in NTUSER (ShellNoRoam)
    r.percorso(r"Software\Microsoft\Windows\ShellNoRoam\MUICache").sz(r"C:\Programmi\app\app.exe", "App di prova")
    # FeatureUsage: una sotto-chiave che non è un meccanismo noto (saltata)
    r.percorso(rf"{ru.EX[1:]}\FeatureUsage\Altro").dword("qualcosa", 1)
    # Windows (Load/Run): 'load' è un punto di avvio, gli altri valori si ignorano
    w = r.percorso(r"Software\Microsoft\Windows NT\CurrentVersion\Windows")
    w.sz("load", r"C:\Users\mario\carica.exe").sz("Spiffy", "ignorato")
    # 'Connetti unità di rete' (Map Network Drive MRU)
    mdn = r.percorso(rf"{ru.EX[1:]}\Map Network Drive MRU")
    mdn.ft = FT_2020 + 40 * MIN
    mdn.sz("a", r"\\192.0.2.60\pubblica").sz("b", r"\\192.0.2.61\dati").sz("MRUList", "ab")
    # Office e accesso remoto
    mru = r.percorso(r"Software\Microsoft\Office\16.0\Word\File MRU")
    mru.sz("Item 1", f"[F00000000][T{FT_2020 + 22 * MIN:X}][O00000000]*C:\\Users\\mario\\Documents\\relazione.docx")
    mru.sz("Max Display", "25")
    # Office 365: File MRU dentro User MRU\<identità>
    um = r.percorso(r"Software\Microsoft\Office\16.0\Word\User MRU\AD_0123456789abcdef\File MRU")
    um.sz("Item 1", f"[F00000000][T{FT_2020 + 23 * MIN:X}][O00000000]*C:\\Users\\mario\\Documents\\budget.xlsx")
    r.percorso(r"Software\Microsoft\Office\Common").sz("x", "y")                 # sotto-chiave non di versione: saltata
    r.percorso(r"Software\Microsoft\Terminal Server Client\Default").sz("MRU0", "192.0.2.20")
    r.percorso(r"Software\Microsoft\Terminal Server Client\Servers\192.0.2.20").sz("UsernameHint", "ESEMPIO\\amministratore")
    pu = r.percorso(r"Software\SimonTatham\PuTTY\Sessions\server-prova")
    pu.sz("HostName", "192.0.2.40").sz("UserName", "root").dword("PortNumber", 22).sz("Protocol", "ssh")
    # PuTTY: chiavi host note (SshHostKeys) e WinSCP
    r.percorso(r"Software\SimonTatham\PuTTY\SshHostKeys").sz("rsa2@22:192.0.2.40", "0x23,0xabcdef")
    ws = r.percorso(r"Software\Martin Prikryl\WinSCP 2\Sessions\sessione-prova")
    ws.sz("HostName", "192.0.2.70").sz("UserName", "admin").dword("PortNumber", 22).dword("FSProtocol", 0)
    # profilo: il SID, ricavabile da ProcessedSearchRoots
    r.percorso(r"Software\Microsoft\Windows Search\ProcessedSearchRoots\0000").sz("", f"defaultroot://{{{SID}}}/")
    return r


def costruisci_usrclass():
    r = Chiave(f"{SID}_Classes")
    mui = r.percorso(r"Local Settings\Software\Microsoft\Windows\Shell\MuiCache")
    mui.dword("LangID", 1040)
    mui.sz(r"@%SystemRoot%\system32\shell32.dll,-22067", "Esplora file")
    mui.sz(r"C:\Windows\system32,@elscore.dll,-2", "Rilevamento alfabeto")
    mui.sz(r"C:\Programmi\app\app.exe.FriendlyAppName", "App di prova")
    mui.sz(r"C:\Programmi\app\app.exe.ApplicationCompany", "Esempio SpA")
    mui.sotto("Sottochiave").sz(r"C:\Programmi\altro\altro.exe", "Altro programma")   # MuiCache è letta ricorsivamente
    base = r.percorso(r"Local Settings\Software\Microsoft\Windows\Shell")
    bm = base.sotto("BagMRU", FT_2020 + 30 * MIN)
    bm.bin("0", el_radice(GUID_MYCOMPUTER)).bin("1", el_radice(GUID_DOWNLOADS)).bin("MRUListEx", struct.pack("<III", 1, 0, 0xFFFFFFFF)).dword("NodeSlot", 1)
    n0 = bm.sotto("0", FT_2020 + 31 * MIN)
    n0.dword("NodeSlot", 2).bin("0", el_volume()).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n00 = n0.sotto("0", FT_2020 + 32 * MIN)
    n00.dword("NodeSlot", 3).bin("0", el_file("Dati", True, mft=5000)).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n000 = n00.sotto("0", FT_2020 + 33 * MIN)
    n000.dword("NodeSlot", 4)
    n1 = bm.sotto("1", FT_2020 + 34 * MIN)
    n1.dword("NodeSlot", 5).bin("0", el_file("Archivio", True, mft=6000, versione=7)).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n10 = n1.sotto("0", FT_2020 + 35 * MIN)
    n10.dword("NodeSlot", 6)
    for slot, modo in ((3, 4), (4, 6), (5, 4), (6, 1)):
        base.percorso(rf"Bags\{slot}\Shell\{{5C4F28B5-F869-4E84-8E60-F11DB97C5CC7}}").dword("Mode", modo)
    return r


# ---------------------------------------------------------------- prove

def esegui(script, caso, ingresso, ambito="prova"):
    return subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / script), "--caso", str(caso), "--ingresso", str(ingresso),
                           "--ambito", ambito], capture_output=True, text=True, timeout=600)


class ProvaFunzioniPure(unittest.TestCase):
    def test_userassist_v5_e_v3(self):
        v = ru.decodifica_userassist(rot13("Programma.exe"), valore_userassist(4, 5, 61_000, FT_2020), 5, "mario")
        self.assertEqual((v["File Name"], v["Application Run Count"], v["Focus Count"], v["Focus (Seconds)"]), ("Programma.exe", 4, 5, 61))
        self.assertEqual(v["Last Run Date/Time - UTC (yyyy-mm-dd)"].iso, "2020-01-01T00:00:00.000000Z")
        xp = ru.decodifica_userassist(rot13("vecchio.exe"), struct.pack("<IIQ", 0, 9, FT_2020), 3, "mario")
        self.assertEqual(xp["Application Run Count"], 4)         # in v3 il contatore parte da 5
        self.assertEqual(xp["Last Run Date/Time - UTC (yyyy-mm-dd)"].iso, "2020-01-01T00:00:00.000000Z")

    def test_userassist_guid_cartelle(self):
        v = ru.decodifica_userassist(rot13("{374DE290-123F-4565-9164-39C4925E467B}\\a.exe"), b"", 5, "mario")
        self.assertEqual(v["File Name"], "C:\\Users\\mario\\Downloads\\a.exe")
        v = ru.decodifica_userassist(rot13("{9E3995AB-1F9C-4F13-B827-48B24B6C7174}\\x"), b"", 5, "mario")
        self.assertIn("User Pinned", v["File Name"])

    def test_muicache_nomi(self):
        f = ru.nome_file_muicache
        self.assertEqual(f(r"@%SystemRoot%\System32\themeui.dll,-2060"), "themeui.dll")
        self.assertEqual(f(r"C:\Windows\system32,@elscore.dll,-2"), "elscore.dll")
        self.assertEqual(f(r"C:\dir\prog.exe.FriendlyAppName"), "prog.exe")

    def test_office_e_runmru(self):
        perc, quando = ru.decodifica_office_item(f"[F00000000][T{FT_2020:X}][O00000000]*C:\\x\\a.docx")
        self.assertEqual((perc, quando.iso), ("C:\\x\\a.docx", "2020-01-01T00:00:00.000000Z"))
        self.assertEqual(ru.decodifica_office_item("senza struttura"), ("senza struttura", None))
        vals = {"a": ("cmd\\1", 1), "b": ("calc\\1", 1), "MRUList": ("ba", 1)}
        self.assertEqual(ru.decodifica_run_mru(vals), [(1, "b", "calc"), (2, "a", "cmd")])
        self.assertEqual(ru.percorso_comdlg([]), ("", "", ""))              # PIDL vuoto

    def test_elementi_shell(self):
        e = si.decodifica(el_file("Documenti di prova", True, mft=777, mod=(2020, 5, 6, 7, 8, 10)))
        self.assertEqual((e["tipo"], e["nome"], e["mft"], e["sequenza"]), ("cartella", "Documenti di prova", 777, 3))
        self.assertEqual(e["modifica"].isoformat(), "2020-05-06T07:08:10")
        self.assertEqual(e["creazione"].isoformat(), "2020-01-01T00:00:02")
        self.assertEqual(si.decodifica(el_radice(GUID_DOWNLOADS))["nome"], "Downloads")
        self.assertEqual(si.decodifica(el_volume())["nome"], "C:\\")
        self.assertEqual(si.decodifica(b"\x02\x00")["tipo"], "vuoto")
        self.assertEqual(si.decodifica(b"\x08\x00\x55\x00abcd")["tipo"], "sconosciuto")      # tipo ignoto: nessuna eccezione
        # PIDL troncato: si ferma senza errori
        dati = pidl(el_volume(), el_file("x"))
        self.assertEqual(len(si.spezza_pidl(dati)), 2)
        self.assertEqual(len(si.spezza_pidl(dati[:-8])), 1)
        self.assertIsNone(si.fat_a_datetime(0, 0))
        self.assertIsNone(si.fat_a_datetime(0xFFFF, 0))

    def test_riga_pca(self):
        v = pca.leggi_riga("PcaAppLaunchDic.txt", r"C:\Users\mario\Downloads\x.exe|2020-01-01 10:20:30.123")
        self.assertEqual(v["File Name"], "x.exe")
        self.assertEqual(v["Last Execution Date/Time - UTC (yyyy-mm-dd)"].iso, "2020-01-01T10:20:30.123000Z")
        g = pca.leggi_riga("PcaGeneralDb0.txt", "2020-01-02 03:04:05.006|0|%USERPROFILE%\\a.exe|Prodotto|Esempio SpA|1.2|00abc|Installer failed")
        self.assertEqual((g["Software Vendor Name"], g["File Version"], g["AmCache Program ID"], g["Exit Code Value"]),
                         ("Esempio SpA", "1.2", "00abc", "Installer failed"))
        with self.assertRaises(ValueError):
            pca.leggi_riga("PcaAppLaunchDic.txt", "riga senza separatore")
        self.assertEqual(pca.decodifica_testo("a|b".encode("utf-16-le")), "a|b")

    def test_riproduzione_log(self):
        hive = bytearray(b"regf" + struct.pack("<II", 10, 10)).ljust(4096 + 4096, b"\0")
        hive[4096:4100] = b"AAAA"
        pg = lambda c: [(0, c * 512)]                       # una pagina da 512 byte alla base delle hbin
        log = crea_log_hvle(bytes(hive), 11, pg(b"C"), extra_vecchie=[(9, pg(b"X")), (10, pg(b"B"))])
        nuovo, esito = rc.rigioca_log(bytes(hive), [log])
        self.assertEqual((esito.voci_applicate, esito.pagine), (2, 2))            # applica 10 e 11, non la vecchia 9
        self.assertEqual(nuovo[4096:4097], b"C")             # l'ultima voce vince
        self.assertEqual(struct.unpack_from("<II", nuovo, 4), (12, 12))
        stantio = crea_log_hvle(bytes(hive), 7, pg(b"Z"))     # sequenza vecchia: niente da applicare
        self.assertEqual(rc.rigioca_log(bytes(hive), [stantio])[1].voci_applicate, 0)
        salto = crea_log_hvle(bytes(hive), 13, pg(b"Z"))      # sequenza futura con buco: non si applica
        self.assertEqual(rc.rigioca_log(bytes(hive), [salto])[1].voci_applicate, 0)


class ProvaParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.caso_dir = base / "caso"
        cls.ing = base / "ingresso"
        casodb.apri(cls.caso_dir, crea=True).chiudi()
        u = cls.ing / "Users" / "mario"
        (u / "AppData" / "Local" / "Microsoft" / "Windows").mkdir(parents=True)
        nt, pos = crea_hive(costruisci_ntuser(), "NTUSER.DAT")
        # log: una voce con sequenza 7 (= quella dell'hive) che cambia il testo di un valore di TypedPaths
        off = pos[("TypedPaths", "url2")]
        pagina_off = (off - 4096) & ~511
        pagina = bytearray(nt[4096 + pagina_off:4096 + pagina_off + 512])
        i = off - 4096 - pagina_off
        assert pagina[i:i + 14] == r"C:\Dati".encode("utf-16-le")
        pagina[i:i + 14] = r"D:\Dati".encode("utf-16-le")           # stessa lunghezza: cambia solo la lettera dell'unità
        (u / "NTUSER.DAT").write_bytes(nt)
        (u / "NTUSER.DAT.LOG1").write_bytes(crea_log_hvle(nt, 7, [(pagina_off, bytes(pagina))]))
        uc, _ = crea_hive(costruisci_usrclass(), "UsrClass.dat")
        (u / "AppData" / "Local" / "Microsoft" / "Windows" / "UsrClass.dat").write_bytes(uc)
        # un hive rotto di un secondo utente: errore, gli altri proseguono
        rotto = cls.ing / "Users" / "rotto"
        rotto.mkdir()
        (rotto / "NTUSER.DAT").write_bytes(b"regf" + b"questo non e' un hive" * 50)
        # un utente con NTUSER quasi vuoto (nessun SID): tutte le sezioni escono subito;
        # ha un log con sequenza vecchia → "log presenti ma non applicati"
        vuoto = cls.ing / "Users" / "vuoto"
        vuoto.mkdir()
        rv = Chiave("ROOT")
        rv.percorso("Software\\Microsoft")
        ntv = crea_hive(rv, "NTUSER.DAT")[0]
        (vuoto / "NTUSER.DAT").write_bytes(ntv)
        (vuoto / "NTUSER.DAT.LOG2").write_bytes(crea_log_hvle(ntv, 6, [(0, b"\x00" * 512)]))
        # un utente la cui chiave FeatureUsage ha la lista di sottochiavi corrotta: la sezione va in errore,
        # il parser prosegue con le altre sezioni e gli altri utenti
        corr = cls.ing / "Users" / "corrotto2"
        corr.mkdir()
        rc2 = Chiave("ROOT")
        rc2.percorso(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppLaunch").dword("x", 1)
        ntc = crea_hive(rc2, "NTUSER.DAT")[0]
        (corr / "NTUSER.DAT").write_bytes(corrompi_lista_sottochiavi(ntc, "FeatureUsage"))
        pcad = cls.ing / "Windows" / "appcompat" / "pca"
        pcad.mkdir(parents=True)
        (pcad / "PcaAppLaunchDic.txt").write_bytes(
            b"C:\\Users\\mario\\Downloads\\strumento.exe|2020-01-01 10:20:30.123\r\nriga rotta\r\nC:\\Windows\\calc.exe|2020-02-02 00:00:00.000\r\n")
        (pcad / "PcaGeneralDb0.txt").write_bytes("2020-01-02 03:04:05.006|0|%USERPROFILE%\\a.exe|Prodotto|Esempio SpA|1.2|00abc|Installer failed\n".encode("utf-16-le"))
        (pcad / "PcaGeneralDb1.txt").write_bytes(b"")
        cls.esiti = {n: esegui(f"{s}.py", cls.caso_dir, cls.ing) for n, s in
                     (("ru", "registro_utente"), ("sb", "shellbags"), ("pca", "pca"))}
        cls.caso = casodb.apri(cls.caso_dir, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls.tmp.cleanup()

    def hits(self, tipo):
        out = []
        for r in self.caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ?", (tipo,)):
            out.append(json.loads(r[0]))
        return out

    def riepilogo(self, k):
        self.assertEqual(self.esiti[k].returncode, 0, self.esiti[k].stderr)
        return json.loads(self.esiti[k].stdout.strip().splitlines()[-1])

    def test_riepilogo_registro_utente(self):
        r = self.riepilogo("ru")
        self.assertEqual((r["parser"], r["stato"]), ("registro-utente", "riuscita"))
        self.assertEqual(r["n_errori"], 2)                    # l'hive rotto + la sezione FeatureUsage corrotta
        err = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
        self.assertTrue(any("feature_usage" in m or "sezione" in m for m in err), err)
        h = r["hit_per_tipo"]
        for tipo, n in (("UserAssist", 4), ("MUICache", 6), ("MRU Recent Files And Folders", 3), ("MRU Opened/Saved Files", 1),
                        ("MRU Folder Access", 1), ("Feature Usage", 2), ("Internet Explorer Typed URLs", 2), ("Startup Items", 3),
                        ("Percorsi digitati in Esplora file (TypedPaths)", 2), ("Ricerche in Esplora file (WordWheelQuery)", 2),
                        ("Finestra Esegui (RunMRU)", 2), ("Unità di rete mappate", 3), ("MountPoints2", 2),
                        ("Office - Documenti recenti", 2), ("Accesso remoto - Impostazioni utente", 5)):
            self.assertEqual(h.get(tipo), n, f"{tipo}: {h}")
        av = [x[0] for x in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
        self.assertTrue(any("senza voci più nuove" in m or "non applicati" in m for m in av), av)   # log stantio dell'utente vuoto

    def test_mui_shellnoroam_e_sottochiavi(self):
        per = {c["File Path"]: c for c in self.hits("MUICache")}
        self.assertIn(r"C:\Programmi\app\app.exe", per)                 # da ShellNoRoam\MUICache (NTUSER)
        self.assertIn(r"C:\Programmi\altro\altro.exe", per)             # da una sotto-chiave di MuiCache (UsrClass)

    def test_avvio_windows_load_e_mappatura_rete(self):
        st = {c["Program Name"]: c for c in self.hits("Startup Items")}
        self.assertIn("load", st)                                       # valore 'load' di ...\CurrentVersion\Windows
        self.assertEqual(st["load"]["Type"], "Windows (Load/Run)")
        mdn = {c["Lettera unità"]: c for c in self.hits("Unità di rete mappate")}
        self.assertEqual(mdn["a"]["Percorso remoto"], r"\\192.0.2.60\pubblica")
        self.assertEqual(mdn["a"]["Origine"], "Map Network Drive MRU")

    def test_accesso_remoto_ssh_e_winscp(self):
        per = {(c["Programma"], c["Voce"]): c for c in self.hits("Accesso remoto - Impostazioni utente")}
        self.assertEqual(per[("PuTTY (chiavi host note)", "rsa2@22:192.0.2.40")]["Host"], "192.0.2.40")
        self.assertEqual(per[("WinSCP", "sessione-prova")]["Host"], "192.0.2.70")

    def test_office_user_mru(self):
        perc = {c["Percorso o URL"] for c in self.hits("Office - Documenti recenti")}
        self.assertIn(r"C:\Users\mario\Documents\budget.xlsx", perc)    # da User MRU (Office 365)

    def test_utente_e_sid_su_ogni_hit(self):
        for tipo in ("UserAssist", "MUICache", "MRU Recent Files And Folders", "Startup Items"):
            for c in self.hits(tipo):
                self.assertEqual(c.get("SID"), SID, tipo)
                self.assertEqual(c.get("Utente", c.get("User Name")), "mario", tipo)

    def test_userassist(self):
        per_nome = {c["File Name"]: c for c in self.hits("UserAssist")}
        c = per_nome[r"C:\Users\mario\Downloads\strumento.exe"]
        self.assertEqual((c["Application Run Count"], c["Focus Count"], c["Focus (Seconds)"]), (3, 7, 125))
        self.assertEqual(c["Last Run Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:05:00.000000Z")
        self.assertNotIn("Last Run Date/Time - UTC (yyyy-mm-dd)", per_nome["Microsoft.Windows.Explorer"])       # data zero: non salvata
        self.assertIn(r"%windir%\system32\cmd.exe", per_nome)
        self.assertNotIn("Application Run Count", per_nome["UEME_CTLSESSION"])                                   # valore corto: senza contatori

    def test_muicache_e_tipo_di_valore(self):
        per = {c["File Path"]: c for c in self.hits("MUICache")}
        self.assertEqual(len(per), 6)                         # 4 di UsrClass + 1 sotto-chiave + 1 ShellNoRoam; LangID escluso
        self.assertEqual(per[r"C:\Windows\system32,@elscore.dll,-2"]["File Name"], "elscore.dll")
        self.assertEqual(per[r"C:\Programmi\app\app.exe.ApplicationCompany"]["Tipo di valore"], "ApplicationCompany")

    def test_mru(self):
        rec = {(c["_bagmrupath"].rsplit("\\", 1)[-1], c["Value Name"]): c for c in self.hits("MRU Recent Files And Folders")}
        self.assertEqual(rec[("RecentDocs", "1")]["Registry Order"], 1)
        self.assertEqual(rec[("RecentDocs", "1")]["Registry Key Modified Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:09:00.000000Z")
        self.assertEqual(rec[("RecentDocs", "0")]["Registry Order"], 2)
        self.assertNotIn("Registry Key Modified Date/Time - UTC (yyyy-mm-dd)", rec[("RecentDocs", "0")])
        self.assertEqual(rec[("RecentDocs", "0")]["File/Folder Link"], "note.txt.lnk")
        os_ = self.hits("MRU Opened/Saved Files")[0]
        self.assertEqual((os_["File Name"], os_["File Path"], os_["Percorso risolto"]),
                         ("lettera.txt", f"{GUID_DOWNLOADS}\\lettera.txt", "Downloads\\lettera.txt"))
        lv = self.hits("MRU Folder Access")[0]
        self.assertEqual((lv["Application Name"], lv["Folder Accessed"]), ("notepad.exe", f"{GUID_DOWNLOADS}\\archivio"))

    def test_feature_usage_fonde_le_chiavi(self):
        per = {c["Application"]: c for c in self.hits("Feature Usage")}
        self.assertEqual((per["Chrome"]["App Launch Count"], per["Chrome"]["App Switch Count"]), (2, 9))
        self.assertIn(r"Program Files\App\app.exe", per)       # GUID di cartella nota espanso

    def test_url_e_percorsi_digitati(self):
        u = {c["Value Name"]: c for c in self.hits("Internet Explorer Typed URLs")}
        self.assertEqual(u["url1"]["Last Entered Date/Time - UTC(yyyy-mm-dd)"], "2020-01-01T00:21:00.000000Z")
        self.assertNotIn("Last Entered Date/Time - UTC(yyyy-mm-dd)", u["url2"])
        tp = {c["Nome del valore"]: c for c in self.hits("Percorsi digitati in Esplora file (TypedPaths)")}
        self.assertEqual(tp["url1"]["Percorso digitato"], r"\\192.0.2.10\condivisa")

    def test_log_di_transazione_applicato(self):
        tp = {c["Nome del valore"]: c for c in self.hits("Percorsi digitati in Esplora file (TypedPaths)")}
        self.assertEqual(tp["url2"]["Percorso digitato"], r"D:\Dati")   # il log ha cambiato il valore
        av = [r[0] for r in self.caso.db.execute("SELECT messaggio FROM v_errori WHERE livello = 'avviso'")]
        self.assertTrue(any("log di transazione applicati" in m for m in av), av)

    def test_ricerche_run_reti_office_remoto(self):
        ww = {c["Ordine"]: c["Termine cercato"] for c in self.hits("Ricerche in Esplora file (WordWheelQuery)")}
        self.assertEqual(ww, {1: "contratto", 2: "fattura"})
        rm = {c["Ordine"]: c["Comando"] for c in self.hits("Finestra Esegui (RunMRU)")}
        self.assertEqual(rm, {1: "mstsc /v:192.0.2.20", 2: "cmd"})
        rete = self.hits("Unità di rete mappate")[0]
        self.assertEqual((rete["Percorso remoto"], rete["Lettera unità"]), (r"\\192.0.2.10\dati", "Z"))
        mp = {c["Nome"]: c["Tipo"] for c in self.hits("MountPoints2")}
        self.assertEqual(mp[r"\\192.0.2.10\condivisa"], "condivisione di rete")          # CPC escluso
        off = self.hits("Office - Documenti recenti")[0]
        self.assertEqual((off["Percorso o URL"], off["Applicazione"], off["Ultimo accesso - UTC"]),
                         (r"C:\Users\mario\Documents\relazione.docx", "Word", "2020-01-01T00:22:00.000000Z"))
        rem = {(c["Programma"], c["Voce"]): c for c in self.hits("Accesso remoto - Impostazioni utente")}
        self.assertEqual(rem[("PuTTY", "server-prova")]["Host"], "192.0.2.40")
        self.assertEqual(rem[("Desktop remoto (mstsc)", "Servers")]["Utente remoto"], "ESEMPIO\\amministratore")

    def test_shellbags(self):
        r = self.riepilogo("sb")
        self.assertEqual((r["n_hit"], r["n_errori"]), (5, 1))     # 5 nodi BagMRU; l'hive rotto
        per = {c["_bagmrupath"].replace("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", "BM"): c for c in self.hits("Shellbags")}
        self.assertEqual(per["BM\\0\\0\\0"]["Path"], "My Computer:C:\\Dati\\")
        self.assertEqual(per["BM\\0\\0\\0"]["MFT Record Number"], 5000)
        self.assertEqual(per["BM\\0\\0\\0"]["Mode"], "Tiles")
        self.assertEqual(per["BM\\0\\0\\0"]["Created Date/Time - Local Time (yyyy-mm-dd)"], "2020-01-01T00:00:02.000000Z")   # FAT = UTC, nessuna conversione
        self.assertEqual(per["BM\\0\\0\\0"]["Modified Date/Time - Local Time"], "2020-01-02T03:04:06.000000Z")
        self.assertEqual(per["BM\\1\\0"]["Path"], "Downloads:Archivio\\")
        self.assertEqual(per["BM\\1\\0"]["MFT Record Number"], 6000)            # elemento con estensione versione 7
        self.assertEqual(per["BM\\0"]["Path"], "My Computer:")
        self.assertEqual(per["BM\\0\\0"]["Mode"], "Details")
        self.assertEqual(per["BM\\0\\0\\0"]["Utente"], "mario")
        # prima/ultima interazione: foglia = data della propria chiave; primo dell'MRU = data della chiave genitore
        self.assertEqual(per["BM\\0\\0\\0"]["First Interaction Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:33:00.000000Z")
        self.assertEqual(per["BM\\0\\0\\0"]["Last Interaction Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:32:00.000000Z")
        self.assertNotIn("First Interaction Date/Time - UTC (yyyy-mm-dd)", per["BM\\0"])        # radice: nessuna prima interazione

    def test_pca(self):
        r = self.riepilogo("pca")
        self.assertEqual((r["n_hit"], r["n_errori"]), (3, 1))     # una riga rotta; il file vuoto non è un errore
        per = {(c["File Name"], c.get("Origine")): c for c in self.hits("Program Compatibility Assistant Records")}
        self.assertEqual(per[("strumento.exe", "PcaAppLaunchDic.txt")]["Last Execution Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T10:20:30.123000Z")
        self.assertEqual(per[("a.exe", "PcaGeneralDb0.txt")]["Software Vendor Name"], "Esempio SpA")

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        for s in ("registro_utente", "shellbags", "pca"):
            self.assertEqual(esegui(f"{s}.py", self.caso_dir, self.ing).returncode, 0)
        self.caso.chiudi()
        type(self).caso = casodb.apri(self.caso_dir, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


if __name__ == "__main__":
    unittest.main(verbosity=2)
