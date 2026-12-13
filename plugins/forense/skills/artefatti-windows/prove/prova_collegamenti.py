# /// script
# requires-python = ">=3.11"
# dependencies = ["olefile>=0.46"]
# ///
"""Prova sintetica dedicata del parser `collegamenti` (file .lnk, jump list, cartelle Startup).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_collegamenti.py

Completa `prova_collegamenti_attivita.py` (che resta valida): qui si coprono i rami meno battuti del
parser costruendo byte sintetici di ogni variante del formato .lnk e delle jump list, tutti inventati
(percorsi C:\\..., \\\\server\\share, utente "mario", macchina "pc-prova"; nessun dato reale, nessuna rete):

  - .lnk locale Unicode completo: elenco di elementi shell (radice GUID, volume, file e cartella con
    nome lungo 0xBEEF0004 versioni 8 e con ricerca del nome, risorsa di rete, tipo sconosciuto),
    LinkInfo con intestazione estesa (offset Unicode) ed etichetta di volume Unicode, stringhe,
    blocco tracker (UUID v1), EnvironmentVariableDataBlock, KnownFolderDataBlock, tasto di scelta rapida;
  - .lnk di rete (CommonNetworkRelativeLink con nome Unicode);
  - .lnk ANSI (senza il flag Unicode) con percorso relativo e argomenti;
  - .lnk con tracker dal Droid File ID tutto a zero e con un UUID che non è di versione 1;
  - .lnk con elenco di elementi shell troncato (voce illeggibile) e .lnk con firma errata (va negli errori);
  - jump list automatica (contenitore OLE) con DestList versione 6 (voce con/senza collegamento incorporato,
    collegamento incorporato illeggibile, Droid File ID valorizzato) e flussi senza voce nel DestList
    (collegamento letto a parte, uno illeggibile, flussi da ignorare);
  - jump list automatica con DestList versione 1;
  - jump list automatiche con DestList rotto (troppo corto, voci oltre la fine, percorso oltre la fine);
  - jump list personalizzata con un collegamento valido e uno troncato;
  - cartelle Startup: voci lette dalla tabella `sorgente` del caso (una Roaming valida, una Local da saltare,
    una in ProgramData senza elenco del file system ma con il collegamento in ingresso).

Date in ora locale nella fonte: nessuna. Lancia il parser dalla riga di comando come l'orchestratore, poi
rilancia per verificare che non nascano doppioni.
"""
import struct
import sys
import unittest
import uuid
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import casodb            # noqa: E402
import _ntfs_comune as nc  # noqa: E402

FT = 132223104000000000            # 2020-01-01T00:00:00Z
SEC = 10_000_000
CLSID = bytes.fromhex("0114020000000000c000000000000046")
FINE, LIBERO = 0xFFFFFFFE, 0xFFFFFFFF
RECENT = "Users/mario/AppData/Roaming/Microsoft/Windows/Recent"
AUTO = f"{RECENT}/AutomaticDestinations"
CUST = f"{RECENT}/CustomDestinations"
STARTUP_ROAMING = "Users/mario/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/avvio.lnk"
STARTUP_LOCALE = "Users/mario/AppData/Local/Microsoft/Windows/Start Menu/Programs/Startup/locale.lnk"
STARTUP_PROGDATA = "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/esterno.lnk"


# ---------------------------------------------------------------- costruttori .lnk

def header(flag, attr=0x20, tasto=0, t_cre=FT, t_acc=FT + 2 * SEC, t_mod=FT + SEC, dim=4096, show=1):
    h = struct.pack("<I", 0x4C) + CLSID
    h += struct.pack("<IIQQQIiIH", flag, attr, t_cre, t_acc, t_mod, dim, 0, show, tasto) + b"\0" * 10
    return h


def _item(d):
    return struct.pack("<H", len(d) + 2) + d


def shellitem_root(guid_str):
    return _item(bytes([0x1F, 0x00]) + uuid.UUID(guid_str).bytes_le)


def shellitem_volume(name="C:\\"):
    return _item(bytes([0x2F]) + name.encode("cp1252") + b"\0")


def shellitem_file(name_ansi, long_name, tipo=0x32, ver=8):
    body = bytes([tipo]) + b"\x00" * 11 + name_ansi.encode("cp1252") + b"\0"
    if len(body) % 2:
        body += b"\0"
    off = {7: 38, 8: 42, 9: 46}.get(ver)
    beef = struct.pack("<HH", 0, ver) + b"\x04\x00\xef\xbe"
    if off is not None:
        beef += b"\x00" * (off - 8) + long_name.encode("utf-16-le") + b"\0\0"
    else:                                       # versione ignota: il parser cerca il nome breve in UTF-16
        beef += b"\x00" * 30 + name_ansi.encode("utf-16-le") + b"\0\0"
    return _item(body + beef)


def shellitem_net(share="\\\\host\\s"):
    return _item(bytes([0xC3, 0, 0, 0, 0]) + share.encode("cp1252") + b"\0")


def shellitem_unknown():
    return _item(bytes([0x61, 0, 0, 0]))


def volumeid_unicode(seriale=0x1234ABCD, tipo_u=3, label="SISTEMA"):
    lab = label.encode("utf-16-le") + b"\0\0"
    body = struct.pack("<IIII", 0, tipo_u, seriale, 0x14) + struct.pack("<I", 24) + b"A\0\0\0" + lab
    return struct.pack("<I", len(body)) + body[4:]


def linkinfo_local(percorso, vol):
    o_vol = 36
    loc_u = percorso.encode("utf-16-le") + b"\0\0"
    o_loc_u = o_vol + len(vol)
    o_suf_u = o_loc_u + len(loc_u)
    body = vol + loc_u + b"\0\0"
    tot = 36 + len(body)
    hdr = struct.pack("<IIIIIII", tot, 0x24, 1, o_vol, 0, 0, 0) + struct.pack("<II", o_loc_u, o_suf_u)
    return hdr + body


def linkinfo_local_ansi(percorso, label="DOS", seriale=0xAABBCCDD):
    o_vol = 28
    vol = struct.pack("<IIII", 0, 3, seriale, 0x10) + label.encode("cp1252") + b"\0"
    vol = struct.pack("<I", len(vol)) + vol[4:]
    o_loc = o_vol + len(vol)
    loc = percorso.encode("cp1252") + b"\0"
    o_suf = o_loc + len(loc)
    tot = 28 + len(vol) + len(loc) + 1
    hdr = struct.pack("<IIIIIII", tot, 0x1C, 1, o_vol, o_loc, 0, o_suf)
    return hdr + vol + loc + b"\0"


def linkinfo_net(share, suffisso="file.txt"):
    o_rete = 28
    nome_u = share.encode("utf-16-le") + b"\0\0"
    rete_body = struct.pack("<IIIII", 0, 0, 0x18, 0, 0) + struct.pack("<I", 0x1C) + b"\\\\SRV\0"
    while len(rete_body) < 0x1C:
        rete_body += b"\0"
    rete_body = rete_body[:0x1C] + nome_u
    rete = struct.pack("<I", len(rete_body)) + rete_body[4:]
    o_suf = o_rete + len(rete)
    suf = suffisso.encode("cp1252") + b"\0"
    tot = 28 + len(rete) + len(suf)
    hdr = struct.pack("<IIIIIII", tot, 0x1C, 2, 0, 0, o_rete, o_suf)
    return hdr + rete + suf


def strings_block(unicode_, *vals):
    out = b""
    for s in vals:
        if s is None:
            continue
        out += struct.pack("<H", len(s)) + (s.encode("utf-16-le") if unicode_ else s.encode("cp1252"))
    return out


def tracker(macchina="pc-prova", droid_file=None, birth_file=None, droid_vol=None, birth_vol=None):
    droid_file = droid_file if droid_file is not None else b"\x33" * 16
    birth_file = birth_file if birth_file is not None else b"\x44" * 16
    droid_vol = droid_vol if droid_vol is not None else b"\x11" * 16
    birth_vol = birth_vol if birth_vol is not None else b"\x22" * 16
    b = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + macchina.encode("cp1252").ljust(16, b"\0")
    return b + droid_vol + droid_file + birth_vol + birth_file


def env_block(path="C:\\env\\target.exe"):
    b = struct.pack("<II", 0x314, 0xA0000001)
    b += path.encode("cp1252").ljust(260, b"\0") + path.encode("utf-16-le").ljust(520, b"\0")
    return b[:0x314].ljust(0x314, b"\0")


def knownfolder_block(guid_str="645ff040-5081-101b-9f08-00aa002f954e"):
    return struct.pack("<II", 0x1C, 0xA000000B) + uuid.UUID(guid_str).bytes_le + struct.pack("<I", 0)


def fine8():
    return struct.pack("<II", 0, 0)            # blocco finale da 8 byte: dim < 4 interrompe l'ExtraData


def uuid_v1(nodo=b"\xaa\xbb\xcc\xdd\xee\xff"):
    t = FT + 0x01B21DD213814000 - 116444736000000000
    return uuid.UUID(fields=(t & 0xFFFFFFFF, (t >> 32) & 0xFFFF, ((t >> 48) & 0x0FFF) | 0x1000, 0x80, 0x01, int.from_bytes(nodo, "big")))


def lnk_locale_completo():
    flag = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80
    d = header(flag, tasto=0x0141)
    items = b"".join([
        shellitem_root("20d04fe0-3aea-1069-a2d8-08002b30309d"),
        shellitem_volume("C:\\"),
        shellitem_file("file8.txt", "NomeLungo8.txt", tipo=0x32, ver=8),
        shellitem_file("dir10", "NomeLungo10", tipo=0x31, ver=10),
        shellitem_net("\\\\host\\s"),
        shellitem_unknown(),
    ]) + b"\x00\x00"
    d += struct.pack("<H", len(items)) + items
    d += linkinfo_local("C:\\Dati\\prova.txt", volumeid_unicode())
    d += strings_block(True, "Descrizione", ".\\rel.exe", "C:\\work", "-a -b", "C:\\icona.ico")
    u = uuid_v1()
    d += tracker(droid_file=u.bytes_le, birth_file=u.bytes_le)
    d += env_block() + knownfolder_block() + fine8()
    return d


def lnk_rete():
    return header(0x02 | 0x80) + linkinfo_net("\\\\server\\share\\dir") + fine8()


def lnk_ansi():
    d = header(0x02 | 0x08 | 0x20)             # niente flag Unicode
    d += linkinfo_local_ansi("C:\\ansi\\path.exe")
    d += strings_block(False, ".\\relativo.exe", "-x")
    return d + fine8()


def lnk_droid_zero():
    d = header(0x02 | 0x80) + linkinfo_local("C:\\z.txt", volumeid_unicode())
    d += tracker(droid_file=b"\x00" * 16, birth_file=b"\x00" * 16, droid_vol=b"\x00" * 16, birth_vol=b"\x00" * 16)
    return d + fine8()


def lnk_droid_non_v1():
    d = header(0x02 | 0x80) + linkinfo_local("C:\\y.txt", volumeid_unicode())
    u4 = uuid.UUID("054ecb13-a603-4db3-82d2-1bb58c887f56")       # versione 4
    d += tracker(droid_file=u4.bytes_le, birth_file=u4.bytes_le)
    return d + fine8()


def lnk_idlist_rotto():
    d = header(0x01 | 0x80)
    blob = struct.pack("<H", 50) + b"\xAA\xBB"                   # la voce dichiara 50 byte, ce ne sono 2
    d += struct.pack("<H", len(blob)) + blob + b"\x00\x00"
    return d + fine8()


def lnk_semplice(path, args="/x"):
    d = header(0x02 | 0x80 | (0x20 if args else 0)) + linkinfo_local(path, volumeid_unicode())
    if args:
        d += strings_block(True, None, None, None, args, None)
    return d + fine8()


# ---------------------------------------------------------------- jump list

def destlist_v6(voci):
    d = struct.pack("<II", 6, len(voci)) + b"\0" * 24
    for eid, perc, cnt, pin, ft, droid in voci:
        e = bytearray(130)
        e[72:72 + 7] = b"pc-prova"[:7]
        if droid:
            e[24:40] = b"\x55" * 16
            e[56:72] = b"\x66" * 16
        struct.pack_into("<I", e, 88, eid)
        struct.pack_into("<f", e, 96, 1.5)
        struct.pack_into("<QI", e, 100, ft, pin)
        struct.pack_into("<I", e, 116, cnt)
        struct.pack_into("<H", e, 128, len(perc))
        d += bytes(e) + perc.encode("utf-16-le") + b"\0" * 4
    return d


def destlist_v1(voci):
    d = struct.pack("<II", 1, len(voci)) + b"\0" * 24
    for eid, perc, cnt, pin, ft in voci:
        e = bytearray(108)
        e[72:72 + 7] = b"pc-prova"[:7]
        struct.pack_into("<I", e, 88, eid)
        struct.pack_into("<f", e, 92, float(cnt))
        struct.pack_into("<Q", e, 96, ft)
        struct.pack_into("<I", e, 104, pin)
        d += bytes(e) + struct.pack("<H", len(perc)) + perc.encode("utf-16-le")
    return d


def destlist_v1_grezzo(n_voci_dichiarate):
    return struct.pack("<II", 1, n_voci_dichiarate) + b"\0" * 24 + b"\0" * 50   # voce troncata


def destlist_v6_grezzo(n_voci_dichiarate, perc="C:\\a.txt", strlen=None, trailing=True):
    d = struct.pack("<II", 6, n_voci_dichiarate) + b"\0" * 24
    e = bytearray(130)
    e[72:72 + 7] = b"pc-prova"[:7]
    struct.pack_into("<QI", e, 100, FT, 0)
    struct.pack_into("<H", e, 128, strlen if strlen is not None else len(perc))
    d += bytes(e) + perc.encode("utf-16-le") + (b"\0" * 4 if trailing else b"")
    return d


def crea_cfb(flussi):
    """Contenitore OLE (CFB v3) minimo con flussi arbitrari, tutti nel mini stream."""
    mini, voci, minifat = bytearray(), [], []
    for nome, dati in flussi.items():
        n = max(1, -(-len(dati) // 64))
        primo = len(mini) // 64
        mini += dati.ljust(n * 64, b"\0")
        minifat += [primo + i + 1 for i in range(n - 1)] + [FINE]
        voci.append((nome, primo, len(dati)))
    assert len(minifat) <= 128, "mini stream troppo grande per la prova"
    n_ms = max(1, -(-len(mini) // 512))
    mini = bytes(mini).ljust(n_ms * 512, b"\0")
    n_dir = max(1, -(-(len(voci) + 1) // 4))
    dir_start, mini_start = 2, 2 + n_dir
    fat = [0xFFFFFFFD, FINE]
    fat += [dir_start + i + 1 if i + 1 < n_dir else FINE for i in range(n_dir)]
    fat += [mini_start + i + 1 if i + 1 < n_ms else FINE for i in range(n_ms)]
    fat += [LIBERO] * (128 - len(fat))
    minifat += [LIBERO] * (128 - len(minifat))

    def voce(nome, tipo, sx, dx, figlio, inizio, dim):
        n16 = nome.encode("utf-16-le") + b"\0\0" if nome else b""
        return (n16.ljust(64, b"\0") + struct.pack("<HBBIII", len(n16), tipo, 1, sx, dx, figlio)
                + b"\0" * 16 + struct.pack("<IQQIQ", 0, 0, 0, inizio, dim))
    dirs = [voce("Root Entry", 5, LIBERO, LIBERO, 1, mini_start, len(mini))]
    for i, (nome, primo, dim) in enumerate(voci):
        dirs.append(voce(nome, 2, LIBERO, i + 2 if i + 1 < len(voci) else LIBERO, LIBERO, primo, dim))
    while len(dirs) % 4:
        dirs.append(voce("", 0, LIBERO, LIBERO, LIBERO, 0, 0))
    intest = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    intest += struct.pack("<IIIIIIIII", 0, 1, dir_start, 0, 4096, 1, 1, FINE, 0)
    intest += struct.pack("<I", 0) + struct.pack("<I", LIBERO) * 108
    assert len(intest) == 512
    return intest + struct.pack("<128I", *fat) + struct.pack("<128I", *minifat) + b"".join(dirs) + mini


# ---------------------------------------------------------------- preparazione del caso

def prepara(base: Path, cartella: Path):
    ing = cartella / "estratti" / "P1"

    def metti(rel, dati):
        return nc.scrivi(ing, rel, dati)

    # .lnk semplici (sorgenti 'esterno' create al volo dal parser)
    metti(f"{RECENT}/a_completo.lnk", lnk_locale_completo())
    metti(f"{RECENT}/b_rete.lnk", lnk_rete())
    metti(f"{RECENT}/c_ansi.lnk", lnk_ansi())
    metti(f"{RECENT}/d_droid_zero.lnk", lnk_droid_zero())
    metti(f"{RECENT}/e_droid_nonv1.lnk", lnk_droid_non_v1())
    metti(f"{RECENT}/f_idlist.lnk", lnk_idlist_rotto())
    metti(f"{RECENT}/rotto.lnk", b"non e' un collegamento" * 5)

    # jump list automatica ricca
    jl1 = crea_cfb({
        "DestList": destlist_v6([
            (1, "C:\\Programmi\\app.exe", 7, 0xFFFFFFFF, FT + 5 * SEC, True),
            (2, "C:\\Dati\\b.txt", 3, 0, FT + 2 * SEC, False),
            (3, "C:\\Dati\\c.txt", 1, 0xFFFFFFFF, FT, False),
        ]),
        "1": lnk_semplice("C:\\Programmi\\app.exe", "/x"),
        "2": b"collegamento illeggibile" * 2,
        "a": lnk_semplice("C:\\extra\\e.exe", "/e"),
        "b": b"non e' un lnk",
        "DestListPropertyStore1": b"\0" * 16,
        "zzz": b"\0" * 16,
    })
    metti(f"{AUTO}/1b4dd67f29cb1962.automaticDestinations-ms", jl1)
    # DestList versione 1
    jl2 = crea_cfb({"DestList": destlist_v1([(1, "C:\\v1\\a.txt", 4, 0xFFFFFFFF, FT + 3 * SEC)]),
                    "1": lnk_semplice("C:\\v1\\a.txt", "/v1")})
    metti(f"{AUTO}/5f7b5f1e01b83767.automaticDestinations-ms", jl2)
    # DestList rotti: troppo corto, voci oltre la fine, percorso oltre la fine
    metti(f"{AUTO}/aaaaaaaaaaaaaaa1.automaticDestinations-ms", crea_cfb({"DestList": b"corto"}))
    metti(f"{AUTO}/aaaaaaaaaaaaaaa2.automaticDestinations-ms", crea_cfb({"DestList": destlist_v6_grezzo(5)}))
    metti(f"{AUTO}/aaaaaaaaaaaaaaa3.automaticDestinations-ms",
          crea_cfb({"DestList": destlist_v6_grezzo(1, strlen=9999, trailing=False)}))
    metti(f"{AUTO}/aaaaaaaaaaaaaaa4.automaticDestinations-ms",
          crea_cfb({"DestList": destlist_v1_grezzo(1)}))        # versione 1 con voce troncata

    # jump list personalizzata: uno valido, uno troncato
    cust = b"\0" * 8 + lnk_semplice("C:\\Programmi\\uno.exe", "/uno")
    cust += C_FIRMA + b"\x00" * 4 + b"\xab\xfb\xbf\xba"
    metti(f"{CUST}/aabbccddeeff0011.customDestinations-ms", cust)

    # .lnk delle cartelle Startup (con riga sorgente/estratto per avere un percorso sul volume)
    f_avvio = metti(STARTUP_ROAMING, lnk_semplice("C:\\Startup\\avvio.exe", "/go"))
    f_esterno = metti(STARTUP_PROGDATA, lnk_semplice("C:\\Startup\\esterno.exe", "/ext"))

    caso = casodb.apri(cartella)
    try:
        s_avvio = caso.aggiungi_sorgente("file", STARTUP_ROAMING, dimensione=111,
                                         modificato_utc="2020-05-05T12:00:00Z")
        caso.aggiungi_sorgente("file", STARTUP_LOCALE, dimensione=222,
                               modificato_utc="2020-05-06T12:00:00Z")          # Local: salta RE_AVVIO
        s_esterno = caso.aggiungi_sorgente("esterno", STARTUP_PROGDATA, dimensione=333,
                                           modificato_utc="2020-05-07T12:00:00Z")
        caso.registra_estratto(s_avvio, f_avvio, "lnk", f_avvio.stat().st_size, None, None, None)
        caso.registra_estratto(s_esterno, f_esterno, "lnk", f_esterno.stat().st_size, None, None, None)
        caso.db.commit()
    finally:
        caso.chiudi()
    return ing


# firma di un .lnk, per la jump list personalizzata (stessa di collegamenti.FIRMA_LNK)
C_FIRMA = bytes.fromhex("4c0000000114020000000000c000000000000046")


# ---------------------------------------------------------------- prova

class ProvaCollegamenti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp, base, cls.cartella = nc.caso_nuovo()
        cls.ing = prepara(base, cls.cartella)
        cls.proc, cls.riep = nc.lancia("collegamenti.py", cls.cartella, cls.ing, ambito="P1")
        cls.caso = casodb.apri(cls.cartella, sola_lettura=True)

    @classmethod
    def tearDownClass(cls):
        cls.caso.chiudi()
        cls._tmp.cleanup()

    def hit(self, tipo):
        return nc.hit_di(self.caso, tipo)

    def errori(self, livello="errore"):
        return [r[0] for r in self.caso.db.execute(
            "SELECT dove FROM v_errori WHERE livello = ?", (livello,)).fetchall()]

    def test_riuscita(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertIsNotNone(self.riep)
        self.assertEqual(self.riep["stato"], "riuscita")

    def test_lnk_files(self):
        c = {h["Flag del collegamento"]: h for h in self.hit("LNK Files")}
        # 8 .lnk leggibili (a,b,c,d,e,f, avvio, esterno); rotto.lnk va negli errori
        self.assertEqual(len(self.hit("LNK Files")), 8)
        a = next(h for h in self.hit("LNK Files") if h.get("Descrizione") == "Descrizione")
        self.assertEqual(a["Linked Path"], "C:\\Dati\\prova.txt")
        # il file usa il nome lungo (versione 8); la cartella, versione ignota, ricade sul nome breve "dir10"
        self.assertEqual(a["Percorso dagli elementi shell"], "C:\\NomeLungo8.txt\\dir10\\\\\\host\\s")
        self.assertEqual(a["Percorso del bersaglio (variabile d'ambiente)"], "C:\\env\\target.exe")
        self.assertEqual((a["Volume Name"], a["Volume Serial Number"]), ("SISTEMA", "1234ABCD"))
        self.assertEqual(a["MAC Address"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(a["Net Bios Name"], "pc-prova")
        self.assertEqual(a["Tasto di scelta rapida"], "0x0141")
        self.assertEqual(a["Cartella di lavoro"], "C:\\work")
        self.assertEqual(a["Arguments"], "-a -b")
        self.assertEqual(a["Droid File ID - data UUID - UTC"], "2020-01-01T00:00:00.000000Z")
        rete = next(h for h in self.hit("LNK Files") if h.get("Percorso di rete"))
        self.assertEqual(rete["Percorso di rete"], "\\\\server\\share\\dir\\file.txt")
        self.assertEqual(rete["Linked Path"], "\\\\server\\share\\dir\\file.txt")
        ansi = next(h for h in self.hit("LNK Files") if h.get("Percorso relativo") == ".\\relativo.exe")
        self.assertEqual((ansi["Linked Path"], ansi["Arguments"], ansi["Volume Name"]), ("C:\\ansi\\path.exe", "-x", "DOS"))
        # tracker con Droid File ID tutto a zero: niente MAC, niente Droid File ID
        zero = next(h for h in self.hit("LNK Files") if h.get("Linked Path") == "C:\\z.txt")
        self.assertNotIn("MAC Address", zero)
        self.assertNotIn("Droid File ID", zero)
        # UUID non versione 1: Droid File ID presente ma senza MAC né data UUID
        nonv1 = next(h for h in self.hit("LNK Files") if h.get("Linked Path") == "C:\\y.txt")
        self.assertIn("Droid File ID", nonv1)
        self.assertNotIn("MAC Address", nonv1)
        self.assertNotIn("Droid File ID - data UUID - UTC", nonv1)

    def test_lnk_errore(self):
        self.assertIn("rotto.lnk", self.errori("errore"))

    def test_jump_automatica(self):
        auto = [h for h in self.hit("Jump Lists") if h.get("Jump List Type") == "Automatic"]
        a1 = next(h for h in auto if h.get("Entry ID") == 1)
        self.assertEqual((a1["Access Count"], a1["Pin Status"], a1["Data"]), (7, "Not Pinned", "C:\\Programmi\\app.exe"))
        self.assertEqual(a1["Last Access Date/Time - UTC (yyyy-mm-dd)"], "2020-01-01T00:00:05.000000Z")
        self.assertEqual((a1["Linked Path"], a1["Arguments"]), ("C:\\Programmi\\app.exe", "/x"))
        self.assertEqual(a1["Versione del DestList"], 6)
        self.assertIn("Droid File ID", a1)                       # voce del DestList con Droid File ID valorizzato
        a3 = next(h for h in auto if h.get("Entry ID") == 3)
        self.assertNotIn("Linked Path", a3)                      # nessun flusso incorporato
        # flusso 'a' senza voce nel DestList: letto a parte
        extra = next(h for h in auto if h.get("Linked Path") == "C:\\extra\\e.exe")
        self.assertEqual(extra["Entry ID"], int("a", 16))
        # DestList versione 1
        v1 = next(h for h in auto if h.get("Versione del DestList") == 1)
        self.assertEqual((v1["Entry ID"], v1["Access Count"], v1["Data"]), (1, 4, "C:\\v1\\a.txt"))

    def test_jump_errori_destlist(self):
        avvisi = self.errori("avviso")
        self.assertTrue(any("DestList illeggibile" in (a or "") for a in avvisi) or
                        any("DestList" in (m[0] or "") for m in self.caso.db.execute(
                            "SELECT messaggio FROM v_errori WHERE livello='avviso'")))
        msgs = [m[0] for m in self.caso.db.execute("SELECT messaggio FROM v_errori").fetchall()]
        self.assertTrue(any("DestList illeggibile" in (m or "") for m in msgs), msgs)

    def test_jump_personalizzata(self):
        cust = [h for h in self.hit("Jump Lists") if h.get("Jump List Type") == "Custom"]
        self.assertEqual([h["Linked Path"] for h in cust], ["C:\\Programmi\\uno.exe"])
        self.assertTrue(any("offset" in (e or "") for e in self.errori("errore")))

    def test_startup(self):
        s = self.hit("Startup Items")
        per = {h["Percorso del file di avvio"].lower(): h for h in s}
        self.assertIn(STARTUP_ROAMING.lower(), per)
        self.assertIn(STARTUP_PROGDATA.lower(), per)             # dalla cartella senza elenco del file system
        self.assertNotIn(STARTUP_LOCALE.lower(), per)            # Local: non corrisponde a RE_AVVIO
        self.assertEqual(per[STARTUP_ROAMING.lower()]["Program Name"], "avvio.lnk")
        self.assertEqual(per[STARTUP_ROAMING.lower()]["Path"], "C:\\Startup\\avvio.exe /go")
        self.assertEqual(per[STARTUP_ROAMING.lower()]["Last Modified Date/Time - UTC (yyyy-mm-dd)"], "2020-05-05T12:00:00.000000Z")
        self.assertEqual(per[STARTUP_PROGDATA.lower()]["Program Name"], "esterno.lnk")
        self.assertEqual(per[STARTUP_PROGDATA.lower()]["Path"], "C:\\Startup\\esterno.exe /ext")

    def test_rilancio_senza_doppioni(self):
        prima = self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        self.caso.chiudi()
        proc, _ = nc.lancia("collegamenti.py", self.cartella, self.ing, ambito="P1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        type(self).caso = casodb.apri(self.cartella, sola_lettura=True)
        self.assertEqual(self.caso.db.execute("SELECT count(*) FROM hit").fetchone()[0], prima)


if __name__ == "__main__":
    unittest.main(verbosity=2)
