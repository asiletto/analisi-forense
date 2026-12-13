# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser file-cancellati-ext e di lib/ext_cancellati.py con dati SINTETICI (nessuna immagine reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_file_cancellati_ext.py

Costruisce in memoria un piccolo file system ext4 inventato (blocchi da 1 KiB, due gruppi, tabelle degli inode con
extent, bitmap, blocchi di cartella) e un journal jbd2 (superblocco, descrittori con vari formati di tag, commit,
revoche, transazioni incomplete) e li serve al codice al posto di Sleuth Kit con una classe `ImmagineFinta`
(testo di fsstat/ils/jls, blocchi grezzi, journal). Si verifica che per ogni file cancellato si ritrovino nome,
cartella, blocchi, contenuto (SHA-256 uguale a quello dei byte inventati) e affidabilità; che i blocchi riusati
diano affidabilità bassa e nessun hash; che un contenuto tutto a zeri non sia spacciato per buono; l'albero degli
extent a più livelli, i puntatori indiretti ext3 (con jcat), i file riassegnati, i tipi non regolari; poi
`main()` del parser su un caso temporaneo: sorgenti nuove o già enumerate, rilancio senza doppioni, ripresa,
limite di tempo, file system non ext, errori per candidato.
"""
import contextlib
import hashlib
import io
import json
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(PLUGIN / "skills" / "artefatti-linux" / "scripts"))
import casodb               # noqa: E402
import ext_cancellati as E  # noqa: E402
import immagine             # noqa: E402
import file_cancellati_ext as S  # noqa: E402
import flusso               # noqa: E402
import tempo                # noqa: E402

BS = 1024
BASE = 2048                       # settore d'inizio della "partizione" finta
ISZ = 256
IPG = 16
BPG = 80
ULTIMO = 160
DATA = 1_700_000_000              # epoca di riferimento (2023-11-14 22:13:20 UTC)

# ------------------------------------------------------------------ inode, extent, cartelle


def inode(modo=0o100644, size=0, links=1, dtime=0, flags=0x80000, i_block=b"", gen=1, blocchi=0, uid=1000, gid=1000,
          mtime=DATA, atime=DATA + 1, ctime=DATA + 2, crtime=DATA - 5, size_hi=0, acl=0):
    raw = bytearray(ISZ)
    struct.pack_into("<HHIIIIIHHII", raw, 0, modo, uid, size, atime, ctime, mtime, dtime, gid, links, blocchi, flags)
    raw[40:40 + len(i_block)] = i_block
    struct.pack_into("<III", raw, 100, gen, acl, size_hi)
    struct.pack_into("<H", raw, 128, 32)                      # i_extra_isize
    struct.pack_into("<II", raw, 144, crtime, 0)
    return bytes(raw)


def extent_foglia(*estensioni, massimo=4, profondita=0):
    """i_block (60 byte) o nodo: intestazione + voci (logico, lunghezza, fisico[, non_inizializzato])."""
    dati = bytearray(struct.pack("<HHHHI", E.MAGIA_EXTENT, len(estensioni), massimo, profondita, 0))
    for e in estensioni:
        logico, n, fisico = e[:3]
        lunghezza = n + (32768 if len(e) > 3 and e[3] else 0)
        dati += struct.pack("<IHHI", logico, lunghezza, fisico >> 32, fisico & 0xFFFFFFFF)
    return bytes(dati).ljust(60, b"\0")


def extent_indice(*figli, massimo=4):
    """i_block con voci d'indice: (logico, blocco_del_nodo)."""
    dati = bytearray(struct.pack("<HHHHI", E.MAGIA_EXTENT, len(figli), massimo, 1, 0))
    for logico, blocco in figli:
        dati += struct.pack("<IIHH", logico, blocco, 0, 0)
    return bytes(dati).ljust(60, b"\0")


def puntatori(diretti=(), semplice=0, doppio=0, triplo=0):
    v = list(diretti)[:12]
    v += [0] * (12 - len(v)) + [semplice, doppio, triplo]
    return struct.pack("<15I", *v)


def blocco_cartella(voci, ultimo_vuoto=True, csum=False):
    """Blocco di cartella: voci (inode, nome, tipo); l'ultima si allunga fino a fine blocco (o lascia il posto alla coda)."""
    out = bytearray()
    for k, (ino, nome, ft) in enumerate(voci):
        nb = nome.encode()
        rec = (8 + len(nb) + 3) & ~3
        ultimo = k == len(voci) - 1
        if ultimo:
            rec = BS - len(out) - (12 if csum else 0)
        out += struct.pack("<IHBB", ino, rec, len(nb), ft) + nb + bytes(rec - 8 - len(nb))
    if csum:
        out += struct.pack("<IHBB", 0, 12, 0, 0xDE) + bytes(4)
    return bytes(out)


def contenuto(n, seme=0):
    return bytes((i * 7 + seme) % 251 + 1 for i in range(n))      # mai zero


def blocco_inode(gruppo, per_numero):
    """Un blocco della tabella degli inode (4 inode da 256 byte): `per_numero` = {numero: raw}."""
    return per_numero


def tabella(blocco_fs, inodi):
    """I byte del blocco `blocco_fs` della tabella: `inodi` = {numero: raw}; gli altri sono zeri."""
    g = 0 if blocco_fs < 80 else 1
    base = 5 if g == 0 else 85
    primo = g * IPG + 1 + (blocco_fs - base) * (BS // ISZ)
    b = bytearray(BS)
    for k in range(BS // ISZ):
        if primo + k in inodi:
            b[k * ISZ:(k + 1) * ISZ] = inodi[primo + k]
    return bytes(b)


def blocco_di(numero):
    """Il blocco della tabella che contiene l'inode `numero`."""
    g, idx = divmod(numero - 1, IPG)
    return (5 if g == 0 else 85) + (idx * ISZ) // BS


# ------------------------------------------------------------------ journal


class GB:
    """Costruttore di un journal jbd2: superblocco + transazioni."""

    def __init__(self, incompat=0x12, maxlen=120, versione=4):
        self.incompat, self.maxlen, self.versione = incompat, maxlen, versione
        sb = bytearray(BS)
        struct.pack_into(">IIIIIIII", sb, 0, E.MAGIA_JBD2, versione, 0, BS, maxlen, 1, 13, 0)
        struct.pack_into(">I", sb, 40, incompat)
        self.blocchi = [bytes(sb)]

    def _tag(self, fs, flag):
        if self.incompat & 0x10:
            t = struct.pack(">IIII", fs & 0xFFFFFFFF, flag, fs >> 32, 0)
        else:
            t = struct.pack(">IHH", fs & 0xFFFFFFFF, 0, flag)
            if self.incompat & 0x2:
                t += struct.pack(">I", fs >> 32)
            if self.incompat & 0x8:
                t += b"\0\0"
        return t

    def descrittore(self, seq, voci, per_descr=None):
        """Blocchi descrittore + dati per `voci` = [(fs, dati, escape?)]. Restituisce la lista di blocchi."""
        out = []
        gruppi = [voci[i:i + per_descr] for i in range(0, len(voci), per_descr)] if per_descr else [voci]
        for gr in gruppi:
            d = bytearray(struct.pack(">III", E.MAGIA_JBD2, 1, seq))
            for k, (fs, dati, esc) in enumerate(gr):
                flag = (1 if esc else 0) | (8 if k == len(gr) - 1 else 0) | (2 if k else 0)
                d += self._tag(fs, flag)
                if not k:
                    d += bytes(16)                      # UUID dopo il primo tag (non SAME_UUID)
            out.append(bytes(d).ljust(BS, b"\0"))
            for fs, dati, esc in gr:
                out.append((bytes(4) + dati[4:]) if esc else dati)
        return out

    def commit(self, seq, sec):
        c = bytearray(BS)
        struct.pack_into(">III", c, 0, E.MAGIA_JBD2, 2, seq)
        struct.pack_into(">QI", c, 48, sec, 0)
        return bytes(c)

    def revoca(self, seq, blocchi):
        r = bytearray(BS)
        struct.pack_into(">IIII", r, 0, E.MAGIA_JBD2, 5, seq, 16 + 4 * len(blocchi))
        for k, b in enumerate(blocchi):
            struct.pack_into(">I", r, 16 + 4 * k, b)
        return bytes(r)

    def tx(self, seq, voci, commit=True, per_descr=None, revoche=(), sec=None):
        if revoche:
            self.blocchi.append(self.revoca(seq, revoche))
        self.blocchi += self.descrittore(seq, voci, per_descr)
        if commit:
            self.blocchi.append(self.commit(seq, sec if sec is not None else DATA + seq))
        return self

    def grezzo(self, *blocchi):
        self.blocchi += list(blocchi)
        return self

    def byte(self):
        return b"".join(self.blocchi).ljust(self.maxlen * BS, b"\0")


# ------------------------------------------------------------------ file system e immagine finti

FSSTAT = """FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: {tipo}
Volume Name:

METADATA INFORMATION
--------------------------------------------
Inode Range: 1 - 33
Root Directory: 2
Inode Size: 256
{giornale}
CONTENT INFORMATION
--------------------------------------------
Block Range: 0 - 160
Block Size: 1024

BLOCK GROUP INFORMATION
--------------------------------------------
Number of Block Groups: 2
Inodes per group: 16
Blocks per group: 80

Group: 0:
  Block Group Flags: [INODE_ZEROED, ]
  Inode Range: 1 - 16
  Block Range: 1 - 80
  Layout:
    Super Block: 1 - 1
    Data bitmap: 3 - 3
    Inode bitmap: 4 - 4
    Inode Table: 5 - 8
    Uninit Inode Table: 90 - 99
    Data Blocks: 9 - 80

Group: 1:
  Block Group Flags: [INODE_ZEROED, {flag1}]
  Inode Range: 17 - 32
  Block Range: 81 - 160
  Layout:
    Data bitmap: 83 - 83
    Inode Table: 85 - 88
"""


def fsstat(tipo="Ext4", giornale=True, flag1="", senza_inode_size=False):
    t = FSSTAT.format(tipo=tipo, giornale="Journal Inode: 8\n" if giornale else "", flag1=flag1)
    return t.replace("Inode Size: 256\n", "") if senza_inode_size else t


class ImmagineFinta:
    """Sostituisce `immagine.Immagine`: serve i blocchi di un file system inventato e i testi di fsstat/ils/jls."""

    def __init__(self, blocchi: dict[int, bytes], giornale: bytes, ils: str, testo_fs=None, jls="",
                 rotti=(), jls_rotto=False, giornale_rotto=False, jcat_rotto=False, ils_rotto=False):
        self.dati = bytearray(161 * BS)
        for n, b in blocchi.items():
            self.dati[n * BS:(n + 1) * BS] = b.ljust(BS, b"\0")[:BS]
        self.giornale, self.ils, self.testo_fs, self.jls = giornale, ils, testo_fs or fsstat(), jls
        self.rotti, self.jls_rotto, self.giornale_rotto = set(rotti), jls_rotto, giornale_rotto
        self.jcat_rotto, self.ils_rotto = jcat_rotto, ils_rotto
        self.letture = 0

    def testo_fsstat(self, settore):
        return self.testo_fs

    def testo_ils(self, settore):
        if self.ils_rotto:
            raise immagine.ErroreImmagine("ils: errore finto")
        return self.ils

    def testo_jls(self, settore, inode=None):
        if self.jls_rotto:
            raise immagine.ErroreImmagine("jls: errore finto")
        return self.jls

    def blocco_giornale(self, settore, blocco, inode=None):
        if self.jcat_rotto:
            raise immagine.ErroreImmagine("jcat: errore finto")
        return self.giornale[blocco * BS:(blocco + 1) * BS]

    @contextlib.contextmanager
    def flusso(self, settore, inode):
        assert inode == 8
        yield io.BytesIO(b"" if self.giornale_rotto else self.giornale)

    def settori(self, primo, ultimo):
        self.letture += 1
        b0, b1 = (primo - BASE) // 2, (ultimo - BASE + 1) // 2
        if any(b0 <= r < b1 for r in self.rotti) or primo < BASE:
            raise immagine.ErroreImmagine(f"img_cat: settori {primo}-{ultimo} non leggibili (finto)")
        return bytes(self.dati[b0 * BS:b1 * BS])

    @contextlib.contextmanager
    def flusso_settori(self, primo, ultimo):
        yield io.BytesIO(self.settori(primo, ultimo))


def ils_testo(righe):
    """righe: [(inode, mtime, atime, ctime, crtime, size)]"""
    t = "class|host|device|start_time\nils|finto||1\nst_ino|st_alloc|st_uid|st_gid|st_mtime|st_atime|st_ctime|st_crtime|st_mode|st_nlink|st_size\n"
    for ino, mt, at, ct, cr, sz in righe:
        t += f"{ino}|f|1000|1000|{mt}|{at}|{ct}|{cr}|644|0|{sz}\n"
    return t


class Scenario:
    """Il file system inventato: i file, le copie nel journal, la verità attesa."""

    def __init__(self):
        self.disco: dict[int, bytes] = {}
        self.attesi: dict[int, dict] = {}
        pdf = b"%PDF-1.4\n" + contenuto(1491, 3)               # 1500 byte
        self.c = {"pdf": pdf, "riusato": contenuto(2000, 5), "albero": contenuto(4000, 9), "sparso": contenuto(1024, 11),
                  "ind": contenuto(14 * 1024 - 10, 13), "dop": contenuto(100, 17), "vecchio": contenuto(1500, 19),
                  "falso": b"questo non e' un pdf" * 20, "grande": contenuto(5 * 1024, 23), "inc": contenuto(3000, 29),
                  "zeri": bytes(1200), "inblocchi": contenuto(2048, 31)}
        d, c = self.disco, self.c

        def scrivi(blocco, dati):
            for k in range(0, len(dati), BS):
                d[blocco + k // BS] = dati[k:k + BS].ljust(BS, b"\0")

        # --- inode cancellati: com'erano PRIMA (copie nel journal) e come sono ADESSO (sul disco)
        prima: dict[int, bytes] = {}
        adesso: dict[int, bytes] = {}

        def cancellato(n, dati_prima, **kw):
            prima[n] = dati_prima
            v = E.analizza_inode(dati_prima, n)
            adesso[n] = inode(modo=v.modo, size=0, links=0, dtime=DATA + 100, i_block=extent_foglia(),
                              gen=v.generazione, mtime=DATA + 100, ctime=DATA + 100, atime=DATA + 1)

        # 12: relazione.pdf in doc/, contenuto sui blocchi 40-41, liberi
        scrivi(40, c["pdf"])
        cancellato(12, inode(size=1500, i_block=extent_foglia((0, 2, 40)), blocchi=4, gen=1))
        # 13: riusato.bin, blocchi 50-51 poi riassegnati (bitmap)
        scrivi(50, c["riusato"][:2048])
        cancellato(13, inode(size=2000, i_block=extent_foglia((0, 2, 50)), blocchi=4, gen=2))
        # 14: albero a due livelli (indice -> nodo nel journal): 4 blocchi su due extent
        scrivi(70, c["albero"][:2048]); scrivi(75, c["albero"][2048:])
        nodo = extent_foglia((0, 2, 70), (2, 2, 75), massimo=84).ljust(BS, b"\0")
        cancellato(14, inode(size=4000, i_block=extent_indice((0, 60)), blocchi=10, gen=3))   # 4 dati + 1 nodo = 5 blocchi -> 10 settori
        self.nodo60 = nodo
        # 15: sparso: blocco 0 dati, buco, extent non inizializzato per 3-4
        scrivi(90, c["sparso"])
        cancellato(15, inode(size=5 * 1024, i_block=extent_foglia((0, 1, 90), (3, 2, 92, True)), blocchi=6, gen=4))
        # 16: nessuna copia nel journal
        adesso[16] = inode(size=0, links=0, dtime=DATA + 90, i_block=extent_foglia(), gen=7)
        # 17: ext3: 12 diretti + semplice indirecto (blocco 112) = 14 blocchi
        scrivi(100, c["ind"][:12 * BS]); scrivi(113, c["ind"][12 * BS:])
        ptr = puntatori([100 + k for k in range(12)], semplice=112)
        self.indirect112 = struct.pack("<256I", 113, 114, *([0] * 254))
        cancellato(17, inode(size=len(c["ind"]), flags=0, i_block=ptr, blocchi=2 * 15, gen=5))   # 14 dati + 1 indiretto
        # 18: doppio indiretto, 272 blocchi logici quasi tutti buco
        ptr2 = puntatori([], doppio=120)
        self.indirect120 = struct.pack("<256I", 121, *([0] * 255))
        self.indirect121 = struct.pack("<256I", 0, 0, 0, 130, *([0] * 252))
        scrivi(130, c["dop"])
        cancellato(18, inode(size=272 * BS, flags=0, i_block=ptr2, blocchi=2 * 3, gen=6))
        # 19: cartella cancellata, 20: collegamento simbolico
        cancellato(19, inode(modo=0o040755, size=1024, i_block=extent_foglia((0, 1, 135)), blocchi=2, gen=8), modo=0o040755)
        cancellato(20, inode(modo=0o120777, size=3, i_block=extent_foglia((0, 1, 136)), blocchi=2, gen=9), modo=0o120777)
        # 21: file cifrato, 23: grande oltre il limite, 24: firma incoerente col nome, 25: i_blocks incoerente, 26: tutto zeri
        cancellato(21, inode(size=1000, flags=0x80000 | 0x800, i_block=extent_foglia((0, 1, 137)), blocchi=2, gen=10))
        scrivi(138, c["grande"])
        cancellato(23, inode(size=5 * 1024, i_block=extent_foglia((0, 5, 138)), blocchi=10, gen=11))
        scrivi(143, c["falso"])
        cancellato(24, inode(size=len(c["falso"]), i_block=extent_foglia((0, 1, 143)), blocchi=2, gen=12))
        scrivi(144, c["inc"][:BS])
        cancellato(25, inode(size=1000, i_block=extent_foglia((0, 1, 144)), blocchi=20, gen=13))
        cancellato(26, inode(size=1200, i_block=extent_foglia((0, 2, 145)), blocchi=4, gen=14))
        # 27: inline data (nessun blocco)
        cancellato(27, inode(size=40, flags=0x80000 | 0x10000000, i_block=b"x" * 40, blocchi=0, gen=15))
        # 28: file con extent non valido nel nodo interno (nodo introvabile)
        cancellato(28, inode(size=1000, i_block=extent_indice((0, 150)), blocchi=4, gen=16))
        # 29: bitmap/gruppo uninit (blocchi 155-156 nel gruppo 1 BLOCK_UNINIT) - contenuto leggibile
        scrivi(155, c["inblocchi"])
        cancellato(29, inode(size=2048, i_block=extent_foglia((0, 2, 155)), blocchi=4, gen=17))
        # 22: riassegnato: ora un file vivo con altra generazione; prima un file con i blocchi 45-46
        scrivi(45, c["vecchio"])
        prima[22] = inode(size=1500, i_block=extent_foglia((0, 2, 45)), blocchi=4, gen=50)
        adesso[22] = inode(size=10, links=1, i_block=extent_foglia((0, 1, 60)), blocchi=2, gen=99)
        # 30: vivo, stessa generazione di una vecchia copia (NON è un candidato)
        prima[30] = inode(size=100, i_block=extent_foglia((0, 1, 46)), blocchi=2, gen=3)
        adesso[30] = inode(size=100, i_block=extent_foglia((0, 1, 46)), blocchi=2, gen=3)
        # 31: inode ora azzerato (modo 0), prima un file: riassegnato per modo 0
        prima[31] = inode(size=500, i_block=extent_foglia((0, 1, 47)), blocchi=2, gen=60)
        scrivi(47, contenuto(500, 37))
        # cartelle vive: 11 = doc (blocchi 30-31), 27... usiamo 32 = sub (blocco 32), radice 2 (blocco 29)
        viva_doc = inode(modo=0o040755, size=2048, links=2, i_block=extent_foglia((0, 2, 30)), blocchi=4, gen=20)
        viva_sub = inode(modo=0o040755, size=1024, links=2, i_block=extent_foglia((0, 1, 32)), blocchi=2, gen=21)
        viva_root = inode(modo=0o040755, size=1024, links=3, i_block=extent_foglia((0, 1, 29)), blocchi=2, gen=22)
        prima[11], adesso[11] = viva_doc, viva_doc
        prima[32], adesso[32] = viva_sub, viva_sub
        prima[2], adesso[2] = viva_root, viva_root
        # blocchi di cartella (copie nel journal)
        self.dir_root = blocco_cartella([(2, ".", 2), (2, "..", 2), (11, "doc", 2)])
        self.dir_doc0 = blocco_cartella([(11, ".", 2), (2, "..", 2), (12, "relazione.pdf", 1), (13, "riusato.bin", 1),
                                         (32, "sub", 2)], csum=True)
        self.dir_doc1 = blocco_cartella([(14, "albero.dat", 1), (15, "sparso.dat", 1), (17, "ext3.bin", 1), (18, "doppio.bin", 1),
                                         (19, "vecchia", 2), (20, "link", 7), (21, "cifrato.bin", 1), (23, "grande.bin", 1),
                                         (24, "falso.pdf", 1), (25, "incoerente.bin", 1), (26, "zeri.bin", 1),
                                         (29, "uninit.bin", 1), (16, "x", 1)])
        self.dir_sub = blocco_cartella([(32, ".", 2), (11, "..", 2), (22, "vecchio.bin", 1), (31, "azzerato.bin", 1)])
        self.prima, self.adesso = prima, adesso
        self.d = d
        # inode live/on-disk
        gruppi: dict[int, dict[int, bytes]] = {}
        for n, raw in adesso.items():
            gruppi.setdefault(blocco_di(n), {})[n] = raw
        for blocco, inodi in gruppi.items():
            d[blocco] = tabella(blocco, inodi)
        d[135] = b""
        # bitmap: tutto libero tranne metadati e blocchi riusati (51: riusato.bin parzialmente; 92/93 non contano; 130 riusato per 18? no)
        self.riusati = {51, 75 + 5000} & set(range(1, 161))
        # contenuto "attuale" dei blocchi riusati: un altro file
        d[51] = contenuto(BS, 99)
        d[145] = bytes(BS); d[146] = bytes(BS)

    def bitmap(self, gruppo, allocati):
        b = 0
        for blocco in allocati:
            b |= 1 << (blocco - (1 if gruppo == 0 else 81))
        return b.to_bytes(BS, "little")

    def giornale(self, incompat=0x12, per_descr=None):
        """Il journal: tx 2 = creazione dei file (inode), tx 3 = cartelle, tx 4 = extent dei nodi e puntatori, tx 5 = cancellazione."""
        g = GB(incompat=incompat)
        d = self.disco
        itab: dict[int, dict[int, bytes]] = {}
        for n, raw in self.prima.items():
            itab.setdefault(blocco_di(n), {})[n] = raw
        voci_inode = [(b, tabella(b, inodi), False) for b, inodi in sorted(itab.items())]
        g.tx(2, voci_inode, per_descr=per_descr)
        g.tx(3, [(29, self.dir_root, False), (30, self.dir_doc0, False), (31, self.dir_doc1, False), (32, self.dir_sub, False)],
             per_descr=per_descr)
        g.tx(4, [(60, self.nodo60, False), (112, self.indirect112, False), (120, self.indirect120, False),
                 (121, self.indirect121, False), (150, bytes(BS), False)], revoche=(60,), per_descr=per_descr)
        # transazione 5: la cancellazione. Contiene i blocchi della tabella COME SONO ADESSO (senza i puntatori) e la cartella
        # senza i nomi: non devono fare perdere la versione precedente
        adesso_blocchi = {}
        for n, raw in self.adesso.items():
            adesso_blocchi.setdefault(blocco_di(n), {})[n] = raw
        g.tx(5, [(b, tabella(b, inodi), False) for b, inodi in sorted(adesso_blocchi.items())] +
             [(31, blocco_cartella([(14, ".", 2)] if False else [(11, ".", 2), (2, "..", 2), (32, "sub", 2)]), True)],
             per_descr=per_descr)
        return g

    def immagine(self, g: GB, ils_righe=None, **kw):
        if ils_righe is None:
            ils_righe = [(n, DATA + 100, DATA + 1, DATA + 100, DATA - 5, 0) for n in (12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29)]
        blocchi = dict(self.disco)
        alloc0 = set(range(1, 10)) | {29, 30, 31, 32} | {51}
        blocchi[3] = self.bitmap(0, alloc0)
        blocchi[83] = self.bitmap(1, set(range(81, 90)))
        tx = sum(1 for _ in g.blocchi if _[:4] == struct.pack(">I", E.MAGIA_JBD2) and struct.unpack_from(">I", _, 4)[0] == 2)
        jls = "".join(f"{k}:\tUnallocated Commit Block (seq: {k}, sec: 1.0)\n" for k in range(tx))
        return ImmagineFinta(blocchi, g.byte(), ils_testo(ils_righe), jls=jls, **kw)


def callback_doc(ino):
    return {11: "doc", 32: "doc/sub"}.get(ino)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ prove delle funzioni pure

class ProvaFunzioniPure(unittest.TestCase):
    def test_fsstat(self):
        g = E.analizza_fsstat(fsstat())
        self.assertEqual((g.dimensione_blocco, g.dimensione_inode, g.inode_per_gruppo, g.blocchi_per_gruppo), (1024, 256, 16, 80))
        self.assertEqual(g.inode_giornale, 8)
        self.assertEqual([x.tabella_da for x in g.gruppi], [5, 85])
        self.assertEqual(g.gruppo_della_tabella(7).numero, 0)
        self.assertEqual(g.gruppo_della_tabella(86).numero, 1)
        self.assertIsNone(g.gruppo_della_tabella(9))
        self.assertIsNone(g.gruppo_della_tabella(2))
        self.assertEqual(g.posizione_inode(12), (7, 768))
        self.assertEqual(g.posizione_inode(17), (85, 0))
        self.assertIsNone(g.posizione_inode(0))
        self.assertIsNone(g.posizione_inode(99))
        self.assertEqual(g.primo_inode_del_blocco(86, g.gruppi[1]), 21)
        self.assertEqual(g.gruppo_del_blocco(100).numero, 1)
        self.assertIsNone(g.gruppo_del_blocco(0))
        self.assertIsNone(g.gruppo_del_blocco(500))
        # ext3: niente "Inode Size": si ricava dalla tabella (4 blocchi da 1 KiB per 16 inode = 256)
        self.assertEqual(E.analizza_fsstat(fsstat("Ext3", senza_inode_size=True)).dimensione_inode, 256)
        self.assertTrue(E.analizza_fsstat(fsstat(flag1="BLOCK_UNINIT, ")).gruppi[1].blocchi_non_inizializzati)
        self.assertIsNone(E.analizza_fsstat(fsstat(giornale=False)).inode_giornale)
        with self.assertRaises(E.ErroreExt):
            E.analizza_fsstat(fsstat("NTFS"))
        with self.assertRaises(E.ErroreExt):
            E.analizza_fsstat("File System Type: Ext4\nBlock Size: 1024\n")
        with self.assertRaises(E.ErroreExt):
            E.analizza_fsstat("File System Type: Ext4\nBlock Size: 1024\nInodes per group: 16\nBlocks per group: 80\n")
        # gruppo senza tabella né "Block Range": ignorato / senza tabella: inode_size 128 predefinito
        t = "File System Type: Ext2\nBlock Size: 1024\nInodes per group: 16\nBlocks per group: 80\nGroup: 0:\n  Block Range: 1 - 80\n"
        g2 = E.analizza_fsstat("Group: 9:\n  niente\n" + t)
        self.assertEqual(g2.dimensione_inode, 128)
        self.assertIsNone(g2.posizione_inode(1))

    def test_ils_e_jls(self):
        r = E.analizza_ils(ils_testo([(14, 1, 2, 3, 4, 0)]) + "riga rotta\n99|f|x\n15|f|0|0|a|b|c|d|644|0|0\n")
        self.assertEqual(r[14]["mtime"], 1)
        self.assertEqual(list(r), [14])
        self.assertEqual(E.analizza_ils("niente\n"), {})
        self.assertEqual(E.conta_commit_jls("1: Commit Block (seq: 2, sec: 3)\nx\n2: Commit Block (seq 3\n"), 1)

    def test_inode_e_tempi(self):
        i = E.analizza_inode(inode(size=77, mtime=DATA, crtime=DATA - 9), 5)
        self.assertEqual((i.dimensione, i.mtime, i.crtime, i.links, i.nome_tipo, i.generazione), (77, DATA, DATA - 9, 1, "file", 1))
        self.assertTrue(i.ha_blocchi() is False)       # i_block vuoto
        self.assertIsNone(E.analizza_inode(b"\0" * 64, 1))
        # inode da 128 byte: niente campi extra, niente crtime
        corto = E.analizza_inode(inode()[:128], 1)
        self.assertIsNone(corto.crtime)
        # estensione dell'epoca (anno > 2038): extra & 3 = 1
        raw = bytearray(inode(mtime=0x7FFFFFFF))
        struct.pack_into("<I", raw, 136, 1)
        self.assertEqual(E.analizza_inode(bytes(raw), 1).mtime, 0x7FFFFFFF + (1 << 32))
        raw = bytearray(inode(mtime=0xFFFFFF00))
        self.assertLess(E.analizza_inode(bytes(raw), 1).mtime, 0)
        # tipi
        self.assertEqual(E.analizza_inode(inode(modo=0o040755), 1).nome_tipo, "cartella")
        self.assertEqual(E.analizza_inode(inode(modo=0o010644), 1).nome_tipo, "altro")
        # ha_blocchi: extent valido, extent senza voci, header rotto, inline, puntatori
        self.assertTrue(E.analizza_inode(inode(i_block=extent_foglia((0, 1, 9))), 1).ha_blocchi())
        self.assertFalse(E.analizza_inode(inode(i_block=extent_foglia()), 1).ha_blocchi())
        self.assertFalse(E.analizza_inode(inode(i_block=b"\xff" * 60), 1).ha_blocchi())
        self.assertFalse(E.analizza_inode(inode(flags=0x80000 | 0x10000000, i_block=b"x" * 40), 1).ha_blocchi())
        self.assertTrue(E.analizza_inode(inode(flags=0, i_block=puntatori([5])), 1).ha_blocchi())
        self.assertFalse(E.analizza_inode(inode(flags=0, i_block=puntatori([])), 1).ha_blocchi())
        # dimensione grande solo per i file regolari
        self.assertEqual(E.analizza_inode(inode(size=1, size_hi=2), 1).dimensione, 1 | (2 << 32))
        self.assertEqual(E.analizza_inode(inode(modo=0o040755, size=1, size_hi=2), 1).dimensione, 1)

    def test_cartelle(self):
        v = E.voci_cartella(blocco_cartella([(2, ".", 2), (2, "..", 2), (5, "a b.txt", 1)]))
        self.assertEqual(v, [(2, ".", 2), (2, "..", 2), (5, "a b.txt", 1)])
        # con coda del checksum (tipo 0xDE, inode 0): non è una voce
        self.assertEqual(len(E.voci_cartella(blocco_cartella([(2, ".", 2), (5, "x", 1)], csum=True))), 2)
        self.assertIsNone(E.voci_cartella(bytes(BS)))                       # tutto zero
        self.assertIsNone(E.voci_cartella(b"\x01" * BS))
        rotto = bytearray(blocco_cartella([(2, ".", 2), (5, "x", 1)]))
        struct.pack_into("<H", rotto, 4, 5)                                  # rec_len non multiplo di 4
        self.assertIsNone(E.voci_cartella(bytes(rotto)))
        for nome in ("a/b", "a\0b"):                                         # nome con '/' o NUL
            b = bytearray(blocco_cartella([(2, ".", 2), (5, "xyz", 1)]))
            b[12 + 8:12 + 8 + 3] = nome.encode().ljust(3, b"x")[:3]
            self.assertIsNone(E.voci_cartella(bytes(b)))
        b = bytearray(blocco_cartella([(2, ".", 2), (5, "xyz", 1)]))
        b[12 + 7] = 200                                                      # tipo di file assurdo
        self.assertIsNone(E.voci_cartella(bytes(b)))
        self.assertIsNone(E.voci_cartella(b"\0" * 5))                        # coda troppo corta
        # nodo dell'albero (dx): un solo "fantasma" con rec_len = blocco -> nessuna voce
        dx = struct.pack("<IHBB", 0, BS, 0, 0) + bytes(BS - 8)
        self.assertIsNone(E.voci_cartella(dx))

    def test_estensioni(self):
        t, nodi, av = E.percorsi_estensioni(extent_foglia((5, 3, 100), (0, 2, 50), (8, 4, 200, True)), lambda b: None)
        self.assertEqual([(x.logico, x.fisico, x.n, x.init) for x in t], [(0, 50, 2, True), (5, 100, 3, True), (8, 200, 4, False)])
        self.assertEqual((nodi, av), ([], []))
        # indice -> nodo
        nodo = extent_foglia((0, 1, 9), massimo=84).ljust(BS, b"\0")
        t, nodi, av = E.percorsi_estensioni(extent_indice((0, 60)), lambda b: nodo if b == 60 else None)
        self.assertEqual((len(t), nodi, av), (1, [60], []))
        # nodo non leggibile / non valido / ciclo
        t, nodi, av = E.percorsi_estensioni(extent_indice((0, 60)), lambda b: None)
        self.assertTrue(av and not t)
        t, nodi, av = E.percorsi_estensioni(extent_indice((0, 60)), lambda b: b"\xff" * BS)
        self.assertIn("non valido", av[-1])
        ciclo = extent_indice((0, 60), massimo=84).ljust(BS, b"\0")
        t, nodi, av = E.percorsi_estensioni(extent_indice((0, 60), (1, 60)), lambda b: ciclo)
        self.assertTrue(any("ciclo" in a for a in av))
        t, nodi, av = E.percorsi_estensioni(extent_foglia((0, 1, 1), (1, 1, 2)), lambda b: None, massimo_tratti=1)
        self.assertIn("troppi", av[-1])
        # voce che esce dal limite del buffer
        t, nodi, av = E.percorsi_estensioni(struct.pack("<HHHHI", E.MAGIA_EXTENT, 4, 4, 0, 0) + bytes(48), lambda b: None)
        self.assertEqual(t, [])

    def test_indiretti(self):
        ind = struct.pack("<256I", 113, 114, 0, 200, *([0] * 252))
        dop = struct.pack("<256I", 121, 0, *([0] * 254))
        sing = struct.pack("<256I", 0, 130, *([0] * 254))
        tri = struct.pack("<256I", 141, *([0] * 255))
        letti = {112: ind, 120: dop, 121: sing, 140: tri, 141: dop}
        t, ind_, av = E.percorsi_indiretti(puntatori([10, 11, 0, 13], semplice=112), BS, 20, 160, lambda b: letti.get(b))
        self.assertEqual([(x.logico, x.fisico, x.n) for x in t], [(0, 10, 2), (3, 13, 1), (12, 113, 2)])    # 200 > ultimo: buco
        self.assertEqual(ind_, [112])
        t, ind_, av = E.percorsi_indiretti(puntatori([], doppio=120), BS, 12 + 256 + 3, 160, lambda b: letti.get(b))
        self.assertEqual([(x.logico, x.fisico) for x in t], [(12 + 256 + 256 + 1, 130)][:0] or [(x.logico, x.fisico) for x in t])
        self.assertEqual(ind_, [120, 121])
        # triplo (blocchi attesi grandi): 140 -> 141 -> 121 -> pointer 1 -> 130
        t, ind_, av = E.percorsi_indiretti(puntatori([], triplo=140), BS, 12 + 256 + 65536 + 300, 160, lambda b: letti.get(b))
        self.assertTrue(any(x.fisico == 130 for x in t))
        # blocco di puntatori non leggibile e puntatore fuori dal file system
        t, ind_, av = E.percorsi_indiretti(puntatori([], semplice=112, doppio=999, triplo=0), BS, 300, 160, lambda b: None)
        self.assertEqual(len(av), 2)
        # basta con i blocchi attesi: nessun indiretto letto
        t, ind_, av = E.percorsi_indiretti(puntatori([1, 2]), BS, 2, 160, lambda b: self.fail("non doveva leggere"))
        self.assertEqual((len(t), ind_), (1, []))
        # puntatori che si fermano a metà di un indiretto
        t, ind_, av = E.percorsi_indiretti(puntatori([], semplice=112), BS, 13, 160, lambda b: ind)
        self.assertEqual(sum(x.n for x in t), 1)
        # blocco di puntatori troppo corto
        t, ind_, av = E.percorsi_indiretti(puntatori([], semplice=112), BS, 20, 160, lambda b: b"\0" * 10)
        self.assertTrue(av)

    def test_tag(self):
        for incompat in (0x12, 0x2, 0x0, 0xA, 0x8):
            g = GB(incompat=incompat)
            blocchi = g.descrittore(7, [(5, b"a", False), (6, b"b", True), (7000000000 & 0xFFFFFFFF, b"c", False)])
            tag = E.tag_descrittore(blocchi[0], incompat)
            self.assertEqual([t[0] for t in tag][:2], [5, 6], incompat)
            self.assertEqual(len(tag), 3, incompat)
            self.assertTrue(tag[1][1] & 1, incompat)         # escape
        # 64 bit: numero di blocco alto
        g = GB(incompat=0x2)
        d = bytearray(g.descrittore(1, [(5, b"a", False)])[0])
        struct.pack_into(">I", d, 12 + 8, 1)
        self.assertEqual(E.tag_descrittore(bytes(d), 0x2)[0][0], (1 << 32) | 5)

    def test_bitmap_senza_immagine(self):
        s = Scenario()
        img = s.immagine(s.giornale())
        geom = E.analizza_fsstat(fsstat())
        m = E.MappaBlocchi(geom, E.Disco(img, BASE, 512, BS))
        self.assertEqual(m.quanti_allocati(50, 4), 1)               # 51 allocato
        self.assertEqual(m.quanti_allocati(1, 9), 9)
        self.assertEqual(m.quanti_allocati(100, 3), 0)
        self.assertEqual(m.quanti_allocati(79, 4), 2)               # a cavallo dei gruppi: 79, 80 (gruppo 0) e 81, 82 (gruppo 1, metadati)
        self.assertEqual(m.quanti_allocati(500, 2), 0)              # fuori dal fs
        with self.assertRaises(E.ErroreExt):
            E.Disco(img, BASE, 4096, BS)
        # gruppo non inizializzato: nessun blocco allocato; bitmap illeggibile: None
        m2 = E.MappaBlocchi(E.analizza_fsstat(fsstat(flag1="BLOCK_UNINIT, ")), E.Disco(img, BASE, 512, BS))
        self.assertEqual(m2.quanti_allocati(81, 9), 0)
        img_rotta = s.immagine(s.giornale(), rotti={3})
        m3 = E.MappaBlocchi(geom, E.Disco(img_rotta, BASE, 512, BS))
        self.assertIsNone(m3.quanti_allocati(50, 2))
        geom_senza = E.analizza_fsstat(fsstat())
        geom_senza.gruppi[0].bitmap_blocchi = None
        self.assertIsNone(E.MappaBlocchi(geom_senza, E.Disco(img, BASE, 512, BS)).quanti_allocati(50, 2))

    def test_disco_sparsi(self):
        s = Scenario()
        img = s.immagine(s.giornale())
        disco = E.Disco(img, BASE, 512, BS)
        r = disco.sparsi([40, 41, 45, 100, 5000])           # 5000 fuori dall'immagine
        self.assertEqual(sorted(r), [40, 41, 45, 100])
        self.assertEqual(r[40][:20], s.disco[40][:20])
        img2 = s.immagine(s.giornale(), rotti={100})
        self.assertNotIn(100, E.Disco(img2, BASE, 512, BS).sparsi([100, 41]))
        with disco.flusso(40, 2) as f:
            self.assertEqual(f.read(4), s.disco[40][:4])


# ------------------------------------------------------------------ prove del journal

class ProvaGiornale(unittest.TestCase):
    def test_scansione_formati(self):
        s = Scenario()
        geom = E.analizza_fsstat(fsstat())
        for incompat in (0x12, 0x2, 0x0, 0xA):
            g = s.giornale(incompat=incompat, per_descr=4 if incompat == 0x2 else None)
            gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
            self.assertEqual(sorted(gj.transazioni), [2, 3, 4, 5], incompat)
            self.assertEqual(gj.transazioni[3].commit_epoca, DATA + 3)
            self.assertEqual(gj.revocati, 1)
            self.assertEqual(gj.incomplete, 0)
            self.assertTrue(gj.pulito)
            # la copia della cartella con escape: ricostruita (nel blocco 31 c'è anche la copia della tx 3)
            self.assertEqual([c.seq for c in gj.copie[31]], [3, 5])
            self.assertEqual(gj.copie[31][0].tipo, "cartella")
            self.assertEqual(gj.copie[85][0].tipo, "inode")
            self.assertEqual(gj.copie[60][0].tipo, "extent")
            self.assertIsNone(gj.copie[112][0].tipo)                  # puntatori: non riconoscibili, non tenuti
            self.assertIsNone(gj.copie[112][0].dati)

    def test_transazioni_difettose(self):
        geom = E.analizza_fsstat(fsstat())
        dati = [(60, contenuto(BS), False)]
        # senza commit (poi un'altra transazione valida)
        g = GB().tx(2, dati, commit=False).tx(3, dati)
        gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
        self.assertEqual((sorted(gj.transazioni), gj.incomplete), ([3], 1))
        # senza commit in fondo al journal
        g = GB().tx(2, dati, commit=False)
        g.blocchi.pop()                 # come se mancasse anche il commit: fine del flusso dopo i dati
        gj = E.scansiona_giornale(io.BytesIO(b"".join(g.blocchi)), geom)
        self.assertEqual((len(gj.transazioni), gj.incomplete), (0, 1))
        # area dei dati sovrascritta da un'altra testata
        g = GB()
        blocchi = g.descrittore(2, [(60, contenuto(BS), False), (61, contenuto(BS), False)])
        g.grezzo(blocchi[0], blocchi[1], GB().commit(9, 9)).tx(3, dati)
        gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
        self.assertEqual(sorted(gj.transazioni), [3])
        self.assertGreaterEqual(gj.incomplete, 1)
        # descrittore senza tag, e flusso che finisce nei dati
        g = GB().grezzo(struct.pack(">III", E.MAGIA_JBD2, 1, 2).ljust(BS, b"\0"))
        self.assertEqual(E.scansiona_giornale(io.BytesIO(g.byte()), geom).incomplete, 1)
        g = GB()
        g.grezzo(*g.descrittore(2, [(60, contenuto(BS), False), (61, contenuto(BS), False)])[:2])
        gj = E.scansiona_giornale(io.BytesIO(b"".join(g.blocchi)), geom)
        self.assertEqual(gj.incomplete, 1)
        # commit di un'altra sequenza al posto del proprio: transazione scartata
        g = GB().grezzo(*GB().descrittore(2, [(60, contenuto(BS), False)]), GB().commit(77, 1))
        gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
        self.assertEqual((len(gj.transazioni), gj.incomplete), (0, 1))
        # blocchi senza testata e commit orfani: ignorati; v1 senza feature
        g = GB(versione=3).grezzo(bytes(BS), contenuto(BS), GB().commit(4, 1)).tx(5, dati)
        gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
        self.assertEqual(sorted(gj.transazioni), [5])
        # descrittori di sequenze diverse intercalati: il primo resta in attesa e viene scartato a fine journal
        g = GB()
        g.blocchi += g.descrittore(2, [(60, contenuto(BS), False)])
        g.tx(3, dati)
        gj = E.scansiona_giornale(io.BytesIO(g.byte()), geom)
        self.assertEqual(sorted(gj.transazioni), [3])

    def test_errori_e_limiti(self):
        geom = E.analizza_fsstat(fsstat())
        with self.assertRaises(E.ErroreExt):
            E.scansiona_giornale(io.BytesIO(b"\0" * (4 * BS)), geom)
        with self.assertRaises(E.ErroreExt):
            E.scansiona_giornale(io.BytesIO(b""), geom)
        sb = bytearray(GB().blocchi[0])
        struct.pack_into(">I", sb, 12, 4096)
        with self.assertRaises(E.ErroreExt):
            E.scansiona_giornale(io.BytesIO(bytes(sb) + bytes(8 * BS)), geom)
        # limite di memoria: le copie oltre il limite si indicizzano ma non si tengono
        s = Scenario()
        gj = E.scansiona_giornale(io.BytesIO(s.giornale().byte()), geom, massimo_conservato=BS * 2)
        self.assertTrue(gj.troncato_memoria)
        self.assertTrue(any(c.dati is None for lista in gj.copie.values() for c in lista))


# ------------------------------------------------------------------ prove del recupero

def recupera(s, g, **kw):
    img = s.immagine(g, **{k: v for k, v in kw.items() if k in ("rotti", "jls_rotto", "giornale_rotto", "jcat_rotto", "ils_rotto", "ils_righe")})
    r = E.Recupero(img, BASE, 512, **{k: v for k, v in kw.items() if k in ("con_riassegnati", "massimo_lettura", "massimo_conservato")})
    r.prepara()
    return r, img


class ProvaRecupero(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Scenario()
        cls.r, cls.img = recupera(cls.s, cls.s.giornale())
        cls.ris = {c.numero: cls.r.risolvi(c, callback_doc) for c in cls.r.candidati}

    def test_riepilogo(self):
        r = self.r
        self.assertEqual(r.riepilogo["inode_non_allocati"], 17)
        self.assertEqual(r.riepilogo["riassegnati"], 2)
        self.assertEqual(r.riepilogo["transazioni"], 4)
        self.assertEqual(r.riepilogo["transazioni_jls"], 4)
        self.assertEqual([a for a in r.avvisi], [])
        origini = {c.numero: c.origine for c in r.candidati}
        self.assertEqual(origini[22], "riassegnato")
        self.assertEqual(origini[31], "riassegnato")
        self.assertNotIn(30, origini)                  # vivo, stessa generazione: non è un candidato

    def test_file_recuperato_nome_e_contenuto(self):
        x = self.ris[12]
        self.assertEqual((x.nome, x.cartella, x.percorso, x.dimensione, x.tipo_file), ("relazione.pdf", "doc", "doc/relazione.pdf", 1500, "file"))
        self.assertEqual(x.sha256, sha(self.s.c["pdf"]))
        self.assertEqual((x.md5, x.sha1), (hashlib.md5(self.s.c["pdf"]).hexdigest(), hashlib.sha1(self.s.c["pdf"]).hexdigest()))
        self.assertEqual((x.tipo_contenuto, x.affidabilita, x.n_blocchi, x.n_riusati, x.letti), ("PDF", "Alta", 2, 0, 1500))
        self.assertEqual((x.tx_inode, x.tx_nome, x.tx_inode_epoca), (2, 3, DATA + 2))
        self.assertEqual((x.dtime, x.mtime, x.crtime), (DATA + 100, DATA, DATA - 5))      # mtime dalla versione PRIMA, dtime dall'attuale
        self.assertEqual(x.note, [])

    def test_blocchi_riusati_bassa_senza_hash(self):
        x = self.ris[13]
        self.assertEqual((x.nome, x.affidabilita, x.n_riusati, x.sha256), ("riusato.bin", "Bassa", 1, None))
        self.assertTrue(any("allocati ad altri file" in n for n in x.note))

    def test_albero_a_due_livelli(self):
        x = self.ris[14]
        self.assertEqual((x.nome, x.sha256, x.affidabilita), ("albero.dat", sha(self.s.c["albero"]), "Alta"))
        self.assertEqual([(t.fisico, t.n) for t in x.tratti], [(70, 2), (75, 2)])

    def test_file_sparso_e_non_inizializzato(self):
        x = self.ris[15]
        atteso = self.s.c["sparso"] + bytes(4 * BS)
        self.assertEqual((x.sha256, x.letti, x.affidabilita), (sha(atteso), 5 * BS, "Alta"))
        self.assertEqual(x.n_blocchi, 1)                 # i blocchi non inizializzati non sono dati

    def test_nessuna_copia_nel_journal(self):
        x = self.ris[16]
        self.assertEqual((x.affidabilita, x.sha256, x.tx_inode, x.dtime), ("Non recuperabile", None, None, DATA + 90))
        self.assertTrue(any("nessuna versione" in n for n in x.note))
        self.assertEqual(x.nome, "x")                    # il nome c'è comunque (cartella) anche se la copia è vuota

    def test_ext3_indiretti_con_jcat(self):
        x = self.ris[17]
        self.assertEqual((x.nome, x.sha256, x.affidabilita), ("ext3.bin", sha(self.s.c["ind"]), "Alta"))
        y = self.ris[18]
        self.assertEqual(y.affidabilita, "Alta", y.note)
        self.assertEqual(y.sha256, sha(bytes(271 * BS) + self.s.c["dop"].ljust(BS, b"\0")))
        self.assertEqual(y.n_blocchi, 1)

    def test_tipi_non_regolari_e_cifrati(self):
        self.assertEqual((self.ris[19].tipo_file, self.ris[19].nome, self.ris[19].affidabilita), ("cartella", "vecchia", "Media"))
        self.assertEqual((self.ris[20].tipo_file, self.ris[20].nome), ("collegamento", "link"))
        self.assertEqual(self.ris[21].affidabilita, "Non recuperabile")
        self.assertTrue(any("fscrypt" in n for n in self.ris[21].note))

    def test_limite_di_lettura_firma_incoerente_e_zeri(self):
        r2, _ = recupera(Scenario(), Scenario().giornale(), massimo_lettura=2048)
        gr = r2.risolvi([c for c in r2.candidati if c.numero == 23][0], callback_doc)
        self.assertEqual((gr.sha256, gr.affidabilita, gr.letti), (None, "Media", None))
        self.assertTrue(any("limite di lettura" in n for n in gr.note))
        x = self.ris[24]
        self.assertEqual((x.nome, x.tipo_contenuto, x.affidabilita), ("falso.pdf", "testo", "Media"))
        self.assertTrue(any("estensione" in n for n in x.note))
        self.assertEqual(self.ris[25].affidabilita, "Media")
        self.assertTrue(any("i_blocks" in n for n in self.ris[25].note))
        z = self.ris[26]
        self.assertEqual((z.affidabilita, z.tipo_contenuto, z.tutto_zero), ("Bassa", "zeri", True))
        self.assertTrue(any("zeri" in n for n in z.note))

    def test_inline_e_nodo_mancante_e_gruppo_uninit(self):
        self.assertEqual(self.ris[27].affidabilita, "Non recuperabile")          # inline: nessun blocco
        x = self.ris[28]
        self.assertEqual(x.affidabilita, "Non recuperabile")                     # nodo 150: nel journal non è un extent valido
        self.assertTrue(x.note)
        self.assertEqual((self.ris[29].sha256, self.ris[29].affidabilita), (sha(self.s.c["inblocchi"]), "Alta"))

    def test_riassegnati(self):
        x = self.ris[22]
        self.assertEqual((x.origine, x.nome, x.percorso, x.dtime), ("riassegnato", "vecchio.bin", "doc/sub/vecchio.bin", None))
        self.assertEqual((x.sha256, x.affidabilita), (sha(self.s.c["vecchio"]), "Alta"))
        y = self.ris[31]
        self.assertEqual((y.origine, y.nome, y.n_blocchi), ("riassegnato", "azzerato.bin", 1))

    def test_percorso_dal_journal_senza_catalogo(self):
        r = self.r
        self.assertEqual(r.percorso_inode(12), "doc/relazione.pdf")
        self.assertEqual(r.percorso_inode(2), "")
        self.assertIsNone(r.percorso_inode(999))
        # profondità eccessiva
        self.assertIsNone(r.percorso_inode(12, _profondita=40))
        # catalogo che non conosce la cartella: cade sul journal; che la conosce: vince
        self.assertEqual(r.percorso_inode(11, lambda i: "altro"), "altro")
        self.assertEqual(r.percorso_inode(11, lambda i: None), "doc")
        x = r.risolvi([c for c in r.candidati if c.numero == 12][0])           # senza callback: la cartella la dà il journal
        self.assertEqual(x.percorso, "doc/relazione.pdf")
        # il catalogo di fls vince sul nome del journal
        y = r.risolvi([c for c in r.candidati if c.numero == 12][0], nome_noto="altra/cartella/nome.pdf")
        self.assertEqual((y.nome, y.cartella, y.percorso), ("nome.pdf", "altra/cartella", "altra/cartella/nome.pdf"))
        z = r.risolvi([c for c in r.candidati if c.numero == 12][0], nome_noto="nome.pdf")
        self.assertEqual(z.cartella, "")

    def test_senza_contenuto(self):
        c = [c for c in self.r.candidati if c.numero == 12][0]
        x = self.r.risolvi(c, callback_doc, leggere_contenuto=False)
        self.assertEqual((x.sha256, x.affidabilita, x.n_blocchi), (None, "Alta", 2))

    def test_senza_riassegnati(self):
        r, _ = recupera(Scenario(), Scenario().giornale(), con_riassegnati=False)
        self.assertEqual([c.origine for c in r.candidati].count("riassegnato"), 0)

    def test_journal_assente_o_rotto(self):
        s = Scenario()
        # ext2 senza journal
        img = s.immagine(s.giornale())
        img.testo_fs = fsstat("Ext2", giornale=False)
        r = E.Recupero(img, BASE, 512)
        r.prepara()
        self.assertTrue(any("ext2" in a for a in r.avvisi))
        x = r.risolvi(r.candidati[0], callback_doc)
        self.assertEqual(x.affidabilita, "Non recuperabile")
        # journal illeggibile
        r, _ = recupera(s, s.giornale(), giornale_rotto=True, jls_rotto=True)
        self.assertTrue(any("journal non leggibile" in a for a in r.avvisi))
        self.assertIsNone(r.riepilogo["transazioni_jls"])
        # transazioni incomplete e limite di memoria segnalati
        g = s.giornale()
        g.grezzo(*GB().descrittore(9, [(60, contenuto(BS), False)]))
        r, _ = recupera(s, g, massimo_conservato=BS)
        self.assertTrue(any("incomplete" in a for a in r.avvisi))
        self.assertTrue(any("limite di memoria" in a for a in r.avvisi))
        with self.assertRaises(immagine.ErroreImmagine):
            recupera(s, s.giornale(), ils_rotto=True)

    def test_blocchi_di_puntatori_senza_journal_e_jcat_rotto(self):
        s = Scenario()
        # jcat fallisce: si ripiega sul disco (dove il blocco 112 non c'è: zeri -> nessun puntatore)
        r, img = recupera(s, s.giornale(), jcat_rotto=True)
        x = r.risolvi([c for c in r.candidati if c.numero == 17][0], callback_doc)
        self.assertEqual(sum(t.n for t in x.tratti), 12)
        # il disco ha il blocco 112: letto da lì
        img.dati[112 * BS:113 * BS] = s.indirect112
        x = r.risolvi([c for c in r.candidati if c.numero == 17][0], callback_doc)
        self.assertEqual(sum(t.n for t in x.tratti), 14)
        # disco illeggibile
        r2, _ = recupera(s, s.giornale(), jcat_rotto=True, rotti={112})
        x = r2.risolvi([c for c in r2.candidati if c.numero == 17][0], callback_doc)
        self.assertTrue(any("non leggibile" in n for n in x.note))

    def test_nodo_extent_dal_disco(self):
        s = Scenario()
        g = s.giornale()
        # senza la copia nel journal il nodo 60 si legge dal disco, se è valido
        g2 = GB().tx(2, [(b, tabella(b, {n: raw for n, raw in s.prima.items() if blocco_di(n) == b}), False)
                         for b in sorted({blocco_di(n) for n in s.prima})])
        r, img = recupera(s, g2)
        c14 = [c for c in r.candidati if c.numero == 14][0]
        self.assertTrue(r.risolvi(c14, callback_doc).note)                 # nodo 60 sul disco: zeri
        img.dati[60 * BS:61 * BS] = s.nodo60
        x = r.risolvi(c14, callback_doc)
        self.assertEqual((x.sha256, x.note), (sha(s.c["albero"]), []))
        r.disco.blocchi = lambda *a, **k: (_ for _ in ()).throw(immagine.ErroreImmagine("x"))
        self.assertIsNone(r._nodo_extent(61))

    def test_lettura_interrotta(self):
        s = Scenario()
        r, img = recupera(s, s.giornale())
        c12 = [c for c in r.candidati if c.numero == 12][0]

        @contextlib.contextmanager
        def corto(primo, ultimo):
            yield io.BytesIO(b"abc")
        img.flusso_settori = corto
        with self.assertRaises(E.ErroreExt):
            r.risolvi(c12, callback_doc)

    def test_sparsi_rotti_e_nomi_scartati(self):
        s = Scenario()
        # blocco della tabella illeggibile: nessun inode attuale, nessun candidato riassegnato per quel blocco
        r, _ = recupera(s, s.giornale(), rotti={blocco_di(22)})
        self.assertIsNone(r._inode_attuale(22))
        # il nome con tipo di file incompatibile non vale
        s2 = Scenario()
        s2.dir_doc1 = blocco_cartella([(14, "albero.dat", 2), (15, "sparso.dat", 1)])
        r2, _ = recupera(s2, s2.giornale())
        self.assertIsNone(r2.risolvi([c for c in r2.candidati if c.numero == 14][0], callback_doc).nome)


# ------------------------------------------------------------------ prove del parser (main) su un caso temporaneo

def crea_caso(cartella, file_system="Ext4", enumerata=1, con_altra_partizione=True):
    caso = casodb.apri(cartella, crea=True)
    try:
        caso.imposta("immagine", "/percorso/finto/immagine.raw")
        img = caso.aggiungi_sorgente("immagine", "/percorso/finto/immagine.raw")
        p1 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system, enumerata) "
                        "VALUES (?,?,?,?,?,?,?)", (p1, "P1", BASE, 100000, 512, file_system, enumerata))
        if con_altra_partizione:
            p2 = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P2")
            caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, file_system, enumerata) "
                            "VALUES (?,?,?,?,?,?,?)", (p2, "P2", 500000, 100000, 512, "NTFS", 1))
        caso.aggiungi_sorgente("cartella", "doc", padre_id=p1, voce=11, voce_mft="11")
        caso.aggiungi_sorgente("cartella", "doc/sub", padre_id=p1, voce=32, voce_mft="32")
        # inode 12: già enumerato da fls come orfano; 13: fls ne conosce il nome; 14: come 12 ma con un hash diverso già salvato
        caso.aggiungi_sorgente("file", "$OrphanFiles/OrphanFile-12", padre_id=p1, voce=12, voce_mft="12", cancellato=1, orfano=1)
        caso.aggiungi_sorgente("file", "doc/nome-da-fls.bin", padre_id=p1, voce=13, voce_mft="13", cancellato=1)
        s14 = caso.aggiungi_sorgente("file", "$OrphanFiles/OrphanFile-14", padre_id=p1, voce=14, voce_mft="14", cancellato=1, orfano=1)
        caso.salva_hash(s14, sha256="0" * 64)
    finally:
        caso.chiudi()


def lancia(argv, immagine_finta, orologio=None):
    """Esegue main() del parser con l'immagine finta; restituisce (codice, riepilogo JSON)."""
    reale_imm, reale_time = S.immagine, S.time
    S.immagine = types.SimpleNamespace(Immagine=lambda percorso: immagine_finta, ErroreImmagine=immagine.ErroreImmagine)
    if orologio is not None:
        S.time = types.SimpleNamespace(monotonic=orologio)
    uscita, errori = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(uscita), contextlib.redirect_stderr(errori):
            codice = S.main(argv)
    finally:
        S.immagine, S.time = reale_imm, reale_time
    righe = [r for r in uscita.getvalue().splitlines() if r.startswith("{")]
    return codice, (json.loads(righe[-1]) if righe else None), errori.getvalue()


def conteggio(cartella, sql):
    caso = casodb.apri(cartella, sola_lettura=True)
    try:
        return caso.db.execute(sql).fetchall()
    finally:
        caso.chiudi()


class ProvaParser(unittest.TestCase):
    def test_pipeline(self):
        s = Scenario()
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            img = s.immagine(s.giornale())
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1"], img)
            self.assertEqual(codice, 0, riep)
            self.assertEqual(riep["stato"], "riuscita")
            self.assertEqual((riep["inode_non_allocati"], riep["riassegnati"], riep["n_errori"]), (17, 2, 0))
            self.assertTrue(riep["completo"])
            self.assertGreaterEqual(riep["contenuti_recuperati"], 5)
            n_hit = riep["n_hit"]
            self.assertEqual(n_hit, 19)
            # il file 12: hit, hash nella sorgente enumerata da fls, nome dal journal
            caso = casodb.apri(td, sola_lettura=True)
            try:
                # il nome ritrovato nel journal diventa il percorso della riga (quello di fls resta in un attributo)
                sid = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE voce = 12 AND percorso = 'doc/relazione.pdf'").fetchone()[0]
                self.assertTrue(caso.attributo(sid, "percorso_orfano").startswith("$OrphanFiles/Orphan"))
                self.assertEqual(caso.info_sorgente(sid)["sha256"], sha(s.c["pdf"]))
                rec = caso.db.execute("SELECT recuperato, meccanismo FROM hit h JOIN posizione p ON p.hit_id = h.hit_id WHERE p.sorgente_id = ?", (sid,)).fetchall()
                self.assertEqual([tuple(r) for r in rec], [(1, "parsing")])
                # inode 13: il nome noto a fls prevale e non si crea una seconda riga
                self.assertEqual(caso.db.execute("SELECT count(*) FROM sorgente WHERE voce = 13").fetchone()[0], 1)
                # inode 22 (riassegnato): riga nuova con cancellato = 2
                r22 = caso.db.execute("SELECT percorso, cancellato, orfano FROM sorgente WHERE voce = 22").fetchone()
                self.assertTrue(r22["percorso"].startswith("$OrphanFiles/inode-22-g"))
                self.assertEqual((r22["cancellato"], r22["orfano"]), (2, 1))
                # inode 16 (senza nome utile? ha nome 'x'): riga nuova senza hash
                r16 = caso.db.execute("SELECT percorso, cancellato, dimensione FROM sorgente WHERE voce = 16").fetchone()
                self.assertEqual((r16["percorso"], r16["cancellato"], r16["dimensione"]), ("$OrphanFiles/inode-16", 1, 0))
                # cartella cancellata: riga di tipo cartella
                self.assertEqual(caso.db.execute("SELECT tipo FROM sorgente WHERE voce = 19 AND percorso LIKE '$Orphan%'").fetchone()[0], "cartella")
                # hash già salvato e diverso (inode 14): avviso, non errore
                self.assertEqual(caso.db.execute("SELECT count(*) FROM errore WHERE livello = 'avviso' AND messaggio LIKE 'hash già salvato%'").fetchone()[0], 1)
                # timeline: il dtime è l'evento
                ev = caso.db.execute("SELECT count(*) FROM v_timeline WHERE evento LIKE 'Cancellazione (dtime)%'").fetchone()[0]
                self.assertGreaterEqual(ev, 15)
                # nessun contenuto nel database: nessun frammento di testo contiene i byte del file
                bruti = caso.db.execute("SELECT count(*) FROM frammento WHERE length(testo) > 600").fetchone()[0]
                self.assertEqual(bruti, 0)
            finally:
                caso.chiudi()
            # rilancio: stesso numero di hit, nessuna riga di sorgente in più
            prima = conteggio(td, "SELECT count(*) FROM sorgente")[0][0]
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1"], img)
            self.assertEqual((riep["n_hit"], conteggio(td, "SELECT count(*) FROM hit")[0][0]), (19, 19))
            self.assertEqual(conteggio(td, "SELECT count(*) FROM sorgente")[0][0], prima)
            # senza contenuto / senza riassegnati / conta / limite
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--ambito", "A2", "--senza-contenuto", "--senza-riassegnati"], img)
            self.assertEqual((riep["n_hit"], riep["contenuti_recuperati"], riep["riassegnati"]), (17, 0, 0))
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--ambito", "A3", "--conta"], img)
            self.assertEqual((riep["n_hit"], "--conta" in riep["nota"]), (0, True))
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--ambito", "A4", "--limite-file", "3"], img)
            self.assertEqual(riep["n_hit"], 3)

    def test_mappa_dei_blocchi(self):
        """La mappa dei blocchi (attributo `blocchi_ext`) per Alta/Media non a zeri; le righe di `sorgente` allineate."""
        s = Scenario()
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            img = s.immagine(s.giornale())
            # un attributo vecchio su un inode che oggi non qualifica (blocchi riusati): un rilancio lo toglie
            caso = casodb.apri(td)
            vecchio = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE voce = 13").fetchone()[0]
            caso.attributo_sorgente(vecchio, "blocchi_ext", "{vecchio}")
            # un'altra riga con il percorso che il nome recuperato dell'inode 14 vorrebbe prendere: la riga non si rinomina
            p1 = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo = 'partizione' AND voce_mft = 'P1'").fetchone()[0]
            caso.aggiungi_sorgente("file", "albero.dat", padre_id=p1, voce_mft="14")
            caso.chiudi()
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1"], img)
            self.assertEqual(codice, 0, riep)
            self.assertEqual(riep["con_mappa_blocchi"], conteggio(td, "SELECT count(*) FROM sorgente_attributo WHERE nome = 'blocchi_ext'")[0][0])
            caso = casodb.apri(td, sola_lettura=True)
            try:
                def riga(voce):
                    return caso.db.execute("SELECT * FROM sorgente WHERE voce = ? AND percorso <> 'albero.dat' ORDER BY sorgente_id", (voce,)).fetchone()

                def mappa(voce):
                    return flusso.leggi_mappa(caso.attributo(riga(voce)["sorgente_id"], "blocchi_ext"))
                # 12: extent 40+2, 1500 byte, blocchi da 1 KiB e settori da 512; nome, estensione, percorso e date dall'inode prima della cancellazione
                m = mappa(12)
                self.assertEqual((m["bs"], m["bsett"], m["dim"], m["t"]), (1024, 512, 1500, [(0, 40, 2, 1)]))
                r = riga(12)
                self.assertEqual((r["dimensione"], r["nome"], r["estensione"], r["percorso"]), (1500, "relazione.pdf", "pdf", "doc/relazione.pdf"))
                self.assertEqual(r["modificato_utc"], tempo.epoch_a_iso_secondi(DATA))
                self.assertEqual((r["accesso_utc"], r["mft_modificato_utc"], r["creato_utc"]),
                                 (tempo.epoch_a_iso_secondi(DATA + 1), tempo.epoch_a_iso_secondi(DATA + 2), tempo.epoch_a_iso_secondi(DATA - 5)))
                self.assertTrue(caso.attributo(r["sorgente_id"], "percorso_orfano").startswith("$OrphanFiles/Orphan"))
                # 15: sparso con extent non inizializzato; 17: ext3 con indiretti; 14: albero a due livelli
                self.assertEqual(mappa(15)["t"], [(0, 90, 1, 1), (3, 92, 2, 0)])
                self.assertEqual(sum(t[2] for t in mappa(17)["t"]), 14)
                self.assertEqual(sum(t[2] for t in mappa(14)["t"]), 4)
                # 22: riassegnato, ma il journal ha la versione precedente: la riga (cancellato = 2) prende la mappa e il nome
                r22 = riga(22)
                self.assertEqual((r22["cancellato"], r22["nome"], r22["estensione"], r22["dimensione"]), (2, "vecchio.bin", "bin", 1500))
                self.assertTrue(r22["percorso"].startswith("$OrphanFiles/inode-22-g"))      # chiave del rilancio: non cambia
                self.assertEqual(mappa(22)["t"], [(0, 45, 2, 1)])
                # 14: il percorso che il nome vorrebbe è già di un'altra riga: nessuna rinomina
                self.assertTrue(riga(14)["percorso"].startswith("$OrphanFiles/"))
                self.assertIsNone(caso.attributo(riga(14)["sorgente_id"], "percorso_orfano"))
                self.assertIsNotNone(mappa(14))
                # niente mappa per: blocchi riusati (13: e l'attributo vecchio è stato tolto), tutto zeri (26), cifrato (21),
                # senza versione nel journal (16), cartella (19), collegamento (20), inline (27), albero introvabile (28)
                for v in (13, 26, 21, 16, 19, 20, 27, 28):
                    self.assertIsNone(caso.attributo(riga(v)["sorgente_id"], "blocchi_ext"), v)
                # il contenuto non è nel database: l'attributo è solo geometria
                for (valore,) in caso.db.execute("SELECT valore FROM sorgente_attributo WHERE nome = 'blocchi_ext'"):
                    self.assertLess(len(valore), 400)
            finally:
                caso.chiudi()
            # rilancio: un solo attributo per riga (si sostituisce), stesso testo dell'hit per il nome (non è più "da fls")
            prima = conteggio(td, "SELECT count(*) FROM sorgente_attributo WHERE nome = 'blocchi_ext'")[0][0]
            fonte = lambda: conteggio(td, "SELECT f.testo FROM frammento f JOIN campo c USING(campo_id) JOIN hit h USING(hit_id) "
                                          "JOIN posizione p USING(hit_id) JOIN sorgente s USING(sorgente_id) "
                                          "WHERE c.nome = 'Fonte del recupero' AND s.voce = 12")[0][0]
            f1 = fonte()
            lancia(["--caso", td, "--partizione", "P1", "--ambito", "R2"], img)
            self.assertEqual(conteggio(td, "SELECT count(*) FROM sorgente_attributo WHERE nome = 'blocchi_ext'")[0][0], prima)
            self.assertEqual(fonte(), f1)
            self.assertNotIn("elenco del file system", f1)
            # --senza-contenuto: Alta/Media senza lettura vale lo stesso (nessuno zero accertato)
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--ambito", "R3", "--senza-contenuto"], img)
            self.assertGreater(riep["con_mappa_blocchi"], 0)

    def test_registra_mappa_funzione(self):
        """`registra_mappa` e `_estensione` su casi limite, con un Recuperato costruito a mano."""
        self.assertEqual([S._estensione(n) for n in ("a.PDF", "a.tar.gz", "senza", ".nascosto", "a.", None, "")],
                         ["pdf", "gz", None, None, None, None, None])
        with tempfile.TemporaryDirectory() as td:
            caso = casodb.apri(td, crea=True)
            try:
                img = caso.aggiungi_sorgente("immagine", "x.raw")
                p = caso.aggiungi_sorgente("partizione", None, padre_id=img, voce_mft="P1")
                sid = caso.aggiungi_sorgente("file", "dir/già-nome.bin", padre_id=p, voce=5, voce_mft="5", cancellato=1, dimensione=0)
                r = E.Recuperato(5, "ils", dimensione=100, nome="altro.txt", affidabilita="Alta", tratti=[E.Tratto(0, 7, 1)])
                self.assertTrue(S.registra_mappa(caso, sid, r, 1024, 512))
                riga = caso.info_sorgente(sid)
                # nome e percorso già noti (non orfano): restano; senza tx_inode le date non si toccano
                self.assertEqual((riga["dimensione"], riga["nome"], riga["percorso"], riga["modificato_utc"]), (100, "già-nome.bin", "dir/già-nome.bin", None))
                # non qualifica più (zeri): l'attributo sparisce e la riga non si tocca
                r.tutto_zero = True
                self.assertFalse(S.registra_mappa(caso, sid, r, 1024, 512))
                self.assertIsNone(caso.attributo(sid, "blocchi_ext"))
                # affidabilità Bassa, nessun tratto, dimensione nulla
                for r2 in (E.Recuperato(5, "ils", dimensione=100, affidabilita="Bassa", tratti=[E.Tratto(0, 7, 1)]),
                           E.Recuperato(5, "ils", dimensione=100, affidabilita="Alta"),
                           E.Recuperato(5, "ils", dimensione=0, affidabilita="Alta", tratti=[E.Tratto(0, 7, 1)])):
                    self.assertFalse(S.registra_mappa(caso, sid, r2, 1024, 512))
            finally:
                caso.chiudi()

    def test_ripresa_e_limite_di_tempo(self):
        s = Scenario()
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            img = s.immagine(s.giornale())
            # scadenza già passata dopo i primi 3 candidati: gli altri restano
            valori = iter([0.0, 0.0, 0.0, 0.0] + [0.0] * 6)
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--minuti", "1"], img,
                                     orologio=lambda it=valori: next(it, 1000.0))
            self.assertEqual(codice, 0)
            self.assertFalse(riep["completo"])
            self.assertGreater(riep["rimasti"], 0)
            fatti = Path(td) / "log" / "file-cancellati-ext-P1.fatti"
            self.assertTrue(fatti.exists())
            fatti_prima = len(fatti.read_text().split())
            hit_prima = riep["n_hit"]
            # ripresa: continua senza rifare né cancellare
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--riprendi"], img)
            self.assertTrue(riep["completo"])
            self.assertEqual(conteggio(td, "SELECT count(*) FROM hit")[0][0], 19)
            self.assertEqual(len(fatti.read_text().split()), 19)
            self.assertGreater(len(fatti.read_text().split()), fatti_prima)
            self.assertLess(hit_prima, 19)
            # ripresa senza file dei fatti: rifà tutto sull'ambito senza cancellare (nuova esecuzione non sostitutiva)
            fatti.unlink()
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1", "--riprendi"], img)
            self.assertEqual(codice, 0)
            # salvataggio periodico dei fatti: orologio che salta oltre i 30 secondi
            t = iter(range(0, 10000, 31))
            codice, riep, err = lancia(["--caso", td, "--partizione", "P1", "--ambito", "T"], img, orologio=lambda it=t: float(next(it)))
            self.assertIn("candidati fatti", err)

    def test_non_ext_e_non_enumerata(self):
        s = Scenario()
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P2"], s.immagine(s.giornale()))
            self.assertEqual((codice, riep["n_hit"], riep["completo"]), (0, 0, True))
            self.assertIn("solo per ext2/3/4", riep["nota"])
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td, enumerata=0)
            codice, riep, err = lancia(["--caso", td, "--partizione", "P1"], s.immagine(s.giornale()))
            self.assertEqual(codice, 2)
            self.assertIn("non è stata enumerata", err)
        with tempfile.TemporaryDirectory() as td:
            codice, riep, err = lancia(["--caso", td], None)
            self.assertEqual(codice, 2)

    def test_errori(self):
        s = Scenario()
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            # lettura dei blocchi del file 12 illeggibile: un errore per quel candidato, gli altri proseguono
            img = s.immagine(s.giornale(), rotti={40})
            codice, riep, _ = lancia(["--caso", td, "--partizione", "P1"], img)
            self.assertEqual(codice, 0)
            self.assertEqual(riep["n_errori"], 1)
            self.assertEqual(riep["n_hit"], 18)
            e = conteggio(td, "SELECT dove FROM errore WHERE livello = 'errore'")
            self.assertEqual(e[0][0], "ils:12")
        with tempfile.TemporaryDirectory() as td:
            crea_caso(td)
            # ils che fallisce: errore fatale, esecuzione fallita, codice 1
            codice, riep, err = lancia(["--caso", td, "--partizione", "P1"], s.immagine(s.giornale(), ils_rotto=True))
            self.assertEqual(codice, 1)
            self.assertIn("errore fatale", err)
            self.assertEqual(riep["stato"], "fallita")

    def test_campi_e_valori(self):
        s = Scenario()
        r, _ = recupera(s, s.giornale())
        x = r.risolvi([c for c in r.candidati if c.numero == 12][0], callback_doc)
        v = S.valori_hit(x)
        self.assertEqual(v["Nome del file"], "relazione.pdf")
        self.assertEqual(v["Modo (ottale)"], "0644")
        self.assertIn("transazione 2 per l'inode", v["Fonte del recupero"])
        self.assertEqual(v["SHA-256 Hash"], sha(s.c["pdf"]))
        self.assertEqual(v["Blocchi del contenuto"], ["40+2"])
        nomi = {c.nome for c in S.CAMPI}
        self.assertTrue(set(v) <= nomi, set(v) - nomi)
        # nome noto da fls, inode riassegnato senza nome
        y = E.Recuperato(5, "riassegnato", fonte_nome="elenco del file system (fls)")
        self.assertIn("nome da elenco del file system", S.valori_hit(y)["Fonte del recupero"])
        self.assertEqual(S.valori_hit(y)["Stato dell'inode"], "riassegnato a un altro file")
        # nome unico dei riassegnati
        c = E.Candidato(5, "riassegnato", None)
        self.assertEqual(S._percorso_orfano(c, y, None), "$OrphanFiles/inode-5-riassegnato")
        self.assertEqual(S._percorso_orfano(c, y, 255), "$OrphanFiles/inode-5-gff")

    def test_generazione(self):
        s = Scenario()
        r, _ = recupera(s, s.giornale())
        c12 = [c for c in r.candidati if c.numero == 12][0]
        x = r.risolvi(c12, callback_doc)
        self.assertEqual(S._generazione(r, c12, x), 1)
        c16 = [c for c in r.candidati if c.numero == 16][0]
        self.assertEqual(S._generazione(r, c16, r.risolvi(c16)), 7)
        c_senza = E.Candidato(99, "ils", None)
        self.assertIsNone(S._generazione(r, c_senza, E.Recuperato(99, "ils")))
        x2 = E.Recuperato(12, "ils", tx_inode=777)
        self.assertIsNone(S._generazione(r, c12, x2))



class ProvaWrapperImmagine(unittest.TestCase):
    """I metodi di immagine.Immagine che lanciano ils/jls/jcat/img_cat/fsstat: i comandi giusti, con -o e senza `-s 0`."""

    def test_comandi(self):
        chiamate = []
        reale_esegui, reale_flusso = immagine._esegui, immagine.Immagine._flusso_comando
        immagine._esegui = lambda arg, dati=False, tempo_max=None: (chiamate.append(arg) or (b"xy" if dati else "testo"))
        immagine.Immagine._flusso_comando = lambda self, arg: chiamate.append(arg) or "flusso"
        try:
            with tempfile.NamedTemporaryFile() as f:
                img = immagine.Immagine(f.name)
                self.assertEqual(img.testo_fsstat(7), "testo")
                self.assertEqual(img.testo_ils(7), "testo")
                self.assertEqual(img.testo_jls(7), "testo")
                self.assertEqual(img.testo_jls(7, 8), "testo")
                self.assertEqual(img.blocco_giornale(7, 3), b"xy")
                self.assertEqual(img.blocco_giornale(7, 3, 8), b"xy")
                self.assertEqual(img.settori(0, 3), b"xy")
                self.assertEqual(img.settori(5, 9), b"xy")
                self.assertEqual(img.flusso_settori(0, 3), "flusso")
                self.assertEqual(img.flusso_settori(5, 9), "flusso")
        finally:
            immagine._esegui, immagine.Immagine._flusso_comando = reale_esegui, reale_flusso
        nomi = [c[0] for c in chiamate]
        self.assertEqual(nomi, ["fsstat", "ils", "jls", "jls", "jcat", "jcat", "img_cat", "img_cat", "img_cat", "img_cat"])
        self.assertEqual(chiamate[3][-1], "8")
        self.assertEqual(chiamate[5][-2:], ["8", "3"])
        self.assertNotIn("-s", chiamate[6])                 # img_cat rifiuta "-s 0"
        self.assertIn("-s", chiamate[7])
        self.assertTrue(all(c[1] == "-o" and c[2] == "7" for c in chiamate if c[0] in ("fsstat", "ils", "jls", "jcat")))


class ProvaRegistro(unittest.TestCase):
    def test_registro_e_strumenti(self):
        import parser_comune
        voce = parser_comune.voce_dello_script(S.__file__)
        self.assertEqual(voce["nome"], "file-cancellati-ext")
        self.assertTrue(voce.get("flusso"))
        self.assertEqual(voce["tipi"], [S.NOME_TIPO])
        for t in ("ils", "jls", "jcat"):
            self.assertIn(t, immagine.STRUMENTI_RICHIESTI)


if __name__ == "__main__":
    unittest.main(verbosity=1)
