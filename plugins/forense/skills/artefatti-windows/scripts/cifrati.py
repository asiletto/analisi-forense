# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Rilevamento di file cifrati e di strumenti di cifratura / anti-forensics, IN FLUSSO dall'immagine.

    uv run cifrati.py --caso CASO [--partizione P3] [--tutto-il-volume] [--appdata] [--con-cache] [--minuti N]
                      [--riprendi] [--senza-entropia] [--tabella-strumenti FILE] [--limite-contenitore MIB] [--conta]

Due tipi (nomi dello strumento di riferimento):

"Encrypted Files". Un file è segnalato quando la SUA STRUTTURA dichiara la cifratura, non perché "sembra
casuale". Riconosciuti, con confidenza alta: archivi ZIP con voci cifrate (ZipCrypto o AES: bit nelle
intestazioni locali e campo extra 0x9901), 7-Zip (intestazioni codificate con AES, coder 06F10701), RAR 4 e 5
(intestazioni cifrate o file cifrati), documenti Office cifrati (OOXML con EncryptionInfo/EncryptedPackage;
Word, Excel e PowerPoint 97-2003 con il loro segnale), PDF con /Encrypt (con algoritmo), KeePass (KDB e
KDBX), LUKS, volumi BitLocker, file PGP/GPG (armatura ASCII e pacchetti binari con estensione coerente),
OpenSSL `Salted__`, age, chiavi private cifrate (PEM, PuTTY .ppk). Con confidenza BASSA e marcato come
"euristica": contenitori senza firma (VeraCrypt, TrueCrypt, SQLCipher) quando il file è grande (>= 256 KiB),
ha dimensione multipla di 512, nessuna firma di formato noto né estensione di formato compresso, entropia
del primo MiB >= 7,995 bit/byte e chi-quadro dei byte compatibile con dati casuali (180-340). Si può
spegnere con `--senza-entropia`. VeraCrypt non ha una firma: questo è l'unico modo, e può sbagliare.

Come fa meglio dello strumento di riferimento. Lo strumento di riferimento segnala come "Encrypted Container" qualunque file ad alta entropia privo di
formato riconosciuto: nel caso di prova 65 su 72 sono file di cache del browser (dati compressi con brotli, non
cifrati). Qui (1) la cifratura si riconosce dalla struttura e non dall'entropia; (2) l'euristica sull'entropia
è un'ultima risorsa, ha soglie strette, è marcata, ha un campo "Confidenza" e dichiara il metodo; (3) le
cartelle di cache dei browser sono escluse di base (`--con-cache` le include); (4) per ogni segnalazione il
campo "Cifratura" dice che cosa è stato visto (algoritmo, quante voci, quale intestazione).

"Encryption / Anti-forensics Tools". Si confrontano con la tabella `dati/strumenti-cifratura.toml`
(estendibile, anche con `--tabella-strumenti`): (a) i NOMI DEI FILE di tutto il volume, compresi i cancellati e i
membri di archivi già registrati in `sorgente` (nessuna lettura di contenuto); (b) le cartelle con nome
distintivo, se non c'è già un file riconosciuto sotto; (c) i programmi installati: gli hit "Installed Programs"
già prodotti da un parser del registro (hit derivati, senza file; se non ce ne sono, un avviso). Dove c'è un
hit "Prefetch Files - Windows 8/10/11" dello stesso eseguibile, il numero e l'ultima data di esecuzione vengono
riportati nei campi nostri: la presenza di un file non prova l'uso.

Ambito dei file letti per "Encrypted Files": come `documenti.py` (cartelle utente fuori da AppData, radici dei
volumi, Cestino, cancellati recuperabili, escluse le cache); opzioni per estendere. La parte "strumenti" lavora
sempre su tutto il volume, perché legge solo la tabella.

Date: tutte dal file system (UTC, secondi, da fls). Nessuna fonte in ora locale.
Limiti: archivi oltre `--limite-contenitore` MiB si guardano solo nei primi MiB; ZIP con descrittore di dati
(bit 3) senza dimensione nelle intestazioni locali si esamina solo nella prima voce; nessuna prova di
decifratura e nessun tentativo di indovinare password. Differenze note rispetto allo strumento di riferimento: references/documenti-media-cifrati.md.
"""
import argparse
import json
import math
import re
import struct
import sys
import tomllib
from collections import Counter
from pathlib import Path

import documenti                  # noqa: E402
import media                      # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import flusso as fc               # noqa: E402
import tempo                      # noqa: E402
from casodb import Campo         # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
T_ENC, T_TOOL = "Encrypted Files", "Encryption / Anti-forensics Tools"
TABELLA_PREDEFINITA = Path(__file__).resolve().parents[1] / "dati" / "strumenti-cifratura.toml"

CAMPI_ENC = [
    Campo("File Name", "testo", ruolo="nome_file"), Campo("File Size (Bytes)", "intero", ruolo="dimensione"),
    Campo("Detected File Type", "testo", descrizione="che cosa è stato riconosciuto (lo strumento di riferimento: 'Encrypted Container', 'Zip')"),
    Campo("File Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
    Campo("File Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("File Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
    Campo("MD5 Hash", "testo", ruolo="hash"), Campo("SHA1 Hash", "testo", ruolo="hash"),
    Campo("SHA-256 Hash", "testo", ruolo="hash", descrizione="campo nostro"),
    Campo("Cifratura", "testo", descrizione="che cosa dice la struttura: algoritmo, voci cifrate, intestazione (campo nostro)"),
    Campo("Metodo di rilevamento", "testo", descrizione="firma | struttura | euristica (campo nostro)"),
    Campo("Confidenza", "testo", descrizione="alta (struttura dichiarata), media, bassa (euristica statistica) (campo nostro)"),
    Campo("Entropia (bit/byte)", "reale", descrizione="primo MiB (campo nostro)"),
    Campo("Percorso", "testo", ruolo="percorso", in_impronta=False, descrizione="campo nostro"),
]

CAMPI_TOOL = [
    Campo("Filename", "testo", ruolo="nome_file"), Campo("Software", "testo", ruolo="programma"),
    Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False),
    Campo("Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False),
    Campo("Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("Categoria", "testo", descrizione="cifratura, cancellazione sicura, pulizia tracce, anonimato, occultamento... (campo nostro)"),
    Campo("Rilevato da", "testo", descrizione="nome di file | cartella | programma installato (campo nostro)"),
    Campo("Percorso", "testo", ruolo="percorso", in_impronta=False, descrizione="campo nostro"),
    Campo("Programma installato", "testo", descrizione="nome nel registro dei programmi installati (campo nostro)"),
    Campo("Esecuzioni (Prefetch)", "intero", ruolo="conteggio", in_impronta=False, descrizione="campo nostro"),
    Campo("Ultima esecuzione (Prefetch)", "data", ruolo="data_esecuzione", in_impronta=False, descrizione="campo nostro"),
]

# estensioni di formati compressi o gia' codificati: non sono mai "contenitori senza firma"
EST_NOTI = {"jpg", "jpeg", "png", "gif", "webp", "avif", "heic", "mp3", "mp4", "m4a", "m4v", "mkv", "avi", "mov", "wmv", "wma", "flac", "ogg",
            "opus", "webm", "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst", "lz4", "cab", "msi", "jar", "apk", "docx", "xlsx", "pptx", "pdf",
            "woff", "woff2", "pak", "br", "dll", "exe", "sys", "mui", "nupkg", "whl", "vsix", "iso", "wim", "esd", "swm", "gzip", "lzma", "ico",
            "cur", "bmp", "tif", "tiff", "mpg", "mpeg", "flv", "3gp", "aac", "aif", "psd", "ttf", "otf", "cat", "etl", "evtx", "pf",
            "pdb", "ldb", "mdmp", "dmp", "pst", "ost", "nsf"}


# ------------------------------------------------------------------ analisi di contenitori

def statistiche(b: bytes) -> tuple[float, float]:
    """(entropia in bit/byte, chi-quadro contro la distribuzione uniforme dei 256 valori)."""
    c = Counter(b)
    n = len(b)
    atteso = n / 256
    return (-sum(x / n * math.log2(x / n) for x in c.values()),
            sum((c.get(i, 0) - atteso) ** 2 / atteso for i in range(256)))


def esamina_zip(fin, dim: int, limite: int) -> str | None:
    off, voci, cifrate, aes, zipcrypto, descr_dati = 0, 0, 0, set(), 0, False
    while off + 30 <= min(dim, limite) and voci < 5000:
        h = fin.get(off, 30)
        if len(h) < 30 or h[:4] != b"PK\x03\x04":
            break
        flag, metodo = struct.unpack_from("<HH", h, 6)
        csize, _usize, nlen, elen = struct.unpack_from("<IIHH", h, 18)
        voci += 1
        extra = fin.get(off + 30 + nlen, elen) if elen else b""
        e_aes = None
        i = 0
        while i + 4 <= len(extra):
            tag, n = struct.unpack_from("<HH", extra, i)
            if tag == 0x9901 and n >= 7:
                e_aes = {1: "AES-128", 2: "AES-192", 3: "AES-256"}.get(extra[i + 8], "AES")
            i += 4 + n
        if flag & 1:
            cifrate += 1
            if metodo == 99 or e_aes:
                aes.add(e_aes or "AES")
            else:
                zipcrypto += 1
        if flag & 8 and csize == 0:
            descr_dati = True
            break                                   # dimensione dei dati ignota nell'intestazione locale: non si può avanzare
        off += 30 + nlen + elen + csize
    if not cifrate:
        return None
    metodi = sorted(aes) + (["ZipCrypto"] if zipcrypto else [])
    return f"ZIP: {cifrate} voci cifrate su {voci} esaminate ({', '.join(metodi)})" + ("; esame limitato alla prima voce" if descr_dati else "")


def esamina_7z(fin, dim: int) -> str | None:
    h = fin.get(0, 32)
    if len(h) < 32:
        return None
    off, n = struct.unpack_from("<QQ", h, 12)
    if n == 0 or n > 8 << 20 or 32 + off + n > dim:
        return None
    corpo = fin.get(32 + off, n)
    if corpo[:1] == b"\x17":
        return "7-Zip: intestazioni codificate con AES-256 (il contenuto e i nomi sono cifrati)" if b"\x06\xf1\x07\x01" in corpo else None
    if corpo[:1] == b"\x01" and b"\x06\xf1\x07\x01" in corpo:
        return "7-Zip: dati cifrati con AES-256 (nomi dei file leggibili)"
    return None


def _vint(b: bytes, i: int) -> tuple[int, int]:
    v, s = 0, 0
    while i < len(b):
        x = b[i]
        v |= (x & 0x7F) << s
        i += 1
        s += 7
        if not x & 0x80:
            break
    return v, i


def esamina_rar(fin, dim: int, limite: int) -> str | None:
    t = fin.get(0, 8)
    if t[:7] == b"Rar!\x1a\x07\x00":
        off, cifrati, esaminati = 7, 0, 0
        while off + 7 <= min(dim, limite) and esaminati < 500:
            h = fin.get(off, 11)
            if len(h) < 7:
                break
            _crc, tipo, flag, size = struct.unpack_from("<HBHH", h, 0)
            if tipo == 0x73 and flag & 0x0080:
                return "RAR4: intestazioni cifrate (anche i nomi dei file)"
            add = struct.unpack_from("<I", h, 7)[0] if flag & 0x8000 and len(h) >= 11 else 0
            if tipo == 0x74:
                esaminati += 1
                if flag & 0x04:
                    cifrati += 1
            if size < 7:
                break
            off += size + add
        return f"RAR4: {cifrati} file cifrati su {esaminati} esaminati" if cifrati else None
    if t[:8] == b"Rar!\x1a\x07\x01\x00":
        off, cifrati, esaminati = 8, 0, 0
        while off + 8 <= min(dim, limite) and esaminati < 500:
            h0 = fin.get(off, 16)
            if len(h0) < 8:
                break
            hsize, inizio = _vint(h0, 4)
            if hsize <= 0 or hsize > 2 << 20:
                break
            blocco = fin.get(off, inizio + hsize)
            j = inizio
            tipo, j = _vint(blocco, j)
            flag, j = _vint(blocco, j)
            extra = dati = 0
            if flag & 1:
                extra, j = _vint(blocco, j)
            if flag & 2:
                dati, j = _vint(blocco, j)
            if tipo == 4:
                return "RAR5: intestazioni cifrate (anche i nomi dei file)"
            if tipo == 2:
                esaminati += 1
                area = blocco[inizio + hsize - extra:inizio + hsize] if extra else b""
                k = 0
                while k < len(area):
                    n, k2 = _vint(area, k)
                    if n == 0:
                        break
                    if _vint(area[k2:k2 + n], 0)[0] == 1:          # record "file encryption"
                        cifrati += 1
                        break
                    k = k2 + n
            off += inizio + hsize + dati
        return f"RAR5: {cifrati} file cifrati su {esaminati} esaminati" if cifrati else None
    return None


def esamina_pgp(testa: bytes, est: str | None) -> str | None:
    if b"-----BEGIN PGP MESSAGE-----" in testa[:512]:
        return "PGP/GPG: messaggio cifrato (armatura ASCII)"
    if est in ("gpg", "pgp") and testa:
        b = testa[0]
        if b & 0x80:
            tag = (b & 0x3F) if b & 0x40 else (b >> 2) & 0x0F
            if tag in (1, 3, 9, 18):
                return f"PGP/GPG: pacchetto binario di tipo {tag} (dati cifrati)"
    return None


def esamina_vari(testa: bytes) -> str | None:
    if testa[:8] == b"Salted__":
        return "OpenSSL enc: intestazione 'Salted__' (cifratura con password)"
    if testa[:22] == b"age-encryption.org/v1\n":
        return "age: file cifrato"
    t = testa[:1024]
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in t:
        return "chiave privata cifrata (PKCS#8, PEM)"
    if b"Proc-Type: 4,ENCRYPTED" in t:
        return "chiave privata cifrata (PEM tradizionale)"
    if t.startswith(b"PuTTY-User-Key-File-") and re.search(rb"Encryption:\s*aes", t):
        return "chiave privata PuTTY cifrata (AES)"
    return None


def analizza(riga: dict, fin, dim: int, args) -> dict | None:
    t = fin.buf
    est = riga["estensione"]
    limite = args.limite_contenitore << 20

    def r(tipo, cifratura, metodo, conf):
        return {"tipo": tipo, "cifratura": cifratura, "metodo": metodo, "conf": conf}

    if t[:4] == b"PK\x03\x04":
        d = esamina_zip(fin, dim, limite)
        return r("Zip", d, "struttura", "alta") if d else None
    if t[:6] == b"7z\xbc\xaf\x27\x1c":
        d = esamina_7z(fin, dim)
        return r("7-Zip", d, "struttura", "alta") if d else None
    if t[:4] == b"Rar!":
        d = esamina_rar(fin, dim, limite)
        return r("RAR", d, "struttura", "alta") if d else None
    if t[:8] == fc.FIRMA_OLE:
        if dim > limite:
            return None
        try:
            cfb = fc.Cfb(fin.get(0, dim))
        except Exception:
            return None
        d = fc.office_cifrato(cfb)
        return r("Documento Office cifrato", d, "struttura", "alta") if d else None
    if t[:4] == b"%PDF" or t[:1024].find(b"%PDF-") >= 0:
        dati = fin.get(0, min(dim, limite))
        avvisi: list[str] = []
        v = documenti.analizza_pdf(dati, 0, avvisi)
        return r("PDF cifrato", v["Cifratura"], "struttura", "alta") if v and v.get("Cifrato") else None
    if t[:8] == bytes.fromhex("03d9a29a67fb4bb5") or t[:8] == bytes.fromhex("03d9a29a65fb4bb5"):
        if t[4:8] == bytes.fromhex("67fb4bb5"):
            minore, maggiore = struct.unpack_from("<HH", t, 8)
            return r("KeePass", f"database KeePass KDBX {maggiore}.{minore}: sempre cifrato", "firma", "alta")
        return r("KeePass", "database KeePass KDB 1.x: sempre cifrato", "firma", "alta")
    if t[:6] == b"LUKS\xba\xbe":
        return r("LUKS", f"volume LUKS versione {struct.unpack_from('>H', t, 6)[0]}", "firma", "alta")
    if t[3:11] == b"-FVE-FS-":
        return r("BitLocker", "volume BitLocker (immagine o file di volume)", "firma", "alta")
    d = esamina_pgp(t, est) or esamina_vari(t)
    if d:
        return r(d.split(":")[0], d, "firma", "media" if "binario" in d else "alta")
    # euristica statistica, ultima risorsa
    if (not args.senza_entropia and dim >= 262144 and dim % 512 == 0 and len(t) >= min(dim, 1 << 20) and est not in EST_NOTI
            and media.riconosci(t[:64], est, dim)[0] is None and immagine_tipo(t) is None):
        ent, chi = statistiche(t[:1 << 20])
        if ent >= 7.995 and 180 <= chi <= 340:
            nome = "possibile database SQLCipher" if est in ("db", "sqlite", "sqlite3") else "possibile contenitore VeraCrypt/TrueCrypt"
            return r(f"Contenitore senza firma (euristica)",
                     f"{nome}: nessuna firma di formato, dimensione multipla di 512, entropia {ent:.4f} bit/byte e chi-quadro {chi:.0f} "
                     f"compatibili con dati casuali (soglie: >= 7,995 e 180-340)", "euristica",
                     "media" if est in ("hc", "tc", "vc", "vol", "tomb", "crypt") else "bassa")
    return None


def immagine_tipo(t: bytes):
    """Tipo dalla firma o 'testo'; None se il contenuto non ha alcuna struttura riconoscibile."""
    return fc.immagine.tipo_da_firma(t[:65536])


# ------------------------------------------------------------------ lettura e scrittura

def aggiungi_argomenti(ap):
    g = ap.add_argument_group("cifrati")
    g.add_argument("--senza-entropia", action="store_true", help="niente euristica statistica (solo firme e strutture)")
    g.add_argument("--limite-contenitore", type=int, default=64, metavar="MIB",
                   help="archivi e documenti: si esamina al più questa parte iniziale (MiB; predefinito 64)")
    g.add_argument("--tabella-strumenti", action="append", default=[], metavar="FILE",
                   help="altra tabella di strumenti (stesso formato TOML), da sommare a quella predefinita (ripetibile)")
    g.add_argument("--senza-strumenti", action="store_true", help="salta la parte 'Encryption / Anti-forensics Tools'")


def accetta_fabbrica(args):
    def accetta(r: dict) -> bool:
        return (r["dimensione"] or 0) >= 16
    return accetta


def lavora(riga: dict, f: "fc.Lettore", args) -> dict | None:
    fin = fc.Finestra(f, 1 << 20)
    if not fin.buf:
        return None
    return analizza(riga, fin, riga["dimensione"], args)


def scrivi(es, caso, tipi, riga, sid, v, imp):
    valori = {"File Name": riga["nome"], "File Size (Bytes)": imp.dimensione, "Detected File Type": v["tipo"],
              "File Created" + UTC: fc.data_fs(riga, "creato_utc"), "File Modified" + UTC: fc.data_fs(riga, "modificato_utc"),
              "File Accessed" + UTC: fc.data_fs(riga, "accesso_utc"),
              "MD5 Hash": imp.md5, "SHA1 Hash": imp.sha1, "SHA-256 Hash": imp.sha256, "Cifratura": v["cifratura"],
              "Metodo di rilevamento": v["metodo"], "Confidenza": v["conf"], "Entropia (bit/byte)": imp.entropia,
              "Percorso": riga["percorso"]}
    es.hit(tipi[T_ENC], valori, sid, posizione="file", recuperato=True if riga["cancellato"] else None)


def definisci(caso, args):
    return {T_ENC: caso.definisci_tipo(T_ENC, "Encryption & Credentials", CAMPI_ENC, parser="cifrati",
                                       descrizione="File cifrati, riconosciuti dalla struttura; euristica marcata come tale"),
            T_TOOL: caso.definisci_tipo(T_TOOL, "Encryption & Credentials", CAMPI_TOOL, parser="cifrati",
                                        descrizione="Strumenti di cifratura e anti-forensics, da tabella dichiarativa")}


# ------------------------------------------------------------------ strumenti: solo tabella sorgente e hit già presenti

def carica_tabelle(percorsi) -> list[dict]:
    voci = []
    for p in [TABELLA_PREDEFINITA] + [Path(x).expanduser() for x in percorsi]:
        with open(p, "rb") as fh:
            voci += tomllib.load(fh).get("strumento", [])
    return [v for v in voci if v.get("file") or v.get("programma") or v.get("cartelle")]


def dopo(es, caso, tipi, args, part):
    if args.senza_strumenti:
        return
    gia = caso.db.execute(
        "SELECT count(*) FROM hit h JOIN esecuzione e USING(esecuzione_id) JOIN tipo_artefatto t USING(tipo_id) "
        "WHERE t.nome = ? AND e.parser = 'cifrati' AND e.ambito = ? AND e.stato <> 'sostituita' AND h.esecuzione_id <> ?",
        (T_TOOL, es.ambito, es.id)).fetchone()[0]
    if gia:
        return
    tabella = carica_tabelle(args.tabella_strumenti)
    per_file: dict[str, dict] = {}
    for v in tabella:
        for n in v.get("file", []):
            per_file[n.lower()] = v
    cartelle = {c.lower(): v for v in tabella for c in v.get("cartelle", [])}
    tipo = tipi[T_TOOL]
    # esecuzioni dai Prefetch già prodotti
    prefetch: dict[str, tuple[int | None, int | None]] = {}
    for r in caso.db.execute(
            "SELECT n.testo AS nome, c.intero AS esecuzioni, d.data_us AS ultima FROM hit h JOIN tipo_artefatto t USING(tipo_id) "
            "JOIN frammento n ON n.hit_id = h.hit_id JOIN campo cn ON cn.campo_id = n.campo_id AND cn.nome = 'Application Name' "
            "LEFT JOIN frammento c ON c.hit_id = h.hit_id AND c.campo_id = (SELECT campo_id FROM campo WHERE tipo_id = t.tipo_id AND nome = 'Application Run Count') "
            "LEFT JOIN frammento d ON d.hit_id = h.hit_id AND d.campo_id = (SELECT campo_id FROM campo WHERE tipo_id = t.tipo_id AND nome = 'Last Run' || ' Date/Time - UTC (yyyy-mm-dd)') "
            "WHERE t.nome LIKE 'Prefetch Files%'"):
        prefetch[(r["nome"] or "").lower()] = (r["esecuzioni"], r["ultima"])

    def aggiungi_prefetch(valori: dict, nome_file: str | None) -> None:
        p = prefetch.get((nome_file or "").lower())
        if p:
            valori["Esecuzioni (Prefetch)"] = p[0]
            valori["Ultima esecuzione (Prefetch)"] = tempo.da_epoch_us(p[1]) if p[1] else None

    file_trovati = 0
    sotto_cartella: dict[tuple[str, str], int] = {}
    righe = caso.db.execute("SELECT sorgente_id, percorso, nome, cancellato, creato_utc, modificato_utc, accesso_utc FROM sorgente "
                            "WHERE padre_id = ? AND tipo IN ('file', 'membro_archivio') AND nome IS NOT NULL AND copia_shadow IS NULL",
                            (part["sorgente_id"],)).fetchall()
    visti_file: set[tuple[str, str]] = set()
    for r in righe:
        v = per_file.get(r["nome"].lower())
        if v:
            file_trovati += 1
            visti_file.add((v["nome"], r["percorso"].rsplit("/", 1)[0].lower() if "/" in r["percorso"] else ""))
            valori = {"Filename": r["nome"], "Software": v["nome"], "Categoria": v["categoria"], "Rilevato da": "nome di file",
                      "Percorso": r["percorso"], "Created" + UTC: tempo.da_iso(r["creato_utc"]), "Accessed" + UTC: tempo.da_iso(r["accesso_utc"]),
                      "Modified" + UTC: tempo.da_iso(r["modificato_utc"])}
            aggiungi_prefetch(valori, r["nome"])
            es.hit(tipo, valori, r["sorgente_id"], posizione="file", recuperato=True if r["cancellato"] else None)
    # cartelle con nome distintivo, solo se sotto non c'è già un file riconosciuto dello stesso prodotto
    for r in righe:
        parti = r["percorso"].split("/")
        if parti[0].lower() in ("windows", "$recycle.bin", "system volume information") and parti[0].lower() != "$recycle.bin":
            continue
        for i, comp in enumerate(parti[:-1]):
            v = cartelle.get(comp.lower())
            if v:
                cart = "/".join(parti[:i + 1])
                if any(k[0] == v["nome"] and k[1].startswith(cart.lower()) for k in visti_file):
                    break
                sotto_cartella.setdefault((v["nome"], cart), r["sorgente_id"])
                break
    for (nome, cart), sid in sorted(sotto_cartella.items()):
        v = next(x for x in tabella if x["nome"] == nome)
        es.hit(tipo, {"Filename": cart.rsplit("/", 1)[-1], "Software": nome, "Categoria": v["categoria"], "Rilevato da": "cartella", "Percorso": cart},
               sid, posizione="file")
    # programmi installati (hit di un parser del registro) e programmi dei Prefetch senza file corrispondente
    n_inst = 0
    q = ("SELECT h.hit_id, n.testo AS nome FROM hit h JOIN tipo_artefatto t USING(tipo_id) JOIN frammento n ON n.hit_id = h.hit_id "
         "JOIN campo cn ON cn.campo_id = n.campo_id AND cn.nome = 'Application Name' WHERE t.nome IN ('Installed Programs', 'Installed Microsoft Programs')")
    for r in caso.db.execute(q):
        n_inst += 1
        basso = (r["nome"] or "").lower()
        for v in tabella:
            if any(p in basso for p in v.get("programma", [])):
                es.hit(tipo, {"Software": v["nome"], "Categoria": v["categoria"], "Rilevato da": "programma installato", "Programma installato": r["nome"]},
                       None, meccanismo="derivato", origine_hit_id=r["hit_id"])
                break
    if not n_inst:
        es.avviso("nessun hit 'Installed Programs' nel caso: il confronto con i programmi installati non è stato fatto "
                  "(lanciare prima il parser del registro e rilanciare cifrati)")


if __name__ == "__main__":
    sys.exit(fc.principale(__file__, VERSIONE, definisci, accetta_fabbrica, lavora, scrivi, aggiungi_argomenti, dopo=dopo))
