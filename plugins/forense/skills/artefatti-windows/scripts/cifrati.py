# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Rilevamento di file cifrati e di strumenti di cifratura / anti-forensics, IN FLUSSO dall'immagine.

    uv run cifrati.py --caso CASO [--partizione P3] [--tutto-il-volume] [--appdata] [--con-cache] [--minuti N]
                      [--riprendi] [--senza-entropia] [--tabella-strumenti FILE] [--limite-contenitore MIB] [--conta]
                      [--senza-schermo] [--soglia-schermo N] [--verifica-schermo N]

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

Velocità (versione 1.1-1.2). Con molti candidati (>= `--soglia-schermo`, 10000) un prescreening in UNA passata sul volume scarta i
file che non possono dare riscontri: un solo `fiwalk` elenca le porzioni di ogni file, un solo `img_cat` legge il volume in
avanti, e dalla testa di ogni file (1 KiB; 1 MiB se può valere l'euristica; il record MFT per i dati residenti NTFS) si decide.
Solo i file che passano sono aperti con `icat` e analizzati come prima: stessi riscontri, stessi campi, stessi hash. Ogni dubbio
(file compresso, porzioni incomplete, dimensione discorde, strumenti assenti) vuol dire "esaminare come prima". L'esito si salva in
`log/cifrati-<ambito>.schermo.json`, così `--riprendi` non rifà la passata. `--senza-schermo` torna al comportamento 1.0 (un icat per
file); `--verifica-schermo N` confronta con icat la testa di N file schermati. Niente è scritto su disco: la testa passa in memoria.
Versione 1.2: lo schermo vale anche per i MEMBRI di archivi `.gz` registrati dal parser `archivi` (su un server Linux sono centinaia
di migliaia: man page, changelog, dati di pacchetti). Prima ognuno apriva un `icat` sul gz e lo decomprimeva (~10 ms a membro, il
grosso del tempo); ora il gz (fino a 16 MiB) si legge nella STESSA passata `img_cat`, se ne decomprime la testa in memoria e si scarta
il membro se la testa non può dare riscontri. Gli altri membri (annidati) e ogni dubbio passano dal percorso di sempre.
Versione 1.3: lo stesso vale per i membri di primo livello di archivi ZIP e TAR (su un server Ubuntu da 80 GB: 3 235 membri, ~150 s su 211):
l'archivio (fino a 32 MiB) si legge nella stessa passata, se ne apre l'indice in memoria (zipfile/tarfile su BytesIO) e di ogni membro si
decomprime la testa; i membri cifrati di uno ZIP (che con icat danno un errore di lettura registrato), i nomi non univoci, gli archivi
illeggibili o troncati restano da esaminare come prima.

Date: tutte dal file system (UTC, secondi, da fls). Nessuna fonte in ora locale.
Limiti: archivi oltre `--limite-contenitore` MiB si guardano solo nei primi MiB; ZIP con descrittore di dati
(bit 3) senza dimensione nelle intestazioni locali si esamina solo nella prima voce; nessuna prova di
decifratura e nessun tentativo di indovinare password. Differenze note rispetto allo strumento di riferimento: references/documenti-media-cifrati.md.
"""
import argparse
import gzip
import hashlib
import io
import json
import math
import random
import re
import shutil
import struct
import subprocess
import sys
import time
import tarfile
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path

import documenti                  # noqa: E402
import media                      # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import flusso as fc               # noqa: E402
import tempo                      # noqa: E402
import casodb                     # noqa: E402
from casodb import Campo         # noqa: E402

VERSIONE = "1.3"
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
    return euristica(t, est, dim, args)


def euristica_ammessa(est: str | None, dim: int, args) -> bool:
    """Il file può essere un contenitore senza firma? (solo dimensione, estensione e opzioni: non guarda il contenuto)"""
    return not args.senza_entropia and dim >= 262144 and dim % 512 == 0 and est not in EST_NOTI


def euristica(t: bytes, est: str | None, dim: int, args) -> dict | None:
    """Euristica statistica, ultima risorsa: nessuna firma di formato, entropia e chi-quadro da dati casuali."""
    if euristica_ammessa(est, dim, args) and len(t) >= min(dim, 1 << 20) \
            and media.riconosci(t[:64], est, dim)[0] is None and immagine_tipo(t) is None:
        ent, chi = statistiche(t[:1 << 20])
        if ent >= 7.995 and 180 <= chi <= 340:
            nome = "possibile database SQLCipher" if est in ("db", "sqlite", "sqlite3") else "possibile contenitore VeraCrypt/TrueCrypt"
            return {"tipo": "Contenitore senza firma (euristica)",
                    "cifratura": f"{nome}: nessuna firma di formato, dimensione multipla di 512, entropia {ent:.4f} bit/byte e chi-quadro {chi:.0f} "
                                 f"compatibili con dati casuali (soglie: >= 7,995 e 180-340)", "metodo": "euristica",
                    "conf": "media" if est in ("hc", "tc", "vc", "vol", "tomb", "crypt") else "bassa"}
    return None


def immagine_tipo(t: bytes):
    """Tipo dalla firma o 'testo'; None se il contenuto non ha alcuna struttura riconoscibile."""
    return fc.immagine.tipo_da_firma(t[:65536])


# ------------------------------------------------------------------ prescreening in una passata sul volume
#
# Il vecchio schema apriva un `icat` per ogni file candidato (centinaia di migliaia): ~30 ms di CPU a file solo per
# aprire l'immagine (con un E01 libewf rilegge le tabelle dei blocchi a ogni apertura), quasi tutti per scoprire che
# il file non c'entra. Qui, quando i candidati sono molti, UN solo `fiwalk` elenca le porzioni (byte_run) di ogni file e UN
# solo `img_cat` legge il volume in avanti, una volta: dalle porzioni si ricava la testa di ogni file (1 KiB, oppure
# 1 MiB se può valere l'euristica statistica; di un dato residente NTFS, dal record MFT) e si scartano i file la cui testa non può dare alcun riscontro. Chi resta
# passa dal percorso di sempre (icat + analizza + hash): i risultati sono gli stessi per costruzione. Ogni dubbio
# (file compresso dal file system, porzioni mancanti, dimensione discorde, record MFT illeggibile, strumenti assenti) significa "esaminare come prima", mai "scartare".

SOGLIA_SCHERMO = 10000            # sotto questo numero di candidati l'apertura di fiwalk costa più dell'icat file per file
VERSIONE_SCHERMO = 3
LIMITE_GZ_SCHERMO = 16 << 20       # un gz più grande di così non si legge nella passata (il suo membro si esamina come prima)
LIMITE_ARCH_SCHERMO = 32 << 20     # idem per ZIP e TAR (si leggono interi: l'indice dello ZIP sta in fondo)
FORMATI_SCHERMO = ("gzip", "zip", "tar")
BLOCCO_SCHERMO = 16 << 20           # byte letti da img_cat alla volta
NS_DFXML = "{http://www.forensicswiki.org/wiki/Category:Digital_Forensics_XML}"
FIRME_KEEPASS = (bytes.fromhex("03d9a29a67fb4bb5"), bytes.fromhex("03d9a29a65fb4bb5"))
_STATO_SCHERMO: dict = {}


def possibile(t: bytes, est: str | None, dim: int, args) -> bool:
    """La testa `t` può dare un riscontro in `analizza`? Stesse condizioni di `analizza`, senza leggere oltre la testa."""
    if (t[:4] in (b"PK\x03\x04", b"Rar!", b"%PDF") or t[:6] == b"7z\xbc\xaf\x27\x1c" or t[:8] == fc.FIRMA_OLE
            or t[:1024].find(b"%PDF-") >= 0 or t[:8] in FIRME_KEEPASS or t[:6] == b"LUKS\xba\xbe" or t[3:11] == b"-FVE-FS-"):
        return True
    if esamina_pgp(t, est) or esamina_vari(t):
        return True
    return euristica(t, est, dim, args) is not None


def testa_richiesta(est: str | None, dim: int, args) -> int:
    """Quanti byte iniziali servono per decidere: 1 MiB se può valere l'euristica statistica, altrimenti 1 KiB."""
    return min(dim, 1 << 20) if euristica_ammessa(est, dim, args) else min(dim, 1024)


def dato_residente(rec: bytes, dim: int) -> bytes | None:
    """Il dato residente (attributo $DATA senza nome) di un record MFT, con le correzioni di sequenza ripristinate; None se
    il record non è valido o il dato non è tutto lì (non residente, dimensione discorde)."""
    if rec[:4] != b"FILE" or len(rec) < 48 or len(rec) % 512:
        return None
    usa, n = struct.unpack_from("<HH", rec, 4)
    if n != len(rec) // 512 + 1 or usa + 2 * n > len(rec):
        return None
    r = bytearray(rec)
    for i in range(1, n):
        q = i * 512 - 2
        if r[q:q + 2] != rec[usa:usa + 2]:
            return None
        r[q:q + 2] = rec[usa + 2 * i:usa + 2 * i + 2]
    off = struct.unpack_from("<H", r, 0x14)[0]
    while off + 24 <= len(r):
        tipo, lung = struct.unpack_from("<II", r, off)
        if tipo == 0xFFFFFFFF or lung < 24 or off + lung > len(r):
            return None
        if tipo == 0x80 and r[off + 9] == 0:
            vl, vo = struct.unpack_from("<IH", r, off + 0x10)
            if r[off + 8] != 0 or vl != dim or off + vo + vl > len(r):
                return None
            return bytes(r[off + vo:off + vo + vl])
        off += lung
    return None


def comando_img_cat(immagine: str, primo: int, ultimo: int) -> list[str]:
    """`img_cat` dal settore `primo` al settore `ultimo` compreso (img_cat rifiuta `-s 0`: per cominciare dall'inizio lo omette)."""
    return [shutil.which("img_cat") or "img_cat"] + (["-s", str(primo)] if primo else []) + ["-e", str(ultimo), str(immagine)]


def dimensione_record(immagine: str, offset: int) -> int | None:
    """Dimensione di un record MFT (byte) dal settore di avvio del volume NTFS che comincia a `offset`; None se non si legge."""
    try:
        r = subprocess.run(comando_img_cat(immagine, offset // 512, offset // 512 + 1), capture_output=True, env=fc._AMBIENTE, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    b = r.stdout
    if len(b) < 512 or b[3:11] != b"NTFS    ":
        return None
    per_settore, per_cluster, v = struct.unpack_from("<HB", b, 0x0B) + struct.unpack_from("<b", b, 0x40)
    rs = v * per_settore * per_cluster if v > 0 else 1 << -v
    return rs if rs in (1024, 2048, 4096) else None


def mappa_fiwalk(immagine: str, offset: int, ntfs: bool, inodi: set[int]) -> dict[int, tuple | None]:
    """inode -> (dimensione, compresso, porzioni) per i file del volume che comincia a `offset` (byte), da `fiwalk -x`.
    None per un inode con porzioni discordanti. Porzione: (offset nel file, lunghezza, offset nell'immagine, riempimento,
    residente, speciale)."""
    exe = shutil.which("fiwalk")
    if not exe:
        return {}
    mappa: dict[int, tuple | None] = {}
    p = subprocess.Popen([exe, "-z", "-x", str(immagine)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=fc._AMBIENTE)
    volume = None
    try:
        for ev, el in ET.iterparse(p.stdout, events=("start", "end")):
            if ev == "start":
                if el.tag == NS_DFXML + "volume":
                    volume = int(el.get("offset", "-1"))
                continue
            if el.tag == NS_DFXML + "volume":
                volume = None
            elif el.tag == NS_DFXML + "fileobject":
                try:
                    if volume == offset:
                        _registra_oggetto(el, ntfs, inodi, mappa)
                finally:
                    el.clear()
    except (ET.ParseError, OSError, ValueError):
        pass                                        # elenco troncato: quel che manca verrà esaminato come prima
    finally:
        p.kill()
        p.stdout.close()
        p.wait()
    return mappa


def _registra_oggetto(el, ntfs: bool, inodi: set[int], mappa: dict) -> None:
    ino = el.find(NS_DFXML + "inode")
    if ino is None or not (ino.text or "").isdigit() or int(ino.text) not in inodi:
        return
    inode = int(ino.text)
    nome = el.findtext(NS_DFXML + "filename") or ""
    if ntfs and ":" in nome.rsplit("/", 1)[-1]:
        return                                      # flusso alternativo di dati (file:flusso): altro contenuto, stesso inode
    try:
        dim = int(el.findtext(NS_DFXML + "filesize") or "-1")
        porzioni = []
        for br in el.iter(NS_DFXML + "byte_run"):
            a = br.attrib
            speciale = bool(set(a) - {"file_offset", "fs_offset", "img_offset", "len", "fill", "type"}) or a.get("type", "resident") != "resident"
            porzioni.append((int(a["file_offset"]), int(a.get("len", 0)), int(a["img_offset"]) if "img_offset" in a else None,
                             int(a["fill"]) if "fill" in a else None, a.get("type") == "resident", speciale))
    except ValueError:
        mappa[inode] = None
        return
    voce = (dim, el.find(NS_DFXML + "compressed") is not None, tuple(sorted(porzioni, key=lambda x: x[0])))
    if inode in mappa and mappa[inode] != voce:
        mappa[inode] = None                         # due elenchi diversi per lo stesso inode: non ci si fida
    else:
        mappa[inode] = voce


class _Testa:
    """La testa di un file da leggere dal volume. Di un dato residente (NTFS) si legge il record MFT intero (`tamp` byte)."""
    __slots__ = ("sid", "est", "dim", "lungh", "tamp", "residente", "mancano", "buf", "riempi", "membri", "formato", "voce_mft")

    def __init__(self, sid, est, dim, lungh):
        self.sid, self.est, self.dim, self.lungh = sid, est, dim, lungh
        self.formato = self.voce_mft = None
        self.membri: list[dict] | None = None      # non None: `buf` è un archivio intero (gz, zip, tar) e questi sono i suoi membri da decidere
        self.tamp = lungh
        self.residente = False
        self.mancano = 0
        self.buf = None
        self.riempi = []


def pezzi_della_testa(riga: dict, voce: tuple, offset: int, ntfs: bool, args, mft: tuple | None = None, lungh: int | None = None):
    """(testa, [(inizio, fine, destinazione)]) per leggere la testa del file dalle sue porzioni; None se non è affidabile.
    `mft` = (porzioni di $MFT, dimensione del record): serve per i dati residenti, di cui `fiwalk` non dà la posizione giusta.
    `lungh`: quanti byte leggere (predefinito: quelli che servono a decidere)."""
    dim, compresso, porzioni = voce
    if compresso or dim != riga["dimensione"]:
        return None
    t = _Testa(riga["sorgente_id"], riga["estensione"], dim, lungh or testa_richiesta(riga["estensione"], dim, args))
    if any(x[4] for x in porzioni):                        # dato residente: sta nel record MFT del file
        if not ntfs or mft is None or len(porzioni) != 1 or porzioni[0][5] or riga["voce"] is None:
            return None
        rs = mft[1]
        pos = riga["voce"] * rs
        for fo, ln, io, riempimento, residente, speciale in mft[0]:
            if fo <= pos and pos + rs <= fo + ln and io is not None and riempimento is None and not speciale:
                t.residente, t.tamp, t.mancano = True, rs, 1
                return t, [(io + pos - fo, io + pos - fo + rs, 0)]
        return None
    pos, pezzi = 0, []
    for fo, ln, io, riempimento, residente, speciale in porzioni:
        if pos >= t.lungh:
            break
        if speciale or fo > pos:
            return None
        if fo + ln <= pos:
            continue
        n = min(t.lungh, fo + ln) - pos
        if riempimento is not None:
            t.riempi.append((pos, n, riempimento))
        elif io is None:
            return None
        else:
            inizio = io + pos - fo
            pezzi.append((inizio, inizio + n, pos))
        pos += n
    if pos < t.lungh:
        return None
    t.mancano = len(pezzi)
    return t, pezzi


def leggi_teste(immagine: str, pezzi: list, teste: list[_Testa], decidi) -> int:
    """Una passata in avanti con `img_cat`: riempie le teste e chiama `decidi(testa, byte)` appena una è completa."""
    if not pezzi:
        return 0
    pezzi.sort(key=lambda x: x[0])
    primo, ultimo = pezzi[0][0] // 512, (max(x[1] for x in pezzi) - 1) // 512
    p = subprocess.Popen(comando_img_cat(immagine, primo, ultimo), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=fc._AMBIENTE)
    pos, i, attivi, letti = primo * 512, 0, [], 0
    try:
        while i < len(pezzi) or attivi:
            blocco = p.stdout.read(BLOCCO_SCHERMO)
            if not blocco:
                break
            letti += len(blocco)
            fine = pos + len(blocco)
            while i < len(pezzi) and pezzi[i][0] < fine:
                attivi.append(pezzi[i])
                i += 1
            restano = []
            for inizio, fin, dest, t in attivi:
                a, b = max(inizio, pos), min(fin, fine)
                if t.buf is None:
                    t.buf = bytearray(t.tamp)
                    for d, n, v in t.riempi:
                        t.buf[d:d + n] = bytes([v]) * n
                t.buf[dest + a - inizio:dest + b - inizio] = blocco[a - pos:b - pos]
                if fin > fine:
                    restano.append((inizio, fin, dest, t))
                else:
                    t.mancano -= 1
                    if t.mancano == 0:
                        decidi(t, bytes(t.buf))
                        t.buf = None
            attivi = restano
            pos = fine
    finally:
        p.kill()
        p.stdout.close()
        p.wait()
    return letti


def testa_membro_gz(gz: bytes, est: str | None, dim: int, args) -> bytes | None:
    """La testa (quella che serve a decidere) del membro di un file .gz, decompressa in memoria; None se il gz non si legge."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gz)) as fp:
            testa = fp.read(testa_richiesta(est, dim, args))
            resto = fc.archivio.Limiti().membro_max - len(testa)       # come la lettura vera: il membro si decomprime fino al suo limite, così un gz
            while resto > 0:                               # corrotto più avanti dà lo stesso errore (e quindi non si scarta)
                blocco = fp.read(min(resto, 1 << 20))
                if not blocco:
                    break
                resto -= len(blocco)
            return testa
    except Exception:                       # gz troncato o corrotto: il membro si esamina come prima (e l'errore resta registrato)
        return None


def _testa_zip(zf: zipfile.ZipFile, zi, est: str | None, dim: int, args, cap: int) -> bytes | None:
    if zi.flag_bits & 1:
        return None                                    # membro cifrato: con icat dà un errore di lettura, che resta registrato
    with zf.open(zi) as fp:
        testa = fp.read(testa_richiesta(est, dim, args))
        letti = len(testa)
        while letti <= cap:                            # come la lettura vera (`archivio._leggi_flusso`): fino in fondo, così un CRC errato dà lo stesso errore
            blocco = fp.read(1 << 20)
            if not blocco:
                break
            letti += len(blocco)
    return testa


def _testa_tar(tf: tarfile.TarFile, ti, est: str | None, dim: int, args, cap: int) -> bytes | None:
    fp = tf.extractfile(ti)
    if fp is None:
        return None
    with fp:
        testa = fp.read(min(cap, testa_richiesta(est, dim, args)))
        resto = cap - len(testa)                       # come la lettura vera: `read(cap)`; un tar troncato dà lo stesso errore
        while resto > 0:
            blocco = fp.read(min(resto, 1 << 20))
            if not blocco:
                break
            resto -= len(blocco)
    return testa


def teste_membri_archivio(dati: bytes, formato: str, membri: list[dict], args) -> dict[int, bytes | None]:
    """La testa (quella che serve a decidere) di ciascun membro di primo livello dell'archivio `dati` (gzip, zip o tar), in memoria.
    sorgente_id -> testa; None (o assente) = non si sa: il membro si esamina come prima (membro cifrato, nome non trovato,
    archivio illeggibile o troncato, qualunque eccezione)."""
    cap = fc.archivio.Limiti().membro_max
    esiti: dict[int, bytes | None] = {}
    if formato == "gzip":
        for m in membri:
            esiti[m["sorgente_id"]] = testa_membro_gz(dati, m["estensione"], m["dimensione"], args)
        return esiti
    try:
        if formato == "zip":
            apri = zipfile.ZipFile(io.BytesIO(dati))
            voci = {}
            for zi in apri.infolist():                 # come `archivio.estrai_uno`: la prima voce con quel nome che non sia una cartella
                if not zi.is_dir():
                    voci.setdefault(zi.filename, zi)
        else:
            apri = tarfile.open(fileobj=io.BytesIO(dati), mode="r:")
            voci = {ti.name: ti for ti in apri.getmembers()}       # come `getmember`: vale l'ultima voce con quel nome
    except Exception:
        return {}
    with apri:
        for m in membri:
            voce = voci.get(m["membro_nome"])
            try:
                esiti[m["sorgente_id"]] = None if voce is None else (_testa_zip if formato == "zip" else _testa_tar)(
                    apri, voce, m["estensione"], m["dimensione"], args, cap)
            except Exception:                          # voce corrotta, troncata, con metodo non supportato: come prima
                esiti[m["sorgente_id"]] = None
    return esiti


def schermo_del_volume(args, caso, part, righe: list[dict], membri: list[dict] | None = None) -> set[int] | None:
    """Gli `sorgente_id` dei file (tra `righe`) e dei membri di gz, zip e tar (tra `membri`) la cui testa non può dare riscontri.
    None se lo schermo non è possibile."""
    ntfs = (part["file_system"] or "").upper().startswith("NTFS")
    offset = part["settore_inizio"] * 512
    t0 = time.monotonic()
    membri = membri or []
    per_voce = {r["voce"] for r in righe if r["voce"] is not None} | {m["radice_voce"] for m in membri} | ({0} if ntfs else set())
    mappa = mappa_fiwalk(caso.percorso_immagine(), offset, ntfs, per_voce)
    if not mappa:
        return None
    mft = None
    if ntfs and mappa.get(0):
        rs = dimensione_record(caso.percorso_immagine(), offset)
        mft = (mappa[0][2], rs) if rs else None
    teste, pezzi = [], []
    for r in righe:
        voce = mappa.get(r["voce"])
        pz = pezzi_della_testa(r, voce, offset, ntfs, args, mft) if voce else None
        if pz:
            teste.append(pz[0])
            pezzi += [(a, b, d, pz[0]) for a, b, d in pz[1]]
    n_membri = 0
    radici: dict[int, _Testa] = {}
    for m in membri:                                 # membri di un archivio: si legge l'archivio intero (una sola volta), se ne ricava la testa dei membri
        t = radici.get(m["radice_voce"])
        if t is None:
            radice = {"sorgente_id": m["radice_id"], "estensione": m["radice_estensione"], "dimensione": m["radice_dimensione"]}
            voce = mappa.get(m["radice_voce"])
            pz = pezzi_della_testa(radice, voce, offset, ntfs, args, None, lungh=m["radice_dimensione"]) if voce else None
            if not pz or pz[0].residente:
                continue
            t = pz[0]
            t.membri, t.formato, t.voce_mft = [], m["formato"], m["radice_voce_mft"]
            radici[m["radice_voce"]] = t
            teste.append(t)
            pezzi += [(a, b, d, t) for a, b, d in pz[1]]
        t.membri.append(m)
        n_membri += 1
    esclusi: set[int] = set()
    unita = [t.sid for t in teste if t.membri is None] + [m["sorgente_id"] for t in teste if t.membri for m in t.membri]
    n_verifica = min(getattr(args, "verifica_schermo", 0), len(unita))
    campione = set(random.Random(0).sample(unita, n_verifica)) if n_verifica else set()
    teste_campione: dict[int, tuple[bytes, _Testa, dict | None]] = {}

    def vaglia(sid: int, testa: bytes | None, t: _Testa, est, dim, membro: dict | None) -> None:
        if testa is None:
            return                                         # non si sa (record, archivio o membro illeggibile o cifrato): resta da esaminare
        if sid in campione:
            teste_campione[sid] = (testa, t, membro)
        if not possibile(testa, est, dim, args):
            esclusi.add(sid)

    def decidi(t: _Testa, dati: bytes) -> None:
        if t.membri is not None:                           # archivio intero -> testa di ciascun membro
            esiti = teste_membri_archivio(dati, t.formato, t.membri, args)
            for m in t.membri:
                vaglia(m["sorgente_id"], esiti.get(m["sorgente_id"]), t, m["estensione"], m["dimensione"], m)
        else:
            vaglia(t.sid, dato_residente(dati, t.dim) if t.residente else dati, t, t.est, t.dim, None)

    for t in teste:                                  # teste fatte solo di riempimento: nessuna lettura dall'immagine
        if t.mancano == 0:
            t.buf = bytearray(t.tamp)
            for d, n, v in t.riempi:
                t.buf[d:d + n] = bytes([v]) * n
            decidi(t, bytes(t.buf))
    letti = leggi_teste(caso.percorso_immagine(), pezzi, teste, decidi)
    discordi, diverse, esempi = 0, 0, []
    if teste_campione:                               # controllo: lo schermo non deve scartare ciò che icat farebbe passare
        by_sid = {r["sorgente_id"]: r for r in righe + membri}
        for sid, (testa, t, m) in teste_campione.items():
            try:
                if m is not None:
                    with fc.Lettore(caso.percorso_immagine(), part["settore_inizio"], t.voce_mft) as f:
                        da_icat = teste_membri_archivio(f.leggi(LIMITE_ARCH_SCHERMO + 1), t.formato, [m], args).get(sid)
                else:
                    with fc.Lettore(caso.percorso_immagine(), part["settore_inizio"], by_sid[sid]["voce_mft"]) as f:
                        da_icat = f.leggi(t.lungh)
            except Exception:
                da_icat = None
            if da_icat == testa:
                continue
            diverse += 1                             # es. NTFS con dimensione inizializzata minore: icat dà zeri, il volume dati vecchi
            est, dim = (m["estensione"], m["dimensione"]) if m is not None else (t.est, t.dim)
            if da_icat is None or (possibile(da_icat, est, dim, args) and not possibile(testa, est, dim, args)):
                discordi += 1
                esempi.append(by_sid[sid]["percorso"])
                esclusi.discard(sid)
    _STATO_SCHERMO.update(controllati=len(teste_campione), discordi=discordi, diverse=diverse)
    print(f"  schermo: {len(righe)} candidati e {len(membri)} membri di archivi, {len(teste)} letture dal volume ({n_membri} membri), {len(esclusi)} scartati senza icat, "
          f"{letti >> 20} MiB letti in una passata, {time.monotonic() - t0:.0f} s"
          + (f"; controllo su {len(teste_campione)} teste: {discordi} discordanti, {diverse} con byte diversi" if teste_campione else ""), file=sys.stderr)
    for e in esempi[:5]:
        print(f"  schermo: testa discordante da icat: {e}", file=sys.stderr)
    return esclusi


def chiave_schermo(args, caso, part, righe: list[dict], membri: list[dict]) -> str:
    img = Path(caso.percorso_immagine())
    dati = [VERSIONE_SCHERMO, str(img), img.stat().st_size if img.exists() else 0, part["settore_inizio"], len(righe),
            sum(r["sorgente_id"] for r in righe), len(membri), sum(m["sorgente_id"] for m in membri), bool(args.senza_entropia), args.dimensione_max, LIMITE_GZ_SCHERMO, LIMITE_ARCH_SCHERMO]
    return hashlib.sha256(json.dumps(dati).encode()).hexdigest()


def membri_archivio(caso, part, per, args, recuperati: set[int] = frozenset()) -> list[dict]:
    """I membri di archivi gz, zip e tar del volume (registrati da `archivi`) che `cifrati` esaminerebbe: stessa selezione di
    `flusso.righe_membri` (dimensione, ambito), ma solo di primo livello, con l'archivio in una sola porzione di file system, non
    cancellato con inode riassegnato e non oltre il limite di lettura (`LIMITE_GZ_SCHERMO`, `LIMITE_ARCH_SCHERMO`). Le radici con la mappa dei
    blocchi di un recupero ext (`recuperati`) restano fuori: si leggono dalla mappa, non da fiwalk."""
    attr = "(SELECT valore FROM sorgente_attributo WHERE sorgente_id = m.sorgente_id AND nome = '%s' ORDER BY rowid DESC LIMIT 1)"
    sql = ("SELECT m.sorgente_id, m.percorso, m.nome, m.estensione, m.dimensione, m.cancellato, r.sorgente_id AS radice_id, "
           "r.voce AS radice_voce, r.voce_mft AS radice_voce_mft, r.dimensione AS radice_dimensione, r.estensione AS radice_estensione, "
           f"{attr % 'formato'} AS formato, {attr % 'membro_nome'} AS membro_nome "
           "FROM sorgente m JOIN sorgente r ON r.sorgente_id = m.padre_id "
           "WHERE m.tipo = 'membro_archivio' AND m.dimensione >= 16 AND m.dimensione <= ? AND m.copia_shadow IS NULL "
           "AND r.tipo = 'file' AND r.padre_id = ? AND r.copia_shadow IS NULL AND r.voce IS NOT NULL AND r.voce_mft IS NOT NULL "
           "AND r.cancellato <= 1 AND r.dimensione > 0 AND r.dimensione <= ?")
    scelti = []
    for m in caso.db.execute(sql, (args.dimensione_max, part["sorgente_id"], LIMITE_ARCH_SCHERMO)):
        if m["formato"] not in FORMATI_SCHERMO or m["radice_id"] in recuperati:
            continue
        if m["formato"] == "gzip" and m["radice_dimensione"] > LIMITE_GZ_SCHERMO:
            continue
        if fc.nel_perimetro(m["percorso"], m["cancellato"], per):
            d = dict(m)
            d["membro_nome"] = d["membro_nome"] or d["nome"]       # come `flusso._catena_membro`
            scelti.append(d)
    return scelti


def prepara_schermo(args) -> frozenset[int]:
    """Calcola (o rilegge dal lancio precedente, con --riprendi) i file da non esaminare. Vuoto se lo schermo non si applica."""
    if (getattr(args, "senza_schermo", True) or getattr(args, "conta", False) or not getattr(args, "caso", None)
            or not shutil.which("fiwalk") or not shutil.which("img_cat")):
        return frozenset()
    try:
        caso = casodb.apri(args.caso, sola_lettura=True)
    except casodb.ErroreCaso:
        return frozenset()
    try:
        part = caso.partizione(args.partizione)
        per = fc.perimetro_da_argomenti(args)
        # i file ext cancellati recuperati (mappa dei blocchi) si leggono dalla mappa, non dalle porzioni di fiwalk dello stesso
        # inode (che oggi sono di un altro file o di nessuno): restano fuori dallo schermo e si esaminano sempre
        recuperati = {s for (s,) in caso.db.execute("SELECT DISTINCT sorgente_id FROM sorgente_attributo WHERE nome = 'blocchi_ext'")}
        righe = []
        for r in caso.db.execute(
                "SELECT sorgente_id, percorso, voce, voce_mft, estensione, dimensione, cancellato FROM sorgente WHERE padre_id = ? "
                "AND tipo = 'file' AND dimensione >= 16 AND dimensione <= ? AND copia_shadow IS NULL AND cancellato <= 1",
                (part["sorgente_id"], args.dimensione_max)):
            if r["sorgente_id"] in recuperati:
                continue
            if (not r["cancellato"] or per.cancellati) and fc.nel_perimetro(r["percorso"], r["cancellato"], per):
                righe.append(dict(r))
        membri = membri_archivio(caso, part, per, args, recuperati)
        if len(righe) + len(membri) < getattr(args, "soglia_schermo", SOGLIA_SCHERMO):
            return frozenset()
        cache = caso.cartella_log / f"cifrati-{args.ambito or part['sigla']}.schermo.json"
        chiave = chiave_schermo(args, caso, part, righe, membri)
        if args.riprendi and cache.exists():
            try:
                c = json.loads(cache.read_text())
                if c.get("chiave") == chiave:
                    print(f"  schermo: ripreso dal lancio precedente ({len(c['esclusi'])} file già scartati)", file=sys.stderr)
                    return frozenset(c["esclusi"])
            except (ValueError, KeyError, OSError):
                pass
        esclusi = schermo_del_volume(args, caso, part, righe, membri)
        if esclusi is None:
            print("  schermo: elenco dei file non disponibile, si esamina file per file", file=sys.stderr)
            return frozenset()
        cache.write_text(json.dumps({"chiave": chiave, "esclusi": sorted(esclusi), "controllo": _STATO_SCHERMO}))
        return frozenset(esclusi)
    finally:
        caso.chiudi()


# ------------------------------------------------------------------ lettura e scrittura

def aggiungi_argomenti(ap):
    g = ap.add_argument_group("cifrati")
    g.add_argument("--senza-entropia", action="store_true", help="niente euristica statistica (solo firme e strutture)")
    g.add_argument("--limite-contenitore", type=int, default=64, metavar="MIB",
                   help="archivi e documenti: si esamina al più questa parte iniziale (MiB; predefinito 64)")
    g.add_argument("--tabella-strumenti", action="append", default=[], metavar="FILE",
                   help="altra tabella di strumenti (stesso formato TOML), da sommare a quella predefinita (ripetibile)")
    g.add_argument("--senza-strumenti", action="store_true", help="salta la parte 'Encryption / Anti-forensics Tools'")
    g.add_argument("--senza-schermo", action="store_true",
                   help="niente prescreening in una passata (fiwalk + img_cat): ogni candidato si apre con icat, come nella versione 1.0")
    g.add_argument("--soglia-schermo", type=int, default=SOGLIA_SCHERMO, metavar="N",
                   help=f"il prescreening si usa solo con almeno N candidati (predefinito {SOGLIA_SCHERMO})")
    g.add_argument("--verifica-schermo", type=int, default=0, metavar="N",
                   help="rilegge con icat la testa di N file schermati e confronta con quella letta dal volume (controllo; predefinito 0)")


def accetta_fabbrica(args):
    esclusi = prepara_schermo(args)

    def accetta(r: dict) -> bool:
        return (r["dimensione"] or 0) >= 16 and r["sorgente_id"] not in esclusi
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
    if _STATO_SCHERMO.get("discordi"):
        es.avviso(f"prescreening: {_STATO_SCHERMO['discordi']} teste su {_STATO_SCHERMO['controllati']} controllate sono discordanti "
                  "dalla lettura con icat; rilanciare con --senza-schermo")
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
