# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "libqcow-python",
#   "libbde-python",
#   "libluksde-python",
#   "libvslvm-python",
#   "argon2-cffi",
#   "cryptography",
# ]
# ///
"""Prepara un contenitore o un volume che Sleuth Kit non legge (QCOW2, BitLocker, LUKS1/LUKS2, LVM2, VDI) e ne scrive il raw.

    uv run prepara-immagine.py --immagine IMMAGINE --uscita RAW [--formato auto|qcow2|bitlocker|luks|lvm2|vdi|apfs]
                               [--settore N] [--byte-settore 512] [--n-settori N]
                               [--file-password FILE | --password-stdin | --var-password NOME] [--chiave-ripristino]
                               [--volume-logico NOME] [--volume-apfs NOME|UUID] [--registro FILE]

- L'immagine è aperta in SOLA LETTURA, mai modificata. Per un volume dentro una partizione si dà
  l'inizio con --settore (colonna Start di `mmls`) e, se serve, --n-settori (colonna Length).
- Le conversioni sono fatte con le librerie libyal in Python (libqcow, libbde, libluksde, libvslvm),
  installate da `uv` (dipendenze PEP 723): nessun programma esterno, nessun FUSE, nessun root, anche su macOS.
  L'unica eccezione è VDI, per cui non c'è una libreria libyal: si usa `qemu-img convert -O raw` (nel PATH).
- La password (BitLocker, LUKS, QCOW2 cifrato) NON va mai sulla riga di comando (si vedrebbe in `ps`):
  --file-password legge la prima riga di un file (consigliato: permessi 600), --password-stdin la prima riga
  dello standard input, --var-password il contenuto di una variabile d'ambiente. Con --chiave-ripristino la
  stringa è la chiave di ripristino BitLocker (48 cifre a gruppi di 6). Non viene mai stampata né registrata.
- --uscita non deve esistere: si scrive in USCITA.part e si rinomina alla fine; in caso d'errore il .part è tolto.
- LUKS1 è letto da libluksde. LUKS2 (il predefinito di cryptsetup moderno), che libluksde non legge, è decifrato
  da codice Python dello script (argon2-cffi per Argon2id/Argon2i, cryptography per AES e Camellia, hashlib per PBKDF2,
  lib/cifrari.py per Serpent e Twofish in Python puro): KDF argon2id/argon2i/pbkdf2, keyslot con splitter
  anti-forense, digest pbkdf2, segmento con cifrario aes, serpent, twofish o camellia in xts-plain64, cbc-plain64 o
  cbc-essiv:sha256 (XTS solo plain64), settori da 512 a 4096 byte. Altri cifrari: errore chiaro.
  Serpent e Twofish sono lenti (circa 16 e 1,6 MB/s su un Mac recente): lo script lo scrive negli avvisi con una stima.
  Argon2 usa la memoria del keyslot (di solito 1 GiB, fino a oltre 4): lo script la dichiara nel riepilogo.
  Intestazione LUKS2: controlla il checksum di primaria e secondaria; se la primaria è corrotta usa la secondaria
  (con seqid più alto se entrambe valide) e lo dice nel riepilogo. Keyslot con KDF/cifrario sconosciuto: saltati
  con avviso; rispetta `priority`. `--memoria-max-mib` limita la memoria Argon2.
  LUKS2 con integrità (`cryptsetup --integrity`, lib/dm_integrity.py): `hmac-sha1/sha256/sha512` con qualunque
  cifrario sopra e `aes-gcm-random` (`--integrity aead`). Legge il superblocco dm-integrity, salta le aree dei tag
  interleaved, riproduce il giornale come il kernel, VERIFICA il tag di ogni blocco e lo riepiloga in
  `luks2.integrita`: i blocchi con tag errato (alterati o mai scritti) sono scritti nel raw ma segnalati negli avvisi
  con il conteggio e i primi offset; con `--integrita-rigorosa` ci si ferma al primo (errore, nessun raw).
  Non letti: giornale con MAC o cifrato, cmac/poly1305, la ricifratura in corso e i keyslot a token/chiave esterna.
- LVM2: un volume logico per volta (--volume-logico NOME); senza il nome, se i volumi sono più d'uno,
  lo script li elenca e si ferma.
- APFS cifrato (FileVault, `--formato apfs`, riconosciuto anche dalla firma NXSB): The Sleuth Kit 4.15 sa decifrare
  APFS solo se compilato con OpenSSL (la build del plugin non lo è: "Cannot determine file system type"), quindi la
  decifratura è fatta in Python (`lib/apfs_cifrato.py`: keybag del contenitore e del volume, PBKDF2-SHA256, AES key wrap,
  AES-XTS; solo `cryptography`). Il raw è il CONTENITORE intero, con i blocchi cifrati di ogni volume sbloccato in chiaro
  (nodi dell'albero dei file e dati dei file, anche delle istantanee) e il superblocco del volume marcato non cifrato
  (checksum ricalcolato): Sleuth Kit lo legge come un contenitore normale, `pstat` dà "Encrypted: No". Con
  --chiave-ripristino la stringa è la chiave di recupero personale FileVault (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).
  Si sbloccano tutti i volumi cifrati che la password apre (--volume-apfs NOME|UUID per uno solo); quelli che non si aprono
  restano cifrati e sono elencati. Non si decifrano i blocchi liberi (file cancellati non riassegnati) né si gestiscono
  T2 / Apple Silicon (chiave legata all'hardware), chiavi iCloud/istituzionali e la cifratura in corso.
- Su stdout esce una riga JSON: formato, parametri, SHA-256 della sorgente (tutta, o della sola finestra
  letta) e del raw, dimensioni, avvisi, e il comando per elaborare il raw. Date in UTC.

Il raw intermedio non si può evitare: i comandi di Sleuth Kit (mmls, fls, icat) vogliono un file o un
dispositivo, non un oggetto Python, e QCOW2 (cluster allocati a richiesta, backing file) o un volume cifrato
non hanno byte contigui da leggere così. Il raw è però scritto una volta sola, in flusso, senza copie in più.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import immagine  # noqa: E402
import cifrari  # noqa: E402
import dm_integrity  # noqa: E402
import apfs_cifrato  # noqa: E402

BLOCCO = 8 << 20
FORMATI = ("qcow2", "bitlocker", "luks", "lvm2", "vdi", "apfs")
_CHIAVE_RIPRISTINO_APFS = re.compile(r"[A-Z0-9]{4}(-[A-Z0-9]{4}){5}")
_CHIAVE_FORMATO = {"QCOW2": "qcow2", "BitLocker": "bitlocker", "LUKS": "luks", "LUKS2": "luks", "LVM2": "lvm2", "VDI": "vdi"}
_CHIAVE_RIPRISTINO = re.compile(r"\d{6}(-\d{6}){7}")


class ErrorePreparazione(Exception):
    """Errore atteso (formato, password, immagine danneggiata): messaggio chiaro per l'utente."""


class ErroreDipendenza(ErrorePreparazione):
    """Manca una libreria Python: riguarda tutto il volume, non un solo keyslot."""


# --------------------------------------------------------------------------- segreti

class Segreto:
    """Contenitore di una password: nei messaggi e nel repr non compare mai."""
    def __init__(self, valore: str):
        self._valore = valore

    def valore(self) -> str:
        return self._valore

    def __repr__(self) -> str:
        return "Segreto(****)"

    __str__ = __repr__

    def ripulisci(self, testo: str) -> str:
        """Toglie il segreto da un testo (messaggi d'errore delle librerie)."""
        return testo.replace(self._valore, "****") if self._valore else testo


def leggi_segreto(args) -> Segreto | None:
    """La password dalla sola fonte indicata; mai dalla riga di comando."""
    fonti = [bool(args.file_password), args.password_stdin, bool(args.var_password)]
    if sum(fonti) > 1:
        raise ErrorePreparazione("indicare una sola fonte della password (--file-password, --password-stdin, --var-password)")
    if args.file_password:
        try:
            testo = Path(args.file_password).expanduser().read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise ErrorePreparazione(f"file della password illeggibile: {type(e).__name__}") from None
        riga = testo.split("\n", 1)[0]
    elif args.password_stdin:
        riga = sys.stdin.readline()
    elif args.var_password:
        riga = os.environ.get(args.var_password)
        if riga is None:
            raise ErrorePreparazione(f"la variabile d'ambiente {args.var_password} non è definita")
    else:
        return None
    riga = riga.rstrip("\r\n")
    if not riga:
        raise ErrorePreparazione("la password letta è vuota")
    return Segreto(riga)


# --------------------------------------------------------------------------- sorgente

class Finestra:
    """File in sola lettura visto come una finestra [inizio, inizio+lunghezza): per un volume dentro una partizione.
    Implementa il protocollo che le librerie libyal chiedono a un file object (read, seek, tell, get_size)."""

    def __init__(self, percorso: Path, inizio: int = 0, lunghezza: int | None = None):
        self._f = open(percorso, "rb")
        totale = os.fstat(self._f.fileno()).st_size
        if inizio < 0 or inizio > totale:
            self._f.close()
            raise ErrorePreparazione(f"l'inizio del volume ({inizio} byte) è oltre la fine dell'immagine ({totale} byte)")
        massimo = totale - inizio
        self.inizio = inizio
        self.lunghezza = massimo if lunghezza is None else min(lunghezza, massimo)
        self._pos = 0

    def read(self, n: int = -1) -> bytes:
        restano = self.lunghezza - self._pos
        n = restano if n is None or n < 0 else min(n, restano)
        if n <= 0:
            return b""
        self._f.seek(self.inizio + self._pos)
        dati = self._f.read(n)
        self._pos += len(dati)
        return dati

    def seek(self, scostamento: int, come: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self.lunghezza}[come]
        self._pos = max(0, base + scostamento)
        return self._pos

    def tell(self) -> int:
        return self._pos

    def get_size(self) -> int:
        return self.lunghezza

    def close(self) -> None:
        self._f.close()


def sha256_finestra(w: Finestra) -> str:
    h = hashlib.sha256()
    w.seek(0)
    while blocco := w.read(BLOCCO):
        h.update(blocco)
    w.seek(0)
    return h.hexdigest()


def sha256_file(percorso: Path) -> str:
    h = hashlib.sha256()
    with open(percorso, "rb") as f:
        while blocco := f.read(BLOCCO):
            h.update(blocco)
    return h.hexdigest()


# --------------------------------------------------------------------------- librerie

def _importa(nome: str, pacchetto: str):
    try:
        return __import__(nome)
    except ImportError as e:
        raise ErrorePreparazione(
            f"la libreria Python {nome} non è disponibile ({pacchetto}): lanciare lo script con `uv run`, "
            f"che la installa; se l'installazione non riesce su questo sistema usare la procedura manuale "
            f"descritta in immagine.DA_PREPARARE") from e


def _errore_libreria(formato: str, e: Exception, segreto: Segreto | None, aperta: bool) -> ErrorePreparazione:
    testo = str(e).replace("\n", " ")
    if segreto:
        testo = segreto.ripulisci(testo)
    if not aperta:
        return ErrorePreparazione(
            f"{formato}: l'intestazione non si legge o è danneggiata (immagine troncata o parziale?): {testo}")
    return ErrorePreparazione(f"{formato}: lettura fallita a metà (immagine troncata o danneggiata?): {testo}")


class Lettore:
    """Una sorgente da cui leggere in sequenza byte già convertiti/decifrati."""
    def __init__(self, oggetto, dimensione: int, chiudi=None):
        self.oggetto = oggetto
        self.dimensione = dimensione
        self._chiudi = chiudi

    def leggi(self, n: int) -> bytes:
        return self.oggetto.read_buffer(n)

    def chiudi(self) -> None:
        if self._chiudi:
            self._chiudi()

    def avvisi_finali(self) -> list[str]:
        """Avvisi che si conoscono solo dopo aver letto tutto (per esempio tag di integrità errati)."""
        f = getattr(self.oggetto, "avvisi_finali", None)
        return f() if f else []


def apri_qcow2(f: Finestra, segreto: Segreto | None, args) -> tuple[Lettore, dict]:
    pyqcow = _importa("pyqcow", "libqcow-python")
    q = pyqcow.file()
    try:
        q.open_file_object(f)
    except Exception as e:
        raise _errore_libreria("QCOW2", e, segreto, False) from None
    extra: dict = {}
    try:
        if q.is_locked():
            if not segreto:
                raise ErrorePreparazione("QCOW2 cifrato: serve la password (--file-password, --password-stdin o --var-password)")
            q.set_password(segreto.valore())
            if q.is_locked():
                raise ErrorePreparazione("QCOW2 cifrato: password errata")
        try:
            nome = q.get_backing_filename()
        except Exception:
            nome = None
        if nome:
            raise ErrorePreparazione(
                f"il QCOW2 dipende da un file di base ({nome}): converte solo il livello indicato, il disco "
                f"completo richiede la catena di snapshot; consolidare prima il file di base con la sua copia (qemu-img)")
        return Lettore(q, q.get_media_size(), q.close), extra
    except ErrorePreparazione:
        q.close()
        raise
    except Exception as e:
        q.close()
        raise _errore_libreria("QCOW2", e, segreto, True) from None


def apri_bitlocker(f: Finestra, segreto: Segreto | None, args) -> tuple[Lettore, dict]:
    pybde = _importa("pybde", "libbde-python")
    v = pybde.volume()
    try:
        v.open_file_object(f)
    except Exception as e:
        raise _errore_libreria("BitLocker", e, segreto, False) from None
    try:
        if v.is_locked():
            if not segreto:
                raise ErrorePreparazione("BitLocker: serve la password o la chiave di ripristino "
                                         "(--file-password, --password-stdin o --var-password; --chiave-ripristino per la chiave)")
            if args.chiave_ripristino:
                if not _CHIAVE_RIPRISTINO.fullmatch(segreto.valore()):
                    raise ErrorePreparazione("la chiave di ripristino BitLocker deve essere di 48 cifre in 8 gruppi da 6 separati da '-'")
                v.set_recovery_password(segreto.valore())
            else:
                v.set_password(segreto.valore())
            v.unlock()
            if v.is_locked():
                raise ErrorePreparazione("BitLocker: password o chiave di ripristino errata, volume ancora bloccato")
        return Lettore(v, v.get_size(), v.close), {}
    except ErrorePreparazione:
        v.close()
        raise
    except Exception as e:
        v.close()
        raise _errore_libreria("BitLocker", e, segreto, True) from None


def apri_luks(f: Finestra, segreto: Segreto | None, args) -> tuple[Lettore, dict]:
    """LUKS1 con libluksde (provata con cryptsetup reale); LUKS2, che libluksde non legge, con il lettore Python."""
    if not segreto:
        raise ErrorePreparazione("LUKS: serve la passphrase (--file-password, --password-stdin o --var-password)")
    f.seek(0)
    testa = f.read(8)
    f.seek(0)
    if len(testa) == 8 and testa[:6] == b"LUKS\xba\xbe" and testa[6:8] == b"\x00\x02":
        return apri_luks2(f, segreto, args)
    if testa[:6] != b"LUKS\xba\xbe" and _c_e_secondaria_luks2(f):      # primaria rovinata, ma la secondaria è LUKS2
        return apri_luks2(f, segreto, args)
    pyluksde = _importa("pyluksde", "libluksde-python")
    v = pyluksde.volume()
    try:
        v.set_password(segreto.valore())
        v.open_file_object(f)
    except Exception as e:
        # libluksde apre e sblocca insieme: con la passphrase sbagliata o l'intestazione troncata
        # dà lo stesso errore, quindi il messaggio dice entrambe le cose
        raise ErrorePreparazione(
            "LUKS: non si apre: passphrase errata, oppure intestazione danneggiata o immagine troncata "
            "(immagine con l'intestazione LUKS1 incompleta): " + segreto.ripulisci(str(e).replace("\n", " "))) from None
    try:
        if v.is_locked():
            v.unlock()
            if v.is_locked():
                raise ErrorePreparazione("LUKS: passphrase errata, volume ancora bloccato")
        return Lettore(v, v.get_size(), v.close), {}
    except ErrorePreparazione:
        v.close()
        raise
    except Exception as e:
        v.close()
        raise _errore_libreria("LUKS", e, segreto, True) from None


# --------------------------------------------------------------------------- LUKS2 in Python

LUKS2_TESTA = 4096              # i primi 4 KiB sono l'intestazione binaria, poi l'area JSON
LUKS2_MAX_AREA = 4 << 20        # sanità: un'area JSON più grande è un'intestazione corrotta
_HASH_LUKS = {"sha1", "sha256", "sha384", "sha512", "sha224"}


def _num(valore, nome: str) -> int:
    """I numeri del JSON LUKS2 sono stringhe decimali (offset, size) o interi (key_size, iterations)."""
    try:
        n = int(valore)
    except (TypeError, ValueError):
        raise ErrorePreparazione(f"LUKS2: il campo {nome} dell'intestazione non è un numero") from None
    if n < 0:
        raise ErrorePreparazione(f"LUKS2: il campo {nome} dell'intestazione è negativo")
    return n


def _b64(valore, nome: str) -> bytes:
    try:
        return base64.b64decode(valore, validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise ErrorePreparazione(f"LUKS2: il campo {nome} dell'intestazione non è base64 valido") from None


def _hash_luks(nome, campo: str) -> str:
    if nome not in _HASH_LUKS:
        raise ErrorePreparazione(f"LUKS2: hash {nome!r} ({campo}) non supportato (ammessi: {', '.join(sorted(_HASH_LUKS))})")
    return nome


def _dict(valore, nome: str) -> dict:
    if not isinstance(valore, dict):
        raise ErrorePreparazione(f"LUKS2: l'intestazione non ha la sezione {nome} (JSON incompleto o corrotto)")
    return valore


class _CopiaNonValida(Exception):
    """Una copia dell'intestazione LUKS2 non è leggibile: il messaggio è il motivo."""


def _leggi_copia_luks2(f: Finestra, offset: int, magic: bytes, atteso: int | None) -> tuple[dict, int, int]:
    """Legge e verifica una copia dell'intestazione LUKS2 (binaria da 4 KiB + area JSON) a `offset`.
    Controlla magic, versione, dimensione, checksum (campo csum, algoritmo csum_alg, calcolato su tutta
    l'intestazione con il campo csum azzerato) e JSON. `atteso`: dimensione che la copia deve dichiarare
    (la secondaria sta a offset = hdr_size). Restituisce (JSON, seqid, hdr_size)."""
    if offset > f.lunghezza:
        raise _CopiaNonValida("intestazione assente o troncata (oltre la fine dell'immagine)")
    f.seek(offset)
    testa = f.read(LUKS2_TESTA)
    if len(testa) < LUKS2_TESTA or testa[:6] != magic or testa[6:8] != b"\x00\x02":
        raise _CopiaNonValida("intestazione assente o troncata (firma non trovata)")
    dimensione = struct.unpack(">Q", testa[8:16])[0]
    if not LUKS2_TESTA < dimensione <= LUKS2_MAX_AREA:
        raise _CopiaNonValida(f"dimensione dell'intestazione non valida ({dimensione} byte): intestazione corrotta")
    if atteso is not None and dimensione != atteso:
        raise _CopiaNonValida(f"dimensione dichiarata ({dimensione} byte) diversa dalla posizione ({atteso} byte)")
    seqid = struct.unpack(">Q", testa[16:24])[0]
    area = f.read(dimensione - LUKS2_TESTA)
    if len(area) < dimensione - LUKS2_TESTA:
        raise _CopiaNonValida("area JSON troncata (immagine incompleta)")
    algoritmo = testa[72:104].split(b"\x00", 1)[0].decode("ascii", "replace")
    if algoritmo not in _HASH_LUKS:
        raise _CopiaNonValida(f"algoritmo del checksum {algoritmo!r} non supportato")
    h = hashlib.new(algoritmo)
    h.update(testa[:448] + bytes(64) + testa[512:] + area)
    if not hmac.compare_digest(h.digest(), testa[448:448 + h.digest_size]):
        raise _CopiaNonValida("checksum dell'intestazione non valido (intestazione corrotta)")
    try:
        meta = json.loads(area.split(b"\x00", 1)[0].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _CopiaNonValida("l'area JSON dell'intestazione è corrotta (non è JSON valido)") from None
    if not isinstance(meta, dict):
        raise _CopiaNonValida("il JSON dell'intestazione non è un oggetto (JSON incompleto o corrotto)")
    return meta, seqid, dimensione


def _c_e_secondaria_luks2(f: Finestra) -> bool:
    """C'è una copia secondaria LUKS2 ("SKUL", versione 2, hdr_size = posizione) a una posizione standard?"""
    for k in range(14, 23):
        pos = 1 << k
        f.seek(pos)
        t = f.read(16)
        if len(t) == 16 and t[:8] == b"SKUL\xba\xbe\x00\x02" and struct.unpack(">Q", t[8:16])[0] == pos:
            f.seek(0)
            return True
    f.seek(0)
    return False


def leggi_intestazione_luks2(f: Finestra) -> tuple[dict, dict]:
    """Il JSON dell'area di metadati LUKS2, scegliendo tra la copia primaria (offset 0) e la secondaria
    (offset = hdr_size della primaria; firma "SKUL"). Usa quella valida (checksum compreso); se lo sono
    entrambe, quella con seqid più alto (a parità, la primaria). Se la primaria è illeggibile cerca la
    secondaria alle posizioni standard (16 KiB ... 4 MiB). Restituisce (JSON, informazioni sulle copie)."""
    esiti: dict[str, tuple | str] = {}
    try:
        esiti["primaria"] = _leggi_copia_luks2(f, 0, b"LUKS\xba\xbe", None)
        posizioni = [esiti["primaria"][2]]
    except _CopiaNonValida as e:
        esiti["primaria"] = str(e)
        posizioni = [1 << k for k in range(14, 23)]
    motivi = []
    for pos in posizioni:
        try:
            esiti["secondaria"] = _leggi_copia_luks2(f, pos, b"SKUL\xba\xbe", pos)
            break
        except _CopiaNonValida as e:
            motivi.append(f"a {pos} byte: {e}")
    else:
        utili = [m for m in motivi if "firma non trovata" not in m and "oltre la fine" not in m]
        esiti["secondaria"] = "; ".join(utili) if utili else "non trovata (cercata alle posizioni standard da 16 KiB a 4 MiB)"
    valide = {n: e for n, e in esiti.items() if isinstance(e, tuple)}
    if not valide:
        raise ErrorePreparazione("LUKS2: nessuna delle due intestazioni è valida (primaria: "
                                 f"{esiti['primaria']}; secondaria: {esiti['secondaria']}): volume danneggiato")
    usata = max(valide, key=lambda n: (valide[n][1], n == "primaria"))
    info = {"usata": usata, "seqid": valide[usata][1]}
    for nome, e in esiti.items():
        info[nome] = f"valida (seqid {e[1]})" if isinstance(e, tuple) else f"corrotta o assente: {e}"
    return valide[usata][0], info


class CifrarioLuks:
    """Decifra settori con un cifrario dm-crypt (AES, Serpent, Twofish, Camellia; xts-plain64, cbc-plain64,
    cbc-essiv:sha256): è `cifrari.CifrarioSettori` con gli errori nel formato dello script.
    Il numero di settore dell'IV è sempre in unità da 512 byte (come dm-crypt), anche con settori da 4096."""

    def __init__(self, specifica, chiave: bytes):
        try:
            self._c = cifrari.CifrarioSettori(specifica, chiave)
        except cifrari.ErroreCifrario as e:
            raise ErrorePreparazione(f"LUKS2: {e}") from None
        self.specifica = specifica
        self.lento = self._c.lento

    def decifra(self, dati: bytes, settore0: int, dim_settore: int) -> bytes:
        return self._c.decifra(dati, settore0, dim_settore)


def _af_diffondi(blocco: bytes, hash_: str) -> bytes:
    h = hashlib.new(hash_)
    n = h.digest_size
    uscita = []
    for i in range(0, len(blocco), n):
        pezzo = blocco[i:i + n]
        uscita.append(hashlib.new(hash_, struct.pack(">I", i // n) + pezzo).digest()[:len(pezzo)])
    return b"".join(uscita)


def af_unisci(dati: bytes, lung: int, strisce: int, hash_: str) -> bytes:
    """Splitter anti-forense di LUKS (AF_merge): dalle `strisce` strisce di `lung` byte ricostruisce il master key."""
    if strisce < 1 or len(dati) < lung * strisce:
        raise ErrorePreparazione("LUKS2: area del keyslot più piccola di quella dichiarata dalle strisce (intestazione corrotta)")
    d = bytes(lung)
    for i in range(strisce - 1):
        x = int.from_bytes(d, "big") ^ int.from_bytes(dati[i * lung:(i + 1) * lung], "big")
        d = _af_diffondi(x.to_bytes(lung, "big"), hash_)
    x = int.from_bytes(d, "big") ^ int.from_bytes(dati[(strisce - 1) * lung:strisce * lung], "big")
    return x.to_bytes(lung, "big")


def _deriva_chiave(kdf: dict, passphrase: bytes, lung: int, memoria_max_mib: int | None = None) -> tuple[bytes, str]:
    tipo = kdf.get("type")
    sale = _b64(kdf.get("salt"), "kdf.salt")
    if tipo == "pbkdf2":
        giri = _num(kdf.get("iterations"), "kdf.iterations")
        if giri < 1:
            raise ErrorePreparazione("LUKS2: kdf.iterations non valido")
        return hashlib.pbkdf2_hmac(_hash_luks(kdf.get("hash"), "kdf.hash"), passphrase, sale, giri, lung), "pbkdf2"
    if tipo in ("argon2id", "argon2i"):
        t, m, c = (_num(kdf.get(k), f"kdf.{k}") for k in ("time", "memory", "cpus"))
        if t < 1 or m < 8 or c < 1:
            raise ErrorePreparazione("LUKS2: parametri Argon2 non validi")
        if memoria_max_mib is not None and m // 1024 > memoria_max_mib:
            raise ErrorePreparazione(f"LUKS2: Argon2 richiede {m // 1024} MiB di memoria, oltre il limite "
                                     f"--memoria-max-mib {memoria_max_mib}: non allocata (alzare il limite o usare una macchina con più RAM)")
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as e:
            raise ErroreDipendenza("la libreria Python argon2-cffi non è disponibile: lanciare lo script con `uv run`, "
                                     "che la installa (dipendenze PEP 723)") from e
        try:
            chiave = hash_secret_raw(passphrase, sale, t, m, c, lung, Type.ID if tipo == "argon2id" else Type.I)
        except Exception as e:
            raise ErrorePreparazione(f"LUKS2: Argon2 non è riuscito (memoria richiesta {m // 1024} MiB, "
                                     f"{type(e).__name__}): memoria insufficiente o parametri non validi") from None
        return chiave, tipo
    raise ErrorePreparazione(f"LUKS2: KDF {tipo!r} non supportato (ammessi: argon2id, argon2i, pbkdf2)")


def _digest_ok(digest: dict, chiave_master: bytes) -> bool:
    if digest.get("type") != "pbkdf2":
        raise ErrorePreparazione(f"LUKS2: tipo di digest {digest.get('type')!r} non supportato (ammesso: pbkdf2)")
    atteso = _b64(digest.get("digest"), "digest.digest")
    sale = _b64(digest.get("salt"), "digest.salt")
    if not atteso:
        return False
    giri = _num(digest.get("iterations"), "digest.iterations")
    calcolato = hashlib.pbkdf2_hmac(_hash_luks(digest.get("hash"), "digest.hash"), chiave_master, sale, max(giri, 1), len(atteso))
    return hmac.compare_digest(calcolato, atteso)


class LettoreLuks2:
    """Legge in flusso il segmento cifrato di un volume LUKS2, già decifrato (stessa interfaccia di pyluksde.volume)."""

    def __init__(self, f: Finestra, cifrario: CifrarioLuks, offset: int, dimensione: int, dim_settore: int, iv_tweak: int):
        self._f, self._c = f, cifrario
        self._offset, self.dimensione, self._ds, self._tweak = offset, dimensione, dim_settore, iv_tweak
        self._pos = 0
        self._resto = b""

    def get_size(self) -> int:
        return self.dimensione

    def read_buffer(self, n: int) -> bytes:
        n = min(n, self.dimensione - self._pos + len(self._resto))
        while len(self._resto) < n:
            blocco_n = max(((n - len(self._resto)) // self._ds) * self._ds, self._ds)
            blocco_n = min(blocco_n, self.dimensione - self._pos)       # n è già limitato alla fine: almeno un settore
            self._f.seek(self._offset + self._pos)
            cifrato = self._f.read(blocco_n)
            if len(cifrato) < blocco_n:
                raise ErrorePreparazione("LUKS2: l'immagine finisce prima della fine dei dati dichiarata (troncata?)")
            self._resto += self._c.decifra(cifrato, self._tweak + self._pos // 512, self._ds)
            self._pos += blocco_n
        dati, self._resto = self._resto[:n], self._resto[n:]
        return dati

    def close(self) -> None:
        pass


class LettoreLuks2Integrita(dm_integrity.LettoreIntegrita):
    """LettoreIntegrita con gli errori nel formato dello script."""

    def read_buffer(self, n: int) -> bytes:
        try:
            return super().read_buffer(n)
        except dm_integrity.ErroreIntegrita as e:
            raise ErrorePreparazione(f"LUKS2: {e}") from None


def _controlla_integrita(integrita, specifica_seg) -> str:
    """Valida la sezione `integrity` del segmento (tipo, giornale in chiaro e senza MAC, cifrario) prima del KDF."""
    if not isinstance(integrita, dict):
        raise ErrorePreparazione("LUKS2: la sezione integrity del segmento non è un oggetto (JSON corrotto)")
    tipo = integrita.get("type")
    for campo in ("journal_encryption", "journal_integrity"):
        if integrita.get(campo, "none") != "none":
            raise ErrorePreparazione(f"LUKS2: volume con integrità e {campo} = {integrita.get(campo)!r} (giornale cifrato "
                                     f"o con MAC) non supportato: aprirlo con `cryptsetup open --readonly` in un Linux isolato")
    try:
        chiave_finta = 32 if tipo == "aead" else (64 if "xts" in str(specifica_seg) else 32) + dm_integrity.lunghezza_chiave_integrita(tipo)
        dm_integrity.crea_verifica(tipo, specifica_seg, bytes(chiave_finta), 0)
    except dm_integrity.ErroreIntegrita as e:
        raise ErrorePreparazione(f"LUKS2: {e}") from None
    return tipo


def apri_luks2(f: Finestra, segreto: Segreto, args) -> tuple[Lettore, dict]:
    try:
        import cryptography  # noqa: F401
    except ImportError as e:
        raise ErroreDipendenza("la libreria Python cryptography non è disponibile: lanciare lo script con `uv run`, "
                                 "che la installa (dipendenze PEP 723)") from e
    meta, info_testa = leggi_intestazione_luks2(f)
    avvisi: list[str] = []
    for nome in ("primaria", "secondaria"):
        if info_testa[nome].startswith("corrotta"):
            avvisi.append(f"intestazione LUKS2 {nome} {info_testa[nome]}; usata la {info_testa['usata']}")
    if info_testa["usata"] == "secondaria" and info_testa["primaria"].startswith("valida"):
        avvisi.append("intestazione LUKS2 secondaria più recente (seqid più alto) della primaria: usata la secondaria")
    config = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    obbligatori = (config.get("requirements") or {}).get("mandatory") if isinstance(config.get("requirements"), dict) else None
    if obbligatori:
        raise ErrorePreparazione(f"LUKS2: il volume richiede funzioni non supportate ({', '.join(map(str, obbligatori))}): "
                                 f"ricifratura in corso? aprirlo con cryptsetup in un Linux isolato")
    keyslots, digests, segmenti = (_dict(meta.get(k), k) for k in ("keyslots", "digests", "segments"))
    crypt = [(k, s) for k, s in segmenti.items() if isinstance(s, dict) and s.get("type") == "crypt"]
    if len(crypt) != 1 or len(segmenti) != 1:
        raise ErrorePreparazione(f"LUKS2: segmenti non supportati (trovati {len(segmenti)}, di cui {len(crypt)} cifrati): "
                                 f"si legge solo un volume con un unico segmento 'crypt' (niente integrità né ricifratura)")
    id_seg, seg = crypt[0]
    integrita = seg.get("integrity") or None
    dim_settore = _num(seg.get("sector_size", 512), "segments.sector_size")
    if dim_settore not in (512, 1024, 2048, 4096):
        raise ErrorePreparazione(f"LUKS2: sector_size {dim_settore} non valido")
    offset = _num(seg.get("offset"), "segments.offset")
    iv_tweak = _num(seg.get("iv_tweak", 0), "segments.iv_tweak")
    specifica_seg = seg.get("encryption")
    lento = None
    if integrita:
        tipo_integrita = _controlla_integrita(integrita, specifica_seg)         # combinazione ammessa? prima del KDF
    else:
        lento = CifrarioLuks(specifica_seg, bytes(64 if "xts" in str(specifica_seg) else 32)).lento   # cifrario ammesso? prima del KDF, che è lento
    if offset > f.lunghezza:
        raise ErrorePreparazione("LUKS2: l'inizio dei dati è oltre la fine dell'immagine (troncata?)")
    disponibile = f.lunghezza - offset
    if seg.get("size") == "dynamic":
        dimensione = disponibile
    else:
        dimensione = _num(seg.get("size"), "segments.size")
        if dimensione > disponibile:
            raise ErrorePreparazione(f"LUKS2: i dati dichiarati ({dimensione} byte) superano l'immagine "
                                     f"({disponibile} byte dopo l'inizio dei dati): immagine troncata")
    dimensione -= dimensione % dim_settore
    disp = None
    if integrita:       # il superblocco dm-integrity si legge prima del KDF: errori subito, senza aspettare Argon2
        try:
            disp = dm_integrity.DispositivoIntegrity(f, offset, dimensione)
        except dm_integrity.ErroreIntegrita as e:
            raise ErrorePreparazione(f"LUKS2: {e}") from None
        if disp.dim_blocco != dim_settore:
            raise ErrorePreparazione(f"LUKS2: sector_size {dim_settore} diverso dal blocco dm-integrity ({disp.dim_blocco}): "
                                     f"configurazione non supportata")
        avvisi.extend(disp.avvisi)
        dimensione = disp.dimensione
    passphrase = segreto.valore().encode("utf-8")
    memoria_max = getattr(args, "memoria_max_mib", None)
    provati: list[str] = []
    saltati: list[str] = []
    master = None
    usato: dict = {}

    def digest_del_slot(id_slot):
        return [d for d in digests.values() if isinstance(d, dict) and id_slot in [str(x) for x in d.get("keyslots") or []]
                and id_seg in [str(x) for x in d.get("segments") or []]]

    def priorita(id_slot):
        try:
            return int(keyslots[id_slot].get("priority", 1))
        except (TypeError, ValueError):
            return 1

    ordine = sorted(keyslots, key=lambda k: (not k.isdigit(), int(k) if k.isdigit() else 0, k))
    ammessi = [k for k in ordine if isinstance(keyslots[k], dict) and keyslots[k].get("type") == "luks2" and digest_del_slot(k)]
    normali = [k for k in ammessi if priorita(k) != 0]
    ignorati = [k for k in ammessi if priorita(k) == 0]
    if ignorati and normali:
        avvisi.append(f"keyslot con priority 0 (ignore) non provati: {', '.join(ignorati)}")
    elif ignorati:
        avvisi.append(f"tutti i keyslot hanno priority 0 (ignore): provati comunque ({', '.join(ignorati)})")
    da_provare = sorted(normali or ignorati, key=lambda k: -priorita(k))      # sorted è stabile: a parità, l'ordine per id
    for id_slot in da_provare:
        slot = keyslots[id_slot]
        try:
            lung = _num(slot.get("key_size"), "keyslots.key_size")
            af, area = _dict(slot.get("af"), "keyslots.af"), _dict(slot.get("area"), "keyslots.area")
            if af.get("type") != "luks1":
                raise ErrorePreparazione(f"LUKS2: splitter anti-forense {af.get('type')!r} non supportato")
            strisce = _num(af.get("stripes"), "af.stripes")
            hash_af = _hash_luks(af.get("hash"), "af.hash")
            lung_area = _num(area.get("size"), "area.size")
            if area.get("type") != "raw" or lung_area % 512 or lung_area < lung * strisce or lung < 1:
                raise ErrorePreparazione(f"LUKS2: area del keyslot {id_slot} non valida o non supportata")
            off_area = _num(area.get("offset"), "area.offset")
            cifrario_area = area.get("encryption")
            CifrarioLuks(cifrario_area, bytes(64 if "xts" in str(cifrario_area) else 32))   # cifrario ammesso? prima del KDF
            chiave_area, kdf_usato = _deriva_chiave(_dict(slot.get("kdf"), "keyslots.kdf"), passphrase,
                                                    _num(area.get("key_size"), "area.key_size"), memoria_max)
            f.seek(off_area)
            cifrata = f.read(lung_area)
            if len(cifrata) < lung_area:
                raise ErrorePreparazione(f"LUKS2: l'area del keyslot {id_slot} è oltre la fine dell'immagine (troncata?)")
            dati = CifrarioLuks(cifrario_area, chiave_area).decifra(cifrata, 0, 512)
            candidato = af_unisci(dati, lung, strisce, hash_af)
            corretto = any(_digest_ok(d, candidato) for d in digest_del_slot(id_slot))
        except ErroreDipendenza:
            raise
        except ErrorePreparazione as e:
            motivo = str(e).removeprefix("LUKS2: ")
            saltati.append(f"keyslot {id_slot}: {motivo}")
            avvisi.append(f"keyslot {id_slot} saltato (non utilizzabile): {motivo}")
            continue
        provati.append(id_slot)
        if corretto:
            master = candidato
            usato = {"keyslot": int(id_slot) if id_slot.isdigit() else id_slot, "kdf": kdf_usato, "cifrario_keyslot": cifrario_area}
            if kdf_usato != "pbkdf2":
                usato["argon2_memoria_mib"] = _num(slot["kdf"].get("memory"), "kdf.memory") // 1024
            break
    if master is None:
        dettaglio = f" (keyslot saltati: {'; '.join(saltati)})" if saltati else ""
        if provati:
            raise ErrorePreparazione(f"LUKS2: passphrase errata (provati i keyslot {', '.join(provati)}, nessuno verificato dal digest){dettaglio}")
        raise ErrorePreparazione("LUKS2: nessun keyslot utilizzabile per il segmento dati (keyslot assenti o di tipo non supportato)" + dettaglio)
    luks2 = {"cifrario_dati": specifica_seg, "sector_size": dim_settore, "iv_tweak": iv_tweak,
             "offset_dati_byte": offset, "intestazione": info_testa}
    if integrita:
        try:
            verifica, _ = dm_integrity.crea_verifica(tipo_integrita, specifica_seg, master, iv_tweak)
            lettore = LettoreLuks2Integrita(disp, dim_settore, verifica, bool(getattr(args, "integrita_rigorosa", False)))
        except dm_integrity.ErroreIntegrita as e:
            raise ErrorePreparazione(f"LUKS2: {e}") from None
        lettore.statistiche["tipo"] = tipo_integrita
        luks2["integrita"] = lettore.statistiche          # lo stesso dizionario: si aggiorna durante la lettura
        lento = cifrari.CIFRARI_LENTI.get(str(specifica_seg).split("-")[0])
    else:
        lettore = LettoreLuks2(f, CifrarioLuks(specifica_seg, master), offset, dimensione, dim_settore, iv_tweak)
    del master
    if lento:
        mb_s = lento
        avvisi.append(f"cifrario {str(specifica_seg).split('-')[0]} in Python puro: circa {mb_s:g} MB/s su un Mac recente "
                      f"(stima {dimensione / (1 << 20) / mb_s / 60:.1f} minuti per questo volume); un disco grande richiede ore o giorni, "
                      f"lanciare in background")
    extra = {"luks2": usato | luks2, "avvisi": avvisi}
    return Lettore(lettore, dimensione, lettore.close), extra


def apri_lvm2(f: Finestra, segreto: Segreto | None, args) -> tuple[Lettore, dict]:
    pyvslvm = _importa("pyvslvm", "libvslvm-python")
    h = pyvslvm.handle()
    try:
        h.open_file_object(f)
        h.open_physical_volume_files_as_file_objects([f])
        gruppo = h.get_volume_group()
        volumi = [(lv.get_name(), lv.get_size(), lv) for lv in gruppo.get_logical_volumes()]
        nome_gruppo = gruppo.get_name()
    except Exception as e:
        h.close()
        raise _errore_libreria("LVM2", e, None, False) from None
    elenco = [{"nome": n, "dimensione": d} for n, d, _ in volumi]
    extra = {"gruppo_volumi": nome_gruppo, "volumi_logici": elenco}
    if not volumi:
        h.close()
        raise ErrorePreparazione(f"LVM2: il gruppo {nome_gruppo} non ha volumi logici (o i volumi fisici sono incompleti)")
    scelto = None
    if args.volume_logico:
        scelto = next((v for v in volumi if v[0] == args.volume_logico), None)
        if not scelto:
            h.close()
            raise ErrorePreparazione(f"LVM2: nessun volume logico {args.volume_logico!r}; disponibili: "
                                     + ", ".join(n for n, _, _ in volumi))
    elif len(volumi) == 1:
        scelto = volumi[0]
    else:
        h.close()
        raise ErrorePreparazione("LVM2: ci sono più volumi logici, indicarne uno con --volume-logico: "
                                 + ", ".join(f"{n} ({d} byte)" for n, d, _ in volumi))
    extra["volume_logico"] = scelto[0]
    return Lettore(scelto[2], scelto[1], h.close), extra


# --------------------------------------------------------------------------- APFS cifrato (FileVault) in Python

def apri_apfs(f: Finestra, segreto: Segreto | None, args) -> tuple[Lettore, dict]:
    """Contenitore APFS con volumi FileVault: decifra in Python (lib/apfs_cifrato.py) e dà il flusso del contenitore in chiaro."""
    if not segreto:
        raise ErrorePreparazione("APFS cifrato: serve la password o la chiave di recupero "
                                 "(--file-password, --password-stdin o --var-password; --chiave-ripristino per la chiave)")
    password = segreto.valore()
    if args.chiave_ripristino:
        password = password.strip().upper()
        if not _CHIAVE_RIPRISTINO_APFS.fullmatch(password):
            raise ErrorePreparazione("la chiave di recupero FileVault deve essere di 24 caratteri in 6 gruppi da 4 separati da '-' "
                                     "(XXXX-XXXX-XXXX-XXXX-XXXX-XXXX)")

    def leggi(offset: int, n: int) -> bytes:
        f.seek(offset)
        return f.read(n)

    try:
        c = apfs_cifrato.apri_contenitore(leggi)
        avvisi = list(c.avvisi)
        scelti = [v for v in c.volumi if v.cifrato]
        if args.volume_apfs:
            scelti = [v for v in scelti if args.volume_apfs in (v.nome, v.uuid_testo)]
            if not scelti:
                raise ErrorePreparazione(f"APFS: nessun volume cifrato chiamato o con UUID {args.volume_apfs!r}; cifrati: "
                                         + (", ".join(f"{v.nome} ({v.uuid_testo})" for v in c.volumi if v.cifrato) or "nessuno"))
        if not scelti:
            raise ErrorePreparazione("APFS: il contenitore non ha volumi cifrati: Sleuth Kit lo legge direttamente, non serve prepararlo")
        omap = apfs_cifrato.leggi_omap(leggi, c.dim, c.omap_oid)
        piani, volumi, errori = [], [], []
        for v in c.volumi:
            riga = {"nome": v.nome, "uuid": v.uuid_testo, "blocco": v.blocco, "cifrato": v.cifrato, "stato": "non cifrato"}
            volumi.append(riga)
            if v not in scelti:
                if v.cifrato:
                    riga["stato"] = "cifrato, escluso da --volume-apfs"
                continue
            try:
                chiavi = apfs_cifrato.sblocca_volume(leggi, c, v, password, bool(args.chiave_ripristino))
                piano = apfs_cifrato.pianifica_volume(leggi, c, v, chiavi, omap)
            except apfs_cifrato.PasswordErrata as e:
                riga["stato"] = "password errata" if not args.chiave_ripristino else "chiave di recupero errata"
                errori.append(f"{v.nome}: {e}")
                continue
            except apfs_cifrato.ErroreApfsCifrato as e:
                riga["stato"] = "non decifrabile"
                riga["motivo"] = segreto.ripulisci(str(e))
                errori.append(f"{v.nome}: {segreto.ripulisci(str(e))}")
                continue
            piani.append(piano)
            avvisi.extend(piano.avvisi)
            riga.update(stato="decifrato", nodi_cifrati=piano.n_nodi, estensioni_cifrate=piano.n_estensioni,
                        istantanee=piano.n_istantanee, blocchi_decifrati=sum(n for _, n in piano.intervalli),
                        superblocchi_marcati_non_cifrati=piano.blocchi_sblocco)
        if not piani:
            raise ErrorePreparazione("APFS: nessun volume si apre ("
                                     + (("la chiave di recupero è errata" if args.chiave_ripristino else "la password è errata") if all(r["stato"] in ("password errata", "chiave di recupero errata")
                                                                       for r in volumi if r["cifrato"] and "escluso" not in r["stato"])
                                        else "; ".join(errori)) + ")")
        for e in errori:
            avvisi.append(f"volume non decifrato, resta cifrato nel raw: {e}")
    except apfs_cifrato.ErroreApfsCifrato as e:
        raise ErrorePreparazione(f"APFS: {segreto.ripulisci(str(e))}") from None
    extra = {"apfs": {"uuid_contenitore": str(uuid.UUID(bytes=c.uuid)), "dimensione_blocco": c.dim, "xid": c.xid,
                      "volumi": volumi,
                      "modifiche_al_raw": "oltre alla decifratura, nei superblocchi dei volumi decifrati il flag APFS_FS_UNENCRYPTED "
                                          "è acceso e il checksum ricalcolato (altrimenti Sleuth Kit cerca di decifrare di nuovo)",
                      "non_decifrati": "blocchi liberi e di file cancellati non riassegnati; volumi non aperti"},
             "avvisi": avvisi}
    flusso = apfs_cifrato.FlussoDecifrato(leggi, c.dim, f.lunghezza, piani)
    return Lettore(flusso, f.lunghezza), extra


APRI = {"qcow2": apri_qcow2, "bitlocker": apri_bitlocker, "luks": apri_luks, "lvm2": apri_lvm2, "apfs": apri_apfs}


# --------------------------------------------------------------------------- scrittura

def scrivi_raw(lettore: Lettore, parte: Path) -> str:
    """Copia in flusso il contenuto del lettore in `parte`; restituisce lo SHA-256 di ciò che ha scritto.
    Controlla che i byte letti siano tutti quelli dichiarati (altrimenti l'immagine è troncata)."""
    h = hashlib.sha256()
    scritti = 0
    with open(parte, "xb") as out:
        while scritti < lettore.dimensione:
            dati = lettore.leggi(min(BLOCCO, lettore.dimensione - scritti))
            if not dati:
                break
            out.write(dati)
            h.update(dati)
            scritti += len(dati)
        out.flush()
        os.fsync(out.fileno())
    if scritti != lettore.dimensione:
        raise ErrorePreparazione(f"lettura incompleta: {scritti} byte su {lettore.dimensione} "
                                 f"(immagine troncata o danneggiata)")
    return h.hexdigest()


def converti_vdi(sorgente: Path, parte: Path) -> None:
    qemu = shutil.which("qemu-img")
    if not qemu:
        raise ErrorePreparazione("VDI: non esiste una libreria libyal adatta e `qemu-img` non è nel PATH; installarlo "
                                 "(macOS: `brew install qemu`; Debian/Ubuntu: `apt install qemu-utils`) e rilanciare, "
                                 "oppure convertire a mano con `qemu-img convert -f vdi -O raw`")
    r = subprocess.run([qemu, "convert", "-f", "vdi", "-O", "raw", str(sorgente), str(parte)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise ErrorePreparazione(f"VDI: qemu-img convert è fallito: {(r.stderr or r.stdout).strip()[:300]}")


def rileva_formato(f: Finestra) -> str | None:
    f.seek(0)
    testa = f.read(1024)
    f.seek(0)
    if immagine.contenitore_apfs(testa):
        return "apfs"
    return _CHIAVE_FORMATO.get(immagine.formato_da_firma(testa) or "")


def prepara(args) -> dict:
    sorgente = Path(args.immagine).expanduser().resolve()
    uscita = Path(args.uscita).expanduser().resolve()
    if not sorgente.is_file():
        raise ErrorePreparazione(f"immagine non trovata: {sorgente}")
    if uscita == sorgente:
        raise ErrorePreparazione("--uscita coincide con l'immagine")
    parte = uscita.with_name(uscita.name + ".part")
    if uscita.exists() or uscita.is_symlink():
        raise ErrorePreparazione(f"{uscita} esiste già: non si sovrascrive, indicare un altro nome")
    if parte.exists() or parte.is_symlink():
        raise ErrorePreparazione(f"{parte} esiste già (una preparazione interrotta?): toglierlo a mano")
    if not uscita.parent.is_dir():
        raise ErrorePreparazione(f"la cartella di --uscita non esiste: {uscita.parent}")
    if args.settore < 0 or args.byte_settore <= 0 or (args.n_settori is not None and args.n_settori <= 0):
        raise ErrorePreparazione("--settore, --byte-settore e --n-settori devono essere positivi")
    segreto = leggi_segreto(args)
    inizio = args.settore * args.byte_settore
    lunghezza = args.n_settori * args.byte_settore if args.n_settori else None

    f = Finestra(sorgente, inizio, lunghezza)
    avvisi: list[str] = []
    try:
        rilevato = rileva_formato(f)
        formato = args.formato
        if formato == "auto":
            if not rilevato:
                raise ErrorePreparazione("formato non riconosciuto dalla firma (né QCOW2, BitLocker, LUKS, LVM2, VDI né contenitore APFS): "
                                         "indicarlo con --formato; se il volume è in una partizione, con --settore")
            formato = rilevato
        elif rilevato and rilevato != formato:
            avvisi.append(f"la firma indica {rilevato}, ma è stato chiesto {formato}")
        if segreto and formato in ("lvm2", "vdi"):
            avvisi.append(f"la password è ignorata: {formato} non è cifrato")
        if args.chiave_ripristino and formato not in ("bitlocker", "apfs"):
            avvisi.append("--chiave-ripristino vale solo per BitLocker e APFS")
        if formato == "vdi" and (inizio or lunghezza):
            raise ErrorePreparazione("VDI: qemu-img converte il file intero, --settore/--n-settori non sono ammessi")
        sha_sorgente = sha256_finestra(f)
        inizio_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        extra: dict = {}
        try:
            if formato == "vdi":
                converti_vdi(sorgente, parte)
                dimensione = parte.stat().st_size
                sha_uscita = sha256_file(parte)
                strumento = "qemu-img convert -f vdi -O raw"
            else:
                lettore, extra = APRI[formato](f, segreto, args)
                avvisi.extend(extra.pop("avvisi", []))
                try:
                    dimensione = lettore.dimensione
                    sha_uscita = scrivi_raw(lettore, parte)
                    avvisi.extend(lettore.avvisi_finali())
                finally:
                    lettore.chiudi()
                strumento = {"qcow2": "libqcow (pyqcow)", "bitlocker": "libbde (pybde)", "luks": "libluksde (pyluksde)",
                             "lvm2": "libvslvm (pyvslvm)", "apfs": "APFS (FileVault) in Python (cryptography)"}[formato]
                if "luks2" in extra:
                    strumento = "LUKS2 in Python (argon2-cffi, cryptography)"
            if uscita.exists():      # corsa con un altro processo: non sovrascrivere
                raise ErrorePreparazione(f"{uscita} è comparso nel frattempo: non si sovrascrive")
            os.rename(parte, uscita)
        except BaseException as e:
            if parte.exists():
                parte.unlink()
            if isinstance(e, ErrorePreparazione) or not isinstance(e, Exception):
                raise
            raise _errore_libreria(formato, e, segreto, True) from None
    finally:
        f.close()

    riepilogo = {
        "formato": formato, "strumento": strumento, "inizio_utc": inizio_utc,
        "fine_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sorgente": str(sorgente), "sorgente_offset_byte": inizio,
        "sorgente_lunghezza_byte": f.lunghezza, "sorgente_sha256": sha_sorgente,
        "uscita": str(uscita), "uscita_dimensione": dimensione, "uscita_sha256": sha_uscita,
        "segreto_usato": bool(segreto and formato in ("qcow2", "bitlocker", "luks", "apfs")),
        "avvisi": avvisi,
        "prossimo_passo": f"uv run crea-caso.py --caso CASO --immagine {uscita}",
    } | extra
    return riepilogo


def costruisci_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--immagine", required=True, help="immagine o volume da preparare (letta in sola lettura)")
    ap.add_argument("--uscita", required=True, help="raw da scrivere (non deve esistere)")
    ap.add_argument("--formato", choices=("auto",) + FORMATI, default="auto", help="predefinito: dalla firma")
    ap.add_argument("--settore", type=int, default=0, help="inizio del volume in settori (da mmls), predefinito 0")
    ap.add_argument("--byte-settore", type=int, default=512, help="byte per settore (predefinito 512)")
    ap.add_argument("--n-settori", type=int, help="lunghezza del volume in settori (da mmls); predefinita: fino a fine file")
    ap.add_argument("--file-password", help="file la cui prima riga è la password/passphrase/chiave")
    ap.add_argument("--password-stdin", action="store_true", help="legge la password dalla prima riga dello standard input")
    ap.add_argument("--var-password", metavar="NOME", help="nome della variabile d'ambiente che contiene la password")
    ap.add_argument("--chiave-ripristino", action="store_true", help="BitLocker o APFS: la stringa è la chiave di ripristino (BitLocker 48 cifre; FileVault XXXX-XXXX-XXXX-XXXX-XXXX-XXXX)")
    ap.add_argument("--volume-logico", help="LVM2: nome del volume logico da estrarre")
    ap.add_argument("--volume-apfs", metavar="NOME|UUID", help="APFS: decifra solo il volume cifrato con questo nome o UUID")
    ap.add_argument("--memoria-max-mib", type=int, help="LUKS2: rifiuta, prima di allocarla, la memoria Argon2 oltre questo limite (MiB)")
    ap.add_argument("--integrita-rigorosa", action="store_true",
                    help="LUKS2 con integrità: si ferma (errore, nessun raw) al primo blocco con tag non valido; "
                         "senza, i blocchi errati sono scritti e segnalati negli avvisi e nel riepilogo")
    ap.add_argument("--registro", help="scrive anche il riepilogo JSON in questo file (non deve esistere)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = costruisci_parser().parse_args(argv)
    if args.registro and Path(args.registro).expanduser().exists():
        print(f"errore: {args.registro} esiste già", file=sys.stderr)
        return 1
    try:
        riepilogo = prepara(args)
    except (ErrorePreparazione, immagine.ErroreImmagine) as e:
        print(f"errore: {e}", file=sys.stderr)
        return 1
    testo = json.dumps(riepilogo, ensure_ascii=False, indent=1)
    if args.registro:
        with open(Path(args.registro).expanduser(), "x", encoding="utf-8") as r:
            r.write(testo + "\n")
    print(testo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
