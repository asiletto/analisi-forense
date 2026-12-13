# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "libqcow-python",
#   "libbde-python",
#   "libluksde-python",
#   "libvslvm-python",
# ]
# ///
"""Prepara un contenitore o un volume che Sleuth Kit non legge (QCOW2, BitLocker, LUKS1, LVM2, VDI) e ne scrive il raw.

    uv run prepara-immagine.py --immagine IMMAGINE --uscita RAW [--formato auto|qcow2|bitlocker|luks|lvm2|vdi]
                               [--settore N] [--byte-settore 512] [--n-settori N]
                               [--file-password FILE | --password-stdin | --var-password NOME] [--chiave-ripristino]
                               [--volume-logico NOME] [--registro FILE]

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
- LUKS: solo LUKS1. LUKS2 (il predefinito di cryptsetup moderno) non è letto da libluksde: lo script si ferma
  con un messaggio chiaro; per LUKS2 serve cryptsetup in un Linux isolato.
- LVM2: un volume logico per volta (--volume-logico NOME); senza il nome, se i volumi sono più d'uno,
  lo script li elenca e si ferma.
- Su stdout esce una riga JSON: formato, parametri, SHA-256 della sorgente (tutta, o della sola finestra
  letta) e del raw, dimensioni, avvisi, e il comando per elaborare il raw. Date in UTC.

Il raw intermedio non si può evitare: i comandi di Sleuth Kit (mmls, fls, icat) vogliono un file o un
dispositivo, non un oggetto Python, e QCOW2 (cluster allocati a richiesta, backing file) o un volume cifrato
non hanno byte contigui da leggere così. Il raw è però scritto una volta sola, in flusso, senza copie in più.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import immagine  # noqa: E402

BLOCCO = 8 << 20
FORMATI = ("qcow2", "bitlocker", "luks", "lvm2", "vdi")
_CHIAVE_FORMATO = {"QCOW2": "qcow2", "BitLocker": "bitlocker", "LUKS": "luks", "LUKS2": "luks", "LVM2": "lvm2", "VDI": "vdi"}
_CHIAVE_RIPRISTINO = re.compile(r"\d{6}(-\d{6}){7}")


class ErrorePreparazione(Exception):
    """Errore atteso (formato, password, immagine danneggiata): messaggio chiaro per l'utente."""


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
    pyluksde = _importa("pyluksde", "libluksde-python")
    v = pyluksde.volume()
    if not segreto:
        raise ErrorePreparazione("LUKS: serve la passphrase (--file-password, --password-stdin o --var-password)")
    f.seek(0)
    testa = f.read(8)
    f.seek(0)
    versione = int.from_bytes(testa[6:8], "big") if len(testa) == 8 else 0
    if versione == 2:
        # provato su cryptsetup reale: libluksde (fino alla 20260902) legge solo LUKS1; su LUKS2 dà
        # "invalid master key size", che sembrerebbe una passphrase errata ma non lo è
        raise ErrorePreparazione(
            "LUKS2: la libreria libluksde legge solo LUKS1 (provato con cryptsetup reale, anche con PBKDF2): "
            "un volume LUKS2 non si può decifrare con questo script. Aprirlo in sola lettura in un Linux isolato "
            "(`cryptsetup open --readonly`, vedi la skill analisi-forense, modello apri-luks-modello.sh) ed "
            "estrarre il volume decifrato con `dd` dal mapping")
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


APRI = {"qcow2": apri_qcow2, "bitlocker": apri_bitlocker, "luks": apri_luks, "lvm2": apri_lvm2}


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
                raise ErrorePreparazione("formato non riconosciuto dalla firma (né QCOW2, BitLocker, LUKS, LVM2 né VDI): "
                                         "indicarlo con --formato; se il volume è in una partizione, con --settore")
            formato = rilevato
        elif rilevato and rilevato != formato:
            avvisi.append(f"la firma indica {rilevato}, ma è stato chiesto {formato}")
        if segreto and formato in ("lvm2", "vdi"):
            avvisi.append(f"la password è ignorata: {formato} non è cifrato")
        if args.chiave_ripristino and formato != "bitlocker":
            avvisi.append("--chiave-ripristino vale solo per BitLocker")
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
                try:
                    dimensione = lettore.dimensione
                    sha_uscita = scrivi_raw(lettore, parte)
                finally:
                    lettore.chiudi()
                strumento = {"qcow2": "libqcow (pyqcow)", "bitlocker": "libbde (pybde)", "luks": "libluksde (pyluksde)",
                             "lvm2": "libvslvm (pyvslvm)"}[formato]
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
        "segreto_usato": bool(segreto and formato in ("qcow2", "bitlocker", "luks")),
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
    ap.add_argument("--chiave-ripristino", action="store_true", help="BitLocker: la stringa è la chiave di ripristino")
    ap.add_argument("--volume-logico", help="LVM2: nome del volume logico da estrarre")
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
