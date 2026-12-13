"""immagine — accesso in sola lettura a un'immagine di disco tramite The Sleuth Kit.

Usa i comandi `mmls`, `fsstat`, `fls`, `icat`, `img_stat`, `img_cat` (con libewf per
gli E01); per il recupero dei file cancellati su ext2/3/4 anche `ils`, `jls`, `jcat`. Nessuna libreria compilata: solo sottoprocessi e libreria standard.
Tutti i comandi girano con TZ=UTC.

Regola sui file sospetti. Dall'immagine si copiano su disco SOLO file di sistema che
servono ai parser e che un antivirus non blocca: hive del registro (con i loro log),
registri eventi .evtx, database SQLite ed ESE, collegamenti .lnk, Prefetch, jump list,
$MFT, $LogFile, $UsnJrnl:$J, log di testo di sistema, XML delle attività pianificate.
Tutto il resto (eseguibili, script, archivi, documenti, pagine web, media, allegati)
si legge solo in flusso: `flusso()` e `hash_flusso()`. `estrai()` controlla il tipo
sul contenuto e rifiuta ciò che non è ammesso (eccezione `NonAmmesso`): non va aggirata.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import apfs_spazio
import tempo

STRUMENTI_RICHIESTI = ("mmls", "fsstat", "fls", "icat", "istat", "img_stat", "img_cat", "blkls", "fiwalk",
                       "ils", "jls", "jcat")
STRUMENTI_FACOLTATIVI = ("pstat",)      # volumi APFS (macOS): The Sleuth Kit 4.12 o più recente
_BLOCCO = 1 << 20
_AMBIENTE = dict(os.environ, TZ="UTC", LC_ALL="C")


class ErroreImmagine(Exception):
    """Un comando di Sleuth Kit è fallito o manca."""


class NonAmmesso(Exception):
    """Il file non è di un tipo che si può copiare su disco: va letto solo in flusso."""


def strumenti() -> dict[str, str | None]:
    """Percorso di ogni comando richiesto, o None se manca."""
    return {s: shutil.which(s) for s in STRUMENTI_RICHIESTI}


def _esegui(argomenti: list[str], dati: bool = False, tempo_max: float | None = None) -> str | bytes:
    try:
        r = subprocess.run(argomenti, capture_output=True, env=_AMBIENTE, timeout=tempo_max)
    except FileNotFoundError as e:
        raise ErroreImmagine(f"comando assente: {argomenti[0]} (lanciare verifica-ambiente)") from e
    if r.returncode != 0:
        raise ErroreImmagine(f"{argomenti[0]} è uscito con {r.returncode}: {r.stderr.decode('utf-8', 'replace').strip()[:500]}")
    return r.stdout if dati else r.stdout.decode("utf-8", "replace")


# --------------------------------------------------------------------------- modelli di percorso

def modello_a_regex(modello: str) -> re.Pattern:
    """Da modello di percorso a espressione regolare, senza distinguere maiuscole.

    `*` = qualunque testo senza '/';  `?` = un carattere;  `**/` = zero o più cartelle;
    `**` in fondo = tutto ciò che sta sotto;  `{a,b}` = una delle alternative (testo
    letterale, senza annidamenti). Le barre sono '/'. Esempi:
        Windows/Prefetch/*.pf
        Users/*/NTUSER.DAT{,.LOG1,.LOG2}
        Users/*/AppData/Roaming/Microsoft/Windows/Recent/**/*.lnk
    """
    m = modello.replace("\\", "/").lstrip("/")
    parti = []
    i = 0
    while i < len(m):
        if m.startswith("**/", i):
            parti.append("(?:[^/]+/)*")
            i += 3
        elif m.startswith("**", i):
            parti.append(".*")
            i += 2
        elif m[i] == "*":
            parti.append("[^/]*")
            i += 1
        elif m[i] == "?":
            parti.append("[^/]")
            i += 1
        elif m[i] == ":":
            parti.append("[:_]")
            i += 1
        elif m[i] == "{" and "}" in m[i:]:
            fine = m.index("}", i)
            parti.append("(?:" + "|".join(re.escape(a) for a in m[i + 1:fine].split(",")) + ")")
            i = fine + 1
        else:
            parti.append(re.escape(m[i]))
            i += 1
    return re.compile("^" + "".join(parti) + "$", re.IGNORECASE)


def modello_a_like(modello: str) -> str:
    """Un filtro SQL LIKE più largo del modello (serve a restringere prima di applicare la regex)."""
    m = modello.replace("\\", "/").lstrip("/")
    m = re.sub(r"\{[^}]*\}", "*", m)
    m = m.replace("%", r"\%").replace("_", r"\_")
    m = m.replace("**/", "%").replace("**", "%").replace("*", "%").replace("?", "_")
    return re.sub(r"%+", "%", m)


def nome_locale(percorso_volume: str) -> str:
    """Il percorso relativo con cui un file del volume viene salvato in estratti/ (':' diventa '_')."""
    return percorso_volume.replace("\\", "/").lstrip("/").replace(":", "_")


# --------------------------------------------------------------------------- firme e tipi

_FIRME_VIETATE: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "eseguibile Windows"), (b"\x7fELF", "eseguibile ELF"), (b"\xca\xfe\xba\xbe", "eseguibile Mach-O/Java"),
    (b"\xcf\xfa\xed\xfe", "eseguibile Mach-O"), (b"PK\x03\x04", "archivio zip o documento Office"),
    (b"PK\x05\x06", "archivio zip"), (b"Rar!", "archivio rar"), (b"7z\xbc\xaf\x27\x1c", "archivio 7z"),
    (b"\x1f\x8b", "archivio gzip"), (b"BZh", "archivio bzip2"), (b"\xfd7zXZ", "archivio xz"),
    (b"MSCF", "archivio cab"), (b"%PDF", "documento PDF"), (b"{\\rtf", "documento RTF"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "documento OLE"), (b"#!", "script"), (b"<?php", "script PHP"),
    (b"\xff\xd8\xff", "immagine JPEG"), (b"\x89PNG", "immagine PNG"), (b"GIF8", "immagine GIF"),
    (b"<!DOCTYPE", "pagina web"), (b"<html", "pagina web"), (b"<HTML", "pagina web"),
)
_FIRME_TIPO: tuple[tuple[int, bytes, str], ...] = (
    (0, b"regf", "hive del registro"), (0, b"ElfFile\x00", "registro eventi evtx"),
    (0, b"SQLite format 3\x00", "database SQLite"), (4, b"\xef\xcd\xab\x89", "database ESE"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "collegamento lnk"), (0, b"MAM\x04", "prefetch compresso"),
    (4, b"SCCA", "prefetch"), (0, b"FILE", "record MFT"), (0, b"RSTR", "NTFS $LogFile"), (0, b"RCRD", "NTFS $LogFile"),
    (0, b"MZ", "eseguibile Windows (PE)"), (0, b"\x7fELF", "eseguibile ELF"), (0, b"PK\x03\x04", "zip / Office Open XML / jar"),
    (0, b"Rar!", "archivio rar"), (0, b"7z\xbc\xaf\x27\x1c", "archivio 7z"), (0, b"\x1f\x8b", "gzip"),
    (0, b"MSCF", "archivio cab"), (0, b"%PDF", "PDF"), (0, b"{\\rtf", "RTF"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (Office 97-2003, msi, jump list)"),
    (0, b"\xff\xd8\xff", "JPEG"), (0, b"\x89PNG\r\n\x1a\n", "PNG"), (0, b"GIF8", "GIF"), (0, b"BM", "BMP"),
    (0, b"RIFF", "RIFF (wav, avi, webp)"), (4, b"ftyp", "MP4/MOV"), (0, b"ID3", "MP3"), (0, b"OggS", "Ogg"),
    (0, b"\x1aE\xdf\xa3", "Matroska/WebM"), (0, b"<?xml", "XML"), (0, b"\xff\xfe<\x00?\x00x\x00m\x00l\x00", "XML UTF-16"),
    (0, b"#!", "script"), (0, b"<?php", "script PHP"), (0, b"wOFF", "font WOFF"), (0, b"wOF2", "font WOFF2"),
    (0, b"\x00\x01\x00\x00\x00", "font TrueType"), (0, b"koly", "immagine disco Apple"),
)


def tipo_da_firma(testa: bytes) -> str | None:
    """Tipo del contenuto dai primi byte (tabella ridotta), o 'testo' / None."""
    if not testa:
        return "vuoto"
    for scost, firma, nome in _FIRME_TIPO:
        if testa[scost:scost + len(firma)] == firma:
            return nome
    if _sembra_testo(testa[:65536]):
        return "testo"
    return None


# Contenitori e volumi che Sleuth Kit non decodifica, o legge in modo fuorviante (un QCOW2 senza
# estensione passa per "raw" senza errori; il volume di scoperta FAT di BitLocker To Go si elenca
# ma non contiene i dati). Vanno convertiti, decifrati o attivati prima di elaborare.
_GUID_BITLOCKER_TO_GO = bytes.fromhex("3bd66749292ed84a8399f6a339e3d001")   # {4967d63b-2e29-4ad8-8399-f6a339e3d001}
DA_PREPARARE = {
    "QCOW2": "convertirla prima in raw, per esempio con `qemu-img convert -O raw`",
    "VDI": "convertirla prima in raw, per esempio con `qemu-img convert -O raw`",
    "LUKS": "aprirla prima in sola lettura con la passphrase o la chiave (per esempio `cryptsetup open --readonly`) "
            "e acquisire il raw del volume decifrato",
    "LUKS2": "decifrarla con `prepara-immagine.py` (lettore LUKS2 in Python, senza cryptsetup né root) con la passphrase "
             "in un file; in alternativa aprirla in sola lettura con `cryptsetup open --readonly` in un Linux isolato "
             "e acquisire con `dd` il raw del volume decifrato",
    "BitLocker": "sbloccarla prima con la password o la chiave di ripristino (per esempio con libbde o dislocker) "
                 "e acquisire il raw del volume decifrato",
    "LVM2": "attivare prima i volumi logici in sola lettura e acquisire il raw del volume logico",
}


def formato_da_firma(testa: bytes) -> str | None:
    """Dai primi 1024 byte di un'immagine o di un volume: il formato da preparare (chiave di DA_PREPARARE) o None."""
    if testa[:4] == b"QFI\xfb":
        return "QCOW2"
    if b"VirtualBox Disk Image" in testa[:64]:
        return "VDI"
    if testa[:6] == b"LUKS\xba\xbe":
        return "LUKS2" if testa[6:8] == b"\x00\x02" else "LUKS"
    if testa[3:11] == b"-FVE-FS-" or testa[424:440] == _GUID_BITLOCKER_TO_GO:
        return "BitLocker"
    if testa[512:520] == b"LABELONE" and testa[536:540] == b"LVM2":
        return "LVM2"
    return None


# --------------------------------------------------------------------------- APFS (macOS)
# Un contenitore APFS ("pool" per The Sleuth Kit) contiene più volumi (Macintosh HD, Data, Preboot, Recovery, VM).
# `pstat` li elenca; fls/icat/istat/fsstat li leggono con `-P apfs -B BLOCCO` (blocco del superblocco del volume
# dentro il contenitore) e, per un'istantanea, `-S ID`. Il contenitore sta in una partizione (o è nudo, settore 0).

class SettoreApfs(int):
    """Un volume APFS: vale (come intero) il settore dove inizia il contenitore, e porta con sé il blocco del volume.

    Si passa dove il resto del codice si aspetta un `settore`: `opzioni_fs()` lo traduce in `-o N -P apfs -B BLOCCO`.
    Due volumi dello stesso contenitore sono diversi (uguaglianza e hash includono blocco e istantanea).
    """
    def __new__(cls, settore: int, blocco: int, istantanea: int | None = None):
        o = super().__new__(cls, settore)
        o.blocco, o.istantanea = int(blocco), istantanea
        return o

    def __eq__(self, altro):
        if isinstance(altro, SettoreApfs):
            return (int(self), self.blocco, self.istantanea) == (int(altro), altro.blocco, altro.istantanea)
        return int.__eq__(self, altro)

    def __ne__(self, altro):
        risultato = self.__eq__(altro)
        return risultato if risultato is NotImplemented else not risultato

    def __hash__(self):
        return hash((int(self), self.blocco, self.istantanea))

    def __repr__(self):
        return f"SettoreApfs({int(self)}, blocco={self.blocco}, istantanea={self.istantanea})"


def opzioni_fs(settore: int) -> list[str]:
    """Le opzioni di TSK che indicano il file system: `-o SETTORE`, più `-P apfs -B BLOCCO [-S ISTANTANEA]` per un volume APFS."""
    o = ["-o", str(int(settore))]
    if isinstance(settore, SettoreApfs):
        o += ["-P", "apfs", "-B", str(settore.blocco)]
        if settore.istantanea is not None:
            o += ["-S", str(settore.istantanea)]
    return o


def _no_apfs(settore: int, comando: str) -> None:
    """I comandi che lavorano sui blocchi (blkls...) non leggono i volumi APFS: errore chiaro invece di un offset errato.
    Lo spazio libero del contenitore si legge invece con `flusso_non_allocato` (bitmap e coda di liberazione dello spaceman)."""
    if isinstance(settore, SettoreApfs):
        raise ErroreImmagine(f"{comando} non supporta i volumi APFS (pool): spazio non allocato e slack non disponibili")


def contenitore_apfs(testa: bytes) -> bool:
    """True se i primi byte sono il superblocco di un contenitore APFS (magic 'NXSB' a offset 32)."""
    return testa[32:36] == b"NXSB"


_RE_RUOLO = re.compile(r"^Name \(Role\): (.*) \(([^()]*)\)\s*$")


def analizza_pstat(testo: str) -> dict:
    """Interpreta l'uscita di `pstat`: {'uuid', 'dimensione_blocco', 'n_blocchi', 'volumi': [...]}.

    Ogni volume: blocco (APSB Block Number, da dare a -B), uuid, nome, ruolo ('Data', 'System', 'Preboot',
    'Recovery', 'VM', 'No specific role'...), cifrato (bool), maiuscole (bool, il volume distingue maiuscole).
    'liberi': gli intervalli di blocchi del contenitore liberi nel bitmap dello spaceman, [(primo, ultimo incluso)].
    """
    r: dict = {"uuid": None, "dimensione_blocco": None, "n_blocchi": None, "volumi": [], "liberi": []}
    corrente = None
    for riga in testo.splitlines():
        t = riga.lstrip("|+-> ").strip() if riga.startswith(("|", "+")) else riga.strip()
        if riga.startswith("+-> Volume "):
            corrente = {"uuid": riga[len("+-> Volume "):].strip(), "blocco": None, "nome": None, "ruolo": None,
                        "cifrato": False, "maiuscole": False}
            r["volumi"].append(corrente)
            continue
        if riga.startswith("+-> "):
            corrente = None
            continue
        if corrente is None:
            m = re.match(r"^\|?\s*0x([0-9a-fA-F]+)-0x([0-9a-fA-F]+)\s*$", riga)      # "Unallocated Container Blocks"
            if m:
                r["liberi"].append((int(m.group(1), 16), int(m.group(2), 16)))
                continue
            m = re.match(r"^Container (\S+)", riga)
            if m:
                r["uuid"] = m.group(1)
            m = re.match(r"^Block Size:\s*(\d+)", riga)
            if m:
                r["dimensione_blocco"] = int(m.group(1))
            m = re.match(r"^Number of Blocks:\s*(\d+)", riga)
            if m:
                r["n_blocchi"] = int(m.group(1))
            continue
        m = re.match(r"^APSB Block Number:\s*(\d+)", t)
        if m:
            corrente["blocco"] = int(m.group(1))
        m = _RE_RUOLO.match(t)
        if m:
            corrente["nome"], corrente["ruolo"] = m.group(1), m.group(2)
        if t.startswith("Encrypted:"):
            corrente["cifrato"] = t.split(":", 1)[1].strip().lower() == "yes"
        if t.startswith("Case Sensitive:"):
            corrente["maiuscole"] = t.split(":", 1)[1].strip().lower() == "yes"
    r["volumi"] = [v for v in r["volumi"] if v["blocco"] is not None]
    return r


def volume_dati_apfs(volumi: list[dict]) -> int | None:
    """Indice del volume da elaborare per primo in un contenitore macOS: quello di ruolo 'Data' (dove stanno gli utenti),
    altrimenti il primo volume non di servizio (né Preboot, Recovery, VM, Update, System), altrimenti il primo."""
    for i, v in enumerate(volumi):
        if (v.get("ruolo") or "").lower() == "data":
            return i
    for i, v in enumerate(volumi):
        if (v.get("ruolo") or "").lower() not in ("preboot", "recovery", "vm", "update", "system", "hardware", "xart"):
            return i
    return 0 if volumi else None


_RE_ISTANTANEA = re.compile(r"^\[(\d+)\] (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) \(([^()]*)\) ?(.*?)\s*$")


def analizza_istantanee(testo: str) -> list[dict]:
    """Le istantanee di un volume APFS dall'uscita di `fsstat -P apfs -B BLOCCO` (sezione "Snapshots").

    Righe nel formato `[XID] AAAA-MM-GG HH:MM:SS.nnnnnnnnn (UTC) NOME [(dataless)]`. Restituisce, in ordine di xid crescente,
    dizionari {xid, creata_utc (ISO, secondi), nome, dataless}. `xid` è l'identificativo da dare a `-S`. `fsstat` gira con
    TZ=UTC: se l'etichetta del fuso non è UTC la data non è attendibile e l'istantanea ha `creata_utc` None.
    Un'istantanea 'dataless' è registrata ma senza dati propri (non si può leggere)."""
    elenco = []
    in_sezione = False
    for riga in testo.splitlines():
        if riga.strip() == "Snapshots":
            in_sezione = True
            continue
        if not in_sezione:
            continue
        m = _RE_ISTANTANEA.match(riga)
        if not m:
            if elenco and riga.strip() and not riga.startswith("---"):
                break                       # fine della sezione
            continue
        nome = m.group(4)
        dataless = nome.endswith("(dataless)")
        if dataless:
            nome = nome[:-len("(dataless)")].rstrip()
        creata = None
        if m.group(3).upper() in ("UTC", "GMT"):
            creata = m.group(2)[:19].replace(" ", "T") + "Z"
        elenco.append({"xid": int(m.group(1)), "creata_utc": creata, "nome": nome, "dataless": dataless})
    return sorted(elenco, key=lambda i: i["xid"])


def entropia(dati: bytes) -> float | None:
    """Entropia di Shannon in bit per byte (0-8)."""
    if not dati:
        return None
    n = len(dati)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(dati).values()), 4)


def _sembra_testo(testa: bytes) -> bool:
    if not testa:
        return True
    if testa[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    zeri = testa.count(0)
    if zeri:
        # UTF-16 senza BOM: circa un byte su due è zero
        return 0.3 < zeri / len(testa) < 0.6 and testa[1:2] == b"\x00"
    controllo = sum(1 for b in testa if b < 9 or (13 < b < 32 and b != 27))
    return controllo / len(testa) < 0.01


_CARTELLE_TESTO = tuple(modello_a_regex(m) for m in (
    "Windows/*.log", "Windows/INF/*.log", "Windows/Panther/**/*.log", "Windows/Panther/**/*.txt",
    "Windows/Logs/**/*.log", "Windows/Logs/**/*.txt", "Windows/debug/**/*.log",
    "Windows/System32/LogFiles/**/*.log", "Windows/System32/LogFiles/**/*.txt",
    "Windows/System32/wbem/Logs/*.log", "Windows/security/logs/*.log", "Windows/SoftwareDistribution/*.log",
    "Windows/appcompat/pca/*.txt", "Windows/Microsoft.NET/Framework*/**/*.log",
    "ProgramData/Microsoft/Windows Defender/Support/*.log", "ProgramData/Microsoft/Windows Defender/Scans/History/Service/*.log",
    "Windows/SystemTemp/*.log", "$Windows.~BT/Sources/Panther/**/*.log",
))
_CARTELLE_ATTIVITA = tuple(modello_a_regex(m) for m in ("Windows/System32/Tasks/**", "Windows/SysWOW64/Tasks/**"))
_RE_CESTINO = modello_a_regex("$Recycle.Bin/S-1-*/$I*")
_RE_JOB = modello_a_regex("Windows/Tasks/*.job")
_RE_URL = modello_a_regex("Users/*/Favorites/**/*.url")
_RE_STORIA_PS = modello_a_regex("Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*_history.txt")
_RE_OFFICE_RECENTI = modello_a_regex("Users/*/AppData/Roaming/Microsoft/Office/Recent/index.dat")
_RE_WLAN = modello_a_regex("ProgramData/Microsoft/Wlansvc/Profiles/**/*.xml")
# profili Gecko (Firefox, Tor Browser): accessi salvati (cifrati) e sessioni, JSON semplice o compresso mozlz4
_CARTELLE_GECKO = ("Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*", "home/*/.mozilla/firefox/*",
                   "root/.mozilla/firefox/*", "home/*/snap/firefox/common/.mozilla/firefox/*",
                   "home/*/.var/app/org.mozilla.firefox/.mozilla/firefox/*", "**/TorBrowser/Data/Browser/profile.default")
_RE_GECKO_JSON = tuple(modello_a_regex(f"{c}/{n}") for c in _CARTELLE_GECKO
                       for n in ("{logins,logins-backup}.json", "sessionstore.js", "sessionstore-backups/*.{js,bak}"))
_RE_GECKO_LZ4 = tuple(modello_a_regex(f"{c}/{n}") for c in _CARTELLE_GECKO
                      for n in ("sessionstore.{jsonlz4,baklz4}", "sessionstore-backups/*.{jsonlz4,baklz4}"))
_RIGA_OFFICE = re.compile(r"^[^=\[\]]+=\[F[0-9A-Fa-f]*\]\[T[0-9A-Fa-f]{16}\]")
_RIGA_URL = re.compile(r"^(\[[^\]\r\n]{1,80}\]|[A-Za-z0-9_.]{1,40}=[^\r\n]{0,2000})$")

# --- file di sistema Linux ammessi su disco (dischi ext*: i percorsi non collidono con Windows) ---
# Solo testo di sistema/utente e log binari noti che NON contengono codice eseguibile. Gli ELF, gli
# script (`#!`), gli archivi sono già esclusi da _FIRME_VIETATE prima di arrivare qui; le chiavi private
# SSH (id_*, /etc/ssh/ssh_host_*_key) NON sono in elenco e restano solo in flusso.
_LINUX_TESTO = tuple(modello_a_regex(m) for m in (
    # account e identità del sistema
    "etc/passwd", "etc/group", "etc/shadow", "etc/gshadow", "etc/subuid", "etc/subgid", "etc/login.defs",
    "etc/sudoers", "etc/sudoers.d/*", "etc/hostname", "etc/hosts", "etc/hosts.allow", "etc/hosts.deny",
    "etc/os-release", "usr/lib/os-release", "lib/os-release", "etc/lsb-release", "etc/machine-id", "etc/fstab", "etc/timezone",
    "etc/resolv.conf", "etc/nsswitch.conf",
    # cron
    "etc/crontab", "etc/cron.d/*", "etc/cron.allow", "etc/cron.deny",
    "var/spool/cron/crontabs/*", "var/spool/cron/*", "var/spool/cron/tabs/*",
    # ssh (configurazione; mai le chiavi private)
    "etc/ssh/sshd_config", "etc/ssh/ssh_config", "etc/ssh/sshd_config.d/*", "etc/ssh/ssh_config.d/*",
    # rete
    "etc/netplan/*", "etc/network/interfaces", "etc/network/interfaces.d/*",
    "etc/systemd/network/*", "etc/systemd/resolved.conf",
    # unit systemd (persistenza)
    "etc/systemd/system/**", "etc/systemd/user/**", "lib/systemd/system/**", "usr/lib/systemd/system/**",
    # avvio / shell globali / preload
    "etc/ld.so.preload", "etc/profile", "etc/profile.d/*", "etc/bash.bashrc", "etc/environment",
    # pacchetti
    "var/log/dpkg.log", "var/log/dpkg.log.?", "var/log/apt/history.log", "var/log/apt/term.log",
    "var/log/alternatives.log", "var/lib/dpkg/status",
    # log di testo di sistema
    "var/log/*.log", "var/log/**/*.log",
    "var/log/syslog", "var/log/syslog.?", "var/log/messages", "var/log/messages.?",
    "var/log/auth.log", "var/log/auth.log.?", "var/log/secure", "var/log/secure.?",
    "var/log/kern.log", "var/log/kern.log.?", "var/log/daemon.log", "var/log/boot.log", "var/log/dmesg", "var/log/dmesg.?",
    # cronologie shell e file utente di persistenza/traccia (solo questi dotfile, non tutti)
    "home/*/.bash_history", "home/*/.zsh_history", "home/*/.sh_history", "home/*/.ash_history",
    "home/*/.python_history", "home/*/.node_repl_history", "home/*/.mysql_history", "home/*/.psql_history",
    "home/*/.bashrc", "home/*/.bash_profile", "home/*/.bash_login", "home/*/.bash_logout", "home/*/.profile",
    "home/*/.zshrc", "home/*/.zprofile", "home/*/.zlogin", "home/*/.selected_editor", "home/*/.gitconfig",
    "home/*/.ssh/authorized_keys", "home/*/.ssh/authorized_keys2", "home/*/.ssh/known_hosts", "home/*/.ssh/config",
    "home/*/.config/autostart/*.desktop",
    # avvio automatico per tutti gli utenti e di root, unità systemd dell'utente (testo, mai script)
    "root/.config/autostart/*.desktop", "etc/xdg/autostart/*.desktop",
    "home/*/.config/systemd/user/**", "root/.config/systemd/user/**",
    "etc/debian_version",
    "home/*/.local/share/recently-used.xbel", "home/*/.local/share/Trash/info/*.trashinfo",
    "root/.local/share/recently-used.xbel", "root/.local/share/Trash/info/*.trashinfo",
    "root/.bash_history", "root/.zsh_history", "root/.sh_history", "root/.python_history", "root/.mysql_history",
    "root/.bashrc", "root/.bash_profile", "root/.bash_login", "root/.bash_logout", "root/.profile", "root/.zshrc",
    "root/.selected_editor", "root/.gitconfig",
    "root/.ssh/authorized_keys", "root/.ssh/authorized_keys2", "root/.ssh/known_hosts", "root/.ssh/config",
))
_LINUX_UTMP = tuple(modello_a_regex(m) for m in (
    "var/log/wtmp", "var/log/wtmp.?", "var/log/btmp", "var/log/btmp.?",
    "var/run/utmp", "run/utmp", "var/log/lastlog", "var/log/faillog", "var/log/tallylog",
))


def _classifica_linux(p: str, basso: str, testa: bytes, vuoto: bool) -> str | None:
    """Categoria di un file di sistema Linux, o None. Chiamata dopo i controlli Windows e dopo _FIRME_VIETATE.

    - journal systemd: firma propria 'LPKSHHRH';
    - utmp/wtmp/btmp/lastlog/faillog: log binari noti, ammessi per percorso (non contengono codice);
    - testo di sistema/utente: ammesso per percorso solo se il contenuto è davvero testo e non è una pagina/shell web.
    """
    if (basso.endswith(".journal") or basso.endswith(".journal~")) and testa[:8] == b"LPKSHHRH":
        return "journal"
    if any(r.match(p) for r in _LINUX_UTMP):
        return "utmp"
    if any(r.match(p) for r in _LINUX_TESTO) and (vuoto or _sembra_testo(testa[:65536])):
        t = testa[:65536].lower()
        if not any(x in t for x in (b"<?php", b"<script", b"<%@")):
            return "testo"
    return None


# --- file di sistema macOS ammessi su disco (volumi APFS) ---
# Solo plist (binari `bplist00` o XML) di configurazione e testo di sistema/utente. Le app (.app) restano in flusso:
# di un'app si ammette il solo Info.plist. Nessun eseguibile (Mach-O), script, archivio o documento.
_MACOS_PLIST = tuple(modello_a_regex(m) for m in (
    "System/Library/CoreServices/SystemVersion.plist", "System/Library/CoreServices/ServerVersion.plist",
    "Library/Preferences/SystemConfiguration/*.plist", "private/var/db/dslocal/nodes/Default/users/*.plist",
    "private/var/db/dslocal/nodes/Default/groups/*.plist",
    "Library/Preferences/*.plist", "Users/*/Library/Preferences/*.plist",
    "Library/LaunchAgents/*.plist", "Library/LaunchDaemons/*.plist", "Users/*/Library/LaunchAgents/*.plist",
    "System/Library/LaunchAgents/*.plist", "System/Library/LaunchDaemons/*.plist",
    "Applications/*.app/Contents/Info.plist", "Applications/*/*.app/Contents/Info.plist",
    "Applications/Utilities/*.app/Contents/Info.plist", "Users/*/Applications/*.app/Contents/Info.plist",
    "System/Applications/*.app/Contents/Info.plist",
))
_MACOS_TESTO = tuple(modello_a_regex(m) for m in (
    "Users/*/.zsh_history", "Users/*/.bash_history", "Users/*/.sh_history", "Users/*/.python_history",
    "Users/*/.zsh_sessions/*", "Users/*/.bash_sessions/*", "Users/*/.mysql_history", "Users/*/.psql_history",
    "Users/*/.zshrc", "Users/*/.zprofile", "Users/*/.zshenv", "Users/*/.zlogin", "Users/*/.bashrc",
    "Users/*/.bash_profile", "Users/*/.profile", "Users/*/.gitconfig",
    "Users/*/.ssh/authorized_keys", "Users/*/.ssh/known_hosts", "Users/*/.ssh/config",
    "var/root/.zsh_history", "var/root/.bash_history", "var/root/.zshrc", "var/root/.bash_profile",
    "private/var/root/.zsh_history", "private/var/root/.bash_history", "private/var/root/.zshrc",
    "private/var/root/.bash_profile",
    "private/etc/hosts", "private/etc/sudoers", "private/etc/sudoers.d/*", "private/etc/shells", "private/etc/paths",
    "private/etc/resolv.conf", "private/etc/ssh/sshd_config", "private/etc/ssh/ssh_config",
    "private/var/log/system.log*", "private/var/log/install.log*", "private/var/log/wifi.log*",
    "private/var/log/*.log", "Library/Logs/*.log", "Library/Logs/**/*.log", "Users/*/Library/Logs/**/*.log",
))


def _plist_valido(testa: bytes) -> bool:
    """plist binario (`bplist00`) o XML (`<?xml` con `<plist`): struttura dichiarata, non eseguibile."""
    if testa[:8] == b"bplist00":
        return True
    t = testa[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    return t[:5] == b"<?xml" and b"<plist" in testa[:4096] and b"<script" not in testa[:65536].lower()


def _classifica_macos(p: str, testa: bytes, vuoto: bool) -> str | None:
    """Categoria di un file di sistema macOS (plist, testo), o None. Chiamata dopo i controlli Windows/Linux e dopo _FIRME_VIETATE."""
    if any(r.match(p) for r in _MACOS_PLIST):
        return "plist" if _plist_valido(testa) else None
    if any(r.match(p) for r in _MACOS_TESTO) and (vuoto or _sembra_testo(testa[:65536])):
        t = testa[:65536].lower()
        if not any(x in t for x in (b"<?php", b"<script", b"<%@")):
            return "testo"
    return None


def _decodifica_testo(dati: bytes) -> str | None:
    """Testo di un file piccolo (UTF-8, UTF-16 con BOM o senza), None se non è testo."""
    if dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return dati.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in dati:
        try:
            return dati.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    try:
        return dati.decode("utf-8-sig")
    except UnicodeDecodeError:
        return dati.decode("latin-1")


def _cestino_valido(testa: bytes, dimensione: int | None) -> bool:
    """File `$I` del Cestino: intestazione di versione 1 (544 byte) o 2 (28 byte + percorso), niente altro.

    Il controllo è sulla struttura: versione, lunghezza dichiarata del percorso e dimensione del file devono tornare.
    I file `$R` (il contenuto cancellato) non hanno alcuna regola: non si ammettono mai.
    """
    n = dimensione if dimensione is not None else len(testa)
    if len(testa) != n or not (28 <= n <= 64 << 10):
        return False
    versione = struct.unpack_from("<Q", testa, 0)[0]
    if versione == 1:
        return n == 544
    if versione == 2:
        lunghezza = struct.unpack_from("<I", testa, 24)[0]
        return 1 <= lunghezza <= 32768 and n == 28 + 2 * lunghezza
    return False


def _job_valido(testa: bytes, dimensione: int | None) -> bool:
    """Vecchia attività pianificata `.job` (formato binario di Windows 2000-XP-7): intestazione fissa da 68 byte."""
    n = dimensione if dimensione is not None else len(testa)
    return (len(testa) == n and 70 < n <= 64 << 10 and testa[2:4] == b"\x01\x00"
            and struct.unpack_from("<H", testa, 20)[0] == 0x46)


def _testo_righe(testa: bytes, dimensione: int | None, massimo: int, riga_max: int = 65536) -> list[str] | None:
    """Le righe di un file di testo intero e piccolo, o None (troppo grande, binario, righe enormi)."""
    n = dimensione if dimensione is not None else len(testa)
    if len(testa) != n or n > massimo or not _sembra_testo(testa):
        return None
    t = _decodifica_testo(testa)
    if t is None:
        return None
    righe = t.splitlines()
    if any(len(r) > riga_max for r in righe):
        return None
    return righe
_NOMI_LOG_ESE = re.compile(r"^(V01|SRU|edb|MSS)(tmp|res)?[0-9A-Fa-f]*\.(log|jrs|chk)$|^[^/]*\.(jrs|chk|jfm)$", re.IGNORECASE)
_CARTELLE_ESE = re.compile(r"(^|/)(sru|WebCache|WebCacheV01|Sum|SoftwareDistribution/DataStore(/Logs)?|"
                           r"Windows Mail|Applications/Windows|catroot2|ESENT)$", re.IGNORECASE)
CATEGORIE = ("hive", "hive_log", "evtx", "sqlite", "sqlite_ausiliario", "ese", "ese_log", "lnk", "prefetch",
             "jumplist", "mft", "logfile", "usn", "testo", "xml_attivita", "cestino", "job", "xml_wlan",
             "journal", "utmp", "collegamento", "json", "plist")


_CATEGORIE_TESTO = ("testo", "xml_wlan", "xml_attivita")      # "json" mozlz4 è binario: si controlla solo la firma


def classifica(percorso: str, testa: bytes, dimensione: int | None = None) -> str | None:
    """La categoria ammessa di un file, dal percorso sul volume e dai primi byte; None se non si può copiare.

    Categorie: hive, hive_log, evtx, sqlite, sqlite_ausiliario, ese, ese_log, lnk, prefetch,
    jumplist, mft, logfile, usn, testo, xml_attivita, cestino ($I), job (vecchie attività), xml_wlan (profili Wi-Fi:
    possono contenere la chiave cifrata, il parser non la salva ma `estratti/` non va pubblicato).
    Ogni categoria "innocua" è ammessa solo se il contenuto ha la struttura giusta (vedi le funzioni `_..._valido`).
    """
    p = percorso.replace("\\", "/").lstrip("/")
    nome = p.rsplit("/", 1)[-1]
    cartella = p.rsplit("/", 1)[0] if "/" in p else ""
    basso = nome.lower()
    vuoto = len(testa) == 0 or not any(testa[:4096])

    # metadati NTFS: riconosciuti dal nome nella radice del volume
    if p == "$MFT" and testa[:4] in (b"FILE", b"BAAD"):
        return "mft"
    if p == "$LogFile" and (testa[:4] in (b"RSTR", b"RCRD") or vuoto):
        return "logfile"
    if p.lower() == "$extend/$usnjrnl:$j":
        return "usn"
    # riconosciuti dalla firma
    if testa[:4] == b"regf":
        return "hive_log" if re.search(r"\.log\d?$", basso) else "hive"
    if testa[:8] == b"ElfFile\x00":
        return "evtx"
    if testa[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if testa[4:8] == b"\xef\xcd\xab\x89":
        return "ese"
    if testa[:8] == b"L\x00\x00\x00\x01\x14\x02\x00" and basso.endswith(".lnk"):
        return "lnk"
    if (testa[:4] == b"MAM\x04" or testa[4:8] == b"SCCA") and basso.endswith(".pf"):
        return "prefetch"
    if basso.endswith(".automaticdestinations-ms") and testa[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "jumplist"
    # da qui in poi nessuna firma propria: prima si escludono le firme vietate
    for firma, _descr in _FIRME_VIETATE:
        if testa.startswith(firma):
            return None
    if basso.endswith(".customdestinations-ms") and (dimensione or 0) <= 64 << 20:
        return "jumplist"
    # metadati e testo innocui, riconosciuti dalla struttura (mai file con contenuto eseguibile o documenti)
    if _RE_CESTINO.match(p):
        return "cestino" if _cestino_valido(testa, dimensione) else None
    if _RE_JOB.match(p):
        return "job" if _job_valido(testa, dimensione) else None
    if _RE_URL.match(p):
        righe = _testo_righe(testa, dimensione, 16 << 10, 2100)
        util = [r.strip() for r in (righe or []) if r.strip()]
        if util and all(_RIGA_URL.match(r) for r in util) and any(r.lower() == "[internetshortcut]" for r in util):
            return "testo"
        return None
    if _RE_STORIA_PS.match(p):
        return "testo" if _testo_righe(testa, dimensione, 8 << 20) is not None else None
    if _RE_OFFICE_RECENTI.match(p):
        righe = _testo_righe(testa, dimensione, 4 << 20, 4096)
        util = [r for r in (righe or []) if r.strip() and not r.startswith("[")]
        return "testo" if util and sum(1 for r in util if _RIGA_OFFICE.match(r)) >= 0.8 * len(util) else None
    if _RE_WLAN.match(p):
        righe = _testo_righe(testa, dimensione, 64 << 10)
        return "xml_wlan" if righe is not None and "<WLANProfile" in "".join(righe) else None
    if any(r.match(p) for r in _RE_GECKO_LZ4):
        return "json" if testa[:8] == b"mozLz40\x00" else None
    if any(r.match(p) for r in _RE_GECKO_JSON):
        inizio = testa[:65536].lstrip(b"\xef\xbb\xbf \t\r\n")
        if inizio[:1] in (b"{", b"(") and _sembra_testo(testa[:65536]) and b"<script" not in testa[:65536].lower():
            return "json"
        return None
    if re.search(r"\.log\d?$", basso) and vuoto and re.search(r"(^|/)(config|appcompat/programs)(/|$)|/ntuser\.dat\.log\d?$|/usrclass\.dat\.log\d?$",
                                                             p, re.IGNORECASE):
        return "hive_log"
    if basso.endswith("-wal") and (vuoto or testa[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")):
        return "sqlite_ausiliario"
    if basso.endswith("-shm") and (vuoto or testa[:4] == b"\x18\xe2\x2d\x00"):
        return "sqlite_ausiliario"
    if basso.endswith("-journal") and (vuoto or testa[:8] in (b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7", bytes(8))):
        return "sqlite_ausiliario"
    if _NOMI_LOG_ESE.match(nome) and _CARTELLE_ESE.search(cartella):
        return "ese_log"
    if any(r.match(p) for r in _CARTELLE_ATTIVITA):
        t = testa[:4096]
        if b"<Task" in t or "<Task".encode("utf-16-le") in t:
            return "xml_attivita"
        return None
    if any(r.match(p) for r in _CARTELLE_TESTO) and _sembra_testo(testa[:65536]):
        t = testa[:65536].lower()
        if not any(x in t for x in (b"<?php", b"<script", b"<%@")):
            return "testo"
    cat = _classifica_linux(p, basso, testa, vuoto)
    if cat:
        return cat
    return _classifica_macos(p, testa, vuoto)


# --------------------------------------------------------------------------- partizioni

@dataclass(frozen=True)
class Partizione:
    sigla: str            # 'P1', 'P2'...: ordine nella tabella delle partizioni
    settore_inizio: int
    n_settori: int
    byte_settore: int
    descrizione: str


@dataclass
class RisultatoHash:
    dimensione: int
    md5: str
    sha1: str
    sha256: str
    testa: bytes          # primi byte (fino a 1 MiB)
    tipo_rilevato: str | None
    entropia: float | None


class _LettoreTratti:
    """Legge in sequenza più tratti di settori di un'immagine (`img_cat`) come un unico flusso di byte."""

    def __init__(self, img: "Immagine", settore: int, tratti: list[tuple[int, int]]):
        self._img, self._base, self._tratti, self._i = img, settore, list(tratti), 0
        self._p = None

    def _avanza(self) -> bool:
        self._chiudi_processo(True)
        if self._i >= len(self._tratti):
            return False
        primo, ultimo = self._tratti[self._i]
        self._i += 1
        inizio = ["-s", str(self._base + primo)] if self._base + primo else []        # img_cat rifiuta "-s 0"
        self._p = subprocess.Popen(["img_cat", *inizio, "-e", str(self._base + ultimo), self._img._img],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_AMBIENTE)
        return True

    def _chiudi_processo(self, controlla: bool) -> None:
        p, self._p = self._p, None
        if p is None:
            return
        terminato = p.poll() is None
        if terminato:
            p.kill()
        err = p.stderr.read() if p.stderr else b""
        p.stdout.close()
        p.stderr.close()
        codice = p.wait()
        if controlla and not terminato and codice != 0:
            raise ErroreImmagine(f"img_cat è uscito con {codice}: {err.decode('utf-8', 'replace').strip()[:300]}")

    def read(self, n: int = -1) -> bytes:
        pezzi: list[bytes] = []
        mancano = n
        while n < 0 or mancano > 0:
            if self._p is None and not self._avanza():
                break
            b = self._p.stdout.read(mancano if n >= 0 else _BLOCCO)
            if not b:
                self._p.wait()                      # fine del tratto: il codice di uscita è definitivo
                self._chiudi_processo(True)
                continue
            pezzi.append(b)
            mancano -= len(b)
        return b"".join(pezzi)

    def chiudi(self) -> None:
        self._chiudi_processo(False)


class Immagine:
    """Un'immagine di disco (E01, raw, VMDK, VHD...) aperta in sola lettura con Sleuth Kit."""

    def __init__(self, percorso: str | os.PathLike):
        self.percorso = Path(percorso).expanduser()
        if not self.percorso.exists():
            raise ErroreImmagine(f"immagine non trovata: {self.percorso}")
        self._img = str(self.percorso)

    # ---- descrizione
    def informazioni(self) -> dict[str, str]:
        """Tipo, dimensione, dimensione del settore e hash dichiarato nel contenitore (da img_stat)."""
        info: dict[str, str] = {}
        for riga in str(_esegui(["img_stat", self._img])).splitlines():
            if ":" in riga:
                k, _, v = riga.partition(":")
                k, v = k.strip(), v.strip()
                if k == "Image Type":
                    info["tipo"] = v
                elif k in ("Size of data in bytes", "Size in bytes"):   # contenitori / raw
                    info["dimensione"] = v
                elif k == "Sector size":
                    info["byte_settore"] = v
                elif k == "MD5 hash of data":
                    info["md5_dichiarato"] = v
                elif k == "SHA1 hash of data":
                    info["sha1_dichiarato"] = v
        return info

    def partizioni(self) -> list[Partizione]:
        """Le partizioni (escluse voci di servizio e spazio non allocato). Senza tabella: un volume solo al settore 0."""
        try:
            testo = str(_esegui(["mmls", self._img]))
        except ErroreImmagine:
            dimensione = int(self.informazioni().get("dimensione", "0"))
            return [Partizione("P1", 0, dimensione // 512, 512, "volume senza tabella delle partizioni")]
        byte_settore = 512
        m = re.search(r"Units are in (\d+)-byte sectors", testo)
        if m:
            byte_settore = int(m.group(1))
        parti = []
        for riga in testo.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*(.*)$", riga)
            if not m or m.group(1) in ("Meta", "-------", "-----"):
                continue
            parti.append(Partizione(f"P{len(parti) + 1}", int(m.group(2)), int(m.group(4)), byte_settore, m.group(5).strip()))
        return parti

    def formato_volume(self, settore: int = 0, byte_settore: int = 512) -> str | None:
        """Formato da preparare prima (QCOW2, VDI, LUKS, BitLocker, LVM2) del volume che parte da `settore`,
        riconosciuto dalla firma nei primi 1024 byte (letti con img_cat); None se nessuno o illeggibile."""
        ultimo = settore + max(1, 1024 // byte_settore) - 1
        inizio = ["-s", str(settore)] if settore else []      # img_cat rifiuta "-s 0" (TSK 4.12): si omette
        try:
            dati = _esegui(["img_cat", *inizio, "-e", str(ultimo), self._img], dati=True, tempo_max=120)
        except ErroreImmagine:
            return None
        return formato_da_firma(bytes(dati))

    def e_contenitore_apfs(self, settore: int = 0, byte_settore: int = 512) -> bool:
        """True se a `settore` c'è un contenitore APFS (magic NXSB nel primo blocco), letto con img_cat."""
        ultimo = settore + max(1, 1024 // byte_settore) - 1       # img_cat vuole -e positivo
        inizio = ["-s", str(settore)] if settore else []
        try:
            dati = _esegui(["img_cat", *inizio, "-e", str(ultimo), self._img], dati=True, tempo_max=120)
        except ErroreImmagine:
            return False
        return contenitore_apfs(bytes(dati))

    def volumi_apfs(self, settore: int) -> dict:
        """I volumi del contenitore APFS che inizia a `settore` (da `pstat`): vedi `analizza_pstat`."""
        return analizza_pstat(str(_esegui(["pstat", "-o", str(int(settore)), self._img], tempo_max=300)))

    def istantanee_apfs(self, settore: int) -> list[dict]:
        """Le istantanee del volume APFS `settore` (un `SettoreApfs`, senza istantanea): vedi `analizza_istantanee`.
        Lista vuota se il volume non ne ha (`fsstat` stampa la sezione "Snapshots" solo se ci sono)."""
        base = SettoreApfs(int(settore), settore.blocco)
        return analizza_istantanee(str(_esegui(["fsstat", *opzioni_fs(base), self._img], tempo_max=600)))

    def spazio_libero_apfs(self, settore: int, byte_settore: int = 512) -> tuple["apfs_spazio.SpazioLibero", list[str]]:
        """Lo spazio libero del contenitore APFS che inizia a `settore`: bitmap dello spaceman (`pstat`) più coda di liberazione
        (letta dai blocchi del contenitore, `apfs_spazio`). Restituisce (SpazioLibero, avvisi): se la coda non è leggibile
        si usa il solo bitmap e l'avviso lo dice. Il risultato è in memoria per l'istanza (stesso contenitore, stesso esito)."""
        chiave = (int(settore), byte_settore)
        memo = self.__dict__.setdefault("_spazio_apfs", {})
        if chiave in memo:
            return memo[chiave]
        pool = self.volumi_apfs(int(settore))
        dim = pool.get("dimensione_blocco")
        if not dim:
            raise ErroreImmagine("dimensione del blocco APFS non letta da pstat")
        avvisi: list[str] = []
        cache: dict[tuple[int, int], bytes] = {}

        def leggi(offset: int, lunghezza: int) -> bytes:
            if (offset, lunghezza) not in cache:
                primo = int(settore) + offset // byte_settore
                cache[(offset, lunghezza)] = self.settori(primo, primo + max(1, lunghezza // byte_settore) - 1)[:lunghezza]
            return cache[(offset, lunghezza)]

        coda = []
        try:
            coda = apfs_spazio.coda_di_liberazione(leggi)
        except (apfs_spazio.ErroreSpazio, ErroreImmagine, struct.error) as e:
            avvisi.append(f"coda di liberazione dello spaceman non letta ({e}): solo i blocchi liberi del bitmap")
        spazio = apfs_spazio.SpazioLibero(apfs_spazio.unisci(pool["liberi"], coda, pool.get("n_blocchi")), dim)
        memo[chiave] = (spazio, avvisi)
        return memo[chiave]

    def file_system(self, settore: int) -> dict[str, str] | None:
        """Tipo, etichetta, seriale e dimensione del cluster (da fsstat); None se il file system non è riconosciuto."""
        try:
            testo = str(_esegui(["fsstat", *opzioni_fs(settore), self._img], tempo_max=300))
        except ErroreImmagine:
            return None
        fs: dict[str, str] = {}
        for chiave, modello in (("file_system", r"^File System Type:[ \t]*(.+)$"), ("seriale", r"^Volume Serial Number:[ \t]*(\S+)"),
                                ("seriale", r"^Volume ID:[ \t]*(\S+)"), ("etichetta", r"^Volume Name:[ \t]*(.*)$"),
                                ("etichetta", r"^Volume Label \(Boot Sector\):[ \t]*(.*)$"),
                                ("byte_cluster", r"^Cluster Size:[ \t]*(\d+)"), ("byte_settore", r"^Sector Size:[ \t]*(\d+)")):
            m = re.search(modello, testo, re.MULTILINE)
            if m and m.group(1).strip() and chiave not in fs:     # un valore vuoto lascia spazio all'alternativa
                fs[chiave] = m.group(1).strip()
        return fs or None

    # ---- ext2/3/4: inode non allocati, journal, byte grezzi (recupero dei file cancellati, lib/ext_cancellati.py)
    def testo_fsstat(self, settore: int) -> str:
        """L'uscita completa di `fsstat` (geometria del file system, gruppi di blocchi)."""
        return str(_esegui(["fsstat", *opzioni_fs(settore), self._img], tempo_max=600))

    def testo_ils(self, settore: int) -> str:
        """L'uscita di `ils` (inode non allocati e usati: modo, uid/gid, dimensione, date), separata da '|'."""
        return str(_esegui(["ils", "-o", str(settore), self._img], tempo_max=3600))

    def testo_jls(self, settore: int, inode_giornale: int | None = None) -> str:
        """L'uscita di `jls` (elenco delle voci del journal)."""
        arg = ["jls", "-o", str(settore), self._img] + ([str(inode_giornale)] if inode_giornale else [])
        return str(_esegui(arg, tempo_max=3600))

    def blocco_giornale(self, settore: int, blocco: int, inode_giornale: int | None = None) -> bytes:
        """Il blocco `blocco` del journal (`jcat`), numerato dall'inizio del journal (0 = superblocco del journal)."""
        arg = ["jcat", "-o", str(settore), self._img] + ([str(inode_giornale)] if inode_giornale else []) + [str(blocco)]
        return bytes(_esegui(arg, dati=True, tempo_max=300))

    def testo_istat(self, settore: int, voce: int | str) -> str:
        """L'uscita di `istat` su una voce (FAT/exFAT: date della voce di cartella e settori che `icat` leggerebbe)."""
        return str(_esegui(["istat", *opzioni_fs(settore), self._img, str(voce)], tempo_max=120))

    def testo_blkstat(self, settore: int, indirizzo: int) -> str:
        """L'uscita di `blkstat` su un indirizzo (FAT/exFAT: il settore è allocato o no)."""
        _no_apfs(settore, "blkstat")
        return str(_esegui(["blkstat", *opzioni_fs(settore), self._img, str(indirizzo)], tempo_max=120))

    def settori(self, primo: int, ultimo: int) -> bytes:
        """I settori da `primo` a `ultimo` (inclusi, numerati dall'inizio dell'immagine) in memoria (`img_cat`)."""
        inizio = ["-s", str(primo)] if primo else []              # img_cat rifiuta "-s 0" (TSK 4.12): si omette
        return bytes(_esegui(["img_cat", *inizio, "-e", str(ultimo), self._img], dati=True, tempo_max=600))

    def flusso_settori(self, primo: int, ultimo: int) -> "contextmanager":
        """Come `settori`, ma come flusso di byte (`.read(n)`), senza tenere tutto in memoria."""
        inizio = ["-s", str(primo)] if primo else []
        return self._flusso_comando(["img_cat", *inizio, "-e", str(ultimo), self._img])

    # ---- elenco dei file
    def bodyfile(self, settore: int, destinazione: str | os.PathLike) -> int:
        """Scrive in `destinazione` l'elenco completo dei file (fls -r -m /), date in secondi UTC. Restituisce le righe.

        Può durare minuti su un volume grande: lanciarlo in background. Contiene anche i
        nomi cancellati e, su NTFS, le righe con le date $FILE_NAME.
        """
        destinazione = Path(destinazione)
        parziale = destinazione.with_name(destinazione.name + ".parziale")
        with open(parziale, "wb") as uscita:
            r = subprocess.run(["fls", "-r", "-m", "/", *opzioni_fs(settore), self._img], stdout=uscita,
                               stderr=subprocess.PIPE, env=_AMBIENTE)
        if r.returncode != 0:
            raise ErroreImmagine(f"fls è uscito con {r.returncode}: {r.stderr.decode('utf-8', 'replace')[:500]}")
        os.replace(parziale, destinazione)
        with open(destinazione, "rb") as f:
            return sum(1 for _ in f)

    def elenca_cartella(self, settore: int, voce: int | str | None = None) -> list[tuple[str, str, str]]:
        """Contenuto di una cartella (fls senza -r): terne (tipo 'd'/'r', voce_mft, nome). voce None = radice."""
        arg = ["fls", *opzioni_fs(settore), self._img]
        if voce is not None:
            arg.append(str(voce))
        voci = []
        for riga in str(_esegui(arg, tempo_max=300)).splitlines():
            m = re.match(r"^(\S)/(\S)\s+(\*\s+)?([\d-]+)(?:\(realloc\))?:\t(.*)$", riga)
            if m and not m.group(3):
                voci.append((m.group(2), m.group(4), m.group(5)))
        return voci

    # ---- lettura in flusso
    @contextmanager
    def flusso(self, settore: int, voce_mft: str | int) -> Iterator:
        """Contesto che dà un oggetto da cui leggere (`.read(n)`) il contenuto di un file, senza scriverlo su disco.

            with img.flusso(settore, "1234-128-1") as f:
                testa = f.read(4096)
        """
        p = subprocess.Popen(["icat", *opzioni_fs(settore), self._img, str(voce_mft)], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=_AMBIENTE)
        try:
            yield p.stdout
        finally:
            p.stdout.close()
            if p.poll() is None:
                p.kill()
            p.stderr.close()
            p.wait()

    def leggi(self, settore: int, voce_mft: str | int, massimo: int = 64 << 20) -> bytes:
        """Il contenuto di un file in memoria (al più `massimo` byte). Per file piccoli da esaminare in flusso."""
        with self.flusso(settore, voce_mft) as f:
            return f.read(massimo)

    # ---- lettura di spazio grezzo per il carving (blkls): mai scritto su disco
    @contextmanager
    def _flusso_comando(self, argomenti: list[str]) -> Iterator:
        """Contesto che dà lo stdout di un comando Sleuth Kit come flusso di byte (`.read(n)`), senza file temporanei.

        Se il comando termina da solo con codice diverso da zero (errore), solleva `ErroreImmagine`.
        Se il chiamante smette di leggere prima della fine (per esempio per un limite di tempo) il
        processo viene terminato e non è un errore.
        """
        p = subprocess.Popen(argomenti, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_AMBIENTE)
        try:
            yield p.stdout
        finally:
            terminato = p.poll() is None
            if terminato:
                p.kill()
            err = p.stderr.read() if p.stderr else b""
            if p.stdout:
                p.stdout.close()
            if p.stderr:
                p.stderr.close()
            codice = p.wait()
            if not terminato and codice != 0:
                raise ErroreImmagine(f"{argomenti[0]} è uscito con {codice}: {err.decode('utf-8', 'replace').strip()[:300]}")

    def flusso_non_allocato(self, settore: int, byte_settore: int = 512) -> "contextmanager":
        """Flusso dei soli blocchi NON allocati del volume (`blkls`), concatenati, in sola lettura.

        blkls emette i cluster liberi uno dopo l'altro: un file cancellato i cui cluster sono ancora
        liberi e contigui si ricompone, altrimenti resta frammentato (limite noto del carving).
        L'offset dentro il flusso NON è l'offset fisico sul disco (i cluster allocati sono saltati):
        per risalire al settore fisico serve `blkcalc`. Nulla viene mai scritto su disco:

            with img.flusso_non_allocato(settore) as f:
                blocco = f.read(1 << 20)

        Su un volume APFS `blkls` non funziona: il flusso è quello dei blocchi liberi del CONTENITORE (condiviso da tutti i
        volumi), cioè bitmap dello spaceman più coda di liberazione (`spazio_libero_apfs`), letti con `img_cat`.
        """
        if isinstance(settore, SettoreApfs):
            spazio, _ = self.spazio_libero_apfs(settore, byte_settore)
            return self._flusso_tratti(int(settore), spazio.tratti_byte(byte_settore))
        return self._flusso_comando(["blkls", "-o", str(settore), self._img])

    @contextmanager
    def _flusso_tratti(self, settore: int, tratti: list[tuple[int, int]]) -> Iterator:
        """Flusso (`.read(n)`) dei tratti di settori `(primo, ultimo)` relativi a `settore`, uno dopo l'altro, con `img_cat`."""
        lettore = _LettoreTratti(self, settore, tratti)
        try:
            yield lettore
        finally:
            lettore.chiudi()

    def flusso_slack(self, settore: int) -> "contextmanager":
        """Flusso dello spazio di slack dei file del volume (`blkls -s`): la coda non usata dell'ultimo cluster di ogni file."""
        _no_apfs(settore, "blkls")
        return self._flusso_comando(["blkls", "-s", "-o", str(settore), self._img])

    def hash_flusso(self, settore: int, voce_mft: str | int) -> RisultatoHash:
        """MD5, SHA-1 e SHA-256 del contenuto letto in flusso, più tipo dalla firma ed entropia del primo MiB."""
        m, s1, s2 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        n = 0
        testa = b""
        p = subprocess.Popen(["icat", *opzioni_fs(settore), self._img, str(voce_mft)], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=_AMBIENTE)
        try:
            while True:
                blocco = p.stdout.read(_BLOCCO)
                if not blocco:
                    break
                if n == 0:
                    testa = blocco
                n += len(blocco)
                m.update(blocco); s1.update(blocco); s2.update(blocco)
            errore = p.stderr.read()
        finally:
            p.stdout.close(); p.stderr.close()
            codice = p.wait()
        if codice != 0:
            raise ErroreImmagine(f"icat {voce_mft}: uscita {codice}: {errore.decode('utf-8', 'replace').strip()[:300]}")
        return RisultatoHash(n, m.hexdigest(), s1.hexdigest(), s2.hexdigest(), testa, tipo_da_firma(testa), entropia(testa))

    # ---- estrazione controllata
    def estrai(self, settore: int, voce_mft: str | int, percorso_volume: str, destinazione: str | os.PathLike,
               collegamento_a: str | None = None) -> dict:
        """Copia un file dell'immagine in `destinazione`, solo se è di un tipo ammesso.

        Il tipo si decide sui primi byte letti dall'immagine, prima di scrivere qualunque
        cosa: se non è ammesso solleva `NonAmmesso` e sul disco non resta nulla.

        Se `collegamento_a` è impostato, la sorgente è un collegamento simbolico: `icat` ne
        darebbe byte inutili (il bersaglio di un fast-symlink sta nell'inode, non nei blocchi),
        quindi si scrive come contenuto il percorso di destinazione del link (categoria
        'collegamento'), che è il dato forense del symlink (es. etc/localtime -> il fuso).
        Per $UsnJrnl:$J i blocchi iniziali a zero (parte sparsa) non vengono scritti:
        il loro numero di byte è in 'scostamento'.
        Restituisce: categoria, dimensione (byte scritti), scostamento, md5, sha1, sha256
        (gli hash sono del flusso completo letto dall'immagine).
        """
        destinazione = Path(destinazione)
        if collegamento_a is not None:
            dati = collegamento_a.encode("utf-8", "surrogatepass")
            destinazione.parent.mkdir(parents=True, exist_ok=True)
            destinazione.write_bytes(dati)
            return {"categoria": "collegamento", "dimensione": len(dati), "scostamento": 0,
                    "md5": hashlib.md5(dati).hexdigest(), "sha1": hashlib.sha1(dati).hexdigest(),
                    "sha256": hashlib.sha256(dati).hexdigest()}
        m, s1, s2 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        p = subprocess.Popen(["icat", *opzioni_fs(settore), self._img, str(voce_mft)], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=_AMBIENTE)
        parziale = destinazione.with_name(destinazione.name + ".parziale")
        scritti = 0
        saltati = 0
        categoria = None
        uscita = None
        try:
            usn = percorso_volume.replace("\\", "/").lstrip("/").lower() == "$extend/$usnjrnl:$j"
            primo = True
            verifica_testo = False
            in_testa = usn
            while True:
                blocco = p.stdout.read(_BLOCCO)
                if not blocco and not primo:
                    break
                if primo:
                    categoria = classifica(percorso_volume, blocco)
                    if categoria is None:
                        p.kill()
                        raise NonAmmesso(f"{percorso_volume}: tipo non ammesso su disco "
                                         f"({tipo_da_firma(blocco) or 'non riconosciuto'}): leggere solo in flusso")
                    destinazione.parent.mkdir(parents=True, exist_ok=True)
                    uscita = open(parziale, "wb")
                    primo = False
                    verifica_testo = ((categoria in _CATEGORIE_TESTO or (categoria == "json" and blocco[:8] != b"mozLz40\x00"))
                                      and b"\x00" not in blocco[:4096]
                                      and blocco[:2] not in (b"\xff\xfe", b"\xfe\xff"))     # UTF-16: non si controlla a blocchi
                    if not blocco:
                        break
                if verifica_testo and not _sembra_testo(blocco):
                    p.kill()
                    raise NonAmmesso(f"{percorso_volume}: oltre il primo blocco il contenuto non è più testo: non copiato")
                m.update(blocco); s1.update(blocco); s2.update(blocco)
                if in_testa:
                    if not any(blocco):
                        saltati += len(blocco)
                        continue
                    in_testa = False
                uscita.write(blocco)
                scritti += len(blocco)
            errore = p.stderr.read()
            codice = p.wait()
            if codice != 0:
                raise ErroreImmagine(f"icat {voce_mft}: uscita {codice}: {errore.decode('utf-8', 'replace').strip()[:300]}")
            uscita.close()
            uscita = None
            os.replace(parziale, destinazione)
        finally:
            if uscita is not None:
                uscita.close()
            if parziale.exists():
                parziale.unlink()
            p.stdout.close(); p.stderr.close()
            if p.poll() is None:
                p.kill()
            p.wait()
        return {"categoria": categoria, "dimensione": scritti, "scostamento": saltati,
                "md5": m.hexdigest(), "sha1": s1.hexdigest(), "sha256": s2.hexdigest()}

    # ---- copie shadow
    def copie_shadow(self, settore: int, byte_settore: int = 512) -> list[dict]:
        """Rileva ed elenca le copie shadow (VSS) di un volume NTFS leggendo intestazione e catalogo.

        Restituisce, dalla più vecchia: numero, identificativo (GUID della copia), creata_utc.
        Lista vuota se il volume non ha copie. Per ora le copie si elencano soltanto:
        leggerne i file richiede una libreria (libvshadow) e non è ancora previsto.
        """
        def leggi(scost: int, quanti: int) -> bytes:
            primo = settore + scost // byte_settore
            ultimo = settore + (scost + quanti - 1) // byte_settore
            dati = _esegui(["img_cat", "-s", str(primo), "-e", str(ultimo), self._img], dati=True, tempo_max=120)
            inizio = scost % byte_settore
            return bytes(dati[inizio:inizio + quanti])

        firma = bytes.fromhex("6b87083876c1484eb7ae04046e6cc752")
        testa = leggi(0x1E00, 512)
        if testa[:16] != firma:
            return []
        catalogo = struct.unpack_from("<Q", testa, 48)[0]
        copie = []
        visti = set()
        while catalogo and catalogo not in visti and len(visti) < 4096:
            visti.add(catalogo)
            blocco = leggi(catalogo, 16384)
            if blocco[:16] != firma:
                break
            for i in range(128, 16384, 128):
                if struct.unpack_from("<Q", blocco, i)[0] == 2:
                    guid = blocco[i + 16:i + 32]
                    creata = tempo.da_filetime(blocco[i + 48:i + 56])
                    copie.append({"identificativo": _guid(guid), "creata_utc": creata.iso if creata else None,
                                  "_us": creata.us if creata else 0})
            catalogo = struct.unpack_from("<Q", blocco, 40)[0]
        copie.sort(key=lambda c: c["_us"])
        for n, c in enumerate(copie, 1):
            c["numero"] = n
            del c["_us"]
        return copie


def _guid(b: bytes) -> str:
    a, b2, c = struct.unpack_from("<IHH", b)
    return f"{a:08x}-{b2:04x}-{c:04x}-{b[8:10].hex()}-{b[10:16].hex()}"


# --------------------------------------------------------------------------- bodyfile

def voci_da_bodyfile(percorso: str | os.PathLike, apfs: bool = False) -> Iterator[dict]:
    """Legge un bodyfile di Sleuth Kit (fls -r -m) e dà un dizionario per voce, pronto per `sorgente`.

    Le righe "($FILE_NAME)" non diventano voci: le loro quattro date finiscono nelle
    colonne fn_* della voce con lo stesso percorso e la stessa voce MFT.
    Il prefisso del punto di montaggio ('/', 'C:/') viene tolto dal percorso.
    Date: secondi interi (è ciò che dà fls); la frazione di secondo sta solo in $MFT (su APFS in `istat`).
    `apfs=True`: volume APFS, dove ':' è un carattere normale del nome (non un flusso alternativo) e le date
    $FILE_NAME non esistono.
    Chiavi: tipo, percorso, voce, voce_mft, dimensione, cancellato, orfano, le quattro
    date $STANDARD_INFORMATION e le quattro $FILE_NAME.
    """
    iso = tempo.epoch_a_iso_secondi
    cache: dict[int, str | None] = {}

    def data(testo: str) -> str | None:
        try:
            n = int(testo)
        except ValueError:
            return None
        if n not in cache:
            if len(cache) > 500000:
                cache.clear()
            cache[n] = iso(n)
        return cache[n]

    def righe():
        with open(percorso, "r", encoding="utf-8", errors="replace", newline="\n") as f:
            for riga in f:
                c = riga.rstrip("\n").split("|")
                if len(c) < 11:
                    continue
                if len(c) > 11:                      # nome con '|' dentro
                    c = [c[0], "|".join(c[1:len(c) - 9])] + c[len(c) - 9:]
                yield c

    def pulisci(nome: str) -> tuple[str, int, bool]:
        cancellato = 0
        if nome.endswith(" (deleted-realloc)"):
            nome, cancellato = nome[:-18], 2
        elif nome.endswith(" (deleted)"):
            nome, cancellato = nome[:-10], 1
        fn = nome.endswith(" ($FILE_NAME)")
        if fn:
            nome = nome[:-13]
        if re.match(r"^[A-Za-z]:/", nome):
            nome = nome[3:]
        return nome.lstrip("/"), cancellato, fn

    date_fn: dict[tuple[str, str], tuple] = {}
    for c in righe():
        nome, _canc, fn = pulisci(c[1])
        if fn:
            voce = c[2].split("-", 1)[0]
            date_fn[(voce, nome)] = (data(c[10]), data(c[8]), data(c[7]), data(c[9]))
    for c in righe():
        raw = c[1]
        modo = c[3]
        collegamento = None
        if modo.split("/", 1)[0] == "l" and " -> " in raw:   # collegamento simbolico: "link -> bersaglio"
            raw, bersaglio = raw.split(" -> ", 1)
            for suff in (" (deleted-realloc)", " (deleted)"):
                if bersaglio.endswith(suff):
                    bersaglio = bersaglio[:-len(suff)]
            collegamento = bersaglio or None
        nome, cancellato, fn = pulisci(raw)
        if fn or not nome:
            continue
        voce_mft = c[2]
        voce_testo = voce_mft.split("-", 1)[0]
        base = nome
        ultimo = nome.rsplit("/", 1)[-1]
        ads = ":" in ultimo and not apfs
        if ads:
            base = nome[:len(nome) - len(ultimo)] + ultimo.split(":", 1)[0]
        modo = c[3]
        if modo[:1] in ("d", "V") or modo[2:3] in ("d", "V"):
            tipo = "cartella"
        elif ads:
            tipo = "ads"
        else:
            tipo = "file"
        fnd = date_fn.get((voce_testo, base), (None, None, None, None))
        try:
            dimensione = int(c[6])
        except ValueError:
            dimensione = None
        yield {
            "tipo": tipo, "percorso": nome, "voce": int(voce_testo) if voce_testo.isdigit() else None,
            "voce_mft": voce_mft, "dimensione": dimensione, "cancellato": cancellato,
            "orfano": int(nome.startswith("$OrphanFiles/")), "collegamento_a": collegamento,
            "accesso_utc": data(c[7]), "modificato_utc": data(c[8]), "mft_modificato_utc": data(c[9]), "creato_utc": data(c[10]),
            "fn_creato_utc": fnd[0], "fn_modificato_utc": fnd[1], "fn_accesso_utc": fnd[2], "fn_mft_modificato_utc": fnd[3],
        }
