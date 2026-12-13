"""Attribuzione dei riscontri del carving: a chi appartiene il blocco in cui è stato trovato un file.

Il carving (`recupero-da-flusso`) trova file nei flussi di `blkls` (spazio non allocato) e `blkls -s` (slack) e registra
l'offset **dentro il flusso**. Questo modulo riporta quell'offset al volume e dice di chi è il blocco:

    offset nel flusso  ->  indice di blocco nel flusso  ->  blocco del volume   (`blkcalc -u` / `-s`)
    blocco del volume  ->  stato                                                (`blkstat`: allocato o no)
    blocco del volume  ->  inode che lo possiede                                (`ifind -d`)
    inode              ->  percorso del file                                    (`ffind`)

Due modi di trovare il proprietario, scelti da `attribuisci(modo=...)`:

  - `strumenti`: un `blkstat`, un `ifind -d` e un `ffind` per ogni blocco distinto. Va bene per pochi riscontri;
    su un NTFS grande ogni `ifind -d` percorre la MFT, quindi migliaia di riscontri costano ore.
  - `mappa`: UN solo `fiwalk -x` (lo stesso strumento del parser dei cifrati) percorre il volume e dà, per ogni file,
    inode, nome e porzioni (`byte_run`); si tengono solo le porzioni che toccano i blocchi cercati (memoria costante).
    Costa una passata sul volume ma non cresce con il numero dei riscontri. Lo stato del blocco in questo modo non è
    letto da `blkstat` ma dedotto dal flusso (blocchi di `blkls` = non allocati; di `blkls -s` = ultimo blocco di un file).

`auto` usa `strumenti` fino a `SOGLIA_MAPPA` blocchi distinti, poi `mappa` (se `fiwalk` c'è). Il tetto `massimo` limita
i blocchi distinti attribuiti in una chiamata: gli altri restano senza attribuzione (e il chiamante lo dichiara).

Non scrive nulla su disco e non legge contenuto di file: solo numeri di blocco e nomi. Se uno strumento manca o
fallisce il risultato per quel blocco è `None` (nessuna eccezione): l'attribuzione è un'aggiunta, non deve fermare il carving.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from bisect import bisect_left, bisect_right
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

_AMBIENTE = dict(os.environ, TZ="UTC", LC_ALL="C")
NS_DFXML = "{http://www.forensicswiki.org/wiki/Category:Digital_Forensics_XML}"
SOGLIA_MAPPA = 30                  # sopra questo numero di blocchi distinti `auto` sceglie la mappa di fiwalk
MASSIMO_PREDEFINITO = 20000
FLUSSI = ("non-allocato", "slack")  # i flussi attribuibili: gli altri sono già file (pagefile.sys...)

# nomi dei campi aggiunti agli hit di carving (campi nostri, fuori dall'impronta)
CAMPI = ("Blocco Volume", "Stato Blocco", "Attribuzione", "Inode Proprietario", "File Proprietario", "Metodo Attribuzione",
         "Xid Liberazione")

CLASSE_LIBERO = "spazio libero"
CLASSE_RESIDUO = "residuo di file cancellato"
CLASSE_SLACK = "slack di file"
CLASSE_SLACK_ORFANO = "slack senza proprietario noto"
CLASSE_ALLOCATO = "blocco allocato a file"
CLASSE_LIBERATO_DI_RECENTE = "liberato di recente (coda di liberazione APFS)"


@dataclass
class Esito:
    """L'attribuzione di un riscontro. `stato` è 'allocato' o 'non allocato' (None se non determinabile)."""
    blocco: int
    stato: str | None = None
    inode: int | None = None
    percorso: str | None = None
    cancellato: bool = False          # il proprietario trovato è un nome non allocato (file cancellato)
    classe: str = ""
    metodo: str = ""
    xid: int | None = None            # APFS: transazione che ha liberato il blocco (coda di liberazione)

    def valori(self) -> dict:
        """I valori da passare a `es.hit` (le chiavi sono quelle di `CAMPI`)."""
        v = {"Blocco Volume": self.blocco, "Stato Blocco": self.stato, "Attribuzione": self.classe,
             "Inode Proprietario": self.inode, "File Proprietario": self.percorso, "Metodo Attribuzione": self.metodo,
             "Xid Liberazione": self.xid}
        return {k: x for k, x in v.items() if x is not None}


@dataclass
class Resoconto:
    """Che cosa è successo in una chiamata di `attribuisci`: per il riepilogo del parser."""
    richieste: int = 0
    distinti: int = 0
    attribuiti: int = 0               # riscontri con almeno il blocco del volume
    con_proprietario: int = 0
    saltati: int = 0                  # riscontri oltre il tetto `massimo`
    metodo: str = ""
    avvisi: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- esecuzione degli strumenti

def _esegui(argomenti: list[str], tempo_max: float = 600) -> str | None:
    """Stdout di un comando, o None se manca, fallisce o scade (mai un'eccezione)."""
    try:
        r = subprocess.run(argomenti, capture_output=True, env=_AMBIENTE, timeout=tempo_max)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.decode("utf-8", "replace")


def dimensione_blocco(immagine: str, settore: int) -> int | None:
    """Dimensione dell'unità di allocazione (blocco ext, cluster NTFS/FAT) da `fsstat`; None se non si legge."""
    t = _esegui(["fsstat", "-o", str(settore), str(immagine)], 300)
    return leggi_dimensione_blocco(t or "")


def leggi_dimensione_blocco(testo: str) -> int | None:
    m = re.search(r"^(?:Block|Cluster) Size:[ \t]*(\d+)", testo, re.MULTILINE)
    return int(m.group(1)) if m and int(m.group(1)) > 0 else None


# --------------------------------------------------------------------------- lettura delle uscite (funzioni pure)

def leggi_blkcalc(testo: str | None) -> int | None:
    """Il blocco del volume dall'uscita di `blkcalc` (un numero, eventualmente con testo intorno)."""
    if not testo:
        return None
    m = re.search(r"^\s*(\d+)\s*$", testo, re.MULTILINE)
    return int(m.group(1)) if m else None


def leggi_blkstat(testo: str | None) -> str | None:
    """'allocato' o 'non allocato' dall'uscita di `blkstat`."""
    if not testo:
        return None
    if re.search(r"^\s*Not Allocated\s*$", testo, re.MULTILINE | re.IGNORECASE):
        return "non allocato"
    if re.search(r"^\s*Allocated\s*$", testo, re.MULTILINE | re.IGNORECASE):
        return "allocato"
    return None


def leggi_ifind(testo: str | None) -> tuple[int, str] | None:
    """(numero di inode, indirizzo completo per ffind) dall'uscita di `ifind -d`; None se 'Inode not found'.
    Su NTFS l'indirizzo è `voce-tipo-id` (es. 1234-128-1), su ext un numero."""
    if not testo:
        return None
    m = re.search(r"^\s*((\d+)(?:-\d+-\d+)?)\s*$", testo, re.MULTILINE)
    return (int(m.group(2)), m.group(1)) if m else None


def leggi_ffind(testo: str | None) -> tuple[str, bool] | None:
    """(percorso, cancellato) dall'uscita di `ffind -a`: la prima riga con un nome allocato, altrimenti la prima cancellata.
    Un nome cancellato è marcato da `* ` davanti o da `(deleted)` in fondo."""
    if not testo:
        return None
    primo_cancellato = None
    for riga in testo.splitlines():
        r = riga.strip()
        if not r or r.lower().startswith("file name not found"):
            continue
        canc = False
        if r.startswith("*"):
            canc, r = True, r[1:].strip()
        m = re.match(r"^(.*?)\s*\((?:deleted|realloc)[^)]*\)$", r)
        if m:
            canc, r = True, m.group(1)
        r = r.lstrip("/")                            # come `sorgente.percorso`: dalla radice del volume, senza barra iniziale
        if not r:
            continue
        if not canc:
            return r, False
        if primo_cancellato is None:
            primo_cancellato = r
    return (primo_cancellato, True) if primo_cancellato else None


# --------------------------------------------------------------------------- i singoli passi

def blocco_del_volume(immagine: str, settore: int, flusso: str, indice: int) -> int | None:
    """Blocco del volume che corrisponde al blocco `indice` del flusso `non-allocato` (blkcalc -u) o `slack` (blkcalc -s)."""
    opzione = "-u" if flusso == "non-allocato" else "-s"
    return leggi_blkcalc(_esegui(["blkcalc", opzione, str(indice), "-o", str(settore), str(immagine)]))


def stato_del_blocco(immagine: str, settore: int, blocco: int) -> str | None:
    return leggi_blkstat(_esegui(["blkstat", "-o", str(settore), str(immagine), str(blocco)]))


def proprietario_con_strumenti(immagine: str, settore: int, blocco: int) -> tuple[int, str | None, bool] | None:
    """(inode, percorso, cancellato) del file che possiede il blocco, con `ifind -d` e `ffind`; None se nessuno."""
    i = leggi_ifind(_esegui(["ifind", "-d", str(blocco), "-o", str(settore), str(immagine)]))
    if i is None:
        return None
    n = leggi_ffind(_esegui(["ffind", "-a", "-o", str(settore), str(immagine), i[1]]))
    return (i[0], n[0] if n else None, bool(n and n[1]))


# --------------------------------------------------------------------------- mappa blocchi -> file (un solo fiwalk)

def mappa_da_dfxml(flusso, volume: int, blocchi: list[int], dim_blocco: int) -> dict[int, tuple[int, str, bool]]:
    """Legge un DFXML di `fiwalk -x` (file o flusso di byte) e restituisce blocco -> (inode, nome, cancellato) solo per i
    `blocchi` cercati (ordinati). `volume` è l'offset in byte del volume nell'immagine: si guardano i soli `<volume>` con
    quell'offset. Un nome allocato batte uno cancellato; tra pari vale il primo. Le voci `.` e `..` si ignorano."""
    mappa: dict[int, tuple[int, str, bool]] = {}
    if not blocchi:
        return mappa
    corrente = None
    try:
        for ev, el in ET.iterparse(flusso, events=("start", "end")):
            if ev == "start":
                if el.tag == NS_DFXML + "volume":
                    corrente = int(el.get("offset", "-1"))
                continue
            if el.tag == NS_DFXML + "volume":
                corrente = None
            elif el.tag == NS_DFXML + "fileobject":
                try:
                    if corrente == volume:
                        _registra(el, volume, blocchi, dim_blocco, mappa)
                finally:
                    el.clear()
    except (ET.ParseError, OSError, ValueError):
        pass                                        # elenco troncato: i blocchi non risolti restano senza proprietario
    return mappa


def _registra(el, volume: int, blocchi: list[int], dim: int, mappa: dict) -> None:
    ino = el.find(NS_DFXML + "inode")
    nome = el.findtext(NS_DFXML + "filename") or ""
    if ino is None or not (ino.text or "").isdigit() or nome.endswith(("/.", "/..")) or nome in (".", ".."):
        return
    cancellato = el.findtext(NS_DFXML + "alloc") == "0" or el.findtext(NS_DFXML + "unalloc") == "1"
    for br in el.iter(NS_DFXML + "byte_run"):
        a = br.attrib
        try:
            lung = int(a.get("len", 0))
            if "fs_offset" in a:
                inizio = int(a["fs_offset"])
            elif "img_offset" in a:
                inizio = int(a["img_offset"]) - volume
            else:
                continue                            # dato residente o sparso: nessun blocco
        except ValueError:
            continue
        if lung <= 0 or inizio < 0:
            continue
        primo, ultimo = inizio // dim, (inizio + lung - 1) // dim
        for b in blocchi[bisect_left(blocchi, primo):bisect_right(blocchi, ultimo)]:
            vecchio = mappa.get(b)
            if vecchio is None or (vecchio[2] and not cancellato):
                mappa[b] = (int(ino.text), nome, cancellato)


def _apri_fiwalk(immagine: str):
    exe = shutil.which("fiwalk")
    if not exe:
        return None
    return subprocess.Popen([exe, "-z", "-x", str(immagine)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_AMBIENTE)


def mappa_proprietari(immagine: str, settore: int, blocchi: list[int], dim_blocco: int,
                      byte_settore: int = 512) -> dict[int, tuple[int, str, bool]] | None:
    """blocco -> (inode, nome, cancellato) con un solo `fiwalk -x`; None se `fiwalk` non c'è."""
    p = _apri_fiwalk(immagine)
    if p is None:
        return None
    try:
        return mappa_da_dfxml(p.stdout, settore * byte_settore, sorted(set(blocchi)), dim_blocco)
    finally:
        p.kill()
        p.stdout.close()
        p.wait()


# --------------------------------------------------------------------------- classificazione e funzione principale

def classifica(flusso: str, stato: str | None, proprietario: tuple | None) -> str:
    if flusso == "slack":
        return CLASSE_SLACK if proprietario else CLASSE_SLACK_ORFANO
    if stato == "allocato":
        return CLASSE_ALLOCATO
    return CLASSE_RESIDUO if proprietario else CLASSE_LIBERO


def attribuisci(immagine: str, settore: int, richieste: list[tuple[str, int]], modo: str = "auto",
                massimo: int = MASSIMO_PREDEFINITO, processi: int = 8, soglia: int = SOGLIA_MAPPA,
                byte_settore: int = 512) -> tuple[list[Esito | None], Resoconto]:
    """Attribuisce i riscontri `richieste` = [(flusso, offset nel flusso)], con `flusso` in `FLUSSI`.

    Restituisce un `Esito` per ciascuno (o None dove non si è potuto) e un `Resoconto`. `modo`: auto | strumenti | mappa.
    I riscontri nello stesso blocco condividono una sola interrogazione. Oltre `massimo` blocchi distinti il resto resta None."""
    rep = Resoconto(richieste=len(richieste))
    esiti: list[Esito | None] = [None] * len(richieste)
    if not richieste:
        return esiti, rep
    dim = dimensione_blocco(immagine, settore)
    if dim is None:
        rep.avvisi.append("dimensione del blocco non letta da fsstat: attribuzione omessa")
        return esiti, rep
    distinti: dict[tuple[str, int], None] = {}
    for fl, off in richieste:
        distinti.setdefault((fl, off // dim), None)
    scelti = list(distinti)[:max(0, massimo)]
    rep.distinti = len(scelti)
    chiavi_ok = set(scelti)
    rep.saltati = sum(1 for fl, off in richieste if (fl, off // dim) not in chiavi_ok)
    if rep.saltati:
        rep.avvisi.append(f"{rep.saltati} riscontri oltre il tetto di {massimo} blocchi distinti: senza attribuzione")
    if not scelti:
        return esiti, rep

    with ThreadPoolExecutor(max_workers=max(1, processi)) as g:
        volume = dict(zip(scelti, g.map(lambda k: blocco_del_volume(immagine, settore, k[0], k[1]), scelti)))
    blocchi = sorted({b for b in volume.values() if b is not None})
    if len(blocchi) < len(scelti):
        rep.avvisi.append(f"{len(scelti) - len(blocchi)} blocchi del flusso non convertiti da blkcalc")

    mappa = None
    metodo = modo
    if modo == "auto":
        metodo = "mappa" if len(blocchi) > soglia else "strumenti"
    if metodo == "mappa":
        mappa = mappa_proprietari(immagine, settore, blocchi, dim, byte_settore)
        if mappa is None:
            rep.avvisi.append("fiwalk non disponibile: si usano ifind/ffind")
            metodo = "strumenti"
    rep.metodo = metodo

    stati: dict[int, str | None] = {}
    prop: dict[int, tuple | None] = {}
    if metodo == "strumenti":
        with ThreadPoolExecutor(max_workers=max(1, processi)) as g:
            for b, s in zip(blocchi, g.map(lambda b: stato_del_blocco(immagine, settore, b), blocchi)):
                stati[b] = s
            for b, p in zip(blocchi, g.map(lambda b: proprietario_con_strumenti(immagine, settore, b), blocchi)):
                prop[b] = p
    else:
        prop = {b: mappa.get(b) for b in blocchi}

    per_chiave: dict[tuple[str, int], Esito | None] = {}
    for k in scelti:
        b = volume[k]
        if b is None:
            per_chiave[k] = None
            continue
        stato = stati.get(b) if metodo == "strumenti" else ("allocato" if k[0] == "slack" else "non allocato")
        p = prop.get(b)
        per_chiave[k] = Esito(b, stato, p[0] if p else None, p[1] if p else None, bool(p and p[2]),
                              classifica(k[0], stato, p), metodo)
    for i, (fl, off) in enumerate(richieste):
        e = per_chiave.get((fl, off // dim))
        esiti[i] = e
        if e is not None:
            rep.attribuiti += 1
            rep.con_proprietario += e.inode is not None
    return esiti, rep


# --------------------------------------------------------------------------- APFS (contenitore)

def attribuisci_apfs(spazio, offset_nel_flusso: list[int]) -> tuple[list[Esito | None], Resoconto]:
    """Attribuisce i riscontri del flusso dello spazio libero di un contenitore APFS (`apfs_spazio.SpazioLibero`).

    Nessuno strumento da lanciare: l'offset nel flusso è riportato al blocco del CONTENITORE dalla tabella degli intervalli.
    `Blocco Volume` è il blocco del contenitore (APFS non ha blocchi per volume: lo spazio è condiviso). Due origini:
      - bitmap dello spaceman: `spazio libero` (di nessuno), stato `non allocato`;
      - coda di liberazione: `liberato di recente (coda di liberazione APFS)` con l'xid della transazione che ha liberato il
        blocco, stato `in coda di liberazione` (ancora marcato allocato nel bitmap).
    APFS non conserva nel blocco libero il proprietario precedente: nessun inode, nessun nome (l'eventuale file d'origine si
    cerca per hash tra le istantanee e il volume vivo)."""
    rep = Resoconto(richieste=len(offset_nel_flusso), metodo="spaceman")
    esiti: list[Esito | None] = []
    for off in offset_nel_flusso:
        p = spazio.posizione(off)
        if p is None:
            esiti.append(None)
            continue
        blocco, intervallo = p
        rep.attribuiti += 1
        if intervallo.origine == "coda":
            esiti.append(Esito(blocco, "in coda di liberazione", classe=CLASSE_LIBERATO_DI_RECENTE,
                               metodo="coda di liberazione dello spaceman", xid=intervallo.xid))
        else:
            esiti.append(Esito(blocco, "non allocato", classe=CLASSE_LIBERO, metodo="bitmap dello spaceman"))
    rep.distinti = len({e.blocco for e in esiti if e})
    return esiti, rep
