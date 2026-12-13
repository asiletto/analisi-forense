"""flusso — l'ossatura dei parser che lavorano IN FLUSSO dall'immagine (documenti, media, file cifrati).

Non è un parser: è il codice che `documenti.py`, `media.py` e `cifrati.py` hanno in comune (parser con
`flusso = true` in parser.toml). Sta in `lib/` insieme agli altri moduli di supporto condivisi.

Perché esiste. I documenti, le immagini, i video, gli archivi non si possono copiare su disco
(`lib/CONTRATTO-PARSER.md`, § 3: un antivirus blocca i file ostili e il loro contenuto è un rischio).
Questi parser quindi non ricevono `--ingresso` da `estratti/`: scelgono i file nella tabella
`sorgente` e li leggono dall'immagine con `icat`, in memoria. Il contenuto passa da un pipe a
un oggetto `Lettore` che lo consegna al codice di analisi e intanto calcola MD5, SHA-1 e
SHA-256 di tutto ciò che passa. Nulla viene scritto su disco: nel database vanno metadati,
hash, tipo rilevato, dimensioni e (solo per i documenti, disattivabile) un estratto di testo.

Contenuto di questo modulo:
  Lettore          lettura in avanti di un file dell'immagine con hash incorporato
  Cfb              lettore minimo di contenitori OLE (documenti Office 97-2003, Thumbs.db...)
  proprieta_ole    decodifica dei "property set" (SummaryInformation e simili)
  xml_sicuro       ElementTree senza DTD né entità (nessuna entità esterna, nessun attacco "billion laughs")
  nel_perimetro    l'ambito predefinito (cartelle utente, radici, pubbliche, Cestino, cancellati)
  principale       riga di comando, esecuzione registrata, thread, ripresa, riepilogo JSON
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import archivio        # noqa: E402
import casodb          # noqa: E402
import immagine        # noqa: E402
import parser_comune   # noqa: E402
import tempo           # noqa: E402

_BLOCCO = 1 << 20
_AMBIENTE = dict(os.environ, TZ="UTC", LC_ALL="C")
FIRMA_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


# --------------------------------------------------------------------------- lettura in flusso

@dataclass
class Impronte:
    """Ciò che il Lettore ha visto passare: tutto il file, se è stato letto fino in fondo."""
    dimensione: int
    md5: str
    sha1: str
    sha256: str
    entropia: float | None          # bit per byte sul primo MiB
    tipo_firma: str | None          # tipo dai primi byte (tabella di immagine.tipo_da_firma)
    completo: bool = True


class Lettore:
    """Un file dell'immagine letto in avanti, in memoria, con gli hash calcolati su ciò che passa.

        with Lettore(img, settore, "123-128-1") as f:
            testa = f.leggi(65536)        # al più n byte (meno solo a fine file)
            f.salta(1_000_000)            # va avanti senza tenere nulla
            impronte = f.termina()        # legge il resto solo per gli hash; verifica l'uscita di icat

    `f.pos` è la posizione corrente. Non si torna indietro: chi ha bisogno di un punto già
    passato lo deve aver tenuto (di solito basta leggere tutto il file in memoria, entro un limite).
    """

    def __init__(self, percorso_immagine: str, settore: int, voce_mft: str | int):
        self._voce = voce_mft
        self._p = subprocess.Popen(["icat", *immagine.opzioni_fs(settore), str(percorso_immagine), str(voce_mft)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_AMBIENTE)
        self._stato()

    def _stato(self) -> None:
        import hashlib
        self._h = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
        self.pos = 0
        self._testa = bytearray()
        self._fine = False

    def _grezzo(self, n: int) -> bytes:
        """Al più `n` byte dalla sorgente (vuoto a fine file). Le sottoclassi cambiano la sorgente, non la logica."""
        return self._p.stdout.read(n)

    def _esito(self) -> tuple[int, bytes]:
        """(codice di uscita, messaggio d'errore) della sorgente, a lettura finita."""
        errore = self._p.stderr.read()
        return self._p.wait(), errore

    def __enter__(self) -> "Lettore":
        return self

    def __exit__(self, *_exc) -> None:
        self.chiudi()

    def _vede(self, b: bytes | bytearray) -> None:
        for h in self._h:
            h.update(b)
        self.pos += len(b)
        if len(self._testa) < _BLOCCO:
            self._testa += b[:_BLOCCO - len(self._testa)]

    def leggi(self, n: int) -> bytes:
        """Al più `n` byte dalla posizione corrente; meno solo se il file finisce."""
        buf = bytearray()
        while len(buf) < n and not self._fine:
            b = self._grezzo(min(n - len(buf), _BLOCCO))
            if not b:
                self._fine = True
                break
            buf += b
        self._vede(buf)
        return bytes(buf)

    def salta(self, n: int) -> int:
        """Scarta `n` byte (gli hash li vedono comunque). Restituisce quanti ne ha saltati."""
        fatti = 0
        while fatti < n and not self._fine:
            b = self._grezzo(min(n - fatti, _BLOCCO))
            if not b:
                self._fine = True
                break
            self._vede(b)
            fatti += len(b)
        return fatti

    def termina(self) -> Impronte:
        """Legge il resto del file (solo per gli hash), attende icat e restituisce le impronte."""
        while not self._fine:
            b = self._grezzo(_BLOCCO)
            if not b:
                self._fine = True
                break
            self._vede(b)
        codice, errore = self._esito()
        if codice != 0:
            raise immagine.ErroreImmagine(f"icat {self._voce}: uscita {codice}: {errore.decode('utf-8', 'replace').strip()[:300]}")
        testa = bytes(self._testa)
        return Impronte(self.pos, self._h[0].hexdigest(), self._h[1].hexdigest(), self._h[2].hexdigest(),
                        immagine.entropia(testa), immagine.tipo_da_firma(testa))

    def testa(self) -> bytes:
        """I primi byte già visti (fino a 1 MiB)."""
        return bytes(self._testa)

    def entropia_testa(self) -> float | None:
        return immagine.entropia(bytes(self._testa))

    def chiudi(self) -> None:
        if self._p.poll() is None:
            self._p.kill()
        for s in (self._p.stdout, self._p.stderr):
            try:
                s.close()
            except OSError:
                pass
        self._p.wait()


# --------------------------------------------------------------------------- file ext cancellati: lettura dalla mappa dei blocchi

ATTRIBUTO_BLOCCHI = "blocchi_ext"       # attributo di `sorgente` scritto da `file-cancellati-ext`
MAX_TRATTI_MAPPA = 20000                # oltre, la mappa non si registra (l'attributo resterebbe enorme)


def serializza_mappa(dimensione_blocco: int, byte_settore: int, dimensione: int, tratti) -> str | None:
    """La mappa dei blocchi di un file ext recuperato, come testo JSON per l'attributo `blocchi_ext`.

    `tratti` sono oggetti con `logico`, `fisico`, `n`, `init` (blocchi del file system: `ext_cancellati.Tratto`).
    Solo la geometria del file (estensioni `inizio+lunghezza`, dimensione): mai il contenuto. None se non serve o
    non è registrabile (nessun tratto, troppi tratti, dimensione nulla).
    """
    tratti = list(tratti)
    if not tratti or not dimensione or dimensione <= 0 or len(tratti) > MAX_TRATTI_MAPPA:
        return None
    return json.dumps({"v": 1, "bs": dimensione_blocco, "bsett": byte_settore, "dim": dimensione,
                       "t": [[t.logico, t.fisico, t.n, 1 if t.init else 0] for t in tratti]}, separators=(",", ":"))


def leggi_mappa(testo: str | None) -> dict | None:
    """Interpreta l'attributo `blocchi_ext`; None se manca o non è coerente (tratti ordinati, senza sovrapposizioni)."""
    if not testo:
        return None
    try:
        m = json.loads(testo)
        bs, bsett, dim, tratti = int(m["bs"]), int(m["bsett"]), int(m["dim"]), m["t"]
        if bs <= 0 or bsett <= 0 or bs % bsett or dim <= 0 or not tratti:
            return None
        fine = 0
        for logico, fisico, n, init in tratti:
            if logico * bs < fine or fisico < 0 or n <= 0:
                return None
            fine = (logico + n) * bs
        return {"bs": bs, "bsett": bsett, "dim": dim, "t": [tuple(int(x) for x in t) for t in tratti]}
    except (ValueError, KeyError, TypeError):
        return None


def carica_mappa(caso, sorgente_id: int) -> dict | None:
    """La mappa dei blocchi registrata per una sorgente (solo thread principale: legge il database)."""
    return leggi_mappa(caso.attributo(sorgente_id, ATTRIBUTO_BLOCCHI))


class _FlussoBlocchi:
    """I byte di un file ext dalla sua mappa dei blocchi: `img_cat` per ogni tratto, zeri per i buchi.

    Il contenuto passa da un pipe, in memoria. Il file finisce a `dim` byte (l'ultimo blocco si taglia).
    """

    def __init__(self, percorso_immagine: str, settore: int, mappa: dict):
        self._img = str(percorso_immagine)
        self._settore = settore
        self._spb = mappa["bs"] // mappa["bsett"]
        self._bsett = mappa["bsett"]
        self._pezzi = self._segmenti(mappa)
        self._corrente = None              # ("zeri", rimasti) | ("img", processo, rimasti)

    @staticmethod
    def _segmenti(mappa: dict):
        bs, dim = mappa["bs"], mappa["dim"]
        emesso = coperto = 0
        for logico, fisico, n, init in mappa["t"]:
            if emesso >= dim:
                return
            salto = logico * bs - coperto
            if salto > 0:
                k = min(salto, dim - emesso)
                yield ("zeri", k)
                emesso += k
                if emesso >= dim:
                    return
            k = min(n * bs, dim - emesso)
            yield ("img", fisico, k) if init else ("zeri", k)
            emesso += k
            coperto = (logico + n) * bs
        if emesso < dim:
            yield ("zeri", dim - emesso)

    def _prossimo(self) -> bool:
        for pezzo in self._pezzi:
            if pezzo[0] == "zeri":
                self._corrente = ["zeri", None, pezzo[1]]
            else:
                primo = self._settore + pezzo[1] * self._spb
                ultimo = primo + -(-pezzo[2] // self._bsett) - 1
                inizio = ["-s", str(primo)] if primo else []          # img_cat rifiuta "-s 0"
                p = subprocess.Popen(["img_cat", *inizio, "-e", str(ultimo), self._img],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_AMBIENTE)
                self._corrente = ["img", p, pezzo[2]]
            return True
        self._corrente = None
        return False

    @staticmethod
    def _chiudi_pezzo(pezzo, completo: bool) -> None:
        _t, p, _r = pezzo
        if p is None:
            return
        if not completo and p.poll() is None:
            p.kill()
        errore = p.stderr.read()
        p.stdout.close()
        p.stderr.close()
        codice = p.wait()
        if completo and codice != 0:
            raise immagine.ErroreImmagine(f"img_cat: uscita {codice}: {errore.decode('utf-8', 'replace').strip()[:300]}")

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        while True:
            if self._corrente is None and not self._prossimo():
                return b""
            tipo, p, rimasti = self._corrente
            k = min(n, rimasti)
            b = bytes(k) if tipo == "zeri" else p.stdout.read(k)
            if tipo == "img" and not b:
                pezzo, self._corrente = self._corrente, None
                self._chiudi_pezzo(pezzo, completo=False)
                raise immagine.ErroreImmagine("img_cat: lettura interrotta prima della fine del tratto")
            self._corrente[2] -= len(b)
            if self._corrente[2] <= 0:
                pezzo, self._corrente = self._corrente, None      # prima di chiudere: se la chiusura fallisce, non si richiude
                self._chiudi_pezzo(pezzo, completo=True)
            return b

    def chiudi(self) -> None:
        pezzo, self._corrente = self._corrente, None
        if pezzo is not None:
            self._chiudi_pezzo(pezzo, completo=False)
        self._pezzi = iter(())


class LettoreBlocchi(Lettore):
    """Come `Lettore`, ma per un file ext cancellato: legge dalla MAPPA DEI BLOCCHI (`img_cat` per ogni tratto,
    zeri per i buchi) invece che con `icat` per inode, che su un inode ext cancellato dà zero byte. Stessa
    interfaccia e stessi hash; in memoria, nulla su disco. `settore` è l'inizio della partizione.
    """

    def __init__(self, percorso_immagine: str, settore: int, mappa: dict, voce: str | int = "?"):
        self._voce = voce
        self._p = None
        self._src = _FlussoBlocchi(percorso_immagine, settore, mappa)
        self._stato()

    def _grezzo(self, n: int) -> bytes:
        return self._src.read(n)

    def _esito(self) -> tuple[int, bytes]:
        return 0, b""                   # gli errori di img_cat sono eccezioni sollevate in lettura

    def chiudi(self) -> None:
        self._src.chiudi()


# --------------------------------------------------------------------------- lettura di un membro di archivio (in memoria)

class LettoreMemoria:
    """Un lettore con la stessa interfaccia di `Lettore`, ma che legge da byte già in memoria.

    Serve per i MEMBRI DI ARCHIVIO: il contenuto non sta in un inode del file system (icat non lo può
    leggere), ma è stato estratto in memoria dal contenitore (`apri_lettore`). I byte sono già tutti qui;
    gli hash si calcolano su ciò che il chiamante consuma, esattamente come `Lettore`, così `lavora` e
    `scrivi` dei parser a valle funzionano senza modifiche. Nulla viene scritto su disco.
    """

    def __init__(self, dati: bytes, completo: bool = True):
        import hashlib
        self._dati = dati
        self._completo = completo
        self._h = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
        self.pos = 0
        self._testa = dati[:_BLOCCO]

    def __enter__(self) -> "LettoreMemoria":
        return self

    def __exit__(self, *_exc) -> None:
        self.chiudi()

    def _vede(self, b: bytes) -> None:
        for h in self._h:
            h.update(b)
        self.pos += len(b)

    def leggi(self, n: int) -> bytes:
        b = self._dati[self.pos:self.pos + n]
        self._vede(b)
        return b

    def salta(self, n: int) -> int:
        b = self._dati[self.pos:self.pos + n]
        self._vede(b)
        return len(b)

    def termina(self) -> Impronte:
        resto = self._dati[self.pos:]
        if resto:
            self._vede(resto)
        testa = self._testa
        return Impronte(self.pos, self._h[0].hexdigest(), self._h[1].hexdigest(), self._h[2].hexdigest(),
                        immagine.entropia(testa), immagine.tipo_da_firma(testa), completo=self._completo)

    def testa(self) -> bytes:
        return self._testa

    def entropia_testa(self) -> float | None:
        return immagine.entropia(self._testa)

    def chiudi(self) -> None:
        self._dati = b""


def _catena_membro(caso, sorgente_id: int) -> tuple[int, list]:
    """Risale la catena dei contenitori di un membro fino al file del file system.

    Restituisce (sorgente_id_radice, catena) dove `catena` è [(formato, nome_grezzo), …] dal più ESTERNO
    al più interno: aprendo la radice e applicando la catena in ordine si arriva al membro.
    """
    catena: list = []
    riga = caso.info_sorgente(sorgente_id)
    while riga is not None and riga["tipo"] == "membro_archivio":
        formato = caso.attributo(riga["sorgente_id"], "formato") or "zip"
        nome = caso.attributo(riga["sorgente_id"], "membro_nome") or riga["nome"]
        catena.append((formato, nome))
        riga = caso.info_sorgente(riga["padre_id"])
    catena.reverse()
    return (riga["sorgente_id"] if riga is not None else sorgente_id), catena


def _applica_catena(dati: bytes, catena: list, limiti: "archivio.Limiti", radice_max: int) -> bytes:
    """Dai byte della radice al membro finale, attraversando i contenitori. I livelli intermedi (contenitori
    annidati) si leggono per intero (`radice_max`): la loro directory sta in fondo; solo l'ultimo usa `membro_max`."""
    for i, (formato, nome) in enumerate(catena):
        cap = limiti.membro_max if i == len(catena) - 1 else radice_max
        dati = archivio.estrai_uno(dati, formato, nome, limiti, cap=cap)
    return dati


def byte_membro(caso, leggi_radice, sorgente_id: int, limiti: "archivio.Limiti | None" = None,
                radice_max: int = 2 << 30) -> bytes:
    """I byte di un membro di archivio, ricostruiti in memoria attraverso i contenitori. Mai su disco.

    `leggi_radice(riga_sorgente) -> bytes` legge il file del file system radice (di norma con icat); deve
    restituire l'INTERO archivio radice (la directory centrale di uno ZIP sta in fondo). Si applica poi la
    catena degli archivi (`archivio.estrai_uno`) fino al membro voluto.
    """
    limiti = limiti or archivio.Limiti()
    radice_id, catena = _catena_membro(caso, sorgente_id)
    dati = leggi_radice(caso.info_sorgente(radice_id))
    return _applica_catena(dati, catena, limiti, radice_max)


# Cache dei byte delle radici d'archivio, condivisa tra i thread di lavoro: i membri dello stesso contenitore
# (ordinati insieme da `righe_membri`) non fanno rileggere l'archivio dall'immagine. Tiene pochi contenitori
# (memoria limitata: un archivio può essere grande). La lettura è sotto lock, così due thread non leggono due
# volte la stessa radice in parallelo.
import threading as _threading           # noqa: E402

_CACHE_RADICE: "dict[tuple, bytes]" = {}
_CACHE_ORDINE: list = []
_CACHE_LOCK = _threading.Lock()
_CACHE_MAX = 2


def _radice_in_cache(percorso_immagine: str, settore: int, voce_mft, cap: int, mappa: dict | None = None) -> bytes:
    # la mappa fa parte della chiave: l'inode N di un file ext cancellato e l'inode N oggi in uso sono contenuti diversi
    chiave = (percorso_immagine, settore, str(voce_mft), None if mappa is None else (mappa["dim"], tuple(mappa["t"][:8])))
    with _CACHE_LOCK:
        if chiave in _CACHE_RADICE:
            return _CACHE_RADICE[chiave]
        with (Lettore(percorso_immagine, settore, voce_mft) if mappa is None
              else LettoreBlocchi(percorso_immagine, settore, mappa, voce_mft)) as f:
            dati = f.leggi(cap + 1)
            f.termina()
        _CACHE_RADICE[chiave] = dati
        _CACHE_ORDINE.append(chiave)
        while len(_CACHE_ORDINE) > _CACHE_MAX:
            _CACHE_RADICE.pop(_CACHE_ORDINE.pop(0), None)
        return dati


def svuota_cache_radici() -> None:
    """Libera la cache dei byte delle radici d'archivio (memoria)."""
    with _CACHE_LOCK:
        _CACHE_RADICE.clear()
        _CACHE_ORDINE.clear()


def apri_lettore(caso, percorso_immagine: str, settore: int, riga: dict, limiti: "archivio.Limiti | None" = None):
    """Restituisce il lettore giusto per una riga candidata: `Lettore` (icat) per un file, `LettoreBlocchi`
    (mappa dei blocchi, `img_cat`) per un file ext cancellato recuperato (`riga["_blocchi"]`, caricata da
    `righe_candidate`), `LettoreMemoria` per un membro di archivio (estratto in memoria attraversando i contenitori).
    Interfaccia identica.

    Per i membri la catena dei contenitori va già risolta nella riga (`_catena`, `_radice_voce_mft`), come fa
    `righe_membri`: così questa funzione NON tocca il database e può girare in un thread di lavoro. In mancanza
    (uso diretto, prove) risale la catena dal database con `caso` (solo nel thread principale).
    """
    limiti = limiti or archivio.Limiti()
    radice_max = 2 << 30            # i contenitori si leggono per intero: la directory di uno ZIP sta in fondo
    if riga.get("tipo") != "membro_archivio":
        if riga.get("_blocchi"):
            return LettoreBlocchi(percorso_immagine, settore, riga["_blocchi"], riga["voce_mft"])
        return Lettore(percorso_immagine, settore, riga["voce_mft"])

    if "_catena" in riga:           # catena già risolta nel thread principale (righe_membri): nessun accesso al DB qui
        dati = _radice_in_cache(percorso_immagine, settore, riga["_radice_voce_mft"], radice_max, riga.get("_radice_blocchi"))
        dati = _applica_catena(dati, riga["_catena"], limiti, radice_max)
    else:                            # uso diretto/prove: risale la catena dal DB (solo thread principale)
        dati = byte_membro(caso, lambda r: _radice_in_cache(percorso_immagine, settore, r["voce_mft"], radice_max,
                                                            carica_mappa(caso, r["sorgente_id"])),
                           riga["sorgente_id"], limiti, radice_max)
    completo = not riga.get("troncato") and (riga.get("dimensione") is None or len(dati) >= (riga.get("dimensione") or 0))
    return LettoreMemoria(dati, completo=completo)


# --------------------------------------------------------------------------- XML sicuro

def xml_sicuro(dati: bytes, massimo: int = 4 << 20) -> ET.Element:
    """Interpreta un XML piccolo rifiutando DTD ed entità. Solleva ValueError se ne trova.

    expat non scarica entità esterne, ma le entità interne annidate possono esplodere:
    un documento Office legittimo non ha mai una DTD, quindi la si rifiuta.
    """
    if len(dati) > massimo:
        raise ValueError("XML troppo grande")
    if re.search(rb"<!(?:DOCTYPE|ENTITY)", dati, re.IGNORECASE) or re.search(rb"<\x00!\x00(?:D|E)\x00", dati):
        raise ValueError("XML con DTD o entità: non interpretato")
    return ET.fromstring(dati)


def nome_locale(tag: str) -> str:
    """'{spazio}nome' -> 'nome'."""
    return tag.rsplit("}", 1)[-1]


# --------------------------------------------------------------------------- contenitori OLE (CFB)

class Cfb:
    """Lettore minimo di Compound File Binary (formato OLE2): elenco dei flussi e lettura di un flusso.

    Solo sulla memoria: riceve i byte del file. Non esegue nulla e non segue riferimenti esterni.
    Supporta settori da 512 e da 4096 byte, mini-flussi e catena DIFAT. Tutti i cicli sono limitati.
    """

    def __init__(self, dati: bytes):
        if dati[:8] != FIRMA_OLE or len(dati) < 512:
            raise ValueError("non è un contenitore OLE")
        self.d = dati
        sh, msh = struct.unpack_from("<HH", dati, 0x1E)
        if sh not in (9, 12) or msh > sh:
            raise ValueError("dimensione dei settori OLE non valida")
        self.ss, self.mss = 1 << sh, 1 << msh
        nfat, prima_dir, _txn, self.taglio, prima_mini, nmini, prima_difat, ndifat = struct.unpack_from("<8I", dati, 0x2C)
        difat = list(struct.unpack_from("<109I", dati, 0x4C))
        s, visti = prima_difat, 0
        while s < 0xFFFFFFFA and visti < min(ndifat, 4096):
            blocco = self._settore(s)
            voci = struct.unpack_from(f"<{self.ss // 4}I", blocco)
            difat += voci[:-1]
            s = voci[-1]
            visti += 1
        fat: list[int] = []
        for s in difat[:nfat]:
            if s >= 0xFFFFFFFA:
                continue
            blocco = self._settore(s)
            fat += struct.unpack_from(f"<{len(blocco) // 4}I", blocco)
        self.fat = fat
        self.voci: list[dict] = []
        dir_dati = self._catena(prima_dir)
        for i in range(0, len(dir_dati) - 127, 128):
            e = dir_dati[i:i + 128]
            lung = struct.unpack_from("<H", e, 64)[0]
            tipo = e[66]
            if tipo == 0 or lung < 2 or lung > 64:
                continue
            nome = e[:lung - 2].decode("utf-16-le", "replace")
            inizio = struct.unpack_from("<I", e, 116)[0]
            dim = struct.unpack_from("<Q", e, 120)[0]
            if self.ss == 512:
                dim &= 0xFFFFFFFF
            self.voci.append({"nome": nome, "tipo": tipo, "inizio": inizio, "dimensione": dim})
        radice = next((v for v in self.voci if v["tipo"] == 5), None)
        self._mini_dati = b""
        self._mini_fat: list[int] = []
        if radice and prima_mini < 0xFFFFFFFA and nmini:
            self._mini_dati = self._catena(radice["inizio"], radice["dimensione"])
            md = self._catena(prima_mini)
            self._mini_fat = list(struct.unpack_from(f"<{len(md) // 4}I", md))

    def _settore(self, s: int) -> bytes:
        o = (s + 1) * self.ss
        return self.d[o:o + self.ss]

    def _catena(self, inizio: int, dimensione: int | None = None) -> bytes:
        out = bytearray()
        s, n = inizio, 0
        while s < 0xFFFFFFFA and n <= len(self.fat) and (dimensione is None or len(out) < dimensione):
            blocco = self._settore(s)
            if not blocco:
                break
            out += blocco
            s = self.fat[s] if s < len(self.fat) else 0xFFFFFFFE
            n += 1
        return bytes(out if dimensione is None else out[:dimensione])

    def nomi(self) -> list[str]:
        return [v["nome"] for v in self.voci if v["tipo"] in (1, 2)]

    def ha(self, nome: str) -> bool:
        return any(v["nome"] == nome for v in self.voci if v["tipo"] in (1, 2))

    def flusso(self, nome: str, massimo: int = 8 << 20) -> bytes | None:
        """Il contenuto del primo flusso con quel nome (al più `massimo` byte), o None."""
        v = next((v for v in self.voci if v["tipo"] == 2 and v["nome"] == nome), None)
        if v is None:
            return None
        dim = min(v["dimensione"], massimo)
        if v["dimensione"] < self.taglio:
            out = bytearray()
            s, n = v["inizio"], 0
            while s < 0xFFFFFFFA and len(out) < dim and n <= len(self._mini_fat):
                o = s * self.mss
                blocco = self._mini_dati[o:o + self.mss]
                if not blocco:
                    break
                out += blocco
                s = self._mini_fat[s] if s < len(self._mini_fat) else 0xFFFFFFFE
                n += 1
            return bytes(out[:dim])
        return self._catena(v["inizio"], dim)


FMTID_SUMMARY = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
FMTID_DOCSUMMARY = bytes.fromhex("02d5cdd59c2e1b10939708002b2cf9ae")


def proprieta_ole(dati: bytes | None) -> dict[int, object]:
    """Decodifica il primo property set di un flusso (SummaryInformation o DocumentSummaryInformation).

    Restituisce {id: valore}: stringhe (str), interi, e per i FILETIME un `tempo.Istante` (chiave id)
    più il valore grezzo (chiave -id: serve per le durate, come il tempo di modifica, id 10).
    """
    if not dati or len(dati) < 48:
        return {}
    try:
        n_set = struct.unpack_from("<I", dati, 24)[0]
        if n_set < 1:
            return {}
        offset = struct.unpack_from("<I", dati, 44)[0]
        n_prop = struct.unpack_from("<I", dati, offset + 4)[0]
        if n_prop > 500:
            return {}
        elenco = [struct.unpack_from("<II", dati, offset + 8 + 8 * i) for i in range(n_prop)]
        codepage = 1252
        for pid, off in elenco:
            if pid == 1 and struct.unpack_from("<I", dati, offset + off)[0] in (2, 18):
                codepage = struct.unpack_from("<H", dati, offset + off + 4)[0] or 1252
        risultato: dict[int, object] = {}
        for pid, off in elenco:
            p = offset + off
            tipo = struct.unpack_from("<I", dati, p)[0] & 0xFFF
            if tipo == 0x1E:                                    # LPSTR
                n = struct.unpack_from("<I", dati, p + 4)[0]
                if n > 1 << 20:
                    continue
                grezzo = dati[p + 8:p + 8 + n].split(b"\x00")[0]
                try:
                    risultato[pid] = grezzo.decode("utf-8" if codepage == 65001 else f"cp{codepage}", "replace")
                except LookupError:
                    risultato[pid] = grezzo.decode("cp1252", "replace")
            elif tipo == 0x1F:                                  # LPWSTR
                n = struct.unpack_from("<I", dati, p + 4)[0]
                if n > 1 << 20:
                    continue
                risultato[pid] = dati[p + 8:p + 8 + 2 * n].decode("utf-16-le", "replace").split("\x00")[0]
            elif tipo == 0x40:                                  # FILETIME
                grezzo_ft = struct.unpack_from("<Q", dati, p + 4)[0]
                risultato[pid] = tempo.da_filetime(grezzo_ft)
                risultato[-pid] = grezzo_ft                      # valore grezzo (serve per le durate, id 10)
            elif tipo in (2, 3, 0x12, 0x13):
                risultato[pid] = struct.unpack_from("<i", dati, p + 4)[0] if tipo == 3 else struct.unpack_from("<H", dati, p + 4)[0]
        return {k: v for k, v in risultato.items() if v not in (None, "") and not (k < 0 and v == 0)}
    except (struct.error, IndexError):
        return {}


# --------------------------------------------------------------------------- l'ambito (che cosa si esamina)

# Cartelle alla radice del volume che non sono "dell'utente": programmi, sistema, metadati NTFS.
CARTELLE_DI_SISTEMA = {
    "windows", "program files", "program files (x86)", "programdata", "users", "$recycle.bin", "system volume information",
    "recovery", "perflogs", "documents and settings", "$extend", "$orphanfiles", "$windows.~bt", "$windows.~ws", "msocache",
    "boot", "efi", "config.msi", "$sysreset", "$winreagent", "$secure", "$bitmap", "$boot", "$badclus", "$logfile",
    "$mft", "$mftmirr", "$attrdef", "$upcase", "$volume", "$objid", "$quota", "$reparse", "$usnjrnl", "found.000",
    "windows.old", "$av_asw",
}
# Nelle cartelle utente: ciò che sta in AppData e i file di profilo non sono "documenti dell'utente".
_PROFILO_ESCLUSO = ("appdata", "application data", "local settings", "cookies", "nethood", "printhood", "recent",
                    "sendto", "start menu", "templates", "my documents", "ntuser", "intelgraphicsprofiles", "microsoft")
_CACHE = re.compile(r"(^|/)(cache|cache_data|code cache|gpucache|dawncache|grshadercache|shadercache|service worker|inetcache|"
                    r"temporary internet files|webcache|\.cache|cache2|thumbcache[^/]*|crashpad|blob_storage|"
                    r"indexeddb|local storage|session storage)(/|$)", re.IGNORECASE)


@dataclass
class Perimetro:
    tutto_il_volume: bool = False
    appdata: bool = False
    cancellati: bool = True
    cache: bool = False
    modelli: tuple = ()             # regex compilate: percorsi da aggiungere
    escludi: tuple = ()             # regex compilate: percorsi da togliere
    descrizione: str = ""


def perimetro_da_argomenti(args) -> Perimetro:
    return Perimetro(
        tutto_il_volume=args.tutto_il_volume, appdata=args.appdata, cancellati=not args.senza_cancellati,
        cache=args.con_cache,
        modelli=tuple(immagine.modello_a_regex(m) for m in args.modello),
        escludi=tuple(immagine.modello_a_regex(m) for m in args.escludi),
        descrizione=("tutto il volume" if args.tutto_il_volume else
                     "cartelle utente fuori da AppData, radici, pubbliche, Cestino"
                     + (", AppData" if args.appdata else "") + (", cancellati" if not args.senza_cancellati else "")
                     + (", più modelli" if args.modello else "")),
    )


def nel_perimetro(p: str, cancellato: int, per: Perimetro) -> bool:
    """Il file di percorso `p` (barre '/', dalla radice del volume) rientra nell'ambito predefinito?

    Ambito: cartelle utente (Desktop, Documenti, Download, Immagini, Video, Musica, OneDrive e simili:
    tutto ciò che sta sotto Users/<nome>/ tranne AppData e i file di profilo), cartelle pubbliche
    (Users/Public), file alla radice del volume e cartelle di primo livello che non sono di sistema
    (ad esempio TEMP), Cestino, file cancellati di quei percorsi, file orfani. Con `tutto_il_volume`
    tutto; con `appdata` anche AppData (mai le cartelle di cache dei browser, salvo `cache`).
    """
    if any(r.match(p) for r in per.escludi):
        return False
    if any(r.match(p) for r in per.modelli):
        return True
    basso = p.lower()
    if not per.cache and _CACHE.search(basso):
        return False
    if per.tutto_il_volume:
        return True
    parti = basso.split("/")
    if len(parti) == 1:
        return True                                   # radice del volume
    radice = parti[0]
    if radice == "$orphanfiles":
        return per.cancellati
    if radice == "$recycle.bin":
        return True
    if radice == "users":
        if len(parti) < 3:
            return False
        if parti[1] in ("default", "default user", "all users", "defaultuser0") and not per.appdata:
            return False
        if parti[2] in _PROFILO_ESCLUSO or parti[2].startswith("ntuser"):
            if parti[2] in ("appdata", "application data", "local settings"):
                return per.appdata
            if parti[2] == "my documents":
                return True
            return False
        return True
    if radice in CARTELLE_DI_SISTEMA:
        return False
    return True


# --------------------------------------------------------------------------- riga di comando e ciclo comune

def argomenti_comuni(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--caso", required=True, help="cartella del caso (contiene caso.db)")
    ap.add_argument("--partizione", help="sigla della partizione (predefinita: la principale del caso)")
    ap.add_argument("--ambito", default=None, help="nome dell'ambito (predefinito: la sigla della partizione)")
    g = ap.add_argument_group("ambito dei file esaminati (predefinito: cartelle utente fuori da AppData, radici dei volumi, "
                              "cartelle pubbliche, Cestino, file cancellati recuperabili)")
    g.add_argument("--tutto-il-volume", action="store_true", help="tutti i file del volume (sconsigliato senza --minuti e --riprendi)")
    g.add_argument("--appdata", action="store_true", help="include AppData (mai le cache dei browser, salvo --con-cache)")
    g.add_argument("--con-cache", action="store_true", help="include anche le cartelle di cache")
    g.add_argument("--senza-cancellati", action="store_true", help="solo file allocati")
    g.add_argument("--modello", action="append", default=[], metavar="MODELLO",
                   help="aggiunge un modello di percorso, es. 'Windows/Web/**' (ripetibile)")
    g.add_argument("--escludi", action="append", default=[], metavar="MODELLO", help="toglie un modello di percorso (ripetibile)")
    g.add_argument("--dimensione-max", type=int, default=2 << 30, help="salta i file più grandi (byte; predefinito 2 GiB)")
    g.add_argument("--limite-file", type=int, default=0, help="esamina al più N file (prove; 0 = tutti)")
    e = ap.add_argument_group("esecuzione")
    e.add_argument("--processi", type=int, default=4, help="letture in parallelo (predefinito 4)")
    e.add_argument("--minuti", type=float, default=0, help="si ferma in modo pulito dopo N minuti (0 = mai)")
    e.add_argument("--riprendi", action="store_true", help="continua un lancio interrotto: salta i file già esaminati e non cancella gli hit")
    e.add_argument("--conta", action="store_true", help="dice solo quanti file e quanti byte sono candidati, senza leggere")


def righe_candidate(caso, part, per: Perimetro, accetta: Callable[[dict], bool], dimensione_max: int) -> list[dict]:
    """I file della partizione che rientrano nell'ambito e che `accetta(riga)` (estensione, ecc.) ritiene candidati."""
    sql = ("SELECT sorgente_id, percorso, nome, estensione, voce_mft, dimensione, cancellato, orfano, "
           "creato_utc, modificato_utc, accesso_utc FROM sorgente WHERE padre_id = ? AND tipo = 'file' "
           "AND dimensione > 0 AND dimensione <= ? AND copia_shadow IS NULL AND (cancellato <= 1 OR cancellato = 2 "
           "AND EXISTS (SELECT 1 FROM sorgente_attributo a WHERE a.sorgente_id = sorgente.sorgente_id AND a.nome = ?))")
    # i file ext cancellati recuperati da `file-cancellati-ext` portano la mappa dei blocchi (attributo `blocchi_ext`):
    # `icat` per inode darebbe zero byte, `apri_lettore` li legge dai blocchi. Anche gli inode riassegnati (cancellato = 2)
    # entrano se hanno la mappa: il contenuto è quello della versione dell'inode nel journal, non quello dell'inode di oggi.
    mappe = {a: leggi_mappa(v) for a, v in caso.db.execute(
        "SELECT a.sorgente_id, a.valore FROM sorgente_attributo a JOIN sorgente s ON s.sorgente_id = a.sorgente_id "
        "WHERE a.nome = ? AND s.padre_id = ? ORDER BY a.rowid", (ATTRIBUTO_BLOCCHI, part["sorgente_id"]))}
    # file FAT/exFAT cancellati: affidabilità del contenuto assunto contiguo (`fat_cancellati`); i Bassa hanno cancellato = 2
    # e restano fuori (contenuto forse di un altro file); i Media entrano con un avviso a ogni hit (vedi `principale`)
    affidabilita = dict(caso.db.execute(
        "SELECT a.sorgente_id, a.valore FROM sorgente_attributo a JOIN sorgente s ON s.sorgente_id = a.sorgente_id "
        "WHERE a.nome = 'fat_affidabilita' AND s.padre_id = ?", (part["sorgente_id"],)).fetchall())
    scelte = []
    for r in caso.db.execute(sql, (part["sorgente_id"], dimensione_max, ATTRIBUTO_BLOCCHI)):
        if r["cancellato"] and not per.cancellati:
            continue
        if not nel_perimetro(r["percorso"], r["cancellato"], per):
            continue
        d = dict(r)
        d["_blocchi"] = mappe.get(r["sorgente_id"])
        d["_affidabilita"] = affidabilita.get(r["sorgente_id"])
        if r["cancellato"] == 2 and not d["_blocchi"]:
            continue
        if accetta(d):
            scelte.append(d)
    return scelte


def righe_membri(caso, part, per: Perimetro, accetta: Callable[[dict], bool], dimensione_max: int) -> list[dict]:
    """I MEMBRI DI ARCHIVIO della partizione che rientrano nell'ambito e che `accetta(riga)` ritiene candidati.

    I membri sono stati registrati in `sorgente` dal parser `archivi` (tipo='membro_archivio'): il loro `padre_id`
    è il contenitore, non la partizione, quindi si selezionano a parte e si risale alla partizione con
    `caso.partizione_di`. Le righe tornano con `tipo='membro_archivio'`, così `apri_lettore` le legge in memoria
    attraversando i contenitori invece che con icat. Un parser a valle (documenti, media, cifrati) le riceve come
    gli altri file e le analizza senza modifiche.
    """
    sql = ("SELECT sorgente_id, percorso, nome, estensione, voce_mft, dimensione, cancellato, orfano, padre_id, tipo, "
           "creato_utc, modificato_utc, accesso_utc FROM sorgente WHERE tipo = 'membro_archivio' "
           "AND dimensione > 0 AND dimensione <= ? AND copia_shadow IS NULL")
    scelte = []
    for r in caso.db.execute(sql, (dimensione_max,)):
        pz = caso.partizione_di(r["sorgente_id"])
        if pz is None or pz["sigla"] != part["sigla"]:
            continue
        if not nel_perimetro(r["percorso"], r["cancellato"], per):
            continue
        d = dict(r)
        if not accetta(d):
            continue
        radice_id, catena = _catena_membro(caso, r["sorgente_id"])   # risolto qui (thread principale), usato poi senza DB
        radice = caso.info_sorgente(radice_id)
        if radice is None or radice["voce_mft"] is None:
            continue
        d["_catena"] = catena
        d["_radice_voce_mft"] = radice["voce_mft"]
        d["_radice_blocchi"] = carica_mappa(caso, radice_id)        # radice = file ext cancellato recuperato (o None)
        scelte.append(d)
    # ordinati per radice e percorso: i membri dello stesso contenitore restano vicini, così la cache delle
    # radici d'archivio (flusso._radice_in_cache) viene riusata invece di rileggere l'archivio per ogni membro
    scelte.sort(key=lambda r: (str(r["_radice_voce_mft"]), r["percorso"] or ""))
    return scelte


def data_fs(riga: dict, chiave: str):
    """Una data del file system della riga di `sorgente` (testo ISO, secondi) come tempo.Istante."""
    return tempo.da_iso(riga.get(chiave))


def principale(file_script: str, versione: str, definisci: Callable, accetta_fabbrica: Callable,
               lavora: Callable, scrivi: Callable, aggiungi: Callable | None = None, argv=None,
               dopo: Callable | None = None, membri: bool = True) -> int:
    """Esegue un parser in flusso dall'inizio alla fine. Restituisce il codice di uscita (0, 1 o 2).

    definisci(caso, args)            registra i tipi di artefatto; restituisce l'oggetto che `scrivi` riceve come `tipi`
    accetta_fabbrica(args)           restituisce la funzione riga -> bool che sceglie i candidati (estensione, firma...)
    lavora(riga, lettore, args)      eseguita in un thread con il Lettore già aperto; restituisce il risultato dell'analisi
                                     (o None se il file non interessa). Non scrive nel database.
    scrivi(es, caso, tipi, riga, sid, risultato, impronte)  nel thread principale: crea gli hit
    dopo(es, caso, tipi, args, part)  facoltativa: lavoro che non legge file (ad esempio confronti con la tabella
                                     `sorgente` o con altri hit), eseguito alla fine dentro la stessa esecuzione
    """
    voce = parser_comune.voce_dello_script(file_script)
    ap = argparse.ArgumentParser(description=voce.get("descrizione") or voce["nome"])
    argomenti_comuni(ap)
    if aggiungi:
        aggiungi(ap)
    args = ap.parse_args(argv)
    try:
        caso = casodb.apri(args.caso)
        part = caso.partizione(args.partizione)
        if not part["enumerata"]:
            raise casodb.ErroreCaso(f"la partizione {part['sigla']} non è stata enumerata: lanciare prima enumera")
        percorso_immagine = caso.percorso_immagine()
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        return 2
    sigla = part["sigla"]
    per = perimetro_da_argomenti(args)
    accetta = accetta_fabbrica(args)
    righe = righe_candidate(caso, part, per, accetta, args.dimensione_max)
    # i membri di archivio (registrati dal parser `archivi`) si trattano come gli altri file: così
    # documenti/media/cifrati trovano e analizzano anche i file dentro gli archivi (come lo strumento di riferimento).
    # Il parser `archivi` stesso passa membri=False: apre gli archivi del file system e gestisce
    # l'annidamento in memoria, quindi non deve ricevere i membri come candidati.
    if membri:
        righe += righe_membri(caso, part, per, accetta, args.dimensione_max)
    if args.limite_file:
        righe = righe[:args.limite_file]
    byte_scelti = sum(r["dimensione"] or 0 for r in righe)
    if args.conta:
        print(json.dumps({"partizione": sigla, "file": len(righe), "byte": byte_scelti, "ambito": per.descrizione}))
        caso.chiudi()
        return 0

    ambito = args.ambito or sigla
    fatti_path = caso.cartella_log / f"{voce['nome']}-{ambito}.fatti"
    gia: set[int] = set()
    if args.riprendi and fatti_path.exists():
        gia = {int(x) for x in fatti_path.read_text().split() if x.isdigit()}
    elif fatti_path.exists():
        fatti_path.unlink()
    da_fare = [r for r in righe if r["sorgente_id"] not in gia]

    es = caso.inizia_esecuzione(fase="parser", parser=voce["nome"], versione=versione, ambito=ambito,
                                comando=[Path(file_script).name] + list(sys.argv[1:] if argv is None else argv),
                                sostituisci=not args.riprendi)
    codice = 0
    img_settore = part["settore_inizio"]
    scadenza = time.monotonic() + args.minuti * 60 if args.minuti else None
    rimasti = byte_letti = 0
    try:
        with es:
            tipi = definisci(caso, args)

            def wrap(r: dict):
                if scadenza and time.monotonic() > scadenza:
                    return r, "saltato", None, None, None
                try:
                    with apri_lettore(caso, percorso_immagine, img_settore, r) as f:
                        ris = lavora(r, f, args)
                        if ris is None and f.pos == 0:
                            f.termina()                    # nessun byte letto: icat è riuscito? se no, è un errore di lettura
                        imp = f.termina() if ris is not None else None
                    return r, "ok", ris, imp, None
                except Exception as e:                    # file o record illeggibile: non ferma gli altri
                    return r, "errore", None, None, e

            registrati: list[int] = []
            ultimo = time.monotonic()
            with ThreadPoolExecutor(max_workers=max(1, args.processi)) as gruppo, open(fatti_path, "a") as fatti:
                for i, (r, stato, ris, imp, errore) in enumerate(gruppo.map(wrap, da_fare), 1):
                    es.conta_ingresso()
                    if stato == "saltato":
                        rimasti += 1
                        continue
                    if stato == "errore":
                        if r["cancellato"]:       # il contenuto di un file cancellato può essere stato riusato: è atteso
                            es.avviso(f"file cancellato non leggibile ({type(errore).__name__})", sorgente_id=r["sorgente_id"],
                                      dove=r["percorso"])
                        else:
                            es.errore("file non leggibile", sorgente_id=r["sorgente_id"], dove=r["percorso"], eccezione=errore)
                    elif ris is not None:
                        membro = r.get("tipo") == "membro_archivio"
                        byte_letti += imp.dimensione
                        if imp.dimensione != r["dimensione"] and not r["cancellato"] and not membro:
                            es.avviso(f"letti {imp.dimensione} byte, attesi {r['dimensione']}", sorgente_id=r["sorgente_id"],
                                      dove=r["percorso"])
                        if r["cancellato"] and r.get("_affidabilita") == "Media":
                            es.avviso("file cancellato FAT/exFAT recuperato assumendo cluster contigui: affidabilità Media, "
                                      "contenuto da verificare (continuità o frammentazione presunta)",
                                      sorgente_id=r["sorgente_id"], dove=r["percorso"])
                        try:
                            scrivi(es, caso, tipi, r, r["sorgente_id"], ris, imp)
                            if imp.completo and not r["cancellato"] and not membro:   # per i membri l'hash lo ha già salvato `archivi`
                                caso.salva_hash(r["sorgente_id"], imp.md5, imp.sha1, imp.sha256)   # hash anche in `sorgente`
                        except casodb.ErroreCaso:
                            raise
                        except Exception as e:
                            es.errore("record non scritto", sorgente_id=r["sorgente_id"], dove=r["percorso"], eccezione=e)
                    registrati.append(r["sorgente_id"])
                    if len(registrati) >= 500:
                        es.scrivi()
                        fatti.write("\n".join(map(str, registrati)) + "\n")
                        fatti.flush()
                        registrati.clear()
                    if time.monotonic() - ultimo > 30:
                        print(f"  {i}/{len(da_fare)} file, {byte_letti >> 20} MiB letti, {es.n_hit} hit", file=sys.stderr)
                        ultimo = time.monotonic()
                es.scrivi()
                if registrati:
                    fatti.write("\n".join(map(str, registrati)) + "\n")
            if dopo is not None and not rimasti:
                dopo(es, caso, tipi, args, part)
            nota = f"ambito: {per.descrizione}"
            if rimasti:
                nota += f"; interrotto per limite di tempo: {rimasti} file da fare con --riprendi"
            es.nota = nota
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    riepilogo = es.riepilogo() | {"partizione": sigla, "candidati": len(righe), "byte_candidati": byte_scelti,
                                  "gia_fatti": len(gia), "byte_letti": byte_letti, "rimasti": rimasti, "completo": rimasti == 0}
    print(json.dumps(riepilogo, ensure_ascii=False))
    caso.chiudi()
    return codice


# --------------------------------------------------------------------------- estensioni e firme comuni

# Estensioni che non dicono che cosa c'è dentro: con la firma (primi byte) si decide.
ESTENSIONI_AMBIGUE = {None, "", "dat", "bin", "tmp", "temp", "db", "raw", "data", "bak", "old", "cache", "img", "dmp", "000",
                      "001", "1", "2", "3", "x", "file", "obj", "res", "rsrc", "blob", "pb", "unknown", "download", "crdownload",
                      "part", "partial", "tmp1", "orig", "backup"}


def estensione_ambigua(est: str | None) -> bool:
    return est in ESTENSIONI_AMBIGUE or (est is not None and est.isdigit())


def office_cifrato(cfb: "Cfb") -> str | None:
    """Se un contenitore OLE è un documento Office cifrato, descrive come; altrimenti None.

    Riconosce: OOXML cifrato (flussi EncryptionInfo + EncryptedPackage: Standard o Agile),
    Word 97-2003 (bit fEncrypted nell'intestazione FIB), Excel 97-2003 (record FILEPASS),
    PowerPoint 97-2003 (segnale di cifratura in `Current User`).
    """
    if cfb.ha("EncryptedPackage") and cfb.ha("EncryptionInfo"):
        info = cfb.flusso("EncryptionInfo", 1 << 16) or b""
        if len(info) >= 4:
            maggiore, minore = struct.unpack_from("<HH", info, 0)
            if (maggiore, minore) == (4, 4):
                m = re.search(rb'cipherAlgorithm="([^"]+)".{0,200}?cipherChaining="([^"]+)"', info, re.S)
                return "Office OOXML cifrato (Agile" + (f", {m.group(1).decode('ascii', 'replace')} {m.group(2).decode('ascii', 'replace')}" if m else "") + ")"
            return f"Office OOXML cifrato (Standard, versione {maggiore}.{minore})"
        return "Office OOXML cifrato"
    w = cfb.flusso("WordDocument", 64)
    if w and len(w) >= 12 and struct.unpack_from("<H", w, 0)[0] == 0xA5EC:
        flag = struct.unpack_from("<H", w, 10)[0]
        if flag & 0x0100:
            return "Word 97-2003 cifrato" + (" (offuscamento XOR)" if flag & 0x8000 else "")
    for nome in ("Workbook", "Book"):
        b = cfb.flusso(nome, 8192)
        if b:
            i = 0
            while i + 4 <= len(b):
                rec, lung = struct.unpack_from("<HH", b, i)
                if rec == 0x002F:
                    return "Excel 97-2003 cifrato (FILEPASS)"
                if rec == 0x000A or i > 4096:      # EOF o oltre la zona delle intestazioni
                    break
                i += 4 + lung
    cu = cfb.flusso("Current User", 64)
    if cu and len(cu) >= 12 and struct.unpack_from("<I", cu, 8)[0] == 0xF3D1C4DF:
        return "PowerPoint 97-2003 cifrato"
    return None


class Finestra:
    """Accesso "quasi casuale" in avanti a un file letto in flusso, con un buffer in memoria.

    Tiene il primo blocco (di base 1 MiB) e, a richiesta, salta in avanti: `get(offset, n)` restituisce
    `n` byte a partire da `offset`. Si può chiedere un punto già nel buffer o più avanti dell'ultimo
    letto; tornare indietro oltre il buffer solleva ValueError. Serve per i formati con la struttura
    sparsa nel file (atomi MP4, coda di un archivio 7z, blocchi WAV, ultima pagina Ogg).
    """

    def __init__(self, lettore: "Lettore", iniziale: int = 1 << 20):
        self.f = lettore
        self.buf = lettore.leggi(iniziale)
        self.off = 0

    def get(self, off: int, n: int) -> bytes:
        fine = self.off + len(self.buf)
        if off < self.off:
            raise ValueError("lettura all'indietro oltre il buffer")
        if off + n <= fine:
            return self.buf[off - self.off:off - self.off + n]
        if off <= fine:
            self.buf += self.f.leggi(off + n - fine)
            return self.buf[off - self.off:off - self.off + n]
        self.f.salta(off - fine)
        self.buf, self.off = self.f.leggi(n), off
        return self.buf
