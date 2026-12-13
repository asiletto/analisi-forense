"""registro — lettura degli hive del registro di Windows, in sola lettura, con i registri di transazione.

Modulo unico per tutti i parser che leggono hive (registro-sistema, registro-programmi, registro-persistenza,
registro-utente, shellbags, amcache...). Non è un parser. Contiene:

  - `rigioca_log` / `Hive` / `apri_hive`: apertura di un hive con la ripetizione dei registri di transazione
    (.LOG1/.LOG2) fatta correttamente: si applicano solo le voci con numero di sequenza uguale o successivo a
    quello dell'hive, in ordine e senza buchi. Le voci più vecchie sono già state incorporate nell'hive e
    riapplicarle lo riporta indietro nel tempo (è ciò che fa `regipy.recovery.apply_transaction_logs`, che le
    applica tutte e scrive su disco: per questo non lo usiamo). Formato supportato: HvLE (Windows 8.1 e successivi);
    il formato vecchio (DIRT) non viene applicato e l'hive è dichiarato "sporco". Non si verificano gli hash Marvin32
    delle voci (limite dichiarato). La ripetizione avviene in memoria; solo se cambia qualcosa si scrive una copia
    temporanea dell'hive (tipo ammesso) in una cartella temporanea di sistema, cancellata alla fine.
  - `riconosci` / `Profilo` / `sid_dall_hive`: profilo (utente, tipo di hive, SID) dal percorso di un hive per utente.
  - piccole utilità di lettura di chiavi e valori senza eccezioni (`scritto`, `testo`, `valori`, `sottochiave`...).
"""
from __future__ import annotations

import codecs
import re
import shutil
import struct
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from regipy.registry import RegistryHive

import tempo


# ---------------------------------------------------------------------------------------------
# Registri di transazione
# ---------------------------------------------------------------------------------------------

def _voci_hvle(dati: bytes) -> list[tuple[int, int, list[tuple[int, bytes]]]]:
    """Le voci HvLE di un file .LOG: [(numero di sequenza, dimensione dei bin dopo la voce, [(offset, pagina)])]."""
    voci = []
    if len(dati) < 512 or dati[:4] != b"regf":
        return voci
    o = 512
    while o + 40 <= len(dati) and dati[o:o + 4] == b"HvLE":
        dim, _flag, seq, dim_bin, n = struct.unpack_from("<IIIII", dati, o + 4)
        if dim < 40 + 8 * n or o + dim > len(dati):
            break
        riferimenti = [struct.unpack_from("<II", dati, o + 40 + 8 * i) for i in range(n)]
        p = o + 40 + 8 * n
        pagine = []
        for off, dimensione in riferimenti:
            pagine.append((off, dati[p:p + dimensione]))
            p += dimensione
        voci.append((seq, dim_bin, pagine))
        o += dim
    return voci


@dataclass
class EsitoLog:
    """Che cosa è successo ai registri di transazione di un hive."""
    applicati: bool = False
    voci_applicate: int = 0
    pagine: int = 0
    voci_trovate: int = 0
    sequenza_hive: int = 0
    sequenza_log_max: int | None = None
    sporco: bool = False
    testo: str = ""

    def __str__(self) -> str:
        return self.testo


def rigioca_log(dati_hive: bytes, log: list[bytes]) -> tuple[bytes, EsitoLog]:
    """Applica ai dati di un hive le voci dei log con sequenza >= quella dell'hive, in ordine e senza buchi."""
    e = EsitoLog()
    if len(dati_hive) < 4096 or dati_hive[:4] != b"regf":
        e.testo = "intestazione dell'hive non valida: log non applicati"
        return dati_hive, e
    seq1, seq2 = struct.unpack_from("<II", dati_hive, 4)
    e.sequenza_hive = seq2
    e.sporco = seq1 != seq2
    per_seq: dict[int, tuple[int, list]] = {}
    magie = set()
    for d in log:
        if len(d) >= 516:
            magie.add(d[512:516])
        for seq, dim_bin, pagine in _voci_hvle(d):
            e.voci_trovate += 1
            e.sequenza_log_max = seq if e.sequenza_log_max is None else max(e.sequenza_log_max, seq)
            per_seq.setdefault(seq, (dim_bin, pagine))
    if not log or not any(len(d) for d in log):
        e.testo = "nessun registro di transazione" + (" (hive sporco!)" if e.sporco else "")
        return dati_hive, e
    if b"DIRT" in magie and not per_seq:
        e.testo = "registri di transazione in formato vecchio (DIRT): non applicati" + (" (hive sporco)" if e.sporco else "")
        return dati_hive, e
    atteso = seq2
    buf = None
    while atteso in per_seq:
        if buf is None:
            buf = bytearray(dati_hive)
        dim_bin, pagine = per_seq[atteso]
        for off, pagina in pagine:
            fine = 4096 + off + len(pagina)
            if fine > len(buf):
                buf.extend(bytes(fine - len(buf)))
            buf[4096 + off:fine] = pagina
            e.pagine += 1
        if dim_bin and dim_bin > struct.unpack_from("<I", buf, 40)[0]:
            struct.pack_into("<I", buf, 40, dim_bin)
        e.voci_applicate += 1
        atteso += 1
    if buf is None:
        e.testo = (f"log non applicati: {e.voci_trovate} voci, la più recente ha sequenza {e.sequenza_log_max} "
                   f"mentre l'hive è alla {seq2}: sono già incorporate nell'hive"
                   + (" (hive sporco ma nessuna voce utile!)" if e.sporco else ""))
        return dati_hive, e
    struct.pack_into("<II", buf, 4, atteso, atteso)
    chk = 0
    for i in range(0, 508, 4):
        chk ^= struct.unpack_from("<I", buf, i)[0]
    struct.pack_into("<I", buf, 508, chk if chk not in (0, 0xFFFFFFFF) else (1 if chk == 0 else 0xFFFFFFFE))
    e.applicati = True
    e.testo = f"log applicati: {e.voci_applicate} voci, {e.pagine} pagine (sequenza {seq2} -> {atteso})"
    return bytes(buf), e


def file_log(percorso: Path) -> list[Path]:
    """I file .LOG1/.LOG2 accanto all'hive (maiuscole indifferenti: su Linux l'estrazione può cambiarle)."""
    percorso = Path(percorso)
    voluti = {percorso.name.lower() + ".log1", percorso.name.lower() + ".log2"}
    try:
        return sorted(f for f in percorso.parent.iterdir() if f.name.lower() in voluti and f.is_file())
    except OSError:
        return []


class Hive:
    """Apre un hive in sola lettura, applicando i log di transazione quando servono.

        with Hive(percorso) as h:
            chiave = h.chiave(r"Select")
            h.esito_log        # EsitoLog

    `percorso` è il file dell'hive; i log si cercano accanto (`.LOG1`, `.LOG2`). Con `applica_log=False`
    si salta la ripetizione. L'eventuale copia temporanea sparisce all'uscita.
    """

    def __init__(self, percorso: str | Path, applica_log: bool = True):
        self.percorso = Path(percorso)
        self.applica_log = applica_log
        self._tmp: tempfile.TemporaryDirectory | None = None
        self.hive: RegistryHive | None = None
        self.esito_log = EsitoLog(testo="log non esaminati")

    def __enter__(self) -> "Hive":
        da_aprire = self.percorso
        if self.applica_log:
            contenuti = [p.read_bytes() for p in file_log(self.percorso) if p.stat().st_size > 0]
            if contenuti:
                nuovi, self.esito_log = rigioca_log(self.percorso.read_bytes(), contenuti)
                if self.esito_log.applicati:
                    self._tmp = tempfile.TemporaryDirectory(prefix="hive-")
                    da_aprire = Path(self._tmp.name) / "hive"
                    da_aprire.write_bytes(nuovi)
            else:
                dati = self.percorso.read_bytes()[:12]
                seq = struct.unpack_from("<II", dati, 4) if len(dati) >= 12 else (0, 0)
                self.esito_log = EsitoLog(sequenza_hive=seq[1], sporco=seq[0] != seq[1],
                                          testo="nessun registro di transazione" + (" (hive sporco!)" if seq[0] != seq[1] else ""))
        self.hive = RegistryHive(str(da_aprire))
        return self

    def __exit__(self, *a):
        self.hive = None
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    # --- accesso alle chiavi -------------------------------------------------------------
    def chiave(self, percorso: str):
        """La chiave o None se non esiste (il percorso è relativo alla radice dell'hive)."""
        try:
            return self.hive.get_key("\\" + percorso.strip("\\")) if percorso.strip("\\") else self.hive.get_key("\\")
        except Exception:
            return None

    def sottochiavi(self, percorso_o_chiave) -> list:
        k = self.chiave(percorso_o_chiave) if isinstance(percorso_o_chiave, str) else percorso_o_chiave
        if k is None:
            return []
        try:
            return list(k.iter_subkeys())
        except Exception:
            return []

    def valori(self, percorso_o_chiave) -> dict:
        """{nome: valore} in ordine di registro. Il valore predefinito ha nome '(default)'."""
        k = self.chiave(percorso_o_chiave) if isinstance(percorso_o_chiave, str) else percorso_o_chiave
        if k is None:
            return {}
        out = {}
        try:
            for v in k.iter_values(trim_values=False):
                out[v.name] = v.value
        except Exception:
            pass
        return out

    def valori_tipi(self, percorso_o_chiave) -> dict:
        """{nome: (valore, tipo)}."""
        k = self.chiave(percorso_o_chiave) if isinstance(percorso_o_chiave, str) else percorso_o_chiave
        if k is None:
            return {}
        out = {}
        try:
            for v in k.iter_values(trim_values=False):
                out[v.name] = (v.value, v.value_type)
        except Exception:
            pass
        return out

    def control_set(self) -> str:
        """Il nome del ControlSet corrente di un hive SYSTEM ('ControlSet001'); in mancanza, ControlSet001."""
        cur = self.valori("Select").get("Current")
        if isinstance(cur, int) and 0 < cur < 1000 and self.chiave(f"ControlSet{cur:03d}") is not None:
            return f"ControlSet{cur:03d}"
        return "ControlSet001"


# ---------------------------------------------------------------------------------------------
# Piccole utilità
# ---------------------------------------------------------------------------------------------

def scritto(chiave) -> "tempo.Istante | None":
    """Ultima scrittura di una chiave (FILETIME nell'intestazione della chiave) come Istante UTC."""
    if chiave is None:
        return None
    try:
        return tempo.da_filetime(chiave.header.last_modified)
    except Exception:
        return None


def testo(v) -> str | None:
    """Un valore di registro come testo (None se vuoto); i binari non si convertono."""
    if v is None or isinstance(v, (bytes, bytearray)):
        return None
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v if str(x))
    s = str(v).strip().strip("\x00")
    return s or None


def testo_sz(v) -> str | None:
    """Un REG_SZ come testo, recuperando anche il caso in cui regipy lo restituisce come byte grezzi
    (UTF-16LE) perche' il valore ha slack o code dopo il terminatore: decodifica e taglia al primo NUL.
    Per i valori gia' stringa si comporta come testo(). Da usare per i REG_SZ di cui serve il valore
    anche se malformato (p.es. TimeZoneKeyName, che a volte ha byte di coda dopo la stringa)."""
    if isinstance(v, (bytes, bytearray)):
        s = bytes(v).decode("utf-16-le", "ignore").split("\x00", 1)[0].strip()
        return s or None
    return testo(v)


def basename_win(percorso: str | None) -> str | None:
    if not percorso:
        return None
    return percorso.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1] or None


def spezza_comando(comando: str | None) -> tuple[str | None, str | None]:
    """Da una riga di comando (da Run, servizi, StubPath…) al (percorso dell'eseguibile, riga completa).

    Gestisce le virgolette e gli argomenti dopo l'estensione. Se non riconosce un'estensione di
    eseguibile prende il primo elemento. Nessuna espansione di variabili d'ambiente."""
    if not comando:
        return None, None
    c = comando.strip()
    if not c:
        return None, None
    if c.startswith('"'):
        fine = c.find('"', 1)
        return (c[1:fine] if fine > 0 else c[1:]), c
    minuscolo = c.lower()
    migliore = None
    for ext in (".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".scr", ".cpl", ".msc", ".ocx", ".drv"):
        i = minuscolo.find(ext)
        if i >= 0 and (migliore is None or i + len(ext) < migliore):
            fine = i + len(ext)
            if fine == len(c) or c[fine] in " \t,\"":
                migliore = fine
    if migliore is not None:
        return c[:migliore], c
    return c.split(" ", 1)[0], c


def sid_da_bytes(b: bytes) -> str | None:
    """Un SID binario nella forma S-1-5-21-…"""
    if not b or len(b) < 8 or b[0] != 1:
        return None
    n = b[1]
    if len(b) < 8 + 4 * n:
        return None
    auth = int.from_bytes(b[2:8], "big")
    return "S-1-%d" % auth + "".join("-%d" % struct.unpack_from("<I", b, 8 + 4 * i)[0] for i in range(n))


def filetime_da_valore(v) -> "tempo.Istante | None":
    """Un valore che può essere int (QWORD), bytes (8 byte) o datetime (REG_FILETIME decodificato da regipy)."""
    import datetime as _dt
    if v is None:
        return None
    if isinstance(v, _dt.datetime):
        return tempo.da_datetime(v if v.tzinfo else v.replace(tzinfo=_dt.timezone.utc))
    if isinstance(v, (bytes, bytearray)):
        return tempo.da_filetime(bytes(v)[:8]) if len(v) >= 8 else None
    if isinstance(v, int):
        return tempo.da_filetime(v)
    return None


# ---------------------------------------------------------------------------------------------
# Profilo di un hive per utente
# ---------------------------------------------------------------------------------------------

SID_NOTI_SERVIZIO = {
    "systemprofile": "S-1-5-18",
    "localservice": "S-1-5-19",
    "networkservice": "S-1-5-20",
}
RE_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-(\d{3,10})")
RE_SID_RADICE = re.compile(r"^(S-1-5-[\d-]+?)(?:_Classes)?$", re.I)


@dataclass
class Profilo:
    """Che cosa si sa di un hive per utente a partire dal suo percorso sul volume."""
    utente: str                 # nome del profilo (cartella)
    hive: str                   # "NTUSER" oppure "UsrClass"
    origine: str                # "utente", "default", "servizio", "sistema"
    sid: str | None = None
    percorso_volume: str = ""
    log: list = field(default_factory=list)


def percorso_volume(caso, percorso: Path) -> str:
    """Il percorso dell'hive dalla radice del volume (barre '/'), dalla sorgente se c'è, altrimenti dal nome locale."""
    try:
        sid = caso.sorgente_da_file(percorso)
        p = caso.info_sorgente(sid)["percorso"]
        if p:
            return p.replace("\\", "/")
    except Exception:  # noqa: BLE001 - ripiego sul nome locale: la sorgente è solo un'informazione in più
        pass
    s = str(percorso).replace("\\", "/")
    m = re.search(r"/(?:P\d+(?:-vss\d+)?)/(.*)$", s)
    return m.group(1) if m else s


def riconosci(pv: str) -> Profilo | None:
    """Profilo e tipo di hive dal percorso sul volume, o None se non è un hive per utente."""
    p = pv.replace("\\", "/")
    nome = p.rsplit("/", 1)[-1].lower()
    parti = p.split("/")
    low = [x.lower() for x in parti]
    if nome == "ntuser.dat":
        if len(parti) >= 3 and low[-3] in ("users", "documents and settings"):
            u = parti[-2]
            return Profilo(u, "NTUSER", "default" if u.lower() in ("default", "default user") else "utente",
                           percorso_volume=p)
        if "serviceprofiles" in low:
            u = parti[-2]
            return Profilo(u, "NTUSER", "servizio", SID_NOTI_SERVIZIO.get(u.lower()), p)
        if "systemprofile" in low:
            return Profilo("systemprofile", "NTUSER", "sistema", "S-1-5-18", p)
        return Profilo(parti[-2] if len(parti) >= 2 else "?", "NTUSER", "utente", percorso_volume=p)
    if nome == "usrclass.dat":
        # .../<profilo>/AppData/Local/Microsoft/Windows/UsrClass.dat (o Local Settings/Application Data/... in XP)
        for i in range(len(low) - 1, -1, -1):
            if low[i] in ("appdata", "local settings"):
                u = parti[i - 1] if i >= 1 else "?"
                origine = "default" if u.lower() in ("default", "default user") else "utente"
                if "serviceprofiles" in low:
                    origine = "servizio"
                return Profilo(u, "UsrClass", origine, SID_NOTI_SERVIZIO.get(u.lower()) if origine == "servizio" else None, p)
        return Profilo("?", "UsrClass", "utente", percorso_volume=p)
    return None


def sid_dall_hive(hive: RegistryHive) -> str | None:
    """Il SID dell'utente ricavato dall'hive: nome della chiave radice (`S-1-5-21-…_Classes` in UsrClass)
    oppure, in NTUSER, i valori di `Windows Search\\ProcessedSearchRoots` e `Group Policy\\...`.
    """
    try:
        nome_radice = hive.root.name if hasattr(hive, "root") else ""
    except Exception:  # noqa: BLE001
        nome_radice = ""
    m = RE_SID_RADICE.match(nome_radice or "")
    if m and m.group(1).startswith("S-1-5-21"):
        return m.group(1)
    for percorso in (r"\Software\Microsoft\Windows Search\ProcessedSearchRoots",
                     r"\Software\Microsoft\Windows\CurrentVersion\Group Policy\State",
                     r"\Software\Microsoft\Windows\CurrentVersion\Group Policy\DataStore",
                     r"\Software\Microsoft\Protected Storage System Provider"):
        try:
            k = hive.get_key(percorso)
        except Exception:  # noqa: BLE001 - chiave assente: normale
            continue
        for ks in _discendenti(k, 2):
            for cand in [ks.name] + [v.value for v in ks.iter_values(trim_values=False) if isinstance(v.value, str)]:
                m2 = RE_SID.search(str(cand))
                if m2 and m2.group(1) != "513":
                    return m2.group(0)
    return None


def _discendenti(k, profondita):
    yield k
    if profondita > 0:
        for s in k.iter_subkeys():
            yield from _discendenti(s, profondita - 1)


# ---------------------------------------------------------------- apertura con esito

def apri_hive(percorso: Path) -> tuple[RegistryHive, dict]:
    """Apre un hive in sola lettura, riproducendo i log se hanno voci valide (stessa regola di `Hive`).

    Restituisce (hive, info) con info = {"log_trovati": n, "voci_applicate": n, "pagine": n,
    "sequenze": (primaria, secondaria), "esito": EsitoLog}. La copia temporanea sparisce prima del ritorno
    (regipy legge il file per intero).
    """
    percorso = Path(percorso)
    dati = percorso.read_bytes()
    logs = file_log(percorso)
    info = {"log_trovati": len(logs), "voci_applicate": 0, "pagine": 0, "sequenze": None, "esito": EsitoLog()}
    if len(dati) >= 12 and dati[:4] == b"regf":
        info["sequenze"] = struct.unpack_from("<II", dati, 4)
    contenuti = [f.read_bytes() for f in logs if f.stat().st_size > 0]
    if contenuti:
        nuovo, esito = rigioca_log(dati, contenuti)
        info.update(voci_applicate=esito.voci_applicate, pagine=esito.pagine, esito=esito)
        if esito.applicati:
            with tempfile.TemporaryDirectory(prefix="hive-") as tmp:
                copia = Path(tmp) / percorso.name
                copia.write_bytes(nuovo)
                return RegistryHive(str(copia)), info
    return RegistryHive(str(percorso)), info


# ---------------------------------------------------------------- utilità di lettura

def valori(chiave):
    """Valori di una chiave come dizionario nome -> (valore, tipo). I REG_BINARY sono `bytes`."""
    out = {}
    for v in chiave.iter_values(trim_values=False):
        out[v.name] = (v.value, v.value_type)
    return out


def come_bytes(x) -> bytes:
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        try:
            return bytes.fromhex(x)
        except ValueError:
            return x.encode("utf-16-le")
    return b""


def rot13(s: str) -> str:
    return codecs.decode(s, "rot_13")


def ordine_mru(vals: dict, nome="MRUListEx") -> list[int]:
    """Numeri dei valori MRU in ordine dal più recente, da MRUListEx (DWORD, terminata da 0xFFFFFFFF)."""
    if nome not in vals:
        return []
    raw = come_bytes(vals[nome][0])
    out = []
    for i in range(0, len(raw) - 3, 4):
        n = struct.unpack_from("<I", raw, i)[0]
        if n == 0xFFFFFFFF:
            break
        out.append(n)
    return out


def sottochiave(chiave, nome):
    """La sottochiave `nome` o None (maiuscole indifferenti)."""
    try:
        return chiave.get_subkey(nome, raise_on_missing=False)
    except Exception:  # noqa: BLE001 - chiave assente: normale
        return None


def prendi_chiave(hive, percorso: str):
    """La chiave al percorso (con barra iniziale) o None se manca."""
    try:
        return hive.get_key(percorso)
    except Exception:  # noqa: BLE001 - chiave facoltativa assente: normale
        return None


def pulisci(s) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s)) if s is not None else ""
