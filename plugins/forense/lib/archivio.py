"""archivio — apertura di archivi IN MEMORIA e lettura dei loro membri (mai su disco).

Non è un parser: è il codice che il parser `archivi` (skills/archivi) usa per aprire gli
archivi trovati nel volume, e che `flusso.py` usa per rileggere un membro di archivio quando
un parser a valle (documenti, media, cifrati) deve analizzarlo. Sta in `lib/` con gli altri
moduli condivisi. Solo libreria standard: zipfile, tarfile, gzip (niente dipendenze, niente
ruote compilate, niente rete).

Perché esiste. Lo strumento di riferimento apre gli archivi del volume (anche annidati) e tratta i file
contenuti come sorgenti a sé, con un percorso logico che attraversa il contenitore
(`...\\setup.zip\\programma.exe`), così che gli altri artefatti (documenti, media…) siano
trovati anche dentro gli archivi. Questo modulo riproduce quel comportamento SENZA mai
scrivere nulla su disco: l'archivio è letto dall'immagine in un `BytesIO`, i membri sono
iterati in memoria, gli hash calcolati al volo. Nel database del caso finiscono solo i
metadati dei membri (percorso logico, dimensione, hash, tipo): mai il contenuto.

Formati espandibili: ZIP (e TAR, GZIP; .tar.gz è un TAR dentro un GZIP, gestito dalla
ricorsione). Gli OOXML/OPC (docx, xlsx, pptx…), i JAR/APK e gli ODF/EPUB sono tecnicamente
degli ZIP ma NON si espandono: sono documenti o pacchetti, lasciati ai parser di tipo
(come fa lo strumento di riferimento). 7z/RAR/CAB/bzip2/xz si riconoscono ma non si espandono (nessuna libreria in
puro Python affidabile): vanno nei limiti dichiarati.

Protezioni anti «zip-bomb» (classe `Limiti`): profondità di annidamento massima, numero
massimo di membri, byte decompressi totali massimi, rapporto di compressione massimo per
membro, dimensione massima in memoria per membro. I nomi con `..` o percorso assoluto sono
neutralizzati (non si scrive su disco, ma il percorso logico resta pulito e un nome ostile
non può mascherarsi). Ogni limite raggiunto diventa un avviso, non un errore fatale.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import re
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- firme e formati

# Firma dei primi byte -> formato. Solo i formati in ESPANDIBILI vengono aperti.
_FIRME: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"PK\x07\x08", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
    (b"MSCF", "cab"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
)
ESPANDIBILI = frozenset({"zip", "tar", "gzip"})
RICONOSCIUTI_NON_ESPANSI = frozenset({"7z", "rar", "cab", "bzip2", "xz"})

# Estensioni che fanno scattare l'apertura come archivio (più il riconoscimento dalla firma per quelle ambigue).
ESTENSIONI_ARCHIVIO = frozenset({"zip", "tar", "gz", "tgz", "taz", "gzip"})
# Estensioni che SONO zip/compressi ma restano ai parser di tipo (documenti, pacchetti): non si espandono.
ESTENSIONI_NON_ESPANSE = frozenset({
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlam", "pptx", "pptm", "potx", "potm", "ppsx", "ppsm",
    "jar", "war", "ear", "apk", "aar", "ipa", "xpi", "crx",
    "odt", "ods", "odp", "odg", "ott", "ots", "otp", "epub",
    "vsix", "nupkg", "appx", "msix", "whl", "egg",
})

_MARCATORE_TAR = 257  # offset dove un file TAR ha "ustar"


def rileva_formato(testa: bytes, nome: str | None = None) -> str | None:
    """Il formato di un contenitore dai primi byte (e, come ripiego, dal nome), o None.

    Restituisce 'zip', 'tar', 'gzip', '7z', 'rar', 'cab', 'bzip2', 'xz'. Solo quelli in
    ESPANDIBILI vengono poi effettivamente aperti dalle altre funzioni.
    """
    for firma, formato in _FIRME:
        if testa[:len(firma)] == firma:
            return formato
    if len(testa) >= _MARCATORE_TAR + 5 and testa[_MARCATORE_TAR:_MARCATORE_TAR + 5] in (b"ustar", b"ustar"):
        return "tar"
    if testa[_MARCATORE_TAR:_MARCATORE_TAR + 6] == b"ustar\x00" or testa[_MARCATORE_TAR:_MARCATORE_TAR + 8] == b"ustar  \x00":
        return "tar"
    if nome:
        est = nome.rsplit(".", 1)[-1].lower() if "." in nome else ""
        if est in ("tar",):
            return "tar"
        if est in ("gz", "tgz", "taz", "gzip"):
            return "gzip"
        if est == "zip":
            return "zip"
    return None


def pacchetto_non_archivio(dati_zip: bytes, nome: str | None = None) -> str | None:
    """Se uno ZIP è in realtà un documento o un pacchetto (OOXML, ODF, JAR, APK…), ne dà l'etichetta; altrimenti None.

    Questi NON si espandono: sono lasciati ai parser di tipo (documenti) o non interessano. Il controllo
    guarda i nomi caratteristici dentro lo ZIP, non solo l'estensione (un .zip rinominato .docx resta uno zip).
    """
    est = (nome.rsplit(".", 1)[-1].lower() if nome and "." in nome else "")
    try:
        with zipfile.ZipFile(io.BytesIO(dati_zip)) as zf:
            nomi = set(zf.namelist()[:5000])
    except (zipfile.BadZipFile, OSError):
        return None
    if "[Content_Types].xml" in nomi:
        return "OOXML/OPC"
    if "mimetype" in nomi and any(n.startswith("META-INF/") for n in nomi):
        return "ODF/EPUB"
    if "META-INF/MANIFEST.MF" in nomi or "AndroidManifest.xml" in nomi or "classes.dex" in nomi:
        return "JAR/APK"
    if est in ESTENSIONI_NON_ESPANSE:
        return "pacchetto (estensione)"
    return None


# --------------------------------------------------------------------------- tipo del contenuto (firma)

_TIPI = (
    (b"MZ", "eseguibile Windows (PE)"), (b"\x7fELF", "eseguibile ELF"),
    (b"PK\x03\x04", "zip / Office Open XML / jar"), (b"\x1f\x8b", "gzip"), (b"7z\xbc\xaf\x27\x1c", "archivio 7z"),
    (b"Rar!", "archivio rar"), (b"%PDF", "PDF"), (b"{\\rtf", "RTF"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"),
    (b"\xff\xd8\xff", "JPEG"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"GIF8", "GIF"), (b"BM", "BMP"),
    (b"RIFF", "RIFF (wav/avi/webp)"), (b"ID3", "MP3"), (b"OggS", "Ogg"), (b"\x1aE\xdf\xa3", "Matroska/WebM"),
    (b"<?xml", "XML"), (b"#!", "script"),
)


def tipo_da_firma(testa: bytes) -> str | None:
    """Tipo del contenuto dai primi byte (tabella ridotta), 'ftyp' per MP4/AVIF/HEIF, o None."""
    if not testa:
        return "vuoto"
    if len(testa) >= 12 and testa[4:8] == b"ftyp":
        marchio = testa[8:12]
        if marchio[:3] in (b"avi", b"hei", b"mif"):
            return "AVIF/HEIF"
        return "MP4/MOV"
    for firma, nome in _TIPI:
        if testa[:len(firma)] == firma:
            return nome
    return None


def _entropia(dati: bytes) -> float | None:
    if not dati:
        return None
    from collections import Counter
    import math
    n = len(dati)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(dati).values()), 4)


# --------------------------------------------------------------------------- limiti anti-bomba

@dataclass
class Limiti:
    """Protezioni contro gli archivi ostili (zip-bomb) e il consumo di memoria.

    profondita_max   livelli di annidamento (archivio dentro archivio)
    membri_max       numero massimo di membri per archivio (compresi gli annidati)
    byte_totali_max  byte decompressi totali ammessi per un archivio (compresi gli annidati)
    rapporto_max     rapporto massimo decompresso/compresso di un singolo membro (sotto `rapporto_soglia` byte si ignora)
    membro_max       byte massimi tenuti in memoria per un singolo membro
    rapporto_soglia  i membri più piccoli di tanti byte decompressi non fanno scattare il controllo del rapporto
    """
    profondita_max: int = 8
    membri_max: int = 20000
    byte_totali_max: int = 2 << 30
    rapporto_max: int = 500
    membro_max: int = 256 << 20
    rapporto_soglia: int = 1 << 20


@dataclass
class Stato:
    """Contatori vivi durante l'esplorazione di un archivio (condivisi tra i livelli annidati)."""
    byte_totali: int = 0
    n_membri: int = 0
    avvisi: list = field(default_factory=list)

    def avvisa(self, messaggio: str) -> None:
        if messaggio not in self.avvisi:
            self.avvisi.append(messaggio)


@dataclass
class Membro:
    """Un membro di archivio, con i dati che servono a registrarlo in `sorgente` e a rileggerlo."""
    nome_grezzo: str              # nome esatto della voce nel contenitore immediato (serve per riestrarlo)
    percorso_interno: str         # nome neutralizzato (senza '..', senza percorso assoluto), con '/'
    nome_file: str                # ultima parte del percorso interno
    dimensione: int               # byte decompressi (quelli letti, se troncato)
    compresso: int                # byte compressi (0 se ignoto)
    md5: str
    sha1: str
    sha256: str
    tipo_rilevato: str | None
    entropia: float | None
    e_archivio: bool              # è a sua volta un archivio espandibile
    troncato: bool                # letti solo i primi `membro_max` byte
    formato_archivio: str | None = None         # se e_archivio: il formato di QUESTO membro (contenitore dei figli)
    figli: list = field(default_factory=list)   # membri annidati (se e_archivio)


@dataclass
class Risultato:
    """Esito dell'esplorazione di un archivio: l'albero dei membri e i conteggi."""
    formato: str
    membri: list                  # membri di primo livello (ognuno con i propri figli)
    n_membri: int
    byte_decompressi: int
    espanso: bool
    avvisi: list
    pacchetto: str | None = None  # se l'archivio è in realtà un documento/pacchetto non espanso


# --------------------------------------------------------------------------- neutralizzazione dei nomi

_RE_UNITA = re.compile(r"^[A-Za-z]:")


def neutralizza(nome: str) -> tuple[str, bool]:
    """Rende sicuro un nome di voce: '\\'→'/', via unità e radice, via i componenti '.' e '..'.

    Restituisce (percorso_pulito, cambiato). Non si scrive mai su disco: serve solo a tenere pulito il
    percorso logico e a impedire che un nome ostile (`..\\..\\System32\\x`) si mascheri.
    """
    orig = nome
    n = nome.replace("\\", "/")
    n = _RE_UNITA.sub("", n)
    parti = []
    for p in n.split("/"):
        if p in ("", ".", ".."):
            continue
        parti.append(p)
    pulito = "/".join(parti)
    return pulito, (pulito != orig.replace("\\", "/").lstrip("/"))


# --------------------------------------------------------------------------- hash in flusso (in memoria)

def _impronte(dati: bytes) -> tuple[str, str, str]:
    return (hashlib.md5(dati).hexdigest(), hashlib.sha1(dati).hexdigest(), hashlib.sha256(dati).hexdigest())


# --------------------------------------------------------------------------- iterazione dei membri grezzi

def _voci_zip(dati: bytes):
    """(nome_grezzo, dimensione_dichiarata, compresso, apri()->bytes) per ogni file regolare di uno ZIP."""
    zf = zipfile.ZipFile(io.BytesIO(dati))
    for zi in zf.infolist():
        if zi.is_dir():
            continue
        yield zi.filename, zi.file_size, zi.compress_size, (lambda zi=zi: zf.open(zi))


def _voci_tar(dati: bytes):
    tf = tarfile.open(fileobj=io.BytesIO(dati), mode="r:")
    for ti in tf.getmembers():
        if not ti.isfile():
            continue
        yield ti.name, ti.size, ti.size, (lambda ti=ti: tf.extractfile(ti))


def _voci_gzip(dati: bytes, nome_contenitore: str | None):
    """Il gzip ha un solo membro (il flusso decompresso). Il nome interno viene dall'intestazione o dal contenitore."""
    nome = None
    if len(dati) > 10 and dati[3] & 0x08:                      # FLG.FNAME: nome originale nell'intestazione
        fine = dati.find(b"\x00", 10)
        if 10 < fine < 10 + 4096:
            nome = dati[10:fine].decode("latin-1", "replace")
    if not nome:
        base = (nome_contenitore or "membro").replace("\\", "/").rsplit("/", 1)[-1]
        nome = re.sub(r"\.(gz|tgz|taz|gzip)$", "", base, flags=re.IGNORECASE) or base
        if nome.lower().endswith(".tgz") or (nome_contenitore or "").lower().endswith(".tgz"):
            nome = re.sub(r"\.tgz$", ".tar", nome, flags=re.IGNORECASE)

    def apri():
        return gzip.GzipFile(fileobj=io.BytesIO(dati))
    yield nome, 0, len(dati), apri


def _itera(dati: bytes, formato: str, nome_contenitore: str | None = None):
    if formato == "zip":
        return _voci_zip(dati)
    if formato == "tar":
        return _voci_tar(dati)
    if formato == "gzip":
        return _voci_gzip(dati, nome_contenitore)
    raise ValueError(f"formato non espandibile: {formato}")


def _leggi_flusso(apri, cap: int) -> tuple[bytes, bool]:
    """Legge al più `cap` byte da uno stream di membro, in memoria. Restituisce (dati, troncato)."""
    out = bytearray()
    with apri() as fp:
        while len(out) <= cap:
            blocco = fp.read(1 << 20)
            if not blocco:
                return bytes(out), False
            out += blocco
    return bytes(out[:cap]), True


# --------------------------------------------------------------------------- esplorazione (per il parser archivi)

def esplora(dati: bytes, formato: str, limiti: Limiti | None = None, nome_contenitore: str | None = None,
            profondita: int = 1, stato: Stato | None = None) -> Risultato:
    """Apre un archivio in memoria e descrive i suoi membri (ricorsivamente per gli archivi annidati).

    Non scrive nulla su disco e non esegue nulla. Restituisce un `Risultato` con l'albero dei
    `Membro` (ciascuno con hash, tipo e, se è un archivio, i propri figli) e i conteggi.
    Le protezioni di `limiti` fermano un archivio ostile senza sollevare: ciò che non si è
    potuto espandere resta tra gli `avvisi`.
    """
    limiti = limiti or Limiti()
    stato = stato if stato is not None else Stato()
    membri: list = []
    if formato not in ESPANDIBILI:
        return Risultato(formato, [], 0, 0, False, stato.avvisi)
    # ZIP che in realtà è un documento o un pacchetto: non si espande
    if formato == "zip":
        etichetta = pacchetto_non_archivio(dati, nome_contenitore)
        if etichetta:
            return Risultato(formato, [], 0, 0, False, stato.avvisi, pacchetto=etichetta)
    try:
        voci = list(_itera(dati, formato, nome_contenitore))
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, struct.error, ValueError) as e:
        stato.avvisa(f"archivio {formato} non apribile: {type(e).__name__}")
        return Risultato(formato, [], 0, 0, False, stato.avvisi)

    for nome_grezzo, dim_dich, compresso, apri in voci:
        if stato.n_membri >= limiti.membri_max:
            stato.avvisa(f"troppi membri (oltre {limiti.membri_max}): archivio troncato")
            break
        if stato.byte_totali >= limiti.byte_totali_max:
            stato.avvisa(f"byte decompressi oltre il limite ({limiti.byte_totali_max}): archivio troncato")
            break
        # controllo del rapporto di compressione (sospetta bomba): dato dichiarato, prima di leggere
        if (compresso and dim_dich and dim_dich >= limiti.rapporto_soglia
                and dim_dich / max(1, compresso) > limiti.rapporto_max):
            stato.avvisa(f"membro saltato per rapporto di compressione sospetto ({dim_dich}/{compresso}): {nome_grezzo}")
            stato.n_membri += 1
            continue
        cap = min(limiti.membro_max, limiti.byte_totali_max - stato.byte_totali)
        try:
            contenuto, troncato = _leggi_flusso(apri, cap)
        except Exception as e:                       # zlib.error, BadZipFile, EOFError… su un membro rotto: non ferma gli altri
            stato.avvisa(f"membro non leggibile ({type(e).__name__}): {nome_grezzo}")
            stato.n_membri += 1
            continue
        stato.n_membri += 1
        stato.byte_totali += len(contenuto)
        pulito, cambiato = neutralizza(nome_grezzo)
        if cambiato:
            stato.avvisa(f"nome neutralizzato (percorso traversale o assoluto): {nome_grezzo!r} -> {pulito!r}")
        if not pulito:
            pulito = f"membro_{stato.n_membri}"
        md5, sha1, sha256 = _impronte(contenuto)
        testa = contenuto[:4096]
        formato_figlio = rileva_formato(testa, pulito)
        est = pulito.rsplit(".", 1)[-1].lower() if "." in pulito.rsplit("/", 1)[-1] else ""
        e_arch = (formato_figlio in ESPANDIBILI and est not in ESTENSIONI_NON_ESPANSE
                  and not (formato_figlio == "zip" and pacchetto_non_archivio(contenuto, pulito)))
        m = Membro(nome_grezzo=nome_grezzo, percorso_interno=pulito, nome_file=pulito.rsplit("/", 1)[-1],
                   dimensione=len(contenuto), compresso=compresso or 0, md5=md5, sha1=sha1, sha256=sha256,
                   tipo_rilevato=tipo_da_firma(testa), entropia=_entropia(testa), e_archivio=bool(e_arch),
                   troncato=troncato, formato_archivio=(formato_figlio if e_arch else None))
        if troncato:
            stato.avvisa(f"membro troncato a {cap} byte: {pulito}")
        if e_arch and not troncato and profondita < limiti.profondita_max:
            sotto = esplora(contenuto, formato_figlio, limiti, pulito, profondita + 1, stato)
            m.figli = sotto.membri
        elif e_arch and profondita >= limiti.profondita_max:
            stato.avvisa(f"profondità massima ({limiti.profondita_max}) raggiunta: {pulito} non espanso")
        membri.append(m)

    return Risultato(formato, membri, stato.n_membri, stato.byte_totali, True, stato.avvisi)


# --------------------------------------------------------------------------- estrazione di un membro (per il lettore a valle)

def estrai_uno(dati: bytes, formato: str, nome_grezzo: str, limiti: Limiti | None = None, cap: int | None = None) -> bytes:
    """I byte di un singolo membro (al più `cap`, predefinito `membro_max`), estratti dal contenitore in memoria.

    `nome_grezzo` è il nome esatto della voce (quello salvato come attributo `membro_nome`).
    Solleva KeyError se il membro non c'è. Usata dal lettore a valle per rileggere un membro in flusso.
    Per i livelli INTERMEDI di una catena annidata il chiamante passa un `cap` grande (il contenitore
    interno va letto per intero, la sua directory sta in fondo); per il membro finale basta `membro_max`.
    """
    limiti = limiti or Limiti()
    cap = limiti.membro_max if cap is None else cap
    if formato == "zip":
        with zipfile.ZipFile(io.BytesIO(dati)) as zf:
            zi = next((z for z in zf.infolist() if z.filename == nome_grezzo and not z.is_dir()), None)
            if zi is None:
                raise KeyError(nome_grezzo)
            dati_m, _ = _leggi_flusso(lambda: zf.open(zi), cap)
            return dati_m
    if formato == "tar":
        with tarfile.open(fileobj=io.BytesIO(dati), mode="r:") as tf:
            ti = tf.getmember(nome_grezzo)
            fp = tf.extractfile(ti)
            if fp is None:
                raise KeyError(nome_grezzo)
            with fp:
                return fp.read(cap)
    if formato == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(dati)) as fp:
            return fp.read(cap)
    raise ValueError(f"formato non espandibile: {formato}")


def conta(risultato: Risultato) -> tuple[int, int, int]:
    """(numero di membri nell'albero, numero di archivi annidati, profondità massima)."""
    tot = archivi = 0
    prof = 0

    def visita(membri, livello):
        nonlocal tot, archivi, prof
        prof = max(prof, livello)
        for m in membri:
            tot += 1
            if m.e_archivio and m.figli:
                archivi += 1
                visita(m.figli, livello + 1)
    visita(risultato.membri, 1)
    return tot, archivi, prof
