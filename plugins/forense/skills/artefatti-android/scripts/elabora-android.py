# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Elabora l'acquisizione della partizione /data di un telefono Android: crea il caso e lancia i parser.

    uv run elabora-android.py --caso CASO --sorgente CARTELLA|ARCHIVIO.tar[.gz|.tgz|.bz2|.xz]
                              [--nome TESTO] [--ambito A1] [--solo PARSER[,PARSER...]] [--senza-hash]
                              [--senza-parser] [--max-membri N] [--max-byte-estratti N]
                              [--rapporto-max N] [--soglia-rapporto BYTE]

Ingresso
- una CARTELLA già estratta con struttura `data/...` (o che parte da `data/`: si cercano i file con modelli `**/...`);
  i parser leggono direttamente la cartella, in sola lettura: non si copia nulla;
- un ARCHIVIO TAR (anche .tar.gz): letto IN FLUSSO con `tarfile` (modo `r|*`), una sola passata, senza mai
  scrivere l'archivio su disco. Si scrivono in `CASO/estratti/A1/<percorso>` SOLO i file che servono ai parser e
  il cui contenuto torna: database SQLite (firma `SQLite format 3`) e i loro WAL (firma WAL), XML di Android
  (testo senza NUL o ABX), usagestats e `mappings` in protobuf (struttura decodificabile per intero), file di testo (`build.prop`, `packages.list`, `bt_config.conf`). Tutto il resto (APK, `.so`,
  `.dex`, eseguibili, media, cache, allegati MMS, media di WhatsApp) NON si scrive mai: si registrano percorso, dimensione, date, hash
  (MD5, SHA-1, SHA-256 calcolati mentre il file scorre) e collegamento simbolico.

Protezioni (stessa politica di `archivi`/`lib/archivio.py`): nomi con `..` o assoluti scartati e contati; limite al
numero di membri (`--max-membri`), ai byte scritti su disco (`--max-byte-estratti`) e al rapporto tra byte
decompressi e compressi (`--rapporto-max`, attivo oltre `--soglia-rapporto` byte decompressi: contro le
«zip-bomb»); un file scritto su disco che non supera il controllo del contenuto viene cancellato. Un archivio
troncato (download incompleto, `unexpected end of data`) non è un errore fatale: si elabora quanto letto e il
riepilogo dice `troncato: true`.

Ogni file ha una riga in `sorgente` (tipo `file`, sotto una sorgente `archivio` o `cartella`) e, se estratto, in
`estratto`. Rilanciare lo stesso comando non crea doppioni.

Uscita: una riga JSON con il riepilogo (membri, estratti, rifiutati, troncato, esito di ogni parser). Codici:
0 finito, 1 errore fatale, 2 argomenti sbagliati.

Limite di fondo: i file di /data con cifratura FBE (Android 7+) sono illeggibili se l'acquisizione non è già
decifrata: i file `*.db` senza la firma SQLite sono contati in `non_sqlite` e il riepilogo lo segnala.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import zlib
import lzma
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
import protobuf_minimo as pb   # noqa: E402
import tempo              # noqa: E402
from immagine import modello_a_regex   # noqa: E402

SKILL = Path(__file__).resolve().parents[1]
BROWSER_TOML = PLUGIN / "skills" / "artefatti-browser" / "parser.toml"
BLOCCO = 1 << 20
CAP_SQLITE = 4 << 30           # byte: un database più grande non si scrive su disco
CAP_TESTO = 256 << 20          # byte: XML/testo di configurazione
CAP_TESTA = 64 << 10           # byte guardati per decidere se un file è testo
CAP_USAGESTATS = 128 << 20     # byte: un file usagestats (XML o protobuf) più grande non si scrive

NOMI_SQLITE = {"mmssms.db", "bugle_db", "calllog.db", "contacts2.db", "accounts_ce.db", "accounts_de.db",
               "msgstore.db", "wa.db", "cache4.db", "history", "web data", "favicons", "top sites", "shortcuts", "network action predictor", "cookies",
               "places.sqlite", "cookies.sqlite", "formhistory.sqlite", "favicons.sqlite"}
NOMI_XML = {"packages.xml", "wificonfigstore.xml", "settings_global.xml", "settings_secure.xml",
            "settings_system.xml"}
NOMI_TESTO = {"build.prop", "packages.list", "bt_config.conf"}


def modelli_ingresso() -> list[str]:
    """I modelli `ingresso` dei parser Android (di questa skill e le voci Android di sqlite-browser)."""
    modelli = []
    for v in parser_comune.leggi_registro(SKILL / "parser.toml"):
        modelli += v["ingresso"]
    for v in parser_comune.leggi_registro(BROWSER_TOML):
        if v["nome"] == "sqlite-browser":
            modelli += [m for m in v["ingresso"] if "app_chrome" in m or "app_sbrowser" in m]
        elif v["nome"] == "firefox":
            modelli += [m for m in v["ingresso"] if m.startswith("**/org.mozilla.")]
    return modelli


def categoria_di(nome: str, regex: list) -> str | None:
    """'sqlite', 'wal', 'xml', 'testo', 'usagestats' o None se nessun parser Android legge quel file."""
    if not any(r.match(nome) for r in regex):
        return None
    base = nome.rsplit("/", 1)[-1].lower()
    if base.endswith("-wal"):
        return "wal"
    if "/usagestats/" in "/" + nome.lower():
        return "usagestats"
    if base in NOMI_SQLITE:
        return "sqlite"
    if base in NOMI_XML:
        return "xml"
    if base in NOMI_TESTO:
        return "testo"
    return None


def nome_sicuro(grezzo: str) -> str | None:
    """Il nome del membro normalizzato (barre '/', senza './' iniziale) o None se è assoluto, ha '..' o NUL."""
    n = grezzo.replace("\\", "/")
    if "\x00" in n or n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return None
    parti = [p for p in n.split("/") if p not in ("", ".")]
    if not parti or ".." in parti:
        return None
    return "/".join(parti)


def sembra_testo(blocco: bytes) -> bool:
    if b"\x00" in blocco:
        return False
    controlli = sum(1 for b in blocco if b < 9 or 13 < b < 32)
    return controlli * 100 <= max(len(blocco), 1)


def blocco_valido(categoria: str, testa: bytes) -> bool:
    """Il controllo sul contenuto, sul primo blocco, prima di scrivere su disco."""
    if categoria == "sqlite":
        return testa[:16] == android.FIRMA_SQLITE
    if categoria == "wal":
        return testa[:4] in android.FIRMA_WAL
    if categoria in ("xml", "usagestats"):
        if testa[:4] == android.FIRMA_ABX:
            return True
        t = testa.lstrip(b"\xef\xbb\xbf \t\r\n")
        if t[:1] == b"<":
            return sembra_testo(testa) and b"<!entity" not in testa.lower() and b"<!doctype" not in testa.lower()
        return categoria == "usagestats" and pb.prefisso_valido(testa)     # protobuf (Android 10+) e `mappings`
    return sembra_testo(testa)             # testo


def e_protobuf(testa: bytes) -> bool:
    """Un file usagestats che non è XML né ABX: protobuf (Android 10+)."""
    t = testa.lstrip(b"\xef\xbb\xbf \t\r\n")
    return testa[:4] != android.FIRMA_ABX and t[:1] != b"<"


def protobuf_completo(percorso: Path) -> bool:
    """Il file protobuf scritto si decodifica per intero (è già sul disco, di dimensione limitata)."""
    try:
        for _ in pb.campi(percorso.read_bytes()):
            pass
        return True
    except pb.ErroreProtobuf:
        return False


class Fermata(Exception):
    """Protezione scattata (rapporto di compressione sospetto): si smette di leggere l'archivio."""


class Contatore:
    """Avvolge il file dell'archivio e conta i byte compressi letti (per il rapporto di compressione)."""

    def __init__(self, f):
        self.f = f
        self.letti = 0

    def read(self, n=-1):
        b = self.f.read(n)
        self.letti += len(b)
        return b

    def tell(self):
        return self.f.tell()


class Stato:
    def __init__(self):
        self.membri = 0
        self.file = 0
        self.estratti = 0
        self.byte_estratti = 0
        self.rifiutati: list[str] = []
        self.non_sqlite = 0
        self.usagestats_protobuf = 0          # file usagestats protobuf (e `mappings`) scritti: li decodifica app.py
        self.usagestats_non_validi = 0         # file usagestats né XML né protobuf valido: non scritti
        self.nomi_scartati = 0
        self.troncato = False
        self.fermato: str | None = None
        self.ultimo: str | None = None
        self.testa = b""                       # primi byte dell'ultimo file letto (per la firma degli allegati)
        self.alias_scartati = 0                # file sotto un alias (data/data) con lo stesso contenuto del reale
        self.alias_diversi = 0                 # file sotto un alias con contenuto diverso dal reale: tenuti entrambi
        self.annotazioni: list[tuple[str, str]] = []     # (percorso reale, percorso alias) da scrivere come attributo


def _hash_nuovi(senza_hash: bool):
    return None if senza_hash else (hashlib.md5(), hashlib.sha1(), hashlib.sha256())


def _esadecimali(h):
    return (None, None, None) if h is None else tuple(x.hexdigest() for x in h)


def tratta_file(nome: str, lettura, dimensione: int, categoria: str | None, base: Path, stato: Stato, args,
                controllo=None):
    """Legge un file in flusso (`lettura(n)` -> bytes), ne calcola gli hash e, se serve ai parser e il contenuto
    torna, lo scrive in `base/<nome>`. Restituisce (percorso_scritto o None, (md5, sha1, sha256))."""
    h = _hash_nuovi(args.senza_hash)
    out = None
    tmp = None
    scritti = 0
    rifiutato = False
    cap = CAP_SQLITE if categoria in ("sqlite", "wal") else CAP_USAGESTATS if categoria == "usagestats" else CAP_TESTO
    primo = True
    primo_blocco = True
    stato.testa = b""
    solo_testo = False
    protobuf = False
    try:
        while True:
            blocco = lettura(BLOCCO)
            if not blocco:
                break
            if controllo:
                controllo()
            if primo_blocco:
                primo_blocco = False
                stato.testa = bytes(blocco[:64])
            if h:
                for x in h:
                    x.update(blocco)
            if categoria and not rifiutato:
                if primo:
                    primo = False
                    if not blocco_valido(categoria, blocco[:CAP_TESTA]):
                        rifiutato = True
                        if categoria in ("sqlite", "wal"):
                            stato.non_sqlite += 1
                        if categoria == "usagestats":
                            stato.usagestats_non_validi += 1
                        stato.rifiutati.append(nome)
                        continue
                    if dimensione > cap or stato.byte_estratti + dimensione > args.max_byte_estratti:
                        rifiutato = True
                        stato.rifiutati.append(nome + " (troppo grande)")
                        continue
                    dest = base / nome
                    if not str(os.path.realpath(dest)).startswith(str(os.path.realpath(base)) + os.sep):
                        rifiutato = True
                        stato.rifiutati.append(nome + " (fuori dalla cartella)")
                        continue
                    protobuf = categoria == "usagestats" and e_protobuf(blocco)
                    solo_testo = not protobuf and (categoria == "testo" or (
                        blocco[:4] != android.FIRMA_ABX and categoria != "sqlite" and categoria != "wal"))
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    tmp = dest.with_name(dest.name + ".parziale")
                    out = open(tmp, "wb")
                elif solo_testo and not sembra_testo(blocco):
                    rifiutato = True
                    stato.rifiutati.append(nome + " (contenuto non testo)")
                    out.close()
                    out = None
                    tmp.unlink(missing_ok=True)
                    tmp = None
                    continue
                if out is not None:
                    out.write(blocco)
                    scritti += len(blocco)
        if out is not None:
            out.close()
            out = None
            if protobuf and not protobuf_completo(tmp):
                stato.usagestats_non_validi += 1
                stato.rifiutati.append(nome + " (protobuf non valido)")
                tmp.unlink(missing_ok=True)
                tmp = None
                return None, _esadecimali(h), 0
            finale = tmp.with_name(tmp.name[:-len(".parziale")])
            os.replace(tmp, finale)
            if protobuf:
                stato.usagestats_protobuf += 1
            tmp = None
            stato.estratti += 1
            stato.byte_estratti += scritti
            return finale, _esadecimali(h), scritti
        return None, _esadecimali(h), 0
    finally:
        if out is not None:
            out.close()
        if tmp is not None:
            tmp.unlink(missing_ok=True)       # archivio troncato a metà di un file: nessun file parziale


def e_allegato(nome: str) -> bool:
    """Un file che i database delle app citano come allegato: gli MMS (`app_parts/`), i media di WhatsApp
    (`Android/media/com.whatsapp*/` o `WhatsApp/`) e le cartelle `files/` e `cache/` di Google Messages."""
    n = "/" + nome.lower()
    return ("/app_parts/" in n or "/android/media/com.whatsapp" in n or "/whatsapp/media/" in n
            or "/com.google.android.apps.messaging/files/" in n or "/com.google.android.apps.messaging/cache/" in n)


def firma_allegato(nome: str, testa: bytes) -> str | None:
    """Gli allegati (MMS, Google Messages, WhatsApp) non si scrivono mai: del file si tiene il tipo dedotto dalla firma,
    calcolato sul primo blocco mentre scorre in flusso (colonna `tipo_rilevato` di `sorgente`, letta dai parser dei
    messaggi)."""
    return android.tipo_da_firma(testa) if e_allegato(nome) and testa else None


def riga_sorgente(nome, padre, dimensione, mtime, hashes, link=None, firma=None):
    r = {"tipo": "file", "padre_id": padre, "percorso": nome, "voce_mft": nome[-240:], "dimensione": dimensione,
         "md5": hashes[0], "sha1": hashes[1], "sha256": hashes[2]}
    if mtime:
        i = tempo.da_epoch(int(mtime))
        r["modificato_utc"] = i.iso if i else None
    if link:
        r["collegamento_a"] = link
    if firma:
        r["tipo_rilevato"] = firma
    return r


def padre_del_caso(caso, tipo: str, nome: str, percorso_origine: str) -> int:
    r = caso.db.execute("SELECT sorgente_id FROM sorgente WHERE tipo = ? AND percorso = ?", (tipo, nome)).fetchone()
    if r:
        return r[0]
    sid = caso.aggiungi_sorgente(tipo, nome)
    caso.attributo_sorgente(sid, "percorso_origine", percorso_origine)
    return sid


class Doppioni:
    """Il file di /data che sta sotto due nomi (`data/data/...` alias di `data/user/0/...`) si registra una volta sola.

    I file con nome reale si registrano subito e si ricordano (hash, dimensione, data); quelli con nome alias restano in
    attesa fino a fine passata, perché nell'archivio possono venire prima o dopo il reale. In `risolvi`: stesso contenuto
    -> l'alias si scarta (e il file scritto si cancella), contenuto diverso -> si tengono entrambi, nessun reale -> si
    tiene l'alias (se il reale è un hard link verso di lui, il file prende il nome reale)."""

    def __init__(self):
        self.reali: dict[str, dict] = {}
        self.attesa: dict[str, list[dict]] = {}
        self.hard: dict[str, dict] = {}              # chiave -> riga `sorgente` dell'hard link reale verso un alias

    def ricorda(self, chiave: str, info: dict) -> None:
        self.reali[chiave] = info

    def metti_in_attesa(self, chiave: str, voce: dict) -> None:
        self.attesa.setdefault(chiave, []).append(voce)


def stessa_cosa(a: dict, b: dict) -> bool:
    """Due file di /data sono lo stesso contenuto: stesso inode, stesso SHA-256 o (senza hash) stessa dimensione e data."""
    if a.get("inode") is not None and a.get("inode") == b.get("inode"):
        return True
    if a.get("sha256") and b.get("sha256"):
        return a["sha256"] == b["sha256"] and a["size"] == b["size"]
    return a["size"] == b["size"] and a.get("mtime") == b.get("mtime")


def _togli_file(scritto: Path | None, base: Path) -> None:
    """Cancella un file scritto e le cartelle rimaste vuote (fino a `base` esclusa)."""
    if scritto is None:
        return
    scritto.unlink(missing_ok=True)
    _togli_cartelle_vuote(scritto.parent, base)


def _togli_cartelle_vuote(d: Path, base: Path) -> None:
    while d != base and base in d.parents:
        try:
            d.rmdir()
        except OSError:
            break
        d = d.parent


def registra_file(caso, padre: int, riga: dict, scritto: Path | None, categoria, hashes, righe: list) -> None:
    """Un file letto in flusso: se scritto su disco ha subito la sua sorgente e l'estratto, altrimenti la riga va in blocco."""
    if scritto is None:
        righe.append(riga)
        return
    sid = caso.cerca_sorgente(riga["percorso"], padre_id=padre)
    if sid is None:
        sid = caso.aggiungi_sorgente(**riga)
    caso.salva_hash(sid, *hashes)
    cat = {"sqlite": "sqlite", "wal": "sqlite_ausiliario"}.get(categoria, "testo")
    caso.registra_estratto(sid, scritto, cat, scritto.stat().st_size, *hashes)


def risolvi_doppioni(caso, padre: int, base: Path, dop: Doppioni, righe: list, stato: Stato) -> None:
    for chiave, voci in dop.attesa.items():
        reale = dop.reali.get(chiave)
        for v in voci:
            if reale is not None and stessa_cosa(reale, v["info"]):
                _togli_file(v["scritto"], base)
                if v["scritto"] is not None:
                    stato.estratti -= 1
                    stato.byte_estratti -= v["info"]["size"]
                stato.alias_scartati += 1
                stato.annotazioni.append((chiave, v["nome"]))
                continue
            if reale is not None:
                stato.alias_diversi += 1
            elif chiave in dop.hard:            # il nome reale è un hard link verso questo file: ne prende il nome
                riga_link = dop.hard.pop(chiave)
                if riga_link in righe:
                    righe.remove(riga_link)
                v["riga"].update(percorso=chiave, voce_mft=chiave[-240:])
                if v["scritto"] is not None:
                    nuovo = base / chiave
                    nuovo.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(v["scritto"], nuovo)
                    _togli_cartelle_vuote(v["scritto"].parent, base)
                    v["scritto"] = nuovo
                stato.annotazioni.append((chiave, v["nome"]))
            registra_file(caso, padre, v["riga"], v["scritto"], v["categoria"], v["hashes"], righe)


def da_archivio(caso, es, sorgente: Path, base: Path, padre: int, regex, stato: Stato, args):
    """Passata unica sul TAR in flusso. Restituisce l'elenco delle righe di `sorgente` da inserire."""
    righe: list[dict] = []
    dop = Doppioni()
    try:
        with open(sorgente, "rb") as f:
            contatore = Contatore(f)
            t = tarfile.open(fileobj=contatore, mode="r|*")

            def controllo():
                """Anti zip-bomb: rapporto tra byte decompressi e compressi letti finora."""
                dec = t.fileobj.tell()
                if dec > args.soglia_rapporto and contatore.letti and dec / contatore.letti > args.rapporto_max:
                    raise Fermata(f"rapporto di compressione sospetto ({dec / contatore.letti:.0f}:1 oltre "
                                  f"{args.soglia_rapporto} byte decompressi): sospetta zip-bomb")
            for m in t:
                stato.membri += 1
                if stato.membri > args.max_membri:
                    stato.fermato = f"oltre {args.max_membri} membri"
                    break
                nome = nome_sicuro(m.name)
                if nome is None:
                    stato.nomi_scartati += 1
                    continue
                stato.ultimo = nome
                if m.issym() or m.islnk():
                    riga = riga_sorgente(nome, padre, 0, m.mtime, (None, None, None), link=m.linkname)
                    righe.append(riga)
                    if m.islnk():                    # hard link reale -> file letto sotto il nome alias
                        chiave, e_alias = android.chiave_alias(nome)
                        destinazione = nome_sicuro(m.linkname)
                        if not e_alias and destinazione and android.chiave_alias(destinazione) == (chiave, True):
                            dop.hard[chiave] = riga
                    continue
                if not m.isfile():
                    continue
                stato.file += 1
                categoria = categoria_di(nome, regex)
                lettore = t.extractfile(m)
                scritto, hashes, _n = tratta_file(nome, lettore.read, m.size, categoria, base, stato, args,
                                                  controllo=controllo)
                riga = riga_sorgente(nome, padre, m.size, m.mtime, hashes, firma=firma_allegato(nome, stato.testa))
                chiave, e_alias = android.chiave_alias(nome)
                if android.sotto_alias(nome):
                    info = {"sha256": hashes[2], "size": m.size, "mtime": int(m.mtime or 0)}
                    if e_alias:
                        dop.metti_in_attesa(chiave, {"nome": nome, "riga": riga, "scritto": scritto,
                                                     "categoria": categoria, "hashes": hashes, "info": info})
                        continue
                    dop.ricorda(chiave, info)
                registra_file(caso, padre, riga, scritto, categoria, hashes, righe)
    except Fermata as e:
        stato.fermato = str(e)
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError) as e:
        stato.troncato = True
        es.avviso(f"archivio troncato o illeggibile dopo {stato.membri} membri (ultimo: {stato.ultimo}): "
                  f"{type(e).__name__}: {e}", dove="archivio")
    risolvi_doppioni(caso, padre, base, dop, righe, stato)
    return righe


def da_cartella(caso, es, sorgente: Path, padre: int, regex, stato: Stato, args):
    """Cartella già estratta: nessuna copia. Si registrano metadati e hash dei file che i parser non leggono."""
    righe: list[dict] = []
    dop = Doppioni()
    for cartella, sotto, nomi in os.walk(sorgente, followlinks=False):
        sotto.sort()
        for d in sotto:                                # collegamenti simbolici a cartelle (data/data -> user/0): non si seguono
            pd = Path(cartella) / d
            if pd.is_symlink():
                righe.append(riga_sorgente(pd.relative_to(sorgente).as_posix(), padre, 0, pd.lstat().st_mtime,
                                           (None, None, None), link=os.readlink(pd)))
        for nome_file in sorted(nomi):
            p = Path(cartella) / nome_file
            nome = p.relative_to(sorgente).as_posix()
            stato.membri += 1
            if stato.membri > args.max_membri:
                stato.fermato = f"oltre {args.max_membri} membri"
                return righe
            if p.is_symlink():
                righe.append(riga_sorgente(nome, padre, 0, p.lstat().st_mtime, (None, None, None),
                                           link=os.readlink(p)))
                continue
            if not p.is_file():
                continue
            stato.file += 1
            stato.ultimo = nome
            if categoria_di(nome, regex):
                continue                               # lo leggono i parser, direttamente dalla cartella
            st = p.stat()
            h = _hash_nuovi(args.senza_hash)
            testa = b""
            legge = bool(h) or e_allegato(nome)            # senza hash, solo gli allegati (primo blocco)
            try:
                if legge:
                    with open(p, "rb") as f:
                        primo = True
                        while b := f.read(BLOCCO):
                            if primo:
                                primo = False
                                testa = b[:64]
                            for x in h or ():
                                x.update(b)
                            if not h:
                                break
            except OSError as e:
                es.errore("file non leggibile", dove=nome, eccezione=e)
                h = None
            hashes = _esadecimali(h)
            riga = riga_sorgente(nome, padre, st.st_size, st.st_mtime, hashes, firma=firma_allegato(nome, testa))
            if android.sotto_alias(nome):
                chiave, e_alias = android.chiave_alias(nome)
                info = {"sha256": hashes[2], "size": st.st_size, "mtime": int(st.st_mtime),
                        "inode": (st.st_dev, st.st_ino)}
                if e_alias:
                    dop.metti_in_attesa(chiave, {"nome": nome, "riga": riga, "scritto": None, "categoria": None,
                                                 "hashes": hashes, "info": info})
                    continue
                dop.ricorda(chiave, info)
            righe.append(riga)
    risolvi_doppioni(caso, padre, sorgente, dop, righe, stato)
    return righe


def ultima_riga_json(testo: str):
    for riga in reversed(testo.strip().splitlines()):
        if riga.startswith("{"):
            try:
                return json.loads(riga)
            except json.JSONDecodeError:
                return None
    return None


def principale(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Elabora l'acquisizione /data di un telefono Android")
    ap.add_argument("--caso", required=True, help="cartella del caso (si crea se manca)")
    ap.add_argument("--sorgente", required=True, help="cartella estratta o archivio TAR (.tar, .tar.gz, ...)")
    ap.add_argument("--ambito", default="A1", help="sigla dell'acquisizione (predefinita A1)")
    ap.add_argument("--solo", default=None, help="parser da lanciare, separati da virgola (predefinito: tutti)")
    ap.add_argument("--senza-hash", action="store_true", help="non calcolare gli hash dei file non estratti")
    ap.add_argument("--senza-parser", action="store_true", help="prepara il caso ma non lancia i parser")
    ap.add_argument("--max-membri", type=int, default=5_000_000)
    ap.add_argument("--max-byte-estratti", type=int, default=16 << 30)
    ap.add_argument("--rapporto-max", type=float, default=200.0,
                    help="rapporto massimo byte decompressi/compressi (anti zip-bomb)")
    ap.add_argument("--soglia-rapporto", type=int, default=1 << 30,
                    help="il controllo del rapporto scatta solo oltre questi byte decompressi")
    args = ap.parse_args(argv)
    sorgente = Path(args.sorgente).expanduser()
    if not sorgente.exists():
        print(f"errore: sorgente inesistente: {sorgente}", file=sys.stderr)
        return 2
    cartella = Path(args.caso).expanduser().resolve()
    if sorgente.is_dir() and (cartella == sorgente.resolve() or sorgente.resolve() in cartella.parents):
        print("errore: la cartella del caso non può stare dentro la cartella dell'evidenza", file=sys.stderr)
        return 2
    if PLUGIN in cartella.parents:
        print("errore: la cartella del caso non può stare dentro il plugin", file=sys.stderr)
        return 2
    voci = [v for v in parser_comune.leggi_registro(SKILL / "parser.toml") if v["attivo"]]
    if args.solo:
        voluti = {x.strip() for x in args.solo.split(",") if x.strip()}
        sconosciuti = voluti - {v["nome"] for v in voci} - {"sqlite-browser", "firefox"}
        if sconosciuti:
            print(f"errore: parser sconosciuti: {', '.join(sorted(sconosciuti))}", file=sys.stderr)
            return 2
        voci = [v for v in voci if v["nome"] in voluti]
    try:
        caso = casodb.apri(cartella, crea=True)
    except (casodb.ErroreCaso, OSError) as e:
        print(f"errore: impossibile aprire o creare il caso: {e}", file=sys.stderr)
        return 1
    regex = [modello_a_regex(m) for m in modelli_ingresso()]
    stato = Stato()
    es = caso.inizia_esecuzione(fase="elabora-android", parser=None, versione="1.0", ambito=args.ambito,
                                comando=["elabora-android.py"] + list(sys.argv[1:] if argv is None else argv))
    codice = 0
    try:
        with es:
            e_cartella = sorgente.is_dir()
            padre = padre_del_caso(caso, "cartella" if e_cartella else "archivio", sorgente.name, str(sorgente.resolve()))
            base = cartella / "estratti" / args.ambito
            if e_cartella:
                righe = da_cartella(caso, es, sorgente, padre, regex, stato, args)
                ingresso = sorgente
            else:
                base.mkdir(parents=True, exist_ok=True)
                righe = da_archivio(caso, es, sorgente, base, padre, regex, stato, args)
                ingresso = base
            es.conta_ingresso(stato.membri)
            caso.aggiungi_sorgenti(righe)
            for reale, alias in stato.annotazioni:
                sid_reale = caso.cerca_sorgente(reale, padre_id=padre)
                if sid_reale is not None:
                    caso.imposta_attributo(sid_reale, "alias_percorso", alias)
            if stato.alias_scartati or stato.alias_diversi:
                es.avviso(f"{stato.alias_scartati} file sotto `data/data` (alias di `data/user/0`) con lo stesso "
                          f"contenuto del file reale: registrati una volta sola"
                          + (f"; {stato.alias_diversi} con contenuto diverso: tenuti entrambi"
                             if stato.alias_diversi else ""), dove="archivio")
            if stato.fermato:
                es.avviso(f"elaborazione interrotta: {stato.fermato}", dove="archivio")
            if stato.nomi_scartati:
                es.avviso(f"{stato.nomi_scartati} membri con nome assoluto o con '..' scartati", dove="archivio")
            if stato.non_sqlite:
                es.avviso(f"{stato.non_sqlite} database senza firma SQLite (probabile cifratura FBE non decifrata o "
                          "file danneggiati): non estratti", dove="archivio")
            if stato.usagestats_non_validi:
                es.avviso(f"{stato.usagestats_non_validi} file usagestats né XML né protobuf valido: non estratti",
                          dove="archivio")
            es.nota = (f"{stato.membri} membri, {stato.file} file, {stato.estratti} estratti"
                       + (", archivio troncato" if stato.troncato else ""))
    except KeyboardInterrupt:
        codice = 130
    except Exception as e:
        print(f"errore fatale: {type(e).__name__}: {e}", file=sys.stderr)
        codice = 1
    esiti = []
    caso.chiudi()
    if codice == 0 and not args.senza_parser:
        for v in voci:
            comando = ["uv", "run", "--quiet", v["percorso_script"], "--caso", str(cartella), "--ingresso",
                       str(ingresso), "--ambito", args.ambito]
            try:
                r = subprocess.run(comando, capture_output=True, text=True)
                riep = ultima_riga_json(r.stdout) or {}
                esiti.append({"parser": v["nome"], "uscita": r.returncode, "stato": riep.get("stato"),
                              "n_hit": riep.get("n_hit"), "n_errori": riep.get("n_errori"),
                              "n_avvisi": riep.get("n_avvisi")})
            except FileNotFoundError as e:
                esiti.append({"parser": v["nome"], "uscita": 127, "stato": "non lanciato", "errore": str(e)})
        # Chrome/Edge/Samsung Internet (sqlite-browser) e Firefox su Android sono di artefatti-browser
        for nome_parser, nome_script in (("sqlite-browser", "sqlite_browser.py"), ("firefox", "firefox.py")):
            if args.solo and nome_parser not in args.solo.split(","):
                continue
            script = PLUGIN / "skills" / "artefatti-browser" / "scripts" / nome_script
            try:
                r = subprocess.run(["uv", "run", "--quiet", str(script), "--caso", str(cartella), "--ingresso",
                                    str(ingresso), "--ambito", args.ambito], capture_output=True, text=True)
                riep = ultima_riga_json(r.stdout) or {}
                esiti.append({"parser": nome_parser, "uscita": r.returncode, "stato": riep.get("stato"),
                              "n_hit": riep.get("n_hit"), "n_errori": riep.get("n_errori"),
                              "n_avvisi": riep.get("n_avvisi")})
            except FileNotFoundError as e:
                esiti.append({"parser": nome_parser, "uscita": 127, "stato": "non lanciato", "errore": str(e)})
    print(json.dumps({"fase": "elabora-android", "caso": str(cartella), "ambito": args.ambito,
                      "membri": stato.membri, "file": stato.file, "estratti": stato.estratti,
                      "byte_estratti": stato.byte_estratti, "rifiutati": stato.rifiutati[:20],
                      "n_rifiutati": len(stato.rifiutati), "non_sqlite": stato.non_sqlite,
                      "usagestats_protobuf": stato.usagestats_protobuf,
                      "usagestats_non_validi": stato.usagestats_non_validi, "nomi_scartati": stato.nomi_scartati,
                      "alias_scartati": stato.alias_scartati, "alias_diversi": stato.alias_diversi,
                      "troncato": stato.troncato, "fermato": stato.fermato, "parser": esiti}, ensure_ascii=False))
    return codice


if __name__ == "__main__":
    sys.exit(principale())
