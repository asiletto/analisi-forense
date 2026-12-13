# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["regipy>=6"]
# ///
"""Parser di Amcache (Windows/appcompat/Programs/Amcache.hve): file, applicazioni, driver.

    uv run amcache.py --caso CASO --ingresso CASO/estratti/P3

Un hit per voce di inventario. Lo strumento di riferimento 10.5 non ha un artefatto Amcache (nel caso esaminato
il file era presente e non e' stato letto): tipi nostri, gruppo "Nostri".

Tipi prodotti:
  "Amcache - File"          Root\\InventoryApplicationFile (Windows 10 1709 e successivi)
                            e, per i sistemi piu' vecchi, Root\\File\\<volume>\\<id>
  "Amcache - Applicazioni"  Root\\InventoryApplication
  "Amcache - Driver"        Root\\InventoryDriverBinary

Che cosa c'e' davvero dipende dalla build di Windows: su alcune installazioni recenti
InventoryApplicationFile contiene per ogni file soltanto ProgramId e FileId (SHA-1 con
quattro zeri davanti) e il nome ricavato dal nome della chiave ("programma.exe|0123...":
nome minuscolo troncato a 16 caratteri). In quel caso restano senza valore percorso, editore,
versione e date di compilazione: il parser salva comunque nome, SHA-1, ProgramId e la data
di ultima scrittura della chiave e non inventa il resto.

Data. "Data ultima scrittura della chiave - UTC": e' la data in cui Windows ha inventariato
il file (di norma la prima esecuzione o l'installazione); non e' la data di esecuzione di
ogni avvio. Le altre date (compilazione, creazione, modifica del file, installazione) sono
quelle contenute nei valori. Nessun campo e' in ora locale.

Registri di transazione: l'hive viene letto cosi' com'e', senza applicare Amcache.hve.LOG1/LOG2.
Se i numeri di sequenza dell'intestazione (primario/secondario) sono diversi l'hive e' "sporco" e
puo' mancare qualcosa: il parser lo dichiara con un avviso. Con sequenze uguali i log sono
gia' stati incorporati o sono piu' vecchi e non cambiano nulla.

Limiti: il formato vecchio (File\\<volume>\\<id> con valori a nome numerico) e' decodificato solo
per i valori piu' noti (prodotto, editore, versione, dimensione, percorso, SHA-1) ed e' provato
solo con dati sintetici; Root\\InventoryDevicePnp e le altre chiavi di inventario non sono lette.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

from regipy.registry import RegistryHive    # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_FILE = [
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Percorso completo", "testo", ruolo="percorso"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("Data ultima scrittura della chiave" + UTC, "data", ruolo="data_evento"),
    Campo("Editore", "testo"),
    Campo("Prodotto", "testo"),
    Campo("Versione", "testo"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione"),
    Campo("Tipo di binario", "testo"),
    Campo("Data di compilazione" + UTC, "data"),
    Campo("Componente del sistema operativo", "intero"),
    Campo("Lingua", "intero"),
    Campo("ProgramId", "testo", ruolo="hash", descrizione="collega il file alla sua applicazione in InventoryApplication"),
    Campo("Nome della chiave", "testo", in_impronta=False),
    Campo("Origine", "testo", descrizione="InventoryApplicationFile | File (formato vecchio)"),
]
CAMPI_APP = [
    Campo("Nome", "testo", ruolo="programma"),
    Campo("Editore", "testo"),
    Campo("Versione", "testo"),
    Campo("Directory di installazione", "testo", ruolo="percorso"),
    Campo("Data di installazione" + UTC, "data", ruolo="data_creazione"),
    Campo("Data ultima scrittura della chiave" + UTC, "data", ruolo="data_evento"),
    Campo("Sorgente di installazione", "testo"),
    Campo("Tipo", "testo"),
    Campo("Stringa di disinstallazione", "testo", ruolo="comando"),
    Campo("ProgramId", "testo", ruolo="hash"),
    Campo("Nome della chiave", "testo", in_impronta=False),
]
CAMPI_DRIVER = [
    Campo("Nome del driver", "testo", ruolo="nome_file"),
    Campo("Editore", "testo"),
    Campo("Prodotto", "testo"),
    Campo("Versione", "testo"),
    Campo("Data ultima scrittura della chiave" + UTC, "data", ruolo="data_evento"),
    Campo("Data del driver" + UTC, "data"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("File INF", "testo"),
    Campo("Firmato", "intero"),
    Campo("Classe", "testo"),
    Campo("Dimensione dell'immagine", "intero", ruolo="dimensione"),
    Campo("Nome della chiave", "testo", in_impronta=False),
]

# valore di registro -> campo, per tipo; (campo, conversione) con conversione in {None,'int','sha1','filetime','data_testo'}
MAPPA_FILE = {
    "LowerCaseLongPath": ("Percorso completo", None), "Name": ("Nome del file", None), "Publisher": ("Editore", None),
    "ProductName": ("Prodotto", None), "Version": ("Versione", None), "Size": ("Dimensione (byte)", "int"),
    "BinaryType": ("Tipo di binario", None), "LinkDate": ("Data di compilazione" + UTC, "data_testo"),
    "IsOsComponent": ("Componente del sistema operativo", "int"), "Language": ("Lingua", "int"),
    "ProgramId": ("ProgramId", None), "FileId": ("SHA-1", "sha1"), "LongPathHash": (None, None),
}
MAPPA_APP = {
    "Name": ("Nome", None), "Publisher": ("Editore", None), "Version": ("Versione", None),
    "RootDirPath": ("Directory di installazione", None), "InstallDate": ("Data di installazione" + UTC, "data_testo"),
    "Source": ("Sorgente di installazione", None), "Type": ("Tipo", None),
    "UninstallString": ("Stringa di disinstallazione", None), "ProgramId": ("ProgramId", None),
}
MAPPA_DRIVER = {
    "DriverName": ("Nome del driver", None), "DriverCompany": ("Editore", None), "Product": ("Prodotto", None),
    "DriverVersion": ("Versione", None), "DriverTimeStamp": ("Data del driver" + UTC, "epoch"),
    "DriverId": ("SHA-1", "sha1"), "Inf": ("File INF", None), "DriverSigned": ("Firmato", "int"),
    "DriverInBox": (None, None), "DriverCheckSum": (None, None), "ImageSize": ("Dimensione dell'immagine", "int"),
    "DriverType": (None, None), "DriverIsKernelMode": (None, None), "Service": (None, None),
    "DriverPackageStrongName": (None, None), "ProductVersion": (None, None), "WdfVersion": (None, None),
    "SYSTEM_STR": (None, None), "Class": ("Classe", None),
}
# formato vecchio Root\File\<volume>\<id>: nomi dei valori in esadecimale
MAPPA_VECCHIO = {
    "0": ("Prodotto", None), "1": ("Editore", None), "5": ("Versione", None), "6": ("Dimensione (byte)", "int"),
    "15": ("Percorso completo", None), "101": ("SHA-1", "sha1"), "100": ("ProgramId", None),
}


def sha1_da_id(testo) -> str | None:
    """FileId/DriverId: SHA-1 in esadecimale, con quattro zeri davanti nelle versioni recenti."""
    if not isinstance(testo, str):
        return None
    t = testo.strip()
    if len(t) == 44 and t.startswith("0000"):
        t = t[4:]
    return t.lower() if len(t) == 40 and all(c in "0123456789abcdefABCDEF" for c in t) else None


def _data_testo(v):
    """Data in testo (MM/DD/YYYY HH:MM:SS o ISO), sempre UTC in Amcache."""
    if not isinstance(v, str) or not v.strip():
        return None
    t = v.strip()
    for sep in ("/",):
        if sep in t:
            try:
                parte, _, ora = t.partition(" ")
                m, g, a = (int(x) for x in parte.split("/"))
                t = f"{a:04d}-{m:02d}-{g:02d}" + (f"T{ora}" if ora else "")
            except ValueError:
                return None
    return tempo.da_iso(t) if "T" in t or len(t) >= 10 else None


def converti(valore, conv):
    if valore is None or valore == "":
        return None
    if conv == "int":
        try:
            return int(valore) if not isinstance(valore, (bytes, bytearray)) else int.from_bytes(valore[:8], "little")
        except (TypeError, ValueError):
            return None
    if conv == "sha1":
        return sha1_da_id(valore)
    if conv == "data_testo":
        return _data_testo(valore)
    if conv == "epoch":
        try:
            return tempo.da_epoch(int(valore))
        except (TypeError, ValueError):
            return None
    return valore if isinstance(valore, str) else str(valore)


def valori_da_mappa(mappa: dict, grezzi: dict) -> dict:
    """Applica la mappa nome-del-valore -> campo ai valori grezzi di una voce. Funzione pura."""
    out = {}
    for nome, valore in grezzi.items():
        voce = mappa.get(nome)
        if not voce or voce[0] is None:
            continue
        c = converti(valore, voce[1])
        if c is not None:
            out[voce[0]] = c
    return out


def nome_da_chiave(chiave: str) -> str | None:
    """'programma.exe|0123456789abcdef' -> 'programma.exe' (il nome e' minuscolo e troncato a 16 caratteri)."""
    n = chiave.split("|", 1)[0]
    return n or None


def _ts(chiave_header):
    try:
        return tempo.da_filetime(chiave_header.last_modified)
    except Exception:
        return None


def leggi_sottochiavi(hive, percorso: str):
    try:
        k = hive.get_key(percorso)
    except Exception:
        return None
    return k


def elabora(caso, es, file, args):
    tipi = {
        "file": caso.definisci_tipo("Amcache - File", "Nostri", CAMPI_FILE, parser="amcache",
                                    descrizione="File inventariati da Amcache: nome, SHA-1, percorso ed editore (se presenti), data"),
        "app": caso.definisci_tipo("Amcache - Applicazioni", "Nostri", CAMPI_APP, parser="amcache",
                                   descrizione="Applicazioni inventariate da Amcache (InventoryApplication)"),
        "driver": caso.definisci_tipo("Amcache - Driver", "Nostri", CAMPI_DRIVER, parser="amcache",
                                      descrizione="Driver inventariati da Amcache (InventoryDriverBinary)"),
    }
    principali = [f for f in file if f.name.lower() == "amcache.hve"] or [f for f in file if ".log" not in f.name.lower()]
    for percorso in principali:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            testa = percorso.open("rb").read(512)
            if testa[:4] == b"regf":
                p, s = struct.unpack_from("<II", testa, 4)
                if p != s:
                    es.avviso(f"hive non chiuso (sequenze {p}/{s}): i registri di transazione non sono applicati, "
                              "possono mancare voci recenti", sorgente_id=sid, dove=percorso.name)
            hive = RegistryHive(str(percorso))
        except Exception as e:
            es.errore("hive illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        gruppi = [("\\Root\\InventoryApplicationFile", "file", MAPPA_FILE, "InventoryApplicationFile"),
                  ("\\Root\\InventoryApplication", "app", MAPPA_APP, None),
                  ("\\Root\\InventoryDriverBinary", "driver", MAPPA_DRIVER, None)]
        for chiave, nome_tipo, mappa, origine in gruppi:
            k = leggi_sottochiavi(hive, chiave)
            if k is None:
                continue
            for sk in k.iter_subkeys():
                try:
                    grezzi = {v.name: v.value for v in sk.iter_values()}
                    v = valori_da_mappa(mappa, grezzi)
                    v["Nome della chiave"] = sk.name
                    v["Data ultima scrittura della chiave" + UTC] = _ts(sk.header)
                    if nome_tipo == "file":
                        v.setdefault("Nome del file", nome_da_chiave(sk.name))
                        v["Origine"] = origine
                    es.hit(tipi[nome_tipo], v, sid, posizione="chiave_registro",
                           valore_posizione=f"{chiave.lstrip(chr(92))}\\{sk.name}")
                except Exception as e:
                    es.errore("voce Amcache illeggibile", sorgente_id=sid, dove=f"{chiave}\\{sk.name}", eccezione=e)
        # formato vecchio: Root\File\<volume>\<id>
        k = leggi_sottochiavi(hive, "\\Root\\File")
        if k is not None:
            for vol in k.iter_subkeys():
                for sk in vol.iter_subkeys():
                    try:
                        grezzi = {v.name.lower(): v.value for v in sk.iter_values()}
                        v = valori_da_mappa(MAPPA_VECCHIO, grezzi)
                        v["Nome della chiave"] = f"{vol.name}\\{sk.name}"
                        v["Data ultima scrittura della chiave" + UTC] = _ts(sk.header)
                        v["Origine"] = "File (formato vecchio)"
                        if "Percorso completo" in v and "Nome del file" not in v:
                            v["Nome del file"] = v["Percorso completo"].replace("/", "\\").rsplit("\\", 1)[-1]
                        es.hit(tipi["file"], v, sid, posizione="chiave_registro",
                               valore_posizione=f"Root\\File\\{vol.name}\\{sk.name}")
                    except Exception as e:
                        es.errore("voce Amcache (formato vecchio) illeggibile", sorgente_id=sid,
                                  dove=f"Root\\File\\{vol.name}\\{sk.name}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
