# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["libscca-python>=20240427"]
# ///
"""Parser dei file Prefetch di Windows (Windows/Prefetch/*.pf), tutte le versioni del formato.

    uv run prefetch.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Un hit per file .pf: programma, percorso, numero di esecuzioni, fino a otto date di
esecuzione, hash del Prefetch, volumi e file caricati. Legge con libscca, che gestisce
anche la compressione MAM di Windows 10/11.

Tipi prodotti (nomi dello strumento di riferimento):
  "Prefetch Files - Windows 8/10/11"     formato 26 e 30/31
  "Prefetch Files - Windows XP/Vista/7"  formato 17 e 23 (una sola data di esecuzione)

Percorso del programma. L'intestazione contiene solo il nome (troncato a 29 caratteri):
il percorso si cerca tra i file caricati. Se più file hanno quel nome si sceglie quello
il cui percorso, rimesso nella forma \\DEVICE\\HARDDISKVOLUME<n>\\..., dà l'hash del Prefetch;
"Percorso verificato con l'hash" vale 1 quando il calcolo coincide (non coincide mai per i
programmi che ospitano altri componenti, come svchost e dllhost: lì nell'hash entra anche
la riga di comando).

Limiti: il campo "Directory" dello strumento di riferimento (elenco delle cartelle del volume) non è prodotto
perché libscca non lo espone; "File" contiene l'elenco dei file caricati (lo strumento di riferimento vi mette
il tipo MIME dell'allegato). La data di creazione del file .pf viene dalla tabella
`sorgente`, quindi c'è solo per i file arrivati da estrai-sistema.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

import pyscca                 # noqa: E402

VERSIONE = "1.0"
ORDINALI = ("Last", "2nd Last", "3rd Last", "4th Last", "5th Last", "6th Last", "7th Last", "8th Last")
UTC = " Date/Time - UTC (yyyy-mm-dd)"

CAMPI = (
    [Campo("Application Name", "testo", ruolo="programma"),
     Campo("Application Path", "testo", ruolo="percorso"),
     Campo("Application Run Count", "intero", ruolo="conteggio"),
     Campo("File Created" + UTC, "data", ruolo="data_creazione", in_impronta=False,
           descrizione="creazione del file .pf sul file system (dalla tabella sorgente)"),
     Campo("Last Run" + UTC, "data", ruolo="data_esecuzione"),
     Campo("File Hash", "testo", ruolo="hash", descrizione="hash del percorso nel nome del file .pf, otto cifre esadecimali")]
    + [Campo(f"{o} Run" + UTC, "data", ruolo="data_esecuzione") for o in ORDINALI[1:]]
    + [Campo("Volume Name", "testo", ruolo="volume"),
       Campo("Volume Created" + UTC, "data", ruolo="data_creazione"),
       Campo("Volume 2 Name", "testo", ruolo="volume"),
       Campo("Volume 2 Created" + UTC, "data", ruolo="data_creazione"),
       Campo("File", "elenco", descrizione="file caricati dal programma (nello strumento di riferimento: tipo MIME dell'allegato)"),
       # campi nostri, assenti nello strumento di riferimento
       Campo("Volume Serial Number", "testo", ruolo="seriale"),
       Campo("Volume 2 Serial Number", "testo", ruolo="seriale"),
       Campo("Percorso verificato con l'hash", "intero", in_impronta=False,
             descrizione="1 = l'hash calcolato dal percorso coincide con l'hash del Prefetch"),
       Campo("Versione del formato", "intero", descrizione="17 XP, 23 Vista/7, 26 Windows 8, 30 e 31 Windows 10/11")]
)


def hash_percorso(percorso: str) -> int:
    """L'hash del Prefetch di Windows Vista e successivi, calcolato sul percorso in UTF-16."""
    b = percorso.upper().encode("utf-16-le")
    v, i = 314159, 0
    while i + 8 < len(b):
        c = b[i + 1] * 37
        for k in (2, 3, 4, 5, 6):
            c = (c + b[i + k]) * 37
        c += b[i] * 442596621 + b[i + 7]
        v = (c - 803794207 * v) & 0xFFFFFFFF
        i += 8
    while i < len(b):
        v = (37 * v + b[i]) & 0xFFFFFFFF
        i += 1
    return v


def verifica_percorso(percorso: str, hash_atteso: int) -> bool:
    """True se il percorso, con il volume scritto come \\DEVICE\\HARDDISKVOLUME<n>, dà l'hash atteso."""
    if not percorso.upper().startswith("\\VOLUME{") or "}" not in percorso:
        return hash_percorso(percorso) == hash_atteso
    resto = percorso.split("}", 1)[1]
    return any(hash_percorso(f"\\DEVICE\\HARDDISKVOLUME{n}{resto}") == hash_atteso for n in range(1, 33))


def leggi_prefetch(percorso: Path) -> tuple[int, dict]:
    """Legge un file .pf e restituisce (versione del formato, valori dei campi)."""
    pf = pyscca.file()
    pf.open(str(percorso))
    try:
        versione = pf.format_version
        nome = pf.executable_filename or ""
        valori: dict = {
            "Application Name": nome,
            "Application Run Count": pf.run_count,
            "File Hash": f"{pf.prefetch_hash:08X}",
            "Versione del formato": versione,
        }
        for i in range(8 if versione >= 26 else 1):
            try:
                valori[f"{ORDINALI[i]} Run" + UTC] = tempo.da_filetime(pf.get_last_run_time_as_integer(i))
            except Exception:
                break
        file_caricati = []
        for i in range(pf.number_of_filenames):
            f = pf.get_filename(i)
            if f:
                file_caricati.append(f)
        valori["File"] = file_caricati
        # il nome nell'intestazione è troncato a 29 caratteri: il percorso completo sta tra i file caricati
        if nome:
            alto = nome.upper()
            candidati = []
            for f in file_caricati:
                base = f.rsplit("\\", 1)[-1].upper()
                if base == alto or (len(alto) >= 29 and base.startswith(alto)):
                    candidati.append(f)
            if candidati:
                verificati = [f for f in candidati if versione >= 23 and verifica_percorso(f, pf.prefetch_hash)]
                valori["Application Path"] = (verificati or candidati)[0]
                valori["Percorso verificato con l'hash"] = int(bool(verificati))
                if len(candidati) > 1 and not verificati:
                    valori["_ambiguo"] = len(candidati)
        for i in range(min(pf.number_of_volumes, 2)):
            v = pf.get_volume_information(i)
            prefisso = "Volume" if i == 0 else "Volume 2"
            valori[f"{prefisso} Name"] = v.device_path
            valori[f"{prefisso} Created" + UTC] = tempo.da_filetime(v.get_creation_time_as_integer())
            valori[f"{prefisso} Serial Number"] = f"{v.serial_number:08X}"
        return versione, valori
    finally:
        pf.close()


def elabora(caso, es, file, args):
    tipi = {
        True: caso.definisci_tipo("Prefetch Files - Windows 8/10/11", "Operating System", CAMPI, parser="prefetch",
                                  descrizione="Programmi eseguiti: file Prefetch, formato 26 e 30/31"),
        False: None,
    }
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        try:
            versione, valori = leggi_prefetch(percorso)
        except Exception as e:
            es.errore("file Prefetch illeggibile", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)
            continue
        recente = versione >= 26
        if not recente and tipi[False] is None:
            tipi[False] = caso.definisci_tipo("Prefetch Files - Windows XP/Vista/7", "Operating System", CAMPI,
                                              parser="prefetch", descrizione="Programmi eseguiti: file Prefetch, formato 17 e 23")
        info = caso.info_sorgente(sorgente_id)
        if info is not None and info["creato_utc"]:
            valori["File Created" + UTC] = tempo.da_iso(info["creato_utc"])
        ambiguo = valori.pop("_ambiguo", None)
        if ambiguo:
            es.avviso(f"percorso del programma incerto: {ambiguo} file caricati hanno quel nome e nessuno dà l'hash; preso il primo",
                      sorgente_id=sorgente_id, dove=percorso.name)
        if valori.get("Last Run" + UTC) is None:
            es.avviso("nessuna data di ultima esecuzione", sorgente_id=sorgente_id, dove=percorso.name)
        es.hit(tipi[recente], valori, sorgente_id)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
