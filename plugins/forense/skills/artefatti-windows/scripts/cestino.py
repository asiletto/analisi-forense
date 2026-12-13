# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del Cestino di Windows: file $I in $Recycle.Bin/<SID>/ (formato 1 di Vista-8.1 e formato 2 di Windows 10/11).

    uv run cestino.py --caso CASO --ingresso CASO/estratti/P3

Un hit per file $I: percorso originale, dimensione, data di cancellazione, SID del proprietario
della cartella, versione del formato, nome del $I e del $R, e il collegamento al file $R
corrispondente nella tabella `sorgente` (stessa sigla dopo "$I": "$IAB12CD.zip" -> "$RAB12CD.zip"):
il $R e' aggiunto come SECONDA POSIZIONE dell'hit. Il contenuto del $R (il file cancellato) non
viene mai letto ne' estratto: serve solo sapere se la sua voce MFT c'e' e quanto e' grande.

Tipo prodotto: "Cestino" (gruppo "Nostri"; lo strumento di riferimento 10.5 non ha questo artefatto).

Da dove legge i $I, in quest'ordine:
  1. i file $I passati nell'ingresso (percorsi locali; il SID e' il nome della cartella madre);
  2. i file $I che la tabella `sorgente` elenca sotto $Recycle.Bin/<SID>/ e non sono nell'ingresso:
     letti in flusso dall'immagine (sono metadati di 24-600 byte, non contenuto cancellato).
Il punto 2 serve per i $I che `estrai-sistema` non copia: quelli cancellati (nome non piu' allocato)
e quelli la cui struttura non e' valida. `estrai-sistema` copia invece i $I allocati (categoria "cestino",
con controllo della struttura: mai i $R). $MFT resta tra gli ingressi perche' fa partire il parser anche
quando nessun $I allocato e' stato copiato. Un $I il cui nome e' stato riusato (sorgente.cancellato = 2) non e' affidabile: si
registra un avviso e non si legge.
Il Cestino di una copia shadow si legge con `--copia-shadow`: i $I sono estratti in `estratti/P<n>-VSS<k>/`.

Formati: versione 1: 8 byte versione, 8 dimensione, 8 FILETIME di cancellazione, 520 byte di percorso
UTF-16 (260 caratteri); versione 2: stesso inizio, poi 4 byte con il numero di caratteri del percorso
(NUL compreso) e il percorso UTF-16 di lunghezza variabile. La data e' FILETIME UTC; nessun campo in ora locale.
Limiti: niente INFO2 (Windows XP); il percorso originale e' quello al momento della cancellazione.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import immagine               # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo, Posizione      # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI = [
    Campo("Percorso originale", "testo", ruolo="percorso"),
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione"),
    Campo("Data di cancellazione" + UTC, "data", ruolo="data_evento"),
    Campo("SID", "testo", ruolo="sid", descrizione="proprietario della cartella $Recycle.Bin in cui sta il $I"),
    Campo("Versione del formato", "intero", descrizione="1 = Vista/7/8; 2 = Windows 10/11"),
    Campo("File $I", "testo", in_impronta=False),
    Campo("File $R", "testo", in_impronta=False, descrizione="nome atteso del file cancellato"),
    Campo("$R presente nel file system", "intero", in_impronta=False, descrizione="1 = la tabella sorgente ha la voce del $R"),
    Campo("Voce MFT del $R", "intero", in_impronta=False),
    Campo("Dimensione del $R (byte)", "intero", in_impronta=False, ruolo="dimensione"),
    Campo("$R cancellato", "intero", in_impronta=False, descrizione="0 = allocato; 1 = nome non allocato; 2 = non allocato e voce riusata"),
]


def decodifica_i(dati: bytes) -> dict:
    """Un file $I -> dizionario (versione, dimensione, ts, percorso). Solleva ValueError se non e' un $I valido."""
    if len(dati) < 28:
        raise ValueError(f"file troppo corto ({len(dati)} byte)")
    versione, dimensione, ts = struct.unpack_from("<QQQ", dati, 0)
    if versione == 1:
        grezzo = dati[24:24 + 520]
        percorso = grezzo.decode("utf-16-le", "replace").split("\x00", 1)[0]
    elif versione == 2:
        n = struct.unpack_from("<I", dati, 24)[0]
        if n == 0 or n > 32767 or 28 + 2 * n > len(dati):
            raise ValueError(f"lunghezza del percorso incoerente ({n} caratteri, file di {len(dati)} byte)")
        percorso = dati[28:28 + 2 * n].decode("utf-16-le", "replace").split("\x00", 1)[0]
    else:
        raise ValueError(f"versione {versione} sconosciuta")
    if not percorso:
        raise ValueError("percorso vuoto")
    return {"versione": versione, "dimensione": dimensione, "ts": ts, "percorso": percorso}


def nome_r(nome_i: str) -> str | None:
    """'$IAB12CD.zip' -> '$RAB12CD.zip'."""
    return "$R" + nome_i[2:] if nome_i[:2].upper() == "$I" and len(nome_i) > 2 else None


def candidati(caso, file, es):
    """Elenco di (nome, sid_cartella, dati, sorgente_id): prima i file locali, poi quelli letti in flusso."""
    visti = set()
    for f in file:
        if f.name[:2].upper() == "$I":
            es.conta_ingresso()
            sid_src = caso.sorgente_da_file(f)
            info = caso.info_sorgente(sid_src)
            chiave = (info["percorso"] or "").lower() if info is not None and info["tipo"] != "esterno" else None
            if chiave:
                visti.add(chiave)
            yield f.name, f.parent.name, f.read_bytes(), sid_src, info
    if not any(f.name.lower() == "$mft" for f in file):
        return
    riga = caso.db.execute("SELECT padre_id FROM sorgente WHERE sorgente_id=?", (caso.sorgente_da_file(next(f for f in file if f.name.lower() == "$mft")),)).fetchone()
    padre = riga[0] if riga else None
    part = caso.db.execute("SELECT settore_inizio FROM partizione WHERE sorgente_id=?", (padre,)).fetchone()
    if part is None:
        return
    img = immagine.Immagine(caso.percorso_immagine())
    for r in caso.db.execute(
            "SELECT * FROM sorgente WHERE tipo='file' AND padre_id=? AND copia_shadow IS NULL AND percorso LIKE '$Recycle.Bin/%/$I%' ESCAPE '\\' ORDER BY percorso",
            (padre,)).fetchall():
        if (r["percorso"] or "").lower() in visti:
            continue
        es.conta_ingresso()
        if r["cancellato"] == 2:
            es.avviso("$I con voce MFT riassegnata: contenuto non affidabile, non letto", sorgente_id=r["sorgente_id"], dove=r["percorso"])
            continue
        try:
            dati = img.leggi(part[0], r["voce_mft"], 1 << 16)
        except Exception as e:
            es.errore("$I non leggibile dall'immagine", sorgente_id=r["sorgente_id"], dove=r["percorso"], eccezione=e)
            continue
        yield r["nome"], r["percorso"].split("/")[1], dati, r["sorgente_id"], r


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Cestino", "Nostri", CAMPI, parser="cestino",
                               descrizione="Oggetti nel Cestino: file $I con percorso originale, dimensione e data di cancellazione")
    for nome, sid_cartella, dati, sorgente_id, info in candidati(caso, file, es):
        try:
            d = decodifica_i(dati)
        except Exception as e:
            es.errore("file $I non decodificabile", sorgente_id=sorgente_id, dove=nome, eccezione=e)
            continue
        v = {"Percorso originale": d["percorso"], "Nome del file": d["percorso"].replace("/", "\\").rsplit("\\", 1)[-1],
             "Dimensione (byte)": d["dimensione"], "Data di cancellazione" + UTC: tempo.da_filetime(d["ts"]),
             "SID": sid_cartella if sid_cartella.upper().startswith("S-1-") else None,
             "Versione del formato": d["versione"], "File $I": nome, "File $R": nome_r(nome)}
        altre = []
        r_nome = nome_r(nome)
        if r_nome and info is not None and info["tipo"] != "esterno" and info["percorso"]:
            percorso_r = info["percorso"].rsplit("/", 1)[0] + "/" + r_nome
            rid = caso.cerca_sorgente(percorso_r, copia_shadow=info["copia_shadow"])
            if rid is not None:
                ri = caso.info_sorgente(rid)
                v["$R presente nel file system"] = 1
                v["Voce MFT del $R"] = ri["voce"]
                v["Dimensione del $R (byte)"] = ri["dimensione"]
                v["$R cancellato"] = ri["cancellato"]
                altre.append(Posizione(rid, "file"))
            else:
                v["$R presente nel file system"] = 0
        if v["Data di cancellazione" + UTC] is None:
            es.avviso("data di cancellazione assente o impossibile", sorgente_id=sorgente_id, dove=nome)
        es.hit(tipo, v, sorgente_id, altre_posizioni=altre)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
