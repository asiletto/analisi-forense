# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Genera un caso sintetico grande per misurare timeline, deduplica e indice. Dati inventati.

    uv run genera_caso_sintetico.py --cartella DESTINAZIONE [--hit 250000] [--date-per-hit 4] [--copie 3]

Crea un caso (macchina PC-PROVA, utenti mario e lucia) con una partizione finta, alcune migliaia di sorgenti e
`--hit` hit di tipo "Prefetch Files - Windows 8/10/11" (con `--date-per-hit` campi data ciascuno): con i valori
predefiniti sono 10^6 frammenti data. Le date cadono in due anni dal 2022-01-01; una parte degli hit è replicata
come se fosse stata trovata in `--copie` copie shadow (stessa impronta, sorgente con copia_shadow = k), per provare
la deduplica. Nessun dato reale.
"""
import argparse
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb      # noqa: E402
import tempo       # noqa: E402
from casodb import Campo   # noqa: E402

UTC = " Date/Time - UTC (yyyy-mm-dd)"


def genera(cartella: Path, n_hit: int, date_per_hit: int, copie: int, seme: int = 1) -> dict:
    rnd = random.Random(seme)
    caso = casodb.apri(cartella, crea=True)
    t0 = time.monotonic()
    radice = caso.aggiungi_sorgente("immagine", None, nome="immagine-sintetica.E01")
    part = caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, descrizione, file_system, enumerata) "
                    "VALUES (?, 'P1', 2048, 1000000, 'sintetica', 'NTFS', 1)", (part,))
    caso.imposta("partizione_principale", "P1")
    caso.imposta("immagine", "/nonesiste/immagine-sintetica.E01")
    padri = {None: part}
    for k in range(1, copie + 1):
        padri[k] = caso.aggiungi_sorgente("copia_shadow", None, padre_id=part, nome=f"P1-vss{k}", copia_shadow=k)
    n_file = 3000
    sorgenti = {}
    for k, padre in padri.items():
        righe = []
        for i in range(n_file):
            utente = "mario" if i % 3 else "lucia"
            righe.append({"tipo": "file", "percorso": f"Windows/Prefetch/PROG{i:04d}.EXE-{i:08X}.pf", "voce": 1000 + i,
                          "voce_mft": f"{1000 + i}-128-1", "dimensione": 20000 + i, "padre_id": padre, "copia_shadow": k,
                          "creato_utc": "2022-01-01T00:00:00.000000Z"} if i % 2 else
                         {"tipo": "file", "percorso": f"Users/{utente}/AppData/Roaming/Dati/file{i:04d}.dat", "voce": 5000 + i,
                          "voce_mft": f"{5000 + i}-128-1", "dimensione": 100 + i, "padre_id": padre, "copia_shadow": k})
        caso.aggiungi_sorgenti(righe)
        sorgenti[k] = [r[0] for r in caso.db.execute("SELECT sorgente_id FROM sorgente WHERE padre_id = ? AND tipo = 'file' ORDER BY sorgente_id", (padre,))]
    campi = [Campo("Application Name", "testo", ruolo="programma"), Campo("Application Path", "testo", ruolo="percorso"),
             Campo("Application Run Count", "intero", ruolo="conteggio"), Campo("Utente", "testo", ruolo="utente", in_impronta=False)]
    campi += [Campo(f"Esecuzione {i}{UTC}", "data", ruolo="data_esecuzione") for i in range(date_per_hit)]
    tipo = caso.definisci_tipo("Prefetch Files - Windows 8/10/11", "Operating System", campi, parser="sintetico")
    inizio = tempo.da_iso("2022-01-01T00:00:00Z").us
    durata = 2 * 365 * 86400 * 1_000_000
    tot_vivo = 0
    with caso.inizia_esecuzione(fase="parser", parser="sintetico", ambito="P1") as es:
        es.recuperato_predefinito = False
        vivi = []
        for n in range(n_hit):
            base = inizio + rnd.randrange(durata)
            valori = {"Application Name": f"PROG{n % 3000:04d}.EXE", "Application Path": f"\\VOLUME{{0}}\\PROGRAM FILES\\PROG{n % 3000:04d}\\PROG{n % 3000:04d}.EXE",
                      "Application Run Count": n % 50 + 1, "Utente": "mario" if n % 3 else "lucia"}
            for i in range(date_per_hit):
                valori[f"Esecuzione {i}{UTC}"] = tempo.da_epoch_us(base - i * rnd.randrange(1, 86400 * 30) * 1_000_000)
            sid = sorgenti[None][n % n_file]
            es.hit(tipo, valori, sid)
            vivi.append((valori, sid, n))
            tot_vivo += 1
        # una parte degli hit ricompare nelle copie shadow (stessa impronta): 10% per copia
        replicati = 0
        for k in range(1, copie + 1):
            for valori, sid, n in vivi[::10]:
                es.hit(tipo, valori, sorgenti[k][n % n_file], recuperato=True)
                replicati += 1
    n_date = caso.db.execute("SELECT count(*) FROM frammento WHERE data_us IS NOT NULL").fetchone()[0]
    r = {"hit_vivi": tot_vivo, "hit_replicati_nelle_copie": replicati, "frammenti_data": n_date, "secondi": round(time.monotonic() - t0, 1)}
    caso.chiudi()
    return r


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cartella", required=True)
    ap.add_argument("--hit", type=int, default=250000)
    ap.add_argument("--date-per-hit", type=int, default=4)
    ap.add_argument("--copie", type=int, default=3)
    a = ap.parse_args()
    print(genera(Path(a.cartella), a.hit, a.date_per_hit, a.copie))
    return 0


if __name__ == "__main__":
    sys.exit(main())
