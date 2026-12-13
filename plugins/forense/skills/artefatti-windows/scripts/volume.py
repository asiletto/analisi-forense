# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle informazioni sui volumi ("File System Information").

    uv run volume.py --caso CASO --ingresso CASO/estratti/P3

Un hit per partizione dell'immagine (tabella `partizione` del caso). Per NTFS legge il
settore d'avvio ($Boot, voce 7) e la mappa dei cluster ($Bitmap, voce 6) in flusso, con
`icat`, senza scrivere nulla su disco: da lì vengono settori per cluster, byte per settore,
settori totali, numero di serie completo e cluster liberi. Per FAT usa `fsstat` (cluster
liberi dal blocco FS Info, se presente). Per una partizione senza file system riconosciuto
(per esempio quella riservata Microsoft) l'hit contiene solo ciò che dice la tabella delle
partizioni.

L'ingresso (`$MFT`) serve solo ad avviare il parser nell'orchestratore: il file non viene letto.

Tipo prodotto (nome dello strumento di riferimento): "File System Information".
Campi non prodotti: "ID" (lo strumento di riferimento vi mette il SID di dominio della macchina, che sta nel
registro e non nel volume). "Drive Type" vale sempre "Fixed" come nello strumento di riferimento (non e' ricavato
dal disco: l'immagine non dice se il supporto era rimovibile). "Ending Sector" segue lo strumento di riferimento:
settore iniziale + settori totali del file system (un settore oltre l'ultimo). Il seriale
completo e' scritto senza zeri iniziali, come nello strumento di riferimento. Per la partizione senza file system
Lo strumento di riferimento salva un hit quasi vuoto (settori per cluster 0); noi salviamo la geometria della
tabella delle partizioni.
Date: nessuna.
Limiti: i cluster liberi di NTFS sono contati sul $Bitmap del volume come e' nell'immagine;
quelli di FAT vengono dal blocco FS Info, che Windows puo' lasciare non aggiornato.
"""
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import immagine               # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Volume Name", "testo", ruolo="volume"),
    Campo("File System", "testo"),
    Campo("Volume Serial Number", "testo", ruolo="seriale"),
    Campo("Full Volume Serial Number", "testo", ruolo="seriale"),
    Campo("Sectors per cluster", "intero"),
    Campo("Bytes per sector", "intero"),
    Campo("Starting Sector", "intero"),
    Campo("Ending Sector", "intero"),
    Campo("Total Sectors", "intero"),
    Campo("Total Clusters", "intero"),
    Campo("Free Clusters", "intero"),
    Campo("Total Capacity (Bytes)", "intero", ruolo="dimensione"),
    Campo("Unallocated Area (Bytes)", "intero", ruolo="dimensione"),
    Campo("Allocated Area (Bytes)", "intero", ruolo="dimensione"),
    Campo("Volume Offset (Bytes)", "intero"),
    Campo("Drive Type", "testo"),
    Campo("Partizione", "testo", descrizione="sigla della partizione nel caso (P1, P2...)"),
]


def decodifica_boot_ntfs(boot: bytes) -> dict:
    """Dal settore d'avvio NTFS: byte per settore, settori per cluster, settori totali, seriale a 64 bit."""
    if boot[3:11] != b"NTFS    ":
        raise ValueError("settore d'avvio senza firma NTFS")
    bps, spc = struct.unpack_from("<HB", boot, 0x0B)
    totali = struct.unpack_from("<Q", boot, 0x28)[0]
    seriale = struct.unpack_from("<Q", boot, 0x48)[0]
    if bps == 0 or spc == 0:
        raise ValueError("geometria nulla")
    if spc > 0x80:                          # codifica a potenza di due (cluster molto grandi)
        spc = 1 << (256 - spc)
    return {"bps": bps, "spc": spc, "totali": totali, "seriale": f"{seriale:016X}"}


def cluster_liberi(bitmap: bytes, totali: int) -> int:
    """Cluster non allocati: bit a zero dei primi `totali` bit della mappa."""
    completi = totali // 8
    usati = sum(bin(b).count("1") for b in bitmap[:completi]) if completi < 4096 else \
        int.from_bytes(bitmap[:completi], "little").bit_count()
    resto = totali % 8
    if resto and completi < len(bitmap):
        usati += bin(bitmap[completi] & ((1 << resto) - 1)).count("1")
    return totali - usati


def _fsstat(img: str, settore: int) -> str:
    r = subprocess.run(["fsstat", "-o", str(settore), img], capture_output=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode("utf-8", "replace").strip()[:200])
    return r.stdout.decode("utf-8", "replace")


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("File System Information", "Operating System", CAMPI, parser="volume",
                               descrizione="Un volume: file system, seriale, geometria, cluster totali e liberi")
    img = immagine.Immagine(caso.percorso_immagine())
    es.conta_ingresso(len(file))
    for p in caso.db.execute("SELECT * FROM partizione ORDER BY partizione_id").fetchall():
        sigla, ini, n, bps = p["sigla"], p["settore_inizio"], p["n_settori"], p["byte_settore"]
        v = {"Partizione": sigla, "Starting Sector": ini, "Bytes per sector": bps, "Volume Offset (Bytes)": ini * bps,
             "Drive Type": "Fixed", "Volume Name": p["etichetta"], "File System": p["file_system"]}
        try:
            fs = p["file_system"] or ""
            if fs.upper().startswith("NTFS"):
                boot = img.leggi(ini, "7", 4096)
                b = decodifica_boot_ntfs(boot[:512])
                bitmap = img.leggi(ini, "6", 1 << 28)
                liberi = cluster_liberi(bitmap, b["totali"] // b["spc"])
                cluster = b["totali"] // b["spc"]
                v.update({"File System": "Microsoft NTFS", "Sectors per cluster": b["spc"], "Bytes per sector": b["bps"],
                          "Total Sectors": b["totali"], "Ending Sector": ini + b["totali"],
                          "Total Clusters": cluster, "Free Clusters": liberi,
                          "Total Capacity (Bytes)": cluster * b["spc"] * b["bps"],
                          "Unallocated Area (Bytes)": liberi * b["spc"] * b["bps"],
                          "Allocated Area (Bytes)": (cluster - liberi) * b["spc"] * b["bps"],
                          "Full Volume Serial Number": b["seriale"].lstrip("0") or "0",
                          "Volume Serial Number": b["seriale"][8:]})
            elif fs:
                t = _fsstat(caso.percorso_immagine(), ini)
                def cerca(rx):
                    m = re.search(rx, t, re.MULTILINE)
                    return m.group(1).strip() if m else None
                cl = cerca(r"^Cluster Size:[ \t]*(\d+)")
                rng = cerca(r"^Total Cluster Range:[ \t]*(\d+ - \d+)")
                spc = int(cl) // bps if cl else None
                v["File System"] = {"FAT32": "Microsoft FAT32"}.get(cerca(r"^File System Type:[ \t]*(.+)$"), cerca(r"^File System Type:[ \t]*(.+)$"))
                v["Sectors per cluster"] = spc
                seriale = cerca(r"^Volume ID:[ \t]*0x([0-9a-fA-F]+)")
                if seriale:
                    v["Volume Serial Number"] = seriale.upper()
                v["Volume Name"] = (cerca(r"^Volume Label \(Root Directory\):[ \t]*(.*)$") or cerca(r"^Volume Label \(Boot Sector\):[ \t]*(.*)$") or "").strip() or None
                v["Total Sectors"] = n
                v["Ending Sector"] = ini + n
                if rng and spc:
                    a, z = (int(x) for x in rng.split(" - "))
                    totale = z - a + 1
                    v["Total Clusters"] = totale
                    v["Total Capacity (Bytes)"] = totale * spc * bps
                    lib = cerca(r"^Free Sector Count \(FS Info\):[ \t]*(\d+)")
                    if lib:
                        liberi = int(lib) // spc
                        v["Free Clusters"] = liberi
                        v["Unallocated Area (Bytes)"] = liberi * spc * bps
                        v["Allocated Area (Bytes)"] = (totale - liberi) * spc * bps
            else:
                v["Total Sectors"] = n
                v["Ending Sector"] = ini + n
            es.hit(tipo, v, p["sorgente_id"], posizione="settore_fisico", scostamento=ini)
        except Exception as e:
            es.errore("volume non leggibile: salvati solo i dati della tabella delle partizioni", sorgente_id=p["sorgente_id"],
                      dove=sigla, eccezione=e)
            try:
                es.hit(tipo, v, p["sorgente_id"], posizione="settore_fisico", scostamento=ini)
            except Exception as e2:
                es.errore("hit del volume non registrabile", sorgente_id=p["sorgente_id"], dove=sigla, eccezione=e2)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
