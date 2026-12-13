# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `pca` con file sintetici dell'Assistente compatibilità programmi (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_pca.py

Costruisce in una cartella temporanea i file `Windows/appcompat/pca/*.txt` in tutte le codifiche e le
forme che il parser deve gestire (PcaAppLaunchDic ANSI/UTF-8, PcaGeneralDb UTF-16, un file con BOM UTF-16,
uno in cp1252, uno vuoto), con righe valide e righe malformate (poche colonne, data non valida, riga vuota),
più un collegamento rotto che fa fallire la lettura del file. Lancia il parser dalla riga di comando come
farebbe l'orchestratore e controlla il riepilogo, i valori dei campi (date al microsecondo), gli errori per
riga e per file, e il rilancio senza doppioni. Dati inventati: utente `mario`, dominio `esempio.org`,
percorsi fittizi, date nel 2020.
"""
import os
import sys
from pathlib import Path

PROVE = Path(__file__).resolve().parent
sys.path.insert(0, str(PROVE))
import _ntfs_comune as nc   # noqa: E402

# PcaAppLaunchDic.txt (ANSI/UTF-8): riga valida, riga con una sola colonna (malformata), riga con data non
# valida (malformata), riga vuota (ignorata), riga valida.
APPLAUNCH = (
    b"C:\\Users\\mario\\Downloads\\strumento.exe|2020-01-01 10:20:30.123\r\n"
    b"soltanto-un-campo\r\n"
    b"C:\\Users\\mario\\x.exe|data-non-valida\r\n"
    b"\r\n"
    b"C:\\Windows\\calc.exe|2020-02-02 00:00:00.000\r\n"
)

# PcaGeneralDb0.txt (UTF-16 senza BOM, riconosciuto dai NUL): riga valida, riga con poche colonne, riga con
# data non valida, riga vuota, riga valida.
GENERALDB = (
    "2020-01-02 03:04:05.006|0|%USERPROFILE%\\a.exe|Prodotto|Esempio SpA|1.2|00abc|Installer failed\n"
    "troppe|poche|colonne\n"
    "data-non-valida|0|C:\\Users\\mario\\y.exe|Prodotto|Esempio SpA|1.0|id9|ok\n"
    "\n"
    "2020-03-03 03:03:03.003|1|C:\\Windows\\z.exe|Prod|Vend|2.0|id2|done\n"
)

# file con BOM UTF-16 (ramo del BOM in decodifica_testo), una riga valida in stile GeneralDb.
BOM = b"\xff\xfe" + "2020-04-04 04:04:04.004|0|C:\\b.exe|Prod|Vend|3.0|id3|ok".encode("utf-16-le")

# file senza BOM, senza NUL, non valido in UTF-8: deve ripiegare su cp1252 (il byte 0xE8 = 'è').
CP1252 = b"2020-05-05 05:05:05.005|0|C:\\Users\\mario\\caff\xe8.exe|Prod|Vend|4.0|id4|ok"


def costruisci(base: Path) -> None:
    pca = base / "Windows" / "appcompat" / "pca"
    pca.mkdir(parents=True)
    (pca / "PcaAppLaunchDic.txt").write_bytes(APPLAUNCH)
    (pca / "PcaGeneralDb0.txt").write_bytes(GENERALDB.encode("utf-16-le"))
    (pca / "PcaGeneralDb1.txt").write_bytes(b"")                 # vuoto: normale, non è un errore
    (pca / "PcaBom.txt").write_bytes(BOM)
    (pca / "PcaCp1252.txt").write_bytes(CP1252)
    # collegamento rotto: la lettura solleva OSError, il file finisce fra gli errori senza fermare gli altri
    os.symlink(str(base / "destinazione-che-non-esiste"), str(pca / "PcaRotto.txt"))


def valore(caso, nome_file: str, origine: str, campo: str):
    for c in nc.hit_di(caso, "Program Compatibility Assistant Records"):
        if c.get("File Name") == nome_file and c.get("Origine") == origine:
            return c.get(campo)
    raise AssertionError(f"hit non trovato: {nome_file} / {origine}")


def main() -> int:
    import casodb
    tmp, base, caso_dir = nc.caso_nuovo()
    try:
        ing = base / "ingresso"
        costruisci(ing)
        proc, riep = nc.lancia("pca.py", caso_dir, ing)
        assert proc.returncode == 0, proc.stderr
        assert riep["stato"] == "riuscita", riep
        # 6 hit validi: 2 da AppLaunchDic, 2 da GeneralDb0, 1 dal BOM, 1 dal cp1252
        assert riep["n_hit"] == 6, riep
        # 5 errori: 2 righe AppLaunchDic + 2 righe GeneralDb0 + 1 file (collegamento rotto)
        assert riep["n_errori"] == 5, riep

        caso = casodb.apri(caso_dir, sola_lettura=True)
        try:
            assert valore(caso, "strumento.exe", "PcaAppLaunchDic.txt",
                          "Last Execution Date/Time - UTC (yyyy-mm-dd)") == "2020-01-01T10:20:30.123000Z"
            assert valore(caso, "a.exe", "PcaGeneralDb0.txt", "Software Vendor Name") == "Esempio SpA"
            assert valore(caso, "a.exe", "PcaGeneralDb0.txt", "File Version") == "1.2"
            assert valore(caso, "b.exe", "PcaBom.txt", "Esito (codice)") == "0"
            assert valore(caso, "caffè.exe", "PcaCp1252.txt", "Nome prodotto") == "Prod"
            prima = caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        finally:
            caso.chiudi()

        # rilancio: nessun doppione
        proc2, _ = nc.lancia("pca.py", caso_dir, ing)
        assert proc2.returncode == 0, proc2.stderr
        caso = casodb.apri(caso_dir, sola_lettura=True)
        try:
            assert caso.db.execute("SELECT count(*) FROM hit").fetchone()[0] == prima, "rilancio: doppioni"
        finally:
            caso.chiudi()
    finally:
        tmp.cleanup()
    print("OK prova_pca")
    return 0


if __name__ == "__main__":
    sys.exit(main())
