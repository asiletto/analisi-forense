# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei file dell'Assistente compatibilità programmi (PCA) di Windows 11.

    uv run pca.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge `Windows/appcompat/pca/PcaAppLaunchDic.txt` (una riga per eseguibile: `percorso|ultima esecuzione`)
e `PcaGeneralDb0.txt`/`PcaGeneralDb1.txt` (una riga per evento, colonne separate da `|`:
`data|esito|percorso|prodotto|produttore|versione|ID programma|messaggio di uscita`).
Tipo prodotto: "Program Compatibility Assistant Records" (nome dello strumento di riferimento). Un hit per riga.

Date in ora locale nella fonte: nessuna. Le date dei file PCA sono UTC (verificato sul disco di prova
confrontandole con l'ultima esecuzione dei file Prefetch degli stessi programmi: PCA precede di pochi secondi).
Codifica: PcaAppLaunchDic è testo ANSI/UTF-8, PcaGeneralDb è UTF-16 senza BOM (si riconosce dai byte NUL).
Il percorso può contenere variabili (`%USERPROFILE%`): resta com'è, sono variabili di sistema non risolte.

Differenze rispetto allo strumento di riferimento (caso di prova): Lo strumento di riferimento legge solo PcaAppLaunchDic; PcaGeneralDb non produce hit
nello strumento di riferimento (le sue quattro colonne ID programma, versione, produttore, messaggio restano sempre vuote). Noi
produciamo anche i record di PcaGeneralDb (campo `Origine` = file letto), quindi più hit dello strumento di riferimento.
Su disco senza queste cartelle (Windows 10 e precedenti) il parser non ha ingressi; i record PCA di
Windows 7-10 stanno nel registro (Compatibility Assistant\\Store) e non sono letti da questo parser.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                        # noqa: E402
import parser_comune                 # noqa: E402
import tempo                         # noqa: E402
from casodb import Campo             # noqa: E402

VERSIONE = "1.0"
CAMPI = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("File Path", "testo", ruolo="programma"),
    Campo("Last Execution Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione"),
    Campo("AmCache Program ID", "testo"),
    Campo("File Version", "testo"),
    Campo("Software Vendor Name", "testo"),
    Campo("Exit Code Value", "testo"),
    Campo("Origine", "testo", in_impronta=False),
    Campo("Esito (codice)", "testo"),
    Campo("Nome prodotto", "testo"),
]


def decodifica_testo(dati: bytes) -> str:
    """UTF-16 (con BOM o riconosciuto dai NUL), poi UTF-8, poi cp1252."""
    if dati[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return dati.decode("utf-16", "replace")
    if b"\x00" in dati[:64]:
        return dati.decode("utf-16-le", "replace").lstrip("\ufeff")
    try:
        return dati.decode("utf-8-sig")
    except UnicodeDecodeError:
        return dati.decode("cp1252", "replace")


def nome_di(percorso: str) -> str:
    return re.split(r"[\\/]", percorso.rstrip("\\/"))[-1]


def _data(testo: str):
    testo = testo.strip()
    return tempo.da_iso(testo.replace(" ", "T") + ("" if re.search(r"(Z|[+-]\d\d:\d\d)$", testo) else "Z")) if testo else None


def leggi_riga(nome_file: str, riga: str) -> dict:
    """Una riga PCA -> campi. Solleva ValueError se la riga non ha la forma attesa."""
    col = riga.split("|")
    if nome_file.lower().startswith("pcaapplaunchdic"):
        if len(col) != 2 or not col[0].strip():
            raise ValueError(f"attese 2 colonne, trovate {len(col)}")
        data = _data(col[1])
        if data is None:
            raise ValueError(f"data non valida: {col[1]!r}")
        return {"File Name": nome_di(col[0]), "File Path": col[0].strip(), "Last Execution Date/Time - UTC (yyyy-mm-dd)": data}
    if len(col) < 8:
        raise ValueError(f"attese 8 colonne, trovate {len(col)}")
    data = _data(col[0])
    if data is None:
        raise ValueError(f"data non valida: {col[0]!r}")
    return {"File Name": nome_di(col[2]), "File Path": col[2].strip(),
            "Last Execution Date/Time - UTC (yyyy-mm-dd)": data,
            "AmCache Program ID": col[6].strip() or None, "File Version": col[5].strip() or None,
            "Software Vendor Name": col[4].strip() or None, "Exit Code Value": "|".join(col[7:]).strip() or None,
            "Esito (codice)": col[1].strip() or None, "Nome prodotto": col[3].strip() or None}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Program Compatibility Assistant Records", "Operating System", CAMPI, parser="pca",
                               descrizione="Registro dell'Assistente compatibilità programmi di Windows 11 (appcompat\\pca)")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            dati = percorso.read_bytes()
        except OSError as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        if not dati.strip():
            continue                                    # file vuoto: normale (PcaGeneralDb1.txt)
        for n, riga in enumerate(decodifica_testo(dati).splitlines(), 1):
            if not riga.strip():
                continue
            try:
                v = leggi_riga(percorso.name, riga)
                v["Origine"] = percorso.name
                es.hit(tipo, v, sid, posizione="riga_testo", scostamento=n)
            except casodb.ErroreCaso:
                raise
            except ValueError as e:                     # riga malformata: le altre proseguono
                es.errore("riga PCA illeggibile", sorgente_id=sid, dove=f"{percorso.name} riga {n}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
