# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Controlla che ci sia ciò che serve: The Sleuth Kit (con supporto E01), uv, SQLite con FTS5 e JSON; e gli strumenti facoltativi dichiarati (Volatility 3, librerie libyal (e argon2-cffi/cryptography per LUKS2) per i dischi QCOW2/BitLocker/LUKS/LVM2 e per i volumi APFS cifrati (FileVault), qemu-img per VDI).

    uv run verifica-ambiente.py [--json]

Non installa nulla: dice che cosa manca e come si installa. Esce con 0 se tutto il
necessario c'è, con 1 se manca qualcosa di indispensabile.
"""
import argparse
import json
import platform
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import immagine  # noqa: E402

ISTRUZIONI = {
    "Darwin": "macOS:   brew install sleuthkit      (poi controllare che `img_stat -i list` elenchi 'ewf')",
    "Linux": "Linux:   sudo apt install sleuthkit   (Debian/Ubuntu)   |   sudo dnf install sleuthkit   (Fedora)",
    "Windows": "Windows: scaricare i binari da https://www.sleuthkit.org/sleuthkit/download.php e aggiungerli al PATH",
}
UV = "uv:      https://docs.astral.sh/uv/getting-started/installation/"
STRUMENTI_FACOLTATIVI = (
    ("qemu-img", "VDI in raw", "brew install qemu | apt install qemu-utils; serve solo per i dischi VirtualBox VDI "
                               "(per QCOW2, BitLocker, LUKS e LVM2 bastano le librerie libyal installate da uv)"),
)


def _uscita(argomenti: list[str]) -> str:
    try:
        r = subprocess.run(argomenti, capture_output=True, timeout=30)
        return (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    except Exception as e:
        return f"errore: {e}"


def controlla() -> dict:
    esito: dict = {"sistema": f"{platform.system()} {platform.release()} {platform.machine()}",
                   "python": sys.version.split()[0], "voci": [], "manca": []}

    def voce(nome: str, presente: bool, dettaglio: str, indispensabile: bool = True) -> None:
        esito["voci"].append({"nome": nome, "presente": presente, "dettaglio": dettaglio, "indispensabile": indispensabile})
        if not presente and indispensabile:
            esito["manca"].append(nome)

    trovati = immagine.strumenti()
    for nome, percorso in trovati.items():
        voce(nome, percorso is not None, percorso or "assente", indispensabile=nome not in ("blkls", "fiwalk", "ils", "jls", "jcat"))
    if trovati.get("mmls"):
        voce("versione Sleuth Kit", True, _uscita(["mmls", "-V"]))
    if trovati.get("img_stat"):
        tipi = _uscita(["img_stat", "-i", "list"])
        voce("supporto E01 (libewf)", "ewf" in tipi, "presente" if "ewf" in tipi else
             "assente: le immagini .E01 non si aprono (serve Sleuth Kit compilato con libewf)", indispensabile=False)
    uv = shutil.which("uv")
    voce("uv", uv is not None, _uscita(["uv", "--version"]) if uv else "assente: serve a lanciare gli script con le loro dipendenze")
    voce("sqlite3 (modulo Python)", True, sqlite3.sqlite_version)
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        voce("SQLite FTS5", True, "presente")
    except sqlite3.Error as e:
        voce("SQLite FTS5", False, f"assente ({e}): il database del caso non si può creare")
    try:
        con.execute("SELECT json_group_object('a', 1)").fetchone()
        voce("SQLite JSON", True, "presente")
    except sqlite3.Error as e:
        voce("SQLite JSON", False, f"assente ({e})")
    sq = shutil.which("sqlite3")
    voce("sqlite3 (comando)", sq is not None, sq or "assente: serve solo per interrogare caso.db a mano", indispensabile=False)
    # strumenti facoltativi dichiarati (lib/CONTRATTO-PARSER.md § 6): servono solo a certe evidenze
    voce("Volatility 3 (RAM)", uv is not None,
         "installato da uv al primo lancio del parser memoria (dipendenza PEP 723); servono i simboli: vedi "
         "skill artefatti-memoria" if uv else "serve uv", indispensabile=False)
    voce("librerie libyal (QCOW2, BitLocker, LUKS, LVM2)", uv is not None,
         "installate da uv al primo lancio di prepara-immagine.py (libqcow-python, libbde-python, libluksde-python, "
         "libvslvm-python; per LUKS2 anche argon2-cffi e cryptography, che serve anche ai volumi APFS/FileVault decifrati in Python: ruote precompilate, nessun compilatore, nessun root, nessun FUSE)" if uv else "serve uv",
         indispensabile=False)
    for nome, uso, come in STRUMENTI_FACOLTATIVI:
        p = shutil.which(nome)
        voce(f"{nome} ({uso})", p is not None, p or f"assente: {come}", indispensabile=False)
    return esito


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="uscita in JSON")
    args = ap.parse_args()
    esito = controlla()
    if args.json:
        print(json.dumps(esito, ensure_ascii=False, indent=1))
    else:
        print(f"Sistema: {esito['sistema']}   Python: {esito['python']}")
        for v in esito["voci"]:
            segno = "ok  " if v["presente"] else ("MANCA" if v["indispensabile"] else "manca (facoltativo)")
            print(f"  {segno:<6} {v['nome']:<26} {v['dettaglio']}")
        if esito["manca"]:
            print("\nManca: " + ", ".join(esito["manca"]))
            print("Come installare (questo script non installa nulla):")
            print("  " + ISTRUZIONI.get(platform.system(), ISTRUZIONI["Linux"]))
            print("  " + UV)
        else:
            print("\nTutto il necessario è presente.")
    return 1 if esito["manca"] else 0


if __name__ == "__main__":
    sys.exit(main())
