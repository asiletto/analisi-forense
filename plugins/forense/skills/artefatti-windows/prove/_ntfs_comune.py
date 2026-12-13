"""Funzioni comuni alle prove dei parser dell'area ntfs-sistema (solo dati sintetici, nessuna evidenza reale)."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402

SCRIPTS = PLUGIN / "skills" / "artefatti-windows" / "scripts"


def lancia(nome_script: str, cartella_caso: Path, ingresso: Path, ambito: str = "prova"):
    """Lancia un parser dalla riga di comando, come farebbe l'orchestratore. Restituisce (processo, riepilogo JSON o None)."""
    p = subprocess.run(["uv", "run", "--quiet", str(SCRIPTS / nome_script), "--caso", str(cartella_caso),
                        "--ingresso", str(ingresso), "--ambito", ambito], capture_output=True, text=True, timeout=900)
    righe = [r for r in p.stdout.strip().splitlines() if r.startswith("{")]
    return p, (json.loads(righe[-1]) if righe else None)


def scrivi(base: Path, relativo: str, dati: bytes) -> Path:
    p = base / relativo
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(dati)
    return p


def caso_nuovo():
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)
    cartella = base / "caso"
    casodb.apri(cartella, crea=True).chiudi()
    return tmp, base, cartella


def hit_di(caso, artefatto: str) -> list[dict]:
    righe = caso.db.execute("SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", (artefatto,)).fetchall()
    return [json.loads(r[0]) for r in righe]
