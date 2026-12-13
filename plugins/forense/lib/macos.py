"""macos — funzioni comuni ai parser degli artefatti macOS (plist, utente dal percorso, date).

Solo libreria standard. I plist si leggono con `plistlib` (binari `bplist00` e XML). Le date dei plist sono
`datetime` senza fuso (UTC); i numeri "Cocoa" sono secondi dal 2001-01-01 UTC.
"""
from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Any

import tempo

SCOSTAMENTO_COCOA = 978_307_200          # secondi tra 1970-01-01 e 2001-01-01


def leggi_plist(percorso: str | Path) -> Any:
    """Contenuto di un plist (binario o XML). Solleva l'eccezione di plistlib se non è un plist valido."""
    with open(percorso, "rb") as f:
        return plistlib.load(f)


def primo(valore: Any) -> Any:
    """I plist di Directory Service hanno liste di un elemento (`name = ["mario"]`): il primo elemento, o il valore."""
    if isinstance(valore, (list, tuple)):
        return valore[0] if valore else None
    return valore


def data_plist(valore: Any):
    """Istante UTC da un valore di plist: `datetime` (UTC se senza fuso) oppure secondi Cocoa (numero). Altro -> None."""
    import datetime as dt
    if isinstance(valore, dt.datetime):
        return tempo.da_datetime(valore)
    if isinstance(valore, (int, float)) and not isinstance(valore, bool):
        return tempo.da_epoch(valore + SCOSTAMENTO_COCOA)
    return None


def utente_da_percorso(percorso: str) -> str | None:
    """L'utente dal percorso: `.../Users/<utente>/...`; `.../var/root/...` è root. None se non si ricava."""
    parti = [p for p in (percorso or "").replace("\\", "/").split("/") if p]
    for i, p in enumerate(parti[:-1]):
        if p == "Users" and i + 2 < len(parti):
            return parti[i + 1]
    for i, p in enumerate(parti[:-2]):
        if p == "var" and parti[i + 1] == "root":
            return "root"
    return None


def testo(valore: Any) -> str | None:
    """Un valore di plist come testo (bytes decodificati in UTF-8 con sostituzione); None resta None."""
    if valore is None:
        return None
    if isinstance(valore, (bytes, bytearray)):
        return bytes(valore).decode("utf-8", "replace")
    return str(valore)
