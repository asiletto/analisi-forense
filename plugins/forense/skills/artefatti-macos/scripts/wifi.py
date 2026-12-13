# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle reti Wi-Fi conosciute di macOS (senza password).

    uv run wifi.py --caso CASO --ingresso CASO/estratti/P2V2

Legge `Library/Preferences/com.apple.airport.preferences.plist` e
`Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist` (`KnownNetworks`, `RememberedNetworks`) e
`Library/Preferences/com.apple.wifi.known-networks.plist` (chiavi `wifi.network.ssid.NOME`). Un hit "Network Profiles"
per rete: SSID, sicurezza, ultima connessione, aggiunta, nascosta. Le password stanno nel portachiavi e NON si leggono; se
il plist contiene un campo di chiave o password il parser lo ignora (prende solo le chiavi elencate qui).
Date: i `datetime` del plist sono UTC; i numeri sono secondi Cocoa (dal 2001).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
from casodb import Campo   # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"
CAMPI = [
    Campo("Network Name (SSID)", "testo", ruolo="dispositivo"),
    Campo("Authentication", "testo", descrizione="SecurityType / SupportedSecurityTypes"),
    Campo("Ultima connessione" + UTC, "data", ruolo="data_evento", descrizione="LastConnected / JoinedByUserAt"),
    Campo("Rete aggiunta" + UTC, "data", ruolo="data_creazione", descrizione="AddedAt"),
    Campo("Rete nascosta", "testo"),
    Campo("File di origine", "testo", in_impronta=False),
]


def _ssid(v) -> str | None:
    return macos.testo(v.get("SSIDString") if v.get("SSIDString") is not None else v.get("SSID"))


def _reti(d: dict):
    """Dizionari (SSID, sicurezza, ultima, aggiunta, nascosta) dalle tre forme del plist."""
    elementi = []
    for chiave in ("KnownNetworks", "RememberedNetworks"):
        c = d.get(chiave)
        elementi += list(c.values()) if isinstance(c, dict) else list(c) if isinstance(c, list) else []
    elementi += [v for k, v in d.items() if str(k).startswith("wifi.network.ssid.")]
    for v in elementi:
        if not isinstance(v, dict):
            continue
        sic = v.get("SecurityType") or v.get("SupportedSecurityTypes")
        yield {"Network Name (SSID)": _ssid(v),
               "Authentication": ", ".join(map(str, sic)) if isinstance(sic, list) else macos.testo(sic),
               "Ultima connessione" + UTC: macos.data_plist(v.get("LastConnected") or v.get("JoinedByUserAt")
                                                            or v.get("JoinedBySystemAt")),
               "Rete aggiunta" + UTC: macos.data_plist(v.get("AddedAt")),
               "Rete nascosta": None if v.get("Hidden") is None else str(bool(v.get("Hidden"))).lower()}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Network Profiles", "Operating System", CAMPI, parser="wifi-macos",
                               descrizione="Reti Wi-Fi conosciute da macOS (senza password)")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            d = macos.leggi_plist(percorso)
            if not isinstance(d, dict):
                raise ValueError("il plist non è un dizionario")
            for r in _reti(d):
                r["File di origine"] = percorso.name
                es.hit(tipo, r, sid)
        except Exception as e:
            es.errore("plist Wi-Fi illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
