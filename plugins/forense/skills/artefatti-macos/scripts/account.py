# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser degli account locali di macOS (Directory Service locale).

    uv run account.py --caso CASO --ingresso CASO/estratti/P2V2

Legge `private/var/db/dslocal/nodes/Default/users/*.plist` e produce un hit "User Accounts" per account con SOLO
nome, UID, nome reale, home, shell, GUID e tipo (UID < 500: di sistema). I campi di autenticazione (`ShadowHashData`,
`passwd`, `authentication_authority`, chiavi Kerberos) NON si leggono né si salvano mai: il parser prende le sole
chiavi elencate qui. Attenzione: il file estratto in `estratti/` contiene comunque l'hash, e non va condiviso.

Date: nessuna (la data dell'ultimo accesso sta in altri file).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import macos           # noqa: E402
import parser_comune   # noqa: E402
from casodb import Campo   # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("User Name", "testo", ruolo="utente"),
    Campo("UID", "intero"),
    Campo("Nome completo (GECOS)", "testo", descrizione="chiave realname"),
    Campo("Home Directory", "testo", ruolo="percorso"),
    Campo("Shell di login", "testo", ruolo="programma"),
    Campo("Tipo account", "testo", descrizione="di sistema (UID<500, nome con '_' iniziale) / utente"),
    Campo("GUID", "testo", descrizione="generateduid"),
    Campo("File di origine", "testo", in_impronta=False),
]


def _valori(percorso: Path) -> dict:
    d = macos.leggi_plist(percorso)
    if not isinstance(d, dict):
        raise ValueError("il plist non è un dizionario")
    nome = macos.testo(macos.primo(d.get("name"))) or percorso.stem
    uid = macos.primo(d.get("uid"))
    try:
        uid = int(uid) if uid is not None else None
    except (TypeError, ValueError):
        uid = None
    di_sistema = nome.startswith("_") or (uid is not None and uid < 500 and nome != "root") or nome in ("nobody", "daemon")
    return {"User Name": nome, "UID": uid, "Nome completo (GECOS)": macos.testo(macos.primo(d.get("realname"))),
            "Home Directory": macos.testo(macos.primo(d.get("home"))),
            "Shell di login": macos.testo(macos.primo(d.get("shell"))),
            "Tipo account": "root" if nome == "root" else "di sistema" if di_sistema else "utente",
            "GUID": macos.testo(macos.primo(d.get("generateduid"))), "File di origine": percorso.name}


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("User Accounts", "Operating System", CAMPI, parser="account-macos",
                               descrizione="Account locali macOS (senza hash delle password)")
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            es.hit(tipo, _valori(percorso), sid)
        except Exception as e:
            es.errore("account illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
