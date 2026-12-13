# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser degli account locali Linux (/etc/passwd, group, shadow, gshadow, sudoers, sudoers.d/*).

    uv run account.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Un hit per utente (da passwd) e uno per gruppo (da group). Correla passwd con shadow (stato e
algoritmo della password, ultimo cambio, scadenza), con group/gshadow (gruppo primario e
supplementari) e con sudoers/sudoers.d (privilegi sudo, anche via appartenenza ai gruppi
sudo/wheel/admin).

Tipi prodotti: "User Accounts" (nome di tipo consolidato per gli account, gruppo
"Operating System") e, tipo nostro, "Gruppi locali Linux" (gruppo "Nostri": non c'è un tipo
separato consolidato per i gruppi).

Date in ora locale nella fonte: nessuna. I campi di shadow "ultimo cambio" e "scadenza" sono
GIORNI dall'epoca Unix (1970-01-01 UTC): si convertono in una data a mezzanotte UTC, senza fuso.
Un valore 0 ("cambio forzato al prossimo accesso") non è una data: resta fuori.

Limiti: legge solo gli account LOCALI (file di testo); non LDAP/NIS/SSSD. I privilegi sudo sono
riconosciuti dalle righe semplici di sudoers (`utente ... = ...`, `%gruppo ... = ...`) e
dall'appartenenza ai gruppi sudo/wheel/admin; non si risolvono alias, include e regole complesse
(in quel caso il campo riporta "regole in sudoers da verificare"). Niente lettura della RAM.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_UTENTE = [
    Campo("User Name", "testo", ruolo="utente"),
    Campo("UID", "intero"),
    Campo("GID", "intero"),
    Campo("Gruppo primario", "testo"),
    Campo("Tipo account", "testo", descrizione="root / di sistema (UID<1000) / utente (UID>=1000)"),
    Campo("Nome completo (GECOS)", "testo"),
    Campo("Home Directory", "testo", ruolo="percorso"),
    Campo("Shell di login", "testo", ruolo="programma"),
    Campo("Stato password", "testo", descrizione="impostata / bloccata / nessuna / solo-login-non-password, da shadow"),
    Campo("Algoritmo hash password", "testo", descrizione="$6$=sha512, $y$=yescrypt, $2b$=bcrypt, $1$=md5..."),
    Campo("Privilegi sudo", "testo"),
    Campo("Gruppi supplementari", "elenco"),
    Campo("Ultimo cambio password" + UTC, "data", ruolo="data_evento"),
    Campo("Scadenza account" + UTC, "data", ruolo="data_scadenza"),
]

CAMPI_GRUPPO = [
    Campo("Nome gruppo", "testo"),
    Campo("GID", "intero"),
    Campo("Tipo gruppo", "testo", descrizione="di sistema (GID<1000) / utente (GID>=1000)"),
    Campo("Membri", "elenco"),
]

_ALGO = {"1": "md5", "2": "bcrypt", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "5": "sha256",
         "6": "sha512", "7": "scrypt", "y": "yescrypt", "gy": "gost-yescrypt"}
_GRUPPI_SUDO = {"sudo", "wheel", "admin"}


def _righe(percorso: Path):
    """(numero_riga da 1, campi divisi per ':') per ogni riga non vuota e non commento."""
    testo = percorso.read_text(encoding="utf-8", errors="replace")
    for n, riga in enumerate(testo.splitlines(), 1):
        r = riga.rstrip("\n")
        if not r.strip() or r.lstrip().startswith("#"):
            continue
        yield n, r.split(":")


def _per_nome(file: list[Path]) -> dict[str, Path]:
    return {p.name: p for p in file}


def _stato_password(campo: str) -> tuple[str, str | None]:
    """(stato, algoritmo) dal secondo campo di shadow."""
    c = campo or ""
    if c == "":
        return "nessuna password", None
    if c in ("*", "!", "!!"):
        return "bloccata / nessun login con password", None
    bloccata = c.startswith("!")
    nucleo = c[1:] if bloccata else c
    algo = None
    if nucleo.startswith("$"):
        sigla = nucleo.split("$", 2)[1] if nucleo.count("$") >= 2 else ""
        algo = _ALGO.get(sigla, f"${sigla}$")
    stato = "impostata" if not bloccata else "impostata ma bloccata"
    if not nucleo.startswith("$") and nucleo not in ("", "*"):
        stato = "bloccata / nessun login con password" if bloccata else "hash di formato non riconosciuto"
    return stato, algo


def _data_da_giorni(valore: str):
    """shadow: giorni dall'epoca Unix -> data a mezzanotte UTC. '' o '0' -> None."""
    v = (valore or "").strip()
    if not v or not v.lstrip("-").isdigit():
        return None
    giorni = int(v)
    if giorni <= 0:
        return None
    return tempo.da_epoch(giorni * 86400)


def _priv_sudo(sudoers: list[Path]):
    """(utenti_citati, gruppi_citati, complesso): chi compare in sudoers/sudoers.d con una regola di privilegio."""
    utenti, gruppi = set(), set()
    complesso = False
    for p in sudoers:
        try:
            testo = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for riga in testo.splitlines():
            r = riga.strip()
            if not r or r.startswith("#") or "=" not in r:
                continue
            testa = r.split("=", 1)[0].strip()
            if testa.startswith("Defaults"):
                continue
            if testa.startswith(("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")):
                complesso = True
                continue
            primo = testa.split()[0] if testa.split() else ""
            if primo.startswith("%"):
                gruppi.add(primo[1:].lstrip("%"))
            elif primo.startswith("+"):
                complesso = True
            elif primo:
                utenti.add(primo)
    return utenti, gruppi, complesso


def elabora(caso, es, file, args):
    t_utente = caso.definisci_tipo("User Accounts", "Operating System", CAMPI_UTENTE, parser="account-linux",
                                   descrizione="Account locale Linux da /etc/passwd correlato con shadow, group e sudoers")
    t_gruppo = caso.definisci_tipo("Gruppi locali Linux", "Nostri", CAMPI_GRUPPO, parser="account-linux",
                                   descrizione="Gruppo locale Linux da /etc/group")
    per_nome = _per_nome(file)
    sudoers = [p for n, p in per_nome.items() if n == "sudoers"] + \
              [p for p in file if p.parent.name == "sudoers.d"]

    # --- group: gid->nome, nome->membri supplementari, utente->gruppi supplementari
    gid_nome: dict[int, str] = {}
    membri_per_gruppo: dict[str, list[str]] = {}
    gruppi_per_utente: dict[str, list[str]] = {}
    gruppo_file = per_nome.get("group")
    if gruppo_file is not None:
        sid_group = caso.sorgente_da_file(gruppo_file)
        for n, c in _righe(gruppo_file):
            if len(c) < 3:
                continue
            nome, _pw, gid_s = c[0], c[1], c[2]
            membri = [m for m in (c[3].split(",") if len(c) > 3 and c[3] else []) if m]
            try:
                gid = int(gid_s)
            except ValueError:
                gid = None
            if gid is not None:
                gid_nome[gid] = nome
            membri_per_gruppo[nome] = membri
            for m in membri:
                gruppi_per_utente.setdefault(m, []).append(nome)

    # --- shadow: utente -> (campo2, giorni_cambio, giorni_scadenza)
    ombra: dict[str, list[str]] = {}
    shadow_file = per_nome.get("shadow")
    if shadow_file is not None:
        for n, c in _righe(shadow_file):
            if c:
                ombra[c[0]] = c

    utenti_sudo, gruppi_sudo_file, complesso = _priv_sudo(sudoers)
    gruppi_sudo = set(_GRUPPI_SUDO) | gruppi_sudo_file

    # --- passwd: un hit per utente
    passwd_file = per_nome.get("passwd")
    if passwd_file is not None:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(passwd_file)
        for n, c in _righe(passwd_file):
            try:
                if len(c) < 7:
                    raise ValueError(f"riga passwd con {len(c)} campi")
                nome, _pw, uid_s, gid_s, gecos, home, shell = c[0], c[1], c[2], c[3], c[4], c[5], c[6]
                uid = int(uid_s) if uid_s.lstrip("-").isdigit() else None
                gid = int(gid_s) if gid_s.lstrip("-").isdigit() else None
                tipo_acc = "root" if uid == 0 else ("di sistema" if uid is not None and uid < 1000 else "utente")
                suppl = sorted(set(gruppi_per_utente.get(nome, [])))
                # sudo: via gruppo (primario o supplementare) o citato in sudoers
                gruppi_utente = set(suppl) | ({gid_nome.get(gid)} if gid is not None and gid in gid_nome else set())
                via = []
                if nome in utenti_sudo:
                    via.append("sudoers")
                tramite = sorted(gruppi_utente & gruppi_sudo)
                if tramite:
                    via.append("gruppo " + ", ".join(tramite))
                if via:
                    priv = "sì (" + "; ".join(via) + ")"
                elif complesso:
                    priv = "regole in sudoers da verificare"
                else:
                    priv = "no"
                valori = {
                    "User Name": nome, "UID": uid, "GID": gid,
                    "Gruppo primario": gid_nome.get(gid) if gid is not None else None,
                    "Tipo account": tipo_acc, "Nome completo (GECOS)": gecos.split(",")[0] if gecos else None,
                    "Home Directory": home, "Shell di login": shell,
                    "Privilegi sudo": priv, "Gruppi supplementari": suppl,
                }
                if nome in ombra:
                    sc = ombra[nome]
                    stato, algo = _stato_password(sc[1] if len(sc) > 1 else "")
                    valori["Stato password"] = stato
                    valori["Algoritmo hash password"] = algo
                    if len(sc) > 2:
                        valori["Ultimo cambio password" + UTC] = _data_da_giorni(sc[2])
                    if len(sc) > 7:
                        valori["Scadenza account" + UTC] = _data_da_giorni(sc[7])
                es.hit(t_utente, valori, sid, posizione="riga_testo", scostamento=n)
            except Exception as e:
                es.errore("riga di passwd illeggibile", sorgente_id=sid, dove=f"riga {n}", eccezione=e)

    # --- group: un hit per gruppo
    if gruppo_file is not None:
        es.conta_ingresso()
        for n, c in _righe(gruppo_file):
            try:
                if len(c) < 3:
                    raise ValueError(f"riga group con {len(c)} campi")
                nome, gid_s = c[0], c[2]
                gid = int(gid_s) if gid_s.lstrip("-").isdigit() else None
                tipo_g = "di sistema" if gid is not None and gid < 1000 else "utente"
                es.hit(t_gruppo, {"Nome gruppo": nome, "GID": gid, "Tipo gruppo": tipo_g,
                                  "Membri": membri_per_gruppo.get(nome, [])},
                       sid_group, posizione="riga_testo", scostamento=n)
            except Exception as e:
                es.errore("riga di group illeggibile", sorgente_id=sid_group, dove=f"riga {n}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
