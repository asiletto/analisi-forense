# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dell'identità del sistema e della configurazione di rete su Linux.

    uv run rete.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Mette insieme le informazioni di identità del sistema e le voci di configurazione di rete.
Due tipi, entrambi del gruppo "Operating System":

1) "OS Information" — UN SOLO hit riassuntivo per esecuzione, costruito accumulando più file:
   - "Hostname"           = prima riga di etc/hostname;
   - "Sistema operativo"  = PRETTY_NAME (altrimenti NAME) di etc/os-release;
   - "Versione"           = VERSION o VERSION_ID di os-release, altrimenti etc/debian_version;
   - "ID distribuzione"   = ID di os-release (es. "debian");
   - "Machine ID"         = contenuto di etc/machine-id.
   os-release è un file `CHIAVE="valore"`: le virgolette vengono tolte. La posizione è "file"
   con sorgente = quella di os-release se presente, altrimenti di hostname/machine-id.

2) "Network Interfaces" — un hit per elemento di configurazione di rete. Fonti (campo
   "Categoria"):
   - etc/network/interfaces e interfaces.d/* : formato ifupdown ("interfaccia (ifupdown)").
     Righe `iface <nome> inet <metodo>` (static->"statico", dhcp->"dhcp", manual->"manuale",
     loopback->"loopback"); le righe seguenti indentate `address`, `gateway`,
     `dns-nameservers`. Un hit per `iface`. Righe `auto`/`allow-hotplug`/commenti saltate.
   - etc/systemd/network/*.network : INI ("interfaccia (systemd-networkd)"). [Match] Name,
     [Network] DHCP/Address/Gateway/DNS. Un hit per file. Metodo "dhcp" se DHCP è attivo
     (yes/ipv4/ipv6), altrimenti "statico" se c'è un Address.
   - etc/netplan/*.yaml|*.yml : parse MINIMALE a indentazione, BEST-EFFORT (NON una libreria
     YAML) ("interfaccia (netplan)"). Sotto `network:` le sezioni `ethernets`/`wifis`/`bonds`:
     ogni chiave figlia è un'interfaccia; si leggono dhcp4/dhcp6, addresses (inline [a, b] o
     lista con `-`), gateway4 e nameservers->addresses. Un hit per interfaccia. Metodo "dhcp"
     se dhcp4/dhcp6 true, altrimenti "statico" se ci sono addresses.
   - etc/hosts : un hit per riga non vuota/non commento ("voce hosts"). "Indirizzo IP" = primo
     campo; "Dettaglio" = la riga intera.
   - etc/resolv.conf : può essere un COLLEGAMENTO simbolico (il contenuto estratto è un
     percorso, nessuna riga nameserver/search/domain): in tal caso UN hit con "Dettaglio" =
     "collegamento a <percorso>". Altrimenti un hit per riga `nameserver X` e, se c'è, una
     riga `search`/`domain` ("DNS (resolv.conf)").

Date in ora locale nella fonte: nessuna. Questo parser non produce alcun campo data e non usa
tempo.py (non ci sono timestamp in queste fonti).

Limiti: il parser netplan è euristico riga-per-riga sull'indentazione, NON un parser YAML
completo (àncore, documenti multipli, mappe/flow annidate complesse non sono gestite);
si leggono solo gli account/le configurazioni LOCALI di rete nei file dichiarati (non
NetworkManager, non lo stato a runtime); resolv.conf che punta a un file non viene seguito
(si riporta solo il collegamento). Nessuna lettura della RAM.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI_OS = [
    Campo("Hostname", "testo", ruolo="host"),                 # per primo il campo che identifica l'hit
    Campo("Sistema operativo", "testo"),
    Campo("Versione", "testo"),
    Campo("ID distribuzione", "testo"),
    Campo("Machine ID", "testo"),
]

CAMPI_RETE = [
    Campo("Interfaccia", "testo"),                            # per primi i campi che identificano l'hit
    Campo("Metodo", "testo", descrizione="dhcp / statico / manuale / loopback, quando ricavabile"),
    Campo("Indirizzo IP", "testo", ruolo="ip"),
    Campo("Gateway", "testo"),
    Campo("Server DNS", "testo"),
    Campo("Categoria", "testo",
          descrizione="interfaccia (ifupdown) | interfaccia (systemd-networkd) | "
                      "interfaccia (netplan) | voce hosts | DNS (resolv.conf)"),
    Campo("Dettaglio", "testo", descrizione="testo libero per i casi senza interfaccia (riga di hosts, resolv.conf)"),
    Campo("Origine", "testo", ruolo="percorso", descrizione="percorso del file sul volume"),
]

_METODI_IFUPDOWN = {"static": "statico", "dhcp": "dhcp", "manual": "manuale", "loopback": "loopback"}
_DHCP_ATTIVO = {"yes", "ipv4", "ipv6", "true"}


# ---------------------------------------------------------------------------
# percorso sul volume
# ---------------------------------------------------------------------------
def _vol(caso, sorgente_id: int, percorso: Path):
    """(vol, low, name): percorso sul volume (barre '/', slash iniziale), suoi segmenti in
    minuscolo, e ultimo segmento. Ci si ancora al segmento 'etc' per i file esterni (prove)."""
    info = caso.info_sorgente(sorgente_id)
    raw = (info["percorso"] if info is not None and info["percorso"] else "") or ""
    if not raw:
        raw = percorso.name
    tutte = [p for p in raw.replace("\\", "/").split("/") if p]
    idx = next((i for i, p in enumerate(tutte) if p.lower() == "etc"), None)
    parti = tutte[idx:] if idx is not None else (tutte[-1:] if tutte else [percorso.name])
    vol = "/" + "/".join(parti)
    low = [p.lower() for p in parti]
    name = parti[-1] if parti else percorso.name
    return vol, low, name


def _classifica(low: list[str], name: str):
    """Tipo logico del file dal suo percorso sul volume."""
    nl = name.lower()
    if nl == "os-release":
        return "os-release"
    if nl == "hostname":
        return "hostname"
    if nl == "machine-id":
        return "machine-id"
    if nl == "debian_version":
        return "debian_version"
    if nl == "hosts":
        return "hosts"
    if nl == "resolv.conf":
        return "resolv"
    if "netplan" in low and (nl.endswith(".yaml") or nl.endswith(".yml")):
        return "netplan"
    if "systemd" in low and "network" in low and nl.endswith(".network"):
        return "systemd"
    if "network" in low:                                 # etc/network/interfaces o interfaces.d/*
        return "ifupdown"
    return None


def _leggi(percorso: Path):
    """Contenuto come testo UTF-8 (errors='replace'); None se non leggibile."""
    try:
        return percorso.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# ---------------------------------------------------------------------------
# os-release / env
# ---------------------------------------------------------------------------
def _parse_env(testo: str) -> dict:
    """File `CHIAVE=valore` / `CHIAVE="valore"`: dizionario con le virgolette tolte."""
    d = {}
    for riga in testo.splitlines():
        s = riga.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if k and k not in d:
            d[k] = v
    return d


def _prima_riga(testo: str):
    for riga in testo.splitlines():
        s = riga.strip()
        if s:
            return s
    return None


# ---------------------------------------------------------------------------
# ifupdown (/etc/network/interfaces)
# ---------------------------------------------------------------------------
def _parse_ifupdown(testo: str):
    """Elenco di (valori_parziali, numero_riga_iface) per ogni blocco `iface`."""
    blocchi = []
    cur = None
    cur_riga = None
    for n, raw in enumerate(testo.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        toks = s.split()
        testa = toks[0].lower()
        if testa in ("auto", "allow-hotplug", "source", "source-directory", "mapping"):
            continue
        if testa == "iface":
            if cur is not None:
                blocchi.append((cur, cur_riga))
            cur = {"Interfaccia": toks[1] if len(toks) > 1 else None}
            metodo_raw = toks[3].lower() if len(toks) >= 4 else None
            if metodo_raw:
                cur["Metodo"] = _METODI_IFUPDOWN.get(metodo_raw, metodo_raw)
            cur_riga = n
            continue
        if cur is None:
            continue
        val = s.split(None, 1)[1].strip() if len(toks) > 1 else ""
        if testa == "address":
            cur.setdefault("Indirizzo IP", val)
        elif testa == "gateway":
            cur.setdefault("Gateway", val)
        elif testa in ("dns-nameservers", "dns-nameserver"):
            cur.setdefault("Server DNS", val)
    if cur is not None:
        blocchi.append((cur, cur_riga))
    return blocchi


# ---------------------------------------------------------------------------
# systemd-networkd (*.network): INI leggero
# ---------------------------------------------------------------------------
def _parse_ini(testo: str) -> dict:
    sezioni: dict[str, dict[str, str]] = {}
    cur = None
    for raw in testo.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            sezioni.setdefault(cur, {})
            continue
        if cur is None or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip()
        d = sezioni.setdefault(cur, {})
        if k not in d:                                   # le chiavi possono ripetersi: si tiene la prima
            d[k] = v
    return sezioni


def _valori_systemd(testo: str, vol: str) -> dict:
    sez = _parse_ini(testo)
    match = sez.get("Match", {})
    net = sez.get("Network", {})
    valori = {"Categoria": "interfaccia (systemd-networkd)", "Origine": vol}
    nome = match.get("Name")
    if nome:
        valori["Interfaccia"] = nome
    indirizzo = net.get("Address")
    if indirizzo:
        valori["Indirizzo IP"] = indirizzo
    gw = net.get("Gateway")
    if gw:
        valori["Gateway"] = gw
    dns = net.get("DNS")
    if dns:
        valori["Server DNS"] = dns
    dhcp = (net.get("DHCP") or "").strip().lower()
    if dhcp in _DHCP_ATTIVO:
        valori["Metodo"] = "dhcp"
    elif indirizzo:
        valori["Metodo"] = "statico"
    return valori


# ---------------------------------------------------------------------------
# netplan (*.yaml|*.yml): parse MINIMALE a indentazione, best-effort (niente YAML completo)
# ---------------------------------------------------------------------------
def _albero_netplan(testo: str):
    """Costruisce un albero di dizionari dall'indentazione. Valori scalari come stringa;
    liste con `-` o inline `[a, b]` restituite da _as_list. Best-effort."""
    righe = []
    for raw in testo.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        righe.append((indent, raw.strip()))

    def costruisci(i: int, indent_padre: int):
        nodo: dict = {}
        while i < len(righe):
            indent, cont = righe[i]
            if indent <= indent_padre:
                break
            if cont.startswith("- "):
                nodo.setdefault("__list__", []).append(cont[2:].strip())
                i += 1
                continue
            k, sep, v = cont.partition(":")
            k, v = k.strip(), (v.strip() if sep else "")
            if v == "":
                figlio, i = costruisci(i + 1, indent)
                nodo[k] = figlio
            else:
                nodo[k] = v
                i += 1
        return nodo, i

    albero, _ = costruisci(0, -1)
    return albero


def _as_list(v) -> list[str]:
    if isinstance(v, dict):
        return [str(x).strip().strip("'\"") for x in v.get("__list__", []) if str(x).strip()]
    if isinstance(v, str):
        s = v.strip()
        if s.startswith("[") and s.endswith("]"):
            s = s[1:-1]
        return [x.strip().strip("'\"") for x in s.split(",") if x.strip()]
    return []


def _scalare(v):
    return v if isinstance(v, str) else None


def _hit_netplan(testo: str, vol: str):
    """Elenco di dizionari valori, un hit per interfaccia."""
    albero = _albero_netplan(testo)
    rete = albero.get("network")
    if not isinstance(rete, dict):
        return []
    out = []
    for sezione in ("ethernets", "wifis", "bonds"):
        sec = rete.get(sezione)
        if not isinstance(sec, dict):
            continue
        for iface, cfg in sec.items():
            if iface == "__list__" or not isinstance(cfg, dict):
                continue
            valori = {"Interfaccia": iface, "Categoria": "interfaccia (netplan)", "Origine": vol}
            dhcp4 = (_scalare(cfg.get("dhcp4")) or "").strip().lower()
            dhcp6 = (_scalare(cfg.get("dhcp6")) or "").strip().lower()
            indirizzi = _as_list(cfg.get("addresses"))
            if indirizzi:
                valori["Indirizzo IP"] = ", ".join(indirizzi)
            gw = _scalare(cfg.get("gateway4")) or _scalare(cfg.get("gateway6"))
            if gw:
                valori["Gateway"] = gw
            ns = cfg.get("nameservers")
            if isinstance(ns, dict):
                dns = _as_list(ns.get("addresses"))
                if dns:
                    valori["Server DNS"] = ", ".join(dns)
            if dhcp4 == "true" or dhcp6 == "true":
                valori["Metodo"] = "dhcp"
            elif indirizzi:
                valori["Metodo"] = "statico"
            out.append(valori)
    return out


# ---------------------------------------------------------------------------
# hosts e resolv.conf
# ---------------------------------------------------------------------------
def _hit_hosts(testo: str, vol: str):
    """(valori, numero_riga) per ogni riga non vuota/non commento."""
    out = []
    for n, raw in enumerate(testo.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        campi = s.split()
        valori = {"Categoria": "voce hosts", "Dettaglio": s, "Origine": vol}
        if campi:
            valori["Indirizzo IP"] = campi[0]
        out.append((valori, n))
    return out


def _hit_resolv(testo: str, vol: str):
    """(valori, numero_riga) per resolv.conf. Un numero_riga None indica posizione 'file'
    (caso collegamento simbolico)."""
    righe = [(n, raw.strip()) for n, raw in enumerate(testo.splitlines(), 1) if raw.strip()]
    utili = [s for _, s in righe if not s.startswith("#")]
    riconosciute = any(s.split()[0].lower() in ("nameserver", "search", "domain", "options")
                       for s in utili if s.split())
    if utili and not riconosciute:
        # nessuna direttiva riconosciuta: probabile collegamento a un percorso
        bersaglio = utili[0]
        if "/" in bersaglio or bersaglio.startswith(".."):
            return [({"Categoria": "DNS (resolv.conf)",
                      "Dettaglio": f"collegamento a {bersaglio}", "Origine": vol}, None)]
    out = []
    for n, s in righe:
        if s.startswith("#"):
            continue
        campi = s.split()
        if not campi:
            continue
        direttiva = campi[0].lower()
        if direttiva == "nameserver":
            valori = {"Categoria": "DNS (resolv.conf)", "Dettaglio": s, "Origine": vol}
            if len(campi) > 1:
                valori["Server DNS"] = campi[1]
            out.append((valori, n))
        elif direttiva in ("search", "domain"):
            out.append(({"Categoria": "DNS (resolv.conf)", "Dettaglio": s, "Origine": vol}, n))
    return out


# ---------------------------------------------------------------------------
# elabora
# ---------------------------------------------------------------------------
def elabora(caso, es, file, args):
    t_os = caso.definisci_tipo(
        "OS Information", "Operating System", CAMPI_OS, parser="rete-sistema",
        descrizione="Identità del sistema: hostname, os-release, versione, ID distribuzione, machine-id. "
                    "Un solo hit riassuntivo")
    t_rete = caso.definisci_tipo(
        "Network Interfaces", "Operating System", CAMPI_RETE, parser="rete-sistema",
        descrizione="Configurazione di rete: interfacce (ifupdown/systemd-networkd/netplan), /etc/hosts, "
                    "resolv.conf. Un hit per informazione")

    osinfo: dict = {}
    os_sid = {"os-release": None, "hostname": None, "machine-id": None, "debian_version": None}

    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        try:
            vol, low, name = _vol(caso, sorgente_id, percorso)
            tipo_logico = _classifica(low, name)
            if tipo_logico is None:
                continue
            contenuto = _leggi(percorso)
            if contenuto is None:
                continue

            # --- OS Information: accumulo, emissione in coda ---
            if tipo_logico == "os-release":
                env = _parse_env(contenuto)
                so = env.get("PRETTY_NAME") or env.get("NAME")
                if so:
                    osinfo["Sistema operativo"] = so
                ver = env.get("VERSION") or env.get("VERSION_ID")
                if ver:
                    osinfo.setdefault("Versione", ver)
                idd = env.get("ID")
                if idd:
                    osinfo["ID distribuzione"] = idd
                os_sid["os-release"] = sorgente_id
                continue
            if tipo_logico == "hostname":
                h = _prima_riga(contenuto)
                if h:
                    osinfo["Hostname"] = h
                os_sid["hostname"] = sorgente_id
                continue
            if tipo_logico == "machine-id":
                m = _prima_riga(contenuto)
                if m:
                    osinfo["Machine ID"] = m
                os_sid["machine-id"] = sorgente_id
                continue
            if tipo_logico == "debian_version":
                dv = _prima_riga(contenuto)
                if dv:
                    osinfo.setdefault("Versione", dv)
                os_sid["debian_version"] = sorgente_id
                continue

            # --- Network Interfaces: emissione immediata ---
            if tipo_logico == "ifupdown":
                for valori, n in _parse_ifupdown(contenuto):
                    valori["Categoria"] = "interfaccia (ifupdown)"
                    valori["Origine"] = vol
                    es.hit(t_rete, valori, sorgente_id, posizione="riga_testo", scostamento=n)
            elif tipo_logico == "systemd":
                es.hit(t_rete, _valori_systemd(contenuto, vol), sorgente_id, posizione="file")
            elif tipo_logico == "netplan":
                for valori in _hit_netplan(contenuto, vol):
                    es.hit(t_rete, valori, sorgente_id, posizione="file")
            elif tipo_logico == "hosts":
                for valori, n in _hit_hosts(contenuto, vol):
                    es.hit(t_rete, valori, sorgente_id, posizione="riga_testo", scostamento=n)
            elif tipo_logico == "resolv":
                for valori, n in _hit_resolv(contenuto, vol):
                    if n is None:
                        es.hit(t_rete, valori, sorgente_id, posizione="file")
                    else:
                        es.hit(t_rete, valori, sorgente_id, posizione="riga_testo", scostamento=n)
        except Exception as e:                           # un file illeggibile non ferma gli altri
            es.errore("file di rete/sistema illeggibile", sorgente_id=sorgente_id,
                      dove=percorso.name, eccezione=e)

    # --- un unico hit OS Information, in coda ---
    if osinfo:
        sid = next((os_sid[k] for k in ("os-release", "hostname", "machine-id", "debian_version")
                    if os_sid[k] is not None), None)
        if sid is not None:
            es.hit(t_os, osinfo, sid, posizione="file")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
