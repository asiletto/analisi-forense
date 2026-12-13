# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei log binari degli accessi Linux (var/log/wtmp[.N], var/log/btmp[.N],
var/run/utmp, run/utmp, var/log/lastlog).

    uv run accessi.py --caso CASO --ingresso CASO/estratti/P1 [--copia-shadow N]

Un hit per record. Due formati binari (little-endian), scelti dal nome del file:

  A) struct "utmp" per utmp, wtmp e btmp. ATTENZIONE: la struct NON ha dimensione fissa
     tra architetture. Su x86-64 (e a 32 bit) il record è di 384 byte con ut_session int32
     e ut_tv a due int32 (tv_sec a offset 340), per compatibilità storica del formato wtmp.
     Su aarch64 e altre ABI LP64 "non-compat" il record è di 400 byte, con ut_session long
     (8 byte) e struct timeval nativa (tv_sec a offset 344). Il parser RILEVA il layout dai
     byte del file (vedi _rileva_utmp): tutto fino a ut_host/ut_exit coincide, cambiano solo
     gli offset di tv_sec/tv_usec e ut_addr_v6. Campi usati: ut_type, ut_pid, ut_line
     (terminale), ut_user (utente), ut_host (host remoto), tv_sec/tv_usec (istante) e
     ut_addr_v6 (IP: IPv4 se solo i primi 4 byte sono non-zero, altrimenti IPv6). I record
     EMPTY (ut_type==0) sono saltati; una coda non allineata viene ignorata con un avviso.
     wtmp/utmp danno accessi "riusciti"; btmp dà "tentativi falliti".

  B) struct "lastlog" (292 byte a record) per il file di nome "lastlog". L'indice del
     record nella tabella è lo UID; si emette un hit solo per gli slot con ll_time>0
     (gli altri sono UID mai loggati). Campi: ll_time (istante), ll_line, ll_host.

Date: tutte in UTC. Per utmp l'istante è tv_sec (epoch Unix) più tv_usec microsecondi;
per lastlog è ll_time (epoch Unix). Nessun fuso: nessun campo è in ora locale.

Tipo prodotto: "Accessi al sistema" (gruppo "Operating System").

Limiti: non vengono letti faillog/tallylog né i contatori di pam_tally/pam_faillock
(formati diversi, non gestiti). La decodifica di ut_addr_v6 come IPv6 è "best effort"
(inet_ntop sui 16 byte); se fallisce si riporta l'esadecimale grezzo. Un file troncato o
con coda non multipla della dimensione del record viene letto fin dove la struttura regge.
"""
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.1"

DIM_LASTLOG = 292
# layout utmp noti: dimensione record -> offset di tv_sec. Si prova prima il 400 (LP64),
# poi il 384 (compat32); la scelta la fa _rileva_utmp in base ai byte reali.
_LAYOUT_UTMP = ((400, 344), (384, 340))

# ut_type -> nome leggibile
_TIPO_UTMP = {
    0: "EMPTY",
    1: "RUN_LVL",
    2: "BOOT_TIME (avvio)",
    3: "NEW_TIME",
    4: "OLD_TIME",
    5: "INIT_PROCESS",
    6: "LOGIN_PROCESS",
    7: "USER_PROCESS (login)",
    8: "DEAD_PROCESS (logout)",
    9: "ACCOUNTING",
}

UTC = " - UTC (yyyy-mm-dd)"

CAMPI = [
    Campo("Tipo evento", "testo"),                                   # per primi i campi che identificano l'hit
    Campo("User Name", "testo", ruolo="utente"),
    Campo("UID", "intero", descrizione="solo lastlog: indice del record = UID"),
    Campo("Terminale", "testo", descrizione="ut_line / ll_line (tty)"),
    Campo("Host remoto", "testo", ruolo="host"),
    Campo("Indirizzo IP", "testo", ruolo="ip", descrizione="da ut_addr_v6 (IPv4/IPv6)"),
    Campo("PID", "intero"),
    Campo("Esito", "testo", descrizione="riuscito (utmp/wtmp) / fallito (btmp)"),
    Campo("Data/ora" + UTC, "data", ruolo="data_evento"),
]


def _stringa(raw: bytes) -> str:
    """bytes di un campo stringa -> str: taglia al primo NUL, decodifica, .strip()."""
    fine = raw.find(b"\x00")
    if fine >= 0:
        raw = raw[:fine]
    return raw.decode("utf-8", errors="replace").strip()


def _indirizzo_ip(raw16: bytes) -> str | None:
    """ut_addr_v6 (16 byte) -> IPv4 puntato (se solo i primi 4 non-zero), IPv6, o None."""
    if len(raw16) < 16:
        raw16 = raw16.ljust(16, b"\x00")
    if raw16 == b"\x00" * 16:
        return None
    if raw16[4:16] == b"\x00" * 12:
        return socket.inet_ntop(socket.AF_INET, raw16[:4])
    try:
        return socket.inet_ntop(socket.AF_INET6, raw16)
    except (OSError, ValueError):
        return raw16.hex()


def _classifica(nome: str) -> tuple[str, str | None, bool]:
    """Dal nome del file: (formato, esito, is_btmp).

    formato = 'lastlog' oppure 'utmp'; esito = 'riuscito' | 'fallito' | None.
    """
    base = nome.lower()
    if base == "lastlog":
        return "lastlog", None, False
    if base.startswith("btmp"):
        return "utmp", "fallito", True
    return "utmp", "riuscito", False


def _rileva_utmp(dati: bytes) -> tuple[int, int]:
    """Rileva (dimensione_record, offset_tv_sec) dai byte: prova i layout noti e sceglie
    quello che dà più record plausibili (ut_type 0..9 e, se non EMPTY, tv_sec in [2000..2100])."""
    migliore = _LAYOUT_UTMP[0]
    punteggio_migliore = None
    for dim, otv in _LAYOUT_UTMP:
        if len(dati) < dim:
            continue
        n = len(dati) // dim
        punti = 2 if len(dati) % dim == 0 else 0         # bonus se divide esatto
        for i in range(min(n, 16)):
            r = dati[i * dim:(i + 1) * dim]
            t = struct.unpack_from("<i", r, 0)[0]
            if not 0 <= t <= 9:
                punti -= 2
                continue
            if t == 0:                                   # EMPTY: plausibile, non discrimina
                punti += 1
                continue
            tv = struct.unpack_from("<I", r, otv)[0]
            punti += 3 if 946684800 <= tv <= 4102444800 else -3
        if punteggio_migliore is None or punti > punteggio_migliore:
            punteggio_migliore = punti
            migliore = (dim, otv)
    return migliore


def _record_utmp(raw: bytes, is_btmp: bool, dim: int, otv: int) -> dict | None:
    """Valori dell'hit per un record utmp. None se EMPTY (da saltare).

    dim = dimensione del record (384 o 400); otv = offset di tv_sec per quel layout."""
    ut_type = struct.unpack_from("<i", raw, 0)[0]
    if ut_type == 0:                                     # EMPTY: da saltare
        return None
    ut_pid = struct.unpack_from("<i", raw, 4)[0]
    ut_line = _stringa(raw[8:40])
    ut_user = _stringa(raw[44:76])
    ut_host = _stringa(raw[76:332])
    passo = 8 if dim == 400 else 4                        # larghezza di tv_sec/tv_usec nel layout
    tv_sec = struct.unpack_from("<I", raw, otv)[0]
    tv_usec = struct.unpack_from("<I", raw, otv + passo)[0]
    off_addr = otv + 2 * passo
    ip = _indirizzo_ip(raw[off_addr:off_addr + 16])

    if is_btmp:
        tipo_evento = "tentativo di accesso fallito"
    else:
        tipo_evento = _TIPO_UTMP.get(ut_type, f"tipo {ut_type}")

    valori: dict = {"Tipo evento": tipo_evento}
    if ut_user:
        valori["User Name"] = ut_user
    if ut_line:
        valori["Terminale"] = ut_line
    if ut_host:
        valori["Host remoto"] = ut_host
    if ip:
        valori["Indirizzo IP"] = ip
    if ut_pid > 0:
        valori["PID"] = ut_pid
    valori["Esito"] = "fallito" if is_btmp else "riuscito"
    ist = tempo.da_epoch_us(tv_sec * 1_000_000 + tv_usec)
    if ist is not None:
        valori["Data/ora" + UTC] = ist
    return valori


def _record_lastlog(raw: bytes, uid: int) -> dict | None:
    """Valori dell'hit per un record lastlog (292 byte). None se slot mai usato (ll_time==0)."""
    ll_time = struct.unpack_from("<I", raw, 0)[0]
    if ll_time <= 0:
        return None
    ll_line = _stringa(raw[4:36])
    ll_host = _stringa(raw[36:292])
    valori: dict = {"Tipo evento": "ultimo accesso (lastlog)", "UID": uid}
    if ll_line:
        valori["Terminale"] = ll_line
    if ll_host:
        valori["Host remoto"] = ll_host
    ist = tempo.da_epoch(ll_time)
    if ist is not None:
        valori["Data/ora" + UTC] = ist
    return valori


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo(
        "Accessi al sistema", "Operating System", CAMPI, parser="accessi-linux",
        descrizione="Accessi e sessioni dai log binari utmp/wtmp/btmp/lastlog: un hit per record")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        # nome robusto: prima dalla sorgente (percorso sul volume), poi dal file su disco
        nome = percorso.name
        try:
            info = caso.info_sorgente(sorgente_id)
            perc = info["percorso"] if info is not None else None
            if perc:
                nome = perc.replace("\\", "/").rstrip("/").split("/")[-1] or nome
        except Exception:
            pass
        formato, _esito, is_btmp = _classifica(nome)
        try:
            dati = percorso.read_bytes()
        except Exception as e:
            es.errore("file degli accessi illeggibile", sorgente_id=sorgente_id,
                      dove=percorso.name, eccezione=e)
            continue
        if formato == "lastlog":
            dim_record, otv = DIM_LASTLOG, 0
        else:
            dim_record, otv = _rileva_utmp(dati)
        n_record = len(dati) // dim_record
        resto = len(dati) % dim_record
        if resto:
            es.avviso(f"coda di {resto} byte non multipla della dimensione del record "
                      f"({dim_record}): ignorata", sorgente_id=sorgente_id, dove=nome)
        for i in range(n_record):
            off = i * dim_record
            raw = dati[off:off + dim_record]
            try:
                if formato == "lastlog":
                    valori = _record_lastlog(raw, i)
                else:
                    valori = _record_utmp(raw, is_btmp, dim_record, otv)
                if valori is None:                       # EMPTY o slot mai usato
                    continue
                es.hit(tipo, valori, sorgente_id, posizione="offset_file", scostamento=off)
            except Exception as e:
                es.errore("record illeggibile", sorgente_id=sorgente_id,
                          dove=f"record {i} offset {off}", eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
