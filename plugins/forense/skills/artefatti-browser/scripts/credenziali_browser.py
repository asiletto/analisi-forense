# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["pycryptodome>=3.20", "regipy>=6"]
# ///
"""Credenziali salvate nei browser Chromium (Chrome/Edge): password e, quando possibile, decifratura.

    uv run credenziali_browser.py --caso CASO --ingresso CASO/estratti/P3 [--password SEGRETO] [--hash-nt NTLM]

Legge "Login Data" e "Login Data For Account" (SQLite, ammessi all'estrazione: sono database)
e produce un hit per credenziale salvata. La PASSWORD è un campo SENSIBILE: viene salvata solo
se decifrata, e MAI compare in questo repository (le prove usano credenziali sintetiche).

CATENA DI DECIFRATURA (DPAPI di Windows, pura Python con pycryptodome): sta nel modulo di
supporto lib/dpapi.py, condiviso con sqlite_browser.py (che decifra i cookie). In breve:
  v10/v11: "Local State" -> os_crypt.encrypted_key (blob DPAPI dell'utente) protegge la chiave
    AES del browser; decifrate le master key, ogni password_value è prefisso + nonce(12) +
    testo + tag(16) in AES-256-GCM.
  v20/App-Bound: os_crypt.app_bound_encrypted_key (prefisso "APPB") è protetta a più livelli
    (bootkey del SYSTEM, chiave LSA e DPAPI_SYSTEM dal SECURITY, master key di sistema e
    dell'utente, chiavi KSP); il GCM finale dà la chiave del browser. Dettaglio completo nella
    docstring di lib/dpapi.py.

Per le master key dell'utente serve il suo segreto: la password di logon (--password,
derivazione SHA1) o il suo hash NT (--hash-nt, oppure ricavato dal SAM+SYSTEM, che per una
password cambiata normalmente è equivalente).

Local State, le master key DPAPI (utente e di sistema) e i file SystemKeys NON sono di un
tipo ammesso da immagine.classifica, quindi non sono in estratti/: si leggono IN FLUSSO
dall'immagine (icat in memoria), oppure, se presenti accanto ai file d'ingresso (prova
sintetica), dal disco. Se il materiale non c'è (o il segreto dell'utente è ignoto) le v20
restano non decifrabili: si dichiara e si conta, con il motivo.

Tipi prodotti (nomi dello strumento di riferimento): "Chrome Logins", "Edge Logins" (gruppo Web Related) e, per le
credenziali decifrate, "Passwords and Tokens" (gruppo Refined Results).

Date in ora locale nella fonte: nessuna (tutte WebKit UTC).
Limiti: niente carving; la v20 richiede SECURITY+SYSTEM ausiliari, il segreto dell'utente e i file
SystemKeys: senza questi (o con una password di logon ignota) resta non decifrabile e viene dichiarata.
Credential Manager e Vault non sono trattati qui.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo      # noqa: E402

import dpapi                  # noqa: E402  la catena di decifratura (modulo di supporto in lib/)

# Re-esportazione per le prove e per gli script di sviluppo, che usano credenziali_browser.X:
# il codice sta in lib/dpapi.py (contratto: un modulo usato da più parser sta in lib/).
from dpapi import (                                # noqa: F401
    bootkey_da_system, hashed_bootkey, hash_nt_utente, dpapi_system_da_security,
    MasterKey, decifra_blob_dpapi, decifra_aes_gcm, chiave_browser_v20,
    carica_local_state, carica_masterkeys, carica_masterkeys_sistema, sblocca_masterkeys,
    sblocca_masterkeys_sistema, carica_chiavi_ksp, prepara_v20_sistema, chiave_aes_da_local_state,
    ricava_segreti, contenuto_sul_volume, base_user_data_volume,
    _estratto, _hash_nt_da_sam, _leggi_dall_immagine, _cartella_user_data, _valore, _valore_default,
    _decifra_segreto_lsa, _sha256_iterato, _sembra_guid, _sid_da_protect, _guid_bytes_a_stringa,
    _kdf_masterkey, _AQWERTY, _ANUM, _NTPASSWORD, _PERM_BOOTKEY, _HASH, _HASH_BLOCK, _CIPHER,
    _MAGICA_BLOB_DPAPI, _ENTROPY_KSP, _CHIAVE_V20_1, _CHIAVE_V20_2, _XOR_V20_3, _XOR_V20_4,
)

VERSIONE = "2.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"


# ============================================================ campi

def campi_logins():
    return [Campo("URL", "testo", ruolo="url"),
            Campo("User Name", "testo", ruolo="utente"),
            Campo("Password", "testo", ruolo="testo", descrizione="SENSIBILE: salvata solo se decifrata"),
            Campo("Created" + UTC, "data", ruolo="data_creazione"),
            Campo("Last Login" + UTC, "data", ruolo="data_accesso"),
            Campo("Modified" + UTC, "data", ruolo="data_modifica"),
            Campo("Signon Realm", "testo", ruolo="host", descrizione="campo nostro"),
            Campo("Times Used", "intero", ruolo="conteggio", descrizione="campo nostro"),
            Campo("Archivio", "testo", in_impronta=False, descrizione="locale (Login Data) o account (Login Data For Account) (campo nostro)"),
            Campo("Cifratura", "testo", descrizione="prefisso del valore cifrato: v10/v11, v20 (App-Bound), DPAPI (campo nostro)"),
            Campo("Stato decifratura", "testo", in_impronta=False, descrizione="esito: decifrata / non decifrabile e perché (campo nostro)")]


def campi_passwords_tokens():
    return [Campo("User Name", "testo", ruolo="utente"),
            Campo("Password/Token", "testo", ruolo="testo", descrizione="SENSIBILE"),
            Campo("Service", "testo", ruolo="url"),
            Campo("Artifact", "testo"),
            Campo("Artifact ID", "testo", in_impronta=False)]


# ============================================================ elabora

def browser_del_percorso(percorso: Path) -> str:
    p = str(percorso).replace("\\", "/").lower()
    return "Edge" if ("/microsoft/edge/" in p or "/edge/user data/" in p) else "Chrome"


def leggi_logins(percorso: Path):
    con = casodb.apri_sqlite_sola_lettura(percorso, immutabile=True)
    try:
        cols = {r[1] for r in con.execute("PRAGMA table_info('logins')")}
        extra = {c: c for c in ("date_created", "date_last_used", "date_password_modified", "times_used") if c in cols}
        sel = ("origin_url, username_value, password_value, signon_realm, blacklisted_by_user, "
               + ", ".join(extra.values() or ["0"]))
        for r in con.execute(f"SELECT rowid AS rid, {sel} FROM logins"):
            yield dict(r), extra
    finally:
        con.close()


def elabora(caso, es, file, args):
    login_files = [p for p in file if p.name in ("Login Data", "Login Data For Account")]
    if not login_files:
        es.nota = "nessun Login Data trovato"
        return
    segreti, sid_utente, hash_nt_hex = dpapi.ricava_segreti(caso, args, es)
    if not sid_utente:
        sid_utente = dpapi._sid_da_protect(caso)
    if hash_nt_hex:
        es.avviso(f"hash NT dell'utente (RID {args.rid}) ricavato dal SAM: {len(hash_nt_hex)//2} byte "
                  "(usabile per le master key utente; il valore non viene salvato)", dove="SAM")

    riepilogo = {"salvate": 0, "decifrate": 0, "v20": 0, "v20_decifrate": 0, "v10_v11": 0, "dpapi": 0, "non_decifrabili": 0}
    tipi: dict[str, object] = {}
    tipo_pt = None
    v20_sistema = None            # (master key di sistema, chiavi KSP, nota): caricato una volta sola
    etichette: list[tuple[int, str]] = []        # (hit_id, nota): applicate dopo es.scrivi (vincolo FK)
    da_token: list[tuple[int, int, str, str, str, str]] = []   # (login_hit_id, sid, user, password, url, nome_tipo)

    # raggruppa i file per profilo (browser + User Data) per caricare Local State/master key una volta
    for percorso in login_files:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        browser = browser_del_percorso(percorso)
        archivio = "account" if percorso.name.endswith("For Account") else "locale"
        try:
            ls = dpapi.carica_local_state(percorso, caso, es, sid)
            mkeys = dpapi.carica_masterkeys(percorso, caso, es, sid, sid_utente)
            if not sid_utente and ls:
                sid_utente = _sid_da_master(mkeys)
            esito_sblocco = dpapi.sblocca_masterkeys(mkeys, sid_utente, segreti, es) if mkeys else None
            chiave_aes, stato_v20 = dpapi.chiave_aes_da_local_state(ls, mkeys, es) if ls else (None, "Local State assente")
            chiave_v20 = None
            if ls and (ls.get("os_crypt") or {}).get("app_bound_encrypted_key"):
                if v20_sistema is None:                     # materiale di sistema: una volta per elaborazione
                    v20_sistema = dpapi.prepara_v20_sistema(caso, es, percorso)
                mks_sistema, chiavi_ksp, nota_sistema = v20_sistema
                if mks_sistema:
                    chiave_v20, stato_v20 = dpapi.chiave_browser_v20(ls, mks_sistema, mkeys, chiavi_ksp)
                else:
                    stato_v20 = nota_sistema
        except Exception as e:
            es.errore("preparazione della decifratura non riuscita", sorgente_id=sid, dove=percorso.name, eccezione=e)
            ls, mkeys, chiave_aes, chiave_v20, stato_v20, esito_sblocco = None, {}, None, None, "errore", None

        nome_tipo = f"{browser} Logins"
        if nome_tipo not in tipi:
            tipi[nome_tipo] = caso.definisci_tipo(nome_tipo, "Web Related", campi_logins(), parser="credenziali-browser",
                                                  descrizione=f"{browser}: credenziali salvate (password decifrata solo se possibile)")
        try:
            righe = list(leggi_logins(percorso))
        except Exception as e:
            es.errore("Login Data illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue

        for r, extra in righe:
            riepilogo["salvate"] += 1
            pv = bytes(r["password_value"]) if r["password_value"] else b""
            prefisso = _prefisso(pv)
            password = None
            stato = "nessun valore cifrato"
            if prefisso in ("v10", "v11"):
                riepilogo["v10_v11"] += 1
                if chiave_aes:
                    grezzo = dpapi.decifra_aes_gcm(chiave_aes, pv)
                    password = grezzo.decode("utf-8", "replace") if grezzo is not None else None
                    stato = "decifrata" if password is not None else "chiave AES presente ma decifratura fallita"
                else:
                    stato = ("chiave AES non disponibile: " + (esito_sblocco or "master key utente non sbloccata (segreto ignoto)"))
            elif prefisso == "v20":
                riepilogo["v20"] += 1
                if chiave_v20:
                    grezzo = dpapi.decifra_aes_gcm(chiave_v20, pv)
                    password = grezzo.decode("utf-8", "replace") if grezzo is not None else None
                    if password is not None:
                        riepilogo["v20_decifrate"] += 1
                        stato = "decifrata (v20/App-Bound)"
                    else:
                        stato = "chiave v20 presente ma decifratura del valore fallita"
                else:
                    stato = "v20/App-Bound non decifrabile: " + stato_v20
            elif prefisso == "DPAPI":
                riepilogo["dpapi"] += 1
                dec = dpapi.decifra_blob_dpapi(pv[5:] if pv[:5] == b"DPAPI" else pv, mkeys) if mkeys else None
                password = dec.decode("utf-8", "replace") if dec else None
                stato = "decifrata (blob DPAPI)" if password is not None else "blob DPAPI: master key utente non sbloccata"
            elif pv:
                stato = "formato cifrato non riconosciuto"

            if password is not None:
                riepilogo["decifrate"] += 1
            elif pv:
                riepilogo["non_decifrabili"] += 1

            valori = {
                "URL": r["origin_url"], "User Name": r["username_value"],
                "Password": password if password is not None else None,
                "Signon Realm": r["signon_realm"], "Cifratura": prefisso, "Archivio": archivio,
                "Stato decifratura": stato,
                "Created" + UTC: tempo.da_webkit(r.get("date_created")),
                "Last Login" + UTC: tempo.da_webkit(r.get("date_last_used")),
                "Modified" + UTC: tempo.da_webkit(r.get("date_password_modified")),
                "Times Used": r.get("times_used"),
            }
            hit_id = es.hit(tipi[nome_tipo], valori, sid, posizione="tabella_riga",
                            valore_posizione=f"logins(rowid: {r['rid']})", scostamento=r["rid"])
            if password is not None:
                etichette.append((hit_id, "password decifrata"))
                da_token.append((hit_id, sid, r["username_value"] or "", password, r["origin_url"] or "", nome_tipo))

    # gli hit derivati e le etichette si creano dopo aver scritto gli hit principali (vincolo FK su hit_id)
    es.scrivi()
    for login_hit_id, sid_t, user, password, url, nome_tipo in da_token:
        if tipo_pt is None:
            tipo_pt = caso.definisci_tipo("Passwords and Tokens", "Refined Results", campi_passwords_tokens(),
                                          parser="credenziali-browser", descrizione="credenziali decifrate")
        pt_id = es.hit(tipo_pt, {"User Name": user, "Password/Token": password, "Service": url,
                                 "Artifact": nome_tipo, "Artifact ID": str(login_hit_id)},
                       sid_t, meccanismo="derivato", origine_hit_id=login_hit_id)
        etichette.append((pt_id, "credenziale decifrata"))
    es.scrivi()
    for hid, nota in etichette:
        caso.etichetta("sensibile", hit_id=hid, nota=nota)

    es.nota = (f"password salvate: {riepilogo['salvate']}; decifrate: {riepilogo['decifrate']}; "
               f"v10/v11: {riepilogo['v10_v11']}; v20/App-Bound: {riepilogo['v20']} "
               f"(di cui decifrate: {riepilogo['v20_decifrate']}); "
               f"blob DPAPI: {riepilogo['dpapi']}; non decifrate: {riepilogo['non_decifrabili']}")


def _prefisso(pv: bytes) -> str | None:
    if not pv:
        return None
    if pv[:3] in (b"v10", b"v11", b"v20"):
        return pv[:3].decode("ascii")
    if pv[:5] == b"DPAPI" or pv[:4] == b"\x01\x00\x00\x00":
        return "DPAPI"
    return "altro"


def _sid_da_master(mkeys):
    return None          # il SID non è nel file della master key: --sid,Protect/<SID> del caso o _sid_da_protect


def aggiungi(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--password", default=None, help="password di logon dell'utente (per sbloccare la DPAPI); mai scritta nei file")
    ap.add_argument("--hash-nt", default=None, help="hash NT dell'utente in esadecimale (alternativo a --password)")
    ap.add_argument("--sid", default=None, help="SID dell'utente (per la derivazione DPAPI); di norma dal caso")
    ap.add_argument("--rid", type=int, default=1000, help="RID dell'utente nel SAM (predefinito 1000)")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE, aggiungi_argomenti=aggiungi))
