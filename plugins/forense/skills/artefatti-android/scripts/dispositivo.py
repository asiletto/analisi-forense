# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle informazioni di dispositivo, account e impostazioni di un telefono Android.

    uv run dispositivo.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (cartella con struttura `data/...`, partizione /data):
- `data/system_ce/<utente>/accounts_ce.db` e `data/system_de/<utente>/accounts_de.db`: tabella `accounts`.
  Si leggono SOLO nome e tipo dell'account (e, in accounts_ce, l'istante dell'ultimo inserimento delle
  credenziali). Le colonne `password`, i token (`authtokens`) e gli `extras` NON si selezionano mai.
- `build.prop` (di norma sta nella partizione /system, quindi c'è solo se l'acquisizione la include): versione di
  Android, produttore, modello, patch di sicurezza, impronta della build, data di compilazione.
- `data/system/users/<utente>/settings_{global,secure,system}.xml` (testo o ABX): solo le impostazioni di una
  lista bianca (nome del dispositivo, ADB, opzioni sviluppatore, installazione da origini sconosciute,
  servizi di accessibilità, ...). Mai le altre: possono contenere token.

Tipi prodotti:
- "User Accounts" (gruppo "Refined Results", nome dello strumento di riferimento): un hit per account.
  Gli account sono account di servizio, non persone.
- "Operating System Information" (gruppo "Operating System"): un hit per build.prop.
- "Impostazioni Android" (nostro): un hit per impostazione in lista bianca.

Date: millisecondi dall'epoca (account) e secondi (ro.build.date.utc), UTC. Nessuna in ora locale.

Limiti: non si leggono account della Samsung/OEM salvati altrove; gli account di un profilo di lavoro stanno
nella cartella dell'utente corrispondente (campo "Utente Android"). Le impostazioni sono la lista bianca sopra.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
from casodb import Campo  # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_ACCOUNT = [
    Campo("Service Name", "testo", descrizione="tipo di account (es. com.google, com.whatsapp)"),
    Campo("User Name", "testo", ruolo="utente", descrizione="nome dell'account (di solito un indirizzo e-mail)"),
    Campo("Ultimo inserimento credenziali" + UTC, "data", ruolo="data_evento",
          descrizione="last_password_entry_time_millis_epoch (accounts_ce): solo l'istante, mai la password"),
    Campo("Utente Android", "testo", descrizione="numero dell'utente del telefono (0 = proprietario)"),
    Campo("Artifact", "testo", descrizione="database di origine"),
]

CAMPI_OS = [
    Campo("Operating System", "testo"),
    Campo("Version Number", "testo", descrizione="ro.build.version.release"),
    Campo("Build Number", "testo", descrizione="ro.build.display.id"),
    Campo("Produttore", "testo"), Campo("Marca", "testo"), Campo("Modello", "testo"), Campo("Dispositivo", "testo"),
    Campo("Livello API", "testo", descrizione="ro.build.version.sdk"),
    Campo("Patch di sicurezza", "testo"),
    Campo("Impronta della build", "testo", descrizione="ro.build.fingerprint"),
    Campo("Tipo di build", "testo", descrizione="user / userdebug / eng"),
    Campo("Data di compilazione" + UTC, "data", ruolo="data_creazione"),
    Campo("File di origine", "testo"),
]

CAMPI_IMPOSTAZIONI = [
    Campo("Nome", "testo"), Campo("Valore", "testo"),
    Campo("Ambito", "testo", descrizione="global / secure / system"),
    Campo("Pacchetto", "testo", descrizione="app che ha scritto l'impostazione per ultima"),
    Campo("Utente Android", "testo"),
]

# impostazioni lette: solo queste (le altre possono contenere segreti o rumore)
IMPOSTAZIONI_AMMESSE = {
    "device_name", "bluetooth_name", "adb_enabled", "development_settings_enabled", "install_non_market_apps",
    "auto_time", "auto_time_zone", "airplane_mode_on", "bluetooth_address", "android_id", "location_mode",
    "location_providers_allowed", "enabled_accessibility_services", "enabled_notification_listeners",
    "default_input_method", "sms_default_application", "dialer_default_application", "mock_location",
    "usb_mass_storage_enabled", "wifi_on", "bluetooth_on", "verifier_verify_adb_installs", "package_verifier_enable",
    "lock_screen_lock_after_timeout", "stay_on_while_plugged_in", "user_setup_complete",
}
_PROP = {
    "Version Number": ("ro.build.version.release", "ro.system.build.version.release"),
    "Build Number": ("ro.build.display.id", "ro.system.build.id", "ro.build.id"),
    "Produttore": ("ro.product.manufacturer", "ro.product.system.manufacturer"),
    "Marca": ("ro.product.brand", "ro.product.system.brand"),
    "Modello": ("ro.product.model", "ro.product.system.model"),
    "Dispositivo": ("ro.product.device", "ro.product.system.device"),
    "Livello API": ("ro.build.version.sdk", "ro.system.build.version.sdk"),
    "Patch di sicurezza": ("ro.build.version.security_patch",),
    "Impronta della build": ("ro.build.fingerprint", "ro.system.build.fingerprint"),
    "Tipo di build": ("ro.build.type", "ro.system.build.type"),
}
_RE_UTENTE = re.compile(r"(?:system_ce|system_de|users)/(\d+)/")


def _utente(percorso: Path):
    m = _RE_UTENTE.search("/".join(percorso.parts))
    return m.group(1) if m else None


def _account(db, es, sid, tipo, percorso):
    n = 0
    for r in db.leggi("accounts", ["_id", "name", "type", "last_password_entry_time_millis_epoch"], ordine="_id"):
        valori = {
            "Service Name": r["type"], "User Name": r["name"],
            "Ultimo inserimento credenziali" + UTC: android.ms(r["last_password_entry_time_millis_epoch"]),
            "Utente Android": _utente(percorso), "Artifact": percorso.name,
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"accounts(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    return n


def _build_prop(percorso, es, sid, tipo):
    prop = {}
    for riga in percorso.read_text(encoding="utf-8", errors="replace").splitlines():
        riga = riga.strip()
        if not riga or riga.startswith("#") or "=" not in riga:
            continue
        k, _, v = riga.partition("=")
        prop.setdefault(k.strip(), v.strip())
    if not prop:
        es.avviso("build.prop senza proprietà", sorgente_id=sid, dove=percorso.name)
        return 0
    valori = {"Operating System": "Android", "File di origine": percorso.name}
    for campo, chiavi in _PROP.items():
        valori[campo] = next((prop[k] for k in chiavi if k in prop), None)
    valori["Data di compilazione" + UTC] = android.secondi(prop.get("ro.build.date.utc"))
    es.hit(tipo, valori, sid, posizione="file")
    return 1


def _impostazioni(percorso, es, sid, tipo):
    radice = android.leggi_xml(percorso)
    ambito = percorso.stem.replace("settings_", "")
    n = 0
    for s in radice.iter("setting"):
        nome = s.get("name")
        if nome not in IMPOSTAZIONI_AMMESSE:
            continue
        valore = s.get("value")
        valori = {
            "Nome": nome, "Valore": valore[:500] if valore else valore, "Ambito": ambito,
            "Pacchetto": s.get("package"), "Utente Android": _utente(percorso),
        }
        es.hit(tipo, valori, sid, posizione="file", valore_posizione=nome)
        n += 1
    return n


def elabora(caso, es, file, args):
    t_acc = caso.definisci_tipo("User Accounts", "Refined Results", CAMPI_ACCOUNT, parser="dispositivo-android",
                                descrizione="Account del telefono (solo nome e tipo, mai credenziali)")
    t_os = caso.definisci_tipo("Operating System Information", "Operating System", CAMPI_OS,
                               parser="dispositivo-android", descrizione="Versione e modello da build.prop")
    t_imp = caso.definisci_tipo("Impostazioni Android", "Nostri", CAMPI_IMPOSTAZIONI, parser="dispositivo-android",
                                descrizione="Impostazioni di sistema in lista bianca")
    for percorso in file:
        nome = percorso.name.lower()
        if nome in ("accounts_ce.db", "accounts_de.db"):
            modo = "account"
        elif nome == "build.prop":
            modo = "prop"
        elif re.fullmatch(r"settings_(global|secure|system)\.xml", nome):
            modo = "impostazioni"
        else:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            if modo == "account":
                with android.Database(percorso, caso, es, sid) as db:
                    _account(db, es, sid, t_acc, percorso)
            elif modo == "prop":
                _build_prop(percorso, es, sid, t_os)
            else:
                _impostazioni(percorso, es, sid, t_imp)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
