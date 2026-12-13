# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle reti Wi-Fi conosciute e dei dispositivi Bluetooth di un telefono Android.

    uv run connettivita.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (cartella con struttura `data/...`, partizione /data):
- `data/misc/apexdata/com.android.wifi/WifiConfigStore.xml` (Android 11 e successivi) o
  `data/misc/wifi/WifiConfigStore.xml` (versioni precedenti), testo o ABX: un hit per rete salvata
  (`<Network>`/`<WifiConfiguration>`): SSID, sicurezza, rete nascosta, connessa almeno una volta, connessione
  automatica, app che l'ha creata, MAC del gateway, MAC randomizzato. La chiave (`PreSharedKey`, `WEPKeys`) e
  le credenziali EAP NON si leggono né si salvano mai: il parser non apre quei nodi.
  Il file `WifiConfigStoreSoftAp.xml` (hotspot del telefono) non è in ingresso: contiene la passphrase.
- `data/misc/bluedroid/bt_config.conf` (file INI di Bluedroid): adattatore locale e dispositivi associati
  (nome, MAC, classe, tipo, produttore, data dell'ultima voce). Le chiavi di legame (`LinkKey`, `LE_KEY_*`,
  `PinLength`, `Service`...) NON si leggono: la lista delle chiavi ammesse è fissa.

Tipi prodotti:
- "Network Profiles" (gruppo "Operating System", nome dello strumento di riferimento): un hit per rete Wi-Fi.
- "Dispositivi Bluetooth Android" (nostro): un hit per dispositivo (e uno per l'adattatore locale).

Date: `Timestamp` di bt_config.conf in secondi dall'epoca (UTC). `TimeCreated` e `CreationTime` (Wi-Fi vecchio) sono
testo senza fuso dichiarato: si riportano come testo, non convertiti. Android 13 non registra l'ultima connessione
nel WifiConfigStore: il campo non c'è.

Limiti: il vecchio `wpa_supplicant.conf` (Android fino al 7) non è letto. Il campo MAC randomizzato è quello che
il telefono presenta a quella rete, non il MAC fisico.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
from casodb import Campo  # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_WIFI = [
    Campo("Network Name (SSID)", "testo", ruolo="dispositivo"),
    Campo("Authentication", "testo", descrizione="tipo di sicurezza (WPA2-PSK, WPA3-SAE, aperta...)"),
    Campo("Rete nascosta", "testo"),
    Campo("Connessa almeno una volta", "testo", descrizione="HasEverConnected"),
    Campo("Connessione automatica", "testo", descrizione="AutoJoinEnabled"),
    Campo("Default Gateway MAC", "testo", ruolo="mac"),
    Campo("MAC randomizzato", "testo", ruolo="mac"),
    Campo("Creata da", "testo", descrizione="app o componente che ha salvato la rete (CreatorName)"),
    Campo("Creazione (testo originale)", "testo", descrizione="CreationTime del formato vecchio, senza fuso: non convertito"),
    Campo("File di origine", "testo", in_impronta=False),
]

CAMPI_BT = [
    Campo("Nome", "testo"),
    Campo("Indirizzo Bluetooth", "testo", ruolo="mac"),
    Campo("Ruolo", "testo", descrizione="Dispositivo associato / Adattatore locale"),
    Campo("Classe del dispositivo", "testo", descrizione="DevClass (valore numerico del Class of Device)"),
    Campo("Tipo", "testo", descrizione="classico / LE / doppio (DevType)"),
    Campo("Produttore (codice)", "testo", descrizione="Manufacturer: codice numerico Bluetooth SIG"),
    Campo("Data ultima voce" + UTC, "data", ruolo="data_evento", descrizione="Timestamp (secondi)"),
    Campo("Creazione configurazione (testo originale)", "testo", descrizione="TimeCreated di [Info], senza fuso"),
]

_SICUREZZA_NOME = {"NONE": "Aperta", "WPA_PSK": "WPA/WPA2-PSK", "WPA_EAP": "WPA-EAP", "SAE": "WPA3-SAE", "OWE": "OWE",
                   "WEP": "WEP", "IEEE8021X": "802.1X", "SUITE_B_192": "WPA3 Enterprise 192 bit"}
_SICUREZZA_NUMERO = {0: "Aperta", 1: "WEP", 2: "WPA/WPA2-PSK", 3: "WPA-EAP", 4: "WPA3-SAE", 5: "WPA3 Enterprise 192 bit",
                     6: "OWE", 7: "WAPI-PSK", 8: "WAPI-CERT", 9: "WPA3 Enterprise"}
_TIPO_BT = {"1": "classico", "2": "LE", "3": "doppio"}
# chiavi Bluetooth lette: tutto il resto (LinkKey, LE_KEY_*, PinLength, Service, Sdp*, ...) non si apre
_CHIAVI_BT = ("Name", "DevClass", "DevType", "Manufacturer", "Timestamp")


def _valore_xml(el, nome):
    """Il valore dell'elemento `nome` dentro `el` (testo o numero) o None. Si chiama solo con nomi non segreti."""
    for f in el.iter():
        if f.get("name") == nome and f.tag != "null":
            return f.text if f.tag == "string" else f.get("value")
    return None


def _primo(nome, *elementi):
    """Il primo valore di `nome` tra gli elementi dati (quelli None si saltano)."""
    for el in elementi:
        if el is not None:
            v = _valore_xml(el, nome)
            if v is not None:
                return v
    return None


def _ssid(valore):
    if valore and len(valore) >= 2 and valore[0] == valore[-1] == '"':
        return valore[1:-1]
    return valore


def _sicurezza(config_key, numero):
    if config_key and '"' in config_key:
        suffisso = config_key.rsplit('"', 1)[-1].strip().replace("-", "_")
        if suffisso:
            return _SICUREZZA_NOME.get(suffisso, suffisso)
    try:
        return _SICUREZZA_NUMERO.get(int(numero), f"codice {numero}") if numero is not None else None
    except ValueError:
        return None


def _si_no_bool(testo):
    return {"true": "sì", "false": "no"}.get(testo)


def _wifi(percorso, es, sid, tipo):
    """Una rete per <Network>; HasEverConnected e AutoJoinEnabled stanno nel <NetworkStatus> fratello di <WifiConfiguration>."""
    radice = android.leggi_xml(percorso)
    n = 0
    for rete in radice.iter("Network"):
        conf = rete.find("WifiConfiguration")
        if conf is None:
            continue
        stato = rete.find("NetworkStatus")
        ssid = _ssid(_valore_xml(conf, "SSID"))
        if not ssid:
            es.avviso("rete senza SSID", sorgente_id=sid, dove=percorso.name)
            continue
        sicurezza = _sicurezza(_valore_xml(conf, "ConfigKey"), _valore_xml(conf, "SecurityType"))
        valori = {
            "Network Name (SSID)": ssid, "Authentication": sicurezza,
            "Rete nascosta": _si_no_bool(_valore_xml(conf, "HiddenSSID")),
            "Connessa almeno una volta": _si_no_bool(_primo("HasEverConnected", stato, conf)),
            "Connessione automatica": _si_no_bool(_primo("AutoJoinEnabled", stato, conf)),
            "Default Gateway MAC": _valore_xml(conf, "DefaultGwMacAddress"),
            "MAC randomizzato": _valore_xml(conf, "RandomizedMacAddress"),
            "Creata da": _valore_xml(conf, "CreatorName"),
            "Creazione (testo originale)": _valore_xml(conf, "CreationTime"),
            "File di origine": percorso.name,
        }
        es.hit(tipo, valori, sid, posizione="file", valore_posizione=f"rete {n + 1}")
        n += 1
    return n


def _bluetooth(percorso, es, sid, tipo):
    sezione = None
    sezioni: dict[str, dict[str, str]] = {}
    ordine: list[str] = []
    for riga in percorso.read_text(encoding="utf-8", errors="replace").splitlines():
        riga = riga.strip()
        if riga.startswith("[") and riga.endswith("]"):
            sezione = riga[1:-1]
            if sezione not in sezioni:
                sezioni[sezione] = {}
                ordine.append(sezione)
        elif "=" in riga and sezione is not None:
            k, _, v = riga.partition("=")
            k = k.strip()
            if k in _CHIAVI_BT or k in ("Address", "TimeCreated"):       # solo le chiavi ammesse: mai chiavi di legame
                sezioni[sezione][k] = v.strip()
    creata = sezioni.get("Info", {}).get("TimeCreated")
    n = 0
    for nome_sez in ordine:
        s = sezioni[nome_sez]
        if nome_sez == "Adapter":
            valori = {"Nome": s.get("Name"), "Indirizzo Bluetooth": s.get("Address"), "Ruolo": "Adattatore locale",
                      "Creazione configurazione (testo originale)": creata}
        elif nome_sez.count(":") == 5:
            valori = {"Nome": s.get("Name"), "Indirizzo Bluetooth": nome_sez, "Ruolo": "Dispositivo associato",
                      "Classe del dispositivo": s.get("DevClass"), "Tipo": _TIPO_BT.get(s.get("DevType"), s.get("DevType")),
                      "Produttore (codice)": s.get("Manufacturer"),
                      "Data ultima voce" + UTC: android.secondi(s.get("Timestamp"))}
        else:
            continue
        es.hit(tipo, valori, sid, posizione="file", valore_posizione=f"[{nome_sez}]")
        n += 1
    return n


def elabora(caso, es, file, args):
    t_wifi = caso.definisci_tipo("Network Profiles", "Operating System", CAMPI_WIFI, parser="connettivita-android",
                                 descrizione="Reti Wi-Fi salvate (senza chiavi)")
    t_bt = caso.definisci_tipo("Dispositivi Bluetooth Android", "Nostri", CAMPI_BT, parser="connettivita-android",
                               descrizione="Dispositivi Bluetooth associati da bt_config.conf (senza chiavi)")
    for percorso in file:
        nome = percorso.name.lower()
        if nome == "wificonfigstore.xml":
            modo = "wifi"
        elif nome == "bt_config.conf":
            modo = "bt"
        else:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            if modo == "wifi":
                _wifi(percorso, es, sid, t_wifi)
            else:
                _bluetooth(percorso, es, sid, t_bt)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
