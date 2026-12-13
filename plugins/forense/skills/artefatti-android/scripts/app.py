# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle app di un telefono Android: pacchetti installati e statistiche d'uso.

    uv run app.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (cartella con struttura `data/...`, partizione /data):
- `data/system/packages.xml`: registro dei pacchetti di PackageManager. Su Android 12 e successivi è in formato
  binario ABX ("ABX\\0"): lo decodifica `lib/android.py`. Un hit per `<package>` e per `<updated-package>` (app di
  sistema aggiornate: la versione originale di fabbrica). Date: `it` = prima installazione, `ut` = ultimo
  aggiornamento, `ft` = data del file APK (esadecimale, millisecondi UTC). Dal 12 in poi `it`/`ut` possono mancare.
- `data/system/packages.list`: testo `nome uid debuggable dataDir seinfo gids`. Si riportano solo i pacchetti
  assenti da packages.xml (se c'è, è più completo).
- `data/system/usagestats/<utente>/<intervallo>/<file>` (o `data/system_ce/<utente>/usagestats/...`): statistiche
  d'uso, un file per intervallo (daily, weekly, monthly, yearly) il cui nome è l'inizio dell'intervallo in
  millisecondi dall'epoca Unix (con eventuale suffisso `-c`). Tre formati, riconosciuti dal contenuto:
  * XML (Android fino al 9): ultimo uso e tempo attivo per pacchetto;
  * protobuf V1 (Android 10, `IntervalStatsProto` di usagestatsservice.proto): pacchetti ed eventi con nomi
    in un pool di stringhe nel file stesso (`package_index` = indice + 1);
  * protobuf V2 (Android 11+, `IntervalStatsObfuscatedProto` di usagestatsservice_v2.proto): pacchetti ed eventi
    con *token* numerici (valore - 1); i nomi sono nel file `mappings` della cartella dell'utente
    (`ObfuscatedPackagesProto`: per ogni token di pacchetto, la lista di stringhe con il nome del pacchetto
    all'indice 0 e le classi dopo). Senza `mappings` i nomi restano `token:N` e un avviso lo dice.
  Il protobuf è decodificato da `lib/protobuf_minimo.py` (varint e campi a lunghezza prefissata, nessun .proto).
  Tutti i tempi dei file protobuf sono scostamenti in ms dall'inizio dell'intervallo (il nome del file).

Tipi prodotti:
- "Installed Programs" (gruppo "Application Usage", nome dello strumento di riferimento per i programmi
  installati; i campi non presenti lì hanno nome italiano): un hit per pacchetto.
- "Uso app Android" (nostro): un hit per pacchetto e intervallo (XML, protobuf V1 e V2): ultimo uso, tempo attivo,
  numero di avvii, tempo visibile e in servizio in primo piano, ultimo evento.
- "Eventi uso app Android" (nostro): un hit per evento del registro eventi (`event_log`) dei protobuf, con il tipo
  leggibile secondo i codici di `UsageEvents.Event` (MOVE_TO_FOREGROUND, MOVE_TO_BACKGROUND, SCREEN_INTERACTIVE,
  KEYGUARD_SHOWN...), il pacchetto, la classe e lo stato standby. Gli XML non hanno eventi.

Date UTC (millisecondi dall'epoca). Nessuna in ora locale.

Limiti: packages.xml non dà il nome leggibile dell'app né la versione testuale (solo il codice di versione); i
permessi concessi sono in runtime-permissions.xml (non letto). Il formato XML di usagestats è decodificato
secondo la struttura di Android 5-9 e non è stato verificato su un'acquisizione reale. Un'app disinstallata non
compare in packages.xml (può restare nei dati d'uso).
Nella V2 classe, pacchetto e classe radice del task, scorciatoia, canale di notifica e locus sono indici
nella lista di stringhe del pacchetto dell'evento (non token di pacchetto).
Contatori e configurazioni (V1 e V2, numeri di campo verificati su un'acquisizione reale): i quattro contatori
aggregati `interactive` (10), `non_interactive` (11), `keyguard_shown` (12), `keyguard_hidden` (13), ciascuno con
numero di volte (campo 1) e tempo totale in ms (campo 2), un hit "Contatori schermo Android" per contatore e intervallo;
le `configurations` (21): per ognuna ultimo uso, tempo attivo, numero di volte e attiva, un hit "Configurazioni uso
Android". Il contenuto della configurazione (lingua, orientamento, dimensione dei caratteri...) NON si decodifica.
Protobuf non decodificato (dichiarato): il contenuto di ogni configurazione, azioni del chooser, eventi in attesa
(`pending_events`: assenti nell'acquisizione di collaudo e non verificabili) e uso globale dei pacchetti
(`package_usage`) della V2, estensioni degli eventi (`interaction_extras`). Verificato su protobuf sintetici costruiti dalla definizione AOSP, non su un'acquisizione reale.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
import protobuf_minimo as pb   # noqa: E402
from casodb import Campo  # noqa: E402

VERSIONE = "1.2"
UTC = " - UTC (yyyy-mm-dd)"

CAMPI_PACCHETTI = [
    Campo("Application Name", "testo", ruolo="programma", descrizione="nome del pacchetto (es. com.android.chrome)"),
    Campo("Created Date", "data", ruolo="data_evento", descrizione="prima installazione (attributo it)"),
    Campo("Ultimo aggiornamento" + UTC, "data", ruolo="data_modifica", descrizione="attributo ut"),
    Campo("Data file APK" + UTC, "data", descrizione="attributo ft: data di modifica dell'APK"),
    Campo("Potential Location", "testo", ruolo="percorso", descrizione="codePath del pacchetto"),
    Campo("Installatore", "testo", descrizione="pacchetto che ha installato l'app (es. com.android.vending)"),
    Campo("Iniziatore dell'installazione", "testo"),
    Campo("UID", "testo", descrizione="userId o sharedUserId"),
    Campo("Di sistema", "testo"),
    Campo("Aggiornamento di app di sistema", "testo",
          descrizione="sì = voce <updated-package>: la versione di fabbrica di un'app di sistema aggiornata"),
    Campo("Codice versione", "testo"),
    Campo("Directory dati", "testo", descrizione="solo da packages.list"),
    Campo("Origine", "testo"),
]

CAMPI_USO = [
    Campo("Application Name", "testo", ruolo="programma"),
    Campo("Ultimo uso" + UTC, "data", ruolo="data_evento", descrizione="lastTimeActive"),
    Campo("Tempo attivo (ms)", "intero", descrizione="timeActive nell'intervallo"),
    Campo("Intervallo", "testo", descrizione="daily / weekly / monthly / yearly"),
    Campo("Inizio intervallo" + UTC, "data"),
    Campo("Fine intervallo" + UTC, "data", descrizione="solo protobuf (end_time_ms)"),
    Campo("Numero di avvii", "intero", ruolo="conteggio", descrizione="app_launch_count (solo protobuf)"),
    Campo("Tempo visibile (ms)", "intero", descrizione="total_time_visible_ms (solo protobuf)"),
    Campo("Ultima visibilità" + UTC, "data", descrizione="last_time_visible_ms (solo protobuf)"),
    Campo("Tempo servizio in primo piano (ms)", "intero", descrizione="total_time_service_used_ms (solo protobuf)"),
    Campo("Ultimo servizio in primo piano" + UTC, "data", descrizione="last_time_service_used_ms (solo protobuf)"),
    Campo("Ultimo evento", "testo", descrizione="last_event, nome secondo UsageEvents.Event (solo protobuf)"),
    Campo("Utente Android", "testo", descrizione="numero dell'utente dal percorso (0 = proprietario)"),
    Campo("Formato", "testo", descrizione="XML, protobuf V1 o protobuf V2"),
]

CAMPI_EVENTI = [
    Campo("Application Name", "testo", ruolo="programma", descrizione="pacchetto dell'evento"),
    Campo("Classe", "testo", descrizione="classe (attività o servizio) dell'evento"),
    Campo("Evento", "testo", descrizione="tipo leggibile (MOVE_TO_FOREGROUND, SCREEN_INTERACTIVE...)"),
    Campo("Codice evento", "intero", ruolo="id_evento", descrizione="codice di UsageEvents.Event"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="inizio intervallo + time_ms"),
    Campo("Stato standby", "testo", descrizione="standby bucket (ACTIVE, WORKING_SET...)"),
    Campo("Istanza dell'attività", "intero", descrizione="instance_id: distingue due istanze della stessa classe"),
    Campo("Pacchetto radice del task", "testo"),
    Campo("Classe radice del task", "testo"),
    Campo("ID scorciatoia", "testo", descrizione="shortcut_id degli eventi SHORTCUT_INVOCATION"),
    Campo("Canale di notifica", "testo", descrizione="notification_channel degli eventi di notifica"),
    Campo("Locus ID", "testo", descrizione="locus_id degli eventi LOCUS_ID_SET"),
    Campo("Flag", "intero"),
    Campo("Intervallo", "testo", descrizione="daily / weekly / monthly / yearly del file di origine"),
    Campo("Utente Android", "testo"),
    Campo("Formato", "testo", descrizione="protobuf V1 o protobuf V2"),
]

CAMPI_CONTATORI = [
    Campo("Contatore", "testo", ruolo="titolo", descrizione="Schermo interattivo / non interattivo / keyguard mostrato / nascosto"),
    Campo("Numero di volte", "intero", ruolo="conteggio", descrizione="count"),
    Campo("Tempo totale (ms)", "intero", descrizione="time_ms: tempo totale nello stato nell'intervallo"),
    Campo("Intervallo", "testo", descrizione="daily / weekly / monthly / yearly"),
    Campo("Inizio intervallo" + UTC, "data", ruolo="data_evento"),
    Campo("Fine intervallo" + UTC, "data"),
    Campo("Utente Android", "testo"),
    Campo("Formato", "testo", descrizione="protobuf V1 o protobuf V2"),
]

CAMPI_CONFIGURAZIONI = [
    Campo("Ultimo uso" + UTC, "data", ruolo="data_evento", descrizione="last_time_active_ms"),
    Campo("Tempo attivo (ms)", "intero", descrizione="total_time_active_ms"),
    Campo("Numero di volte", "intero", ruolo="conteggio", descrizione="count"),
    Campo("Attiva", "testo", descrizione="la configurazione era in uso a fine intervallo"),
    Campo("Configurazione (byte)", "intero", descrizione="dimensione del blocco della configurazione, non decodificato"),
    Campo("Intervallo", "testo"),
    Campo("Inizio intervallo" + UTC, "data"),
    Campo("Utente Android", "testo"),
    Campo("Formato", "testo"),
]

# contatori aggregati dell'intervallo: numero di campo -> nome (usagestatsservice.proto, V1 e V2)
CONTATORI = {10: "Schermo interattivo", 11: "Schermo non interattivo", 12: "Keyguard mostrato", 13: "Keyguard nascosto"}
CONFIGURAZIONI = 21

# Codici di android.app.usage.UsageEvents.Event (AOSP, MAX_EVENT_TYPE = 31).
EVENTI = {
    0: "NONE", 1: "MOVE_TO_FOREGROUND", 2: "MOVE_TO_BACKGROUND", 3: "END_OF_DAY", 4: "CONTINUE_PREVIOUS_DAY",
    5: "CONFIGURATION_CHANGE", 6: "SYSTEM_INTERACTION", 7: "USER_INTERACTION", 8: "SHORTCUT_INVOCATION",
    9: "CHOOSER_ACTION", 10: "NOTIFICATION_SEEN", 11: "STANDBY_BUCKET_CHANGED", 12: "NOTIFICATION_INTERRUPTION",
    13: "SLICE_PINNED_PRIV", 14: "SLICE_PINNED", 15: "SCREEN_INTERACTIVE", 16: "SCREEN_NON_INTERACTIVE",
    17: "KEYGUARD_SHOWN", 18: "KEYGUARD_HIDDEN", 19: "FOREGROUND_SERVICE_START", 20: "FOREGROUND_SERVICE_STOP",
    21: "CONTINUING_FOREGROUND_SERVICE", 22: "ROLLOVER_FOREGROUND_SERVICE", 23: "ACTIVITY_STOPPED",
    24: "ACTIVITY_DESTROYED", 25: "FLUSH_TO_DISK", 26: "DEVICE_SHUTDOWN", 27: "DEVICE_STARTUP",
    28: "USER_UNLOCKED", 29: "USER_STOPPED", 30: "LOCUS_ID_SET", 31: "APP_COMPONENT_USED",
}
BUCKET = {5: "EXEMPTED", 10: "ACTIVE", 20: "WORKING_SET", 30: "FREQUENT", 40: "RARE", 45: "RESTRICTED", 50: "NEVER"}

# Numeri dei campi (usagestatsservice.proto per la V1, usagestatsservice_v2.proto per la V2).
# Pacchetto: ultimo uso, tempo attivo, ultimo evento, avvii, servizio (ultimo, totale), visibile (ultimo, totale).
CAMPI_PROTO = {
    "v1": {"fine": 1, "pacchetti": 20, "eventi": 22,
           "pac": {"nome": 1, "indice": 2, "ultimo": 3, "attivo": 4, "evento": 5, "avvii": 6, "srv_ultimo": 8,
                   "srv_tot": 9, "vis_ultimo": 10, "vis_tot": 11},
           "ev": {"nome": 1, "indice": 2, "classe": 3, "classe_indice": 4, "tempo": 5, "flag": 6, "tipo": 7,
                  "bucket": 11, "istanza": 14, "radice_pac": 15, "radice_classe": 16, "scorciatoia": 9, "canale": 12,
                  "canale_indice": 13, "locus_indice": 17}},
    "v2": {"fine": 1, "pacchetti": 20, "eventi": 22,
           "pac": {"indice": 1, "ultimo": 3, "attivo": 4, "evento": 5, "avvii": 6, "srv_ultimo": 8,
                   "srv_tot": 9, "vis_ultimo": 10, "vis_tot": 11},
           "ev": {"indice": 1, "classe_indice": 2, "tempo": 3, "flag": 4, "tipo": 5, "bucket": 8, "istanza": 10,
                  "radice_pac": 11, "radice_classe": 12, "scorciatoia_indice": 7, "canale_indice": 9, "locus_indice": 13}},
}
USAGESTATS_MAX = 128 << 20          # byte: oltre, un file usagestats non si legge


def _hex_ms(testo):
    """Millisecondi in esadecimale (packages.xml) -> Istante UTC; None se assente o non valido."""
    if not testo:
        return None
    try:
        return android.ms(int(testo, 16))
    except ValueError:
        return None


def _flag_sistema(el):
    for chiave in ("publicFlags", "flags"):
        v = el.get(chiave)
        if v is None:
            continue
        try:
            n = int(v, 16) if v.lower().startswith("0x") else int(v)
        except ValueError:
            continue
        return "sì" if n & 1 else "no"
    return None


def _pacchetti(percorso, caso, es, sid, tipo, visti):
    radice = android.leggi_xml(percorso)
    n = 0
    for el in radice.iter():
        if el.tag not in ("package", "updated-package") or not el.get("name"):
            continue
        nome = el.get("name")
        aggiornamento = el.tag == "updated-package"
        valori = {
            "Application Name": nome, "Created Date": _hex_ms(el.get("it")),
            "Ultimo aggiornamento" + UTC: _hex_ms(el.get("ut")), "Data file APK" + UTC: _hex_ms(el.get("ft")),
            "Potential Location": el.get("codePath"), "Installatore": el.get("installer"),
            "Iniziatore dell'installazione": el.get("installInitiator"),
            "UID": el.get("userId") or el.get("sharedUserId"), "Di sistema": _flag_sistema(el),
            "Aggiornamento di app di sistema": "sì" if aggiornamento else "no",
            "Codice versione": el.get("version"), "Origine": "packages.xml",
        }
        es.hit(tipo, valori, sid, posizione="file", valore_posizione=f"{el.tag}: {nome}")
        if not aggiornamento:
            visti.add(nome)
        n += 1
    return n


def _lista(percorso, caso, es, sid, tipo, visti):
    n = 0
    for numero, riga in enumerate(percorso.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        parti = riga.split()
        if len(parti) < 2 or parti[0] in visti:
            continue
        valori = {
            "Application Name": parti[0], "UID": parti[1],
            "Directory dati": parti[3] if len(parti) > 3 else None,
            "Di sistema": None, "Origine": "packages.list",
        }
        es.hit(tipo, valori, sid, posizione="riga_testo", scostamento=numero)
        n += 1
    return n


def _numero_file(nome):
    """L'inizio dell'intervallo (ms) dal nome del file usagestats (`<ms>` o `<ms>-c`), None se non è un numero."""
    base = nome[:-2] if nome.endswith("-c") else nome
    return int(base) if base.isdigit() else None


def _utente(percorso):
    """Il numero dell'utente Android dal percorso di un file usagestats (None se non si ricava)."""
    parti = [p.lower() for p in percorso.parts]
    if "usagestats" not in parti:
        return None
    i = len(parti) - 1 - parti[::-1].index("usagestats")
    dopo = parti[i + 1:]
    if len(dopo) >= 3 and dopo[0].isdigit():
        return dopo[0]
    if i >= 1 and parti[i - 1].isdigit():
        return parti[i - 1]
    return None


def _uso_xml(percorso, caso, es, sid, tipo, inizio):
    radice = android.leggi_xml(percorso)
    intervallo = percorso.parent.name
    utente = _utente(percorso)
    n = 0
    for el in radice.iter("package"):
        nome = el.get("package")
        if not nome:
            continue
        try:
            ultimo = inizio + int(el.get("lastTimeActive"))
        except (TypeError, ValueError):
            ultimo = None
        try:
            attivo = int(el.get("timeActive"))
        except (TypeError, ValueError):
            attivo = None
        valori = {
            "Application Name": nome, "Ultimo uso" + UTC: android.ms(ultimo), "Tempo attivo (ms)": attivo,
            "Intervallo": intervallo, "Inizio intervallo" + UTC: android.ms(inizio), "Utente Android": utente,
            "Formato": "XML",
        }
        es.hit(tipo, valori, sid, posizione="membro", valore_posizione=f"{intervallo}/{percorso.name}: {nome}")
        n += 1
    return n


# ------------------------------------------------------------------ protobuf

def _mappe(percorso):
    """I token di pacchetto -> lista di stringhe (nome del pacchetto all'indice 0) dal file `mappings` accanto,
    oppure None se manca. ObfuscatedPackagesProto: 1 counter, 2 packages_map {1 package_token (+1), 2 strings}."""
    p = percorso.parent.parent / "mappings"
    if not p.is_file() or p.is_symlink() or p.stat().st_size > USAGESTATS_MAX:
        return None
    mappe: dict[int, list[str]] = {}
    for numero, _t, valore in pb.campi(p.read_bytes()):
        if numero != 2 or not isinstance(valore, bytes):
            continue
        token, stringhe = None, []
        for n2, _t2, v2 in pb.campi(valore):
            if n2 == 1 and isinstance(v2, int):
                token = v2 - 1
            elif n2 == 2 and isinstance(v2, bytes):
                stringhe.append(pb.testo(v2))
        if token is not None:
            mappe[token] = stringhe
    return mappe


def _formato(top, dati_pacchetti, ha_mappings):
    """'v1' o 'v2' dal contenuto: il campo 2 della radice è il pool di stringhe (lungo) in V1 e la versione (varint)
    in V2; in mancanza, il primo campo di un pacchetto è la stringa `package` (V1) o il token (V2)."""
    for numero, tipo, _v in top:
        if numero == 2:
            return "v1" if tipo == pb.LUNGO else "v2"
    for dati in dati_pacchetti:
        for numero, tipo, _v in pb.campi(dati):
            if numero == 1:
                return "v1" if tipo == pb.LUNGO else "v2"
    return "v2" if ha_mappings else "v1"


def decodifica_intervallo(dati, mappe=None):
    """Decodifica un file usagestats protobuf. Restituisce (formato, fine_ms, pacchetti, eventi, token_ignoti).

    `fine_ms`: scostamento di fine intervallo (o None). Ogni pacchetto e ogni evento è un dizionario con i tempi
    come SCOSTAMENTI in ms (da sommare all'inizio dell'intervallo) e i nomi già risolti (pool V1 o `mappe` V2).
    `token_ignoti`: quanti riferimenti a stringhe non si sono potuti risolvere. Solleva pb.ErroreProtobuf.
    """
    top = list(pb.campi(dati))
    grezzi_pac = [v for n, _t, v in top if n == 20 and isinstance(v, bytes)]
    formato = _formato(top, grezzi_pac, mappe is not None)
    cp = CAMPI_PROTO[formato]
    pool: list[str] = []
    fine = None
    for numero, tipo, valore in top:
        if numero == cp["fine"] and tipo == pb.VARINT:
            fine = pb.con_segno(valore)
        elif formato == "v1" and numero == 2 and tipo == pb.LUNGO:
            pool += [pb.testo(v) for n, _t, v in pb.campi(valore) if n == 2 and isinstance(v, bytes)]
    ignoti = 0

    def stringa(indice, token_pacchetto=None):
        """Il nome da un indice+1 (V1: pool; V2: mappe[pacchetto][posizione])."""
        nonlocal ignoti
        if not indice:
            return None
        if formato == "v1":
            if 0 < indice <= len(pool):
                return pool[indice - 1]
        elif mappe is not None and token_pacchetto is not None:
            lista = mappe.get(token_pacchetto)
            if lista and 0 <= indice - 1 < len(lista):
                return lista[indice - 1]
        ignoti += 1
        return None

    def pacchetto_v2(indice):
        nonlocal ignoti
        if not indice:
            return None
        lista = (mappe or {}).get(indice - 1)
        if lista:
            return lista[0]
        ignoti += 1
        return f"token:{indice - 1}"

    def nome_pacchetto(m, c):
        if formato == "v1":
            if c["nome"] in m and isinstance(m[c["nome"]], bytes):
                return pb.testo(m[c["nome"]])
            return stringa(m.get(c["indice"], 0))
        return pacchetto_v2(m.get(c["indice"], 0))

    pacchetti, eventi = [], []
    for numero, tipo, valore in top:
        if tipo != pb.LUNGO or numero not in (cp["pacchetti"], cp["eventi"]):
            continue
        m = {}
        for n2, _t2, v2 in pb.campi(valore):
            m[n2] = v2                                  # campo ripetuto: l'ultimo vince (qui non servono)
        if numero == cp["pacchetti"]:
            c = cp["pac"]
            nome = nome_pacchetto(m, c)
            sg = pb.con_segno
            pacchetti.append({
                "nome": nome,
                "ultimo": sg(m[c["ultimo"]]) if c["ultimo"] in m else None,
                "attivo": sg(m[c["attivo"]]) if c["attivo"] in m else None,
                "evento": sg(m[c["evento"]], 32) if c["evento"] in m else None,
                "avvii": sg(m[c["avvii"]], 32) if c["avvii"] in m else None,
                "srv_ultimo": sg(m[c["srv_ultimo"]]) if c["srv_ultimo"] in m else None,
                "srv_tot": sg(m[c["srv_tot"]]) if c["srv_tot"] in m else None,
                "vis_ultimo": sg(m[c["vis_ultimo"]]) if c["vis_ultimo"] in m else None,
                "vis_tot": sg(m[c["vis_tot"]]) if c["vis_tot"] in m else None,
            })
        else:
            c = cp["ev"]
            sg = pb.con_segno
            if formato == "v1":
                pac_idx = m.get(c["indice"], 0)
                classe = pb.testo(m[c["classe"]]) if isinstance(m.get(c["classe"]), bytes) \
                    else stringa(m.get(c["classe_indice"], 0))
                radice_pac = stringa(m.get(c["radice_pac"], 0))
                radice_classe = stringa(m.get(c["radice_classe"], 0))
                scorciatoia = pb.testo(m[c["scorciatoia"]]) if isinstance(m.get(c["scorciatoia"]), bytes) else None
                canale = pb.testo(m[c["canale"]]) if isinstance(m.get(c["canale"]), bytes) \
                    else stringa(m.get(c["canale_indice"], 0))
                locus = stringa(m.get(c["locus_indice"], 0))
            else:
                # V2: classe, pacchetto e classe radice del task, scorciatoia, canale e locus sono tutti indici
                # (valore - 1) nella lista di stringhe del pacchetto DELL'EVENTO (getTokenOrAdd in IntervalStats.java)
                pac_idx = m.get(c["indice"], 0)
                classe = stringa(m.get(c["classe_indice"], 0), pac_idx - 1)
                radice_pac = stringa(m.get(c["radice_pac"], 0), pac_idx - 1)
                radice_classe = stringa(m.get(c["radice_classe"], 0), pac_idx - 1)
                scorciatoia = stringa(m.get(c["scorciatoia_indice"], 0), pac_idx - 1)
                canale = stringa(m.get(c["canale_indice"], 0), pac_idx - 1)
                locus = stringa(m.get(c["locus_indice"], 0), pac_idx - 1)
            eventi.append({
                "nome": nome_pacchetto(m, c), "classe": classe,
                "tempo": sg(m[c["tempo"]]) if c["tempo"] in m else None,
                "tipo": sg(m.get(c["tipo"], 0), 32), "flag": sg(m[c["flag"]], 32) if c["flag"] in m else None,
                "bucket": sg(m[c["bucket"]], 32) if c["bucket"] in m else None,
                "istanza": sg(m[c["istanza"]], 32) if c["istanza"] in m else None,
                "radice_pac": radice_pac, "radice_classe": radice_classe,
                "scorciatoia": scorciatoia, "canale": canale, "locus": locus,
            })
    return formato, fine, pacchetti, eventi, ignoti


def decodifica_contatori(dati):
    """I contatori dello schermo e le configurazioni di un file usagestats protobuf (V1 e V2 hanno gli stessi numeri).

    Restituisce (contatori, configurazioni): `contatori` è una lista di (nome, numero di volte, tempo ms) nell'ordine
    dei campi 10-13; `configurazioni` una lista di dizionari con ultimo, attivo, volte, attiva, byte. Tempi in ms dall'inizio
    dell'intervallo (`ultimo`) o durate (`attivo`, tempo). Solleva pb.ErroreProtobuf."""
    sg = pb.con_segno
    contatori, configurazioni = [], []
    for numero, tipo, valore in pb.campi(dati):
        if tipo != pb.LUNGO or numero not in CONTATORI and numero != CONFIGURAZIONI:
            continue
        m = {n: v for n, _t, v in pb.campi(valore)}
        if numero == CONFIGURAZIONI:
            configurazioni.append({
                "ultimo": sg(m[2]) if isinstance(m.get(2), int) else None,
                "attivo": sg(m[3]) if isinstance(m.get(3), int) else None,
                "volte": sg(m[4], 32) if isinstance(m.get(4), int) else None,
                "attiva": bool(m[5]) if isinstance(m.get(5), int) else None,
                "byte": len(m[1]) if isinstance(m.get(1), bytes) else None})
        else:
            contatori.append((CONTATORI[numero], sg(m[1], 32) if isinstance(m.get(1), int) else None,
                              sg(m[2]) if isinstance(m.get(2), int) else None))
    return contatori, configurazioni


def _istante(inizio, offset):
    return None if offset is None else android.ms(inizio + offset)


def _uso_protobuf(percorso, caso, es, sid, tipo_uso, tipo_ev, inizio, tipo_contatori, tipo_config):
    if percorso.stat().st_size > USAGESTATS_MAX:
        raise android.ErroreFormato(f"{percorso.name}: file usagestats troppo grande")
    mappe = None
    try:
        mappe = _mappe(percorso)
    except pb.ErroreProtobuf as e:
        es.avviso(f"usagestats: file mappings illeggibile ({e}): i nomi dei pacchetti V2 restano token",
                  sorgente_id=sid, dove=percorso.name)
    try:
        formato, fine, pacchetti, eventi, ignoti = decodifica_intervallo(percorso.read_bytes(), mappe)
    except pb.ErroreProtobuf as e:
        raise android.ErroreFormato(f"{percorso.name}: protobuf usagestats non valido ({e})") from e
    etichetta = "protobuf V1" if formato == "v1" else "protobuf V2"
    if formato == "v2" and mappe is None and (pacchetti or eventi):
        es.avviso("usagestats V2 senza file mappings: i pacchetti compaiono come token:N", sorgente_id=sid,
                  dove=percorso.name)
    elif ignoti:
        es.avviso(f"usagestats: {ignoti} riferimenti a stringhe non risolti (mappings o pool incompleti)",
                  sorgente_id=sid, dove=percorso.name)
    intervallo, utente = percorso.parent.name, _utente(percorso)
    n = 0
    contatori, configurazioni = decodifica_contatori(percorso.read_bytes())
    for nome, volte, tempo in contatori:
        valori = {"Contatore": nome, "Numero di volte": volte, "Tempo totale (ms)": tempo, "Intervallo": intervallo,
                  "Inizio intervallo" + UTC: android.ms(inizio), "Fine intervallo" + UTC: _istante(inizio, fine),
                  "Utente Android": utente, "Formato": etichetta}
        es.hit(tipo_contatori, valori, sid, posizione="membro", valore_posizione=f"{intervallo}/{percorso.name}: {nome}")
        n += 1
    for numero, c in enumerate(configurazioni):
        valori = {"Ultimo uso" + UTC: _istante(inizio, c["ultimo"]), "Tempo attivo (ms)": c["attivo"],
                  "Numero di volte": c["volte"], "Attiva": None if c["attiva"] is None else ("sì" if c["attiva"] else "no"),
                  "Configurazione (byte)": c["byte"], "Intervallo": intervallo,
                  "Inizio intervallo" + UTC: android.ms(inizio), "Utente Android": utente, "Formato": etichetta}
        es.hit(tipo_config, valori, sid, posizione="membro",
               valore_posizione=f"{intervallo}/{percorso.name}: configurazione {numero}", scostamento=numero)
        n += 1
    for p in pacchetti:
        valori = {
            "Application Name": p["nome"], "Ultimo uso" + UTC: _istante(inizio, p["ultimo"]),
            "Tempo attivo (ms)": p["attivo"], "Intervallo": intervallo, "Inizio intervallo" + UTC: android.ms(inizio),
            "Fine intervallo" + UTC: _istante(inizio, fine), "Numero di avvii": p["avvii"],
            "Tempo visibile (ms)": p["vis_tot"], "Ultima visibilità" + UTC: _istante(inizio, p["vis_ultimo"]),
            "Tempo servizio in primo piano (ms)": p["srv_tot"],
            "Ultimo servizio in primo piano" + UTC: _istante(inizio, p["srv_ultimo"]),
            "Ultimo evento": None if p["evento"] is None else _nome_evento(p["evento"]),
            "Utente Android": utente, "Formato": etichetta,
        }
        es.hit(tipo_uso, valori, sid, posizione="membro",
               valore_posizione=f"{intervallo}/{percorso.name}: {p['nome']}")
        n += 1
    for numero, e in enumerate(eventi):
        valori = {
            "Application Name": e["nome"], "Classe": e["classe"], "Evento": _nome_evento(e["tipo"]),
            "Codice evento": e["tipo"], "Data/Ora" + UTC: _istante(inizio, e["tempo"]),
            "Stato standby": None if e["bucket"] is None else BUCKET.get(e["bucket"], f"codice {e['bucket']}"),
            "Istanza dell'attività": e["istanza"], "Pacchetto radice del task": e["radice_pac"],
            "Classe radice del task": e["radice_classe"], "ID scorciatoia": e["scorciatoia"],
            "Canale di notifica": e["canale"], "Locus ID": e["locus"], "Flag": e["flag"], "Intervallo": intervallo,
            "Utente Android": utente, "Formato": etichetta,
        }
        es.hit(tipo_ev, valori, sid, posizione="membro",
               valore_posizione=f"{intervallo}/{percorso.name}: evento {numero}", scostamento=numero)
        n += 1
    return n


def _nome_evento(codice):
    return EVENTI.get(codice, f"SCONOSCIUTO ({codice})")


def elabora(caso, es, file, args):
    t_pac = caso.definisci_tipo("Installed Programs", "Application Usage", CAMPI_PACCHETTI, parser="app-android",
                                descrizione="Pacchetti Android da packages.xml / packages.list")
    t_uso = caso.definisci_tipo("Uso app Android", "Nostri", CAMPI_USO, parser="app-android",
                                descrizione="Statistiche d'uso per app e intervallo (usagestats XML e protobuf V1/V2)")
    t_ev = caso.definisci_tipo("Eventi uso app Android", "Nostri", CAMPI_EVENTI, parser="app-android",
                               descrizione="Eventi di UsageEvents (usagestats protobuf V1/V2): primo piano, schermo...")
    t_cont = caso.definisci_tipo("Contatori schermo Android", "Nostri", CAMPI_CONTATORI, parser="app-android",
                                 descrizione="Contatori aggregati dello schermo e del keyguard per intervallo (usagestats protobuf)")
    t_conf = caso.definisci_tipo("Configurazioni uso Android", "Nostri", CAMPI_CONFIGURAZIONI, parser="app-android",
                                 descrizione="Configurazioni del dispositivo registrate da usagestats (tempi e conteggi; contenuto non decodificato)")
    visti: set[str] = set()
    ordinati = sorted(file, key=lambda p: (p.name != "packages.xml", str(p)))     # packages.xml prima della lista
    for percorso in ordinati:
        nome = percorso.name
        inizio = None
        if nome == "packages.list":
            tipo_fonte = "lista"
        elif nome == "packages.xml":
            tipo_fonte = "xml"
        elif "usagestats" in {p.lower() for p in percorso.parts} and _numero_file(nome) is not None:
            tipo_fonte = "uso"
            inizio = _numero_file(nome)
        else:
            continue                                  # anche il file `mappings`: lo legge il file usagestats
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            if tipo_fonte == "xml":
                _pacchetti(percorso, caso, es, sid, t_pac, visti)
            elif tipo_fonte == "lista":
                _lista(percorso, caso, es, sid, t_pac, visti)
            else:
                with open(percorso, "rb") as f:
                    testa = f.read(5)
                if testa[:4] == android.FIRMA_ABX or testa.lstrip()[:1] == b"<":
                    _uso_xml(percorso, caso, es, sid, t_uso, inizio)
                else:
                    _uso_protobuf(percorso, caso, es, sid, t_uso, t_ev, inizio, t_cont, t_conf)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=nome)
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=nome, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
