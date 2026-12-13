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
- `data/system/usagestats/<utente>/<intervallo>/<file>`: statistiche d'uso. Fino ad Android 9 sono XML (si
  leggono: ultimo uso e tempo attivo per pacchetto); da Android 10 sono protobuf: NON decodificati, un avviso
  dice quanti file sono stati saltati.

Tipi prodotti:
- "Installed Programs" (gruppo "Application Usage", nome dello strumento di riferimento per i programmi
  installati; i campi non presenti lì hanno nome italiano): un hit per pacchetto.
- "Uso app Android" (nostro): un hit per pacchetto e intervallo dei file usagestats XML.

Date UTC (millisecondi dall'epoca). Nessuna in ora locale.

Limiti: packages.xml non dà il nome leggibile dell'app né la versione testuale (solo il codice di versione); i
permessi concessi sono in runtime-permissions.xml (non letto). Il formato XML di usagestats è decodificato
secondo la struttura di Android 5-9 e non è stato verificato su un'acquisizione reale. Un'app disinstallata non
compare in packages.xml (può restare nei dati d'uso).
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
]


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


def _uso_xml(percorso, caso, es, sid, tipo):
    radice = android.leggi_xml(percorso)
    inizio = int(percorso.name)                  # il nome del file è l'inizio dell'intervallo (elabora lo garantisce)
    intervallo = percorso.parent.name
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
            "Intervallo": intervallo, "Inizio intervallo" + UTC: android.ms(inizio),
        }
        es.hit(tipo, valori, sid, posizione="membro", valore_posizione=f"{intervallo}/{percorso.name}: {nome}")
        n += 1
    return n


def elabora(caso, es, file, args):
    t_pac = caso.definisci_tipo("Installed Programs", "Application Usage", CAMPI_PACCHETTI, parser="app-android",
                                descrizione="Pacchetti Android da packages.xml / packages.list")
    t_uso = caso.definisci_tipo("Uso app Android", "Nostri", CAMPI_USO, parser="app-android",
                                descrizione="Statistiche d'uso (usagestats XML, Android fino alla 9)")
    visti: set[str] = set()
    ordinati = sorted(file, key=lambda p: (p.name != "packages.xml", str(p)))     # packages.xml prima della lista
    saltati = 0
    for percorso in ordinati:
        nome = percorso.name
        if nome == "packages.list":
            tipo_fonte = "lista"
        elif nome == "packages.xml":
            tipo_fonte = "xml"
        elif "usagestats" in {p.lower() for p in percorso.parts} and nome.isdigit():
            tipo_fonte = "uso"
        else:
            continue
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
                    _uso_xml(percorso, caso, es, sid, t_uso)
                else:
                    saltati += 1
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=nome)
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=nome, eccezione=e)
    if saltati:
        es.avviso(f"usagestats: {saltati} file non XML (protobuf di Android 10+), non decodificati: "
                  "le statistiche d'uso delle app non sono nel caso")


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
