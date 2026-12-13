# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser del registro chiamate e della rubrica di un telefono Android.

    uv run rubrica.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (cartella con struttura `data/...`, partizione /data):
- `data/data/com.android.providers.contacts/databases/calllog.db`, tabella `calls` (Android 7 e successivi);
- `data/data/com.android.providers.contacts/databases/contacts2.db`: tabella `calls` nelle versioni vecchie
  (Android fino al 6) e, per i contatti, `raw_contacts` + `data` + `mimetypes` (+ `accounts` se esiste).
  Lo stesso file serve quindi sia alle chiamate (versioni vecchie) sia ai contatti.

Tipi prodotti (nostri, gruppo "Nostri"; non c'è un nome consolidato nello strumento di riferimento):
- "Registro chiamate Android": un hit per chiamata (numero, tipo, durata, data/ora UTC, nome in rubrica
  memorizzato al momento della chiamata, paese, SIM).
- "Contatti Android": un hit per contatto grezzo (raw contact): nome, numeri, e-mail, organizzazione, account di
  sincronizzazione (nome e tipo, mai credenziali), preferito, eliminato, ultimo aggiornamento.

Date: millisecondi dall'epoca Unix, UTC. Durata in secondi. Nessuna data in ora locale.

Schemi: PRAGMA table_info; le colonne assenti valgono NULL (es. `last_time_contacted` e `times_contacted`
sono sparite dalle versioni recenti). L'account di un raw contact è letto da `accounts` (schema nuovo,
`account_id`) o da `account_name`/`account_type` (schema vecchio).

Limiti: i contatti eliminati restano in `raw_contacts` con `deleted = 1` e sono riportati come tali; non si
recuperano righe cancellate dalle pagine libere di SQLite. Le foto dei contatti non si leggono.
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

CAMPI_CHIAMATE = [
    Campo("Numero", "testo"),
    Campo("Tipo chiamata", "testo", descrizione="Ricevuta / Effettuata / Persa / Segreteria / Rifiutata / Bloccata / ..."),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento"),
    Campo("Durata (secondi)", "intero"),
    Campo("Nome in rubrica", "testo", descrizione="nome memorizzato dal telefono al momento della chiamata (cached_name)"),
    Campo("Paese", "testo", descrizione="codice paese ISO del numero"),
    Campo("Località", "testo", descrizione="località ricavata dal prefisso (geocoded_location)"),
    Campo("Videochiamata", "testo"),
    Campo("Numero della SIM", "testo", descrizione="numero dell'account telefonico che ha fatto/ricevuto la chiamata"),
    Campo("Identificativo SIM", "testo", descrizione="subscription_id"),
    Campo("Già letta", "testo"),
    Campo("Origine", "testo"),
]

CAMPI_CONTATTI = [
    Campo("Nome", "testo"),
    Campo("Numeri di telefono", "elenco"),
    Campo("Indirizzi e-mail", "elenco", ruolo="email"),
    Campo("Organizzazione", "testo"),
    Campo("Account di sincronizzazione", "testo", descrizione="tipo e nome dell'account (es. com.google: nome)"),
    Campo("Preferito", "testo"),
    Campo("Eliminato", "testo", descrizione="sì = raw contact con deleted = 1 (ancora presente nel database)"),
    Campo("Ultimo aggiornamento" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("Ultimo contatto" + UTC, "data", descrizione="last_time_contacted (assente nelle versioni recenti)"),
    Campo("Volte contattato", "intero", ruolo="conteggio"),
    Campo("Origine", "testo"),
]

_TIPO_CHIAMATA = {1: "Ricevuta", 2: "Effettuata", 3: "Persa", 4: "Segreteria", 5: "Rifiutata", 6: "Bloccata",
                  7: "Risposta su altro dispositivo"}
_MIME_TEL, _MIME_EMAIL, _MIME_ORG = ("vnd.android.cursor.item/phone_v2", "vnd.android.cursor.item/email_v2",
                                     "vnd.android.cursor.item/organization")
_COLONNE_CHIAMATE = ["_id", "number", "date", "duration", "type", "name", "countrycode", "countryiso",
                     "geocoded_location", "features", "phone_account_address", "subscription_id", "is_read"]


def _chiamate(db, es, sid, tipo, nome_file):
    n = 0
    for r in db.leggi("calls", _COLONNE_CHIAMATE, ordine="_id"):
        t = r["type"]
        valori = {
            "Numero": r["number"],
            "Tipo chiamata": _TIPO_CHIAMATA.get(t, None if t is None else f"altro (tipo {t})"),
            "Data/Ora" + UTC: android.ms(r["date"]),
            "Durata (secondi)": r["duration"] if isinstance(r["duration"], int) else None,
            "Nome in rubrica": r["name"], "Paese": r["countryiso"] or r["countrycode"],
            "Località": r["geocoded_location"],
            "Videochiamata": android.si_no(r["features"] & 1) if isinstance(r["features"], int) else None,
            "Numero della SIM": r["phone_account_address"], "Identificativo SIM": r["subscription_id"],
            "Già letta": android.si_no(r["is_read"]), "Origine": nome_file,
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"calls(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    return n


def _contatti(db, es, sid, tipo, nome_file):
    if "raw_contacts" not in db.tabelle():
        return 0
    account = {}
    for a in db.leggi("accounts", ["_id", "account_name", "account_type"]):
        account[a["_id"]] = f"{a['account_type'] or '?'}: {a['account_name'] or '?'}"
    dati: dict[int, dict[str, list[str]]] = {}
    mime = {m["_id"]: m["mimetype"] for m in db.leggi("mimetypes", ["_id", "mimetype"])}
    for d in db.leggi("data", ["raw_contact_id", "mimetype_id", "data1"], ordine="_id"):
        m = mime.get(d["mimetype_id"])
        if m in (_MIME_TEL, _MIME_EMAIL, _MIME_ORG) and d["data1"]:
            dati.setdefault(d["raw_contact_id"], {}).setdefault(m, []).append(str(d["data1"]))
    n = 0
    for r in db.leggi("raw_contacts", ["_id", "account_id", "account_name", "account_type", "display_name",
                                       "deleted", "starred", "contact_last_updated_timestamp",
                                       "last_time_contacted", "times_contacted"], ordine="_id"):
        mie = dati.get(r["_id"], {})
        if r["account_id"] in account:
            acc = account[r["account_id"]]
        elif r["account_type"] or r["account_name"]:
            acc = f"{r['account_type'] or '?'}: {r['account_name'] or '?'}"
        else:
            acc = None
        valori = {
            "Nome": r["display_name"], "Numeri di telefono": mie.get(_MIME_TEL),
            "Indirizzi e-mail": mie.get(_MIME_EMAIL),
            "Organizzazione": ", ".join(mie.get(_MIME_ORG, [])) or None,
            "Account di sincronizzazione": acc, "Preferito": android.si_no(r["starred"]),
            "Eliminato": android.si_no(r["deleted"]),
            "Ultimo aggiornamento" + UTC: android.ms(r["contact_last_updated_timestamp"]),
            "Ultimo contatto" + UTC: android.ms(r["last_time_contacted"]),
            "Volte contattato": r["times_contacted"] if isinstance(r["times_contacted"], int) else None,
            "Origine": nome_file,
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"raw_contacts(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    return n


def elabora(caso, es, file, args):
    t_ch = caso.definisci_tipo("Registro chiamate Android", "Nostri", CAMPI_CHIAMATE, parser="chiamate-contatti-android",
                               descrizione="Chiamate dal provider dei contatti (calllog.db / contacts2.db)")
    t_co = caso.definisci_tipo("Contatti Android", "Nostri", CAMPI_CONTATTI, parser="chiamate-contatti-android",
                               descrizione="Contatti (raw contacts) da contacts2.db")
    for percorso in file:
        nome = percorso.name.lower()
        if nome not in ("calllog.db", "contacts2.db"):
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            with android.Database(percorso, caso, es, sid) as db:
                _chiamate(db, es, sid, t_ch, percorso.name)
                if nome == "contacts2.db":
                    _contatti(db, es, sid, t_co, percorso.name)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("database illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
