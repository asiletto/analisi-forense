# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei messaggi di un telefono Android: SMS/MMS di sistema e Google Messages.

    uv run messaggi.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (percorsi sotto la partizione /data, cartella estratta con struttura `data/...`):
- `data/data/com.android.providers.telephony/databases/mmssms.db`: tabelle `sms` (SMS), `pdu` + `addr` + `part`
  (MMS). Date degli SMS in millisecondi, date degli MMS in secondi (UTC).
- `data/data/com.google.android.apps.messaging/databases/bugle_db` (Google Messages): `messages`, `parts`,
  `participants`, `conversation_participants`. Date in millisecondi (UTC). Il WAL accanto al database
  (`bugle_db-wal`) viene letto su una copia temporanea, perché i messaggi recenti stanno lì.

Tipo prodotto (nostro, gruppo "Nostri"; lo strumento di riferimento non ha un nome consolidato per i messaggi
Android): "Messaggi Android", un hit per messaggio. Lo stesso SMS compare spesso in entrambe le fonti (Google
Messages lo replica dal provider di sistema): sono hit distinti, con il campo "Origine" diverso.

Schemi: le colonne si leggono con PRAGMA table_info; una colonna assente vale NULL (mai SQL con colonne fisse).

Date: tutte UTC nella fonte; nessuna in ora locale. Una data zero (SMS inviati senza `date_sent`, bozze) non
si salva.

Limiti: il contenuto degli allegati MMS non si legge (solo tipo e numero). Gli RCS vivono in Google Messages
(protocollo diverso da SMS/MMS): sono letti come messaggi di Google Messages, con il protocollo riportato.
La direzione dei messaggi di Google Messages si ricava dal mittente (`sender_id` = `self_id`) e, se manca, dallo
stato; se non è determinabile resta "non determinata".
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

CAMPI = [
    Campo("Indirizzo", "testo", descrizione="numero o indirizzo dell'altra parte (più indirizzi separati da virgola)"),
    Campo("Testo", "testo", ruolo="testo"),
    Campo("Direzione", "testo", descrizione="Ricevuto / Inviato / Bozza / In uscita / Fallito / non determinata"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento",
          descrizione="ricezione per i ricevuti, invio per gli inviati"),
    Campo("Data invio" + UTC, "data", descrizione="momento d'invio dichiarato dal mittente (date_sent / sent_timestamp)"),
    Campo("Protocollo", "testo", descrizione="SMS / MMS / RCS / altro"),
    Campo("Oggetto", "testo"),
    Campo("Letto", "testo"),
    Campo("Allegati", "elenco", descrizione="tipi MIME degli allegati MMS (il contenuto non si legge)"),
    Campo("Partecipanti", "elenco", descrizione="tutti gli indirizzi della conversazione/del messaggio"),
    Campo("Nome contatto", "testo", descrizione="nome mostrato da Google Messages per l'altra parte"),
    Campo("Conversazione", "testo", descrizione="identificativo del thread nel database di origine"),
    Campo("Stato", "testo", descrizione="codice di stato grezzo della fonte"),
    Campo("Origine", "testo", descrizione="Provider SMS/MMS di sistema oppure Google Messages"),
]

_SMS_TIPO = {1: "Ricevuto", 2: "Inviato", 3: "Bozza", 4: "In uscita", 5: "Fallito", 6: "In coda"}
_MMS_BOX = {1: "Ricevuto", 2: "Inviato", 3: "Bozza", 4: "In uscita"}
_BUGLE_PROTO = {0: "SMS", 1: "MMS", 2: "MMS (notifica push)"}
_ADDR_FROM, _ADDR_TO = 137, 151


def _protocollo_bugle(n):
    if n is None:
        return None
    return _BUGLE_PROTO.get(n, f"altro (codice {n})")


def _testo_unico(pezzi):
    t = "\n".join(p for p in pezzi if p)
    return t or None


def _telephony(db, caso, es, sid, tipo):
    n = 0
    for r in db.leggi("sms", ["_id", "thread_id", "address", "date", "date_sent", "read", "status", "type",
                              "subject", "body"], ordine="_id"):
        valori = {
            "Indirizzo": r["address"], "Testo": r["body"],
            "Direzione": _SMS_TIPO.get(r["type"], None if r["type"] is None else f"altro (tipo {r['type']})"),
            "Data/Ora" + UTC: android.ms(r["date"]), "Data invio" + UTC: android.ms(r["date_sent"]),
            "Protocollo": "SMS", "Oggetto": r["subject"], "Letto": android.si_no(r["read"]),
            "Conversazione": r["thread_id"], "Stato": r["status"], "Origine": "Provider SMS/MMS di sistema",
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"sms(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    # MMS: testo e allegati dalle parti, indirizzi dalla tabella addr
    testi: dict[int, list[str]] = {}
    allegati: dict[int, list[str]] = {}
    for p in db.leggi("part", ["mid", "ct", "text"], ordine="seq"):
        if p["mid"] is None:
            continue
        if (p["ct"] or "").lower() == "text/plain":
            testi.setdefault(p["mid"], []).append(p["text"])
        elif p["ct"] and p["ct"].lower() != "application/smil":
            allegati.setdefault(p["mid"], []).append(p["ct"])
    indirizzi: dict[int, list[tuple[int | None, str]]] = {}
    for a in db.leggi("addr", ["msg_id", "address", "type"], ordine="_id"):
        if a["msg_id"] is not None and a["address"]:
            indirizzi.setdefault(a["msg_id"], []).append((a["type"], a["address"]))
    for r in db.leggi("pdu", ["_id", "thread_id", "date", "date_sent", "msg_box", "read", "sub", "m_type"],
                      ordine="_id"):
        ind = indirizzi.get(r["_id"], [])
        if r["msg_box"] == 1:
            altri = [a for t, a in ind if t == _ADDR_FROM]
        else:
            altri = [a for t, a in ind if t != _ADDR_FROM]
        valori = {
            "Indirizzo": ", ".join(altri) if altri else None,
            "Testo": _testo_unico(testi.get(r["_id"], [])),
            "Direzione": _MMS_BOX.get(r["msg_box"], None if r["msg_box"] is None else f"altro (box {r['msg_box']})"),
            "Data/Ora" + UTC: android.secondi(r["date"]), "Data invio" + UTC: android.secondi(r["date_sent"]),
            "Protocollo": "MMS", "Oggetto": r["sub"], "Letto": android.si_no(r["read"]),
            "Allegati": allegati.get(r["_id"]), "Partecipanti": [a for _t, a in ind],
            "Conversazione": r["thread_id"], "Stato": r["m_type"], "Origine": "Provider SMS/MMS di sistema",
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"pdu(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    return n


def _bugle(db, caso, es, sid, tipo):
    partecipanti = {}
    for p in db.leggi("participants", ["_id", "normalized_destination", "send_destination", "display_destination",
                                       "full_name"]):
        dest = p["send_destination"] or p["normalized_destination"] or p["display_destination"]
        partecipanti[p["_id"]] = (dest, p["full_name"])
    per_conv: dict[int, list[int]] = {}
    for cp in db.leggi("conversation_participants", ["conversation_id", "participant_id"]):
        per_conv.setdefault(cp["conversation_id"], []).append(cp["participant_id"])
    testi: dict[int, list[str]] = {}
    allegati: dict[int, list[str]] = {}
    for p in db.leggi("parts", ["message_id", "text", "content_type"], ordine="_id"):
        if p["message_id"] is None:
            continue
        ct = (p["content_type"] or "").lower()
        if ct in ("text/plain", "") and p["text"]:
            testi.setdefault(p["message_id"], []).append(p["text"])
        elif ct and ct not in ("text/plain", "application/smil"):
            allegati.setdefault(p["message_id"], []).append(p["content_type"])
    n = 0
    for r in db.leggi("messages", ["_id", "conversation_id", "sender_id", "self_id", "sent_timestamp",
                                   "received_timestamp", "message_protocol", "message_status", "read",
                                   "mms_subject", "sender_send_destination"], ordine="_id"):
        stato = r["message_status"]
        if r["sender_id"] is not None and r["self_id"] is not None:
            direzione = "Inviato" if r["sender_id"] == r["self_id"] else "Ricevuto"
        elif isinstance(stato, int) and 1 <= stato <= 9:
            direzione = "Inviato"
        elif isinstance(stato, int) and 100 <= stato <= 199:
            direzione = "Ricevuto"
        else:
            direzione = "non determinata"
        conv = per_conv.get(r["conversation_id"], [])
        tutti = [partecipanti[i][0] for i in conv if i in partecipanti and partecipanti[i][0]]
        mittente = partecipanti.get(r["sender_id"], (None, None))
        if direzione == "Ricevuto":
            altri = [mittente[0]] if mittente[0] else tutti
            nome = mittente[1]
        else:
            self_dest = partecipanti.get(r["self_id"], (None, None))[0]
            altri = [d for d in tutti if d != self_dest] or tutti
            nome = None
        data = r["received_timestamp"] if direzione == "Ricevuto" and r["received_timestamp"] else r["sent_timestamp"]
        valori = {
            "Indirizzo": ", ".join(altri) if altri else r["sender_send_destination"],
            "Testo": _testo_unico(testi.get(r["_id"], [])), "Direzione": direzione,
            "Data/Ora" + UTC: android.ms(data), "Data invio" + UTC: android.ms(r["sent_timestamp"]),
            "Protocollo": _protocollo_bugle(r["message_protocol"]), "Oggetto": r["mms_subject"],
            "Letto": android.si_no(r["read"]), "Allegati": allegati.get(r["_id"]), "Partecipanti": tutti,
            "Nome contatto": nome, "Conversazione": r["conversation_id"], "Stato": stato,
            "Origine": "Google Messages",
        }
        es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"messages(_id: {r['_id']})",
               scostamento=r["_id"] if isinstance(r["_id"], int) else None)
        n += 1
    return n


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("Messaggi Android", "Nostri", CAMPI, parser="messaggi-android",
                               descrizione="SMS/MMS del provider di sistema e messaggi di Google Messages")
    for percorso in file:
        nome = percorso.name.lower()
        if nome == "mmssms.db":
            lettore = _telephony
        elif nome == "bugle_db":
            lettore = _bugle
        else:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            with android.Database(percorso, caso, es, sid) as db:
                if lettore is _telephony and not ({"sms", "pdu"} & db.tabelle()):
                    es.avviso("mmssms.db senza tabelle sms/pdu: schema non riconosciuto", sorgente_id=sid, dove=percorso.name)
                lettore(db, caso, es, sid, tipo)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("database illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
