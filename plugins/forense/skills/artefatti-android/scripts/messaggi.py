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

Allegati MMS: per ogni parte di `part` che non è il testo né il layout SMIL si scrive un hit "Allegati MMS Android"
(nostro): tipo MIME, nome (`name`, o `cl`/`fn`), percorso sul dispositivo (`_data`, in `app_parts/`), dimensione e
hash (MD5, SHA-1, SHA-256) del file e tipo dedotto dalla firma. Il file si cerca (1) nella cartella `app_parts` accanto
a `databases/` e, se manca, (2) nel registro dei file dell'acquisizione (`sorgente`: con un TAR `elabora-android.py` ha
già calcolato dimensione, hash e firma mentre l'archivio scorreva, senza scrivere il file). Il file letto in (1) si
legge in flusso e non si copia. Se il file non c'è l'hit porta solo i metadati (Presente: no). MAI il contenuto.

Allegati di Google Messages: per ogni parte di `parts` che non è testo né SMIL si scrive un hit "Allegati Google
Messages" (nostro): tipo MIME, nome (ultima parte dell'URI `uri`, o `file_name` se c'è), URI, dimensioni in pixel e,
se il file è nell'acquisizione, dimensione, hash e firma. Il file si cerca per nome tra i file dello stesso pacchetto
(`app_parts`, `files`, cache): prima su disco accanto al database (`app_parts`, letto in flusso), poi nel registro
dell'acquisizione (`lib/android.py: IndiceFile`, hash già calcolati da `elabora-android.py` mentre il TAR scorreva).
Un URI `content://mms/part/N` è una parte MMS del provider di sistema: si collega alla parte `N` di `mmssms.db`
(letta prima, nella stessa esecuzione) e ne prende hash e firma già trovati per l'allegato MMS; se `mmssms.db` non
c'è o la parte non ha il file, Presente = no. Ambiguo (due file con lo stesso nome) = non presente. Mai il contenuto.

Limiti: il contenuto degli allegati non si legge (solo tipo, dimensione, hash e firma). Gli RCS vivono in Google Messages
(protocollo diverso da SMS/MMS): sono letti come messaggi di Google Messages, con il protocollo riportato.
La direzione dei messaggi di Google Messages si ricava dal mittente (`sender_id` = `self_id`) e, se manca, dallo
stato; se non è determinabile resta "non determinata".
"""
import hashlib
import posixpath
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
from casodb import Campo  # noqa: E402

VERSIONE = "1.2"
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

CAMPI_ALLEGATI = [
    Campo("Tipo MIME", "testo", descrizione="content type dichiarato dalla parte (ct)"),
    Campo("Nome file", "testo", ruolo="nome_file", descrizione="name, o cl/fn se manca"),
    Campo("Percorso sul dispositivo", "testo", ruolo="percorso", descrizione="_data: di norma in app_parts/"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione", descrizione="del file in app_parts, se nell'acquisizione"),
    Campo("SHA-256", "testo", ruolo="hash"),
    Campo("MD5", "testo", ruolo="hash"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("Presente nell'acquisizione", "testo", descrizione="sì se il file di _data è nell'acquisizione"),
    Campo("Tipo dalla firma", "testo", descrizione="tipo MIME dedotto dai primi byte del file"),
    Campo("Coerente con il tipo dichiarato", "testo", descrizione="sì/no; vuoto se manca uno dei due tipi"),
    Campo("Fonte del file", "testo", in_impronta=False,
          descrizione="file letto in flusso da app_parts, oppure registro dell'acquisizione (hash calcolati dall'elaborazione)"),
    Campo("Indirizzo", "testo", descrizione="altra parte del messaggio MMS"),
    Campo("Direzione", "testo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="data del messaggio MMS (pdu.date)"),
    Campo("Conversazione", "testo"),
    Campo("Messaggio", "intero", descrizione="pdu._id del messaggio (part.mid)"),
    Campo("Posizione nel messaggio", "intero", descrizione="part.seq"),
]

_SMS_TIPO = {1: "Ricevuto", 2: "Inviato", 3: "Bozza", 4: "In uscita", 5: "Fallito", 6: "In coda"}
_MMS_BOX = {1: "Ricevuto", 2: "Inviato", 3: "Bozza", 4: "In uscita"}
CAMPI_ALLEGATI_BUGLE = [
    Campo("Tipo MIME", "testo", descrizione="content_type dichiarato dalla parte"),
    Campo("Nome file", "testo", ruolo="nome_file", descrizione="file_name o ultima parte dell'URI"),
    Campo("URI", "testo", ruolo="percorso", descrizione="uri della parte (content:// o file://)"),
    Campo("Larghezza (px)", "intero"),
    Campo("Altezza (px)", "intero"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione", descrizione="del file nell'acquisizione, se presente"),
    Campo("SHA-256", "testo", ruolo="hash"),
    Campo("MD5", "testo", ruolo="hash"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("Presente nell'acquisizione", "testo", descrizione="sì se un file con quel nome è nell'acquisizione"),
    Campo("Tipo dalla firma", "testo", descrizione="tipo MIME dedotto dai primi byte del file"),
    Campo("Coerente con il tipo dichiarato", "testo", descrizione="sì/no; vuoto se manca uno dei due tipi"),
    Campo("Fonte del file", "testo", in_impronta=False),
    Campo("Indirizzo", "testo", descrizione="altra parte del messaggio"),
    Campo("Direzione", "testo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="data del messaggio (ricezione o invio)"),
    Campo("Conversazione", "testo"),
    Campo("Messaggio", "intero", descrizione="messages._id (parts.message_id)"),
    Campo("Parte", "intero", descrizione="parts._id"),
]

_BUGLE_PROTO = {0: "SMS", 1: "MMS", 2: "MMS (notifica push)"}
_ADDR_FROM, _ADDR_TO = 137, 151


def _protocollo_bugle(n):
    if n is None:
        return None
    return _BUGLE_PROTO.get(n, f"altro (codice {n})")


def _testo_unico(pezzi):
    t = "\n".join(p for p in pezzi if p)
    return t or None


def _nome_base(dati):
    """Il nome del file di `_data` (ultima parte del percorso); None se vuoto o pericoloso."""
    if not isinstance(dati, str) or "\x00" in dati:
        return None
    nome = posixpath.basename(dati.replace("\\", "/"))
    return None if nome in ("", ".", "..") else nome


def _leggi_file(percorso):
    """Dimensione, hash e firma di un file letto in flusso (1 MiB per volta; niente si copia o si conserva)."""
    h = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
    n = 0
    testa = b""
    with open(percorso, "rb") as f:
        while blocco := f.read(1 << 20):
            if not n:
                testa = blocco[:64]
            n += len(blocco)
            for x in h:
                x.update(blocco)
    return {"dimensione": n, "md5": h[0].hexdigest(), "sha1": h[1].hexdigest(), "sha256": h[2].hexdigest(),
            "firma": android.tipo_da_firma(testa), "fonte": "file letto in flusso da app_parts"}


def _dal_registro(caso, sid_db, base):
    """Il file `base` di app_parts cercato nel registro delle sorgenti (dimensione, hash e firma già calcolati
    da `elabora-android.py` leggendo l'archivio in flusso). Si cerca prima accanto al database, poi in un'altra
    copia dello STESSO pacchetto (es. `data/user/10/<pacchetto>/app_parts/`: altro utente). Mai i file di altre app
    (Signal ha anche lui una cartella app_parts). None se non c'è o se è ambiguo."""
    r = caso.db.execute("SELECT percorso, padre_id FROM sorgente WHERE sorgente_id = ?", (sid_db,)).fetchone()
    if not r or not r["percorso"]:
        return None
    colonne = "dimensione, md5, sha1, sha256, tipo_rilevato"
    radice = posixpath.dirname(posixpath.dirname(r["percorso"]))
    sid = caso.cerca_sorgente(radice + "/app_parts/" + base, padre_id=r["padre_id"])
    if sid is not None:
        riga = caso.db.execute(f"SELECT {colonne} FROM sorgente WHERE sorgente_id = ?", (sid,)).fetchone()
    else:
        fine = "/" + posixpath.basename(radice) + "/app_parts/" + base
        esatto = fine.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        trovate = caso.db.execute(
            f"SELECT percorso, {colonne} FROM sorgente WHERE tipo = 'file' AND cancellato = 0 "
            "AND percorso LIKE ? ESCAPE '\\' COLLATE NOCASE", ("%" + esatto,)).fetchall()
        trovate = [t for t in trovate if t["percorso"].lower().endswith(fine.lower())]
        if len(trovate) != 1:
            return None
        riga = trovate[0]
    return {"dimensione": riga["dimensione"], "md5": riga["md5"], "sha1": riga["sha1"], "sha256": riga["sha256"],
            "firma": riga["tipo_rilevato"], "fonte": "registro dell'acquisizione (hash calcolati in flusso)"}


_PARTI_MMS: dict[int, dict] = {}        # part._id di mmssms.db -> dati del file (per gli URI content://mms/part/N)


def _dati_file_allegato(caso, es, percorso_db, sid_db, dati):
    """Dimensione, hash e firma del file di un allegato, o None se non è nell'acquisizione."""
    base = _nome_base(dati)
    if base is None:
        return None
    candidato = Path(percorso_db).parent.parent / "app_parts" / base
    if candidato.is_file() and not candidato.is_symlink():
        try:
            return _leggi_file(candidato)
        except OSError as e:
            es.errore("allegato non leggibile", sorgente_id=sid_db, dove=base, eccezione=e)
            return {"dimensione": None, "md5": None, "sha1": None, "sha256": None, "firma": None,
                    "fonte": "file presente ma non leggibile"}
    return _dal_registro(caso, sid_db, base)


def _hit_allegato(es, tipo, sid, parte, file, pdu, indirizzo, direzione):
    if file and isinstance(parte["_id"], int):
        _PARTI_MMS[parte["_id"]] = file
    nome = parte["name"] or parte["cl"] or parte["fn"]
    firma = file["firma"] if file else None
    dichiarato = (parte["ct"] or "").lower()
    if firma and dichiarato:
        coerente = "sì" if firma == dichiarato or firma.split("/")[0] == dichiarato.split("/")[0] else "no"
    else:
        coerente = None
    valori = {
        "Tipo MIME": parte["ct"], "Nome file": nome, "Percorso sul dispositivo": parte["_data"],
        "Dimensione (byte)": file["dimensione"] if file else None, "SHA-256": file["sha256"] if file else None,
        "MD5": file["md5"] if file else None, "SHA-1": file["sha1"] if file else None,
        "Presente nell'acquisizione": "sì" if file else "no", "Tipo dalla firma": firma,
        "Coerente con il tipo dichiarato": coerente, "Fonte del file": file["fonte"] if file else None,
        "Indirizzo": indirizzo, "Direzione": direzione,
        "Data/Ora" + UTC: android.secondi(pdu["date"]) if pdu else None,
        "Conversazione": pdu["thread_id"] if pdu else None, "Messaggio": parte["mid"], "Posizione nel messaggio": parte["seq"],
    }
    es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"part(_id: {parte['_id']})",
           scostamento=parte["_id"] if isinstance(parte["_id"], int) else None)


def _coerente(firma, dichiarato):
    dichiarato = (dichiarato or "").lower()
    if not (firma and dichiarato):
        return None
    return "sì" if firma == dichiarato or firma.split("/")[0] == dichiarato.split("/")[0] else "no"


def _nome_da_uri(uri):
    """L'ultima parte del percorso di un URI (decodificata), o None. Solo il nome, mai il percorso."""
    if not isinstance(uri, str) or "\x00" in uri:
        return None
    return _nome_base(unquote(urlparse(uri).path))


def _file_bugle(caso, es, sid, indice, radice, percorso_db, uri, nome):
    """Dimensione, hash e firma del file di una parte di Google Messages, o None.

    `content://mms/part/N`: la parte N del provider di sistema, già letta da `_telephony` (se `mmssms.db` c'era).
    Gli altri URI: su disco (`app_parts` accanto al database), poi nel registro per nome."""
    if isinstance(uri, str) and uri.startswith("content://mms/part/"):
        try:
            file = _PARTI_MMS.get(int(uri.rsplit("/", 1)[-1]))
        except ValueError:
            return None
        return dict(file, fonte="parte MMS del provider di sistema (" + file["fonte"] + ")") if file else None
    if nome is None or not isinstance(uri, str):
        return None
    candidato = Path(percorso_db).parent.parent / "app_parts" / nome
    if candidato.is_file() and not candidato.is_symlink():
        try:
            return _leggi_file(candidato)
        except OSError as e:
            es.errore("allegato non leggibile", sorgente_id=sid, dove=nome, eccezione=e)
            return {"dimensione": None, "md5": None, "sha1": None, "sha256": None, "firma": None,
                    "fonte": "file presente ma non leggibile"}
    riga = indice.cerca(nome, radice)
    return android.IndiceFile.dati(riga) if riga is not None else None


def _telephony(db, caso, es, sid, tipo, percorso, tipo_allegati, *_resto):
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
    parti: dict[int, list[dict]] = {}
    for p in db.leggi("part", ["_id", "mid", "seq", "ct", "name", "cl", "fn", "_data", "text"], ordine="seq"):
        if p["mid"] is None:
            continue
        if (p["ct"] or "").lower() == "text/plain":
            testi.setdefault(p["mid"], []).append(p["text"])
        elif p["ct"] and p["ct"].lower() != "application/smil":
            allegati.setdefault(p["mid"], []).append(p["ct"])
            parti.setdefault(p["mid"], []).append(p)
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
        for p in parti.pop(r["_id"], []):
            _hit_allegato(es, tipo_allegati, sid, p, _dati_file_allegato(caso, es, percorso, sid, p["_data"]), r,
                          valori["Indirizzo"], valori["Direzione"])
            n += 1
    for _mid, orfane in parti.items():                  # parti il cui messaggio (pdu) non c'è più
        for p in orfane:
            _hit_allegato(es, tipo_allegati, sid, p, _dati_file_allegato(caso, es, percorso, sid, p["_data"]), None,
                          None, None)
            n += 1
    return n


def _bugle(db, caso, es, sid, tipo, percorso, _tipo_mms, tipo_allegati):
    radice_db = caso.db.execute("SELECT percorso FROM sorgente WHERE sorgente_id = ?", (sid,)).fetchone()["percorso"]
    radice = posixpath.dirname(posixpath.dirname(radice_db.replace("\\", "/"))) if radice_db else None
    indice = android.IndiceFile(caso, ["/com.google.android.apps.messaging/"])
    parti_file: dict[int, list[dict]] = {}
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
    for p in db.leggi("parts", ["_id", "message_id", "text", "content_type", "uri", "file_name", "width", "height"],
                      ordine="_id"):
        if p["message_id"] is None:
            continue
        ct = (p["content_type"] or "").lower()
        if ct in ("text/plain", "") and p["text"]:
            testi.setdefault(p["message_id"], []).append(p["text"])
        elif ct and ct not in ("text/plain", "application/smil"):
            allegati.setdefault(p["message_id"], []).append(p["content_type"])
            parti_file.setdefault(p["message_id"], []).append(p)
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
        for p in parti_file.pop(r["_id"], []):
            n += _hit_allegato_bugle(caso, es, sid, tipo_allegati, p, indice, radice, percorso,
                                     valori["Indirizzo"], direzione, valori["Data/Ora" + UTC], r["conversation_id"])
    for orfane in parti_file.values():                  # parti il cui messaggio non c'è più
        for p in orfane:
            n += _hit_allegato_bugle(caso, es, sid, tipo_allegati, p, indice, radice, percorso, None, None, None, None)
    return n


def _hit_allegato_bugle(caso, es, sid, tipo, p, indice, radice, percorso, indirizzo, direzione, data, conversazione):
    uri = p["uri"] if isinstance(p["uri"], str) else None
    nome = p["file_name"] or _nome_da_uri(uri)
    file = _file_bugle(caso, es, sid, indice, radice, percorso, uri, _nome_base(nome) if nome else None)
    firma = file["firma"] if file else None
    valori = {
        "Tipo MIME": p["content_type"], "Nome file": nome, "URI": uri, "Larghezza (px)": _px(p["width"]),
        "Altezza (px)": _px(p["height"]), "Dimensione (byte)": file["dimensione"] if file else None,
        "SHA-256": file["sha256"] if file else None, "MD5": file["md5"] if file else None,
        "SHA-1": file["sha1"] if file else None, "Presente nell'acquisizione": "sì" if file else "no",
        "Tipo dalla firma": firma, "Coerente con il tipo dichiarato": _coerente(firma, p["content_type"]),
        "Fonte del file": file["fonte"] if file else None, "Indirizzo": indirizzo, "Direzione": direzione,
        "Data/Ora" + UTC: data, "Conversazione": conversazione, "Messaggio": p["message_id"], "Parte": p["_id"],
    }
    es.hit(tipo, valori, sid, posizione="tabella_riga", valore_posizione=f"parts(_id: {p['_id']})",
           scostamento=p["_id"] if isinstance(p["_id"], int) else None)
    return 1


def _px(n):
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else None


def elabora(caso, es, file, args):
    _PARTI_MMS.clear()
    file = sorted(file, key=lambda p: (p.name.lower() != "mmssms.db", str(p)))        # prima il provider di sistema
    tipo = caso.definisci_tipo("Messaggi Android", "Nostri", CAMPI, parser="messaggi-android",
                               descrizione="SMS/MMS del provider di sistema e messaggi di Google Messages")
    tipo_allegati = caso.definisci_tipo("Allegati MMS Android", "Nostri", CAMPI_ALLEGATI, parser="messaggi-android",
                                        descrizione="Allegati degli MMS: tipo, nome, dimensione e hash del file in app_parts")
    tipo_allegati_bugle = caso.definisci_tipo(
        "Allegati Google Messages", "Nostri", CAMPI_ALLEGATI_BUGLE, parser="messaggi-android",
        descrizione="Allegati di Google Messages (bugle_db, tabella parts): tipo, nome, URI e, se nel file, dimensione e hash")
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
                lettore(db, caso, es, sid, tipo, percorso, tipo_allegati, tipo_allegati_bugle)
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("database illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
