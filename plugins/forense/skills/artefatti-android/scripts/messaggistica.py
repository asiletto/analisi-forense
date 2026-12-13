# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser delle app di messaggistica di terze parti di un telefono Android: WhatsApp, Telegram, Signal.

    uv run messaggistica.py --caso CASO --ingresso CARTELLA [--ambito TESTO]

Fonti (partizione /data già decifrata; i percorsi valgono anche sotto `data/user/<n>/`):
- WhatsApp (`com.whatsapp`, e `com.whatsapp.w4b`): `databases/msgstore.db` e `databases/wa.db`, con il WAL.
  * messaggi: tabella `message` (versioni recenti) oppure `messages` (vecchie): le due si leggono con PRAGMA
    table_info, una colonna assente vale NULL. Un hit per messaggio.
  * chat: `chat` (recenti) o `chat_list` (vecchie), con soggetto, date, conteggio dei messaggi e partecipanti dei
    gruppi (`group_participant_user` con `jid`, oppure `group_participants`).
  * contatti: `wa_contacts` di `wa.db` (numero, nome rubrica, nome WhatsApp, stato testuale).
  * chiamate: `call_log` (controparte, voce/video, durata, esito grezzo).
  * allegati: `message_media` (recenti) o le colonne `media_*` di `messages` (vecchie): tipo, nome, percorso
    relativo, dimensione dichiarata, **hash dichiarato** (`file_hash`, SHA-256 in base64, riportato anche in
    esadecimale). Se il file è nell'acquisizione (di norma `Android/media/com.whatsapp/WhatsApp/<percorso>`)
    dimensione, hash e firma vengono dal registro delle sorgenti, calcolati in flusso da `elabora-android.py`:
    il file non si legge né si scrive e si dice se l'hash coincide con il dichiarato. La chiave di cifratura del
    media (`media_key`) non si legge e non si salva. Mai il contenuto.
- Telegram (`org.telegram.messenger`, `.web`): `files/cache4.db`, con il WAL.
  * `messages_v2` (o `messages`): id, dialogo, data, direzione, stati; **testo e mittente** dal blob TL
    (`data`). Il blob si decodifica solo se coerente: il TL del messaggio ricomincia con il costruttore, i flag e un
    id che deve essere uguale a `mid`; la data nel TL deve essere uguale a `date`. Percorso esatto per i messaggi
    `message#38116ee0` (e gli analoghi con un solo campo flags) senza inoltro, risposta o bot; con inoltro o risposta
    il campo della data si cerca (stesso valore della colonna `date`, allineato a 4 byte, seguito da una stringa
    valida) e il risultato è dichiarato "parziale". Tutto il resto del TL (media, entità, reazioni, tastiere) non si
    decodifica e lo dice il campo "Decodifica TL".
  * `dialogs` (dialoghi) e `chats` (gruppi e canali noti), `users` (nome e nome utente dal campo `name`, scritto
    "nome;;;utente"). I blob TL di `users`/`chats`/`dialogs` non si decodificano.
- Signal (`org.thoughtcrime.securesms`): il database `signal.db` è cifrato con SQLCipher e la chiave sta nel keystore
  hardware (Android Keystore): NON si tenta di decifrarlo. Si registra solo la presenza dell'app e dei file.
- Copie di backup cifrate di WhatsApp (`msgstore*.db.crypt14/15`, `*.crypt*`): non si decifrano, solo presenza,
  dimensione e hash.
  La presenza si ricava dal registro delle sorgenti (`sorgente`), perché quei file non si scrivono sul disco di
  lavoro: il parser parte se c'è almeno un database leggibile o, su una cartella, `signal.db`; con un archivio TAR
  e la sola Signal (nessun altro database) non scatta: limite dichiarato.

Tipi prodotti (tutti "Nostri": lo strumento di riferimento non ha nomi consolidati per queste app):
"Messaggi WhatsApp", "Chat WhatsApp", "Contatti WhatsApp", "Chiamate WhatsApp", "Allegati WhatsApp",
"Messaggi Telegram", "Dialoghi Telegram", "Utenti Telegram", "App di messaggistica Android".

Date: WhatsApp in millisecondi, Telegram in secondi, tutte UTC; una data zero non si salva. Gli identificativi (JID,
numeri, id utente) sono quelli dell'account, non di una persona identificata.

Limiti: non decodifica TL di media, entità, reazioni, messaggi cancellati; il significato dei codici di stato
(`status`, `call_result`, `read_state`...) non è verificato su un'acquisizione per ogni versione: si riporta il
codice grezzo. I messaggi cancellati dall'app che restano nelle pagine libere del database non si recuperano.
"""
import base64
import binascii
import posixpath
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import android            # noqa: E402
import casodb             # noqa: E402
import parser_comune      # noqa: E402
import tempo              # noqa: E402
from casodb import Campo  # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"

# ------------------------------------------------------------------ campi

CAMPI_MSG_WA = [
    Campo("Chat (JID)", "testo", descrizione="identificativo della chat (numero@s.whatsapp.net, id@g.us...)"),
    Campo("Nome chat", "testo", descrizione="soggetto del gruppo o nome del contatto in rubrica"),
    Campo("Tipo chat", "testo", descrizione="individuale / gruppo / lista broadcast / stato / canale"),
    Campo("Direzione", "testo", descrizione="Inviato / Ricevuto"),
    Campo("Mittente (JID)", "testo", descrizione="chi ha scritto: l'altra parte, o chi scrive in un gruppo"),
    Campo("Nome mittente", "testo"),
    Campo("Testo", "testo", ruolo="testo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="timestamp del messaggio"),
    Campo("Data ricezione" + UTC, "data", descrizione="received_timestamp"),
    Campo("Tipo messaggio", "testo", descrizione="testo, immagine, audio, video, documento..."),
    Campo("Codice tipo", "intero", descrizione="message_type / media_wa_type"),
    Campo("Stato", "testo", descrizione="codice di stato grezzo"),
    Campo("Con stella", "testo"),
    Campo("ID messaggio", "testo", descrizione="key_id"),
    Campo("Con allegato", "testo"),
    Campo("Origine", "testo", descrizione="tabella di origine (message oppure messages)"),
]

CAMPI_CHAT_WA = [
    Campo("Chat (JID)", "testo"),
    Campo("Nome chat", "testo"),
    Campo("Tipo chat", "testo"),
    Campo("Creata" + UTC, "data"),
    Campo("Ultima attività" + UTC, "data", ruolo="data_evento", descrizione="sort_timestamp"),
    Campo("Archiviata", "testo"),
    Campo("Nascosta", "testo"),
    Campo("Messaggi non letti", "intero"),
    Campo("Messaggi nel database", "intero", ruolo="conteggio"),
    Campo("Partecipanti", "elenco", descrizione="JID dei partecipanti del gruppo (amministratori contrassegnati)"),
    Campo("Numero di partecipanti", "intero"),
]

CAMPI_CONTATTI_WA = [
    Campo("JID", "testo"),
    Campo("Numero", "testo"),
    Campo("Nome in rubrica", "testo", descrizione="display_name"),
    Campo("Nome WhatsApp", "testo", descrizione="wa_name: il nome scelto dall'utente"),
    Campo("Nome", "testo"),
    Campo("Cognome", "testo"),
    Campo("Azienda", "testo"),
    Campo("Utente WhatsApp", "testo"),
    Campo("Stato testuale", "testo", descrizione="la frase «info» del profilo"),
    Campo("Data stato" + UTC, "data", ruolo="data_evento"),
]

CAMPI_CHIAMATE_WA = [
    Campo("Controparte (JID)", "testo"),
    Campo("Nome controparte", "testo"),
    Campo("Direzione", "testo", descrizione="Effettuata / Ricevuta"),
    Campo("Tipo", "testo", descrizione="voce / video"),
    Campo("Durata (s)", "intero"),
    Campo("Esito (codice)", "intero", descrizione="call_result, codice grezzo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento"),
    Campo("ID chiamata", "testo"),
    Campo("Byte trasferiti", "intero"),
    Campo("Gruppo (JID)", "testo", descrizione="chiamata di gruppo: JID del gruppo"),
]

CAMPI_ALLEGATI_WA = [
    Campo("Tipo MIME", "testo"),
    Campo("Nome file", "testo", ruolo="nome_file", descrizione="media_name, o ultima parte del percorso"),
    Campo("Percorso relativo", "testo", ruolo="percorso", descrizione="file_path, relativo alla cartella WhatsApp"),
    Campo("Dimensione dichiarata (byte)", "intero", descrizione="file_size"),
    Campo("Hash dichiarato (SHA-256, base64)", "testo", ruolo="hash", descrizione="file_hash / media_hash"),
    Campo("Hash dichiarato (SHA-256)", "testo", ruolo="hash", descrizione="lo stesso, in esadecimale"),
    Campo("Durata (s)", "intero"),
    Campo("Larghezza (px)", "intero"),
    Campo("Altezza (px)", "intero"),
    Campo("Didascalia", "testo"),
    Campo("Presente nell'acquisizione", "testo", descrizione="sì se il file è nel registro dell'acquisizione"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione", descrizione="del file nell'acquisizione"),
    Campo("SHA-256", "testo", ruolo="hash"),
    Campo("MD5", "testo", ruolo="hash"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("Hash coincide con il dichiarato", "testo", descrizione="sì/no; vuoto se manca uno dei due"),
    Campo("Tipo dalla firma", "testo"),
    Campo("Coerente con il tipo dichiarato", "testo"),
    Campo("Fonte del file", "testo", in_impronta=False),
    Campo("Chat (JID)", "testo"),
    Campo("Direzione", "testo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento", descrizione="data del messaggio"),
    Campo("Tipo messaggio", "testo"),
    Campo("Messaggio", "intero", descrizione="_id del messaggio"),
]

CAMPI_MSG_TG = [
    Campo("Dialogo", "intero", descrizione="uid: utente (>0), gruppo (<0) o canale (-100...)"),
    Campo("Nome dialogo", "testo"),
    Campo("ID messaggio", "intero", descrizione="mid"),
    Campo("Mittente (ID)", "intero", descrizione="from_id del TL; se manca, l'altra parte del dialogo (ricevuti)"),
    Campo("Nome mittente", "testo"),
    Campo("Direzione", "testo"),
    Campo("Testo", "testo", ruolo="testo"),
    Campo("Data/Ora" + UTC, "data", ruolo="data_evento"),
    Campo("Tipo", "testo", descrizione="messaggio / messaggio di servizio / sconosciuto"),
    Campo("Con media", "testo", descrizione="la colonna media è diversa da zero"),
    Campo("Risposta a (ID)", "intero", descrizione="reply_to_message_id"),
    Campo("Inoltri", "intero", descrizione="forwards"),
    Campo("Stato lettura", "intero", descrizione="read_state grezzo"),
    Campo("Stato invio", "intero", descrizione="send_state grezzo"),
    Campo("Decodifica TL", "testo", descrizione="completa / parziale (data cercata) / non decodificabile / non coerente"),
    Campo("Costruttore TL", "testo", descrizione="primi 4 byte del blob, esadecimale"),
]

CAMPI_DIALOGHI_TG = [
    Campo("Dialogo", "intero"),
    Campo("Tipo", "testo", descrizione="utente / gruppo / canale"),
    Campo("Nome", "testo"),
    Campo("Ultimo messaggio (ID)", "intero"),
    Campo("Data ultimo messaggio" + UTC, "data", ruolo="data_evento", descrizione="dialogs.date"),
    Campo("Messaggi non letti", "intero"),
    Campo("Fissato", "testo"),
    Campo("Cartella", "intero", descrizione="folder_id"),
    Campo("Origine", "testo", descrizione="dialogo (tabella dialogs) oppure chat nota (tabella chats, senza dialogo)"),
]

CAMPI_UTENTI_TG = [
    Campo("ID utente", "intero"),
    Campo("Nome", "testo", ruolo="utente", descrizione="nome e cognome come memorizzati"),
    Campo("Nome utente", "testo", descrizione="@nome pubblico, se c'è"),
    Campo("Stato (grezzo)", "intero", descrizione="colonna status, non interpretata"),
]

CAMPI_APP = [
    Campo("App", "testo", ruolo="programma"),
    Campo("Pacchetto", "testo"),
    Campo("Elemento", "testo", ruolo="percorso", descrizione="riepilogo dell'app oppure percorso del file"),
    Campo("Categoria", "testo"),
    Campo("File nell'acquisizione", "intero", ruolo="conteggio", descrizione="solo nel riepilogo"),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione"),
    Campo("SHA-256", "testo", ruolo="hash"),
    Campo("MD5", "testo", ruolo="hash"),
    Campo("SHA-1", "testo", ruolo="hash"),
    Campo("Modificato" + UTC, "data", ruolo="data_modifica", descrizione="data del file nell'acquisizione"),
    Campo("Limite dichiarato", "testo"),
]

# ------------------------------------------------------------------ codici

TIPO_MSG_WA = {0: "testo", 1: "immagine", 2: "audio", 3: "video", 4: "contatto", 5: "posizione", 7: "messaggio di sistema",
               9: "documento", 13: "GIF", 15: "messaggio eliminato", 16: "posizione in tempo reale", 20: "sticker"}

APP = {"com.whatsapp": "WhatsApp", "com.whatsapp.w4b": "WhatsApp Business", "org.telegram.messenger": "Telegram",
       "org.telegram.messenger.web": "Telegram (versione web)", "org.thoughtcrime.securesms": "Signal"}

LIMITE_SIGNAL = ("Database cifrato con SQLCipher; la chiave sta nel keystore hardware di Android: non si tenta di "
                 "decifrarlo. Solo presenza e metadati del file.")
LIMITE_CRYPT = "Copia di backup cifrata di WhatsApp (crypt): non si decifra. Solo presenza, dimensione e hash."

# costruttori TL dei Peer: (id a 64 bit?, tipo)
PEER_TL = {0x59511722: (8, "utente"), 0x36C6019A: (8, "gruppo"), 0xA2A5371E: (8, "canale"),
           0x9DB1BC6D: (4, "utente"), 0xBAD0E5BB: (4, "gruppo"), 0xBDDDE532: (4, "canale")}
TL_MESSAGGIO = (0x38116EE0,)           # message#38116ee0: flags, id, from_id?, peer_id, fwd?, via_bot?, reply?, date, message
TL_SERVIZIO = (0x2B085862,)            # messageService#2b085862: flags, id, from_id?, peer_id, reply?, date, action


def tipo_jid(jid):
    """individuale / gruppo / lista broadcast / stato / canale dal dominio di un JID WhatsApp."""
    if not isinstance(jid, str) or "@" not in jid:
        return None
    utente, _, dominio = jid.partition("@")
    if dominio == "g.us":
        return "gruppo"
    if utente == "status" and dominio == "broadcast":
        return "stato"
    if dominio == "broadcast":
        return "lista broadcast"
    if dominio == "newsletter":
        return "canale"
    return "individuale"


def b64_hex(valore):
    """Un SHA-256 in base64 (come lo dichiara WhatsApp) -> esadecimale; None se non è un SHA-256 valido."""
    if not isinstance(valore, str):
        return None
    try:
        grezzo = base64.b64decode(valore, validate=True)
    except (binascii.Error, ValueError):
        return None
    return grezzo.hex() if len(grezzo) == 32 else None


def _coerente(firma, dichiarato):
    dichiarato = (dichiarato or "").lower()
    if not (firma and dichiarato):
        return None
    return "sì" if firma == dichiarato or firma.split("/")[0] == dichiarato.split("/")[0] else "no"


def _nome_tipo(codice):
    if codice is None:
        return None
    return TIPO_MSG_WA.get(codice, f"altro (codice {codice})")


def _intero(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# ------------------------------------------------------------------ TL di Telegram

def tl_stringa(dati, pos):
    """Una stringa TL a `pos`: (bytes, posizione successiva) oppure None se non è ben formata."""
    if pos >= len(dati):
        return None
    n = dati[pos]
    inizio = pos + 1
    if n == 254:
        if pos + 4 > len(dati):
            return None
        n = int.from_bytes(dati[pos + 1:pos + 4], "little")
        inizio = pos + 4
    fine = inizio + n
    if fine > len(dati):
        return None
    resto = (fine - pos) % 4                       # prefisso e dati si completano a un multiplo di 4 byte
    return bytes(dati[inizio:fine]), fine + (4 - resto if resto else 0)


def _peer(dati, pos):
    """(tipo, id, posizione successiva) di un Peer TL, o None se il costruttore è sconosciuto o il blob è corto."""
    if pos + 4 > len(dati):
        return None
    cons = struct.unpack_from("<I", dati, pos)[0]
    if cons not in PEER_TL:
        return None
    larghezza, tipo = PEER_TL[cons]
    if pos + 4 + larghezza > len(dati):
        return None
    ident = int.from_bytes(dati[pos + 4:pos + 4 + larghezza], "little")
    return tipo, ident, pos + 4 + larghezza


def _testo_valido(grezzo):
    try:
        return grezzo.decode("utf-8")
    except UnicodeDecodeError:
        return None


def decodifica_messaggio_tl(dati, mid, data):
    """Decodifica il blob TL di un messaggio di Telegram. Restituisce un dizionario:

    `costruttore` (int), `esito` ("completa", "parziale", "non coerente", "non decodificabile"), `servizio` (bool),
    `testo`, `mittente` ((tipo, id) o None), `in_uscita` (flag out, o None).

    Si decodifica solo ciò che si può controllare: l'id nel TL deve essere uguale a `mid` e la data a `data`.
    """
    r = {"costruttore": None, "esito": "non decodificabile", "servizio": False, "testo": None, "mittente": None,
         "in_uscita": None}
    if not isinstance(dati, (bytes, bytearray)) or len(dati) < 16:
        return r
    cons, flags, ident = struct.unpack_from("<IIi", dati, 0)
    r["costruttore"] = cons
    if cons not in TL_MESSAGGIO + TL_SERVIZIO:
        return r
    r["servizio"] = cons in TL_SERVIZIO
    if ident != mid:
        r["esito"] = "non coerente"
        return r
    r["in_uscita"] = bool(flags & 0x2)
    pos = 12
    if flags & 0x100:                                             # from_id
        peer = _peer(dati, pos)
        if peer is None:
            return r
        r["mittente"] = peer[:2]
        pos = peer[2]
    peer = _peer(dati, pos)                                        # peer_id
    if peer is None:
        return r
    pos = peer[2]
    esatto = not flags & (0x4 | 0x8)                               # senza inoltro né risposta la strada è nota
    if esatto:
        if not r["servizio"] and flags & 0x800:                    # via_bot_id: long
            pos += 8
        if pos + 4 <= len(dati) and struct.unpack_from("<I", dati, pos)[0] == data:
            pos += 4
        else:
            esatto = False
    if not esatto:                                                 # inoltro/risposta: la data si cerca
        pos = None
        for candidato in range(peer[2], len(dati) - 4, 4):
            if struct.unpack_from("<I", dati, candidato)[0] == data and (
                    r["servizio"] or tl_stringa(dati, candidato + 4) is not None):
                pos = candidato + 4
                break
        if pos is None:
            r["esito"] = "non coerente"
            return r
    r["esito"] = "completa" if esatto else "parziale"
    if r["servizio"]:
        return r
    lettura = tl_stringa(dati, pos)
    testo = _testo_valido(lettura[0]) if lettura else None
    if testo is None:
        r["esito"] = "non decodificabile"
        return r
    r["testo"] = testo or None
    return r


# ------------------------------------------------------------------ WhatsApp

def _hit_non_vuoto(es, tipo, valori, sid, **posizione):
    """Scrive l'hit solo se almeno un valore c'è (una riga di sole colonne vuote non è un artefatto). 1 se scritto."""
    if all(v is None for v in valori.values()):
        return 0
    es.hit(tipo, valori, sid, **posizione)
    return 1


def _jid_da_riga(r):
    return r["raw_string"] or (f"{r['user']}@{r['server']}" if r["user"] and r["server"] else None)


def _wa_contatti(db, caso, es, sid, T, nomi):
    n = 0
    for r in db.leggi("wa_contacts", ["_id", "jid", "is_whatsapp_user", "status", "status_timestamp", "number",
                                      "display_name", "given_name", "family_name", "wa_name", "company"], ordine="_id"):
        if r["jid"]:
            nomi[r["jid"]] = r["display_name"] or r["wa_name"]
        valori = {
            "JID": r["jid"], "Numero": r["number"], "Nome in rubrica": r["display_name"], "Nome WhatsApp": r["wa_name"],
            "Nome": r["given_name"], "Cognome": r["family_name"], "Azienda": r["company"],
            "Utente WhatsApp": android.si_no(r["is_whatsapp_user"]), "Stato testuale": r["status"],
            "Data stato" + UTC: android.ms(r["status_timestamp"]),
        }
        n += _hit_non_vuoto(es, T["contatti_wa"], valori, sid, posizione="tabella_riga",
                            valore_posizione=f"wa_contacts(_id: {r['_id']})", scostamento=_intero(r["_id"]))
    return n


def _wa_msgstore(db, caso, es, sid, T, nomi):
    tabelle = db.tabelle()
    jid = {r["_id"]: _jid_da_riga(r) for r in db.leggi("jid", ["_id", "raw_string", "user", "server"])}
    chat_jid: dict[int, str | None] = {}                 # chat._id -> JID
    chat_righe = []
    if "chat" in tabelle:
        for r in db.leggi("chat", ["_id", "jid_row_id", "subject", "created_timestamp", "sort_timestamp", "archived",
                                   "hidden", "unseen_message_count"], ordine="_id"):
            chat_jid[r["_id"]] = jid.get(r["jid_row_id"])
            chat_righe.append({"id": r["_id"], "jid": chat_jid[r["_id"]], "soggetto": r["subject"],
                               "creata": r["created_timestamp"], "ultima": r["sort_timestamp"],
                               "archiviata": r["archived"], "nascosta": r["hidden"], "non_letti": r["unseen_message_count"],
                               "tabella": "chat"})
    if "chat_list" in tabelle:
        for r in db.leggi("chat_list", ["_id", "key_remote_jid", "subject", "creation", "sort_timestamp", "archived",
                                        "unseen_msg_count"], ordine="_id"):
            chat_righe.append({"id": r["_id"], "jid": r["key_remote_jid"], "soggetto": r["subject"],
                               "creata": r["creation"], "ultima": r["sort_timestamp"], "archiviata": r["archived"],
                               "nascosta": None, "non_letti": r["unseen_msg_count"], "tabella": "chat_list"})
    n = 0
    conteggio: dict[str | None, int] = {}
    messaggi: dict[int, dict] = {}                       # _id -> chat, direzione, data, tipo (per gli allegati)

    def nome_chat(j, soggetto=None):
        return soggetto or nomi.get(j)

    def scrivi(r, origine, chat, da_me, mittente, testo, ts, ricevuto, codice, stato, stella, key, allegato):
        nonlocal n
        valori = {
            "Chat (JID)": chat, "Nome chat": nome_chat(chat, soggetti.get(chat)), "Tipo chat": tipo_jid(chat),
            "Direzione": None if da_me is None else ("Inviato" if da_me else "Ricevuto"),
            "Mittente (JID)": mittente, "Nome mittente": nomi.get(mittente), "Testo": testo,
            "Data/Ora" + UTC: android.ms(ts), "Data ricezione" + UTC: android.ms(ricevuto),
            "Tipo messaggio": _nome_tipo(codice), "Codice tipo": _intero(codice), "Stato": stato,
            "Con stella": android.si_no(stella), "ID messaggio": key, "Con allegato": "sì" if allegato else "no",
            "Origine": origine,
        }
        es.hit(T["messaggi_wa"], valori, sid, posizione="tabella_riga", valore_posizione=f"{origine}(_id: {r['_id']})",
               scostamento=_intero(r["_id"]))
        conteggio[chat] = conteggio.get(chat, 0) + 1
        messaggi[(origine, r["_id"])] = {"chat": chat, "direzione": valori["Direzione"], "data": valori["Data/Ora" + UTC],
                                         "tipo": valori["Tipo messaggio"]}
        n += 1

    soggetti = {c["jid"]: c["soggetto"] for c in chat_righe if c["soggetto"]}
    if "message" in tabelle:
        for r in db.leggi("message", ["_id", "chat_row_id", "from_me", "key_id", "sender_jid_row_id", "status",
                                      "timestamp", "received_timestamp", "message_type", "text_data", "starred"],
                          ordine="_id"):
            chat = chat_jid.get(r["chat_row_id"])
            da_me = bool(r["from_me"]) if r["from_me"] is not None else None
            mittente = jid.get(r["sender_jid_row_id"]) or (None if da_me else chat)
            scrivi(r, "message", chat, da_me, mittente, r["text_data"], r["timestamp"], r["received_timestamp"],
                   r["message_type"], r["status"], r["starred"], r["key_id"], r["message_type"] in (1, 2, 3, 9, 13, 20))
    if "messages" in tabelle:
        for r in db.leggi("messages", ["_id", "key_remote_jid", "key_from_me", "key_id", "status", "data", "timestamp",
                                       "received_timestamp", "media_wa_type", "remote_resource", "starred"],
                          ordine="_id"):
            da_me = bool(r["key_from_me"]) if r["key_from_me"] is not None else None
            mittente = r["remote_resource"] or (None if da_me else r["key_remote_jid"])
            scrivi(r, "messages", r["key_remote_jid"], da_me, mittente, r["data"], r["timestamp"],
                   r["received_timestamp"], r["media_wa_type"], r["status"], r["starred"], r["key_id"],
                   (r["media_wa_type"] or 0) > 0 and r["media_wa_type"] != 7)
    # partecipanti dei gruppi
    partecipanti: dict[str | None, list[str]] = {}
    if "group_participant_user" in tabelle:
        for r in db.leggi("group_participant_user", ["group_jid_row_id", "user_jid_row_id", "rank"], ordine="_id"):
            u = jid.get(r["user_jid_row_id"])
            if u:
                partecipanti.setdefault(jid.get(r["group_jid_row_id"]), []).append(
                    u + (" (amministratore)" if (r["rank"] or 0) > 0 else ""))
    if "group_participants" in tabelle:
        for r in db.leggi("group_participants", ["gjid", "jid", "admin"], ordine="_id"):
            u = r["jid"] or "(proprio account)"
            partecipanti.setdefault(r["gjid"], []).append(u + (" (amministratore)" if (r["admin"] or 0) > 0 else ""))
    for c in chat_righe:
        elenco = partecipanti.get(c["jid"], [])
        valori = {
            "Chat (JID)": c["jid"], "Nome chat": nome_chat(c["jid"], c["soggetto"]), "Tipo chat": tipo_jid(c["jid"]),
            "Creata" + UTC: android.ms(c["creata"]), "Ultima attività" + UTC: android.ms(c["ultima"]),
            "Archiviata": android.si_no(c["archiviata"]), "Nascosta": android.si_no(c["nascosta"]),
            "Messaggi non letti": _intero(c["non_letti"]), "Messaggi nel database": conteggio.get(c["jid"], 0),
            "Partecipanti": elenco or None, "Numero di partecipanti": len(elenco) if elenco else None,
        }
        es.hit(T["chat_wa"], valori, sid, posizione="tabella_riga",
               valore_posizione=f"{c['tabella']}(_id: {c['id']})", scostamento=_intero(c["id"]))
        n += 1
    # chiamate
    for r in db.leggi("call_log", ["_id", "jid_row_id", "from_me", "call_id", "timestamp", "video_call", "duration",
                                   "call_result", "bytes_transferred", "group_jid_row_id"], ordine="_id"):
        controparte = jid.get(r["jid_row_id"])
        valori = {
            "Controparte (JID)": controparte, "Nome controparte": nomi.get(controparte),
            "Direzione": None if r["from_me"] is None else ("Effettuata" if r["from_me"] else "Ricevuta"),
            "Tipo": None if r["video_call"] is None else ("video" if r["video_call"] else "voce"),
            "Durata (s)": _intero(r["duration"]), "Esito (codice)": _intero(r["call_result"]),
            "Data/Ora" + UTC: android.ms(r["timestamp"]), "ID chiamata": r["call_id"],
            "Byte trasferiti": _intero(r["bytes_transferred"]), "Gruppo (JID)": jid.get(r["group_jid_row_id"]),
        }
        n += _hit_non_vuoto(es, T["chiamate_wa"], valori, sid, posizione="tabella_riga",
                            valore_posizione=f"call_log(_id: {r['_id']})", scostamento=_intero(r["_id"]))
    n += _wa_allegati(db, caso, es, sid, T, messaggi, tabelle)
    return n


def _wa_allegati(db, caso, es, sid, T, messaggi, tabelle):
    indice = android.IndiceFile(caso, ["/com.whatsapp/", "/com.whatsapp.w4b/", "/WhatsApp/"])
    righe = []
    if "message_media" in tabelle:
        for r in db.leggi("message_media", ["message_row_id", "file_path", "file_size", "mime_type", "media_name",
                                            "file_hash", "media_duration", "width", "height", "media_caption"],
                          ordine="message_row_id"):
            righe.append(("message", r["message_row_id"], r["file_path"], r["file_size"], r["mime_type"],
                          r["media_name"], r["file_hash"], r["media_duration"], r["width"], r["height"],
                          r["media_caption"], "message_media"))
    if "messages" in tabelle:
        for r in db.leggi("messages", ["_id", "media_wa_type", "media_mime_type", "media_size", "media_name",
                                       "media_hash", "media_duration", "media_caption"], ordine="_id"):
            if (r["media_wa_type"] or 0) > 0 and r["media_wa_type"] != 7 and (
                    r["media_mime_type"] or r["media_name"] or r["media_size"]):
                righe.append(("messages", r["_id"], None, r["media_size"], r["media_mime_type"], r["media_name"],
                              r["media_hash"], r["media_duration"], None, None, r["media_caption"], "messages"))
    n = 0
    for origine, mid, percorso, dichiarata, mime, nome, hash_b64, durata, larghezza, altezza, didascalia, tabella in righe:
        file = None
        if isinstance(percorso, str) and percorso and "\x00" not in percorso:
            p = percorso.replace("\\", "/").lstrip("/")
            for suffisso in ("WhatsApp/" + p, p):
                riga = indice.cerca(suffisso)
                if riga is not None:
                    file = android.IndiceFile.dati(riga)
                    break
        elif isinstance(nome, str) and "\x00" not in nome and "/" not in nome.replace("\\", "/"):
            riga = indice.cerca(nome)
            file = android.IndiceFile.dati(riga) if riga is not None else None
        hex_dichiarato = b64_hex(hash_b64)
        firma = file["firma"] if file else None
        msg = messaggi.get((origine, mid), {})
        valori = {
            "Tipo MIME": mime, "Nome file": nome or (posixpath.basename(percorso) if percorso else None),
            "Percorso relativo": percorso, "Dimensione dichiarata (byte)": _intero(dichiarata),
            "Hash dichiarato (SHA-256, base64)": hash_b64, "Hash dichiarato (SHA-256)": hex_dichiarato,
            "Durata (s)": _intero(durata), "Larghezza (px)": _intero(larghezza), "Altezza (px)": _intero(altezza),
            "Didascalia": didascalia, "Presente nell'acquisizione": "sì" if file else "no",
            "Dimensione (byte)": file["dimensione"] if file else None, "SHA-256": file["sha256"] if file else None,
            "MD5": file["md5"] if file else None, "SHA-1": file["sha1"] if file else None,
            "Hash coincide con il dichiarato": (("sì" if file["sha256"] == hex_dichiarato else "no")
                                                if file and file["sha256"] and hex_dichiarato else None),
            "Tipo dalla firma": firma, "Coerente con il tipo dichiarato": _coerente(firma, mime),
            "Fonte del file": file["fonte"] if file else None, "Chat (JID)": msg.get("chat"),
            "Direzione": msg.get("direzione"), "Data/Ora" + UTC: msg.get("data"), "Tipo messaggio": msg.get("tipo"),
            "Messaggio": _intero(mid),
        }
        es.hit(T["allegati_wa"], valori, sid, posizione="tabella_riga",
               valore_posizione=f"{tabella}(message_row_id: {mid})" if tabella == "message_media"
               else f"messages(_id: {mid})", scostamento=_intero(mid))
        n += 1
    return n


# ------------------------------------------------------------------ Telegram

def _tg_nome(utente):
    """(nome, nome utente) dal campo `name` di `users` ("nome cognome;;;utente")."""
    if not isinstance(utente, str):
        return None, None
    nome, _, nick = utente.partition(";;;")
    return nome.strip() or None, nick.strip() or None


def _tg_tipo(did):
    if did > 0:
        return "utente"
    return "canale" if did <= -1_000_000_000_000 else "gruppo"


def _telegram(db, caso, es, sid, T):
    utenti = {}
    for r in db.leggi("users", ["uid", "name", "status"], ordine="uid"):
        utenti[r["uid"]] = _tg_nome(r["name"]) + (r["status"],)
    chats = {r["uid"]: r["name"] for r in db.leggi("chats", ["uid", "name"], ordine="uid")}

    def nome_dialogo(did):
        if did > 0:
            return (utenti.get(did) or (None,))[0]
        return chats.get(-did) or chats.get(-did - 1_000_000_000_000)

    n = 0
    for uid, (nome, nick, stato) in utenti.items():
        valori = {"ID utente": _intero(uid), "Nome": nome, "Nome utente": nick, "Stato (grezzo)": _intero(stato)}
        es.hit(T["utenti_tg"], valori, sid, posizione="tabella_riga", valore_posizione=f"users(uid: {uid})",
               scostamento=_intero(uid))
        n += 1
    visti = set()
    for r in db.leggi("dialogs", ["did", "date", "unread_count", "last_mid", "pinned", "folder_id"], ordine="did"):
        visti.add(r["did"])
        valori = {
            "Dialogo": _intero(r["did"]), "Tipo": _tg_tipo(r["did"]) if _intero(r["did"]) is not None else None,
            "Nome": nome_dialogo(r["did"]), "Ultimo messaggio (ID)": _intero(r["last_mid"]),
            "Data ultimo messaggio" + UTC: android.secondi(r["date"]), "Messaggi non letti": _intero(r["unread_count"]),
            "Fissato": android.si_no(r["pinned"]), "Cartella": _intero(r["folder_id"]), "Origine": "dialogo",
        }
        es.hit(T["dialoghi_tg"], valori, sid, posizione="tabella_riga", valore_posizione=f"dialogs(did: {r['did']})",
               scostamento=_intero(r["did"]))
        n += 1
    for uid, nome in chats.items():                      # gruppi e canali noti, senza una riga in dialogs
        if -uid in visti or -(1_000_000_000_000 + uid) in visti:
            continue
        valori = {"Dialogo": -uid, "Tipo": "gruppo o canale", "Nome": nome, "Origine": "chat nota"}
        es.hit(T["dialoghi_tg"], valori, sid, posizione="tabella_riga", valore_posizione=f"chats(uid: {uid})",
               scostamento=_intero(uid))
        n += 1
    tabella = "messages_v2" if "messages_v2" in db.tabelle() else "messages"
    for r in db.leggi(tabella, ["mid", "uid", "read_state", "send_state", "date", "data", "out", "media",
                                "reply_to_message_id", "forwards"], ordine="mid"):
        tl = decodifica_messaggio_tl(r["data"], r["mid"], r["date"]) if r["data"] is not None else {
            "costruttore": None, "esito": "non decodificabile", "servizio": False, "testo": None, "mittente": None,
            "in_uscita": None}
        in_uscita = bool(r["out"]) if r["out"] is not None else tl["in_uscita"]
        mittente = tl["mittente"][1] if tl["mittente"] else None
        if mittente is None and in_uscita is False and _intero(r["uid"]) and r["uid"] > 0:
            mittente = r["uid"]                          # privato ricevuto senza from_id: l'altra parte
        valori = {
            "Dialogo": _intero(r["uid"]), "Nome dialogo": nome_dialogo(r["uid"]) if _intero(r["uid"]) else None,
            "ID messaggio": _intero(r["mid"]), "Mittente (ID)": mittente,
            "Nome mittente": (utenti.get(mittente) or (None,))[0] if mittente else None,
            "Direzione": None if in_uscita is None else ("Inviato" if in_uscita else "Ricevuto"),
            "Testo": tl["testo"], "Data/Ora" + UTC: android.secondi(r["date"]),
            "Tipo": ("messaggio di servizio" if tl["servizio"] else "messaggio") if tl["esito"] in ("completa", "parziale")
            else "sconosciuto", "Con media": None if r["media"] is None else ("sì" if r["media"] else "no"),
            "Risposta a (ID)": _intero(r["reply_to_message_id"]) or None, "Inoltri": _intero(r["forwards"]) or None,
            "Stato lettura": _intero(r["read_state"]), "Stato invio": _intero(r["send_state"]),
            "Decodifica TL": tl["esito"],
            "Costruttore TL": None if tl["costruttore"] is None else f"0x{tl['costruttore']:08x}",
        }
        es.hit(T["messaggi_tg"], valori, sid, posizione="tabella_riga",
               valore_posizione=f"{tabella}(mid: {r['mid']}, uid: {r['uid']})", scostamento=_intero(r["mid"]))
        n += 1
    return n


# ------------------------------------------------------------------ presenza (Signal, backup cifrati, riepilogo)

_RE_CRYPT = re.compile(r"\.crypt\d+$", re.IGNORECASE)


def _presenza(caso, es, sid_riferimento, T):
    """Un hit di riepilogo per ogni app di messaggistica presente nel registro dell'acquisizione e un hit per ogni
    file di cui si dice solo che c'è: i database di Signal e le copie cifrate di WhatsApp (crypt)."""
    n = 0
    for pacchetto, nome in APP.items():
        indice = android.IndiceFile(caso, ["/" + pacchetto + "/"])
        if not indice.righe:
            continue
        utenti = set()
        for r in indice.righe:
            m = re.search(r"data/user/(\d+)/", r["percorso"].replace("\\", "/"))
            utenti.add(m.group(1) if m else "0")
        valori = {
            "App": nome, "Pacchetto": pacchetto, "Elemento": "riepilogo", "Categoria": "app presente",
            "File nell'acquisizione": len(indice.righe),
            "Dimensione (byte)": sum(r["dimensione"] or 0 for r in indice.righe),
            "Limite dichiarato": LIMITE_SIGNAL if pacchetto == "org.thoughtcrime.securesms" else (
                "Utenti Android con dati dell'app: " + ", ".join(sorted(utenti, key=int))),
        }
        es.hit(T["app"], valori, sid_riferimento, posizione="file", valore_posizione=f"pacchetto {pacchetto}")
        n += 1
        for r in indice.righe:
            percorso = r["percorso"].replace("\\", "/")
            if pacchetto == "org.thoughtcrime.securesms" and "/databases/" in percorso:
                categoria, limite = ("database cifrato (SQLCipher)" if posixpath.basename(percorso).lower() == "signal.db"
                                     else "database dell'app"), LIMITE_SIGNAL
            elif pacchetto.startswith("com.whatsapp") and _RE_CRYPT.search(percorso):
                categoria, limite = "copia di backup cifrata", LIMITE_CRYPT
            else:
                continue
            valori = {
                "App": nome, "Pacchetto": pacchetto, "Elemento": percorso, "Categoria": categoria,
                "Dimensione (byte)": r["dimensione"], "SHA-256": r["sha256"], "MD5": r["md5"], "SHA-1": r["sha1"],
                "Modificato" + UTC: tempo.da_iso(r["modificato_utc"], "UTC"), "Limite dichiarato": limite,
            }
            es.hit(T["app"], valori, r["sorgente_id"], posizione="file", valore_posizione=percorso)
            n += 1
    return n


# ------------------------------------------------------------------ ossatura

def elabora(caso, es, file, args):
    T = {
        "messaggi_wa": caso.definisci_tipo("Messaggi WhatsApp", "Nostri", CAMPI_MSG_WA, parser="messaggistica-android",
                                           descrizione="Messaggi di WhatsApp (msgstore.db: message o messages)"),
        "chat_wa": caso.definisci_tipo("Chat WhatsApp", "Nostri", CAMPI_CHAT_WA, parser="messaggistica-android",
                                       descrizione="Chat di WhatsApp con partecipanti dei gruppi"),
        "contatti_wa": caso.definisci_tipo("Contatti WhatsApp", "Nostri", CAMPI_CONTATTI_WA, parser="messaggistica-android",
                                           descrizione="Contatti di WhatsApp (wa.db: wa_contacts)"),
        "chiamate_wa": caso.definisci_tipo("Chiamate WhatsApp", "Nostri", CAMPI_CHIAMATE_WA, parser="messaggistica-android",
                                           descrizione="Chiamate vocali e video di WhatsApp (call_log)"),
        "allegati_wa": caso.definisci_tipo("Allegati WhatsApp", "Nostri", CAMPI_ALLEGATI_WA, parser="messaggistica-android",
                                           descrizione="Allegati di WhatsApp: metadati, hash dichiarato e, se il file c'è, hash effettivo"),
        "messaggi_tg": caso.definisci_tipo("Messaggi Telegram", "Nostri", CAMPI_MSG_TG, parser="messaggistica-android",
                                           descrizione="Messaggi di Telegram (cache4.db: campi TL verificabili)"),
        "dialoghi_tg": caso.definisci_tipo("Dialoghi Telegram", "Nostri", CAMPI_DIALOGHI_TG, parser="messaggistica-android",
                                           descrizione="Dialoghi di Telegram, e gruppi o canali noti"),
        "utenti_tg": caso.definisci_tipo("Utenti Telegram", "Nostri", CAMPI_UTENTI_TG, parser="messaggistica-android",
                                         descrizione="Utenti noti a Telegram (nome e nome utente)"),
        "app": caso.definisci_tipo("App di messaggistica Android", "Nostri", CAMPI_APP, parser="messaggistica-android",
                                   descrizione="Presenza di WhatsApp, Telegram, Signal e dei file non leggibili (Signal, backup crypt)"),
    }
    nomi_per_cartella: dict[Path, dict] = {}
    ordinati = sorted(file, key=lambda p: (p.name.lower() != "wa.db", str(p)))     # wa.db prima: i nomi dei contatti
    sid_rif = None
    for percorso in ordinati:
        nome = percorso.name.lower()
        if nome in ("wa.db", "msgstore.db"):
            lettore = "wa"
        elif nome == "cache4.db":
            lettore = "tg"
        elif nome == "signal.db":
            lettore = "signal"
        else:
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        sid_rif = sid_rif or sid
        if lettore == "signal":
            continue                                   # cifrato: solo presenza, dal registro (_presenza)
        try:
            with android.Database(percorso, caso, es, sid) as db:
                if lettore == "tg":
                    if not ({"messages_v2", "messages"} & db.tabelle()):
                        es.avviso("cache4.db senza tabella dei messaggi: schema non riconosciuto", sorgente_id=sid,
                                  dove=percorso.name)
                    _telegram(db, caso, es, sid, T)
                elif nome == "wa.db":
                    _wa_contatti(db, caso, es, sid, T, nomi_per_cartella.setdefault(percorso.parent, {}))
                else:
                    if not ({"message", "messages"} & db.tabelle()):
                        es.avviso("msgstore.db senza tabella dei messaggi: schema non riconosciuto", sorgente_id=sid,
                                  dove=percorso.name)
                    _wa_msgstore(db, caso, es, sid, T, nomi_per_cartella.setdefault(percorso.parent, {}))
        except casodb.ErroreCaso:
            raise
        except android.ErroreFormato as e:
            es.errore(str(e), sorgente_id=sid, dove=percorso.name)
        except Exception as e:
            es.errore("database illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
    if sid_rif is not None:
        _presenza(caso, es, sid_rif, T)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
