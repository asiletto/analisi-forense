# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser messaggistica-android (WhatsApp, Telegram, Signal) con database SINTETICI (nessun dato reale).

    uv run plugins/forense/skills/artefatti-android/prove/prova_messaggistica.py

Schemi minimi di WhatsApp (recente e vecchio), di wa.db e di cache4.db di Telegram, con messaggi TL costruiti qui.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402
import casodb                   # noqa: E402

M = S.carica("messaggistica.py")
UTC = " - UTC (yyyy-mm-dd)"
T0 = "2020-01-02T03:04:05.000000Z"


def sha(dati):
    return hashlib.sha256(dati).hexdigest()


def registra(caso_dir, file):
    """File dell'acquisizione registrati come li lascia elabora-android.py: percorso, dimensione, hash, firma."""
    c = casodb.apri(caso_dir)
    try:
        for percorso, dati, firma, mod in file:
            c.aggiungi_sorgente("file", percorso, dimensione=len(dati) if dati is not None else None,
                                sha256=sha(dati) if dati is not None else None,
                                md5=hashlib.md5(dati).hexdigest() if dati is not None else None,
                                sha1=hashlib.sha1(dati).hexdigest() if dati is not None else None,
                                tipo_rilevato=firma, modificato_utc=mod)
    finally:
        c.chiudi()


WA = "data/media/0/Android/media/com.whatsapp/WhatsApp/Media/"
REGISTRO_WA = [
    (WA + "WhatsApp Images/IMG-1.jpg", S.FOTO_WA, "image/jpeg", None),
    (WA + "WhatsApp Video/VID-1.mp4", S.VIDEO_WA, "image/png", None),
    (WA + "WhatsApp Documents/doc.pdf", S.DOC_WA, "application/pdf", None),
    (WA + "WhatsApp Stickers/doppio.webp", b"a", None, None),
    ("data/media/10/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Stickers/doppio.webp", b"b", None, None),
    (WA + "x.zip", None, None, None),
]


class ProvaWhatsApp(unittest.TestCase):
    def _prepara(self, base):
        caso = S.nuovo_caso(base)
        ing = base / "ing" / "data" / "data"
        S.whatsapp_wa_db(ing / "com.whatsapp" / "databases" / "wa.db")
        S.whatsapp_msgstore_nuovo(ing / "com.whatsapp" / "databases" / "msgstore.db")
        S.whatsapp_msgstore_vecchio(ing / "com.whatsapp.w4b" / "databases" / "msgstore.db")
        registra(caso, REGISTRO_WA)
        return caso

    def test_recente_e_vecchio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = self._prepara(base)
            for _ in range(2):                                              # il rilancio non crea doppioni
                riep = S.esegui(M, caso, base / "ing")
                self.assertEqual((riep["codice"], riep["n_errori"]), (0, 0))
                self.assertEqual(riep["hit_per_tipo"], {
                    "Contatti WhatsApp": 3, "Messaggi WhatsApp": 11 + 5, "Chat WhatsApp": 6 + 2, "Chiamate WhatsApp": 2,
                    "Allegati WhatsApp": 7 + 1, "App di messaggistica Android": 1})   # solo WhatsApp: per Business il registro non ha file
            contatti = S.hit(caso, "Contatti WhatsApp")
            self.assertEqual((contatti[0]["Numero"], contatti[0]["Nome in rubrica"], contatti[0]["Nome WhatsApp"],
                              contatti[0]["Utente WhatsApp"], contatti[0]["Data stato" + UTC]),
                             ("+39 000 0000001", "Mario Rossi", "Mario R.", "sì", T0))
            self.assertEqual((contatti[1]["Azienda"], contatti[1]["Utente WhatsApp"]), ("Ditta Esempio", "no"))
            self.assertNotIn("JID", contatti[2])
            msg = S.hit(caso, "Messaggi WhatsApp")
            nuovi = [m for m in msg if m["Origine"] == "message"]
            vecchi = [m for m in msg if m["Origine"] == "messages"]
            m1, m2, m3 = nuovi[:3]
            self.assertEqual((m1["Chat (JID)"], m1["Nome chat"], m1["Tipo chat"], m1["Direzione"], m1["Testo"]),
                             ("390000000001@s.whatsapp.net", "Mario Rossi", "individuale", "Ricevuto", "ciao"))
            self.assertEqual(m1["Mittente (JID)"], "390000000001@s.whatsapp.net")      # privato ricevuto: l'altra parte
            self.assertEqual(m1["Data/Ora" + UTC], T0)
            self.assertEqual((m1["Nome mittente"], m1["Tipo messaggio"], m1["Con allegato"], m1["ID messaggio"]),
                             ("Mario Rossi", "testo", "no", "K1"))
            self.assertEqual((m2["Direzione"], m2["Con stella"], m2["Stato"]), ("Inviato", "sì", "13"))
            self.assertNotIn("Mittente (JID)", m2)                                      # inviato: nessun mittente
            self.assertEqual((m3["Nome chat"], m3["Tipo chat"], m3["Mittente (JID)"], m3["Tipo messaggio"],
                              m3["Con allegato"]), ("Gruppo prova", "gruppo", "390000000004@s.whatsapp.net", "immagine", "sì"))
            self.assertEqual([m.get("Tipo messaggio") for m in nuovi[3:]],
                             ["video", "documento", "messaggio di sistema", "altro (codice 25)", "audio", "sticker", "video", None])
            self.assertEqual(nuovi[5]["Tipo chat"], "stato")
            self.assertNotIn("Chat (JID)", nuovi[6])                                    # chat non risolvibile
            self.assertNotIn("Direzione", nuovi[6])
            # vecchio schema
            self.assertEqual([m.get("Direzione") for m in vecchi], ["Ricevuto", "Ricevuto", "Inviato", None, "Inviato"])
            self.assertEqual((vecchi[0]["Testo"], vecchi[1]["Mittente (JID)"], vecchi[1]["Con allegato"]),
                             ("vecchio", "390000000004@s.whatsapp.net", "sì"))
            self.assertEqual(vecchi[2]["Con allegato"], "no")                          # tipo 7: messaggio di sistema
            # chat e partecipanti
            chat = S.hit(caso, "Chat WhatsApp")
            gruppo = [c for c in chat if c.get("Nome chat") == "Gruppo prova"][0]
            self.assertEqual(gruppo["Tipo chat"], "gruppo")
            self.assertEqual(gruppo["Archiviata"], "sì")
            self.assertEqual(gruppo["Messaggi nel database"], 3)
            self.assertEqual(sorted(json.loads(gruppo["Partecipanti"])),
                             ["390000000001@s.whatsapp.net (amministratore)", "390000000004@s.whatsapp.net"])
            self.assertEqual(gruppo["Numero di partecipanti"], 2)
            self.assertEqual(gruppo["Ultima attività" + UTC], "2020-01-02T03:04:10.000000Z")
            primo = [c for c in chat if c.get("Nome chat") == "Mario Rossi"][0]
            self.assertEqual((primo["Nome chat"], primo["Messaggi non letti"], primo["Messaggi nel database"]),
                             ("Mario Rossi", 2, 6))
            self.assertEqual(sorted(c["Tipo chat"] for c in chat if "Tipo chat" in c),
                             sorted(["individuale", "gruppo", "stato", "lista broadcast", "canale", "individuale", "gruppo"]))
            self.assertEqual(len(chat), 8)                                              # una chat ha un JID non risolvibile
            vg = [c for c in chat if c.get("Nome chat") == "Gruppo vecchio"][0]
            self.assertEqual(sorted(json.loads(vg["Partecipanti"])),
                             ["(proprio account)", "390000000004@s.whatsapp.net (amministratore)"])
            # chiamate
            ch = S.hit(caso, "Chiamate WhatsApp")
            self.assertEqual((ch[0]["Direzione"], ch[0]["Tipo"], ch[0]["Durata (s)"], ch[0]["Esito (codice)"],
                              ch[0]["Nome controparte"], ch[0]["Byte trasferiti"]), ("Effettuata", "voce", 65, 5, "Mario Rossi", 1234))
            self.assertEqual((ch[1]["Direzione"], ch[1]["Tipo"], ch[1]["Gruppo (JID)"], ch[1]["Nome controparte"]),
                             ("Ricevuta", "video", "120363000000000001@g.us", "Anna"))
            self.assertEqual(len(ch), 2)                                                   # riga di sole colonne vuote
            # allegati: hash dichiarato e file nel registro
            al = S.hit(caso, "Allegati WhatsApp")
            vecchia, foto, video, doc, manca, doppio, rifiutato, zip_ = al
            self.assertEqual((foto["Nome file"], foto["Tipo MIME"], foto["Hash dichiarato (SHA-256)"]),
                             ("IMG-1.jpg", "image/jpeg", sha(S.FOTO_WA)))
            self.assertEqual((foto["Presente nell'acquisizione"], foto["SHA-256"], foto["Dimensione (byte)"],
                              foto["Hash coincide con il dichiarato"], foto["Coerente con il tipo dichiarato"]),
                             ("sì", sha(S.FOTO_WA), len(S.FOTO_WA), "sì", "sì"))
            self.assertEqual((foto["Chat (JID)"], foto["Direzione"], foto["Tipo messaggio"], foto["Didascalia"],
                              foto["Larghezza (px)"], foto["Messaggio"], foto["Data/Ora" + UTC]),
                             ("120363000000000001@g.us", "Ricevuto", "immagine", "didascalia", 640, 3, "2020-01-02T03:04:07.000000Z"))
            self.assertEqual((video["Hash coincide con il dichiarato"], video["Coerente con il tipo dichiarato"],
                              video["Durata (s)"]), ("no", "no", 12))
            self.assertEqual((doc["Nome file"], doc["Hash coincide con il dichiarato"], doc["Presente nell'acquisizione"]),
                             ("doc.pdf", "sì", "sì"))                                      # trovato per nome
            self.assertEqual((manca["Presente nell'acquisizione"], manca["Hash dichiarato (SHA-256, base64)"]),
                             ("no", "non-base64!"))
            self.assertNotIn("Hash dichiarato (SHA-256)", manca)                           # non è un SHA-256 valido
            self.assertEqual(doppio["Presente nell'acquisizione"], "no")                   # due file con lo stesso nome
            self.assertEqual(rifiutato["Presente nell'acquisizione"], "no")
            self.assertEqual(rifiutato["Nome file"], "rifiutato/con/barre")
            self.assertEqual((zip_["Presente nell'acquisizione"], zip_.get("Hash coincide con il dichiarato")), ("sì", None))
            self.assertEqual((vecchia["Nome file"], vecchia["Presente nell'acquisizione"], vecchia["Hash coincide con il dichiarato"]),
                             ("IMG-1.jpg", "sì", "sì"))
            # nessun segreto: media_key non entra mai nel caso
            self.assertNotIn("deadbeef", " ".join(str(a).lower() for a in al))
            self.assertNotIn("media_key", " ".join(str(a) for a in al))
            # presenza delle app
            app = S.hit(caso, "App di messaggistica Android")
            self.assertEqual(sorted(a["App"] for a in app), ["WhatsApp"])               # WhatsApp Business: nessun file nel registro

    def test_senza_tabelle_e_file_non_validi(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "data"
            S.sqlite(ing / "com.whatsapp" / "databases" / "msgstore.db", "CREATE TABLE altro(x INT);")
            S.scrivi(ing / "com.whatsapp" / "databases" / "wa.db", b"\x01" * 4096)
            S.scrivi(ing / "com.whatsapp.w4b" / "databases" / "wa.db-wal", b"x")          # trovato dal modello, non è un database
            S.sqlite(ing / "org.telegram.messenger" / "files" / "cache4.db", "CREATE TABLE altro(x INT);")
            S.scrivi(ing / "org.telegram.messenger.web" / "files" / "cache4.db", b"SQLite format 3\x00" + b"\xff" * 4000)
            riep = S.esegui(M, caso, base / "ing")
            self.assertEqual((riep["codice"], riep["stato"], riep["n_hit"]), (0, "riuscita", 0))
            self.assertEqual(riep["n_errori"], 2)                      # senza firma SQLite; pagine rovinate
            self.assertEqual(riep["n_avvisi"], 2)                      # schemi non riconosciuti


class ProvaTelegram(unittest.TestCase):
    def test_cache4(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.telegram_cache4(base / "ing" / "data" / "data" / "org.telegram.messenger" / "files" / "cache4.db")
            for _ in range(2):
                riep = S.esegui(M, caso, base / "ing")
                self.assertEqual((riep["codice"], riep["n_errori"]), (0, 0))
                self.assertEqual(riep["hit_per_tipo"], {"Utenti Telegram": 4, "Dialoghi Telegram": 3 + 2,
                                                        "Messaggi Telegram": 19})
            ut = S.hit(caso, "Utenti Telegram")
            self.assertEqual((ut[0]["ID utente"], ut[0]["Nome"], ut[0]["Nome utente"], ut[0]["Stato (grezzo)"]),
                             (1, "mario rossi", "mrossi", 1))
            self.assertNotIn("Nome utente", ut[1])
            self.assertNotIn("Nome", ut[2])
            self.assertEqual(ut[3]["Nome"], "senza utente")
            di = S.hit(caso, "Dialoghi Telegram")
            self.assertEqual([(x["Dialogo"], x["Tipo"], x.get("Nome"), x["Origine"]) for x in di],
                             [(-1_000_000_000_020, "canale", "Canale TG", "dialogo"), (-10, "gruppo", "Gruppo TG", "dialogo"),
                              (1, "utente", "mario rossi", "dialogo"),
                              (-30, "gruppo o canale", "Gruppo senza dialogo", "chat nota"),
                              (-40, "gruppo o canale", "Canale senza dialogo", "chat nota")])
            self.assertEqual((di[2]["Fissato"], di[2]["Messaggi non letti"], di[2]["Data ultimo messaggio" + UTC]),
                             ("sì", 2, T0))
            self.assertEqual((di[1]["Cartella"], di[1]["Fissato"]), (1, "no"))
            self.assertNotIn("Fissato", di[0])
            msg = S.hit(caso, "Messaggi Telegram")
            m = {x["ID messaggio"]: x for x in msg}
            self.assertEqual((m[1]["Testo"], m[1]["Direzione"], m[1]["Mittente (ID)"], m[1]["Decodifica TL"],
                              m[1]["Costruttore TL"], m[1]["Tipo"]), ("ciao mario", "Inviato", 7, "completa", "0x38116ee0", "messaggio"))
            self.assertEqual((m[2]["Testo"], m[2]["Direzione"], m[2]["Mittente (ID)"], m[2]["Nome mittente"]),
                             ("ciao a te", "Ricevuto", 1, "mario rossi"))           # privato ricevuto senza from_id
            self.assertEqual((m[3]["Testo"], m[3]["Mittente (ID)"], m[3]["Nome mittente"], m[3]["Con media"],
                              m[3]["Inoltri"], m[3]["Nome dialogo"]), ("x" * 300, 2, "anna", "sì", 4, "Gruppo TG"))
            self.assertEqual((m[4]["Testo"], m[4]["Decodifica TL"], m[4]["Risposta a (ID)"]), ("risposta", "parziale", 77))
            self.assertEqual((m[5]["Tipo"], m[5]["Decodifica TL"]), ("messaggio di servizio", "completa"))
            self.assertNotIn("Testo", m[5])
            self.assertEqual(m[6]["Decodifica TL"], "non coerente")
            self.assertNotIn("Testo", m[6])
            self.assertEqual((m[7]["Decodifica TL"], m[7]["Tipo"]), ("non decodificabile", "sconosciuto"))
            self.assertEqual(m[8]["Decodifica TL"], "non decodificabile")
            self.assertNotIn("Direzione", m[8])
            self.assertEqual(m[9]["Decodifica TL"], "non decodificabile")
            self.assertEqual(m[10]["Decodifica TL"], "non decodificabile")                 # UTF-8 non valido
            self.assertEqual((m[11]["Decodifica TL"], m[11]["Mittente (ID)"]), ("completa", 20))
            self.assertNotIn("Testo", m[11])                                                # testo vuoto
            self.assertEqual(m[12]["Decodifica TL"], "non coerente")
            self.assertEqual([m[i]["Decodifica TL"] for i in (13, 14, 15, 16, 18)], ["non decodificabile"] * 5)
            self.assertEqual(m[19]["Decodifica TL"], "non coerente")
            self.assertEqual((m[17]["Direzione"], m[17]["Mittente (ID)"], m[17]["Testo"]), ("Inviato", 555, "da flag"))
            self.assertNotIn("Nome mittente", m[17])
            self.assertEqual(m[1]["Data/Ora" + UTC], T0)

    def test_funzioni_tl(self):
        self.assertIsNone(M.tl_stringa(b"", 0))
        self.assertIsNone(M.tl_stringa(b"\xfe\x01", 0))                    # intestazione lunga troncata
        self.assertIsNone(M.tl_stringa(b"\x05ab", 0))                      # lunghezza oltre il blob
        self.assertEqual(M.tl_stringa(b"\x02ab\x00rest", 0), (b"ab", 4))
        self.assertEqual(M.tl_stringa(b"\x03abc", 0), (b"abc", 4))
        self.assertEqual(M.tl_stringa(S.tl_stringa("x" * 300), 0), (b"x" * 300, 304))
        self.assertIsNone(M.decodifica_messaggio_tl(None, 1, 1)["testo"])
        self.assertEqual(M.decodifica_messaggio_tl(b"\x00" * 8, 1, 1)["esito"], "non decodificabile")
        self.assertEqual(M.b64_hex("AAAA"), None)
        self.assertEqual(M.b64_hex(None), None)
        self.assertEqual(M.b64_hex(S.b64_sha256(b"a")), sha(b"a"))
        for j, atteso in (("a@s.whatsapp.net", "individuale"), ("a@g.us", "gruppo"), ("status@broadcast", "stato"),
                          ("x@broadcast", "lista broadcast"), ("a@newsletter", "canale"), ("senza", None), (None, None)):
            self.assertEqual(M.tipo_jid(j), atteso)


class ProvaPresenza(unittest.TestCase):
    def test_signal_e_backup_cifrati(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "data"
            S.scrivi(ing / "org.thoughtcrime.securesms" / "databases" / "signal.db", b"\x99" * 4096)   # cifrato
            registra(caso, [
                ("data/user/0/org.thoughtcrime.securesms/databases/signal.db", b"cifrato", None, "2020-01-02T03:04:05Z"),
                ("data/user/0/org.thoughtcrime.securesms/databases/signal.db-wal", b"wal", None, None),
                ("data/user/10/org.thoughtcrime.securesms/databases/altro.db", b"altro", None, None),
                ("data/user/0/org.thoughtcrime.securesms/shared_prefs/p.xml", b"<x/>", None, None),
                ("data/media/0/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14", b"crypt", None,
                 "2020-01-02T03:04:05Z"),
                ("data/media/0/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt15", None, None, None),
                ("data/media/0/Android/media/com.whatsapp/WhatsApp/Media/a.jpg", b"jpg", None, None),
                ("data/user/0/org.telegram.messenger.web/files/b", b"b", None, None),
            ])
            riep = S.esegui(M, caso, base / "ing")
            self.assertEqual((riep["codice"], riep["n_errori"], riep["n_avvisi"]), (0, 0, 0))
            app = S.hit(caso, "App di messaggistica Android")
            riepilogo = {a["Pacchetto"]: a for a in app if a["Elemento"] == "riepilogo"}
            self.assertEqual(sorted(riepilogo), ["com.whatsapp", "org.telegram.messenger.web", "org.thoughtcrime.securesms"])
            sig = riepilogo["org.thoughtcrime.securesms"]
            self.assertEqual((sig["App"], sig["File nell'acquisizione"], sig["Dimensione (byte)"]), ("Signal", 4, 7 + 3 + 5 + 4))
            self.assertIn("SQLCipher", sig["Limite dichiarato"])
            self.assertEqual(riepilogo["com.whatsapp"]["Limite dichiarato"], "Utenti Android con dati dell'app: 0")
            self.assertEqual(riepilogo["org.telegram.messenger.web"]["App"], "Telegram (versione web)")
            elementi = {a["Elemento"]: a for a in app if a["Elemento"] != "riepilogo"}
            db = elementi["data/user/0/org.thoughtcrime.securesms/databases/signal.db"]
            self.assertEqual((db["Categoria"], db["SHA-256"], db["Modificato" + UTC]),
                             ("database cifrato (SQLCipher)", sha(b"cifrato"), T0))
            self.assertEqual(elementi["data/user/10/org.thoughtcrime.securesms/databases/altro.db"]["Categoria"],
                             "database dell'app")
            self.assertNotIn("data/user/0/org.thoughtcrime.securesms/shared_prefs/p.xml", elementi)
            crypt = [e for e in elementi if "crypt" in e]
            self.assertEqual(len(crypt), 2)
            self.assertEqual(elementi[crypt[0]]["Categoria"], "copia di backup cifrata")
            self.assertEqual(len(app), 3 + 3 + 2)
            self.assertNotIn("/Media/", " ".join(elementi))

    def test_utenti_android_multipli(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.whatsapp_wa_db(base / "ing" / "com.whatsapp" / "databases" / "wa.db")
            registra(caso, [("data/user/0/com.whatsapp/files/a", b"a", None, None),
                            ("data/user/10/com.whatsapp/files/b", b"b", None, None)])
            S.esegui(M, caso, base / "ing")
            app = S.hit(caso, "App di messaggistica Android")
            self.assertEqual(app[0]["Limite dichiarato"], "Utenti Android con dati dell'app: 0, 10")


if __name__ == "__main__":
    unittest.main()
