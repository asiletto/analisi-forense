# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser messaggi-android con database SINTETICI (nessun dato reale).

    uv run plugins/forense/skills/artefatti-android/prove/prova_messaggi.py
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sintetici_android as S   # noqa: E402
import casodb                   # noqa: E402

M = S.carica("messaggi.py")
UTC = " - UTC (yyyy-mm-dd)"


class Prova(unittest.TestCase):
    def test_sms_mms_e_bugle(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing" / "data" / "data"
            S.mmssms(ing / "com.android.providers.telephony" / "databases" / "mmssms.db")
            S.bugle(ing / "com.google.android.apps.messaging" / "databases" / "bugle_db", con_wal=True)
            for _ in range(2):                                              # il rilancio non crea doppioni
                riep = S.esegui(M, caso, base / "ing")
                self.assertEqual(riep["codice"], 0)
                self.assertEqual(riep["n_errori"], 0)
                self.assertEqual(riep["n_hit"], 4 + 4 + 8 + 1 + 1)                  # sms + pdu + messaggi di Google Messages
            msg = S.hit(caso, "Messaggi Android")
            prov = [m for m in msg if m["Origine"].startswith("Provider")]
            bug = [m for m in msg if m["Origine"] == "Google Messages"]
            self.assertEqual([m["Direzione"] for m in prov[:4]], ["Ricevuto", "Inviato", "Bozza", "altro (tipo 9)"])
            self.assertEqual(prov[0]["Testo"], "ciao dal test")
            self.assertEqual(prov[0]["Data/Ora" + UTC], "2020-01-02T03:04:05.000000Z")
            self.assertNotIn("Data/Ora" + UTC, prov[2])                      # data zero non salvata
            self.assertNotIn("Data invio" + UTC, prov[1])
            self.assertEqual(prov[0]["Letto"], "sì")
            # MMS ricevuto: testo, allegato (non smil), mittente
            mms_in, mms_out, mms_vuoto, mms_box7 = prov[4:]
            self.assertEqual((mms_in["Protocollo"], mms_in["Indirizzo"], mms_in["Testo"], json.loads(mms_in["Allegati"])),
                             ("MMS", "+39 000 0000003", "testo dell mms", ["image/jpeg"]))
            self.assertEqual(json.loads(mms_in["Partecipanti"]), ["+39 000 0000003", "insert-address-token"])
            self.assertEqual(mms_out["Indirizzo"], "+39 000 0000003, mario@esempio.it")
            self.assertEqual(mms_out["Direzione"], "Inviato")
            self.assertNotIn("Indirizzo", mms_vuoto)
            self.assertEqual(mms_box7["Direzione"], "altro (box 7)")
            # Google Messages: direzione da sender_id/self_id, poi dallo stato
            dirs = [m["Direzione"] for m in bug]
            self.assertEqual(dirs, ["Ricevuto", "Inviato", "Inviato", "Ricevuto", "non determinata", "Ricevuto",
                                    "Inviato", "Ricevuto"])
            self.assertEqual(bug[0]["Nome contatto"], "Mario Rossi")
            self.assertEqual(bug[0]["Testo"], "ciao bugle")
            self.assertEqual(bug[0]["Indirizzo"], "+39 000 0000001")
            self.assertEqual(bug[1]["Indirizzo"], "+39 000 0000001")              # inviato: gli altri partecipanti
            self.assertEqual(json.loads(bug[2]["Allegati"]), ["image/png"])
            self.assertEqual(bug[2]["Protocollo"], "MMS")
            self.assertEqual(bug[3]["Protocollo"], "MMS (notifica push)")
            self.assertEqual(bug[4]["Protocollo"], "altro (codice 7)")
            self.assertNotIn("Protocollo", bug[6])                              # protocollo NULL
            self.assertEqual(bug[4]["Indirizzo"], "+39 000 0000009")
            self.assertNotIn("Indirizzo", bug[5])                                # partecipante senza destinazione
            self.assertEqual(bug[7]["Testo"], "solo nel wal")                  # riga letta dal WAL
            avvisi = [m for t, m in S.problemi(caso) if "WAL" in m]
            self.assertTrue(avvisi)

    def test_file_cifrato_vuoto_e_senza_tabelle(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing"
            S.scrivi(ing / "data/data/com.google.android.apps.messaging/databases/bugle_db", b"\x01" * 4096)
            S.mmssms_senza_tabelle(ing / "data/data/com.android.providers.telephony/databases/mmssms.db")
            riep = S.esegui(M, caso, ing)
            self.assertEqual(riep["n_hit"], 0)
            self.assertEqual(riep["n_errori"], 1)                         # il file senza firma SQLite
            self.assertEqual(riep["n_avvisi"], 1)                         # lo schema senza sms/pdu
            self.assertEqual(riep["stato"], "riuscita")

    def test_database_corrotto_e_file_estraneo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            ing = base / "ing"
            # firma SQLite valida ma pagine rovinate: l'errore è del singolo file, il parser non si ferma
            S.scrivi(ing / "data/data/com.android.providers.telephony/databases/mmssms.db",
                     b"SQLite format 3\x00" + b"\xff" * 4000)
            S.bugle(ing / "data/data/com.google.android.apps.messaging/databases/bugle_db")
            S.scrivi(ing / "mmssms.db-wal", b"x")                         # trovato dal modello ma non è un database
            riep = S.esegui(M, caso, ing)
            self.assertEqual(riep["n_errori"], 1)
            self.assertEqual(riep["n_hit"], 8)


def _registra(caso, file):
    c = casodb.apri(caso)
    try:
        for percorso, dati, firma in file:
            c.aggiungi_sorgente("file", percorso, dimensione=len(dati), sha256=hashlib.sha256(dati).hexdigest(),
                                md5=hashlib.md5(dati).hexdigest(), sha1=hashlib.sha1(dati).hexdigest(),
                                tipo_rilevato=firma)
    finally:
        c.chiudi()


def sha(dati):
    return hashlib.sha256(dati).hexdigest()


class ProvaAllegatiGoogleMessages(unittest.TestCase):
    def test_parts(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            caso = S.nuovo_caso(base)
            pkg = base / "ing" / "data" / "data" / "com.google.android.apps.messaging"
            S.bugle_allegati(pkg / "databases" / "bugle_db")
            tel = base / "ing" / "data" / "data" / "com.android.providers.telephony"
            S.mmssms_allegati(tel / "databases" / "mmssms.db")
            S.scrivi(tel / "app_parts" / "PART_1.jpg", S.JPEG)                      # part._id 3 di mmssms.db
            S.scrivi(pkg / "app_parts" / "disco.jpg", S.JPEG)
            S.scrivi(pkg / "app_parts" / "illeggibile.jpg", S.JPEG)
            os.chmod(pkg / "app_parts" / "illeggibile.jpg", 0)
            radice = str(pkg).lstrip("/")
            altro = "data/user/10/com.google.android.apps.messaging/files/"
            _registra(caso, [
                ("data/user/0/com.google.android.apps.messaging/app_parts/foto 1.jpg", S.JPEG, "image/jpeg"),
                ("data/user/0/com.google.android.apps.messaging/files/scratch.png", S.JPEG, "video/mp4"),
                ("data/user/0/com.google.android.apps.messaging/files/doppio.jpg", b"1", None),
                (altro + "doppio.jpg", b"2", None),
                (radice + "/files/vicino.jpg", b"vicino", "image/jpeg"),
                (altro + "vicino.jpg", b"lontano", "image/jpeg"),
                ("data/user/0/com.google.android.apps.messaging/app_parts/illeggibile.jpg", b"registro", None),
                ("data/user/0/com.android.providers.telephony/app_parts/12", S.PNG, "image/png"),
            ])
            try:
                for _ in range(2):                                          # il rilancio non crea doppioni
                    riep = S.esegui(M, caso, base / "ing")
                    self.assertEqual((riep["codice"], riep["n_errori"], riep["n_hit"]), (0, 1, 2 + 10 + 2 + 14))
            finally:
                os.chmod(pkg / "app_parts" / "illeggibile.jpg", 0o644)
            self.assertIn("allegato non leggibile", " ".join(m for _t, m in S.problemi(caso)))
            al = S.hit(caso, "Allegati Google Messages")
            self.assertEqual([a["Parte"] for a in al], [2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 14, 15, 16, 7])    # orfana per ultima
            foto, scratch, mms, senza_uri, nome_solo, disco, illeggibile, doppio, vicino, intero, punti, mms3, mms_x, orfana = al
            self.assertEqual((mms3["Presente nell'acquisizione"], mms3["SHA-256"], mms3["Tipo dalla firma"]),
                             ("sì", sha(S.JPEG), "image/jpeg"))                          # parte 3 di mmssms.db
            self.assertTrue(mms3["Fonte del file"].startswith("parte MMS del provider di sistema (file letto"))
            self.assertEqual(mms_x["Presente nell'acquisizione"], "no")                  # numero della parte non valido
            self.assertEqual((foto["Nome file"], foto["Tipo MIME"], foto["Larghezza (px)"], foto["Messaggio"],
                              foto["Direzione"], foto["Indirizzo"]), ("foto 1.jpg", "image/jpeg", 640, 1, "Ricevuto",
                                                                      "+39 000 0000001"))
            self.assertEqual((foto["Presente nell'acquisizione"], foto["SHA-256"], foto["Dimensione (byte)"],
                              foto["Coerente con il tipo dichiarato"], foto["Data/Ora" + UTC]),
                             ("sì", sha(S.JPEG), len(S.JPEG), "sì", "2020-01-02T03:04:05.100000Z"))
            self.assertEqual((scratch["Nome file"], scratch["Coerente con il tipo dichiarato"], scratch["Presente nell'acquisizione"]),
                             ("scratch.png", "no", "sì"))
            self.assertNotIn("Larghezza (px)", scratch)                                    # zero e testo: non sono pixel
            self.assertNotIn("Altezza (px)", scratch)
            self.assertEqual((mms["Presente nell'acquisizione"], mms["URI"]), ("no", "content://mms/part/12"))   # parte senza file
            self.assertNotIn("Nome file", senza_uri)
            self.assertEqual((nome_solo["Nome file"], nome_solo["Presente nell'acquisizione"], nome_solo["Direzione"]),
                             ("nome.mp4", "no", "Inviato"))
            self.assertEqual((disco["Presente nell'acquisizione"], disco["SHA-256"], disco["Fonte del file"]),
                             ("sì", sha(S.JPEG), "file letto in flusso da app_parts"))
            self.assertEqual((illeggibile["Presente nell'acquisizione"], illeggibile["Fonte del file"]),
                             ("sì", "file presente ma non leggibile"))
            self.assertNotIn("SHA-256", illeggibile)
            self.assertEqual(doppio["Presente nell'acquisizione"], "no")                  # due file con lo stesso nome
            self.assertEqual((vicino["SHA-256"], vicino["Fonte del file"]),
                             (sha(b"vicino"), "registro dell'acquisizione (hash calcolati in flusso)"))
            self.assertNotIn("URI", intero)
            self.assertNotIn("Nome file", punti)
            self.assertEqual((orfana["Nome file"], orfana["Presente nell'acquisizione"]), ("orfano.amr", "no"))
            self.assertNotIn("Direzione", orfana)
            self.assertNotIn("Contenuto", " ".join(a for a in map(str, al)))


class ProvaAllegati(unittest.TestCase):
    def _prepara(self, base):
        pkg = base / "ing" / "data" / "data" / "com.android.providers.telephony"
        S.mmssms_allegati(pkg / "databases" / "mmssms.db")
        parti = pkg / "app_parts"
        S.scrivi(parti / "PART_1.jpg", S.JPEG)
        S.scrivi(parti / "PART_2.3gp", S.JPEG)               # dichiarato video, in realtà JPEG
        S.scrivi(parti / "PART_4.png", S.PNG)
        os.symlink(parti / "PART_1.jpg", parti / "PART_5.jpg")
        (parti / "PART_6.zip").mkdir()
        S.scrivi(parti / "PART_7.vcf", "BEGIN:VCARD\nFN:Mario\nEND:VCARD\n")
        S.scrivi(base / "ing" / "data" / "etc" / "passwd", "non deve essere letto")
        return parti

    def test_allegati_da_cartella(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            parti = self._prepara(base)
            os.chmod(parti / "PART_7.vcf", 0)
            try:
                for _ in range(2):                                          # il rilancio non crea doppioni
                    riep = S.esegui(M, caso, base / "ing")
                    self.assertEqual((riep["codice"], riep["n_errori"], riep["n_hit"]), (0, 1, 2 + 10))
            finally:
                os.chmod(parti / "PART_7.vcf", 0o644)
            self.assertIn("allegato non leggibile", " ".join(m for _t, m in S.problemi(caso)))
            al = S.hit(caso, "Allegati MMS Android")
            self.assertEqual([a["Messaggio"] for a in al], [1] * 5 + [2] * 4 + [99])
            foto, clip, sim, zipd, vcf, amr, pdf, gif, vuoto, orfana = al
            self.assertEqual((foto["Tipo MIME"], foto["Nome file"], foto["Presente nell'acquisizione"]),
                             ("image/jpeg", "foto.jpg", "sì"))
            self.assertEqual((foto["Dimensione (byte)"], foto["SHA-256"], foto["MD5"], foto["SHA-1"]),
                             (len(S.JPEG), sha(S.JPEG), hashlib.md5(S.JPEG).hexdigest(), hashlib.sha1(S.JPEG).hexdigest()))
            self.assertEqual((foto["Tipo dalla firma"], foto["Coerente con il tipo dichiarato"]), ("image/jpeg", "sì"))
            self.assertEqual((foto["Direzione"], foto["Indirizzo"], foto["Data/Ora - UTC (yyyy-mm-dd)"],
                              foto["Conversazione"], foto["Posizione nel messaggio"]),
                             ("Ricevuto", "+39 000 0000003", "2020-01-02T03:04:05.000000Z", "12", 2))
            self.assertTrue(foto["Percorso sul dispositivo"].endswith("/app_parts/PART_1.jpg"))
            self.assertTrue(foto["Fonte del file"].startswith("file letto"))
            self.assertEqual((clip["Nome file"], clip["Tipo dalla firma"], clip["Coerente con il tipo dichiarato"]),
                             ("clip.3gp", "image/jpeg", "no"))                 # nome da cl; tipo e firma discordanti
            self.assertEqual((sim["Nome file"], sim["Presente nell'acquisizione"]), ("f.jpg", "no"))   # collegamento: non seguito
            self.assertNotIn("SHA-256", sim)
            self.assertEqual(zipd["Presente nell'acquisizione"], "no")         # una cartella non è un file
            self.assertEqual((vcf["Presente nell'acquisizione"], vcf["Fonte del file"]), ("sì", "file presente ma non leggibile"))
            self.assertNotIn("SHA-256", vcf)
            self.assertEqual((amr["Presente nell'acquisizione"], amr["Direzione"]), ("no", "Inviato"))
            self.assertEqual(pdf["Presente nell'acquisizione"], "no")          # ../../etc/passwd: solo il nome base, mai fuori
            self.assertEqual(gif["Presente nell'acquisizione"], "no")
            self.assertEqual(vuoto["Presente nell'acquisizione"], "no")
            self.assertEqual((orfana["Nome file"], orfana["Tipo dalla firma"], orfana["Coerente con il tipo dichiarato"],
                              orfana["SHA-256"]), ("orfana.png", "image/png", "sì", sha(S.PNG)))
            self.assertNotIn("Direzione", orfana)
            self.assertNotIn("Data/Ora - UTC (yyyy-mm-dd)", orfana)
            # il messaggio conserva solo l'elenco dei tipi MIME; mai contenuti degli allegati nel caso
            msg = S.hit(caso, "Messaggi Android")
            self.assertEqual(json.loads(msg[0]["Allegati"]), ["image/jpeg", "video/3gpp", "image/jpeg", "application/zip",
                                                             "text/x-vcard"])
            tutto = b"".join(p.read_bytes() for p in (base / "caso").rglob("*") if p.is_file())
            self.assertNotIn(b"CONTENUTO-ALLEGATO", tutto)
            self.assertNotIn(b"non deve essere letto", tutto)

    def test_allegati_dal_registro_delle_sorgenti(self):
        """Con un TAR i file di app_parts non si scrivono: dimensione, hash e firma stanno già in `sorgente`."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            db = base / "caso" / "estratti" / "A1" / "data" / "data" / "com.android.providers.telephony" / "databases" / "mmssms.db"
            S.mmssms_allegati(db)
            c = casodb.apri(caso)
            try:
                padre = c.aggiungi_sorgente("archivio", "a.tar")
                pkg = "data/data/com.android.providers.telephony/"
                sid_db = c.aggiungi_sorgente("file", pkg + "databases/mmssms.db", padre_id=padre)
                c.registra_estratto(sid_db, db, "sqlite", db.stat().st_size, "a", "b", "c")   # come fa elabora-android
                c.aggiungi_sorgente("file", pkg + "app_parts/PART_1.jpg", padre_id=padre, dimensione=len(S.JPEG),
                                    md5="m1", sha1="s1", sha256="h1", tipo_rilevato="image/jpeg")
                c.aggiungi_sorgente("file", pkg + "app_parts/PARTX1.jpg", padre_id=padre, sha256="esca")   # `_` non è jolly
                # stesso pacchetto, altro utente: unico -> trovato
                c.aggiungi_sorgente("file", "data/user/10/com.android.providers.telephony/app_parts/PART_2.3gp",
                                    padre_id=padre, dimensione=5, sha256="h2")
                # altra app con lo stesso nome di file: mai usata
                c.aggiungi_sorgente("file", "data/data/org.altra.app/app_parts/PART_4.png", padre_id=padre, dimensione=7,
                                    sha256="estraneo")
                # due copie in due utenti: ambiguo
                c.aggiungi_sorgente("file", "data/user/10/com.android.providers.telephony/app_parts/PART_3.amr",
                                    padre_id=padre, sha256="x1")
                c.aggiungi_sorgente("file", "data/user/11/com.android.providers.telephony/app_parts/PART_3.amr",
                                    padre_id=padre, sha256="x2")
                c.aggiungi_sorgente("file", pkg + "app_parts/PART_7.vcf", padre_id=padre, dimensione=3)   # senza hash
            finally:
                c.chiudi()
            riep = S.esegui(M, caso, db.parent.parent.parent.parent.parent)
            self.assertEqual((riep["n_errori"], riep["n_hit"]), (0, 2 + 10))
            al = {a["Nome file"]: a for a in S.hit(caso, "Allegati MMS Android")}
            foto = al["foto.jpg"]
            self.assertEqual((foto["Presente nell'acquisizione"], foto["Dimensione (byte)"], foto["SHA-256"],
                              foto["MD5"], foto["SHA-1"], foto["Tipo dalla firma"]),
                             ("sì", len(S.JPEG), "h1", "m1", "s1", "image/jpeg"))
            self.assertTrue(foto["Fonte del file"].startswith("registro"))
            self.assertEqual((al["clip.3gp"]["SHA-256"], al["clip.3gp"]["Dimensione (byte)"]), ("h2", 5))
            self.assertNotIn("Tipo dalla firma", al["clip.3gp"])
            self.assertEqual(al["orfana.png"]["Presente nell'acquisizione"], "no")   # solo in un'altra app: ignorato
            self.assertEqual(al["voce.amr"]["Presente nell'acquisizione"], "no")   # due copie in due utenti: ambiguo
            self.assertEqual((al["c.vcf"]["Presente nell'acquisizione"], al["c.vcf"]["Dimensione (byte)"]), ("sì", 3))
            self.assertNotIn("SHA-256", al["c.vcf"])

    def test_funzioni_di_supporto(self):
        self.assertEqual(M._nome_base("/data/x/app_parts/PART_1.jpg"), "PART_1.jpg")
        self.assertEqual(M._nome_base("C:\\x\\PART_2"), "PART_2")
        for cattivo in (None, 5, "", "/a/", "..", "a/..", "a\x00b"):
            self.assertIsNone(M._nome_base(cattivo), cattivo)

    def test_mms_senza_colonne_di_allegato(self):
        """Lo schema minimo di part (solo mid, seq, ct, text) dà un hit con il solo tipo MIME."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            caso = S.nuovo_caso(base)
            S.mmssms(base / "ing" / "data" / "data" / "com.android.providers.telephony" / "databases" / "mmssms.db")
            S.esegui(M, caso, base / "ing")
            al = S.hit(caso, "Allegati MMS Android")
            self.assertEqual(len(al), 1)
            self.assertEqual((al[0]["Tipo MIME"], al[0]["Presente nell'acquisizione"], al[0]["Messaggio"]),
                             ("image/jpeg", "no", 1))
            self.assertNotIn("Nome file", al[0])


if __name__ == "__main__":
    unittest.main()
