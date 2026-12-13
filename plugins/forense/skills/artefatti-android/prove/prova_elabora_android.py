# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di elabora-android.py (cartella e TAR in flusso) con dati SINTETICI: politica dei file scritti su disco,
protezioni anti zip-bomb, archivio troncato, nomi ostili, idempotenza e avvio dei parser.

    uv run plugins/forense/skills/artefatti-android/prove/prova_elabora_android.py
"""
import contextlib
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "artefatti-browser" / "prove"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "artefatti-browser" / "scripts"))
import sintetici_android as S   # noqa: E402
import sintetici as SB          # noqa: E402  (database Chrome sintetici di artefatti-browser)
import prova_firefox as PF      # noqa: E402  (places.sqlite sintetico di artefatti-browser)
import casodb                   # noqa: E402

E = S.carica("elabora-android.py")
APK = b"PK\x03\x04" + b"APK-FINTO-NON-DEVE-ARRIVARE-SUL-DISCO" * 10
ELF = b"\x7fELF" + b"\x00" * 200


def prepara_cartella(radice: Path) -> None:
    """Un'acquisizione /data minima con struttura data/..."""
    d = radice / "data"
    S.mmssms(d / "data" / "com.android.providers.telephony" / "databases" / "mmssms.db")
    S.bugle(d / "data" / "com.google.android.apps.messaging" / "databases" / "bugle_db", con_wal=True)
    S.calllog(d / "data" / "com.android.providers.contacts" / "databases" / "calllog.db")
    S.contacts2_nuovo(d / "data" / "com.android.providers.contacts" / "databases" / "contacts2.db")
    SB.crea_history(d / "data" / "com.android.chrome" / "app_chrome" / "Default" / "History")
    SB.crea_history(d / "data" / "com.microsoft.emmx" / "app_chrome" / "Default" / "History")
    S.scrivi(d / "system" / "packages.xml", S.packages_abx())
    S.scrivi(d / "system" / "packages.list", S.packages_list())
    S.scrivi(d / "system" / "build.prop", S.build_prop())
    S.accounts(d / "system_ce" / "0" / "accounts_ce.db")
    S.scrivi(d / "system" / "users" / "0" / "settings_global.xml", S.settings_xml())
    S.scrivi(d / "misc" / "apexdata" / "com.android.wifi" / "WifiConfigStore.xml", S.wifi_store_xml())
    S.scrivi(d / "misc" / "bluedroid" / "bt_config.conf", S.bt_config())
    S.scrivi(d / "system" / "usagestats" / "0" / "daily" / "1577934245000", S.usagestats_xml())
    S.scrivi(d / "system" / "usagestats" / "0" / "weekly" / "1577934245001", b"\x0a\x03abc\x00\x01protobuf")
    S.scrivi(d / "app" / "x" / "base.apk", APK)
    S.scrivi(d / "app" / "x" / "lib" / "libx.so", ELF)
    S.scrivi(d / "data" / "com.esempio" / "files" / "note.txt", "una nota")
    (d / "user").mkdir(exist_ok=True)
    os.symlink("/data/data", d / "user" / "0")


def aggiungi(t: tarfile.TarFile, nome: str, dati: bytes, tipo=tarfile.REGTYPE, link: str = ""):
    ti = tarfile.TarInfo(nome)
    ti.type = tipo
    ti.mtime = S.S_2020
    if tipo in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        ti.linkname = link
        t.addfile(ti)
    elif tipo == tarfile.DIRTYPE:
        ti.mode = 0o755
        t.addfile(ti)
    else:
        ti.size = len(dati)
        t.addfile(ti, io.BytesIO(dati))


def crea_tar(percorso: Path, cartella: Path, extra=()) -> Path:
    """Impacchetta la cartella (con prefisso data/ già dentro) e i membri `extra` [(nome, dati)] in un TAR.gz."""
    mode = "w:gz" if percorso.name.endswith(".gz") else "w"
    with tarfile.open(percorso, mode) as t:
        aggiungi(t, "data", b"", tarfile.DIRTYPE)
        for p in sorted(cartella.rglob("*")):
            rel = p.relative_to(cartella).as_posix()
            if p.is_symlink():
                aggiungi(t, rel, b"", tarfile.SYMTYPE, os.readlink(p))
            elif p.is_file():
                aggiungi(t, rel, p.read_bytes())
        for nome, dati in extra:
            aggiungi(t, nome, dati)
    return percorso


def lancia(argv, **monkey):
    """Esegue principale(argv) in-process; restituisce (codice, riepilogo JSON)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        codice = E.principale(argv)
    righe = [r for r in out.getvalue().splitlines() if r.startswith("{")]
    return codice, (json.loads(righe[-1]) if righe else {})


def file_sotto(cartella: Path) -> set[str]:
    return {p.relative_to(cartella).as_posix() for p in cartella.rglob("*") if p.is_file()}


class ProvaFunzioni(unittest.TestCase):
    def test_nomi_e_contenuti(self):
        self.assertEqual(E.nome_sicuro("./data//a/./b"), "data/a/b")
        for cattivo in ("/etc/passwd", "a/../b", "..", "C:/x", "a\x00b", "", ".", "\\\\a\\..\\b"):
            self.assertIsNone(E.nome_sicuro(cattivo), cattivo)
        self.assertEqual(E.nome_sicuro("a\\b"), "a/b")
        self.assertTrue(E.sembra_testo(b"ciao\n\tmondo"))
        self.assertFalse(E.sembra_testo(b"a\x00b"))
        self.assertFalse(E.sembra_testo(bytes(range(1, 8)) * 50))
        self.assertTrue(E.blocco_valido("sqlite", b"SQLite format 3\x00" + b"x"))
        self.assertFalse(E.blocco_valido("sqlite", b"altro"))
        self.assertTrue(E.blocco_valido("wal", b"\x37\x7f\x06\x82rest"))
        self.assertFalse(E.blocco_valido("wal", b"zzzz"))
        self.assertTrue(E.blocco_valido("xml", b"ABX\x00\x10"))
        self.assertTrue(E.blocco_valido("xml", b"\xef\xbb\xbf  <?xml version='1.0'?><a/>"))
        self.assertFalse(E.blocco_valido("xml", b"<!DOCTYPE a [<!ENTITY x 'y'>]><a/>"))
        self.assertFalse(E.blocco_valido("xml", b"<!entity x>"))
        self.assertFalse(E.blocco_valido("xml", b"<a>\x00</a>"))
        self.assertFalse(E.blocco_valido("usagestats", b"\x0a\x03abc\x00\x01protobuf"))   # campo 0
        self.assertTrue(E.blocco_valido("usagestats", S.pb_v(1, 5) + S.pb_l(2, "ab")))     # protobuf
        self.assertFalse(E.blocco_valido("xml", S.pb_v(1, 5) + S.pb_l(2, "ab")))           # solo usagestats ammette protobuf
        self.assertTrue(E.e_protobuf(S.pb_v(1, 5)))
        self.assertFalse(E.e_protobuf(b"  <a/>"))
        self.assertFalse(E.e_protobuf(b"ABX\x00"))
        self.assertEqual(E.firma_allegato("data/data/x/app_parts/PART_1", b"\xff\xd8\xff\xe0"), "image/jpeg")
        self.assertIsNone(E.firma_allegato("data/data/x/files/PART_1", b"\xff\xd8\xff\xe0"))
        for nome in ("data/media/0/Android/media/com.whatsapp/WhatsApp/Media/a.jpg", "sdcard/WhatsApp/Media/a.jpg",
                     "data/data/com.google.android.apps.messaging/files/a", "data/data/com.google.android.apps.messaging/cache/a"):
            self.assertEqual(E.firma_allegato(nome, b"\xff\xd8\xff\xe0"), "image/jpeg", nome)
        self.assertIsNone(E.firma_allegato("data/data/x/app_parts/PART_1", b""))
        self.assertTrue(E.blocco_valido("testo", b"ro.a=b\n"))
        self.assertFalse(E.blocco_valido("testo", b"\x00\x01"))

    def test_categorie_e_modelli(self):
        regex = [E.modello_a_regex(m) for m in E.modelli_ingresso()]
        casi = {
            "data/data/com.android.providers.telephony/databases/mmssms.db": "sqlite",
            "data/data/com.google.android.apps.messaging/databases/bugle_db-wal": "wal",
            "data/data/com.android.providers.contacts/databases/calllog.db": "sqlite",
            "data/data/com.android.chrome/app_chrome/Default/Web Data": "sqlite",
            "data/data/com.microsoft.emmx/app_chrome/Default/History-wal": "wal",
            "data/system/packages.xml": "xml", "data/system/packages.list": "testo",
            "data/system/users/0/settings_secure.xml": "xml",
            "data/misc/wifi/WifiConfigStore.xml": "xml", "data/misc/bluedroid/bt_config.conf": "testo",
            "data/system/build.prop": "testo", "data/system_ce/0/accounts_ce.db": "sqlite",
            "data/system_de/0/accounts_de.db": "sqlite",
            "data/system/usagestats/0/daily/123": "usagestats",
            "data/system/usagestats/0/mappings": "usagestats",
            "data/system_ce/0/usagestats/mappings": "usagestats",
            "data/data/com.sec.android.app.sbrowser/app_sbrowser/Default/History": "sqlite",
            "data/data/com.sec.android.app.sbrowser.beta/app_sbrowser/Default/Cookies-wal": "wal",
            "data/data/org.mozilla.firefox/files/mozilla/ab12.default/places.sqlite": "sqlite",
            "data/data/org.mozilla.fenix/databases/places.sqlite-wal": "wal",
            "data/data/org.mozilla.firefox_beta/files/places.sqlite": "sqlite",
            "data/system_ce/0/usagestats/daily/123": "usagestats",
            "user/10/com.android.providers.telephony/databases/mmssms.db": "sqlite",
            "data/data/com.whatsapp/databases/msgstore.db": "sqlite",
            "data/user/0/com.whatsapp.w4b/databases/wa.db-wal": "wal",
            "data/data/org.telegram.messenger/files/cache4.db": "sqlite",
            "data/data/org.telegram.messenger.web/files/cache4.db-wal": "wal",
        }
        for nome, cat in casi.items():
            self.assertEqual(E.categoria_di(nome, regex), cat, nome)
        for nome in ("data/data/org.thoughtcrime.securesms/databases/signal.db",        # SQLCipher: mai estratto
                     "data/data/com.whatsapp/databases/msgstore.db.crypt14", "data/app/x/base.apk", "data/data/com.brave.browser/app_chrome/Default/History",
                     "data/data/com.android.chrome/app_chrome/Default/Login Data", "data/misc/wifi/WifiConfigStoreSoftAp.xml",
                     "data/data/com.android.chrome/shared_prefs/x.xml"):
            self.assertIsNone(E.categoria_di(nome, regex), nome)
        # un modello che corrisponde ma di cui non si conosce il nome base non viene estratto
        regex2 = [E.modello_a_regex("**/*.boh")]
        self.assertIsNone(E.categoria_di("a/b.boh", regex2))
        # ogni modello dei parser Android è coperto da una categoria estraibile
        for m in E.modelli_ingresso():
            esempio = m.replace("**/", "data/").replace("*", "0").replace("{,-wal}", "")
            esempio = esempio.replace("{,.w4b}", "").replace("{msgstore,wa}", "msgstore").replace("{,.web}", "")
            esempio = esempio.replace("{calllog,contacts2}", "calllog").replace("{global,secure,system}", "global")
            esempio = esempio.replace("{places,cookies,formhistory,favicons}", "places").replace("{databases,files}", "files")
            esempio = esempio.replace("{History,Web Data,Favicons,Top Sites,Shortcuts,Network Action Predictor,Cookies}", "History")
            if m.endswith("/signal.db"):             # presente nei modelli (parte il parser), ma non si estrae
                self.assertIsNone(E.categoria_di(esempio, regex))
                continue
            self.assertIsNotNone(E.categoria_di(esempio, regex), (m, esempio))

    def test_contatore(self):
        c = E.Contatore(io.BytesIO(b"abcdef"))
        self.assertEqual(c.read(4), b"abcd")
        self.assertEqual((c.letti, c.tell()), (4, 4))


class ProvaElabora(unittest.TestCase):
    def test_tar_gz_in_flusso_con_parser(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            prepara_cartella(base / "src")
            tar = crea_tar(base / "android.tar.gz", base / "src", extra=[("./data/extra/../ok.txt", b"x")])
            caso = base / "caso"
            sha_apk = hashlib.sha256(APK).hexdigest()
            for giro in range(2):                                       # il rilancio non crea doppioni
                codice, riep = lancia(["--caso", str(caso), "--sorgente", str(tar)])
                self.assertEqual(codice, 0)
                self.assertFalse(riep["troncato"])
                self.assertEqual(riep["nomi_scartati"], 1)              # il nome con '..'
                self.assertEqual((riep["usagestats_protobuf"], riep["usagestats_non_validi"]), (0, 1))
                esiti = {p["parser"]: p for p in riep["parser"]}
                self.assertEqual(set(esiti), {"messaggi-android", "messaggistica-android", "chiamate-contatti-android", "app-android",
                                              "dispositivo-android", "connettivita-android", "sqlite-browser", "firefox"})
                self.assertTrue(all(p["uscita"] == 0 and p["stato"] == "riuscita" for p in esiti.values()), esiti)
                self.assertEqual(esiti["messaggi-android"]["n_hit"], 18)
                self.assertEqual(esiti["app-android"]["n_hit"], 3 + 3 + 2)    # xml + lista + usagestats
                self.assertEqual(esiti["connettivita-android"]["n_hit"], 6 + 3)
                self.assertEqual(esiti["sqlite-browser"]["n_errori"], 0)
                self.assertGreater(esiti["sqlite-browser"]["n_hit"], 0)
            sulle = file_sotto(caso / "estratti" / "A1")
            self.assertIn("data/data/com.android.providers.telephony/databases/mmssms.db", sulle)
            self.assertIn("data/data/com.google.android.apps.messaging/databases/bugle_db-wal", sulle)
            self.assertIn("data/system/packages.xml", sulle)
            for mai in sulle:                                           # nessun eseguibile, APK, media o cache sul disco
                self.assertFalse(mai.endswith((".apk", ".so", ".txt", ".parziale")), mai)
            self.assertFalse(any("usagestats/0/weekly" in s for s in sulle))        # protobuf: non scritto
            tutto = b"".join(p.read_bytes() for p in caso.rglob("*") if p.is_file())
            self.assertNotIn(b"APK-FINTO-NON-DEVE-ARRIVARE-SUL-DISCO", tutto)
            c = casodb.apri(caso, sola_lettura=True)
            try:
                r = c.db.execute("SELECT sha256, dimensione FROM sorgente WHERE percorso = 'data/app/x/base.apk'").fetchall()
                self.assertEqual([tuple(x) for x in r], [(sha_apk, len(APK))])          # uno solo, hash calcolato in flusso
                link = c.db.execute("SELECT collegamento_a FROM sorgente WHERE percorso = 'data/user/0'").fetchone()
                self.assertEqual(link[0], "/data/data")
                n = c.db.execute("SELECT count(*) FROM sorgente WHERE percorso = 'data/system/packages.xml'").fetchone()[0]
                self.assertEqual(n, 1)
                est = c.db.execute("SELECT count(*), sum(sha256 IS NOT NULL) FROM estratto").fetchone()
                self.assertEqual(est[0], est[1])
                self.assertEqual(est[0], len(sulle))
                tipi = {x[0] for x in c.db.execute("SELECT DISTINCT artefatto FROM v_hit")}
                self.assertTrue({"Messaggi Android", "Installed Programs", "Network Profiles", "Chrome Web History",
                                 "Edge Web History", "User Accounts"} <= tipi)
            finally:
                c.chiudi()

    def test_allegati_usagestats_samsung_firefox(self):
        """TAR con allegati MMS in app_parts (mai scritti: hash e firma in flusso), usagestats protobuf V1/V2 con
        mappings, Samsung Internet e Firefox per Android."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sorg = base / "src" / "data"
            pkg = sorg / "data" / "com.android.providers.telephony"
            S.mmssms_allegati(pkg / "databases" / "mmssms.db")
            for nome, dati in (("PART_1.jpg", S.JPEG), ("PART_2.3gp", S.JPEG), ("PART_4.png", S.PNG)):
                S.scrivi(pkg / "app_parts" / nome, dati)
            us = sorg / "system" / "usagestats" / "0"
            S.scrivi(us / "daily" / "1577934245000", S.usagestats_v1())
            S.scrivi(us / "weekly" / "1577934245000", S.usagestats_v2())
            S.scrivi(us / "mappings", S.MAPPINGS_V2)
            S.scrivi(us / "monthly" / "1577934245000", S.usagestats_v1()[:-3] + b"\x00\x00")    # protobuf rotto a metà
            S.scrivi(us / "yearly" / "1577934245000", b"\x00\x01\x02 non protobuf")
            SB.crea_history(sorg / "data" / "com.sec.android.app.sbrowser" / "app_sbrowser" / "Default" / "History")
            profilo = sorg / "data" / "org.mozilla.firefox" / "files" / "mozilla" / "ab.default"
            profilo.mkdir(parents=True)
            PF.crea_places_recente(profilo / "places.sqlite")
            tar = crea_tar(base / "a.tar.gz", base / "src")
            caso = base / "caso"
            for _ in range(2):                                              # il rilancio non crea doppioni
                codice, riep = lancia(["--caso", str(caso), "--sorgente", str(tar)])
                self.assertEqual(codice, 0)
                esiti = {p["parser"]: p for p in riep["parser"]}
                self.assertEqual((riep["usagestats_protobuf"], riep["usagestats_non_validi"]), (3, 2))   # v1, v2, mappings
                self.assertGreater(esiti["firefox"]["n_hit"], 0)
                self.assertEqual(esiti["firefox"]["n_errori"], 0)
                self.assertGreater(esiti["sqlite-browser"]["n_hit"], 0)
                self.assertEqual(esiti["messaggi-android"]["n_hit"], 2 + 10)
                self.assertEqual(esiti["app-android"]["n_hit"], (2 + 4 + 2) + (3 + 4 + 3))
            sulle = file_sotto(caso / "estratti" / "A1")
            self.assertFalse(any("app_parts" in x for x in sulle))              # gli allegati non si scrivono mai
            self.assertIn("data/system/usagestats/0/weekly/1577934245000", sulle)
            self.assertIn("data/system/usagestats/0/mappings", sulle)
            self.assertFalse(any(x.endswith(("monthly/1577934245000", "yearly/1577934245000")) for x in sulle))
            tutto = b"".join(p.read_bytes() for p in caso.rglob("*") if p.is_file())
            self.assertNotIn(b"CONTENUTO-ALLEGATO", tutto)
            c = casodb.apri(caso, sola_lettura=True)
            try:
                r = c.db.execute("SELECT sha256, dimensione, tipo_rilevato FROM sorgente "
                                 "WHERE percorso LIKE '%/app_parts/PART_1.jpg'").fetchall()
                self.assertEqual([tuple(x) for x in r],
                                 [(hashlib.sha256(S.JPEG).hexdigest(), len(S.JPEG), "image/jpeg")])
                n = c.db.execute("SELECT count(*) FROM v_hit WHERE artefatto = 'Allegati MMS Android'").fetchone()[0]
                self.assertEqual(n, 10)
                tipi = {x[0] for x in c.db.execute("SELECT DISTINCT artefatto FROM v_hit")}
                self.assertTrue({"Samsung Internet Web History", "Firefox Web History", "Uso app Android",
                                 "Eventi uso app Android"} <= tipi)
            finally:
                c.chiudi()
            al = {a["Nome file"]: a for a in S.hit(caso, "Allegati MMS Android") if a.get("Nome file")}
            self.assertEqual(al["foto.jpg"]["SHA-256"], hashlib.sha256(S.JPEG).hexdigest())
            self.assertEqual((al["foto.jpg"]["Dimensione (byte)"], al["foto.jpg"]["Tipo dalla firma"]),
                             (len(S.JPEG), "image/jpeg"))
            self.assertTrue(al["foto.jpg"]["Fonte del file"].startswith("registro"))
            self.assertEqual(al["clip.3gp"]["Coerente con il tipo dichiarato"], "no")
            self.assertEqual(al["orfana.png"]["SHA-256"], hashlib.sha256(S.PNG).hexdigest())
            self.assertEqual(al["voce.amr"]["Presente nell'acquisizione"], "no")
            self.assertEqual({h["Browser"] for h in S.hit(caso, "Firefox Web History")}, {"Firefox Android"})
            # senza hash: dimensione e firma restano, gli hash no
            codice, riep = lancia(["--caso", str(base / "caso2"), "--sorgente", str(tar), "--senza-hash", "--solo",
                                   "messaggi-android"])
            self.assertEqual(codice, 0)
            foto = [a for a in S.hit(base / "caso2", "Allegati MMS Android") if a.get("Nome file") == "foto.jpg"][0]
            self.assertEqual((foto["Dimensione (byte)"], foto["Tipo dalla firma"]), (len(S.JPEG), "image/jpeg"))
            self.assertNotIn("SHA-256", foto)
            # cartella estratta: gli allegati si leggono dalla cartella
            codice, riep = lancia(["--caso", str(base / "caso3"), "--sorgente", str(base / "src"), "--solo",
                                   "messaggi-android", "--senza-hash"])
            foto = [a for a in S.hit(base / "caso3", "Allegati MMS Android") if a.get("Nome file") == "foto.jpg"][0]
            self.assertEqual((foto["SHA-256"], foto["Fonte del file"].startswith("file letto")),
                             (hashlib.sha256(S.JPEG).hexdigest(), True))
            c = casodb.apri(base / "caso3", sola_lettura=True)
            try:
                r = c.db.execute("SELECT sha256, tipo_rilevato FROM sorgente WHERE percorso LIKE '%/app_parts/PART_1.jpg'").fetchone()
                self.assertEqual(tuple(r), (None, "image/jpeg"))                 # senza hash: solo la firma
            finally:
                c.chiudi()

    def test_whatsapp_telegram_signal(self):
        """TAR con WhatsApp, Telegram e Signal: i database leggibili si scrivono, i media e Signal (SQLCipher) mai;
        hash e firma dei media vengono dal flusso; la presenza di Signal e dei backup crypt dal registro."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sorg = base / "src" / "data"
            wa = sorg / "data" / "com.whatsapp"
            S.whatsapp_wa_db(wa / "databases" / "wa.db")
            S.whatsapp_msgstore_nuovo(wa / "databases" / "msgstore.db")
            S.telegram_cache4(sorg / "data" / "org.telegram.messenger" / "files" / "cache4.db")
            S.scrivi(sorg / "data" / "org.thoughtcrime.securesms" / "databases" / "signal.db", b"\x99" * 5000)
            media = sorg / "media" / "0" / "Android" / "media" / "com.whatsapp" / "WhatsApp"
            S.scrivi(media / "Media" / "WhatsApp Images" / "IMG-1.jpg", S.FOTO_WA)
            S.scrivi(media / "Media" / "WhatsApp Video" / "VID-1.mp4", S.VIDEO_WA)
            S.scrivi(media / "Databases" / "msgstore.db.crypt14", b"\x01crypt" * 50)
            tar = crea_tar(base / "a.tar", base / "src")
            for _ in range(2):                                              # il rilancio non crea doppioni
                codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--solo", "messaggistica-android"])
                self.assertEqual(codice, 0)
                esito = riep["parser"][0]
                self.assertEqual((esito["parser"], esito["n_errori"]), ("messaggistica-android", 0))
            sulle = file_sotto(base / "caso" / "estratti" / "A1")
            self.assertEqual(sulle, {"data/data/com.whatsapp/databases/wa.db", "data/data/com.whatsapp/databases/msgstore.db",
                                     "data/data/org.telegram.messenger/files/cache4.db"})
            tutto = b"".join(p.read_bytes() for p in (base / "caso").rglob("*") if p.is_file())
            self.assertNotIn(b"foto-whatsapp-inventata", tutto)                    # i media non si scrivono mai
            self.assertNotIn(b"\x99" * 100, tutto)                                 # né il database di Signal
            al = [a for a in S.hit(base / "caso", "Allegati WhatsApp") if a.get("Nome file") == "IMG-1.jpg"][0]
            self.assertEqual((al["Presente nell'acquisizione"], al["Hash coincide con il dichiarato"],
                              al["Tipo dalla firma"], al["Coerente con il tipo dichiarato"]), ("sì", "sì", "image/jpeg", "sì"))
            video = [a for a in S.hit(base / "caso", "Allegati WhatsApp") if a.get("Nome file") == "VID-1.mp4"][0]
            self.assertEqual((video["Tipo dalla firma"], video["Hash coincide con il dichiarato"]), ("video/mp4", "no"))
            app = {a["Elemento"]: a for a in S.hit(base / "caso", "App di messaggistica Android")}
            self.assertEqual(app["data/data/org.thoughtcrime.securesms/databases/signal.db"]["Categoria"],
                             "database cifrato (SQLCipher)")
            self.assertEqual(app["data/data/org.thoughtcrime.securesms/databases/signal.db"]["Dimensione (byte)"], 5000)
            self.assertEqual(app["data/media/0/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"]["Categoria"],
                             "copia di backup cifrata")
            # cartella estratta, senza hash: la firma dei media resta, gli hash no
            codice, riep = lancia(["--caso", str(base / "caso2"), "--sorgente", str(base / "src"), "--solo",
                                   "messaggistica-android", "--senza-hash"])
            self.assertEqual(codice, 0)
            al = [a for a in S.hit(base / "caso2", "Allegati WhatsApp") if a.get("Nome file") == "IMG-1.jpg"][0]
            self.assertEqual((al["Tipo dalla firma"], al["Presente nell'acquisizione"], "SHA-256" in al), ("image/jpeg", "sì", False))

    def test_cartella_estratta_e_tar_semplice(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            prepara_cartella(base / "src")
            os.chmod(base / "src" / "data" / "data" / "com.esempio" / "files" / "note.txt", 0)     # illeggibile
            try:
                codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(base / "src"), "--solo",
                                       "messaggi-android"])
                self.assertEqual(codice, 0)
                self.assertEqual([p["parser"] for p in riep["parser"]], ["messaggi-android"])
                self.assertEqual(riep["parser"][0]["n_hit"], 18)
                self.assertEqual(riep["estratti"], 0)                    # una cartella non si copia
                self.assertFalse((base / "caso" / "estratti" / "A1" / "data").exists())
                c = casodb.apri(base / "caso", sola_lettura=True)
                try:
                    righe = c.db.execute("SELECT percorso, sha256, collegamento_a, tipo FROM sorgente "
                                         "WHERE padre_id IS NOT NULL").fetchall()
                    nomi = {r["percorso"]: r for r in righe}
                    self.assertEqual(nomi["data/app/x/base.apk"]["sha256"], hashlib.sha256(APK).hexdigest())
                    self.assertEqual(nomi["data/user/0"]["collegamento_a"], "/data/data")
                    self.assertNotIn("data/system/packages.xml", nomi)    # lo leggono i parser, non è registrato due volte
                    self.assertIsNone(nomi["data/data/com.esempio/files/note.txt"]["sha256"])
                    self.assertEqual(c.db.execute("SELECT count(*) FROM errore").fetchone()[0], 2)    # WAL + file illeggibile
                finally:
                    c.chiudi()
            finally:
                os.chmod(base / "src" / "data" / "data" / "com.esempio" / "files" / "note.txt", 0o644)
            # TAR non compresso, senza hash e senza parser
            tar = crea_tar(base / "a.tar", base / "src")
            codice, riep = lancia(["--caso", str(base / "caso2"), "--sorgente", str(tar), "--senza-parser",
                                   "--senza-hash", "--ambito", "B7"])
            self.assertEqual((codice, riep["parser"], riep["ambito"]), (0, [], "B7"))
            self.assertTrue((base / "caso2" / "estratti" / "B7" / "data" / "system" / "packages.xml").is_file())
            c = casodb.apri(base / "caso2", sola_lettura=True)
            try:
                self.assertIsNone(c.db.execute("SELECT sha256 FROM sorgente WHERE percorso = 'data/app/x/base.apk'")
                                  .fetchone()[0])
            finally:
                c.chiudi()

    def test_contenuti_non_validi_non_si_scrivono(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            grande_nul = b"ro.x=1\n" * 200_000 + b"\x00" + b"ro.y=2\n" * 10          # NUL dopo il primo blocco (1,4 MiB)
            tar = base / "a.tar.gz"
            with tarfile.open(tar, "w:gz") as t:
                aggiungi(t, "data/data/com.android.providers.contacts/databases/calllog.db", b"\x8f" * 5000)   # FBE
                aggiungi(t, "data/data/com.android.providers.contacts/databases/contacts2.db", b"SQLite format 3\x00" + b"\x00" * 100)
                aggiungi(t, "data/system/build.prop", grande_nul)
                aggiungi(t, "data/system/users/0/settings_global.xml", b"<!DOCTYPE a [<!ENTITY x 'y'>]><settings/>")
                aggiungi(t, "data/system/packages.list", b"\x00\x01\x02" * 100)
                aggiungi(t, "data/misc/bluedroid/bt_config.conf", b"[Info]\nTimeCreated = x\n")
                aggiungi(t, "data/misc/wifi/WifiConfigStore.xml", b"<a>" + b"x" * 5000 + b"</a>")
                aggiungi(t, "data/system/usagestats/0/daily/5", S.usagestats_xml().encode())
                aggiungi(t, "data/data/com.android.chrome/app_chrome/Default/Cookies-wal", b"non-wal")
                aggiungi(t, "data/data/com.android.chrome/app_chrome/Default/History", b"SQLite format 3\x00" + b"\x00" * 100)
            # soglie piccole per provare i limiti di dimensione
            vecchio = E.CAP_TESTO
            E.CAP_TESTO = 4000
            try:
                codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--senza-parser"])
            finally:
                E.CAP_TESTO = vecchio
            self.assertEqual(codice, 0)
            rifiutati = " | ".join(riep["rifiutati"])
            self.assertEqual(riep["non_sqlite"], 2)                      # calllog.db e Cookies-wal non hanno la firma
            for atteso in ("calllog.db", "build.prop", "settings_global.xml", "packages.list", "Cookies-wal",
                           "WifiConfigStore.xml (troppo grande)"):
                self.assertIn(atteso, rifiutati)
            sulle = file_sotto(base / "caso" / "estratti" / "A1")
            self.assertEqual(sulle, {"data/data/com.android.providers.contacts/databases/contacts2.db",
                                     "data/misc/bluedroid/bt_config.conf",
                                     "data/system/usagestats/0/daily/5",
                                     "data/data/com.android.chrome/app_chrome/Default/History"})
            # tetto ai byte scritti
            codice, riep = lancia(["--caso", str(base / "caso3"), "--sorgente", str(tar), "--senza-parser",
                                   "--max-byte-estratti", "10"])
            self.assertEqual(file_sotto(base / "caso3" / "estratti" / "A1"), set())
            self.assertIn("troppo grande", " ".join(riep["rifiutati"]))

    def test_nuls_dopo_il_primo_blocco_e_tetto_in_scrittura(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tar = base / "a.tar"
            with tarfile.open(tar, "w") as t:
                aggiungi(t, "data/system/build.prop", b"ro.x=1\n" * 200_000 + b"\x00" + b"ro.y=2\n" * 10)
                aggiungi(t, "data/data/com.android.providers.telephony/databases/mmssms.db",
                         b"SQLite format 3\x00" + b"\x00" * (3 << 20))
            vecchio = E.CAP_SQLITE
            E.CAP_SQLITE = 2 << 20
            try:
                codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--senza-parser"])
            finally:
                E.CAP_SQLITE = vecchio
            self.assertEqual(codice, 0)
            self.assertEqual(sorted(riep["rifiutati"]), sorted(["data/system/build.prop (contenuto non testo)",
                                                                "data/data/com.android.providers.telephony/databases/mmssms.db (troppo grande)"]))
            self.assertEqual(file_sotto(base / "caso" / "estratti" / "A1"), set())
            # la dimensione dichiarata ok ma il flusso supera il limite: rifiuto in scrittura (cap abbassato a metà lettura)
            codice, riep = lancia(["--caso", str(base / "caso2"), "--sorgente", str(tar), "--senza-parser"])
            self.assertEqual(riep["n_rifiutati"], 1)                       # solo il NUL; lo SQLite da 3 MiB sta nei limiti
            self.assertEqual(len(file_sotto(base / "caso2" / "estratti" / "A1")), 1)

    def test_archivio_troncato(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            prepara_cartella(base / "src")
            S.scrivi(base / "src" / "data" / "zz" / "enorme.bin", os.urandom(3 << 20))     # incomprimibile, in coda
            tar = crea_tar(base / "a.tar.gz", base / "src")
            dati = tar.read_bytes()
            taglio = base / "troncato.tar.gz"
            taglio.write_bytes(dati[: len(dati) - 2_000_000])
            codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(taglio), "--senza-parser"])
            self.assertEqual(codice, 0)
            self.assertTrue(riep["troncato"])
            self.assertGreater(riep["estratti"], 5)                        # quanto letto è stato elaborato
            self.assertFalse(any(p.name.endswith(".parziale") for p in (base / "caso").rglob("*")))
            c = casodb.apri(base / "caso", sola_lettura=True)
            try:
                msg = " ".join(r[0] for r in c.db.execute("SELECT messaggio FROM v_errori"))
                self.assertIn("troncato", msg)
            finally:
                c.chiudi()

    def test_tar_troncato_nel_mezzo_di_un_database(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tar = base / "a.tar"
            with tarfile.open(tar, "w") as t:
                aggiungi(t, "data/data/com.android.providers.telephony/databases/mmssms.db",
                         b"SQLite format 3\x00" + os.urandom(3 << 20))
            tar.write_bytes(tar.read_bytes()[: (3 << 20) // 2])            # tagliato dentro il database
            codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--senza-parser"])
            self.assertEqual((codice, riep["troncato"], riep["estratti"]), (0, True, 0))
            self.assertEqual(file_sotto(base / "caso" / "estratti" / "A1"), set())      # nessun file parziale

    def test_zip_bomb_e_limite_membri(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tar = base / "bomba.tar.gz"
            with tarfile.open(tar, "w:gz") as t:
                aggiungi(t, "data/zeri.bin", b"\x00" * (40 << 20))
                aggiungi(t, "data/dopo.txt", b"non deve essere letto")
            codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--senza-parser",
                                   "--rapporto-max", "5", "--soglia-rapporto", "1000000"])
            self.assertEqual(codice, 0)
            self.assertIn("zip-bomb", riep["fermato"])
            c = casodb.apri(base / "caso", sola_lettura=True)
            try:
                self.assertEqual(c.db.execute("SELECT count(*) FROM sorgente WHERE percorso = 'data/dopo.txt'").fetchone()[0], 0)
                self.assertIn("interrotta", " ".join(r[0] for r in c.db.execute("SELECT messaggio FROM v_errori")))
            finally:
                c.chiudi()
            # limite al numero di membri, anche su una cartella
            prepara_cartella(base / "src")
            for sorg in (crea_tar(base / "a.tar", base / "src"), base / "src"):
                codice, riep = lancia(["--caso", str(base / ("c_" + sorg.name)), "--sorgente", str(sorg),
                                       "--senza-parser", "--max-membri", "3"])
                self.assertIn("oltre 3 membri", riep["fermato"])

    def test_argomenti_sbagliati(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "src" / "data").mkdir(parents=True)
            self.assertEqual(lancia(["--caso", str(base / "c"), "--sorgente", str(base / "non_esiste")])[0], 2)
            self.assertEqual(lancia(["--caso", str(base / "src" / "caso"), "--sorgente", str(base / "src")])[0], 2)
            self.assertEqual(lancia(["--caso", str(base / "src"), "--sorgente", str(base / "src")])[0], 2)
            self.assertEqual(lancia(["--caso", str(E.PLUGIN / "caso_di_prova"), "--sorgente", str(base / "src")])[0], 2)
            self.assertEqual(lancia(["--caso", str(base / "c"), "--sorgente", str(base / "src"), "--solo", "boh"])[0], 2)
            self.assertFalse((E.PLUGIN / "caso_di_prova").exists())

    def test_cartella_di_destinazione_con_collegamento_simbolico(self):
        """Un `estratti/A1/data` che punta fuori dal caso (collegamento preesistente) non fa scrivere fuori."""
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            fuori = base / "fuori"
            fuori.mkdir()
            (base / "caso" / "estratti" / "A1").mkdir(parents=True)
            os.symlink(fuori, base / "caso" / "estratti" / "A1" / "data")
            tar = base / "a.tar"
            with tarfile.open(tar, "w") as t:
                aggiungi(t, "data/system/build.prop", b"ro.x=1\n")
            codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(tar), "--senza-parser"])
            self.assertEqual(codice, 0)
            self.assertEqual(list(fuori.iterdir()), [])
            self.assertIn("fuori dalla cartella", " ".join(riep["rifiutati"]))

    def test_cartella_con_fifo_e_interruzioni(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "src" / "data").mkdir(parents=True)
            os.mkfifo(base / "src" / "data" / "coda")
            codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(base / "src"), "--senza-parser"])
            self.assertEqual((codice, riep["file"]), (0, 0))
            vero = E.da_cartella
            try:
                E.da_cartella = lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())
                self.assertEqual(lancia(["--caso", str(base / "c2"), "--sorgente", str(base / "src")])[0], 130)
                E.da_cartella = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("guasto"))
                self.assertEqual(lancia(["--caso", str(base / "c3"), "--sorgente", str(base / "src")])[0], 1)
            finally:
                E.da_cartella = vero

    def test_avvio_da_riga_di_comando(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(["uv", "run", "--quiet", str(E.SKILL / "scripts" / "elabora-android.py"), "--caso",
                                str(Path(d) / "c"), "--sorgente", str(Path(d) / "non_esiste")],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 2)
            self.assertIn("inesistente", p.stderr)

    def test_uv_assente_e_errore_fatale(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            prepara_cartella(base / "src")
            vero = E.subprocess.run

            def senza_uv(*a, **k):
                raise FileNotFoundError("uv")
            E.subprocess.run = senza_uv
            try:
                codice, riep = lancia(["--caso", str(base / "caso"), "--sorgente", str(base / "src")])
            finally:
                E.subprocess.run = vero
            self.assertEqual(codice, 0)
            self.assertEqual({p["uscita"] for p in riep["parser"]}, {127})
            # errore fatale: la cartella del caso è un file
            (base / "file").write_text("x")
            codice, _ = lancia(["--caso", str(base / "file" / "dentro"), "--sorgente", str(base / "src")])
            self.assertEqual(codice, 1)
            self.assertIsNone(E.ultima_riga_json("niente json qui"))
            self.assertIsNone(E.ultima_riga_json("{non valido"))
            self.assertEqual(E.ultima_riga_json("x\n{\"a\": 1}\n"), {"a": 1})


def _db_bytes(destinazione: Path, fabbrica) -> bytes:
    fabbrica(destinazione)
    return destinazione.read_bytes()


class ProvaAlias(unittest.TestCase):
    """`data/data` alias di `data/user/0`: copia, hard link o collegamento simbolico, nei due ordini; dati SINTETICI."""

    PKG = "com.android.providers.telephony/databases/mmssms.db"

    def _contenuti(self, base: Path):
        sms = _db_bytes(base / "m.db", S.mmssms)
        altro = sms + b"\x00" * 4096          # contenuto diverso (stessa firma): resta separato
        return sms, altro

    def _tar(self, percorso: Path, membri) -> Path:
        with tarfile.open(percorso, "w:gz") as t:
            aggiungi(t, "data", b"", tarfile.DIRTYPE)
            for nome, dati, tipo, link in membri:
                aggiungi(t, nome, dati, tipo, link)
        return percorso

    def _esegui(self, base: Path, membri, extra=()):
        tar = self._tar(base / "a.tar.gz", membri)
        caso = base / "caso"
        codice, riep = lancia(["--caso", str(caso), "--sorgente", str(tar), "--solo", "messaggi-android", *extra])
        self.assertEqual(codice, 0)
        c = casodb.apri(caso, sola_lettura=True)
        try:
            righe = {r["percorso"]: r for r in c.db.execute("SELECT * FROM sorgente WHERE tipo = 'file'")}
            attr = {r[0]: r[1] for r in c.db.execute(
                "SELECT s.percorso, a.valore FROM sorgente_attributo a JOIN sorgente s USING(sorgente_id) "
                "WHERE a.nome = 'alias_percorso'")}
            estratti = [r[0] for r in c.db.execute("SELECT percorso_locale FROM estratto")]
        finally:
            c.chiudi()
        return riep, righe, attr, estratti

    def test_copie_nei_due_ordini(self):
        for ordine in ("alias_prima", "reale_prima"):
            with self.subTest(ordine), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                sms, _ = self._contenuti(base)
                a = ("data/data/" + self.PKG, sms, tarfile.REGTYPE, "")
                r = ("data/user/0/" + self.PKG, sms, tarfile.REGTYPE, "")
                altri = [("data/data/com.esempio/files/x.txt", b"solo alias", tarfile.REGTYPE, "")]
                riep, righe, attr, estratti = self._esegui(base, [a, r, *altri] if ordine == "alias_prima"
                                                           else [r, a, *altri])
                self.assertEqual(riep["parser"][0]["n_hit"], 9)             # i messaggi una volta sola
                self.assertEqual(riep["alias_scartati"], 1)
                self.assertEqual(riep["estratti"], 1)
                self.assertEqual([e for e in estratti if "mmssms" in e], [f"estratti/A1/data/user/0/{self.PKG}"])
                self.assertFalse((base / "caso" / "estratti" / "A1" / "data" / "data").exists())
                self.assertEqual(attr, {"data/user/0/" + self.PKG: "data/data/" + self.PKG})
                self.assertIn("data/data/com.esempio/files/x.txt", righe)         # alias senza reale: resta com'è

    def test_contenuto_diverso_si_tengono_entrambi(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, altro = self._contenuti(base)
            riep, righe, attr, estratti = self._esegui(base, [
                ("data/data/" + self.PKG, altro, tarfile.REGTYPE, ""),
                ("data/user/0/" + self.PKG, sms, tarfile.REGTYPE, "")])
            self.assertEqual((riep["alias_scartati"], riep["alias_diversi"], riep["estratti"]), (0, 1, 2))
            self.assertEqual(attr, {})
            self.assertIn("data/data/" + self.PKG, righe)
            self.assertIn("data/user/0/" + self.PKG, righe)
            self.assertEqual(riep["parser"][0]["n_hit"], 18)

    def test_hard_link_nei_due_versi(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, _ = self._contenuti(base)
            # il reale è un hard link verso il file letto sotto l'alias: il file prende il nome reale
            riep, righe, attr, estratti = self._esegui(base, [
                ("data/data/" + self.PKG, sms, tarfile.REGTYPE, ""),
                ("data/user/0/" + self.PKG, b"", tarfile.LNKTYPE, "data/data/" + self.PKG)])
            self.assertEqual((riep["parser"][0]["n_hit"], riep["alias_scartati"], riep["estratti"]), (9, 0, 1))
            self.assertEqual(attr, {"data/user/0/" + self.PKG: "data/data/" + self.PKG})
            self.assertEqual(righe["data/user/0/" + self.PKG]["sha256"], hashlib.sha256(sms).hexdigest())
            self.assertNotIn("data/data/" + self.PKG, righe)
            self.assertTrue((base / "caso" / "estratti" / "A1" / "data" / "user" / "0" / self.PKG).is_file())
            self.assertFalse((base / "caso" / "estratti" / "A1" / "data" / "data").exists())
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, _ = self._contenuti(base)
            # l'alias è un hard link verso il reale: resta solo come riga di collegamento
            riep, righe, attr, estratti = self._esegui(base, [
                ("data/user/0/" + self.PKG, sms, tarfile.REGTYPE, ""),
                ("data/data/" + self.PKG, b"", tarfile.LNKTYPE, "data/user/0/" + self.PKG)])
            self.assertEqual((riep["parser"][0]["n_hit"], riep["alias_scartati"], riep["estratti"]), (9, 0, 1))
            self.assertEqual(righe["data/data/" + self.PKG]["collegamento_a"], "data/user/0/" + self.PKG)

    def test_collegamento_simbolico_di_cartella(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, _ = self._contenuti(base)
            riep, righe, attr, estratti = self._esegui(base, [
                ("data/user/0/" + self.PKG, sms, tarfile.REGTYPE, ""),
                ("data/data", b"", tarfile.SYMTYPE, "/data/user/0")])
            self.assertEqual((riep["parser"][0]["n_hit"], riep["alias_scartati"]), (9, 0))
            self.assertEqual(righe["data/data"]["collegamento_a"], "/data/user/0")

    def test_senza_hash_e_troncato(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, _ = self._contenuti(base)
            riep, righe, attr, estratti = self._esegui(base, [
                ("data/data/" + self.PKG, sms, tarfile.REGTYPE, ""),
                ("data/data/com.esempio/a.bin", b"MZ" + b"1" * 10, tarfile.REGTYPE, ""),
                ("data/user/0/com.esempio/a.bin", b"MZ" + b"1" * 10, tarfile.REGTYPE, ""),
                ("data/user/0/" + self.PKG, sms, tarfile.REGTYPE, "")], extra=["--senza-hash"])
            self.assertEqual(riep["alias_scartati"], 2)          # stessa dimensione e data
            self.assertEqual(attr["data/user/0/com.esempio/a.bin"], "data/data/com.esempio/a.bin")
            self.assertEqual(riep["parser"][0]["n_hit"], 9)

    def test_cartella_con_alias(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sms, altro = self._contenuti(base)
            # 1) data/data collegamento simbolico di cartella a user/0: non si segue due volte
            src = base / "s1" / "data"
            S.scrivi(src / "user" / "0" / self.PKG, sms)
            S.scrivi(src / "user" / "0" / "com.esempio" / "a.bin", b"MZ1")
            os.symlink("user/0", src / "data")
            codice, riep = lancia(["--caso", str(base / "c1"), "--sorgente", str(base / "s1"), "--solo",
                                   "messaggi-android"])
            self.assertEqual((codice, riep["parser"][0]["n_hit"]), (0, 9))
            c = casodb.apri(base / "c1", sola_lettura=True)
            try:
                self.assertEqual(c.db.execute("SELECT collegamento_a FROM sorgente WHERE percorso = 'data/data'")
                                 .fetchone()[0], "user/0")
            finally:
                c.chiudi()
            # 2) copia vera, hard link e file con contenuto diverso
            src = base / "s2" / "data"
            S.scrivi(src / "user" / "0" / self.PKG, sms)
            S.scrivi(src / "data" / self.PKG, sms)                                       # copia
            S.scrivi(src / "user" / "0" / "com.esempio" / "a.bin", b"MZ1")
            os.makedirs(src / "data" / "com.esempio")
            os.link(src / "user" / "0" / "com.esempio" / "a.bin", src / "data" / "com.esempio" / "a.bin")  # hard link
            S.scrivi(src / "user" / "0" / "com.esempio" / "b.bin", b"MZ2")
            S.scrivi(src / "data" / "com.esempio" / "b.bin", b"MZ3")                         # diverso
            S.scrivi(src / "data" / "com.esempio" / "c.bin", b"MZ4")                         # solo alias
            codice, riep = lancia(["--caso", str(base / "c2"), "--sorgente", str(base / "s2"), "--solo",
                                   "messaggi-android"])
            self.assertEqual((codice, riep["parser"][0]["n_hit"], riep["alias_scartati"], riep["alias_diversi"]),
                             (0, 9, 1, 1))
            c = casodb.apri(base / "c2", sola_lettura=True)
            try:
                percorsi = {r[0] for r in c.db.execute("SELECT percorso FROM sorgente WHERE tipo = 'file'")}
                self.assertEqual(percorsi, {"data/user/0/com.esempio/a.bin", "data/user/0/com.esempio/b.bin",
                                            "data/data/com.esempio/b.bin", "data/data/com.esempio/c.bin"})
            finally:
                c.chiudi()
            # 3) cartella con collegamento simbolico a un file e senza hash
            S.scrivi(base / "s3" / "data" / "user" / "0" / self.PKG, sms)
            os.makedirs(base / "s3" / "data" / "data" / "com.android.providers.telephony" / "databases")
            os.symlink(base / "s3" / "data" / "user" / "0" / self.PKG, base / "s3" / "data" / "data" / self.PKG)
            codice, riep = lancia(["--caso", str(base / "c3"), "--sorgente", str(base / "s3"), "--solo",
                                   "messaggi-android", "--senza-hash"])
            self.assertEqual((codice, riep["parser"][0]["n_hit"]), (0, 9))
            # 4) hard link vero tra i due nomi, letto dal parser
            S.scrivi(base / "s4" / "data" / "user" / "0" / self.PKG, sms)
            os.makedirs(base / "s4" / "data" / "data" / "com.android.providers.telephony" / "databases")
            os.link(base / "s4" / "data" / "user" / "0" / self.PKG, base / "s4" / "data" / "data" / self.PKG)
            codice, riep = lancia(["--caso", str(base / "c4"), "--sorgente", str(base / "s4"), "--solo",
                                   "messaggi-android"])
            self.assertEqual((codice, riep["parser"][0]["n_hit"]), (0, 9))

    def test_funzioni(self):
        self.assertTrue(E.stessa_cosa({"sha256": "a", "size": 1}, {"sha256": "a", "size": 1}))
        self.assertFalse(E.stessa_cosa({"sha256": "a", "size": 1}, {"sha256": "b", "size": 1}))
        self.assertTrue(E.stessa_cosa({"sha256": None, "size": 1, "mtime": 5}, {"sha256": None, "size": 1, "mtime": 5}))
        self.assertTrue(E.stessa_cosa({"inode": (1, 2), "size": 1}, {"inode": (1, 2), "size": 9}))
        E._togli_file(None, Path("/x"))


if __name__ == "__main__":
    unittest.main()
