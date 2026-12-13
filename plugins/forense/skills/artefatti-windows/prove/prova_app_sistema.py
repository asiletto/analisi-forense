# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `app-sistema` con dati sintetici (nessuna immagine, nessun dato reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_app_sistema.py

Costruisce in una cartella temporanea un albero `estratti/` finto con tutte le fonti che il parser legge:
ActivitiesCache.db (in modalita' WAL, con i dati nel solo file -wal, per provare la copia temporanea),
wpndatabase.db (notifiche vive, una non-toast, una con XML rotto, piu' una cancellata recuperabile per
carving), log di Defender (MPLog con blocco BM e righe d'interesse, MPDetection con ogni riga datata, un log
di Service che non si interpreta), un Pca*.txt e un -wal che vanno ignorati, un preferito .url (con cartella,
IconFile e data Modified), un .url senza URL (errore), la cronologia PowerShell e l'index.dat di Office (con
una riga non valida). Poi lancia il parser dalla riga di comando, come farebbe l'orchestratore, e verifica
hit, campi, date, errori, avvisi e il rilancio senza doppioni. Prove unitarie per le funzioni pure
(decodifica dei record SQLite, varint, toast, testo con vari encoding). Tutti i nomi sono d'esempio
(computer `PC-PROVA`, utente `mario`); date nel 2020.
"""
import base64
import importlib.util
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ntfs_comune as nc   # noqa: E402
import casodb               # noqa: E402

spec = importlib.util.spec_from_file_location("app_sistema", nc.SCRIPTS / "app_sistema.py")
aps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aps)

FT_2020 = 132223104000000000                 # FILETIME ~ 2020-01-23 (100 ns dal 1601)
EPOCH_2020 = 1577880000                       # 2020-01-01T12:00:00Z circa

TOAST_OK = (b'<toast launch="app:apri"><visual><binding template="generic">'
            b'<text>Titolo</text><text>Sottotesto</text><text>Corpo uno</text><text>Corpo due</text>'
            b'</binding></visual></toast>')
TOAST_CANC = (b'<toast launch="app:cancellata"><visual><binding><text>Era qui</text></binding></visual></toast>')
TOAST_ROTTO = b'<toast><visual><binding><text>senza chiusura'


# --------------------------------------------------------------------------- costruzione delle fonti

COLONNE_ACT = ["Id", "AppId", "ActivityType", "StartTime", "EndTime", "CreatedInCloud", "LastModifiedTime",
               "LastModifiedOnClient", "ExpirationTime", "IsLocalOnly", "Tag", "Group", "ActivityStatus",
               "PlatformDeviceId", "Payload", "ClipboardPayload"]


def _crea_activitiescache_wal(dest: Path, staging: Path) -> None:
    """ActivitiesCache.db in modalita' WAL: i dati restano nel -wal (copiato accanto al db), cosi' il parser
    deve leggerli dalla copia temporanea (ramo WAL di apri_db)."""
    staging.mkdir(parents=True, exist_ok=True)
    src = staging / "ActivitiesCache.db"
    if src.exists():
        src.unlink()
    wal = Path(str(src) + "-wal")
    if wal.exists():
        wal.unlink()
    con = sqlite3.connect(src)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute(f'CREATE TABLE Activity({", ".join(chr(34) + c + chr(34) for c in COLONNE_ACT)})')
    clip = '[{"content": "' + base64.b64encode("appunti copiati".encode()).decode() + '"}]'
    righe = [
        # riga ricca: AppId lista di dict, Id 16 byte (UUID), payload completo, appunti, IsLocalOnly vero
        (bytes(range(16)),
         '[{"platform":"windows_win32","application":"C:\\\\x.exe"},{"platform":"afs","application":"y"}]',
         5, EPOCH_2020, EPOCH_2020 + 10, EPOCH_2020, EPOCH_2020, EPOCH_2020, EPOCH_2020 + 999, 1,
         "tag1", "gruppo1", 2, "dev-123",
         '{"appDisplayName":"App X","contentUri":"https://esempio.org/a","activeDurationSeconds":42,'
         '"displayText":"testo mostrato","description":"una descrizione","userTimezone":"Europe/Rome"}',
         clip),
        # AppId stringa non-JSON (eccezione gestita), tipo fuori mappa, Id intero, IsLocalOnly falso,
        # payload bytes, clipboard non-JSON (eccezione gestita)
        (555, "programma-non-json", 99, EPOCH_2020, None, None, None, None, None, 0,
         None, None, None, None, b'{"appDisplayName":"App Y"}', b"non json"),
        # AppId lista vuota (ramo else), payload stringa che non inizia con {, IsLocalOnly NULL
        (None, "[]", None, None, None, None, None, None, None, None,
         None, None, None, None, "testo non json", None),
        # AppId lista con elemento non-dict (guardie), payload { ma JSON rotto, durata non intera
        (None, '["soltanto-stringa"]', 6, EPOCH_2020, None, None, None, None, None, None,
         None, None, None, None, '{"activeDurationSeconds":"non-int", bad', None),
        # riga che fa fallire valori_attivita: AppId intero -> json.loads(int) solleva TypeError
        (None, 5, 10, None, None, None, None, None, None, None, None, None, None, None, None, None),
    ]
    con.executemany(f'INSERT INTO Activity({", ".join(chr(34) + c + chr(34) for c in COLONNE_ACT)}) '
                    f'VALUES ({", ".join("?" * len(COLONNE_ACT))})', righe)
    con.commit()
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest / "ActivitiesCache.db")
    shutil.copy2(wal, dest / "ActivitiesCache.db-wal")
    con.close()


def _crea_wpndatabase(dest: Path) -> None:
    """wpndatabase.db NON in WAL: notifiche vive + una cancellata (recuperabile per carving)."""
    dest.mkdir(parents=True, exist_ok=True)
    p = dest / "wpndatabase.db"
    if p.exists():
        p.unlink()
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE NotificationHandler(RecordId INTEGER PRIMARY KEY, PrimaryId TEXT)")
    con.execute("INSERT INTO NotificationHandler VALUES (7, 'App.Esempio')")
    con.execute('CREATE TABLE Notification("Order" INTEGER PRIMARY KEY, Id INTEGER, HandlerId INTEGER, '
                'ActivityId BLOB, Type TEXT, Payload BLOB, Tag TEXT, "Group" TEXT, ExpiryTime INTEGER, '
                'ArrivalTime INTEGER, DataVersion INTEGER, PayloadType TEXT, BootId INTEGER, ExpiresOnReboot TEXT)')
    act = bytes(range(16))
    sql = ('INSERT INTO Notification VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    con.execute(sql, (1, 100, 7, act, "toast", TOAST_OK, "tagA", "grpA", FT_2020 + 10 ** 9, FT_2020, 1, "toast", 0, None))
    con.execute(sql, (2, 101, 7, act, "tile", b"<tile/>", None, None, None, FT_2020, 1, "tile", 0, None))   # non toast
    con.execute(sql, (3, 102, 7, act, "toast", TOAST_ROTTO, None, None, None, FT_2020, 1, "toast", 0, None))  # XML rotto (vivo)
    con.execute(sql, (4, 103, 7, act, "toast", TOAST_CANC, "tagC", "grpC", None, FT_2020, 1, "toast", 0, None))
    con.commit()
    con.execute('DELETE FROM Notification WHERE "Order" = 4')     # resta nello spazio libero: carving
    con.commit()
    con.close()


def _utf16(testo: str) -> bytes:
    return b"\xff\xfe" + testo.encode("utf-16-le")


def _mplog() -> bytes:
    righe = [
        "BEGIN BM telemetry",
        "ImagePath: C:\\Users\\mario\\Downloads\\strumento.exe",
        "ProcessID: 4321",
        "ProcessCreationTime: %d" % FT_2020,
        "CreationTime: 01-23-2020 10:00:00",
        "ThreatLevel: -1",
        "SigSha: abc123",
        "SignatureID: 2000",
        "GUID: {0000-1111}",
        "SessionID: 7",
        "Taint Info: nessuno",
        "Operations: read",
        "END BM telemetry",
        "2020-01-23T10:05:00.500Z [Mitigation] detected threat Trojan:Win32/Esempio",
        "2020-01-23T10:06:00Z quarantine completata",
        "2020-01-23T10:07:00Z no change detected",          # escluso
        "riga senza data da ignorare",
    ]
    return _utf16("\n".join(righe))


def _mpdetection() -> bytes:
    # log di soli eventi: ogni riga datata e' un evento (ramo tutte=True)
    return _utf16("2020-01-23T11:00:00Z [Detection] minaccia trovata\n2020-01-23T11:01:00Z altra riga\n")


def _costruisci_ingresso(base: Path) -> Path:
    ing = base / "ingresso"
    staging = base / "staging"
    _crea_activitiescache_wal(ing / "Users/mario/AppData/Local/ConnectedDevicesPlatform/L.sess", staging)
    _crea_wpndatabase(ing / "Users/mario/AppData/Local/Microsoft/Windows/Notifications")
    difesa = ing / "ProgramData/Microsoft/Windows Defender/Support"
    nc.scrivi(difesa, "MPLog-07152020-123456.log", _mplog())
    nc.scrivi(difesa, "MPDetection-07152020.log", _mpdetection())
    nc.scrivi(ing / "ProgramData/Microsoft/Windows Defender/Scans/History/Service", "Detections.log",
              _utf16("2020-01-23T09:00:00Z riga di servizio\n"))
    nc.scrivi(ing / "Windows/appcompat/pca", "PcaAppLaunchDic.txt", b"ignorato dal parser pca")
    # preferito .url completo (in sottocartella, con data Modified e IconFile)
    url = ("[InternetShortcut]\r\nURL=https://esempio.org/pagina\r\n"
           "IconFile=https://esempio.org/favicon.ico\r\nModified=%s\r\n"
           % struct.pack("<Q", FT_2020).hex())
    nc.scrivi(ing / "Users/mario/Favorites/Collegamenti", "Sito.url", url.encode("utf-8"))
    nc.scrivi(ing / "Users/mario/Favorites", "Radice.url",
              b"[InternetShortcut]\r\nURL=https://esempio.org/radice\r\n")
    nc.scrivi(ing / "Users/mario/Favorites", "Rotto.url", b"[InternetShortcut]\r\nNienteUrl=1\r\n")  # errore
    nc.scrivi(ing / "Users/mario/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine",
              "ConsoleHost_history.txt", b"Get-Process\r\n\r\nGet-ChildItem C:\\\r\n")
    office = ("[File MRU]\r\n\r\n"                 # riga vuota: saltata
              "Item 1=[F00000000][T%016X][O00000000]*C:\\Users\\mario\\Documents\\relazione.docx\r\n"
              "riga non valida senza formato\r\n" % FT_2020)
    nc.scrivi(ing / "Users/mario/AppData/Roaming/Microsoft/Office/Recent", "index.dat", office.encode("utf-8"))
    return ing


# --------------------------------------------------------------------------- prova di integrazione

class ProvaIntegrazione(unittest.TestCase):
    def test_riga_di_comando(self):
        tmp, base, cartella = nc.caso_nuovo()
        try:
            ing = _costruisci_ingresso(base)
            p, r = nc.lancia("app_sistema.py", cartella, ing)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(r["stato"], "riuscita", p.stderr)
            self.assertGreaterEqual(r["n_errori"], 2)       # .url senza URL + riga index.dat non valida (+ riga Activity rotta)
            self.assertGreaterEqual(r["n_avvisi"], 1)       # notifica non-toast, record residuo scartato, WAL...

            caso = casodb.apri(cartella)
            tl = nc.hit_di(caso, "Windows Timeline Activity")
            self.assertEqual(len(tl), 4)                    # 5 righe, una rotta va negli errori
            ricca = [h for h in tl if h.get("Display Name") == "App X"][0]
            self.assertEqual(ricca["Application Name"], "C:\\x.exe")
            self.assertEqual(ricca["Activity Type"], "Open App/File/Page")
            self.assertEqual(ricca["Focus (Seconds)"], 42)
            self.assertEqual(ricca["Contenuto degli appunti"], "appunti copiati")
            self.assertTrue(ricca["Start Date/Time - UTC (yyyy-mm-dd)"].startswith("2020-01-01"))
            self.assertEqual(ricca["Local Only"], "True")
            self.assertEqual(ricca["Activity ID"], "03020100-0504-0706-0809-0a0b0c0d0e0f")
            self.assertTrue(any(h.get("Application Name") == "programma-non-json" for h in tl))
            self.assertTrue(any(h.get("Activity Type") == "99 (non decodificato)" for h in tl))

            notifiche = nc.hit_di(caso, "Windows Notification Center")
            self.assertEqual(len(notifiche), 2)             # 1 viva + 1 residua (carving)
            viva = [h for h in notifiche if h.get("Title") == "Titolo"][0]
            self.assertEqual(viva["Subtext"], "Sottotesto")
            self.assertEqual(viva["Message"], "Corpo uno\nCorpo due")
            self.assertEqual(viva["Applicazione"], "App.Esempio")
            self.assertEqual(viva["Azione di apertura"], "app:apri")
            residua = [h for h in notifiche if h.get("Title") == "Era qui"][0]
            self.assertIn("residuo", residua["Origine del record"])

            file_def = nc.hit_di(caso, "Windows Defender Logs")
            self.assertEqual(len(file_def), 3)              # MPLog, MPDetection, Service
            bm = nc.hit_di(caso, "Defender - Telemetria dei processi")
            self.assertEqual(len(bm), 1)
            self.assertEqual(bm[0]["ID del processo"], 4321)
            self.assertEqual(bm[0]["Percorso dell'immagine"], "C:\\Users\\mario\\Downloads\\strumento.exe")
            eventi = nc.hit_di(caso, "Defender - Eventi del log")
            self.assertGreaterEqual(len(eventi), 3)         # 2 d'interesse di MPLog + 2 di MPDetection (no change escluso)
            self.assertTrue(any(h.get("Categoria") == "Mitigation" for h in eventi))

            pref = nc.hit_di(caso, "Internet Explorer Favorites")
            self.assertEqual(len(pref), 2)                  # Sito + Radice (Rotto va negli errori)
            sito = [h for h in pref if h.get("Favorite Name") == "Sito"][0]
            self.assertEqual(sito["URL"], "https://esempio.org/pagina")
            self.assertEqual(sito["User"], "mario")
            self.assertEqual(sito["Folder Structure"], "Collegamenti")
            self.assertTrue(sito["Modified Date/Time - UTC (yyyy-mm-dd)"].startswith("2020-"))
            self.assertEqual(sito["Icon URL"], "https://esempio.org/favicon.ico")
            radice = [h for h in pref if h.get("Favorite Name") == "Radice"][0]
            self.assertNotIn("Folder Structure", radice)    # direttamente sotto Favorites: nessuna sottocartella

            ps = nc.hit_di(caso, "Cronologia comandi PowerShell")
            self.assertEqual(len(ps), 2)                    # la riga vuota e' saltata
            self.assertEqual({h["Comando"] for h in ps}, {"Get-Process", "Get-ChildItem C:\\"})

            office = nc.hit_di(caso, "Elementi recenti di Office")
            self.assertEqual(len(office), 1)                # la riga non valida va negli errori
            self.assertEqual(office[0]["Nome"], "Item 1")
            self.assertEqual(office[0]["Sezione"], "File MRU")
            caso.chiudi()

            # rilancio: nessun doppione
            p2, r2 = nc.lancia("app_sistema.py", cartella, ing)
            self.assertEqual(r2["stato"], "riuscita", p2.stderr)
            caso = casodb.apri(cartella)
            self.assertEqual(len(nc.hit_di(caso, "Windows Timeline Activity")), 4)
            self.assertEqual(len(nc.hit_di(caso, "Windows Notification Center")), 2)
            caso.chiudi()
        finally:
            tmp.cleanup()


# --------------------------------------------------------------------------- prove unitarie (funzioni pure)

def _record_sqlite(tipi: list[int], corpo: bytes) -> bytes:
    """Un record SQLite: intestazione (lunghezza + tipi seriali) + corpo."""
    seriali = b"".join(bytes([t]) for t in tipi)
    hlen = 1 + len(seriali)
    return bytes([hlen]) + seriali + corpo


class ProvaFunzioniPure(unittest.TestCase):
    def test_varint(self):
        self.assertEqual(aps._varint(bytes([0x7F]), 0), (0x7F, 1))
        self.assertEqual(aps._varint(bytes([0x81, 0x00]), 0), (0x80, 2))
        # cammino a 9 byte: i primi 8 con bit alto, il nono intero
        v, q = aps._varint(bytes([0x81] * 8 + [0x7F]), 0)
        self.assertEqual(q, 9)

    def test_dim_seriale(self):
        self.assertEqual(aps._dim_seriale(0), 0)
        self.assertEqual(aps._dim_seriale(6), 8)
        self.assertEqual(aps._dim_seriale(13), 0)            # testo di lunghezza 0
        self.assertEqual(aps._dim_seriale(17), 2)            # testo di 2 byte
        self.assertEqual(aps._dim_seriale(18), 3)            # blob di 3 byte
        for riservato in (10, 11):
            with self.assertRaises(ValueError):
                aps._dim_seriale(riservato)

    def test_decodifica_record(self):
        # tipi: NULL, int8(1b), costante 0, costante 1, float(8b, non decodificato), testo(2b), blob(3b)
        corpo = bytes([0x05]) + struct.pack(">d", 1.0) + b"ab" + b"\x01\x02\x03"
        d = _record_sqlite([0, 1, 8, 9, 7, 17, 18], corpo)
        valori = aps.decodifica_record(d, 0)
        self.assertEqual(valori, [None, 5, 0, 1, None, "ab", b"\x01\x02\x03"])

    def test_decodifica_record_invalido(self):
        with self.assertRaises(ValueError):
            aps.decodifica_record(bytes([0x01, 0x00]), 0)    # hlen < 2
        with self.assertRaises(ValueError):
            aps.decodifica_record(bytes([0x08, 0x11]) + b"", 0)  # intestazione oltre la fine
        with self.assertRaises(ValueError):
            aps.decodifica_record(bytes([0x02, 0x11]), 0)    # corpo troncato: valore oltre la fine

    def test_trova_toast_rami(self):
        """Esercita i rami interni del carving: intestazione candidata ma record non valido o con != 14 colonne."""
        buf = bytearray(b"\xff" * 300)
        # intestazione con un tipo seriale riservato (10): decodifica_record solleva -> ramo except/continue
        p1 = 50
        buf[p1] = 12
        buf[p1 + 1:p1 + 12] = bytes([0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        t1 = p1 + 12 + 1 + 1 + 16
        buf[t1:t1 + 5] = b"toast"
        # intestazione valida ma con 11 colonne (!= 14) -> ramo len(valori) != 14
        p2 = 150
        buf[p2] = 12
        buf[p2 + 1:p2 + 12] = bytes([0] * 11)
        t2 = p2 + 12 + 1 + 1 + 16
        buf[t2:t2 + 5] = b"toast"
        self.assertEqual(aps.trova_toast_residui(bytes(buf)), [])   # nessun record valido, ma i rami sono percorsi

    def test_notifiche_senza_handler(self):
        """wpndatabase senza tabella NotificationHandler: avviso, ma le notifiche escono comunque."""
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            caso = casodb.apri(d / "caso", crea=True)
            p = d / "wpndatabase.db"
            con = sqlite3.connect(p)
            con.execute('CREATE TABLE Notification("Order" INTEGER PRIMARY KEY, Id INTEGER, HandlerId INTEGER, '
                        'ActivityId BLOB, Type TEXT, Payload BLOB, Tag TEXT, "Group" TEXT, ExpiryTime INTEGER, '
                        'ArrivalTime INTEGER, DataVersion INTEGER, PayloadType TEXT, BootId INTEGER, ExpiresOnReboot TEXT)')
            con.execute('INSERT INTO Notification VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                        (1, 100, 7, bytes(range(16)), "toast", TOAST_OK, None, None, None, FT_2020, 1, "toast", 0, None))
            con.commit()
            con.close()
            sid = caso.sorgente_da_file(p)
            tipo = caso.definisci_tipo("Windows Notification Center", "Operating System", aps.CAMPI_NOTIFICHE, parser="app-sistema")
            with caso.inizia_esecuzione(parser="app-sistema", versione="t", ambito="prova") as es:
                aps.elabora_notifiche(caso, es, tipo, p, sid)
            notifiche = nc.hit_di(caso, "Windows Notification Center")
            self.assertEqual(len(notifiche), 1)
            self.assertNotIn("Applicazione", notifiche[0])   # senza NotificationHandler non c'e' il gestore
            caso.chiudi()

    def test_notifiche_senza_payloadtype(self):
        """wpndatabase di uno schema piu' vecchio: la tabella Notification non ha la colonna PayloadType.
        Il parser deve costruire la SELECT tollerando la colonna assente (NULL) e leggere comunque le notifiche."""
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            caso = casodb.apri(d / "caso", crea=True)
            p = d / "wpndatabase.db"
            con = sqlite3.connect(p)
            con.execute("CREATE TABLE NotificationHandler(RecordId INTEGER PRIMARY KEY, PrimaryId TEXT)")
            con.execute("INSERT INTO NotificationHandler VALUES (7, 'App.Esempio')")
            # niente PayloadType, niente BootId/ExpiresOnReboot: 11 colonne
            con.execute('CREATE TABLE Notification("Order" INTEGER PRIMARY KEY, Id INTEGER, HandlerId INTEGER, '
                        'ActivityId BLOB, Type TEXT, Payload BLOB, Tag TEXT, "Group" TEXT, ExpiryTime INTEGER, '
                        'ArrivalTime INTEGER, DataVersion INTEGER)')
            con.execute('INSERT INTO Notification VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                        (1, 100, 7, bytes(range(16)), "toast", TOAST_OK, None, None, None, FT_2020, 1))
            con.commit()
            con.close()
            sid = caso.sorgente_da_file(p)
            tipo = caso.definisci_tipo("Windows Notification Center", "Operating System", aps.CAMPI_NOTIFICHE, parser="app-sistema")
            with caso.inizia_esecuzione(parser="app-sistema", versione="t", ambito="prova") as es:
                aps.elabora_notifiche(caso, es, tipo, p, sid)
            notifiche = nc.hit_di(caso, "Windows Notification Center")
            self.assertEqual(len(notifiche), 1)
            self.assertEqual(notifiche[0].get("Applicazione"), "App.Esempio")
            caso.chiudi()

    def test_interpreta_toast(self):
        r = aps.interpreta_toast(TOAST_OK)
        self.assertEqual(r["testi"][0], "Titolo")
        self.assertEqual(r["launch"], "app:apri")
        with self.assertRaises(ValueError):
            aps.interpreta_toast(b'<!DOCTYPE toast><toast/>')
        with self.assertRaises(ValueError):
            aps.interpreta_toast(b'<altro/>')

    def test_interpreta_bm(self):
        d = aps.interpreta_bm(["ImagePath: C:\\x.exe", "ProcessID: 7", "SenzaDuePunti"])
        self.assertEqual(d["ImagePath"], "C:\\x.exe")
        self.assertEqual(d["ProcessID"], "7")
        self.assertEqual(d["SenzaDuePunti"], "")

    def test_utente_da_percorso(self):
        self.assertEqual(aps.utente_da_percorso("C:/Users/mario/x"), "mario")
        self.assertEqual(aps.utente_da_percorso("\\Users\\anna\\y"), "anna")
        self.assertIsNone(aps.utente_da_percorso(None))
        self.assertIsNone(aps.utente_da_percorso("senza"))

    def test_testo_file(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "u16bom").write_bytes(b"\xff\xfe" + "cia\u00f2".encode("utf-16-le"))
            self.assertEqual(aps.testo_file(d / "u16bom"), "cia\u00f2")
            (d / "u8bom").write_bytes(b"\xef\xbb\xbf" + "cia\u00f2".encode("utf-8"))
            self.assertEqual(aps.testo_file(d / "u8bom"), "cia\u00f2")
            (d / "u16noheader").write_bytes("ab".encode("utf-16-le"))   # euristica b1==0 e b3==0
            self.assertEqual(aps.testo_file(d / "u16noheader"), "ab")
            (d / "u8").write_bytes("semplice".encode("utf-8"))
            self.assertEqual(aps.testo_file(d / "u8"), "semplice")
            (d / "cp1252").write_bytes(b"caff\xe8 e pi\xf9")            # non UTF-8: ripiego cp1252
            self.assertEqual(aps.testo_file(d / "cp1252"), "caff\u00e8 e pi\u00f9")

    def test_date_fs_sorgente_assente(self):
        with tempfile.TemporaryDirectory() as t:
            caso = casodb.apri(Path(t) / "caso", crea=True)
            self.assertEqual(aps.date_fs(caso, 999999), {})
            caso.chiudi()


if __name__ == "__main__":
    unittest.main(verbosity=2)
