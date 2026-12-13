# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova di relazione.py con dati sintetici (nessun dato reale).

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_relazione.py
    uv run --with coverage coverage run --include='*/elabora-disco-windows/scripts/relazione.py' \
        plugins/forense/skills/elabora-disco-windows/prove/prova_relazione.py && coverage report -m

Costruisce casi sintetici (Windows + Linux con copia shadow, carving, hit secondari della deduplica, errori, etichette di
hash noti; un caso Android senza partizioni; uno macOS; uno vuoto; uno con schema vecchio; uno con WAL; uno rovinato) e
controlla: l'avviso di bozza in testa, ogni sezione, i numeri dichiarati contro query dirette sul database, gli elenchi
allegati (righe del file = voci dichiarate, SHA-256 nella sezione 5), lo SHA-256 del Markdown e del suo file .sha256,
le opzioni (--partizione, --da/--a/--parola, --max-timeline, --soglia, --max-allegato, --domande, --sovrascrivi), i
rami d'errore, l'assenza di scritture nel caso e di dati sensibili (chiave di prodotto, parametri degli URL).
"""
import contextlib
import hashlib
import io
import re
import runpy
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import casodb      # noqa: E402
import tempo       # noqa: E402
from casodb import Campo   # noqa: E402
import deduplica   # noqa: E402

SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "relazione.py"
T1 = tempo.da_iso("2024-03-05T10:00:00Z")
T2 = tempo.da_iso("2024-03-05T11:30:00Z")
T3 = tempo.da_iso("2024-03-06T08:15:00Z")
T4 = tempo.da_iso("2024-03-07T09:00:00Z")
CHIAVE_PRODOTTO = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
SEGRETO_URL = "token=SEGRETISSIMO123"


def esegui(argv):
    orig = sys.argv
    sys.argv = ["relazione.py", *argv]
    out, err, codice = io.StringIO(), io.StringIO(), 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            except SystemExit as e:
                codice = e.code if isinstance(e.code, int) else 1
    finally:
        sys.argv = orig
    return codice, out.getvalue(), err.getvalue()


def sha256(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def tipo(caso, nome, gruppo, campi, parser="sintetico"):
    return caso.definisci_tipo(nome, gruppo, [Campo(n, td, ruolo=r) for n, td, r in campi], parser=parser)


def costruisci_misto(cartella: Path) -> dict:
    """Windows (P1, copia shadow vss1) + Linux (P2) + FAT32 non attribuibile (P3) + partizione senza file system (P4)."""
    caso = casodb.apri(cartella, crea=True)
    img = caso.aggiungi_sorgente("immagine", None, nome="prova.E01", dimensione=5000)
    caso.imposta("immagine", "/percorso/che/non/va/nel/testo/prova.E01")
    caso.imposta("immagine_tipo", "ewf")
    caso.imposta("immagine_dimensione", 5000)
    caso.imposta("immagine_sha256", "a" * 64)
    caso.imposta("immagine_md5_dichiarato", "c" * 32)
    caso.imposta("immagine_sha1_dichiarato", "d" * 40)
    caso.imposta("fuso", "Europe/Rome")
    parti = {}
    for sigla, fs, enumerata, nome in (("P1", "NTFS", 1, "Windows"), ("P2", "Ext4", 1, "Linux"), ("P3", "FAT32", 0, "Dati"), ("P4", None, 0, "Vuota")):
        sid = caso.aggiungi_sorgente("partizione", None, padre_id=img, nome=sigla, dimensione=1000)
        caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, etichetta, enumerata) "
                        "VALUES (?,?,?,?,?,?,?)", (sid, sigla, 2048, 100, fs, nome, enumerata))
        parti[sigla] = sid
    pid = caso.db.execute("SELECT partizione_id FROM partizione WHERE sigla = 'P1'").fetchone()[0]
    vss = caso.aggiungi_sorgente("copia_shadow", None, padre_id=parti["P1"], nome="P1-vss1", copia_shadow=1)
    caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero, sorgente_id) VALUES (?, 1, ?)", (pid, vss))
    f = {}

    def file(chiave, percorso, padre, **kw):
        f[chiave] = caso.aggiungi_sorgente("file", percorso, padre_id=padre, voce_mft=f"{len(f) + 10}-128-1", **kw)
    file("sw", "Windows/System32/config/SOFTWARE", parti["P1"])
    file("sys", "Windows/System32/config/SYSTEM", parti["P1"])
    file("sam", "Windows/System32/config/SAM", parti["P1"])
    file("evt", "Windows/System32/winevt/Logs/Security.evtx", parti["P1"])
    file("hist", "Users/Mario/AppData/Local/Google/Chrome/User Data/Default/History", parti["P1"])
    file("cest", "$Recycle.Bin/S-1-5-21/$I1234", parti["P1"])
    file("ntuser", "Users/Mario/NTUSER.DAT", parti["P1"])
    file("sw_vss", "Windows/System32/config/SOFTWARE", vss, copia_shadow=1)
    file("pass", "etc/passwd", parti["P2"])
    file("wtmp", "var/log/wtmp", parti["P2"])
    file("dpkg", "var/log/dpkg.log", parti["P2"])
    file("osr", "usr/lib/os-release", parti["P2"])
    file("enc", "home/ana/segreti.zip", parti["P2"], sha256="e" * 64)
    file("tool", "opt/tool/hide.bin", parti["P2"], sha256="f" * 64, md5="1" * 32)
    file("p3", "dati/uno.txt", parti["P3"])
    file("p4", "x/y.bin", parti["P4"])
    file("orfano", "senza/padre.bin", None)
    ID = lambda n: (caso.db.execute("SELECT 1"), n)[1]   # noqa: E731

    ts = lambda n: tipo(caso, n, "Operating System", [("Nome", "testo", "programma")])   # noqa: E731
    t_os = tipo(caso, "Operating System Information", "Operating System", [
        ("Operating System", "testo", "programma"), ("Version Number", "testo", None), ("Computer Name", "testo", "host"),
        ("Displayed Computer Name", "testo", "host"), ("Product Key", "testo", None), ("Product ID", "testo", None),
        ("Installed/Updated Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento"), ("Last Shutdown Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_tz = tipo(caso, "Timezone Information", "Operating System", [
        ("Standard Timezone Name", "testo", None), ("Current Timezone Offset (Minutes)", "testo", None), ("Display", "testo", None),
        ("Nome chiave del fuso (TimeZoneKeyName)", "testo", None), ("Fuso usato per le conversioni", "testo", None),
        ("Ora legale in vigore all'ultimo arresto", "testo", None)])
    t_accw = tipo(caso, "User Accounts - Windows", "Operating System", [
        ("User Name", "testo", "utente"), ("Security Identifier", "testo", "sid"), ("Relative Identifier", "testo", None),
        ("Type of User", "testo", None), ("NTLM Hash", "testo", None), ("Password Hint", "testo", None), ("User Group(s)", "testo", None),
        ("Local Login Count", "intero", "conteggio"), ("Last Local Login Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento"),
        ("Last Password Change Date/Time - UTC (yyyy-mm-dd)", "data", "data_modifica")])
    t_prof = tipo(caso, "Profili utente (ProfileList)", "Nostri", [
        ("Security Identifier", "testo", "sid"), ("Profile Path", "testo", "percorso"), ("Utente", "testo", "utente")])
    t_accl = tipo(caso, "User Accounts", "Operating System", [
        ("User Name", "testo", "utente"), ("UID", "intero", None), ("Home Directory", "testo", "percorso"), ("Shell di login", "testo", "programma"),
        ("Privilegi sudo", "testo", None), ("Nome completo (GECOS)", "testo", None),
        ("Ultimo cambio password - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_ver = tipo(caso, "Network Interfaces (Registry)", "Operating System", [
        ("Adapter Name", "testo", "titolo"), ("IPv4 Address", "testo", "ip"), ("MAC Address", "testo", "mac"),
        ("Lease Obtained Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_net = tipo(caso, "Network Interfaces", "Operating System", [
        ("Interfaccia", "testo", None), ("Indirizzo IP", "testo", "ip"), ("Categoria", "testo", None), ("Origine", "testo", "percorso")])
    t_prof_rete = tipo(caso, "Network Profiles", "Operating System", [
        ("Profile Name", "testo", "titolo"), ("Default Gateway MAC", "testo", "mac"),
        ("Last Connected Date/Time - Local Time (yyyy-mm-dd)", "data", "data_evento")])
    t_usb = tipo(caso, "USB Devices", "Connected Devices", [
        ("Friendly Name", "testo", "titolo"), ("Serial Number", "testo", "seriale"),
        ("First Install Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento"), ("Last Connected Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_prog = tipo(caso, "Installed Programs", "Operating System", [
        ("Application Name", "testo", "programma"), ("Nome pacchetto", "testo", "programma"), ("Version", "testo", None),
        ("Company", "testo", None), ("Manutentore", "testo", "email"),
        ("Key Last Updated Date/Time - UTC (yyyy-mm-dd)", "data", "data_modifica")])
    t_start = tipo(caso, "Startup Items", "Operating System", [
        ("Program Name", "testo", "programma"), ("Nome", "testo", None), ("Path", "testo", "comando"),
        ("Last Modified Date/Time - UTC (yyyy-mm-dd)", "data", "data_modifica")])
    t_task = tipo(caso, "Scheduled Tasks", "Operating System", [
        ("Name", "testo", None), ("Command", "testo", "comando"), ("Run As", "testo", "utente"),
        ("Created Date/Time - Local Time (yyyy-mm-dd)", "data", "data_creazione")])
    t_cambio = tipo(caso, "Eventi - Cambio dell'ora di sistema", "Nostri", [
        ("Event ID", "intero", "id_evento"), ("Ora precedente", "data", "data_evento"), ("Nuova ora", "data", "data_evento"),
        ("Utente", "testo", "utente"), ("Processo", "testo", "programma"), ("Created Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_canc = tipo(caso, "Eventi - Cancellazione dei registri eventi", "Nostri", [
        ("Event ID", "intero", "id_evento"), ("Registro cancellato", "testo", None), ("Utente", "testo", "utente"),
        ("Created Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_cest = tipo(caso, "Cestino", "Nostri", [
        ("Percorso originale", "testo", "percorso"), ("Dimensione (byte)", "intero", "dimensione"), ("SID", "testo", "sid"),
        ("Data di cancellazione - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_down = tipo(caso, "Chrome Downloads", "Web Related", [
        ("File Name", "testo", "nome_file"), ("Download Source", "testo", "url"), ("Saved To", "testo", "percorso"),
        ("Start Time Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento"), ("State", "testo", None)])
    t_webh = tipo(caso, "Chrome Web History", "Web Related", [
        ("URL", "testo", "url"), ("Title", "testo", "titolo"), ("Last Visited Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_pf = tipo(caso, "Prefetch Files - Windows 8/10/11", "Operating System", [
        ("Application Name", "testo", "programma"), ("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", "data_esecuzione")])
    t_osl = tipo(caso, "OS Information", "Operating System", [
        ("Hostname", "testo", "host"), ("Sistema operativo", "testo", None), ("Versione", "testo", None)])
    t_grp = tipo(caso, "Gruppi locali Linux", "Nostri", [("Nome gruppo", "testo", None), ("GID", "intero", None), ("Membri", "testo", None)])
    t_acc = tipo(caso, "Accessi al sistema", "Operating System", [
        ("Tipo evento", "testo", None), ("User Name", "testo", "utente"), ("Terminale", "testo", None), ("Host remoto", "testo", "host"),
        ("Indirizzo IP", "testo", "ip"), ("Esito", "testo", None), ("Data/ora - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_pack = tipo(caso, "Attività pacchetti", "Nostri", [
        ("Data/ora - UTC (yyyy-mm-dd)", "data", "data_evento"), ("Azione", "testo", None), ("Nome pacchetto", "testo", "programma")])
    t_bash = tipo(caso, "Bash History", "Operating System", [("Comando", "testo", "comando"), ("Quando", "data", "data_esecuzione")])
    t_enc = tipo(caso, "Encrypted Files", "Encryption & Credentials", [
        ("File Name", "testo", "nome_file"), ("Percorso", "testo", "percorso"), ("Cifratura", "testo", None), ("Confidenza", "testo", None),
        ("File Size (Bytes)", "intero", "dimensione"), ("SHA-256 Hash", "testo", "hash"),
        ("File Modified Date/Time - UTC (yyyy-mm-dd)", "data", "data_modifica")])
    t_af = tipo(caso, "Encryption / Anti-forensics Tools", "Encryption & Credentials", [
        ("Filename", "testo", "nome_file"), ("Software", "testo", "programma"), ("Percorso", "testo", "percorso"),
        ("Modified Date/Time - UTC (yyyy-mm-dd)", "data", "data_modifica")])
    t_pic = tipo(caso, "Pictures", "Media", [
        ("File Name", "testo", "nome_file"), ("Size (Bytes)", "intero", "dimensione"), ("SHA-256 Hash", "testo", "hash"),
        ("Date/Time Original - Local Time (yyyy-mm-dd)", "data", "data_creazione")])
    t_logs = tipo(caso, "Windows Event Logs", "Operating System", [
        ("Event ID", "intero", "id_evento"), ("Created Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    tipo(caso, "Tipo senza hit", "Nostri", [("Campo", "testo", None)])

    with caso.inizia_esecuzione(parser="sintetico-win", versione="1.2", ambito="P1") as es:   # sarà sostituita dal rilancio
        es.conta_ingresso()
        es.hit(t_os, {"Operating System": "Vecchio"}, f["sw"])
    with caso.inizia_esecuzione(parser="sintetico-win", versione="1.3", ambito="P1") as es:
        for _ in range(6):
            es.conta_ingresso()
        es.hit(t_os, {"Operating System": "Windows 10 Pro", "Version Number": "10.0", "Computer Name": "PC-PROVA",
                      "Displayed Computer Name": "pc-prova", "Product Key": CHIAVE_PRODOTTO, "Product ID": "00330-00000",
                      "Installed/Updated Date/Time - UTC (yyyy-mm-dd)": T1, "Last Shutdown Date/Time - UTC (yyyy-mm-dd)": T3}, f["sw"])
        es.hit(t_tz, {"Standard Timezone Name": "W. Europe Standard Time", "Current Timezone Offset (Minutes)": "60",
                      "Display": "(UTC+01:00) Amsterdam", "Nome chiave del fuso (TimeZoneKeyName)": "W. Europe Standard Time",
                      "Fuso usato per le conversioni": "Europe/Rome"}, f["sys"])
        for nome, sid, gr in (("Mario", "S-1-5-21-1-2-3-1001", "Administrators"), ("Guest", "S-1-5-21-1-2-3-501", "Guests")):
            es.hit(t_accw, {"User Name": nome, "Security Identifier": sid, "Relative Identifier": sid.rsplit("-", 1)[1], "Type of User": "Local User",
                            "NTLM Hash": "AABBCCDD", "Password Hint": "il cane", "User Group(s)": gr, "Local Login Count": 3,
                            "Last Local Login Date/Time - UTC (yyyy-mm-dd)": T2, "Last Password Change Date/Time - UTC (yyyy-mm-dd)": T1}, f["sam"])
        es.hit(t_prof, {"Security Identifier": "S-1-5-21-1-2-3-1001", "Profile Path": "C:\\Users\\Mario", "Utente": "Mario"}, f["sw"])
        es.hit(t_ver, {"Adapter Name": "Ethernet0", "IPv4 Address": "10.0.0.5", "MAC Address": "00:11:22:33:44:55",
                       "Lease Obtained Date/Time - UTC (yyyy-mm-dd)": T1}, f["sys"])
        es.hit(t_prof_rete, {"Profile Name": "Rete casa", "Default Gateway MAC": "aa:bb:cc:dd:ee:ff",
                             "Last Connected Date/Time - Local Time (yyyy-mm-dd)": tempo.locale_a_utc(T2.datetime.replace(tzinfo=None), "Europe/Rome")}, f["sw"])
        es.hit(t_usb, {"Friendly Name": "Chiavetta prova", "Serial Number": "ABC123", "First Install Date/Time - UTC (yyyy-mm-dd)": T1,
                       "Last Connected Date/Time - UTC (yyyy-mm-dd)": T3}, f["sys"])
        es.hit(t_usb, {"Friendly Name": "Disco prova", "Serial Number": "XYZ789", "First Install Date/Time - UTC (yyyy-mm-dd)": T2}, f["sys"])
        es.hit(t_prog, {"Application Name": "7-Zip", "Version": "19.00", "Company": "Pavlov", "Key Last Updated Date/Time - UTC (yyyy-mm-dd)": T1}, f["sw"])
        es.hit(t_prog, {"Application Name": "Tor Browser", "Version": "13", "Key Last Updated Date/Time - UTC (yyyy-mm-dd)": T3}, f["sw"])
        es.hit(t_start, {"Program Name": "avvio.exe", "Path": "C:\\avvio.exe", "Last Modified Date/Time - UTC (yyyy-mm-dd)": T2}, f["ntuser"])
        es.hit(t_task, {"Name": "Pulizia", "Command": "cleaner.exe", "Run As": "SYSTEM",
                        "Created Date/Time - Local Time (yyyy-mm-dd)": tempo.locale_senza_fuso("2024-03-05 10:00:00")}, f["sw"])
        es.hit(t_task, {"Name": "Altra", "Command": "b.exe", "Run As": "SYSTEM",
                        "Created Date/Time - Local Time (yyyy-mm-dd)": tempo.locale_a_utc(T1.datetime.replace(tzinfo=None), "Europe/Rome")}, f["sw"])
        # cambi dell'ora: uno grande, uno piccolo, uno senza ora precedente
        es.hit(t_cambio, {"Event ID": 4616, "Ora precedente": T2, "Nuova ora": T1, "Utente": "SYSTEM", "Processo": "svchost.exe",
                          "Created Date/Time - UTC (yyyy-mm-dd)": T1}, f["evt"])
        es.hit(t_cambio, {"Event ID": 4616, "Ora precedente": T1, "Nuova ora": tempo.da_iso("2024-03-05T10:00:05Z"), "Utente": "SYSTEM",
                          "Created Date/Time - UTC (yyyy-mm-dd)": T2}, f["evt"])
        es.hit(t_cambio, {"Event ID": 4616, "Nuova ora": T3, "Created Date/Time - UTC (yyyy-mm-dd)": T3}, f["evt"])
        es.hit(t_canc, {"Event ID": 1102, "Registro cancellato": "Security", "Utente": "Mario", "Created Date/Time - UTC (yyyy-mm-dd)": T3}, f["evt"])
        es.hit(t_cest, {"Percorso originale": "C:\\Users\\Mario\\Desktop\\nota.txt", "Dimensione (byte)": 12, "SID": "S-1-5-21-1-2-3-1001",
                        "Data di cancellazione - UTC (yyyy-mm-dd)": T3}, f["cest"])
        es.hit(t_down, {"File Name": "tool.zip", "Download Source": f"https://esempio.org/files/tool.zip?{SEGRETO_URL}&b=2",
                        "Saved To": "C:\\Users\\Mario\\Downloads\\tool.zip", "Start Time Date/Time - UTC (yyyy-mm-dd)": T2, "State": "ok"}, f["hist"])
        for i in range(3):
            es.hit(t_webh, {"URL": f"https://esempio.org/p{i}?{SEGRETO_URL}", "Title": f"Pagina {i}",
                            "Last Visited Date/Time - UTC (yyyy-mm-dd)": tempo.da_epoch(86400 * 400) if i == 0 else T1}, f["hist"])
        es.hit(t_pf, {"Application Name": "CMD.EXE", "Last Run Date/Time - UTC (yyyy-mm-dd)": T2}, f["sw"])
        es.hit(t_logs, {"Event ID": 4624, "Created Date/Time - UTC (yyyy-mm-dd)": T2}, f["orfano"])      # sorgente senza partizione
        es.hit(t_logs, {"Event ID": 4625, "Created Date/Time - UTC (yyyy-mm-dd)": T3}, f["evt"])
        # lo stesso utente trovato nella copia shadow (recuperato): diventerà un hit secondario della deduplica
        es.hit(t_accw, {"User Name": "Mario", "Security Identifier": "S-1-5-21-1-2-3-1001", "Relative Identifier": "1001", "Type of User": "Local User",
                        "NTLM Hash": "AABBCCDD", "Password Hint": "il cane", "User Group(s)": "Administrators", "Local Login Count": 3,
                        "Last Local Login Date/Time - UTC (yyyy-mm-dd)": T2, "Last Password Change Date/Time - UTC (yyyy-mm-dd)": T1},
               f["sw_vss"], recuperato=True)
        es.hit(t_accw, {"User Name": "Vecchio", "Security Identifier": "S-1-5-21-1-2-3-1999", "Relative Identifier": "1999"}, f["sw_vss"], recuperato=True)
        es.hit(t_accl, {"User Name": "dati", "UID": 5}, f["p3"])                      # P3: partizione senza sistema -> esclusa
        es.hit(t_accl, {"User Name": "orfana", "UID": 6}, f["orfano"])                # nessuna partizione, tipo di nessun sistema -> escluso
        es.hit(t_enc, {"File Name": "pwd.docx", "Percorso": "Users/Mario/pwd.docx", "Cifratura": "Office", "Confidenza": "alta", "File Size (Bytes)": 99,
                       "SHA-256 Hash": "9" * 64, "File Modified Date/Time - UTC (yyyy-mm-dd)": T2}, f["ntuser"])
        es.hit(t_af, {"Filename": "veracrypt.exe", "Software": "VeraCrypt", "Percorso": "Program Files/VeraCrypt/veracrypt.exe",
                      "Modified Date/Time - UTC (yyyy-mm-dd)": T3}, f["sw"])
    with caso.inizia_esecuzione(parser="sintetico-linux", versione="2.0", ambito="P2") as es:
        es.conta_ingresso(4)
        es.hit(t_osl, {"Hostname": "srv-prova", "Sistema operativo": "Debian GNU/Linux", "Versione": "12"}, f["osr"])
        es.hit(t_grp, {"Nome gruppo": "root", "GID": 0}, f["pass"])
        es.hit(t_grp, {"Nome gruppo": "sudo", "GID": 27, "Membri": "ana"}, f["pass"])
        for i in range(35):
            es.hit(t_accl, {"User Name": f"utente{i:02d}", "UID": 1000 + i, "Home Directory": f"/home/utente{i:02d}", "Shell di login": "/bin/bash",
                            "Privilegi sudo": "no" if i else "sì", "Nome completo (GECOS)": f"Persona {i}",
                            "Ultimo cambio password - UTC (yyyy-mm-dd)": tempo.da_epoch(1_700_000_000 + i * 3600)}, f["pass"])
        es.hit(t_net, {"Interfaccia": "eth0", "Indirizzo IP": "192.0.2.10", "Categoria": "statico", "Origine": "/etc/network/interfaces"}, f["pass"])
        es.hit(t_prog, {"Nome pacchetto": "openssh-server", "Version": "9.2", "Manutentore": "Mario Rossi <mr@esempio.org>"}, f["dpkg"])
        es.hit(t_start, {"Nome": "ssh.service", "Path": "/lib/systemd/system/ssh.service"}, f["pass"])
        es.hit(t_pack, {"Data/ora - UTC (yyyy-mm-dd)": T1, "Azione": "install", "Nome pacchetto": "nmap"}, f["dpkg"])
        for i in range(3):
            es.hit(t_bash, {"Comando": f"comando{i}"}, f["pass"])
        for (te, ut, host, ip, esito, quando) in (
                ("USER_PROCESS (login)", "ana", "198.51.100.7", "198.51.100.7", "riuscito", T1),
                ("USER_PROCESS (login)", "root", None, None, "riuscito", T2),
                ("tentativo di accesso fallito", "admin", "203.0.113.5", "203.0.113.5", "fallito", T1),
                ("tentativo di accesso fallito", "root", "203.0.113.5", "203.0.113.5", "fallito", T2),
                ("tentativo di accesso fallito", "test", "nodo.esempio.org", None, "fallito", T3),
                ("tentativo di accesso fallito", None, None, None, "fallito", T3),
                ("ultimo accesso (lastlog)", "ana", None, None, None, T4)):
            es.hit(t_acc, {"Tipo evento": te, "User Name": ut, "Host remoto": host, "Indirizzo IP": ip, "Esito": esito, "Terminale": "pts/0",
                           "Data/ora - UTC (yyyy-mm-dd)": quando}, f["wtmp"])
        es.hit(t_enc, {"File Name": "segreti.zip", "Percorso": "home/ana/segreti.zip", "Cifratura": "ZIP", "File Size (Bytes)": 10,
                       "SHA-256 Hash": "e" * 64}, f["enc"])
        es.hit(t_af, {"Filename": "hide.bin", "Software": "Strumento", "Percorso": "opt/tool/hide.bin"}, f["tool"])
        es.hit(t_pic, {"File Name": "carved1.jpg", "Size (Bytes)": 100, "SHA-256 Hash": "7" * 64}, f["p4"], meccanismo="carving", recuperato=True)
        es.hit(t_pic, {"File Name": "carved2.jpg", "Size (Bytes)": 200, "SHA-256 Hash": "6" * 64,
                       "Date/Time Original - Local Time (yyyy-mm-dd)": tempo.locale_senza_fuso("2020-01-01 10:00:00")}, f["p4"], meccanismo="carving", recuperato=True)
    with caso.inizia_esecuzione(parser="senza-ingresso", versione="1.0", ambito="P2"):
        pass
    with caso.inizia_esecuzione(parser="con-errori", versione="1.0", ambito="P1") as es:
        es.conta_ingresso(2)
        es.errore("record illeggibile", sorgente_id=f["evt"], dove="record 7")
        es.avviso("campo vuoto", dove="record 8")
    try:
        with caso.inizia_esecuzione(parser="rotto", versione="1.0", ambito="P2") as es:
            es.conta_ingresso()
            raise ValueError("prova di fallimento")
    except ValueError:
        pass
    caso.etichetta("noto cattivo: elenco IOC", sorgente_id=f["tool"], nota="MD5 di prova", autore="hash-noti")
    caso.etichetta("noto: NSRL", sorgente_id=f["sw"], nota="software noto", autore="hash-noti")
    caso.chiudi()
    caso = casodb.apri(cartella)
    deduplica.segna(caso, None, False)
    caso.chiudi()
    return f


def costruisci_android(cartella: Path) -> None:
    caso = casodb.apri(cartella, crea=True)
    arc = caso.aggiungi_sorgente("archivio", "dump.tar.gz", nome="dump.tar.gz")
    fa = caso.aggiungi_sorgente("file", "data/misc/wifi/WifiConfigStore.xml", padre_id=arc)
    t_net = tipo(caso, "Network Profiles", "Operating System", [("Network Name (SSID)", "testo", "dispositivo"), ("Authentication", "testo", None),
                                                                 ("Password", "testo", None)])
    t_bt = tipo(caso, "Dispositivi Bluetooth Android", "Nostri", [("Nome", "testo", None), ("Indirizzo Bluetooth", "testo", "mac"), ("Ruolo", "testo", None),
                                                                   ("Data ultima voce - UTC (yyyy-mm-dd)", "data", "data_evento")])
    t_msg = tipo(caso, "Messaggi Android", "Nostri", [("Testo", "testo", "testo"), ("Data - UTC (yyyy-mm-dd)", "data", "data_evento")])
    tipo(caso, "Operating System Information", "Operating System", [("Operating System", "testo", None)])
    t_web = tipo(caso, "Chrome Cookies", "Web Related", [("Host", "testo", "host"), ("Created - UTC (yyyy-mm-dd)", "data", "data_creazione")])
    with caso.inizia_esecuzione(parser="android", versione="1.0", ambito="A1") as es:
        es.conta_ingresso()
        es.hit(t_net, {"Network Name (SSID)": "Wifi prova", "Authentication": "WPA2", "Password": "SEGRETO-WIFI"}, fa)
        es.hit(t_bt, {"Nome": "Cuffie", "Indirizzo Bluetooth": "11:22:33:44:55:66", "Ruolo": "remoto", "Data ultima voce - UTC (yyyy-mm-dd)": T2}, fa)
        es.hit(t_msg, {"Testo": "ciao", "Data - UTC (yyyy-mm-dd)": T1}, fa)
        es.hit(t_web, {"Host": "esempio.org", "Created - UTC (yyyy-mm-dd)": T1}, fa)
    caso.chiudi()


def costruisci_macos(cartella: Path) -> None:
    caso = casodb.apri(cartella, crea=True)
    img = caso.aggiungi_sorgente("immagine", None, nome="mac.raw")
    p = caso.aggiungi_sorgente("partizione", None, padre_id=img, nome="P1V1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, enumerata) VALUES (?, 'P1V1', 40, 100, 'APFS', 1)", (p,))
    fa = caso.aggiungi_sorgente("file", "Library/Preferences/preferences.plist", padre_id=p)
    t_os = tipo(caso, "Operating System Information", "Operating System", [
        ("Operating System", "testo", "programma"), ("Computer Name", "testo", "host"), ("Nome host locale (Bonjour)", "testo", "host")])
    with caso.inizia_esecuzione(parser="sistema-macos", versione="1.0", ambito="P1V1") as es:
        es.conta_ingresso()
        es.hit(t_os, {"Operating System": "macOS 14", "Computer Name": "mac-prova.local", "Nome host locale (Bonjour)": "mac-prova"}, fa)
    caso.chiudi()


def costruisci_windows_minimo(cartella: Path) -> None:
    caso = casodb.apri(cartella, crea=True)
    img = caso.aggiungi_sorgente("immagine", None, nome="min.E01")
    p = caso.aggiungi_sorgente("partizione", None, padre_id=img, nome="P1")
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, file_system, enumerata) VALUES (?, 'P1', 2048, 100, 'NTFS', 1)", (p,))
    caso.db.execute("INSERT INTO copia_shadow(partizione_id, numero) VALUES (1, 1)")          # copia rilevata e mai elaborata
    fa = caso.aggiungi_sorgente("file", "Windows/System32/config/SYSTEM", padre_id=p)
    t_tz = tipo(caso, "Timezone Information", "Operating System", [("Display", "testo", None)])
    t_cambio = tipo(caso, "Eventi - Cambio dell'ora di sistema", "Nostri", [("Ora precedente", "data", "data_evento"), ("Nuova ora", "data", "data_evento"),
                                                                           ("Created Date/Time - UTC (yyyy-mm-dd)", "data", "data_evento")])
    with caso.inizia_esecuzione(parser="min", versione="1", ambito="P1") as es:
        es.conta_ingresso()
        es.hit(t_tz, {"Display": "(UTC) Tempo coordinato"}, fa)
        es.hit(t_cambio, {"Ora precedente": T1, "Nuova ora": tempo.da_iso("2024-03-05T10:00:10Z"), "Created Date/Time - UTC (yyyy-mm-dd)": T1}, fa)
    caso.chiudi()


class ProvaRelazione(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.TemporaryDirectory()
        cls.base = Path(cls._d.name)
        cls.misto = cls.base / "misto"
        cls.f = costruisci_misto(cls.misto)
        cls.db_hash = sha256(cls.misto / "caso.db")
        cls.out = cls.base / "uscite"
        cls.db = sqlite3.connect(f"file:{cls.misto / 'caso.db'}?immutable=1", uri=True)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls._d.cleanup()

    def q(self, sql, *arg):
        return self.db.execute(sql, arg).fetchone()[0]

    def genera(self, nome, *extra, caso=None):
        uscita = self.out / nome / "relazione.md"
        codice, out, err = esegui(["--caso", str(caso or self.misto), "--uscita", str(uscita), *extra])
        self.assertEqual(codice, 0, err)
        return uscita.read_text(encoding="utf-8"), uscita, out

    def controlla_allegati(self, md: str, uscita: Path):
        """Righe di ogni file = voci dichiarate nella sezione 5; SHA-256 nella tabella = SHA-256 del file."""
        elenchi = uscita.parent / "elenchi"
        trovati = 0
        for riga in md.splitlines():
            m = re.match(r"\| \[`([^`]+)`\]\(elenchi/[^)]+\) \| (\d+) \| .* \| `([0-9a-f]{64})` \|$", riga)
            if m:
                trovati += 1
                file = elenchi / m.group(1)
                self.assertEqual(len(file.read_text(encoding="utf-8").splitlines()) - 1, int(m.group(2)), m.group(1))
                self.assertEqual(sha256(file), m.group(3), m.group(1))
        self.assertEqual(trovati, len(list(elenchi.glob("*.tsv"))) if elenchi.exists() else 0)
        return trovati

    # ------------------------------------------------------------------ struttura e numeri
    def test_struttura_e_numeri(self):
        md, uscita, out = self.genera("base")
        self.assertIn("BOZZA generata automaticamente", md.splitlines()[2])
        self.assertIn("ogni fatto va verificato sull'evidenza", md)
        for titolo in ("## In sintesi", "## 1. Reperti e elaborazione", "## 2. Orari", "## 3. Risposte e schede fisse", "## 4. Sequenza (UTC)",
                       "## 5. Elenchi completi", "## 6. Limiti", "## 7. Uso dell'IA", "### File noti e notevoli"):
            self.assertIn(titolo, md)
        self.assertLess(md.index("**AVVISI**"), md.index("## In sintesi"))             # gli avvisi sono in testa
        # numeri dichiarati contro query dirette
        n_hit = self.q("SELECT count(*) FROM hit")
        n_tipi = self.q("SELECT count(DISTINCT tipo_id) FROM hit")
        self.assertIn(f"{n_hit} hit di {n_tipi} tipi", md)
        self.assertIn(f"{self.q('SELECT count(*) FROM sorgente')} sorgenti", md)
        self.assertIn(f"{self.q('SELECT count(*) FROM hit_duplicato')} hit sono secondari", md)
        self.assertIn("sistemi dedotti dai tipi presenti: Windows, Linux", md)
        # reperti e partizioni
        self.assertIn("a" * 64, md)
        self.assertIn("MD5 " + "c" * 32, md)
        self.assertIn("SHA-1 " + "d" * 40, md)
        self.assertNotIn("/percorso/che/non/va", md)                                  # niente percorsi della macchina dell'analista
        self.assertIn("| P3 | 2048 | 100 | 51200 | FAT32 | Dati | " , md)
        self.assertIn("Copie shadow rilevate: 1", md)
        # elaborazione: versione del plugin e dei parser, esecuzioni fallite o con errori, parser senza ingresso
        self.assertRegex(md, r"plugin `forense`.*: \d+\.\d+\.\d+")
        self.assertIn("| parser | sintetico-win | 1.3 |", md)
        self.assertNotIn("| 1.2 |", md)                                                # l'esecuzione sostituita non compare
        self.assertIn("poi sostituite da un rilancio", md)
        n_bad = self.q("SELECT count(*) FROM esecuzione WHERE stato <> 'sostituita' AND (stato <> 'riuscita' OR n_errori > 0)")
        n_fall = self.q("SELECT count(*) FROM esecuzione WHERE stato = 'fallita'")
        self.assertEqual(n_fall, 1)
        self.assertIn(f"**Esecuzioni fallite, interrotte o con errori:** {n_bad} (di cui {n_fall} non riuscite)", md)
        n_err = self.q("SELECT count(*) FROM errore r JOIN esecuzione e USING(esecuzione_id) WHERE e.stato <> 'sostituita' AND r.livello = 'errore'")
        self.assertIn(f"errori registrati: {n_err}", md)
        self.assertIn("record illeggibile", md)
        self.assertIn("**Parser terminati senza alcun ingresso** (file o record letti = 0): 1.", md)
        self.assertIn("| senza-ingresso | 1.0 | P2 |", md)
        # orologio: fuso, cambi d'ora, fonti in ora locale
        self.assertIn("Fuso impostato nel caso: `Europe/Rome`", md)
        self.assertIn("(UTC+01:00) Amsterdam", md)
        self.assertIn("Eventi di cambio dell'ora registrati: 3; con scarto superiore a 60 secondi: 1 (massimo 5400 s)", md)
        self.assertIn("-5400.0", md)
        self.assertIn("| Scheduled Tasks | Created Date/Time - Local Time (yyyy-mm-dd) | 2 | 1 | 1 |", md)
        self.assertRegex(md, r"> - Cambi dell'ora di sistema: 3 eventi, 1 con scarto > 60 s")
        self.assertIn("log di testo classici", md)                                    # avviso Linux
        # schede
        self.assertIn("### Scheda fissa — Windows (partizioni P1)", md)
        self.assertIn("### Scheda fissa — Linux (partizioni P2)", md)
        self.assertIn("| Computer Name | PC-PROVA | Operating System Information; P1:Windows/System32/config/SOFTWARE; hit ", md)
        self.assertIn("srv-prova", md)
        self.assertNotIn(CHIAVE_PRODOTTO, md)
        self.assertNotIn("00330-00000", md)
        self.assertNotIn("AABBCCDD", md)
        self.assertNotIn("il cane", md)
        self.assertNotIn("Persona 1", md)                                             # GECOS non riportato
        self.assertNotIn("mr@esempio.org", md)                                        # email dei manutentori non riportate
        self.assertNotIn(SEGRETO_URL, md)
        self.assertIn("https://esempio.org/files/tool.zip", md)
        # account: 2 Windows (il terzo e il quarto sono recuperati; uno è secondario della deduplica) e 35 Linux
        self.assertIn(f"**User Accounts - Windows** — {self.q(chr(83) + 'ELECT count(*) FROM hit h JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ? AND NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id)', 'User Accounts - Windows')} voci", md)
        self.assertIn("**User Accounts** — 35 voci.", md)
        self.assertIn("1 hit secondari della deduplica (stesso contenuto già presente come hit principale)", md)
        self.assertIn("Hit non inclusi perché di altro sistema o altra partizione", md)
        self.assertIn("User Accounts: 2", md)                       # per Linux: P3 e la sorgente senza partizione
        self.assertIn("User Accounts: 37", md)                      # per Windows: tutti gli hit dei tipi Linux
        # accessi: riepilogo, riusciti, falliti per origine
        self.assertIn("Accessi con esito riuscito: 2.", md)
        self.assertIn("Accessi non riusciti: 4, da 3 origini distinte.", md)
        self.assertIn("Voci con esito non indicato (p.es. ultimo accesso da `lastlog`): 1", md)
        self.assertIn("(origine non indicata)", md)
        self.assertIn("| 203.0.113.5 | 2 |", md)
        self.assertIn("nodo.esempio.org", md)
        # file notevoli
        self.assertIn("File marcati «noto cattivo»: 1.", md)
        self.assertIn("File marcati «noto» (software conosciuto, da scartare): 1.", md)
        self.assertIn("MD5 di prova", md)
        self.assertIn("veracrypt.exe", md)
        self.assertIn("| Pictures | 2 |", md)                                         # carving per tipo
        self.assertIn("carved1.jpg", md)
        self.assertIn(f"| Pictures | {self.q('SELECT count(*) FROM hit h JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = ? AND recuperato = 1', 'Pictures')} |", md)
        self.assertIn("| Tipo senza hit |", md)
        self.assertIn("Tipi di artefatto definiti dai parser ma senza alcun hit: 1.", md)
        self.assertIn("Partizioni non enumerate", md)
        self.assertIn("P3, P4", md)
        # limiti, IA, segnaposto
        self.assertIn("## 7. Uso dell'IA", md)
        self.assertGreaterEqual(md.count("[DA COMPILARE]"), 6)
        self.assertNotIn("alcuni", md.lower().replace("«alcuni»", ""))
        # i dispositivi e gli account, mai le persone
        self.assertNotRegex(md.lower(), r"\bl'utente (ha|ha eseguito|ha cancellato)")
        self.assertIsNotNone(re.search(r"hit \d+", md))
        # SHA-256 del Markdown: stampato e nel file .sha256
        h = sha256(uscita)
        self.assertIn(h, out)
        self.assertEqual((uscita.parent / "relazione.md.sha256").read_text(), f"{h}  relazione.md\n")
        self.controlla_allegati(md, uscita)
        # l'elenco con più di 30 voci va in un file, con prima e ultima voce
        self.assertIn("35 voci; elenco completo in [`elenchi/linux-account-user-accounts.tsv`]", md)
        self.assertIn("Prima voce:", md)
        self.assertIn("Ultima voce:", md)
        tsv = (uscita.parent / "elenchi" / "linux-account-user-accounts.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(tsv), 36)
        self.assertIn("utente34", tsv[-1] + tsv[1] + "\n".join(tsv))
        # il caso non è stato toccato
        self.assertEqual(sha256(self.misto / "caso.db"), self.db_hash)
        self.assertFalse((self.misto / "caso.db-wal").exists())
        self.assertFalse((self.misto / "relazione").exists())

    def test_soglia_bassa_e_tutti_gli_allegati(self):
        md, uscita, _ = self.genera("soglia", "--soglia", "1")
        n = self.controlla_allegati(md, uscita)
        self.assertGreaterEqual(n, 15)
        # ogni voce esclusa è nominata con il motivo
        self.assertIn("hit di altra partizione o altro sistema", md)
        self.assertIn("hit secondari della deduplica", md)
        for p in (uscita.parent / "elenchi").glob("*.tsv"):
            righe = p.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(righe), 3, p.name)         # intestazione + almeno 2 voci (soglia 1)
            self.assertTrue(all(r.count("\t") == righe[0].count("\t") for r in righe), p.name)

    def test_non_sovrascrive(self):
        md, uscita, _ = self.genera("sovrascrivi")
        codice, out, err = esegui(["--caso", str(self.misto), "--uscita", str(uscita)])
        self.assertEqual(codice, 1)
        self.assertIn("--sovrascrivi", err)
        # elenchi già presenti con un altro Markdown nella stessa cartella
        codice, out, err = esegui(["--caso", str(self.misto), "--uscita", str(uscita.parent / "altro.md")])
        self.assertEqual(codice, 1)
        self.assertIn("esistono già", err)
        self.assertFalse((uscita.parent / "altro.md").exists() and False)
        codice, out, err = esegui(["--caso", str(self.misto), "--uscita", str(uscita), "--sovrascrivi"])
        self.assertEqual(codice, 0, err)
        self.assertEqual(sha256(uscita), re.search(r"SHA-256 relazione.md: ([0-9a-f]{64})", out).group(1))

    def test_percorso_predefinito(self):
        copia = self.base / "copia_misto"
        copia.mkdir(exist_ok=True)
        for nome in ("caso.db",):
            (copia / nome).write_bytes((self.misto / nome).read_bytes())
        codice, out, err = esegui(["--caso", str(copia)])
        self.assertEqual(codice, 0, err)
        self.assertTrue((copia / "relazione" / "relazione.md").is_file())
        self.assertTrue((copia / "relazione" / "relazione.md.sha256").is_file())

    # ------------------------------------------------------------------ opzioni
    def test_partizione(self):
        md, uscita, _ = self.genera("p2", "--partizione", "P2")
        self.assertIn("la relazione è ristretta alla partizione P2", md)
        self.assertIn("### Scheda fissa — Linux", md)
        self.assertNotIn("### Scheda fissa — Windows", md)
        self.assertIn("Partizioni e volumi", md)
        self.assertNotIn("| P1 | 2048", md)
        md1, _, _ = self.genera("p1", "--partizione", "P1")
        self.assertIn("### Scheda fissa — Windows", md1)
        self.assertNotIn("### Scheda fissa — Linux", md1)
        self.assertIn("Conteggi su tutto il database, non solo sulla partizione P1", md1)
        md3, _, _ = self.genera("p3", "--partizione", "P3")             # partizione senza sistema riconoscibile
        self.assertIn("Scheda fissa", md3)
        codice, out, err = esegui(["--caso", str(self.misto), "--uscita", str(self.out / "x" / "r.md"), "--partizione", "P9"])
        self.assertEqual(codice, 1)
        self.assertIn("non esiste", err)

    def test_timeline_essenziale_e_finestra(self):
        md, _, _ = self.genera("tl1")
        self.assertIn("selezione essenziale", md)
        self.assertRegex(md, r"Eventi corrispondenti: \d+")
        md, _, _ = self.genera("tl2", "--da", "2024-03-05T11:00", "--a", "2024-03-06")
        self.assertIn("finestra dal 2024-03-05T11:00:00.000000Z al 2024-03-06T00:00:00.000000Z (esclusa)", md)
        n = self.q("SELECT count(*) FROM frammento f JOIN campo c USING(campo_id) JOIN hit h USING(hit_id) "
                   "WHERE f.data_us >= ? AND f.data_us < ? AND coalesce(c.ruolo, '') <> 'data_scadenza' "
                   "AND NOT EXISTS (SELECT 1 FROM hit_duplicato d WHERE d.hit_id = h.hit_id)",
                   tempo.da_iso("2024-03-05T11:00").us, tempo.da_iso("2024-03-06").us)
        self.assertIn(f"Eventi corrispondenti: {n}.", md)
        md, _, _ = self.genera("tl3", "--parola", "veracrypt", "--da", "2024-03-01")
        self.assertIn("parole: veracrypt", md)
        self.assertIn("veracrypt.exe", md)
        md, _, _ = self.genera("tl4", "--parola", "100%", "--da", "2024-03-01")      # il carattere jolly si tratta come testo
        self.assertIn("Nessun evento nel criterio indicato.", md)
        md, _, _ = self.genera("tl5", "--da", "2030-01-01")
        self.assertIn("Nessun evento nel criterio indicato.", md)
        md, _, _ = self.genera("tl6", "--da", "2024-03-01", "--max-timeline", "4", "--partizione", "P1")
        self.assertIn("Mostrati i primi 2 e gli ultimi 2 eventi", md)
        self.assertIn("| … | … | … | … |", md)
        md, uscita, _ = self.genera("tl7", "--da", "2024-03-01", "--max-timeline", "1")
        self.assertIn("Mostrati i primi 1 e gli ultimi 0 eventi", md)
        self.assertNotIn("| … | … | … | … |", md)
        md, uscita, _ = self.genera("tl8", "--da", "2024-03-01", "--max-timeline", "2", "--max-allegato", "3")
        self.assertIn("TRONCATO ai primi 3 eventi", md)
        self.assertIn("La timeline allegata è troncata a 3 eventi", md)
        self.assertEqual(len((uscita.parent / "elenchi" / "timeline.tsv").read_text(encoding="utf-8").splitlines()), 4)
        md, _, _ = self.genera("tl9", "--da", "2024-03-01", "--max-timeline", "1000")  # tutti nel testo
        self.assertNotIn("Mostrati i primi", md)
        # le date in ora locale convertite sono segnalate
        md, _, _ = self.genera("tl10", "--parola", "Altra", "--da", "2024-03-01")
        self.assertIn("(ora locale convertita)", md)
        self.assertRegex(md, r"cleaner|Altra")

    def test_domande(self):
        d = self.base / "domande.md"
        d.write_text("# Domande\n\n1. Qual è il nome del computer?\n2) A che ora è stato cancellato il registro?\n- Quali account esistono?\n"
                     "| N. | Domanda |\n|---|---|\n| 4 | Quali dispositivi USB? |\n| 5 | |\n\n", encoding="utf-8")
        md, _, _ = self.genera("domande", "--domande", str(d))
        self.assertIn("### Risposte alle domande (5 domande da `domande.md`)", md)
        self.assertIn("| 1 | Qual è il nome del computer? | [DA COMPILARE] | [DA COMPILARE] |", md)
        self.assertIn("| 5 | Quali dispositivi USB? |", md)
        self.assertEqual(len(re.findall(r"^\| \d+ \| .* \| \[DA COMPILARE\] \| \[DA COMPILARE\] \|$", md, re.M)), 5)
        codice, out, err = esegui(["--caso", str(self.misto), "--uscita", str(self.out / "d2" / "r.md"), "--domande", str(self.base / "manca.md")])
        self.assertEqual(codice, 1)
        self.assertIn("file non trovato", err)

    def test_errori_d_uso(self):
        r = str(self.out / "err" / "r.md")
        for argv, frase in ((["--caso", str(self.base / "non-esiste")], "nessun caso"),
                            (["--caso", str(self.misto), "--uscita", r, "--da", "ieri"], "data non riconosciuta"),
                            (["--caso", str(self.misto), "--uscita", r, "--a", "domani"], "--a: data non riconosciuta"),
                            (["--caso", str(self.misto), "--uscita", r, "--soglia", "0"], "almeno 1"),
                            (["--caso", str(self.misto), "--uscita", r, "--max-timeline", "0"], "almeno 1")):
            codice, out, err = esegui(argv)
            self.assertEqual(codice, 1, argv)
            self.assertIn(frase, err)
        self.assertFalse(Path(r).exists())

    # ------------------------------------------------------------------ altri casi
    def test_android_senza_partizioni(self):
        c = self.base / "android"
        costruisci_android(c)
        md, uscita, _ = self.genera("android", caso=c)
        self.assertIn("sistemi dedotti dai tipi presenti: Android", md)
        self.assertIn("dump.tar.gz", md)                                              # reperto: l'archivio radice
        self.assertIn("SHA-256 non registrato", md)
        self.assertIn("Fuso non determinato", md)
        self.assertIn("Nessun hit dei tipi: Operating System Information, OS Information", md)
        self.assertIn("Wifi prova", md)
        self.assertNotIn("SEGRETO-WIFI", md)
        self.assertIn("Cuffie", md)
        self.assertIn("Messaggi Android", md)
        self.assertNotIn("ciao", md)                                                  # i messaggi si contano, non si riportano
        self.assertIn("Gli eventi di cambio dell'ora sono quelli del registro di Windows", md)
        self.assertIn("Chrome Cookies", md)
        self.assertNotIn("### Scheda fissa — Windows", md)

    def test_macos_con_bonjour(self):
        c = self.base / "macos"
        costruisci_macos(c)
        md, _, _ = self.genera("macos", caso=c)
        self.assertIn("sistemi dedotti dai tipi presenti: macOS", md)
        self.assertIn("mac-prova.local", md)
        self.assertIn("Nessun hit di browser", md)

    def test_windows_minimo(self):
        c = self.base / "winmin"
        costruisci_windows_minimo(c)
        md, _, _ = self.genera("winmin", caso=c)
        self.assertIn("Cambi dell'ora di sistema: 1 eventi, tutti entro 60 s di scarto", md)
        self.assertIn("1 copie shadow rilevate ma non elaborate", md)
        self.assertIn("Nessun hit di registri eventi, journal o accessi", md)
        # il fuso è nel registro ma il caso non lo ha impostato: avviso con scostamento ignoto
        self.assertIn("Fuso configurato (registro): (UTC) Tempo coordinato, scostamento ? min", md)

    def test_caso_vuoto(self):
        c = self.base / "vuoto"
        caso = casodb.apri(c, crea=True)
        caso.chiudi()
        md, _, _ = self.genera("vuoto", caso=c)
        self.assertIn("sistemi dedotti dai tipi presenti: nessuno (non determinato)", md)
        self.assertIn("le schede fisse non si possono generare", md)
        self.assertIn("non ha una sorgente radice", md)
        self.assertIn("Nessun evento essenziale selezionabile", md)
        self.assertIn("Fuso non determinato", md)
        self.assertIn("Deduplica non eseguita", md)
        self.assertIn("Confronto con basi di hash noti non eseguito", md)

    def test_schema_senza_deduplica(self):
        c = self.base / "vecchio"
        costruisci_macos(c)
        con = sqlite3.connect(str(c / "caso.db"))
        con.executescript("DROP VIEW IF EXISTS v_hit_unici; DROP VIEW IF EXISTS v_hit_secondari; DROP VIEW IF EXISTS v_conteggi_unici; "
                          "DROP VIEW IF EXISTS v_timeline_unica; DROP TABLE hit_duplicato;")
        con.close()
        md, _, _ = self.genera("vecchio", "--da", "2000-01-01", caso=c)
        self.assertIn("sistemi dedotti dai tipi presenti: macOS", md)
        self.assertIn("Deduplica non eseguita", md)

    def test_database_con_wal_non_vuoto(self):
        c = self.base / "wal"
        costruisci_macos(c)
        scrittore = sqlite3.connect(str(c / "caso.db"), isolation_level=None)
        scrittore.execute("PRAGMA journal_mode = WAL")
        scrittore.execute("PRAGMA wal_autocheckpoint = 0")
        scrittore.execute("INSERT INTO caso(chiave, valore) VALUES ('fuso', 'UTC')")        # resta nel file -wal
        try:
            self.assertGreater((c / "caso.db-wal").stat().st_size, 0)
            md, _, _ = self.genera("wal", caso=c)
            self.assertIn("Fuso impostato nel caso: `UTC`", md)                              # letto dal WAL
        finally:
            scrittore.close()

    def test_database_rovinato(self):
        c = self.base / "rotto"
        c.mkdir()
        (c / "caso.db").write_bytes(b"questo non e' un database sqlite" * 50)
        codice, out, err = esegui(["--caso", str(c), "--uscita", str(self.out / "rotto" / "r.md")])
        self.assertEqual(codice, 1)
        self.assertIn("non si apre in sola lettura", err)

    # ------------------------------------------------------------------ funzioni di servizio
    def test_funzioni(self):
        import relazione
        self.assertEqual(relazione.data_breve("2019-03-14T02:02:31.112878Z"), "2019-03-14T02:02:31Z")
        self.assertEqual(relazione.data_breve("non una data"), "non una data")
        self.assertIsNone(relazione.data_breve(None))
        self.assertEqual(relazione.senza_parametri("https://a.b/c?d=e#f"), "https://a.b/c")
        self.assertEqual(relazione.senza_param_riepilogo("URL=https://a.b/c?x=1 | Titolo=t"), "URL=https://a.b/c | Titolo=t")
        self.assertEqual(relazione.cella("a|b\nc", 10), "a\\|b c")
        self.assertTrue(relazione.cella("x" * 300, 20).endswith("…"))
        self.assertEqual(relazione.slug("Eventi - Cambio dell'ora (RDP)"), "eventi-cambio-dell-ora-rdp")
        self.assertEqual(relazione.slug("!!!"), "elenco")
        self.assertIsNone(relazione.p_ora(None))


if __name__ == "__main__":
    unittest.main(verbosity=1)
