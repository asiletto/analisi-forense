# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Parser degli hive per utente: attività dell'utente in NTUSER.DAT e UsrClass.dat.

    uv run registro_utente.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge `Users/*/NTUSER.DAT`, `Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat` (e le forme di XP:
`Documents and Settings/…`), i profili Default e di servizio (`Windows/ServiceProfiles/*`), con i log di
transazione `.LOG1/.LOG2` quando contengono voci più nuove dell'hive (riproduzione in memoria, vedi
`lib/registro.py`; gli esiti stanno negli avvisi). Ogni hit porta `Utente` (nome del profilo dal
percorso) e `SID` (dalla radice di UsrClass, da NTUSER o dal profilo di servizio; assente se non ricavabile).

Un hit per voce di registro. Tipi con nome dello strumento di riferimento: "UserAssist", "MUICache", "MRU Recent Files And Folders",
"MRU Opened/Saved Files", "MRU Folder Access", "Feature Usage", "Internet Explorer Typed URLs",
"Startup Items" (solo Run/RunOnce degli hive utente). Tipi nostri (gruppo `Nostri`): "Percorsi digitati in
Esplora file (TypedPaths)", "Ricerche in Esplora file (WordWheelQuery)", "Finestra Esegui (RunMRU)",
"Unità di rete mappate", "MountPoints2", "Office - Documenti recenti", "Accesso remoto - Impostazioni utente".
Gli Shellbags stanno in `shellbags.py` e i record PCA in `pca.py`.

Date in ora locale nella fonte: nessuna. Le date dei valori di registro sono FILETIME UTC; la data di
ultima scrittura di una chiave vale per la chiave intera (non per il singolo valore).
Date UserAssist: FILETIME UTC dentro il valore; la data 0 (mai eseguito) non si salva.

Differenze note rispetto allo strumento di riferimento (dettaglio in references/registro-utente.md):
  - UserAssist: i nomi che iniziano con un GUID di cartella nota sono espansi come fa lo strumento di riferimento (variabili
    d'ambiente; cartelle del profilo con il nome dell'utente). "User Pinned" resta con lo spazio (lo strumento di riferimento
    inserisce un carattere di tabulazione al suo posto).
  - MUICache: "File Name" è il nome del file della risorsa; se il valore è del tipo `C:\\dir,@dll,-n` è `dll`.
  - Date "Registry Key Modified" dei tipi MRU: come lo strumento di riferimento, solo per il valore più recente di ogni chiave
    (l'ultima scrittura della chiave dice quando è cambiato l'elenco, cioè la voce in testa).
  - Startup Items: nessun hash né firma (lo strumento di riferimento calcola MD5 e firma dell'eseguibile quando lo trova).
Non letti: UserAssist in formato Windows XP con GUID {5E6AB780…} se il valore non è di 16 o 72 byte
(va nei risultati come voce senza contatori); Office MRU e accesso remoto: solo le chiavi note qui sotto.
"""
import datetime as dt
import re
import struct
import sys
from pathlib import Path, PureWindowsPath

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb                        # noqa: E402
import parser_comune                 # noqa: E402
import tempo                         # noqa: E402
from casodb import Campo             # noqa: E402
import tipi_comuni                  # noqa: E402
import registro as rc              # noqa: E402
import shellitem as si            # noqa: E402

VERSIONE = "1.0"
EX = r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
UTENTE = [Campo("Utente", "testo", ruolo="utente"), Campo("SID", "testo", ruolo="sid")]
DATA_CHIAVE = "Registry Key Modified Date/Time - UTC (yyyy-mm-dd)"


def _c(nome, tipo="testo", **kw):
    return Campo(nome, tipo, **kw)


# tipo -> (gruppo, campi, descrizione)
TIPI = {
    "UserAssist": ("Operating System", [
        _c("User Name", ruolo="utente"), _c("File Name", ruolo="programma"),
        _c("Application Run Count", "intero", ruolo="conteggio"),
        _c("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione"),
        _c("Focus Count", "intero"), _c("Focus (Seconds)", "intero"),
        _c("SID", ruolo="sid"), _c("GUID del gruppo UserAssist"), _c("Nome codificato (ROT13)", in_impronta=False),
    ], "Programmi avviati dall'utente dall'interfaccia (NTUSER.DAT, UserAssist, nomi ROT13)"),
    "MUICache": ("Operating System", [
        _c("File Name", ruolo="nome_file"), _c("File Path", ruolo="percorso"), _c("Data", ruolo="titolo"),
        _c("Tipo di valore"), *UTENTE], "Nomi visualizzati degli eseguibili/risorse (UsrClass.dat, MuiCache)"),
    "MRU Recent Files And Folders": ("Operating System", [
        _c("File/Folder Name", ruolo="nome_file"), _c("File/Folder Link"),
        _c(DATA_CHIAVE, "data", ruolo="data_evento"), _c("Registry Order", "intero"), _c("Value Name"),
        _c("_bagmrupath", ruolo="chiave_registro"), *UTENTE], "RecentDocs (NTUSER.DAT)"),
    "MRU Opened/Saved Files": ("Operating System", [
        _c("File Name", ruolo="nome_file"), _c("File Path", ruolo="percorso"),
        _c(DATA_CHIAVE, "data", ruolo="data_evento"), _c("Registry Order", "intero"), _c("Value Name"),
        _c("_bagmrupath", ruolo="chiave_registro"), _c("Percorso risolto", ruolo="percorso"), *UTENTE],
        "File aperti/salvati dalla finestra standard (ComDlg32\\OpenSavePidlMRU)"),
    "MRU Folder Access": ("Operating System", [
        _c("Application Name", ruolo="programma"), _c("Folder Accessed", ruolo="percorso"),
        _c(DATA_CHIAVE, "data", ruolo="data_evento"), _c("Registry Order", "intero"), _c("Value Name"),
        _c("_bagmrupath", ruolo="chiave_registro"), _c("Percorso risolto", ruolo="percorso"), *UTENTE],
        "Ultima cartella per applicazione nella finestra Apri/Salva (ComDlg32\\LastVisitedPidlMRU)"),
    "Feature Usage": ("Application Usage", [
        _c("Application", ruolo="programma"), _c("Badge Update Count", "intero"),
        _c("App Launch Count", "intero", ruolo="conteggio"), _c("App Switch Count", "intero"),
        _c("Jump View Show Count", "intero"), _c("Click Count", "intero"),
        _c("Ultima scrittura chiave FeatureUsage - UTC (yyyy-mm-dd)", "data", in_impronta=False), *UTENTE], "FeatureUsage di Esplora risorse (NTUSER.DAT)"),
    "Internet Explorer Typed URLs": ("Web Related", [
        _c("URL", ruolo="url"), _c("Last Entered Date/Time - UTC(yyyy-mm-dd)", "data", ruolo="data_evento"),
        _c("Value Name"), *UTENTE], "URL digitati in Internet Explorer (TypedURLs, con TypedURLsTime se c'è)"),
    "Startup Items": ("Operating System", tipi_comuni.campi_startup_items(), "Run/RunOnce degli hive utente"),
    "Percorsi digitati in Esplora file (TypedPaths)": ("Nostri", [
        _c("Percorso digitato", ruolo="percorso"), _c("Ordine", "intero"), _c("Nome del valore"),
        _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento", in_impronta=False), *UTENTE],
        "Percorsi scritti nella barra degli indirizzi di Esplora file (url1 = più recente)"),
    "Ricerche in Esplora file (WordWheelQuery)": ("Nostri", [
        _c("Termine cercato", ruolo="termine_ricerca"), _c("Ordine", "intero"), _c("Nome del valore"),
        _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento", in_impronta=False), *UTENTE],
        "Ricerche digitate nella casella di ricerca di Esplora file"),
    "Finestra Esegui (RunMRU)": ("Nostri", [
        _c("Comando", ruolo="comando"), _c("Ordine", "intero"), _c("Nome del valore"),
        _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento", in_impronta=False), *UTENTE],
        "Comandi digitati nella finestra Esegui (Win+R)"),
    "Unità di rete mappate": ("Nostri", [
        _c("Percorso remoto", ruolo="percorso"), _c("Lettera unità"), _c("Utente remoto", ruolo="utente_remoto"),
        _c("Provider"), _c("Origine"), _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento"),
        *UTENTE], "Unità di rete mappate (HKCU\\Network) e cronologia di 'Connetti unità di rete'"),
    "MountPoints2": ("Nostri", [
        _c("Nome", ruolo="percorso"), _c("Tipo"), _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento"),
        *UTENTE], "Volumi e condivisioni a cui l'utente ha avuto accesso (MountPoints2)"),
    "Office - Documenti recenti": ("Nostri", [
        _c("Percorso o URL", ruolo="percorso"), _c("Applicazione", ruolo="programma"), _c("Versione di Office"),
        _c("Elenco"), _c("Ordine", "intero"), _c("Ultimo accesso - UTC", "data", ruolo="data_evento"),
        *UTENTE], "File MRU / Place MRU di Office (NTUSER.DAT)"),
    "Accesso remoto - Impostazioni utente": ("Nostri", [
        _c("Programma", ruolo="programma"), _c("Voce"), _c("Host", ruolo="host"),
        _c("Utente remoto", ruolo="utente_remoto"), _c("Porta"), _c("Protocollo"),
        _c("Ultima scrittura chiave - UTC", "data", ruolo="data_evento"), _c("Chiave", ruolo="chiave_registro"),
        *UTENTE], "Client Desktop remoto (mstsc), PuTTY, WinSCP: server a cui l'utente si è collegato"),
}


def _ft(k):
    return tempo.da_filetime(k.header.last_modified)


def _ft_bytes(raw: bytes, off: int):
    return tempo.da_filetime(raw[off:off + 8]) if len(raw) >= off + 8 else None


def _testo_utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", "replace").split("\x00")[0]


# ------------------------------------------------------------------ interpretazione (funzioni pure)

def decodifica_userassist(nome_rot13: str, dati: bytes, versione: int | None, utente: str) -> dict:
    """Un valore UserAssist -> campi. v5 (Win7+): 72 byte; v3 (XP): 16 byte."""
    nome = rc.rot13(nome_rot13)
    nome = si.risolvi_cartella_nota(nome, utente)
    v = {"File Name": rc.pulisci(nome), "Nome codificato (ROT13)": nome_rot13}
    if len(dati) >= 68 and versione != 3:
        _sess, run, fc, ft_ms = struct.unpack_from("<IIII", dati, 0)
        v["Application Run Count"] = run
        v["Focus Count"] = fc
        v["Focus (Seconds)"] = ft_ms // 1000
        v["Last Run Date/Time - UTC (yyyy-mm-dd)"] = _ft_bytes(dati, 60)
    elif len(dati) == 16:
        _sess, conteggio = struct.unpack_from("<II", dati, 0)
        v["Application Run Count"] = max(conteggio - 5, 0)
        v["Last Run Date/Time - UTC (yyyy-mm-dd)"] = _ft_bytes(dati, 8)
    return v


def nome_file_muicache(valore: str) -> str:
    """Il nome del file di un valore MUICache: `@%SystemRoot%\\System32\\x.dll,-12` -> `x.dll`;
    `C:\\dir,@x.dll,-2` -> `x.dll` (qui lo strumento di riferimento dà `dir`); `C:\\dir\\prog.exe.FriendlyAppName` -> `prog.exe`."""
    s = valore
    m = re.search(r",@([^,]+),-?\d+$", s)
    if m:
        return m.group(1).rsplit("\\", 1)[-1]
    s = s.lstrip("@").split(",")[0]
    s = re.sub(r"\.(FriendlyAppName|ApplicationCompany)$", "", s, flags=re.I)
    return s.replace("/", "\\").rsplit("\\", 1)[-1]


def pidl_dopo_nome(dati: bytes) -> tuple[str, list[bytes]]:
    """Valore RecentDocs/LastVisitedPidlMRU: nome UTF-16 terminato da NUL, poi un PIDL. -> (nome, elementi)."""
    fine = 0
    while fine + 1 < len(dati) and dati[fine:fine + 2] != b"\x00\x00":
        fine += 2
    nome = dati[:fine].decode("utf-16-le", "replace")
    return nome, si.spezza_pidl(dati, fine + 2)


def percorso_comdlg(elementi: list[bytes]) -> tuple[str, str, str]:
    """Da un PIDL di ComDlg32: (nome file, percorso come lo strumento di riferimento, percorso risolto).

    Come lo strumento di riferimento, il percorso comincia con il GUID della cartella radice (senza graffe, minuscolo) e prosegue con
    i nomi; il percorso risolto sostituisce il GUID con il nome noto della cartella.
    """
    el = [si.decodifica(e) for e in elementi]
    if not el:
        return "", "", ""
    seg_ax, seg_ris = [], []
    for e in el:
        if e["tipo"] in ("radice", "guid"):
            seg_ax.append(e.get("guid", ""))
            seg_ris.append(e["nome"] or "{" + e.get("guid", "?") + "}")
        else:
            seg_ax.append(e["nome"])
            seg_ris.append(e["nome"])
    return el[-1]["nome"], "\\".join(seg_ax), "\\".join(seg_ris)


def decodifica_url_digitati(vals: dict, tempi: dict) -> list[tuple[str, str, object]]:
    out = []
    for nome, (v, _t) in vals.items():
        if re.fullmatch(r"url\d+", nome, re.I) and isinstance(v, str):
            out.append((nome, v, tempo.da_filetime(rc.come_bytes(tempi.get(nome, (b"",))[0])) if nome in tempi else None))
    return sorted(out, key=lambda x: int(x[0][3:]))


def decodifica_run_mru(vals: dict) -> list[tuple[int, str, str]]:
    """RunMRU: ordine da `MRUList` (lettere), comando senza il suffisso `\\1`."""
    ordine = vals.get("MRUList", ("", ""))[0]
    out = []
    for pos, lettera in enumerate(ordine if isinstance(ordine, str) else "", 1):
        if lettera in vals:
            cmd = str(vals[lettera][0])
            out.append((pos, lettera, re.sub(r"\\1$", "", cmd)))
    return out


def decodifica_office_item(testo: str) -> tuple[str, object]:
    """`[F00000000][T01D...][O00000000]*C:\\path` -> (percorso, Istante dall'ora T in FILETIME esadecimale)."""
    m = re.match(r"^\[F[0-9A-Fa-f]+\]\[T([0-9A-Fa-f]{1,16})\](?:\[O[0-9A-Fa-f]+\])?\*(.*)$", testo, re.S)
    if not m:
        return testo, None
    return m.group(2), tempo.da_filetime(int(m.group(1), 16))


MODI = {"AppLaunch": "App Launch Count", "AppSwitched": "App Switch Count", "AppBadgeUpdated": "Badge Update Count",
        "ShowJumpView": "Jump View Show Count", "TrayButtonClicked": "Click Count"}


# ------------------------------------------------------------------ estrazione dagli hive

class Estrattore:
    """Raccoglie gli hit di un hive: chiama `emetti(tipo, valori, chiave, valore=None)`."""

    def __init__(self, hive, prof, emetti, errore):
        self.h, self.p, self.emetti, self.errore = hive, prof, emetti, errore
        self.u = {"Utente": prof.utente, "SID": prof.sid}

    def esegui(self):
        if self.p.hive == "NTUSER":
            fun = (self.user_assist, self.recent_docs, self.comdlg, self.feature_usage, self.typed_urls, self.run,
                   self.typed_paths, self.word_wheel, self.run_mru, self.reti, self.mount_points, self.office,
                   self.accesso_remoto, self.muicache_ntuser)
        else:
            fun = (self.muicache,)
        for f in fun:
            try:
                f()
            except casodb.ErroreCaso:
                raise                                  # errore di programmazione: deve fermare il parser
            except Exception as e:                     # una sezione illeggibile non ferma le altre
                self.errore(f"sezione {f.__name__} illeggibile", f.__name__, e)

    # --- UserAssist
    def user_assist(self):
        k = rc.prendi_chiave(self.h, EX + r"\UserAssist")
        if not k:
            return
        for g in k.iter_subkeys():
            cnt = rc.sottochiave(g, "Count")
            if not cnt:
                continue
            ver = rc.valori(g).get("Version", (None,))[0]
            for nome, (dati, _t) in rc.valori(cnt).items():
                try:
                    v = decodifica_userassist(nome, rc.come_bytes(dati), ver if isinstance(ver, int) else None, self.p.utente)
                    v.update({"User Name": self.p.utente, "SID": self.p.sid, "GUID del gruppo UserAssist": g.name})
                    self.emetti("UserAssist", v, f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{g.name}\\Count", nome)
                except casodb.ErroreCaso:
                    raise
                except Exception as e:                 # un valore rotto non ferma gli altri
                    self.errore("valore UserAssist illeggibile", f"{g.name}\\Count : {nome}", e)

    # --- MUICache
    def _muicache_chiave(self, k, percorso):
        for nome, (dato, _t) in rc.valori(k).items():
            if nome.lower() in ("langid",) or not isinstance(dato, str):
                continue
            m = re.search(r"\.(FriendlyAppName|ApplicationCompany)$", nome, re.I)
            v = {"File Name": nome_file_muicache(nome), "File Path": nome, "Data": dato,
                 "Tipo di valore": m.group(1) if m else None, **self.u}
            self.emetti("MUICache", v, percorso, nome)

    def muicache(self):
        for base in (r"\Local Settings\MuiCache", r"\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                     r"\Wow6432Node\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"):
            k = rc.prendi_chiave(self.h, base)
            if not k:
                continue
            self._muicache_chiave_ricorsiva(k, base.lstrip("\\"))

    def _muicache_chiave_ricorsiva(self, k, percorso):
        self._muicache_chiave(k, percorso)
        for s in k.iter_subkeys():
            self._muicache_chiave_ricorsiva(s, percorso + "\\" + s.name)

    def muicache_ntuser(self):
        k = rc.prendi_chiave(self.h, r"\Software\Microsoft\Windows\ShellNoRoam\MUICache")
        if k:
            self._muicache_chiave(k, r"Software\Microsoft\Windows\ShellNoRoam\MUICache")

    # --- RecentDocs
    def recent_docs(self):
        k = rc.prendi_chiave(self.h, EX + r"\RecentDocs")
        if k:
            self._recent(k, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")

    def _recent(self, k, percorso):
        vals = rc.valori(k)
        ordine = rc.ordine_mru(vals)
        pos = {n: i for i, n in enumerate(ordine, 1)}
        for nome, (dati, _t) in vals.items():
            if not nome.isdigit():
                continue
            try:
                n, elementi = pidl_dopo_nome(rc.come_bytes(dati))
                link = si.decodifica(elementi[0])["nome"] if elementi else ""
                ordine_v = pos.get(int(nome))
                v = {"File/Folder Name": n, "File/Folder Link": link, "Registry Order": ordine_v, "Value Name": nome,
                     "_bagmrupath": percorso, **self.u}
                if ordine_v == 1:
                    v[DATA_CHIAVE] = _ft(k)
                self.emetti("MRU Recent Files And Folders", v, percorso, nome)
            except casodb.ErroreCaso:
                raise
            except Exception as e:                     # un valore rotto non ferma gli altri
                self.errore("valore RecentDocs illeggibile", f"{percorso} : {nome}", e)
        for s in k.iter_subkeys():
            self._recent(s, percorso + "\\" + s.name)

    # --- ComDlg32
    def comdlg(self):
        base = EX + r"\ComDlg32"
        o = rc.prendi_chiave(self.h, base + r"\OpenSavePidlMRU")
        if o:
            for s in o.iter_subkeys():
                self._pidl_mru(s, "MRU Opened/Saved Files", f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU\\{s.name}")
        lv = rc.prendi_chiave(self.h, base + r"\LastVisitedPidlMRU")
        if lv:
            self._pidl_mru(lv, "MRU Folder Access", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU")

    def _pidl_mru(self, k, tipo, percorso):
        vals = rc.valori(k)
        pos = {n: i for i, n in enumerate(rc.ordine_mru(vals), 1)}
        for nome, (dati, _t) in vals.items():
            if not nome.isdigit():
                continue
            try:
                raw = rc.come_bytes(dati)
                ordine_v = pos.get(int(nome))
                if tipo == "MRU Folder Access":
                    app, elementi = pidl_dopo_nome(raw)
                    _n, ax, ris = percorso_comdlg(elementi)
                    v = {"Application Name": app, "Folder Accessed": ax, "Percorso risolto": ris}
                else:
                    elementi = si.spezza_pidl(raw)
                    nf, ax, ris = percorso_comdlg(elementi)
                    v = {"File Name": nf, "File Path": ax, "Percorso risolto": ris}
                v.update({"Registry Order": ordine_v, "Value Name": nome, "_bagmrupath": percorso, **self.u})
                if ordine_v == 1:
                    v[DATA_CHIAVE] = _ft(k)
                self.emetti(tipo, v, percorso, nome)
            except casodb.ErroreCaso:
                raise
            except Exception as e:                     # un valore rotto non ferma gli altri
                self.errore(f"valore {tipo} illeggibile", f"{percorso} : {nome}", e)

    # --- FeatureUsage
    def feature_usage(self):
        k = rc.prendi_chiave(self.h, EX + r"\FeatureUsage")
        if not k:
            return
        app: dict[str, dict] = {}
        ultime = {}
        for s in k.iter_subkeys():
            campo = MODI.get(s.name)
            if not campo:
                continue
            for nome, (dato, _t) in rc.valori(s).items():
                if isinstance(dato, int):
                    nome_app = si.risolvi_cartella_nota(nome, self.p.utente, breve=True)
                    app.setdefault(nome_app, {})[campo] = dato
                    ultime[nome_app] = max(ultime.get(nome_app, 0), s.header.last_modified)
        for nome_app, v in app.items():
            v = {"Application": nome_app, **v, **self.u}
            v["Ultima scrittura chiave FeatureUsage - UTC (yyyy-mm-dd)"] = tempo.da_filetime(ultime[nome_app])
            self.emetti("Feature Usage", v, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage", nome_app)

    # --- Internet Explorer TypedURLs
    def typed_urls(self):
        k = rc.prendi_chiave(self.h, r"\Software\Microsoft\Internet Explorer\TypedURLs")
        if not k:
            return
        kt = rc.prendi_chiave(self.h, r"\Software\Microsoft\Internet Explorer\TypedURLsTime")
        for nome, url, quando in decodifica_url_digitati(rc.valori(k), rc.valori(kt) if kt else {}):
            v = {"URL": url, "Last Entered Date/Time - UTC(yyyy-mm-dd)": quando, "Value Name": nome, **self.u}
            self.emetti("Internet Explorer Typed URLs", v, "Software\\Microsoft\\Internet Explorer\\TypedURLs", nome)

    # --- Run / RunOnce
    def run(self):
        for base, tipo in ((r"\Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
                           (r"\Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
                           (r"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Policies\\Explorer\\Run"),
                           (r"\Software\Microsoft\Windows\CurrentVersion\RunServices", "RunServices"),
                           (r"\Software\Microsoft\Windows NT\CurrentVersion\Windows", "Windows (Load/Run)")):
            k = rc.prendi_chiave(self.h, base)
            if not k:
                continue
            for nome, (dato, _t) in rc.valori(k).items():
                if tipo.startswith("Windows") and nome.lower() not in ("load", "run"):
                    continue
                if not isinstance(dato, str) or not dato.strip():
                    continue
                v = {"Program Name": nome, "Path": dato, "Last Modified Date/Time - UTC (yyyy-mm-dd)": _ft(k),
                     "Type": tipo, "Chiave di origine": base.lstrip("\\"), "Hive": "NTUSER.DAT", **self.u}
                self.emetti("Startup Items", v, base.lstrip("\\"), nome)

    # --- TypedPaths, WordWheelQuery, RunMRU
    def typed_paths(self):
        k = rc.prendi_chiave(self.h, EX + r"\TypedPaths")
        if not k:
            return
        for nome, (dato, _t) in rc.valori(k).items():
            if re.fullmatch(r"url\d+", nome, re.I) and isinstance(dato, str):
                v = {"Percorso digitato": dato, "Ordine": int(nome[3:]), "Nome del valore": nome,
                     "Ultima scrittura chiave - UTC": _ft(k), **self.u}
                self.emetti("Percorsi digitati in Esplora file (TypedPaths)", v, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", nome)

    def word_wheel(self):
        k = rc.prendi_chiave(self.h, EX + r"\WordWheelQuery")
        if not k:
            return
        vals = rc.valori(k)
        pos = {n: i for i, n in enumerate(rc.ordine_mru(vals), 1)}
        for nome, (dato, _t) in vals.items():
            if not nome.isdigit():
                continue
            ordine = pos.get(int(nome))
            v = {"Termine cercato": _testo_utf16(rc.come_bytes(dato)), "Ordine": ordine, "Nome del valore": nome, **self.u}
            if ordine == 1:
                v["Ultima scrittura chiave - UTC"] = _ft(k)
            self.emetti("Ricerche in Esplora file (WordWheelQuery)", v, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery", nome)

    def run_mru(self):
        k = rc.prendi_chiave(self.h, EX + r"\RunMRU")
        if not k:
            return
        for pos, lettera, cmd in decodifica_run_mru(rc.valori(k)):
            v = {"Comando": cmd, "Ordine": pos, "Nome del valore": lettera, **self.u}
            if pos == 1:
                v["Ultima scrittura chiave - UTC"] = _ft(k)
            self.emetti("Finestra Esegui (RunMRU)", v, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", lettera)

    # --- reti e volumi
    def reti(self):
        k = rc.prendi_chiave(self.h, r"\Network")
        if k:
            for s in k.iter_subkeys():
                vals = rc.valori(s)
                v = {"Percorso remoto": vals.get("RemotePath", ("",))[0], "Lettera unità": s.name,
                     "Utente remoto": vals.get("UserName", ("",))[0] or None,
                     "Provider": vals.get("ProviderName", ("",))[0], "Origine": "Network",
                     "Ultima scrittura chiave - UTC": _ft(s), **self.u}
                self.emetti("Unità di rete mappate", v, f"Network\\{s.name}", None)
        m = rc.prendi_chiave(self.h, EX + r"\Map Network Drive MRU")
        if m:
            vals = rc.valori(m)
            pos = {n: i for i, n in enumerate(rc.ordine_mru(vals, "MRUList") or [], 1)}
            ordine = vals.get("MRUList", ("",))[0]
            for lettera, (dato, _t) in vals.items():
                if lettera == "MRUList" or not isinstance(dato, str):
                    continue
                v = {"Percorso remoto": dato, "Lettera unità": lettera, "Origine": "Map Network Drive MRU",
                     "Ultima scrittura chiave - UTC": _ft(m) if isinstance(ordine, str) and ordine[:1] == lettera else None,
                     **self.u}
                self.emetti("Unità di rete mappate", v, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", lettera)

    def mount_points(self):
        k = rc.prendi_chiave(self.h, EX + r"\MountPoints2")
        if not k:
            return
        for s in k.iter_subkeys():
            if s.name.lower() == "cpc":
                continue
            nome = s.name.replace("#", "\\") if s.name.startswith("##") else s.name
            tipo = ("condivisione di rete" if s.name.startswith("##") else
                    "volume (GUID)" if s.name.startswith("{") else "unità")
            v = {"Nome": nome, "Tipo": tipo, "Ultima scrittura chiave - UTC": _ft(s), **self.u}
            self.emetti("MountPoints2", v, f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{s.name}", None)

    # --- Office
    def office(self):
        base = rc.prendi_chiave(self.h, r"\Software\Microsoft\Office")
        if not base:
            return
        for ver in base.iter_subkeys():
            if not re.fullmatch(r"\d+\.\d+", ver.name):
                continue
            for app in ver.iter_subkeys():
                for etichetta, nome_lista in (("File MRU", "File MRU"), ("Place MRU", "Place MRU")):
                    liste = [(rc.sottochiave(app, nome_lista), f"{ver.name}\\{app.name}\\{nome_lista}")]
                    um = rc.sottochiave(app, "User MRU")           # Office 365: User MRU\<identità>\File MRU
                    if um:
                        for ident in um.iter_subkeys():
                            liste.append((rc.sottochiave(ident, nome_lista), f"{ver.name}\\{app.name}\\User MRU\\{ident.name}\\{nome_lista}"))
                    for k, rel in liste:
                        if not k:
                            continue
                        elementi = [(n, d) for n, (d, _t) in rc.valori(k).items() if re.fullmatch(r"Item \d+", n) and isinstance(d, str)]
                        for n, d in sorted(elementi, key=lambda x: int(x[0].split()[1])):
                            perc, quando = decodifica_office_item(d)
                            v = {"Percorso o URL": perc, "Applicazione": app.name, "Versione di Office": ver.name,
                                 "Elenco": etichetta, "Ordine": int(n.split()[1]), "Ultimo accesso - UTC": quando, **self.u}
                            self.emetti("Office - Documenti recenti", v, f"Software\\Microsoft\\Office\\{rel}", n)

    # --- accesso remoto
    def accesso_remoto(self):
        ts = rc.prendi_chiave(self.h, r"\Software\Microsoft\Terminal Server Client")
        if ts:
            d = rc.sottochiave(ts, "Default")
            if d:
                for n, (dato, _t) in rc.valori(d).items():
                    if re.fullmatch(r"MRU\d+", n, re.I) and isinstance(dato, str):
                        self._remoto("Desktop remoto (mstsc)", n, dato, None, None, "RDP", d,
                                     r"Software\Microsoft\Terminal Server Client\Default")
            srv = rc.sottochiave(ts, "Servers")
            if srv:
                for s in srv.iter_subkeys():
                    vals = rc.valori(s)
                    self._remoto("Desktop remoto (mstsc)", "Servers", s.name, vals.get("UsernameHint", ("",))[0] or None,
                                 None, "RDP", s, f"Software\\Microsoft\\Terminal Server Client\\Servers\\{s.name}")
        pu = rc.prendi_chiave(self.h, r"\Software\SimonTatham\PuTTY\Sessions")
        if pu:
            for s in pu.iter_subkeys():
                vals = rc.valori(s)
                self._remoto("PuTTY", s.name, vals.get("HostName", ("",))[0], vals.get("UserName", ("",))[0] or None,
                             str(vals.get("PortNumber", ("",))[0]) if "PortNumber" in vals else None,
                             vals.get("Protocol", ("",))[0] or None, s, f"Software\\SimonTatham\\PuTTY\\Sessions\\{s.name}")
        hk = rc.prendi_chiave(self.h, r"\Software\SimonTatham\PuTTY\SshHostKeys")
        if hk:
            for n in rc.valori(hk):
                m = re.match(r"^(.*)@(\d+):(.+)$", n)
                if m:
                    self._remoto("PuTTY (chiavi host note)", n, m.group(3), None, m.group(2), m.group(1), hk,
                                 r"Software\SimonTatham\PuTTY\SshHostKeys")
        ws = rc.prendi_chiave(self.h, r"\Software\Martin Prikryl\WinSCP 2\Sessions")
        if ws:
            for s in ws.iter_subkeys():
                vals = rc.valori(s)
                self._remoto("WinSCP", s.name, vals.get("HostName", ("",))[0], vals.get("UserName", ("",))[0] or None,
                             str(vals.get("PortNumber", ("",))[0]) if "PortNumber" in vals else None,
                             str(vals.get("FSProtocol", ("",))[0]) if "FSProtocol" in vals else None, s,
                             f"Software\\Martin Prikryl\\WinSCP 2\\Sessions\\{s.name}")

    def _remoto(self, prog, voce, host, utente_remoto, porta, proto, chiave, percorso):
        v = {"Programma": prog, "Voce": voce, "Host": host, "Utente remoto": utente_remoto, "Porta": porta,
             "Protocollo": proto, "Ultima scrittura chiave - UTC": _ft(chiave), "Chiave": percorso, **self.u}
        self.emetti("Accesso remoto - Impostazioni utente", v, percorso, voce)


# ------------------------------------------------------------------ orchestrazione

def elabora(caso, es, file, args):
    tipi = {n: caso.definisci_tipo(n, g, campi, parser="registro-utente", descrizione=d) for n, (g, campi, d) in TIPI.items()}
    per_utente: dict[str, str] = {}           # utente -> SID noto da uno dei suoi hive
    aperti = []
    for percorso in file:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        pv = rc.percorso_volume(caso, percorso)
        prof = rc.riconosci(pv)
        if prof is None:
            continue                          # non è un hive utente (i modelli lo evitano; un file passato a mano sì)
        try:
            hive, info = rc.apri_hive(percorso)
        except Exception as e:                # hive illeggibile: gli altri proseguono
            es.errore("hive illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        if not prof.sid:
            prof.sid = rc.sid_dall_hive(hive)
        if prof.sid:
            per_utente.setdefault(prof.utente.lower(), prof.sid)
        prof.log = info
        aperti.append((percorso, sid, prof, hive, info))
    for percorso, sid, prof, hive, info in aperti:
        if not prof.sid:
            prof.sid = per_utente.get(prof.utente.lower())
        if info["log_trovati"]:
            if info["voci_applicate"]:
                es.avviso(f"log di transazione applicati in memoria: {info['voci_applicate']} voci, {info['pagine']} pagine "
                          f"(hash Marvin32 delle voci non verificati)", sorgente_id=sid, dove=percorso.name)
            else:
                es.avviso("log di transazione presenti ma senza voci più nuove dell'hive: non applicati",
                          sorgente_id=sid, dove=percorso.name)

        def emetti(tipo, valori, chiave, valore, _sid=sid):
            es.hit(tipi[tipo], valori, _sid, posizione="chiave_registro",
                   valore_posizione=chiave if valore is None else f"{chiave} : {valore}")

        def errore(msg, dove, e, _sid=sid):
            es.errore(msg, sorgente_id=_sid, dove=f"{percorso.name} {dove}", eccezione=e)

        try:
            Estrattore(hive, prof, emetti, errore).esegui()
        except casodb.ErroreCaso:
            raise
        except Exception as e:                # errore imprevisto su questo hive: gli altri proseguono
            es.errore("hive non elaborabile", sorgente_id=sid, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
