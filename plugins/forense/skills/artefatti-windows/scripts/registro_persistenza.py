# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Parser di servizi, avvio automatico, KnownDLLs e Shim Cache nel registro.

    uv run registro_persistenza.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge gli hive SYSTEM e SOFTWARE (Windows/System32/config) e i NTUSER.DAT (utenti e profili di servizio).
I registri di transazione sono applicati solo se contengono voci più recenti dell'hive (vedi `lib/registro.py`).

Tipi prodotti (nomi dello strumento di riferimento, gruppo "Operating System"):
  "System Services"   un hit per chiave `ControlSet\\Services\\<nome>` che ha ImagePath
  "AutoRun Items"     punti di avvio automatico, tutti i 16 sottotipi dello strumento di riferimento nel campo Type:
                      Run, RunOnce, AppInit_DLLs, BootExecute, Userinit, Driver (Drivers32 e monitor di stampa),
                      Winsock provider, Shell Service Objects, Credential providers, Credential provider filters,
                      Browser Helper Object, Context menu handler, Property menu handler, Shell icon overlay,
                      Protocol handler, Active Setup installed components; in più (nostro) "Winlogon Shell"
  "Startup Items"     le voci Run/RunOnce di SOFTWARE; quelle degli hive utente le scrive `registro_utente.py`
                      (stesso tipo, stessi campi dello strumento di riferimento), qui sono solo in "AutoRun Items"
  "Known DLLs"        valori di Session Manager\\KnownDLLs
  "Shim Cache"        AppCompatCache (Windows 10/11 e Windows 7/2008 R2; altri formati: avviso)

Date in ora locale nella fonte: nessuna (ultime scritture delle chiavi in FILETIME; date della Shim Cache in UTC).

Differenze note rispetto allo strumento di riferimento (dettagli in references/registro-sistema.md):
  - "System Services": nello strumento di riferimento "Service Name" contiene il NOME DEL FILE dell'ImagePath (svchost.exe per i servizi
    ospitati), non il nome del servizio; qui "Service Name" è il nome della chiave e il file sta in "File Name".
    Il tipo di servizio 96/80/272/288 che lo strumento di riferimento lascia "(not parsed)" è decodificato.
  - "Shim Cache": nello strumento di riferimento "Key Last Updated" è la data di modifica dell'eseguibile registrata nella voce, non la
    data della chiave; qui lo stesso valore ha lo stesso nome (per il collaudo) e la vera ultima scrittura della
    chiave AppCompatCache sta in un campo nostro. La cache è scritta solo allo spegnimento.
  - AppInit_DLLs: Lo strumento di riferimento emette un hit anche quando il valore è vuoto; qui solo se contiene qualcosa.
  - hash MD5, firma e emittente dell'eseguibile non sono calcolati.
"""
import re
import struct
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
import tipi_comuni            # noqa: E402
from casodb import Campo      # noqa: E402
from registro import Hive, scritto, testo, basename_win, spezza_comando   # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"
FIRMA = [Campo("Has Embedded Signature", "testo", descrizione="non calcolato"),
         Campo("MD5 Hash", "testo", ruolo="hash", descrizione="non calcolato"),
         Campo("Authenticode PE Image Hash", "testo", ruolo="hash", descrizione="non calcolato"),
         Campo("Issuer", "testo", descrizione="non calcolato"),
         Campo("Signature", "testo", descrizione="non calcolato")]

CAMPI_SERVIZI = [
    Campo("Service Name", "testo", ruolo="programma", descrizione="nome della chiave del servizio (nello strumento di riferimento: nome del file dell'ImagePath)"),
    Campo("Service Type", "testo"),
    Campo("Start Type", "testo"),
    Campo("Service Location", "testo", ruolo="percorso", descrizione="percorso dell'eseguibile da ImagePath, senza virgolette né argomenti (come lo strumento di riferimento); la riga completa è in Service Details"),
    Campo("Group", "testo"),
    Campo("Display Name", "testo", ruolo="titolo", descrizione="spesso un riferimento a risorsa @file.dll,-n"),
    Campo("Dependencies", "testo"),
    Campo("User Account", "testo", ruolo="utente"),
    Campo("Description", "testo", ruolo="testo"),
    Campo("Service Details", "testo", descrizione="ImagePath e altri valori della chiave non riportati nei campi dedicati"),
    Campo("Hosted", "testo", descrizione="Yes se esiste Parameters\\ServiceDll"),
    Campo("Hosted Service", "testo", ruolo="percorso", descrizione="Parameters\\ServiceDll"),
    Campo("Hosted Service Parameters", "testo"),
    Campo("Registry Key Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Error Control", "testo"),
    Campo("Tag", "intero"),
    # nostri
    Campo("File Name", "testo", ruolo="nome_file", descrizione="nome del file di ImagePath"),
    Campo("Avvio ritardato", "testo", descrizione="DelayedAutostart = 1"),
    Campo("Comando di recupero", "testo", ruolo="comando", descrizione="FailureCommand, se presente"),
    Campo("Valore grezzo di Type", "intero"),
    Campo("Valore grezzo di Start", "intero"),
]

CAMPI_AUTORUN = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("File Path", "testo", ruolo="percorso", descrizione="percorso com'è nel registro (variabili non espanse)"),
    Campo("Command", "testo", ruolo="comando"),
    Campo("Type", "testo", descrizione="uno dei 16 sottotipi dello strumento di riferimento (+ 'Winlogon Shell')"),
    Campo("Trigger Condition", "testo"),
    Campo("Registry Key Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Enabled", "testo"),
] + FIRMA + [
    Campo("Metadata", "testo", descrizione="valori della chiave: nome, CLSID, altri parametri"),
    # nostri
    Campo("Chiave di origine", "testo", ruolo="chiave_registro", descrizione="chiave del punto di avvio (es. ...\\Run)"),
    Campo("Nome del valore o del gestore", "testo"),
    Campo("Hive", "testo", descrizione="hive di provenienza (SOFTWARE, SYSTEM o NTUSER.DAT di un utente)"),
    Campo("Utente (NTUSER.DAT)", "testo", ruolo="utente"),
    Campo("Architettura", "testo", descrizione="32 bit se la voce sta sotto WOW6432Node"),
]

CAMPI_STARTUP = tipi_comuni.campi_startup_items()      # definizione unica in lib/tipi_comuni.py

CAMPI_KNOWNDLL = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("DLL Directory", "testo", ruolo="percorso", descrizione="valore DllDirectory (lo strumento di riferimento lo lascia vuoto)"),
    Campo("DLL Directory32", "testo", ruolo="percorso", descrizione="valore DllDirectory32 (lo strumento di riferimento lo lascia vuoto)"),
    Campo("Registry Key Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Nome del valore", "testo"),
]

CAMPI_SHIM = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("File Path", "testo", ruolo="percorso"),
    Campo("Last Run" + UTC, "data", ruolo="data_esecuzione", descrizione="vuoto in Windows 10/11: la struttura non contiene l'ora di esecuzione"),
    Campo("Key Last Updated" + UTC, "data", ruolo="data_modifica",
          descrizione="TRAPPOLA: nonostante il nome è la data di ultima modifica dell'eseguibile registrata nella voce, non la data della chiave"),
    Campo("File Size (Bytes)", "intero", ruolo="dimensione", descrizione="solo nei formati vecchi"),
    Campo("Executed Flag", "testo", descrizione="solo Windows 7: il bit di esecuzione dell'inserimento"),
    # nostri
    Campo("Posizione nella cache", "intero", in_impronta=False, descrizione="0 = voce più recente (la lista è ordinata per uso recente)"),
    Campo("Ultima scrittura della chiave AppCompatCache" + UTC, "data", ruolo="data_modifica", in_impronta=False,
          descrizione="momento dell'ultima scrittura della cache nel registro (di norma lo spegnimento)"),
    Campo("Formato della cache", "testo"),
]

TIPO_SERVIZIO = {1: "KernelDriver", 2: "FileSystemDriver", 4: "Adapter", 8: "RecognizerDriver", 16: "Win32OwnProcess",
                 32: "Win32ShareProcess", 80: "Win32OwnProcess (servizio utente)", 96: "Win32ShareProcess (servizio utente)",
                 272: "Win32OwnProcess (interattivo)", 288: "Win32ShareProcess (interattivo)"}
AVVIO = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}
ERRORE = {0: "Ignore", 1: "Normal", 2: "Severe", 3: "Critical"}
ESCLUSI_DETTAGLI = {"type", "start", "errorcontrol", "displayname", "description", "dependonservice", "objectname", "group", "tag",
                    "(default)"}
GUID = re.compile(r"^>?(\{[0-9A-Fa-f-]{36}\})$")


def valore_testo(v, tipo=None) -> str | None:
    """Un valore di registro come testo per i campi Metadata e Service Details."""
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray)):
        return bytes(v[:64]).hex() + ("…" if len(v) > 64 else "") if v else None
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v if str(x))
    return str(v)


def righe(v: dict, escludi=()) -> str | None:
    out = [f"{n}: {valore_testo(x) or ''}" for n, x in v.items()
           if n.lower() not in escludi and not isinstance(x, (bytes, bytearray)) and x is not None]
    return "\r\n".join(out) + "\r\n" if out else None


# ------------------------------------------------------------------------------------------ servizi

def servizio(h: Hive, k) -> dict | None:
    v = h.valori(k)
    img = v.get("ImagePath")
    if not isinstance(img, str) or not img.strip():
        return None
    tipo = v.get("Type")
    avvio = v.get("Start")
    percorso, _ = spezza_comando(img)
    pk = next((s for s in h.sottochiavi(k) if s.name.lower() == "parameters"), None)
    param = h.valori(pk) if pk is not None else {}
    dll = testo(next((x for n, x in param.items() if n == "ServiceDll"), None) or next((x for n, x in param.items() if n.lower() == "servicedll"), None))
    out = {
        "Service Name": k.name,
        "Service Type": TIPO_SERVIZIO.get(tipo, f"{tipo} (non decodificato)") if isinstance(tipo, int) else None,
        "Start Type": AVVIO.get(avvio, str(avvio)) if isinstance(avvio, int) else None,
        "Service Location": percorso or testo(img), "Group": testo(v.get("Group")), "Display Name": testo(v.get("DisplayName")),
        "Dependencies": testo(v.get("DependOnService")), "User Account": testo(v.get("ObjectName")),
        "Description": testo(v.get("Description")),
        "Service Details": righe(v, ESCLUSI_DETTAGLI),
        "Hosted": "Yes" if dll else "No", "Hosted Service": dll,
        "Hosted Service Parameters": righe({n: x for n, x in param.items() if n != "ServiceDll"}, {"(default)"}) if param else None,
        "Registry Key Modified" + UTC: scritto(k),
        "Error Control": ERRORE.get(v.get("ErrorControl"), None) if isinstance(v.get("ErrorControl"), int) else None,
        "Tag": v.get("Tag") if isinstance(v.get("Tag"), int) else None,
        "File Name": basename_win(percorso),
        "Avvio ritardato": "sì" if v.get("DelayedAutostart") == 1 else None,
        "Comando di recupero": testo(v.get("FailureCommand")),
        "Valore grezzo di Type": tipo if isinstance(tipo, int) else None,
        "Valore grezzo di Start": avvio if isinstance(avvio, int) else None,
    }
    return out


# ------------------------------------------------------------------------------------------ KnownDLLs

def known_dll(h: Hive, cs: str):
    k = h.chiave(rf"{cs}\Control\Session Manager\KnownDLLs")
    if k is None:
        return
    v = h.valori(k)
    d64, d32 = testo(v.get("DllDirectory")), testo(v.get("DllDirectory32"))
    data = scritto(k)
    for nome, x in v.items():
        if nome.lower() in ("dlldirectory", "dlldirectory32", "(default)") or not testo(x):
            continue
        yield {"File Name": testo(x), "DLL Directory": d64, "DLL Directory32": d32, "Registry Key Modified" + UTC: data,
               "Nome del valore": nome}, rf"{cs}\Control\Session Manager\KnownDLLs"


# ------------------------------------------------------------------------------------------ Shim Cache

def interpreta_appcompat(dati: bytes) -> tuple[str, list[dict]]:
    """Da un valore AppCompatCache a (nome del formato, voci); ogni voce ha percorso, modificato (Istante),
    dimensione, eseguito. Solleva ValueError se il formato non è riconosciuto.

    Separata dalla lettura del registro così la prova può usare dati sintetici."""
    if len(dati) < 16:
        raise ValueError("valore AppCompatCache troppo corto")
    magia = struct.unpack_from("<I", dati, 0)[0]
    voci = []
    if magia == 0xBADC0FEE:                       # Windows 7 / Server 2008 R2
        n = struct.unpack_from("<I", dati, 4)[0]
        a64 = dati[0x80 + 4:0x80 + 8] == b"\x00\x00\x00\x00" and n > 0 and dati[0x80:0x82] != b"\x00\x00"
        dim = 48 if a64 else 32
        for i in range(n):
            o = 0x80 + i * dim
            if o + dim > len(dati):
                raise ValueError(f"voce {i} oltre la fine dei dati")
            if a64:
                lung, _mx, _pad, off_percorso, ft, flag_ins, flag_shim = struct.unpack_from("<HHIQQII", dati, o)
            else:
                lung, _mx, off_percorso, ft, flag_ins, flag_shim = struct.unpack_from("<HHIQII", dati, o)
            percorso = dati[off_percorso:off_percorso + lung].decode("utf-16-le", "replace")
            voci.append({"percorso": percorso, "modificato": tempo.da_filetime(ft), "dimensione": None,
                         "eseguito": "True" if flag_ins & 0x2 else "False"})
        return "Windows 7 / 2008 R2 (" + ("64" if a64 else "32") + " bit)", voci
    dim_testa = magia
    if dim_testa in (0x30, 0x34) and dati[dim_testa:dim_testa + 4] == b"10ts":     # Windows 10 / 11
        o = dim_testa
        while o + 12 <= len(dati) and dati[o:o + 4] == b"10ts":
            dim = struct.unpack_from("<I", dati, o + 8)[0]
            corpo = dati[o + 12:o + 12 + dim]
            if len(corpo) < dim:
                raise ValueError(f"voce a offset {o} troncata")
            lung = struct.unpack_from("<H", corpo, 0)[0]
            percorso = corpo[2:2 + lung].decode("utf-16-le", "replace")
            ft = struct.unpack_from("<Q", corpo, 2 + lung)[0]
            voci.append({"percorso": percorso, "modificato": tempo.da_filetime(ft), "dimensione": None, "eseguito": None})
            o += 12 + dim
        return "Windows 10/11 (10ts)", voci
    raise ValueError(f"formato AppCompatCache non supportato (intestazione 0x{magia:08X}): Windows XP/Vista/8/8.1")


def shim_cache(h: Hive, cs: str):
    for nome in ("AppCompatCache",):
        k = h.chiave(rf"{cs}\Control\Session Manager\AppCompatCache")
        if k is None:
            k = h.chiave(rf"{cs}\Control\Session Manager\AppCompatibility")
        if k is None:
            return
        v = h.valori(k)
        dati = v.get("AppCompatCache")
        if not isinstance(dati, (bytes, bytearray)):
            return
        formato, voci = interpreta_appcompat(bytes(dati))
        data_chiave = scritto(k)
        for i, e in enumerate(voci):
            yield {"File Name": basename_win(e["percorso"]), "File Path": e["percorso"], "Key Last Updated" + UTC: e["modificato"],
                   "File Size (Bytes)": e["dimensione"], "Executed Flag": e["eseguito"], "Posizione nella cache": i,
                   "Ultima scrittura della chiave AppCompatCache" + UTC: data_chiave, "Formato della cache": formato}, \
                rf"{cs}\Control\Session Manager\AppCompatCache"


# ------------------------------------------------------------------------------------------ avvio automatico

class Avvio:
    """Raccoglie i punti di avvio automatico di un hive; ogni metodo è un generatore di dizionari per AutoRun Items."""

    def __init__(self, nome_hive: str, h: Hive, sw: Hive | None, utente: str | None = None):
        self.nh, self.h, self.sw, self.utente = nome_hive, h, sw, utente

    def _voce(self, tipo, trigger, percorso=None, comando=None, meta=None, data=None, chiave=None, nome=None, enabled=None,
              arch=None, file=None) -> dict:
        return {"File Name": file if file is not None else basename_win(percorso), "File Path": percorso, "Command": comando,
                "Type": tipo, "Trigger Condition": trigger, "Registry Key Modified" + UTC: data, "Enabled": enabled,
                "Metadata": meta, "Chiave di origine": chiave, "Nome del valore o del gestore": nome, "Hive": self.nh,
                "Utente (NTUSER.DAT)": self.utente, "Architettura": arch}

    # ---- risoluzione di un CLSID nei due rami di Classes (nativo e WOW6432Node)
    def server(self, clsid: str, tutti: bool = False):
        """Il server del CLSID. Per i gestori dove lo strumento di riferimento li riporta entrambi (tutti=True) un risultato per ramo, altrimenti
        uno solo, preferendo WOW6432Node al ramo nativo (come fa lo strumento di riferimento per Shell Service Objects e menu contestuali)."""
        sw = self.sw
        if sw is None:
            return
        for radice, arch in ((r"Classes\WOW6432Node\CLSID", "32 bit"), (r"Classes\CLSID", None)):
            k = sw.chiave(rf"{radice}\{clsid}")
            if k is None:
                continue
            for nome in ("InprocServer32", "InProcServer32", "LocalServer32"):
                sk = sw.chiave(rf"{radice}\{clsid}\{nome}")
                if sk is not None:
                    p = testo(sw.valori(sk).get("(default)"))
                    if p:
                        yield p.strip('"') if p.startswith('"') and p.count('"') == 2 else p, scritto(sk), rf"{radice}\{clsid}\{nome}", arch, testo(sw.valori(k).get("(default)"))
                        if not tutti:
                            return
                        break

    def da_clsid(self, tipo, trigger, clsid, chiave_origine, nome_gestore, data_origine, extra_meta=None, tutti=False):
        for percorso, data_srv, chiave_srv, arch, nome_clsid in self.server(clsid, tutti):
            meta = ""
            if nome_gestore:
                meta += f"Name: {nome_gestore}\n"
            meta += f"CLSID: {clsid}"
            if extra_meta:
                meta += "\n" + extra_meta
            yield self._voce(tipo, trigger, percorso=percorso, meta=meta, data=data_srv, chiave=chiave_origine, nome=nome_gestore, arch=arch), \
                [(self.nh, chiave_srv), (self.nh, chiave_origine)]

    # ---- gruppi
    def run(self, tipo_nome: str, prefissi: list[tuple[str, str | None]]):
        for base, arch in prefissi:
            k = self.h.chiave(base)
            if k is None:
                continue
            data = scritto(k)
            for nome, valore in self.h.valori(k).items():
                if nome == "(default)" and not testo(valore):
                    continue
                cmd = testo(valore)
                if not cmd:
                    continue
                percorso, riga = spezza_comando(cmd)
                yield self._voce(tipo_nome, None, percorso=percorso, comando=riga, meta=f"Name: {nome}", data=data, chiave=base, nome=nome, arch=arch), [(self.nh, base)]

    def clsid_gestori(self, tipo, trigger, basi: list[tuple[str, str | None]], nome_dal_valore=True, extra_valori=False):
        sw = self.sw
        for base, arch in basi:
            for k in sw.sottochiavi(base):
                m = GUID.match(k.name)
                valori = sw.valori(k)
                nome = testo(valori.get("(default)"))
                clsid = m.group(1) if m else (nome if nome and GUID.match(nome) else None)
                if clsid is None:
                    continue
                if m is None:
                    nome_g, clsid_d = k.name, clsid
                else:
                    nome_g, clsid_d = nome, clsid
                extra = None
                if extra_valori:
                    extra = righe({n: x for n, x in valori.items() if n != "(default)"}) or None
                    if extra:
                        extra = extra.strip("\r\n").replace("\r\n", "\n")
                yield from self.da_clsid(tipo, trigger, clsid_d, rf"{base}\{k.name}", nome_g, scritto(k), extra, tutti=tipo.startswith("Credential"))

    def gestori_classes(self, nome_ramo: str, tipo: str, trigger: str):
        """Classes\\<qualsiasi>\\shellex\\<ContextMenuHandlers|PropertySheetHandlers>\\<gestore>."""
        sw = self.sw
        for k in sw.sottochiavi("Classes"):
            if k.name.lower() in ("clsid", "wow6432node", "interface", "typelib", "appid"):
                continue
            sx = next((s for s in sw.sottochiavi(k) if s.name.lower() == "shellex"), None)
            if sx is None:
                continue
            ramo = next((s for s in sw.sottochiavi(sx) if s.name.lower() == nome_ramo.lower()), None)
            if ramo is None:
                continue
            for g in sw.sottochiavi(ramo):
                m = GUID.match(g.name)
                valori = sw.valori(g)
                nome = testo(valori.get("(default)"))
                if m:
                    clsid, nome_g = m.group(1), nome
                elif nome and GUID.match(nome):
                    clsid, nome_g = nome, g.name
                else:
                    continue
                yield from self.da_clsid(tipo, trigger, clsid, rf"Classes\{k.name}\{sx.name}\{ramo.name}\{g.name}", nome_g, scritto(g))

    def protocolli(self):
        sw = self.sw
        for k in sw.sottochiavi(r"Classes\PROTOCOLS\Handler"):
            valori = sw.valori(k)
            clsid = testo(valori.get("CLSID"))
            if not clsid or not GUID.match(clsid):
                continue
            yield from self.da_clsid("Protocol handler", f"{k.name} protocol", clsid, rf"Classes\PROTOCOLS\Handler\{k.name}", None, scritto(k), tutti=True)

    def overlay(self):
        sw = self.sw
        base = r"Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers"
        for k in sw.sottochiavi(base):
            clsid = testo(sw.valori(k).get("(default)"))
            if clsid and GUID.match(clsid):
                yield from self.da_clsid("Shell icon overlay", "Shell open", clsid, rf"{base}\{k.name}", k.name, scritto(k))

    def active_setup(self):
        sw = self.sw
        for base, arch in ((r"Microsoft\Active Setup\Installed Components", None), (r"WOW6432Node\Microsoft\Active Setup\Installed Components", "32 bit")):
            for k in sw.sottochiavi(base):
                v = sw.valori(k)
                stub = testo(v.get("StubPath"))
                meta = righe(v)
                en = v.get("Enabled")
                abilitato = str(en) if en is not None else None
                if stub:
                    percorso, riga = spezza_comando(stub)
                    yield self._voce("Active Setup installed components", "Windows startup", percorso=percorso, comando=riga, meta=meta,
                                     data=scritto(k), chiave=rf"{base}\{k.name}", nome=testo(v.get("(default)")), enabled=abilitato, arch=arch), [(self.nh, rf"{base}\{k.name}")]
                    continue
                m = GUID.match(k.name)
                if m:
                    for percorso, data_srv, chiave_srv, arch_s, _n in self.server(m.group(1)):
                        yield self._voce("Active Setup installed components", "Windows startup", percorso=percorso,
                                         meta=(meta or "") + f"CLSID: {m.group(1)}", data=data_srv, chiave=rf"{base}\{k.name}",
                                         nome=testo(v.get("(default)")), enabled=abilitato, arch=arch_s or arch), [(self.nh, chiave_srv), (self.nh, rf"{base}\{k.name}")]

    def winlogon(self):
        sw = self.sw
        base = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
        k = sw.chiave(base)
        if k is None:
            return
        v = sw.valori(k)
        for nome, tipo in (("Userinit", "Userinit"), ("Shell", "Winlogon Shell")):
            x = testo(v.get(nome))
            if not x:
                continue
            for elemento in [e.strip() for e in x.split(",") if e.strip()]:
                percorso, riga = spezza_comando(elemento)
                yield self._voce(tipo, "Windows startup", percorso=percorso, comando=None, meta=None, data=scritto(k), chiave=base, nome=nome), [(self.nh, base)]

    def appinit(self, base: str, arch=None):
        h = self.h
        k = h.chiave(base)
        if k is None:
            return
        v = h.valori(k)
        x = testo(v.get("AppInit_DLLs"))
        if not x:
            return
        carica = v.get("LoadAppInit_DLLs")
        for elemento in [e for e in re.split(r"[,\s]+", x) if e]:
            yield self._voce("AppInit_DLLs", "Windows application launch", percorso=elemento,
                             meta=f"LoadAppInit_DLLs: {carica}" if carica is not None else None, data=scritto(k), chiave=base,
                             nome="AppInit_DLLs", enabled=str(carica) if carica is not None else None, arch=arch), [(self.nh, base)]

    def driver32(self):
        sw = self.sw
        for base, arch in ((r"Microsoft\Windows NT\CurrentVersion\Drivers32", None), (r"WOW6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "32 bit")):
            k = sw.chiave(base)
            if k is None:
                continue
            for nome, x in sw.valori(k).items():
                x = testo(x)
                if not x or nome == "(default)":
                    continue
                yield self._voce("Driver", "Driver launch", percorso=x, meta=f"Name: {nome}", data=scritto(k), chiave=base, nome=nome, arch=arch), [(self.nh, base)]

    # SYSTEM
    def monitor_stampa(self, cs: str):
        h = self.h
        base = rf"{cs}\Control\Print\Monitors"
        for k in h.sottochiavi(base):
            x = testo(h.valori(k).get("Driver"))
            if x:
                yield self._voce("Driver", "Driver launch", percorso=x, meta=f"Name: {k.name}", data=scritto(k), chiave=rf"{base}\{k.name}", nome=k.name), [(self.nh, rf"{base}\{k.name}")]

    def boot_execute(self, cs: str):
        h = self.h
        base = rf"{cs}\Control\Session Manager"
        k = h.chiave(base)
        if k is None:
            return
        v = h.valori(k)
        for nome in ("BootExecute", "SetupExecute", "PlatformExecute"):
            x = v.get(nome)
            elementi = [e for e in (x if isinstance(x, list) else [x]) if isinstance(e, str) and e.strip()]
            if elementi:
                yield self._voce("BootExecute" if nome == "BootExecute" else nome, None, meta=" ; ".join(elementi) if len(elementi) > 1 else elementi[0],
                                 data=scritto(k), chiave=base, nome=nome), [(self.nh, base)]

    def winsock(self, cs: str):
        h = self.h
        base = rf"{cs}\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries"
        for k in h.sottochiavi(base):
            v = h.valori(k)
            percorso = testo(v.get("LibraryPath"))
            if not percorso:
                continue
            prov = v.get("ProviderId")
            meta = []
            for n in ("DisplayString", "ProviderId", "StoresServiceClassInfo", "SupportedNameSpace", "Version"):
                x = v.get(n)
                if isinstance(x, (bytes, bytearray)):
                    x = "-".join(f"{b:02X}" for b in x)
                if x is not None:
                    meta.append(f"{n}: {x}")
            en = v.get("Enabled")
            yield self._voce("Winsock provider", "TCP/IP packet transfer", percorso=percorso, meta="\r\n".join(meta), data=scritto(k),
                             chiave=rf"{base}\{k.name}", nome=testo(v.get("DisplayString")), enabled=str(en) if en is not None else None), [(self.nh, rf"{base}\{k.name}")]


def raccogli_software(a: Avvio):
    CV = r"Microsoft\Windows\CurrentVersion"
    yield from a.run("Run", [(rf"{CV}\Run", None), (rf"WOW6432Node\{CV}\Run", "32 bit")])
    yield from a.run("RunOnce", [(rf"{CV}\RunOnce", None), (rf"WOW6432Node\{CV}\RunOnce", "32 bit")])
    yield from a.appinit(r"Microsoft\Windows NT\CurrentVersion\Windows")
    yield from a.appinit(r"WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "32 bit")
    yield from a.winlogon()
    yield from a.driver32()
    yield from a.clsid_gestori("Shell Service Objects", "Windows startup", [(rf"{CV}\Explorer\ShellServiceObjects", None),
                                                                               (rf"WOW6432Node\{CV}\Explorer\ShellServiceObjects", "32 bit")])
    yield from a.clsid_gestori("Credential providers", "Windows login authentication", [(rf"{CV}\Authentication\Credential Providers", None)])
    yield from a.clsid_gestori("Credential provider filters", "Windows login authentication", [(rf"{CV}\Authentication\Credential Provider Filters", None)])
    yield from a.clsid_gestori("Browser Helper Object", "iexplorer.exe/explorer.exe launch",
                               [(rf"{CV}\Explorer\Browser Helper Objects", None), (rf"WOW6432Node\{CV}\Explorer\Browser Helper Objects", "32 bit")],
                               extra_valori=True)
    yield from a.gestori_classes("ContextMenuHandlers", "Context menu handler", "Right mouse click option select")
    yield from a.gestori_classes("PropertySheetHandlers", "Property menu handler", "Property menu launch")
    yield from a.overlay()
    yield from a.protocolli()
    yield from a.active_setup()


def raccogli_system(a: Avvio, cs: str):
    yield from a.boot_execute(cs)
    yield from a.winsock(cs)
    yield from a.monitor_stampa(cs)


def raccogli_ntuser(a: Avvio):
    CV = r"Software\Microsoft\Windows\CurrentVersion"
    yield from a.run("Run", [(rf"{CV}\Run", None), (rf"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "32 bit")])
    yield from a.run("RunOnce", [(rf"{CV}\RunOnce", None), (rf"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "32 bit")])
    yield from a.appinit(r"Software\Microsoft\Windows NT\CurrentVersion\Windows")


# ------------------------------------------------------------------------------------------ elaborazione

def nome_hive(p: Path) -> str | None:
    n = p.name.upper()
    if n.endswith((".LOG1", ".LOG2")):
        return None
    return {"SYSTEM": "SYSTEM", "SOFTWARE": "SOFTWARE", "NTUSER.DAT": "NTUSER"}.get(n)


def elabora(caso, es, file, args):
    t_srv = caso.definisci_tipo("System Services", "Operating System", CAMPI_SERVIZI, parser="registro-persistenza",
                                descrizione="Servizi e driver registrati (ControlSet\\Services)")
    t_ar = caso.definisci_tipo("AutoRun Items", "Operating System", CAMPI_AUTORUN, parser="registro-persistenza",
                               descrizione="Punti di avvio automatico nel registro")
    t_st = caso.definisci_tipo("Startup Items", "Operating System", CAMPI_STARTUP, parser="registro-persistenza",
                               descrizione="Voci Run/RunOnce di macchina e utenti")
    t_kd = caso.definisci_tipo("Known DLLs", "Operating System", CAMPI_KNOWNDLL, parser="registro-persistenza",
                               descrizione="Librerie caricate sempre da System32")
    t_sc = caso.definisci_tipo("Shim Cache", "Operating System", CAMPI_SHIM, parser="registro-persistenza",
                               descrizione="AppCompatCache: eseguibili esaminati da Windows")

    note = []

    def scrivi(tipo, valori, posizioni, sorgenti):
        posizioni = [(n, c) for n, c in posizioni if n in sorgenti]
        primo = posizioni[0]
        altre = [casodb.Posizione(sorgenti[n], "chiave_registro", c) for n, c in posizioni[1:]]
        es.hit(tipo, valori, sorgenti[primo[0]], posizione="chiave_registro", valore_posizione=primo[1], altre_posizioni=altre)

    sw_path = next((p for p in file if nome_hive(p) == "SOFTWARE"), None)
    sy_path = next((p for p in file if nome_hive(p) == "SYSTEM"), None)
    with ExitStack() as pila:
        sw = sy = None
        sid_sw = sid_sy = None
        for p, ruolo in ((sw_path, "SOFTWARE"), (sy_path, "SYSTEM")):
            if p is None:
                continue
            es.conta_ingresso()
            sid = caso.sorgente_da_file(p)
            try:
                h = pila.enter_context(Hive(p))
            except Exception as e:
                es.errore("hive illeggibile", sorgente_id=sid, dove=p.name, eccezione=e)
                continue
            note.append(f"{ruolo}: {h.esito_log}")
            if h.esito_log.applicati or h.esito_log.sporco:
                es.avviso(f"registri di transazione di {ruolo}: {h.esito_log}", sorgente_id=sid, dove=p.name)
            if ruolo == "SOFTWARE":
                sw, sid_sw = h, sid
            else:
                sy, sid_sy = h, sid
        # ---- SYSTEM
        if sy is not None:
            cs = sy.control_set()
            for k in sy.sottochiavi(rf"{cs}\Services"):
                try:
                    v = servizio(sy, k)
                    if v:
                        es.hit(t_srv, v, sid_sy, posizione="chiave_registro", valore_posizione=rf"{cs}\Services\{k.name}")
                except Exception as e:
                    es.errore("servizio illeggibile", sorgente_id=sid_sy, dove=rf"{cs}\Services\{k.name}", eccezione=e)
            try:
                for v, chiave in known_dll(sy, cs):
                    es.hit(t_kd, v, sid_sy, posizione="chiave_registro", valore_posizione=chiave)
            except Exception as e:
                es.errore("KnownDLLs illeggibili", sorgente_id=sid_sy, dove="KnownDLLs", eccezione=e)
            try:
                for v, chiave in shim_cache(sy, cs):
                    es.hit(t_sc, v, sid_sy, posizione="chiave_registro", valore_posizione=chiave)
            except Exception as e:
                es.errore("Shim Cache illeggibile", sorgente_id=sid_sy, dove="AppCompatCache", eccezione=e)
            a = Avvio("SYSTEM", sy, sw)
            try:
                for v, pos in raccogli_system(a, cs):
                    scrivi(t_ar, v, pos, {"SYSTEM": sid_sy, "SOFTWARE": sid_sw})
            except Exception as e:
                es.errore("punti di avvio di SYSTEM illeggibili", sorgente_id=sid_sy, dove="Session Manager/WinSock2/Print", eccezione=e)
        # ---- SOFTWARE
        if sw is not None:
            a = Avvio("SOFTWARE", sw, sw)
            sorg = {"SOFTWARE": sid_sw}
            try:
                for v, pos in raccogli_software(a):
                    scrivi(t_ar, v, pos, sorg)
                    if v["Type"] in ("Run", "RunOnce"):
                        scrivi(t_st, _startup(v, "SOFTWARE", None), [pos[0]], sorg)
            except Exception as e:
                es.errore("punti di avvio di SOFTWARE illeggibili", sorgente_id=sid_sw, dove="SOFTWARE", eccezione=e)
        # ---- NTUSER.DAT
        for p in file:
            if nome_hive(p) != "NTUSER":
                continue
            es.conta_ingresso()
            sid = caso.sorgente_da_file(p)
            minuscole = [x.lower() for x in p.parts]
            utente = p.parts[-2]
            try:
                with Hive(p) as h:
                    if h.esito_log.applicati or h.esito_log.sporco:
                        es.avviso(f"registri di transazione di {p.name} ({utente}): {h.esito_log}", sorgente_id=sid, dove=utente)
                    a = Avvio("NTUSER.DAT", h, sw, utente)
                    for v, pos in raccogli_ntuser(a):
                        scrivi(t_ar, v, pos, {"NTUSER.DAT": sid})
            except Exception as e:
                es.errore("NTUSER.DAT illeggibile", sorgente_id=sid, dove=f"{utente}/{p.name}", eccezione=e)
        es.nota = "; ".join(note)


def _startup(v: dict, hive: str, utente: str | None) -> dict:
    return {"Program Name": v["Nome del valore o del gestore"], "Path": v["Command"], "Last Modified" + UTC: v["Registry Key Modified" + UTC],
            "Type": v["Type"], "Eseguibile": v["File Path"], "Chiave di origine": v["Chiave di origine"], "Hive": hive, "Utente": utente}


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
