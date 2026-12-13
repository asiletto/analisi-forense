# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Parser dei programmi installati e delle associazioni di file nel registro.

    uv run registro_programmi.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge SOFTWARE (Windows/System32/config), gli NTUSER.DAT (programmi installati per utente) e gli
UsrClass.dat (associazioni per utente e pacchetti dell'utente). Applica i registri di transazione solo
quando contengono voci più recenti dell'hive (vedi `lib/registro.py`).

Tipi prodotti (nomi dello strumento di riferimento):
  "Installed Programs"            (gruppo "Application Usage") programmi con voce Uninstall e pacchetti
                                  Appx/MSIX di editori non Microsoft
  "Installed Microsoft Programs"  (gruppo "Application Usage") gli stessi, quando l'editore è Microsoft
  "File Associations"             (gruppo "Operating System") ogni comando `Classes\\<ProgID>\\shell\\<verbo>\\command`

Differenze note rispetto allo strumento di riferimento (dettagli in references/registro-sistema.md):
  - "Install Size (Bytes)": EstimatedSize è in KIBIBYTE; lo strumento di riferimento scrive il numero così com'è nel campo "Bytes";
    qui è moltiplicato per 1024 (il valore grezzo sta in "Dimensione stimata (KiB, grezza)").
  - hash MD5, firma Authenticode ed emittente dell'eseguibile non sono calcolati (servirebbe leggere il
    file dall'immagine): i campi esistono ma restano vuoti.
  - pacchetti Appx: Lo strumento di riferimento ne riporta un sottoinsieme senza regola ricostruibile (73 su 230 nel caso di
    prova) e per alcuni legge il nome visualizzato dal manifest; qui ogni pacchetto di PackageRepository è
    un hit, esclusi i pacchetti di sole risorse (`_neutral_split.…`), con il nome ricavato dal nome completo.
  - installazioni per utente (NTUSER.DAT) incluse; lo strumento di riferimento non le riporta.
Date in ora locale nella fonte: nessuna (InstallDate è una data senza ora, trattata come mezzanotte UTC).
"""
import re
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
import casodb                 # noqa: E402
from casodb import Campo      # noqa: E402
from registro import Hive, scritto, testo, basename_win, spezza_comando   # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

CAMPI_PROG = [
    Campo("Application Name", "testo", ruolo="programma"),
    Campo("Company", "testo"),
    Campo("Created Date", "data", ruolo="data_creazione", descrizione="InstallDate (solo giorno) della chiave Uninstall"),
    Campo("Key Last Updated" + UTC, "data", ruolo="data_modifica", in_impronta=False),
    Campo("Install Size (Bytes)", "intero", ruolo="dimensione", descrizione="EstimatedSize × 1024 (nel registro è in KiB; lo strumento di riferimento non converte)"),
    Campo("Version", "testo"),
    Campo("Potential Location", "testo", ruolo="percorso"),
    Campo("Has Embedded Signature", "testo", descrizione="non calcolato"),
    Campo("MD5 Hash", "testo", ruolo="hash", descrizione="non calcolato"),
    Campo("Authenticode PE Image Hash", "testo", ruolo="hash", descrizione="non calcolato"),
    Campo("Issuer", "testo", descrizione="non calcolato"),
    Campo("Signature", "testo", descrizione="non calcolato"),
    Campo("Digest Algorithm", "testo", descrizione="non calcolato"),
    Campo("Encryption Algorithm", "testo", descrizione="non calcolato"),
    Campo("Not Before" + UTC, "data", descrizione="non calcolato"),
    Campo("Not After" + UTC, "data", descrizione="non calcolato"),
    # nostri
    Campo("Origine", "testo", descrizione="Uninstall (macchina), Uninstall (utente) o Appx/MSIX"),
    Campo("Nome della chiave", "testo", descrizione="nome della sottochiave Uninstall o nome completo del pacchetto"),
    Campo("Architettura", "testo", descrizione="64 bit, 32 bit (WOW6432Node) oppure l'architettura del pacchetto"),
    Campo("Comando di disinstallazione", "testo", ruolo="comando"),
    Campo("Icona del programma", "testo", ruolo="percorso", descrizione="DisplayIcon senza indice"),
    Campo("Origine dell'installazione", "testo", ruolo="percorso", descrizione="InstallSource: da dove è stato lanciato l'installatore"),
    Campo("Utente (NTUSER.DAT)", "testo", ruolo="utente"),
    Campo("Dimensione stimata (KiB, grezza)", "intero"),
    Campo("Componente di sistema", "testo", descrizione="SystemComponent = 1: nascosto in 'Programmi e funzionalità'"),
]

CAMPI_ASSOC = [
    Campo("File Name", "testo", ruolo="nome_file"),
    Campo("File Path", "testo", ruolo="percorso"),
    Campo("Command", "testo", ruolo="comando"),
    Campo("File Type", "testo", descrizione="ProgID (nome della chiave sotto Classes)"),
    Campo("Registry Key Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False,
          descrizione="ultima scrittura della chiave `command`"),
    Campo("Has Embedded Signature", "testo", descrizione="non calcolato"),
    Campo("MD5 Hash", "testo", ruolo="hash", descrizione="non calcolato"),
    Campo("Authenticode PE Image Hash", "testo", ruolo="hash", descrizione="non calcolato"),
    Campo("Issuer", "testo", descrizione="non calcolato"),
    Campo("Signature", "testo", descrizione="non calcolato"),
    # nostri
    Campo("Verbo", "testo", descrizione="open, edit, print, runas…"),
    Campo("Descrizione del tipo", "testo", descrizione="valore predefinito del ProgID (nome leggibile)"),
    Campo("Estensioni associate", "elenco", descrizione="estensioni (.txt…) il cui valore predefinito è questo ProgID"),
    Campo("Ambito", "testo", descrizione="Macchina (SOFTWARE) o Utente (UsrClass.dat)"),
    Campo("Utente (UsrClass.dat)", "testo", ruolo="utente"),
]


def data_install(s) -> "tempo.Istante | None":
    s = testo(s)
    if s and re.fullmatch(r"\d{8}", s):
        return tempo.da_iso(f"{s[:4]}-{s[4:6]}-{s[6:8]}T00:00:00Z")
    return None


def percorso_senza_indice(icona: str | None) -> str | None:
    if not icona:
        return None
    p = icona.strip().strip('"')
    p = re.sub(r",\s*-?\d+$", "", p)
    return p.strip('"') or None


def da_uninstall(h: Hive, k, origine: str, architettura: str, utente: str | None):
    """Un hit di 'Installed Programs' da una chiave Uninstall, o None se non ha nome visualizzato."""
    v = h.valori(k)
    nome = testo(v.get("DisplayName"))
    if not nome:
        return None
    editore = testo(v.get("Publisher"))
    luogo = testo(v.get("InstallLocation"))
    icona = percorso_senza_indice(testo(v.get("DisplayIcon")))
    if luogo:
        luogo = luogo.rstrip("\\") or luogo
    elif icona and "\\" in icona and "." in basename_win(icona):
        luogo = icona.rsplit("\\", 1)[0]
    else:
        eseguibile, _ = spezza_comando(testo(v.get("UninstallString")))
        if eseguibile and "\\" in eseguibile and not eseguibile.lower().startswith("msiexec"):
            luogo = eseguibile.rsplit("\\", 1)[0]
    kib = v.get("EstimatedSize")
    versione = testo(v.get("DisplayVersion")) or (testo(v.get("Version")) if isinstance(v.get("Version"), str) else None)
    return {
        "Application Name": nome, "Company": editore, "Created Date": data_install(v.get("InstallDate")),
        "Key Last Updated" + UTC: scritto(k), "Install Size (Bytes)": kib * 1024 if isinstance(kib, int) and kib else None,
        "Dimensione stimata (KiB, grezza)": kib if isinstance(kib, int) and kib else None,
        "Version": versione, "Potential Location": luogo, "Origine": origine, "Nome della chiave": k.name,
        "Architettura": architettura, "Comando di disinstallazione": testo(v.get("UninstallString")),
        "Icona del programma": icona, "Origine dell'installazione": testo(v.get("InstallSource")),
        "Utente (NTUSER.DAT)": utente,
        "Componente di sistema": "sì" if v.get("SystemComponent") == 1 else None,
    }


def da_pacchetto(nome_completo: str, percorso: str | None, k) -> dict | None:
    """Un hit da una chiave di PackageRepository\\Packages, o None se è un pacchetto di sole risorse."""
    parti = nome_completo.split("_")
    if len(parti) < 5:
        return None
    nome, versione, arch, risorsa = parti[0], parti[1], parti[2], parti[3]
    if risorsa.startswith("split."):
        return None
    azienda, _, resto = nome.partition(".")
    return {
        "Application Name": resto or nome, "Company": azienda if resto else None, "Version": versione,
        "Potential Location": percorso, "Key Last Updated" + UTC: scritto(k), "Origine": "Appx/MSIX",
        "Nome della chiave": nome_completo, "Architettura": arch,
    }


def comando_a_file(comando: str) -> tuple[str | None, str | None]:
    """(nome file, percorso) dal comando di un verbo; per rundll32 e simili aggiunge la DLL come fa lo strumento di riferimento."""
    eseguibile, _ = spezza_comando(comando)
    if not eseguibile:
        return None, None
    nome = basename_win(eseguibile)
    if nome and nome.lower() == "rundll32.exe":
        resto = comando.strip()
        resto = resto[resto.lower().find("rundll32") + 8:]
        resto = re.sub(r"^(\.exe)?\"?\s*", "", resto, count=1, flags=re.I)
        m = re.match(r'"?([^",\s]+)"?', resto)
        if m:
            dll = m.group(1)
            return f"{nome}, {basename_win(dll)}", f"{eseguibile}, {dll}"
    return nome, eseguibile


def associazioni(h: Hive, radice: str):
    """Genera (valori, percorso della chiave) per ogni `<radice>\\<ProgID>\\shell\\<verbo>\\command`."""
    classi = h.sottochiavi(radice)
    estensioni: dict[str, list[str]] = {}
    for k in classi:
        if k.name.startswith("."):
            progid = testo(h.valori(k).get("(default)"))
            if progid:
                estensioni.setdefault(progid.lower(), []).append(k.name.lower())
    for k in classi:
        if k.name.startswith(".") or k.name.lower() in ("clsid", "wow6432node", "interface", "typelib", "appid", "protocols", "local settings"):
            continue
        shell = next((s for s in h.sottochiavi(k) if s.name.lower() == "shell"), None)
        if shell is None:
            continue
        descr = testo(h.valori(k).get("(default)"))
        for verbo in h.sottochiavi(shell):
            cmd = next((s for s in h.sottochiavi(verbo) if s.name.lower() == "command"), None)
            if cmd is None:
                continue
            comando = testo(h.valori(cmd).get("(default)"))
            if not comando:
                continue
            nome, percorso = comando_a_file(comando)
            yield {"File Name": nome, "File Path": percorso, "Command": comando, "File Type": k.name,
                   "Registry Key Modified" + UTC: scritto(cmd), "Verbo": verbo.name, "Descrizione del tipo": descr,
                   "Estensioni associate": sorted(estensioni.get(k.name.lower(), [])) or None}, \
                f"{(radice + chr(92)) if radice else ''}{k.name}\\{shell.name}\\{verbo.name}\\{cmd.name}"


def elabora(caso, es, file, args):
    t_prog = caso.definisci_tipo("Installed Programs", "Application Usage", CAMPI_PROG, parser="registro-programmi",
                                 descrizione="Programmi con voce Uninstall e pacchetti Appx di editori non Microsoft")
    t_ms = caso.definisci_tipo("Installed Microsoft Programs", "Application Usage", CAMPI_PROG, parser="registro-programmi",
                               descrizione="Programmi e pacchetti Appx di Microsoft")
    t_as = caso.definisci_tipo("File Associations", "Operating System", CAMPI_ASSOC, parser="registro-programmi",
                               descrizione="Comandi dei verbi di Classes\\<ProgID>\\shell")

    def tipo_per(valori):
        az = (valori.get("Company") or "").lower()
        return t_ms if az.startswith("microsoft") else t_prog

    def apri(p, es_, sid):
        h = Hive(p)
        h.__enter__()
        if h.esito_log.applicati or h.esito_log.sporco:
            es_.avviso(f"registri di transazione di {p.name}: {h.esito_log}", sorgente_id=sid, dove=p.name)
        return h

    note = []
    for p in file:
        nome = p.name.upper()
        if nome.endswith((".LOG1", ".LOG2")):
            continue
        es.conta_ingresso()
        sid = caso.sorgente_da_file(p)
        try:
            h = apri(p, es, sid)
        except Exception as e:
            es.errore("hive illeggibile", sorgente_id=sid, dove=p.name, eccezione=e)
            continue
        try:
            note.append(f"{p.name}: {h.esito_log}")
            minuscole = [x.lower() for x in p.parts]
            utente = p.parts[minuscole.index("users") + 1] if "users" in minuscole[:-1] else None
            if nome == "SOFTWARE":
                for base, arch in ((r"Microsoft\Windows\CurrentVersion\Uninstall", "64 bit"),
                                   (r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "32 bit (WOW6432Node)")):
                    for k in h.sottochiavi(base):
                        try:
                            v = da_uninstall(h, k, "Uninstall (macchina)", arch, None)
                            if v:
                                es.hit(tipo_per(v), v, sid, posizione="chiave_registro", valore_posizione=f"{base}\\{k.name}")
                        except Exception as e:
                            es.errore("chiave Uninstall illeggibile", sorgente_id=sid, dove=f"{base}\\{k.name}", eccezione=e)
                pacchetti = r"Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages"
                for k in h.sottochiavi(pacchetti):
                    try:
                        v = da_pacchetto(k.name, testo(h.valori(k).get("Path")), k)
                        if v:
                            es.hit(tipo_per(v), v, sid, posizione="chiave_registro", valore_posizione=f"{pacchetti}\\{k.name}")
                    except Exception as e:
                        es.errore("pacchetto illeggibile", sorgente_id=sid, dove=f"{pacchetti}\\{k.name}", eccezione=e)
                try:
                    for v, chiave in associazioni(h, "Classes"):
                        v["Ambito"] = "Macchina"
                        es.hit(t_as, v, sid, posizione="chiave_registro", valore_posizione=chiave)
                except Exception as e:
                    es.errore("associazioni di file illeggibili", sorgente_id=sid, dove="Classes", eccezione=e)
            elif nome == "NTUSER.DAT":
                for base, arch in ((r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "64 bit"),
                                   (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "32 bit (WOW6432Node)")):
                    for k in h.sottochiavi(base):
                        try:
                            v = da_uninstall(h, k, "Uninstall (utente)", arch, utente)
                            if v:
                                es.hit(tipo_per(v), v, sid, posizione="chiave_registro", valore_posizione=f"{base}\\{k.name}")
                        except Exception as e:
                            es.errore("chiave Uninstall illeggibile", sorgente_id=sid, dove=f"{base}\\{k.name}", eccezione=e)
            elif nome == "USRCLASS.DAT":
                try:
                    for v, chiave in associazioni(h, ""):
                        v["Ambito"] = "Utente"
                        v["Utente (UsrClass.dat)"] = utente
                        es.hit(t_as, v, sid, posizione="chiave_registro", valore_posizione=chiave)
                except Exception as e:
                    es.errore("associazioni di file illeggibili", sorgente_id=sid, dove=p.name, eccezione=e)
        finally:
            h.__exit__(None, None, None)
    es.nota = "; ".join(note)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
