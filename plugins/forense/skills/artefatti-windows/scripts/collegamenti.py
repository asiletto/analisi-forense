# /// script
# requires-python = ">=3.11"
# dependencies = ["olefile>=0.46"]
# ///
"""Parser dei collegamenti di Windows: file .lnk, jump list, cartelle di avvio.

    uv run collegamenti.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Legge (modelli in parser.toml):
  - **/*.lnk                                            collegamenti
  - Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*.automaticDestinations-ms
  - Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*.customDestinations-ms

Tipi prodotti (nomi dello strumento di riferimento):
  "LNK Files"      un hit per file .lnk.
  "Jump Lists"     AutomaticDestinations: un hit per voce del flusso DestList (ordine, contatore, ultimo
                   accesso, nome macchina, percorso) con i dati del .lnk incorporato (flusso col numero
                   della voce in esadecimale); CustomDestinations: un hit per .lnk incorporato.
  "Startup Items"  per la sola parte delle cartelle di avvio (Start Menu/Programs/Startup di ogni
                   utente e di ProgramData): ogni file della cartella, preso dall'elenco del file system
                   già nel database del caso (anche quelli che non si estraggono, come desktop.ini);
                   per i .lnk il campo Path è la riga di comando del collegamento. Le chiavi Run/RunOnce
                   del registro sono di un altro parser, che produce lo stesso tipo.

Il formato .lnk è letto con codice proprio (solo libreria standard): intestazione, elementi della shell,
LinkInfo (volume, percorso locale e di rete), stringhe, blocchi extra (tracker, variabili d'ambiente,
cartelle note). Il contenitore OLE delle AutomaticDestinations è letto con `olefile` (puro Python).

Date in ora locale nella fonte: nessuna (FILETIME UTC nei .lnk e nel DestList). Le date del file .lnk
stesso (Created/Last Modified/Accessed) vengono dal file system, tabella `sorgente`, e hanno la precisione
del secondo (lo strumento di riferimento arriva al millisecondo); la data di ultimo accesso del DestList lo strumento di riferimento la mostra al
secondo, noi teniamo i 100 ns.

Limiti:
  - "Linked Path" è, come nello strumento di riferimento, il percorso della sezione LinkInfo (locale, poi di rete) e, se manca
    LinkInfo, quello del blocco delle variabili d'ambiente (EnvironmentVariableDataBlock: verificato sui
    dati dello strumento di riferimento, 193 collegamenti di sistema su 312). I campi nostri distinguono l'origine: "Percorso di
    rete", "Percorso del bersaglio (variabile d'ambiente)" e "Percorso dagli elementi shell" (ricostruito
    dagli elementi della shell, col nome lungo se presente; i collegamenti a oggetti della shell hanno solo un GUID).
  - Il carving di .lnk (copie shadow, non allocato) non è replicato. Le copie shadow non sono aperte.
  - Il nome dell'applicazione di una jump list (Potential App Name) viene da una tabella parziale di AppID
    noti (APPID_NOTI): per gli altri il campo resta vuoto. Le categorie delle CustomDestinations non sono decodificate:
    i .lnk si trovano per firma e finiscono al .lnk successivo o al fondo del file.
  - I flussi dei .lnk incorporati che non hanno voce nel DestList producono un hit senza i campi del DestList.
"""
import re
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402
import tipi_comuni            # noqa: E402

import olefile                # noqa: E402

VERSIONE = "1.0"
UTC = " Date/Time - UTC (yyyy-mm-dd)"

# AppID noti (parziale: solo identificativi di cui il nome è documentato pubblicamente)
APPID_NOTI = {
    "1b4dd67f29cb1962": "Windows Explorer",
    "5f7b5f1e01b83767": "Quick Access",
    "f01b4d95cf55d32a": "Windows Explorer (Windows 8.1/10)",
    "7e4dca80246863e3": "Control Panel",
    "9b9cdc69c1c24e2b": "Notepad (64 bit)",
    "5d696d521de238c3": "Google Chrome",
    "ccba5a5986c77e43": "Microsoft Edge",
    "590aee7bdd69b59b": "Windows PowerShell",
    "12dc1ea8e34b5a6": "Microsoft Paint",
    "1bc392b8e104a00e": "Remote Desktop",
    "d7528034b5bd6f28": "Windows Store",
    "ae6df75df512bd06": "Groove Music",
    "a52b0784bd667468": "Microsoft Photos",
}

TIPI_UNITA = {0: "DRIVE_UNKNOWN", 1: "DRIVE_NO_ROOT_DIR", 2: "DRIVE_REMOVABLE", 3: "DRIVE_FIXED",
              4: "DRIVE_REMOTE", 5: "DRIVE_CDROM", 6: "DRIVE_RAMDISK"}
COMANDI_FINESTRA = {1: "SW_SHOWNORMAL", 3: "SW_SHOWMAXIMIZED", 7: "SW_SHOWMINNOACTIVE"}
ATTRIBUTI = [(0x1, "READONLY"), (0x2, "HIDDEN"), (0x4, "SYSTEM"), (0x10, "DIRECTORY"), (0x20, "ARCHIVE"),
             (0x40, "DEVICE"), (0x80, "NORMAL"), (0x100, "TEMPORARY"), (0x200, "SPARSE_FILE"),
             (0x400, "REPARSE_POINT"), (0x800, "COMPRESSED"), (0x1000, "OFFLINE"),
             (0x2000, "NOT_CONTENT_INDEXED"), (0x4000, "ENCRYPTED")]
FIRMA_LNK = bytes.fromhex("4c0000000114020000000000c000000000000046")
GUID_NOTI = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "Questo PC",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Cartella utente",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Rete",
    "645ff040-5081-101b-9f08-00aa002f954e": "Cestino",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "Documenti",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Raccolte",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Pannello di controllo",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Pannello di controllo (tutte le voci)",
    "679f85cb-0220-4080-b29b-5540cc05aab6": "Accesso rapido",
    "4336a54d-038b-4685-ab02-99bb52d3fb8b": "Cartella pubblica",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "Risorse di rete",
}

CAMPI_LNK = [
    Campo("Linked Path", "testo", ruolo="percorso", descrizione="percorso del bersaglio dalla sezione LinkInfo (locale o di rete)"),
    Campo("Created" + UTC, "data", ruolo="data_creazione", in_impronta=False, descrizione="creazione del file .lnk sul file system"),
    Campo("Last Modified" + UTC, "data", ruolo="data_modifica", in_impronta=False, descrizione="modifica del file .lnk sul file system"),
    Campo("Accessed" + UTC, "data", ruolo="data_accesso", in_impronta=False, descrizione="accesso al file .lnk sul file system"),
    Campo("Target File Created" + UTC, "data", ruolo="data_creazione", descrizione="creazione del bersaglio registrata nel collegamento"),
    Campo("Target File Last Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Target File Last Accessed" + UTC, "data", ruolo="data_accesso"),
    Campo("Arguments", "testo", ruolo="comando"),
    Campo("Target Attributes", "testo"),
    Campo("Drive Type", "testo"),
    Campo("Volume Serial Number", "testo", ruolo="seriale"),
    Campo("Volume Name", "testo", ruolo="volume"),
    Campo("Show Command", "testo"),
    Campo("Net Bios Name", "testo", ruolo="host", descrizione="nome della macchina (MachineID del tracker)"),
    Campo("MAC Address", "testo", ruolo="mac", descrizione="nodo dell'UUID v1 del Droid File ID del tracker"),
    Campo("Target File Size (Bytes)", "intero", ruolo="dimensione"),
    # campi nostri
    Campo("Percorso di rete", "testo", ruolo="percorso", descrizione="nome di rete + suffisso (CommonNetworkRelativeLink)"),
    Campo("Percorso dagli elementi shell", "testo", ruolo="percorso", descrizione="percorso ricostruito dagli elementi della shell"),
    Campo("Percorso del bersaglio (variabile d'ambiente)", "testo", ruolo="percorso"),
    Campo("Percorso relativo", "testo", ruolo="percorso"),
    Campo("Cartella di lavoro", "testo", ruolo="percorso"),
    Campo("Descrizione", "testo", ruolo="testo", descrizione="NAME_STRING del collegamento"),
    Campo("Percorso dell'icona", "testo"),
    Campo("Tasto di scelta rapida", "testo"),
    Campo("Flag del collegamento", "testo", descrizione="LinkFlags in esadecimale"),
    Campo("Droid Volume ID", "testo", ruolo="dispositivo", descrizione="GUID del volume (tracker)"),
    Campo("Droid File ID", "testo", ruolo="dispositivo", descrizione="GUID dell'oggetto (tracker)"),
    Campo("Birth Droid Volume ID", "testo", ruolo="dispositivo"),
    Campo("Birth Droid File ID", "testo", ruolo="dispositivo"),
    Campo("Droid File ID - data UUID - UTC", "data", ruolo="data_creazione",
          descrizione="istante contenuto nell'UUID v1 del Droid File ID (creazione dell'identificativo)"),
]

CAMPI_JUMP = [
    Campo("App ID", "testo", ruolo="dispositivo"),
    Campo("Potential App Name", "testo", ruolo="programma"),
    Campo("Linked Path", "testo", ruolo="percorso"),
    Campo("Arguments", "testo", ruolo="comando"),
    Campo("Volume Name", "testo", ruolo="volume"),
    Campo("Volume Serial Number", "testo", ruolo="seriale"),
    Campo("Target File Created" + UTC, "data", ruolo="data_creazione"),
    Campo("Target File Last Modified" + UTC, "data", ruolo="data_modifica"),
    Campo("Target File Last Accessed" + UTC, "data", ruolo="data_accesso"),
    Campo("Jump List Type", "testo"),
    Campo("Drive Type", "testo"),
    Campo("Target NetBIOS Name", "testo", ruolo="host"),
    Campo("Target MAC Address", "testo", ruolo="mac"),
    Campo("Target File Size (Bytes)", "intero", ruolo="dimensione"),
    Campo("Last Access" + UTC, "data", ruolo="data_accesso", descrizione="ultimo uso (DestList: FILETIME della voce)"),
    Campo("Entry ID", "intero", descrizione="numero della voce nel DestList (nome del flusso in esadecimale)"),
    Campo("Data", "testo", ruolo="percorso", descrizione="percorso o URI registrato nel DestList"),
    Campo("NetBIOS Name", "testo", ruolo="host", descrizione="nome macchina nel DestList"),
    Campo("Pin Status", "testo"),
    Campo("Access Count", "intero", ruolo="conteggio"),
    # campi nostri
    Campo("Percorso dagli elementi shell", "testo", ruolo="percorso"),
    Campo("Percorso di rete", "testo", ruolo="percorso"),
    Campo("Cartella di lavoro", "testo", ruolo="percorso"),
    Campo("Peso di accesso (DestList)", "reale", descrizione="valore float a offset 96 della voce DestList (versioni 3 e successive): non è il conteggio, cresce e decade con l'uso"),
    Campo("Posizione nel DestList", "intero", descrizione="posizione della voce nel flusso DestList (0 = la più recente)"),
    Campo("Versione del DestList", "intero"),
    Campo("Droid File ID", "testo", ruolo="dispositivo"),
    Campo("Birth Droid File ID", "testo", ruolo="dispositivo"),
]

CAMPI_AVVIO = tipi_comuni.campi_startup_items()      # definizione unica in lib/tipi_comuni.py


# ---------------------------------------------------------------- formato .lnk

def _stringa(dati: bytes, off: int, unicode_: bool) -> str:
    if unicode_:
        fine = off
        while fine + 1 < len(dati) and dati[fine:fine + 2] != b"\0\0":
            fine += 2
        return dati[off:fine].decode("utf-16-le", "replace")
    fine = dati.find(b"\0", off)
    fine = len(dati) if fine < 0 else fine
    return dati[off:fine].decode("cp1252", "replace")


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b))).upper()


def _guid_v1_nodo_e_tempo(b: bytes):
    """(MAC come AA:BB:..., Istante) dall'UUID v1 in forma di 16 byte; (None, None) se non è v1."""
    if len(b) != 16 or not any(b):
        return None, None
    u = uuid.UUID(bytes_le=bytes(b))
    if u.version != 1:
        return None, None
    mac = ":".join(f"{x:02X}" for x in u.bytes[10:16])
    # tempo UUID v1: 100 ns dal 1582-10-15; FILETIME: 100 ns dal 1601-01-01
    return mac, tempo.da_filetime(u.time - 0x01B21DD213814000 + 116444736000000000)


def attributi_testo(attr: int) -> str | None:
    """Formato dello strumento di riferimento: ogni attributo tra spazi, concatenati (' FILE_ATTRIBUTE_READONLY  FILE_ATTRIBUTE_DIRECTORY ')."""
    s = "".join(f" FILE_ATTRIBUTE_{n} " for bit, n in ATTRIBUTI if attr & bit)
    return s or None


def _elementi_shell(blocco: bytes) -> list[dict]:
    """Decodifica l'elenco degli elementi della shell (LinkTargetIDList). Ogni elemento: {'tipo', 'nome'}."""
    out, pos = [], 0
    while pos + 2 <= len(blocco):
        n = struct.unpack_from("<H", blocco, pos)[0]
        if n == 0:
            break
        if n < 3 or pos + n > len(blocco):
            out.append({"tipo": "errore", "nome": None})
            break
        d = blocco[pos + 2:pos + n]
        pos += n
        tipo = d[0]
        classe = tipo & 0x70
        nome = None
        if tipo == 0x1F and len(d) >= 18:                       # cartella radice (GUID)
            g = _guid(d[2:18]).lower()
            nome = GUID_NOTI.get(g, "{" + g.upper() + "}")
            out.append({"tipo": "radice", "nome": nome})
            continue
        if classe == 0x20 and tipo != 0x2E:                      # volume
            nome = d[1:].split(b"\0", 1)[0].decode("cp1252", "replace")
            out.append({"tipo": "volume", "nome": nome})
            continue
        if classe == 0x30 and len(d) >= 14:                      # file o cartella
            primario = _stringa(d, 12, bool(tipo & 0x04))
            lungo = None
            i = d.find(b"\x04\x00\xef\xbe")
            if i >= 4:
                inizio = i - 4
                ver = struct.unpack_from("<H", d, inizio + 2)[0]
                # posizione del nome lungo (UTF-16) nel blocco 0xBEEF0004: versioni 8 e 9 misurate su file reali,
                # la 7 per analogia (+4 byte per versione); altre versioni: si cerca il nome breve in UTF-16
                off_nome = {7: 38, 8: 42, 9: 46}.get(ver)
                if off_nome is None:
                    trovato = d.find(primario.encode("utf-16-le"), inizio) if primario else -1
                    off_nome = trovato - inizio if trovato >= 0 else None
                if off_nome and inizio + off_nome < len(d):
                    lungo = _stringa(d, inizio + off_nome, True) or None
            out.append({"tipo": "cartella" if tipo & 0x01 and not tipo & 0x02 else "file", "nome": lungo or primario})
            continue
        if classe == 0x40 and len(d) > 5:                        # risorsa di rete
            out.append({"tipo": "rete", "nome": d[5:].split(b"\0", 1)[0].decode("cp1252", "replace")})
            continue
        out.append({"tipo": f"0x{tipo:02x}", "nome": None})
    return out


def percorso_da_elementi(elementi: list[dict]) -> str | None:
    """Percorso testuale dagli elementi: «C:\\Cartella\\file» se c'è un volume, altrimenti «Radice\\...»."""
    parti = [e["nome"] for e in elementi if e["nome"]]
    if not parti:
        return None
    if elementi and elementi[0]["tipo"] == "radice" and len(elementi) > 1 and elementi[1]["tipo"] == "volume":
        parti = parti[1:]                                         # salta «Questo PC»
    resto = [p for p in parti]
    testo = ""
    for p in resto:
        testo = p if not testo else (testo + p if testo.endswith("\\") else testo + "\\" + p)
    return testo


def leggi_lnk(dati: bytes) -> dict:
    """Interpreta un file .lnk. Solleva ValueError se non è un collegamento. Restituisce un dizionario di valori grezzi."""
    if len(dati) < 76 or struct.unpack_from("<I", dati, 0)[0] != 0x4C or dati[4:20] != bytes.fromhex("0114020000000000c000000000000046"):
        raise ValueError("non è un collegamento Shell Link (intestazione)")
    flag, attr, t_cre, t_acc, t_mod, dim, icona, show, tasto = struct.unpack_from("<IIQQQIiIH", dati, 20)
    r: dict = {"flag": flag, "attributi": attr, "t_creazione": t_cre, "t_accesso": t_acc, "t_modifica": t_mod,
               "dimensione": dim, "indice_icona": icona, "show": show, "tasto": tasto}
    pos = 76
    unicode_ = bool(flag & 0x80)
    if flag & 0x01:                                                # HasLinkTargetIDList
        n = struct.unpack_from("<H", dati, pos)[0]
        r["elementi"] = _elementi_shell(dati[pos + 2:pos + 2 + n])
        pos += 2 + n
    if flag & 0x02:                                                # HasLinkInfo
        base = pos
        tot, tes, fl, o_vol, o_loc, o_rete, o_suf = struct.unpack_from("<IIIIIII", dati, base)
        li = dati[base:base + tot]
        o_loc_u = o_suf_u = 0
        if tes >= 0x24:
            o_loc_u, o_suf_u = struct.unpack_from("<II", li, 28)
        if fl & 1 and o_vol:                                       # VolumeID
            vol = li[o_vol:]
            tipo_u, seriale, o_et = struct.unpack_from("<III", vol, 4)
            r["tipo_unita"] = tipo_u
            r["seriale_volume"] = seriale
            if o_et == 0x14 and len(vol) >= 20:
                o_et_u = struct.unpack_from("<I", vol, 16)[0]
                r["etichetta"] = _stringa(vol, o_et_u, True)
            else:
                r["etichetta"] = _stringa(vol, o_et, False)
            loc = _stringa(li, o_loc_u, True) if o_loc_u else _stringa(li, o_loc, False)
            suf = _stringa(li, o_suf_u, True) if o_suf_u else _stringa(li, o_suf, False)
            r["percorso_locale"] = loc + suf if loc else (suf or None)
        if fl & 2 and o_rete:                                      # CommonNetworkRelativeLink
            rete = li[o_rete:]
            flr, o_nome, o_dev, tipo_rete = struct.unpack_from("<IIII", rete, 4)
            nome = _stringa(rete, o_nome, False) if o_nome else ""
            if o_nome > 0x14 and len(rete) >= 28:
                o_nome_u = struct.unpack_from("<I", rete, 20)[0]
                if o_nome_u:
                    nome = _stringa(rete, o_nome_u, True)
            suf = _stringa(li, o_suf_u, True) if o_suf_u else _stringa(li, o_suf, False)
            r["percorso_rete"] = (nome + "\\" + suf) if suf else nome
        pos += tot
    for chiave, flag_bit in (("descrizione", 0x04), ("percorso_relativo", 0x08), ("cartella_lavoro", 0x10),
                             ("argomenti", 0x20), ("icona", 0x40)):
        if flag & flag_bit:
            n = struct.unpack_from("<H", dati, pos)[0]
            pos += 2
            if unicode_:
                r[chiave] = dati[pos:pos + 2 * n].decode("utf-16-le", "replace")
                pos += 2 * n
            else:
                r[chiave] = dati[pos:pos + n].decode("cp1252", "replace")
                pos += n
    while pos + 8 <= len(dati):                                    # ExtraData
        dim_b, firma = struct.unpack_from("<II", dati, pos)
        if dim_b < 4:
            break
        b = dati[pos:pos + dim_b]
        if firma == 0xA0000003 and dim_b >= 0x60:                  # Tracker
            r["macchina"] = b[16:32].split(b"\0", 1)[0].decode("cp1252", "replace")
            r["droid_volume"], r["droid_file"], r["birth_volume"], r["birth_file"] = (b[32:48], b[48:64], b[64:80], b[80:96])
        elif firma == 0xA0000001 and dim_b >= 0x314:               # EnvironmentVariableDataBlock
            r["bersaglio_env"] = _stringa(b, 268, True) or _stringa(b, 8, False)
        elif firma == 0xA000000B and dim_b >= 0x1C:                # KnownFolderDataBlock
            r["cartella_nota"] = _guid(b[8:24])
        pos += dim_b
    return r


def valori_lnk(r: dict) -> dict:
    """Dal dizionario grezzo ai valori dei campi comuni a "LNK Files" e "Jump Lists" (solo ciò che il .lnk contiene)."""
    v: dict = {}
    v["Linked Path"] = r.get("percorso_locale") or r.get("percorso_rete") or r.get("bersaglio_env")
    v["Target File Created" + UTC] = tempo.da_filetime(r["t_creazione"])
    v["Target File Last Modified" + UTC] = tempo.da_filetime(r["t_modifica"])
    v["Target File Last Accessed" + UTC] = tempo.da_filetime(r["t_accesso"])
    v["Arguments"] = r.get("argomenti")
    v["Target Attributes"] = attributi_testo(r["attributi"])
    if "tipo_unita" in r:
        v["Drive Type"] = TIPI_UNITA.get(r["tipo_unita"], f"DRIVE_{r['tipo_unita']}")
        v["Volume Serial Number"] = f"{r['seriale_volume']:08X}"
        v["Volume Name"] = r.get("etichetta")
    v["Show Command"] = COMANDI_FINESTRA.get(r["show"], str(r["show"]))
    v["Net Bios Name"] = r.get("macchina")
    if "droid_file" in r:
        mac, quando = _guid_v1_nodo_e_tempo(r["droid_file"])
        v["MAC Address"] = mac
        v["Droid File ID - data UUID - UTC"] = quando
        v["Droid Volume ID"] = _guid(r["droid_volume"]) if any(r["droid_volume"]) else None
        v["Droid File ID"] = _guid(r["droid_file"]) if any(r["droid_file"]) else None
        v["Birth Droid Volume ID"] = _guid(r["birth_volume"]) if any(r["birth_volume"]) else None
        v["Birth Droid File ID"] = _guid(r["birth_file"]) if any(r["birth_file"]) else None
    v["Target File Size (Bytes)"] = r["dimensione"]
    v["Percorso di rete"] = r.get("percorso_rete")
    v["Percorso dagli elementi shell"] = percorso_da_elementi(r["elementi"]) if r.get("elementi") else None
    v["Percorso del bersaglio (variabile d'ambiente)"] = r.get("bersaglio_env")
    v["Percorso relativo"] = r.get("percorso_relativo")
    v["Cartella di lavoro"] = r.get("cartella_lavoro")
    v["Descrizione"] = r.get("descrizione")
    v["Percorso dell'icona"] = r.get("icona")
    if r["tasto"]:
        v["Tasto di scelta rapida"] = f"0x{r['tasto']:04X}"
    v["Flag del collegamento"] = f"0x{r['flag']:08X}"
    return v


# ---------------------------------------------------------------- jump list

def decodifica_destlist(dati: bytes) -> tuple[int, list[dict]]:
    """Flusso DestList -> (versione, voci). Versione 1 (Windows 7) e 3 o successive (Windows 8.1/10/11)."""
    if len(dati) < 32:
        raise ValueError("DestList troppo corto")
    versione, n_voci = struct.unpack_from("<II", dati, 0)
    voci, pos = [], 32

    def voce_valida(p: int) -> bool:
        return p >= len(dati) or (p + 130 <= len(dati) and 0x01B0000000000000 <= struct.unpack_from("<Q", dati, p + 100)[0] <= 0x0300000000000000)

    for i in range(n_voci):
        if versione == 1:
            if pos + 110 > len(dati):
                raise ValueError(f"voce {i} oltre la fine del flusso")
            eid, f92, ft, pin = struct.unpack_from("<IfQI", dati, pos + 88)
            conteggio = int(f92) if f92 == f92 and 0 <= f92 < 1e9 else None
            peso = None
            o_n = pos + 108
        else:
            if pos + 130 > len(dati):
                raise ValueError(f"voce {i} oltre la fine del flusso")
            eid = struct.unpack_from("<I", dati, pos + 88)[0]
            peso = struct.unpack_from("<f", dati, pos + 96)[0]
            ft, pin = struct.unpack_from("<QI", dati, pos + 100)
            conteggio = struct.unpack_from("<I", dati, pos + 116)[0]      # coincide con lo strumento di riferimento (Access Count)
            o_n = pos + 128
        n = struct.unpack_from("<H", dati, o_n)[0]
        fine_str = o_n + 2 + 2 * n
        if fine_str > len(dati):
            raise ValueError(f"voce {i}: percorso oltre la fine del flusso")
        percorso = dati[o_n + 2:fine_str].decode("utf-16-le", "replace")
        voci.append({"entry_id": eid, "contatore": conteggio, "peso": peso,
                     "ultimo_accesso": ft, "pin": pin, "percorso": percorso,
                     "macchina": dati[pos + 72:pos + 88].split(b"\0", 1)[0].decode("cp1252", "replace"),
                     "droid_file": dati[pos + 24:pos + 40], "birth_file": dati[pos + 56:pos + 72]})
        pos = fine_str
        if versione >= 3:                                          # quattro byte dopo il percorso nelle versioni recenti
            pos = fine_str + 4 if voce_valida(fine_str + 4) else fine_str
    return versione, voci


def stato_pin(pin: int) -> str:
    return "Not Pinned" if pin == 0xFFFFFFFF else f"Pin order {pin + 1}"


def lnk_in_custom(dati: bytes) -> list[tuple[int, bytes]]:
    """Le sequenze .lnk di un file CustomDestinations: [(offset, byte)]. Ogni .lnk finisce al successivo o al fondo."""
    offs, i = [], 0
    while True:
        i = dati.find(FIRMA_LNK, i)
        if i < 0:
            break
        offs.append(i)
        i += 1
    fondo = len(dati) - 4 if dati[-4:] == b"\xab\xfb\xbf\xba" else len(dati)
    return [(o, dati[o:(offs[k + 1] if k + 1 < len(offs) else fondo)]) for k, o in enumerate(offs)]


def _app_id(percorso: Path) -> str:
    return percorso.name.split(".", 1)[0].lower()


# ---------------------------------------------------------------- orchestrazione

RE_AVVIO = re.compile(r"^(ProgramData|Users/[^/]+/AppData/Roaming)/Microsoft/Windows/Start Menu/Programs/Startup/[^/]+$", re.I)


def _date_fs(caso, sorgente_id):
    info = caso.info_sorgente(sorgente_id)
    if info is None:
        return {}
    return {"Created" + UTC: tempo.da_iso(info["creato_utc"]), "Last Modified" + UTC: tempo.da_iso(info["modificato_utc"]),
            "Accessed" + UTC: tempo.da_iso(info["accesso_utc"])}


def elabora(caso, es, file, args):
    t_lnk = caso.definisci_tipo("LNK Files", "Operating System", CAMPI_LNK, parser="collegamenti",
                                descrizione="Collegamenti .lnk: bersaglio, date, volume, tracker")
    t_jump = caso.definisci_tipo("Jump Lists", "Operating System", CAMPI_JUMP, parser="collegamenti",
                                 descrizione="Jump list automatiche (DestList) e personalizzate")
    t_avvio = caso.definisci_tipo("Startup Items", "Operating System", CAMPI_AVVIO, parser="collegamenti",
                                  descrizione="Programmi all'avvio: qui la cartella Startup (il registro è di un altro parser)")
    avvio_gia = set()            # percorsi di cartelle Startup visti dai .lnk estratti
    destinazioni_lnk = {}        # percorso sul volume -> riga di comando del collegamento (per Startup Items)
    for percorso in file:
        nome = percorso.name.lower()
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        try:
            if nome.endswith(".lnk"):
                lnk = leggi_lnk(percorso.read_bytes())
                v = valori_lnk(lnk)
                v.update(_date_fs(caso, sid))
                es.hit(t_lnk, v, sid)
                info = caso.info_sorgente(sid)
                if info is not None and info["percorso"]:
                    cmd = (v.get("Linked Path") or v.get("Percorso dagli elementi shell") or "")
                    destinazioni_lnk[info["percorso"].lower()] = (cmd + (" " + v["Arguments"] if v.get("Arguments") else "")).strip() or None
            elif nome.endswith(".automaticdestinations-ms"):
                _jump_automatica(caso, es, t_jump, percorso, sid)
            elif nome.endswith(".customdestinations-ms"):
                _jump_custom(es, t_jump, percorso, sid)
        except Exception as e:
            es.errore("file illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
    _avvio(caso, es, t_avvio, destinazioni_lnk)


def _jump_automatica(caso, es, tipo, percorso: Path, sid: int):
    app_id = _app_id(percorso)
    base = {"App ID": app_id, "Potential App Name": APPID_NOTI.get(app_id), "Jump List Type": "Automatic"}
    ole = olefile.OleFileIO(str(percorso))
    try:
        flussi = {"/".join(x): x for x in ole.listdir(streams=True, storages=False)}
        try:
            versione, voci = decodifica_destlist(ole.openstream("DestList").read())
        except Exception as e:
            es.errore("DestList illeggibile: si leggono solo i .lnk incorporati", sorgente_id=sid, dove=percorso.name, eccezione=e)
            versione, voci = None, []
        usati = set()
        for ordine, voce in enumerate(voci):
            nome_flusso = format(voce["entry_id"], "x")
            valori = dict(base)
            valori["Last Access" + UTC] = tempo.da_filetime(voce["ultimo_accesso"])
            valori["Entry ID"] = voce["entry_id"]
            valori["Data"] = voce["percorso"]
            valori["NetBIOS Name"] = voce["macchina"]
            valori["Pin Status"] = stato_pin(voce["pin"])
            valori["Access Count"] = voce["contatore"]
            valori["Peso di accesso (DestList)"] = voce["peso"]
            valori["Posizione nel DestList"] = ordine
            valori["Versione del DestList"] = versione
            if any(voce["droid_file"]):
                valori["Droid File ID"] = _guid(voce["droid_file"])
                valori["Birth Droid File ID"] = _guid(voce["birth_file"])
            if nome_flusso in flussi:
                usati.add(nome_flusso)
                try:
                    valori.update(_valori_jump_da_lnk(leggi_lnk(ole.openstream(nome_flusso).read())))
                except Exception as e:
                    es.errore("collegamento incorporato illeggibile", sorgente_id=sid,
                              dove=f"{percorso.name}, flusso {nome_flusso}", eccezione=e)
            es.hit(tipo, valori, sid, posizione="membro", valore_posizione=nome_flusso, scostamento=voce["entry_id"])
        for nome_flusso in sorted(set(flussi) - usati):
            if nome_flusso == "DestList" or nome_flusso.startswith("DestListPropertyStore") or not re.fullmatch(r"[0-9a-f]+", nome_flusso):
                continue
            try:
                valori = dict(base)
                valori.update(_valori_jump_da_lnk(leggi_lnk(ole.openstream(nome_flusso).read())))
                valori["Entry ID"] = int(nome_flusso, 16)
                es.avviso(f"flusso {nome_flusso} senza voce nel DestList: letto solo il collegamento", sorgente_id=sid, dove=percorso.name)
                es.hit(tipo, valori, sid, posizione="membro", valore_posizione=nome_flusso, scostamento=int(nome_flusso, 16))
            except Exception as e:
                es.errore("collegamento incorporato illeggibile", sorgente_id=sid, dove=f"{percorso.name}, flusso {nome_flusso}", eccezione=e)
    finally:
        ole.close()


def _valori_jump_da_lnk(lnk: dict) -> dict:
    v = valori_lnk(lnk)
    scelti = ["Linked Path", "Arguments", "Volume Name", "Volume Serial Number", "Target File Created" + UTC,
              "Target File Last Modified" + UTC, "Target File Last Accessed" + UTC, "Drive Type",
              "Target File Size (Bytes)", "Percorso dagli elementi shell", "Percorso di rete", "Cartella di lavoro"]
    out = {k: v.get(k) for k in scelti}
    out["Target NetBIOS Name"] = v.get("Net Bios Name")
    out["Target MAC Address"] = v.get("MAC Address")
    return out


def _jump_custom(es, tipo, percorso: Path, sid: int):
    app_id = _app_id(percorso)
    dati = percorso.read_bytes()
    for offset, blocco in lnk_in_custom(dati):
        try:
            valori = {"App ID": app_id, "Potential App Name": APPID_NOTI.get(app_id), "Jump List Type": "Custom"}
            valori.update(_valori_jump_da_lnk(leggi_lnk(blocco)))
            es.hit(tipo, valori, sid, posizione="offset_file", scostamento=offset)
        except Exception as e:
            es.errore("collegamento incorporato illeggibile", sorgente_id=sid, dove=f"{percorso.name}, offset {offset}", eccezione=e)


def _avvio(caso, es, tipo, destinazioni_lnk: dict):
    """Un hit per file nelle cartelle Startup, dall'elenco del file system nel database (sola lettura)."""
    righe = caso.db.execute(
        "SELECT sorgente_id, percorso, nome, dimensione, modificato_utc FROM sorgente "
        "WHERE tipo = 'file' AND cancellato = 0 AND copia_shadow IS NULL AND percorso LIKE '%/Start Menu/Programs/Startup/%' "
        "ORDER BY percorso").fetchall()
    visti = set()
    for r in righe:
        if not RE_AVVIO.match(r["percorso"]):
            continue
        visti.add(r["percorso"].lower())
        v = {"Program Name": r["nome"], "Type": "Startup", "Percorso del file di avvio": r["percorso"],
             "Dimensione del file di avvio": r["dimensione"], "Last Modified" + UTC: tempo.da_iso(r["modificato_utc"])}
        if r["percorso"].lower() in destinazioni_lnk:
            v["Path"] = destinazioni_lnk[r["percorso"].lower()]
        es.hit(tipo, v, r["sorgente_id"])
    # collegamenti letti da una cartella senza elenco del file system nel database (ingresso esterno)
    for chiave, cmd in destinazioni_lnk.items():
        if chiave not in visti and RE_AVVIO.match(chiave):
            sid = caso.cerca_sorgente(chiave)
            if sid is not None:
                info = caso.info_sorgente(sid)
                es.hit(tipo, {"Program Name": info["nome"], "Path": cmd, "Type": "Startup", "Percorso del file di avvio": chiave,
                              "Last Modified" + UTC: tempo.da_iso(info["modificato_utc"])}, sid)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
