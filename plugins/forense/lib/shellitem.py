"""Decodifica degli elementi shell (shell item / PIDL) senza librerie esterne.

Modulo di supporto dei parser `registro_utente.py` e `shellbags.py` (non è un parser: non ha voce
in parser.toml). Tiene separata dalla lettura del registro tutta la conoscenza del formato, così si
prova con byte inventati.

Che cosa decodifica (formato documentato dal progetto libyal `libfwsi` e da MS-SHLLINK):
  - 0x1F cartella radice (GUID), 0x2E GUID con proprietà, 0x2x volume ("C:\\"),
  - 0x3x voce di file/cartella (nome corto, date FAT, blocco di estensione 0xBEEF0004 con nome lungo
    UTF-16, date di creazione/accesso e, dalla versione 7, il riferimento MFT),
  - 0x4x risorse di rete, 0x6x URI, 0x7x elementi "delegate" (CFSF) di Windows 8+,
  - elenchi PIDL (sequenza di elementi, ciascuno preceduto dalla sua lunghezza, chiusa da 0x0000).
Altri tipi: il nome è ricavato dalle stringhe leggibili o dai GUID noti; mai un'eccezione per un
elemento sconosciuto (si restituisce `tipo = "sconosciuto"`).

Date FAT degli elementi shell: coppie (data, ora) a 16 bit, risoluzione di 2 secondi. Su volumi NTFS
risultano in UTC (verificato confrontandole con le date $STANDARD_INFORMATION della stessa cartella:
differenza di 0-2 secondi, arrotondamento per eccesso): vedi `fat_a_datetime`.
"""
from __future__ import annotations

import datetime as _dt
import re
import struct
import uuid

# Cartelle note identificate da GUID (minuscolo, senza graffe). Nomi in inglese come li mostra Windows.
GUID_NOTI = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "Network",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "User Profile",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries",
    "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick Access",
    "f874310e-b6b7-47dc-bc84-b9e6b38f5903": "Home",
    "018d5c66-4533-4307-9b53-224de2ed1fe6": "OneDrive",
    "088e3905-0323-4b02-9826-5d99428e115f": "Downloads",
    "d3162b92-9365-467a-956b-92703aca08af": "Documents",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
    "24ad3ad4-a569-4530-98e1-ab02f9417aa8": "Pictures",
    "f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a": "Videos",
    "3dfdf296-dbec-4fb4-81d1-6a3438bcf4de": "Music",
    "0db7e03f-fc29-4dc6-9020-ff41b59e513a": "3D Objects",
    "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents",
    "1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
    "3add1653-eb32-4cb0-bbd7-dfa0abb5acca": "Pictures",
    "a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos",
    "e88865ea-0e1c-4e20-9aa6-edcd0212c87c": "Gallery",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel (all items)",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
    "5e591a74-df96-48d3-8d67-1733bcee28ba": "Delegate folder",
    "4336a54d-038b-4685-ab02-99bb52d3fb8b": "User Profile (public)",
    "dfdf76a2-c82a-4d63-906a-5644ac457385": "Public",
}

# Cartelle note (KNOWNFOLDERID) usate nei nomi dei valori di UserAssist/FeatureUsage: GUID -> forma testuale.
CARTELLE_NOTE = {
    "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "%windir%\\system32",
    "d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27": "%windir%\\system32 (x86)",
    "f38bf404-1d43-42f2-9305-67de0b28fc23": "%windir%",
    "905e63b6-c1bf-494e-b29c-65b732d3d21a": "%ProgramFiles% (%SystemDrive%\\Program Files)",
    "6d809377-6af0-444b-8957-a3773f02200e": "%ProgramFiles% (%SystemDrive%\\Program Files)",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "%ProgramFiles% (x86) (%SystemDrive%\\Program Files (x86))",
    "7b0db17d-9cd2-4a93-9733-46cc89022e7c": "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Accessories",
    "a77f5d77-2e2b-44c3-a6a2-aba601054a51": "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
    "625b53c3-ab48-4ec1-ba1f-a1ef4146fc19": "%APPDATA%\\Microsoft\\Windows\\Start Menu",
    "0139d44e-6afe-49f2-8690-3dafcae6ffb8": "%ALLUSERSPROFILE%\\Microsoft\\Windows\\Start Menu\\Programs",
    "a4115719-d62e-491d-aa7c-e74b8be3b067": "%ALLUSERSPROFILE%\\Microsoft\\Windows\\Start Menu",
    "9e3995ab-1f9c-4f13-b827-48b24b6c7174": "%APPDATA%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
    "3eb685db-65f9-4cf6-a03a-e3ef65729f3d": "%APPDATA%",
    "f1b32785-6fba-4fcf-9d55-7b8e7f157091": "%LOCALAPPDATA%",
    "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": "%ALLUSERSPROFILE%",
    "5e6c858f-0e22-4760-9afe-ea3317b67173": "C:\\Users\\{u}",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "C:\\Users\\{u}\\Desktop",
    "c4aa340d-f20f-4863-afef-f87ef2e6ba25": "C:\\Users\\Public\\Desktop",
    "374de290-123f-4565-9164-39c4925e467b": "C:\\Users\\{u}\\Downloads",
    "fdd39ad0-238f-46af-adb4-6c85480369c7": "C:\\Users\\{u}\\Documents",
    "0762d272-c50a-4bb0-a382-697dcd729b80": "%SystemDrive%\\Users",
    "de974d24-d9c6-4d3e-bf91-f4455120b917": "%ProgramFiles%\\Common Files",
    "df7266ac-9274-4867-8d55-3bd661de872d": "%windir%\\system32\\ProgramsAndFeatures",
}

# Nomi mostrati per Feature Usage/UserAssist: forma breve senza variabili d'ambiente (come fa lo strumento di riferimento).
CARTELLE_BREVI = {
    "905e63b6-c1bf-494e-b29c-65b732d3d21a": "Program Files",
    "6d809377-6af0-444b-8957-a3773f02200e": "Program Files",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "Program Files (x86)",
    "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "Windows\\System32",
    "f38bf404-1d43-42f2-9305-67de0b28fc23": "Windows",
}


def u16(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<I", b, o)[0]


def guid_testo(b: bytes) -> str:
    """16 byte (GUID in formato registro) -> 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' minuscolo."""
    return str(uuid.UUID(bytes_le=bytes(b[:16])))


def fat_a_datetime(data: int, ora: int) -> _dt.datetime | None:
    """Data e ora FAT (due interi a 16 bit) -> datetime senza fuso (da leggere come UTC), o None se nulla/invalida.

    Gli elementi shell di volumi NTFS riportano date FAT ottenute dal FILETIME senza passare per l'ora
    locale: verificato sul confronto con $STANDARD_INFORMATION (stesso istante, +0/+2 s di arrotondamento).
    """
    if not data:
        return None
    try:
        return _dt.datetime(1980 + (data >> 9), (data >> 5) & 15, data & 31,
                            ora >> 11, (ora >> 5) & 63, (ora & 31) * 2)
    except ValueError:
        return None


def _stringa_unicode(b: bytes, inizio: int) -> str:
    """Stringa UTF-16 terminata da NUL a partire da `inizio`."""
    fine = inizio
    while fine + 1 < len(b) and b[fine:fine + 2] != b"\x00\x00":
        fine += 2
    return b[inizio:fine].decode("utf-16-le", "replace")


def _stringa_ansi(b: bytes, inizio: int) -> str:
    fine = b.find(b"\x00", inizio)
    if fine < 0:
        fine = len(b)
    return b[inizio:fine].decode("cp1252", "replace")


def spezza_pidl(dati: bytes, inizio: int = 0) -> list[bytes]:
    """Spezza un elenco di elementi shell (ognuno con la propria lunghezza u16, chiuso da 0x0000) negli elementi interi.

    Si ferma senza errori alla prima lunghezza impossibile (dati troncati o non-PIDL).
    """
    out, o = [], inizio
    while o + 2 <= len(dati):
        n = u16(dati, o)
        if n == 0:
            break
        if n < 4 or o + n > len(dati):
            break
        out.append(bytes(dati[o:o + n]))
        o += n
    return out


def blocco_beef0004(raw: bytes) -> dict | None:
    """Cerca il blocco di estensione 0xBEEF0004 e ne estrae nome lungo, date FAT e riferimento MFT."""
    firma = b"\x04\x00\xef\xbe"
    i = raw.find(firma)
    while i != -1:
        if i >= 4:
            ext = raw[i - 4:]
            dim, ver = u16(ext, 0), u16(ext, 2)
            if 12 <= dim <= len(ext) + 2 and 3 <= ver <= 12:
                r = {"versione": ver,
                     "creazione": fat_a_datetime(u16(ext, 8), u16(ext, 10)),
                     "accesso": fat_a_datetime(u16(ext, 12), u16(ext, 14))}
                if ver >= 7 and len(ext) >= 28:
                    rif = ext[20:28]
                    r["mft"] = int.from_bytes(rif[:6], "little")
                    r["sequenza"] = u16(rif, 6)
                off = {3: 20, 7: 38, 8: 42}.get(ver, 46)
                if len(ext) > off + 1:
                    nome = _stringa_unicode(ext, off)
                    if nome:
                        r["nome_lungo"] = nome
                return r
        i = raw.find(firma, i + 1)
    return None


def decodifica(raw: bytes) -> dict:
    """Decodifica un elemento shell.

    Restituisce un dizionario con: `tipo` (radice, guid, volume, file, cartella, rete, uri, delegate,
    sconosciuto), `classe` (byte 2 in esadecimale), `nome` (testo mostrato, può essere vuoto),
    `guid` (se presente), e quando disponibili `modifica`, `creazione`, `accesso` (datetime da leggere
    come UTC), `mft`, `sequenza`, `dimensione_file`.
    """
    r: dict = {"tipo": "sconosciuto", "classe": None, "nome": ""}
    if len(raw) < 4:
        r["tipo"] = "vuoto"
        return r
    t = raw[2]
    r["classe"] = f"0x{t:02x}"
    c = t & 0x70
    try:
        if t in (0x1F, 0x2E, 0x1E, 0x1D, 0x1C) and len(raw) >= 20:
            g = guid_testo(raw[4:20])
            r.update(tipo="radice" if t == 0x1F else "guid", guid=g, nome=GUID_NOTI.get(g, ""))
        elif c == 0x20 and t != 0x2E:
            r.update(tipo="volume", nome=_stringa_ansi(raw, 3))
        elif c == 0x30:
            r.update(_file_entry(raw, t))
        elif c == 0x40:
            r.update(tipo="rete", nome=_stringa_ansi(raw, 5))
        elif c == 0x60:
            r.update(tipo="uri", nome=_uri(raw))
        elif t == 0x74 or (len(raw) > 10 and raw[6:10] == b"CFSF"):
            r.update(_delegate(raw))
    except (struct.error, ValueError):
        pass
    if not r["nome"]:
        r["nome"] = _nome_di_ripiego(raw, r)
    return r


def _file_entry(raw: bytes, t: int) -> dict:
    r = {"tipo": "cartella" if t & 0x01 else "file"}
    if len(raw) >= 14:
        r["dimensione_file"] = u32(raw, 4)
        r["modifica"] = fat_a_datetime(u16(raw, 8), u16(raw, 10))
    nome_corto = ""
    if len(raw) > 14:
        nome_corto = _stringa_unicode(raw, 14) if t & 0x04 else _stringa_ansi(raw, 14)
    b = blocco_beef0004(raw)
    if b:
        r["creazione"], r["accesso"] = b["creazione"], b["accesso"]
        for k in ("mft", "sequenza"):
            if k in b:
                r[k] = b[k]
    r["nome"] = (b or {}).get("nome_lungo") or nome_corto
    r["nome_corto"] = nome_corto
    return r


def _delegate(raw: bytes) -> dict:
    """Elemento 0x74 (CFSF): contiene un elemento file con proprio layout; nome dal blocco 0xBEEF0004."""
    r = {"tipo": "delegate"}
    b = blocco_beef0004(raw)
    if b:
        r["creazione"], r["accesso"] = b["creazione"], b["accesso"]
        for k in ("mft", "sequenza"):
            if k in b:
                r[k] = b[k]
        if b.get("nome_lungo"):
            r["nome"] = b["nome_lungo"]
    # La parte del file entry sta dopo l'intestazione "CFSF" (offset 6): dimensione 4 byte, data, ora, attributi, nome corto.
    if len(raw) >= 26 and raw[6:10] == b"CFSF":
        try:
            r["modifica"] = fat_a_datetime(u16(raw, 18), u16(raw, 20))
            if not r.get("nome"):
                r["nome"] = _stringa_ansi(raw, 24)
        except struct.error:
            pass
    return r


def _uri(raw: bytes) -> str:
    stringhe = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", raw[4:])
    if stringhe:
        return stringhe[-1].decode("utf-16-le", "replace")
    return _stringa_ansi(raw, 4)


def _nome_di_ripiego(raw: bytes, r: dict) -> str:
    """Per i tipi non decodificati: GUID noto contenuto, stringhe UTF-16 o ASCII leggibili, altrimenti vuoto."""
    for i in range(4, max(4, len(raw) - 16)):
        g = guid_testo(raw[i:i + 16])
        if g in GUID_NOTI:
            return GUID_NOTI[g]
    u = [x.decode("utf-16-le", "replace") for x in re.findall(rb"(?:[\x20-\x7e\xa0-\xff]\x00){3,}", raw)]
    s = [x.decode("cp1252", "replace") for x in re.findall(rb"[\x20-\x7e]{4,}", raw)]
    out = list(dict.fromkeys(u + s))
    return " | ".join(out)[:300]


def nome_per_percorso(el: dict) -> str:
    """Il segmento di percorso di un elemento: GUID noto -> nome noto, altrimenti GUID in graffe."""
    if el["tipo"] in ("radice", "guid") and not el["nome"]:
        return "{" + el.get("guid", "?") + "}"
    return el["nome"] or f"(elemento {el['classe']})"


def percorso_pidl(elementi: list[dict], risolvi_guid: bool = True) -> str:
    """Percorso testuale di un elenco di elementi già decodificati (segmenti separati da barra rovesciata)."""
    seg = []
    for el in elementi:
        if el["tipo"] in ("radice", "guid") and not risolvi_guid:
            seg.append(el.get("guid", "?"))
        else:
            seg.append(nome_per_percorso(el))
    out = "\\".join(s.rstrip("\\") for s in seg)
    return out


def risolvi_cartella_nota(nome: str, utente: str = "", breve: bool = False) -> str:
    """Sostituisce un GUID iniziale `{...}\\resto` (UserAssist, Feature Usage) con la cartella nota.

    `breve=True`: forma "Program Files\\..." (come Feature Usage dello strumento di riferimento); altrimenti forma con variabili
    d'ambiente (come UserAssist dello strumento di riferimento). Le cartelle del profilo usano `utente` (C:\\Users\\<utente>\\...).
    GUID sconosciuto: il nome resta com'è.
    """
    m = re.match(r"^\{([0-9A-Fa-f-]{36})\}\\?(.*)$", nome)
    if not m:
        return nome
    g = m.group(1).lower()
    base = CARTELLE_BREVI.get(g) if breve else None
    if base is None:
        base = CARTELLE_NOTE.get(g)
    if base is None:
        return nome
    base = base.replace("{u}", utente or "?")
    return base + ("\\" + m.group(2) if m.group(2) else "")
