"""Conversioni di tempo verso UTC.

Ogni funzione restituisce un `Istante` (microsecondi dall'epoca Unix, in UTC)
oppure `None` quando il valore della fonte è vuoto, zero o impossibile: una data
mai valorizzata non si salva nel database.

Formati coperti:
  da_filetime     FILETIME di Windows: intervalli di 100 ns dal 1601-01-01 UTC
  da_epoch        secondi Unix (interi o decimali)
  da_epoch_ms     millisecondi Unix
  da_epoch_us     microsecondi Unix
  da_webkit       Chrome/WebKit: microsecondi dal 1601-01-01 UTC
  da_ole          data OLE/Variant: giorni decimali dal 1899-12-30 (senza fuso: vedi `locale`)
  da_dos          data e ora DOS/FAT in due parole da 16 bit (ora locale, passo di 2 s)
  da_dos_utc      come da_dos ma per gli elementi shell su NTFS, che sono in UTC
  da_systemtime   SYSTEMTIME di Windows: 16 byte, otto parole da 16 bit
  da_iso          testo ISO-8601
  da_datetime     oggetto datetime
  locale_a_utc    data e ora "da orologio a muro" + fuso -> UTC, con il segno `locale`

Ora locale. Le fonti senza fuso (DOS, OLE, molti log di testo, EXIF) si
convertono con il fuso della macchina esaminata e si marcano `locale=True`,
conservando il valore originale. Se il fuso non è noto si usa `locale_senza_fuso`:
il valore resta come testo, fuori dalla timeline, e si vede che manca.
"""
from __future__ import annotations

import datetime as _dt
import struct
from dataclasses import dataclass

UTC = _dt.timezone.utc
_EPOCA = _dt.datetime(1970, 1, 1, tzinfo=UTC)
_DIFF_1601_US = 11_644_473_600_000_000          # microsecondi tra 1601-01-01 e 1970-01-01
_OLE_ZERO = _dt.datetime(1899, 12, 30)
# Intervallo accettato: 1601-01-02 … 9999-12-31. Fuori da qui il valore è un segnaposto o un errore.
_MIN_US = -11_644_473_600_000_000 + 86_400_000_000
_MAX_US = 253_402_300_799_999_999


@dataclass(frozen=True)
class Istante:
    """Un istante in UTC. `us` = microsecondi dall'epoca Unix.

    `locale` vale True se la fonte era in ora locale; `originale` conserva
    il valore com'era scritto nella fonte (obbligatorio quando `locale` è True).
    Se `us` è None il fuso non era noto: resta solo `originale`.
    """
    us: int | None
    locale: bool = False
    originale: str | None = None

    @property
    def iso(self) -> str | None:
        """Testo ISO-8601 UTC con microsecondi: 2024-03-05T10:14:20.752910Z."""
        if self.us is None:
            return None
        d = _EPOCA + _dt.timedelta(microseconds=self.us)
        return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond:06d}Z"

    @property
    def datetime(self) -> _dt.datetime | None:
        return None if self.us is None else _EPOCA + _dt.timedelta(microseconds=self.us)

    def __str__(self) -> str:
        return self.iso or f"{self.originale} (ora locale, fuso ignoto)"


def _valido(us: int) -> Istante | None:
    return Istante(us) if _MIN_US <= us <= _MAX_US else None


def da_filetime(valore: int | bytes | None) -> Istante | None:
    """FILETIME: intero a 64 bit o 8 byte little-endian. 0 e valori fuori intervallo danno None."""
    if valore is None:
        return None
    if isinstance(valore, (bytes, bytearray, memoryview)):
        if len(valore) < 8:
            return None
        valore = struct.unpack_from("<Q", valore)[0]
    if valore <= 0 or valore >= 0x7FFFFFFFFFFFFFFF:
        return None
    return _valido(valore // 10 - _DIFF_1601_US)


def da_epoch(secondi: int | float | None) -> Istante | None:
    """Secondi dall'epoca Unix. 0 dà None (data non valorizzata)."""
    if secondi is None or secondi == 0:
        return None
    return _valido(round(secondi * 1_000_000))


def da_epoch_ms(ms: int | None) -> Istante | None:
    if ms is None or ms == 0:
        return None
    return _valido(int(ms) * 1000)


def da_epoch_us(us: int | None) -> Istante | None:
    if us is None or us == 0:
        return None
    return _valido(int(us))


def da_webkit(us_dal_1601: int | None) -> Istante | None:
    """Chrome/WebKit: microsecondi dal 1601-01-01 UTC. 0 dà None."""
    if us_dal_1601 is None or us_dal_1601 <= 0:
        return None
    return _valido(int(us_dal_1601) - _DIFF_1601_US)


def da_datetime(d: _dt.datetime | None, fuso: str | None = None) -> Istante | None:
    """datetime con fuso -> UTC. Senza fuso: è preso come UTC, oppure come ora locale se `fuso` è dato."""
    if d is None:
        return None
    if d.tzinfo is None:
        if fuso:
            return locale_a_utc(d, fuso)
        d = d.replace(tzinfo=UTC)
    delta = d - _EPOCA
    return _valido(delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds)


def da_iso(testo: str | None, fuso: str | None = None) -> Istante | None:
    """Testo ISO-8601 ("2024-03-05T10:14:20.75Z", "2024-03-05 10:14:20+01:00").

    Oltre 6 cifre decimali il resto è TRONCATO, non arrotondato: un orario di Windows a 7 cifre (100 ns) perde l'ultima.

    Senza indicazione di fuso nel testo: UTC, oppure ora locale se `fuso` è dato.
    """
    if not testo:
        return None
    t = testo.strip().replace("Z", "+00:00").replace("z", "+00:00")
    if " " in t and "T" not in t:
        t = t.replace(" ", "T", 1)
    # datetime.fromisoformat accetta al più 6 cifre decimali: si tronca il resto
    if "." in t:
        testa, _, coda = t.partition(".")
        cifre = ""
        resto = ""
        for i, ch in enumerate(coda):
            if ch.isdigit():
                cifre += ch
            else:
                resto = coda[i:]
                break
        t = f"{testa}.{cifre[:6]}{resto}"
    try:
        d = _dt.datetime.fromisoformat(t)
    except ValueError:
        return None
    return da_datetime(d, fuso)


def da_systemtime(dati: bytes | None, fuso: str | None = None) -> Istante | None:
    """SYSTEMTIME: anno, mese, giorno della settimana, giorno, ora, minuti, secondi, millisecondi.

    La struttura non dice il fuso: di norma è UTC (lasciare `fuso` vuoto); se la
    fonte la scrive in ora locale passare il fuso della macchina.
    """
    if dati is None or len(dati) < 16:
        return None
    anno, mese, _gs, giorno, ora, minuti, secondi, ms = struct.unpack_from("<8H", dati)
    if anno == 0 or mese == 0 or giorno == 0:
        return None
    try:
        d = _dt.datetime(anno, mese, giorno, ora, minuti, secondi, ms * 1000)
    except ValueError:
        return None
    return da_datetime(d, fuso)


def da_ole(giorni: float | None, fuso: str | None = None) -> Istante | None:
    """Data OLE/Variant: giorni decimali dal 1899-12-30. 0 dà None.

    Non ha fuso. Se la fonte la scrive in UTC lasciare `fuso` vuoto; se è ora
    locale passare il fuso della macchina (il risultato avrà locale=True).
    """
    if giorni is None or giorni == 0:
        return None
    try:
        d = _OLE_ZERO + _dt.timedelta(milliseconds=round(float(giorni) * 86_400_000))
    except (OverflowError, ValueError):
        return None
    return da_datetime(d, fuso)


def da_dos(data: int | None, ora: int | None, fuso: str | None) -> Istante | None:
    """Data e ora DOS/FAT (due parole da 16 bit). È sempre ora locale: `fuso` è obbligatorio.

    Passare fuso=None quando il fuso della macchina non è noto: si ottiene un
    Istante senza `us`, con il valore originale conservato.
    """
    if not data:
        return None
    ora = ora or 0
    try:
        d = _dt.datetime(1980 + (data >> 9), (data >> 5) & 0x0F, data & 0x1F,
                         ora >> 11, (ora >> 5) & 0x3F, min((ora & 0x1F) * 2, 59))
    except ValueError:
        return None
    return locale_a_utc(d, fuso)


def da_dos_utc(data: int | None, ora: int | None) -> Istante | None:
    """Data e ora DOS/FAT che la fonte scrive in UTC: elementi shell (Shellbags, LNK, jump list) su NTFS.

    Verificato contro $STANDARD_INFORMATION: stesso istante (0-2 s di arrotondamento FAT). Per i file system FAT
    veri (chiavette, schede) vale invece l'ora locale: usare `da_dos`. Passo di 2 secondi.
    """
    if not data:
        return None
    ora = ora or 0
    try:
        d = _dt.datetime(1980 + (data >> 9), (data >> 5) & 0x0F, data & 0x1F,
                         ora >> 11, (ora >> 5) & 0x3F, min((ora & 0x1F) * 2, 59))
    except ValueError:
        return None
    return da_datetime(d)


def locale_a_utc(d: _dt.datetime, fuso: str | None) -> Istante | None:
    """Ora "da orologio a muro" + fuso della macchina -> UTC, marcata locale=True.

    `fuso` può essere un nome IANA ("Europe/Rome"), un nome Windows
    ("W. Europe Standard Time") o uno scostamento fisso ("+01:00", "UTC+1", "-0530").
    Con fuso None o non riconosciuto restituisce un Istante senza `us`.
    Nell'ora ripetuta del passaggio all'ora solare si prende la prima occorrenza.
    """
    if d is None:
        return None
    originale = d.replace(tzinfo=None).isoformat(sep=" ")
    tz = risolvi_fuso(fuso)
    if tz is None:
        return Istante(None, locale=True, originale=originale)
    utc = d.replace(tzinfo=tz).astimezone(UTC)
    delta = utc - _EPOCA
    us = delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds
    if not (_MIN_US <= us <= _MAX_US):
        return None
    return Istante(us, locale=True, originale=originale)


def locale_senza_fuso(testo: str) -> Istante:
    """Per una data in ora locale quando il fuso non è noto: conserva solo il testo originale."""
    return Istante(None, locale=True, originale=testo)


# Nomi di fuso di Windows (chiave `TimeZoneKeyName` del registro) -> nome IANA. Elenco dei fusi di
# Windows 10/11 (tabella CLDR `windowsZones`, territorio 001). I fusi senza luogo ("UTC-11",
# "UTC+12"...) sono zone fisse `Etc/GMT±n` (attenzione: il segno di `Etc` è invertito).
# Un nome assente fa restituire None a risolvi_fuso, e il chiamante lo segnala come avviso.
FUSI_WINDOWS = {
    "Dateline Standard Time": "Etc/GMT+12", "UTC-11": "Etc/GMT+11", "Aleutian Standard Time": "America/Adak",
    "Hawaiian Standard Time": "Pacific/Honolulu", "Marquesas Standard Time": "Pacific/Marquesas",
    "Alaskan Standard Time": "America/Anchorage", "UTC-09": "Etc/GMT+9",
    "Pacific Standard Time (Mexico)": "America/Tijuana", "UTC-08": "Etc/GMT+8",
    "Pacific Standard Time": "America/Los_Angeles", "US Mountain Standard Time": "America/Phoenix",
    "Mountain Standard Time (Mexico)": "America/Mazatlan", "Mountain Standard Time": "America/Denver",
    "Yukon Standard Time": "America/Whitehorse", "Central America Standard Time": "America/Guatemala",
    "Central Standard Time": "America/Chicago", "Easter Island Standard Time": "Pacific/Easter",
    "Central Standard Time (Mexico)": "America/Mexico_City", "Canada Central Standard Time": "America/Regina",
    "SA Pacific Standard Time": "America/Bogota", "Eastern Standard Time (Mexico)": "America/Cancun",
    "Eastern Standard Time": "America/New_York", "Haiti Standard Time": "America/Port-au-Prince",
    "Cuba Standard Time": "America/Havana", "US Eastern Standard Time": "America/Indianapolis",
    "Turks And Caicos Standard Time": "America/Grand_Turk", "Paraguay Standard Time": "America/Asuncion",
    "Atlantic Standard Time": "America/Halifax", "Venezuela Standard Time": "America/Caracas",
    "Central Brazilian Standard Time": "America/Cuiaba", "SA Western Standard Time": "America/La_Paz",
    "Pacific SA Standard Time": "America/Santiago", "Newfoundland Standard Time": "America/St_Johns",
    "Tocantins Standard Time": "America/Araguaina", "E. South America Standard Time": "America/Sao_Paulo",
    "SA Eastern Standard Time": "America/Cayenne", "Argentina Standard Time": "America/Buenos_Aires",
    "Greenland Standard Time": "America/Godthab", "Montevideo Standard Time": "America/Montevideo",
    "Magallanes Standard Time": "America/Punta_Arenas", "Saint Pierre Standard Time": "America/Miquelon",
    "Bahia Standard Time": "America/Bahia", "UTC-02": "Etc/GMT+2", "Mid-Atlantic Standard Time": "Etc/GMT+2",
    "Azores Standard Time": "Atlantic/Azores", "Cape Verde Standard Time": "Atlantic/Cape_Verde",
    "UTC": "UTC", "Coordinated Universal Time": "UTC", "GMT Standard Time": "Europe/London",
    "Greenwich Standard Time": "Atlantic/Reykjavik", "Sao Tome Standard Time": "Africa/Sao_Tome",
    "Morocco Standard Time": "Africa/Casablanca", "W. Europe Standard Time": "Europe/Berlin",
    "Central Europe Standard Time": "Europe/Budapest", "Romance Standard Time": "Europe/Paris",
    "Central European Standard Time": "Europe/Warsaw", "W. Central Africa Standard Time": "Africa/Lagos",
    "GTB Standard Time": "Europe/Bucharest", "Middle East Standard Time": "Asia/Beirut",
    "Egypt Standard Time": "Africa/Cairo", "E. Europe Standard Time": "Europe/Chisinau",
    "West Bank Standard Time": "Asia/Hebron", "South Africa Standard Time": "Africa/Johannesburg",
    "FLE Standard Time": "Europe/Kiev", "Israel Standard Time": "Asia/Jerusalem",
    "South Sudan Standard Time": "Africa/Juba", "Kaliningrad Standard Time": "Europe/Kaliningrad",
    "Sudan Standard Time": "Africa/Khartoum", "Libya Standard Time": "Africa/Tripoli",
    "Namibia Standard Time": "Africa/Windhoek", "Jordan Standard Time": "Asia/Amman",
    "Arabic Standard Time": "Asia/Baghdad", "Syria Standard Time": "Asia/Damascus",
    "Turkey Standard Time": "Europe/Istanbul", "Arab Standard Time": "Asia/Riyadh",
    "Belarus Standard Time": "Europe/Minsk", "Russian Standard Time": "Europe/Moscow",
    "E. Africa Standard Time": "Africa/Nairobi", "Volgograd Standard Time": "Europe/Volgograd",
    "Iran Standard Time": "Asia/Tehran", "Arabian Standard Time": "Asia/Dubai",
    "Astrakhan Standard Time": "Europe/Astrakhan", "Azerbaijan Standard Time": "Asia/Baku",
    "Russia Time Zone 3": "Europe/Samara", "Mauritius Standard Time": "Indian/Mauritius",
    "Saratov Standard Time": "Europe/Saratov", "Georgian Standard Time": "Asia/Tbilisi",
    "Caucasus Standard Time": "Asia/Yerevan", "Afghanistan Standard Time": "Asia/Kabul",
    "West Asia Standard Time": "Asia/Tashkent", "Ekaterinburg Standard Time": "Asia/Yekaterinburg",
    "Pakistan Standard Time": "Asia/Karachi", "Qyzylorda Standard Time": "Asia/Qyzylorda",
    "India Standard Time": "Asia/Kolkata", "Sri Lanka Standard Time": "Asia/Colombo",
    "Nepal Standard Time": "Asia/Kathmandu", "Central Asia Standard Time": "Asia/Almaty",
    "Bangladesh Standard Time": "Asia/Dhaka", "Omsk Standard Time": "Asia/Omsk",
    "Myanmar Standard Time": "Asia/Yangon", "SE Asia Standard Time": "Asia/Bangkok",
    "Altai Standard Time": "Asia/Barnaul", "W. Mongolia Standard Time": "Asia/Hovd",
    "North Asia Standard Time": "Asia/Krasnoyarsk", "N. Central Asia Standard Time": "Asia/Novosibirsk",
    "Tomsk Standard Time": "Asia/Tomsk", "China Standard Time": "Asia/Shanghai",
    "North Asia East Standard Time": "Asia/Irkutsk", "Singapore Standard Time": "Asia/Singapore",
    "W. Australia Standard Time": "Australia/Perth", "Taipei Standard Time": "Asia/Taipei",
    "Ulaanbaatar Standard Time": "Asia/Ulaanbaatar", "Aus Central W. Standard Time": "Australia/Eucla",
    "Transbaikal Standard Time": "Asia/Chita", "Tokyo Standard Time": "Asia/Tokyo",
    "North Korea Standard Time": "Asia/Pyongyang", "Korea Standard Time": "Asia/Seoul",
    "Yakutsk Standard Time": "Asia/Yakutsk", "Cen. Australia Standard Time": "Australia/Adelaide",
    "AUS Central Standard Time": "Australia/Darwin", "E. Australia Standard Time": "Australia/Brisbane",
    "AUS Eastern Standard Time": "Australia/Sydney", "West Pacific Standard Time": "Pacific/Port_Moresby",
    "Tasmania Standard Time": "Australia/Hobart", "Vladivostok Standard Time": "Asia/Vladivostok",
    "Lord Howe Standard Time": "Australia/Lord_Howe", "Bougainville Standard Time": "Pacific/Bougainville",
    "Russia Time Zone 10": "Asia/Srednekolymsk", "Magadan Standard Time": "Asia/Magadan",
    "Norfolk Standard Time": "Pacific/Norfolk", "Sakhalin Standard Time": "Asia/Sakhalin",
    "Central Pacific Standard Time": "Pacific/Guadalcanal", "Russia Time Zone 11": "Asia/Kamchatka",
    "New Zealand Standard Time": "Pacific/Auckland", "UTC+12": "Etc/GMT-12", "Fiji Standard Time": "Pacific/Fiji",
    "Kamchatka Standard Time": "Asia/Kamchatka", "Chatham Islands Standard Time": "Pacific/Chatham",
    "UTC+13": "Etc/GMT-13", "Tonga Standard Time": "Pacific/Tongatapu", "Samoa Standard Time": "Pacific/Apia",
    "Line Islands Standard Time": "Pacific/Kiritimati",
}


def risolvi_fuso(fuso: str | None) -> _dt.tzinfo | None:
    """Da nome IANA, nome Windows o scostamento fisso a un oggetto tzinfo; None se non riconosciuto."""
    if not fuso:
        return None
    f = fuso.strip()
    if f.upper() in ("UTC", "Z", "GMT"):
        return UTC
    t = f.upper().removeprefix("UTC").removeprefix("GMT").strip()
    if t and t[0] in "+-":
        cifre = t[1:].replace(":", "")
        if cifre.isdigit():
            if len(cifre) <= 2:
                ore, minuti = int(cifre), 0
            else:
                ore, minuti = int(cifre[:-2]), int(cifre[-2:])
            if ore <= 14 and minuti < 60:
                segno = 1 if t[0] == "+" else -1
                return _dt.timezone(segno * _dt.timedelta(hours=ore, minutes=minuti))
        return None
    nome = FUSI_WINDOWS.get(f, f)
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(nome)
    except Exception:
        return None


def adesso() -> str:
    """L'ora corrente in UTC, ISO-8601 con microsecondi (per i registri delle esecuzioni)."""
    d = _dt.datetime.now(UTC)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond:06d}Z"


def epoch_a_iso_secondi(secondi: int | None) -> str | None:
    """Secondi Unix -> testo ISO con microsecondi a zero; 0 e None danno None. Per le date del file system."""
    i = da_epoch(secondi)
    return i.iso if i else None
