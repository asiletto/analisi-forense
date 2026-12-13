"""ricerca — normalizzazione del testo per l'indice di ricerca (FTS5) e costruzione delle interrogazioni.

Solo libreria standard. Lo usano `indice.py` (che scrive l'indice) e `cerca.py` (che lo interroga):
è importante che i due lati normalizzino allo stesso modo, per questo sta qui.

Difetti di ricerca osservati nello strumento di riferimento che questa normalizzazione evita:

  - un numero scritto con spazi, punti o trattini ("333 123 4567", "333-123-4567", "4111 1111 1111 1111",
    un IBAN a gruppi, un GUID, un MAC) non si trova se lo si cerca senza separatori, e viceversa.
    Qui, accanto ai token originali, l'indice contiene il token "compatto" (solo cifre e lettere, senza
    separatori) e la ricerca di un numero cerca sia la forma a gruppi sia quella compatta.
  - maiuscole e accenti: l'indice ricade su FTS5 `unicode61 remove_diacritics 2` (casefold e senza accenti);
    il testo viene prima portato in forma NFKC (caratteri a larghezza piena, legature, ecc.).
  - i percorsi Windows si cercano per parti: il tokenizzatore spezza su `\\`, `/`, `.`, `_`, `-`, quindi
    "downloads", "x.exe" (frase di due token) o "Users\\mario\\Downloads" (frase di tre) funzionano.
  - gli URL si cercano per host e per parametro: ogni URL trovato nel testo aggiunge la colonna `host`
    (nome del server, anche in forma Unicode se era punycode) e la colonna `parametri` (coppie
    nome/valore della query e del frammento, decodificate dai %xx e dai '+').

Che cosa NON fa: nessun stemming, nessuna ricerca per assonanza, nessun OCR; i campi data e i numeri
senza ruolo non sono indicizzati (solo i testi, gli elenchi e gli identificativi di evento).
"""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import parse_qsl, unquote_plus, urlsplit

MAX_CARATTERI_HIT = 120_000        # tetto del testo indicizzato per un hit
MIN_CIFRE_COMPATTO = 6             # sotto questa lunghezza un numero resta un token normale

# gruppi di cifre separati da spazio, punto, trattino o barra: telefoni, carte, date, matricole
_RE_NUMERO = re.compile(r"(?<![\w.\-/+])\+?\d{1,8}(?:[ .\-/]\d{1,8}){1,10}(?![\w])")
_RE_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_RE_GUID = re.compile(r"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b")
_RE_MAC = re.compile(r"(?<![0-9A-Fa-f:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:\-])")
_RE_IBAN = re.compile(r"\b[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){2,7}(?: ?[A-Za-z0-9]{1,3})?\b")
_RE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://[^\s\"'<>\\^`{|}]+")
_RE_EMAIL = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
_RE_TOKEN = re.compile(r"[^\W_]+", re.UNICODE)       # come unicode61: lettere e cifre; '_' separa
_RE_SOLO_NUMERO = re.compile(r"^\+?\d[\d .\-/]*\d$")


def nfkc(testo: str) -> str:
    return unicodedata.normalize("NFKC", testo)


def senza_accenti(testo: str) -> str:
    """Minuscolo e senza segni diacritici (per costruire le interrogazioni)."""
    d = unicodedata.normalize("NFKD", nfkc(testo))
    return "".join(c for c in d if not unicodedata.combining(c)).casefold()


def token(testo: str) -> list[str]:
    """I token di un testo, come li vede il tokenizzatore dell'indice (minuscoli, senza accenti)."""
    return _RE_TOKEN.findall(senza_accenti(testo))


def compatta(testo: str) -> str:
    """Solo lettere e cifre, minuscole: '333-123-4567' -> '3331234567'."""
    return "".join(token(testo))


def numeri_compatti(testo: str) -> list[str]:
    """Le forme compatte dei numeri a gruppi, GUID, MAC e IBAN presenti nel testo (senza doppioni, nell'ordine)."""
    trovati: dict[str, None] = {}
    for m in _RE_NUMERO.finditer(testo):
        s = m.group(0)
        if _RE_IPV4.match(s):
            continue
        c = compatta(s)
        if MIN_CIFRE_COMPATTO <= len(c) <= 40:
            trovati[c] = None
        # prefisso internazionale ("+39 333 123 4567"): si indicizza anche il numero senza il primo gruppo
        gruppi = re.split(r"[ .\-/]", s.lstrip("+"))
        if s.startswith("+") and len(gruppi) > 2 and len(gruppi[0]) <= 3:
            resto = compatta("".join(gruppi[1:]))
            if len(resto) >= MIN_CIFRE_COMPATTO:
                trovati[resto] = None
    for rx in (_RE_GUID, _RE_MAC, _RE_IBAN):
        for m in rx.finditer(testo):
            c = compatta(m.group(0))
            if len(c) >= 12:
                trovati[c] = None
    return list(trovati)


def _host_unicode(host: str) -> str | None:
    if "xn--" not in host:
        return None
    try:
        u = host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return None
    return u if u != host else None


def url_in(testo: str) -> list[tuple[str, str, str]]:
    """Per ogni URL nel testo: (url, host, parametri). Host in minuscolo (con la forma Unicode se era punycode);
    parametri = coppie nome/valore decodificate, 'q hello world id 12'."""
    risultati = []
    for m in _RE_URL.finditer(testo):
        url = m.group(0).rstrip(".,;:)]'\"")
        try:
            u = urlsplit(url)
            host = (u.hostname or "").lower()
        except ValueError:
            continue
        extra = _host_unicode(host)
        if extra:
            host = f"{host} {extra}"
        coppie = []
        for parte in (u.query, u.fragment if "=" in u.fragment else ""):
            for nome, valore in parse_qsl(parte, keep_blank_values=True):
                coppie.append(f"{nome} {valore}".strip())
        risultati.append((url, host, " ".join(coppie)))
    return risultati


def documento(valori: list[str], tipo: str, sorgente: str | None, host_noti: list[str] | None = None) -> dict[str, str]:
    """Le colonne di `ricerca_fts` per un hit: testo, host, parametri, sorgente, tipo.

    valori      i testi dei campi dell'hit (già in forma di stringa; gli elenchi vanno passati appiattiti)
    host_noti   valori dei campi con ruolo 'host' (nomi di macchina, domini)
    """
    grezzo = "\n".join(v for v in valori if v)
    if len(grezzo) > MAX_CARATTERI_HIT:
        grezzo = grezzo[:MAX_CARATTERI_HIT]
    grezzo = nfkc(grezzo)
    aggiunte: list[str] = []
    hosts: list[str] = list(host_noti or [])
    parametri: list[str] = []
    aggiunte.extend(numeri_compatti(grezzo))
    if "://" in grezzo:
        for url, host, par in url_in(grezzo):
            if host:
                hosts.append(host)
            if par:
                parametri.append(par)
            decodificato = unquote_plus(url)
            if decodificato != url:
                aggiunte.append(decodificato)
    if "@" in grezzo:
        hosts.extend(m.group(1).lower() for m in _RE_EMAIL.finditer(grezzo))
    return {
        "testo": grezzo + ("\n" + " ".join(aggiunte) if aggiunte else ""),
        "host": " ".join(dict.fromkeys(nfkc(h) for h in hosts if h)),
        "parametri": " ".join(parametri),
        "sorgente": nfkc(sorgente or ""),
        "tipo": nfkc(tipo or ""),
    }


# --------------------------------------------------------------------------- interrogazioni

def _virgolette(testo: str) -> str:
    return '"' + testo.replace('"', '""') + '"'


def _frase(parole: list[str], prefisso: bool = False) -> str:
    return _virgolette(" ".join(parole)) + ("*" if prefisso else "")


def _scomponi(testo: str) -> list[tuple[str, bool]]:
    """Dal testo dell'utente a elementi (testo, tra_virgolette): le virgolette doppie delimitano frasi."""
    elementi, corrente, dentro = [], "", False
    for c in testo:
        if c == '"':
            if corrente.strip() or dentro:
                elementi.append((corrente.strip(), dentro))
            corrente, dentro = "", not dentro
        elif c.isspace() and not dentro:
            if corrente.strip():
                elementi.append((corrente.strip(), False))
            corrente = ""
        else:
            corrente += c
    if corrente.strip():
        elementi.append((corrente.strip(), dentro))
    return [(t, q) for t, q in elementi if t]


def _termine(testo: str, tra_virgolette: bool, prefisso_globale: bool) -> str | None:
    """Un termine dell'utente come espressione FTS5, o None se non contiene alcun token."""
    prefisso = prefisso_globale or (testo.endswith("*") and not tra_virgolette)
    testo = testo.rstrip("*") if not tra_virgolette else testo
    parole = token(testo)
    if not parole:
        return None
    if not tra_virgolette and not prefisso and _RE_SOLO_NUMERO.match(testo.strip()):
        c = compatta(testo)
        if len(c) >= MIN_CIFRE_COMPATTO and len(parole) > 1:
            return f"({_frase(parole)} OR {_virgolette(c)})"
    return _frase(parole, prefisso)


def interroga(testo: str, modo: str = "parola") -> str:
    """Dal testo scritto dall'utente all'espressione MATCH di FTS5.

    modo:
      parola    tutte le parole (AND). `abc*` = prefisso. "tra virgolette" = frase. Un termine con separatori
                dentro (x.exe, Users\\mario, 333-123-4567) diventa una frase; un numero a gruppi cerca anche la
                forma compatta.
      frase     l'intero testo come un'unica frase
      prefisso  ogni parola come prefisso
      numero    il numero in tutte le sue forme: a gruppi e compatta
      host      solo nella colonna `host` (nome del server dell'URL, nome di macchina, dominio della posta)
      parametro solo nella colonna `parametri`: 'nome=valore' o solo 'valore'
    Solleva ValueError se non resta alcun token da cercare.
    """
    if modo == "frase":
        parole = token(testo)
        if not parole:
            raise ValueError("nessun termine da cercare")
        return _frase(parole)
    if modo == "numero":
        parole = token(testo)
        c = compatta(testo)
        if not c:
            raise ValueError("nessun numero da cercare")
        forme = [_virgolette(c)]
        if len(parole) > 1:
            forme.append(_frase(parole))
        return "(" + " OR ".join(forme) + ")"
    if modo == "host":
        parole = token(testo.replace("*", " "))
        if not parole:
            raise ValueError("nessun host da cercare")
        return "host : " + _frase(parole, testo.rstrip().endswith("*"))
    if modo == "parametro":
        parole = token(testo.replace("*", " "))
        if not parole:
            raise ValueError("nessun parametro da cercare")
        return "parametri : " + _frase(parole, testo.rstrip().endswith("*"))
    termini = []
    for t, q in _scomponi(testo):
        espr = _termine(t, q, modo == "prefisso")
        if espr:
            termini.append(espr)
    if not termini:
        raise ValueError("nessun termine da cercare")
    return " AND ".join(termini)
