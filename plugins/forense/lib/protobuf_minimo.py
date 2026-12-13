"""protobuf_minimo — decodificatore Protocol Buffers in puro Python, senza .proto compilati né dipendenze.

Serve a leggere i file `protobuf` di Android (usagestats di Android 10+) e a controllare, prima di scrivere un file
su disco, che il suo contenuto sia davvero protobuf. Decodifica solo il livello del "filo" (wire format):

- `campi(dati)` percorre un messaggio e produce `(numero, tipo, valore)`: tipo 0 = varint (intero senza segno),
  1 = 64 bit fissi (intero), 2 = a lunghezza prefissata (`bytes`: stringa, byte o messaggio annidato, che si
  decodifica a sua volta con `campi`), 5 = 32 bit fissi (intero). I gruppi (tipi 3 e 4, obsoleti) non sono ammessi.
- `con_segno(n, bit)` interpreta un varint come intero con segno a 64 o 32 bit (i negativi di int32/int64 sono
  scritti su 10 byte); `testo(b)` decodifica una stringa UTF-8 (byte non validi sostituiti).
- `prefisso_valido(dati, massimo_campo)` dice se un blocco iniziale (anche troncato in fondo) è protobuf plausibile.

Nessun campo è interpretato qui: il significato dei numeri sta nel chiamante (vedi `app.py`). Il decodificatore non
alloca più della dimensione dell'ingresso, non ricorre da solo e rifiuta varint oltre 10 byte, lunghezze che
superano i dati e numeri di campo zero o oltre 2^29-1.
"""
from __future__ import annotations

from typing import Iterator

VARINT, FISSO64, LUNGO, FISSO32 = 0, 1, 2, 5
_NUMERO_MAX = (1 << 29) - 1


class ErroreProtobuf(ValueError):
    """Il dato non è un messaggio protobuf ben formato."""


class Troncato(ErroreProtobuf):
    """Il messaggio finisce a metà di un campo (file troncato)."""


def varint(dati: bytes, pos: int) -> tuple[int, int]:
    """Legge un varint a `pos`: restituisce (valore, posizione successiva)."""
    valore = 0
    scorri = 0
    for i in range(10):
        if pos + i >= len(dati):
            raise Troncato("varint troncato")
        b = dati[pos + i]
        valore |= (b & 0x7F) << scorri
        if not b & 0x80:
            return valore, pos + i + 1
        scorri += 7
    raise ErroreProtobuf("varint di oltre 10 byte")


def campi(dati: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    """I campi di un messaggio, nell'ordine del file: (numero, tipo, valore). Solleva ErroreProtobuf/Troncato."""
    pos = 0
    fine = len(dati)
    while pos < fine:
        tag, pos = varint(dati, pos)
        numero, tipo = tag >> 3, tag & 7
        if numero == 0 or numero > _NUMERO_MAX:
            raise ErroreProtobuf(f"numero di campo {numero} non valido")
        if tipo == VARINT:
            valore, pos = varint(dati, pos)
        elif tipo == FISSO64:
            if pos + 8 > fine:
                raise Troncato("campo a 64 bit troncato")
            valore = int.from_bytes(dati[pos:pos + 8], "little")
            pos += 8
        elif tipo == FISSO32:
            if pos + 4 > fine:
                raise Troncato("campo a 32 bit troncato")
            valore = int.from_bytes(dati[pos:pos + 4], "little")
            pos += 4
        elif tipo == LUNGO:
            lunghezza, pos = varint(dati, pos)
            if pos + lunghezza > fine:
                raise Troncato("campo a lunghezza prefissata troncato")
            valore = bytes(dati[pos:pos + lunghezza])
            pos += lunghezza
        else:
            raise ErroreProtobuf(f"tipo di filo {tipo} non ammesso (gruppi o valore sconosciuto)")
        yield numero, tipo, valore


def con_segno(valore: int, bit: int = 64) -> int:
    """Un varint (senza segno) come intero con segno a `bit` bit (complemento a due)."""
    valore &= (1 << bit) - 1
    return valore - (1 << bit) if valore >> (bit - 1) else valore


def testo(valore: bytes) -> str:
    return valore.decode("utf-8", errors="replace")


def prefisso_valido(dati: bytes, massimo_campo: int = 32, minimo_campi: int = 1) -> bool:
    """True se `dati` comincia come un messaggio protobuf plausibile.

    Ammette un campo finale troncato (il blocco è solo l'inizio del file). Richiede almeno `minimo_campi` campi
    completi, tutti con numero <= `massimo_campo`: un file di byte casuali fallisce quasi subito.
    """
    n = 0
    try:
        for numero, _t, _v in campi(dati):
            if numero > massimo_campo:
                return False
            n += 1
    except Troncato:
        return n >= minimo_campi
    except ErroreProtobuf:
        return False
    return n >= minimo_campi
