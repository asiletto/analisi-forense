#!/usr/bin/env python3
"""Stringhe ASCII e UTF-16LE da un flusso (standard input), in ordine di posizione.

Serve a esaminare un file senza scriverlo su disco:
    icat -o SETTORE IMG VOCE | python3 -I stringhe-flusso.py 8
e funziona anche su un file vero:
    python3 -I stringhe-flusso.py 8 < FILE

Uscita, una riga per stringa: offset_esadecimale<TAB>codifica<TAB>stringa
(codifica = ascii oppure utf16). Solo libreria standard, Python 3.8 o successivo.
"""
import argparse
import re
import sys

BLOCCO, CODA = 16 << 20, 1 << 16


def main():
    ap = argparse.ArgumentParser(
        description="Stringhe ASCII e UTF-16LE da standard input, in ordine di posizione.",
        epilog="Esempio: icat -o SETTORE IMG VOCE | python3 -I stringhe-flusso.py 8")
    ap.add_argument("lunghezza", nargs="?", type=int, default=6,
                    help="lunghezza minima in caratteri (predefinita: 6)")
    a = ap.parse_args()
    n = a.lunghezza
    if n < 1:
        ap.error("la lunghezza minima deve essere almeno 1")
    rx = re.compile(rb'(?:[\x20-\x7e]\x00){%d,}|[\x20-\x7e]{%d,}' % (n, n))
    r = sys.stdin.buffer
    w = sys.stdout
    base = 0
    buf = b''
    while True:
        b = r.read(BLOCCO)
        ultimo = not b
        buf += b
        lim = len(buf) if ultimo else max(0, len(buf) - CODA)
        taglio = lim
        for m in rx.finditer(buf):
            if m.start() >= lim:
                break
            if m.end() >= len(buf) and not ultimo:   # la stringa continua nel blocco successivo
                taglio = m.start()
                break
            g = m.group()
            u = len(g) > 1 and g[1] == 0
            w.write("%#x\t%s\t%s\n" % (base + m.start(), 'utf16' if u else 'ascii',
                                        g.decode('utf-16-le' if u else 'ascii')))
            taglio = max(lim, m.end())
        if ultimo:
            break
        base += taglio
        buf = buf[taglio:]


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.exit(0)
