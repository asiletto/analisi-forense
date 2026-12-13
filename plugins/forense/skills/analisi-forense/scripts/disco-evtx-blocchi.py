#!/usr/bin/env python3
"""Recupera i blocchi dei registri eventi di Windows (firma ElfChnk) da un flusso grezzo.

    img_cat IMG | python3 -I disco-evtx-blocchi.py USCITA.evtx

Serve quando un registro eventi è stato cancellato o svuotato: i blocchi da 64 KiB restano nello
spazio libero. Legge da standard input (disco intero, partizione, spazio non allocato) e scrive:
  USCITA.evtx      un'intestazione sintetica seguita dai blocchi trovati (allineati a 512 byte nel flusso)
  USCITA.evtx.idx  per ogni blocco: numero progressivo <TAB> posizione in byte nel flusso
Il file prodotto si legge poi con evtx-tutti-i-blocchi.py.

Attenzione: i blocchi vengono da registri diversi mescolati (distinguerli dal campo Channel), possono
essere doppioni o danneggiati. Dopo la lettura ordinare per ora ed EventRecordID, togliere i doppioni
e dichiarare nel report che gli eventi vengono da spazio non allocato.
Solo libreria standard, Python 3.8 o successivo.
"""
import argparse
import struct
import sys

FIRMA, DIM, BLOCCO = b'ElfChnk\x00', 65536, 32 << 20


def main():
    ap = argparse.ArgumentParser(
        description="Recupera i blocchi ElfChnk dei registri eventi di Windows da un flusso grezzo su standard input.",
        epilog="Esempio: img_cat IMG | python3 -I disco-evtx-blocchi.py output/evtx-recuperati.evtx")
    ap.add_argument("uscita", help="file .evtx da scrivere (accanto nasce USCITA.idx con le posizioni)")
    a = ap.parse_args()
    h = bytearray(4096)
    h[0:8] = b'ElfFile\x00'
    struct.pack_into('<IHHH', h, 0x20, 0x80, 1, 3, 0x1000)   # dimensione intestazione, versione 3.1, blocco intestazione 4096
    r = sys.stdin.buffer
    buf = b''
    base = 0
    n = 0
    with open(a.uscita, 'wb') as out, open(a.uscita + '.idx', 'w') as idx:
        out.write(h)
        while True:
            b = r.read(BLOCCO)
            ultimo = not b
            buf += b
            p = 0
            taglio = len(buf) if ultimo else max(0, len(buf) - DIM)
            while True:
                p = buf.find(FIRMA, p)
                if p < 0 or p >= taglio:
                    break
                if (base + p) % 512 == 0 and (p + DIM <= len(buf) or ultimo):
                    out.write(buf[p:p + DIM].ljust(DIM, b'\x00'))
                    idx.write('%d\t%d\n' % (n, base + p))
                    n += 1
                    p += DIM
                    if p > taglio:
                        taglio = min(p, len(buf))
                else:
                    p += 8
            if ultimo:
                break
            base += taglio
            buf = buf[taglio:]
    print(n, 'blocchi ElfChnk')


if __name__ == "__main__":
    main()
