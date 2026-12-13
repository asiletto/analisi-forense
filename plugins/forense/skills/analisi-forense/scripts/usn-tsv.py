#!/usr/bin/env python3
"""Converte un flusso $UsnJrnl:$J di NTFS (standard input) in una tabella TSV.

    icat -o SETTORE IMG VOCE-128-N | python3 -I usn-tsv.py USCITA.tsv

Colonne (senza riga di intestazione):
    usn, ora UTC, voce-sequenza, padre-sequenza, motivo (esadecimale), attributi (esadecimale), nome
Legge solo i record USN versione 2.0; salta le zone a zeri (il journal è un file sparso).
Stampa a schermo il numero di record scritti: zero record su un journal non vuoto è un guasto,
non un'assenza. Solo libreria standard, Python 3.8 o successivo.
"""
import argparse
import datetime
import struct
import sys

EPOCA = datetime.datetime(1601, 1, 1)


def main():
    ap = argparse.ArgumentParser(
        description="Converte $UsnJrnl:$J (standard input) in TSV: usn, ora UTC, voce-seq, padre-seq, motivo, attributi, nome.",
        epilog="Esempio: icat -o SETTORE IMG VOCE-128-N | python3 -I usn-tsv.py USCITA.tsv")
    ap.add_argument("uscita", help="file TSV da scrivere (in una cartella di output, mai tra le evidenze)")
    a = ap.parse_args()
    r = sys.stdin.buffer
    n = 0
    buf = b''
    with open(a.uscita, 'w', encoding='utf-8', errors='replace') as out:
        while True:
            b = r.read(16 << 20)
            if not b:
                break
            if not buf and b.count(0) == len(b):
                continue
            buf += b
            i = 0
            L = len(buf)
            while i + 60 <= L:
                rl, maj, mn = struct.unpack_from('<IHH', buf, i)
                if maj != 2 or mn != 0 or rl < 64 or rl > 600 or rl % 8:
                    i += 8
                    continue
                if i + rl > L:
                    break
                ref, pref, usn, ts, reason, src, sec, attr, nl, no = struct.unpack_from('<QQqQIIIIHH', buf, i + 8)
                if no != 60 or nl > rl - 60:
                    i += 8
                    continue
                name = buf[i + 60:i + 60 + nl].decode('utf-16le', 'replace')
                name = name.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
                try:
                    t = (EPOCA + datetime.timedelta(microseconds=ts // 10)).strftime('%Y-%m-%d %H:%M:%S.%f')
                except OverflowError:
                    i += 8
                    continue
                out.write('%d\t%s\t%d-%d\t%d-%d\t0x%08x\t0x%x\t%s\n' % (
                    usn, t, ref & 0xFFFFFFFFFFFF, ref >> 48, pref & 0xFFFFFFFFFFFF, pref >> 48, reason, attr, name))
                n += 1
                i += rl
            buf = buf[i:]
            if len(buf) > 4096 and buf.count(0) == len(buf):
                buf = b''
    print(n, 'record')


if __name__ == "__main__":
    main()
