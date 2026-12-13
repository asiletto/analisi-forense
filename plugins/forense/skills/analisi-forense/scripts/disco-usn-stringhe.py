#!/usr/bin/env python3
"""Cerca su un flusso grezzo (disco intero, spazio libero) i record USN v2 e il testo attorno a parole chiave.

    img_cat IMG | python3 -I disco-usn-stringhe.py --anni 2024-2025 USN.tsv STRINGHE.txt parola1 parola2 ...

Serve quando il journal $UsnJrnl è stato svuotato o sovrascritto: i record vecchi restano nello spazio
libero. In una sola lettura del disco scrive:
  USN.tsv       i record USN v2 trovati ovunque (allineati a 8 byte), con le colonne
                usn, ora UTC, voce-sequenza, padre-sequenza, motivo, attributi, nome, posizione_nel_flusso
  STRINGHE.txt  le righe di testo (ASCII e UTF-16LE) attorno a ogni parola chiave, con le colonne
                posizione_nel_flusso, A oppure U, testo
La ricerca delle parole è esatta sui byte (senza distinzione tra maiuscole e minuscole), poi si allarga
al testo stampabile attorno: è molto più rapida di un'espressione regolare con prefissi opzionali.

--anni è l'intervallo di date accettato per i record USN (predefinito 2005-2035). Restringerlo agli anni
del caso riduce i falsi positivi; un intervallo sbagliato dà ZERO record senza alcun errore.
I record recuperati dallo spazio libero possono essere doppioni o resti di journal precedenti: nel report
va dichiarato da dove vengono. Solo libreria standard, Python 3.8 o successivo.
"""
import argparse
import datetime
import struct
import sys

BLOCCO = 32 << 20
EPOCA = datetime.datetime(1601, 1, 1)
FIRMA = b'\x00\x00\x02\x00\x00\x00'   # ultimi 2 byte della lunghezza del record + versione 2.0


def contesto_ascii(buf, p, L):
    a = p
    while a > 0 and p - a < 200 and 0x20 <= buf[a - 1] < 0x7f:
        a -= 1
    b = p + L
    while b < len(buf) and b - p < 400 and 0x20 <= buf[b] < 0x7f:
        b += 1
    return a, buf[a:b].decode('latin1')


def contesto_utf16(buf, p, L):
    a = p
    while a > 1 and p - a < 400 and buf[a - 1] == 0 and 0x20 <= buf[a - 2] < 0x7f:
        a -= 2
    b = p + L
    while b + 1 < len(buf) and b - p < 800 and buf[b + 1] == 0 and 0x20 <= buf[b] < 0x7f:
        b += 2
    return a, buf[a:b].decode('utf-16le', 'replace')


def main():
    ap = argparse.ArgumentParser(
        description="Record USN v2 e testo attorno a parole chiave, da un flusso grezzo su standard input.",
        epilog="Esempio: img_cat IMG | python3 -I disco-usn-stringhe.py --anni 2024-2025 usn.tsv stringhe.txt fattura .zip")
    ap.add_argument("usn_tsv", help="file TSV dei record USN da scrivere")
    ap.add_argument("stringhe_txt", help="file delle righe di testo attorno alle parole da scrivere")
    ap.add_argument("parole", nargs="*", help="parole chiave (ASCII) da cercare; nessuna = solo record USN")
    ap.add_argument("--anni", default="2005-2035", metavar="AAAA-AAAA",
                    help="intervallo di anni accettato per le date dei record USN (predefinito 2005-2035)")
    a = ap.parse_args()
    try:
        anno_da, anno_a = (int(x) for x in a.anni.split('-'))
        if anno_da > anno_a:
            raise ValueError
    except ValueError:
        ap.error("--anni vuole la forma AAAA-AAAA, con il primo anno non successivo al secondo")

    def filetime(anno):
        return int((datetime.datetime(anno, 1, 1) - EPOCA).total_seconds()) * 10 ** 7
    T0, T1 = filetime(anno_da), filetime(anno_a + 1)
    try:
        kws = [k.lower().encode('ascii') for k in a.parole]
    except UnicodeEncodeError:
        ap.error("le parole chiave devono essere ASCII")
    kwu = [b''.join(bytes([c, 0]) for c in k) for k in kws]

    r = sys.stdin.buffer
    off = 0
    prev = b''
    n = 0
    ns = 0
    with open(a.usn_tsv, 'w', encoding='utf-8', errors='replace') as out, \
            open(a.stringhe_txt, 'w', encoding='utf-8', errors='replace') as st:
        while True:
            b = r.read(BLOCCO)
            if not b and not prev:
                break
            buf = prev + b
            base = off - len(prev)
            ultimo = len(b) < BLOCCO
            lim = len(buf) - (0 if ultimo else 1024)
            if buf.count(0) != len(buf):
                p = 0
                while True:
                    p = buf.find(FIRMA, p)
                    if p < 0 or p - 2 >= lim:
                        break
                    i = p - 2
                    if i >= 0 and (base + i) % 8 == 0 and i + 60 <= len(buf):
                        rl = struct.unpack_from('<I', buf, i)[0]
                        if 64 <= rl <= 600 and rl % 8 == 0 and i + rl <= len(buf):
                            ref, pref, usn, ts, reason, src, sec, attr, nl, no = struct.unpack_from('<QQqQIIIIHH', buf, i + 8)
                            if no == 60 and 0 < nl <= rl - 60 and nl % 2 == 0 and T0 < ts < T1:
                                try:
                                    name = buf[i + 60:i + 60 + nl].decode('utf-16le')
                                except UnicodeDecodeError:
                                    name = None
                                if name and name.isprintable():
                                    t = (EPOCA + datetime.timedelta(microseconds=ts // 10)).strftime('%Y-%m-%d %H:%M:%S.%f')
                                    out.write('%d\t%s\t%d-%d\t%d-%d\t0x%08x\t0x%x\t%s\t%d\n' % (
                                        usn, t, ref & 0xFFFFFFFFFFFF, ref >> 48, pref & 0xFFFFFFFFFFFF, pref >> 48,
                                        reason, attr, name, base + i))
                                    n += 1
                                    p = i + rl
                                    continue
                    p += 2
                if kws:
                    low = buf.lower()
                    for k, f, tag in [(k, contesto_ascii, 'A') for k in kws] + [(k, contesto_utf16, 'U') for k in kwu]:
                        p = 0
                        fine_prec = -1
                        while True:
                            p = low.find(k, p)
                            if p < 0 or p >= lim:
                                break
                            # ogni posizione è esaminata una volta sola: quelle oltre `lim` passano al blocco successivo
                            inizio, s = f(buf, p, len(k))
                            if inizio > fine_prec:
                                st.write('%d\t%s\t%s\n' % (base + inizio, tag, s))
                                ns += 1
                            fine_prec = inizio + len(s) * (2 if tag == 'U' else 1)
                            p += len(k)
            prev = b'' if ultimo else buf[lim:]
            off += len(b)
    print(n, 'record USN;', ns, 'righe di testo; intervallo di anni', a.anni)


if __name__ == "__main__":
    main()
