#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = ["python-evtx"]
# ///
"""Converte registri eventi di Windows (.evtx) in testo, una riga XML per evento, leggendo TUTTI i blocchi.

    uv run --script evtx-tutti-i-blocchi.py [-o CARTELLA] FILE.evtx [FILE.evtx ...]

Su un sistema acquisito acceso l'intestazione del file .evtx non è aggiornata e la lettura normale si
ferma ai blocchi che l'intestazione dichiara: possono mancare quasi tutti gli eventi recenti. Questo
script legge ogni blocco con firma ElfChnk presente nel file, anche quelli non contati.

Per ogni FILE scrive FILE.txt (cioè NOME.evtx.txt) accanto all'input, oppure nella cartella indicata
con -o. L'input deve essere una copia estratta in una cartella di output, mai un file tra le evidenze.
A schermo stampa, per ogni file: eventi letti, errori, nome. Un numero di errori diverso da zero o zero
eventi su un file non vuoto vanno guardati prima di concludere qualcosa.

L'uscita non è ordinata e i blocchi non contati possono contenere residui o doppioni: ordinare per ora
ed EventRecordID, togliere i doppioni, e nel conteggio dichiarare che comprende quei blocchi.
Dipendenza: python-evtx (dichiarata qui sopra, la installa uv in un ambiente temporaneo).
"""
import argparse
import os
import re
import sys


def main():
    ap = argparse.ArgumentParser(
        description="Converte file .evtx in testo (una riga XML per evento) leggendo tutti i blocchi, anche quelli non contati nell'intestazione.",
        epilog="Esempio: uv run --script evtx-tutti-i-blocchi.py output/evtx/*.evtx")
    ap.add_argument("file", nargs="+", help="file .evtx (copie estratte, non le evidenze)")
    ap.add_argument("-o", "--cartella-uscita", metavar="CARTELLA",
                    help="dove scrivere i .txt (predefinito: accanto a ciascun file)")
    a = ap.parse_args()
    try:
        import Evtx.Evtx as evtx
    except ImportError:
        sys.exit("manca il modulo python-evtx: lanciare lo script con `uv run --script`, oppure installare python-evtx")
    if a.cartella_uscita:
        os.makedirs(a.cartella_uscita, exist_ok=True)
    esito = 0
    for p in a.file:
        nome = os.path.basename(p)
        dest = os.path.join(a.cartella_uscita, nome + '.txt') if a.cartella_uscita else p + '.txt'
        n = 0
        guasti = 0
        try:
            with open(dest, 'w', encoding='utf-8', errors='replace') as out, evtx.Evtx(p) as log:
                fh = log.get_file_header()
                for ch in fh.chunks(include_inactive=True):
                    try:
                        if ch.magic() != 'ElfChnk\x00':
                            continue
                        for r in ch.records():
                            try:
                                out.write(re.sub(r'\s*\n\s*', ' ', r.xml()).strip() + '\n')
                                n += 1
                            except Exception:
                                guasti += 1
                    except Exception:
                        guasti += 1
        except Exception as e:
            print('ERRORE', nome, type(e).__name__, e, file=sys.stderr)
            esito = 1
            continue
        print(n, guasti, nome)
    sys.exit(esito)


if __name__ == "__main__":
    main()
