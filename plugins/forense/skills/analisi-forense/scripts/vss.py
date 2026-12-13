#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = ["libewf-python", "libvshadow-python", "pytsk3"]
# ///
"""Legge una copia shadow (VSS) di un volume NTFS dentro un'immagine di disco, in sola lettura.

    uv run --script vss.py IMMAGINE SETTORE_INIZIO NUMERO_COPIA info
    uv run --script vss.py IMMAGINE SETTORE_INIZIO NUMERO_COPIA fls
    uv run --script vss.py IMMAGINE SETTORE_INIZIO NUMERO_COPIA ls PERCORSO
    uv run --script vss.py IMMAGINE SETTORE_INIZIO NUMERO_COPIA cat PERCORSO
    uv run --script vss.py IMMAGINE SETTORE_INIZIO NUMERO_COPIA cat VOCE [NOME_FLUSSO]

IMMAGINE        file E01 (il primo segmento) oppure immagine grezza (raw/dd)
SETTORE_INIZIO  primo settore della partizione NTFS, come lo dà mmls (settori da 512 byte)
NUMERO_COPIA    1, 2, ... nell'ordine di `info` (per `info` va indicato comunque: basta 1)

info  elenca le copie: numero, identificativo, data di creazione, dimensione
fls   elenco ricorsivo: tipo, voce, dimensione, creazione, modifica, accesso (UTC), percorso
ls    contenuto di una cartella, stesse colonne
cat   contenuto di un file su standard output; con un numero di voce e un nome di flusso legge il
      flusso con nome (per esempio la voce di $Extend/$UsnJrnl e il flusso $J)

`cat` scrive su standard output: per file che possono essere ostili usarlo solo in flusso
(`... cat PERCORSO | sha256sum`), senza salvarli sul disco della postazione.

Stato delle prove: la lettura da E01 è stata usata su casi reali; la lettura da immagine grezza usa
lo stesso codice ma non è stata provata su un'evidenza: controllare il primo risultato con una
seconda fonte. Contiene un adattamento per le partizioni più lunghe del volume NTFS (vedi il commento
nel codice): va dichiarato nel registro delle attività.
Dipendenze (dichiarate qui sopra): libewf-python, libvshadow-python, pytsk3. Sono moduli compilati:
alla prima esecuzione uv può doverli costruire (servono un compilatore C e la rete).
"""
import argparse
import datetime
import os
import sys


def main():
    ap = argparse.ArgumentParser(
        description="Legge una copia shadow (VSS) di un volume NTFS dentro un'immagine E01 o grezza, in sola lettura.",
        epilog="Esempi: vss.py disco.E01 2048 1 info | vss.py disco.E01 2048 1 ls 'Users' | "
               "vss.py disco.E01 2048 1 cat 'Windows/System32/config/SAM' > output/vss/SAM")
    ap.add_argument("immagine", help="file E01 (primo segmento) o immagine grezza")
    ap.add_argument("settore", type=int, help="primo settore della partizione NTFS (da mmls)")
    ap.add_argument("copia", type=int, help="numero della copia shadow, da 1")
    ap.add_argument("comando", choices=["info", "fls", "ls", "cat"])
    ap.add_argument("argomento", nargs="?", help="percorso (ls, cat) o numero di voce (cat)")
    ap.add_argument("flusso", nargs="?", help="nome del flusso alternativo, solo con cat e numero di voce")
    a = ap.parse_args()
    if a.comando in ("ls", "cat") and a.argomento is None:
        ap.error("%s vuole un percorso (o, per cat, un numero di voce)" % a.comando)
    if not os.path.isfile(a.immagine):
        sys.exit("immagine non trovata: %s" % a.immagine)

    try:
        import pyvshadow
        import pytsk3
    except ImportError as e:
        sys.exit("manca un modulo (%s): lanciare lo script con `uv run --script`" % e.name)

    if a.immagine.lower().endswith(('.e01', '.ex01', '.s01')):
        try:
            import pyewf
        except ImportError:
            sys.exit("manca il modulo pyewf (libewf-python): lanciare lo script con `uv run --script`")
        h = pyewf.handle()
        h.open(pyewf.glob(a.immagine))
    else:
        class Grezza:
            def __init__(s, percorso):
                s.f = open(percorso, 'rb')
                s.dim = os.path.getsize(percorso)

            def seek(s, o):
                s.f.seek(o)

            def read(s, n):
                return s.f.read(n)

            def get_media_size(s):
                return s.dim
        h = Grezza(a.immagine)

    class Partizione:
        """La partizione vista come file, per libvshadow."""

        def __init__(s, h, off):
            s.h, s.off, s.pos = h, off, 0

        def seek(s, o, w=0):
            s.pos = o if w == 0 else (s.pos + o if w == 1 else s.h.get_media_size() - s.off + o)

        def tell(s):
            return s.pos

        def read(s, size):
            s.h.seek(s.off + s.pos)
            d = s.h.read(size)
            # La libreria cerca la copia del settore di avvio subito dopo l'ultimo settore dichiarato da NTFS;
            # se la partizione è più grande, lì ci sono zeri: in quel solo caso si restituisce il settore di
            # avvio primario.
            if size == 512 and s.pos > 0 and d == bytes(512):
                s.h.seek(s.off)
                b0 = s.h.read(512)
                fine = int.from_bytes(b0[0x28:0x30], 'little') * 512
                if s.pos == fine + 512 or s.pos == fine:
                    d = b0
            s.pos += len(d)
            return d

        def get_offset(s):
            return s.pos

        def get_size(s):
            return s.h.get_media_size() - s.off

    v = pyvshadow.volume()
    try:
        v.open_file_object(Partizione(h, a.settore * 512))
    except Exception as e:
        sys.exit("nessun volume con copie shadow al settore %d: %s" % (a.settore, e))
    if a.comando == 'info':
        for i in range(v.number_of_stores):
            st = v.get_store(i)
            print(i + 1, st.identifier, st.creation_time, st.size)
        print(v.number_of_stores, 'copie shadow', file=sys.stderr)
        return
    if not 1 <= a.copia <= v.number_of_stores:
        sys.exit("copia %d inesistente: le copie sono %d" % (a.copia, v.number_of_stores))
    st = v.get_store(a.copia - 1)

    class Immagine(pytsk3.Img_Info):
        def __init__(s, st):
            s.st = st
            super().__init__(url='', type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(s):
            pass

        def read(s, off, size):
            s.st.seek(off)
            return s.st.read(size)

        def get_size(s):
            return s.st.size

    fs = pytsk3.FS_Info(Immagine(st))

    def t(x):
        if not x:
            return '-'
        return datetime.datetime.fromtimestamp(x, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    def riga(pfx, e):
        m = e.info.meta
        nm = e.info.name.name.decode('utf-8', 'replace')
        if m is None:
            return "?\t-\t-\t-\t-\t-\t%s%s" % (pfx, nm)
        k = 'd' if m.type == pytsk3.TSK_FS_META_TYPE_DIR else 'r'
        return "%s\t%s\t%s\t%s\t%s\t%s\t%s%s" % (k, m.addr, m.size, t(m.crtime), t(m.mtime), t(m.atime), pfx, nm)

    def visita(d, pfx, viste):
        for e in d:
            nm = e.info.name.name
            if nm in (b'.', b'..'):
                continue
            print(riga(pfx, e))
            m = e.info.meta
            if m is not None and m.type == pytsk3.TSK_FS_META_TYPE_DIR and m.addr not in viste:
                viste.add(m.addr)
                try:
                    visita(e.as_directory(), pfx + nm.decode('utf-8', 'replace') + '/', viste)
                except Exception:
                    pass

    def scrivi(f, dim, tipo=None, ident=None):
        o = 0
        w = sys.stdout.buffer
        while o < dim:
            if tipo is None:
                d = f.read_random(o, min(1 << 20, dim - o))
            else:
                d = f.read_random(o, min(1 << 20, dim - o), tipo, ident)
            if not d:
                break
            w.write(d)
            o += len(d)
        if o != dim:
            print("ATTENZIONE: letti %d byte su %d" % (o, dim), file=sys.stderr)

    if a.comando == 'fls':
        visita(fs.open_dir('/'), '', set())
    elif a.comando == 'ls':
        for e in fs.open_dir(a.argomento):
            print(riga('', e))
    elif a.comando == 'cat':
        if a.argomento.isdigit():
            f = fs.open_meta(int(a.argomento))
            if a.flusso:
                trovato = False
                for at in f:
                    if at.info.name and at.info.name.decode() == a.flusso:
                        trovato = True
                        scrivi(f, at.info.size, at.info.type, at.info.id)
                if not trovato:
                    sys.exit("flusso %s non trovato nella voce %s" % (a.flusso, a.argomento))
                return
        else:
            if a.flusso:
                sys.exit("il flusso con nome richiede il numero di voce, non il percorso (lo dà `ls`)")
            f = fs.open(a.argomento)
        scrivi(f, f.info.meta.size)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.exit(0)
