# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser `archivi` su dati sintetici (nessuna immagine, nessun dato reale).

    uv run plugins/forense/skills/archivi/prove/prova_archivi.py

Il parser legge gli archivi dall'immagine con icat: qui si provano le sue funzioni (accetta, lavora,
scrivi, _registra, definisci) costruendo gli archivi in memoria e sostituendo la lettura dall'immagine
con un lettore finto (come indicato in CONTRATTO-PARSER.md per i parser in flusso). Si verifica che:
l'archivio venga aperto in memoria, i membri (anche annidati) siano registrati in `sorgente` con
percorso logico e hash, l'hit "Archivi" porti i conteggi giusti, i casi non-sviluppati (OOXML, formato
non espandibile, troppo grande) siano gestiti, e che un membro sia poi rileggibile a valle in memoria.
Tutti i nomi sono d'esempio (utente `mario`). L'annidamento, le bombe e la neutralizzazione dei nomi
sono provati a fondo in lib/prove/prova_lib.py (ProvaArchivio).
"""
import argparse
import hashlib
import io
import subprocess
import sys
import tempfile
import types
import zipfile
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[3] / "lib"))
sys.path.insert(0, str(QUI.parents[1] / "scripts"))
import archivio          # noqa: E402
import casodb            # noqa: E402
import flusso as fc      # noqa: E402
import archivi as A      # noqa: E402


def _args(**over):
    base = dict(archivio_max=1024, profondita_max=8, membri_max=20000, byte_totali_max=2048,
                rapporto_max=500, membro_max=256, per_firma=False)
    base.update(over)
    return types.SimpleNamespace(**base)


def _zip(voci, comprimi=True):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if comprimi else zipfile.ZIP_STORED) as z:
        for n, d in voci.items():
            z.writestr(n, d)
    return buf.getvalue()


class LettoreFinto:
    """Sostituisce fc.Lettore: serve i byte dati in memoria, con la stessa interfaccia usata da lavora."""
    def __init__(self, dati):
        self._d = dati
        self.pos = 0

    def leggi(self, n):
        b = self._d[self.pos:self.pos + n]
        self.pos += len(b)
        return b

    def termina(self):
        return fc.Impronte(len(self._d), hashlib.md5(self._d).hexdigest(), hashlib.sha1(self._d).hexdigest(),
                           hashlib.sha256(self._d).hexdigest(), None, archivio.tipo_da_firma(self._d[:16]))


def _caso(tmp):
    caso = casodb.apri(Path(tmp) / "caso", crea=True)
    img = caso.aggiungi_sorgente("immagine", "disco.E01")
    p = caso.aggiungi_sorgente("partizione", "P3", padre_id=img)
    caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori) VALUES (?, 'P3', 2048, 100)", (p,))
    return caso, p


def prova_accetta():
    acc = A.accetta_fabbrica(_args())
    assert acc({"estensione": "zip", "dimensione": 1000})
    assert acc({"estensione": "tgz", "dimensione": 1000})
    assert not acc({"estensione": "exe", "dimensione": 1000})
    assert not acc({"estensione": "dat", "dimensione": 1000})          # ambiguo: no, senza --per-firma
    acc2 = A.accetta_fabbrica(_args(per_firma=True))
    assert acc2({"estensione": "dat", "dimensione": 1000})             # ambiguo: sì, con --per-firma
    print("  accetta ok")


def prova_apertura_e_registrazione():
    with tempfile.TemporaryDirectory() as tmp:
        caso, p = _caso(tmp)
        interno = _zip({"lettera.txt": b"ciao mondo"})
        root = _zip({"posta.zip": interno, "x64/tool.exe": b"MZ" + b"\x00" * 64, "readme.txt": b"leggimi"})
        perc = "Windows/TEMP/pacco.zip"
        arch = caso.aggiungi_sorgente("file", perc, padre_id=p, voce_mft="55-128-1", dimensione=len(root))
        args = _args()
        tipi = A.definisci(caso, args)
        riga = {"percorso": perc, "nome": "pacco.zip", "dimensione": len(root), "sorgente_id": arch,
                "creato_utc": None, "modificato_utc": None, "accesso_utc": None, "cancellato": 0}
        f = LettoreFinto(root)
        ris = A.lavora(riga, f, args)
        imp = f.termina()
        with caso.inizia_esecuzione(fase="parser", parser="archivi", versione="t", ambito="P3") as es:
            A.scrivi(es, caso, tipi, riga, arch, ris, imp)
        # i membri sono registrati in `sorgente`
        membri = {r["percorso"]: r for r in caso.db.execute(
            "SELECT percorso, tipo, estensione, sha256, padre_id FROM sorgente WHERE tipo='membro_archivio' ORDER BY percorso")}
        attesi = {f"{perc}/posta.zip", f"{perc}/posta.zip/lettera.txt", f"{perc}/x64/tool.exe", f"{perc}/readme.txt"}
        assert set(membri) == attesi, set(membri)
        assert membri[f"{perc}/x64/tool.exe"]["estensione"] == "exe"
        assert membri[f"{perc}/posta.zip/lettera.txt"]["sha256"] == hashlib.sha256(b"ciao mondo").hexdigest()
        # l'hit "Archivi" porta i conteggi
        h = caso.db.execute("SELECT fr.testo, c.nome FROM hit JOIN frammento fr ON fr.hit_id=hit.hit_id "
                            "JOIN campo c ON c.campo_id=fr.campo_id JOIN tipo_artefatto t ON t.tipo_id=hit.tipo_id "
                            "WHERE t.nome='Archivi'").fetchall()
        campi = {nome: testo for testo, nome in h}
        vals = {r[1]: r[0] for r in caso.db.execute(
            "SELECT fr.intero, c.nome FROM hit JOIN frammento fr ON fr.hit_id=hit.hit_id "
            "JOIN campo c ON c.campo_id=fr.campo_id JOIN tipo_artefatto t ON t.tipo_id=hit.tipo_id WHERE t.nome='Archivi'")}
        assert vals.get("Numero di membri") == 4, vals
        assert vals.get("Archivi annidati") == 1, vals
        assert vals.get("Espanso") == 1, vals
        # un membro è rileggibile a valle, in memoria (radice fornita al posto di icat)
        part = caso.partizione("P3")
        righe = fc.righe_membri(caso, part, fc.Perimetro(tutto_il_volume=True), lambda r: True, 1 << 30)
        lett = [r for r in righe if r["percorso"] == f"{perc}/posta.zip/lettera.txt"][0]
        dati = fc.byte_membro(caso, lambda rr: root, lett["sorgente_id"])
        assert dati == b"ciao mondo"
        assert lett["_catena"] == [("zip", "posta.zip"), ("zip", "lettera.txt")]
        # rilancio: nessun doppione
        with caso.inizia_esecuzione(fase="parser", parser="archivi", versione="t", ambito="P3") as es:
            A.scrivi(es, caso, tipi, riga, arch, A.lavora(riga, LettoreFinto(root), args), imp)
        n = caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo='membro_archivio'").fetchone()[0]
        assert n == 4, n
        caso.chiudi()
        print(f"  apertura, registrazione dei membri (4, un annidato), hit 'Archivi', rilettura a valle, nessun doppione ok")


def prova_non_espansi():
    with tempfile.TemporaryDirectory() as tmp:
        caso, p = _caso(tmp)
        args = _args()
        tipi = A.definisci(caso, args)

        def run(nome, dati, perc):
            arch = caso.aggiungi_sorgente("file", perc, padre_id=p, voce_mft=f"{len(perc)}-128-1", dimensione=len(dati))
            riga = {"percorso": perc, "nome": nome, "dimensione": len(dati), "sorgente_id": arch,
                    "creato_utc": None, "modificato_utc": None, "accesso_utc": None, "cancellato": 0}
            f = LettoreFinto(dati)
            ris = A.lavora(riga, f, args)
            with caso.inizia_esecuzione(fase="parser", parser="archivi", versione="t", ambito="P3") as es:
                if ris is not None:
                    A.scrivi(es, caso, tipi, riga, arch, ris, f.termina())
            return ris

        # OOXML: non espanso (lasciato al parser documenti)
        docx = _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
        assert A.lavora({"percorso": "a.docx", "nome": "a.docx", "dimensione": len(docx)}, LettoreFinto(docx), args)["risultato"].pacchetto == "OOXML/OPC"
        # 7z: riconosciuto ma non espandibile
        sette = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 100
        r = run("a.7z", sette, "a.7z")
        assert r.get("_non_espanso") == "7z", r
        # non è un archivio: None
        assert run("a.dat", b"\x00\x01\x02testo", "a.dat") is None
        n = caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo='membro_archivio'").fetchone()[0]
        assert n == 0, n                    # nessun membro registrato per i non espansi
        caso.chiudi()
        print("  non espansi (OOXML, 7z, non-archivio) gestiti, nessun membro registrato ok")


def prova_argomenti():
    """aggiungi_argomenti registra le opzioni con i valori predefiniti attesi."""
    ap = argparse.ArgumentParser()
    A.aggiungi_argomenti(ap)
    a = ap.parse_args([])
    assert a.archivio_max == 1024 and a.profondita_max == 8 and a.membri_max == 20000
    assert a.byte_totali_max == 2048 and a.rapporto_max == 500 and a.membro_max == 256
    assert a.per_firma is False
    lim = A._limiti(a)
    assert isinstance(lim, archivio.Limiti) and lim.byte_totali_max == 2048 << 20
    print("  aggiungi_argomenti e _limiti ok")


def prova_lavora_limiti():
    """Rami di lavora: lettore vuoto -> None; archivio oltre il tetto -> _troppo_grande."""
    args = _args()
    assert A.lavora({"percorso": "x.zip", "nome": "x.zip", "dimensione": 0}, LettoreFinto(b""), args) is None
    piccolo = _args(archivio_max=0)              # tetto = 0: qualunque byte eccede
    root = _zip({"a.txt": b"ciao"})
    v = A.lavora({"percorso": "grande.zip", "nome": "grande.zip", "dimensione": len(root)}, LettoreFinto(root), piccolo)
    assert v.get("_troppo_grande") and v.get("formato") == "zip", v
    print("  lavora: lettore vuoto -> None, oltre il limite -> _troppo_grande ok")


def prova_scrivi_rami():
    """scrivi nei casi non-espansi e con avvisi: troppo grande, pacchetto (OOXML), avvisi dall'esplorazione."""
    with tempfile.TemporaryDirectory() as tmp:
        caso, p = _caso(tmp)
        args = _args()
        tipi = A.definisci(caso, args)

        def scrivi1(perc, nome, v, imp):
            arch = caso.aggiungi_sorgente("file", perc, padre_id=p, voce_mft=f"{len(perc)}-1-1", dimensione=imp.dimensione)
            riga = {"percorso": perc, "nome": nome, "dimensione": imp.dimensione, "sorgente_id": arch,
                    "creato_utc": None, "modificato_utc": None, "accesso_utc": None, "cancellato": 0}
            with caso.inizia_esecuzione(fase="parser", parser="archivi", versione="t", ambito=perc) as es:
                A.scrivi(es, caso, tipi, riga, arch, v, imp)
                rip = es.riepilogo()
            return rip

        # 1) archivio oltre il limite: Espanso = 0, con avviso
        root = _zip({"a.txt": b"ciao"})
        imp = LettoreFinto(root).termina()
        rip = scrivi1("Windows/TEMP/enorme.zip", "enorme.zip",
                      {"_troppo_grande": True, "formato": "zip"}, imp)
        assert rip["n_avvisi"] >= 1, rip

        # 2) OOXML (documento): non espanso, ramo ris.pacchetto
        docx = _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
        v = A.lavora({"percorso": "rel.docx", "nome": "rel.docx", "dimensione": len(docx)}, LettoreFinto(docx), args)
        assert v["risultato"].pacchetto
        scrivi1("Users/mario/rel.docx", "rel.docx", v, LettoreFinto(docx).termina())

        # 3) archivio con un nome da neutralizzare: l'esplorazione produce avvisi (ciclo for a in ris.avvisi)
        traversale = _zip({"../fuga.txt": b"x", "ok.txt": b"y"})
        v3 = A.lavora({"percorso": "Users/mario/trav.zip", "nome": "trav.zip", "dimensione": len(traversale)},
                      LettoreFinto(traversale), args)
        assert v3["risultato"].avvisi, v3
        rip3 = scrivi1("Users/mario/trav.zip", "trav.zip", v3, LettoreFinto(traversale).termina())
        assert rip3["n_avvisi"] >= 1, rip3

        espansi = {r[0]: r[1] for r in caso.db.execute(
            "SELECT s.nome, fr.intero FROM hit JOIN frammento fr ON fr.hit_id=hit.hit_id "
            "JOIN campo c ON c.campo_id=fr.campo_id JOIN tipo_artefatto t ON t.tipo_id=hit.tipo_id "
            "JOIN posizione po ON po.hit_id=hit.hit_id JOIN sorgente s ON s.sorgente_id=po.sorgente_id "
            "WHERE t.nome='Archivi' AND c.nome='Espanso'")}
        assert espansi["enorme.zip"] == 0 and espansi["rel.docx"] == 0, espansi
        caso.chiudi()
        print("  scrivi: troppo grande, pacchetto OOXML, avvisi dall'esplorazione ok")


def prova_archivio_recuperato():
    """Un archivio cancellato e recuperato: hit `recuperato` in ogni ramo di scrivi, membri registrati come cancellati."""
    with tempfile.TemporaryDirectory() as tmp:
        caso, p = _caso(tmp)
        args = _args()
        tipi = A.definisci(caso, args)
        root = _zip({"posta.zip": _zip({"lettera.txt": b"ciao"}), "a.txt": b"x"})
        docx = _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
        casi = [("TEMP/rec.zip", root, None), ("TEMP/enorme.zip", root, {"_troppo_grande": True, "formato": "zip"}),
                ("TEMP/rec.docx", docx, None), ("TEMP/rec.7z", b"7z\xbc\xaf\x27\x1c" + bytes(40), {"_non_espanso": "7z"})]
        for perc, dati, v in casi:
            arch = caso.aggiungi_sorgente("file", perc, padre_id=p, voce_mft=f"{len(perc)}-1-1", dimensione=len(dati), cancellato=1)
            riga = {"percorso": perc, "nome": perc.rsplit("/", 1)[-1], "dimensione": len(dati), "sorgente_id": arch,
                    "creato_utc": None, "modificato_utc": None, "accesso_utc": None, "cancellato": 1}
            ris = v if v is not None else A.lavora(riga, LettoreFinto(dati), args)
            with caso.inizia_esecuzione(fase="parser", parser="archivi", versione="t", ambito=perc) as es:
                A.scrivi(es, caso, tipi, riga, arch, ris, LettoreFinto(dati).termina())
        rec = [r[0] for r in caso.db.execute("SELECT recuperato FROM hit JOIN tipo_artefatto t USING(tipo_id) WHERE t.nome = 'Archivi'")]
        assert rec == [1, 1, 1, 1], rec
        canc = {r[0] for r in caso.db.execute("SELECT cancellato FROM sorgente WHERE tipo = 'membro_archivio'")}
        assert canc == {1}, canc                                    # anche il membro annidato (posta.zip/lettera.txt)
        assert caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo = 'membro_archivio'").fetchone()[0] == 3
        caso.chiudi()
    print("  archivio recuperato: hit recuperato in tutti i rami, membri cancellati ok")


def prova_riga_di_comando_help():
    """Lo script parte come programma (ramo __main__ + fc.principale): --help esce con codice 0."""
    script = QUI.parents[1] / "scripts" / "archivi.py"
    p = subprocess.run(["uv", "run", "--quiet", str(script), "--help"], capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    assert "archivi" in p.stdout.lower() or "usage" in p.stdout.lower()
    print("  avvio da riga di comando (--help) ok")


def main():
    print("Prova del parser archivi (dati sintetici):")
    prova_accetta()
    prova_argomenti()
    prova_apertura_e_registrazione()
    prova_non_espansi()
    prova_lavora_limiti()
    prova_scrivi_rami()
    prova_archivio_recuperato()
    prova_riga_di_comando_help()
    print("Tutte le prove del parser archivi sono passate.")


if __name__ == "__main__":
    main()
