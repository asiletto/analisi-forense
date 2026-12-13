# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove di fat_cancellati.py: date e file cancellati su volumi FAT12/16/32 ed exFAT.

    uv run plugins/forense/lib/prove/prova_fat_cancellati.py

Dati inventati. Tre livelli:
  - funzioni pure (scostamento exFAT, conversione delle date, lettura di istat/blkstat, valutazione dell'affidabilità);
  - `normalizza_date` e `analizza_cancellati` su un caso vero con un'immagine FINTA (istat, blkstat, fsstat e i
    byte delle voci exFAT sono costruiti in codice): tutti i rami, compresi i casi che un volume reale produce solo
    con una sovrascrittura voluta;
  - un volume FAT16 vero (costruito in codice, letto da The Sleuth Kit) enumerato dallo script `enumera.py`:
    date senza fuso (colonne UTC vuote, originale negli attributi), con fuso, completamento dopo `--fuso`, e un
    file cancellato il cui cluster iniziale viene poi marcato come riusato (Bassa, esclusa dai parser di formato).
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

QUI = Path(__file__).resolve()
sys.path.insert(0, str(QUI.parents[1]))                                          # lib/
sys.path.insert(0, str(QUI.parents[2] / "skills" / "artefatti-windows" / "prove"))   # sintetici.py

import casodb            # noqa: E402
import fat_cancellati as fc   # noqa: E402
import flusso            # noqa: E402
import immagine          # noqa: E402
import sintetici as S    # noqa: E402


class EsFinto:
    def __init__(self):
        self.avvisi = []

    def avviso(self, messaggio, sorgente_id=None, dove=None):
        self.avvisi.append((messaggio, sorgente_id, dove))


class ProvaFunzioniPure(unittest.TestCase):
    def test_tipo_fat(self):
        self.assertEqual(fc.tipo_fat("FAT32"), "fat")
        self.assertEqual(fc.tipo_fat("fat12"), "fat")
        self.assertEqual(fc.tipo_fat("FAT16"), "fat")
        self.assertEqual(fc.tipo_fat("exFAT"), "exfat")
        self.assertIsNone(fc.tipo_fat("NTFS"))
        self.assertIsNone(fc.tipo_fat(None))

    def test_scostamento_exfat(self):
        self.assertIsNone(fc.scostamento_exfat(0x00))          # non valido
        self.assertEqual(fc.scostamento_exfat(0x80), 0)        # UTC dichiarato
        self.assertEqual(fc.scostamento_exfat(0x84), 60)       # +01:00
        self.assertEqual(fc.scostamento_exfat(0x88), 120)      # +02:00
        self.assertEqual(fc.scostamento_exfat(0xFC), -60)      # -01:00
        self.assertEqual(fc.scostamento_exfat(0xD0), -720)     # -12:00

    def test_posizioni_exfat(self):
        self.assertEqual(fc.primo_settore_dati_exfat("* Data Area: 4096 - 131071\n** Cluster Heap: 4096 - 131071\n"), 4096)
        self.assertIsNone(fc.primo_settore_dati_exfat("niente"))
        self.assertEqual(fc.posizione_voce_exfat(695, 4096), (4139, 128))
        self.assertEqual(fc.posizione_voce_exfat(3, 4096), (4096, 0))
        self.assertEqual(fc.posizione_voce_exfat(18, 10, 1024), (10, 480))

    def test_converti_data(self):
        d = "2024-03-05T10:11:12.000000Z"
        self.assertEqual(fc.converti_data(None, None, "Europe/Rome"), (None, None))
        self.assertEqual(fc.converti_data(d, 60, None), ("2024-03-05T09:11:12.000000Z", None))     # scostamento dichiarato
        self.assertEqual(fc.converti_data(d, 0, "Europe/Rome"), (d, None))                          # UTC dichiarato: il fuso non conta
        self.assertEqual(fc.converti_data(d, -330, None), ("2024-03-05T15:41:12.000000Z", None))
        self.assertEqual(fc.converti_data(d, None, "Europe/Rome"), ("2024-03-05T09:11:12.000000Z", "2024-03-05 10:11:12"))
        self.assertEqual(fc.converti_data("2024-07-05T10:11:12.000000Z", None, "Europe/Rome")[0], "2024-07-05T08:11:12.000000Z")
        self.assertEqual(fc.converti_data(d, None, None), (None, "2024-03-05 10:11:12"))           # fuso ignoto: mai UTC finto
        self.assertEqual(fc.converti_data(d, None, "Fuso/Inesistente"), (None, "2024-03-05 10:11:12"))

    def test_leggi_istat(self):
        t = ("Directory Entry: 604\nNot Allocated\nSize: 5000\nName: _ANCEL~1.DOC\n\nSectors:\n"
             "2110 2111 2112 2113\n2114 2115 0 0\n")
        self.assertEqual(fc.leggi_istat(t), {"settori": [2110, 2111, 2112, 2113, 2114, 2115], "dimensione": 5000})
        self.assertEqual(fc.leggi_istat("Size: 0\n"), {"settori": [], "dimensione": 0})

    def test_leggi_blkstat(self):
        self.assertTrue(fc.leggi_blkstat("Sector: 2159\nAllocated\nCluster: 111\n"))
        self.assertTrue(fc.leggi_blkstat("Sector: 2000\nAllocated (Meta)\n"))
        self.assertFalse(fc.leggi_blkstat("Sector: 2193\nNot Allocated\nCluster: 145\n"))
        self.assertIsNone(fc.leggi_blkstat("boh"))

    def test_valuta(self):
        v = fc.valuta
        s = list(range(100, 110))                                # 10 settori, cluster = settore
        self.assertEqual(v([], 5000, 512, 512, None)[0], "Bassa")
        self.assertEqual(v(s, 5000, 512, 512, True)[0], "Bassa")                 # cluster iniziale riusato
        a, m = v(s[:1], 5000, 512, 512, False)
        self.assertEqual(a, "Bassa")
        self.assertIn("1 settori su 10", m)                                      # troncato
        self.assertEqual(v(s, 5000, 512, 512, False, {"altro.bin": (105, {105, 106})})[0], "Bassa")   # contiene l'inizio dell'altro
        self.assertEqual(v(s, 5000, 512, 512, False, {"altro.bin": (500, {500})})[0], "Media")       # nessuna sovrapposizione
        self.assertEqual(v(s, 5000, 512, 512, False, {"altro.bin": (100, {100, 101})})[0], "Bassa")  # stesso inizio
        self.assertEqual(v(s, 5000, 512, 512, False, {"altro.bin": (95, {95, 96, 105})})[0], "Bassa")  # coda in comune, inizi estranei
        # il file il cui inizio cade nell'intervallo dell'altro (e non viceversa) è quello "in mezzo": il suo inizio è dichiarato
        self.assertEqual(v(s[5:], 2560, 512, 512, False, {"grande.bin": (100, set(s))})[0], "Media")
        a, m = v(s[:5] + [200, 201, 202, 203, 204], 5000, 512, 512, False)
        self.assertEqual((a, "salto" in m), ("Media", True))                     # cluster allocati saltati
        self.assertEqual(v(s[:1], 300, 512, 512, False)[0], "Alta")              # un solo cluster
        # cluster da 4 KiB (8 settori): 5000 byte = 2 cluster = 16 settori
        self.assertEqual(v(list(range(8, 24)), 5000, 512, 4096, False)[0], "Media")
        self.assertEqual(v(list(range(8, 16)), 5000, 512, 4096, False)[0], "Bassa")     # 8 settori su 16
        self.assertEqual(v(list(range(8, 16)), 3000, 512, 4096, False)[0], "Alta")
        self.assertEqual(v(s, 5000, 512, 512, None)[0], "Media")                 # blkstat non chiaro: non è una prova di riuso


# --------------------------------------------------------------------------- caso vero, immagine finta

def voce_exfat(b_crea=0x80, b_mod=0x80, b_acc=0x80, tipo=0x85) -> bytes:
    e = bytearray(32)
    e[0], e[1] = tipo, 1
    e[22], e[23], e[24] = b_crea, b_mod, b_acc
    return bytes(e)


class ImmagineFinta:
    """Risponde come The Sleuth Kit su un volume FAT/exFAT inventato."""
    def __init__(self, fsstat="** Cluster Heap: 4096 - 131071\n", voci=None, istat=None, allocati=(), errore_istat=(),
                 errore_settori=False):
        self._fsstat, self._voci, self._istat = fsstat, voci or {}, istat or {}
        self._allocati, self._errore_istat, self._errore_settori = set(allocati), set(errore_istat), errore_settori
        self.chiamate_settori = []

    def testo_fsstat(self, settore):
        return self._fsstat

    def settori(self, primo, ultimo):
        self.chiamate_settori.append((primo, ultimo))
        if self._errore_settori:
            raise immagine.ErroreImmagine("illeggibile")
        dati = bytearray(512 * (ultimo - primo + 1))
        for voce, e in self._voci.items():
            s, o = fc.posizione_voce_exfat(voce, 4096)
            if primo <= s <= ultimo:
                base = (s - primo) * 512 + o
                dati[base:base + 32] = e
        return bytes(dati)

    def testo_istat(self, settore, voce):
        if str(voce) in self._errore_istat:
            raise immagine.ErroreImmagine("istat fallito")
        sett, dim = self._istat[str(voce)]
        return f"Directory Entry: {voce}\nNot Allocated\nSize: {dim}\n\nSectors:\n" + " ".join(map(str, sett)) + "\n"

    def testo_blkstat(self, settore, indirizzo):
        return f"Sector: {indirizzo}\n" + ("Allocated\n" if indirizzo in self._allocati else "Not Allocated\n")


class CasoFinto(unittest.TestCase):
    FS = "FAT32"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.caso = casodb.apri(Path(self.tmp.name) / "caso", crea=True)
        radice = self.caso.aggiungi_sorgente("immagine", None, nome="img.raw")
        self.sid_part = self.caso.aggiungi_sorgente("partizione", None, padre_id=radice, nome="P1")
        self.caso.db.execute("INSERT INTO partizione(sorgente_id, sigla, settore_inizio, n_settori, byte_settore, "
                             "file_system, byte_cluster) VALUES (?, 'P1', 0, 100000, 512, ?, 512)", (self.sid_part, self.FS))
        self.caso.imposta("partizione_principale", "P1")
        self.es = EsFinto()

    def tearDown(self):
        self.caso.chiudi()
        self.tmp.cleanup()

    @property
    def part(self):
        return self.caso.partizione("P1")

    def aggiungi(self, nome, voce, dim=1000, cancellato=0, mod="2024-03-05T10:11:12.000000Z", acc="2024-03-06T00:00:00.000000Z",
                 crea="2026-12-13T20:35:51.000000Z", tipo="file"):
        return self.caso.aggiungi_sorgente(tipo, nome, padre_id=self.sid_part, voce=voce, voce_mft=str(voce), dimensione=dim,
                                           cancellato=cancellato, modificato_utc=mod, accesso_utc=acc, creato_utc=crea)

    def riga(self, sid):
        return dict(self.caso.db.execute("SELECT creato_utc, modificato_utc, accesso_utc, cancellato FROM sorgente WHERE sorgente_id = ?",
                                         (sid,)).fetchone())


class ProvaDateFat(CasoFinto):
    def test_senza_fuso_niente_utc_finto(self):
        a = self.aggiungi("nota.txt", 5)
        self.aggiungi("senza-date.txt", 7, mod=None, acc=None, crea=None)       # nessuna data: si salta
        r = fc.normalizza_date(self.caso, self.part, None, self.es)
        self.assertEqual(r["locale_senza_fuso"], 1)
        self.assertEqual(self.riga(a), {"creato_utc": None, "modificato_utc": None, "accesso_utc": None, "cancellato": 0})
        self.assertEqual(self.caso.attributo(a, "modificato_locale"), "2024-03-05 10:11:12")
        self.assertEqual(self.caso.attributo(a, "accesso_locale"), "2024-03-06 00:00:00")
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "locale")
        self.assertEqual(self.caso.attributo(a, "accesso_solo_data"), "1")
        testi = " ".join(m for m, _, _ in self.es.avvisi)
        self.assertIn("ORA LOCALE", testi)
        self.assertIn("accesso_solo_data", testi)

    def test_con_fuso_conversione_e_idempotenza(self):
        self.caso.imposta("fuso", "Europe/Rome")
        a = self.aggiungi("nota.txt", 5)
        d = self.aggiungi("estate.txt", 6, mod="2024-07-05T10:11:12.000000Z")
        r = fc.normalizza_date(self.caso, self.part, None, self.es)
        self.assertEqual(r["locale_convertite"], 2)
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")      # CET
        self.assertEqual(self.riga(d)["modificato_utc"], "2024-07-05T08:11:12.000000Z")      # CEST
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "locale-convertita")
        self.assertEqual(self.caso.attributo(a, "modificato_locale"), "2024-03-05 10:11:12")
        fc.normalizza_date(self.caso, self.part, None, self.es)                                  # rilancio: nessuna doppia conversione
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")

    def test_completamento_dopo_il_fuso(self):
        a = self.aggiungi("nota.txt", 5)
        fc.normalizza_date(self.caso, self.part, None, self.es)
        self.assertIsNone(self.riga(a)["modificato_utc"])
        self.caso.imposta("fuso", "+01:00")
        r = fc.normalizza_date(self.caso, self.part, None, EsFinto())
        self.assertEqual(r["completate"], 1)
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")
        self.assertEqual(self.riga(a)["accesso_utc"], "2024-03-05T23:00:00.000000Z")
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "locale-convertita")
        self.assertEqual(fc.normalizza_date(self.caso, self.part, None)["completate"], 0)

    def test_fuso_non_riconosciuto_resta_locale(self):
        self.caso.imposta("fuso", "Fuso/Inesistente")
        a = self.aggiungi("nota.txt", 5)
        fc.normalizza_date(self.caso, self.part, None, self.es)
        self.assertIsNone(self.riga(a)["modificato_utc"])
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "locale")

    def test_non_fat(self):
        self.caso.db.execute("UPDATE partizione SET file_system = 'NTFS'")
        self.assertEqual(fc.normalizza_date(self.caso, self.part, None), {})
        self.assertEqual(fc.analizza_cancellati(self.caso, self.part, None), {})


class ProvaDateExfat(CasoFinto):
    FS = "exFAT"

    def test_scostamento_dichiarato_senza_fuso(self):
        a = self.aggiungi("nota.txt", 695)
        b = self.aggiungi("mista.txt", 698, acc=None)                      # accesso assente: conta solo ciò che c'è
        img = ImmagineFinta(voci={695: voce_exfat(0x84, 0x84, 0x84), 698: voce_exfat(0x88, 0x88, 0x80)})
        r = fc.normalizza_date(self.caso, self.part, img, self.es)
        self.assertEqual(r["utc_exfat"], 2)
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")
        self.assertEqual(self.riga(a)["accesso_utc"], "2024-03-05T23:00:00.000000Z")
        self.assertEqual(self.riga(b)["modificato_utc"], "2024-03-05T08:11:12.000000Z")
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "utc-exfat")
        self.assertIsNone(self.caso.attributo(a, "modificato_locale"))
        self.assertIsNone(self.caso.attributo(a, "accesso_solo_data"))     # solo FAT
        self.assertEqual(self.es.avvisi, [])
        self.assertEqual(len(img.chiamate_settori), 1)                     # un solo img_cat per i settori vicini

    def test_scostamento_non_valido_e_voce_che_non_torna(self):
        a = self.aggiungi("senza-offset.txt", 695)
        b = self.aggiungi("non-torna.txt", 698)
        self.caso.imposta("fuso", "Europe/Rome")
        img = ImmagineFinta(voci={695: voce_exfat(0, 0, 0), 698: voce_exfat(tipo=0xC0)})
        r = fc.normalizza_date(self.caso, self.part, img, self.es)
        self.assertEqual(r["locale_convertite"], 2)
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")      # fuso del caso
        self.assertEqual(self.riga(b)["modificato_utc"], "2024-03-05T09:11:12.000000Z")

    def test_mista_scostamento_solo_su_alcune_date(self):
        a = self.aggiungi("mezza.txt", 695)
        img = ImmagineFinta(voci={695: voce_exfat(0x84, 0x84, 0)})        # l'accesso non dichiara lo scostamento
        fc.normalizza_date(self.caso, self.part, img, self.es)
        self.assertIsNone(self.riga(a)["accesso_utc"])                    # senza fuso: non si inventa
        self.assertEqual(self.riga(a)["modificato_utc"], "2024-03-05T09:11:12.000000Z")
        self.assertEqual(self.caso.attributo(a, fc.ATTR_DATA), "locale")

    def test_gruppi_di_settori_lontani(self):
        self.aggiungi("vicino.txt", 695)
        self.aggiungi("lontano.txt", 695 + 16 * 1000)                     # 1000 settori più avanti: seconda lettura
        img = ImmagineFinta(voci={695: voce_exfat(0x84, 0x84, 0x84), 695 + 16 * 1000: voce_exfat(0x84, 0x84, 0x84)})
        fc.normalizza_date(self.caso, self.part, img, self.es)
        self.assertEqual(len(img.chiamate_settori), 2)

    def test_fsstat_senza_area_dati_e_lettura_fallita(self):
        a = self.aggiungi("nota.txt", 695)
        fc.normalizza_date(self.caso, self.part, ImmagineFinta(fsstat="niente"), self.es)
        self.assertIsNone(self.riga(a)["modificato_utc"])
        self.assertTrue(any("inizio dell'area dati" in m for m, _, _ in self.es.avvisi))
        # lettura dei byte fallita (e nessun es: ramo senza registro)
        self.caso.db.execute("DELETE FROM sorgente_attributo")
        self.caso.db.execute("UPDATE sorgente SET modificato_utc = '2024-03-05T10:11:12.000000Z'")
        es2 = EsFinto()
        fc.normalizza_date(self.caso, self.part, ImmagineFinta(errore_settori=True), es2)
        self.assertTrue(any("scostamenti UTC exFAT non letti" in m for m, _, _ in es2.avvisi))
        self.caso.db.execute("DELETE FROM sorgente_attributo")
        self.caso.db.execute("UPDATE sorgente SET modificato_utc = '2024-03-05T10:11:12.000000Z'")
        fc.normalizza_date(self.caso, self.part, ImmagineFinta(errore_settori=True))
        fc.normalizza_date(self.caso, self.part, ImmagineFinta(fsstat="niente"))


class ProvaCancellati(CasoFinto):
    def scenario(self):
        s = {}
        s["alta"] = self.aggiungi("alta.txt", 10, dim=300, cancellato=1)
        s["media"] = self.aggiungi("media.docx", 11, dim=2000, cancellato=1)
        s["salti"] = self.aggiungi("salti.pdf", 12, dim=2048, cancellato=1)
        s["riusato"] = self.aggiungi("riusato.docx", 13, dim=2000, cancellato=1)
        s["troncato"] = self.aggiungi("troncato.docx", 14, dim=2000, cancellato=1)
        s["conflitto_a"] = self.aggiungi("frammentato.docx", 15, dim=2048, cancellato=1)
        s["conflitto_b"] = self.aggiungi("blocco.bin", 16, dim=1024, cancellato=1)
        s["vuoto"] = self.aggiungi("senza-settori.bin", 17, dim=100, cancellato=1)
        s["errore"] = self.aggiungi("illeggibile.bin", 18, dim=100, cancellato=1)
        s["cartella"] = self.aggiungi("Cartella", 19, dim=512, cancellato=1, tipo="cartella")
        s["vivo"] = self.aggiungi("vivo.txt", 20, dim=2000, cancellato=0)
        s["zero"] = self.aggiungi("zero.txt", 21, dim=0, cancellato=1)
        istat = {"10": (range(1000, 1001), 300), "11": (range(2000, 2004), 2000),
                 "12": (list(range(3000, 3002)) + list(range(3010, 3012)), 2048), "13": (range(4000, 4004), 2000),
                 "14": (range(5000, 5002), 2000), "15": (range(6000, 6004), 2048), "16": (range(6002, 6004), 1024),
                 "17": ([], 100)}
        istat = {k: (list(v[0]), v[1]) for k, v in istat.items()}
        return s, ImmagineFinta(istat=istat, allocati={4000}, errore_istat={"18"})

    def test_classificazione(self):
        s, img = self.scenario()
        r = fc.analizza_cancellati(self.caso, self.part, img, self.es, processi=2)
        att = lambda k: self.caso.attributo(s[k], fc.ATTR_AFFIDABILITA)    # noqa: E731
        self.assertEqual(att("alta"), "Alta")
        self.assertEqual(att("media"), "Media")
        self.assertEqual(att("salti"), "Media")
        self.assertEqual(att("riusato"), "Bassa")
        self.assertEqual(att("troncato"), "Bassa")
        self.assertEqual(att("conflitto_a"), "Bassa")
        self.assertEqual(att("conflitto_b"), "Media")                       # il frammento "in mezzo" ha l'inizio dichiarato
        self.assertEqual(att("vuoto"), "Bassa")
        self.assertIsNone(att("errore"))
        self.assertIsNone(att("cartella"))
        self.assertIsNone(att("vivo"))
        self.assertIsNone(att("zero"))
        self.assertEqual({k: r[k] for k in ("analizzati", "Alta", "Media", "Bassa", "non_letti")},
                         {"analizzati": 8, "Alta": 1, "Media": 3, "Bassa": 4, "non_letti": 1})
        # la Bassa non è più leggibile dai parser di formato; Alta e Media sì
        self.assertEqual(self.riga(s["riusato"])["cancellato"], 2)
        self.assertEqual(self.riga(s["alta"])["cancellato"], 1)
        self.assertEqual(self.riga(s["media"])["cancellato"], 1)
        self.assertIn("sovrappone", self.caso.attributo(s["conflitto_a"], fc.ATTR_MOTIVO))
        self.assertEqual(self.riga(s["conflitto_b"])["cancellato"], 1)
        self.assertIn("salto", self.caso.attributo(s["salti"], fc.ATTR_MOTIVO))
        avvisi = [(m, d) for m, _, d in self.es.avvisi]
        self.assertEqual(sum("NON affidabile" in m for m, _ in avvisi), 4)
        self.assertTrue(any("non analizzabile" in m and d == "illeggibile.bin" for m, d in avvisi))

    def test_rilancio_riabilita_e_senza_registro(self):
        s, img = self.scenario()
        fc.analizza_cancellati(self.caso, self.part, img)               # senza es: nessun avviso, nessun errore
        self.assertEqual(self.riga(s["riusato"])["cancellato"], 2)
        img._allocati = set()                                           # ora il cluster iniziale risulta libero
        fc.analizza_cancellati(self.caso, self.part, img, self.es)
        self.assertEqual(self.riga(s["riusato"])["cancellato"], 1)
        self.assertEqual(self.caso.attributo(s["riusato"], fc.ATTR_AFFIDABILITA), "Media")
        self.assertEqual(len(self.caso.db.execute("SELECT 1 FROM sorgente_attributo WHERE sorgente_id = ? AND nome = ?",
                                                   (s["riusato"], fc.ATTR_AFFIDABILITA)).fetchall()), 1)   # nessun doppione

    def test_nessun_cancellato(self):
        self.aggiungi("vivo.txt", 20)
        self.assertEqual(fc.analizza_cancellati(self.caso, self.part, ImmagineFinta())["analizzati"], 0)


class ProvaFlussoAffidabilita(CasoFinto):
    def test_righe_candidate_porta_l_affidabilita(self):
        a = self.aggiungi("media.docx", 11, cancellato=1)
        b = self.aggiungi("bassa.docx", 12, cancellato=2)
        c = self.aggiungi("vivo.docx", 13)
        self.caso.imposta_attributo(a, fc.ATTR_AFFIDABILITA, "Media")
        self.caso.imposta_attributo(b, fc.ATTR_AFFIDABILITA, "Bassa")
        per = flusso.Perimetro(tutto_il_volume=True)
        righe = {r["nome"]: r for r in flusso.righe_candidate(self.caso, self.part, per, lambda r: True, 1 << 30)}
        self.assertEqual(righe["media.docx"]["_affidabilita"], "Media")
        self.assertIsNone(righe["vivo.docx"]["_affidabilita"])
        self.assertNotIn("bassa.docx", righe)                              # cancellato = 2 senza mappa ext: esclusa


# --------------------------------------------------------------------------- volume FAT16 vero (TSK)

class ProvaVolumeVero(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        f = {"Users/mario/Documents/vivo.docx": S.docx(), "Users/mario/Documents/cancellato.docx": S.docx() + b"x" * 3000,
             "Users/mario/Documents/riusato.docx": S.docx() + b"y" * 3000}
        cls.immagine = cls.base / "disco.img"
        cls.immagine.write_bytes(S.crea_fat(f, frozenset({"Users/mario/Documents/cancellato.docx",
                                                          "Users/mario/Documents/riusato.docx"})))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lancia(self, script, *argv):
        r = subprocess.run(["uv", "run", "--quiet", str(S.SCRIPT_ORCH / script), *argv], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        return json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {}

    def test_volume_fat16(self):
        caso_dir = self.base / "caso"
        img = self.base / "copia.img"
        img.write_bytes(self.immagine.read_bytes())
        self.lancia("crea-caso.py", "--caso", str(caso_dir), "--immagine", str(img))
        # il file "riusato": il suo cluster iniziale risulta poi allocato a un altro file (catena FAT riscritta in modo che lo sia)
        caso = casodb.apri(caso_dir)
        self.assertEqual(caso.partizione("P1")["file_system"], "FAT16")
        caso.chiudi()
        im = immagine.Immagine(img)
        riusato = None
        env = dict(os.environ, TZ="UTC")
        for riga in subprocess.run(["fls", "-r", "-m", "/", str(img)], capture_output=True, text=True, env=env).stdout.splitlines():
            if "riusato.docx (deleted)" in riga:
                riusato = riga.split("|")[2]
        self.assertIsNotNone(riusato)
        primo = fc.leggi_istat(im.testo_istat(0, riusato))["settori"][0]
        self.assertFalse(fc.leggi_blkstat(im.testo_blkstat(0, primo)))              # prima della modifica: libero
        with self.assertRaises(immagine.ErroreImmagine):                             # blkstat non legge i volumi APFS
            im.testo_blkstat(immagine.SettoreApfs(0, 1), primo)
        cluster = primo - 353 + 2                      # RIS 1 + 2 FAT da 160 + radice da 32 settori; 1 settore per cluster
        dati = bytearray(img.read_bytes())
        struct.pack_into("<H", dati, 512 + 2 * cluster, 0xFFFF)          # FAT: il cluster risulta ora allocato (EOF)
        img.write_bytes(dati)
        r1 = self.lancia("enumera.py", "--caso", str(caso_dir), "--partizione", "P1")
        self.assertIn("fat", r1)
        self.assertEqual(r1["fat"]["date"]["locale_senza_fuso"] > 0, True)
        self.assertEqual(r1["fat"]["cancellati"]["Bassa"], 1)
        self.assertEqual(r1["fat"]["cancellati"]["Media"], 1)
        caso = casodb.apri(caso_dir)
        r = {x["nome"]: x for x in caso.db.execute("SELECT * FROM sorgente WHERE tipo = 'file' AND nome LIKE '%.docx'")}
        self.assertIsNone(r["vivo.docx"]["modificato_utc"])                 # senza fuso: mai ora locale spacciata per UTC
        self.assertEqual(caso.attributo(r["vivo.docx"]["sorgente_id"], "modificato_locale"), "2020-03-04 10:20:30")
        self.assertEqual(r["riusato.docx"]["cancellato"], 2)
        self.assertEqual(caso.attributo(r["riusato.docx"]["sorgente_id"], fc.ATTR_AFFIDABILITA), "Bassa")
        self.assertEqual(r["cancellato.docx"]["cancellato"], 1)
        self.assertEqual(caso.attributo(r["cancellato.docx"]["sorgente_id"], fc.ATTR_AFFIDABILITA), "Media")
        caso.chiudi()
        # il fuso arriva dopo: rilanciando enumera le date UTC si completano
        self.lancia("crea-caso.py", "--caso", str(caso_dir), "--fuso", "Europe/Rome")
        r2 = self.lancia("enumera.py", "--caso", str(caso_dir), "--partizione", "P1")
        self.assertEqual(r2["fat"]["date"]["completate"] > 0, True)
        caso = casodb.apri(caso_dir)
        self.assertEqual(caso.db.execute("SELECT modificato_utc FROM sorgente WHERE nome = 'vivo.docx'").fetchone()[0],
                         "2020-03-04T09:20:30.000000Z")
        caso.chiudi()


if __name__ == "__main__":
    unittest.main()
