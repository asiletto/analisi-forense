# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prove dedicate del modulo `immagine` (wrapper di The Sleuth Kit), con dati solo sintetici.

    uv run plugins/forense/lib/prove/prova_immagine.py
    uv run plugins/forense/lib/prove/prova_immagine.py -v ProvaMetodiImmagine

Nessuna evidenza reale, nessuna rete, nessun comando di Sleuth Kit vero: `subprocess.run`
e `subprocess.Popen` sono sostituiti da finti che restituiscono uscite realistiche e
inventate di mmls, fsstat, fls, icat, img_stat e img_cat. Le scritture avvengono solo in
cartelle temporanee di sistema. Questo file NON modifica `immagine.py` né altri moduli:
esercita le funzioni pubbliche e i metodi di `Immagine` per coprire i rami ancora scoperti
(classificazione dei tipi, estrazione controllata con rifiuto, parsing del bodyfile con i
collegamenti simbolici, lettura in flusso, copie shadow, rami d'errore).
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import immagine        # noqa: E402
import tempo           # noqa: E402


# --------------------------------------------------------------------------- finti di sottoprocesso

class _Flusso:
    """Finto stdout/stderr: `read()` restituisce i blocchi in coda, poi b''."""

    def __init__(self, blocchi):
        self._blocchi = list(blocchi)

    def read(self, n=-1):
        if self._blocchi:
            return self._blocchi.pop(0)
        return b""

    def close(self):
        pass


class _CompletatoFinto:
    def __init__(self, stdout=b"", stderr=b"", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class _PopenFinto:
    def __init__(self, blocchi=(b"",), stderr=b"", returncode=0, poll_value=None):
        self.stdout = _Flusso(blocchi)
        self.stderr = _Flusso([stderr])
        self._returncode = returncode
        self._poll = poll_value
        self.ucciso = False

    def poll(self):
        return self._poll

    def kill(self):
        self.ucciso = True

    def wait(self):
        return self._returncode


def _fabbrica_popen(**cfg):
    def crea(argomenti, stdout=None, stderr=None, env=None, **kw):
        return _PopenFinto(**cfg)
    return crea


def _fabbrica_run(mappa):
    """`mappa`: nome_comando -> bytes | (bytes, rc) | callable(argomenti)->(bytes, rc)."""
    def crea(argomenti, capture_output=False, env=None, timeout=None, stdout=None, stderr=None, **kw):
        valore = mappa[argomenti[0]]
        if callable(valore):
            out, rc = valore(argomenti)
        elif isinstance(valore, tuple):
            out, rc = valore
        else:
            out, rc = valore, 0
        if hasattr(stdout, "write"):             # bodyfile scrive su un file aperto
            stdout.write(out)
            out = b""
        return _CompletatoFinto(out, b"" if rc == 0 else b"errore simulato", rc)
    return crea


def _patch_popen(**cfg):
    return mock.patch.object(immagine.subprocess, "Popen", _fabbrica_popen(**cfg))


def _patch_run(mappa):
    return mock.patch.object(immagine.subprocess, "run", _fabbrica_run(mappa))


# --------------------------------------------------------------------------- funzioni pure

class ProvaFunzioniPure(unittest.TestCase):
    def test_strumenti(self):
        s = immagine.strumenti()
        self.assertEqual(set(s), set(immagine.STRUMENTI_RICHIESTI))

    def test_esegui_comando_assente(self):
        def alza(*a, **k):
            raise FileNotFoundError()
        with mock.patch.object(immagine.subprocess, "run", alza):
            with self.assertRaises(immagine.ErroreImmagine):
                immagine._esegui(["mmls", "x"])

    def test_esegui_codice_diverso_da_zero(self):
        with _patch_run({"mmls": (b"", 3)}):
            with self.assertRaises(immagine.ErroreImmagine):
                immagine._esegui(["mmls", "x"])

    def test_esegui_ok_testo_e_byte(self):
        with _patch_run({"img_stat": b"ciao\n"}):
            self.assertEqual(immagine._esegui(["img_stat", "x"]), "ciao\n")
            self.assertEqual(immagine._esegui(["img_stat", "x"], dati=True), b"ciao\n")

    def test_tipo_da_firma(self):
        self.assertEqual(immagine.tipo_da_firma(b""), "vuoto")
        self.assertEqual(immagine.tipo_da_firma(b"MZ\x90"), "eseguibile Windows (PE)")
        self.assertEqual(immagine.tipo_da_firma(b"ciao mondo\n"), "testo")
        self.assertIsNone(immagine.tipo_da_firma(b"\x00\xff\x01\xfe\x02\xfd" * 4))

    def test_entropia(self):
        self.assertIsNone(immagine.entropia(b""))
        self.assertEqual(immagine.entropia(bytes(1000)), 0.0)
        self.assertEqual(immagine.entropia(bytes(range(256)) * 4), 8.0)

    def test_sembra_testo(self):
        self.assertTrue(immagine._sembra_testo(b""))
        self.assertTrue(immagine._sembra_testo(b"\xff\xfeciao"))          # BOM
        self.assertTrue(immagine._sembra_testo("ciao".encode("utf-16-le")))  # molti zeri
        self.assertTrue(immagine._sembra_testo(b"testo normale\n"))
        self.assertFalse(immagine._sembra_testo(b"\x00\x01\x02\x03\x04" * 50))

    def test_decodifica_testo(self):
        d = immagine._decodifica_testo
        self.assertEqual(d(b"\xff\xfe" + "ab".encode("utf-16-le")), "ab")   # BOM utf-16
        self.assertIsNone(d(b"\xff\xfe\x41"))                               # utf-16 troncato
        self.assertEqual(d("ab".encode("utf-16-le")), "ab")                 # zeri, senza BOM
        self.assertIsNone(d(b"\x00\x00\x41"))                               # utf-16-le non valido
        self.assertEqual(d(b"ciao"), "ciao")                               # utf-8
        self.assertEqual(d(b"caff\xe8"), "caff\xe8")                         # ripiego latin-1

    def test_cestino_valido(self):
        v = immagine._cestino_valido
        self.assertFalse(v(b"x" * 10, None))                                 # troppo corto
        self.assertFalse(v(b"abc", 5))                                       # lunghezza incoerente
        v1 = struct.pack("<QQQ", 1, 100, 132223104000000000) + bytes(520)
        self.assertTrue(v(v1, len(v1)))
        v2 = struct.pack("<QQQI", 2, 100, 132223104000000000, 5) + ("C:\\a" + "\0").encode("utf-16-le")
        self.assertTrue(v(v2, len(v2)))
        v3 = struct.pack("<Q", 3) + bytes(536)
        self.assertFalse(v(v3, len(v3)))                                     # versione sconosciuta

    def test_job_valido(self):
        j = immagine._job_valido
        buono = b"\x00\n\x01\x00" + bytes(16) + b"F\x00" + bytes(100)
        self.assertTrue(j(buono, len(buono)))
        self.assertFalse(j(b"\x06\x00\x00\x00\x02\x02", 6))

    def test_testo_righe(self):
        t = immagine._testo_righe
        self.assertEqual(t(b"a\nb\n", None, 1000), ["a", "b"])
        self.assertIsNone(t(b"\x00\x01\x02" * 50, None, 1000))               # binario
        self.assertIsNone(t(b"a" * 50, None, 10))                            # oltre il massimo
        self.assertIsNone(t(b"\xff\xfe\x41", None, 1000))                    # decodifica None
        self.assertIsNone(t(b"a" * 50, None, 1000, riga_max=10))             # riga troppo lunga

    def test_modelli(self):
        r = immagine.modello_a_regex
        self.assertTrue(r("Windows/Prefetch/*.pf").match("windows/prefetch/CALC.EXE-11111111.pf"))
        self.assertFalse(r("Windows/Prefetch/*.pf").match("Windows/Prefetch/sotto/x.pf"))
        self.assertTrue(r("Users/*/NTUSER.DAT{,.LOG1,.LOG2}").match("Users/mario/NTUSER.DAT.LOG1"))
        self.assertTrue(r("Users/*/Recent/**/*.lnk").match("Users/mario/Recent/x/y/a.lnk"))
        self.assertTrue(r("Windows/System32/Tasks/**").match("Windows/System32/Tasks/A/B"))
        self.assertTrue(r("Config.SYSTEM.LOG?").match("config.system.log1"))
        self.assertTrue(r("$Extend/$UsnJrnl:$J").match("$Extend/$UsnJrnl_$J"))
        self.assertEqual(immagine.modello_a_like("Users/*/Recent/**/*.lnk"), "Users/%/Recent/%.lnk")
        self.assertEqual(immagine.nome_locale("$Extend/$UsnJrnl:$J"), "$Extend/$UsnJrnl_$J")


# --------------------------------------------------------------------------- classificazione

class ProvaClassifica(unittest.TestCase):
    def setUp(self):
        self.c = immagine.classifica

    def test_ammessi(self):
        c = self.c
        self.assertEqual(c("Windows/System32/config/SYSTEM", b"regf" + bytes(100)), "hive")
        self.assertEqual(c("Windows/System32/config/SYSTEM.LOG1", b"regf" + bytes(100)), "hive_log")
        self.assertEqual(c("Windows/System32/config/SYSTEM.LOG2", b""), "hive_log")
        self.assertEqual(c("Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00"), "evtx")
        self.assertEqual(c("x/Default/History", b"SQLite format 3\x00"), "sqlite")
        self.assertEqual(c("x/History-wal", b"\x37\x7f\x06\x82" + bytes(28)), "sqlite_ausiliario")
        self.assertEqual(c("x/History-shm", b"\x18\xe2\x2d\x00" + bytes(10)), "sqlite_ausiliario")
        self.assertEqual(c("x/History-journal", b""), "sqlite_ausiliario")
        self.assertEqual(c("Windows/System32/sru/SRUDB.dat", bytes(4) + b"\xef\xcd\xab\x89"), "ese")
        self.assertEqual(c("Windows/System32/sru/SRU00001.log", b"\x01\x02\x03\x04" * 8), "ese_log")
        self.assertEqual(c("Users/mario/Desktop/a.lnk", b"L\x00\x00\x00\x01\x14\x02\x00"), "lnk")
        self.assertEqual(c("Windows/Prefetch/A.EXE-1.pf", b"MAM\x04" + bytes(8)), "prefetch")
        self.assertEqual(c("Windows/Prefetch/A.EXE-1.pf", b"\x1e\x00\x00\x00SCCA"), "prefetch")
        self.assertEqual(c("x/abc.automaticDestinations-ms", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), "jumplist")
        self.assertEqual(c("x/abc.customDestinations-ms", b"\x02\x00\x00\x00", 100), "jumplist")
        self.assertEqual(c("$MFT", b"FILE0"), "mft")
        self.assertEqual(c("$LogFile", b"RSTR"), "logfile")
        self.assertEqual(c("$Extend/$UsnJrnl:$J", bytes(64)), "usn")
        self.assertEqual(c("Windows/INF/setupapi.dev.log", b"[Device Install Log]\r\n"), "testo")
        self.assertEqual(c("Windows/System32/Tasks/Microsoft/X",
                           "\ufeff<?xml version=\"1.0\"?><Task>".encode("utf-16-le")), "xml_attivita")

    def test_rifiutati(self):
        c = self.c
        self.assertIsNone(c("Users/mario/Downloads/programma.exe", b"MZ\x90\x00"))
        self.assertIsNone(c("Windows/Prefetch/finto.pf", b"MZ\x90\x00"))
        self.assertIsNone(c("Users/mario/Desktop/finto.lnk", b"PK\x03\x04"))
        self.assertIsNone(c("Windows/INF/finto.log", b"<?php system($_GET['c']); ?>"))
        self.assertIsNone(c("Users/mario/Documents/nota.txt", b"testo qualunque"))
        self.assertIsNone(c("inetpub/wwwroot/shell.aspx", b"<%@ Page Language=\"C#\" %>"))
        self.assertIsNone(c("Windows/System32/Tasks/finto", b"@echo off"))
        self.assertIsNone(c("Windows/System32/sru/SRU.log", b"MZ"))
        self.assertIsNone(c("Users/mario/boh.dat", b"\x00\x01\x02\x03binario"))   # nessuna regola

    def test_linux(self):
        c = self.c
        self.assertEqual(c("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n"), "testo")
        self.assertEqual(c("etc/ssh/sshd_config", b"PermitRootLogin no\n"), "testo")
        self.assertEqual(c("home/mario/.bash_history", b"ls -la\nsudo su\n"), "testo")
        self.assertEqual(c("var/log/auth.log", b"Jan  1 00:00:00 pc sshd[1]: x\n"), "testo")
        self.assertEqual(c("var/log/wtmp", bytes(400)), "utmp")
        self.assertEqual(c("var/log/lastlog", bytes(400)), "utmp")
        self.assertEqual(c("var/log/journal/ABC/system.journal", b"LPKSHHRH" + bytes(100)), "journal")
        self.assertIsNone(c("etc/ssh/ssh_host_rsa_key", b"-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        self.assertIsNone(c("etc/rc.local", b"#!/bin/sh\nrm -rf /\n"))
        self.assertIsNone(c("usr/bin/ls", b"\x7fELF\x02\x01\x01"))
        self.assertIsNone(c("var/www/html/shell.php", b"<?php system($_GET['c']); ?>"))
        self.assertIsNone(c("home/mario/note.journal", b"testo senza firma"))

    def test_cestino(self):
        c = self.c
        v2 = struct.pack("<QQQI", 2, 100, 132223104000000000, 5) + ("C:\\a" + "\0").encode("utf-16-le")
        v1 = struct.pack("<QQQ", 1, 100, 132223104000000000) + bytes(520)
        p = "$Recycle.Bin/S-1-5-21-1-2-3-1001/"
        self.assertEqual(c(p + "$IABCDEF.txt", v2, len(v2)), "cestino")
        self.assertEqual(c(p + "$IABCDEF.txt", v1, len(v1)), "cestino")
        self.assertIsNone(c(p + "$RABCDEF.txt", v2, len(v2)))                  # mai i $R
        self.assertIsNone(c(p + "$IABCDEF.txt", v2[:-2], len(v2) - 2))         # incoerente
        self.assertIsNone(c("Users/x/$IABCDEF.txt", v2, len(v2)))             # fuori dal Cestino

    def test_job_url_storia_office_wlan(self):
        c = self.c
        job = b"\x00\n\x01\x00" + bytes(16) + b"F\x00" + bytes(100)
        self.assertEqual(c("Windows/Tasks/a.job", job, len(job)), "job")
        self.assertIsNone(c("Windows/Tasks/a.job", b"\x06\x00\x00\x00\x02\x02", 6))
        url = b"[InternetShortcut]\r\nURL=http://esempio.org/\r\n"
        self.assertEqual(c("Users/mario/Favorites/Link/a.url", url, len(url)), "testo")
        self.assertIsNone(c("Users/mario/Favorites/a.url", b"[x]\nnon e' un url\n", 20))
        sp = b"Get-Process\r\ncd C:\\\r\n"
        self.assertEqual(c("Users/mario/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
                           sp, len(sp)), "testo")
        of = b"[MS Office]\r\na.docx=[F00000000][T01D6A3E3C1B2F000]*C:\\x\r\n"
        self.assertEqual(c("Users/mario/AppData/Roaming/Microsoft/Office/Recent/index.dat", of, len(of)), "testo")
        w = b'<?xml version="1.0"?><WLANProfile xmlns="x"><name>R</name></WLANProfile>'
        self.assertEqual(c("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/{B}.xml", w, len(w)), "xml_wlan")
        self.assertIsNone(c("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/{B}.xml", b"<html></html>", 13))
        u16 = "12\r\n34\r\n".encode("utf-16")
        self.assertEqual(c("ProgramData/Microsoft/Windows Defender/Scans/History/Service/Unknown.Log", u16, len(u16)),
                         "testo")


# --------------------------------------------------------------------------- bodyfile

class ProvaBodyfile(unittest.TestCase):
    def test_voci_complete(self):
        righe = [
            "0|C:/Windows ($FILE_NAME)|100-48-2|d/drwxrwxrwx|0|0|80|1577836800|1577836801|1577836802|1577836803",
            "0|C:/Windows|100-144-1|d/drwxrwxrwx|0|0|56|1577836810|1577836811|1577836812|1577836813",
            "0|C:/Windows/nota.txt|101-128-1|r/rrwxrwxrwx|0|0|1234|1577836820|1577836821|1577836822|1577836823",
            "0|C:/Windows/nota.txt:Zone.Identifier|101-128-5|r/rrwxrwxrwx|0|0|26|0|0|0|0",
            "0|C:/Users/mario/vecchio.doc (deleted)|102-128-1|-/rrwxrwxrwx|0|0|99|1577836830|0|1577836832|1577836833",
            "0|C:/Users/mario/riusato.tmp (deleted-realloc)|103-128-1|-/rrwxrwxrwx|0|0|7|0|0|0|0",
            "0|C:/$OrphanFiles/perso.dat (deleted)|201-128-1|-/rrwxrwxrwx|0|0|5|0|0|0|0",
            "0|/etc/localtime -> /usr/share/zoneinfo/Europe/Rome|50-128-1|l/lrwxrwxrwx|0|0|30|1577836800|1577836801|1577836802|1577836803",
            "0|/tmp/vecchio -> /obiettivo (deleted)|51-128-1|l/lrwxrwxrwx|0|0|9|0|0|0|0",
            "0|/strano|nome.txt|104-128-1|r/rrwxrwxrwx|0|0|misura|0|0|0|0",
            "0|/datanulla|70-128-1|r/rrwxrwxrwx|0|0|5|nondata|0|0|0",
            "riga|troppo|corta",
        ]
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "bodyfile.txt"
            f.write_text("\n".join(righe) + "\n", encoding="utf-8")
            voci = {v["percorso"]: v for v in immagine.voci_da_bodyfile(f)}
        w = voci["Windows"]
        self.assertEqual((w["tipo"], w["voce"], w["voce_mft"]), ("cartella", 100, "100-144-1"))
        self.assertEqual(w["fn_creato_utc"], "2020-01-01T00:00:03.000000Z")
        n = voci["Windows/nota.txt"]
        self.assertEqual((n["tipo"], n["dimensione"], n["cancellato"]), ("file", 1234, 0))
        self.assertEqual(voci["Windows/nota.txt:Zone.Identifier"]["tipo"], "ads")
        self.assertEqual(voci["Users/mario/vecchio.doc"]["cancellato"], 1)
        self.assertEqual(voci["Users/mario/riusato.tmp"]["cancellato"], 2)
        self.assertEqual(voci["$OrphanFiles/perso.dat"]["orfano"], 1)
        # collegamento simbolico: bersaglio estratto, suffisso (deleted) tolto
        self.assertEqual(voci["etc/localtime"]["collegamento_a"], "/usr/share/zoneinfo/Europe/Rome")
        self.assertEqual(voci["etc/localtime"]["tipo"], "file")
        self.assertEqual(voci["tmp/vecchio"]["collegamento_a"], "/obiettivo")
        # c[6] non numerico -> dimensione None; riga troppo corta ignorata
        self.assertIsNone(voci["strano|nome.txt"]["dimensione"])
        self.assertNotIn("riga", voci)
        # colonna data non numerica -> data None
        self.assertIsNone(voci["datanulla"]["accesso_utc"])


# --------------------------------------------------------------------------- metodi di Immagine (subprocess finti)

IMG_STAT = (
    "IMAGE FILE INFORMATION\n"
    "Image Type: ewf\n"
    "Size of data in bytes: 1024000\n"
    "Sector size: 512\n"
    "MD5 hash of data: 0123456789abcdef0123456789abcdef\n"
    "SHA1 hash of data: 0123456789abcdef0123456789abcdef01234567\n"
)

IMG_STAT_RAW = (                       # formato reale di img_stat (TSK 4.12) su un raw
    "IMAGE FILE INFORMATION\n"
    "--------------------------------------------\n"
    "Image Type: raw\n"
    "\n"
    "Size in bytes: 33554432\n"
    "Sector size:\t512\n"
)

MMLS = (
    "DOS Partition Table\n"
    "Offset Sector: 0\n"
    "Units are in 512-byte sectors\n"
    "\n"
    "      Slot      Start        End          Length       Description\n"
    "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
    "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
    "002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)\n"
    "003:  000:001   0000206848   0083886079   0083679232   NTFS / exFAT (0x07)\n"
)

FSSTAT = (
    "FILE SYSTEM INFORMATION\n"
    "--------------------------------------------\n"
    "File System Type: NTFS\n"
    "Volume Serial Number: 1122334455667788\n"
    "Volume Name: DATI\n"
    "Sector Size: 512\n"
    "Cluster Size: 4096\n"
)


class ProvaMetodiImmagine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.percorso = Path(self.tmp.name) / "disco.E01"
        self.percorso.write_bytes(b"EVF\x09\x0d\x0a\xff\x00")           # file finto: TSK è finto
        self.img = immagine.Immagine(self.percorso)
        self.SETT = 2048

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_assente(self):
        with self.assertRaises(immagine.ErroreImmagine):
            immagine.Immagine(Path(self.tmp.name) / "non-esiste.E01")

    def test_informazioni(self):
        with _patch_run({"img_stat": IMG_STAT.encode()}):
            info = self.img.informazioni()
        self.assertEqual(info["tipo"], "ewf")
        self.assertEqual(info["dimensione"], "1024000")
        self.assertEqual(info["byte_settore"], "512")
        self.assertEqual(info["md5_dichiarato"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(info["sha1_dichiarato"], "0123456789abcdef0123456789abcdef01234567")

    def test_partizioni(self):
        with _patch_run({"mmls": MMLS.encode()}):
            parti = self.img.partizioni()
        self.assertEqual([p.sigla for p in parti], ["P1", "P2"])
        self.assertEqual((parti[0].settore_inizio, parti[0].n_settori, parti[0].byte_settore), (2048, 204800, 512))
        self.assertIn("NTFS", parti[0].descrizione)

    def test_partizioni_senza_tabella(self):
        with _patch_run({"mmls": (b"", 1), "img_stat": IMG_STAT.encode()}):
            parti = self.img.partizioni()
        self.assertEqual(len(parti), 1)
        self.assertEqual((parti[0].sigla, parti[0].settore_inizio, parti[0].n_settori), ("P1", 0, 2000))

    def test_file_system_ext4_senza_nome(self):
        # uscita reale di fsstat su una ext4 senza nome: l'etichetta resta vuota, non "Volume ID: …"
        testo = ("FILE SYSTEM INFORMATION\n--------------------------------------------\n"
                 "File System Type: Ext4\nVolume Name: \nVolume ID: 0123456789abcdef0123456789abcdef\n\n"
                 "Last Written at: 2020-03-05 10:00:00 (UTC)\n")
        with _patch_run({"fsstat": testo.encode()}):
            fs = self.img.file_system(self.SETT)
        self.assertEqual(fs["file_system"], "Ext4")
        self.assertNotIn("etichetta", fs)
        self.assertEqual(fs["seriale"], "0123456789abcdef0123456789abcdef")

    def test_file_system_fat_etichetta_dal_boot_sector(self):
        # FAT: "Volume Name" assente, si usa l'etichetta del settore di avvio
        testo = "File System Type: FAT32\nVolume ID: 0x1234abcd\nVolume Label (Boot Sector): UEFI       \n"
        with _patch_run({"fsstat": testo.encode()}):
            fs = self.img.file_system(self.SETT)
        self.assertEqual((fs["etichetta"], fs["seriale"]), ("UEFI", "0x1234abcd"))

    def test_formato_da_firma(self):
        settore = lambda pos, firma: bytes(pos) + firma + bytes(1024 - pos - len(firma))
        self.assertEqual(immagine.formato_da_firma(b"QFI\xfb\x00\x00\x00\x03" + bytes(1016)), "QCOW2")
        self.assertEqual(immagine.formato_da_firma(b"<<< Oracle VM VirtualBox Disk Image >>>\n" + bytes(984)), "VDI")
        self.assertEqual(immagine.formato_da_firma(b"LUKS\xba\xbe\x00\x01" + bytes(1016)), "LUKS")
        self.assertEqual(immagine.formato_da_firma(b"LUKS\xba\xbe\x00\x02" + bytes(1016)), "LUKS2")
        self.assertEqual(immagine.formato_da_firma(settore(3, b"-FVE-FS-")), "BitLocker")
        self.assertEqual(immagine.formato_da_firma(settore(424, bytes.fromhex("3bd66749292ed84a8399f6a339e3d001"))),
                         "BitLocker")                                     # BitLocker To Go (volume FAT di scoperta)
        lvm = bytearray(1024); lvm[512:520] = b"LABELONE"; lvm[536:544] = b"LVM2 001"
        self.assertEqual(immagine.formato_da_firma(bytes(lvm)), "LVM2")
        self.assertIsNone(immagine.formato_da_firma(settore(3, b"NTFS    ")))
        self.assertIsNone(immagine.formato_da_firma(settore(510, b"\x55\xaa")))   # MBR qualunque
        self.assertIsNone(immagine.formato_da_firma(b""))
        self.assertEqual(set(immagine.DA_PREPARARE), {"QCOW2", "VDI", "LUKS", "LUKS2", "BitLocker", "LVM2"})

    def test_formato_volume(self):
        chiamate = []
        vero = _fabbrica_run({"img_cat": b"QFI\xfb" + bytes(1020)})
        with mock.patch.object(immagine.subprocess, "run", lambda a, *k, **kw: chiamate.append(a) or vero(a, *k, **kw)):
            self.assertEqual(self.img.formato_volume(), "QCOW2")
            self.img.formato_volume(2048)
        self.assertNotIn("-s", chiamate[0])                               # TSK rifiuta "-s 0"
        self.assertEqual(chiamate[0][1:3], ["-e", "1"])
        self.assertEqual(chiamate[1][1:5], ["-s", "2048", "-e", "2049"])
        with _patch_run({"img_cat": b"LUKS\xba\xbe" + bytes(4090)}):
            self.assertEqual(self.img.formato_volume(2048, 4096), "LUKS")  # settore da 4 KiB: uno solo basta
        with _patch_run({"img_cat": (b"", 1)}):
            self.assertIsNone(self.img.formato_volume(2048))              # illeggibile -> None, nessuna eccezione

    def test_informazioni_raw(self):
        # img_stat su un raw scrive "Size in bytes", non "Size of data in bytes" (E01/VMDK/VHD)
        with _patch_run({"img_stat": IMG_STAT_RAW.encode()}):
            info = self.img.informazioni()
        self.assertEqual((info["tipo"], info["dimensione"]), ("raw", "33554432"))

    def test_partizioni_senza_tabella_raw(self):
        # volume nudo in un raw (es. volume decifrato): la partizione P1 copre tutto il file
        with _patch_run({"mmls": (b"", 1), "img_stat": IMG_STAT_RAW.encode()}):
            parti = self.img.partizioni()
        self.assertEqual((parti[0].sigla, parti[0].settore_inizio, parti[0].n_settori), ("P1", 0, 65536))

    def test_file_system(self):
        with _patch_run({"fsstat": FSSTAT.encode()}):
            fs = self.img.file_system(self.SETT)
        self.assertEqual(fs["file_system"], "NTFS")
        self.assertEqual(fs["seriale"], "1122334455667788")
        self.assertEqual(fs["etichetta"], "DATI")
        self.assertEqual((fs["byte_cluster"], fs["byte_settore"]), ("4096", "512"))

    def test_file_system_non_riconosciuto(self):
        with _patch_run({"fsstat": (b"", 1)}):
            self.assertIsNone(self.img.file_system(self.SETT))

    def test_bodyfile(self):
        corpo = (b"0|/a|1-128-1|r/r|0|0|1|0|0|0|0\n"
                 b"0|/b|2-128-1|r/r|0|0|2|0|0|0|0\n"
                 b"0|/c|3-128-1|r/r|0|0|3|0|0|0|0\n")
        with _patch_run({"fls": corpo}):
            dest = Path(self.tmp.name) / "corpo.txt"
            n = self.img.bodyfile(self.SETT, dest)
        self.assertEqual(n, 3)
        self.assertTrue(dest.exists())
        self.assertFalse(dest.with_name(dest.name + ".parziale").exists())

    def test_bodyfile_errore(self):
        with _patch_run({"fls": (b"", 1)}):
            with self.assertRaises(immagine.ErroreImmagine):
                self.img.bodyfile(self.SETT, Path(self.tmp.name) / "x.txt")

    def test_elenca_cartella(self):
        uscita = ("r/r 1234-128-1:\tnota.txt\n"
                  "d/d 56-144-1:\tcartella\n"
                  "r/r * 99-128-1:\tcancellato.txt\n").encode()
        with _patch_run({"fls": uscita}):
            voci = self.img.elenca_cartella(self.SETT, voce="5")
        self.assertEqual(voci, [("r", "1234-128-1", "nota.txt"), ("d", "56-144-1", "cartella")])

    def test_flusso_e_leggi(self):
        with _patch_popen(blocchi=[b"ciao", b"mondo", b""]):
            with self.img.flusso(self.SETT, "5-128-1") as f:
                self.assertEqual(f.read(4), b"ciao")
        with _patch_popen(blocchi=[b"abcdef", b""]):
            self.assertEqual(self.img.leggi(self.SETT, "5-128-1", 1000), b"abcdef")

    def test_flusso_comando_e_slack(self):
        with _patch_popen(blocchi=[b"liberi", b""]):
            with self.img.flusso_non_allocato(self.SETT) as f:
                self.assertEqual(f.read(100), b"liberi")
        with _patch_popen(blocchi=[b"slack", b""]):
            with self.img.flusso_slack(self.SETT) as f:
                self.assertEqual(f.read(100), b"slack")

    def test_flusso_comando_errore(self):
        # il comando termina da solo (poll != None) con codice != 0: è un errore
        with _patch_popen(blocchi=[b"parziale", b""], stderr=b"blkls morto", returncode=1, poll_value=1):
            with self.assertRaises(immagine.ErroreImmagine):
                with self.img.flusso_non_allocato(self.SETT) as f:
                    f.read(100)

    def test_hash_flusso(self):
        import hashlib
        contenuto = b"regf" + b"X" * 2048
        blocchi = [contenuto[:1024], contenuto[1024:], b""]
        with _patch_popen(blocchi=list(blocchi)):
            r = self.img.hash_flusso(self.SETT, "5-128-1")
        self.assertEqual(r.dimensione, len(contenuto))
        self.assertEqual(r.md5, hashlib.md5(contenuto).hexdigest())
        self.assertEqual(r.sha256, hashlib.sha256(contenuto).hexdigest())
        self.assertEqual(r.tipo_rilevato, "hive del registro")
        self.assertIsNotNone(r.entropia)

    def test_hash_flusso_errore(self):
        with _patch_popen(blocchi=[b"x", b""], stderr=b"icat morto", returncode=1):
            with self.assertRaises(immagine.ErroreImmagine):
                self.img.hash_flusso(self.SETT, "5-128-1")

    def test_estrai_collegamento(self):
        dest = Path(self.tmp.name) / "out" / "localtime"
        with _patch_popen():          # icat non viene chiamato
            r = self.img.estrai(self.SETT, "5-128-1", "etc/localtime", dest,
                                collegamento_a="/usr/share/zoneinfo/Europe/Rome")
        self.assertEqual(r["categoria"], "collegamento")
        self.assertEqual(dest.read_bytes(), b"/usr/share/zoneinfo/Europe/Rome")

    def test_estrai_hive(self):
        import hashlib
        contenuto = b"regf" + bytes(2000)
        dest = Path(self.tmp.name) / "out" / "SYSTEM"
        with _patch_popen(blocchi=[contenuto[:1000], contenuto[1000:], b""]):
            r = self.img.estrai(self.SETT, "5-128-1", "Windows/System32/config/SYSTEM", dest)
        self.assertEqual(r["categoria"], "hive")
        self.assertEqual(r["dimensione"], len(contenuto))
        self.assertEqual(r["scostamento"], 0)
        self.assertEqual(r["sha256"], hashlib.sha256(contenuto).hexdigest())
        self.assertEqual(dest.read_bytes(), contenuto)

    def test_estrai_rifiutato(self):
        dest = Path(self.tmp.name) / "out" / "programma.exe"
        with _patch_popen(blocchi=[b"MZ\x90\x00programma", b""]):
            with self.assertRaises(immagine.NonAmmesso):
                self.img.estrai(self.SETT, "5-128-1", "Users/mario/Downloads/programma.exe", dest)
        self.assertFalse(dest.exists())

    def test_estrai_file_vuoto(self):
        dest = Path(self.tmp.name) / "out" / "SYSTEM.LOG2"
        with _patch_popen(blocchi=[b""]):            # primo blocco subito vuoto
            r = self.img.estrai(self.SETT, "5-128-1", "Windows/System32/config/SYSTEM.LOG2", dest)
        self.assertEqual(r["categoria"], "hive_log")
        self.assertEqual(r["dimensione"], 0)
        self.assertEqual(dest.read_bytes(), b"")

    def test_estrai_usn_sparso(self):
        dest = Path(self.tmp.name) / "out" / "UsnJrnl"
        with _patch_popen(blocchi=[bytes(16), b"dati veri", b""]):
            r = self.img.estrai(self.SETT, "5-128-1", "$Extend/$UsnJrnl:$J", dest)
        self.assertEqual(r["categoria"], "usn")
        self.assertEqual(r["scostamento"], 16)         # parte iniziale a zero, saltata
        self.assertEqual(r["dimensione"], len(b"dati veri"))
        self.assertEqual(dest.read_bytes(), b"dati veri")

    def test_estrai_testo_non_piu_testo(self):
        dest = Path(self.tmp.name) / "out" / "auth.log"
        with _patch_popen(blocchi=[b"Jan  1 00:00:00 pc sshd[1]: ok\n", b"\x00\x01\x02\xff" * 20, b""]):
            with self.assertRaises(immagine.NonAmmesso):
                self.img.estrai(self.SETT, "5-128-1", "var/log/auth.log", dest)
        self.assertFalse(dest.exists())

    def test_estrai_icat_errore(self):
        dest = Path(self.tmp.name) / "out" / "SYSTEM"
        with _patch_popen(blocchi=[b"regf" + bytes(10), b""], stderr=b"icat morto", returncode=1):
            with self.assertRaises(immagine.ErroreImmagine):
                self.img.estrai(self.SETT, "5-128-1", "Windows/System32/config/SYSTEM", dest)
        self.assertFalse(dest.exists())

    # ---- copie shadow

    def _disco_vss(self):
        firma = bytes.fromhex("6b87083876c1484eb7ae04046e6cc752")
        disco = bytearray(64 * 1024)
        disco[0x1E00:0x1E00 + 16] = firma
        struct.pack_into("<Q", disco, 0x1E00 + 48, 0x4000)              # offset del catalogo
        disco[0x4000:0x4000 + 16] = firma
        struct.pack_into("<Q", disco, 0x4000 + 40, 0)                   # nessun catalogo successivo
        struct.pack_into("<Q", disco, 0x4000 + 128, 2)                 # voce 1
        disco[0x4000 + 128 + 16:0x4000 + 128 + 32] = bytes(range(16))
        struct.pack_into("<Q", disco, 0x4000 + 128 + 48, 132223104000000000)         # 2020-01-01
        struct.pack_into("<Q", disco, 0x4000 + 256, 2)                 # voce 2 (più vecchia)
        disco[0x4000 + 256 + 16:0x4000 + 256 + 32] = bytes(range(16, 32))
        struct.pack_into("<Q", disco, 0x4000 + 256 + 48, 132223104000000000 - 864000000000)
        return disco

    def test_copie_shadow(self):
        disco = self._disco_vss()
        bs = 512

        def img_cat(argomenti):
            s, e = int(argomenti[2]), int(argomenti[4])
            return bytes(disco[(s - self.SETT) * bs:(e - self.SETT + 1) * bs]), 0

        with _patch_run({"img_cat": img_cat}):
            copie = self.img.copie_shadow(self.SETT, bs)
        self.assertEqual(len(copie), 2)
        self.assertEqual([c["numero"] for c in copie], [1, 2])
        # la più vecchia (2019-12-22) è la numero 1
        self.assertTrue(copie[0]["creata_utc"] < copie[1]["creata_utc"])
        self.assertRegex(copie[0]["identificativo"], r"^[0-9a-f]{8}-")
        self.assertNotIn("_us", copie[0])

    def test_copie_shadow_assenti(self):
        def img_cat(argomenti):
            return bytes(512), 0                 # nessuna firma VSS

        with _patch_run({"img_cat": img_cat}):
            self.assertEqual(self.img.copie_shadow(self.SETT, 512), [])

    def test_copie_shadow_catalogo_corrotto(self):
        # intestazione valida, ma il blocco del catalogo non ha la firma: si interrompe senza copie
        firma = bytes.fromhex("6b87083876c1484eb7ae04046e6cc752")
        disco = bytearray(64 * 1024)
        disco[0x1E00:0x1E00 + 16] = firma
        struct.pack_into("<Q", disco, 0x1E00 + 48, 0x4000)
        bs = 512

        def img_cat(argomenti):
            s, e = int(argomenti[2]), int(argomenti[4])
            return bytes(disco[(s - self.SETT) * bs:(e - self.SETT + 1) * bs]), 0

        with _patch_run({"img_cat": img_cat}):
            self.assertEqual(self.img.copie_shadow(self.SETT, bs), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
