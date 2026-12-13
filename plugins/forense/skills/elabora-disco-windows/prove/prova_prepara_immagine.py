# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "argon2-cffi",
#   "cryptography",
# ]
# ///
"""Prova di prepara-immagine.py con dati sintetici: le librerie libyal sono sostituite da moduli finti in sys.modules.

    uv run plugins/forense/skills/elabora-disco-windows/prove/prova_prepara_immagine.py

Nessuna immagine reale e nessuna libreria installata: le immagini sono poche decine di byte con la sola firma
giusta; `pyqcow`, `pybde`, `pyluksde` e `pyvslvm` finti restituiscono un contenuto noto (CONTENUTO) e simulano
password errata, intestazione illeggibile, lettura troncata, file di base, volumi logici multipli. `qemu-img` è
uno script di shell finto nel PATH. Controlla: il rilevamento del formato dalla firma, la finestra sul volume
dentro una partizione, la lettura della password da file, stdin e variabile d'ambiente (e che non compaia mai
in stdout, stderr o nel riepilogo), il rifiuto di sovrascrivere, la scrittura in .part con rinomina finale e
pulizia in caso d'errore, gli SHA-256, il ripiego su qemu-img per VDI e tutti i rami d'errore.

Il lettore LUKS2 in Python è provato invece con volumi SINTETICI veri, costruiti qui con un'implementazione
indipendente (intestazione, JSON, splitter anti-forense, cifratura con `cryptography`, KDF pbkdf2 a pochi giri o
Argon2 con memoria minima): PBKDF2, Argon2id, Argon2i, aes-xts-plain64, aes-cbc-essiv:sha256, aes-cbc-plain64,
settori da 512 e 4096, iv_tweak, keyslot diverso dallo 0, volume in una partizione, e i casi d'errore (password
errata, digest non valido, cifrario non supportato, JSON corrotto, keyslot assente, immagine troncata...).
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import base64
import stat
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGIN / "lib"))
SCRIPT = PLUGIN / "skills" / "elabora-disco-windows" / "scripts" / "prepara-immagine.py"

spec = importlib.util.spec_from_file_location("prepara_immagine", SCRIPT)
pi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pi)

CONTENUTO = bytes(range(256)) * 40 + b"FINE"            # 10244 byte noti
PASSWORD = "pw-SINTETICA-0001"
CHIAVE_RIPRISTINO = "-".join(["123456"] * 8)

FIRME = {
    "qcow2": b"QFI\xfb" + bytes(1020),
    "bitlocker": b"\xeb\x58\x90-FVE-FS-" + bytes(1013),
    "luks": b"LUKS\xba\xbe\x00\x01" + bytes(1016),
    "luks2": b"LUKS\xba\xbe\x00\x02" + bytes(1016),
    "lvm2": bytes(512) + b"LABELONE" + bytes(16) + b"LVM2" + bytes(484),
    "vdi": b"<<< Oracle VM VirtualBox Disk Image >>>\n" + bytes(984),
}


# --------------------------------------------------------------------------- moduli finti

class Config:
    """Comportamento dei moduli finti, azzerato a ogni prova."""
    def __init__(self):
        self.aperti = []
        self.errore_apertura = None       # eccezione da sollevare in open_file_object
        self.bloccato = True              # il volume parte bloccato
        self.password_giusta = PASSWORD
        self.errore_lettura = None        # eccezione a metà lettura
        self.troncato = False             # read_buffer smette di dare dati a metà
        self.file_base = None             # QCOW2: nome del backing file
        self.errore_backing = False
        self.errore_sblocco = None
        self.volumi_logici = [("lv_dati", CONTENUTO)]
        self.password_vista = None


CFG = Config()


class _Base:
    def __init__(self):
        self._pos = 0
        self._aperto = False
        self._pw = None
        self.chiuso = False

    def _verifica_apertura(self, f):
        if CFG.errore_apertura:
            raise CFG.errore_apertura
        f.seek(0)
        f.read(16)                        # come le librerie: legge dal file object
        self._aperto = True
        CFG.aperti.append(self)

    def read_buffer(self, n):
        if CFG.errore_lettura:
            raise CFG.errore_lettura
        limite = len(CONTENUTO) // 2 if CFG.troncato else len(CONTENUTO)
        dati = CONTENUTO[self._pos:min(self._pos + n, limite)]
        self._pos += len(dati)
        return dati

    def close(self):
        self.chiuso = True


class FakeQcow(_Base):
    def open_file_object(self, f):
        self._verifica_apertura(f)

    def is_locked(self):
        return CFG.bloccato and self._pw != CFG.password_giusta

    def set_password(self, p):
        self._pw = p
        CFG.password_vista = p

    def get_backing_filename(self):
        if CFG.errore_backing:
            raise OSError("nessun backing file")
        return CFG.file_base

    def get_media_size(self):
        return len(CONTENUTO)


class FakeBde(_Base):
    def open_file_object(self, f):
        self._verifica_apertura(f)

    def is_locked(self):
        return CFG.bloccato and self._pw != CFG.password_giusta

    def set_password(self, p):
        self._pw = p
        CFG.password_vista = p

    def set_recovery_password(self, p):
        self._pw = p
        CFG.password_vista = p

    def unlock(self):
        if CFG.errore_sblocco:
            raise CFG.errore_sblocco
        return True

    def get_size(self):
        return len(CONTENUTO)


class FakeLuks(FakeBde):
    def open_file_object(self, f):
        # come libluksde: password sbagliata o intestazione guasta danno lo stesso errore all'apertura
        self._verifica_apertura(f)
        if CFG.bloccato and self._pw != CFG.password_giusta and CFG.password_giusta != "*":
            raise OSError(f"apertura fallita con la passphrase {self._pw}")

    def is_locked(self):
        return CFG.bloccato and CFG.password_giusta == "*"       # "*": apre ma resta bloccato finché non si sblocca


class FakeLogico(_Base):
    def __init__(self, nome, dati):
        super().__init__()
        self.nome, self.dati = nome, dati

    def get_name(self):
        return self.nome

    def get_size(self):
        return len(self.dati)


class FakeGruppo:
    def get_name(self):
        return "vg_prova"

    def get_logical_volumes(self):
        return [FakeLogico(n, d) for n, d in CFG.volumi_logici]


class FakeLvm(_Base):
    def open_file_object(self, f):
        self._verifica_apertura(f)

    def open_physical_volume_files_as_file_objects(self, lista):
        if CFG.errore_sblocco:
            raise CFG.errore_sblocco

    def get_volume_group(self):
        return FakeGruppo()


def installa_moduli_finti():
    for nome, attributo, classe in (("pyqcow", "file", FakeQcow), ("pybde", "volume", FakeBde),
                                    ("pyluksde", "volume", FakeLuks), ("pyvslvm", "handle", FakeLvm)):
        m = types.ModuleType(nome)
        setattr(m, attributo, classe)
        sys.modules[nome] = m


# --------------------------------------------------------------------------- aiuti

def lancia(argv, stdin="", env=None):
    """Lancia main() catturando stdout e stderr; restituisce (codice, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    vecchio_stdin, vecchio_env = sys.stdin, dict(os.environ)
    sys.stdin = io.StringIO(stdin)
    os.environ.update(env or {})
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codice = pi.main(argv)
    finally:
        sys.stdin = vecchio_stdin
        os.environ.clear()
        os.environ.update(vecchio_env)
    return codice, out.getvalue(), err.getvalue()


class ProvaPreparaImmagine(unittest.TestCase):
    def setUp(self):
        global CFG
        CFG = Config()
        installa_moduli_finti()
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.img = self.base / "evidenza.img"
        self.uscita = self.base / "uscita.raw"
        self.pw = self.base / "pw.txt"
        self.pw.write_text(PASSWORD + "\n")
        self.pw.chmod(0o600)

    def tearDown(self):
        self._d.cleanup()
        for n in ("pyqcow", "pybde", "pyluksde", "pyvslvm"):
            sys.modules.pop(n, None)

    def scrivi_img(self, formato, prefisso=0, coda=0):
        self.img.write_bytes(bytes(prefisso) + FIRME[formato] + bytes(coda))
        return self.img.read_bytes()

    def base_argv(self, *extra):
        return ["--immagine", str(self.img), "--uscita", str(self.uscita), *extra]

    def ok(self, *extra, **kw):
        codice, out, err = lancia(self.base_argv(*extra), **kw)
        self.assertEqual(codice, 0, err)
        self.assertNotIn(PASSWORD, out + err)
        self.assertNotIn(CHIAVE_RIPRISTINO, out + err)
        return json.loads(out)

    def errore(self, *extra, **kw):
        codice, out, err = lancia(self.base_argv(*extra), **kw)
        self.assertEqual(codice, 1, out)
        self.assertNotIn(PASSWORD, out + err)
        self.assertFalse(self.uscita.exists())
        self.assertFalse(Path(str(self.uscita) + ".part").exists())     # nessun resto
        return err

    # ---- successo per formato
    def test_qcow2_senza_password(self):
        sorgente = self.scrivi_img("qcow2")
        CFG.bloccato = False
        r = self.ok()
        self.assertEqual(r["formato"], "qcow2")
        self.assertEqual(self.uscita.read_bytes(), CONTENUTO)
        self.assertEqual(r["uscita_sha256"], hashlib.sha256(CONTENUTO).hexdigest())
        self.assertEqual(r["sorgente_sha256"], hashlib.sha256(sorgente).hexdigest())
        self.assertEqual(r["uscita_dimensione"], len(CONTENUTO))
        self.assertFalse(r["segreto_usato"])
        self.assertTrue(r["inizio_utc"].endswith("Z"))
        self.assertIn("crea-caso.py", r["prossimo_passo"])
        self.assertTrue(all(o.chiuso for o in CFG.aperti))
        self.assertTrue(stat.S_ISREG(os.stat(self.uscita).st_mode))

    def test_qcow2_cifrato(self):
        self.scrivi_img("qcow2")
        self.assertIn("serve la password", self.errore())
        CFG.password_giusta = "altra"
        self.assertIn("password errata", self.errore("--file-password", str(self.pw)))
        CFG.password_giusta = PASSWORD
        self.assertTrue(self.ok("--file-password", str(self.pw))["segreto_usato"])
        self.assertEqual(CFG.password_vista, PASSWORD)

    def test_qcow2_con_file_di_base(self):
        self.scrivi_img("qcow2")
        CFG.bloccato = False
        CFG.file_base = "base.qcow2"
        self.assertIn("file di base (base.qcow2)", self.errore())

    def test_qcow2_senza_nome_di_base_leggibile(self):
        self.scrivi_img("qcow2")
        CFG.bloccato = False
        CFG.errore_backing = True
        self.assertEqual(self.ok()["formato"], "qcow2")

    def test_bitlocker_password_da_file(self):
        self.scrivi_img("bitlocker")
        r = self.ok("--file-password", str(self.pw))
        self.assertEqual(r["formato"], "bitlocker")
        self.assertEqual(self.uscita.read_bytes(), CONTENUTO)
        self.assertTrue(r["segreto_usato"])

    def test_bitlocker_chiave_di_ripristino(self):
        self.scrivi_img("bitlocker")
        CFG.password_giusta = CHIAVE_RIPRISTINO
        self.pw.write_text(CHIAVE_RIPRISTINO + "\r\n")
        self.ok("--file-password", str(self.pw), "--chiave-ripristino")
        self.assertEqual(CFG.password_vista, CHIAVE_RIPRISTINO)

    def test_bitlocker_chiave_di_ripristino_malformata(self):
        self.scrivi_img("bitlocker")
        self.pw.write_text("123-456\n")
        self.assertIn("48 cifre", self.errore("--file-password", str(self.pw), "--chiave-ripristino"))

    def test_bitlocker_errori(self):
        self.scrivi_img("bitlocker")
        self.assertIn("serve la password o la chiave", self.errore())
        CFG.password_giusta = "altra"
        self.assertIn("ancora bloccato", self.errore("--file-password", str(self.pw)))
        CFG.password_giusta = PASSWORD
        CFG.errore_sblocco = OSError(f"sblocco fallito con {PASSWORD}")      # la password non deve trapelare
        err = self.errore("--file-password", str(self.pw))
        self.assertIn("lettura fallita", err)
        self.assertIn("****", err)
        CFG.errore_sblocco = None
        CFG.errore_apertura = OSError("intestazione illeggibile")
        self.assertIn("intestazione non si legge", self.errore("--file-password", str(self.pw)))

    def test_bitlocker_gia_sbloccato(self):
        self.scrivi_img("bitlocker")
        CFG.bloccato = False
        self.assertEqual(self.ok()["formato"], "bitlocker")

    def test_luks(self):
        self.scrivi_img("luks")
        self.assertIn("serve la passphrase", self.errore())
        CFG.password_giusta = "altra"
        err = self.errore("--file-password", str(self.pw))
        self.assertIn("passphrase errata, oppure intestazione danneggiata", err)
        CFG.password_giusta = PASSWORD
        r = self.ok("--file-password", str(self.pw))
        self.assertEqual(r["formato"], "luks")
        self.assertEqual(self.uscita.read_bytes(), CONTENUTO)

    def test_luks2_con_sola_firma_intestazione_troncata(self):
        self.scrivi_img("luks2")
        err = self.errore("--file-password", str(self.pw))
        self.assertIn("LUKS2", err)
        self.assertIn("intestazione", err)
        self.assertNotIn("solo LUKS1", err)

    def test_luks2_senza_passphrase(self):
        self.scrivi_img("luks2")
        self.assertIn("serve la passphrase", self.errore())

    def test_luks_apre_ma_resta_bloccato(self):
        self.scrivi_img("luks")
        CFG.password_giusta = "*"
        self.assertIn("ancora bloccato", self.errore("--file-password", str(self.pw)))
        CFG.errore_sblocco = OSError("guasto")
        self.assertIn("lettura fallita", self.errore("--file-password", str(self.pw)))

    def test_lvm2(self):
        self.scrivi_img("lvm2")
        r = self.ok()
        self.assertEqual(r["volume_logico"], "lv_dati")             # un volume solo: scelto da solo
        self.assertEqual(r["gruppo_volumi"], "vg_prova")
        self.assertEqual(self.uscita.read_bytes(), CONTENUTO)

    def test_lvm2_piu_volumi(self):
        self.scrivi_img("lvm2")
        CFG.volumi_logici = [("radice", CONTENUTO), ("dati", CONTENUTO[:512])]
        err = self.errore()
        self.assertIn("--volume-logico", err)
        self.assertIn("radice", err)
        self.assertIn("dati (512 byte)", err)
        r = self.ok("--volume-logico", "dati")
        self.assertEqual(self.uscita.read_bytes(), CONTENUTO[:512])
        self.assertEqual(len(r["volumi_logici"]), 2)

    def test_lvm2_volume_inesistente_o_assente(self):
        self.scrivi_img("lvm2")
        CFG.volumi_logici = [("radice", CONTENUTO)]
        self.assertIn("nessun volume logico 'x'", self.errore("--volume-logico", "x"))
        CFG.volumi_logici = []
        self.assertIn("non ha volumi logici", self.errore())

    def test_lvm2_illeggibile(self):
        self.scrivi_img("lvm2")
        CFG.errore_sblocco = OSError("volume fisico mancante")
        self.assertIn("LVM2", self.errore())

    # ---- finestra su una partizione
    def test_volume_in_partizione(self):
        sorgente = self.scrivi_img("bitlocker", prefisso=2 * 512, coda=1024)
        r = self.ok("--file-password", str(self.pw), "--settore", "2", "--n-settori", "2")
        self.assertEqual(r["sorgente_offset_byte"], 1024)
        self.assertEqual(r["sorgente_lunghezza_byte"], 1024)
        self.assertEqual(r["sorgente_sha256"], hashlib.sha256(sorgente[1024:2048]).hexdigest())

    def test_partizione_con_settore_da_4096(self):
        self.scrivi_img("luks", prefisso=4096)
        r = self.ok("--file-password", str(self.pw), "--settore", "1", "--byte-settore", "4096")
        self.assertEqual(r["sorgente_offset_byte"], 4096)

    def test_volume_oltre_la_fine(self):
        self.scrivi_img("luks")
        self.assertIn("oltre la fine", self.errore("--file-password", str(self.pw), "--settore", "999"))

    def test_parametri_non_validi(self):
        self.scrivi_img("luks")
        self.assertIn("devono essere positivi", self.errore("--settore", "-1"))
        self.assertIn("devono essere positivi", self.errore("--n-settori", "0"))

    # ---- rilevamento e avvisi
    def test_formato_non_riconosciuto(self):
        self.img.write_bytes(bytes(2048))
        self.assertIn("formato non riconosciuto", self.errore())

    def test_formato_forzato_diverso_dalla_firma(self):
        self.scrivi_img("bitlocker")
        r = self.ok("--formato", "lvm2", "--volume-logico", "lv_dati")
        self.assertIn("la firma indica bitlocker", r["avvisi"][0])

    def test_formato_forzato_senza_firma(self):
        self.img.write_bytes(bytes(2048))
        CFG.bloccato = False
        self.assertEqual(self.ok("--formato", "qcow2")["avvisi"], [])

    def test_avvisi_password_inutile(self):
        self.scrivi_img("lvm2")
        r = self.ok("--file-password", str(self.pw), "--chiave-ripristino")
        self.assertEqual(len(r["avvisi"]), 2)
        self.assertFalse(r["segreto_usato"])

    # ---- rifiuti
    def test_non_sovrascrive(self):
        self.scrivi_img("lvm2")
        self.uscita.write_bytes(b"ESISTENTE")
        codice, _, err = lancia(self.base_argv())
        self.assertEqual(codice, 1)
        self.assertIn("non si sovrascrive", err)
        self.assertEqual(self.uscita.read_bytes(), b"ESISTENTE")

    def test_parte_esistente(self):
        self.scrivi_img("lvm2")
        Path(str(self.uscita) + ".part").write_bytes(b"x")
        codice, _, err = lancia(self.base_argv())
        self.assertEqual(codice, 1)
        self.assertIn("esiste già", err)
        self.assertTrue(Path(str(self.uscita) + ".part").exists())     # non toccato

    def test_uscita_come_immagine_o_senza_cartella(self):
        self.scrivi_img("lvm2")
        codice, _, err = lancia(["--immagine", str(self.img), "--uscita", str(self.img)])
        self.assertIn("coincide", err)
        codice, _, err = lancia(["--immagine", str(self.img), "--uscita", str(self.base / "no" / "x.raw")])
        self.assertIn("cartella di --uscita non esiste", err)
        codice, _, err = lancia(["--immagine", str(self.base / "manca"), "--uscita", str(self.uscita)])
        self.assertIn("immagine non trovata", err)

    def test_registro(self):
        self.scrivi_img("lvm2")
        reg = self.base / "reg.json"
        self.ok("--registro", str(reg))
        self.assertEqual(json.loads(reg.read_text())["formato"], "lvm2")
        self.uscita.unlink()
        codice, _, err = lancia(self.base_argv("--registro", str(reg)))
        self.assertEqual(codice, 1)
        self.assertIn("esiste già", err)

    # ---- guasti in lettura
    def test_lettura_troncata(self):
        self.scrivi_img("bitlocker")
        CFG.troncato = True
        self.assertIn("lettura incompleta", self.errore("--file-password", str(self.pw)))

    def test_errore_a_meta_lettura(self):
        self.scrivi_img("bitlocker")
        CFG.errore_lettura = OSError(f"checksum errato, password {PASSWORD}")
        err = self.errore("--file-password", str(self.pw))
        self.assertIn("****", err)

    def test_interruzione_pulisce_il_part(self):
        self.scrivi_img("lvm2")
        CFG.errore_lettura = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            lancia(self.base_argv())
        self.assertFalse(self.uscita.exists())
        self.assertFalse(Path(str(self.uscita) + ".part").exists())

    def test_uscita_comparsa_nel_frattempo(self):
        self.scrivi_img("lvm2")
        originale = pi.scrivi_raw

        def scrivi_e_crea(lettore, parte):
            h = originale(lettore, parte)
            self.uscita.write_bytes(b"ALTRO PROCESSO")
            return h
        pi.scrivi_raw = scrivi_e_crea
        try:
            codice, _, err = lancia(self.base_argv())
        finally:
            pi.scrivi_raw = originale
        self.assertEqual(codice, 1)
        self.assertIn("comparso nel frattempo", err)
        self.assertEqual(self.uscita.read_bytes(), b"ALTRO PROCESSO")

    def test_libreria_non_installata(self):
        self.scrivi_img("bitlocker")
        sys.modules["pybde"] = None                 # import impossibile
        self.assertIn("pybde non è disponibile", self.errore("--file-password", str(self.pw)))

    # ---- password
    def test_password_da_stdin(self):
        self.scrivi_img("luks")
        self.ok("--password-stdin", stdin=PASSWORD + "\nresto ignorato\n")

    def test_password_da_variabile(self):
        self.scrivi_img("luks")
        self.ok("--var-password", "PROVA_PW_SINTETICA", env={"PROVA_PW_SINTETICA": PASSWORD})
        self.uscita.unlink()
        self.assertIn("non è definita", self.errore("--var-password", "PROVA_PW_NON_ESISTE"))

    def test_password_non_valida(self):
        self.scrivi_img("luks")
        self.assertIn("una sola fonte", self.errore("--file-password", str(self.pw), "--password-stdin"))
        self.assertIn("password letta è vuota", self.errore("--password-stdin", stdin="\n"))
        self.assertIn("illeggibile", self.errore("--file-password", str(self.base / "manca")))
        non_utf8 = self.base / "binario"
        non_utf8.write_bytes(b"\xff\xfe\x80")
        self.assertIn("illeggibile", self.errore("--file-password", str(non_utf8)))

    def test_segreto_non_si_stampa(self):
        s = pi.Segreto(PASSWORD)
        self.assertNotIn(PASSWORD, repr(s) + str(s) + f"{s}")
        self.assertEqual(s.ripulisci(f"x {PASSWORD} y"), "x **** y")
        self.assertEqual(pi.Segreto("").ripulisci("testo"), "testo")

    # ---- VDI con qemu-img
    def finto_qemu(self, corpo):
        cartella = self.base / "bin"
        cartella.mkdir(exist_ok=True)
        script = cartella / "qemu-img"
        script.write_text("#!/bin/sh\n" + corpo)
        script.chmod(0o755)
        return str(cartella)

    def con_path(self, path):
        vecchio = os.environ["PATH"]
        os.environ["PATH"] = path
        self.addCleanup(os.environ.__setitem__, "PATH", vecchio)

    def test_vdi_con_qemu_img(self):
        self.scrivi_img("vdi")
        # finto qemu-img: convert -f vdi -O raw SORGENTE DESTINAZIONE -> scrive CONTENUTO
        self.con_path(self.finto_qemu('printf "%s" "SINTETICO" > "$7"\n'))
        r = self.ok()
        self.assertEqual(r["formato"], "vdi")
        self.assertEqual(self.uscita.read_bytes(), b"SINTETICO")
        self.assertEqual(r["uscita_sha256"], hashlib.sha256(b"SINTETICO").hexdigest())
        self.assertIn("qemu-img", r["strumento"])

    def test_vdi_qemu_img_assente(self):
        self.scrivi_img("vdi")
        self.con_path("/nessuna-cartella")
        err = self.errore()
        self.assertIn("qemu-img", err)
        self.assertIn("non è nel PATH", err)

    def test_vdi_qemu_img_fallisce(self):
        self.scrivi_img("vdi")
        self.con_path(self.finto_qemu('echo "immagine danneggiata" >&2\nexit 1\n'))
        self.assertIn("immagine danneggiata", self.errore())

    def test_vdi_non_ammette_finestra(self):
        self.scrivi_img("vdi", prefisso=1024)
        self.assertIn("file intero", self.errore("--settore", "2"))

    # ---- finestra
    def test_finestra(self):
        self.img.write_bytes(bytes(range(100)))
        w = pi.Finestra(self.img, 10, 20)
        self.assertEqual(w.get_size(), 20)
        self.assertEqual(w.read(5), bytes(range(10, 15)))
        self.assertEqual(w.tell(), 5)
        self.assertEqual(w.seek(-3, 2), 17)
        self.assertEqual(w.read(), bytes(range(27, 30)))        # oltre la fine non si legge
        self.assertEqual(w.read(5), b"")
        self.assertEqual(w.seek(2), 2)
        self.assertEqual(w.seek(3, 1), 5)
        self.assertEqual(w.seek(-50), 0)                        # mai negativo
        w.close()
        w = pi.Finestra(self.img, 90, 500)                      # lunghezza troncata al file
        self.assertEqual(len(w.read(None)), 10)
        w.close()


# --------------------------------------------------------------------------- LUKS2 sintetico

PAYLOAD = (b"volume LUKS2 sintetico\n" + bytes(range(256)) * 70)[:16384]      # 16 KiB noti
PASSWORD2 = "altra-pw-SINTETICA-0002"
OFFSET_DATI = 65536


def _diffondi(blocco, hash_):
    n = hashlib.new(hash_).digest_size
    out = b""
    for i in range(0, len(blocco), n):
        pezzo = blocco[i:i + n]
        out += hashlib.new(hash_, struct.pack(">I", i // n) + pezzo).digest()[:len(pezzo)]
    return out


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def af_dividi(master, strisce, hash_):
    """Inverso di AF_merge: `strisce` strisce da len(master) byte (le prime casuali) da cui si ricostruisce il master."""
    d = bytes(len(master))
    parti = []
    for _ in range(strisce - 1):
        s_ = os.urandom(len(master))
        parti.append(s_)
        d = _diffondi(_xor(d, s_), hash_)
    parti.append(_xor(d, master))
    return b"".join(parti)


def cifra(cifrario, chiave, dati, dim_settore, settore0=0):
    """Cifratura indipendente dal lettore: un settore alla volta, IV = numero di settore da 512 (LE)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    _, modo, iv = cifrario.split("-", 2)
    out = b""
    for i in range(len(dati) // dim_settore):
        n = settore0 + i * (dim_settore // 512)
        v = struct.pack("<QQ", n, 0)
        if iv == "essiv:sha256":
            v = Cipher(algorithms.AES(hashlib.sha256(chiave).digest()), modes.ECB()).encryptor().update(v)
        m = modes.XTS(v) if modo == "xts" else modes.CBC(v)
        e = Cipher(algorithms.AES(chiave), m).encryptor()
        out += e.update(dati[i * dim_settore:(i + 1) * dim_settore]) + e.finalize()
    return out


def b64(x):
    return base64.b64encode(x).decode()


def kdf_json(tipo, passphrase, lung, hash_="sha256"):
    """(json del KDF, chiave derivata) con parametri minimi per restare veloci."""
    sale = os.urandom(32)
    if tipo == "pbkdf2":
        return ({"type": "pbkdf2", "hash": hash_, "iterations": 5, "salt": b64(sale)},
                hashlib.pbkdf2_hmac(hash_, passphrase.encode(), sale, 5, lung))
    from argon2.low_level import Type, hash_secret_raw
    t = Type.ID if tipo == "argon2id" else Type.I
    return ({"type": tipo, "time": 1, "memory": 64, "cpus": 1, "salt": b64(sale)},
            hash_secret_raw(passphrase.encode(), sale, 1, 64, 1, lung, t))


def testa_luks2(testo, seqid=1, secondaria=False, alg="sha256"):
    """Una copia dell'intestazione (16 KiB) con checksum valido: primaria (LUKS) o secondaria (SKUL)."""
    testa = bytearray(4096)
    testa[0:8] = (b"SKUL" if secondaria else b"LUKS") + b"\xba\xbe\x00\x02"
    testa[8:16] = struct.pack(">Q", 16384)
    testa[16:24] = struct.pack(">Q", seqid)
    testa[72:72 + len(alg)] = alg.encode()
    testa[256:264] = struct.pack(">Q", 16384 if secondaria else 0)
    blocco = bytes(testa) + testo + bytes(12288 - len(testo))
    testa[448:448 + hashlib.new(alg).digest_size] = hashlib.new(alg, blocco).digest()
    return bytes(testa) + blocco[4096:]


def costruisci_luks2(passphrase=PASSWORD, payload=PAYLOAD, *, kdf="pbkdf2", dati="aes-xts-plain64",
                     slot="aes-xts-plain64", sector=512, iv_tweak=0, hash_af="sha256", strisce=8,
                     id_slot="0", altri_slot=(), dimensione="dynamic", modifica=None, coda=0, json_grezzo=None,
                     modifica1=None, seqid1=1, seqid2=1, con_secondaria=True, prio=None):
    """Un volume LUKS2 completo (intestazione da 16 KiB + keyslot + dati). `altri_slot`: [(id, passphrase)] di keyslot
    che condividono lo stesso master key. `modifica(meta)` altera il JSON prima della serializzazione."""
    lung = 32 if dati.startswith("aes-cbc") else 64
    master = os.urandom(lung)
    chiavi = [(id_slot, passphrase)] + list(altri_slot)
    keyslots, area_dati, off = {}, b"", 32768
    for i_s, pw in chiavi:
        kj, chiave_area = kdf_json(kdf if i_s == id_slot else "pbkdf2", pw, 32 if slot.startswith("aes-cbc") else 64)
        grezzo = af_dividi(master, strisce, hash_af)
        dim_area = -(-len(grezzo) // 512) * 512
        grezzo += bytes(dim_area - len(grezzo))
        area_dati += bytes(off - 32768 - len(area_dati)) + cifra(slot, chiave_area, grezzo, 512)
        keyslots[i_s] = {"type": "luks2", "key_size": lung, "af": {"type": "luks1", "stripes": strisce, "hash": hash_af},
                         "area": {"type": "raw", "encryption": slot, "key_size": 32 if slot.startswith("aes-cbc") else 64,
                                  "offset": str(off), "size": str(dim_area)}, "kdf": kj}
        off += dim_area
    assert off <= OFFSET_DATI
    sale_d = os.urandom(32)
    digest = hashlib.pbkdf2_hmac("sha256", master, sale_d, 7, 32)
    meta = {"keyslots": keyslots, "tokens": {},
            "segments": {"0": {"type": "crypt", "offset": str(OFFSET_DATI), "iv_tweak": str(iv_tweak), "size": dimensione,
                               "encryption": dati, "sector_size": sector}},
            "digests": {"0": {"type": "pbkdf2", "keyslots": [i for i, _ in chiavi], "segments": ["0"], "hash": "sha256",
                              "iterations": 7, "salt": b64(sale_d), "digest": b64(digest)}},
            "config": {"json_size": "12288", "keyslots_size": "16744448"}}
    if modifica:
        modifica(meta)
    for i_s, p_ in (prio or {}).items():
        meta["keyslots"][i_s]["priority"] = p_
    meta1 = copy.deepcopy(meta)
    if modifica1:
        modifica1(meta1)
    testo = json_grezzo if json_grezzo is not None else json.dumps(meta1).encode()
    primaria = testa_luks2(testo, seqid1)
    secondaria = testa_luks2(json_grezzo if json_grezzo is not None else json.dumps(meta).encode(), seqid2, True) if con_secondaria else bytes(16384)
    cifrati = cifra(dati, master, payload + bytes(-len(payload) % sector), sector, iv_tweak) if dati.startswith("aes-") else payload
    return (primaria + secondaria + area_dati + bytes(OFFSET_DATI - 32768 - len(area_dati))
            + cifrati + bytes(coda))


class ProvaLuks2Sintetico(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.base = Path(self._d.name)
        self.img = self.base / "volume.img"
        self.uscita = self.base / "uscita.raw"
        self.pw = self.base / "pw.txt"
        self.pw.write_text(PASSWORD)                  # senza a-capo finale
        self.pw.chmod(0o600)

    def tearDown(self):
        self._d.cleanup()

    def prepara(self, volume, *extra, prefisso=0):
        self.img.write_bytes(bytes(prefisso) + volume)
        return lancia(["--immagine", str(self.img), "--uscita", str(self.uscita), "--file-password", str(self.pw), *extra])

    def ok(self, volume, *extra, atteso=PAYLOAD, **kw):
        codice, out, err = self.prepara(volume, *extra, **kw)
        self.assertEqual(codice, 0, err)
        for flusso in (out, err):
            self.assertNotIn(PASSWORD, flusso)
        r = json.loads(out)
        dati = self.uscita.read_bytes()
        self.assertEqual(dati[:len(atteso)], atteso)
        self.assertEqual(r["uscita_sha256"], hashlib.sha256(dati).hexdigest())
        self.assertEqual(r["uscita_dimensione"], len(dati))
        self.assertTrue(r["segreto_usato"])
        self.assertEqual(r["formato"], "luks")
        self.assertIn("LUKS2 in Python", r["strumento"])
        return r

    def errore(self, volume, *extra, **kw):
        codice, out, err = self.prepara(volume, *extra, **kw)
        self.assertEqual(codice, 1, out)
        for flusso in (out, err):
            self.assertNotIn(PASSWORD, flusso)
            self.assertNotIn(PASSWORD2, flusso)
        self.assertFalse(self.uscita.exists())
        self.assertFalse(Path(str(self.uscita) + ".part").exists())
        return err

    # ---- successo
    def test_pbkdf2_xts_512(self):
        r = self.ok(costruisci_luks2())
        self.assertEqual(r["luks2"]["kdf"], "pbkdf2")
        self.assertEqual(r["luks2"]["keyslot"], 0)
        self.assertEqual(r["luks2"]["cifrario_dati"], "aes-xts-plain64")
        self.assertEqual(r["luks2"]["offset_dati_byte"], OFFSET_DATI)
        self.assertNotIn("argon2_memoria_mib", r["luks2"])
        self.assertEqual(r["uscita_dimensione"], len(PAYLOAD))

    def test_argon2id_e_argon2i(self):
        r = self.ok(costruisci_luks2(kdf="argon2id"))
        self.assertEqual((r["luks2"]["kdf"], r["luks2"]["argon2_memoria_mib"]), ("argon2id", 0))
        self.assertEqual(self.ok_di(costruisci_luks2(kdf="argon2i"))["luks2"]["kdf"], "argon2i")

    def ok_di(self, volume, **kw):
        self.uscita.unlink(missing_ok=True)
        return self.ok(volume, **kw)

    def test_cbc_essiv_e_cbc_plain64(self):
        self.ok(costruisci_luks2(dati="aes-cbc-essiv:sha256", slot="aes-cbc-essiv:sha256"))
        self.ok_di(costruisci_luks2(dati="aes-cbc-plain64", slot="aes-cbc-plain64"))

    def test_settori_4096_con_iv_tweak(self):
        r = self.ok(costruisci_luks2(sector=4096, iv_tweak=5))
        self.assertEqual((r["luks2"]["sector_size"], r["luks2"]["iv_tweak"]), (4096, 5))

    def test_hash_af_sha1_e_sha512(self):
        self.ok(costruisci_luks2(hash_af="sha1", strisce=5))
        self.ok_di(costruisci_luks2(hash_af="sha512", strisce=3))

    def test_keyslot_diverso_dallo_zero(self):
        v = costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)])     # il keyslot 0 è di un'altra passphrase
        r = self.ok(v)
        self.assertEqual(r["luks2"]["keyslot"], 1)

    def test_keyslot_non_validi_saltati(self):
        def mod(m):
            m["keyslots"]["9"] = {"type": "luks2-reencrypt"}                  # tipo diverso: saltato
            m["keyslots"]["8"] = {"type": "luks2", "key_size": 64}            # senza digest: saltato
            m["keyslots"]["x"] = "non un dict"
        self.ok(costruisci_luks2(modifica=mod))

    def test_dimensione_esplicita_e_non_multipla(self):
        self.ok(costruisci_luks2(dimensione="16384", coda=0), atteso=PAYLOAD)
        r = self.ok_di(costruisci_luks2(coda=100))                            # coda da 100 byte: non è un settore intero
        self.assertEqual(r["uscita_dimensione"] % 512, 0)

    def test_volume_dentro_una_partizione(self):
        v = costruisci_luks2()
        r = self.ok(v, "--settore", "8", "--n-settori", str(len(v) // 512), prefisso=8 * 512)
        self.assertEqual(r["sorgente_offset_byte"], 4096)

    def test_password_da_stdin_e_ambiente(self):
        self.img.write_bytes(costruisci_luks2())
        for extra, kw in ((["--password-stdin"], {"stdin": PASSWORD + "\n"}), (["--var-password", "PW_PROVA"], {"env": {"PW_PROVA": PASSWORD}})):
            self.uscita.unlink(missing_ok=True)
            codice, out, err = lancia(["--immagine", str(self.img), "--uscita", str(self.uscita), *extra], **kw)
            self.assertEqual(codice, 0, err)
            self.assertEqual(self.uscita.read_bytes()[:len(PAYLOAD)], PAYLOAD)

    def test_formato_forzato_luks(self):
        self.img.write_bytes(costruisci_luks2())
        codice, _, err = lancia(["--immagine", str(self.img), "--uscita", str(self.uscita), "--formato", "luks",
                                 "--file-password", str(self.pw)])
        self.assertEqual(codice, 0, err)

    # ---- errori
    def test_password_errata(self):
        self.pw.write_text("sbagliata")
        err = self.errore(costruisci_luks2())
        self.assertIn("passphrase errata", err)
        self.assertIn("keyslot 0", err)
        self.assertNotIn("sbagliata", err)

    def test_digest_non_valido(self):
        def mod(m):
            m["digests"]["0"]["digest"] = b64(bytes(32))
        self.assertIn("passphrase errata", self.errore(costruisci_luks2(modifica=mod)))

    def test_digest_tipo_o_base64_non_validi(self):
        def tipo(m): m["digests"]["0"]["type"] = "argon2"
        self.assertIn("digest", self.errore(costruisci_luks2(modifica=tipo)))
        def b(m): m["digests"]["0"]["salt"] = "###"
        self.assertIn("base64", self.errore(costruisci_luks2(modifica=b)))
        def v(m): m["digests"]["0"]["digest"] = ""
        self.assertIn("passphrase errata", self.errore(costruisci_luks2(modifica=v)))

    def test_cifrario_dati_non_supportato(self):
        for c in ("blowfish-xts-plain64", "aes-xts-essiv:sha256", "aes-lrw-plain64", "aes", None):
            def mod(m, c=c): m["segments"]["0"]["encryption"] = c
            err = self.errore(costruisci_luks2(modifica=mod))
            self.assertIn("cifrario", err)
            self.assertIn("non supportato" if c else "mancante", err)

    def test_cifrario_keyslot_non_supportato(self):
        def mod(m): m["keyslots"]["0"]["area"]["encryption"] = "blowfish-xts-plain64"
        self.assertIn("non supportato", self.errore(costruisci_luks2(modifica=mod)))

    def test_chiave_di_lunghezza_non_valida(self):
        def xts(m): m["keyslots"]["0"]["area"]["key_size"] = 48
        self.assertIn("chiave di 48 byte", self.errore(costruisci_luks2(modifica=xts)))
        def cbc(m): m["keyslots"]["0"]["area"]["key_size"] = 20
        self.assertIn("chiave di 20 byte", self.errore(costruisci_luks2(slot="aes-cbc-plain64", modifica=cbc)))

    def test_json_corrotto(self):
        for grezzo in (b"{non e' json", b"\xff\xfe\xfd", b"[1, 2]"):
            err = self.errore(costruisci_luks2(json_grezzo=grezzo))
            self.assertIn("LUKS2", err)
            self.assertTrue("JSON" in err, err)

    def test_sezioni_json_mancanti(self):
        for sezione in ("keyslots", "digests", "segments"):
            def mod(m, sezione=sezione): del m[sezione]
            self.assertIn(f"sezione {sezione}", self.errore(costruisci_luks2(modifica=mod)))

    def test_keyslot_assente(self):
        def mod(m): m["keyslots"] = {}
        self.assertIn("nessun keyslot utilizzabile", self.errore(costruisci_luks2(modifica=mod)))
        def solo_tipo(m): m["keyslots"]["0"]["type"] = "altro"
        self.assertIn("nessun keyslot utilizzabile", self.errore(costruisci_luks2(modifica=solo_tipo)))

    def test_intestazione_troncata_o_con_dimensione_assurda(self):
        v = costruisci_luks2()
        err = self.errore(v[:2000])
        self.assertIn("intestazione assente o troncata", err)
        self.assertIn("nessuna delle due", err)
        self.assertIn("area JSON troncata", self.errore(v[:8000]))
        for valore, atteso in ((100, "dimensione dell'intestazione non valida"), (1 << 40, "dimensione dell'intestazione non valida")):
            sbagliato = bytearray(v)
            sbagliato[8:16] = struct.pack(">Q", valore)                      # primaria
            sbagliato[16384 + 8:16384 + 16] = struct.pack(">Q", valore)      # secondaria
            self.assertIn(atteso, self.errore(bytes(sbagliato)))

    # ---- copia secondaria, checksum, seqid
    def corrompi(self, volume, *posizioni):
        v = bytearray(volume)
        for p in posizioni:
            v[p] ^= 0xFF
        return bytes(v)

    def test_primaria_corrotta_usa_la_secondaria(self):
        v = costruisci_luks2()
        r = self.ok(self.corrompi(v, 4096 + 20))                  # un byte del JSON primario
        h = r["luks2"]["intestazione"]
        self.assertEqual(h["usata"], "secondaria")
        self.assertTrue(h["primaria"].startswith("corrotta"))
        self.assertIn("checksum", h["primaria"])
        self.assertTrue(h["secondaria"].startswith("valida"))
        self.assertTrue(any("primaria" in a and "secondaria" in a for a in r["avvisi"]))

    def test_primaria_con_magic_o_dimensione_rovinati(self):
        v = costruisci_luks2()
        self.assertEqual(self.ok(self.corrompi(v, 0), "--formato", "luks")["luks2"]["intestazione"]["usata"], "secondaria")
        self.uscita.unlink()
        r = self.ok(self.corrompi(v, 12))                         # hdr_size primaria rovinato: secondaria cercata alle posizioni standard
        self.assertEqual(r["luks2"]["intestazione"]["usata"], "secondaria")

    def test_secondaria_corrotta_si_usa_la_primaria_e_si_avvisa(self):
        v = costruisci_luks2()
        r = self.ok(self.corrompi(v, 16384 + 4096 + 20))
        h = r["luks2"]["intestazione"]
        self.assertEqual(h["usata"], "primaria")
        self.assertTrue(h["secondaria"].startswith("corrotta"))
        self.assertTrue(any("secondaria" in a for a in r["avvisi"]))

    def test_checksum_errato_senza_altre_copie(self):
        v = costruisci_luks2(con_secondaria=False)
        err = self.errore(self.corrompi(v, 448))                  # il solo campo csum
        self.assertIn("checksum dell'intestazione non valido", err)
        self.assertIn("nessuna delle due", err)

    def test_entrambe_corrotte(self):
        err = self.errore(self.corrompi(costruisci_luks2(), 4096 + 20, 16384 + 4096 + 20))
        self.assertIn("nessuna delle due intestazioni è valida", err)
        self.assertIn("primaria: checksum", err)
        self.assertIn("secondaria: a 16384 byte: checksum", err)

    def test_secondaria_piu_recente_vince(self):
        def piccolo(m): m["segments"]["0"]["size"] = "8192"
        v = costruisci_luks2(modifica1=piccolo, seqid1=3, seqid2=4)        # la secondaria ha la dimensione piena
        r = self.ok(v)
        self.assertEqual((r["luks2"]["intestazione"]["usata"], r["luks2"]["intestazione"]["seqid"]), ("secondaria", 4))
        self.assertEqual(r["uscita_dimensione"], len(PAYLOAD))
        self.assertTrue(any("più recente" in a for a in r["avvisi"]))

    def test_primaria_piu_recente_o_pari_vince(self):
        def piccolo(m): m["segments"]["0"]["size"] = "8192"
        r = self.ok(costruisci_luks2(modifica1=piccolo, seqid1=5, seqid2=4), atteso=PAYLOAD[:8192])
        self.assertEqual(r["uscita_dimensione"], 8192)
        self.uscita.unlink()
        r = self.ok(costruisci_luks2(modifica1=piccolo, seqid1=4, seqid2=4), atteso=PAYLOAD[:8192])
        self.assertEqual(r["luks2"]["intestazione"]["usata"], "primaria")
        self.assertEqual(r["avvisi"], [])

    def test_secondaria_oltre_la_fine_e_algoritmo_checksum(self):
        v = costruisci_luks2()
        err = self.errore(self.corrompi(v[:16384 + 100], 4096 + 20))      # secondaria troncata e primaria corrotta
        self.assertIn("nessuna delle due", err)
        alg = bytearray(v)
        alg[72:104] = b"md5".ljust(32, b"\0")
        self.assertIn("algoritmo del checksum 'md5'", self.errore(bytes(alg)[:16384]))

    def test_secondaria_con_hdr_size_diverso_dalla_posizione(self):
        v = bytearray(costruisci_luks2())
        v[16384 + 8:16384 + 16] = struct.pack(">Q", 32768)        # dichiara 32 KiB ma sta a 16 KiB
        err = self.errore(self.corrompi(bytes(v), 4096 + 20))
        self.assertIn("diversa dalla posizione", err)

    def test_checksum_sha512(self):
        v = bytearray(costruisci_luks2())
        meta = json.dumps(json.loads(bytes(v[4096:16384]).split(b"\0")[0])).encode()
        v[0:16384] = testa_luks2(meta, 1, False, "sha512")
        self.ok(bytes(v))

    # ---- keyslot con KDF/cifrario sconosciuto, priority
    def test_keyslot_con_kdf_sconosciuto_saltato_poi_valido(self):
        def mod(m):
            m["keyslots"]["0"]["kdf"]["type"] = "scrypt"            # keyslot 0 inutilizzabile
        r = self.ok(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], modifica=mod))
        self.assertEqual(r["luks2"]["keyslot"], 1)
        self.assertTrue(any("keyslot 0 saltato" in a and "scrypt" in a for a in r["avvisi"]))

    def test_keyslot_con_cifrario_sconosciuto_saltato_senza_kdf(self):
        def mod(m): m["keyslots"]["0"]["area"]["encryption"] = "serpent-xts-plain64"
        r = self.ok(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], modifica=mod))
        self.assertEqual(r["luks2"]["keyslot"], 1)

    def test_tutti_i_keyslot_inutilizzabili_errore_con_motivi(self):
        def mod(m): m["keyslots"]["0"]["kdf"]["type"] = "scrypt"
        err = self.errore(costruisci_luks2(modifica=mod))
        self.assertIn("nessun keyslot utilizzabile", err)
        self.assertIn("keyslot 0", err)
        self.assertIn("scrypt", err)

    def test_passphrase_errata_con_un_keyslot_saltato(self):
        self.pw.write_text("sbagliata")
        def mod(m): m["keyslots"]["0"]["kdf"]["type"] = "scrypt"
        err = self.errore(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], modifica=mod))
        self.assertIn("passphrase errata (provati i keyslot 1", err)
        self.assertIn("saltati", err)

    def test_priority_alta_provata_per_prima(self):
        # keyslot 0 e 1 con la stessa passphrase non esiste: si distingue dall'ordine di prova col keyslot 0 inutilizzabile
        r = self.ok(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], prio={"1": 2}))
        self.assertEqual(r["luks2"]["keyslot"], 1)
        provati = []
        vero = pi._deriva_chiave
        def spia(kdf, pw, lung, mem=None):
            provati.append(kdf["salt"])
            return vero(kdf, pw, lung, mem)
        pi._deriva_chiave = spia
        try:
            v = costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], prio={"1": 2})
            m = json.loads(v[4096:16384].split(b"\0")[0])
            self.uscita.unlink()
            self.ok(v)
        finally:
            pi._deriva_chiave = vero
        self.assertEqual(provati, [m["keyslots"]["1"]["kdf"]["salt"]])      # il keyslot 0 non è stato nemmeno tentato

    def test_priority_normale_prima_dell_alta_assente(self):
        # senza priority il keyslot 0 (altra passphrase) si prova prima, poi l'1: entrambi provati
        provati = []
        vero = pi._deriva_chiave
        def spia(kdf, pw, lung, mem=None):
            provati.append(1)
            return vero(kdf, pw, lung, mem)
        pi._deriva_chiave = spia
        try:
            self.ok(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)]))
        finally:
            pi._deriva_chiave = vero
        self.assertEqual(len(provati), 2)

    def test_priority_ignore_non_provato_se_ce_ne_sono_altri(self):
        v = costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], prio={"1": 0})       # il keyslot giusto è "ignore"
        err = self.errore(v)
        self.assertIn("passphrase errata (provati i keyslot 0", err)
        self.assertNotIn("1,", err.replace("keyslot 0", ""))

    def test_priority_ignore_usato_se_e_il_solo(self):
        r = self.ok(costruisci_luks2(prio={"0": 0}))
        self.assertTrue(any("priority 0" in a for a in r["avvisi"]))

    def test_priority_ignore_avvisata_e_priority_non_numerica(self):
        r = self.ok(costruisci_luks2(id_slot="1", altri_slot=[("0", PASSWORD2)], prio={"0": 0, "1": "alta"}))
        self.assertTrue(any("non provati: 0" in a for a in r["avvisi"]))

    # ---- limite di memoria Argon2
    def test_limite_memoria_argon2(self):
        def mod(m): m["keyslots"]["0"]["kdf"]["memory"] = 4 * 1024 * 1024          # 4 GiB dichiarati
        err = self.errore(costruisci_luks2(kdf="argon2id", modifica=mod), "--memoria-max-mib", "1024")
        self.assertIn("Argon2 richiede 4096 MiB", err)
        self.assertIn("--memoria-max-mib 1024", err)
        self.assertIn("non allocata", err)

    def test_limite_memoria_non_superato(self):
        self.ok(costruisci_luks2(kdf="argon2id"), "--memoria-max-mib", "1")

    def test_requisiti_obbligatori_integrita_segmenti(self):
        def req(m): m["config"]["requirements"] = {"mandatory": ["online-reencrypt"]}
        self.assertIn("online-reencrypt", self.errore(costruisci_luks2(modifica=req)))
        def integ(m): m["segments"]["0"]["integrity"] = {"type": "hmac(sha256)"}
        self.assertIn("integrt", self.errore(costruisci_luks2(modifica=integ)))      # il lettore dm-integrity è provato in prova_luks_cifrari_integrita.py
        def due(m): m["segments"]["1"] = copy.deepcopy(m["segments"]["0"])
        self.assertIn("segmenti non supportati", self.errore(costruisci_luks2(modifica=due)))
        def lineare(m): m["segments"]["0"]["type"] = "linear"
        self.assertIn("segmenti non supportati", self.errore(costruisci_luks2(modifica=lineare)))

    def test_campi_non_validi(self):
        casi = {
            "sector_size": (lambda m: m["segments"]["0"].update(sector_size=777), "sector_size 777"),
            "offset": (lambda m: m["segments"]["0"].update(offset="abc"), "segments.offset"),
            "negativo": (lambda m: m["segments"]["0"].update(iv_tweak="-1"), "negativo"),
            "oltre": (lambda m: m["segments"]["0"].update(offset=str(1 << 30)), "oltre la fine"),
            "troppo grande": (lambda m: m["segments"]["0"].update(size=str(1 << 30)), "troncata"),
            "kdf": (lambda m: m["keyslots"]["0"]["kdf"].update(type="scrypt"), "KDF 'scrypt'"),
            "salt": (lambda m: m["keyslots"]["0"]["kdf"].update(salt="@@@"), "base64"),
            "giri": (lambda m: m["keyslots"]["0"]["kdf"].update(iterations=0), "iterations"),
            "hash kdf": (lambda m: m["keyslots"]["0"]["kdf"].update(hash="md5"), "hash 'md5'"),
            "hash af": (lambda m: m["keyslots"]["0"]["af"].update(hash="md5"), "hash 'md5'"),
            "af tipo": (lambda m: m["keyslots"]["0"]["af"].update(type="altro"), "splitter"),
            "area": (lambda m: m["keyslots"]["0"]["area"].update(size="100"), "area del keyslot 0"),
            "area tipo": (lambda m: m["keyslots"]["0"]["area"].update(type="journal"), "area del keyslot 0"),
            "area fuori": (lambda m: m["keyslots"]["0"]["area"].update(offset=str(1 << 40)), "oltre la fine"),
            "strisce": (lambda m: m["keyslots"]["0"]["af"].update(stripes=0), "più piccola"),
            "kdf mancante": (lambda m: m["keyslots"]["0"].pop("kdf"), "sezione keyslots.kdf"),
        }
        for nome, (mod, atteso) in casi.items():
            with self.subTest(nome):
                self.assertIn(atteso, self.errore(costruisci_luks2(modifica=mod)))

    def test_parametri_argon2_non_validi(self):
        def mod(m): m["keyslots"]["0"]["kdf"]["memory"] = 1
        self.assertIn("Argon2 non validi", self.errore(costruisci_luks2(kdf="argon2id", modifica=mod)))

    def test_argon2_fallisce_o_manca(self):
        import argon2.low_level as al
        vero = al.hash_secret_raw
        v = costruisci_luks2(kdf="argon2id")
        def boom(*a, **k): raise MemoryError("senza memoria")
        al.hash_secret_raw = boom
        try:
            err = self.errore(v)
        finally:
            al.hash_secret_raw = vero
        self.assertIn("Argon2 non è riuscito", err)
        self.assertIn("MemoryError", err)
        sys.modules["argon2.low_level"] = None
        try:
            self.assertIn("argon2-cffi non è disponibile", self.errore(v))
        finally:
            sys.modules["argon2.low_level"] = al

    def test_cryptography_mancante(self):
        v = costruisci_luks2()
        salvati = {k: m for k, m in sys.modules.items() if k == "cryptography" or k.startswith("cryptography.")}
        sys.modules["cryptography"] = None
        try:
            self.assertIn("cryptography non è disponibile", self.errore(v))
        finally:
            sys.modules.update(salvati)

    def test_immagine_troncata_durante_la_lettura(self):
        v = costruisci_luks2(dimensione="16384")
        self.img.write_bytes(v)
        f = pi.Finestra(self.img)
        lettore, _ = pi.apri_luks2(f, pi.Segreto(PASSWORD), None)
        f._f.close()
        f._f = open(self.base / "vuoto", "wb+")                  # il file sparisce da sotto: lettura vuota
        with self.assertRaisesRegex(pi.ErrorePreparazione, "finisce prima"):
            lettore.leggi(1024)
        f.close()

    def test_letture_piccole_e_oltre_la_fine(self):
        self.img.write_bytes(costruisci_luks2(dimensione="16384", sector=4096))
        f = pi.Finestra(self.img)
        lettore, _ = pi.apri_luks2(f, pi.Segreto(PASSWORD), None)
        pezzi = [lettore.leggi(100), lettore.leggi(5000), lettore.leggi(1 << 20), lettore.leggi(10)]
        self.assertEqual(b"".join(pezzi), PAYLOAD)
        self.assertEqual(pezzi[3], b"")
        self.assertEqual(lettore.oggetto.get_size(), len(PAYLOAD))
        lettore.chiudi()
        f.close()

    def test_af_unisci_strisce_insufficienti(self):
        with self.assertRaisesRegex(pi.ErrorePreparazione, "più piccola"):
            pi.af_unisci(bytes(10), 64, 4, "sha256")
        self.assertEqual(pi.af_unisci(af_dividi(b"k" * 40, 4, "sha1"), 40, 4, "sha1"), b"k" * 40)   # lunghezza non multipla dell'hash


if __name__ == "__main__":
    unittest.main(verbosity=1)
