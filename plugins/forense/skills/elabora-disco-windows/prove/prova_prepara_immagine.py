# /// script
# requires-python = ">=3.11"
# dependencies = []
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
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import stat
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

    def test_luks2_rifiutato_con_messaggio_chiaro(self):
        self.scrivi_img("luks2")
        err = self.errore("--file-password", str(self.pw))
        self.assertIn("LUKS2", err)
        self.assertIn("solo LUKS1", err)
        self.assertNotIn("passphrase errata", err)
        self.assertFalse(self.uscita.exists())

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


if __name__ == "__main__":
    unittest.main(verbosity=1)
