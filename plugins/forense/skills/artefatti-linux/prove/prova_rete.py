# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Prova del parser rete-sistema con file sintetici (nessun dato reale).

    uv run plugins/forense/skills/artefatti-linux/prove/prova_rete.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[3]
SCRIPT = PLUGIN / "skills" / "artefatti-linux" / "scripts" / "rete.py"
sys.path.insert(0, str(PLUGIN / "lib"))
import casodb   # noqa: E402
sys.path.insert(0, str(SCRIPT.parent))
import rete as R   # noqa: E402

OS_RELEASE = (
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
    'NAME="Debian GNU/Linux"\n'
    'VERSION_ID="12"\n'
    'VERSION="12 (bookworm)"\n'
    'ID=debian\n'
)
HOSTNAME = "pc-prova\n"
MACHINE_ID = "0123456789abcdef0123456789abcdef\n"

# ifupdown: lo (loopback) + eth0 (static)
INTERFACES = (
    "auto lo\n"
    "iface lo inet loopback\n"
    "auto eth0\n"
    "iface eth0 inet static\n"
    "  address 192.0.2.10/24\n"
    "  gateway 192.0.2.1\n"
    "  dns-nameservers 192.0.2.53\n"
)

# systemd-networkd: ens3 in DHCP
NETWORK = (
    "[Match]\n"
    "Name=ens3\n"
    "[Network]\n"
    "DHCP=yes\n"
)

# netplan: enp0s1 statico
NETPLAN = (
    "network:\n"
    "  version: 2\n"
    "  ethernets:\n"
    "    enp0s1:\n"
    "      dhcp4: false\n"
    "      addresses: [198.51.100.5/24]\n"
    "      gateway4: 198.51.100.1\n"
    "      nameservers:\n"
    "        addresses: [198.51.100.53]\n"
)

# hosts: 2 righe
HOSTS = (
    "127.0.0.1 localhost\n"
    "192.0.2.10 pc-prova\n"
)

# resolv.conf: nameserver + search
RESOLV = (
    "nameserver 192.0.2.53\n"
    "search esempio.org\n"
)


class Prova(unittest.TestCase):
    def _prepara(self, base: Path):
        ing = base / "ing"
        (ing / "etc" / "network").mkdir(parents=True)
        (ing / "etc" / "systemd" / "network").mkdir(parents=True)
        (ing / "etc" / "netplan").mkdir(parents=True)
        (ing / "etc" / "os-release").write_text(OS_RELEASE, encoding="utf-8")
        (ing / "etc" / "hostname").write_text(HOSTNAME, encoding="utf-8")
        (ing / "etc" / "machine-id").write_text(MACHINE_ID, encoding="utf-8")
        (ing / "etc" / "network" / "interfaces").write_text(INTERFACES, encoding="utf-8")
        (ing / "etc" / "systemd" / "network" / "10-ens3.network").write_text(NETWORK, encoding="utf-8")
        (ing / "etc" / "netplan" / "01-net.yaml").write_text(NETPLAN, encoding="utf-8")
        (ing / "etc" / "hosts").write_text(HOSTS, encoding="utf-8")
        (ing / "etc" / "resolv.conf").write_text(RESOLV, encoding="utf-8")

    def test_rete_tipi_e_rilancio(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            casodb.apri(base / "caso", crea=True).chiudi()
            self._prepara(base)
            esiti = []
            for _ in range(2):                                      # il rilancio non crea doppioni
                p = subprocess.run(["uv", "run", "--quiet", str(SCRIPT), "--caso", str(base / "caso"),
                                    "--ingresso", str(base / "ing")], capture_output=True, text=True, timeout=300)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(len(p.stdout.strip().splitlines()), 1)     # una sola riga JSON
                righe = [r for r in p.stdout.splitlines() if r.startswith("{")]
                esiti.append(json.loads(righe[-1]))

            # Network Interfaces: lo + eth0 (2) + ens3 (1) + enp0s1 (1) + hosts (2)
            #                     + resolv.conf nameserver (1) + search (1) = 8
            # OS Information: 1
            self.assertEqual([e["n_hit"] for e in esiti], [9, 9])           # nessun doppione sui due giri
            for e in esiti:
                self.assertEqual(e["hit_per_tipo"].get("OS Information"), 1)
                self.assertEqual(e["hit_per_tipo"].get("Network Interfaces"), 8)

            caso = casodb.apri(base / "caso", sola_lettura=True)
            osinfo = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("OS Information",))]
            rete = [json.loads(r[0]) for r in caso.db.execute(
                "SELECT campi FROM v_hit WHERE artefatto = ? ORDER BY hit_id", ("Network Interfaces",))]
            caso.chiudi()

            # --- OS Information ---
            self.assertEqual(len(osinfo), 1)
            o = osinfo[0]
            self.assertEqual(o["Hostname"], "pc-prova")
            self.assertEqual(o["Sistema operativo"], "Debian GNU/Linux 12 (bookworm)")
            self.assertEqual(o["ID distribuzione"], "debian")
            self.assertEqual(o["Machine ID"], "0123456789abcdef0123456789abcdef")
            self.assertEqual(o["Versione"], "12 (bookworm)")

            # --- Network Interfaces ---
            per_iface = {r.get("Interfaccia"): r for r in rete if r.get("Interfaccia")}

            # eth0 ifupdown statico
            eth0 = per_iface["eth0"]
            self.assertEqual(eth0["Categoria"], "interfaccia (ifupdown)")
            self.assertEqual(eth0["Metodo"], "statico")
            self.assertEqual(eth0["Indirizzo IP"], "192.0.2.10/24")
            self.assertEqual(eth0["Gateway"], "192.0.2.1")

            # lo loopback
            self.assertEqual(per_iface["lo"]["Metodo"], "loopback")

            # ens3 systemd-networkd dhcp
            ens3 = per_iface["ens3"]
            self.assertEqual(ens3["Categoria"], "interfaccia (systemd-networkd)")
            self.assertEqual(ens3["Metodo"], "dhcp")

            # enp0s1 netplan statico
            enp = per_iface["enp0s1"]
            self.assertEqual(enp["Categoria"], "interfaccia (netplan)")
            self.assertEqual(enp["Indirizzo IP"], "198.51.100.5/24")
            self.assertEqual(enp["Metodo"], "statico")

            # voce hosts con l'indirizzo del pc
            voci_hosts = [r for r in rete if r.get("Categoria") == "voce hosts"]
            self.assertEqual(len(voci_hosts), 2)
            self.assertTrue(any(r.get("Indirizzo IP") == "192.0.2.10" for r in voci_hosts))

            # DNS da resolv.conf: un hit nameserver con Server DNS, un hit search
            dns = [r for r in rete if r.get("Categoria") == "DNS (resolv.conf)"]
            self.assertEqual(len(dns), 2)
            self.assertTrue(any(r.get("Server DNS") == "192.0.2.53" for r in dns))
            self.assertTrue(any("search" in (r.get("Dettaglio") or "") for r in dns))


# --------------------------------------------------------------------------------------
# Rami aggiuntivi: percorsi limite, formati alternativi (netplan con liste, systemd statico,
# resolv.conf collegamento) e rami d'errore di elabora. Tutti dati sintetici.
# --------------------------------------------------------------------------------------

class _Info:
    """Caso finto con sola info_sorgente, per provare _vol/_classifica."""

    def __init__(self, percorso):
        self._percorso = percorso

    def info_sorgente(self, sid):
        if self._percorso is None:
            return None
        return {"percorso": self._percorso}


class _FakeEs:
    def __init__(self, hit_solleva=False):
        self.hits = []
        self.errori = []
        self.ingressi = 0
        self._solleva = hit_solleva

    def conta_ingresso(self, n=1):
        self.ingressi += n

    def hit(self, tipo, valori, sid, **k):
        if self._solleva:
            raise RuntimeError("forzato")
        self.hits.append((tipo, valori, sid, k))

    def errore(self, *a, **k):
        self.errori.append((a, k))

    def avviso(self, *a, **k):
        pass


class _FakeCasoElab:
    """Caso finto per chiamare R.elabora senza DB: tipi e sorgenti fittizi, un unico percorso."""

    fuso = None

    def __init__(self, percorso_vol):
        self.percorso_vol = percorso_vol

    def definisci_tipo(self, nome, *a, **k):
        return nome

    def sorgente_da_file(self, percorso):
        return 1

    def info_sorgente(self, sid):
        return {"percorso": self.percorso_vol}


class ProvaVolClassifica(unittest.TestCase):
    def test_vol_percorso_mancante(self):
        vol, low, name = R._vol(_Info(""), 0, Path("hostname"))
        self.assertEqual(name, "hostname")

    def test_classifica_debian_version_e_ignoto(self):
        self.assertEqual(R._classifica(["etc", "debian_version"], "debian_version"), "debian_version")
        self.assertIsNone(R._classifica(["etc", "weird"], "weird"))


class ProvaLeggi(unittest.TestCase):
    def test_file_inesistente(self):
        self.assertIsNone(R._leggi(Path("/percorso/che/non/esiste/mai")))


class ProvaEnvPrimaRiga(unittest.TestCase):
    def test_parse_env_salta_righe(self):
        d = R._parse_env("\n# commento\nsenzauguale\nKEY=\"val\"\nKEY=secondo\n")
        self.assertEqual(d, {"KEY": "val"})         # commento/vuota/senza '=' saltate, prima vince

    def test_prima_riga_tutte_vuote(self):
        self.assertIsNone(R._prima_riga("\n   \n\t\n"))


class ProvaIfupdownRami(unittest.TestCase):
    def test_commento_e_dato_prima_di_iface(self):
        testo = ("# commento\n"
                 "address 1.2.3.4\n"          # dato prima di qualsiasi iface: ignorato
                 "auto eth0\n"
                 "iface eth0 inet dhcp\n")
        blocchi = R._parse_ifupdown(testo)
        self.assertEqual(len(blocchi), 1)
        self.assertEqual(blocchi[0][0]["Interfaccia"], "eth0")
        self.assertEqual(blocchi[0][0]["Metodo"], "dhcp")


class ProvaSystemdStatico(unittest.TestCase):
    def test_ini_rami_e_statico(self):
        testo = ("; commento\n"
                 "# altro\n"
                 "soloriga\n"                 # fuori sezione, senza '='
                 "[Match]\n"
                 "Name=eth9\n"
                 "senzauguale\n"              # in sezione, senza '='
                 "[Network]\n"
                 "Address=10.0.0.5/24\n"
                 "Gateway=10.0.0.1\n"
                 "DNS=10.0.0.53\n")
        v = R._valori_systemd(testo, "/etc/systemd/network/x.network")
        self.assertEqual(v["Interfaccia"], "eth9")
        self.assertEqual(v["Indirizzo IP"], "10.0.0.5/24")
        self.assertEqual(v["Gateway"], "10.0.0.1")
        self.assertEqual(v["Server DNS"], "10.0.0.53")
        self.assertEqual(v["Metodo"], "statico")     # nessun DHCP ma c'è un Address


class ProvaNetplanRami(unittest.TestCase):
    def test_liste_e_dhcp_e_non_dict(self):
        testo = ("# commento\n"
                 "network:\n"
                 "\n"
                 "  ethernets:\n"
                 "    renderer: networkd\n"           # valore scalare: non è un'interfaccia
                 "    eth0:\n"
                 "      addresses:\n"
                 "        - 10.0.0.1/24\n"
                 "        - 10.0.0.2/24\n"
                 "      dhcp4: true\n")
        out = R._hit_netplan(testo, "/etc/netplan/x.yaml")
        self.assertEqual(len(out), 1)
        v = out[0]
        self.assertEqual(v["Interfaccia"], "eth0")
        self.assertEqual(v["Indirizzo IP"], "10.0.0.1/24, 10.0.0.2/24")
        self.assertEqual(v["Metodo"], "dhcp")

    def test_network_non_mappa(self):
        self.assertEqual(R._hit_netplan("network: soloscalare\n", "/etc/netplan/x.yaml"), [])

    def test_as_list_valore_inatteso(self):
        self.assertEqual(R._as_list(None), [])       # né dict né stringa


class ProvaHostsResolvRami(unittest.TestCase):
    def test_hosts_salta_commento(self):
        out = R._hit_hosts("# commento\n192.0.2.10 pc-prova\n", "/etc/hosts")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0][0]["Indirizzo IP"], "192.0.2.10")

    def test_resolv_collegamento(self):
        out = R._hit_resolv("../run/systemd/resolve/stub-resolv.conf\n", "/etc/resolv.conf")
        self.assertEqual(len(out), 1)
        valori, n = out[0]
        self.assertIsNone(n)
        self.assertTrue(valori["Dettaglio"].startswith("collegamento a "))

    def test_resolv_commento_e_nameserver(self):
        out = R._hit_resolv("# commento\nnameserver 192.0.2.53\n", "/etc/resolv.conf")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0][0]["Server DNS"], "192.0.2.53")


class ProvaElaboraRete(unittest.TestCase):
    def _file(self, base: Path, nome: str, contenuto: str) -> Path:
        p = base / nome
        p.write_text(contenuto, encoding="utf-8")
        return p

    def test_tipo_ignoto_saltato(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._file(Path(d), "sconosciuto", "qualcosa\n")
            es = _FakeEs()
            R.elabora(_FakeCasoElab("/etc/sconosciuto/qualunque"), es, [p], None)
            self.assertEqual(es.hits, [])            # tipo_logico None -> saltato
            self.assertEqual(es.errori, [])

    def test_contenuto_illeggibile(self):
        with tempfile.TemporaryDirectory() as d:
            sub = Path(d) / "cartella"               # una cartella: _leggi dà None
            sub.mkdir()
            es = _FakeEs()
            R.elabora(_FakeCasoElab("/etc/hostname"), es, [sub], None)
            self.assertEqual(es.hits, [])            # contenuto None -> saltato

    def test_debian_version_in_os_info(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._file(Path(d), "debian_version", "12.5\n")
            es = _FakeEs()
            R.elabora(_FakeCasoElab("/etc/debian_version"), es, [p], None)
            self.assertEqual(len(es.hits), 1)
            tipo, valori, sid, k = es.hits[0]
            self.assertEqual(tipo, "OS Information")
            self.assertEqual(valori["Versione"], "12.5")

    def test_resolv_collegamento_emesso_come_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._file(Path(d), "resolv.conf", "../run/systemd/resolve/stub-resolv.conf\n")
            es = _FakeEs()
            R.elabora(_FakeCasoElab("/etc/resolv.conf"), es, [p], None)
            self.assertEqual(len(es.hits), 1)
            tipo, valori, sid, k = es.hits[0]
            self.assertEqual(k.get("posizione"), "file")   # n None -> posizione 'file'
            self.assertTrue(valori["Dettaglio"].startswith("collegamento a "))

    def test_eccezione_in_hit_registrata(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._file(Path(d), "hosts", "192.0.2.10 pc-prova\n")
            es = _FakeEs(hit_solleva=True)           # es.hit solleva -> ramo except
            R.elabora(_FakeCasoElab("/etc/hosts"), es, [p], None)
            self.assertEqual(es.hits, [])
            self.assertGreaterEqual(len(es.errori), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
