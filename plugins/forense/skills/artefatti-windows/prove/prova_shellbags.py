# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
"""Prova del parser `shellbags` con hive sintetici (nessuna evidenza reale).

    uv run plugins/forense/skills/artefatti-windows/prove/prova_shellbags.py

Riusa i costruttori di hive (`crea_hive`, `crea_log_hvle`) e gli elementi shell sintetici di
`prova_registro_utente.py`. Costruisce un `UsrClass.dat` con un albero BagMRU/Bags completo (catena
My Computer -> C: -> Dati, Downloads -> Archivio, modi di visualizzazione nelle Bags) e, di proposito,
i casi d'errore che i rami difensivi del parser devono gestire:

  - un nodo senza `NodeSlot` (nessuna Bag associata);
  - un nodo il cui slot in `Bags` non ha sezione Shell/ComDlg (modo non determinabile);
  - un nodo con un valore di registro malformato (QWORD di lunghezza errata): rc.valori solleva, il nodo
    finisce fra gli errori senza fermare gli altri;
  - una radice `ShellNoRoam\\BagMRU` il cui valore malformato fa fallire l'intero albero;
  - un log di transazione applicabile (UsrClass) e uno stantio (NTUSER), per i due rami degli avvisi.

Un file che non è un hive per utente verifica il ramo "percorso non riconosciuto". Due funzioni pure
(`percorso_bag` dei casi limite) si provano in processo. Dati inventati: utente `mario`, SID inventato,
date nel 2020.
"""
import struct
import sys
from pathlib import Path

PROVE = Path(__file__).resolve().parent
SCRIPTS = PROVE.parent / "scripts"
sys.path.insert(0, str(PROVE))
sys.path.insert(0, str(SCRIPTS))
import _ntfs_comune as nc   # noqa: E402
from prova_registro_utente import (   # noqa: E402
    Chiave, crea_hive, crea_log_hvle, el_radice, el_volume, el_file,
    GUID_MYCOMPUTER, GUID_DOWNLOADS, SID, FT_2020, MIN,
)
import shellbags   # noqa: E402  (per le prove in processo delle funzioni pure)
import shellitem as si   # noqa: E402

QWORD_ROTTO = (11, b"\x01\x02\x03\x04\x05")      # REG_QWORD con 5 byte: regipy solleva leggendo il valore
GUID_VISTA = "{5C4F28B5-F869-4E84-8E60-F11DB97C5CC7}"


def costruisci_usrclass() -> Chiave:
    r = Chiave(f"{SID}_Classes")
    shell = r.percorso(r"Local Settings\Software\Microsoft\Windows\Shell")
    bm = shell.sotto("BagMRU", FT_2020 + 30 * MIN)
    bm.bin("0", el_radice(GUID_MYCOMPUTER)).bin("1", el_radice(GUID_DOWNLOADS))
    bm.bin("2", el_file("SenzaSlot", True, mft=7001))
    bm.bin("3", el_file("SenzaShell", True, mft=7002))
    bm.bin("4", el_file("Rotta", True, mft=7003))
    bm.bin("MRUListEx", struct.pack("<IIIIII", 1, 0, 2, 3, 4, 0xFFFFFFFF)).dword("NodeSlot", 1)
    # My Computer -> C: -> Dati (foglia)
    n0 = bm.sotto("0", FT_2020 + 31 * MIN)
    n0.dword("NodeSlot", 2).bin("0", el_volume()).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n00 = n0.sotto("0", FT_2020 + 32 * MIN)
    n00.dword("NodeSlot", 3).bin("0", el_file("Dati", True, mft=5000)).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n00.sotto("0", FT_2020 + 33 * MIN).dword("NodeSlot", 4)
    # Downloads -> Archivio (foglia, estensione versione 7)
    n1 = bm.sotto("1", FT_2020 + 34 * MIN)
    n1.dword("NodeSlot", 5).bin("0", el_file("Archivio", True, mft=6000, versione=7)).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    n1.sotto("0", FT_2020 + 35 * MIN).dword("NodeSlot", 6)
    # nodo senza NodeSlot: slot None -> ramo "nessuna Bag"
    bm.sotto("2", FT_2020 + 36 * MIN)
    # nodo il cui slot in Bags non ha Shell/ComDlg -> modo non determinabile
    bm.sotto("3", FT_2020 + 37 * MIN).dword("NodeSlot", 7)
    # nodo con un valore malformato: rc.valori(s) solleva -> nodo illeggibile (gli altri proseguono)
    bm.sotto("4", FT_2020 + 38 * MIN).val("Cattivo", *QWORD_ROTTO)
    for slot, modo in ((3, 4), (4, 6), (5, 4), (6, 1)):
        shell.percorso(rf"Bags\{slot}\Shell\{GUID_VISTA}").dword("Mode", modo)
    shell.percorso(r"Bags\7\SezioneIgnota").dword("X", 1)          # slot 7: nessuna Shell/ComDlg
    # ShellNoRoam\BagMRU: valore malformato sulla radice -> l'intero albero è illeggibile
    r.percorso(r"Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU").val("Cattivo", *QWORD_ROTTO)
    return r


def costruisci_ntuser() -> Chiave:
    r = Chiave("ROOT")
    bm = r.percorso(r"Software\Microsoft\Windows\Shell\BagMRU")
    bm.bin("0", el_radice(GUID_MYCOMPUTER)).bin("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF)).dword("NodeSlot", 1)
    bm.sotto("0", FT_2020 + 40 * MIN).dword("NodeSlot", 2)
    return r


def prove_in_processo():
    """Rami puri di percorso_bag non raggiunti dall'albero sintetico."""
    assert shellbags.percorso_bag([]) is None
    # primo elemento non radice/guid: percorso senza prefisso di radice
    vol = si.decodifica(el_volume())
    assert shellbags.percorso_bag([vol]) == "C:\\", shellbags.percorso_bag([vol])


def path_di(caso, bagmrupath_suffix: str):
    for c in nc.hit_di(caso, "Shellbags"):
        if c.get("_bagmrupath", "").endswith(bagmrupath_suffix):
            return c
    raise AssertionError(f"nodo non trovato: ...{bagmrupath_suffix}")


def main() -> int:
    import casodb
    prove_in_processo()

    tmp, base, caso_dir = nc.caso_nuovo()
    try:
        ing = base / "ingresso"
        u = ing / "Users" / "mario"
        win = u / "AppData" / "Local" / "Microsoft" / "Windows"
        win.mkdir(parents=True)

        uc, _ = crea_hive(costruisci_usrclass(), "UsrClass.dat")
        (win / "UsrClass.dat").write_bytes(uc)
        # log applicabile (sequenza = quella dell'hive): avviso "log applicati"
        (win / "UsrClass.dat.LOG1").write_bytes(crea_log_hvle(uc, 7, [(0, uc[4096:4096 + 512])]))

        nt, _ = crea_hive(costruisci_ntuser(), "NTUSER.DAT")
        (u / "NTUSER.DAT").write_bytes(nt)
        # log stantio (sequenza più vecchia): avviso "presenti ma non applicati"
        (u / "NTUSER.DAT.LOG1").write_bytes(crea_log_hvle(nt, 5, [(0, nt[4096:4096 + 512])]))

        # hive riconosciuto ma illeggibile di un secondo utente: errore, gli altri proseguono
        rotto = ing / "Users" / "rotto"
        rotto.mkdir(parents=True)
        (rotto / "NTUSER.DAT").write_bytes(b"regf" + b"questo non e' un hive valido" * 40)

        proc, riep = nc.lancia("shellbags.py", caso_dir, ing)
        assert proc.returncode == 0, proc.stderr
        assert riep["stato"] == "riuscita", riep
        # 7 nodi da UsrClass (0,1,0\0,0\0\0,1\0,2,3) + 1 da NTUSER (0) = 8 hit
        assert riep["n_hit"] == 8, riep
        # 3 errori: il nodo "4" malformato, l'albero ShellNoRoam illeggibile, l'hive del secondo utente
        assert riep["n_errori"] == 3, riep
        # 2 avvisi: log applicato (UsrClass) e log stantio (NTUSER)
        assert riep["n_avvisi"] == 2, riep

        caso = casodb.apri(caso_dir, sola_lettura=True)
        try:
            dati = path_di(caso, r"BagMRU\0\0\0")
            assert dati["Path"] == "My Computer:C:\\Dati\\", dati["Path"]
            assert dati["MFT Record Number"] == 5000, dati
            assert dati["Mode"] == "Tiles", dati
            assert dati["Created Date/Time - Local Time (yyyy-mm-dd)"] == "2020-01-01T00:00:02.000000Z", dati
            arch = path_di(caso, r"BagMRU\1\0")
            assert arch["Path"] == "Downloads:Archivio\\", arch["Path"]
            assert arch["MFT Record Number"] == 6000, arch
            senza_slot = path_di(caso, r"BagMRU\2")
            assert "Mode" not in senza_slot, senza_slot           # nessuna Bag: nessun modo
            senza_shell = path_di(caso, r"BagMRU\3")
            assert "Mode" not in senza_shell, senza_shell         # slot senza Shell/ComDlg: nessun modo
            avvisi = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='avviso'")]
            assert any("log di transazione applicati" in m for m in avvisi), avvisi
            assert any("non applicati" in m for m in avvisi), avvisi
            errori = [r[0] for r in caso.db.execute("SELECT messaggio FROM v_errori WHERE livello='errore'")]
            assert any("nodo BagMRU illeggibile" in m for m in errori), errori
            assert any("BagMRU illeggibile" in m for m in errori), errori
            assert any("hive illeggibile" in m for m in errori), errori
            prima = caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        finally:
            caso.chiudi()

        # rilancio: nessun doppione
        proc2, _ = nc.lancia("shellbags.py", caso_dir, ing)
        assert proc2.returncode == 0, proc2.stderr
        caso = casodb.apri(caso_dir, sola_lettura=True)
        try:
            assert caso.db.execute("SELECT count(*) FROM hit").fetchone()[0] == prima, "rilancio: doppioni"
        finally:
            caso.chiudi()

        # file che non è un hive per utente: percorso non riconosciuto, nessun hit, nessun errore
        altro = base / "altro.dat"
        altro.write_bytes(b"non e' un hive" * 10)
        proc3, riep3 = nc.lancia("shellbags.py", caso_dir, altro, ambito="altro")
        assert proc3.returncode == 0, proc3.stderr
        assert riep3["n_hit"] == 0 and riep3["n_errori"] == 0, riep3
    finally:
        tmp.cleanup()
    print("OK prova_shellbags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
