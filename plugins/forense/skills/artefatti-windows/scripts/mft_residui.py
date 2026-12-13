# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser dei residui dell'$MFT: voci non allocate e date $STANDARD_INFORMATION / $FILE_NAME discordanti.

    uv run mft_residui.py --caso CASO --ingresso CASO/estratti/P3

Legge l'$MFT (record da 1024 byte, correzioni di fine settore applicate) e produce due tipi nostri
(gruppo "Nostri"; lo strumento di riferimento non li ha):

  "MFT - Voci non allocate"    una voce per record MFT NON in uso che conserva ancora un $FILE_NAME:
                               nome, voce madre, dimensioni e le otto date ($SI e $FN). Sono i file
                               cancellati di cui il record non e' stato ancora riusato. Il percorso e'
                               quello della cartella madre nella tabella `sorgente` (cartelle
                               dell'enumerazione), valido solo se il numero di sequenza della madre
                               coincide con quello attuale del record; altrimenti "Madre riusata" = 1.
  "MFT - Date discordanti"     una voce per record IN USO in cui valgono insieme due fatti oggettivi:
                               (1) la creazione in $STANDARD_INFORMATION e' precedente di oltre 2 secondi
                               alla creazione in $FILE_NAME; (2) le date di creazione e modifica in $SI hanno
                               frazione di secondo uguale a zero (nessun decimo di microsecondo).
                               Il parser NON conclude che le date siano state alterate: sono indizi.
                               Una copia da archivio zip, da un altro volume o da una cartella condivisa
                               produce lo stesso quadro. Il campo "Criteri" elenca cio' che e' vero e i
                               valori delle date permettono ogni altra verifica.

Il solo $FILE_NAME considerato e' quello Win32 (o Win32+DOS); in assenza, il primo disponibile.
Le voci di estensione (record base non nullo) e le voci con firma non valida sono saltate (le
seconde, contate in un avviso). Date in UTC (FILETIME); nessuna in ora locale.
Limiti: gli attributi non residenti ($ATTRIBUTE_LIST) non sono seguiti, quindi un file con molti
nomi o con $FILE_NAME in un'estensione puo' avere solo parte delle date; la dimensione e' quella
del $FILE_NAME (di solito 0 per i file, aggiornata solo alla chiusura delle directory) oppure, se
c'e', la dimensione reale dell'attributo $DATA senza nome.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"
UTC = " - UTC (yyyy-mm-dd)"
MASCHERA = 0xFFFFFFFFFFFF
NAMESPACE = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32 e DOS"}

CAMPI = [
    Campo("Nome del file", "testo", ruolo="nome_file"),
    Campo("Percorso completo", "testo", ruolo="percorso", in_impronta=False),
    Campo("Dimensione (byte)", "intero", ruolo="dimensione"),
    Campo("SI Created Date/Time" + UTC, "data", ruolo="data_creazione"),
    Campo("SI Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("SI MFT Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("SI Accessed Date/Time" + UTC, "data", ruolo="data_accesso"),
    Campo("FN Created Date/Time" + UTC, "data", ruolo="data_creazione"),
    Campo("FN Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("FN MFT Modified Date/Time" + UTC, "data", ruolo="data_modifica"),
    Campo("FN Accessed Date/Time" + UTC, "data", ruolo="data_accesso"),
    Campo("MFT Record Number", "intero"),
    Campo("MFT Sequence Number", "intero"),
    Campo("Parent MFT Record Number", "intero"),
    Campo("Parent MFT Sequence Number", "intero"),
    Campo("Cartella", "intero", descrizione="1 = e' una cartella"),
    Campo("Namespace del nome", "testo"),
    Campo("Madre riusata", "intero", in_impronta=False,
          descrizione="1 = la sequenza della madre nel $FILE_NAME non coincide con quella attuale della voce"),
    Campo("Criteri", "testo", descrizione="fatti oggettivi che hanno fatto selezionare la voce (solo per le date discordanti)"),
    Campo("Differenza creazione FN - SI (s)", "reale", descrizione="solo per le date discordanti"),
]


def applica_fixup(rec: bytearray) -> bool:
    """Applica l'update sequence array; False se i valori di controllo non coincidono (record corrotto)."""
    fo, fc = struct.unpack_from("<HH", rec, 4)
    if fc < 2 or fo + 2 * fc > len(rec):
        return False
    usn = rec[fo:fo + 2]
    for i in range(1, fc):
        fine = i * 512
        if fine > len(rec):
            break
        if rec[fine - 2:fine] != usn:
            return False
        rec[fine - 2:fine] = rec[fo + 2 * i:fo + 2 * i + 2]
    return True


def leggi_record(rec: bytearray) -> dict | None:
    """Decodifica un record MFT gia' corretto: None per record di estensione o senza attributi utili."""
    flags = struct.unpack_from("<H", rec, 0x16)[0]
    if struct.unpack_from("<Q", rec, 0x20)[0] & MASCHERA:
        return None
    seq = struct.unpack_from("<H", rec, 0x10)[0]
    p = struct.unpack_from("<H", rec, 0x14)[0]
    si, fn, dati = None, {}, None
    while p + 16 <= len(rec):
        t, ln = struct.unpack_from("<II", rec, p)
        if t == 0xFFFFFFFF or ln < 16 or p + ln > len(rec):
            break
        if rec[p + 8] == 0:                                    # residente
            co = struct.unpack_from("<H", rec, p + 0x14)[0]
            if t == 0x10 and p + co + 32 <= len(rec):
                si = struct.unpack_from("<4Q", rec, p + co)
            elif t == 0x30 and p + co + 66 <= len(rec):
                madre, c, m, mm, a, alloc, reale, fl, _rip, nl, ns = struct.unpack_from("<Q4QQQIIBB", rec, p + co)
                nome = rec[p + co + 66:p + co + 66 + 2 * nl].decode("utf-16-le", "replace")
                fn[ns] = {"madre": madre, "date": (c, m, mm, a), "reale": reale, "nome": nome, "ns": ns}
            elif t == 0x80 and rec[p + 9] == 0 and dati is None:
                dati = struct.unpack_from("<I", rec, p + 0x10)[0]
        else:                                                  # non residente
            if t == 0x80 and rec[p + 9] == 0 and dati is None and p + 0x38 <= len(rec):
                dati = struct.unpack_from("<Q", rec, p + 0x30)[0]
        p += ln
    if not fn:
        return None
    scelto = fn.get(1) or fn.get(3) or fn.get(0) or next(iter(fn.values()))
    return {"in_uso": bool(flags & 1), "cartella": bool(flags & 2), "seq": seq, "si": si, "fn": scelto, "dati": dati}


def da_filetime_o_none(v):
    return tempo.da_filetime(v) if v else None


def criteri(r: dict) -> tuple[list[str], float | None]:
    """Fatti oggettivi sulle date: (elenco dei criteri veri, differenza FN-SI in secondi)."""
    if not r["si"]:
        return [], None
    si_c, si_m = r["si"][0], r["si"][1]
    fn_c = r["fn"]["date"][0]
    vero = []
    diff = (fn_c - si_c) / 1e7 if si_c and fn_c else None
    if diff is not None and diff > 2:
        vero.append("creazione $SI precedente a creazione $FN")
    if si_c and si_m and si_c % 10_000_000 == 0 and si_m % 10_000_000 == 0:
        vero.append("date $SI senza frazione di secondo")
    return vero, diff


def sequenze_e_cartelle(caso, sid):
    """Cartelle della partizione: voce -> percorso, dalla tabella sorgente."""
    info = caso.info_sorgente(sid)
    padre = info["padre_id"] if info is not None else None
    out: dict[int, str] = {}
    if padre is None:
        return out
    for voce, percorso in caso.db.execute(
            "SELECT voce, percorso FROM sorgente WHERE tipo='cartella' AND padre_id=? AND copia_shadow IS NULL AND voce IS NOT NULL", (padre,)):
        if percorso is not None and voce not in out:
            out[voce] = percorso.strip("/")
    return out


def elabora(caso, es, file, args):
    t_libero = caso.definisci_tipo("MFT - Voci non allocate", "Nostri", CAMPI, parser="mft-residui",
                                   descrizione="Record MFT non in uso con $FILE_NAME ancora leggibile (file cancellati)")
    t_date = caso.definisci_tipo("MFT - Date discordanti", "Nostri", CAMPI, parser="mft-residui",
                                 descrizione="Record MFT in uso con creazione $SI anteriore a $FN e date $SI senza frazione di secondo")
    for percorso in [f for f in file if f.name.lower() == "$mft"]:
        es.conta_ingresso()
        sid = caso.sorgente_da_file(percorso)
        cartelle = sequenze_e_cartelle(caso, sid)
        try:
            dati = percorso.read_bytes()
        except Exception as e:
            es.errore("$MFT illeggibile", sorgente_id=sid, dove=percorso.name, eccezione=e)
            continue
        dim = 1024
        if dati[:4] == b"FILE":
            d = struct.unpack_from("<I", dati, 0x1C)[0]
            dim = d if d in (1024, 4096) else 1024
        n = len(dati) // dim
        seq_attuale = {}
        for k in range(n):
            if dati[k * dim:k * dim + 4] == b"FILE":
                seq_attuale[k] = struct.unpack_from("<H", dati, k * dim + 0x10)[0]
        cattivi = 0
        n_libere = n_date = 0
        for k in range(n):
            grezzo = dati[k * dim:(k + 1) * dim]
            if grezzo[:4] != b"FILE":
                if grezzo[:4] == b"BAAD":
                    cattivi += 1
                continue
            try:
                rec = bytearray(grezzo)
                if not applica_fixup(rec):
                    cattivi += 1
                    continue
                r = leggi_record(rec)
                if r is None:
                    continue
                fn = r["fn"]
                vero, diff = criteri(r)
                if r["in_uso"]:
                    if not (len(vero) == 2):
                        continue
                    tipo = t_date
                else:
                    tipo = t_libero
                madre_v, madre_s = fn["madre"] & MASCHERA, fn["madre"] >> 48
                riusata = int(seq_attuale.get(madre_v, madre_s) != madre_s)
                base = cartelle.get(madre_v) if madre_v != 5 else ""
                perc = None
                if base is not None and not riusata:
                    perc = f"{base}/{fn['nome']}" if base else fn["nome"]
                si = r["si"] or (0, 0, 0, 0)
                v = {"Nome del file": fn["nome"], "Percorso completo": perc,
                     "Dimensione (byte)": r["dati"] if r["dati"] is not None else fn["reale"],
                     "SI Created Date/Time" + UTC: da_filetime_o_none(si[0]), "SI Modified Date/Time" + UTC: da_filetime_o_none(si[1]),
                     "SI MFT Modified Date/Time" + UTC: da_filetime_o_none(si[2]), "SI Accessed Date/Time" + UTC: da_filetime_o_none(si[3]),
                     "FN Created Date/Time" + UTC: da_filetime_o_none(fn["date"][0]), "FN Modified Date/Time" + UTC: da_filetime_o_none(fn["date"][1]),
                     "FN MFT Modified Date/Time" + UTC: da_filetime_o_none(fn["date"][2]), "FN Accessed Date/Time" + UTC: da_filetime_o_none(fn["date"][3]),
                     "MFT Record Number": k, "MFT Sequence Number": r["seq"],
                     "Parent MFT Record Number": madre_v, "Parent MFT Sequence Number": madre_s,
                     "Cartella": int(r["cartella"]), "Namespace del nome": NAMESPACE.get(fn["ns"], str(fn["ns"])),
                     "Madre riusata": riusata}
                if tipo is t_date:
                    v["Criteri"] = " ; ".join(vero)
                    v["Differenza creazione FN - SI (s)"] = diff
                    n_date += 1
                else:
                    n_libere += 1
                es.hit(tipo, v, sid, posizione="offset_file", scostamento=k * dim)
            except Exception as e:
                es.errore("record MFT non decodificabile", sorgente_id=sid, dove=f"voce {k}", eccezione=e)
        if cattivi:
            es.avviso(f"{cattivi} record con firma BAAD o correzioni di settore non valide, saltati", sorgente_id=sid)
        es.nota = f"{n} record; voci non allocate {n_libere}; date discordanti {n_date}"


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
