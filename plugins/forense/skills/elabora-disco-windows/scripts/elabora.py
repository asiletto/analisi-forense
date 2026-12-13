# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Orchestratore: esegue nell'ordine le fasi dell'elaborazione di un disco Windows e i parser registrati.

    uv run elabora.py --caso CASO --immagine IMMAGINE [--fuso Europe/Rome]     # primo lancio
    uv run elabora.py --caso CASO                                               # riprende da dove si era fermato
    uv run elabora.py --caso CASO --elenca                                      # mostra fasi e parser, senza eseguire
    uv run elabora.py --caso CASO --rifai prefetch                              # rilancia un parser già fatto
    uv run elabora.py --caso CASO --solo parser --parser prefetch
    uv run elabora.py --caso CASO --salta copie-shadow                          # senza aprire le copie shadow
    uv run elabora.py --caso CASO --copia-shadow 1 --copia-shadow 3             # solo queste copie shadow

Fasi, nell'ordine:
  crea-caso        crea caso.db, registra immagine, partizioni, copie shadow (solo se il caso non esiste)
  enumera          elenco del file system nella tabella sorgente (saltata se già fatta)
  estrai-sistema   copia in CASO/estratti/ i file di sistema ammessi (riprende: salta ciò che c'è già)
  copie-shadow     apre ogni copia shadow come volume, ne enumera il file system in `sorgente` e ne estrae in
                   CASO/estratti/P<n>-VSS<k>/ i file ammessi diversi dal vivo e dalle copie precedenti (copie-shadow.py).
                   Su un volume APFS le copie sono le istantanee (P<n>V<k>-SNAP<k>, istantanee-apfs.py)
  parser           ogni parser attivo dei registri skills/*/parser.toml che trova i suoi file d'ingresso: sul volume
                   vivo (ambito P<n>) e su ogni cartella P<n>-VSS<k> (ambito P<n>-VSS<k>, con --copia-shadow k).
                   Ordine: rispetta `dopo` di parser.toml. Il fuso della macchina si ricava prima dal registro
                   (registro-sistema) per i parser con `richiede_fuso`. I parser "in flusso" (`flusso = true`:
                   documenti, media, cifrati) leggono dall'immagine con l'ambito scelto da --ambito-flusso
                   (predefinito: tutto il volume, perché lo strumento di riferimento cataloga come "parsing" anche i media e i documenti
                   dentro Windows e Program Files; l'ambito "utente" è più veloce ma li perde), solo sul volume vivo,
                   a passate di --minuti-flusso con ripresa automatica finché non hanno finito
  deduplica        marca gli hit identici trovati in più ambienti (vivo, copie shadow, carving), senza cancellare nulla
  indice           indice di ricerca a tutto testo su hit e percorsi (incrementale; rifatto se cambiano gli hit)

Ripetibile: una fase o un parser già riuscito non viene rilanciato, salvo --rifai o salvo che
lo script del parser sia cambiato dall'ultima esecuzione. Un parser che fallisce non ferma
gli altri. Ogni esecuzione è nella tabella `esecuzione`; le uscite stanno in CASO/log/.

Un'elaborazione completa può durare a lungo (enumerazione ed estrazione leggono l'immagine):
lanciarla in background e rilanciarla se viene interrotta. Il calcolo degli hash di tutti
i file NON è una fase: si chiede a parte con hash-file.py.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import casodb          # noqa: E402
import istantanee_apfs  # noqa: E402
import parser_comune   # noqa: E402
import tempo           # noqa: E402

QUI = Path(__file__).resolve().parent
PLUGIN = Path(__file__).resolve().parents[3]
FASI = ("crea-caso", "enumera", "estrai-sistema", "copie-shadow", "parser", "deduplica", "indice")

# Ambiti dei parser in flusso (documenti, media, cifrati): nome -> opzioni passate allo script.
# Il predefinito del giro completo è "volume": è l'unico che copre le cartelle di sistema (Windows, Program Files,
# ProgramData), dove sta la grande maggioranza dei media e dei documenti che lo strumento di riferimento cataloga come "parsing"; l'ambito
# "utente" (solo le cartelle dell'utente) è più veloce ma su un disco Windows trova pochissimi media/documenti.
AMBITI_FLUSSO = {
    "utente": [],
    "appdata": ["--appdata"],
    "cache": ["--appdata", "--con-cache"],
    "volume": ["--tutto-il-volume"],
    "volume-cache": ["--tutto-il-volume", "--con-cache"],
}


def ultima_riga_json(testo: str) -> dict:
    for riga in reversed(testo.strip().splitlines()):
        riga = riga.strip()
        if riga.startswith("{"):
            try:
                return json.loads(riga)
            except json.JSONDecodeError:
                continue
    try:
        return json.loads(testo)
    except json.JSONDecodeError:
        return {}


def ordina(voci: list[dict]) -> list[dict]:
    """Ordine dei parser rispettando il campo 'dopo' (chi dipende da un altro viene dopo)."""
    per_nome = {v["nome"]: v for v in voci}
    fatto, ordine = set(), []

    def visita(v, catena=()):
        if v["nome"] in fatto:
            return
        if v["nome"] in catena:
            raise casodb.ErroreCaso(f"dipendenza circolare tra parser: {' -> '.join(catena + (v['nome'],))}")
        for d in v.get("dopo", []):
            if d in per_nome:
                visita(per_nome[d], catena + (v["nome"],))
        fatto.add(v["nome"])
        ordine.append(v)

    for v in voci:
        visita(v)
    return ordine


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--caso", required=True, help="cartella del caso")
    ap.add_argument("--immagine", help="immagine di disco: serve solo al primo lancio")
    ap.add_argument("--nome", help="nome descrittivo del caso (primo lancio)")
    ap.add_argument("--fuso", help="fuso della macchina esaminata, se noto")
    ap.add_argument("--partizione", help="sigla della partizione da elaborare (predefinita: la principale)")
    ap.add_argument("--bodyfile", help="elenco fls -r -m già pronto, per saltare l'enumerazione dall'immagine")
    ap.add_argument("--solo", action="append", default=[], help=f"esegue solo queste fasi ({', '.join(FASI)}); ripetibile")
    ap.add_argument("--salta", action="append", default=[], help="salta queste fasi; ripetibile")
    ap.add_argument("--parser", action="append", default=[], help="solo questi parser (nome del registro); ripetibile")
    ap.add_argument("--rifai", action="append", default=[],
                    help="rilancia anche se già fatto: nome di un parser, 'parser' (tutti), 'copie-shadow', 'deduplica', 'indice' o 'tutto'; ripetibile")
    ap.add_argument("--copia-shadow", type=int, action="append", default=[], metavar="N",
                    help="elabora solo la copia shadow N (ripetibile); predefinito: tutte")
    ap.add_argument("--minuti-copie", type=float, default=0, help="tempo massimo per la fase copie-shadow (0 = nessun limite)")
    ap.add_argument("--minuti-parser", type=float, default=0, help="tempo massimo per ogni parser (0 = nessun limite)")
    ap.add_argument("--minuti-flusso", type=float, default=8,
                    help="durata di ogni passata dei parser in flusso (documenti, media, cifrati); riprendono da soli finché non finiscono (predefinito 8)")
    ap.add_argument("--ambito-flusso", default="volume", choices=list(AMBITI_FLUSSO),
                    help="ambito dei parser in flusso: 'utente' = cartelle utente fuori da AppData, radici, pubbliche, Cestino, "
                         "cancellati (veloce, ma perde i media/documenti in Windows, Program Files e AppData); 'appdata' = anche AppData; "
                         "'cache' = anche le cache dei browser; 'volume' = tutto il volume (PREDEFINITO: coincide con il 'parsing' dello strumento di riferimento, "
                         "che cataloga anche i file di sistema); 'volume-cache' = tutto il volume comprese le cache dei browser")
    ap.add_argument("--flusso-opzione", action="append", default=[], metavar="OPZIONE",
                    help="opzione in più per i parser in flusso, oltre a --ambito-flusso, es. --flusso-opzione=--modello='Windows/Web/**' (ripetibile)")
    ap.add_argument("--max-passate-flusso", type=int, default=400, help="passate al massimo per ogni parser in flusso (sicurezza contro i cicli)")
    ap.add_argument("--elenca", action="store_true", help="mostra che cosa verrebbe fatto, senza eseguire")
    ap.add_argument("--json", action="store_true", help="aggiunge in fondo il riepilogo in JSON")
    args = ap.parse_args()

    for f in args.solo + args.salta:
        if f not in FASI:
            ap.error(f"fase sconosciuta: {f} (fasi: {', '.join(FASI)})")
    attive = [f for f in FASI if (not args.solo or f in args.solo) and f not in args.salta]
    cartella = Path(args.caso).expanduser().resolve()
    esiti: list[dict] = []
    t_inizio = time.monotonic()

    def nota(fase: str, nome: str, esito: str, durata: float = 0.0, hit=None, errori=None, dettaglio: str = "") -> None:
        esiti.append({"fase": fase, "nome": nome, "esito": esito, "durata_s": round(durata, 2), "n_hit": hit,
                      "n_errori": errori, "dettaglio": dettaglio})
        if not args.elenca and (cartella / "log").is_dir():
            with open(cartella / "log" / "elabora.log", "a", encoding="utf-8") as registro:
                registro.write(f"{tempo.adesso()}\t{fase}\t{nome}\t{esito}\t{durata:.2f}\t{hit}\t{errori}\t{dettaglio}\n")

    def lancia(script: str, argomenti: list[str], nome_log: str, con_uv: bool = False, minuti: float = 0):
        comando = (["uv", "run", "--quiet", script] if con_uv else [sys.executable, script]) + argomenti
        t0 = time.monotonic()
        try:
            r = subprocess.run(comando, capture_output=True, text=True, timeout=minuti * 60 if minuti else None)
            codice, uscita, errore = r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired as e:
            codice, uscita, errore = 124, (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), \
                f"interrotto dopo {minuti} minuti"
        except FileNotFoundError as e:
            codice, uscita, errore = 127, "", f"comando assente: {e}"
        durata = time.monotonic() - t0
        if (cartella / "log").is_dir():
            with open(cartella / "log" / f"{nome_log}.log", "a", encoding="utf-8") as registro:
                registro.write(f"=== {tempo.adesso()}  uscita {codice}  {durata:.1f} s  {' '.join(comando)}\n{uscita}\n{errore}\n")
        return codice, ultima_riga_json(uscita), errore.strip().splitlines()[-1] if errore.strip() else "", durata

    def lancia_flusso(v: dict, ambito: str, sigla: str) -> bool:
        """Esegue un parser in flusso (flusso = true) con l'ambito predefinito, a passate riprendibili, finché ha finito."""
        nonlocal caso
        nome = v["nome"]
        script = Path(v["percorso_script"])
        if not script.is_file():
            nota("parser", nome, "fallita", dettaglio=f"script assente: {v['script']}")
            return False
        opzioni_flusso = AMBITI_FLUSSO[args.ambito_flusso] + list(args.flusso_opzione)
        impronta_script = hashlib.sha256(script.read_bytes()).hexdigest() + "|" + " ".join(opzioni_flusso)
        k_fine, k_corso = f"flusso-completo:{nome}:{ambito}", f"flusso-in-corso:{nome}:{ambito}"
        rifai = bool({nome, "parser", "tutto"} & set(args.rifai))
        if caso.leggi(k_fine) == impronta_script and not rifai:
            nota("parser", nome, "già fatta", dettaglio="parser in flusso completato")
            return False
        if args.elenca:
            nota("parser", nome, "da fare", dettaglio="parser in flusso: ambito '%s', a passate di %g minuti con ripresa"
                 % (args.ambito_flusso, args.minuti_flusso))
            return False
        riprendi = caso.leggi(k_corso) == impronta_script and not rifai
        caso.imposta(k_corso, impronta_script)
        tot = {"hit": 0, "errori": 0, "durata": 0.0, "passate": 0}
        completo, errore = False, ""
        caso.chiudi()
        for passata in range(1, args.max_passate_flusso + 1):
            arg = ["--caso", str(cartella), "--partizione", sigla, "--minuti", str(args.minuti_flusso)] + opzioni_flusso
            if riprendi or passata > 1:
                arg.append("--riprendi")
            codice, r, err, durata = lancia(str(script), arg, f"parser-{nome}-{ambito}", con_uv=True, minuti=args.minuti_flusso + 5)
            tot["durata"] += durata
            tot["passate"] = passata
            tot["hit"] += r.get("n_hit") or 0
            tot["errori"] += r.get("n_errori") or 0
            if codice != 0 or r.get("stato") != "riuscita":
                errore = err or "uscita senza riepilogo JSON"
                break
            if r.get("completo"):
                completo = True
                break
        caso = casodb.apri(cartella)
        if completo:
            caso.imposta(k_fine, impronta_script)
            caso.imposta(k_corso, "")
        nota("parser", nome, "eseguita" if completo else ("fallita" if errore else "incompleta"), tot["durata"], tot["hit"], tot["errori"],
             dettaglio=errore or f"{tot['passate']} passate da {args.minuti_flusso:g} minuti" + ("" if completo else "; rilanciare per continuare"))
        return completo

    esiste = (cartella / casodb.NOME_DB).exists()

    # ---- crea-caso
    if "crea-caso" in attive:
        if esiste and not args.fuso:
            nota("crea-caso", "", "già fatta")
        elif args.elenca:
            nota("crea-caso", "", "da fare" if args.immagine or esiste else "BLOCCATA", dettaglio="" if args.immagine or esiste else "serve --immagine")
        elif not esiste and not args.immagine:
            nota("crea-caso", "", "fallita", dettaglio="il caso non esiste: serve --immagine")
        else:
            arg = ["--caso", str(cartella)]
            for nome_opzione, valore in (("--immagine", args.immagine), ("--nome", args.nome), ("--fuso", args.fuso)):
                if valore:
                    arg += [nome_opzione, valore]
            codice, _r, err, durata = lancia(str(QUI / "crea-caso.py"), arg, "crea-caso")
            nota("crea-caso", "", "eseguita" if codice == 0 else "fallita", durata, dettaglio=err if codice else "")
            esiste = (cartella / casodb.NOME_DB).exists()
    if not esiste:
        if not esiti:
            nota("crea-caso", "", "fallita", dettaglio="il caso non esiste: lanciare con --immagine")
        return stampa(esiti, args, t_inizio)

    casodb.migra(cartella)
    caso = casodb.apri(cartella, sola_lettura=args.elenca)
    part = caso.partizione(args.partizione)
    sigla = part["sigla"]
    radice = caso.cartella_estratti / sigla
    arg_base = ["--caso", str(cartella), "--partizione", sigla]

    # ---- enumera
    if "enumera" in attive:
        if part["enumerata"]:
            nota("enumera", sigla, "già fatta")
        elif args.elenca:
            nota("enumera", sigla, "da fare")
        else:
            caso.chiudi()
            codice, r, err, durata = lancia(str(QUI / "enumera.py"), arg_base + (["--bodyfile", args.bodyfile] if args.bodyfile else []),
                                            f"enumera-{sigla}")
            nota("enumera", sigla, "eseguita" if codice == 0 else "fallita", durata, errori=r.get("n_errori"),
                 dettaglio=err if codice else f"{r.get('voci_inserite')} voci")
            caso = casodb.apri(cartella)
            part = caso.partizione(sigla)

    # ---- estrai-sistema
    if "estrai-sistema" in attive:
        if not part["enumerata"]:
            nota("estrai-sistema", sigla, "BLOCCATA" if args.elenca else "fallita", dettaglio="partizione non enumerata")
        elif args.elenca:
            nota("estrai-sistema", sigla, "da fare (salta ciò che è già estratto)")
        else:
            caso.chiudi()
            codice, r, err, durata = lancia(str(QUI / "estrai-sistema.py"), arg_base, f"estrai-sistema-{sigla}-uscita")
            if codice == 0 and r.get("estratti") == 0 and r.get("completo"):
                esito = "già fatta"
            else:
                esito = "eseguita" if codice == 0 and r.get("completo", True) else ("incompleta" if codice == 0 else "fallita")
            nota("estrai-sistema", sigla, esito, durata, errori=r.get("n_errori"),
                 dettaglio=err if codice else f"{r.get('estratti')} estratti ora, {r.get('totale_estratti')} in tutto, {(r.get('rifiutati') or 0) + (r.get('gia_rifiutati') or 0)} rifiutati")
            caso = casodb.apri(cartella)

    # ---- copie-shadow
    if "copie-shadow" in attive:
        copie = [r for r in caso.db.execute("SELECT numero, identificativo FROM copia_shadow WHERE partizione_id = ? ORDER BY numero",
                                            (part["partizione_id"],))
                 if not args.copia_shadow or r["numero"] in args.copia_shadow]
        if not copie:
            nota("copie-shadow", sigla, "senza ingresso", dettaglio="nessuna istantanea APFS rilevata" if istantanee_apfs.volume_apfs(part) else "nessuna copia shadow rilevata")
        elif args.elenca:
            fatte = [r["numero"] for r in copie if caso.gia_fatta("estrai-vss", None, istantanee_apfs.sigla_copia(sigla, r["numero"], r["identificativo"]))]
            nota("copie-shadow", sigla, "da fare", dettaglio=f"{len(copie)} copie ({len(fatte)} già elaborate; il rilancio salta ciò che c'è)")
        else:
            arg = arg_base + sum((["--copia", str(r["numero"])] for r in copie), [])
            if args.minuti_copie:
                arg += ["--minuti", str(args.minuti_copie)]
            if {"copie-shadow", "tutto"} & set(args.rifai):
                arg += ["--ricomincia"]
            caso.chiudi()
            # volume APFS: le istantanee (istantanee-apfs.py, stesse tabelle); NTFS: le copie shadow VSS (copie-shadow.py)
            script_copie = "istantanee-apfs.py" if istantanee_apfs.volume_apfs(part) else "copie-shadow.py"
            codice, r, err, durata = lancia(str(QUI / script_copie), arg, f"copie-shadow-{sigla}-uscita", con_uv=True)
            caso = casodb.apri(cartella)
            ex = [c.get("estrazione") or {} for c in r.get("copie", [])]
            nuovi = sum(e.get("estratti", 0) for e in ex)
            if codice != 0:
                esito = "fallita"
            elif not r.get("completo", True):
                esito = "incompleta"
            elif nuovi == 0 and all(c.get("enumerazione") == "già fatta" for c in r.get("copie", [])):
                esito = "già fatta"
            else:
                esito = "eseguita"
            nota("copie-shadow", sigla, esito, durata, errori=sum(e.get("falliti", 0) for e in ex),
                 dettaglio=err if codice else f"{len(r.get('copie', []))} copie, {nuovi} file diversi estratti ora "
                           f"({sum(e.get('uguali', 0) for e in ex)} uguali a versioni già note), {r.get('totale_estratti_copie')} in tutto, "
                           f"{sum(e.get('rifiutati', 0) for e in ex)} rifiutati")

    # ---- parser: sul volume vivo e su ogni copia shadow estratta
    if "parser" in attive:
        voci = ordina(parser_comune.registri_del_plugin(PLUGIN))
        sconosciuti = set(args.parser) - {v["nome"] for v in voci}
        if sconosciuti:
            raise casodb.ErroreCaso(f"parser sconosciuti: {sorted(sconosciuti)} (registrati: {[v['nome'] for v in voci]})")
        # fuso della macchina: i parser che convertono date locali (`richiede_fuso`) lo leggono dal caso. Se non è noto lo ricava
        # prima registro-sistema (hive SYSTEM, TimeZoneInformation), che lo scrive nel caso (chiave fuso_windows)
        if args.parser and caso.fuso is None and any(v["richiede_fuso"] and v["nome"] in args.parser for v in voci):
            args.parser = list(args.parser) + ["registro-sistema"]
            nota("fuso", "", "dipendenza", dettaglio="aggiunto registro-sistema: ricava il fuso della macchina per i parser che ne hanno bisogno")
        voci = ordina(voci)
        ambiti = [(sigla, radice, None)]
        for r in caso.db.execute("SELECT numero, identificativo FROM copia_shadow WHERE partizione_id = ? ORDER BY numero", (part["partizione_id"],)):
            if args.copia_shadow and r["numero"] not in args.copia_shadow:
                continue
            nome_vss = istantanee_apfs.sigla_copia(sigla, r["numero"], r["identificativo"])
            if (caso.cartella_estratti / nome_vss).is_dir():
                ambiti.append((nome_vss, caso.cartella_estratti / nome_vss, r["numero"]))
        # quando ogni file è stato estratto: un parser già fatto riparte se un suo ingresso è arrivato dopo
        # (per esempio un tipo di file ammesso da una versione nuova del plugin)
        estratto_in = {r[0].lower(): r[1] for r in caso.db.execute(
            "SELECT percorso_locale, max(esecuzione_id) FROM estratto GROUP BY percorso_locale COLLATE NOCASE")}
        for ambito, radice_ambito, numero_copia in ambiti:
            senza_ingresso = 0
            for v in voci:
                nome = v["nome"]
                if args.parser and nome not in args.parser:
                    continue
                if not v.get("attivo", True) and nome not in args.parser:
                    if numero_copia is None:
                        nota("parser", nome, "disattivato")
                    continue
                script = Path(v["percorso_script"])
                if not script.is_file():
                    nota("parser", nome if numero_copia is None else f"{nome} ({ambito})", "fallita", dettaglio=f"script assente: {v['script']}")
                    continue
                if v.get("flusso"):
                    if numero_copia is None:
                        lancia_flusso(v, ambito, sigla)
                    continue                                     # i parser in flusso non lavorano sulle copie shadow
                ingressi = parser_comune.trova_ingressi([radice_ambito], v["ingresso"], per_nome=False) if radice_ambito.is_dir() else []
                if not ingressi:
                    if numero_copia is None:
                        nota("parser", nome, "senza ingresso", dettaglio="nessun file corrisponde ai modelli in " + radice_ambito.name)
                    else:
                        senza_ingresso += 1                   # nelle copie shadow ci sono solo i file diversi: è normale
                    continue
                etichetta = nome if numero_copia is None else f"{nome} ({ambito})"
                impronta_script = hashlib.sha256(script.read_bytes()).hexdigest()
                if v.get("richiede_fuso"):
                    impronta_script += ":" + (caso.fuso or "")     # cambiato il fuso, il parser va rifatto
                chiave = f"script:{nome}:{ambito}"
                precedente = caso.gia_fatta("parser", nome, ambito)
                rifai = bool({nome, "parser", "tutto"} & set(args.rifai))
                cambiato = precedente is not None and caso.leggi(chiave) not in (None, impronta_script)
                nuovi = precedente is not None and any(
                    estratto_in.get((caso.relativo(i) or "").lower(), 0) > precedente["esecuzione_id"] for i in ingressi)
                if precedente is not None and not rifai and not cambiato and not nuovi:
                    nota("parser", etichetta, "già fatta", precedente["durata_s"] or 0, precedente["n_hit"], precedente["n_errori"])
                    continue
                motivo = ("richiesto con --rifai" if rifai and precedente is not None else
                          "script cambiato" if cambiato else "nuovi file d'ingresso" if nuovi else "")
                if args.elenca:
                    nota("parser", etichetta, "da fare", dettaglio=f"{len(ingressi)} file d'ingresso" + (f"; {motivo}" if motivo else ""))
                    continue
                caso.chiudi()
                argomenti_parser = ["--caso", str(cartella), "--ingresso", str(radice_ambito)]
                if numero_copia is not None:
                    argomenti_parser += ["--copia-shadow", str(numero_copia), "--ambito", ambito]
                codice, r, err, durata = lancia(str(script), argomenti_parser, f"parser-{nome}-{ambito}", con_uv=True, minuti=args.minuti_parser)
                caso = casodb.apri(cartella)
                riuscito = codice == 0 and r.get("stato") == "riuscita"
                if riuscito:
                    caso.imposta(chiave, impronta_script)
                elif codice == 124:
                    caso.db.execute("UPDATE esecuzione SET stato = 'interrotta', fine_utc = ?, nota = 'tempo massimo superato' "
                                    "WHERE fase = 'parser' AND parser = ? AND ambito = ? AND stato = 'in_corso'", (tempo.adesso(), nome, ambito))
                nota("parser", etichetta, "eseguita" if riuscito else "fallita", durata, r.get("n_hit"), r.get("n_errori"),
                     dettaglio=(err or "uscita senza riepilogo JSON") if not riuscito else motivo)
                if riuscito and nome == "registro-sistema" and numero_copia is None:
                    nota("fuso", "", "ricavato" if caso.fuso else "ignoto",
                         dettaglio=caso.fuso or "TimeZoneInformation non trovato: le date locali restano testo, fuori dalla timeline")
            if senza_ingresso:
                nota("parser", f"({ambito})", "senza ingresso", dettaglio=f"{senza_ingresso} parser senza file diversi da elaborare in questa copia")

    # ---- deduplica
    if "deduplica" in attive:
        n_hit = caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        r_hit = caso.db.execute("SELECT coalesce(max(hit_id), 0), count(*) FROM hit").fetchone()
        aggiornata = caso.leggi("dedup_stato") == f"{r_hit[0]}:{r_hit[1]}"
        if n_hit == 0:
            nota("deduplica", "", "senza ingresso", dettaglio="nessun hit")
        elif aggiornata and not ({"deduplica", "tutto"} & set(args.rifai)):
            marcati = caso.db.execute("SELECT count(*) FROM hit_duplicato").fetchone()[0]
            nota("deduplica", "", "già fatta", dettaglio=f"{marcati} hit secondari")
        elif args.elenca:
            nota("deduplica", "", "da fare")
        else:
            caso.chiudi()
            codice, r, err, durata = lancia(str(QUI / "deduplica.py"), ["--caso", str(cartella)], "deduplica")
            caso = casodb.apri(cartella)
            nota("deduplica", "", "eseguita" if codice == 0 else "fallita", durata,
                 dettaglio=err if codice else f"{r.get('gruppi_di_identici')} gruppi di identici, {r.get('secondari_marcati')} hit secondari marcati (nulla cancellato)")

    # ---- indice
    if "indice" in attive:
        n_hit = caso.db.execute("SELECT count(*) FROM hit").fetchone()[0]
        nuovi = caso.db.execute("SELECT count(*) FROM hit WHERE hit_id NOT IN (SELECT hit_id FROM ricerca_hit)").fetchone()[0]
        orfani = caso.db.execute("SELECT count(*) FROM ricerca_hit WHERE hit_id NOT IN (SELECT hit_id FROM hit)").fetchone()[0]
        n_sorg = caso.db.execute("SELECT count(*) FROM sorgente WHERE tipo IN ('file','cartella','ads') AND percorso IS NOT NULL").fetchone()[0]
        aggiornato = nuovi == 0 and orfani == 0 and caso.leggi("indice_n_sorgenti") == str(n_sorg)
        rifai_indice = bool({"indice", "tutto"} & set(args.rifai))
        if n_hit == 0 and n_sorg == 0:
            nota("indice", "", "senza ingresso", dettaglio="nessun hit né percorso")
        elif aggiornato and not rifai_indice:
            nota("indice", "", "già fatta")
        elif args.elenca:
            nota("indice", "", "da fare", dettaglio=f"{nuovi} hit da aggiungere, {orfani} da togliere")
        else:
            caso.chiudi()
            codice, r, err, durata = lancia(str(QUI / "indice.py"), ["--caso", str(cartella)] + (["--ricostruisci"] if rifai_indice else []), "indice")
            caso = casodb.apri(cartella)
            nota("indice", "", "eseguita" if codice == 0 else "fallita", durata,
                 dettaglio=err if codice else f"{(r.get('hit') or {}).get('hit_aggiunti', 0)} hit e {(r.get('percorsi') or {}).get('percorsi_aggiunti', 0)} percorsi aggiunti")
    caso.chiudi()
    return stampa(esiti, args, t_inizio)


def stampa(esiti: list[dict], args, t_inizio: float) -> int:
    print("| Fase | Nome | Esito | Durata (s) | Hit | Errori | Dettaglio |")
    print("|---|---|---|---|---|---|---|")
    for e in esiti:
        print(f"| {e['fase']} | {e['nome']} | {e['esito']} | {e['durata_s']} | {'' if e['n_hit'] is None else e['n_hit']} | "
              f"{'' if e['n_errori'] is None else e['n_errori']} | {e['dettaglio']} |")
    falliti = [e for e in esiti if e["esito"] in ("fallita", "incompleta")]
    totale = round(time.monotonic() - t_inizio, 1)
    print(f"\nTempo totale: {totale} s. " + (f"Da rivedere: {len(falliti)} ({', '.join(e['fase'] + ' ' + e['nome'] for e in falliti)})."
                                             if falliti else "Nessuna fase fallita."))
    if args.json:
        print(json.dumps({"durata_s": totale, "esiti": esiti}, ensure_ascii=False))
    return 1 if falliti else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except casodb.ErroreCaso as e:
        print(f"errore: {e}", file=sys.stderr)
        sys.exit(1)
