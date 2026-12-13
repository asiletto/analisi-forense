# Contratto dei parser

Questo documento dice come si scrive un parser per il plugin `forense`. Chi lo segue alla lettera ottiene uno script che l'orchestratore `elabora-disco-windows` lancia da solo, che scrive nel database del caso allo stesso modo di tutti gli altri e che il collaudo sa confrontare con lo strumento di riferimento.

Il parser di riferimento è `skills/artefatti-windows/scripts/prefetch.py`, con la sua prova `skills/artefatti-windows/prove/prova_prefetch.py`. Leggili prima di cominciare: sono brevi.

## 1. Le regole in una pagina

1. Un parser è **uno script Python indipendente**, lanciato con `uv run`, con le dipendenze dichiarate in testa al file (PEP 723). Sta in `skills/<skill>/scripts/<nome>.py`.
2. Ha **una voce nel registro** `skills/<skill>/parser.toml`. Aggiungere un parser vuol dire aggiungere lo script, la voce e la prova: nessun altro file del plugin va toccato. Il codice usato da più parser sta in `lib/` (§ 2), mai accanto agli script.
3. La riga di comando è uguale per tutti: `--caso CASO --ingresso PERCORSO [--ingresso …] [--copia-shadow N] [--ambito TESTO]`.
4. Scrive nel database **solo attraverso `lib/casodb.py`**. Niente SQL diretto sulle tabelle del caso.
5. I **nomi dei tipi e dei campi sono quelli dello strumento di riferimento** quando esistono (elenco in `lib/tipi-riferimento.tsv`).
6. **Tutte le date in UTC**, ottenute dalle funzioni di `lib/tempo.py`. Una fonte in ora locale si converte con il fuso della macchina e resta marcata.
7. **Un record illeggibile non ferma il parser**: va nella tabella degli errori con `es.errore(...)` e si passa al successivo.
8. Su stdout esce **una sola riga JSON** con il riepilogo. I messaggi per le persone vanno su stderr.
9. Rilanciato sullo stesso ingresso **sostituisce** i propri hit: non crea doppioni.
10. Ha una **prova con dati sintetici**, eseguibile con un comando.
11. **Non scrive su disco contenuti dell'evidenza** diversi dai tipi ammessi, non esegue nulla di estratto, non contiene dati di casi reali.

## 2. Dove stanno le cose

```
plugins/forense/
├── lib/                          codice condiviso (non è una skill)
│   ├── schema.sql                schema di caso.db
│   ├── casodb.py                 accesso al database del caso
│   ├── tempo.py                  conversioni di tempo verso UTC
│   ├── immagine.py               Sleuth Kit: partizioni, elenco, lettura in flusso, estrazione controllata
│   ├── parser_comune.py          ossatura dei parser: argomenti, registro, ricerca dei file, riepilogo
│   ├── registro.py               hive del registro in sola lettura + replay dei log di transazione (UNICO), profilo/SID degli hive utente
│   ├── shellitem.py              decodifica degli elementi shell (Shellbags, LNK, jump list)
│   ├── flusso.py                 ossatura dei parser "in flusso" (documenti, media, cifrati): Lettore con hash, lettore da mappa dei blocchi (file ext cancellati), OLE, ambito, ripresa
│   ├── protobuf_minimo.py        decodificatore Protocol Buffers puro Python (varint, campi a lunghezza prefissata), per i protobuf di Android
│   ├── tipi_comuni.py            campi dei tipi scritti da più parser ("Startup Items")
│   ├── tipi-riferimento.tsv            nomi dei tipi e dei campi dello strumento di riferimento
│   ├── schema-rev2.sql … 4.sql   aggiunte retrocompatibili dello schema (migrazione automatica)
│   ├── CONTRATTO-PARSER.md       questo documento
│   └── prove/prova_lib.py        prove della libreria
└── skills/
    ├── elabora-disco-windows/    orchestratore e fasi comuni (crea-caso, enumera, estrai-sistema…)
    │   └── estrazione.toml       che cosa viene estratto dall'immagine
    └── artefatti-windows/
        ├── parser.toml           registro dei parser di questa skill
        ├── scripts/<nome>.py     un parser per file
        └── prove/prova_<nome>.py una prova per parser
```

**Moduli di supporto.** Un modulo usato da più parser sta in `lib/` (si importa con `import registro`, `import shellitem`, `import flusso`, `import tipi_comuni`): non si mettono moduli accanto ai parser in `scripts/`, e `scripts/` contiene solo parser. Un modulo usato da un parser solo resta nello script. Una prova può avere un modulo di aiuto in `prove/` (es. `prove/sintetici.py`): non è codice del plugin.

Uno script trova la libreria con un percorso relativo al proprio file, non con variabili d'ambiente. Queste tre righe vanno in testa a ogni parser, uguali:

```python
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
```

(`parents[3]` è la radice del plugin partendo da `skills/<skill>/scripts/<nome>.py`.)

La cartella del caso, scelta dall'utente, sta **fuori** dal plugin:

```
CASO/
├── caso.db        il database (SQLite, modalità WAL)
├── estratti/      i file copiati dall'immagine
└── log/           elenco del file system, uscite delle fasi e dei parser
```

## 3. I file d'ingresso: la struttura di `estratti/`

`estrai-sistema` copia dall'immagine i file che servono ai parser e li mette in

```
CASO/estratti/<sigla>/<percorso sul volume>
```

- `<sigla>` è la partizione: `P1`, `P2`… nell'ordine della tabella delle partizioni (nello strumento di riferimento "Partition 1", "Partition 2"…). Per una copia shadow è **`P<n>-VSS<k>`** (es. `P3-VSS2`: partizione 3, copia shadow numero 2, la 1 è la più vecchia): contiene solo i file diversi dal vivo e dalle copie precedenti (confronto per hash). È anche l'**ambito** dei parser su quella copia (§ 14). Su un volume APFS (macOS) le copie sono le **istantanee**: stessa tabella `copia_shadow` (identificativo `apfs-xid:XID`), stesso numero in `sorgente.copia_shadow`, ma cartella e ambito **`P<n>V<k>-SNAP<j>`** (es. `P2V2-SNAP1`); i parser le trattano come le copie shadow (`--copia-shadow N`, hit `recuperato`).
- `<percorso sul volume>` è il percorso originale, dalla radice, con le maiuscole originali e le barre `/`. L'unico carattere cambiato è `:` (flussi alternativi), che diventa `_` (`immagine.nome_locale`). **I due nomi sono equivalenti nei modelli**: in un modello `:` vale sia ':' (nome sul volume, in `sorgente`) sia '_' (nome in `estratti/`), quindi si scrive sempre `$Extend/$UsnJrnl:$J` e il modello funziona in `estrai-sistema` e nel parser.

Esempi:

| Sul volume | In `estratti/P3/` |
|---|---|
| `\Windows\System32\config\SYSTEM` (+ `.LOG1`, `.LOG2`) | `Windows/System32/config/SYSTEM` |
| `\Users\mario\NTUSER.DAT` | `Users/mario/NTUSER.DAT` |
| `\Users\mario\AppData\Local\Microsoft\Windows\UsrClass.dat` | `Users/mario/AppData/Local/Microsoft/Windows/UsrClass.dat` |
| `\Windows\System32\winevt\Logs\Security.evtx` | `Windows/System32/winevt/Logs/Security.evtx` |
| `\Windows\Prefetch\CALC.EXE-11111111.pf` | `Windows/Prefetch/CALC.EXE-11111111.pf` |
| `\$MFT`, `\$LogFile` | `$MFT`, `$LogFile` |
| `\$Extend\$UsnJrnl:$J` | `$Extend/$UsnJrnl_$J` |

Che cosa viene estratto: i modelli dei gruppi di `skills/elabora-disco-windows/estrazione.toml` (registro, eventi, prefetch, collegamenti, ntfs, attivita-pianificate, cestino, tracce-utente-testo, wifi, ese, sqlite-sistema, browser, log-testo) **più** i modelli `ingresso` e `ausiliari` di ogni parser registrato. Se al tuo parser serve un file che nessun gruppo copre, basta dichiararlo in `ingresso`: alla prossima esecuzione `estrai-sistema` lo copia. Non serve modificare `estrazione.toml`.

Ogni file estratto ha una riga nella tabella `estratto` (percorso locale, categoria, dimensione, MD5, SHA-1, SHA-256) collegata alla riga di `sorgente` con percorso sul volume, voce MFT e date del file system. Il parser non deve conoscere questa struttura: chiama `caso.sorgente_da_file(percorso)` e riceve l'identificativo giusto.

Casi particolari:

- **`$UsnJrnl:$J`**: la parte iniziale del flusso è vuota (sparsa) e non viene scritta. Il numero di byte saltati è in `estratto.scostamento`: va sommato agli offset letti nel file per ottenere l'offset vero nel journal.
- **Hive e database con registri di transazione**: i file `.LOG1/.LOG2`, `-wal`, `-shm`, `-journal` e i log ESE sono estratti accanto al file principale. Applicarli o no è una scelta del parser, da dichiarare negli avvisi (`es.avviso`) quando cambia il risultato.
- **File rifiutati**: un file che corrisponde a un modello ma non è di un tipo ammesso non viene estratto (c'è un avviso in `v_errori`). Il parser non lo troverà in `estratti/`: se gli serve, deve leggerlo in flusso (§ 11).

### La regola sui file che si possono scrivere su disco

Su molte macchine un antivirus blocca o mette in quarantena i file ostili estratti da un'immagine, e un file ostile sul disco di lavoro è comunque un rischio. Per questo dall'immagine si copiano **solo**:

hive del registro (con `.LOG1/.LOG2`), registri eventi `.evtx`, database SQLite ed ESE di sistema e dei browser (con i file ausiliari), collegamenti `.lnk`, Prefetch `.pf`, jump list, `$MFT`, `$LogFile`, `$UsnJrnl:$J`, log di testo di sistema, XML delle attività pianificate; e, **solo se la struttura del contenuto torna** (`immagine._..._valido`), metadati e testo innocui: i `$I` del Cestino (versione 1 o 2, lunghezza coerente; **mai i `$R`**), le vecchie attività `.job`, i preferiti `.url` (ogni riga `[sezione]` o `chiave=valore`), la cronologia PowerShell (testo), l'indice dei recenti di Office (righe `nome=[F..][T..]`), i profili Wi-Fi XML `<WLANProfile>` (possono contenere la chiave: il parser **non la legge né la salva**, ma `estratti/` non va condiviso) e i log di Defender (`MP*.log`, `Scans/History/Service/*.log`).

Per il testo, oltre al primo blocco ogni blocco successivo deve restare testo: altrimenti la copia è abbandonata. **Tutto il resto** (eseguibili, librerie, script, archivi, documenti, allegati, pagine web, cache dei browser, immagini, audio, video) **si legge solo in flusso** e nel database finiscono offset, dimensione, hash, tipo: mai il contenuto. Il controllo è in `immagine.classifica()`, guarda il contenuto e non solo il nome, e non ha un'opzione per forzare. Vale per qualunque utente: non va aggirata scrivendo file a mano. Allargare l'elenco è ammesso solo a file di testo o metadati ben riconoscibili per struttura, sempre con un controllo sul contenuto (e una prova che il caso contrario è rifiutato), mai a eseguibili, script, archivi, documenti, media, pagine web o `$R`.

## 4. La riga di comando

```
uv run skills/<skill>/scripts/<nome>.py --caso CASO --ingresso PERCORSO [--ingresso PERCORSO …]
                                        [--copia-shadow N] [--ambito TESTO]
```

| Argomento | Significato |
|---|---|
| `--caso CASO` | cartella del caso (contiene `caso.db`). Obbligatorio. |
| `--ingresso PERCORSO` | file o cartella da leggere. Ripetibile. L'orchestratore passa `CASO/estratti/<sigla>`; un utente può passare una cartella qualunque o un file singolo. |
| `--copia-shadow N` | i file vengono dalla copia shadow N (o, su APFS, dall'istantanea N): gli hit nascono con `recuperato = 1`. |
| `--ambito TESTO` | nome di ciò su cui si lavora. Predefinito: la sigla ricavata dall'ingresso (`P3`), o il percorso. Rilanciare con lo stesso ambito sostituisce gli hit precedenti dello stesso parser. |

Il parser **non** riceve l'elenco dei suoi file: riceve una radice e cerca da sé, con i modelli che ha dichiarato in `parser.toml`. Lo fa `parser_comune.avvia`, che passa a `elabora()` l'elenco già pronto. Regole di ricerca (`parser_comune.trova_ingressi`):

- una `--ingresso` che è un file viene presa così com'è;
- in una cartella si prendono i file il cui percorso relativo corrisponde a un modello;
- se nessuno corrisponde, si riprova confrontando solo il nome del file con l'ultima parte dei modelli (così funziona una cartella di file sciolti).

I file dichiarati `ausiliari` in `parser.toml` (§ 5) non finiscono in `file` ma in `args.ausiliari` (sempre una lista di `Path`, vuota se mancano o se l'ingresso è un file singolo): servono a chi legge un file principale e ne consulta un altro (il journal USN con `$MFT`, SRUM con SOFTWARE).

Argomenti in più sono ammessi solo se facoltativi e con un valore predefinito sensato (si dichiarano con `aggiungi_argomenti=` di `avvia`): l'orchestratore non li passa.

Codici di uscita: `0` finito (anche se alcuni record sono finiti tra gli errori, anche se non c'era nessun file d'ingresso); `1` errore fatale; `2` argomenti sbagliati o caso inesistente.

## 5. Il registro `parser.toml`

Una voce per parser:

```toml
[[parser]]
nome = "prefetch"                          # minuscolo, con trattini; unico in tutto il plugin
script = "scripts/prefetch.py"             # relativo alla cartella della skill
descrizione = "File Prefetch: programmi eseguiti, conteggio, ultime otto esecuzioni"
ingresso = ["Windows/Prefetch/*.pf"]       # modelli dei file letti, dalla radice del volume
tipi = ["Prefetch Files - Windows 8/10/11", "Prefetch Files - Windows XP/Vista/7"]
# ausiliari = ["$MFT"]                     # facoltativo: file letti insieme ai principali ma che non fanno scattare il parser
# attivo = false                           # facoltativo: l'orchestratore lo salta
# dopo = ["registro-sistema"]              # facoltativo: parser da eseguire prima di questo
# richiede_fuso = true                     # facoltativo: converte date locali; il fuso va ricavato prima dal registro
# flusso = true                            # facoltativo: parser in flusso (§ 11b); `ingresso` può essere []
```

Sintassi dei modelli (maiuscole indifferenti, barre `/`):

| Simbolo | Significato | Esempio |
|---|---|---|
| `*` | qualunque testo senza `/` | `Windows/Prefetch/*.pf` |
| `?` | un carattere | `Windows/System32/config/SYSTEM.LOG?` |
| `**/` | zero o più cartelle | `Users/*/AppData/Roaming/Microsoft/Windows/Recent/**/*.lnk` |
| `**` in fondo | tutto ciò che sta sotto | `Windows/System32/Tasks/**` |
| `{a,b}` | una delle alternative (anche vuota) | `Users/*/NTUSER.DAT{,.LOG1,.LOG2}` |

Il registro è l'unica fonte dei modelli: lo script non li ripete. Nei modelli ':' vale ':' e '_' (§ 3). `tipi` elenca **tutti** i tipi che il parser può produrre; il collaudo e la documentazione si basano su questo.

L'orchestratore lancia un parser se è attivo e se almeno un file in `estratti/<sigla>` corrisponde ai suoi modelli di `ingresso` (non a quelli di `ausiliari`); lo salta se una sua esecuzione riuscita sullo stesso ambito esiste già e lo script non è cambiato da allora (per i parser con `richiede_fuso` conta anche il fuso). I parser vanno in ordine rispettando `dopo`.

## 6. Dipendenze

In testa allo script, prima di tutto:

```python
# /// script
# requires-python = ">=3.11"
# dependencies = ["regipy>=6"]
# ///
```

- Python minimo **3.11** (la libreria usa `tomllib`). Con `uv run` l'interprete giusto viene scelto o scaricato da solo.
- **Preferire la libreria standard e le librerie in puro Python**: `regipy` (registro), `python-evtx` (eventi), `sqlite3`, `struct`, `xml.etree`, `json`.
- Le librerie compilate del progetto libyal sono **ammesse**: `libscca-python` (Prefetch), `liblnk-python` (LNK), `libolecf-python` (OLE, jump list), `libesedb-python` (ESE). Esito della verifica: su PyPI hanno pacchetti già compilati per CPython 3.10–3.14 su macOS (arm64 e x86_64), Linux (x86_64 e aarch64, glibc e musl) e Windows; con `uv` e cache vuota ciascuna si installa in circa 2 secondi, senza compilatore. Fuori da quelle combinazioni `uv` proverebbe a compilare dai sorgenti e servirebbe un compilatore C: per questo **chi le usa dichiara `requires-python = ">=3.11,<3.15"`**.
- Altre librerie compilate: solo se hanno pacchetti già compilati per le stesse piattaforme. Verificalo prima (`uv run` a cache vuota: `UV_CACHE_DIR=$(mktemp -d) uv run script.py --help`) e scrivi l'esito nel docstring.
- **Strumenti oltre a The Sleuth Kit sono ammessi se migliorano il risultato, purché dichiarati** in tre punti: nel docstring dello script ("Strumento esterno dichiarato: …"), nel campo `compatibility` della SKILL.md e in `verifica-ambiente.py` (che dice se c'è e come installarlo). Si preferisce una libreria da PyPI dichiarata in PEP 723, che `uv` installa da solo (per esempio `volatility3` nel parser `memoria`), a un programma da installare a mano; un programma esterno si cerca nel `PATH` e, se manca, il parser registra un errore chiaro invece di fallire in silenzio. Niente download a tempo di esecuzione oltre a quelli che `uv` fa per le dipendenze dichiarate, salvo un'opzione esplicita dell'utente (per esempio `--rete` per i simboli di Volatility). Strumenti facoltativi oggi dichiarati: `volatility3` (parser `memoria`); le librerie libyal `libqcow-python`, `libbde-python`, `libluksde-python`, `libvslvm-python` e `argon2-cffi`/`cryptography` per LUKS2 (dipendenze di `prepara-immagine.py`, non dei parser); `qemu-img` solo per i dischi VDI; `cryptography` anche per decifrare i volumi APFS cifrati (FileVault: `lib/apfs_cifrato.py`, `prepara-immagine.py --formato apfs`); `cryptsetup` (fuori dal plugin, in un Linux isolato) solo per i LUKS2 con dm-integrity o cifrari non AES; i comandi di The Sleuth Kit `ils`, `jls`, `jcat` (parser `file-cancellati-ext`), `blkcalc`, `blkstat`, `ifind`, `ffind` (attribuzione del carving, `lib/attribuzione.py`) e `hfind` (`hash-noti.py`, con ripiego in Python).
- Nei modelli di `ingresso` le alternative `{a,b}` non interpretano i caratteri jolly (`{home/*,root}` non trova `home/mario`): per `home/*/…` e `root/…` servono due righe.
- Fissa un limite inferiore di versione (`>=`) quando usi una funzione recente; non fissare versioni esatte.

## 7. L'ossatura: `parser_comune.avvia`

Lo script definisce `elabora(caso, es, file, args)` e termina con:

```python
if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
```

`avvia` fa tutto ciò che è uguale per ogni parser: legge gli argomenti, apre il caso, trova la propria voce in `parser.toml`, cerca i file d'ingresso, registra l'inizio dell'esecuzione (eliminando gli hit delle esecuzioni precedenti sullo stesso ambito), chiama `elabora`, registra la fine con durata e conteggi, stampa il riepilogo JSON. Se `elabora` solleva un'eccezione l'esecuzione è chiusa come `fallita`, gli hit già scritti sono tolti, l'errore resta in tabella e il codice di uscita è 1.

`elabora` riceve:

| Parametro | Che cos'è |
|---|---|
| `caso` | `casodb.Caso` aperto in scrittura |
| `es` | `casodb.Esecuzione` già iniziata |
| `file` | elenco ordinato di `pathlib.Path`: i file d'ingresso trovati (non vuoto: se non ce ne sono `elabora` non viene chiamata) |
| `args` | argomenti della riga di comando (`args.copia_shadow`, `args.caso`, più quelli aggiunti) |

`VERSIONE` è una stringa (`"1.0"`) che cresce quando cambia ciò che il parser produce.

## 8. Le API

### `casodb` — il database del caso

| Chiamata | Che cosa fa |
|---|---|
| `caso.definisci_tipo(nome, gruppo, campi, descrizione=None, parser=None) -> Tipo` | Registra o ritrova un tipo di artefatto con i suoi campi. Si chiama a ogni lancio. Campi nuovi vengono aggiunti; cambiare il tipo di dato di un campo esistente è un errore. |
| `Campo(nome, tipo_dato="testo", ruolo=None, in_impronta=True, descrizione=None)` | Definizione di un campo. |
| `caso.sorgente_da_file(percorso) -> int` | La sorgente di un file d'ingresso: quella dell'immagine se il file viene da `estratti/`, altrimenti una sorgente di tipo `esterno` creata al volo. |
| `caso.partizione_di(sorgente_id) -> Row \| None` | La riga di `partizione` a cui appartiene una sorgente (anche di una copia shadow). |
| `caso.salva_hash(sorgente_id, md5=, sha1=, sha256=)` | Salva gli hash di un file dell'immagine in `sorgente` (per chi li calcola leggendo in flusso). Un valore None lascia il precedente; un hash diverso da quello già salvato è un errore. |
| `caso.info_sorgente(sorgente_id) -> Row` | La riga di `sorgente`: `percorso`, `voce_mft`, `dimensione`, `cancellato`, `copia_shadow`, le date `creato_utc`, `modificato_utc`, `accesso_utc`, `mft_modificato_utc` e le `fn_*`, gli hash. |
| `caso.cerca_sorgente(percorso, copia_shadow=None) -> int \| None` | La sorgente con quel percorso sul volume (maiuscole indifferenti, barre in qualunque verso). Per collegare un hit a un file citato dall'artefatto. |
| `caso.aggiungi_sorgente(tipo, percorso, padre_id=None, **colonne) -> int` | Una sorgente nuova: per esempio un membro di archivio (`tipo="membro_archivio"`, `padre_id` = l'archivio). |
| `caso.registra_membro(padre_id, percorso, nome_membro, formato, **colonne) -> (int, bool)` | Registra (o ritrova) un membro di archivio come sorgente, idempotente per `(padre_id, percorso)`. Salva gli attributi `membro_nome` e `formato` per rileggerlo in flusso (§ 11c). La usa il parser `archivi`. |
| `caso.attributo(sorgente_id, nome) -> str \| None` | Il valore di un attributo di una sorgente (da `sorgente_attributo`). |
| `caso.imposta_attributo(sorgente_id, nome, valore)` | Come `attributo_sorgente`, ma sostituisce il valore (un solo valore per nome; `None` lo toglie): per gli attributi che un rilancio riscrive (la mappa dei blocchi ext, § 11d). |
| `caso.aggiorna_sorgente(sorgente_id, **colonne)` | Aggiorna colonne di una sorgente già registrata (le stesse di `aggiungi_sorgente`, salvo `padre_id` e `tipo`). |
| `caso.fuso` | Il fuso della macchina esaminata (testo) o `None`. Si passa alle funzioni di `tempo`. |
| `caso.leggi(chiave)`, `caso.imposta(chiave, valore)` | Coppie chiave/valore del caso. Un parser del registro che scopre il fuso può impostare `fuso_windows`. |
| `es.conta_ingresso(n=1)` | Conta un file (o record) d'ingresso letto, riuscito o no. |
| `es.hit(tipo, valori, sorgente_id, posizione="file", valore_posizione=None, scostamento=None, altre_posizioni=(), recuperato=None, meccanismo="parsing", origine_hit_id=None) -> int` | Aggiunge un hit; restituisce il suo identificativo. Scrive a blocchi in transazione. |
| `Posizione(sorgente_id, tipo="file", valore=None, scostamento=None)` | Una posizione in più, per `altre_posizioni`. |
| `es.errore(messaggio, sorgente_id=None, dove=None, eccezione=None)` | Registra un errore senza fermarsi. |
| `es.avviso(messaggio, sorgente_id=None, dove=None)` | Registra un limite: il dato è salvato ma c'è qualcosa da sapere. |
| `es.nota = "testo"` | Una nota sull'esecuzione, che finisce nel riepilogo. |
| `caso.etichetta(etichetta, hit_id=None, sorgente_id=None, nota=None, autore=None)` | Etichetta un hit o una sorgente. |
| `caso.segna_recuperato(elenco_di_hit_id)` | Marca hit già scritti come recuperati. |
| `casodb.impronta(nome_tipo, valori, campi=None) -> str` | L'impronta di un insieme di valori (la calcola già `es.hit`). |
| `casodb.apri_sqlite_sola_lettura(percorso, immutabile=True)` | Apre in sola lettura un SQLite **dell'evidenza** (o dello strumento di riferimento). Vedi § 11. |

Valori accettati da `es.hit` per tipo di dato:

| `tipo_dato` | Valore Python | Note |
|---|---|---|
| `testo` | `str` (o qualunque cosa con `str()`) | `bytes` è un errore: convertire prima (`.hex()`, `.decode()`). I caratteri NUL sono tolti. |
| `intero` | `int`, `bool` | Oltre i 64 bit con segno viene salvato come testo decimale. |
| `reale` | `float` | |
| `data` | `tempo.Istante` o `datetime` **con** fuso | Un testo o un `datetime` senza fuso è un errore: passa da `tempo`. |
| `elenco` | `list`, `tuple`, `set` | Salvato in JSON. |

`None`, stringa vuota ed elenco vuoto **non si salvano**: un campo senza valore non ha riga (come nello strumento di riferimento). Un nome di campo non definito è un errore di programmazione e solleva `ErroreCaso`: meglio accorgersene subito.

Gli identificativi di hit sono riservati a blocchi: sono unici ma non consecutivi.

### `tempo` — conversioni verso UTC

Ogni funzione restituisce un `Istante` (`.us` microsecondi dall'epoca Unix, `.iso` testo `AAAA-MM-GGTHH:MM:SS.ffffffZ`, `.locale`, `.originale`) oppure `None` se il valore è vuoto, zero o impossibile.

| Funzione | Fonte |
|---|---|
| `da_filetime(n \| bytes)` | FILETIME: 100 ns dal 1601 (registro, NTFS, Prefetch, LNK) |
| `da_epoch(s)`, `da_epoch_ms(ms)`, `da_epoch_us(us)` | tempo Unix |
| `da_webkit(us)` | Chrome/Edge: microsecondi dal 1601 |
| `da_ole(giorni, fuso=None)` | data OLE/Variant |
| `da_dos(data, ora, fuso)` | data DOS/FAT di un file system FAT: ora locale |
| `da_dos_utc(data, ora)` | data DOS/FAT degli elementi shell su NTFS (Shellbags, LNK, jump list): UTC, nessun fuso (§ 10) |
| `da_systemtime(16 byte, fuso=None)` | SYSTEMTIME |
| `da_iso(testo, fuso=None)` | testo ISO-8601; oltre 6 decimali **tronca** (un orario a 7 cifre perde 100 ns) |
| `da_datetime(dt, fuso=None)` | `datetime` (senza fuso = UTC, salvo `fuso`) |
| `locale_a_utc(dt, fuso)` | ora "da orologio a muro" + fuso → UTC, marcata locale |
| `locale_senza_fuso(testo)` | ora locale quando il fuso non è noto |

### `registro`, `shellitem`, `tipi_comuni` — moduli condivisi

`registro.Hive(percorso)` (contesto) apre un hive in sola lettura e applica i `.LOG1/.LOG2` **solo se hanno voci con sequenza >= quella dell'hive, in ordine e senza buchi** (le vecchie sono già nell'hive: riapplicarle lo riporterebbe indietro; è ciò che fa `regipy.recovery.apply_transaction_logs`, che quindi non si usa). `registro.rigioca_log(dati, [log])` è la funzione pura; `registro.apri_hive(percorso)` restituisce `(RegistryHive, info)`; `h.esito_log` dice che cosa è successo e va riportato con `es.avviso` quando cambia il risultato. Nello stesso modulo: `scritto`, `testo`, `sid_da_bytes`, `filetime_da_valore`, `riconosci`/`Profilo` (utente, tipo di hive e SID dal percorso). Il replay è **uno solo**: non se ne scrivono altri. `shellitem` decodifica gli elementi shell. `tipi_comuni.campi_startup_items()` è l'unica definizione dei campi di "Startup Items": **un tipo scritto da più parser ha una definizione sola in `tipi_comuni`**, con lo stesso nome, ruolo e `in_impronta` per tutti.

### `immagine` — solo se serve leggere dall'immagine

Di norma un parser lavora sui file di `estratti/` e non tocca l'immagine. Se deve leggere in flusso (§ 11): `immagine.Immagine(caso.percorso_immagine())`, poi `flusso(settore, voce_mft)`, `leggi(settore, voce_mft, massimo)`, `hash_flusso(settore, voce_mft)`. Il settore è `caso.partizione(sigla)["settore_inizio"]`.

## 9. Tipi di artefatto e campi

### Nomi

- **Tipo**: il nome esatto dello strumento di riferimento quando lo strumento di riferimento ha quell'artefatto (`"Prefetch Files - Windows 8/10/11"`, `"LNK Files"`, `"Windows Event Logs"`, `"UserAssist"`, `"Chrome Web Visits"`). Cercalo in `lib/tipi-riferimento.tsv` (colonne `gruppo`, `tipo`, `campo`, `ordine`, `tipo_riferimento`, `tipo_dato_nostro`, `significato_riferimento`). Il collaudo abbina per nome: una lettera diversa e il tipo risulta "non replicato".
- **Gruppo**: quello dello strumento di riferimento (`Operating System`, `Web Related`, `Application Usage`, `Connected Devices`, `Documents`, `Media`, `Communication`, `Email & Calendar`, `Encryption & Credentials`, `Location & Travel`, `Refined Results`). Per un tipo che lo strumento di riferimento non ha: gruppo **`Nostri`** e nome in italiano (`"Journal USN"`, `"SRUM - Uso della rete"`).
- **Campo**: il nome esatto dello strumento di riferimento quando il campo porta lo stesso dato (`"Last Run Date/Time - UTC (yyyy-mm-dd)"`, compreso il suffisso). Se il dato non c'è in quel tipo dello strumento di riferimento ma esiste con lo stesso significato in un altro tipo (`"Volume Serial Number"`), usa quel nome. Altrimenti un nome in italiano (`"Versione del formato"`).
- L'elenco in `tipi-riferimento.tsv` viene da un solo caso dello strumento di riferimento 10.5: contiene 125 tipi e non è completo. Se sai che lo strumento di riferimento ha un tipo che lì manca, usa il suo nome e scrivi nel docstring che non è verificato.

### Tipi di dato

Da lo strumento di riferimento a noi: `String` → `testo`, `Integer` → `intero`, `Float` → `reale`, `DateTime` → `data`, `List` → `elenco`. I campi `Attachment` dello strumento di riferimento contengono un file (miniatura, contenuto): noi non salviamo contenuti. Se serve, il campo porta ciò che descrive l'allegato (un elenco, una dimensione, un hash) con lo stesso nome; il collaudo confronta gli allegati solo per presenza. I campi dello strumento di riferimento che iniziano con `_` sono interni: non si replicano.

I campi `… - Local Time` dello strumento di riferimento restano testo nello strumento di riferimento. Da noi sono di tipo `data`, convertiti in UTC con il fuso della macchina e marcati (§ 10).

### Ruoli

Il ruolo dice che cosa rappresenta un campo, qualunque sia il suo nome. È ciò che fa funzionare le viste trasversali (`v_url`, `v_esecuzioni`, `v_identificatori`, la timeline). Assegnalo ogni volta che uno di questi descrive il campo; altrimenti `None`.

| Ruolo | Quando |
|---|---|
| `url` | indirizzo web completo |
| `host`, `ip`, `mac`, `email` | nome di macchina o dominio, indirizzo IP, MAC, posta |
| `utente`, `sid` | nome di account, identificativo di sicurezza |
| `programma` | nome o percorso di un programma eseguito o installato |
| `comando` | riga di comando |
| `percorso`, `nome_file` | percorso di file o cartella sul sistema esaminato; nome senza cartella |
| `hash` | impronta di un contenuto |
| `dimensione`, `conteggio` | byte; numero di volte |
| `seriale`, `volume`, `dispositivo` | numero di serie; nome o etichetta di volume; altro identificativo di dispositivo |
| `chiave_registro` | percorso di una chiave |
| `titolo`, `termine_ricerca`, `testo` | titolo di pagina o finestra; testo cercato; contenuto lungo |
| `id_evento` | identificativo numerico di un evento |
| `data_creazione`, `data_modifica`, `data_accesso` | date di un oggetto |
| `data_esecuzione` | data di un'esecuzione |
| `data_evento` | data in cui è accaduto il fatto descritto dall'hit |
| `data_scadenza` | data futura (cookie, certificati): esclusa dalla timeline |
| `coordinata` | latitudine o longitudine |
| `traffico` | byte inviati o ricevuti in rete |
| `utente_remoto` | account usato per un accesso remoto o su un'altra macchina |

Un ruolo non in elenco è un errore. Se ne serve uno nuovo va aggiunto con un `schema-rev<N>.sql` (`INSERT OR IGNORE INTO ruolo`): non farlo da solo, segnalalo.

### Ordine e riepilogo

I campi hanno l'ordine in cui li elenchi. La timeline mostra come riepilogo i campi non-data tra i primi sei: **metti per primi quelli che identificano l'hit** (nome del programma, URL, utente, identificativo dell'evento), come fa lo strumento di riferimento.

### Impronta e doppioni

`es.hit` calcola l'impronta (SHA-1) dai valori dei campi con `in_impronta=True`. Lo stesso record letto dal volume vivo, da una copia shadow e per carving deve avere **la stessa impronta**: metti `in_impronta=False` sui campi che dipendono da dove il record è stato trovato (date del file system del file di origine, percorso del file di origine, offset) e non dal contenuto. La vista `v_duplicati` mostra le coincidenze. I doppioni non si eliminano: si vedono.

### Quanti hit, quanti campi

Un hit è un record della fonte (una riga, un evento, un file, un valore di registro), non un riassunto. Per le fonti da centinaia di migliaia di record (registri eventi) tieni pochi campi tipizzati e metti il resto in un campo di testo solo (l'XML o i dati dell'evento): ogni campo è una riga di `frammento`. Misurato: 100 000 hit da 8 campi si scrivono in 2,3 secondi e occupano 82 MB.

## 10. Date e fuso

1. Nel database ogni data è UTC. Non passare mai a `es.hit` un testo o un `datetime` senza fuso: usa `tempo`.
2. Conserva la precisione della fonte (FILETIME dà i 100 ns, noi teniamo i microsecondi). Non arrotondare al secondo.
3. **Una data mai valorizzata non si salva.** FILETIME zero, epoca zero, 1601, valori impossibili: le funzioni di `tempo` restituiscono `None` e il campo resta senza riga. (lo strumento di riferimento salva 1601-01-01: il collaudo mostrerà quel campo come "solo nello strumento di riferimento", ed è giusto così.)
4. **Fonti in ora locale** (data DOS, molti log di testo, EXIF, alcune chiavi di registro): converti con `tempo.locale_a_utc(dt, caso.fuso)` o con il parametro `fuso=` delle altre funzioni. L'`Istante` risultante è marcato `locale`: nel database il frammento ha `data_locale = 1` e il valore originale in `testo`. Se il fuso della macchina non è noto (`caso.fuso` è `None`) le stesse funzioni restituiscono un `Istante` senza valore UTC: il campo resta salvato come testo originale, fuori dalla timeline, e `es.hit` registra da solo un avviso (uno per campo).
5. **Date FAT/DOS.** Su un file system FAT vero (chiavette, schede) sono ora locale: `tempo.da_dos(data, ora, caso.fuso)`. Gli elementi shell salvati dentro un volume NTFS (Shellbags, LNK, jump list) le scrivono invece in UTC (verificato contro `$STANDARD_INFORMATION`: stesso istante, 0-2 s): `tempo.da_dos_utc(data, ora)`, senza fuso e senza il segno `locale`.
5a. **Le date del file system FAT/exFAT** (colonne `*_utc` di `sorgente`, quindi i campi "File System … UTC" degli hit) sono corrette da `enumera` (`lib/fat_cancellati.py`, § 11e): FAT = ora locale del dispositivo convertita con `caso.fuso`; senza fuso le colonne restano vuote e l'originale sta negli attributi `modificato_locale`, `creato_locale`, `accesso_locale`. Un parser che legge quelle colonne trova quindi `NULL` (come per ogni data assente): nessun codice speciale.
5b. Se una fonte dichiara il proprio scostamento (ISO con `+01:00`) usalo: non è "ora locale".
6. Scrivi nel docstring del parser quali campi sono in ora locale nella fonte.
7. Le date del file system del file di origine stanno in `sorgente` (da `caso.info_sorgente`): hanno la precisione del secondo perché vengono da `fls`. Se le copi in un campo, mettilo `in_impronta=False`.

## 11. Posizioni, sorgenti e lettura dell'evidenza

Ogni hit non derivato ha almeno una posizione: sorgente + punto dentro la sorgente. È ciò che permette di tornare sull'evidenza a riverificare.

| `posizione` | Quando | `valore_posizione` | `scostamento` |
|---|---|---|---|
| `file` | l'hit è il file intero (Prefetch, LNK) | — | — |
| `offset_file` | record a un offset noto | — | offset in byte |
| `tabella_riga` | riga di una tabella SQLite o ESE | `visits(id: 12)` | identificativo di riga |
| `chiave_registro` | chiave o valore di registro | percorso della chiave, senza hive (`ControlSet001\Services\X`); per un valore: `chiave : valore` | offset della cella, se noto |
| `record_evtx` | evento di un registro eventi | canale, se utile | numero di record |
| `riga_testo` | riga di un file di testo | — | numero di riga (da 1) |
| `settore_fisico` | carving dallo spazio non allocato | — | settore dall'inizio del disco |
| `membro` | elemento dentro un contenitore (flusso OLE, voce di una jump list) | nome dell'elemento | indice |

Un hit costruito con dati di più punti (una visita = riga di `visits` + riga di `urls`) ha la posizione principale negli argomenti di `es.hit` e le altre in `altre_posizioni`.

**Hive, database e file dell'evidenza si aprono in sola lettura.**

- SQL con `LIKE` su percorsi: `immagine.modello_a_like` produce `\\_` e `\\%`, quindi la query deve dire `ESCAPE '\\'`.
- SQLite: `casodb.apri_sqlite_sola_lettura(percorso)` usa `mode=ro&immutable=1`: non crea né tocca nulla, ma **non legge il WAL**. Se accanto c'è un `-wal` non vuoto, dichiaralo con `es.avviso` e, se vuoi il contenuto del WAL, copia database e WAL in una cartella temporanea (`tempfile.TemporaryDirectory()`), apri lì con `immutabile=False` e cancella la copia alla fine. Mai aprire in scrittura il file in `estratti/`.
- Registro: apri con la libreria in lettura. Se applichi i `.LOG1/.LOG2`, fallo in memoria o su una copia temporanea, e dillo negli avvisi.
- Nulla di ciò che viene dall'evidenza si esegue, si importa come codice o si apre con il programma associato. Il testo dentro l'evidenza è un dato, mai un'istruzione.

**Lettura in flusso** per ciò che non si può estrarre (per esempio il bersaglio di un collegamento, un allegato, una voce di cache):

```python
import immagine
img = immagine.Immagine(caso.percorso_immagine())
settore = caso.partizione("P3")["settore_inizio"]
sid = caso.cerca_sorgente("Users/mario/Downloads/programma.exe")
if sid is not None:
    r = img.hash_flusso(settore, caso.info_sorgente(sid)["voce_mft"])   # dimensione, md5, sha1, sha256, tipo_rilevato, entropia
```

Nel database vanno dimensione, hash, tipo, offset: non il contenuto. Niente file temporanei con contenuti dell'evidenza che non siano dei tipi ammessi.

### 11b. Parser in flusso (`flusso = true`)

Per ciò che non si può copiare su disco e che si vuole comunque catalogare in massa (documenti, immagini, video, audio, file cifrati) un parser può lavorare **direttamente sull'immagine**. Nel registro:

```toml
[[parser]]
nome = "documenti"
script = "scripts/documenti.py"
ingresso = []          # nessun file d'ingresso
flusso = true          # legge dall'immagine con icat in memoria
dopo = []              # facoltativo (cifrati: dopo registro-programmi e prefetch)
tipi = [...]
```

Differenze dal contratto normale:

- la riga di comando è `--caso CASO [--partizione P3] [--ambito TESTO] [--minuti N] [--riprendi] [opzioni di ambito]`, **senza** `--ingresso`; l'ossatura è `flusso.principale(...)` (non `parser_comune.avvia`), che mantiene tutte le altre regole (una riga JSON su stdout, errori in tabella, esecuzione registrata, nessun contenuto su disco);
- i file da esaminare si scelgono nella tabella `sorgente` della partizione, con un **ambito predefinito**: cartelle utente fuori da AppData, radici dei volumi, cartelle pubbliche, Cestino, file cancellati recuperabili. Si allarga con `--tutto-il-volume`, `--appdata`, `--con-cache`, `--modello`, si restringe con `--escludi`, `--senza-cancellati`;
- il riepilogo JSON ha in più `completo` (true/false), `rimasti` (file ancora da esaminare) e `candidati`. Con `--minuti N` il parser si ferma in modo pulito dopo N minuti e `completo` è false; con `--riprendi` continua da dove si era fermato (i file già fatti sono in `CASO/log/<nome>-<ambito>.fatti`) **senza cancellare gli hit già scritti**. Il primo lancio senza `--riprendi` sostituisce gli hit dell'ambito;
- **l'orchestratore** li lancia con l'ambito predefinito, a passate da `--minuti-flusso` minuti (predefinito 8), rilanciando con `--riprendi` finché `completo` è true, e rispetta `dopo`. Non li lancia sulle copie shadow. Opzioni in più con `--flusso-opzione`;
- gli hash calcolati mentre il file passa (MD5, SHA-1, SHA-256) vanno anche in `sorgente` con `caso.salva_hash(...)`;
- il file letto non deve mai essere salvato, nemmeno in una cartella temporanea; gli archivi si aprono in memoria; il contenuto non entra nel database (al più un estratto di testo dei documenti, disattivabile);
- fuso: i campi in ora locale **di una fonte che non dichiara il fuso** (EXIF, PDF senza scostamento) non si convertono con il fuso della macchina (la fotocamera non è la macchina): restano testo originale, fuori dalla timeline.

### 11c. Membri di archivio: come entrano in `sorgente` e come un parser a valle li legge in flusso

Il parser `archivi` (skill `archivi`, `flusso = true`) apre gli archivi del volume (ZIP, TAR, GZIP, anche
annidati) **in memoria** e registra ogni file contenuto come una sorgente a sé, perché gli altri parser in
flusso lo trovino e lo analizzino — come lo strumento di riferimento con "Search archives". Né l'archivio né i membri si scrivono mai
su disco (§ 3). Il meccanismo, implementato in `lib/archivio.py`, `lib/casodb.py` e `lib/flusso.py`:

- **Registrazione.** Per ogni membro, `archivi` chiama `caso.registra_membro(padre_id, percorso, nome_membro,
  formato, dimensione=…, md5=…, sha1=…, sha256=…, tipo_rilevato=…, entropia=…)`. `padre_id` è il contenitore (il
  file-archivio o un membro-archivio annidato), `percorso` è il percorso logico che attraversa il contenitore
  (`TEMP/setup.zip/programma.exe`, separatore `/`), `nome_membro` è il nome esatto della voce nel contenitore
  immediato e `formato` il formato di quel contenitore (`zip`/`tar`/`gzip`). È idempotente per `(padre_id,
  percorso)`: rilanciare non crea doppioni e non cancella nulla (nessun vincolo di chiave esterna violato). La riga
  ha `tipo = 'membro_archivio'`; gli attributi `membro_nome` e `formato` dicono come rileggerla.
- **Ordine.** I parser a valle che devono vedere i membri dichiarano `dopo = ["archivi"]`: l'orchestratore esegue
  `archivi` prima, così i membri esistono già in `sorgente` quando partono documenti/media/cifrati.
- **Lettura in flusso (mai su disco).** Un parser in flusso non cambia: `flusso.principale(...)` aggiunge i membri
  ai candidati (`righe_membri`, solo se `membri=True`, predefinito) e, per ogni riga, `flusso.apri_lettore(...)`
  restituisce un `LettoreMemoria` invece del solito `Lettore(icat)` quando `tipo == 'membro_archivio'`. Il
  `LettoreMemoria` ha la stessa interfaccia (`leggi`, `salta`, `testa`, `termina → Impronte`): ricostruisce il
  membro **in memoria** leggendo il file-archivio radice dall'immagine con `icat` e applicando la catena dei
  contenitori (`archivio.estrai_uno`) fino al membro. Il contenitore si legge **per intero** (la directory
  centrale di uno ZIP sta in fondo); una piccola cache condivisa (`flusso._radice_in_cache`) evita di rileggere lo
  stesso archivio per ogni suo membro, e i membri sono ordinati per radice così la cache rende.
- **Thread.** La catena dei contenitori di ogni membro è risolta **nel thread principale** (`righe_membri` mette
  `_catena` e `_radice_voce_mft` nella riga): i thread di lavoro non toccano il database SQLite (non condivisibile
  tra thread).
- **Hash.** Gli hash del membro li salva già `archivi` in `sorgente`; a valle NON si risalvano (potrebbero essere
  troncati dai limiti anti zip-bomb) e non si emette l'avviso «byte letti ≠ attesi» per i membri.
- **Chi scrive questi parser** non deve fare nulla di speciale: basta usare `flusso.principale`/`flusso.Finestra`
  come sempre. Un `.png` in un `.zip` diventa un hit "Pictures" la cui sorgente ha il percorso dell'archivio.
- **Limiti** (formati espansi, protezioni anti zip-bomb, date dei membri): vedi `skills/archivi/references/archivi.md`.

### 11d. File ext cancellati e recuperati: la mappa dei blocchi

Su un inode ext cancellato `icat` dà zero byte, ma `file-cancellati-ext` (skill `artefatti-linux`) ritrova dal journal
l'elenco dei blocchi. Perché i parser di formato in flusso (archivi, documenti, media, cifrati) analizzino quei file
come i vivi, senza scrivere nulla su disco:

- **Registrazione (schema).** Per ogni file con affidabilità *Alta* o *Media* e contenuto non a zeri, `file-cancellati-ext`
  scrive nell'attributo `blocchi_ext` della sua sorgente (`sorgente_attributo`, nessuna colonna o migrazione nuova: la
  tabella è libera e c'è in ogni caso) un testo JSON `{"v":1,"bs":<byte del blocco>,"bsett":<byte del settore>,"dim":<byte
  del file>,"t":[[logico,fisico,n,init],…]}`: estensioni `inizio+lunghezza` in blocchi del file system (`init` 0 =
  extent non inizializzato, zeri). Solo geometria, mai il contenuto. Se un rilancio non qualifica più il file,
  l'attributo si toglie. Allinea anche la riga di `sorgente` perché i filtri la vedano come un file normale:
  `dimensione`, `nome`, `estensione` (se la riga è orfana), `percorso` (solo per gli inode non allocati; il vecchio
  resta nell'attributo `percorso_orfano`) e le date dell'inode prima della cancellazione. Un inode riassegnato
  (`cancellato = 2`) con la mappa è un candidato come gli altri.
- **Lettura.** `flusso.righe_candidate` carica la mappa nel thread principale (`riga["_blocchi"]`, `None` per i file
  normali) e `flusso.apri_lettore` restituisce un `LettoreBlocchi` (stessa interfaccia di `Lettore`: `leggi`, `salta`,
  `testa`, `termina → Impronte`): `img_cat` per ogni tratto, zeri per buchi e extent non inizializzati, taglio alla
  dimensione; l'offset della partizione è il `settore` già passato a `apri_lettore`. Un archivio recuperato si
  apre allo stesso modo e i suoi membri (`righe_membri`, `_radice_blocchi`) sono registrati come cancellati, con hit
  `recuperato = 1`. Funzioni: `serializza_mappa`, `leggi_mappa`, `carica_mappa`. Gli stessi limiti di dimensione dei file normali.
- **Ordine.** I parser a valle dichiarano `dopo = ["file-cancellati-ext"]` (oltre a `archivi`): l'orchestratore lo esegue prima.
- **Chi scrive questi parser** non deve fare nulla di speciale; solo, se non usa `flusso.principale` e legge da sé le
  righe di `sorgente`, deve chiamare `flusso.carica_mappa` e `apri_lettore` con `_blocchi` per ottenere gli stessi file.

### 11e. Volumi FAT12/16/32 ed exFAT: cancellati e date

Lo fa `enumera` per le partizioni con `file_system` FAT12/16/32 o exFAT (modulo `lib/fat_cancellati.py`), senza nuovi parser né schema nuovo:

- **Lettura dei cancellati.** `icat INODE` (con o senza `-r`: identico, verificato) legge un file FAT cancellato assumendo cluster contigui dal cluster iniziale (conservato nella voce di cartella) e SALTANDO i cluster oggi allocati ad altri file; la catena nella FAT è azzerata. Il nome perde il primo carattere (8.3: `_EMO.TXT`) ma i nomi lunghi (LFN) si ritrovano interi; le cartelle cancellate e i loro figli compaiono con percorso completo. `flusso.Lettore` quindi non cambia: i parser di formato (documenti, media, archivi, cifrati) leggono i cancellati FAT come i vivi e i loro hit hanno `recuperato = 1`.
- **Affidabilità.** Per ogni file cancellato `enumera` confronta i settori che `icat` leggerebbe (`istat`) con la dimensione, controlla con `blkstat` se il cluster iniziale è allocato e cerca sovrapposizioni con altri file cancellati. Scrive in `sorgente_attributo` `fat_affidabilita` (Alta = un solo cluster; Media = contiguità assunta o salti su cluster allocati, frammentazione presunta; Bassa = cluster iniziale riusato, contenuto troncato o intervallo che contiene l'inizio di un altro file cancellato) e `fat_motivo`. **Bassa ⇒ `cancellato = 2`** (come un inode riassegnato): `righe_candidate` la esclude, quindi nessun parser in flusso emette hit con contenuto che può essere di un altro file; un avviso di `enumera` la elenca. **Media**: i parser leggono il file e `flusso.principale` aggiunge un avviso per ogni file ("affidabilità Media, contenuto da verificare"); la riga porta `_affidabilita` per chi non usa `principale`.
- **Date.** `*_utc` contiene UTC vero: exFAT con scostamento valido (3 byte per voce, che The Sleuth Kit ignora e `enumera` rilegge dalla voce di cartella) = UTC esatto; FAT, o exFAT senza scostamento, = ora locale convertita con `caso.fuso`, oppure `NULL` con avviso se il fuso non è noto. L'attributo `data_fs` dice come (`utc-exfat`, `locale-convertita`, `locale`); `accesso_solo_data = 1` su FAT (la data di accesso non ha l'ora: 00:00 locale è un segnaposto, convertita può cadere il giorno prima). FAT: risoluzione 2 s. Rilanciare `enumera` dopo `crea-caso.py --fuso` completa le colonne.
- **Limiti.** Un cluster liberato e poi riscritto da un file a sua volta cancellato, o un file frammentato il cui buco è libero, non si distinguono dal solo file system (Media, non Alta: verificare firma e struttura). Nome exFAT cancellato su due voci può risultare troncato da TSK (estensione persa). I parser che cercano per estensione perdono il file se il nome è troncato.

## 12. Errori e avvisi

- **Errore** (`es.errore`): un file o un record non si è potuto leggere, e quindi manca un hit che ci sarebbe dovuto essere. Passa sempre `sorgente_id`, e in `dove` ciò che serve a ritrovare il punto (nome del file, numero di record, offset, chiave). Passa l'eccezione in `eccezione=`: tipo, messaggio e coda della traccia vengono salvati.
- **Avviso** (`es.avviso`): l'hit c'è ma con un limite (data assente, registro di transazione non applicato, valore troncato, scelta tra candidati incerti).
- Il `try/except` sta **attorno al singolo file e al singolo record**, non attorno a tutto. Un file illeggibile non deve far perdere gli altri; un record illeggibile non deve far perdere il resto del file.
- Non usare `except: pass`. Un'eccezione ingoiata è un dato perso senza traccia.
- Non contare come errore ciò che è normale (un file vuoto, una chiave facoltativa assente).
- Un errore di programmazione (campo non definito, tipo sbagliato) deve far fallire il parser: non catturare `casodb.ErroreCaso`.
- Dopo l'elaborazione: `cerca.py --caso CASO stato` mostra errori e avvisi per parser; il dettaglio è nella vista `v_errori`.

## 13. Uscita

Su stdout **una riga JSON**, stampata da `avvia`:

```json
{"esecuzione_id": 6, "fase": "parser", "parser": "prefetch", "ambito": "P3", "stato": "riuscita",
 "durata_s": 0.31, "n_ingressi": 372, "n_hit": 372, "n_errori": 0, "n_avvisi": 4,
 "hit_per_tipo": {"Prefetch Files - Windows 8/10/11": 372}, "nota": null}
```

`stato`: `riuscita`, `fallita`, `interrotta`. Niente altro su stdout: l'orchestratore legge l'ultima riga che comincia con `{`. Messaggi di avanzamento, se servono, su stderr (l'orchestratore li salva in `CASO/log/parser-<nome>-<sigla>.log`).

## 14. Rilanci, ambito, copie shadow

- A ogni lancio `avvia` elimina gli hit delle esecuzioni precedenti **dello stesso parser sullo stesso ambito** e marca quelle esecuzioni come `sostituita`. Quindi un parser deve produrre a ogni lancio tutti i suoi hit per quell'ambito: non esiste l'aggiornamento parziale.
- Ambiti diversi convivono: `P3` e `P3-vss2` restano entrambi.
- Con `--copia-shadow N` gli hit nascono `recuperato = 1`. L'impronta permette di vedere quali coincidono con il volume vivo.
- Un parser non deve avere stato tra un lancio e l'altro fuori dal database, e non deve dipendere dall'ordine in cui riceve i file.
- Se un parser ha bisogno dei risultati di un altro, lo dichiara con `dopo = [...]` e legge dal database; deve comunque funzionare, con un avviso, se quel dato manca.
- **Fuso della macchina.** Un parser che converte date locali lo dichiara con `richiede_fuso = true` (e `dopo = ["registro-sistema"]`). L'orchestratore lo ricava prima dal registro (`registro-sistema` legge `TimeZoneInformation` e scrive la chiave `fuso_windows` del caso; `tempo.FUSI_WINDOWS` traduce tutti i nomi dei fusi di Windows in nomi IANA); `caso.fuso` lo restituisce (una chiave `fuso` scritta a mano o con `--fuso` ha la precedenza). Se non si ricava, i campi locali restano testo originale fuori dalla timeline, con un avviso. Se il fuso cambia, i parser con `richiede_fuso` vengono rifatti.
- **Copie shadow.** I file di una copia shadow sono in `estratti/P<n>-VSS<k>/` e il parser si lancia con `--copia-shadow k --ambito P<n>-VSS<k>`; gli hit sono `recuperato = 1`. Lo stesso record trovato nel vivo e in una copia ha la stessa impronta (`v_duplicati`; `deduplica` li marca senza cancellare). I parser in flusso non girano sulle copie.

## 15. Prove

Ogni parser ha `skills/<skill>/prove/prova_<nome>.py`, eseguibile con:

```
uv run plugins/forense/skills/<skill>/prove/prova_<nome>.py
```

La prova:

1. **costruisce i dati d'ingresso in codice** (byte impacchettati con `struct`, un SQLite creato al volo, un XML scritto a mano), in una cartella temporanea. Nessun file binario nel repository, nessun dato preso da un caso reale;
2. crea un caso temporaneo con `casodb.apri(cartella, crea=True)`;
3. lancia il parser **dalla riga di comando** con `subprocess` e `uv run`, come farebbe l'orchestratore;
4. controlla: codice di uscita, riepilogo JSON, numero di hit, valori dei campi (date comprese, al microsecondo), almeno **un ingresso rotto** che deve finire negli errori senza fermare il resto, un rilancio che non crea doppioni.

Dati sintetici: macchina `PC-PROVA`, utente `mario`, dominio `esempio.org`, indirizzi `192.0.2.x` (riservati alla documentazione), date nel 2020. Se costruire un file sintetico valido è davvero impraticabile (formato compresso o troppo intricato), la prova si fa su un caso reale tenuto **fuori dal repository** e nel repository resta una prova ridotta sulle funzioni pure (conversioni, decodifiche) con dati inventati; dichiaralo nel docstring.

Prima di consegnare, esegui anche le prove della libreria (`uv run plugins/forense/lib/prove/prova_lib.py`) e, se hai un caso dello strumento di riferimento della stessa evidenza, il collaudo:

```
uv run plugins/forense/skills/elabora-disco-windows/scripts/collauda.py --caso CASO --riferimento Case.mfdb \
       --tipo "NOME DEL TIPO" --chiave "@sorgente,Campo chiave"
```

Il collaudo confronta i conteggi (parsing con parsing) e, per il tipo scelto, i valori campo per campo sugli hit abbinati per chiave. `@sorgente` è il percorso del file di origine: da sola basta quando c'è un hit per file; altrimenti aggiungi i campi che identificano il record. Una differenza non dice chi ha ragione: guardala sull'evidenza e scrivi nel docstring quelle che restano e perché.

## 16. Divieti

- **Riservatezza.** Il repository è pubblico. In codice, commenti, prove, esempi e documentazione non deve comparire nulla di un caso reale o di chi sviluppa: nomi di macchine, persone, account, aziende; indirizzi IP reali; percorsi con nomi utente (`/Users/…`, `C:\Users\<nome vero>`); nomi di file, hash, date o identificativi presi da un'evidenza; segreti. I risultati delle prove su casi reali stanno fuori dal repository.
- **Niente file sospetti su disco** (§ 3 e § 11). Niente strumenti che estraggono da soli.
- **Niente scritture fuori dalla cartella del caso** (e dalle cartelle temporanee di sistema, da ripulire).
- **Niente scritture sull'evidenza**, sui file in `estratti/`, sul database dello strumento di riferimento.
- **Niente SQL diretto** in scrittura su `caso.db`. In lettura è ammesso (`caso.db.execute("SELECT …")`).
- **Niente rete** a tempo di esecuzione.
- **Niente modifiche a `lib/`**, a `schema.sql`, all'orchestratore o ai parser altrui per far funzionare il proprio parser. Se manca qualcosa nella libreria, segnalalo.
- **Niente conclusioni nel parser.** Un parser riporta ciò che la fonte contiene; interpretazioni ("sospetto", "malevolo") non sono campi.

## 17. Scheletro di parser

Da copiare in `skills/<skill>/scripts/<nome>.py` e riempire. Poi: voce in `parser.toml`, prova in `prove/prova_<nome>.py`.

```python
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Parser di <che cosa> (<modelli dei file letti>).

    uv run <nome>.py --caso CASO --ingresso CASO/estratti/P3 [--copia-shadow N]

Un hit per <record>. Tipi prodotti: "<Nome lo strumento di riferimento del tipo>".
Date in ora locale nella fonte: <nessuna | elenco dei campi>.
Limiti: <che cosa non viene letto, differenze note rispetto allo strumento di riferimento>.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
import parser_comune          # noqa: E402
import tempo                  # noqa: E402
from casodb import Campo      # noqa: E402

VERSIONE = "1.0"

CAMPI = [
    Campo("Nome del primo campo", "testo", ruolo="programma"),            # per primi i campi che identificano l'hit
    Campo("Run Count", "intero", ruolo="conteggio"),
    Campo("Last Run Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_esecuzione"),
    Campo("File Created Date/Time - UTC (yyyy-mm-dd)", "data", ruolo="data_creazione", in_impronta=False),
]


def leggi(percorso: Path):
    """Legge un file d'ingresso e produce, per ogni record, (valori, posizione, valore_posizione, scostamento).

    Tenere qui tutta la conoscenza del formato: così si prova senza database.
    Un record illeggibile si segnala sollevando un'eccezione *per quel record* (vedi elabora).
    """
    dati = percorso.read_bytes()
    ...
    yield {"Nome del primo campo": "...", "Run Count": 1,
           "Last Run Date/Time - UTC (yyyy-mm-dd)": tempo.da_filetime(0)}, "offset_file", None, 0


def elabora(caso, es, file, args):
    tipo = caso.definisci_tipo("<Nome lo strumento di riferimento del tipo>", "<Gruppo lo strumento di riferimento>", CAMPI, parser="<nome>",
                               descrizione="<una riga>")
    for percorso in file:
        es.conta_ingresso()
        sorgente_id = caso.sorgente_da_file(percorso)
        try:
            for valori, posizione, valore_posizione, scostamento in leggi(percorso):
                es.hit(tipo, valori, sorgente_id, posizione=posizione,
                       valore_posizione=valore_posizione, scostamento=scostamento)
        except Exception as e:                       # il file è illeggibile da qui in poi: gli altri proseguono
            es.errore("file illeggibile", sorgente_id=sorgente_id, dove=percorso.name, eccezione=e)


if __name__ == "__main__":
    sys.exit(parser_comune.avvia(__file__, elabora, versione=VERSIONE))
```

Se il formato permette di isolare i record, metti un secondo `try/except` attorno al singolo record dentro `leggi` o dentro il ciclo, con `dove=` che indica il record: un record rotto non deve far perdere i successivi dello stesso file.

## 18. Lista di controllo prima di consegnare

- [ ] Lo script parte con `uv run … --help` a cache vuota, senza errori.
- [ ] La voce in `parser.toml` ha `nome`, `script`, `descrizione`, `ingresso`, `tipi`; i modelli trovano i file in un `estratti/` reale.
- [ ] I nomi di tipo e di campo sono quelli di `tipi-riferimento.tsv` dove esistono; i campi nostri sono in italiano.
- [ ] Ogni campo che lo merita ha un ruolo; i campi identificativi sono i primi.
- [ ] Nessuna data passa senza `tempo`; le fonti in ora locale sono dichiarate nel docstring.
- [ ] `in_impronta=False` sui campi che dipendono dal file di origine.
- [ ] `try/except` per file e per record, con `es.errore(…, sorgente_id=…, dove=…, eccezione=e)`.
- [ ] Nessun `print` su stdout oltre al riepilogo di `avvia`.
- [ ] La prova sintetica passa; contiene un ingresso rotto e un rilancio.
- [ ] Rilanciato due volte sullo stesso caso, il numero di hit non cambia.
- [ ] Nel codice e nella prova non c'è nulla di un caso reale (cerca nomi, IP, `/Users/`, hash lunghi).
- [ ] Nessun file dell'evidenza scritto su disco oltre ai tipi ammessi.
- [ ] Il docstring dice che cosa non viene letto e le differenze note rispetto allo strumento di riferimento.
