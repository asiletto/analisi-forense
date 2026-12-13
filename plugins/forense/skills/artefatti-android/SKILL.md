---
name: artefatti-android
description: Elabora l'acquisizione logica o full file system della partizione /data di un telefono Android (cartella estratta o archivio TAR/TAR.GZ) e dice quali artefatti il plugin sa leggere: SMS/MMS e Google Messages, registro chiamate, contatti, app installate con date di installazione (packages.xml anche in formato ABX), account (solo nome e tipo), reti Wi-Fi e dispositivi Bluetooth noti (mai password o chiavi), cronologia di Chrome/Edge per Android, informazioni di dispositivo. Usala quando devi rispondere a una domanda d'indagine su un telefono Android, creare il caso da un'acquisizione /data con /forense:artefatti-android (script elabora-android.py), capire un campo o un errore di un parser Android, o aggiungere un parser. Non serve per i dischi Windows o Linux (altre skill) né per le immagini fisiche cifrate con FBE non decifrate.
compatibility: Richiede uv; i parser usano solo la libreria standard (nessuna rete). Leggono una cartella di file con struttura data/... oppure un TAR (anche .tar.gz, .tgz, .tar.bz2, .tar.xz) letto in flusso con tarfile. L'acquisizione deve essere già decifrata (cifratura FBE di Android 7+ non gestita). macOS o Linux.
---

# Artefatti di Android

Ogni parser è uno script che legge file della partizione `/data` di un telefono Android e scrive *hit* (un record con campi tipizzati, date UTC, file di origine e posizione) nel database del caso `CASO/caso.db`, con lo **stesso contratto** dei parser Windows e Linux (`lib/CONTRATTO-PARSER.md`).

## Come si usa

```
uv run ${CLAUDE_SKILL_DIR}/scripts/elabora-android.py --caso CASO --sorgente CARTELLA|ARCHIVIO.tar[.gz]
```

- **Cartella già estratta** (con struttura `data/...`): i parser la leggono in sola lettura, senza copiare nulla. Di ogni altro file si registrano percorso, dimensione, data di modifica e hash (MD5, SHA-1, SHA-256; `--senza-hash` per saltarli).
- **Archivio TAR / TAR.GZ**: letto **in flusso** con `tarfile` (`r|*`), una sola passata, senza scrivere l'archivio su disco. In `CASO/estratti/A1/<percorso>` finiscono solo i file che servono ai parser **e** il cui contenuto torna: database SQLite (firma `SQLite format 3`) e i loro WAL, XML di Android (testo senza byte NUL o ABX, senza DOCTYPE/entità), file di testo (`build.prop`, `packages.list`, `bt_config.conf`). Tutto il resto (APK, `.so`, `.dex`, eseguibili, media, cache, protobuf) **non si scrive mai**: restano percorso, dimensione, date, hash e destinazione dei collegamenti simbolici in `sorgente`.
- Poi lancia i parser della tabella (`--solo p1,p2` per sceglierli, `--senza-parser` per fermarsi alla preparazione) e `sqlite-browser` di `artefatti-browser` per Chrome/Edge. Rilanciare non crea doppioni.
- Protezioni (stessa politica di `archivi`): nomi assoluti o con `..` scartati e contati; tetto ai membri (`--max-membri`), ai byte scritti (`--max-byte-estratti`) e al rapporto decompresso/compresso (`--rapporto-max`, `--soglia-rapporto`: anti zip-bomb); un file scritto che non supera il controllo del contenuto è cancellato; un archivio **troncato** (download incompleto) non è fatale: si elabora quanto letto e il riepilogo dice `troncato: true` (con un avviso nel caso).
- Il riepilogo JSON dice quanti membri e file, quanti estratti, quali rifiutati, `non_sqlite` (database senza firma: probabile FBE), `usagestats_protobuf` e l'esito di ogni parser.

Ogni parser si può lanciare anche da solo: `uv run ${CLAUDE_SKILL_DIR}/scripts/<script>.py --caso CASO --ingresso CARTELLA` (i modelli dei file in `${CLAUDE_SKILL_DIR}/parser.toml` sono `**/<pacchetto>/...`: valgono per `data/data/...`, `data/user/<n>/...` o una cartella che parte dal pacchetto).

## Parser disponibili

| Parser | Tipi prodotti | Fonte (sotto `data/`) |
|---|---|---|
| `messaggi-android` | Messaggi Android (nostro) | `data/com.android.providers.telephony/databases/mmssms.db` (`sms`, `pdu`+`addr`+`part`); `data/com.google.android.apps.messaging/databases/bugle_db` (+ `-wal`, letto su copia temporanea) |
| `chiamate-contatti-android` | Registro chiamate Android (nostro); Contatti Android (nostro) | `data/com.android.providers.contacts/databases/calllog.db` (tabella `calls`; `contacts2.db` nelle versioni vecchie), `contacts2.db` (`raw_contacts`, `data`, `mimetypes`, `accounts`) |
| `app-android` | Installed Programs (consolidato); Uso app Android (nostro) | `system/packages.xml` (testo o **ABX**), `system/packages.list`, `system/usagestats/**` (XML) |
| `dispositivo-android` | User Accounts (consolidato); Operating System Information (consolidato); Impostazioni Android (nostro) | `system_ce/<n>/accounts_ce.db`, `system_de/<n>/accounts_de.db`, `build.prop` (se nell'acquisizione), `system/users/<n>/settings_{global,secure,system}.xml` (testo o ABX) |
| `connettivita-android` | Network Profiles (consolidato); Dispositivi Bluetooth Android (nostro) | `misc/apexdata/com.android.wifi/WifiConfigStore.xml` o `misc/wifi/WifiConfigStore.xml`; `misc/bluedroid/bt_config.conf` |
| `sqlite-browser` (di `artefatti-browser`) | Chrome ... / Edge ... (nomi consolidati: Web History, Web Visits, Downloads, Keyword Search Terms, Cookies, Autofill, FavIcons, Top Sites, Shortcuts) | `data/com.android.chrome/app_chrome/Default/{History,Web Data,Favicons,Top Sites,Shortcuts,Network Action Predictor,Cookies}`; stessi file per `com.chrome.beta` (etichettato Chrome) e `com.microsoft.emmx` (Edge per Android, etichettato Edge) |

Nei tipi consolidati i campi con nome dello strumento di riferimento sono quelli (`Application Name`, `Created Date`, `Potential Location`, `Service Name`, `User Name`, `Network Name (SSID)`, `Authentication`, `Default Gateway MAC`, `Operating System`, `Version Number`, `Build Number`); gli altri hanno nome italiano. I tipi senza nome consolidato nel settore sono nel gruppo `Nostri`.

## Regole

- **Date UTC.** Android scrive millisecondi dall'epoca Unix (SMS, chiamate, Google Messages, contatti, account, packages.xml in esadecimale); gli **MMS** (`pdu`), `ro.build.date.utc` e il `Timestamp` di Bluetooth sono in **secondi**; Chrome usa microsecondi WebKit. Una data zero non si salva. `CreationTime` del Wi-Fi vecchio e `TimeCreated` di Bluetooth non dichiarano il fuso: restano testo originale.
- **Segreti mai salvati.** Account: solo nome e tipo (le colonne `password`, i token e gli `extras` non sono mai selezionati). Wi-Fi: mai `PreSharedKey`, `WEPKeys` né credenziali EAP (il parser non legge quei nodi); `WifiConfigStoreSoftAp.xml` (passphrase dell'hotspot) non è in ingresso. Bluetooth: mai `LinkKey`, `LE_KEY_*`, `PinLength`: sono lette solo le chiavi in lista fissa. Impostazioni: solo una lista bianca di nomi. Anche così `estratti/` contiene database con dati personali (SMS, rubrica, cookie): **non condividerlo**.
- **File ostili in flusso.** Dall'archivio non si scrive mai nulla di eseguibile o sospetto (APK, `.so`, `.dex`, ELF, media, cache): solo hash e metadati. I database e gli XML dell'evidenza sono dati: si aprono in sola lettura (`mode=ro&immutable=1`, WAL su copia temporanea poi cancellata), mai eseguiti; l'XML con DOCTYPE o entità è rifiutato. Python con `-I` quando si esaminano a mano.
- **Account e dispositivi, non persone.** Gli hit dicono che cosa è registrato su un account o un numero, non chi era alla tastiera. Un nome in rubrica è quello che il proprietario ha scritto.
- **Schemi diversi tra versioni.** Le colonne si leggono con `PRAGMA table_info`: una colonna assente vale NULL (es. `last_time_contacted`, sparita nei contatti recenti); nessun SQL con colonne fisse.
- **Doppioni tra fonti.** Lo stesso SMS compare in `mmssms.db` e in Google Messages; `accounts_ce.db` e `accounts_de.db` elencano gli stessi account: sono hit distinti con l'origine nel campo, `v_duplicati` li mostra.
- **Un conteggio a zero non è un'assenza:** guardare `cerca.py --caso CASO stato` (errori, avvisi, parser senza ingresso). Un'acquisizione parziale non contiene i file che non ha incluso.

## Limiti

- **Cifratura FBE (Android 7+).** Con l'acquisizione non decifrata i nomi e i contenuti di `/data/data` sono illeggibili: i database non hanno la firma SQLite, il parser registra un errore per file ("non comincia con la firma SQLite") e `elabora-android.py` li conta in `non_sqlite`. Serve un'acquisizione già decifrata (full file system da dispositivo sbloccato).
- **ABX.** I file XML di Android 12+ (`packages.xml`, `settings_*.xml`, in alcuni casi `WifiConfigStore.xml`) sono in formato binario `ABX\0`: li decodifica `lib/android.py`. Il decodificatore è stato verificato su un file ABX reale e su dati sintetici, non su ogni tipo di valore.
- **`usagestats`.** Fino ad Android 9 sono XML e si leggono (ultimo uso e tempo attivo per pacchetto: struttura non verificata su un'acquisizione reale). Da Android 10 sono **protobuf**: non decodificati; il parser lo dice con un avviso e `elabora-android.py` li conta in `usagestats_protobuf`. Le statistiche d'uso delle app mancano in quel caso.
- **packages.xml** non ha il nome leggibile dell'app né la versione testuale (solo `version` = codice di versione); un'app disinstallata non compare. `build.prop` sta di norma in `/system`, quindi manca in un'acquisizione della sola `/data`: la versione di Android si ricava allora da `packages.xml`/impostazioni.
- **Wi-Fi.** Android 13 non registra l'ultima connessione nel `WifiConfigStore.xml`: il campo non c'è. Il vecchio `wpa_supplicant.conf` (Android fino al 7) non è letto. Il MAC randomizzato è quello presentato alla rete, non il MAC fisico.
- **Messaggi.** Il contenuto degli allegati MMS non si legge (solo tipo MIME e numero). La direzione dei messaggi di Google Messages si ricava da `sender_id`/`self_id`; se manca, dallo stato; altrimenti "non determinata". Le righe cancellate dalle pagine libere di SQLite non si recuperano (solo il WAL si legge).
- **Altri browser.** Brave e gli altri derivati di Chromium con `app_chrome/Default` non sono nei modelli: il parser li etichetterebbe "Chrome". Firefox per Android non è coperto. Cache e LevelDB di Chrome non sono letti.
- **App di terze parti** (WhatsApp, Telegram, Signal...): fuori da questa skill.
