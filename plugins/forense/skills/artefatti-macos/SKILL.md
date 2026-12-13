---
name: artefatti-macos
description: Dice quali artefatti di un disco macOS (volumi APFS) il plugin sa leggere - versione del sistema e nome del computer, account locali, cronologie zsh e bash, elementi di avvio launchd, app installate, reti Wi-Fi conosciute - da quale plist o file nascono, come si interrogano e quali trappole hanno (volume di sistema separato dal volume Data, date Cocoa, mai password né hash). Usala quando devi rispondere a una domanda d'indagine su un caso macOS già elaborato con elabora-disco-macos, o per capire che cosa cercare a mano quando un artefatto manca.
compatibility: Richiede uv e Python 3.11 o più recente. Solo libreria standard (plistlib). Lavora su file già estratti da estrai-sistema; l'immagine si legge con The Sleuth Kit 4.12 o più recente (pstat, fls, icat con -P apfs -B).
---

# Artefatti di macOS

Ogni parser legge file di un volume APFS e scrive *hit* nel database del caso (`CASO/caso.db`), con lo **stesso contratto** dei parser Windows e Linux (`lib/CONTRATTO-PARSER.md`). Di norma li lancia `elabora.py` (vedi `elabora-disco-macos`). Un contenitore APFS ha più volumi, ognuno una partizione del caso (`P2V1`, `P2V2`...): i parser scattano sul volume in cui trovano i loro file. **Il sistema (`System/Library/CoreServices/SystemVersion.plist`, `Applications` di sistema) sta nel volume di sistema; utenti, `Library`, `private/var/db/dslocal` e cronologie stanno nel volume Data.** Elaborare entrambi: `--partizione P2V1` e `--partizione P2V2`.

| Parser (`parser.toml`) | Tipo di hit | Fonti (percorsi dalla radice del volume) |
|---|---|---|
| `sistema-macos` | Operating System Information | `System/Library/CoreServices/SystemVersion.plist` (nome, versione, build); `Library/Preferences/SystemConfiguration/preferences.plist` (ComputerName, HostName, LocalHostName) |
| `account-macos` | User Accounts | `private/var/db/dslocal/nodes/Default/users/*.plist`: nome, UID, nome reale, home, shell, GUID, tipo (UID < 500 = di sistema). **Mai** ShadowHashData, hash o password |
| `storia-shell-macos` | Cronologia shell macOS | `Users/*/.zsh_history`, `.bash_history`, `.bash_sessions/*.history`, `.zsh_sessions/*.history`: un hit per comando, data UTC se la fonte la dà (zsh `: epoch:durata;cmd`, bash `#epoch`) |
| `avvio-macos` | Startup Items | `Library/LaunchAgents`, `Library/LaunchDaemons`, `Users/*/Library/LaunchAgents`: Label, Program/ProgramArguments, RunAtLoad, agente o demone, di macchina o dell'utente |
| `app-macos` | Installed Programs | `Applications/**/*.app/Contents/Info.plist`: nome, versione, identificatore del bundle, build, posizione |
| `wifi-macos` | Network Profiles | `Library/Preferences/com.apple.airport.preferences.plist`, `.../SystemConfiguration/com.apple.airport.preferences.plist`, `com.apple.wifi.known-networks.plist`: SSID, sicurezza, ultima connessione, aggiunta, nascosta. **Mai password** (stanno nel portachiavi) |

## Trappole

- **Due volumi, due elaborazioni.** Se si elabora solo il volume Data mancano versione del sistema e app di sistema; se solo il volume di sistema mancano utenti e cronologie. `crea-caso` sceglie come principale il volume `Data`.
- **Date.** I `datetime` dei plist sono UTC; i numeri "Cocoa" sono secondi dal 2001-01-01 UTC (+978307200 sull'epoca Unix). APFS ha date al nanosecondo, ma `fls -m` le dà al secondo: per il nanosecondo `istat -P apfs -B BLOCCO ...`.
- **I segreti non si leggono.** Il file `mario.plist` di dslocal estratto in `estratti/` contiene comunque l'hash della password: la cartella `estratti/` non va condivisa. Le app (`.app`, eseguibili Mach-O) non si copiano mai: dell'app si estrae solo `Info.plist`; il resto si legge in flusso (`icat`).
- **Cronologia zsh.** Senza `EXTENDED_HISTORY` (predefinito di macOS è attivo solo se impostato in `.zshrc`) non ci sono date. Un comando su più righe è letto riga per riga. I caratteri non ASCII sono "metafied" da zsh e restano così.
- **Doppioni con il parser Linux.** `storia-shell` (Linux) trova per nome anche `.zsh_history` e `.bash_history` di `Users/*`: sullo stesso file escono anche hit "Bash History"/"Cronologia shell", senza utente. Per macOS valgono quelli di "Cronologia shell macOS".
- **Non coperto:** Spotlight, FSEvents, unified log (`.tracev3`), KnowledgeC, Safari, Quarantine, Time Machine, portachiavi, Rosetta, volumi cifrati FileVault.
