---
name: artefatti-linux
description: Dice quali artefatti di un disco Linux (ext2/3/4) il plugin sa leggere, da quale file nascono, come si interrogano e quali trappole hanno (orari dei log di testo in ora locale, journal systemd binario, account solo locali). Usala quando devi rispondere a una domanda d'indagine su un caso Linux già elaborato (quali account e con quali privilegi, chi si è collegato, che cosa persiste all'avvio, quali comandi di shell, quali pacchetti), capire un campo di un hit o un errore di un parser, lanciare un singolo parser su file già estratti (/etc/passwd, auth.log, journal), o aggiungere un parser. Per elaborare un disco intero dall'immagine usa /forense:elabora-disco-linux, che li lancia da solo.
compatibility: Richiede uv; le dipendenze Python dei parser si installano al primo lancio (serve la rete). Lavorano su file già estratti o, i parser in flusso, direttamente dall'immagine con The Sleuth Kit (mmls, fls, icat). Solo filesystem ext2/3/4 (TSK): XFS/Btrfs/LVM/LUKS vanno convertiti prima. macOS o Linux.
---

# Artefatti di Linux

Ogni parser è uno script che legge file di un disco Linux e scrive *hit* (un record con campi tipizzati, date UTC, file di origine e posizione) nel database del caso `CASO/caso.db`, con lo **stesso contratto** dei parser Windows (`lib/CONTRATTO-PARSER.md`). Di norma non si lanciano a mano: li lancia l'orchestratore (`elabora.py`, lo stesso di `/forense:elabora-disco-windows`) leggendo `${CLAUDE_SKILL_DIR}/parser.toml` sul volume vivo (ambito `P<n>`). I parser scattano solo se i loro file esistono: su un disco Windows restano "senza ingresso" e viceversa.

I **nomi dei tipi seguono la nomenclatura consolidata del settore forense** dove un nome esiste. I tipi Linux usano: **Bash History, Network Interfaces, OS Information, Recent Files, Scheduled Tasks, SSH Activity, Startup Items, System Logs, Trash, User Accounts** (gruppo `Operating System`). Dove non esiste un nome consolidato (p.es. i gruppi locali, il journal di systemd, i log dei pacchetti) si usa un nome italiano con gruppo `Nostri`.

## Regole

- **Date UTC.** Le date binarie (utmp, shadow in giorni dall'epoca, journal) sono già UTC. I log di **testo** di Linux (`auth.log`, `syslog`, `journalctl` esportato) sono spesso in **ora locale** senza fuso esplicito: vanno convertiti con il fuso della macchina (da `etc/timezone` / `etc/localtime`) e marcati; se il fuso non si ricava restano testo, fuori dalla timeline, con un avviso.
- **Segreti non salvati.** Gli hash delle password di `shadow` non si riportano in chiaro: il parser scrive solo lo stato ("impostata/bloccata/nessuna") e l'algoritmo. Le **chiavi private** SSH (`id_*`, `etc/ssh/ssh_host_*_key`) non si estraggono mai su disco: la copia su disco è ammessa solo per i file di sistema/testo riconosciuti (vedi `immagine._classifica_linux`), e `estratti/` non va condiviso (contiene `shadow`, `authorized_keys`).
- **File ostili.** ELF, script (`#!`) e archivi non si copiano mai su disco: si leggono in flusso. `rc.local` e gli script di `cron.daily` sono script → restano in flusso; i parser leggono i file di testo (crontab, unit, config) e il nome degli script, non il loro contenuto eseguibile su disco.
- **Account e dispositivi, non persone.** Gli hit dicono che cosa ha fatto un account, non chi era alla tastiera.
- **Un conteggio a zero non è un'assenza:** guardare `cerca.py … stato` (errori, avvisi, parser senza ingresso).

## Parser disponibili

| Parser | Tipi prodotti (nome consolidato dove esiste) | Fonte in Linux | Stato |
|---|---|---|---|
| `account-linux` | User Accounts; Gruppi locali Linux (nostro) | `etc/{passwd,group,shadow,gshadow,sudoers}`, `etc/sudoers.d/*` | pronto |

## In sviluppo (prossimi parser)

Pianificati, stesso contratto, con collaudo su immagine reale. Tra parentesi il nome consolidato del tipo:

- `storia-shell` (**Bash History**) — `~/.bash_history`, `.zsh_history`, `.python_history`: un hit per comando.
- `log-autenticazione` (**System Logs**, **SSH Activity**) — `auth.log`/`secure` (testo) e `wtmp`/`btmp`/`lastlog` (binari utmp): accessi, sudo, ssh, sessioni.
- `journal-systemd` (nostro: "Journal di systemd") — `var/log/journal/**/*.journal` (formato binario nativo): voci del journal. Nessun nome di tipo consolidato; è l'unica fonte di log sulle cloud image senza rsyslog.
- `cron` (**Scheduled Tasks**) — `etc/crontab`, `etc/cron.d/*`, `var/spool/cron/**`, timer systemd: lavori pianificati.
- `persistenza` (**Startup Items**, **SSH Activity**) — unit systemd (`etc/systemd/system/**`, `lib/systemd/system/**`), `rc.local`, `ld.so.preload`, `authorized_keys`, autostart: meccanismi di avvio.
- `pacchetti` (nostro: "Pacchetti installati") — `var/log/dpkg.log`, `var/log/apt/history.log`, `var/lib/dpkg/status`: pacchetti installati/rimossi con data.
- `rete-sistema` (**Network Interfaces**, **OS Information**) — `etc/hostname`, `etc/hosts`, `etc/os-release`, `etc/machine-id`, netplan/interfaces.
- `recenti-cestino` (**Recent Files**, **Trash**) — `~/.local/share/recently-used.xbel`, `~/.local/share/Trash/**`.

## Riuso dei parser di formato

I parser **in flusso** di `artefatti-windows`/`archivi`/`recupero-da-flusso` (`documenti`, `media`, `cifrati`, `archivi`, carving) e in gran parte `artefatti-browser` (Chrome/Firefox su Linux usano gli stessi SQLite) **funzionano già** su un disco Linux: sono basati sul contenuto, non sull'OS. L'orchestratore li lancia sul volume e catalogano documenti, immagini, archivi e cronologie dei browser trovati sotto `/home`, `/root`, `/tmp`, ecc.

## account-linux — scheda

Un hit per utente (da `passwd`) correlato con `shadow` (stato/algoritmo password, ultimo cambio, scadenza), `group`/`gshadow` (gruppo primario e supplementari) e `sudoers`/`sudoers.d` (privilegi sudo, anche via appartenenza a `sudo`/`wheel`/`admin`); e un hit per gruppo (da `group`: GID, membri). `Tipo account` = root / di sistema (UID<1000) / utente (UID≥1000). Legge solo gli account **locali** (non LDAP/NIS/SSSD); le regole sudo con alias/include sono segnalate come "da verificare". Date in ora locale nella fonte: nessuna.
