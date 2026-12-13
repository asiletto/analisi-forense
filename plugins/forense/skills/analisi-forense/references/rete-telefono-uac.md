# Catture di rete, telefono Android, raccolta UAC

`$S` è la cartella degli script della skill (percorso in SKILL.md, sezione "Script"). **(provato)** = usato su evidenze vere con il risultato controllato.

## Cattura di rete **(provato)**

Una cattura può contenere i file ostili scaricati dalla vittima: si lavora con `tshark` dentro un ambiente isolato (senza rete, cartella temporanea su disco in RAM), come descritto in `strumenti.md` sezione 9. Per una cattura dentro un archivio con password c'è lì il modello con il contenitore persistente: la cattura non tocca il disco della postazione.

Ordine:

1. `capinfos` — inizio, fine, durata, numero di pacchetti.
2. `tshark -r F -q -z io,phs` — gerarchia dei protocolli.
3. `-q -z conv,ip` (ordina per volume), `-q -z endpoints,eth`.
4. **Identità del client:** DHCP (`dhcp.option.hostname`), NetBIOS, Kerberos (`kerberos.CNameString`) → IP, MAC, nome host, account.
5. Tre elenchi completi con l'ora, salvati in `output/elenchi/`: DNS (`dns.qry.name`, `dns.a`), HTTP (`http.request`: host, URI, user agent), TLS (`tls.handshake.extensions_server_name`).
6. Certificati dei server sospetti; porte insolite.
7. **File scaricati:** `--export-objects http,/tmp/obj` (o `smb`) dentro l'ambiente isolato, poi `sha256sum /tmp/obj/*` e primi byte (`head -c 8 FILE | od -An -tx1`). Gli hash vanno nel report **prima** di chiuderlo: la regola sui file ostili vieta di salvarli sulla postazione, non di calcolarne l'hash; leggerla troppo stretta e dichiarare gli hash "non calcolati" è un errore già fatto. `--export-objects` ignora il filtro `-Y`: filtra dopo, per nome o hash.

Segni di un server di comando: richieste a intervallo fisso; HTTP verso un indirizzo senza nome; user agent antico; TLS su porta insolita con certificato autofirmato; nome TLS uguale all'indirizzo; parametri che riportano esiti.

Pagina falsa o reindirizzamento: guarda DNS e nomi TLS nei secondi prima del primo contatto con il server di comando; distingui dominio di reindirizzamento e pagina finale.

Wi-Fi cifrato (WPA): la password si cerca prima nelle altre evidenze (su un telefono: `WifiConfigStore.xml`). Poi `tshark -o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","PASSWORD:SSID"'`. Serve l'handshake nella cattura. **Mai provato:** avvisa l'utente e verifica il risultato.

Orologio: l'ora della cattura è una buona fonte esterna per verificare il fuso di un disco dello stesso caso.

## Telefono Android **(provato in parte)**

Estrai solo file di dati; mai app, librerie, eseguibili.

1. `ls data/data` completo, con data di ultima modifica: **tutte** le app con dati, non solo chat, posta e browser. Risposte mancate stavano nei database di app che nessuno guarda per prime (misura della velocità di rete, collegamento all'auto).
2. Ordina le app per attività attorno all'ora del fatto; leggi le stringhe dei database di ognuna.
3. Uso delle app per ora: Digital Wellbeing, `usagestats`.
4. Punti noti:

| Dato | Dove |
|---|---|
| Account | `accounts_ce.db` |
| Wi-Fi e password | `data/misc/apexdata/com.android.wifi/WifiConfigStore.xml` |
| Carte e pagamenti | database dei servizi di pagamento sotto `com.google.android.gms/databases/` |
| Chat | `com.whatsapp/databases/msgstore.db`; altre app di messaggistica usano formati binari propri: se non c'è un lettore, dichiararlo |
| Braccialetti e orologi | database dell'app del dispositivo (battito, passi, sonno, con l'ora) |
| Auto | database dell'app di collegamento all'auto (dispositivi associati, orari di connessione) |
| Navigazione | `History` di Chrome |
| Foto | EXIF con ora locale e coordinate |

5. "Dove" e "chi": fissa prima il "quando" da un'altra fonte, poi guarda che cosa registra il telefono in quel minuto. È già successo di avere le coordinate giuste nell'elenco e non sceglierle, perché erano state selezionate dal significato del testo invece che dall'ora.
6. Fuso: foto e alcune app sono in ora locale.

## Raccolta UAC (Linux, acquisizione dal vivo) **(provato)**

UAC (Unix-like Artifacts Collector) produce un archivio tar con l'output dei comandi di risposta dal vivo, log e bodyfile. Estrazione dell'archivio in flusso con `tarfile`: su disco solo i file di dati della raccolta. Restano fuori, con nome e hash annotati, i file che iniziano con una firma binaria **e** gli script o le pagine trovati nelle cartelle dell'attaccante, anche se sono testo.

Ordine di lettura:

1. `uac.log` — ora e comando della raccolta (ora locale).
2. `chkrootkit/`.
3. `live_response/process/hidden_pids_for_ps_command.txt` — PID presenti in `/proc` e assenti da `ps`.
4. `running_processes_full_paths.txt` — cerca `(deleted)` e gruppi numerici insoliti.
5. `network/ss_-anp.txt` — socket senza processo proprietario.
6. `cat_proc_sys_kernel_tainted.txt` e `lsmod`.
7. Journal (con `journalctl --utc` in un ambiente Linux), poi bodyfile.

I nomi dei file cambiano un po' tra le versioni di UAC: parti dall'elenco completo dell'archivio.

Rootkit in `ld.so.preload`: il file è nascosto a `find` (assente dal bodyfile) ma UAC lo legge per via diretta. Segni: PID nascosti, socket senza proprietario, gruppo numerico comune ai processi nascosti, connessione in mano al processo in ascolto di `sshd`. Identifica il rootkit **per nome**: stringhe della libreria, lette in flusso (`stringhe-flusso.py`) o nell'ambiente isolato (`memoria.md` sezione 4).

Un file creato nello stesso secondo di un accesso, con righe `…:password:utente`, è una raccolta di credenziali.

Tracce più vecchie dell'incidente possono essere residui di chi ha preparato lo scenario o altra attività: riportale in una sezione separata ("fatti precedenti, legame con l'incidente non dimostrato").
