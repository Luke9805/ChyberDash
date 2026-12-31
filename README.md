# CyberDash

CyberDash controlla la tua rete e ti avvisa quando cambia qualcosa. Gira tutto sul tuo PC, in container Docker:

1. **Nmap** scansiona la rete a intervalli regolari e trova dispositivi e porte aperte;
2. se compare un servizio nuovo o modificato, **Nikto** controlla quelli web e un **database CVE** locale cerca le vulnerabilità note;
3. un **LLM locale** (Ollama) spiega il rischio e consiglia cosa fare;
4. trovi tutto nella **dashboard** e, se vuoi, ricevi un'email.

> **Usalo solo su reti e dispositivi tuoi o per cui hai l'autorizzazione.**

**Indice:** [Installazione](#installazione) · [Uso quotidiano](#uso-quotidiano) · [Configurazione](#configurazione) ·
[Problemi comuni](#problemi-comuni) · [Documentazione tecnica](#documentazione-tecnica)

## Installazione

### Cosa serve
- **Docker** con il plugin Compose: su Linux Docker Engine, su Windows e macOS Docker Desktop. Per controllare: `docker compose version`.
- **16 GB di RAM** e circa **20 GB liberi** su disco (immagini circa 9,5 GB, modello circa 6,6 GB, database CVE).
- Internet durante l'installazione. Dopo, l'analisi funziona in locale.

Il file `.env` **non serve**: i valori predefiniti vanno bene per iniziare.

### 1. Scarica e avvia
```bash
git clone https://github.com/Luke9805/ChyberDash.git
cd ChyberDash
./run.sh          # su Windows: .\run.bat
```
La prima volta richiede alcuni minuti. Lo script controlla Docker, costruisce e avvia tutto, aspetta che i servizi siano pronti e
alla fine elenca cosa resta da configurare. Su Windows `run.bat` fa le stesse cose da Prompt
dei comandi, PowerShell o con un doppio clic: basta che Docker Desktop sia aperto. Senza script: `docker compose up -d --build`.

### 2. Crea l'amministratore
Apri <http://127.0.0.1:3000> e scegli nome utente e password (almeno 12 caratteri). Fallo subito: finché
l'amministratore non esiste, può crearlo chiunque apra la pagina da questo PC.

### 3. Scarica il modello dell'LLM
In **Impostazioni → Modello linguistico locale** premi **Scarica e usa** accanto a uno dei tre modelli:

| Modello | Download |
|---|---|
| `qwen3.5:9b` (predefinito) | 6,6 GB |
| `qwen3:8b` | 5,2 GB |
| `llama3.1:8b` | 4,9 GB |

La pagina mostra l'avanzamento; puoi continuare con i passi successivi. A download finito il modello è già in uso.
Senza una scheda grafica NVIDIA configurata, la valutazione di un incident può richiedere più di un minuto.

### 4. Scarica il database delle vulnerabilità
In **Impostazioni → Vulnerabilità note** premi **Scarica il database**. Dura alcuni minuti, con l'avanzamento sulla pagina. Senza questo passaggio CyberDash funziona, ma **non controlla le vulnerabilità note (CVE)**.

Aspetta la fine dei due download prima di autorizzare la rete: la prima scansione parte subito e analizza tutto. Se il database arriva
dopo, apri gli incident già creati e premi **Rivaluta**.

### 5. Autorizza la tua rete
All'inizio CyberDash non scansiona nulla: devi indicare tu le reti permesse.

1. Trova l'indirizzo della tua rete:

   | Sistema | Comando | Cosa cercare |
   |---|---|---|
   | Linux | `ip -4 route` | la riga della tua scheda di rete, es. `192.168.1.0/24 dev wlan0` |
   | macOS | `ipconfig getifaddr en0` | il tuo IP, es. `192.168.1.23` → rete `192.168.1.0/24` |
   | Windows | `ipconfig` | "Indirizzo IPv4", es. `192.168.1.23` → rete `192.168.1.0/24` |

   Su macOS e Windows l'esempio vale con la subnet mask `255.255.255.0`, la più comune nelle reti di casa.
2. In **Impostazioni → Sottoreti autorizzate** scrivi una voce per riga:

   | Scrivi | Per scansionare |
   |---|---|
   | `192.168.1.0/24` | tutta la rete, da `192.168.1.1` a `192.168.1.254` |
   | `192.168.1.1/32` | un solo dispositivo |
   | `172.30.77.0/24` | il laboratorio incluso, per provare senza toccare la tua rete |
3. Premi **Salva impostazioni**: la prima scansione parte subito.

Su Linux gli scanner possono usare direttamente la rete del PC, con risultati più precisi. Se ti interessa, attivalo prima
di autorizzare la rete: vedi [Scansionare la LAN reale](#reti-e-isolamento-rnf-5).

### 6. Controlla la prima scansione
In **Scansioni** segui l'avanzamento e poi vedi i dispositivi trovati, con le porte aperte.

La prima scansione controlla **tutte le porte aperte** e crea un incident per ogni dispositivo che ne ha: una porta già aperta non è
per forza sicura. Dalle scansioni successive CyberDash analizza soltanto ciò che cambia.

I dispositivi vengono valutati uno alla volta: fino a 5 minuti di Nikto per ogni porta web, più il tempo del modello. Con una rete
intera la prima analisi può durare ore, ma i risultati arrivano in **Incident** man mano. Per iniziare in fretta autorizza pochi dispositivi.

**Installazione finita.** Se qualcosa non torna, guarda [Problemi comuni](#problemi-comuni).

## Uso quotidiano

| Voglio… | Come |
|---|---|
| Aprire la dashboard | <http://127.0.0.1:3000> |
| Fermare CyberDash | `docker compose stop` |
| Riavviarlo | `./run.sh`, su Windows `.\run.bat` ([altri modi](#avvio-arresto-e-riavvio)) |
| Aggiornarlo | `git pull`, poi `./run.sh` (Windows: `.\run.bat`). Dati e impostazioni restano |
| Aggiornare le CVE (almeno una volta a settimana) | **Impostazioni → Vulnerabilità note → Controlla aggiornamenti** |
| Ricalcolare un incident con i dati aggiornati | **Incident → Rivaluta**: rifà CVE, punteggio e report, senza ripetere Nikto |
| Capire meglio un incident o una porta | Scheda **Chiedi al modello**: scegli l'argomento e scrivi la domanda ([dettagli](#chiedi-al-modello)) |
| Cambiare modello o liberare spazio | **Impostazioni → Modello linguistico locale**: **Usa**, **Scarica e usa** o **Rimuovi** |
| Vedere cosa sta facendo Nikto | In **Scansioni**, sotto la barra di Nikto, apri **Output grezzo di Nikto** |
| Vedere cosa succede | `docker compose logs -f backend` (oppure `scanner-nmap`, `scanner-nikto`, `ollama`) |
| Cambiare una password dimenticata | `docker compose exec backend python -m app.auth set-password <nome>` |
| Ricevere le email | [Notifiche email](#notifiche-email) |
| Cancellare tutto e ricominciare | **Impostazioni → Ripristina CyberDash** ([dettagli](#ripartire-da-zero)) |

### Avvio, arresto e riavvio
`./run.sh` va bene in ogni caso: prima installazione, dopo `docker compose stop`, dopo `git pull` o una modifica al `.env`.
I dati in `data/` e i modelli non vengono toccati. Su Windows vale lo stesso per `.\run.bat`, tranne `--rete-host` (solo Linux).

| Situazione | Cosa succede o cosa fare |
|---|---|
| Fermato con `docker compose stop`, senza altre modifiche | `./run.sh`, oppure `docker compose start` (più rapido, ma non applica modifiche al codice o al `.env`) |
| Riavvio del PC | I servizi ripartono da soli insieme a Docker, se non li avevi fermati tu. `lab-nginx` (bersaglio di prova) resta fermo: serve solo per il laboratorio |
| PC in standby | Al risveglio le scansioni riprendono dopo 15 s, il tempo di ricollegarsi alla rete. Una scansione interrotta a metà dallo standby può dare risultati sbagliati: va ripetuta |
| Aggiornamento senza Internet o non riuscito | `run.sh` avvisa e avvia la versione già presente |
| Docker assente, spento o senza permessi; porta occupata; reti in conflitto | `run.sh` si ferma e dice cosa fare |
| Scanner sulla rete del PC (solo Linux) | `./run.sh --rete-host`, una volta sola: la scelta resta per i lanci successivi. Per annullarla, `./run.sh --rete-docker` |

Con `--rete-host` usa sempre `run.sh`: un semplice `docker compose up -d` riporta gli scanner sulla rete di Docker.

### Significato dei risultati
| Etichetta della porta | Significato |
|---|---|
| **Non analizzata** | Mai controllata (prima scansione fatta con una versione precedente): premi **Analizza le porte** |
| **In analisi** | Nikto, CVE o LLM sono ancora al lavoro |
| **Non verificata** | Un controllo è mancato (Nikto interrotto o fallito, database CVE vuoto): l'avviso spiega quale |

| Nell'incident | Significato |
|---|---|
| **Minore per Debian** | La CVE è aperta, ma Debian la considera un problema minore: resta visibile con il suo CVSS e pesa poco nel punteggio |
| **CVE escluse** | Già corrette nel pacchetto installato o non rilevanti per Debian ([dettagli](#database-cve-offline)) |
| **Servizi già presenti** | Porte già aperte alla prima scansione; **Nuovi servizi** indica invece quelle comparse dopo |

Il punteggio dice quanto sono gravi i problemi noti dei servizi esposti, non che il dispositivo sia stato attaccato. Anche con una gravità
bassa o media conviene chiedersi se ogni porta aperta serve davvero. Prima di chiudere una porta verifica a cosa serve: per esempio la 53 di un
Pi-hole è il DNS, e chiuderla può bloccare la navigazione.

## Configurazione
Il file `.env` è **facoltativo**: senza, valgono i default della tabella e l'amministratore si crea dal browser.
Serve solo per cambiare porte, sottorete o modello iniziale, o per l'invio delle email. Per usarlo:
```bash
cp .env.example .env      # poi modificare i valori che servono
./run.sh                  # applica le modifiche (Windows: .\run.bat)
```
`.env` non va su git. Le variabili:

| Variabile | Default | Significato |
|---|---|---|
| `DASHBOARD_PORT` | `3000` | Porta della dashboard **sul tuo PC** (solo su 127.0.0.1) |
| `SCAN_SUBNET` | `172.30.77.0/24` | Sottorete della rete Docker degli scanner e del laboratorio (cambiarla se è in conflitto con la LAN) |
| `BACKEND_PORT` | `18000` | Porta delle API sul tuo PC, **solo** con `docker-compose.debug.yml` (vedi [API da terminale](#api-da-terminale)) |
| `COOKIE_SECURE` | `false` | `true` se la dashboard è servita in HTTPS (dietro un proxy) |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Modello iniziale (poi modificabile dalle impostazioni) |
| `OLLAMA_TIMEOUT_S` | `180` | Attesa massima di una risposta di Ollama |
| `NIKTO_MAXTIME` | `300` | Durata massima di Nikto per porta (secondi). Al limite si ferma e consegna i rilievi già trovati |
| `NIKTO_TUNING` | `x0456789cd` | Categorie di prove (opzione `-Tuning`). Il default esclude quelle su vecchie applicazioni PHP/CGI: circa 3.600 richieste invece di 7.400. `tutte` = nessuna esclusione |
| `NIKTO_TIMEOUT_S` | `1800` | Se per questo tempo `scanner-nikto` non conclude nessun job, l'incident prosegue senza Nikto |
| `WATCHER_INTERVAL_S` | `5` | Ogni quanto il backend controlla gli XML in arrivo |
| `RETENTION_INTERVAL_S` | `3600` | Ogni quanto il backend cancella i dati più vecchi di `retentionDays` (vedi [Conservazione dei dati](#conservazione-dei-dati-rnf-10)) |
| `ADMIN_USER`, `ADMIN_PASSWORD` | vuote (`admin` nel `.env.example`) | Facoltative: primo amministratore creato dal backend al primo avvio (password di almeno 12 caratteri). Vuote: si crea dal browser |
| `AUTH_SECRET` | vuota | Chiave dei token (almeno 32 caratteri). Vuota: il backend ne genera una in `data/auth/secret.key` |
| `AUTH_TOKEN_HOURS` | `8` | Durata di una sessione |
| `SMTP_HOST`, `SMTP_PORT` | vuoto, `587` | Server da cui partono le notifiche email. Vuoto: notifiche disattivate |
| `SMTP_SECURITY` | dalla porta | `starttls` (587), `ssl` (465) o `none` (in chiaro, es. Mailpit) |
| `SMTP_USER`, `SMTP_PASSWORD` | vuote | Credenziali SMTP, se il server le chiede |
| `NOTIFY_FROM` | `CyberDash <cyberdash@localhost>` | Mittente delle email |
| `DASHBOARD_URL` | `http://127.0.0.1:3000` | Indirizzo della dashboard usato nei link delle email |

Se una porta è occupata (su Windows alcune porte sono riservate: `netsh interface ipv4 show excludedportrange protocol=tcp`),
cambia `DASHBOARD_PORT` (o `BACKEND_PORT`) nel tuo `.env`.

## Ripartire da zero
In **Impostazioni → Ripristina CyberDash** si riporta il programma alla prima installazione. Può farlo **solo
l'amministratore**, cioè il primo utente creato (gli altri non vedono il pannello e le API rispondono 403), inserendo di
nuovo la propria password: la sessione aperta non basta. Dopo 5 password errate scatta lo
stesso blocco di 15 minuti del login. **L'operazione non si può annullare.**

| Si cancella | Resta |
|---|---|
| Tutti gli utenti (le sessioni aperte decadono) | File `.env` |
| Impostazioni, comprese le sottoreti autorizzate | Database CVE (`data/cve.db`) |
| Inventario, storico delle scansioni, incident e report | Modelli di Ollama |
| XML, job e log degli scanner in `data/` | Chiave dei token (`data/auth/secret.key`) |

Le scansioni in corso vengono bloccate prima della cancellazione (attesa massima 10 s). Poi si torna a `/setup` per
creare il nuovo amministratore. La prima scansione dopo il ripristino analizza di nuovo tutte le porte aperte, come in una prima
installazione. Se nel `.env` c'è `ADMIN_PASSWORD`, lo ricrea subito il backend e si torna al login.

Dalle API: `POST /system/reset` con `{"password": "..."}` risponde 204, 403 se non si è amministratori,
422 se la password è errata, 429 se bloccato.
Password dimenticata: impostarne prima una nuova con `python -m app.auth set-password` (vedi [Accesso](#accesso-alla-dashboard-e-alle-api)).

## Notifiche email
Quando un incident ha finito l'analisi (anche con il report di riserva) e la sua gravità raggiunge la **soglia**
delle impostazioni, il backend invia un'email ai destinatari configurati (RS-3.3), una sola volta per incident
(`backend/app/notify.py`). L'email contiene gravità e punteggio, host e porte, la valutazione dell'LLM con le
azioni consigliate, le CVE (con la versione che le corregge), il numero di rilievi Nikto e il link all'incident.

**Configurazione.**
- Il server SMTP si imposta nel `.env` (vedi [Configurazione](#configurazione)).
- I destinatari (uno o più, separati da virgola) e la soglia si impostano nella pagina **Impostazioni** della
  dashboard, dove il pulsante **Prova** invia subito un'email di prova al destinatario scritto, anche prima di salvare.
- Per ora l'unico canale è l'email: Telegram e webhook compaiono nel menu ma non sono selezionabili.

**Se l'invio non riesce** (server spento, credenziali errate):
- si riprova dopo 1, 5, 15 e 60 minuti, poi si rinuncia;
- l'errore è visibile nell'incident, nella fase "Notifica" dello storico e nello stato del motore ("notifiche email").

**Se la configurazione è incompleta** (niente `SMTP_HOST` o nessun destinatario):
- l'incident aspetta e parte appena la configurazione è a posto;
- non parte però se nel frattempo ha più di 24 ore (`NOTIFY_MAX_AGE_H`), per non ricevere una raffica di avvisi vecchi.

**Privacy.** L'email contiene IP, porte, versioni e vulnerabilità della rete. È l'unico dato che lascia la macchina, e
va solo al server SMTP configurato: conviene un server interno o comunque fidato, con `starttls` o `ssl`.

**Prova con Mailpit** (server SMTP finto, nessuna email esce davvero). Nel `.env`:
```bash
SMTP_HOST=mailpit
SMTP_PORT=1025          # SMTP_SECURITY vuoto → in chiaro, va bene solo per Mailpit
```
poi:
```bash
docker compose --profile test up -d mailpit
docker compose up -d backend        # rilegge il .env
```
Nella dashboard: Impostazioni → destinatario (es. `admin@example.org`) → **Prova**. Le email compaiono su
<http://127.0.0.1:8025>. Gli incident sopra soglia arrivano lì da soli.

## Disinstallazione
```bash
docker compose down        # rimuove i container (modelli e dati restano)
docker compose down -v     # ATTENZIONE: cancella anche i volumi, modelli compresi
```
Nessuno dei due tocca `data/`: per cancellare utenti e storico vedi [Ripartire da zero](#ripartire-da-zero).

## Problemi comuni
| Sintomo | Causa / soluzione |
|---|---|
| Un host risulta "Non analizzata" su tutte le porte | La prima scansione è di una versione che la usava solo come riferimento. In Scansioni scegliere l'host e premere **Analizza le porte** ([passo 6](#6-controlla-la-prima-scansione)) |
| Un host acceso risulta offline | La rete non rispondeva durante la scansione, per esempio perché il PC si stava risvegliando dallo standby. Ripeterla da Scansioni, oppure attendere la prossima periodica. Le sue porte non risultano chiuse |
| Un dispositivo semplice e aggiornato (es. Raspberry Pi) ha una gravità alta | Con OpenSSH su Debian o Raspberry Pi OS: aggiornare i dati in Impostazioni → Vulnerabilità note, poi premere **Rivaluta** nell'incident. Con altri servizi o Ubuntu possono essere falsi positivi ([limiti](#database-cve-offline)) |
| Ho aggiornato le CVE ma l'incident non cambia | Normale: aprirlo e premere **Rivaluta**. Se è già in analisi, aspettare che finisca |
| La prima analisi dura molto | Normale con molti dispositivi: si valutano uno alla volta. L'avanzamento è in **Incident in analisi** |
| Modifico un Dockerfile e non cambia nulla | Ricostruire: `docker compose build <servizio>` |
| Nmap: `could not locate nse_main.lua` | Manca il pacchetto `nmap-scripts` nel Dockerfile |
| Nikto: `executable file not found` | L'ENTRYPOINT deve essere `nikto.pl` |
| Nikto: `ERROR: reading DTD` | Immagine senza la correzione del percorso DTD: ricostruire `scanner-nikto` |
| `ports are not available ... forbidden by its access permissions` (Windows) | Porta riservata da Windows: cambiare `DASHBOARD_PORT` (o `BACKEND_PORT`) |
| `address already in use` sulla porta 3000 | Un'altra applicazione (es. `npm run dev`) usa la porta: fermarla o impostare `DASHBOARD_PORT` |
| `Pool overlaps with other one on this address space` | La sottorete degli scanner coincide con un'altra rete: cambiare `SCAN_SUBNET` nel `.env` |
| `ollama` è "da configurare" | Il container funziona, ma il modello scelto non è scaricato: premere **Scarica e usa** (o **Usa**) in Impostazioni → Modello |
| Download del modello: "ollama-download non risponde" | Avviare il servizio: `docker compose up -d ollama-download` |
| Il download del modello si è fermato dopo un riavvio | Premere di nuovo **Scarica e usa**. Riparte da dove era arrivato, a meno che sia stato riavviato anche `ollama-download` |
| `ollama pull` dentro il container `ollama`: errore di rete | Voluto: Ollama non ha accesso a Internet. Usare la pagina Impostazioni o `docker compose run --rm ollama-pull <modello>` |
| `curl localhost:18000` non risponde | Le API non sono più pubblicate: aggiungere `-f docker-compose.debug.yml` (vedi [API da terminale](#api-da-terminale)) |
| `/scans` risponde liste vuote | Gli XML non sono nel volume: avviare una scansione (non sono su git) |
| `scanner-nmap` scrive "nessuna sottorete autorizzata" | Default sicuro: autorizzare una sottorete in Impostazioni ([passo 5](#5-autorizza-la-tua-rete)) |
| Un job finisce in `data/jobs/*/failed/` | Bersaglio o profilo non validi, oppure scansione fallita: vedi `data/status/*-last-error.log` |
| Log del backend: "database CVE vuoto" | Scaricarlo in Impostazioni → Vulnerabilità note |
| Backend: `no such column` o `no such table` dopo un aggiornamento | Le colonne nuove si aggiungono da sole al riavvio del backend; se nel log c'è "colonna ... non aggiunta", cancellare `data/cyberdash.db*` (si perde lo storico) |
| Notifica "Server SMTP non configurato" | `SMTP_HOST` vuoto nel `.env`: impostarlo e riavviare il backend (`docker compose up -d backend`) |
| Notifica "non raggiungibile" | Nome o porta del server SMTP errati, oppure server spento; con Mailpit: `docker compose --profile test up -d mailpit` |
| `docker kill scanner-nmap` e il container resta fermo | Comportamento di Docker: `kill` e `stop` contano come arresto manuale e `unless-stopped` non riavvia. Il riavvio automatico scatta quando il processo termina da solo o va in crash (per simularlo: vedi `e2e/README.md`). Una scansione interrotta riparte da sola al riavvio dello scanner |
| Notifica "Credenziali SMTP rifiutate" | `SMTP_USER`/`SMTP_PASSWORD` errati; con Gmail e simili serve una password per le app |
| Notifica "Non inviata: l'incident ha più di 24 h" | L'incident era in attesa di configurazione da troppo tempo: per gli avvisi vecchi fa fede la dashboard |
| Al primo avvio compare `/setup` anche con `ADMIN_PASSWORD` nel `.env` | Utente non creato: nel log del backend cercare `amministratore non creato` (password sotto i 12 caratteri). Crearlo dalla pagina, oppure correggere il `.env` e riavviare |
| Login: "Troppi tentativi falliti" | Blocco dopo 5 errori: attendere 15 minuti o riavviare il backend (il contatore è in memoria) |
| Login: "Il backend non risponde" | Backend spento o `CYBERDASH_API_URL` sbagliato nella dashboard |
| Backend non parte: `AUTH_SECRET deve avere almeno 32 caratteri` | Generarne una con `openssl rand -base64 48` o lasciarla vuota |
| Dashboard: "Dati non disponibili" | Backend spento o `CYBERDASH_API_URL` sbagliato: `docker compose ps`, poi **Riprova** |
| Barra delle scansioni sempre senza percentuale | Immagini degli scanner precedenti a questa funzione: `docker compose up -d --build scanner-nmap scanner-nikto` |
| Scansione manuale ferma su "in coda" | `scanner-nmap` non è in esecuzione o sta facendo una scansione lunga: `docker compose logs scanner-nmap` |
| Le API rispondono `401 Accesso richiesto` | Manca l'header `Authorization: Bearer <token>` (vedi [API da terminale](#api-da-terminale)) |
| `401 Sessione scaduta` / `non più valida` | Token scaduto o password cambiata: rifare il login |
| `/ai/test`: errore 404 da Ollama | Modello non scaricato o nome diverso: `docker compose exec ollama ollama list` e `docker compose run --rm ollama-pull` |
| `/ai/test`: `ReadTimeout` | Modello lento o in caricamento: attendere e riprovare |
| File in `data/` di proprietà root (Linux) | `sudo chown -R $USER data` |
| Avviso `buildx plugin not found` | Solo un avviso, si può ignorare |

Su Windows (PowerShell) usare `curl.exe` al posto di `curl` e `mkdir -Force data\scans\incoming, data\scans\nikto`.

# Documentazione tecnica
Da qui in poi: come è fatto CyberDash e come svilupparlo. Per usarlo non serve.

## Servizi
| Servizio | Immagine | Ruolo |
|---|---|---|
| `lab-nginx` | `nginx:1.27-alpine` | Bersaglio di laboratorio per i test |
| `scanner-nmap` | build da `scanner-nmap/` | Scansione periodica delle sottoreti autorizzate e scansioni manuali, output XML |
| `scanner-nikto` | build da `scanner-nikto/` | Nikto solo sui servizi web indicati dal backend, output XML |
| `backend` | build da `backend/` | API FastAPI, database, orchestratore della pipeline. Nessuna porta pubblicata |
| `ollama` | `ollama/ollama:0.40.21` | LLM locale, solo sulla rete interna: **nessun accesso a Internet** |
| `dashboard` | build da `ui/cyberdash/` | Interfaccia web (Next.js) su <http://127.0.0.1:3000>: l'unico punto di accesso |
| `ollama-download` | `ollama/ollama:0.40.21` | Scarica i modelli scelti dalla dashboard nel volume di Ollama. Ha accesso a Internet, ma riceve solo il nome del modello |
| `ollama-pull` | `ollama/ollama:0.40.21` | Su richiesta (profilo `tools`): scarica un modello da riga di comando e termina |
| `mailpit` | `axllent/mailpit:v1.35.0` | Solo per i test (profilo `test`): server SMTP finto che raccoglie le notifiche, interfaccia su <http://127.0.0.1:8025> |

Gli scanner partono con `docker compose up` e restano attivi: comunicano col backend tramite file nel volume
condiviso `./data` (non versionato), come descritto in [Scansione periodica e coda su file](#scansione-periodica-e-coda-su-file).
Si possono ancora lanciare a mano con `docker compose run` (vedi [Scansioni a mano](#scansioni-a-mano)).

## Reti e isolamento (RNF-5)
| Rete | Servizi | Accesso a Internet | Perché |
|---|---|---|---|
| `default` (`SCAN_SUBNET`) | scanner-nmap, scanner-nikto, lab-nginx | sì, tramite NAT | gli scanner devono raggiungere la rete da monitorare |
| `interna` (`internal: true`) | backend, ollama, dashboard | **no** | dati e LLM restano isolati |
| `uscita` | backend, ollama-download (e mailpit, ollama-pull) | sì | feed CVE di NVD e dati di Debian, server SMTP delle notifiche e modelli di Ollama |
| `web` | dashboard | sì | serve a pubblicare la porta 3000 (una rete `internal` non può pubblicarne) |

- Gli scanner **non raggiungono** backend né Ollama: comunicano solo tramite file in `./data`, e accettano solo
  bersagli e profili, mai opzioni.
- Ollama non ha accesso a Internet: il modello non può inviare dati all'esterno. I modelli li scarica un secondo Ollama,
  `ollama-download`, che condivide solo il volume dei modelli e non riceve mai dati della rete monitorata
  (`docker compose exec ollama ollama pull` qui non funziona).
- L'unica porta pubblicata è quella della dashboard, solo su `127.0.0.1`. Il traffico in uscita del backend è limitato
  al download dei dati sulle CVE da NVD e Debian (solo su richiesta) e alle email verso il server SMTP configurato.

**Scansionare la LAN reale.** Dalla rete Docker, Nmap raggiunge la LAN attraverso il NAT. Non c'è rilevamento ARP né
indirizzo MAC, e alcuni host (o firewall) rispondono in modo diverso. Su **Linux** gli scanner possono usare la rete
dell'host:
```bash
./run.sh --rete-host     # per tornare alla rete di Docker: ./run.sh --rete-docker
```
Su Windows e macOS (Docker Desktop) `network_mode: host` non dà accesso alla LAN reale: lì resta la rete Docker
con il NAT (limite rispetto a RNF-7, da citare nella relazione).

Cambiare modalità di rete cambia anche il punto di osservazione. La prima scansione dopo il passaggio può
quindi segnalare come "nuovi" dei servizi che c'erano già. Ad esempio, in modalità host Nmap raggiunge
il gateway della sottorete (il PC stesso) senza il firewall del bridge e ne vede le porte. Sono incident veri
ma attesi: si chiudono a mano, oppure si toglie la sottorete dalle autorizzazioni prima del passaggio.

## Scansione periodica e coda su file
Il volume `./data` è l'unico canale tra i container: nessun container ha accesso agli altri (né al socket Docker).

```
data/config/scan.json        backend → scanner-nmap   sottoreti autorizzate, intervallo, profilo
data/jobs/nmap/<id>.json     backend → scanner-nmap   scansioni manuali (dalla dashboard)
data/jobs/nikto/<id>.json    backend → scanner-nikto  servizi web nuovi o modificati (RS-1.4)
data/jobs/*/<id>.cancel      backend → scanner        richiesta di bloccare la scansione in corso
data/jobs/*/done|failed|cancelled/   job eseguiti / rifiutati o falliti / bloccati dalla dashboard
data/scans/incoming/         XML di Nmap da importare
data/scans/nikto/            XML di Nikto da importare
data/scans/archive/          XML già importati nel database
data/scans/failed/           XML illeggibili o rimasti incompleti
data/status/*.json           heartbeat degli scanner (stato, ultimo aggiornamento, scansione attiva)
```

Il giro completo, verificato sul laboratorio:
1. `scanner-nmap` scansiona le sottoreti di `scan.json` ogni `interval_min` minuti e scrive `periodica-<profilo>-<ora>.xml`;
2. il backend (`backend/app/watcher.py`, ogni 5 s) lo importa come snapshot e lo confronta con lo storico;
3. per ogni host con servizi nuovi (alla prima scansione: con porte aperte) apre un **incident**; per ogni servizio web scrive un job per `scanner-nikto`;
4. `scanner-nikto` esegue il job (`-ssl`/`-nossl` deciso dal TLS rilevato da Nmap) e scrive `nikto-<id>.xml`;
5. il backend salva i rilievi nell'incident e lo correla con il database CVE offline (vedi sotto);
6. calcola punteggio e gravità e fa valutare l'incident all'LLM locale (vedi [Valutazione con l'LLM](#valutazione-con-lllm)).

Ogni file viene scritto con un nome temporaneo e poi rinominato, quindi nessuno legge file a metà.
Se Nikto fallisce, o se `scanner-nikto` non conclude nessun job per `NIKTO_TIMEOUT_S`, l'incident prosegue senza i suoi rilievi.
I job in coda dietro ad altri non scadono: aspettano il loro turno.

**Standby del PC.** `scan-loop.sh` si accorge della sospensione perché la sua pausa di 5 s dura molto di più, e aspetta altri 15 s prima
di riprendere. Senza questa attesa la scansione partirebbe con il Wi-Fi ancora scollegato e darebbe per spenti gli host accesi.

**Avanzamento e blocco.** Panoramica e Scansioni mostrano le scansioni in corso e in coda (periodiche, manuali e
Nikto), ognuna con una barra di avanzamento e un pulsante **Blocca** (o **Annulla**, se è in coda).
- La percentuale è una **stima** (`backend/app/progress.py`). Nmap dà l'avanzamento della singola fase, che qui
  diventa una fascia della barra: host 0-20%, porte 20-55%, servizi 55-97%, script 97-99%. Su reti più grandi di una /24
  Nmap lavora a gruppi e la barra può restare ferma a lungo su un valore alto. Nmap scrive l'avanzamento solo se ha
  un terminale, quindi `scan-loop.sh` lo avvia con `script`.
- Mentre Nikto lavora, **Output grezzo di Nikto** (chiuso all'inizio) mostra ciò che scrive, aggiornato ogni 2 secondi. A
  scansione finita i rilievi restano in Scansioni, nell'output grezzo dell'host.
- Il blocco ferma solo la scansione scelta, in circa 3 secondi. I risultati parziali si scartano: importarli farebbe
  risultare spenti gli host non ancora controllati.
- Dopo il blocco di una **periodica** la successiva parte all'orario previsto. Se si blocca **Nikto**, l'incident
  prosegue senza i suoi rilievi: restano il controllo delle CVE e la valutazione dell'LLM.
- Sotto le scansioni, **Incident in analisi** mostra gli incident non ancora pronti con lo stato di Nikto, CVE e LLM
  ("in risposta" mentre il modello scrive). A report finito, l'incident segnala i controlli saltati: Nikto interrotto o
  fallito, database CVE vuoto.
- Nella tabella delle porte il rischio è **Non verificata** se Nikto o il controllo CVE sono mancati, **In analisi** finché
  l'incident non è pronto e **Non analizzata** per le porte mai passate dai controlli, che si
  controllano su richiesta con **Analizza le porte** in Scansioni (apre un incident come per i servizi nuovi). Ripetere la scansione non
  rilancia Nikto se il servizio non è cambiato (RS-1.3): si usa **Ripeti scansione Nikto**, nell'avviso su Incident e
  Scansioni. L'incident torna in analisi e il suo report viene aggiornato.
- Le scansioni lanciate a mano con `docker compose run` non compaiono nell'elenco.

**Nome degli host.** Si usa il DNS inverso; se non c'è, il nome con cui il dispositivo si annuncia via mDNS
(`scanner-nmap/scripts/cyberdash-name.nse`) o NetBIOS. Molti router non rispondono a nessuno dei tre: resta l'IP.

**Sicurezza.** Dai file arrivano solo bersagli e nomi di profilo, mai opzioni: gli scanner hanno le opzioni fisse
(`rapida` = `-sV -F`, `servizi` = `-sV`, `completa` = `-sV -p-`) e rifiutano bersagli che iniziano con `-` o contengono
caratteri di shell. Il backend accetta scansioni manuali solo su IP o reti CIDR **dentro** le sottoreti autorizzate.

**Autorizzare una sottorete.** Di default nessuna rete viene scansionata. Si fa dalla pagina **Impostazioni** della
dashboard oppure con l'API (il corpo contiene tutte le impostazioni, come in `GET /settings`):
```bash
curl -X PUT localhost:18000/settings -H "$AUTH" -H 'content-type: application/json' -d '{"intervalMin": 30,
  "targetSubnets": ["172.30.77.0/24"], "notifyThreshold": "alta", "notifyChannel": "email",
  "notifyTarget": "admin@example.org", "ollamaModel": "qwen3.5:9b", "retentionDays": 90}'
```
Per il laboratorio basta la rete degli scanner, che contiene `lab-nginx`: `172.30.77.0/24` (o il valore di `SCAN_SUBNET`).
Il backend riscrive subito `data/config/scan.json` e lo scanner parte (`docker compose logs -f scanner-nmap`).
`scan.json` non va modificato a mano: il backend lo riallinea sempre alle impostazioni.

## Database CVE offline
Le vulnerabilità note vengono cercate in un database locale (`data/cve.db`), costruito dai feed pubblici di NVD
e dai dati del Debian Security Tracker.
Durante l'analisi non si contatta nessun servizio esterno (RNF-4). Per le CVE il download dei feed è l'**unico traffico in uscita**
del sistema e non invia nulla sulla rete monitorata.

**Dalla dashboard** (Impostazioni → Vulnerabilità note, `backend/app/cve/online.py`): **Controlla aggiornamenti** confronta i
dati importati con quelli pubblicati da NVD e Debian, senza scaricare le CVE. L'aggiornamento prende solo le modifiche recenti e le
annate mancanti; se l'ultimo ha più di 7 giorni controlla tutte le annate, perché NVD tiene le modifiche recenti solo per 8. Se si
annulla, le annate già importate restano. I dati Debian (circa 18 MB) si aggiornano al massimo una volta al giorno. Gli incident già
analizzati cambiano solo premendo **Rivaluta**.

**Da riga di comando:**
```bash
docker compose exec backend python -m app.cve.update             # prima volta: tutte le annate dal 2002 (alcuni minuti)
docker compose exec backend python -m app.cve.update --modified  # aggiornamento rapido: ultimi 8 giorni e dati Debian
docker compose exec backend python -m app.cve.update --status    # quante CVE contiene
```
- Si salvano solo le CVE che riguardano **applicazioni** (parte `a` del CPE), con CVSS, descrizione e criteri di versione.
  Esempio misurato: l'annata 2021 contiene 23.501 CVE, ne vengono salvate 16.076 in circa 6 s, per circa 15 MB.
- Ogni feed NVD viene verificato con lo SHA-256 pubblicato da NVD e importato in un'unica transazione (o tutto o niente).
  I feed già importati non vengono riscaricati; una CVE non viene mai sovrascritta da una sua versione più vecchia.
- Senza Internet: `python -m app.cve.update --file nvdcve-2.0-2024.json.gz` (file scaricato altrove e copiato in `data/`).
- Se il database è vuoto, gli incident proseguono senza CVE e il backend lo segnala nei log.

**Come avviene la correlazione** (`backend/app/cve/match.py`): dal CPE che Nmap associa al servizio
(es. `cpe:/a:igor_sysoev:nginx:1.19.10`) si cercano i criteri NVD dello stesso prodotto e si confronta la versione
(esatta o in un intervallo, con un confronto che gestisce `8.2p1`, `1.0.2k`, `3.0.0-rc1`). Alcuni vendor hanno nomi
diversi in Nmap e in NVD (nginx: `igor_sysoev` → `f5`): sono elencati in `VENDOR_ALIASES`.
Verificato sul laboratorio: un host con `nginx:1.19-alpine` riceve CVE-2021-23017 (7.7) e CVE-2021-3618 (7.4).

**Pacchetti Debian** (`backend/app/cve/debian.py`). Debian corregge le vulnerabilità senza cambiare la versione del software, quindi
con i soli dati NVD un Raspberry Pi aggiornato può sembrare critico. Se il servizio mostra la revisione del pacchetto
(es. `OpenSSH 10.0p2 Debian 7+deb13u4`), ogni CVE viene confrontata con la valutazione di Debian:

| Per Debian la CVE è… | Effetto |
|---|---|
| già corretta nella revisione installata, mai presente nella release o senza importanza (`unimportant`) | esclusa |
| non associata al pacchetto, dopo almeno 90 giorni dalla pubblicazione | esclusa |
| aperta ma minore (`Minor issue`) | resta in elenco; nel punteggio conta al massimo 5 |
| aperta, ancora da valutare, o corretta in una revisione più nuova di quella installata | peso pieno |

Le CVE escluse sono elencate nell'incident. Per questi pacchetti il consiglio è aggiornare il sistema con `apt`, non installare la
versione indicata da NVD. Oggi vale solo per OpenSSH, il servizio di cui si legge la revisione dalla rete (altri si aggiungono in `PACKAGES`),
e per le release presenti nei dati di Debian. Ci si fida della revisione dichiarata dal servizio.

**Limiti** (da tenere presenti nella lettura dei risultati):
- senza CPE con versione (servizio non riconosciuto da Nmap) non si può correlare;
- le distribuzioni Linux correggono le vulnerabilità senza cambiare versione (es. OpenSSH di Ubuntu): per i pacchetti che non rientrano nel
  controllo Debian qui sopra sono possibili falsi positivi;
- delle configurazioni NVD "applicazione su un certo sistema operativo" si considera solo l'applicazione;
- per un singolo servizio si conservano al massimo le 50 CVE più gravi.

## Valutazione con l'LLM
Ogni incident passa per queste fasi: `nikto` → `cve` → `llm` → `completo`.

**Punteggio e gravità li calcola il backend** (`backend/app/scoring.py`), non l'LLM, che potrebbe inventare numeri:
- esposizione: 10 punti per il servizio nuovo + 5 per ogni rilievo Nikto, fino a 45 (al massimo "media");
- CVE: CVSS più alto × 10, + 2 per ogni altra CVE con CVSS ≥ 7 (fino a +10); una CVE minore per Debian conta al massimo 5;
- punteggio = il maggiore dei due (massimo 100). Gravità: ≥ 90 critica, ≥ 70 alta, ≥ 40 media, altrimenti bassa.

**L'LLM spiega e consiglia** (`backend/app/llm.py`). Riceve un pacchetto già filtrato, non i log grezzi:
servizi cambiati, rilievi Nikto, fino a 10 CVE con la versione che le corregge, il punteggio e il suo motivo.
La risposta è vincolata a uno schema JSON (parametro `format` di Ollama): descrizione del rischio e 2-3 mitigazioni.
L'urgenza di un'azione non supera mai la gravità dell'incident. La risposta viene scartata se non rispetta lo schema o se cita CVE che non sono nei dati; in quel caso si riprova.
Se Ollama non risponde si riprova dopo 1 e 5 minuti. Dopo 3 tentativi l'incident riceve un report costruito da regole
fisse, con il campo `model` impostato a "nessuno (regole automatiche)", così non resta bloccato.

Il modello usato è quello delle impostazioni (`ollamaModel`), inizializzato da `OLLAMA_MODEL`.
Le valutazioni girano in un task separato dal watcher: un'inferenza lunga non ferma l'import delle scansioni.

**Misure (RNF-1, ≤ 60 s per incident)**, prese con `qwen3:8b` su un portatile con RTX 3060 6 GB, modello per il 75% in GPU:
| Prova | Tempo | Token generati |
|---|---|---|
| Incident nginx 1.19.10 (2 CVE, 2 rilievi), primo caricamento | 47 s | 303 |
| Stesso incident, modello già in memoria | 39-43 s | 305-324 |
| Pipeline completa sul laboratorio (2 CVE, 4 rilievi) | 54 s | 347 |

Il tempo dipende quasi solo dalla velocità di generazione (circa 8 token/s qui). Con Ollama solo su CPU (configurazione
predefinita del compose) i tempi possono superare i 60 s: per RNF-1 conviene la GPU o un modello più piccolo.
Le misure vanno ripetute con `qwen3.5:9b` sulla macchina della demo.

## Chiedi al modello
Chat testuale con l'LLM locale (`backend/app/chat.py`). Si apre dalla scheda in alto o con **Chiedi al modello** in un incident
o in un host, già sull'argomento giusto.
- **Cosa vede il modello:** un riassunto dell'argomento scelto (tutta la rete, un host o un incident), più gli incident
  (`INC-0002`) e gli IP nominati nelle domande. Non vede l'output grezzo e non può avviare scansioni né cambiare nulla.
- **Privacy:** tutto resta in locale. La conversazione non viene salvata: si cancella ricaricando la pagina.
- **Tempi:** la risposta compare mentre viene scritta. Con `qwen3:8b` solo su CPU (Ryzen 7 PRO 5850U), domanda su un incident
  con 5 porte: prima parola dopo 57 s, compreso il caricamento del modello, e risposta completa in 81 s. La domanda
  successiva è iniziata dopo 8 s, perché i dati erano già stati letti.
- **Turni:** il modello risponde a una richiesta alla volta. Se sta valutando un incident la chat aspetta, poi passa avanti
  agli altri incident in coda.
- **Limiti:** il modello può sbagliare. Se cita una CVE che non è nei dati, la pagina lo segnala.

## Modulo IA (Ollama)
Il modello si sceglie in Impostazioni (`backend/app/ollama_models.py`): se manca, il backend chiede a `ollama-download` di
scaricarlo nel volume `ollama-data` e lo attiva a download finito. Fino ad allora resta in uso il precedente. Si scarica un
modello alla volta; annullando, la parte già scaricata resta su disco fino al riavvio di `ollama-download`.

Per un modello fuori elenco si usa la riga di comando; poi compare in Impostazioni, dove si preme **Usa**:
```bash
docker compose run --rm ollama-pull               # il modello di OLLAMA_MODEL
docker compose run --rm ollama-pull qwen3:4b      # un altro modello
```
Controlla che il backend raggiunga Ollama e prova l'endpoint:
```bash
docker compose exec backend python -c "import httpx; print(httpx.get('http://ollama:11434').text)"   # "Ollama is running"
curl -H "$AUTH" localhost:18000/ai/test     # con docker-compose.debug.yml; $AUTH: vedi "API da terminale"
```
`/ai/test` usa un prompt fisso (non legge ancora gli scan) e risponde in circa 30 s su CPU.
La prima richiesta è più lenta perché il modello va caricato in memoria.

Test diretto da terminale, con le statistiche di velocità:
```bash
docker compose exec ollama ollama run qwen3.5:9b --think=false --verbose "<prompt>"
```
Annotare `total duration` e `eval rate` e il modello della CPU/RAM: servono per verificare il requisito prestazionale (RNF-1).

Altri comandi utili:
```bash
docker compose exec ollama ollama list            # modelli installati
docker compose exec ollama ollama ps              # modello in memoria, CPU/GPU
docker compose exec ollama ollama rm <modello>    # libera spazio
```

## Conservazione dei dati (RNF-10)
Il backend cancella da solo i dati più vecchi di **`retentionDays`** (Impostazioni, al massimo 90 giorni).
Lo fa all'avvio e poi ogni `RETENTION_INTERVAL_S` (default: 1 ora), quindi un valore abbassato si applica
entro un'ora. Il codice è in `backend/app/retention.py`.

| Cosa | Quando si cancella |
|---|---|
| Snapshot, con host, porte e incident collegati (rilievi Nikto, CVE, report dell'LLM) | Snapshot più vecchio del limite; se un suo incident è ancora in analisi, si aspetta la fine |
| Host dell'inventario | Non visto online da più del limite |
| `scans/archive/`, `scans/failed/`, `scans/nikto/`, `jobs/*/done/`, `jobs/*/failed/` | File modificato prima del limite |
| `scans/incoming/`, job in coda, impostazioni, utenti, database CVE | Mai: sono lavoro in attesa o configurazione, non storico della rete |

- **Cancellazione effettiva:** SQLite è aperto con `PRAGMA secure_delete=ON`, quindi le righe cancellate vengono
  sovrascritte con zeri invece di restare leggibili nel file `cyberdash.db`. Prova fatta: con il pragma disattivato,
  i testi degli snapshot cancellati si ritrovano ancora nel file.
- **Dopo una lunga pausa:** se per più di `retentionDays` non ci sono state scansioni, lo storico è vuoto e la
  scansione successiva diventa la nuova baseline. Un host che ricompare dopo più del limite è trattato come nuovo.

A mano, per vedere cosa verrebbe cancellato o per anticipare la pulizia:
```bash
docker compose exec backend python -m app.retention --dry-run   # conta soltanto
docker compose exec backend python -m app.retention
```

## Accesso alla dashboard e alle API
Solo gli amministratori autenticati vedono i dati e cambiano le impostazioni (RS-3.1).

**Primo avvio.** Se il database non ha ancora utenti, la dashboard apre `/setup`, dove si scelgono nome utente e
password (almeno 12 caratteri) dell'amministratore. Creato il primo utente la pagina si disattiva
(`POST /auth/setup` risponde 409). Fino a quel momento chi raggiunge la dashboard può creare l'amministratore: è
pubblicata solo su `127.0.0.1`, ma conviene completare il passaggio subito dopo l'avvio.

In alternativa, per installazioni automatiche, impostare nel `.env` `ADMIN_USER` e `ADMIN_PASSWORD`: il backend crea
l'amministratore all'avvio e lo scrive nel log (`amministratore admin creato`). Dopo il primo avvio cambiare `ADMIN_PASSWORD` nel `.env` non ha più effetto:
la password si cambia dalle API o da riga di comando.

**Come funziona.**
- `POST /auth/login` con `{"username", "password"}` restituisce `{"token", "expiresAt", "username"}`. Il token (JWT firmato,
  valido `AUTH_TOKEN_HOURS` ore) va inviato in ogni richiesta come `Authorization: Bearer <token>`; senza, la risposta è 401.
- Le password sono salvate solo come hash **scrypt** con sale casuale; utente inesistente e password errata danno lo stesso errore.
- Dopo **5 tentativi falliti in 15 minuti** il nome utente viene bloccato per 15 minuti (429 con `Retry-After`).
- Cambiando password (`POST /auth/password` con `{"currentPassword", "newPassword"}`) i token già rilasciati smettono di valere.
- La chiave che firma i token è `AUTH_SECRET` oppure `data/auth/secret.key` (generata al primo login, leggibile solo da root).
  Cancellarla chiude tutte le sessioni aperte.

**Nella dashboard** il login avviene su `/login`: il server Next.js chiama il backend (`CYBERDASH_API_URL`, default
`http://127.0.0.1:18000`) e salva il token in un cookie `httpOnly` (`cyberdash_session`), che il JavaScript della
pagina non può leggere. `proxy.ts` manda al login chi non ha il cookie; ogni pagina e ogni Server Action verifica
comunque la sessione col backend (`/auth/me`). Il cookie non ha il flag `Secure` perché la dashboard è servita in HTTP
su `127.0.0.1`: dietro un proxy HTTPS impostare `COOKIE_SECURE=true`.

La dashboard gira nel container `dashboard` (<http://127.0.0.1:3000>). Per svilupparla con il ricaricamento automatico,
con le API pubblicate dal file di debug (vedi [API da terminale](#api-da-terminale)):
```bash
cd ui/cyberdash && npm install
CYBERDASH_API_URL=http://127.0.0.1:18000 npm run dev    # http://localhost:3000 (fermare prima il container o cambiare porta)
```
Se il backend è spento, il login mostra "Il backend non risponde" e le pagine una schermata d'errore con **Riprova**.

**Gestione utenti** (da riga di comando, dentro il container):
```bash
docker compose exec backend python -m app.auth create-user mario      # chiede la password due volte; non è amministratore
docker compose exec backend python -m app.auth set-password admin     # chiude le sessioni aperte di admin
docker compose exec backend python -m app.auth list-users
```

## API da terminale
Nella configurazione normale le API non sono raggiungibili dal PC: le usa solo la dashboard. Per provarle da terminale
(o per avviare la dashboard con `npm run dev`) si aggiunge `docker-compose.debug.yml`, che le pubblica su `127.0.0.1:18000`:
```bash
docker compose -f docker-compose.yml -f docker-compose.debug.yml up -d
```
Tutte le API tranne `/health` richiedono il login (vedi [Accesso](#accesso-alla-dashboard-e-alle-api)):
```bash
curl localhost:18000/health        # {"status":"ok"}, senza login
TOKEN=$(curl -s localhost:18000/auth/login -H 'content-type: application/json' \
  -d '{"username": "admin", "password": "<ADMIN_PASSWORD>"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
AUTH="Authorization: Bearer $TOKEN"
curl -H "$AUTH" localhost:18000/engine        # stato di scanner, backend, Ollama e database
curl -H "$AUTH" localhost:18000/scans/files   # XML in attesa, archiviati e scartati
```
Documentazione interattiva di tutte le API (con il file di debug): <http://localhost:18000/docs> (vedi [API per la dashboard](#api-per-la-dashboard)).

## API per la dashboard
Gli endpoint ricalcano le funzioni di `ui/cyberdash/lib/api.ts` e le Server Action di `ui/cyberdash/app/actions.ts`;
il JSON ha gli stessi campi (camelCase) di `ui/cyberdash/lib/types.ts`, verificati da `backend/tests/test_contract.py`.

| Endpoint | Uso nella dashboard | Note |
|---|---|---|
| `GET /settings`, `PUT /settings` | `getSettings()`, `saveSettings()` | Errori 422 campo per campo: `{"errors": {"intervalMin": "..."}}`. Il salvataggio aggiorna subito `scan.json` |
| `GET /hosts` | `getHosts()` | Ultima scansione di ogni host; `warning` = online con incident aperti |
| `PATCH /hosts/{ip}` | ruolo dell'host | `{"role": "File server"}` |
| `POST /hosts/{ip}/analyze` | `analyzeHost()` | Analizza le porte mai controllate. 202 con l'incident; 404 host sconosciuto, 409 se è offline o non c'è nulla da analizzare, 422 se non è autorizzato |
| `GET /snapshots?limit=50`, `GET /snapshots/S-12` | `getSnapshots()` (ultimi 100) | Dal più recente |
| `GET /history?limit=20` | `getHistory()` (ultimi 100) | Snapshot + confronto + stato reale di ogni fase della pipeline + incident |
| `GET /incidents`, `GET /incidents/INC-0001` | `getIncidents()` | Solo incident completi; filtri `status`, `host`; `pending=true` include quelli in analisi |
| `POST /incidents/INC-0001/reanalyze` | `reanalyzeIncident()` | Rifà CVE, punteggio e report con i dati attuali. 202; 409 se è già in analisi o il database CVE è vuoto |
| `GET /incidents/in-progress` | `getActivity()` | Incident in analisi con lo stato di Nikto, CVE e LLM. Mentre il modello risponde, LLM è `in risposta` |
| `POST /incidents/INC-0001/nikto` | `retryNikto()` | Ripete Nikto dove è stato interrotto o è fallito, poi rifà CVE e report. 202; 409 se è già in analisi o non serve, 422 se l'host non è più autorizzato |
| `PATCH /incidents/INC-0001` | `updateIncidentStatus()` | `{"status": "in analisi"}` |
| `POST /scans` | `runManualScan()` | `{"target": "192.168.1.20", "profile": "rapida"}` → 202 con l'id del job; IP, CIDR o hostname già noto, solo dentro le sottoreti autorizzate |
| `GET /scans` | `getActiveScans()` | Scansioni in corso e in coda di ogni tipo, con `progress` (stima, `null` se non ancora nota) e `phase` |
| `GET /scans/{id}` | `getScanJob()` | `in coda` → `in corso` → `completata` (con `snapshotId`), `fallita` o `interrotta` |
| `GET /scans/{id}/output` | `getScanOutput()` | Output grezzo di Nikto mentre lavora (ultimi 64 KB). 404 se quella scansione non è in corso |
| `GET /models` | `getModels()` | Modelli in elenco e installati, con l'avanzamento del download. 503 se Ollama non risponde |
| `POST /models/use` | `chooseModel()` | `{"model": "qwen3:8b"}`: lo usa; se manca lo scarica e poi lo attiva. 409 se è in corso un altro download, 422 se non è in elenco |
| `GET /cve`, `POST /cve/check` | `getCveStatus()`, `checkCveUpdates()` | Stato del database CVE; confronto con NVD e Debian. 502 se non rispondono |
| `POST /cve/update`, `POST /cve/stop` | `startCveUpdate()`, `stopCveUpdate()` | Avvia (202; 409 se è già in corso) o annulla l'aggiornamento |
| `POST /chat` | `app/api/chat/route.ts` | `{"subject": "INC-0002", "messages": [{"role": "user", "content": "..."}]}`; `subject` vuoto = tutta la rete. Risposta in streaming, un evento JSON per riga |
| `POST /models/stop`, `POST /models/remove` | `stopModelDownload()`, `removeModel()` | Annulla il download; cancella un modello (409 mentre sta rispondendo) |
| `POST /scans/{id}/stop` | `stopScan()` | 202: `interrotta` se era in coda, `in corso` mentre lo scanner la ferma. 404 se sconosciuta, 409 se già terminata |
| `GET /engine` | `getEngineStatus()` | Stato da heartbeat degli scanner, da Ollama e dalle notifiche: il backend non accede al socket Docker |
| `POST /notifications/test` | `sendTestEmail()` | `{"target": "a@x.it"}` (vuoto = destinatario salvato): invia subito un'email di prova. 422 configurazione incompleta, 502 errore SMTP |

La scansione manuale è **asincrona**: Nmap può durare minuti, quindi `POST /scans` restituisce subito l'id del job e
la dashboard chiede lo stato ogni 2 secondi ("in coda", "in corso"); quando lo snapshot è importato aggiorna la pagina
e apre l'host scansionato. Anche `POST /auth/password` (cambio password) è usato dalla pagina Impostazioni, come `POST /system/reset`
(vedi [Ripartire da zero](#ripartire-da-zero)).

La dashboard non accede mai al database: i Server Component leggono i dati con `lib/api.ts` e le modifiche passano
dalle Server Action di `app/actions.ts`, sempre con il token della sessione. Il browser non parla direttamente col
backend. Con un database vuoto la Panoramica mostra i passi per iniziare.

**Aggiornamento dei dati.** Scegliere un host o un incident cambia solo l'URL (`?host=`, `?id=`): i dati sono già nella
pagina e il cambio è immediato. A tenerli aggiornati pensa `components/auto-refresh.tsx`, che li rilegge in sottofondo
ogni 60 secondi e quando si torna sulla scheda. A scheda nascosta o con il backend spento non aggiorna nulla.

## Database e test del backend
Il backend salva snapshot, incident e impostazioni in **SQLite**, nel file `data/cyberdash.db` (volume condiviso, non versionato).
Le tabelle vengono create al primo avvio del backend; le colonne aggiunte negli aggiornamenti successivi vengono aggiunte
in automatico alle tabelle esistenti, senza perdere lo storico. Le impostazioni partono **senza sottoreti autorizzate**:
nessuna rete viene scansionata finché non la si configura.

| File | Contenuto |
|---|---|
| `backend/app/models.py` | Tabelle: `snapshot`, `hostscan`, `port`, `host`, `incident`, `niktofinding`, `cvematch`, `llmreport`, `settings`, `user` |
| `backend/app/schemas.py` | Formato JSON delle API, in camelCase come i tipi della dashboard (`ui/cyberdash/lib/types.ts`) |
| `backend/app/db.py` | Connessione, creazione tabelle, sessione per richiesta (`DATABASE_URL` per cambiare percorso) |

Eseguire i test (con Python 3.12, come nel container), dalla radice del repository:
```bash
docker run --rm -v "$PWD":/repo:ro -w /repo/backend python:3.12-slim sh -c \
  "pip install -q -r requirements-dev.txt && python -m pytest -q -p no:cacheprovider"
```
`tests/test_contract.py` controlla che i campi delle API coincidano con quelli della dashboard:
se si rinomina un campo da una sola parte, il test fallisce indicando quale.

Prova **end-to-end** sullo stack avviato, con le misure dei requisiti (RNF-1, RNF-2, RNF-5, RNF-6, RNF-10):
`python3 e2e/scenario.py`. Istruzioni in [e2e/README.md](e2e/README.md), risultati in
[docs/verifica-requisiti.md](docs/verifica-requisiti.md).

### Dalla scansione alle decisioni
| File | Ruolo |
|---|---|
| `backend/app/parsers/nmap.py` | XML di Nmap → host e porte aperte (con CPE e TLS). Rifiuta file troncati o sospetti |
| `backend/app/parsers/nikto.py` | XML di Nikto → rilievi (scarta i segnaposto difettosi di Nikto 2.1.6) |
| `backend/app/snapshots.py` | Salva la scansione come snapshot; gli host noti assenti dall'XML diventano **offline** (Nmap non riporta gli host spenti) |
| `backend/app/cve/debian.py` | Valutazione di Debian sulle CVE dei suoi pacchetti |
| `backend/app/diff.py` | Confronto con l'**ultimo stato noto** di ogni host: porte aperte, chiuse, servizi cambiati |
| `backend/app/pipeline.py` | Regole RS-1.3/1.4: prima scansione → tutte le porte aperte; nessuna variazione → solo storico; porta web → Nikto; porta non web → CVE diretto |

**Ultimo stato noto.** Ogni scansione si confronta con l'ultimo stato noto dell'host (`known_state` in
`backend/app/snapshots.py`), non solo con la scansione precedente:
- un dispositivo che va in standby (telefono, portatile) risulta spento, ma quando torna con gli stessi servizi
  non apre un incident, perché le porte vengono dall'ultima volta in cui era acceso;
- un host spento o irraggiungibile registra solo il cambio di stato (`online → offline`): le sue porte non
  sono verificate, quindi non risultano chiuse;
- una scansione `rapida` (100 porte) non "chiude" le porte che non controlla. Nmap scrive le porte
  controllate in `<scaninfo>` e il backend le salva nello snapshot (`scanned_ports`). Una porta chiusa
  davvero viene rilevata dalla prima scansione che la controlla.

Anche la dashboard mostra questi confronti, sia nello Storico sia nella pagina Scansioni di ogni host: li
calcola il backend (`history_diffs`, incrementale, circa 0,3 s per 100 snapshot), quindi sono esattamente quelli
che hanno deciso Nikto, CVE e LLM.

Le fixture in `backend/tests/fixtures/` sono scansioni reali di un laboratorio Docker (istruzioni nel README della cartella).
Nikto va lanciato sempre con `-ssl` o `-nossl`: senza, può scambiare una porta HTTP per HTTPS e dare falsi positivi.

## Scansioni a mano
Servono solo per provare gli scanner da soli: nell'uso normale basta la dashboard.

### Nmap
```bash
mkdir -p data/scans/incoming data/scans/nikto
docker compose run --rm scanner-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
```
A schermo: `80/tcp open http nginx 1.27.x`. Il file è in `data/scans/incoming/test.xml`
(tag utili: `<port>`, `<service product version>`, `<cpe>`, `<finished exit="success">`).

### Nikto
```bash
docker compose run --rm scanner-nikto -h lab-nginx -p 80 -Format xml -output /data/scans/nikto/test.xml
```
Dura da pochi secondi a qualche minuto. Il file ha un `<niktoscan>` con vari `<item>` (problemi trovati).

L'XML di Nmap lanciato a mano in `data/scans/incoming/` viene importato dal backend come scansione manuale;
quello di Nikto resta dov'è (il backend importa solo i propri job `nikto-*.xml`).

## Note
- **GPU**: di default Ollama gira su CPU. L'uso della GPU NVIDIA richiede il NVIDIA Container Toolkit e una configurazione dedicata,
  da tenere in un file compose separato (non nel principale, altrimenti il container non parte su macchine senza NVIDIA).
- **Rete**: vedi [Reti e isolamento](#reti-e-isolamento-rnf-5). Ollama e il backend non pubblicano porte; il backend
  raggiunge Ollama per nome (`http://ollama:11434`) sulla rete `interna`.
- **Nikto**: il pacchetto Alpine si chiama `nikto.pl`, ed è stato necessario correggere il percorso del DTD in `/etc/nikto.conf`
  (già fatto nel Dockerfile). L'XML di Nikto 2.1.6 non contiene codici CVE: per il matching si usa il CPE di Nmap.
