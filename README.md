# CyberDash
 
Sistema containerizzato (Docker Compose) per rilevare variazioni nella rete e analizzarne le vulnerabilità:
Nmap scansiona periodicamente, Nikto approfondisce i servizi web variati, un LLM locale (Ollama) spiega i risultati.
 
> **Stato attuale: prototipo funzionante.** Scansione periodica (Nmap), confronto tra snapshot, Nikto mirato sui
> servizi web nuovi, correlazione con un database CVE offline, punteggio e valutazione dell'LLM locale, notifiche
> email sopra soglia e dashboard con login, tutto in container. Restano conservazione dei dati, test finali e relazione.
 
> Usare solo su reti e bersagli propri o per cui si ha l'autorizzazione.
 
## Servizi
 
| Servizio | Immagine | Ruolo |
|---|---|---|
| `lab-nginx` | `nginx:1.27-alpine` | Bersaglio di laboratorio per i test |
| `scanner-nmap` | build da `scanner-nmap/` | Scansione periodica delle sottoreti autorizzate e scansioni manuali, output XML |
| `scanner-nikto` | build da `scanner-nikto/` | Nikto solo sui servizi web indicati dal backend, output XML |
| `backend` | build da `backend/` | API FastAPI, database, orchestratore della pipeline. Nessuna porta pubblicata |
| `ollama` | `ollama/ollama:0.40.21` | LLM locale, solo sulla rete interna: **nessun accesso a Internet** |
| `dashboard` | build da `ui/cyberdash/` | Interfaccia web (Next.js) su <http://127.0.0.1:3000>: l'unico punto di accesso |
| `ollama-pull` | `ollama/ollama:0.40.21` | Su richiesta (profilo `tools`): scarica un modello nel volume di Ollama e termina |
| `mailpit` | `axllent/mailpit:v1.35.0` | Solo per i test (profilo `test`): server SMTP finto che raccoglie le notifiche, interfaccia su <http://127.0.0.1:8025> |
 
Gli scanner partono con `docker compose up` e restano attivi: comunicano col backend tramite file nel volume
condiviso `./data` (non versionato), come descritto in [Scansione periodica e coda su file](#scansione-periodica-e-coda-su-file).
Si possono ancora lanciare a mano con `docker compose run` (passi 1 e 2).
 
## Requisiti
- Docker con il plugin Compose (`docker compose version`)
- Per il modulo IA: circa 7 GB di spazio per il modello e almeno 16 GB di RAM
- Linux, macOS o Windows con Docker Desktop
 
## Configurazione
```bash
cp .env.example .env
```
Variabili principali (`.env` non va su git):
 
| Variabile | Default | Significato |
|---|---|---|
| `DASHBOARD_PORT` | `3000` | Porta della dashboard **sul tuo PC** (solo su 127.0.0.1) |
| `SCAN_SUBNET` | `172.30.77.0/24` | Sottorete della rete Docker degli scanner e del laboratorio (cambiarla se è in conflitto con la LAN) |
| `BACKEND_PORT` | `18000` | Porta delle API sul tuo PC, **solo** con `docker-compose.debug.yml` (vedi passo 3) |
| `COOKIE_SECURE` | `false` | `true` se la dashboard è servita in HTTPS (dietro un proxy) |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Modello iniziale (poi modificabile dalle impostazioni) |
| `OLLAMA_TIMEOUT_S` | `180` | Attesa massima di una risposta di Ollama |
| `NIKTO_MAXTIME` | `600` | Durata massima di una scansione Nikto (secondi) |
| `NIKTO_TIMEOUT_S` | `1800` | Dopo questo tempo senza risposta da `scanner-nikto`, l'incident prosegue senza Nikto |
| `WATCHER_INTERVAL_S` | `5` | Ogni quanto il backend controlla gli XML in arrivo |
| `RETENTION_INTERVAL_S` | `3600` | Ogni quanto il backend cancella i dati più vecchi di `retentionDays` (vedi [Conservazione dei dati](#conservazione-dei-dati-rnf-10)) |
| `ADMIN_USER`, `ADMIN_PASSWORD` | vuote (`admin` nel `.env.example`) | Primo amministratore, creato al primo avvio se non esiste nessun utente (password di almeno 12 caratteri) |
| `AUTH_SECRET` | vuota | Chiave dei token (almeno 32 caratteri). Vuota: il backend ne genera una in `data/auth/secret.key` |
| `AUTH_TOKEN_HOURS` | `8` | Durata di una sessione |
| `SMTP_HOST`, `SMTP_PORT` | vuoto, `587` | Server da cui partono le notifiche email. Vuoto: notifiche disattivate |
| `SMTP_SECURITY` | dalla porta | `starttls` (587), `ssl` (465) o `none` (in chiaro, es. Mailpit) |
| `SMTP_USER`, `SMTP_PASSWORD` | vuote | Credenziali SMTP, se il server le chiede |
| `NOTIFY_FROM` | `CyberDash <cyberdash@localhost>` | Mittente delle email |
| `DASHBOARD_URL` | `http://127.0.0.1:3000` | Indirizzo della dashboard usato nei link delle email |
 
Se una porta è occupata (su Windows alcune porte sono riservate: `netsh interface ipv4 show excludedportrange protocol=tcp`),
cambia `DASHBOARD_PORT` (o `BACKEND_PORT`) nel tuo `.env`.
 
## Avvio rapido
```bash
cp .env.example .env                 # impostare almeno ADMIN_PASSWORD (12+ caratteri)
docker compose up -d --build
docker compose run --rm ollama-pull  # una sola volta: scarica il modello di OLLAMA_MODEL (circa 6,6 GB)
docker compose ps
```
`ollama`, `backend` e `dashboard` devono risultare `healthy`. Poi:
1. aprire <http://127.0.0.1:3000> ed entrare con `ADMIN_USER` / `ADMIN_PASSWORD`;
2. in **Impostazioni** autorizzare una sottorete: per il laboratorio `172.30.77.0/24` (la rete degli scanner, con `lab-nginx`);
3. la prima scansione parte subito; la Panoramica si riempie in pochi secondi.

## Reti e isolamento (RNF-5)
| Rete | Servizi | Accesso a Internet | Perché |
|---|---|---|---|
| `default` (`SCAN_SUBNET`) | scanner-nmap, scanner-nikto, lab-nginx | sì, tramite NAT | gli scanner devono raggiungere la rete da monitorare |
| `interna` (`internal: true`) | backend, ollama, dashboard | **no** | dati e LLM restano isolati |
| `uscita` | backend (e mailpit, ollama-pull) | sì | feed CVE di NVD e server SMTP delle notifiche |
| `web` | dashboard | sì | serve a pubblicare la porta 3000 (una rete `internal` non può pubblicarne) |

- Gli scanner **non raggiungono** backend né Ollama: comunicano solo tramite file in `./data`, e accettano solo
  bersagli e profili, mai opzioni.
- Ollama non ha accesso a Internet: il modello non può inviare dati all'esterno. I modelli si scaricano con il servizio
  `ollama-pull`, che usa lo stesso volume e poi termina (`docker compose exec ollama ollama pull` qui non funziona).
- L'unica porta pubblicata è quella della dashboard, solo su `127.0.0.1`. Il traffico in uscita del backend è limitato
  al download dei feed CVE (comando manuale) e alle email verso il server SMTP configurato.

**Scansionare la LAN reale.** Dalla rete Docker, Nmap raggiunge la LAN attraverso il NAT. Non c'è rilevamento ARP né
indirizzo MAC, e alcuni host (o firewall) rispondono in modo diverso. Su **Linux** gli scanner possono usare la rete
dell'host:
```bash
docker compose -f docker-compose.yml -f docker-compose.hostnet.yml up -d
```
Su Windows e macOS (Docker Desktop) `network_mode: host` non dà accesso alla LAN reale: lì resta la rete Docker
con il NAT (limite rispetto a RNF-7, da citare nella relazione).

Cambiare modalità di rete cambia anche il punto di osservazione. La prima scansione dopo il passaggio può
quindi segnalare come "nuovi" dei servizi che c'erano già. Ad esempio, in modalità host Nmap raggiunge
il gateway della sottorete (il PC stesso) senza il firewall del bridge e ne vede le porte. Sono incident veri
ma attesi: si chiudono a mano, oppure si toglie la sottorete dalle autorizzazioni prima del passaggio.
 
## 1. Scansione Nmap (a mano)
```bash
mkdir -p data/scans/incoming data/scans/nikto
docker compose run --rm scanner-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
```
A schermo: `80/tcp open http nginx 1.27.x`. Il file è in `data/scans/incoming/test.xml`
(tag utili: `<port>`, `<service product version>`, `<cpe>`, `<finished exit="success">`).
 
## 2. Scansione Nikto (a mano)
```bash
docker compose run --rm scanner-nikto -h lab-nginx -p 80 -Format xml -output /data/scans/nikto/test.xml
```
Dura da pochi secondi a qualche minuto. Il file ha un `<niktoscan>` con vari `<item>` (problemi trovati).

L'XML di Nmap lanciato a mano in `data/scans/incoming/` viene importato dal backend come scansione manuale;
quello di Nikto resta dov'è (il backend importa solo i propri job `nikto-*.xml`).
 
## 3. Backend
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
| `backend/app/diff.py` | Confronto con l'**ultimo stato noto** di ogni host: porte aperte, chiuse, servizi cambiati |
| `backend/app/pipeline.py` | Regole RS-1.3/1.4: nessuna variazione → solo storico; porta web → Nikto; porta non web → CVE diretto |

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
3. per ogni host con servizi nuovi apre un **incident**; per ogni servizio web scrive un job per `scanner-nikto`;
4. `scanner-nikto` esegue il job (`-ssl`/`-nossl` deciso dal TLS rilevato da Nmap) e scrive `nikto-<id>.xml`;
5. il backend salva i rilievi nell'incident e lo correla con il database CVE offline (vedi sotto);
6. calcola punteggio e gravità e fa valutare l'incident all'LLM locale (vedi [Valutazione con l'LLM](#valutazione-con-lllm)).

Ogni file viene scritto con un nome temporaneo e poi rinominato, quindi nessuno legge file a metà.
Se Nikto fallisce o non risponde entro `NIKTO_TIMEOUT_S`, l'incident prosegue senza i suoi rilievi.

**Avanzamento e blocco.** Panoramica e Scansioni mostrano le scansioni in corso e in coda (periodiche, manuali e
Nikto), ognuna con una barra di avanzamento e un pulsante **Blocca** (o **Annulla**, se è in coda).
- La percentuale è una **stima** (`backend/app/progress.py`). Nmap dà l'avanzamento della singola fase, che qui
  diventa una fascia della barra: host 0-20%, porte 20-55%, servizi 55-97%, script 97-99%. Su reti più grandi di una /24
  Nmap lavora a gruppi e la barra può restare ferma a lungo su un valore alto. Nmap scrive l'avanzamento solo se ha
  un terminale, quindi `scan-loop.sh` lo avvia con `script`.
- Il blocco ferma solo la scansione scelta, in circa 3 secondi. I risultati parziali si scartano: importarli farebbe
  risultare spenti gli host non ancora controllati.
- Dopo il blocco di una **periodica** la successiva parte all'orario previsto. Se si blocca **Nikto**, l'incident
  prosegue senza i suoi rilievi.
- Le scansioni lanciate a mano con `docker compose run` non compaiono nell'elenco.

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

## API per la dashboard
Gli endpoint ricalcano le funzioni di `ui/cyberdash/lib/api.ts` e le Server Action di `ui/cyberdash/app/actions.ts`;
il JSON ha gli stessi campi (camelCase) di `ui/cyberdash/lib/types.ts`, verificati da `backend/tests/test_contract.py`.

| Endpoint | Uso nella dashboard | Note |
|---|---|---|
| `GET /settings`, `PUT /settings` | `getSettings()`, `saveSettings()` | Errori 422 campo per campo: `{"errors": {"intervalMin": "..."}}`. Il salvataggio aggiorna subito `scan.json` |
| `GET /hosts` | `getHosts()` | Ultima scansione di ogni host; `warning` = online con incident aperti |
| `PATCH /hosts/{ip}` | ruolo dell'host | `{"role": "File server"}` |
| `GET /snapshots?limit=50`, `GET /snapshots/S-12` | `getSnapshots()` (ultimi 100) | Dal più recente |
| `GET /history?limit=20` | `getHistory()` (ultimi 100) | Snapshot + confronto + stato reale di ogni fase della pipeline + incident |
| `GET /incidents`, `GET /incidents/INC-0001` | `getIncidents()` | Solo incident completi; filtri `status`, `host`; `pending=true` include quelli in analisi |
| `PATCH /incidents/INC-0001` | `updateIncidentStatus()` | `{"status": "in analisi"}` |
| `POST /scans` | `runManualScan()` | `{"target": "192.168.1.20", "profile": "rapida"}` → 202 con l'id del job; IP, CIDR o hostname già noto, solo dentro le sottoreti autorizzate |
| `GET /scans` | `getActiveScans()` | Scansioni in corso e in coda di ogni tipo, con `progress` (stima, `null` se non ancora nota) e `phase` |
| `GET /scans/{id}` | `getScanJob()` | `in coda` → `in corso` → `completata` (con `snapshotId`), `fallita` o `interrotta` |
| `POST /scans/{id}/stop` | `stopScan()` | 202: `interrotta` se era in coda, `in corso` mentre lo scanner la ferma. 404 se sconosciuta, 409 se già terminata |
| `GET /engine` | `getEngineStatus()` | Stato da heartbeat degli scanner, da Ollama e dalle notifiche: il backend non accede al socket Docker |
| `POST /notifications/test` | `sendTestEmail()` | `{"target": "a@x.it"}` (vuoto = destinatario salvato): invia subito un'email di prova. 422 configurazione incompleta, 502 errore SMTP |

La scansione manuale è **asincrona**: Nmap può durare minuti, quindi `POST /scans` restituisce subito l'id del job e
la dashboard chiede lo stato ogni 2 secondi ("in coda", "in corso"); quando lo snapshot è importato aggiorna la pagina
e apre l'host scansionato. Anche `POST /auth/password` (cambio password) è usato dalla pagina Impostazioni.

La dashboard non accede mai al database: i Server Component leggono i dati con `lib/api.ts` e le modifiche passano
dalle Server Action di `app/actions.ts`, sempre con il token della sessione. Il browser non parla direttamente col
backend. Con un database vuoto la Panoramica mostra i passi per iniziare.

**Aggiornamento dei dati.** Scegliere un host o un incident cambia solo l'URL (`?host=`, `?id=`): i dati sono già nella
pagina e il cambio è immediato. A tenerli aggiornati pensa `components/auto-refresh.tsx`, che li rilegge in sottofondo
ogni 60 secondi e quando si torna sulla scheda. A scheda nascosta o con il backend spento non aggiorna nulla.

## Accesso alla dashboard e alle API
Solo gli amministratori autenticati vedono i dati e cambiano le impostazioni (RS-3.1).

**Primo avvio.** Impostare nel `.env` `ADMIN_USER` e `ADMIN_PASSWORD` (almeno 12 caratteri), poi avviare il backend:
se il database non ha ancora utenti, il backend crea l'amministratore e lo scrive nel log
(`amministratore admin creato`). Dopo il primo avvio cambiare `ADMIN_PASSWORD` nel `.env` non ha più effetto:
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
con le API pubblicate dal file di debug (passo 3):
```bash
cd ui/cyberdash && npm install
CYBERDASH_API_URL=http://127.0.0.1:18000 npm run dev    # http://localhost:3000 (fermare prima il container o cambiare porta)
```
Se il backend è spento, il login mostra "Il backend non risponde" e le pagine una schermata d'errore con **Riprova**.

**Gestione utenti** (da riga di comando, dentro il container):
```bash
docker compose exec backend python -m app.auth create-user mario      # chiede la password due volte
docker compose exec backend python -m app.auth set-password admin     # chiude le sessioni aperte di admin
docker compose exec backend python -m app.auth list-users
```

## Database CVE offline
Le vulnerabilità note vengono cercate in un database locale (`data/cve.db`), costruito dai feed pubblici di NVD.
Durante l'analisi non si contatta nessun servizio esterno (RNF-4). Il download dei feed è l'**unico traffico in uscita**
del sistema e non invia nulla sulla rete monitorata.

```bash
docker compose exec backend python -m app.cve.update             # prima volta: tutte le annate dal 2002 (alcuni minuti)
docker compose exec backend python -m app.cve.update --modified  # aggiornamento rapido: modifiche degli ultimi 8 giorni
docker compose exec backend python -m app.cve.update --status    # quante CVE contiene
```
- Si salvano solo le CVE che riguardano **applicazioni** (parte `a` del CPE), con CVSS, descrizione e criteri di versione.
  Esempio misurato: l'annata 2021 contiene 23.501 CVE, ne vengono salvate 16.076 in circa 6 s, per circa 15 MB.
- Ogni feed viene verificato con lo SHA-256 pubblicato da NVD e importato in un'unica transazione (o tutto o niente).
  I feed già importati non vengono riscaricati; una CVE non viene mai sovrascritta da una sua versione più vecchia.
- Senza Internet: `python -m app.cve.update --file nvdcve-2.0-2024.json.gz` (file scaricato altrove e copiato in `data/`).
- Se il database è vuoto, gli incident proseguono senza CVE e il backend lo segnala nei log.

**Come avviene la correlazione** (`backend/app/cve/match.py`): dal CPE che Nmap associa al servizio
(es. `cpe:/a:igor_sysoev:nginx:1.19.10`) si cercano i criteri NVD dello stesso prodotto e si confronta la versione
(esatta o in un intervallo, con un confronto che gestisce `8.2p1`, `1.0.2k`, `3.0.0-rc1`). Alcuni vendor hanno nomi
diversi in Nmap e in NVD (nginx: `igor_sysoev` → `f5`): sono elencati in `VENDOR_ALIASES`.
Verificato sul laboratorio: un host con `nginx:1.19-alpine` riceve CVE-2021-23017 (7.7) e CVE-2021-3618 (7.4).

**Limiti** (da tenere presenti nella lettura dei risultati):
- senza CPE con versione (servizio non riconosciuto da Nmap) non si può correlare;
- le distribuzioni Linux correggono le vulnerabilità senza cambiare versione (es. OpenSSH di Ubuntu): possibili falsi positivi;
- delle configurazioni NVD "applicazione su un certo sistema operativo" si considera solo l'applicazione;
- per un singolo servizio si conservano al massimo le 50 CVE più gravi.

## Valutazione con l'LLM
Ogni incident passa per queste fasi: `nikto` → `cve` → `llm` → `completo`.

**Punteggio e gravità li calcola il backend** (`backend/app/scoring.py`), non l'LLM, che potrebbe inventare numeri:
- esposizione: 10 punti per il servizio nuovo + 5 per ogni rilievo Nikto, fino a 45 (al massimo "media");
- CVE: CVSS più alto × 10, + 2 per ogni altra CVE con CVSS ≥ 7 (fino a +10);
- punteggio = il maggiore dei due (massimo 100). Gravità: ≥ 90 critica, ≥ 70 alta, ≥ 40 media, altrimenti bassa.

**L'LLM spiega e consiglia** (`backend/app/llm.py`). Riceve un pacchetto già filtrato, non i log grezzi:
servizi cambiati, rilievi Nikto, fino a 10 CVE con la versione che le corregge, il punteggio e il suo motivo.
La risposta è vincolata a uno schema JSON (parametro `format` di Ollama): descrizione del rischio e 2-3 mitigazioni.
Viene scartata se non rispetta lo schema o se cita CVE che non sono nei dati; in quel caso si riprova.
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

## 4. Modulo IA (Ollama)
Scarica il modello (una sola volta, circa 6,6 GB; resta nel volume Docker `ollama-data`). Il container `ollama` non ha
accesso a Internet, quindi il download lo fa il servizio `ollama-pull`, che usa lo stesso volume:
```bash
docker compose run --rm ollama-pull               # il modello di OLLAMA_MODEL
docker compose run --rm ollama-pull qwen3:8b      # un altro modello
```
Controlla che il backend raggiunga Ollama e prova l'endpoint:
```bash
docker compose exec backend python -c "import httpx; print(httpx.get('http://ollama:11434').text)"   # "Ollama is running"
curl -H "$AUTH" localhost:18000/ai/test     # con docker-compose.debug.yml; $AUTH: vedi il passo 3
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
 
## Pulizia
```bash
docker compose down        # ferma e rimuove i container (i modelli restano)
docker compose down -v     # ATTENZIONE: cancella anche i volumi, modelli compresi
```
 
## Note
- **GPU**: di default Ollama gira su CPU. L'uso della GPU NVIDIA richiede il NVIDIA Container Toolkit e una configurazione dedicata,
  da tenere in un file compose separato (non nel principale, altrimenti il container non parte su macchine senza NVIDIA).
- **Rete**: vedi [Reti e isolamento](#reti-e-isolamento-rnf-5). Ollama e il backend non pubblicano porte; il backend
  raggiunge Ollama per nome (`http://ollama:11434`) sulla rete `interna`.
- **Nikto**: il pacchetto Alpine si chiama `nikto.pl`, ed è stato necessario correggere il percorso del DTD in `/etc/nikto.conf`
  (già fatto nel Dockerfile). L'XML di Nikto 2.1.6 non contiene codici CVE: per il matching si usa il CPE di Nmap.
 
## Problemi comuni
 
| Sintomo | Causa / soluzione |
|---|---|
| Modifico un Dockerfile e non cambia nulla | Ricostruire: `docker compose build <servizio>` |
| Nmap: `could not locate nse_main.lua` | Manca il pacchetto `nmap-scripts` nel Dockerfile |
| Nikto: `executable file not found` | L'ENTRYPOINT deve essere `nikto.pl` |
| Nikto: `ERROR: reading DTD` | Immagine senza la correzione del percorso DTD: ricostruire `scanner-nikto` |
| `ports are not available ... forbidden by its access permissions` (Windows) | Porta riservata da Windows: cambiare `DASHBOARD_PORT` (o `BACKEND_PORT`) |
| `address already in use` sulla porta 3000 | Un'altra applicazione (es. `npm run dev`) usa la porta: fermarla o impostare `DASHBOARD_PORT` |
| `Pool overlaps with other one on this address space` | La sottorete degli scanner coincide con un'altra rete: cambiare `SCAN_SUBNET` nel `.env` |
| `ollama pull` dentro il container `ollama`: errore di rete | Voluto: Ollama non ha accesso a Internet. Usare `docker compose run --rm ollama-pull <modello>` |
| `curl localhost:18000` non risponde | Le API non sono più pubblicate: aggiungere `-f docker-compose.debug.yml` (passo 3) |
| `/scans` risponde liste vuote | Gli XML non sono nel volume: rigenerarli con i passi 1 e 2 (non sono su git) |
| `scanner-nmap` scrive "nessuna sottorete autorizzata" | Default sicuro: autorizzare una sottorete (vedi sopra) |
| Un job finisce in `data/jobs/*/failed/` | Bersaglio o profilo non validi, oppure scansione fallita: vedi `data/status/*-last-error.log` |
| Log del backend: "database CVE vuoto" | Importare i feed: `docker compose exec backend python -m app.cve.update` |
| Backend: `no such column` o `no such table` dopo un aggiornamento | Le colonne nuove si aggiungono da sole al riavvio del backend; se nel log c'è "colonna ... non aggiunta", cancellare `data/cyberdash.db*` (si perde lo storico) |
| Notifica "Server SMTP non configurato" | `SMTP_HOST` vuoto nel `.env`: impostarlo e riavviare il backend (`docker compose up -d backend`) |
| Notifica "non raggiungibile" | Nome o porta del server SMTP errati, oppure server spento; con Mailpit: `docker compose --profile test up -d mailpit` |
| `docker kill scanner-nmap` e il container resta fermo | Comportamento di Docker: `kill` e `stop` contano come arresto manuale e `unless-stopped` non riavvia. Il riavvio automatico scatta quando il processo termina da solo o va in crash (per simularlo: vedi `e2e/README.md`). Una scansione interrotta riparte da sola al riavvio dello scanner |
| Notifica "Credenziali SMTP rifiutate" | `SMTP_USER`/`SMTP_PASSWORD` errati; con Gmail e simili serve una password per le app |
| Notifica "Non inviata: l'incident ha più di 24 h" | L'incident era in attesa di configurazione da troppo tempo: per gli avvisi vecchi fa fede la dashboard |
| Login: "Nome utente o password errati" al primo avvio | Utente non creato: nel log del backend cercare `nessun utente` o `amministratore non creato` (password sotto i 12 caratteri). Correggere il `.env` e riavviare, oppure `python -m app.auth create-user` |
| Login: "Troppi tentativi falliti" | Blocco dopo 5 errori: attendere 15 minuti o riavviare il backend (il contatore è in memoria) |
| Login: "Il backend non risponde" | Backend spento o `CYBERDASH_API_URL` sbagliato nella dashboard |
| Backend non parte: `AUTH_SECRET deve avere almeno 32 caratteri` | Generarne una con `openssl rand -base64 48` o lasciarla vuota |
| Dashboard: "Dati non disponibili" | Backend spento o `CYBERDASH_API_URL` sbagliato: `docker compose ps`, poi **Riprova** |
| Barra delle scansioni sempre senza percentuale | Immagini degli scanner precedenti a questa funzione: `docker compose up -d --build scanner-nmap scanner-nikto` |
| Scansione manuale ferma su "in coda" | `scanner-nmap` non è in esecuzione o sta facendo una scansione lunga: `docker compose logs scanner-nmap` |
| Le API rispondono `401 Accesso richiesto` | Manca l'header `Authorization: Bearer <token>` (vedi il passo 3) |
| `401 Sessione scaduta` / `non più valida` | Token scaduto o password cambiata: rifare il login |
| `/ai/test`: errore 404 da Ollama | Modello non scaricato o nome diverso: `docker compose exec ollama ollama list` e `docker compose run --rm ollama-pull` |
| `/ai/test`: `ReadTimeout` | Modello lento o in caricamento: attendere e riprovare |
| File in `data/` di proprietà root (Linux) | `sudo chown -R $USER data` |
| Avviso `buildx plugin not found` | Solo un avviso, si può ignorare |
 
Su Windows (PowerShell) usare `curl.exe` al posto di `curl` e `mkdir -Force data\scans\incoming, data\scans\nikto`.
 
