# CyberDash
 
Sistema containerizzato (Docker Compose) per rilevare variazioni nella rete e analizzarne le vulnerabilità:
Nmap scansiona periodicamente, Nikto approfondisce i servizi web variati, un LLM locale (Ollama) spiega i risultati.
 
> **Stato attuale: prototipo.** Funzionano i container di scansione (Nmap, Nikto), il backend Python (FastAPI)
> e il modulo IA (Ollama) con un endpoint di prova. Parsing, diff, incident e dashboard sono ancora da realizzare.
 
> Usare solo su reti e bersagli propri o per cui si ha l'autorizzazione.
 
## Servizi
 
| Servizio | Immagine | Ruolo |
|---|---|---|
| `lab-nginx` | `nginx:1.27-alpine` | Bersaglio di laboratorio per i test |
| `scanner-nmap` | build da `scanner-nmap/` | Scansione `nmap -sV`, output XML (one-shot) |
| `scanner-nikto` | build da `scanner-nikto/` | Scansione Nikto, output XML (one-shot) |
| `backend` | build da `backend/` | API FastAPI, orchestratore (porta esposta solo in locale, per i test) |
| `ollama` | `ollama/ollama` | LLM locale, raggiungibile solo dalla rete interna Docker |
 
Gli scanner usano il profilo `tools`: non partono con `docker compose up`, si lanciano a mano con `docker compose run`.
Gli XML finiscono nel volume condiviso `./data` (non versionato).
 
```
data/scans/incoming/   XML di Nmap
data/scans/nikto/      XML di Nikto
```
 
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
| `BACKEND_PORT` | `18000` | Porta del backend **sul tuo PC** (dentro il container è sempre 8000) |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Modello usato dal backend |
 
Se la porta è occupata (su Windows alcune porte sono riservate: `netsh interface ipv4 show excludedportrange protocol=tcp`),
cambia `BACKEND_PORT` nel tuo `.env`.
 
## Avvio rapido
```bash
docker compose up -d --build
docker compose ps
```
`ollama` deve risultare `healthy` e `backend` `Up`. Il modello **non viene scaricato in automatico** (vedi sotto).
 
## 1. Scansione Nmap
```bash
mkdir -p data/scans/incoming data/scans/nikto
docker compose run --rm scanner-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
```
A schermo: `80/tcp open http nginx 1.27.x`. Il file è in `data/scans/incoming/test.xml`
(tag utili: `<port>`, `<service product version>`, `<cpe>`, `<finished exit="success">`).
 
## 2. Scansione Nikto
```bash
docker compose run --rm scanner-nikto -h lab-nginx -p 80 -Format xml -output /data/scans/nikto/test.xml
```
Dura da pochi secondi a qualche minuto. Il file ha un `<niktoscan>` con vari `<item>` (problemi trovati).
 
## 3. Backend
```bash
curl localhost:18000/health     # {"status":"ok"}
curl localhost:18000/scans      # elenco degli XML presenti nel volume
```
Documentazione interattiva: <http://localhost:18000/docs>.
 
## Database e test del backend
Il backend salva snapshot, incident e impostazioni in **SQLite**, nel file `data/cyberdash.db` (volume condiviso, non versionato).
Le tabelle vengono create al primo avvio del backend. Le impostazioni partono **senza sottoreti autorizzate**:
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

### Dalla scansione alle decisioni
| File | Ruolo |
|---|---|
| `backend/app/parsers/nmap.py` | XML di Nmap → host e porte aperte (con CPE e TLS). Rifiuta file troncati o sospetti |
| `backend/app/parsers/nikto.py` | XML di Nikto → rilievi (scarta i segnaposto difettosi di Nikto 2.1.6) |
| `backend/app/snapshots.py` | Salva la scansione come snapshot; gli host noti assenti dall'XML diventano **offline** (Nmap non riporta gli host spenti) |
| `backend/app/diff.py` | Confronto con l'ultima scansione di ogni host: porte aperte, chiuse, servizi cambiati |
| `backend/app/pipeline.py` | Regole RS-1.3/1.4: nessuna variazione → solo storico; porta web → Nikto; porta non web → CVE diretto |

Le fixture in `backend/tests/fixtures/` sono scansioni reali di un laboratorio Docker (istruzioni nel README della cartella).
Nikto va lanciato sempre con `-ssl` o `-nossl`: senza, può scambiare una porta HTTP per HTTPS e dare falsi positivi.

## 4. Modulo IA (Ollama)
Scarica il modello (una sola volta, circa 6,6 GB; resta nel volume Docker `ollama-data`):
```bash
docker compose exec ollama ollama pull qwen3.5:9b
```
Controlla che il backend raggiunga Ollama e prova l'endpoint:
```bash
docker compose exec backend python -c "import httpx; print(httpx.get('http://ollama:11434').text)"   # "Ollama is running"
curl localhost:18000/ai/test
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
- **Rete**: Ollama non pubblica porte. Il backend lo raggiunge per nome (`http://ollama:11434`) sulla rete interna del compose.
  La porta pubblicata del backend serve solo per i test e va tolta nella versione finale.
- **Nikto**: il pacchetto Alpine si chiama `nikto.pl`, ed è stato necessario correggere il percorso del DTD in `/etc/nikto.conf`
  (già fatto nel Dockerfile). L'XML di Nikto 2.1.6 non contiene codici CVE: per il matching si usa il CPE di Nmap.
 
## Problemi comuni
 
| Sintomo | Causa / soluzione |
|---|---|
| Modifico un Dockerfile e non cambia nulla | Ricostruire: `docker compose build <servizio>` |
| Nmap: `could not locate nse_main.lua` | Manca il pacchetto `nmap-scripts` nel Dockerfile |
| Nikto: `executable file not found` | L'ENTRYPOINT deve essere `nikto.pl` |
| Nikto: `ERROR: reading DTD` | Immagine senza la correzione del percorso DTD: ricostruire `scanner-nikto` |
| `ports are not available ... forbidden by its access permissions` (Windows) | Porta riservata da Windows: cambiare `BACKEND_PORT` |
| `/scans` risponde liste vuote | Gli XML non sono nel volume: rigenerarli con i passi 1 e 2 (non sono su git) |
| `/ai/test`: errore 404 da Ollama | Modello non scaricato o nome diverso: `ollama list` e `ollama pull` |
| `/ai/test`: `ReadTimeout` | Modello lento o in caricamento: attendere e riprovare |
| File in `data/` di proprietà root (Linux) | `sudo chown -R $USER data` |
| Avviso `buildx plugin not found` | Solo un avviso, si può ignorare |
 
Su Windows (PowerShell) usare `curl.exe` al posto di `curl` e `mkdir -Force data\scans\incoming, data\scans\nikto`.
 
