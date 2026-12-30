# Prova end-to-end e misure dei requisiti

`scenario.py` mette alla prova tutta la pipeline sullo stack vero e misura i requisiti non funzionali.
Usa solo la libreria standard di Python (3.10 o successivo), quindi funziona su Linux, macOS e Windows
senza installare nulla.

## Cosa fa
1. **Baseline:** scansione manuale della sottorete del laboratorio (`SCAN_SUBNET`). Se il database è vuoto è la prima scansione:
   analizza tutte le porte aperte, e lo script aspetta la fine di quelle analisi.
2. **Servizi nuovi:** accende `lab-web-vecchio` (nginx 1.19.10, web) e `lab-db` (PostgreSQL 12, non web), profilo
   `e2e` del compose.
3. **Seconda scansione:** si aspetta un incident per host. Nikto deve partire solo per nginx, devono comparire le CVE
   (CVE-2021-23017), poi il report dell'LLM ed eventualmente l'email in Mailpit.
4. **Terza scansione, senza variazioni:** non deve partire nulla (RS-1.3).
5. **Misure:**
   - tempo delle pagine della dashboard (RNF-2);
   - isolamento delle reti (RNF-4, RNF-5);
   - crash e riavvio di ogni container, con conservazione dello storico e ripresa di una scansione interrotta (RNF-6);
   - avanzamento e blocco di una scansione in corso, senza snapshot parziali;
   - conservazione dei dati (RNF-10).

Alla fine lo script ripristina le impostazioni di prima e spegne i servizi di prova. Il risultato è una riga
OK/FAIL per controllo, e con `--json` anche un file da allegare alla relazione.

## Come si lancia
Nel `.env` servono `ADMIN_USER` e `ADMIN_PASSWORD`, e per le email `SMTP_HOST=mailpit` e `SMTP_PORT=1025`.
```bash
docker compose -f docker-compose.yml -f docker-compose.debug.yml --profile test up -d --build
docker compose run --rm ollama-pull                       # modello di OLLAMA_MODEL, una volta
docker compose exec backend python -m app.cve.update      # feed NVD, una volta (lo script importa almeno il 2021)
python3 e2e/scenario.py --json e2e/risultati.json         # su Windows: py e2e\scenario.py ...
```
Opzioni:
- `--skip-crash` salta la simulazione dei crash;
- `--keep-lab` lascia accesi i servizi di prova;
- `--llm-timeout 1800` aspetta di più gli incident, utile su CPU lente con modelli grandi.

Con un Compose diverso da `docker compose` (ad esempio `docker-compose`), indicarlo nella variabile
`COMPOSE="docker-compose"`.

## Note
- **Durata:** circa 5 minuti con `qwen3:0.6b`. Con `qwen3.5:9b` su CPU dipende quasi tutto dal tempo dell'LLM (RNF-1).
- **Dati della prova:** lo script scrive nel database vero (snapshot e incident della prova). Su un'installazione in uso
  conviene lanciarlo su una copia del progetto, con un altro nome (`docker compose -p cyberdash-test ...`).
- **Crash simulati:** il crash è un `SIGKILL` al processo principale, come quello dell'OOM killer, mandato da un
  container `alpine:3` con `--pid=host`. Non si usa `docker kill` perché per Docker è un arresto manuale, dopo il quale
  `unless-stopped` non riavvia il container.
- **RNF-3:** una persona esterna deve trovare un incident e le sue mitigazioni entro 1 minuto. Va misurato con
  persone vere: il protocollo è in [docs/verifica-requisiti.md](../docs/verifica-requisiti.md).
