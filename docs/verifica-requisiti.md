# Verifica dei requisiti (Fase 12)

Prove eseguite l'11/12/2026 sullo stack completo in Docker Compose (v5.8.1), dal ramo `feat/e2e`.

**Macchina:** Intel Core i7-10750H (6 core, 12 thread), 15 GB di RAM, Linux. C'è anche una NVIDIA RTX 3060
da 6 GB, che la configurazione predefinita non usa: le prove sono fatte **solo con la CPU**, salvo dove indicato.

**Modello LLM:** `qwen3:0.6b`; vedi RNF-1 per il modello di default.

Risultati grezzi: [risultati-e2e-2026-12-11.json](risultati-e2e-2026-12-11.json). Per ripetere le prove:
[e2e/README.md](../e2e/README.md).

## Aggiornamento del 31/12/2026
Prova ripetuta sulla versione finale (`cc06869`): stessa macchina, `qwen3:0.6b` solo su CPU, dati puliti. **35/35 controlli in 301 s**,
risultati grezzi in [risultati-e2e-2026-12-31.json](risultati-e2e-2026-12-31.json).

| Misura | Risultato del 31/12 |
|---|---|
| RNF-1, `qwen3:0.6b` | 18,5 s e 19,9 s; 32,8 s per l'incident più pesante della prima scansione (limite 60 s) |
| RNF-2, risposta del server | vista principale: mediana 77 ms, p95 117 ms; altre pagine: p95 ≤ 195 ms (limite 2 s) |
| RNF-6 | processi di nuovo attivi in 0,2-1,1 s; backend e dashboard utilizzabili dopo 1,8 s e 1,2 s |
| Test del backend | 340 superati |

**Modello di default, `qwen3.5:9b`.** Misurato lo stesso giorno in una prova separata, con la GPU resa disponibile al container
di Ollama (non è la configurazione predefinita): 59% del modello su GPU, 41% su CPU, circa 8 token/s.

| Prova | Inferenza |
|---|---|
| Tre incident, modello già in memoria | 33,5 s, 35,5 s e 38,7 s |
| nginx 1.19.10 (6 CVE, 4 rilievi Nikto), rivalutato tre volte con il PC scarico | 38,3 s, 41,5 s e 39,0 s |
| Stesso incident, con un'altra operazione pesante in corso sul PC | 65,7 s, oltre il limite |
| Prima richiesta, con il caricamento del modello | nessuna risposta entro 180 s; riuscita al secondo tentativo |

Solo su CPU il modello di default resta da misurare. In questa prova lo scenario, senza gli arresti anomali, ha superato 28 controlli
su 29: quello fallito è la misura da 65,7 s.

## Aggiornamento del 27/12/2026
Prova ripetuta dal commit `92f613a`, dopo l'aggiunta della barra di progresso e del blocco delle scansioni: stessa
macchina, stesso modello `qwen3:0.6b`, dati puliti. **35/35 controlli in 250 s**, risultati grezzi in
[risultati-e2e-2026-12-27.json](risultati-e2e-2026-12-27.json). Le sezioni seguenti riportano le misure dell'11/12.

| Misura | Risultato del 27/12 |
|---|---|
| Barra di progresso (RS-3.2, controllo nuovo) | avanzamento disponibile durante la scansione |
| Blocco di una scansione (RS-3.2, controllo nuovo) | interrotta in 2,6 s, nessuno snapshot parziale |
| RNF-1, `qwen3:0.6b` | 17,3 s e 26,8 s (limite 60 s) |
| RNF-2, risposta del server | vista principale: mediana 79 ms, p95 113 ms; altre pagine: p95 ≤ 111 ms (limite 2 s) |
| RNF-6 | processi di nuovo attivi in 0,1-0,8 s; backend e dashboard utilizzabili dopo 1,7 s e 1,1 s |
| Test del backend | 255 superati |

## Come si è verificato
| Livello | Strumento | Esito |
|---|---|---|
| Unità e integrazione (backend) | `pytest`, 216 test (parser, confronto, pipeline, CVE, LLM, API, accesso, notifiche, conservazione) | tutti superati |
| Interfaccia | `tsc`, `eslint`, `next build`; test di contratto tra API e tipi della dashboard | superati |
| End-to-end | `e2e/scenario.py` sullo stack vero: 33 controlli in circa 3 minuti (ultima esecuzione: 199 s) | **33/33** in tutte le esecuzioni finali |
| Browser | Chromium headless via DevTools Protocol: tempi di caricamento e percorso fino alle mitigazioni | vedi RNF-2 e RNF-3 |

## Scenario end-to-end
1. **Baseline:** scansione della sottorete del laboratorio (`172.30.77.0/24`).
2. **Servizi nuovi:** compaiono nginx 1.19.10 (web) e PostgreSQL 12 (non web).
3. **Seconda scansione:** si sono aperti due incident (numeri dell'ultima esecuzione).
   - **INC-0001**, nginx, porta 80:
     - Nikto: 4 rilievi;
     - CVE-2021-23017 e CVE-2021-3618;
     - gravità alta, email inviata.
   - **INC-0002**, PostgreSQL, porta 5432:
     - Nikto non eseguito;
     - 8 CVE;
     - gravità critica, email inviata.
4. **Scansione senza variazioni:** Nikto, CVE, LLM e notifica saltati; nessun incident.
5. **Misure:** tempi, isolamento, crash e conservazione (sotto).

## Requisiti funzionali
| Requisito | Verifica | Risultato |
|---|---|---|
| RS-1.1 Scansione periodica | Snapshot `periodica-servizi-*` creati da `scanner-nmap` secondo le impostazioni (S-2, S-13, S-15 nella prova) | ✅ |
| RS-1.2 Snapshot e confronto | Seconda scansione salvata e confrontata: 2 host variati | ✅ |
| RS-1.3 Niente analisi senza variazioni | Terza scansione: "Nessuna variazione", fasi Nikto/CVE/LLM/Notifica saltate, nessun job Nikto | ✅ |
| RS-1.4 Nikto solo sui servizi web | Nikto su nginx (4 rilievi), non su PostgreSQL | ✅ |
| RS-2.1 Estrazione di versioni, percorsi e codici da Nmap e Nikto | Versioni, CPE e rilievi di Nikto negli incident INC-0001 (porta 80) e INC-0002 (porta 5432) | ✅ |
| RS-2.2 Correlazione CVE | Database NVD offline (17.530 CVE): CVE-2021-23017 su nginx 1.19.10 | ✅ |
| RS-2.3 Pacchetto incident all'LLM via Ollama | Entrambi gli incident valutati da `qwen3:0.6b` | ✅ |
| RS-2.4 Report con rischio, criticità e mitigazioni | 2 mitigazioni per incident, criticità calcolata dal backend | ✅ |
| RS-3.1 Accesso autenticato | Dashboard senza sessione → `/login`; API senza token → 401 | ✅ |
| RS-3.2 Dashboard | Tutte le pagine con i dati reali (vedi RNF-2) | ✅ |
| RS-3.3 Notifica sopra soglia | Soglia "alta": email per INC-0001 (alta) e INC-0002 (critica) ricevute in Mailpit | ✅ |

## Requisiti non funzionali
### RNF-1: elaborazione di un incident entro 60 s, su hardware consumer con almeno 16 GB di RAM
| Incident | Modello | Inferenza |
|---|---|---|
| INC-0001 (nginx, 4 rilievi Nikto, 2 CVE) | `qwen3:0.6b` | 10,6 s |
| INC-0002 (PostgreSQL, 8 CVE) | `qwen3:0.6b` | 19,0 s |
| Tutte le esecuzioni (Fasi 10 e 12) | `qwen3:0.6b` | 5,6–19,0 s |

**Da completare: misura con `qwen3.5:9b`, il modello di default, solo su CPU** (con la GPU vedi l'aggiornamento del 31/12). Su questa macchina non l'abbiamo misurato: servono circa
7 GB di RAM libera e ne erano disponibili circa 6. Comando:
```bash
docker compose run --rm ollama-pull qwen3.5:9b
# Impostazioni → modello qwen3.5:9b, poi:
python3 e2e/scenario.py --skip-crash --llm-timeout 1800
```
Se su CPU supera i 60 s, nella relazione vanno riportati i valori misurati e indicato il modello piccolo come alternativa.

### RNF-2: vista principale entro 2 s nel 95% delle richieste
| Pagina | Server: richieste | Server: mediana / p95 | Browser: aperture | Browser: mediana / p95 | Browser: prima apertura |
|---|---|---|---|---|---|
| `/` Panoramica (vista principale) | 100 | 60 / **84 ms** | 100 | 374 / **391 ms** | 578 ms |
| `/incident` | 20 | 56 / 67 ms | 20 | 387 / 397 ms | 358 ms |
| `/scansioni` | 20 | 48 / 77 ms | 20 | 376 / 388 ms | 360 ms |
| `/storico` | 20 | 55 / 63 ms | 20 | 363 / 377 ms | 343 ms |
| `/impostazioni` | 20 | 40 / 61 ms | 20 | 351 / 380 ms | 368 ms |

- **Server:** risposta completa, con i dati del backend già nell'HTML.
- **Browser:** da quando si apre la pagina a quando i dati sono visibili, cioè quando il riquadro "Caricamento…" è
  sparito. Misurato con Chromium tramite il DevTools Protocol.

### RNF-3: un amministratore al primo utilizzo trova un incident e le mitigazioni entro 1 minuto, senza manuali
- **Verifica automatica:** dalla Panoramica, un solo clic porta all'incident aperto più grave (INC-0002), la cui pagina
  mostra le mitigazioni dell'LLM (sezione "Cosa fare"). Nel browser servono 359 ms dal clic alla sezione visibile.
- **Prova con persone, da fare (5 minuti a persona):**
  1. Coinvolgere 3–5 persone che non hanno mai visto CyberDash (non del gruppo).
  2. Partire dalla Panoramica, già autenticati, con almeno 3 incident di gravità diverse (basta lo scenario e2e
     con `--keep-lab`).
  3. Consegna, letta ad alta voce: "Trova il problema di sicurezza più grave e dimmi cosa bisogna fare per risolverlo".
  4. Misurare con un cronometro, dalla fine della consegna a quando la persona legge una mitigazione. Senza aiuti.
  5. Annotare tempo, numero di clic ed eventuali esitazioni.
  6. Superato se tutte le persone ci riescono entro 60 s. Riportare nella relazione tempi e mediana.

### RNF-4: nessun dato verso servizi esterni
- Ollama è solo sulla rete `interna` (`internal: true`): `registry.ollama.ai` non si risolve. L'analisi resta in locale.
- L'unico traffico in uscita è del backend (download dei dati di NVD e Debian, senza dati della rete) e di `ollama-download`/`ollama-pull` (download
  dei modelli: ricevono solo il nome del modello).

### RNF-5: rete interna isolata; scanner con accesso solo alle sottoreti target
- Dagli scanner, `backend` non si risolve per nome; le porte 8000 e 11434 di backend e Ollama risultano *filtered*
  anche per IP (3 indirizzi provati).
- La dashboard è pubblicata solo su `127.0.0.1`. Le API restano chiuse, salvo con `docker-compose.debug.yml`.
- **Verificato solo in parte:** il limite "accesso degli scanner solo alle sottoreti target" è garantito a livello
  applicativo (bersagli validati, opzioni fisse), non dalla rete. Una restrizione di rete richiederebbe regole
  firewall sull'host (catena `DOCKER-USER`), non portabili su Docker Desktop. È citato nei limiti della relazione.

### RNF-6: ripresa automatica
Crash simulato con `SIGKILL` al processo principale, come quello dell'OOM killer. I tempi vengono da quelli registrati
da Docker (`FinishedAt` → `StartedAt`).
| Servizio | Processo di nuovo attivo | Servizio di nuovo utilizzabile |
|---|---|---|
| scanner-nmap | 0,1–0,2 s | — |
| scanner-nikto | 0,1–0,2 s | — |
| backend | 0,2 s | 1,1–1,2 s (`/health` risponde) |
| dashboard | 0,2 s | 0,8–1,0 s (`/login` risponde) |

- **Storico conservato:** lo stesso numero di snapshot prima e dopo il riavvio del backend (volume `./data`).
- **Scansione interrotta:** una scansione manuale interrotta da un crash di `scanner-nmap` riparte da sola e si
  completa. Prima della Fase 12 restava "in corso" per sempre (vedi sotto).

### RNF-10: conservazione massima 90 giorni
- Un valore oltre 90 viene rifiutato (HTTP 422).
- La pulizia automatica è attiva; nella Fase 11 è stata verificata con dati di 120 giorni (vedi `backend/app/retention.py`).

### RNF-8, RNF-9: un container per componente, distribuzione con Docker Compose
Cinque componenti in container indipendenti (Nmap, Nikto, backend, Ollama, dashboard), più un container di servizio che
scarica i modelli (`ollama-download`) e Mailpit solo per le prove; tutto in `docker-compose.yml`, avviato con un solo `docker compose up`.

### Da verificare a parte
- **RNF-7 (Linux e Windows senza modifiche):** avviare lo stack con Docker Desktop su Windows e lanciare
  `py e2e\scenario.py`. Lo script usa solo la libreria standard. Limite già noto: su Docker Desktop la modalità
  `hostnet` non vede la LAN reale.

## Problemi trovati dalle prove e corretti
| Problema | Causa | Correzione |
|---|---|---|
| Una scansione interrotta da un riavvio dello scanner restava "in corso" per sempre; per Nikto l'incident aspettava 30 min | Il job rinominato `.running` non veniva più ripreso | All'avvio gli scanner rimettono in coda i job `.running` e cancellano gli output temporanei (`scan-loop.sh`) |
| `docker stop` degli scanner impiegava 10 s | Lo script, PID 1, ignorava SIGTERM | `trap` su TERM/INT; comandi lunghi in background con `wait`. Ora l'arresto è immediato |
| Falsi incident "servizio modificato" (`80/tcpwrapped`) | Durante l'arresto di un container, o con un servizio sovraccarico, Nmap non riconosce il servizio | Una rilevazione non riconosciuta non è una variazione; il confronto usa l'ultima rilevazione riconosciuta della porta. Aggiornamenti veri e prime identificazioni restano rilevati (`tests/test_unidentified.py`) |
| redis non rilevato nello scenario | La porta 6379 non è tra le 1000 controllate di default da Nmap | Lo scenario usa PostgreSQL (5432). Limite da citare nella relazione: servizi su porte non comuni richiedono il profilo "completa" (`-p-`) |
