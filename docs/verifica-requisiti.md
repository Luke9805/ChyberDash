# Verifica dei requisiti (Fase 12)

Prove eseguite l'11/12/2026 sullo stack completo in Docker Compose (v5.8.1), dal ramo `feat/e2e`.

**Macchina:** Intel Core i7-10750H (6 core, 12 thread), 15 GB di RAM, Linux, **solo CPU** (nessuna GPU).

**Modello LLM:** `qwen3:0.6b`; vedi RNF-1 per il modello di default.

Risultati grezzi: [risultati-e2e-2026-12-11.json](risultati-e2e-2026-12-11.json). Per ripetere le prove:
[e2e/README.md](../e2e/README.md).

## Come si è verificato
| Livello | Strumento | Esito |
|---|---|---|
| Unità e integrazione (backend) | `pytest`, 216 test (parser, confronto, pipeline, CVE, LLM, API, accesso, notifiche, conservazione) | tutti superati |
| Interfaccia | `tsc`, `eslint`, `next build`; test di contratto tra API e tipi della dashboard | superati |
| End-to-end | `e2e/scenario.py` sullo stack vero: 33 controlli in 161 s | **33/33** |
| Browser | Chromium headless via DevTools Protocol: tempi di caricamento e percorso fino alle mitigazioni | vedi RNF-2 e RNF-3 |

## Scenario end-to-end
1. **Baseline:** scansione della sottorete del laboratorio (`172.30.77.0/24`).
2. **Servizi nuovi:** compaiono nginx 1.19.10 (web) e PostgreSQL 12 (non web).
3. **Seconda scansione (S-11):** si sono aperti due incident.
   - **INC-0006**, nginx, porta 80:
     - Nikto: 4 rilievi;
     - CVE-2021-23017 e CVE-2021-3618;
     - gravità alta, email inviata.
   - **INC-0007**, PostgreSQL, porta 5432:
     - Nikto non eseguito;
     - 8 CVE;
     - gravità critica, email inviata.
4. **Scansione senza variazioni (S-12):** Nikto, CVE, LLM e notifica saltati; nessun incident.
5. **Misure:** tempi, isolamento, crash e conservazione (sotto).

## Requisiti funzionali
| Requisito | Verifica | Risultato |
|---|---|---|
| RS-1.1 Scansione periodica | Snapshot `periodica-servizi-*` creati da `scanner-nmap` secondo le impostazioni (S-2, S-13, S-15 nella prova) | ✅ |
| RS-1.2 Snapshot e confronto | S-11 salvato e confrontato: 2 host variati | ✅ |
| RS-1.3 Niente analisi senza variazioni | S-12: "Nessuna variazione", fasi Nikto/CVE/LLM/Notifica saltate, nessun job Nikto | ✅ |
| RS-1.4 Nikto solo sui servizi web | Nikto su nginx (4 rilievi), non su PostgreSQL | ✅ |
| RS-2.1 Incident per host variato | INC-0006 (porta 80), INC-0007 (porta 5432) | ✅ |
| RS-2.2 Correlazione CVE | Database NVD offline (17.530 CVE): CVE-2021-23017 su nginx 1.19.10 | ✅ |
| RS-2.3, RS-2.4 Valutazione LLM locale | Report con rischio e mitigazioni da `qwen3:0.6b` via Ollama, per entrambi gli incident | ✅ |
| RS-3.1 Accesso autenticato | Dashboard senza sessione → `/login`; API senza token → 401 | ✅ |
| RS-3.2 Dashboard | Tutte le pagine con i dati reali (vedi RNF-2) | ✅ |
| RS-3.3 Notifica sopra soglia | Soglia "alta": email per INC-0006 (alta) e INC-0007 (critica) ricevute in Mailpit | ✅ |

## Requisiti non funzionali
### RNF-1: valutazione dell'LLM entro 60 s
| Incident | Modello | Inferenza |
|---|---|---|
| INC-0006 (nginx, 4 rilievi Nikto, 2 CVE) | `qwen3:0.6b` | 5,6 s |
| INC-0007 (PostgreSQL, 8 CVE) | `qwen3:0.6b` | 9,6 s |
| Prove precedenti (Fase 10 e prima esecuzione) | `qwen3:0.6b` | 10,0–18,1 s |

**Da completare: misura con `qwen3.5:9b`, il modello di default.** Su questa macchina non l'abbiamo misurato: servono circa
7 GB di RAM libera e ne erano disponibili circa 6. Comando:
```bash
docker compose run --rm ollama-pull qwen3.5:9b
# Impostazioni → modello qwen3.5:9b, poi:
python3 e2e/scenario.py --skip-crash --llm-timeout 1800
```
Se su CPU supera i 60 s, nella relazione vanno riportati i valori misurati e indicato il modello piccolo come alternativa.

### RNF-2: dashboard caricata in meno di 2 s
Tempo da quando si apre la pagina a quando i dati sono visibili, cioè quando il riquadro "Caricamento…" è sparito.
| Pagina | Browser, prima apertura | Browser, mediana di 5 | Solo HTTP, mediana (max) |
|---|---|---|---|
| `/` Panoramica | 514 ms | 368 ms | 77 ms (82) |
| `/incident` | 366 ms | 360 ms | 72 ms (77) |
| `/scansioni` | 371 ms | 363 ms | 56 ms (64) |
| `/storico` | 365 ms | 361 ms | 83 ms (122) |
| `/impostazioni` | 364 ms | 357 ms | 43 ms (46) |

Tutte le pagine stanno ben sotto i 2 s. La colonna "Solo HTTP" è la risposta completa del server, dati compresi.

### RNF-3: una persona esterna trova un incident e le sue mitigazioni entro 1 minuto
- **Verifica automatica:** dalla Panoramica, un solo clic porta all'incident aperto più grave (INC-0007), la cui pagina
  mostra le mitigazioni dell'LLM (sezione "Cosa fare"). Nel browser servono 370 ms dal clic alla sezione visibile.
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
- L'unico traffico in uscita è del backend (download dei feed NVD, senza dati della rete) e di `ollama-pull` (download
  dei modelli).

### RNF-5: isolamento
- Dagli scanner, `backend` non si risolve per nome; le porte 8000 e 11434 di backend e Ollama risultano *filtered*
  anche per IP (3 indirizzi provati).
- La dashboard è pubblicata solo su `127.0.0.1`. Le API restano chiuse, salvo con `docker-compose.debug.yml`.

### RNF-6: ripresa automatica
Crash simulato con `SIGKILL` al processo principale, come quello dell'OOM killer. I tempi vengono da quelli registrati
da Docker (`FinishedAt` → `StartedAt`).
| Servizio | Processo di nuovo attivo | Servizio di nuovo utilizzabile |
|---|---|---|
| scanner-nmap | 0,1 s | — |
| scanner-nikto | 0,1 s | — |
| backend | 0,2 s | 1,1 s (`/health` risponde) |
| dashboard | 0,2 s | 0,8 s (`/login` risponde) |

- **Storico conservato:** 12 snapshot prima e dopo il riavvio del backend (volume `./data`).
- **Scansione interrotta:** una scansione manuale interrotta da un crash di `scanner-nmap` riparte da sola e si
  completa. Prima della Fase 12 restava "in corso" per sempre (vedi sotto).

### RNF-10: conservazione massima 90 giorni
- Un valore oltre 90 viene rifiutato (HTTP 422).
- La pulizia automatica è attiva; nella Fase 11 è stata verificata con dati di 120 giorni (vedi `backend/app/retention.py`).

### Da verificare a parte
- **RNF-7 (Windows):** avviare lo stack con Docker Desktop su Windows e lanciare `py e2e\scenario.py`. Lo script usa solo la
  libreria standard. Limite già noto: su Docker Desktop la modalità `hostnet` non vede la LAN reale.
- **Altri RNF del documento di specifica** non elencati qui: completare con il testo esatto del PDF.

## Problemi trovati dalle prove e corretti
| Problema | Causa | Correzione |
|---|---|---|
| Una scansione interrotta da un riavvio dello scanner restava "in corso" per sempre; per Nikto l'incident aspettava 30 min | Il job rinominato `.running` non veniva più ripreso | All'avvio gli scanner rimettono in coda i job `.running` e cancellano gli output temporanei (`scan-loop.sh`) |
| `docker stop` degli scanner impiegava 10 s | Lo script, PID 1, ignorava SIGTERM | `trap` su TERM/INT; comandi lunghi in background con `wait`. Ora l'arresto è immediato |
| Falsi incident "servizio modificato" (`80/tcpwrapped`) | Durante l'arresto di un container, o con un servizio sovraccarico, Nmap non riconosce il servizio | Una rilevazione non riconosciuta non è una variazione; il confronto usa l'ultima rilevazione riconosciuta della porta. Aggiornamenti veri e prime identificazioni restano rilevati (`tests/test_unidentified.py`) |
| redis non rilevato nello scenario | La porta 6379 non è tra le 1000 controllate di default da Nmap | Lo scenario usa PostgreSQL (5432). Limite da citare nella relazione: servizi su porte non comuni richiedono il profilo "completa" (`-p-`) |
