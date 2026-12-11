# Relazione: nuove sezioni e correzioni (Fase 13)

I sorgenti LaTeX della relazione sono su Overleaf e non in questo repository. Qui ci sono le **sezioni nuove**, pronte
da copiare, e l'**elenco delle correzioni** da fare nelle sezioni esistenti. Il riferimento è il PDF
"Cyberdash Latex 011226UPDATED", 14 pagine.

## File
| File | Contenuto |
|---|---|
| `capitoli/implementazione.tex` | §8 Implementazione: componenti, coda su file, snapshot, CVE locale, punteggio e LLM, notifiche, accesso, reti, conservazione, dimensione del codice |
| `figure/architettura.tex` | Figura TikZ dell'architettura realizzata, inclusa da `implementazione.tex` |
| `capitoli/verifica.tex` | §9 Verifica e risultati: metodo, scenario, tabelle RS e RNF con le misure, problemi trovati |
| `capitoli/limiti.tex` | §10 Limiti e sviluppi futuri |
| `capitoli/conclusioni.tex` | §11 Conclusioni |
| `bibliografia-aggiunte.bib` | 6 voci nuove da aggiungere al `.bib` (Nmap, NVD, Ollama, GDPR, SQLite, Docker) |
| `prova-compilazione.tex` | Documento minimo che compila solo le sezioni nuove; serve a controllarle, non va copiato |

## Come inserirle su Overleaf
1. Caricare le cartelle `capitoli/` e `figure/` nel progetto.
2. Nel preambolo, se mancano, aggiungere:
   ```latex
   \usepackage{booktabs,tabularx}
   \usepackage{amssymb}   % \checkmark nelle tabelle della verifica
   \usepackage{tikz}
   \usetikzlibrary{positioning,arrows.meta,fit,backgrounds,shapes.geometric}
   \usepackage{url}   % probabilmente c'è già (la voce Gartner usa un URL)
   ```
3. Dopo la sezione "Analisi dei Costi" e prima della bibliografia:
   ```latex
   \input{capitoli/implementazione}
   \input{capitoli/verifica}
   \input{capitoli/limiti}
   \input{capitoli/conclusioni}
   ```
4. Copiare le voci di `bibliografia-aggiunte.bib` nel file `.bib` del progetto.
5. **Compilare due volte con BibTeX in mezzo** (pdfLaTeX → BibTeX → pdfLaTeX → pdfLaTeX). Su Overleaf basta
   "Recompile" dopo un "Clear cached files". Questo sistema anche le citazioni `[?]` e l'indice vuoto (vedi sotto).

I riferimenti incrociati alle sezioni esistenti sono scritti come numeri fissi ("Sezione~3", "Sezione~7.1").
Se aggiungete `\label` alle sezioni esistenti, sostituiteli con `\ref`.

## Correzioni alle sezioni esistenti
### Difetti di compilazione
| Dove | Problema | Correzione |
|---|---|---|
| Tutto il documento | Citazioni stampate come `[?, ?]` | Manca il passaggio BibTeX (vedi punto 5), oppure le chiavi `\cite{...}` non coincidono con quelle del `.bib`: controllare il file `.blg` |
| Indice (pag. 1) | Vuoto | Seconda compilazione |
| §2.3, prima riga | "Tabella ??" | La `\label{...}` della Tabella 1 va messa **dopo** `\caption{...}` (o dentro), e il `\ref` deve usare lo stesso nome |
| Frontespizio | "November 2026" | Con `\usepackage[italian]{babel}` diventa "dicembre 2026"; oppure `\date{Dicembre 2026}` |

### Struttura
| Dove | Problema | Correzione |
|---|---|---|
| §4 | Titolo "Introduzione" uguale a quello di §1 | Rinominare in **"Specifica dei requisiti"** (la sezione introduce §5 e §6) |
| Figura 1 (Gantt) | La didascalia dice "26 novembre – 31 dicembre 2026" | Allinearla alle date reali del diagramma (il diagramma parte dal 19/10). Facoltativo: aggiungere nella didascalia o nel testo che lo sviluppo si è chiuso l'11/12, in anticipo sul piano |

### Contenuti da allineare a ciò che è stato realizzato
| Dove | Testo attuale | Proposta |
|---|---|---|
| §3.4, punto 1 | "Il backend intercetta i risultati di Nikto in formati strutturati (XML), estraendo [...] potenziali codici di vulnerabilità" | "Il backend legge i risultati di Nmap e, per i servizi web, di Nikto in formato XML, estraendo prodotti, versioni e identificativi CPE dei servizi e i rilievi di Nikto (percorsi esposti, configurazioni errate)." **Motivo:** l'XML di Nikto 2.1.6 non contiene codici CVE, e la correlazione usa il CPE di Nmap |
| §3.4, punto 2 | "con un database CVE" | "con una copia locale del database CVE del NIST (NVD), aggiornata scaricando i feed pubblici" |
| §3.5, prima frase | "servendosi del database con le vulnerabilità tramite apposite API pubbliche" | "servendosi del database locale delle vulnerabilità" (le API pubbliche avrebbero trasmesso all'esterno l'inventario della rete, contro RNF-4; vedi §8.4) |
| Sommario | "attiva Nikto che si occupa di controllare le specifiche, porte aperte" | "attiva Nikto sui servizi web nuovi o modificati" (per i servizi non web si passa direttamente alla correlazione CVE, RS-1.4) |
| §7.1, riga EIF della Tabella 2 | "Interrogazione database/API pubbliche delle vulnerabilità CVE" | "Database delle vulnerabilità CVE (feed NVD importati in locale)". Il conteggio non cambia |
| §3.6, ultimo paragrafo | "invia automaticamente un messaggio" | Facoltativo: precisare "un'email" (è l'unico canale realizzato, vedi §10) |

### Refusi
| Dove | Testo | Correzione |
|---|---|---|
| §3.2 | "gli host e i port coinvolti" | "gli host e le porte coinvolti" |
| §3.5 | "eseguito tramite il framework di inferenza Ollama. che aspetta" | "Ollama, che aspetta" |
| §3.4, ultimo paragrafo | "il compito del modello linguistico viene semplificato, ma si limita" | "viene semplificato: si limita" |
| §3.6 | "un messaggio contenente un avviso sintetico contenente" | "un messaggio con un avviso sintetico che riporta" |

## Controllare la compilazione delle sezioni nuove
```bash
cd docs/relazione
docker run --rm -v "$PWD":/doc -w /doc texlive/texlive:latest-medium \
  sh -c "pdflatex prova-compilazione && bibtex prova-compilazione && pdflatex prova-compilazione && pdflatex prova-compilazione"
```
