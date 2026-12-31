# Relazione

Il documento finale è [`../main.tex`](../main.tex): contiene le sezioni 1–3 e include da questa cartella le sezioni 4–9.
La specifica completa dei requisiti e l'analisi dei costi non ne fanno più parte; i requisiti sono riassunti nella §5.1.

## File
| File | Contenuto |
|---|---|
| `capitoli/metodologia.tex` | §4 Metodologia: approccio iterativo, requisiti, fasi di sviluppo, gestione del codice, verifica, criteri di scelta |
| `capitoli/requisiti-architettura-stack.tex` | §5 Requisiti, architettura e stack tecnologico: elenco dei requisiti, requisiti determinanti, architetture (container, pipeline, backend, dashboard, dati), stack motivato, tracciabilità |
| `figure/pipeline.tex` | Figura TikZ della pipeline di analisi, inclusa da `requisiti-architettura-stack.tex` |
| `capitoli/implementazione.tex` | §6 Implementazione: componenti, coda su file, snapshot, CVE locale, punteggio e LLM, notifiche, accesso, reti, conservazione, dimensione del codice |
| `figure/architettura.tex` | Figura TikZ dell'architettura realizzata, inclusa da `implementazione.tex` |
| `capitoli/verifica.tex` | §7 Verifica e risultati: metodo, scenario, tabelle RS e RNF con le misure, problemi trovati |
| `capitoli/limiti.tex` | §8 Limiti e sviluppi futuri |
| `capitoli/conclusioni.tex` | §9 Conclusioni |
| `bibliografia-aggiunte.bib` | 9 voci delle sezioni 4–9, già unite in `../Bibliografia_cyberdash.bib` (Nmap, NVD, Debian, Ollama, GDPR, SQLite, Docker, ISO 29148, ISO 25010) |
| `prova-compilazione.tex` | Documento minimo che compila solo le sezioni nuove; serve a controllarle, non va copiato |

## Compilare il documento
Dalla cartella `docs/`:
```bash
latexmk -pdf main.tex
```
**Su Overleaf** caricare nella stessa cartella `main.tex`, `Bibliografia_cyberdash.bib`, `capitoli/` e `figure/`:
`main.tex` trova i capitoli sia in `relazione/` sia accanto a sé, senza modifiche.

I rimandi alle sezioni 1–3 sono scritti come numeri fissi ("Sezione~3"): se queste sezioni cambiano ordine, vanno
aggiornati.

## Controllare la compilazione delle sezioni nuove
```bash
cd docs/relazione
docker run --rm -v "$PWD":/doc -w /doc texlive/texlive:latest-medium \
  sh -c "pdflatex prova-compilazione && bibtex prova-compilazione && pdflatex prova-compilazione && pdflatex prova-compilazione"
```
