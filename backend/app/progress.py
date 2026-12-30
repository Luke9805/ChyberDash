"""Avanzamento delle scansioni in corso, letto dai file temporanei degli scanner.

Nmap scrive ogni 2 secondi nell'XML <taskprogress task="SYN Stealth Scan" percent="45.00" .../>, ma la
percentuale riguarda la singola fase e riparte da zero a ogni fase. Qui ogni fase occupa una fascia della
barra complessiva; si tiene il massimo raggiunto, così la barra non torna mai indietro.
È una stima: Nmap non sa in anticipo quanto dureranno le fasi successive.

Nikto (-Display P) stampa ogni 500 richieste "- STATUS: Completed 1000 requests (~14% complete, ...)".
"""

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Progress:
    percent: int | None = None  # None: ancora nessun dato, la dashboard mostra una barra indeterminata
    phase: str | None = None


# Fasce proporzionate ai tempi misurati su una /24 reale con una decina di host attivi (profilo servizi, 239 s):
# ricerca degli host 20%, porte 33%, servizi 46%, script 1%.
# (inizio del nome della fase di Nmap, etichetta, inizio e fine della fascia in %)
NMAP_PHASES = (
    (("ping scan", "arp ping scan", "nd ping scan", "parallel dns"), "Ricerca degli host", 0, 20),
    (("syn stealth scan", "connect scan"), "Scansione delle porte", 20, 55),
    (("service scan",), "Riconoscimento dei servizi", 55, 97),
    (("nse", "script scan"), "Ultimi controlli", 97, 99),
)

TASK = re.compile(r'<taskprogress task="([^"]*)"[^>]*? percent="([\d.]+)"')
NIKTO_STATUS = re.compile(r"\(~(\d+)% complete")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:  # la scansione è appena iniziata, oppure è finita e il file è stato rinominato
        return ""


def _phase(task: str) -> tuple[str, int, int] | None:
    name = task.lower()
    return next(((label, start, end) for prefixes, label, start, end in NMAP_PHASES if name.startswith(prefixes)), None)


def nmap_progress(partial_xml: Path) -> Progress:
    """Il file è ancora in scrittura (XML non valido), quindi si cercano solo i tag <taskprogress>."""
    best, label = None, None
    for task, percent in TASK.findall(_read(partial_xml)):
        phase = _phase(task)
        if phase is None:
            continue
        label, start, end = phase
        done = min(float(percent), 100.0) / 100
        best = max(best or 0, round(start + (end - start) * done))
    return Progress(best, label)


def nikto_progress(log: Path, elapsed: float = 0) -> Progress:
    """`elapsed`: frazione del tempo massimo già usata. Nikto finisce per richieste o per tempo: conta la più avanti."""
    found = NIKTO_STATUS.findall(_read(log))
    if not found and elapsed < 0.05:
        return Progress(None, "Analisi del servizio web")
    percent = max(int(found[-1]) if found else 0, round(elapsed * 100))
    return Progress(min(percent, 99), "Analisi del servizio web")
