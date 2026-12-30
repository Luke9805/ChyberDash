"""Valutazione degli incident con l'LLM locale tramite Ollama (RS-2.3, RS-2.4, RNF-1).

All'LLM non arrivano log grezzi ma un "pacchetto" già filtrato (§3.4 della relazione):
servizi nuovi, rilievi di Nikto, CVE correlate e il punteggio già calcolato dal backend.
L'LLM deve solo spiegare il rischio e proporre mitigazioni, in un JSON con schema fisso
(parametro `format` di Ollama). La risposta viene validata; se cita CVE che non sono nei
dati, viene scartata.

Se Ollama non risponde o le risposte restano non valide, dopo alcuni tentativi l'incident
riceve un report costruito da regole fisse e marcato come tale nel campo `model`.
"""

import asyncio
import json
import logging
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.engine import Engine
from sqlmodel import Session, col, select

from . import models, reset
from .cve import versions
from .scoring import explain_score, weight
from .severity import severity_from_cvss, severity_rank
from .snapshots import known_state

log = logging.getLogger("cyberdash.llm")

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
OLLAMA_TIMEOUT_S = float(os.environ.get("OLLAMA_TIMEOUT_S", "180"))
RNF1_LIMIT_S = 60  # RNF-1: valutazione di un incident entro 60 secondi
FALLBACK_MODEL = "nessuno (regole automatiche)"

MAX_CVES_IN_PROMPT = 10
MAX_NIKTO_IN_PROMPT = 15
SUMMARY_CHARS = 300
# Contesto e risposta limitati: il prompt reale è di circa 850 token, la risposta di 300-500.
# Un contesto più piccolo occupa meno memoria video e lascia più livelli del modello sulla GPU.
NUM_CTX = 4096
NUM_PREDICT = 800

Level = Literal["critica", "alta", "media", "bassa"]
LEVELS = ["critica", "alta", "media", "bassa"]

# Schema JSON imposto alla risposta del modello (structured outputs di Ollama).
RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "riskDescription": {"type": "string"},
        "mitigations": {
            "type": "array",
            "minItems": 1,
            "maxItems": 5,
            "items": {
                "type": "object",
                "properties": {
                    "level": {"type": "string", "enum": LEVELS},
                    "title": {"type": "string"},
                    "text": {"type": "string"},
                },
                "required": ["level", "title", "text"],
            },
        },
    },
    "required": ["riskDescription", "mitigations"],
}

SYSTEM_PROMPT = """Sei un analista di sicurezza di rete. Ricevi un incident già analizzato da strumenti automatici:
Nmap (servizi nuovi o cambiati), Nikto (problemi dei server web) e un database CVE.
Scrivi in italiano, in modo chiaro per un amministratore di rete che non è un esperto di sicurezza.
Regole:
- usa SOLO i dati forniti: non inventare CVE, versioni, servizi o percorsi;
- il punteggio e la gravità sono già calcolati: non cambiarli, spiega perché sono quelli;
- niente premesse, niente markdown: solo il JSON richiesto."""

INSTRUCTIONS = """Compila il JSON in modo conciso:
- riskDescription: 3-4 frasi brevi (massimo 80 parole). Cosa è cambiato, perché è un rischio, cosa potrebbe fare un attaccante.
- mitigations: 2 o 3 azioni concrete, dalla più urgente. Per ognuna:
  level = urgenza (critica, alta, media o bassa); title = massimo 8 parole;
  text = 1-2 frasi con i passi da fare. Se un servizio ha "aggiornare_almeno_a", indica quella versione; se ha "aggiornamento", indica quel comando.
  Prima di consigliare di chiudere una porta, scrivi di verificare se il servizio serve. Rispetta le "nota".

Incident:
"""


class MitigationAnswer(BaseModel):
    level: Level
    title: str = Field(min_length=3, max_length=120)
    text: str = Field(min_length=10)


class LlmAnswer(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    risk_description: str = Field(alias="riskDescription", min_length=40)
    mitigations: list[MitigationAnswer] = Field(min_length=1, max_length=5)


class LlmError(Exception):
    """Risposta del modello non utilizzabile: si riprova subito."""


class OllamaUnavailable(LlmError):
    """Ollama non raggiungibile, in errore o troppo lento: si riprova più tardi."""


@dataclass
class LlmResult:
    answer: LlmAnswer
    model: str
    duration_s: float
    stats: dict = field(default_factory=dict)


# ───────────── pacchetto dell'incident ─────────────

def minimum_safe_version(matches: list[models.CveMatch]) -> str | None:
    """La più alta tra le versioni correttive note: aggiornando a questa si chiudono tutte le CVE che la indicano."""
    fixes = [match.fixed_version for match in matches if match.fixed_version]
    best = None
    for fix in fixes:
        if best is None or versions.compare(fix, best) > 0:
            best = fix
    return best


APT_UPDATE = "sudo apt update && sudo apt full-upgrade"
DNS_NOTE = "se questo dispositivo è il DNS della rete (es. Pi-hole), chiudere la porta blocca la navigazione"


def build_package(session: Session, incident: models.Incident) -> dict:
    """Riassunto strutturato dell'incident: è tutto e solo ciò che l'LLM vede."""
    snapshot = session.get(models.Snapshot, incident.snapshot_id)
    host_scan = session.exec(
        select(models.HostScan).where(models.HostScan.snapshot_id == incident.snapshot_id, models.HostScan.ip == incident.host)
    ).first()
    # Stesso termine di confronto usato dalla pipeline: l'ultimo stato noto dell'host.
    previous = known_state(session, incident.host, snapshot.taken_at) if snapshot else None
    before = {port.key: port for port in previous.ports} if previous else {}

    services = []
    for port in host_scan.ports if host_scan else []:
        if port.port not in incident.ports:
            continue
        old = before.get((port.port, port.protocol))
        if incident.requested:
            change = "nessuna: porta già aperta alla prima scansione"
        elif old is None:
            change = "nuova porta aperta"
        else:
            change = f"servizio cambiato (prima: {' '.join(filter(None, (old.service, old.product, old.version))) or 'sconosciuto'})"
        service = {
            "porta": port.port, "protocollo": port.protocol, "servizio": port.service,
            "prodotto": port.product or None, "versione": port.version or None,
            "tls": port.tunnel == "ssl" or port.service == "https", "variazione": change,
        }
        same = [m for m in incident.cves if m.product == port.product and m.version == versions.clean(port.version)]
        if port.port == 53:
            service["nota"] = DNS_NOTE
        if any(match.distro for match in same):
            service["aggiornamento"] = APT_UPDATE  # la versione di NVD non esiste tra i pacchetti
        elif safe := minimum_safe_version(same):
            service["aggiornare_almeno_a"] = safe
        services.append(service)

    cves = sorted(incident.cves, key=lambda match: (weight(match), match.cvss), reverse=True)
    return {
        "host": incident.host,
        "hostname": host_scan.hostname if host_scan else None,
        "contesto": "host già presente nella rete" if previous or incident.requested else "host mai visto prima nella rete",
        "servizi": services,
        "nikto": {
            "eseguito": incident.nikto_run,
            "rilievi": [{"porta": f.port, "percorso": f.path, "descrizione": f.description} for f in incident.nikto[:MAX_NIKTO_IN_PROMPT]],
            "totale": len(incident.nikto),
        },
        "cve": [
            {
                "id": m.cve_id, "cvss": m.cvss, "gravita": severity_from_cvss(weight(m)), "prodotto": m.product, "versione": m.version,
                "corretta_dalla_versione": m.fixed_version, "descrizione": m.summary[:SUMMARY_CHARS],
                **({"nota": "minore secondo Debian"} if m.minor else {}),
            }
            for m in cves[:MAX_CVES_IN_PROMPT]
        ],
        "cve_totali": len(cves),
        "valutazione": {"punteggio": incident.score, "gravita": incident.severity, "motivo": explain_score(incident)},
    }


CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def invented_cves(answer: LlmAnswer, package: dict) -> set[str]:
    """CVE citate dal modello che non sono nel pacchetto (allucinazioni)."""
    known = {item["id"].upper() for item in package["cve"]}
    texts = [answer.risk_description, *(f"{m.title} {m.text}" for m in answer.mitigations)]
    return {match.upper() for text in texts for match in CVE_ID.findall(text)} - known


# ───────────── client Ollama ─────────────

class OllamaClient:
    def __init__(self, base_url: str = OLLAMA_URL, *, timeout_s: float = OLLAMA_TIMEOUT_S, transport: httpx.BaseTransport | None = None):
        self.timeout_s = timeout_s
        self.http = httpx.Client(base_url=base_url, timeout=httpx.Timeout(timeout_s, connect=5), transport=transport)

    def evaluate(self, model: str, package: dict, *, temperature: float = 0.2) -> LlmResult:
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": INSTRUCTIONS + json.dumps(package, ensure_ascii=False, indent=1)},
            ],
            "format": RESPONSE_SCHEMA,
            "stream": False,
            "think": False,  # il ragionamento esteso allunga i tempi oltre RNF-1
            "keep_alive": "30m",  # il modello resta in memoria tra un incident e l'altro
            "options": {"temperature": temperature, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT},
        }
        started = time.monotonic()
        try:
            response = self.http.post("/api/chat", json=body)
        except httpx.TimeoutException as error:
            raise OllamaUnavailable(f"nessuna risposta entro {self.timeout_s:.0f} s") from error
        except httpx.HTTPError as error:
            raise OllamaUnavailable(f"Ollama non raggiungibile: {error}") from error
        duration = time.monotonic() - started
        if response.status_code == 404:
            raise OllamaUnavailable(f"modello {model} non trovato: scaricarlo o sceglierne un altro in Impostazioni → Modello")
        if response.status_code >= 400:
            raise OllamaUnavailable(f"Ollama ha risposto {response.status_code}: {response.text[:200]}")

        data = response.json()
        content = (data.get("message") or {}).get("content", "")
        try:
            answer = LlmAnswer.model_validate_json(content)
        except ValidationError as error:
            raise LlmError(f"risposta non conforme allo schema: {error.errors()[0]['msg']}") from error
        if invented := invented_cves(answer, package):
            raise LlmError(f"la risposta cita CVE assenti dai dati: {', '.join(sorted(invented))}")
        stats = {
            key: round(data[key] / 1e9, 2) for key in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration") if key in data
        } | {key: data[key] for key in ("prompt_eval_count", "eval_count") if key in data}
        return LlmResult(answer=answer, model=data.get("model", model), duration_s=round(duration, 2), stats=stats)


# ───────────── report di riserva ─────────────

def fallback_report(incident: models.Incident, reason: str) -> tuple[str, list[dict]]:
    """Report costruito da regole fisse, usato solo quando l'LLM non è utilizzabile."""
    mitigations: list[dict] = []
    by_product: dict[tuple[str, str], list[models.CveMatch]] = {}
    for match in incident.cves:
        by_product.setdefault((match.product, match.version), []).append(match)
    for (product, version), matches in sorted(by_product.items(), key=lambda item: -max(weight(m) for m in item[1])):
        worst = max(matches, key=lambda match: (weight(match), match.cvss))
        safe = minimum_safe_version(matches)
        target = f"alla versione {safe} o successiva" if safe else "alla versione corretta indicata dal fornitore"
        how = f"Aggiornarlo {target}"
        if worst.distro:
            how = f"Installare gli aggiornamenti del sistema ({APT_UPDATE})"
        mitigations.append({
            "level": severity_from_cvss(weight(worst)),
            "title": f"Aggiornare {product} {version}",
            "text": f"{product} {version} è colpito da {len(matches)} CVE note (la più grave è {worst.cve_id}, CVSS {worst.cvss}). "
                    f"{how} e ripetere la scansione.",
        })
    if incident.nikto:
        mitigations.append({
            "level": "media" if len(incident.nikto) >= 6 else "bassa",
            "title": "Correggere la configurazione del server web",
            "text": f"Nikto ha segnalato {len(incident.nikto)} problemi, ad esempio: {incident.nikto[0].description} "
                    "Rivederli nella scheda Nikto e correggere header, metodi HTTP e file esposti.",
        })
    ports = ", ".join(str(port) for port in incident.ports)
    mitigations.append({
        "level": incident.severity if not incident.cves else "media",
        "title": "Verificare che il servizio sia autorizzato",
        "text": (f"Le porte {ports} di {incident.host} erano già aperte alla prima scansione. " if incident.requested
                 else f"Le porte {ports} di {incident.host} risultano nuove o cambiate rispetto alla scansione precedente. ")
                + "Se il servizio non è previsto, spegnerlo o bloccarlo sul firewall.",
    })
    description = (
        f"Valutazione automatica senza LLM ({reason}). Su {incident.host} {'ci sono servizi esposti' if incident.requested else 'sono comparsi servizi nuovi o modificati'} "
        f"(porte {ports}); {explain_score(incident)}."
    )
    return description, mitigations[:5]


# ───────────── worker ─────────────

# Ollama risponde a una richiesta alla volta: chi aspetta in coda da lui rischia di superare OLLAMA_TIMEOUT_S.
# Il turno si prende qui. È un Lock e non un RLock: la chat può rilasciarlo da un altro thread.
inference = threading.Lock()
_chats_waiting = 0
_answering: int | None = None


@contextmanager
def chat_waiting():
    """Finché una domanda della chat aspetta il turno, il worker non inizia un altro incident."""
    global _chats_waiting
    _chats_waiting += 1
    try:
        yield
    finally:
        _chats_waiting -= 1


def answering() -> int | None:
    """Id dell'incident a cui il modello sta rispondendo in questo momento (stato "in risposta")."""
    return _answering


class LlmWorker:
    """Valuta un incident alla volta: una chiamata a Ollama può durare decine di secondi
    e gira in un task separato, così non blocca l'import delle scansioni."""

    def __init__(
        self,
        engine: Engine,
        client: OllamaClient,
        *,
        max_attempts: int = 3,
        retry_delays_s: tuple[float, ...] = (60, 300),
        clock=time.monotonic,
    ):
        self.engine = engine
        self.client = client
        self.max_attempts = max_attempts
        self.retry_delays_s = retry_delays_s
        self.clock = clock
        self._attempts: dict[int, tuple[int, float]] = {}  # incident → (tentativi falliti, prossimo tentativo)
        self._generation = reset.generation()

    def run_once(self) -> int | None:
        """Valuta il prossimo incident in attesa. Restituisce il suo id, o None se non c'è nulla da fare."""
        if _chats_waiting:
            return None
        now = self.clock()
        if self._generation != reset.generation():  # ripristino: gli id ripartono da 1
            self._generation = reset.generation()
            self._attempts.clear()
        with Session(self.engine) as session:
            settings = session.get(models.Settings, 1)
            model = settings.ollama_model if settings else "qwen3.5:9b"
            waiting = session.exec(select(models.Incident).where(models.Incident.stage == "llm").order_by(col(models.Incident.id))).all()
            incident = next((item for item in waiting if self._attempts.get(item.id, (0, 0.0))[1] <= now), None)
            if incident is None:
                return None
            incident_id = incident.id
            package = build_package(session, incident)
        # La sessione è chiusa: nessuna transazione resta aperta durante l'inferenza.
        global _answering
        with inference:
            _answering = incident_id
            try:
                return self._evaluate(incident_id, model, package, now)
            finally:
                _answering = None

    def _evaluate(self, incident_id: int, model: str, package: dict, now: float) -> int:
        try:
            result = self.client.evaluate(model, package)
        except LlmError as error:
            failures = self._attempts.get(incident_id, (0, 0.0))[0] + 1
            if failures < self.max_attempts:
                # Risposta non valida: si riprova subito. Ollama assente: si aspetta.
                delay = self.retry_delays_s[min(failures, len(self.retry_delays_s)) - 1] if isinstance(error, OllamaUnavailable) else 0
                self._attempts[incident_id] = (failures, now + delay)
                log.warning("INC-%04d tentativo %d/%d fallito: %s", incident_id, failures, self.max_attempts, error)
                return incident_id
            self._attempts.pop(incident_id, None)
            log.warning("INC-%04d: LLM non utilizzabile (%s), report da regole automatiche", incident_id, error)
            self._save(incident_id, error=str(error))
            return incident_id

        self._attempts.pop(incident_id, None)
        self._save(incident_id, result=result)
        level = logging.WARNING if result.duration_s > RNF1_LIMIT_S else logging.INFO
        log.log(level, "INC-%04d valutato da %s in %.1f s%s %s", incident_id, result.model, result.duration_s,
                " (oltre il limite RNF-1 di 60 s)" if level == logging.WARNING else "", result.stats)
        return incident_id

    def _save(self, incident_id: int, *, result: LlmResult | None = None, error: str | None = None) -> None:
        with reset.lock, Session(self.engine) as session:
            if self._generation != reset.generation():
                return  # l'incident valutato non esiste più: l'id può essere di uno nuovo
            incident = session.get(models.Incident, incident_id)
            if incident is None or incident.stage != "llm":
                return  # cancellato o già valutato nel frattempo
            if result is not None:
                report = models.LlmReport(
                    model=result.model,
                    duration_s=result.duration_s,
                    risk_description=result.answer.risk_description,
                    # Un'azione non può essere più urgente dell'incident: il modello a volte la segna "critica" comunque.
                    mitigations=[
                        {**m.model_dump(), "level": min(m.level, incident.severity, key=severity_rank)} for m in result.answer.mitigations
                    ],
                )
            else:
                description, mitigations = fallback_report(incident, error or "errore sconosciuto")
                report = models.LlmReport(model=FALLBACK_MODEL, duration_s=0.0, risk_description=description, mitigations=mitigations)
            if incident.llm is not None:
                session.delete(incident.llm)
                session.flush()
            incident.llm = report
            incident.stage = "completo"
            session.commit()

    async def run_forever(self, interval_s: float = 5) -> None:
        log.info("valutazione LLM avviata (%s)", self.client.http.base_url)
        while True:
            try:
                handled = await asyncio.to_thread(self.run_once)
            except Exception:  # un errore non deve fermare il servizio (RNF-6)
                log.exception("errore nella valutazione LLM")
                handled = None
            if handled is None:
                await asyncio.sleep(interval_s)
