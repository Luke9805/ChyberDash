"""Punteggio dell'incident, pacchetto per l'LLM, client Ollama e worker.

Ollama è simulato con httpx.MockTransport: le risposte hanno il formato di /api/chat.
La prova con un modello vero è descritta nel README (sezione "Valutazione con l'LLM").
"""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlmodel import Session

from app import models
from app.llm import (
    FALLBACK_MODEL,
    RESPONSE_SCHEMA,
    LlmAnswer,
    LlmError,
    LlmWorker,
    OllamaClient,
    OllamaUnavailable,
    build_package,
    fallback_report,
    invented_cves,
)
from app.schemas import IncidentOut
from app.scoring import apply_score, compute_score, severity_from_score

T0 = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)

GOOD_ANSWER = {
    "riskDescription": "Sull'host 172.30.99.12 è comparso un server web nginx 1.19.10, versione colpita da CVE-2021-23017 "
                       "nel resolver DNS: un attaccante potrebbe causare un crash o eseguire codice.",
    "mitigations": [
        {"level": "alta", "title": "Aggiornare nginx", "text": "Installare nginx 1.20.1 o successivo e riavviare il servizio."},
        {"level": "bassa", "title": "Aggiungere gli header di sicurezza", "text": "Impostare X-Frame-Options e X-Content-Type-Options."},
    ],
}


# ───────────── dati di prova ─────────────

def make_incident(session: Session, *, previous_version: str | None = None) -> models.Incident:
    """Host con nginx 1.19.10 sulla porta 80, 2 CVE e 2 rilievi Nikto, in attesa dell'LLM."""
    if previous_version:
        session.add(models.Snapshot(
            taken_at=T0 - timedelta(minutes=30), target="172.30.99.0/24",
            hosts=[models.HostScan(ip="172.30.99.12", ports=[models.Port(port=80, service="http", product="nginx", version=previous_version, is_web=True)])],
        ))
    snapshot = models.Snapshot(
        taken_at=T0, target="172.30.99.0/24",
        hosts=[models.HostScan(ip="172.30.99.12", hostname="old-web", ports=[
            models.Port(port=22, service="ssh", product="OpenSSH", version="9.6p1"),
            models.Port(port=80, service="http", product="nginx", version="1.19.10", cpe="cpe:/a:igor_sysoev:nginx:1.19.10", is_web=True),
        ])],
    )
    session.add(snapshot)
    session.flush()
    incident = models.Incident(
        snapshot_id=snapshot.id, host="172.30.99.12", ports=[80], title="Nuovo servizio su 172.30.99.12: 80/http (nginx 1.19.10)",
        severity="bassa", stage="llm", nikto_run=True,
        cves=[
            models.CveMatch(cve_id="CVE-2021-3618", cvss=7.4, severity="alta", product="nginx", version="1.19.10", summary="ALPACA " + "x" * 600, fixed_version="1.21.0"),
            models.CveMatch(cve_id="CVE-2021-23017", cvss=7.7, severity="alta", product="nginx", version="1.19.10", summary="nginx resolver off-by-one", fixed_version="1.20.1"),
        ],
        nikto=[
            models.NiktoFinding(port=80, path="/", description="The anti-clickjacking X-Frame-Options header is not present."),
            models.NiktoFinding(port=80, path="/", description="The X-Content-Type-Options header is not set."),
        ],
    )
    apply_score(incident)
    session.add(incident)
    session.commit()
    session.refresh(incident)
    return incident


def ollama(handler):
    """Client collegato a un Ollama finto; `handler(body) -> httpx.Response`."""
    calls = []

    def transport(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        return handler(body)

    return OllamaClient("http://ollama:11434", transport=httpx.MockTransport(transport)), calls


def chat_reply(content, **extra) -> httpx.Response:
    text = content if isinstance(content, str) else json.dumps(content)
    return httpx.Response(200, json={
        "model": "qwen3.5:9b", "message": {"role": "assistant", "content": text}, "done": True,
        "total_duration": 12_500_000_000, "load_duration": 2_000_000_000, "eval_count": 210, **extra,
    })


# ───────────── punteggio ─────────────

@pytest.mark.parametrize(
    ("cvss", "nikto", "score", "severity"),
    [
        ([], 0, 10, "bassa"),  # solo un servizio nuovo
        ([], 4, 30, "bassa"),
        ([], 20, 45, "media"),  # Nikto da solo non supera "media"
        ([7.7, 7.4], 4, 79, "alta"),  # 77 + 2 per la seconda CVE alta
        ([5.3], 10, 53, "media"),
        ([9.8], 0, 98, "critica"),
        ([9.8, 9.1, 8.0, 7.5, 7.2, 7.1, 7.0], 0, 100, "critica"),  # massimo 100
    ],
)
def test_score(cvss, nikto, score, severity):
    assert compute_score(cvss, nikto) == score
    assert severity_from_score(score) == severity


# ───────────── pacchetto ─────────────

def test_package_for_new_host(session):
    incident = make_incident(session)
    package = build_package(session, incident)
    assert package["contesto"] == "host mai visto prima nella rete"
    assert package["hostname"] == "old-web"
    # Solo le porte dell'incident: la 22 non è cambiata e non va all'LLM.
    assert package["servizi"] == [{
        "porta": 80, "protocollo": "tcp", "servizio": "http", "prodotto": "nginx", "versione": "1.19.10",
        "tls": False, "variazione": "nuova porta aperta",
        "aggiornare_almeno_a": "1.21.0",  # la più alta tra le versioni correttive (1.20.1 e 1.21.0)
    }]
    assert [cve["id"] for cve in package["cve"]] == ["CVE-2021-23017", "CVE-2021-3618"]  # dalla più grave
    assert len(package["cve"][1]["descrizione"]) == 300
    assert package["cve"][0]["corretta_dalla_versione"] == "1.20.1"
    assert package["nikto"]["totale"] == 2 and package["nikto"]["eseguito"]
    assert package["valutazione"]["punteggio"] == 79 and package["valutazione"]["gravita"] == "alta"
    assert "CVE-2021-23017" in package["valutazione"]["motivo"]


def test_package_describes_changed_service(session):
    incident = make_incident(session, previous_version="1.18.0")
    package = build_package(session, incident)
    assert package["contesto"] == "host già presente nelle scansioni precedenti"
    assert package["servizi"][0]["variazione"] == "servizio cambiato (prima: http nginx 1.18.0)"


def test_invented_cves_are_detected():
    answer = LlmAnswer.model_validate(GOOD_ANSWER | {"riskDescription": GOOD_ANSWER["riskDescription"] + " Vedi anche cve-2099-0001."})
    assert invented_cves(answer, {"cve": [{"id": "CVE-2021-23017"}]}) == {"CVE-2099-0001"}
    assert invented_cves(LlmAnswer.model_validate(GOOD_ANSWER), {"cve": [{"id": "CVE-2021-23017"}]}) == set()


# ───────────── client Ollama ─────────────

def test_request_to_ollama(session):
    package = build_package(session, make_incident(session))
    client, calls = ollama(lambda body: chat_reply(GOOD_ANSWER))
    result = client.evaluate("qwen3.5:9b", package)

    [body] = calls
    assert body["model"] == "qwen3.5:9b"
    assert body["format"] == RESPONSE_SCHEMA  # output vincolato allo schema
    assert body["stream"] is False and body["think"] is False
    assert "172.30.99.12" in body["messages"][1]["content"]
    assert result.answer.mitigations[0].level == "alta"
    assert result.stats["total_duration"] == 12.5 and result.stats["eval_count"] == 210


@pytest.mark.parametrize(
    ("reply", "error", "message"),
    [
        (httpx.Response(404, json={"error": "model 'qwen3.5:9b' not found"}), OllamaUnavailable, "modello qwen3.5:9b non trovato"),
        (httpx.Response(500, text="out of memory"), OllamaUnavailable, "500"),
        (chat_reply("non è JSON"), LlmError, "schema"),
        (chat_reply({"riskDescription": "troppo breve", "mitigations": []}), LlmError, "schema"),
        (chat_reply(GOOD_ANSWER | {"mitigations": [{"level": "urgentissima", "title": "Fare", "text": "Qualcosa di utile"}]}), LlmError, "schema"),
        (chat_reply(GOOD_ANSWER | {"riskDescription": GOOD_ANSWER["riskDescription"] + " Simile a CVE-2023-44487."}), LlmError, "CVE-2023-44487"),
    ],
)
def test_unusable_replies(reply, error, message):
    client, _ = ollama(lambda body: reply)
    with pytest.raises(error, match=message):
        client.evaluate("qwen3.5:9b", {"cve": [{"id": "CVE-2021-23017"}]})


@pytest.mark.parametrize("failure", [httpx.ConnectError("connection refused"), httpx.ReadTimeout("timed out")])
def test_ollama_unreachable(failure):
    def handler(body):
        raise failure

    client, _ = ollama(handler)
    with pytest.raises(OllamaUnavailable):
        client.evaluate("qwen3.5:9b", {"cve": []})


# ───────────── worker ─────────────

def test_worker_saves_report(engine, session):
    incident = make_incident(session)
    settings = session.get(models.Settings, 1)
    settings.ollama_model = "qwen3:8b"
    session.commit()
    client, calls = ollama(lambda body: chat_reply(GOOD_ANSWER, model=body["model"]))

    assert LlmWorker(engine, client).run_once() == incident.id
    assert calls[0]["model"] == "qwen3:8b"  # il modello scelto nelle impostazioni
    with Session(engine) as check:
        stored = check.get(models.Incident, incident.id)
        assert stored.stage == "completo"
        assert stored.llm.model == "qwen3:8b" and stored.llm.risk_description.startswith("Sull'host")
        assert stored.llm.mitigations[1]["title"] == "Aggiungere gli header di sicurezza"
        assert stored.severity == "alta" and stored.score == 79  # il punteggio resta quello del backend
        out = IncidentOut.model_validate(stored)
        assert out.llm.mitigations[0].level == "alta"
    assert LlmWorker(engine, client).run_once() is None  # niente altro da fare


def test_invalid_reply_is_retried_immediately(engine, session):
    incident = make_incident(session)
    replies = iter([chat_reply("{}"), chat_reply(GOOD_ANSWER)])
    client, calls = ollama(lambda body: next(replies))
    worker = LlmWorker(engine, client)
    worker.run_once()
    worker.run_once()
    assert len(calls) == 2
    with Session(engine) as check:
        assert check.get(models.Incident, incident.id).stage == "completo"


def test_unavailable_ollama_backs_off_then_falls_back(engine, session):
    incident = make_incident(session)
    now = [1000.0]

    def handler(body):
        raise httpx.ConnectError("connection refused")

    client, calls = ollama(handler)
    worker = LlmWorker(engine, client, clock=lambda: now[0])

    worker.run_once()
    assert worker.run_once() is None  # in attesa: si riprova tra 60 s
    now[0] += 61
    worker.run_once()
    assert worker.run_once() is None  # poi tra 300 s
    now[0] += 301
    worker.run_once()
    assert len(calls) == 3

    with Session(engine) as check:
        stored = check.get(models.Incident, incident.id)
        assert stored.stage == "completo"
        assert stored.llm.model == FALLBACK_MODEL
        assert stored.llm.risk_description.startswith("Valutazione automatica senza LLM (Ollama non raggiungibile")
        titles = [m["title"] for m in stored.llm.mitigations]
        assert titles[0] == "Aggiornare nginx 1.19.10"
        assert "alla versione 1.21.0 o successiva" in stored.llm.mitigations[0]["text"]
        assert "Correggere la configurazione del server web" in titles
        IncidentOut.model_validate(stored)  # anche il report di riserva rispetta il contratto con la dashboard


def test_fallback_without_cves(session):
    incident = make_incident(session)
    incident.cves = []
    incident.nikto = []
    apply_score(incident)
    description, mitigations = fallback_report(incident, "timeout")
    assert "nuovo servizio esposto senza CVE note" in description
    assert [m["title"] for m in mitigations] == ["Verificare che il servizio sia autorizzato"]
    assert mitigations[0]["level"] == "bassa"
