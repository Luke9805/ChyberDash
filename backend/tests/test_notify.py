"""Notifiche email (RS-3.3): contenuto, invio SMTP, worker con tentativi, API di prova, impostazioni."""

import socketserver
import threading
from datetime import timedelta
from email import message_from_bytes, policy

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlmodel import Session

from app import models
from app.api import deps
from app.db import get_session, init_db
from app.main import app
from app.notify import Mailer, Notifier, NotifyError, SmtpConfig, incident_message, parse_recipients, utcnow
from test_llm import make_incident

TARGET = "admin@example.org"


# ───────────── server SMTP finto ─────────────

class SmtpHandler(socketserver.StreamRequestHandler):
    """Quanto basta del protocollo SMTP per smtplib: salva i messaggi ricevuti."""

    def handle(self):
        self.wfile.write(b"220 prova ESMTP\r\n")
        lines, in_data = [], False
        while line := self.rfile.readline():
            if in_data:
                if line == b".\r\n":
                    self.server.messages.append(b"".join(lines))
                    lines, in_data = [], False
                    self.wfile.write(b"250 OK\r\n")
                else:
                    lines.append(line[1:] if line.startswith(b"..") else line)
                continue
            command = line.strip().upper()
            if command.startswith(b"RCPT") and b"RIFIUTATO@" in command:
                self.wfile.write(b"550 utente sconosciuto\r\n")
            elif command == b"DATA":
                in_data = True
                self.wfile.write(b"354 avanti\r\n")
            elif command == b"QUIT":
                self.wfile.write(b"221 ciao\r\n")
                return
            else:  # EHLO, MAIL, RCPT, RSET
                self.wfile.write(b"250 OK\r\n")


@pytest.fixture
def smtp_server():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SmtpHandler)
    server.daemon_threads = True
    server.messages = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def smtp_config(server, **changes) -> SmtpConfig:
    return SmtpConfig(host="127.0.0.1", port=server.server_address[1], security="none", **changes)


class FakeMailer:
    def __init__(self, config=SmtpConfig(host="smtp.example.org"), error: str | None = None):
        self.config = config
        self.error = error
        self.sent = []

    def send(self, message):
        if self.error:
            raise NotifyError(self.error)
        self.sent.append(message)


# ───────────── dati di prova ─────────────

def completed_incident(session: Session, **changes) -> models.Incident:
    """INC-0001: nginx 1.19.10, gravità alta (79), valutato dall'LLM."""
    incident = make_incident(session)
    incident.stage = "completo"
    incident.llm = models.LlmReport(
        model="qwen3:8b", duration_s=31.0, risk_description="Versione con CVE note <script>alert(1)</script>.",
        mitigations=[{"level": "alta", "title": "Aggiorna nginx", "text": "Passa almeno alla 1.21.0."}],
    )
    for name, value in changes.items():
        setattr(incident, name, value)
    session.commit()
    session.refresh(incident)
    return incident


def set_target(session: Session, target: str = TARGET, **changes) -> None:
    settings = session.get(models.Settings, 1)
    settings.notify_target = target
    for name, value in changes.items():
        setattr(settings, name, value)
    session.commit()


# ───────────── configurazione e contenuto ─────────────

def test_recipients():
    assert parse_recipients(" a@x.it, b@y.it;c@localhost ") == ["a@x.it", "b@y.it", "c@localhost"]
    assert parse_recipients("") == []
    for bad in ("admin", "a@x.it\r\nBcc: spia@x.it", "Mario <m@x.it>", "a@@x.it"):
        with pytest.raises(ValueError):
            parse_recipients(bad)


def test_config_from_environment():
    assert not SmtpConfig.from_env({}).configured
    assert SmtpConfig.from_env({"SMTP_HOST": "mail", "SMTP_PORT": "465"}).security == "ssl"
    assert SmtpConfig.from_env({"SMTP_HOST": "mail"}).security == "starttls"  # 587
    config = SmtpConfig.from_env({"SMTP_HOST": "mailpit", "SMTP_PORT": "1025", "DASHBOARD_URL": "http://dash:3000/", "SMTP_PASSWORD": "segreta"})
    assert (config.security, config.dashboard_url) == ("none", "http://dash:3000")
    assert "segreta" not in repr(config)
    with pytest.raises(ValueError, match="SMTP_SECURITY"):
        SmtpConfig.from_env({"SMTP_HOST": "mail", "SMTP_SECURITY": "tls"})


def test_incident_message(session):
    incident = completed_incident(session, title="Nuovo servizio\r\nBcc: spia@x.it <b>")
    message = incident_message(incident, ["a@x.it", "b@y.it"], SmtpConfig(host="mail", dashboard_url="http://dash"), "alta")

    assert message["To"] == "a@x.it, b@y.it" and message["Bcc"] is None  # niente intestazioni iniettate dal titolo
    assert message["Subject"] == "[CyberDash] Alta · INC-0001 · Nuovo servizio Bcc: spia@x.it <b>"
    assert message["Auto-Submitted"] == "auto-generated"
    plain = message.get_body(("plain",)).get_content()
    assert "gravità ALTA (punteggio 79/100)" in plain
    assert "CVE-2021-23017 (CVSS 7.7) nginx 1.19.10, corretta in 1.20.1" in plain
    assert plain.index("CVE-2021-23017") < plain.index("CVE-2021-3618")  # dalla più grave
    assert "1. [Alta] Aggiorna nginx: Passa almeno alla 1.21.0." in plain
    assert "Rilievi Nikto: 2" in plain and "http://dash/incident?id=INC-0001" in plain
    page = message.get_body(("html",)).get_content()
    assert "<script>" not in page and "&lt;script&gt;" in page  # testo dell'LLM e banner sono escapati
    assert 'href="http://dash/incident?id=INC-0001"' in page


# ───────────── invio SMTP vero (server finto) ─────────────

def test_mailer_sends(smtp_server, session):
    incident = completed_incident(session)
    Mailer(smtp_config(smtp_server)).send(incident_message(incident, [TARGET], smtp_config(smtp_server), "alta"))
    [raw] = smtp_server.messages
    received = message_from_bytes(raw, policy=policy.default)
    assert received["To"] == TARGET and received["Subject"].startswith("[CyberDash] Alta · INC-0001")


def test_mailer_errors(smtp_server, session):
    incident = completed_incident(session)
    mailer = Mailer(smtp_config(smtp_server))
    with pytest.raises(NotifyError, match="Destinatari rifiutati dal server: rifiutato@x.it"):
        mailer.send(incident_message(incident, ["rifiutato@x.it"], mailer.config, "alta"))
    port = smtp_server.server_address[1]
    smtp_server.shutdown()
    smtp_server.server_close()
    with pytest.raises(NotifyError, match=f"Server SMTP 127.0.0.1:{port} non raggiungibile"):
        mailer.send(incident_message(incident, [TARGET], mailer.config, "alta"))
    with pytest.raises(NotifyError, match="SMTP_HOST"):
        Mailer(SmtpConfig()).send(incident_message(incident, [TARGET], mailer.config, "alta"))


# ───────────── worker ─────────────

def test_notifier_sends_once(engine, session):
    set_target(session)
    incident = completed_incident(session)
    mailer = FakeMailer()
    notifier = Notifier(engine, mailer)
    assert notifier.run_once() == incident.id
    assert notifier.run_once() is None  # una sola email per incident
    assert len(mailer.sent) == 1 and mailer.sent[0]["To"] == TARGET
    session.refresh(incident)
    assert incident.notified and incident.notified_at is not None and incident.notify_error is None


def test_notifier_skips_incidents_not_due(engine, session):
    set_target(session, notify_threshold="critica")
    completed_incident(session)  # alta < critica
    make_incident(session)  # ancora in valutazione dall'LLM
    mailer = FakeMailer()
    assert Notifier(engine, mailer).run_once() is None and mailer.sent == []


def test_notifier_waits_for_configuration(engine, session):
    incident = completed_incident(session)
    unconfigured = Notifier(engine, FakeMailer(config=SmtpConfig()))
    set_target(session, target="")
    assert unconfigured.run_once() is None
    session.refresh(incident)
    assert incident.notify_error == "Server SMTP non configurato (SMTP_HOST nel .env)."

    mailer = FakeMailer()
    notifier = Notifier(engine, mailer)
    notifier.run_once()
    session.refresh(incident)
    assert incident.notify_error == "Nessun destinatario nelle impostazioni." and not incident.notified
    set_target(session, notify_channel="telegram")
    notifier.run_once()
    session.refresh(incident)
    assert incident.notify_error == "Canale telegram non supportato: usare email."

    set_target(session, notify_channel="email")
    assert notifier.run_once() == incident.id  # configurazione a posto: parte subito
    session.refresh(incident)
    assert incident.notified and incident.notify_error is None and incident.notify_attempts == 0


def test_notifier_retries_then_gives_up(engine, session):
    set_target(session)
    incident = completed_incident(session)
    now = [0.0]
    mailer = FakeMailer(error="Server SMTP mail:587 non raggiungibile.")
    notifier = Notifier(engine, mailer, retry_delays_s=(60, 300), clock=lambda: now[0])

    assert notifier.run_once() == incident.id
    session.refresh(incident)
    assert incident.notify_attempts == 1 and incident.notify_error == "Server SMTP mail:587 non raggiungibile. Nuovo tentativo tra 1 min."
    assert notifier.run_once() is None  # attesa prima del nuovo tentativo
    now[0] = 61
    assert notifier.run_once() == incident.id
    now[0] = 400
    assert notifier.run_once() == incident.id
    session.refresh(incident)
    assert incident.notify_attempts == 3 and incident.notify_error.endswith("Notifica abbandonata dopo 3 tentativi.")
    now[0] = 10_000
    mailer.error = None
    assert notifier.run_once() is None and mailer.sent == []  # abbandonata: nessun altro tentativo


def test_notifier_recovers_after_failure(engine, session):
    set_target(session)
    incident = completed_incident(session)
    now = [0.0]
    mailer = FakeMailer(error="Errore SMTP: 451 riprova")
    notifier = Notifier(engine, mailer, clock=lambda: now[0])
    notifier.run_once()
    session.refresh(incident)
    assert incident.notify_error == "Errore SMTP: 451 riprova. Nuovo tentativo tra 1 min."
    mailer.error = None
    now[0] = 61
    assert notifier.run_once() == incident.id
    session.refresh(incident)
    assert incident.notified and incident.notify_error is None


def test_old_incidents_are_not_notified(engine, session):
    set_target(session)
    incident = completed_incident(session, created_at=utcnow() - timedelta(hours=30))
    mailer = FakeMailer()
    assert Notifier(engine, mailer, max_age_h=24).run_once() is None
    session.refresh(incident)
    assert mailer.sent == [] and incident.notify_error == "Non inviata: l'incident ha più di 24 h."
    assert Notifier(engine, mailer, max_age_h=24).run_once() is None  # resta abbandonata


# ───────────── API ─────────────

@pytest.fixture
def api(engine):
    def session_override():
        with Session(engine) as session:
            yield session

    state = {"mailer": FakeMailer()}
    app.dependency_overrides = {
        get_session: session_override,
        deps.require_user: lambda: models.User(id=1, username="admin", password_hash="-"),
        deps.get_mailer: lambda: state["mailer"],
    }
    yield TestClient(app), state
    app.dependency_overrides = {}


def test_test_email_endpoint(api, session):
    client, state = api
    assert client.post("/notifications/test", json={}).json() == {"detail": "Indica almeno un destinatario."}
    response = client.post("/notifications/test", json={"target": "non-una-email"})
    assert response.status_code == 422 and response.json()["detail"] == "Indirizzo email non valido: 'non-una-email'."

    response = client.post("/notifications/test", json={"target": "a@x.it, b@y.it"})
    assert response.json() == {"message": "Email di prova inviata a a@x.it, b@y.it."}
    assert state["mailer"].sent[0]["Subject"] == "[CyberDash] Email di prova"
    set_target(session)
    assert client.post("/notifications/test", json={}).json()["message"] == f"Email di prova inviata a {TARGET}."  # destinatario salvato

    state["mailer"] = FakeMailer(error="Credenziali SMTP rifiutate da mail (535).")
    response = client.post("/notifications/test", json={})
    assert response.status_code == 502 and response.json()["detail"] == "Credenziali SMTP rifiutate da mail (535)."
    state["mailer"] = FakeMailer(config=SmtpConfig())
    assert "SMTP_HOST" in client.post("/notifications/test", json={}).json()["detail"]


def test_settings_validate_recipients(api):
    client, _ = api
    settings = client.get("/settings").json()
    response = client.put("/settings", json=settings | {"notifyTarget": "admin@example.org; sec@example.org"})
    assert response.json()["notifyTarget"] == "admin@example.org, sec@example.org"
    response = client.put("/settings", json=settings | {"notifyTarget": "admin"})
    assert response.status_code == 422 and response.json() == {"errors": {"notifyTarget": "Indirizzo email non valido: 'admin'."}}
    assert client.put("/settings", json=settings | {"notifyTarget": ""}).status_code == 200  # vuoto: notifiche disattivate


def test_incident_shows_notification_state(api, engine, session):
    client, _ = api
    set_target(session)
    completed_incident(session)
    Notifier(engine, FakeMailer(error="Server SMTP mail:587 non raggiungibile.")).run_once()
    incident = client.get("/incidents/INC-0001").json()
    assert incident["notified"] is False and incident["notifyError"].startswith("Server SMTP mail:587 non raggiungibile.")
    Notifier(engine, FakeMailer(), clock=lambda: 1e9).run_once()
    incident = client.get("/incidents/INC-0001").json()
    assert incident["notified"] is True and incident["notifiedAt"] and incident["notifyError"] is None


# ───────────── colonne nuove su un database esistente ─────────────

def test_new_columns_are_added_to_existing_database(tmp_path):
    from sqlmodel import create_engine

    old = create_engine(f"sqlite:///{tmp_path / 'vecchio.db'}")
    init_db(old)
    with Session(old) as session:
        make_incident(session)
    with old.begin() as connection:  # come un database creato prima della Fase 7, con un incident già salvato
        for name in ("notified_at", "notify_error", "notify_attempts"):
            connection.execute(text(f"ALTER TABLE incident DROP COLUMN {name}"))
    assert "notify_attempts" not in {column["name"] for column in inspect(old).get_columns("incident")}

    init_db(old)
    assert {"notified_at", "notify_error", "notify_attempts"} <= {column["name"] for column in inspect(old).get_columns("incident")}
    with Session(old) as session:
        incident = session.get(models.Incident, 1)
        assert incident.title.startswith("Nuovo servizio") and incident.notify_attempts == 0 and incident.notify_error is None
