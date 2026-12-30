"""Notifiche email all'amministratore (RS-3.3).

Quando un incident ha finito l'analisi (stage "completo", quindi con il report dell'LLM o quello
di riserva) e la sua gravità raggiunge la soglia delle impostazioni, il backend invia un'email al
destinatario configurato, tramite il server SMTP indicato nel .env.

- Un'email per incident, una sola volta (Incident.notified).
- Invio fallito (server irraggiungibile, credenziali errate): nuovi tentativi dopo 1, 5, 15 e 60
  minuti, poi si rinuncia e l'errore resta visibile nella dashboard.
- Configurazione incompleta (SMTP_HOST vuoto, nessun destinatario, canale diverso da email):
  l'incident resta "da inviare" e parte appena la configurazione è a posto, purché non sia più
  vecchio di NOTIFY_MAX_AGE_H ore (default 24): così non arriva una raffica di avvisi vecchi.

L'email contiene IP, porte, versioni e CVE della rete monitorata: va usato un server SMTP interno
o comunque fidato. È l'unico dato che esce dalla macchina, e solo verso quel server.
"""

import asyncio
import html
import logging
import os
import re
import smtplib
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.engine import Engine
from sqlmodel import Session, col, select

from . import models, reset
from .schemas import incident_code, snapshot_code
from .scoring import weight
from .severity import SEVERITY_ORDER, exceeds_threshold

log = logging.getLogger("cyberdash.notify")

SEVERITY_LABEL = {"critica": "Critica", "alta": "Alta", "media": "Media", "bassa": "Bassa"}
SECURITY_MODES = ("starttls", "ssl", "none")
# Un indirizzo per voce; niente nomi visualizzati né caratteri che potrebbero alterare le intestazioni.
EMAIL = re.compile(r"^[^@\s<>,;\"'()\[\]\\]+@[^@\s<>,;\"'()\[\]\\]+$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]+")

try:
    LOCAL_TZ = ZoneInfo(os.environ.get("NOTIFY_TIMEZONE", "Europe/Rome"))
except ZoneInfoNotFoundError:  # immagine senza database dei fusi orari
    LOCAL_TZ = timezone.utc


class NotifyError(Exception):
    """Invio non riuscito o configurazione incompleta; il messaggio è in italiano e va mostrato all'utente."""


# ───────────── configurazione ─────────────

def parse_recipients(value: str) -> list[str]:
    """ "a@x.it, b@y.it" → ["a@x.it", "b@y.it"]. Solleva ValueError con un messaggio leggibile."""
    recipients = [item for item in re.split(r"[,;\s]+", value.strip()) if item]
    for item in recipients:
        if not EMAIL.match(item):
            raise ValueError(f"Indirizzo email non valido: {item!r}.")
    if len(recipients) > 10:
        raise ValueError("Al massimo 10 destinatari.")
    return recipients


@dataclass(frozen=True)
class SmtpConfig:
    host: str = ""
    port: int = 587
    user: str = ""
    password: str = field(default="", repr=False)
    security: str = "starttls"  # starttls | ssl | none
    sender: str = "CyberDash <cyberdash@localhost>"
    timeout_s: float = 15
    dashboard_url: str = "http://127.0.0.1:3000"

    @property
    def configured(self) -> bool:
        return bool(self.host)

    @classmethod
    def from_env(cls, env=os.environ) -> "SmtpConfig":
        port = int(env.get("SMTP_PORT") or 587)
        # Di default: 465 → TLS diretto, 587 → STARTTLS, altre porte (es. Mailpit 1025) → in chiaro.
        default_security = {465: "ssl", 587: "starttls"}.get(port, "none")
        security = (env.get("SMTP_SECURITY") or default_security).strip().lower()
        if security not in SECURITY_MODES:
            raise ValueError(f"SMTP_SECURITY deve essere uno tra {', '.join(SECURITY_MODES)}")
        return cls(
            host=(env.get("SMTP_HOST") or "").strip(),
            port=port,
            user=env.get("SMTP_USER") or "",
            password=env.get("SMTP_PASSWORD") or "",
            security=security,
            sender=(env.get("NOTIFY_FROM") or cls.sender).strip(),
            timeout_s=float(env.get("SMTP_TIMEOUT_S") or 15),
            dashboard_url=(env.get("DASHBOARD_URL") or cls.dashboard_url).rstrip("/"),
        )


class Mailer:
    """Invia un messaggio con smtplib. Sostituibile nei test."""

    def __init__(self, config: SmtpConfig):
        self.config = config
        if config.configured and config.security == "none" and config.user:
            log.warning("SMTP_SECURITY=none con credenziali: la password viaggia in chiaro verso %s", config.host)

    def send(self, message: EmailMessage) -> None:
        config = self.config
        if not config.configured:
            raise NotifyError("Server SMTP non configurato: impostare SMTP_HOST nel .env.")
        context = ssl.create_default_context()
        try:
            if config.security == "ssl":
                smtp = smtplib.SMTP_SSL(config.host, config.port, timeout=config.timeout_s, context=context)
            else:
                smtp = smtplib.SMTP(config.host, config.port, timeout=config.timeout_s)
            with smtp:
                if config.security == "starttls":
                    smtp.starttls(context=context)
                if config.user:
                    smtp.login(config.user, config.password)
                smtp.send_message(message)
        except smtplib.SMTPAuthenticationError as error:
            raise NotifyError(f"Credenziali SMTP rifiutate da {config.host} ({error.smtp_code}).") from error
        except smtplib.SMTPRecipientsRefused as error:
            raise NotifyError(f"Destinatari rifiutati dal server: {', '.join(error.recipients)}.") from error
        except smtplib.SMTPException as error:
            raise NotifyError(f"Errore SMTP: {_clean(str(error), 200)}") from error
        except (OSError, ssl.SSLError) as error:  # connessione rifiutata, DNS, timeout, certificato
            raise NotifyError(f"Server SMTP {config.host}:{config.port} non raggiungibile: {_clean(str(error), 160)}") from error


# ───────────── contenuto dell'email ─────────────

def _clean(value: str, limit: int) -> str:
    """Una riga, senza caratteri di controllo: banner dei servizi e testo dell'LLM non sono fidati."""
    value = CONTROL.sub(" ", value).strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _local(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(LOCAL_TZ).strftime("%d/%m/%Y %H:%M")


def _new_message(config: SmtpConfig, recipients: list[str], subject: str) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = _clean(subject, 160)
    message["From"] = config.sender
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain="cyberdash.local")
    message["Auto-Submitted"] = "auto-generated"  # RFC 3834: niente risposte automatiche
    return message


def incident_message(incident: models.Incident, recipients: list[str], config: SmtpConfig, threshold: str) -> EmailMessage:
    """Email per un incident completo (con cves, nikto e llm caricati)."""
    code = incident_code(incident.id)
    level = SEVERITY_LABEL.get(incident.severity, incident.severity)
    link = f"{config.dashboard_url}/incident?id={code}"
    ports = ", ".join(str(port) for port in incident.ports) or "—"
    llm = incident.llm
    mitigations = list(llm.mitigations) if llm else []
    cves = sorted(incident.cves, key=lambda cve: (weight(cve), cve.cvss), reverse=True)

    lines = [
        f"CyberDash ha rilevato un incident di gravità {level.upper()} (punteggio {incident.score}/100).",
        "",
        f"{code} — {_clean(incident.title, 200)}",
        f"Host: {incident.host} · porte {ports}",
        f"Rilevato: {_local(incident.created_at)} · snapshot {snapshot_code(incident.snapshot_id)}",
        "",
    ]
    if llm:
        lines += [f"Valutazione dell'LLM locale ({_clean(llm.model, 60)}):", _clean(llm.risk_description, 1500), ""]
    if mitigations:
        lines.append("Azioni consigliate:")
        for index, item in enumerate(mitigations, 1):
            lines.append(f"{index}. [{SEVERITY_LABEL.get(item.get('level'), '?')}] {_clean(str(item.get('title', '')), 120)}: {_clean(str(item.get('text', '')), 400)}")
        lines.append("")
    if cves:
        lines.append(f"CVE correlate ({len(cves)}):")
        for cve in cves[:10]:
            fix = f", corretta in {cve.fixed_version}" if cve.fixed_version else ", minore secondo Debian" if cve.minor else ""
            lines.append(f"- {cve.cve_id} (CVSS {cve.cvss:.1f}) {_clean(cve.product, 40)} {_clean(cve.version, 30)}{fix}: {_clean(cve.summary, 200)}")
        if len(cves) > 10:
            lines.append(f"- … e altre {len(cves) - 10} nella dashboard")
        lines.append("")
    if incident.nikto_run:
        lines += [f"Rilievi Nikto: {len(incident.nikto)}", ""]
    lines += [
        f"Dettagli nella dashboard: {link}",
        "",
        "-- ",
        f"Messaggio automatico di CyberDash: ricevi questa email perché sei il destinatario delle notifiche (soglia: {SEVERITY_LABEL.get(threshold, threshold).lower()}).",
        "Verifica sempre i suggerimenti prima di applicarli.",
    ]

    message = _new_message(config, recipients, f"[CyberDash] {level} · {code} · {incident.title}")
    message.set_content("\n".join(lines))
    message.add_alternative(_html(incident, code, level, link, ports, cves, mitigations, threshold), subtype="html")
    return message


def _html(incident, code, level, link, ports, cves, mitigations, threshold) -> str:
    e = html.escape
    colors = {"critica": "#d64545", "alta": "#e0703a", "media": "#c9a227", "bassa": "#4c9a6a"}
    color = colors.get(incident.severity, "#666")
    llm = incident.llm
    parts = [
        '<div style="font-family:Arial,sans-serif;font-size:14px;color:#1d2420;max-width:640px">',
        f'<p style="margin:0 0 6px;font-size:12px;color:#5b6660">CyberDash · {e(code)} · snapshot {e(snapshot_code(incident.snapshot_id))}</p>',
        f'<h2 style="margin:0 0 8px;font-size:19px">{e(_clean(incident.title, 200))}</h2>',
        f'<p style="margin:0 0 14px"><span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-weight:bold">{e(level)}</span>'
        f' &nbsp;punteggio <b>{incident.score}/100</b> · host <b>{e(incident.host)}</b> · porte {e(ports)} · {e(_local(incident.created_at))}</p>',
    ]
    if llm:
        parts.append(f'<h3 style="font-size:15px;margin:16px 0 6px">Valutazione dell\'LLM locale <span style="font-weight:normal;color:#5b6660">({e(_clean(llm.model, 60))})</span></h3>')
        parts.append(f'<p style="margin:0">{e(_clean(llm.risk_description, 1500))}</p>')
    if mitigations:
        parts.append('<h3 style="font-size:15px;margin:16px 0 6px">Azioni consigliate</h3><ol style="margin:0;padding-left:20px">')
        for item in mitigations:
            parts.append(f'<li style="margin-bottom:6px"><b>{e(_clean(str(item.get("title", "")), 120))}</b> '
                         f'<span style="color:#5b6660">[{e(SEVERITY_LABEL.get(item.get("level"), "?"))}]</span><br>{e(_clean(str(item.get("text", "")), 400))}</li>')
        parts.append("</ol>")
    if cves:
        parts.append(f'<h3 style="font-size:15px;margin:16px 0 6px">CVE correlate ({len(cves)})</h3><ul style="margin:0;padding-left:20px">')
        for cve in cves[:10]:
            fix = f", corretta in {e(cve.fixed_version)}" if cve.fixed_version else ", minore secondo Debian" if cve.minor else ""
            parts.append(f'<li><b>{e(cve.cve_id)}</b> CVSS {cve.cvss:.1f} · {e(_clean(cve.product, 40))} {e(_clean(cve.version, 30))}{fix}<br>'
                         f'<span style="color:#5b6660">{e(_clean(cve.summary, 200))}</span></li>')
        parts.append("</ul>")
    if incident.nikto_run:
        parts.append(f"<p>Rilievi Nikto: {len(incident.nikto)}</p>")
    parts += [
        f'<p style="margin:20px 0"><a href="{e(link, quote=True)}" style="background:#2f8f63;color:#fff;padding:9px 14px;border-radius:6px;text-decoration:none">Apri l\'incident nella dashboard</a></p>',
        f'<p style="font-size:12px;color:#5b6660">Messaggio automatico di CyberDash (soglia: {e(SEVERITY_LABEL.get(threshold, threshold).lower())}). '
        "Verifica sempre i suggerimenti prima di applicarli.</p></div>",
    ]
    return "\n".join(parts)


def test_message(recipients: list[str], config: SmtpConfig) -> EmailMessage:
    message = _new_message(config, recipients, "[CyberDash] Email di prova")
    message.set_content(
        "Questa è un'email di prova di CyberDash: le notifiche sugli incident arriveranno a questo indirizzo.\n\n"
        f"Server SMTP: {config.host}:{config.port} ({config.security})\nDashboard: {config.dashboard_url}\n"
    )
    return message


# ───────────── stato e worker ─────────────

def configuration_problem(config: SmtpConfig, settings: models.Settings) -> str | None:
    """Perché le notifiche non possono partire, oppure None se è tutto a posto."""
    if settings.notify_channel != "email":
        return f"Canale {settings.notify_channel} non supportato: usare email."
    if not config.configured:
        return "Server SMTP non configurato (SMTP_HOST nel .env)."
    if not settings.notify_target.strip():
        return "Nessun destinatario nelle impostazioni."
    try:
        parse_recipients(settings.notify_target)
    except ValueError as error:
        return str(error)
    return None


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # il database salva UTC senza fuso


class Notifier:
    """Invia le notifiche in un task separato: un server SMTP lento non blocca la pipeline."""

    def __init__(
        self,
        engine: Engine,
        mailer: Mailer,
        *,
        retry_delays_s: tuple[float, ...] = (60, 300, 900, 3600),
        max_age_h: float = float(os.environ.get("NOTIFY_MAX_AGE_H", "24")),
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = utcnow,
    ):
        self.engine = engine
        self.mailer = mailer
        self.retry_delays_s = retry_delays_s
        self.max_attempts = len(retry_delays_s) + 1
        self.max_age = timedelta(hours=max_age_h)
        self.clock = clock
        self.now = now
        self._next_try: dict[int, float] = {}
        self._generation = reset.generation()

    def run_once(self) -> int | None:
        """Invia la prossima notifica dovuta. Restituisce l'id dell'incident tentato, o None."""
        if self._generation != reset.generation():  # ripristino: gli id ripartono da 1
            self._generation = reset.generation()
            self._next_try.clear()
        with Session(self.engine) as session:
            settings = session.get(models.Settings, 1)
            if settings is None:
                return None
            levels = [level for level in SEVERITY_ORDER if exceeds_threshold(level, settings.notify_threshold)]
            due = session.exec(
                select(models.Incident)
                .where(models.Incident.stage == "completo", models.Incident.notified == False,  # noqa: E712
                       col(models.Incident.severity).in_(levels), models.Incident.notify_attempts < self.max_attempts)
                .order_by(col(models.Incident.id))
            ).all()
            if not due:
                return None

            problem = configuration_problem(self.mailer.config, settings)
            oldest_allowed = self.now() - self.max_age
            for incident in due:
                if incident.created_at < oldest_allowed:
                    # Troppo vecchio: si rinuncia per non inviare avvisi superati.
                    incident.notify_error = f"Non inviata: l'incident ha più di {self.max_age.total_seconds() / 3600:.0f} h. " + (problem or "")
                    incident.notify_error = incident.notify_error.strip()
                    incident.notify_attempts = self.max_attempts
                elif problem and incident.notify_error != problem:
                    incident.notify_error = problem  # visibile nella dashboard, si riprova quando la configurazione cambia
            session.commit()
            if problem:
                return None

            now = self.clock()
            incident = next((item for item in due if item.notify_attempts < self.max_attempts and self._next_try.get(item.id, 0) <= now), None)
            if incident is None:
                return None
            incident_id = incident.id
            session.refresh(incident)
            message = incident_message(incident, parse_recipients(settings.notify_target), self.mailer.config, settings.notify_threshold)
            recipients = message["To"]
        # Sessione chiusa durante l'invio.

        try:
            self.mailer.send(message)
        except NotifyError as error:
            self._save_failure(incident_id, str(error), now)
            return incident_id
        self._next_try.pop(incident_id, None)
        with reset.lock, Session(self.engine) as session:
            incident = session.get(models.Incident, incident_id)
            if incident is not None and self._generation == reset.generation():
                incident.notified = True
                incident.notified_at = self.now()
                incident.notify_error = None
                session.commit()
        log.info("%s: notifica inviata a %s", incident_code(incident_id), recipients)
        return incident_id

    def _save_failure(self, incident_id: int, error: str, now: float) -> None:
        error = error if error.endswith((".", "!", "?")) else error + "."
        with reset.lock, Session(self.engine) as session:
            incident = session.get(models.Incident, incident_id)
            if incident is None or self._generation != reset.generation():
                return
            incident.notify_attempts += 1
            attempts = incident.notify_attempts
            if attempts < self.max_attempts:
                delay = self.retry_delays_s[attempts - 1]
                self._next_try[incident_id] = now + delay
                incident.notify_error = f"{error} Nuovo tentativo tra {delay / 60:.0f} min."
                log.warning("%s: notifica non inviata (tentativo %d/%d): %s", incident_code(incident_id), attempts, self.max_attempts, error)
            else:
                self._next_try.pop(incident_id, None)
                incident.notify_error = f"{error} Notifica abbandonata dopo {attempts} tentativi."
                log.error("%s: notifica abbandonata dopo %d tentativi: %s", incident_code(incident_id), attempts, error)
            session.commit()

    async def run_forever(self, interval_s: float = 10) -> None:
        config = self.mailer.config
        log.info("notifiche email %s", f"via {config.host}:{config.port} ({config.security})" if config.configured else "disattivate: SMTP_HOST non impostato")
        while True:
            try:
                handled = await asyncio.to_thread(self.run_once)
            except Exception:  # un errore non deve fermare il servizio (RNF-6)
                log.exception("errore nell'invio delle notifiche")
                handled = None
            if handled is None:
                await asyncio.sleep(interval_s)
