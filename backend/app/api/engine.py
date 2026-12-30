"""GET /engine: stato dei componenti, mostrato nella Panoramica della dashboard.

Il backend non ha accesso al socket Docker (scelta di sicurezza): lo stato degli scanner
si ricava dagli heartbeat che scrivono in /data/status, quello di Ollama interrogandolo.
"""

import time
from pathlib import Path

from fastapi import APIRouter
from sqlalchemy import func
from sqlalchemy import select as sa_select
from sqlmodel import col, select

from .. import models
from ..jobqueue import SCAN_MAX_AGE_S, read_heartbeat
from ..cve.db import cve_count, feed
from ..schemas import EngineStatusOut
from ..notify import configuration_problem
from .deps import CveEngineDep, DataDirDep, MailerDep, OllamaProbeDep, SessionDep

router = APIRouter(tags=["stato"])

HEARTBEAT_MAX_AGE_S = 120  # gli scanner aggiornano l'heartbeat ogni pochi secondi quando sono in attesa


def _queued(data_dir: Path, name: str) -> int:
    return len(list((data_dir / "jobs" / name).glob("*.json")))


def scanner_status(data_dir: Path, name: str, now: float, *, idle_detail: str) -> EngineStatusOut:
    container = f"scanner-{name}"
    beat = read_heartbeat(name, data_dir)
    if beat is None:
        return EngineStatusOut(container=container, status="arrestato", detail="Nessun segnale: container non avviato")
    age = now - float(beat.get("updated", 0))
    state = str(beat.get("state", ""))
    if state.startswith("scansione"):
        if age > SCAN_MAX_AGE_S:
            return EngineStatusOut(container=container, status="arrestato", detail=f"Ferma su \"{state}\" da {age // 3600:.0f} h")
        return EngineStatusOut(container=container, status="attivo", detail=state[0].upper() + state[1:])
    if age > HEARTBEAT_MAX_AGE_S:
        return EngineStatusOut(container=container, status="arrestato", detail=f"Nessun segnale da {age // 60:.0f} min")
    queued = _queued(data_dir, name)
    detail = f"{queued} job in coda" if queued else idle_detail
    return EngineStatusOut(container=container, status="in attesa", detail=detail)


def _with_tag(model: str) -> str:
    return model if ":" in model else f"{model}:latest"


def ollama_status(probe, model: str) -> EngineStatusOut:
    try:
        info = probe()
    except Exception:  # connessione rifiutata, timeout, risposta non valida
        return EngineStatusOut(container="ollama", status="arrestato", detail="Non raggiungibile")
    wanted = _with_tag(model)
    if wanted in {_with_tag(name) for name in info.get("loaded", [])}:
        return EngineStatusOut(container="ollama", status="attivo", detail=f"{model} caricato")
    if wanted in {_with_tag(name) for name in info.get("available", [])}:
        return EngineStatusOut(container="ollama", status="in attesa", detail=f"{model} pronto, si carica al primo incident")
    # Il container funziona: manca solo il modello scelto nelle Impostazioni.
    if installed := info.get("available", []):
        detail = f"{model} non scaricato. Installati: {', '.join(installed)} (si scelgono in Impostazioni → Modello)"
    else:
        detail = f"Nessun modello: docker compose run --rm ollama-pull {model}"
    return EngineStatusOut(container="ollama", status="da configurare", detail=detail)


def notify_status(session, mailer, settings: models.Settings) -> EngineStatusOut:
    name = "notifiche email"
    if problem := configuration_problem(mailer.config, settings):
        return EngineStatusOut(container=name, status="in attesa", detail=problem)
    failing = session.exec(
        select(models.Incident).where(models.Incident.notified == False, models.Incident.notify_error != None)  # noqa: E711, E712
        .order_by(col(models.Incident.id).desc())
    ).first()
    if failing is not None:
        return EngineStatusOut(container=name, status="arrestato", detail=failing.notify_error)
    return EngineStatusOut(container=name, status="attivo", detail=f"Via {mailer.config.host} a {settings.notify_target}")


@router.get("/engine", response_model=list[EngineStatusOut], response_model_by_alias=True)
def engine_status(session: SessionDep, data_dir: DataDirDep, cve_engine: CveEngineDep, probe: OllamaProbeDep, mailer: MailerDep):
    now = time.time()
    settings = session.get(models.Settings, 1)

    nmap = scanner_status(data_dir, "nmap", now, idle_detail="In attesa")
    if nmap.status == "in attesa" and not settings.target_subnets:
        nmap.detail = "Nessuna sottorete autorizzata"
    elif nmap.status == "in attesa" and nmap.detail == "In attesa":
        next_run = float((read_heartbeat("nmap", data_dir) or {}).get("next_run", 0))
        if next_run > now:
            nmap.detail = f"Prossima scansione tra {max(1, round((next_run - now) / 60))} min"
    nikto = scanner_status(data_dir, "nikto", now, idle_detail="Avviato solo su variazioni web")

    in_progress = session.exec(select(func.count()).select_from(models.Incident).where(models.Incident.stage != "completo")).one()
    backend = EngineStatusOut(
        container="backend", status="attivo",
        detail=f"{in_progress} incident in analisi" if in_progress else "API e pipeline pronte",
    )

    snapshots = session.exec(select(func.count()).select_from(models.Snapshot)).one()
    database = EngineStatusOut(
        container="database", status="attivo", detail=f"{snapshots} snapshot · conservazione {settings.retention_days} gg"
    )

    cves = cve_count(cve_engine)
    if cves:
        with cve_engine.connect() as connection:
            updated = connection.execute(sa_select(func.max(feed.c.imported_at))).scalar_one()
        cve_db = EngineStatusOut(container="database CVE", status="attivo", detail=f"{cves} CVE · aggiornato il {updated[:10]}")
    else:
        cve_db = EngineStatusOut(container="database CVE", status="in attesa", detail="Vuoto: eseguire python -m app.cve.update")

    return [nmap, nikto, backend, ollama_status(probe, settings.ollama_model), database, cve_db, notify_status(session, mailer, settings)]
