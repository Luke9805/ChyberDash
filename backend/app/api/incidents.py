"""Incident (pagina Incident della dashboard)."""

from typing import Annotated, Optional

from fastapi import APIRouter, HTTPException, Query
from sqlmodel import col, select

from .. import jobqueue, models, reset
from ..cve.db import cve_count
from ..models import utcnow
from ..schemas import IncidentAnalysisOut, IncidentOut, IncidentStatus, IncidentStatusIn, parse_code
from .deps import CveEngineDep, DataDirDep, SessionDep
from .views import INCIDENT_LOAD, analysis_out

router = APIRouter(tags=["incident"])


def load_incident(session, code: str) -> models.Incident:
    incident_id = parse_code(code, "INC")
    incident = session.get(models.Incident, incident_id, options=list(INCIDENT_LOAD)) if incident_id else None
    if incident is None:
        raise HTTPException(404, f"Incident {code} non trovato")
    return incident


@router.get("/incidents", response_model=list[IncidentOut], response_model_by_alias=True)
def list_incidents(
    session: SessionDep,
    status: Optional[IncidentStatus] = None,
    host: Optional[str] = None,
    pending: Annotated[bool, Query(description="Includere anche gli incident ancora in analisi (senza report LLM)")] = False,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
):
    """Incident dal più recente. Di default solo quelli completi, cioè con il report dell'LLM."""
    query = select(models.Incident).options(*INCIDENT_LOAD).order_by(col(models.Incident.created_at).desc(), col(models.Incident.id).desc()).limit(limit)
    if not pending:
        query = query.where(models.Incident.stage == "completo")
    if status:
        query = query.where(models.Incident.status == status)
    if host:
        query = query.where(models.Incident.host == host)
    return [IncidentOut.model_validate(incident) for incident in session.exec(query)]


@router.get("/incidents/in-progress", response_model=list[IncidentAnalysisOut], response_model_by_alias=True)
def list_analyses(session: SessionDep):
    """Incident ancora in analisi, dal più vecchio (l'ordine in cui arrivano all'LLM)."""
    query = select(models.Incident).options(*INCIDENT_LOAD).where(models.Incident.stage != "completo").order_by(col(models.Incident.id))
    return [analysis_out(incident) for incident in session.exec(query)]


@router.get("/incidents/{code}", response_model=IncidentOut, response_model_by_alias=True)
def get_incident(code: str, session: SessionDep):
    return IncidentOut.model_validate(load_incident(session, code))


@router.patch("/incidents/{code}", response_model=IncidentOut, response_model_by_alias=True)
def update_incident(code: str, body: IncidentStatusIn, session: SessionDep):
    """Cambio di stato: aperto → in analisi → risolto (o di nuovo aperto)."""
    incident = load_incident(session, code)
    incident.status = body.status
    session.commit()
    return IncidentOut.model_validate(load_incident(session, code))


@router.post("/incidents/{code}/nikto", status_code=202, response_model=IncidentAnalysisOut, response_model_by_alias=True)
def retry_nikto(code: str, session: SessionDep, data_dir: DataDirDep):
    """Ripete Nikto sulle porte in cui è stato interrotto o è fallito, poi rifà CVE, punteggio e report.

    Serve un comando esplicito: una nuova scansione senza variazioni non rilancia Nikto (RS-1.3).
    """
    with reset.lock:  # il watcher non deve vedere il job prima dello stato aggiornato
        incident = load_incident(session, code)
        if incident.stage != "completo":
            raise HTTPException(409, "L'incident è già in analisi.")
        runs = [run for run in incident.nikto_runs if run.state == "fallito"]
        if not runs:
            raise HTTPException(409, "Nikto ha già controllato tutte le porte web di questo incident.")
        try:  # le reti autorizzate possono essere cambiate nel frattempo (RNF-5)
            jobqueue.authorize_target(incident.host, session.get(models.Settings, 1).target_subnets)
        except jobqueue.UnauthorizedTarget as error:
            raise HTTPException(422, f"{error}.") from error
        for run in runs:
            # Nome nuovo: quello vecchio è ancora tra i job interrotti o falliti.
            run.name, run.state, run.error = jobqueue.new_nikto_name(), "in coda", None
            run.created_at, run.finished_at = utcnow(), None
        incident.stage = "nikto"
        session.commit()
        jobqueue.enqueue_nikto_runs(runs, data_dir)
        session.commit()
        return analysis_out(load_incident(session, code))


@router.post("/incidents/{code}/reanalyze", status_code=202, response_model=IncidentAnalysisOut, response_model_by_alias=True)
def reanalyze(code: str, session: SessionDep, cve_engine: CveEngineDep):
    """Rifà CVE, punteggio e report con i dati attuali, per esempio dopo un aggiornamento del database CVE.

    Nikto non viene ripetuto: i suoi rilievi restano.
    """
    if cve_count(cve_engine) == 0:
        raise HTTPException(409, "Il database CVE è vuoto: scaricalo da Impostazioni.")
    with reset.lock:
        incident = load_incident(session, code)
        if incident.stage != "completo":
            raise HTTPException(409, "L'incident è già in analisi.")
        incident.stage = "cve"
        if not incident.notified:  # la gravità può cambiare: l'errore precedente non vale più
            incident.notify_error, incident.notify_attempts = None, 0
        session.commit()
        return analysis_out(load_incident(session, code))
