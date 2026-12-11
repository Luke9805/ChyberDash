"""Incident (pagina Incident della dashboard)."""

from typing import Annotated, Optional

from fastapi import APIRouter, HTTPException, Query
from sqlmodel import col, select

from .. import models
from ..schemas import IncidentOut, IncidentStatus, IncidentStatusIn, parse_code
from .deps import SessionDep
from .views import INCIDENT_LOAD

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
