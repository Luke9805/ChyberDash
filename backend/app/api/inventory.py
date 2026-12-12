"""Host, snapshot e storico delle scansioni (pagine Panoramica, Scansioni e Storico)."""

import ipaddress
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query

from .. import models
from ..snapshots import history_diffs
from sqlmodel import col, select

from ..schemas import HistoryEntryOut, HostOut, HostOverviewOut, HostRoleIn, IncidentOut, SnapshotOut, parse_code
from .deps import SessionDep
from .views import SNAPSHOT_LOAD, diff_out, hosts_overview, incidents_by_snapshot, most_severe, pipeline_out, snapshots_query

router = APIRouter()


@router.get("/hosts", response_model=list[HostOverviewOut], response_model_by_alias=True, tags=["host"])
def list_hosts(session: SessionDep):
    """Ultimo stato noto di ogni host, con il numero e la gravità massima degli incident aperti."""
    return hosts_overview(session)


@router.patch("/hosts/{ip}", response_model=HostOut, response_model_by_alias=True, tags=["host"])
def update_host(ip: str, body: HostRoleIn, session: SessionDep):
    """Il ruolo dell'host (es. "File server") è l'unico dato dell'inventario scritto a mano."""
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError as error:
        raise HTTPException(422, "Indirizzo IP non valido") from error
    host = session.get(models.Host, ip)
    if host is None:
        raise HTTPException(404, f"Host {ip} non presente nell'inventario")
    host.role = body.role.strip()
    session.commit()
    session.refresh(host)
    return HostOut.model_validate(host)


@router.get("/snapshots", response_model=list[SnapshotOut], response_model_by_alias=True, tags=["scansioni"])
def list_snapshots(session: SessionDep, limit: Annotated[int, Query(ge=1, le=500)] = 50):
    """Snapshot dal più recente al più vecchio."""
    return [SnapshotOut.model_validate(snapshot) for snapshot in session.exec(snapshots_query(limit))]


@router.get("/snapshots/{code}", response_model=SnapshotOut, response_model_by_alias=True, tags=["scansioni"])
def get_snapshot(code: str, session: SessionDep):
    snapshot_id = parse_code(code, "S")
    snapshot = session.get(models.Snapshot, snapshot_id, options=[SNAPSHOT_LOAD]) if snapshot_id else None
    if snapshot is None:
        raise HTTPException(404, f"Snapshot {code} non trovato")
    return SnapshotOut.model_validate(snapshot)


@router.get("/history", response_model=list[HistoryEntryOut], response_model_by_alias=True, tags=["scansioni"])
def history(session: SessionDep, limit: Annotated[int, Query(ge=1, le=200)] = 20):
    """Storico con, per ogni snapshot, il confronto con lo storico e lo stato delle fasi della pipeline."""
    threshold = session.get(models.Settings, 1).notify_threshold
    snapshots = list(session.exec(snapshots_query(limit)))  # dal più recente
    incidents = incidents_by_snapshot(session, [snapshot.id for snapshot in snapshots])
    diffs = history_diffs(session, snapshots)
    # Snapshot precedente di ciascuno: il successivo nella lista; per l'ultimo della lista lo si cerca nel database.
    oldest = snapshots[-1] if snapshots else None
    before_oldest = session.exec(
        select(models.Snapshot.id)
        .where(models.Snapshot.taken_at < oldest.taken_at)
        .order_by(col(models.Snapshot.taken_at).desc())
        .limit(1)
    ).first() if oldest else None
    entries = []
    for index, snapshot in enumerate(snapshots):
        diff = diffs[snapshot.id]
        previous_id = snapshots[index + 1].id if index + 1 < len(snapshots) else before_oldest
        mine = incidents.get(snapshot.id, [])
        completed = [incident for incident in mine if incident.stage == "completo"]
        worst = most_severe(completed)
        entries.append(HistoryEntryOut(
            snapshot=SnapshotOut.model_validate(snapshot),
            diff=diff_out(diff, previous_id, snapshot.id),
            pipeline=pipeline_out(snapshot, diff, mine, threshold),
            incident=IncidentOut.model_validate(worst) if worst else None,
            incidents=[IncidentOut.model_validate(incident) for incident in completed],
        ))
    return entries
