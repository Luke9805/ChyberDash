"""Viste composte per la dashboard: confronto tra snapshot, stato della pipeline, riepilogo host.

Prima queste viste erano calcolate dalla UI sui dati finti (lib/diff.ts e lib/pipeline.ts, ora rimosso);
ora la sorgente di verità è il backend, che conosce anche lo stato reale di Nikto, CVE e LLM.
"""

import ipaddress
from collections import defaultdict
from datetime import timedelta

from sqlalchemy.orm import defer, selectinload
from sqlmodel import Session, col, select

from .. import models
from ..domain import SnapshotDiff, coverage_from_specs
from ..llm import FALLBACK_MODEL, answering
from ..models import utcnow
from ..schemas import (
    HostDiffOut,
    HostOverviewOut,
    IncidentAnalysisOut,
    PipelineRunOut,
    PipelineStageOut,
    PortChangeOut,
    PortCheckOut,
    PortOut,
    SnapshotDiffOut,
    StatusChangeOut,
    incident_code,
    snapshot_code,
)
from ..severity import exceeds_threshold, severity_rank
from ..snapshots import compare_with_history, latest_scans_before, to_host_info

SNAPSHOT_LOAD = selectinload(models.Snapshot.hosts).selectinload(models.HostScan.ports)
INCIDENT_LOAD = (
    selectinload(models.Incident.nikto),
    selectinload(models.Incident.cves),
    selectinload(models.Incident.llm),
    selectinload(models.Incident.nikto_runs),
)


def snapshots_query(limit: int):
    return (
        select(models.Snapshot)
        .options(SNAPSHOT_LOAD)
        .order_by(col(models.Snapshot.taken_at).desc(), col(models.Snapshot.id).desc())
        .limit(limit)
    )


# ───────────── confronto ─────────────

def snapshot_diff(session: Session, snapshot: models.Snapshot) -> tuple[SnapshotDiff, int | None]:
    """Ricalcola il confronto di uno snapshot con lo storico, come al momento dell'import."""
    hosts = [to_host_info(scan) for scan in snapshot.hosts]
    previous_id = session.exec(
        select(models.Snapshot.id)
        .where(models.Snapshot.taken_at < snapshot.taken_at)
        .order_by(col(models.Snapshot.taken_at).desc())
        .limit(1)
    ).first()
    coverage = coverage_from_specs(snapshot.scanned_ports)
    diff = compare_with_history(session, hosts, snapshot.taken_at, coverage=coverage, baseline=previous_id is None)
    return diff, previous_id


def diff_out(diff: SnapshotDiff, from_id: int | None, to_id: int) -> SnapshotDiffOut:
    return SnapshotDiffOut(
        from_id=snapshot_code(from_id) if from_id else None,
        to_id=snapshot_code(to_id),
        has_changes=diff.has_changes,
        hosts=[
            HostDiffOut(
                ip=host.ip,
                added=[PortOut.model_validate(port) for port in host.added],
                removed=[PortOut.model_validate(port) for port in host.removed],
                changed=[PortChangeOut(before=PortOut.model_validate(c.before), after=PortOut.model_validate(c.after)) for c in host.changed],
                status_change=StatusChangeOut(before=host.status_change[0], after=host.status_change[1]) if host.status_change else None,
            )
            for host in diff.hosts
        ],
    )


# ───────────── pipeline ─────────────

def _stage(name: str, status: str, note: str) -> PipelineStageOut:
    return PipelineStageOut(name=name, status=status, note=note)


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _nikto_stage(incidents: list[models.Incident]) -> PipelineStageOut:
    runs = [run for incident in incidents for run in incident.nikto_runs]
    if not runs:
        return _stage("Nikto", "saltata", "Non web → CVE diretto")
    if any(run.state == "in coda" for run in runs):
        return _stage("Nikto", "in corso", f"Porta {', '.join(str(r.port) for r in runs)} · in attesa di scanner-nikto")
    stopped = sum(run.error == models.NIKTO_STOPPED for run in runs)
    failed = sum(run.state == "fallito" for run in runs) - stopped
    done = [run for run in runs if run.state == "completato"]
    if not done:
        if failed:
            return _stage("Nikto", "errore", next(run.error for run in runs if run.error != models.NIKTO_STOPPED) or "Scansione fallita")
        return _stage("Nikto", "saltata", "Interrotto dall'utente")  # scelta voluta, non un errore
    note = f"Porta {', '.join(str(r.port) for r in done)} · {_plural(sum(len(i.nikto) for i in incidents), 'rilievo', 'rilievi')}"
    if any(run.error for run in done):
        note += " · limite di tempo raggiunto"
    if failed:
        note += f" · {_plural(failed, 'fallita', 'fallite')}"
    if stopped:
        note += f" · {_plural(stopped, 'interrotta', 'interrotte')}"
    return _stage("Nikto", "ok", note)


def _cve_stage(incidents: list[models.Incident]) -> PipelineStageOut:
    if any(incident.stage == "nikto" for incident in incidents):
        return _stage("CVE", "in corso", "In attesa di Nikto")
    if any(incident.stage == "cve" for incident in incidents):
        return _stage("CVE", "in corso", "Correlazione in corso")
    if any(incident.cve_checked is False for incident in incidents):
        return _stage("CVE", "saltata", "Non controllate: database CVE vuoto")
    return _stage("CVE", "ok", _plural(sum(len(i.cves) for i in incidents), "CVE correlata", "CVE correlate"))


def _llm_stage(incidents: list[models.Incident]) -> PipelineStageOut:
    waiting = [incident for incident in incidents if incident.stage != "completo"]
    if waiting:
        if any(incident.id == answering() and incident.stage == "llm" for incident in waiting):
            return _stage("LLM", "in risposta", "In risposta: l'IA sta scrivendo")
        return _stage("LLM", "in corso", "In coda su Ollama" if any(i.stage == "llm" for i in waiting) else "In attesa")
    codes = ", ".join(incident_code(i.id) for i in incidents)
    if any(i.llm and i.llm.model == FALLBACK_MODEL for i in incidents):
        return _stage("LLM", "errore", f"Ollama non disponibile: report automatico · {codes}")
    slowest = max((i.llm.duration_s for i in incidents if i.llm), default=0)
    return _stage("LLM", "ok", f"{slowest:.0f} s · {codes}")


def analysis_out(incident: models.Incident) -> IncidentAnalysisOut:
    """Avanzamento di un incident ancora in analisi."""
    alone = [incident]
    return IncidentAnalysisOut(
        id=incident_code(incident.id), host=incident.host, hostname=incident.hostname, title=incident.title,
        stages=[_nikto_stage(alone), _cve_stage(alone), _llm_stage(alone)],
    )


def pipeline_out(snapshot: models.Snapshot, diff: SnapshotDiff, incidents: list[models.Incident], threshold: str) -> PipelineRunOut:
    """Stato di ogni fase per uno snapshot (RS-1.3, RS-1.4), secondo le regole di app/pipeline.py."""
    stages = [_stage("Nmap", "ok", f"{_plural(len(snapshot.hosts), 'host', 'host')} · {snapshot.duration_s:.1f} s")]
    skipped = lambda *names_notes: [_stage(name, "saltata", note) for name, note in names_notes]  # noqa: E731

    # Alla prima scansione, o con un'analisi chiesta dall'amministratore, ci sono incident anche senza variazioni.
    unchanged = diff.baseline or not diff.has_changes
    if unchanged:
        stages.append(_stage("Confronto", "ok", "Prima scansione" if diff.baseline else "Nessuna variazione"))
    if unchanged and not incidents:
        stages += skipped(("Nikto", "Storico aggiornato"), ("CVE", "—"), ("LLM", "—"), ("Notifica", "—"))
        return PipelineRunOut(snapshot_id=snapshot_code(snapshot.id), stages=stages)

    if not unchanged:
        stages.append(_stage("Confronto", "ok", _plural(diff.change_count, "variazione", "variazioni")))
    if not incidents and not any(host.opened for host in diff.hosts):
        stages += skipped(("Nikto", "Solo porte chiuse o host offline"), ("CVE", "Nessun nuovo servizio"), ("LLM", "—"), ("Notifica", "—"))
        return PipelineRunOut(snapshot_id=snapshot_code(snapshot.id), stages=stages)

    stages += [_nikto_stage(incidents), _cve_stage(incidents), _llm_stage(incidents)]
    if any(incident.stage != "completo" for incident in incidents):
        stages.append(_stage("Notifica", "in corso", "In attesa della valutazione"))
        return PipelineRunOut(snapshot_id=snapshot_code(snapshot.id), stages=stages)

    # Notifica (RS-3.3)
    over = [i for i in incidents if exceeds_threshold(i.severity, threshold)]
    pending = [i for i in over if not i.notified]
    if not over:
        stages.append(_stage("Notifica", "saltata", f"Sotto soglia ({threshold})"))
    elif not pending:
        stages.append(_stage("Notifica", "ok", f"Email inviata (soglia {threshold})"))
    elif errors := [i.notify_error for i in pending if i.notify_error]:
        stages.append(_stage("Notifica", "errore", errors[0]))
    else:
        stages.append(_stage("Notifica", "in corso", f"In invio (soglia {threshold})"))
    return PipelineRunOut(snapshot_id=snapshot_code(snapshot.id), stages=stages)


def incidents_by_snapshot(session: Session, snapshot_ids: list[int]) -> dict[int, list[models.Incident]]:
    grouped: dict[int, list[models.Incident]] = defaultdict(list)
    if snapshot_ids:
        rows = session.exec(
            select(models.Incident).options(*INCIDENT_LOAD).where(col(models.Incident.snapshot_id).in_(snapshot_ids)).order_by(col(models.Incident.id))
        ).all()
        for incident in rows:
            grouped[incident.snapshot_id].append(incident)
    return grouped


def most_severe(incidents: list[models.Incident]) -> models.Incident | None:
    return max(incidents, key=lambda i: (severity_rank(i.severity), i.score), default=None)


# ───────────── host ─────────────

def port_check(port: models.Port, incidents: list[models.Incident]) -> PortCheckOut:
    """`incidents`: quelli dell'host, dal più vecchio. Vale l'ultimo che riguarda la porta."""
    incident = next((item for item in reversed(incidents) if port.port in item.ports), None)
    if incident is None:
        return PortCheckOut(port=port.port, status="non analizzata", nikto=False)
    if incident.stage != "completo":
        return PortCheckOut(port=port.port, status="in analisi", nikto=False)
    runs = [run for run in incident.nikto_runs if run.port == port.port]  # vuoto: servizio non web
    nikto = any(run.state == "completato" for run in runs)
    complete = (nikto or not runs) and incident.cve_checked is not False
    return PortCheckOut(
        port=port.port, status="verificata" if complete else "non verificata", nikto=nikto,
        severity=incident.severity if incident.status != "risolto" else None,
    )


def hosts_overview(session: Session) -> list[HostOverviewOut]:
    """Stato attuale di ogni host: la sua scansione più recente, anche se fatta da una scansione manuale."""
    hosts = session.exec(select(models.Host)).all()
    latest = latest_scans_before(session, [host.ip for host in hosts], utcnow() + timedelta(days=1))
    incidents: dict[str, list[models.Incident]] = defaultdict(list)
    for incident in session.exec(
        select(models.Incident).options(selectinload(models.Incident.nikto_runs), defer(models.Incident.raw_nikto)).order_by(col(models.Incident.id))
    ):
        incidents[incident.host].append(incident)

    overview = []
    for host in sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip)):
        scan = latest.get(host.ip)
        if scan is None:
            continue
        mine = [incident for incident in incidents[host.ip] if incident.status != "risolto" and incident.stage == "completo"]
        worst = most_severe(mine)
        overview.append(HostOverviewOut(
            ip=host.ip,
            hostname=host.hostname,
            role=host.role,
            # Nmap conosce solo online/offline: "warning" = raggiungibile con incident aperti.
            status="warning" if scan.status == "online" and mine else scan.status,
            latency_ms=scan.latency_ms,
            ports=[PortOut.model_validate(port) for port in scan.ports],
            last_seen=host.last_seen,
            open_incidents=len(mine),
            max_severity=worst.severity if worst else None,
            port_checks=[port_check(port, incidents[host.ip]) for port in scan.ports],
        ))
    return overview
