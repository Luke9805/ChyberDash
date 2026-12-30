"""Lettura della coda su file: dagli XML degli scanner al database (Fase 2).

A ogni giro il watcher:
1. aggiorna /data/config/scan.json dalle impostazioni;
2. importa gli XML di Nmap completi (snapshot + confronto + regole della pipeline)
   e, se ci sono servizi nuovi, apre gli incident e scrive i job per Nikto;
3. importa gli XML di Nikto e i job falliti, e chiude le attese troppo lunghe;
4. fa avanzare gli incident che non aspettano più Nikto alla fase "cve";
5. correla i servizi degli incident in fase "cve" con il database CVE offline, calcola punteggio e
   gravità (scoring.py) e li passa alla fase "llm", gestita da llm.LlmWorker.

Gli XML importati finiscono in scans/archive/, quelli illeggibili in scans/failed/.
"""

import asyncio
import logging
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlmodel import Session, col, select

from . import jobqueue, models, reset
from .cve.db import cve_count
from .cve.match import correlate_incident
from .models import utcnow
from .parsers.nikto import NiktoParseError, parse_nikto_xml
from .parsers.nmap import IncompleteScanError, NmapParseError, parse_nmap_xml
from .pipeline import AnalysisTarget, PipelinePlan, plan_pipeline
from .scoring import apply_score
from .snapshots import save_scan

log = logging.getLogger("cyberdash.watcher")

NMAP_NAME = re.compile(r"^(periodica|manuale)-(rapida|servizi|completa)-")


@dataclass
class TickReport:
    """Cosa è successo in un giro: utile per i log e per i test."""

    snapshots: list[int] = field(default_factory=list)
    incidents: list[int] = field(default_factory=list)
    nikto_done: list[str] = field(default_factory=list)
    nikto_failed: list[str] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)  # file spostati in scans/failed
    cves: dict[int, int] = field(default_factory=dict)  # incident → CVE trovate

    def __bool__(self) -> bool:
        return any((self.snapshots, self.incidents, self.nikto_done, self.nikto_failed, self.rejected, self.cves))


def kind_and_profile(filename: str) -> tuple[str, str]:
    """periodica-servizi-123.xml → ("periodica", "servizi"). Altri nomi: scansione lanciata a mano."""
    match = NMAP_NAME.match(filename)
    return (match.group(1), match.group(2)) if match else ("manuale", "servizi")


NO_ANSWER = "nessuna risposta da scanner-nikto"


def incident_title(host: str, targets: list[AnalysisTarget], *, requested: bool = False) -> str:
    """Titolo provvisorio; l'analisi delle fasi successive può riscriverlo."""
    if len(targets) == 1:
        port = targets[0].port
        detail = " ".join(part for part in (port.product, port.version) if part)
        service = f"{port.port}/{port.service or port.protocol}" + (f" ({detail})" if detail else "")
        return f"{'Servizio già presente' if requested else 'Nuovo servizio'} su {host}: {service}"
    services = ", ".join(f"{t.port.port}/{t.port.service or t.port.protocol}" for t in targets)
    return f"{'Servizi già presenti' if requested else 'Nuovi servizi'} su {host}: {services}"


def nikto_summary(run: models.NiktoRun, scan) -> str:
    """Testo leggibile in stile console di Nikto, mostrato nella scheda "Nikto" della dashboard."""
    lines = [f"+ Target: {run.host}:{run.port}{' (SSL)' if run.ssl else ''}"]
    if scan.banner:
        lines.append(f"+ Server: {scan.banner}")
    lines += [f"+ {item.method} {item.path}: {item.description}" for item in scan.items]
    duration = f"{scan.duration_s:.0f} s" if scan.duration_s is not None else "durata sconosciuta"
    lines.append(f"+ {len(scan.items)} rilievi, {duration}")
    if scan.duration_s is not None and scan.duration_s >= jobqueue.NIKTO_MAXTIME_S:
        lines.append("+ Limite di tempo raggiunto: alcuni controlli non sono stati eseguiti (NIKTO_MAXTIME)")
    return "\n".join(lines)


class QueueWatcher:
    def __init__(
        self,
        engine: Engine,
        data_dir: Path = jobqueue.DATA_DIR,
        *,
        cve_engine: Engine | None = None,
        incomplete_grace_s: float = 600,
        nikto_timeout_s: float = 1800,
    ):
        self.engine = engine
        self.data = data_dir
        self.cve_engine = cve_engine  # None o database vuoto: si prosegue senza CVE
        self._warned_empty_cve_db = False
        # Un XML di Nmap ancora incompleto dopo questo tempo è considerato rotto.
        self.incomplete_grace_s = incomplete_grace_s
        # Oltre questo tempo senza risposta da scanner-nikto si prosegue senza Nikto.
        self.nikto_timeout_s = nikto_timeout_s

    # ───────────── percorsi ─────────────

    @property
    def incoming(self) -> Path:
        return self.data / "scans" / "incoming"

    @property
    def nikto_out(self) -> Path:
        return self.data / "scans" / "nikto"

    def _move(self, path: Path, *parts: str) -> None:
        target = self.data.joinpath("scans", *parts)
        target.mkdir(parents=True, exist_ok=True)
        os.replace(path, target / path.name)

    # ───────────── giro completo ─────────────

    def run_once(self) -> TickReport:
        with reset.lock:  # mai a metà di un ripristino
            return self._tick()

    def _tick(self) -> TickReport:
        report = TickReport()
        with Session(self.engine) as session:
            settings = session.get(models.Settings, 1)
            if settings is not None and jobqueue.sync_scan_config(settings, self.data):
                log.info("configurazione degli scanner aggiornata: %s", settings.target_subnets or "nessuna sottorete")

        for path in self._pending(self.incoming):
            self._ingest_nmap(path, report)
        for path in self._pending(self.nikto_out):
            if path.name.startswith("nikto-"):  # gli altri XML sono scansioni lanciate a mano: restano lì
                self._ingest_nikto(path, report)
        self._collect_failed_nikto(report)
        self._expire_nikto(report)
        self._advance_incidents()
        self._correlate_cves(report)
        return report

    async def run_forever(self, interval_s: float = 5) -> None:
        log.info("watcher avviato su %s (ogni %s s)", self.data, interval_s)
        while True:
            try:
                report = await asyncio.to_thread(self.run_once)
                if report:
                    log.info("%s", report)
            except Exception:  # un errore non deve fermare il servizio (RNF-6)
                log.exception("errore nel watcher")
            await asyncio.sleep(interval_s)

    @staticmethod
    def _pending(directory: Path) -> list[Path]:
        """XML completi in ordine di arrivo (i .tmp nascosti degli scanner non corrispondono a *.xml)."""
        if not directory.is_dir():
            return []
        files = [path for path in directory.glob("*.xml") if path.is_file() and not path.name.startswith(".")]
        return sorted(files, key=lambda path: (path.stat().st_mtime, path.name))

    # ───────────── Nmap ─────────────

    def _ingest_nmap(self, path: Path, report: TickReport) -> None:
        try:
            scan = parse_nmap_xml(path)
        except IncompleteScanError as error:
            if time.time() - path.stat().st_mtime > self.incomplete_grace_s:
                log.warning("%s: %s, spostato in scans/failed", path.name, error)
                self._move(path, "failed")
                report.rejected.append(path.name)
            return  # altrimenti si riprova al giro successivo
        except NmapParseError as error:
            log.warning("%s: %s, spostato in scans/failed", path.name, error)
            self._move(path, "failed")
            report.rejected.append(path.name)
            return

        kind, profile = kind_and_profile(path.name)
        runs: list[models.NiktoRun] = []
        with Session(self.engine) as session:
            already = session.exec(select(models.Snapshot.id).where(models.Snapshot.source_file == path.name)).first()
            if already is not None:
                # Il backend si è fermato dopo aver salvato ma prima di archiviare il file.
                self._move(path, "archive", "nmap")
                return
            snapshot, diff = save_scan(session, scan, kind=kind, profile=profile, source_file=path.name, commit=False)
            plan = plan_pipeline(diff, scan.hosts)
            incidents, runs = self._open_incidents(session, snapshot, plan, already_open=diff.baseline)
            session.commit()
            report.snapshots.append(snapshot.id)
            report.incidents += [incident.id for incident in incidents]
            log.info("snapshot S-%s da %s: %s", snapshot.id, path.name, plan.reason)

            # I job si scrivono solo dopo il commit: lo scanner non deve trovare job di incident inesistenti.
            for run in runs:
                try:
                    jobqueue.enqueue_nikto(run, self.data)
                except OSError as error:
                    run.state, run.error, run.finished_at = "fallito", f"job non scritto: {error}", utcnow()
                    report.nikto_failed.append(run.name)
            session.commit()
        self._move(path, "archive", "nmap")

    @staticmethod
    def _open_incidents(session: Session, snapshot: models.Snapshot, plan: PipelinePlan, *, already_open: bool = False):
        """Un incident per host con servizi nuovi o modificati (alla prima scansione: tutti quelli aperti), più un job Nikto per ogni servizio web."""
        by_host: dict[str, list[AnalysisTarget]] = defaultdict(list)
        for target in plan.analysis:
            by_host[target.host].append(target)
        jobs_by_host = defaultdict(list)
        for job in plan.nikto_jobs:
            jobs_by_host[job.host].append(job)

        incidents, runs = [], []
        for host, targets in by_host.items():
            jobs = jobs_by_host[host]
            incident = models.Incident(
                snapshot_id=snapshot.id,
                created_at=snapshot.taken_at,
                host=host,
                ports=sorted({target.port.port for target in targets}),
                title=incident_title(host, targets, requested=already_open),
                requested=already_open,
                severity="bassa",  # provvisoria: la calcolano le fasi CVE/LLM
                score=0,
                stage="nikto" if jobs else "cve",
            )
            incident.nikto_runs = [
                models.NiktoRun(name=jobqueue.new_nikto_name(), host=job.host, port=job.port, ssl=job.ssl) for job in jobs
            ]
            session.add(incident)
            incidents.append(incident)
            runs += incident.nikto_runs
        session.flush()
        return incidents, runs

    # ───────────── Nikto ─────────────

    def _ingest_nikto(self, path: Path, report: TickReport) -> None:
        with Session(self.engine) as session:
            run = session.exec(select(models.NiktoRun).where(models.NiktoRun.name == path.stem)).first()
            if run is None or run.state != "in coda":
                # Job sconosciuto (database ricreato) o arrivato dopo il timeout: non lo si collega a nulla.
                self._move(path, "archive", "nikto")
                return
            try:
                scan = parse_nikto_xml(path)
            except NiktoParseError as error:
                run.state, run.error, run.finished_at = "fallito", str(error), utcnow()
                session.commit()
                log.warning("%s: %s, spostato in scans/failed", path.name, error)
                self._move(path, "failed")
                report.nikto_failed.append(run.name)
                return

            incident = run.incident
            for item in scan.items:
                reference = f"OSVDB-{item.osvdb}" if item.osvdb else f"Nikto {item.test_id}"
                incident.nikto.append(models.NiktoFinding(port=run.port, path=item.path, description=item.description, reference=reference))
            summary = nikto_summary(run, scan)
            incident.raw_nikto = f"{incident.raw_nikto}\n\n{summary}" if incident.raw_nikto else summary
            incident.nikto_run = True
            run.state, run.finished_at = "completato", utcnow()
            if scan.duration_s is not None and scan.duration_s >= jobqueue.NIKTO_MAXTIME_S:
                run.error = "limite di tempo raggiunto: controlli non completati"
            session.commit()
            report.nikto_done.append(run.name)
            log.info("%s: %d rilievi per INC-%04d (%s:%s)", run.name, len(scan.items), incident.id, run.host, run.port)
        self._move(path, "archive", "nikto")

    def _collect_failed_nikto(self, report: TickReport) -> None:
        """Job che lo scanner ha rifiutato o non è riuscito a completare, oppure bloccati dalla dashboard."""
        jobs = self.data / "jobs" / "nikto"
        errors = {path.stem: "scansione Nikto fallita (vedi status/nikto-last-error.log)" for path in jobs.glob("failed/nikto-*.json")}
        errors |= {path.stem: models.NIKTO_STOPPED for path in jobs.glob("cancelled/nikto-*.json")}
        if not errors:
            return
        with Session(self.engine) as session:
            runs = session.exec(
                select(models.NiktoRun).where(col(models.NiktoRun.name).in_(list(errors)), models.NiktoRun.state == "in coda")
            ).all()
            for run in runs:
                run.state, run.error, run.finished_at = "fallito", errors[run.name], utcnow()
                report.nikto_failed.append(run.name)
            session.commit()

    def _expire_nikto(self, report: TickReport) -> None:
        """Job senza risposta. Finché scanner-nikto ne conclude altri, quelli in coda aspettano solo il loro turno."""
        cutoff = utcnow() - timedelta(seconds=self.nikto_timeout_s)
        with Session(self.engine) as session:
            finished = session.exec(
                select(models.NiktoRun.error).where(models.NiktoRun.state != "in coda", col(models.NiktoRun.finished_at) >= cutoff)
            ).all()
            if any(not (error or "").startswith(NO_ANSWER) for error in finished):
                return
            runs = session.exec(
                select(models.NiktoRun).where(models.NiktoRun.state == "in coda", models.NiktoRun.created_at < cutoff)
            ).all()
            for run in runs:
                minutes = round(self.nikto_timeout_s / 60)
                run.state, run.error, run.finished_at = "fallito", f"{NO_ANSWER} entro {minutes} min", utcnow()
                report.nikto_failed.append(run.name)
            session.commit()

    def _advance_incidents(self) -> None:
        """Gli incident che non aspettano più nessun job Nikto passano alla correlazione CVE."""
        with Session(self.engine) as session:
            waiting = session.exec(select(models.Incident).where(models.Incident.stage == "nikto")).all()
            for incident in waiting:
                if all(run.state != "in coda" for run in incident.nikto_runs):
                    incident.stage = "cve"
            session.commit()

    def _correlate_cves(self, report: TickReport) -> None:
        with Session(self.engine) as session:
            waiting = session.exec(select(models.Incident).where(models.Incident.stage == "cve")).all()
            if not waiting:
                return
            available = self.cve_engine is not None and cve_count(self.cve_engine) > 0
            if not available and not self._warned_empty_cve_db:
                log.warning("database CVE vuoto: gli incident proseguono senza CVE (si scarica da Impostazioni o con python -m app.cve.update)")
                self._warned_empty_cve_db = True
            if available:
                self._warned_empty_cve_db = False
                with self.cve_engine.connect() as connection:
                    for incident in waiting:
                        report.cves[incident.id] = correlate_incident(session, connection, incident)
            for incident in waiting:
                incident.cve_checked = available
                apply_score(incident)
                incident.stage = "llm"
            session.commit()
