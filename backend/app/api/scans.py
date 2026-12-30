"""Scansione manuale (EI "avvio scansione manuale") ed elenco dei file degli scanner."""

import json
import re
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from sqlmodel import col, select

from .. import jobqueue, models
from ..schemas import ActiveScanOut, ScanJobOut, ScanOutputOut, ScanRequestIn, ScanStopOut, snapshot_code
from .deps import DataDirDep, SessionDep

router = APIRouter(tags=["scansioni"])

JOB_ID = re.compile(r"^m\d+-[0-9a-f]{6}$")  # formato di jobqueue.enqueue_nmap()


def with_names(target: str, names: dict[str, str]) -> str:
    """"192.168.1.6:80" → "192.168.1.6:80 (nome)", per i bersagli che sono singoli host dell'inventario."""
    labels = []
    for item in target.split(", "):
        item = item.removesuffix("/32")
        name = names.get(item) or names.get(item.rpartition(":")[0])
        labels.append(f"{item} ({name})" if name else item)
    return ", ".join(labels)


@router.get("/scans", response_model=list[ActiveScanOut], response_model_by_alias=True)
def list_active_scans(session: SessionDep, data_dir: DataDirDep):
    """Scansioni in corso e in coda (periodiche, manuali e Nikto) con l'avanzamento stimato."""
    names = {ip: name for ip, name in session.exec(select(models.Host.ip, models.Host.hostname)) if name}
    return [
        ActiveScanOut(
            id=scan.id, scanner=scan.scanner, kind=scan.kind, target=with_names(scan.target, names), profile=scan.profile, status=scan.status,
            progress=scan.progress.percent, phase=scan.progress.phase, stopping=scan.stopping,
            started_at=datetime.fromtimestamp(scan.started_at, timezone.utc) if scan.started_at is not None else None,
        )
        for scan in jobqueue.active_scans(data_dir)
    ]


@router.post("/scans/{scan_id}/stop", status_code=202, response_model=ScanStopOut, response_model_by_alias=True)
def stop_scan(scan_id: str, data_dir: DataDirDep):
    """Blocca una scansione in corso (lo scanner la ferma entro un paio di secondi) o la toglie dalla coda.

    I risultati parziali vengono scartati: nessuno snapshot. Un incident in attesa di Nikto prosegue senza.
    """
    try:
        return ScanStopOut(id=scan_id, status=jobqueue.request_stop(scan_id, data_dir))
    except jobqueue.UnknownScan as error:
        raise HTTPException(404, "Scansione non trovata") from error
    except jobqueue.ScanFinished as error:
        raise HTTPException(409, "La scansione è già terminata.") from error


@router.get("/scans/{scan_id}/output", response_model=ScanOutputOut, response_model_by_alias=True)
def scan_output(scan_id: str, data_dir: DataDirDep):
    """Output grezzo di Nikto mentre lavora. A scansione finita si trova nell'incident (rawNikto)."""
    try:
        return ScanOutputOut(text=jobqueue.nikto_output(scan_id, data_dir))
    except jobqueue.UnknownScan as error:
        raise HTTPException(404, "Nikto non sta eseguendo questa scansione.") from error


@router.get("/scans/files")
def list_scan_files(data_dir: DataDirDep):
    """File XML nel volume condiviso: in attesa di import, archiviati e scartati (utile per il debug)."""
    scans = data_dir / "scans"

    def names(*parts: str) -> list[str]:
        return sorted(f.name for f in scans.joinpath(*parts).glob("*.xml"))

    return {
        "nmap": names("incoming"),
        "nikto": names("nikto"),
        "archivio": {"nmap": names("archive", "nmap"), "nikto": names("archive", "nikto")},
        "scartati": names("failed"),
    }


@router.post("/scans", status_code=202, response_model=ScanJobOut, response_model_by_alias=True)
def start_scan(body: ScanRequestIn, session: SessionDep, data_dir: DataDirDep):
    """Accoda una scansione manuale. Il bersaglio deve stare dentro le sottoreti autorizzate (RNF-5).

    La scansione è asincrona: lo stato si segue con GET /scans/{id}.
    """
    settings = session.get(models.Settings, 1)
    if not settings.target_subnets:
        raise HTTPException(422, "Nessuna sottorete autorizzata: configurala nelle impostazioni.")
    target = body.target.strip()
    # Si accetta anche il nome di un host già nell'inventario.
    known = session.exec(select(models.Host).where(models.Host.hostname == target)).first()
    if known is not None:
        target = known.ip
    try:
        job_id = jobqueue.enqueue_nmap(target, body.profile, settings.target_subnets, data_dir)
    except jobqueue.UnauthorizedTarget as error:
        raise HTTPException(422, f"{error} ({', '.join(settings.target_subnets)}).") from error
    return job_status(session, data_dir, job_id)


@router.get("/scans/{job_id}", response_model=ScanJobOut, response_model_by_alias=True)
def get_scan(job_id: str, session: SessionDep, data_dir: DataDirDep):
    if not JOB_ID.match(job_id):  # niente percorsi arbitrari nel volume
        raise HTTPException(404, "Scansione non trovata")
    return job_status(session, data_dir, job_id)


def job_status(session, data_dir, job_id: str) -> ScanJobOut:
    """Lo stato si ricava da dove si trova il file del job (vedi scanner-nmap/scan-loop.sh)."""
    base = data_dir / "jobs" / "nmap"
    places = [
        (base / f"{job_id}.json", "in coda"),
        (base / f"{job_id}.running", "in corso"),
        (base / "done" / f"{job_id}.json", "completata"),
        (base / "failed" / f"{job_id}.json", "fallita"),
        (base / "cancelled" / f"{job_id}.json", "interrotta"),
    ]
    # Due giri: lo scanner può spostare il file proprio mentre lo si cerca.
    for _ in range(2):
        for path, status in places:
            try:
                job = json.loads(path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                continue
            except ValueError:
                job = {}
            snapshot_id = None
            if status == "completata":
                # Lo scanner ha finito; la scansione è "completata" quando il backend ha importato l'XML.
                pattern = f"manuale-%-{job_id}.xml"
                imported = session.exec(select(models.Snapshot.id).where(col(models.Snapshot.source_file).like(pattern))).first()
                if imported is not None:
                    snapshot_id = snapshot_code(imported)
                elif list((data_dir / "scans" / "failed").glob(f"manuale-*-{job_id}.xml")):
                    status = "fallita"  # XML scartato dal watcher
                else:
                    status = "in corso"
            profile = job.get("profile") if job.get("profile") in jobqueue.PROFILES else "servizi"
            return ScanJobOut(id=job_id, target=str(job.get("target", "")), profile=profile, status=status, snapshot_id=snapshot_id)
    raise HTTPException(404, "Scansione non trovata")
