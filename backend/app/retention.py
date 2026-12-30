"""Conservazione dei dati (RNF-10): cancella ciò che è più vecchio di `retentionDays` (al massimo 90).

Cosa si cancella:
- snapshot più vecchi del limite, con host, porte e incident collegati (rilievi Nikto, CVE,
  report dell'LLM): ci pensano le foreign key ON DELETE CASCADE del database;
- host dell'inventario non più visti online da oltre il limite;
- file archiviati nel volume: XML di Nmap e Nikto già importati o scartati, job completati o falliti.

Cosa resta:
- gli snapshot con incident ancora in analisi (Nikto, CVE o LLM): si cancellano al giro dopo la fine;
- i file in attesa di essere letti (scans/incoming, job in coda), le impostazioni, gli utenti
  e il database CVE, che non contiene dati della rete.

Dopo una pausa più lunga del limite non resta nulla da confrontare: la scansione successiva fa da
nuova baseline. È voluto, perché uno stato della rete di mesi prima non è un riferimento affidabile.

Il backend esegue la pulizia all'avvio e poi ogni RETENTION_INTERVAL_S secondi (default 1 h).
A mano: `docker compose exec backend python -m app.retention [--dry-run]`.
"""

import argparse
import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, func, text
from sqlalchemy.engine import Engine
from sqlmodel import Session, col, select

from . import jobqueue, models
from .models import utcnow

log = logging.getLogger("cyberdash.retention")

MAX_DAYS = 90  # RNF-10: limite massimo, anche se il database contenesse un valore più alto
CHUNK = 500  # id per DELETE: resta sotto il limite di variabili di SQLite

# Cartelle del volume condiviso con file già elaborati (vedi jobqueue.py e watcher.py).
FILE_AREAS = (
    ("scans", "archive", "nmap"),
    ("scans", "archive", "nikto"),
    ("scans", "failed"),
    ("scans", "nikto"),  # XML di Nikto lanciati a mano; quelli della pipeline vengono archiviati subito
    ("jobs", "nmap", "done"),
    ("jobs", "nmap", "failed"),
    ("jobs", "nmap", "cancelled"),
    ("jobs", "nikto", "done"),
    ("jobs", "nikto", "failed"),
    ("jobs", "nikto", "cancelled"),
)


@dataclass
class PurgeReport:
    days: int
    cutoff: datetime
    snapshots: int = 0
    incidents: int = 0
    hosts: int = 0
    files: int = 0
    kept_in_progress: int = 0  # snapshot vecchi tenuti perché un loro incident è ancora in analisi
    file_errors: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return any((self.snapshots, self.incidents, self.hosts, self.files))

    def summary(self) -> str:
        text_ = (
            f"oltre {self.days} giorni: {self.snapshots} snapshot, {self.incidents} incident, "
            f"{self.hosts} host, {self.files} file"
        )
        if self.kept_in_progress:
            text_ += f" ({self.kept_in_progress} snapshot tenuti: incident ancora in analisi)"
        return text_


def retention_days(session: Session) -> int:
    settings = session.get(models.Settings, 1)
    days = settings.retention_days if settings is not None else MAX_DAYS
    return max(1, min(MAX_DAYS, days))


def _count(session: Session, statement) -> int:
    return session.exec(select(func.count()).select_from(statement.subquery())).one()


def purge(engine: Engine, data_dir: Path = jobqueue.DATA_DIR, *, now: datetime | None = None, dry_run: bool = False) -> PurgeReport:
    """Cancella i dati più vecchi del limite. Con dry_run=True conta soltanto."""
    now = now or utcnow()
    with Session(engine) as session:
        days = retention_days(session)
        cutoff = now - timedelta(days=days)
        report = PurgeReport(days=days, cutoff=cutoff)

        busy = select(models.Incident.snapshot_id).where(models.Incident.stage != "completo")
        old = select(models.Snapshot.id).where(models.Snapshot.taken_at < cutoff)
        ids = list(session.exec(old.where(col(models.Snapshot.id).not_in(busy))).all())
        report.kept_in_progress = _count(session, old.where(col(models.Snapshot.id).in_(busy)))
        report.snapshots = len(ids)
        report.incidents = _count(session, select(models.Incident.id).where(col(models.Incident.snapshot_id).in_(ids))) if ids else 0
        stale_hosts = select(models.Host.ip).where(models.Host.last_seen < cutoff)
        report.hosts = _count(session, stale_hosts)

        if not dry_run:
            # DELETE in SQL: le foreign key (PRAGMA foreign_keys=ON in db.py) cancellano a cascata
            # host scansionati, porte, incident e figli senza caricarli in memoria.
            for start in range(0, len(ids), CHUNK):
                session.exec(delete(models.Snapshot).where(col(models.Snapshot.id).in_(ids[start:start + CHUNK])))
            session.exec(delete(models.Host).where(models.Host.last_seen < cutoff))
            session.commit()

    report.files = _purge_files(data_dir, cutoff.timestamp(), dry_run, report.file_errors)

    if report and not dry_run and engine.dialect.name == "sqlite":
        # Svuota il WAL nel database: con secure_delete (db.py) le pagine liberate sono già azzerate.
        with engine.connect() as connection:
            connection.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    return report


def _purge_files(data_dir: Path, cutoff_ts: float, dry_run: bool, errors: list[str]) -> int:
    """File più vecchi del limite, in base alla data di modifica (gli spostamenti non la cambiano)."""
    removed = 0
    for parts in FILE_AREAS:
        directory = data_dir.joinpath(*parts)
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            try:
                if not path.is_file() or path.stat().st_mtime >= cutoff_ts:
                    continue
                if not dry_run:
                    path.unlink()
                removed += 1
            except OSError as error:  # file sparito nel frattempo o permessi: si riprova al giro dopo
                errors.append(f"{path}: {error}")
    return removed


class RetentionWorker:
    def __init__(self, engine: Engine, data_dir: Path = jobqueue.DATA_DIR):
        self.engine = engine
        self.data = data_dir

    def run_once(self) -> PurgeReport:
        report = purge(self.engine, self.data)
        if report:
            log.info("conservazione: cancellati i dati %s", report.summary())
        for error in report.file_errors[:5]:
            log.warning("conservazione: file non cancellato: %s", error)
        return report

    async def run_forever(self, interval_s: float = 3600) -> None:
        log.info("pulizia dei dati vecchi attiva (ogni %s s)", interval_s)
        while True:
            try:
                await asyncio.to_thread(self.run_once)
            except Exception:  # un errore non deve fermare il backend (RNF-6)
                log.exception("errore nella pulizia dei dati")
            await asyncio.sleep(interval_s)


def main() -> None:
    from .db import engine, init_db

    parser = argparse.ArgumentParser(description="Cancella i dati più vecchi di retentionDays (RNF-10).")
    parser.add_argument("--dry-run", action="store_true", help="conta soltanto, senza cancellare")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    init_db(engine)
    started = time.monotonic()
    report = purge(engine, dry_run=args.dry_run)
    verb = "da cancellare" if args.dry_run else "cancellati"
    print(f"Dati {verb} {report.summary()} (limite: prima del {report.cutoff:%d/%m/%Y %H:%M} UTC, {time.monotonic() - started:.1f} s)")
    for error in report.file_errors:
        print(f"non cancellato: {error}")


if __name__ == "__main__":
    main()
