"""Ripristino di CyberDash: si riparte da zero, come alla prima installazione.

Cosa si cancella: utenti, impostazioni (comprese le sottoreti autorizzate), inventario, snapshot,
incident con i loro report e tutti i file degli scanner nel volume (XML, job, log).

Cosa resta: il database CVE e i modelli di Ollama (dati pubblici, lunghi da scaricare), il file .env
e la chiave dei token. Le sessioni aperte decadono comunque, perché gli utenti non esistono più.

Il ripristino si chiede dalla dashboard con la password dell'amministratore (api/system.py).
"""

import logging
import threading
import time
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel

from . import jobqueue
from .auth import ensure_admin
from .db import default_settings

log = logging.getLogger("cyberdash.reset")

STOP_TIMEOUT_S = 10  # gli scanner controllano le richieste di blocco ogni secondo

# Chi scrive nel database i risultati di un lavoro iniziato prima (watcher, LLM, notifiche) prende
# il lock e controlla la generazione: dopo un ripristino gli id ripartono da 1, quindi un risultato
# vecchio finirebbe sull'incident nuovo con lo stesso id.
lock = threading.RLock()
_generation = 0


def generation() -> int:
    """Aumenta a ogni ripristino."""
    return _generation


class ResetError(RuntimeError):
    """Ripristino non riuscito: il database non è stato toccato."""


def _stop_scans(data_dir: Path, timeout_s: float) -> set[str]:
    """Svuota le code e blocca le scansioni in corso. Restituisce gli id di quelle non ancora ferme."""
    deadline = time.monotonic() + timeout_s
    while True:
        active = jobqueue.active_scans(data_dir)
        for scan in active:
            if not scan.stopping:
                try:
                    jobqueue.request_stop(scan.id, data_dir)
                except (jobqueue.UnknownScan, jobqueue.ScanFinished):
                    pass  # finita nel frattempo
        if not active:
            return set()
        if time.monotonic() >= deadline:
            return {scan.id for scan in active}
        time.sleep(0.2)


def _delete_files(data_dir: Path, still_running: set[str]) -> int:
    """Cancella i file ma non le cartelle: gli scanner le creano solo all'avvio."""
    files = [path for area in ("scans", "jobs") for path in (data_dir / area).rglob("*") if path.is_file()]
    files += (data_dir / "status").glob("*.log")  # contengono indirizzi della rete; gli heartbeat restano
    removed = 0
    for path in files:
        # La richiesta di blocco deve restare finché lo scanner non la legge.
        if path.name == ".gitkeep" or (path.suffix == ".cancel" and path.stem in still_running):
            continue
        path.unlink(missing_ok=True)
        removed += 1
    return removed


def factory_reset(engine: Engine, data_dir: Path = jobqueue.DATA_DIR, *, stop_timeout_s: float = STOP_TIMEOUT_S) -> None:
    """Cancella tutto e ricrea le impostazioni di default. Solleva ResetError se i file non si possono cancellare."""
    global _generation
    with lock:
        settings = default_settings()
        try:
            # Prima si tolgono le sottoreti agli scanner, così non parte una nuova scansione periodica.
            jobqueue.sync_scan_config(settings, data_dir)
            still_running = _stop_scans(data_dir, stop_timeout_s)
            # I file prima del database: un XML rimasto verrebbe importato nel database nuovo.
            files = _delete_files(data_dir, still_running)
        except OSError as error:
            log.exception("ripristino interrotto")
            raise ResetError("Ripristino non riuscito: impossibile cancellare i file nel volume dei dati.") from error
        if still_running:
            log.warning("ripristino: scansioni non ancora ferme: %s", ", ".join(sorted(still_running)))

        with Session(engine) as session:
            for table in reversed(SQLModel.metadata.sorted_tables):  # prima i figli, poi i padri
                session.connection().execute(table.delete())
            session.add(settings)
            session.commit()
            _generation += 1
            ensure_admin(session)  # come al primo avvio, se nel .env c'è ADMIN_PASSWORD
        if engine.dialect.name == "sqlite":
            # Anche il WAL va svuotato, altrimenti i dati cancellati restano leggibili nel file.
            with engine.connect() as connection:
                connection.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    log.warning("ripristino completato: database svuotato, %d file cancellati", files)
