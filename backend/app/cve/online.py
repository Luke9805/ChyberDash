"""Aggiornamento del database CVE dalla dashboard (Impostazioni): controllo su NVD e import con avanzamento.

L'import gira in un processo separato, un feed alla volta (python -m app.cve.update --feed <nome>): legge
centinaia di MB e nel processo del backend rallenterebbe le API. Ogni feed è una transazione: se ci si ferma
a metà, quelli già importati restano validi.
"""

import logging
import subprocess
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.engine import Engine

from ..jobqueue import DATA_DIR
from . import debian
from .db import feed, init_cve_db
from .update import FIRST_YEAR, feed_meta, feed_path

log = logging.getLogger("cyberdash.cve")

# Il feed "modified" contiene le modifiche degli ultimi 8 giorni: oltre, qualcuna andrebbe persa.
MODIFIED_COVERS = timedelta(days=7)
BACKEND_DIR = Path(__file__).resolve().parents[2]


def stored_feeds(engine: Engine) -> dict[str, tuple[str, datetime]]:
    """Feed importati: nome → (SHA-256, data di import)."""
    init_cve_db(engine)
    with engine.connect() as connection:
        rows = connection.execute(select(feed.c.name, feed.c.sha256, feed.c.imported_at)).all()
    return {name: (sha256, datetime.fromisoformat(imported)) for name, sha256, imported in rows}


def missing_years(stored: dict, now: datetime) -> list[str]:
    return [str(year) for year in range(FIRST_YEAR, now.year + 1) if str(year) not in stored]


def feeds_to_update(stored: dict, now: datetime | None = None) -> list[str]:
    """Di solito solo "modified", più le annate mancanti e, una volta al giorno, i dati Debian.
    Dopo più di una settimana servono tutte le annate."""
    now = now or datetime.now(timezone.utc)
    recent = "modified" in stored and now - stored["modified"][1] <= MODIFIED_COVERS
    years = missing_years(stored, now) if recent else [str(year) for year in range(FIRST_YEAR, now.year + 1)]
    fresh = debian.FEED in stored and now - stored[debian.FEED][1] < debian.REFRESH
    # "modified" dopo le annate: contiene le correzioni più recenti.
    return [*years, "modified", *([] if fresh else [debian.FEED])]


@dataclass(frozen=True)
class Check:
    available: bool
    size_bytes: int  # da scaricare, compressi


def check(engine: Engine, *, fetch: Callable[[str], dict[str, str] | None] = feed_meta) -> Check:
    """Confronta i feed importati con quelli pubblicati: scarica solo le impronte, pochi byte l'una. Solleva OSError."""
    stored = stored_feeds(engine)
    names = feeds_to_update(stored)
    with ThreadPoolExecutor(4) as pool:
        metas = dict(zip(names, pool.map(fetch, names)))
    changed = [meta for name, meta in metas.items() if meta and meta.get("sha256", "").upper() != stored.get(name, ("",))[0]]
    return Check(bool(changed), sum(int(meta.get("gzSize", 0)) for meta in changed))


def import_command(name: str) -> list[str]:
    return [sys.executable, "-m", "app.cve.update", "--feed", name]


@dataclass
class Update:
    feeds: list[str]
    done: int = 0
    error: str | None = None
    active: bool = True
    stop: threading.Event = field(default_factory=threading.Event)
    process: subprocess.Popen | None = None


class CveUpdates:
    """Un aggiornamento alla volta, in un thread. Lo stato resta in memoria."""

    def __init__(self, *, command: Callable[[str], list[str]] = import_command):
        self.command = command
        self._lock = threading.Lock()
        self._current: Update | None = None

    def current(self) -> Update | None:
        """Aggiornamento in corso, oppure l'ultimo concluso."""
        return self._current

    def start(self, feeds: list[str]) -> bool:
        """False se ce n'è già uno in corso."""
        with self._lock:
            if self._current is not None and self._current.active:
                return False
            self._current = update = Update(feeds)
        threading.Thread(target=self._run, args=(update,), name="aggiornamento-cve", daemon=True).start()
        return True

    def cancel(self) -> bool:
        with self._lock:
            update = self._current
            if update is None or not update.active:
                return False
            update.stop.set()
            if update.process is not None:
                update.process.terminate()  # il feed in corso viene annullato dalla transazione
            return True

    def _run(self, update: Update) -> None:
        try:
            for name in update.feeds:
                with self._lock:
                    if update.stop.is_set():
                        break
                    update.process = subprocess.Popen(
                        self.command(name), cwd=BACKEND_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace",
                    )
                _, output = update.process.communicate()
                if update.stop.is_set():
                    break
                if update.process.returncode != 0:
                    lines = output.strip().splitlines()
                    log.error("aggiornamento CVE, feed %s: %s", name, "\n".join(lines[-15:]))
                    # L'ultima riga del comando inizia con data e ora.
                    update.error = lines[-1].partition("aggiornamento interrotto: ")[2] if lines else ""
                    update.error = update.error or "import non riuscito, vedi il log del backend"
                    break
                update.done += 1
        except Exception:
            log.exception("aggiornamento CVE")
            update.error = "errore imprevisto, vedi il log del backend"
        finally:
            for name in update.feeds:  # un processo fermato a metà lascia il file scaricato
                path = feed_path(name, DATA_DIR / "cve" / "feeds")
                for leftover in (path, path.with_name(f".{path.name}.tmp")):
                    leftover.unlink(missing_ok=True)
            update.active = False
            log.info("aggiornamento CVE %s: %d feed su %d", "annullato" if update.stop.is_set() else "fallito" if update.error else "completato",
                     update.done, len(update.feeds))
