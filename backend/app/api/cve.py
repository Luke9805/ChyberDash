"""/cve: stato e aggiornamento del database CVE offline (pagina Impostazioni)."""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from ..cve.db import cve_count
from ..cve.online import feeds_to_update, missing_years, stored_feeds
from ..schemas import CveCheckOut, CveStatusOut
from .deps import CveCheckDep, CveEngineDep, CveUpdatesDep

log = logging.getLogger("cyberdash.cve")
router = APIRouter(prefix="/cve", tags=["database CVE"])


@router.get("", response_model=CveStatusOut, response_model_by_alias=True)
def cve_status(engine: CveEngineDep, updates: CveUpdatesDep):
    stored = stored_feeds(engine)
    now = datetime.now(timezone.utc)
    update = updates.current()
    running = update is not None and update.active
    return CveStatusOut(
        count=cve_count(engine),
        updated_at=max((imported for _, imported in stored.values()), default=None),
        # L'annata in corso può non essere ancora pubblicata, nei primi giorni di gennaio.
        complete=not [year for year in missing_years(stored, now) if year != str(now.year)],
        status=("annullamento" if update.stop.is_set() else "in corso") if running else "fermo",
        current_feed=update.feeds[min(update.done, len(update.feeds) - 1)] if running else None,
        done=update.done if running else 0,
        total=len(update.feeds) if running else 0,
        error=update.error if update is not None else None,
    )


@router.post("/check", response_model=CveCheckOut, response_model_by_alias=True)
def check_updates(engine: CveEngineDep, check: CveCheckDep):
    """Chiede a NVD e a Debian se ci sono dati più recenti. Non scarica le CVE e non invia nulla sulla rete monitorata."""
    try:
        result = check(engine)
    except OSError as error:
        log.warning("controllo aggiornamenti CVE: %s", error)
        raise HTTPException(502, "NVD o Debian non rispondono: controlla il collegamento a Internet e riprova.") from error
    return CveCheckOut(available=result.available, size_bytes=result.size_bytes)


@router.post("/update", status_code=202)
def start_update(engine: CveEngineDep, updates: CveUpdatesDep) -> None:
    if not updates.start(feeds_to_update(stored_feeds(engine))):
        raise HTTPException(409, "Un aggiornamento è già in corso.")


@router.post("/stop", status_code=202)
def stop_update(updates: CveUpdatesDep) -> None:
    if not updates.cancel():
        raise HTTPException(409, "Nessun aggiornamento in corso.")
