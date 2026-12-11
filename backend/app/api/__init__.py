"""API REST per la dashboard (RS-3.2).

Gli endpoint ricalcano le funzioni di ui/cyberdash/lib/api.ts e le Server Action di
ui/cyberdash/app/actions.ts; il formato JSON è quello di ui/cyberdash/lib/types.ts.
"""

from fastapi import APIRouter

from . import engine, incidents, inventory, scans, settings

router = APIRouter()
for module in (settings, inventory, incidents, scans, engine):
    router.include_router(module.router)
