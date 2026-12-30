"""API REST per la dashboard (RS-3.2).

Gli endpoint ricalcano le funzioni di ui/cyberdash/lib/api.ts e le Server Action di
ui/cyberdash/app/actions.ts; il formato JSON è quello di ui/cyberdash/lib/types.ts.
"""

from fastapi import APIRouter, Depends

from . import auth_routes, chat, cve, engine, incidents, inventory, notifications, ollama, scans, settings, system
from .deps import require_user

router = APIRouter()
router.include_router(auth_routes.router)  # /auth/login e /auth/setup sono pubblici, /auth/me e /auth/password no
# Tutto il resto richiede un utente autenticato (RS-3.1).
protected = APIRouter(dependencies=[Depends(require_user)])
for module in (settings, inventory, incidents, scans, engine, notifications, ollama, chat, cve, system):
    protected.include_router(module.router)
router.include_router(protected)
