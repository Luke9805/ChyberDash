"""GET/PUT /settings: impostazioni di sistema (pagina Impostazioni della dashboard)."""

from fastapi import APIRouter, Body
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .. import jobqueue, models
from ..schemas import SettingsSchema
from .deps import DataDirDep, SessionDep

router = APIRouter(tags=["impostazioni"])

# Messaggi in italiano, gli stessi della validazione della dashboard (ui/cyberdash/app/actions.ts).
FIELD_MESSAGES = {
    "intervalMin": "Intervallo tra 5 e 1440 minuti.",
    "targetSubnets": "Usa la notazione CIDR, ad es. 192.168.1.0/24.",
    "notifyThreshold": "Soglia non valida.",
    "notifyChannel": "Canale di notifica non valido.",
    "notifyTarget": "Destinatario non valido.",
    "ollamaModel": "Indica il modello Ollama.",
    "retentionDays": "Massimo 90 giorni (GDPR).",
}


def field_errors(error: ValidationError) -> dict[str, str]:
    """Errori Pydantic → {campo: messaggio}, come SaveResult.errors della dashboard."""
    errors: dict[str, str] = {}
    for item in error.errors():
        field = str(item["loc"][0]) if item["loc"] else "_"
        if item["type"] == "missing":
            message = "Campo obbligatorio."
        elif item["msg"].startswith("Value error, "):
            message = item["msg"].removeprefix("Value error, ")  # messaggio scritto da noi nello schema
        else:
            message = FIELD_MESSAGES.get(field, item["msg"])
        errors.setdefault(field, message)
    return errors


@router.get("/settings", response_model=SettingsSchema, response_model_by_alias=True)
def get_settings(session: SessionDep):
    return SettingsSchema.model_validate(session.get(models.Settings, 1))


@router.put(
    "/settings",
    response_model=SettingsSchema,
    response_model_by_alias=True,
    responses={422: {"description": "Campi non validi: {\"errors\": {campo: messaggio}}"}},
)
def put_settings(session: SessionDep, data_dir: DataDirDep, payload: dict = Body(...)):
    settings = session.get(models.Settings, 1)
    # Il modello si sceglie con POST /models/use: se manca resta quello attuale.
    payload.setdefault("ollamaModel", settings.ollama_model)
    try:
        incoming = SettingsSchema.model_validate(payload)
    except ValidationError as error:
        return JSONResponse(status_code=422, content={"errors": field_errors(error)})

    for name, value in incoming.model_dump().items():
        setattr(settings, name, value)
    session.commit()
    session.refresh(settings)
    # Lo scanner riceve subito le nuove sottoreti (il watcher lo farebbe comunque entro pochi secondi).
    jobqueue.sync_scan_config(settings, data_dir)
    return SettingsSchema.model_validate(settings)
