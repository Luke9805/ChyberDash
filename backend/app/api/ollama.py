"""/models: scelta, download e rimozione dei modelli di Ollama (pagina Impostazioni)."""

from fastapi import APIRouter, HTTPException
from pydantic import Field
from sqlalchemy.engine import Engine
from sqlmodel import Session

from .. import models, reset
from ..llm import inference
from ..ollama_models import CATALOG, DownloadBusy, with_tag
from ..schemas import ApiModel, OllamaModelOut
from .deps import ModelDownloadsDep, ModelRemoverDep, OllamaProbeDep, SessionDep

router = APIRouter(prefix="/models", tags=["modelli"])


class ModelIn(ApiModel):
    model: str = Field(min_length=1, max_length=200)


def installed_models(probe) -> dict[str, int | None]:
    """Modelli scaricati → dimensione in byte."""
    try:
        info = probe()
    except Exception as error:  # connessione rifiutata, timeout, risposta non valida
        raise HTTPException(503, "Ollama non risponde: controlla che il container sia avviato.") from error
    sizes = info.get("sizes", {})
    return {with_tag(name): sizes.get(name) for name in info.get("available", [])}


def activate(engine: Engine, model: str, generation: int) -> None:
    with reset.lock, Session(engine) as session:
        if generation != reset.generation():
            return  # CyberDash ripristinato durante il download
        session.get(models.Settings, 1).ollama_model = model
        session.commit()


@router.get("", response_model=list[OllamaModelOut], response_model_by_alias=True)
def list_models(session: SessionDep, probe: OllamaProbeDep, downloads: ModelDownloadsDep):
    """I modelli provati con CyberDash, poi gli altri già scaricati e quello in uso."""
    installed = installed_models(probe)
    in_use = with_tag(session.get(models.Settings, 1).ollama_model)
    catalog = {name: (description, size) for name, description, size in CATALOG}
    download = downloads.current()
    result = []
    for name in dict.fromkeys([*catalog, *sorted(installed), in_use]):
        description, size = catalog.get(name, ("Aggiunto a mano", None))
        item = OllamaModelOut(
            name=name, description=description, size_bytes=installed.get(name) or size,
            status="scaricato" if name in installed else "non scaricato", in_use=name == in_use,
        )
        if download is not None and download.model == name:
            if download.active:
                item.status = "annullamento" if download.stop.is_set() else "in verifica" if download.phase == "verifica" else "in download"
                item.progress, item.downloaded_bytes = download.percent, download.completed
            elif name not in installed:
                item.error = download.error
        result.append(item)
    return result


@router.post("/use", status_code=202)
def use_model(body: ModelIn, session: SessionDep, probe: OllamaProbeDep, downloads: ModelDownloadsDep) -> None:
    """Usa un modello. Se manca lo scarica: fino alla fine del download resta in uso quello di prima."""
    name = with_tag(body.model.strip())
    engine, generation = session.get_bind(), reset.generation()
    if name in installed_models(probe):
        downloads.forget_choice()
        session.close()
        activate(engine, name, generation)
        return
    if name not in {item[0] for item in CATALOG}:
        raise HTTPException(422, "Modello non disponibile: scegline uno dell'elenco.")
    try:
        downloads.start(name, lambda: activate(engine, name, generation))
    except DownloadBusy as error:
        raise HTTPException(409, f"È già in corso il download di {error}: attendi la fine o annullalo.") from error


@router.post("/stop", status_code=202)
def stop_download(downloads: ModelDownloadsDep) -> None:
    """Annulla il download in corso. Se si riprova, riparte da dove era arrivato."""
    if not downloads.cancel():
        raise HTTPException(409, "Nessun download in corso.")


@router.post("/remove", status_code=204)
def remove_model(body: ModelIn, session: SessionDep, probe: OllamaProbeDep, remove: ModelRemoverDep) -> None:
    """Cancella un modello dal disco. Quello in uso si può togliere, ma non mentre sta rispondendo."""
    name = with_tag(body.model.strip())
    if name not in installed_models(probe):
        raise HTTPException(404, "Modello non scaricato.")
    if inference.locked() and name == with_tag(session.get(models.Settings, 1).ollama_model):
        raise HTTPException(409, "Il modello sta rispondendo: riprova tra poco.")
    try:
        remove(name)
    except Exception as error:
        raise HTTPException(502, f"Modello non rimosso: {error}") from error
