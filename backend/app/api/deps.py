"""Dipendenze comuni delle API: si possono sostituire nei test (app.dependency_overrides)."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.engine import Engine
from sqlmodel import Session

from .. import jobqueue, models
from ..auth import AuthError, user_from_token
from ..cve import online
from ..cve.db import cve_engine
from ..db import get_session
from ..llm import OLLAMA_URL
from ..notify import Mailer, SmtpConfig
from ..ollama_models import ModelDownloads

SessionDep = Annotated[Session, Depends(get_session)]


def get_data_dir() -> Path:
    return jobqueue.DATA_DIR


def get_cve_engine() -> Engine:
    return cve_engine


def probe_ollama() -> dict:
    """Modelli scaricati e modelli in memoria. Solleva httpx.HTTPError se Ollama non risponde."""
    with httpx.Client(base_url=OLLAMA_URL, timeout=1.5) as client:
        tags = client.get("/api/tags")
        tags.raise_for_status()
        running = client.get("/api/ps")
        running.raise_for_status()
    return {
        "available": [model["name"] for model in tags.json().get("models", [])],
        "loaded": [model["name"] for model in running.json().get("models", [])],
        "sizes": {model["name"]: model.get("size") for model in tags.json().get("models", [])},
    }


def get_ollama_probe():
    return probe_ollama


def remove_ollama_model(name: str) -> None:
    with httpx.Client(base_url=OLLAMA_URL, timeout=30) as client:
        client.post("/api/generate", json={"model": name, "keep_alive": 0})  # lo toglie prima dalla memoria
        client.request("DELETE", "/api/delete", json={"model": name}).raise_for_status()


def get_model_remover():
    return remove_ollama_model


@lru_cache
def get_model_downloads() -> ModelDownloads:
    return ModelDownloads()


@lru_cache
def get_mailer() -> Mailer:
    """Server SMTP dal .env (SMTP_HOST, SMTP_PORT, ...): lo stesso oggetto usato dal worker delle notifiche."""
    return Mailer(SmtpConfig.from_env())


DataDirDep = Annotated[Path, Depends(get_data_dir)]
CveEngineDep = Annotated[Engine, Depends(get_cve_engine)]
OllamaProbeDep = Annotated[object, Depends(get_ollama_probe)]
def get_chat_transport() -> httpx.AsyncBaseTransport | None:
    """None: rete vera. Nei test si sostituisce con un Ollama finto."""
    return None


@lru_cache
def get_cve_updates() -> online.CveUpdates:
    return online.CveUpdates()


def get_cve_check():
    return online.check


CveUpdatesDep = Annotated[online.CveUpdates, Depends(get_cve_updates)]
CveCheckDep = Annotated[object, Depends(get_cve_check)]
ChatTransportDep = Annotated[object, Depends(get_chat_transport)]
ModelDownloadsDep = Annotated[ModelDownloads, Depends(get_model_downloads)]
ModelRemoverDep = Annotated[object, Depends(get_model_remover)]
MailerDep = Annotated[Mailer, Depends(get_mailer)]


bearer = HTTPBearer(auto_error=False)


def require_user(
    session: Annotated[Session, Depends(get_session)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> models.User:
    """Tutte le API tranne /health, /auth/login e /auth/setup richiedono il token rilasciato dal login (RS-3.1)."""
    challenge = {"WWW-Authenticate": "Bearer"}
    if credentials is None:
        raise HTTPException(401, "Accesso richiesto", headers=challenge)
    try:
        return user_from_token(session, credentials.credentials)
    except AuthError as error:
        raise HTTPException(401, str(error), headers=challenge) from error


CurrentUserDep = Annotated[models.User, Depends(require_user)]
