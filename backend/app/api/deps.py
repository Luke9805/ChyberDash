"""Dipendenze comuni delle API: si possono sostituire nei test (app.dependency_overrides)."""

from pathlib import Path
from typing import Annotated

import httpx
from fastapi import Depends
from sqlalchemy.engine import Engine
from sqlmodel import Session

from .. import jobqueue
from ..cve.db import cve_engine
from ..db import get_session
from ..llm import OLLAMA_URL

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
    }


def get_ollama_probe():
    return probe_ollama


DataDirDep = Annotated[Path, Depends(get_data_dir)]
CveEngineDep = Annotated[Engine, Depends(get_cve_engine)]
OllamaProbeDep = Annotated[object, Depends(get_ollama_probe)]
