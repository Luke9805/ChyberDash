import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI

from .db import init_db

SCANS = Path("/data/scans")
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Crea le tabelle mancanti e le impostazioni di default al primo avvio.
    init_db()
    yield


app = FastAPI(title="CyberDash backend", lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/scans")
def list_scans():
    return {
        "nmap": sorted(f.name for f in (SCANS / "incoming").glob("*.xml")),
        "nikto": sorted(f.name for f in (SCANS / "nikto").glob("*.xml")),
    }


@app.get("/ai/test")
def ai_test():
    r = httpx.post(
        f"{OLLAMA_URL}/api/generate",
        json={
            "model": OLLAMA_MODEL,
            "prompt": (
                "Sei un analista di sicurezza. Dato questo servizio: nginx 1.27.5 "
                "porta 80, con intestazione X-Frame-Options assente. "
                "Rispondi SOLO in JSON con i campi: spiegazione, mitigazione."
            ),
            "stream": False,
            "think": False,
            "keep_alive": "30m",
        },
        timeout=300,
    )
    r.raise_for_status()
    return {"risposta": r.json()["response"]}