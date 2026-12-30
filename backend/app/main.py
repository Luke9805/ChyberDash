import asyncio
import logging
import os
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import Depends, FastAPI
from sqlmodel import Session

from .api import router as api_router
from .api.deps import get_mailer, require_user
from .auth import ensure_admin
from .cve.db import cve_engine, init_cve_db
from .db import engine, init_db
from .jobqueue import DATA_DIR
from .llm import LlmWorker, OllamaClient
from .notify import Notifier
from .retention import RetentionWorker
from .watcher import QueueWatcher

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Crea le tabelle mancanti e le impostazioni di default al primo avvio.
    init_db()
    with Session(engine) as session:
        ensure_admin(session)  # primo amministratore da ADMIN_USER / ADMIN_PASSWORD
    init_cve_db(cve_engine)  # vuoto finché non si esegue python -m app.cve.update
    # Il watcher legge la coda su file degli scanner; WATCHER_ENABLED=0 lo disattiva (test, sviluppo).
    tasks = []
    if os.environ.get("WATCHER_ENABLED", "1") != "0":
        watcher = QueueWatcher(
            engine,
            DATA_DIR,
            cve_engine=cve_engine,
            nikto_timeout_s=float(os.environ.get("NIKTO_TIMEOUT_S", "1800")),
        )
        tasks.append(asyncio.create_task(watcher.run_forever(float(os.environ.get("WATCHER_INTERVAL_S", "5")))))
        # Valutazione LLM in un task separato: un'inferenza lunga non blocca l'import delle scansioni.
        llm_worker = LlmWorker(engine, OllamaClient(OLLAMA_URL))
        tasks.append(asyncio.create_task(llm_worker.run_forever()))
        # Notifiche email sopra soglia (RS-3.3), anch'esse in un task separato.
        tasks.append(asyncio.create_task(Notifier(engine, get_mailer()).run_forever()))
        # Conservazione dei dati (RNF-10): all'avvio e poi ogni ora cancella ciò che supera retentionDays.
        retention = RetentionWorker(engine, DATA_DIR)
        tasks.append(asyncio.create_task(retention.run_forever(float(os.environ.get("RETENTION_INTERVAL_S", "3600")))))
    yield
    for task in tasks:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="CyberDash backend", lifespan=lifespan)
app.include_router(api_router)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ai/test", dependencies=[Depends(require_user)])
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