"""Modelli di Ollama gestiti dalla dashboard: elenco, download con avanzamento e rimozione.

Ollama non ha accesso a Internet (RNF-5). I download li fa un secondo Ollama, il servizio ollama-download:
sta solo sulla rete "uscita", usa lo stesso volume dei modelli e non riceve mai dati della rete monitorata,
soltanto il nome del modello. Appena il download finisce, il modello è visibile anche all'altro.
"""

import json
import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

log = logging.getLogger("cyberdash.models")

OLLAMA_PULL_URL = os.environ.get("OLLAMA_PULL_URL", "http://ollama-download:11434")

# Modelli provati con CyberDash: (nome, descrizione, dimensione del download in byte).
CATALOG = (
    ("qwen3.5:9b", "Il modello predefinito, il più grande dei tre", 6_550_000_000),
    ("qwen3:8b", "Un po' più leggero", 5_230_000_000),
    ("llama3.1:8b", "Il più piccolo da scaricare", 4_920_000_000),
)


def with_tag(model: str) -> str:
    return model if ":" in model else f"{model}:latest"


class DownloadBusy(RuntimeError):
    """È già in corso il download di un altro modello."""


class DownloadError(RuntimeError):
    """Download non riuscito, con un messaggio per l'utente."""


@dataclass
class Download:
    model: str
    on_done: Callable[[], None] | None  # eseguita a download riuscito
    phase: str = "avvio"  # avvio | download | verifica
    percent: int | None = None
    completed: int = 0
    total: int = 0
    error: str | None = None
    active: bool = True
    stop: threading.Event = field(default_factory=threading.Event)


class ModelDownloads:
    """Un download alla volta, in un thread. Lo stato resta in memoria: se il backend si riavvia, il download si ferma."""

    def __init__(self, url: str = OLLAMA_PULL_URL, *, transport: httpx.BaseTransport | None = None):
        self.url, self.transport = url, transport
        self._lock = threading.Lock()
        self._current: Download | None = None

    def current(self) -> Download | None:
        """Download in corso, oppure l'ultimo se è fallito."""
        return self._current

    def start(self, model: str, on_done: Callable[[], None] | None = None) -> Download:
        with self._lock:
            running = self._current
            if running is not None and running.active:
                if running.model != model or running.stop.is_set():
                    raise DownloadBusy(running.model)
                running.on_done = on_done
                return running
            self._current = download = Download(model, on_done)
        threading.Thread(target=self._run, args=(download,), name="download-modello", daemon=True).start()
        return download

    def cancel(self) -> bool:
        """Ferma il download in corso. False se non ce n'è uno."""
        download = self._current
        if download is None or not download.active:
            return False
        download.stop.set()
        return True

    def forget_choice(self) -> None:
        """L'utente ha scelto un altro modello: a download finito non si cambia più quello in uso."""
        if self._current is not None:
            self._current.on_done = None

    def _run(self, download: Download) -> None:
        log.info("download del modello %s avviato", download.model)
        try:
            self._pull(download)
            if not download.stop.is_set():
                if (on_done := download.on_done) is not None:
                    on_done()
                log.info("modello %s scaricato", download.model)
        except DownloadError as error:
            download.error = str(error)
        except httpx.ConnectError:
            download.error = "Il servizio ollama-download non risponde: avvialo con docker compose up -d."
        except httpx.HTTPError as error:
            download.error = f"Download interrotto: {error or type(error).__name__}"
        except Exception:
            log.exception("download di %s", download.model)
            download.error = "Download non riuscito: vedi il log del backend."
        finally:
            if download.stop.is_set():
                download.error = None
                log.info("download del modello %s annullato", download.model)
            elif download.error:
                log.warning("download del modello %s non riuscito: %s", download.model, download.error)
            download.active = False

    def _pull(self, download: Download) -> None:
        layers: dict[str, tuple[int, int]] = {}
        # Durante la verifica di un modello grande Ollama può tacere per minuti.
        timeout = httpx.Timeout(600, connect=5)
        with httpx.Client(base_url=self.url, timeout=timeout, transport=self.transport) as client:
            with client.stream("POST", "/api/pull", json={"model": download.model, "stream": True}) as response:
                if response.status_code >= 400:
                    response.read()
                    raise DownloadError(f"Download non riuscito: {response.text[:200]}")
                status = ""
                for line in response.iter_lines():
                    if download.stop.is_set():
                        return  # chiudendo la connessione Ollama si ferma e tiene la parte già scaricata
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    if "error" in event:
                        raise DownloadError(f"Download non riuscito: {event['error']}")
                    status = event.get("status", "")
                    if event.get("total"):
                        layers[event.get("digest", status)] = (event.get("completed", 0), event["total"])
                        download.completed = sum(done for done, _ in layers.values())
                        download.total = sum(total for _, total in layers.values())
                        percent = min(99, int(100 * download.completed / download.total))
                        download.percent, download.phase = max(download.percent or 0, percent), "download"
                    elif status.startswith(("verifying", "writing")):
                        download.phase = "verifica"
        if status != "success" and not download.stop.is_set():
            raise DownloadError("Download interrotto: riprova, riparte da dove era arrivato.")
