"""Modelli di Ollama dalla dashboard: elenco, download con avanzamento, annullamento e rimozione (/models)."""

import json
import threading
import time

import httpx
import pytest

from app import llm, reset
from app.api import deps
from app.main import app
from app.ollama_models import ModelDownloads
from test_api import client, cve_engine, data, probe  # noqa: F401  (fixture condivise)


class FakePull(httpx.SyncByteStream):
    """Risposta di /api/pull: una riga JSON per evento. Un Event nella lista ferma il download finché non viene attivato."""

    def __init__(self, events):
        self.events, self.closed = events, False

    def __iter__(self):
        for event in self.events:
            if isinstance(event, threading.Event):
                assert event.wait(5)
            else:
                yield json.dumps(event).encode() + b"\n"

    def close(self):
        self.closed = True


def layer(completed: int, digest: str = "a", total: int = 1000) -> dict:
    return {"status": f"pulling {digest}", "digest": digest, "total": total, "completed": completed}


END = [{"status": "verifying sha256 digest"}, {"status": "success"}]


@pytest.fixture
def pull(client):  # noqa: F811
    """pull(eventi): prepara la risposta del servizio di download."""
    state = {}

    def handler(request):
        state["request"] = json.loads(request.content)
        if isinstance(state["stream"], Exception):
            raise state["stream"]
        return httpx.Response(200, stream=state["stream"])

    downloads = ModelDownloads("http://finto", transport=httpx.MockTransport(handler))
    app.dependency_overrides[deps.get_model_downloads] = lambda: downloads

    def prepare(events):
        state["stream"] = events if isinstance(events, Exception) else FakePull(events)
        return state

    prepare.downloads = downloads
    return prepare


def wait(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "tempo scaduto"
        time.sleep(0.01)


def listing(client) -> dict:  # noqa: F811
    return {item["name"]: item for item in client.get("/models").json()}


def in_use(client) -> str:  # noqa: F811
    return client.get("/settings").json()["ollamaModel"]


def use(client, model):  # noqa: F811
    return client.post("/models/use", json={"model": model})


def test_list_and_use_an_installed_model(client, probe, pull):  # noqa: F811
    probe.state["result"] = {"available": ["qwen3.5:9b", "mistral:latest"], "loaded": [], "sizes": {"mistral:latest": 4}}
    items = listing(client)
    assert list(items) == ["qwen3.5:9b", "qwen3:8b", "llama3.1:8b", "mistral:latest"]
    assert items["qwen3.5:9b"]["status"] == "scaricato" and items["qwen3.5:9b"]["inUse"]
    assert items["qwen3:8b"]["status"] == "non scaricato" and items["mistral:latest"]["sizeBytes"] == 4
    assert use(client, "mistral").status_code == 202  # senza tag = latest
    assert in_use(client) == "mistral:latest"
    assert use(client, "registro.example/altro:1").status_code == 422
    probe.state["result"] = ConnectionError("refused")
    assert client.get("/models").status_code == 503


def test_download_then_activate(client, pull):  # noqa: F811
    gate, end = threading.Event(), threading.Event()
    state = pull([{"status": "pulling manifest"}, layer(400), gate, layer(1000), layer(0, "b", 1000), *END[:1], end, *END[1:]])
    assert use(client, "qwen3:8b").status_code == 202
    wait(lambda: listing(client)["qwen3:8b"]["progress"] == 40)
    item = listing(client)["qwen3:8b"]
    assert item["status"] == "in download" and item["downloadedBytes"] == 400
    assert state["request"] == {"model": "qwen3:8b", "stream": True}
    assert in_use(client) == "qwen3.5:9b"  # fino alla fine resta quello di prima
    assert use(client, "qwen3:8b").status_code == 202  # ripetuto: stesso download
    assert use(client, "llama3.1:8b").status_code == 409
    gate.set()
    wait(lambda: listing(client)["qwen3:8b"]["status"] == "in verifica")
    assert listing(client)["qwen3:8b"]["progress"] == 99  # la barra non torna indietro
    end.set()
    wait(lambda: not pull.downloads.current().active)
    assert in_use(client) == "qwen3:8b"


def test_choosing_another_model_during_the_download(client, pull):  # noqa: F811
    gate = threading.Event()
    pull([layer(1), gate, *END])
    use(client, "qwen3:8b")
    assert use(client, "qwen3.5:9b").status_code == 202
    gate.set()
    wait(lambda: not pull.downloads.current().active)
    assert in_use(client) == "qwen3.5:9b"


def test_reset_during_the_download(client, pull, monkeypatch):  # noqa: F811
    gate = threading.Event()
    pull([layer(1), gate, *END])
    use(client, "qwen3:8b")
    monkeypatch.setattr(reset, "_generation", reset.generation() + 1)
    gate.set()
    wait(lambda: not pull.downloads.current().active)
    assert in_use(client) == "qwen3.5:9b"


def test_cancel_the_download(client, pull):  # noqa: F811
    assert client.post("/models/stop").status_code == 409
    gate = threading.Event()
    state = pull([layer(100), gate, layer(200), *END])
    use(client, "qwen3:8b")
    wait(lambda: listing(client)["qwen3:8b"]["progress"] == 10)
    assert client.post("/models/stop").status_code == 202
    assert listing(client)["qwen3:8b"]["status"] == "annullamento"
    gate.set()
    wait(lambda: not pull.downloads.current().active)
    item = listing(client)["qwen3:8b"]
    assert state["stream"].closed and item["status"] == "non scaricato" and item["error"] is None
    assert in_use(client) == "qwen3.5:9b"


@pytest.mark.parametrize("events, message", [
    ([layer(10), {"error": "no space left on device"}], "no space left on device"),
    ([layer(10)], "riprova"),
    (httpx.ConnectError("refused"), "ollama-download non risponde"),
])
def test_failed_download(client, pull, events, message):  # noqa: F811
    pull(events)
    use(client, "qwen3:8b")
    wait(lambda: not pull.downloads.current().active)
    item = listing(client)["qwen3:8b"]
    assert item["status"] == "non scaricato" and message in item["error"]
    assert in_use(client) == "qwen3.5:9b"
    pull([layer(1000), *END])  # si può riprovare
    use(client, "qwen3:8b")
    wait(lambda: in_use(client) == "qwen3:8b")


def test_remove(client, pull):  # noqa: F811
    removed = []
    app.dependency_overrides[deps.get_model_remover] = lambda: removed.append

    def remove(model):
        return client.post("/models/remove", json={"model": model}).status_code

    assert remove("qwen3:8b") == 404  # non scaricato
    with llm.inference:
        assert remove("qwen3.5:9b") == 409
    assert remove("qwen3.5:9b") == 204 and removed == ["qwen3.5:9b"]


def test_saving_the_settings_keeps_the_model(client, probe, pull):  # noqa: F811
    probe.state["result"] = {"available": ["qwen3:8b"], "loaded": []}
    use(client, "qwen3:8b")
    body = client.get("/settings").json()
    del body["ollamaModel"]
    assert client.put("/settings", json=body | {"intervalMin": 20}).json()["ollamaModel"] == "qwen3:8b"
