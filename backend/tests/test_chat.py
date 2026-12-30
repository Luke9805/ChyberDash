"""Chat con l'LLM locale (POST /chat): dati passati al modello, streaming, turni con il worker."""

import asyncio
import json
import threading

import httpx
import pytest
from sqlmodel import Session

from app import chat, llm, models
from app.api import deps
from app.main import app
from test_api import client, cve_engine, data, probe, run_lab  # noqa: F401  (fixture condivise)
from test_llm import GOOD_ANSWER, chat_reply, ollama


def pieces(*texts, **last) -> str:
    events = [{"message": {"content": text}, "done": False} for text in texts]
    return "\n".join(json.dumps(event) for event in [*events, {"message": {"content": ""}, "done": True} | last])


@pytest.fixture
def model(client):  # noqa: F811
    """Ollama finto: model["body"] è l'ultima richiesta, model["answer"] la risposta (testo, codice HTTP o errore)."""
    state = {"answer": pieces("Ciao", " mondo")}

    def handler(request):
        state["body"] = json.loads(request.content)
        answer = state["answer"]
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer) if isinstance(answer, int) else httpx.Response(200, text=answer)

    app.dependency_overrides[deps.get_chat_transport] = lambda: httpx.MockTransport(handler)
    return state


def ask(client, *messages, subject=""):  # noqa: F811
    roles = ("user", "assistant")
    body = {"subject": subject, "messages": [{"role": roles[i % 2], "content": text} for i, text in enumerate(messages)]}
    response = client.post("/chat", json=body)
    return [json.loads(line) for line in response.text.splitlines()] if response.status_code == 200 else response


def system(model) -> str:
    return model["body"]["messages"][0]["content"].split("DATI DI CYBERDASH\n")[1]


def test_streaming(client, model):  # noqa: F811
    events = ask(client, "Cosa fa la porta 80?")
    assert events[0] == {"type": "reading"}
    assert "".join(event["text"] for event in events if event["type"] == "text") == "Ciao mondo"
    assert events[-1]["type"] == "done" and events[-1]["model"] == "qwen3.5:9b"
    assert events[-1]["unknownCves"] == [] and not events[-1]["truncated"]
    body = model["body"]
    assert body["stream"] and body["think"] is False and body["options"]["num_ctx"] == llm.NUM_CTX
    assert body["messages"][-1] == {"role": "user", "content": "Cosa fa la porta 80?"}
    assert system(model) == "Rete: 0 dispositivi.\nNessun incident."
    assert not llm.inference.locked()


def test_the_model_sees_the_chosen_subject(client, model, engine, data, cve_engine):  # noqa: F811
    run_lab(engine, data, cve_engine)
    ask(client, "Com'è messa la rete?")
    network = system(model)
    assert "172.30.99.10" in network and "8080/http" in network and "- INC-0001: " in network
    assert "80/http (nginx 1.27.5) [non analizzata]" in network and "CVE-2021-23017" not in network

    ask(client, "Spiegami", subject="INC-0001")
    detail = system(model)
    assert "CVE-2021-23017, CVSS 7.7" in detail and "Nikto: completato" in detail and "consiglio (" in detail
    assert "Rete:" not in detail

    ask(client, "Che porte ha?", subject="172.30.99.10")
    assert system(model).startswith("Host 172.30.99.10") and "- 8080/http" in system(model)

    # Un incident nominato in una domanda precedente resta nei dati.
    ask(client, "Parlami di inc-1", "Certo.", "E come lo risolvo?")
    assert "CVE-2021-23017" in system(model) and "Rete:" in system(model)
    assert "Host 172.30.99.1" not in chat.build_context(Session(engine), [], "", ["172.30.99.100 e INC-0099"])
    assert ask(client, "?", subject="INC-0099").status_code == 404


def test_the_prompt_always_fits(client, model, engine):  # noqa: F811
    with Session(engine) as session:
        session.add(models.Snapshot(id=1, kind="periodica", profile="servizi", target="x", duration_s=1))
        session.commit()
        session.add(models.Incident(
            id=1, snapshot_id=1, host="10.0.0.1", ports=[80], title="t" * 500, severity="alta",
            nikto=[models.NiktoFinding(port=80, path="/" * 500, description="d" * 2000) for _ in range(40)],
            cves=[models.CveMatch(cve_id=f"CVE-2020-{1000 + i}", cvss=9, severity="critica", product="p", version="1", summary="s" * 2000) for i in range(40)],
        ))
        session.commit()
    ask(client, *["x" * 1500] * 9, subject="INC-0001")
    messages = model["body"]["messages"]
    assert len(messages[0]["content"]) < len(chat.SYSTEM_PROMPT) + chat.CONTEXT_CHARS + 50
    assert [item["role"] for item in messages[1:]] == ["user"]  # il messaggio dell'assistente senza la sua domanda si scarta


def test_validation(client, model):  # noqa: F811
    assert ask(client, "domanda", "risposta").status_code == 422
    assert client.post("/chat", json={"messages": []}).status_code == 422
    assert client.post("/chat", json={"messages": [{"role": "system", "content": "x"}]}).status_code == 422


def test_invented_cves_and_cut_answers_are_reported(client, model):  # noqa: F811
    model["answer"] = pieces("Vedi CVE-2020-", "9999 e CVE-2019-1111", done_reason="length")
    done = ask(client, "Cos'è CVE-2019-1111?")[-1]
    assert done["unknownCves"] == ["CVE-2020-9999"] and done["truncated"]


@pytest.mark.parametrize("answer, message", [
    (404, "non è scaricato"), (500, "errore (500)"), (httpx.ConnectError("refused"), "non risponde"),
    (json.dumps({"message": {"content": "a"}, "done": False}), "si è interrotta"), (json.dumps({"error": "x"}), "errore"),
])
def test_errors(client, model, answer, message):  # noqa: F811
    model["answer"] = answer
    last = ask(client, "?")[-1]
    assert last["type"] == "error" and message in last["text"]
    assert not llm.inference.locked()


def test_the_chat_waits_for_the_incident_and_goes_first(engine, data, cve_engine, client):  # noqa: F811
    run_lab(engine, data, cve_engine, evaluate=False)
    asked, finish, done = threading.Event(), threading.Event(), []

    def slow(body):
        asked.set()
        assert finish.wait(5)
        return chat_reply(GOOD_ANSWER)

    worker = llm.LlmWorker(engine, ollama(slow)[0])
    thread = threading.Thread(target=lambda: done.append(worker.run_once()))
    thread.start()
    assert asked.wait(5)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=pieces("ok")))

    async def scenario():
        stream = chat.reply("m", [{"role": "user", "content": "?"}], transport=transport, tick_s=0.02)
        assert json.loads(await anext(stream)) == {"type": "waiting", "incident": "INC-0001"}
        assert worker.run_once() is None  # una chat aspetta: nessun altro incident
        finish.set()
        return [json.loads(line)["type"] async for line in stream]

    types = asyncio.run(scenario())
    thread.join(5)
    assert done == [1] and types[-1] == "done"


def test_closing_the_browser_stops_the_model():
    closed = []

    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield json.dumps({"message": {"content": "a"}, "done": False}).encode() + b"\n"
            try:
                await asyncio.sleep(30)
            finally:
                closed.append(True)

    async def scenario():
        transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=Endless()))
        stream = chat.reply("m", [{"role": "user", "content": "?"}], transport=transport, tick_s=0.02)
        async for line in stream:
            if '"a"' in line:
                break
        assert llm.inference.locked()
        await stream.aclose()
        await asyncio.sleep(0.05)

    asyncio.run(scenario())
    assert closed and not llm.inference.locked()
