"""POST /chat: domande all'LLM locale sui dati di CyberDash (pagina "Chiedi al modello")."""

from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import Field

from .. import chat, models
from ..schemas import ApiModel
from .deps import ChatTransportDep, SessionDep
from .views import hosts_overview

router = APIRouter(tags=["chat"])


class ChatMessageIn(ApiModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=8000)


class ChatIn(ApiModel):
    subject: str = Field(default="", max_length=45)  # "INC-0001", un IP dell'inventario, oppure vuoto: tutta la rete
    messages: list[ChatMessageIn] = Field(min_length=1, max_length=100)


@router.post("/chat")
def ask(body: ChatIn, session: SessionDep, transport: ChatTransportDep) -> StreamingResponse:
    """Risposta in streaming: un evento JSON per riga (vedi chat.reply)."""
    if body.messages[-1].role != "user":
        raise HTTPException(422, "L'ultimo messaggio deve essere una domanda.")
    history = [message.model_dump() for message in body.messages]
    questions = [item["content"] for item in history if item["role"] == "user"]
    try:
        context = chat.build_context(session, hosts_overview(session), body.subject, questions)
    except chat.UnknownSubject as error:
        raise HTTPException(404, f"{error} non esiste più: scegli un altro argomento.") from error
    model = session.get(models.Settings, 1).ollama_model
    session.close()  # la risposta può durare minuti
    return StreamingResponse(
        chat.reply(model, chat.build_messages(context, history), transport=transport),
        media_type="application/x-ndjson", headers={"Cache-Control": "no-store"},
    )
