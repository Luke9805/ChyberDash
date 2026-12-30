"""Prova delle notifiche email dalla pagina Impostazioni (RS-3.3)."""

from typing import Optional

from fastapi import APIRouter, HTTPException

from .. import models
from ..notify import NotifyError, parse_recipients, test_message
from ..schemas import ApiModel
from .deps import MailerDep, SessionDep

router = APIRouter(tags=["notifiche"])


class TestEmailIn(ApiModel):
    # Destinatario da provare prima di salvare le impostazioni; vuoto = quello salvato.
    target: Optional[str] = None


class TestEmailOut(ApiModel):
    message: str


@router.post("/notifications/test", response_model=TestEmailOut, response_model_by_alias=True)
def send_test_email(body: TestEmailIn, session: SessionDep, mailer: MailerDep):
    """Invia subito un'email di prova. 422: configurazione incompleta; 502: il server SMTP ha rifiutato o non risponde."""
    target = body.target if body.target and body.target.strip() else session.get(models.Settings, 1).notify_target
    try:
        recipients = parse_recipients(target)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    if not recipients:
        raise HTTPException(422, "Indica almeno un destinatario.")
    if not mailer.config.configured:
        raise HTTPException(422, "Server SMTP non configurato: impostare SMTP_HOST nel .env e riavviare il backend.")
    try:
        mailer.send(test_message(recipients, mailer.config))
    except NotifyError as error:
        raise HTTPException(502, str(error)) from error
    return TestEmailOut(message=f"Email di prova inviata a {', '.join(recipients)}.")
