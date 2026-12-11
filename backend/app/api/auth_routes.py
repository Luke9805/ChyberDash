"""Login e sessione (RS-3.1). Il token va inviato come "Authorization: Bearer <token>"."""

from fastapi import APIRouter, HTTPException
from pydantic import Field

from ..auth import WeakPassword, authenticate, create_token, set_password, throttle, verify_password
from ..schemas import ApiModel, UtcDatetime
from .deps import CurrentUserDep, SessionDep

router = APIRouter(prefix="/auth", tags=["accesso"])


class LoginIn(ApiModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SessionOut(ApiModel):
    token: str
    expires_at: UtcDatetime
    username: str


class UserOut(ApiModel):
    username: str


class PasswordChangeIn(ApiModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


@router.post("/login", response_model=SessionOut, response_model_by_alias=True)
def login(body: LoginIn, session: SessionDep):
    if wait := throttle.retry_after(body.username):
        minutes = -(-wait // 60)
        raise HTTPException(429, f"Troppi tentativi falliti: riprova tra {minutes} min.", headers={"Retry-After": str(wait)})
    user = authenticate(session, body.username, body.password)
    if user is None:
        throttle.failed(body.username)
        raise HTTPException(401, "Nome utente o password errati.")  # stesso messaggio per utente inesistente
    throttle.succeeded(body.username)
    token, expires = create_token(user)
    return SessionOut(token=token, expires_at=expires, username=user.username)


@router.get("/me", response_model=UserOut, response_model_by_alias=True)
def me(user: CurrentUserDep):
    return UserOut(username=user.username)


@router.post("/password", response_model=SessionOut, response_model_by_alias=True)
def change_password(body: PasswordChangeIn, user: CurrentUserDep, session: SessionDep):
    """Cambia la password e restituisce un nuovo token: quelli precedenti non valgono più."""
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(422, "La password attuale non è corretta.")
    try:
        set_password(session, user, body.new_password)
    except WeakPassword as error:
        raise HTTPException(422, str(error)) from error
    token, expires = create_token(user)
    return SessionOut(token=token, expires_at=expires, username=user.username)
