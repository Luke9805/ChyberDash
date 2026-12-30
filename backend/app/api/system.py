"""POST /system/reset: ripristino di CyberDash, solo per l'amministratore e con la sua password."""

from fastapi import APIRouter, HTTPException
from pydantic import Field

from ..auth import throttle, verify_password
from ..reset import ResetError, factory_reset
from ..schemas import ApiModel
from .deps import CurrentUserDep, DataDirDep, SessionDep

router = APIRouter(prefix="/system", tags=["sistema"])


class ResetIn(ApiModel):
    password: str = Field(min_length=1, max_length=256)


@router.post("/reset", status_code=204)
def reset(body: ResetIn, user: CurrentUserDep, session: SessionDep, data_dir: DataDirDep) -> None:
    """Cancella tutti i dati. Non basta la sessione aperta: serve di nuovo la password dell'amministratore."""
    if not user.is_admin:
        raise HTTPException(403, "Solo l'amministratore può ripristinare CyberDash.")
    username = user.username
    if wait := throttle.retry_after(username):
        raise HTTPException(429, f"Troppi tentativi falliti: riprova tra {-(-wait // 60)} min.", headers={"Retry-After": str(wait)})
    if not verify_password(body.password, user.password_hash):
        throttle.failed(username)
        raise HTTPException(422, "La password non è corretta.")
    throttle.succeeded(username)
    engine = session.get_bind()
    session.close()  # una lettura aperta impedirebbe di svuotare il WAL
    try:
        factory_reset(engine, data_dir)
    except ResetError as error:
        raise HTTPException(500, str(error)) from error
