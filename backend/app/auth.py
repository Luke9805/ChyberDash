"""Autenticazione degli amministratori (RS-3.1).

- Password salvate solo come hash scrypt (libreria standard: lento e costoso in memoria,
  quindi resistente agli attacchi con GPU), con sale casuale per utente.
- Dopo il login il backend rilascia un token JWT firmato (HS256) con scadenza; la dashboard lo
  conserva in un cookie httpOnly e lo inoltra al backend in ogni richiesta.
- Il token contiene un'impronta dell'hash della password: cambiando password, i token già
  rilasciati smettono di valere.
- Dopo 5 tentativi falliti in 15 minuti l'utente viene bloccato per 15 minuti.

Finché non esiste nessun utente, il primo amministratore si crea dalla dashboard (pagina /setup)
oppure all'avvio da ADMIN_USER e ADMIN_PASSWORD (.env). Gli altri si gestiscono con:
    python -m app.auth create-user <nome>
    python -m app.auth set-password <nome>
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import logging
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import jwt
from sqlalchemy import func
from sqlmodel import Session, select

from . import jobqueue, models

log = logging.getLogger("cyberdash.auth")

PASSWORD_MIN_LENGTH = 12
TOKEN_HOURS = float(os.environ.get("AUTH_TOKEN_HOURS", "8"))
ALGORITHM = "HS256"

# scrypt: n = 2^15, r = 8 → circa 32 MB di memoria e ~0,1 s per tentativo.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
SCRYPT_MAXMEM = 64 * 1024 * 1024

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60


class AuthError(Exception):
    """Token mancante, scaduto, alterato o non più valido."""


class WeakPassword(ValueError):
    pass


class SetupDone(Exception):
    """Esiste già un utente: la configurazione iniziale non è più disponibile."""


# ───────────── password ─────────────

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=SCRYPT_MAXMEM)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), maxmem=SCRYPT_MAXMEM, dklen=len(expected)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def check_password_strength(password: str) -> None:
    if len(password) < PASSWORD_MIN_LENGTH:
        raise WeakPassword(f"La password deve avere almeno {PASSWORD_MIN_LENGTH} caratteri.")
    if password.strip() != password:
        raise WeakPassword("La password non può iniziare o finire con spazi.")


@lru_cache
def _dummy_hash() -> str:
    # Verificare comunque un hash quando l'utente non esiste: i tempi di risposta non rivelano i nomi validi.
    return hash_password(secrets.token_urlsafe(16))


def authenticate(session: Session, username: str, password: str) -> models.User | None:
    user = session.exec(select(models.User).where(models.User.username == username.strip())).first()
    if user is None:
        verify_password(password, _dummy_hash())
        return None
    return user if verify_password(password, user.password_hash) else None


# ───────────── token ─────────────

@lru_cache
def get_secret() -> str:
    """AUTH_SECRET dal .env; altrimenti una chiave casuale salvata in data/auth/secret.key (solo root può leggerla)."""
    if secret := os.environ.get("AUTH_SECRET"):
        if len(secret) < 32:
            raise RuntimeError("AUTH_SECRET deve avere almeno 32 caratteri (es. openssl rand -base64 48)")
        return secret
    path = jobqueue.DATA_DIR / "auth" / "secret.key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(".secret.key.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secrets.token_urlsafe(48))
        try:
            os.link(tmp, path)  # non sovrascrive una chiave creata nel frattempo da un altro processo
        except FileExistsError:
            pass
        tmp.unlink(missing_ok=True)
        log.info("chiave per i token creata in %s", path)
    return path.read_text().strip()


def password_fingerprint(user: models.User) -> str:
    return hashlib.sha256(user.password_hash.encode()).hexdigest()[:16]


def create_token(user: models.User) -> tuple[str, datetime]:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=TOKEN_HOURS)
    claims = {"sub": user.username, "uid": user.id, "pwd": password_fingerprint(user), "iat": now, "exp": expires}
    return jwt.encode(claims, get_secret(), algorithm=ALGORITHM), expires


def user_from_token(session: Session, token: str) -> models.User:
    try:
        claims = jwt.decode(token, get_secret(), algorithms=[ALGORITHM], options={"require": ["exp", "iat", "uid", "pwd"]})
    except jwt.ExpiredSignatureError as error:
        raise AuthError("Sessione scaduta: accedi di nuovo.") from error
    except jwt.InvalidTokenError as error:
        raise AuthError("Sessione non valida: accedi di nuovo.") from error
    user = session.get(models.User, claims["uid"])
    if user is None or not hmac.compare_digest(claims["pwd"], password_fingerprint(user)):
        raise AuthError("Sessione non più valida: accedi di nuovo.")
    return user


# ───────────── tentativi falliti ─────────────

class LoginThrottle:
    """Blocca un nome utente dopo troppi tentativi falliti (in memoria: si azzera al riavvio)."""

    def __init__(self, max_failures: int = MAX_FAILURES, window_s: float = LOCK_SECONDS, clock=time.monotonic):
        self.max_failures = max_failures
        self.window_s = window_s
        self.clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> list[float]:
        now = self.clock()
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_s]
        self._failures[key] = recent
        return recent

    def retry_after(self, username: str) -> int:
        """Secondi di attesa se l'utente è bloccato, altrimenti 0."""
        with self._lock:
            recent = self._recent(username.strip().lower())
            if len(recent) < self.max_failures:
                return 0
            return max(1, int(recent[0] + self.window_s - self.clock()))

    def failed(self, username: str) -> None:
        with self._lock:
            key = username.strip().lower()
            self._recent(key).append(self.clock())

    def succeeded(self, username: str) -> None:
        with self._lock:
            self._failures.pop(username.strip().lower(), None)


throttle = LoginThrottle()


# ───────────── utenti ─────────────

def create_user(session: Session, username: str, password: str) -> models.User:
    """Il primo utente è l'amministratore, gli altri no."""
    username = username.strip()
    if not username or len(username) > 64:
        raise ValueError("Nome utente non valido.")
    check_password_strength(password)
    if session.exec(select(models.User).where(models.User.username == username)).first():
        raise ValueError(f"L'utente {username} esiste già.")
    user = models.User(username=username, password_hash=hash_password(password), is_admin=setup_required(session))
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def set_password(session: Session, user: models.User, password: str) -> None:
    check_password_strength(password)
    user.password_hash = hash_password(password)  # cambia l'impronta: i vecchi token decadono
    session.commit()


def setup_required(session: Session) -> bool:
    """True finché non esiste nessun utente."""
    return session.exec(select(func.count()).select_from(models.User)).one() == 0


_setup_lock = threading.Lock()


def create_first_admin(session: Session, username: str, password: str) -> models.User:
    """Crea il primo amministratore; SetupDone se esiste già un utente."""
    with _setup_lock:  # due richieste contemporanee non creano due amministratori
        if not setup_required(session):
            raise SetupDone("Configurazione iniziale già completata: accedi con le tue credenziali.")
        return create_user(session, username, password)


def ensure_admin(session: Session) -> None:
    """Al primo avvio crea l'amministratore da ADMIN_USER / ADMIN_PASSWORD, se impostati."""
    if not setup_required(session):
        return
    username, password = os.environ.get("ADMIN_USER", "").strip(), os.environ.get("ADMIN_PASSWORD", "")
    if not username or not password:
        log.warning("nessun utente: aprire la dashboard per creare l'amministratore (o impostare ADMIN_USER e ADMIN_PASSWORD nel .env)")
        return
    try:
        create_user(session, username, password)
    except ValueError as error:
        log.error("amministratore non creato: %s Si può creare dalla dashboard.", error)
        return
    log.info("amministratore %s creato da ADMIN_USER/ADMIN_PASSWORD", username)


# ───────────── riga di comando ─────────────

def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Nuova password: ")
    if first != getpass.getpass("Ripeti la password: "):
        raise ValueError("Le due password non coincidono.")
    return first


def main(argv: list[str] | None = None) -> int:
    from .db import engine, init_db

    parser = argparse.ArgumentParser(prog="python -m app.auth", description="Gestione degli utenti della dashboard")
    parser.add_argument("command", choices=["create-user", "set-password", "list-users"])
    parser.add_argument("username", nargs="?")
    parser.add_argument("--password-stdin", action="store_true", help="legge la password da stdin (per gli script)")
    args = parser.parse_args(argv)

    init_db(engine)
    with Session(engine) as session:
        if args.command == "list-users":
            for user in session.exec(select(models.User).order_by(models.User.username)):
                print(f"{user.username} (amministratore)" if user.is_admin else user.username)
            return 0
        if not args.username:
            parser.error("indicare il nome utente")
        try:
            if args.command == "create-user":
                create_user(session, args.username, _read_password(args.password_stdin))
                print(f"Utente {args.username} creato.")
            else:
                user = session.exec(select(models.User).where(models.User.username == args.username)).first()
                if user is None:
                    raise ValueError(f"L'utente {args.username} non esiste.")
                set_password(session, user, _read_password(args.password_stdin))
                print(f"Password di {args.username} aggiornata: le sessioni aperte sono state chiuse.")
        except ValueError as error:
            print(error, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
