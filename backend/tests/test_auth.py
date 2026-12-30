"""Autenticazione (RS-3.1): password, token, blocco dei tentativi, protezione delle API."""

import io
import os
import stat
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import auth, jobqueue, models
from app.api import auth_routes
from app.db import get_session
from app.main import app

PASSWORD = "una-password-lunga"


@pytest.fixture
def admin(session) -> models.User:
    return auth.create_user(session, "admin", PASSWORD)


@pytest.fixture
def client(engine, monkeypatch):
    def session_override():
        with Session(engine) as session:
            yield session

    monkeypatch.setattr(auth_routes, "throttle", auth.LoginThrottle())  # contatore pulito per ogni test
    app.dependency_overrides = {get_session: session_override}
    yield TestClient(app)
    app.dependency_overrides = {}


def login(client, username="admin", password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ───────────── password ─────────────

def test_password_hash():
    stored = auth.hash_password(PASSWORD)
    assert stored.startswith("scrypt$32768$8$1$") and PASSWORD not in stored
    assert auth.verify_password(PASSWORD, stored)
    assert not auth.verify_password(PASSWORD + "x", stored)
    assert auth.hash_password(PASSWORD) != stored  # sale diverso a ogni hash
    assert not auth.verify_password(PASSWORD, "non-un-hash")
    assert not auth.verify_password(PASSWORD, "bcrypt$1$2$3$4$5")


@pytest.mark.parametrize("weak", ["corta", " spazio-iniziale-lungo", "spazio-finale-lungo "])
def test_weak_passwords(session, weak):
    with pytest.raises(auth.WeakPassword):
        auth.create_user(session, "mario", weak)


def test_duplicate_user(session, admin):
    with pytest.raises(ValueError, match="esiste già"):
        auth.create_user(session, "admin", PASSWORD)


# ───────────── token ─────────────

def test_token_roundtrip(session, admin):
    token, expires = auth.create_token(admin)
    assert auth.user_from_token(session, token).username == "admin"
    assert timedelta(hours=7) < expires - datetime.now(timezone.utc) <= timedelta(hours=8)
    assert jwt.decode(token, options={"verify_signature": False})["sub"] == "admin"


def test_invalid_tokens(session, admin):
    token, _ = auth.create_token(admin)
    claims = jwt.decode(token, options={"verify_signature": False})
    expired = jwt.encode(claims | {"exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, auth.get_secret(), algorithm="HS256")
    forged = jwt.encode(claims, "un'altra-chiave-lunga-almeno-trentadue-caratteri", algorithm="HS256")
    unsigned = jwt.encode(claims, None, algorithm="none")
    with pytest.raises(auth.AuthError, match="scaduta"):
        auth.user_from_token(session, expired)
    for bad in (forged, unsigned, token[:-3] + "abc", "abc"):
        with pytest.raises(auth.AuthError):
            auth.user_from_token(session, bad)


def test_password_change_revokes_tokens(session, admin):
    token, _ = auth.create_token(admin)
    auth.set_password(session, admin, "un'altra-password-lunga")
    with pytest.raises(auth.AuthError, match="non più valida"):
        auth.user_from_token(session, token)


def test_secret_file_is_created_once(monkeypatch, tmp_path):
    monkeypatch.delenv("AUTH_SECRET")
    monkeypatch.setattr(jobqueue, "DATA_DIR", tmp_path)
    auth.get_secret.cache_clear()
    first = auth.get_secret()
    path = tmp_path / "auth" / "secret.key"
    assert len(first) >= 32 and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    auth.get_secret.cache_clear()
    assert auth.get_secret() == first  # stessa chiave dopo un riavvio: i token restano validi


def test_short_secret_is_refused(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET", "corta")
    auth.get_secret.cache_clear()
    with pytest.raises(RuntimeError, match="32 caratteri"):
        auth.get_secret()


# ───────────── tentativi falliti ─────────────

def test_throttle():
    now = [0.0]
    throttle = auth.LoginThrottle(max_failures=3, window_s=60, clock=lambda: now[0])
    for _ in range(2):
        throttle.failed("Admin")
    assert throttle.retry_after("admin") == 0
    throttle.failed("admin ")
    assert throttle.retry_after("ADMIN") == 60  # stesso utente, maiuscole e spazi ignorati
    now[0] = 61
    assert throttle.retry_after("admin") == 0  # finestra scaduta
    throttle.failed("admin")
    throttle.succeeded("admin")
    assert throttle._failures == {}


# ───────────── primo amministratore ─────────────

def test_admin_from_environment(session, monkeypatch):
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", PASSWORD)
    auth.ensure_admin(session)
    auth.ensure_admin(session)  # già presente: nessun duplicato
    [user] = session.exec(select(models.User)).all()
    assert user.username == "admin" and auth.verify_password(PASSWORD, user.password_hash)


def test_admin_not_created_without_valid_environment(session, monkeypatch, caplog):
    monkeypatch.delenv("ADMIN_USER", raising=False)
    auth.ensure_admin(session)
    assert "ADMIN_USER" in caplog.text
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "corta")
    auth.ensure_admin(session)
    assert session.exec(select(models.User)).all() == []


def test_setup_creates_the_first_admin_only_once(client, session):
    assert client.get("/auth/setup").json() == {"required": True}
    created = client.post("/auth/setup", json={"username": " luca ", "password": PASSWORD})
    assert created.status_code == 201 and created.json()["username"] == "luca"
    assert client.get("/hosts", headers=bearer(created.json()["token"])).status_code == 200  # già dentro

    assert client.get("/auth/setup").json() == {"required": False}
    again = client.post("/auth/setup", json={"username": "intruso", "password": PASSWORD})
    assert again.status_code == 409 and "già completata" in again.json()["detail"]
    assert [user.username for user in session.exec(select(models.User)).all()] == ["luca"]
    assert login(client, username="luca").status_code == 200


def test_setup_refuses_invalid_data(client):
    weak = client.post("/auth/setup", json={"username": "admin", "password": "corta"})
    assert weak.status_code == 422 and "12 caratteri" in weak.json()["detail"]
    blank = client.post("/auth/setup", json={"username": "   ", "password": PASSWORD})
    assert blank.status_code == 422 and blank.json()["detail"] == "Nome utente non valido."
    assert client.get("/auth/setup").json() == {"required": True}


def test_setup_is_closed_if_the_admin_comes_from_the_environment(client, session, monkeypatch):
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", PASSWORD)
    auth.ensure_admin(session)
    assert client.get("/auth/setup").json() == {"required": False}
    assert client.post("/auth/setup", json={"username": "altro", "password": PASSWORD}).status_code == 409


def test_command_line(engine, monkeypatch, capsys):
    import app.db

    monkeypatch.setattr(app.db, "engine", engine)
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert auth.main(["create-user", "mario", "--password-stdin"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("corta\n"))
    assert auth.main(["set-password", "mario", "--password-stdin"]) == 1
    assert auth.main(["list-users"]) == 0
    assert "mario" in capsys.readouterr().out


# ───────────── API ─────────────

def test_api_requires_login(client, admin):
    assert client.get("/health").status_code == 200
    for path in ("/hosts", "/incidents", "/settings", "/engine", "/history", "/auth/me", "/ai/test"):
        response = client.get(path)
        assert response.status_code == 401, path
        assert response.headers["www-authenticate"] == "Bearer"
    assert client.post("/scans", json={"target": "10.0.0.1"}).status_code == 401
    assert client.get("/hosts", headers=bearer("abc")).json()["detail"] == "Sessione non valida: accedi di nuovo."


def test_login_flow(client, admin):
    response = login(client)
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "admin"
    expires = datetime.fromisoformat(body["expiresAt"].replace("Z", "+00:00"))
    assert timedelta(hours=7) < expires - datetime.now(timezone.utc) <= timedelta(hours=8)
    assert client.get("/auth/me", headers=bearer(body["token"])).json() == {"username": "admin", "isAdmin": True}
    assert client.get("/hosts", headers=bearer(body["token"])).status_code == 200


def test_wrong_credentials_give_the_same_answer(client, admin):
    wrong_password = login(client, password="sbagliata-ma-lunga")
    unknown_user = login(client, username="nessuno")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json() == {"detail": "Nome utente o password errati."}


def test_brute_force_is_blocked(client, admin):
    for _ in range(5):
        assert login(client, password="sbagliata-ma-lunga").status_code == 401
    blocked = login(client)  # anche con la password giusta
    assert blocked.status_code == 429 and "riprova tra 15 min" in blocked.json()["detail"]
    assert int(blocked.headers["retry-after"]) > 0


def test_change_password_via_api(client, admin):
    old = login(client).json()["token"]
    wrong = client.post("/auth/password", headers=bearer(old), json={"currentPassword": "sbagliata", "newPassword": "nuova-password-lunga"})
    assert wrong.status_code == 422 and wrong.json()["detail"] == "La password attuale non è corretta."
    weak = client.post("/auth/password", headers=bearer(old), json={"currentPassword": PASSWORD, "newPassword": "corta"})
    assert weak.status_code == 422 and "12 caratteri" in weak.json()["detail"]

    changed = client.post("/auth/password", headers=bearer(old), json={"currentPassword": PASSWORD, "newPassword": "nuova-password-lunga"})
    assert changed.status_code == 200
    assert client.get("/auth/me", headers=bearer(old)).status_code == 401  # il vecchio token non vale più
    assert client.get("/auth/me", headers=bearer(changed.json()["token"])).status_code == 200
    assert login(client, password="nuova-password-lunga").status_code == 200
