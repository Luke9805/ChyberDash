"""Ripristino: serve la password, si cancella tutto e il lavoro in corso non riscrive dati vecchi."""

import json
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session, SQLModel, func, select

from app import auth, models, reset
from app.api import system
from app.api.deps import get_data_dir
from app.db import get_session, init_db
from app.llm import LlmWorker, OllamaUnavailable
from app.main import app

PASSWORD = "una-password-lunga"


@pytest.fixture(autouse=True)
def no_env_admin(monkeypatch):
    monkeypatch.delenv("ADMIN_USER", raising=False)
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)


@pytest.fixture
def client(engine, tmp_path, monkeypatch):
    def session_override():
        with Session(engine) as session:
            yield session

    monkeypatch.setattr(system, "throttle", auth.LoginThrottle())
    app.dependency_overrides = {get_session: session_override, get_data_dir: lambda: tmp_path}
    with Session(engine) as session:
        token, _ = auth.create_token(auth.create_user(session, "admin", PASSWORD))
    yield TestClient(app, headers={"Authorization": f"Bearer {token}"})
    app.dependency_overrides = {}


def add_incident(engine, stage="completo") -> int:
    with Session(engine) as session:
        snapshot = models.Snapshot(target="10.0.0.0/24")
        host = models.HostScan(ip="10.0.0.5")
        host.ports = [models.Port(port=80)]
        snapshot.hosts = [host]
        session.add(snapshot)
        session.merge(models.Host(ip="10.0.0.5"))
        session.flush()
        incident = models.Incident(snapshot_id=snapshot.id, host="10.0.0.5", ports=[80], title="Prova", severity="alta", stage=stage)
        incident.cves = [models.CveMatch(cve_id="CVE-2021-1", cvss=9, severity="critica", product="x", version="1", summary="x")]
        session.add(incident)
        session.commit()
        return incident.id


def rows(engine) -> dict[str, int]:
    with Session(engine) as session:
        counts = {t.name: session.exec(select(func.count()).select_from(t)).one() for t in SQLModel.metadata.sorted_tables}
    return {name: count for name, count in counts.items() if count}


def write(path, content="x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_reset_requires_login_and_password(client, engine, tmp_path):
    add_incident(engine)
    xml = write(tmp_path / "scans/archive/nmap/a.xml")
    before = rows(engine)
    assert TestClient(app).post("/system/reset", json={"password": PASSWORD}).status_code == 401
    assert client.post("/system/reset", json={}).status_code == 422
    for _ in range(auth.MAX_FAILURES):
        wrong = client.post("/system/reset", json={"password": "sbagliata"})
        assert wrong.status_code == 422 and wrong.json()["detail"] == "La password non è corretta."
    assert client.post("/system/reset", json={"password": PASSWORD}).status_code == 429
    assert rows(engine) == before and xml.exists()


def test_only_the_admin_can_reset(client, engine):
    with Session(engine) as session:
        user = auth.create_user(session, "mario", PASSWORD)  # secondo utente: non è amministratore
        headers = {"Authorization": f"Bearer {auth.create_token(user)[0]}"}
    before = rows(engine)
    assert client.get("/auth/me", headers=headers).json() == {"username": "mario", "isAdmin": False}
    refused = client.post("/system/reset", json={"password": PASSWORD}, headers=headers)
    assert refused.status_code == 403 and "Solo l'amministratore" in refused.json()["detail"]
    assert rows(engine) == before


def test_existing_database_promotes_the_first_user(engine):
    with Session(engine) as session:
        for name in ("luca", "mario"):
            auth.create_user(session, name, PASSWORD)
        session.connection().execute(text('ALTER TABLE "user" DROP COLUMN is_admin'))
        session.commit()
    init_db(engine)
    init_db(engine)  # i riavvii successivi non cambiano nulla
    with Session(engine) as session:
        assert {user.username: user.is_admin for user in session.exec(select(models.User))} == {"luca": True, "mario": False}


def test_reset_deletes_everything_and_reopens_setup(client, engine, tmp_path):
    add_incident(engine)
    with Session(engine) as session:
        session.get(models.Settings, 1).target_subnets = ["10.0.0.0/24"]
        session.commit()
    gone = [write(tmp_path / name) for name in (
        "scans/incoming/a.xml", "scans/incoming/.a.xml.tmp", "scans/archive/nmap/b.xml", "scans/nikto/c.xml",
        "jobs/nmap/m1-abcdef.json", "jobs/nikto/done/nikto-0123456789ab.json", "status/nmap-last-output.log")]
    kept = [write(tmp_path / name) for name in ("cve.db", "auth/secret.key", "status/nmap.json", "scans/incoming/.gitkeep")]

    assert client.post("/system/reset", json={"password": PASSWORD}).status_code == 204

    assert rows(engine) == {"settings": 1}
    with Session(engine) as session:
        assert session.get(models.Settings, 1).target_subnets == []
    assert json.loads((tmp_path / "config/scan.json").read_text())["targets"] == []
    assert not [path for path in gone if path.exists()]
    assert all(path.exists() for path in kept) and (tmp_path / "jobs/nikto/done").is_dir()
    assert client.get("/hosts").status_code == 401  # il vecchio token non vale più
    assert client.get("/auth/setup").json() == {"required": True}
    # Stesso nome e stessa password: il token di prima resta comunque non valido.
    assert client.post("/auth/setup", json={"username": "admin", "password": PASSWORD}).status_code == 201
    assert client.get("/hosts").status_code == 401


def test_reset_recreates_the_admin_from_the_environment(client, engine, monkeypatch):
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "password-dal-file-env")
    assert client.post("/system/reset", json={"password": PASSWORD}).status_code == 204
    assert client.get("/auth/setup").json() == {"required": False}


def test_reset_waits_for_the_running_scan(engine, tmp_path):
    running = write(tmp_path / "jobs/nmap/m1-abcdef.running", '{"target": "10.0.0.5"}')
    cancel = running.with_suffix(".cancel")

    def scanner():
        while not cancel.exists():
            time.sleep(0.01)
        write(tmp_path / "jobs/nmap/cancelled/m1-abcdef.json")
        cancel.unlink()
        running.unlink()

    thread = threading.Thread(target=scanner, daemon=True)
    thread.start()
    reset.factory_reset(engine, tmp_path, stop_timeout_s=5)
    thread.join(5)
    assert not [path for path in (tmp_path / "jobs").rglob("*") if path.is_file()]


def test_reset_leaves_the_stop_request_for_a_slow_scanner(engine, tmp_path):
    write(tmp_path / "jobs/nmap/m1-abcdef.running", '{"target": "10.0.0.5"}')
    reset.factory_reset(engine, tmp_path, stop_timeout_s=0)
    assert [path.name for path in (tmp_path / "jobs").rglob("*") if path.is_file()] == ["m1-abcdef.cancel"]


def test_reset_keeps_the_database_if_files_cannot_be_deleted(client, engine, monkeypatch):
    def denied(*_args):
        raise PermissionError("negato")

    add_incident(engine)
    before = rows(engine)
    monkeypatch.setattr(reset, "_delete_files", denied)
    failed = client.post("/system/reset", json={"password": PASSWORD})
    assert failed.status_code == 500 and "impossibile cancellare" in failed.json()["detail"]
    assert rows(engine) == before


def test_llm_result_started_before_the_reset_is_discarded(engine, tmp_path):
    old = add_incident(engine, stage="llm")

    class Client:
        def evaluate(self, _model, _package):
            reset.factory_reset(engine, tmp_path)
            assert add_incident(engine, stage="llm") == old  # stesso id, incident diverso
            raise OllamaUnavailable("spento")

    LlmWorker(engine, Client(), max_attempts=1).run_once()
    with Session(engine) as session:
        incident = session.get(models.Incident, old)
        assert incident.stage == "llm" and incident.llm is None
