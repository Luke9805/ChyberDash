"""Aggiornamento del database CVE dalla dashboard: scelta dei feed, controllo su NVD, avanzamento (/cve)."""

import sys
import time
import urllib.error
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app.api import deps
from app.cve import online, update
from app.cve.db import feed, init_cve_db
from app.main import app
from test_api import client, cve_engine, data, probe  # noqa: F401  (fixture condivise)

NOW = datetime.now(timezone.utc)
YEARS = [str(year) for year in range(2002, NOW.year + 1)]


def store(engine, names, age=timedelta(0), sha256="A"):
    with engine.begin() as connection:
        connection.execute(feed.insert(), [
            {"name": name, "sha256": sha256, "imported_at": (NOW - age).isoformat(timespec="seconds"), "cve_count": 1} for name in names
        ])


@pytest.fixture
def empty(client):  # noqa: F811
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    init_cve_db(engine)
    app.dependency_overrides[deps.get_cve_engine] = lambda: engine
    return engine


@pytest.fixture
def updates(client):  # noqa: F811
    """updates(codice Python): cosa fa il processo di import; riceve il nome del feed in sys.argv[1]."""
    manager = online.CveUpdates()
    app.dependency_overrides[deps.get_cve_updates] = lambda: manager

    def prepare(code):
        manager.command = lambda name: [sys.executable, "-c", code, name]
        return manager

    return prepare


def wait(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline, "tempo scaduto"
        time.sleep(0.02)


def test_which_feeds_are_needed(empty):
    assert online.feeds_to_update(online.stored_feeds(empty)) == [*YEARS, "modified", "debian"]
    store(empty, [*YEARS[1:], "modified", "debian"], age=timedelta(days=6))
    stored = online.stored_feeds(empty)
    assert online.feeds_to_update(stored) == ["2002", "modified", "debian"]
    assert online.feeds_to_update(stored, NOW - timedelta(days=5, hours=12)) == ["2002", "modified"]  # Debian: una volta al giorno
    assert online.feeds_to_update(stored, NOW + timedelta(days=3)) == [*online.feeds_to_update({}, NOW + timedelta(days=3))]


def test_check(client, empty):  # noqa: F811
    store(empty, [*YEARS, "modified", "debian"])
    published = {"sha256": "a", "gzSize": "100"}
    app.dependency_overrides[deps.get_cve_check] = lambda: lambda engine: online.check(engine, fetch=lambda name: published)
    assert client.post("/cve/check").json() == {"available": False, "sizeBytes": 0}
    published["sha256"] = "b"
    assert client.post("/cve/check").json() == {"available": True, "sizeBytes": 100}

    def offline(engine):
        raise urllib.error.URLError("rete assente")

    app.dependency_overrides[deps.get_cve_check] = lambda: offline
    assert client.post("/cve/check").status_code == 502


def test_a_year_not_published_yet_is_not_an_error(empty, monkeypatch, tmp_path):
    def missing(url, **_):
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(update, "_get", missing)
    assert update.feed_meta(str(NOW.year)) is None
    assert update.update_feed(empty, str(NOW.year), feeds_dir=tmp_path) is None
    with pytest.raises(urllib.error.HTTPError):
        update.feed_meta("2010")
    assert not online.check(empty, fetch=lambda name: None).available


def test_update_with_progress(client, empty, updates, tmp_path):  # noqa: F811
    gate = tmp_path / "via"
    manager = updates(f"import os,sys,time\nwhile sys.argv[1]=='2004' and not os.path.exists({str(gate)!r}): time.sleep(.02)")
    before = client.get("/cve").json()
    assert before["count"] == 0 and before["status"] == "fermo" and before["updatedAt"] is None and not before["complete"]
    assert client.post("/cve/update").status_code == 202
    wait(lambda: client.get("/cve").json()["done"] == 2)
    status = client.get("/cve").json()
    assert (status["status"], status["currentFeed"], status["total"]) == ("in corso", "2004", len(YEARS) + 2)
    assert client.post("/cve/update").status_code == 409
    gate.touch()
    wait(lambda: not manager.current().active)
    assert manager.current().done == len(YEARS) + 2 and client.get("/cve").json()["error"] is None
    store(empty, YEARS[:-1])
    assert client.get("/cve").json()["complete"]  # l'annata in corso può mancare


def test_cancel(client, empty, updates):  # noqa: F811
    manager = updates("import time; time.sleep(30)")
    assert client.post("/cve/stop").status_code == 409
    client.post("/cve/update")
    wait(lambda: manager.current().process is not None)
    assert client.post("/cve/stop").status_code == 202
    wait(lambda: not manager.current().active)
    status = client.get("/cve").json()
    assert status["status"] == "fermo" and status["error"] is None


def test_failure_is_shown(client, empty, updates):  # noqa: F811
    manager = updates("import sys; sys.exit('2026-12-30 aggiornamento interrotto: rete assente')")
    client.post("/cve/update")
    wait(lambda: not manager.current().active)
    assert client.get("/cve").json()["error"] == "rete assente" and manager.current().done == 0
    updates("raise ValueError('x')")
    client.post("/cve/update")
    wait(lambda: not manager.current().active)
    assert "log del backend" in client.get("/cve").json()["error"]
