from pathlib import Path

import pytest
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

from app.db import init_db


@pytest.fixture
def engine():
    """Database SQLite in memoria, nuovo per ogni test."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    init_db(engine)
    yield engine
    SQLModel.metadata.drop_all(engine)


@pytest.fixture
def session(engine):
    with Session(engine) as session:
        yield session


@pytest.fixture(autouse=True)
def auth_secret(monkeypatch):
    """Chiave fissa per i token nei test (in produzione: AUTH_SECRET o data/auth/secret.key)."""
    from app import auth

    monkeypatch.setenv("AUTH_SECRET", "chiave-di-test-lunga-almeno-trentadue-caratteri")
    auth.get_secret.cache_clear()
    yield
    auth.get_secret.cache_clear()


def known_network(engine, fixture: str = "nmap-baseline.xml") -> None:
    """Rete già nota: la prima scansione è nello storico, senza le analisi che il watcher avvierebbe."""
    from app.parsers.nmap import parse_nmap_xml
    from app.snapshots import save_scan

    with Session(engine) as session:
        save_scan(session, parse_nmap_xml(Path(__file__).parent / "fixtures" / fixture), source_file="periodica-servizi-1.xml")
