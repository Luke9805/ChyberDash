"""Connessione al database SQLite di CyberDash.

Il file vive nel volume condiviso ./data (montato in /data nel container),
così lo storico sopravvive ai riavvii dei container (RNF-6).
"""

import os
from collections.abc import Iterator

from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine

from . import models  # noqa: F401  (registra le tabelle nei metadata)

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:////data/cyberdash.db")


def make_engine(url: str = DATABASE_URL) -> Engine:
    # check_same_thread=False: FastAPI usa thread diversi per le richieste.
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args)


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_connection, _record) -> None:
    """SQLite non applica le foreign key se non glielo si chiede esplicitamente."""
    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")  # letture della dashboard non bloccate dalle scritture
        cursor.close()


engine = make_engine()


def init_db(target: Engine = engine) -> None:
    """Crea le tabelle mancanti e la riga delle impostazioni di default."""
    SQLModel.metadata.create_all(target)
    with Session(target) as session:
        if session.get(models.Settings, 1) is None:
            # Il modello iniziale viene dal .env (OLLAMA_MODEL); poi si cambia dalle impostazioni.
            session.add(models.Settings(id=1, ollama_model=os.environ.get("OLLAMA_MODEL", models.Settings().ollama_model)))
            session.commit()


def get_session() -> Iterator[Session]:
    """Dipendenza FastAPI: una sessione per richiesta."""
    with Session(engine) as session:
        yield session
