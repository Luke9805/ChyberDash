"""Connessione al database SQLite di CyberDash.

Il file vive nel volume condiviso ./data (montato in /data nel container),
così lo storico sopravvive ai riavvii dei container (RNF-6).
"""

import logging
import os
from collections.abc import Iterator

from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine, select

from . import models  # noqa: F401  (registra le tabelle nei metadata)

log = logging.getLogger("cyberdash.db")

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
        # I dati cancellati dalla conservazione (retention.py) vengono sovrascritti con zeri,
        # invece di restare leggibili nelle pagine libere del file (RNF-10).
        cursor.execute("PRAGMA secure_delete=ON")
        cursor.close()


engine = make_engine()


def add_missing_columns(target: Engine) -> list[str]:
    """Aggiunge alle tabelle esistenti le colonne nuove del modello (ALTER TABLE ... ADD COLUMN).

    Non è un sistema di migrazioni: copre il caso più comune, un campo aggiunto in un aggiornamento,
    così non serve cancellare il database e perdere lo storico. Una colonna obbligatoria senza valore
    di default non si può aggiungere a una tabella con dati: in quel caso resta l'errore nel log.
    """
    added = []
    inspector = inspect(target)
    existing_tables = set(inspector.get_table_names())
    with target.begin() as connection:
        for table in SQLModel.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue  # la crea create_all
            present = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in present:
                    continue
                definition = f'"{column.name}" {column.type.compile(dialect=target.dialect)}'
                default = column.server_default.arg if column.server_default is not None else None
                if default is not None:
                    value = default if isinstance(default, str) else str(default.text)
                    definition += f" DEFAULT '{value}'" if isinstance(default, str) else f" DEFAULT {value}"
                if not column.nullable:
                    if default is None:
                        log.error("colonna %s.%s non aggiunta: obbligatoria e senza default (ricreare il database)", table.name, column.name)
                        continue
                    definition += " NOT NULL"
                connection.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN {definition}'))
                added.append(f"{table.name}.{column.name}")
    if added:
        log.info("database aggiornato: aggiunte le colonne %s", ", ".join(added))
    return added


def default_settings() -> models.Settings:
    """Impostazioni iniziali. Il modello viene dal .env (OLLAMA_MODEL); poi si cambia dalla dashboard."""
    return models.Settings(id=1, ollama_model=os.environ.get("OLLAMA_MODEL", models.Settings().ollama_model))


def init_db(target: Engine = engine) -> None:
    """Crea le tabelle mancanti, aggiunge le colonne nuove e la riga delle impostazioni di default."""
    SQLModel.metadata.create_all(target)
    added = add_missing_columns(target)
    with Session(target) as session:
        if "user.is_admin" in added:  # database precedente ai ruoli: l'amministratore è il primo utente creato
            first = session.exec(select(models.User).order_by(models.User.id)).first()
            if first is not None:
                first.is_admin = True
                session.commit()
        if session.get(models.Settings, 1) is None:
            session.add(default_settings())
            session.commit()


def get_session() -> Iterator[Session]:
    """Dipendenza FastAPI: una sessione per richiesta."""
    with Session(engine) as session:
        yield session
