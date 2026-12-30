"""Database CVE offline (RS-2.2, RNF-4).

È un file SQLite separato da quello dell'applicazione (data/cve.db):
- si ricostruisce in qualsiasi momento dai feed NVD, senza toccare storico e incident;
- non rientra nella rotazione dei dati (RNF-10);
- non contiene dati della rete monitorata.

Si salvano solo i dati utili al confronto con i servizi trovati da Nmap:
le CVE con almeno un'applicazione vulnerabile (parte "a" del CPE) e i relativi criteri.
"""

import os

from sqlalchemy import Column, Float, Index, Integer, MetaData, String, Table, Text, create_engine, func, inspect, select
from sqlalchemy.engine import Engine

from ..db import _sqlite_pragmas  # noqa: F401  (foreign key e WAL anche per questo database)

CVE_DATABASE_URL = os.environ.get("CVE_DATABASE_URL", "sqlite:////data/cve.db")

metadata = MetaData()

cve = Table(
    "cve",
    metadata,
    Column("cve_id", String, primary_key=True),
    Column("published", String, nullable=False),
    Column("last_modified", String, nullable=False),  # per non sovrascrivere dati più recenti con uno più vecchio
    Column("cvss", Float),  # punteggio base; None se NVD non l'ha ancora calcolato
    Column("cvss_version", String),
    Column("summary", Text, nullable=False),
)

# Un criterio "cpeMatch" vulnerabile di NVD: prodotto + versione esatta oppure intervallo.
cpe_match = Table(
    "cpe_match",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("cve_id", String, nullable=False, index=True),
    Column("vendor", String, nullable=False),
    Column("product", String, nullable=False),
    Column("version", String, nullable=False),  # versione esatta, "*" = qualsiasi, "-" = non applicabile
    Column("version_update", String, nullable=False),  # es. "p1" di OpenSSH 8.2p1
    Column("start_incl", String),
    Column("start_excl", String),
    Column("end_incl", String),
    Column("end_excl", String),
    Index("ix_cpe_match_product_vendor", "product", "vendor"),
)

# Feed già importati: se lo SHA-256 non cambia, il feed non viene riscaricato.
feed = Table(
    "feed",
    metadata,
    Column("name", String, primary_key=True),  # "2021", "modified", "debian", "file:<nome>"
    Column("sha256", String, nullable=False),
    Column("imported_at", String, nullable=False),
    Column("cve_count", Integer, nullable=False),
)


# Valutazione di Debian per i pacchetti che si riconoscono dalla rete (vedi debian.py).
debian_cve = Table(
    "debian_cve",
    metadata,
    Column("package", String, primary_key=True),
    Column("release", String, primary_key=True),
    Column("cve_id", String, primary_key=True),
    Column("status", String, nullable=False),  # open | resolved | undetermined
    Column("fixed_version", String),  # "0": la release non è mai stata vulnerabile
    Column("urgency", String, nullable=False),
    Column("nodsa", String),  # perché Debian non ha pubblicato un avviso, es. "Minor issue"
    Column("current", String, nullable=False),  # versione del pacchetto nella release
)


def make_cve_engine(url: str = CVE_DATABASE_URL) -> Engine:
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args)


cve_engine = make_cve_engine()


def init_cve_db(engine: Engine) -> None:
    metadata.create_all(engine)


def cve_count(engine: Engine) -> int:
    """Numero di CVE importate; 0 se il database non esiste ancora."""
    if not inspect(engine).has_table("cve"):
        return 0
    with engine.connect() as connection:
        return connection.execute(select(func.count()).select_from(cve)).scalar_one()
