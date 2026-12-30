"""Aggiornamento del database CVE offline dai feed NVD e dal Debian Security Tracker.

È l'unico traffico in uscita del sistema: scarica dati pubblici e non invia nulla
sulla rete monitorata (nessun IP, servizio o versione rilevata).

Uso (dal container del backend):
    python -m app.cve.update                     # tutte le annate dal 2002 + "modified" + Debian
    python -m app.cve.update --years 2015-2026   # solo alcune annate
    python -m app.cve.update --modified          # solo le modifiche degli ultimi 8 giorni + Debian
    python -m app.cve.update --file feed.json.gz # import da file, senza Internet
    python -m app.cve.update --status            # cosa contiene il database

I feed già importati con lo stesso SHA-256 non vengono riscaricati.
"""

import argparse
import hashlib
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, Engine

from ..jobqueue import DATA_DIR
from . import debian
from .db import cpe_match, cve, feed, init_cve_db, make_cve_engine
from .feed import CveRecord, HashingReader, iter_records, open_feed, parse_meta

log = logging.getLogger("cyberdash.cve")

FEED_URL = os.environ.get("NVD_FEED_URL", "https://nvd.nist.gov/feeds/json/cve/2.0")
FIRST_YEAR = 2002  # il feed 2002 contiene anche le CVE dal 1999
USER_AGENT = "cyberdash-cve-update"
BATCH = 500


class FeedIntegrityError(RuntimeError):
    """Lo SHA-256 del feed non corrisponde a quello pubblicato da NVD."""


# ───────────── import ─────────────

def import_records(connection: Connection, records: Iterable[CveRecord]) -> dict[str, int]:
    """Inserisce o aggiorna le CVE; elimina quelle ritirate o senza applicazioni vulnerabili.

    Un record non sostituisce mai una versione più recente già presente (lastModified):
    così l'ordine di import dei feed non conta.
    """
    # salvate: inserite o aggiornate; rimosse: ritirate da NVD o non più legate ad applicazioni;
    # ignorate: più vecchie di quanto già presente.
    stats = {"salvate": 0, "rimosse": 0, "ignorate": 0}
    batch: list[CveRecord] = []

    def flush() -> None:
        ids = [record.cve_id for record in batch]
        stored = dict(connection.execute(select(cve.c.cve_id, cve.c.last_modified).where(cve.c.cve_id.in_(ids))).all())
        fresh = [record for record in batch if record.cve_id not in stored or record.last_modified >= stored[record.cve_id]]
        stats["ignorate"] += len(batch) - len(fresh)
        fresh_ids = [record.cve_id for record in fresh]
        if fresh_ids:
            connection.execute(delete(cpe_match).where(cpe_match.c.cve_id.in_(fresh_ids)))
            connection.execute(delete(cve).where(cve.c.cve_id.in_(fresh_ids)))
        useful = [record for record in fresh if record.useful]
        stats["rimosse"] += sum(1 for record in fresh if record.cve_id in stored and not record.useful)
        stats["salvate"] += len(useful)
        if useful:
            connection.execute(
                cve.insert(),
                [
                    {
                        "cve_id": r.cve_id, "published": r.published, "last_modified": r.last_modified,
                        "cvss": r.cvss, "cvss_version": r.cvss_version, "summary": r.summary,
                    }
                    for r in useful
                ],
            )
            connection.execute(cpe_match.insert(), [{"cve_id": r.cve_id, **rule} for r in useful for rule in r.rules])
        batch.clear()

    for record in records:
        # Anche i record non utili passano da flush(): possono dover cancellare una versione precedente.
        batch.append(record)
        if len(batch) >= BATCH:
            flush()
    if batch:
        flush()
    return stats


def import_file(engine: Engine, path: Path, *, name: str, expected_sha256: str | None = None) -> dict[str, int]:
    """Importa un feed (.json o .json.gz) in un'unica transazione: o tutto o niente."""
    init_cve_db(engine)
    started = time.monotonic()
    with open_feed(path) as raw, engine.begin() as connection:
        reader = HashingReader(raw)
        stats = import_records(connection, iter_records(reader))
        reader.drain()
        sha256 = reader.hexdigest()
        if expected_sha256 and sha256 != expected_sha256.upper():
            raise FeedIntegrityError(f"{path.name}: SHA-256 {sha256} diverso da quello di NVD {expected_sha256}")
        total = connection.execute(select(func.count()).select_from(cve)).scalar_one()
        _record_feed(connection, name, sha256, stats["salvate"])
    log.info("%s: %s in %.0f s (totale nel database: %d CVE)", name, stats, time.monotonic() - started, total)
    return stats


def import_debian(engine: Engine, path: Path, *, sha256: str) -> dict[str, int]:
    init_cve_db(engine)
    try:
        with engine.begin() as connection:
            count = debian.import_tracker(connection, path)
            _record_feed(connection, debian.FEED, sha256, count)
    except ValueError as error:
        raise FeedIntegrityError(str(error)) from error
    log.info("%s: valutazioni di %d CVE", debian.FEED, count)
    return {"salvate": count}


def _record_feed(connection: Connection, name: str, sha256: str, count: int) -> None:
    values = {"sha256": sha256, "imported_at": _now(), "cve_count": count}
    connection.execute(sqlite_insert(feed).values(name=name, **values).on_conflict_do_update(index_elements=["name"], set_=values))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ───────────── download ─────────────

def _get(url: str, *, attempts: int = 3, timeout: float = 120) -> bytes | None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except OSError as error:
            if attempt == attempts or getattr(error, "code", None) == 404:
                raise
            log.warning("%s: %s, nuovo tentativo tra %d s", url, error, 10 * attempt)
            time.sleep(10 * attempt)
    return None


def _download(url: str, target: Path, headers: dict[str, str] | None = None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=120) as response, open(tmp, "wb") as out:
        while chunk := response.read(1 << 20):
            out.write(chunk)
    os.replace(tmp, target)


def feed_path(name: str, feeds_dir: Path) -> Path:
    return feeds_dir / ("debian-tracker.json.gz" if name == debian.FEED else f"nvdcve-2.0-{name}.json.gz")


GZIP = {"Accept-Encoding": "gzip"}  # 18 MB invece di 106


def _debian_meta(timeout: float) -> dict[str, str]:
    """Debian non pubblica un'impronta: la data dell'ultima modifica ne fa le veci."""
    request = urllib.request.Request(debian.URL, method="HEAD", headers={"User-Agent": USER_AGENT, **GZIP})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        modified, size = response.headers.get("Last-Modified", ""), response.headers.get("Content-Length", "0")
    return {"sha256": hashlib.sha256(modified.encode()).hexdigest().upper() if modified else "", "gzSize": size}


def feed_meta(name: str, *, attempts: int = 1, timeout: float = 15) -> dict[str, str] | None:
    """Impronta e dimensione del feed pubblicato. None se è l'annata in corso e NVD non l'ha ancora pubblicata."""
    if name == debian.FEED:
        return _debian_meta(timeout)
    try:
        return parse_meta(_get(f"{FEED_URL}/nvdcve-2.0-{name}.meta", attempts=attempts, timeout=timeout).decode())
    except urllib.error.HTTPError as error:
        if error.code == 404 and name == str(datetime.now(timezone.utc).year):
            return None
        raise


def update_feed(engine: Engine, name: str, *, feeds_dir: Path, keep: bool = False) -> dict[str, int] | None:
    """Scarica e importa un feed di NVD ("2021", "modified") o i dati "debian", se è cambiato dall'ultimo import."""
    init_cve_db(engine)
    meta = feed_meta(name, attempts=3, timeout=120)
    if meta is None:
        log.info("%s: non ancora pubblicato da NVD", name)
        return None
    sha256 = meta.get("sha256", "").upper()
    with engine.connect() as connection:
        stored = connection.execute(select(feed.c.sha256).where(feed.c.name == name)).scalar_one_or_none()
    if sha256 and stored == sha256:
        log.info("%s: già aggiornato", name)
        return None

    path = feed_path(name, feeds_dir)
    log.info("%s: download (%s MB compressi)", name, round(int(meta.get("gzSize", 0)) / 1e6, 1))
    try:
        if name == debian.FEED:
            _download(debian.URL, path, GZIP)
            return import_debian(engine, path, sha256=sha256)
        _download(f"{FEED_URL}/nvdcve-2.0-{name}.json.gz", path)
        return import_file(engine, path, name=name, expected_sha256=sha256 or None)
    finally:
        if not keep:
            path.unlink(missing_ok=True)


def status(engine: Engine) -> dict:
    init_cve_db(engine)
    with engine.connect() as connection:
        return {
            "cve": connection.execute(select(func.count()).select_from(cve)).scalar_one(),
            "criteri": connection.execute(select(func.count()).select_from(cpe_match)).scalar_one(),
            "feed": [dict(row._mapping) for row in connection.execute(select(feed).order_by(feed.c.name))],
        }


# ───────────── riga di comando ─────────────

def _years(spec: str) -> list[int]:
    start, _, end = spec.partition("-")
    first, last = int(start), int(end or start)
    if not FIRST_YEAR <= first <= last <= datetime.now().year:
        raise argparse.ArgumentTypeError(f"intervallo di anni non valido: {spec}")
    return list(range(first, last + 1))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cve.update", description="Aggiorna il database CVE offline dai feed NVD")
    parser.add_argument("--years", type=_years, help=f"annate da scaricare, es. 2015-{datetime.now().year} (default: tutte)")
    parser.add_argument("--modified", action="store_true", help="solo le modifiche recenti e i dati Debian")
    parser.add_argument("--feed", help='un solo feed: "modified", "debian" o un\'annata (lo usa la dashboard)')
    parser.add_argument("--file", type=Path, action="append", default=[], help="importa un feed già scaricato (.json o .json.gz)")
    parser.add_argument("--keep", action="store_true", help="conserva i feed scaricati in data/cve/feeds")
    parser.add_argument("--status", action="store_true", help="mostra il contenuto del database")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    engine = make_cve_engine()
    if args.status:
        info = status(engine)
        print(f"{info['cve']} CVE, {info['criteri']} criteri CPE")
        for row in info["feed"]:
            print(f"  {row['name']:<20} {row['imported_at']}  {row['cve_count']} CVE")
        return 0

    try:
        if args.file:
            for path in args.file:
                import_file(engine, path, name=f"file:{path.name}")
            return 0
        if args.feed:
            update_feed(engine, args.feed, feeds_dir=DATA_DIR / "cve" / "feeds", keep=args.keep)
            return 0
        names = [] if args.modified else [str(year) for year in (args.years or range(FIRST_YEAR, datetime.now().year + 1))]
        names += ["modified", debian.FEED]  # "modified" dopo le annate: contiene le correzioni più recenti
        for name in names:
            update_feed(engine, name, feeds_dir=DATA_DIR / "cve" / "feeds", keep=args.keep)
    except (OSError, FeedIntegrityError) as error:
        log.error("aggiornamento interrotto: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
