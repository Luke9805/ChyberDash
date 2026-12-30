"""Dati del Debian Security Tracker: quali CVE riguardano davvero un pacchetto Debian.

Debian corregge le vulnerabilità senza cambiare la versione del software: OpenSSH "10.0p2 Debian 7+deb13u4"
per NVD è vulnerabile a tutte le CVE della 10.0, ma molte sono già corrette. Qui si salva la valutazione di
Debian per i pacchetti di cui Nmap legge la revisione, e la si applica alle CVE trovate con i dati NVD.

Si esclude una CVE solo se Debian lo permette in modo esplicito; nel dubbio resta con il suo peso.
"""

import gzip
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, Literal

import ijson
from sqlalchemy import select
from sqlalchemy.engine import Connection

from .db import debian_cve, feed

FEED = "debian"
URL = "https://security-tracker.debian.org/tracker/data/json"
REFRESH = timedelta(days=1)  # il file cambia più volte al giorno: basta un aggiornamento quotidiano

# Prodotto secondo NVD → pacchetto sorgente Debian. Solo quelli che mostrano la revisione del pacchetto in rete.
PACKAGES = {"openssh": "openssh"}
RELEASES = {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}
# Una CVE che Debian non associa al pacchetto non lo riguarda, ma solo se ha avuto il tempo di esaminarla.
TRIAGE = timedelta(days=90)

Verdict = Literal["esclusa", "minore", "aperta"]


# ───────────── import ─────────────

def open_tracker(path: Path) -> BinaryIO:
    """Il server di solito comprime il file, ma non è garantito."""
    with open(path, "rb") as raw:
        compressed = raw.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rb") if compressed else open(path, "rb")


def iter_rows(reader) -> Iterator[dict]:
    wanted = set(PACKAGES.values())
    for package, cves in ijson.kvitems(reader, ""):
        if package not in wanted:
            continue
        for cve_id, entry in cves.items():
            for release, data in entry.get("releases", {}).items():
                yield {
                    "package": package, "release": release, "cve_id": cve_id,
                    "status": data.get("status", "undetermined"), "fixed_version": data.get("fixed_version"),
                    "urgency": data.get("urgency", ""), "nodsa": data.get("nodsa"),
                    "current": data.get("repositories", {}).get(release, ""),
                }


def import_tracker(connection: Connection, path: Path) -> int:
    """Sostituisce i dati Debian con quelli del file. ValueError se è incompleto o ha un altro formato."""
    try:
        with open_tracker(path) as raw:
            rows = list(iter_rows(raw))
    except (ijson.JSONError, EOFError, gzip.BadGzipFile, zlib.error, AttributeError) as error:
        raise ValueError(f"dati Debian non leggibili ({error})") from error
    missing = set(PACKAGES.values()) - {row["package"] for row in rows}
    if missing:
        raise ValueError(f"dati Debian senza i pacchetti attesi: {', '.join(sorted(missing))}")
    connection.execute(debian_cve.delete())
    connection.execute(debian_cve.insert(), rows)
    return len({(row["package"], row["cve_id"]) for row in rows})


# ───────────── versioni ─────────────

def _order(char: str) -> int:
    if char == "~":
        return -1  # prima di tutto, anche della fine: 1.0~rc1 < 1.0
    return ord(char) if char.isalpha() else ord(char) + 256


def _compare_part(a: str, b: str) -> int:
    """Confronto di dpkg: blocchi non numerici e numerici alternati."""
    while a or b:
        text_a, text_b = re.match(r"\D*", a).group(), re.match(r"\D*", b).group()
        for i in range(max(len(text_a), len(text_b))):
            x = _order(text_a[i]) if i < len(text_a) else 0
            y = _order(text_b[i]) if i < len(text_b) else 0
            if x != y:
                return 1 if x > y else -1
        a, b = a[len(text_a):], b[len(text_b):]
        digits_a, digits_b = re.match(r"\d*", a).group(), re.match(r"\d*", b).group()
        x, y = int(digits_a or 0), int(digits_b or 0)
        if x != y:
            return 1 if x > y else -1
        a, b = a[len(digits_a):], b[len(digits_b):]
    return 0


def split_version(version: str) -> tuple[int, str, str]:
    """[epoca:]versione[-revisione]"""
    epoch, sep, rest = version.partition(":")
    if not sep:
        epoch, rest = "0", version
    upstream, sep, revision = rest.rpartition("-")
    return (int(epoch), upstream, revision) if sep else (int(epoch), rest, "0")


def compare(a: str, b: str) -> int:
    """-1, 0 o 1, come dpkg --compare-versions."""
    (epoch_a, *parts_a), (epoch_b, *parts_b) = split_version(a), split_version(b)
    if epoch_a != epoch_b:
        return 1 if epoch_a > epoch_b else -1
    return next((result for x, y in zip(parts_a, parts_b) if (result := _compare_part(x, y))), 0)


# ───────────── servizio trovato da Nmap ─────────────

# "10.0p2 Debian 7+deb13u4", "8.4p1 Raspbian 5+deb11u1", "8.2p1 Ubuntu 4ubuntu0.5"
_BANNER = re.compile(r"^(?P<upstream>\S+) (?P<distro>Debian|Raspbian|Ubuntu)[ -](?P<revision>[\w.+~]+)")


@dataclass(frozen=True)
class Banner:
    upstream: str
    distro: str
    revision: str


def parse_banner(version: str | None) -> Banner | None:
    match = _BANNER.match(version or "")
    return Banner(**match.groupdict()) if match else None


def _without_patch(upstream: str) -> str:
    return re.sub(r"p\d+$", "", upstream)


@dataclass(frozen=True)
class Installed:
    """Pacchetto Debian installato, con quello che Debian dice delle sue CVE."""

    version: str
    known: dict  # CVE → riga di debian_cve per la release
    tracked: frozenset[str]  # CVE associate al pacchetto in una qualsiasi release
    imported_at: datetime

    def verdict(self, cve_id: str, published: str) -> Verdict:
        row = self.known.get(cve_id)
        if row is None:
            if cve_id in self.tracked:
                return "aperta"
            return "esclusa" if _parse_date(published) < self.imported_at - TRIAGE else "aperta"
        if row.urgency == "unimportant":
            return "esclusa"  # senza conseguenze sulla sicurezza, secondo Debian
        if row.status == "resolved" and row.fixed_version:
            return "esclusa" if row.fixed_version == "0" or compare(self.version, row.fixed_version) >= 0 else "aperta"
        if row.status == "open" and "minor issue" in (row.nodsa or "").lower():
            return "minore"
        return "aperta"


def _parse_date(value: str) -> datetime:
    try:
        date = datetime.fromisoformat(value)
    except ValueError:
        return datetime.max.replace(tzinfo=timezone.utc)  # data sconosciuta: come se fosse recente
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def _release(banner: Banner, current: dict[str, str]) -> str | None:
    """Release del pacchetto: dalla revisione (deb13u4) o, senza aggiornamenti, dalla versione di partenza."""
    if "bpo" in banner.revision:
        return None  # backport: il tracker non lo valuta
    if match := re.search(r"\+deb(\d+)u", banner.revision):
        return RELEASES.get(match.group(1))
    for release in RELEASES.values():
        _, upstream, revision = split_version(current.get(release, ""))
        if _without_patch(upstream) == _without_patch(banner.upstream) and re.sub(r"\+deb\d+u.*", "", revision) == banner.revision:
            return release
    return None


def find_installed(connection: Connection, product: str, version: str | None) -> Installed | None:
    """None se il servizio non è un pacchetto Debian riconoscibile o se mancano i dati per giudicarlo."""
    banner, package = parse_banner(version), PACKAGES.get(product)
    if banner is None or banner.distro == "Ubuntu" or package is None:
        return None
    imported = connection.execute(select(feed.c.imported_at).where(feed.c.name == FEED)).scalar_one_or_none()
    if imported is None:
        return None  # dati Debian mai scaricati
    rows = connection.execute(select(debian_cve).where(debian_cve.c.package == package)).all()
    current = {row.release: row.current for row in rows if row.current}
    release = _release(banner, current)
    if release not in current:
        return None
    epoch, upstream, _ = split_version(current[release])
    if _without_patch(upstream) != _without_patch(banner.upstream):
        return None  # non è il pacchetto di quella release
    # OpenSSH può annunciare 10.0p2 mentre il pacchetto è 10.0p1: vale la versione del pacchetto.
    return Installed(
        version=f"{epoch}:{upstream}-{banner.revision}",
        known={row.cve_id: row for row in rows if row.release == release},
        tracked=frozenset(row.cve_id for row in rows),
        imported_at=_parse_date(imported),
    )
