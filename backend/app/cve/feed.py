"""Lettura dei feed JSON 2.0 di NVD (https://nvd.nist.gov/vuln/data-feeds).

Un feed annuale decompresso pesa centinaia di MB: si legge in streaming con ijson,
un record alla volta, senza caricarlo tutto in memoria.
"""

import gzip
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

import ijson

# Preferenza delle metriche: CVSS 3.1, 3.0, 4.0, infine 2.0 (solo CVE molto vecchie).
METRICS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
_CPE_SPLIT = re.compile(r"(?<!\\):")


@dataclass
class CveRecord:
    cve_id: str
    published: str
    last_modified: str
    cvss: float | None
    cvss_version: str | None
    summary: str
    rules: list[dict] = field(default_factory=list)
    rejected: bool = False

    @property
    def useful(self) -> bool:
        """Da salvare solo se non è stata ritirata e riguarda almeno un'applicazione."""
        return not self.rejected and bool(self.rules)


def split_cpe23(criteria: str) -> list[str]:
    """cpe:2.3:a:vendor:product:version:update:... → campi, senza i caratteri di escape."""
    return [part.replace("\\", "") for part in _CPE_SPLIT.split(criteria)]


def _cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key in METRICS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        # La valutazione "Primary" è quella di NVD; le "Secondary" sono dei fornitori.
        entry = next((item for item in entries if item.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        if "baseScore" in data:
            return float(data["baseScore"]), data.get("version")
    return None, None


def parse_record(item: dict) -> CveRecord:
    cve = item["cve"]
    cvss, version = _cvss(cve.get("metrics") or {})
    summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")

    rules, seen = [], set()
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue  # es. il sistema operativo richiesto da una configurazione AND
                parts = split_cpe23(match.get("criteria", ""))
                if len(parts) < 7 or parts[2] != "a":
                    continue  # solo applicazioni: Nmap rileva servizi, non firmware o hardware
                rule = {
                    "vendor": parts[3].lower(),
                    "product": parts[4].lower(),
                    "version": parts[5].lower(),
                    "version_update": parts[6].lower(),
                    "start_incl": match.get("versionStartIncluding"),
                    "start_excl": match.get("versionStartExcluding"),
                    "end_incl": match.get("versionEndIncluding"),
                    "end_excl": match.get("versionEndExcluding"),
                }
                key = tuple(rule.values())
                if key not in seen:
                    seen.add(key)
                    rules.append(rule)

    return CveRecord(
        cve_id=cve["id"],
        published=cve.get("published", ""),
        last_modified=cve.get("lastModified", ""),
        cvss=cvss,
        cvss_version=version,
        summary=summary,
        rules=rules,
        rejected=cve.get("vulnStatus") == "Rejected",
    )


class HashingReader:
    """Calcola lo SHA-256 del JSON mentre ijson lo legge (NVD pubblica quello del file decompresso)."""

    def __init__(self, raw: BinaryIO):
        self.raw = raw
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        chunk = self.raw.read(size)
        self.digest.update(chunk)
        return chunk

    def drain(self) -> None:
        while self.read(1 << 20):
            pass

    def hexdigest(self) -> str:
        return self.digest.hexdigest().upper()


def open_feed(path: Path) -> BinaryIO:
    return gzip.open(path, "rb") if path.suffix == ".gz" else open(path, "rb")


def iter_records(reader) -> Iterator[CveRecord]:
    for item in ijson.items(reader, "vulnerabilities.item", use_float=True):
        yield parse_record(item)


def parse_meta(text: str) -> dict[str, str]:
    """File .meta di NVD: righe "chiave:valore" (lastModifiedDate, size, gzSize, sha256)."""
    meta = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            meta[key.strip()] = value.strip()
    return meta
