"""Database CVE offline: versioni, lettura dei feed NVD, import e correlazione con i servizi.

tests/fixtures/nvd-sample.json contiene 7 record reali dei feed NVD JSON 2.0
(annata 2021 e "modified"), con le sole descrizioni in inglese.
"""

import copy
import gzip
import hashlib
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool
from sqlmodel import Session

from app import models
from app.cve import versions
from app.cve.db import cpe_match, cve, cve_count, init_cve_db
from app.cve.feed import iter_records, parse_meta, parse_record
from app.cve.match import Cpe, find_cves, parse_cpe, rule_matches
from app.cve.update import FeedIntegrityError, import_file, status
from app.severity import exceeds_threshold, severity_from_cvss
from app.watcher import QueueWatcher

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = FIXTURES / "nvd-sample.json"


@pytest.fixture
def cve_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    init_cve_db(engine)
    return engine


@pytest.fixture
def loaded(cve_engine):
    import_file(cve_engine, SAMPLE, name="test")
    return cve_engine


def sample_items() -> list[dict]:
    return json.loads(SAMPLE.read_text())["vulnerabilities"]


def write_feed(path: Path, items: list[dict]) -> Path:
    path.write_text(json.dumps({"format": "NVD_CVE", "version": "2.0", "vulnerabilities": items}))
    return path


# ───────────── versioni ─────────────

@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.10", "1.9", 1),
        ("1.19.10", "1.20.1", -1),
        ("2.4.49", "2.4.49", 0),
        ("1.2", "1.2.0", 0),
        ("8.2p1", "8.2", 1),  # patch di OpenSSH: successiva alla 8.2
        ("8.5p1", "8.5", 1),
        ("3.0.0-rc1", "3.0.0", -1),  # pre-release: precede la finale
        ("3.0.0beta2", "3.0.0beta10", -1),
        ("1.0.2k", "1.0.2j", 1),
        ("1.0.1", "1.0.beta", 1),
    ],
)
def test_compare_versions(a, b, expected):
    assert versions.compare(a, b) == expected
    assert versions.compare(b, a) == -expected


def test_version_from_nmap_text():
    assert versions.clean("8.2p1 Ubuntu 4ubuntu0.5") == "8.2p1"
    assert versions.clean("") == ""


def test_ranges():
    assert versions.in_range("1.19.10", start_incl="0.6.18", end_excl="1.20.1")
    assert not versions.in_range("1.20.1", start_incl="0.6.18", end_excl="1.20.1")
    assert versions.in_range("1.20.1", end_incl="1.20.1")
    assert not versions.in_range("0.6.18", start_excl="0.6.18")


# ───────────── CPE e criteri ─────────────

def test_parse_cpe_from_nmap_and_nvd():
    assert parse_cpe("cpe:/a:igor_sysoev:nginx:1.27.5") == Cpe("a", "igor_sysoev", "nginx", "1.27.5")
    assert parse_cpe("cpe:/a:openbsd:openssh:8.2p1") == Cpe("a", "openbsd", "openssh", "8.2p1")
    assert parse_cpe("cpe:/a:apache:http_server") == Cpe("a", "apache", "http_server", "")
    assert parse_cpe("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*") == Cpe("a", "f5", "nginx", "")
    assert parse_cpe("cpe:/o:linux:linux_kernel").part == "o"
    assert parse_cpe("cpe:/a:%40vendor:prod%2Bx:1") == Cpe("a", "@vendor", "prod+x", "1")
    assert parse_cpe(None) is None and parse_cpe("nginx") is None


def rule(version="*", update="*", **bounds):
    data = {"version": version, "version_update": update, "start_incl": None, "start_excl": None, "end_incl": None, "end_excl": None}
    return SimpleNamespace(**(data | bounds))


def test_rule_matching():
    assert rule_matches(rule("2.4.49"), "2.4.49")
    assert not rule_matches(rule("2.4.4"), "2.4.49")
    assert rule_matches(rule("7.2", "p2"), "7.2p2")  # OpenSSH in NVD: versione 7.2, aggiornamento p2
    assert not rule_matches(rule("7.2", "p2"), "7.2p1")
    assert rule_matches(rule("8.2"), "8.2p1")  # 8.2 con aggiornamento qualsiasi
    assert not rule_matches(rule("-"), "1.0")  # "non applicabile"
    assert rule_matches(rule(), "1.0")  # nessun limite: tutte le versioni
    assert rule_matches(rule(start_incl="8.2", end_excl="8.5"), "8.4p1")
    assert not rule_matches(rule(start_incl="8.2", end_excl="8.5"), "8.5p1")


# ───────────── feed NVD ─────────────

def test_parse_real_records():
    records = {record.cve_id: record for record in map(parse_record, sample_items())}

    nginx = records["CVE-2021-23017"]
    assert nginx.useful and nginx.cvss is not None and nginx.cvss_version.startswith("3")
    assert {(r["vendor"], r["product"]) for r in nginx.rules} >= {("f5", "nginx"), ("openresty", "openresty")}
    assert all(r["vendor"] != "fedoraproject" for r in nginx.rules)  # i sistemi operativi non servono
    assert nginx.summary.startswith("A security issue in nginx resolver")

    assert records["CVE-2016-20037"].rejected and not records["CVE-2016-20037"].useful
    assert not records["CVE-2021-3014"].useful  # solo firmware (MikroTik RouterOS)
    # Configurazione AND (antimalware su Windows): restano le applicazioni vulnerabili, non Windows.
    assert {r["product"] for r in records["CVE-2017-8540"].rules} >= {"malware_protection_engine"}


def test_meta_file():
    meta = parse_meta("lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:294863771\r\ngzSize:25226378\r\nsha256:8CEED2\r\n")
    assert meta["sha256"] == "8CEED2" and meta["lastModifiedDate"] == "2026-12-10T03:04:12-05:00"


def test_streaming_reader_yields_every_record():
    with open(SAMPLE, "rb") as raw:
        assert len(list(iter_records(raw))) == 7


# ───────────── import ─────────────

def test_import_keeps_only_useful_cves(loaded):
    info = status(loaded)
    assert info["cve"] == 5  # 7 record: esclusi quello ritirato e quello solo firmware
    assert info["feed"][0]["name"] == "test"
    with loaded.connect() as connection:
        ids = set(connection.execute(select(cve.c.cve_id)).scalars())
        assert "CVE-2016-20037" not in ids and "CVE-2021-3014" not in ids
        parts = set(connection.execute(select(cpe_match.c.product)).scalars())
        assert "fedora" not in parts


def test_import_is_idempotent(loaded):
    before = status(loaded)
    import_file(loaded, SAMPLE, name="test")
    after = status(loaded)
    assert (before["cve"], before["criteri"]) == (after["cve"], after["criteri"])


def test_older_data_never_replaces_newer(loaded, tmp_path):
    item = copy.deepcopy(next(i for i in sample_items() if i["cve"]["id"] == "CVE-2021-23017"))
    item["cve"]["lastModified"] = "2000-01-01T00:00:00.000"
    item["cve"]["descriptions"] = [{"lang": "en", "value": "vecchia"}]
    stats = import_file(loaded, write_feed(tmp_path / "old.json", [item]), name="old")
    assert stats["ignorate"] == 1
    with loaded.connect() as connection:
        assert connection.execute(select(cve.c.summary).where(cve.c.cve_id == "CVE-2021-23017")).scalar_one() != "vecchia"


def test_rejected_update_removes_cve(loaded, tmp_path):
    item = copy.deepcopy(next(i for i in sample_items() if i["cve"]["id"] == "CVE-2021-23017"))
    item["cve"]["lastModified"] = "2099-01-01T00:00:00.000"
    item["cve"]["vulnStatus"] = "Rejected"
    stats = import_file(loaded, write_feed(tmp_path / "rej.json", [item]), name="rej")
    assert stats["rimosse"] == 1
    with loaded.connect() as connection:
        assert connection.execute(select(cpe_match).where(cpe_match.c.cve_id == "CVE-2021-23017")).first() is None


def test_gzip_feed_with_checksum(cve_engine, tmp_path):
    path = tmp_path / "nvdcve-2.0-2021.json.gz"
    with open(SAMPLE, "rb") as source, gzip.open(path, "wb") as target:
        shutil.copyfileobj(source, target)
    sha256 = hashlib.sha256(SAMPLE.read_bytes()).hexdigest().upper()  # NVD pubblica lo SHA del JSON decompresso
    import_file(cve_engine, path, name="2021", expected_sha256=sha256)
    assert cve_count(cve_engine) == 5


def test_corrupted_feed_is_rolled_back(cve_engine):
    with pytest.raises(FeedIntegrityError):
        import_file(cve_engine, SAMPLE, name="2021", expected_sha256="0" * 64)
    assert cve_count(cve_engine) == 0
    assert status(cve_engine)["feed"] == []


# ───────────── correlazione ─────────────

@pytest.mark.parametrize(
    ("cpe", "version", "expected"),
    [
        ("cpe:/a:igor_sysoev:nginx", "1.19.10", ["CVE-2021-23017", "CVE-2021-3618"]),  # vendor di Nmap ≠ vendor NVD (f5)
        ("cpe:/a:igor_sysoev:nginx", "1.20.1", ["CVE-2021-3618"]),
        ("cpe:/a:igor_sysoev:nginx", "1.27.5", []),
        ("cpe:/a:apache:http_server", "2.4.49", ["CVE-2021-41773"]),
        ("cpe:/a:apache:http_server", "2.4.50", []),
        ("cpe:/a:openbsd:openssh", "8.2p1", ["CVE-2021-28041"]),
        ("cpe:/a:openbsd:openssh", "8.5p1", []),
        ("cpe:/a:beasts:vsftpd", "3.0.3", ["CVE-2021-3618"]),
    ],
)
def test_find_cves(loaded, cpe, version, expected):
    with loaded.connect() as connection:
        hits = find_cves(connection, parse_cpe(cpe), version)
    assert sorted(hit.cve_id for hit in hits) == sorted(expected)
    assert [hit.cvss for hit in hits] == sorted((hit.cvss for hit in hits), reverse=True)


def test_fixed_version_comes_from_nvd_ranges(loaded):
    with loaded.connect() as connection:
        nginx = {hit.cve_id: hit.fixed_in for hit in find_cves(connection, parse_cpe("cpe:/a:igor_sysoev:nginx"), "1.19.10")}
        apache = find_cves(connection, parse_cpe("cpe:/a:apache:http_server"), "2.4.49")
    assert nginx == {"CVE-2021-23017": "1.20.1", "CVE-2021-3618": "1.21.0"}
    assert apache[0].fixed_in is None  # criterio su una versione esatta: NVD non dice quale la corregge


def test_severity_bands():
    assert [severity_from_cvss(x) for x in (9.8, 7.0, 4.0, 3.9, None)] == ["critica", "alta", "media", "bassa", "bassa"]
    assert exceeds_threshold("critica", "alta") and not exceeds_threshold("media", "alta")


# ───────────── nel watcher ─────────────

OLD_NGINX = (FIXTURES / "nmap-changed.xml").read_text().replace(
    'portid="8080"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="http" product="nginx" version="1.27.5" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.27.5</cpe>',
    'portid="8080"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="http" product="nginx" version="1.19.10" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.19.10</cpe>',
)


def run_lab(engine, data: Path, cve_engine) -> models.Incident:
    watcher = QueueWatcher(engine, data, cve_engine=cve_engine)
    incoming = data / "scans" / "incoming"
    incoming.mkdir(parents=True)
    shutil.copy(FIXTURES / "nmap-baseline.xml", incoming / "periodica-servizi-1.xml")
    watcher.run_once()
    assert "1.19.10" in OLD_NGINX
    (incoming / "periodica-servizi-2.xml").write_text(OLD_NGINX)
    report = watcher.run_once()
    # Il job Nikto non viene eseguito: lo si fa fallire per arrivare alla fase CVE.
    failed = data / "jobs" / "nikto" / "failed"
    failed.mkdir(parents=True)
    for job in (data / "jobs" / "nikto").glob("*.json"):
        job.rename(failed / job.name)
    report = watcher.run_once()
    assert report.cves
    with Session(engine) as session:
        incident = session.get(models.Incident, next(iter(report.cves)))
        incident.cves  # carica le CVE prima di chiudere la sessione
        return incident


def test_watcher_attaches_cves(engine, loaded, tmp_path):
    incident = run_lab(engine, tmp_path / "data", loaded)
    assert incident.stage == "llm"
    assert [(match.cve_id, match.product, match.version, match.fixed_version) for match in incident.cves] == [
        ("CVE-2021-23017", "nginx", "1.19.10", "1.20.1"),
        ("CVE-2021-3618", "nginx", "1.19.10", "1.21.0"),
    ]
    assert incident.cves[0].severity == severity_from_cvss(incident.cves[0].cvss)
    # Punteggio calcolato dal backend: CVSS 7.7 × 10 + 2 per la seconda CVE alta (Nikto qui è fallito).
    assert (incident.score, incident.severity) == (79, "alta")


def test_watcher_without_cve_database(engine, cve_engine, tmp_path):
    watcher = QueueWatcher(engine, tmp_path / "data", cve_engine=cve_engine)  # database CVE vuoto
    incoming = tmp_path / "data" / "scans" / "incoming"
    incoming.mkdir(parents=True)
    shutil.copy(FIXTURES / "nmap-baseline.xml", incoming / "periodica-servizi-1.xml")
    watcher.run_once()
    mysql = OLD_NGINX.replace('name="http" product="nginx" version="1.19.10"', 'name="mysql" product="nginx" version="1.19.10"')
    (incoming / "periodica-servizi-2.xml").write_text(mysql)
    report = watcher.run_once()
    with Session(engine) as session:
        incident = session.get(models.Incident, report.incidents[0])
        assert incident.stage == "llm" and incident.cves == []
