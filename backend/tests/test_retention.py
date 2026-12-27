"""Conservazione dei dati (RNF-10): app/retention.py."""

import os
from datetime import timedelta

import pytest
from sqlalchemy import func
from sqlmodel import Session, select

from app import models
from app.models import utcnow
from app.retention import MAX_DAYS, purge

NOW = utcnow()


def add_snapshot(session, *, days_ago: float, ip="10.0.0.5", stage="completo", with_incident=True) -> int:
    """Snapshot con host, porta e (facoltativo) incident completo di Nikto, CVE e report dell'LLM."""
    taken = NOW - timedelta(days=days_ago)
    snapshot = models.Snapshot(
        taken_at=taken, target="10.0.0.0/24",
        hosts=[models.HostScan(ip=ip, ports=[models.Port(port=80, service="http", product="nginx", version="1.19.10", is_web=True)])],
    )
    session.add(snapshot)
    session.flush()
    if with_incident:
        incident = models.Incident(snapshot_id=snapshot.id, created_at=taken, host=ip, ports=[80], title="Nuovo servizio", severity="alta", stage=stage)
        incident.nikto = [models.NiktoFinding(port=80, description="X-Frame-Options assente")]
        incident.nikto_runs = [models.NiktoRun(name=f"nikto-{snapshot.id:012x}", host=ip, port=80, state="completato")]
        incident.cves = [models.CveMatch(cve_id="CVE-2021-23017", cvss=7.7, severity="alta", product="nginx", version="1.19.10", summary="resolver")]
        if stage == "completo":
            incident.llm = models.LlmReport(model="qwen3:0.6b", duration_s=11.7, risk_description="Rischio", mitigations=[])
        session.add(incident)
    if session.get(models.Host, ip) is None:
        session.add(models.Host(ip=ip, first_seen=taken, last_seen=taken))
    session.commit()
    return snapshot.id


def count(session, model) -> int:
    return session.exec(select(func.count()).select_from(model)).one()


def set_retention(session, days: int) -> None:
    settings = session.get(models.Settings, 1)
    settings.retention_days = days
    session.add(settings)
    session.commit()


def touch(path, *, days_ago: float):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("<xml/>")
    stamp = (NOW - timedelta(days=days_ago)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def test_old_snapshots_go_with_everything_attached(engine, session, tmp_path):
    old = add_snapshot(session, days_ago=91, ip="10.0.0.5")
    recent = add_snapshot(session, days_ago=1, ip="10.0.0.6")

    report = purge(engine, tmp_path, now=NOW)

    assert (report.days, report.snapshots, report.incidents, report.hosts) == (90, 1, 1, 1)
    session.expire_all()
    assert session.get(models.Snapshot, old) is None
    assert session.get(models.Snapshot, recent) is not None
    # Una riga per tabella: solo i dati dello snapshot recente (cascata delle foreign key).
    for model in (models.HostScan, models.Port, models.Incident, models.NiktoFinding, models.NiktoRun, models.CveMatch, models.LlmReport):
        assert count(session, model) == 1, model.__name__
    assert [host.ip for host in session.exec(select(models.Host)).all()] == ["10.0.0.6"]


def test_limit_comes_from_the_settings(engine, session, tmp_path):
    set_retention(session, 7)
    add_snapshot(session, days_ago=8)
    add_snapshot(session, days_ago=6, ip="10.0.0.6")

    report = purge(engine, tmp_path, now=NOW)

    assert (report.days, report.snapshots) == (7, 1)
    assert count(session, models.Snapshot) == 1


def test_never_keeps_more_than_ninety_days(engine, session, tmp_path):
    # Un valore fuori limite scritto direttamente nel database (le API lo rifiutano già).
    set_retention(session, 365)
    add_snapshot(session, days_ago=100)

    report = purge(engine, tmp_path, now=NOW)

    assert report.days == MAX_DAYS
    assert report.snapshots == 1


def test_snapshot_with_incident_still_in_analysis_waits(engine, session, tmp_path):
    busy = add_snapshot(session, days_ago=95, stage="llm")

    report = purge(engine, tmp_path, now=NOW)
    assert (report.snapshots, report.kept_in_progress) == (0, 1)
    assert session.get(models.Snapshot, busy) is not None

    incident = session.exec(select(models.Incident)).one()
    incident.stage = "completo"
    session.commit()
    assert purge(engine, tmp_path, now=NOW).snapshots == 1


def test_host_seen_recently_stays_even_if_first_seen_long_ago(engine, session, tmp_path):
    add_snapshot(session, days_ago=120, with_incident=False)
    add_snapshot(session, days_ago=2, with_incident=False)  # stesso IP, di nuovo online
    host = session.get(models.Host, "10.0.0.5")
    host.last_seen = NOW - timedelta(days=2)
    session.commit()

    report = purge(engine, tmp_path, now=NOW)

    assert (report.snapshots, report.hosts) == (1, 0)
    assert session.get(models.Host, "10.0.0.5") is not None


def test_old_files_are_removed_but_pending_ones_stay(engine, tmp_path):
    old_files = [
        touch(tmp_path / "scans" / "archive" / "nmap" / "periodica-servizi-1.xml", days_ago=91),
        touch(tmp_path / "scans" / "archive" / "nikto" / "nikto-aaaaaaaaaaaa.xml", days_ago=91),
        touch(tmp_path / "scans" / "failed" / "rotto.xml", days_ago=91),
        touch(tmp_path / "scans" / "nikto" / "manuale.xml", days_ago=91),
        touch(tmp_path / "jobs" / "nmap" / "done" / "m1-abc.json", days_ago=91),
        touch(tmp_path / "jobs" / "nikto" / "failed" / "nikto-bbbbbbbbbbbb.json", days_ago=91),
        touch(tmp_path / "jobs" / "nmap" / "cancelled" / "m2-abc.json", days_ago=91),
        touch(tmp_path / "jobs" / "nikto" / "cancelled" / "nikto-cccccccccccc.json", days_ago=91),
    ]
    kept = [
        touch(tmp_path / "scans" / "archive" / "nmap" / "periodica-servizi-2.xml", days_ago=10),
        # In attesa di essere letti: mai toccati, qualunque sia la data.
        touch(tmp_path / "scans" / "incoming" / "periodica-servizi-0.xml", days_ago=200),
        touch(tmp_path / "jobs" / "nmap" / "m0-abc.json", days_ago=200),
        touch(tmp_path / "config" / "scan.json", days_ago=200),
    ]

    report = purge(engine, tmp_path, now=NOW)

    assert report.files == len(old_files)
    assert not any(path.exists() for path in old_files)
    assert all(path.exists() for path in kept)


def test_dry_run_counts_without_deleting(engine, session, tmp_path):
    add_snapshot(session, days_ago=91)
    old_file = touch(tmp_path / "scans" / "failed" / "rotto.xml", days_ago=91)

    report = purge(engine, tmp_path, now=NOW, dry_run=True)

    assert (report.snapshots, report.incidents, report.hosts, report.files) == (1, 1, 1, 1)
    assert count(session, models.Snapshot) == 1
    assert old_file.exists()


def test_nothing_to_do_is_a_falsy_report(engine, session, tmp_path):
    add_snapshot(session, days_ago=1)
    report = purge(engine, tmp_path, now=NOW)
    assert not report
    assert report.summary() == "oltre 90 giorni: 0 snapshot, 0 incident, 0 host, 0 file"


def test_after_a_long_pause_the_next_scan_is_a_new_baseline(engine, session, tmp_path):
    from app.domain import HostInfo, NmapScan, PortInfo
    from app.snapshots import save_scan

    add_snapshot(session, days_ago=91, with_incident=False)
    purge(engine, tmp_path, now=NOW)
    session.expire_all()

    scan = NmapScan(
        started_at=NOW, targets=["10.0.0.0/24"], duration_s=1.0, args="nmap -sV 10.0.0.0/24",
        hosts=[HostInfo(ip="10.0.0.5", status="online", ports=[PortInfo(port=80, protocol="tcp", state="open", service="http")])],
    )
    _snapshot, diff = save_scan(session, scan)
    assert diff.baseline


def test_secure_delete_is_on_for_sqlite_files(tmp_path):
    from app.db import make_engine

    engine = make_engine(f"sqlite:///{tmp_path / 'cyberdash.db'}")
    with engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA secure_delete").scalar() == 1
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


@pytest.mark.parametrize("days", [1, 30, 90])
def test_cutoff_matches_the_setting(engine, session, tmp_path, days):
    set_retention(session, days)
    report = purge(engine, tmp_path, now=NOW)
    assert report.cutoff == NOW - timedelta(days=days)
