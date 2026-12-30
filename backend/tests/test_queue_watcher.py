"""Coda su file (jobqueue.py) e watcher (watcher.py), con gli XML reali del laboratorio.

Il watcher lavora su una cartella temporanea che imita il volume /data condiviso con gli scanner.
"""

import json
import os
import shutil
import time
from datetime import timedelta
from pathlib import Path

import pytest
from sqlmodel import Session, select

from app import jobqueue, models
from app.models import utcnow
from app.watcher import NO_ANSWER, QueueWatcher, incident_title, kind_and_profile
from conftest import known_network

FIXTURES = Path(__file__).parent / "fixtures"
NON_WEB_8080 = '<service name="http" product="nginx" version="1.27.5" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.27.5</cpe></service></port>'


@pytest.fixture
def data(tmp_path):
    return tmp_path / "data"


@pytest.fixture
def watcher(engine, data):
    return QueueWatcher(engine, data)


def drop_nmap(data: Path, fixture: str, name: str, *, content: str | None = None) -> Path:
    """Simula lo scanner che consegna un XML in scans/incoming."""
    target = data / "scans" / "incoming" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    if content is None:
        shutil.copy(FIXTURES / fixture, target)
    else:
        target.write_text(content)
    return target


def nikto_runs(engine) -> list[models.NiktoRun]:
    with Session(engine) as session:
        return list(session.exec(select(models.NiktoRun)).all())


# ───────────── jobqueue ─────────────

def test_scan_config_follows_settings(session, data):
    settings = session.get(models.Settings, 1)
    assert jobqueue.sync_scan_config(settings, data) is True
    path = data / "config" / "scan.json"
    assert json.loads(path.read_text()) == {"targets": [], "interval_min": 30, "profile": "servizi"}

    # Nessuna modifica → il file non viene riscritto (lo scanner non riparte da capo).
    assert jobqueue.sync_scan_config(settings, data) is False

    settings.target_subnets = ["172.30.99.0/24"]
    settings.interval_min = 15
    assert jobqueue.sync_scan_config(settings, data) is True
    assert json.loads(path.read_text())["targets"] == ["172.30.99.0/24"]
    assert not list(path.parent.glob(".*.tmp"))  # nessun temporaneo rimasto


@pytest.mark.parametrize(
    ("target", "expected"),
    [("172.30.99.10", "172.30.99.10"), ("172.30.99.10/32", "172.30.99.10"), ("172.30.99.0/25", "172.30.99.0/25"), (" 172.30.99.0/24 ", "172.30.99.0/24")],
)
def test_authorized_targets(target, expected):
    assert jobqueue.authorize_target(target, ["172.30.99.0/24"]) == expected


@pytest.mark.parametrize(
    "target",
    ["10.0.0.1", "172.30.0.0/16", "lab-nginx", "-iL /etc/passwd", "172.30.99.10; touch /tmp/x", "::1", ""],
)
def test_unauthorized_targets(target):
    with pytest.raises(jobqueue.UnauthorizedTarget):
        jobqueue.authorize_target(target, ["172.30.99.0/24", "non-una-rete"])


def test_enqueue_nmap_writes_job_for_scanner(data):
    job_id = jobqueue.enqueue_nmap("172.30.99.10", "rapida", ["172.30.99.0/24"], data)
    job = data / "jobs" / "nmap" / f"{job_id}.json"
    assert json.loads(job.read_text()) == {"target": "172.30.99.10", "profile": "rapida"}
    # Lo scanner accetta solo id con lettere, cifre, "-" e "_".
    assert job_id.replace("-", "").isalnum()


def test_enqueue_nmap_rejects_bad_requests_without_writing(data):
    with pytest.raises(ValueError):
        jobqueue.enqueue_nmap("172.30.99.10", "--script=vuln", ["172.30.99.0/24"], data)
    with pytest.raises(jobqueue.UnauthorizedTarget):
        jobqueue.enqueue_nmap("8.8.8.8", "rapida", ["172.30.99.0/24"], data)
    assert not (data / "jobs" / "nmap").exists()


# ───────────── watcher: Nmap ─────────────

def test_filename_tells_kind_and_profile():
    assert kind_and_profile("periodica-servizi-1796997271.xml") == ("periodica", "servizi")
    assert kind_and_profile("manuale-rapida-m1796-ab12cd.xml") == ("manuale", "rapida")
    assert kind_and_profile("test.xml") == ("manuale", "servizi")  # lanciata a mano con docker compose run


def test_first_scan_checks_every_open_port(engine, data, watcher):
    drop_nmap(data, "nmap-baseline.xml", "periodica-servizi-1.xml")
    report = watcher.run_once()
    assert len(report.snapshots) == 1 and len(report.incidents) == 2
    assert (data / "scans" / "archive" / "nmap" / "periodica-servizi-1.xml").exists()
    assert not list((data / "scans" / "incoming").glob("*.xml"))
    with Session(engine) as session:
        incidents = session.exec(select(models.Incident).order_by(models.Incident.host)).all()
        assert [(i.host, i.ports, i.stage, i.requested) for i in incidents] == [
            ("172.30.99.10", [80], "nikto", True), ("172.30.99.11", [80], "nikto", True),
        ]
        assert incidents[0].title.startswith("Servizio già presente su 172.30.99.10: 80/http")
    assert len(list((data / "jobs" / "nikto").glob("*.json"))) == 2
    # La seconda, senza variazioni, non rifà nulla (RS-1.3).
    later = (FIXTURES / "nmap-baseline.xml").read_text().replace('start="1796996798"', 'start="1796998598"')
    drop_nmap(data, "", "periodica-servizi-2.xml", content=later)
    assert watcher.run_once().incidents == [] and len(nikto_runs(engine)) == 2


def test_long_nikto_queue_does_not_expire(engine, data, watcher):
    """Con molte porte web gli ultimi job aspettano più del limite: scadono solo se lo scanner non conclude più nulla."""
    drop_nmap(data, "nmap-baseline.xml", "periodica-servizi-1.xml")
    watcher.run_once()

    def update(**values):
        with Session(engine) as session:
            for run in session.exec(select(models.NiktoRun)):
                run.created_at = utcnow() - timedelta(hours=2)
            first = session.exec(select(models.NiktoRun).order_by(models.NiktoRun.id)).first()
            for key, value in values.items():
                setattr(first, key, value)
            session.commit()

    update(state="completato", finished_at=utcnow() - timedelta(minutes=5))
    assert watcher.run_once().nikto_failed == []
    update(finished_at=utcnow() - timedelta(hours=1))
    assert len(watcher.run_once().nikto_failed) == 1
    assert nikto_runs(engine)[1].error.startswith(NO_ANSWER)


def test_lab_scenario_through_the_queue(engine, data, watcher):
    # 1. Rete già nota.
    known_network(engine)

    # 2. Si apre la porta web 8080: incident in attesa di Nikto e job scritto per lo scanner.
    drop_nmap(data, "nmap-changed.xml", "periodica-servizi-2.xml")
    report = watcher.run_once()
    assert len(report.incidents) == 1
    with Session(engine) as session:
        incident = session.get(models.Incident, report.incidents[0])
        assert (incident.host, incident.ports, incident.stage) == ("172.30.99.10", [8080], "nikto")
        assert incident.title == "Nuovo servizio su 172.30.99.10: 8080/http (nginx 1.27.5)"
        snapshot = session.get(models.Snapshot, report.snapshots[0])
        assert (snapshot.kind, snapshot.profile, snapshot.has_changes) == ("periodica", "servizi", True)
    [run] = nikto_runs(engine)
    job = data / "jobs" / "nikto" / f"{run.name}.json"
    assert json.loads(job.read_text()) == {"host": "172.30.99.10", "port": 8080, "ssl": False}

    # 3. Lo scanner consegna l'XML di Nikto: rilievi salvati; senza database CVE si passa subito all'LLM.
    (data / "scans" / "nikto").mkdir(parents=True)
    shutil.copy(FIXTURES / "nikto-8080.xml", data / "scans" / "nikto" / f"{run.name}.xml")
    report = watcher.run_once()
    assert report.nikto_done == [run.name]
    with Session(engine) as session:
        incident = session.get(models.Incident, incident.id)
        assert incident.stage == "llm" and incident.nikto_run
        assert len(incident.nikto) == 4 and {finding.port for finding in incident.nikto} == {8080}
        assert incident.raw_nikto.startswith("+ Target: 172.30.99.10:8080")
        assert incident.nikto_runs[0].state == "completato"
    assert (data / "scans" / "archive" / "nikto" / f"{run.name}.xml").exists()

    # 4. Nessuna variazione: solo storico, niente incident né Nikto (RS-1.3).
    drop_nmap(data, "nmap-unchanged.xml", "periodica-servizi-3.xml")
    report = watcher.run_once()
    assert len(report.snapshots) == 1 and report.incidents == []
    assert len(nikto_runs(engine)) == 1


def test_new_non_web_service_goes_straight_to_cve(engine, data, watcher):
    known_network(engine)
    changed = (FIXTURES / "nmap-changed.xml").read_text()
    assert NON_WEB_8080 in changed
    drop_nmap(data, "", "periodica-servizi-2.xml", content=changed.replace(NON_WEB_8080, NON_WEB_8080.replace('name="http"', 'name="mysql"')))
    report = watcher.run_once()
    with Session(engine) as session:
        incident = session.get(models.Incident, report.incidents[0])
        assert incident.stage == "llm" and not incident.nikto_run
    assert nikto_runs(engine) == []
    assert not (data / "jobs" / "nikto").exists()


def test_incomplete_xml_waits_then_is_rejected(engine, data, watcher):
    truncated = (FIXTURES / "nmap-baseline.xml").read_text().split("<runstats>")[0]
    path = drop_nmap(data, "", "periodica-servizi-1.xml", content=truncated)
    assert not watcher.run_once()
    assert path.exists()  # lo scanner potrebbe non aver finito: si riprova

    old = time.time() - 3600
    os.utime(path, (old, old))
    report = watcher.run_once()
    assert report.rejected == ["periodica-servizi-1.xml"]
    assert (data / "scans" / "failed" / "periodica-servizi-1.xml").exists()


def test_invalid_xml_is_moved_away(engine, data, watcher):
    drop_nmap(data, "", "periodica-servizi-1.xml", content="<html>non è nmap</html>")
    drop_nmap(data, "", "manuale-rapida-x.xml", content='<!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>')
    report = watcher.run_once()
    assert sorted(report.rejected) == ["manuale-rapida-x.xml", "periodica-servizi-1.xml"]
    with Session(engine) as session:
        assert session.exec(select(models.Snapshot)).first() is None


def test_temporary_files_of_scanners_are_ignored(engine, data, watcher):
    drop_nmap(data, "nmap-baseline.xml", ".periodica-servizi-1.xml.tmp")
    assert not watcher.run_once()


def test_file_already_imported_is_not_imported_twice(engine, data, watcher):
    known_network(engine)
    # Il backend si era fermato prima di archiviare: lo stesso file ricompare in incoming.
    drop_nmap(data, "nmap-baseline.xml", "periodica-servizi-1.xml")
    assert not watcher.run_once()
    with Session(engine) as session:
        assert len(session.exec(select(models.Snapshot)).all()) == 1


# ───────────── watcher: Nikto ─────────────

def open_web_incident(engine, data, watcher) -> models.NiktoRun:
    known_network(engine)
    drop_nmap(data, "nmap-changed.xml", "periodica-servizi-2.xml")
    watcher.run_once()
    [run] = nikto_runs(engine)
    return run


def test_failed_nikto_job_lets_the_incident_continue(engine, data, watcher):
    run = open_web_incident(engine, data, watcher)
    failed = data / "jobs" / "nikto" / "failed"
    failed.mkdir(parents=True)
    os.replace(data / "jobs" / "nikto" / f"{run.name}.json", failed / f"{run.name}.json")

    report = watcher.run_once()
    assert report.nikto_failed == [run.name]
    with Session(engine) as session:
        incident = session.get(models.Incident, run.incident_id)
        assert incident.stage == "llm" and not incident.nikto_run
        assert incident.nikto_runs[0].state == "fallito"
    assert not watcher.run_once()  # già registrato: non si ripete


def test_nikto_job_stopped_by_the_user_lets_the_incident_continue(engine, data, watcher):
    run = open_web_incident(engine, data, watcher)
    assert jobqueue.request_stop(run.name, data) == "interrotta"

    assert watcher.run_once().nikto_failed == [run.name]
    with Session(engine) as session:
        incident = session.get(models.Incident, run.incident_id)
        assert incident.stage == "llm" and not incident.nikto_run
        assert incident.nikto_runs[0].error == "scansione Nikto interrotta dall'utente"
    assert not watcher.run_once()


def test_nikto_timeout(engine, data, watcher):
    run = open_web_incident(engine, data, watcher)
    with Session(engine) as session:
        stored = session.get(models.NiktoRun, run.id)
        stored.created_at = utcnow() - timedelta(hours=1)
        session.commit()

    report = watcher.run_once()
    assert report.nikto_failed == [run.name]
    with Session(engine) as session:
        stored = session.get(models.NiktoRun, run.id)
        assert stored.state == "fallito" and "30 min" in stored.error
        assert stored.incident.stage == "llm"

    # L'XML arrivato in ritardo viene archiviato senza toccare l'incident.
    (data / "scans" / "nikto").mkdir(parents=True)
    shutil.copy(FIXTURES / "nikto-8080.xml", data / "scans" / "nikto" / f"{run.name}.xml")
    watcher.run_once()
    with Session(engine) as session:
        assert session.get(models.Incident, run.incident_id).nikto == []


def test_unreadable_nikto_xml(engine, data, watcher):
    run = open_web_incident(engine, data, watcher)
    (data / "scans" / "nikto").mkdir(parents=True)
    (data / "scans" / "nikto" / f"{run.name}.xml").write_text("<niktoscan></niktoscan>")
    report = watcher.run_once()
    assert report.nikto_failed == [run.name]
    assert (data / "scans" / "failed" / f"{run.name}.xml").exists()


def test_manual_nikto_output_is_left_alone(engine, data, watcher):
    (data / "scans" / "nikto").mkdir(parents=True)
    shutil.copy(FIXTURES / "nikto-8080.xml", data / "scans" / "nikto" / "test.xml")
    watcher.run_once()
    assert (data / "scans" / "nikto" / "test.xml").exists()


def test_incident_title_for_several_services():
    from app.domain import PortInfo
    from app.pipeline import AnalysisTarget

    targets = [
        AnalysisTarget("10.0.0.5", PortInfo(port=22, protocol="tcp", state="open", service="ssh"), via_nikto=False),
        AnalysisTarget("10.0.0.5", PortInfo(port=443, protocol="tcp", state="open", service="https"), via_nikto=True),
    ]
    assert incident_title("10.0.0.5", targets) == "Nuovi servizi su 10.0.0.5: 22/ssh, 443/https"
