"""Valutazione di Debian sulle CVE dei suoi pacchetti: versioni, import, correlazione, punteggio, rivalutazione.

tests/fixtures/debian-sample.json è un estratto reale del Debian Security Tracker (30/12/2026).
"""

import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import insert, select, update
from sqlmodel import Session

from app import chat, models
from app.cve import debian
from app.cve.db import cpe_match, cve, debian_cve, feed
from app.cve.match import correlate_incident
from app.cve.update import FeedIntegrityError, import_debian
from app.llm import APT_UPDATE, LlmWorker, build_package, fallback_report
from app.scoring import apply_score, explain_score
from test_api import client, cve_engine, data, probe  # noqa: F401  (fixture condivise)
from test_llm import GOOD_ANSWER, chat_reply, ollama

SAMPLE = Path(__file__).parent / "fixtures" / "debian-sample.json"
RASPBERRY = "10.0p2 Debian 7+deb13u4"
OLD = "2020-01-01T00:00:00.000"
RECENT = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds")
CVES = {  # CVE → (CVSS, pubblicazione)
    "CVE-2026-60002": (8.1, OLD),  # aperta, "Minor issue"
    "CVE-2026-35386": (9.8, OLD),  # corretta in 7+deb13u3
    "CVE-2026-123158": (7.5, OLD),  # unimportant
    "CVE-2024-6387": (8.1, OLD),  # corretta prima di trixie
    "CVE-2008-3844": (9.3, OLD),  # Debian non la associa al pacchetto
}


@pytest.fixture
def loaded(cve_engine):  # noqa: F811
    add_cves(cve_engine, CVES)
    import_debian(cve_engine, SAMPLE, sha256="A")
    return cve_engine


def add_cves(engine, cves):
    with engine.begin() as connection:
        for cve_id, (cvss, published) in cves.items():
            connection.execute(insert(cve).values(cve_id=cve_id, published=published, last_modified=OLD, cvss=cvss, summary="prova"))
            connection.execute(insert(cpe_match).values(
                cve_id=cve_id, vendor="openbsd", product="openssh", version="*", version_update="*", end_excl="10.6"))


def ssh_incident(session, version=RASPBERRY, ports=(22,)):
    snapshot = models.Snapshot(taken_at=datetime.now(timezone.utc), target="192.0.2.0/24", hosts=[models.HostScan(ip="192.0.2.21", ports=[
        models.Port(port=22, service="ssh", product="OpenSSH", version=version, cpe="cpe:/a:openbsd:openssh:10.0p2"),
        models.Port(port=53, service="domain", product="dnsmasq", version="2.93"),
    ])])
    session.add(snapshot)
    session.flush()
    incident = models.Incident(snapshot_id=snapshot.id, host="192.0.2.21", ports=list(ports), title="t", severity="bassa", stage="cve")
    session.add(incident)
    session.commit()
    return incident


def correlate(session, engine, incident):
    with engine.connect() as connection:
        correlate_incident(session, connection, incident)
    apply_score(incident)
    session.commit()
    return {match.cve_id: match for match in incident.cves}


@pytest.mark.parametrize(("a", "b", "expected"), [
    ("1:10.0p1-7+deb13u4", "1:10.0p1-7+deb13u3", 1),
    ("1:10.0p1-7+deb13u4", "1:10.0p1-7+deb13u4", 0),
    ("1:10.0p1-7+deb13u9", "1:10.0p1-7+deb13u10", -1),
    ("1:10.0p1-7+deb13u4", "1:9.7p1-7", 1),
    ("1:9.2p1-2", "1:9.2p1-2+deb12u1", -1),
    ("2:1.0-1", "1:9.0-1", 1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1.0-1~bpo12+1", "1.0-1", -1),
    ("1.0-0", "1.0", 0),
])
def test_compare_like_dpkg(a, b, expected):
    assert debian.compare(a, b) == expected and debian.compare(b, a) == -expected


def test_banner():
    assert debian.parse_banner(RASPBERRY) == debian.Banner("10.0p2", "Debian", "7+deb13u4")
    assert debian.parse_banner("8.4p1 Raspbian 5+deb11u1").distro == "Raspbian"
    assert debian.parse_banner("8.2p1 Ubuntu 4ubuntu0.5").distro == "Ubuntu"
    assert debian.parse_banner("9.6p1") is None and debian.parse_banner(None) is None


@pytest.mark.parametrize(("version", "found"), [
    (RASPBERRY, "1:10.0p1-7+deb13u4"),
    ("9.2p1 Debian 2", "1:9.2p1-2"),  # bookworm mai aggiornata
    ("9.2p1 Debian 2+deb12u3", "1:9.2p1-2+deb12u3"),
    ("8.4p1 Debian 5+deb11u1", None),  # release non più nei dati
    ("9.9p1 Debian 7+deb13u4", None),  # versione che trixie non ha
    ("10.0p1 Debian 7~bpo12+1", None),
    ("8.2p1 Ubuntu 4ubuntu0.5", None),
    ("10.0p2", None),
])
def test_only_recognised_packages_are_judged(loaded, version, found):
    with loaded.connect() as connection:
        installed = debian.find_installed(connection, "openssh", version)
        assert (installed.version if installed else None) == found
        assert debian.find_installed(connection, "nginx", version) is None


def test_import_replaces_and_rejects_bad_files(loaded, tmp_path):
    packed = tmp_path / "d.gz"
    packed.write_bytes(gzip.compress(SAMPLE.read_bytes()))
    assert import_debian(loaded, packed, sha256="B") == {"salvate": 6}
    truncated, other = tmp_path / "rotto.gz", tmp_path / "altro.json"
    truncated.write_bytes(packed.read_bytes()[:-200])
    other.write_text(json.dumps({"nginx": {}}))
    for bad in (truncated, other):
        with pytest.raises(FeedIntegrityError):
            import_debian(loaded, bad, sha256="C")
    with loaded.connect() as connection:
        assert connection.execute(select(feed.c.sha256).where(feed.c.name == "debian")).scalar_one() == "B"
        assert set(connection.execute(select(debian_cve.c.package)).scalars()) == {"openssh"}


def test_raspberry_is_not_critical(engine, loaded):
    with Session(engine) as session:
        incident = ssh_incident(session, ports=(22, 53))
        matches = correlate(session, loaded, incident)
        assert set(matches) == {"CVE-2026-60002"}
        assert set(incident.cves_excluded) == set(CVES) - {"CVE-2026-60002"}
        minor = matches["CVE-2026-60002"]
        assert (minor.minor, minor.distro, minor.fixed_version, minor.cvss) == (True, "Debian", None, 8.1)
        assert (incident.score, incident.severity) == (50, "media")
        assert "minore secondo Debian" in explain_score(incident) and "4 escluse" in explain_score(incident)

        package = build_package(session, incident)
        assert (package["cve"][0]["gravita"], package["cve"][0]["nota"]) == ("media", "minore secondo Debian")
        ssh, dns = package["servizi"]
        assert ssh["aggiornamento"] == APT_UPDATE and "aggiornare_almeno_a" not in ssh and "DNS" in dns["nota"]
        [update_step, _] = fallback_report(incident, "prova")[1]
        assert update_step["level"] == "media" and APT_UPDATE in update_step["text"]
        text = chat.incident_context(incident)
        assert APT_UPDATE in text and "Porta 53" in text and "minore secondo Debian" in text
        correlate(session, loaded, incident)  # rifarla non lascia doppioni
        assert len(incident.cves) == 1


def test_real_risks_keep_their_weight(engine, loaded):
    # CVE-2026-161187 è aperta e non minore; l'ultima è troppo recente perché Debian l'abbia esaminata.
    add_cves(loaded, {"CVE-2026-161187": (8.8, OLD), "CVE-2026-999999": (7.0, RECENT)})
    with Session(engine) as session:
        incident = ssh_incident(session)
        matches = correlate(session, loaded, incident)
        assert set(matches) == {"CVE-2026-60002", "CVE-2026-161187", "CVE-2026-999999"}
        assert incident.score == 90  # 8.8 × 10 + 2: la minore non conta tra le altre CVE gravi
        # Pacchetto non aggiornato: la correzione di deb13u3 manca.
        behind = correlate(session, loaded, ssh_incident(session, "10.0p2 Debian 7+deb13u2"))
        assert behind["CVE-2026-35386"].minor is False


@pytest.mark.parametrize("version", ["10.0p2", "10.0p2 Ubuntu 5ubuntu1"])
def test_other_systems_are_unchanged(engine, loaded, version):
    with Session(engine) as session:
        incident = ssh_incident(session, version)
        matches = correlate(session, loaded, incident)
        assert set(matches) == set(CVES) and incident.cves_excluded == [] and incident.severity == "critica"
        assert {m.fixed_version for m in matches.values()} == ({"10.6"} if version == "10.0p2" else {None})


def test_without_debian_data_nothing_is_excluded(engine, cve_engine):  # noqa: F811
    add_cves(cve_engine, CVES)
    with cve_engine.begin() as connection:
        debian_cve.drop(connection)  # database scaricato con una versione precedente
    with Session(engine) as session:
        assert set(correlate(session, cve_engine, ssh_incident(session))) == set(CVES)


def test_old_data_does_not_judge_new_cves(engine, loaded):
    with loaded.begin() as connection:
        imported = (datetime.now(timezone.utc) - timedelta(days=3650)).isoformat()
        connection.execute(update(feed).where(feed.c.name == "debian").values(imported_at=imported))
    with Session(engine) as session:
        assert "CVE-2008-3844" in correlate(session, loaded, ssh_incident(session))


def test_reanalyze(client, engine, loaded):  # noqa: F811
    with Session(engine) as session:
        incident = ssh_incident(session)
        incident.cves = [models.CveMatch(cve_id="CVE-2008-3844", cvss=9.3, severity="critica", product="OpenSSH", version="10.0p2", summary="x")]
        incident.nikto = [models.NiktoFinding(port=80, path="/", description="resta")]
        incident.score, incident.severity, incident.stage = 100, "critica", "completo"
        incident.notify_error, incident.notify_attempts = "SMTP non configurato", 3
        session.commit()
    path = "/incidents/INC-0001/reanalyze"
    started = client.post(path)
    assert started.status_code == 202 and [s["status"] for s in started.json()["stages"]][1] == "in corso"
    assert client.post(path).status_code == 409
    assert client.post("/incidents/INC-0099/reanalyze").status_code == 404
    with Session(engine) as session:
        incident = session.get(models.Incident, 1)
        assert set(correlate(session, loaded, incident)) == {"CVE-2026-60002"} and len(incident.nikto) == 1
        incident.stage = "llm"
        session.commit()
    urgent = {**GOOD_ANSWER, "riskDescription": "Il servizio SSH è esposto e ha una vulnerabilità minore ancora aperta.",
              "mitigations": [{"level": level, "title": "Aggiornare il sistema", "text": "Installare gli aggiornamenti."} for level in ("critica", "bassa")]}
    LlmWorker(engine, ollama(lambda body: chat_reply(urgent))[0]).run_once()
    [after] = client.get("/incidents").json()
    assert after["severity"] == "media" and "CVE-2008-3844" in after["cvesExcluded"] and after["cves"][0]["minor"]
    assert after["notifyError"] is None and [m["level"] for m in after["llm"]["mitigations"]] == ["media", "bassa"]


def test_reanalyze_needs_the_cve_database(client, engine, cve_engine):  # noqa: F811
    with Session(engine) as session:
        ssh_incident(session).stage = "completo"
        session.commit()
    with cve_engine.begin() as connection:
        connection.execute(cve.delete())
    assert client.post("/incidents/INC-0001/reanalyze").status_code == 409
