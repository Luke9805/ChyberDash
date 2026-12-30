from datetime import datetime, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from app import models
from app.db import init_db
from app.schemas import IncidentOut, SettingsSchema, SnapshotOut, parse_code


def make_snapshot(session: Session) -> models.Snapshot:
    snapshot = models.Snapshot(
        taken_at=datetime(2026, 12, 10, 13, 0, tzinfo=timezone.utc),
        target="192.168.1.0/24",
        duration_s=41.5,
        hosts=[
            models.HostScan(
                ip="192.168.1.20",
                hostname="nas",
                latency_ms=3.4,
                ports=[
                    models.Port(port=22, service="ssh", product="OpenSSH", version="9.2p1"),
                    models.Port(port=445, service="microsoft-ds", product="Samba smbd", version="4.15.2", cpe="cpe:/a:samba:samba:4.15.2"),
                ],
            ),
            models.HostScan(ip="192.168.1.50", status="offline"),
        ],
    )
    session.add(snapshot)
    session.commit()
    session.refresh(snapshot)
    return snapshot


def make_incident(session: Session, snapshot: models.Snapshot) -> models.Incident:
    incident = models.Incident(
        snapshot_id=snapshot.id,
        host="192.168.1.20",
        ports=[445],
        title="Samba esposto su 445 con versione vulnerabile",
        severity="critica",
        score=91,
        cves=[models.CveMatch(cve_id="CVE-2021-44142", cvss=9.9, severity="critica", product="Samba smbd", version="4.15.2", summary="vfs_fruit OOB")],
        llm=models.LlmReport(
            model="qwen3.5:9b",
            duration_s=37.2,
            risk_description="Samba vulnerabile esposto.",
            mitigations=[{"level": "critica", "title": "Aggiornare Samba", "text": "Installare 4.15.5+."}],
        ),
    )
    session.add(incident)
    session.commit()
    session.refresh(incident)
    return incident


# ───────────── Inizializzazione ─────────────

def test_init_db_creates_safe_default_settings(session):
    settings = session.get(models.Settings, 1)
    assert settings is not None
    # Nessuna rete autorizzata di default: niente scansioni finché l'admin non la configura.
    assert settings.target_subnets == []
    assert settings.retention_days == 90
    assert settings.notify_threshold == "alta"


def test_init_db_is_idempotent(engine):
    init_db(engine)
    init_db(engine)
    with Session(engine) as session:
        assert len(session.exec(select(models.Settings)).all()) == 1


# ───────────── Snapshot ─────────────

def test_snapshot_serializes_like_dashboard_types(session):
    snapshot = make_snapshot(session)
    data = SnapshotOut.model_validate(snapshot).model_dump(mode="json", by_alias=True)

    assert data["id"] == f"S-{snapshot.id}"
    assert data["durationS"] == 41.5
    # SQLite perde il fuso: lo schema deve rimettere UTC, altrimenti il browser sbaglia l'ora.
    assert data["takenAt"].endswith("Z") or data["takenAt"].endswith("+00:00")
    nas = data["hosts"][0]
    assert nas["latencyMs"] == 3.4
    assert [port["port"] for port in nas["ports"]] == [22, 445]
    assert nas["ports"][1]["isWeb"] is False
    assert "cpe" not in nas["ports"][1]  # dettaglio interno, non esposto alla dashboard
    assert data["hosts"][1] == {"ip": "192.168.1.50", "status": "offline", "latencyMs": None, "ports": []}


def test_same_host_cannot_appear_twice_in_a_snapshot(session):
    snapshot = make_snapshot(session)
    session.add(models.HostScan(snapshot_id=snapshot.id, ip="192.168.1.20"))
    with pytest.raises(IntegrityError):
        session.commit()


# ───────────── Incident ─────────────

def test_incident_serializes_with_report_and_cves(session):
    incident = make_incident(session, make_snapshot(session))
    data = IncidentOut.model_validate(incident).model_dump(mode="json", by_alias=True)

    assert data["id"] == f"INC-{incident.id:04d}"
    assert data["snapshotId"] == f"S-{incident.snapshot_id}"
    assert data["status"] == "aperto"
    assert data["cves"][0]["cveId"] == "CVE-2021-44142"
    assert data["llm"]["riskDescription"] == "Samba vulnerabile esposto."
    assert data["llm"]["mitigations"][0]["level"] == "critica"
    assert data["nikto"] == [] and data["niktoRun"] is False


def test_incident_without_llm_report_yet(session):
    snapshot = make_snapshot(session)
    incident = models.Incident(snapshot_id=snapshot.id, host="192.168.1.20", ports=[445], title="In attesa", severity="alta")
    session.add(incident)
    session.commit()
    session.refresh(incident)
    assert IncidentOut.model_validate(incident).llm is None


def test_deleting_snapshot_removes_everything_below_it(session):
    """La rotazione a 90 giorni (RNF-10) cancella lo snapshot e tutto ciò che ne deriva."""
    snapshot = make_snapshot(session)
    make_incident(session, snapshot)

    session.delete(snapshot)
    session.commit()

    for table in (models.HostScan, models.Port, models.Incident, models.CveMatch, models.LlmReport):
        assert session.exec(select(table)).all() == [], table.__name__


def test_parse_code():
    assert parse_code("INC-0042", "INC") == 42
    assert parse_code("S-7", "S") == 7
    assert parse_code("S-7", "INC") is None
    assert parse_code("INC-abc", "INC") is None


# ───────────── Impostazioni ─────────────

def valid_settings(**overrides):
    data = {
        "intervalMin": 30,
        "targetSubnets": ["192.168.1.0/24"],
        "notifyThreshold": "alta",
        "notifyChannel": "email",
        "notifyTarget": "admin@rete.locale",
        "ollamaModel": "qwen3.5:9b",
        "retentionDays": 90,
    }
    return {**data, **overrides}


def test_settings_normalize_subnets():
    settings = SettingsSchema.model_validate(valid_settings(targetSubnets=[" 192.168.1.5/24 ", "10.0.0.0/8"]))
    assert settings.target_subnets == ["192.168.1.0/24", "10.0.0.0/8"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"targetSubnets": ["192.168.1.0/99"]},
        {"retentionDays": 120},  # RNF-10: massimo 90 giorni
        {"intervalMin": 1},
        {"notifyThreshold": "altissima"},
        {"ollamaModel": ""},
    ],
)
def test_settings_reject_invalid_values(overrides):
    with pytest.raises(ValidationError):
        SettingsSchema.model_validate(valid_settings(**overrides))


def test_settings_round_trip_from_database(session):
    data = SettingsSchema.model_validate(session.get(models.Settings, 1)).model_dump(by_alias=True)
    assert set(data) == {"intervalMin", "targetSubnets", "notifyThreshold", "notifyChannel", "notifyTarget", "ollamaModel", "retentionDays"}
