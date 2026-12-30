"""API REST per la dashboard, con dati prodotti dalla pipeline reale.

Lo scenario del laboratorio passa da watcher, Nikto, database CVE e worker LLM (con Ollama
simulato): le API vengono provate sugli stessi dati che vedrà la dashboard.
"""

import json
import os
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Session

from app import models
from app.api import deps
from app.cve.db import init_cve_db
from app.cve.update import import_file
from app.db import get_session
from app.llm import LlmWorker
from app.main import app
from app.notify import Mailer, SmtpConfig
from app.watcher import QueueWatcher
from test_cve import OLD_NGINX, SAMPLE
from test_llm import GOOD_ANSWER, chat_reply, ollama

FIXTURES = Path(__file__).parent / "fixtures"
SUBNETS = ["172.30.99.0/24"]
# Terza scansione identica alla seconda (nginx 1.19.10 sulla 8080), ma eseguita dopo.
OLD_NGINX_AGAIN = (FIXTURES / "nmap-unchanged.xml").read_text().replace(
    'version="1.27.5" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.27.5</cpe></service></port>\n</ports>',
    'version="1.19.10" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.19.10</cpe></service></port>\n</ports>',
)


@pytest.fixture
def cve_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    init_cve_db(engine)
    import_file(engine, SAMPLE, name="2021")
    return engine


@pytest.fixture
def probe():
    state = {"result": {"available": ["qwen3.5:9b"], "loaded": []}}

    def fake():
        if isinstance(state["result"], Exception):
            raise state["result"]
        return state["result"]

    fake.state = state
    return fake


@pytest.fixture
def data(tmp_path):
    return tmp_path / "data"


@pytest.fixture
def client(engine, data, cve_engine, probe):
    def session_override():
        with Session(engine) as session:
            yield session

    app.dependency_overrides = {
        get_session: session_override,
        deps.get_data_dir: lambda: data,
        deps.get_cve_engine: lambda: cve_engine,
        deps.get_ollama_probe: lambda: probe,
        # L'autenticazione ha i suoi test (test_auth.py): qui l'utente è già autenticato.
        deps.require_user: lambda: models.User(id=1, username="admin", password_hash="-"),
        # Nessun server SMTP: le notifiche hanno i loro test (test_notify.py).
        deps.get_mailer: lambda: Mailer(SmtpConfig()),
    }
    # Senza "with": il lifespan (watcher e worker LLM veri) non parte.
    yield TestClient(app)
    app.dependency_overrides = {}


def run_lab(engine, data, cve_engine, *, evaluate: bool = True) -> None:
    """baseline → web1 apre 8080 con nginx 1.19.10 e web2 si spegne → Nikto → CVE → LLM → nessuna variazione."""
    watcher = QueueWatcher(engine, data, cve_engine=cve_engine)
    incoming = data / "scans" / "incoming"
    incoming.mkdir(parents=True)
    shutil.copy(FIXTURES / "nmap-baseline.xml", incoming / "periodica-servizi-1.xml")
    watcher.run_once()
    (incoming / "periodica-servizi-2.xml").write_text(OLD_NGINX)
    watcher.run_once()
    [job] = (data / "jobs" / "nikto").glob("*.json")
    (data / "scans" / "nikto").mkdir(parents=True)
    shutil.copy(FIXTURES / "nikto-8080.xml", data / "scans" / "nikto" / f"{job.stem}.xml")
    watcher.run_once()
    if evaluate:
        client, _ = ollama(lambda body: chat_reply(GOOD_ANSWER))
        assert LlmWorker(engine, client).run_once() == 1
    assert "1.19.10" in OLD_NGINX_AGAIN
    (incoming / "periodica-servizi-3.xml").write_text(OLD_NGINX_AGAIN)
    watcher.run_once()


# ───────────── impostazioni ─────────────

def test_settings_roundtrip(client, data):
    assert client.get("/settings").json() == {
        "intervalMin": 30, "targetSubnets": [], "notifyThreshold": "alta", "notifyChannel": "email",
        "notifyTarget": "", "ollamaModel": "qwen3.5:9b", "retentionDays": 90,
    }
    body = client.get("/settings").json() | {"targetSubnets": ["172.30.99.10/24"], "intervalMin": 15}
    response = client.put("/settings", json=body)
    assert response.status_code == 200
    assert response.json()["targetSubnets"] == ["172.30.99.0/24"]  # normalizzata
    # Lo scanner riceve subito la nuova configurazione.
    assert json.loads((data / "config" / "scan.json").read_text())["targets"] == ["172.30.99.0/24"]
    assert client.get("/settings").json()["intervalMin"] == 15


def test_settings_errors_per_field(client):
    body = client.get("/settings").json() | {"intervalMin": 1, "targetSubnets": ["abc"], "retentionDays": 365}
    body["ollamaModel"] = ""
    response = client.put("/settings", json=body)
    assert response.status_code == 422
    assert response.json() == {"errors": {
        "intervalMin": "Intervallo tra 5 e 1440 minuti.",
        "targetSubnets": "Sottorete non valida: 'abc'. Usa la notazione CIDR, ad es. 192.168.1.0/24.",
        "retentionDays": "Massimo 90 giorni (GDPR).",
        "ollamaModel": "Indica il modello Ollama.",
    }}
    assert client.get("/settings").json()["intervalMin"] == 30  # nulla è stato salvato


# ───────────── snapshot, storico, host ─────────────

def test_snapshots(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine)
    snapshots = client.get("/snapshots").json()
    assert [s["id"] for s in snapshots] == ["S-3", "S-2", "S-1"]
    assert client.get("/snapshots", params={"limit": 1}).json()[0]["id"] == "S-3"
    s2 = client.get("/snapshots/S-2").json()
    assert s2["kind"] == "periodica" and s2["profile"] == "servizi"
    web1 = next(h for h in s2["hosts"] if h["ip"] == "172.30.99.10")
    assert [(p["port"], p["version"], p["isWeb"]) for p in web1["ports"]] == [(80, "1.27.5", True), (8080, "1.19.10", True)]
    assert client.get("/snapshots/S-99").status_code == 404
    assert client.get("/snapshots/INC-1").status_code == 404


def test_history_shows_diff_and_pipeline(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine)
    s3, s2, s1 = client.get("/history").json()

    assert s1["diff"]["fromId"] is None and not s1["diff"]["hasChanges"]
    assert s1["pipeline"]["stages"][0]["name"] == "Nmap" and s1["pipeline"]["stages"][0]["note"].startswith("2 host · ")
    assert s1["pipeline"]["stages"][1] == {"name": "Confronto", "status": "ok", "note": "Snapshot iniziale"}
    assert all(st["status"] == "saltata" for st in s1["pipeline"]["stages"][2:])

    diff = {h["ip"]: h for h in s2["diff"]["hosts"]}
    assert s2["diff"]["fromId"] == "S-1" and s2["diff"]["toId"] == "S-2"
    assert [p["port"] for p in diff["172.30.99.10"]["added"]] == [8080]
    assert diff["172.30.99.11"]["statusChange"] == {"before": "online", "after": "offline"}
    assert diff["172.30.99.11"]["removed"] == []  # host spento: le porte non sono verificate, cambia solo lo stato
    stages = {st["name"]: (st["status"], st["note"]) for st in s2["pipeline"]["stages"]}
    assert stages["Confronto"] == ("ok", "2 variazioni")  # 8080 aperta, .11 offline
    assert stages["Nikto"] == ("ok", "Porta 8080 · 4 rilievi")
    assert stages["CVE"] == ("ok", "2 CVE correlate")
    assert stages["LLM"][0] == "ok" and stages["LLM"][1].endswith("INC-0001")
    assert stages["Notifica"] == ("in corso", "In invio (soglia alta)")  # gravità alta ≥ soglia alta (invio: test_notify.py)
    assert s2["incident"]["id"] == "INC-0001" and [i["id"] for i in s2["incidents"]] == ["INC-0001"]

    assert not s3["diff"]["hasChanges"] and s3["pipeline"]["stages"][1]["note"] == "Nessuna variazione"
    assert s3["incident"] is None and s3["incidents"] == []


def test_history_while_incident_is_in_progress(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine, evaluate=False)
    s2 = client.get("/history").json()[1]
    stages = {st["name"]: st["status"] for st in s2["pipeline"]["stages"]}
    assert stages["LLM"] == "in corso" and stages["Notifica"] == "in corso"
    assert s2["incident"] is None  # la dashboard vede solo incident completi
    assert client.get("/incidents").json() == []
    assert [i["id"] for i in client.get("/incidents", params={"pending": True}).json()] == ["INC-0001"]


def test_analysis_after_nikto_is_stopped(client, engine, data):
    """Bloccato Nikto, la dashboard dice cosa si controlla ancora e quando l'IA sta rispondendo."""
    watcher = QueueWatcher(engine, data)  # senza database CVE
    incoming = data / "scans" / "incoming"
    incoming.mkdir(parents=True)
    for number, content in enumerate(((FIXTURES / "nmap-baseline.xml").read_text(), OLD_NGINX), start=1):
        (incoming / f"periodica-servizi-{number}.xml").write_text(content)
        watcher.run_once()

    def checks():
        web1 = next(host for host in client.get("/hosts").json() if host["ip"] == "172.30.99.10")
        return {check["port"]: (check["status"], check["nikto"], check["severity"]) for check in web1["portChecks"]}

    def stages():
        [analysis] = client.get("/incidents/in-progress").json()
        assert analysis["id"] == "INC-0001"
        return {stage["name"]: (stage["status"], stage["note"]) for stage in analysis["stages"]}

    assert checks() == {80: ("non analizzata", False, None), 8080: ("in analisi", False, None)}
    assert stages()["Nikto"][0] == "in corso" and stages()["LLM"] == ("in corso", "In attesa")
    [job] = (data / "jobs" / "nikto").glob("*.json")
    assert client.post(f"/scans/{job.stem}/stop").status_code == 202
    watcher.run_once()
    assert stages() == {
        "Nikto": ("saltata", "Interrotto dall'utente"),
        "CVE": ("saltata", "Non controllate: database CVE vuoto"),
        "LLM": ("in corso", "In coda su Ollama"),
    }

    during = []

    def answer(_body):
        during.append(stages()["LLM"][0])
        return chat_reply(json.loads(json.dumps(GOOD_ANSWER).replace("CVE-2021-23017", "una falla nota")))

    LlmWorker(engine, ollama(answer)[0]).run_once()
    assert during == ["in risposta"]
    assert client.get("/incidents/in-progress").json() == []
    [incident] = client.get("/incidents").json()
    assert incident["niktoStatus"] == "interrotto" and incident["cveChecked"] is False

    # Ripetere la scansione non cambia nulla: la porta non deve sembrare sicura.
    (incoming / "periodica-servizi-3.xml").write_text(OLD_NGINX_AGAIN)
    watcher.run_once()
    assert checks()[8080] == ("non verificata", False, "bassa")
    client.patch("/incidents/INC-0001", json={"status": "risolto"})
    assert checks()[8080] == ("non verificata", False, None)
    # Con le CVE controllate, basta Nikto mancante.
    with Session(engine) as session:
        session.get(models.Incident, 1).cve_checked = True
        session.commit()
    assert checks()[8080][0] == "non verificata"


def test_retry_nikto(client, engine, data, cve_engine):
    watcher = QueueWatcher(engine, data, cve_engine=cve_engine)
    incoming = data / "scans" / "incoming"
    incoming.mkdir(parents=True)
    for number, content in enumerate(((FIXTURES / "nmap-baseline.xml").read_text(), OLD_NGINX), start=1):
        (incoming / f"periodica-servizi-{number}.xml").write_text(content)
        watcher.run_once()
    jobs = data / "jobs" / "nikto"
    llm = LlmWorker(engine, ollama(lambda body: chat_reply(GOOD_ANSWER))[0])
    retry = "/incidents/INC-0001/nikto"

    assert client.post(retry).status_code == 409  # Nikto è ancora in coda
    [first] = jobs.glob("*.json")
    client.post(f"/scans/{first.stem}/stop")
    watcher.run_once()
    llm.run_once()
    [before] = client.get("/incidents").json()
    assert before["niktoStatus"] == "interrotto" and before["llm"]

    refused = client.post(retry)  # sottorete non (più) autorizzata
    assert refused.status_code == 422 and list(jobs.glob("*.json")) == []
    with Session(engine) as session:
        session.get(models.Settings, 1).target_subnets = ["172.30.99.0/24"]
        session.commit()

    started = client.post(retry)
    assert started.status_code == 202 and started.json()["stages"][0]["status"] == "in corso"
    [second] = jobs.glob("*.json")
    assert second.stem != first.stem and json.loads(second.read_text()) == {"host": "172.30.99.10", "port": 8080, "ssl": False}
    watcher.run_once()  # il job interrotto prima non deve chiudere quello nuovo
    assert client.get("/incidents/in-progress").json()[0]["stages"][0]["status"] == "in corso"
    assert client.post(retry).status_code == 409

    (data / "scans" / "nikto").mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "nikto-8080.xml", data / "scans" / "nikto" / f"{second.stem}.xml")
    watcher.run_once()
    llm.run_once()
    [after] = client.get("/incidents").json()
    assert after["id"] == before["id"] and after["niktoStatus"] == "completato" and len(after["nikto"]) == 4
    assert [cve["cveId"] for cve in after["cves"]] == [cve["cveId"] for cve in before["cves"]]  # niente doppioni
    assert client.post(retry).status_code == 409
    assert client.post("/incidents/INC-0099/nikto").status_code == 404


def test_analyze_ports_of_the_baseline(client, engine, data, cve_engine):
    """Le porte già aperte alla prima scansione si analizzano solo su richiesta."""
    watcher = QueueWatcher(engine, data, cve_engine=cve_engine)
    incoming = data / "scans" / "incoming"
    incoming.mkdir(parents=True)
    shutil.copy(FIXTURES / "nmap-baseline.xml", incoming / "periodica-servizi-1.xml")
    watcher.run_once()
    url = "/hosts/172.30.99.10/analyze"
    assert client.post(url).status_code == 422  # rete non autorizzata
    with Session(engine) as session:
        session.get(models.Settings, 1).target_subnets = ["172.30.99.0/24"]
        session.commit()

    started = client.post(url)
    assert started.status_code == 202 and started.json()["title"].startswith("Servizio già presente su 172.30.99.10: 80/http")
    assert client.post(url).status_code == 409  # già in analisi
    assert client.post("/hosts/172.30.99.99/analyze").status_code == 404
    [job] = (data / "jobs" / "nikto").glob("*.json")
    assert json.loads(job.read_text())["port"] == 80
    client.post(f"/scans/{job.stem}/stop")
    watcher.run_once()

    prompts = []

    def answer(body):
        prompts.append(json.dumps(body, ensure_ascii=False))
        return chat_reply(json.loads(json.dumps(GOOD_ANSWER).replace("CVE-2021-23017", "una falla nota")))

    LlmWorker(engine, ollama(answer)[0]).run_once()
    assert "già aperta alla prima scansione" in prompts[0] and "nuova porta aperta" not in prompts[0]
    [incident] = client.get("/incidents").json()
    assert incident["ports"] == [80]
    [entry] = client.get("/history").json()
    stages = {stage["name"]: (stage["status"], stage["note"]) for stage in entry["pipeline"]["stages"]}
    assert stages["Confronto"] == ("ok", "Snapshot iniziale") and stages["Nikto"][1] == "Interrotto dall'utente"
    assert stages["LLM"][0] == "ok"


def test_hosts_overview(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine)
    hosts = {h["ip"]: h for h in client.get("/hosts").json()}
    web1, web2 = hosts["172.30.99.10"], hosts["172.30.99.11"]
    assert web1["status"] == "warning" and web1["openIncidents"] == 1 and web1["maxSeverity"] == "alta"
    assert [p["port"] for p in web1["ports"]] == [80, 8080]
    assert web1["portChecks"][1] == {"port": 8080, "status": "verificata", "nikto": True, "severity": "alta"}
    assert web2["status"] == "offline" and web2["openIncidents"] == 0 and web2["maxSeverity"] is None
    assert web2["lastSeen"] < web1["lastSeen"]  # visto l'ultima volta nella baseline

    response = client.patch("/hosts/172.30.99.10", json={"role": "Server web di test"})
    assert response.status_code == 200 and response.json()["role"] == "Server web di test"
    assert client.patch("/hosts/10.9.9.9", json={"role": "x"}).status_code == 404
    assert client.patch("/hosts/non-un-ip", json={"role": "x"}).status_code == 422

    # Risolto l'incident, l'host torna "online".
    client.patch("/incidents/INC-0001", json={"status": "risolto"})
    assert {h["ip"]: h["status"] for h in client.get("/hosts").json()}["172.30.99.10"] == "online"


# ───────────── incident ─────────────

def test_incidents(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine)
    [incident] = client.get("/incidents").json()
    assert incident["hostname"] == "cd-lab-web1.cd-lab"
    assert incident["id"] == "INC-0001" and incident["snapshotId"] == "S-2"
    assert (incident["severity"], incident["score"]) == ("alta", 79)  # CVSS 7.7 × 10 + 2 (Nikto: 10 + 4 × 5 = 30)
    assert [c["cveId"] for c in incident["cves"]] == ["CVE-2021-23017", "CVE-2021-3618"]
    assert incident["cves"][0]["fixedVersion"] == "1.20.1"
    assert len(incident["nikto"]) == 4 and incident["nikto"][0]["id"].startswith("N-")
    assert incident["llm"]["mitigations"][0]["title"] == "Aggiornare nginx"

    response = client.patch("/incidents/INC-0001", json={"status": "in analisi"})
    assert response.status_code == 200 and response.json()["status"] == "in analisi"
    assert client.get("/incidents", params={"status": "in analisi"}).json()[0]["id"] == "INC-0001"
    assert client.get("/incidents", params={"status": "risolto"}).json() == []
    assert client.get("/incidents", params={"host": "172.30.99.11"}).json() == []
    assert client.patch("/incidents/INC-0001", json={"status": "chiuso"}).status_code == 422
    assert client.get("/incidents/INC-0002").status_code == 404
    assert client.get("/incidents/S-1").status_code == 404


# ───────────── scansione manuale ─────────────

def authorize(client):
    client.put("/settings", json=client.get("/settings").json() | {"targetSubnets": SUBNETS})


def test_manual_scan_requires_authorized_subnet(client, data):
    response = client.post("/scans", json={"target": "172.30.99.10", "profile": "rapida"})
    assert response.status_code == 422 and "Nessuna sottorete autorizzata" in response.json()["detail"]
    authorize(client)
    for target in ("8.8.8.8", "172.30.0.0/16", "-iL /etc/passwd", "172.30.99.10; reboot"):
        response = client.post("/scans", json={"target": target, "profile": "servizi"})
        assert response.status_code == 422, target
    assert client.post("/scans", json={"target": "172.30.99.10", "profile": "--script=vuln"}).status_code == 422
    assert not list((data / "jobs" / "nmap").glob("*.json"))


def test_manual_scan_lifecycle(client, engine, data):
    authorize(client)
    response = client.post("/scans", json={"target": "172.30.99.10", "profile": "rapida"})
    assert response.status_code == 202
    job = response.json()
    assert job["status"] == "in coda" and job["target"] == "172.30.99.10" and job["snapshotId"] is None
    jobs = data / "jobs" / "nmap"
    path = jobs / f"{job['id']}.json"
    assert json.loads(path.read_text()) == {"target": "172.30.99.10", "profile": "rapida"}

    status = lambda: client.get(f"/scans/{job['id']}").json()["status"]  # noqa: E731
    os.replace(path, jobs / f"{job['id']}.running")
    assert status() == "in corso"
    (jobs / "done").mkdir()
    os.replace(jobs / f"{job['id']}.running", jobs / "done" / f"{job['id']}.json")
    assert status() == "in corso"  # lo scanner ha finito, ma l'XML non è ancora stato importato

    with Session(engine) as session:
        session.add(models.Snapshot(kind="manuale", profile="rapida", target="172.30.99.10", source_file=f"manuale-rapida-{job['id']}.xml"))
        session.commit()
    done = client.get(f"/scans/{job['id']}").json()
    assert done["status"] == "completata" and done["snapshotId"] == "S-1"


def test_manual_scan_failure_and_unknown_ids(client, data):
    authorize(client)
    job = client.post("/scans", json={"target": "172.30.99.0/28"}).json()
    assert job["profile"] == "servizi" and job["target"] == "172.30.99.0/28"
    failed = data / "jobs" / "nmap" / "failed"
    failed.mkdir()
    os.replace(data / "jobs" / "nmap" / f"{job['id']}.json", failed / f"{job['id']}.json")
    assert client.get(f"/scans/{job['id']}").json()["status"] == "fallita"
    assert client.get("/scans/m1-abcdef").status_code == 404
    assert client.get("/scans/..%2F..%2Fconfig%2Fscan").status_code == 404


def test_active_scan_shows_the_hostname(client, engine, data):
    with Session(engine) as session:
        session.add(models.Host(ip="172.30.99.20", hostname="nas"))
        session.commit()
    jobs = data / "jobs"
    for path, job in (("nikto/nikto-0123456789ab.json", {"host": "172.30.99.20", "port": 80}),
                      ("nmap/m1-abcdef.json", {"target": "172.30.99.20/32 172.30.99.21/32"})):
        (jobs / path).parent.mkdir(parents=True, exist_ok=True)
        (jobs / path).write_text(json.dumps(job))
    targets = {scan["scanner"]: scan["target"] for scan in client.get("/scans").json()}
    assert targets == {"nikto": "172.30.99.20:80 (nas)", "nmap": "172.30.99.20 (nas), 172.30.99.21"}


def test_manual_scan_by_known_hostname(client, engine, data):
    authorize(client)
    with Session(engine) as session:
        session.add(models.Host(ip="172.30.99.20", hostname="nas"))
        session.commit()
    job = client.post("/scans", json={"target": "nas", "profile": "servizi"}).json()
    assert job["target"] == "172.30.99.20"
    assert client.post("/scans", json={"target": "sconosciuto"}).status_code == 422


def test_scan_files_listing(client, engine, data, cve_engine):
    run_lab(engine, data, cve_engine)
    files = client.get("/scans/files").json()
    assert files["nmap"] == [] and len(files["archivio"]["nmap"]) == 3 and len(files["archivio"]["nikto"]) == 1


# ───────────── stato dei componenti ─────────────

def heartbeat(data: Path, name: str, **values) -> None:
    (data / "status").mkdir(parents=True, exist_ok=True)
    (data / "status" / f"{name}.json").write_text(json.dumps(values))


def engine_map(client) -> dict[str, tuple[str, str]]:
    return {item["container"]: (item["status"], item["detail"]) for item in client.get("/engine").json()}


def test_engine_status(client, data, cve_engine, probe):
    status = engine_map(client)
    assert list(status) == ["scanner-nmap", "scanner-nikto", "backend", "ollama", "database", "database CVE", "notifiche email"]
    assert status["notifiche email"] == ("in attesa", "Server SMTP non configurato (SMTP_HOST nel .env).")
    assert status["scanner-nmap"] == ("arrestato", "Nessun segnale: container non avviato")
    assert status["ollama"] == ("in attesa", "qwen3.5:9b pronto, si carica al primo incident")
    assert status["database CVE"][0] == "attivo" and status["database CVE"][1].startswith("5 CVE")
    assert status["backend"] == ("attivo", "API e pipeline pronte")

    now = time.time()
    heartbeat(data, "nmap", state="in attesa", next_run=now + 600, updated=now)
    heartbeat(data, "nikto", state="in attesa", updated=now - 600)
    assert engine_map(client)["scanner-nmap"] == ("in attesa", "Nessuna sottorete autorizzata")
    authorize(client)
    status = engine_map(client)
    assert status["scanner-nmap"] == ("in attesa", "Prossima scansione tra 10 min")
    assert status["scanner-nikto"] == ("arrestato", "Nessun segnale da 10 min")

    heartbeat(data, "nmap", state="scansione periodica", next_run=now, updated=now - 900)
    assert engine_map(client)["scanner-nmap"] == ("attivo", "Scansione periodica")  # durante la scansione l'heartbeat è fermo

    probe.state["result"] = {"available": ["qwen3.5:9b"], "loaded": ["qwen3.5:9b"]}
    assert engine_map(client)["ollama"] == ("attivo", "qwen3.5:9b caricato")
    probe.state["result"] = {"available": ["llama3:latest"], "loaded": []}
    assert engine_map(client)["ollama"] == (
        "da configurare", "qwen3.5:9b non scaricato. Installati: llama3:latest (si scelgono in Impostazioni → Modello)")
    probe.state["result"] = {"available": [], "loaded": []}
    assert engine_map(client)["ollama"] == ("da configurare", "Nessun modello scaricato: sceglilo in Impostazioni → Modello")
    probe.state["result"] = ConnectionError("refused")
    assert engine_map(client)["ollama"] == ("arrestato", "Non raggiungibile")


def test_engine_with_empty_cve_database(client, engine):
    empty = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    app.dependency_overrides[deps.get_cve_engine] = lambda: empty
    assert engine_map(client)["database CVE"] == ("in attesa", "Vuoto: scaricalo in Impostazioni → Vulnerabilità note")


def test_openapi_lists_dashboard_endpoints(client):
    paths = client.get("/openapi.json").json()["paths"]
    for path in ("/settings", "/hosts", "/hosts/{ip}", "/snapshots", "/snapshots/{code}", "/history",
                 "/incidents", "/incidents/{code}", "/scans", "/scans/{job_id}", "/scans/{scan_id}/stop", "/scans/files", "/engine", "/notifications/test"):
        assert path in paths, path
