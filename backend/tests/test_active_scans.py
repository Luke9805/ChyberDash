"""Scansioni in corso: avanzamento, elenco e blocco (GET /scans, POST /scans/{id}/stop)."""

import json
import time
from pathlib import Path

import pytest

from app import jobqueue
from app.progress import Progress, nikto_progress, nmap_progress
from test_api import client, cve_engine, data, probe  # noqa: F401  (fixture condivise)

MANUAL, PERIODIC, NIKTO = "m1700000000-abcdef", "p1700000000", "nikto-0123456789ab"


def task(name: str, percent: float) -> str:
    return f'<taskprogress task="{name}" time="1" percent="{percent:.2f}" remaining="3" etc="4"/>\n'


def write(path: Path, text: str = "{}") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def job(data: Path, scanner: str, name: str, **values) -> Path:
    return write(data / "jobs" / scanner / name, json.dumps(values))


def running(data: Path, scanner: str, *, age: float = 0, **scan) -> None:
    beat = {"state": "scansione", "updated": time.time() - age, "scan": {"started": 1700000000} | scan}
    write(data / "status" / f"{scanner}.json", json.dumps(beat))


# ───────────── avanzamento ─────────────

def test_nmap_progress_maps_phases_to_one_bar(tmp_path):
    xml = tmp_path / "scan.tmp"
    assert nmap_progress(xml) == Progress(None, None)  # file non ancora creato
    text = '<?xml version="1.0"?>\n<nmaprun args="nmap">\n'
    write(xml, text)
    assert nmap_progress(xml) == Progress(None, None)
    seen = []
    for name, percent in (("ARP Ping Scan", 50), ("SYN Stealth Scan", 0), ("SYN Stealth Scan", 50), ("Service scan", 10), ("NSE", 99.9)):
        text += task(name, percent)
        write(xml, text)  # sempre senza </nmaprun>: Nmap sta ancora scrivendo
        seen.append(nmap_progress(xml))
    assert [item.percent for item in seen] == sorted(item.percent for item in seen)
    assert seen[2] == Progress(38, "Scansione delle porte")
    assert seen[-1] == Progress(99, "Ultimi controlli")  # mai 100 finché la scansione non è finita


def test_nmap_progress_never_goes_back(tmp_path):
    """Su reti grandi Nmap ripete le fasi per ogni gruppo di host."""
    xml = write(tmp_path / "scan.tmp", task("Service scan", 100) + task("SYN Stealth Scan", 10) + task("Fase sconosciuta", 5))
    assert nmap_progress(xml) == Progress(97, "Scansione delle porte")


def test_nmap_progress_ignores_a_tag_cut_in_half(tmp_path):
    xml = write(tmp_path / "scan.tmp", task("SYN Stealth Scan", 20) + '<taskprogress task="SYN Stealth Scan" time="1" perc')
    assert nmap_progress(xml).percent == 27


def test_nikto_progress(tmp_path):
    log = tmp_path / "nikto.log"
    assert nikto_progress(log).percent is None
    write(log, "- Nikto v2.1.6\n- STATUS: Starting up!\n")
    assert nikto_progress(log).percent is None
    write(log, "- STATUS: Completed 500 requests (~7% complete, 40 seconds left)\n- STATUS: Completed 1000 requests (~14% complete, 30 seconds left)\n")
    assert nikto_progress(log).percent == 14
    assert nikto_progress(log, 0.8).percent == 80  # dispositivo lento: finirà per limite di tempo
    assert nikto_progress(log, 1.2).percent == 99


# ───────────── elenco ─────────────

def test_no_active_scans(client, data):
    assert client.get("/scans").json() == []


def test_active_scans_of_every_kind(client, data):
    running(data, "nmap", id=PERIODIC, kind="periodica", target="172.30.99.0/24 172.30.98.0/24", profile="servizi")
    write(data / "scans" / "incoming" / ".periodica-servizi-1700000000.xml.tmp", task("SYN Stealth Scan", 50))
    job(data, "nmap", f"{MANUAL}.json", target="172.30.99.10", profile="rapida")
    job(data, "nikto", f"{NIKTO}.running", host="172.30.99.10", port=8080, ssl=False)
    running(data, "nikto", id=NIKTO, kind="nikto", target="172.30.99.10:8080", started=int(time.time()))
    write(data / "status" / "nikto-progress.log", "- STATUS: Completed 500 requests (~7% complete, 40 seconds left)\n")

    periodic, nikto, queued = client.get("/scans").json()
    assert periodic == {
        "id": PERIODIC, "scanner": "nmap", "kind": "periodica", "target": "172.30.99.0/24, 172.30.98.0/24", "profile": "servizi",
        "status": "in corso", "progress": 38, "phase": "Scansione delle porte", "startedAt": "2023-11-14T22:13:20Z", "stopping": False,
    }
    assert (nikto["id"], nikto["kind"], nikto["target"], nikto["profile"], nikto["progress"]) == (NIKTO, "nikto", "172.30.99.10:8080", None, 7)
    assert (queued["id"], queued["kind"], queued["status"], queued["progress"]) == (MANUAL, "manuale", "in coda", None)


def test_manual_scan_progress_uses_its_own_file(client, data):
    job(data, "nmap", f"{MANUAL}.running", target="172.30.99.10", profile="rapida")
    [scan] = client.get("/scans").json()  # preso in carico, heartbeat non ancora aggiornato
    assert (scan["status"], scan["progress"], scan["startedAt"]) == ("in corso", None, None)
    running(data, "nmap", id=MANUAL, kind="manuale", target="172.30.99.10", profile="rapida")
    write(data / "scans" / "incoming" / f".manuale-rapida-{MANUAL}.xml.tmp", task("Service scan", 100))
    [scan] = client.get("/scans").json()
    assert (scan["kind"], scan["progress"]) == ("manuale", 97)


def test_stale_or_malformed_heartbeats_are_ignored(client, data):
    running(data, "nmap", age=4 * 3600, id=PERIODIC, target="172.30.99.0/24", profile="servizi")
    running(data, "nikto", id="../../config/scan", target="x")
    assert client.get("/scans").json() == []
    write(data / "status" / "nmap.json", "non json")
    write(data / "status" / "nikto.json", "[]")
    job(data, "nmap", "estraneo.json", target="x")
    assert client.get("/scans").json() == []


# ───────────── blocco ─────────────

def test_stop_queued_scan_leaves_the_queue(client, data):
    path = job(data, "nmap", f"{MANUAL}.json", target="172.30.99.10", profile="rapida")
    response = client.post(f"/scans/{MANUAL}/stop")
    assert response.status_code == 202 and response.json() == {"id": MANUAL, "status": "interrotta"}
    assert not path.exists() and not path.with_suffix(".cancel").exists()
    assert client.get(f"/scans/{MANUAL}").json()["status"] == "interrotta"
    assert client.get("/scans").json() == []
    assert client.post(f"/scans/{MANUAL}/stop").status_code == 409


@pytest.mark.parametrize("scanner, scan_id", [("nmap", MANUAL), ("nmap", PERIODIC), ("nikto", NIKTO)])
def test_stop_running_scan_asks_the_scanner(client, data, scanner, scan_id):
    running(data, scanner, id=scan_id, target="172.30.99.10", profile="servizi")
    response = client.post(f"/scans/{scan_id}/stop")
    assert response.status_code == 202 and response.json()["status"] == "in corso"
    assert (data / "jobs" / scanner / f"{scan_id}.cancel").exists()
    [scan] = client.get("/scans").json()
    assert scan["stopping"] is True
    assert client.post(f"/scans/{scan_id}/stop").status_code == 202  # ripetibile


def test_stop_only_the_requested_scan(client, data):
    running(data, "nmap", id=PERIODIC, target="172.30.99.0/24", profile="servizi")
    job(data, "nmap", f"{MANUAL}.json", target="172.30.99.10", profile="rapida")
    client.post(f"/scans/{MANUAL}/stop")
    [scan] = client.get("/scans").json()
    assert scan["id"] == PERIODIC and scan["stopping"] is False


def test_stop_finished_or_unknown_scan(client, data):
    job(data, "nmap", f"done/{MANUAL}.json", target="172.30.99.10", profile="rapida")
    assert client.post(f"/scans/{MANUAL}/stop").status_code == 409
    assert client.post(f"/scans/{PERIODIC}/stop").status_code == 409
    assert client.post("/scans/m1-abcdef/stop").status_code == 404
    write(data / "config" / "scan.json")
    for scan_id in ("..%2F..%2Fconfig%2Fscan", "scan", f"{MANUAL}%0A", "nikto-ZZ"):
        assert client.post(f"/scans/{scan_id}/stop").status_code == 404, scan_id
    assert (data / "config" / "scan.json").exists()
    assert not list(data.rglob("*.cancel"))


def test_ids_created_by_the_backend_are_accepted(data):
    scan_id = jobqueue.enqueue_nmap("172.30.99.10", "rapida", ["172.30.99.0/24"], data)
    assert jobqueue.request_stop(scan_id, data) == "interrotta"
    assert jobqueue.SCAN_IDS["nikto"].fullmatch(jobqueue.new_nikto_name())


# ───────────── output di Nikto ─────────────

def test_nikto_output_of_the_running_scan(client, data):
    url = f"/scans/{NIKTO}/output"
    log = write(data / "status" / "nikto-progress.log", "- Nikto v2.1.6\n+ Server: \x1b[31mfinto\x00\n")
    assert client.get(url).status_code == 404  # nessuna scansione in corso
    running(data, "nikto", id=NIKTO, target="172.30.99.10:80")
    assert client.get(url).json() == {"text": "- Nikto v2.1.6\n+ Server: [31mfinto\n"}
    assert client.get("/scans/nikto-ffffffffffff/output").status_code == 404
    assert client.get(f"/scans/{MANUAL}/output").status_code == 404
    log.write_text("x" * 100_000 + "fine")
    text = client.get(url).json()["text"]
    assert len(text) == jobqueue.OUTPUT_MAX_BYTES and text.endswith("fine")
    log.unlink()
    assert client.get(url).json() == {"text": ""}
