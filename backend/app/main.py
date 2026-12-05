from pathlib import Path
from fastapi import FastAPI

SCANS = Path("/data/scans")

app = FastAPI(title="CyberDash backend")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/scans")
def list_scans():
    """Elenca gli XML trovati nel volume condiviso."""
    return {
        "nmap": sorted(f.name for f in (SCANS / "incoming").glob("*.xml")),
        "nikto": sorted(f.name for f in (SCANS / "nikto").glob("*.xml")),
    }