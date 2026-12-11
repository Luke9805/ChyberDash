"""Contratto tra backend e dashboard.

Controlla che i campi degli schemi delle API coincidano con i tipi TypeScript
usati dalla dashboard (ui/cyberdash/lib/types.ts). Se qualcuno aggiunge o rinomina
un campo da una sola parte, questo test fallisce.
Viene saltato se la cartella ui/ non è disponibile (ad esempio dentro l'immagine Docker).
"""

import re
from pathlib import Path

import pytest

from app import schemas

TYPES_TS = Path(__file__).resolve().parents[2] / "ui" / "cyberdash" / "lib" / "types.ts"

# tipo TypeScript → schema Pydantic
CONTRACT = {
    "Port": schemas.PortOut,
    "Host": schemas.HostOut,
    "HostScan": schemas.HostScanOut,
    "Snapshot": schemas.SnapshotOut,
    "NiktoFinding": schemas.NiktoFindingOut,
    "CveMatch": schemas.CveMatchOut,
    "Mitigation": schemas.Mitigation,
    "LlmReport": schemas.LlmReportOut,
    "Incident": schemas.IncidentOut,
    "Settings": schemas.SettingsSchema,
}


def typescript_fields() -> dict[str, set[str]]:
    source = TYPES_TS.read_text(encoding="utf-8")
    types = {}
    for name, body in re.findall(r"export type (\w+) = \{\n(.*?)\n\}", source, flags=re.DOTALL):
        types[name] = set(re.findall(r"^  (\w+)\??:", body, flags=re.MULTILINE))
    return types


@pytest.mark.skipif(not TYPES_TS.exists(), reason="ui/cyberdash/lib/types.ts non disponibile")
@pytest.mark.parametrize("ts_name", sorted(CONTRACT))
def test_schema_matches_dashboard_type(ts_name):
    ts_fields = typescript_fields()[ts_name]
    api_fields = {field.alias or name for name, field in CONTRACT[ts_name].model_fields.items()}
    assert api_fields == ts_fields, f"{ts_name}: solo backend {api_fields - ts_fields}, solo UI {ts_fields - api_fields}"
