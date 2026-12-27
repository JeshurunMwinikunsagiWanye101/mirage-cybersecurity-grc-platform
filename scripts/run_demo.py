"""Reproducible demonstration (TestClient, isolated DB, synthetic org).

Builds a fabricated organisation with assets, ISO 27001:2022 Annex A (subset)
controls, scored risks (incl. one time-boxed acceptance), policies, audit
findings, and evidence; then produces compliance stats and a management
report. Writes evidence/demo-transcript.txt + evidence/sample-grc-report.md.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient

from grc_platform.app import create_app
from grc_platform.config import Settings

CONTROLS = [
    ("A.5.1", "IMPLEMENTED"),
    ("A.5.15", "IMPLEMENTED"),
    ("A.5.34", "PARTIAL"),
    ("A.8.2", "IMPLEMENTED"),
    ("A.8.8", "PARTIAL"),
    ("A.8.13", "IMPLEMENTED"),
    ("A.8.15", "PARTIAL"),
    ("A.8.24", "NOT_IMPLEMENTED"),
]

RISKS = [
    {"title": "Ransomware disrupts core banking services (synthetic scenario)",
     "asset_ref": "Core banking platform", "likelihood": 4, "impact": 5,
     "control_effectiveness": 40, "treatment": "mitigate"},
    {"title": "Personal-data exposure via excessive access rights (synthetic)",
     "asset_ref": "Customer database", "likelihood": 3, "impact": 5,
     "control_effectiveness": 60, "treatment": "mitigate"},
    {"title": "Legacy unpatched edge service (synthetic, low residual)",
     "asset_ref": "Legacy edge service", "likelihood": 2, "impact": 3,
     "control_effectiveness": 50, "treatment": "accept", "acceptance_expiry": "2027-06-30"},
]



import os


def _require(condition: bool, detail: object = "demo check failed") -> None:
    """Fail the demo loudly (works under `python -O`, unlike bare assert)."""
    if not condition:
        raise SystemExit(f"Demo check failed: {detail}")


_DEMO_PASSWORDS = {
    "admin": os.environ.get("MIRAGE_DEMO_ADMIN_PASSWORD", "MirageAdmin!2026"),
    "analyst": os.environ.get("MIRAGE_DEMO_ANALYST_PASSWORD", "MirageAnalyst!2026"),
    "viewer": os.environ.get("MIRAGE_DEMO_VIEWER_PASSWORD", "MirageViewer!2026"),
}

def main() -> int:
    evidence = ROOT / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    lines: list[str] = ["Mirage GRC Platform — demonstration (synthetic organisation only)", ""]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings.from_env(root=ROOT, db_path=Path(tmp) / "demo.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})
        fastapi_app = create_app(settings)
        client = TestClient(fastapi_app)
        login = client.post("/api/auth/login", json={"username": "analyst",
                                                     "password": _DEMO_PASSWORDS["analyst"]})
        _require(login.status_code == 200, login.text)
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        log("LOGIN analyst -> HTTP 200")

        org = client.post("/api/organisations", headers=headers, json={
            "name": "SYNTHETIC DEMO — Example Financial Services Ltd",
            "sector": "Financial services (fabricated training organisation)"})
        _require(org.status_code == 201, org.text)
        org_id = org.json()["id"]
        log(f"ORG #{org_id} created (synthetic)")

        for name, criticality in (("Core banking platform", 5), ("Customer database", 5),
                                  ("Legacy edge service", 2)):
            r = client.post(f"/api/organisations/{org_id}/assets", headers=headers,
                            json={"name": name, "owner": "platform-team", "criticality": criticality})
            _require(r.status_code == 201, r.text)
        log("ASSETS 3 registered")

        for iso_id, status in CONTROLS:
            r = client.post(f"/api/organisations/{org_id}/controls", headers=headers,
                            json={"iso_id": iso_id, "status": status,
                                  "evidence_ref": "synthetic-evidence-ref"})
            _require(r.status_code == 201, r.text)
        log(f"CONTROLS {len(CONTROLS)} mapped to ISO/IEC 27001:2022 Annex A subset")

        for risk in RISKS:
            r = client.post(f"/api/organisations/{org_id}/risks", headers=headers, json=risk)
            _require(r.status_code == 201, r.text)
            body = r.json()
            log(f"RISK inherent={body['inherent_score']} ({body['inherent_band']}) "
                f"residual={body['residual_score']} ({body['residual_band']}) "
                f"appetite={body['appetite']} :: {body['title']}")

        for title, status in (("Information Security Policy", "APPROVED"),
                              ("Access Control Policy", "APPROVED")):
            r = client.post(f"/api/organisations/{org_id}/policies", headers=headers,
                            json={"title": title, "version": "2.0", "status": status,
                                  "review_date": "2027-01-31"})
            _require(r.status_code == 201, r.text)
        log("POLICIES 2 approved (synthetic)")

        r = client.post(f"/api/organisations/{org_id}/findings", headers=headers, json={
            "title": "Quarterly access recertification overdue (synthetic finding)",
            "severity": "HIGH", "due_date": "2027-03-31",
            "remediation": "Complete recertification and evidence pack."})
        _require(r.status_code == 201, r.text)
        r = client.post(f"/api/organisations/{org_id}/evidence", headers=headers, json={
            "title": "Synthetic evidence pack — access review", "reference": "EV-DEMO-001",
            "source": "fabricated training record"})
        _require(r.status_code == 201, r.text)
        log("FINDING + EVIDENCE recorded (synthetic)")

        detail = client.get(f"/api/organisations/{org_id}", headers=headers).json()
        log(f"COMPLIANCE (subset) = {detail['compliance_percentage']}%")
        stats = client.get("/api/stats", headers=headers)
        log(f"STATS {json.dumps(stats.json())}")

        report = client.get(f"/api/organisations/{org_id}/report", headers=headers)
        _require(report.status_code == 200, "demo check failed")
        (evidence / "sample-grc-report.md").write_text(report.text, encoding="utf-8")
        log(f"REPORT written: evidence/sample-grc-report.md ({len(report.text)} chars)")

        dash = client.get("/")
        log(f"DASHBOARD GET / -> HTTP {dash.status_code} contains_table={'<table' in dash.text}")

        client.close()
        fastapi_app.state.connection.close()

    (evidence / "demo-transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nTranscript saved: {evidence / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
