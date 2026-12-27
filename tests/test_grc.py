"""Tests: risk maths, treatment/acceptance rules, ISO mapping, API registers."""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from grc_platform.app import create_app
from grc_platform.config import Settings
from grc_platform.domain import (
    DomainError,
    compliance_percentage,
    inherent_risk,
    residual_risk,
    risk_appetite_decision,
    risk_band,
    validate_control_status,
    validate_iso_id,
    validate_treatment,
)


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})))


def auth(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return auth(client, "analyst", "MirageAnalyst!2026")


def make_org(client: TestClient, headers: dict[str, str]) -> int:
    resp = client.post("/api/organisations", headers=headers, json={
        "name": "SYNTHETIC ORG", "sector": "training"})
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


# -------------------------------------------------------------------- domain

def test_risk_scoring_and_bands() -> None:
    assert inherent_risk(4, 5) == 20 and risk_band(20) == "CRITICAL"
    assert inherent_risk(3, 4) == 12 and risk_band(12) == "HIGH"
    assert risk_band(6) == "MEDIUM" and risk_band(4) == "LOW"
    with pytest.raises(DomainError):
        inherent_risk(0, 3)


def test_residual_risk_reduces_with_effectiveness() -> None:
    assert residual_risk(4, 5, 0) == 20
    assert residual_risk(4, 5, 50) == 10
    assert residual_risk(2, 3, 50) == 3
    with pytest.raises(DomainError):
        residual_risk(3, 3, 95)


def test_acceptance_requires_future_expiry_and_low_residual() -> None:
    validate_treatment("accept", residual_score=3, acceptance_expiry="2099-01-01",
                       today=date.today())
    with pytest.raises(DomainError):
        validate_treatment("accept", residual_score=3, acceptance_expiry=None, today=date.today())
    with pytest.raises(DomainError):
        validate_treatment("accept", residual_score=15, acceptance_expiry="2099-01-01",
                           today=date.today())
    with pytest.raises(DomainError):
        validate_treatment("accept", residual_score=3, acceptance_expiry="2000-01-01",
                           today=date.today())


def test_iso_subset_and_compliance() -> None:
    assert validate_iso_id("a.8.15") == "A.8.15"
    with pytest.raises(DomainError):
        validate_iso_id("A.99.99")
    assert validate_control_status("implemented") == "IMPLEMENTED"
    assert compliance_percentage(["IMPLEMENTED", "IMPLEMENTED", "PARTIAL", "NOT_IMPLEMENTED"]) == 62.5
    assert compliance_percentage(["NOT_APPLICABLE"]) == 100.0
    assert risk_appetite_decision(5) == "WITHIN_APPETITE"
    assert risk_appetite_decision(20) == "EXCEEDS_APPETITE"


# ----------------------------------------------------------------------- api

def test_full_register_flow(client: TestClient, analyst: dict[str, str]) -> None:
    org_id = make_org(client, analyst)
    assert client.post(f"/api/organisations/{org_id}/assets", headers=analyst, json={
        "name": "Core platform", "owner": "platform", "criticality": 5}).status_code == 201
    assert client.post(f"/api/organisations/{org_id}/controls", headers=analyst, json={
        "iso_id": "A.8.15", "status": "PARTIAL"}).status_code == 201
    assert client.post(f"/api/organisations/{org_id}/controls", headers=analyst, json={
        "iso_id": "A.5.1", "status": "IMPLEMENTED"}).status_code == 201

    risk = client.post(f"/api/organisations/{org_id}/risks", headers=analyst, json={
        "title": "Synthetic ransomware risk", "likelihood": 4, "impact": 5,
        "control_effectiveness": 40, "treatment": "mitigate"})
    assert risk.status_code == 201
    body = risk.json()
    assert body["inherent_score"] == 20 and body["residual_score"] == 12
    assert body["residual_band"] == "HIGH"

    assert client.post(f"/api/organisations/{org_id}/policies", headers=analyst, json={
        "title": "ISMS Policy", "status": "APPROVED"}).status_code == 201
    assert client.post(f"/api/organisations/{org_id}/findings", headers=analyst, json={
        "title": "Access review overdue", "severity": "HIGH"}).status_code == 201
    assert client.post(f"/api/organisations/{org_id}/evidence", headers=analyst, json={
        "title": "Access review pack", "reference": "EV-1"}).status_code == 201

    detail = client.get(f"/api/organisations/{org_id}", headers=analyst)
    assert detail.status_code == 200
    assert detail.json()["compliance_percentage"] == 75.0

    report = client.get(f"/api/organisations/{org_id}/report", headers=analyst)
    assert report.status_code == 200 and "does not certify" in report.text


def test_acceptance_rules_enforced_via_api(client: TestClient, analyst: dict[str, str]) -> None:
    org_id = make_org(client, analyst)
    # High residual (20) cannot be accepted
    resp = client.post(f"/api/organisations/{org_id}/risks", headers=analyst, json={
        "title": "too dangerous to accept", "likelihood": 5, "impact": 4,
        "control_effectiveness": 0, "treatment": "accept", "acceptance_expiry": "2099-01-01"})
    assert resp.status_code == 422
    # Low residual with future expiry can be accepted
    ok = client.post(f"/api/organisations/{org_id}/risks", headers=analyst, json={
        "title": "low residual", "likelihood": 2, "impact": 3,
        "control_effectiveness": 50, "treatment": "accept", "acceptance_expiry": "2099-01-01"})
    assert ok.status_code == 201 and ok.json()["status"] == "ACCEPTED"


def test_validation_and_rbac(client: TestClient, analyst: dict[str, str]) -> None:
    org_id = make_org(client, analyst)
    assert client.post(f"/api/organisations/{org_id}/controls", headers=analyst, json={
        "iso_id": "A.99", "status": "IMPLEMENTED"}).status_code == 422
    assert client.post(f"/api/organisations/{org_id}/controls", headers=analyst, json={
        "iso_id": "A.5.1", "status": "SOMETIMES"}).status_code == 422
    viewer = auth(client, "viewer", "MirageViewer!2026")
    assert client.post("/api/organisations", headers=viewer, json={"name": "nope"}).status_code == 403


def test_dashboard(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200 and "GRC" in resp.text


# --- Audit remediation regression tests (SEC-01 credentials / SEC-02 sessions) ---

def _remediation_passwords() -> dict[str, str]:
    return {"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"}


def test_missing_seed_passwords_fail_fast(tmp_path, monkeypatch) -> None:
    for role in ("ADMIN", "ANALYST", "VIEWER"):
        monkeypatch.delenv(f"GRC_{role}_PASSWORD", raising=False)
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "nocreds.db")
    with pytest.raises(RuntimeError, match="Missing required environment"):
        settings.require_seed_passwords()
    with pytest.raises(RuntimeError, match="Missing required environment"):
        create_app(settings)


def test_session_expiry_enforced(tmp_path) -> None:
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "expiry.db",
                                 seed_passwords=_remediation_passwords())
    app = create_app(settings)
    client = TestClient(app)
    login = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/organisations", headers=headers).status_code == 200
    app.state.connection.execute(
        "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z'")
    app.state.connection.commit()
    assert client.get("/api/organisations", headers=headers).status_code == 401


def test_login_throttling_locks_out(tmp_path) -> None:
    import time as _time

    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "throttle.db",
                                 seed_passwords=_remediation_passwords(),
                                 login_max_attempts=3, login_lockout_seconds=1)
    client = TestClient(create_app(settings))
    for _ in range(3):
        resp = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong-password"})
        assert resp.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert locked.status_code == 429
    _time.sleep(1.2)
    ok = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert ok.status_code == 200
