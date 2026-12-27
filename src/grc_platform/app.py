"""FastAPI application: GRC registers, risk scoring, compliance, reporting.

Demonstration data is a synthetic organisation. Standards references are
context only — this platform certifies nobody and guarantees no compliance.
"""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import html
import time
from datetime import date
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .config import Settings
from .db import audit, connect, expiry_timestamp, utc_now
from .domain import (
    ISO27001_ANNEX_A_SUBSET,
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
from .security import new_session_token, seed_users, token_digest, verify_password

WRITE_ROLES = {"admin", "analyst"}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class OrgIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    sector: str = Field(default="", max_length=128)


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    owner: str = Field(default="", max_length=128)
    criticality: int = Field(default=3, ge=1, le=5)


class ControlIn(BaseModel):
    iso_id: str = Field(min_length=1, max_length=16)
    status: str = Field(default="NOT_IMPLEMENTED", max_length=32)
    evidence_ref: str = Field(default="", max_length=512)


class RiskIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    asset_ref: str = Field(default="", max_length=200)
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    control_effectiveness: int = Field(default=0, ge=0, le=90)
    treatment: str = Field(default="mitigate", max_length=32)
    acceptance_expiry: str | None = Field(default=None, max_length=16)


class PolicyIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    version: str = Field(default="1.0", max_length=32)
    status: str = Field(default="DRAFT", max_length=32)
    review_date: str = Field(default="", max_length=16)


class FindingIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(default="MEDIUM", max_length=16)
    due_date: str = Field(default="", max_length=16)
    remediation: str = Field(default="", max_length=2000)


class EvidenceIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    reference: str = Field(default="", max_length=512)
    source: str = Field(default="", max_length=256)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    seed_passwords = settings.require_seed_passwords()  # fail fast before opening the DB
    conn = connect(settings.db_path)
    seed_users(conn, seed_passwords)
    app = FastAPI(title="Mirage Cybersecurity GRC Platform")
    app.state.connection = conn

    def current_user(request: Request) -> dict[str, Any]:
        header = request.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        row = conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_digest = ? AND s.expires_at > ?", (token_digest(header[7:].strip()), utc_now())).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Invalid or expired session")
        return dict(row)

    def require_write(user: dict[str, Any]) -> None:
        if user["role"] not in WRITE_ROLES:
            raise HTTPException(status_code=403, detail="Role may not modify GRC registers")

    def get_org(org_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM organisations WHERE id = ?", (org_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Organisation not found")
        return dict(row)

    def rows_for(table: str, org_id: int) -> list[dict[str, Any]]:
        sql = f"SELECT * FROM {table} WHERE org_id = ? ORDER BY id"  # nosec B608 - fixed table name
        return [dict(r) for r in conn.execute(sql, (org_id,)).fetchall()]

    _login_failures: dict[str, tuple[int, float]] = {}

    def _login_locked(username: str) -> bool:
        _count, locked_until = _login_failures.get(username, (0, 0.0))
        return locked_until > time.monotonic()

    def _record_failed_login(username: str) -> None:
        count, _locked_until = _login_failures.get(username, (0, 0.0))
        count += 1
        locked_until = time.monotonic() + settings.login_lockout_seconds if count >= settings.login_max_attempts else 0.0
        _login_failures[username] = (count, locked_until)

    @app.post("/api/auth/login")
    def login(payload: LoginIn) -> dict[str, Any]:
        if _login_locked(payload.username):
            raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?",
                           (payload.username,)).fetchone()
        if row is None or not verify_password(payload.password, row["password_hash"]):
            _record_failed_login(payload.username)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        _login_failures.pop(payload.username, None)
        token = new_session_token()
        conn.execute("INSERT INTO sessions(token_digest, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                     (token_digest(token), row["username"], utc_now(), expiry_timestamp(settings.session_ttl_seconds)))
        conn.commit()
        audit(conn, row["username"], "LOGIN", "user", row["username"])
        return {"access_token": token, "token_type": "bearer",  # nosec B105
                "user": {"username": row["username"], "role": row["role"]}}

    @app.post("/api/organisations", status_code=201)
    def create_org(payload: OrgIn, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        cur = conn.execute("INSERT INTO organisations(name, sector, created_at) VALUES (?, ?, ?)",
                           (payload.name, payload.sector, utc_now()))
        conn.commit()
        audit(conn, user["username"], "ORG_CREATED", f"org:{int(cur.lastrowid)}", payload.name)
        return get_org(int(cur.lastrowid))

    @app.get("/api/organisations")
    def list_orgs(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        rows = conn.execute("SELECT * FROM organisations ORDER BY id DESC").fetchall()
        return {"organisations": [dict(r) for r in rows], "count": len(rows)}

    @app.post("/api/organisations/{org_id}/assets", status_code=201)
    def add_asset(org_id: int, payload: AssetIn,
                  user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        cur = conn.execute(
            "INSERT INTO assets(org_id, name, owner, criticality, created_at) VALUES (?, ?, ?, ?, ?)",
            (org_id, payload.name, payload.owner, payload.criticality, utc_now()))
        conn.commit()
        audit(conn, user["username"], "ASSET_ADDED", f"org:{org_id}", payload.name)
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/organisations/{org_id}/controls", status_code=201)
    def add_control(org_id: int, payload: ControlIn,
                    user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        try:
            iso_id = validate_iso_id(payload.iso_id)
            status = validate_control_status(payload.status)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        cur = conn.execute(
            "INSERT INTO controls(org_id, iso_id, name, status, evidence_ref, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (org_id, iso_id, ISO27001_ANNEX_A_SUBSET[iso_id], status, payload.evidence_ref, utc_now()))
        conn.commit()
        audit(conn, user["username"], "CONTROL_ADDED", f"org:{org_id}", iso_id)
        row = conn.execute("SELECT * FROM controls WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/organisations/{org_id}/risks", status_code=201)
    def add_risk(org_id: int, payload: RiskIn,
                 user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        try:
            inherent = inherent_risk(payload.likelihood, payload.impact)
            residual = residual_risk(payload.likelihood, payload.impact, payload.control_effectiveness)
            validate_treatment(payload.treatment, residual_score=residual,
                               acceptance_expiry=payload.acceptance_expiry, today=date.today())
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        status = "ACCEPTED" if payload.treatment == "accept" else "OPEN"
        cur = conn.execute(
            "INSERT INTO risks(org_id, title, asset_ref, likelihood, impact, control_effectiveness,"
            " treatment, status, acceptance_expiry, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (org_id, payload.title, payload.asset_ref, payload.likelihood, payload.impact,
             payload.control_effectiveness, payload.treatment, status,
             payload.acceptance_expiry, utc_now()))
        conn.commit()
        audit(conn, user["username"], "RISK_ADDED", f"org:{org_id}", payload.title)
        row = conn.execute("SELECT * FROM risks WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        result = dict(row) if row else {}
        result.update({"inherent_score": inherent, "inherent_band": risk_band(inherent),
                       "residual_score": residual, "residual_band": risk_band(residual),
                       "appetite": risk_appetite_decision(residual)})
        return result

    @app.post("/api/organisations/{org_id}/policies", status_code=201)
    def add_policy(org_id: int, payload: PolicyIn,
                   user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        if payload.status.upper() not in {"DRAFT", "APPROVED", "RETIRED"}:
            raise HTTPException(status_code=422, detail="status must be DRAFT|APPROVED|RETIRED")
        cur = conn.execute(
            "INSERT INTO policies(org_id, title, version, status, review_date, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (org_id, payload.title, payload.version, payload.status.upper(), payload.review_date, utc_now()))
        conn.commit()
        audit(conn, user["username"], "POLICY_ADDED", f"org:{org_id}", payload.title)
        row = conn.execute("SELECT * FROM policies WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/organisations/{org_id}/findings", status_code=201)
    def add_finding(org_id: int, payload: FindingIn,
                    user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        if payload.severity.upper() not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise HTTPException(status_code=422, detail="severity must be LOW|MEDIUM|HIGH|CRITICAL")
        cur = conn.execute(
            "INSERT INTO audit_findings(org_id, title, severity, status, due_date, remediation, created_at)"
            " VALUES (?, ?, ?, 'OPEN', ?, ?, ?)",
            (org_id, payload.title, payload.severity.upper(), payload.due_date,
             payload.remediation, utc_now()))
        conn.commit()
        audit(conn, user["username"], "FINDING_ADDED", f"org:{org_id}", payload.title)
        row = conn.execute("SELECT * FROM audit_findings WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/organisations/{org_id}/evidence", status_code=201)
    def add_evidence(org_id: int, payload: EvidenceIn,
                     user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_org(org_id)
        cur = conn.execute(
            "INSERT INTO evidence_items(org_id, title, reference, source, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (org_id, payload.title, payload.reference, payload.source, utc_now()))
        conn.commit()
        audit(conn, user["username"], "EVIDENCE_ADDED", f"org:{org_id}", payload.title)
        row = conn.execute("SELECT * FROM evidence_items WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.get("/api/organisations/{org_id}")
    def org_detail(org_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        org = get_org(org_id)
        risks = rows_for("risks", org_id)
        enriched_risks = []
        for risk in risks:
            inherent = risk["likelihood"] * risk["impact"]
            residual = residual_risk(risk["likelihood"], risk["impact"], risk["control_effectiveness"])
            enriched_risks.append({**risk, "inherent_score": inherent, "inherent_band": risk_band(inherent),
                                   "residual_score": residual, "residual_band": risk_band(residual),
                                   "appetite": risk_appetite_decision(residual)})
        enriched_risks.sort(key=lambda r: r["residual_score"], reverse=True)
        controls = rows_for("controls", org_id)
        return {
            "organisation": org,
            "assets": rows_for("assets", org_id),
            "controls": controls,
            "risks": enriched_risks,
            "policies": rows_for("policies", org_id),
            "findings": rows_for("audit_findings", org_id),
            "evidence": rows_for("evidence_items", org_id),
            "compliance_percentage": compliance_percentage([c["status"] for c in controls]),
        }

    @app.get("/api/stats")
    def stats(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        counts = {}
        for table in ("assets", "controls", "risks", "policies", "audit_findings", "evidence_items"):
            counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # nosec B608
        return {
            "organisations": conn.execute("SELECT COUNT(*) FROM organisations").fetchone()[0],
            "counts": counts,
            "iso27001_subset_size": len(ISO27001_ANNEX_A_SUBSET),
            "note": "Synthetic demonstration data; no certification or compliance guarantee.",
        }

    @app.get("/api/organisations/{org_id}/report", response_class=PlainTextResponse)
    def management_report(org_id: int,
                          user: dict[str, Any] = Depends(current_user)) -> str:
        detail = org_detail(org_id, user)
        org = detail["organisation"]
        lines = [
            f"# GRC Management Report — {org['name']} (synthetic demonstration)",
            "",
            f"- Sector: {org['sector'] or '(not recorded)'}",
            f"- ISO 27001 Annex A subset compliance: {detail['compliance_percentage']}%",
            (f"- Assets: {len(detail['assets'])} | Controls: {len(detail['controls'])} | "
            f"Risks: {len(detail['risks'])} | Open findings: "
            f"{sum(1 for f in detail['findings'] if f['status'] == 'OPEN')}"),
            "", "## Top residual risks",
        ]
        for risk in detail["risks"][:5]:
            lines.append(f"- [{risk['residual_band']} residual {risk['residual_score']}] {risk['title']} "
                         f"(inherent {risk['inherent_score']}, treatment={risk['treatment']}, {risk['appetite']})")
        if not detail["risks"]:
            lines.append("- (none recorded)")
        lines += ["", "## Controls by status"]
        for control in detail["controls"]:
            lines.append(f"- {control['iso_id']}: {control['status']} — {control['name']}")
        lines += ["", ("Standards context: ISO/IEC 27001:2022; Ghana Data Protection Act, 2012 (Act 843); "
                  "Bank of Ghana cybersecurity directives and PCI DSS where applicable — verify current "
                  "instruments. This report does not certify compliance.")]
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        rows = conn.execute("SELECT id, name, sector FROM organisations ORDER BY id DESC").fetchall()
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(r[k]))}</td>" for k in ("id", "name", "sector")) + "</tr>"
            for r in rows) or "<tr><td colspan='3'>No organisations yet — create the synthetic org via the API.</td></tr>"
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mirage GRC Platform</title></head><body>"
            "<h1>Mirage — Cybersecurity GRC &amp; Risk Assessment (synthetic demo)</h1>"
            f"<p>Organisations: <strong>{len(rows)}</strong>.</p>"
            "<table border='1' cellspacing='0' cellpadding='4'>"
            "<tr><th>ID</th><th>Name</th><th>Sector</th></tr>" + body + "</table>"
            "</body></html>"
        )

    return app
