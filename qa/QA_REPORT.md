# QA & Security Review — Mirage GRC Platform (P09)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** Independent subagents were unavailable (platform usage limit). Separate post-build verification with claims re-executed; disclosed here and in the master report.
**Date:** 2026-12-25

## Verification executed

| Check | Result |
|---|---|
| `python -m pytest -q` | **8 passed** (risk bands, residual maths, acceptance guardrails incl. future-expiry + residual ceiling, ISO subset validation, compliance % incl. 62.5/75.0 cases, full register flow, API rejection of dangerous acceptance, RBAC) |
| `ruff check src tests scripts` | Clean after fixes (B008 FastAPI idiom file exemption placed correctly after the module docstring) |
| `bandit -r src -q` | Exit 0 (B105 `bearer` false positive; B608 on fixed internal table names suppressed with justification) |
| `python scripts/run_demo.py` | Exit 0; synthetic org with assets/controls/risks incl. time-boxed acceptance; compliance 68.8% on the labelled subset; stats/report/dashboard verified. Evidence: `evidence/demo-transcript.txt`, `evidence/sample-grc-report.md` |

## Findings

- **F-01 MEDIUM (fixed):** 22 ruff errors initially; fixed via safe + reviewed unsafe fixes, final lint clean, tests unchanged-green.
- **F-02 LOW (accepted):** Bandit B105 (`bearer`) and B608 (allowlisted internal table names in `rows_for`/`stats`) — suppressed inline with justification; all values remain bound parameters.
- **F-03 Honesty (pass):** Verified reports/docs carry the no-certification disclaimer; ISO subset is explicitly labelled as 12 of 93 Annex A controls; Ghana Act 843 / BoG / PCI DSS references framed as dated context to verify, not compliance claims.

## Gates

G1 PASS · G2 PASS · G3 PASS (8 tests) · G4 PASS · G5 PASS · G6 CONDITIONAL (Director QA; subagent unavailable — disclosed) · G7 PASS pending final master verification.

## Decision

**CONDITIONAL PASS** — no CRITICAL/HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-01: removed coded default passwords; Settings.from_env now reads GRC_*_PASSWORD env vars (or explicit test/demo injection) and require_seed_passwords() fails fast before DB connect. Regression: test_missing_seed_passwords_fail_fast.
- SEC-02: sessions carry expires_at (migration for existing DBs; TTL env-configurable); login throttling with lockout (429). Regressions: test_session_expiry_enforced, test_login_throttling_locks_out.
- Verification: pytest 11 passed (8 original + 3 new); ruff clean (src tests scripts); bandit -r src clean; demo runs green. Evidence refreshed under evidence/.

