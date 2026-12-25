# Design — Cybersecurity GRC and Risk Assessment Platform (P09)

## Problem
Governance work (assets, risks, controls, policies, audit findings, evidence) lives in disconnected spreadsheets. Nobody can answer "what is our top residual risk?" or "how complete is our control set?" without archaeology. This platform is one auditable register set with scoring and reporting.

## Intended users
GRC analysts (maintain registers), management (dashboards/reports), auditors (read-only evidence).

## Functional requirements
1. Organisation register; asset register with owners/criticality.
2. Risk register: likelihood × impact inherent scoring, control-effectiveness-adjusted residual risk, appetite decision, treatment plans (mitigate/transfer/accept/avoid) with **enforced acceptance rules** (low residual + future expiry only).
3. Control register mapped to an ISO/IEC 27001:2022 Annex A subset (12 controls; full standard has 93 — subset is labelled as such) with status and evidence references; compliance percentage (Implemented=100%, Partial=50%, N/A excluded).
4. Policy register (version/status/review date), audit findings, evidence tracking.
5. Management dashboard/statistics and a Markdown management report.
6. RBAC + audit trail; synthetic demonstration organisation.

## Standards context (dated, honest)
- ISO/IEC 27001:2022 (Annex A control names/IDs as published in that edition).
- Ghana Data Protection Act, 2012 (Act 843) — personal-data obligations context.
- Bank of Ghana cybersecurity directives for regulated institutions — consult the Bank for current instruments.
- PCI DSS v4.x where cardholder data is in scope (example use case only).
This software **certifies no organisation and guarantees no regulatory compliance**; it is a management tool.

## Non-functional requirements
Local SQLite; PBKDF2 auth; parameterized SQL; HTML escaping; env config.

## Acceptance criteria
- Demo builds the synthetic org (assets/controls/risks incl. time-boxed acceptance/policies/findings/evidence) and writes evidence.
- Acceptance of HIGH residual risk is rejected by API (tested); compliance % verified by test.
- `python -m pytest -q` passes.
