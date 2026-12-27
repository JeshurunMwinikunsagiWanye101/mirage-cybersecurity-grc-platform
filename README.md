# Mirage Cybersecurity GRC and Risk Assessment Platform

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-cybersecurity-grc-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-cybersecurity-grc-platform/actions/workflows/ci.yml)

**Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**

Status: **Complete — tested locally (see Testing)**

## Overview
A governance, risk and compliance platform: organisation and asset registers, a risk register with inherent/residual scoring and enforceable treatment/acceptance rules, an ISO/IEC 27001:2022 Annex A control register with compliance percentages, policies, audit findings, evidence tracking, management reporting, and a full audit trail.

## Problem
GRC data scattered across spreadsheets cannot answer basic questions — top residual risks? control completeness? overdue findings? This platform makes those answers one query away.

## Features
- Registers: organisations, assets, controls (ISO 27001:2022 Annex A subset, labelled), policies, audit findings, evidence.
- Risk scoring: inherent (L×I), residual adjusted by control effectiveness, appetite decisions, treatment strategies with server-side acceptance guardrails (low residual + future expiry required).
- Compliance percentage maths (Implemented 100% / Partial 50% / N/A excluded), management report, dashboard/statistics.
- RBAC (admin/analyst write; viewer read-only), PBKDF2 auth, audit trail.
- Synthetic demonstration organisation (clearly labelled; no real company data).

## Technology stack
Python 3.11 · FastAPI · Uvicorn · Pydantic · SQLite · pytest/httpx

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN.md](docs/DESIGN.md) (standards context with dates; no certification claim).

## Installation & configuration
```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn grc_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```
See [docs/SETUP.md](docs/SETUP.md), [.env.example](.env.example).

## Usage — reproducible demonstration
```powershell
python scripts/run_demo.py
```
Evidence: [evidence/demo-transcript.txt](evidence/demo-transcript.txt) · [evidence/sample-grc-report.md](evidence/sample-grc-report.md)

### Screenshot — GRC dashboard (synthetic organisation)

![GRC dashboard — organisations table with the synthetic demonstration organisation](docs/screenshots/dashboard.png)

*Genuine capture from the running application seeded with the synthetic demonstration organisation.*

## Testing
`python -m pytest -q` — results in `evidence/test-results.txt` (regenerated at final verification).

## Security considerations
See [docs/SECURITY.md](docs/SECURITY.md). Synthetic data only; this tool certifies nobody.

## Skills demonstrated
GRC register design · risk scoring & appetite · ISO 27001 control mapping · treatment/acceptance governance · audit findings & evidence · management reporting · secure API development

## Limitations & future improvements
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License & contributions
MIT — see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).
