# Setup — GRC Platform (P09)

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn grc_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```

Demo accounts: see `.env.example` (override outside a lab).

## Demonstration (synthetic organisation)
```powershell
python scripts/run_demo.py
```
Writes `evidence/demo-transcript.txt` and `evidence/sample-grc-report.md`.

## Tests
```powershell
python -m pytest -q
```

## First-run credentials (audit remediation, SEC-01/SEC-02)

There are no default passwords. Before starting the server, set GRC_ADMIN_PASSWORD, GRC_ANALYST_PASSWORD and GRC_VIEWER_PASSWORD in your shell environment (see .env.example for placeholders + optional GRC_SESSION_TTL_SECONDS / GRC_LOGIN_MAX_ATTEMPTS / GRC_LOGIN_LOCKOUT_SECONDS). The app fails fast with a clear message if they are missing. Sessions expire after the TTL (default 8h); repeated failed logins trigger a temporary lockout (429). Tests/demos inject isolated lab passwords explicitly via Settings(seed_passwords=...) against temporary databases only.

