# Security — GRC Platform (P09)

- PBKDF2-HMAC-SHA256 password hashing (600k iterations); session tokens stored as SHA-256 digests.
- RBAC: viewer read-only (403 on writes); audit trail for every register mutation.
- Parameterized SQL (the single table-name interpolation uses a fixed internal allowlist); dashboard HTML escapes values.
- Risk-acceptance guardrails enforced server-side (residual ceiling + future expiry) so registers cannot silently legitimise dangerous risk.
- Synthetic demonstration organisation only — no real company data.
- **No certification claim:** ISO/IEC 27001:2022, Ghana Data Protection Act 2012 (Act 843), Bank of Ghana directives, and PCI DSS are referenced as context with dates; using this tool does not make any organisation compliant with them.
- Demo passwords are lab defaults; override via `.env` outside a lab.

## Post-audit hardening (SEC-01/SEC-02)

- No coded default credentials: seed passwords must come from environment variables; create_app fails fast before opening the database if unset.
- Sessions expire (GRC_SESSION_TTL_SECONDS, default 28800, bounded 60..604800) and are enforced on every authenticated request; legacy tokens without expiry are rejected.
- Login throttling: GRC_LOGIN_MAX_ATTEMPTS consecutive failures (default 5) lock the account for GRC_LOGIN_LOCKOUT_SECONDS (default 300) with HTTP 429.


Deployment scope: throttling state is per-process; run a single instance (documented lab scope). Multi-instance deployments would need a shared throttle store.


Deployment scope: throttling state is per-process; run a single instance (documented lab scope). Multi-instance deployments would need a shared throttle store.

