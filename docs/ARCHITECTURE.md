# Architecture — GRC Platform (P09)

```mermaid
flowchart LR
    ORG[Organisation] --> REG[Registers: assets · controls · risks · policies · findings · evidence]
    REG --> ENG[domain.py<br/>inherent/residual scoring · appetite<br/>acceptance rules · compliance %]
    ENG --> DB[(SQLite)]
    DB --> REP[Management report]
    DB --> UI[Dashboard / stats]
```

## Modules
| Module | Responsibility |
|---|---|
| `domain.py` | Scoring maths, treatment/acceptance validation, ISO subset, compliance % |
| `app.py` | Register APIs, org detail aggregation, stats, report, dashboard; RBAC; audit |
| `db.py` / `security.py` / `config.py` | Schema; PBKDF2/sessions; env config |

## Trust boundaries
- All register writes require analyst/admin; viewers read-only; every write audited.
- Acceptance expiry is validated against "today" at write time — stale acceptances cannot be created silently.
