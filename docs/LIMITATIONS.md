# Limitations & Future Improvements — P09

- ISO 27001 mapping covers a labelled 12-control subset of Annex A (2022), not all 93 controls; extend `ISO27001_ANNEX_A_SUBSET` for full coverage.
- Risk scoring is a transparent 5×5 matrix with a simple effectiveness discount — no FAIR quantification, Monte Carlo, or dependency modelling.
- No calendar/reminder engine for policy reviews or acceptance expiries (dates are validated on write only).
- No document management/versioning for policies/evidence (references only).
- Single-node SQLite; minimal dashboard.
- Future: full Annex A catalogue, control test scheduling, expiry alerts, multi-entity rollups, PDF/board-pack exports.
