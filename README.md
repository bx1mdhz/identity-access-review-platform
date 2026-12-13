# 🪪 Identity & Access Review Platform

![Preview](docs/preview.svg)

A defensive **identity governance** platform: who has access to what in
your organisation, who approved it, and what looks wrong. Built for
small companies that need audit-ready access reviews without an
expensive IAM suite.

> ⚠️ **Legal warning — your own organisation only.** Use this tool to
> govern access in a company you own or are authorised to administer.
> It never connects to, probes, or changes any external system; it only
> records the access data you enter. All demo data is **invented
> (DEMO)** for the fictional Atlas IT Services, Agadir — no real
> people, no real personal data. Never put real employee data in a
> public demo.

## What it does

- **Identities** — users with department, manager, status
  (active/disabled), MFA flag and last login; search and filters.
- **Systems** — applications with owner and criticality
  (low/medium/high/critical).
- **Entitlements/grants** — role + privilege level (standard /
  privileged / admin), granted date, expiry date, granted-by;
  orphan/service accounts supported; one-click revoke.
- **Access review campaigns** — create with a scope (`all`,
  `privileged`, `department:Finance`, `system:ERP Finance`), due date,
  review items auto-created with the user's manager as reviewer,
  approve/revoke decisions (revoke also revokes the grant), progress
  bar, overdue tracking, completion rules.
- **Segregation of duties (SoD)** — conflict rules such as
  `create-vendor` + `approve-payment` or `code-deploy` +
  `change-approve`, with automatic conflict detection.
- **Risk flags** — dormant accounts (no login 90+ days, still holding
  grants), privileged grants without MFA, expired grants still active,
  disabled users with grants, orphan grants, SoD conflicts — sorted by
  severity.
- **Dashboard** — identities, grants, MFA coverage, conflicts, risk
  counts, campaign progress, recent activity (audit log).
- **Reports** — audit-ready Markdown report plus grants CSV and
  risk-flags CSV downloads (Excel-friendly).

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131  →  click "Load DEMO data"
```

The demo loads 12 identities, 6 systems, 31 grants, 4 SoD rules and
2 campaigns for the fictional Atlas IT Services — including real
problems to find: 3 SoD conflicts, a dormant contractor, a disabled
leaver who still has access, expired-but-active grants and orphan
admin accounts.

## CLI

```bash
python cli.py init --demo
python cli.py stats
python cli.py conflicts
python cli.py risks
python cli.py list-identities --department Finance
python cli.py add-identity sara.test "Sara Test" --department Finance --mfa
python cli.py add-system "ERP Finance" --owner "Boss" --criticality critical
python cli.py grant "ERP Finance" approve-payment --user sara.test --privilege privileged
python cli.py list-grants --privilege admin
python cli.py revoke 12 --by "Boss"
python cli.py add-rule "Vendor fraud" create-vendor approve-payment --severity critical
python cli.py create-campaign "Q1 review" --scope privileged --due 2027-01-31
python cli.py list-campaigns
python cli.py decide 3 approved --reviewer "Boss" --comment "Still needed"
python cli.py report --output access-review.md
python cli.py report --csv --output grants.csv
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, identities, systems, entitlements, campaigns, conflicts, risks, reports) — port 3131 |
| `cli.py` | Command-line interface |
| `db.py` | SQLite store: identities, systems, entitlements, campaigns, review_items, sod_rules, audit_log (`iarp.db`) |
| `identities.py` | Identity + system CRUD, status/MFA, search |
| `entitlements.py` | Grants: create, list/filter, revoke, expiry |
| `campaigns.py` | Review campaigns, scopes, approve/revoke decisions, progress |
| `sod.py` | Segregation-of-duties rules + conflict detection |
| `risk.py` | Risk flags (dormant, no-MFA, expired, disabled, orphan, SoD) |
| `reports.py` | Dashboard stats, Markdown + CSV reports |
| `demo_data.py` | Rich DEMO data — Atlas IT Services, Agadir |
| `templates/`, `static/` | Web UI (incl. KADIM Mohamed signature) |
| `tests/test_iarp.py` | Unit + CLI + Flask tests (pytest) |

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — see `LICENSE`.

---
BY: KADIM Mohamed
