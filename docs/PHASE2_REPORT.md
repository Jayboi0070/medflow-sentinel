# Phase 2 report: patient journey, clinic isolation, release gates

## Decisions you gave, and where the application enforces them
| Your decision | Enforcement in the application |
|---|---|
| Demo only, synthetic data only | Writes are refused unless confirmed synthetic. `DATA_MODE=real` is refused until every release gate, an approved ruleset, `REAL_DATA_ENABLE=1` and a retention period exist. Banner and a Home tile show the state. Tests cover each branch. |
| One clinic now, isolation ready | `clinic_id` on users, audit, intake, encounters, patients, notes and events. Every query for these is scoped. There is deliberately no endpoint that creates a second clinic. Isolation tests use two clinics. Stock, settings and surveillance are NOT scoped yet, so multi-clinic stays off. |
| No clinical reviewer appointed, rules not approved | The ruleset stays "unreviewed"; nothing in the app can approve it. The gate screen shows that attestations must come from the right roles (doctor / pharmacist) and cannot be self-attested by an administrator. |
| No legal retention period | Retention is blank by default; applying it refuses until a period AND the legal gate exist; synthetic clean-up is separate. Data lifecycle documented in `docs/DATA_LIFECYCLE.md`. |
| Review deadlines | Blank by default. Nothing is marked overdue until an administrator adopts deadlines. The old placeholder values are gone. |

## Built
- **Versioned migrations** (`schema_version`, 4 migrations, safe to re-run); existing intakes gain a synthetic patient reference and encounter, nothing is deleted.
- **Encounters**: pseudonymous patient reference, encounter reference, timeline, previous encounters (reference/date only), handover notes, referral, follow-up (schedule/done/cancel), reassessment request, pharmacy status, close/reopen with rules (cannot close with an open triage record, a scheduled follow-up or an outstanding referral), optimistic locking.
- **Tamper evidence**: encounter and review histories are hash-chained and immutable at database level; the screen warns if the chain breaks. Free text moved to a mutable table so retention can remove it.
- **Minimum necessary**: pharmacists see only pharmacy-related encounters and no complaint or triage; reading records is audited.
- **Release gates, retention, de-identification, synthetic purge** (Team > Settings, Home > Real patient data).
- **Immutable audit no longer stores the SOAP text**; PDFs for new triage records are built from the de-identifiable intake row.

## Tests actually run (all passed)
`python -m unittest discover -s tests -t .`: logic and security tests from earlier phases plus new ones for migrations (upgrade of a pre-Phase-2 database, idempotence, triggers, tamper detection), clinic isolation (every read and write endpoint tried from the other clinic), gates and synthetic enforcement, encounter workflow and roles, data lifecycle, and checks that the screen and the server agree. `python tests/mutation_check.py` breaks 14 protections one at a time and confirms the tests fail each time.
**Not run:** real HTTP requests, **Postgres** (migrations and queries were exercised on SQLite only), the screens in a real browser or phone, offline recovery, load, penetration testing.

## Route inventory
| Path | Method | Auth | Role permission checked |
|---|---|---|---|
| `/` | GET | PUBLIC | - |
| `/admin/audit.csv` | GET | admin | - |
| `/admin/diagnostics` | GET | admin | - |
| `/admin/issue-code/{email}` | POST | admin | - |
| `/admin/purge-demo` | POST | admin | - |
| `/admin/purge-synthetic` | POST | admin | - |
| `/admin/retention/apply` | POST | admin | - |
| `/admin/retention/preview` | POST | admin | - |
| `/admin/scan-now` | POST | admin | - |
| `/admin/set-role/{email}` | POST | admin | - |
| `/admin/settings` | GET | admin | - |
| `/admin/settings` | POST | admin | - |
| `/admin/users` | GET | admin | - |
| `/admin/users/{email}/{action}` | POST | admin | - |
| `/analyze-intake` | POST | signed-in | triage |
| `/app.css` | GET | PUBLIC | - |
| `/audit-log` | GET | signed-in | - |
| `/audit-log/{rid}/sign` | POST | signed-in | sign_triage |
| `/audit-prescription` | POST | signed-in | - |
| `/auth/logout` | POST | PUBLIC | - |
| `/auth/me` | GET | PUBLIC | - |
| `/auth/request-code` | POST | PUBLIC | - |
| `/auth/verify` | POST | PUBLIC | - |
| `/classroom/cases` | GET | PUBLIC | - |
| `/classroom/check/{cid}` | GET | PUBLIC | - |
| `/cron/scan` | GET | PUBLIC | - |
| `/drug` | GET | signed-in | - |
| `/encounters` | GET | signed-in | encounter |
| `/encounters/{eid}` | GET | signed-in | encounter |
| `/encounters/{eid}/action` | POST | signed-in | encounter |
| `/family` | GET | PUBLIC | - |
| `/family/check` | POST | PUBLIC | - |
| `/family/scan` | POST | PUBLIC | - |
| `/formulary` | GET | signed-in | - |
| `/gates` | GET | signed-in | - |
| `/gates/{gid}` | POST | signed-in | - |
| `/health` | GET | PUBLIC | - |
| `/icon-{size}.png` | GET | PUBLIC | - |
| `/intake` | GET | signed-in | triage |
| `/intake/{iid}` | GET | signed-in | triage |
| `/intake/{iid}/reanalyze` | POST | signed-in | triage |
| `/intake/{iid}/review` | POST | signed-in | sign_triage, triage |
| `/manifest.webmanifest` | GET | PUBLIC | - |
| `/overview` | GET | signed-in | - |
| `/patients` | GET | signed-in | triage |
| `/patients` | POST | signed-in | triage |
| `/ping` | GET | PUBLIC | - |
| `/queue` | GET | signed-in | triage |
| `/report/{rid}.pdf` | GET | signed-in | triage |
| `/scan-prescription` | POST | signed-in | - |
| `/stock` | GET | signed-in | - |
| `/stock` | POST | signed-in | stock |
| `/stock/reorder` | GET | signed-in | - |
| `/stock/{sid}/adjust` | POST | signed-in | stock |
| `/stock/{sid}/remove` | POST | signed-in | stock |
| `/surveillance-stats` | GET | signed-in | - |
| `/sw.js` | GET | PUBLIC | - |

## Deployment (do this in order)
1. In Neon, create a **branch or backup** of the production database first.
2. Deploy to a **test** project connected to that branch. Start the app once; open Team > System check (it shows the schema version, data mode and multi-clinic state).
3. Only if everything is green, deploy to production. Migrations run automatically at start-up.
4. Keep `DATA_MODE=demo` and do not set `REAL_DATA_ENABLE`.

## Outstanding
Phase 3 (rule governance, medication reconciliation, prescription-audit redesign), Phase 4 (stock movement ledger, dispensing, radar upgrades, clinic-scoping of stock/settings/surveillance), Phase 5 (reports, notifications), Phase 6 (HTTP/Postgres/browser tests, backup drill, external security review). Data-subject request workflow, session list, mobile and offline checks on real devices.
