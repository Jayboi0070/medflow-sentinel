# MedFlow Sentinel 2.0: Phase 1 audit and phased plan

Status date: this document was produced at the end of Phase 1. Everything marked "tested" was run; everything else says so.

## 1. Existing architecture (what the code actually is)
- **Backend:** one FastAPI file, `main.py` (~1239 lines), 47 routes. **Frontend:** `index.html` (staff app, plain JS, no build step), `family.html` (public no-login page), `app.css`, `sw.js` (service worker).
- **Data:** SQLite locally, Postgres in production (Neon/Supabase) behind one small wrapper. Tables: audit (hash-chained, protected by update/delete triggers), intake + intake_event (evidence and review), surv (surveillance), stock, users, otp, sessions, alerted, hits, settings.
- **Auth:** emailed one-time codes (Resend / Gmail), admin approval, optional recovery key, 12-hour HttpOnly sessions, CSRF header on authenticated POSTs, DB-backed rate limits.
- **AI:** Gemini (optional). Output is validated; AI items without a verbatim quote stay UNVERIFIED and cannot affect triage.
- **Clinical content:** `drugs.json`, weight-band tables (`WB`, `TBW`), triage thresholds in `main.py`.
- **Deployment:** Vercel (serverless) + Neon.

## 2. Preserved
Triage and evidence review, vitals boxes, prescription audit, interactions and allergy checks, weight-band checks, two-person sign-off, stock and expiry, reorder list, outbreak radar and scheduled scans, roles, team management, audit log, PDFs, offline triage, family and classroom mode, languages. No data was removed. No schema was changed in Phase 1.

## 3. Findings
| ID | Severity | Finding (verified in code) | Status |
|---|---|---|---|
| F1 | High | `/audit-log` returned the stored AI result (SOAP text with the patient's words) to every signed-in role, pharmacists included | **Fixed**, tested |
| F2 | High | `/queue` returned complaint text to every role | **Fixed**, tested |
| F3 | High | `/report/<id>.pdf` had no role check (a pharmacist could download triage reports by trying ids) | **Fixed**, tested |
| F4 | High | Reading a patient record was not audited | **Fixed for intake detail and PDFs**; list views still unlogged (Phase 2) |
| F5 | Medium | Rate limiter failed open if the database errored | **Fixed**, tested |
| F6 | Medium | Stock adjustment checked then updated (a race could make stock negative) | **Fixed** with an atomic guarded update, tested with a simulated stale read; not load-tested |
| F7 | **High (governance)** | All clinical content (dose limits, interactions, weight bands, triage thresholds, translations) was written from general knowledge and has **never been reviewed**; nothing in the app said so | **Partly fixed**: ruleset version + "unreviewed" status now shown on prescription results, triage review and PDFs, and stored with each result. A real approval workflow is Phase 3 and needs human reviewers |
| F8 | High | No data-protection mode: with a key set, text goes to an external AI; the public family page can send photos to it | **Fixed (fail-safe)**: `DATA_MODE=real` turns external AI off until `AI_DPA_CONFIRMED=1`. Default is `demo`, so **you must set `DATA_MODE=real` yourself before real patients** |
| F9 | Medium | `intake_event` is not tamper-protected or hash-chained | Open, Phase 2 |
| F10 | Medium | Migrations are ad-hoc `ALTER TABLE` in start-up code, no version table, no migration tests | Open, start of Phase 2 |
| F11 | Medium | Single clinic: every triage-role user sees every intake; no clinic or department scoping | Open. Must be solved before any multi-clinic use |
| F12 | Low | Gemini status is held in one process-wide variable (not thread-safe); the model that answered is now recorded | Partly fixed |
| F13 | Low | Sign-up reveals whether an email is already registered | Accepted for now (usability); revisit with invitations |
| F14 | Low | No session list or "sign out everywhere" | Open, Phase 2/5 |
| F15 | Medium | Tests cover logic only. No HTTP-level tests (FastAPI cannot be installed in the build sandbox), no migration tests, no browser tests | **Partly**: 33 logic tests + a CI workflow (`.github/workflows/tests.yml`) so GitHub can run them on every push. API tests still to write |
| F16 | Low | Audit view shows only the latest 100 records; sign-off status scans all rows | Open, Phase 4/5 |

## 4. Endpoint inventory
| Path | Method | Auth | Role permission checked |
|---|---|---|---|
| `/` | GET | PUBLIC | - |
| `/admin/audit.csv` | GET | admin | - |
| `/admin/diagnostics` | GET | admin | - |
| `/admin/issue-code/{email}` | POST | admin | - |
| `/admin/purge-demo` | POST | admin | - |
| `/admin/scan-now` | POST | admin | - |
| `/admin/set-role/{email}` | POST | admin | - |
| `/admin/settings` | GET | admin | - |
| `/admin/settings` | POST | admin | - |
| `/admin/users` | GET | admin | - |
| `/admin/users/{email}/{action}` | POST | admin | - |
| `/analyze-intake` | POST | any signed-in user | triage |
| `/app.css` | GET | PUBLIC | - |
| `/audit-log` | GET | any signed-in user | - |
| `/audit-log/{rid}/sign` | POST | any signed-in user | sign_triage |
| `/audit-prescription` | POST | any signed-in user | - |
| `/auth/logout` | POST | PUBLIC | - |
| `/auth/me` | GET | PUBLIC | - |
| `/auth/request-code` | POST | PUBLIC | - |
| `/auth/verify` | POST | PUBLIC | - |
| `/classroom/cases` | GET | PUBLIC | - |
| `/classroom/check/{cid}` | GET | PUBLIC | - |
| `/cron/scan` | GET | PUBLIC | - |
| `/drug` | GET | any signed-in user | - |
| `/family` | GET | PUBLIC | - |
| `/family/check` | POST | PUBLIC | - |
| `/family/scan` | POST | PUBLIC | - |
| `/formulary` | GET | any signed-in user | - |
| `/health` | GET | PUBLIC | - |
| `/icon-{size}.png` | GET | PUBLIC | - |
| `/intake` | GET | any signed-in user | triage |
| `/intake/{iid}` | GET | any signed-in user | triage |
| `/intake/{iid}/reanalyze` | POST | any signed-in user | triage |
| `/intake/{iid}/review` | POST | any signed-in user | sign_triage, triage |
| `/manifest.webmanifest` | GET | PUBLIC | - |
| `/overview` | GET | any signed-in user | - |
| `/ping` | GET | PUBLIC | - |
| `/queue` | GET | any signed-in user | triage |
| `/report/{rid}.pdf` | GET | any signed-in user | triage |
| `/scan-prescription` | POST | any signed-in user | - |
| `/stock` | GET | any signed-in user | - |
| `/stock` | POST | any signed-in user | stock |
| `/stock/reorder` | GET | any signed-in user | - |
| `/stock/{sid}/adjust` | POST | any signed-in user | stock |
| `/stock/{sid}/remove` | POST | any signed-in user | stock |
| `/surveillance-stats` | GET | any signed-in user | - |
| `/sw.js` | GET | PUBLIC | - |

(`need(u, "x")` checks inside the function. Role table: nurse/doctor/admin may triage; doctor/admin sign triage; pharmacist/admin sign prescriptions and manage stock.)

## 5. Phased plan
Each phase ends with: back up the database, run migrations, run all tests, fix regressions, write down actual results. Sizes are relative (S/M/L), not promises.

**Phase 2: Encounters, safer data layer, review upgrades (L).**
Versioned migrations (+ migration tests) first. Encounter record linking existing triage/review/prescription/follow-up records by a pseudonymous reference, with a timeline, referral status, handover note, closure summary; all existing records keep their history. Hash-chain `intake_event`; audit list views; session list and sign-out-everywhere. Review queue priority, deadlines configurable by an admin (stored as policy, not hard-coded), reviewer history.
*Needs your decisions:* do you handle real patient data or demos? One clinic or several? What retention period does your legal adviser set?

**Phase 3: Medication safety and formulary governance (L).**
Rules become records with ID, severity, rationale, source, source date, reviewer, review date, version, approval status; proposed changes are visible and inactive until approved. Medication reconciliation (existing medicines vs new vs allergies vs age/weight). Unreviewed or outdated rules shown everywhere.
*Cannot be completed by software alone:* a qualified pharmacist must supply sources and approve rules. I will not invent dose limits or sources.

**Phase 4: Pharmacy and public-health intelligence (M-L).**
Stock movement ledger and dispensing records with pharmacist confirmation; stock never overrides a safety finding. Radar: time windows, ward-level aggregation with small-number suppression, alert history, investigation and verification status, data volume and observation period on every alert, clear labels (signal / verified / confirmed), exports.

**Phase 5: Reporting and interface (M).**
Reporting workspace (volume, review time, referrals, stock movement, audit findings, workload) with CSV/PDF and no unnecessary identifiers, clearly labelled as operational, not outcome, measures. Notification centre. Mobile polish.

**Phase 6: Integration, security testing and deployment (M).**
API-level tests for every sensitive endpoint, migration and permission tests, backup and restore drill, offline recovery test, external security review. Multi-clinic isolation design only after F11 is closed.

Not planned: a destructive rewrite. Splitting `main.py` into modules happens gradually inside Phases 2-5, one module at a time with tests green.

## 6. Tests run in Phase 1
33 tests, all passed: 20 earlier logic tests (evidence, AI-output validation, vitals, review workflow) and 13 new ones: route authorisation inventory (every route authenticated or on an explicit public list; admin routes admin-only; triage routes check the permission), audit-log data minimisation per role, queue closed to pharmacists before any read, fail-closed rate limit, stock race, PDF role check and access logging, ruleset/review-status defaults, real-data AI switch.
**Not run:** real HTTP tests, Postgres, browser/mobile, offline recovery, load, penetration testing.

## 7. Limits to keep telling users
Decision support only. No regulatory approval, clinical validation or accuracy claim. Automated masking of phone numbers, emails and IDs does not guarantee anonymisation; names are not removed.
