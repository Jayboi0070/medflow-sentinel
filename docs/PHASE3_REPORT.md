# Phase 3 report: patient portal

(Numbering follows your brief. The medication-rule governance planned earlier as "Phase 3" is **not** part of this phase and is still outstanding.)

## 1. What existed (inspected first)
Phase 2 gave a single clinic with strict clinic scoping, pseudonymous patient references, encounters (timeline, follow-ups, referrals, closure rules), review workflow, hash-chained immutable histories, synthetic-only enforcement, release gates, retention logic and 57 tests. There was no patient identity model beyond `patient_ref` (a pseudonym with no identity data). The portal therefore links accounts to that existing reference instead of creating a second patient store.

## 2. What was built
See `docs/PORTAL.md`. Summary: patient accounts and sessions, staff-confirmed linking, clinician-approved patient-facing summaries, follow-up and referral views, messaging with a staff inbox, announcements, consent notice, summary PDF, staff screens (Home tiles, Patient portal tab, encounter buttons), the patient page `portal.html`.

## 3. Phase 2 restrictions: preserved and re-tested
Synthetic confirmation (also required to register), blocked real mode, no approval of clinical rules, administrators cannot publish clinical text, clinic scoping on every new table and query, encounter closure/referral/follow-up rules (one change: cancelling a follow-up now records `cancelled` instead of `none` so patients can see it; closing is still blocked only by a *scheduled* follow-up), audit tamper-evidence, retention gate. All earlier tests still pass.

## 4. Database and migrations
Migration **5 "patient portal"** (additive, safe on an existing Phase 2 database, safe to re-run): `patient_account`, `patient_session`, `patient_code`, `patient_link`, `patient_summary`, `portal_thread`, `portal_message`, `portal_consent`, `clinic_announcement` + indexes. Nothing is altered or deleted. Verified by a test that builds a version-4 database with an encounter, upgrades it and checks the data and tables. **Not verified on PostgreSQL**: the SQL uses standard constructs (`RETURNING`, `ON CONFLICT`, `BIGSERIAL` via the same helper as earlier migrations) but it has only been run on SQLite. There is no automatic rollback: restore the Neon backup/branch.
Retention: de-identification now also clears patient summaries and messages tied to an encounter; the synthetic clean-up also scrubs portal accounts, messages and links.

## 5. Tests actually run: 91 tests, all passed
| Test module | Tests |
|---|---|
| `tests.test_evidence` | 20 |
| `tests.test_phase2` | 24 |
| `tests.test_portal` | 32 |
| `tests.test_security` | 15 |
Portal coverage: registration rules, hashing, no enumeration, lockout, idle/absolute expiry, forged/staff cookies, request-origin header, logout/disable, password change and reset, link issuing by role and clinic, pending-link grants nothing, single-use and expiry of codes, staff approval/revocation, draft invisibility, who may publish, no internal data in responses, follow-up/referral status mapping, versioning and withdrawal, PDF access, patient-to-patient isolation (walking ids), cross-clinic isolation including a forged link, message privacy and read state, audit contents and chain, retention and synthetic clean-up, migration 4 to 5, route authentication matrix, portal never calls the AI helper or writes clinical records.
`python tests/mutation_portal.py` removes 22 protections one at a time (pending links grant access, drafts visible, admin can publish, no clinician confirmation, thread isolation, code reuse/expiry, no synthetic confirmation, real-mode gate, request-origin header, lockout, idle and absolute timeout, disabled accounts, plaintext passwords, cross-clinic staff actions, role check on link codes, demo-mode record linking, access auditing, purge, enumeration, emergency notice): **every mutation was caught** (after one gap, a disabled-account session test, was added). `python tests/mutation_check.py` (earlier phases, 14 mutations) is unchanged.
**Not run:** real HTTP requests, PostgreSQL, the portal and staff screens in a real browser or on a phone (the new JavaScript was only syntax-checked and rendered against sample data in Node), accessibility audit, load, penetration testing.

## 6. Features not implemented
Email verification of patient emails (delivery to patients is not set up), multi-factor sign-in, self-service password reset by email, patient notifications by email/SMS/push, attachments and uploaded documents, patient self-service export or deletion, session list / sign-out everywhere, per-staff message assignment, department names (only the clinic), appointment booking, proxy/guardian access for children, multi-clinic patient accounts, accessibility audit, translations of the portal.

## 7. Clinical, privacy and legal review still required
Everything in `docs/DATA_LIFECYCLE.md` plus: legal review of consent wording and of patient messaging; a retention rule for portal accounts and messages that are not tied to an encounter; review of the patient-facing wording by a clinician; review of the emergency instruction; confirmation of the local emergency number; rule approval by qualified reviewers before any clinical use.

## 8. Deployment instructions
1. Neon: create a **branch/backup** of the production database.
2. Deploy to a preview connected to that branch. Start once; Team > System check must show schema version 5.
3. Set `COOKIE_SECURE=1` (the portal cookie is Secure only with it). Keep `DATA_MODE=demo`; leave `REAL_DATA_ENABLE` unset.
4. Smoke test: register a patient (tick both boxes) > as staff issue a link code for a synthetic patient reference (Encounters > Portal link code) > patient enters it > staff confirm under Patient portal > draft and publish a summary (doctor) > patient sees it > exchange a message.
5. Promote to production only after the preview behaves.
Limits: Vercel is serverless (no background jobs); patients get no email, so staff must watch the inbox tile.

## 9. Known limitations and honest risks
The portal text and flows have not been reviewed by a clinician or lawyer. Rate limits trust the proxy's `x-forwarded-for` header. Staff with the portal role can read all patient messages and see names and phones of the patients who write (no assignment or need-to-know split yet). Patient-written messages and profile text are free text and may contain identifiers; they live in mutable tables (not the immutable log) but only encounter-linked messages are covered by the retention rule today. URLs contain pseudonymous visit references and numeric ids (access is enforced server-side). Passwords are not checked against breach lists.
