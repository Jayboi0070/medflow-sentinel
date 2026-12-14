# Data lifecycle (current behaviour, not legal advice)

**Status: demonstration. Only synthetic data is allowed. Real patient data is disabled by the application itself.**

## What enforces "synthetic only"
- Default `DATA_MODE=demo`: every endpoint that creates patient data refuses the request unless the caller confirms it is synthetic test data (checkbox in the app, `synthetic_ack` in the API). Records are stored with `synthetic=1`.
- `DATA_MODE=real` is **refused** until ALL of these hold: `REAL_DATA_ENABLE=1` set by the deployer; the clinical ruleset is *approved* (not possible from inside the app; see Phase 3); every release gate recorded by a person with the right role (clinical reviewer, pharmacist, clinician, legal/privacy, retention policy, security review, AI processing arrangement); a retention period configured. Nobody can record a gate they are not qualified to attest (an administrator cannot attest the pharmacist's or clinician's review).
- In real mode with gates unmet, patient-data endpoints return 403 and external AI is off.

## Stages
| Stage | What happens | Where it lives |
|---|---|---|
| Entry | Typed or dictated statement; phone numbers, emails and long IDs masked (not a guarantee of anonymity; names are not removed); hash of the raw text kept | `intake.original` (mutable) |
| Structuring | Rules + optional AI propose observations tied to the statement | `intake.evidence`, `intake.result` (mutable) |
| Encounter | Pseudonymous patient reference (`PT-...`) and encounter (`EN-...`); no real identity is stored by the app | `patient_ref`, `encounter` (mutable) |
| Free text (notes, handover, closure, referral reason) | Stored in a mutable table; the immutable history keeps only a reference and a short hash | `note_store` |
| History | Who did what and when, states only, hash-chained, protected by database triggers | `intake_event`, `encounter_event`, `audit` (immutable) |
| Access | Role checks; every query scoped to the user's clinic; reading an intake, encounter or PDF is itself logged | audit kind `access` |
| AI | Only if a key is set and the data mode allows it; real mode keeps it off until a reviewed processing arrangement is confirmed | Gemini |

## Retention and de-identification
- **No retention period is assumed.** It is blank until an administrator enters one that a legal adviser has approved (Team > Settings). Retention also needs the "retention policy approved" release gate.
- "De-identify" removes free text and clinical detail (statement, evidence, result, notes, complaint, closure summary, patient label) and keeps operational facts (times, urgency, statuses). It does not delete rows.
- Synthetic test data can be cleaned at any time (Team > Settings > Clean synthetic test data). It never touches real records.
- Only closed real encounters older than the period are eligible.

## Known gaps (decide with your legal adviser)
1. Immutable histories still contain actor emails, timestamps, statuses and the triage level. Whether that is acceptable after the retention period is a legal question.
2. Prescription audit rows still store the prescription text in the immutable audit log (to be redesigned in Phase 3). Do not enter patient identifiers in prescriptions.
3. The audit trail keeps vitals and the symptom keyword list of each triage.
4. Backups (Neon point-in-time restore) keep data longer than de-identification does. Backup retention must be part of the policy.
5. Hosting and AI providers (Vercel, Neon, Google, Resend) process data outside Nigeria: cross-border transfer rules must be checked.
6. Stock, settings and surveillance tables are not clinic-scoped yet (no patient identifiers, but required before a second clinic).
7. Data-subject requests (access, correction, deletion) have no workflow yet.

## Patient portal data (added in Phase 3)
| Data | Where | Notes |
|---|---|---|
| Account: email, name, phone, contact preference, password hash | `patient_account` | Patient-entered. The password is stored only as an scrypt hash |
| Sessions | `patient_session` | Deleted at logout, expiry, password change/reset, disable |
| One-time link and reset codes | `patient_code` | Only a hash is stored; single use; expire |
| Record links | `patient_link` | Status history is kept; staff decisions are audited |
| Patient-facing summaries | `patient_summary` | Human-written; cleared by encounter de-identification |
| Messages | `portal_thread`, `portal_message` | Free text. Cleared with the encounter when tied to one; otherwise only by the synthetic clean-up (no real-data rule yet) |
| Consent | `portal_consent` | Notice version and time |
| Audit | `audit` | Actor `patient:<id>` or staff email; action names only, never message text or email addresses |
Synthetic clean-up (Team > Settings) now also removes portal accounts' identity fields, messages and sessions and revokes their links. No retention period is assumed for any portal data.
