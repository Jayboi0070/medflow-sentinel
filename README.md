---
title: MedFlow Sentinel
emoji: 🩺
sdk: docker
app_port: 7860
pinned: false
---

# MedFlow Sentinel

Clinical decision support & administrative automation. Requires licensed clinician sign-off.

## Files
main.py | index.html | requirements.txt | Dockerfile | .env.example | render.yaml

## Run locally (SQLite, no setup)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # optional: add GEMINI_API_KEY and/or DATABASE_URL
uvicorn main:app --reload      # http://127.0.0.1:8000  |  /health

## Database
DATABASE_URL set (postgres:// or postgresql://) -> Supabase/Postgres. Blank -> SQLite at DB_PATH.
Tables and the immutable-audit trigger are created automatically on startup.

## Hugging Face Spaces
New Space > SDK: Docker. Push this folder. Settings > Variables and secrets: add GEMINI_API_KEY and DATABASE_URL as Secrets.
Health URL: https://YOUR-USER-YOUR-SPACE.hf.space/health

## Render
Blueprint from render.yaml; set GEMINI_API_KEY and DATABASE_URL in the Environment tab.

## Prescription scanning
Pharmacy tab > Take photo / Upload photo or PDF. Needs GEMINI_API_KEY. The model only transcribes; a pharmacist must check the text against the original before running the audit. Files are not stored; only a log line is written to the audit trail.

## Formulary
drugs.json holds 100+ drugs, interaction rules and look-alike pairs. Edit it directly (no code changes). Verify every limit against the Nigeria Essential Medicines List / BNF before clinical use. GET /formulary lists what is loaded.

## Access control
Sign-in is an emailed 6-digit code (Gmail SMTP app password or Resend). New users give name + licence number and confirm they are 18+ and authorised professionals, then an admin (ADMIN_EMAILS) approves them in the Team tab. Sessions are HttpOnly cookies (12 h). Every audit entry records who did it. For local testing set DEV_MODE=1 (codes print in the terminal) and ADMIN_EMAILS=your email.

## Family & Classroom mode (/family, no login)
Open to anyone, including students 12+. Nothing is stored or logged, no accounts or personal data are collected, and it never gives dose advice: it explains what a medicine is for, warns when a pharmacist must check (interactions, allergies, duplicates, dose concerns, unknown drugs), and builds a timetable from the label. Classroom tab: six fictional cases to guess Green/Amber/Red, then see the rule engine's answer, with teacher notes. Photo scanning here sends the image to Gemini for reading only (rate-limited per IP).

## Languages (family page)
English, Nigerian Pidgin, Yoruba, Hausa, Igbo. Pidgin has the full interface; Yoruba/Hausa/Igbo cover the emergency banner and the stop/check/ok and pharmacist messages. Medicine descriptions and warnings are machine-translated by Gemini when a key is set (English fallback if it fails). All translations MUST be reviewed by native-speaking pharmacists before public launch. Read-aloud uses the browser's speech voices, which may be missing for some languages.

## Outbreak alerts
When the radar first flags a cluster, MedFlow logs an `alert` entry in the audit trail and, if configured, POSTs it to ALERT_WEBHOOK_URL (connect that to n8n/Make to forward to WhatsApp or SMS) and/or emails ALERT_EMAILS. One alert per cluster per 24 h. The demo data already contains a cholera-like spike, so the first triage you run will fire one test alert.

## Printable reports
After any triage or prescription audit, "Print / save as PDF" opens a clean report with audit reference, findings and signature lines for the clinician.

## Hosting notes
Use /ping for keep-alive monitors (no database call, so a serverless Postgres like Neon can still sleep). Use /health occasionally as a deep check (runs SELECT 1).

## Deploy free on Vercel (with Neon)
Needs DATABASE_URL (Neon pooled string). Import the repo in Vercel (Framework: Other), add env vars (DATABASE_URL, GEMINI_API_KEY, SECRET_KEY, ADMIN_EMAILS, RESEND_API_KEY, COOKIE_SECURE=1). vercel.json routes everything to api/index.py. Limits: serverless, so in-memory rate limits reset between requests, and Vercel Hobby is for non-commercial use.

## Privacy and operations
- Phone numbers, emails and long ID numbers are stripped from intake and prescription text before it is stored or sent to Gemini. Names are NOT removed: tell staff not to type patient names.
- Rate limits are stored in the database, so they hold on Vercel/serverless.
- Radar flags synthetic demo rows; admins can remove them (Radar tab) or set SEED_DEMO=0 before first run.
- Admins can export audit metadata (no patient text) as CSV from the Audit tab.

## Dose checks added
Artemether-lumefantrine is checked against WHO weight bands (needs the patient's weight; 80/480 tablets count as 4 x 20/120) and the standard twice-daily, 3-day course. Verify against your national malaria guideline.

## Weight-band checks
Artemether-lumefantrine, artesunate-amodiaquine, dihydroartemisinin-piperaquine, artesunate injectable, adult TB fixed-dose tablets, single TB drugs and gentamicin are checked against weight (needs the patient's weight). Tables are in main.py (WB, TBW). A pharmacist must verify them against national guidelines before clinical use.

## App shell
app.css gives both pages a native-app look: bottom tab bar on phones (side rail on desktop), sticky header, dark mode, splash screen, progress bar. Home tab shows today's numbers (/overview).

## Admin system check
Team tab > Run check: tests the database, Gemini, email, secrets and cookie settings in one tap. Triage red flags now use age-specific limits for BP, heart rate and breathing rate (children under 12): verify against your paediatric guideline.

## Clinic workflow extras
Voice dictation for intake (browser speech recognition; audio is processed by the browser vendor, so do not say patient names), WhatsApp referral note from a triage result, counselling points for each medicine, patient sheet with tips, and audit-log search.

## PDF reports and offline mode
- /report/<id>.pdf builds a letterhead PDF (CLINIC_NAME) from the audit record, with sign-off status and the record's hash reference. Needs reportlab (in requirements.txt). Records made before this version have no PDF.
- The app installs and opens offline (service worker caches the shell, never private data). Offline triage notes are saved on the device, shown with a keyword emergency check, and analysed automatically when the connection returns.

## More features
Home: live triage queue (unsigned first, most urgent first). Pharmacy: drug lookup with interactions and paediatric ceiling by weight. Results: Add reminders downloads a calendar file with the dose times. Layout fix: cards can no longer exceed the screen width.

## Scheduled outbreak scanning
Set CRON_KEY in the environment, then point a free scheduler (cron-job.org or UptimeRobot) at https://YOUR-APP/cron/scan?key=CRON_KEY every 15 minutes. Each scan checks real (non-demo) data, logs new alerts in the audit trail and notifies ALERT_WEBHOOK_URL / ALERT_EMAILS. Opening the Home tab also scans if the last scan is over 10 minutes old. Radar > Scan now runs one manually.

## If sign-in codes do not arrive
1. Resend free test mode only delivers to the Resend account owner's address. 2. Set GMAIL_USER + GMAIL_APP_PASSWORD (Google 2-Step Verification > App passwords): MedFlow tries Resend first, then Gmail, and Gmail can email anyone. 3. Set RECOVERY_KEY (16+ letters/numbers); admins can enter it on the sign-in screen (I already have a code) instead of the emailed code.

## Admin settings
Team tab > Settings: clinic name, alert sensitivity (minimum cases and times-the-usual level), alert webhook and alert emails. Saved in the database; blank values fall back to the environment variables. Webhooks must be public https addresses.

## Roles
- nurse: run triage and prescription checks, view queue/radar/audit. Cannot sign off.
- pharmacist: prescription checks and scans; signs off prescriptions. Cannot run triage.
- doctor (and legacy 'clinician'): triage, prescription checks; signs off triage.
- admin: everything, plus Team, settings, exports.
New users pick a role when signing up; the admin confirms or changes it in Team > Role before approving. The server enforces roles; the app also hides buttons a role cannot use.

## Two-person sign-off
A Red prescription is only final after two different pharmacists/admins approve it, and the person who ran the check cannot approve it. One rejection finalises it as rejected. Status shows 'Awaiting 2nd approval (name signed)'. Switch off in Team > Settings for one-pharmacist clinics. PDFs list every sign-off.

## Stock and expiry
Pharmacy tab > Stock & expiry (also a Home tile for pharmacists/admins). Pharmacists and admins add batches, dispense and adjust; everyone can view. Status: OK, Low stock (at or below reorder level), Expiring soon (within 90 days), EXPIRED. Scheduled scans notify (webhook/email) once a week per batch. Prescription checks show an Info note when a tracked drug has no unexpired stock. All changes are in the audit log.

## Reorder list
Stock & expiry > Make reorder list: drugs whose in-date stock is at or below the reorder level, most urgent first, with a suggested quantity (up to twice the reorder level). Edit quantities, then share on WhatsApp, copy or print.

## Evidence-backed intake and clinician review
Every intake keeps the patient's statement exactly as entered (phone numbers, emails and long IDs masked; the hash of the raw text is stored). Rules and the optional AI propose observations; each one points to a span of the statement. AI items whose quote is not found verbatim, or that were inferred rather than stated, stay UNVERIFIED and block approval until a doctor/admin confirms, corrects (with a reason) or rejects them. Nurses can open, add notes and request clarification; only doctors/admins decide. Every step is stored with before/after values (intake_event) and a PHI-free line in the audit trail. Duplicate taps cannot create two records; a failed analysis leaves the saved statement and can be re-run. Review SLAs (SLA in main.py) are placeholders: set them to your approved protocol.
Run the tests: python -m unittest tests.test_evidence -v

## Vitals boxes
The Triage form has separate boxes for BP, pulse, temperature, SpO2 and breathing rate. Values typed there are recorded as 'Measured by staff' (name and time), override numbers written inside the story (a mismatch is flagged), and drive the triage rules. Blank boxes appear as 'Not measured'. Offline notes keep their vitals.

## Phase 2 (demo only)
Synthetic data only: `DATA_MODE=demo` (default) requires every record to be confirmed synthetic. `DATA_MODE=real` is refused until the release gates (Home > Real patient data) are all recorded by qualified people, the clinical ruleset is approved, `REAL_DATA_ENABLE=1` is set and a retention period exists. See docs/DATA_LIFECYCLE.md and docs/PHASE2_REPORT.md.
Run all tests: python -m unittest discover -s tests -t .   |   python tests/mutation_check.py

## Phase 3: patient portal (demo only)
Patients use `/portal`: accounts separate from staff, staff-confirmed linking to an existing pseudonymous patient reference, visit summaries published by a doctor or clinician, follow-up and referral status, messages to the clinic. Synthetic data only; real mode stays blocked by the release gates. See docs/PORTAL.md, docs/STATUS.md and docs/PHASE3_REPORT.md. Set COOKIE_SECURE=1 on https.
