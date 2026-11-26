# MedFlow Sentinel: launch checklist

Tick every box before real patients or real clinics use it. Items marked (owner) are yours; (pharmacist) needs a licensed pharmacist's sign-off.

## 1. Clinical content (pharmacist)
- [ ] Every dose limit in drugs.json checked against the Nigeria Essential Medicines List / BNF.
- [ ] Weight-band tables in main.py (WB, TBW) checked against the national malaria and TB guidelines.
- [ ] Interaction rules, look-alike pairs, counselling tips and plain-language descriptions reviewed.
- [ ] Triage red-flag rules and the age-specific limits for children reviewed by a clinician.
- [ ] Pidgin, Yoruba, Hausa and Igbo texts read by native-speaking health workers.
- [ ] The six classroom cases reviewed.
- [ ] Reviewer's name, date and the version reviewed written down.

## 2. Patient data and the law (owner)
- [ ] Nigeria Data Protection Act: confirm with a lawyer whether you must register with the NDPC, what lawful basis applies, and write a short privacy notice.
- [ ] AI text processing: Google's free Gemini tier may use inputs to improve its products. For real patient data use a paid plan with data protections, or set AI_DISABLED=1 (the safety rules still work without AI).
- [ ] Staff trained not to type patient names or phone numbers (numbers, emails and long IDs are removed automatically; names are NOT).
- [ ] Do not send identifiable patient details through WhatsApp.
- [ ] The audit log cannot be edited or deleted: decide your retention and erasure policy before going live.
- [ ] Data-processing terms checked with Vercel, Neon, Google and Resend.
- [ ] A written plan for what to do if data leaks.

## 3. Security settings (owner)
- [ ] SECRET_KEY set (long, random). RECOVERY_KEY set and stored somewhere safe.
- [ ] COOKIE_SECURE=1. AUTH_DISABLED and DEV_MODE are NOT set.
- [ ] SEED_DEMO=0 and the demo data removed (Radar tab > Remove demo data).
- [ ] GitHub repo private. Two-factor sign-in on GitHub, Vercel, Neon, Google and Resend.
- [ ] No keys written in code or chat. Any key that was shared has been replaced.
- [ ] Team tab: every user's licence checked, role correct, no unknown accounts.
- [ ] At least two admins, so one lost phone cannot lock you out.

## 4. Running it (owner)
- [ ] Team > System check: every line OK.
- [ ] Neon backups or point-in-time restore turned on, and a restore tried once.
- [ ] Scheduled scan running (CRON_KEY, a pinger every 15 minutes).
- [ ] Alert webhook or alert emails set and tested with Scan now.
- [ ] Email works for non-admin users (Gmail app password or a verified domain), or you hand out codes from the Team tab.
- [ ] Clinic name set in Team > Settings. Two-person rule decision made.
- [ ] Tested on the real phones staff will use, on poor mobile data and offline.

## 5. Safe rollout
- [ ] Start with ONE site. For 2 to 4 weeks run MedFlow alongside the normal process (shadow mode) and write down every case where it disagrees with the pharmacist.
- [ ] Fix or explain every disagreement before relying on it.
- [ ] Staff know: MedFlow is decision support. A licensed professional decides.
- [ ] Ask your regulators (PCN, MDCN and NAFDAC) whether clinical decision-support software has requirements, and get legal advice.

## 6. Known limits (tell users)
- Formulary has about 125 drugs. Anything else shows "not recognised".
- No renal or liver dose adjustment, no pregnancy checks, no neonate dosing.
- Offline mode keeps only triage notes; nothing is analysed until you reconnect.
- AI reading of handwriting can misread: always check against the original.
- Names are not removed from text.
