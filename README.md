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
