"""MedFlow Sentinel - clinical decision support & administrative automation.
Requires licensed clinician sign-off. LLM (optional, Gemini) only EXTRACTS text;
all urgency, dose, interaction, allergy and duplicate checks are deterministic Python."""
import os, re, json, random, sqlite3, hashlib, datetime as dt
from collections import Counter
from pathlib import Path
import requests
from dotenv import load_dotenv
import secrets, hmac, smtplib
from email.message import EmailMessage
from fastapi import FastAPI, HTTPException, Request, Response, Depends, BackgroundTasks
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

load_dotenv()
BASE = Path(__file__).parent
DB = Path(os.getenv("DB_PATH", BASE / "medflow.db"))
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))  # Supabase / any Postgres; otherwise SQLite
if PG:
    import psycopg
    from psycopg.rows import dict_row
GKEY, GMODEL = os.getenv("GEMINI_API_KEY"), os.getenv("GEMINI_MODEL", "gemini-flash-latest")
if os.getenv("AI_DISABLED") == "1": GKEY = None   # never send text to an AI service
DATA_MODE = os.getenv("DATA_MODE", "demo")   # "real" = patient data: external AI stays OFF unless AI_DPA_CONFIRMED=1 (you confirm a reviewed data-processing arrangement)
if DATA_MODE == "real" and os.getenv("AI_DPA_CONFIRMED") != "1": GKEY = None
app = FastAPI(title="MedFlow Sentinel", docs_url=None, redoc_url=None, openapi_url=None)   # no public API map
PII = [(re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[email]"), (re.compile(r"(?:\+?234|\b0)[\s-]?[789]\d{2}[\s-]?\d{3}[\s-]?\d{4}\b"), "[phone]"), (re.compile(r"\b\d{9,}\b"), "[id]")]
def redact(t):
    for p, r in PII: t = p.sub(r, t)
    return t

SECRET = os.getenv("SECRET_KEY") or secrets.token_hex(16)   # set a fixed SECRET_KEY in production
ADMINS = {e.strip().lower() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()}
MIN_AGE = 18                                                # professionals only; see README
AUTH_ON = os.getenv("AUTH_DISABLED") != "1"                 # AUTH_DISABLED=1 is for local testing ONLY
DEV = os.getenv("DEV_MODE") == "1"                          # prints sign-in codes to the console instead of emailing
SAMESITE = os.getenv("COOKIE_SAMESITE", "lax")

@app.middleware("http")
async def security_headers(request, call_next):
    r = await call_next(request)
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(self), microphone=()"})
    return r
now = lambda: dt.datetime.utcnow().replace(microsecond=0)

# ---------------------------------------------------------------- knowledge base
RED = {  # any match => Emergency
    "Chest pain": r"chest (pain|tightness|pressure)", "Breathing difficulty": r"short(ness)? of breath|difficulty breathing|can'?t breathe|breathless|gasping",
    "Altered consciousness / seizure": r"unconscious|seizure|convuls|unresponsive|confus", "Stroke signs": r"facial droop|slurred speech|one-sided weakness|sudden weakness",
    "Severe bleeding": r"vomit\w* blood|haematemesis|heavy bleeding|bleeding from (the )?(gums|nose)|blood in (stool|vomit)", "Suicidal ideation": r"suicid|kill myself",
    "Obstetric danger sign": r"pregnan\w*.*(bleeding|fits|severe headache|blurred vision)"}
URG = {"Dehydration signs": r"dehydrat|sunken eyes|not passing urine|very weak", "Severe pain": r"severe pain|worst pain|excruciating",
       "Persistent vomiting": r"(persistent|repeated|continuous) vomiting|vomiting (all|since)", "Infant/child fever": r"(baby|infant|child|toddler).*fever|fever.*(baby|infant|toddler)"}
SYMP = {"fever": r"fever|febrile|hot body|temperature", "chills": r"chills|rigors|shivering", "cough": r"cough", "diarrhoea": r"diarrh|watery stool|loose stool",
        "vomiting": r"vomit|throwing up", "headache": r"headache", "rash": r"rash|spots", "bleeding": r"bleeding|blood in", "abdominal pain": r"abdominal pain|stomach pain|belly pain",
        "chest pain": r"chest pain|chest tight", "shortness of breath": r"short(ness)? of breath|breathless|difficulty breathing", "sore throat": r"sore throat", "body aches": r"body (ache|pain)|joint pain|myalgia"}
SYMP_ICD = {"fever": "R50.9", "cough": "R05", "diarrhoea": "R19.7", "vomiting": "R11.10", "headache": "R51", "rash": "R21", "abdominal pain": "R10.4",
            "chest pain": "R07.9", "shortness of breath": "R06.02", "sore throat": "J02.9", "body aches": "M79.10", "bleeding": "R58", "chills": "R68.83"}
CLUSTERS = [("Fever + bleeding (VHF-like)", {"fever", "bleeding"}, "A99"), ("Acute watery diarrhoea (cholera-like)", {"diarrhoea", "vomiting"}, "A09"),
            ("Rash + fever (measles-like)", {"rash", "fever"}, "B05.9"), ("Fever + chills (malaria-like)", {"fever", "chills"}, "B54"),
            ("Respiratory infection", {"cough", "fever"}, "J06.9")]
KB = json.loads((BASE / "drugs.json").read_text(encoding="utf-8"))  # editable formulary: verify limits against Nigeria EML / BNF
FORM = {k: dict(name=k, cls=v[0], adult=v[1], ped=v[2], alias=v[3], note=v[4]) for k, v in KB["drugs"].items()}
INTER = [tuple(x) for x in KB["interactions"]]
LASA = KB["lookalikes"]
_M = KB.get("_meta", {}); RULESET = {"version": _M.get("ruleset_version", "unknown"), "review_status": _M.get("review_status", "unreviewed"), "reviewed_by": _M.get("reviewed_by"), "reviewed_on": _M.get("reviewed_on")}   # drugs.json + weight-band tables + triage thresholds
# Weight-band tables (verify against the national guideline). WB: (min_kg, artemisinin mg per dose) bands + max kg. TBW: mg/kg/day range.
WB = {"artesunate-amodiaquine": ([(4.5, 25), (9, 50), (18, 100), (36, 200)], 999), "dihydroartemisinin-piperaquine": ([(5, 10), (7, 20), (13, 40), (24, 80), (36, 120), (75, 160)], 100)}
TBW = {"isoniazid": (4, 6), "rifampicin": (8, 12), "pyrazinamide": (20, 30), "ethambutol": (15, 25)}
ORDER = sorted(FORM.values(), key=lambda d: -len(d["name"]))  # longest first so esomeprazole is not read as omeprazole
ALLERGY = {"penicillin": "Penicillin", "sulfa": "Sulfonamide", "sulpha": "Sulfonamide", "nsaid": "NSAID", "aspirin": "NSAID", "ibuprofen": "NSAID", "quinolone": "Fluoroquinolone", "macrolide": "Macrolide", "cephalosporin": "Cephalosporin", "tetracycline": "Tetracycline"}
ICON = {"Morning": "\u2600\ufe0f", "Afternoon": "\U0001F324\ufe0f", "Evening": "\U0001F305", "Night": "\U0001F319"}
FREQ = [(r"\b(qds|qid|four times|4 times|4x)\b", 4), (r"\b(tds|tid|three times|3 times|3x|8.?hourly)\b", 3), (r"\b(bd|bid|twice|2 times|2x|12.?hourly)\b", 2), (r"\b(od|daily|once|nocte|mane|at night)\b", 1)]

# ---------------------------------------------------------------- storage (hash-chained, append-only audit log)
class Conn:
    """Thin wrapper so the same SQL (with ? placeholders) runs on SQLite and Postgres."""
    def __init__(s, c): s.c = c
    def execute(s, sql, p=()): return s.c.execute(sql.replace("?", "%s") if PG else sql, p)
    def many(s, sql, rows):
        if PG:
            with s.c.cursor() as cur: cur.executemany(sql.replace("?", "%s"), rows)
        else: s.c.executemany(sql, rows)
    def commit(s): s.c.commit()
    def close(s): s.c.close()

def db():
    if PG:  # prepare_threshold=None keeps it compatible with Supabase's transaction pooler (port 6543)
        return Conn(psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None, connect_timeout=10, sslmode=os.getenv("PGSSLMODE", "require")))
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return Conn(c)

PG_DDL = ["CREATE TABLE IF NOT EXISTS audit(id BIGSERIAL PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref BIGINT, prev TEXT, hash TEXT)",
          "CREATE TABLE IF NOT EXISTS surv(id BIGSERIAL PRIMARY KEY, ts TEXT, ward TEXT, cluster TEXT, icd TEXT, symptoms TEXT, drugs TEXT)",
          "CREATE OR REPLACE FUNCTION audit_immutable() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit log is immutable'; END; $$ LANGUAGE plpgsql",
          "DROP TRIGGER IF EXISTS audit_no_change ON audit",
          "CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit FOR EACH ROW EXECUTE FUNCTION audit_immutable()",
          "CREATE TABLE IF NOT EXISTS stock(id BIGSERIAL PRIMARY KEY, drug TEXT, batch TEXT, qty INTEGER, unit TEXT, expiry TEXT, reorder INTEGER, removed INTEGER DEFAULT 0, added_by TEXT, ts TEXT)",
          "CREATE TABLE IF NOT EXISTS intake(id BIGSERIAL PRIMARY KEY, ref TEXT UNIQUE, token TEXT, ts TEXT, actor TEXT, ward TEXT, age INTEGER, source TEXT, original TEXT, mask_count INTEGER, raw_hash TEXT, urgency TEXT, status TEXT, ai_source TEXT, result TEXT, evidence TEXT, missing TEXT, contradictions TEXT, audit_id BIGINT, reviewer TEXT, reviewed_ts TEXT, note TEXT, version INTEGER DEFAULT 1, follow_up TEXT)",
          "CREATE TABLE IF NOT EXISTS intake_event(id BIGSERIAL PRIMARY KEY, intake_id BIGINT, ts TEXT, actor TEXT, action TEXT, old_value TEXT, new_value TEXT, note TEXT)"]
SQLITE_DDL = """CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref INTEGER, prev TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS surv(id INTEGER PRIMARY KEY, ts TEXT, ward TEXT, cluster TEXT, icd TEXT, symptoms TEXT, drugs TEXT);
    CREATE TRIGGER IF NOT EXISTS no_upd BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS no_del BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
    CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY, drug TEXT, batch TEXT, qty INTEGER, unit TEXT, expiry TEXT, reorder INTEGER, removed INTEGER DEFAULT 0, added_by TEXT, ts TEXT);
    CREATE TABLE IF NOT EXISTS intake(id INTEGER PRIMARY KEY, ref TEXT UNIQUE, token TEXT, ts TEXT, actor TEXT, ward TEXT, age INTEGER, source TEXT, original TEXT, mask_count INTEGER, raw_hash TEXT, urgency TEXT, status TEXT, ai_source TEXT, result TEXT, evidence TEXT, missing TEXT, contradictions TEXT, audit_id INTEGER, reviewer TEXT, reviewed_ts TEXT, note TEXT, version INTEGER DEFAULT 1, follow_up TEXT);
    CREATE TABLE IF NOT EXISTS intake_event(id INTEGER PRIMARY KEY, intake_id INTEGER, ts TEXT, actor TEXT, action TEXT, old_value TEXT, new_value TEXT, note TEXT);"""

def init():
    c = db()
    if PG:
        for stmt in PG_DDL: c.execute(stmt)
    else: c.c.executescript(SQLITE_DDL)
    for stmt in ["CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, name TEXT, licence TEXT, role TEXT, status TEXT, created TEXT)",
                 "CREATE TABLE IF NOT EXISTS otp(email TEXT PRIMARY KEY, code_hash TEXT, expires TEXT, attempts INTEGER)",
                 "CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, email TEXT, expires TEXT)",
                 "CREATE TABLE IF NOT EXISTS alerted(cluster TEXT PRIMARY KEY, ts TEXT)",
                 "CREATE TABLE IF NOT EXISTS hits(k TEXT, ts TEXT)",
                 "CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)",
                 "CREATE INDEX IF NOT EXISTS ix_audit_kind_ref ON audit(kind, ref)", "CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts)", "CREATE INDEX IF NOT EXISTS ix_surv_ts ON surv(ts)", "CREATE INDEX IF NOT EXISTS ix_hits ON hits(k, ts)",
                 "CREATE INDEX IF NOT EXISTS ix_intake_status ON intake(status, ts)", "CREATE INDEX IF NOT EXISTS ix_intake_token ON intake(token, actor)", "CREATE INDEX IF NOT EXISTS ix_intake_audit ON intake(audit_id)", "CREATE INDEX IF NOT EXISTS ix_intake_evt ON intake_event(intake_id)"]: c.execute(stmt)
    for stmt in ["ALTER TABLE audit ADD COLUMN " + ("IF NOT EXISTS " if PG else "") + "actor TEXT", "ALTER TABLE surv ADD COLUMN " + ("IF NOT EXISTS " if PG else "") + "demo INTEGER DEFAULT 0", "ALTER TABLE intake ADD COLUMN " + ("IF NOT EXISTS " if PG else "") + "vitals_in TEXT"]:
        try: c.execute(stmt)
        except Exception: pass   # SQLite: column already exists
    c.execute("UPDATE surv SET demo=1 WHERE symptoms='' AND cluster NOT IN ('Rx only','Other / unclustered') AND (demo IS NULL OR demo=0)")   # mark earlier seeded rows
    c.commit(); migrate(c)
    seeded = c.execute("SELECT 1 FROM alerted WHERE cluster='__seeded__'").fetchone()
    if not seeded and os.getenv("SEED_DEMO", "1") != "0" and not c.execute("SELECT 1 FROM surv").fetchone():   # SEED_DEMO=0 for real deployments
        random.seed(7); rows = []
        base = {n: b for n, b in zip([x[0] for x in CLUSTERS], [0.1, 1.0, 0.5, 4.0, 3.0])}
        icd = {x[0]: x[2] for x in CLUSTERS}
        for d in range(28, -1, -1):
            for cl, b in base.items():
                n = max(0, round(random.gauss(b, b ** .5))) + (random.randint(3, 5) if cl.startswith("Acute") and d <= 4 else 0)
                for _ in range(n):
                    w = "Mushin" if cl.startswith("Acute") and d <= 4 else random.choice(["Ikeja", "Surulere", "Alimosho", "Kosofe", "Mushin"])
                    rows.append(((now() - dt.timedelta(days=d)).isoformat(), w, cl, icd[cl], "", "", 1))
        c.many("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs,demo) VALUES(?,?,?,?,?,?,?)", rows)
    if not seeded: c.execute("INSERT INTO alerted(cluster,ts) VALUES('__seeded__',?)", (now().isoformat(),))
    c.commit(); c.close()

# ---------------------------------------------------------------- Phase 2: clinics, versioned migrations, tamper-evident histories, release gates
DEFAULT_CLINIC = 1
MULTI_CLINIC_READY = False   # stays False: stock, settings and surveillance are not clinic-scoped yet, and there is deliberately NO endpoint that creates a second clinic

def cid(u): return (u or {}).get("clinic_id") or DEFAULT_CLINIC
def scope(alias=""):
    """SQL predicate for 'this clinic's rows' (legacy rows with no clinic belong to the default clinic). Use with params (clinic, clinic)."""
    p = alias + "." if alias else ""
    return f"({p}clinic_id=? OR ({p}clinic_id IS NULL AND ?={DEFAULT_CLINIC}))"

def idcol(): return "BIGSERIAL PRIMARY KEY" if PG else "INTEGER PRIMARY KEY"
def has_col(c, t, col):
    if PG: return bool(c.execute("SELECT 1 FROM information_schema.columns WHERE table_name=? AND column_name=?", (t, col)).fetchone())
    return any(r[1] == col for r in c.execute(f"PRAGMA table_info({t})"))
def add_col(c, t, col, decl):
    if not has_col(c, t, col): c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {decl}")

def _chain(c, table, col, oid, body):
    last = c.execute(f"SELECT hash FROM {table} WHERE {col}=? AND hash IS NOT NULL ORDER BY id DESC LIMIT 1", (oid,)).fetchone()
    prev = last["hash"] if last else "GENESIS"; return prev, hashlib.sha256((prev + body).encode()).hexdigest()

def enc_event(c, eid, clinic, actor, kind, detail=None):
    """Encounter timeline entry. Immutable (database trigger) and hash-chained. Holds NO free text: notes live in note_store so retention can remove them."""
    ts = now().isoformat(); prev, h = _chain(c, "encounter_event", "encounter_id", eid, json.dumps([eid, ts, actor, kind, detail], sort_keys=True, default=str))
    c.execute("INSERT INTO encounter_event(clinic_id,encounter_id,ts,actor,kind,detail,prev,hash) VALUES(?,?,?,?,?,?,?,?)", (clinic, eid, ts, actor, kind, json.dumps(detail, default=str) if detail is not None else None, prev, h))

def events_intact(rows, owner_id, enc=True):
    prev = "GENESIS"
    for r in rows:
        if r.get("hash") is None: continue   # written before chaining existed: not covered
        body = json.dumps([owner_id, r["ts"], r["actor"], r["kind"], json.loads(r["detail"]) if r["detail"] else None] if enc else
                          [owner_id, r["ts"], r["actor"], r["action"], json.loads(r["old_value"]) if r["old_value"] else None, json.loads(r["new_value"]) if r["new_value"] else None, r["note"]], sort_keys=True, default=str)
        if r["prev"] != prev or hashlib.sha256((prev + body).encode()).hexdigest() != r["hash"]: return False
        prev = r["hash"]
    return True

def save_note(c, clinic, kind, oid, actor, text):
    """Free text goes to a mutable table; the immutable history only keeps a reference and a short hash."""
    text = (text or "").strip()
    if not text: return None
    nid = c.execute("INSERT INTO note_store(clinic_id,owner_kind,owner_id,ts,actor,text) VALUES(?,?,?,?,?,?) RETURNING id", (clinic, kind, oid, now().isoformat(), actor, text[:500])).fetchone()["id"]
    return json.dumps({"id": nid, "sha": hashlib.sha256(text.encode()).hexdigest()[:16]})

def resolve_notes(c, clinic, events, key):
    for e in events:
        e["note_text"] = None
        try:
            j = json.loads(e[key]) if e.get(key) else None
            if j: row = c.execute("SELECT text FROM note_store WHERE id=? AND clinic_id=?", (int(j["id"]), clinic)).fetchone(); e["note_text"] = row["text"] if row else None
        except Exception: pass

def new_patient(c, clinic, by, label=None, synthetic=1):
    ref = "PT-" + secrets.token_hex(4).upper()
    pid = c.execute("INSERT INTO patient_ref(clinic_id,ref,label,synthetic,created,created_by) VALUES(?,?,?,?,?,?) RETURNING id", (clinic, ref, label, synthetic, now().isoformat(), by)).fetchone()["id"]
    return pid, ref

def new_encounter(c, clinic, pid, by, complaint, urgency=None, review_status="awaiting_review", synthetic=1, ts=None):
    ref = "EN-" + secrets.token_hex(3).upper()
    prev = c.execute("SELECT id FROM encounter WHERE patient_id=? AND clinic_id=? ORDER BY id DESC LIMIT 1", (pid, clinic)).fetchone()
    eid = c.execute("INSERT INTO encounter(clinic_id,ref,patient_id,ts,actor,complaint,status,urgency,review_status,referral_status,pharmacy_status,follow_up_status,prev_encounter_id,synthetic,version) VALUES(?,?,?,?,?,?,'open',?,?,'none','none','none',?,?,1) RETURNING id",
                    (clinic, ref, pid, ts or now().isoformat(), by, ((complaint or "")[:140] or None), urgency, review_status, prev["id"] if prev else None, synthetic)).fetchone()["id"]
    enc_event(c, eid, clinic, by, "created", {"ref": ref}); return eid, ref

def mig_1(c):   # clinics + clinic scoping of users, audit, intake
    c.execute("CREATE TABLE IF NOT EXISTS clinic(id INTEGER PRIMARY KEY, name TEXT, created TEXT)")
    if not c.execute("SELECT 1 FROM clinic WHERE id=?", (DEFAULT_CLINIC,)).fetchone(): c.execute("INSERT INTO clinic(id,name,created) VALUES(?,?,?)", (DEFAULT_CLINIC, "Default clinic", now().isoformat()))
    for t in ("users", "audit", "intake"): add_col(c, t, "clinic_id", "INTEGER")
    for t in ("users", "intake"): c.execute(f"UPDATE {t} SET clinic_id={DEFAULT_CLINIC} WHERE clinic_id IS NULL")   # audit is immutable: its legacy rows (NULL) count as the default clinic via scope()
def mig_2(c):   # patients (pseudonymous), encounters, notes
    c.execute(f"CREATE TABLE IF NOT EXISTS patient_ref(id {idcol()}, clinic_id INTEGER, ref TEXT UNIQUE, label TEXT, synthetic INTEGER DEFAULT 1, created TEXT, created_by TEXT)")
    c.execute(f"CREATE TABLE IF NOT EXISTS encounter(id {idcol()}, clinic_id INTEGER, ref TEXT UNIQUE, patient_id INTEGER, ts TEXT, actor TEXT, complaint TEXT, status TEXT, urgency TEXT, review_status TEXT, referral_status TEXT, pharmacy_status TEXT, follow_up_status TEXT, follow_up_due TEXT, prev_encounter_id INTEGER, closure_summary TEXT, closed_ts TEXT, closed_by TEXT, synthetic INTEGER DEFAULT 1, version INTEGER DEFAULT 1, purged_ts TEXT)")
    c.execute(f"CREATE TABLE IF NOT EXISTS encounter_event(id {idcol()}, clinic_id INTEGER, encounter_id INTEGER, ts TEXT, actor TEXT, kind TEXT, detail TEXT, prev TEXT, hash TEXT)")
    c.execute(f"CREATE TABLE IF NOT EXISTS note_store(id {idcol()}, clinic_id INTEGER, owner_kind TEXT, owner_id INTEGER, ts TEXT, actor TEXT, text TEXT)")
    add_col(c, "intake", "encounter_id", "INTEGER"); add_col(c, "intake", "synthetic", "INTEGER DEFAULT 1"); add_col(c, "intake", "purged_ts", "TEXT")
    for q in ("CREATE INDEX IF NOT EXISTS ix_enc_clinic ON encounter(clinic_id, status, ts)", "CREATE INDEX IF NOT EXISTS ix_enc_patient ON encounter(patient_id)", "CREATE INDEX IF NOT EXISTS ix_encevt ON encounter_event(encounter_id)", "CREATE INDEX IF NOT EXISTS ix_note_owner ON note_store(owner_kind, owner_id)", "CREATE INDEX IF NOT EXISTS ix_intake_clinic ON intake(clinic_id, status)"): c.execute(q)
def mig_3(c):   # tamper protection for event histories + release gates
    for col, decl in (("prev", "TEXT"), ("hash", "TEXT"), ("clinic_id", "INTEGER")): add_col(c, "intake_event", col, decl)
    c.execute("CREATE TABLE IF NOT EXISTS release_gate(id TEXT PRIMARY KEY, status TEXT, by_email TEXT, by_role TEXT, ts TEXT, evidence TEXT)")
    for t in ("intake_event", "encounter_event"):
        if PG: c.execute(f"DROP TRIGGER IF EXISTS {t}_no_change ON {t}"); c.execute(f"CREATE TRIGGER {t}_no_change BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION audit_immutable()")
        else:
            for ev in ("UPDATE", "DELETE"): c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_{ev.lower()} BEFORE {ev} ON {t} BEGIN SELECT RAISE(ABORT,'event history is immutable'); END")
def mig_4(c):   # every existing intake gets a (synthetic) patient reference and an encounter; nothing is deleted or rewritten
    for r in [dict(x) for x in c.execute("SELECT id, ts, urgency, status, clinic_id, original, follow_up FROM intake WHERE encounter_id IS NULL ORDER BY id")]:
        clinic = r["clinic_id"] or DEFAULT_CLINIC; pid, _ = new_patient(c, clinic, "migration", None, 1)
        eid, _ = new_encounter(c, clinic, pid, "migration", r["original"], r["urgency"], r["status"] or "awaiting_review", 1, r["ts"])
        if r["follow_up"]: c.execute("UPDATE encounter SET follow_up_status='scheduled', follow_up_due=? WHERE id=?", (r["follow_up"], eid))
        c.execute("UPDATE intake SET encounter_id=?, synthetic=1 WHERE id=?", (eid, r["id"]))
COMMON_PASSWORDS = {"password", "password1", "password123", "1234567890", "qwertyuiop", "letmein123", "welcome123", "iloveyou123", "admin12345", "medflow123"}
def hash_pw(pw):
    salt = secrets.token_bytes(16); return f"scrypt$14$8$1${salt.hex()}${hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()}"
def check_pw(pw, stored):
    try:
        _, n, r, p, salt, h = (stored or "").split("$"); return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** int(n), r=int(r), p=int(p), dklen=32).hex(), h)
    except Exception: return False
def pw_problem(pw, email):
    if len(pw) < 10 or len(pw) > 128: return "Use a password of 10 to 128 characters."
    low = pw.lower()
    if low in COMMON_PASSWORDS or low == email or (len(email.split("@")[0]) >= 4 and email.split("@")[0] in low): return "Choose a password that is harder to guess and does not contain your email."
    if not (any(ch.isalpha() for ch in pw) and any(ch.isdigit() for ch in pw)): return "Use letters and numbers."
    return None

def mig_5(c):   # patient portal: accounts, sessions, one-time codes, record links, patient-facing summaries, messages, announcements
    for q in (f"CREATE TABLE IF NOT EXISTS patient_account(id {idcol()}, clinic_id INTEGER, email TEXT UNIQUE, pw_hash TEXT, display_name TEXT, phone TEXT, preferred_contact TEXT, status TEXT, synthetic INTEGER DEFAULT 1, failed INTEGER DEFAULT 0, locked_until TEXT, created TEXT, last_login TEXT)",
              "CREATE TABLE IF NOT EXISTS patient_session(token_hash TEXT PRIMARY KEY, account_id INTEGER, created TEXT, last_seen TEXT)",
              f"CREATE TABLE IF NOT EXISTS patient_code(id {idcol()}, clinic_id INTEGER, kind TEXT, patient_id INTEGER, account_id INTEGER, code_hash TEXT UNIQUE, expires TEXT, used_ts TEXT, created_by TEXT, created_ts TEXT)",
              f"CREATE TABLE IF NOT EXISTS patient_link(id {idcol()}, clinic_id INTEGER, account_id INTEGER, patient_id INTEGER, status TEXT, requested_ts TEXT, decided_by TEXT, decided_ts TEXT, note TEXT)",
              f"CREATE TABLE IF NOT EXISTS patient_summary(id {idcol()}, clinic_id INTEGER, encounter_id INTEGER, patient_id INTEGER, version INTEGER, status TEXT, summary_text TEXT, instructions_text TEXT, referral_text TEXT, authored_by TEXT, authored_ts TEXT, approved_by TEXT, approved_role TEXT, approved_ts TEXT, withdrawn_by TEXT, withdrawn_ts TEXT)",
              f"CREATE TABLE IF NOT EXISTS portal_thread(id {idcol()}, clinic_id INTEGER, account_id INTEGER, encounter_id INTEGER, kind TEXT, subject TEXT, status TEXT, created TEXT, updated TEXT, patient_unread INTEGER DEFAULT 0, staff_unread INTEGER DEFAULT 1)",
              f"CREATE TABLE IF NOT EXISTS portal_message(id {idcol()}, clinic_id INTEGER, thread_id INTEGER, sender TEXT, sender_ref TEXT, ts TEXT, text TEXT)",
              f"CREATE TABLE IF NOT EXISTS portal_consent(id {idcol()}, account_id INTEGER, version TEXT, accepted_ts TEXT)",
              f"CREATE TABLE IF NOT EXISTS clinic_announcement(id {idcol()}, clinic_id INTEGER, title TEXT, body TEXT, ts TEXT, author TEXT, active INTEGER DEFAULT 1)",
              "CREATE INDEX IF NOT EXISTS ix_pl_account ON patient_link(account_id, status)", "CREATE INDEX IF NOT EXISTS ix_ps_enc ON patient_summary(encounter_id, status)", "CREATE INDEX IF NOT EXISTS ix_pt_account ON portal_thread(account_id)", "CREATE INDEX IF NOT EXISTS ix_pm_thread ON portal_message(thread_id)"): c.execute(q)

def deid_portal(c, clinic):
    """Synthetic clean-up: scrubs portal accounts, their messages and links. Real portal data is covered by the encounter retention rule only for messages tied to an encounter (see docs/DATA_LIFECYCLE.md)."""
    for r in [dict(x) for x in c.execute("SELECT id FROM patient_account WHERE clinic_id=? AND synthetic=1 AND status<>'removed'", (clinic,))]:
        i = r["id"]
        c.execute("UPDATE patient_account SET email='removed-'||id, pw_hash=NULL, display_name=NULL, phone=NULL, status='removed' WHERE id=?", (i,)); c.execute("DELETE FROM patient_session WHERE account_id=?", (i,))
        c.execute("UPDATE portal_message SET text='[removed]' WHERE clinic_id=? AND thread_id IN (SELECT id FROM portal_thread WHERE account_id=?)", (clinic, i)); c.execute("UPDATE portal_thread SET subject='[removed]' WHERE account_id=?", (i,))
        c.execute("UPDATE patient_link SET status='revoked' WHERE account_id=? AND status IN ('pending','approved')", (i,))

MIGRATIONS = [(1, "clinics and clinic scoping", mig_1), (2, "patients, encounters, notes", mig_2), (3, "tamper protection and release gates", mig_3), (4, "backfill encounters for existing intakes", mig_4), (5, "patient portal", mig_5)]

def migrate(c):
    c.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, name TEXT, applied TEXT)")
    done = {r["version"] for r in c.execute("SELECT version FROM schema_version")}
    for v, name, fn in MIGRATIONS:
        if v in done: continue
        try: fn(c); c.execute("INSERT INTO schema_version(version,name,applied) VALUES(?,?,?)", (v, name, now().isoformat())); c.commit()
        except Exception: c.c.rollback(); raise

# Release gates: real patient data stays disabled until EVERY gate is attested by the right kind of person (nobody can attest their own clinical or legal review)
GATES = {"clinical_reviewer_appointed": ("A qualified, licensed clinical reviewer is appointed", {"doctor", "pharmacist"}),
         "pharmacist_rule_review": ("A licensed pharmacist has reviewed the medication rules", {"pharmacist"}),
         "clinical_rule_review": ("A licensed clinician has reviewed the triage rules and thresholds", {"doctor"}),
         "legal_privacy_review": ("Nigerian legal/privacy review completed and requirements established", {"admin"}),
         "retention_policy_approved": ("A legally approved retention period is recorded", {"admin"}),
         "security_review": ("Independent security review completed", {"admin"}),
         "dpa_ai_provider": ("Data-processing arrangement with the AI provider reviewed (or AI kept off)", {"admin"})}

def real_data_open():
    """(open, unmet). Real patient data needs DATA_MODE=real, REAL_DATA_ENABLE=1 set by the deployer, an APPROVED clinical ruleset, every gate met and a retention period."""
    unmet = []
    if DATA_MODE != "real": unmet.append("DATA_MODE is not 'real'")
    if os.getenv("REAL_DATA_ENABLE") != "1": unmet.append("REAL_DATA_ENABLE is not set by the deployer")
    if RULESET["review_status"] != "approved" or not RULESET["reviewed_by"]: unmet.append("the clinical ruleset is not approved")
    try: c = db(); met = {r["id"] for r in c.execute("SELECT id FROM release_gate WHERE status='met'")}; c.close()
    except Exception: met = set(); unmet.append("release gates could not be read")
    unmet += [t for g, (t, _) in GATES.items() if g not in met]
    if not str(setting("retention_days")).isdigit(): unmet.append("no retention period is configured")
    return (not unmet), unmet

def data_guard(ack):
    """Enforced on every endpoint that creates patient data."""
    if DATA_MODE == "real":
        ok, unmet = real_data_open()
        if not ok: raise HTTPException(403, "Real patient data is disabled until every release gate is met. Unmet: " + "; ".join(unmet[:3]))
    elif not ack: raise HTTPException(422, "Confirm that this is synthetic test data. Real patient information must not be entered in this demonstration.")

def sla_minutes(urgency):
    v = str(setting("sla_" + str(urgency).lower())); return int(v) if v.isdigit() else None   # None = no deadline policy adopted

def deidentify(c, clinic, enc_where, params):
    """Removes free text and clinical detail from the mutable tables for the selected encounters; keeps operational metadata. The immutable histories hold no free text by design."""
    ids = [r["id"] for r in c.execute(f"SELECT id FROM encounter WHERE clinic_id=? AND purged_ts IS NULL {enc_where}", (clinic, *params))]
    t0, n = now().isoformat(), 0
    for eid in ids:
        c.execute("UPDATE intake SET original='[removed]', evidence=NULL, result=NULL, missing=NULL, contradictions=NULL, vitals_in=NULL, note=NULL, purged_ts=? WHERE encounter_id=? AND clinic_id=?", (t0, eid, clinic))
        c.execute("UPDATE note_store SET text='[removed]' WHERE clinic_id=? AND ((owner_kind='encounter' AND owner_id=?) OR (owner_kind='intake' AND owner_id IN (SELECT id FROM intake WHERE encounter_id=?)))", (clinic, eid, eid))
        c.execute("UPDATE patient_summary SET summary_text='[removed]', instructions_text='[removed]', referral_text='[removed]', status='withdrawn' WHERE encounter_id=? AND clinic_id=?", (eid, clinic))
        c.execute("UPDATE portal_message SET text='[removed]' WHERE clinic_id=? AND thread_id IN (SELECT id FROM portal_thread WHERE encounter_id=?)", (clinic, eid))
        c.execute("UPDATE encounter SET complaint=NULL, closure_summary=CASE WHEN closure_summary IS NULL THEN NULL ELSE '[removed]' END, purged_ts=? WHERE id=?", (t0, eid))
        c.execute("UPDATE patient_ref SET label=NULL WHERE id=(SELECT patient_id FROM encounter WHERE id=?)", (eid,)); n += 1
    return n

def log(kind, inp, ai, rules, status="Pending clinician sign-off", ref=None, actor=None):
    c = db()
    if PG: c.execute("LOCK TABLE audit IN EXCLUSIVE MODE")  # serialise writers so the hash chain stays linear
    last = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone(); prev = last["hash"] if last else "GENESIS"
    ts, body = now().isoformat(), json.dumps([kind, inp, ai, rules, status, ref, actor], sort_keys=True, default=str)
    h = hashlib.sha256((prev + ts + body).encode()).hexdigest()
    who = c.execute("SELECT clinic_id FROM users WHERE email=?", (actor,)).fetchone() if actor else None; clinic = who["clinic_id"] if who else None
    cur = c.execute("INSERT INTO audit(ts,kind,input,ai,rules,status,ref,prev,hash,actor,clinic_id) VALUES(?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
                    (ts, kind, inp, json.dumps(ai, default=str), json.dumps(rules, default=str), status, ref, prev, h, actor, clinic))
    i = cur.fetchone()["id"]; c.commit(); c.close(); return i

LLM = {"err": ""}   # last Gemini failure, shown in the UI so a dead key/model is never mistaken for "no key"

def llm_json(prompt, parts=None, timeout=20):
    if not GKEY: return None
    body = {"contents": [{"parts": [{"text": prompt}] + (parts or [])}], "generationConfig": {"responseMimeType": "application/json", "temperature": 0}}
    for model in dict.fromkeys([GMODEL, os.getenv("GEMINI_FALLBACK_MODEL", "gemini-3.1-flash-lite")]):   # second model if the first is overloaded or missing
        try:
            r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GKEY}", json=body, timeout=timeout); j = r.json()
            if r.status_code == 200:
                out = json.loads(j["candidates"][0]["content"]["parts"][0]["text"]); LLM["err"] = ""; LLM["model"] = model; return out
            LLM["err"] = f"{model}: HTTP {r.status_code} {j.get('error', {}).get('status', '')}".strip()
            if r.status_code not in (404, 429, 500, 502, 503, 504): return None
        except Exception as e: LLM["err"] = f"{model}: {type(e).__name__}"
    return None

# ---------------------------------------------------------------- auth: emailed one-time code, approved professionals only
sha = lambda x: hashlib.sha256((SECRET + x).encode()).hexdigest()
def client_ip(request):
    return request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "?")

def limited(key, n, secs):
    """DB-backed so limits hold across serverless instances. Fails CLOSED: if the limit cannot be checked, the request is refused."""
    try:
        c = db(); cnt = c.execute("SELECT COUNT(*) AS n FROM hits WHERE k=? AND ts>?", (key, (now() - dt.timedelta(seconds=secs)).isoformat())).fetchone()["n"]
        if cnt >= n: c.close(); return True
        c.execute("INSERT INTO hits(k,ts) VALUES(?,?)", (key, now().isoformat())); c.execute("DELETE FROM hits WHERE ts<?", ((now() - dt.timedelta(hours=1)).isoformat(),))
        c.commit(); c.close(); return False
    except Exception: return True

def session_row(request):
    tok = request.cookies.get("mf_session")
    if not tok: return None
    c = db(); row = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.email = s.email WHERE s.token_hash=? AND s.expires>?", (sha(tok), now().isoformat())).fetchone(); c.close()
    return dict(row) if row else None

def user(request: Request):
    if not AUTH_ON: return {"email": "local@dev", "name": "Local dev", "licence": "n/a", "role": "admin", "status": "approved"}
    if request.method == "POST" and request.headers.get("x-requested-with") != "medflow": raise HTTPException(403, "Bad request origin")
    row = session_row(request)
    if not row: raise HTTPException(401, "Please sign in")
    if row["status"] != "approved": raise HTTPException(403, "Your account is awaiting approval")
    return row

def admin(u=Depends(user)):
    if u["role"] != "admin": raise HTTPException(403, "Admins only")
    return u

# Role permissions. "clinician" is the legacy all-round clinical role from earlier versions.
ROLES = {"admin", "doctor", "nurse", "pharmacist", "clinician"}
CAN = {"triage": {"admin", "doctor", "clinician", "nurse"}, "sign_triage": {"admin", "doctor", "clinician"}, "sign_rx": {"admin", "pharmacist"}, "stock": {"admin", "pharmacist"},
       "encounter": {"admin", "doctor", "clinician", "nurse", "pharmacist"}, "encounter_write": {"admin", "doctor", "clinician", "nurse"}, "referral": {"admin", "doctor", "clinician"}, "close": {"admin", "doctor", "clinician"}, "pharmacy_status": {"admin", "pharmacist"},
       "portal_staff": {"admin", "doctor", "clinician", "nurse"}, "publish_summary": {"doctor", "clinician"}, "announce": {"admin", "doctor", "clinician"}}
def need(u, action):
    if u["role"] not in CAN[action]: raise HTTPException(403, f"Your role ({u['role']}) is not allowed to do this.")

class RoleIn(BaseModel):
    role: str

@app.post("/admin/set-role/{email}")
def set_role(email: str, b: RoleIn, a=Depends(admin)):
    email = email.lower()
    if b.role not in ROLES: raise HTTPException(422, "Unknown role.")
    if email == a["email"] and b.role != "admin": raise HTTPException(422, "You cannot remove your own admin role.")
    c = db()
    if not c.execute("SELECT 1 FROM users WHERE email=? AND clinic_id=?", (email, cid(a))).fetchone(): c.close(); raise HTTPException(404, "User not found")
    c.execute("UPDATE users SET role=? WHERE email=? AND clinic_id=?", (b.role, email, cid(a))); c.commit(); c.close()
    log("admin", f"role of {email} set to {b.role}", {}, {}, "Done", None, actor=a["email"]); return {"ok": True}

def send_code(to, code, subject="Your MedFlow sign-in code", body=None):
    body = body or f"Your MedFlow Sentinel sign-in code is {code}. It expires in 10 minutes. If you did not request it, ignore this email."
    errs = []
    if os.getenv("RESEND_API_KEY"):   # HTTPS email API. In free test mode Resend only delivers to the account owner's address.
        try:
            r = requests.post("https://api.resend.com/emails", headers={"Authorization": "Bearer " + os.environ["RESEND_API_KEY"]}, timeout=15,
                              json={"from": os.getenv("MAIL_FROM", "MedFlow <onboarding@resend.dev>"), "to": [to], "subject": subject, "text": body})
            if r.status_code >= 400: raise RuntimeError(f"resend {r.status_code} {r.text[:120]}")
            return
        except Exception as e: errs.append(str(e)[:160])
    if os.getenv("GMAIL_USER") and os.getenv("GMAIL_APP_PASSWORD"):   # Gmail SMTP with an app password: can email anyone
        try:
            m = EmailMessage(); m["From"], m["To"], m["Subject"] = os.environ["GMAIL_USER"], to, subject; m.set_content(body)
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as sm: sm.starttls(); sm.login(os.environ["GMAIL_USER"], os.environ["GMAIL_APP_PASSWORD"]); sm.send_message(m)
            return
        except Exception as e: errs.append("gmail " + str(e)[:120])
    if DEV: print(f"[DEV] sign-in code for {to}: {code}"); return
    raise RuntimeError("; ".join(errs) or "no mail provider configured")

class CodeReq(BaseModel):
    email: str
    name: str = ""
    licence: str = ""
    attest: bool = False   # "I am 18+ and an authorised healthcare professional"
    role: str = ""         # requested role; the admin confirms it when approving

@app.post("/auth/request-code")
def request_code(req: CodeReq, request: Request):
    email = req.email.strip().lower()
    if not re.fullmatch(r"[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,255}\.[a-z]{2,}", email): raise HTTPException(422, "Enter a valid email address.")
    if limited("ip" + client_ip(request), 10, 600) or limited("em" + email, 3, 600): raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
    c = db(); u = c.execute("SELECT status FROM users WHERE email=?", (email,)).fetchone()
    if not u:
        if not (req.attest and len(req.name.strip()) >= 3 and len(req.licence.strip()) >= 3):
            c.close(); raise HTTPException(422, f"First time? Enter your name and licence number, and confirm you are {MIN_AGE}+ and an authorised healthcare professional.")
        adm = email in ADMINS
        c.execute("INSERT INTO users(email,name,licence,role,status,created,clinic_id) VALUES(?,?,?,?,?,?,?)", (email, req.name.strip()[:80], req.licence.strip()[:40], "admin" if adm else (req.role if req.role in ("doctor", "nurse", "pharmacist") else "nurse"), "approved" if adm else "pending", now().isoformat(), DEFAULT_CLINIC))
    elif u["status"] == "blocked": c.close(); return {"ok": True}   # same reply, no code sent
    code = f"{secrets.randbelow(10 ** 6):06d}"
    c.execute("INSERT INTO otp(email,code_hash,expires,attempts) VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, expires=excluded.expires, attempts=0",
              (email, sha(email + code), (now() + dt.timedelta(minutes=10)).isoformat()))
    c.commit(); c.close()
    try: send_code(email, code)
    except Exception as e:
        print("mail failed:", str(e)[:250]); raise HTTPException(503, "We could not email the code. If you are new, an administrator can approve you and give you a code.")
    return {"ok": True}

class Verify(BaseModel):
    email: str
    code: str

@app.post("/auth/verify")
def verify(req: Verify, response: Response):
    email, c = req.email.strip().lower(), db()
    rk, rec, given = os.getenv("RECOVERY_KEY", ""), False, req.code.strip()
    if len(rk) >= 16 and email in ADMINS and given and not given.isdigit():   # owner's way in when email delivery fails
        if limited("rec" + email, 5, 900): c.close(); raise HTTPException(429, "Too many attempts. Try again later.")
        rec = hmac.compare_digest(given.encode(), rk.encode())
    if rec:
        c.execute("INSERT INTO users(email,name,licence,role,status,created,clinic_id) VALUES(?,?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET status='approved', role='admin'", (email, "Admin", "n/a", "admin", "approved", now().isoformat(), DEFAULT_CLINIC))
    else:
        o, bad = c.execute("SELECT * FROM otp WHERE email=?", (email,)).fetchone(), HTTPException(401, "Invalid or expired code.")
        if not o or o["expires"] < now().isoformat() or o["attempts"] >= 5: c.close(); raise bad
        c.execute("UPDATE otp SET attempts=attempts+1 WHERE email=?", (email,))
        if not hmac.compare_digest(o["code_hash"], sha(email + given)): c.commit(); c.close(); raise bad
        c.execute("DELETE FROM otp WHERE email=?", (email,))
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(token_hash,email,expires) VALUES(?,?,?)", (sha(tok), email, (now() + dt.timedelta(hours=12)).isoformat())); c.execute("DELETE FROM sessions WHERE expires<?", (now().isoformat(),))
    u = dict(c.execute("SELECT email,name,role,status FROM users WHERE email=?", (email,)).fetchone()); c.commit(); c.close()
    response.set_cookie("mf_session", tok, max_age=43200, httponly=True, samesite=SAMESITE, secure=SAMESITE == "none" or os.getenv("COOKIE_SECURE") == "1")
    return u

@app.get("/auth/me")
def me(request: Request):
    if not AUTH_ON: return {"email": "local@dev", "name": "Local dev", "role": "admin", "status": "approved", "clinic": setting("clinic_name"), "demo": os.getenv("DEMO_MODE") == "1", "data_mode": DATA_MODE, "real_data": real_data_open()[0], "clinic_id": DEFAULT_CLINIC}
    row = session_row(request)
    if not row: raise HTTPException(401, "Please sign in")
    return {**{k: row[k] for k in ("email", "name", "role", "status")}, "clinic": setting("clinic_name"), "demo": os.getenv("DEMO_MODE") == "1", "data_mode": DATA_MODE, "real_data": real_data_open()[0], "clinic_id": DEFAULT_CLINIC}

@app.post("/auth/logout")
def logout(request: Request, response: Response):
    tok = request.cookies.get("mf_session")
    if tok: c = db(); c.execute("DELETE FROM sessions WHERE token_hash=?", (sha(tok),)); c.commit(); c.close()
    response.delete_cookie("mf_session"); return {"ok": True}

@app.get("/admin/users")
def admin_users(a=Depends(admin)):
    c = db(); r = [dict(x) for x in c.execute("SELECT u.email,u.name,u.licence,u.role,u.status,u.created,(SELECT MAX(s.expires) FROM sessions s WHERE s.email=u.email) AS last_exp FROM users u WHERE u.clinic_id=? ORDER BY CASE u.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, u.created DESC", (cid(a),))]; c.close(); return r

@app.post("/admin/users/{email}/{action}")
def admin_set(email: str, action: str, a=Depends(admin)):
    if action not in ("approve", "block"): raise HTTPException(404, "Unknown action")
    c = db(); n = c.execute("UPDATE users SET status=? WHERE email=? AND clinic_id=?", ("approved" if action == "approve" else "blocked", email.lower(), cid(a))).rowcount; c.commit(); c.close()
    if n != 1: raise HTTPException(404, "User not found")
    log("admin", f"{action} {email}", {}, {}, "Done", None, actor=a["email"]); return {"ok": True}

# ---------------------------------------------------------------- Module 1: triage + SOAP
# ---- evidence engine start
VITAL_RE = {"BP": r"(?:bp|blood pressure)\D{0,5}(\d{2,3})\s*/\s*(\d{2,3})", "HR": r"(?:hr|pulse|heart rate)\D{0,5}(\d{2,3})", "Temp": r"temp(?:erature)?\D{0,5}(\d{2}(?:\.\d)?)", "SpO2": r"spo2\D{0,5}(\d{2,3})", "RR": r"(?:rr|resp(?:iratory)? rate)\D{0,5}(\d{2})"}
NEG = re.compile(r"\b(no|not|without|denies|denied|never|negative for|none)\b[^.;!?]{0,25}$", re.I)
FIELDS = {"symptom", "duration", "severity", "history", "medication", "allergy", "measurement", "red_flag", "other"}
HIST = r"diabet\w*|hypertens\w*|asthma\w*|\bhiv\b|sickle\w*|pregnan\w*|epilep\w*|ulcer\w*|kidney\w*|heart (?:disease|failure)"
SEV = r"\b(mild|moderate|severe|very bad|worst|unbearable)\b"
# review deadlines are an admin-adopted policy (sla_minutes), not a built-in default
AI_PROMPT = ('Extract facts from the patient statement below. Rules: use ONLY what the statement says; never invent symptoms, vital signs, history or quotes; every observation needs a quote copied EXACTLY from the statement; '
             'use basis "inferred" if the patient did not say it directly; do not diagnose. Return JSON {"chief_complaint":str,"observations":[{"field":"symptom|duration|severity|history|medication|allergy|measurement|red_flag|other","value":str,"quote":str,"basis":"reported|inferred"}],"missing":[str],"contradictions":[str]}.\nSTATEMENT:\n')

def find_span(text, quote):
    """Where `quote` really occurs in the ORIGINAL statement (whitespace-tolerant, case-insensitive), or None."""
    q = (quote or "").split()
    if not q or len(" ".join(q)) < 3: return None
    m = re.search(r"\s+".join(re.escape(w) for w in q), text, re.I)
    return [m.start(), m.end()] if m else None

def build_evidence(text, age=None):
    """Rule-based observations, each tied to an exact span of the statement. Negated symptoms are recorded as denied, not reported."""
    items, syms, contra = [], [], []
    def add(field, value, m, note=""):
        items.append({"id": len(items) + 1, "field": field, "value": value, "quote": text[m.start():m.end()], "span": [m.start(), m.end()], "basis": "reported", "source": "rules", "state": "supported", "note": note})
    for k, p in SYMP.items():
        hits = list(re.finditer(p, text, re.I))
        if not hits: continue
        neg = [bool(NEG.search(text[max(0, h.start() - 30):h.start()])) for h in hits]
        if all(neg): add("symptom", "no " + k, hits[0], "denied by the patient"); continue
        if any(neg): contra.append(f"'{k}' is both reported and denied in the statement.")
        add("symptom", k, hits[neg.index(False)]); syms.append(k)
    m = re.search(r"(?:for|since|x|past)\s+(\d+|a|one|two|three)\s*(minute|min|hour|day|week|month)s?", text, re.I)
    if m: add("duration", f"{m[1]} {m[2]}(s)", m)
    nvit = 0
    for name, p in VITAL_RE.items():
        m = re.search(p, text, re.I)
        if m: nvit += 1; add("measurement", f"{name} {m[1]}" + (f"/{m[2]}" if name == "BP" else ""), m)
    for name, p in RED.items():
        m = re.search(p, text, re.I)
        if m: add("red_flag", name, m, "negation nearby: confirm it is present" if NEG.search(text[max(0, m.start() - 30):m.start()]) else "rule-based flag")
    m = re.search(r"allerg(?:ic|y|ies)\b[^.;]{0,40}", text, re.I)
    if m: add("allergy", m.group(0).strip()[:60], m)
    for d in ORDER:
        m = re.search(r"\b(?:" + "|".join(re.escape(x) for x in [d["name"].replace("-", " ")] + d["alias"]) + r")\b", text, re.I)
        if m: add("medication", d["name"], m, "mentioned in the statement")
    for m in list(re.finditer(HIST, text, re.I))[:4]: add("history", m.group(0).lower(), m)
    m = re.search(SEV, text, re.I)
    if m: add("severity", m.group(0).lower(), m)
    has = lambda f: any(i["field"] == f for i in items)
    missing = (["Duration of symptoms not stated"] if not has("duration") else []) + (["No vital signs recorded"] if not nvit else []) + (["Allergy status not stated"] if not has("allergy") else []) + (["Age not recorded"] if age is None else [])
    return {"items": items, "symptoms": syms, "missing": missing, "contradictions": contra}

def clean_ai(ai, text, existing):
    """Validate the model's observations: malformed items are dropped; a quote must be found verbatim in the statement and be stated directly, otherwise the item stays UNVERIFIED."""
    out = []
    if not isinstance(ai, dict) or not isinstance(ai.get("observations"), list): return out
    seen = {(i["field"], i["value"].lower()) for i in existing}
    for o in ai["observations"][:40]:
        if not isinstance(o, dict): continue
        f, v, q, b = str(o.get("field", "")).lower(), str(o.get("value", "")).strip()[:80], str(o.get("quote", "")).strip()[:160], str(o.get("basis", "inferred")).lower()
        if f not in FIELDS or not v or (f, v.lower()) in seen: continue
        seen.add((f, v.lower())); sp = find_span(text, q)
        out.append({"id": 0, "field": f, "value": v, "quote": text[sp[0]:sp[1]] if sp else q, "span": sp, "quote_verified": bool(sp), "basis": "reported" if b == "reported" else "inferred", "source": "ai",
                    "state": "supported" if (sp and b == "reported") else "unverified", "note": "" if sp else "AI quote not found in the statement"})
    return out
# ---- evidence engine end

class Intake(BaseModel):
    text: str = Field(max_length=6000)
    ward: str = Field("Unspecified", max_length=60)
    age: int | None = Field(None, ge=0, le=120)
    token: str = Field("", max_length=40)        # made by the form: a repeated tap cannot create a second record
    source: str = Field("typed", max_length=10)  # typed | voice
    bp_sys: int | None = Field(None, ge=40, le=300)     # vitals MEASURED by staff (separate from what the patient says)
    bp_dia: int | None = Field(None, ge=20, le=200)
    hr: int | None = Field(None, ge=20, le=300)
    temp: float | None = Field(None, ge=30, le=45)
    spo2: int | None = Field(None, ge=50, le=100)
    rr: int | None = Field(None, ge=4, le=80)
    encounter_id: int | None = None                      # add this assessment to an existing open encounter
    patient_ref: str = Field("", max_length=20)           # or start a new encounter for this (pseudonymous) patient; blank = new patient
    synthetic_ack: bool = False                          # demo mode: the caller confirms this is made-up test data
    measured_at: str = Field("", max_length=30)         # when the device/nurse took them (ISO, UTC); ignored if implausible

def vitals_of(t):
    g = lambda p: re.search(p, t, re.I)
    v, bp = {}, g(r"(?:bp|blood pressure)\D{0,5}(\d{2,3})\s*/\s*(\d{2,3})")
    if bp: v["BP"] = f"{bp[1]}/{bp[2]}"; v["_sbp"] = int(bp[1])
    for key, p in [("HR", r"(?:hr|pulse|heart rate)\D{0,5}(\d{2,3})"), ("Temp", r"temp(?:erature)?\D{0,5}(\d{2}(?:\.\d)?)"), ("SpO2", r"spo2\D{0,5}(\d{2,3})"), ("RR", r"(?:rr|resp(?:iratory)? rate)\D{0,5}(\d{2})")]:
        m = g(p)
        if m: v[key] = float(m[1])
    return v

def measured_from(req, u):
    """Staff-measured vitals from the form boxes, or None. Entered by a named person at a recorded time."""
    if (req.bp_sys is None) != (req.bp_dia is None): raise HTTPException(422, "Enter both numbers for blood pressure (top and bottom).")
    m = {}
    if req.bp_sys is not None:
        if req.bp_sys <= req.bp_dia: raise HTTPException(422, "The top blood pressure number must be higher than the bottom one.")
        m["BP"], m["_sbp"] = f"{req.bp_sys}/{req.bp_dia}", req.bp_sys
    for k, val in (("HR", req.hr), ("Temp", req.temp), ("SpO2", req.spo2), ("RR", req.rr)):
        if val is not None: m[k] = float(val)
    if not m: return None
    at = now()
    try:
        c = dt.datetime.fromisoformat(req.measured_at.replace("Z", "")) if req.measured_at else None
        if c and now() - dt.timedelta(days=7) < c <= now() + dt.timedelta(minutes=5): at = c
    except ValueError: pass
    m.update(by=u["name"], by_email=u["email"], at=at.isoformat(timespec="seconds"))
    return m

def analyse(t, age, measured=None):
    """One statement in, one evidence-backed draft out. The statement itself is never altered."""
    ev = build_evidence(t, age); items, v = ev["items"], vitals_of(t)
    covered, conflicts = {n for n in VITAL_RE if n in v}, []
    if measured:   # staff-measured values win over numbers typed inside the story; a mismatch is flagged, not hidden
        for n in VITAL_RE:
            if n in measured and n in v and v[n] != measured[n]:
                f = (lambda x: x) if n == "BP" else (lambda x: format(x, "g")); conflicts.append(f"{n} in the statement ({f(v[n])}) differs from the value measured by staff ({f(measured[n])}).")
        items = [i for i in items if not (i["field"] == "measurement" and i["value"].split()[0] in measured)]
        v.update({k: x for k, x in measured.items() if k in VITAL_RE or k == "_sbp"}); covered |= {n for n in VITAL_RE if n in measured}
        for n in VITAL_RE:
            if n in measured: items.append({"id": 0, "field": "measurement", "value": f"{n} {measured[n] if n == 'BP' else format(measured[n], 'g')}", "quote": "", "span": None, "basis": "measured", "source": "staff", "state": "supported",
                                            "note": f"Measured by {measured['by']} at {measured['at'][11:16]} UTC", "by_name": measured["by"]})
    ai = llm_json(AI_PROMPT + t); ai = ai if isinstance(ai, dict) else None
    ai_items = clean_ai(ai, t, items)
    for o in ai_items: o["id"] = len(items) + 1; items.append(o)
    src = "LLM + regex" if ai else "Rule-based extractor (" + ("no API key" if not GKEY else "Gemini call failed: " + (LLM["err"] or "unknown")) + ")"
    syms = sorted(set(ev["symptoms"]) | {o["value"].lower() for o in ai_items if o["field"] == "symptom" and o["state"] == "supported" and o["value"].lower() in SYMP and not NEG.search(t[max(0, o["span"][0] - 30):o["span"][0]])})
    d = next((i for i in items if i["field"] == "duration" and i["state"] == "supported"), None); duration = d["value"] if d else "not stated"
    cc, low = t.split(".")[0][:140], t.lower()
    flags = [f"Red flag: {k}" for k, p in RED.items() if re.search(p, low)]
    if v.get("SpO2", 100) < 92: flags.append(f"Red flag: SpO2 {int(v['SpO2'])}% (<92%)")
    ag = age if age is not None else 30   # age-specific limits: children differ from adults (verify against your paediatric triage guideline)
    sbp_lo, hr_hi, rr_hi = (70 + 2 * ag if ag < 12 else 90), (180 if ag < 5 else 150 if ag < 12 else 130), (50 if ag < 5 else 40 if ag < 12 else 30)
    if v.get("_sbp", 200) < sbp_lo: flags.append(f"Red flag: systolic BP {v['_sbp']} (<{sbp_lo} for age {ag})")
    if v.get("HR", 80) > hr_hi: flags.append(f"Red flag: HR {int(v['HR'])} (>{hr_hi} for age {ag})")
    if v.get("RR", 16) > rr_hi: flags.append(f"Red flag: RR {int(v['RR'])} (>{rr_hi} for age {ag})")
    urg = [f"Urgent: {k}" for k, p in URG.items() if re.search(p, low)]
    if v.get("Temp", 37) >= 39.5: urg.append(f"Urgent: Temp {v['Temp']}C (>=39.5)")
    if v.get("SpO2", 100) < 95 and not flags: urg.append("Urgent: SpO2 <95%")
    level = "Emergency" if flags else "Urgent" if urg or len(syms) >= 3 else "Routine"
    cluster, cicd = next(((n, i) for n, s_, i in CLUSTERS if s_ <= set(syms)), ("Other / unclustered", None))
    icd = [{"code": cicd, "label": cluster, "basis": "symptom cluster (suggestive only)"}] if cicd else []
    icd += [{"code": SYMP_ICD[x], "label": x, "basis": "symptom"} for x in syms if x in SYMP_ICD][:4]
    vit = {k: val for k, val in v.items() if not k.startswith("_")}
    mk = {k for k in (measured or {}) if k in VITAL_RE}
    fmtv = lambda k, val: f"{k} {val:g}" if isinstance(val, float) else f"{k} {val}"
    plan = {"Emergency": "Immediate clinician review. Activate emergency pathway, secure airway/IV access, continuous monitoring.",
            "Urgent": "Clinician review within 30-60 min. Repeat vitals in 15 min; start oral/IV rehydration if indicated.",
            "Routine": "Standard consultation queue. Symptomatic care, safety-net advice and follow-up in 48-72 h if not improving."}[level]
    if cluster.startswith(("Acute", "Fever + bleeding")): plan += " Isolate per IPC protocol and notify the surveillance focal person."
    soap = {"S": f"Patient's own words: \"{cc}\". Duration: {duration}. Symptoms: {', '.join(syms) or 'none extracted'}." + (f" Age {age}." if age else ""),
            "O": "; ".join(x for x in (("Measured by staff: " + ", ".join(fmtv(k, vit[k]) for k in vit if k in mk)) if mk else "", ("From the statement: " + ", ".join(fmtv(k, vit[k]) for k in vit if k not in mk)) if any(k not in mk for k in vit) else "") if x) or "No vitals recorded: obtain before triage is final.",
            "A": f"Triage: {level}. Suggestive cluster: {cluster}. Differential requires clinician confirmation.", "P": plan}
    for n, i in enumerate(items, 1): i["id"] = n   # stable ids after merging rules, AI and staff-measured items
    out = {"triage": level, "red_flags": flags + urg, "soap": soap, "icd10": icd, "vitals": vit, "cluster": cluster, "extraction_source": src, "ai_summary": str((ai or {}).get("chief_complaint", ""))[:200], "ruleset": RULESET, "ai_model": LLM.get("model") if ai else None}
    return {"out": out, "items": items, "syms": syms, "cluster": cluster, "cicd": cicd, "level": level, "flags": flags, "urg": urg,
            "missing": [m for m in ev["missing"] if m != "No vital signs recorded"] + (["No vital signs recorded"] if not covered else [f"Not measured: {n}" for n in VITAL_RE if n not in covered]) + ["(AI) " + str(x)[:160] for x in ((ai or {}).get("missing") or [])[:5]], "contra": ev["contradictions"] + conflicts + ["(AI) " + str(x)[:160] for x in ((ai or {}).get("contradictions") or [])[:5]]}

def intake_view(r):
    d = {k: r[k] for k in ("id", "ref", "ts", "ward", "age", "source", "original", "mask_count", "raw_hash", "urgency", "status", "ai_source", "reviewer", "reviewed_ts", "note", "version", "follow_up", "audit_id", "encounter_id", "synthetic")}
    for k in ("result", "evidence", "missing", "contradictions", "vitals_in"): d[k] = json.loads(r[k]) if r[k] else None
    return d

def full_view(iv):
    ev = iv["evidence"] or []
    return {**(iv["result"] or {}), "intake_id": iv["id"], "ref": iv["ref"], "status": iv["status"], "original": iv["original"], "evidence": ev, "missing": iv["missing"] or [], "contradictions": iv["contradictions"] or [], "unverified": sum(1 for i in ev if i["state"] == "unverified")}

def intake_event(c, iid, actor, action, old=None, new=None, note_ref=None, clinic=None):
    """Review history entry: immutable, hash-chained, states only. Free text lives in note_store (see save_note)."""
    ts = now().isoformat(); prev, h = _chain(c, "intake_event", "intake_id", iid, json.dumps([iid, ts, actor, action, old, new, note_ref], sort_keys=True, default=str))
    c.execute("INSERT INTO intake_event(intake_id,ts,actor,action,old_value,new_value,note,prev,hash,clinic_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (iid, ts, actor, action, json.dumps(old) if old is not None else None, json.dumps(new) if new is not None else None, note_ref, prev, h, clinic))

def finalize_intake(iid, ref, ward, actor, r, clinic=DEFAULT_CLINIC, eid=None):
    base, items = r["out"], r["items"]
    c = db(); c.execute("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs) VALUES(?,?,?,?,?,?)", (now().isoformat(), ward, r["cluster"], r["cicd"] or "", ",".join(r["syms"]), "")); c.commit(); c.close()
    aid = log("triage", f"intake {ref}", {"extraction": base["extraction_source"], "symptoms": r["syms"], "vitals": base["vitals"], "result_sha": hashlib.sha256(json.dumps(base, sort_keys=True, default=str).encode()).hexdigest()},
              {"level": r["level"], "flags": r["flags"] + r["urg"]}, actor=actor)   # the immutable audit trail holds a reference and a hash, never the statement or the SOAP text
    head = {**base, "audit_id": aid, "intake_id": iid, "ref": ref, "status": "awaiting_review"}
    c = db(); c.execute("UPDATE intake SET urgency=?, status='awaiting_review', ai_source=?, result=?, evidence=?, missing=?, contradictions=?, audit_id=? WHERE id=?",
                        (r["level"], base["extraction_source"], json.dumps(head), json.dumps(items), json.dumps(r["missing"]), json.dumps(r["contra"]), aid, iid))
    intake_event(c, iid, actor, "submitted", None, {"urgency": r["level"], "unverified": sum(1 for i in items if i["state"] == "unverified")}, None, clinic)
    encref = None
    if eid:
        c.execute("UPDATE encounter SET urgency=?, review_status='awaiting_review', version=version+1 WHERE id=? AND clinic_id=?", (r["level"], eid, clinic)); enc_event(c, eid, clinic, actor, "triage_result", {"intake_ref": ref, "urgency": r["level"]})
        encref = c.execute("SELECT ref FROM encounter WHERE id=?", (eid,)).fetchone()["ref"]
    c.commit(); row = c.execute("SELECT * FROM intake WHERE id=?", (iid,)).fetchone(); c.close()
    return {**full_view(intake_view(row)), "encounter_id": eid, "encounter_ref": encref}

@app.post("/analyze-intake")
def analyze_intake(req: Intake, bg: BackgroundTasks, u=Depends(user)):
    need(u, "triage"); data_guard(req.synthetic_ack)   # real data is refused unless every release gate is met; demo data must be confirmed as synthetic
    raw = req.text.strip()
    if len(raw) < 10: raise HTTPException(422, "Enter at least a short symptom description.")
    measured = measured_from(req, u); vin = json.dumps(measured) if measured else None
    clinic, t, c = cid(u), redact(raw), db(); synthetic = 0 if DATA_MODE == "real" else 1; ward = req.ward.strip() or "Unspecified"
    if req.token:
        old = c.execute("SELECT * FROM intake WHERE token=? AND actor=? AND clinic_id=?", (req.token, u["email"], clinic)).fetchone()
        if old and old["result"]: c.close(); return full_view(intake_view(old))   # duplicate submission: return the first result
    if req.encounter_id:
        enc = c.execute("SELECT id,status FROM encounter WHERE id=? AND clinic_id=?", (req.encounter_id, clinic)).fetchone()
        if not enc or enc["status"] != "open": c.close(); raise HTTPException(404, "Encounter not found or already closed.")
        eid = enc["id"]
    else:
        if req.patient_ref:
            p = c.execute("SELECT id FROM patient_ref WHERE ref=? AND clinic_id=?", (req.patient_ref.strip().upper(), clinic)).fetchone()
            if not p: c.close(); raise HTTPException(404, "Patient reference not found.")
            pid = p["id"]
        else: pid, _ = new_patient(c, clinic, u["email"], None, synthetic)
        eid, _ = new_encounter(c, clinic, pid, u["email"], t, None, "processing", synthetic)
    pat = r"\[(?:phone|email|id)\]"; masked = max(len(re.findall(pat, t)) - len(re.findall(pat, raw)), 0); ref = "MF-" + secrets.token_hex(3).upper()
    iid = c.execute("INSERT INTO intake(ref,token,ts,actor,ward,age,source,original,mask_count,raw_hash,vitals_in,status,version,clinic_id,encounter_id,synthetic) VALUES(?,?,?,?,?,?,?,?,?,?,?,'processing',1,?,?,?) RETURNING id",
                    (ref, req.token or None, now().isoformat(), u["email"], ward, req.age, "voice" if req.source == "voice" else "typed", t, masked, hashlib.sha256(raw.encode()).hexdigest(), vin, clinic, eid, synthetic)).fetchone()["id"]
    enc_event(c, eid, clinic, u["email"], "intake_submitted", {"intake_ref": ref}); c.commit(); c.close()   # the statement is saved BEFORE any analysis can fail
    try: r = analyse(t, req.age, measured)
    except Exception as e:
        print("analysis failed:", type(e).__name__)
        c = db(); c.execute("UPDATE intake SET status='extraction_failed' WHERE id=?", (iid,)); c.execute("UPDATE encounter SET review_status='extraction_failed' WHERE id=?", (eid,)); c.commit(); c.close()
        raise HTTPException(500, f"Your statement was saved as {ref}, but the analysis failed. Open it in the Review queue to re-run it.")
    out = finalize_intake(iid, ref, ward, u["email"], r, clinic, eid)
    check_alerts() if os.getenv("VERCEL") else bg.add_task(check_alerts)   # serverless may freeze after the response, so run inline there
    return out

@app.post("/intake/{iid}/reanalyze")
def intake_reanalyze(iid: int, u=Depends(user)):
    need(u, "triage"); c = db(); r = c.execute("SELECT * FROM intake WHERE id=? AND clinic_id=?", (iid, cid(u))).fetchone(); c.close()
    if not r or r["status"] != "extraction_failed": raise HTTPException(404, "Nothing to re-analyse.")
    return finalize_intake(iid, r["ref"], r["ward"], u["email"], analyse(r["original"], r["age"], json.loads(r["vitals_in"]) if r["vitals_in"] else None), cid(u), r["encounter_id"])

@app.get("/intake")
def intake_list(status: str = "open", limit: int = 30, offset: int = 0, u=Depends(user)):
    need(u, "triage"); limit, offset = max(1, min(limit, 100)), max(0, offset)
    where = "AND i.status IN ('awaiting_review','in_progress','awaiting_clarification','reassessment','extraction_failed')" if status == "open" else "AND i.status='completed'" if status == "completed" else ""
    c = db(); rows = [dict(r) for r in c.execute(f"SELECT i.id,i.ref,i.ts,i.urgency,i.status,i.ward,i.age,i.source,i.synthetic,substr(i.original,1,90) AS headline,i.evidence,(SELECT e.ref FROM encounter e WHERE e.id=i.encounter_id) AS encounter_ref FROM intake i WHERE i.clinic_id=? {where} ORDER BY CASE i.urgency WHEN 'Emergency' THEN 0 WHEN 'Urgent' THEN 1 ELSE 2 END, i.ts {'ASC' if status == 'open' else 'DESC'} LIMIT ? OFFSET ?", (cid(u), limit, offset))]; c.close()
    for r in rows:
        ev = json.loads(r.pop("evidence") or "[]"); mins = (now() - dt.datetime.fromisoformat(r["ts"])).total_seconds() / 60; sla = sla_minutes(r["urgency"])
        r["unverified"] = sum(1 for i in ev if i["state"] == "unverified"); r["overdue"] = bool(sla) and r["status"] in ("awaiting_review", "in_progress", "reassessment") and mins > sla
    return rows

@app.get("/intake/{iid}")
def intake_get(iid: int, u=Depends(user)):
    need(u, "triage"); clinic = cid(u); c = db(); r = c.execute("SELECT * FROM intake WHERE id=? AND clinic_id=?", (iid, clinic)).fetchone()
    if not r: c.close(); raise HTTPException(404, "Record not found")
    evts = [dict(x) for x in c.execute("SELECT ts,actor,action,old_value,new_value,note,prev,hash FROM intake_event WHERE intake_id=? ORDER BY id", (iid,))]; resolve_notes(c, clinic, evts, "note"); c.close()
    log("access", f"viewed intake {r['ref']}", {}, {}, "Done", None, actor=u["email"])   # reading a patient record is itself audited
    return {**intake_view(r), "events": [{k: e[k] for k in ("ts", "actor", "action", "note_text")} for e in evts], "history_intact": events_intact(evts, iid, enc=False)}

class ReviewIn(BaseModel):
    action: str = Field(max_length=20)   # open | confirm | reject | correct | clarify | note | approve | reopen | followup_done
    version: int
    item_id: int | None = None
    value: str = Field("", max_length=160)
    note: str = Field("", max_length=500)
    follow_up_hours: int | None = Field(None, ge=1, le=720)

# ---- review start
@app.post("/intake/{iid}/review")
def intake_review(iid: int, b: ReviewIn, u=Depends(user)):
    """Clinician review. The AI never approves: deciding on evidence needs a signing role. Every change is kept as a chained history entry (states only; free text goes to note_store)."""
    need(u, "triage"); act, clinic = b.action, cid(u)
    if act not in ("open", "confirm", "reject", "correct", "clarify", "note", "approve", "reopen", "followup_done"): raise HTTPException(422, "Unknown action.")
    if act in ("confirm", "reject", "correct", "approve", "reopen"): need(u, "sign_triage")
    c = db(); r = c.execute("SELECT * FROM intake WHERE id=? AND clinic_id=?", (iid, clinic)).fetchone()
    def fail(code, msg): c.close(); raise HTTPException(code, msg)
    if not r: fail(404, "Record not found")
    if r["version"] != b.version: fail(409, "This record changed while you were reading it. It has been reloaded.")
    ev, status, note, fu = json.loads(r["evidence"] or "[]"), r["status"], b.note.strip(), r["follow_up"]
    item = next((i for i in ev if i["id"] == b.item_id), None); old = new = None
    if status == "extraction_failed" and act != "note": fail(422, "Re-run the analysis first.")
    if status == "completed" and act not in ("reopen", "note", "followup_done"): fail(422, "Already approved. Reopen it for reassessment to change it.")
    if status != "completed" and act in ("reopen", "followup_done"): fail(422, "That only applies to an approved case.")
    if act in ("confirm", "reject", "correct") and not item: fail(422, "Pick an item.")
    if act in ("correct", "clarify", "reopen", "note") and not note: fail(422, "A note or reason is required.")
    if act == "open":
        if status not in ("awaiting_review", "awaiting_clarification", "reassessment"): c.close(); return {"ok": True, "status": status}
        status = "in_progress"
    elif act in ("confirm", "reject"):
        old, new = {"state": item["state"]}, {"state": "confirmed" if act == "confirm" else "rejected"}; item.update(state=new["state"], by=u["email"])
    elif act == "correct":
        if not b.value.strip(): fail(422, "Enter the corrected value.")
        old, new = {"state": item["state"]}, {"state": "corrected"}; item.update(original_value=item["value"], value=b.value.strip(), state="corrected", by=u["email"])
    elif act == "clarify": status = "awaiting_clarification"
    elif act == "approve":
        un = [i for i in ev if i["state"] == "unverified"]
        if un: fail(422, f"{len(un)} unverified item(s) need a decision (confirm, correct or reject) first.")
        status = "completed"; hrs = b.follow_up_hours or {"Urgent": 24, "Routine": 72}.get(r["urgency"]); fu = (now() + dt.timedelta(hours=hrs)).isoformat() if hrs else None
    elif act == "reopen": status, fu = "reassessment", None
    elif act == "followup_done": fu = None
    decided = act in ("confirm", "reject", "correct", "approve", "reopen")
    cur = c.execute("UPDATE intake SET evidence=?, status=?, version=version+1, reviewer=?, reviewed_ts=?, note=?, follow_up=? WHERE id=? AND version=? AND clinic_id=?",
                    (json.dumps(ev), status, u["email"] if decided else r["reviewer"], now().isoformat() if decided else r["reviewed_ts"], note or r["note"], fu, iid, b.version, clinic))
    if cur.rowcount != 1: fail(409, "This record changed while you were reading it.")
    nref = save_note(c, clinic, "intake", iid, u["email"], note)
    intake_event(c, iid, u["email"], act, old if old is not None else {"status": r["status"]}, new if new is not None else {"status": status}, nref, clinic)
    if r["encounter_id"]:   # the encounter follows the review
        sets, vals = ["review_status=?", "version=version+1"], [status]
        if act == "approve" and fu: sets += ["follow_up_status='scheduled'", "follow_up_due=?"]; vals.append(fu)
        if act == "followup_done": sets += ["follow_up_status='done'", "follow_up_due=NULL"]
        if act == "reopen": sets += ["follow_up_status='none'", "follow_up_due=NULL"]
        c.execute("UPDATE encounter SET " + ", ".join(sets) + " WHERE id=? AND clinic_id=?", (*vals, r["encounter_id"], clinic)); enc_event(c, r["encounter_id"], clinic, u["email"], "review_" + act, {"status": status})
    c.commit(); c.close()
    if act in ("approve", "reopen"): log("sign-off", f"Clinician: {u['name']} (licence {u.get('licence', 'n/a')})", {}, {}, "Approved" if act == "approve" else "Reopened", r["audit_id"], actor=u["email"])
    log("intake", f"{r['ref']}: {act}", {}, {"action": act}, "Done", None, actor=u["email"])   # no patient text in the audit trail
    return {"ok": True, "status": status}
# ---- review end

# ---------------------------------------------------------------- Module 2: pharmacy auditor
class Rx(BaseModel):
    prescription: str = Field(max_length=4000)
    age: int = Field(ge=0, le=120)
    weight_kg: float | None = Field(None, gt=0, le=300)
    allergies: str = Field("", max_length=300)
    current_meds: str = Field("", max_length=300)
    ward: str = Field("Unspecified", max_length=60)

def find_drug(low):
    return next((d for d in ORDER if d["name"].replace("-", " ") in low or d["name"] in low or any(x in low for x in d["alias"])), None)

def find_all(text):
    low, out = text.lower(), []
    while (d := find_drug(low)):
        out.append(d)
        for t in [d["name"], d["name"].replace("-", " ")] + d["alias"]: low = low.replace(t, " ")
    return out

def parse_rx(text):
    items = []
    for line in filter(str.strip, re.split(r"[\n;]+", text)):
        low, d = line.lower(), find_drug(line.lower())
        mg, du = re.search(r"(\d+(?:\.\d+)?)\s*(mg|mcg|g|iu|units?)\b", low), re.search(r"(\d+)\s*(day|week)", low)
        f = next((n for p, n in FREQ if re.search(p, low)), None)
        qm = re.search(r"\b(\d+(?:\.\d+)?|half|one|two|three|four)\s*(?:x\s*)?(?:tab|cap|pill)", low)   # "2 tablets" means 2 x the strength per dose
        qty = (float(qm[1]) if qm[1][0].isdigit() else {"half": .5, "one": 1, "two": 2, "three": 3, "four": 4}[qm[1]]) if qm else 1
        ev = re.search(r"every\s*(\d+)\s*h", low)
        if ev: f = round(24 / int(ev[1]))
        items.append({"raw": line.strip(), "drug": d["name"] if d else None, "strength_mg": (float(mg[1]) * {"g": 1000, "mcg": 0.001}.get(mg[2], 1) * qty) if mg else None, "qty": qty, "prn": bool(re.search(r"\b(prn|as needed|when required|sos)\b", low)),
                      "freq_per_day": f, "duration_days": int(du[1]) * (7 if du[2] == "week" else 1) if du else None})
    return items

@app.post("/audit-prescription")
def audit_prescription(req: Rx, u=Depends(user)): return _audit(req, u["email"], True)

def _audit(req: Rx, actor, store, use_llm=True):
    req.prescription = redact(req.prescription)
    llm = use_llm and llm_json('Parse this prescription into JSON {"items":[{"raw":str,"drug":str,"strength_mg":number,"freq_per_day":int,"duration_days":int}]}. Parse only; never infer doses.\n' + req.prescription)
    items = parse_rx(req.prescription)
    if llm and isinstance(llm.get("items"), list) and len(llm["items"]) == len(items):
        for a, b in zip(items, llm["items"]):
            for k in ("strength_mg", "freq_per_day", "duration_days"): a[k] = a[k] or b.get(k)
    cur = find_all(req.current_meds)
    rx = [FORM[i["drug"]] for i in items if i["drug"]]
    allm, F = rx + [d for d in cur if d not in rx], []
    add = lambda sev, cat, msg: F.append({"severity": sev, "category": cat, "message": msg})
    for i in items:
        d = FORM.get(i["drug"] or "")
        if not d: add("Amber", "Formulary", f"'{i['raw']}' not recognised in formulary: manual verification required."); continue
        if d["note"]: add("Amber", "Note", f"{d['name'].title()}: {d['note']}.")
        if i.get("prn"): add("Amber", "PRN", f"{d['name'].title()}: 'as needed' use. Confirm the maximum number of doses per day.")
        if d["name"] == "artemether-lumefantrine":   # WHO weight bands, in 20/120 mg tablets per dose; 80/480 (DS) tablets count as 4
            tabs, w, raw = (i.get("qty") or 1) * (4 if re.search(r"80\s*/\s*480|\b80\s*mg", i["raw"].lower()) else 1), req.weight_kg, i["raw"]
            if not w: add("Amber", "Weight band", "Artemether-lumefantrine is dosed by weight: enter the patient's weight to verify the number of tablets.")
            elif w < 5: add("Red", "Weight band", "Under 5 kg: outside the standard regimen. Specialist advice needed.")
            else:
                want = 1 if w < 15 else 2 if w < 25 else 3 if w < 35 else 4
                if tabs != want: add("Red" if tabs > want or abs(tabs - want) >= 2 else "Amber", "Weight band", f"{tabs:g} tablets (20/120 equivalent) per dose, but the WHO band for {w:g} kg is {want}. Check the dose.")
            if i.get("freq_per_day") not in (None, 2) or i.get("duration_days") not in (None, 3): add("Amber", "Regimen", "Standard artemether-lumefantrine course is twice daily for 3 days (6 doses). Check the schedule.")
        if d["name"] in WB:   # once-daily x 3-day ACTs, dosed by weight band
            bands, maxw = WB[d["name"]]; w = req.weight_kg
            pr = re.findall(r"(\d+(?:\.\d+)?)\s*/\s*(\d+(?:\.\d+)?)", i["raw"]); got = min(float(pr[0][0]), float(pr[0][1])) * (i.get("qty") or 1) if pr else None
            if not w: add("Amber", "Weight band", f"{d['name'].title()} is dosed by weight: enter the patient's weight.")
            elif w < bands[0][0] or w > maxw: add("Red", "Weight band", f"{w:g} kg is outside the licensed weight range for this product. Specialist advice needed.")
            elif got is None: add("Amber", "Weight band", "State the tablet strength (e.g. 100/270) so the dose can be checked against the weight band.")
            else:
                want = [a for m, a in bands if w >= m][-1]
                if abs(got - want) > 0.01: add("Red" if got > want else "Amber", "Weight band", f"{got:g} mg of the artemisinin component per dose, but the band for {w:g} kg is {want:g} mg. Check the dose.")
            if i.get("freq_per_day") not in (None, 1) or i.get("duration_days") not in (None, 3): add("Amber", "Regimen", "Standard course is once daily for 3 days. Check the schedule.")
        if d["name"] == "artesunate" and req.weight_kg and i.get("strength_mg"):   # injectable: 2.4 mg/kg per dose (3 mg/kg under 20 kg)
            per, want = i["strength_mg"], (3 if req.weight_kg < 20 else 2.4) * req.weight_kg
            if per > want * 1.25: add("Red", "Weight band", f"Artesunate {per:g} mg per dose is above the usual {want:.0f} mg for {req.weight_kg:g} kg.")
            elif per < want * 0.75: add("Amber", "Weight band", f"Artesunate {per:g} mg per dose is below the usual {want:.0f} mg for {req.weight_kg:g} kg.")
        if d["name"] == "rifampicin-isoniazid-pyrazinamide-ethambutol":   # WHO adult 150/75/400/275 FDC: tablets per day by weight
            w, tabs = req.weight_kg, (i.get("qty") or 1) * (i.get("freq_per_day") or 1)
            if not w: add("Amber", "Weight band", "TB fixed-dose tablets are dosed by weight: enter the patient's weight.")
            elif w < 30: add("Amber", "Weight band", "Under 30 kg: use paediatric TB dosing from the national guideline.")
            else:
                want = 2 if w < 38 else 3 if w < 55 else 4 if w < 71 else 5
                if tabs != want: add("Red" if tabs > want else "Amber", "Weight band", f"{tabs:g} tablets per day, but the WHO adult band for {w:g} kg is {want}. Check the dose.")
            if i.get("duration_days") and not 50 <= i["duration_days"] <= 64: add("Amber", "Regimen", "The intensive phase is usually 2 months (about 56 days). Check the duration.")
        if not i["strength_mg"] or not i["freq_per_day"]: add("Amber", "Completeness", f"{d['name'].title()}: strength or frequency missing; cannot verify daily dose."); continue
        daily = i["strength_mg"] * i["freq_per_day"]; i["daily_mg"] = daily
        if d["name"] in TBW or d["name"] == "gentamicin":   # single TB drugs and gentamicin: mg/kg/day
            lo, hi = TBW.get(d["name"], (4, 7)); w = req.weight_kg
            if req.age < 12: add("Amber", "Weight band", f"{d['name'].title()}: paediatric dosing differs. Use the national guideline.")
            elif not w: add("Amber", "Weight band", f"{d['name'].title()} is dosed by weight: enter the patient's weight.")
            elif daily > hi * w * 1.15: add("Red", "Weight band", f"{d['name'].title()} {daily:g} mg/day is above the usual {hi} mg/kg/day for {w:g} kg.")
            elif daily < lo * w * 0.85: add("Amber", "Weight band", f"{d['name'].title()} {daily:g} mg/day is below the usual {lo} mg/kg/day for {w:g} kg.")
        if req.age < 12 and d["ped"] and req.weight_kg:
            lim = d["ped"] * req.weight_kg
            if daily > lim: add("Red", "Dose", f"{d['name'].title()} {daily:g} mg/day exceeds paediatric max {lim:g} mg/day ({d['ped']} mg/kg x {req.weight_kg:g} kg).")
        elif req.age < 12 and d["adult"]: add("Amber", "Dose", f"{d['name'].title()}: paediatric weight-based limit unavailable (weight or rule missing); verify manually.")
        elif d["adult"] and daily > d["adult"]: add("Red", "Dose", f"{d['name'].title()} {daily:g} mg/day exceeds adult max {d['adult']:g} mg/day.")
        if req.age >= 65 and d["cls"] == "NSAID": add("Amber", "Geriatric", f"{d['name'].title()}: NSAID in age >=65; GI/renal risk (Beers).")
    al = req.allergies.lower()
    for key, cls in ALLERGY.items():
        if key in al:
            for d in allm:
                if d["cls"] == cls: add("Red", "Allergy", f"{d['name'].title()} ({cls}) conflicts with documented '{key}' allergy.")
    for d in allm:
        if d["name"] in al and not any(f["category"] == "Allergy" and d["name"].title() in f["message"] for f in F): add("Red", "Allergy", f"{d['name'].title()} matches documented allergy.")
    if "penicillin" in al:
        for d in allm:
            if d["cls"] == "Cephalosporin": add("Amber", "Allergy", f"{d['name'].title()}: cephalosporin with penicillin allergy (cross-reactivity possible).")
    for x, y in [(p, q) for p, q in LASA] + [(q, p) for p, q in LASA]:
        if any(d["name"] == x for d in rx): add("Info", "Look-alike", f"{x.title()} sounds like {y.title()}: confirm the intended drug.")
    for n, d in enumerate(allm):
        for e in allm[n + 1:]:
            if d["name"] == e["name"]: add("Red", "Duplicate", f"{d['name'].title()} appears more than once.")
            elif d["cls"] == e["cls"]: add("Amber", "Duplicate class", f"{d['name'].title()} + {e['name'].title()}: same class ({d['cls']}).")
            kd, ke = (d["name"], d["cls"]), (e["name"], e["cls"])
            for a, b, sev, msg in INTER:
                if (a in kd and b in ke) or (b in kd and a in ke):
                    add(sev, "Interaction", f"{d['name'].title()} + {e['name'].title()}: {msg}.")
    if store:   # tell the pharmacist when a tracked drug has no usable stock
        try:
            c = db(); td = now().date().isoformat()
            for d in rx:
                rows = c.execute("SELECT qty,expiry FROM stock WHERE drug=? AND removed=0", (d["name"],)).fetchall()
                if rows and not any(r["qty"] > 0 and r["expiry"] >= td for r in rows): add("Info", "Stock", f"{d['name'].title()}: no unexpired stock on hand.")
            c.close()
        except Exception: pass
    reds, ambers = sum(f["severity"] == "Red" for f in F), sum(f["severity"] == "Amber" for f in F)
    risk = "Red" if reds else "Amber" if ambers else "Green"
    score = min(100, reds * 40 + ambers * 12)
    slots = {1: ["Morning"], 2: ["Morning", "Night"], 3: ["Morning", "Afternoon", "Night"], 4: ["Morning", "Afternoon", "Evening", "Night"]}
    msg = ["*Your Medication Plan* \U0001F48A", ""]
    for s in ("Morning", "Afternoon", "Evening", "Night"):
        lines = [f"- {i['drug'].title()} {i['strength_mg']:g} mg" + (f" ({i['qty']:g} tablets)" if i.get("qty", 1) != 1 else "") + (f" (for {i['duration_days']} days)" if i["duration_days"] else "") for i in items if i["drug"] and i["freq_per_day"] and s in slots.get(i["freq_per_day"], [])]
        if lines: msg += [ICON[s] + " *" + s + "*"] + lines + [""]
    msg += ["Take with water; finish the full course unless your pharmacist says otherwise.", "Stop and call us if you get rash, swelling, or trouble breathing.", "_Reviewed by your pharmacist. Questions? Reply here._"]
    out = {"risk": risk, "score": score, "findings": F, "parsed": items, "ruleset": RULESET, "counselling": [{"name": FORM[i["drug"]]["name"].replace("-", " ").title(), "use": use_for(FORM[i["drug"]]["cls"]), "tips": tips_for(FORM[i["drug"]]["cls"])} for i in items if i["drug"]], "whatsapp": "\n".join(msg), "clearance": {"Green": "Cleared for dispensing", "Amber": "Pharmacist review required", "Red": "HOLD: do not dispense until prescriber contacted"}[risk]}
    if not store: return out
    c = db(); c.execute("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs) VALUES(?,?,?,?,?,?)", (now().isoformat(), req.ward, "Rx only", "", "", ",".join(sorted({d['cls'] for d in rx})))); c.commit(); c.close()
    out["audit_id"] = log("prescription", req.prescription, {"parsed": items, "llm_used": bool(llm), "result": dict(out)}, {"risk": risk, "findings": F}, actor=actor)
    return out

# ---------------------------------------------------------------- Module 2b: prescription scanner (vision transcription only)
class Scan(BaseModel):
    data: str          # base64 file contents
    mime: str
    name: str = "upload"

@app.post("/scan-prescription")
def scan_prescription(req: Scan, u=Depends(user)): return _scan(req, u["email"], True)

def _scan(req: Scan, actor, store):
    if not GKEY: raise HTTPException(503, "Scanning needs GEMINI_API_KEY to be set on the server.")
    if req.mime not in ("image/jpeg", "image/png", "image/webp", "application/pdf"): raise HTTPException(415, "Upload a JPG, PNG, WebP or PDF.")
    if len(req.data) > 10_000_000: raise HTTPException(413, "File too large (max about 7 MB).")
    prompt = ('Transcribe the medication prescription in this file. Return JSON {"prescription_text":str,"age":number|null,"weight_kg":number|null,"allergies":str|null}. '
              'prescription_text: one medication per line, copied EXACTLY as written (drug, strength, frequency, duration). Do not correct, complete or infer anything. '
              'Mark any word you cannot read as [illegible]. If there is no prescription, return an empty prescription_text.')
    out = llm_json(prompt, [{"inline_data": {"mime_type": req.mime, "data": req.data}}], timeout=45)
    if not isinstance(out, dict): raise HTTPException(502, "Could not read the file (" + (LLM["err"] or "no response") + "). Try again in a minute or use a clearer photo.")
    text = (out.get("prescription_text") or "").strip()
    if not text: raise HTTPException(422, "No prescription text found in this file.")
    aid = store and log("scan", f"{req.name[:80]} ({req.mime}, {len(req.data) * 3 // 4096} KB; file not stored)", {"model": GMODEL}, {"chars": len(text), "illegible": text.count("[illegible]")}, actor=actor)
    return {"prescription_text": text, "age": out.get("age"), "weight_kg": out.get("weight_kg"), "allergies": out.get("allergies"), "illegible": text.count("[illegible]"), "audit_id": aid}

# ---------------------------------------------------------------- Module 3: surveillance
@app.get("/surveillance-stats")
def surveillance_stats(u=Depends(user)): return _stats()

def _stats(real_only=False):
    c = db(); rows = c.execute("SELECT * FROM surv").fetchall(); c.close()
    if real_only: rows = [r for r in rows if not r["demo"]]   # scheduled scans and notifications use real data only
    today, days = now(), [(now() - dt.timedelta(days=i)).date() for i in range(13, -1, -1)]
    age = lambda r: (today - dt.datetime.fromisoformat(r["ts"])).days
    trend, alerts, cl = {}, [], {r["cluster"] for r in rows if r["cluster"] != "Rx only"}
    for name in cl:
        mine = [r for r in rows if r["cluster"] == name]
        trend[name] = [sum(dt.datetime.fromisoformat(r["ts"]).date() == d for r in mine) for d in days]
        rec, base = sum(age(r) < 7 for r in mine), sum(7 <= age(r) < 28 for r in mine) / 3
        if rec >= max(float(setting("alert_min_cases") or 5), float(setting("alert_ratio") or 2) * base + 1):
            ward = Counter(r["ward"] for r in mine if age(r) < 7).most_common(1)[0][0]
            alerts.append({"cluster": name, "recent_7d": rec, "baseline_7d": round(base, 1), "ratio": round(rec / max(base, .5), 1), "hotspot_ward": ward,
                           "severity": "Critical" if "VHF" in name or "cholera" in name else "Elevated"})
    drugs = Counter(x for r in rows if r["drugs"] for x in r["drugs"].split(","))
    return {"last_scan": last_scan(), "demo_rows": sum(1 for r in rows if r["demo"]), "total_encounters": len(rows), "alerts": sorted(alerts, key=lambda a: -a["ratio"]), "days": [d.strftime("%d %b") for d in days], "trend": trend,
            "icd_top": Counter(r["icd"] for r in rows if r["icd"]).most_common(6), "wards": Counter(r["ward"] for r in rows if age(r) < 7).most_common(5), "drug_classes": drugs.most_common(6)}

# ---------------------------------------------------------------- audit log + sign-off
class Sign(BaseModel):
    decision: str = "Approved"

@app.post("/audit-log/{rid}/sign")
def sign(rid: int, s: Sign, u=Depends(user)):
    c = db(); r = c.execute("SELECT kind FROM audit WHERE id=? AND " + scope(), (rid, cid(u), cid(u))).fetchone(); c.close()
    if not r or r["kind"] not in ("triage", "prescription"): raise HTTPException(404, "Record not found")
    need(u, "sign_triage" if r["kind"] == "triage" else "sign_rx")
    if r["kind"] == "triage":
        c = db(); it = c.execute("SELECT status FROM intake WHERE audit_id=?", (rid,)).fetchone(); c.close()
        if it and it["status"] != "completed": raise HTTPException(422, "Review this case in the Review queue (evidence check) before signing off.")
    if s.decision not in ("Approved", "Rejected"): raise HTTPException(422, "Decision must be Approved or Rejected")
    c = db(); rec = c.execute("SELECT actor,rules FROM audit WHERE id=?", (rid,)).fetchone(); v = sign_state(c).get(rid); prior = [x["actor"] for x in c.execute("SELECT actor FROM audit WHERE kind='sign-off' AND ref=?", (rid,))]; c.close()
    if u["email"] in prior: raise HTTPException(422, "You already signed this record.")
    if v and v["state"] in ("done", "rejected"): raise HTTPException(422, "This record is already finalised.")
    red = r["kind"] == "prescription" and json.loads(rec["rules"] or "{}").get("risk") == "Red" and setting("two_person") != "0"
    if red and s.decision == "Approved" and rec["actor"] == u["email"]: raise HTTPException(403, "Two-person rule: the person who ran this check cannot approve it.")
    return {"id": log("sign-off", f"Clinician: {u['name']} (licence {u.get('licence', 'n/a')})", {}, {}, s.decision, rid, actor=u["email"])}

@app.get("/audit-log")
def audit_log(u=Depends(user)):
    clinic = cid(u); c = db()
    rows = [dict(r) for r in c.execute(f"SELECT * FROM audit WHERE {scope()} ORDER BY id DESC LIMIT 100", (clinic, clinic))]
    chain = [dict(r) for r in c.execute("SELECT prev, hash FROM audit ORDER BY id DESC LIMIT 101")]; st = sign_state(c); c.close()
    prev, ok = None, True
    for r in reversed(chain):   # the hash chain is global (tamper evidence); the rows shown are this clinic's only
        if prev and r["prev"] != prev: ok = False
        prev = r["hash"]
    for r in rows:
        v = st.get(r["id"])
        if r["kind"] in ("triage", "prescription") and v:
            r["status"] = f"Rejected ({v['rejecter']})" if v["state"] == "rejected" else f"Approved ({', '.join(v['approvers'])})" if v["state"] == "done" else f"Awaiting 2nd approval ({', '.join(v['approvers'])} signed)"
    for r in rows:   # minimum necessary: the stored AI result never leaves the server; legacy rows that kept the statement are hidden from roles without triage access
        r.pop("ai", None)
        if r["kind"] == "triage" and not str(r["input"]).startswith("intake ") and u["role"] not in CAN["triage"]: r["input"] = "[restricted]"
    return {"chain_intact": ok, "rows": rows}

# ---------------------------------------------------------------- Family & Classroom mode (no login, nothing stored, no dose advice)
USE = [(("Analgesic",), "Eases pain and brings down fever."), (("NSAID",), "Eases pain, fever and swelling. Best taken after food."), (("Opioid",), "Strong pain relief. Causes sleepiness. Keep away from children."),
 (("Penicillin", "Cephalosporin", "Macrolide", "Fluoroquinolone", "Tetracycline", "Nitroimidazole", "Sulfonamide", "Nitrofuran", "Lincosamide", "Aminoglycoside"), "An antibiotic for bacterial infection. Finish the course unless the pharmacist says otherwise."),
 (("Antimalarial",), "Treats malaria. Take the full course."), (("Azole",), "Treats fungal infection."), (("Anthelmintic",), "Treats worms."),
 (("Calcium", "ACE", "ARB", "Beta-blocker", "Thiazide", "Central", "Vasodilator"), "Lowers blood pressure. Usually taken every day for a long time."), (("Loop", "K-sparing"), "Removes extra water from the body. You may pass more urine."),
 (("Nitrate", "Cardiac"), "Heart medicine. Needs careful checking."), (("Statin",), "Lowers cholesterol."), (("Antiplatelet", "Anticoagulant"), "Blood thinner. Many medicines react with it."),
 (("Biguanide", "Sulfonylurea", "Thiazolidinedione", "DPP", "Insulin"), "Controls blood sugar in diabetes."), (("PPI", "H2"), "Reduces stomach acid."), (("Antiemetic", "5-HT3"), "Stops nausea and vomiting."),
 (("Antidiarrhoeal", "Antispasmodic"), "Eases diarrhoea or stomach cramps."), (("Beta-2", "Leukotriene"), "Helps breathing in asthma."), (("Antihistamine",), "Relieves allergy symptoms. Some cause sleepiness."),
 (("Corticosteroid",), "Reduces inflammation. Do not stop suddenly unless told."), (("Anticonvulsant",), "Prevents seizures. Never skip doses."), (("Benzodiazepine", "TCA", "SSRI", "Gabapentinoid"), "Affects the nerves or mood. Can cause sleepiness."),
 (("Antiretroviral",), "HIV treatment. Must be taken every day without missing."), (("Antitubercular",), "TB treatment. A long course: never stop early."), (("Xanthine", "PDE5"), "Prescribed for a specific condition. Ask the pharmacist.")]
def use_for(cls): return next((t for keys, t in USE if cls.startswith(keys)), "Ask the pharmacist what this is for.")

TIPS = [(("Penicillin", "Cephalosporin", "Macrolide", "Fluoroquinolone", "Tetracycline", "Nitroimidazole", "Sulfonamide", "Nitrofuran", "Lincosamide"), "Finish the full course. Stop and get help for a rash, swelling of the face or trouble breathing."),
 (("NSAID",), "Take with food. Stop and report black stools or stomach pain. Avoid in pregnancy, ulcers or kidney disease unless the doctor says so."), (("Analgesic",), "Do not take other medicines that contain paracetamol on the same day."),
 (("Antimalarial",), "Take with a fatty meal or milk. Repeat the dose if vomited within 30 minutes. Finish every dose."), (("Antitubercular",), "Take every day, ideally on an empty stomach. Never stop early. Report yellow eyes, dark urine or vomiting."),
 (("Antiretroviral",), "Take every day at the same time and never run out. Report a rash or yellow eyes."), (("ACE",), "Report a dry cough that will not go away, or swelling of the lips or face."),
 (("Sulfonylurea", "Insulin"), "Eat regularly. Learn the signs of low blood sugar: sweating, shaking, confusion. Carry sugar."), (("Anticoagulant", "Antiplatelet"), "Report any bleeding or black stools. Do not start any other medicine without asking."),
 (("Opioid", "Benzodiazepine", "Antihistamine"), "May cause drowsiness. Do not drive or use machines."), (("Statin",), "Report unexplained muscle pain or weakness."), (("Biguanide",), "Take with meals."),
 (("PPI",), "Take before the first meal of the day."), (("Corticosteroid",), "Take with food. Do not stop suddenly unless told.")]
def tips_for(cls): return next((t for keys, t in TIPS if cls.startswith(keys)), "Ask the pharmacist if you are unsure how to take it.")

class FamilyReq(BaseModel):
    medicines: str
    age_group: str = "adult"      # "child" (under 12) or "adult"
    allergies: str = ""
    other_meds: str = ""
    lang: str = "en"              # en | pcm (Pidgin) | yo | ha | ig

LANGS = {"pcm": "Nigerian Pidgin", "yo": "Yoruba", "ha": "Hausa", "ig": "Igbo"}
def translate(strings, lang):
    out = llm_json(f"Translate each string in this JSON array into {LANGS[lang]}. Keep drug names unchanged. Do not add, remove or soften any warning. Return a JSON array of the same length.\n" + json.dumps(strings))
    return out if isinstance(out, list) and len(out) == len(strings) and all(isinstance(x, str) for x in out) else None

@app.post("/family/check")
def family_check(req: FamilyReq, request: Request):
    if limited("fam" + client_ip(request), 40, 600): raise HTTPException(429, "Too many checks. Please wait a few minutes.")
    if not 5 <= len(req.medicines.strip()) <= 2000: raise HTTPException(422, "Type or scan the medicine names from the label or prescription.")
    r = _audit(Rx(prescription=req.medicines, age=8 if req.age_group == "child" else 30, allergies=req.allergies[:300], current_meds=req.other_meds[:300]), None, False)
    meds = [{"name": FORM[i["drug"]]["name"].replace("-", " ").title(), "use": use_for(FORM[i["drug"]]["cls"])} if i["drug"] else {"name": i["raw"][:60], "use": "Not in our list. Ask the pharmacist what this is."} for i in r["parsed"]]
    W, seen = [], set()
    for f in r["findings"]:
        if f["severity"] == "Info": continue
        t = "The amount or how often may be wrong. Ask a pharmacist to check." if f["category"] in ("Dose", "Completeness", "Geriatric", "Note", "Weight band", "Regimen") else f["message"]
        if t not in seen: seen.add(t); W.append({"level": "stop" if f["severity"] == "Red" else "check", "text": t})
    tr = False
    if req.lang in LANGS and GKEY:   # machine translation of the plain-language texts; falls back to English on any failure
        t = translate([m["use"] for m in meds] + [w["text"] for w in W], req.lang)
        if t:
            for m, x in zip(meds, t): m["use"] = x
            for w, x in zip(W, t[len(meds):]): w["text"] = x
            tr = True
    return {"verdict": "stop" if any(w["level"] == "stop" for w in W) else "check" if W else "none", "medicines": meds, "warnings": W, "schedule": r["whatsapp"], "translated": tr}

@app.post("/family/scan")
def family_scan(req: Scan, request: Request):
    if limited("fs" + client_ip(request), 10, 600): raise HTTPException(429, "Too many scans. Please wait a few minutes.")
    return _scan(req, None, False)

CASES = [
 (1, "Mama Ngozi's pain and blood thinner", "Mama Ngozi, 68, takes a blood thinner. Her knees hurt, so a painkiller is added.", "Warfarin 5mg OD x 30 days\nIbuprofen 400mg TDS x 5 days", 68, None, "", "Painkillers like ibuprofen raise bleeding risk with blood thinners. Always tell the pharmacist every medicine you take."),
 (2, "Baby Tunde's fever", "Tunde is 4 years old and weighs 16 kg. He has a fever.", "Paracetamol 1000mg QDS x 3 days", 4, 16, "", "Children's doses depend on body weight. An adult dose can overdose a child."),
 (3, "Allergy at the counter", "Mr Bello, 25, once got a rash from penicillin.", "Amoxicillin 500mg TDS x 5 days", 25, None, "penicillin", "Amoxicillin is a penicillin. Always say your allergies at every visit."),
 (4, "Malaria visit", "Chika, 29, has malaria and a headache.", "Artemether-lumefantrine 80mg BD x 3 days\nParacetamol 500mg TDS x 3 days", 29, None, "", "Some malaria medicines are given in weight bands, so the pharmacist double-checks."),
 (5, "Two painkillers", "Emeka, 40, has back pain and receives two tablets.", "Ibuprofen 400mg TDS x 5 days\nDiclofenac 50mg TDS x 5 days", 40, None, "", "Both are NSAIDs. Two from the same family do not help more but raise stomach and kidney risk."),
 (6, "A clean prescription", "Aunty Ada, 55, takes tablets for blood pressure and diabetes.", "Amlodipine 5mg OD x 30 days\nMetformin 500mg BD x 30 days", 55, None, "", "Most prescriptions are fine, and checking is still good practice. Metformin and metronidazole sound alike: read names carefully."),
 (7, "Coartem for a small child", "Ada is 4 years old and weighs 12 kg. She has malaria.", "Artemether-lumefantrine 20/120mg 4 tabs BD x 3 days", 4, 12, "", "Malaria tablets for children are given by weight band. At 12 kg the dose is 1 tablet, so 4 tablets would be an overdose.")]
CASES = [dict(zip(("id", "title", "story", "prescription", "age", "weight_kg", "allergies", "lesson"), c), current_meds="") for c in CASES]

@app.get("/classroom/cases")
def classroom_cases(): return [{k: c[k] for k in ("id", "title", "story", "prescription", "age", "weight_kg", "allergies")} for c in CASES]

@app.get("/classroom/check/{cid}")
def classroom_check(cid: int):
    c = next((x for x in CASES if x["id"] == cid), None)
    if not c: raise HTTPException(404, "Case not found")
    r = _audit(Rx(prescription=c["prescription"], age=c["age"], weight_kg=c["weight_kg"], allergies=c["allergies"]), None, False, use_llm=False)
    return {"risk": r["risk"], "findings": r["findings"], "lesson": c["lesson"]}

@app.get("/manifest.webmanifest")
def manifest(): return JSONResponse({"name": "MedFlow Sentinel", "short_name": "MedFlow", "start_url": "/", "display": "standalone", "background_color": "#0B2530", "theme_color": "#0B2530",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"}, {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"}]}, media_type="application/manifest+json")

@app.get("/icon-{size}.png")
def icon(size: int):
    if size not in (192, 512): raise HTTPException(404, "Not found")
    return FileResponse(BASE / f"icon-{size}.png")

@app.get("/sw.js")
def service_worker(): return FileResponse(BASE / "sw.js", media_type="application/javascript", headers={"Cache-Control": "no-cache"})

@app.get("/report/{rid}.pdf")
def report_pdf(rid: int, u=Depends(user)):
    """Letterhead PDF rebuilt from the audit record, with sign-off status and the record's hash-chain reference."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.colors import HexColor
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
    except ImportError: raise HTTPException(503, "PDF engine not installed: add reportlab to requirements.txt.")
    from xml.sax.saxutils import escape
    import io
    c = db(); r = c.execute("SELECT * FROM audit WHERE id=? AND kind IN ('triage','prescription') AND " + scope(), (rid, cid(u), cid(u))).fetchone()
    sgs = [dict(x) for x in c.execute("SELECT ts,input,status FROM audit WHERE kind='sign-off' AND ref=? ORDER BY id", (rid,))]; c.close()
    res = json.loads(r["ai"] or "{}").get("result") if r else None
    if r and r["kind"] == "triage":   # newer records keep their result in the de-identifiable intake row, not in the immutable audit log
        c = db(); it = c.execute("SELECT result FROM intake WHERE audit_id=? AND clinic_id=?", (rid, cid(u))).fetchone(); c.close()
        if it and it["result"]: res = json.loads(it["result"])
    if r and r["kind"] == "triage": need(u, "triage")   # triage text is for triage roles only
    if r: log("access", f"viewed {r['kind']} report #{rid}", {}, {}, "Done", None, actor=u["email"])
    if not res: raise HTTPException(404, "No printable result for this record (removed by the retention policy, or created before PDF reports existed).")
    st = getSampleStyleSheet(); P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s]); B = lambda t: Paragraph("<b>%s</b>" % escape(str(t)), st["BodyText"])
    lvl = res.get("triage") or res.get("risk"); hx = {"Emergency": "#C62828", "Red": "#C62828", "Urgent": "#B7791F", "Amber": "#B7791F"}.get(lvl, "#2F855A")
    meta = [["Record", f"#{rid} ({r['kind']})"], ["Created (UTC)", r["ts"]], ["Prepared by", r["actor"] or "-"],
            ["Sign-off", "; ".join(f"{x['status']}: {x['input'].replace('Clinician: ', '')} at {x['ts']}" for x in sgs) or "Pending clinician sign-off"]]
    story = [P(setting("clinic_name") or "MedFlow Sentinel", "Title"), P("Clinical decision support. Requires licensed clinician sign-off.", "Italic"), Spacer(1, 8),
             Table([[B(a), P(b)] for a, b in meta], colWidths=[90, 400], style=[("GRID", (0, 0), (-1, -1), .25, HexColor("#b8c9c6")), ("VALIGN", (0, 0), (-1, -1), "TOP")]), Spacer(1, 10)]
    if r["kind"] == "triage":
        story += [Paragraph(f'<font color="{hx}"><b>Triage: {escape(str(lvl))}</b></font>', st["Heading2"]), P("Red flags: " + ("; ".join(res.get("red_flags") or []) or "none")), Paragraph("SOAP note", st["Heading3"])]
        story += [P(f"{k}: {res['soap'][k]}") for k in "SOAP"] + [Paragraph("Suggested ICD-10 (needs clinician confirmation)", st["Heading3"]), P("; ".join(f"{i['code']} {i['label']}" for i in res.get("icd10", [])) or "none")]
    else:
        story += [Paragraph(f'<font color="{hx}"><b>Pharmacist Safety Clearance: {escape(str(lvl))} ({res["score"]}/100)</b></font>', st["Heading2"]), P(res["clearance"]), P(f"Clinical rules {(res.get('ruleset') or {}).get('version', 'unknown')}: {(res.get('ruleset') or {}).get('review_status', 'unreviewed')}. Not independently validated.", "Italic"), Paragraph("Findings", st["Heading3"])]
        story += [P(f"[{f['severity']}] {f['category']}: {f['message']}") for f in res["findings"]] or [P("No rule violations found.")]
        story += [Paragraph("Prescription as parsed", st["Heading3"])] + [P(i["raw"]) for i in res["parsed"]] + [Paragraph("Counselling points", st["Heading3"])] + [P(f"{k['name']}: {k['tips']}") for k in res.get("counselling", [])]
    story += [Spacer(1, 30), Table([["Clinician signature", "Licence no.", "Date"]], colWidths=[180, 150, 150], style=[("LINEABOVE", (0, 0), (-1, 0), .5, HexColor("#000000"))]), Spacer(1, 14),
              P(f"Integrity reference: {r['hash'][:24]} (SHA-256 audit chain, record #{rid}).", "Italic")]
    buf = io.BytesIO(); SimpleDocTemplate(buf, pagesize=A4, leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40, title=f"MedFlow record {rid}").build(story)
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'inline; filename="medflow-{rid}.pdf"'})

@app.get("/app.css")
def app_css(): return FileResponse(BASE / "app.css", media_type="text/css", headers={"Cache-Control": "public, max-age=300"})

@app.get("/queue")
def queue(u=Depends(user)):
    """Today's triage list: unsigned first, most urgent first."""
    need(u, "triage")
    c = db(); rows = [dict(r) for r in c.execute("SELECT id,ts,ai FROM audit WHERE kind='triage' AND ts>? AND " + scope() + " ORDER BY id DESC", ((now() - dt.timedelta(hours=24)).isoformat(), cid(u), cid(u)))]
    st = sign_state(c); signed = {k for k, v in st.items() if v["state"] in ("done", "rejected")}; c.close()
    rank, out = {"Emergency": 0, "Urgent": 1, "Routine": 2}, []
    for r in rows:
        res = json.loads(r["ai"] or "{}").get("result") or {}
        out.append({"id": r["id"], "ts": r["ts"], "level": res.get("triage", "?"), "cc": (res.get("soap", {}).get("S", "") or "")[:90], "signed": r["id"] in signed})
    return sorted(out, key=lambda x: (x["signed"], rank.get(x["level"], 3), -x["id"]))[:30]

@app.get("/drug")
def drug(q: str, weight: float | None = None, u=Depends(user)):
    """Formulary lookup with interactions and, if a weight is given, the paediatric daily CEILING (not a recommended dose)."""
    ql = q.lower().strip()
    d = find_drug(ql) or (next((x for x in ORDER if ql in x["name"] or any(ql in a for a in x["alias"])), None) if len(ql) >= 3 else None)
    if not d: raise HTTPException(404, "Not in the formulary. Check the spelling or ask a pharmacist.")
    own = (d["name"], d["cls"])
    ints = [{"with": b if a in own else a, "severity": sev, "note": msg} for a, b, sev, msg in INTER if a in own or b in own]
    return {"name": d["name"].replace("-", " ").title(), "class": d["cls"], "adult_max_mg_day": d["adult"], "paediatric_max_mg_kg_day": d["ped"],
            "paediatric_ceiling_mg_day": round(d["ped"] * weight) if d["ped"] and weight else None, "note": d["note"], "use": use_for(d["cls"]), "interactions": ints}

def overview_intake(hours, clinic=DEFAULT_CLINIC):
    """Workflow numbers straight from the records. Open work is counted regardless of the time range. Deadlines apply only if an admin has adopted them."""
    try:
        c = db(); t0 = now(); rng = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) AS n FROM intake WHERE ts>? AND clinic_id=? GROUP BY status", ((t0 - dt.timedelta(hours=hours)).isoformat(), clinic))}
        opn = [dict(r) for r in c.execute("SELECT urgency,ts,status FROM intake WHERE clinic_id=? AND status IN ('awaiting_review','in_progress','awaiting_clarification','reassessment','extraction_failed')", (clinic,))]
        e = lambda q: c.execute(q, (clinic, t0.isoformat())).fetchone()["n"]
        fu = e("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND follow_up_status='scheduled' AND follow_up_due<?")
        oe = c.execute("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND status='open'", (clinic,)).fetchone()["n"]
        rf = c.execute("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND status='open' AND referral_status IN ('requested','sent')", (clinic,)).fetchone()["n"]
        pp = c.execute("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND status='open' AND pharmacy_status='pending'", (clinic,)).fetchone()["n"]
        pm = c.execute("SELECT COUNT(*) AS n FROM portal_thread WHERE clinic_id=? AND status<>'closed' AND staff_unread>0", (clinic,)).fetchone()["n"]
        pl = c.execute("SELECT COUNT(*) AS n FROM patient_link WHERE clinic_id=? AND status='pending'", (clinic,)).fetchone()["n"]; c.close()
    except Exception: return {}
    waiting = [x for x in opn if x["status"] != "awaiting_clarification"]
    late = [x for x in waiting if sla_minutes(x["urgency"]) and (t0 - dt.datetime.fromisoformat(x["ts"])).total_seconds() / 60 > sla_minutes(x["urgency"])]
    return {"intake": rng, "open_review": len(waiting), "clarify": len(opn) - len(waiting), "follow_ups_due": fu, "overdue": len(late), "deadlines_set": any(sla_minutes(k) for k in ("Emergency", "Urgent", "Routine")),
            "open_encounters": oe, "referrals_outstanding": rf, "pharmacy_pending": pp, "portal_unread": pm, "portal_links_pending": pl}

@app.get("/overview")
def overview(hours: int = 24, u=Depends(user)):
    hours = max(1, min(hours, 720))
    """Today-at-a-glance numbers for the Home tab (last 24 h)."""
    ls = last_scan()
    if not ls or ls < (now() - dt.timedelta(minutes=10)).isoformat(): check_alerts()
    c = db(); rows = [dict(r) for r in c.execute("SELECT id,kind,rules FROM audit WHERE ts>? AND " + scope() + " ORDER BY id", ((now() - dt.timedelta(hours=hours)).isoformat(), cid(u), cid(u)))]
    st = sign_state(c); signed = {k for k, v in st.items() if v["state"] in ("done", "rejected")}; c.close()
    tri, rx, pend = Counter(), Counter(), 0
    for r in rows:
        ru = json.loads(r["rules"] or "{}")
        if r["kind"] == "triage": tri[ru.get("level")] += 1
        if r["kind"] == "prescription": rx[ru.get("risk")] += 1
        if r["kind"] in ("triage", "prescription") and r["id"] not in signed: pend += 1
    pu = 0
    if u["role"] == "admin":
        c = db(); pu = c.execute("SELECT COUNT(*) AS n FROM users WHERE status='pending' AND clinic_id=?", (cid(u),)).fetchone()["n"]; c.close()
    return {**overview_intake(hours, cid(u)), "hours": hours, "as_of": now().isoformat(), "triage": dict(tri), "rx": dict(rx), "pending": pend, "pending_users": pu, "stock_alerts": len([i for i in stock_issues() if i["status"] != "empty"]), "alerts": len(surveillance_stats(u)["alerts"])}

@app.get("/family")
def family_page(): return FileResponse(BASE / "family.html")

@app.post("/admin/issue-code/{email}")
def admin_code(email: str, a=Depends(admin)):
    email, c = email.lower(), db()
    if not c.execute("SELECT 1 FROM users WHERE email=? AND clinic_id=?", (email, cid(a))).fetchone(): c.close(); raise HTTPException(404, "User not found")
    code = f"{secrets.randbelow(10 ** 6):06d}"
    c.execute("INSERT INTO otp(email,code_hash,expires,attempts) VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, expires=excluded.expires, attempts=0",
              (email, sha(email + code), (now() + dt.timedelta(minutes=10)).isoformat()))
    c.commit(); c.close(); log("admin", f"issued sign-in code for {email}", {}, {}, "Done", None, actor=a["email"])
    return {"code": code, "expires_minutes": 10}

@app.get("/admin/diagnostics")
def diagnostics(a=Depends(admin)):
    """One-tap health check of the whole deployment, so problems are visible without reading server logs."""
    out = []
    add = lambda name, ok, detail="": out.append({"name": name, "ok": bool(ok), "detail": detail})
    try: c = db(); c.execute("SELECT 1").fetchone(); c.close(); add("Database", True, "Postgres (persistent)" if PG else "SQLite: data is lost on Vercel/Render restarts, set DATABASE_URL")
    except Exception as e: add("Database", False, type(e).__name__)
    if PG is False: out[-1]["ok"] = False
    if GKEY: r = llm_json('Return JSON {"ok": true}', timeout=15); add("Gemini", r, f"model {GMODEL} answered" if r else (LLM["err"] or "no response"))
    else: add("Gemini", False, "GEMINI_API_KEY is not set (scanning and AI reading are off; safety rules still work)")
    add("Email codes", os.getenv("RESEND_API_KEY") or os.getenv("GMAIL_USER") or DEV, "Resend" if os.getenv("RESEND_API_KEY") else "Gmail SMTP" if os.getenv("GMAIL_USER") else "not configured: use Get code in the Team tab")
    add("SECRET_KEY", os.getenv("SECRET_KEY"), "set" if os.getenv("SECRET_KEY") else "not set: codes and sessions break when the server restarts")
    add("Admin emails", ADMINS, f"{len(ADMINS)} admin email(s)" if ADMINS else "ADMIN_EMAILS is empty")
    add("Login required", AUTH_ON, "on" if AUTH_ON else "AUTH_DISABLED=1: turn this off in production")
    add("Secure cookies", os.getenv("COOKIE_SECURE") == "1" or SAMESITE == "none", "on" if os.getenv("COOKIE_SECURE") == "1" else "set COOKIE_SECURE=1 on https hosts")
    add("Outbreak alert webhook", setting("alert_webhook_url") or setting("alert_emails"), "configured" if (setting("alert_webhook_url") or setting("alert_emails")) else "optional: not set")
    add("Data mode", True, DATA_MODE + ("" if DATA_MODE != "real" else (": external AI is ON (processing arrangement confirmed)" if GKEY else ": external AI is OFF until AI_DPA_CONFIRMED=1")))
    add("Real patient data", True, "DISABLED: synthetic data only" if not real_data_open()[0] else "enabled (all release gates met)")
    add("Multi-clinic", True, "off: one clinic. Stock, settings and surveillance are not clinic-scoped yet")
    c2 = db(); v = c2.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()["v"]; c2.close(); add("Database schema", True, f"version {v}")
    add("Recovery key", len(os.getenv("RECOVERY_KEY", "")) >= 16, "set" if len(os.getenv("RECOVERY_KEY", "")) >= 16 else "optional: set RECOVERY_KEY (16+ letters and numbers) so the owner can always sign in")
    ls = last_scan(); age = (now() - dt.datetime.fromisoformat(ls)).total_seconds() / 60 if ls else None
    add("Scheduled outbreak scan", os.getenv("CRON_KEY") and age is not None and age < 90, (f"last scan {age:.0f} min ago" if age is not None else "never scanned") + ("" if os.getenv("CRON_KEY") else "; set CRON_KEY and add a free pinger"))
    return out

@app.post("/admin/purge-demo")
def purge_demo(a=Depends(admin)):
    c = db(); c.execute("DELETE FROM surv WHERE demo=1"); c.commit(); c.close()
    log("admin", "purge synthetic demo surveillance data", {}, {}, "Done", None, actor=a["email"]); return {"ok": True}

# E. audit metadata export for compliance reviews (no patient text, hashes only)
@app.get("/admin/audit.csv")
def audit_csv(a=Depends(admin)):
    import csv, io
    c = db(); rows = c.execute("SELECT id,ts,kind,actor,status,ref,prev,hash FROM audit ORDER BY id").fetchall(); c.close()
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(["id", "ts", "kind", "actor", "status", "ref", "prev_hash", "hash"])
    for r in rows: w.writerow([r[k] for k in ("id", "ts", "kind", "actor", "status", "ref", "prev", "hash")])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=medflow-audit.csv"})

# ---------------------------------------------------------------- admin settings (stored in the database, fall back to environment variables)
DEFAULTS = {"clinic_name": "", "alert_min_cases": "5", "alert_ratio": "2", "alert_webhook_url": "", "alert_emails": "", "two_person": "1", "sla_emergency": "", "sla_urgent": "", "sla_routine": "", "retention_days": "", "retention_policy_ref": ""}
ENVMAP = {"clinic_name": "CLINIC_NAME", "alert_webhook_url": "ALERT_WEBHOOK_URL", "alert_emails": "ALERT_EMAILS"}

def setting(k):
    try:
        c = db(); r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone(); c.close()
        if r and r["v"] != "": return r["v"]
    except Exception: pass
    return os.getenv(ENVMAP.get(k, "_"), "") or DEFAULTS.get(k, "")

class SettingsIn(BaseModel):
    clinic_name: str = Field("", max_length=80)
    alert_min_cases: int = Field(5, ge=2, le=100)
    alert_ratio: float = Field(2, ge=1.2, le=10)
    alert_webhook_url: str = Field("", max_length=300)
    alert_emails: str = Field("", max_length=300)
    two_person: bool = True
    sla_emergency: int | None = Field(None, ge=1, le=10080)    # review deadlines in minutes: blank = no policy adopted
    sla_urgent: int | None = Field(None, ge=1, le=10080)
    sla_routine: int | None = Field(None, ge=1, le=10080)
    retention_days: int | None = Field(None, ge=1, le=36500)   # blank = not set: it needs a legally approved period
    retention_policy_ref: str = Field("", max_length=200)

@app.get("/admin/settings")
def get_settings(a=Depends(admin)): return {k: setting(k) for k in DEFAULTS}

@app.post("/admin/settings")
def save_settings(s: SettingsIn, a=Depends(admin)):
    import ipaddress
    from urllib.parse import urlparse
    url = s.alert_webhook_url.strip()
    if url:
        host = urlparse(url).hostname or ""
        try: bad = ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback or ipaddress.ip_address(host).is_link_local
        except ValueError: bad = host in ("localhost", "") or host.endswith(".local") or host.endswith(".internal")
        if not url.startswith("https://") or bad: raise HTTPException(422, "The webhook must be a public https:// address.")
    emails = [e.strip() for e in s.alert_emails.split(",") if e.strip()]
    if any(not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e) for e in emails): raise HTTPException(422, "Check the alert email addresses.")
    vals = {"clinic_name": s.clinic_name.strip(), "alert_min_cases": str(s.alert_min_cases), "alert_ratio": str(s.alert_ratio), "alert_webhook_url": url, "alert_emails": ",".join(emails), "two_person": "1" if s.two_person else "0", "sla_emergency": str(s.sla_emergency or ""), "sla_urgent": str(s.sla_urgent or ""), "sla_routine": str(s.sla_routine or ""), "retention_days": str(s.retention_days or ""), "retention_policy_ref": s.retention_policy_ref.strip()}
    c = db(); changed = [k for k, v in vals.items() if (c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone() or {"v": None})["v"] != v]
    for k, v in vals.items(): c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    c.commit(); c.close(); log("admin", "updated settings", {}, {"changed": changed}, "Done", None, actor=a["email"]); return {"ok": True}

def sign_state(c):
    """record id -> {'state': 'half'|'done'|'rejected', 'approvers': [...], 'rejecter': name}. Red prescriptions need two different approvers unless the rule is switched off."""
    tp, reds, sigs, out = setting("two_person") != "0", set(), {}, {}
    for r in c.execute("SELECT id,rules FROM audit WHERE kind='prescription'"):
        try:
            if json.loads(r["rules"] or "{}").get("risk") == "Red": reds.add(r["id"])
        except Exception: pass
    for r in c.execute("SELECT ref,status,input,actor FROM audit WHERE kind='sign-off' AND ref IS NOT NULL ORDER BY id"): sigs.setdefault(r["ref"], []).append(dict(r))
    for rid, lst in sigs.items():
        ix = max((i for i, x in enumerate(lst) if x["status"] == "Reopened"), default=-1); lst = lst[ix + 1:]   # a reopened case needs a fresh sign-off
        if not lst: continue
        ap = [x["input"].replace("Clinician: ", "") for x in lst if x["status"] == "Approved"]; rej = next((x["input"].replace("Clinician: ", "") for x in lst if x["status"] == "Rejected"), None)
        out[rid] = {"state": "rejected" if rej else ("done" if len({x["actor"] for x in lst if x["status"] == "Approved"}) >= 2 else "half") if (rid in reds and tp) else "done", "approvers": ap, "rejecter": rej}
    return out

# ---------------------------------------------------------------- stock and expiry (pharmacists and admins manage; everyone can view)
SOON_DAYS = 90
def stock_status(r, today):
    if r["qty"] <= 0: return "empty"
    exp = dt.date.fromisoformat(r["expiry"])
    return "expired" if exp < today else "expiring" if (exp - today).days <= SOON_DAYS else "low" if r["qty"] <= r["reorder"] else "ok"

def stock_issues():
    try: c = db(); rows = [dict(r) for r in c.execute("SELECT * FROM stock WHERE removed=0")]; c.close()
    except Exception: return []
    out, today = [], now().date()
    for r in rows:
        r["status"] = stock_status(r, today)
        if r["status"] != "ok": out.append(r)
    return out

class StockIn(BaseModel):
    drug: str = Field(max_length=80)
    batch: str = Field("", max_length=40)
    qty: int = Field(ge=0, le=1000000)
    unit: str = Field("tablets", max_length=20)
    expiry: str = Field(max_length=10)       # YYYY-MM-DD
    reorder: int = Field(20, ge=0, le=1000000)

class AdjustIn(BaseModel):
    delta: int = Field(ge=-1000000, le=1000000)
    reason: str = Field("correction", max_length=40)

@app.get("/stock")
def stock_list(u=Depends(user)):
    c = db(); rows = [dict(r) for r in c.execute("SELECT * FROM stock WHERE removed=0 ORDER BY expiry")]; c.close(); today = now().date()
    for r in rows: r["status"] = stock_status(r, today)
    return rows

@app.post("/stock")
def stock_add(b: StockIn, u=Depends(user)):
    need(u, "stock")
    try: dt.date.fromisoformat(b.expiry)
    except ValueError: raise HTTPException(422, "Enter the expiry date as a real date.")
    d = find_drug(b.drug.lower()); name = d["name"] if d else b.drug.strip().lower()
    if len(name) < 2: raise HTTPException(422, "Enter the drug name.")
    c = db(); c.execute("INSERT INTO stock(drug,batch,qty,unit,expiry,reorder,removed,added_by,ts) VALUES(?,?,?,?,?,?,0,?,?)", (name, b.batch.strip(), b.qty, b.unit.strip() or "units", b.expiry, b.reorder, u["email"], now().isoformat()))
    c.commit(); c.close(); log("stock", f"added {b.qty} {b.unit} {name} batch {b.batch} exp {b.expiry}", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.get("/stock/reorder")
def stock_reorder(u=Depends(user)):
    """Drugs whose usable (in-date) stock is at or below the reorder level, most urgent first, with a suggested order of up to twice the reorder level."""
    c = db(); rows = [dict(r) for r in c.execute("SELECT * FROM stock WHERE removed=0")]; c.close(); today, g = now().date(), {}
    for r in rows:
        r["status"] = stock_status(r, today); x = g.setdefault(r["drug"], {"drug": r["drug"], "unit": r["unit"], "safe": 0, "expiring": 0, "expired": 0, "reorder": 0})
        x["reorder"] = max(x["reorder"], r["reorder"])
        if r["status"] in ("ok", "low"): x["safe"] += r["qty"]
        elif r["status"] == "expiring": x["expiring"] += r["qty"]
        elif r["status"] == "expired": x["expired"] += r["qty"]
    out = []
    for x in g.values():
        if x["safe"] > x["reorder"]: continue
        x["reason"] = ("Out of usable stock" if x["safe"] == 0 else "Low stock") + (" (stock expiring soon)" if x["expiring"] else "") + (" (expired stock on shelf)" if x["expired"] else "")
        x["suggested"] = max(x["reorder"] * 2 - x["safe"], x["reorder"], 10); out.append(x)
    return sorted(out, key=lambda x: (x["safe"] > 0, x["safe"] / max(x["reorder"], 1)))

@app.post("/stock/{sid}/adjust")
def stock_adjust(sid: int, b: AdjustIn, u=Depends(user)):
    need(u, "stock")
    c = db(); r = c.execute("SELECT drug,qty FROM stock WHERE id=? AND removed=0", (sid,)).fetchone()
    if not r: c.close(); raise HTTPException(404, "Batch not found")
    if b.delta == 0 or r["qty"] + b.delta < 0: c.close(); raise HTTPException(422, "That would take the quantity below zero.")
    ok = c.execute("UPDATE stock SET qty=qty+? WHERE id=? AND removed=0 AND qty+?>=0", (b.delta, sid, b.delta)).rowcount == 1   # atomic guard against a concurrent change
    c.commit(); c.close()
    if not ok: raise HTTPException(409, "The stock changed while you were adjusting it. Reload and try again.")
    log("stock", f"{r['drug']} batch #{sid}: {b.delta:+d} ({b.reason})", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.post("/stock/{sid}/remove")
def stock_remove(sid: int, u=Depends(user)):
    need(u, "stock"); c = db(); c.execute("UPDATE stock SET removed=1 WHERE id=?", (sid,)); c.commit(); c.close()
    log("stock", f"batch #{sid} removed from list", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

def notify_once(key, hours, text):
    c = db(); r = c.execute("SELECT ts FROM alerted WHERE cluster=?", (key,)).fetchone()
    if r and r["ts"] > (now() - dt.timedelta(hours=hours)).isoformat(): c.close(); return False
    c.execute("INSERT INTO alerted(cluster,ts) VALUES(?,?) ON CONFLICT(cluster) DO UPDATE SET ts=excluded.ts", (key, now().isoformat())); c.commit(); c.close()
    log("alert", text, {}, {}, "Sent", None, actor="system")
    hook = setting("alert_webhook_url")
    if hook: requests.post(hook, json={"text": text}, timeout=10)
    for to in filter(None, (x.strip() for x in setting("alert_emails").split(","))): send_code(to, "", "MedFlow stock alert", text)
    return True

def last_scan():
    try: c = db(); r = c.execute("SELECT ts FROM alerted WHERE cluster='__lastscan__'").fetchone(); c.close(); return r["ts"] if r else None
    except Exception: return None

def mark_scan():
    c = db(); c.execute("INSERT INTO alerted(cluster,ts) VALUES('__lastscan__',?) ON CONFLICT(cluster) DO UPDATE SET ts=excluded.ts", (now().isoformat(),)); c.commit(); c.close()

@app.api_route("/cron/scan", methods=["GET", "HEAD"])
def cron_scan(request: Request, key: str = ""):
    """Called on a schedule by a free pinger (cron-job.org / UptimeRobot): scans for outbreaks and sends alerts. Needs CRON_KEY."""
    ck, hdr = os.getenv("CRON_KEY", ""), request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not ck or not (hmac.compare_digest(key.encode(), ck.encode()) or hmac.compare_digest(hdr.encode(), ck.encode())): raise HTTPException(403, "Forbidden")
    return {"ok": True, "new_alerts": len(check_alerts()), "scanned": now().isoformat()}

@app.post("/admin/scan-now")
def scan_now(a=Depends(admin)):
    sent = check_alerts(); return {"new_alerts": len(sent), "alerts": sent, "scanned": now().isoformat()}

def check_alerts():
    """When a cluster newly crosses the outbreak threshold, log it and notify (webhook for n8n/Make/Slack/WhatsApp bridges, and/or email). One alert per cluster per 24 h."""
    try:
        mark_scan(); sent = []
        for a in _stats(True)["alerts"]:
            c = db(); r = c.execute("SELECT ts FROM alerted WHERE cluster=?", (a["cluster"],)).fetchone()
            if r and r["ts"] > (now() - dt.timedelta(hours=24)).isoformat(): c.close(); continue
            c.execute("INSERT INTO alerted(cluster,ts) VALUES(?,?) ON CONFLICT(cluster) DO UPDATE SET ts=excluded.ts", (a["cluster"], now().isoformat())); c.commit(); c.close()
            text = f"MedFlow outbreak alert ({a['severity']}): {a['cluster']}. {a['recent_7d']} cases in 7 days vs {a['baseline_7d']} baseline ({a['ratio']}x). Hotspot ward: {a['hotspot_ward']}. Notify the district surveillance officer."
            log("alert", text, {}, a, "Sent", None, actor="system"); sent.append(text)
            hook = setting("alert_webhook_url")
            if hook: requests.post(hook, json={"text": text, "alert": a}, timeout=10)
            for to in filter(None, (x.strip() for x in setting("alert_emails").split(","))): send_code(to, "", "MedFlow outbreak alert", text)
        LAB = {"expired": "EXPIRED", "expiring": f"expires within {SOON_DAYS} days", "low": "low stock"}
        for it in stock_issues():
            if it["status"] in LAB:
                t = f"MedFlow stock alert: {it['drug'].title()} batch {it['batch'] or '-'}: {LAB[it['status']]} ({it['qty']} {it['unit']}, expires {it['expiry']})."
                if notify_once(f"stock:{it['id']}:{it['status']}", 168, t): sent.append(t)
    except Exception as e: print("alert check failed:", type(e).__name__); return []
    return sent

@app.api_route("/ping", methods=["GET", "HEAD"])
def ping(): return {"ok": True}   # no database call: use this for keep-alive monitors

# ---------------------------------------------------------------- Phase 2 endpoints: release gates, patients, encounters, data lifecycle
def gate_met(g):
    c = db(); r = c.execute("SELECT 1 FROM release_gate WHERE id=? AND status='met'", (g,)).fetchone(); c.close(); return bool(r)

@app.get("/gates")
def gates_list(u=Depends(user)):
    c = db(); rows = {r["id"]: dict(r) for r in c.execute("SELECT * FROM release_gate")}; c.close(); ok, unmet = real_data_open()
    return {"real_data_open": ok, "data_mode": DATA_MODE, "ruleset": RULESET, "unmet": unmet, "your_role": u["role"],
            "gates": [{"id": g, "title": t, "roles": sorted(r), **{k: rows.get(g, {}).get(k) for k in ("status", "by_email", "by_role", "ts", "evidence")}} for g, (t, r) in GATES.items()]}

class GateIn(BaseModel):
    status: str = Field(max_length=10)       # met | revoked
    evidence: str = Field("", max_length=300)

@app.post("/gates/{gid}")
def gate_set(gid: str, b: GateIn, u=Depends(user)):
    if gid not in GATES: raise HTTPException(404, "Unknown gate")
    if u["role"] not in GATES[gid][1]: raise HTTPException(403, f"Only {' or '.join(sorted(GATES[gid][1]))} can record this gate. Nobody can attest a review they are not qualified to perform.")
    if b.status not in ("met", "revoked"): raise HTTPException(422, "Status must be met or revoked.")
    if b.status == "met" and len(b.evidence.strip()) < 8: raise HTTPException(422, "Give the document or reference that proves it (at least 8 characters).")
    c = db(); c.execute("INSERT INTO release_gate(id,status,by_email,by_role,ts,evidence) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, by_email=excluded.by_email, by_role=excluded.by_role, ts=excluded.ts, evidence=excluded.evidence",
                        (gid, b.status, u["email"], u["role"], now().isoformat(), b.evidence.strip()[:300])); c.commit(); c.close()
    log("admin", f"release gate {gid}: {b.status}", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.get("/patients")
def patients_list(u=Depends(user)):
    need(u, "triage"); c = db(); rows = [dict(r) for r in c.execute("SELECT p.ref, p.label, p.synthetic, (SELECT MAX(e.ts) FROM encounter e WHERE e.patient_id=p.id) AS last_seen FROM patient_ref p WHERE p.clinic_id=? ORDER BY p.id DESC LIMIT 50", (cid(u),))]; c.close(); return rows

class PatientIn(BaseModel):
    label: str = Field("", max_length=40)    # a made-up nickname for demo data; never a real name
    synthetic_ack: bool = False

@app.post("/patients")
def patient_create(b: PatientIn, u=Depends(user)):
    need(u, "triage"); data_guard(b.synthetic_ack); c = db(); pid, ref = new_patient(c, cid(u), u["email"], redact(b.label.strip())[:40] or None, 0 if DATA_MODE == "real" else 1); c.commit(); c.close()
    log("patient", f"created {ref}", {}, {}, "Done", None, actor=u["email"]); return {"ref": ref}

@app.get("/encounters")
def encounters_list(status: str = "open", limit: int = 30, offset: int = 0, u=Depends(user)):
    need(u, "encounter"); limit, offset, pharm = max(1, min(limit, 100)), max(0, offset), u["role"] == "pharmacist"
    w = "AND e.status='open'" if status == "open" else "AND e.status='closed'" if status == "closed" else ""
    if pharm: w += " AND e.pharmacy_status<>'none'"   # minimum necessary: pharmacists only see encounters that involve pharmacy
    c = db(); rows = [dict(r) for r in c.execute(f"SELECT e.id,e.ref,e.ts,e.status,e.urgency,e.review_status,e.referral_status,e.pharmacy_status,e.follow_up_status,e.follow_up_due,e.synthetic,e.complaint,p.ref AS patient_ref FROM encounter e JOIN patient_ref p ON p.id=e.patient_id WHERE e.clinic_id=? {w} ORDER BY e.ts DESC LIMIT ? OFFSET ?", (cid(u), limit, offset))]; c.close(); t0 = now().isoformat()
    for r in rows:
        r["follow_up_overdue"] = r["follow_up_status"] == "scheduled" and bool(r["follow_up_due"]) and r["follow_up_due"] < t0; r["headline"] = (r.pop("complaint") or "")[:90]
        if pharm: r["headline"], r["urgency"] = "", None   # workflow state only: no complaint, no triage
    return rows

@app.get("/encounters/{eid}")
def encounter_get(eid: int, u=Depends(user)):
    need(u, "encounter"); clinic, pharm = cid(u), u["role"] == "pharmacist"; c = db()
    e = c.execute("SELECT e.*, p.ref AS patient_ref FROM encounter e JOIN patient_ref p ON p.id=e.patient_id WHERE e.id=? AND e.clinic_id=?", (eid, clinic)).fetchone()
    if not e or (pharm and e["pharmacy_status"] == "none"): c.close(); raise HTTPException(404, "Encounter not found")
    d = {k: e[k] for k in ("id", "ref", "patient_ref", "ts", "status", "review_status", "referral_status", "pharmacy_status", "follow_up_status", "follow_up_due", "synthetic", "closed_ts", "closed_by", "version")}
    if not pharm:
        d.update({k: e[k] for k in ("urgency", "complaint", "closure_summary")})
        evts = [dict(x) for x in c.execute("SELECT ts,actor,kind,detail,prev,hash FROM encounter_event WHERE encounter_id=? ORDER BY id", (eid,))]; d["history_intact"] = events_intact(evts, eid, True)
        for x in evts:
            det = json.loads(x["detail"]) if x["detail"] else {}; x["note_text"] = None
            if det.get("note"):
                try: row = c.execute("SELECT text FROM note_store WHERE id=? AND clinic_id=?", (int(json.loads(det["note"])["id"]), clinic)).fetchone(); x["note_text"] = row["text"] if row else None
                except Exception: pass
            x["info"] = {k: v for k, v in det.items() if k != "note"}
        d["timeline"] = [{k: x[k] for k in ("ts", "actor", "kind", "info", "note_text")} for x in evts]
        d["intakes"] = [dict(x) for x in c.execute("SELECT id,ref,urgency,status,ts FROM intake WHERE encounter_id=? AND clinic_id=? ORDER BY id", (eid, clinic))]
        d["previous_encounters"] = [dict(x) for x in c.execute("SELECT ref,ts,status FROM encounter WHERE patient_id=? AND clinic_id=? AND id<>? ORDER BY id DESC LIMIT 10", (e["patient_id"], clinic, eid))]   # references and dates only
    c.close(); log("access", f"viewed encounter {e['ref']}", {}, {}, "Done", None, actor=u["email"]); return d

class EncAct(BaseModel):
    action: str = Field(max_length=20)   # handover | referral | follow_up | follow_up_done | follow_up_cancel | reassess | pharmacy | close | reopen
    version: int
    status: str = Field("", max_length=20)
    note: str = Field("", max_length=500)
    hours: int | None = Field(None, ge=1, le=8760)

@app.post("/encounters/{eid}/action")
def encounter_action(eid: int, b: EncAct, u=Depends(user)):
    need(u, "encounter"); act, clinic, note = b.action, cid(u), b.note.strip()
    perms = {"handover": "encounter_write", "follow_up_done": "encounter_write", "reassess": "encounter_write", "referral": "referral", "follow_up": "referral", "follow_up_cancel": "referral", "pharmacy": "pharmacy_status", "close": "close", "reopen": "close"}
    if act not in perms: raise HTTPException(422, "Unknown action.")
    need(u, perms[act]); c = db(); e = c.execute("SELECT * FROM encounter WHERE id=? AND clinic_id=?", (eid, clinic)).fetchone()
    def fail(code, msg): c.close(); raise HTTPException(code, msg)
    if not e: fail(404, "Encounter not found")
    if e["version"] != b.version: fail(409, "This encounter changed while you were reading it. Reload and try again.")
    if e["status"] == "closed" and act != "reopen": fail(422, "This encounter is closed. Reopen it to change it.")
    if e["status"] == "open" and act == "reopen": fail(422, "It is already open.")
    if act in ("handover", "reassess", "follow_up_cancel", "close", "reopen") and not note: fail(422, "A note is required.")
    sets, vals, detail = [], [], {"action": act}
    if act == "reassess": sets.append("review_status='reassessment_requested'")
    elif act == "referral":
        if b.status not in ("requested", "sent", "completed", "declined"): fail(422, "Choose a referral status.")
        if b.status == "requested" and not note: fail(422, "Say where and why you are referring.")
        sets.append("referral_status=?"); vals.append(b.status); detail["status"] = b.status
    elif act == "pharmacy":
        if b.status not in ("none", "pending", "reviewed"): fail(422, "Choose a pharmacy status.")
        sets.append("pharmacy_status=?"); vals.append(b.status); detail["status"] = b.status
    elif act == "follow_up":
        if not b.hours: fail(422, "Say in how many hours.")
        sets += ["follow_up_status='scheduled'", "follow_up_due=?"]; vals.append((now() + dt.timedelta(hours=b.hours)).isoformat())
    elif act in ("follow_up_done", "follow_up_cancel"):
        if e["follow_up_status"] != "scheduled": fail(422, "No follow-up is scheduled.")
        sets += ["follow_up_status=?", "follow_up_due=NULL"]; vals.append("done" if act == "follow_up_done" else "cancelled")
    elif act == "close":
        if c.execute("SELECT COUNT(*) AS n FROM intake WHERE encounter_id=? AND clinic_id=? AND status<>'completed'", (eid, clinic)).fetchone()["n"]: fail(422, "A linked triage record is still open. Finish its review first.")
        if e["follow_up_status"] == "scheduled": fail(422, "A follow-up is still scheduled. Mark it done or cancel it first.")
        if e["referral_status"] in ("requested", "sent"): fail(422, "A referral is still outstanding. Update it first.")
        sets += ["status='closed'", "closed_ts=?", "closed_by=?", "closure_summary=?"]; vals += [now().isoformat(), u["email"], note]
    elif act == "reopen": sets += ["status='open'", "closed_ts=NULL", "closed_by=NULL"]
    cur = c.execute("UPDATE encounter SET " + ", ".join(sets + ["version=version+1"]) + " WHERE id=? AND version=? AND clinic_id=?", (*vals, eid, b.version, clinic))
    if cur.rowcount != 1: fail(409, "This encounter changed while you were reading it.")
    nref = save_note(c, clinic, "encounter", eid, u["email"], note)
    if nref: detail["note"] = nref
    enc_event(c, eid, clinic, u["email"], act, detail); c.commit(); c.close()
    log("encounter", f"{e['ref']}: {act}", {}, {"action": act}, "Done", None, actor=u["email"]); return {"ok": True}

@app.post("/admin/purge-synthetic")
def purge_synthetic(a=Depends(admin)):
    """Demo clean-up: removes free text and clinical detail from all synthetic encounters of this clinic. Never touches real records."""
    c = db(); n = deidentify(c, cid(a), " AND synthetic=1", ()); deid_portal(c, cid(a)); c.commit(); c.close()
    log("admin", f"de-identified {n} synthetic encounter(s)", {}, {}, "Done", None, actor=a["email"]); return {"encounters": n}

@app.post("/admin/retention/preview")
def retention_preview(a=Depends(admin)):
    days, clinic = str(setting("retention_days")), cid(a); c = db(); real = None
    syn = c.execute("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND synthetic=1 AND purged_ts IS NULL", (clinic,)).fetchone()["n"]
    if days.isdigit(): real = c.execute("SELECT COUNT(*) AS n FROM encounter WHERE clinic_id=? AND synthetic=0 AND status='closed' AND purged_ts IS NULL AND closed_ts<?", (clinic, (now() - dt.timedelta(days=int(days))).isoformat())).fetchone()["n"]
    c.close(); return {"retention_days": int(days) if days.isdigit() else None, "policy_reference": setting("retention_policy_ref"), "policy_approved": gate_met("retention_policy_approved"), "synthetic_eligible": syn, "real_eligible": real}

@app.post("/admin/retention/apply")
def retention_apply(a=Depends(admin)):
    """De-identifies CLOSED real encounters older than the configured period. Refuses until a retention period exists AND the legal-approval gate is met."""
    days = str(setting("retention_days"))
    if not days.isdigit(): raise HTTPException(422, "No retention period is configured. It must be a legally approved period.")
    if not gate_met("retention_policy_approved"): raise HTTPException(403, "The retention policy has not been approved (release gate).")
    c = db(); n = deidentify(c, cid(a), " AND synthetic=0 AND status='closed' AND closed_ts<?", ((now() - dt.timedelta(days=int(days))).isoformat(),)); c.commit(); c.close()
    log("admin", f"retention: de-identified {n} encounter(s) older than {days} days", {}, {}, "Done", None, actor=a["email"]); return {"encounters": n}

# ---------------------------------------------------------------- Phase 3: patient portal (patients are NOT staff: separate accounts, sessions, cookie and endpoints)
IDLE_MIN, ABSOLUTE_H, LINK_CODE_H, RESET_CODE_MIN = 30, 8, 72, 30
PORTAL_NOTICE = {"version": "demo-1", "title": "Before you use the patient portal",
    "emergency": "This portal is not an emergency service. If you think you or someone else is in danger, go to the nearest hospital or call your local emergency number now (112 in Nigeria: please confirm for your area). Do not wait for a reply to a message.",
    "points": ["This is a DEMONSTRATION with made-up data only. Do not enter real personal or health information.",
               "The portal shows only what clinic staff have chosen to share with you: a visit summary approved by a clinician, follow-up and referral status, clinic announcements and your own messages.",
               "Your account is linked to a clinic record only after the clinic gives you a one-time code and then confirms the link. A matching name or phone number never gives access.",
               "To ask the clinic to correct your personal information, or to help you with access, send a message from the Messages page.",
               "Authorised clinic staff can read your messages and the profile details you enter. No automated advisor reads them and no software gives medical advice here.",
               "This demonstration has not had a legal or privacy review and no retention period has been set."]}
PFU = {"scheduled": "Scheduled", "done": "Completed", "cancelled": "Cancelled"}
PRF = {"requested": "Requested", "sent": "Sent to the receiving clinic", "completed": "Completed", "declined": "Not going ahead: please contact the clinic"}
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
def new_code(): return "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))
def code_hash(code): return sha("code:" + re.sub(r"[^A-Z0-9]", "", str(code).upper()))
def portal_blocked(): return DATA_MODE == "real" and not real_data_open()[0]
def ccookie(response, tok): response.set_cookie("mf_patient", tok, max_age=ABSOLUTE_H * 3600, httponly=True, samesite="strict", path="/portal", secure=os.getenv("COOKIE_SECURE") == "1")

def patient(request: Request):
    """Authenticates a PATIENT. Staff sessions are never accepted here, and the idle and absolute timeouts are enforced on every call."""
    if request.method == "POST" and request.headers.get("x-requested-with") != "medflow-portal": raise HTTPException(403, "Bad request origin")
    if portal_blocked(): raise HTTPException(403, "The patient portal is disabled until the release gates are met.")
    tok = request.cookies.get("mf_patient")
    if not tok: raise HTTPException(401, "Please sign in")
    c, t = db(), now(); row = c.execute("SELECT a.*, s.created AS s_created, s.last_seen AS s_seen FROM patient_session s JOIN patient_account a ON a.id=s.account_id WHERE s.token_hash=?", (sha(tok),)).fetchone()
    ok = bool(row) and row["status"] == "active" and row["s_seen"] > (t - dt.timedelta(minutes=IDLE_MIN)).isoformat() and row["s_created"] > (t - dt.timedelta(hours=ABSOLUTE_H)).isoformat()
    if ok: c.execute("UPDATE patient_session SET last_seen=? WHERE token_hash=?", (t.isoformat(), sha(tok))); c.commit()
    elif row: c.execute("DELETE FROM patient_session WHERE token_hash=?", (sha(tok),)); c.commit()
    c.close()
    if not ok: raise HTTPException(401, "Your session has ended. Please sign in again.")
    return {k: row[k] for k in ("id", "clinic_id", "email", "display_name", "phone", "preferred_contact", "synthetic")}

def linked_ids(c, a): return [r["patient_id"] for r in c.execute("SELECT patient_id FROM patient_link WHERE account_id=? AND clinic_id=? AND status='approved'", (a["id"], a["clinic_id"]))]

def enc_public(r, cname):
    """The ONLY shape in which an encounter reaches a patient: approved text and plain statuses. No complaint, triage, notes, timeline, staff names or ids."""
    return {"ref": r["ref"], "date": r["ts"][:10], "clinic": cname, "status": "Completed" if r["status"] == "closed" else "Ongoing", "summary": r["summary_text"], "instructions": r["instructions_text"] or None,
            "referral": {"status": PRF[r["referral_status"]], "details": r["referral_text"] or None} if r["referral_status"] in PRF else None,
            "follow_up": {"status": PFU[r["follow_up_status"]], "due": ((r["follow_up_due"] or "")[:16].replace("T", " ") or None) if r["follow_up_status"] == "scheduled" else None} if r["follow_up_status"] in PFU else None,
            "summary_id": r["summary_id"], "approved_on": (r["approved_ts"] or "")[:10]}

def patient_encounters(c, a, ref=None, limit=50):
    """Encounters this patient may see: linked (staff-approved) AND with a clinician-published summary."""
    pids = linked_ids(c, a)
    if not pids: return []
    q = ("SELECT e.ref, e.ts, e.status, e.referral_status, e.follow_up_status, e.follow_up_due, s.id AS summary_id, s.summary_text, s.instructions_text, s.referral_text, s.approved_ts FROM encounter e "
         "JOIN patient_summary s ON s.encounter_id=e.id AND s.status='published' WHERE e.clinic_id=? AND e.patient_id IN (" + ",".join("?" * len(pids)) + ")"); params = [a["clinic_id"], *pids]
    if ref: q += " AND e.ref=?"; params.append(ref)
    q += " ORDER BY e.ts DESC LIMIT ?"; params.append(limit)
    cn = c.execute("SELECT name FROM clinic WHERE id=?", (a["clinic_id"],)).fetchone(); cname = cn["name"] if cn else "Clinic"
    return [enc_public(dict(r), cname) for r in c.execute(q, params)]

class PReg(BaseModel):
    email: str = Field(max_length=120)
    password: str = Field(max_length=128)
    display_name: str = Field("", max_length=60)
    consent: bool = False
    synthetic_ack: bool = False

class PLogin(BaseModel):
    email: str = Field(max_length=120)
    password: str = Field(max_length=128)

@app.get("/portal")
def portal_page(): return FileResponse(BASE / "portal.html")

@app.get("/portal/api/notice")
def portal_notice(): return PORTAL_NOTICE

@app.post("/portal/api/register")
def portal_register(b: PReg, request: Request):
    data_guard(b.synthetic_ack)   # demo mode: the person must confirm the account is for made-up test data; real mode: refused until every release gate is met
    if not b.consent: raise HTTPException(422, "Please read and accept the portal notice.")
    email = b.email.strip().lower()
    if not re.fullmatch(r"[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,255}\.[a-z]{2,}", email): raise HTTPException(422, "Enter a valid email address.")
    if limited("preg" + client_ip(request), 10, 3600): raise HTTPException(429, "Too many attempts. Try again later.")
    prob = pw_problem(b.password, email)
    if prob: raise HTTPException(422, prob)
    c = db()
    if not c.execute("SELECT 1 FROM patient_account WHERE email=?", (email,)).fetchone():
        aid = c.execute("INSERT INTO patient_account(clinic_id,email,pw_hash,display_name,status,synthetic,created) VALUES(?,?,?,?,'active',?,?) RETURNING id", (DEFAULT_CLINIC, email, hash_pw(b.password), redact(b.display_name.strip())[:60] or None, 0 if DATA_MODE == "real" else 1, now().isoformat())).fetchone()["id"]
        c.execute("INSERT INTO portal_consent(account_id,version,accepted_ts) VALUES(?,?,?)", (aid, PORTAL_NOTICE["version"], now().isoformat())); c.commit(); log("portal", "account registered", {}, {}, "Done", None, actor=f"patient:{aid}")
    c.close(); return {"ok": True, "message": "If this email was new, your account is ready. Please sign in."}   # the same answer either way: no account enumeration

@app.post("/portal/api/login")
def portal_login(b: PLogin, request: Request, response: Response):
    if portal_blocked(): raise HTTPException(403, "The patient portal is disabled until the release gates are met.")
    email = b.email.strip().lower()
    if limited("plg" + client_ip(request), 30, 600) or limited("ple" + email, 10, 600): raise HTTPException(429, "Too many attempts. Try again later.")
    c, t = db(), now(); a = c.execute("SELECT * FROM patient_account WHERE email=?", (email,)).fetchone(); bad = HTTPException(401, "Email or password is incorrect.")
    if not a or a["status"] != "active": check_pw(b.password, "scrypt$14$8$1$00$00"); c.close(); raise bad
    if a["locked_until"] and a["locked_until"] > t.isoformat(): c.close(); raise HTTPException(429, "Too many attempts. Try again later.")
    if not check_pw(b.password, a["pw_hash"]):
        f = (a["failed"] or 0) + 1; c.execute("UPDATE patient_account SET failed=?, locked_until=? WHERE id=?", (0 if f >= 5 else f, (t + dt.timedelta(minutes=15)).isoformat() if f >= 5 else None, a["id"])); c.commit(); c.close(); raise bad
    tok = secrets.token_urlsafe(32)
    c.execute("UPDATE patient_account SET failed=0, locked_until=NULL, last_login=? WHERE id=?", (t.isoformat(), a["id"])); c.execute("INSERT INTO patient_session(token_hash,account_id,created,last_seen) VALUES(?,?,?,?)", (sha(tok), a["id"], t.isoformat(), t.isoformat()))
    c.execute("DELETE FROM patient_session WHERE created<?", ((t - dt.timedelta(hours=ABSOLUTE_H)).isoformat(),)); c.commit(); c.close()
    ccookie(response, tok); log("portal", "signed in", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"ok": True}

@app.post("/portal/api/logout")
def portal_logout(request: Request, response: Response):
    tok = request.cookies.get("mf_patient")
    if tok: c = db(); c.execute("DELETE FROM patient_session WHERE token_hash=?", (sha(tok),)); c.commit(); c.close()
    response.delete_cookie("mf_patient", path="/portal"); return {"ok": True}

@app.get("/portal/api/me")
def portal_me(a=Depends(patient)):
    c = db(); links = [r["status"] for r in c.execute("SELECT status FROM patient_link WHERE account_id=? ORDER BY id DESC", (a["id"],))]; c.close()
    return {"name": a["display_name"], "email": a["email"], "phone": a["phone"], "preferred_contact": a["preferred_contact"], "synthetic": bool(a["synthetic"]), "links": links, "notice_version": PORTAL_NOTICE["version"]}

class PProfile(BaseModel):
    display_name: str = Field("", max_length=60)
    phone: str = Field("", max_length=30)
    preferred_contact: str = Field("", max_length=12)

@app.post("/portal/api/profile")
def portal_profile(b: PProfile, a=Depends(patient)):
    if b.preferred_contact not in ("", "message", "phone", "email"): raise HTTPException(422, "Choose message, phone or email.")
    c = db(); c.execute("UPDATE patient_account SET display_name=?, phone=?, preferred_contact=? WHERE id=?", (redact(b.display_name.strip())[:60] or None, b.phone.strip() or None, b.preferred_contact or None, a["id"])); c.commit(); c.close()
    log("portal", "profile updated", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"ok": True}

class PPassword(BaseModel):
    current: str = Field(max_length=128)
    new: str = Field(max_length=128)

@app.post("/portal/api/password")
def portal_password(b: PPassword, request: Request, a=Depends(patient)):
    c = db(); row = c.execute("SELECT pw_hash FROM patient_account WHERE id=?", (a["id"],)).fetchone()
    if not check_pw(b.current, row["pw_hash"]): c.close(); raise HTTPException(422, "Your current password is not correct.")
    prob = pw_problem(b.new, a["email"])
    if prob: c.close(); raise HTTPException(422, prob)
    keep = sha(request.cookies.get("mf_patient", "")); c.execute("UPDATE patient_account SET pw_hash=? WHERE id=?", (hash_pw(b.new), a["id"])); c.execute("DELETE FROM patient_session WHERE account_id=? AND token_hash<>?", (a["id"], keep)); c.commit(); c.close()
    log("portal", "password changed", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"ok": True}

class PReset(BaseModel):
    email: str = Field(max_length=120)
    code: str = Field(max_length=20)
    new: str = Field(max_length=128)

@app.post("/portal/api/reset")
def portal_reset(b: PReset, request: Request):
    """A clinic-issued, single-use, short-lived code resets a forgotten password (there is no email delivery to patients in this demo)."""
    email = b.email.strip().lower()
    if limited("prs" + client_ip(request), 20, 3600) or limited("prse" + email, 5, 3600): raise HTTPException(429, "Too many attempts. Try again later.")
    prob = pw_problem(b.new, email)
    if prob: raise HTTPException(422, prob)
    c = db(); a = c.execute("SELECT id FROM patient_account WHERE email=? AND status='active'", (email,)).fetchone()
    row = c.execute("SELECT id FROM patient_code WHERE kind='reset' AND account_id=? AND code_hash=? AND used_ts IS NULL AND expires>?", (a["id"] if a else -1, code_hash(b.code), now().isoformat())).fetchone() if a else None
    if not row: c.close(); raise HTTPException(404, "That code is not valid or has expired.")
    c.execute("UPDATE patient_code SET used_ts=? WHERE id=?", (now().isoformat(), row["id"])); c.execute("UPDATE patient_account SET pw_hash=?, failed=0, locked_until=NULL WHERE id=?", (hash_pw(b.new), a["id"])); c.execute("DELETE FROM patient_session WHERE account_id=?", (a["id"],)); c.commit(); c.close()
    log("portal", "password reset with a clinic code", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"ok": True}

class PCode(BaseModel):
    code: str = Field(max_length=20)

@app.post("/portal/api/link")
def portal_link(b: PCode, a=Depends(patient)):
    """Step 1 of linking: the patient enters the one-time code the clinic gave them in person. The link starts as PENDING: staff must confirm it."""
    if limited("plk" + str(a["id"]), 5, 3600) or limited("plkall", 120, 3600): raise HTTPException(429, "Too many attempts. Try again later.")
    c = db(); row = c.execute("SELECT id, patient_id FROM patient_code WHERE kind='link' AND clinic_id=? AND code_hash=? AND used_ts IS NULL AND expires>?", (a["clinic_id"], code_hash(b.code), now().isoformat())).fetchone()
    if not row: c.close(); raise HTTPException(404, "That code is not valid or has expired.")
    if c.execute("SELECT 1 FROM patient_link WHERE account_id=? AND patient_id=? AND status IN ('pending','approved')", (a["id"], row["patient_id"])).fetchone(): c.close(); raise HTTPException(409, "This record is already linked or waiting for confirmation.")
    c.execute("UPDATE patient_code SET used_ts=? WHERE id=?", (now().isoformat(), row["id"])); c.execute("INSERT INTO patient_link(clinic_id,account_id,patient_id,status,requested_ts) VALUES(?,?,?,'pending',?)", (a["clinic_id"], a["id"], row["patient_id"], now().isoformat())); c.commit(); c.close()
    log("portal", "link requested", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"ok": True, "status": "pending"}

@app.get("/portal/api/dashboard")
def portal_dashboard(a=Depends(patient)):
    c = db(); encs = patient_encounters(c, a, limit=5)
    links = [r["status"] for r in c.execute("SELECT status FROM patient_link WHERE account_id=? ORDER BY id DESC", (a["id"],))]
    ann = [dict(r) for r in c.execute("SELECT title,body,ts FROM clinic_announcement WHERE clinic_id=? AND active=1 ORDER BY id DESC LIMIT 5", (a["clinic_id"],))]
    unread = c.execute("SELECT COUNT(*) AS n FROM portal_thread WHERE account_id=? AND patient_unread>0", (a["id"],)).fetchone()["n"]; c.close()
    follow = [{"encounter": e["ref"], **e["follow_up"]} for e in encs if e["follow_up"] and e["follow_up"]["status"] == "Scheduled"]; act = []
    if "pending" in links: act.append("Your record link is waiting for the clinic to confirm it.")
    if "approved" not in links and "pending" not in links: act.append("Link your record: ask the clinic for a one-time link code, then enter it under Profile.")
    if unread: act.append(f"You have {unread} new message(s) from the clinic.")
    act += [f"Follow-up scheduled: {f['due']}" for f in follow if f["due"]]
    return {"name": a["display_name"], "links": links, "encounters": encs, "follow_ups": follow, "announcements": ann, "unread_messages": unread, "actions": act}

@app.get("/portal/api/encounters")
def portal_encounters(a=Depends(patient)):
    c = db(); r = patient_encounters(c, a); c.close(); return r

@app.get("/portal/api/encounters/{ref}")
def portal_encounter(ref: str, a=Depends(patient)):
    c = db(); r = patient_encounters(c, a, ref=ref.strip().upper(), limit=1); c.close()
    if not r: raise HTTPException(404, "Not found")   # the same answer whether it does not exist or is not yours
    return r[0]

@app.get("/portal/api/summaries/{sid}.pdf")
def portal_summary_pdf(sid: int, a=Depends(patient)):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    except ImportError: raise HTTPException(503, "PDF engine not installed.")
    from xml.sax.saxutils import escape
    import io
    c = db(); mine = {e["summary_id"]: e for e in patient_encounters(c, a)}; c.close(); e = mine.get(sid)
    if not e: raise HTTPException(404, "Not found")
    st = getSampleStyleSheet(); P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])
    story = [P(e["clinic"], "Title"), P(f"Visit summary, {e['date']} (reference {e['ref']})", "Heading3"), P(e["summary"])]
    if e["instructions"]: story += [P("Care instructions", "Heading3"), P(e["instructions"])]
    if e["referral"]: story += [P("Referral", "Heading3"), P(e["referral"]["status"] + (": " + e["referral"]["details"] if e["referral"]["details"] else ""))]
    if e["follow_up"]: story += [P("Follow-up", "Heading3"), P(e["follow_up"]["status"] + (": " + e["follow_up"]["due"] if e["follow_up"]["due"] else ""))]
    story += [Spacer(1, 18), P(f"Approved by a clinician on {e['approved_on']}. This portal is not an emergency service. Demonstration data only.", "Italic")]
    buf = io.BytesIO(); SimpleDocTemplate(buf, pagesize=A4, leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40, title="Visit summary").build(story)
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="visit-summary-{e["ref"]}.pdf"', "Cache-Control": "no-store"})

class PThreadIn(BaseModel):
    kind: str = Field("message", max_length=12)
    subject: str = Field(max_length=100)
    text: str = Field(max_length=2000)
    encounter_ref: str = Field("", max_length=20)

class PMsgIn(BaseModel):
    text: str = Field(max_length=2000)

@app.post("/portal/api/threads")
def portal_thread_new(b: PThreadIn, a=Depends(patient)):
    if b.kind not in ("message", "clarification", "assistance", "correction"): raise HTTPException(422, "Choose what the message is about.")
    if not b.subject.strip() or not b.text.strip(): raise HTTPException(422, "Write a subject and a message.")
    if limited("pth" + str(a["id"]), 20, 3600): raise HTTPException(429, "Too many messages. Try again later.")
    c = db(); eid = None
    if b.encounter_ref.strip():
        if not patient_encounters(c, a, ref=b.encounter_ref.strip().upper(), limit=1): c.close(); raise HTTPException(404, "Not found")
        eid = c.execute("SELECT id FROM encounter WHERE ref=? AND clinic_id=?", (b.encounter_ref.strip().upper(), a["clinic_id"])).fetchone()["id"]
    t = now().isoformat(); tid = c.execute("INSERT INTO portal_thread(clinic_id,account_id,encounter_id,kind,subject,status,created,updated,patient_unread,staff_unread) VALUES(?,?,?,?,?,'open',?,?,0,1) RETURNING id", (a["clinic_id"], a["id"], eid, b.kind, b.subject.strip()[:100], t, t)).fetchone()["id"]
    c.execute("INSERT INTO portal_message(clinic_id,thread_id,sender,sender_ref,ts,text) VALUES(?,?,'patient',?,?,?)", (a["clinic_id"], tid, f"patient:{a['id']}", t, b.text.strip())); c.commit(); c.close()
    log("portal", f"message thread {tid} started ({b.kind})", {}, {}, "Done", None, actor=f"patient:{a['id']}"); return {"id": tid}

@app.get("/portal/api/threads")
def portal_threads(a=Depends(patient)):
    c = db(); r = [dict(x) for x in c.execute("SELECT id,kind,subject,status,updated,patient_unread FROM portal_thread WHERE account_id=? AND clinic_id=? ORDER BY updated DESC LIMIT 50", (a["id"], a["clinic_id"]))]; c.close(); return r

@app.get("/portal/api/threads/{tid}")
def portal_thread_get(tid: int, a=Depends(patient)):
    c = db(); t = c.execute("SELECT id,kind,subject,status,created FROM portal_thread WHERE id=? AND account_id=? AND clinic_id=?", (tid, a["id"], a["clinic_id"])).fetchone()
    if not t: c.close(); raise HTTPException(404, "Not found")
    msgs = [{"from": "You" if x["sender"] == "patient" else "Clinic", "ts": x["ts"], "text": x["text"]} for x in c.execute("SELECT sender,ts,text FROM portal_message WHERE thread_id=? ORDER BY id", (tid,))]
    c.execute("UPDATE portal_thread SET patient_unread=0 WHERE id=?", (tid,)); c.commit(); c.close(); return {**dict(t), "messages": msgs}

@app.post("/portal/api/threads/{tid}/messages")
def portal_thread_reply(tid: int, b: PMsgIn, a=Depends(patient)):
    if not b.text.strip(): raise HTTPException(422, "Write a message.")
    if limited("pth" + str(a["id"]), 20, 3600): raise HTTPException(429, "Too many messages. Try again later.")
    c = db(); t = c.execute("SELECT id,status FROM portal_thread WHERE id=? AND account_id=? AND clinic_id=?", (tid, a["id"], a["clinic_id"])).fetchone()
    if not t: c.close(); raise HTTPException(404, "Not found")
    if t["status"] == "closed": c.close(); raise HTTPException(409, "This conversation is closed. Start a new message.")
    ts = now().isoformat(); c.execute("INSERT INTO portal_message(clinic_id,thread_id,sender,sender_ref,ts,text) VALUES(?,?,'patient',?,?,?)", (a["clinic_id"], tid, f"patient:{a['id']}", ts, b.text.strip()))
    c.execute("UPDATE portal_thread SET status='open', updated=?, staff_unread=1 WHERE id=?", (ts, tid)); c.commit(); c.close(); return {"ok": True}

# ----- staff side of the portal (staff authentication, role checks, clinic scope)
class LinkCodeIn(BaseModel):
    patient_ref: str = Field(max_length=20)

@app.post("/portal-admin/link-code")
def staff_link_code(b: LinkCodeIn, u=Depends(user)):
    """Staff verify the person's identity IN PERSON, then issue a one-time code for that pseudonymous patient reference."""
    need(u, "portal_staff"); clinic = cid(u); c = db(); p = c.execute("SELECT id, synthetic FROM patient_ref WHERE ref=? AND clinic_id=?", (b.patient_ref.strip().upper(), clinic)).fetchone()
    if not p: c.close(); raise HTTPException(404, "Patient reference not found.")
    if DATA_MODE != "real" and not p["synthetic"]: c.close(); raise HTTPException(422, "Only synthetic records can be linked in demo mode.")
    code = new_code(); c.execute("INSERT INTO patient_code(clinic_id,kind,patient_id,code_hash,expires,created_by,created_ts) VALUES(?,'link',?,?,?,?,?)", (clinic, p["id"], code_hash(code), (now() + dt.timedelta(hours=LINK_CODE_H)).isoformat(), u["email"], now().isoformat())); c.commit(); c.close()
    log("portal", f"link code issued for {b.patient_ref.strip().upper()}", {}, {}, "Done", None, actor=u["email"]); return {"code": code, "expires_hours": LINK_CODE_H}

@app.get("/portal-admin/links")
def staff_links(status: str = "pending", u=Depends(user)):
    need(u, "portal_staff"); c = db(); w = "AND l.status=?" if status in ("pending", "approved", "rejected", "revoked") else ""
    r = [dict(x) for x in c.execute(f"SELECT l.id, l.status, l.requested_ts, a.display_name, p.ref AS patient_ref FROM patient_link l JOIN patient_account a ON a.id=l.account_id JOIN patient_ref p ON p.id=l.patient_id WHERE l.clinic_id=? {w} ORDER BY l.id DESC LIMIT 50", (cid(u), *([status] if w else [])))]; c.close(); return r

class LinkDecision(BaseModel):
    decision: str = Field(max_length=10)   # approve | reject | revoke
    note: str = Field("", max_length=200)

@app.post("/portal-admin/links/{lid}/decide")
def staff_link_decide(lid: int, b: LinkDecision, u=Depends(user)):
    need(u, "portal_staff")
    if b.decision not in ("approve", "reject", "revoke"): raise HTTPException(422, "Unknown decision.")
    c = db(); l = c.execute("SELECT id,status FROM patient_link WHERE id=? AND clinic_id=?", (lid, cid(u))).fetchone()
    if not l or (b.decision == "revoke") != (l["status"] == "approved") or (b.decision != "revoke" and l["status"] != "pending"): c.close(); raise HTTPException(404, "No such link to " + b.decision + ".")
    c.execute("UPDATE patient_link SET status=?, decided_by=?, decided_ts=?, note=? WHERE id=?", ({"approve": "approved", "reject": "rejected", "revoke": "revoked"}[b.decision], u["email"], now().isoformat(), b.note.strip()[:200] or None, lid)); c.commit(); c.close()
    log("portal", f"link {lid} {b.decision}", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.get("/portal-admin/accounts")
def staff_accounts(u=Depends(user)):
    need(u, "portal_staff"); c = db(); r = [dict(x) for x in c.execute("SELECT id, display_name, email, status, created, last_login FROM patient_account WHERE clinic_id=? ORDER BY id DESC LIMIT 100", (cid(u),))]; c.close()
    for x in r: e = x.pop("email") or ""; x["email_hint"] = (e[:1] + "***@" + e.split("@")[-1]) if "@" in e else ""   # staff see a masked email
    return r

@app.post("/portal-admin/accounts/{aid}/reset-code")
def staff_reset_code(aid: int, u=Depends(user)):
    need(u, "portal_staff"); c = db()
    if not c.execute("SELECT 1 FROM patient_account WHERE id=? AND clinic_id=? AND status='active'", (aid, cid(u))).fetchone(): c.close(); raise HTTPException(404, "Account not found")
    code = new_code(); c.execute("INSERT INTO patient_code(clinic_id,kind,account_id,code_hash,expires,created_by,created_ts) VALUES(?,'reset',?,?,?,?,?)", (cid(u), aid, code_hash(code), (now() + dt.timedelta(minutes=RESET_CODE_MIN)).isoformat(), u["email"], now().isoformat())); c.commit(); c.close()
    log("portal", f"reset code issued for account {aid}", {}, {}, "Done", None, actor=u["email"]); return {"code": code, "expires_minutes": RESET_CODE_MIN}

@app.post("/portal-admin/accounts/{aid}/disable")
def staff_disable(aid: int, u=Depends(user)):
    need(u, "portal_staff"); c = db(); n = c.execute("UPDATE patient_account SET status='disabled' WHERE id=? AND clinic_id=?", (aid, cid(u))).rowcount
    if n != 1: c.close(); raise HTTPException(404, "Account not found")
    c.execute("DELETE FROM patient_session WHERE account_id=?", (aid,)); c.commit(); c.close(); log("portal", f"account {aid} disabled", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

class SumIn(BaseModel):
    encounter_id: int
    summary_text: str = Field(max_length=2000)
    instructions_text: str = Field("", max_length=2000)
    referral_text: str = Field("", max_length=1000)

@app.post("/portal-admin/summaries")
def staff_summary_draft(b: SumIn, u=Depends(user)):
    """Human-written draft of what the patient will see. Nothing here is generated by software, and a draft is invisible to the patient."""
    need(u, "encounter_write"); clinic = cid(u); c = db(); e = c.execute("SELECT id, patient_id FROM encounter WHERE id=? AND clinic_id=?", (b.encounter_id, clinic)).fetchone()
    if not e: c.close(); raise HTTPException(404, "Encounter not found")
    if not b.summary_text.strip(): c.close(); raise HTTPException(422, "Write the summary the patient should see.")
    v = (c.execute("SELECT MAX(version) AS v FROM patient_summary WHERE encounter_id=?", (b.encounter_id,)).fetchone()["v"] or 0) + 1
    sid = c.execute("INSERT INTO patient_summary(clinic_id,encounter_id,patient_id,version,status,summary_text,instructions_text,referral_text,authored_by,authored_ts) VALUES(?,?,?,?,'draft',?,?,?,?,?) RETURNING id",
                    (clinic, b.encounter_id, e["patient_id"], v, redact(b.summary_text.strip()), redact(b.instructions_text.strip()) or None, redact(b.referral_text.strip()) or None, u["email"], now().isoformat())).fetchone()["id"]
    c.commit(); c.close(); log("portal", f"patient summary {sid} drafted", {}, {}, "Done", None, actor=u["email"]); return {"id": sid, "version": v}

class SumPublish(BaseModel):
    confirm: bool = False   # "I have read this text and approve it for the patient"

@app.post("/portal-admin/summaries/{sid}/publish")
def staff_summary_publish(sid: int, b: SumPublish, u=Depends(user)):
    need(u, "publish_summary")   # doctors and clinicians only: not nurses, not administrators, never software
    if not b.confirm: raise HTTPException(422, "Confirm that you have read and approve this text for the patient.")
    c = db(); s_ = c.execute("SELECT id, encounter_id, status FROM patient_summary WHERE id=? AND clinic_id=?", (sid, cid(u))).fetchone()
    if not s_ or s_["status"] != "draft": c.close(); raise HTTPException(404, "No draft to publish.")
    t = now().isoformat(); c.execute("UPDATE patient_summary SET status='withdrawn', withdrawn_by=?, withdrawn_ts=? WHERE encounter_id=? AND status='published'", (u["email"], t, s_["encounter_id"]))
    c.execute("UPDATE patient_summary SET status='published', approved_by=?, approved_role=?, approved_ts=? WHERE id=?", (u["email"], u["role"], t, sid)); c.commit(); c.close()
    log("portal", f"patient summary {sid} published", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.post("/portal-admin/summaries/{sid}/withdraw")
def staff_summary_withdraw(sid: int, u=Depends(user)):
    need(u, "publish_summary"); c = db()
    n = c.execute("UPDATE patient_summary SET status='withdrawn', withdrawn_by=?, withdrawn_ts=? WHERE id=? AND clinic_id=? AND status='published'", (u["email"], now().isoformat(), sid, cid(u))).rowcount; c.commit(); c.close()
    if n != 1: raise HTTPException(404, "Nothing to withdraw.")
    log("portal", f"patient summary {sid} withdrawn", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.get("/portal-admin/encounters/{eid}/summaries")
def staff_summaries(eid: int, u=Depends(user)):
    need(u, "encounter_write"); c = db(); r = [dict(x) for x in c.execute("SELECT id,version,status,summary_text,instructions_text,referral_text,authored_by,approved_by,approved_role,approved_ts FROM patient_summary WHERE encounter_id=? AND clinic_id=? ORDER BY version DESC", (eid, cid(u)))]; c.close(); return r

@app.get("/portal-admin/inbox")
def staff_inbox(status: str = "open", u=Depends(user)):
    need(u, "portal_staff"); w = "AND t.status<>'closed'" if status == "open" else ""
    c = db(); r = [dict(x) for x in c.execute(f"SELECT t.id,t.kind,t.subject,t.status,t.updated,t.staff_unread,a.display_name,(SELECT e.ref FROM encounter e WHERE e.id=t.encounter_id) AS encounter_ref FROM portal_thread t JOIN patient_account a ON a.id=t.account_id WHERE t.clinic_id=? {w} ORDER BY t.staff_unread DESC, t.updated DESC LIMIT 50", (cid(u),))]; c.close(); return r

@app.get("/portal-admin/threads/{tid}")
def staff_thread(tid: int, u=Depends(user)):
    need(u, "portal_staff"); clinic = cid(u); c = db()
    t = c.execute("SELECT t.id,t.kind,t.subject,t.status,t.created,t.account_id,a.display_name,a.phone,a.preferred_contact,(SELECT e.ref FROM encounter e WHERE e.id=t.encounter_id) AS encounter_ref FROM portal_thread t JOIN patient_account a ON a.id=t.account_id WHERE t.id=? AND t.clinic_id=?", (tid, clinic)).fetchone()
    if not t: c.close(); raise HTTPException(404, "Thread not found")
    msgs = [{"from": x["sender"], "ts": x["ts"], "text": x["text"]} for x in c.execute("SELECT sender,ts,text FROM portal_message WHERE thread_id=? ORDER BY id", (tid,))]
    linked = [r["ref"] for r in c.execute("SELECT p.ref FROM patient_link l JOIN patient_ref p ON p.id=l.patient_id WHERE l.account_id=? AND l.clinic_id=? AND l.status='approved'", (t["account_id"], clinic))]
    c.execute("UPDATE portal_thread SET staff_unread=0 WHERE id=?", (tid,)); c.commit(); c.close(); log("access", f"read patient message thread {tid}", {}, {}, "Done", None, actor=u["email"])
    return {**{k: t[k] for k in ("id", "kind", "subject", "status", "created", "display_name", "phone", "preferred_contact", "encounter_ref")}, "linked_patients": linked, "messages": msgs}

@app.post("/portal-admin/threads/{tid}/reply")
def staff_reply(tid: int, b: PMsgIn, u=Depends(user)):
    need(u, "portal_staff")
    if not b.text.strip(): raise HTTPException(422, "Write a reply.")
    c = db(); t = c.execute("SELECT id,status FROM portal_thread WHERE id=? AND clinic_id=?", (tid, cid(u))).fetchone()
    if not t: c.close(); raise HTTPException(404, "Thread not found")
    if t["status"] == "closed": c.close(); raise HTTPException(409, "This conversation is closed.")
    ts = now().isoformat(); c.execute("INSERT INTO portal_message(clinic_id,thread_id,sender,sender_ref,ts,text) VALUES(?,?,'staff',?,?,?)", (cid(u), tid, u["email"], ts, b.text.strip()))
    c.execute("UPDATE portal_thread SET status='answered', updated=?, patient_unread=1, staff_unread=0 WHERE id=?", (ts, tid)); c.commit(); c.close()
    log("portal", f"staff replied in thread {tid}", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.post("/portal-admin/threads/{tid}/close")
def staff_close_thread(tid: int, u=Depends(user)):
    need(u, "portal_staff"); c = db(); n = c.execute("UPDATE portal_thread SET status='closed', updated=? WHERE id=? AND clinic_id=?", (now().isoformat(), tid, cid(u))).rowcount; c.commit(); c.close()
    if n != 1: raise HTTPException(404, "Thread not found")
    log("portal", f"thread {tid} closed", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

class AnnIn(BaseModel):
    title: str = Field(max_length=80)
    body: str = Field(max_length=500)

@app.post("/portal-admin/announcements")
def staff_announce(b: AnnIn, u=Depends(user)):
    need(u, "announce")
    if not b.title.strip() or not b.body.strip(): raise HTTPException(422, "Write a title and a message.")
    c = db(); c.execute("INSERT INTO clinic_announcement(clinic_id,title,body,ts,author,active) VALUES(?,?,?,?,?,1)", (cid(u), b.title.strip(), b.body.strip(), now().isoformat(), u["email"])); c.commit(); c.close()
    log("portal", "announcement posted", {}, {}, "Done", None, actor=u["email"]); return {"ok": True}

@app.get("/portal-admin/announcements")
def staff_announcements(u=Depends(user)):
    need(u, "portal_staff"); c = db(); r = [dict(x) for x in c.execute("SELECT id,title,body,ts,active FROM clinic_announcement WHERE clinic_id=? ORDER BY id DESC LIMIT 20", (cid(u),))]; c.close(); return r

@app.post("/portal-admin/announcements/{aid}/deactivate")
def staff_deactivate(aid: int, u=Depends(user)):
    need(u, "announce"); c = db(); n = c.execute("UPDATE clinic_announcement SET active=0 WHERE id=? AND clinic_id=?", (aid, cid(u))).rowcount; c.commit(); c.close()
    if n != 1: raise HTTPException(404, "Not found")
    return {"ok": True}

@app.get("/formulary")
def formulary(u=Depends(user)): return {"drugs": len(FORM), "interaction_rules": len(INTER), "ruleset": RULESET, "names": sorted(FORM)}

@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    try:  # real round-trip to the database: keeps a free Supabase project from pausing
        c = db(); c.execute("SELECT 1").fetchone(); c.close()
    except Exception as e:
        print("health: database check failed:", type(e).__name__)
        return JSONResponse({"status": "degraded", "database": "unreachable"}, status_code=503)
    return {"status": "ok", "database": "postgres" if PG else "sqlite", "llm_enabled": bool(GKEY), "time": now().isoformat()}

@app.get("/")
def home(): return FileResponse(BASE / "index.html")
try: init()
except Exception as e: print("DB init failed:", type(e).__name__)
