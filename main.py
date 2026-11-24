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
app = FastAPI(title="MedFlow Sentinel")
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
          "CREATE TABLE IF NOT EXISTS stock(id BIGSERIAL PRIMARY KEY, drug TEXT, batch TEXT, qty INTEGER, unit TEXT, expiry TEXT, reorder INTEGER, removed INTEGER DEFAULT 0, added_by TEXT, ts TEXT)"]
SQLITE_DDL = """CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref INTEGER, prev TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS surv(id INTEGER PRIMARY KEY, ts TEXT, ward TEXT, cluster TEXT, icd TEXT, symptoms TEXT, drugs TEXT);
    CREATE TRIGGER IF NOT EXISTS no_upd BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS no_del BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
    CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY, drug TEXT, batch TEXT, qty INTEGER, unit TEXT, expiry TEXT, reorder INTEGER, removed INTEGER DEFAULT 0, added_by TEXT, ts TEXT);"""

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
                 "CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)"]: c.execute(stmt)
    for stmt in ["ALTER TABLE audit ADD COLUMN " + ("IF NOT EXISTS " if PG else "") + "actor TEXT", "ALTER TABLE surv ADD COLUMN " + ("IF NOT EXISTS " if PG else "") + "demo INTEGER DEFAULT 0"]:
        try: c.execute(stmt)
        except Exception: pass   # SQLite: column already exists
    c.execute("UPDATE surv SET demo=1 WHERE symptoms='' AND cluster NOT IN ('Rx only','Other / unclustered') AND (demo IS NULL OR demo=0)")   # mark earlier seeded rows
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

def log(kind, inp, ai, rules, status="Pending clinician sign-off", ref=None, actor=None):
    c = db()
    if PG: c.execute("LOCK TABLE audit IN EXCLUSIVE MODE")  # serialise writers so the hash chain stays linear
    last = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone(); prev = last["hash"] if last else "GENESIS"
    ts, body = now().isoformat(), json.dumps([kind, inp, ai, rules, status, ref, actor], sort_keys=True, default=str)
    h = hashlib.sha256((prev + ts + body).encode()).hexdigest()
    cur = c.execute("INSERT INTO audit(ts,kind,input,ai,rules,status,ref,prev,hash,actor) VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id",
                    (ts, kind, inp, json.dumps(ai, default=str), json.dumps(rules, default=str), status, ref, prev, h, actor))
    i = cur.fetchone()["id"]; c.commit(); c.close(); return i

LLM = {"err": ""}   # last Gemini failure, shown in the UI so a dead key/model is never mistaken for "no key"

def llm_json(prompt, parts=None, timeout=20):
    if not GKEY: return None
    body = {"contents": [{"parts": [{"text": prompt}] + (parts or [])}], "generationConfig": {"responseMimeType": "application/json", "temperature": 0}}
    for model in dict.fromkeys([GMODEL, os.getenv("GEMINI_FALLBACK_MODEL", "gemini-3.1-flash-lite")]):   # second model if the first is overloaded or missing
        try:
            r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GKEY}", json=body, timeout=timeout); j = r.json()
            if r.status_code == 200:
                out = json.loads(j["candidates"][0]["content"]["parts"][0]["text"]); LLM["err"] = ""; return out
            LLM["err"] = f"{model}: HTTP {r.status_code} {j.get('error', {}).get('status', '')}".strip()
            if r.status_code not in (404, 429, 500, 502, 503, 504): return None
        except Exception as e: LLM["err"] = f"{model}: {type(e).__name__}"
    return None

# ---------------------------------------------------------------- auth: emailed one-time code, approved professionals only
sha = lambda x: hashlib.sha256((SECRET + x).encode()).hexdigest()
def limited(key, n, secs):
    """DB-backed so limits hold across serverless instances. Fails open if the DB errors."""
    try:
        c = db(); cnt = c.execute("SELECT COUNT(*) AS n FROM hits WHERE k=? AND ts>?", (key, (now() - dt.timedelta(seconds=secs)).isoformat())).fetchone()["n"]
        if cnt >= n: c.close(); return True
        c.execute("INSERT INTO hits(k,ts) VALUES(?,?)", (key, now().isoformat())); c.execute("DELETE FROM hits WHERE ts<?", ((now() - dt.timedelta(hours=1)).isoformat(),))
        c.commit(); c.close(); return False
    except Exception: return False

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
CAN = {"triage": {"admin", "doctor", "clinician", "nurse"}, "sign_triage": {"admin", "doctor", "clinician"}, "sign_rx": {"admin", "pharmacist"}, "stock": {"admin", "pharmacist"}}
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
    if not c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): c.close(); raise HTTPException(404, "User not found")
    c.execute("UPDATE users SET role=? WHERE email=?", (b.role, email)); c.commit(); c.close()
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
    if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}", email): raise HTTPException(422, "Enter a valid email address.")
    if limited("ip" + (request.client.host if request.client else "?"), 10, 600) or limited("em" + email, 3, 600): raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
    c = db(); u = c.execute("SELECT status FROM users WHERE email=?", (email,)).fetchone()
    if not u:
        if not (req.attest and len(req.name.strip()) >= 3 and len(req.licence.strip()) >= 3):
            c.close(); raise HTTPException(422, f"First time? Enter your name and licence number, and confirm you are {MIN_AGE}+ and an authorised healthcare professional.")
        adm = email in ADMINS
        c.execute("INSERT INTO users(email,name,licence,role,status,created) VALUES(?,?,?,?,?,?)", (email, req.name.strip()[:80], req.licence.strip()[:40], "admin" if adm else (req.role if req.role in ("doctor", "nurse", "pharmacist") else "nurse"), "approved" if adm else "pending", now().isoformat()))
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
        c.execute("INSERT INTO users(email,name,licence,role,status,created) VALUES(?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET status='approved', role='admin'", (email, "Admin", "n/a", "admin", "approved", now().isoformat()))
    else:
        o, bad = c.execute("SELECT * FROM otp WHERE email=?", (email,)).fetchone(), HTTPException(401, "Invalid or expired code.")
        if not o or o["expires"] < now().isoformat() or o["attempts"] >= 5: c.close(); raise bad
        c.execute("UPDATE otp SET attempts=attempts+1 WHERE email=?", (email,))
        if not hmac.compare_digest(o["code_hash"], sha(email + given)): c.commit(); c.close(); raise bad
        c.execute("DELETE FROM otp WHERE email=?", (email,))
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(token_hash,email,expires) VALUES(?,?,?)", (sha(tok), email, (now() + dt.timedelta(hours=12)).isoformat()))
    u = dict(c.execute("SELECT email,name,role,status FROM users WHERE email=?", (email,)).fetchone()); c.commit(); c.close()
    response.set_cookie("mf_session", tok, max_age=43200, httponly=True, samesite=SAMESITE, secure=SAMESITE == "none" or os.getenv("COOKIE_SECURE") == "1")
    return u

@app.get("/auth/me")
def me(request: Request):
    if not AUTH_ON: return {"email": "local@dev", "name": "Local dev", "role": "admin", "status": "approved", "clinic": setting("clinic_name")}
    row = session_row(request)
    if not row: raise HTTPException(401, "Please sign in")
    return {**{k: row[k] for k in ("email", "name", "role", "status")}, "clinic": setting("clinic_name")}

@app.post("/auth/logout")
def logout(request: Request, response: Response):
    tok = request.cookies.get("mf_session")
    if tok: c = db(); c.execute("DELETE FROM sessions WHERE token_hash=?", (sha(tok),)); c.commit(); c.close()
    response.delete_cookie("mf_session"); return {"ok": True}

@app.get("/admin/users")
def admin_users(a=Depends(admin)):
    c = db(); r = [dict(x) for x in c.execute("SELECT email,name,licence,role,status,created FROM users ORDER BY created DESC")]; c.close(); return r

@app.post("/admin/users/{email}/{action}")
def admin_set(email: str, action: str, a=Depends(admin)):
    if action not in ("approve", "block"): raise HTTPException(404, "Unknown action")
    c = db(); c.execute("UPDATE users SET status=? WHERE email=?", ("approved" if action == "approve" else "blocked", email.lower())); c.commit(); c.close()
    log("admin", f"{action} {email}", {}, {}, "Done", None, actor=a["email"]); return {"ok": True}

# ---------------------------------------------------------------- Module 1: triage + SOAP
class Intake(BaseModel):
    text: str = Field(max_length=6000)
    ward: str = "Unspecified"
    age: int | None = None

def vitals_of(t):
    g = lambda p: re.search(p, t, re.I)
    v, bp = {}, g(r"(?:bp|blood pressure)\D{0,5}(\d{2,3})\s*/\s*(\d{2,3})")
    if bp: v["BP"] = f"{bp[1]}/{bp[2]}"; v["_sbp"] = int(bp[1])
    for key, p in [("HR", r"(?:hr|pulse|heart rate)\D{0,5}(\d{2,3})"), ("Temp", r"temp(?:erature)?\D{0,5}(\d{2}(?:\.\d)?)"), ("SpO2", r"spo2\D{0,5}(\d{2,3})"), ("RR", r"(?:rr|resp(?:iratory)? rate)\D{0,5}(\d{2})")]:
        m = g(p)
        if m: v[key] = float(m[1])
    return v

@app.post("/analyze-intake")
def analyze_intake(req: Intake, bg: BackgroundTasks, u=Depends(user)):
    need(u, "triage")
    t = redact(req.text.strip()); low = t.lower()
    if len(t) < 10: raise HTTPException(422, "Enter at least a short symptom description.")
    v = vitals_of(t)
    syms = [k for k, p in SYMP.items() if re.search(p, low)]
    dur = re.search(r"(?:for|since|x|past)\s+(\d+|a|one|two|three)\s*(minute|min|hour|day|week|month)s?", low)
    cc = t.split(".")[0][:140]
    ai = llm_json('Extract from this patient intake as JSON {"chief_complaint":str,"duration":str,"symptoms":[str]}. Do not diagnose.\n' + t)
    src = "LLM + regex" if ai else "Rule-based extractor (" + ("no API key" if not GKEY else "Gemini call failed: " + (LLM["err"] or "unknown")) + ")"
    if ai:
        cc = ai.get("chief_complaint") or cc
        syms = sorted(set(syms) | {s.lower() for s in ai.get("symptoms", []) if s.lower() in SYMP})
    duration = (ai or {}).get("duration") or (f"{dur[1]} {dur[2]}(s)" if dur else "not stated")
    flags = [f"Red flag: {k}" for k, p in RED.items() if re.search(p, low)]
    if v.get("SpO2", 100) < 92: flags.append(f"Red flag: SpO2 {int(v['SpO2'])}% (<92%)")
    ag = req.age if req.age is not None else 30   # age-specific limits: children differ from adults (verify against your paediatric triage guideline)
    sbp_lo, hr_hi, rr_hi = (70 + 2 * ag if ag < 12 else 90), (180 if ag < 5 else 150 if ag < 12 else 130), (50 if ag < 5 else 40 if ag < 12 else 30)
    if v.get("_sbp", 200) < sbp_lo: flags.append(f"Red flag: systolic BP {v['_sbp']} (<{sbp_lo} for age {ag})")
    if v.get("HR", 80) > hr_hi: flags.append(f"Red flag: HR {int(v['HR'])} (>{hr_hi} for age {ag})")
    if v.get("RR", 16) > rr_hi: flags.append(f"Red flag: RR {int(v['RR'])} (>{rr_hi} for age {ag})")
    urg = [f"Urgent: {k}" for k, p in URG.items() if re.search(p, low)]
    if v.get("Temp", 37) >= 39.5: urg.append(f"Urgent: Temp {v['Temp']}C (>=39.5)")
    if v.get("SpO2", 100) < 95 and not flags: urg.append("Urgent: SpO2 <95%")
    level = "Emergency" if flags else "Urgent" if urg or len(syms) >= 3 else "Routine"
    cluster, cicd = next(((n, i) for n, s, i in CLUSTERS if s <= set(syms)), ("Other / unclustered", None))
    icd = [{"code": cicd, "label": cluster, "basis": "symptom cluster (suggestive only)"}] if cicd else []
    icd += [{"code": SYMP_ICD[s], "label": s, "basis": "symptom"} for s in syms if s in SYMP_ICD][:4]
    vit = {k: val for k, val in v.items() if not k.startswith("_")}
    plan = {"Emergency": "Immediate clinician review. Activate emergency pathway, secure airway/IV access, continuous monitoring.",
            "Urgent": "Clinician review within 30-60 min. Repeat vitals in 15 min; start oral/IV rehydration if indicated.",
            "Routine": "Standard consultation queue. Symptomatic care, safety-net advice and follow-up in 48-72 h if not improving."}[level]
    if cluster.startswith(("Acute", "Fever + bleeding")): plan += " Isolate per IPC protocol and notify the surveillance focal person."
    soap = {"S": f"Chief complaint: {cc}. Duration: {duration}. Symptoms: {', '.join(syms) or 'none extracted'}." + (f" Age {req.age}." if req.age else ""),
            "O": ", ".join(f"{k} {val:g}" if isinstance(val, float) else f"{k} {val}" for k, val in vit.items()) or "No vitals recorded: obtain before triage is final.",
            "A": f"Triage: {level}. Suggestive cluster: {cluster}. Differential requires clinician confirmation.", "P": plan}
    out = {"triage": level, "red_flags": flags + urg, "soap": soap, "icd10": icd, "vitals": vit, "cluster": cluster, "extraction_source": src}
    c = db(); c.execute("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs) VALUES(?,?,?,?,?,?)", (now().isoformat(), req.ward, cluster, cicd or "", ",".join(syms), "")); c.commit(); c.close()
    check_alerts() if os.getenv("VERCEL") else bg.add_task(check_alerts)   # serverless may freeze after the response, so run inline there
    out["audit_id"] = log("triage", t, {"extraction": src, "symptoms": syms, "vitals": vit, "result": dict(out)}, {"level": level, "flags": flags + urg}, actor=u["email"])
    return out

# ---------------------------------------------------------------- Module 2: pharmacy auditor
class Rx(BaseModel):
    prescription: str = Field(max_length=4000)
    age: int
    weight_kg: float | None = None
    allergies: str = ""
    current_meds: str = ""
    ward: str = "Unspecified"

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
    out = {"risk": risk, "score": score, "findings": F, "parsed": items, "counselling": [{"name": FORM[i["drug"]]["name"].replace("-", " ").title(), "use": use_for(FORM[i["drug"]]["cls"]), "tips": tips_for(FORM[i["drug"]]["cls"])} for i in items if i["drug"]], "whatsapp": "\n".join(msg), "clearance": {"Green": "Cleared for dispensing", "Amber": "Pharmacist review required", "Red": "HOLD: do not dispense until prescriber contacted"}[risk]}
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
    c = db(); r = c.execute("SELECT kind FROM audit WHERE id=?", (rid,)).fetchone(); c.close()
    if not r or r["kind"] not in ("triage", "prescription"): raise HTTPException(404, "Record not found")
    need(u, "sign_triage" if r["kind"] == "triage" else "sign_rx")
    if s.decision not in ("Approved", "Rejected"): raise HTTPException(422, "Decision must be Approved or Rejected")
    c = db(); rec = c.execute("SELECT actor,rules FROM audit WHERE id=?", (rid,)).fetchone(); v = sign_state(c).get(rid); prior = [x["actor"] for x in c.execute("SELECT actor FROM audit WHERE kind='sign-off' AND ref=?", (rid,))]; c.close()
    if u["email"] in prior: raise HTTPException(422, "You already signed this record.")
    if v and v["state"] in ("done", "rejected"): raise HTTPException(422, "This record is already finalised.")
    red = r["kind"] == "prescription" and json.loads(rec["rules"] or "{}").get("risk") == "Red" and setting("two_person") != "0"
    if red and s.decision == "Approved" and rec["actor"] == u["email"]: raise HTTPException(403, "Two-person rule: the person who ran this check cannot approve it.")
    return {"id": log("sign-off", f"Clinician: {u['name']} (licence {u.get('licence', 'n/a')})", {}, {}, s.decision, rid, actor=u["email"])}

@app.get("/audit-log")
def audit_log(u=Depends(user)):
    c = db(); rows = [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")]; st = sign_state(c); c.close()
    signed = {r["ref"]: r for r in rows if r["kind"] == "sign-off"}
    prev, ok = None, True
    for r in reversed(rows):
        if prev and r["prev"] != prev: ok = False
        prev = r["hash"]
    for r in rows:
        v = st.get(r["id"])
        if r["kind"] in ("triage", "prescription") and v:
            r["status"] = f"Rejected ({v['rejecter']})" if v["state"] == "rejected" else f"Approved ({', '.join(v['approvers'])})" if v["state"] == "done" else f"Awaiting 2nd approval ({', '.join(v['approvers'])} signed)"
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
    if limited("fam" + (request.client.host if request.client else "?"), 40, 600): raise HTTPException(429, "Too many checks. Please wait a few minutes.")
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
    if limited("fs" + (request.client.host if request.client else "?"), 10, 600): raise HTTPException(429, "Too many scans. Please wait a few minutes.")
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
    c = db(); r = c.execute("SELECT * FROM audit WHERE id=? AND kind IN ('triage','prescription')", (rid,)).fetchone()
    sgs = [dict(x) for x in c.execute("SELECT ts,input,status FROM audit WHERE kind='sign-off' AND ref=? ORDER BY id", (rid,))]; c.close()
    res = json.loads(r["ai"] or "{}").get("result") if r else None
    if not res: raise HTTPException(404, "No printable result for this record (older records have none).")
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
        story += [Paragraph(f'<font color="{hx}"><b>Pharmacist Safety Clearance: {escape(str(lvl))} ({res["score"]}/100)</b></font>', st["Heading2"]), P(res["clearance"]), Paragraph("Findings", st["Heading3"])]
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
    c = db(); rows = [dict(r) for r in c.execute("SELECT id,ts,ai FROM audit WHERE kind='triage' AND ts>? ORDER BY id DESC", ((now() - dt.timedelta(hours=24)).isoformat(),))]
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

@app.get("/overview")
def overview(u=Depends(user)):
    """Today-at-a-glance numbers for the Home tab (last 24 h)."""
    ls = last_scan()
    if not ls or ls < (now() - dt.timedelta(minutes=10)).isoformat(): check_alerts()
    c = db(); rows = [dict(r) for r in c.execute("SELECT id,kind,rules FROM audit WHERE ts>? ORDER BY id", ((now() - dt.timedelta(hours=24)).isoformat(),))]
    st = sign_state(c); signed = {k for k, v in st.items() if v["state"] in ("done", "rejected")}; c.close()
    tri, rx, pend = Counter(), Counter(), 0
    for r in rows:
        ru = json.loads(r["rules"] or "{}")
        if r["kind"] == "triage": tri[ru.get("level")] += 1
        if r["kind"] == "prescription": rx[ru.get("risk")] += 1
        if r["kind"] in ("triage", "prescription") and r["id"] not in signed: pend += 1
    pu = 0
    if u["role"] == "admin":
        c = db(); pu = c.execute("SELECT COUNT(*) AS n FROM users WHERE status='pending'").fetchone()["n"]; c.close()
    return {"triage": dict(tri), "rx": dict(rx), "pending": pend, "pending_users": pu, "stock_alerts": len([i for i in stock_issues() if i["status"] != "empty"]), "alerts": len(surveillance_stats(u)["alerts"])}

@app.get("/family")
def family_page(): return FileResponse(BASE / "family.html")

@app.post("/admin/issue-code/{email}")
def admin_code(email: str, a=Depends(admin)):
    email, c = email.lower(), db()
    if not c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): c.close(); raise HTTPException(404, "User not found")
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
DEFAULTS = {"clinic_name": "", "alert_min_cases": "5", "alert_ratio": "2", "alert_webhook_url": "", "alert_emails": "", "two_person": "1"}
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
    vals = {"clinic_name": s.clinic_name.strip(), "alert_min_cases": str(s.alert_min_cases), "alert_ratio": str(s.alert_ratio), "alert_webhook_url": url, "alert_emails": ",".join(emails), "two_person": "1" if s.two_person else "0"}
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

@app.post("/stock/{sid}/adjust")
def stock_adjust(sid: int, b: AdjustIn, u=Depends(user)):
    need(u, "stock")
    c = db(); r = c.execute("SELECT drug,qty FROM stock WHERE id=? AND removed=0", (sid,)).fetchone()
    if not r: c.close(); raise HTTPException(404, "Batch not found")
    if b.delta == 0 or r["qty"] + b.delta < 0: c.close(); raise HTTPException(422, "That would take the quantity below zero.")
    c.execute("UPDATE stock SET qty=qty+? WHERE id=?", (b.delta, sid)); c.commit(); c.close()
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

@app.get("/formulary")
def formulary(u=Depends(user)): return {"drugs": len(FORM), "interaction_rules": len(INTER), "names": sorted(FORM)}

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
