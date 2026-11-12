"""MedFlow Sentinel - clinical decision support & administrative automation.
Requires licensed clinician sign-off. LLM (optional, Gemini) only EXTRACTS text;
all urgency, dose, interaction, allergy and duplicate checks are deterministic Python."""
import os, re, json, random, sqlite3, hashlib, datetime as dt
from collections import Counter
from pathlib import Path
import requests
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

load_dotenv()
BASE = Path(__file__).parent
DB = Path(os.getenv("DB_PATH", BASE / "medflow.db"))
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))  # Supabase / any Postgres; otherwise SQLite
if PG:
    import psycopg
    from psycopg.rows import dict_row
GKEY, GMODEL = os.getenv("GEMINI_API_KEY"), os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
app = FastAPI(title="MedFlow Sentinel")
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
# name: class, adult max mg/day, paediatric max mg/kg/day, aliases, note
FORM = {
 "paracetamol": ("Analgesic/antipyretic", 4000, 75, ["acetaminophen", "panadol"], ""), "ibuprofen": ("NSAID", 2400, 40, ["brufen"], ""),
 "diclofenac": ("NSAID", 150, None, ["voltaren"], ""), "aspirin": ("NSAID", 4000, None, [], ""), "amoxicillin": ("Penicillin", 3000, 90, ["amoxil"], ""),
 "ciprofloxacin": ("Fluoroquinolone", 1500, None, ["cipro"], ""), "metronidazole": ("Nitroimidazole", 2400, 30, ["flagyl"], ""),
 "azithromycin": ("Macrolide", 500, 12, ["zithromax"], ""), "clarithromycin": ("Macrolide", 1000, None, [], ""),
 "artemether-lumefantrine": ("Antimalarial (ACT)", None, None, ["coartem", "artemether"], "Weight-banded regimen: verify against national malaria guideline"),
 "warfarin": ("Anticoagulant", 10, None, [], "Narrow therapeutic index: INR monitoring"), "metformin": ("Biguanide", 3000, None, ["glucophage"], ""),
 "amlodipine": ("Calcium-channel blocker", 10, None, [], ""), "lisinopril": ("ACE inhibitor", 40, None, [], ""), "losartan": ("ARB", 100, None, [], ""),
 "simvastatin": ("Statin", 40, None, [], ""), "tramadol": ("Opioid", 400, None, [], ""), "sertraline": ("SSRI", 200, None, [], ""), "omeprazole": ("PPI", 40, None, [], "")}
FORM = {k: dict(name=k, cls=v[0], adult=v[1], ped=v[2], alias=v[3], note=v[4]) for k, v in FORM.items()}
INTER = [("Anticoagulant", "NSAID", "Red", "Major bleeding risk"), ("warfarin", "metronidazole", "Red", "Metronidazole sharply raises INR"),
 ("warfarin", "ciprofloxacin", "Amber", "Raised INR: monitor closely"), ("simvastatin", "clarithromycin", "Red", "Rhabdomyolysis risk: withhold statin"),
 ("tramadol", "sertraline", "Red", "Serotonin syndrome and seizure risk"), ("ACE inhibitor", "ARB", "Red", "Dual RAS blockade: hyperkalaemia / AKI"),
 ("ACE inhibitor", "NSAID", "Amber", "Blunted BP control, AKI risk"), ("ARB", "NSAID", "Amber", "Blunted BP control, AKI risk"),
 ("metformin", "ciprofloxacin", "Amber", "Dysglycaemia risk"), ("amlodipine", "simvastatin", "Amber", "Limit simvastatin to 20 mg/day")]
ALLERGY = {"penicillin": "Penicillin", "sulfa": "Sulfonamide", "nsaid": "NSAID", "aspirin": "NSAID", "ibuprofen": "NSAID", "quinolone": "Fluoroquinolone", "macrolide": "Macrolide"}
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
          "CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit FOR EACH ROW EXECUTE FUNCTION audit_immutable()"]
SQLITE_DDL = """CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref INTEGER, prev TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS surv(id INTEGER PRIMARY KEY, ts TEXT, ward TEXT, cluster TEXT, icd TEXT, symptoms TEXT, drugs TEXT);
    CREATE TRIGGER IF NOT EXISTS no_upd BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS no_del BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;"""

def init():
    c = db()
    if PG:
        for stmt in PG_DDL: c.execute(stmt)
    else: c.c.executescript(SQLITE_DDL)
    if not c.execute("SELECT 1 FROM surv").fetchone():
        random.seed(7); rows = []
        base = {n: b for n, b in zip([x[0] for x in CLUSTERS], [0.1, 1.0, 0.5, 4.0, 3.0])}
        icd = {x[0]: x[2] for x in CLUSTERS}
        for d in range(28, -1, -1):
            for cl, b in base.items():
                n = max(0, round(random.gauss(b, b ** .5))) + (random.randint(3, 5) if cl.startswith("Acute") and d <= 4 else 0)
                for _ in range(n):
                    w = "Mushin" if cl.startswith("Acute") and d <= 4 else random.choice(["Ikeja", "Surulere", "Alimosho", "Kosofe", "Mushin"])
                    rows.append(((now() - dt.timedelta(days=d)).isoformat(), w, cl, icd[cl], "", ""))
        c.many("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs) VALUES(?,?,?,?,?,?)", rows)
    c.commit(); c.close()

def log(kind, inp, ai, rules, status="Pending clinician sign-off", ref=None):
    c = db()
    if PG: c.execute("LOCK TABLE audit IN EXCLUSIVE MODE")  # serialise writers so the hash chain stays linear
    last = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone(); prev = last["hash"] if last else "GENESIS"
    ts, body = now().isoformat(), json.dumps([kind, inp, ai, rules, status, ref], sort_keys=True, default=str)
    h = hashlib.sha256((prev + ts + body).encode()).hexdigest()
    cur = c.execute("INSERT INTO audit(ts,kind,input,ai,rules,status,ref,prev,hash) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id",
                    (ts, kind, inp, json.dumps(ai, default=str), json.dumps(rules, default=str), status, ref, prev, h))
    i = cur.fetchone()["id"]; c.commit(); c.close(); return i

def llm_json(prompt):
    if not GKEY: return None
    try:
        r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{GMODEL}:generateContent?key={GKEY}", timeout=25,
            json={"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"responseMimeType": "application/json", "temperature": 0}})
        return json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])
    except Exception:
        return None

# ---------------------------------------------------------------- Module 1: triage + SOAP
class Intake(BaseModel):
    text: str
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
def analyze_intake(req: Intake):
    t, low = req.text.strip(), req.text.lower()
    if len(t) < 10: raise HTTPException(422, "Enter at least a short symptom description.")
    v = vitals_of(t)
    syms = [k for k, p in SYMP.items() if re.search(p, low)]
    dur = re.search(r"(?:for|since|x|past)\s+(\d+|a|one|two|three)\s*(hour|day|week|month)s?", low)
    cc = t.split(".")[0][:140]
    ai = llm_json('Extract from this patient intake as JSON {"chief_complaint":str,"duration":str,"symptoms":[str]}. Do not diagnose.\n' + t)
    src = "LLM + regex" if ai else "Rule-based extractor (no API key)"
    if ai:
        cc = ai.get("chief_complaint") or cc
        syms = sorted(set(syms) | {s.lower() for s in ai.get("symptoms", []) if s.lower() in SYMP})
    duration = (ai or {}).get("duration") or (f"{dur[1]} {dur[2]}(s)" if dur else "not stated")
    flags = [f"Red flag: {k}" for k, p in RED.items() if re.search(p, low)]
    if v.get("SpO2", 100) < 92: flags.append(f"Red flag: SpO2 {int(v['SpO2'])}% (<92%)")
    if v.get("_sbp", 120) < 90: flags.append(f"Red flag: systolic BP {v['_sbp']} (<90)")
    if v.get("HR", 80) > 130: flags.append(f"Red flag: HR {int(v['HR'])} (>130)")
    if v.get("RR", 16) > 30: flags.append(f"Red flag: RR {int(v['RR'])} (>30)")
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
    out["audit_id"] = log("triage", t, {"extraction": src, "symptoms": syms, "vitals": vit}, {"level": level, "flags": flags + urg})
    return out

# ---------------------------------------------------------------- Module 2: pharmacy auditor
class Rx(BaseModel):
    prescription: str
    age: int
    weight_kg: float | None = None
    allergies: str = ""
    current_meds: str = ""
    ward: str = "Unspecified"

def find_drug(low):
    return next((d for n, d in FORM.items() if n in low or any(a in low for a in d["alias"])), None)

def parse_rx(text):
    items = []
    for line in filter(str.strip, re.split(r"[\n;]+", text)):
        low, d = line.lower(), find_drug(line.lower())
        mg, du = re.search(r"(\d+(?:\.\d+)?)\s*(mg|g)\b", low), re.search(r"(\d+)\s*(day|week)", low)
        f = next((n for p, n in FREQ if re.search(p, low)), None)
        ev = re.search(r"every\s*(\d+)\s*h", low)
        if ev: f = round(24 / int(ev[1]))
        items.append({"raw": line.strip(), "drug": d["name"] if d else None, "strength_mg": float(mg[1]) * (1000 if mg[2] == "g" else 1) if mg else None,
                      "freq_per_day": f, "duration_days": int(du[1]) * (7 if du[2] == "week" else 1) if du else None})
    return items

@app.post("/audit-prescription")
def audit_prescription(req: Rx):
    llm = llm_json('Parse this prescription into JSON {"items":[{"raw":str,"drug":str,"strength_mg":number,"freq_per_day":int,"duration_days":int}]}. Parse only; never infer doses.\n' + req.prescription)
    items = parse_rx(req.prescription)
    if llm and isinstance(llm.get("items"), list) and len(llm["items"]) == len(items):
        for a, b in zip(items, llm["items"]):
            for k in ("strength_mg", "freq_per_day", "duration_days"): a[k] = a[k] or b.get(k)
    cur = [d for d in FORM.values() if d["name"] in req.current_meds.lower() or any(a in req.current_meds.lower() for a in d["alias"])]
    rx = [FORM[i["drug"]] for i in items if i["drug"]]
    allm, F = rx + [d for d in cur if d not in rx], []
    add = lambda sev, cat, msg: F.append({"severity": sev, "category": cat, "message": msg})
    for i in items:
        d = FORM.get(i["drug"] or "")
        if not d: add("Amber", "Formulary", f"'{i['raw']}' not recognised in formulary: manual verification required."); continue
        if d["note"]: add("Amber", "Note", f"{d['name'].title()}: {d['note']}.")
        if not i["strength_mg"] or not i["freq_per_day"]: add("Amber", "Completeness", f"{d['name'].title()}: strength or frequency missing; cannot verify daily dose."); continue
        daily = i["strength_mg"] * i["freq_per_day"]; i["daily_mg"] = daily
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
    for n, d in enumerate(allm):
        for e in allm[n + 1:]:
            if d["name"] == e["name"]: add("Red", "Duplicate", f"{d['name'].title()} appears more than once.")
            elif d["cls"] == e["cls"]: add("Amber", "Duplicate class", f"{d['name'].title()} + {e['name'].title()}: same class ({d['cls']}).")
            kd, ke = (d["name"], d["cls"]), (e["name"], e["cls"])
            for a, b, sev, msg in INTER:
                if (a in kd and b in ke) or (b in kd and a in ke):
                    add(sev, "Interaction", f"{d['name'].title()} + {e['name'].title()}: {msg}.")
    reds, ambers = sum(f["severity"] == "Red" for f in F), sum(f["severity"] == "Amber" for f in F)
    risk = "Red" if reds else "Amber" if ambers else "Green"
    score = min(100, reds * 40 + ambers * 12)
    slots = {1: ["Morning"], 2: ["Morning", "Night"], 3: ["Morning", "Afternoon", "Night"], 4: ["Morning", "Afternoon", "Evening", "Night"]}
    msg = ["*Your Medication Plan* \U0001F48A", ""]
    for s in ("Morning", "Afternoon", "Evening", "Night"):
        lines = [f"- {i['drug'].title()} {i['strength_mg']:g} mg" + (f" (for {i['duration_days']} days)" if i["duration_days"] else "") for i in items if i["drug"] and i["freq_per_day"] and s in slots.get(i["freq_per_day"], [])]
        if lines: msg += [ICON[s] + " *" + s + "*"] + lines + [""]
    msg += ["Take with water; finish the full course unless your pharmacist says otherwise.", "Stop and call us if you get rash, swelling, or trouble breathing.", "_Reviewed by your pharmacist. Questions? Reply here._"]
    out = {"risk": risk, "score": score, "findings": F, "parsed": items, "whatsapp": "\n".join(msg), "clearance": {"Green": "Cleared for dispensing", "Amber": "Pharmacist review required", "Red": "HOLD: do not dispense until prescriber contacted"}[risk]}
    c = db(); c.execute("INSERT INTO surv(ts,ward,cluster,icd,symptoms,drugs) VALUES(?,?,?,?,?,?)", (now().isoformat(), req.ward, "Rx only", "", "", ",".join(sorted({d['cls'] for d in rx})))); c.commit(); c.close()
    out["audit_id"] = log("prescription", req.prescription, {"parsed": items, "llm_used": bool(llm)}, {"risk": risk, "findings": F})
    return out

# ---------------------------------------------------------------- Module 2b: prescription scanner (vision transcription only)
class Scan(BaseModel):
    data: str          # base64 file contents
    mime: str
    name: str = "upload"

@app.post("/scan-prescription")
def scan_prescription(req: Scan):
    if not GKEY: raise HTTPException(503, "Scanning needs GEMINI_API_KEY to be set on the server.")
    if req.mime not in ("image/jpeg", "image/png", "image/webp", "application/pdf"): raise HTTPException(415, "Upload a JPG, PNG, WebP or PDF.")
    if len(req.data) > 10_000_000: raise HTTPException(413, "File too large (max about 7 MB).")
    prompt = ('Transcribe the medication prescription in this file. Return JSON {"prescription_text":str,"age":number|null,"weight_kg":number|null,"allergies":str|null}. '
              'prescription_text: one medication per line, copied EXACTLY as written (drug, strength, frequency, duration). Do not correct, complete or infer anything. '
              'Mark any word you cannot read as [illegible]. If there is no prescription, return an empty prescription_text.')
    try:
        r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{GMODEL}:generateContent?key={GKEY}", timeout=60,
            json={"contents": [{"parts": [{"text": prompt}, {"inline_data": {"mime_type": req.mime, "data": req.data}}]}],
                  "generationConfig": {"responseMimeType": "application/json", "temperature": 0}})
        out = json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])
    except Exception:
        raise HTTPException(502, "Could not read the file. Try a clearer, well-lit photo or a text-based PDF.")
    text = (out.get("prescription_text") or "").strip()
    if not text: raise HTTPException(422, "No prescription text found in this file.")
    aid = log("scan", f"{req.name[:80]} ({req.mime}, {len(req.data) * 3 // 4096} KB; file not stored)", {"model": GMODEL}, {"chars": len(text), "illegible": text.count("[illegible]")})
    return {"prescription_text": text, "age": out.get("age"), "weight_kg": out.get("weight_kg"), "allergies": out.get("allergies"), "illegible": text.count("[illegible]"), "audit_id": aid}

# ---------------------------------------------------------------- Module 3: surveillance
@app.get("/surveillance-stats")
def surveillance_stats():
    c = db(); rows = c.execute("SELECT * FROM surv").fetchall(); c.close()
    today, days = now(), [(now() - dt.timedelta(days=i)).date() for i in range(13, -1, -1)]
    age = lambda r: (today - dt.datetime.fromisoformat(r["ts"])).days
    trend, alerts, cl = {}, [], {r["cluster"] for r in rows if r["cluster"] != "Rx only"}
    for name in cl:
        mine = [r for r in rows if r["cluster"] == name]
        trend[name] = [sum(dt.datetime.fromisoformat(r["ts"]).date() == d for r in mine) for d in days]
        rec, base = sum(age(r) < 7 for r in mine), sum(7 <= age(r) < 28 for r in mine) / 3
        if rec >= max(5, 2 * base + 1):
            ward = Counter(r["ward"] for r in mine if age(r) < 7).most_common(1)[0][0]
            alerts.append({"cluster": name, "recent_7d": rec, "baseline_7d": round(base, 1), "ratio": round(rec / max(base, .5), 1), "hotspot_ward": ward,
                           "severity": "Critical" if "VHF" in name or "cholera" in name else "Elevated"})
    drugs = Counter(x for r in rows if r["drugs"] for x in r["drugs"].split(","))
    return {"total_encounters": len(rows), "alerts": sorted(alerts, key=lambda a: -a["ratio"]), "days": [d.strftime("%d %b") for d in days], "trend": trend,
            "icd_top": Counter(r["icd"] for r in rows if r["icd"]).most_common(6), "wards": Counter(r["ward"] for r in rows if age(r) < 7).most_common(5), "drug_classes": drugs.most_common(6)}

# ---------------------------------------------------------------- audit log + sign-off
class Sign(BaseModel):
    clinician: str
    decision: str = "Approved"

@app.post("/audit-log/{rid}/sign")
def sign(rid: int, s: Sign):
    c = db(); r = c.execute("SELECT kind FROM audit WHERE id=?", (rid,)).fetchone(); c.close()
    if not r or r["kind"] == "sign-off": raise HTTPException(404, "Record not found")
    if s.decision not in ("Approved", "Rejected") or len(s.clinician.strip()) < 3: raise HTTPException(422, "Clinician name and decision required")
    return {"id": log("sign-off", f"Clinician: {s.clinician.strip()}", {}, {}, s.decision, rid)}

@app.get("/audit-log")
def audit_log():
    c = db(); rows = [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")]; c.close()
    signed = {r["ref"]: r for r in rows if r["kind"] == "sign-off"}
    prev, ok = None, True
    for r in reversed(rows):
        if prev and r["prev"] != prev: ok = False
        prev = r["hash"]
    for r in rows:
        if r["kind"] != "sign-off": r["status"] = f"{signed[r['id']]['status']} ({signed[r['id']]['input'].replace('Clinician: ', '')})" if r["id"] in signed else r["status"]
    return {"chain_intact": ok, "rows": rows}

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
