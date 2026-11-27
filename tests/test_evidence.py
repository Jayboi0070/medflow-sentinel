"""Run from the project folder:  python -m unittest tests.test_evidence -v
No web server or API key is needed: the pure functions are loaded straight from main.py.
Not covered here (needs fastapi): HTTP-level tests of the endpoints and the browser screens."""
import json, os, re, sqlite3, unittest, datetime as dt
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = (ROOT / "main.py").read_text()
def part(a, b): return SRC[SRC.index(a):SRC.index(b)]

class HTTPException(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg
class App:
    def get(s, p): return lambda f: f
    post = get

def load():
    ns = dict(re=re, json=json, os=os, BASE=ROOT, dt=dt, HTTPException=HTTPException, app=App(), BaseModel=object, Field=lambda d=None, **k: d, Depends=lambda x: None, user=None,
              now=lambda: dt.datetime.now(dt.UTC).replace(tzinfo=None, microsecond=0), GKEY=None, LLM={"err": ""})
    exec(part("RED = {", "ALLERGY = {"), ns)
    exec(part("# ---- evidence engine start", "class Intake"), ns)
    exec(part("def vitals_of", "def measured_from"), ns)
    return ns

class Evidence(unittest.TestCase):
    ns = load()
    def test_every_span_is_the_exact_text(self):
        t = "58-year-old male, crushing chest pain for 40 minutes, sweating. BP 88/60, HR 124, SpO2 91%. Allergic to penicillin. Takes warfarin. Has diabetes."
        ev = self.ns["build_evidence"](t, 58)
        self.assertTrue(len(ev["items"]) >= 8)
        for i in ev["items"]: self.assertEqual(t[i["span"][0]:i["span"][1]], i["quote"])
        fields = {i["field"] for i in ev["items"]}
        self.assertTrue({"symptom", "duration", "measurement", "red_flag", "allergy", "medication", "history"} <= fields)
    def test_negated_symptoms_are_not_reported(self):
        ev = self.ns["build_evidence"]("No fever, no cough. Headache for 2 days.", 30)
        self.assertEqual(ev["symptoms"], ["headache"])
        self.assertIn("no fever", [i["value"] for i in ev["items"]])
    def test_contradiction_detected(self):
        ev = self.ns["build_evidence"]("Fever since yesterday but no fever now.", 30)
        self.assertTrue(any("fever" in c for c in ev["contradictions"]))
    def test_missing_information(self):
        ev = self.ns["build_evidence"]("My stomach hurts", None)
        for m in ("Duration of symptoms not stated", "No vital signs recorded", "Allergy status not stated", "Age not recorded"): self.assertIn(m, ev["missing"])
    def test_invented_symptom_is_unverified(self):
        text = "My child has fever for 2 days."
        ai = {"observations": [{"field": "symptom", "value": "seizure", "quote": "had a seizure last night", "basis": "reported"},
                               {"field": "symptom", "value": "fever", "quote": "fever for 2 days", "basis": "reported"},
                               {"field": "history", "value": "asthma", "quote": "My child", "basis": "inferred"}, "junk", {"field": "nonsense", "value": "x", "quote": "x"}]}
        out = self.ns["clean_ai"](ai, text, [])
        by = {o["value"]: o for o in out}
        self.assertEqual(by["seizure"]["state"], "unverified"); self.assertFalse(by["seizure"]["quote_verified"])
        self.assertEqual(by["fever"]["state"], "supported"); self.assertEqual(text[by["fever"]["span"][0]:by["fever"]["span"][1]], "fever for 2 days")
        self.assertEqual(by["asthma"]["state"], "unverified")      # inferred, not stated
        self.assertEqual(len(out), 3)                              # malformed entries dropped
    def test_malformed_ai_output_is_safe(self):
        for bad in (None, [], {"observations": "x"}, "text"): self.assertEqual(self.ns["clean_ai"](bad, "abc def", []), [])
    def test_ai_symptom_cannot_change_triage_without_evidence(self):
        ns = dict(self.ns); ns["llm_json"] = lambda p: {"chief_complaint": "x", "observations": [{"field": "symptom", "value": "bleeding", "quote": "bleeding from the gums", "basis": "reported"}]}
        exec(part("def analyse", "def intake_view"), ns)
        r = ns["analyse"]("I feel tired for 3 days.", 30)
        self.assertNotIn("bleeding", r["syms"]); self.assertEqual(r["level"], "Routine")
        self.assertTrue(any(i["state"] == "unverified" for i in r["items"]))
    def test_original_statement_is_not_changed_by_analysis(self):
        t = "Chest pain  and   sweating,\nBP 88/60"; ns = dict(self.ns); ns["llm_json"] = lambda p: None
        exec(part("def analyse", "def intake_view"), ns); ns["analyse"](t, 50); self.assertEqual(t, "Chest pain  and   sweating,\nBP 88/60")

class Vitals(unittest.TestCase):
    def ns_(self):
        ns = dict(Evidence.ns); ns["llm_json"] = lambda p: None; exec(part("def measured_from", "def intake_view"), ns); return ns
    M = lambda self, **k: dict(by="Nurse A", by_email="a@x.com", at="2026-11-20T10:05:00", **k)
    def test_measured_vitals_drive_triage_and_are_labelled(self):
        r = self.ns_()["analyse"]("I feel tired for 3 days.", 30, self.M(SpO2=90.0))
        self.assertEqual(r["level"], "Emergency"); it = [i for i in r["items"] if i["field"] == "measurement"]
        self.assertEqual((it[0]["source"], it[0]["basis"], it[0]["by_name"]), ("staff", "measured", "Nurse A")); self.assertIn("Measured by staff: SpO2 90", r["out"]["soap"]["O"])
    def test_measured_value_beats_the_story_and_the_conflict_is_flagged(self):
        r = self.ns_()["analyse"]("Dizzy for 2 days. BP 120/80.", 30, self.M(BP="80/50", _sbp=80))
        self.assertEqual(r["level"], "Emergency"); self.assertTrue(any("BP" in c and "differs" in c for c in r["contra"]))
        self.assertEqual(len([i for i in r["items"] if i["value"].startswith("BP")]), 1)
    def test_missing_vitals_are_named(self):
        r = self.ns_()["analyse"]("Headache for 2 days.", 30, self.M(HR=88.0))
        self.assertIn("Not measured: BP", r["missing"]); self.assertNotIn("Not measured: HR", r["missing"])
        self.assertIn("No vital signs recorded", self.ns_()["analyse"]("Headache for 2 days.", 30)["missing"])
    def test_item_ids_are_unique(self):
        r = self.ns_()["analyse"]("Fever for 2 days. BP 120/80. Takes panadol.", 30, self.M(BP="110/70", _sbp=110, Temp=38.5))
        ids = [i["id"] for i in r["items"]]; self.assertEqual(len(ids), len(set(ids)))
    def test_form_rules(self):
        fn = self.ns_()["measured_from"]; R = lambda **k: type("R", (), {**dict(bp_sys=None, bp_dia=None, hr=None, temp=None, spo2=None, rr=None, measured_at=""), **k})()
        u = {"name": "N", "email": "n@x.com"}
        for bad in (R(bp_sys=120), R(bp_sys=80, bp_dia=120)):
            with self.assertRaises(HTTPException): fn(bad, u)
        self.assertIsNone(fn(R(), u)); m = fn(R(spo2=97), u); self.assertEqual((m["SpO2"], m["by"]), (97.0, "N"))
        old = fn(R(hr=80, measured_at="2020-01-01T00:00:00Z"), u); self.assertNotEqual(old["at"][:4], "2020")   # implausible times are ignored

class Review(unittest.TestCase):
    def setUp(self):
        self.con = sqlite3.connect(":memory:"); self.con.row_factory = sqlite3.Row
        self.con.executescript("CREATE TABLE intake(id INTEGER PRIMARY KEY, ref TEXT, token TEXT, ts TEXT, actor TEXT, ward TEXT, age INTEGER, source TEXT, original TEXT, mask_count INTEGER, raw_hash TEXT, urgency TEXT, status TEXT, ai_source TEXT, result TEXT, evidence TEXT, missing TEXT, contradictions TEXT, audit_id INTEGER, reviewer TEXT, reviewed_ts TEXT, note TEXT, version INTEGER DEFAULT 1, follow_up TEXT);"
                               "CREATE TABLE intake_event(id INTEGER PRIMARY KEY, intake_id INTEGER, ts TEXT, actor TEXT, action TEXT, old_value TEXT, new_value TEXT, note TEXT);")
        ev = [{"id": 1, "field": "symptom", "value": "fever", "state": "supported"}, {"id": 2, "field": "symptom", "value": "seizure", "state": "unverified"}]
        self.con.execute("INSERT INTO intake(id,ref,ts,urgency,status,evidence,audit_id,version) VALUES(1,'MF-TEST','2026-01-01T00:00:00','Urgent','awaiting_review',?,7,1)", (json.dumps(ev),))
        self.logs, con = [], self.con
        class W:
            def execute(s, q, p=()): return con.execute(q, p)
            def commit(s): pass
            def close(s): pass
        def need(u, a):
            ok = {"triage": {"admin", "doctor", "nurse"}, "sign_triage": {"admin", "doctor"}}[a]
            if u["role"] not in ok: raise HTTPException(403, "role")
        ns = load(); ns.update(db=lambda: W(), need=need, log=lambda *a, **k: self.logs.append((a[0], a[1], a[4])))
        exec(part("def intake_event", "def finalize_intake"), ns); exec(part("class ReviewIn", "# ---- review end"), ns); self.ns = ns
    def go(self, role, action, ver, **kw):
        B = type("B", (), dict(action=action, version=ver, item_id=kw.get("item_id"), value=kw.get("value", ""), note=kw.get("note", ""), follow_up_hours=kw.get("hours")))
        return self.ns["intake_review"](1, B(), {"email": role + "@x.com", "name": role, "role": role})
    def err(self, *a, **k):
        try: self.go(*a, **k)
        except HTTPException as e: return e.code
        return None
    def row(self): return self.con.execute("SELECT * FROM intake WHERE id=1").fetchone()
    def test_cannot_approve_with_unverified_items(self): self.assertEqual(self.err("doctor", "approve", 1), 422)
    def test_nurse_cannot_decide_but_can_ask_for_clarification(self):
        self.assertEqual(self.err("nurse", "approve", 1), 403); self.assertEqual(self.err("nurse", "reject", 1, item_id=2), 403)
        self.go("nurse", "clarify", 1, note="How long?"); self.assertEqual(self.row()["status"], "awaiting_clarification")
    def test_full_flow_and_history(self):
        self.go("doctor", "open", 1); self.assertEqual(self.row()["status"], "in_progress")
        self.go("doctor", "reject", 2, item_id=2); self.go("doctor", "approve", 3, hours=12)
        r = self.row(); self.assertEqual(r["status"], "completed"); self.assertEqual(r["reviewer"], "doctor@x.com"); self.assertIsNotNone(r["follow_up"])
        self.assertEqual(json.loads(r["evidence"])[1]["state"], "rejected")
        self.assertTrue(any(k == "sign-off" and s == "Approved" for k, _, s in self.logs))
        self.assertEqual([e["action"] for e in self.con.execute("SELECT action FROM intake_event ORDER BY id")], ["open", "reject", "approve"])
        self.assertEqual(self.err("doctor", "confirm", 4, item_id=1), 422)             # approved records are locked
    def test_correction_needs_a_reason_and_keeps_the_original_value(self):
        self.assertEqual(self.err("doctor", "correct", 1, item_id=2, value="febrile convulsion"), 422)
        self.go("doctor", "correct", 1, item_id=2, value="febrile convulsion", note="Mother clarified")
        it = json.loads(self.row()["evidence"])[1]; self.assertEqual((it["value"], it["original_value"], it["state"]), ("febrile convulsion", "seizure", "corrected"))
    def test_stale_version_is_refused(self):
        self.go("doctor", "note", 1, note="first"); self.assertEqual(self.err("doctor", "note", 1, note="second"), 409)
    def test_reopen_needs_reason_and_logs_it(self):
        self.go("doctor", "reject", 1, item_id=2); self.go("doctor", "approve", 2)
        self.assertEqual(self.err("doctor", "reopen", 3), 422); self.go("doctor", "reopen", 3, note="Patient returned worse")
        self.assertEqual(self.row()["status"], "reassessment"); self.assertTrue(any(s == "Reopened" for _, _, s in self.logs))
    def test_audit_entries_carry_no_patient_text(self):
        self.go("doctor", "note", 1, note="free text note"); self.assertTrue(all("free text" not in str(l[1]) for l in self.logs))

if __name__ == "__main__": unittest.main()
