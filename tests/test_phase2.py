"""Phase 2 tests: migrations, clinic isolation, release gates and synthetic-data enforcement, encounters, data lifecycle.
Run: python -m unittest discover -s tests -t . -v      (needs only the standard library: no web server, no API key)
NOT covered: real HTTP requests, Postgres, the browser screens, load, penetration testing."""
import json, os, sqlite3, unittest, datetime as dt
from tests.helpers import build, old_schema, clinic2, user, W, Req, BG, HTTPException, CLOCK, SRC, ROOT

RV = lambda **k: type("B", (), {**dict(action="note", version=1, item_id=None, value="", note="", follow_up_hours=None), **k})()
EA = lambda **k: type("B", (), {**dict(action="handover", version=1, status="", note="", hours=None), **k})()
def code(f, *a, **k):
    try: f(*a, **k)
    except HTTPException as e: return e.code
    return None
def clock(h=0): CLOCK[0] = dt.datetime(2026, 12, 1, 9, 0, 0) + dt.timedelta(hours=h)

class Migration(unittest.TestCase):
    def test_upgrade_from_the_previous_release_keeps_everything(self):
        con, w, ns = build(migrate=False)
        con.execute("INSERT INTO users(email,name,licence,role,status,created) VALUES('a@x.com','A','L1','admin','approved','2026-01-01')")
        con.execute("INSERT INTO audit(ts,kind,input,ai,rules,status,prev,hash,actor) VALUES('2026-01-01T00:00:00','triage','intake MF-OLD','{}','{}','Pending','GENESIS','h1','a@x.com')")
        con.execute("INSERT INTO intake(ref,ts,actor,ward,age,source,original,urgency,status,version,follow_up) VALUES('MF-OLD1','2026-01-02T00:00:00','a@x.com','W',30,'typed','old statement one','Urgent','completed',3,'2026-02-01T00:00:00')")
        con.execute("INSERT INTO intake(ref,ts,actor,ward,age,source,original,urgency,status,version) VALUES('MF-OLD2','2026-01-03T00:00:00','a@x.com','W',30,'typed','old statement two','Routine','awaiting_review',1)")
        ns["migrate"](w)
        q = lambda s: [tuple(r) for r in con.execute(s)]
        self.assertEqual([r[0] for r in q("SELECT version FROM schema_version ORDER BY version")], [1, 2, 3, 4, 5])
        self.assertEqual(q("SELECT clinic_id FROM users"), [(1,)]); self.assertEqual(q("SELECT id FROM clinic"), [(1,)])
        self.assertEqual(q("SELECT DISTINCT clinic_id, synthetic FROM intake"), [(1, 1)]); self.assertEqual(len({r[0] for r in q("SELECT encounter_id FROM intake")}), 2)
        self.assertEqual(q("SELECT complaint, ts, follow_up_status FROM encounter ORDER BY id"), [("old statement one", "2026-01-02T00:00:00", "scheduled"), ("old statement two", "2026-01-03T00:00:00", "none")])
        self.assertEqual(q("SELECT COUNT(*) FROM patient_ref"), [(2,)])
        self.assertEqual(q("SELECT hash, clinic_id FROM audit"), [("h1", None)])      # immutable audit row untouched; NULL clinic = default clinic
        ns["migrate"](w); self.assertEqual(q("SELECT COUNT(*) FROM encounter"), [(2,)]); self.assertEqual(q("SELECT COUNT(*) FROM schema_version"), [(5,)])   # safe to run again
    def test_histories_are_immutable_at_database_level(self):
        con, w, ns = build(); c = w
        ns["enc_event"](c, 1, 1, "x@x.com", "created", {"a": 1}); ns["intake_event"](c, 1, "x@x.com", "open", None, {"status": "in_progress"}, None, 1)
        for table in ("encounter_event", "intake_event", "audit"):
            for stmt in (f"UPDATE {table} SET actor='evil'", f"DELETE FROM {table}"):
                if table == "audit": con.execute("INSERT INTO audit(ts,kind,prev,hash) VALUES('t','k','p','h')")
                with self.assertRaises(sqlite3.IntegrityError, msg=stmt): con.execute(stmt)
    def test_tampering_is_detected_by_the_hash_chain(self):
        con, w, ns = build(); ns["enc_event"](w, 5, 1, "a@x.com", "created", {"ref": "EN-1"}); ns["enc_event"](w, 5, 1, "a@x.com", "handover", {"action": "handover"})
        rows = lambda: [dict(r) for r in con.execute("SELECT ts,actor,kind,detail,prev,hash FROM encounter_event WHERE encounter_id=5 ORDER BY id")]
        self.assertTrue(ns["events_intact"](rows(), 5, True))
        con.execute("DROP TRIGGER encounter_event_no_update"); con.execute("UPDATE encounter_event SET actor='someone-else' WHERE kind='handover'")
        self.assertFalse(ns["events_intact"](rows(), 5, True))

class Isolation(unittest.TestCase):
    def setUp(self):
        clock(); self.con, self.w, self.ns = build(); clinic2(self.con, self.ns); U = lambda e, r, c: user(self.con, e, r, c)
        self.n1, self.d1, self.a1, self.p1 = U("n1@x.com", "nurse", 1), U("d1@x.com", "doctor", 1), U("a1@x.com", "admin", 1), U("p1@x.com", "pharmacist", 1)
        self.n2, self.d2, self.a2, self.p2 = U("n2@x.com", "nurse", 2), U("d2@x.com", "doctor", 2), U("a2@x.com", "admin", 2), U("p2@x.com", "pharmacist", 2)
        self.out = self.ns["analyze_intake"](Req(), BG(), self.n1); self.iid, self.eid = self.out["intake_id"], self.out["encounter_id"]
        self.ns["encounter_action"](self.eid, EA(action="pharmacy", status="pending", version=self.version()), self.p1)
    def version(self): return self.con.execute("SELECT version FROM encounter WHERE id=?", (self.eid,)).fetchone()[0]
    def test_clinic_two_cannot_see_or_change_clinic_one_records(self):
        n = self.ns
        self.assertEqual(n["intake_list"]("open", 30, 0, self.n2), []); self.assertEqual(n["encounters_list"]("all", 30, 0, self.n2), []); self.assertEqual(n["patients_list"](self.n2), [])
        self.assertEqual(n["queue"](self.n2), [])
        for call in (lambda: n["intake_get"](self.iid, self.n2), lambda: n["intake_review"](self.iid, RV(action="open"), self.d2), lambda: n["intake_review"](self.iid, RV(action="note", note="x"), self.n2),
                     lambda: n["intake_reanalyze"](self.iid, self.n2), lambda: n["encounter_get"](self.eid, self.n2), lambda: n["encounter_get"](self.eid, self.p2),
                     lambda: n["encounter_action"](self.eid, EA(note="hello"), self.n2), lambda: n["encounter_action"](self.eid, EA(action="close", note="x"), self.d2),
                     lambda: n["analyze_intake"](Req(encounter_id=self.eid), BG(), self.n2),
                     lambda: n["analyze_intake"](Req(patient_ref=self.con.execute("SELECT ref FROM patient_ref").fetchone()[0]), BG(), self.n2)):
            self.assertEqual(code(call), 404)
        self.assertEqual(n["overview_intake"](24, 2).get("open_review"), 0); self.assertEqual(n["overview_intake"](24, 1).get("open_review"), 1)
    def test_audit_trail_and_sign_off_are_per_clinic(self):
        n = self.ns; mine = [r["id"] for r in n["audit_log"](self.a1)["rows"]]; theirs = [r["id"] for r in n["audit_log"](self.a2)["rows"]]
        self.assertTrue(mine); self.assertFalse(set(mine) & set(theirs))
        aid = self.con.execute("SELECT audit_id FROM intake").fetchone()[0]; self.assertEqual(code(n["sign"], aid, type("S", (), {"decision": "Approved"})(), self.d2), 404)
        self.assertIn("AND \" + scope()", SRC[SRC.index("def report_pdf"):SRC.index("def report_pdf") + 900])   # PDFs are scoped the same way
    def test_team_administration_is_per_clinic(self):
        n = self.ns; emails = {u["email"] for u in n["admin_users"](self.a2)}; self.assertEqual(emails, {"n2@x.com", "d2@x.com", "a2@x.com", "p2@x.com"})
        for call in (lambda: n["admin_set"]("n1@x.com", "block", self.a2), lambda: n["admin_code"]("n1@x.com", self.a2), lambda: n["set_role"]("n1@x.com", type("B", (), {"role": "admin"})(), self.a2)): self.assertEqual(code(call), 404)
        self.assertEqual(self.con.execute("SELECT status, role FROM users WHERE email='n1@x.com'").fetchone()[:], ("approved", "nurse"))
    def test_there_is_no_way_to_create_a_second_clinic(self):
        self.assertIn("MULTI_CLINIC_READY = False", SRC); self.assertNotRegex(SRC, r'@app\.(get|post)\("[^"]*clinic[^"]*"')

class Gates(unittest.TestCase):
    def setUp(self):
        clock(); self.con, self.w, self.ns = build(); U = lambda e, r: user(self.con, e, r, 1)
        self.n, self.d, self.a, self.p = U("n@x.com", "nurse"), U("d@x.com", "doctor"), U("a@x.com", "admin"), U("p@x.com", "pharmacist"); self.G = lambda status="met", ev="Doc ref 2026/12": type("B", (), {"status": status, "evidence": ev})()
    def tearDown(self): os.environ.pop("REAL_DATA_ENABLE", None)
    def test_demo_mode_refuses_data_that_is_not_confirmed_synthetic(self):
        self.assertEqual(code(self.ns["analyze_intake"], Req(synthetic_ack=False), BG(), self.n), 422)
        self.assertEqual(code(self.ns["patient_create"], type("B", (), {"label": "x", "synthetic_ack": False})(), self.n), 422)
        for t in ("intake", "encounter", "patient_ref"): self.assertEqual(self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], 0)
        out = self.ns["analyze_intake"](Req(synthetic_ack=True), BG(), self.n); self.assertEqual(self.con.execute("SELECT synthetic FROM intake").fetchone()[0], 1)
    def test_real_mode_stays_closed_until_every_gate_is_met_by_the_right_people(self):
        n = self.ns; n["DATA_MODE"] = "real"
        self.assertEqual(code(n["analyze_intake"], Req(synthetic_ack=True), BG(), self.n), 403); ok, unmet = n["real_data_open"](); self.assertFalse(ok); self.assertGreaterEqual(len(unmet), 9)
        self.assertEqual(code(n["gate_set"], "pharmacist_rule_review", self.G(), self.a), 403)       # an admin cannot attest a pharmacist's review
        self.assertEqual(code(n["gate_set"], "legal_privacy_review", self.G(), self.d), 403)         # a doctor cannot attest the legal review
        self.assertEqual(code(n["gate_set"], "pharmacist_rule_review", self.G(ev="ok"), self.p), 422)  # evidence is required
        self.assertEqual(code(n["gate_set"], "nope", self.G(), self.p), 404)
        for gid, who in (("clinical_reviewer_appointed", self.d), ("pharmacist_rule_review", self.p), ("clinical_rule_review", self.d), ("legal_privacy_review", self.a), ("retention_policy_approved", self.a), ("security_review", self.a), ("dpa_ai_provider", self.a)): n["gate_set"](gid, self.G(), who)
        n["SET"]["retention_days"] = "30"; os.environ["REAL_DATA_ENABLE"] = "1"
        ok, unmet = n["real_data_open"](); self.assertFalse(ok); self.assertEqual(unmet, ["the clinical ruleset is not approved"])   # gates alone are not enough
        self.assertEqual(code(n["patient_create"], type("B", (), {"label": "", "synthetic_ack": True})(), self.n), 403)
        n["RULESET"].update(review_status="approved", reviewed_by="Pharm. A. Reviewer"); self.assertTrue(n["real_data_open"]()[0])
        out = n["analyze_intake"](Req(synthetic_ack=False), BG(), self.n); self.assertEqual(self.con.execute("SELECT synthetic FROM intake").fetchone()[0], 0)
        n["gate_set"]("security_review", self.G("revoked", ""), self.a); self.assertFalse(n["real_data_open"]()[0])                  # revoking closes it again
    def test_no_endpoint_can_approve_the_clinical_ruleset(self):
        self.assertNotRegex(SRC, r'RULESET\[[^\]]+\]\s*=[^=]'); self.assertNotRegex(SRC, r'RULESET\.update')
    def test_deadlines_are_policy_not_defaults(self):
        n = self.ns; n["analyze_intake"](Req(), BG(), self.n); clock(30)
        self.assertIsNone(n["sla_minutes"]("Urgent")); self.assertEqual(n["overview_intake"](24, 1)["overdue"], 0); self.assertFalse(n["overview_intake"](24, 1)["deadlines_set"])
        n["SET"]["sla_urgent"] = "60"; self.assertEqual(n["overview_intake"](24, 1)["overdue"], 1); self.assertTrue(n["intake_list"]("open", 30, 0, self.d)[0]["overdue"])

class Encounters(unittest.TestCase):
    def setUp(self):
        clock(); self.con, self.w, self.ns = build(); U = lambda e, r: user(self.con, e, r, 1)
        self.n, self.d, self.p, self.a = U("n@x.com", "nurse"), U("d@x.com", "doctor"), U("p@x.com", "pharmacist"), U("a@x.com", "admin")
        self.out = self.ns["analyze_intake"](Req(), BG(), self.n); self.eid, self.iid = self.out["encounter_id"], self.out["intake_id"]
    def v(self): return self.con.execute("SELECT version FROM encounter WHERE id=?", (self.eid,)).fetchone()[0]
    def iv(self): return self.con.execute("SELECT version FROM intake WHERE id=?", (self.iid,)).fetchone()[0]
    def act(self, user, **k): return self.ns["encounter_action"](self.eid, EA(version=self.v(), **k), user)
    def review(self, user, **k): return self.ns["intake_review"](self.iid, RV(version=self.iv(), **k), user)
    def test_intake_creates_a_pseudonymous_encounter_and_links_the_history(self):
        d = self.ns["encounter_get"](self.eid, self.n); self.assertEqual([t["kind"] for t in d["timeline"]], ["created", "intake_submitted", "triage_result"])
        self.assertTrue(d["patient_ref"].startswith("PT-") and d["ref"].startswith("EN-")); self.assertEqual(d["urgency"], "Urgent"); self.assertEqual(len(d["intakes"]), 1); self.assertTrue(d["history_intact"])
        out2 = self.ns["analyze_intake"](Req(patient_ref=d["patient_ref"], text="Headache again for three days"), BG(), self.n)
        d2 = self.ns["encounter_get"](out2["encounter_id"], self.n); self.assertEqual(d2["previous_encounters"][0]["ref"], d["ref"]); self.assertEqual(set(d2["previous_encounters"][0]), {"ref", "ts", "status"})
        self.assertEqual(self.con.execute("SELECT prev_encounter_id FROM encounter WHERE id=?", (out2["encounter_id"],)).fetchone()[0], self.eid)
    def test_free_text_never_enters_the_immutable_history(self):
        self.act(self.n, action="handover", note="Patient asked for a quiet room, daughter is coming")
        self.assertNotIn("quiet room", " ".join(r[0] or "" for r in self.con.execute("SELECT detail FROM encounter_event")))
        self.assertEqual([t["note_text"] for t in self.ns["encounter_get"](self.eid, self.n)["timeline"] if t["kind"] == "handover"], ["Patient asked for a quiet room, daughter is coming"])
        self.review(self.d, action="open"); self.review(self.d, action="note", note="secret clinical remark")
        self.assertNotIn("secret clinical remark", " ".join((r[0] or "") + (r[1] or "") + (r[2] or "") for r in self.con.execute("SELECT old_value,new_value,note FROM intake_event")))
    def test_roles_limit_what_each_person_can_do_to_an_encounter(self):
        for action, kw in (("referral", dict(status="requested", note="Eye clinic")), ("close", dict(note="done")), ("follow_up", dict(hours=5))): self.assertEqual(code(self.act, self.n, action=action, **kw), 403)
        self.assertEqual(code(self.act, self.p, action="handover", note="x"), 403); self.assertEqual(code(self.act, self.n, action="pharmacy", status="pending"), 403)
        self.act(self.p, action="pharmacy", status="pending")
    def test_pharmacist_sees_workflow_state_only(self):
        self.assertEqual(self.ns["encounters_list"]("all", 30, 0, self.p), []); self.assertEqual(code(self.ns["encounter_get"], self.eid, self.p), 404)     # not a pharmacy encounter yet
        self.act(self.p, action="pharmacy", status="pending"); row = self.ns["encounters_list"]("all", 30, 0, self.p)[0]
        self.assertEqual((row["headline"], row["urgency"]), ("", None)); d = self.ns["encounter_get"](self.eid, self.p); self.assertNotIn("complaint", d); self.assertNotIn("timeline", d); self.assertNotIn("intakes", d)
    def test_an_encounter_closes_only_when_its_work_is_finished(self):
        self.assertEqual(code(self.act, self.d, action="close", note="all done"), 422)                       # triage record still open
        self.review(self.d, action="open"); self.review(self.d, action="reject", item_id=2); self.review(self.d, action="approve")
        e = self.con.execute("SELECT review_status, follow_up_status FROM encounter").fetchone(); self.assertEqual(tuple(e), ("completed", "scheduled"))
        self.assertEqual(code(self.act, self.d, action="close", note="all done"), 422)                       # follow-up still scheduled
        self.act(self.d, action="referral", status="requested", note="Eye clinic, urgent"); self.act(self.n, action="follow_up_done")
        self.assertEqual(code(self.act, self.d, action="close", note="all done"), 422)                       # referral outstanding
        self.act(self.d, action="referral", status="completed"); self.act(self.d, action="close", note="Seen, referred, follow-up done")
        self.assertEqual(self.con.execute("SELECT status FROM encounter").fetchone()[0], "closed"); self.assertEqual(code(self.act, self.n, action="handover", note="late note"), 422)
        self.assertEqual(code(self.act, self.d, action="reopen"), 422); self.act(self.d, action="reopen", note="Patient returned"); self.assertEqual(self.con.execute("SELECT status FROM encounter").fetchone()[0], "open")
    def test_stale_screens_cannot_overwrite_newer_changes(self):
        stale = self.v(); self.act(self.n, action="handover", note="first")
        self.assertEqual(code(self.ns["encounter_action"], self.eid, EA(version=stale, action="handover", note="second"), self.n), 409)
    def test_overdue_follow_ups_are_flagged_from_real_records(self):
        self.act(self.d, action="follow_up", hours=1)
        self.assertFalse(self.ns["encounters_list"]("open", 30, 0, self.d)[0]["follow_up_overdue"]); clock(2)
        self.assertTrue(self.ns["encounters_list"]("open", 30, 0, self.d)[0]["follow_up_overdue"]); self.assertEqual(self.ns["overview_intake"](24, 1)["follow_ups_due"], 1)
    def test_reading_an_encounter_is_audited(self):
        before = self.con.execute("SELECT COUNT(*) FROM audit WHERE kind='access'").fetchone()[0]; self.ns["encounter_get"](self.eid, self.n); self.ns["intake_get"](self.iid, self.n)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM audit WHERE kind='access'").fetchone()[0], before + 2)

class DataLifecycle(unittest.TestCase):
    def setUp(self):
        clock(); self.con, self.w, self.ns = build(); U = lambda e, r: user(self.con, e, r, 1); self.n, self.d, self.a = U("n@x.com", "nurse"), U("d@x.com", "doctor"), U("a@x.com", "admin")
        out = self.ns["analyze_intake"](Req(), BG(), self.n); self.eid = out["encounter_id"]
        self.ns["encounter_action"](self.eid, EA(version=self.con.execute("SELECT version FROM encounter").fetchone()[0], action="handover", note="handover with details"), self.n)
        self.events_before = [tuple(r) for r in self.con.execute("SELECT hash FROM encounter_event ORDER BY id")]
    def real(self, closed_days_ago, status="closed"):
        c = self.con; pid = c.execute("INSERT INTO patient_ref(clinic_id,ref,label,synthetic,created) VALUES(1,'PT-R'||abs(random()%100000),'Real label',0,'2026-01-01') RETURNING id").fetchone()[0]
        closed = (CLOCK[0] - dt.timedelta(days=closed_days_ago)).isoformat() if status == "closed" else None
        e = c.execute("INSERT INTO encounter(clinic_id,ref,patient_id,ts,status,complaint,closure_summary,closed_ts,synthetic,version) VALUES(1,'EN-R'||abs(random()%100000),?,?,?,'real complaint','real summary',?,0,1) RETURNING id", (pid, closed or CLOCK[0].isoformat(), status, closed)).fetchone()[0]
        c.execute("INSERT INTO intake(ref,ts,clinic_id,encounter_id,original,evidence,synthetic,status,version) VALUES('MF-R'||abs(random()%100000),?,1,?,'real statement','[]',0,'completed',1)", (CLOCK[0].isoformat(), e)); return e
    def test_purging_synthetic_data_removes_text_but_keeps_operational_facts_and_history(self):
        real = self.real(5); self.ns["purge_synthetic"](self.a); q = lambda s: self.con.execute(s).fetchall()
        row = q("SELECT original, evidence, result FROM intake WHERE synthetic=1")[0]; self.assertEqual((row[0], row[1], row[2]), ("[removed]", None, None))
        e = q(f"SELECT complaint, urgency, status, purged_ts FROM encounter WHERE id={self.eid}")[0]; self.assertIsNone(e[0]); self.assertEqual((e[1], e[2]), ("Urgent", "open")); self.assertIsNotNone(e[3])
        self.assertEqual({r[0] for r in q("SELECT text FROM note_store")}, {"[removed]"}); self.assertEqual(q("SELECT label FROM patient_ref WHERE synthetic=1")[0][0], None)
        self.assertEqual(q(f"SELECT complaint FROM encounter WHERE id={real}")[0][0], "real complaint")     # real records are never touched by the synthetic purge
        self.assertEqual([tuple(r) for r in self.con.execute("SELECT hash FROM encounter_event ORDER BY id")][:len(self.events_before)], self.events_before)
    def test_retention_refuses_until_a_period_exists_and_is_legally_approved(self):
        self.assertEqual(code(self.ns["retention_apply"], self.a), 422)
        self.ns["SET"]["retention_days"] = "30"; self.assertEqual(code(self.ns["retention_apply"], self.a), 403)
        self.con.execute("INSERT INTO release_gate(id,status,by_email,by_role,ts,evidence) VALUES('retention_policy_approved','met','a@x.com','admin','t','Legal memo 2026/12/01')")
        self.assertEqual(self.ns["retention_apply"](self.a)["encounters"], 0)   # allowed now, but nothing is old enough
    def test_retention_only_deidentifies_closed_real_encounters_older_than_the_period(self):
        old, recent, open_ = self.real(40), self.real(5), self.real(0, "open"); self.ns["SET"]["retention_days"] = "30"
        self.con.execute("INSERT INTO release_gate(id,status,by_email,by_role,ts,evidence) VALUES('retention_policy_approved','met','a@x.com','admin','t','Legal memo 2026/12/01')")
        self.assertEqual(self.ns["retention_preview"](self.a)["real_eligible"], 1); self.assertEqual(self.ns["retention_apply"](self.a)["encounters"], 1)
        text = lambda e: self.con.execute(f"SELECT complaint FROM encounter WHERE id={e}").fetchone()[0]
        self.assertIsNone(text(old)); self.assertEqual(text(recent), "real complaint"); self.assertEqual(text(open_), "real complaint"); self.assertEqual(self.ns["retention_apply"](self.a)["encounters"], 0)
        self.assertEqual(text(self.eid), "Fever and cough for two days with chills")   # synthetic data is handled by the separate purge, not the retention rule

class Frontend(unittest.TestCase):
    html = (ROOT / "index.html").read_text()
    def test_the_form_sends_what_the_server_now_requires(self):
        for needle in ("synthetic_ack:$('t_ack').checked", "patient_ref:$('t_pt').value", "encounter_id:ENC", 'id="t_ack"', "synthetic_ack:!!n.k"):   # last one: the offline queue keeps the confirmation
            self.assertIn(needle, self.html)
    def test_new_screens_are_reachable_and_privacy_notes_are_present(self):
        for needle in ('id="enc"', 'id="gates"', "encLoad()", "gatesLoad()", "Real patient data. Tap to see the release gates", "Review deadlines are not set"): self.assertIn(needle, self.html)

if __name__ == "__main__": unittest.main()
