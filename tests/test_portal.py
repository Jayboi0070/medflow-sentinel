"""Phase 3 tests: patient portal. Patients are a separate kind of user: own accounts, sessions, cookie and endpoints.
Run: python -m unittest discover -s tests -t . -v     (standard library only; no web server, no API key)
NOT covered: real HTTP requests, Postgres, the portal screens in a browser or phone, load, penetration testing."""
import datetime as dt, json, os, unittest
from tests.helpers import build, clinic2, user, BG, Req, FReq, FResp, HTTPException, CLOCK, SRC, ROOT

O = lambda **k: type("O", (), k)()
def code(f, *a, **k):
    try: f(*a, **k)
    except HTTPException as e: return e.code
    return None
def clock(minutes=0): CLOCK[0] = dt.datetime(2026, 12, 1, 9, 0, 0) + dt.timedelta(minutes=minutes)
PW = "Sturdy-pass-2026"
POST = {"x-requested-with": "medflow-portal"}

class Base(unittest.TestCase):
    def setUp(self):
        clock(); self.con, self.w, self.ns = build(); clinic2(self.con, self.ns); U = lambda e, r, c=1: user(self.con, e, r, c)
        self.n1, self.d1, self.a1, self.p1, self.n2, self.d2 = U("n1@x.com", "nurse"), U("d1@x.com", "doctor"), U("a1@x.com", "admin"), U("p1@x.com", "pharmacist"), U("n2@x.com", "nurse", 2), U("d2@x.com", "doctor", 2)
        self.ip = 0
    def reg(self, email, pw=PW, name="Test Patient", **k):
        self.ip += 1; return self.ns["portal_register"](O(**{**dict(email=email, password=pw, display_name=name, consent=True, synthetic_ack=True), **k}), FReq(ip=f"9.9.9.{self.ip}"))
    def login(self, email, pw=PW, ip="2.2.2.2"):
        r = FResp(); self.ns["portal_login"](O(email=email, password=pw), FReq(ip=ip), r); return r.cookies["mf_patient"]["value"]
    def acct(self, cookie, method="GET", headers=None): return self.ns["patient"](FReq(cookies={"mf_patient": cookie}, method=method, headers=headers if headers is not None else (POST if method == "POST" else {})))
    def visit(self, text="Fever and cough for two days with chills"):
        out = self.ns["analyze_intake"](Req(text=text), BG(), self.n1); pref = self.con.execute("SELECT p.ref FROM patient_ref p JOIN encounter e ON e.patient_id=p.id WHERE e.id=?", (out["encounter_id"],)).fetchone()[0]; return out["encounter_id"], pref
    def linked(self, email, pref, name="P"):
        self.reg(email, name=name); ck = self.login(email); a = self.acct(ck); c = self.ns["staff_link_code"](O(patient_ref=pref), self.n1)["code"]
        self.ns["portal_link"](O(code=c), a); lid = self.con.execute("SELECT MAX(id) FROM patient_link").fetchone()[0]; self.ns["staff_link_decide"](lid, O(decision="approve", note=""), self.d1); return ck, a, lid
    def publish(self, eid, text="Your fever visit went well. Rest and drink fluids.", ins="Take rest.", ref="", user=None):
        sid = self.ns["staff_summary_draft"](O(encounter_id=eid, summary_text=text, instructions_text=ins, referral_text=ref), self.n1)["id"]
        self.ns["staff_summary_publish"](sid, O(confirm=True), user or self.d1); return sid
    def enc_ref(self, eid): return self.con.execute("SELECT ref FROM encounter WHERE id=?", (eid,)).fetchone()[0]

class Authentication(Base):
    def test_registration_rules(self):
        self.assertEqual(code(self.reg, "a@x.com", synthetic_ack=False), 422); self.assertEqual(code(self.reg, "a@x.com", consent=False), 422)
        for bad in ("short1", "alllettersonlyhere", "1234567890", "password123"): self.assertEqual(code(self.reg, "a@x.com", pw=bad), 422)
        self.assertEqual(code(self.reg, "not-an-email"), 422); self.assertEqual(code(self.reg, "x'--@x.com"), 422)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM patient_account").fetchone()[0], 0)
    def test_password_is_hashed_account_is_synthetic_and_consent_recorded(self):
        m1 = self.reg("a@x.com")["message"]; row = self.con.execute("SELECT * FROM patient_account").fetchone()
        self.assertTrue(row["pw_hash"].startswith("scrypt$")); self.assertNotIn(PW, row["pw_hash"]); self.assertTrue(self.ns["check_pw"](PW, row["pw_hash"])); self.assertFalse(self.ns["check_pw"]("wrong-pass-123", row["pw_hash"]))
        self.assertEqual(row["synthetic"], 1); self.assertEqual(self.con.execute("SELECT version FROM portal_consent").fetchone()[0], "demo-1")
        self.assertEqual(self.reg("a@x.com", pw="Another-pass-999")["message"], m1); self.assertEqual(self.con.execute("SELECT COUNT(*) FROM patient_account").fetchone()[0], 1)   # same answer: no account enumeration
        self.assertTrue(self.ns["check_pw"](PW, self.con.execute("SELECT pw_hash FROM patient_account").fetchone()[0]))   # the second registration did not overwrite anything
    def test_real_mode_blocks_registration_and_the_whole_portal_until_gates_are_met(self):
        self.reg("a@x.com"); ck = self.login("a@x.com"); self.ns["DATA_MODE"] = "real"
        self.assertEqual(code(self.reg, "b@x.com"), 403); self.assertEqual(code(self.login, "a@x.com"), 403); self.assertEqual(code(self.acct, ck), 403)
    def test_login_cookie_and_generic_failures(self):
        self.reg("a@x.com"); r = FResp(); self.ns["portal_login"](O(email="a@x.com", password=PW), FReq(), r); ck = r.cookies["mf_patient"]
        self.assertTrue(ck["httponly"]); self.assertEqual((ck["path"], ck["samesite"]), ("/portal", "strict"))
        m = lambda e, p: [e_.msg for e_ in [self._err(self.login, e, p)]][0]
        self.assertEqual(m("a@x.com", "wrong-pass-123"), m("nobody@x.com", "wrong-pass-123"))     # unknown email and wrong password look the same
    def _err(self, f, *a):
        try: f(*a)
        except HTTPException as e: return e
    def test_lockout_after_repeated_failures_then_recovers(self):
        self.reg("a@x.com")
        for i in range(5): self.assertEqual(code(self.login, "a@x.com", "wrong-pass-123", f"3.3.3.{i}"), 401)
        self.assertEqual(code(self.login, "a@x.com", PW, "3.3.3.9"), 429); clock(16); self.assertTrue(self.login("a@x.com", PW, "3.3.3.9"))
    def test_sessions_expire_and_cannot_be_forged(self):
        self.reg("a@x.com"); ck = self.login("a@x.com"); a = self.acct(ck); self.assertNotIn("pw_hash", a)
        self.assertEqual(code(self.ns["patient"], FReq()), 401); self.assertEqual(code(self.acct, "forged-token"), 401)
        self.assertEqual(code(self.acct, ck, "POST", {}), 403)                                                      # CSRF header required for changes
        self.assertEqual(code(self.ns["patient"], FReq(cookies={"mf_session": "staff-cookie"})), 401)               # a staff cookie means nothing here
        clock(31); self.assertEqual(code(self.acct, ck), 401); self.assertEqual(self.con.execute("SELECT COUNT(*) FROM patient_session").fetchone()[0], 0)   # idle timeout
        clock(0); ck = self.login("a@x.com")
        for m in range(20, 480, 20): clock(m); self.acct(ck)                                                         # activity keeps it alive...
        clock(481); self.assertEqual(code(self.acct, ck), 401)                                                       # ...but not past the absolute limit
    def test_logout_disable_and_isolation_between_patients_sessions(self):
        self.reg("a@x.com"); self.reg("b@x.com", name="Other"); ca, cb = self.login("a@x.com"), self.login("b@x.com")
        self.assertNotEqual(self.acct(ca)["id"], self.acct(cb)["id"]); r = FResp(); self.ns["portal_logout"](FReq(cookies={"mf_patient": ca}), r); self.assertEqual(code(self.acct, ca), 401); self.assertTrue(self.acct(cb))
        aid = self.acct(cb)["id"]; self.ns["staff_disable"](aid, self.n1); self.assertEqual(code(self.acct, cb), 401); self.assertEqual(code(self.login, "b@x.com"), 401)
    def test_a_disabled_account_is_refused_even_if_its_session_survives(self):
        self.reg("a@x.com"); ck = self.login("a@x.com"); self.assertTrue(self.acct(ck))
        self.con.execute("UPDATE patient_account SET status='disabled'"); self.assertEqual(code(self.acct, ck), 401)          # status is checked on every request, not only at login
        self.con.execute("UPDATE patient_account SET status='removed'"); self.assertEqual(code(self.acct, ck), 401)
    def test_password_change_and_clinic_issued_reset(self):
        self.reg("a@x.com"); ck1, ck2 = self.login("a@x.com"), self.login("a@x.com"); a = self.acct(ck1, "POST")
        self.assertEqual(code(self.ns["portal_password"], O(current="wrong-pass-123", new="Brand-new-pass-1"), FReq(cookies={"mf_patient": ck1}), a), 422)
        self.ns["portal_password"](O(current=PW, new="Brand-new-pass-1"), FReq(cookies={"mf_patient": ck1}), a); self.assertTrue(self.acct(ck1)); self.assertEqual(code(self.acct, ck2), 401)
        aid = a["id"]; self.assertEqual(code(self.ns["staff_reset_code"], aid, self.p1), 403); rc = self.ns["staff_reset_code"](aid, self.n1)["code"]
        self.assertEqual(code(self.ns["portal_reset"], O(email="a@x.com", code="WRONGCODE1", new="Newer-pass-2026"), FReq()), 404)
        self.ns["portal_reset"](O(email="a@x.com", code=rc, new="Newer-pass-2026"), FReq()); self.assertEqual(code(self.acct, ck1), 401); self.assertTrue(self.login("a@x.com", "Newer-pass-2026"))
        self.assertEqual(code(self.ns["portal_reset"], O(email="a@x.com", code=rc, new="Yet-another-pass-1"), FReq()), 404)   # single use
    def test_notice_states_the_limits_and_makes_no_compliance_claim(self):
        n = self.ns["PORTAL_NOTICE"]; text = json.dumps(n).lower()
        for needle in ("not an emergency service", "demonstration", "has not had a legal or privacy review", "one-time code"): self.assertIn(needle, text)
        for banned in ("compliant", "certified", "guarantee"): self.assertNotIn(banned, text)

class Linking(Base):
    def test_only_the_right_staff_can_issue_codes_and_only_for_their_clinic(self):
        eid, pref = self.visit()
        self.assertEqual(code(self.ns["staff_link_code"], O(patient_ref=pref), self.p1), 403)      # pharmacists cannot
        self.assertEqual(code(self.ns["staff_link_code"], O(patient_ref=pref), self.n2), 404)      # nor staff of another clinic
        self.assertEqual(code(self.ns["staff_link_code"], O(patient_ref="PT-NOPE0000"), self.n1), 404)
        self.con.execute("UPDATE patient_ref SET synthetic=0"); self.assertEqual(code(self.ns["staff_link_code"], O(patient_ref=pref), self.n1), 422)   # demo mode: synthetic records only
    def test_a_code_creates_a_pending_link_that_grants_nothing_until_staff_approve(self):
        eid, pref = self.visit(); self.publish(eid); self.reg("a@x.com"); a = self.acct(self.login("a@x.com")); c = self.ns["staff_link_code"](O(patient_ref=pref), self.n1)["code"]
        self.assertEqual(code(self.ns["portal_link"], O(code="WRONGCODE1"), a), 404); self.assertEqual(self.ns["portal_link"](O(code=c), a)["status"], "pending")
        self.assertEqual(self.ns["portal_encounters"](a), []); self.assertEqual(code(self.ns["portal_encounter"], self.enc_ref(eid), a), 404)
        self.assertIn("waiting", " ".join(self.ns["portal_dashboard"](a)["actions"]))
        lid = self.ns["staff_links"]("pending", self.n1)[0]["id"]; self.ns["staff_link_decide"](lid, O(decision="approve", note=""), self.d1)
        self.assertEqual(len(self.ns["portal_encounters"](a)), 1)
        self.ns["staff_link_decide"](lid, O(decision="revoke", note="wrong person"), self.d1); self.assertEqual(self.ns["portal_encounters"](a), []); self.assertEqual(code(self.ns["portal_encounter"], self.enc_ref(eid), a), 404)   # access ends at once
    def test_codes_are_single_use_expire_and_are_not_guessable_from_names(self):
        eid, pref = self.visit(); self.reg("a@x.com"); self.reg("b@x.com"); a, b = self.acct(self.login("a@x.com")), self.acct(self.login("b@x.com"))
        c = self.ns["staff_link_code"](O(patient_ref=pref), self.n1)["code"]; self.ns["portal_link"](O(code=c), a)
        self.assertEqual(code(self.ns["portal_link"], O(code=c), b), 404)                           # already used
        c2 = self.ns["staff_link_code"](O(patient_ref=pref), self.n1)["code"]; clock(72 * 60 + 5); self.assertEqual(code(self.ns["portal_link"], O(code=c2), b), 404)   # expired
        self.assertNotIn("display_name", SRC[SRC.index("def portal_link"):SRC.index("def portal_dashboard")])     # linking never matches on a name
    def test_links_are_decided_only_by_staff_of_the_same_clinic(self):
        eid, pref = self.visit(); self.reg("a@x.com"); a = self.acct(self.login("a@x.com")); self.ns["portal_link"](O(code=self.ns["staff_link_code"](O(patient_ref=pref), self.n1)["code"]), a)
        lid = self.con.execute("SELECT id FROM patient_link").fetchone()[0]
        self.assertEqual(code(self.ns["staff_link_decide"], lid, O(decision="approve", note=""), self.d2), 404); self.assertEqual(self.ns["staff_links"]("pending", self.n2), [])
        self.assertEqual(code(self.ns["staff_link_decide"], lid, O(decision="approve", note=""), self.p1), 403)
        self.ns["staff_link_decide"](lid, O(decision="reject", note=""), self.d1); self.assertEqual(self.ns["portal_encounters"](a), []); self.assertEqual(code(self.ns["staff_link_decide"], lid, O(decision="approve", note=""), self.d1), 404)

class Summaries(Base):
    def setUp(self):
        super().setUp(); self.eid, self.pref = self.visit(); self.ns["encounter_action"](self.eid, O(action="handover", version=self.v(), status="", note="INTERNAL handover: patient was rude to staff", hours=None), self.n1)
        self.ck, self.a, self.lid = self.linked("a@x.com", self.pref)
    def v(self): return self.con.execute("SELECT version FROM encounter WHERE id=?", (self.eid,)).fetchone()[0]
    def test_nothing_is_visible_until_a_clinician_publishes(self):
        self.assertEqual(self.ns["portal_encounters"](self.a), [])
        sid = self.ns["staff_summary_draft"](O(encounter_id=self.eid, summary_text="Draft text", instructions_text="", referral_text=""), self.n1)["id"]      # a nurse may draft
        self.assertEqual(self.ns["portal_encounters"](self.a), []); self.assertEqual(code(self.ns["portal_summary_pdf"], sid, self.a), 404)
        self.assertEqual(code(self.ns["staff_summary_publish"], sid, O(confirm=True), self.n1), 403)        # a nurse cannot publish
        self.assertEqual(code(self.ns["staff_summary_publish"], sid, O(confirm=True), self.a1), 403)        # an administrator cannot publish
        self.assertEqual(code(self.ns["staff_summary_publish"], sid, O(confirm=True), self.p1), 403)
        self.assertEqual(code(self.ns["staff_summary_publish"], sid, O(confirm=False), self.d1), 422)       # the clinician must confirm they read it
        self.assertEqual(code(self.ns["staff_summary_publish"], sid, O(confirm=True), self.d2), 404)        # a doctor of another clinic cannot
        self.ns["staff_summary_publish"](sid, O(confirm=True), self.d1); self.assertEqual(len(self.ns["portal_encounters"](self.a)), 1)
        row = self.con.execute("SELECT approved_by, approved_role FROM patient_summary WHERE id=?", (sid,)).fetchone(); self.assertEqual((row[0], row[1]), ("d1@x.com", "doctor"))
    def test_the_patient_sees_only_the_approved_shape_and_no_internal_data(self):
        self.publish(self.eid, ref="Eye clinic on Monday"); e = self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)
        self.assertEqual(set(e), {"ref", "date", "clinic", "status", "summary", "instructions", "referral", "follow_up", "summary_id", "approved_on"})
        blob = json.dumps(self.ns["portal_dashboard"](self.a)) + json.dumps(e)
        for secret in ("INTERNAL handover", "rude", "Fever and cough", "Urgent", "n1@x.com", "d1@x.com", "intake", "MF-", "timeline", "PT-"): self.assertNotIn(secret, blob, secret)
        self.assertIsNone(e["referral"])                                          # no referral decision exists yet: details are not shown on their own
    def test_follow_up_and_referral_status_appear_as_plain_statuses(self):
        self.publish(self.eid, ref="Eye clinic on Monday"); act = lambda u, **k: self.ns["encounter_action"](self.eid, O(**{**dict(version=self.v(), status="", note="", hours=None), **k}), u)
        act(self.d1, action="follow_up", hours=30); f = self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)["follow_up"]; self.assertEqual(f["status"], "Scheduled"); self.assertTrue(f["due"])
        self.assertIn("Follow-up scheduled", " ".join(self.ns["portal_dashboard"](self.a)["actions"]))
        act(self.d1, action="follow_up_cancel", note="rebooked"); self.assertEqual(self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)["follow_up"], {"status": "Cancelled", "due": None})
        act(self.d1, action="follow_up", hours=5); act(self.n1, action="follow_up_done"); self.assertEqual(self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)["follow_up"]["status"], "Completed")
        act(self.d1, action="referral", status="requested", note="Eye clinic, urgent"); r = self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)["referral"]; self.assertEqual(r["status"], "Requested"); self.assertEqual(r["details"], "Eye clinic on Monday")
        self.assertNotIn("Eye clinic, urgent", json.dumps(self.ns["portal_encounter"](self.enc_ref(self.eid), self.a)))      # the staff note is not the approved referral text
    def test_new_versions_replace_old_and_withdrawn_summaries_disappear(self):
        s1 = self.publish(self.eid, text="First version"); s2 = self.publish(self.eid, text="Second version")
        self.assertEqual([e["summary"] for e in self.ns["portal_encounters"](self.a)], ["Second version"]); self.assertEqual(self.con.execute("SELECT status FROM patient_summary WHERE id=?", (s1,)).fetchone()[0], "withdrawn")
        self.assertEqual(code(self.ns["staff_summary_withdraw"], s2, self.n1), 403); self.ns["staff_summary_withdraw"](s2, self.d1); self.assertEqual(self.ns["portal_encounters"](self.a), [])
    def test_an_empty_or_identifier_laden_summary_is_not_stored_as_is(self):
        self.assertEqual(code(self.ns["staff_summary_draft"], O(encounter_id=self.eid, summary_text="  ", instructions_text="", referral_text=""), self.n1), 422)
        sid = self.ns["staff_summary_draft"](O(encounter_id=self.eid, summary_text="Call 08031234567 or a@b.com", instructions_text="", referral_text=""), self.n1)["id"]
        self.assertNotIn("0803", self.con.execute("SELECT summary_text FROM patient_summary WHERE id=?", (sid,)).fetchone()[0])
    def test_summary_pdf_is_only_for_the_patient_it_belongs_to(self):
        try: import reportlab  # noqa
        except ImportError: self.skipTest("reportlab not installed")
        sid = self.publish(self.eid); self.assertTrue(self.ns["portal_summary_pdf"](sid, self.a).content.startswith(b"%PDF"))
        eid2, pref2 = self.visit("Headache for three days"); ck2, b, _ = self.linked("b@x.com", pref2); self.assertEqual(code(self.ns["portal_summary_pdf"], sid, b), 404)

class Isolation(Base):
    def setUp(self):
        super().setUp(); self.e1, p1 = self.visit(); self.e2, p2 = self.visit("Headache for three days with nausea")
        self.cka, self.a, _ = self.linked("a@x.com", p1, "Patient A"); self.ckb, self.b, _ = self.linked("b@x.com", p2, "Patient B")
        self.s1, self.s2 = self.publish(self.e1, text="Summary for A"), self.publish(self.e2, text="Summary for B")
    def test_one_patient_cannot_reach_anothers_records_by_any_identifier(self):
        n = self.ns; self.assertEqual([e["summary"] for e in n["portal_encounters"](self.a)], ["Summary for A"]); self.assertEqual([e["summary"] for e in n["portal_encounters"](self.b)], ["Summary for B"])
        self.assertEqual(code(n["portal_encounter"], self.enc_ref(self.e2), self.a), 404); self.assertEqual(code(n["portal_encounter"], "EN-NOSUCH", self.a), 404)
        for sid in range(1, 25):                                                                 # walking through summary ids finds nothing that is not A's own
            if sid != self.s1: self.assertEqual(code(n["portal_summary_pdf"], sid, self.a), 404, sid)
        self.assertEqual(code(n["portal_summary_pdf"], self.s2, self.a), 404)
        self.assertEqual(code(n["portal_thread_new"], O(kind="clarification", subject="x", text="hello", encounter_ref=self.enc_ref(self.e2)), self.a), 404)   # cannot attach a message to someone else's visit
    def test_message_threads_are_private_to_their_owner(self):
        n = self.ns; tb = n["portal_thread_new"](O(kind="message", subject="My secret question", text="Private words from B", encounter_ref=""), self.b)["id"]
        self.assertEqual(n["portal_threads"](self.a), [])
        for tid in range(1, 25): self.assertEqual(code(n["portal_thread_get"], tid, self.a), 404, tid)                    # A owns no thread at all, so every id is refused
        self.assertEqual(code(n["portal_thread_reply"], tb, O(text="I am not B"), self.a), 404); self.assertEqual(n["portal_thread_get"](tb, self.b)["messages"][0]["text"], "Private words from B")
        self.assertNotIn("Private words", json.dumps(n["portal_dashboard"](self.a)))
    def test_other_clinic_records_and_staff_are_out_of_reach(self):
        n = self.ns; t = n["portal_thread_new"](O(kind="message", subject="Question", text="Hello clinic", encounter_ref=""), self.a)["id"]
        self.assertEqual(n["staff_inbox"]("open", self.n2), []); self.assertEqual(code(n["staff_thread"], t, self.n2), 404); self.assertEqual(code(n["staff_reply"], t, O(text="hi"), self.n2), 404); self.assertEqual(code(n["staff_close_thread"], t, self.n2), 404)
        self.assertEqual(n["staff_accounts"](self.n2), []); self.assertEqual(n["staff_links"]("approved", self.n2), []); self.assertEqual(code(n["staff_reset_code"], self.a["id"], self.n2), 404); self.assertEqual(code(n["staff_disable"], self.a["id"], self.n2), 404)
        self.assertEqual(n["staff_summaries"](self.e1, self.d2), []); self.assertEqual(code(n["staff_summary_draft"], O(encounter_id=self.e1, summary_text="x", instructions_text="", referral_text=""), self.n2), 404)
        a2 = self.con.execute("INSERT INTO patient_account(clinic_id,email,pw_hash,status,synthetic,created) VALUES(2,'c2@x.com',?, 'active',1,'t') RETURNING id", (n["hash_pw"](PW),)).fetchone()[0]
        self.con.execute("INSERT INTO patient_link(clinic_id,account_id,patient_id,status,requested_ts) VALUES(2,?,(SELECT patient_id FROM encounter WHERE id=?),'approved','t')", (a2, self.e1))     # even a (forged) link in clinic 2 to a clinic-1 patient...
        acct2 = {"id": a2, "clinic_id": 2, "email": "c2@x.com", "display_name": None, "phone": None, "preferred_contact": None, "synthetic": 1}; self.assertEqual(n["portal_encounters"](acct2), [])   # ...shows nothing

class Messaging(Base):
    def setUp(self):
        super().setUp(); self.eid, pref = self.visit(); self.ck, self.a, _ = self.linked("a@x.com", pref); self.publish(self.eid)
    def test_conversation_round_trip_with_read_state(self):
        n = self.ns; self.assertEqual(code(n["portal_thread_new"], O(kind="advice", subject="x", text="y", encounter_ref=""), self.a), 422); self.assertEqual(code(n["portal_thread_new"], O(kind="message", subject=" ", text="y", encounter_ref=""), self.a), 422)
        tid = n["portal_thread_new"](O(kind="correction", subject="Wrong phone number", text="Please change my phone number.", encounter_ref=self.enc_ref(self.eid)), self.a)["id"]
        inbox = n["staff_inbox"]("open", self.n1); self.assertEqual((inbox[0]["kind"], inbox[0]["staff_unread"], inbox[0]["encounter_ref"]), ("correction", 1, self.enc_ref(self.eid)))
        self.assertEqual(code(n["staff_inbox"], "open", self.p1), 403)
        before = self.con.execute("SELECT COUNT(*) FROM audit WHERE kind='access'").fetchone()[0]; t = n["staff_thread"](tid, self.n1); self.assertEqual(self.con.execute("SELECT COUNT(*) FROM audit WHERE kind='access'").fetchone()[0], before + 1)   # reading is audited
        self.assertIn(self.enc_ref(self.eid)[:2], "EN"); self.assertEqual(len(t["linked_patients"]), 1)
        n["staff_reply"](tid, O(text="We updated it. Please check your profile."), self.n1); self.assertEqual(n["portal_threads"](self.a)[0]["patient_unread"], 1); self.assertEqual(n["portal_dashboard"](self.a)["unread_messages"], 1)
        got = n["portal_thread_get"](tid, self.a); self.assertEqual([m["from"] for m in got["messages"]], ["You", "Clinic"]); self.assertEqual(n["portal_dashboard"](self.a)["unread_messages"], 0)
        n["portal_thread_reply"](tid, O(text="Thank you"), self.a); self.assertEqual(n["staff_inbox"]("open", self.n1)[0]["staff_unread"], 1)
        n["staff_close_thread"](tid, self.n1); self.assertEqual(code(n["portal_thread_reply"], tid, O(text="more"), self.a), 409); self.assertEqual(code(n["staff_reply"], tid, O(text="more"), self.n1), 409)
    def test_message_text_stays_out_of_the_audit_trail_and_staff_see_only_a_masked_email(self):
        tid = self.ns["portal_thread_new"](O(kind="message", subject="Private subject", text="Very private words", encounter_ref=""), self.a)["id"]; self.ns["staff_reply"](tid, O(text="Reply words"), self.n1)
        audit = json.dumps([tuple(r) for r in self.con.execute("SELECT input, ai, rules, actor FROM audit")]); self.assertNotIn("Very private", audit); self.assertNotIn("Reply words", audit); self.assertNotIn("a@x.com", audit)
        self.assertNotIn("a@x.com", json.dumps(self.ns["staff_accounts"](self.n1))); self.assertIn("***@x.com", json.dumps(self.ns["staff_accounts"](self.n1)))
        self.assertTrue(all(r[0].startswith("patient:") or r[0].endswith("@x.com") or r[0] is None for r in self.con.execute("SELECT actor FROM audit")))
    def test_rate_limit_on_messages(self):
        for i in range(20): self.ns["portal_thread_new"](O(kind="message", subject=f"s{i}", text="hello", encounter_ref=""), self.a)
        self.assertEqual(code(self.ns["portal_thread_new"], O(kind="message", subject="one too many", text="hello", encounter_ref=""), self.a), 429)

class Announcements(Base):
    def test_who_can_post_and_who_sees_it(self):
        self.reg("a@x.com"); a = self.acct(self.login("a@x.com")); self.assertEqual(code(self.ns["staff_announce"], O(title="Closed Monday", body="The clinic is closed."), self.n1), 403)
        self.ns["staff_announce"](O(title="Closed Monday", body="The clinic is closed."), self.a1); self.assertEqual(self.ns["portal_dashboard"](a)["announcements"][0]["title"], "Closed Monday")
        aid = self.ns["staff_announcements"](self.n1)[0]["id"]; self.assertEqual(code(self.ns["staff_deactivate"], aid, self.n1), 403); self.ns["staff_deactivate"](aid, self.a1); self.assertEqual(self.ns["portal_dashboard"](a)["announcements"], [])

class Lifecycle(Base):
    def test_synthetic_clean_up_removes_portal_identities_and_messages(self):
        eid, pref = self.visit(); ck, a, _ = self.linked("a@x.com", pref); self.publish(eid); self.ns["portal_thread_new"](O(kind="message", subject="Hi", text="Some words", encounter_ref=""), a)
        self.ns["purge_synthetic"](self.a1); r = self.con.execute("SELECT email, pw_hash, display_name, status FROM patient_account").fetchone()
        self.assertEqual((r[0].startswith("removed-"), r[1], r[2], r[3]), (True, None, None, "removed")); self.assertEqual({x[0] for x in self.con.execute("SELECT text FROM portal_message")}, {"[removed]"})
        self.assertEqual(self.con.execute("SELECT status FROM patient_link").fetchone()[0], "revoked"); self.assertEqual(code(self.acct, ck), 401); self.assertEqual(code(self.login, "a@x.com"), 401)
        self.assertEqual(self.con.execute("SELECT summary_text FROM patient_summary").fetchone()[0], "[removed]")
    def test_retention_also_clears_summaries_and_encounter_messages(self):
        eid, pref = self.visit(); ck, a, _ = self.linked("a@x.com", pref); self.publish(eid); self.ns["portal_thread_new"](O(kind="clarification", subject="Q", text="About my visit", encounter_ref=self.enc_ref(eid)), a)
        self.con.execute("UPDATE encounter SET synthetic=0, status='closed', closed_ts='2020-01-01T00:00:00'"); self.ns["SET"]["retention_days"] = "30"
        self.con.execute("INSERT INTO release_gate(id,status,by_email,by_role,ts,evidence) VALUES('retention_policy_approved','met','a@x.com','admin','t','Legal memo')"); self.ns["retention_apply"](self.a1)
        self.assertEqual(self.con.execute("SELECT summary_text FROM patient_summary").fetchone()[0], "[removed]"); self.assertEqual({x[0] for x in self.con.execute("SELECT text FROM portal_message")}, {"[removed]"}); self.assertEqual(self.ns["portal_encounters"](a), [])

class AuditAndMigration(Base):
    def test_portal_events_are_audited_and_the_chain_is_intact(self):
        eid, pref = self.visit(); self.linked("a@x.com", pref); kinds = [r[0] for r in self.con.execute("SELECT DISTINCT kind FROM audit")]; self.assertIn("portal", kinds)
        msgs = [r[0] for r in self.con.execute("SELECT input FROM audit WHERE kind='portal'")]
        for expected in ("account registered", "signed in", "link requested"): self.assertIn(expected, msgs)
        self.assertTrue(self.ns["audit_log"](self.a1)["chain_intact"])
    def test_a_phase2_database_upgrades_to_the_portal_without_losing_anything(self):
        con, w, ns = build(migrate=False); ns["migrate"].__globals__["MIGRATIONS"] = [m for m in ns["MIGRATIONS"] if m[0] <= 4]; ns["migrate"](w)
        con.execute("INSERT INTO users(email,name,licence,role,status,created,clinic_id) VALUES('n@x.com','N','L','nurse','approved','t',1)"); ns["analyze_intake"](Req(), BG(), {"email": "n@x.com", "name": "N", "role": "nurse", "clinic_id": 1})
        before = [tuple(r) for r in con.execute("SELECT ref, status FROM encounter")]; self.assertEqual(con.execute("SELECT MAX(version) FROM schema_version").fetchone()[0], 4)
        self.assertEqual(con.execute("SELECT name FROM sqlite_master WHERE name='patient_account'").fetchall(), [])
        ns["migrate"].__globals__["MIGRATIONS"] = [(1, "x", ns["mig_1"]), (2, "x", ns["mig_2"]), (3, "x", ns["mig_3"]), (4, "x", ns["mig_4"]), (5, "patient portal", ns["mig_5"])]; ns["migrate"](w); ns["migrate"](w)
        self.assertEqual(con.execute("SELECT MAX(version) FROM schema_version").fetchone()[0], 5); self.assertEqual([tuple(r) for r in con.execute("SELECT ref, status FROM encounter")], before)
        for t in ("patient_account", "patient_session", "patient_code", "patient_link", "patient_summary", "portal_thread", "portal_message", "portal_consent", "clinic_announcement"): self.assertTrue(con.execute(f"SELECT 1 FROM sqlite_master WHERE name='{t}'").fetchone(), t)

class Frontend(unittest.TestCase):
    html = (ROOT / "portal.html").read_text() if (ROOT / "portal.html").exists() else ""
    def test_portal_page_exists_and_keeps_sensitive_data_out_of_browser_storage(self):
        self.assertTrue(self.html, "portal.html is missing")
        for banned in ("localStorage", "sessionStorage", "indexedDB"): self.assertNotIn(banned, self.html)
        for needle in ("medflow-portal", "not an emergency service", "/portal/api/login", "/portal/api/register", "Messages", "Log out"): self.assertIn(needle, self.html)
        self.assertNotIn("/portal-admin", self.html)             # the patient page never talks to staff endpoints

if __name__ == "__main__": unittest.main()
