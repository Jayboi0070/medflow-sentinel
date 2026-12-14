"""Phase 3 mutation check: break ONE patient-privacy or clinical-safety protection at a time in a throw-away copy of main.py;
the portal and security tests MUST fail each time.   Run:  python tests/mutation_portal.py     (SURVIVED = a protection no test really covers)"""
import shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent; SRC = (ROOT / "main.py").read_text()
MUTATIONS = [
 ("pending links grant access", '''"SELECT patient_id FROM patient_link WHERE account_id=? AND clinic_id=? AND status='approved'"''', '''"SELECT patient_id FROM patient_link WHERE account_id=? AND clinic_id=? AND status IN ('approved','pending')"'''),
 ("drafts become visible to patients", '''JOIN patient_summary s ON s.encounter_id=e.id AND s.status='published' WHERE''', '''JOIN patient_summary s ON s.encounter_id=e.id AND s.status IN ('published','draft') WHERE'''),
 ("administrators may publish patient summaries", '''"publish_summary": {"doctor", "clinician"}''', '''"publish_summary": {"doctor", "clinician", "admin"}'''),
 ("the clinician no longer has to confirm", '''if not b.confirm: raise HTTPException(422, "Confirm that you have read and approve this text for the patient.")''', '''if False: raise HTTPException(422, "Confirm that you have read and approve this text for the patient.")'''),
 ("patients can read each other's threads", '''FROM portal_thread WHERE id=? AND account_id=? AND clinic_id=?", (tid, a["id"], a["clinic_id"])).fetchone()
    if not t: c.close(); raise HTTPException(404, "Not found")
    msgs''', '''FROM portal_thread WHERE id=?", (tid,)).fetchone()
    if not t: c.close(); raise HTTPException(404, "Not found")
    msgs'''),
 ("link codes can be reused", """WHERE kind='link' AND clinic_id=? AND code_hash=? AND used_ts IS NULL AND expires>?""", """WHERE kind='link' AND clinic_id=? AND code_hash=? AND expires>?"""),
 ("link codes never expire", '''AND used_ts IS NULL AND expires>?", (a["clinic_id"], code_hash(b.code), now().isoformat()))''', '''AND used_ts IS NULL AND ?>=''", (a["clinic_id"], code_hash(b.code), now().isoformat()))'''),
 ("registration skips the synthetic confirmation", "    data_guard(b.synthetic_ack)   # demo mode", "    pass   # demo mode"),
 ("the portal ignores the real-data release gates", '''    if portal_blocked(): raise HTTPException(403, "The patient portal is disabled until the release gates are met.")
    tok = request.cookies.get("mf_patient")''', '''    tok = request.cookies.get("mf_patient")'''),
 ("portal changes need no request-origin header", '''request.headers.get("x-requested-with") != "medflow-portal"''', "False"),
 ("account lockout removed", '''if a["locked_until"] and a["locked_until"] > t.isoformat():''', "if False:"),
 ("idle timeout removed", '''and row["s_seen"] > (t - dt.timedelta(minutes=IDLE_MIN)).isoformat()''', ""),
 ("absolute session limit removed", '''and row["s_created"] > (t - dt.timedelta(hours=ABSOLUTE_H)).isoformat()''', ""),
 ("disabled accounts keep working sessions", '''ok = bool(row) and row["status"] == "active" and''', "ok = bool(row) and"),
 ("passwords stored in plain text", "(DEFAULT_CLINIC, email, hash_pw(b.password), redact(", "(DEFAULT_CLINIC, email, b.password, redact("),
 ("staff replies cross clinics", '''t = c.execute("SELECT id,status FROM portal_thread WHERE id=? AND clinic_id=?", (tid, cid(u))).fetchone()''', '''t = c.execute("SELECT id,status FROM portal_thread WHERE id=?", (tid,)).fetchone()'''),
 ("link decisions cross clinics", '''l = c.execute("SELECT id,status FROM patient_link WHERE id=? AND clinic_id=?", (lid, cid(u))).fetchone()''', '''l = c.execute("SELECT id,status FROM patient_link WHERE id=?", (lid,)).fetchone()'''),
 ("reset codes issued across clinics", '''WHERE id=? AND clinic_id=? AND status='active'", (aid, cid(u))).fetchone()''', '''WHERE id=? AND status='active'", (aid,)).fetchone()'''),
 ("any role may issue link codes", '''need(u, "portal_staff"); clinic = cid(u); c = db(); p = c.execute(''', '''clinic = cid(u); c = db(); p = c.execute('''),
 ("real records can be linked in demo mode", '''if DATA_MODE != "real" and not p["synthetic"]:''', "if False:"),
 ("reading a patient thread is no longer audited", '''log("access", f"read patient message thread {tid}", {}, {}, "Done", None, actor=u["email"])''', "pass"),
 ("synthetic clean-up leaves portal messages", """UPDATE portal_message SET text='[removed]' WHERE clinic_id=? AND thread_id IN (SELECT id FROM portal_thread WHERE account_id=?)""", """UPDATE portal_message SET text=text WHERE clinic_id=? AND thread_id IN (SELECT id FROM portal_thread WHERE account_id=?)"""),
 ("duplicate registrations are not handled neutrally", '''if not c.execute("SELECT 1 FROM patient_account WHERE email=?", (email,)).fetchone():''', "if True:"),
 ("the notice drops the emergency warning", '''"emergency": "This portal is not an emergency service.''', '''"emergency": "This portal is a service.'''),
]
MODS = ["tests.test_portal", "tests.test_security"]
if __name__ == "__main__":
    survived = []
    for name, old, new in MUTATIONS:
        if SRC.count(old) != 1: print(f"  ?? could not apply (text changed or not unique): {name}"); survived.append(name); continue
        tmp = Path(tempfile.mkdtemp()); shutil.copytree(ROOT, tmp / "p", ignore=shutil.ignore_patterns("__pycache__", ".git")); (tmp / "p" / "main.py").write_text(SRC.replace(old, new, 1))
        r = subprocess.run([sys.executable, "-m", "unittest", *MODS], cwd=tmp / "p", capture_output=True, text=True)
        print(f"  {'caught  ' if r.returncode else 'SURVIVED'}: {name}"); survived += [] if r.returncode else [name]; shutil.rmtree(tmp, ignore_errors=True)
    print("\nsurviving mutations:", survived or "none"); sys.exit(1 if survived else 0)
