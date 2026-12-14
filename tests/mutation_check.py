"""Sanity check of the tests themselves: break one protection at a time in a throw-away copy; the test-suite MUST fail each time.
Run:  python tests/mutation_check.py     (a SURVIVED line means a protection is not really covered by a test)"""
import shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent; SRC = (ROOT / "main.py").read_text()
MUTATIONS = [
 ("clinic scope removed from intake_get", '''r = c.execute("SELECT * FROM intake WHERE id=? AND clinic_id=?", (iid, clinic)).fetchone()
    if not r: c.close(); raise HTTPException(404, "Record not found")
    evts''', '''r = c.execute("SELECT * FROM intake WHERE id=?", (iid,)).fetchone()
    if not r: c.close(); raise HTTPException(404, "Record not found")
    evts'''),
 ("synthetic confirmation skipped", "    elif not ack: raise HTTPException(422", "    elif False: raise HTTPException(422"),
 ("any role may attest a release gate", 'if u["role"] not in GATES[gid][1]: raise HTTPException(403', 'if False: raise HTTPException(403'),
 ("retention approval gate skipped", 'if not gate_met("retention_policy_approved"): raise HTTPException(403, "The retention policy has not been approved (release gate).")', 'pass'),
 ("unverified items no longer block approval", "if un: fail(422", "if False: fail(422"),
 ("pharmacist sees the complaint", 'if pharm: r["headline"], r["urgency"] = "", None', 'if False: r["headline"], r["urgency"] = "", None'),
 ("encounter closes with a follow-up scheduled", 'if e["follow_up_status"] == "scheduled": fail(422, "A follow-up is still scheduled.', 'if False: fail(422, "A follow-up is still scheduled.'),
 ("free text written into the immutable event", 'enc_event(c, eid, clinic, u["email"], act, detail); c.commit()', 'detail["text"] = note; enc_event(c, eid, clinic, u["email"], act, detail); c.commit()'),
 ("audit_log not scoped by clinic", 'SELECT * FROM audit WHERE {scope()} ORDER BY id DESC LIMIT 100", (clinic, clinic))]', 'SELECT * FROM audit WHERE 1=1 ORDER BY id DESC LIMIT 100")]'),
 ("team administration crosses clinics", 'WHERE email=? AND clinic_id=?", ("approved" if action == "approve" else "blocked", email.lower(), cid(a)))', 'WHERE email=?", ("approved" if action == "approve" else "blocked", email.lower()))'),
 ("reading an intake is no longer audited", 'log("access", f"viewed intake {r[\'ref\']}", {}, {}, "Done", None, actor=u["email"])', 'pass'),
 ("rate limit fails open again", "        c.commit(); c.close(); return False\n    except Exception: return True", "        c.commit(); c.close(); return False\n    except Exception: return False"),
 ("stock update loses its atomic guard", "WHERE id=? AND removed=0 AND qty+?>=0", "WHERE id=? AND removed=0 AND ?>=-1000000000"),
 ("audit_log leaks the stored AI result", '        r.pop("ai", None)\n', '        pass\n'),
]
if __name__ == "__main__":
    survived = []
    for name, old, new in MUTATIONS:
        if SRC.count(old) != 1: print(f"  ?? could not apply (text changed): {name}"); survived.append(name); continue
        tmp = Path(tempfile.mkdtemp()); shutil.copytree(ROOT, tmp / "p", ignore=shutil.ignore_patterns("__pycache__", ".git")); (tmp / "p" / "main.py").write_text(SRC.replace(old, new, 1))
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."], cwd=tmp / "p", capture_output=True, text=True)
        print(f"  {'caught  ' if r.returncode else 'SURVIVED'}: {name}"); survived += [] if r.returncode else [name]
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nsurviving mutations:", survived or "none"); sys.exit(1 if survived else 0)
