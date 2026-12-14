"""Phase 1 security and governance tests. Run: python -m unittest discover -s tests -t . -v
Static checks read main.py with the ast module; behaviour checks load single functions from main.py with a throw-away SQLite database.
NOT covered here: real HTTP requests (needs fastapi installed), the browser, Postgres, load, penetration testing."""
import ast, json, os, re, sqlite3, unittest, datetime as dt
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = (ROOT / "main.py").read_text(); TREE = ast.parse(SRC)
PUBLIC = {"/", "/app.css", "/sw.js", "/manifest.webmanifest", "/icon-{size}.png", "/ping", "/health", "/family", "/family/check", "/family/scan", "/portal", "/portal/api/notice", "/portal/api/register", "/portal/api/login", "/portal/api/logout", "/portal/api/reset",
          "/classroom/cases", "/classroom/check/{cid}", "/auth/request-code", "/auth/verify", "/auth/logout", "/auth/me", "/cron/scan"}
SENSITIVE_TRIAGE = {"/queue", "/intake", "/intake/{iid}", "/intake/{iid}/review", "/intake/{iid}/reanalyze", "/analyze-intake", "/report/{rid}.pdf"}

def routes():
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef):
            for d in n.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ("get", "post", "api_route") and d.args:
                    yield d.args[0].value, d.func.attr, n
def fsrc(n): return ast.get_source_segment(SRC, n)
def fn(name): return fsrc(next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name))

class HTTPException(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg
class App:
    def get(s, p): return lambda f: f
    post = get

def base():
    ns = dict(re=re, json=json, os=os, dt=dt, HTTPException=HTTPException, app=App(), BaseModel=object, Field=lambda d=None, **k: d, Depends=lambda x: None, user=None, admin=None,
              now=lambda: dt.datetime.now(dt.UTC).replace(tzinfo=None, microsecond=0))
    exec(SRC[SRC.index("ROLES = {"):SRC.index("class RoleIn")], ns); exec(SRC[SRC.index("DEFAULT_CLINIC = 1"):SRC.index("def idcol")], ns); return ns

class RouteAuthorization(unittest.TestCase):
    def test_every_route_is_authenticated_or_deliberately_public(self):
        for path, _, n in routes():
            sig = fsrc(n).split("\n")[0]
            if path in PUBLIC: continue
            self.assertTrue("Depends(user)" in sig or "Depends(admin)" in sig or "Depends(patient)" in sig, f"{path} has no authentication")
    def test_admin_routes_require_admin(self):
        for path, _, n in routes():
            if path.startswith("/admin/"): self.assertIn("Depends(admin)", fsrc(n).split("\n")[0], path)
    def test_triage_data_routes_check_the_triage_permission(self):
        seen = set()
        for path, _, n in routes():
            if path in SENSITIVE_TRIAGE: seen.add(path); self.assertIn('need(u, "triage")', fsrc(n), path)
        self.assertEqual(seen, SENSITIVE_TRIAGE)
    def test_stock_changes_and_signoff_check_roles(self):
        for path, how, n in routes():
            if path.startswith("/stock") and how == "post": self.assertIn('need(u, "stock")', fsrc(n), path)
        self.assertIn("need(u,", fn("sign"))
    def test_public_list_is_exactly_what_the_code_exposes(self):
        open_ = {p for p, _, n in routes() if not any(d in fsrc(n).split("\n")[0] for d in ("Depends(user)", "Depends(admin)", "Depends(patient)"))}
        self.assertEqual(open_, PUBLIC, "a route became public or was removed: review it")

class PortalRoutes(unittest.TestCase):
    def test_patient_and_staff_authentication_are_never_mixed(self):
        for path, _, n in routes():
            line, body = fsrc(n).split("\n")[0], fsrc(n)
            if path.startswith("/portal-admin/"): self.assertIn("Depends(user)", line, path); self.assertNotIn("Depends(patient)", line, path); self.assertIn("need(u,", body, path)   # staff endpoints: staff login + a role check
            if path.startswith("/portal/api/") and path not in PUBLIC: self.assertIn("Depends(patient)", line, path); self.assertNotIn("Depends(user)", line, path)
    def test_the_portal_never_calls_an_ai_service_or_writes_clinical_records(self):
        block = SRC[SRC.index("# ---------------------------------------------------------------- Phase 3: patient portal"):SRC.index('@app.get("/formulary")')]
        for banned in ("llm_json", "GKEY", "UPDATE intake", "UPDATE encounter ", "INSERT INTO intake", "INSERT INTO encounter", "UPDATE audit"): self.assertNotIn(banned, block, banned)

class Behaviour(unittest.TestCase):
    def test_audit_log_never_returns_the_stored_result_and_hides_legacy_statements(self):
        con = sqlite3.connect(":memory:"); con.row_factory = sqlite3.Row
        con.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref INTEGER, prev TEXT, hash TEXT, actor TEXT, clinic_id INTEGER)")
        con.execute("INSERT INTO audit(id,kind,input,ai,hash,prev) VALUES(1,'triage','my chest hurts badly','{\"result\":{\"soap\":{\"S\":\"secret words\"}}}','h1','GENESIS')")
        con.execute("INSERT INTO audit(id,kind,input,ai,hash,prev) VALUES(2,'triage','intake MF-1','{\"result\":{\"soap\":{\"S\":\"secret words\"}}}','h2','h1')")
        class W:
            def execute(s, q, p=()): return con.execute(q, p)
            def close(s): pass
        ns = base(); ns.update(db=lambda: W(), sign_state=lambda c: {}); exec(fn("audit_log"), ns)
        for role in ("pharmacist", "nurse", "admin"):
            out = ns["audit_log"]({"role": role}); blob = json.dumps(out)
            self.assertNotIn("secret words", blob); self.assertTrue(all("ai" not in r for r in out["rows"]))
            inputs = {r["id"]: r["input"] for r in out["rows"]}
            self.assertEqual(inputs[2], "intake MF-1"); self.assertEqual(inputs[1], "[restricted]" if role == "pharmacist" else "my chest hurts badly")
    def test_old_queue_is_closed_to_pharmacists_before_any_data_is_read(self):
        ns = base(); ns.update(db=lambda: (_ for _ in ()).throw(AssertionError("DB must not be touched")), sign_state=None); exec(fn("queue"), ns)
        with self.assertRaises(HTTPException) as e: ns["queue"]({"role": "pharmacist"})
        self.assertEqual(e.exception.code, 403)
    def test_rate_limit_fails_closed(self):
        ns = base(); ns.update(db=lambda: (_ for _ in ()).throw(RuntimeError("db down"))); exec(fn("limited"), ns)
        self.assertTrue(ns["limited"]("k", 5, 60))
    def test_stock_cannot_go_negative_even_if_another_request_got_there_first(self):
        con = sqlite3.connect(":memory:"); con.row_factory = sqlite3.Row
        con.execute("CREATE TABLE stock(id INTEGER PRIMARY KEY, drug TEXT, qty INTEGER, removed INTEGER DEFAULT 0)"); con.execute("INSERT INTO stock(id,drug,qty) VALUES(1,'amoxicillin',2)")
        class W:
            def execute(s, q, p=()):
                if q.startswith("SELECT drug,qty"): return iter([{"drug": "amoxicillin", "qty": 10}]) if False else type("C", (), {"fetchone": lambda self: {"drug": "amoxicillin", "qty": 10}})()   # stale read: pretends 10 are left
                return con.execute(q, p)
            def commit(s): con.commit()
            def close(s): pass
        ns = base(); logs = []; ns.update(db=lambda: W(), log=lambda *a, **k: logs.append(a), AdjustIn=object); exec(fn("stock_adjust"), ns)
        B = type("B", (), dict(delta=-8, reason="dispensed"))
        with self.assertRaises(HTTPException) as e: ns["stock_adjust"](1, B(), {"role": "pharmacist", "email": "p@x.com"})
        self.assertEqual(e.exception.code, 409); self.assertEqual(con.execute("SELECT qty FROM stock").fetchone()[0], 2); self.assertEqual(logs, [])
    def test_pdf_role_check_and_access_log(self):
        try: import reportlab  # noqa
        except ImportError: self.skipTest("reportlab not installed")
        con = sqlite3.connect(":memory:"); con.row_factory = sqlite3.Row
        con.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, input TEXT, ai TEXT, rules TEXT, status TEXT, ref INTEGER, prev TEXT, hash TEXT, actor TEXT, clinic_id INTEGER)")
        con.execute("CREATE TABLE intake(audit_id INTEGER, clinic_id INTEGER, result TEXT)")
        res = {"triage": "Urgent", "red_flags": [], "soap": {"S": "s", "O": "o", "A": "a", "P": "p"}, "icd10": []}
        con.execute("INSERT INTO audit(id,ts,kind,ai,hash,actor) VALUES(1,'2026-01-01T00:00:00','triage',?, 'abcdef0123456789abcdef0123456789','n@x.com')", (json.dumps({"result": res}),))
        class W:
            def execute(s, q, p=()): return con.execute(q, p)
            def close(s): pass
        class R:
            def __init__(s, content, media_type=None, headers=None): s.content = content
        logs = []; ns = base(); ns.update(db=lambda: W(), log=lambda *a, **k: logs.append(a[1]), Response=R, setting=lambda k: ""); exec(fn("report_pdf"), ns)
        with self.assertRaises(HTTPException) as e: ns["report_pdf"](1, {"role": "pharmacist", "email": "p@x.com"})
        self.assertEqual(e.exception.code, 403); self.assertEqual(logs, [])
        self.assertTrue(ns["report_pdf"](1, {"role": "nurse", "email": "n@x.com"}).content.startswith(b"%PDF")); self.assertEqual(logs, ["viewed triage report #1"])

class Governance(unittest.TestCase):
    def test_ruleset_identity_and_review_status_are_declared_and_default_to_unreviewed(self):
        meta = json.loads((ROOT / "drugs.json").read_text())["_meta"]
        self.assertEqual(meta["review_status"], "unreviewed"); self.assertIsNone(meta["reviewed_by"]); self.assertTrue(meta["ruleset_version"])
        self.assertIn('"review_status", "unreviewed"', SRC)       # a missing _meta can never read as approved
    def test_real_data_mode_switches_external_ai_off_until_confirmed(self):
        self.assertRegex(SRC, r'if DATA_MODE == "real" and os\.getenv\("AI_DPA_CONFIRMED"\) != "1": GKEY = None')
    def test_triage_results_record_ruleset_and_model(self):
        self.assertIn('"ruleset": RULESET, "ai_model": LLM.get("model") if ai else None', SRC)

if __name__ == "__main__": unittest.main()
