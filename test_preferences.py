from contextlib import closing
from pathlib import Path
import json
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch
from werkzeug.security import generate_password_hash

import bootstrap
from app import create_app
from preferences import reset, sample

BASE = "http://127.0.0.1:8090"
HEADERS = {"Origin":BASE, "X-SecAudit":"1"}


class SettingsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"sample.db"
        self.password = secrets.token_hex(16)
        self.args = (self.path, secrets.token_bytes(32), generate_password_hash(self.password),
                     None, secrets.token_bytes(32))
        self.app = create_app(*self.args)
        self.app.testing = True
        sample(self.path)
        self.client = self.login(self.password)

    def login(self, password):
        client = self.app.test_client()
        self.assertEqual(self.post(client,"/login",password=password).status_code,200)
        return client

    def post(self, client, url, **data):
        return client.post(url,base_url=BASE,headers=HEADERS,json=data)

    def test_password_change_and_console_reset(self):
        other = self.login(self.password)
        new = secrets.token_hex(16)
        def change(old, repeat):
            return self.post(self.client,"/settings/password",current=old,new=new,repeat=repeat).status_code
        self.assertEqual(change("incorrect",new),409)
        self.assertEqual(change(self.password,"mismatch"),409)
        self.assertEqual(change(self.password,new),204)
        for client in (self.client,other):
            self.assertEqual(client.get("/settings",base_url=BASE).status_code,401)
        self.app = create_app(*self.args)
        self.assertEqual(self.post(other,"/login",password=self.password).status_code,401)
        users = [self.login(new), self.login(new)]
        with patch("sys.stdin.isatty",return_value=False), self.assertRaises(SystemExit):
            reset(self.path)
        final = secrets.token_hex(16)
        with patch("sys.argv",["preferences.py"]), patch("sys.stdin.isatty",return_value=True), \
                patch("getpass.getpass",return_value=final):
            reset(self.path)
        for user in users:
            self.assertEqual(user.get("/settings",base_url=BASE).status_code,401)
        self.assertEqual(self.post(other,"/login",password=new).status_code,401)
        self.login(final)
        self.assertNotIn(final.encode(),self.path.read_bytes())

    def test_hide_restore(self):
        def change(ids,hide=True,confirm=True):
            return self.post(self.client,"/settings/visibility",projects=ids,hidden=hide,confirmed=confirm).status_code
        self.assertEqual(change([2],confirm=False),400)
        self.assertEqual(change([2,1]),400)
        self.assertEqual(self.client.get("/?project=2",base_url=BASE).status_code,200)
        self.assertEqual(change([2]),204)
        for page in ("/","/projects","/results","/history","/coverage","/reports","/choose-project"):
            self.assertNotIn(b"Training lab",self.client.get(page,base_url=BASE).data)
        self.assertEqual(self.client.get("/reports/export?project=2",base_url=BASE).status_code,404)
        self.assertEqual(change([2],False),204)
        self.assertIn(b"Training lab",self.client.get("/reports",base_url=BASE).data)

    def report(self):
        url = "/reports/export?project=1&format=html&include=findings&include=log"
        return self.client.get(url,base_url=BASE).get_data(as_text=True)

    def test_first_actions_exclude_owner_decisions(self):
        from flask import g
        from results import collect
        with closing(sqlite3.connect(self.path)) as db, db:
            data = dict(tool="semgrep", details=[dict(rule="Example "+str(n), path="src/demo.py",
                line=n, severity="ERROR", fix="Check input") for n in range(1,4)])
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",
                       (json.dumps(data),))
            with self.app.app_context():
                g.db = db
                db.row_factory = sqlite3.Row
                rows = collect(1)[0]
        cover = self.report().split("</section>")[0]
        self.assertIn("What to do first",cover)
        self.assertEqual(cover.count("<li>"),3)
        self.assertIn("1 open item not shown here.",cover)
        self.assertNotIn("HTTPS service",cover)
        for row,action in zip(rows,["Mark fixed","Accept risk","False positive","Mark fixed"],strict=True):
            answer = self.post(self.client,"/projects/1/results/"+row["identity"]+"/decision",
                action=action,reason="Reviewed in ticket 32",confirm=True,upload=row["upload"],revision=0)
            self.assertEqual(answer.status_code,201)
        cover, body = self.report().split("</section>")
        self.assertIn("No open findings need action.",cover)
        self.assertIn("0 open items not shown here.",cover)
        self.assertNotIn("<li>",cover)
        for status in ("Fixed","False positive","Risk accepted"):
            self.assertIn(status,body)

    def test_observations_precede_compact_coverage(self):
        page = self.report()
        self.assertLess(page.index("Finding details"),page.index("Coverage gaps"))
        self.assertIn("An open port is an observation. It does not prove a vulnerability.",page)
        self.assertIn("<b>Next step</b>",page)
        self.assertNotIn("<b>Fix</b>",page)
        self.assertIn("<thead>",page)
        self.assertEqual(page.split("<tbody>")[1].split("</tbody>")[0].count("<tr>"),7)

    def test_unconfirmed_and_limited_detail_match_log(self):
        page = self.report()
        self.assertIn("could not verify what DefectDojo received",page)
        self.assertNotIn("This older import",page)
        self.assertIn("Imports with limited detail · 0",page)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",
                       (json.dumps(dict(tool="nmap",accepted=1)),))
        page = self.report()
        self.assertIn("Imports with limited detail · 1",page)
        self.assertEqual(page.count("<b>Limited detail</b>"),1)
        history = self.client.get("/history?project=1",base_url=BASE).get_data(as_text=True)
        self.assertEqual(history.count("Limited detail"),1)
        self.assertIn("could not verify what DefectDojo received",history)

    def test_exact_domain_zap_before_import(self):
        policy = dict(allow=["First.example.test", "second.example.test", "blocked.example.test",
                             "*.wild.example.test", "192.0.2.2", "2001:db8::1"],
                      exclude=["blocked.example.test"])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE projects SET policy=? WHERE id=2", (json.dumps(policy),))
            self.assertEqual(db.execute("SELECT count(*) FROM uploads WHERE project=2").fetchone()[0],0)
        rows = self.client.get("/projects/2/coverage",base_url=BASE).json["coverage"]
        self.assertEqual([(r["asset"],r["status"]) for r in rows if r["tool"]=="zap"],
                         [("first.example.test","Not tested"),("second.example.test","Not tested")])
        page = self.client.get("/reports/export?project=2",base_url=BASE).get_data(as_text=True)
        self.assertEqual(page.count("<br>ZAP</td><td><b>Not tested</b>"),2)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(2,'Imported',?)",
                       (json.dumps(dict(tool="zap-xml")),))
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(2,'Imported',?)",
                       (json.dumps(dict(tool="zap-xml",evidence=[dict(asset="first.example.test",
                                                                    scope=["example"])])),))
        updated = self.client.get("/projects/2/coverage",base_url=BASE).json
        self.assertEqual(updated["legacy"][0]["status"],"Unknown")
        self.assertEqual([(r["asset"],r["status"]) for r in updated["coverage"] if r["tool"]=="zap"],
                         [("first.example.test","Unknown"),("second.example.test","Not tested")])

    def test_code_and_network_evidence_have_separate_gaps(self):
        notice = "No code or dependency report has been imported."
        self.assertEqual(self.report().count(notice),1)
        def tools():
            rows = self.client.get("/projects/1/coverage",base_url=BASE).json["coverage"]
            return {asset:{r["tool"] for r in rows if r["asset"]==asset} for asset in {r["asset"] for r in rows}}
        self.assertEqual(tools(),{"192.0.2.1":{"nmap","nuclei","zap"},
                                  "demo.example.test":{"nmap","nuclei","subfinder","zap"}})
        with closing(sqlite3.connect(self.path)) as db, db:
            for kind,asset in [("semgrep","src/demo.py"),("zap-xml","app.example.test")]:
                db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",
                    (json.dumps(dict(tool=kind,evidence=[dict(asset=asset,scope=["example"])])),))
        self.assertEqual(tools()["src/demo.py"],{"gitleaks","semgrep","trivy"})
        self.assertEqual(tools()["app.example.test"],{"zap","nuclei","nmap","subfinder"})
        self.assertNotIn(notice,self.report())

    def test_latest_revision_and_optional_history(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            for level,fix in [("WARNING","Previous guidance"), ("ERROR","Revised guidance")]:
                data = dict(tool="semgrep", details=[dict(rule="Example", path="src/demo.py",
                    line=9, severity=level, fix=fix)])
                db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",
                           (json.dumps(data),))
        path = "/reports/export?project=1&include=findings"
        page = self.client.get(path,base_url=BASE).get_data(as_text=True)
        for label in ("High priority", "High severity", "Revised guidance", "Semgrep", "src/demo.py"):
            self.assertIn(label,page)
        self.assertNotIn("Previous guidance",page)
        self.assertIn(b"Previous guidance",self.client.get(path+"&include=changes",base_url=BASE).data)

    def test_grouped_report_preserves_decisions_and_offline_privacy(self):
        from flask import g
        from results import collect
        with closing(sqlite3.connect(self.path)) as db, db:
            details = [dict(rule="Form validation",path="src/forms.py",line=i,
                severity="WARNING" if i==1 else "ERROR",fix="Check the form length." if i<3 else "Other fix")
                for i in range(1,4)]
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",
                       (json.dumps(dict(tool="semgrep", details=details)),))
            with self.app.app_context():
                g.db = db
                db.row_factory = sqlite3.Row
                row = next(r for r in collect(1)[0] if r["location"].endswith("line 2"))
        answer = self.post(self.client,"/projects/1/results/"+row["identity"]+"/decision",
            action="Accept risk",reason="Reviewed in ticket 32",confirm=True,upload=row["upload"],revision=0)
        self.assertEqual(answer.status_code,201)
        path = "/reports/export?project=1&include=findings&layout=grouped"
        page = self.client.get(path,base_url=BASE).get_data(as_text=True)
        self.assertIn("4 findings in 3 groups",page)
        self.assertIn("2 occurrences",page)
        self.assertIn("Risk accepted",page)
        self.assertIn("Medium · Open",page)
        self.assertIn("High · Risk accepted",page)
        self.assertIn(row["identity"],page)
        self.assertNotIn(row["identity"],self.client.get(path+"&format=html",base_url=BASE).get_data(as_text=True))
        self.assertNotIn("occurrences</h3>",self.report())
        self.assertEqual(self.report().count("Check the form length."),3)  # two detail rows and one cover recommendation

    def test_grouping_requires_same_rule_tool_message_and_fix(self):
        from preferences import group_findings
        row = dict(tool="ZAP",name="Example",rule="1",message="Example",fix="Review")
        rows = [dict(row,identity="a"),dict(row,identity="b")]
        for key in ("tool","name","rule","message","fix"):
            rows.append({**row,key:"Other","identity":key})
        rows.extend(dict(row,rule=None,identity=x) for x in ("old1","old2"))
        self.assertEqual([len(group) for group in group_findings(rows,True)],[2]+[1]*7)
        self.assertEqual(len(group_findings(rows,False)),len(rows))

    def test_expired_session_requires_login_for_report_and_settings(self):
        from datetime import timedelta
        self.app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=-1)
        for url in ("/reports/export?project=1&include=findings", "/settings"):
            self.assertEqual(self.client.get(url,base_url=BASE).status_code,401)

    def test_preview_grouped_project_is_separate(self):
        path = self.path.with_name("preview.db")
        app = create_app(path,*self.args[1:])
        sample(path,repeated=True)
        client = app.test_client()
        self.post(client,"/login",password=self.password)
        page = client.get("/reports/export?project=3&include=findings&layout=grouped",base_url=BASE)
        self.assertIn(b"24 occurrences",page.data)
        self.assertIn(b"23 open items not shown here.",page.data)
        for suffix in ("&include=findings&layout=individual", ""):
            report = client.get("/reports/export?project=3"+suffix,base_url=BASE)
            self.assertIn(b"21 open items not shown here.",report.data)
        self.assertEqual(page.data.count(b'class="review" href="/results?'),24)
        self.assertNotIn(b"Report examples",self.client.get("/reports",base_url=BASE).data)

    def test_required_report_and_html(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE projects SET name='<script>alert(1)</script>' WHERE id=1")
        for query in ("","&include=findings&include=log&include=events&include=changes"):
            result = self.client.get("/reports/export?project=1&format=html"+query,base_url=BASE)
            self.assertEqual(result.status_code,200)
            page = result.get_data(as_text=True)
            self.assertNotIn("<script",page)
            for label in ("Unresolved imports · 1","Not tested","Coverage gaps","Coverage summary",
                          "Limitations","private.example.test","192.0.2.1","Exclusions","Omitted sections"):
                self.assertIn(label,page)
            cover, body = page.split("</section>")
            self.assertIn("HTTPS service",cover)
            self.assertEqual("HTTPS service" in body, bool(query))
            self.assertEqual("<h2>Finding details</h2>" in body, bool(query))
            self.assertEqual("Omitted sections</b> · None" in page,bool(query))


class DispatcherTests(unittest.TestCase):
    def test_future_main_and_invalid_candidate(self):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            client = Mock()
            client.installed.return_value = {}
            version = ["a"]
            client.remote_version.side_effect = lambda branch: version[0]*40
            def git(op, *args, **kw):
                if op=="show":
                    return ("def main(): return '"+version[0]+"'").encode()
            client.git.side_effect = git
            with patch.multiple(bootstrap, HOME=home, POINTER=home/"pointer"):
                first = bootstrap.refresh(client)
                self.assertEqual(bootstrap.load(first).main(),"a")
                version[0]="b"
                self.assertEqual(bootstrap.refresh(client,"other"),first)
                second = bootstrap.refresh(client)
                self.assertEqual(bootstrap.load(second).main(),"b")
                self.assertEqual(bootstrap.load(first).main(),"a")
                client.git.side_effect = lambda *a,**kw: b"broken syntax!"
                version[0]="c"
                with self.assertRaises(SyntaxError):
                    bootstrap.refresh(client)
                self.assertEqual(bootstrap.current(),second)
