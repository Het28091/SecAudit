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
            self.assertEqual("HTTPS service" in page, bool(query))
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
