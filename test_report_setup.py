"""Synthetic Phase 6A tests. No destination, host folders or credentials required."""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from werkzeug.security import generate_password_hash

import launcher
from app import create_app
from launcher_backup import report_path
from report_setup import DECLARATION

BASE = "http://127.0.0.1:8090"
SAVE = "/settings/report-folder"
AUTH = "/projects/1/report-authorization"


class ReportSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.digest = generate_password_hash("fixture")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "fixture.db"
        self.dest = Mock()
        self.client = create_app(self.db, "test", self.digest, self.dest, bytes(32)).test_client()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO projects VALUES(1,'Test',1,?)",
                       (json.dumps(dict(allow=["*.example.test"], exclude=["private.example.test"])),))
        self.data = dict(path="D:/Reports", minutes=120, revision=0)
        self.auth = dict(confirmed=True, day=datetime.now(timezone.utc).date().isoformat(),
                         offset=0, domain="site.example.test", version=0)
        self.assertEqual(self.post("/login", dict(password="fixture")).status_code, 200)

    def post(self, path, data):
        return self.client.post(path, base_url=BASE, headers={"Origin": BASE, "X-SecAudit": "1"}, json=data)

    def test_path_policy(self):
        for path in ["C:/", "/", "relative", "C:foo", "//server/share", r"\\host\reports",
                     "C:/Windows/temp", "C:/Users/me/.ssh", "C:/Users/me/AppData/tmp",
                     "D:/reports/../Windows", "D:/reports,readonly", "/run/secrets",
                     "/etc/passwd", "D:/SecAudit", "C:/ProgramData", "/home/me", "C:/Users/me",
                     "D:/logs:stream", "C:/reports\n", "https://example.test", "D:/folder/CON"]:
            with self.subTest(path=path):
                self.assertEqual(self.post(SAVE, {**self.data, "path": path}).status_code, 400)
        self.assertEqual(report_path("d:\\Local Reports\\"), "D:/Local Reports")
        self.assertEqual(report_path("/srv/reports"), "/srv/reports")

    @patch.dict(os.environ, {"SECAUDIT_BUILD": "", "SECAUDIT_REPORT_DIR": ""})
    def test_folder_states(self):
        self.assertIn(b"Not configured", self.client.get("/settings", base_url=BASE).data)
        for minutes in (0, True, 1441, "120"):
            self.assertEqual(self.post(SAVE, {**self.data, "minutes": minutes}).status_code, 400)
        self.assertEqual(self.post(SAVE, self.data).json["status"], "Path saved")
        self.assertEqual(self.post(SAVE, self.data).status_code, 409)
        os.environ["SECAUDIT_BUILD"] = "test"
        def check(label):
            self.assertIn(label.encode(), self.client.get("/?project=1", base_url=BASE).data)
        check("Restart required")
        os.environ["SECAUDIT_REPORT_DIR"] = "D:/Reports"
        with patch("report_setup.accessible", return_value=False):
            check("Unavailable")
        with patch("report_setup.accessible", return_value=True):
            check("Connected")
        self.assertFalse(self.dest.mock_calls)

    def test_scope_and_history(self):
        for update in (dict(confirmed=False), dict(day="1999-01-01"), dict(version=2),
                       dict(domain="private.example.test"), dict(domain="*.example.test"),
                       dict(domain="site.example.test.invalid"), dict(domain="a.b.example.test"),
                       dict(domain="https://site.example.test"), dict(domain="example.test")):
            self.assertEqual(self.post(AUTH, {**self.auth, **update}).status_code, 409)
        self.assertEqual(self.post(AUTH, self.auth).status_code, 200)
        self.assertIn(b"Authorized", self.client.get("/?project=1", base_url=BASE).data)
        self.assertEqual(self.post("/projects/1/scope", dict(version=0, allow=["other.test"])).status_code, 200)
        self.assertIn(b"Review required", self.client.get("/?project=1", base_url=BASE).data)
        self.assertEqual(self.post(AUTH, self.auth).status_code, 409)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT domain,declaration,scope_version FROM report_authorizations").fetchall(),
                             [("site.example.test", DECLARATION, 0)])
            self.assertFalse(db.execute("SELECT * FROM uploads").fetchall())
        self.assertFalse(self.dest.mock_calls)

    def test_exact_address_authorization(self):
        policy = dict(version=0, allow=["127.0.0.1", "192.0.2.0/24", "2001:db8::/32"],
                      exclude=["192.0.2.8", "2001:db8:1::/48"])
        self.assertEqual(self.post("/projects/1/scope", policy).status_code, 200)
        data = dict(self.auth, domain="127.0.0.1", version=1)
        for update in (dict(confirmed=False), dict(confirmed=1), dict(day="1999-01-01"), dict(version=0)):
            self.assertEqual(self.post(AUTH, {**data, **update}).status_code, 409)
        for target in ("127.0.0.2", "192.0.2.8", "2001:db8:1::a", "::ffff:127.0.0.1",
                       "127.0.0.1/32", "192.0.2.0/24", "2001:db8::1/128", "127.0.0.1:80",
                       "[2001:db8::1]", "2001:db8::1%eth0", "127.000.0.1", "127.1",
                       "http://127.0.0.1", "127.0.0.1 ", 2130706433, None):
            with self.subTest(target=target):
                self.assertEqual(self.post(AUTH, dict(data, domain=target)).status_code, 409)
        for target in ("127.0.0.1", "192.0.2.9", "2001:0DB8:0:0:0:0:0:1"):
            self.assertEqual(self.post(AUTH, dict(data, domain=target)).status_code, 200)
            self.assertIn(b"Authorized", self.client.get("/?project=1", base_url=BASE).data)
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute("SELECT domain,declaration FROM report_authorizations ORDER BY id").fetchall()
            self.assertEqual(rows, [(x, DECLARATION) for x in ("127.0.0.1", "192.0.2.9", "2001:db8::1")])
        self.assertEqual(self.post("/projects/1/scope", dict(version=1, allow=["127.0.0.1"])).status_code, 200)
        self.assertIn(b"Review required", self.client.get("/?project=1", base_url=BASE).data)
        self.assertFalse(self.dest.mock_calls)

    def test_setup_requires_owner(self):
        self.post("/logout", {})
        for url, data in [(AUTH,self.auth),(SAVE,self.data)]:
            self.assertEqual(self.post(url,data).status_code, 401)

    @patch.object(launcher, "folder_request", return_value=["D:/Reports", 7])
    def test_launcher_consent_and_missing_folder(self, request):
        with patch.object(launcher, "checked_folder", side_effect=FileNotFoundError):
            ask = Mock()
            self.assertEqual(launcher.folder_plan("img", {}, Mock(), ask), ("",7))
            ask.assert_not_called()
        with patch.object(launcher, "checked_folder", return_value="D:/Reports"):
            with self.assertRaises(launcher.Stop):
                launcher.folder_plan("img", {}, Mock(), Mock(return_value=False))
            self.assertEqual(launcher.folder_plan("img", {}, Mock(), Mock(return_value=True)), ("D:/Reports",0))
            self.assertIn("target=/reports/inbox,readonly", launcher.mount("D:/Reports", "/reports/inbox")[1])
