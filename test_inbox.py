"""Synthetic local folder tests with a disposable database and a recording destination."""
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from werkzeug.security import generate_password_hash

import inbox
import report_setup
from app import create_app
from test_app import BASE, HEADERS, PROJECT, XML
from test_local_fields import cases

ROOT = "/projects/1/inbox/"


class FolderJobs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = generate_password_hash("fixture")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "inbox"
        self.folder.mkdir()
        self.path = self.folder.parent / "settings.db"
        self.dest = Mock()
        self.app = create_app(self.path, "test", self.password, self.dest, bytes(32))
        self.client = self.app.test_client()
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.worker = inbox.Worker(self.app, self.path)
        for mock in (patch.object(report_setup, "INBOX", self.folder),
                     patch.object(report_setup, "accessible", return_value=True),
                     patch.dict(os.environ, SECAUDIT_REPORT_DIR="D:/Reports")):
            mock.start()
            self.addCleanup(mock.stop)
        self.post("/login", {"password": "fixture"})
        self.assertEqual(self.post("/projects", PROJECT).status_code, 201)
        self.post("/settings/report-folder", dict(path="D:/Reports", minutes=1, revision=0))
        self.dest.reset_mock()

    def post(self, path, data=None):
        return self.client.post(path, base_url=BASE, headers=HEADERS,
                                json={"confirm": True} if data is None else data)

    def watch(self):
        day = datetime.now(timezone.utc).date().isoformat()
        response = self.post("/projects/1/report-authorization", dict(
            day=day, confirmed=True, domain="web.example.test", version=0, offset=0))
        self.assertTrue(response.status_code < 300, response.data)
        self.assertEqual(self.post(ROOT+"start").status_code, 200)

    def states(self):
        return [r[0] for r in self.db.execute("SELECT state FROM inbox_jobs ORDER BY id")]

    def drop(self, data=XML):
        (self.folder / "SECRET-file.xml").write_bytes(data)
        self.worker.tick()
        self.worker.tick()

    def test_background_and_gate(self):
        (self.folder / "preexisting").write_bytes(XML)
        self.assertEqual(self.post(ROOT+"start").status_code, 409)
        self.watch()
        self.assertEqual(self.post(ROOT+"start").status_code, 409)
        (self.folder / "unfinished.part").write_bytes(XML)
        (self.folder / "copy").write_bytes(XML)
        seen = []
        def observe(*args):
            seen.append(self.states())
            return inbox.process(*args)
        self.worker.runner = observe
        self.drop()
        self.assertEqual(seen, [["Running", "Queued"]])
        self.assertEqual(self.states(), ["Completed", "Queued"])
        worker = inbox.Worker(self.app, self.path)
        worker.tick()
        worker.tick()
        self.assertEqual(self.states(), ["Completed"] * 2)
        self.assertNotIn(b"SECRET", self.path.read_bytes())
        result = self.post(ROOT+"1/preview").json
        self.assertEqual(result["counts"], dict(accepted=1, excluded=1, rejected=0))
        self.assertEqual(self.dest.mock_calls, [])
        self.dest.request.return_value = {"id": 9}
        self.dest.send.return_value = 10
        self.dest.read.return_value = {"total": 1, "findings": []}
        for i in [1, 2]:
            data = self.post(ROOT+str(i)+"/preview").json
            r = self.post("/imports/confirm", dict(preview=data["preview"], confirm=True))
            self.assertIn(r.status_code, (201, 200), r.data)
        self.dest.send.assert_called_once()
        self.assertNotIn(b"SECRET", self.dest.send.call_args.args[1])
        self.assertEqual(self.db.execute("SELECT upload FROM inbox_jobs").fetchall(), [(1,), (1,)])
        self.assertEqual(self.post(ROOT+"1/preview").status_code, 404)

    def test_unreadable_and_excluded(self):
        self.watch()
        for i, data in enumerate((b"", b"<invalid>", XML.replace(b"web.", b"private.")), 1):
            self.drop(data)
            self.assertEqual(self.states(), ["Failed"]*i)
        preview = self.post(ROOT+"3/preview")
        self.assertEqual(preview.json["counts"]["accepted"], 0)
        self.assertNotIn("preview", preview.json)
        self.assertEqual(self.dest.mock_calls, [])

    def test_timeout(self):
        self.watch()
        self.worker.runner = lambda *args: inbox.process(*args[:-1], seconds=0.001)
        self.drop()
        self.assertEqual(self.states(), ["Timed out"])
        self.assertEqual(self.dest.mock_calls, [])

    def test_discard_revokes_confirmation(self):
        self.watch()
        self.drop(next(cases())[1])
        result = self.post(ROOT+"1/preview")
        self.assertEqual(result.json["counts"]["accepted"], 2)
        self.assertNotIn(b"FAKE_PRIVATE", self.path.read_bytes()+result.data)
        self.assertEqual(self.post(ROOT+"1/discard").status_code, 200)
        data = dict(preview=result.json["preview"], confirm=True)
        self.assertEqual(self.post("/imports/confirm", data).status_code, 409)
        self.assertTrue((self.folder/"SECRET-file.xml").exists())
        self.assertEqual(self.dest.mock_calls, [])

    def test_configuration_change(self):
        self.watch()
        self.drop()
        token = self.post(ROOT+"1/preview").json["preview"]
        self.post("/settings/report-folder", dict(path="D:/Other", minutes=10, revision=1))
        self.worker.tick()
        self.assertEqual(self.db.execute("SELECT active FROM inbox_watch").fetchone(), (0,))
        self.assertEqual(self.post("/imports/confirm", dict(preview=token, confirm=True)).status_code, 409)
        self.assertEqual(self.dest.mock_calls, [])

    def test_scope_change_during_processing(self):
        self.watch()
        def revised(*args):
            result = inbox.process(*args)
            with self.db:
                self.db.execute("""INSERT INTO scope_changes(project,previous,replacement)
                    VALUES(1,'{}','{}')""")
            return result
        self.worker.runner = revised
        self.drop()
        self.assertEqual(self.states(), ["Failed"])
        self.assertEqual(self.post(ROOT+"1/preview").status_code, 404)
        self.assertEqual(self.dest.mock_calls, [])

    def test_stop_during_processing(self):
        self.watch()
        def halt(*args):
            # HTTP requests and the background worker have separate Flask contexts.
            with ThreadPoolExecutor(max_workers=1) as http:
                self.assertEqual(http.submit(self.post, ROOT+"stop").result().status_code, 200)
            return inbox.process(*args)
        self.worker.runner = halt
        self.drop()
        self.assertEqual(self.states(), ["Failed"])
        self.assertEqual(self.post(ROOT+"1/preview").status_code, 404)
        self.assertEqual(self.dest.mock_calls, [])

    def test_restart_and_pagination(self):
        self.watch()
        self.drop()
        with self.db:
            self.db.execute("UPDATE inbox_jobs SET state='Running',info=NULL,payload=NULL")
            self.db.executemany("""INSERT INTO inbox_jobs(watch,marker,state,message)
                VALUES(1,?,'Failed','Fixture')""", [(str(i),) for i in range(25)])
        worker = inbox.Worker(self.app, self.path)
        worker.tick()
        self.assertEqual(self.states(), ["Completed"] + ["Failed"]*25)
        page = self.client.get("/?project=1&jobs_page=2", base_url=BASE)
        self.assertIn(b"job=1", page.data)
        self.assertEqual(self.dest.mock_calls, [])
