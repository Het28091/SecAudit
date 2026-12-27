import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from flask import g
from werkzeug.security import generate_password_hash

from app import create_app
from fixtures_b import NMAP_FULL
from results import collect
from test_app import BASE, HEADERS, PROJECT
from test_local_fields import cases


class ResultsTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"test.db"
        self.dojo = Mock()
        self.dojo.send.return_value = 55
        self.dojo.read.return_value = {"findings": [], "total": 1}
        self.dojo.request.return_value = {"id": 9}
        self.app = create_app(self.path, "test", generate_password_hash("sample"), self.dojo, bytes(32))
        self.app.testing = True
        self.client = self.app.test_client()
        self.assertEqual(self.get("/results").status_code, 401)
        self.post("/login", password="sample")
        self.post("/projects", **PROJECT)
        self.source = json.loads(dict((k,r) for k,r,_ in cases())["semgrep"])

    def get(self, url):
        return self.client.get(url, base_url=BASE)

    def post(self, url, **body):
        return self.client.post(url, base_url=BASE, headers=HEADERS, json=body)

    def upload(self, raw=None, pid=1):
        response = self.client.post(f"/projects/{pid}/uploads", base_url=BASE,
            headers={**HEADERS, "X-SecAudit-Format":"auto"}, content_type="application/octet-stream",
            data=raw or json.dumps(self.source).encode())
        self.assertEqual(response.status_code, 200)
        result = self.post("/imports/confirm", preview=response.json["preview"], confirm=True)
        self.assertIn(result.status_code, (200,201))
        return result.json

    def rows(self, pid=1):
        with self.app.app_context(), closing(sqlite3.connect(self.path)) as db:
            g.db = db
            g.db.row_factory = sqlite3.Row
            return collect(pid)[0]

    def decide(self, item, action, expected=201, **kwargs):
        path = "/projects/1/results/" + item["identity"] + "/decision"
        data = dict(reason="Reviewed in ticket 32", confirm=True, upload=item["upload"],
                    revision=item["revision"], action=action)
        self.dojo.reset_mock()
        result = self.post(path, **{**data, **kwargs})
        self.assertEqual(result.status_code, expected)
        self.assertEqual(self.dojo.method_calls, [])
        if expected == 201:
            return self.rows()[0]

    def test_decision_history_and_guards(self):
        self.upload()
        row, = self.rows()
        for invalid in ("", "token=FAKE_VALUE", "https://example.test/private", "<script>"):
            self.decide(row, "Mark fixed", 400, reason=invalid)
        self.decide(row, "Mark fixed", 400, confirm=False)
        self.decide(row, "Override priority", 400, priority="anything")
        accepted = self.decide(row, "Accept risk")
        self.assertEqual(accepted["status"], "Risk accepted")
        self.decide(row, "False positive", 409)
        high = self.decide(accepted, "Override priority", priority="High")
        self.assertEqual((high["severity"], high["priority"]), ("Medium","High"))
        reset = self.decide(high, "Reset priority")
        self.assertEqual(reset["priority"], "Medium")
        undone = self.decide(reset, "Undo last decision")
        self.assertEqual(undone["priority"], "High")
        opened = self.decide(undone, "Reopen")
        self.assertEqual((opened["status"],len(opened["events"])), ("Open",5))
        self.assertNotIn(b"FAKE_VALUE", self.path.read_bytes())

    def test_reappearance_and_latest(self):
        self.upload()
        fixed = self.decide(self.rows()[0], "Mark fixed")
        self.assertTrue(self.upload()["reused"])
        self.assertFalse(self.rows()[0]["review"])
        self.source["results"][0]["extra"].update(severity="ERROR",fix="Use the latest setting")
        self.upload()
        row, = self.rows()
        self.assertTrue(row["review"] and row["changed"])
        self.assertEqual((row["status"],row["severity"],row["fix"]), ("Fixed","High","Use the latest setting"))
        self.decide(fixed,"Reopen",409)
        self.assertIn(b"Review needed", self.get("/results?project=1&upload=1").data)
        self.assertIn(b"reported again", self.get("/").data)
        self.assertTrue(self.decide(row,"Override priority",priority="Low")["review"])
        false = self.decide(self.rows()[0],"False positive")
        self.assertFalse(false["review"])
        self.source["version"] = "1.2.3"
        self.upload()
        again, = self.rows()
        self.assertTrue(again["review"])
        self.assertEqual(again["status"],"False positive")
        opened = self.decide(again,"Reopen")
        self.assertFalse(opened["review"])
        self.assertTrue(self.decide(opened,"Undo last decision")["review"])

    def test_test_projects_and_unconfirmed(self):
        self.post("/projects", **{**PROJECT, "name":"Lab", "engagement":10, "test":True})
        self.dojo.request.return_value = {"id":10}
        self.upload(pid=2)
        self.assertEqual(self.rows(None), [])
        self.assertNotIn(b"python.review-input",self.get("/results").data)
        self.assertIn(b"python.review-input",self.get("/results?project=2").data)
        self.assertEqual(self.get("/results?project=1&upload=1").status_code,404)
        self.decide(self.rows(2)[0],"Mark fixed",404)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE uploads SET state='Unconfirmed'")
        self.assertFalse(self.rows(2))

    def test_ports_and_legacy_proof(self):
        raw = NMAP_FULL.replace(b"</ports>", b'<port protocol="tcp" portid="80"><state state="closed"/></port></ports>')
        self.upload(raw)
        row, = self.rows()
        self.assertEqual(row["name"], "HTTPS service · Open port 443/tcp")
        self.decide(row,"Mark fixed")
        self.upload(NMAP_FULL)
        self.assertTrue(self.rows()[0]["review"])
        with closing(sqlite3.connect(self.path)) as db, db:
            for uid, payload in db.execute("SELECT id,metadata FROM uploads").fetchall():
                meta = json.loads(payload)
                meta.pop("open_ports")
                db.execute("UPDATE uploads SET metadata=? WHERE id=?", (json.dumps(meta),uid))
        self.assertEqual(self.rows()[0]["imports"], [2])
        self.assertIn(b"lack verifiable",self.get("/results?project=1&upload=1").data)

    def test_formats_filters_pagination(self):
        for kind, raw, _ in cases():
            if kind != "nuclei-jsonl":
                self.upload(raw)
        self.assertEqual(len(self.rows()),6)
        self.assertIn(b"2.0.1",self.get("/results?tool=Trivy").data)
        self.assertNotIn(b"PRIVATE_QUERY",self.get("/results").data)
        self.source["results"] = [{**self.source["results"][0],"path":f"forms/{i}.py"} for i in range(24)]
        self.upload()
        self.assertEqual(self.get("/results").data.count(b'class="finding"'),20)
        self.assertEqual(self.get("/results?page=2").data.count(b'class="finding"'),10)
        self.assertEqual(self.get("/results?severity=Medium&q=forms%2F4").data.count(b'class="finding"'),1)

    def test_legacy_history_is_local_and_explicit(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            for tool in ("Nmap","semgrep","subfinder-txt"):
                db.execute("INSERT INTO uploads(project,metadata,state) VALUES(1,?,?)",
                    (json.dumps(dict(tool=tool,accepted=5)), "Inventory" if tool.startswith("sub") else "Imported"))
        self.dojo.reset_mock()
        page = self.get("/history?project=1&tool=Nmap").data
        self.assertIn(b"Limited detail", page)
        self.assertIn(b"Accepted 5", page)
        self.assertIn(b"original open ports cannot be verified", page)
        self.assertIn(b"count was not saved", page)
        self.assertIn(b"older import",self.get("/coverage").data)
        self.assertEqual(self.dojo.method_calls, [])
        self.post("/logout")
        for path in ("/history","/coverage","/connection","/choose-project"):
            self.assertEqual(self.get(path).status_code,401)

    def test_titles_are_local_and_sanitized(self):
        extra = self.source["results"][0]["extra"]
        extra["metadata"]["title"] = "Form length check"
        self.upload()
        self.assertEqual(self.rows()[0]["name"], "Form length check")
        self.assertNotIn(b"Form length check", self.dojo.send.call_args.args[1])
        self.assertIn("regression test",self.rows()[0]["fix"])
        extra["metadata"]["title"] = "token=FAKE_PRIVATE_VALUE"
        self.upload()
        self.assertNotIn(b"FAKE_PRIVATE_VALUE", self.path.read_bytes())
        self.assertNotIn(b"FAKE_PRIVATE_VALUE", self.get("/results").data)

    def test_fresh_rpc_service_requires_reported_confidence(self):
        for method, confidence, known in (("probed",10,True),("table",3,False),("probed",9,False)):
            with self.subTest(method=method, confidence=confidence):
                raw = NMAP_FULL.replace(b'portid="443"', b'portid="135"').replace(
                    b'name="https" product="PRIVATE_BANNER" method="probed" conf="10"',
                    f'name="msrpc" method="{method}" conf="{confidence}"'.encode())
                self.upload(raw)
                row, = self.rows()
                expected = "MSRPC service" if known else "Unknown service"
                self.assertEqual(row["name"],expected+" · Open port 135/tcp")
                self.assertIn("Microsoft Remote Procedure Call",row["message"])
                self.assertEqual("uncertain" in row["message"],not known)
                for url in ("/results?project=1","/reports/export?project=1&include=findings"):
                    self.assertIn(row["name"],self.get(url).get_data(as_text=True))

    def test_service_guess_does_not_inherit_confidence_from_another_label(self):
        from policy import sanitize
        from policy import Scope
        raw = NMAP_FULL.replace(b"</ports>",
            b'<port protocol="tcp" portid="443"><state state="open"/>'
            b'<service name="msrpc" method="table" conf="3"/></port></ports>')
        _, metadata = sanitize(raw, Scope(PROJECT["allow"], PROJECT["exclude"]))
        self.assertNotIn("443/tcp",metadata["confident_services"].get("192.0.2.7",[]))

    def test_uncertain_service_and_loopback(self):
        from results import service_detail
        title,message = service_detail("127.0.0.1","443/tcp",{"reported_services":{"443/tcp":"https"}})
        self.assertIn("Unknown service", title)
        self.assertIn("HTTPS (uncertain)", message)
        self.assertIn("loopback",message)
        self.upload(NMAP_FULL.replace(b'name="https"', b'name="PRIVATE_BANNER"'))
        self.dojo.reset_mock()
        self.assertIn("Unknown service",self.rows()[0]["name"])
        self.assertNotIn(b"PRIVATE_BANNER",self.get("/results").data)
        self.assertFalse(self.dojo.method_calls)

    def test_offline_and_test_project_isolation(self):
        from dojo import DojoError
        self.upload()
        self.post("/projects", **{**PROJECT, "name":"Lab", "engagement":10, "test":True})
        self.dojo.request.return_value = {"id":10}
        self.upload(pid=2)
        self.dojo.project_product.side_effect = DojoError
        self.assertFalse(self.get("/connection").json["connected"])
        self.assertEqual(self.get("/history").data.count(b'class="entry"'),1)
        self.assertEqual(self.get("/history?project=2").data.count(b'class="entry"'),1)
        self.assertIn(b"does not prove the run finished",self.get("/coverage").data)
        self.assertIn(b"Choose a project",self.get("/choose-project").data)
