import json
import time
import unittest
import test_app
from evidence import entries, TOOLS
from preview import review
from policy import Scope
from test_local_fields import cases


def report(exit_code="success", age=0):
    end = int(time.time()) - age
    return (f'<nmaprun scanner="nmap" start="{end-60}"><host><status state="up"/>'
            '<address addrtype="ipv4" addr="192.0.2.1"/><ports>'
            '<port protocol="tcp" portid="443"><state state="open"/></port>'
            '<port protocol="tcp" portid="80"><state state="closed"/></port>'
            '</ports></host><runstats>'
            f'<finished exit="{exit_code}" time="{end}" summary="PRIVATE"/>'
            '<hosts up="1" down="0" total="1"/></runstats></nmaprun>').encode()


class Evidence(unittest.TestCase):
    setUpClass = classmethod(test_app.ApiTests.setUpClass.__func__)
    tearDownClass = classmethod(test_app.ApiTests.tearDownClass.__func__)
    setUp = test_app.ApiTests.setUp
    post = test_app.ApiTests.post
    get = test_app.ApiTests.get
    setup_project = test_app.ApiTests.setup_project
    confirmed_post = test_app.ApiTests.confirmed_post
    upload = test_app.ApiTests.upload

    def test_local_scope_and_no_lookup(self):
        self.setup_project()
        self.assertEqual(self.upload(report()).json["coverage"], "Tested")
        self.server.replies = [(404, {})]
        calls = len(self.server.calls)
        row = self.get("/uploads/1/coverage").json["coverage"][0]
        self.assertEqual(row["scope"], ["443/tcp", "80/tcp"])
        self.assertEqual(row["source"], "Report")
        matrix = self.get("/projects/1/coverage").json["coverage"]
        self.assertIn(dict(row, upload=1, state="Imported"), matrix)
        self.assertEqual(sum(item["status"]=="Not tested" for item in matrix), 6)
        self.assertEqual(len(self.server.calls), calls)
        self.assertNotIn(b"PRIVATE", self.db.read_bytes())

    def test_failed_partial_stale_and_unconfirmed(self):
        for raw, status in [(report("error"), "Failed"), (report(age=31*86400), "Unknown"),
                            (report(age=-500), "Unknown"), (report("other"), "Unknown"),
                            (report().replace(b'total="1"', b'total="2"'), "Partial"),
                            (report().replace(b'</host>', b'</host><host/>'), "Partial")]:
            _, info = review("nmap", raw, Scope(["192.0.2.1"], []), bytes(32))
            self.assertEqual(entries(info, "Imported")[0]["status"], status)
        self.setup_project()
        self.server.replies = [(503, {})]
        self.assertEqual(self.upload(report()).status_code, 502)
        self.assertEqual(self.get("/uploads/1/coverage").json["status"], "Unknown")
        self.assertEqual(self.get("/projects/1/coverage").json["coverage"][0]["state"], "Unconfirmed")

    def test_empty_never_means_tested(self):
        self.setup_project()
        for raw in (b"", report().replace(b'"open"', b'"closed"')):
            result = self.upload(raw)
            self.assertEqual(result.json["coverage"], "Unknown")
            self.assertNotIn("preview", result.json)
        result = self.client.post(
            "/projects/1/uploads", base_url=test_app.BASE, json={"results":[]},
            headers={**test_app.HEADERS, "X-SecAudit-Format":"semgrep"})
        self.assertEqual(result.status_code, 422)
        self.assertEqual(result.json["coverage"], "Unknown")
        self.assertFalse(self.server.calls)

    def test_expiry_and_legacy_records_are_conservative(self):
        from unittest.mock import patch
        import sqlite3
        self.setup_project()
        self.upload(report())
        with patch("evidence.time") as clock:
            clock.time.return_value = time.time()+31*86400
            self.assertEqual(self.get("/uploads/1/coverage").json["status"], "Unknown")
        from contextlib import closing
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO uploads(id,project,state,metadata) VALUES(83,1,'Unconfirmed',?)",
                       (json.dumps({"tool": "semgrep"}),))
        response = self.get("/projects/1/coverage").json
        self.assertEqual(response["legacy"][0]["state"], "Unconfirmed")
        self.assertEqual(next(item["status"] for item in response["coverage"]
                              if item["tool"]=="semgrep"), "Unknown")

    def test_formats_without_completion_are_unknown(self):
        tools = {"nmap"}
        for kind, raw, _ in [*cases(), ("subfinder-txt", b"a.example.test", [])]:
            _, info = review(kind, raw, Scope(["*.example.test"], []), bytes(32))
            evidence = entries(info, "Inventory" if kind.startswith("subfinder") else "Imported")
            self.assertTrue(evidence)
            self.assertEqual(evidence[0]["status"], "Unknown")
            tools.add(evidence[0]["tool"])
            self.assertNotIn("PRIVATE", json.dumps(evidence))
            self.assertNotIn("opaquePrivate", json.dumps(evidence))
        self.assertEqual(tools, set(TOOLS))

    def test_manual_label_and_exact_template_scope(self):
        self.setup_project()
        raw = next(raw for kind,raw,_ in cases() if kind=="nuclei-json")
        result = self.confirmed_post("/projects/1/uploads", data=raw, base_url=test_app.BASE,
            headers={**test_app.HEADERS, "X-SecAudit-Format":"nuclei-json"}, content_type="application/json")
        self.assertEqual(result.status_code, 201)
        row = self.get("/uploads/1/coverage").json["coverage"][0]
        path = "/uploads/1/coverage/confirm"
        body = dict(confirm=True, finished=int(time.time()), asset=row["asset"], scope=["all"])
        self.assertEqual(self.post(path,json=body).status_code, 409)
        body["scope"] = row["scope"]
        self.assertIn("a.example.test", row["scope"][0])
        self.assertEqual(self.post(path,json=body).status_code, 201)
        matrix = self.get("/projects/1/coverage").json["coverage"]
        item = next(x for x in matrix if x["tool"]=="nuclei")
        self.assertEqual(item["source"], "Owner manual confirmation")
        self.assertEqual(item["status"], "Tested")
        self.assertEqual(item["report_status"], "Unknown")
        self.assertEqual(self.get("/uploads/1/coverage").json["status"], "Unknown")
