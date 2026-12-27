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
        self.assertEqual([item["tool"] for item in matrix if item["status"]=="Not tested"], ["nuclei"])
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

    def test_scan_clock_not_upload_clock(self):
        self.setup_project()
        old = self.upload(report(age=31*86400))
        self.assertEqual(old.status_code, 201)
        self.assertEqual(old.json["coverage"], "Unknown")
        self.assertEqual(self.get("/uploads/1/report").json["details"][0]["reason"], "Out of date")
        _, info = review("nmap", report(), Scope(["192.0.2.1"], []), bytes(32))
        end = info["run"]["ended"]
        for seconds, expected in [(30*86400, "Tested"), (30*86400+1, "Unknown")]:
            self.assertEqual(entries(info, "Imported", end+seconds)[0]["status"], expected)
        info["run"]["ended"] = None
        info["rejected"] = [{"record": 2}]
        self.assertEqual(entries(info, "Imported")[0]["status"], "Unknown")

    def test_inventory_export_has_no_remote_dependency(self):
        self.setup_project()
        response = self.confirmed_post("/projects/1/uploads", data=b"example.example.test",
            base_url=test_app.BASE, content_type="text/plain",
            headers={**test_app.HEADERS, "X-SecAudit-Format": "subfinder-txt"})
        self.assertEqual(response.status_code, 201)
        export = self.get("/uploads/1/report").json
        self.assertEqual(export["details"][0]["asset"], "example.example.test")
        self.assertEqual(export["coverage"], "Unknown")
        self.assertFalse(self.server.calls)

    def test_zap_requires_reported_web_service_on_same_open_port(self):
        self.setup_project()
        records = []
        for i, (service, method, confidence) in enumerate([
                ("http","probed",10), ("https","probed",10), ("https","table",10),
                ("http","probed",8), ("ssh","probed",10), ("https","probed",10)], 1):
            state = "closed" if i == 6 else "open"
            records.append(f'<host><status state="up"/><address addrtype="ipv4" addr="192.0.2.{i}"/>'
                f'<ports><port protocol="tcp" portid="{8000+i}"><state state="{state}"/>'
                f'<service name="{service}" method="{method}" conf="{confidence}"/></port>'
                '<port protocol="tcp" portid="443"><state state="open"/></port></ports></host>')
        raw = (f'<nmaprun scanner="nmap" start="{int(time.time())-60}">' + ''.join(records) + '</nmaprun>').encode()
        self.assertEqual(self.upload(raw).status_code,201)
        matrix = self.get("/projects/1/coverage").json["coverage"]
        self.assertEqual(len([r for r in matrix if r["tool"]=="nmap"]),6)
        self.assertEqual([(r["asset"],r["status"]) for r in matrix if r["tool"]=="zap"],
                         [("192.0.2.1","Not tested"),("192.0.2.2","Not tested")])

    def test_service_labels_are_local_only(self):
        self.setup_project()
        raw = report().replace(b'</port>', b'<service name="https" product="PRIVATE"/></port>', 1)
        self.assertEqual(self.upload(raw).status_code, 201)
        result = self.get("/uploads/1/report")
        self.assertEqual(result.json["details"][0]["reported_services"], {"443/tcp": "https"})
        self.assertNotIn(b"PRIVATE", result.data + self.db.read_bytes())
        self.assertNotIn(b"<service", self.server.calls[0][1])

    def test_metadata_is_minimized(self):
        for kind,raw,_ in cases():
            if kind not in ("trivy","semgrep"):
                continue
            envelope = json.loads(raw)
            envelope.update(version="1.2.3", Trivy={"Version": "2.3.4"},
                            CreatedAt="2026-01-01T01:00:00+01:00")
            _, info = review(kind,json.dumps(envelope).encode(), Scope(["example.test"], []),bytes(32))
            self.assertEqual(info["version"], "2.3.4" if kind=="trivy" else "1.2.3")
            self.assertEqual(info["scan_time"], "2026-01-01T00:00:00+00:00" if kind=="trivy" else None)
            envelope.update(version="FAKE_PRIVATE", Trivy={"Version": "FAKE_PRIVATE"}, CreatedAt="invalid")
            _, info = review(kind,json.dumps(envelope).encode(), Scope(["example.test"], []),bytes(32))
            self.assertIsNone(info["version"])
            self.assertIsNone(info["scan_time"])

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
        self.assertEqual(response["legacy"][0]["status"], "Unknown")
        self.assertFalse(any(item["tool"]=="semgrep" for item in response["coverage"]))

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
