import ipaddress
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from werkzeug.security import generate_password_hash

from app import create_app, outbound_policy
from dojo import Dojo
from policy import Scope, domain, sanitize

BASE = "http://127.0.0.1:8090"
HEADERS = {"Origin": BASE, "X-SecAudit": "1"}
PROJECT = dict(name="Example", engagement=9, allow=["192.0.2.0/24", "*.example.test"],
               exclude=["192.0.2.8", "private.example.test"])
XML = b"""<nmaprun scanner="nmap" start="1700000000" version="7.95" args="SECRET">
<host><address addrtype="ipv4" addr="192.0.2.1"/>
<hostnames><hostname name="web.example.test"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<script output="SECRET"/><service product="SECRET"/></port></ports></host>
<host><address addrtype="ipv4" addr="192.0.2.8"/></host></nmaprun>"""


class PolicyTests(unittest.TestCase):
    def test_outbound_policy(self):
        guard = outbound_policy({("192.0.2.1", 8080)})
        guard("socket.getaddrinfo", ("nginx", 8080))
        guard("socket.connect", (None, ("192.0.2.1", 8080)))
        for event, args in [
            ("socket.getaddrinfo", ("unrelated.invalid", 8080)),
            ("socket.connect", (None, ("192.0.2.2", 8080))),
            ("socket.connect", (None, ("192.0.2.1", 443))),
            ("socket.sendto", (None, ("192.0.2.1", 8080))),
        ]:
            with self.assertRaises(PermissionError):
                guard(event, args)

    def test_loopback_report(self):
        raw = (b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n' +
               XML.replace(b'192.0.2.1', b'127.0.0.1').replace(
                   b'name="web.example.test"', b'type="PTR" name="localhost"'))
        scope = Scope(["127.0.0.1"], [])
        self.assertEqual(sanitize(raw, scope)[1]["accepted"], 1)
        self.assertEqual(sanitize(raw, Scope(["192.0.2.9"], []))[1]["accepted"], 0)
        self.assertEqual(sanitize(raw, Scope(["127.0.0.0/8"], ["127.0.0.1"]))[1]["accepted"], 0)
        for extra in (b' SYSTEM "file:///x"', b' [<!ENTITY a "b">]'):
            with self.assertRaises(ValueError):
                sanitize(raw.replace(b'nmaprun>', b'nmaprun' + extra + b'>', 1), scope)

    def test_single_label(self):
        scope = Scope(["*.example.test"], [])
        self.assertIsNone(scope.reason([domain("WEB.Example.TEST.")]))
        for name in ["example.test", "a.b.example.test", "webexample.test", "web.example.test.evil"]:
            self.assertTrue(scope.reason([domain(name)]))

    def test_invalid_rules(self):
        for value in ["*.test", "exаmple.test", "xn--abc.test", "https://example.test",
                      "abc..test", "*example.test", "192.0.2.3/24", "1.2.3.4%a"]:
            with self.assertRaises(ValueError):
                Scope([value], [])

    def test_ipv6(self):
        scope = Scope(["2001:db8::/32"], ["2001:db8::1"])
        self.assertIsNone(scope.reason([ipaddress.ip_address("2001:db8::2")]))
        self.assertTrue(scope.reason([ipaddress.ip_address("2001:db8::1")]))

    def test_mixed_identity(self):
        for name in [b"private.example.test", b"other.test"]:
            _, meta = sanitize(XML.replace(b"web.example.test", name),
                               Scope(PROJECT["allow"], PROJECT["exclude"]))
            self.assertEqual(meta["accepted"], 0)


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_request(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.calls.append((self.path, data, self.headers.get("Authorization")))
        status, payload = self.server.replies.pop(0)
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/forbidden")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    do_POST = do_GET = handle_request


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.hashed = generate_password_hash("test-only")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.calls = []
        self.server.replies = [(201, {"test_id": 7}), (200, {"id": 7, "engagement": 9}),
                               (200, {"count": 1, "results": [
                                   {"test": 7, "id": 3, "severity": "Low", "title": "SECRET"}]})]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "test.db"
        dojo = Dojo("fake", f"http://127.0.0.1:{self.server.server_port}")
        app = create_app(self.db, "test-key", self.hashed, dojo, bytes(32))
        app.testing = True
        self.client = app.test_client()

    def post(self, path, **kwargs):
        return self.confirmed_post(path, headers=HEADERS, base_url=BASE, **kwargs)

    def confirmed_post(self, path, **kwargs):
        before = len(self.server.calls)
        response = self.client.post(path, **kwargs)
        if response.is_json and "preview" in response.json:
            self.assertEqual(len(self.server.calls), before)
            return self.client.post("/imports/confirm", headers=HEADERS, base_url=BASE,
                                    json={"preview": response.json["preview"], "confirm": True})
        return response

    def get(self, path):
        return self.client.get(path, base_url=BASE)

    def test_preview_icon_policy(self):
        app = self.client.application
        app.config["SESSION_COOKIE_NAME"] = "secaudit_preview"
        # launcher_preview.guarded maps the preview host to BASE internally.
        page = self.client.get("/", base_url=BASE, headers={"X-Forwarded-Host": "invalid.test"})
        policy = page.headers["Content-Security-Policy"].split("; ")
        self.assertIn("img-src http://127.0.0.2:8091/static/favicon.ico "
                      "http://127.0.0.2:8091/static/favicon.svg", policy)
        self.assertNotIn(BASE, page.headers["Content-Security-Policy"])

    def test_workspace_icons(self):
        import struct
        page = self.get("/")
        policy = page.headers["Content-Security-Policy"].split("; ")
        paths = ["/static/favicon.ico", "/static/favicon.svg"]
        self.assertIn("img-src " + " ".join(BASE + path for path in paths), policy)
        for path in paths:
            self.assertIn(path.encode(), page.data)
        with self.get(paths[0]) as icon:
            data = icon.data
            self.assertEqual(struct.unpack_from("<HHH", data), (0, 1, 4))
            for index, size in enumerate((16, 32, 48, 64)):
                w, h, length, offset = struct.unpack_from("<BB6xII", data, 6 + index * 16)
                self.assertEqual((w, h), (size, size))
                self.assertLessEqual(offset + length, len(data))
                self.assertEqual(struct.unpack_from(">II", data, offset + 16), (size, size))
        with self.get(paths[1]) as icon:
            self.assertEqual(icon.mimetype, "image/svg+xml")
            self.assertIn(b"<svg", icon.data)

    def setup_project(self):
        self.assertEqual(self.post("/login", json={"password": "test-only"}).status_code, 200)
        self.assertEqual(self.post("/projects", json=PROJECT).status_code, 201)

    def upload(self, xml=XML):
        return self.post("/projects/1/uploads", data=xml, content_type="application/xml")

    def test_login_logout(self):
        self.assertEqual(self.get("/projects").status_code, 401)
        self.assertEqual(self.post("/login", json={"password": "wrong"}).status_code, 401)
        self.setup_project()
        self.assertEqual(len(self.get("/projects").json["projects"]), 1)
        self.post("/logout")
        self.assertEqual(self.get("/uploads").status_code, 401)

    def test_owner_workspace(self):
        self.assertIn(b"Sign in to SecAudit", self.get("/").data)
        self.setup_project()
        home = self.get("/")
        self.assertIn(b"Edit scope", home.data)
        self.assertIn(b"Example", home.data)
        self.assertIn("frame-ancestors 'none'", home.headers["Content-Security-Policy"])
        self.assertIn("script-src 'self'", home.headers["Content-Security-Policy"])
        self.post("/logout")
        self.assertNotIn(b"Example", self.get("/").data)
        self.assertEqual(self.post("/projects/1/scope", json={"version":0}).status_code, 401)

    def test_scope_change_invalidates_preview_and_stale_editor(self):
        self.setup_project()
        preview = self.client.post("/projects/1/uploads", data=XML, base_url=BASE,
                                   headers=HEADERS, content_type="application/xml").json["preview"]
        change = {"version": 0, "allow": ["192.0.2.2"], "exclude": []}
        self.assertEqual(self.post("/projects/1/scope", json=change).status_code, 200)
        self.assertEqual(self.post("/projects/1/scope", json=change).status_code, 409)
        self.assertEqual(self.post("/imports/confirm", json=dict(confirm=True,preview=preview)).status_code, 409)
        self.assertEqual(self.upload().status_code, 422)
        self.assertFalse(self.server.calls)

    def test_scope_history_and_blocked_edit(self):
        self.setup_project()
        self.upload()
        before = self.get("/uploads").json["uploads"][0]
        change = {"version":0, "allow": ["*.example.test","192.0.2.0/25"]}
        self.assertEqual(self.post("/projects/1/scope", json=change).status_code, 200)
        self.assertEqual(self.get("/uploads").json["uploads"][0], before)
        self.server.replies = [(503,{})]
        self.assertEqual(self.upload(XML.replace(b"443", b"444")).status_code, 502)
        self.assertEqual(self.post("/projects/1/scope", json=dict(change,version=1)).status_code, 409)
        self.assertIn(b"Imports to resolve", self.get("/").data)

    def test_preview_is_local_one_use_and_bound_to_session(self):
        self.setup_project()
        raw = XML.replace(b"</nmaprun>", b"<host/></nmaprun>")
        p = self.client.post("/projects/1/uploads", base_url=BASE, headers=HEADERS,
                             data=raw, content_type="application/xml").json
        self.assertEqual(p["counts"], dict(accepted=1, excluded=1, rejected=1))
        self.assertEqual(p["excluded"][0]["reason"], "Explicit exclusion")
        self.assertTrue(p["rejected"][0]["reason"])
        self.assertEqual(self.get("/uploads").json["uploads"], [])
        ticket = {"preview": p["preview"]}
        self.assertEqual(self.post("/imports/confirm", json=ticket).status_code, 400)
        ticket["confirm"] = True
        other = self.client.application.test_client()
        other.post("/login", base_url=BASE, headers=HEADERS, json={"password":"test-only"})
        self.assertEqual(other.post("/imports/confirm", base_url=BASE, headers=HEADERS,
                                    json=ticket).status_code, 404)
        self.assertFalse(self.server.calls)
        self.assertEqual(self.post("/imports/confirm", json=ticket).status_code, 201)
        self.assertEqual(self.post("/imports/confirm", json=ticket).status_code, 404)
        self.assertEqual(len(self.server.calls), 3)

    def test_cancel_and_expiry(self):
        from unittest.mock import patch
        self.setup_project()
        for cancel in (True, False):
            p = self.client.post("/projects/1/uploads", base_url=BASE, headers=HEADERS,
                                 data=XML, content_type="application/xml").json
            ticket = {"preview": p["preview"], "confirm": True}
            if cancel:
                self.assertEqual(self.post("/imports/cancel", json=ticket).status_code, 204)
            with patch("app.time.monotonic", return_value=10**12):
                self.assertEqual(self.post("/imports/confirm", json=ticket).status_code,
                                 404 if cancel else 410)
        self.assertFalse(self.server.calls)
        self.assertFalse(self.get("/uploads").json["uploads"])

    def test_full_nmap_auto_preview_and_confirm(self):
        from fixtures_b import NMAP_FULL
        self.setup_project()
        response = self.client.post("/projects/1/uploads", data=NMAP_FULL,
            headers={**HEADERS, "X-SecAudit-Format": "auto"}, base_url=BASE,
            content_type="application/octet-stream")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["counts"], dict(accepted=1, excluded=0, rejected=0))
        self.assertFalse(self.server.calls)
        self.server.replies.insert(0, (200, {"id": 9}))
        ticket = dict(preview=response.json["preview"], confirm=True)
        self.assertEqual(self.post("/imports/confirm", json=ticket).status_code, 201)
        body, = [body for _, body, _ in self.server.calls if body]
        self.assertIn(b'portid="443"', body)
        for marker in (b"PRIVATE_", b"DOCTYPE", b"stylesheet", b"<script"):
            self.assertNotIn(marker, body)
            self.assertNotIn(marker, response.data)

    def test_auto_preview_offline_and_recovery(self):
        self.setup_project()
        def ticket():
            result = self.client.post("/projects/1/uploads", data=XML,
                headers={**HEADERS, "X-SecAudit-Format": "auto"}, base_url=BASE,
                content_type="application/octet-stream")
            self.assertEqual(result.status_code, 200)
            return dict(preview=result.json["preview"], confirm=True)

        first = ticket()
        self.assertFalse(self.server.calls)
        self.server.replies[:0] = [(503, {}), (200, {"id": 9})]
        self.assertEqual(self.post("/imports/confirm",json=first).status_code, 503)
        self.assertEqual(self.get("/uploads").json["uploads"], [])
        self.assertEqual(self.post("/imports/confirm",json=first).status_code, 404)
        self.assertEqual(self.post("/imports/confirm",json=ticket()).status_code, 201)
        self.assertEqual(sum(bool(body) for _, body, _ in self.server.calls), 1)

    def test_failed_delta_preserves_existing(self):
        self.setup_project()
        self.upload()
        before = self.get("/uploads").json["uploads"][0]
        self.server.replies = [(503, {})]
        body = XML.replace(b"443", b"444")
        path = "/projects/1/uploads/1/reimport"
        self.assertEqual(self.post(path, data=body, content_type="application/xml").status_code, 502)
        endpoint, data, _ = self.server.calls[-1]
        self.assertEqual(endpoint, "/api/v2/import-scan/")
        self.assertNotIn(b'name="test"', data)
        self.assertIn(b'name="close_old_findings"\r\n\r\nfalse', data)
        self.assertEqual(self.get("/uploads").json["uploads"][0], before)
        self.assertEqual(self.post(path, data=body, content_type="application/xml").status_code, 409)
        self.assertEqual(len(self.server.calls), 4)

    def test_cross_origin(self):
        for headers in [{}, dict(HEADERS, Origin="http://evil.test")]:
            self.assertEqual(self.client.post("/login", headers=headers, base_url=BASE).status_code, 403)
        self.assertEqual(self.client.get("/projects", base_url="http://evil.test").status_code, 400)

    def test_unique_engagement(self):
        self.setup_project()
        self.assertEqual(self.post("/projects", json=dict(PROJECT, name="other")).status_code, 409)

    def test_partial_readback(self):
        self.setup_project()
        result = self.upload()
        self.assertEqual(result.status_code, 201)
        self.assertEqual(result.json["accepted"], 1)
        self.assertEqual(result.json["excluded"][0]["reason"], "Explicit exclusion")
        self.assertEqual(result.json["findings"][0]["review"], "Needs review")
        self.assertEqual(result.json["coverage"], "Unknown")
        path, data, auth = self.server.calls[0]
        self.assertEqual(path, "/api/v2/import-scan/")
        self.assertEqual(auth, "Token fake")
        self.assertIn(b'name="close_old_findings"\r\n\r\nfalse', data)
        self.assertIn(b"192.0.2.1", data)
        for value in [b"SECRET", b"192.0.2.8", b"web.example.test", b"<script"]:
            self.assertNotIn(value, data)
        self.assertNotIn(b"SECRET", result.data + self.db.read_bytes())
        self.assertNotIn(b"Needs review", self.db.read_bytes())
        self.assertEqual(self.upload().status_code, 409)
        self.assertEqual(len(self.server.calls), 3)

    def test_bad_xml(self):
        self.setup_project()
        for data in [b"", b"<nmaprun>", b"<!DOCTYPE x>" + XML,
                     b'<!DOCTYPE x [<!ENTITY x SYSTEM "file:///x">]>' + XML,
                     b"<x/>", b'<?xml version="1.0" encoding="invalid"?>' + XML]:
            self.assertEqual(self.upload(data).status_code, 400)
        self.assertEqual(self.upload(b"x"*2_000_001).status_code, 413)
        self.assertFalse(self.server.calls)

    def test_unsupported(self):
        self.setup_project()
        for value in [b"198.51.100.1", b"garbage"]:
            self.assertEqual(self.upload(XML.replace(b"192.0.2.1", value)).status_code, 422)
        self.assertEqual(self.upload(XML.replace(b"443", b"70000")).status_code, 422)
        self.assertFalse(self.server.calls)

    def test_partial_reimport(self):
        self.setup_project()
        self.server.replies.extend(self.server.replies[1:])
        first = self.upload().json
        path = f"/projects/1/uploads/{first['id']}/reimport"
        body = XML.replace(b"SECRET", b"FAKE_PRIVATE_VALUE")
        result = self.post(path, data=body, content_type="application/xml")
        self.assertEqual(result.status_code, 201)
        self.assertEqual(first["test"], result.json["test"])
        self.assertEqual(result.json["unchanged"], 1)
        self.assertEqual(len([x for x in self.server.calls if x[1]]), 1)
        _, data, _ = self.server.calls[0]
        for flag in ["close_old_findings", "close_old_findings_product_scope",
                     "close_old_findings_asset_scope"]:
            self.assertIn(f'name="{flag}"\r\n\r\nfalse'.encode(), data)
        self.assertNotIn(b"FAKE_PRIVATE_VALUE", data + result.data + self.db.read_bytes())

    def test_reimport_project_mismatch(self):
        self.setup_project()
        self.upload()
        self.post("/projects", json=dict(PROJECT, engagement=10, name="Different"))
        response = self.post("/projects/2/uploads/1/reimport", data=XML,
                             content_type="application/xml")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(len(self.server.calls), 3)

    def test_large_synthetic_upload(self):
        self.setup_project()
        marker = b"FAKE_PRIVATE_VALUE"
        raw = XML.replace(b"SECRET", marker).replace(
            b"<script ", b'<script padding="' + b"x"*1_850_000 + b'" ')
        with self.assertNoLogs(level="WARNING"):
            result = self.upload(raw)
        self.assertEqual(result.status_code, 201)
        sent = self.server.calls[0][1]
        self.assertLess(len(sent), 4096)
        self.assertNotIn(marker, sent + self.db.read_bytes() + result.data)

    def test_reject_non_xml_before_persistence(self):
        self.setup_project()
        marker = "FAKE_PRIVATE_VALUE"
        with self.assertNoLogs(level="WARNING"):
            response = self.post("/projects/1/uploads", json=[{"Secret": marker}])
        self.assertEqual(response.status_code, 415)
        self.assertFalse(self.server.calls)
        self.assertNotIn(marker.encode(), response.data + self.db.read_bytes())
        self.assertEqual(self.get("/uploads").json["uploads"], [])

    def test_gitleaks_redacted_before_storage_and_send(self):
        from test_reports import fake_leaks
        self.setup_project()
        marker = "FAKE_PRIVATE_CREDENTIAL"
        headers = {**HEADERS, "X-SecAudit-Format": "gitleaks"}
        with self.assertLogs(level="DEBUG") as captured:
            response = self.confirmed_post("/projects/1/uploads", base_url=BASE,
                                        headers=headers, data=fake_leaks(3, marker),
                                        content_type="application/json")
        self.assertNotIn(marker, "\n".join(captured.output))
        self.assertEqual(response.status_code, 201)
        self.assertIn("warning", response.json)
        sent = self.server.calls[0][1]
        self.assertIn(b"[REDACTED]", sent)
        self.assertNotIn(marker.encode(), sent + self.db.read_bytes() + response.data)

    def test_sanitized_storage_and_local_reports(self):
        from test_local_fields import cases
        self.setup_project()
        replies = self.server.replies.copy()
        for kind, raw, expected in cases():
            with self.subTest(kind=kind):
                self.server.replies = replies.copy()
                response = self.confirmed_post("/projects/1/uploads", base_url=BASE,
                                            headers={**HEADERS, "X-SecAudit-Format": kind},
                                            data=raw, content_type="application/xml" if kind == "zap-xml"
                                            else "application/json")
                self.assertEqual(response.status_code, 201)
                report = self.get(f"/uploads/{response.json['id']}/report")
                self.assertEqual(report.status_code, 200)
                self.assertEqual(report.json["details"], response.json["details"])
                evidence = self.db.read_bytes() + response.data + report.data + self.server.calls[-3][1]
                for value in ("exampleuser", "PRIVATE_", "opaquePrivate"):
                    self.assertNotIn(value.encode(), evidence)
                for field in expected:
                    self.assertIn(field, str(report.json))
        self.post("/logout")
        self.assertEqual(self.get("/uploads/1/report").status_code, 401)

    def test_zap_json_blocked_before_send(self):
        self.setup_project()
        response = self.client.post("/projects/1/uploads", base_url=BASE,
                                    headers={**HEADERS, "X-SecAudit-Format": "zap-json"},
                                    json={"site": []})
        self.assertEqual(response.status_code, 415)
        self.assertIn("Traditional XML Report", response.json["error"])
        self.assertIn("Generate Report", response.json["error"])
        disguised = self.client.post("/projects/1/uploads", base_url=BASE,
                                     headers={**HEADERS, "X-SecAudit-Format": "zap-xml"},
                                     data=b' {"site":[]}', content_type="application/xml")
        self.assertEqual(disguised.status_code, 415)
        self.assertIn("Traditional XML Report", disguised.json["error"])
        self.assertFalse(self.server.calls)
        self.assertEqual(self.get("/uploads").json["uploads"], [])

    def test_legacy_migration(self):
        import sqlite3
        from contextlib import closing
        self.setup_project()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO uploads(project,sha256,metadata,state,test) VALUES(?,?,?,?,?)",
                       (1, "a"*64, json.dumps({"tool": "gitleaks"}), "Imported", 7))
        create_app(self.db, "test", self.hashed, None, bytes(32))
        row = self.get("/uploads").json["uploads"][0]
        self.assertTrue(row["sha256"].startswith("legacy:"))
        self.assertNotIn("a"*64, row["sha256"])
        result = self.client.post("/projects/1/uploads/1/reimport", base_url=BASE,
                                  headers={**HEADERS, "X-SecAudit-Format": "gitleaks"}, json=[])
        self.assertEqual(result.status_code, 409)
        self.assertFalse(self.server.calls)

    def test_gitleaks_replay_and_reimport(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.setup_project()
        entries = [dict(File="sample.env", RuleID="generic-api-key", StartLine=2,
                        Secret="FAKE-ONLY-" + name) for name in ("one", "two")]
        headers = {**HEADERS, "X-SecAudit-Format": "gitleaks"}
        def send(rows, suffix=""):
            return self.confirmed_post("/projects/1/uploads" + suffix, base_url=BASE, headers=headers,
                                    content_type="application/json", data=json.dumps(rows))
        post, check, findings = self.server.replies
        self.server.replies.extend([check, findings, check, findings])
        self.assertEqual(send(entries).status_code, 201)
        self.assertTrue(send(entries, "/1/reimport").json["reused"])
        self.assertEqual(send(entries[::-1], "/1/reimport").status_code, 201)
        writes = [(path, data) for path, data, _ in self.server.calls if data]
        self.assertEqual([x[0] for x in writes], ["/api/v2/import-scan/"])
        self.assertIn(b'name="close_old_findings"\r\n\r\nfalse', writes[0][1])
        evidence = self.db.read_bytes() + self.get("/uploads").data + b"".join(x[1] for x in writes)
        for value in [x["Secret"] for x in entries] + [json.dumps(entries)]:
            self.assertNotIn(value.encode(), evidence)
            self.assertNotIn(hashlib.sha256(value.encode()).hexdigest().encode(), evidence)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM uploads WHERE sha256 LIKE 'v1:%'").fetchone()[0], 2)
        with self.assertRaises(RuntimeError):
            create_app(self.db, "test", self.hashed, None, b"x"*32)

    def test_redirect(self):
        self.setup_project()
        self.server.replies[0] = (302, {})
        self.assertEqual(self.upload().status_code, 502)
        self.assertEqual(len(self.server.calls), 1)
        self.assertEqual(self.get("/uploads").json["uploads"][0]["state"], "Unconfirmed")

    def test_wrong_engagement(self):
        self.setup_project()
        self.server.replies[1] = (200, {"id": 7, "engagement": 10})
        self.assertEqual(self.upload().status_code, 502)
        self.assertEqual(len(self.server.calls), 2)

    def test_wrong_test(self):
        self.setup_project()
        self.server.replies[2][1]["results"][0]["test"] = 12
        self.assertEqual(self.upload().status_code, 502)

    def test_retry_read_only(self):
        self.setup_project()
        self.server.replies.insert(1, (503, {}))
        self.assertEqual(self.upload().status_code, 502)
        self.assertEqual(self.get("/uploads/1").json["total"], 1)
        self.assertEqual(sum(bool(call[1]) for call in self.server.calls), 1)

    def test_alternate_id(self):
        self.setup_project()
        self.server.replies[0] = (201, {"test": 7})
        self.assertEqual(self.upload().json["test"], 7)


class ConfigTests(unittest.TestCase):
    def test_private_setup(self):
        from unittest.mock import patch
        from werkzeug.security import check_password_hash
        from configure import initialize
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "private"
            with patch("configure.getpass", return_value="temporary test only"):
                initialize(folder)
            hashed = (folder / "password").read_text()
            self.assertNotIn("temporary test only", hashed)
            self.assertTrue(check_password_hash(hashed, "temporary test only"))
            self.assertFalse((folder / "token").read_text())
            self.assertEqual(len(bytes.fromhex((folder / "fingerprint.key").read_text())), 32)
            with self.assertRaises(SystemExit):
                initialize(folder)
