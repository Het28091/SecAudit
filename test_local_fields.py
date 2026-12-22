import json
import unittest

from local_fields import LocalFields
from policy import Scope
from reports import prepare


def cases():
    marker = "FAKE_PRIVATE_CREDENTIAL"
    rows = [dict(File=r"C:\Users\exampleuser\demo\config\app.env", StartLine=12,
                 Secret=marker + x, RuleID="generic-api-key", Match="PRIVATE_MATCH",
                 Message="PRIVATE_MESSAGE", Email="PRIVATE_EMAIL") for x in ("A", "B")]
    yield "gitleaks", json.dumps(rows).encode(), ["generic-api-key", "config/app.env", "12"]
    source = {"check_id": "python.review-input", "path": "/home/exampleuser/demo/src/forms.py",
              "start": {"line": 42}, "extra": {"severity": "WARNING", "lines": "PRIVATE_CODE",
              "message": marker, "metadata": {}}}
    yield "semgrep", json.dumps({"results": [source]}).encode(), ["python.review-input", "src/forms.py", "42"]
    package = {"VulnerabilityID": "CVE-2099-9001", "PkgName": "@example/widget",
               "InstalledVersion": "2.0.0-rc.1", "FixedVersion": "2.0.1", "Severity": "LOW",
               "Description": "PRIVATE_CODE"}
    target = {"Target": "frontend/package-lock.json", "Class": "lang-pkgs", "Vulnerabilities": [package]}
    yield "trivy", json.dumps({"SchemaVersion": 2, "Results": [target]}).encode(), [
        "@example/widget", "2.0.0-rc.1", "2.0.1", "CVE-2099-9001", "frontend/package-lock.json"]
    url = "https://a.example.test/account/token/opaquePrivate/profile?x=PRIVATE_QUERY#PRIVATE_FRAGMENT"
    template = {"template-id": "example", "type": "http", "matched-at": url,
                "info": {"name": "Account configuration", "severity": "low",
                         "remediation": "Apply the approved settings. token=opaquePrivate"},
                "request": "PRIVATE_COOKIE", "response": "PRIVATE_BODY"}
    for kind in ("nuclei-json", "nuclei-jsonl"):
        yield kind, json.dumps([template] if kind == "nuclei-json" else template).encode(), [
            "Account configuration", "/account/", "/profile", "Apply the approved settings."]
    yield "zap-xml", f"""<OWASPZAPReport><site name="https://a.example.test"><alerts>
    <alertitem><pluginid>123</pluginid><alert>Cache policy</alert><riskcode>1</riskcode>
    <solution>&lt;p&gt;Use a private cache policy.&lt;/p&gt;</solution>
    <instances><instance><uri>{url}</uri><requestheader>PRIVATE_COOKIE</requestheader>
    <responsebody>PRIVATE_BODY</responsebody></instance></instances></alertitem>
    </alerts></site></OWASPZAPReport>""".encode(), ["Cache policy", "/account/", "/profile", "Use a private cache policy."]


class LocalReports(unittest.TestCase):
    def test_report_and_dojo(self):
        for kind, raw, expected in cases():
            with self.subTest(kind=kind):
                sent, info = prepare(kind, raw, Scope(["*.example.test"], []), bytes(32))
                for data in (sent.decode(), str(info["details"])):
                    for field in expected:
                        self.assertIn(field, data)
                    for value in ("exampleuser", "PRIVATE_", "opaquePrivate", "Users", "/home/"):
                        self.assertNotIn(value, data)

    def test_fields(self):
        fields = LocalFields(r"C:\Users\exampleuser\demo")
        self.assertEqual(fields.path(r"C:\Users\exampleuser\demo\custom\file.py"), "custom/file.py")
        self.assertEqual(fields.path("/home/exampleuser/repo/file.txt"), "file.txt")
        self.assertEqual(fields.path("src/ghp_ExampleOnly/file.py"), "src/[REDACTED]/file.py")
        self.assertEqual(fields.path("/api/%2574oken/value/x", web=True), "/api/token/[REDACTED]/x")
        for text in ("Cookie: sensitive", "Authorization: Bearer sensitive",
                     "<code>sensitive</code>", "Body: sensitive", "token=sensitive"):
            self.assertNotIn("sensitive", fields.text(text, prose=True))
        with self.assertRaises(ValueError):
            fields.path("src/%2e%2e/file")

    def test_embedded_credentials(self):
        for kind, raw, _ in cases():
            for token in (b"python.review-input", b"forms.py", b"generic-api-key", b"app.env",
                          b"@example/widget", b"2.0.0-rc.1", b"2.0.1", b"frontend", b"Cache policy",
                          b"Account configuration", b"Use a private cache policy.", b"profile"):
                raw = raw.replace(token, token + b"-ghp_ExampleOnly")
            sent, info = prepare(kind, raw, Scope(["*.example.test"], []), bytes(32))
            self.assertNotIn("ExampleOnly", sent.decode() + str(info))
