import json
import unittest

from reports import leaks


def fake_leaks(count, marker):
    return json.dumps([dict(Secret=marker, Match=marker, Message=marker, Tags=[marker],
                            Description=marker, File=marker + str(i), RuleID=marker,
                            Commit=marker, Email=marker, StartLine=i + 1)
                       for i in range(count)]).encode()


class Redaction(unittest.TestCase):
    def test_gitleaks(self):
        marker = "FAKE_PRIVATE_CREDENTIAL"
        with self.assertNoLogs(level="DEBUG"):
            data, count = leaks(fake_leaks(3, marker), bytes(32))
        self.assertEqual(count, 3)
        self.assertNotIn(marker.encode(), data)
        for row in json.loads(data):
            self.assertEqual(row["Secret"], "[REDACTED]")
            self.assertEqual(set(row), {"Description", "StartLine", "Secret", "File", "RuleID"})

    def test_ambiguous(self):
        for data in (b'[]', b'[{"File":"one","File":"two"}]', b'null'):
            with self.assertRaises(ValueError):
                leaks(data, bytes(32))


class Formats(unittest.TestCase):
    def test_matrix(self):
        from fixtures_b import examples
        from reports import prepare
        from policy import Scope
        scope = Scope(["*.example.test", "192.0.2.0/24"], [])
        marker = "FAKE_CREDENTIAL"
        for kind, raw in examples(marker):
            with self.subTest(kind=kind):
                if kind == "zap-json":
                    with self.assertRaises(ValueError):
                        prepare(kind, raw, scope, bytes(32))
                    continue
                payload, meta = prepare(kind, raw, scope, bytes(32))
                self.assertNotIn(marker, str(meta))
                self.assertEqual(meta["accepted"], 1 if kind == "nmap" else 2)
                if kind.startswith("subfinder"):
                    self.assertIsNone(payload)
                else:
                    self.assertNotIn(marker.encode(), payload)

    def test_scope_and_unsupported_sections(self):
        from fixtures_b import examples
        from reports import prepare
        from policy import Scope
        scope = Scope(["other.test"], [])
        for kind, raw in examples("fake"):
            if kind.startswith(("subfinder", "nuclei", "zap")):
                with self.assertRaises(ValueError):
                    prepare(kind, raw, scope, bytes(32))
        with self.assertRaises(ValueError):
            prepare("trivy", b'{"SchemaVersion":2,"Results":[{"Secrets":[{}]}]}', scope, bytes(32))


class FieldRetention(unittest.TestCase):
    def test_keyed_identity(self):
        import hashlib
        items = [dict(File="example.env", RuleID="generic-api-key", StartLine=2,
                      Secret=f"FAKE-ONLY-{i}") for i in (1, 2)]
        def labels(rows, key):
            payload, n = leaks(json.dumps(rows).encode(), key)
            self.assertEqual(n, 2)
            for entry in rows:
                secret = entry["Secret"].encode()
                self.assertNotIn(secret, payload)
                self.assertNotIn(hashlib.sha256(secret).hexdigest().encode(), payload)
            return [row["Description"] for row in json.loads(payload)]
        first = labels(items, bytes(32))
        self.assertEqual(len(set(first)), 2)
        self.assertEqual(first, labels(items[::-1], bytes(32))[::-1])
        self.assertNotEqual(first, labels(items, b"x"*32))
        for missing in ("", "[REDACTED]", None):
            with self.assertRaises(ValueError):
                leaks(json.dumps([dict(items[0], Secret=missing)]).encode(), bytes(32))

    def test_retained_fields(self):
        from fixtures_b import examples
        from reports import prepare
        from policy import Scope
        scope = Scope(["*.example.test", "192.0.2.0/24"], [])
        marker = "FAKE_PRIVATE_VALUE"
        expected = {
            "subfinder-txt": ["a.example.test", "b.example.test"],
            "subfinder-jsonl": ["a.example.test", "b.example.test"],
            "nmap": ['portid="1"', 'protocol="tcp"', 'addr="192.0.2.7"'],
            "zap-xml": ["<method>GET", "<pluginid>1", "<riskcode>1"],
            "nuclei-json": ["CVE-2099-9001", "https://1.example.test", "low"],
            "nuclei-jsonl": ["CVE-2099-9001", "https://1.example.test", "low"],
            "semgrep": ["CWE-20", "WARNING", ".py", '"line": 1'],
            "trivy": ["CVE-2099-9003", '"FixedVersion": "1.1"', '"InstalledVersion": "1.0"'],
        }
        for kind, raw in examples(marker):
            if kind == "zap-json":
                continue
            payload, meta = prepare(kind, raw, scope, bytes(32))
            text = (payload or b"").decode() + str(meta)
            self.assertNotIn(marker, text)
            for field in expected[kind]:
                self.assertIn(field, text)
        with self.assertRaises(ValueError):
            prepare("subfinder-txt", marker.encode(), scope, bytes(32))
