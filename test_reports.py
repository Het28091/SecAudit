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
            data, count = leaks(fake_leaks(3, marker))
        self.assertEqual(count, 3)
        self.assertNotIn(marker.encode(), data)
        for row in json.loads(data):
            self.assertEqual(row["Secret"], "[REDACTED]")
            self.assertEqual(set(row), {"Description", "StartLine", "Secret", "File", "RuleID"})

    def test_ambiguous(self):
        for data in (b'[]', b'[{"File":"one","File":"two"}]', b'null'):
            with self.assertRaises(ValueError):
                leaks(data)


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
                        prepare(kind, raw, scope)
                    continue
                payload, meta = prepare(kind, raw, scope)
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
                    prepare(kind, raw, scope)
        with self.assertRaises(ValueError):
            prepare("trivy", b'{"SchemaVersion":2,"Results":[{"Secrets":[{}]}]}', scope)
