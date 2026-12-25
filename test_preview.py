import json
import unittest

from fixtures_b import examples, NMAP_FULL
from policy import Scope, sanitize
from preview import detect, review
from test_local_fields import cases


class PreviewTests(unittest.TestCase):
    def test_nmap_full_prolog(self):
        for raw in (NMAP_FULL, b"\xef\xbb\xbf" + NMAP_FULL.replace(b"\n", b"\r\n")):
            payload, info = self.preview(detect(raw), raw)
            clean, meta = sanitize(raw, Scope(["*.example.test", "192.0.2.7"], []))
            self.assertEqual(payload, clean)
            self.assertEqual((info["accepted"], info["excluded"], info["rejected"]), (1, [], []))
            self.assertEqual(info["version"], "7.95")
            self.assertTrue(meta["run"]["hosts_complete"])
            self.assertIn(b'portid="443"', clean)
            for marker in (b"DOCTYPE", b"stylesheet", b"PRIVATE_", b"<script", b"library.example"):
                self.assertNotIn(marker, clean)

    def test_forbidden_xml_at_every_entry(self):
        marker = b"<!DOCTYPE nmaprun>"
        for replacement in (
            b'<!DOCTYPE nmaprun SYSTEM "file:///missing">',
            b'<!DOCTYPE nmaprun PUBLIC "example" "https://example.test/test.dtd">',
            b'<!DOCTYPE nmaprun []>', b'<!DOCTYPE nmaprun [<!ELEMENT nmaprun ANY>]>',
            b'<!DOCTYPE nmaprun [<!ENTITY x "test">]>',
            b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///missing">]>',
            marker + marker, marker + b'<!DOCTYPE nmaprun [<!ENTITY x "test">]>',
            b'<!ENTITY x "test">',
        ):
            raw = NMAP_FULL.replace(marker, replacement)
            with self.subTest(replacement=replacement):
                self.assertRaises(ValueError, detect, raw)
                self.assertRaises(ValueError, self.preview, "nmap", raw)
                self.assertRaises(ValueError, sanitize, raw, Scope(["192.0.2.7"], []))
        self.assertRaises(ValueError, detect, NMAP_FULL.replace(b"PRIVATE_TITLE", b"&unknown;"))
        self.assertRaises(ValueError, detect, marker + b"<OWASPZAPReport/>")

    def test_semgrep_named_severities(self):
        for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raw = dict(examples("FAKE"))["semgrep"].replace(b"WARNING", level.encode())
            payload, info = self.preview(detect(raw), raw)
            self.assertFalse(info["rejected"])
            self.assertEqual(json.loads(payload)["results"][0]["extra"]["severity"], level)

    def test_detect_supported_reports(self):
        for kind, raw in list(examples("SAMPLE")) + list(cases_as_pairs()):
            with self.subTest(kind=kind):
                self.assertEqual(detect(raw), kind)
        self.assertEqual(detect(b'{"site": []}'), "zap-json")

    def test_unrecognized_or_conflicting_input(self):
        for raw in (b"", b"[]", b"broken", b"<other/>", b'{"results":[],"Results":[]}',
                    b'[{"Secret":"synthetic"},{"template-id":"sample"}]',
                    b'{"host":"a.example.test","matched-at":"a.example.test"}',
                    b'{"host":"a.example.test","host":"b.example.test"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                detect(raw)

    def preview(self, kind, raw, known=()):
        return review(kind, raw, Scope(["*.example.test", "192.0.2.0/24"], ["b.example.test"]),
                      bytes(32), known=known)

    def test_mixed_inventory(self):
        for kind, raw in [
            ("subfinder-txt", b"a.example.test\nb.example.test\ninvalid"),
            ("subfinder-jsonl", b'{"host":"a.example.test"}\n{"host":"b.example.test"}\n{')
        ]:
            payload, info = self.preview(kind, raw)
            self.assertIsNone(payload)
            self.assertEqual(info["hosts"], ["a.example.test"])
            self.assertEqual(info["excluded"], [{"record": 2, "reason": "Explicit exclusion"}])
            self.assertEqual(info["rejected"][0]["record"], 3)

    def test_mixed_web(self):
        rows = json.loads(dict(examples("FAKE_MARKER"))["nuclei-json"])
        rows[1]["matched-at"] = "https://other.test"
        rows.append({})
        for kind, raw in [("nuclei-json", json.dumps(rows)),
                          ("nuclei-jsonl", "\n".join(map(json.dumps, rows)))]:
            payload, info = self.preview(kind, raw.encode())
            self.assertEqual(info["accepted"], 1)
            self.assertEqual(info["excluded"][0]["reason"], "Outside allowed scope")
            self.assertEqual(info["rejected"][0]["record"], 3)
            self.assertNotIn(b"other.test", payload)
        raw = dict(cases_as_pairs())["zap-xml"]
        raw = raw.replace(b"</OWASPZAPReport>", b'<site name="https://other.test"><alerts>'
                          b'<alertitem/></alerts></site></OWASPZAPReport>')
        payload, info = self.preview("zap-xml", raw)
        self.assertEqual(info["accepted"], 1)
        self.assertEqual(len(info["excluded"]), 1)
        self.assertNotIn(b"other.test", payload)

    def test_mixed_source(self):
        for kind in ("trivy", "gitleaks", "semgrep"):
            data = json.loads(dict(cases_as_pairs())[kind])
            if kind == "trivy":
                data["Results"][0]["Secrets"] = [{"Secret": "PRIVATE"}]
            elif kind == "semgrep":
                data["results"].append({})
            else:
                data.append({})
            payload, info = self.preview(kind, json.dumps(data).encode())
            self.assertEqual(info["accepted"], 2 if kind == "gitleaks" else 1)
            self.assertEqual(len(info["rejected"]), 1)
            self.assertNotIn(b"PRIVATE", payload)

    def test_message_and_fix(self):
        data = json.loads(dict(cases_as_pairs())["semgrep"])
        data["results"][0]["extra"].update(message="Review input. token=FAKE_PRIVATE",
                                           fix="Use approved values. api_key=FAKE_PRIVATE")
        payload, info = self.preview("semgrep", json.dumps(data).encode())
        extra = json.loads(payload)["results"][0]["extra"]
        for field in ("message", "fix"):
            self.assertEqual(extra[field], info["details"][0][field])
            self.assertIn("[REDACTED]", extra[field])
        self.assertIn("Review input.", extra["message"])
        self.assertIn("Use approved values.", extra["fix"])
        self.assertNotIn(b"PRIVATE", payload)

    def test_unchanged_is_never_forwarded(self):
        for kind, raw, _ in cases():
            _, info = self.preview(kind, raw)
            _, repeat = self.preview(kind, raw, info["record_tags"])
            self.assertEqual(repeat["unchanged"], info["accepted"])
            self.assertEqual(repeat["new"], 0)


def cases_as_pairs():
    return [(kind, raw) for kind, raw, _ in cases()]
