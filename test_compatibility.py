"""Synthetic counterparts of the historical Nuclei import shapes. No network."""
import json
import unittest

from policy import Scope
from preview import detect, review


def record(n):
    return {"template-id":f"example-{n}", "type":"http", "host":"a.example.test",
            "matched-at":f"https://a.example.test/demo/{n}?token=PRIVATE_MARKER",
            "info":{"name":"Example", "severity":"low"}, "request":"PRIVATE_MARKER"}


class Compatibility(unittest.TestCase):
    def run_rows(self, rows, lines=False, scope=None):
        raw = ("\n".join(map(json.dumps,rows)) if lines else json.dumps(rows)).encode()
        return review(detect(raw),raw,scope or Scope(["a.example.test","192.0.2.7"],[]),bytes(32))

    def test_corpus_shapes(self):
        rows = [record(i) for i in range(6)]
        rows.append(dict(record(6),ip="192.0.2.7."))
        rows.append({**record(7),"ip":"192.0.2.7.","matched-at":"https://a.example.test/%ff"})
        for kind in ["ssl"]*4+["dns"]*3+["javascript"]*2+["network"]:
            rows.append({"template-id":"demo","type":kind})
        for i in range(25):
            rows.append({**record(i),"matched-at":"https://"+("internal_name" if i<24 else "single")})
        for lines in (False,True):
            payload, info = self.run_rows(rows,lines)
            self.assertEqual((info["accepted"],len(info["excluded"]),len(info["rejected"])),(7,0,36))
            reasons = [r["reason"] for r in info["rejected"]]
            self.assertIn("invalid UTF-8",reasons[0])
            self.assertEqual(sum("Unsupported report type" in r for r in reasons),10)
            self.assertEqual(sum("Unsupported hostname" in r for r in reasons),25)
            for marker in ("PRIVATE_MARKER","internal_name","192.0.2.7."):
                self.assertNotIn(marker,payload.decode()+json.dumps(info))

    def test_literal_scope_and_reason_privacy(self):
        row = dict(record(1),ip="192.0.2.7.")
        for scope in (Scope(["a.example.test"],[]),Scope(["a.example.test","192.0.2.0/24"],["192.0.2.7"])):
            _,info = self.run_rows([row],scope=scope)
            self.assertEqual(len(info["excluded"]),1)
            self.assertEqual(info["accepted"],0)
        for ip in ("192.0.2.7..","192.0.2.007.","a.example.test.","PRIVATE_MARKER",None):
            _,info=self.run_rows([dict(row,ip=ip)])
            self.assertEqual(info["rejected"],[dict(record=1,reason="Invalid IP address.")])
        row.pop("matched-at")
        _,info=self.run_rows([row])
        self.assertIn("required field: matched-at",info["rejected"][0]["reason"])
